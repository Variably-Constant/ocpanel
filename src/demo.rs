//! `ocpanel demo-server`: a public demo of the panel and the user portal
//! behind a TLS proxy, in builds with debug assertions alone. A visitor
//! whose browser has no live demo cookie gets an instance of their own, as
//! `ocpanel dev-server` serves one, while memory allows one more and their
//! address has fewer than its limit; the cookie routes their later
//! requests to it. An instance ends after a time unused or a time in all.

use std::collections::HashMap;
use std::convert::Infallible;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use axum::{Extension, Router};
use data_encoding::HEXLOWER;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::{Service as _, service_fn};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use subetha_core::SwapCell;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::app::{DEMO_SIGN_IN, DemoSignIn};
use crate::clock;
use crate::config::{Host, text};
use crate::dev::{self, DEMO_ADMIN, DEMO_VPN_USER, Instance, Reach};
use crate::net::Network;
use crate::server::{self, Peer};

/// The cookie that names a visitor's instance.
const COOKIE: &str = "ocpanel_demo";

const MIB: u64 = 1 << 20;

/// Which of the demo's two sites a request came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Site {
    Panel,
    Portal,
}

/// How long an instance lasts and how many one address may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Limits {
    /// DEMO_IDLE_MINUTES, in seconds: how long an instance waits unused.
    idle: u64,
    /// DEMO_LIFETIME_HOURS, in seconds: how long an instance lasts in all.
    lifetime: u64,
    /// DEMO_PER_ADDRESS: the most instances one visitor address may have.
    per_address: usize,
}

/// What the demo may spend on its instances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Budget {
    /// Read at each admission: the container's memory limit less its use,
    /// when it has a limit, else the host's available memory less `reserve`
    /// bytes, which the host's other services keep.
    Measured { reserve: u64 },
    /// DEMO_MEMORY_MB: a fixed number of bytes for all the instances.
    Fixed(u64),
}

/// The demo's settings, from its environment.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Settings {
    /// DEMO_PANEL_HOST and DEMO_PORTAL_HOST: the names the proxy serves the
    /// panel and the portal at, over HTTPS.
    panel: String,
    portal: String,
    /// DEMO_PANEL_LISTEN and DEMO_PORTAL_LISTEN: where the proxy reaches
    /// them, 0.0.0.0:8080 and 0.0.0.0:8081 unless set.
    panel_listen: SocketAddr,
    portal_listen: SocketAddr,
    /// DEMO_COOKIE_DOMAIN: the domain the demo cookie covers, which must
    /// cover both names; the panel's name unless set.
    cookie_domain: String,
    /// DEMO_PROXY: the networks of the proxy, whose X-Forwarded-For names
    /// the visitor.
    proxies: Vec<Network>,
    budget: Budget,
    /// DEMO_INSTANCE_MB, in bytes: what one instance needs, 25 MB unless set.
    need: u64,
    limits: Limits,
}

/// A whole number of at least 1 that `variable` gives, else `default`.
fn number<F>(get: &F, variable: &'static str, default: u64) -> Result<u64, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    match text(get, variable).map_err(|error| error.to_string())? {
        None => Ok(default),
        Some(value) => match value.parse::<u64>() {
            Ok(number) if number >= 1 => Ok(number),
            Ok(_zero) => Err(format!("{variable} must be 1 or more")),
            Err(error) => Err(format!(
                "{variable}: '{value}' is not a whole number: {error}"
            )),
        },
    }
}

/// `megabytes` in bytes.
fn bytes(variable: &'static str, megabytes: u64) -> Result<u64, String> {
    megabytes
        .checked_mul(MIB)
        .ok_or_else(|| format!("{variable} is too large"))
}

/// Whether the cookie domain `domain` covers the host name `name`.
fn covers(domain: &str, name: &str) -> bool {
    name == domain || name.ends_with(&format!(".{domain}"))
}

impl Settings {
    /// Reads the settings through `get`, which returns a variable's value or
    /// `None` when it is unset.
    fn from_env<F>(get: &F) -> Result<Settings, String>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let text = |variable: &'static str| text(get, variable).map_err(|error| error.to_string());
        let name = |variable: &'static str| -> Result<String, String> {
            let value = text(variable)?.ok_or_else(|| {
                format!("{variable} is required: the name the proxy serves it at")
            })?;
            match Host::parse(&value) {
                Ok(Host::Name(name)) => Ok(name),
                Ok(_address) => Err(format!("{variable} must be a host name, not an address")),
                Err(error) => Err(format!("{variable}: {error}")),
            }
        };
        let listen = |variable: &'static str, default: &str| -> Result<SocketAddr, String> {
            let value = match text(variable)? {
                Some(value) => value,
                None => default.to_owned(),
            };
            value.parse().map_err(|error| {
                format!("{variable}: '{value}' is not an address and port: {error}")
            })
        };
        let panel = name("DEMO_PANEL_HOST")?;
        let portal = name("DEMO_PORTAL_HOST")?;
        let cookie_domain = match text("DEMO_COOKIE_DOMAIN")? {
            Some(domain) => domain.to_ascii_lowercase(),
            None => panel.clone(),
        };
        for name in [&panel, &portal] {
            if !covers(&cookie_domain, name) {
                return Err(format!(
                    "DEMO_COOKIE_DOMAIN ({cookie_domain}) must cover {name}, so the demo cookie \
                     reaches it"
                ));
            }
        }
        let budget = match text("DEMO_MEMORY_MB")? {
            Some(_) => Budget::Fixed(bytes("DEMO_MEMORY_MB", number(get, "DEMO_MEMORY_MB", 1)?)?),
            None => Budget::Measured {
                reserve: bytes("DEMO_RESERVE_MB", number(get, "DEMO_RESERVE_MB", 512)?)?,
            },
        };
        let per_address = number(get, "DEMO_PER_ADDRESS", 2)?;
        Ok(Settings {
            panel,
            portal,
            panel_listen: listen("DEMO_PANEL_LISTEN", "0.0.0.0:8080")?,
            portal_listen: listen("DEMO_PORTAL_LISTEN", "0.0.0.0:8081")?,
            cookie_domain,
            proxies: match text("DEMO_PROXY")? {
                Some(list) => crate::net::parse_list(&list)?,
                None => Vec::new(),
            },
            budget,
            need: bytes("DEMO_INSTANCE_MB", number(get, "DEMO_INSTANCE_MB", 25)?)?,
            limits: Limits {
                idle: number(get, "DEMO_IDLE_MINUTES", 30)? * 60,
                lifetime: number(get, "DEMO_LIFETIME_HOURS", 4)? * 3600,
                per_address: usize::try_from(per_address)
                    .map_err(|error| format!("DEMO_PER_ADDRESS is too large: {error}"))?,
            },
        })
    }
}

/// The limit in bytes that cgroup v2's memory.max contains; none for `max`.
fn cgroup_limit(text: &str) -> Result<Option<u64>, String> {
    match text.trim() {
        "max" => Ok(None),
        limit => limit
            .parse()
            .map(Some)
            .map_err(|error| format!("memory.max contains '{limit}', not a limit: {error}")),
    }
}

/// MemAvailable in /proc/meminfo's text `meminfo`, in bytes.
fn mem_available(meminfo: &str) -> Result<u64, String> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .ok_or("/proc/meminfo has no MemAvailable line")?;
    let kib = line.trim().trim_end_matches("kB").trim();
    kib.parse::<u64>()
        .map_err(|error| format!("MemAvailable is '{kib}', not a size: {error}"))?
        .checked_mul(1024)
        .ok_or_else(|| "MemAvailable is too large".to_owned())
}

/// The bytes the demo may still use: the room under the container's cgroup
/// v2 limit when it has one, else the host's available memory less
/// `reserve`.
fn room(reserve: u64) -> Result<u64, String> {
    let read = |path: &str| fs::read_to_string(path).map_err(|error| format!("{path}: {error}"));
    let limit = match fs::read_to_string("/sys/fs/cgroup/memory.max") {
        Ok(text) => cgroup_limit(&text)?,
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(format!("/sys/fs/cgroup/memory.max: {error}")),
    };
    match limit {
        Some(limit) => {
            let current = read("/sys/fs/cgroup/memory.current")?;
            let used: u64 = current.trim().parse().map_err(|error| {
                format!(
                    "memory.current contains '{}', not a size: {error}",
                    current.trim()
                )
            })?;
            Ok(limit.saturating_sub(used))
        }
        None => Ok(mem_available(&read("/proc/meminfo")?)?.saturating_sub(reserve)),
    }
}

/// Whether an instance started at `started` and last used at `last` has
/// ended by `now`.
fn expired(started: u64, last: u64, now: u64, limits: &Limits) -> bool {
    now.saturating_sub(last) >= limits.idle || now.saturating_sub(started) >= limits.lifetime
}

/// The instance id the request's demo cookie names, when it names one.
fn cookie_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b';'))
        .map(<[u8]>::trim_ascii)
        .find_map(|pair| pair.strip_prefix(COOKIE.as_bytes())?.strip_prefix(b"="))
        .filter(|id| id.len() == 32 && id.iter().all(u8::is_ascii_hexdigit))
        .map(|id| id.iter().map(|byte| char::from(*byte)).collect())
}

/// The visitor's address: the last one the proxy added to X-Forwarded-For
/// when `peer` is in `proxies`, else `peer`.
fn visitor(proxies: &[Network], peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    if !proxies.iter().any(|proxy| proxy.contains(peer)) {
        return peer;
    }
    let Some(last) = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .last()
    else {
        return peer;
    };
    let text: String = last
        .trim_ascii()
        .iter()
        .map(|byte| char::from(*byte))
        .collect();
    match text.parse::<IpAddr>() {
        Ok(address) => server::canonical(address),
        Err(error) => {
            eprintln!(
                "ocpanel demo-server: the proxy's X-Forwarded-For ends in '{text}', not an \
                 address, so its own address counts ({error})"
            );
            peer
        }
    }
}

/// The demo cookie naming the instance `id`, sent over HTTPS to every name
/// under `domain` for `lifetime` seconds.
fn set_cookie(id: &str, domain: &str, lifetime: u64) -> Result<HeaderValue, String> {
    HeaderValue::from_str(&format!(
        "{COOKIE}={id}; Domain={domain}; Path=/; Max-Age={lifetime}; Secure; HttpOnly; \
         SameSite=Lax"
    ))
    .map_err(|error| format!("the demo cookie could not be written: {error}"))
}

/// A plain page that says `text`, served with `status`.
fn page(status: StatusCode, title: &str, text: &str) -> Response<Body> {
    let mut response = Response::new(Body::from(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" \
         content=\"width=device-width, initial-scale=1\"><title>{title}</title></head><body>\
         <h1>{title}</h1><p>{text}</p></body></html>"
    )));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

/// Why no instance started for a visitor.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// Memory allows no more.
    Full,
    /// The visitor's address has reached its limit already.
    Address,
    Failed(String),
}

/// A visitor's instance.
struct Visit {
    instance: Instance,
    address: IpAddr,
    started: u64,
    /// When a request last used it.
    last: AtomicU64,
}

/// A visitor's wait for an instance: their address, the site they came to,
/// when, and where the answer goes.
struct Admission {
    address: IpAddr,
    site: Site,
    now: u64,
    answer: oneshot::Sender<Result<(String, Router), Refusal>>,
}

fn router(instance: &Instance, site: Site) -> Router {
    match site {
        Site::Panel => instance.panel.clone(),
        Site::Portal => instance.portal.clone(),
    }
}

struct Demo {
    settings: Settings,
    /// The running instances by id. Every request reads them without
    /// waiting; a change replaces the map whole.
    visits: SwapCell<HashMap<String, Arc<Visit>>>,
    /// Where admissions queue for the one task that starts instances, one at
    /// a time, so each admission sees the memory the one before it took.
    admissions: mpsc::UnboundedSender<Admission>,
}

impl Demo {
    /// The demo, and the queue its admitting task takes admissions from.
    fn new(settings: Settings) -> (Demo, mpsc::UnboundedReceiver<Admission>) {
        let (admissions, queue) = mpsc::unbounded_channel();
        let demo = Demo {
            settings,
            visits: SwapCell::default(),
            admissions,
        };
        (demo, queue)
    }

    /// The router of `site` in the instance `id` names, marked used at
    /// `now`; none when no such instance runs.
    fn touch(&self, id: &str, site: Site, now: u64) -> Option<Router> {
        let visits = self.visits.load();
        let visit = visits.get(id)?;
        let last = visit.last.load(Ordering::Relaxed);
        if expired(visit.started, last, now, &self.settings.limits) {
            return None;
        }
        visit.last.fetch_max(now, Ordering::Relaxed);
        Some(router(&visit.instance, site))
    }

    /// The bytes still free for instances, with `running` of them.
    fn room(&self, running: usize) -> Result<u64, String> {
        match self.settings.budget {
            Budget::Fixed(total) => {
                let running = u64::try_from(running)
                    .map_err(|error| format!("{running} instances cannot be counted: {error}"))?;
                Ok(total.saturating_sub(running.saturating_mul(self.settings.need)))
            }
            Budget::Measured { reserve } => room(reserve),
        }
    }

    /// Starts an instance for a visitor at `address`, at `now`, when one more
    /// fits; its id and the router of `site`. Admissions start on the
    /// admitting task, one at a time in the order they come.
    async fn admit(
        &self,
        address: IpAddr,
        site: Site,
        now: u64,
    ) -> Result<(String, Router), Refusal> {
        let (answer, answered) = oneshot::channel();
        let admission = Admission {
            address,
            site,
            now,
            answer,
        };
        self.admissions.send(admission).map_err(|unsent| {
            Refusal::Failed(format!("the admitting task has stopped: {unsent}"))
        })?;
        answered
            .await
            .map_err(|gone| Refusal::Failed(format!("the admitting task stopped: {gone}")))?
    }

    /// Starts an instance for one admission, on the admitting task, when one
    /// more fits.
    async fn start(
        &self,
        address: IpAddr,
        site: Site,
        now: u64,
    ) -> Result<(String, Router), Refusal> {
        let (from_address, running) = {
            let visits = self.visits.load();
            let from_address = visits
                .values()
                .filter(|visit| visit.address == address)
                .count();
            (from_address, visits.len())
        };
        if from_address >= self.settings.limits.per_address {
            return Err(Refusal::Address);
        }
        if self.room(running).map_err(Refusal::Failed)? < self.settings.need {
            return Err(Refusal::Full);
        }
        let reach = Reach::Public {
            panel: self.settings.panel.clone(),
            portal: self.settings.portal.clone(),
        };
        let instance = tokio::task::spawn_blocking(move || dev::instance(&reach))
            .await
            .map_err(|error| Refusal::Failed(format!("an instance could not start: {error}")))?
            .map_err(Refusal::Failed)?;
        let id = HEXLOWER.encode(&crate::secret::random_bytes::<16>().map_err(Refusal::Failed)?);
        let routed = router(&instance, site);
        let visit = Arc::new(Visit {
            instance,
            address,
            started: now,
            last: AtomicU64::new(now),
        });
        self.visits.rcu(|visits| {
            let mut visits = visits.clone();
            visits.insert(id.clone(), Arc::clone(&visit));
            visits
        });
        println!(
            "demo-server: an instance for {address}, {} running",
            self.visits.load().len()
        );
        Ok((id, routed))
    }

    /// Ends the instances unused or kept for longer than their limits.
    fn reap(&self, now: u64) {
        let ended: Vec<String> = self
            .visits
            .load()
            .iter()
            .filter(|(_id, visit)| {
                let last = visit.last.load(Ordering::Relaxed);
                expired(visit.started, last, now, &self.settings.limits)
            })
            .map(|(id, _visit)| id.clone())
            .collect();
        if ended.is_empty() {
            return;
        }
        let replaced = self.visits.rcu(|visits| {
            let mut visits = visits.clone();
            for id in &ended {
                visits.remove(id);
            }
            visits
        });
        drop(replaced);
        println!(
            "demo-server: {} ended, {} running",
            ended.len(),
            self.visits.load().len()
        );
    }

    /// Ends every instance.
    fn end_all(&self) {
        let ended = self.visits.swap(Arc::new(HashMap::new()));
        println!("demo-server: {} ended as it stops", ended.len());
    }
}

/// Starts instances for the admissions `queue` brings, one at a time in the
/// order they come, for as long as the demo runs.
async fn admit_in_turn(demo: Arc<Demo>, mut queue: mpsc::UnboundedReceiver<Admission>) {
    while let Some(admission) = queue.recv().await {
        let admitted = demo
            .start(admission.address, admission.site, admission.now)
            .await;
        if let Err(unanswered) = admission.answer.send(admitted) {
            println!("demo-server: a visitor left before their instance started");
            drop(unanswered);
        }
    }
}

/// `request` served by `router` as from the loopback, which an instance's
/// trusted networks include.
async fn call(router: Router, request: Request<Body>) -> Response<Body> {
    let peer = Peer(IpAddr::V4(Ipv4Addr::LOCALHOST));
    match TowerToHyperService::new(router.layer(Extension(peer)))
        .call(request)
        .await
    {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

/// Whether the request is a browser's for a page, the one kind that starts
/// an instance.
fn wants_page(request: &Request<Body>) -> bool {
    request.method() == Method::GET
        && request
            .headers()
            .get_all(header::ACCEPT)
            .iter()
            .any(|accept| {
                accept
                    .as_bytes()
                    .windows(b"text/html".len())
                    .any(|window| window == b"text/html")
            })
}

/// The response to `request`, which came to `site` from `peer`.
async fn handle(
    demo: Arc<Demo>,
    site: Site,
    peer: IpAddr,
    request: Request<Body>,
) -> Response<Body> {
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return page(StatusCode::INTERNAL_SERVER_ERROR, "Demo", &error),
    };
    if let Some(routed) = cookie_id(request.headers()).and_then(|id| demo.touch(&id, site, now)) {
        return call(routed, request).await;
    }
    if request.uri().path() == "/robots.txt" {
        let mut response = Response::new(Body::from("User-agent: *\nDisallow: /\n"));
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        return response;
    }
    if !wants_page(&request) {
        return match request.method() == Method::POST {
            true => {
                let mut response = Response::new(Body::empty());
                *response.status_mut() = StatusCode::SEE_OTHER;
                response
                    .headers_mut()
                    .insert(header::LOCATION, HeaderValue::from_static("/"));
                response
            }
            false => page(
                StatusCode::NOT_FOUND,
                "Not found",
                "This demo has no such page; open the demo's address in a browser.",
            ),
        };
    }
    let address = visitor(&demo.settings.proxies, peer, request.headers());
    match demo.admit(address, site, now).await {
        Ok((id, routed)) => {
            let cookie = match set_cookie(
                &id,
                &demo.settings.cookie_domain,
                demo.settings.limits.lifetime,
            ) {
                Ok(cookie) => cookie,
                Err(error) => return page(StatusCode::INTERNAL_SERVER_ERROR, "Demo", &error),
            };
            let mut response = call(routed, request).await;
            response.headers_mut().append(header::SET_COOKIE, cookie);
            response
        }
        Err(Refusal::Full) => {
            let mut response = page(
                StatusCode::SERVICE_UNAVAILABLE,
                "The demo is full",
                "The demo is full; try again in a few minutes.",
            );
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("120"));
            response
        }
        Err(Refusal::Address) => page(
            StatusCode::TOO_MANY_REQUESTS,
            "Your demos are open",
            &format!(
                "Your address has {} demos open already. Go back to one of them, or try again \
                 when one ends.",
                demo.settings.limits.per_address
            ),
        ),
        Err(Refusal::Failed(error)) => {
            eprintln!("ocpanel demo-server: {error}");
            page(
                StatusCode::SERVICE_UNAVAILABLE,
                "The demo could not start",
                "The demo could not start one for you; try again in a few minutes.",
            )
        }
    }
}

/// Serves the connections `listener` takes for `site`.
async fn accept(demo: Arc<Demo>, listener: TcpListener, site: Site) {
    loop {
        let (stream, address) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                eprintln!("ocpanel demo-server: a connection could not be accepted: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let peer = server::canonical(address.ip());
        let demo = Arc::clone(&demo);
        let service = service_fn(move |request: Request<Incoming>| {
            let demo = Arc::clone(&demo);
            async move { Ok::<_, Infallible>(handle(demo, site, peer, request.map(Body::new)).await) }
        });
        tokio::spawn(async move {
            if let Err(error) = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                eprintln!("ocpanel demo-server: a connection failed: {error}");
            }
        });
    }
}

/// Acts on the items the instances' pages tell every worker, such as a
/// portal sign-out that ends that session's terminals. A follower that
/// cannot start leaves those to the terminals' own checks.
async fn follow_items() {
    if let Err(error) = crate::fanout::follow(crate::app::act_on).await {
        eprintln!("ocpanel demo-server: sign-outs reach terminals at their next check: {error}");
    }
    std::future::pending::<()>().await;
}

/// Ends the instances past their limits, once a minute.
async fn reaper(demo: Arc<Demo>) {
    let mut beat = tokio::time::interval(Duration::from_secs(60));
    loop {
        beat.tick().await;
        match clock::now() {
            Ok(now) => demo.reap(now),
            Err(error) => eprintln!("ocpanel demo-server: {error}"),
        }
    }
}

async fn interrupted() {
    match tokio::signal::ctrl_c().await {
        Ok(()) => println!("demo-server: stopping on Ctrl+C"),
        Err(error) => {
            eprintln!("ocpanel demo-server: Ctrl+C cannot be caught: {error}");
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(unix)]
async fn terminated() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => match terminate.recv().await {
            Some(()) => println!("demo-server: stopping, as SIGTERM asked"),
            None => println!("demo-server: stopping"),
        },
        Err(error) => {
            eprintln!("ocpanel demo-server: SIGTERM cannot be caught: {error}");
            std::future::pending::<()>().await;
        }
    }
}

pub fn run() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel demo-server: {error}");
            ExitCode::FAILURE
        }
    }
}

fn serve() -> Result<(), String> {
    let settings = Settings::from_env(&|name: &str| std::env::var_os(name))?;
    dev::set_image_version()?;
    DEMO_SIGN_IN.get_or_init(|| DemoSignIn {
        admin: DEMO_ADMIN,
        vpn_user: DEMO_VPN_USER,
    });
    let (panel_listen, portal_listen) = (settings.panel_listen, settings.portal_listen);
    println!(
        "demo-server: the panel for https://{} on {panel_listen}, the portal for https://{} on \
         {portal_listen}",
        settings.panel, settings.portal
    );
    let (demo, admissions) = Demo::new(settings);
    let demo = Arc::new(demo);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("the runtime could not start: {error}"))?;
    let serving = Arc::clone(&demo);
    let stopped = runtime.block_on(async move {
        let panel = TcpListener::bind(panel_listen)
            .await
            .map_err(|error| format!("{panel_listen} could not be bound: {error}"))?;
        let portal = TcpListener::bind(portal_listen)
            .await
            .map_err(|error| format!("{portal_listen} could not be bound: {error}"))?;
        let mut tasks = JoinSet::new();
        tasks.spawn(admit_in_turn(Arc::clone(&serving), admissions));
        tasks.spawn(follow_items());
        tasks.spawn(accept(Arc::clone(&serving), panel, Site::Panel));
        tasks.spawn(accept(Arc::clone(&serving), portal, Site::Portal));
        tasks.spawn(reaper(serving));
        tasks.spawn(interrupted());
        #[cfg(unix)]
        tasks.spawn(terminated());
        match tasks.join_next().await {
            Some(Ok(())) | None => Ok(()),
            Some(Err(error)) => Err(format!("a task stopped: {error}")),
        }
    });
    demo.end_all();
    stopped
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_796_000_000;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + use<> {
        let pairs: Vec<(String, OsString)> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), OsString::from(*value)))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(known, _value)| known == name)
                .map(|(_name, value)| value.clone())
        }
    }

    /// The settings `pairs` give, over the demo's two names.
    fn settings(pairs: &[(&str, &str)]) -> Result<Settings, String> {
        let mut all = pairs.to_vec();
        all.extend_from_slice(&[
            ("DEMO_PANEL_HOST", "demo.example.com"),
            ("DEMO_PORTAL_HOST", "portal.demo.example.com"),
        ]);
        Settings::from_env(&env(&all))
    }

    #[test]
    fn the_settings_default_to_the_owner_s_limits() {
        let settings = settings(&[]).unwrap();
        assert_eq!(settings.cookie_domain, "demo.example.com");
        assert_eq!(settings.panel_listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(settings.portal_listen, "0.0.0.0:8081".parse().unwrap());
        assert_eq!(settings.budget, Budget::Measured { reserve: 512 * MIB });
        assert_eq!(settings.need, 25 * MIB);
        assert_eq!(
            settings.limits,
            Limits {
                idle: 30 * 60,
                lifetime: 4 * 3600,
                per_address: 2
            }
        );
    }

    #[test]
    fn the_cookie_domain_must_cover_both_names() {
        let error = settings(&[("DEMO_PORTAL_HOST", "portal.example.org")]).unwrap_err();
        assert!(
            error
                .starts_with("DEMO_COOKIE_DOMAIN (demo.example.com) must cover portal.example.org"),
            "{error}"
        );
        let wide = settings(&[("DEMO_COOKIE_DOMAIN", "example.com")]).unwrap();
        assert_eq!(wide.cookie_domain, "example.com");
        assert!(settings(&[("DEMO_PANEL_HOST", "192.0.2.4")]).is_err());
        assert!(Settings::from_env(&env(&[("DEMO_PANEL_HOST", "demo.example.com")])).is_err());
        assert!(settings(&[("DEMO_IDLE_MINUTES", "0")]).is_err());
        assert_eq!(
            settings(&[("DEMO_MEMORY_MB", "100")]).unwrap().budget,
            Budget::Fixed(100 * MIB)
        );
    }

    #[test]
    fn memory_comes_from_cgroup_v2_or_meminfo() {
        assert_eq!(cgroup_limit("max\n").unwrap(), None);
        assert_eq!(cgroup_limit("536870912\n").unwrap(), Some(536_870_912));
        assert!(cgroup_limit("lots").is_err());
        let meminfo = "MemTotal:       16314276 kB\nMemFree:         1310652 kB\nMemAvailable:    9411200 kB\n";
        assert_eq!(mem_available(meminfo).unwrap(), 9_411_200 * 1024);
        assert!(mem_available("MemTotal: 1 kB\n").is_err());
    }

    #[test]
    fn an_instance_ends_after_its_idle_time_or_its_lifetime() {
        let limits = Limits {
            idle: 1800,
            lifetime: 14_400,
            per_address: 2,
        };
        assert!(!expired(NOW, NOW + 1799, NOW + 1800, &limits));
        assert!(expired(NOW, NOW, NOW + 1800, &limits));
        assert!(!expired(NOW, NOW + 14_000, NOW + 14_399, &limits));
        assert!(expired(NOW, NOW + 14_399, NOW + 14_400, &limits));
    }

    #[test]
    fn the_cookie_names_an_instance_only_with_a_whole_id() {
        let mut headers = HeaderMap::new();
        let id = "0123456789abcdef0123456789abcdef";
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("other=1; {COOKIE}={id}; more=2")).unwrap(),
        );
        assert_eq!(cookie_id(&headers).as_deref(), Some(id));
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("ocpanel_demo=0123"),
        );
        assert_eq!(cookie_id(&headers), None);
        headers.insert(header::COOKIE, HeaderValue::from_static("ocpanel_demox=1"));
        assert_eq!(cookie_id(&headers), None);
        assert_eq!(cookie_id(&HeaderMap::new()), None);
    }

    #[test]
    fn the_visitor_is_the_proxy_s_last_forwarded_address() {
        let proxies = vec![Network::parse("172.20.0.0/16").unwrap()];
        let proxy: IpAddr = "172.20.0.5".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.7, 203.0.113.9"),
        );
        assert_eq!(
            visitor(&proxies, proxy, &headers),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        let stranger: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(visitor(&proxies, stranger, &headers), stranger);
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("not an address"),
        );
        assert_eq!(visitor(&proxies, proxy, &headers), proxy);
        assert_eq!(visitor(&proxies, proxy, &HeaderMap::new()), proxy);
    }

    /// A browser's request to the panel at `path`, with `cookie`, as the
    /// proxy forwards it for `address`.
    fn request(path: &str, cookie: Option<&str>, address: &str) -> Request<Body> {
        let mut request = Request::builder()
            .uri(path)
            .header(header::HOST, "demo.example.com")
            .header(header::ACCEPT, "text/html,application/xhtml+xml")
            .header("x-forwarded-for", address);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, format!("{COOKIE}={cookie}"));
        }
        request.body(Body::empty()).unwrap()
    }

    /// The instance id a response's demo cookie names.
    fn given_id(response: &Response<Body>) -> String {
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            cookie.ends_with(
                "; Domain=demo.example.com; Path=/; Max-Age=14400; Secure; HttpOnly; SameSite=Lax"
            ),
            "{cookie}"
        );
        cookie
            .strip_prefix("ocpanel_demo=")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn each_visitor_gets_an_instance_while_memory_and_their_address_allow() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut settings = settings(&[("DEMO_PROXY", "127.0.0.0/8")]).unwrap();
            settings.budget = Budget::Fixed(2 * settings.need);
            settings.limits.per_address = 1;
            let demo = started(settings);
            let proxy: IpAddr = "127.0.0.1".parse().unwrap();
            let first = handle(
                Arc::clone(&demo),
                Site::Panel,
                proxy,
                request("/", None, "203.0.113.9"),
            )
            .await;
            assert_eq!(first.status(), StatusCode::SEE_OTHER);
            let id = given_id(&first);
            let login = handle(
                Arc::clone(&demo),
                Site::Panel,
                proxy,
                request("/login", Some(&id), "203.0.113.9"),
            )
            .await;
            assert_eq!(login.status(), StatusCode::OK);
            assert!(login.headers().get(header::SET_COOKIE).is_none());
            let same_address = handle(
                Arc::clone(&demo),
                Site::Panel,
                proxy,
                request("/", None, "203.0.113.9"),
            )
            .await;
            assert_eq!(same_address.status(), StatusCode::TOO_MANY_REQUESTS);
            let second = handle(
                Arc::clone(&demo),
                Site::Panel,
                proxy,
                request("/", None, "198.51.100.7"),
            )
            .await;
            assert_eq!(second.status(), StatusCode::SEE_OTHER);
            let full = handle(
                Arc::clone(&demo),
                Site::Panel,
                proxy,
                request("/", None, "192.0.2.44"),
            )
            .await;
            assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(demo.visits.load().len(), 2);
            demo.reap(clock::now().unwrap() + 30 * 60);
            assert!(demo.visits.load().is_empty());
            let ended = handle(
                Arc::clone(&demo),
                Site::Panel,
                proxy,
                request("/login", Some(&id), "203.0.113.9"),
            )
            .await;
            assert_eq!(ended.status(), StatusCode::OK);
            assert_ne!(given_id(&ended), id);
        });
    }

    #[test]
    fn only_a_browser_s_page_request_starts_an_instance() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let demo = started(settings(&[("DEMO_MEMORY_MB", "100")]).unwrap());
            let peer: IpAddr = "203.0.113.9".parse().unwrap();
            let asset = Request::builder()
                .uri("/assets/app.css")
                .header(header::HOST, "demo.example.com")
                .body(Body::empty())
                .unwrap();
            let served = handle(Arc::clone(&demo), Site::Panel, peer, asset).await;
            assert_eq!(served.status(), StatusCode::NOT_FOUND);
            let form = Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::HOST, "demo.example.com")
                .body(Body::empty())
                .unwrap();
            let served = handle(Arc::clone(&demo), Site::Panel, peer, form).await;
            assert_eq!(served.status(), StatusCode::SEE_OTHER);
            let robots = Request::builder()
                .uri("/robots.txt")
                .body(Body::empty())
                .unwrap();
            let served = handle(Arc::clone(&demo), Site::Panel, peer, robots).await;
            assert_eq!(served.status(), StatusCode::OK);
            assert!(demo.visits.load().is_empty());
        });
    }

    /// The demo with `settings`, its admitting task running on the current
    /// runtime.
    fn started(settings: Settings) -> Arc<Demo> {
        let (demo, admissions) = Demo::new(settings);
        let demo = Arc::new(demo);
        tokio::spawn(admit_in_turn(Arc::clone(&demo), admissions));
        demo
    }
}
