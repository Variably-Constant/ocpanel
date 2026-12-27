//! `ocpanel web <socket>`, the unprivileged side of the panel. The helper
//! starts it as the panel's own account with an empty environment and writes
//! the launch message to its standard input. It refuses to run as root,
//! cannot gain privileges, and ends when the helper does. It reads the launch
//! message, checks the helper with a ping, and serves HTTPS on the panel's
//! port, and plain HTTP on the metrics port when METRICS_PORT names one, on
//! one worker per core: each a thread with a single-threaded runtime of its
//! own, its own connections to the helper and its own socket on every port,
//! sharing what they serve with through SubEtha. On SIGHUP it requests the
//! launch message from the helper again and every worker serves with its
//! certificates, allowed networks and metrics port from then on.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use nix::sys::prctl;
use nix::sys::signal::{SigSet, Signal};
use nix::unistd::{Pid, geteuid, getppid, getuid};
use rustls::ServerConfig;
use subetha_core::SwapCellOption;
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::{JoinHandle, JoinSet};

use crate::app::{self, App};
use crate::assets::Assets;
use crate::client::{self, Helper, PendingReply};
use crate::config;
use crate::console::{self, log_error, log_warn};
use crate::launch::{Launch, PortalLaunch, ViewsLaunch};
use crate::net::Network;
use crate::protocol::{AccessPlace, Request, Response};
use crate::server::{self, Live, Pages, Serving, Slots};
use crate::tls;

pub fn run(socket: &Path) -> ExitCode {
    match serve(socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log_error!("web", "{error}");
            ExitCode::FAILURE
        }
    }
}

fn serve(socket: &Path) -> Result<(), String> {
    // SIGHUP waits until the reload takes it, so one the helper sends
    // before then is neither lost nor the end of the process.
    let mut hangup = SigSet::empty();
    hangup.add(Signal::SIGHUP);
    hangup
        .thread_block()
        .map_err(|error| format!("SIGHUP could not be blocked for the reload: {error}"))?;
    if getuid().is_root() || geteuid().is_root() {
        return Err("the web process must not run as root".to_owned());
    }
    prctl::set_no_new_privs().map_err(|error| format!("no_new_privs could not be set: {error}"))?;
    prctl::set_pdeathsig(Signal::SIGTERM)
        .map_err(|error| format!("the parent-death signal could not be set: {error}"))?;
    if getppid() == Pid::from_raw(1) {
        return Err("the helper exited before the web process started".to_owned());
    }
    let launch = Launch::read_from(std::io::stdin().lock())?;
    tls::set_fips_approved(launch.fips_mode);
    let tls = tls::server_config(
        &launch.chain_pem,
        &launch.key_pem,
        launch.client_ca_pem.as_deref(),
    )?;
    let allowed = networks(&launch.allowed)?;
    let port = launch.port;
    let assets = Arc::new(Assets::new());
    let portal_origin = launch
        .portal
        .as_ref()
        .map(|portal| match &portal.public_url {
            Some(url) => url.clone(),
            None => app::https_origin(&portal.host, portal.port),
        });
    let apps_origin = launch
        .portal
        .as_ref()
        .map(|portal| match &portal.apps_public_url {
            Some(url) => url.clone(),
            None => app::https_origin(&portal.host, portal.apps_port),
        });
    let panel_app = App {
        helper: no_helper(),
        bulk: no_helper(),
        host: launch.host.clone(),
        other_hosts: other_hosts(None, launch.public_url.as_deref())?,
        public_origin: launch.public_url.clone(),
        site: "panel",
        scheme: "https",
        assets: Arc::clone(&assets),
        ocserv_version: launch.ocserv_version.clone(),
        image_version: launch.image_version.clone(),
        config_dir: launch.config_dir.clone(),
        instance: launch.instance.clone(),
        min_password_length: launch.min_password_length,
        portal_passkeys: false,
        portal_origin: portal_origin.clone(),
        portal_origins: Vec::new(),
        apps_origin: apps_origin.clone(),
        access: launch.access.then_some(AccessPlace::Panel),
        views: open_views(launch.views.as_ref()),
    };
    let metrics_app = App {
        helper: no_helper(),
        bulk: no_helper(),
        host: launch.host.clone(),
        other_hosts: Vec::new(),
        public_origin: None,
        site: "metrics port",
        scheme: "http",
        assets: Arc::clone(&assets),
        ocserv_version: launch.ocserv_version.clone(),
        image_version: launch.image_version.clone(),
        config_dir: launch.config_dir.clone(),
        instance: launch.instance.clone(),
        min_password_length: launch.min_password_length,
        portal_passkeys: false,
        portal_origin: None,
        portal_origins: Vec::new(),
        apps_origin: None,
        access: None,
        views: None,
    };
    let metrics = match &launch.metrics {
        None => None,
        Some(metrics) => Some(Arc::new(MetricsShared {
            port: metrics.port,
            live: server::live(plain_metrics(networks(&metrics.allowed)?)),
            slots: Slots::default(),
        })),
    };
    let portal = match &launch.portal {
        None => None,
        Some(portal) => {
            let (site_serving, apps_serving) = portal_serving(portal)?;
            let names = other_hosts(Some(&launch.host), portal.public_url.as_deref())?;
            let portal_origins = std::iter::once(&portal.host)
                .chain(&names)
                .map(|host| app::https_origin(host, portal.port))
                .chain(portal.public_url.clone())
                .collect();
            let app = App {
                helper: no_helper(),
                bulk: no_helper(),
                host: portal.host.clone(),
                other_hosts: names,
                public_origin: portal.public_url.clone(),
                site: "portal",
                scheme: "https",
                assets,
                ocserv_version: launch.ocserv_version.clone(),
                image_version: launch.image_version.clone(),
                config_dir: launch.config_dir.clone(),
                instance: launch.instance.clone(),
                min_password_length: launch.min_password_length,
                portal_passkeys: portal.passkeys,
                portal_origin,
                portal_origins,
                apps_origin,
                access: portal.access.then_some(AccessPlace::Portal),
                views: None,
            };
            Some(Portal {
                site: Listening {
                    port: portal.port,
                    live: server::live(site_serving),
                    slots: Slots::default(),
                    app: app.clone(),
                },
                apps: Listening {
                    port: portal.apps_port,
                    live: server::live(apps_serving),
                    slots: Slots::default(),
                    app: App {
                        other_hosts: other_hosts(
                            Some(&launch.host),
                            portal.apps_public_url.as_deref(),
                        )?,
                        public_origin: portal.apps_public_url.clone(),
                        site: "web apps port",
                        ..app
                    },
                },
            })
        }
    };
    drop(launch);
    let shared = Arc::new(Shared {
        socket: socket.to_owned(),
        panel: Listening {
            port,
            live: server::live(Serving {
                tls: Some(tls),
                allowed,
                tunnels: Vec::new(),
            }),
            slots: Slots::default(),
            app: panel_app,
        },
        portal,
        metrics_app,
        metrics: SwapCellOption::new(metrics),
    });
    let (failed, failures) = tokio::sync::mpsc::unbounded_channel::<String>();
    for index in 1..worker_count() {
        let shared = Arc::clone(&shared);
        let failed = failed.clone();
        std::thread::Builder::new()
            .name(format!("web-{index}"))
            .spawn(move || {
                let failure = match work(&shared, index, None) {
                    Ok(()) => format!("web worker {index} stopped"),
                    Err(error) => format!("web worker {index}: {error}"),
                };
                if let Err(unheard) = failed.send(failure) {
                    drop(unheard);
                }
            })
            .map_err(|error| format!("web worker {index} could not start: {error}"))?;
    }
    drop(failed);
    work(&shared, 0, Some(failures))
}

/// The names requests may use for a site beside its own host: `another`, and
/// the host of its public address.
fn other_hosts(another: Option<&str>, public_url: Option<&str>) -> Result<Vec<String>, String> {
    let public = public_url
        .map(|url| config::parse_origin(url).map(|(_origin, host)| host.authority()))
        .transpose()?;
    Ok(another
        .map(str::to_owned)
        .into_iter()
        .chain(public)
        .collect())
}

/// A port the workers each accept on: its number, what it serves with, its
/// connections counted across the workers, and its pages before a worker
/// gives them its helper connections.
struct Listening {
    port: u16,
    live: Live,
    slots: Slots,
    app: App,
}

/// The VPN user portal's port, and the port its web apps are served on to the
/// same networks.
struct Portal {
    site: Listening,
    apps: Listening,
}

/// The TLS settings of the web apps' port. A certificate that cannot be used
/// is reported and left out.
fn apps_tls(portal: &PortalLaunch) -> Result<Arc<ServerConfig>, String> {
    let (config, problems) = tls::server_config_by_name(
        &portal.chain_pem,
        &portal.key_pem,
        &portal.apps_certificates,
    )?;
    for problem in problems {
        log_warn!(
            "web",
            "a certificate for the web apps' host names is not used: {problem}"
        );
    }
    Ok(config)
}

/// What the portal's port and its web apps' port serve with. The VPN's own
/// networks get the page that finds out a user's device, on the portal's
/// port, whatever networks the portal is open to.
fn portal_serving(portal: &PortalLaunch) -> Result<(Serving, Serving), String> {
    let site = Serving {
        tls: Some(tls::server_config(
            &portal.chain_pem,
            &portal.key_pem,
            None,
        )?),
        allowed: portal_networks(&portal.allowed)?,
        tunnels: networks(&portal.tunnels)?,
    };
    let apps = Serving {
        tls: Some(apps_tls(portal)?),
        allowed: portal_networks(&portal.allowed)?,
        tunnels: Vec::new(),
    };
    Ok((site, apps))
}

/// What the plain metrics port serves with to `allowed`.
fn plain_metrics(allowed: Vec<Network>) -> Serving {
    Serving {
        tls: None,
        allowed,
        tunnels: Vec::new(),
    }
}

/// The plain metrics port as the launch message names it now.
struct MetricsShared {
    port: u16,
    live: Live,
    slots: Slots,
}

/// What every worker serves, made once from the launch message.
struct Shared {
    socket: PathBuf,
    panel: Listening,
    portal: Option<Portal>,
    /// The metrics port's pages before a worker gives them its helper
    /// connection.
    metrics_app: App,
    /// The metrics port to serve, which a reload changes and tells every
    /// worker to follow.
    metrics: SwapCellOption<MetricsShared>,
}

/// One worker per core this process may run on.
fn worker_count() -> usize {
    match std::thread::available_parallelism() {
        Ok(count) => count.get(),
        Err(error) => {
            log_warn!(
                "web",
                "the cores could not be counted, so one worker serves: {error}"
            );
            1
        }
    }
}

/// The helper a page has until its worker gives it a connection of its
/// own.
fn no_helper() -> Helper {
    Helper::new(|_request| -> PendingReply {
        Box::pin(async {
            Err::<Response, String>("this page has no helper connection yet".to_owned())
        })
    })
}

/// Runs worker `index` on this thread, with a runtime of its own: its own
/// connections to the helper, its sockets on every port, and its follower of
/// what the other workers tell it. Worker 0 also checks the helper, says
/// what is served, sends the portal's back-channel logouts, reloads on
/// SIGHUP, and ends when another worker reports in `failures` that it
/// stopped.
fn work(
    shared: &Arc<Shared>,
    index: usize,
    failures: Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("the runtime could not start: {error}"))?;
    runtime.block_on(async move {
        let first = index == 0;
        let helper = client::over_socket(shared.socket.clone());
        let bulk = client::bulk_over_socket(shared.socket.clone());
        if first {
            match helper.call(Request::Ping).await? {
                Response::Pong { version } => say(&format!(
                    "web process running as uid {}, connected to helper {version}",
                    getuid()
                ))?,
                other => return Err(format!("the helper replied to a ping with {other:?}")),
            }
        }
        let mut servers: JoinSet<Result<(), String>> = JoinSet::new();
        let panel = App {
            helper: helper.clone(),
            bulk,
            ..shared.panel.app.clone()
        };
        listen(&mut servers, &shared.panel, only(app::router(panel)))?;
        if first {
            say(&format!("serving https on port {}", shared.panel.port))?;
        }
        if let Some(portal) = &shared.portal {
            let site = App {
                helper: helper.clone(),
                bulk: helper.clone(),
                ..portal.site.app.clone()
            };
            let apps = App {
                helper: helper.clone(),
                bulk: helper.clone(),
                ..portal.apps.app.clone()
            };
            let pages = Pages {
                app: app::portal_router(site.clone()),
                inside: Some(app::inside_router(site.clone())),
            };
            listen(&mut servers, &portal.site, pages)?;
            listen(&mut servers, &portal.apps, only(app::apps_router(apps)))?;
            if first {
                say(&format!(
                    "serving the VPN user portal on port {}",
                    portal.site.port
                ))?;
                say(&format!(
                    "serving the portal's web apps on port {}",
                    portal.apps.port
                ))?;
                tokio::spawn(app::backchannel::run(site));
            }
        }
        let mut metrics = MetricsPort {
            app: App {
                helper: helper.clone(),
                bulk: helper.clone(),
                ..shared.metrics_app.clone()
            },
            open: None,
            speaks: first,
        };
        metrics.follow(&shared.metrics)?;
        let following = Arc::clone(shared);
        servers.spawn(async move {
            crate::fanout::follow(move |item| match item {
                crate::fanout::Item::MetricsMoved => {
                    if let Err(error) = metrics.follow(&following.metrics) {
                        log_warn!(
                            "web",
                            "the metrics port could not follow the settings: {error}"
                        );
                    }
                }
                other => app::act_on(other),
            })
            .await?;
            Err("the worker's follower stopped".to_owned())
        });
        if let Some(mut failures) = failures {
            let mut hangups = signal(SignalKind::hangup())
                .map_err(|error| format!("SIGHUP could not be taken for the reload: {error}"))?;
            let mut hangup = SigSet::empty();
            hangup.add(Signal::SIGHUP);
            hangup.thread_unblock().map_err(|error| {
                format!("SIGHUP could not be let through to the reload: {error}")
            })?;
            let reloading = Arc::clone(shared);
            tokio::spawn(async move {
                while hangups.recv().await.is_some() {
                    reload(&helper, &reloading).await;
                }
            });
            servers.spawn(async move {
                match failures.recv().await {
                    Some(failure) => Err(failure),
                    None => std::future::pending().await,
                }
            });
        }
        match servers.join_next().await {
            Some(Ok(ended)) => ended,
            Some(Err(error)) => Err(format!("a server stopped: {error}")),
            None => Err("no server was started".to_owned()),
        }
    })
}

/// The pages of a port that has none for the VPN's own networks.
fn only(app: axum::Router) -> Pages {
    Pages { app, inside: None }
}

/// Binds this worker's socket for `port` and serves `pages` on it.
fn listen(
    servers: &mut JoinSet<Result<(), String>>,
    port: &Listening,
    pages: Pages,
) -> Result<(), String> {
    let listener = server::bind(port.port)?;
    let live = Arc::clone(&port.live);
    let slots = port.slots.clone();
    let number = port.port;
    servers.spawn(async move {
        server::serve(listener, live, slots, pages).await;
        Err(format!("port {number} stopped serving"))
    });
    Ok(())
}

/// The plain metrics port as this worker serves it now, which a reload
/// opens, moves or closes in every worker.
struct MetricsPort {
    app: App,
    open: Option<OpenMetrics>,
    /// Whether this worker says what it serves, as worker 0 does.
    speaks: bool,
}

/// An open metrics port: what it serves, and the task of this worker's
/// socket on it.
struct OpenMetrics {
    shared: Arc<MetricsShared>,
    task: JoinHandle<()>,
}

impl MetricsPort {
    /// Serves the metrics port in `wanted`, when there is one: on the
    /// socket open now when that serves it, and otherwise on a newly bound
    /// one in its place; closes the port when there is none.
    fn follow(&mut self, wanted: &SwapCellOption<MetricsShared>) -> Result<(), String> {
        let Some(wanted) = wanted.load_full() else {
            return self.close();
        };
        if let Some(open) = &self.open
            && Arc::ptr_eq(&open.shared, &wanted)
        {
            return Ok(());
        }
        self.close()?;
        let listener = server::bind(wanted.port)?;
        let live = Arc::clone(&wanted.live);
        let slots = wanted.slots.clone();
        let pages = only(app::metrics_router(self.app.clone()));
        let task = tokio::spawn(server::serve(listener, live, slots, pages));
        let port = wanted.port;
        self.open = Some(OpenMetrics {
            shared: wanted,
            task,
        });
        match self.speaks {
            true => say(&format!("serving the metrics in plain http on port {port}")),
            false => Ok(()),
        }
    }

    /// Stops serving the metrics, when this worker serves them.
    fn close(&mut self) -> Result<(), String> {
        match self.open.take() {
            Some(open) => {
                open.task.abort();
                match self.speaks {
                    true => say(&format!("closed the metrics port {}", open.shared.port)),
                    false => Ok(()),
                }
            }
            None => Ok(()),
        }
    }
}

/// Has every worker serve the metrics as `wanted` names them, a port and
/// its networks, or not at all: on the port served now when it is the same
/// one, its networks replaced, and otherwise on a new one each worker binds
/// when told.
fn move_metrics(shared: &Shared, wanted: Option<(u16, Vec<Network>)>) -> Result<(), String> {
    match (shared.metrics.load_full(), wanted) {
        (Some(open), Some((port, allowed))) if open.port == port => {
            server::replace(&open.live, plain_metrics(allowed));
            Ok(())
        }
        (None, None) => Ok(()),
        (_served, wanted) => {
            shared.metrics.store(wanted.map(|(port, allowed)| {
                Arc::new(MetricsShared {
                    port,
                    live: server::live(plain_metrics(allowed)),
                    slots: Slots::default(),
                })
            }));
            crate::fanout::publish(crate::fanout::Item::MetricsMoved)
        }
    }
}

/// Requests the launch message as it is now from the helper and has every
/// worker serve with it: the certificates and allowed networks of the panel,
/// of the portal and of the web apps' port, and the metrics port, opened,
/// moved or closed. A part that cannot follow is reported and keeps what it
/// had.
async fn reload(helper: &Helper, shared: &Shared) {
    let launch = match helper.call(Request::Launch).await {
        Ok(Response::Launch { launch }) => launch,
        Ok(other) => {
            log_warn!(
                "web",
                "the helper replied to a launch request with {other:?}"
            );
            return;
        }
        Err(error) => {
            log_warn!("web", "the launch message could not be read again: {error}");
            return;
        }
    };
    tls::set_fips_approved(launch.fips_mode);
    let served = tls::server_config(
        &launch.chain_pem,
        &launch.key_pem,
        launch.client_ca_pem.as_deref(),
    )
    .and_then(|tls| {
        let allowed = networks(&launch.allowed)?;
        server::replace(
            &shared.panel.live,
            Serving {
                tls: Some(tls),
                allowed,
                tunnels: Vec::new(),
            },
        );
        Ok(())
    });
    if let Err(error) = served {
        log_warn!(
            "web",
            "the panel keeps its certificate and networks: {error}"
        );
    }
    if let (Some(portal), Some(launched)) = (&shared.portal, &launch.portal) {
        match portal_serving(launched) {
            Ok((site, apps)) => {
                server::replace(&portal.site.live, site);
                server::replace(&portal.apps.live, apps);
            }
            Err(error) => log_warn!(
                "web",
                "the user portal keeps its certificate and networks: {error}"
            ),
        }
    }
    let followed = match &launch.metrics {
        Some(launched) => match networks(&launched.allowed) {
            Ok(allowed) => move_metrics(shared, Some((launched.port, allowed))),
            Err(error) => Err(error),
        },
        None => move_metrics(shared, None),
    };
    if let Err(error) = followed {
        log_warn!(
            "web",
            "the metrics port could not follow the settings: {error}"
        );
    }
}

/// The views the launch message names, mapped read-only; none when it names
/// none or they cannot be mapped, and the polls go to the helper.
fn open_views(views: Option<&ViewsLaunch>) -> Option<Arc<crate::views::Reader>> {
    let views = views?;
    match crate::views::Reader::open(Path::new(&views.dir), views.history) {
        Ok(reader) => Some(Arc::new(reader)),
        Err(error) => {
            log_warn!(
                "web",
                "the polls go to the helper, since the shared views cannot be mapped: {error}"
            );
            None
        }
    }
}

/// The networks a launch message lists as CIDR text.
fn networks(listed: &[String]) -> Result<Vec<Network>, String> {
    listed.iter().map(|text| Network::parse(text)).collect()
}

/// The networks PANEL_PORTAL_NETWORKS lets connect to the portal: every address
/// when it names none.
fn portal_networks(listed: &[String]) -> Result<Vec<Network>, String> {
    if listed.is_empty() {
        return ["0.0.0.0/0", "::/0"]
            .into_iter()
            .map(Network::parse)
            .collect();
    }
    listed.iter().map(|text| Network::parse(text)).collect()
}

/// Writes an INFO line from the panel to standard output, the container log.
fn say(line: &str) -> Result<(), String> {
    console::info("panel", line)
}
