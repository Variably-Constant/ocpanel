//! The web apps' port. A VPN user's browser opens each internal web app
//! here, apart from the portal's origin: at /apps/<name>/, or at a host name
//! of the app's own. The proxy passes a request on when the helper says the
//! browser's portal session may open the app and the firewall policy lets
//! its user connect to it. `app_headers` rewrites the headers of what passes
//! between them.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{Method, StatusCode, Uri, Version};
use axum::response::Response;
use futures_util::future::{self, Either};
use http_body_util::{LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use subetha_core::SwapCell;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::app_headers::{
    self, Inbound, Mount, cookie_sent, request_headers, response_headers, upgrade_of,
};
use super::app_open::{self, Opens};
use super::{
    APP_COOKIE, App, PORTAL_COOKIE, access_gate, apps_refusal, bad_request, confirm_page, failure,
    keep_page_policies, named_host, no_page, plain, portal_call, see_other_to,
};
use crate::app_hosts;
use crate::config::Host;
use crate::portal::SessionDigest;
use crate::protocol::{AppPass, AppPlace, OpenApp, PortalRequest, PortalResponse, Visit};
use crate::server::Peer;
use crate::webapps;

/// How long the helper's word that a sign-in may open an app lasts before
/// the proxy checks again, and how often an open WebSocket is checked; a
/// sign-out at the portal ends a session's grants at once.
const GRANT_LIFETIME: Duration = Duration::from_secs(30);

/// How many grants are kept before the expired ones are cleared out.
const MAX_GRANTS: usize = 4096;

/// How long the proxy waits on an app's name to resolve, on its connection
/// to open and on its TLS handshake to finish, each.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the proxy waits for an app to start its reply.
pub(super) const REPLY_TIMEOUT: Duration = Duration::from_secs(120);

/// The largest request body passed on to an app, in bytes: 1 GiB.
const MAX_UPLOAD: usize = 1 << 30;

/// Marks a response that comes from an app at a host name of its own, which
/// goes out without the proxy's headers.
#[derive(Debug, Clone)]
struct FromApp;

/// A browser's request for a web app.
struct Visitor {
    /// The browser's address, and the Host it named.
    peer: IpAddr,
    host: String,
    place: AppPlace,
    /// What messages call the app: its name, or its host name.
    called: String,
    mount: Mount,
    /// The page requested: what follows the app's address at its path, or the
    /// whole path and query at a host name.
    to: String,
}

/// GET /: the web apps' port has no page of its own; the portal lists the
/// apps.
pub(super) async fn home(State(app): State<App>) -> Response {
    match &app.portal_origin {
        Some(origin) => see_other_to(&format!("{origin}/")),
        None => no_page(),
    }
}

/// GET /apps/{name}: the app's address with its slash, under which the
/// app's relative links resolve.
pub(super) async fn slash(Path(name): Path<String>) -> Response {
    match webapps::is_path_name(&name) {
        true => see_other_to(&prefix(&name)),
        false => no_page(),
    }
}

/// Any request under /apps/{name}/: passed on to the app when the
/// browser's portal session may open it.
pub(super) async fn serve(
    State(app): State<App>,
    Extension(Peer(peer)): Extension<Peer>,
    request: Request,
) -> Response {
    let Some((name, rest)) = split(request.uri().path()) else {
        return no_page();
    };
    if let Err(problem) = webapps::check_name(name).and_then(|()| check_rest(rest)) {
        return bad_request(&problem);
    }
    let host = match named_host(request.headers()) {
        Ok(host) => host.to_owned(),
        Err(refused) => return *refused,
    };
    let visitor = Visitor {
        peer,
        host,
        place: AppPlace::Path {
            name: name.to_owned(),
        },
        called: name.to_owned(),
        mount: Mount::Prefix(prefix(name)),
        to: below(rest, request.uri().query()),
    };
    open(&app, visitor, request).await
}

/// A request at the host name `host`, which the Host header `named` names
/// and where an app may open: passed on to that app, which has this origin to
/// itself.
pub(super) async fn at_host(app: App, named: String, host: String, request: Request) -> Response {
    let mut response = serve_host(app, named, host, request).await;
    if response.extensions_mut().remove::<FromApp>().is_none() {
        app_headers::secure(response.headers_mut(), false);
        keep_page_policies(&mut response);
    }
    response
}

async fn serve_host(app: App, named: String, host: String, request: Request) -> Response {
    let Some(shared) = &app.apps_origin else {
        return no_page();
    };
    let origin = match app_open::origin_at(shared, &host) {
        Ok(origin) => origin,
        Err(error) => return failure(&error),
    };
    let app = App {
        public_origin: Some(origin),
        ..app
    };
    if let Some(refused) = apps_refusal(&app, &named, &request) {
        return refused;
    }
    let request = match access_gate::admitted(&app, request).await {
        Ok(request) => request,
        Err(refused) => return *refused,
    };
    if request.uri().path().starts_with(app_open::RESERVED) {
        return app_open::own_page(&app, Some(&host), request).await;
    }
    let to = match request.uri().path_and_query() {
        Some(to) if to.as_str().starts_with('/') => to.as_str().to_owned(),
        Some(_) | None => return bad_request("the request names no path"),
    };
    let Some(Peer(peer)) = request.extensions().get::<Peer>().copied() else {
        return failure("the request's address is not known");
    };
    let visitor = Visitor {
        peer,
        host: named,
        place: AppPlace::Host { host: host.clone() },
        called: host,
        mount: Mount::Root,
        to,
    };
    open(&app, visitor, request).await
}

/// The host name a Host header names, in lower case.
pub(super) fn host_name(named: &str) -> Result<String, String> {
    match Host::parse(without_port(named))? {
        Host::Name(name) => Ok(name),
        Host::Address(address) => Err(format!("{address} is an address, not a host name")),
    }
}

/// A Host header without its port.
pub(super) fn without_port(named: &str) -> &str {
    match named.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
        Some(_) | None => named,
    }
}

/// Ends every grant of the portal session `session`, at its sign-out.
pub(super) fn forget(session: &str) {
    let digest = crate::secret::digest(session);
    let known = grants()
        .load()
        .values()
        .any(|granted| granted.session == digest);
    if !known {
        return;
    }
    grants().rcu(|all| {
        let mut all = all.clone();
        all.retain(|_token, granted| granted.session != digest);
        all
    });
}

/// The prefix an app without a host name is served under: `/apps/<name>/`.
pub(super) fn prefix(name: &str) -> String {
    format!("/apps/{name}/")
}

/// An app's name and the rest of a path under its prefix, from
/// `/apps/<name>/<rest>`.
fn split(path: &str) -> Option<(&str, &str)> {
    path.strip_prefix("/apps/")?.split_once('/')
}

/// Refuses a path that would climb out of the app's base.
fn check_rest(rest: &str) -> Result<(), String> {
    match climbs(rest) {
        true => Err(format!(
            "the path {rest} steps out of the app with a . or .. segment"
        )),
        false => Ok(()),
    }
}

/// Whether a path has a `.` or `..` segment, written plainly or
/// percent-encoded, between slashes or backslashes, plain or encoded.
pub(super) fn climbs(path: &str) -> bool {
    percent_decoded(path)
        .split(['/', '\\'])
        .any(|segment| segment == "." || segment == "..")
}

/// `text` with each %XX escape turned into its byte, read as UTF-8 with
/// anything else replaced.
pub(super) fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let escaped = match (bytes[at], bytes.get(at + 1), bytes.get(at + 2)) {
            (b'%', Some(high), Some(low)) => hex_value(*high)
                .zip(hex_value(*low))
                .map(|(high, low)| (high << 4) | low),
            (_byte, _high, _low) => None,
        };
        match escaped {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The value of one hex digit.
fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _other => None,
    }
}

/// The helper's word that a sign-in may open an app, and until when the
/// proxy uses it without another check.
#[derive(Clone)]
struct Grant {
    app: OpenApp,
    until: Instant,
}

/// What one sign-in may open, by where the browser requests it, and the
/// portal session the sign-in belongs to.
#[derive(Clone)]
struct Granted {
    session: SessionDigest,
    apps: HashMap<AppPlace, Grant>,
}

/// Every sign-in's grants, by the SHA-256 of its token, so the map contains
/// no token. Every worker reads it without waiting; a change replaces it
/// whole, copying the keys and the shared grants of the other sign-ins.
fn grants() -> &'static SwapCell<HashMap<[u8; 32], Arc<Granted>>> {
    static GRANTS: OnceLock<SwapCell<HashMap<[u8; 32], Arc<Granted>>>> = OnceLock::new();
    GRANTS.get_or_init(SwapCell::default)
}

/// What the helper says of a request for an app.
enum Opened {
    App(OpenApp),
    Not(Refusal),
}

/// Why a browser cannot open an app now.
enum Refusal {
    /// The user may open it, but the server cannot connect to it, or it is
    /// closed at this time.
    Unreachable(String),
    /// It needs a passkey, a one-time code or a compliant device first.
    Confirm,
    /// The browser needs a sign-in, which the portal gives it for the app of
    /// this name.
    SignIn(String),
    /// It opens elsewhere.
    Moved(Opens),
    /// The user may not open it, or it does not exist.
    Denied,
    /// No app opens at the host name.
    NoApp,
}

impl Refusal {
    /// Why an open WebSocket ends.
    fn reason(self) -> String {
        match self {
            Refusal::Unreachable(reason) => reason,
            Refusal::Confirm => "the app needs a check in the portal".to_owned(),
            Refusal::SignIn(_) => "the portal session ended".to_owned(),
            Refusal::Moved(_) => "the app opens at another address now".to_owned(),
            Refusal::Denied => "the user may no longer open the app".to_owned(),
            Refusal::NoApp => "no app opens at this host name now".to_owned(),
        }
    }
}

/// The sign-ins a request comes with, in the order they are tried: the
/// portal's own cookie, which a browser sends to every port of the portal's
/// host, and the one from this port's own page.
fn passes(mount: &Mount, headers: &HeaderMap) -> Vec<AppPass> {
    let portal = match mount {
        Mount::Prefix(_) => cookie_sent(headers, PORTAL_COOKIE).map(AppPass::Portal),
        Mount::Root => None,
    };
    let own = cookie_sent(headers, APP_COOKIE).map(AppPass::Place);
    portal.into_iter().chain(own).collect()
}

/// Passes `request` on to the app when a sign-in it comes with may open it;
/// otherwise the response says or does what the browser needs first.
async fn open(app: &App, visitor: Visitor, request: Request) -> Response {
    let mut refusal = None;
    for pass in passes(&visitor.mount, request.headers()) {
        match opened(app, &visitor.place, &pass).await {
            Ok(Opened::App(open)) => return pass_on(app, visitor, open, pass, request).await,
            Ok(Opened::Not(Refusal::SignIn(name))) => refusal = Some(Refusal::SignIn(name)),
            Ok(Opened::Not(other)) => {
                refusal = Some(other);
                break;
            }
            Err(error) => return failure(&error),
        }
    }
    let refusal = match refusal {
        Some(refusal) => refusal,
        None => match without_sign_in(app, &visitor.place).await {
            Ok(refusal) => refusal,
            Err(error) => return failure(&error),
        },
    };
    refused(app, &visitor, refusal, &request)
}

/// What a browser with no sign-in needs at `place`. The helper knows which
/// app a host name is for.
async fn without_sign_in(app: &App, place: &AppPlace) -> Result<Refusal, String> {
    let host = match place {
        AppPlace::Path { name } => return Ok(Refusal::SignIn(name.clone())),
        AppPlace::Host { host } => host,
    };
    match ask(app, place, None, Visit::Opening).await? {
        Opened::Not(refusal) => Ok(refusal),
        Opened::App(_) => Err(format!(
            "the helper opened the app at {host} to a browser with no sign-in"
        )),
    }
}

/// Whether the sign-in `pass` may open the app at `place` now: from a grant
/// younger than GRANT_LIFETIME, or from the helper, whose grant is then
/// kept.
async fn opened(app: &App, place: &AppPlace, pass: &AppPass) -> Result<Opened, String> {
    let (AppPass::Portal(token) | AppPass::Place(token)) = pass;
    let digest = crate::secret::digest(token);
    let kept = grants()
        .load()
        .get(&digest)
        .and_then(|granted| granted.apps.get(place))
        .filter(|grant| grant.until > Instant::now())
        .map(|grant| grant.app.clone());
    if let Some(open) = kept {
        return Ok(Opened::App(open));
    }
    let outcome = ask(app, place, Some(pass), Visit::Opening).await?;
    if let Opened::App(open) = &outcome {
        let session = match pass {
            AppPass::Portal(_) => digest,
            AppPass::Place(token) => app_hosts::session_in(token).map_err(|refused| {
                format!("a sign-in the helper accepted cannot be read: {refused:?}")
            })?,
        };
        keep(digest, session, place, open);
    }
    Ok(outcome)
}

/// Keeps the helper's grant of `open` at `place` for GRANT_LIFETIME, to the
/// sign-in whose token has the digest `token`, of the portal session
/// `session`. Clears out the expired grants once there are many.
fn keep(token: [u8; 32], session: SessionDigest, place: &AppPlace, open: &OpenApp) {
    let now = Instant::now();
    let Some(until) = now.checked_add(GRANT_LIFETIME) else {
        return;
    };
    let grant = Grant {
        app: open.clone(),
        until,
    };
    grants().rcu(|all| {
        let mut all = all.clone();
        if all
            .values()
            .map(|granted| granted.apps.len())
            .sum::<usize>()
            >= MAX_GRANTS
        {
            all = all
                .into_iter()
                .filter_map(|(token, granted)| {
                    let fresh: HashMap<AppPlace, Grant> = granted
                        .apps
                        .iter()
                        .filter(|(_place, grant)| grant.until > now)
                        .map(|(place, grant)| (place.clone(), grant.clone()))
                        .collect();
                    let granted = Granted {
                        session: granted.session,
                        apps: fresh,
                    };
                    (!granted.apps.is_empty()).then(|| (token, Arc::new(granted)))
                })
                .collect();
        }
        let mut granted = match all.get(&token) {
            Some(granted) => Granted::clone(granted),
            None => Granted {
                session,
                apps: HashMap::new(),
            },
        };
        granted.apps.insert(place.clone(), grant.clone());
        all.insert(token, Arc::new(granted));
        all
    });
}

/// The helper's reply to one web app request: settled, or the app's host
/// name, which it needs resolved.
enum Asked {
    Settled(Opened),
    Resolve { host: String, port: u16 },
}

/// Checks with the helper whether `pass` may open the app at `place`, or go
/// on with one that is open, resolving the app's host name when the helper
/// needs its addresses.
async fn ask(
    app: &App,
    place: &AppPlace,
    pass: Option<&AppPass>,
    visit: Visit,
) -> Result<Opened, String> {
    match ask_with(app, place, pass, Vec::new(), visit).await? {
        Asked::Settled(opened) => Ok(opened),
        Asked::Resolve { host, port } => match resolve(&host, port).await {
            Ok(addresses) => match ask_with(app, place, pass, addresses, visit).await? {
                Asked::Settled(opened) => Ok(opened),
                Asked::Resolve { host, .. } => Err(format!(
                    "the helper requested the addresses of {host} a second time"
                )),
            },
            Err(reason) => Ok(Opened::Not(Refusal::Unreachable(reason))),
        },
    }
}

/// One web app request to the helper, with the addresses of the app's host
/// when they are known.
async fn ask_with(
    app: &App,
    place: &AppPlace,
    pass: Option<&AppPass>,
    addresses: Vec<IpAddr>,
    visit: Visit,
) -> Result<Asked, String> {
    let request = PortalRequest::App {
        place: place.clone(),
        pass: pass.cloned(),
        addresses,
        visit,
    };
    let refusal = match portal_call(app, request).await? {
        PortalResponse::App { app } => return Ok(Asked::Settled(Opened::App(*app))),
        PortalResponse::AppHost { host, port } => return Ok(Asked::Resolve { host, port }),
        PortalResponse::Unreachable { reason } => Refusal::Unreachable(reason),
        PortalResponse::Confirm => Refusal::Confirm,
        PortalResponse::AppSignIn { name } => Refusal::SignIn(name),
        PortalResponse::AppMoved { name, host, base } => Refusal::Moved(Opens { name, host, base }),
        PortalResponse::Denied => Refusal::Denied,
        PortalResponse::NoApp => Refusal::NoApp,
        other => {
            return Err(format!(
                "the helper replied to a web app request with {other:?}"
            ));
        }
    };
    Ok(Asked::Settled(Opened::Not(refusal)))
}

/// The addresses `host` resolves to now, in the resolver's order, each
/// once.
pub(super) async fn resolve(host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
    let found =
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))).await {
            Ok(Ok(found)) => found,
            Ok(Err(error)) => return Err(format!("{host} cannot be resolved: {error}")),
            Err(elapsed) => {
                return Err(format!(
                    "{host} did not resolve within {} seconds ({elapsed})",
                    CONNECT_TIMEOUT.as_secs()
                ));
            }
        };
    let mut addresses: Vec<IpAddr> = Vec::new();
    for socket in found {
        if !addresses.contains(&socket.ip()) {
            addresses.push(socket.ip());
        }
    }
    match addresses.is_empty() {
        true => Err(format!("{host} resolves to no address")),
        false => Ok(addresses),
    }
}

/// The response to a request that cannot open the app now. One that opens a
/// page goes on to where the browser gets what it needs; any other is
/// refused with what the user can do.
fn refused(app: &App, visitor: &Visitor, refusal: Refusal, request: &Request) -> Response {
    let headers = request.headers();
    let opens = matches!(*request.method(), Method::GET | Method::HEAD) && opens_page(headers);
    match refusal {
        Refusal::Unreachable(reason) => unreachable(&visitor.called, &reason),
        Refusal::Confirm => confirm_first(app, request.uri(), opens),
        Refusal::SignIn(name) if opens => {
            let host = without_port(&visitor.host);
            app_open::to_portal(app, headers, host, &name, &visitor.to)
        }
        Refusal::SignIn(_) => {
            let mut response = plain(
                StatusCode::UNAUTHORIZED,
                "Your sign-in to this app has ended. Open the app from the portal again.",
            );
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Cookie realm=\"user portal\""),
            );
            response
        }
        Refusal::Moved(place) => moved(app, &place, &visitor.to, opens),
        Refusal::Denied => no_page(),
        Refusal::NoApp => no_app_here(app),
    }
}

/// The refusal of a request for a host no app opens at.
pub(super) fn no_app_here(app: &App) -> Response {
    let text = match &app.portal_origin {
        Some(portal) => {
            format!("No web app opens at this address. Open your apps from the portal at {portal}.")
        }
        None => "No web app opens at this address.".to_owned(),
    };
    plain(StatusCode::MISDIRECTED_REQUEST, &text)
}

/// The page for an app the user may open but not now: the server cannot
/// connect to it, or it is closed at this time.
pub(super) fn unreachable(name: &str, reason: &str) -> Response {
    plain(
        StatusCode::BAD_GATEWAY,
        &format!("Cannot connect to the web app {name}: {reason}."),
    )
}

/// The response when the app needs a passkey, a one-time code or a compliant
/// device first: a request that opens a page, at `uri`, goes to the portal's
/// page for it, and comes back from there. Any other request, such as a form,
/// a frame or one of a script's, is refused with what to do.
fn confirm_first(app: &App, uri: &Uri, opens: bool) -> Response {
    match (&app.portal_origin, uri.path_and_query()) {
        (Some(origin), Some(to)) if opens => {
            see_other_to(&format!("{origin}{}", confirm_page::address(to.as_str())))
        }
        _other => plain(
            StatusCode::FORBIDDEN,
            "This app needs a check in the portal. Open it from the portal in another tab, then \
             reload this page.",
        ),
    }
}

/// The response when the app opens at `place` and not where it was
/// requested: a request that opens its page `to` goes on to that page there.
fn moved(app: &App, place: &Opens, to: &str, opens: bool) -> Response {
    let Some(apps_origin) = &app.apps_origin else {
        return no_page();
    };
    let to = match opens {
        true => to,
        false => "",
    };
    match place.url(apps_origin, to) {
        Ok(url) if opens => see_other_to(&url),
        Ok(url) => plain(
            StatusCode::NOT_FOUND,
            &format!("This app opens at {url} now."),
        ),
        Err(error) => failure(&error),
    }
}

/// Whether a request is for a page of its own in a browser's tab. One without
/// Sec-Fetch-Dest is judged by whether it accepts a page.
fn opens_page(headers: &HeaderMap) -> bool {
    match headers.get("sec-fetch-dest") {
        Some(dest) => dest == "document",
        None => headers
            .get(header::ACCEPT)
            .is_some_and(|types| String::from_utf8_lossy(types.as_bytes()).contains("text/html")),
    }
}

/// Passes `request` on to the app at `open` and the app's response back,
/// joining the two connections when the app accepts a WebSocket.
async fn pass_on(
    app: &App,
    visitor: Visitor,
    open: OpenApp,
    pass: AppPass,
    request: Request,
) -> Response {
    let Visitor {
        peer,
        host,
        place,
        called,
        mount,
        to,
    } = visitor;
    let (mut parts, body) = request.into_parts();
    if too_long(&parts.headers) {
        return plain(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!(
                "A web app takes at most {} GiB in one request.",
                MAX_UPLOAD >> 30
            ),
        );
    }
    let origin = match (&app.public_origin, parts.headers.get(header::ORIGIN)) {
        (Some(public), Some(named)) if named.as_bytes().eq_ignore_ascii_case(public.as_bytes()) => {
            public.clone()
        }
        (Some(_) | None, _named) => format!("{}://{host}", app.scheme),
    };
    let upgrade = upgrade_of(&parts.headers);
    let headers = request_headers(
        &parts.headers,
        &Inbound {
            peer,
            scheme: app.scheme,
            host: &host,
            origin: &origin,
            mount: &mount,
            app: &open,
            upgrade: upgrade.as_ref(),
        },
    );
    let target = target(&open.base, &to);
    let uri = match target.parse::<Uri>() {
        Ok(uri) => uri,
        Err(error) => {
            return bad_request(&format!(
                "{target} is not a path that can be requested from an app: {error}"
            ));
        }
    };
    let browser = match upgrade.is_some() {
        true => parts.extensions.remove::<OnUpgrade>(),
        false => None,
    };
    let mut outgoing = hyper::Request::new(Limited::new(body, MAX_UPLOAD));
    *outgoing.method_mut() = parts.method;
    *outgoing.uri_mut() = uri;
    *outgoing.version_mut() = Version::HTTP_11;
    *outgoing.headers_mut() = headers;
    let mut sender = match connect(&open, &called).await {
        Ok(sender) => sender,
        Err(reason) => return unreachable(&called, &reason),
    };
    let from_app = match tokio::time::timeout(REPLY_TIMEOUT, sender.send_request(outgoing)).await {
        Ok(Ok(from_app)) => from_app,
        Ok(Err(error)) if too_large(&error) => {
            return plain(
                StatusCode::PAYLOAD_TOO_LARGE,
                &format!(
                    "A web app takes at most {} GiB in one request.",
                    MAX_UPLOAD >> 30
                ),
            );
        }
        Ok(Err(error)) => {
            return plain(
                StatusCode::BAD_GATEWAY,
                &format!("The web app {called} did not respond: {error}."),
            );
        }
        Err(elapsed) => {
            return plain(
                StatusCode::GATEWAY_TIMEOUT,
                &format!(
                    "The web app {called} did not respond within {} seconds ({elapsed}).",
                    REPLY_TIMEOUT.as_secs()
                ),
            );
        }
    };
    match (
        from_app.status() == StatusCode::SWITCHING_PROTOCOLS,
        browser,
    ) {
        (true, Some(browser)) => {
            let tunnel = Tunnel {
                app: app.clone(),
                place,
                pass,
                called,
                open,
            };
            tunnel.start(browser, from_app, &mount)
        }
        (true, None) => failure(&format!(
            "the web app {called} switched protocols on a request without an upgrade"
        )),
        (false, _browser) => {
            let (parts, body) = from_app.into_parts();
            let headers = response_headers(&parts.headers, &open, &mount);
            for_browser(parts.status, headers, Body::new(body), &mount)
        }
    }
}

/// Whether a request's Content-Length is past MAX_UPLOAD, or unreadable.
fn too_long(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_LENGTH).is_some_and(|value| {
        String::from_utf8_lossy(value.as_bytes())
            .trim()
            .parse::<usize>()
            .map_or(true, |length| length > MAX_UPLOAD)
    })
}

/// Whether sending failed because the browser's body ran past MAX_UPLOAD.
fn too_large(error: &hyper::Error) -> bool {
    let mut cause = std::error::Error::source(error);
    while let Some(found) = cause {
        if found.is::<LengthLimitError>() {
            return true;
        }
        cause = std::error::Error::source(found);
    }
    false
}

/// A stream to an app: TCP, or TLS over it.
pub(super) trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// A connection to the app at `open`, through TLS for an https app, ready
/// for one request; its task ends with the exchange.
async fn connect(open: &OpenApp, name: &str) -> Result<SendRequest<Limited<Body>>, String> {
    let address = SocketAddr::new(open.address, open.port);
    let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(error)) => return Err(format!("{address} did not take the connection: {error}")),
        Err(elapsed) => {
            return Err(format!(
                "{address} did not respond within {} seconds ({elapsed})",
                CONNECT_TIMEOUT.as_secs()
            ));
        }
    };
    tcp.set_nodelay(true)
        .map_err(|error| format!("the connection to {address} could not be set up: {error}"))?;
    let stream: Box<dyn Stream> = match open.scheme.as_str() {
        "https" => {
            let connector = TlsConnector::from(tls_config(open.pin.as_deref())?);
            let server = server_name(&open.host)?;
            match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server, tcp)).await {
                Ok(Ok(tls)) => Box::new(tls),
                Ok(Err(error)) => {
                    return Err(format!(
                        "the TLS handshake with {} at {address} failed: {error}",
                        open.host
                    ));
                }
                Err(elapsed) => {
                    return Err(format!(
                        "the TLS handshake with {} at {address} did not finish within {} \
                         seconds ({elapsed})",
                        open.host,
                        CONNECT_TIMEOUT.as_secs()
                    ));
                }
            }
        }
        "http" => Box::new(tcp),
        other => return Err(format!("the scheme {other} is neither http nor https")),
    };
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| format!("HTTP could not start with {address}: {error}"))?;
    let name = name.to_owned();
    tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await
            && !error.is_canceled()
            && !error.is_incomplete_message()
        {
            crate::console::log_warn!("web", "a connection to the web app {name} failed: {error}");
        }
    });
    Ok(sender)
}

/// The TLS settings for apps the public CAs vouch for, or for those checked
/// against `pin`, kept once made and shared by the workers, so later
/// connections resume their TLS sessions. Two workers making one at once
/// both take the one kept first.
pub(super) fn tls_config(pin: Option<&str>) -> Result<Arc<ClientConfig>, String> {
    static CONFIGS: OnceLock<SwapCell<HashMap<Option<String>, Arc<ClientConfig>>>> =
        OnceLock::new();
    let configs = CONFIGS.get_or_init(SwapCell::default);
    let key = pin.map(str::to_owned);
    if let Some(config) = configs.load().get(&key) {
        return Ok(Arc::clone(config));
    }
    let made = webapps::client_config(pin)?;
    let kept = configs.rcu(|known| {
        let mut known = known.clone();
        known
            .entry(key.clone())
            .or_insert_with(|| Arc::clone(&made));
        known
    });
    match kept.get(&key) {
        Some(earlier) => Ok(Arc::clone(earlier)),
        None => Ok(made),
    }
}

/// The name an app's certificate is checked against, from its host as an
/// address names it: a name, or an address, an IPv6 one in brackets.
pub(super) fn server_name(authority: &str) -> Result<ServerName<'static>, String> {
    let bare = match authority
        .strip_prefix('[')
        .and_then(|inside| inside.strip_suffix(']'))
    {
        Some(inside) => inside,
        None => authority,
    };
    let host = Host::parse(bare).map_err(|error| format!("the app's host {authority}: {error}"))?;
    webapps::server_name(&host)
}

/// An app's response with `headers`, as `app_headers` rewrote them, and its
/// body passed on as it arrives.
fn for_browser(status: StatusCode, headers: HeaderMap, body: Body, mount: &Mount) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    if *mount == Mount::Root {
        response.extensions_mut().insert(FromApp);
    }
    response
}

/// An open WebSocket: the sign-in that opened it, where, and to which app.
struct Tunnel {
    app: App,
    place: AppPlace,
    pass: AppPass,
    /// What messages call the app.
    called: String,
    open: OpenApp,
}

impl Tunnel {
    /// Replies to the browser with the app's 101 and, once both sides have
    /// switched, joins the two connections until either ends or the helper
    /// no longer lets the sign-in open the app.
    fn start(
        self,
        browser: OnUpgrade,
        mut from_app: hyper::Response<Incoming>,
        mount: &Mount,
    ) -> Response {
        let upstream = hyper::upgrade::on(&mut from_app);
        let mut headers = response_headers(from_app.headers(), &self.open, mount);
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        if let Some(protocol) = from_app.headers().get(header::UPGRADE) {
            headers.insert(header::UPGRADE, protocol.clone());
        }
        tokio::spawn(async move {
            if let Err(reason) = self.join(browser, upstream).await {
                crate::console::log_warn!(
                    "web",
                    "a WebSocket to the web app {} closed: {reason}",
                    self.called
                );
            }
        });
        for_browser(
            StatusCode::SWITCHING_PROTOCOLS,
            headers,
            Body::empty(),
            mount,
        )
    }

    /// Joins the browser's switched connection to the app's until either
    /// ends, or until the helper stops letting the sign-in open the app.
    async fn join(&self, browser: OnUpgrade, upstream: OnUpgrade) -> Result<(), String> {
        let upstream = upstream
            .await
            .map_err(|error| format!("the app did not switch protocols: {error}"))?;
        let browser = browser
            .await
            .map_err(|error| format!("the browser did not switch protocols: {error}"))?;
        let mut upstream = TokioIo::new(upstream);
        let mut browser = TokioIo::new(browser);
        let copying = std::pin::pin!(tokio::io::copy_bidirectional(&mut browser, &mut upstream));
        let watching = std::pin::pin!(self.watch());
        match future::select(copying, watching).await {
            Either::Left((copied, _watching)) => {
                copied.map(drop).map_err(|error| error.to_string())
            }
            Either::Right((reason, _copying)) => Err(reason),
        }
    }

    /// Waits while the helper keeps letting the sign-in open the app at the
    /// same address, checking every GRANT_LIFETIME, and returns why it
    /// stopped.
    async fn watch(&self) -> String {
        loop {
            tokio::time::sleep(GRANT_LIFETIME).await;
            let visit = Visit::Open { active: true };
            match ask(&self.app, &self.place, Some(&self.pass), visit).await {
                Ok(Opened::App(now))
                    if now.address == self.open.address && now.port == self.open.port => {}
                Ok(Opened::App(now)) => {
                    return format!(
                        "the app moved to {}",
                        SocketAddr::new(now.address, now.port)
                    );
                }
                Ok(Opened::Not(refusal)) => return refusal.reason(),
                Err(error) => return error,
            }
        }
    }
}

/// The page a request under an app's prefix is for: what follows the prefix
/// in its path, without slashes at its start, and its query.
fn below(rest: &str, query: Option<&str>) -> String {
    let mut to = rest.trim_start_matches('/').to_owned();
    if let Some(query) = query.filter(|query| !query.is_empty()) {
        to.push('?');
        to.push_str(query);
    }
    to
}

/// The path and query requested from the app for its page `to`: a path of
/// its server, or what follows its base.
fn target(base: &str, to: &str) -> String {
    match to.starts_with('/') {
        true => to.to_owned(),
        false => format!("{base}{to}"),
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use axum::body::Bytes;
    use axum::http::HeaderName;
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::super::testing::{self, all, body_of, send};
    use super::*;
    use crate::app_hosts::{Audience, SignIns};
    use crate::client::{Helper, PendingReply};
    use crate::protocol::{AccessPlace, AccessVerdict, Request as Call, Response as Reply};

    /// The host name the test helper's app opens at beside its path.
    const HOST: &str = "wiki.apps.example.com";

    fn wiki() -> OpenApp {
        OpenApp {
            title: "Wiki".to_owned(),
            scheme: "https".to_owned(),
            host: "wiki.lan".to_owned(),
            address: "10.0.0.5".parse().unwrap(),
            port: 443,
            base: "/docs/".to_owned(),
            pin: None,
        }
    }

    fn at_path(name: &str) -> AppPlace {
        AppPlace::Path {
            name: name.to_owned(),
        }
    }

    #[test]
    fn a_path_names_its_app_and_the_rest() {
        assert_eq!(split("/apps/wiki/a/b"), Some(("wiki", "a/b")));
        assert_eq!(split("/apps/wiki/"), Some(("wiki", "")));
        assert_eq!(split("/apps/wiki"), None);
        assert_eq!(split("/other/wiki/"), None);
    }

    #[test]
    fn the_app_is_asked_for_the_rest_under_its_base_or_for_the_whole_path() {
        for (rest, query, asked) in [
            ("", None, "/docs/"),
            ("a/b", Some("q=1"), "/docs/a/b?q=1"),
            ("/a", Some(""), "/docs/a"),
            ("//a//b", None, "/docs/a//b"),
        ] {
            assert_eq!(target("/docs/", &below(rest, query)), asked, "{rest}");
        }
        assert_eq!(target("/", &below("/a", None)), "/a");
        assert_eq!(target("/docs/", "/other?q=1"), "/other?q=1");
    }

    #[test]
    fn a_path_may_not_climb_out_of_the_app() {
        for fine in ["", "a/b", ".well-known/x", "a%2Fb", "a..b/c", "%41"] {
            assert_eq!(check_rest(fine), Ok(()), "{fine}");
        }
        for climbing in [
            "..",
            "../x",
            "a/./b",
            "%2e%2E/x",
            "a/..%2fb",
            "a%2F..%2Fb",
            "a\\..\\b",
            "a%5c..%5cb",
            "%2e",
        ] {
            assert!(check_rest(climbing).is_err(), "{climbing}");
        }
    }

    #[test]
    fn a_host_header_names_a_host_with_or_without_a_port() {
        for (named, name) in [
            ("wiki.apps.example.com", "wiki.apps.example.com"),
            ("Wiki.Apps.Example.COM:8448", "wiki.apps.example.com"),
            ("wiki", "wiki"),
        ] {
            assert_eq!(host_name(named).as_deref(), Ok(name), "{named}");
        }
        for not_a_name in [
            "",
            ":8448",
            "wiki.example.com:x",
            "wiki.example.com.",
            "wiki_1.example.com",
            "wiki..example.com",
            "a b",
            "10.0.0.5",
        ] {
            assert!(host_name(not_a_name).is_err(), "{not_a_name}");
        }
        assert_eq!(without_port("[fd00::5]:8448"), "[fd00::5]");
        assert_eq!(without_port("[fd00::5]"), "[fd00::5]");
    }

    #[test]
    fn an_upload_past_the_limit_is_refused_before_it_is_sent() {
        let length = |text: &'static str| {
            HeaderMap::from_iter([(header::CONTENT_LENGTH, HeaderValue::from_static(text))])
        };
        assert!(!too_long(&length("1024")));
        assert!(too_long(&length("1073741825")));
        assert!(too_long(&length("99999999999999999999999")));
        assert!(!too_long(&HeaderMap::new()));
    }

    #[test]
    fn the_app_is_named_for_tls_by_its_host() {
        assert!(server_name("wiki.lan").is_ok());
        assert!(server_name("10.0.0.5").is_ok());
        assert!(server_name("[fd00::5]").is_ok());
        assert!(server_name("not a host").is_err());
    }

    #[test]
    fn a_session_signs_out_of_every_app_at_once() {
        let [a, b, a_app] = ["token-a", "token-b", "app-token-of-a"].map(crate::secret::digest);
        let host = AppPlace::Host {
            host: HOST.to_owned(),
        };
        keep(a, a, &at_path("wiki"), &wiki());
        keep(a, a, &at_path("nas"), &wiki());
        keep(a_app, a, &host, &wiki());
        keep(b, b, &at_path("wiki"), &wiki());
        let kept = |token: &[u8; 32]| grants().load().get(token).map(|kept| kept.apps.len());
        assert_eq!(
            (kept(&a), kept(&a_app), kept(&b)),
            (Some(2), Some(1), Some(1))
        );
        forget("token-a");
        assert_eq!((kept(&a), kept(&a_app), kept(&b)), (None, None, Some(1)));
    }

    #[test]
    fn a_pin_makes_one_tls_setting_that_every_later_call_shares() {
        let pin = "5d".repeat(32);
        let first = tls_config(Some(&pin)).unwrap();
        let again = tls_config(Some(&pin)).unwrap();
        assert!(Arc::ptr_eq(&first, &again));
    }

    /// A header's value in an app's echo, or `-` when it was not sent.
    fn echoed(headers: &HeaderMap, name: &str) -> String {
        match headers.get(name) {
            Some(value) => value.to_str().unwrap().to_owned(),
            None => "-".to_owned(),
        }
    }

    /// A web app that echoes what it was sent, sets a `__Host-` cookie and
    /// tries to clear the host's cookies; and that accepts a WebSocket and
    /// echoes its first four bytes.
    async fn echo_app(
        mut request: hyper::Request<Incoming>,
    ) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
        if request.headers().contains_key(header::UPGRADE) {
            let switching = hyper::upgrade::on(&mut request);
            tokio::spawn(async move {
                let mut socket = TokioIo::new(switching.await.unwrap());
                let mut word = [0u8; 4];
                socket.read_exact(&mut word).await.unwrap();
                socket.write_all(&word).await.unwrap();
            });
            let mut switched = hyper::Response::new(Full::new(Bytes::new()));
            *switched.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            let headers = switched.headers_mut();
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
            return Ok(switched);
        }
        let (parts, body) = request.into_parts();
        let sent = body.collect().await.unwrap().to_bytes();
        let echo = format!(
            "{} {} host={} cookie={} prefix={} for={} body={}",
            parts.method,
            parts.uri,
            echoed(&parts.headers, "host"),
            echoed(&parts.headers, "cookie"),
            echoed(&parts.headers, "x-forwarded-prefix"),
            echoed(&parts.headers, "x-forwarded-for"),
            String::from_utf8_lossy(&sent)
        );
        let mut response = hyper::Response::new(Full::new(Bytes::from(echo)));
        let headers = response.headers_mut();
        headers.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("__Host-s=1; Path=/; Secure"),
        );
        headers.insert(
            HeaderName::from_static("clear-site-data"),
            HeaderValue::from_static("\"cookies\""),
        );
        Ok(response)
    }

    /// [`echo_app`] on a port of its own, as the helper describes it.
    async fn echo_server() -> OpenApp {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (stream, _from) = upstream.accept().await.unwrap();
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service_fn(echo_app))
                        .with_upgrades(),
                );
            }
        });
        OpenApp {
            scheme: "http".to_owned(),
            host: "127.0.0.1".to_owned(),
            address: "127.0.0.1".parse().unwrap(),
            port,
            ..wiki()
        }
    }

    /// The one of the test helper's sessions that `pass` belongs to, by the
    /// text of its token.
    fn session_of(pass: &AppPass) -> &'static str {
        let digest = match pass {
            AppPass::Portal(token) => crate::secret::digest(token),
            AppPass::Place(token) => app_hosts::session_in(token).unwrap(),
        };
        let known = ["token", "unconfirmed", "idle", "elsewhere"];
        match known
            .into_iter()
            .find(|text| crate::secret::digest(text) == digest)
        {
            Some(text) => text,
            None => "ended",
        }
    }

    /// A helper whose app `wiki` is `open`. The session `token` may open it,
    /// `unconfirmed` after a passkey or code, and no other. For the session
    /// `elsewhere` it opens at the other of its two places.
    fn helper(open: OpenApp) -> Helper {
        Helper::new(move |request| -> PendingReply {
            let open = open.clone();
            Box::pin(async move {
                let (place, pass, visit) = match request {
                    Call::Portal {
                        request:
                            PortalRequest::App {
                                place, pass, visit, ..
                            },
                    } => (place, pass, visit),
                    Call::AccessCheck { .. } => {
                        return Ok(Reply::AccessVerdict {
                            verdict: AccessVerdict::Refused {
                                reason: "sign in to Access first".to_owned(),
                            },
                        });
                    }
                    other => return Err(format!("the test helper got {other:?}")),
                };
                let (name, elsewhere) = match &place {
                    AppPlace::Path { name } => (name.clone(), Some(HOST.to_owned())),
                    AppPlace::Host { host } if host == HOST => ("wiki".to_owned(), None),
                    AppPlace::Host { .. } => {
                        return Ok(Reply::Portal {
                            response: PortalResponse::NoApp,
                        });
                    }
                };
                let response = match (pass.as_ref().map(session_of), visit) {
                    (Some("token"), _) | (Some("unconfirmed"), Visit::Open { .. }) => {
                        PortalResponse::App {
                            app: Box::new(open),
                        }
                    }
                    (Some("elsewhere"), _) => PortalResponse::AppMoved {
                        name,
                        host: elsewhere,
                        base: open.base,
                    },
                    (Some("unconfirmed"), Visit::Opening) if place == at_path("wiki") => {
                        PortalResponse::Confirm
                    }
                    _signed_out => PortalResponse::AppSignIn { name },
                };
                Ok(Reply::Portal { response })
            })
        })
    }

    /// The web apps' port over [`helper`], with `open` as its one app.
    async fn apps_port(open: OpenApp) -> u16 {
        testing::serve(super::super::apps_router(apps(open))).await
    }

    fn apps(open: OpenApp) -> App {
        App {
            site: "web apps port",
            apps_origin: Some("http://localhost:2".to_owned()),
            ..testing::app(helper(open))
        }
    }

    /// A browser's sign-in at the app's host name, in the portal session
    /// `session`, as its cookie.
    fn at_the_app(session: &str) -> String {
        let session = crate::secret::digest(session);
        let token = SignIns::new()
            .unwrap()
            .token(&session, Audience::App("wiki"));
        format!("__Host-ocapp={token}")
    }

    #[test]
    fn an_app_that_needs_a_passkey_or_code_sends_its_pages_to_confirm() {
        testing::run(async {
            let port = apps_port(wiki()).await;
            let session = ("cookie", "__Host-ocportal=unconfirmed");
            let get = |path: &'static str, pairs: Vec<(&'static str, &'static str)>| async move {
                let mut all_pairs = vec![session];
                all_pairs.extend(pairs);
                send(port, testing::request(port, "GET", path, &all_pairs, "")).await
            };
            for pairs in [
                vec![("sec-fetch-dest", "document")],
                vec![("accept", "text/html,application/xhtml+xml;q=0.9")],
            ] {
                let page = get("/apps/wiki/a%20b?q=1&r=2", pairs).await;
                assert_eq!(page.status(), StatusCode::SEE_OTHER);
                assert_eq!(
                    all(page.headers(), "location"),
                    ["http://localhost:1/confirm?to=%2Fapps%2Fwiki%2Fa%2520b%3Fq%3D1%26r%3D2"]
                );
            }
            for pairs in [
                vec![("sec-fetch-dest", "iframe"), ("accept", "text/html")],
                vec![("sec-fetch-dest", "empty"), ("accept", "*/*")],
                vec![("accept", "application/json")],
                vec![],
            ] {
                let part = get("/apps/wiki/data", pairs.clone()).await;
                assert_eq!(part.status(), StatusCode::FORBIDDEN, "{pairs:?}");
                let text = body_of(part).await;
                assert!(text.contains("needs a check in the portal"), "{text}");
            }
            let origin = format!("http://localhost:{port}");
            let form = testing::request(
                port,
                "POST",
                "/apps/wiki/form",
                &[session, ("origin", &origin), ("sec-fetch-dest", "document")],
                "a=1",
            );
            assert_eq!(send(port, form).await.status(), StatusCode::FORBIDDEN);
        });
    }

    #[test]
    fn a_browser_with_no_sign_in_gets_one_at_the_portal_and_comes_back() {
        testing::run(async {
            let port = apps_port(wiki()).await;
            let page = ("accept", "text/html");
            for (host, path, address) in [
                ("localhost", "/apps/wiki/", "/open/wiki"),
                (
                    "localhost",
                    "/apps/wiki/a%20b?q=1&r=2",
                    "/open/wiki?to=a%2520b%3Fq%3D1%26r%3D2",
                ),
                (HOST, "/", "/open/wiki?to=%2F"),
                (HOST, "/other?q=1", "/open/wiki?to=%2Fother%3Fq%3D1"),
            ] {
                for cookie in ["sid=1", "__Host-ocportal=idle", &at_the_app("ended")] {
                    let pairs = [("host", host), page, ("cookie", cookie)];
                    let away = send(port, testing::request(port, "GET", path, &pairs, "")).await;
                    assert_eq!(away.status(), StatusCode::SEE_OTHER, "{host}{path}");
                    assert_eq!(
                        all(away.headers(), "location"),
                        [format!("http://localhost:1{address}")]
                    );
                }
                let script = [("host", host), ("accept", "*/*")];
                let ended = send(port, testing::request(port, "GET", path, &script, "")).await;
                assert_eq!(ended.status(), StatusCode::UNAUTHORIZED, "{host}{path}");
                assert_eq!(all(ended.headers(), "www-authenticate").len(), 1);
                let text = body_of(ended).await;
                assert!(text.contains("Open the app from the portal"), "{text}");
            }
        });
    }

    #[test]
    fn a_browser_that_keeps_no_cookie_gets_a_page_and_no_loop() {
        testing::run(async {
            let port = apps_port(wiki()).await;
            for (host, path, entrance) in [
                (HOST, "/docs/", "http://wiki.apps.example.com"),
                ("localhost", "/apps/wiki/", "http://localhost"),
            ] {
                let referer = format!("{entrance}/__ocpanel/open/wiki?to=%2Fdocs%2F");
                let without = [
                    ("host", host),
                    ("accept", "text/html"),
                    ("referer", &referer),
                ];
                let told = send(port, testing::request(port, "GET", path, &without, "")).await;
                assert_eq!(told.status(), StatusCode::FORBIDDEN);
                assert_eq!(all(told.headers(), "content-security-policy").len(), 1);
                let text = body_of(told).await;
                assert!(
                    text.contains(&format!("Allow cookies for {host}")),
                    "{text}"
                );
                assert!(!text.contains("http-equiv"), "{text}");
                let ended = at_the_app("ended");
                let reloaded = [without.as_slice(), &[("cookie", ended.as_str())]].concat();
                let away = send(port, testing::request(port, "GET", path, &reloaded, "")).await;
                assert_eq!(away.status(), StatusCode::SEE_OTHER);
            }
        });
    }

    #[test]
    fn an_app_that_opens_elsewhere_is_shown_there() {
        testing::run(async {
            let port = apps_port(wiki()).await;
            let host = at_the_app("elsewhere");
            for (pairs, path, address) in [
                (
                    [
                        ("host", "localhost"),
                        ("cookie", "__Host-ocportal=elsewhere"),
                    ],
                    "/apps/wiki/page?q=1",
                    "http://wiki.apps.example.com:2/docs/page?q=1",
                ),
                (
                    [("host", HOST), ("cookie", host.as_str())],
                    "/docs/page?q=1",
                    "http://localhost:2/apps/wiki/page?q=1",
                ),
                (
                    [("host", HOST), ("cookie", host.as_str())],
                    "/other",
                    "http://localhost:2/apps/wiki/",
                ),
            ] {
                let page = [pairs.as_slice(), &[("accept", "text/html")]].concat();
                let away = send(port, testing::request(port, "GET", path, &page, "")).await;
                assert_eq!(away.status(), StatusCode::SEE_OTHER, "{path}");
                assert_eq!(all(away.headers(), "location"), [address]);
                let gone = send(port, testing::request(port, "GET", path, &pairs, "")).await;
                assert_eq!(gone.status(), StatusCode::NOT_FOUND, "{path}");
                assert!(body_of(gone).await.starts_with("This app opens at http://"));
            }
        });
    }

    #[test]
    fn a_host_that_is_no_app_s_is_refused() {
        testing::run(async {
            let port = apps_port(wiki()).await;
            for (host, status) in [
                ("nobody.apps.example.com", StatusCode::MISDIRECTED_REQUEST),
                ("127.0.0.1", StatusCode::MISDIRECTED_REQUEST),
                ("[::1]:8448", StatusCode::MISDIRECTED_REQUEST),
                ("wiki_1.apps.example.com", StatusCode::BAD_REQUEST),
                ("wiki.apps.example.com:x", StatusCode::BAD_REQUEST),
            ] {
                let pairs = [("host", host), ("accept", "text/html")];
                let refused = send(port, testing::request(port, "GET", "/", &pairs, "")).await;
                assert_eq!(refused.status(), status, "{host}");
                assert_eq!(
                    all(refused.headers(), "x-content-type-options"),
                    ["nosniff"]
                );
                let text = body_of(refused).await;
                match status {
                    StatusCode::BAD_REQUEST => {
                        assert!(text.starts_with("The request is not valid: "), "{text}");
                    }
                    _no_app => assert_eq!(
                        text,
                        "No web app opens at this address. Open your apps from the portal at \
                         http://localhost:1."
                    ),
                }
            }
        });
    }

    #[test]
    fn every_path_at_an_app_s_host_name_is_behind_cloudflare_access() {
        testing::run(async {
            let app = App {
                access: Some(AccessPlace::Portal),
                ..apps(wiki())
            };
            let port = testing::serve(super::super::apps_router(app)).await;
            let signed_in = at_the_app("token");
            for path in [
                "/",
                "/oidc/token",
                "/.well-known/openid-configuration",
                "/scim/v2/Users",
                "/__ocpanel/open/wiki",
            ] {
                let pairs = [("host", HOST), ("cookie", signed_in.as_str())];
                let refused = send(port, testing::request(port, "GET", path, &pairs, "")).await;
                assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
                assert_eq!(body_of(refused).await, "Sign in to Access first.");
            }
        });
    }

    #[test]
    fn an_app_at_its_own_host_name_gets_its_own_paths_and_cookies() {
        testing::run(async {
            let open = echo_server().await;
            let upstream = open.port;
            let port = apps_port(open).await;
            let cookies = format!("{}; __Host-s=1; sid=2", at_the_app("token"));
            let signed_in = [("host", HOST), ("cookie", cookies.as_str())];

            let request = testing::request(port, "GET", "/other/../page?x=1", &signed_in, "");
            let page = send(port, request).await;
            assert_eq!(page.status(), StatusCode::OK);
            assert_eq!(
                all(page.headers(), "set-cookie"),
                ["__Host-s=1; Path=/; Secure"]
            );
            for proxys in [
                "clear-site-data",
                "x-frame-options",
                "referrer-policy",
                "content-security-policy",
                "strict-transport-security",
            ] {
                assert!(page.headers().get(proxys).is_none(), "{proxys}");
            }
            assert_eq!(all(page.headers(), "cache-control"), ["no-store"]);
            assert_eq!(
                body_of(page).await,
                format!(
                    "GET /other/../page?x=1 host=127.0.0.1:{upstream} cookie=__Host-s=1; sid=2 \
                     prefix=- for=127.0.0.1 body="
                )
            );

            for (origin, status) in [
                ("http://wiki.apps.example.com", StatusCode::OK),
                ("http://wiki.apps.example.com:2", StatusCode::OK),
                ("http://nas.apps.example.com", StatusCode::FORBIDDEN),
                ("http://localhost:1", StatusCode::FORBIDDEN),
            ] {
                let pairs = [signed_in.as_slice(), &[("origin", origin)]].concat();
                let form = send(port, testing::request(port, "POST", "/form", &pairs, "a=1")).await;
                assert_eq!(form.status(), status, "{origin}");
            }

            let own = send(
                port,
                testing::request(port, "GET", "/__ocpanel/other", &signed_in, ""),
            )
            .await;
            assert_eq!(own.status(), StatusCode::NOT_FOUND);

            let websocket = [
                signed_in.as_slice(),
                &[
                    ("origin", "http://wiki.apps.example.com"),
                    ("connection", "Upgrade"),
                    ("upgrade", "websocket"),
                    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                    ("sec-websocket-version", "13"),
                ],
            ]
            .concat();
            let switched = send(
                port,
                testing::request(port, "GET", "/socket", &websocket, ""),
            )
            .await;
            assert_eq!(switched.status(), StatusCode::SWITCHING_PROTOCOLS);
            let mut socket = TokioIo::new(hyper::upgrade::on(switched).await.unwrap());
            socket.write_all(b"ping").await.unwrap();
            let mut word = [0u8; 4];
            socket.read_exact(&mut word).await.unwrap();
            assert_eq!(&word, b"ping");
        });
    }

    #[test]
    fn requests_and_websockets_pass_through_to_the_app() {
        testing::run(async {
            let open = echo_server().await;
            let upstream_port = open.port;
            let port = apps_port(open).await;
            let to_apps = testing::request;
            let origin = format!("http://localhost:{port}");
            let signed_in = "__Host-ocportal=token; sid=1";

            let page = send(
                port,
                to_apps(
                    port,
                    "GET",
                    "/apps/wiki/page?x=1",
                    &[("cookie", signed_in)],
                    "",
                ),
            )
            .await;
            assert_eq!(page.status(), StatusCode::OK);
            assert_eq!(
                all(page.headers(), "set-cookie"),
                ["__Secure-ochost-s=1; Path=/apps/wiki/; Secure"]
            );
            assert!(page.headers().get("clear-site-data").is_none());
            assert_eq!(all(page.headers(), "x-frame-options"), ["SAMEORIGIN"]);
            assert_eq!(
                body_of(page).await,
                format!(
                    "GET /docs/page?x=1 host=127.0.0.1:{upstream_port} cookie=sid=1 \
                     prefix=/apps/wiki for=127.0.0.1 body="
                )
            );

            let ended_first = format!("__Host-ocportal=ended; {}", at_the_app("token"));
            let page = send(
                port,
                to_apps(
                    port,
                    "GET",
                    "/apps/wiki/",
                    &[("cookie", ended_first.as_str())],
                    "",
                ),
            )
            .await;
            assert_eq!(page.status(), StatusCode::OK);

            let form = send(
                port,
                to_apps(
                    port,
                    "POST",
                    "/apps/wiki/form",
                    &[("cookie", signed_in), ("origin", &origin)],
                    "a=1",
                ),
            )
            .await;
            assert_eq!(form.status(), StatusCode::OK);
            assert!(body_of(form).await.ends_with("body=a=1"));

            let foreign = send(
                port,
                to_apps(
                    port,
                    "POST",
                    "/apps/wiki/form",
                    &[("cookie", signed_in), ("origin", "http://evil.example")],
                    "a=1",
                ),
            )
            .await;
            assert_eq!(foreign.status(), StatusCode::FORBIDDEN);

            let withheld = send(
                port,
                to_apps(
                    port,
                    "POST",
                    "/apps/wiki/form",
                    &[
                        ("cookie", signed_in),
                        ("origin", "null"),
                        ("sec-fetch-site", "same-origin"),
                    ],
                    "a=2",
                ),
            )
            .await;
            assert_eq!(withheld.status(), StatusCode::OK);
            assert!(body_of(withheld).await.ends_with("body=a=2"));
            for site in [&[("sec-fetch-site", "cross-site")][..], &[]] {
                let mut pairs = vec![("cookie", signed_in), ("origin", "null")];
                pairs.extend_from_slice(site);
                let unproven = send(
                    port,
                    to_apps(port, "POST", "/apps/wiki/form", &pairs, "a=3"),
                )
                .await;
                assert_eq!(unproven.status(), StatusCode::FORBIDDEN, "{site:?}");
            }

            let climbing = send(
                port,
                to_apps(
                    port,
                    "GET",
                    "/apps/wiki/%2e%2e/secret",
                    &[("cookie", signed_in)],
                    "",
                ),
            )
            .await;
            assert_eq!(climbing.status(), StatusCode::BAD_REQUEST);

            let bare = send(port, to_apps(port, "GET", "/apps/wiki", &[], "")).await;
            assert_eq!(all(bare.headers(), "location"), ["/apps/wiki/"]);

            let websocket = [
                ("cookie", signed_in),
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ("sec-websocket-version", "13"),
            ];
            let unasked = send(
                port,
                to_apps(port, "GET", "/apps/wiki/socket", &websocket, ""),
            )
            .await;
            assert_eq!(unasked.status(), StatusCode::FORBIDDEN);
            let mut asked = websocket.to_vec();
            asked.push(("origin", &origin));
            let switched = send(port, to_apps(port, "GET", "/apps/wiki/socket", &asked, "")).await;
            assert_eq!(switched.status(), StatusCode::SWITCHING_PROTOCOLS);
            let mut socket = TokioIo::new(hyper::upgrade::on(switched).await.unwrap());
            socket.write_all(b"ping").await.unwrap();
            let mut word = [0u8; 4];
            socket.read_exact(&mut word).await.unwrap();
            assert_eq!(&word, b"ping");
        });
    }
}
