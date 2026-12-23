//! The web apps' port. A VPN user's browser reaches each internal web app
//! at /apps/<name>/ on an origin of its own, apart from the portal's, and
//! the proxy passes a request on when the helper says the browser's portal
//! session may open the app and the firewall policy lets its user reach it.
//! What passes between them is rewritten so the app's paths, redirects and
//! cookies stay under its prefix, and so no cookie of the panel or the
//! portal ever reaches an app.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::Extension;
use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{StatusCode, Uri, Version};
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

use super::{
    App, PERMISSIONS_POLICY, PORTAL_COOKIE, bad_request, cookie, failure, header_text, plain,
    portal_call, portal_who, see_other_to,
};
use crate::config::Host;
use crate::protocol::{OpenApp, PortalRequest, PortalResponse};
use crate::server::Peer;
use crate::webapps;

/// How long the helper's word that a portal session may open an app lasts
/// before the proxy asks again, and how often an open WebSocket is checked;
/// a sign-out at the portal ends a session's grants at once.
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

/// The cookie prefix that requires a cookie to have the path /, away from its
/// app's prefix. The panel's and the portal's cookies have it; an app's
/// are renamed with `HOST_COOKIE_STAND_IN`.
const HOST_COOKIE: &str = "__Host-";

/// What an app's `__Host-` cookie is called in the browser.
const HOST_COOKIE_STAND_IN: &str = "__Secure-ochost-";

/// Headers that describe one connection or one hop's exchange, never
/// passed on.
const HOP_BY_HOP: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
    "expect",
];

/// Request headers with which a browser could pose as the proxy, or steer
/// an app's own routing past the path it asked for; never passed on.
const UNTRUSTED: [&str; 10] = [
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-prefix",
    "x-forwarded-port",
    "x-forwarded-server",
    "x-real-ip",
    "x-original-url",
    "x-rewrite-url",
];

/// Response headers with which an app could reach past its own pages: clear
/// every cookie of the host, widen a service worker to the whole origin,
/// move the origin to another protocol or port, or set the host's HSTS.
const REACHING: [&str; 4] = [
    "clear-site-data",
    "service-worker-allowed",
    "alt-svc",
    "strict-transport-security",
];

/// GET /: the web apps' port has no page of its own; the portal lists the
/// apps.
pub(super) async fn home(State(app): State<App>) -> Response {
    match &app.portal_origin {
        Some(origin) => see_other_to(&format!("{origin}/")),
        None => plain(StatusCode::NOT_FOUND, "There is no page at this address."),
    }
}

/// GET /apps/{name}: the app's address with its slash, under which the
/// app's relative links resolve.
pub(super) async fn slash(Path(name): Path<String>) -> Response {
    match webapps::check_name(&name).is_ok() {
        true => see_other_to(&prefix(&name)),
        false => plain(StatusCode::NOT_FOUND, "There is no page at this address."),
    }
}

/// Any request under /apps/{name}/: passed on to the app when the
/// browser's portal session may open it.
pub(super) async fn serve(
    State(app): State<App>,
    Extension(Peer(peer)): Extension<Peer>,
    request: Request,
) -> Response {
    let path = request.uri().path().to_owned();
    let Some((name, rest)) = split(&path) else {
        return plain(StatusCode::NOT_FOUND, "There is no page at this address.");
    };
    if let Err(problem) = webapps::check_name(name).and_then(|()| check_rest(rest)) {
        return bad_request(&problem);
    }
    let session = match cookie(request.headers(), PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return to_sign_in(&app),
        Err(error) => return bad_request(&error),
    };
    match opened(&app, &session, name).await {
        Ok(Opened::App(open)) => pass(&app, peer, name, rest, open, session, request).await,
        Ok(Opened::Unreachable(reason)) => unreachable(name, &reason),
        Ok(Opened::Denied) => denied(&app, request.headers()).await,
        Err(error) => failure(&error),
    }
}

/// Ends every grant of the portal session `session`, at its sign-out.
pub(super) fn forget(session: &str) {
    let digest = crate::secret::digest(session);
    if !grants().load().contains_key(&digest) {
        return;
    }
    grants().rcu(|all| {
        let mut all = all.clone();
        all.remove(&digest);
        all
    });
}

/// The headers every response on the web apps' port goes out with. An app
/// keeps its own Content-Security-Policy, Cross-Origin-Embedder-Policy and
/// Cache-Control, which is no-store when it sends none; it keeps its
/// X-Frame-Options DENY, its Referrer-Policy no-referrer and its
/// Cross-Origin-Opener-Policy, and the rest are the proxy's.
pub(super) fn secure(headers: &mut HeaderMap, https: bool) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let denies = headers
        .get(header::X_FRAME_OPTIONS)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"deny"));
    if !denies {
        headers.insert(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("SAMEORIGIN"),
        );
    }
    let no_referrer = headers
        .get(header::REFERRER_POLICY)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"no-referrer"));
    if !no_referrer {
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        );
    }
    let opener = HeaderName::from_static("cross-origin-opener-policy");
    if !headers.contains_key(&opener) {
        headers.insert(opener, HeaderValue::from_static("same-origin-allow-popups"));
    }
    let fixed: [(HeaderName, &'static str); 3] = [
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("permissions-policy"),
            PERMISSIONS_POLICY,
        ),
        (
            HeaderName::from_static("x-permitted-cross-domain-policies"),
            "none",
        ),
    ];
    for (name, value) in fixed {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// The prefix an app is served under: `/apps/<name>/`.
fn prefix(name: &str) -> String {
    format!("/apps/{name}/")
}

/// An app's name and the rest of a path under its prefix, from
/// `/apps/<name>/<rest>`.
fn split(path: &str) -> Option<(&str, &str)> {
    path.strip_prefix("/apps/")?.split_once('/')
}

/// Refuses a path that would climb out of the app's base: one with a `.`
/// or `..` segment, written plainly or percent-encoded, between slashes or
/// backslashes, plain or encoded.
fn check_rest(rest: &str) -> Result<(), String> {
    let climbs = percent_decoded(rest)
        .split(['/', '\\'])
        .any(|segment| segment == "." || segment == "..");
    match climbs {
        true => Err(format!(
            "the path {rest} steps out of the app with a . or .. segment"
        )),
        false => Ok(()),
    }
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

/// The helper's word that a portal session may open an app, and until when
/// the proxy takes it without asking again.
#[derive(Clone)]
struct Grant {
    app: OpenApp,
    until: Instant,
}

/// One portal session's grants, by the app's name.
type SessionGrants = HashMap<String, Grant>;

/// Every session's grants, by the SHA-256 of its token, so the map contains
/// no token. Every worker reads it without waiting; a change replaces it
/// whole, copying the keys and the shared grants of the other sessions.
fn grants() -> &'static SwapCell<HashMap<[u8; 32], Arc<SessionGrants>>> {
    static GRANTS: OnceLock<SwapCell<HashMap<[u8; 32], Arc<SessionGrants>>>> = OnceLock::new();
    GRANTS.get_or_init(SwapCell::default)
}

/// What the helper says of a portal session opening an app.
enum Opened {
    App(OpenApp),
    Unreachable(String),
    Denied,
}

/// Whether `session` may open the app `name` now: from a grant younger than
/// GRANT_LIFETIME, or from the helper, whose grant is then kept.
async fn opened(app: &App, session: &str, name: &str) -> Result<Opened, String> {
    let digest = crate::secret::digest(session);
    let kept = grants()
        .load()
        .get(&digest)
        .and_then(|apps| apps.get(name))
        .filter(|grant| grant.until > Instant::now())
        .map(|grant| grant.app.clone());
    if let Some(open) = kept {
        return Ok(Opened::App(open));
    }
    let outcome = ask(app, session, name).await?;
    if let Opened::App(open) = &outcome {
        keep(digest, name, open);
    }
    Ok(outcome)
}

/// Keeps the helper's grant of `open` to the session with `digest` for the
/// app `name` for GRANT_LIFETIME, clearing out the expired grants once
/// there are many.
fn keep(digest: [u8; 32], name: &str, open: &OpenApp) {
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
        if all.values().map(|apps| apps.len()).sum::<usize>() >= MAX_GRANTS {
            all = all
                .into_iter()
                .filter_map(|(session, apps)| {
                    let fresh: SessionGrants = apps
                        .iter()
                        .filter(|(_name, grant)| grant.until > now)
                        .map(|(name, grant)| (name.clone(), grant.clone()))
                        .collect();
                    (!fresh.is_empty()).then(|| (session, Arc::new(fresh)))
                })
                .collect();
        }
        let mut apps = match all.get(&digest) {
            Some(apps) => SessionGrants::clone(apps),
            None => SessionGrants::new(),
        };
        apps.insert(name.to_owned(), grant.clone());
        all.insert(digest, Arc::new(apps));
        all
    });
}

/// The helper's reply to one web app request: settled, or the app's host
/// name, which it needs resolved.
enum Asked {
    Settled(Opened),
    Resolve { host: String, port: u16 },
}

/// Asks the helper whether `session` may open the app `name`, resolving
/// the app's host name when the helper needs its addresses.
async fn ask(app: &App, session: &str, name: &str) -> Result<Opened, String> {
    match ask_with(app, session, name, Vec::new()).await? {
        Asked::Settled(opened) => Ok(opened),
        Asked::Resolve { host, port } => match resolve(&host, port).await {
            Ok(addresses) => match ask_with(app, session, name, addresses).await? {
                Asked::Settled(opened) => Ok(opened),
                Asked::Resolve { host, .. } => Err(format!(
                    "the helper asked again for the addresses of {host}"
                )),
            },
            Err(reason) => Ok(Opened::Unreachable(reason)),
        },
    }
}

/// One web app request to the helper, with the addresses of the app's host
/// when they are known.
async fn ask_with(
    app: &App,
    session: &str,
    name: &str,
    addresses: Vec<IpAddr>,
) -> Result<Asked, String> {
    let request = PortalRequest::App {
        session: session.to_owned(),
        name: name.to_owned(),
        addresses,
    };
    match portal_call(app, request).await? {
        PortalResponse::App { app } => Ok(Asked::Settled(Opened::App(*app))),
        PortalResponse::AppHost { host, port } => Ok(Asked::Resolve { host, port }),
        PortalResponse::Unreachable { reason } => Ok(Asked::Settled(Opened::Unreachable(reason))),
        PortalResponse::Denied => Ok(Asked::Settled(Opened::Denied)),
        other => Err(format!(
            "the helper replied to a web app request with {other:?}"
        )),
    }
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

/// Sends the browser to the portal's sign-in page.
fn to_sign_in(app: &App) -> Response {
    match &app.portal_origin {
        Some(origin) => see_other_to(&format!("{origin}/login")),
        None => plain(StatusCode::NOT_FOUND, "There is no page at this address."),
    }
}

/// The response when the helper refuses: the portal's sign-in page for a
/// session that has ended, and no page for one that may not open the app.
async fn denied(app: &App, headers: &HeaderMap) -> Response {
    match portal_who(app, headers).await {
        Ok(Some(_signed_in)) => plain(StatusCode::NOT_FOUND, "There is no page at this address."),
        Ok(None) => to_sign_in(app),
        Err(error) => failure(&error),
    }
}

/// The page for an app the user may open but the server cannot reach.
fn unreachable(name: &str, reason: &str) -> Response {
    plain(
        StatusCode::BAD_GATEWAY,
        &format!("The web app {name} is unreachable: {reason}."),
    )
}

/// What rewriting a browser's request for an app needs to know.
struct Inbound<'a> {
    /// The browser's address.
    peer: IpAddr,
    /// "https", or "http" for the development server.
    scheme: &'a str,
    /// The Host the browser named, and the origin it makes with `scheme`.
    host: &'a str,
    origin: &'a str,
    /// The app's prefix, `/apps/<name>/`.
    prefix: &'a str,
    app: &'a OpenApp,
    /// The protocol the browser asks to switch to.
    upgrade: Option<&'a HeaderValue>,
}

/// Passes `request` on to the app at `open` and the app's response back,
/// joining the two connections when the app accepts a WebSocket.
async fn pass(
    app: &App,
    peer: IpAddr,
    name: &str,
    rest: &str,
    open: OpenApp,
    session: String,
    request: Request,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let host = match header_text(&parts.headers, &header::HOST) {
        Ok(Some(host)) => host.to_owned(),
        Ok(None) => return bad_request("the request names no host"),
        Err(error) => return bad_request(&error),
    };
    if too_long(&parts.headers) {
        return plain(
            StatusCode::PAYLOAD_TOO_LARGE,
            &format!(
                "A web app takes at most {} GiB in one request.",
                MAX_UPLOAD >> 30
            ),
        );
    }
    let prefix = prefix(name);
    let origin = format!("{}://{host}", app.scheme);
    let upgrade = upgrade_of(&parts.headers);
    let headers = request_headers(
        &parts.headers,
        &Inbound {
            peer,
            scheme: app.scheme,
            host: &host,
            origin: &origin,
            prefix: &prefix,
            app: &open,
            upgrade: upgrade.as_ref(),
        },
    );
    let target = upstream_path(&open.base, rest, parts.uri.query());
    let uri = match target.parse::<Uri>() {
        Ok(uri) => uri,
        Err(error) => {
            return bad_request(&format!(
                "{target} is not a path an app can be asked for: {error}"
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
    let mut sender = match connect(&open, name).await {
        Ok(sender) => sender,
        Err(reason) => return unreachable(name, &reason),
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
                &format!("The web app {name} did not respond: {error}."),
            );
        }
        Err(elapsed) => {
            return plain(
                StatusCode::GATEWAY_TIMEOUT,
                &format!(
                    "The web app {name} did not respond within {} seconds ({elapsed}).",
                    REPLY_TIMEOUT.as_secs()
                ),
            );
        }
    };
    match (
        from_app.status() == StatusCode::SWITCHING_PROTOCOLS,
        browser,
    ) {
        (true, Some(browser)) => tunnel(
            app.clone(),
            session,
            name.to_owned(),
            open,
            browser,
            from_app,
            &prefix,
        ),
        (true, None) => failure(&format!(
            "the web app {name} switched protocols on a request that asked for no switch"
        )),
        (false, _browser) => for_browser(from_app, &open, &prefix),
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

/// The app's response as the browser gets it: its headers rewritten for the
/// prefix, its body passed on as it arrives.
fn for_browser(from_app: hyper::Response<Incoming>, open: &OpenApp, prefix: &str) -> Response {
    let (parts, body) = from_app.into_parts();
    let mut response = Response::new(Body::new(body));
    *response.status_mut() = parts.status;
    *response.headers_mut() = response_headers(&parts.headers, open, prefix);
    response
}

/// Replies to the browser with the app's 101 and, once both sides have
/// switched, joins the two connections until either ends or the helper no
/// longer lets the session open the app.
fn tunnel(
    app: App,
    session: String,
    name: String,
    open: OpenApp,
    browser: OnUpgrade,
    mut from_app: hyper::Response<Incoming>,
    prefix: &str,
) -> Response {
    let upstream = hyper::upgrade::on(&mut from_app);
    let mut headers = response_headers(from_app.headers(), &open, prefix);
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    if let Some(protocol) = from_app.headers().get(header::UPGRADE) {
        headers.insert(header::UPGRADE, protocol.clone());
    }
    tokio::spawn(async move {
        if let Err(reason) = join(browser, upstream, &app, &session, &name, &open).await {
            crate::console::log_warn!("web", "a WebSocket to the web app {name} closed: {reason}");
        }
    });
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *response.headers_mut() = headers;
    response
}

/// Joins the browser's switched connection to the app's until either ends,
/// or until the helper stops letting `session` open the app.
async fn join(
    browser: OnUpgrade,
    upstream: OnUpgrade,
    app: &App,
    session: &str,
    name: &str,
    open: &OpenApp,
) -> Result<(), String> {
    let upstream = upstream
        .await
        .map_err(|error| format!("the app did not switch protocols: {error}"))?;
    let browser = browser
        .await
        .map_err(|error| format!("the browser did not switch protocols: {error}"))?;
    let mut upstream = TokioIo::new(upstream);
    let mut browser = TokioIo::new(browser);
    let copying = std::pin::pin!(tokio::io::copy_bidirectional(&mut browser, &mut upstream));
    let watching = std::pin::pin!(watch(app, session, name, open));
    match future::select(copying, watching).await {
        Either::Left((copied, _watching)) => copied.map(drop).map_err(|error| error.to_string()),
        Either::Right((reason, _copying)) => Err(reason),
    }
}

/// Waits while the helper keeps letting `session` open the app at the same
/// address, asking it every GRANT_LIFETIME, and says why it stopped.
async fn watch(app: &App, session: &str, name: &str, open: &OpenApp) -> String {
    loop {
        tokio::time::sleep(GRANT_LIFETIME).await;
        match ask(app, session, name).await {
            Ok(Opened::App(now)) if now.address == open.address && now.port == open.port => {}
            Ok(Opened::App(now)) => {
                return format!(
                    "the app moved to {}",
                    SocketAddr::new(now.address, now.port)
                );
            }
            Ok(Opened::Unreachable(reason)) => return reason,
            Ok(Opened::Denied) => {
                return "the portal session ended, or may no longer open the app".to_owned();
            }
            Err(error) => return error,
        }
    }
}

/// The path and query the app is asked for: what follows the app's prefix
/// in the browser's request, under the app's base path.
fn upstream_path(base: &str, rest: &str, query: Option<&str>) -> String {
    let mut path = format!("{base}{}", rest.trim_start_matches('/'));
    if let Some(query) = query.filter(|query| !query.is_empty()) {
        path.push('?');
        path.push_str(query);
    }
    path
}

/// The header names a Connection header lists, in lower case.
fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| {
            String::from_utf8_lossy(value.as_bytes())
                .split(',')
                .map(|token| token.trim().to_ascii_lowercase())
                .filter(|token| !token.is_empty())
                .collect::<Vec<String>>()
        })
        .collect()
}

/// The protocol a request asks to switch to: its Upgrade header, when its
/// Connection header lists upgrade.
fn upgrade_of(headers: &HeaderMap) -> Option<HeaderValue> {
    match connection_tokens(headers)
        .iter()
        .any(|token| token == "upgrade")
    {
        true => headers.get(header::UPGRADE).cloned(),
        false => None,
    }
}

/// The headers the app is sent: the browser's end-to-end headers, with the
/// app's own Host, the browser's cookies without any of the panel's or the
/// portal's, its Origin and Referer moved to the app's origin, and the
/// proxy's X-Forwarded headers in place of any the browser sent.
fn request_headers(from: &HeaderMap, inbound: &Inbound) -> HeaderMap {
    let listed = connection_tokens(from);
    let rewritten = [
        header::HOST,
        header::COOKIE,
        header::ORIGIN,
        header::REFERER,
    ];
    let mut out = HeaderMap::new();
    for (name, value) in from {
        let lower = name.as_str();
        let skipped = HOP_BY_HOP.contains(&lower)
            || UNTRUSTED.contains(&lower)
            || listed.iter().any(|token| token == lower)
            || rewritten.contains(name);
        if !skipped {
            out.append(name.clone(), value.clone());
        }
    }
    put(&mut out, header::HOST, &authority(inbound.app));
    let cookies: Vec<String> = from
        .get_all(header::COOKIE)
        .iter()
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .collect();
    if let Some(kept) = app_cookies(&cookies.join("; ")) {
        put(&mut out, header::COOKIE, &kept);
    }
    if let Some(origin) = from.get(header::ORIGIN) {
        match origin
            .as_bytes()
            .eq_ignore_ascii_case(inbound.origin.as_bytes())
        {
            true => put(&mut out, header::ORIGIN, &app_origin(inbound.app)),
            false => {
                out.insert(header::ORIGIN, origin.clone());
            }
        }
    }
    if let Some(referer) = from.get(header::REFERER)
        && let Some(moved) = referer_for_app(&String::from_utf8_lossy(referer.as_bytes()), inbound)
    {
        put(&mut out, header::REFERER, &moved);
    }
    put(
        &mut out,
        HeaderName::from_static("x-forwarded-for"),
        &inbound.peer.to_string(),
    );
    put(
        &mut out,
        HeaderName::from_static("x-forwarded-proto"),
        inbound.scheme,
    );
    put(
        &mut out,
        HeaderName::from_static("x-forwarded-host"),
        inbound.host,
    );
    put(
        &mut out,
        HeaderName::from_static("x-forwarded-prefix"),
        inbound.prefix.trim_end_matches('/'),
    );
    if let Some(protocol) = inbound.upgrade {
        out.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        out.insert(header::UPGRADE, protocol.clone());
    }
    out
}

/// Sets `name` to `text`, leaving it out when `text` is no header value.
fn put(headers: &mut HeaderMap, name: HeaderName, text: &str) {
    match HeaderValue::from_str(text) {
        Ok(value) => {
            headers.insert(name, value);
        }
        Err(error) => {
            crate::console::log_warn!(
                "web",
                "the {name} header {text:?} is not a header value: {error}"
            );
        }
    }
}

/// The Referer an app is sent for a page of the browser's: one under the
/// app's prefix moves to the app's own address; one of another app, or of
/// the apps' port itself, is left out; another site's passes as it is.
fn referer_for_app(referer: &str, inbound: &Inbound) -> Option<String> {
    let Some(path) = referer.strip_prefix(inbound.origin) else {
        return Some(referer.to_owned());
    };
    path.strip_prefix(inbound.prefix)
        .map(|rest| format!("{}{}{rest}", app_origin(inbound.app), inbound.app.base))
}

/// The app's host and port as its Host header names them, without the
/// port when it is the scheme's own.
fn authority(app: &OpenApp) -> String {
    let default = match app.scheme.as_str() {
        "https" => 443,
        _http => 80,
    };
    match app.port == default {
        true => app.host.clone(),
        false => format!("{}:{}", app.host, app.port),
    }
}

/// The app's origin as its own pages name it: `https://host[:port]`.
fn app_origin(app: &OpenApp) -> String {
    format!("{}://{}", app.scheme, authority(app))
}

/// The Cookie header an app is sent: the browser's cookies without any
/// `__Host-` cookie, which only the panel, the portal or another service at
/// the host name can have set, and with each of the app's own `__Host-`
/// cookies back under its name; none when nothing is left.
fn app_cookies(header: &str) -> Option<String> {
    let kept: Vec<String> = header
        .split(';')
        .map(str::trim)
        .filter(|pair| !pair.is_empty() && !starts_with_ignoring_case(pair, HOST_COOKIE))
        .map(|pair| match pair.strip_prefix(HOST_COOKIE_STAND_IN) {
            Some(rest) => format!("{HOST_COOKIE}{rest}"),
            None => pair.to_owned(),
        })
        .collect();
    match kept.is_empty() {
        true => None,
        false => Some(kept.join("; ")),
    }
}

/// Whether `text` starts with `start`, in any case.
fn starts_with_ignoring_case(text: &str, start: &str) -> bool {
    text.get(..start.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(start))
}

/// The headers the browser is sent with an app's response: its end-to-end
/// headers, its redirects, links and cookies moved under the prefix, and
/// none of the REACHING headers.
fn response_headers(from: &HeaderMap, app: &OpenApp, prefix: &str) -> HeaderMap {
    let listed = connection_tokens(from);
    let mut out = HeaderMap::new();
    for (name, value) in from {
        let lower = name.as_str();
        if HOP_BY_HOP.contains(&lower)
            || REACHING.contains(&lower)
            || listed.iter().any(|token| token == lower)
        {
            continue;
        }
        let text = String::from_utf8_lossy(value.as_bytes());
        let rewritten = if name == header::LOCATION || name == header::CONTENT_LOCATION {
            location(&text, app, prefix)
        } else if name == header::SET_COOKIE {
            set_cookie(&text, &app.base, prefix)
        } else if name == header::LINK {
            link(&text, app, prefix)
        } else {
            out.append(name.clone(), value.clone());
            continue;
        };
        match HeaderValue::from_str(&rewritten) {
            Ok(value) => {
                out.append(name.clone(), value);
            }
            Err(error) => {
                crate::console::log_warn!(
                    "web",
                    "the web app at {} sent a {name} header the proxy could not rewrite: {error}",
                    app.host
                );
            }
        }
    }
    out
}

/// A redirect's Location as the browser should follow it: one that points
/// into the app, by its own origin or by a path under its base, is moved
/// under the app's prefix; any other is left as it is.
fn location(value: &str, app: &OpenApp, prefix: &str) -> String {
    let origin = app_origin(app);
    let path = match value.strip_prefix(&origin) {
        Some(rest) if rest.is_empty() || rest.starts_with(['/', '?']) => rest,
        Some(_) | None if value.starts_with('/') && !value.starts_with("//") => value,
        Some(_) | None => return value.to_owned(),
    };
    let path = match path.is_empty() {
        true => "/",
        false => path,
    };
    match path.strip_prefix(&app.base) {
        Some(rest) => format!("{prefix}{rest}"),
        None if path == app.base.trim_end_matches('/') => prefix.to_owned(),
        None => value.to_owned(),
    }
}

/// A Link header with each `<target>` that points into the app moved under
/// its prefix, as `location` moves a redirect.
fn link(value: &str, app: &OpenApp, prefix: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find('<') {
        let Some(length) = rest[start..].find('>') else {
            break;
        };
        out.push_str(&rest[..=start]);
        out.push_str(&location(&rest[start + 1..start + length], app, prefix));
        rest = &rest[start + length..];
    }
    out.push_str(rest);
    out
}

/// A Set-Cookie value as the browser keeps it: its Path moved under the
/// app's prefix, or set to it; its Domain taken out and Secure added; and
/// an `__Host-` name renamed with HOST_COOKIE_STAND_IN, since that prefix
/// requires a cookie to have the path /.
fn set_cookie(value: &str, base: &str, prefix: &str) -> String {
    let (pair, attributes) = match value.split_once(';') {
        Some((pair, attributes)) => (pair.trim(), attributes),
        None => (value.trim(), ""),
    };
    let mut out = match starts_with_ignoring_case(pair, HOST_COOKIE) {
        true => format!("{HOST_COOKIE_STAND_IN}{}", &pair[HOST_COOKIE.len()..]),
        false => pair.to_owned(),
    };
    let mut path_set = false;
    let mut secure = false;
    for attribute in attributes
        .split(';')
        .map(str::trim)
        .filter(|attribute| !attribute.is_empty())
    {
        let name = match attribute.split_once('=') {
            Some((name, _value)) => name.trim(),
            None => attribute,
        };
        if name.eq_ignore_ascii_case("domain") {
            continue;
        }
        if name.eq_ignore_ascii_case("path") {
            let path = match attribute.split_once('=') {
                Some((_name, path)) => path.trim(),
                None => "/",
            };
            let under = match path.strip_prefix(base) {
                Some(rest) => format!("{prefix}{rest}"),
                None => prefix.to_owned(),
            };
            out.push_str(&format!("; Path={under}"));
            path_set = true;
            continue;
        }
        if name.eq_ignore_ascii_case("secure") {
            secure = true;
        }
        out.push_str("; ");
        out.push_str(attribute);
    }
    if !path_set {
        out.push_str(&format!("; Path={prefix}"));
    }
    if !secure {
        out.push_str("; Secure");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use axum::body::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::service::service_fn;
    use hyper_util::service::TowerToHyperService;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::client::{Helper, PendingReply};
    use crate::protocol::{Request as Call, Response as Reply};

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

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn all(map: &HeaderMap, name: &str) -> Vec<String> {
        map.get_all(name)
            .iter()
            .map(|value| value.to_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn a_path_names_its_app_and_the_rest() {
        assert_eq!(split("/apps/wiki/a/b"), Some(("wiki", "a/b")));
        assert_eq!(split("/apps/wiki/"), Some(("wiki", "")));
        assert_eq!(split("/apps/wiki"), None);
        assert_eq!(split("/other/wiki/"), None);
    }

    #[test]
    fn the_app_is_asked_for_the_rest_under_its_base() {
        assert_eq!(upstream_path("/docs/", "", None), "/docs/");
        assert_eq!(upstream_path("/docs/", "a/b", Some("q=1")), "/docs/a/b?q=1");
        assert_eq!(upstream_path("/", "/a", Some("")), "/a");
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
    fn redirects_into_the_app_move_under_its_prefix() {
        let app = wiki();
        let prefix = prefix("wiki");
        assert_eq!(
            location("https://wiki.lan/docs/page", &app, &prefix),
            "/apps/wiki/page"
        );
        assert_eq!(
            location("/docs/page?x=1", &app, &prefix),
            "/apps/wiki/page?x=1"
        );
        assert_eq!(location("/docs", &app, &prefix), "/apps/wiki/");
        assert_eq!(location("page2", &app, &prefix), "page2");
        assert_eq!(
            location("https://elsewhere.example/", &app, &prefix),
            "https://elsewhere.example/"
        );
        assert_eq!(location("/other", &app, &prefix), "/other");
        assert_eq!(
            location("//evil.example/x", &app, &prefix),
            "//evil.example/x"
        );
        let mut odd_port = wiki();
        odd_port.port = 8443;
        assert_eq!(
            location("https://wiki.lan:8443/docs/x", &odd_port, &prefix),
            "/apps/wiki/x"
        );
    }

    #[test]
    fn links_into_the_app_move_under_its_prefix() {
        let app = wiki();
        assert_eq!(
            link(
                "<https://wiki.lan/docs/a.css>; rel=preload, <https://cdn.example/b.js>; rel=preload",
                &app,
                "/apps/wiki/"
            ),
            "</apps/wiki/a.css>; rel=preload, <https://cdn.example/b.js>; rel=preload"
        );
        assert_eq!(link("<broken", &app, "/apps/wiki/"), "<broken");
    }

    #[test]
    fn cookies_stay_with_the_app_under_its_prefix() {
        assert_eq!(
            set_cookie(
                "sid=1; Path=/docs/admin; Domain=wiki.lan; HttpOnly",
                "/docs/",
                "/apps/wiki/"
            ),
            "sid=1; Path=/apps/wiki/admin; HttpOnly; Secure"
        );
        assert_eq!(
            set_cookie("sid=1; Secure", "/docs/", "/apps/wiki/"),
            "sid=1; Secure; Path=/apps/wiki/"
        );
        assert_eq!(
            set_cookie("sid=1; path=/", "/docs/", "/apps/wiki/"),
            "sid=1; Path=/apps/wiki/; Secure"
        );
        assert_eq!(
            set_cookie(
                "__Host-csrf=2; Path=/; Secure; SameSite=Strict",
                "/docs/",
                "/apps/wiki/"
            ),
            "__Secure-ochost-csrf=2; Path=/apps/wiki/; Secure; SameSite=Strict"
        );
    }

    #[test]
    fn no_panel_or_portal_cookie_reaches_an_app() {
        assert_eq!(
            app_cookies(
                "__Host-ocportal=secret; sid=1; __Secure-ochost-csrf=2; __host-ocpanel=admin; theme=dark"
            ),
            Some("sid=1; __Host-csrf=2; theme=dark".to_owned())
        );
        assert_eq!(
            app_cookies("__Host-ocportal=secret; __Host-ocpanel-pending=x"),
            None
        );
        assert_eq!(app_cookies(""), None);
    }

    #[test]
    fn the_app_gets_its_own_host_origin_and_the_proxys_forwarding() {
        let app = wiki();
        let browser = headers(&[
            ("host", "vpn.example.com:8448"),
            ("cookie", "__Host-ocportal=secret; sid=1"),
            ("origin", "https://vpn.example.com:8448"),
            ("referer", "https://vpn.example.com:8448/apps/wiki/page?x=1"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-real-ip", "203.0.113.9"),
            ("x-original-url", "/admin"),
            ("connection", "keep-alive, x-trace"),
            ("x-trace", "1"),
            ("keep-alive", "timeout=5"),
            ("accept", "text/html"),
        ]);
        let inbound = Inbound {
            peer: "198.51.100.4".parse().unwrap(),
            scheme: "https",
            host: "vpn.example.com:8448",
            origin: "https://vpn.example.com:8448",
            prefix: "/apps/wiki/",
            app: &app,
            upgrade: None,
        };
        let sent = request_headers(&browser, &inbound);
        assert_eq!(all(&sent, "host"), ["wiki.lan"]);
        assert_eq!(all(&sent, "cookie"), ["sid=1"]);
        assert_eq!(all(&sent, "origin"), ["https://wiki.lan"]);
        assert_eq!(all(&sent, "referer"), ["https://wiki.lan/docs/page?x=1"]);
        assert_eq!(all(&sent, "x-forwarded-for"), ["198.51.100.4"]);
        assert_eq!(all(&sent, "x-forwarded-proto"), ["https"]);
        assert_eq!(all(&sent, "x-forwarded-host"), ["vpn.example.com:8448"]);
        assert_eq!(all(&sent, "x-forwarded-prefix"), ["/apps/wiki"]);
        assert_eq!(all(&sent, "accept"), ["text/html"]);
        for gone in [
            "x-real-ip",
            "x-original-url",
            "connection",
            "x-trace",
            "keep-alive",
        ] {
            assert!(sent.get(gone).is_none(), "{gone}");
        }
    }

    #[test]
    fn another_apps_page_is_no_referer_and_other_sites_pass() {
        let app = wiki();
        let inbound = Inbound {
            peer: "198.51.100.4".parse().unwrap(),
            scheme: "https",
            host: "vpn.example.com:8448",
            origin: "https://vpn.example.com:8448",
            prefix: "/apps/wiki/",
            app: &app,
            upgrade: None,
        };
        assert_eq!(
            referer_for_app("https://vpn.example.com:8448/apps/nas/files", &inbound),
            None
        );
        assert_eq!(
            referer_for_app("https://search.example/?q=wiki", &inbound),
            Some("https://search.example/?q=wiki".to_owned())
        );
        let foreign = headers(&[
            ("host", "vpn.example.com:8448"),
            ("origin", "https://other.example"),
        ]);
        assert_eq!(
            all(&request_headers(&foreign, &inbound), "origin"),
            ["https://other.example"]
        );
    }

    #[test]
    fn a_websocket_asks_the_app_to_switch() {
        let app = wiki();
        let browser = headers(&[
            ("host", "vpn.example.com:8448"),
            ("connection", "Upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
        ]);
        let upgrade = upgrade_of(&browser);
        assert_eq!(upgrade, Some(HeaderValue::from_static("websocket")));
        let inbound = Inbound {
            peer: "198.51.100.4".parse().unwrap(),
            scheme: "https",
            host: "vpn.example.com:8448",
            origin: "https://vpn.example.com:8448",
            prefix: "/apps/wiki/",
            app: &app,
            upgrade: upgrade.as_ref(),
        };
        let sent = request_headers(&browser, &inbound);
        assert_eq!(all(&sent, "connection"), ["upgrade"]);
        assert_eq!(all(&sent, "upgrade"), ["websocket"]);
        assert_eq!(all(&sent, "sec-websocket-version"), ["13"]);
        assert_eq!(upgrade_of(&headers(&[("upgrade", "websocket")])), None);
    }

    #[test]
    fn an_apps_response_stays_within_its_prefix_and_its_own_pages() {
        let app = wiki();
        let from_app = headers(&[
            ("location", "https://wiki.lan/docs/next"),
            ("set-cookie", "a=1; Path=/docs/"),
            ("set-cookie", "__Host-b=2; Path=/; Secure"),
            ("link", "</docs/a.css>; rel=preload"),
            ("clear-site-data", "\"cookies\""),
            ("service-worker-allowed", "/"),
            ("alt-svc", "h3=\":443\""),
            (
                "strict-transport-security",
                "max-age=63072000; includeSubDomains",
            ),
            ("connection", "close, x-hop"),
            ("x-hop", "1"),
            ("transfer-encoding", "chunked"),
            ("content-type", "text/html"),
            ("content-security-policy", "default-src 'self'"),
        ]);
        let sent = response_headers(&from_app, &app, "/apps/wiki/");
        assert_eq!(all(&sent, "location"), ["/apps/wiki/next"]);
        assert_eq!(
            all(&sent, "set-cookie"),
            [
                "a=1; Path=/apps/wiki/; Secure",
                "__Secure-ochost-b=2; Path=/apps/wiki/; Secure"
            ]
        );
        assert_eq!(all(&sent, "link"), ["</apps/wiki/a.css>; rel=preload"]);
        assert_eq!(all(&sent, "content-type"), ["text/html"]);
        assert_eq!(
            all(&sent, "content-security-policy"),
            ["default-src 'self'"]
        );
        for gone in [
            "clear-site-data",
            "service-worker-allowed",
            "alt-svc",
            "strict-transport-security",
            "connection",
            "x-hop",
            "transfer-encoding",
        ] {
            assert!(sent.get(gone).is_none(), "{gone}");
        }
    }

    #[test]
    fn the_proxys_headers_keep_an_apps_stricter_own() {
        let mut plain_response = HeaderMap::new();
        secure(&mut plain_response, true);
        assert_eq!(all(&plain_response, "x-frame-options"), ["SAMEORIGIN"]);
        assert_eq!(all(&plain_response, "referrer-policy"), ["same-origin"]);
        assert_eq!(
            all(&plain_response, "cross-origin-opener-policy"),
            ["same-origin-allow-popups"]
        );
        assert_eq!(
            all(&plain_response, "cross-origin-resource-policy"),
            ["same-origin"]
        );
        assert_eq!(all(&plain_response, "cache-control"), ["no-store"]);
        assert_eq!(
            all(&plain_response, "strict-transport-security"),
            ["max-age=31536000"]
        );
        assert!(plain_response.get("content-security-policy").is_none());
        let mut strict = headers(&[
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cache-control", "public, max-age=600"),
            ("x-content-type-options", "off"),
        ]);
        secure(&mut strict, false);
        assert_eq!(all(&strict, "x-frame-options"), ["DENY"]);
        assert_eq!(all(&strict, "referrer-policy"), ["no-referrer"]);
        assert_eq!(all(&strict, "cross-origin-opener-policy"), ["same-origin"]);
        assert_eq!(all(&strict, "cache-control"), ["public, max-age=600"]);
        assert_eq!(all(&strict, "x-content-type-options"), ["nosniff"]);
        assert!(strict.get("strict-transport-security").is_none());
    }

    #[test]
    fn an_upload_past_the_limit_is_refused_before_it_is_sent() {
        assert!(!too_long(&headers(&[("content-length", "1024")])));
        assert!(too_long(&headers(&[("content-length", "1073741825")])));
        assert!(too_long(&headers(&[(
            "content-length",
            "99999999999999999999999"
        )])));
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
        let (a, b) = (
            crate::secret::digest("token-a"),
            crate::secret::digest("token-b"),
        );
        keep(a, "wiki", &wiki());
        keep(a, "nas", &wiki());
        keep(b, "wiki", &wiki());
        assert_eq!(grants().load().get(&a).map(|apps| apps.len()), Some(2));
        forget("token-a");
        let left = grants().load();
        assert!(!left.contains_key(&a));
        assert!(left.get(&b).is_some_and(|apps| apps.contains_key("wiki")));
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

    /// A helper that lets the portal session `token` open `open`, and
    /// knows no other session.
    fn helper(open: OpenApp) -> Helper {
        Helper::new(move |request| -> PendingReply {
            let open = open.clone();
            Box::pin(async move {
                match request {
                    Call::Portal {
                        request: PortalRequest::App { session, .. },
                    } if session == "token" => Ok(Reply::Portal {
                        response: PortalResponse::App {
                            app: Box::new(open),
                        },
                    }),
                    Call::Portal {
                        request: PortalRequest::App { .. } | PortalRequest::Whoami { .. },
                    } => Ok(Reply::Portal {
                        response: PortalResponse::Denied,
                    }),
                    other => Err(format!("the test helper was asked {other:?}")),
                }
            })
        })
    }

    /// Serves `router` on `listener` as the web apps' port serves it.
    async fn serve_router(listener: TcpListener, router: axum::Router) {
        loop {
            let (stream, from) = listener.accept().await.unwrap();
            let service =
                TowerToHyperService::new(router.clone().layer(Extension(Peer(from.ip()))));
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades(),
            );
        }
    }

    /// Sends `request` to the port `port` and returns the response.
    async fn send(port: u16, request: hyper::Request<Full<Bytes>>) -> hyper::Response<Incoming> {
        let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(connection.with_upgrades());
        sender.send_request(request).await.unwrap()
    }

    /// A request to the apps' port at `port`, with `pairs` as its headers.
    fn to_apps(
        port: u16,
        method: &str,
        path: &str,
        pairs: &[(&str, &str)],
        body: &'static str,
    ) -> hyper::Request<Full<Bytes>> {
        let mut request = hyper::Request::builder()
            .method(method)
            .uri(path)
            .header("host", format!("localhost:{port}"));
        for (name, value) in pairs {
            request = request.header(*name, *value);
        }
        request
            .body(Full::new(Bytes::from_static(body.as_bytes())))
            .unwrap()
    }

    async fn body_of(response: hyper::Response<Incoming>) -> String {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[test]
    fn requests_and_websockets_pass_through_to_the_app() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_port = upstream.local_addr().unwrap().port();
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
            let open = OpenApp {
                title: "Wiki".to_owned(),
                scheme: "http".to_owned(),
                host: "127.0.0.1".to_owned(),
                address: "127.0.0.1".parse().unwrap(),
                port: upstream_port,
                base: "/docs/".to_owned(),
                pin: None,
            };
            let app = App {
                helper: helper(open.clone()),
                bulk: helper(open),
                host: "localhost".to_owned(),
                other_hosts: Vec::new(),
                site: "web apps port",
                scheme: "http",
                assets: Arc::new(crate::assets::Assets::new()),
                ocserv_version: String::new(),
                image_version: String::new(),
                config_dir: String::new(),
                instance: String::new(),
                min_password_length: 12,
                portal_passkeys: false,
                portal_origin: Some("http://localhost:1".to_owned()),
                apps_origin: None,
                access: None,
                views: None,
            };
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(serve_router(listener, super::super::apps_router(app)));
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

            for cookie in ["sid=1", "__Host-ocportal=ended"] {
                let away = send(
                    port,
                    to_apps(port, "GET", "/apps/wiki/", &[("cookie", cookie)], ""),
                )
                .await;
                assert_eq!(away.status(), StatusCode::SEE_OTHER, "{cookie}");
                assert_eq!(
                    all(away.headers(), "location"),
                    ["http://localhost:1/login"]
                );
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
