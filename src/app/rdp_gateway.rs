//! The user portal's RDP desktops, at /rdp/<name>/: the page that runs
//! ocpanel's own RDP client, for a whole desktop or the program an entry
//! names, and the WebSocket at /rdp/<name>/socket where this process is the
//! client's RDCleanPath gateway. The page reads the desktop's
//! TLS certificate when it loads, and the user accepts a new or changed one
//! there before the client connects. The gateway connects to the desktop the
//! helper allows, never to the address the client names, relays the X.224
//! exchange, starts TLS that accepts only the certificate the user accepted,
//! replies to the client with the desktop's confirm and certificate chain,
//! and then relays the session's bytes both ways. With NLA the client sends the
//! password only inside CredSSP, which this process cannot read; a desktop
//! that offers TLS alone receives it in the Client Info PDU, which passes
//! through this process. It is never kept.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use futures_util::{SinkExt, StreamExt};
use ironrdp_rdcleanpath::RDCleanPathPdu;
use subetha_core::SwapCell;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::*;
use crate::config::Host;
use crate::protocol::{OpenRdp, Visit};
use crate::rdpwire::{self, Security};

/// How often a viewer checks with the helper that its user may still open the
/// desktop, as the terminals and VNC viewers do.
const CHECK_EVERY: Duration = Duration::from_secs(30);

/// How long the client may take to send its RDCleanPath request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// The largest message the browser may send.
const MAX_MESSAGE: usize = 1024 * 1024;

/// The most bytes of the desktop's output one frame to the browser contains.
const READ_SIZE: usize = 64 * 1024;

/// The longest reason a close frame can contain, in bytes.
const MAX_REASON: usize = 123;

/// The close code of a viewer that ended on a problem.
const FAILED: u16 = 4000;

/// The close code of a viewer whose portal session ended.
const SESSION_ENDED: u16 = 4001;

/// Writes an INFO line from the web process, its message made as format!
/// makes one: for the ends of viewers, which are no fault.
macro_rules! note {
    ($($message:tt)+) => {
        crate::console::note("web", &format!($($message)+))
    };
}

#[derive(Template)]
#[template(path = "portal_rdp.html")]
struct RdpView {
    title: String,
    page: PageLinks,
    bar: PortalBar,
    name: String,
    desktop_title: String,
    place: String,
    /// Why the desktop cannot open, instead of the viewer.
    problem: Option<String>,
    import_map: String,
    script: crate::assets::Linked,
    /// The certificate the user accepted, as the portal keeps it; empty
    /// while the dialog asks for one.
    accepted: String,
    /// The portal user's name, which the sign-in dialog starts with.
    user: String,
    /// The certificate the desktop presents, when the user has not accepted
    /// it yet.
    certificate: Option<CertificateView>,
    /// The program the page opens as a RemoteApp; empty for the whole
    /// desktop.
    program: String,
    /// The RemoteApp client's WebAssembly, which the page fetches with its
    /// integrity.
    wasm: crate::assets::Linked,
}

/// A certificate as its dialog shows it.
struct CertificateView {
    key: String,
    state: &'static str,
    pill: &'static str,
    subject: String,
    issuer: String,
    expires: String,
    fingerprint: String,
    hint: &'static str,
}

/// What the helper says of a portal session opening an RDP desktop.
enum Granted {
    Open(OpenRdp),
    /// The desktop needs a passkey, a one-time code or a compliant device
    /// first.
    Confirm,
    Unreachable(String),
    Denied,
    /// The portal session ended.
    Expired,
}

/// What the client gets when the handshake stops: an RDCleanPath error with
/// a code, the desktop's refusal of its negotiation, or nothing.
enum HandshakeStop {
    Code(u16),
    Negotiation(Vec<u8>),
    Nothing,
}

/// The page's Content-Security-Policy: the portal's, with the import map
/// admitted by its hash, `import_map`, and WebAssembly, which the RDP client
/// runs. The client fetches its WebAssembly from the portal and connects to
/// the portal's socket alone.
fn content_security_policy(import_map: &str) -> String {
    format!(
        "default-src 'none'; script-src 'self' 'wasm-unsafe-eval' {import_map}; \
         style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; \
         form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )
}

/// The viewer page for the RDP desktop `name`, with the dialog for its
/// certificate when the user has not accepted the one it presents.
pub(super) async fn page(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let (user, csrf) = match portal_call(
        &app,
        PortalRequest::Whoami {
            session: session.clone(),
        },
    )
    .await
    {
        Ok(PortalResponse::User {
            user,
            scope: PortalScope::Full,
            csrf,
            ..
        }) => (user, csrf),
        Ok(PortalResponse::User { .. }) => return see_other("/", &[]),
        Ok(PortalResponse::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a portal session check with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let open = match grant(&app, &session, &name, &[], Visit::Opening).await {
        Ok(Granted::Open(open)) => Ok(open),
        Ok(Granted::Confirm) => {
            return see_other_to(&confirm_page::address(&format!("/rdp/{name}/")));
        }
        Ok(Granted::Unreachable(reason)) => {
            Err(format!("Cannot connect to the desktop {name}: {reason}."))
        }
        Ok(Granted::Denied) => return not_found().await,
        Ok(Granted::Expired) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let (desktop_title, place, accepted, certificate, problem, program) = match open {
        Ok(open) => {
            let address = SocketAddr::new(open.address, open.port);
            match rdpwire::probe(address, &Host::Address(open.address)).await {
                Ok(presented) => {
                    let known = accepted_certificate(&session, &name, open.known_certificate);
                    let (certificate, accepted) = match known {
                        Some(known) if known == presented.key => (None, known),
                        Some(_) => (Some(certificate_view(presented, true)), String::new()),
                        None => (Some(certificate_view(presented, false)), String::new()),
                    };
                    (
                        open.title,
                        open.place,
                        accepted,
                        certificate,
                        None,
                        open.program,
                    )
                }
                Err(error) => (
                    open.title,
                    open.place,
                    String::new(),
                    None,
                    Some(sentence(&format!("the desktop cannot be opened: {error}"))),
                    open.program,
                ),
            }
        }
        Err(problem) => (
            name.clone(),
            String::new(),
            String::new(),
            None,
            Some(problem),
            String::new(),
        ),
    };
    let assets = &app.assets;
    let policy = match HeaderValue::from_str(&content_security_policy(assets.import_map_source())) {
        Ok(policy) => policy,
        Err(error) => return failure(&format!("the desktop page's policy is no header: {error}")),
    };
    let mut response = html(&RdpView {
        title: format!("{desktop_title} - Desktop"),
        page: app.links(),
        bar: portal_bar(&app, user.clone(), "/", true, csrf),
        name,
        desktop_title,
        place,
        problem,
        import_map: assets.import_map().to_owned(),
        script: assets.linked("rdp.js"),
        accepted,
        user,
        certificate,
        program,
        wasm: assets.linked(crate::assets::REMOTEAPP_WASM),
    });
    response.extensions_mut().insert(PagePolicy(policy));
    response
}

/// The dialog's view of the certificate the desktop presents, marked
/// Changed when the user accepted another certificate for the desktop and
/// New when they accepted none.
fn certificate_view(presented: rdpwire::Presented, changed: bool) -> CertificateView {
    CertificateView {
        key: presented.key,
        state: if changed { "Changed" } else { "New" },
        pill: if changed { "pill-warn" } else { "pill-info" },
        subject: presented.subject,
        issuer: presented.issuer,
        expires: presented.expires,
        fingerprint: presented.fingerprint,
        hint: if changed {
            "It differs from the certificate you accepted before."
        } else {
            "Compare its fingerprint with the one the desktop's admin gives."
        },
    }
}

#[derive(Deserialize)]
pub(super) struct TrustForm {
    certificate: String,
}

/// Keeps the certificate the user accepted for the RDP desktop `name`.
pub(super) async fn trust(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<TrustForm>,
) -> Response {
    let session = match same_page_session(&app, &headers) {
        Ok(session) => session,
        Err(refused) => return *refused,
    };
    if let Err(message) = crate::rdpdesktops::check_certificate(&form.certificate) {
        return plain(StatusCode::BAD_REQUEST, &sentence(&message));
    }
    let key = viewer_key(&session, &name);
    match portal_call(
        &app,
        PortalRequest::RdpTrust {
            session,
            name,
            certificate: form.certificate.clone(),
        },
    )
    .await
    {
        Ok(PortalResponse::Done) => {
            drop_certificate(&key);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(PortalResponse::Invalid { message }) => {
            // The certificate is well formed, so this is the refusal of a
            // server that takes no changes now.
            note!("an accepted desktop certificate is trusted for its session only: {message}");
            keep_certificate(key, form.certificate);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(PortalResponse::Denied) => plain(StatusCode::FORBIDDEN, "Sign in to the portal first."),
        Ok(other) => failure(&format!(
            "the helper replied to an accepted desktop certificate with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Notes that the user gave the open RDP desktop `name` input, which keeps
/// the portal session alive at the viewer's next check.
pub(super) async fn active(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match same_page_session(&app, &headers) {
        Ok(session) => session,
        Err(refused) => return *refused,
    };
    let reported =
        crate::fanout::Item::RdpActive(crate::secret::digest(&session), desktop_key(&name));
    if let Err(error) = crate::fanout::publish(reported) {
        crate::console::log_warn!(
            "web",
            "an RDP page's input report went to no viewer: {error}"
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

/// The portal session of a request sent from the portal's own pages.
fn same_page_session(app: &App, headers: &HeaderMap) -> Result<String, Box<Response>> {
    let host = host_of(app, headers)?;
    if let Some(refused) = foreign(
        app,
        headers,
        host,
        "Desktops open only from the portal's own pages.",
    ) {
        return Err(Box::new(refused));
    }
    match cookie(headers, PORTAL_COOKIE) {
        Ok(Some(session)) => Ok(session),
        Ok(None) => Err(Box::new(plain(
            StatusCode::FORBIDDEN,
            "Sign in to the portal first.",
        ))),
        Err(error) => Err(Box::new(bad_request(&error))),
    }
}

/// The gateway's WebSocket, opened only from the portal's own pages by a
/// session whose user may open the desktop and has accepted its
/// certificate.
pub(super) async fn socket(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let session = match same_page_session(&app, &headers) {
        Ok(session) => session,
        Err(refused) => return *refused,
    };
    let upgrade = upgrade
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE);
    let open = match grant(&app, &session, &name, &[], Visit::Opening).await {
        Ok(Granted::Open(open)) => open,
        Ok(Granted::Confirm) => return upgrade.on_upgrade(unconfirmed),
        Ok(Granted::Unreachable(reason)) => {
            return plain(
                StatusCode::FORBIDDEN,
                &format!("Cannot connect to the desktop {name}: {reason}."),
            );
        }
        Ok(Granted::Denied) => return not_found().await,
        Ok(Granted::Expired) => {
            return plain(StatusCode::FORBIDDEN, "Sign in to the portal first.");
        }
        Err(error) => return failure(&error),
    };
    let Some(accepted) = accepted_certificate(&session, &name, open.known_certificate.clone())
    else {
        return plain(
            StatusCode::FORBIDDEN,
            "Accept the desktop's certificate first.",
        );
    };
    upgrade.on_upgrade(move |socket| run(app, session, name, open, accepted, socket))
}

/// Tells the client of a desktop that needs a passkey, a one-time code or a
/// compliant device first, once its request has come, and closes the socket.
async fn unconfirmed(mut socket: WebSocket) {
    let stop = match client_request(&mut socket).await {
        Ok(_request) => HandshakeStop::Code(rdpwire::UNCONFIRMED),
        Err((_end, stop)) => stop,
    };
    if let Some(bytes) = encoded(stop) {
        tell(&mut socket, Message::Binary(Bytes::from(bytes))).await;
    }
    tell(&mut socket, Message::Close(None)).await;
}

/// Where the portal session's user may connect for the RDP desktop `name`:
/// at one of `addresses`, or for none, at the desktop's own address or one
/// its name resolves to. `visit` says whether the user opens the desktop
/// now, or has it open and gave it input since the last check; either use
/// keeps the portal session alive.
async fn grant(
    app: &App,
    session: &str,
    name: &str,
    addresses: &[IpAddr],
    visit: Visit,
) -> Result<Granted, String> {
    let asked = |addresses: Vec<IpAddr>| PortalRequest::Rdp {
        session: session.to_owned(),
        name: name.to_owned(),
        addresses,
        visit,
    };
    let reply = match portal_call(app, asked(addresses.to_vec())).await? {
        PortalResponse::AppHost { host, port } => {
            let found = resolve(&host, port).await;
            if found.is_empty() {
                return Ok(Granted::Unreachable(format!(
                    "{host} resolves to no address"
                )));
            }
            portal_call(app, asked(found)).await?
        }
        other => other,
    };
    Ok(match reply {
        PortalResponse::Rdp { rdp } => Granted::Open(*rdp),
        PortalResponse::Confirm => Granted::Confirm,
        PortalResponse::Unreachable { reason } => Granted::Unreachable(reason),
        PortalResponse::Denied => Granted::Denied,
        PortalResponse::Expired => Granted::Expired,
        other => {
            return Err(format!(
                "the helper replied to an RDP viewer's check with {other:?}"
            ));
        }
    })
}

/// The addresses `host` resolves to, none when it does not resolve in time.
async fn resolve(host: &str, port: u16) -> Vec<IpAddr> {
    match tokio::time::timeout(rdpwire::STEP_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(found)) => found.map(|address| address.ip()).collect(),
        Ok(Err(error)) => {
            crate::console::log_warn!("web", "the RDP desktop {host} did not resolve: {error}");
            Vec::new()
        }
        Err(elapsed) => {
            crate::console::log_warn!("web", "the RDP desktop {host} did not resolve: {elapsed}");
            Vec::new()
        }
    }
}

/// What a viewer's gateway acts on, in the order it happens.
#[derive(Debug)]
enum Control {
    /// One side ended.
    Ended(End),
    /// The page reported the user's input.
    Active,
    /// Time to check with the helper again.
    Check,
    /// The portal session signed out.
    SignedOut,
}

/// Why an RDP viewer ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// The client's RDCleanPath request was missing or malformed.
    BadRequest(String),
    /// The desktop did not respond, for the reason given.
    NoResponse(String),
    /// The desktop refused the security the client requested.
    Refused,
    /// The desktop offers only classic RDP security.
    Classic,
    /// The desktop's certificate is not the one the user accepted.
    CertificateChanged,
    /// The TLS handshake with the desktop failed.
    TlsFailed(String),
    /// The helper did not let the session start the viewer.
    NotAllowed,
    /// The check with the helper failed, for the reason given.
    HelperFailed(String),
    DesktopClosed,
    /// The connection to the desktop failed, for the reason given.
    DesktopFailed(String),
    BrowserClosed,
    /// The browser's connection failed, for the reason given.
    BrowserFailed(String),
    SignedOut,
    /// The portal session ended, idle for too long or past its lifetime.
    SessionExpired,
    /// The helper no longer lets the session open the desktop.
    AccessEnded,
    Moved,
    /// The firewall policy no longer lets the user connect to the desktop.
    Unreachable(String),
}

impl End {
    /// The sentence the page shows.
    fn shown(&self) -> String {
        match self {
            End::BadRequest(_) | End::HelperFailed(_) => {
                "The portal could not open the desktop.".to_owned()
            }
            End::NoResponse(_) => "The desktop did not respond.".to_owned(),
            End::Refused => "The desktop refused TLS and NLA.".to_owned(),
            End::Classic => "The desktop offers only classic RDP security.".to_owned(),
            End::CertificateChanged => "The desktop's certificate changed.".to_owned(),
            End::TlsFailed(_) => "The desktop's TLS failed.".to_owned(),
            End::NotAllowed | End::AccessEnded => "You can no longer open this desktop.".to_owned(),
            End::DesktopClosed => "The desktop closed the connection.".to_owned(),
            End::DesktopFailed(_) | End::BrowserFailed(_) => {
                "The connection to the desktop failed.".to_owned()
            }
            End::BrowserClosed => "The viewer closed.".to_owned(),
            End::SignedOut => "You signed out of the portal.".to_owned(),
            End::SessionExpired => "Your portal session expired.".to_owned(),
            End::Moved => "The desktop's address changed.".to_owned(),
            End::Unreachable(reason) => {
                sentence(&format!("cannot connect to the desktop: {reason}"))
            }
        }
    }

    /// What the audit log and the web process's log record.
    fn recorded(&self) -> String {
        match self {
            End::BadRequest(why) => format!("the client's request was refused: {why}"),
            End::NoResponse(why) => format!("the desktop did not respond at {why}"),
            End::Refused => "the desktop refused TLS and NLA".to_owned(),
            End::Classic => "the desktop offers only classic RDP security".to_owned(),
            End::CertificateChanged => {
                "the desktop's certificate is not the one accepted for it".to_owned()
            }
            End::TlsFailed(why) => format!("the desktop's TLS failed: {why}"),
            End::NotAllowed => "the portal session may not open the desktop".to_owned(),
            End::HelperFailed(why) => format!("the check with the helper failed: {why}"),
            End::DesktopClosed => "the desktop closed the connection".to_owned(),
            End::DesktopFailed(why) => format!("the connection to the desktop failed: {why}"),
            End::BrowserClosed => "the browser closed the viewer".to_owned(),
            End::BrowserFailed(why) => format!("the browser's connection failed: {why}"),
            End::SignedOut => "the portal session signed out".to_owned(),
            End::SessionExpired => "the portal session expired".to_owned(),
            End::AccessEnded => "the portal session may no longer open the desktop".to_owned(),
            End::Moved => "the desktop's address changed".to_owned(),
            End::Unreachable(reason) => format!("access to the desktop ended: {reason}"),
        }
    }

    /// Whether the page shows the end as a problem rather than a notice.
    fn failed(&self) -> bool {
        !matches!(
            self,
            End::DesktopClosed
                | End::BrowserClosed
                | End::SignedOut
                | End::SessionExpired
                | End::Moved
        )
    }
}

/// The close frame that tells the page why its viewer ended: the sentence
/// the page shows, cut to the length a close frame allows, with the code
/// [`SESSION_ENDED`] for an end of the portal session and [`FAILED`] for an
/// end the page shows as a problem.
fn closing(end: &End) -> Message {
    let mut text = end.shown();
    if text.len() > MAX_REASON {
        let mut cut = MAX_REASON - '…'.len_utf8();
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push('…');
    }
    let code = if matches!(end, End::SignedOut | End::SessionExpired) {
        SESSION_ENDED
    } else if end.failed() {
        FAILED
    } else {
        close_code::NORMAL
    };
    Message::Close(Some(CloseFrame {
        code,
        reason: text.into(),
    }))
}

/// The DER of `stop`, or none for nothing to send or a reply that could
/// not be written, which the log records.
fn encoded(stop: HandshakeStop) -> Option<Vec<u8>> {
    let written = match stop {
        HandshakeStop::Nothing => return None,
        HandshakeStop::Code(code) => rdpwire::error_reply(code),
        HandshakeStop::Negotiation(confirm) => RDCleanPathPdu::new_negotiation_error(confirm)
            .and_then(|pdu| pdu.to_der())
            .map_err(|error| error.to_string()),
    };
    match written {
        Ok(bytes) => Some(bytes),
        Err(error) => {
            crate::console::log_warn!("web", "an RDCleanPath reply could not be written: {error}");
            None
        }
    }
}

/// Sends `message` to the browser, noting a failure, which ends nothing
/// more than the viewer already is.
async fn tell(socket: &mut WebSocket, message: Message) {
    match socket.send(message).await {
        Ok(()) => {}
        Err(error) => note!("an RDP viewer's browser left: {error}"),
    }
}

/// Runs one viewer from the upgraded socket to its close: the RDCleanPath
/// handshake, then the session's bytes both ways.
async fn run(
    app: App,
    session: String,
    name: String,
    open: OpenRdp,
    accepted: String,
    mut socket: WebSocket,
) {
    let (tls, reply) = match handshake(&mut socket, &open, &accepted).await {
        Ok(ready) => ready,
        Err((end, stop)) => {
            note!("an RDP viewer of {name} ended: {}", end.recorded());
            if let Some(bytes) = encoded(stop) {
                tell(&mut socket, Message::Binary(Bytes::from(bytes))).await;
            }
            tell(&mut socket, closing(&end)).await;
            return;
        }
    };
    let viewer = match portal_call(
        &app,
        PortalRequest::RdpStarted {
            session: session.clone(),
            name: name.clone(),
            address: open.address,
        },
    )
    .await
    {
        Ok(PortalResponse::Viewer { viewer }) => viewer,
        Ok(PortalResponse::Denied) => {
            tell(&mut socket, closing(&End::NotAllowed)).await;
            return;
        }
        Ok(other) => {
            let end = End::HelperFailed(format!("it replied to a viewer's start with {other:?}"));
            tell(&mut socket, closing(&end)).await;
            return;
        }
        Err(error) => {
            tell(&mut socket, closing(&End::HelperFailed(error))).await;
            return;
        }
    };
    tell(&mut socket, Message::Binary(Bytes::from(reply))).await;
    let (mut from_desktop, mut to_desktop) = tokio::io::split(tls);
    let (mut sink, mut stream) = socket.split();
    let (controls, mut inbox) = mpsc::channel::<Control>(16);
    let listed = (crate::secret::digest(&session), desktop_key(&name));
    register(listed, controls.clone());
    let upstream = {
        let controls = controls.clone();
        tokio::spawn(async move {
            let end = loop {
                match stream.next().await {
                    Some(Ok(Message::Binary(bytes))) => match to_desktop.write_all(&bytes).await {
                        Ok(()) => {}
                        Err(error) => break End::DesktopFailed(error.to_string()),
                    },
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Text(_))) => {}
                    Some(Ok(Message::Close(..))) | None => break End::BrowserClosed,
                    Some(Err(error)) => break End::BrowserFailed(error.to_string()),
                }
            };
            match controls.send(Control::Ended(end)).await {
                Ok(()) => {}
                Err(unsent) => note!("an RDP viewer ended before its browser: {unsent}"),
            }
        })
    };
    let (out, mut outbox) = mpsc::channel::<Message>(16);
    let downstream = {
        let controls = controls.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; READ_SIZE];
            let end = loop {
                match from_desktop.read(&mut buffer).await {
                    Ok(0) => break End::DesktopClosed,
                    Ok(read) => {
                        let frame = Message::Binary(Bytes::copy_from_slice(&buffer[..read]));
                        if out.send(frame).await.is_err() {
                            break End::BrowserClosed;
                        }
                    }
                    Err(error) => break End::DesktopFailed(error.to_string()),
                }
            };
            match controls.send(Control::Ended(end)).await {
                Ok(()) => {}
                Err(unsent) => note!("an RDP viewer ended before its desktop: {unsent}"),
            }
        })
    };
    let ticker = {
        let controls = controls.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(CHECK_EVERY).await;
                if controls.send(Control::Check).await.is_err() {
                    break;
                }
            }
        })
    };
    // Whether the page reported input since the last check.
    let mut active = false;
    let end = loop {
        tokio::select! {
            message = outbox.recv() => match message {
                Some(message) => {
                    if let Err(error) = sink.send(message).await {
                        break End::BrowserFailed(error.to_string());
                    }
                }
                None => break End::DesktopClosed,
            },
            control = inbox.recv() => match control {
                None => break End::BrowserClosed,
                Some(Control::Ended(end)) => break end,
                Some(Control::Active) => active = true,
                Some(Control::SignedOut) => break End::SignedOut,
                Some(Control::Check) => {
                    let visit = Visit::Open { active: std::mem::take(&mut active) };
                    match grant(&app, &session, &name, &[open.address], visit).await {
                        Ok(Granted::Open(now))
                            if now.address == open.address && now.port == open.port => {}
                        Ok(Granted::Open(_moved)) => break End::Moved,
                        Ok(Granted::Unreachable(reason)) => break End::Unreachable(reason),
                        Ok(Granted::Denied | Granted::Confirm) => break End::AccessEnded,
                        Ok(Granted::Expired) => break End::SessionExpired,
                        Err(error) => break End::HelperFailed(error),
                    }
                }
            },
        }
    };
    ticker.abort();
    upstream.abort();
    downstream.abort();
    unregister(&listed, &controls);
    if !matches!(end, End::BrowserClosed) {
        match sink.send(closing(&end)).await {
            Ok(()) => {}
            Err(error) => note!("an RDP viewer's close was not sent: {error}"),
        }
    }
    match sink.close().await {
        Ok(()) => {}
        Err(error) => note!("an RDP viewer's socket did not close cleanly: {error}"),
    }
    match portal_call(
        &app,
        PortalRequest::RdpEnded {
            viewer,
            reason: end.recorded(),
        },
    )
    .await
    {
        Ok(PortalResponse::Done) => {}
        Ok(other) => crate::console::log_warn!(
            "web",
            "the helper replied to an RDP viewer's end with {other:?}"
        ),
        Err(error) => {
            crate::console::log_warn!("web", "an RDP viewer's end was not recorded: {error}")
        }
    }
}

/// The code for a handshake that failed with no code of its own.
fn general() -> HandshakeStop {
    HandshakeStop::Code(ironrdp_rdcleanpath::GENERAL_ERROR_CODE)
}

/// The client's RDCleanPath request, or why the viewer ends with what the
/// client gets.
async fn client_request(socket: &mut WebSocket) -> Result<RDCleanPathPdu, (End, HandshakeStop)> {
    let mut received = Vec::new();
    loop {
        match rdpwire::request(&received) {
            Ok(Some((request, _))) => return Ok(request),
            Ok(None) => {}
            Err(why) => return Err((End::BadRequest(why), general())),
        }
        match tokio::time::timeout(REQUEST_TIMEOUT, socket.recv()).await {
            Ok(Some(Ok(Message::Binary(bytes)))) => received.extend_from_slice(&bytes),
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
            Ok(Some(Ok(Message::Close(..)))) | Ok(None) => {
                return Err((End::BrowserClosed, HandshakeStop::Nothing));
            }
            Ok(Some(Ok(Message::Text(_)))) => {
                return Err((
                    End::BadRequest("the client sent text".to_owned()),
                    general(),
                ));
            }
            Ok(Some(Err(error))) => {
                return Err((
                    End::BrowserFailed(error.to_string()),
                    HandshakeStop::Nothing,
                ));
            }
            Err(elapsed) => {
                return Err((
                    End::BadRequest(format!("no request in time: {elapsed}")),
                    general(),
                ));
            }
        }
    }
}

/// The RDCleanPath handshake: the client's request, the desktop's X.224
/// confirm and TLS that accepts only `accepted`. Gives the TLS stream and the reply
/// for the client, or why the viewer ends with what the client gets.
async fn handshake(
    socket: &mut WebSocket,
    open: &OpenRdp,
    accepted: &str,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Vec<u8>), (End, HandshakeStop)> {
    let request = client_request(socket).await?;
    if request.preconnection_blob.is_some() {
        return Err((
            End::BadRequest("the client sent a preconnection blob".to_owned()),
            HandshakeStop::Code(rdpwire::NOT_TAKEN),
        ));
    }
    let Some(x224) = request
        .x224_connection_pdu
        .as_ref()
        .map(|pdu| pdu.as_bytes().to_vec())
    else {
        return Err((
            End::BadRequest("the client's request has no X.224 connection request".to_owned()),
            general(),
        ));
    };
    let address = SocketAddr::new(open.address, open.port);
    let unreachable = || HandshakeStop::Code(ironrdp_rdcleanpath::TARGET_UNREACHABLE_ERROR_CODE);
    let mut stream =
        match tokio::time::timeout(rdpwire::STEP_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(why)) => {
                return Err((End::NoResponse(format!("{address}: {why}")), unreachable()));
            }
            Err(elapsed) => {
                return Err((
                    End::NoResponse(format!("{address}: {elapsed}")),
                    unreachable(),
                ));
            }
        };
    if let Err(why) = stream.set_nodelay(true) {
        crate::console::log_warn!("web", "an RDP viewer's connection: {why}");
    }
    if let Err(why) = stream.write_all(&x224).await {
        return Err((End::DesktopFailed(why.to_string()), general()));
    }
    let confirm =
        match tokio::time::timeout(rdpwire::STEP_TIMEOUT, rdpwire::read_tpkt(&mut stream, 1024))
            .await
        {
            Ok(Ok(confirm)) => confirm,
            Ok(Err(why)) => return Err((End::DesktopFailed(why), general())),
            Err(elapsed) => {
                return Err((End::NoResponse(format!("{address}: {elapsed}")), general()));
            }
        };
    match rdpwire::security(&confirm) {
        Ok(Security::Tls(_)) => {}
        Ok(Security::Refused(_)) => {
            return Err((End::Refused, HandshakeStop::Negotiation(confirm)));
        }
        Ok(Security::Classic) => {
            return Err((End::Classic, HandshakeStop::Code(rdpwire::CLASSIC_SECURITY)));
        }
        Err(why) => return Err((End::DesktopFailed(why), general())),
    }
    let tls = match rdpwire::connect_tls(stream, &Host::Address(open.address), accepted).await {
        Ok(tls) => tls,
        Err(why) if why.contains("not the one accepted") => {
            return Err((
                End::CertificateChanged,
                HandshakeStop::Code(rdpwire::CERTIFICATE_CHANGED),
            ));
        }
        Err(why) => {
            return Err((
                End::TlsFailed(why),
                HandshakeStop::Code(ironrdp_rdcleanpath::TLS_HANDSHAKE_FAILED_ERROR_CODE),
            ));
        }
    };
    let chain: Vec<Vec<u8>> = match tls.get_ref().1.peer_certificates() {
        Some(chain) => chain
            .iter()
            .map(|certificate| certificate.as_ref().to_vec())
            .collect(),
        None => Vec::new(),
    };
    match RDCleanPathPdu::new_response(address.to_string(), confirm, chain)
        .and_then(|pdu| pdu.to_der())
    {
        Ok(reply) => Ok((tls, reply)),
        Err(why) => Err((
            End::HelperFailed(format!("the reply could not be written: {why}")),
            general(),
        )),
    }
}

/// A viewer as this worker keeps it: its session's token digest, so the map
/// contains no token, and its desktop's key.
type Viewer = ([u8; 32], [u8; 16]);

thread_local! {
    /// The RDP viewers this worker runs, so that a sign-out ends them and
    /// the page's input reports go to them.
    static OPEN: RefCell<HashMap<Viewer, Vec<mpsc::Sender<Control>>>> =
        RefCell::new(HashMap::new());
}

/// The key of the desktop `name` in the viewers and the workers' items: the
/// first half of its name's SHA-256.
fn desktop_key(name: &str) -> [u8; 16] {
    let mut key = [0; 16];
    key.copy_from_slice(&crate::secret::digest(name)[..16]);
    key
}

/// What a certificate accepted for a session is kept under: the session's
/// token digest in hex, so the map contains no token, and the desktop's
/// name.
fn viewer_key(session: &str, name: &str) -> String {
    format!(
        "{} {name}",
        data_encoding::HEXLOWER.encode(&crate::secret::digest(session))
    )
}

/// Certificates users accepted on a server that takes no changes now, by
/// session and desktop as [`viewer_key`] names them: each is trusted for its
/// portal session alone. Every worker reads it without waiting; a change
/// replaces it whole.
fn session_certificates() -> &'static SwapCell<HashMap<String, String>> {
    static CERTIFICATES: OnceLock<SwapCell<HashMap<String, String>>> = OnceLock::new();
    CERTIFICATES.get_or_init(SwapCell::default)
}

/// Trusts `certificate` for the session and desktop `key` names.
fn keep_certificate(key: String, certificate: String) {
    session_certificates().rcu(|kept| {
        let mut kept = kept.clone();
        kept.insert(key.clone(), certificate.clone());
        kept
    });
}

/// Stops trusting the certificate kept for the session and desktop `key`
/// names, as the helper keeps one now.
fn drop_certificate(key: &str) {
    if !session_certificates().load().contains_key(key) {
        return;
    }
    session_certificates().rcu(|kept| {
        let mut kept = kept.clone();
        kept.remove(key);
        kept
    });
}

/// The certificate the user of `session` accepted for the desktop `name`:
/// one kept for the session, which is the newer, else `known`, the one the
/// helper keeps.
fn accepted_certificate(session: &str, name: &str, known: Option<String>) -> Option<String> {
    match session_certificates()
        .load()
        .get(&viewer_key(session, name))
    {
        Some(certificate) => Some(certificate.clone()),
        None => known,
    }
}

fn register(viewer: Viewer, controls: mpsc::Sender<Control>) {
    OPEN.with_borrow_mut(|open| open.entry(viewer).or_default().push(controls));
}

fn unregister(viewer: &Viewer, controls: &mpsc::Sender<Control>) {
    OPEN.with_borrow_mut(|open| {
        let empty = match open.get_mut(viewer) {
            Some(viewers) => {
                viewers.retain(|kept| !kept.same_channel(controls) && !kept.is_closed());
                viewers.is_empty()
            }
            None => false,
        };
        if empty {
            open.remove(viewer);
        }
    });
}

/// Drops the certificates kept for the portal session `session`, which
/// signed out; its viewers end through the workers' items.
pub(super) fn forget(session: &str) {
    let prefix = format!(
        "{} ",
        data_encoding::HEXLOWER.encode(&crate::secret::digest(session))
    );
    if !session_certificates()
        .load()
        .keys()
        .any(|key| key.starts_with(&prefix))
    {
        return;
    }
    session_certificates().rcu(|kept| {
        kept.iter()
            .filter(|(key, _certificate)| !key.starts_with(&prefix))
            .map(|(key, certificate)| (key.clone(), certificate.clone()))
            .collect()
    });
}

/// Ends this worker's RDP viewers of the portal session whose token has
/// `digest`, which signed out.
pub(super) fn end_here(digest: &[u8; 32]) {
    let ended: Vec<mpsc::Sender<Control>> = OPEN.with_borrow_mut(|open| {
        let viewers: Vec<Viewer> = open
            .keys()
            .filter(|(session, _desktop)| session == digest)
            .copied()
            .collect();
        viewers
            .iter()
            .filter_map(|viewer| open.remove(viewer))
            .flatten()
            .collect()
    });
    for controls in ended {
        match controls.try_send(Control::SignedOut) {
            Ok(()) => {}
            Err(unsent) => note!("an RDP viewer missed its sign-out: {unsent}"),
        }
    }
}

/// Tells this worker's viewers of the desktop with key `desktop`, in the
/// portal session whose token has `digest`, that their page reported input.
pub(super) fn active_here(digest: &[u8; 32], desktop: &[u8; 16]) {
    let senders = OPEN.with_borrow(|open| match open.get(&(*digest, *desktop)) {
        Some(senders) => senders.clone(),
        None => Vec::new(),
    });
    for controls in senders {
        match controls.try_send(Control::Active) {
            Ok(()) => {}
            Err(unsent) => note!("an RDP viewer took no input report: {unsent}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The code and reason of a close frame.
    fn close_of(message: Message) -> (u16, String) {
        match message {
            Message::Close(Some(frame)) => (frame.code, frame.reason.as_str().to_owned()),
            other => panic!("expected a close frame, got {other:?}"),
        }
    }

    #[test]
    fn the_page_admits_webassembly_and_connects_to_the_portal_alone() {
        let policy = content_security_policy("'sha256-AAAA'");
        assert!(
            policy.contains("script-src 'self' 'wasm-unsafe-eval' 'sha256-AAAA';"),
            "{policy}"
        );
        assert!(policy.contains("connect-src 'self';"), "{policy}");
    }

    #[test]
    fn an_end_is_told_plainly_and_closes_with_the_code_the_page_reads() {
        assert_eq!(
            close_of(closing(&End::CertificateChanged)),
            (FAILED, "The desktop's certificate changed.".to_owned())
        );
        assert_eq!(
            close_of(closing(&End::SessionExpired)),
            (SESSION_ENDED, "Your portal session expired.".to_owned())
        );
        assert_eq!(close_of(closing(&End::SignedOut)).0, SESSION_ENDED);
        assert_eq!(
            close_of(closing(&End::DesktopClosed)),
            (
                close_code::NORMAL,
                "The desktop closed the connection.".to_owned()
            )
        );
        assert_eq!(
            End::NoResponse("10.0.0.8:3389: refused".to_owned()).recorded(),
            "the desktop did not respond at 10.0.0.8:3389: refused"
        );
        let long = End::Unreachable("é".repeat(100));
        let (code, cut) = close_of(closing(&long));
        assert_eq!(code, FAILED);
        assert!(cut.len() <= MAX_REASON, "{} bytes", cut.len());
        assert!(cut.ends_with('…'), "{cut}");
    }

    #[test]
    fn a_certificate_accepted_for_a_session_comes_first_and_ends_with_its_sign_out() {
        let session = "accepted-certificate-session";
        let kept = || Some("sha256 kept".to_owned());
        assert_eq!(
            accepted_certificate(session, "lab", kept()).as_deref(),
            Some("sha256 kept")
        );
        keep_certificate(viewer_key(session, "lab"), "sha256 accepted".to_owned());
        assert_eq!(
            accepted_certificate(session, "lab", kept()).as_deref(),
            Some("sha256 accepted")
        );
        assert_eq!(accepted_certificate(session, "other", None), None);
        assert_eq!(
            accepted_certificate("another-accepted-session", "lab", None),
            None
        );
        assert!(
            !session_certificates()
                .load()
                .keys()
                .any(|key| key.contains(session))
        );
        forget(session);
        assert_eq!(accepted_certificate(session, "lab", None), None);
    }

    #[test]
    fn a_viewer_is_kept_under_its_session_s_digest_and_ended_by_its_sign_out() {
        let (first, mut first_inbox) = mpsc::channel(1);
        let (second, mut second_inbox) = mpsc::channel(1);
        let (a, b) = (
            crate::secret::digest("rdp-token-a"),
            crate::secret::digest("rdp-token-b"),
        );
        register((a, desktop_key("finance")), first);
        register((b, desktop_key("finance")), second);
        assert!(!viewer_key("rdp-token-a", "finance").contains("rdp-token-a"));
        end_here(&a);
        assert!(matches!(first_inbox.try_recv(), Ok(Control::SignedOut)));
        assert!(second_inbox.try_recv().is_err());
        assert!(OPEN.with_borrow(|open| open.contains_key(&(b, desktop_key("finance")))));
        end_here(&b);
    }

    #[test]
    fn an_input_report_goes_to_its_own_desktop_s_viewers_alone() {
        let (finance, mut finance_inbox) = mpsc::channel(1);
        let (lab, mut lab_inbox) = mpsc::channel(1);
        let session = crate::secret::digest("rdp-token-active");
        register((session, desktop_key("finance")), finance);
        register((session, desktop_key("lab")), lab);
        active_here(&session, &desktop_key("finance"));
        assert!(matches!(finance_inbox.try_recv(), Ok(Control::Active)));
        assert!(lab_inbox.try_recv().is_err());
        end_here(&session);
    }
}
