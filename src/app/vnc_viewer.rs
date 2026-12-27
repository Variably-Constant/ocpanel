//! The user portal's VNC desktops, at /vnc/<name>/: the page that runs
//! noVNC, and the WebSocket at /vnc/<name>/socket that this process relays
//! to the desktop's VNC server. The helper determines who may open which
//! desktop and where it connects, as it does for the web apps. The relay
//! passes bytes both ways and reads none of them, so the desktop's password
//! goes from noVNC to the desktop without this process keeping it.
//!
//! The socket relays the VNC session as binary frames both ways, and one
//! text message from the page: the desktop key the user accepted, which the
//! helper keeps. Its close frame tells the page in a sentence why the viewer
//! ended, with the code 4000 for a problem, 4001 for the portal session's end
//! and 4002 for a desktop that needs a passkey, a one-time code or a compliant
//! device first.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, Stream, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::*;
use crate::protocol::{OpenVnc, Visit};

/// How often a viewer checks with the helper that its user may still open the
/// desktop, as the terminals do.
const CHECK_EVERY: Duration = Duration::from_secs(30);

/// How long a desktop's name may take to resolve, and its VNC server to
/// reply.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// The largest message the browser may send. noVNC sends its input in
/// frames of at most 10 KiB.
const MAX_MESSAGE: usize = 64 * 1024;

/// The most bytes of the desktop's output one frame to the browser contains.
const READ_SIZE: usize = 64 * 1024;

/// The longest reason a close frame can contain, in bytes.
const MAX_REASON: usize = 123;

/// The close code of a viewer that ended on a problem, from the range RFC
/// 6455 leaves to applications.
const FAILED: u16 = 4000;

/// The close code of a viewer whose portal session ended, after which the
/// page connects again only once the user signs in.
const SESSION_ENDED: u16 = 4001;

/// The close code for a desktop that needs a passkey, a one-time code or a
/// compliant device first, after which the page loads anew: its address leads
/// to the portal's page for it.
const UNCONFIRMED: u16 = 4002;

/// Writes an INFO line from the web process, its message made as format!
/// makes one: for the ends of viewers, which are no fault.
macro_rules! note {
    ($($message:tt)+) => {
        crate::console::note("web", &format!($($message)+))
    };
}

#[derive(Template)]
#[template(path = "portal_vnc.html")]
struct ViewerView {
    title: String,
    page: PageLinks,
    bar: PortalBar,
    name: String,
    desktop_title: String,
    place: String,
    /// Why the desktop cannot open, instead of the viewer.
    problem: Option<String>,
    /// The import map that points the page's script at noVNC.
    import_map: String,
    script: crate::assets::Linked,
    /// The server key the user accepted for the desktop, in base64; empty
    /// for none.
    known_key: String,
}

/// What the helper says of a portal session opening a VNC desktop.
enum Granted {
    Open(OpenVnc),
    /// The desktop needs a passkey, a one-time code or a compliant device
    /// first.
    Confirm,
    Unreachable(String),
    Denied,
    /// The portal session ended.
    Expired,
}

/// The page's Content-Security-Policy: the portal's, with the import map
/// that loads noVNC admitted by its hash, `import_map`.
fn content_security_policy(import_map: &str) -> String {
    format!(
        "default-src 'none'; script-src 'self' {import_map}; style-src 'self'; \
         img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; \
         frame-ancestors 'none'; base-uri 'none'"
    )
}

/// The viewer page for the VNC desktop `name`.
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
    let (desktop_title, place, known_key, problem) =
        match grant(&app, &session, &name, &[], Visit::Opening).await {
            Ok(Granted::Open(open)) => (open.title, open.place, open.known_key, None),
            Ok(Granted::Confirm) => {
                return see_other_to(&confirm_page::address(&format!("/vnc/{name}/")));
            }
            Ok(Granted::Unreachable(reason)) => (
                name.clone(),
                String::new(),
                None,
                Some(format!("Cannot connect to the desktop {name}: {reason}.")),
            ),
            Ok(Granted::Denied) => return not_found().await,
            Ok(Granted::Expired) => return see_other("/login", &[]),
            Err(error) => return failure(&error),
        };
    let known_key = match known_key.as_deref().and_then(|key| key.split_once(' ')) {
        Some((_, blob)) => blob.to_owned(),
        None => String::new(),
    };
    let assets = &app.assets;
    let policy = match HeaderValue::from_str(&content_security_policy(assets.import_map_source())) {
        Ok(policy) => policy,
        Err(error) => return failure(&format!("the desktop page's policy is no header: {error}")),
    };
    let mut response = html(&ViewerView {
        title: format!("{desktop_title} - Desktop"),
        page: app.links(),
        bar: portal_bar(&app, user, "/", true, csrf),
        name,
        desktop_title,
        place,
        problem,
        import_map: assets.import_map().to_owned(),
        script: assets.linked("vnc.js"),
        known_key,
    });
    response.extensions_mut().insert(PagePolicy(policy));
    response
}

/// The viewer's WebSocket, opened only from the portal's own pages by a
/// session whose user may open the desktop.
pub(super) async fn socket(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let host = match host_of(&app, &headers) {
        Ok(host) => host,
        Err(refused) => return *refused,
    };
    if let Some(refused) = foreign(
        &app,
        &headers,
        host,
        "Desktops open only from the portal's own pages.",
    ) {
        return refused;
    }
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return plain(StatusCode::FORBIDDEN, "Sign in to the portal first."),
        Err(error) => return bad_request(&error),
    };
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
    upgrade
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| run(app, session, name, open, socket))
}

/// Tells the page that its desktop needs a passkey, a one-time code or a
/// compliant device first, and closes the socket.
async fn unconfirmed(mut socket: WebSocket) {
    let close = Message::Close(Some(CloseFrame {
        code: UNCONFIRMED,
        reason: "This desktop needs a check in the portal first.".into(),
    }));
    match socket.send(close).await {
        Ok(()) => {}
        Err(error) => note!("a viewer's browser left before its close: {error}"),
    }
}

/// Where the portal session's user may connect for the VNC desktop `name`:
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
    let asked = |addresses: Vec<IpAddr>| PortalRequest::Vnc {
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
        PortalResponse::Vnc { vnc } => Granted::Open(*vnc),
        PortalResponse::Confirm => Granted::Confirm,
        PortalResponse::Unreachable { reason } => Granted::Unreachable(reason),
        PortalResponse::Denied => Granted::Denied,
        PortalResponse::Expired => Granted::Expired,
        other => {
            return Err(format!(
                "the helper replied to a viewer's check with {other:?}"
            ));
        }
    })
}

/// The addresses `host` resolves to, none when it does not resolve in time.
async fn resolve(host: &str, port: u16) -> Vec<IpAddr> {
    match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(found)) => found.map(|address| address.ip()).collect(),
        Ok(Err(error)) => {
            crate::console::log_warn!("web", "the VNC desktop {host} did not resolve: {error}");
            Vec::new()
        }
        Err(elapsed) => {
            crate::console::log_warn!("web", "the VNC desktop {host} did not resolve: {elapsed}");
            Vec::new()
        }
    }
}

/// What a viewer's relay acts on, in the order it happens.
#[derive(Debug)]
enum Control {
    /// One side ended.
    Ended(End),
    /// The user accepted the desktop's key, kept as the helper keeps it.
    Trust(String),
    /// The user gave the desktop keyboard or pointer input.
    Active,
    /// Time to check with the helper again.
    Check,
    /// The portal session signed out.
    SignedOut,
}

/// A text message from the page, the kinds a viewer takes beside the
/// desktop's binary frames.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum FromBrowser {
    /// The user accepted the desktop's key: its RA2 public key in base64.
    Trust { key: String },
    /// The user gave the desktop keyboard or pointer input since the page
    /// last sent this message.
    Active,
}

/// Why a viewer ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// The desktop did not respond, for the reason given.
    NoResponse(String),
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
    /// The browser sent a text message the viewer does not take.
    BrowserSentText,
    SignedOut,
    /// The portal session ended, idle for too long or past its lifetime.
    SessionExpired,
    /// The helper no longer lets the session open the desktop.
    AccessEnded,
    Moved,
    /// The firewall policy no longer lets the user connect to the desktop, for
    /// the reason the user is told.
    Unreachable(String),
}

impl End {
    /// The sentence the page shows.
    fn shown(&self) -> String {
        match self {
            End::NoResponse(_) => "The desktop did not respond.".to_owned(),
            End::NotAllowed | End::AccessEnded => "You can no longer open this desktop.".to_owned(),
            End::HelperFailed(_) => "The portal could not open the desktop.".to_owned(),
            End::DesktopClosed => "The desktop closed the connection.".to_owned(),
            End::DesktopFailed(_) | End::BrowserFailed(_) => {
                "The connection to the desktop failed.".to_owned()
            }
            End::BrowserClosed | End::BrowserSentText => "The viewer closed.".to_owned(),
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
            End::NoResponse(why) => format!("the desktop did not respond at {why}"),
            End::NotAllowed => "the portal session may not open the desktop".to_owned(),
            End::HelperFailed(why) => format!("the check with the helper failed: {why}"),
            End::DesktopClosed => "the desktop closed the connection".to_owned(),
            End::DesktopFailed(why) => format!("the connection to the desktop failed: {why}"),
            End::BrowserClosed => "the browser closed the viewer".to_owned(),
            End::BrowserFailed(why) => format!("the browser's connection failed: {why}"),
            End::BrowserSentText => {
                "the browser sent a message the viewer does not take".to_owned()
            }
            End::SignedOut => "the portal session signed out".to_owned(),
            End::SessionExpired => "the portal session expired".to_owned(),
            End::AccessEnded => "the portal session may no longer open the desktop".to_owned(),
            End::Moved => "the desktop's address changed".to_owned(),
            End::Unreachable(reason) => format!("access to the desktop ended: {reason}"),
        }
    }

    /// Whether the page shows the end as a problem rather than a notice.
    fn failed(&self) -> bool {
        matches!(
            self,
            End::NoResponse(_)
                | End::NotAllowed
                | End::HelperFailed(_)
                | End::DesktopFailed(_)
                | End::BrowserFailed(_)
                | End::BrowserSentText
                | End::AccessEnded
                | End::Unreachable(_)
        )
    }
}

/// Relays one viewer from the upgraded socket to its close.
async fn run(app: App, session: String, name: String, open: OpenVnc, mut socket: WebSocket) {
    let address = SocketAddr::new(open.address, open.port);
    let desktop = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
        Ok(Ok(desktop)) => desktop,
        Ok(Err(error)) => {
            return refuse(&mut socket, End::NoResponse(format!("{address}: {error}"))).await;
        }
        Err(elapsed) => {
            return refuse(
                &mut socket,
                End::NoResponse(format!("{address}: {elapsed}")),
            )
            .await;
        }
    };
    match desktop.set_nodelay(true) {
        Ok(()) => {}
        Err(error) => crate::console::log_warn!("web", "a viewer's connection: {error}"),
    }
    let viewer = match portal_call(
        &app,
        PortalRequest::VncStarted {
            session: session.clone(),
            name: name.clone(),
            address: open.address,
        },
    )
    .await
    {
        Ok(PortalResponse::Viewer { viewer }) => viewer,
        Ok(PortalResponse::Denied) => return refuse(&mut socket, End::NotAllowed).await,
        Ok(other) => {
            let why = format!("it replied to a viewer's start with {other:?}");
            return refuse(&mut socket, End::HelperFailed(why)).await;
        }
        Err(error) => return refuse(&mut socket, End::HelperFailed(error)).await,
    };
    let (from_desktop, to_desktop) = desktop.into_split();
    let (sink, stream) = socket.split();
    let (out, outbox) = mpsc::channel::<Message>(16);
    let writer = tokio::spawn(write_browser(sink, outbox));
    let (controls, mut inbox) = mpsc::channel::<Control>(8);
    let upstream = tokio::spawn(browser_to_desktop(stream, to_desktop, controls.clone()));
    let downstream = tokio::spawn(desktop_to_browser(
        from_desktop,
        out.clone(),
        controls.clone(),
    ));
    let digest = crate::secret::digest(&session);
    register(digest, controls.clone());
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
        let Some(control) = inbox.recv().await else {
            break End::BrowserClosed;
        };
        match control {
            Control::Ended(end) => break end,
            Control::Trust(key) => trust(&app, &session, &name, key).await,
            Control::Active => active = true,
            Control::SignedOut => break End::SignedOut,
            Control::Check => {
                let visit = Visit::Open {
                    active: std::mem::take(&mut active),
                };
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
        }
    };
    ticker.abort();
    upstream.abort();
    downstream.abort();
    drop(controls);
    drop(inbox);
    unregister(&digest);
    match portal_call(
        &app,
        PortalRequest::VncEnded {
            viewer,
            reason: end.recorded(),
        },
    )
    .await
    {
        Ok(PortalResponse::Done) => {}
        Ok(other) => {
            crate::console::log_warn!("web", "the helper replied to a viewer's end with {other:?}")
        }
        Err(error) => {
            crate::console::log_warn!("web", "a viewer's end was not recorded: {error}")
        }
    }
    if end != End::BrowserClosed {
        match out.send(closing(&end)).await {
            Ok(()) => {}
            Err(unsent) => note!("a viewer's browser left before its close: {unsent}"),
        }
    }
    drop(out);
    match writer.await {
        Ok(()) => {}
        Err(error) => crate::console::log_warn!("web", "a viewer's writer stopped: {error}"),
    }
}

/// Ends a viewer that never connected to its desktop, telling the page why.
async fn refuse(socket: &mut WebSocket, end: End) {
    note!("a viewer did not start: {}", end.recorded());
    match socket.send(closing(&end)).await {
        Ok(()) => {}
        Err(error) => note!("a viewer's browser left before its close: {error}"),
    }
}

/// Keeps the desktop key the user accepted, which the helper refuses on a
/// server that takes no changes now; the key is then trusted for this viewer
/// alone.
async fn trust(app: &App, session: &str, name: &str, key: String) {
    match portal_call(
        app,
        PortalRequest::VncTrust {
            session: session.to_owned(),
            name: name.to_owned(),
            key,
        },
    )
    .await
    {
        Ok(PortalResponse::Done) => {}
        Ok(other) => note!("an accepted desktop key was not kept: {other:?}"),
        Err(error) => {
            crate::console::log_warn!("web", "an accepted desktop key was not kept: {error}")
        }
    }
}

/// Sends the browser what `outbox` contains, until it is empty and closed or
/// the browser leaves, then closes the socket, which replies to a browser that
/// closed first with its own close frame.
async fn write_browser(
    mut sink: SplitSink<WebSocket, Message>,
    mut outbox: mpsc::Receiver<Message>,
) {
    while let Some(message) = outbox.recv().await {
        match sink.send(message).await {
            Ok(()) => {}
            Err(error) => {
                note!("a viewer's browser left: {error}");
                break;
            }
        }
    }
    match sink.close().await {
        Ok(()) => {}
        Err(error) => note!("a viewer's socket did not close cleanly: {error}"),
    }
}

/// Writes the browser's binary frames to the desktop until either side
/// ends, passes on a key the user accepted, and tells `controls` why it
/// ended.
async fn browser_to_desktop<S, W>(mut browser: S, mut desktop: W, controls: mpsc::Sender<Control>)
where
    S: Stream<Item = Result<Message, axum::Error>> + Unpin,
    W: AsyncWrite + Unpin,
{
    let end = loop {
        match browser.next().await {
            Some(Ok(Message::Binary(bytes))) => match desktop.write_all(&bytes).await {
                Ok(()) => {}
                Err(error) => break End::DesktopFailed(error.to_string()),
            },
            Some(Ok(Message::Text(text))) => match serde_json::from_str::<FromBrowser>(&text) {
                Ok(FromBrowser::Trust { key }) => {
                    let kept = format!("{} {key}", crate::vncdesktops::KEY_ALGORITHM);
                    if controls.send(Control::Trust(kept)).await.is_err() {
                        break End::BrowserClosed;
                    }
                }
                Ok(FromBrowser::Active) => {
                    if controls.send(Control::Active).await.is_err() {
                        break End::BrowserClosed;
                    }
                }
                Err(error) => {
                    note!("a viewer's browser sent a message it may not: {error}");
                    break End::BrowserSentText;
                }
            },
            Some(Ok(Message::Ping(_payload) | Message::Pong(_payload))) => {}
            Some(Ok(Message::Close(..))) | None => break End::BrowserClosed,
            Some(Err(error)) => break End::BrowserFailed(error.to_string()),
        }
    };
    match controls.send(Control::Ended(end)).await {
        Ok(()) => {}
        Err(unsent) => note!("a viewer ended before its browser: {unsent}"),
    }
}

/// Sends the desktop's output to the browser as binary frames until either
/// side ends, and tells `controls` why.
async fn desktop_to_browser<R>(
    mut desktop: R,
    out: mpsc::Sender<Message>,
    controls: mpsc::Sender<Control>,
) where
    R: AsyncRead + Unpin,
{
    let mut buffer = vec![0; READ_SIZE];
    let end = loop {
        match desktop.read(&mut buffer).await {
            Ok(0) => break End::DesktopClosed,
            Ok(count) => {
                let frame = Message::Binary(Bytes::copy_from_slice(&buffer[..count]));
                if out.send(frame).await.is_err() {
                    break End::BrowserClosed;
                }
            }
            Err(error) => break End::DesktopFailed(error.to_string()),
        }
    };
    match controls.send(Control::Ended(end)).await {
        Ok(()) => {}
        Err(unsent) => note!("a viewer ended before its desktop: {unsent}"),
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

thread_local! {
    /// The controls of the viewers this worker runs, by the SHA-256 of their
    /// session's token, so the map contains no token.
    static OPEN: RefCell<HashMap<[u8; 32], Vec<mpsc::Sender<Control>>>> =
        RefCell::new(HashMap::new());
}

fn register(digest: [u8; 32], controls: mpsc::Sender<Control>) {
    OPEN.with_borrow_mut(|open| open.entry(digest).or_default().push(controls));
}

/// Drops the senders of a session's viewers that have ended.
fn unregister(digest: &[u8; 32]) {
    OPEN.with_borrow_mut(|open| {
        let empty = match open.get_mut(digest) {
            Some(viewers) => {
                viewers.retain(|controls| !controls.is_closed());
                viewers.is_empty()
            }
            None => false,
        };
        if empty {
            open.remove(digest);
        }
    });
}

/// Ends this worker's viewers of the portal session whose token has
/// `digest`, which signed out.
pub(super) fn end_here(digest: &[u8; 32]) {
    let ended = OPEN.with_borrow_mut(|open| open.remove(digest));
    for controls in ended.into_iter().flatten() {
        match controls.try_send(Control::SignedOut) {
            Ok(()) => {}
            Err(error) => note!("a viewer of a signed-out session ends at its next check: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// The code and reason of a close frame.
    fn close_of(message: Message) -> (u16, String) {
        match message {
            Message::Close(Some(frame)) => (frame.code, frame.reason.as_str().to_owned()),
            other => panic!("expected a close frame, got {other:?}"),
        }
    }

    /// The end the next control reports.
    async fn end_of(inbox: &mut mpsc::Receiver<Control>) -> End {
        match inbox.recv().await {
            Some(Control::Ended(end)) => end,
            other => panic!("expected the end, got {other:?}"),
        }
    }

    #[test]
    fn the_page_admits_its_import_map_and_no_other_inline_script() {
        let policy = content_security_policy("'sha256-AAAA'");
        assert!(
            policy.contains("script-src 'self' 'sha256-AAAA';"),
            "{policy}"
        );
        assert!(policy.contains("style-src 'self';"), "{policy}");
        assert!(!policy.contains("unsafe"), "{policy}");
        assert!(HeaderValue::from_str(&policy).is_ok());
    }

    #[test]
    fn the_page_is_told_why_in_plain_words_and_the_log_keeps_the_detail() {
        let refused =
            End::NoResponse("10.0.0.7:5900: Connection refused (os error 111)".to_owned());
        assert_eq!(
            close_of(closing(&refused)),
            (FAILED, "The desktop did not respond.".to_owned())
        );
        assert_eq!(
            refused.recorded(),
            "the desktop did not respond at 10.0.0.7:5900: Connection refused (os error 111)"
        );
        assert_eq!(
            close_of(closing(&End::DesktopClosed)),
            (
                close_code::NORMAL,
                "The desktop closed the connection.".to_owned()
            )
        );
        assert_eq!(
            close_of(closing(&End::SignedOut)),
            (SESSION_ENDED, "You signed out of the portal.".to_owned())
        );
        assert_eq!(
            close_of(closing(&End::SessionExpired)),
            (SESSION_ENDED, "Your portal session expired.".to_owned())
        );
        assert_eq!(End::SessionExpired.recorded(), "the portal session expired");
        let blocked = End::Unreachable("the firewall policy blocks it".to_owned());
        assert_eq!(
            close_of(closing(&blocked)),
            (
                FAILED,
                "Cannot connect to the desktop: the firewall policy blocks it.".to_owned()
            )
        );
        let helper = End::HelperFailed("it replied to a viewer's start with Done".to_owned());
        assert_eq!(
            close_of(closing(&helper)).1,
            "The portal could not open the desktop."
        );
        let long = End::Unreachable("é".repeat(100));
        let (code, cut) = close_of(closing(&long));
        assert_eq!(code, FAILED);
        assert!(cut.len() <= MAX_REASON, "{} bytes", cut.len());
        assert!(cut.ends_with('…'), "{cut}");
        assert!(cut.starts_with("Cannot connect to the desktop"), "{cut}");
    }

    #[test]
    fn the_browser_s_frames_go_to_the_desktop_until_it_closes() {
        runtime().block_on(async {
            let (relay_end, mut desktop) = tokio::io::duplex(1024);
            let (controls, mut inbox) = mpsc::channel(4);
            let frames = futures_util::stream::iter(vec![
                Ok(Message::Binary(Bytes::from_static(b"RFB 003.008\n"))),
                Ok(Message::Ping(Bytes::new())),
                Ok(Message::Binary(Bytes::from_static(&[1]))),
                Ok(Message::Close(None)),
                Ok(Message::Binary(Bytes::from_static(b"after the close"))),
            ]);
            browser_to_desktop(frames, relay_end, controls).await;
            let mut received = Vec::new();
            desktop.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"RFB 003.008\n\x01");
            assert_eq!(end_of(&mut inbox).await, End::BrowserClosed);
        });
    }

    #[test]
    fn an_accepted_key_and_input_are_passed_on_and_any_other_text_ends_the_viewer() {
        runtime().block_on(async {
            let (relay_end, _desktop) = tokio::io::duplex(1024);
            let (controls, mut inbox) = mpsc::channel(4);
            let frames = futures_util::stream::iter(vec![
                Ok(Message::Text(
                    String::from(r#"{"type":"trust","key":"AAAA"}"#).into(),
                )),
                Ok(Message::Text(String::from(r#"{"type":"active"}"#).into())),
                Ok(Message::Text(String::from(r#"{"type":"connect"}"#).into())),
            ]);
            browser_to_desktop(frames, relay_end, controls).await;
            match inbox.recv().await {
                Some(Control::Trust(key)) => assert_eq!(key, "rsa AAAA"),
                other => panic!("expected the accepted key, got {other:?}"),
            }
            match inbox.recv().await {
                Some(Control::Active) => {}
                other => panic!("expected the user's input, got {other:?}"),
            }
            assert_eq!(end_of(&mut inbox).await, End::BrowserSentText);
        });
    }

    #[test]
    fn the_desktop_s_output_goes_to_the_browser_until_it_closes() {
        runtime().block_on(async {
            let (relay_end, mut desktop) = tokio::io::duplex(1024);
            let (out, mut outbox) = mpsc::channel(4);
            let (controls, mut inbox) = mpsc::channel(4);
            desktop.write_all(b"RFB 003.008\n").await.unwrap();
            drop(desktop);
            desktop_to_browser(relay_end, out, controls).await;
            match outbox.recv().await {
                Some(Message::Binary(bytes)) => assert_eq!(&bytes[..], b"RFB 003.008\n"),
                other => panic!("expected the desktop's bytes, got {other:?}"),
            }
            assert_eq!(end_of(&mut inbox).await, End::DesktopClosed);
        });
    }

    #[test]
    fn a_browser_that_left_ends_the_desktop_s_side() {
        runtime().block_on(async {
            let (relay_end, mut desktop) = tokio::io::duplex(1024);
            let (out, outbox) = mpsc::channel(4);
            let (controls, mut inbox) = mpsc::channel(4);
            drop(outbox);
            desktop.write_all(b"RFB 003.008\n").await.unwrap();
            desktop_to_browser(relay_end, out, controls).await;
            assert_eq!(end_of(&mut inbox).await, End::BrowserClosed);
        });
    }

    #[test]
    fn signing_out_ends_the_session_s_viewers_and_no_other() {
        let (mine, mut my_controls) = mpsc::channel(4);
        let (theirs, mut their_controls) = mpsc::channel(4);
        let (a, b) = (
            crate::secret::digest("viewer-token-a"),
            crate::secret::digest("viewer-token-b"),
        );
        register(a, mine);
        register(b, theirs);
        end_here(&a);
        assert!(matches!(my_controls.try_recv(), Ok(Control::SignedOut)));
        assert!(their_controls.try_recv().is_err());
        assert!(OPEN.with_borrow(|open| open.contains_key(&b) && !open.contains_key(&a)));
        end_here(&b);
    }
}
