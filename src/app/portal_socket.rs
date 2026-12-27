//! What the portal's pages that keep a connection to a host share, the SSH
//! terminals and the file pages: the check that the user may open the host,
//! the WebSocket to the browser, what the browser sends on it in order, the
//! reasons such a page's session ends, and the sign-out that ends it. This
//! process keeps the connection to the host.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::pin;
use std::thread::LocalKey;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket};
use futures_util::future::{self, Either};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::*;

/// How often a page's session checks with the helper that its user may still
/// open the host, as the web apps' WebSockets do.
pub(super) const CHECK_EVERY: Duration = Duration::from_secs(30);

/// How long a host may take to accept the connection, and as long again to
/// make the session on it, not counting the user's look at its key.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a page waits on the user to sign in, accept a host key or reply
/// to the host's prompts, and on the host to take each step of a sign-in.
pub(super) const ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

/// How many sign-ins the host may refuse before the page's session ends.
pub(super) const MAX_TRIES: u32 = 3;

/// How many messages wait each way between the browser and this process.
/// Whoever sends more waits until there is room.
pub(super) const QUEUE: usize = 64;

/// How many characters are logged of what is wrong with an unknown message,
/// which may quote the message.
const MAX_FAULT: usize = 200;

/// Writes an INFO line from the web process, its message made as format!
/// makes one: for the ends of sessions, which are no fault.
macro_rules! note {
    ($($message:tt)+) => {
        crate::console::note("web", &format!($($message)+))
    };
}
pub(super) use note;

/// What the helper says of a portal session opening an app at a host.
pub(super) enum Granted<T> {
    Open(T),
    /// The app needs a passkey, a one-time code or a compliant device first.
    Confirm,
    Unreachable(String),
    Denied,
    /// The portal session ended.
    Expired,
}

/// Where the portal session's user may connect for an app: at one of
/// `addresses`, or for none, at the host's own address or one its name
/// resolves to. `asked` makes the request with the addresses it is given, and
/// `opened` takes what the app opens out of the helper's reply.
pub(super) async fn grant<T>(
    app: &App,
    addresses: &[IpAddr],
    asked: impl Fn(Vec<IpAddr>) -> PortalRequest,
    opened: impl FnOnce(PortalResponse) -> Result<T, Box<PortalResponse>>,
) -> Result<Granted<T>, String> {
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
    let refused = match opened(reply) {
        Ok(open) => return Ok(Granted::Open(open)),
        Err(refused) => refused,
    };
    match *refused {
        PortalResponse::Confirm => Ok(Granted::Confirm),
        PortalResponse::Unreachable { reason } => Ok(Granted::Unreachable(reason)),
        PortalResponse::Denied => Ok(Granted::Denied),
        PortalResponse::Expired => Ok(Granted::Expired),
        other => Err(format!(
            "the helper replied to an app's check with {other:?}"
        )),
    }
}

/// The addresses `host` resolves to, none when it does not resolve in time.
async fn resolve(host: &str, port: u16) -> Vec<IpAddr> {
    match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(found)) => found.map(|address| address.ip()).collect(),
        Ok(Err(error)) => {
            crate::console::log_warn!("web", "the host {host} did not resolve: {error}");
            Vec::new()
        }
        Err(elapsed) => {
            crate::console::log_warn!("web", "the host {host} did not resolve: {elapsed}");
            Vec::new()
        }
    }
}

/// The portal session a page is opened in.
pub(super) struct Visitor {
    pub(super) session: String,
    pub(super) user: String,
    pub(super) csrf: String,
}

/// Whose page a request opens, or where the browser goes instead.
pub(super) async fn visitor(app: &App, headers: &HeaderMap) -> Result<Visitor, Box<Response>> {
    let session = match cookie(headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return Err(Box::new(see_other("/login", &[]))),
        Err(error) => return Err(Box::new(bad_request(&error))),
    };
    let request = PortalRequest::Whoami {
        session: session.clone(),
    };
    Err(Box::new(match portal_call(app, request).await {
        Ok(PortalResponse::User {
            user,
            scope: PortalScope::Full,
            csrf,
            ..
        }) => {
            return Ok(Visitor {
                session,
                user,
                csrf,
            });
        }
        Ok(PortalResponse::User { .. }) => see_other("/", &[]),
        Ok(PortalResponse::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a portal session check with {other:?}"
        )),
        Err(error) => failure(&error),
    }))
}

/// The portal session a page's WebSocket is opened in. A request from
/// anywhere but the portal's own pages is refused in the words `refusal`.
pub(super) fn socket_session(
    app: &App,
    headers: &HeaderMap,
    refusal: &str,
) -> Result<String, Box<Response>> {
    let host = host_of(app, headers)?;
    if let Some(refused) = foreign(app, headers, host, refusal) {
        return Err(Box::new(refused));
    }
    match cookie(headers, PORTAL_COOKIE) {
        Ok(Some(session)) => Ok(session),
        Ok(None) => Err(Box::new(signed_out())),
        Err(error) => Err(Box::new(bad_request(&error))),
    }
}

/// The refusal of a request without a portal session.
pub(super) fn signed_out() -> Response {
    plain(StatusCode::FORBIDDEN, "Sign in to the portal first.")
}

/// Tells the page that its app needs a passkey, a one-time code or a
/// compliant device first, and closes the socket.
pub(super) async fn unconfirmed(mut socket: WebSocket) {
    let confirm = Message::Text(json!({ "type": "confirm" }).to_string().into());
    for message in [confirm, Message::Close(None)] {
        match socket.send(message).await {
            Ok(()) => {}
            Err(error) => return note!("a page's browser left before its close: {error}"),
        }
    }
}

/// What a page's session acts on from the browser's side, in the order it
/// happens: what the browser sends, and the portal session's sign-out.
#[derive(Debug)]
pub(super) enum Control<M> {
    Connect(Connect),
    /// The user accepts the host's key.
    Accept,
    /// The user declines the host's key.
    Decline,
    /// The user's replies to the host's prompts.
    Answers(Vec<String>),
    /// What only this kind of page sends.
    Own(M),
    /// A message this kind of page never sends.
    Unknown,
    /// The browser closed the socket.
    Gone,
    /// The portal session signed out.
    SignedOut,
}

/// A sign-in to the host as the browser sends it. Its secrets are wiped when
/// it goes.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Connect {
    pub(super) user: String,
    #[serde(default)]
    pub(super) password: String,
    #[serde(default)]
    pub(super) key: String,
    #[serde(default)]
    pub(super) passphrase: String,
    /// The terminal's size; a page without a terminal sends none.
    #[serde(default)]
    pub(super) cols: u32,
    #[serde(default)]
    pub(super) rows: u32,
}

impl Drop for Connect {
    fn drop(&mut self) {
        self.password.zeroize();
        self.key.zeroize();
        self.passphrase.zeroize();
    }
}

/// Why a page's session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum End {
    BrowserClosed,
    /// The page sent an unknown message, as one does that was loaded before
    /// this process was upgraded.
    UnknownMessage,
    SignedOut,
    /// The portal session ended, idle for too long or past its lifetime.
    SessionExpired,
    /// No one signed in, or replied to the host's questions, in time.
    TimedOut,
    /// The host did not respond, at the address and for the reason given.
    NoResponse(String),
    /// The host's key was declined, or was a certificate.
    KeyNotAccepted,
    /// The connection over the protocol named failed, for the reason given.
    Failed(&'static str, String),
    /// The host refused every sign-in tried.
    Refused,
    /// The helper did not let the session start.
    NotAllowed,
    /// The check with the helper failed, for the reason given.
    HelperFailed(String),
    HostClosed,
    Moved,
    /// The firewall policy no longer lets the user connect to the host, for the
    /// reason the user is told.
    Unreachable(String),
    /// The helper no longer lets the session open the host.
    AccessEnded,
    /// A reason only this kind of page has: the sentence the page shows, and
    /// what the logs record.
    Own {
        shown: String,
        recorded: String,
    },
}

impl End {
    /// The sentence the page shows.
    pub(super) fn shown(&self) -> String {
        match self {
            End::BrowserClosed => "The page closed.".to_owned(),
            End::UnknownMessage => "This page is out of date. Reload it.".to_owned(),
            End::SignedOut => "You signed out of the portal.".to_owned(),
            End::SessionExpired => "Your portal session expired.".to_owned(),
            End::TimedOut => "The sign-in timed out.".to_owned(),
            End::NoResponse(_) => "The host did not respond.".to_owned(),
            End::KeyNotAccepted => "The host key was not accepted.".to_owned(),
            End::Failed(protocol, _) => format!("The {protocol} connection failed."),
            End::Refused => "The host refused the sign-in.".to_owned(),
            End::NotAllowed | End::AccessEnded => "You can no longer open this host.".to_owned(),
            End::HelperFailed(_) => "The portal could not check your access.".to_owned(),
            End::HostClosed => "The host closed the session.".to_owned(),
            End::Moved => "The host's address changed.".to_owned(),
            End::Unreachable(reason) => sentence(&format!("cannot connect to the host: {reason}")),
            End::Own { shown, .. } => shown.clone(),
        }
    }

    /// What the audit log and the web process's log record.
    pub(super) fn recorded(&self) -> String {
        match self {
            End::BrowserClosed => "the browser closed the page".to_owned(),
            End::UnknownMessage => "the page sent an unknown message".to_owned(),
            End::SignedOut => "the portal session signed out".to_owned(),
            End::SessionExpired => "the portal session expired".to_owned(),
            End::TimedOut => "the sign-in was not finished in time".to_owned(),
            End::NoResponse(why) => format!("the host did not respond at {why}"),
            End::KeyNotAccepted => "the host key was not accepted".to_owned(),
            End::Failed(protocol, why) => format!("the {protocol} connection failed: {why}"),
            End::Refused => "the host refused the sign-in".to_owned(),
            End::NotAllowed => "the portal session may not open the host".to_owned(),
            End::HelperFailed(why) => format!("the check with the helper failed: {why}"),
            End::HostClosed => "the host closed the session".to_owned(),
            End::Moved => "the host's address changed".to_owned(),
            End::Unreachable(reason) => format!("access to the host ended: {reason}"),
            End::AccessEnded => "the portal session may no longer open the host".to_owned(),
            End::Own { recorded, .. } => recorded.clone(),
        }
    }

    /// Whether the portal session ended with the page's, so that the page
    /// connects again only after the user signs in.
    fn session_ended(&self) -> bool {
        matches!(self, End::SignedOut | End::SessionExpired)
    }
}

/// The receiving end of a page's controls, which the page's own task alone
/// reads.
pub(super) type Inbox<M> = mpsc::Receiver<Control<M>>;

/// The next control; Gone once every sender is.
pub(super) async fn next<M>(inbox: &mut Inbox<M>) -> Control<M> {
    match inbox.recv().await {
        Some(control) => control,
        None => Control::Gone,
    }
}

/// What `pick` finds in the first message from the browser that has it, or
/// why the session ends: none came within ANSWER_TIMEOUT, whatever else did.
pub(super) async fn reply<M, T>(
    inbox: &mut Inbox<M>,
    pick: impl Fn(Control<M>) -> Option<T>,
) -> Result<T, End> {
    let found = async {
        loop {
            match next(inbox).await {
                Control::Gone => return Err(End::BrowserClosed),
                Control::Unknown => return Err(End::UnknownMessage),
                Control::SignedOut => return Err(End::SignedOut),
                other => match pick(other) {
                    Some(found) => return Ok(found),
                    None => continue,
                },
            }
        }
    };
    match tokio::time::timeout(ANSWER_TIMEOUT, found).await {
        Ok(found) => found,
        Err(_elapsed) => Err(End::TimedOut),
    }
}

/// The browser's next sign-in to the host.
pub(super) async fn next_connect<M>(inbox: &mut Inbox<M>) -> Result<Connect, End> {
    let sign_in = |control| match control {
        Control::Connect(connect) => Some(connect),
        _other => None,
    };
    reply(inbox, sign_in).await
}

/// What `step` comes to, unless the browser leaves, sends an unknown message
/// or signs out of the portal before it is done, or `limit` passes and the
/// session ends as `late` has it. Nothing else the browser sends meanwhile is
/// used.
pub(super) async fn while_open<M, T>(
    inbox: &mut Inbox<M>,
    limit: Duration,
    late: End,
    step: impl Future<Output = T>,
) -> Result<T, End> {
    let mut step = pin!(tokio::time::timeout(limit, step));
    loop {
        match future::select(step.as_mut(), pin!(next(inbox))).await {
            Either::Left((Ok(done), _next)) => return Ok(done),
            Either::Left((Err(_elapsed), _next)) => return Err(late),
            Either::Right((Control::Gone, _step)) => return Err(End::BrowserClosed),
            Either::Right((Control::Unknown, _step)) => return Err(End::UnknownMessage),
            Either::Right((Control::SignedOut, _step)) => return Err(End::SignedOut),
            Either::Right((_unused, _step)) => {}
        }
    }
}

/// Sends `value` to the browser as a JSON text frame; whether the browser's
/// writer still takes frames.
pub(super) async fn tell(out: &mpsc::Sender<Message>, value: serde_json::Value) -> bool {
    out.send(Message::Text(value.to_string().into()))
        .await
        .is_ok()
}

/// Tells the browser that a sign-in failed and may be tried again: `message`,
/// and what the host or the key file adds to it.
pub(super) async fn tell_failed(
    out: &mpsc::Sender<Message>,
    message: &str,
    detail: Option<&str>,
) -> Result<(), End> {
    let mut failed = json!({"type": "failed", "message": message});
    if let Some(detail) = detail {
        failed["detail"] = sentence(detail).into();
    }
    match tell(out, failed).await {
        true => Ok(()),
        false => Err(End::BrowserClosed),
    }
}

/// The controls of the pages of one kind that this worker runs, by the
/// SHA-256 of their session's token, so the map contains no token.
pub(super) type Pages<M> = RefCell<HashMap<[u8; 32], Vec<mpsc::Sender<Control<M>>>>>;

/// Adds a page of the session whose token has `digest`.
fn register<M>(
    pages: &'static LocalKey<Pages<M>>,
    digest: [u8; 32],
    controls: mpsc::Sender<Control<M>>,
) {
    pages.with_borrow_mut(|open| open.entry(digest).or_default().push(controls));
}

/// Drops the senders of a session's pages that have ended.
fn unregister<M>(pages: &'static LocalKey<Pages<M>>, digest: &[u8; 32]) {
    pages.with_borrow_mut(|open| {
        let empty = match open.get_mut(digest) {
            Some(controls) => {
                controls.retain(|controls| !controls.is_closed());
                controls.is_empty()
            }
            None => false,
        };
        if empty {
            open.remove(digest);
        }
    });
}

/// Ends this worker's pages in `pages` of the portal session whose token has
/// `digest`, which signed out.
pub(super) fn sign_out<M>(pages: &'static LocalKey<Pages<M>>, digest: &[u8; 32]) {
    let ended = pages.with_borrow_mut(|open| open.remove(digest));
    for controls in ended.into_iter().flatten() {
        match controls.try_send(Control::SignedOut) {
            Ok(()) => {}
            Err(error) => {
                note!("a page of a signed-out session ends at its next check: {error}")
            }
        }
    }
}

/// One page's socket: the way to its browser, and what the browser sends.
pub(super) struct PageSocket<M: 'static> {
    pub(super) out: mpsc::Sender<Message>,
    pub(super) inbox: Inbox<M>,
    /// What the logs call the page, such as "a terminal".
    page: &'static str,
    pages: &'static LocalKey<Pages<M>>,
    digest: [u8; 32],
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
}

impl<M: Send + 'static> PageSocket<M> {
    /// Reads and writes `socket` for a page of the portal session with the
    /// token `session`, and adds the page to `pages`. `read` makes a control
    /// of a text or binary frame. A frame it refuses is an unknown message,
    /// the last one that is read.
    pub(super) fn start(
        socket: WebSocket,
        page: &'static str,
        pages: &'static LocalKey<Pages<M>>,
        session: &str,
        read: fn(Message) -> Result<Control<M>, String>,
    ) -> PageSocket<M> {
        let (mut sink, mut stream) = socket.split();
        let (out, mut outbox) = mpsc::channel::<Message>(QUEUE);
        let writer = tokio::spawn(async move {
            while let Some(message) = outbox.recv().await {
                let last = matches!(message, Message::Close(_));
                match sink.send(message).await {
                    Ok(()) if last => break,
                    Ok(()) => {}
                    Err(error) => {
                        note!("{page}'s browser left: {error}");
                        break;
                    }
                }
            }
            match sink.close().await {
                Ok(()) => {}
                Err(error) => note!("{page}'s socket did not close cleanly: {error}"),
            }
        });
        let (controls, inbox) = mpsc::channel::<Control<M>>(QUEUE);
        let from_browser = controls.clone();
        let reader = tokio::spawn(async move {
            while let Some(frame) = stream.next().await {
                let control = match frame {
                    Ok(Message::Close(_frame)) => break,
                    Ok(Message::Ping(_payload) | Message::Pong(_payload)) => continue,
                    Ok(message) => match read(message) {
                        Ok(control) => control,
                        Err(error) => {
                            let fault: String = error.chars().take(MAX_FAULT).collect();
                            crate::console::log_warn!(
                                "web",
                                "{page} sent an unknown message: {fault}"
                            );
                            Control::Unknown
                        }
                    },
                    Err(error) => {
                        note!("{page}'s browser left: {error}");
                        break;
                    }
                };
                let last = matches!(control, Control::Unknown);
                if from_browser.send(control).await.is_err() || last {
                    break;
                }
            }
            if from_browser.send(Control::Gone).await.is_err() {
                note!("{page} ended before its browser left");
            }
        });
        let digest = crate::secret::digest(session);
        register(pages, digest, controls);
        PageSocket {
            out,
            inbox,
            page,
            pages,
            digest,
            reader,
            writer,
        }
    }

    /// Tells the browser why the page's session ended, and closes the socket
    /// when the browser has read that or CONNECT_TIMEOUT has passed.
    pub(super) async fn close(self, end: &End) {
        let PageSocket {
            out,
            inbox,
            page,
            pages,
            digest,
            reader,
            mut writer,
        } = self;
        reader.abort();
        drop(inbox);
        unregister(pages, &digest);
        note!("{page} ended: {}", end.recorded());
        let closed = json!({
            "type": "closed",
            "message": end.shown(),
            "session_ended": end.session_ended(),
        });
        let last = async {
            if tell(&out, closed).await && out.send(Message::Close(None)).await.is_err() {
                note!("{page}'s browser left before its close");
            }
            drop(out);
            (&mut writer).await
        };
        match tokio::time::timeout(CONNECT_TIMEOUT, last).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => crate::console::log_warn!("web", "{page}'s writer stopped: {error}"),
            Err(elapsed) => {
                note!("{page}'s browser did not read to its end: {elapsed}");
                writer.abort();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_is_told_why_in_plain_words_and_the_log_keeps_the_detail() {
        let refused = End::NoResponse("10.0.0.5:22: Connection refused (os error 111)".to_owned());
        assert_eq!(refused.shown(), "The host did not respond.");
        assert_eq!(
            refused.recorded(),
            "the host did not respond at 10.0.0.5:22: Connection refused (os error 111)"
        );
        let failed = End::Failed("SSH", "the peer sent no version".to_owned());
        assert_eq!(failed.shown(), "The SSH connection failed.");
        assert_eq!(
            failed.recorded(),
            "the SSH connection failed: the peer sent no version"
        );
        assert_eq!(
            End::Unreachable("the firewall policy blocks it".to_owned()).shown(),
            "Cannot connect to the host: the firewall policy blocks it."
        );
        assert_eq!(End::SignedOut.shown(), "You signed out of the portal.");
        assert_eq!(End::SignedOut.recorded(), "the portal session signed out");
        assert_eq!(End::SessionExpired.shown(), "Your portal session expired.");
        assert_eq!(End::SessionExpired.recorded(), "the portal session expired");
        assert!(End::SignedOut.session_ended() && End::SessionExpired.session_ended());
        assert!(!End::AccessEnded.session_ended());
        assert_eq!(
            End::UnknownMessage.shown(),
            "This page is out of date. Reload it."
        );
        assert_eq!(
            End::UnknownMessage.recorded(),
            "the page sent an unknown message"
        );
        assert_eq!(
            End::HelperFailed("it replied with Done".to_owned()).shown(),
            "The portal could not check your access."
        );
    }

    #[test]
    fn signing_out_ends_the_session_s_pages_and_no_other() {
        thread_local! {
            static OPEN: Pages<()> = RefCell::new(HashMap::new());
        }
        let (mine, mut my_controls) = mpsc::channel(4);
        let (theirs, mut their_controls) = mpsc::channel(4);
        let (a, b) = (
            crate::secret::digest("token-a"),
            crate::secret::digest("token-b"),
        );
        register(&OPEN, a, mine);
        register(&OPEN, b, theirs);
        sign_out(&OPEN, &a);
        assert!(matches!(my_controls.try_recv(), Ok(Control::SignedOut)));
        assert!(their_controls.try_recv().is_err());
        assert!(OPEN.with_borrow(|open| open.contains_key(&b) && !open.contains_key(&a)));
        unregister(&OPEN, &b);
        assert!(OPEN.with_borrow(|open| open.contains_key(&b)));
        drop(their_controls);
        unregister(&OPEN, &b);
        assert!(OPEN.with_borrow(HashMap::is_empty));
    }
}
