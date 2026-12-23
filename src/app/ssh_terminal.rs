//! The user portal's SSH terminals, at /ssh/<name>/: the page that runs
//! xterm.js, and the WebSocket at /ssh/<name>/socket through which this
//! process keeps the SSH connection for the browser. The helper determines who
//! may open which host and where it connects, as it does for the web apps,
//! and keeps the host keys users accept; the SSH session lives here, and
//! nothing the user types to sign in outlives it.
//!
//! On the socket, keystrokes and the host's output travel as binary frames
//! and everything else as JSON text frames, each an object with a "type".
//! The browser sends connect (the SSH user, a password or a key with its
//! passphrase, and the terminal's size), accept or decline for a host key,
//! answers to the host's prompts, and resize. This process sends hostkey,
//! prompts, connected, failed (a sign-in the user may try again) and closed.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use futures_util::future::{self, Either};
use futures_util::{SinkExt, StreamExt};
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{ChannelMsg, Disconnect, MethodKind};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{mpsc, oneshot};
use tokio::time::error::Elapsed;
use zeroize::Zeroize;

use super::*;
use crate::protocol::OpenSsh;

/// How often a terminal asks the helper whether its user may still reach
/// the host, as the web apps' WebSockets do.
const CHECK_EVERY: Duration = Duration::from_secs(30);

/// How long a host's address and SSH greeting may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long the terminal waits on the user to sign in, accept a host key
/// or answer the host's prompts.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

/// How many sign-ins a user may try before the terminal closes.
const MAX_TRIES: u32 = 3;

/// The largest message the browser may send: a key file and its JSON.
const MAX_MESSAGE: usize = 64 * 1024;

/// The terminal type the host is told.
const TERM: &str = "xterm-256color";

/// Writes an INFO line from the web process, its message made as format!
/// makes one: for the ends of terminals, which are no fault.
macro_rules! note {
    ($($message:tt)+) => {
        crate::console::note("web", &format!($($message)+))
    };
}

/// The page's Content-Security-Policy: the portal's, with style elements
/// admitted, which xterm.js writes its colors and cell sizes into.
const TERMINAL_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; \
     script-src 'self'; style-src 'self'; style-src-elem 'self' 'unsafe-inline'; \
     img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; \
     frame-ancestors 'none'; base-uri 'none'";

#[derive(Template)]
#[template(path = "portal_ssh.html")]
struct TerminalView {
    title: String,
    page: PageLinks,
    bar: PortalBar,
    name: String,
    host_title: String,
    place: String,
    /// Why the terminal cannot open, instead of the terminal.
    problem: Option<String>,
    /// The portal user's name, which the sign-in dialog starts with.
    user: String,
    xterm: crate::assets::Linked,
    xterm_css: crate::assets::Linked,
    fit: crate::assets::Linked,
    script: crate::assets::Linked,
}

/// What the helper says of a portal session opening an SSH host.
enum Granted {
    Open(OpenSsh),
    Unreachable(String),
    Denied,
    /// The portal session ended.
    Expired,
}

/// The terminal page for the SSH host `name`.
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
    let (host_title, place, problem) = match grant(&app, &session, &name, &[], true).await {
        Ok(Granted::Open(open)) => (open.title, open.place, None),
        Ok(Granted::Unreachable(reason)) => (
            name.clone(),
            String::new(),
            Some(format!("The SSH host {name} is unreachable: {reason}.")),
        ),
        Ok(Granted::Denied) => return not_found().await,
        Ok(Granted::Expired) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let assets = &app.assets;
    let mut response = html(&TerminalView {
        title: format!("{host_title} - Terminal"),
        page: app.links(),
        bar: portal_bar(&app, user.clone(), "/", true, csrf),
        name,
        host_title,
        place,
        problem,
        user,
        xterm: assets.linked("xterm-6.0.0.js"),
        xterm_css: assets.linked("xterm-6.0.0.css"),
        fit: assets.linked("addon-fit-0.11.0.js"),
        script: assets.linked("terminal.js"),
    });
    response
        .extensions_mut()
        .insert(PagePolicy(HeaderValue::from_static(
            TERMINAL_CONTENT_SECURITY_POLICY,
        )));
    response
}

/// The terminal's WebSocket, opened only from the portal's own pages by a
/// session whose user may reach the host.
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
        "Terminals open only from the portal's own pages.",
    ) {
        return refused;
    }
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return plain(StatusCode::FORBIDDEN, "Sign in to the portal first."),
        Err(error) => return bad_request(&error),
    };
    let open = match grant(&app, &session, &name, &[], true).await {
        Ok(Granted::Open(open)) => open,
        Ok(Granted::Unreachable(reason)) => {
            return plain(
                StatusCode::FORBIDDEN,
                &format!("The SSH host {name} is unreachable: {reason}."),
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

/// Where the portal session's user may connect for the SSH host `name`: at
/// one of `addresses`, or for none, at the host's own address or one its
/// name resolves to. `active` says the user gave the terminal input since
/// the last check, which keeps the portal session alive.
async fn grant(
    app: &App,
    session: &str,
    name: &str,
    addresses: &[IpAddr],
    active: bool,
) -> Result<Granted, String> {
    let asked = |addresses: Vec<IpAddr>| PortalRequest::Ssh {
        session: session.to_owned(),
        name: name.to_owned(),
        addresses,
        active,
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
        PortalResponse::Ssh { ssh } => Granted::Open(*ssh),
        PortalResponse::Unreachable { reason } => Granted::Unreachable(reason),
        PortalResponse::Denied => Granted::Denied,
        PortalResponse::Expired => Granted::Expired,
        other => {
            return Err(format!(
                "the helper replied to a terminal's check with {other:?}"
            ));
        }
    })
}

/// The addresses `host` resolves to, none when it does not resolve in time.
async fn resolve(host: &str, port: u16) -> Vec<IpAddr> {
    match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(found)) => found.map(|address| address.ip()).collect(),
        Ok(Err(error)) => {
            crate::console::log_warn!("web", "the SSH host {host} did not resolve: {error}");
            Vec::new()
        }
        Err(elapsed) => {
            crate::console::log_warn!("web", "the SSH host {host} did not resolve: {elapsed}");
            Vec::new()
        }
    }
}

/// Everything a terminal's session acts on, in the order it happens: what
/// the browser sends, the shell's end, and the timed and sign-out checks.
#[derive(Debug)]
enum Control {
    Connect(Connect),
    Accept,
    Decline,
    Answers(Vec<String>),
    Resize {
        cols: u32,
        rows: u32,
    },
    Input(Bytes),
    /// The user used the mouse on the terminal.
    Active,
    /// The browser closed the socket.
    Gone,
    /// Nothing came from the browser in time.
    TimedOut(Elapsed),
    /// The shell on the host ended.
    ShellEnded(End),
    /// Time to ask the helper again.
    Check,
    /// The portal session signed out.
    SignedOut,
}

/// A sign-in as the browser sends it. Its secrets are wiped when it goes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Connect {
    user: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    passphrase: String,
    cols: u32,
    rows: u32,
}

impl Drop for Connect {
    fn drop(&mut self) {
        self.password.zeroize();
        self.key.zeroize();
        self.passphrase.zeroize();
    }
}

/// A JSON message from the browser.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum FromBrowser {
    Connect(Connect),
    Accept,
    Decline,
    Answers {
        answers: Vec<String>,
    },
    Resize {
        cols: u32,
        rows: u32,
    },
    /// The user used the mouse on the terminal since the page last sent this message.
    Active,
}

/// Why a terminal ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    BrowserClosed,
    SignedOut,
    /// The portal session ended, idle for too long or past its lifetime.
    SessionExpired,
    /// No one signed in, or answered the host's questions, in time.
    TimedOut,
    /// The host did not respond, at the address and for the reason given.
    NoResponse(String),
    /// The host's key was declined, or was a certificate.
    KeyNotAccepted,
    /// The SSH connection failed, for the reason given.
    SshFailed(String),
    /// The host refused every sign-in tried.
    Refused,
    /// The helper did not let the session start the terminal.
    NotAllowed,
    /// The helper could not be asked, for the reason given.
    HelperFailed(String),
    /// The host started no shell, for the reason given.
    NoShell(String),
    ShellExited(u32),
    /// The shell ended on the signal named.
    ShellSignal(String),
    HostClosed,
    /// The host stopped taking input, for the reason given.
    InputFailed(String),
    Moved,
    /// The firewall policy no longer lets the user reach the host, for the
    /// reason the user is told.
    Unreachable(String),
    /// The helper no longer lets the session open the host.
    AccessEnded,
}

impl End {
    /// The sentence the terminal shows.
    fn shown(&self) -> String {
        match self {
            End::BrowserClosed => "The terminal closed.".to_owned(),
            End::SignedOut => "You signed out of the portal.".to_owned(),
            End::SessionExpired => "Your portal session expired.".to_owned(),
            End::TimedOut => "The sign-in timed out.".to_owned(),
            End::NoResponse(_) => "The host did not respond.".to_owned(),
            End::KeyNotAccepted => "The host key was not accepted.".to_owned(),
            End::SshFailed(_) => "The SSH connection failed.".to_owned(),
            End::Refused => "The host refused the sign-in.".to_owned(),
            End::NotAllowed | End::AccessEnded => "You can no longer open this host.".to_owned(),
            End::HelperFailed(_) => "The portal could not open the terminal.".to_owned(),
            End::NoShell(_) => "The host did not start a shell.".to_owned(),
            End::ShellExited(status) => format!("The shell exited with status {status}."),
            End::ShellSignal(signal) => format!("The shell ended on signal {signal}."),
            End::HostClosed => "The host closed the session.".to_owned(),
            End::InputFailed(_) => "The connection to the host failed.".to_owned(),
            End::Moved => "The host's address changed.".to_owned(),
            End::Unreachable(reason) => sentence(&format!("the host is unreachable: {reason}")),
        }
    }

    /// What the audit log and the web process's log record.
    fn recorded(&self) -> String {
        match self {
            End::BrowserClosed => "the browser closed the terminal".to_owned(),
            End::SignedOut => "the portal session signed out".to_owned(),
            End::SessionExpired => "the portal session expired".to_owned(),
            End::TimedOut => "no one signed in or answered the host in time".to_owned(),
            End::NoResponse(why) => format!("the host did not respond at {why}"),
            End::KeyNotAccepted => "the host key was not accepted".to_owned(),
            End::SshFailed(why) => format!("the SSH connection failed: {why}"),
            End::Refused => "the host refused the sign-in".to_owned(),
            End::NotAllowed => "the portal session may not open the host".to_owned(),
            End::HelperFailed(why) => format!("the helper could not be asked: {why}"),
            End::NoShell(why) => format!("the host started no shell: {why}"),
            End::ShellExited(status) => format!("the shell exited with status {status}"),
            End::ShellSignal(signal) => format!("the shell ended on signal {signal}"),
            End::HostClosed => "the host closed the session".to_owned(),
            End::InputFailed(why) => format!("the host stopped taking input: {why}"),
            End::Moved => "the host's address changed".to_owned(),
            End::Unreachable(reason) => format!("the host became unreachable: {reason}"),
            End::AccessEnded => "the portal session may no longer open the host".to_owned(),
        }
    }

    /// Whether the portal session ended with the terminal, so that the page
    /// connects again only after the user signs in.
    fn session_ended(&self) -> bool {
        matches!(self, End::SignedOut | End::SessionExpired)
    }
}

/// The receiving end of a terminal's controls, which the terminal's own
/// task alone reads.
type Inbox = mpsc::Receiver<Control>;

/// The next control within `wait`: Gone once every sender is, TimedOut when
/// none came.
async fn next(inbox: &mut Inbox, wait: Duration) -> Control {
    match tokio::time::timeout(wait, inbox.recv()).await {
        Ok(Some(control)) => control,
        Ok(None) => Control::Gone,
        Err(elapsed) => Control::TimedOut(elapsed),
    }
}

/// The next control however long it takes; Gone once every sender is.
async fn next_any(inbox: &mut Inbox) -> Control {
    match inbox.recv().await {
        Some(control) => control,
        None => Control::Gone,
    }
}

/// Sends `value` to the browser as a JSON text frame; whether the browser's
/// writer still takes frames.
async fn tell(out: &mpsc::Sender<Message>, value: serde_json::Value) -> bool {
    out.send(Message::Text(value.to_string().into()))
        .await
        .is_ok()
}

/// What the terminal does with one message from the shell's channel.
enum Step {
    /// Output for the browser.
    Output(Bytes),
    /// The session's end, and why.
    End(End),
    /// Nothing; the next message is read.
    Next,
}

/// What `message` from the shell's channel means. An EOF ends nothing: a
/// host may send the shell's exit status after it, so only that status, a
/// signal, a close or the channel's end ends the session.
fn step(message: Option<ChannelMsg>) -> Step {
    match message {
        Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
            Step::Output(Bytes::copy_from_slice(&data))
        }
        Some(ChannelMsg::ExitStatus { exit_status }) => Step::End(End::ShellExited(exit_status)),
        Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
            Step::End(End::ShellSignal(format!("{signal_name:?}")))
        }
        Some(ChannelMsg::Close) | None => Step::End(End::HostClosed),
        Some(_other) => Step::Next,
    }
}

/// Runs one terminal from the upgraded socket to its close.
async fn run(app: App, session: String, name: String, open: OpenSsh, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let (out, mut outbox) = mpsc::channel::<Message>(64);
    let writer = tokio::spawn(async move {
        while let Some(message) = outbox.recv().await {
            match sink.send(message).await {
                Ok(()) => {}
                Err(error) => {
                    note!("a terminal's browser left: {error}");
                    break;
                }
            }
        }
        match sink.close().await {
            Ok(()) => {}
            Err(error) => note!("a terminal's socket did not close cleanly: {error}"),
        }
    });
    let (controls, mut inbox) = mpsc::channel::<Control>(64);
    let from_browser = controls.clone();
    let reader = tokio::spawn(async move {
        while let Some(frame) = stream.next().await {
            let control = match frame {
                Ok(Message::Binary(bytes)) => Control::Input(bytes),
                Ok(Message::Text(text)) => match serde_json::from_str::<FromBrowser>(&text) {
                    Ok(FromBrowser::Connect(connect)) => Control::Connect(connect),
                    Ok(FromBrowser::Accept) => Control::Accept,
                    Ok(FromBrowser::Decline) => Control::Decline,
                    Ok(FromBrowser::Answers { answers }) => Control::Answers(answers),
                    Ok(FromBrowser::Resize { cols, rows }) => Control::Resize { cols, rows },
                    Ok(FromBrowser::Active) => Control::Active,
                    Err(error) => {
                        crate::console::log_warn!("web", "a terminal's message: {error}");
                        continue;
                    }
                },
                Ok(Message::Close(_frame)) => break,
                Ok(Message::Ping(_payload) | Message::Pong(_payload)) => continue,
                Err(error) => {
                    note!("a terminal's browser left: {error}");
                    break;
                }
            };
            if from_browser.send(control).await.is_err() {
                break;
            }
        }
        match from_browser.send(Control::Gone).await {
            Ok(()) => {}
            Err(unsent) => note!("a terminal ended before its browser left: {unsent}"),
        }
    });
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
    let end = terminal(&app, &session, &name, &open, &out, &mut inbox, &controls).await;
    ticker.abort();
    reader.abort();
    drop(controls);
    drop(inbox);
    unregister(&digest);
    note!("a terminal ended: {}", end.recorded());
    let closed = json!({
        "type": "closed",
        "message": end.shown(),
        "session_ended": end.session_ended(),
    });
    if tell(&out, closed).await {
        match out.send(Message::Close(None)).await {
            Ok(()) => {}
            Err(unsent) => note!("a terminal's browser left before its close: {unsent}"),
        }
    }
    drop(out);
    match writer.await {
        Ok(()) => {}
        Err(error) => crate::console::log_warn!("web", "a terminal's writer stopped: {error}"),
    }
}

/// The SSH session of one terminal, from the browser's sign-in to its end;
/// why it ended.
async fn terminal(
    app: &App,
    session: &str,
    name: &str,
    open: &OpenSsh,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox,
    controls: &mpsc::Sender<Control>,
) -> End {
    let mut connect = match next_connect(inbox).await {
        Ok(connect) => connect,
        Err(end) => return end,
    };
    let address = SocketAddr::new(open.address, open.port);
    let stream = match tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(address),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return End::NoResponse(format!("{address}: {error}")),
        Err(elapsed) => return End::NoResponse(format!("{address}: {elapsed}")),
    };
    match stream.set_nodelay(true) {
        Ok(()) => {}
        Err(error) => crate::console::log_warn!("web", "a terminal's connection: {error}"),
    }
    let (questions, mut asked) = mpsc::channel::<Question>(1);
    let checker = Checker {
        known: open.known_key.clone(),
        questions,
    };
    let config = Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: Some(CHECK_EVERY),
        keepalive_max: 3,
        ..client::Config::default()
    });
    let mut connecting = std::pin::pin!(client::connect_stream(config, stream, checker));
    let mut accepted_key = None;
    let connected = loop {
        let waiting = std::pin::pin!(asked.recv());
        match future::select(connecting.as_mut(), waiting).await {
            Either::Left((connected, _waiting)) => break connected,
            Either::Right((Some(question), _connecting)) => {
                let accepted = host_key_answer(out, inbox, question.shown).await;
                if accepted {
                    accepted_key = Some(question.key);
                }
                if question.answer.send(accepted).is_err() {
                    note!("a host key check ended before its answer");
                }
            }
            Either::Right((None, connecting)) => break connecting.await,
        }
    };
    drop(asked);
    let mut handle = match connected {
        Ok(handle) => handle,
        Err(russh::Error::UnknownKey) => return End::KeyNotAccepted,
        Err(error) => return End::SshFailed(error.to_string()),
    };
    if let Some(key) = accepted_key {
        trust(app, session, name, key).await;
    }
    let mut tries = 0;
    loop {
        match authenticate(&mut handle, &connect, out, inbox).await {
            Ok(true) => break,
            Ok(false) => {
                tries += 1;
                if tries >= MAX_TRIES {
                    return End::Refused;
                }
                if !tell(
                    out,
                    json!({"type": "failed", "message": End::Refused.shown()}),
                )
                .await
                {
                    return End::BrowserClosed;
                }
                connect = match next_connect(inbox).await {
                    Ok(connect) => connect,
                    Err(end) => return end,
                };
            }
            Err(end) => return end,
        }
    }
    let ssh_user = connect.user.clone();
    let (cols, rows) = size(connect.cols, connect.rows);
    drop(connect);
    let terminal = match portal_call(
        app,
        PortalRequest::SshStarted {
            session: session.to_owned(),
            name: name.to_owned(),
            ssh_user,
            address: open.address,
        },
    )
    .await
    {
        Ok(PortalResponse::Terminal { terminal }) => terminal,
        Ok(PortalResponse::Denied) => return End::NotAllowed,
        Ok(other) => {
            return End::HelperFailed(format!("it replied to a terminal's start with {other:?}"));
        }
        Err(error) => return End::HelperFailed(error),
    };
    let end = shell(
        app, session, name, open, &handle, out, inbox, controls, cols, rows,
    )
    .await;
    match handle.disconnect(Disconnect::ByApplication, "", "en").await {
        Ok(()) => {}
        Err(error) => note!("a terminal's host: {error}"),
    }
    match portal_call(
        app,
        PortalRequest::SshEnded {
            terminal,
            reason: end.recorded(),
        },
    )
    .await
    {
        Ok(PortalResponse::Done) => {}
        Ok(other) => crate::console::log_warn!(
            "web",
            "the helper replied to a terminal's end with {other:?}"
        ),
        Err(error) => {
            crate::console::log_warn!("web", "a terminal's end was not recorded: {error}")
        }
    }
    end
}

/// The browser's next sign-in, or why none came.
async fn next_connect(inbox: &mut Inbox) -> Result<Connect, End> {
    loop {
        match next(inbox, ANSWER_TIMEOUT).await {
            Control::Connect(connect) => return Ok(connect),
            Control::Gone => return Err(End::BrowserClosed),
            Control::SignedOut => return Err(End::SignedOut),
            Control::TimedOut(_elapsed) => return Err(End::TimedOut),
            Control::Accept
            | Control::Decline
            | Control::Answers(_)
            | Control::Resize { .. }
            | Control::Input(_)
            | Control::Active
            | Control::ShellEnded(_)
            | Control::Check => continue,
        }
    }
}

/// Signs `connect`'s user in: with the key file, else the password, and
/// through the host's prompts where it asks for more. Whether the host took
/// it; an error names why the terminal ends.
async fn authenticate(
    handle: &mut client::Handle<Checker>,
    connect: &Connect,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox,
) -> Result<bool, End> {
    let result = match connect.key.is_empty() {
        false => {
            let passphrase = match connect.passphrase.is_empty() {
                true => None,
                false => Some(connect.passphrase.as_str()),
            };
            let key = match decode_secret_key(&connect.key, passphrase) {
                Ok(key) => key,
                Err(error) => {
                    let failed = json!({
                        "type": "failed",
                        "message": "The key file could not be read.",
                        "detail": sentence(&error.to_string()),
                    });
                    return match tell(out, failed).await {
                        true => Ok(false),
                        false => Err(End::BrowserClosed),
                    };
                }
            };
            let hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|error| End::SshFailed(error.to_string()))?
                .flatten();
            handle
                .authenticate_publickey(
                    connect.user.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash),
                )
                .await
        }
        true => {
            handle
                .authenticate_password(connect.user.clone(), connect.password.clone())
                .await
        }
    };
    let remaining = match result {
        Ok(AuthResult::Success) => return Ok(true),
        Ok(AuthResult::Failure {
            remaining_methods, ..
        }) => remaining_methods,
        Err(error) => return Err(End::SshFailed(error.to_string())),
    };
    match remaining.contains(&MethodKind::KeyboardInteractive) {
        true => prompted(handle, connect, out, inbox).await,
        false => Ok(false),
    }
}

/// Signs the user in through the host's prompts: the password fills a lone
/// hidden prompt once, and the user's answers from the browser fill the rest.
async fn prompted(
    handle: &mut client::Handle<Checker>,
    connect: &Connect,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox,
) -> Result<bool, End> {
    let mut password_used = connect.password.is_empty();
    let mut response = handle
        .authenticate_keyboard_interactive_start(connect.user.clone(), None)
        .await
        .map_err(|error| End::SshFailed(error.to_string()))?;
    loop {
        let (name, instructions, prompts) = match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => (name, instructions, prompts),
        };
        let lone_hidden = prompts.len() == 1 && prompts.iter().all(|prompt| !prompt.echo);
        let answers = if prompts.is_empty() {
            Vec::new()
        } else if lone_hidden && !password_used {
            password_used = true;
            vec![connect.password.clone()]
        } else {
            let asked: Vec<serde_json::Value> = prompts
                .iter()
                .map(|prompt| json!({"prompt": prompt.prompt, "echo": prompt.echo}))
                .collect();
            let shown = tell(
                out,
                json!({"type": "prompts", "name": name, "instructions": instructions, "prompts": asked}),
            )
            .await;
            if !shown {
                return Err(End::BrowserClosed);
            }
            answers(inbox, prompts.len()).await?
        };
        response = handle
            .authenticate_keyboard_interactive_respond(answers)
            .await
            .map_err(|error| End::SshFailed(error.to_string()))?;
    }
}

/// The browser's answers to `count` prompts, or why none came.
async fn answers(inbox: &mut Inbox, count: usize) -> Result<Vec<String>, End> {
    loop {
        match next(inbox, ANSWER_TIMEOUT).await {
            Control::Answers(answers) if answers.len() == count => return Ok(answers),
            Control::Gone => return Err(End::BrowserClosed),
            Control::SignedOut => return Err(End::SignedOut),
            Control::TimedOut(_elapsed) => return Err(End::TimedOut),
            Control::Connect(_)
            | Control::Accept
            | Control::Decline
            | Control::Answers(_)
            | Control::Resize { .. }
            | Control::Input(_)
            | Control::Active
            | Control::ShellEnded(_)
            | Control::Check => continue,
        }
    }
}

/// The shell: a pty of the browser's size, the host's output to the browser
/// and the browser's keys to the host, until either ends or the user may no
/// longer reach the host; why it ended.
#[allow(clippy::too_many_arguments)]
async fn shell(
    app: &App,
    session: &str,
    name: &str,
    open: &OpenSsh,
    handle: &client::Handle<Checker>,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox,
    controls: &mpsc::Sender<Control>,
    cols: u32,
    rows: u32,
) -> End {
    let channel = match handle.channel_open_session().await {
        Ok(channel) => channel,
        Err(error) => return End::NoShell(format!("it opened no session: {error}")),
    };
    match channel
        .request_pty(false, TERM, cols, rows, 0, 0, &[])
        .await
    {
        Ok(()) => {}
        Err(error) => return End::NoShell(format!("it gave no terminal: {error}")),
    }
    match channel.request_shell(false).await {
        Ok(()) => {}
        Err(error) => return End::NoShell(error.to_string()),
    }
    if !tell(out, json!({"type": "connected"})).await {
        return End::BrowserClosed;
    }
    let (mut read_half, write_half) = channel.split();
    let output = {
        let out = out.clone();
        let controls = controls.clone();
        tokio::spawn(async move {
            let end = loop {
                match step(read_half.wait().await) {
                    Step::Output(data) => {
                        if out.send(Message::Binary(data)).await.is_err() {
                            break End::BrowserClosed;
                        }
                    }
                    Step::End(end) => break end,
                    Step::Next => continue,
                }
            };
            match controls.send(Control::ShellEnded(end)).await {
                Ok(()) => {}
                Err(unsent) => note!("a terminal ended before its shell: {unsent}"),
            }
        })
    };
    // Whether the user typed or used the mouse on the terminal since the last
    // check.
    let mut active = false;
    let end = loop {
        match next_any(inbox).await {
            Control::Input(bytes) => {
                active = true;
                match write_half.data(&bytes[..]).await {
                    Ok(()) => {}
                    Err(error) => break End::InputFailed(error.to_string()),
                }
            }
            Control::Resize { cols, rows } => {
                let (cols, rows) = size(cols, rows);
                match write_half.window_change(cols, rows, 0, 0).await {
                    Ok(()) => {}
                    Err(error) => break End::InputFailed(error.to_string()),
                }
            }
            Control::Active => active = true,
            Control::ShellEnded(end) => break end,
            Control::Check => match grant(
                app,
                session,
                name,
                &[open.address],
                std::mem::take(&mut active),
            )
            .await
            {
                Ok(Granted::Open(now)) if now.address == open.address && now.port == open.port => {}
                Ok(Granted::Open(_moved)) => break End::Moved,
                Ok(Granted::Unreachable(reason)) => break End::Unreachable(reason),
                Ok(Granted::Denied) => break End::AccessEnded,
                Ok(Granted::Expired) => break End::SessionExpired,
                Err(error) => break End::HelperFailed(error),
            },
            Control::SignedOut => break End::SignedOut,
            Control::Gone => break End::BrowserClosed,
            Control::Connect(_)
            | Control::Accept
            | Control::Decline
            | Control::Answers(_)
            | Control::TimedOut(_) => continue,
        }
    };
    output.abort();
    match write_half.close().await {
        Ok(()) => {}
        Err(error) => note!("a terminal's session: {error}"),
    }
    end
}

/// A terminal size the host is told: 1 to 1000 columns and rows.
fn size(cols: u32, rows: u32) -> (u32, u32) {
    (cols.clamp(1, 1000), rows.clamp(1, 1000))
}

/// Keeps the host key the user accepted, which the helper refuses on a
/// server that takes no changes now; the key is then trusted for this terminal
/// alone.
async fn trust(app: &App, session: &str, name: &str, key: String) {
    match portal_call(
        app,
        PortalRequest::SshTrust {
            session: session.to_owned(),
            name: name.to_owned(),
            key,
        },
    )
    .await
    {
        Ok(PortalResponse::Done) => {}
        Ok(other) => note!("an accepted host key was not kept: {other:?}"),
        Err(error) => {
            crate::console::log_warn!("web", "an accepted host key was not kept: {error}")
        }
    }
}

/// A host key the user is asked about while the session is being made: what
/// the page shows, the key as OpenSSH writes it, and where the answer goes.
struct Question {
    shown: serde_json::Value,
    key: String,
    answer: oneshot::Sender<bool>,
}

/// Shows the user `shown`, a host key, and waits for their answer: whether
/// they accepted it.
async fn host_key_answer(
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox,
    shown: serde_json::Value,
) -> bool {
    if !tell(out, shown).await {
        return false;
    }
    loop {
        match next(inbox, ANSWER_TIMEOUT).await {
            Control::Accept => return true,
            Control::Decline | Control::Gone | Control::SignedOut => return false,
            Control::TimedOut(elapsed) => {
                note!("a host key went unanswered: {elapsed}");
                return false;
            }
            Control::Connect(_)
            | Control::Answers(_)
            | Control::Resize { .. }
            | Control::Input(_)
            | Control::Active
            | Control::ShellEnded(_)
            | Control::Check => continue,
        }
    }
}

/// The host key check: a key the user accepted before passes; any other is
/// asked of the terminal, which shows it to the user, who accepts or
/// declines it. Once the session is made no one answers, so a later key
/// exchange passes only the key accepted.
struct Checker {
    known: Option<String>,
    questions: mpsc::Sender<Question>,
}

impl client::Handler for Checker {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(_certificate) => return Ok(false),
        };
        let text = match key.to_openssh() {
            Ok(text) => openssh_key(&text),
            Err(error) => {
                crate::console::log_warn!("web", "a host key could not be written: {error}");
                return Ok(false);
            }
        };
        if self.known.as_deref() == Some(text.as_str()) {
            return Ok(true);
        }
        let (answer, answered) = oneshot::channel();
        let question = Question {
            shown: json!({
                "type": "hostkey",
                "algorithm": key.algorithm().as_str(),
                "fingerprint": key.fingerprint(HashAlg::Sha256).to_string(),
                "changed": self.known.is_some(),
            }),
            key: text.clone(),
            answer,
        };
        if self.questions.send(question).await.is_err() {
            return Ok(false);
        }
        match answered.await {
            Ok(true) => {
                self.known = Some(text);
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(unanswered) => {
                note!("a host key went unanswered: {unanswered}");
                Ok(false)
            }
        }
    }
}

/// A key as OpenSSH writes it, cut to its algorithm and base64: a server's
/// key has no comment, and this drops one if it did.
fn openssh_key(text: &str) -> String {
    text.split_whitespace()
        .take(2)
        .collect::<Vec<&str>>()
        .join(" ")
}

thread_local! {
    /// The controls of the terminals this worker runs, by the SHA-256 of
    /// their session's token, so the map contains no token.
    static OPEN: RefCell<HashMap<[u8; 32], Vec<mpsc::Sender<Control>>>> =
        RefCell::new(HashMap::new());
}

fn register(digest: [u8; 32], controls: mpsc::Sender<Control>) {
    OPEN.with_borrow_mut(|open| open.entry(digest).or_default().push(controls));
}

/// Drops the senders of a session's terminals that have ended.
fn unregister(digest: &[u8; 32]) {
    OPEN.with_borrow_mut(|open| {
        let empty = match open.get_mut(digest) {
            Some(terminals) => {
                terminals.retain(|controls| !controls.is_closed());
                terminals.is_empty()
            }
            None => false,
        };
        if empty {
            open.remove(digest);
        }
    });
}

/// Ends this worker's terminals of the portal session whose token has
/// `digest`, which signed out.
pub(super) fn end_here(digest: &[u8; 32]) {
    let ended = OPEN.with_borrow_mut(|open| open.remove(digest));
    for controls in ended.into_iter().flatten() {
        match controls.try_send(Control::SignedOut) {
            Ok(()) => {}
            Err(error) => {
                note!("a terminal of a signed-out session ends at its next check: {error}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_terminal_is_told_why_in_plain_words_and_the_log_keeps_the_detail() {
        let refused = End::NoResponse("10.0.0.5:22: Connection refused (os error 111)".to_owned());
        assert_eq!(refused.shown(), "The host did not respond.");
        assert_eq!(
            refused.recorded(),
            "the host did not respond at 10.0.0.5:22: Connection refused (os error 111)"
        );
        assert_eq!(
            End::ShellExited(0).shown(),
            "The shell exited with status 0."
        );
        assert_eq!(
            End::ShellExited(0).recorded(),
            "the shell exited with status 0"
        );
        assert_eq!(
            End::Unreachable("the firewall policy blocks it".to_owned()).shown(),
            "The host is unreachable: the firewall policy blocks it."
        );
        assert_eq!(End::SignedOut.shown(), "You signed out of the portal.");
        assert_eq!(End::SignedOut.recorded(), "the portal session signed out");
        assert!(matches!(step(Some(ChannelMsg::Eof)), Step::Next));
        assert!(matches!(
            step(Some(ChannelMsg::ExitStatus { exit_status: 0 })),
            Step::End(End::ShellExited(0))
        ));
        assert!(matches!(
            step(Some(ChannelMsg::Close)),
            Step::End(End::HostClosed)
        ));
        assert!(matches!(step(None), Step::End(End::HostClosed)));
        assert!(matches!(
            step(Some(ChannelMsg::Data {
                data: Bytes::from_static(b"42smoke")
            })),
            Step::Output(data) if &data[..] == b"42smoke"
        ));
        assert_eq!(End::SessionExpired.shown(), "Your portal session expired.");
        assert_eq!(End::SessionExpired.recorded(), "the portal session expired");
        assert!(End::SignedOut.session_ended() && End::SessionExpired.session_ended());
        assert!(!End::AccessEnded.session_ended());
        assert!(matches!(
            serde_json::from_str::<FromBrowser>(r#"{"type":"active"}"#),
            Ok(FromBrowser::Active)
        ));
        assert_eq!(
            End::HelperFailed("it replied with Done".to_owned()).shown(),
            "The portal could not open the terminal."
        );
    }

    #[test]
    fn sizes_stay_between_one_and_a_thousand() {
        assert_eq!(size(0, 0), (1, 1));
        assert_eq!(size(80, 24), (80, 24));
        assert_eq!(size(5000, 2000), (1000, 1000));
    }

    #[test]
    fn a_key_is_cut_to_its_algorithm_and_base64() {
        assert_eq!(
            openssh_key("ssh-ed25519 AAAAC3Nz host@example"),
            "ssh-ed25519 AAAAC3Nz"
        );
        assert_eq!(openssh_key("ssh-ed25519 AAAAC3Nz"), "ssh-ed25519 AAAAC3Nz");
    }

    #[test]
    fn the_browser_messages_are_read_and_secrets_need_no_fields() {
        let connect: FromBrowser = serde_json::from_str(
            r#"{"type":"connect","user":"alex","password":"pw","cols":80,"rows":24}"#,
        )
        .unwrap();
        match connect {
            FromBrowser::Connect(connect) => {
                assert_eq!(connect.user, "alex");
                assert_eq!(connect.password, "pw");
                assert!(connect.key.is_empty() && connect.passphrase.is_empty());
            }
            _other => panic!("expected a connect"),
        }
        assert!(matches!(
            serde_json::from_str::<FromBrowser>(r#"{"type":"answers","answers":["123456"]}"#),
            Ok(FromBrowser::Answers { .. })
        ));
        assert!(serde_json::from_str::<FromBrowser>(r#"{"type":"exec","command":"id"}"#).is_err());
        assert!(
            serde_json::from_str::<FromBrowser>(
                r#"{"type":"connect","user":"alex","cols":80,"rows":24,"agent":true}"#
            )
            .is_err()
        );
    }

    #[test]
    fn signing_out_ends_the_session_s_terminals_and_no_other() {
        let (mine, mut my_controls) = mpsc::channel(4);
        let (theirs, mut their_controls) = mpsc::channel(4);
        let (a, b) = (
            crate::secret::digest("token-a"),
            crate::secret::digest("token-b"),
        );
        register(a, mine);
        register(b, theirs);
        end_here(&a);
        assert!(matches!(my_controls.try_recv(), Ok(Control::SignedOut)));
        assert!(their_controls.try_recv().is_err());
        assert!(OPEN.with_borrow(|open| open.contains_key(&b) && !open.contains_key(&a)));
        end_here(&b);
    }

    #[test]
    fn a_host_key_is_asked_once_and_the_accepted_one_passes_again() {
        use russh::client::Handler;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (questions, mut asked) = mpsc::channel::<Question>(1);
            let mut checker = Checker {
                known: None,
                questions,
            };
            let answering = tokio::spawn(async move {
                let question = asked.recv().await.unwrap();
                assert_eq!(question.shown["type"], "hostkey");
                question.answer.send(true).unwrap();
                asked
            });
            let key = russh::keys::PublicKey::from_openssh(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
            )
            .unwrap();
            let public = PublicKeyOrCertificate::PublicKey {
                key,
                hash_alg: None,
            };
            assert!(checker.check_server_key(&public).await.unwrap());
            drop(answering.await.unwrap());
            assert!(checker.check_server_key(&public).await.unwrap());
        });
    }
}
