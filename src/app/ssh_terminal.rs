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
//! prompts, connected, failed (a sign-in the user may try again) and closed,
//! or confirm alone, when the host needs a passkey, a one-time code or a
//! compliant device first: the page then loads anew, which leads to the
//! portal's page for it.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use futures_util::future::{self, Either};
use russh::client;
use russh::{Channel, ChannelMsg, ChannelReadHalf};
use serde_json::json;
use tokio::sync::mpsc;

use super::portal_socket::{
    self, ANSWER_TIMEOUT, CHECK_EVERY, CONNECT_TIMEOUT, Connect, Control, End, Granted, PageSocket,
    Pages, QUEUE, next, next_connect, note, tell, while_open,
};
use super::ssh_sign_in::{Checker, connect_host, signed_in};
use super::*;
use crate::protocol::{OpenSsh, Visit};

/// The largest message the browser may send: a key file and its JSON.
const MAX_MESSAGE: usize = 64 * 1024;

/// The most output in one message to the browser: an SSH packet of it.
const MAX_OUTPUT: usize = 32 * 1024;

/// The terminal type the host is told.
const TERM: &str = "xterm-256color";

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
    sign_in: crate::assets::Linked,
    script: crate::assets::Linked,
}

/// The terminal page for the SSH host `name`.
pub(super) async fn page(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let visitor = match portal_socket::visitor(&app, &headers).await {
        Ok(visitor) => visitor,
        Err(elsewhere) => return *elsewhere,
    };
    let granted = grant(&app, &visitor.session, &name, &[], Visit::Opening).await;
    let (host_title, place, problem) = match granted {
        Ok(Granted::Open(open)) => (open.title, open.place, None),
        Ok(Granted::Confirm) => {
            return see_other_to(&confirm_page::address(&format!("/ssh/{name}/")));
        }
        Ok(Granted::Unreachable(reason)) => (
            name.clone(),
            String::new(),
            Some(format!("Cannot connect to the SSH host {name}: {reason}.")),
        ),
        Ok(Granted::Denied) => return not_found().await,
        Ok(Granted::Expired) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let assets = &app.assets;
    let mut response = html(&TerminalView {
        title: format!("{host_title} - Terminal"),
        page: app.links(),
        bar: portal_bar(&app, visitor.user.clone(), "/", true, visitor.csrf),
        name,
        host_title,
        place,
        problem,
        user: visitor.user,
        xterm: assets.linked("xterm-6.0.0.js"),
        xterm_css: assets.linked("xterm-6.0.0.css"),
        fit: assets.linked("addon-fit-0.11.0.js"),
        sign_in: assets.linked("host-sign-in.js"),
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
/// session whose user may open the host.
pub(super) async fn socket(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let refusal = "Terminals open only from the portal's own pages.";
    let session = match portal_socket::socket_session(&app, &headers, refusal) {
        Ok(session) => session,
        Err(refused) => return *refused,
    };
    let open = match grant(&app, &session, &name, &[], Visit::Opening).await {
        Ok(Granted::Open(open)) => open,
        Ok(Granted::Confirm) => return upgrade.on_upgrade(portal_socket::unconfirmed),
        Ok(Granted::Unreachable(reason)) => {
            return plain(
                StatusCode::FORBIDDEN,
                &format!("Cannot connect to the SSH host {name}: {reason}."),
            );
        }
        Ok(Granted::Denied) => return not_found().await,
        Ok(Granted::Expired) => return portal_socket::signed_out(),
        Err(error) => return failure(&error),
    };
    upgrade
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| run(app, session, name, open, socket))
}

/// Where the portal session's user may connect for the SSH host `name`, as
/// [`portal_socket::grant`] has it. `visit` says whether the user opens the
/// host now, or has it open and gave the terminal input since the last check;
/// either use keeps the portal session alive.
async fn grant(
    app: &App,
    session: &str,
    name: &str,
    addresses: &[IpAddr],
    visit: Visit,
) -> Result<Granted<OpenSsh>, String> {
    let asked = |addresses| PortalRequest::Ssh {
        session: session.to_owned(),
        name: name.to_owned(),
        addresses,
        visit,
    };
    portal_socket::grant(app, addresses, asked, |reply| match reply {
        PortalResponse::Ssh { ssh } => Ok(*ssh),
        other => Err(Box::new(other)),
    })
    .await
}

/// What only a terminal's browser sends.
#[derive(Debug)]
enum Typing {
    Resize {
        cols: u32,
        rows: u32,
    },
    Input(Bytes),
    /// The user used the mouse on the terminal.
    Active,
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

/// What a frame from the browser means for the terminal.
fn read(frame: Message) -> Result<Control<Typing>, String> {
    let text = match frame {
        Message::Text(text) => text,
        Message::Binary(bytes) => return Ok(Control::Own(Typing::Input(bytes))),
        other => return Err(format!("a frame of another kind: {other:?}")),
    };
    let message = serde_json::from_str::<FromBrowser>(&text).map_err(|error| error.to_string())?;
    Ok(match message {
        FromBrowser::Connect(connect) => Control::Connect(connect),
        FromBrowser::Accept => Control::Accept,
        FromBrowser::Decline => Control::Decline,
        FromBrowser::Answers { answers } => Control::Answers(answers),
        FromBrowser::Resize { cols, rows } => Control::Own(Typing::Resize { cols, rows }),
        FromBrowser::Active => Control::Own(Typing::Active),
    })
}

type Inbox = portal_socket::Inbox<Typing>;

thread_local! {
    /// The controls of the terminals this worker runs.
    static OPEN: Pages<Typing> = RefCell::new(HashMap::new());
}

/// Ends this worker's terminals of the portal session whose token has
/// `digest`, which signed out.
pub(super) fn end_here(digest: &[u8; 32]) {
    portal_socket::sign_out(&OPEN, digest);
}

/// The host started no shell, for the reason given.
fn no_shell(why: impl std::fmt::Display) -> End {
    End::Own {
        shown: "The host did not start a shell.".to_owned(),
        recorded: format!("the host started no shell: {why}"),
    }
}

fn shell_exited(status: u32) -> End {
    End::Own {
        shown: format!("The shell exited with status {status}."),
        recorded: format!("the shell exited with status {status}"),
    }
}

/// The shell ended on the signal named.
fn shell_signal(signal: &str) -> End {
    End::Own {
        shown: format!("The shell ended on signal {signal}."),
        recorded: format!("the shell ended on signal {signal}"),
    }
}

/// The host stopped taking input, for the reason given.
fn input_failed(why: impl std::fmt::Display) -> End {
    End::Own {
        shown: "The connection to the host failed.".to_owned(),
        recorded: format!("the host stopped taking input: {why}"),
    }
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
            Step::Output(data)
        }
        Some(ChannelMsg::ExitStatus { exit_status }) => Step::End(shell_exited(exit_status)),
        Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
            Step::End(shell_signal(&format!("{signal_name:?}")))
        }
        Some(ChannelMsg::Close) | None => Step::End(End::HostClosed),
        Some(_other) => Step::Next,
    }
}

/// Runs one terminal from the upgraded socket to its close.
async fn run(app: App, session: String, name: String, open: OpenSsh, socket: WebSocket) {
    let mut page = PageSocket::start(socket, "a terminal", &OPEN, &session, read);
    let access = Access {
        app: &app,
        session: &session,
        name: &name,
        open: &open,
    };
    let end = terminal(&access, &page.out, &mut page.inbox).await;
    page.close(&end).await;
}

/// A terminal's portal session, and the SSH host it opened: what the helper
/// is told and checks.
struct Access<'a> {
    app: &'a App,
    session: &'a str,
    name: &'a str,
    open: &'a OpenSsh,
}

impl Access<'_> {
    /// Checks every CHECK_EVERY whether the user may still open the host, and
    /// returns why not once they may not. `active` says the user gave the
    /// terminal input since the last check.
    async fn ended(&self, active: &AtomicBool) -> End {
        let open = self.open;
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            let visit = Visit::Open {
                active: active.swap(false, Ordering::Relaxed),
            };
            match grant(self.app, self.session, self.name, &[open.address], visit).await {
                Ok(Granted::Open(now)) if now.address == open.address && now.port == open.port => {}
                Ok(Granted::Open(_moved)) => return End::Moved,
                Ok(Granted::Unreachable(reason)) => return End::Unreachable(reason),
                Ok(Granted::Denied | Granted::Confirm) => return End::AccessEnded,
                Ok(Granted::Expired) => return End::SessionExpired,
                Err(error) => return End::HelperFailed(error),
            }
        }
    }

    /// Keeps the host key the user accepted, which the helper refuses on a
    /// server that takes no changes now; the key is then trusted for this
    /// terminal alone.
    async fn trust(&self, key: String) {
        let request = PortalRequest::SshTrust {
            session: self.session.to_owned(),
            name: self.name.to_owned(),
            key,
        };
        match portal_call(self.app, request).await {
            Ok(PortalResponse::Done) => {}
            Ok(other) => note!("an accepted host key was not kept: {other:?}"),
            Err(error) => {
                crate::console::log_warn!("web", "an accepted host key was not kept: {error}")
            }
        }
    }

    /// Records that the user signed in to the host as `ssh_user`; the number
    /// the helper gave the terminal.
    async fn started(&self, ssh_user: String) -> Result<u64, End> {
        let request = PortalRequest::SshStarted {
            session: self.session.to_owned(),
            name: self.name.to_owned(),
            ssh_user,
            address: self.open.address,
        };
        match portal_call(self.app, request).await {
            Ok(PortalResponse::Terminal { terminal }) => Ok(terminal),
            Ok(PortalResponse::Denied) => Err(End::NotAllowed),
            Ok(other) => Err(End::HelperFailed(format!(
                "it replied to a terminal's start with {other:?}"
            ))),
            Err(error) => Err(End::HelperFailed(error)),
        }
    }

    /// Records why the terminal with the number `terminal` ended.
    async fn stopped(&self, terminal: u64, end: &End) {
        let request = PortalRequest::SshEnded {
            terminal,
            reason: end.recorded(),
        };
        match portal_call(self.app, request).await {
            Ok(PortalResponse::Done) => {}
            Ok(other) => crate::console::log_warn!(
                "web",
                "the helper replied to a terminal's end with {other:?}"
            ),
            Err(error) => {
                crate::console::log_warn!("web", "a terminal's end was not recorded: {error}")
            }
        }
    }
}

/// The SSH session of one terminal, from the browser's sign-in to its end;
/// why it ended.
async fn terminal(access: &Access<'_>, out: &mpsc::Sender<Message>, inbox: &mut Inbox) -> End {
    let connect = match next_connect(inbox).await {
        Ok(connect) => connect,
        Err(end) => return end,
    };
    let address = SocketAddr::new(access.open.address, access.open.port);
    let known = access.open.known_key.clone();
    let (mut host, accepted) = match connect_host(address, known, CONNECT_TIMEOUT, out, inbox).await
    {
        Ok(connected) => connected,
        Err(end) => return end,
    };
    if let Some(key) = accepted {
        access.trust(key).await;
    }
    let end = match signed_in(&mut host.handle, connect, out, inbox).await {
        Ok(connect) => session(access, &host.handle, connect, out, inbox).await,
        Err(end) => end,
    };
    host.leave();
    end
}

/// The user's session on the host once they signed in as `connect` has it,
/// whose start and end the helper records; why it ended.
async fn session(
    access: &Access<'_>,
    handle: &client::Handle<Checker>,
    connect: Connect,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox,
) -> End {
    let ssh_user = connect.user.clone();
    let (cols, rows) = size(connect.cols, connect.rows);
    drop(connect);
    let terminal = match access.started(ssh_user).await {
        Ok(terminal) => terminal,
        Err(end) => return end,
    };
    let active = AtomicBool::new(false);
    let end = tokio::select! {
        end = access.ended(&active) => end,
        end = shell(handle, out, inbox, cols, rows, &active) => end,
    };
    access.stopped(terminal, &end).await;
    end
}

/// The shell: a terminal of the browser's size on the host, whose output goes
/// to the browser and the user's keys to the host, until either ends; why it
/// ended. `active` is set when the user types or uses the mouse.
async fn shell(
    handle: &client::Handle<Checker>,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox,
    cols: u32,
    rows: u32,
    active: &AtomicBool,
) -> End {
    let late = no_shell("it did not respond in time");
    let starting = start_shell(handle, cols, rows);
    let channel = match while_open(inbox, ANSWER_TIMEOUT, late, starting).await {
        Ok(Ok(channel)) => channel,
        Ok(Err(end)) | Err(end) => return end,
    };
    if !tell(out, json!({"type": "connected"})).await {
        return End::BrowserClosed;
    }
    let (read_half, write_half) = channel.split();
    let send = |typed| {
        let host = &write_half;
        async move {
            match typed {
                Typed::Keys(keys) => host.data_bytes(keys).await,
                Typed::Size(cols, rows) => host.window_change(cols, rows, 0, 0).await,
            }
        }
    };
    tokio::select! {
        end = output(read_half, out) => end,
        end = input(inbox, active, send) => end,
    }
}

/// Opens a session on the host with a terminal of `cols` by `rows` and starts
/// its shell.
async fn start_shell(
    handle: &client::Handle<Checker>,
    cols: u32,
    rows: u32,
) -> Result<Channel<client::Msg>, End> {
    let channel = handle
        .channel_open_session()
        .await
        .map_err(|error| no_shell(format!("it opened no session: {error}")))?;
    channel
        .request_pty(false, TERM, cols, rows, 0, 0, &[])
        .await
        .map_err(|error| no_shell(format!("it gave no terminal: {error}")))?;
    channel.request_shell(false).await.map_err(no_shell)?;
    Ok(channel)
}

/// Sends the shell's output to the browser until the shell ends; why.
async fn output(mut channel: ChannelReadHalf, out: &mpsc::Sender<Message>) -> End {
    loop {
        match step(channel.wait().await) {
            Step::Output(mut data) => {
                while !data.is_empty() {
                    let part = data.split_to(data.len().min(MAX_OUTPUT));
                    if out.send(Message::Binary(part)).await.is_err() {
                        return End::BrowserClosed;
                    }
                }
            }
            Step::End(end) => return end,
            Step::Next => continue,
        }
    }
}

/// What the browser has for the shell.
#[derive(Debug, PartialEq, Eq)]
enum Typed {
    Keys(Bytes),
    /// The terminal's new size in columns and rows.
    Size(u32, u32),
}

/// What `control` has for the shell, or why it ends the terminal. `active` is
/// set when the user typed or used the mouse.
fn typed(control: Control<Typing>, active: &AtomicBool) -> Result<Option<Typed>, End> {
    match control {
        Control::Own(Typing::Input(keys)) => {
            active.store(true, Ordering::Relaxed);
            Ok(Some(Typed::Keys(keys)))
        }
        Control::Own(Typing::Resize { cols, rows }) => {
            let (cols, rows) = size(cols, rows);
            Ok(Some(Typed::Size(cols, rows)))
        }
        Control::Own(Typing::Active) => {
            active.store(true, Ordering::Relaxed);
            Ok(None)
        }
        Control::Gone => Err(End::BrowserClosed),
        Control::Unknown => Err(End::UnknownMessage),
        Control::SignedOut => Err(End::SignedOut),
        Control::Connect(_) | Control::Accept | Control::Decline | Control::Answers(_) => Ok(None),
    }
}

/// Sends the shell what the browser has for it with `send`, in order, until
/// the terminal ends; why. The browser's messages are read while the host
/// takes one, so its leaving ends the terminal however slow the host is.
/// With QUEUE of them waiting none is read, and the host has ANSWER_TIMEOUT
/// to take the one it is on.
async fn input<F>(inbox: &mut Inbox, active: &AtomicBool, send: impl Fn(Typed) -> F) -> End
where
    F: Future<Output = Result<(), russh::Error>>,
{
    let mut waiting = VecDeque::new();
    loop {
        let first = match waiting.pop_front() {
            Some(first) => first,
            None => match typed(next(inbox).await, active) {
                Ok(Some(first)) => first,
                Ok(None) => continue,
                Err(end) => return end,
            },
        };
        let mut sending = pin!(send(first));
        let sent = loop {
            if waiting.len() >= QUEUE {
                match tokio::time::timeout(ANSWER_TIMEOUT, sending).await {
                    Ok(sent) => break sent,
                    Err(elapsed) => return input_failed(elapsed),
                }
            }
            match future::select(sending.as_mut(), pin!(next(inbox))).await {
                Either::Left((sent, _next)) => break sent,
                Either::Right((control, _sending)) => match typed(control, active) {
                    Ok(Some(more)) => waiting.push_back(more),
                    Ok(None) => {}
                    Err(end) => return end,
                },
            }
        };
        match sent {
            Ok(()) => {}
            Err(error) => return input_failed(error),
        }
    }
}

/// A terminal size the host is told: 1 to 1000 columns and rows.
fn size(cols: u32, rows: u32) -> (u32, u32) {
    (cols.clamp(1, 1000), rows.clamp(1, 1000))
}

#[cfg(test)]
mod tests {
    use russh::keys::ssh_key::LineEnding;

    use super::super::ssh_sign_in::test_host::{self, as_known, block_on, new_key, sign_in, told};
    use super::*;

    #[test]
    fn the_shell_s_end_is_told_and_recorded_with_its_status() {
        assert_eq!(shell_exited(0).shown(), "The shell exited with status 0.");
        assert_eq!(shell_exited(0).recorded(), "the shell exited with status 0");
        assert!(matches!(step(Some(ChannelMsg::Eof)), Step::Next));
        assert!(matches!(
            step(Some(ChannelMsg::ExitStatus { exit_status: 0 })),
            Step::End(end) if end == shell_exited(0)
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
    }

    #[test]
    fn sizes_stay_between_one_and_a_thousand() {
        assert_eq!(size(0, 0), (1, 1));
        assert_eq!(size(80, 24), (80, 24));
        assert_eq!(size(5000, 2000), (1000, 1000));
    }

    #[test]
    fn the_browser_messages_are_read_and_secrets_need_no_fields() {
        let message = |text: &str| read(Message::Text(text.into()));
        let connect =
            message(r#"{"type":"connect","user":"alex","password":"pw","cols":80,"rows":24}"#);
        match connect {
            Ok(Control::Connect(connect)) => {
                assert_eq!(connect.user, "alex");
                assert_eq!(connect.password, "pw");
                assert_eq!((connect.cols, connect.rows), (80, 24));
                assert!(connect.key.is_empty() && connect.passphrase.is_empty());
            }
            other => panic!("expected a connect, got {other:?}"),
        }
        assert!(matches!(
            message(r#"{"type":"answers","answers":["123456"]}"#),
            Ok(Control::Answers(answers)) if answers == ["123456"]
        ));
        assert!(matches!(
            message(r#"{"type":"active"}"#),
            Ok(Control::Own(Typing::Active))
        ));
        assert!(matches!(
            read(Message::Binary(Bytes::from_static(b"ls"))),
            Ok(Control::Own(Typing::Input(keys))) if &keys[..] == b"ls"
        ));
        for refused in [
            r#"{"type":"exec","command":"id"}"#,
            r#"{"type":"connect","user":"alex","cols":80,"rows":24,"agent":true}"#,
        ] {
            assert!(message(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_key_file_opens_a_shell_and_the_host_opens_no_channel() {
        block_on(async {
            let (host_key, user_key) = (new_key(), new_key());
            let (address, host, session) = test_host::start(&host_key, user_key.public_key()).await;
            let (out, mut shown) = mpsc::channel(QUEUE);
            let (controls, mut inbox) = mpsc::channel(QUEUE);
            let active = AtomicBool::new(false);
            let terminal = async {
                let (mut host, accepted) =
                    connect_host(address, None, CONNECT_TIMEOUT, &out, &mut inbox).await?;
                let file = user_key.to_openssh(LineEnding::LF).unwrap();
                let connect = sign_in("", &file);
                let connect = signed_in(&mut host.handle, connect, &out, &mut inbox).await?;
                let (cols, rows) = (connect.cols, connect.rows);
                let end = shell(&host.handle, &out, &mut inbox, cols, rows, &active).await;
                host.leave();
                Ok::<_, End>((accepted, end))
            };
            let browser = async {
                assert_eq!(told(&mut shown).await["type"], "hostkey");
                controls.send(Control::Accept).await.unwrap();
                assert_eq!(told(&mut shown).await["type"], "connected");
                let opened = host
                    .await
                    .unwrap()
                    .channel_open_forwarded_tcpip("localhost", 80, "localhost", 80)
                    .await;
                assert!(opened.is_err());
                for typed in [&b"ls"[..], b"exit"] {
                    let typed = Control::Own(Typing::Input(Bytes::copy_from_slice(typed)));
                    controls.send(typed).await.unwrap();
                }
                let echo = shown.recv().await;
                assert_eq!(echo, Some(Message::Binary(Bytes::from_static(b"ls"))));
            };
            let (terminal, ()) = future::join(terminal, browser).await;
            let (accepted, end) = terminal.unwrap();
            assert_eq!(accepted, Some(as_known(&host_key)));
            assert_eq!(end, shell_exited(3));
            assert!(active.load(Ordering::Relaxed));
            let closed = tokio::time::timeout(CONNECT_TIMEOUT, session).await;
            assert!(closed.is_ok());
        });
    }

    #[test]
    fn a_host_that_takes_no_input_does_not_delay_the_terminal_s_end() {
        block_on(async {
            for (last, end) in [
                (Control::SignedOut, End::SignedOut),
                (Control::Gone, End::BrowserClosed),
                (Control::Unknown, End::UnknownMessage),
            ] {
                let (controls, mut inbox) = mpsc::channel(QUEUE);
                for keys in ["a", "b", "c"] {
                    let typed = Control::Own(Typing::Input(keys.into()));
                    controls.send(typed).await.unwrap();
                }
                controls.send(last).await.unwrap();
                let active = AtomicBool::new(false);
                let stalled = |_typed| future::pending();
                assert_eq!(input(&mut inbox, &active, stalled).await, end);
                assert!(active.load(Ordering::Relaxed));
            }
        });
    }

    #[test]
    fn what_the_user_types_goes_to_the_host_in_order() {
        block_on(async {
            let (controls, mut inbox) = mpsc::channel(QUEUE);
            for typing in [
                Typing::Input("a".into()),
                Typing::Resize {
                    cols: 5000,
                    rows: 0,
                },
                Typing::Active,
                Typing::Input("b".into()),
                Typing::Input("last".into()),
            ] {
                controls.send(Control::Own(typing)).await.unwrap();
            }
            let sent = RefCell::new(Vec::new());
            let slow = |typed| {
                let sent = &sent;
                async move {
                    tokio::task::yield_now().await;
                    if typed == Typed::Keys("last".into()) {
                        return Err(russh::Error::Disconnect);
                    }
                    sent.borrow_mut().push(typed);
                    Ok(())
                }
            };
            let end = input(&mut inbox, &AtomicBool::new(false), slow).await;
            assert_eq!(end, input_failed(russh::Error::Disconnect));
            assert_eq!(
                sent.take(),
                [
                    Typed::Keys("a".into()),
                    Typed::Size(1000, 1),
                    Typed::Keys("b".into()),
                ]
            );
        });
    }
}
