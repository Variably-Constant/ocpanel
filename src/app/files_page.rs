//! The user portal's file pages, at /files/<name>/: the page that shows the
//! folders of a file share, and the WebSocket at /files/<name>/socket through
//! which this process keeps the connection to the share's host for the
//! browser. The helper determines who may open which share and where it
//! connects, as it does for the SSH hosts, and records what the user does with
//! files and folders; nothing the user types to sign in outlives the sign-in.
//!
//! Every message on the socket is a JSON text frame, an object with a "type",
//! but the parts of an upload: a binary frame with the upload's number in four
//! bytes and the part after it. The browser signs in with the messages of a
//! terminal's page. Then it sends work, each with a number of its own, and
//! stop to end one of them early. This process sends listed with items of a
//! folder, go when an upload may start, taken when the host has a part of it
//! and gone with how many items a deletion is through, and at the end of each
//! piece of work done, stopped, exists or problem, all with its number. It
//! sends rules when what the user may do in the share changed, and notice for
//! a download that failed. The files a browser gets come as plain requests,
//! which [`super::file_downloads`] passes here.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use futures_util::StreamExt;
use russh::{ChannelMsg, client};
use serde_json::{Value, json};
use subetha_core::SwapCell;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinError, JoinSet};

use super::file_downloads::{self, Ask, Downloads, How, Wanted, shown_as};
use super::file_host::{
    self, Deletion, Entry, FileHost, Folder, ItemPath, Kind, NotCopied, Problem, Reading, Writing,
    missing,
};
use super::file_host_sftp::Sftp;
use super::file_host_smb;
use super::portal_socket::{
    self, ANSWER_TIMEOUT, CHECK_EVERY, CONNECT_TIMEOUT, Connect, Control, End, Granted, PageSocket,
    Pages, next, next_connect, note, tell, while_open,
};
use super::ssh_sign_in::{self, Checker, Host, connect_host};
use super::*;
use crate::fileshares::Over;
use crate::protocol::{FileAction, OpenFiles, Visit};

/// The most bytes of an upload in one message.
const PART: usize = 256 * 1024;

/// How many bytes the number of an upload takes in front of a part of it.
const NUMBER: usize = 4;

/// The largest message the browser may send.
const MAX_MESSAGE: usize = NUMBER + PART;

/// How many parts of its uploads a page may send ahead of the host.
const PARTS_AHEAD: usize = 16;

/// How many pieces of work a page may have going at once.
const WORK_AT_ONCE: usize = 64;

/// How often a page is told how far a deletion is.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);

const MEGABYTE: u64 = 1024 * 1024;

#[derive(Template)]
#[template(path = "portal_files.html")]
struct FilesView {
    title: String,
    page: PageLinks,
    bar: PortalBar,
    name: String,
    host_title: String,
    place: String,
    /// Why the share cannot open, instead of its folders.
    problem: Option<String>,
    /// The portal user's name, which the sign-in dialog starts with.
    user: String,
    /// Whether the host takes a key file as well as a password.
    key_files: bool,
    sign_in: crate::assets::Linked,
    script: crate::assets::Linked,
}

/// The page for the file share `name`.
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
    let (host_title, place, key_files, problem) = match granted {
        Ok(Granted::Open(open)) => (open.title, open.place, open.over == Over::Sftp, None),
        Ok(Granted::Confirm) => {
            return see_other_to(&confirm_page::address(&format!("/files/{name}/")));
        }
        Ok(Granted::Unreachable(reason)) => (
            name.clone(),
            String::new(),
            false,
            Some(format!(
                "Cannot connect to the file share {name}: {reason}."
            )),
        ),
        Ok(Granted::Denied) => return not_found().await,
        Ok(Granted::Expired) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    html(&FilesView {
        title: format!("{host_title} - Files"),
        page: app.links(),
        bar: portal_bar(&app, visitor.user.clone(), "/", true, visitor.csrf),
        name,
        host_title,
        place,
        problem,
        user: visitor.user,
        key_files,
        sign_in: app.assets.linked("host-sign-in.js"),
        script: app.assets.linked("files.js"),
    })
}

/// The page's WebSocket, opened only from the portal's own pages by a session
/// whose user may open the share.
pub(super) async fn socket(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    let refusal = "File shares open only from the portal's own pages.";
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
                &format!("Cannot connect to the file share {name}: {reason}."),
            );
        }
        Ok(Granted::Denied) => return not_found().await,
        Ok(Granted::Expired) => return portal_socket::signed_out(),
        Err(error) => return failure(&error),
    };
    let access = Access {
        app,
        session,
        name,
        open,
    };
    upgrade
        .max_message_size(MAX_MESSAGE)
        .max_frame_size(MAX_MESSAGE)
        .on_upgrade(move |socket| run(access, socket))
}

/// Where the portal session's user may connect for the file share `name`, as
/// [`portal_socket::grant`] has it.
async fn grant(
    app: &App,
    session: &str,
    name: &str,
    addresses: &[IpAddr],
    visit: Visit,
) -> Result<Granted<OpenFiles>, String> {
    let asked = |addresses| PortalRequest::Files {
        session: session.to_owned(),
        name: name.to_owned(),
        addresses,
        visit,
    };
    portal_socket::grant(app, addresses, asked, |reply| match reply {
        PortalResponse::Files { files } => Ok(*files),
        other => Err(Box::new(other)),
    })
    .await
}

/// What only a file page's browser sends.
#[derive(Debug)]
enum Own {
    /// The user used the page.
    Active,
    /// Work for the host, with the number the page gave it.
    Work(u32, Work),
    /// The work with this number is to end early.
    Stop(u32),
    /// The next part of the upload with this number.
    Part(u32, Bytes),
}

/// What a page has the host do. Folders and items are named as
/// [`ItemPath::read`] reads them.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Work {
    List { folder: String },
    MakeFolder { folder: String, name: String },
    Rename { item: String, name: String },
    Delete { item: String },
    Upload(Upload),
}

/// A file a page uploads.
#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    folder: String,
    name: String,
    size: u64,
    /// Whether it takes the place of a file with its name.
    replace: bool,
    /// The temporary file an earlier try of it left, when the connection to
    /// the host ended in the middle.
    leftover: Option<String>,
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
    /// The user used the page since it last sent this message.
    Active,
    Work {
        id: u32,
        work: Work,
    },
    Stop {
        id: u32,
    },
}

/// What a frame from the browser means for the page.
fn read(frame: Message) -> Result<Control<Own>, String> {
    let text = match frame {
        Message::Text(text) => text,
        Message::Binary(bytes) => {
            let Some((number, _part)) = bytes.split_first_chunk::<NUMBER>() else {
                return Err("a part of an upload without its number".to_owned());
            };
            let id = u32::from_be_bytes(*number);
            return Ok(Control::Own(Own::Part(id, bytes.slice(NUMBER..))));
        }
        other => return Err(format!("a frame of another kind: {other:?}")),
    };
    let message = serde_json::from_str::<FromBrowser>(&text).map_err(|error| error.to_string())?;
    Ok(match message {
        FromBrowser::Connect(connect) => Control::Connect(connect),
        FromBrowser::Accept => Control::Accept,
        FromBrowser::Decline => Control::Decline,
        FromBrowser::Answers { answers } => Control::Answers(answers),
        FromBrowser::Active => Control::Own(Own::Active),
        FromBrowser::Work { id, work } => Control::Own(Own::Work(id, work)),
        FromBrowser::Stop { id } => Control::Own(Own::Stop(id)),
    })
}

type Inbox = portal_socket::Inbox<Own>;

thread_local! {
    /// The controls of the file pages this worker runs.
    static OPEN: Pages<Own> = RefCell::new(HashMap::new());
}

/// Ends this worker's file pages of the portal session whose token has
/// `digest`, which signed out.
pub(super) fn end_here(digest: &[u8; 32]) {
    portal_socket::sign_out(&OPEN, digest);
}

/// The connection to the host is gone, for the reason given.
fn connection_lost(why: &str) -> End {
    End::Own {
        shown: Problem::Lost(String::new()).shown(),
        recorded: format!("the connection to the host ended: {why}"),
    }
}

/// What a page is told that begins more work than it may have going.
const TOO_MUCH: &str = "The page has too much going at once.";

/// The page began more work than it may have going, and did not read that it
/// was refused.
fn too_much() -> End {
    End::Own {
        shown: TOO_MUCH.to_owned(),
        recorded: "the page had too much going at once".to_owned(),
    }
}

/// The host started no SFTP session, for the reason given.
fn no_sftp(why: impl std::fmt::Display) -> End {
    End::Own {
        shown: "The host does not offer SFTP to your account.".to_owned(),
        recorded: format!("the host started no SFTP session: {why}"),
    }
}

/// Runs one page from the upgraded socket to its close.
async fn run(access: Access, socket: WebSocket) {
    let mut page = PageSocket::start(socket, "a file page", &OPEN, &access.session, read);
    match signed_in(&access, &page.out, &mut page.inbox).await {
        Err(end) => page.close(&end).await,
        Ok(SignedIn {
            host,
            mut ssh,
            account,
        }) => {
            work(&access, page, host, ssh.as_mut(), account).await;
            if let Some(ssh) = ssh {
                ssh.leave();
            }
        }
    }
}

/// The page's work at the host its user signed in to as `account`, up to the
/// page's close. The browser is told why the page ended before the work that
/// has to finish is waited for.
async fn work(
    access: &Access,
    mut page: PageSocket<Own>,
    host: FileHost,
    ssh: Option<&mut Host>,
    account: String,
) {
    let (downloads, key) = match Downloads::open(&access.session, &access.name) {
        Ok(opened) => opened,
        Err(error) => {
            page.close(&End::HelperFailed(error)).await;
            return host.leave().await;
        }
    };
    let files = match access.started(account).await {
        Ok(files) => files,
        Err(end) => {
            page.close(&end).await;
            return host.leave().await;
        }
    };
    let mut open = OpenPage::on(access, host, page.out.clone(), files, downloads);
    let connected = json!({
        "type": "connected",
        "key": key,
        "part": PART,
        "ahead": PARTS_AHEAD,
        "rules": Rules::of(&access.open),
    });
    let end = match tell(&page.out, connected).await {
        true => open.run(access, ssh, &mut page.inbox).await,
        false => End::BrowserClosed,
    };
    page.close(&end).await;
    open.finish(access, &end).await;
}

/// A page's portal session, and the file share it opened: what the helper is
/// told and checks.
struct Access {
    app: App,
    session: String,
    name: String,
    open: OpenFiles,
}

impl Access {
    /// Checks every CHECK_EVERY whether the user may still open the share,
    /// takes over what they may do in it, and returns why the page ends once
    /// they may not or the share is another one.
    async fn ended(&self, shared: &Shared) -> End {
        let open = &self.open;
        let at = [open.address];
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            let visit = Visit::Open {
                active: shared.active.swap(false, Ordering::Relaxed),
            };
            match grant(&self.app, &self.session, &self.name, &at, visit).await {
                Ok(Granted::Open(now)) => {
                    let same = now.address == open.address
                        && now.port == open.port
                        && now.over == open.over
                        && now.folder == open.folder;
                    if !same {
                        return End::Moved;
                    }
                    shared.take_over(Rules::of(&now));
                }
                Ok(Granted::Unreachable(reason)) => return End::Unreachable(reason),
                Ok(Granted::Denied | Granted::Confirm) => return End::AccessEnded,
                Ok(Granted::Expired) => return End::SessionExpired,
                Err(error) => return End::HelperFailed(error),
            }
        }
    }

    /// Keeps the host key the user accepted, which the helper refuses on a
    /// server that takes no changes now; the key is then trusted for this
    /// page alone.
    async fn trust(&self, key: String) {
        let request = PortalRequest::FilesTrust {
            session: self.session.clone(),
            name: self.name.clone(),
            key,
        };
        match portal_call(&self.app, request).await {
            Ok(PortalResponse::Done) => {}
            Ok(other) => note!("an accepted host key was not kept: {other:?}"),
            Err(error) => {
                crate::console::log_warn!("web", "an accepted host key was not kept: {error}")
            }
        }
    }

    /// Records that the user signed in to the host as `account`; the number
    /// the helper gave the visit.
    async fn started(&self, account: String) -> Result<u64, End> {
        let request = PortalRequest::FilesStarted {
            session: self.session.clone(),
            name: self.name.clone(),
            account,
            address: self.open.address,
        };
        match portal_call(&self.app, request).await {
            Ok(PortalResponse::FilesOpened { files }) => Ok(files),
            Ok(PortalResponse::Denied) => Err(End::NotAllowed),
            Ok(other) => Err(End::HelperFailed(format!(
                "it replied to a file page's start with {other:?}"
            ))),
            Err(error) => Err(End::HelperFailed(error)),
        }
    }

    /// Records why the visit with the number `files` ended.
    async fn stopped(&self, files: u64, end: &End) {
        let request = PortalRequest::FilesEnded {
            files,
            reason: end.recorded(),
        };
        match portal_call(&self.app, request).await {
            Ok(PortalResponse::Done) => {}
            Ok(other) => crate::console::log_warn!(
                "web",
                "the helper replied to a file page's end with {other:?}"
            ),
            Err(error) => {
                crate::console::log_warn!("web", "a file page's end was not recorded: {error}")
            }
        }
    }
}

/// The host a page's user signed in to.
struct SignedIn {
    host: FileHost,
    /// The SSH session the host's SFTP runs on; none over SMB.
    ssh: Option<Host>,
    /// The account's name on the host.
    account: String,
}

/// Signs the page's user in to the share's host.
async fn signed_in(
    access: &Access,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox,
) -> Result<SignedIn, End> {
    let connect = next_connect(inbox).await?;
    let open = &access.open;
    if let Over::Smb { share, encrypt } = &open.over {
        let signed_in = file_host_smb::signed_in(open, share, *encrypt, connect, out, inbox);
        let (host, account) = signed_in.await?;
        return Ok(SignedIn {
            host: FileHost::Smb(host),
            ssh: None,
            account,
        });
    }
    let address = SocketAddr::new(open.address, open.port);
    let known = open.known_key.clone();
    let (mut ssh, accepted) = connect_host(address, known, CONNECT_TIMEOUT, out, inbox).await?;
    if let Some(key) = accepted {
        access.trust(key).await;
    }
    match over_ssh(&mut ssh.handle, &open.folder, connect, out, inbox).await {
        Ok((host, account)) => Ok(SignedIn {
            host: FileHost::Sftp(host),
            ssh: Some(ssh),
            account,
        }),
        Err(end) => {
            ssh.leave();
            Err(end)
        }
    }
}

/// Signs the user in on the SSH session `handle` and starts SFTP on it, with
/// `folder` as the top one; also the account's name.
async fn over_ssh(
    handle: &mut client::Handle<Checker>,
    folder: &str,
    connect: Connect,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox,
) -> Result<(Sftp, String), End> {
    let connect = ssh_sign_in::signed_in(handle, connect, out, inbox).await?;
    let late = no_sftp("it did not respond in time");
    let starting = start_sftp(handle, folder);
    let host = while_open(inbox, ANSWER_TIMEOUT, late, starting).await??;
    Ok((host, connect.user.clone()))
}

/// Starts SFTP on a session of its own over SSH.
async fn start_sftp(handle: &client::Handle<Checker>, folder: &str) -> Result<Sftp, End> {
    let mut channel = handle
        .channel_open_session()
        .await
        .map_err(|error| no_sftp(format!("it opened no session: {error}")))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(no_sftp)?;
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => break,
            Some(ChannelMsg::Failure | ChannelMsg::Close) | None => {
                return Err(no_sftp("it refused the subsystem"));
            }
            Some(_other) => {}
        }
    }
    let started = Sftp::start(channel.into_stream(), folder).await;
    started.map_err(|problem| match problem {
        Problem::Missing | Problem::NotAFolder => missing("folder", folder),
        Problem::NotPermitted => End::Own {
            shown: "Your account on the host may not open this folder.".to_owned(),
            recorded: "the account may not open the share's folder".to_owned(),
        },
        Problem::Lost(why) | Problem::Other(why) => End::Failed("SFTP", why),
        other => End::Failed("SFTP", other.shown()),
    })
}

/// What the user may do in the share, as the page is told it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Rules {
    read_only: bool,
    /// The bytes of the largest file the user may upload; none for no limit.
    upload_limit: Option<u64>,
}

impl Rules {
    fn of(open: &OpenFiles) -> Rules {
        Rules {
            read_only: open.read_only,
            upload_limit: open.upload_limit,
        }
    }
}

/// What the work of a signed-in page shares.
struct Shared {
    app: App,
    host: FileHost,
    over: Over,
    out: mpsc::Sender<Message>,
    /// The number the helper gave the visit.
    files: u64,
    /// The rules as the helper had them last.
    rules: SwapCell<Rules>,
    /// The rules the page was told last.
    told: SwapCell<Rules>,
    /// Whether the user used the page, or a file was on its way, since the
    /// last check.
    active: AtomicBool,
}

/// A piece of work that is over.
struct Finished {
    /// The number the page gave it; none for a download.
    id: Option<u32>,
    /// Why the page ends with it, when it does.
    end: Option<End>,
}

/// A part of an upload on its way to the host. The page's count of them has it
/// until it goes.
struct Part {
    bytes: Bytes,
    ahead: Arc<AtomicUsize>,
}

impl Drop for Part {
    fn drop(&mut self) {
        self.ahead.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A piece of work the page can still end early, which it is told to when
/// this goes.
struct Going {
    /// Where the parts of an upload go.
    parts: mpsc::Sender<Part>,
    /// Whether it goes on once the browser has left.
    outlives_page: bool,
    _stop: oneshot::Sender<()>,
}

/// A signed-in page and the work it has going.
struct OpenPage {
    shared: Arc<Shared>,
    downloads: Downloads,
    /// Work that may change something at the host. It is waited for when the
    /// page ends.
    changes: JoinSet<Finished>,
    /// Listings and downloads, which are cut when the page ends.
    reads: JoinSet<Finished>,
    going: HashMap<u32, Going>,
    /// How many parts of uploads are on their way to the host.
    ahead: Arc<AtomicUsize>,
    /// The file the browser got last, and what for.
    last: Option<(String, How)>,
}

impl OpenPage {
    /// The page of the visit numbered `files` at `host`, with nothing going
    /// yet. `out` is the way to its browser.
    fn on(
        access: &Access,
        host: FileHost,
        out: mpsc::Sender<Message>,
        files: u64,
        downloads: Downloads,
    ) -> OpenPage {
        OpenPage {
            shared: Arc::new(Shared {
                app: access.app.clone(),
                host,
                over: access.open.over.clone(),
                out,
                files,
                rules: SwapCell::new(Rules::of(&access.open)),
                told: SwapCell::new(Rules::of(&access.open)),
                active: AtomicBool::new(false),
            }),
            downloads,
            changes: JoinSet::new(),
            reads: JoinSet::new(),
            going: HashMap::new(),
            ahead: Arc::default(),
            last: None,
        }
    }

    /// Does what the browser sends until the page ends; why it ends. After the
    /// browser has left, its downloads and deletions are finished first.
    async fn run(&mut self, access: &Access, ssh: Option<&mut Host>, inbox: &mut Inbox) -> End {
        let shared = Arc::clone(&self.shared);
        let mut ended = pin!(access.ended(&shared));
        let mut host_gone = pin!(shared.host_gone(ssh));
        let (mut left, mut listening) = (false, true);
        loop {
            if left && self.changes.is_empty() && self.reads.is_empty() {
                return End::BrowserClosed;
            }
            let finished = tokio::select! {
                end = &mut ended => return end,
                end = &mut host_gone => return end,
                control = next(inbox), if listening => {
                    match control {
                        Control::Own(own) => {
                            if let Err(end) = self.take(own) {
                                return end;
                            }
                        }
                        Control::Unknown => return End::UnknownMessage,
                        Control::SignedOut => return End::SignedOut,
                        Control::Gone => {
                            listening = !left;
                            left = true;
                            self.going.retain(|_id, going| going.outlives_page);
                        }
                        Control::Connect(_)
                        | Control::Accept
                        | Control::Decline
                        | Control::Answers(_) => {}
                    }
                    continue;
                }
                Some(ask) = self.downloads.asks.recv() => {
                    self.send(ask);
                    continue;
                }
                Some(finished) = self.changes.join_next() => finished,
                Some(finished) = self.reads.join_next() => finished,
            };
            match finished {
                Ok(Finished { id, end }) => {
                    if let Some(id) = id {
                        self.going.remove(&id);
                    }
                    if let Some(end) = end {
                        return end;
                    }
                }
                Err(error) => stopped_short(&error),
            }
        }
    }

    /// Does what the browser sent, or why the page ends with it.
    fn take(&mut self, own: Own) -> Result<(), End> {
        if !matches!(own, Own::Part(..)) {
            self.shared.active.store(true, Ordering::Relaxed);
        }
        match own {
            Own::Active => {}
            Own::Work(id, work) => self.begin(id, work)?,
            Own::Stop(id) => {
                self.going.remove(&id);
            }
            Own::Part(id, bytes) => self.pass(id, bytes),
        }
        Ok(())
    }

    /// Begins `work`, whose replies name `id`. A page with too much going is
    /// refused more, and ends when it is too far behind to be told that.
    fn begin(&mut self, id: u32, work: Work) -> Result<(), End> {
        if self.going.len() >= WORK_AT_ONCE || self.going.contains_key(&id) {
            let refused = json!({"type": "problem", "id": id, "message": TOO_MUCH});
            return match self.shared.tell_now(refused) {
                true => Ok(()),
                false => Err(too_much()),
            };
        }
        let (stop, stopped) = oneshot::channel();
        let (parts, received) = mpsc::channel(PARTS_AHEAD);
        let going = Going {
            parts,
            outlives_page: matches!(work, Work::Delete { .. }),
            _stop: stop,
        };
        self.going.insert(id, going);
        let tasks = match work {
            Work::List { .. } => &mut self.reads,
            Work::MakeFolder { .. }
            | Work::Rename { .. }
            | Work::Delete { .. }
            | Work::Upload(_) => &mut self.changes,
        };
        let shared = Arc::clone(&self.shared);
        tasks.spawn(async move { shared.finish(id, work, received, stopped).await });
        Ok(())
    }

    /// Passes a part to the upload with the number `id`, unless that is over.
    /// A page that sends more parts ahead than it may loses the upload.
    fn pass(&mut self, id: u32, bytes: Bytes) {
        let Some(going) = self.going.get(&id) else {
            return;
        };
        let ahead = self.ahead.fetch_add(1, Ordering::Relaxed);
        let part = Part {
            bytes,
            ahead: Arc::clone(&self.ahead),
        };
        let passed = match ahead < PARTS_AHEAD {
            true => going.parts.try_send(part),
            false => Err(mpsc::error::TrySendError::Full(part)),
        };
        match passed {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(error @ mpsc::error::TrySendError::Full(_)) => {
                note!("a file page sent more of an upload than it may: {error}");
                self.going.remove(&id);
            }
        }
    }

    /// Sends the browser a file, or a part of it. What the browser gets is
    /// recorded once, and not again for each part of it that follows.
    fn send(&mut self, ask: Ask) {
        self.shared.active.store(true, Ordering::Relaxed);
        let this = Some((ask.item.clone(), ask.wanted.how));
        let record = !ask.wanted.head && (ask.wanted.is_from_the_start() || self.last != this);
        if record {
            self.last = this;
        }
        let shared = Arc::clone(&self.shared);
        self.reads.spawn(async move {
            let Ask {
                item,
                wanted,
                reply,
            } = ask;
            let end = match shared.send(&item, &wanted, reply, record).await {
                Ok(()) => None,
                Err(NotDone { reply, end }) => {
                    shared
                        .tell(json!({"type": "notice", "message": reply.shown()}))
                        .await;
                    end
                }
            };
            Finished { id: None, end }
        });
    }

    /// Ends the page's work: cuts its listings and downloads, stops the rest,
    /// waits until that has cleared up after itself, and has the helper record
    /// the end.
    async fn finish(self, access: &Access, end: &End) {
        let OpenPage {
            shared,
            downloads,
            mut changes,
            mut reads,
            going,
            ahead: _,
            last: _,
        } = self;
        drop(downloads);
        drop(going);
        reads.shutdown().await;
        while let Some(finished) = changes.join_next().await {
            match finished {
                Ok(_finished) => {}
                Err(error) => stopped_short(&error),
            }
        }
        access.stopped(shared.files, end).await;
        match Arc::into_inner(shared) {
            Some(shared) => shared.host.leave().await,
            None => {
                crate::console::log_warn!("web", "a file page ended with work left at its host")
            }
        }
    }
}

/// How an upload that is whole got its name.
enum Placed {
    /// Its temporary file has the name now.
    Renamed,
    /// Its content is in the file with the name, and in the temporary one too.
    Copied,
}

/// What the name of an upload's temporary file starts with, and its end. A
/// random token is between them.
const TEMPORARY: (&str, &str) = (".ocpanel-", ".part");

/// The name for the temporary file of one try of an upload.
fn temporary_name() -> Result<String, String> {
    let (start, end) = TEMPORARY;
    Ok(format!("{start}{}{end}", crate::secret::token()?))
}

/// Whether `name` is as [`temporary_name`] makes them.
fn is_temporary(name: &str) -> bool {
    let (start, end) = TEMPORARY;
    let rest = name.strip_prefix(start);
    let token = rest.and_then(|rest| rest.strip_suffix(end));
    let random = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    token.is_some_and(|token| !token.is_empty() && token.bytes().all(random))
}

/// A piece of work ended without a result.
fn stopped_short(error: &JoinError) {
    crate::console::log_warn!("web", "a file page's work stopped short: {error}");
}

/// Why a piece of work was not done: what the page is told, and why the page
/// ends with it, when it does.
#[derive(Debug)]
struct NotDone {
    reply: Reply,
    end: Option<End>,
}

/// What a page is told of a piece of work that was not done.
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    /// An item with the upload's name is there already.
    Exists,
    /// The user stopped it.
    Stopped,
    /// It failed, for the reason in this sentence.
    Problem(String),
}

impl Reply {
    fn shown(&self) -> String {
        match self {
            Reply::Exists => Problem::Exists.shown(),
            Reply::Stopped => Problem::Stopped.shown(),
            Reply::Problem(message) => message.clone(),
        }
    }
}

impl NotDone {
    fn because(message: impl Into<String>) -> NotDone {
        NotDone {
            reply: Reply::Problem(message.into()),
            end: None,
        }
    }

    fn stopped() -> NotDone {
        NotDone {
            reply: Reply::Stopped,
            end: None,
        }
    }

    /// An item with the upload's name is there.
    fn exists() -> NotDone {
        NotDone {
            reply: Reply::Exists,
            end: None,
        }
    }

    /// The same, and `more` after what the page is told.
    fn and(self, more: &str) -> NotDone {
        NotDone {
            reply: Reply::Problem(format!("{} {more}", self.reply.shown())),
            end: self.end,
        }
    }
}

impl From<Problem> for NotDone {
    fn from(problem: Problem) -> NotDone {
        let shown = problem.shown();
        match problem {
            Problem::Stopped => NotDone::stopped(),
            Problem::Lost(why) => NotDone {
                reply: Reply::Problem(shown),
                end: Some(connection_lost(&why)),
            },
            _other => NotDone::because(shown),
        }
    }
}

impl From<End> for NotDone {
    fn from(end: End) -> NotDone {
        NotDone {
            reply: Reply::Problem(end.shown()),
            end: Some(end),
        }
    }
}

/// An item of a folder as a page takes it.
fn item(entry: &Entry) -> Value {
    let name = String::from_utf8_lossy(&entry.name);
    json!({
        "name": name,
        "key": file_host::key(&entry.name),
        "kind": match entry.kind {
            Kind::Folder => "folder",
            Kind::File => "file",
            Kind::Other => "other",
        },
        "link": entry.link,
        "read_only": entry.read_only,
        "size": entry.size,
        "modified": entry.modified,
        "opens": entry.kind == Kind::File && shown_as(&name).is_some(),
    })
}

impl Shared {
    /// Tells the browser `value`; whether it still takes messages.
    async fn tell(&self, value: Value) -> bool {
        tell(&self.out, value).await
    }

    /// Tells the browser `value` without waiting for it; false when it has
    /// left, or has QUEUE messages to read before this one.
    fn tell_now(&self, value: Value) -> bool {
        let told = Message::Text(value.to_string().into());
        self.out.try_send(told).is_ok()
    }

    /// Takes over `now` as what the user may do in the share, and tells the
    /// page when it was told something else last. A page that cannot be told
    /// now is told at the next check.
    fn take_over(&self, now: Rules) {
        let now = Arc::new(now);
        self.rules.store(Arc::clone(&now));
        if *self.told.load() != *now && self.tell_now(json!({"type": "rules", "rules": *now})) {
            self.told.store(now);
        }
    }

    /// Returns once the connection to the host is gone, and why.
    async fn host_gone(&self, ssh: Option<&mut Host>) -> End {
        if let Some(ssh) = ssh {
            return match (&mut ssh.handle).await {
                Ok(()) => End::HostClosed,
                Err(error) => connection_lost(&error.to_string()),
            };
        }
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            match self.host.check().await {
                Ok(()) => {}
                Err(Problem::Lost(why)) => return connection_lost(&why),
                Err(problem) => note!("a file share's top folder: {problem:?}"),
            }
        }
    }

    /// Records what the user did at the host. The page ends when that fails,
    /// so that nothing goes on unrecorded.
    async fn record(&self, did: FileAction) -> Result<(), End> {
        let files = self.files;
        match portal_call(&self.app, PortalRequest::FilesDid { files, did }).await {
            Ok(PortalResponse::Done) => Ok(()),
            Ok(other) => Err(End::HelperFailed(format!(
                "it replied to a record of a file with {other:?}"
            ))),
            Err(error) => Err(End::HelperFailed(error)),
        }
    }

    /// Does `work` and tells the page how it went, unless the page ends with
    /// it. `parts` brings the content of an upload, and `stopped` that the
    /// work is to end early.
    async fn finish(
        &self,
        id: u32,
        work: Work,
        parts: mpsc::Receiver<Part>,
        stopped: oneshot::Receiver<()>,
    ) -> Finished {
        let done = match &work {
            Work::List { folder } => tokio::select! {
                listed = self.list(id, folder) => listed,
                _stop = stopped => Err(NotDone::stopped()),
            },
            Work::MakeFolder { folder, name } => self.make_folder(folder, name).await,
            Work::Rename { item, name } => self.rename(item, name).await,
            Work::Delete { item } => self.delete(id, item, stopped).await,
            Work::Upload(upload) => self.upload(id, upload, parts, stopped).await,
        };
        let finished = |end| Finished { id: Some(id), end };
        let reply = match done {
            Ok(()) => json!({"type": "done", "id": id}),
            Err(NotDone { end: Some(end), .. }) => return finished(Some(end)),
            Err(NotDone { reply, end: None }) => match reply {
                Reply::Exists => json!({"type": "exists", "id": id}),
                Reply::Stopped => json!({"type": "stopped", "id": id}),
                Reply::Problem(message) => {
                    json!({"type": "problem", "id": id, "message": message})
                }
            },
        };
        self.tell(reply).await;
        finished(None)
    }

    /// The folder or item a page names.
    fn path(&self, text: &str) -> Result<ItemPath, NotDone> {
        ItemPath::read(text, &self.over).map_err(|error| NotDone::because(sentence(&error)))
    }

    /// The folder on the host of the item a page names, and its name there.
    async fn place(&self, path: &ItemPath) -> Result<(Folder, Vec<u8>), NotDone> {
        let Some((way, name)) = path.split() else {
            return Err(NotDone::because("It is the share's top folder."));
        };
        Ok((self.host.folder(&way).await?, name))
    }

    /// Refuses a change while the share is read-only.
    fn may_change(&self) -> Result<(), NotDone> {
        match self.rules.load().read_only {
            true => Err(NotDone::because("This share is read-only.")),
            false => Ok(()),
        }
    }

    /// Checks the name the user gives an item.
    fn check_name(&self, name: &str) -> Result<(), NotDone> {
        self.over
            .check_new_name(name)
            .map_err(|error| NotDone::because(sentence(&error)))
    }

    async fn list(&self, id: u32, folder: &str) -> Result<(), NotDone> {
        let folder = self.host.folder(&self.path(folder)?).await?;
        let mut listing = self.host.list(&folder, true).await?;
        while let Some(entries) = listing.next().await? {
            let items: Vec<Value> = entries.iter().map(item).collect();
            let told = json!({"type": "listed", "id": id, "items": items});
            if !self.tell(told).await {
                break;
            }
        }
        Ok(())
    }

    async fn make_folder(&self, folder: &str, name: &str) -> Result<(), NotDone> {
        self.may_change()?;
        self.check_name(name)?;
        let way = self.path(folder)?;
        let folder = self.host.folder(&way).await?;
        self.host.make_folder(&folder, name).await?;
        let path = way.item(name.as_bytes()).shown();
        Ok(self.record(FileAction::FolderMade { path }).await?)
    }

    async fn rename(&self, item: &str, new: &str) -> Result<(), NotDone> {
        self.may_change()?;
        self.check_name(new)?;
        let path = self.path(item)?;
        let (folder, name) = self.place(&path).await?;
        self.host.rename(&folder, &name, new).await?;
        let did = FileAction::Renamed {
            path: path.shown(),
            name: new.to_owned(),
        };
        Ok(self.record(did).await?)
    }

    /// Deletes an item, a folder with everything in it, and tells the page
    /// now and then how far that is.
    async fn delete(
        &self,
        id: u32,
        item: &str,
        stopped: oneshot::Receiver<()>,
    ) -> Result<(), NotDone> {
        self.may_change()?;
        let path = self.path(item)?;
        let (folder, name) = self.place(&path).await?;
        let deletion = Deletion::default();
        let deleted = {
            let mut deleting = pin!(self.host.delete(&folder, &name, &deletion));
            let mut stopped = pin!(stopped);
            let mut stopping = false;
            let first = tokio::time::Instant::now() + PROGRESS_EVERY;
            let mut ticks = tokio::time::interval_at(first, PROGRESS_EVERY);
            loop {
                tokio::select! {
                    deleted = &mut deleting => break deleted,
                    _stop = &mut stopped, if !stopping => {
                        deletion.stop();
                        stopping = true;
                    }
                    _tick = ticks.tick() => {
                        let count = deletion.gone();
                        self.tell(json!({"type": "gone", "id": id, "count": count})).await;
                    }
                }
            }
        };
        let gone = deletion.gone();
        if gone > 0 {
            let did = FileAction::Deleted {
                path: path.shown(),
                folder: !matches!(deleted, Ok(false)),
                complete: deleted.is_ok(),
            };
            self.record(did).await?;
        }
        match deleted {
            Ok(_folder) => Ok(()),
            Err(problem) if gone == 0 => Err(problem.into()),
            Err(problem) => {
                Err(NotDone::from(problem).and("Some of what was in the folder is deleted."))
            }
        }
    }

    /// Writes an upload into a temporary file, which gets the upload's name
    /// once it is whole. Where the upload replaces a file, its content is
    /// copied into that one instead. Until then no item of the folder changes.
    async fn upload(
        &self,
        id: u32,
        upload: &Upload,
        mut parts: mpsc::Receiver<Part>,
        stopped: oneshot::Receiver<()>,
    ) -> Result<(), NotDone> {
        let Upload {
            folder,
            name,
            size,
            replace,
            leftover,
        } = upload;
        let size = *size;
        self.may_change()?;
        if let Some(limit) = self.rules.load().upload_limit
            && size > limit
        {
            let most = limit / MEGABYTE;
            let message = format!("It is larger than {most} MB, the largest file you can upload.");
            return Err(NotDone::because(message));
        }
        self.check_name(name)?;
        let way = self.path(folder)?;
        let folder = self.host.folder(&way).await?;
        if let Some(leftover) = leftover {
            self.clear(&way, &folder, leftover).await?;
        }
        let replaced = self.replaces(&folder, name, *replace).await?;
        let temporary = temporary_name().map_err(NotDone::because)?;
        let mut writing = self.host.create(&folder, &temporary, replaced).await?;
        self.tell(json!({"type": "go", "id": id, "temporary": temporary}))
            .await;
        let received = tokio::select! {
            received = self.receive(id, &mut writing, &mut parts, size) => received,
            _stop = stopped => Err(NotDone::stopped()),
        };
        let written = match received {
            Ok(()) => writing.finish().await.map_err(NotDone::from),
            Err(not_done) => {
                writing.abandon().await;
                Err(not_done)
            }
        };
        let path = way.item(name.as_bytes()).shown();
        let placed = match written {
            Ok(()) => match self.name_upload(&folder, &temporary, name, replaced).await {
                Ok(Placed::Renamed) => {
                    let did = FileAction::Uploaded {
                        path,
                        size,
                        replaced,
                        temporary: None,
                    };
                    return Ok(self.record(did).await?);
                }
                Ok(Placed::Copied) => Ok(()),
                Err(NotCopied::Unchanged(Problem::Exists)) => Err(NotDone::exists()),
                Err(NotCopied::Unchanged(problem)) => Err(problem.into()),
                Err(NotCopied::Incomplete(problem)) => {
                    let whole = format!("All of it is in the temporary file {temporary}.");
                    let did = FileAction::UploadCopyBroken {
                        path,
                        size,
                        temporary,
                    };
                    self.record(did).await?;
                    return Err(NotDone::from(problem)
                        .and(&format!("{name} has only a part of the upload. {whole}")));
                }
            },
            Err(not_done) => Err(not_done),
        };
        let removed = self.host.remove(&folder, temporary.as_bytes(), false).await;
        let still_there = format!("The temporary file {temporary} is still there.");
        match (placed, removed) {
            (Ok(()), removed) => {
                if let Err(problem) = &removed {
                    let why = problem.shown();
                    let message = format!("{name} is uploaded. {still_there} {why}");
                    self.tell(json!({"type": "notice", "message": message}))
                        .await;
                }
                let did = FileAction::Uploaded {
                    path,
                    size,
                    replaced,
                    temporary: removed.is_err().then_some(temporary),
                };
                Ok(self.record(did).await?)
            }
            (Err(not_done), Ok(())) => Err(not_done),
            (Err(not_done), Err(problem)) => {
                note!("a broken upload was not cleared away: {problem:?}");
                let did = FileAction::UploadBroken {
                    path,
                    size,
                    temporary,
                };
                self.record(did).await?;
                Err(not_done.and(&still_there))
            }
        }
    }

    /// Whether an upload named `name` takes the place of a file of `folder`.
    /// Refuses one that cannot, and one that may not unless `replace` is true.
    async fn replaces(&self, folder: &Folder, name: &str, replace: bool) -> Result<bool, NotDone> {
        let Some(there) = self.host.look(folder, name.as_bytes()).await? else {
            return Ok(false);
        };
        if there.is_folder() {
            return Err(NotDone::because("A folder has this name."));
        }
        if there.read_only {
            return Err(NotDone::because("A read-only file has this name."));
        }
        if !replace {
            return Err(NotDone::exists());
        }
        self.host.check_file(folder, name.as_bytes()).await?;
        Ok(true)
    }

    /// Removes the temporary file `leftover` of `folder`, the one at `way`,
    /// which an earlier try of an upload left there. The page is told when the
    /// host refuses that, and the upload goes on.
    async fn clear(&self, way: &ItemPath, folder: &Folder, leftover: &str) -> Result<(), NotDone> {
        if !is_temporary(leftover) {
            let message = format!("{leftover} is no temporary file of an upload.");
            return Err(NotDone::because(message));
        }
        match self.host.remove(folder, leftover.as_bytes(), false).await {
            Ok(()) => {
                let did = FileAction::Deleted {
                    path: way.item(leftover.as_bytes()).shown(),
                    folder: false,
                    complete: true,
                };
                Ok(self.record(did).await?)
            }
            Err(Problem::Missing) => Ok(()),
            Err(lost @ Problem::Lost(_)) => Err(lost.into()),
            Err(problem) => {
                let message = format!(
                    "The temporary file {leftover} is still there. {}",
                    problem.shown()
                );
                self.tell(json!({"type": "notice", "message": message}))
                    .await;
                Ok(())
            }
        }
    }

    /// Gives the whole upload in the file `temporary` of `folder` the name
    /// `name`. Its content is copied when the file with that name is to be
    /// `replaced`, and when the host lets the account make files in the folder
    /// but not rename them.
    async fn name_upload(
        &self,
        folder: &Folder,
        temporary: &str,
        name: &str,
        replaced: bool,
    ) -> Result<Placed, NotCopied> {
        if !replaced {
            match self.host.rename(folder, temporary.as_bytes(), name).await {
                Ok(()) => return Ok(Placed::Renamed),
                Err(Problem::NotPermitted) => {}
                Err(problem) => return Err(NotCopied::Unchanged(problem)),
            }
        }
        let copied = self.host.copy_into(folder, temporary, name, !replaced);
        copied.await.map(|()| Placed::Copied)
    }

    /// Writes the parts of an upload as they come until there are `size`
    /// bytes, and tells the page of each once the host has room for more.
    async fn receive(
        &self,
        id: u32,
        writing: &mut Writing,
        parts: &mut mpsc::Receiver<Part>,
        size: u64,
    ) -> Result<(), NotDone> {
        let mut left = size;
        while left > 0 {
            let Some(part) = parts.recv().await else {
                return Err(NotDone::stopped());
            };
            let length = part.bytes.len() as u64;
            if length > left {
                return Err(NotDone::because("It became larger while it was uploaded."));
            }
            writing.write(&part.bytes).await?;
            left -= length;
            drop(part);
            self.active.store(true, Ordering::Relaxed);
            self.tell(json!({"type": "taken", "id": id, "bytes": length}))
                .await;
        }
        Ok(())
    }

    /// The file a page names, opened to read it, and its name.
    async fn opened(&self, path: &ItemPath) -> Result<(Reading, String), Problem> {
        let Some((way, name)) = path.split() else {
            return Err(Problem::NotAFile);
        };
        let folder = self.host.folder(&way).await?;
        let file = self.host.open(&folder, &name).await?;
        Ok((file, String::from_utf8_lossy(&name).into_owned()))
    }

    /// Sends the browser what `wanted` wants of a file as the response
    /// `reply` takes, and records that first when `record` says so.
    async fn send(
        &self,
        item: &str,
        wanted: &Wanted,
        reply: oneshot::Sender<Response>,
        record: bool,
    ) -> Result<(), NotDone> {
        let path = match self.path(item) {
            Ok(path) => path,
            Err(wrong) => {
                let why = wrong.reply.shown();
                respond(reply, plain(StatusCode::BAD_REQUEST, &why));
                return Err(wrong);
            }
        };
        let what = match wanted.how {
            How::Keep => "downloaded",
            How::Show => "opened",
        };
        let not_sent = |problem: Problem| {
            let why = problem.shown();
            NotDone {
                reply: Reply::Problem(format!("{} was not {what}. {why}", path.shown())),
                end: NotDone::from(problem).end,
            }
        };
        let (file, name) = match self.opened(&path).await {
            Ok(opened) => opened,
            Err(problem) => {
                let status = match &problem {
                    Problem::Missing => StatusCode::NOT_FOUND,
                    Problem::NotPermitted | Problem::Outside | Problem::NotAFile => {
                        StatusCode::FORBIDDEN
                    }
                    _other => StatusCode::BAD_GATEWAY,
                };
                respond(reply, plain(status, &problem.shown()));
                return Err(not_sent(problem));
            }
        };
        let size = file.size();
        let response = file_downloads::response(wanted, &name, size, file.modified());
        let (response, content) = response.map_err(NotDone::because)?;
        let Some(content) = content.filter(|_content| !wanted.head) else {
            respond(reply, response);
            return Ok(());
        };
        if record {
            let path = path.shown();
            self.record(match wanted.how {
                How::Keep => FileAction::Downloaded { path, size },
                How::Show => FileAction::Shown { path, size },
            })
            .await?;
        }
        respond(reply, response);
        let mut parts = file_host::contents(Arc::new(file), content.start, content.end);
        while let Some(part) = parts.next().await {
            let (part, problem) = match part {
                Ok(bytes) => (Ok(Bytes::from(bytes)), None),
                Err(problem) => (Err(std::io::Error::other(problem.shown())), Some(problem)),
            };
            if content.to.send(part).await.is_err() {
                note!("a browser stopped a download");
                return Ok(());
            }
            if let Some(problem) = problem {
                return Err(not_sent(problem));
            }
            self.active.store(true, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// Sends `response` to the request it is for, unless the browser has left.
fn respond(reply: oneshot::Sender<Response>, response: Response) {
    if reply.send(response).is_err() {
        note!("a browser left before the file it asked for came");
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use russh_sftp::protocol::StatusCode as SftpStatus;
    use tokio::task::JoinHandle;

    use super::super::file_host_sftp::test_server::{Disk, Node, file, share};
    use super::super::ssh_sign_in::test_host::{block_on, told};
    use super::super::testing;
    use super::file_host::key;
    use super::portal_socket::QUEUE;
    use super::*;
    use crate::client::PendingReply;

    /// The number the test helper gave the visit.
    const VISIT: u64 = 7;

    /// A page whose user signed in to the share /srv/team, at a server whose
    /// files are in memory.
    struct TestPage {
        disk: Arc<Disk>,
        controls: mpsc::Sender<Control<Own>>,
        shown: mpsc::Receiver<Message>,
        /// What the helper is told the user did.
        did: mpsc::UnboundedReceiver<FileAction>,
        /// The key in the addresses of the page's files.
        key: String,
        ended: JoinHandle<End>,
    }

    /// A helper that passes what users do at the host to `did`.
    fn helper(did: mpsc::UnboundedSender<FileAction>) -> Helper {
        Helper::new(move |request| -> PendingReply {
            let did = did.clone();
            Box::pin(async move {
                match request {
                    Call::Portal {
                        request:
                            PortalRequest::FilesDid {
                                files: VISIT,
                                did: action,
                            },
                    } => did.send(action).map_err(|error| error.to_string())?,
                    Call::Portal {
                        request: PortalRequest::FilesEnded { files: VISIT, .. },
                    } => {}
                    other => return Err(format!("the test helper got {other:?}")),
                }
                Ok(crate::protocol::Response::Portal {
                    response: PortalResponse::Done,
                })
            })
        })
    }

    /// A page that does nothing yet, on a server with `items`.
    struct Ready {
        access: Access,
        page: OpenPage,
        disk: Arc<Disk>,
        shown: mpsc::Receiver<Message>,
        did: mpsc::UnboundedReceiver<FileAction>,
        key: String,
    }

    /// Prepares a page of a share that is `read_only` or not and takes files
    /// of up to `upload_limit` bytes.
    async fn ready(items: &[(&str, Node)], read_only: bool, upload_limit: Option<u64>) -> Ready {
        let disk = Disk::with(items);
        let host = FileHost::Sftp(share(&disk, "/srv/team").await.unwrap());
        let (doing, did) = mpsc::unbounded_channel();
        let (out, shown) = mpsc::channel(QUEUE);
        let access = Access {
            app: testing::app(helper(doing)),
            session: "token".to_owned(),
            name: "team".to_owned(),
            open: OpenFiles {
                title: "Team files".to_owned(),
                place: "files.lan:/srv/team".to_owned(),
                server: "files.lan".to_owned(),
                address: IpAddr::from([10, 0, 0, 5]),
                port: 22,
                over: Over::Sftp,
                folder: "/srv/team".to_owned(),
                read_only,
                upload_limit,
                known_key: None,
            },
        };
        let (downloads, key) = Downloads::open(&access.session, &access.name).unwrap();
        let page = OpenPage::on(&access, host, out, VISIT, downloads);
        Ready {
            access,
            page,
            disk,
            shown,
            did,
            key,
        }
    }

    /// Opens a page as [`ready`] prepares it.
    async fn open(items: &[(&str, Node)], read_only: bool, upload_limit: Option<u64>) -> TestPage {
        let Ready {
            access,
            mut page,
            disk,
            shown,
            did,
            key,
        } = ready(items, read_only, upload_limit).await;
        let (controls, mut inbox) = mpsc::channel(QUEUE);
        let ended = tokio::spawn(async move {
            let end = page.run(&access, None, &mut inbox).await;
            page.finish(&access, &end).await;
            end
        });
        TestPage {
            disk,
            controls,
            shown,
            did,
            key,
            ended,
        }
    }

    impl TestPage {
        async fn send(&self, own: Own) {
            self.controls.send(Control::Own(own)).await.unwrap();
        }

        async fn upload(&self, id: u32, name: &str, size: u64, replace: bool) {
            self.upload_after(id, name, size, replace, None).await;
        }

        /// Begins an upload whose try before this one left the temporary file
        /// `leftover`.
        async fn upload_after(
            &self,
            id: u32,
            name: &str,
            size: u64,
            replace: bool,
            leftover: Option<&str>,
        ) {
            let upload = Upload {
                folder: String::new(),
                name: name.to_owned(),
                size,
                replace,
                leftover: leftover.map(str::to_owned),
            };
            self.send(Own::Work(id, Work::Upload(upload))).await;
        }

        /// Checks that the browser is told to send the upload `id` now; the
        /// path of the temporary file it goes into.
        async fn go(&mut self, id: u32) -> String {
            let message = told(&mut self.shown).await;
            let temporary = message["temporary"].as_str().unwrap();
            assert_eq!(
                message,
                json!({"type": "go", "id": id, "temporary": temporary})
            );
            assert!(is_temporary(temporary), "{temporary}");
            format!("/srv/team/{temporary}")
        }

        /// What is at the path `path` of the share.
        fn at(&self, path: &str) -> Option<Node> {
            self.disk.at(path)
        }

        /// Checks that the browser is told `messages` next.
        async fn expect(&mut self, messages: &[Value]) {
            for message in messages {
                assert_eq!(told(&mut self.shown).await, *message);
            }
        }

        /// What the browser gets of `item` with `how` and `range`, in the
        /// portal session `session`.
        async fn get(&self, how: &str, item: &str, range: &str, session: &str) -> Response {
            let named = ["team", how, &self.key, item, "file"].map(str::to_owned);
            let [name, how, key, item, file] = named;
            let mut headers = HeaderMap::new();
            let cookie = format!("{PORTAL_COOKIE}={session}");
            headers.insert(header::COOKIE, HeaderValue::from_str(&cookie).unwrap());
            if !range.is_empty() {
                headers.insert(header::RANGE, HeaderValue::from_str(range).unwrap());
            }
            let path = Path((name, how, key, item, file));
            file_downloads::content(path, Method::GET, headers).await
        }
    }

    async fn body(response: Response) -> String {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn exists(id: u32) -> Value {
        json!({"type": "exists", "id": id})
    }

    fn taken(id: u32, bytes: u64) -> Value {
        json!({"type": "taken", "id": id, "bytes": bytes})
    }

    fn done(id: u32) -> Value {
        json!({"type": "done", "id": id})
    }

    fn problem(id: u32, message: &str) -> Value {
        json!({"type": "problem", "id": id, "message": message})
    }

    const PART_OF_SIX: Bytes = Bytes::from_static(b"abc");

    #[test]
    fn a_folder_is_listed_with_what_the_page_shows_of_each_item() {
        block_on(async {
            let mut page = open(
                &[
                    ("/srv/team/b.txt", file("b")),
                    ("/srv/team/plans/c.exe", file("c")),
                    ("/srv/team/to-plans", Node::Link("/srv/team/plans")),
                ],
                true,
                None,
            )
            .await;
            let list = |folder: String| Work::List { folder };
            page.send(Own::Work(1, list(String::new()))).await;
            let mut items = Vec::new();
            loop {
                let message = told(&mut page.shown).await;
                if message == done(1) {
                    break;
                }
                assert_eq!(
                    (&message["type"], &message["id"]),
                    (&json!("listed"), &json!(1))
                );
                items.extend(message["items"].as_array().unwrap().clone());
            }
            let folder = |name: &str, link: bool| {
                json!({
                    "name": name, "key": key(name.as_bytes()), "kind": "folder", "link": link,
                    "read_only": false, "size": null, "modified": 1_700_000_000, "opens": false,
                })
            };
            let text = json!({
                "name": "b.txt", "key": key(b"b.txt"), "kind": "file", "link": false,
                "read_only": false, "size": 1, "modified": 1_700_000_000, "opens": true,
            });
            assert_eq!(
                items,
                [text, folder("plans", false), folder("to-plans", true)]
            );

            for (id, folder, message) in [
                (2, key(b"none"), "It is no longer there."),
                (3, "..".to_owned(), "'' names no item of a folder."),
            ] {
                page.send(Own::Work(id, list(folder))).await;
                page.expect(&[problem(id, message)]).await;
            }
        });
    }

    #[test]
    fn an_upload_is_a_new_file_or_the_new_content_of_an_old_one() {
        block_on(async {
            let mut page = open(
                &[
                    ("/srv/team/old.txt", file("old")),
                    ("/srv/team/plans", Node::Folder),
                ],
                false,
                Some(6),
            )
            .await;
            let uploaded = |path: &str, size, replaced| FileAction::Uploaded {
                path: path.to_owned(),
                size,
                replaced,
                temporary: None,
            };
            page.upload(1, "new.txt", 6, false).await;
            let temporary = page.go(1).await;
            page.send(Own::Part(1, PART_OF_SIX)).await;
            page.expect(&[taken(1, 3)]).await;
            assert_eq!(page.at("/srv/team/new.txt"), None);
            page.send(Own::Part(1, PART_OF_SIX)).await;
            page.expect(&[taken(1, 3), done(1)]).await;
            assert_eq!(page.at("/srv/team/new.txt"), Some(file("abcabc")));
            assert_eq!(page.at(&temporary), None);
            assert_eq!(page.did.recv().await, Some(uploaded("/new.txt", 6, false)));

            page.upload(2, "old.txt", 3, false).await;
            page.expect(&[exists(2)]).await;
            assert_eq!(page.at("/srv/team/old.txt"), Some(file("old")));
            page.upload(3, "old.txt", 3, true).await;
            page.go(3).await;
            page.send(Own::Part(3, PART_OF_SIX)).await;
            page.expect(&[taken(3, 3), done(3)]).await;
            assert_eq!(page.at("/srv/team/old.txt"), Some(file("abc")));
            assert_eq!(page.did.recv().await, Some(uploaded("/old.txt", 3, true)));

            page.upload(4, "empty.txt", 0, false).await;
            page.go(4).await;
            page.expect(&[done(4)]).await;
            assert_eq!(page.at("/srv/team/empty.txt"), Some(file("")));
            for (id, replace) in [(5, true), (6, false)] {
                page.upload(id, "plans", 3, replace).await;
                page.expect(&[problem(id, "A folder has this name.")]).await;
            }
            let left = ["empty.txt", "new.txt", "old.txt", "plans"];
            let left = left.map(|name| format!("/srv/team/{name}"));
            assert_eq!(page.disk.inside("/srv/team"), left);
        });
    }

    #[test]
    fn an_upload_that_breaks_off_leaves_the_folder_as_it_was() {
        block_on(async {
            let mut page = open(&[("/srv/team/old.txt", file("old"))], false, None).await;
            let before = page.disk.inside("/srv/team");
            for (id, name, replace) in [(1, "new.txt", false), (2, "old.txt", true)] {
                page.upload(id, name, 6, replace).await;
                let temporary = page.go(id).await;
                page.send(Own::Part(id, PART_OF_SIX)).await;
                page.expect(&[taken(id, 3)]).await;
                assert_eq!(page.disk.inside("/srv/team").len(), 2);
                assert!(page.at(&temporary).is_some());
                page.send(Own::Stop(id)).await;
                page.expect(&[json!({"type": "stopped", "id": id})]).await;
                assert_eq!(page.disk.inside("/srv/team"), before);
            }
            page.upload(3, "new.txt", 2, false).await;
            page.go(3).await;
            page.send(Own::Part(3, PART_OF_SIX)).await;
            let larger = "It became larger while it was uploaded.";
            page.expect(&[problem(3, larger)]).await;
            page.disk.set_room(5);
            page.upload(4, "new.txt", 6, false).await;
            page.go(4).await;
            page.send(Own::Part(4, PART_OF_SIX)).await;
            page.expect(&[taken(4, 3)]).await;
            page.send(Own::Part(4, PART_OF_SIX)).await;
            page.expect(&[taken(4, 3), problem(4, "The host refused it: Failure.")])
                .await;
            assert_eq!(page.disk.inside("/srv/team"), before);
            assert_eq!(page.at("/srv/team/old.txt"), Some(file("old")));
            assert!(page.did.try_recv().is_err());
        });
    }

    #[test]
    fn a_file_that_cannot_be_written_is_not_replaced_and_nothing_is_sent() {
        block_on(async {
            let mut page = open(
                &[
                    ("/srv/team/old.txt", file("old")),
                    ("/srv/team/out", Node::Link("/etc/passwd")),
                    ("/srv/team/pipe", Node::Pipe),
                    ("/etc/passwd", file("root:x:0:0")),
                ],
                false,
                None,
            )
            .await;
            let before = page.disk.inside("/srv/team");
            for (id, name, message) in [
                (1, "out", Problem::Outside.shown()),
                (2, "pipe", Problem::NotAFile.shown()),
            ] {
                page.upload(id, name, 3, true).await;
                page.expect(&[problem(id, &message)]).await;
            }
            page.disk.refuse("open", SftpStatus::PermissionDenied);
            page.upload(3, "old.txt", 3, true).await;
            let refused = problem(3, "Your account on the host has no right to do this.");
            page.expect(&[refused]).await;
            assert_eq!(page.disk.inside("/srv/team"), before);

            page.disk.refuse("open", SftpStatus::OpUnsupported);
            page.upload(4, "old.txt", 3, true).await;
            page.go(4).await;
            page.send(Own::Stop(4)).await;
            page.expect(&[json!({"type": "stopped", "id": 4})]).await;
            assert_eq!(page.disk.inside("/srv/team"), before);
            assert_eq!(page.at("/srv/team/old.txt"), Some(file("old")));
            assert!(page.disk.all_closed().await);
        });
    }

    #[test]
    fn a_replacement_that_breaks_off_says_where_all_of_it_is() {
        block_on(async {
            let mut page = open(&[("/srv/team/old.txt", file("old"))], false, None).await;
            page.disk.set_room(3 + 2);
            page.upload(1, "old.txt", 3, true).await;
            let whole = page.go(1).await;
            page.send(Own::Part(1, PART_OF_SIX)).await;
            page.expect(&[taken(1, 3)]).await;
            let temporary = whole.strip_prefix("/srv/team/").unwrap();
            let message = format!(
                "The host refused it: Failure. old.txt has only a part of the upload. \
                 All of it is in the temporary file {temporary}."
            );
            page.expect(&[problem(1, &message)]).await;
            assert_eq!(page.at(&whole), Some(file("abc")));
            let did = FileAction::UploadCopyBroken {
                path: "/old.txt".to_owned(),
                size: 3,
                temporary: temporary.to_owned(),
            };
            assert_eq!(page.did.recv().await, Some(did));
        });
    }

    #[test]
    fn a_name_taken_during_an_upload_stays_with_the_other_file() {
        block_on(async {
            let mut page = open(&[("/srv/team/plans", Node::Folder)], false, None).await;
            page.upload(1, "new.txt", 3, false).await;
            page.go(1).await;
            page.disk.put("/srv/team/new.txt", file("another user's"));
            page.send(Own::Part(1, PART_OF_SIX)).await;
            page.expect(&[taken(1, 3), exists(1)]).await;
            assert_eq!(page.at("/srv/team/new.txt"), Some(file("another user's")));
            let there = ["/srv/team/new.txt", "/srv/team/plans"];
            assert_eq!(page.disk.inside("/srv/team"), there);
            assert!(page.did.try_recv().is_err());
        });
    }

    #[test]
    fn an_upload_is_copied_where_the_account_may_not_rename_it() {
        block_on(async {
            let mut page = open(&[("/srv/team/plans", Node::Folder)], false, None).await;
            page.disk.refuse("rename", SftpStatus::PermissionDenied);
            page.upload(1, "a.txt", 3, false).await;
            page.go(1).await;
            page.send(Own::Part(1, PART_OF_SIX)).await;
            page.expect(&[taken(1, 3), done(1)]).await;
            let there = ["/srv/team/a.txt", "/srv/team/plans"];
            assert_eq!(page.disk.inside("/srv/team"), there);

            page.disk.refuse("remove", SftpStatus::PermissionDenied);
            page.upload(2, "b.txt", 3, false).await;
            let whole = page.go(2).await;
            page.send(Own::Part(2, PART_OF_SIX)).await;
            let temporary = whole.strip_prefix("/srv/team/").unwrap();
            let still_there = format!(
                "b.txt is uploaded. The temporary file {temporary} is still there. \
                 Your account on the host has no right to do this."
            );
            let notice = json!({"type": "notice", "message": still_there});
            page.expect(&[taken(2, 3), notice, done(2)]).await;
            for path in ["/srv/team/a.txt", "/srv/team/b.txt", &whole] {
                assert_eq!(page.at(path), Some(file("abc")), "{path}");
            }
            for (path, temporary) in [("/a.txt", None), ("/b.txt", Some(temporary))] {
                let did = FileAction::Uploaded {
                    path: path.to_owned(),
                    size: 3,
                    replaced: false,
                    temporary: temporary.map(str::to_owned),
                };
                assert_eq!(page.did.recv().await, Some(did));
            }
        });
    }

    #[test]
    fn an_upload_the_connection_ends_goes_on_in_the_next_session() {
        block_on(async {
            let items = [("/srv/team/plans", Node::Folder)];
            let mut page = open(&items, false, None).await;
            for request in ["write", "remove"] {
                page.disk.refuse(request, SftpStatus::ConnectionLost);
            }
            page.upload(1, "new.txt", 3, false).await;
            let left = page.go(1).await;
            page.send(Own::Part(1, PART_OF_SIX)).await;
            page.expect(&[taken(1, 3)]).await;
            let end = (&mut page.ended).await.unwrap();
            assert_eq!(end.shown(), "The connection to the host ended.");
            assert!(page.shown.recv().await.is_none());
            let temporary = left.strip_prefix("/srv/team/").unwrap();
            let did = FileAction::UploadBroken {
                path: "/new.txt".to_owned(),
                size: 3,
                temporary: temporary.to_owned(),
            };
            assert_eq!(page.did.recv().await, Some(did));

            let part = (left.as_str(), file("ab"));
            let mut page = open(&[items[0].clone(), part], false, None).await;
            page.upload_after(1, "new.txt", 3, false, Some(temporary))
                .await;
            page.go(1).await;
            assert_eq!(page.at(&left), None);
            page.send(Own::Part(1, PART_OF_SIX)).await;
            page.expect(&[taken(1, 3), done(1)]).await;
            page.upload_after(2, "b.txt", 0, false, Some(temporary))
                .await;
            page.go(2).await;
            page.expect(&[done(2)]).await;
            let uploaded = |path: &str, size| FileAction::Uploaded {
                path: path.to_owned(),
                size,
                replaced: false,
                temporary: None,
            };
            let deleted = FileAction::Deleted {
                path: format!("/{temporary}"),
                folder: false,
                complete: true,
            };
            for did in [deleted, uploaded("/new.txt", 3), uploaded("/b.txt", 0)] {
                assert_eq!(page.did.recv().await, Some(did));
            }
            for (id, other) in [(3, "new.txt"), (4, "../new.txt"), (5, ".ocpanel-.part")] {
                page.upload_after(id, "c.txt", 0, false, Some(other)).await;
                let refused = format!("{other} is no temporary file of an upload.");
                page.expect(&[problem(id, &refused)]).await;
            }
            assert_eq!(page.at("/srv/team/new.txt"), Some(file("abc")));
        });
    }

    #[test]
    fn a_page_that_sends_more_parts_ahead_than_it_may_loses_the_upload() {
        block_on(async {
            let mut page = open(&[("/srv/team/old.txt", file("old"))], false, None).await;
            page.upload(1, "new.txt", 300, false).await;
            page.go(1).await;
            for _part in 0..PARTS_AHEAD + 8 {
                let part = Control::Own(Own::Part(1, PART_OF_SIX));
                assert!(page.controls.try_send(part).is_ok());
            }
            let mut last = taken(1, 3);
            while last == taken(1, 3) {
                last = told(&mut page.shown).await;
            }
            assert_eq!(last, json!({"type": "stopped", "id": 1}));
            assert_eq!(page.disk.inside("/srv/team"), ["/srv/team/old.txt"]);
        });
    }

    #[test]
    fn a_page_with_too_much_going_is_refused_more_and_ends_when_it_reads_nothing() {
        block_on(async {
            let items = [("/srv/team/a.txt", file("a"))];
            let mut page = open(&items, false, None).await;
            let most = u32::try_from(WORK_AT_ONCE).unwrap();
            for id in 1..=most {
                page.upload(id, &format!("{id}.txt"), 3, false).await;
                page.go(id).await;
            }
            for id in [1, most + 1] {
                page.upload(id, "more.txt", 3, false).await;
                page.expect(&[problem(id, TOO_MUCH)]).await;
            }
            page.controls.send(Control::Gone).await.unwrap();
            assert_eq!((&mut page.ended).await.unwrap(), End::BrowserClosed);
            assert_eq!(page.disk.inside("/srv/team"), ["/srv/team/a.txt"]);

            let mut page = open(&items, true, None).await;
            let list = |id| {
                let folder = String::new();
                Control::Own(Own::Work(id, Work::List { folder }))
            };
            let mut begun = 0;
            while page.controls.send(list(begun)).await.is_ok() {
                begun += 1;
            }
            assert!(begun > most, "{begun}");
            assert_eq!((&mut page.ended).await.unwrap(), too_much());
        });
    }

    #[test]
    fn a_page_far_behind_is_told_of_new_rules_at_a_later_check() {
        block_on(async {
            let mut ready = ready(&[("/srv/team/a.txt", file("a"))], false, None).await;
            let shared = Arc::clone(&ready.page.shared);
            let rules = |read_only| Rules {
                read_only,
                upload_limit: None,
            };
            for _message in 0..QUEUE {
                assert!(shared.tell_now(json!({})));
            }
            shared.take_over(rules(true));
            assert!(shared.rules.load().read_only);
            for _message in 0..QUEUE {
                assert_eq!(told(&mut ready.shown).await, json!({}));
            }
            for read_only in [true, true, false] {
                shared.take_over(rules(read_only));
            }
            for read_only in [true, false] {
                let now = json!({"type": "rules", "rules": rules(read_only)});
                assert_eq!(told(&mut ready.shown).await, now);
            }
            assert!(ready.shown.try_recv().is_err());
        });
    }

    #[test]
    fn an_unknown_message_ends_the_page() {
        block_on(async {
            let mut page = open(&[("/srv/team/old.txt", file("old"))], false, None).await;
            page.upload(1, "new.txt", 6, false).await;
            page.go(1).await;
            page.controls.send(Control::Unknown).await.unwrap();
            assert_eq!((&mut page.ended).await.unwrap(), End::UnknownMessage);
            assert_eq!(page.disk.inside("/srv/team"), ["/srv/team/old.txt"]);
        });
    }

    #[test]
    fn folders_and_names_are_changed_and_recorded() {
        block_on(async {
            let mut page = open(
                &[
                    ("/srv/team/plans/a.txt", file("a")),
                    ("/srv/team/plans/b.txt", file("b")),
                ],
                false,
                None,
            )
            .await;
            let plans = key(b"plans");
            let item = |name: &str| format!("{plans}.{}", key(name.as_bytes()));
            let make = |name: &str| Work::MakeFolder {
                folder: plans.clone(),
                name: name.to_owned(),
            };
            let rename = |item: String, name: &str| Work::Rename {
                item,
                name: name.to_owned(),
            };
            page.send(Own::Work(1, make("2026"))).await;
            page.expect(&[done(1)]).await;
            page.send(Own::Work(2, rename(item("a.txt"), "c.txt")))
                .await;
            page.expect(&[done(2)]).await;
            let deletion = Work::Delete {
                item: item("c.txt"),
            };
            page.send(Own::Work(3, deletion)).await;
            page.expect(&[done(3)]).await;
            assert_eq!(
                page.disk.inside("/srv/team/plans"),
                ["/srv/team/plans/2026", "/srv/team/plans/b.txt"]
            );
            for did in [
                FileAction::FolderMade {
                    path: "/plans/2026".to_owned(),
                },
                FileAction::Renamed {
                    path: "/plans/a.txt".to_owned(),
                    name: "c.txt".to_owned(),
                },
                FileAction::Deleted {
                    path: "/plans/c.txt".to_owned(),
                    folder: false,
                    complete: true,
                },
            ] {
                assert_eq!(page.did.recv().await, Some(did));
            }

            let taken = "An item with this name exists already.";
            let slash = "A name cannot contain a slash or control characters.";
            for (id, work, message) in [
                (4, make("2026"), taken),
                (5, make("a/b"), slash),
                (6, rename(item("b.txt"), "2026"), taken),
                (7, rename(item("b.txt"), "../b.txt"), slash),
                (
                    8,
                    rename(String::new(), "top"),
                    "It is the share's top folder.",
                ),
            ] {
                page.send(Own::Work(id, work)).await;
                page.expect(&[problem(id, message)]).await;
            }
            assert!(page.did.try_recv().is_err());
        });
    }

    #[test]
    fn a_read_only_share_takes_no_change_and_a_limit_no_larger_file() {
        block_on(async {
            let items = [("/srv/team/a.txt", file("a"))];
            let mut page = open(&items, true, None).await;
            let item = key(b"a.txt");
            let name = "b".to_owned();
            for (id, work) in [
                (
                    1,
                    Work::MakeFolder {
                        folder: String::new(),
                        name: name.clone(),
                    },
                ),
                (
                    2,
                    Work::Rename {
                        item: item.clone(),
                        name,
                    },
                ),
                (3, Work::Delete { item }),
            ] {
                page.send(Own::Work(id, work)).await;
                page.expect(&[problem(id, "This share is read-only.")])
                    .await;
            }
            page.upload(4, "b", 0, false).await;
            page.expect(&[problem(4, "This share is read-only.")]).await;
            assert_eq!(page.disk.inside("/srv/team"), ["/srv/team/a.txt"]);

            let mut page = open(&items, false, Some(MEGABYTE)).await;
            page.upload(1, "b", MEGABYTE + 1, false).await;
            let larger = "It is larger than 1 MB, the largest file you can upload.";
            page.expect(&[problem(1, larger)]).await;
            page.upload(2, "b", MEGABYTE, false).await;
            page.go(2).await;
        });
    }

    #[test]
    fn a_file_goes_to_the_page_s_own_session_and_is_recorded_once() {
        block_on(async {
            let items = [("/srv/team/plans/a.txt", file("0123456789"))];
            let mut page = open(&items, true, None).await;
            let plan = format!("{}.{}", key(b"plans"), key(b"a.txt"));
            let path = "/plans/a.txt".to_owned();
            let whole = page.get("download", &plan, "", "token").await;
            assert_eq!(whole.status(), StatusCode::OK);
            assert_eq!(body(whole).await, "0123456789");
            let downloaded = FileAction::Downloaded {
                path: path.clone(),
                size: 10,
            };
            assert_eq!(page.did.recv().await, Some(downloaded.clone()));

            let rest = page.get("download", &plan, "bytes=4-", "token").await;
            assert_eq!(rest.status(), StatusCode::PARTIAL_CONTENT);
            assert_eq!(body(rest).await, "456789");
            assert!(page.did.try_recv().is_err());
            let shown = page.get("open", &plan, "bytes=4-", "token").await;
            assert_eq!(body(shown).await, "456789");
            let again = page.get("download", &plan, "bytes=0-", "token").await;
            assert_eq!(body(again).await, "0123456789");
            for did in [FileAction::Shown { path, size: 10 }, downloaded] {
                assert_eq!(page.did.recv().await, Some(did));
            }

            let other = page.get("download", &plan, "", "another").await;
            assert_eq!(other.status(), StatusCode::GONE);
            for (how, what) in [("download", "downloaded"), ("open", "opened")] {
                let missing = page.get(how, &key(b"b.txt"), "", "token").await;
                assert_eq!(missing.status(), StatusCode::NOT_FOUND, "{how}");
                let notice = format!("/b.txt was not {what}. It is no longer there.");
                page.expect(&[json!({"type": "notice", "message": notice})])
                    .await;
            }
            let folder = page.get("download", &key(b"plans"), "", "token").await;
            assert_eq!(folder.status(), StatusCode::FORBIDDEN);
            let climbing = page.get("download", &key(b".."), "", "token").await;
            assert_eq!(climbing.status(), StatusCode::BAD_REQUEST);
            assert_eq!(body(climbing).await, "'Li4' names no item of a folder.");
            assert!(page.did.try_recv().is_err());

            page.controls.send(Control::Gone).await.unwrap();
            assert_eq!((&mut page.ended).await.unwrap(), End::BrowserClosed);
            let late = page.get("download", &plan, "", "token").await;
            assert_eq!(late.status(), StatusCode::GONE);
        });
    }

    #[test]
    fn once_the_browser_left_deletions_and_downloads_are_finished_and_uploads_are_not() {
        block_on(async {
            let paths: Vec<String> = (0..60)
                .map(|number| format!("/srv/team/old/{number}.txt"))
                .collect();
            let large = "0123456789".repeat(300_000);
            let mut items: Vec<(&str, Node)> = paths
                .iter()
                .map(|path| (path.as_str(), file("old")))
                .collect();
            items.push(("/srv/team/large.bin", file(&large)));
            let mut page = open(&items, false, None).await;
            page.upload(1, "new.txt", 6, false).await;
            page.go(1).await;
            page.send(Own::Part(1, PART_OF_SIX)).await;
            page.expect(&[taken(1, 3)]).await;
            let download = page.get("download", &key(b"large.bin"), "", "token").await;
            let deletion = Work::Delete { item: key(b"old") };
            page.send(Own::Work(2, deletion)).await;
            page.controls.send(Control::Gone).await.unwrap();
            assert!(body(download).await == large);
            assert_eq!((&mut page.ended).await.unwrap(), End::BrowserClosed);
            assert_eq!(page.disk.inside("/srv/team"), ["/srv/team/large.bin"]);
            let downloaded = FileAction::Downloaded {
                path: "/large.bin".to_owned(),
                size: 3_000_000,
            };
            let deleted = FileAction::Deleted {
                path: "/old".to_owned(),
                folder: true,
                complete: true,
            };
            assert_eq!(page.did.recv().await, Some(downloaded));
            assert_eq!(page.did.recv().await, Some(deleted));
            assert_eq!(page.did.recv().await, None);
            assert!(page.disk.all_closed().await);
        });
    }

    #[test]
    fn a_sign_out_ends_the_page_s_work_at_once() {
        block_on(async {
            let mut page = open(&[("/srv/team/old.txt", file("old"))], false, None).await;
            page.upload(1, "new.txt", 6, false).await;
            page.go(1).await;
            page.controls.send(Control::SignedOut).await.unwrap();
            assert_eq!((&mut page.ended).await.unwrap(), End::SignedOut);
            assert_eq!(page.disk.inside("/srv/team"), ["/srv/team/old.txt"]);
            assert!(page.disk.all_closed().await);
        });
    }

    #[test]
    fn the_browser_s_messages_are_read_and_no_others() {
        let message = |text: &str| read(Message::Text(text.into()));
        let work = |text: &str| match message(text) {
            Ok(Control::Own(Own::Work(id, work))) => (id, work),
            other => panic!("expected work, got {other:?}"),
        };
        let folder = "cGxhbnM".to_owned();
        assert_eq!(
            work(r#"{"type":"work","id":4,"work":{"list":{"folder":"cGxhbnM"}}}"#),
            (
                4,
                Work::List {
                    folder: folder.clone()
                }
            )
        );
        let upload = Upload {
            folder,
            name: "a.txt".to_owned(),
            size: 5_000_000_000,
            replace: true,
            leftover: None,
        };
        assert_eq!(
            work(
                r#"{"type":"work","id":5,"work":{"upload":{"folder":"cGxhbnM","name":"a.txt",
                    "size":5000000000,"replace":true,"leftover":null}}}"#
            ),
            (5, Work::Upload(upload))
        );
        assert!(matches!(
            message(r#"{"type":"stop","id":5}"#),
            Ok(Control::Own(Own::Stop(5)))
        ));
        assert!(matches!(
            message(r#"{"type":"active"}"#),
            Ok(Control::Own(Own::Active))
        ));
        assert!(matches!(
            message(r#"{"type":"connect","user":"sam","password":"pw"}"#),
            Ok(Control::Connect(connect)) if connect.user == "sam" && connect.password == "pw"
        ));
        assert!(matches!(
            read(Message::Binary(Bytes::from_static(b"\0\0\x01\x02part"))),
            Ok(Control::Own(Own::Part(258, part))) if &part[..] == b"part"
        ));
        assert!(read(Message::Binary(Bytes::from_static(b"\0\0\x01"))).is_err());
        for refused in [
            r#"{"type":"work","id":1,"work":{"list":{}}}"#,
            r#"{"type":"work","id":1,"work":{"run":{"command":"id"}}}"#,
            r#"{"type":"work","id":-1,"work":{"list":{"folder":""}}}"#,
            r#"{"type":"resize","cols":80,"rows":24}"#,
        ] {
            assert!(message(refused).is_err(), "{refused}");
        }
    }
}
