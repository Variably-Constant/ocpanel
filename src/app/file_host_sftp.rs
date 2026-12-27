//! A file share over SFTP: the operations of [`super::file_host`] as requests
//! on an SFTP session, which runs on a channel of the SSH session the user
//! signed in to.
//!
//! The server resolves each path with its links before it is used, and the
//! result must be in the share's top folder. The whole path that comes back is
//! the one the operation then names.

use std::collections::VecDeque;
use std::sync::Arc;

use futures_util::{StreamExt, stream};
use russh_sftp::client::error::Error;
use russh_sftp::client::rawsession::{Limits, PendingWrite};
use russh_sftp::client::{Config, RawSftpSession};
use russh_sftp::extensions;
use russh_sftp::protocol::{File, FileAttributes, FileType, OpenFlags, SftpHandle, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite};

use super::file_host::{Entry, Folder, ItemPath, Kind, Problem};
use super::portal_socket::note;

/// The most bytes of a file in one request, to a server that does not say how
/// many it takes: every SFTP server takes as many.
const SMALL_PART: u64 = 32 * 1024;

/// The most bytes read in one request, which with the reply's own fields fit
/// into the largest packet the library reads.
const LARGE_PART: u64 = 255 * 1024;

/// How many writes are on their way to the server at once.
const WRITES_AT_ONCE: usize = 64;

/// How many links of a listing are looked behind at once.
const LINKS_AT_ONCE: usize = 16;

/// The permissions of a file that only its owner may read and write.
const PRIVATE: u32 = 0o600;

/// The SFTP session with a file share's host.
pub(super) struct Sftp {
    session: Arc<RawSftpSession>,
    /// The share's top folder, its links followed.
    top: Folder,
    read_part: u64,
    write_part: usize,
}

impl Sftp {
    /// Starts the SFTP session on `stream` with the share's top folder at
    /// `folder`: a path on the server, or one in the account's home folder
    /// when it does not start with a slash.
    ///
    /// No request has a time limit of its own. The SSH session ends when its
    /// host stops responding, and with it every request that waits.
    pub(super) async fn start<S>(stream: S, folder: &str) -> Result<Sftp, Problem>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let config = Config {
            request_timeout_secs: u64::from(u32::MAX),
            ..Config::default()
        };
        let mut session = RawSftpSession::new_with_config(stream, config);
        let version = session.init().await?;
        let mut limits = Limits::default();
        if version
            .extensions
            .get(extensions::LIMITS)
            .is_some_and(|version| version == "1")
        {
            limits = Limits::from(session.limits().await?);
            session.set_limits(limits);
        }
        let write_part = limits
            .write_len
            .map_or(SMALL_PART, |most| most.min(SMALL_PART));
        let start = match folder {
            "" => ".",
            folder => folder,
        };
        let top = resolved(&session, start.as_bytes().to_vec()).await?;
        let attributes = session.stat(&top).await?.attrs;
        if is_typed(&attributes) && kind_of(&attributes) != Kind::Folder {
            return Err(Problem::NotAFolder);
        }
        Ok(Sftp {
            session: Arc::new(session),
            top: Folder(top),
            read_part: limits
                .read_len
                .map_or(SMALL_PART, |most| most.min(LARGE_PART)),
            write_part: usize::try_from(write_part)
                .map_err(|error| Problem::Other(error.to_string()))?,
        })
    }

    /// `path` with its links followed, when that is in the top folder.
    async fn within(&self, path: Vec<u8>) -> Result<Vec<u8>, Problem> {
        let whole = resolved(&self.session, path).await?;
        match is_within(&self.top.0, &whole) {
            true => Ok(whole),
            false => Err(Problem::Outside),
        }
    }

    pub(super) async fn folder(&self, path: &ItemPath) -> Result<Folder, Problem> {
        if path.names().is_empty() {
            return Ok(self.top.clone());
        }
        let asked = path
            .names()
            .iter()
            .fold(self.top.clone(), |folder, name| Folder(folder.path(name)));
        self.within(asked.0).await.map(Folder)
    }

    pub(super) async fn list(&self, folder: &Folder, follow: bool) -> Result<SftpListing, Problem> {
        let handle = self.session.opendir(&folder.0).await?.handle;
        Ok(SftpListing {
            handle: Handle::of(&self.session, handle),
            folder: folder.clone(),
            follow,
        })
    }

    pub(super) async fn look(
        &self,
        folder: &Folder,
        name: &[u8],
    ) -> Result<Option<Entry>, Problem> {
        match self.session.lstat(folder.path(name)).await {
            Ok(found) => Ok(Some(entry(name.to_vec(), &found.attrs))),
            Err(Error::Status(status)) if status.status_code == StatusCode::NoSuchFile => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) async fn make_folder(&self, folder: &Folder, name: &str) -> Result<(), Problem> {
        if self.look(folder, name.as_bytes()).await?.is_some() {
            return Err(Problem::Exists);
        }
        let path = folder.path(name.as_bytes());
        self.session.mkdir(path, FileAttributes::empty()).await?;
        Ok(())
    }

    pub(super) async fn rename(
        &self,
        folder: &Folder,
        name: &[u8],
        new: &str,
    ) -> Result<(), Problem> {
        if name == new.as_bytes() {
            return Ok(());
        }
        if self.is_taken(folder, name, new).await? {
            return Err(Problem::Exists);
        }
        let (from, to) = (folder.path(name), folder.path(new.as_bytes()));
        self.session.rename(from, to).await?;
        Ok(())
    }

    /// Whether another item of `folder` than `name` has the name `new`. The
    /// protocol does not make a server refuse such a rename, and some replace
    /// that item. Where only upper and lower case differ, the listing tells
    /// two items from one on a server that keeps names in either case as one.
    async fn is_taken(&self, folder: &Folder, name: &[u8], new: &str) -> Result<bool, Problem> {
        let name = String::from_utf8_lossy(name);
        if name.to_lowercase() != new.to_lowercase() {
            return Ok(self.look(folder, new.as_bytes()).await?.is_some());
        }
        let mut listing = self.list(folder, false).await?;
        while let Some(entries) = listing.next().await? {
            if entries.iter().any(|entry| entry.name == new.as_bytes()) {
                listing.close().await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) async fn open(&self, folder: &Folder, name: &[u8]) -> Result<SftpReading, Problem> {
        let path = self.file_within(folder, name).await?;
        let handle = self
            .open_file(path, OpenFlags::READ, FileAttributes::empty())
            .await?;
        let attributes = self.session.fstat(handle.handle.clone()).await?.attrs;
        let Some(size) = attributes.size else {
            let why = "it did not tell the file's size".to_owned();
            return Err(Problem::Other(why));
        };
        Ok(SftpReading {
            handle,
            size,
            modified: attributes.mtime.map(i64::from),
            part: self.read_part,
        })
    }

    /// The whole path of the file `name` of `folder`, its links followed. Only
    /// a regular file is one: opening a pipe would never end.
    async fn file_within(&self, folder: &Folder, name: &[u8]) -> Result<Vec<u8>, Problem> {
        let path = self.within(folder.path(name)).await?;
        let attributes = self.session.stat(&path).await?.attrs;
        match is_typed(&attributes) && kind_of(&attributes) != Kind::File {
            true => Err(Problem::NotAFile),
            false => Ok(path),
        }
    }

    async fn open_file(
        &self,
        path: Vec<u8>,
        flags: OpenFlags,
        attributes: FileAttributes,
    ) -> Result<Handle, Error> {
        let opened = self.session.open(path, flags, attributes).await?;
        Ok(Handle::of(&self.session, opened.handle))
    }

    pub(super) async fn create(
        &self,
        folder: &Folder,
        name: &str,
        private: bool,
    ) -> Result<SftpWriting, Problem> {
        let path = folder.path(name.as_bytes());
        let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
        let attributes = FileAttributes {
            permissions: private.then_some(PRIVATE),
            ..FileAttributes::empty()
        };
        match self.open_file(path, flags, attributes).await {
            Ok(handle) => Ok(self.writing(handle)),
            // The protocol has no reply of its own for a name that is taken.
            Err(error) => match self.look(folder, name.as_bytes()).await? {
                Some(_taken) => Err(Problem::Exists),
                None => Err(error.into()),
            },
        }
    }

    pub(super) async fn check_file(&self, folder: &Folder, name: &[u8]) -> Result<(), Problem> {
        let path = self.file_within(folder, name).await?;
        let opened = self
            .open_file(path, OpenFlags::WRITE, FileAttributes::empty())
            .await;
        match opened.map_err(Problem::from) {
            Ok(mut handle) => handle.close().await,
            // Some servers open a file only to write all of it anew.
            Err(Problem::Other(why)) => {
                note!("an SFTP server opened no file to look whether it can be written: {why}");
                Ok(())
            }
            Err(problem) => Err(problem),
        }
    }

    pub(super) async fn rewrite(
        &self,
        folder: &Folder,
        name: &[u8],
    ) -> Result<SftpWriting, Problem> {
        let path = self.file_within(folder, name).await?;
        let flags = OpenFlags::WRITE | OpenFlags::TRUNCATE;
        let handle = self.open_file(path, flags, FileAttributes::empty()).await?;
        Ok(self.writing(handle))
    }

    fn writing(&self, handle: Handle) -> SftpWriting {
        SftpWriting {
            handle,
            offset: 0,
            part: self.write_part,
            on_the_way: VecDeque::new(),
        }
    }

    pub(super) async fn remove(&self, folder: &Folder, name: &[u8]) -> Result<(), Problem> {
        self.session.remove(folder.path(name)).await?;
        Ok(())
    }

    pub(super) async fn remove_folder(&self, folder: &Folder, name: &[u8]) -> Result<(), Problem> {
        self.session.rmdir(folder.path(name)).await?;
        Ok(())
    }

    /// Ends the SFTP session; the SSH session is ended by itself.
    pub(super) async fn leave(self) {
        match self.session.close_session() {
            Ok(()) => {}
            Err(error) => note!("an SFTP session did not end cleanly: {error}"),
        }
    }
}

/// The whole path of `path` as the server has it, its links followed.
async fn resolved(session: &RawSftpSession, path: Vec<u8>) -> Result<Vec<u8>, Problem> {
    let found = session.realpath(path).await?;
    match found.files.into_iter().next() {
        Some(file) => Ok(file.filename.into_bytes()),
        None => Err(Problem::Other("it named no path".to_owned())),
    }
}

/// Whether `path` is the folder `top` or in it.
fn is_within(top: &[u8], path: &[u8]) -> bool {
    match path.strip_prefix(top) {
        Some(rest) => rest.is_empty() || top.ends_with(b"/") || rest.starts_with(b"/"),
        None => false,
    }
}

/// Whether the server says what an item is.
fn is_typed(attributes: &FileAttributes) -> bool {
    attributes.permissions.is_some()
}

/// What an item is; something else when the server does not say.
fn kind_of(attributes: &FileAttributes) -> Kind {
    match attributes.file_type() {
        FileType::Dir => Kind::Folder,
        FileType::File => Kind::File,
        FileType::Symlink | FileType::Other => Kind::Other,
    }
}

/// The item `name` with the attributes the server has for itself.
fn entry(name: Vec<u8>, attributes: &FileAttributes) -> Entry {
    let kind = kind_of(attributes);
    Entry {
        name,
        kind,
        link: attributes.is_symlink(),
        read_only: false,
        size: match kind {
            Kind::File => attributes.size,
            Kind::Folder | Kind::Other => None,
        },
        modified: attributes.mtime.map(i64::from),
    }
}

/// A file or folder that is open on the server, closed when this goes.
struct Handle {
    session: Arc<RawSftpSession>,
    handle: SftpHandle,
    closed: bool,
}

impl Handle {
    fn of(session: &Arc<RawSftpSession>, handle: SftpHandle) -> Handle {
        Handle {
            session: Arc::clone(session),
            handle,
            closed: false,
        }
    }

    /// Closes it and waits for the server to have done so.
    async fn close(&mut self) -> Result<(), Problem> {
        if !self.closed {
            self.closed = true;
            self.session.close(self.handle.clone()).await?;
        }
        Ok(())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if self.closed {
            return;
        }
        let session = Arc::clone(&self.session);
        let handle = self.handle.clone();
        tokio::spawn(async move {
            match session.close(handle).await {
                Ok(_closed) => {}
                Err(error) => note!("an SFTP server did not close a file: {error}"),
            }
        });
    }
}

/// A folder being listed.
pub(super) struct SftpListing {
    handle: Handle,
    folder: Folder,
    /// Whether links are listed as what they lead to.
    follow: bool,
}

impl SftpListing {
    pub(super) async fn next(&mut self) -> Result<Option<Vec<Entry>>, Problem> {
        while !self.handle.closed {
            let part = self.handle.session.readdir(self.handle.handle.clone());
            let files = match part.await {
                Ok(named) => named.files,
                Err(Error::Status(status)) if status.status_code == StatusCode::Eof => {
                    self.handle.close().await?;
                    break;
                }
                Err(error) => return Err(error.into()),
            };
            let items = files
                .into_iter()
                .filter(|file| file.filename != "." && file.filename != "..");
            let entries: Vec<Entry> = stream::iter(items)
                .map(|file| self.listed(file))
                .buffered(LINKS_AT_ONCE)
                .collect()
                .await;
            if !entries.is_empty() {
                return Ok(Some(entries));
            }
        }
        Ok(None)
    }

    /// `file` as the listing has it. A server that lists no types is asked
    /// for the item's, and a link that leads nowhere is something else.
    async fn listed(&self, file: File) -> Entry {
        let session = &self.handle.session;
        let name = file.filename.into_bytes();
        let path = self.folder.path(&name);
        let mut listed = entry(name, &file.attrs);
        if !is_typed(&file.attrs) {
            match session.lstat(&path).await {
                Ok(found) => listed = entry(listed.name, &found.attrs),
                Err(error) => note!("an item of an SFTP folder has no type: {error}"),
            }
        }
        if listed.link && self.follow {
            match session.stat(&path).await {
                Ok(found) => {
                    listed = Entry {
                        link: true,
                        ..entry(listed.name, &found.attrs)
                    };
                }
                Err(error) => note!("a link of an SFTP folder leads nowhere: {error}"),
            }
        }
        listed
    }

    pub(super) async fn close(mut self) -> Result<(), Problem> {
        self.handle.close().await
    }
}

/// A file opened to read it.
pub(super) struct SftpReading {
    handle: Handle,
    size: u64,
    modified: Option<i64>,
    part: u64,
}

impl SftpReading {
    pub(super) fn size(&self) -> u64 {
        self.size
    }

    pub(super) fn modified(&self) -> Option<i64> {
        self.modified
    }

    pub(super) fn part(&self) -> u64 {
        self.part
    }

    pub(super) async fn read_at(&self, offset: u64, len: u64) -> Result<Vec<u8>, Problem> {
        let mut data = Vec::new();
        loop {
            let read = data.len() as u64;
            let left = len.saturating_sub(read);
            if left == 0 {
                return Ok(data);
            }
            let most = u32::try_from(left.min(self.part))
                .map_err(|error| Problem::Other(error.to_string()))?;
            let handle = self.handle.handle.clone();
            let at = offset.saturating_add(read);
            let part = match self.handle.session.read(handle, at, most).await {
                Ok(part) => part.data,
                Err(Error::Status(status)) if status.status_code == StatusCode::Eof => {
                    return Err(Problem::Shorter);
                }
                Err(error) => return Err(error.into()),
            };
            if part.is_empty() {
                return Err(Problem::Shorter);
            }
            if part.len() as u64 > left {
                return Err(Problem::Lost("it sent more than was asked for".to_owned()));
            }
            data.extend_from_slice(&part);
        }
    }
}

/// A file being written.
pub(super) struct SftpWriting {
    handle: Handle,
    offset: u64,
    part: usize,
    /// The writes the server has not confirmed yet, oldest first.
    on_the_way: VecDeque<PendingWrite>,
}

impl SftpWriting {
    pub(super) async fn write(&mut self, data: &[u8]) -> Result<(), Problem> {
        for part in data.chunks(self.part) {
            if self.on_the_way.len() >= WRITES_AT_ONCE
                && let Some(oldest) = self.on_the_way.pop_front()
            {
                oldest.await?;
            }
            let Handle {
                session, handle, ..
            } = &self.handle;
            let sent = session.write_nowait(handle, self.offset, part)?;
            self.on_the_way.push_back(sent);
            self.offset += part.len() as u64;
        }
        Ok(())
    }

    pub(super) async fn finish(mut self) -> Result<(), Problem> {
        while let Some(oldest) = self.on_the_way.pop_front() {
            oldest.await?;
        }
        self.handle.close().await
    }

    pub(super) async fn abandon(mut self) {
        self.on_the_way.clear();
        match self.handle.close().await {
            Ok(()) => {}
            Err(problem) => note!("an SFTP server did not close a file: {problem:?}"),
        }
    }
}

impl From<Error> for Problem {
    fn from(error: Error) -> Problem {
        let status = match error {
            Error::Status(status) => status,
            Error::Limited(why) => return Problem::Other(why),
            lost => return Problem::Lost(lost.to_string()),
        };
        match status.status_code {
            StatusCode::NoSuchFile => Problem::Missing,
            StatusCode::PermissionDenied => Problem::NotPermitted,
            StatusCode::NoConnection | StatusCode::ConnectionLost => {
                Problem::Lost(status.error_message)
            }
            code => Problem::Other(match status.error_message.is_empty() {
                true => code.to_string(),
                false => status.error_message,
            }),
        }
    }
}

/// An SFTP server for the tests of file shares, whose files are in memory.
#[cfg(test)]
pub(super) mod test_server {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use russh_sftp::protocol::{Attrs, Data, Handle as Opened, Name, SftpString, Status};
    use russh_sftp::server::{self, Handler};
    use subetha_core::SwapCell;

    use super::*;

    /// How many items of a folder one reply lists.
    const LISTED_AT_ONCE: usize = 2;

    /// The most bytes one read returns, however many are asked for.
    const READ_AT_ONCE: usize = 10_000;

    /// When everything on a disk changed last, in Unix seconds.
    pub const CHANGED: u32 = 1_700_000_000;

    /// What is at a path.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Node {
        Folder,
        File(Vec<u8>),
        /// A link to the whole path given.
        Link(&'static str),
        Pipe,
    }

    pub fn file(content: &str) -> Node {
        Node::File(content.as_bytes().to_vec())
    }

    type Nodes = BTreeMap<String, Node>;

    /// What a server has: its items by their whole paths, which start with a
    /// slash, how many bytes more it takes, and the requests it refuses, each
    /// with the status it replies.
    pub struct Disk {
        nodes: SwapCell<Nodes>,
        room: AtomicUsize,
        refused: SwapCell<HashMap<&'static str, StatusCode>>,
        /// How many files and folders the client has open.
        open: AtomicUsize,
    }

    impl Disk {
        /// A disk with `items`, and the folders they are in.
        pub fn with(items: &[(&str, Node)]) -> Arc<Disk> {
            let mut nodes = Nodes::new();
            for (path, node) in items {
                for (at, _slash) in path.match_indices('/').skip(1) {
                    nodes.insert(path[..at].to_owned(), Node::Folder);
                }
                nodes.insert((*path).to_owned(), node.clone());
            }
            Arc::new(Disk {
                nodes: SwapCell::new(nodes),
                room: AtomicUsize::new(usize::MAX),
                refused: SwapCell::default(),
                open: AtomicUsize::new(0),
            })
        }

        /// Lets clients write `room` bytes more.
        pub fn set_room(&self, room: usize) {
            self.room.store(room, Ordering::Relaxed);
        }

        /// Has the server refuse each `request`, which is `write`, `remove`,
        /// `rename` or `open` for a file to write that is there, with `status`.
        pub fn refuse(&self, request: &'static str, status: StatusCode) {
            self.refused.rcu(|refused| {
                let mut refused = refused.clone();
                refused.insert(request, status);
                refused
            });
        }

        fn takes(&self, request: &str) -> Result<(), StatusCode> {
            match self.refused.load().get(request) {
                Some(status) => Err(*status),
                None => Ok(()),
            }
        }

        pub fn put(&self, path: &str, node: Node) {
            self.nodes.rcu(|nodes| {
                let mut nodes = nodes.clone();
                nodes.insert(path.to_owned(), node.clone());
                nodes
            });
        }

        fn take(&self, path: &str) {
            self.nodes.rcu(|nodes| {
                let mut nodes = nodes.clone();
                nodes.remove(path);
                nodes
            });
        }

        /// The paths of everything in the folder `path`, at any depth.
        pub fn inside(&self, path: &str) -> Vec<String> {
            let start = format!("{path}/");
            let nodes = self.nodes.load();
            let inside = nodes.keys().filter(|path| path.starts_with(&start));
            inside.cloned().collect()
        }

        /// What is at `path`, a link not followed.
        pub fn at(&self, path: &str) -> Option<Node> {
            self.nodes.load().get(path).cloned()
        }

        /// Whether the client has closed everything it opened, once what it
        /// still had to send is there.
        pub async fn all_closed(&self) -> bool {
            for _turn in 0..100 {
                tokio::task::yield_now().await;
            }
            self.open.load(Ordering::Relaxed) == 0
        }
    }

    /// The whole path of `path` with its links followed, a link at its end
    /// too when `last` is true. A name that is not there is found when it is
    /// the last one.
    fn resolve(nodes: &Nodes, path: &str, last: bool) -> Result<String, StatusCode> {
        let named = |name: &&str| !matches!(*name, "" | ".");
        let names: Vec<&str> = path.split('/').filter(named).collect();
        let mut whole = String::new();
        for (at, name) in names.iter().enumerate() {
            let is_last = at + 1 == names.len();
            if *name == ".." {
                if let Some(slash) = whole.rfind('/') {
                    whole.truncate(slash);
                }
                continue;
            }
            whole = format!("{whole}/{name}");
            match nodes.get(&whole) {
                Some(Node::Link(to)) if last || !is_last => {
                    whole = resolve(nodes, to, true)?;
                    if whole == "/" {
                        whole.clear();
                    }
                }
                Some(_) => {}
                None if is_last => {}
                None => return Err(StatusCode::NoSuchFile),
            }
        }
        Ok(match whole.is_empty() {
            true => "/".to_owned(),
            false => whole,
        })
    }

    fn attributes(node: &Node) -> FileAttributes {
        let (mode, size) = match node {
            Node::Folder => (0o040_755, 4096),
            Node::File(content) => (0o100_644, content.len() as u64),
            Node::Link(to) => (0o120_777, to.len() as u64),
            Node::Pipe => (0o010_644, 0),
        };
        FileAttributes {
            size: Some(size),
            permissions: Some(mode),
            mtime: Some(CHANGED),
            ..FileAttributes::empty()
        }
    }

    fn done(id: u32) -> Status {
        Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: String::new(),
        }
    }

    /// What is open under a handle: a file by its path, or a folder with the
    /// items that are not listed yet.
    enum Open {
        File(String),
        Folder(Vec<File>),
    }

    /// The server's side of one SFTP session.
    struct Server {
        disk: Arc<Disk>,
        open: HashMap<Vec<u8>, Open>,
        opened: u32,
    }

    impl Server {
        /// The whole path the client means with `path`, which is in the home
        /// folder /home/alex when it does not start with a slash.
        fn whole(&self, path: &SftpString, last: bool) -> Result<String, StatusCode> {
            let path = path.to_str().unwrap();
            let path = match path.starts_with('/') {
                true => path.to_owned(),
                false => format!("/home/alex/{path}"),
            };
            resolve(&self.disk.nodes.load(), &path, last)
        }

        fn node(&self, path: &str) -> Result<Node, StatusCode> {
            match path {
                "/" => Ok(Node::Folder),
                path => self.disk.at(path).ok_or(StatusCode::NoSuchFile),
            }
        }

        fn described(&self, id: u32, path: &str) -> Result<Attrs, StatusCode> {
            let attrs = attributes(&self.node(path)?);
            Ok(Attrs { id, attrs })
        }

        fn opened(&mut self, id: u32, open: Open) -> Opened {
            self.opened += 1;
            let handle = self.opened.to_be_bytes().to_vec();
            self.open.insert(handle.clone(), open);
            self.disk.open.fetch_add(1, Ordering::Relaxed);
            Opened {
                id,
                handle: handle.into(),
            }
        }

        /// The path and the content of the open file `handle`.
        fn content(&self, handle: &SftpHandle) -> Result<(String, Vec<u8>), StatusCode> {
            let Some(Open::File(path)) = self.open.get(handle.as_bytes()) else {
                return Err(StatusCode::Failure);
            };
            match self.node(path)? {
                Node::File(content) => Ok((path.clone(), content)),
                _other => Err(StatusCode::Failure),
            }
        }
    }

    impl Handler for Server {
        type Error = StatusCode;

        fn unimplemented(&self) -> StatusCode {
            StatusCode::OpUnsupported
        }

        async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, StatusCode> {
            let whole = self.whole(&path, true)?;
            Ok(Name {
                id,
                files: vec![File::dummy(whole)],
            })
        }

        async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusCode> {
            self.described(id, &self.whole(&path, true)?)
        }

        async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, StatusCode> {
            self.described(id, &self.whole(&path, false)?)
        }

        async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, StatusCode> {
            let (path, _content) = self.content(&handle)?;
            self.described(id, &path)
        }

        async fn opendir(&mut self, id: u32, path: SftpString) -> Result<Opened, StatusCode> {
            let path = self.whole(&path, true)?;
            if self.node(&path)? != Node::Folder {
                return Err(StatusCode::Failure);
            }
            let folder = attributes(&Node::Folder);
            let mut items = vec![File::new(".", folder.clone()), File::new("..", folder)];
            for inside in self.disk.inside(&path) {
                let name = &inside[path.len() + 1..];
                if !name.contains('/') {
                    items.push(File::new(name, attributes(&self.node(&inside)?)));
                }
            }
            Ok(self.opened(id, Open::Folder(items)))
        }

        async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, StatusCode> {
            let Some(Open::Folder(items)) = self.open.get_mut(handle.as_bytes()) else {
                return Err(StatusCode::Failure);
            };
            if items.is_empty() {
                return Err(StatusCode::Eof);
            }
            let files = items.drain(..items.len().min(LISTED_AT_ONCE)).collect();
            Ok(Name { id, files })
        }

        async fn open(
            &mut self,
            id: u32,
            filename: SftpString,
            pflags: OpenFlags,
            _attrs: FileAttributes,
        ) -> Result<Opened, StatusCode> {
            let exclusive = pflags.contains(OpenFlags::EXCLUDE);
            let path = self.whole(&filename, !exclusive)?;
            let empty = Node::File(Vec::new());
            if pflags.contains(OpenFlags::WRITE) && !exclusive {
                self.disk.takes("open")?;
            }
            match self.disk.at(&path) {
                Some(_) if exclusive => return Err(StatusCode::Failure),
                Some(Node::File(_)) if pflags.contains(OpenFlags::TRUNCATE) => {
                    self.disk.put(&path, empty);
                }
                Some(Node::File(_)) => {}
                Some(_) => return Err(StatusCode::Failure),
                None if pflags.contains(OpenFlags::CREATE) => self.disk.put(&path, empty),
                None => return Err(StatusCode::NoSuchFile),
            }
            Ok(self.opened(id, Open::File(path)))
        }

        async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, StatusCode> {
            match self.open.remove(handle.as_bytes()) {
                Some(_open) => {
                    self.disk.open.fetch_sub(1, Ordering::Relaxed);
                    Ok(done(id))
                }
                None => Err(StatusCode::Failure),
            }
        }

        async fn read(
            &mut self,
            id: u32,
            handle: SftpHandle,
            offset: u64,
            len: u32,
        ) -> Result<Data, StatusCode> {
            let (_path, content) = self.content(&handle)?;
            let start = usize::try_from(offset).unwrap();
            if start >= content.len() {
                return Err(StatusCode::Eof);
            }
            let most = usize::try_from(len).unwrap().min(READ_AT_ONCE);
            let end = content.len().min(start + most);
            Ok(Data {
                id,
                data: content[start..end].to_vec(),
            })
        }

        async fn write(
            &mut self,
            id: u32,
            handle: SftpHandle,
            offset: u64,
            data: Vec<u8>,
        ) -> Result<Status, StatusCode> {
            self.disk.takes("write")?;
            let (path, mut content) = self.content(&handle)?;
            let room = self.disk.room.load(Ordering::Relaxed);
            if data.len() > room {
                return Err(StatusCode::Failure);
            }
            self.disk.set_room(room - data.len());
            let start = usize::try_from(offset).unwrap();
            let end = start + data.len();
            content.resize(content.len().max(end), 0);
            content[start..end].copy_from_slice(&data);
            self.disk.put(&path, Node::File(content));
            Ok(done(id))
        }

        async fn mkdir(
            &mut self,
            id: u32,
            path: SftpString,
            _attrs: FileAttributes,
        ) -> Result<Status, StatusCode> {
            let path = self.whole(&path, false)?;
            if self.disk.at(&path).is_some() {
                return Err(StatusCode::Failure);
            }
            self.disk.put(&path, Node::Folder);
            Ok(done(id))
        }

        async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, StatusCode> {
            let path = self.whole(&path, false)?;
            if self.node(&path)? != Node::Folder || !self.disk.inside(&path).is_empty() {
                return Err(StatusCode::Failure);
            }
            self.disk.take(&path);
            Ok(done(id))
        }

        async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, StatusCode> {
            self.disk.takes("remove")?;
            let path = self.whole(&filename, false)?;
            if self.node(&path)? == Node::Folder {
                return Err(StatusCode::Failure);
            }
            self.disk.take(&path);
            Ok(done(id))
        }

        /// Renames an item without its inside, and replaces what has the new
        /// name, as the protocol lets a server do.
        async fn rename(
            &mut self,
            id: u32,
            oldpath: SftpString,
            newpath: SftpString,
        ) -> Result<Status, StatusCode> {
            self.disk.takes("rename")?;
            let from = self.whole(&oldpath, false)?;
            let node = self.node(&from)?;
            self.disk.take(&from);
            self.disk.put(&self.whole(&newpath, false)?, node);
            Ok(done(id))
        }
    }

    /// The share whose top folder is `folder`, at a server with `disk`.
    pub async fn share(disk: &Arc<Disk>, folder: &str) -> Result<Sftp, Problem> {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let server = Server {
            disk: Arc::clone(disk),
            open: HashMap::new(),
            opened: 0,
        };
        server::run(theirs, server).await;
        Sftp::start(ours, folder).await
    }
}

#[cfg(test)]
mod tests {
    use super::super::ssh_sign_in::test_host::block_on;
    use super::test_server::{Disk, Node, file, share};
    use super::*;

    #[test]
    fn a_share_starts_at_a_folder_of_the_server_or_of_the_account() {
        block_on(async {
            let disk = Disk::with(&[
                ("/srv/team/a.txt", file("a")),
                ("/srv/current", Node::Link("/srv/team")),
                ("/home/alex/plans/b.txt", file("b")),
            ]);
            for (folder, top) in [
                ("/srv/team", Ok("/srv/team")),
                ("/srv/current", Ok("/srv/team")),
                ("/", Ok("/")),
                ("", Ok("/home/alex")),
                ("plans", Ok("/home/alex/plans")),
                ("/srv/none", Err(Problem::Missing)),
                ("/srv/team/a.txt", Err(Problem::NotAFolder)),
            ] {
                let started = share(&disk, folder).await;
                let top = top.map(|top| Folder(top.into()));
                assert_eq!(started.map(|share| share.top), top, "{folder}");
            }
        });
    }

    #[test]
    fn only_the_top_folder_and_what_is_in_it_is_within() {
        for (top, path, within) in [
            ("/srv/team", "/srv/team", true),
            ("/srv/team", "/srv/team/a", true),
            ("/srv/team", "/srv/teams", false),
            ("/srv/team", "/srv", false),
            ("/", "/etc", true),
        ] {
            assert_eq!(is_within(top.as_bytes(), path.as_bytes()), within, "{path}");
        }
    }
}
