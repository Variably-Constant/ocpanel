//! A file share over SMB: the operations of [`super::file_host`] as requests
//! on an SMB connection, and the sign-in to it with the account the user
//! names. The host itself follows the links on a path; nothing here follows
//! one to another server. A guest session, which is neither signed nor
//! encrypted, is refused.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::ws::Message;
use smb2::client::Connection;
use smb2::pack::FileTime;
use smb2::transport::TcpTransport;
use smb2::types::status::NtStatus;
use smb2::{
    DirectoryReader, Error, ErrorKind, FileAttributes, FileInfo, FileReader, FileTimes, FileWriter,
    ResumeRefusal, Session, Tree, WriteCheckpoint,
};
use tokio::sync::mpsc;

use super::file_host::{Entry, Folder, ItemPath, Kind, Problem, missing};
use super::portal_socket::{
    ANSWER_TIMEOUT, CONNECT_TIMEOUT, Connect, End, Inbox, MAX_TRIES, next_connect, note,
    tell_failed, while_open,
};
use crate::protocol::OpenFiles;

/// The most bytes of a file read in one request.
const PART: u64 = 512 * 1024;

/// How many steps of a Windows file time are a second.
const STEPS_PER_SECOND: u64 = 10_000_000;

/// The Unix epoch as a Windows file time, in seconds.
const UNIX_EPOCH: i64 = 11_644_473_600;

/// The connection to a file share's host, signed in and at the share.
pub(super) struct Smb {
    connection: Connection,
    tree: Arc<Tree>,
    top: Folder,
}

/// What an item to delete is.
#[derive(Clone, Copy)]
enum Doomed {
    File,
    Folder,
    Link,
}

impl Smb {
    /// The folder at `path` in the share's top folder; the host looks for it
    /// when something is done in it.
    pub(super) async fn folder(&self, path: &ItemPath) -> Result<Folder, Problem> {
        Ok(path
            .names()
            .iter()
            .fold(self.top.clone(), |folder, name| Folder(folder.path(name))))
    }

    pub(super) async fn list(&self, folder: &Folder) -> Result<SmbListing, Problem> {
        let connection = self.connection.clone();
        let path = text(&folder.0)?;
        let listing = self.tree.open_directory_reader(connection, path).await?;
        Ok(SmbListing(listing))
    }

    pub(super) async fn look(
        &self,
        folder: &Folder,
        name: &[u8],
    ) -> Result<Option<Entry>, Problem> {
        match self.stat(&folder.path(name)).await {
            Ok(found) => Ok(Some(entry(
                name.to_vec(),
                found.is_directory,
                found.is_link(),
                found.size,
                found.modified,
                found.attributes,
            ))),
            Err(Problem::Missing) => Ok(None),
            Err(problem) => Err(problem),
        }
    }

    /// The item at `path` as the host describes it, a link not followed.
    async fn stat(&self, path: &[u8]) -> Result<FileInfo, Problem> {
        let mut connection = self.connection.clone();
        Ok(self.tree.stat(&mut connection, text(path)?).await?)
    }

    pub(super) async fn make_folder(&self, folder: &Folder, name: &str) -> Result<(), Problem> {
        let path = folder.path(name.as_bytes());
        let mut connection = self.connection.clone();
        self.tree
            .create_directory(&mut connection, text(&path)?)
            .await?;
        Ok(())
    }

    pub(super) async fn rename(
        &self,
        folder: &Folder,
        name: &[u8],
        new: &str,
    ) -> Result<(), Problem> {
        let (from, to) = (folder.path(name), folder.path(new.as_bytes()));
        let mut connection = self.connection.clone();
        self.tree
            .rename(&mut connection, text(&from)?, text(&to)?)
            .await?;
        Ok(())
    }

    pub(super) async fn open(&self, folder: &Folder, name: &[u8]) -> Result<SmbReading, Problem> {
        let path = folder.path(name);
        let connection = self.connection.clone();
        let file = self.tree.open_file_reader(connection, text(&path)?).await?;
        if file.info().is_directory {
            file.close().await?;
            return Err(Problem::NotAFile);
        }
        Ok(SmbReading(file))
    }

    pub(super) async fn create(&self, folder: &Folder, name: &str) -> Result<SmbWriting, Problem> {
        let path = folder.path(name.as_bytes());
        let connection = self.connection.clone();
        let file = self
            .tree
            .create_file_writer_exclusive(connection, text(&path)?)
            .await?;
        Ok(SmbWriting(file))
    }

    pub(super) async fn check_file(&self, folder: &Folder, name: &[u8]) -> Result<(), Problem> {
        let path = folder.path(name);
        if let Some(file) = self.open_as_it_is(text(&path)?).await? {
            file.abandon().await;
        }
        Ok(())
    }

    /// Opens a file to write it anew. Where [`Self::open_as_it_is`] cannot,
    /// the host empties the file at once and resets its attributes.
    pub(super) async fn rewrite(
        &self,
        folder: &Folder,
        name: &[u8],
    ) -> Result<SmbWriting, Problem> {
        let path = folder.path(name);
        let path = text(&path)?;
        if let Some(file) = self.open_as_it_is(path).await? {
            return Ok(file);
        }
        let connection = self.connection.clone();
        let file = self.tree.create_file_writer(connection, path).await?;
        Ok(SmbWriting(file))
    }

    /// Opens the file at `path` to write it from its start, and changes nothing
    /// before that. Its attributes stay, and what is left of its content goes
    /// when the new one is finished. None for a link, and at a host that gives
    /// its files no numbers.
    async fn open_as_it_is(&self, path: &str) -> Result<Option<SmbWriting>, Problem> {
        let mut connection = self.connection.clone();
        let (found, number) = self.tree.stat_with_identity(&mut connection, path).await?;
        if found.is_link() || number.is_none() {
            return Ok(None);
        }
        let start = WriteCheckpoint::new(0, number);
        let opened = self.tree.resume_file_writer(connection, path, &start);
        Ok(Some(SmbWriting(opened.await?)))
    }

    pub(super) async fn remove(
        &self,
        folder: &Folder,
        name: &[u8],
        link: bool,
    ) -> Result<(), Problem> {
        let what = match link {
            true => Doomed::Link,
            false => Doomed::File,
        };
        self.delete(&folder.path(name), what).await
    }

    pub(super) async fn remove_folder(&self, folder: &Folder, name: &[u8]) -> Result<(), Problem> {
        self.delete(&folder.path(name), Doomed::Folder).await
    }

    /// Deletes the item at `path`, which is `what`. The host refuses that for
    /// a file or folder marked as read-only until the mark is off; it comes
    /// back when the item cannot be deleted even so.
    async fn delete(&self, path: &[u8], what: Doomed) -> Result<(), Problem> {
        let refused = match self.delete_unmarked(text(path)?, what).await {
            Err(error) if error.status() == Some(NtStatus::CANNOT_DELETE) => error,
            deleted => return Ok(deleted?),
        };
        let found = self.stat(path).await?;
        if found.is_link() || !found.attributes.is_readonly() {
            return Err(refused.into());
        }
        let marks = found.attributes.bits();
        self.mark(path, marks & !FileAttributes::READONLY).await?;
        let Err(error) = self.delete_unmarked(text(path)?, what).await else {
            return Ok(());
        };
        if let Err(problem) = self.mark(path, marks).await {
            note!("an SMB host did not mark an item as read-only again: {problem:?}");
        }
        Err(error.into())
    }

    /// Deletes the item at `path`, which is `what`, when it is not marked as
    /// read-only.
    async fn delete_unmarked(&self, path: &str, what: Doomed) -> Result<(), Error> {
        let mut connection = self.connection.clone();
        match what {
            Doomed::File => self.tree.delete_file(&mut connection, path).await,
            Doomed::Folder => self.tree.delete_directory(&mut connection, path).await,
            Doomed::Link => self.tree.delete_link(&mut connection, path).await,
        }
    }

    /// Gives the item at `path` the attributes `marks` in place of its own.
    async fn mark(&self, path: &[u8], marks: u32) -> Result<(), Problem> {
        let mut connection = self.connection.clone();
        let marks = FileTimes::new().set_attributes(FileAttributes::new(marks));
        self.tree
            .set_times(&mut connection, text(path)?, marks)
            .await?;
        Ok(())
    }

    pub(super) async fn check(&self) -> Result<(), Problem> {
        self.stat(&self.top.0).await?;
        Ok(())
    }

    /// Ends the session: tells the host, and closes the connection when the
    /// host has replied or CONNECT_TIMEOUT has passed.
    pub(super) async fn leave(self) {
        let mut connection = self.connection.clone();
        let leaving = self.tree.disconnect(&mut connection);
        match tokio::time::timeout(CONNECT_TIMEOUT, leaving).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => note!("an SMB host: {error}"),
            Err(elapsed) => note!("an SMB host did not close its session: {elapsed}"),
        }
        connection.mark_dead();
    }
}

/// `path` as the library takes it. Every path here is made of names from a
/// listing, the share's folder and names the user typed, all of them text.
fn text(path: &[u8]) -> Result<&str, Problem> {
    std::str::from_utf8(path).map_err(|error| Problem::Other(error.to_string()))
}

/// The item `name` as the host describes it. On a folder and on a link the
/// attribute for read-only says nothing about what is in there.
fn entry(
    name: Vec<u8>,
    folder: bool,
    link: bool,
    size: u64,
    modified: FileTime,
    attributes: FileAttributes,
) -> Entry {
    let file = !folder && !link;
    Entry {
        name,
        kind: match folder {
            true => Kind::Folder,
            false => Kind::File,
        },
        link,
        read_only: file && attributes.is_readonly(),
        size: file.then_some(size),
        modified: unix_seconds(modified),
    }
}

/// A Windows file time in Unix seconds; none for one that is not set.
fn unix_seconds(time: FileTime) -> Option<i64> {
    let seconds = (time.0 / STEPS_PER_SECOND).cast_signed();
    (time != FileTime::ZERO).then_some(seconds - UNIX_EPOCH)
}

/// A folder being listed.
pub(super) struct SmbListing(DirectoryReader);

impl SmbListing {
    pub(super) async fn next(&mut self) -> Result<Option<Vec<Entry>>, Problem> {
        while let Some(batch) = self.0.next_batch().await? {
            let entries: Vec<Entry> = batch
                .into_iter()
                .filter(|item| item.name != "." && item.name != "..")
                .map(|item| {
                    let link = item.is_link();
                    entry(
                        item.name.into_bytes(),
                        item.is_directory,
                        link,
                        item.size,
                        item.modified,
                        item.attributes,
                    )
                })
                .collect();
            if !entries.is_empty() {
                return Ok(Some(entries));
            }
        }
        Ok(None)
    }

    pub(super) async fn close(self) -> Result<(), Problem> {
        self.0.close().await?;
        Ok(())
    }
}

/// A file opened to read it.
pub(super) struct SmbReading(FileReader);

impl SmbReading {
    pub(super) fn size(&self) -> u64 {
        self.0.size()
    }

    pub(super) fn modified(&self) -> Option<i64> {
        unix_seconds(self.0.info().modified)
    }

    pub(super) fn part(&self) -> u64 {
        PART
    }

    pub(super) async fn read_at(&self, offset: u64, len: u64) -> Result<Vec<u8>, Problem> {
        let data = self.0.read_at(offset, len).await?;
        match data.len() as u64 == len {
            true => Ok(data),
            false => Err(Problem::Shorter),
        }
    }
}

/// A file being written.
pub(super) struct SmbWriting(FileWriter);

impl SmbWriting {
    pub(super) async fn write(&mut self, data: &[u8]) -> Result<(), Problem> {
        self.0.write_chunk(data).await?;
        Ok(())
    }

    pub(super) async fn finish(self) -> Result<(), Problem> {
        self.0.finish().await?;
        Ok(())
    }

    pub(super) async fn abandon(self) {
        match self.0.abort().await {
            Ok(_written) => {}
            Err(error) => note!("an SMB host did not close a file: {error}"),
        }
    }
}

impl From<Error> for Problem {
    fn from(error: Error) -> Problem {
        let refusal = |why: &str| Problem::Other(why.to_owned());
        if let Error::ResumeRefused {
            reason: ResumeRefusal::Missing | ResumeRefusal::Replaced,
            ..
        } = &error
        {
            return Problem::Missing;
        }
        match error.kind() {
            ErrorKind::AccessDenied | ErrorKind::AuthRequired | ErrorKind::SigningRequired => {
                Problem::NotPermitted
            }
            ErrorKind::NotFound => Problem::Missing,
            ErrorKind::AlreadyExists => Problem::Exists,
            ErrorKind::SharingViolation => Problem::InUse,
            ErrorKind::DiskFull => Problem::Full,
            ErrorKind::IsADirectory => Problem::NotAFile,
            ErrorKind::NotADirectory => Problem::NotAFolder,
            ErrorKind::ConnectionLost
            | ErrorKind::SessionExpired
            | ErrorKind::SignatureInvalid
            | ErrorKind::NegotiateValidationFailed
            | ErrorKind::Io => Problem::Lost(error.to_string()),
            ErrorKind::TimedOut => refusal("it did not respond in time"),
            ErrorKind::InvalidName => refusal("it cannot use this name"),
            ErrorKind::DfsReferral => refusal("the item is on another server"),
            _other => match error.status() {
                Some(NtStatus::CANNOT_DELETE) => refusal("the item cannot be deleted"),
                Some(NtStatus::DIRECTORY_NOT_EMPTY) => refusal("the folder is not empty"),
                Some(NtStatus::DELETE_PENDING) => refusal("the item is being deleted"),
                Some(NtStatus::STOPPED_ON_SYMLINK) => {
                    refusal("the item is a link, which it does not follow")
                }
                Some(_) | None => Problem::Other(error.to_string()),
            },
        }
    }
}

/// Signs the user in to the SMB share `share` at the host `open` names, first
/// as `connect` has it and then as the browser sends it; the signed-in
/// connection, and the account's name as the user typed it. Each try makes a
/// connection of its own. `encrypt` refuses a host that cannot encrypt it.
pub(super) async fn signed_in<M>(
    open: &OpenFiles,
    share: &str,
    encrypt: bool,
    mut connect: Connect,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox<M>,
) -> Result<(Smb, String), End> {
    let mut refused = 0;
    loop {
        if is_guest(&connect.user) {
            let message = "Enter the name of your own account on the host.";
            tell_failed(out, message, None).await?;
        } else {
            let trying = sign_in(open, share, encrypt, &connect);
            match while_open(inbox, ANSWER_TIMEOUT, End::TimedOut, trying).await? {
                Ok(host) => return Ok((host, connect.user.clone())),
                Err(NotSignedIn::Ended(end)) => return Err(end),
                Err(NotSignedIn::Refused(why)) => {
                    refused += 1;
                    if refused >= MAX_TRIES {
                        return Err(End::Refused);
                    }
                    tell_failed(out, &End::Refused.shown(), why).await?;
                }
            }
        }
        connect = next_connect(inbox).await?;
    }
}

/// Whether `user` names no one's own account: a host may sign the name Guest
/// and an empty one in without a password check.
fn is_guest(user: &str) -> bool {
    user.is_empty() || user.eq_ignore_ascii_case("guest")
}

/// The domain and the account `user` names as `DOMAIN\account`; an account
/// without one, also as `account@domain`, has an empty domain.
fn domain_and_account(user: &str) -> (&str, &str) {
    match user.split_once('\\') {
        Some((domain, account)) => (domain, account),
        None => ("", user),
    }
}

/// Why a sign-in came to nothing.
#[derive(Debug, PartialEq, Eq)]
enum NotSignedIn {
    /// The host refused the account, for the reason given when it says one.
    /// Another account or password may do.
    Refused(Option<&'static str>),
    /// No sign-in to the share can succeed.
    Ended(End),
}

/// Connects to the host and signs `connect`'s user in to the share.
async fn sign_in(
    open: &OpenFiles,
    share: &str,
    encrypt: bool,
    connect: &Connect,
) -> Result<Smb, NotSignedIn> {
    let address = SocketAddr::new(open.address, open.port);
    let transport = TcpTransport::connect(address, CONNECT_TIMEOUT)
        .await
        .map_err(|error| NotSignedIn::Ended(not_connected(address, &error)))?;
    let transport = Arc::new(transport);
    let mut connection = Connection::from_transport(
        Box::new(Arc::clone(&transport)),
        Box::new(transport),
        open.server.as_str(),
    );
    connection.set_compression_requested(false);
    connection.set_require_encryption(encrypt);
    match tokio::time::timeout(CONNECT_TIMEOUT, connection.negotiate()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(NotSignedIn::Ended(smb_failed(&error))),
        Err(_elapsed) => {
            let why = format!("{address} within {} seconds", CONNECT_TIMEOUT.as_secs());
            return Err(NotSignedIn::Ended(End::NoResponse(why)));
        }
    }
    let (domain, account) = domain_and_account(&connect.user);
    Session::setup(&mut connection, account, &connect.password, domain)
        .await
        .map_err(|error| refused_account(&error))?;
    let tree = Tree::connect(&mut connection, share)
        .await
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => NotSignedIn::Ended(missing("share", share)),
            _other => refused_place(&error, "the account may not open this share"),
        })?;
    let host = Smb {
        connection,
        tree: Arc::new(tree),
        top: Folder(open.folder.clone().into_bytes()),
    };
    if open.folder.is_empty() {
        return Ok(host);
    }
    let mut connection = host.connection.clone();
    match host.tree.stat(&mut connection, &open.folder).await {
        Ok(found) if found.is_directory || found.is_link() => Ok(host),
        Ok(_file) => Err(NotSignedIn::Ended(missing("folder", &open.folder))),
        Err(error) => Err(match error.kind() {
            ErrorKind::NotFound | ErrorKind::NotADirectory => {
                NotSignedIn::Ended(missing("folder", &open.folder))
            }
            _other => refused_place(&error, "the account may not open this folder"),
        }),
    }
}

/// Why no connection to `address` was made.
fn not_connected(address: SocketAddr, error: &Error) -> End {
    End::NoResponse(match error {
        Error::ConnectFailed { attempts, .. } if !attempts.is_empty() => {
            let tried: Vec<String> = attempts.iter().map(ToString::to_string).collect();
            tried.join(", ")
        }
        other => format!("{address}: {other}"),
    })
}

/// The connection cannot be used, for the reason `error` has.
fn smb_failed(error: &Error) -> End {
    match error {
        Error::EncryptionRequired | Error::EncryptionUnavailable { .. } => End::Own {
            shown: "The host does not encrypt SMB connections, which this share requires."
                .to_owned(),
            recorded: format!("the host does not encrypt the connection: {error}"),
        },
        other => End::Failed("SMB", other.to_string()),
    }
}

/// What the host's refusal of a sign-in means.
fn refused_account(error: &Error) -> NotSignedIn {
    match error.kind() {
        ErrorKind::GuestSessionRefused => {
            NotSignedIn::Refused(Some("the host would open the share only as a guest"))
        }
        ErrorKind::AuthRequired | ErrorKind::AccessDenied => {
            NotSignedIn::Refused(match error.status() {
                Some(NtStatus::PASSWORD_EXPIRED | NtStatus::PASSWORD_MUST_CHANGE) => {
                    Some("the account's password has to be changed first")
                }
                Some(NtStatus::ACCOUNT_LOCKED_OUT) => Some("the account is locked"),
                Some(NtStatus::ACCOUNT_DISABLED) => Some("the account is disabled"),
                Some(NtStatus::ACCOUNT_EXPIRED) => Some("the account expired"),
                Some(NtStatus::INVALID_LOGON_HOURS) => {
                    Some("the account may not sign in at this time")
                }
                Some(NtStatus::INVALID_WORKSTATION | NtStatus::ACCOUNT_RESTRICTION) => {
                    Some("the account may not sign in from here")
                }
                Some(_) | None => None,
            })
        }
        _other => NotSignedIn::Ended(smb_failed(error)),
    }
}

/// What the host's refusal of the share or its folder means; `why` says it
/// when the account has no right to it.
fn refused_place(error: &Error, why: &'static str) -> NotSignedIn {
    match error.kind() {
        ErrorKind::AccessDenied => NotSignedIn::Refused(Some(why)),
        _other => NotSignedIn::Ended(smb_failed(error)),
    }
}

#[cfg(test)]
mod tests {
    use smb2::types::Command;

    use super::*;

    fn refused_with(status: NtStatus) -> Error {
        Error::Protocol {
            status,
            command: Command::SessionSetup,
        }
    }

    #[test]
    fn file_times_are_unix_seconds() {
        for (steps, seconds) in [
            (116_444_736_000_000_000, Some(0)),
            (116_444_735_990_000_000, Some(-1)),
            (133_485_408_000_000_000, Some(1_704_067_200)),
            (u64::MAX, Some(1_833_029_933_770)),
            (0, None),
        ] {
            assert_eq!(unix_seconds(FileTime(steps)), seconds, "{steps}");
        }
    }

    #[test]
    fn a_file_alone_has_a_size_and_a_mark_as_read_only() {
        let marks = FileAttributes::new(FileAttributes::READONLY | FileAttributes::HIDDEN);
        for (folder, link, read_only) in [
            (false, false, true),
            (true, false, false),
            (false, true, false),
            (true, true, false),
        ] {
            let found = entry(b"a".to_vec(), folder, link, 7, FileTime::ZERO, marks);
            assert_eq!(found.read_only, read_only, "{found:?}");
            assert_eq!(found.size, read_only.then_some(7), "{found:?}");
        }
        let hidden = FileAttributes::new(FileAttributes::HIDDEN);
        let found = entry(b"a".to_vec(), false, false, 7, FileTime::ZERO, hidden);
        assert!(!found.read_only);
    }

    #[test]
    fn a_domain_is_told_from_an_account_and_a_guest_from_a_user() {
        assert_eq!(domain_and_account(r"LAN\sam"), ("LAN", "sam"));
        assert_eq!(domain_and_account("sam"), ("", "sam"));
        assert_eq!(
            domain_and_account("sam@corp.example"),
            ("", "sam@corp.example")
        );
        assert!(is_guest("") && is_guest("GUEST"));
        assert!(!is_guest("sam") && !is_guest(r"LAN\guest"));
    }

    #[test]
    fn a_refused_account_may_be_tried_again_and_a_missing_share_not() {
        let wrong = refused_account(&refused_with(NtStatus::LOGON_FAILURE));
        assert_eq!(wrong, NotSignedIn::Refused(None));
        let locked = refused_account(&refused_with(NtStatus::ACCOUNT_LOCKED_OUT));
        assert_eq!(locked, NotSignedIn::Refused(Some("the account is locked")));
        let denied = refused_place(&refused_with(NtStatus::ACCESS_DENIED), "no right");
        assert_eq!(denied, NotSignedIn::Refused(Some("no right")));
        let NotSignedIn::Ended(end) = refused_account(&Error::EncryptionRequired) else {
            panic!("a host without encryption was asked for another account");
        };
        assert_eq!(
            end.shown(),
            "The host does not encrypt SMB connections, which this share requires."
        );
        let ended = refused_place(&refused_with(NtStatus::BAD_NETWORK_PATH), "no right");
        assert!(matches!(ended, NotSignedIn::Ended(End::Failed("SMB", _))));
        assert_eq!(
            missing("share", "team").shown(),
            "The share team does not exist on the host."
        );
    }

    #[test]
    fn a_host_s_refusal_is_a_problem_in_plain_words() {
        for (status, problem) in [
            (NtStatus::OBJECT_PATH_NOT_FOUND, Problem::Missing),
            (NtStatus::ACCESS_DENIED, Problem::NotPermitted),
            (NtStatus::OBJECT_NAME_COLLISION, Problem::Exists),
            (NtStatus::SHARING_VIOLATION, Problem::InUse),
            (NtStatus::DISK_FULL, Problem::Full),
            (NtStatus::FILE_IS_A_DIRECTORY, Problem::NotAFile),
            (
                NtStatus::CANNOT_DELETE,
                Problem::Other("the item cannot be deleted".to_owned()),
            ),
        ] {
            assert_eq!(Problem::from(refused_with(status)), problem, "{status}");
        }
        let gone = |reason| Error::ResumeRefused {
            path: "plans/a.txt".to_owned(),
            offset: 0,
            reason,
        };
        for reason in [ResumeRefusal::Missing, ResumeRefusal::Replaced] {
            assert_eq!(Problem::from(gone(reason)), Problem::Missing, "{reason}");
        }
        let unnumbered = Problem::from(gone(ResumeRefusal::IdentityUnavailable));
        assert!(matches!(unnumbered, Problem::Other(_)), "{unnumbered:?}");
        assert!(matches!(
            Problem::from(refused_with(NtStatus::USER_SESSION_DELETED)),
            Problem::Lost(_)
        ));
    }
}
