//! The host behind a file share as the portal's file pages use it: the same
//! few operations over SFTP and SMB, and what is made of them alike for both,
//! which is deleting a folder with everything in it and replacing a file's
//! content. The host sees the account the user signed in with, and its rights
//! are the user's.
//!
//! A page names an item by the way to it from the share's top folder, each
//! name as a listing had it. An operation names one by its folder, which the
//! host has checked to be in the top folder, and its name there.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use data_encoding::BASE64URL_NOPAD;
use futures_util::{Stream, StreamExt, stream};

use super::file_host_sftp::{Sftp, SftpListing, SftpReading, SftpWriting};
use super::file_host_smb::{Smb, SmbListing, SmbReading, SmbWriting};
use super::portal_socket::End;
use super::sentence;
use crate::fileshares::Over;

/// How many parts of a file are read from the host at once.
const PARTS_AT_ONCE: usize = 4;

/// How many items of a folder are deleted at once.
const REMOVALS_AT_ONCE: usize = 16;

/// Where an item is: the names on the way to it from the share's top folder,
/// as the host has them; none for the top folder itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct ItemPath(Vec<Vec<u8>>);

impl ItemPath {
    /// Reads an item as a page names it: each name on the way to it as
    /// [`key`] writes it, divided by dots, and nothing for the top folder.
    pub(super) fn read(text: &str, over: &Over) -> Result<ItemPath, String> {
        if text.is_empty() {
            return Ok(ItemPath::default());
        }
        text.split('.')
            .map(|part| {
                let name = BASE64URL_NOPAD
                    .decode(part.as_bytes())
                    .map_err(|error| format!("'{part}' names no item: {error}"))?;
                match is_listed_name(&name, over) {
                    true => Ok(name),
                    false => Err(format!("'{part}' names no item of a folder")),
                }
            })
            .collect::<Result<Vec<_>, String>>()
            .map(ItemPath)
    }

    /// The item as the audit log names it, such as `/plans/a.pdf`.
    pub(super) fn shown(&self) -> String {
        match self.0.is_empty() {
            true => "/".to_owned(),
            false => self
                .0
                .iter()
                .map(|name| format!("/{}", String::from_utf8_lossy(name)))
                .collect(),
        }
    }

    /// The names on the way to the item.
    pub(super) fn names(&self) -> &[Vec<u8>] {
        &self.0
    }

    /// The folder the item is in and its name there; none for the top folder.
    pub(super) fn split(&self) -> Option<(ItemPath, Vec<u8>)> {
        let (name, way) = self.0.split_last()?;
        Some((ItemPath(way.to_vec()), name.clone()))
    }

    /// The item `name` of the folder this is.
    pub(super) fn item(&self, name: &[u8]) -> ItemPath {
        let mut names = self.0.clone();
        names.push(name.to_vec());
        ItemPath(names)
    }
}

/// A name as a page keeps it, to name the item with later.
pub(super) fn key(name: &[u8]) -> String {
    BASE64URL_NOPAD.encode(name)
}

/// Whether `name` can be a listed item's, which leads to that item and
/// nowhere else.
fn is_listed_name(name: &[u8], over: &Over) -> bool {
    let written_so = match over {
        Over::Sftp => !name.contains(&0),
        Over::Smb { .. } => std::str::from_utf8(name).is_ok(),
    };
    written_so && !matches!(name, b"" | b"." | b"..") && !name.contains(&b'/')
}

/// A folder on the host, as its protocol writes the whole path: over SFTP
/// from the root of the server, with every link on the way followed; over SMB
/// from the root of the share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Folder(pub(super) Vec<u8>);

impl Folder {
    /// The whole path of the item `name` in the folder.
    pub(super) fn path(&self, name: &[u8]) -> Vec<u8> {
        let mut path = self.0.clone();
        if !path.is_empty() && !path.ends_with(b"/") {
            path.push(b'/');
        }
        path.extend_from_slice(name);
        path
    }
}

/// What an item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Folder,
    File,
    /// Something else, such as a device, or a link that leads nowhere.
    Other,
}

/// One item of a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) name: Vec<u8>,
    /// What it is, or for a link that was followed, what that leads to.
    pub(super) kind: Kind,
    pub(super) link: bool,
    /// Whether it is a file the host marks as read-only. SFTP has no such mark.
    pub(super) read_only: bool,
    /// A file's size in bytes, when the host told it.
    pub(super) size: Option<u64>,
    /// When it last changed, in Unix seconds, when the host told it.
    pub(super) modified: Option<i64>,
}

impl Entry {
    /// Whether it is itself a folder, and no link to one.
    pub(super) fn is_folder(&self) -> bool {
        self.kind == Kind::Folder && !self.link
    }
}

/// Why the host did not do what it was asked to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Problem {
    Missing,
    NotPermitted,
    Exists,
    InUse,
    Full,
    NotAFolder,
    NotAFile,
    /// The item, or a link on the way to it, is outside the share's top folder.
    Outside,
    /// The file became shorter while it was read.
    Shorter,
    /// The user stopped the deletion.
    Stopped,
    /// The connection to the host is gone, for the reason given.
    Lost(String),
    /// Anything else, in the host's words.
    Other(String),
}

impl Problem {
    /// The sentence the page shows.
    pub(super) fn shown(&self) -> String {
        match self {
            Problem::Missing => "It is no longer there.".to_owned(),
            Problem::NotPermitted => "Your account on the host has no right to do this.".to_owned(),
            Problem::Exists => "An item with this name exists already.".to_owned(),
            Problem::InUse => "Another program has it open.".to_owned(),
            Problem::Full => "The host has no space left.".to_owned(),
            Problem::NotAFolder => "It is not a folder.".to_owned(),
            Problem::NotAFile => "It is not a file.".to_owned(),
            Problem::Outside => "It is a link to a place outside this share.".to_owned(),
            Problem::Shorter => "It became shorter while it was read.".to_owned(),
            Problem::Stopped => "You stopped it.".to_owned(),
            Problem::Lost(_) => "The connection to the host ended.".to_owned(),
            Problem::Other(why) => sentence(&format!("the host refused it: {why}")),
        }
    }
}

/// The end of a sign-in at a host that has no share, or whose share has no
/// folder, with the name the panel has for it.
pub(super) fn missing(what: &str, name: &str) -> End {
    End::Own {
        shown: format!("The {what} {name} does not exist on the host."),
        recorded: format!("the {what} {name} does not exist on the host"),
    }
}

/// How far the deletion of an item with everything in it is.
#[derive(Debug, Default)]
pub(super) struct Deletion {
    gone: AtomicU64,
    stopped: AtomicBool,
}

impl Deletion {
    /// How many items are deleted.
    pub(super) fn gone(&self) -> u64 {
        self.gone.load(Ordering::Relaxed)
    }

    /// Ends the deletion before its next item.
    pub(super) fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }

    /// Does `removal`, of one item, unless the deletion is stopped.
    async fn step(
        &self,
        removal: impl Future<Output = Result<(), Problem>>,
    ) -> Result<(), Problem> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(Problem::Stopped);
        }
        removal.await?;
        self.gone.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// The connection to a file share's host, signed in.
pub(super) enum FileHost {
    Sftp(Sftp),
    Smb(Smb),
}

/// Has the host of either protocol do the same thing.
macro_rules! either {
    ($of:ident, $value:expr, $inner:ident => $call:expr) => {
        match $value {
            $of::Sftp($inner) => $call,
            $of::Smb($inner) => $call,
        }
    };
}

impl FileHost {
    /// The folder at `path`, which the host finds in the share's top folder.
    pub(super) async fn folder(&self, path: &ItemPath) -> Result<Folder, Problem> {
        either!(FileHost, self, host => host.folder(path).await)
    }

    /// Begins to list `folder`. A link is listed as what it leads to when
    /// `follow` is true, and as something else otherwise.
    pub(super) async fn list(&self, folder: &Folder, follow: bool) -> Result<Listing, Problem> {
        Ok(match self {
            FileHost::Sftp(host) => Listing::Sftp(host.list(folder, follow).await?),
            FileHost::Smb(host) => Listing::Smb(host.list(folder).await?),
        })
    }

    /// The item `name` of `folder` as it is, a link not followed; none when
    /// there is no such item.
    pub(super) async fn look(
        &self,
        folder: &Folder,
        name: &[u8],
    ) -> Result<Option<Entry>, Problem> {
        either!(FileHost, self, host => host.look(folder, name).await)
    }

    pub(super) async fn make_folder(&self, folder: &Folder, name: &str) -> Result<(), Problem> {
        either!(FileHost, self, host => host.make_folder(folder, name).await)
    }

    /// Gives the item `name` of `folder` the name `new`, which no other item
    /// of the folder may have.
    pub(super) async fn rename(
        &self,
        folder: &Folder,
        name: &[u8],
        new: &str,
    ) -> Result<(), Problem> {
        either!(FileHost, self, host => host.rename(folder, name, new).await)
    }

    /// Opens the file `name` of `folder` to read it.
    pub(super) async fn open(&self, folder: &Folder, name: &[u8]) -> Result<Reading, Problem> {
        Ok(match self {
            FileHost::Sftp(host) => Reading::Sftp(host.open(folder, name).await?),
            FileHost::Smb(host) => Reading::Smb(Box::new(host.open(folder, name).await?)),
        })
    }

    /// Makes the file `name` in `folder`, where no item has that name.
    /// `private` keeps other accounts of the host from reading it, where the
    /// protocol can say so.
    pub(super) async fn create(
        &self,
        folder: &Folder,
        name: &str,
        private: bool,
    ) -> Result<Writing, Problem> {
        Ok(match self {
            FileHost::Sftp(host) => Writing::Sftp(host.create(folder, name, private).await?),
            FileHost::Smb(host) => Writing::Smb(Box::new(host.create(folder, name).await?)),
        })
    }

    /// Checks that the file `name` of `folder` can be written, which leaves it
    /// as it is.
    pub(super) async fn check_file(&self, folder: &Folder, name: &[u8]) -> Result<(), Problem> {
        either!(FileHost, self, host => host.check_file(folder, name).await)
    }

    /// Opens the file `name` of `folder` to write it anew. It stays the same
    /// file, with its owner and permissions.
    async fn rewrite(&self, folder: &Folder, name: &[u8]) -> Result<Writing, Problem> {
        Ok(match self {
            FileHost::Sftp(host) => Writing::Sftp(host.rewrite(folder, name).await?),
            FileHost::Smb(host) => Writing::Smb(Box::new(host.rewrite(folder, name).await?)),
        })
    }

    /// Deletes the item `name` of `folder` that is no folder, also one marked
    /// as read-only; of a link, the link alone.
    pub(super) async fn remove(
        &self,
        folder: &Folder,
        name: &[u8],
        link: bool,
    ) -> Result<(), Problem> {
        match self {
            FileHost::Sftp(host) => host.remove(folder, name).await,
            FileHost::Smb(host) => host.remove(folder, name, link).await,
        }
    }

    /// Deletes the empty folder `name` of `folder`.
    async fn remove_folder(&self, folder: &Folder, name: &[u8]) -> Result<(), Problem> {
        either!(FileHost, self, host => host.remove_folder(folder, name).await)
    }

    /// Deletes the item `name` of `folder`, a folder with everything in it;
    /// whether it was one. Links are deleted and not followed.
    pub(super) async fn delete(
        &self,
        folder: &Folder,
        name: &[u8],
        deletion: &Deletion,
    ) -> Result<bool, Problem> {
        if !self.is_left_as_folder(folder, name, deletion).await? {
            return Ok(false);
        }
        // Each folder on the way down as its parent and its name in there.
        let mut way = vec![(folder.clone(), name.to_vec())];
        while let Some((parent, name)) = way.last().cloned() {
            let inside = Folder(parent.path(&name));
            match self.empty_folder(&inside, deletion).await? {
                Some(next) => {
                    if self.is_left_as_folder(&inside, &next, deletion).await? {
                        way.push((inside, next));
                    }
                }
                None => {
                    deletion.step(self.remove_folder(&parent, &name)).await?;
                    way.pop();
                }
            }
        }
        Ok(true)
    }

    /// Deletes the item `name` of `folder` unless it is itself a folder;
    /// whether it is one. A listing over SMB may have a link to a folder as
    /// that folder, so each is looked at itself before anything in it goes.
    async fn is_left_as_folder(
        &self,
        folder: &Folder,
        name: &[u8],
        deletion: &Deletion,
    ) -> Result<bool, Problem> {
        let Some(entry) = self.look(folder, name).await? else {
            return Err(Problem::Missing);
        };
        if entry.is_folder() {
            return Ok(true);
        }
        self.remove_listed(folder, entry, deletion).await?;
        Ok(false)
    }

    /// Deletes `entry` of `folder`, which is no folder, as a step of
    /// `deletion`.
    async fn remove_listed(
        &self,
        folder: &Folder,
        entry: Entry,
        deletion: &Deletion,
    ) -> Result<(), Problem> {
        deletion
            .step(self.remove(folder, &entry.name, entry.link))
            .await
    }

    /// Deletes items of `folder` that are no folders until it is empty, or
    /// until it finds a folder in it, whose name it returns. Only one part of
    /// a listing is in memory at a time.
    async fn empty_folder(
        &self,
        folder: &Folder,
        deletion: &Deletion,
    ) -> Result<Option<Vec<u8>>, Problem> {
        loop {
            let mut listing = self.list(folder, false).await?;
            let Some(entries) = listing.next().await? else {
                return Ok(None);
            };
            listing.close().await?;
            let (mut folders, others): (Vec<Entry>, Vec<Entry>) =
                entries.into_iter().partition(Entry::is_folder);
            let removals = others
                .into_iter()
                .map(|entry| self.remove_listed(folder, entry, deletion));
            // Every removal that began is waited for and counted, also when
            // one of them fails.
            let removed: Vec<Result<(), Problem>> = stream::iter(removals)
                .buffered(REMOVALS_AT_ONCE)
                .collect()
                .await;
            removed.into_iter().collect::<Result<(), Problem>>()?;
            if let Some(inside) = folders.pop() {
                return Ok(Some(inside.name));
            }
        }
    }

    /// Copies the content of the file `from` of `folder` into its file `name`:
    /// a `new` one, which no item may have the name of, or in place of the
    /// content of the one there, which keeps its owner and permissions.
    pub(super) async fn copy_into(
        &self,
        folder: &Folder,
        from: &str,
        name: &str,
        new: bool,
    ) -> Result<(), NotCopied> {
        let from = self
            .open(folder, from.as_bytes())
            .await
            .map_err(NotCopied::Unchanged)?;
        let into = match new {
            true => self.create(folder, name, false).await,
            false => self.rewrite(folder, name.as_bytes()).await,
        };
        let Err(problem) = copy(from, into.map_err(NotCopied::Unchanged)?).await else {
            return Ok(());
        };
        if new && self.remove(folder, name.as_bytes(), false).await.is_ok() {
            return Err(NotCopied::Unchanged(problem));
        }
        Err(NotCopied::Incomplete(problem))
    }

    /// Checks that the host still responds, which also keeps the host from
    /// closing the connection as an idle one. An SSH session has checks of its
    /// own for both.
    pub(super) async fn check(&self) -> Result<(), Problem> {
        match self {
            FileHost::Sftp(_checked) => Ok(()),
            FileHost::Smb(host) => host.check().await,
        }
    }

    /// Ends the session with the host.
    pub(super) async fn leave(self) {
        either!(FileHost, self, host => host.leave().await)
    }
}

/// Why a file has not got the new content, and what that did to it.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NotCopied {
    /// The file is as it was, or was not made.
    Unchanged(Problem),
    /// The file has only a part of the new content.
    Incomplete(Problem),
}

/// Writes the whole content of `from` into `into` and closes it, also when
/// that breaks off.
async fn copy(from: Reading, mut into: Writing) -> Result<(), Problem> {
    let end = from.size();
    let mut parts = contents(Arc::new(from), 0, end);
    let written = async {
        while let Some(part) = parts.next().await {
            into.write(&part?).await?;
        }
        Ok(())
    };
    match written.await {
        Ok(()) => into.finish().await,
        Err(problem) => {
            into.abandon().await;
            Err(problem)
        }
    }
}

/// A folder being listed.
pub(super) enum Listing {
    Sftp(SftpListing),
    Smb(SmbListing),
}

impl Listing {
    /// The next part of the listing, with one item or more, in the host's
    /// order; none at its end.
    pub(super) async fn next(&mut self) -> Result<Option<Vec<Entry>>, Problem> {
        either!(Listing, self, listing => listing.next().await)
    }

    /// Ends the listing before its end.
    async fn close(self) -> Result<(), Problem> {
        either!(Listing, self, listing => listing.close().await)
    }
}

/// A file opened to read it.
pub(super) enum Reading {
    Sftp(SftpReading),
    Smb(Box<SmbReading>),
}

impl Reading {
    /// The file's size in bytes when it was opened.
    pub(super) fn size(&self) -> u64 {
        either!(Reading, self, file => file.size())
    }

    /// When it last changed, in Unix seconds, when the host told it.
    pub(super) fn modified(&self) -> Option<i64> {
        either!(Reading, self, file => file.modified())
    }

    /// How many bytes to read from it at a time.
    fn part(&self) -> u64 {
        either!(Reading, self, file => file.part())
    }

    /// The `len` bytes at `offset`, which are within its size.
    async fn read_at(&self, offset: u64, len: u64) -> Result<Vec<u8>, Problem> {
        either!(Reading, self, file => file.read_at(offset, len).await)
    }
}

/// The bytes of `file` from `start` up to `end`, in order and in parts, a few
/// of which are read at once.
pub(super) fn contents(
    file: Arc<Reading>,
    start: u64,
    end: u64,
) -> impl Stream<Item = Result<Vec<u8>, Problem>> + Send + Unpin {
    let part = file.part();
    let starts = std::iter::successors(Some(start), move |at| at.checked_add(part))
        .take_while(move |at| *at < end);
    let parts = stream::iter(starts).map(move |at| {
        let file = Arc::clone(&file);
        async move { file.read_at(at, part.min(end - at)).await }
    });
    Box::pin(parts.buffered(PARTS_AT_ONCE))
}

/// A file being written from its start.
pub(super) enum Writing {
    Sftp(SftpWriting),
    Smb(Box<SmbWriting>),
}

impl Writing {
    /// Writes `data` after what is written already. Returns once the host has
    /// room for more, not once it has written it.
    pub(super) async fn write(&mut self, data: &[u8]) -> Result<(), Problem> {
        either!(Writing, self, file => file.write(data).await)
    }

    /// Closes the file once the host has written all of it.
    pub(super) async fn finish(self) -> Result<(), Problem> {
        either!(Writing, self, file => file.finish().await)
    }

    /// Closes the file as it is; what it has so far stays.
    pub(super) async fn abandon(self) {
        either!(Writing, self, file => file.abandon().await)
    }
}

#[cfg(test)]
mod tests {
    use russh_sftp::protocol::StatusCode;

    use super::super::file_host_sftp::test_server::{CHANGED, Disk, Node, file, share};
    use super::super::ssh_sign_in::test_host::block_on;
    use super::*;

    const SMB: Over = Over::Smb {
        share: String::new(),
        encrypt: true,
    };

    #[test]
    fn an_item_is_named_by_listed_names_alone() {
        let named = |names: &[&[u8]]| {
            let keys: Vec<String> = names.iter().map(|name| key(name)).collect();
            keys.join(".")
        };
        let path = ItemPath::read(&named(&[b"plans", "Zürich.pdf".as_bytes()]), &SMB).unwrap();
        assert_eq!(path.shown(), "/plans/Zürich.pdf");
        assert_eq!(path.names().len(), 2);
        let (folder, name) = path.split().unwrap();
        assert_eq!(
            (folder.shown().as_str(), &name[..]),
            ("/plans", "Zürich.pdf".as_bytes())
        );
        assert_eq!(folder.item(&name), path);
        let top = ItemPath::read("", &Over::Sftp).unwrap();
        assert_eq!((top.shown().as_str(), top.split()), ("/", None));

        for name in [&b"."[..], b"..", b"", b"a/b", b"../etc"] {
            for over in [&SMB, &Over::Sftp] {
                assert!(
                    ItemPath::read(&named(&[b"a", name]), over).is_err(),
                    "{name:?}"
                );
            }
        }
        assert!(ItemPath::read(&named(&[b"a\0b"]), &Over::Sftp).is_err());
        assert!(ItemPath::read(&named(&[b"a\xbf"]), &SMB).is_err());
        let raw = ItemPath::read(&named(&[b"a\xbf"]), &Over::Sftp).unwrap();
        assert_eq!(raw.names(), [b"a\xbf"]);
        for text in [".", "YQ..Yg", "YQ==", "a b", "YQ/Yg"] {
            assert!(ItemPath::read(text, &Over::Sftp).is_err(), "{text}");
        }
    }

    #[test]
    fn a_folder_s_items_come_after_one_slash() {
        for (folder, path) in [
            ("", "a"),
            ("/", "/a"),
            ("/srv", "/srv/a"),
            ("plans", "plans/a"),
        ] {
            assert_eq!(
                Folder(folder.into()).path(b"a"),
                path.as_bytes(),
                "{folder}"
            );
        }
    }

    /// The share /srv/team at an SFTP server that has `items`, and its top
    /// folder and disk.
    async fn team(items: &[(&str, Node)]) -> (FileHost, Folder, Arc<Disk>) {
        let disk = Disk::with(items);
        let host = FileHost::Sftp(share(&disk, "/srv/team").await.unwrap());
        let top = host.folder(&ItemPath::default()).await.unwrap();
        (host, top, disk)
    }

    fn at(names: &[&str]) -> ItemPath {
        ItemPath(names.iter().map(|name| name.as_bytes().to_vec()).collect())
    }

    #[test]
    fn a_link_opens_what_it_leads_to_in_the_share_alone() {
        block_on(async {
            let (host, top, disk) = team(&[
                ("/srv/team/plans/a.txt", file("plan")),
                ("/srv/team/b.txt", file("b")),
                ("/srv/team/gone", Node::Link("/srv/team/none")),
                ("/srv/team/out", Node::Link("/etc")),
                ("/srv/team/passwords", Node::Link("/etc/passwd")),
                ("/srv/team/pipe", Node::Pipe),
                ("/srv/team/to-plans", Node::Link("/srv/team/plans")),
                ("/etc/passwd", file("root:x:0:0")),
            ])
            .await;
            let mut listing = host.list(&top, true).await.unwrap();
            let mut found = Vec::new();
            while let Some(part) = listing.next().await.unwrap() {
                for entry in part {
                    let name = String::from_utf8(entry.name).unwrap();
                    found.push((name, entry.kind, entry.link, entry.size));
                }
            }
            let listed = [
                ("b.txt", Kind::File, false, Some(1)),
                ("gone", Kind::Other, true, None),
                ("out", Kind::Folder, true, None),
                ("passwords", Kind::File, true, Some(10)),
                ("pipe", Kind::Other, false, None),
                ("plans", Kind::Folder, false, None),
                ("to-plans", Kind::Folder, true, None),
            ]
            .map(|(name, kind, link, size)| (name.to_owned(), kind, link, size));
            assert_eq!(found, listed);

            let plans = host.folder(&at(&["to-plans"])).await;
            assert_eq!(plans, Ok(Folder(b"/srv/team/plans".to_vec())));
            for (names, problem) in [
                (&["out"][..], Problem::Outside),
                (&["none", "inside"], Problem::Missing),
            ] {
                assert_eq!(host.folder(&at(names)).await, Err(problem), "{names:?}");
            }
            for (name, problem) in [
                ("passwords", Problem::Outside),
                ("pipe", Problem::NotAFile),
                ("plans", Problem::NotAFile),
                ("gone", Problem::Missing),
                ("none", Problem::Missing),
            ] {
                let opened = host.open(&top, name.as_bytes()).await;
                assert_eq!(opened.err(), Some(problem), "{name}");
            }
            assert!(disk.all_closed().await);
        });
    }

    #[test]
    fn a_name_that_is_taken_stays_with_its_item() {
        block_on(async {
            let (host, top, disk) = team(&[
                ("/srv/team/a.txt", file("a")),
                ("/srv/team/b.txt", file("b")),
                ("/srv/team/plans", Node::Folder),
                ("/srv/team/x", file("small")),
                ("/srv/team/X", file("large")),
            ])
            .await;
            let taken = Err(Problem::Exists);
            for (name, new) in [("a.txt", "b.txt"), ("a.txt", "plans"), ("x", "X")] {
                assert_eq!(
                    host.rename(&top, name.as_bytes(), new).await,
                    taken,
                    "{new}"
                );
            }
            assert_eq!(host.make_folder(&top, "plans").await, taken);
            assert_eq!(host.make_folder(&top, "b.txt").await, taken);
            let made = host.create(&top, "b.txt", false).await;
            assert_eq!(made.err(), Some(Problem::Exists));
            assert_eq!(disk.at("/srv/team/b.txt"), Some(file("b")));
            assert_eq!(disk.at("/srv/team/X"), Some(file("large")));

            assert_eq!(host.rename(&top, b"a.txt", "A.txt").await, Ok(()));
            assert_eq!(host.rename(&top, b"A.txt", "A.txt").await, Ok(()));
            assert_eq!(disk.at("/srv/team/A.txt"), Some(file("a")));
            assert_eq!(host.make_folder(&top, "new").await, Ok(()));
            assert_eq!(disk.at("/srv/team/new"), Some(Node::Folder));
            let gone = host.rename(&top, b"a.txt", "c.txt").await;
            assert_eq!(gone, Err(Problem::Missing));
            assert!(disk.all_closed().await);
        });
    }

    #[test]
    fn a_folder_is_deleted_with_everything_in_it_and_no_link_is_followed() {
        block_on(async {
            let (host, top, disk) = team(&[
                ("/srv/team/old/2024/deep/a.txt", file("a")),
                ("/srv/team/old/2024/b.txt", file("b")),
                ("/srv/team/old/2024/c.txt", file("c")),
                ("/srv/team/old/2025", Node::Folder),
                ("/srv/team/old/d.txt", file("d")),
                ("/srv/team/old/etc", Node::Link("/etc")),
                ("/srv/team/old/new", Node::Link("/srv/team/new")),
                ("/srv/team/old/pipe", Node::Pipe),
                ("/srv/team/new/e.txt", file("e")),
                ("/srv/team/older", file("older")),
                ("/srv/team/to-new", Node::Link("/srv/team/new")),
                ("/etc/passwd", file("root:x:0:0")),
            ])
            .await;
            let inside = disk.inside("/srv/team/old").len() as u64;
            let deletion = Deletion::default();
            assert_eq!(host.delete(&top, b"old", &deletion).await, Ok(true));
            assert_eq!(deletion.gone(), inside + 1);
            assert_eq!(
                disk.inside("/srv/team"),
                ["new", "new/e.txt", "older", "to-new"].map(|name| format!("/srv/team/{name}"))
            );
            assert_eq!(disk.at("/etc/passwd"), Some(file("root:x:0:0")));

            let link = Deletion::default();
            assert_eq!(host.delete(&top, b"to-new", &link).await, Ok(false));
            assert_eq!(link.gone(), 1);
            assert_eq!(disk.at("/srv/team/new/e.txt"), Some(file("e")));
            let missing = host.delete(&top, b"old", &Deletion::default()).await;
            assert_eq!(missing, Err(Problem::Missing));
            assert!(disk.all_closed().await);
        });
    }

    #[test]
    fn a_stopped_deletion_leaves_the_items_it_has_not_come_to() {
        block_on(async {
            let paths: Vec<String> = (0..200)
                .map(|number| format!("/srv/team/old/{number:03}.txt"))
                .collect();
            let items: Vec<(&str, Node)> = paths
                .iter()
                .map(|path| (path.as_str(), file("old")))
                .collect();
            let (host, top, disk) = team(&items).await;
            let deletion = Deletion::default();
            let deleted = {
                let mut deleting = std::pin::pin!(host.delete(&top, b"old", &deletion));
                loop {
                    tokio::select! {
                        deleted = &mut deleting => break deleted,
                        () = tokio::task::yield_now() => {
                            if deletion.gone() >= 10 {
                                deletion.stop();
                            }
                        }
                    }
                }
            };
            assert_eq!(deleted, Err(Problem::Stopped));
            let left = disk.inside("/srv/team/old").len() as u64;
            assert_eq!(left + deletion.gone(), 200);
            assert!(left > 100, "{left}");

            let stopped = Deletion::default();
            stopped.stop();
            let nothing = host.delete(&top, b"old", &stopped).await;
            assert_eq!((nothing, stopped.gone()), (Err(Problem::Stopped), 0));
        });
    }

    #[test]
    fn a_file_is_written_and_read_whole_and_in_parts() {
        block_on(async {
            let (host, top, disk) = team(&[("/srv/team/old.bin", file("old"))]).await;
            let content: Vec<u8> = (0..30_000_u32).flat_map(u32::to_le_bytes).collect();
            let mut writing = host.create(&top, "new.bin", true).await.unwrap();
            for part in content.chunks(50_000) {
                writing.write(part).await.unwrap();
            }
            writing.finish().await.unwrap();
            let whole = Some(Node::File(content.clone()));
            assert_eq!(disk.at("/srv/team/new.bin"), whole);

            let reading = Arc::new(host.open(&top, b"new.bin").await.unwrap());
            assert_eq!(reading.size(), 120_000);
            assert_eq!(reading.modified(), Some(i64::from(CHANGED)));
            for (start, end) in [(0, 120_000), (1, 119_999), (70_000, 70_001), (9, 9)] {
                let parts = contents(Arc::clone(&reading), start, end);
                let parts: Vec<Result<Vec<u8>, Problem>> = parts.collect().await;
                let read: Vec<u8> = parts.into_iter().flat_map(Result::unwrap).collect();
                let (from, to) = (start.try_into().unwrap(), end.try_into().unwrap());
                assert!(read == content[from..to], "{start} to {end}");
            }

            for (name, new) in [("old.bin", false), ("third.bin", true)] {
                let copied = host.copy_into(&top, "new.bin", name, new).await;
                assert_eq!(copied, Ok(()), "{name}");
                assert_eq!(disk.at(&format!("/srv/team/{name}")), whole, "{name}");
            }

            disk.put("/srv/team/new.bin", file("short"));
            let parts: Vec<Result<Vec<u8>, Problem>> =
                contents(reading, 0, 120_000).collect().await;
            assert!(parts.contains(&Err(Problem::Shorter)));
            assert!(disk.all_closed().await);
        });
    }

    #[test]
    fn a_copy_that_breaks_off_says_what_it_did_to_the_file() {
        block_on(async {
            let (host, top, disk) = team(&[
                ("/srv/team/new.txt", file("new content")),
                ("/srv/team/old.txt", file("old")),
                ("/srv/team/plans", Node::Folder),
            ])
            .await;
            for (from, name, new, problem) in [
                ("none.txt", "old.txt", false, Problem::Missing),
                ("new.txt", "plans", false, Problem::NotAFile),
                ("new.txt", "old.txt", true, Problem::Exists),
            ] {
                let copied = host.copy_into(&top, from, name, new).await;
                assert_eq!(copied, Err(NotCopied::Unchanged(problem)), "{name}");
            }
            assert_eq!(disk.at("/srv/team/old.txt"), Some(file("old")));

            disk.set_room(5);
            let refused = || Problem::Other("Failure".to_owned());
            let made = host.copy_into(&top, "new.txt", "third.txt", true).await;
            assert_eq!(made, Err(NotCopied::Unchanged(refused())));
            assert_eq!(disk.at("/srv/team/third.txt"), None);
            disk.refuse("remove", StatusCode::PermissionDenied);
            for (name, new) in [("old.txt", false), ("third.txt", true)] {
                let full = host.copy_into(&top, "new.txt", name, new).await;
                assert_eq!(full, Err(NotCopied::Incomplete(refused())), "{name}");
                let path = format!("/srv/team/{name}");
                assert_eq!(disk.at(&path), Some(file("")), "{name}");
            }
            assert_eq!(disk.at("/srv/team/new.txt"), Some(file("new content")));
            assert!(disk.all_closed().await);
        });
    }

    #[test]
    fn a_problem_is_a_plain_sentence() {
        assert_eq!(
            Problem::Other("Failure".to_owned()).shown(),
            "The host refused it: Failure."
        );
        assert_eq!(
            Problem::Lost("early eof".to_owned()).shown(),
            "The connection to the host ended."
        );
    }
}
