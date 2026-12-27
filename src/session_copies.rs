//! The VPN sessions the servers of a cluster save, copied to each other, so
//! that a user whose server stops goes on at another one without a new
//! sign-in. ocserv saves its sessions as files in its session-dir. For a
//! cookie it does not know it looks in the directories under its
//! session-peer-dir, one for each other server. Every beat this server
//! requests from each other one what changed in its session-dir since the
//! last time, and puts that into the server's directory here. The files are
//! ocserv's own: only their names are judged here, and ocserv decides which
//! session still counts.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{BASE64, HEXLOWER};

use crate::files;
use crate::peer::{self, Reply, Seen, SessionFile, Sessions};
use crate::secret;

/// The option of ocserv.conf that names the directory it saves sessions in.
pub const OWN_OPTION: &str = "session-dir";

/// The option that names the directory of the other servers' copies.
pub const PEER_OPTION: &str = "session-peer-dir";

/// The directory of saved sessions, in the directory of the configuration.
pub const OWN_DIR: &str = "sessions";

/// The directory of the other servers' copies, in the panel's own.
pub const PEER_DIR: &str = "peer-sessions";

/// The file that ocserv writes while clients are connected, so that its
/// time is when the server last ran.
const ALIVE: &str = "alive";

/// The ending of the mark that a session has ended.
const MARK: &str = ".ended";

/// The ending of a file on its way to replacing another.
const PASSING: &str = ".new";

/// The length of a session's name, a SHA-256 digest in hex.
const NAME: usize = 64;

/// The most bytes ocserv reads of a saved session.
const MAX_FILE: u64 = 64 * 1024;

/// The bytes of names and files after which a reply ends; the rest comes
/// with the next beats.
const BATCH: usize = 1024 * 1024;

/// The number of removals the list remembers. A server that has seen none
/// of those it remembers gets everything again.
const REMOVALS: usize = 4096;

/// How long the copy of a server that sends nothing stays, in seconds.
const SILENT: u64 = 24 * 3600;

/// The longest wait before a server that closes the connection without a
/// reply gets the request again, in seconds.
const LONGEST_WAIT: u64 = 600;

/// What a file of ocserv's is, in the order changes are sent in: that a
/// session has ended comes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// The mark that a session has ended.
    Mark,
    Session,
    /// Which session keeps an address.
    Address,
}

/// What the file `name` is; none for a name ocserv gives no finished file.
fn part_of(name: &str) -> Option<Part> {
    let (part, hex, length) = if let Some(session) = name.strip_suffix(MARK) {
        (Part::Mark, session, NAME)
    } else if let Some(address) = name.strip_prefix("ip4-") {
        (Part::Address, address, 2 * 4)
    } else if let Some(address) = name.strip_prefix("ip6-") {
        (Part::Address, address, 2 * 16)
    } else {
        (Part::Session, name, NAME)
    };
    let is_hex = hex
        .bytes()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    (is_hex && hex.len() == length).then_some(part)
}

/// What tells a file from the one it replaced. ocserv never writes into a
/// file that exists: it writes a new one and renames it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    modified: SystemTime,
    size: u64,
    inode: u64,
}

impl Stamp {
    fn of(metadata: &fs::Metadata) -> io::Result<Stamp> {
        Ok(Stamp {
            modified: metadata.modified()?,
            size: metadata.len(),
            inode: inode_of(metadata),
        })
    }
}

#[cfg(unix)]
fn inode_of(metadata: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(metadata)
}

#[cfg(not(unix))]
fn inode_of(_metadata: &fs::Metadata) -> u64 {
    0
}

/// A file as the last look found it, and the number of its last change.
#[derive(Debug)]
struct Found {
    stamp: Stamp,
    number: u64,
}

/// The list of what this server saves, with every change numbered, from
/// which the other servers get what they have not seen.
#[derive(Debug)]
pub struct Saved {
    /// The list's name, another one each time the helper starts.
    start: String,
    /// The number of the last change.
    number: u64,
    files: BTreeMap<String, Found>,
    /// The removed files with the numbers of their removals, oldest first.
    gone: VecDeque<(u64, String)>,
    /// The number of the last removal that is no longer in `gone`.
    forgotten: u64,
}

impl Saved {
    pub fn new() -> Result<Saved, String> {
        Ok(Saved {
            start: HEXLOWER.encode(&secret::random_bytes::<8>()?),
            number: 0,
            files: BTreeMap::new(),
            gone: VecDeque::new(),
            forgotten: 0,
        })
    }

    /// What changed in `dir`, which is none while nothing is saved, since
    /// `seen`: everything for a server that has seen nothing of this list.
    pub fn since(&mut self, dir: Option<&Path>, seen: &Seen, now: u64) -> Result<Sessions, String> {
        self.look(match dir {
            Some(dir) => files_in(dir)?,
            None => BTreeMap::new(),
        });
        let known =
            seen.start == self.start && (self.forgotten..=self.number).contains(&seen.number);
        let from = match known {
            true => seen.number,
            false => 0,
        };
        let mut waiting: Vec<(u64, &str)> = self
            .files
            .iter()
            .filter(|(_name, found)| found.number > from)
            .map(|(name, found)| (found.number, name.as_str()))
            .collect();
        waiting.sort_unstable();
        let mut number = from;
        let mut size = 0;
        let mut files = Vec::new();
        let mut more = false;
        for (at, name) in waiting {
            if size >= BATCH {
                more = true;
                break;
            }
            number = at;
            // A file that is gone since the look is a removal in the next.
            let Some(bytes) = dir
                .map(|dir| read_if_there(&dir.join(name)))
                .transpose()?
                .and_then(|read| read)
            else {
                continue;
            };
            size += name.len() + bytes.len();
            files.push(SessionFile {
                name: name.to_owned(),
                bytes: BASE64.encode(&bytes),
            });
        }
        if !more {
            number = self.number;
        }
        let gone = match known {
            true => self
                .gone
                .iter()
                .filter(|(at, name)| *at > from && *at <= number && !self.files.contains_key(name))
                .map(|(_at, name)| name.clone())
                .collect(),
            false => Vec::new(),
        };
        Ok(Sessions {
            start: self.start.clone(),
            number,
            all: !known,
            more,
            files,
            gone,
            alive: match dir {
                Some(dir) => {
                    modified(&dir.join(ALIVE))?.map(|modified| now.saturating_sub(modified))
                }
                None => None,
            },
        })
    }

    /// Numbers what differs between `now`, the files there are, and those of
    /// the last look.
    fn look(&mut self, now: BTreeMap<String, (Part, Stamp)>) {
        let left: Vec<String> = self
            .files
            .keys()
            .filter(|name| !now.contains_key(*name))
            .cloned()
            .collect();
        for name in left {
            self.files.remove(&name);
            self.number += 1;
            self.gone.push_back((self.number, name));
        }
        while self.gone.len() > REMOVALS {
            if let Some((number, _name)) = self.gone.pop_front() {
                self.forgotten = number;
            }
        }
        let mut changed: Vec<(Part, String, Stamp)> = now
            .into_iter()
            .filter(|(name, (_part, stamp))| {
                self.files
                    .get(name)
                    .is_none_or(|found| found.stamp != *stamp)
            })
            .map(|(name, (part, stamp))| (part, name, stamp))
            .collect();
        changed.sort_by_key(|(part, _name, _stamp)| *part);
        for (_part, name, stamp) in changed {
            self.number += 1;
            let number = self.number;
            self.files.insert(name, Found { stamp, number });
        }
    }
}

/// ocserv's files in `dir`; none in a directory that is not there.
fn files_in(dir: &Path) -> Result<BTreeMap<String, (Part, Stamp)>, String> {
    let mut found = BTreeMap::new();
    for name in names_in(dir)? {
        let Some(part) = part_of(&name) else {
            continue;
        };
        let path = dir.join(&name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_FILE => {
                let stamp =
                    Stamp::of(&metadata).map_err(|error| format!("{}: {error}", path.display()))?;
                found.insert(name, (part, stamp));
            }
            Ok(_other) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
    Ok(found)
}

/// The names in `dir` that are text; none in a directory that is not there.
fn names_in(dir: &Path) -> Result<Vec<String>, String> {
    let named = |error: io::Error| format!("{}: {error}", dir.display());
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(named(error)),
    };
    let mut names = Vec::new();
    for entry in entries {
        if let Some(name) = entry.map_err(named)?.file_name().to_str() {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn read_if_there(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// When the file at `path` was last written, in seconds since the Unix
/// epoch; none when it is not there.
fn modified(path: &Path) -> Result<Option<u64>, String> {
    let named = |error: &dyn std::fmt::Display| format!("{}: {error}", path.display());
    match fs::symlink_metadata(path).and_then(|metadata| metadata.modified()) {
        Ok(modified) => modified
            .duration_since(UNIX_EPOCH)
            .map(|since| Some(since.as_secs()))
            .map_err(|error| named(&error)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(named(&error)),
    }
}

/// Removes the file at `path`, which may be gone already.
fn remove(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Whether `name` is of a file that a copy has: one of ocserv's, or one on
/// its way to replacing one.
fn is_copied(name: &str) -> bool {
    name == ALIVE
        || part_of(name).is_some()
        || name
            .strip_suffix(PASSING)
            .is_some_and(|name| part_of(name).is_some())
}

/// Removes the copy in `dir`, and `dir` with it unless something else is in
/// it.
fn clear(dir: &Path) -> Result<(), String> {
    for name in names_in(dir)?.iter().filter(|name| is_copied(name)) {
        remove(&dir.join(name))?;
    }
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(format!("{}: {error}", dir.display())),
    }
}

/// Removes every copy under `dir` but those of the servers in `names`.
pub fn clear_others(dir: &Path, names: &[&str]) -> Result<(), String> {
    for name in names_in(dir)? {
        let path = dir.join(&name);
        if !names.contains(&name.as_str()) && path.is_dir() {
            clear(&path)?;
        }
    }
    Ok(())
}

/// The copy of one other server's sessions.
#[derive(Debug, Default)]
struct Copied {
    seen: Seen,
    /// The names of the copy's files.
    names: BTreeSet<String>,
    /// While a list that is new here comes in parts, the files from before
    /// that no part has had yet. The last part removes them.
    before: Option<BTreeSet<String>>,
}

impl Copied {
    /// Brings the copy in `dir` to where `sessions` is, and returns the
    /// number of sessions in it. After an error the next request is for
    /// everything.
    fn take(&mut self, dir: &Path, sessions: Sessions, now: u64) -> Result<usize, String> {
        self.seen = Seen::default();
        files::create_private_dir(dir)?;
        if sessions.all {
            self.names = names_in(dir)?
                .into_iter()
                .filter(|name| name != ALIVE && is_copied(name))
                .collect();
            self.before = Some(self.names.clone());
        }
        for file in &sessions.files {
            let name = file.name.as_str();
            checked(name)?;
            let bytes = BASE64
                .decode(file.bytes.as_bytes())
                .map_err(|error| format!("{name}: the bytes are not base64: {error}"))?;
            files::replace_unsynced(
                &dir.join(name),
                &dir.join(format!("{name}{PASSING}")),
                &bytes,
            )?;
            self.names.insert(name.to_owned());
            if let Some(before) = &mut self.before {
                before.remove(name);
            }
        }
        for name in &sessions.gone {
            checked(name)?;
            self.drop_file(dir, name)?;
        }
        if !sessions.more
            && let Some(before) = self.before.take()
        {
            for name in &before {
                self.drop_file(dir, name)?;
            }
        }
        let alive = dir.join(ALIVE);
        match sessions.alive {
            Some(age) => files::touch_private(&alive, now.saturating_sub(age))?,
            None => remove(&alive)?,
        }
        self.seen = Seen {
            start: sessions.start,
            number: sessions.number,
        };
        Ok(self
            .names
            .iter()
            .filter(|name| part_of(name) == Some(Part::Session))
            .count())
    }

    fn drop_file(&mut self, dir: &Path, name: &str) -> Result<(), String> {
        self.names.remove(name);
        remove(&dir.join(name))
    }
}

/// Refuses a name that is not one of ocserv's, so that no file goes
/// anywhere else.
fn checked(name: &str) -> Result<(), String> {
    match part_of(name) {
        Some(_part) => Ok(()),
        None => Err(format!(
            "a file that is none of a saved session came: {name:?}"
        )),
    }
}

/// One other server of the cluster.
#[derive(Debug)]
struct Server {
    copied: Copied,
    /// When it last sent its changes, or when the first request went to it.
    heard: u64,
    /// When the next request goes to it, and how long after the one before.
    /// The wait grows while the server closes the connection without a
    /// reply, as one on an older version does.
    due: u64,
    wait: u64,
    /// How the last request went; none before the first.
    outcome: Option<CopyOutcome>,
}

/// The number of sessions in a server's copy, or why the copy could not be
/// brought up to date.
pub type CopyOutcome = Result<usize, String>;

/// The copies of every other server's sessions.
#[derive(Debug, Default)]
pub struct Copies {
    servers: BTreeMap<String, Server>,
}

impl Copies {
    /// The servers in `names`, those of the cluster, to send a request at
    /// `now`, each with what this server has seen of its list.
    pub fn due(&mut self, names: &[&str], now: u64) -> Vec<(String, Seen)> {
        self.servers
            .retain(|name, _server| names.contains(&name.as_str()));
        let mut due = Vec::new();
        for name in names {
            let server = self
                .servers
                .entry((*name).to_owned())
                .or_insert_with(|| Server {
                    copied: Copied::default(),
                    heard: now,
                    due: now,
                    wait: 0,
                    outcome: None,
                });
            if now.saturating_sub(server.heard) >= SILENT {
                server.copied = Copied::default();
            }
            if server.due <= now {
                due.push(((*name).to_owned(), server.copied.seen.clone()));
            }
        }
        due
    }

    /// Removes from `dir` the copies of the servers that are not in the
    /// cluster any more and of those that have sent nothing for a day.
    pub fn tidy(&self, dir: &Path, now: u64) -> Result<(), String> {
        let kept: Vec<&str> = self
            .servers
            .iter()
            .filter(|(_name, server)| now.saturating_sub(server.heard) < SILENT)
            .map(|(name, _server)| name.as_str())
            .collect();
        clear_others(dir, &kept)
    }

    /// Takes what the server `name` replied at `now` into its copy in `dir`,
    /// with requests a beat of `beat` seconds apart. Returns what changed
    /// about it when that is news: the reason a copy failed, or that it
    /// works again after a failure.
    pub fn take(
        &mut self,
        dir: &Path,
        name: &str,
        reply: Result<Reply, String>,
        beat: u64,
        now: u64,
    ) -> Option<Result<(), String>> {
        let server = self.servers.get_mut(name)?;
        let silent = matches!(&reply, Err(problem) if problem.ends_with(peer::SENT_NOTHING));
        server.wait = match silent {
            true => (server.wait * 2).clamp(beat, LONGEST_WAIT),
            false => 0,
        };
        server.due = now + server.wait;
        let outcome = match reply {
            Ok(Reply::Sessions(sessions)) => server.copied.take(&dir.join(name), *sessions, now),
            Ok(Reply::Refused { reason }) => Err(reason),
            Ok(_other) => Err(format!("{name} sent a reply to another request")),
            Err(_problem) if silent => Err(format!(
                "{name} closed the connection without a reply, as a server on a version before \
                 1.3.0 does; upgrade {name}"
            )),
            Err(problem) => Err(problem),
        };
        if outcome.is_ok() {
            server.heard = now;
        }
        let news = match (&server.outcome, &outcome) {
            (Some(Err(before)), Err(problem)) if before == problem => None,
            (_, Err(problem)) => Some(Err(problem.clone())),
            (Some(Err(_before)), Ok(_sessions)) => Some(Ok(())),
            (None | Some(Ok(_)), Ok(_sessions)) => None,
        };
        server.outcome = Some(outcome);
        news
    }

    /// How the last request to each server went, by name.
    pub fn outcomes(&self) -> BTreeMap<String, CopyOutcome> {
        self.servers
            .iter()
            .filter_map(|(name, server)| Some((name.clone(), server.outcome.clone()?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    const NOW: u64 = 1_800_000_000;

    fn name(digit: char) -> String {
        digit.to_string().repeat(NAME)
    }

    fn mark(digit: char) -> String {
        format!("{}{MARK}", name(digit))
    }

    /// Writes a file as ocserv does: a new one that replaces the one before.
    fn write(dir: &Path, name: &str, bytes: &[u8]) {
        let passing = dir.join(format!("{name}{PASSING}"));
        fs::write(&passing, bytes).unwrap();
        fs::rename(passing, dir.join(name)).unwrap();
    }

    /// The files of `dir` with what is in them, `alive` left out.
    fn contents(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        names_in(dir)
            .unwrap()
            .into_iter()
            .filter(|name| name != ALIVE)
            .map(|name| {
                let bytes = fs::read(dir.join(&name)).unwrap();
                (name, bytes)
            })
            .collect()
    }

    /// One server that saves sessions in `own` and another that copies them
    /// into `peers`.
    struct Pair {
        own: TestDir,
        peers: TestDir,
        saved: Saved,
        copies: Copies,
    }

    impl Pair {
        fn new() -> Pair {
            Pair {
                own: TestDir::new(),
                peers: TestDir::new(),
                saved: Saved::new().unwrap(),
                copies: Copies::default(),
            }
        }

        fn copy(&self) -> std::path::PathBuf {
            self.peers.path().join("alpha")
        }

        /// One beat at `now`: what the second server gets from the first,
        /// and the number of sessions in its copy after it.
        fn beat(&mut self, now: u64) -> (Sessions, usize) {
            let due = self.copies.due(&["alpha"], now);
            self.copies.tidy(self.peers.path(), now).unwrap();
            let [(name, seen)] = &due[..] else {
                panic!("one request is due: {due:?}");
            };
            let sessions = self.saved.since(Some(self.own.path()), seen, now).unwrap();
            let reply = Ok(Reply::Sessions(Box::new(sessions.clone())));
            let news = self.copies.take(self.peers.path(), name, reply, 3, now);
            assert_eq!(news, None);
            let outcomes = self.copies.outcomes();
            (sessions, outcomes["alpha"].clone().unwrap())
        }

        /// The first copy at `now` after a failure, which is news.
        fn works_again(&mut self, now: u64) {
            let everything = Seen::default();
            let sessions = self
                .saved
                .since(Some(self.own.path()), &everything, now)
                .unwrap();
            let reply = Ok(Reply::Sessions(Box::new(sessions)));
            let news = self.copies.take(self.peers.path(), "alpha", reply, 3, now);
            assert_eq!(news, Some(Ok(())));
        }
    }

    #[test]
    fn only_ocservs_own_names_are_files_of_a_session() {
        assert_eq!(part_of(&name('a')), Some(Part::Session));
        assert_eq!(part_of(&mark('0')), Some(Part::Mark));
        assert_eq!(part_of("ip4-c0a8ff50"), Some(Part::Address));
        assert_eq!(
            part_of("ip6-fd3e7a0c5b19d468026957ba9ec2d9cf"),
            Some(Part::Address)
        );
        for other in [
            "",
            "alive",
            ".ended",
            "../../etc/shadow",
            "ip4-c0a8ff5",
            "ip4-c0a8ff50.ended",
            "ip6-c0a8ff50",
            &name('A'),
            &name('g'),
            &name('a')[1..],
            &format!("{}{PASSING}", name('a')),
        ] {
            assert_eq!(part_of(other), None, "{other}");
        }
    }

    #[test]
    fn a_copy_follows_what_is_saved_and_an_idle_beat_sends_nothing() {
        let mut pair = Pair::new();
        write(pair.own.path(), &name('a'), b"one");
        write(pair.own.path(), "ip4-c0a8ff50", name('a').as_bytes());
        fs::write(pair.own.path().join("notes.txt"), "of an admin").unwrap();
        let (first, sessions) = pair.beat(NOW);
        assert!(first.all && !first.more);
        assert_eq!(sessions, 1);
        assert_eq!(
            contents(&pair.copy()),
            BTreeMap::from([
                (name('a'), b"one".to_vec()),
                ("ip4-c0a8ff50".to_owned(), name('a').into_bytes()),
            ])
        );

        let (idle, _sessions) = pair.beat(NOW + 3);
        assert!(!idle.all && idle.files.is_empty() && idle.gone.is_empty());

        write(pair.own.path(), &name('a'), b"longer");
        write(pair.own.path(), &name('b'), b"two");
        let (changes, sessions) = pair.beat(NOW + 6);
        assert_eq!((changes.files.len(), sessions), (2, 2));
        assert_eq!(contents(&pair.copy())[&name('a')], b"longer");

        fs::remove_file(pair.own.path().join(name('a'))).unwrap();
        write(pair.own.path(), &mark('a'), b"");
        let (ended, sessions) = pair.beat(NOW + 9);
        assert_eq!(ended.gone, [name('a')]);
        assert_eq!(sessions, 1);
        let copy = contents(&pair.copy());
        assert!(copy.contains_key(&mark('a')) && !copy.contains_key(&name('a')));
    }

    #[test]
    fn a_file_that_comes_back_after_its_removal_stays() {
        let mut pair = Pair::new();
        write(pair.own.path(), "ip4-c0a8ff50", name('a').as_bytes());
        pair.beat(NOW);
        fs::remove_file(pair.own.path().join("ip4-c0a8ff50")).unwrap();
        let elsewhere = Seen::default();
        pair.saved
            .since(Some(pair.own.path()), &elsewhere, NOW)
            .unwrap();
        write(pair.own.path(), "ip4-c0a8ff50", name('b').as_bytes());
        let (changes, _sessions) = pair.beat(NOW + 3);
        assert!(changes.gone.is_empty());
        assert_eq!(
            contents(&pair.copy())["ip4-c0a8ff50"],
            name('b').into_bytes()
        );
    }

    #[test]
    fn a_new_list_replaces_the_copy_only_once_it_is_whole() {
        let mut pair = Pair::new();
        write(pair.own.path(), &name('a'), b"stays");
        write(pair.own.path(), &name('b'), b"goes");
        pair.beat(NOW);
        fs::write(pair.copy().join(format!("{}{PASSING}", name('c'))), "cut").unwrap();

        pair.saved = Saved::new().unwrap();
        fs::remove_file(pair.own.path().join(name('b'))).unwrap();
        write(pair.own.path(), &mark('b'), b"");
        let large = vec![7; 60 * 1024];
        for digit in "cdef".chars() {
            for other in "0123456".chars() {
                let name = format!("{digit}{other}").repeat(NAME / 2);
                write(pair.own.path(), &name, &large);
            }
        }
        let (first, _sessions) = pair.beat(NOW + 3);
        assert!(first.all && first.more);
        assert_eq!(first.files[0].name, mark('b'), "what has ended comes first");
        assert!(
            contents(&pair.copy()).contains_key(&name('b')),
            "a file from before stays until the last part"
        );
        let mut beats = 1;
        loop {
            beats += 1;
            let (part, sessions) = pair.beat(NOW + 3 * beats);
            assert!(!part.all);
            if !part.more {
                assert_eq!(sessions, 29);
                break;
            }
        }
        assert_eq!(contents(&pair.copy()), contents(pair.own.path()));
    }

    #[test]
    fn a_server_that_missed_too_many_removals_gets_everything_again() {
        let mut pair = Pair::new();
        write(pair.own.path(), &name('a'), b"one");
        let (first, _sessions) = pair.beat(NOW);
        let seen = Seen {
            start: first.start,
            number: first.number,
        };
        let some = |count: usize| {
            (0..count)
                .map(|number| {
                    let stamp = Stamp {
                        modified: UNIX_EPOCH,
                        size: 0,
                        inode: 0,
                    };
                    (format!("{number:0NAME$x}"), (Part::Session, stamp))
                })
                .collect::<BTreeMap<_, _>>()
        };
        pair.saved.look(some(REMOVALS));
        let known = pair.saved.since(None, &seen, NOW).unwrap();
        assert!(known.all, "the removal of the first file is forgotten");
        let latest = Seen {
            start: known.start,
            number: known.number,
        };
        assert!(!pair.saved.since(None, &latest, NOW).unwrap().all);
    }

    #[test]
    fn when_a_server_last_ran_is_sent_as_an_age() {
        let mut pair = Pair::new();
        write(pair.own.path(), &name('a'), b"one");
        pair.beat(NOW);
        assert!(!pair.copy().join(ALIVE).exists());
        files::touch_private(&pair.own.path().join(ALIVE), NOW - 40).unwrap();
        assert_eq!(pair.beat(NOW + 3).0.alive, Some(43));
        assert_eq!(modified(&pair.copy().join(ALIVE)).unwrap(), Some(NOW - 40));
        // The second server's clock is ten minutes ahead.
        let sessions = pair
            .saved
            .since(Some(pair.own.path()), &Seen::default(), NOW + 60)
            .unwrap();
        let mut copied = Copied::default();
        copied.take(&pair.copy(), sessions, NOW + 660).unwrap();
        assert_eq!(modified(&pair.copy().join(ALIVE)).unwrap(), Some(NOW + 560));
    }

    #[test]
    fn a_name_that_is_not_ocservs_is_refused_and_everything_requested_again() {
        let mut pair = Pair::new();
        write(pair.own.path(), &name('a'), b"one");
        let (mut sessions, _sessions) = pair.beat(NOW);
        sessions.files = vec![SessionFile {
            name: "../outside".to_owned(),
            bytes: String::new(),
        }];
        let reply = Ok(Reply::Sessions(Box::new(sessions)));
        let news = pair
            .copies
            .take(pair.peers.path(), "alpha", reply, 3, NOW + 3);
        assert_eq!(
            news,
            Some(Err(
                "a file that is none of a saved session came: \"../outside\"".to_owned()
            ))
        );
        assert!(!pair.peers.path().join("outside").exists());
        let due = pair.copies.due(&["alpha"], NOW + 6);
        assert_eq!(due, [("alpha".to_owned(), Seen::default())]);
    }

    #[test]
    fn a_server_on_an_older_version_is_left_alone_for_longer_each_time() {
        let mut pair = Pair::new();
        let closed = || Err(format!("alpha.example:8445: {}", peer::SENT_NOTHING));
        let mut now = NOW;
        let mut waits = Vec::new();
        for _ in 0..10 {
            assert_eq!(pair.copies.due(&["alpha"], now).len(), 1);
            let news = pair
                .copies
                .take(pair.peers.path(), "alpha", closed(), 3, now);
            assert_eq!(news.is_some(), now == NOW, "it is news once");
            let next = (now + 1..)
                .find(|at| !pair.copies.due(&["alpha"], *at).is_empty())
                .unwrap();
            waits.push(next - now);
            now = next;
        }
        assert_eq!(waits, [3, 6, 12, 24, 48, 96, 192, 384, 600, 600]);
        write(pair.own.path(), &name('a'), b"one");
        pair.works_again(now);
        pair.beat(now + 3);
    }

    #[test]
    fn the_copy_of_a_server_that_left_or_is_long_silent_goes() {
        let mut pair = Pair::new();
        write(pair.own.path(), &name('a'), b"one");
        files::touch_private(&pair.own.path().join(ALIVE), NOW).unwrap();
        pair.beat(NOW);
        let refused = || {
            Ok(Reply::Refused {
                reason: "not now".to_owned(),
            })
        };
        for hours in [1, 23] {
            let now = NOW + hours * 3600;
            assert_eq!(pair.copies.due(&["alpha"], now).len(), 1);
            pair.copies.tidy(pair.peers.path(), now).unwrap();
            pair.copies
                .take(pair.peers.path(), "alpha", refused(), 3, now);
            assert!(pair.copy().join(name('a')).exists());
        }
        let now = NOW + 24 * 3600;
        let due = pair.copies.due(&["alpha"], now);
        assert_eq!(due, [("alpha".to_owned(), Seen::default())]);
        pair.copies.tidy(pair.peers.path(), now).unwrap();
        assert!(!pair.copy().exists());

        pair.works_again(now);
        assert!(pair.copy().exists());
        fs::create_dir(pair.peers.path().join("kept")).unwrap();
        fs::write(pair.peers.path().join("kept/notes.txt"), "of an admin").unwrap();
        assert_eq!(pair.copies.due(&["beta"], now + 6).len(), 1);
        pair.copies.tidy(pair.peers.path(), now + 6).unwrap();
        assert!(!pair.copy().exists());
        assert!(pair.peers.path().join("kept/notes.txt").exists());
    }

    #[test]
    fn a_server_that_saves_nothing_has_its_copy_emptied() {
        let mut pair = Pair::new();
        write(pair.own.path(), &name('a'), b"one");
        let (first, _sessions) = pair.beat(NOW);
        let seen = Seen {
            start: first.start,
            number: first.number,
        };
        let off = pair.saved.since(None, &seen, NOW + 3).unwrap();
        assert_eq!(off.gone, [name('a')]);
        assert_eq!(off.alive, None);
        let mut missing = Saved::new().unwrap();
        let nowhere = pair.own.path().join("missing");
        let none = missing
            .since(Some(&nowhere), &Seen::default(), NOW)
            .unwrap();
        assert!(none.all && none.files.is_empty());
    }
}
