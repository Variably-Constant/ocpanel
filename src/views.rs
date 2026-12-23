//! What the root helper shows the web process without a request: its live
//! sessions, and what the pages poll for, the dashboard's history, the live
//! events and the admins' notifications, in SubEtha SharedSlab files the
//! helper writes and the web process maps read-only. The helper writes a
//! change before it gives its state back, so a session it ended is gone
//! from the files before any other request can reach that state. A record
//! holds what fits in its fixed size: what does not, and whatever is older
//! than a file keeps, the web process asks the helper for, as it did before.
//! The helper never reads what the web process writes; the web process
//! cannot write the files at all.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use subetha_cxc::shared_slab::{SharedSlab, SlabError};

use crate::store::MAX_NAME_LEN;

/// An event as the events file holds it: with the places of the addresses
/// it names, its signature when owners muted it, and the VPN users it names
/// who have an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedEvent {
    pub logged: crate::events::Logged,
    pub places: Result<crate::protocol::Located, String>,
    pub muted: BTreeSet<u64>,
    pub local: BTreeSet<String>,
}

/// A notification as the notifications file holds it, with the admins who
/// archived it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedNotification {
    pub notification: crate::notifications::Notification,
    pub archived_by: BTreeSet<String>,
}

pub const SESSIONS_FILE: &str = "sessions";
pub const ADMINS_FILE: &str = "admins";
pub const HISTORY_FILE: &str = "history";
pub const EVENTS_FILE: &str = "events";
pub const NOTIFICATIONS_FILE: &str = "notifications";

/// Every file of the views, as the helper makes them before it writes them.
pub const FILES: [&str; 5] = [
    SESSIONS_FILE,
    ADMINS_FILE,
    HISTORY_FILE,
    EVENTS_FILE,
    NOTIFICATIONS_FILE,
];

/// Slots for live sessions; a session that finds none free on its probe is
/// checked by the helper.
pub const SESSION_SLOTS: usize = 4096;

/// Slots for admins' notification marks.
pub const ADMIN_SLOTS: usize = 1024;

/// The newest live events, and the newest notifications, a file keeps; an
/// older one is asked of the helper.
pub const ITEM_SLOTS: usize = 2048;

/// The bytes of JSON one event or notification may take in its slot.
pub const ITEM_BYTES: usize = 1000;

/// Slots a lookup tries from where its key hashes to before it gives up and
/// asks the helper.
const PROBES: usize = 64;

/// A slot's state: never written, holding a record, or holding the key of a
/// record that has ended.
const EMPTY: u8 = 0;
const LIVE: u8 = 1;
const GONE: u8 = 2;

/// The length an item gives when its JSON did not fit its slot.
const TOO_LONG: u32 = u32::MAX;

/// A live session as the polls check it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSlot {
    state: u8,
    /// Whether the session may see the dashboard: full access and no
    /// password to replace first.
    pub dashboard: bool,
    name_len: u8,
    pub digest: [u8; 32],
    pub last_seen: u64,
    /// The idle limit in seconds.
    pub idle: u64,
    /// When the session ends however busy it is.
    pub ends: u64,
    name: [u8; MAX_NAME_LEN],
}

/// An admin's notification marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminSlot {
    state: u8,
    name_len: u8,
    name: [u8; MAX_NAME_LEN],
    /// The newest notification they have seen, by number.
    pub seen: u64,
    /// How many of their notifications they have neither seen nor
    /// archived, until `stale`, when one it counts grows too old to keep.
    pub unread: u64,
    pub stale: u64,
}

/// One sample of the dashboard's history, or in slot 0 the newest
/// sample's place and, as its time, the interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SampleSlot {
    /// The sample's place in the order samples were taken, from 1.
    pub place: u64,
    pub time: u64,
    pub sessions: u64,
    pub to_clients: Option<u64>,
    pub from_clients: Option<u64>,
}

/// One event or notification as JSON, or in slot 0 the newest's number and
/// the oldest the helper keeps, 0 until the helper first writes the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemSlot {
    pub number: u64,
    pub oldest: u64,
    len: u32,
    bytes: [u8; ITEM_BYTES],
}

/// The first `len` bytes of a name field.
fn named(name: &[u8; MAX_NAME_LEN], len: u8) -> &[u8] {
    &name[..usize::from(len).min(MAX_NAME_LEN)]
}

/// A name field's bytes as text.
fn text_of(name: &[u8; MAX_NAME_LEN], len: u8) -> Result<&str, String> {
    std::str::from_utf8(named(name, len))
        .map_err(|error| format!("a published name is not UTF-8: {error}"))
}

impl SessionSlot {
    pub fn name(&self) -> Result<&str, String> {
        text_of(&self.name, self.name_len)
    }
}

impl ItemSlot {
    /// The item's JSON; none when it did not fit its slot.
    pub fn json(&self) -> Option<&[u8]> {
        match self.len {
            TOO_LONG => None,
            len => self.bytes.get(..len as usize),
        }
    }
}

/// `name` in a fixed field, with its length; none when it does not fit.
fn name_field(name: &str) -> Option<(u8, [u8; MAX_NAME_LEN])> {
    let bytes = name.as_bytes();
    let mut field = [0; MAX_NAME_LEN];
    field.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some((bytes.len() as u8, field))
}

/// Where a key's probe starts: an FNV-1a hash of the key.
fn start(key: &[u8], capacity: usize) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash % capacity as u64) as usize
}

/// What a probe for a key found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found<T> {
    Live(T),
    /// The key's record has ended.
    Gone,
    /// Nothing for the key where the probe looked: the helper knows.
    Unknown,
}

/// A record kept by a key in an open-addressed table.
trait Keyed: Copy + 'static {
    fn state(&self) -> u8;
    fn key(&self) -> &[u8];
    fn gone(self) -> Self;
}

impl Keyed for SessionSlot {
    fn state(&self) -> u8 {
        self.state
    }

    fn key(&self) -> &[u8] {
        &self.digest
    }

    fn gone(self) -> SessionSlot {
        SessionSlot {
            state: GONE,
            ..self
        }
    }
}

impl Keyed for AdminSlot {
    fn state(&self) -> u8 {
        self.state
    }

    fn key(&self) -> &[u8] {
        named(&self.name, self.name_len)
    }

    fn gone(self) -> AdminSlot {
        AdminSlot {
            state: GONE,
            ..self
        }
    }
}

/// Looks `key` up in `slab`, probing from where it hashes to.
fn find<T: Keyed>(slab: &SharedSlab<T>, key: &[u8]) -> Result<Found<T>, SlabError> {
    let capacity = slab.capacity();
    let first = start(key, capacity);
    for step in 0..PROBES.min(capacity) {
        let slot = slab.get((first + step) % capacity)?;
        match slot.state() {
            EMPTY => return Ok(Found::Unknown),
            LIVE if slot.key() == key => return Ok(Found::Live(slot)),
            GONE if slot.key() == key => return Ok(Found::Gone),
            _other => continue,
        }
    }
    Ok(Found::Unknown)
}

/// Writes `record` for its key, over the key's own slot or the first free
/// one on its probe; false when the probe found no room.
fn upsert<T: Keyed>(slab: &SharedSlab<T>, record: T) -> Result<bool, SlabError> {
    let capacity = slab.capacity();
    let key = record.key();
    let first = start(key, capacity);
    let mut free = None;
    for step in 0..PROBES.min(capacity) {
        let at = (first + step) % capacity;
        let slot = slab.get(at)?;
        match slot.state() {
            EMPTY => {
                let target = match free {
                    Some(free) => free,
                    None => at,
                };
                slab.set(target, record)?;
                return Ok(true);
            }
            LIVE | GONE if slot.key() == key => {
                slab.set(at, record)?;
                return Ok(true);
            }
            GONE if free.is_none() => free = Some(at),
            _other => continue,
        }
    }
    match free {
        Some(at) => {
            slab.set(at, record)?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Marks the record for `key` ended, where it has one; false when it has
/// none.
fn end<T: Keyed>(slab: &SharedSlab<T>, key: &[u8]) -> Result<bool, SlabError> {
    let capacity = slab.capacity();
    let first = start(key, capacity);
    for step in 0..PROBES.min(capacity) {
        let at = (first + step) % capacity;
        let slot = slab.get(at)?;
        match slot.state() {
            EMPTY => return Ok(false),
            LIVE if slot.key() == key => return slab.set(at, slot.gone()).map(|()| true),
            _other => continue,
        }
    }
    Ok(false)
}

/// Writes item `number` as `json` into its ring slot, then the ring's newest
/// number and the helper's oldest kept into slot 0.
fn put_item(
    slab: &SharedSlab<ItemSlot>,
    number: u64,
    oldest: u64,
    json: &[u8],
) -> Result<(), SlabError> {
    let ring = slab.capacity() as u64 - 1;
    let mut bytes = [0; ITEM_BYTES];
    let len = match bytes.get_mut(..json.len()) {
        Some(room) => {
            room.copy_from_slice(json);
            json.len() as u32
        }
        None => TOO_LONG,
    };
    slab.set(
        (1 + number % ring) as usize,
        ItemSlot {
            number,
            oldest,
            len,
            bytes,
        },
    )?;
    let meta = slab.get(0)?;
    slab.set(
        0,
        ItemSlot {
            number: number.max(meta.number),
            oldest: oldest.max(1),
            len: 0,
            bytes: [0; ITEM_BYTES],
        },
    )
}

/// The items numbered after `after` that the helper keeps, oldest first, as
/// JSON; none when the helper has not written the file yet, the file no
/// longer holds every one of them, or one did not fit its slot.
fn items_after(
    slab: &SharedSlab<ItemSlot>,
    after: Option<u64>,
) -> Result<Option<Vec<Vec<u8>>>, SlabError> {
    let meta = slab.get(0)?;
    if meta.oldest == 0 {
        return Ok(None);
    }
    let ring = slab.capacity() as u64 - 1;
    let first = match after {
        Some(after) => after.saturating_add(1),
        None => 1,
    }
    .max(meta.oldest);
    if first > meta.number {
        return Ok(Some(Vec::new()));
    }
    if meta.number - first >= ring {
        return Ok(None);
    }
    let mut found = Vec::new();
    for number in first..=meta.number {
        let slot = slab.get((1 + number % ring) as usize)?;
        if slot.number != number {
            return Ok(None);
        }
        match slot.json() {
            Some(json) => found.push(json.to_vec()),
            None => return Ok(None),
        }
    }
    Ok(Some(found))
}

/// The slab files of one helper start, for the helper to write.
pub struct Writer {
    sessions: SharedSlab<SessionSlot>,
    admins: SharedSlab<AdminSlot>,
    history: SharedSlab<SampleSlot>,
    events: SharedSlab<ItemSlot>,
    notifications: SharedSlab<ItemSlot>,
}

/// The same files, mapped read-only, for the web process.
pub struct Reader {
    sessions: SharedSlab<SessionSlot>,
    admins: SharedSlab<AdminSlot>,
    history: SharedSlab<SampleSlot>,
    events: SharedSlab<ItemSlot>,
    notifications: SharedSlab<ItemSlot>,
}

/// What a session's poll may see, as the helper publishes it.
pub struct SessionView<'a> {
    pub digest: [u8; 32],
    pub name: &'a str,
    pub dashboard: bool,
    pub last_seen: u64,
    pub idle: u64,
    pub ends: u64,
}

/// An admin's notification marks, as the helper publishes them.
pub struct AdminView<'a> {
    pub name: &'a str,
    pub seen: u64,
    pub unread: u64,
    pub stale: u64,
}

fn failed(path: &Path, error: SlabError) -> String {
    format!("{}: {error}", path.display())
}

impl Writer {
    /// Empty files in `dir`, the history's holding `history` samples, made
    /// by the helper as it starts.
    pub fn reset(dir: &Path, history: usize) -> Result<Writer, String> {
        let path = |name: &str| dir.join(name);
        Ok(Writer {
            sessions: SharedSlab::reset(path(SESSIONS_FILE), SESSION_SLOTS)
                .map_err(|error| failed(&path(SESSIONS_FILE), error))?,
            admins: SharedSlab::reset(path(ADMINS_FILE), ADMIN_SLOTS)
                .map_err(|error| failed(&path(ADMINS_FILE), error))?,
            history: SharedSlab::reset(path(HISTORY_FILE), history.max(1) + 1)
                .map_err(|error| failed(&path(HISTORY_FILE), error))?,
            events: SharedSlab::reset(path(EVENTS_FILE), ITEM_SLOTS + 1)
                .map_err(|error| failed(&path(EVENTS_FILE), error))?,
            notifications: SharedSlab::reset(path(NOTIFICATIONS_FILE), ITEM_SLOTS + 1)
                .map_err(|error| failed(&path(NOTIFICATIONS_FILE), error))?,
        })
    }

    /// Publishes a live session; false when it is not published, for a
    /// name that does not fit or no room on its probe, so that the helper
    /// checks its polls.
    pub fn session(&self, view: &SessionView<'_>) -> Result<bool, String> {
        let Some((name_len, name)) = name_field(view.name) else {
            self.end_session(&view.digest)?;
            return Ok(false);
        };
        let slot = SessionSlot {
            state: LIVE,
            dashboard: view.dashboard,
            name_len,
            digest: view.digest,
            last_seen: view.last_seen,
            idle: view.idle,
            ends: view.ends,
            name,
        };
        upsert(&self.sessions, slot).map_err(|error| format!("the sessions file: {error}"))
    }

    /// Marks the session with `digest` ended; false when the file had no
    /// record of it.
    pub fn end_session(&self, digest: &[u8; 32]) -> Result<bool, String> {
        end(&self.sessions, digest).map_err(|error| format!("the sessions file: {error}"))
    }

    /// Sends every poll to the helper again: no session found, and no
    /// history, event or notification written.
    pub fn withdraw(&self) -> Result<(), String> {
        self.clear_sessions()?;
        let unwritten = SampleSlot {
            place: 0,
            time: 0,
            sessions: 0,
            to_clients: None,
            from_clients: None,
        };
        self.history
            .set(0, unwritten)
            .map_err(|error| format!("the history file: {error}"))?;
        let unwritten = ItemSlot {
            number: 0,
            oldest: 0,
            len: 0,
            bytes: [0; ITEM_BYTES],
        };
        self.events
            .set(0, unwritten)
            .and_then(|()| self.notifications.set(0, unwritten))
            .map_err(|error| format!("the items files: {error}"))
    }

    /// Empties the sessions file, so that the live sessions can be
    /// published again from the start once ended ones fill too much of it.
    pub fn clear_sessions(&self) -> Result<(), String> {
        let empty = SessionSlot {
            state: EMPTY,
            dashboard: false,
            name_len: 0,
            digest: [0; 32],
            last_seen: 0,
            idle: 0,
            ends: 0,
            name: [0; MAX_NAME_LEN],
        };
        (0..self.sessions.capacity())
            .try_for_each(|at| self.sessions.set(at, empty))
            .map_err(|error| format!("the sessions file: {error}"))
    }

    /// Publishes an admin's notification marks; false when they are not
    /// published, so that the helper answers their polls.
    pub fn admin(&self, view: &AdminView<'_>) -> Result<bool, String> {
        let Some((name_len, name)) = name_field(view.name) else {
            return Ok(false);
        };
        let slot = AdminSlot {
            state: LIVE,
            name_len,
            name,
            seen: view.seen,
            unread: view.unread,
            stale: view.stale,
        };
        upsert(&self.admins, slot).map_err(|error| format!("the admins file: {error}"))
    }

    /// Publishes the sample at `place` in the order samples were taken,
    /// from 1, with the history's `interval`.
    pub fn sample(&self, place: u64, sample: SampleSlot, interval: u64) -> Result<(), String> {
        let capacity = self.history.capacity() as u64 - 1;
        let at = (1 + place.saturating_sub(1) % capacity) as usize;
        let meta = SampleSlot {
            place,
            time: interval,
            sessions: 0,
            to_clients: None,
            from_clients: None,
        };
        self.history
            .set(at, SampleSlot { place, ..sample })
            .and_then(|()| self.history.set(0, meta))
            .map_err(|error| format!("the history file: {error}"))
    }

    /// Publishes the event numbered `number` as `json`, the helper keeping
    /// events from `oldest` on.
    pub fn event(&self, number: u64, oldest: u64, json: &[u8]) -> Result<(), String> {
        put_item(&self.events, number, oldest, json)
            .map_err(|error| format!("the events file: {error}"))
    }

    /// Publishes the notification numbered `number` as `json`, the helper
    /// keeping notifications from `oldest` on.
    pub fn notification(&self, number: u64, oldest: u64, json: &[u8]) -> Result<(), String> {
        put_item(&self.notifications, number, oldest, json)
            .map_err(|error| format!("the notifications file: {error}"))
    }

    /// Records where the helper's kept events, or notifications when
    /// `notifications`, start, as old ones are dropped or before the first
    /// is written, without writing an item.
    pub fn kept_from(&self, notifications: bool, oldest: u64, newest: u64) -> Result<(), String> {
        let slab = match notifications {
            true => &self.notifications,
            false => &self.events,
        };
        let meta = ItemSlot {
            number: newest,
            oldest: oldest.max(1),
            len: 0,
            bytes: [0; ITEM_BYTES],
        };
        slab.set(0, meta)
            .map_err(|error| format!("the items file: {error}"))
    }
}

impl Reader {
    /// The files in `dir`, mapped read-only, with the history holding
    /// `history` samples.
    pub fn open(dir: &Path, history: usize) -> Result<Reader, String> {
        let path = |name: &str| dir.join(name);
        Ok(Reader {
            sessions: SharedSlab::open_read_only(path(SESSIONS_FILE), SESSION_SLOTS)
                .map_err(|error| failed(&path(SESSIONS_FILE), error))?,
            admins: SharedSlab::open_read_only(path(ADMINS_FILE), ADMIN_SLOTS)
                .map_err(|error| failed(&path(ADMINS_FILE), error))?,
            history: SharedSlab::open_read_only(path(HISTORY_FILE), history.max(1) + 1)
                .map_err(|error| failed(&path(HISTORY_FILE), error))?,
            events: SharedSlab::open_read_only(path(EVENTS_FILE), ITEM_SLOTS + 1)
                .map_err(|error| failed(&path(EVENTS_FILE), error))?,
            notifications: SharedSlab::open_read_only(path(NOTIFICATIONS_FILE), ITEM_SLOTS + 1)
                .map_err(|error| failed(&path(NOTIFICATIONS_FILE), error))?,
        })
    }

    /// The session whose token has `digest`.
    pub fn session(&self, digest: &[u8; 32]) -> Result<Found<SessionSlot>, String> {
        find(&self.sessions, digest).map_err(|error| format!("the sessions file: {error}"))
    }

    /// `name`'s notification marks.
    pub fn admin(&self, name: &str) -> Result<Found<AdminSlot>, String> {
        find(&self.admins, name.as_bytes()).map_err(|error| format!("the admins file: {error}"))
    }

    /// The interval and the samples taken after time `since`, oldest
    /// first; none when the helper has not written the file yet, or a
    /// sample was rewritten while it was read.
    pub fn history(&self, since: Option<u64>) -> Result<Option<(u64, Vec<SampleSlot>)>, String> {
        let read = |at: usize| {
            self.history
                .get(at)
                .map_err(|error| format!("the history file: {error}"))
        };
        let meta = read(0)?;
        if meta.place == 0 {
            return Ok(None);
        }
        let capacity = self.history.capacity() as u64 - 1;
        let first = meta.place.saturating_sub(capacity - 1).max(1);
        let mut samples = Vec::new();
        for place in first..=meta.place {
            let sample = read((1 + (place - 1) % capacity) as usize)?;
            if sample.place != place {
                return Ok(None);
            }
            if since.is_none_or(|since| sample.time > since) {
                samples.push(sample);
            }
        }
        Ok(Some((meta.time, samples)))
    }

    /// The events numbered after `after`, oldest first, as JSON; none when
    /// the helper has to answer.
    pub fn events_after(&self, after: Option<u64>) -> Result<Option<Vec<Vec<u8>>>, String> {
        items_after(&self.events, after).map_err(|error| format!("the events file: {error}"))
    }

    /// The notifications numbered after `after`, oldest first, as JSON;
    /// none when the helper has to answer.
    pub fn notifications_after(&self, after: Option<u64>) -> Result<Option<Vec<Vec<u8>>>, String> {
        items_after(&self.notifications, after)
            .map_err(|error| format!("the notifications file: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files() -> (crate::testdir::TestDir, Writer, Reader) {
        let dir = crate::testdir::TestDir::new();
        let writer = Writer::reset(dir.path(), 4).unwrap();
        let reader = Reader::open(dir.path(), 4).unwrap();
        (dir, writer, reader)
    }

    fn session(digest: [u8; 32], name: &str, last_seen: u64) -> SessionView<'_> {
        SessionView {
            digest,
            name,
            dashboard: true,
            last_seen,
            idle: 1800,
            ends: 43_200,
        }
    }

    fn slot(digest: [u8; 32]) -> SessionSlot {
        let (name_len, name) = name_field("alex").unwrap();
        SessionSlot {
            state: LIVE,
            dashboard: true,
            name_len,
            digest,
            last_seen: 1,
            idle: 1800,
            ends: 43_200,
            name,
        }
    }

    #[test]
    fn a_session_published_is_found_until_it_ends() {
        let (_dir, writer, reader) = files();
        let digest = [7; 32];
        assert_eq!(reader.session(&digest).unwrap(), Found::Unknown);
        assert!(writer.session(&session(digest, "alex", 10)).unwrap());
        let Found::Live(found) = reader.session(&digest).unwrap() else {
            panic!("the session was not found");
        };
        assert_eq!((found.name().unwrap(), found.last_seen), ("alex", 10));
        assert!(writer.session(&session(digest, "alex", 70)).unwrap());
        let Found::Live(touched) = reader.session(&digest).unwrap() else {
            panic!("the touched session was not found");
        };
        assert_eq!(touched.last_seen, 70);
        assert!(writer.end_session(&digest).unwrap());
        assert!(!writer.end_session(&digest).unwrap());
        assert!(!writer.end_session(&[8; 32]).unwrap());
        assert_eq!(reader.session(&digest).unwrap(), Found::Gone);
        assert!(writer.session(&session(digest, "alex", 80)).unwrap());
        assert!(matches!(reader.session(&digest).unwrap(), Found::Live(_)));
        writer.clear_sessions().unwrap();
        assert_eq!(reader.session(&digest).unwrap(), Found::Unknown);
    }

    #[test]
    fn withdrawn_files_send_every_poll_to_the_helper() {
        let (_dir, writer, reader) = files();
        assert!(writer.session(&session([3; 32], "alex", 10)).unwrap());
        let sample = SampleSlot {
            place: 0,
            time: 10,
            sessions: 1,
            to_clients: None,
            from_clients: None,
        };
        writer.sample(1, sample, 10).unwrap();
        writer.event(1, 1, b"{}").unwrap();
        writer.notification(1, 1, b"{}").unwrap();
        writer.withdraw().unwrap();
        assert_eq!(reader.session(&[3; 32]).unwrap(), Found::Unknown);
        assert_eq!(reader.history(None).unwrap(), None);
        assert_eq!(reader.events_after(Some(0)).unwrap(), None);
        assert_eq!(reader.notifications_after(Some(0)).unwrap(), None);
    }

    #[test]
    fn keys_that_probe_into_each_other_are_each_found_and_a_full_probe_refuses() {
        let dir = crate::testdir::TestDir::new();
        let small: SharedSlab<SessionSlot> =
            SharedSlab::reset(dir.path().join("small"), 4).unwrap();
        let digests: Vec<[u8; 32]> = (1u8..=4).map(|byte| [byte; 32]).collect();
        for digest in &digests {
            assert!(upsert(&small, slot(*digest)).unwrap());
        }
        assert!(!upsert(&small, slot([9; 32])).unwrap());
        assert!(end(&small, &digests[1]).unwrap());
        assert_eq!(find(&small, &digests[1]).unwrap(), Found::Gone);
        for digest in [digests[0], digests[2], digests[3]] {
            assert!(
                matches!(find(&small, &digest).unwrap(), Found::Live(found) if found.digest == digest)
            );
        }
        assert!(upsert(&small, slot([9; 32])).unwrap());
        assert!(matches!(find(&small, &[9; 32]).unwrap(), Found::Live(_)));
        assert_eq!(find(&small, &digests[1]).unwrap(), Found::Unknown);
    }

    #[test]
    fn history_reads_the_samples_after_a_time() {
        let (_dir, writer, reader) = files();
        assert_eq!(reader.history(None).unwrap(), None);
        for place in 1..=6u64 {
            let sample = SampleSlot {
                place: 0,
                time: place * 10,
                sessions: place,
                to_clients: Some(place * 100),
                from_clients: None,
            };
            writer.sample(place, sample, 10).unwrap();
        }
        let (interval, samples) = reader.history(None).unwrap().unwrap();
        let times: Vec<u64> = samples.iter().map(|sample| sample.time).collect();
        assert_eq!((interval, times), (10, vec![30, 40, 50, 60]));
        let (_interval, newer) = reader.history(Some(45)).unwrap().unwrap();
        assert_eq!(newer.len(), 2);
    }

    #[test]
    fn items_after_a_number_come_oldest_first_and_a_too_long_one_goes_to_the_helper() {
        let (_dir, writer, reader) = files();
        assert_eq!(reader.events_after(Some(0)).unwrap(), None);
        writer.kept_from(false, 1, 0).unwrap();
        assert_eq!(reader.events_after(Some(0)).unwrap(), Some(Vec::new()));
        for number in 1..=3u64 {
            writer
                .event(number, 1, format!("{{\"n\":{number}}}").as_bytes())
                .unwrap();
        }
        let after_one = reader.events_after(Some(1)).unwrap().unwrap();
        assert_eq!(
            after_one,
            vec![b"{\"n\":2}".to_vec(), b"{\"n\":3}".to_vec()]
        );
        assert_eq!(reader.events_after(None).unwrap().unwrap().len(), 3);
        assert_eq!(reader.events_after(Some(3)).unwrap(), Some(Vec::new()));
        writer.event(4, 2, &[b'x'; ITEM_BYTES + 1]).unwrap();
        assert_eq!(reader.events_after(Some(3)).unwrap(), None);
        assert_eq!(reader.events_after(Some(4)).unwrap(), Some(Vec::new()));
    }

    #[test]
    fn items_the_file_no_longer_holds_go_to_the_helper() {
        let (_dir, writer, reader) = files();
        let last = ITEM_SLOTS as u64 + 5;
        for number in 1..=last {
            writer.notification(number, 1, b"{}").unwrap();
        }
        assert_eq!(reader.notifications_after(Some(1)).unwrap(), None);
        let recent = reader.notifications_after(Some(last - 2)).unwrap().unwrap();
        assert_eq!(recent.len(), 2);
        writer.kept_from(true, last - 1, last).unwrap();
        assert_eq!(
            reader.notifications_after(Some(1)).unwrap().unwrap().len(),
            2
        );
    }

    #[test]
    fn an_admins_marks_are_found_by_name() {
        let (_dir, writer, reader) = files();
        let view = AdminView {
            name: "alex",
            seen: 4,
            unread: 2,
            stale: 900,
        };
        assert!(writer.admin(&view).unwrap());
        let Found::Live(marks) = reader.admin("alex").unwrap() else {
            panic!("alex's marks were not found");
        };
        assert_eq!((marks.seen, marks.unread, marks.stale), (4, 2, 900));
        assert_eq!(reader.admin("sam").unwrap(), Found::Unknown);
        let read_again = AdminView {
            unread: 0,
            seen: 6,
            ..view
        };
        assert!(writer.admin(&read_again).unwrap());
        let Found::Live(marks) = reader.admin("alex").unwrap() else {
            panic!("alex's new marks were not found");
        };
        assert_eq!((marks.seen, marks.unread), (6, 0));
    }
}
