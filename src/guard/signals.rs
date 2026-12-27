//! What servers tell each other about attacks, and what each does with it.
//!
//! The panel that manages other servers exchanges the signals with each of
//! them: it sends what it knows of itself and of the rest, and gets the
//! server's own. A server's signals are only ever about itself, so nothing
//! goes in circles: what it learned from others is not among them.
//!
//! Times are by the clock of the server they are about, and its signals give
//! the time they were made at, so clocks that differ do no harm. Only the days
//! on which known networks were last used are compared as they are.
//!
//! Whatever is at a server's address wrote its signals. No number in them is
//! used before it is cut to what a server can have.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use data_encoding::HEXLOWER;
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use super::{
    Action, By, DAY, Guard, Guess, Happened, Lockdown, MARKS_KEPT, MOST_NETWORKS, OnGuess, Rules,
    Seen, WINDOW, keep_newest,
};
use crate::location::Kind;

/// How often the panel exchanges signals with each server, in seconds.
pub const EVERY: u64 = 10;

/// How long a server's signals count after it last sent some, in seconds.
const STALE: u64 = 120;

/// How long a lockdown that only an admin of another server ends goes on here
/// after that server last sent signals, in seconds.
const LOST: u64 = 900;

/// How long after a server's last signals they are forgotten, in seconds.
pub(super) const GONE: u64 = DAY;

/// The most bytes of each of one server's lists that are exchanged: its
/// accounts' known networks, those used last, its blocks, the accounts whose
/// sign-ins failed last, and the accounts guessed or locked.
const MOST_ACCOUNTS: usize = 500_000;
const MOST_BLOCKS: usize = 200_000;
const MOST_STRIKES: usize = 200_000;
const MOST_MARKS: usize = 50_000;

/// The most bytes of lists in one message, which with what is around them
/// fits into a message of the helper.
pub const MOST_IN_ALL: usize = 700_000;

/// How long a user whom Suricata locked is among the signals, in seconds.
const LOCKED_FOR: u64 = DAY;

/// The most servers whose signals are kept. Another one takes the place of the
/// one heard longest ago.
const MOST_SERVERS: usize = 200;

/// The most bytes that the lists of the other servers take together, without
/// their accounts' known networks. Past them, the signals of the servers heard
/// longest ago are forgotten until they come again.
const MOST_KEPT: usize = 32_000_000;

/// The most bytes of an ID and of a tag. A longer one counts as none.
const MOST_ID: usize = 64;

/// The most failed sign-ins of a minute or of an account that a server can
/// tell of.
const MOST_FAILURES: u64 = 1_000_000_000;

/// A list that is sent only to a server that does not have it: `tag` tells
/// which one it is, and `list` is none while the other has it already, or
/// when there was no room for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part<T> {
    pub tag: String,
    #[serde(default = "nothing", skip_serializing_if = "Option::is_none")]
    pub list: Option<Vec<T>>,
    /// The bytes the list takes as JSON; 0 without one.
    #[serde(skip)]
    bytes: usize,
}

fn nothing<T>() -> Option<Vec<T>> {
    None
}

/// `id`, or nothing in place of one that is longer than a server's.
fn short(id: String) -> String {
    match id.len() <= MOST_ID {
        true => id,
        false => String::new(),
    }
}

impl<T> Default for Part<T> {
    fn default() -> Part<T> {
        Part {
            tag: String::new(),
            list: None,
            bytes: 0,
        }
    }
}

impl<T: Serialize> Part<T> {
    /// The part with as many entries of `list`, from its beginning, as fit
    /// into `most` bytes.
    fn of(list: Vec<T>, most: usize) -> Result<Part<T>, String> {
        let mut kept = Vec::new();
        // The opening bracket, then each entry with the comma or the bracket
        // that follows it.
        let mut bytes = 1;
        let mut hasher = Sha256::new();
        for entry in list {
            let json = serde_json::to_vec(&entry)
                .map_err(|error| format!("a signal could not be written: {error}"))?;
            let longer = bytes + json.len() + 1;
            if longer > most {
                break;
            }
            bytes = longer;
            hasher.update(&json);
            hasher.update(b"\n");
            kept.push(entry);
        }
        kept.shrink_to_fit();
        Ok(Part {
            tag: tag_of(hasher),
            list: Some(kept),
            bytes: bytes.max(2),
        })
    }

    /// The part as another server sent it, with no more of the list than a
    /// server sends.
    fn received(self, most: usize) -> Result<Part<T>, String> {
        let tag = short(self.tag);
        match self.list {
            Some(list) => Ok(Part {
                tag,
                ..Part::of(list, most)?
            }),
            None => Ok(Part {
                tag,
                ..Part::default()
            }),
        }
    }
}

impl<T> Part<T> {
    /// A list without an entry, which a server takes in place of the one it
    /// has.
    fn empty() -> Part<T> {
        Part {
            tag: tag_of(Sha256::new()),
            list: Some(Vec::new()),
            bytes: 2,
        }
    }
}

/// The tag of the list whose entries `hasher` got.
fn tag_of(hasher: Sha256) -> String {
    HEXLOWER.encode(&hasher.finalize()[..16])
}

impl<T: Clone> Part<T> {
    /// Fills a list that did not come with the one this server has from
    /// `before`, or with no list at all; whether it came.
    fn settle(&mut self, before: Option<&Part<T>>) -> bool {
        if self.list.is_some() {
            return true;
        }
        *self = match before {
            Some(before) => before.clone(),
            None => Part::default(),
        };
        false
    }

    /// The part for a server that has the list `theirs`: with its own list
    /// when that is another one and fits into `room`, which it is taken from.
    fn for_other(&self, theirs: &str, room: &mut usize) -> Part<T> {
        if theirs == self.tag || self.bytes > *room {
            return Part {
                tag: self.tag.clone(),
                ..Part::default()
            };
        }
        *room -= self.bytes;
        self.clone()
    }
}

/// Which lists of a server another one has, by their tags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Tags {
    pub guessed: String,
    pub locked: String,
    pub strikes: String,
    pub blocks: String,
    pub accounts: String,
}

/// An account's failed sign-ins from unknown networks since its server
/// started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Struck {
    pub kind: Kind,
    pub name: String,
    pub failed: u64,
}

/// Something that was found about an account at `at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marked {
    pub kind: Kind,
    pub name: String,
    pub at: u64,
}

/// A lockdown in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedDown {
    /// When it began, by the server's own clock, which tells it from others.
    pub since: u64,
    /// The seconds it still lasts; none while only an admin ends it.
    pub left: Option<u64>,
    pub why: String,
}

/// An address the server's firewall blocked by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocked {
    pub network: String,
    /// When the block began, which tells it from a later one of the address.
    pub since: u64,
    /// When it lifts.
    pub until: u64,
    pub why: String,
}

/// A block of another server that an admin lifted here, so that it is not made
/// here again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spared {
    /// The other server's ID.
    pub server: String,
    pub network: String,
    /// When the block began there.
    pub since: u64,
    /// When an admin lifted it here.
    pub at: u64,
}

impl Spared {
    /// Whether it is the block `blocked` of the server `id`.
    fn is(&self, id: &str, blocked: &Blocked) -> bool {
        self.server == id && self.network == blocked.network && self.since == blocked.since
    }
}

/// An address that another server's firewall blocked by itself, as this one
/// gets to know it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elsewhere {
    /// The server's ID, and its name.
    pub server: String,
    pub name: String,
    pub why: String,
    /// The seconds the block still lasts.
    pub left: u64,
}

/// The networks an account signed in from, and their providers, each with the
/// number of the day of the last sign-in since the Unix epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    pub kind: Kind,
    pub name: String,
    #[serde(default)]
    pub networks: BTreeMap<String, u64>,
    #[serde(default)]
    pub providers: BTreeMap<u32, u64>,
    /// When an admin had them forgotten, in Unix seconds; 0 when never.
    #[serde(default)]
    pub forgotten: u64,
}

/// What one server tells of itself. What a newer server says besides is left
/// out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Signals {
    pub id: String,
    pub name: String,
    /// When they were made.
    pub now: u64,
    /// How many seconds after that they were sent. The panel sends a server's
    /// signals on to the others a while after it got them.
    pub age: u64,
    /// The failed sign-ins from unknown networks in each of the last minutes,
    /// the newest first.
    pub failures: Vec<u64>,
    pub lockdown: Option<LockedDown>,
    /// The accounts whose password was probably guessed.
    pub guessed: Part<Marked>,
    /// The VPN users Suricata locked.
    pub locked: Part<Marked>,
    pub strikes: Part<Struck>,
    pub blocks: Part<Blocked>,
    pub accounts: Part<Known>,
}

impl Signals {
    /// Which lists they have.
    pub fn tags(&self) -> Tags {
        Tags {
            guessed: self.guessed.tag.clone(),
            locked: self.locked.tag.clone(),
            strikes: self.strikes.tag.clone(),
            blocks: self.blocks.tag.clone(),
            accounts: self.accounts.tag.clone(),
        }
    }

    /// The signals for a server that has `theirs` of the lists, with as many
    /// of the others as fit into `room` bytes, which the ones added are taken
    /// from. A list that does not fit is sent another time, since the server
    /// then does not have it yet.
    pub fn for_other(&self, theirs: &Tags, room: &mut usize) -> Signals {
        Signals {
            id: self.id.clone(),
            name: self.name.clone(),
            now: self.now,
            age: self.age,
            failures: self.failures.clone(),
            lockdown: self.lockdown.clone(),
            guessed: self.guessed.for_other(&theirs.guessed, room),
            locked: self.locked.for_other(&theirs.locked, room),
            strikes: self.strikes.for_other(&theirs.strikes, room),
            blocks: self.blocks.for_other(&theirs.blocks, room),
            accounts: self.accounts.for_other(&theirs.accounts, room),
        }
    }

    /// The bytes the lists take that are kept as they are, which are all but
    /// the accounts' known networks.
    fn bytes(&self) -> usize {
        self.guessed.bytes + self.locked.bytes + self.strikes.bytes + self.blocks.bytes
    }

    /// The same with no user Suricata locked, for a server that is not to lock
    /// them.
    pub fn without_locked(mut self) -> Signals {
        self.locked = Part::empty();
        self
    }

    /// The signals as another server sent them, cut to what a server can have:
    /// no more minutes than are counted, no higher number, and no longer ID,
    /// tag or list than it sends.
    pub fn received(mut self) -> Result<Signals, String> {
        let minutes = usize::try_from(WINDOW / 60).unwrap_or(usize::MAX);
        self.failures.truncate(minutes);
        self.failures.shrink_to_fit();
        for failures in &mut self.failures {
            *failures = MOST_FAILURES.min(*failures);
        }
        self.age = self.age.min(GONE);
        if let Some(lockdown) = &mut self.lockdown {
            lockdown.left = lockdown.left.map(|left| left.min(DAY));
        }
        for struck in self.strikes.list.iter_mut().flatten() {
            struck.failed = struck.failed.min(MOST_FAILURES);
        }
        Ok(Signals {
            id: short(self.id),
            guessed: self.guessed.received(MOST_MARKS)?,
            locked: self.locked.received(MOST_MARKS)?,
            strikes: self.strikes.received(MOST_STRIKES)?,
            blocks: self.blocks.received(MOST_BLOCKS)?,
            accounts: self.accounts.received(MOST_ACCOUNTS)?,
            ..self
        })
    }
}

/// Reads the servers of an offer, without those past the most that are kept.
fn first_servers<'de, D: Deserializer<'de>>(offer: D) -> Result<Vec<Signals>, D::Error> {
    struct First;

    impl<'de> Visitor<'de> for First {
        type Value = Vec<Signals>;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a list of servers")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Vec<Signals>, A::Error> {
            let mut servers = Vec::new();
            while let Some(server) = list.next_element()? {
                if servers.len() < MOST_SERVERS {
                    servers.push(server);
                }
            }
            Ok(servers)
        }
    }

    offer.deserialize_seq(First)
}

/// What the panel sends to a server: the signals of the servers it exchanges
/// them with, itself among them, and which lists of the server it has.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Offer {
    #[serde(deserialize_with = "first_servers")]
    pub servers: Vec<Signals>,
    pub have: Tags,
}

/// What the server sends back: its own signals, and which lists it has of the
/// servers whose signals it got, by their IDs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Return {
    pub server: Signals,
    pub have: BTreeMap<String, Tags>,
    /// Whether it acts on what other servers see. One that does not is sent
    /// none of their signals.
    pub acts: bool,
}

/// Another server's signals, as they were last heard.
#[derive(Debug, Clone)]
pub struct Heard {
    /// With every list that came so far, except for the accounts' known
    /// networks, of which only the tag is here.
    pub signals: Signals,
    /// Those as they are sent on to other servers: as text they take a
    /// fraction of the memory. None where they are not sent on.
    accounts: Option<Box<str>>,
    /// When, in Unix seconds.
    pub at: u64,
}

/// The known networks of `list` as they are kept; none when that fails, which
/// is logged.
fn text_of(list: &[Known]) -> Option<Box<str>> {
    match serde_json::to_string(list) {
        Ok(text) => Some(text.into_boxed_str()),
        Err(error) => {
            crate::console::log_warn!(
                "helper",
                "attack signals: known networks could not be written: {error}"
            );
            None
        }
    }
}

impl Heard {
    /// Which of its lists are here to be sent on.
    pub fn tags(&self) -> Tags {
        let tags = self.signals.tags();
        match self.accounts {
            Some(_) => tags,
            None => Tags {
                accounts: String::new(),
                ..tags
            },
        }
    }

    /// How old the signals are at `now`, in seconds.
    fn age(&self, now: u64) -> u64 {
        now.saturating_sub(self.at).saturating_add(self.signals.age)
    }

    /// Whether the server sent nothing for longer than its signals count.
    pub fn is_silent(&self, now: u64) -> bool {
        self.age(now) > STALE
    }

    /// Its failed sign-ins from unknown networks within WINDOW seconds of
    /// `now`.
    pub fn failures(&self, now: u64) -> u64 {
        self.failures_within(WINDOW, now)
    }

    /// The same within `seconds`, which are at most WINDOW.
    pub(super) fn failures_within(&self, seconds: u64, now: u64) -> u64 {
        if self.is_silent(now) {
            return 0;
        }
        let counted = (seconds / 60).saturating_sub(self.age(now) / 60);
        let counted = usize::try_from(counted).unwrap_or(usize::MAX);
        self.signals.failures.iter().take(counted).sum()
    }

    /// What the server's own clock shows at `now`.
    fn clock(&self, now: u64) -> u64 {
        self.signals.now.saturating_add(self.age(now))
    }

    /// How many addresses its firewall blocks by itself at `now`.
    pub fn blocks(&self, now: u64) -> u64 {
        let there = self.clock(now);
        let blocks = self.signals.blocks.list.iter().flatten();
        blocks.filter(|blocked| blocked.until > there).count() as u64
    }

    /// The addresses its firewall blocked by itself, each with the seconds
    /// that block still lasts here at `now`. None lasts longer from its
    /// beginning on than `rules` allow.
    pub fn blocked(&self, rules: &Rules, now: u64) -> impl Iterator<Item = (&Blocked, u64)> {
        let longest = rules.longest_block;
        let there = self.clock(now);
        self.signals
            .blocks
            .list
            .iter()
            .flatten()
            .map(move |blocked| {
                let until = blocked.until.min(blocked.since.saturating_add(longest));
                (blocked, until.saturating_sub(there).min(longest))
            })
            .filter(|(_blocked, left)| *left > 0)
    }

    /// The signals for a server that has `theirs` of the lists, as
    /// [`Signals::for_other`] gives them; none once the server is silent.
    pub fn for_other(
        &self,
        theirs: &Tags,
        room: &mut usize,
        now: u64,
    ) -> Result<Option<Signals>, String> {
        if self.is_silent(now) {
            return Ok(None);
        }
        let mut signals = self.signals.for_other(theirs, room);
        signals.age = self.age(now);
        if let Some(text) = &self.accounts
            && theirs.accounts != signals.accounts.tag
            && text.len() <= *room
        {
            *room -= text.len();
            let list = serde_json::from_str(text)
                .map_err(|error| format!("known networks could not be read: {error}"))?;
            signals.accounts.list = Some(list);
            signals.accounts.bytes = text.len();
        }
        Ok(Some(signals))
    }
}

/// What taking a server's signals brought that the service has to act on.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Taken {
    pub happened: Vec<Happened>,
    /// The VPN users Suricata locked there since this server unlocked them
    /// last.
    pub locked: Vec<String>,
}

/// What the known networks of an account are shared as.
fn shared(kind: Kind, name: &str, seen: &Seen) -> Option<(u64, Known)> {
    let day = |last: &u64| last / DAY;
    let newest = seen.networks.values().chain(seen.providers.values()).max();
    if newest.is_none() && seen.forgotten == 0 {
        return None;
    }
    let known = Known {
        kind,
        name: name.to_owned(),
        networks: seen
            .networks
            .iter()
            .map(|(network, last)| (network.clone(), day(last)))
            .collect(),
        providers: seen
            .providers
            .iter()
            .map(|(number, last)| (*number, day(last)))
            .collect(),
        forgotten: seen.forgotten,
    };
    let last_used = match newest {
        Some(newest) => day(newest),
        None => day(&seen.forgotten),
    };
    Some((last_used, known))
}

impl Guard {
    /// This server's signals at `now`, with `name` as its name and `blocks`
    /// as the addresses its firewall blocked by itself.
    pub fn signals(
        &mut self,
        name: &str,
        blocks: Vec<Blocked>,
        now: u64,
    ) -> Result<Signals, String> {
        let mut failures = vec![0; usize::try_from(WINDOW / 60).unwrap_or(0)];
        for (number, minute) in self.minutes.counted(WINDOW, now) {
            let age = usize::try_from(now / 60 - number).unwrap_or(usize::MAX);
            if let Some(count) = failures.get_mut(age) {
                *count += minute.failures;
            }
        }
        let accounts = match &self.shared {
            Some(part) => part.clone(),
            None => {
                let mut list: Vec<(u64, Known)> = self
                    .accounts
                    .iter()
                    .filter_map(|((kind, name), seen)| shared(*kind, name, seen))
                    .collect();
                list.sort_by_key(|(last_used, _known)| std::cmp::Reverse(*last_used));
                let list = list.into_iter().map(|(_last_used, known)| known).collect();
                let part = Part::of(list, MOST_ACCOUNTS)?;
                self.shared = Some(part.clone());
                part
            }
        };
        let marks = |mut list: Vec<Marked>| {
            list.sort_by_key(|marked| std::cmp::Reverse(marked.at));
            Part::of(list, MOST_MARKS)
        };
        let guessed = self
            .accounts
            .iter()
            .filter_map(|((kind, name), seen)| {
                let guess = seen.strikes.guessed.as_ref()?;
                (!guess.elsewhere).then(|| Marked {
                    kind: *kind,
                    name: name.clone(),
                    at: guess.at,
                })
            })
            .collect();
        let locked = self
            .state
            .locked
            .iter()
            .filter(|(_name, at)| now < **at + LOCKED_FOR)
            .map(|(name, at)| Marked {
                kind: Kind::Vpn,
                name: name.clone(),
                at: *at,
            })
            .collect();
        let mut struck: Vec<_> = self.struck.iter().collect();
        struck.sort_by_key(|(_account, (_failed, last))| std::cmp::Reverse(*last));
        let strikes = struck
            .into_iter()
            .map(|((kind, name), (failed, _last))| Struck {
                kind: *kind,
                name: name.clone(),
                failed: *failed,
            })
            .collect();
        Ok(Signals {
            id: self.state.id.clone(),
            name: name.to_owned(),
            now,
            age: 0,
            failures,
            guessed: marks(guessed)?,
            locked: marks(locked)?,
            strikes: Part::of(strikes, MOST_STRIKES)?,
            lockdown: self
                .state
                .lockdown
                .as_ref()
                .filter(|lockdown| !matches!(lockdown.by, By::Server { .. }))
                .map(|lockdown| LockedDown {
                    since: lockdown.since,
                    left: lockdown.until.map(|until| until.saturating_sub(now)),
                    why: lockdown.why.clone(),
                }),
            blocks: Part::of(blocks, MOST_BLOCKS)?,
            accounts,
        })
    }

    /// The signals of the other servers, by their IDs.
    pub fn heard(&self) -> &BTreeMap<String, Heard> {
        &self.others
    }

    /// Takes the signals another server sent at `now`, as
    /// [`Signals::received`] cut them. `exists` tells whether this server has
    /// an account. Signals without a list this server lacks
    /// are taken all the same, and the list comes the next time. Those that
    /// are older than the ones already here, as when two panels send them on,
    /// do nothing. With `rules` that do not act on other servers' signals,
    /// they are only kept, for the servers they are sent on to.
    pub fn take(
        &mut self,
        signals: Signals,
        rules: &Rules,
        exists: &dyn Fn(Kind, &str) -> bool,
        now: u64,
    ) -> Taken {
        let mut taken = Taken::default();
        if signals.id.is_empty() || signals.id == self.state.id {
            return taken;
        }
        let is_newer = |heard: &Heard| heard.signals.now > signals.now && !heard.is_silent(now);
        if self.others.get(&signals.id).is_some_and(is_newer) {
            return taken;
        }
        let mut signals = signals;
        let (before, kept) = match self.others.remove(&signals.id) {
            Some(heard) => (Some(heard.signals), heard.accounts),
            None => (None, None),
        };
        let before = before.as_ref();
        signals.blocks.settle(before.map(|before| &before.blocks));
        signals.guessed.settle(before.map(|before| &before.guessed));
        signals.locked.settle(before.map(|before| &before.locked));
        let strikes = before.map(|before| &before.strikes);
        let earlier = strikes.and_then(|part| part.list.as_ref());
        let new_strikes = signals.strikes.settle(strikes);
        signals
            .accounts
            .settle(before.map(|before| &before.accounts));
        signals.accounts.bytes = 0;
        let networks = signals.accounts.list.take();
        let accounts = match &networks {
            Some(list) => text_of(list),
            None => kept,
        };
        self.forget_spared(&signals);
        if !rules.signals {
            self.keep_heard(signals, accounts, now);
            return taken;
        }
        for known in networks.iter().flatten() {
            if exists(known.kind, &known.name) {
                self.learn(known, rules, now);
            }
        }
        if new_strikes && let (Some(earlier), Some(list)) = (earlier, &signals.strikes.list) {
            let counted: HashMap<(Kind, &str), u64> = earlier
                .iter()
                .map(|struck| ((struck.kind, struck.name.as_str()), struck.failed))
                .collect();
            for struck in list {
                let earlier = match counted.get(&(struck.kind, struck.name.as_str())) {
                    Some(earlier) if *earlier <= struck.failed => *earlier,
                    Some(_) | None => 0,
                };
                let more = struck.failed - earlier;
                if more > 0 && exists(struck.kind, &struck.name) {
                    let limited = self.strike(struck.kind, &struck.name, true, more, rules, now);
                    taken.happened.extend(limited);
                }
            }
        }
        let made = now.saturating_sub(signals.age);
        let here = |at: u64| made.saturating_sub(signals.now.saturating_sub(at));
        for marked in signals.guessed.list.iter().flatten() {
            let at = here(marked.at);
            if now <= at.saturating_add(MARKS_KEPT) && exists(marked.kind, &marked.name) {
                let guess = Guess {
                    at,
                    from: signals.name.clone(),
                    elsewhere: true,
                    lasts: rules.guessed == OnGuess::Lock,
                };
                taken
                    .happened
                    .extend(self.guessed(marked.kind, &marked.name, guess));
            }
        }
        for marked in signals.locked.list.iter().flatten() {
            let lifted = self
                .accounts
                .get(&(Kind::Vpn, marked.name.clone()))
                .is_some_and(|seen| here(marked.at) <= seen.unlocked);
            if !lifted && exists(Kind::Vpn, &marked.name) {
                taken.locked.push(marked.name.clone());
            }
        }
        self.follow(&signals, rules, now, &mut taken.happened);
        self.keep_heard(signals, accounts, now);
        self.weigh(rules, now, &mut taken.happened);
        taken
    }

    /// Keeps the signals a server sent at `now`, with its accounts' known
    /// networks as text, and forgets others where there are too many.
    fn keep_heard(&mut self, signals: Signals, accounts: Option<Box<str>>, now: u64) {
        let room = MOST_KEPT.saturating_sub(signals.bytes());
        let mut bytes: usize = self.others.values().map(|one| one.signals.bytes()).sum();
        while self.others.len() >= MOST_SERVERS || bytes > room {
            let oldest = self.others.iter().min_by_key(|(_id, heard)| heard.at);
            let Some((id, last)) = oldest.map(|(id, heard)| (id.clone(), heard.signals.bytes()))
            else {
                break;
            };
            self.others.remove(&id);
            bytes -= last;
        }
        let heard = Heard {
            signals,
            accounts,
            at: now,
        };
        self.others.insert(heard.signals.id.clone(), heard);
    }

    /// Drops the known networks the server `id` told, which are recorded here
    /// by now, because this server sends them on to no other one.
    pub fn drop_networks_of(&mut self, id: &str) {
        if let Some(heard) = self.others.get_mut(id) {
            heard.accounts = None;
        }
    }

    /// Forgets the other servers' signals, so that each sends all its lists
    /// again.
    pub fn hear_anew(&mut self) {
        self.others.clear();
    }

    /// Forgets the signals of the server `id`, as after an owner removed it,
    /// and ends the lockdown here that follows its own; the one that ended.
    pub fn forget_server(&mut self, id: &str, now: u64) -> Option<Lockdown> {
        self.others.remove(id);
        let before = self.state.spared.len();
        self.state.spared.retain(|spared| spared.server != id);
        self.changed |= before != self.state.spared.len();
        match &self.state.lockdown {
            Some(Lockdown {
                by: By::Server { id: followed, .. },
                ..
            }) if followed == id => self.end_lockdown(false, now),
            Some(_) | None => None,
        }
    }

    /// Whether it is known here which addresses the server `id` blocks.
    pub fn tells_blocks(&self, id: &str) -> bool {
        self.others
            .get(id)
            .is_some_and(|heard| heard.signals.blocks.list.is_some())
    }

    /// The addresses the other servers' firewalls blocked by themselves, each
    /// with the servers whose block still lasts at `now`. A block an admin
    /// lifted here is left out.
    pub fn blocks_elsewhere(&self, rules: &Rules, now: u64) -> BTreeMap<String, Vec<Elsewhere>> {
        let mut found: BTreeMap<String, Vec<Elsewhere>> = BTreeMap::new();
        for (id, heard) in &self.others {
            for (blocked, left) in heard.blocked(rules, now) {
                if self
                    .state
                    .spared
                    .iter()
                    .any(|spared| spared.is(id, blocked))
                {
                    continue;
                }
                let elsewhere = Elsewhere {
                    server: id.clone(),
                    name: heard.signals.name.clone(),
                    why: blocked.why.clone(),
                    left,
                };
                found
                    .entry(blocked.network.clone())
                    .or_default()
                    .push(elsewhere);
            }
        }
        found
    }

    /// Remembers that an admin lifted a block here at `now`, so that no other
    /// server's block of a network that `overlaps` it is made here again.
    pub fn spare(&mut self, overlaps: &dyn Fn(&str) -> bool, now: u64) {
        for (id, heard) in &self.others {
            for blocked in heard.signals.blocks.list.iter().flatten() {
                let known = self
                    .state
                    .spared
                    .iter()
                    .any(|spared| spared.is(id, blocked));
                if !known && overlaps(&blocked.network) {
                    self.state.spared.push(Spared {
                        server: id.clone(),
                        network: blocked.network.clone(),
                        since: blocked.since,
                        at: now,
                    });
                    self.changed = true;
                }
            }
        }
    }

    /// Forgets that an admin lifted here those blocks which the server that
    /// sent `signals` no longer has.
    fn forget_spared(&mut self, signals: &Signals) {
        let Some(list) = &signals.blocks.list else {
            return;
        };
        let before = self.state.spared.len();
        self.state.spared.retain(|spared| {
            spared.server != signals.id
                || list.iter().any(|blocked| spared.is(&signals.id, blocked))
        });
        self.changed |= before != self.state.spared.len();
    }

    /// Follows the lockdown of the server that sent `signals`: begins one
    /// here, brings its end up to date, or ends it. A server that only
    /// alerts, still records, or whose admin just ended a lockdown begins
    /// none.
    fn follow(&mut self, signals: &Signals, rules: &Rules, now: u64, happened: &mut Vec<Happened>) {
        let theirs = match &self.state.lockdown {
            Some(lockdown) => match &lockdown.by {
                By::Server { id, .. } if *id == signals.id => true,
                By::Itself | By::Admin { .. } | By::Server { .. } => return,
            },
            None => false,
        };
        let Some(there) = &signals.lockdown else {
            if theirs {
                happened.extend(self.end_lockdown(false, now).map(Happened::LockdownOver));
            }
            return;
        };
        if !theirs && (rules.action != Action::Lockdown || self.locks_from(rules, now).is_some()) {
            return;
        }
        let by = By::Server {
            id: signals.id.clone(),
            name: signals.name.clone(),
            since: there.since,
        };
        let why = format!("{} is locked down: {}", signals.name, there.why);
        let left = there.left.map(|left| left.saturating_sub(signals.age));
        self.lock_down(by, &why, left, now);
        if !theirs {
            happened.push(Happened::LockedDown);
        }
    }

    /// Whether the lockdown in force follows a server that sent no signals
    /// for LOST seconds, so that nothing ends it any longer.
    pub(super) fn is_lost(&self, now: u64) -> bool {
        let Some(lockdown) = &self.state.lockdown else {
            return false;
        };
        let By::Server { id, .. } = &lockdown.by else {
            return false;
        };
        let last = match self.others.get(id) {
            Some(heard) => heard.at,
            None => lockdown.since,
        };
        lockdown.until.is_none() && now > last.saturating_add(LOST)
    }

    /// Records where an account signed in from on another server.
    fn learn(&mut self, known: &Known, rules: &Rules, now: u64) {
        let key = (known.kind, known.name.clone());
        let before = match self.accounts.get(&key) {
            Some(seen) => seen.clone(),
            None => Seen::default(),
        };
        let mut seen = before.clone();
        if known.forgotten > seen.forgotten {
            let since = known.forgotten.min(now);
            seen.networks.retain(|_network, last| *last > since);
            seen.providers.retain(|_number, last| *last > since);
            seen.browsers.retain(|_digest, last| *last > since);
            seen.forgotten = since;
        }
        let settled = seen.forgotten.max(seen.removed);
        let counts = |day: u64| {
            let at = day.saturating_mul(DAY);
            (at > settled && at <= now && rules.still_known(at, now)).then_some(at)
        };
        for (network, day) in &known.networks {
            if let Some(at) = counts(*day)
                && crate::net::Network::parse(network).is_ok()
            {
                let last = seen.networks.entry(network.clone()).or_insert(at);
                *last = at.max(*last);
            }
        }
        for (number, day) in &known.providers {
            if let Some(at) = counts(*day) {
                let last = seen.providers.entry(*number).or_insert(at);
                *last = at.max(*last);
            }
        }
        keep_newest(&mut seen.networks, MOST_NETWORKS);
        keep_newest(&mut seen.providers, MOST_NETWORKS);
        if seen != before {
            self.accounts.insert(key, seen);
            self.shared = None;
            self.changed = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{NOW, failed, guard, rules, sign_in, signed_in, spray};
    use super::super::{KNOWN_FOR, Noted, Pause, TRUCE};
    use super::*;
    use crate::testdir::TestDir;

    fn everyone(_kind: Kind, _name: &str) -> bool {
        true
    }

    fn told(guard: &mut Guard, name: &str, now: u64) -> Signals {
        guard.signals(name, Vec::new(), now).unwrap()
    }

    fn strikes(signals: &Signals) -> &[Struck] {
        signals.strikes.list.as_deref().unwrap()
    }

    fn marks(part: &Part<Marked>) -> &[Marked] {
        part.list.as_deref().unwrap()
    }

    /// The block of 198.51.100.`n` from `since` to `until`.
    fn blocked(n: u32, since: u64, until: u64) -> Blocked {
        Blocked {
            network: format!("198.51.100.{n}/32"),
            since,
            until,
            why: "banned 3 times within 1 day".to_owned(),
        }
    }

    /// Two servers that recorded for a year.
    fn two(dirs: &[TestDir; 2]) -> [Guard; 2] {
        [guard(&dirs[0]), guard(&dirs[1])]
    }

    fn dirs() -> [TestDir; 2] {
        [TestDir::new(), TestDir::new()]
    }

    /// The signals `guard` has of the server `id`, whole as it sends them on.
    fn kept(guard: &Guard, id: &str) -> Signals {
        let heard = &guard.heard()[id];
        let mut room = MOST_IN_ALL;
        let sent = heard.for_other(&Tags::default(), &mut room, heard.at);
        sent.unwrap().unwrap()
    }

    #[test]
    fn failed_sign_ins_on_two_servers_count_together() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        assert_eq!(spray(&mut one, &rules(), 30, NOW), []);
        assert_eq!(spray(&mut two, &rules(), 19, NOW + 60), []);
        let signals = told(&mut one, "vpn-1", NOW + 60);
        assert_eq!(signals.failures[..3], [0, 30, 0]);
        let taken = two.take(signals.clone(), &rules(), &everyone, NOW + 60);
        assert_eq!(taken.happened, []);
        assert_eq!(two.failures(&rules(), NOW + 60), 49);
        let deaf = Rules {
            signals: false,
            ..rules()
        };
        assert_eq!(two.failures(&deaf, NOW + 60), 19);
        assert_eq!(
            two.note(&failed("sam", "192.0.2.1"), &rules(), NOW + 61),
            [Happened::LockedDown]
        );
        let why = &two.state.lockdown.as_ref().unwrap().why;
        assert_eq!(
            why,
            "50 failed sign-ins within 10 minutes (20 with 20 names from 20 networks, 30 on vpn-1)"
        );
        let heard = Heard {
            signals,
            accounts: None,
            at: NOW + 60,
        };
        assert_eq!(heard.failures(NOW + 60 + STALE), 30);
        assert_eq!(heard.failures(NOW + 60 + STALE + 1), 0);
        let old = Heard {
            signals: Signals {
                failures: vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 512],
                ..Signals::default()
            },
            accounts: None,
            at: NOW,
        };
        assert_eq!(old.failures(NOW + 59), 1023);
        assert_eq!(old.failures(NOW + 60), 511);
        assert_eq!(old.failures(NOW + 120), 255);
    }

    #[test]
    fn a_server_s_own_signals_do_nothing_when_they_come_back() {
        let dir = TestDir::new();
        let mut one = guard(&dir);
        spray(&mut one, &rules(), 30, NOW);
        let own = told(&mut one, "vpn-1", NOW);
        assert_eq!(one.take(own, &rules(), &everyone, NOW), Taken::default());
        assert!(one.heard().is_empty());
        let nameless = Signals::default();
        assert_eq!(
            one.take(nameless, &rules(), &everyone, NOW),
            Taken::default()
        );
        assert!(one.heard().is_empty());
    }

    #[test]
    fn failed_sign_ins_elsewhere_count_against_the_same_account_once() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let noted = failed("sam", "198.51.100.4");
        for _failure in 0..4 {
            one.note(&noted, &rules(), NOW);
        }
        let first = told(&mut one, "vpn-1", NOW);
        assert_eq!(
            two.take(first.clone(), &rules(), &everyone, NOW).happened,
            []
        );
        for _failure in 0..5 {
            one.note(&noted, &rules(), NOW + 5);
        }
        let second = told(&mut one, "vpn-1", NOW + 5);
        assert_eq!(strikes(&second)[0].failed, 9);
        for _again in 0..3 {
            let taken = two.take(second.clone(), &rules(), &everyone, NOW + 10);
            assert_eq!(taken.happened, []);
        }
        for _failure in 0..4 {
            assert_eq!(two.note(&noted, &rules(), NOW + 11), []);
        }
        let own = told(&mut two, "vpn-2", NOW + 11);
        let own = strikes(&own)[0].failed;
        assert_eq!(own, 4, "what others counted is not told on");
        let limited = Happened::Limited {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
            until: NOW + 12 + 900,
        };
        assert_eq!(two.note(&noted, &rules(), NOW + 12), [limited]);
        let lena = Struck {
            kind: Kind::Vpn,
            name: "lena".to_owned(),
            failed: 10,
        };
        let restarted = |now: u64| Signals {
            now,
            strikes: Part::of(vec![lena.clone()], MOST_STRIKES).unwrap(),
            ..second.clone()
        };
        let strangers = |_kind: Kind, _name: &str| false;
        let taken = two.take(restarted(NOW + 20), &rules(), &strangers, NOW + 20);
        assert_eq!(taken.happened, [], "there is no such account here");
        let first = Signals {
            now: NOW + 21,
            ..first
        };
        two.take(first, &rules(), &everyone, NOW + 21);
        let taken = two.take(restarted(NOW + 22), &rules(), &everyone, NOW + 22);
        assert!(
            matches!(&taken.happened[..], [Happened::Limited { name, .. }] if name == "lena"),
            "{taken:?}"
        );
    }

    #[test]
    fn known_networks_spread_to_the_servers_that_have_the_account() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        one.note(&signed_in("sam", "203.0.113.7"), &rules(), NOW + 500);
        one.note(&signed_in("lena", "203.0.113.7"), &rules(), NOW + 500);
        let only_sam = |_kind: Kind, name: &str| name == "sam";
        let signals = told(&mut one, "vpn-1", NOW + 600);
        two.take(signals.clone(), &rules(), &only_sam, NOW + 600);
        let sam = sign_in("sam", "203.0.113.99");
        assert!(two.knows(&sam, None, &rules(), NOW + 600));
        assert!(!two.has_account(Kind::Vpn, "lena"));
        let day_after = NOW + DAY + 50;
        assert!(two.knows(&sam, None, &rules(), NOW + KNOWN_FOR));
        assert!(!two.knows(&sam, None, &rules(), NOW + KNOWN_FOR + 1));
        one.note(&signed_in("sam", "203.0.113.7"), &rules(), day_after);
        let later = told(&mut one, "vpn-1", day_after);
        assert_ne!(later.accounts.tag, signals.accounts.tag);
        two.take(later.clone(), &rules(), &only_sam, day_after);
        assert!(two.knows(&sam, None, &rules(), NOW + KNOWN_FOR + 1));
        let removed = Noted::Removed {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
        };
        two.note(&removed, &rules(), day_after + 5);
        two.take(later, &rules(), &only_sam, day_after + 10);
        assert!(
            !two.knows(&sam, None, &rules(), day_after + 10),
            "the new sam is someone else"
        );
        let next = told(&mut one, "vpn-1", day_after + 20);
        assert_eq!(next.accounts.list.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn what_one_server_forgets_the_others_forget() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        one.note(&signed_in("sam", "203.0.113.7"), &rules(), NOW + 500);
        two.note(&signed_in("sam", "198.51.100.4"), &rules(), NOW + 500);
        let signals = told(&mut one, "vpn-1", NOW + 600);
        two.take(signals, &rules(), &everyone, NOW + 600);
        let back = told(&mut two, "vpn-2", NOW + 600);
        one.take(back.clone(), &rules(), &everyone, NOW + 600);
        let places = [
            sign_in("sam", "203.0.113.7"),
            sign_in("sam", "198.51.100.4"),
        ];
        for place in &places {
            assert!(one.knows(place, None, &rules(), NOW + 700));
            assert!(two.knows(place, None, &rules(), NOW + 700));
        }
        let forgotten = Noted::Forgotten {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
        };
        one.note(&forgotten, &rules(), NOW + 800);
        one.take(back, &rules(), &everyone, NOW + 810);
        let signals = told(&mut one, "vpn-1", NOW + 810);
        two.take(signals, &rules(), &everyone, NOW + 810);
        for place in &places {
            assert!(!one.knows(place, None, &rules(), NOW + 820));
            assert!(!two.knows(place, None, &rules(), NOW + 820));
        }
    }

    #[test]
    fn a_guessed_password_locks_the_account_everywhere_until_each_lifts_it() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let guessed = Noted::Guessed {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
            from: "198.51.100.4".to_owned(),
        };
        one.note(&guessed, &rules(), NOW);
        let signals = told(&mut one, "vpn-1", NOW + 7);
        assert_eq!(marks(&signals.guessed)[0].at, NOW);
        let taken = two.take(signals.clone(), &rules(), &everyone, NOW + 7);
        assert_eq!(
            taken.happened,
            [Happened::Guessed {
                kind: Kind::Vpn,
                name: "sam".to_owned(),
                from: "vpn-1".to_owned(),
            }]
        );
        assert_eq!(marks(&told(&mut two, "vpn-2", NOW + 7).guessed), []);
        let paused = two.paused(Kind::Vpn, "sam", NOW + 90 * DAY);
        assert_eq!(paused, Some(Pause::Account(None)));
        let cleared = Noted::Cleared {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
        };
        two.note(&cleared, &rules(), NOW + 10);
        let again = Signals {
            now: NOW + 17,
            ..signals
        };
        let taken = two.take(again, &rules(), &everyone, NOW + 17);
        assert_eq!(taken.happened, [], "an admin lifted that one here");
        assert_eq!(two.paused(Kind::Vpn, "sam", NOW + 17), None);
        for late in [NOW + 400 * DAY, NOW + MARKS_KEPT + DAY] {
            two.tick(&rules(), late);
            let signals = told(&mut one, "vpn-1", late);
            assert_eq!(marks(&signals.guessed)[0].at, NOW);
            let taken = two.take(signals, &rules(), &everyone, late);
            assert_eq!(taken.happened, [], "it is still that one");
        }
    }

    #[test]
    fn what_was_forgotten_here_stays_so_once_networks_are_known_for_longer() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let [short, long] = [30, 700].map(|days| Rules {
            known_for: days * DAY,
            ..rules()
        });
        one.note(&signed_in("sam", "203.0.113.7"), &long, NOW);
        let forgotten = Noted::Forgotten {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
        };
        two.note(&forgotten, &short, NOW + DAY);
        let later = NOW + 40 * DAY;
        assert_eq!(two.tick(&short, later), []);
        let signals = told(&mut one, "vpn-1", later);
        two.take(signals.clone(), &long, &everyone, later);
        let sam = sign_in("sam", "203.0.113.7");
        assert!(one.knows(&sam, None, &long, later));
        assert!(!two.knows(&sam, None, &long, later));
        let third = TestDir::new();
        for (rules, learned) in [(&short, false), (&long, true)] {
            let mut three = guard(&third);
            three.take(signals.clone(), rules, &everyone, later);
            assert_eq!(three.has_account(Kind::Vpn, "sam"), learned);
        }
    }

    #[test]
    fn a_user_suricata_locked_is_told_on_for_a_day_unless_unlocked_since() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let locked = Noted::Locked {
            name: "sam".to_owned(),
        };
        one.note(&locked, &rules(), NOW);
        let signals = told(&mut one, "vpn-1", NOW + 30);
        let taken = two.take(signals.clone(), &rules(), &everyone, NOW + 30);
        assert_eq!(taken.locked, ["sam"]);
        let none = two.take(
            signals.clone().without_locked(),
            &rules(),
            &everyone,
            NOW + 35,
        );
        assert_eq!(none.locked, [""; 0]);
        two.take(signals.clone(), &rules(), &everyone, NOW + 36);
        let unsent = signals.for_other(&signals.tags(), &mut 0);
        assert_eq!(unsent.locked.list, None);
        let again = two.take(unsent, &rules(), &everyone, NOW + 37);
        assert_eq!(again.locked, ["sam"], "the list is here already");
        let unlocked = Noted::Unlocked {
            name: "sam".to_owned(),
        };
        two.note(&unlocked, &rules(), NOW + 40);
        let later = told(&mut one, "vpn-1", NOW + 50);
        let after = two.take(later, &rules(), &everyone, NOW + 50);
        assert_eq!(after.locked, [""; 0]);
        let day_after = told(&mut one, "vpn-1", NOW + LOCKED_FOR);
        assert_eq!(marks(&day_after.locked), []);
        one.note(&locked, &rules(), NOW + 60);
        one.note(&unlocked, &rules(), NOW + 61);
        assert_eq!(marks(&told(&mut one, "vpn-1", NOW + 62).locked), []);
    }

    #[test]
    fn a_server_follows_another_s_lockdown_to_its_end() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        assert_eq!(spray(&mut one, &rules(), 50, NOW), [Happened::LockedDown]);
        let signals = told(&mut one, "vpn-1", NOW + 100);
        let there = signals.lockdown.clone().unwrap();
        assert_eq!((there.since, there.left), (NOW, Some(800)));
        let deaf = Rules {
            action: Action::Alert,
            ..rules()
        };
        two.take(signals.clone(), &deaf, &everyone, NOW + 100);
        assert_eq!(two.state.lockdown, None);
        let quiet = Signals {
            failures: Vec::new(),
            ..signals
        };
        let taken = two.take(quiet.clone(), &rules(), &everyone, NOW + 100);
        assert_eq!(taken.happened, [Happened::LockedDown]);
        let here = two.state.lockdown.clone().unwrap();
        assert_eq!(here.until, Some(NOW + 900));
        assert!(
            here.why
                .starts_with("vpn-1 is locked down: 50 failed sign-ins"),
            "{}",
            here.why
        );
        assert_eq!(
            told(&mut two, "vpn-2", NOW + 101).lockdown,
            None,
            "only a server's own lockdown is told on"
        );
        let longer = Signals {
            lockdown: Some(LockedDown {
                left: Some(5000),
                ..there.clone()
            }),
            ..quiet.clone()
        };
        let taken = two.take(longer.clone(), &rules(), &everyone, NOW + 110);
        assert_eq!(taken.happened, []);
        assert_eq!(two.state.lockdown.as_ref().unwrap().until, Some(NOW + 5110));
        let over = Signals {
            lockdown: None,
            ..quiet.clone()
        };
        let taken = two.take(over.clone(), &rules(), &everyone, NOW + 120);
        assert!(
            matches!(taken.happened[..], [Happened::LockdownOver(_)]),
            "{taken:?}"
        );
        two.take(longer.clone(), &rules(), &everyone, NOW + 130);
        assert!(two.end_lockdown(true, NOW + 140).is_some());
        let taken = two.take(longer.clone(), &rules(), &everyone, NOW + 150);
        assert_eq!(taken.happened, [], "an admin ended it here");
        let taken = two.take(longer, &rules(), &everyone, NOW + 140 + TRUCE);
        assert_eq!(taken.happened, [Happened::LockedDown]);
        let by_admin = By::Admin {
            name: "alex".to_owned(),
        };
        two.lock_down(by_admin.clone(), "by hand", None, NOW + 200 + TRUCE);
        two.take(over, &rules(), &everyone, NOW + 210 + TRUCE);
        assert_eq!(two.state.lockdown.as_ref().unwrap().by, by_admin);
    }

    #[test]
    fn a_lockdown_without_an_end_ends_when_its_server_falls_silent() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let by = By::Admin {
            name: "alex".to_owned(),
        };
        one.lock_down(by, "alex locked it down", None, NOW);
        let signals = told(&mut one, "vpn-1", NOW);
        let taken = two.take(signals, &rules(), &everyone, NOW);
        assert_eq!(taken.happened, [Happened::LockedDown]);
        assert_eq!(two.tick(&rules(), NOW + LOST), []);
        let happened = two.tick(&rules(), NOW + LOST + 1);
        assert!(
            matches!(happened[..], [Happened::LockdownOver(_)]),
            "{happened:?}"
        );
        let deaf = Rules {
            signals: false,
            ..rules()
        };
        let signals = told(&mut one, "vpn-1", NOW + 2000);
        two.take(signals, &rules(), &everyone, NOW + 2000);
        assert!(two.state.lockdown.is_some());
        assert_eq!(two.tick(&deaf, NOW + 2001).len(), 1);
    }

    #[test]
    fn lists_go_only_to_servers_that_lack_them_and_as_they_fit() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        one.note(&signed_in("sam", "203.0.113.7"), &rules(), NOW);
        let block = |n: u32| blocked(n, NOW, NOW + 4000);
        let blocks = vec![block(1), block(2)];
        let signals = one.signals("vpn-1", blocks.clone(), NOW).unwrap();
        let empty = signals.guessed.bytes * 3;
        let mut room = empty + signals.accounts.bytes;
        let sent = signals.for_other(&Tags::default(), &mut room);
        assert_eq!(sent.blocks.list, None, "it does not fit");
        assert_eq!((sent.accounts.clone(), room), (signals.accounts.clone(), 0));
        two.take(sent, &rules(), &everyone, NOW);
        let theirs = two.heard()[&signals.id].tags();
        assert_eq!(theirs.blocks, "", "it did not come yet");
        let mut room = MOST_IN_ALL;
        let sent = signals.for_other(&theirs, &mut room);
        assert_eq!(sent.blocks, signals.blocks);
        assert_eq!(sent.accounts.list, None);
        assert_eq!(MOST_IN_ALL - room, signals.blocks.bytes);
        two.take(sent, &rules(), &everyone, NOW + 10);
        assert_eq!(kept(&two, &signals.id), signals);
        let theirs = two.heard()[&signals.id].tags();
        let mut room = MOST_IN_ALL;
        let sent = signals.for_other(&theirs, &mut room);
        assert_eq!((&sent.blocks.list, &sent.accounts.list), (&None, &None));
        assert_eq!(room, MOST_IN_ALL);
        two.take(sent, &rules(), &everyone, NOW + 20);
        assert_eq!(kept(&two, &signals.id), signals);
        let own = rules();
        let left = |now: u64| -> Vec<u64> {
            let blocked = two.heard()[&signals.id].blocked(&own, now);
            blocked.map(|(_blocked, left)| left).collect()
        };
        assert_eq!(left(NOW + 20), [4000, 4000]);
        assert_eq!(left(NOW + 20 + 3999), [1, 1]);
        assert_eq!(left(NOW + 20 + 4000), [0; 0]);
        let many: Vec<Blocked> = (0..5000).map(block).collect();
        let most = one.signals("vpn-1", many, NOW).unwrap();
        let count = most.blocks.list.as_ref().unwrap().len();
        assert!((1000..5000).contains(&count), "{count}");
        assert!(most.blocks.bytes <= MOST_BLOCKS);
    }

    #[test]
    fn known_networks_are_kept_only_to_be_sent_on() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        one.note(&signed_in("sam", "203.0.113.7"), &rules(), NOW);
        let signals = told(&mut one, "vpn-1", NOW);
        two.take(signals.clone(), &rules(), &everyone, NOW);
        let heard = &two.heard()[&signals.id];
        assert_eq!(heard.signals.accounts.list, None);
        assert_eq!(heard.tags(), signals.tags());
        assert_eq!(kept(&two, &signals.id), signals);
        two.drop_networks_of(&signals.id);
        let sam = sign_in("sam", "203.0.113.7");
        assert!(two.knows(&sam, None, &rules(), NOW));
        let heard = &two.heard()[&signals.id];
        assert_eq!(heard.signals.tags(), signals.tags(), "they came already");
        assert_eq!(heard.tags().accounts, "", "there are none to send on");
        assert_eq!(kept(&two, &signals.id).accounts.list, None);
        two.take(signals.clone(), &rules(), &everyone, NOW + 10);
        assert_eq!(kept(&two, &signals.id), signals);
    }

    #[test]
    fn another_server_s_signals_take_no_more_room_than_they_may() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let block = |n: u32| blocked(n, NOW, NOW + 4000);
        let mut long = one.signals("vpn-1", Vec::new(), NOW).unwrap();
        long.failures = vec![1; 5000];
        long.blocks.tag = "x".repeat(MOST_ID + 1);
        long.blocks.list = Some((0..5000).map(block).collect());
        let signals = long.received().unwrap();
        assert_eq!(signals.failures, [1; 10]);
        assert!(signals.failures.capacity() < 5000);
        assert_eq!(signals.blocks.tag, "");
        let text = serde_json::to_string(&signals.blocks.list).unwrap();
        assert_eq!(signals.blocks.bytes, text.len());
        assert!((MOST_BLOCKS - 200..=MOST_BLOCKS).contains(&text.len()));
        let longest = MOST_KEPT / signals.bytes();
        assert!(longest < MOST_SERVERS, "{longest}");
        for number in 0..longest + 5 {
            let signals = Signals {
                id: format!("server {number}"),
                ..signals.clone()
            };
            two.take(signals, &rules(), &everyone, NOW + number as u64);
        }
        assert_eq!(two.heard().len(), longest);
        assert!(!two.heard().contains_key("server 4"));
        assert!(two.heard().contains_key("server 5"));
        let nameless = Signals {
            id: "x".repeat(MOST_ID + 1),
            ..signals
        };
        assert_eq!(nameless.received().unwrap().id, "");
        let many = format!("{{\"servers\":[{}]}}", vec!["{}"; 1000].join(","));
        let offer: Offer = serde_json::from_str(&many).unwrap();
        assert_eq!(offer.servers.len(), MOST_SERVERS);
    }

    #[test]
    fn older_signals_that_come_by_another_way_do_nothing() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let noted = failed("sam", "198.51.100.4");
        one.note(&noted, &rules(), NOW);
        let older = told(&mut one, "vpn-1", NOW);
        one.note(&noted, &rules(), NOW + 9);
        let newer = told(&mut one, "vpn-1", NOW + 10);
        two.take(newer.clone(), &rules(), &everyone, NOW + 10);
        let mut late = older.clone();
        late.age = 12;
        two.take(late, &rules(), &everyone, NOW + 12);
        assert_eq!(kept(&two, &newer.id), newer);
        assert_eq!(two.failures(&rules(), NOW + 12), 2);
        let set_back = NOW + 10 + STALE + 1;
        two.take(older.clone(), &rules(), &everyone, set_back);
        assert_eq!(
            kept(&two, &newer.id),
            older,
            "a clock that was set back does not silence a server for good"
        );
    }

    #[test]
    fn signals_sent_on_count_from_when_they_were_made() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let third = TestDir::new();
        let mut three = guard(&third);
        spray(&mut one, &rules(), 50, NOW);
        let blocks = vec![blocked(1, NOW, NOW + 4000)];
        // The first server's clock is an hour behind.
        let mut signals = one.signals("vpn-1", blocks, NOW + 100).unwrap();
        signals.now -= 3600;
        for block in signals.blocks.list.iter_mut().flatten() {
            block.since -= 3600;
            block.until -= 3600;
        }
        two.take(signals.clone(), &rules(), &everyone, NOW + 100);
        let heard = &two.heard()[&signals.id];
        let sent = heard
            .for_other(&Tags::default(), &mut MOST_IN_ALL.clone(), NOW + 180)
            .unwrap()
            .unwrap();
        assert_eq!(sent.age, 80);
        let silent = heard.for_other(&Tags::default(), &mut 0, NOW + 100 + STALE + 1);
        assert_eq!(silent.unwrap(), None);
        let taken = three.take(sent, &rules(), &everyone, NOW + 180);
        assert_eq!(taken.happened, [Happened::LockedDown]);
        assert_eq!(
            three.state.lockdown.as_ref().unwrap().until,
            Some(NOW + 900)
        );
        let heard = &three.heard()[&signals.id];
        assert_eq!(heard.failures(NOW + 180), 50);
        assert!(!heard.is_silent(NOW + 100 + STALE));
        assert!(heard.is_silent(NOW + 100 + STALE + 1));
        let own = rules();
        let blocked = heard.blocked(&own, NOW + 180);
        let left: Vec<u64> = blocked.map(|(_, left)| left).collect();
        assert_eq!(left, [4000 - 180]);
    }

    #[test]
    fn a_block_of_another_server_lasts_here_as_long_as_the_setting_allows() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let list = vec![blocked(1, NOW, NOW + 60 * DAY)];
        let signals = one.signals("vpn-1", list, NOW).unwrap();
        two.take(signals, &rules(), &everyone, NOW);
        for (longest, left) in [
            (7, [Some(7), Some(2), None]),
            (30, [Some(30), Some(25), Some(22)]),
            (365, [Some(60), Some(55), Some(52)]),
        ] {
            let rules = Rules {
                longest_block: longest * DAY,
                ..rules()
            };
            let after = [0, 5, 8].map(|days| {
                two.blocks_elsewhere(&rules, NOW + days * DAY)
                    .remove("198.51.100.1/32")
                    .map(|servers| servers[0].left / DAY)
            });
            assert_eq!(after, left, "{longest}");
        }
        for heard in two.heard().values() {
            let there = [59, 60].map(|days| heard.blocks(NOW + days * DAY));
            assert_eq!(there, [1, 0], "that server blocks it for 60 days");
        }
    }

    #[test]
    fn a_block_an_admin_lifted_here_is_not_made_again() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        let elsewhere = |guard: &Guard, now: u64| -> Vec<String> {
            guard.blocks_elsewhere(&rules(), now).into_keys().collect()
        };
        let list = vec![blocked(1, NOW, NOW + 4000), blocked(2, NOW, NOW + 5000)];
        let signals = one.signals("vpn-1", list, NOW).unwrap();
        let id = signals.id.clone();
        assert!(!two.tells_blocks(&id));
        two.take(signals, &rules(), &everyone, NOW);
        assert!(two.tells_blocks(&id));
        let both = ["198.51.100.1/32", "198.51.100.2/32"];
        assert_eq!(elsewhere(&two, NOW), both);
        assert_eq!(
            two.blocks_elsewhere(&rules(), NOW + 1000)[both[0]],
            [Elsewhere {
                server: id.clone(),
                name: "vpn-1".to_owned(),
                why: "banned 3 times within 1 day".to_owned(),
                left: 3000,
            }]
        );
        two.spare(&|network: &str| network == both[0], NOW + 10);
        assert_eq!(elsewhere(&two, NOW + 10), both[1..]);
        two.save().unwrap();
        let mut two = Guard::open(&dirs[1].path().join(crate::guard::FILE)).unwrap();
        let later = vec![blocked(1, NOW + 5000, NOW + 9000)];
        let same = one.signals("vpn-1", vec![blocked(1, NOW, NOW + 4500)], NOW + 20);
        two.take(same.unwrap(), &rules(), &everyone, NOW + 20);
        assert_eq!(elsewhere(&two, NOW + 20), [""; 0], "it only lasts longer");
        two.take(
            one.signals("vpn-1", later, NOW + 5000).unwrap(),
            &rules(),
            &everyone,
            NOW + 5000,
        );
        assert_eq!(elsewhere(&two, NOW + 5000), both[..1], "it is a new block");
        assert_eq!(two.state.spared, []);
    }

    #[test]
    fn a_server_that_is_removed_takes_its_lockdown_with_it() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        spray(&mut one, &rules(), 50, NOW);
        let signals = told(&mut one, "vpn-1", NOW);
        two.take(signals.clone(), &rules(), &everyone, NOW);
        assert_eq!(two.forget_server("another", NOW + 1), None);
        assert!(two.state.lockdown.is_some());
        assert!(two.forget_server(&signals.id, NOW + 1).is_some());
        assert_eq!(two.state.lockdown, None);
        assert!(two.heard().is_empty());
    }

    #[test]
    fn signals_are_only_kept_where_they_are_not_acted_on() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        one.note(&signed_in("sam", "203.0.113.7"), &rules(), NOW);
        spray(&mut one, &rules(), 50, NOW);
        let signals = told(&mut one, "vpn-1", NOW);
        let deaf = Rules {
            signals: false,
            ..rules()
        };
        let taken = two.take(signals.clone(), &deaf, &everyone, NOW);
        assert_eq!(taken, Taken::default());
        let sam = sign_in("sam", "203.0.113.7");
        assert!(!two.knows(&sam, None, &rules(), NOW));
        assert_eq!(two.state.lockdown, None);
        assert_eq!(kept(&two, &signals.id), signals);
        two.hear_anew();
        let taken = two.take(signals, &rules(), &everyone, NOW + 5);
        assert_eq!(taken.happened, [Happened::LockedDown]);
        assert!(two.knows(&sam, None, &rules(), NOW + 5));
    }

    #[test]
    fn numbers_no_server_has_do_no_harm() {
        let dirs = dirs();
        let [mut one, mut two] = two(&dirs);
        one.note(&signed_in("sam", "203.0.113.7"), &rules(), NOW);
        let marked = Marked {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
            at: u64::MAX,
        };
        let struck = |failed: u64| Struck {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
            failed,
        };
        for (now, age) in [(NOW, 0), (u64::MAX, u64::MAX), (0, u64::MAX), (u64::MAX, 0)] {
            for failed in [1, u64::MAX] {
                let hostile = Signals {
                    now,
                    age,
                    failures: vec![u64::MAX; 400],
                    lockdown: Some(LockedDown {
                        since: u64::MAX,
                        left: Some(u64::MAX),
                        why: "why".to_owned(),
                    }),
                    guessed: Part::of(vec![marked.clone()], MOST_MARKS).unwrap(),
                    locked: Part::of(vec![marked.clone()], MOST_MARKS).unwrap(),
                    strikes: Part::of(vec![struck(failed)], MOST_STRIKES).unwrap(),
                    blocks: Part::of(vec![blocked(1, u64::MAX, u64::MAX)], MOST_BLOCKS).unwrap(),
                    accounts: Part::of(
                        vec![Known {
                            kind: Kind::Vpn,
                            name: "sam".to_owned(),
                            networks: BTreeMap::from([("nonsense".to_owned(), u64::MAX)]),
                            providers: BTreeMap::from([(u32::MAX, u64::MAX)]),
                            forgotten: u64::MAX,
                        }],
                        MOST_ACCOUNTS,
                    )
                    .unwrap(),
                    ..Signals::default()
                };
                let hostile = Signals {
                    id: format!("{now}-{age}"),
                    ..hostile
                };
                two.take(hostile.received().unwrap(), &rules(), &everyone, NOW);
                two.tick(&rules(), NOW + 1);
                two.tally(&rules(), NOW + 1);
                let blocks = two.blocks_elsewhere(&rules(), NOW + 1);
                for left in blocks.into_values().flatten() {
                    assert!(left.left <= rules().longest_block);
                }
            }
        }
        let until = two.state.lockdown.as_ref().unwrap().until.unwrap();
        assert!(until <= NOW + DAY, "{until}");
        for number in 0..MOST_SERVERS + 5 {
            let signals = Signals {
                id: format!("server {number}"),
                now: NOW,
                ..Signals::default()
            };
            two.take(signals, &rules(), &everyone, NOW + number as u64);
        }
        assert_eq!(two.heard().len(), MOST_SERVERS);
        assert!(two.heard().contains_key("server 204"));
    }

    #[test]
    fn signals_of_a_newer_or_older_server_are_read() {
        let newer = r#"{"id":"x","name":"vpn-9","failures":[3],"weather":"fine",
            "lockdown":{"since":5,"left":null,"why":"w","color":"red"}}"#;
        let signals: Signals = serde_json::from_str(newer).unwrap();
        assert_eq!(signals.failures, [3]);
        assert_eq!(signals.lockdown.as_ref().unwrap().left, None);
        assert_eq!(signals.blocks, Part::default());
        let offer: Offer = serde_json::from_str("{}").unwrap();
        assert_eq!(offer, Offer::default());
        let back: Return = serde_json::from_str("{}").unwrap();
        assert_eq!(back, Return::default());
    }
}
