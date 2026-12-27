//! Attack protection. The server records the networks and the browsers each
//! account signs in from, and counts the failed sign-ins that come from
//! anywhere else.
//!
//! An account with many of them takes sign-ins only from its own networks and
//! browsers for a while. With many of them over all accounts, the server is
//! locked down: every account then signs in only from its own networks and
//! browsers. Both end by themselves, and each repeat lasts twice as long as
//! the one before.
//!
//! This module decides and records; the service checks the sign-ins with it,
//! changes the firewall, and tells the admins. What servers tell each other
//! is in `signals`.

pub mod signals;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};

use crate::files;
use crate::location::Kind;
use crate::locks::{LONGEST_BLOCK, LONGEST_LOCK, Lengths, Row};
use crate::secret;
use crate::server_settings::whole;
use crate::units;

const DAY: u64 = 86_400;

/// The file in the panel's data directory with what this module records.
pub const FILE: &str = "guard.json";

/// The version of that file this program reads and writes.
const FORMAT_VERSION: u32 = 1;

/// How far back failed sign-ins count as one attack, in seconds, and how long
/// each of the periods is that the page names the busiest of.
pub const WINDOW: u64 = 600;

/// How long those periods are kept, in seconds.
pub const PERIODS_KEPT: u64 = 7 * DAY;

/// How long a server records where its accounts sign in from before it locks
/// itself down for the first time, in seconds, while the settings give no
/// other time.
pub const RECORDING: u64 = 7 * DAY;

/// How long a network, a provider or a browser stays known after the last
/// sign-in from it, in seconds, while the settings give no other time.
pub const KNOWN_FOR: u64 = 180 * DAY;

/// The most days the settings can give for that, and for a block at the
/// firewall.
const MOST_KNOWN_DAYS: u64 = 730;
const MOST_BLOCK_DAYS: u64 = 365;

/// How long it stays recorded that an account was forgotten, removed, cleared
/// or unlocked, in seconds. What other servers saw before that does not count
/// here, and they can tell of it for as long as a network can stay known.
const MARKS_KEPT: u64 = MOST_KNOWN_DAYS * DAY;

/// The longest a lockdown of the server's own lasts by growing, in seconds.
const LONGEST_LOCKDOWN: u64 = DAY;

/// How long failed sign-ins count against an account after the last one, in
/// seconds.
const ACCOUNT_WINDOW: u64 = DAY;

/// How long after a lockdown a WATCH_SHARE of the usual number of failed
/// sign-ins begins the next one, in seconds, and the fewest that do.
const WATCH: u64 = 3600;
const WATCH_SHARE: u64 = 5;
const WATCH_LEAST: u64 = 5;

/// How long after an admin ended a lockdown the server begins none by itself,
/// in seconds.
pub const TRUCE: u64 = 3600;

/// The most networks, and the most browsers, kept for one account; the ones
/// used longest ago go first.
pub const MOST_NETWORKS: usize = 200;
pub const MOST_BROWSERS: usize = 50;

/// How many accounts' tokens one browser's cookie has at most.
const TOKENS_PER_BROWSER: usize = 5;

/// The most names no account has whose failed sign-ins are kept; the one that
/// failed longest ago goes first.
const MOST_STRANGERS: usize = 100_000;

/// How long after a guessed password of an account that does not stay locked
/// another one counts as the same, in seconds.
const TOLD_FOR: u64 = 3600;

/// How often what is no longer known is dropped, and the time of an open VPN
/// session is brought up to date, in seconds.
const PRUNE_EVERY: u64 = 3600;

/// How long a VPN sign-in is kept after its last session, in seconds.
const SESSION_KEPT: u64 = DAY;

/// The settings of the attack protection.
pub const ACTION: &str = "ATTACK_ACTION";
pub const FAILURES: &str = "ATTACK_FAILED_SIGN_INS";
pub const MINUTES: &str = "ATTACK_LOCKDOWN_MINUTES";
pub const RECORDING_DAYS: &str = "ATTACK_RECORDING_DAYS";
pub const KNOWN: &str = "ATTACK_KNOWN_NETWORKS";
pub const KNOWN_DAYS: &str = "ATTACK_KNOWN_DAYS";
pub const ACCOUNT_FAILURES: &str = "ATTACK_ACCOUNT_FAILED_SIGN_INS";
pub const GUESSED: &str = "ATTACK_GUESSED_PASSWORD";
pub const DOUBLE: &str = "ATTACK_LOCKS_DOUBLE";
pub const LOCK_HOURS: &str = "ATTACK_LONGEST_LOCK_HOURS";
pub const BLOCK_DAYS: &str = "ATTACK_LONGEST_BLOCK_DAYS";
pub const SIGNALS: &str = "ATTACK_SIGNALS";

/// What the server does when it sees an attack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Locks itself down.
    Lockdown,
    /// Tells the admins.
    Alert,
    /// Nothing at all: nothing is recorded or counted either.
    Off,
}

impl Action {
    /// The values of the setting, each with its label on the Settings page.
    pub const CHOICES: &[(&str, &str)] = &[
        ("lockdown", "Lock the server down"),
        ("alert", "Alert the admins only"),
        ("off", "Nothing, and record nothing"),
    ];
}

/// Which networks count as known besides those an account signed in from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Known {
    /// Every network of the internet providers it signed in through.
    Providers,
    /// None.
    Networks,
}

impl Known {
    /// The values of the setting, each with its label on the Settings page.
    pub const CHOICES: &[(&str, &str)] = &[
        ("providers", "Those networks and their internet providers"),
        ("networks", "Those networks only"),
    ];
}

/// What follows when the right password of a locked account comes from an
/// unknown network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnGuess {
    /// The account stays locked until its password changes.
    Lock,
    /// The admins are told, and the lock ends when it was to end.
    Alert,
}

impl OnGuess {
    /// The values of the setting, each with its label on the Settings page.
    pub const CHOICES: &[(&str, &str)] = &[
        ("lock", "Keep it locked until its password changes"),
        ("alert", "Alert the admins only"),
    ];
}

/// What the settings say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    pub action: Action,
    /// The failed sign-ins from unknown networks within WINDOW seconds, over
    /// all accounts, that count as an attack.
    pub failures: u64,
    /// The minutes the first lockdown of a row lasts; 0 for one that only an
    /// admin ends.
    pub minutes: u64,
    /// How long the server records before it locks itself down for the first
    /// time, in seconds.
    pub recording: u64,
    pub known: Known,
    /// How long a network, a provider or a browser stays known after the last
    /// sign-in from it, in seconds.
    pub known_for: u64,
    /// The failed sign-ins from unknown networks after which an account takes
    /// sign-ins only from its own; 0 when none do that.
    pub account_failures: u64,
    pub guessed: OnGuess,
    /// Whether each lock of a row lasts twice as long as the one before.
    pub double: bool,
    /// The longest a lock on signing in lasts by that, in seconds, and the
    /// longest a block at the firewall does.
    pub longest_lock: u64,
    pub longest_block: u64,
    /// Whether the signals of other servers count here.
    pub signals: bool,
    /// How long the first of an account's locks lasts, in seconds:
    /// PANEL_LOCKOUT_MINUTES.
    pub lockout: u64,
}

impl Rules {
    /// The rules while no setting is changed, with `lockout` seconds for an
    /// account's first lock.
    pub fn unset(lockout: u64) -> Rules {
        Rules {
            action: Action::Lockdown,
            failures: 50,
            minutes: 15,
            recording: RECORDING,
            known: Known::Providers,
            known_for: KNOWN_FOR,
            account_failures: 10,
            guessed: OnGuess::Lock,
            double: true,
            longest_lock: LONGEST_LOCK,
            longest_block: LONGEST_BLOCK,
            signals: true,
            lockout,
        }
    }

    /// The rules the settings `get` reads give, each setting's default where
    /// it names none.
    pub fn read(
        get: &dyn Fn(&str) -> Result<Option<String>, String>,
        lockout: u64,
    ) -> Result<Rules, String> {
        let unset = Rules::unset(lockout);
        Ok(Rules {
            action: match word(get, ACTION)?.as_deref() {
                None => unset.action,
                Some("lockdown") => Action::Lockdown,
                Some("alert") => Action::Alert,
                Some("off") => Action::Off,
                Some(other) => {
                    return Err(format!(
                        "{ACTION} must be lockdown, alert or off, not '{other}'"
                    ));
                }
            },
            failures: whole(get, (FAILURES, unset.failures, 5, 100_000))?,
            minutes: whole(get, (MINUTES, unset.minutes, 0, 1440))?,
            recording: DAY * whole(get, (RECORDING_DAYS, unset.recording / DAY, 3, 90))?,
            known_for: DAY
                * whole(
                    get,
                    (KNOWN_DAYS, unset.known_for / DAY, 30, MOST_KNOWN_DAYS),
                )?,
            known: match word(get, KNOWN)?.as_deref() {
                None => unset.known,
                Some("providers") => Known::Providers,
                Some("networks") => Known::Networks,
                Some(other) => {
                    return Err(format!(
                        "{KNOWN} must be providers or networks, not '{other}'"
                    ));
                }
            },
            account_failures: whole(get, (ACCOUNT_FAILURES, unset.account_failures, 0, 1000))?,
            guessed: match word(get, GUESSED)?.as_deref() {
                None => unset.guessed,
                Some("lock") => OnGuess::Lock,
                Some("alert") => OnGuess::Alert,
                Some(other) => {
                    return Err(format!("{GUESSED} must be lock or alert, not '{other}'"));
                }
            },
            double: switch(get, DOUBLE, unset.double)?,
            longest_lock: 3600 * whole(get, (LOCK_HOURS, unset.longest_lock / 3600, 1, 720))?,
            longest_block: DAY
                * whole(
                    get,
                    (BLOCK_DAYS, unset.longest_block / DAY, 1, MOST_BLOCK_DAYS),
                )?,
            signals: switch(get, SIGNALS, unset.signals)?,
            lockout,
        })
    }

    /// Whether anything is recorded and counted.
    pub fn on(&self) -> bool {
        self.action != Action::Off
    }

    /// The lengths of the lockdowns of a row.
    fn lockdowns(&self) -> Lengths {
        Lengths {
            first: self.minutes * 60,
            longest: LONGEST_LOCKDOWN,
            double: self.double,
        }
    }

    /// The lengths of an account's locks of a row.
    pub fn locks(&self) -> Lengths {
        Lengths {
            first: self.lockout,
            longest: self.longest_lock,
            double: self.doubles(),
        }
    }

    /// Whether something last used at `last` is still known at `now`.
    fn still_known(&self, last: u64, now: u64) -> bool {
        now <= last.saturating_add(self.known_for)
    }

    /// Those of `entries` that are still known at `now`.
    fn known_of<'a, K>(
        &self,
        entries: &'a BTreeMap<K, u64>,
        now: u64,
    ) -> impl Iterator<Item = &'a K> {
        entries
            .iter()
            .filter(move |(_key, last)| self.still_known(**last, now))
            .map(|(key, _last)| key)
    }

    /// Whether each further lock or block of a row lasts twice as long as the
    /// one before, also those that other parts of the panel make.
    pub fn doubles(&self) -> bool {
        self.on() && self.double
    }
}

/// The value of the setting `name` in lower case; none while it is unset.
fn word(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
    name: &str,
) -> Result<Option<String>, String> {
    Ok(get(name)?
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty()))
}

/// The value of the setting `name`, true or false; `unset` while it is unset.
fn switch(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
    name: &str,
    unset: bool,
) -> Result<bool, String> {
    match word(get, name)?.as_deref() {
        None => Ok(unset),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(format!("{name} must be true or false, not '{other}'")),
    }
}

/// The network the address `address` counts as: its /24, or its /48 for an
/// IPv6 address.
pub fn network_of(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _last] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            format!("{}/48", Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0))
        }
    }
}

/// Where a sign-in came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    /// The address's network, as `network_of` gives it.
    pub network: String,
    /// The number of the internet provider the address belongs to, its
    /// autonomous system, when the database knows it.
    pub provider: Option<u32>,
    /// Whether every sign-in from it counts as known: it is a private
    /// address, one of the VPN's own, or in the trusted networks.
    pub trusted: bool,
}

/// An account's sign-in: whose it is and where it came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignIn {
    pub kind: Kind,
    pub name: String,
    pub origin: Origin,
}

/// Something about a sign-in or an account that is recorded here. A replica
/// sends each to its primary, which counts for the whole cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "what", rename_all = "snake_case", deny_unknown_fields)]
pub enum Noted {
    /// A wrong password or code from an unknown network. `exists` tells
    /// whether the server has the account.
    Failed { sign_in: SignIn, exists: bool },
    /// A sign-in from an unknown network that was refused unchecked, while
    /// the account or the server is locked.
    Refused { sign_in: SignIn },
    /// So many more of them, which a replica adds up for its primary.
    Refusals { count: u64 },
    /// The account signed in.
    SignedIn { sign_in: SignIn },
    /// The account signed in with the browser whose token has this digest.
    Browser {
        kind: Kind,
        name: String,
        digest: String,
    },
    /// The right password came from an unknown network, at the address
    /// `from`, while the account was locked.
    Guessed {
        kind: Kind,
        name: String,
        from: String,
    },
    /// The account's lock is lifted, as after its password changed.
    Cleared { kind: Kind, name: String },
    /// Where the account signed in from is forgotten.
    Forgotten { kind: Kind, name: String },
    /// The account is gone.
    Removed { kind: Kind, name: String },
    /// Suricata's finding locked the VPN user `name`.
    Locked { name: String },
    /// The VPN user `name` may sign in again.
    Unlocked { name: String },
}

/// What followed from something noted, or from time passing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Happened {
    /// An account signed in from a network it did not use before.
    NewNetwork,
    /// An attack began, and the server is not locked down. `locks_from` is
    /// when it may lock itself down, while it still records where its
    /// accounts sign in from.
    Attack {
        tally: Tally,
        locks_from: Option<u64>,
    },
    /// The attack is over, and the server was not locked down.
    AttackOver,
    /// The server locked itself down.
    LockedDown,
    /// The lockdown was due to end, and the attack goes on.
    Extended,
    LockdownOver(Lockdown),
    /// An account takes sign-ins only from its own networks until `until`.
    Limited {
        kind: Kind,
        name: String,
        until: u64,
    },
    /// An account's password was probably guessed by someone at `from`.
    Guessed {
        kind: Kind,
        name: String,
        from: String,
    },
}

/// The failed sign-ins from unknown networks of the last WINDOW seconds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tally {
    pub failures: u64,
    /// How many names were tried here, and from how many networks.
    pub names: u64,
    pub networks: u64,
    /// How many of the failures were on other servers, by their names.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub elsewhere: BTreeMap<String, u64>,
}

impl Tally {
    /// The numbers in words, as "57 failed sign-ins with 31 names from 22
    /// networks within 10 minutes", or "57 failed sign-ins within 10 minutes
    /// (37 with 31 names from 22 networks, 20 on vpn-2)" when other servers
    /// saw some of them.
    pub fn words(&self) -> String {
        let all = counted(self.failures, "failed sign-in", "failed sign-ins");
        let within = format!(" within {} minutes", WINDOW / 60);
        match self.elsewhere.is_empty() {
            true => format!("{all}{}{within}", self.spread()),
            false => format!("{all}{within}{}", self.spread()),
        }
    }

    /// With how many names and from how many networks the failures were, as
    /// words that follow their number. When other servers saw some of them,
    /// those of each server in parentheses, this server's own first.
    pub fn spread(&self) -> String {
        let own = match self.names > 0 {
            true => format!(
                " with {} from {}",
                counted(self.names, "name", "names"),
                counted(self.networks, "network", "networks")
            ),
            false => String::new(),
        };
        if self.elsewhere.is_empty() {
            return own;
        }
        let there: u64 = self.elsewhere.values().sum();
        let here = self.failures.saturating_sub(there);
        let mut parts = Vec::new();
        if here > 0 {
            parts.push(format!("{}{own}", units::count(here)));
        }
        for (server, failures) in &self.elsewhere {
            parts.push(format!("{} on {server}", units::count(*failures)));
        }
        format!(" ({})", parts.join(", "))
    }
}

/// `number` with the word for one or for more of what it counts.
fn counted(number: u64, one: &str, more: &str) -> String {
    let word = if number == 1 { one } else { more };
    format!("{} {word}", units::count(number))
}

/// An attack the server sees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attack {
    pub since: u64,
    /// When there were last enough failed sign-ins for one.
    pub last: u64,
    pub tally: Tally,
}

/// Who began a lockdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "who", rename_all = "snake_case", deny_unknown_fields)]
pub enum By {
    /// The server itself, when it saw an attack.
    Itself,
    Admin {
        name: String,
    },
    /// Another server that is locked down, by its ID and name. `since` is
    /// when that one's lockdown began, by its own clock.
    Server {
        id: String,
        name: String,
        since: u64,
    },
}

/// A lockdown in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lockdown {
    pub since: u64,
    /// When it ends by itself, in Unix seconds; none while only an admin ends
    /// it.
    pub until: Option<u64>,
    /// How long it was to last at first, and lasts longer each time the
    /// attack goes on, in seconds.
    pub length: u64,
    pub by: By,
    /// Why, in words.
    pub why: String,
}

/// Someone who probably has an account's password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guess {
    pub at: u64,
    /// The address the right password came from, or the name of the server
    /// where that was seen.
    pub from: String,
    /// Whether it was seen on another server.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub elsewhere: bool,
    /// Whether the account stays locked until its password changes or an
    /// admin lifts the lock.
    pub lasts: bool,
}

/// The failed sign-ins from networks an account did not use, and what
/// followed from them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Strikes {
    /// How many there were since the last lock began, or since a day without
    /// one.
    pub failed: u64,
    /// When the last one was, in Unix seconds.
    pub last: u64,
    /// Until when the account takes sign-ins only from its own networks.
    pub until: Option<u64>,
    /// The account's locks in a row.
    pub row: Row,
    /// Set once its password was probably guessed during a lock.
    pub guessed: Option<Guess>,
}

impl Strikes {
    fn is_empty(&self) -> bool {
        *self == Strikes::default()
    }

    /// Whether the account stays locked until its password changes or an admin
    /// lifts the lock.
    pub fn lasts(&self) -> bool {
        self.guessed.as_ref().is_some_and(|guess| guess.lasts)
    }

    /// Whether the account takes sign-ins only from its own networks at `now`.
    pub fn locked(&self, now: u64) -> bool {
        self.lasts() || self.until.is_some_and(|until| now < until)
    }

    /// Counts `more` failed sign-ins at `now`; when they lock the account,
    /// until when.
    fn count(&mut self, more: u64, rules: &Rules, now: u64) -> Option<u64> {
        if now > self.last.saturating_add(ACCOUNT_WINDOW) {
            self.failed = 0;
        }
        self.failed = self.failed.saturating_add(more);
        self.last = self.last.max(now);
        let enough = rules.account_failures > 0 && self.failed >= rules.account_failures;
        if !enough || self.locked(now) {
            return None;
        }
        self.failed = 0;
        let until = now + self.row.next(&rules.locks(), now);
        self.until = Some(until);
        Some(until)
    }

    /// Whether nothing here matters any longer at `now`.
    fn is_over(&self, now: u64) -> bool {
        !self.locked(now) && now > self.last.saturating_add(ACCOUNT_WINDOW) && self.row.is_over(now)
    }
}

/// What the server recorded of one account. Each time is in Unix seconds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Seen {
    /// The networks it signed in from, each with the last sign-in.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub networks: BTreeMap<String, u64>,
    /// The internet providers of those networks, by number.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub providers: BTreeMap<u32, u64>,
    /// The browsers it signed in with, by the digest of the token each has in
    /// a cookie.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub browsers: BTreeMap<String, u64>,
    /// When an admin last had all of the above forgotten; 0 when never.
    #[serde(skip_serializing_if = "is_zero")]
    pub forgotten: u64,
    /// When an account of this name was last removed; what other servers
    /// recorded up to then is not this account's. 0 when never.
    #[serde(skip_serializing_if = "is_zero")]
    pub removed: u64,
    /// When its lock was last lifted, and when a user Suricata locked was
    /// last unlocked; what other servers found up to then is settled. 0 when
    /// never.
    #[serde(skip_serializing_if = "is_zero")]
    pub cleared: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub unlocked: u64,
    #[serde(skip_serializing_if = "Strikes::is_empty")]
    pub strikes: Strikes,
}

fn is_zero(at: &u64) -> bool {
    *at == 0
}

/// Drops the entries used longest ago until `most` are left.
fn keep_newest<K: Ord + Clone>(entries: &mut BTreeMap<K, u64>, most: usize) {
    while entries.len() > most {
        let Some(oldest) = entries
            .iter()
            .min_by_key(|(_key, last)| **last)
            .map(|(key, _last)| key.clone())
        else {
            return;
        };
        entries.remove(&oldest);
    }
}

impl Seen {
    fn has(&self, origin: &Origin, rules: &Rules, now: u64) -> bool {
        let recent = |last: Option<&u64>| last.is_some_and(|last| rules.still_known(*last, now));
        recent(self.networks.get(&origin.network))
            || (rules.known == Known::Providers
                && origin
                    .provider
                    .is_some_and(|number| recent(self.providers.get(&number))))
    }

    /// Whether the account signed in with a browser whose token has one of
    /// the digests.
    fn uses(&self, digests: &[String], rules: &Rules, now: u64) -> bool {
        digests.iter().any(|digest| {
            self.browsers
                .get(digest)
                .is_some_and(|last| rules.still_known(*last, now))
        })
    }

    /// Drops what no longer counts at `now`.
    fn prune(&mut self, rules: &Rules, now: u64) {
        self.networks
            .retain(|_network, last| rules.still_known(*last, now));
        self.providers
            .retain(|_number, last| rules.still_known(*last, now));
        self.browsers
            .retain(|_digest, last| rules.still_known(*last, now));
        for at in [
            &mut self.forgotten,
            &mut self.removed,
            &mut self.cleared,
            &mut self.unlocked,
        ] {
            if now > at.saturating_add(MARKS_KEPT) {
                *at = 0;
            }
        }
        if self.strikes.is_over(now) {
            self.strikes = Strikes::default();
        }
    }

    fn is_empty(&self) -> bool {
        *self == Seen::default()
    }
}

/// What is kept in the file besides the accounts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct State {
    /// What tells this server from the others that exchange signals with it.
    /// The servers of a cluster have one together.
    pub id: String,
    /// When the server began to record, in Unix seconds; 0 before it did.
    pub since: u64,
    pub attack: Option<Attack>,
    pub lockdown: Option<Lockdown>,
    /// The lockdowns the server began by itself in a row.
    pub row: Row,
    /// When the last lockdown ended; 0 before the first.
    pub over: u64,
    /// Until when the server begins no lockdown by itself, since an admin
    /// ended one.
    pub truce: u64,
    /// The failed sign-ins from unknown networks in each WINDOW seconds, by
    /// the first of them.
    pub periods: BTreeMap<u64, u64>,
    /// The networks the firewall blocked after repeated bans, each with its
    /// blocks in a row.
    pub blocks: BTreeMap<String, Row>,
    /// The blocks of other servers that an admin lifted here.
    pub spared: Vec<signals::Spared>,
    /// The VPN users Suricata's findings locked, each with when.
    pub locked: BTreeMap<String, u64>,
    /// The sign-ins that had VPN sessions, by the names ocserv gives them,
    /// each with when one of its sessions was last seen open. A client that
    /// connects with the cookie of one of them does not sign in again.
    pub sessions: BTreeMap<String, u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    kind: Kind,
    name: String,
    seen: Seen,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardFile {
    version: u32,
    state: State,
    accounts: Vec<Entry>,
}

fn hashed(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// The failed sign-ins from unknown networks of one minute.
#[derive(Default)]
struct Minute {
    failures: u64,
    /// The names and the networks, hashed.
    names: HashSet<u64>,
    networks: HashSet<u64>,
}

/// The first minute within `seconds` before the end of the one `now` is in,
/// by its number since the Unix epoch.
fn first_minute(seconds: u64, now: u64) -> u64 {
    (now / 60 + 1).saturating_sub(seconds / 60)
}

/// The failed sign-ins from unknown networks of the last WINDOW seconds, by
/// the minutes' numbers since the Unix epoch.
#[derive(Default)]
struct Minutes(BTreeMap<u64, Minute>);

impl Minutes {
    fn add(&mut self, sign_in: &SignIn, at: u64) {
        let minute = self.at(at);
        minute.failures += 1;
        minute.names.insert(hashed(&(sign_in.kind, &sign_in.name)));
        minute.networks.insert(hashed(&sign_in.origin.network));
    }

    /// The minute `at` is in.
    fn at(&mut self, at: u64) -> &mut Minute {
        self.0.entry(at / 60).or_default()
    }

    /// Drops the minutes that no longer count at `now`.
    fn forget(&mut self, now: u64) {
        self.0 = self.0.split_off(&first_minute(WINDOW, now));
    }

    /// The minutes within `seconds` of `now`, which are at most WINDOW, each
    /// with its number.
    fn counted(&self, seconds: u64, now: u64) -> impl Iterator<Item = (u64, &Minute)> {
        self.0
            .range(first_minute(seconds, now)..)
            .map(|(number, minute)| (*number, minute))
            .take_while(move |(number, _minute)| *number <= now / 60)
    }

    /// The failures within `seconds` of `now`, which are at most WINDOW.
    fn within(&self, seconds: u64, now: u64) -> u64 {
        self.counted(seconds, now)
            .map(|(_number, minute)| minute.failures)
            .sum()
    }

    /// How many names and networks there were.
    fn spread(&self, now: u64) -> (u64, u64) {
        let (mut names, mut networks) = (HashSet::<u64>::new(), HashSet::<u64>::new());
        for (_number, minute) in self.counted(WINDOW, now) {
            names.extend(&minute.names);
            networks.extend(&minute.networks);
        }
        (names.len() as u64, networks.len() as u64)
    }
}

/// Why sign-ins from unknown networks are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pause {
    /// The server is locked down, until then when it ends by itself.
    Lockdown(Option<u64>),
    /// The account is locked, until then when its lock ends by itself.
    Account(Option<u64>),
}

/// What is recorded of each account, by its kind and name.
type Accounts = BTreeMap<(Kind, String), Seen>;

/// What the attack protection records and counts.
pub struct Guard {
    path: PathBuf,
    pub state: State,
    accounts: Accounts,
    minutes: Minutes,
    /// The failed sign-ins with names no account has, by the names hashed, so
    /// that a lock tells nobody which names exist.
    strangers: HashMap<u64, Strikes>,
    /// On a replica, the sign-ins refused since the primary was last told.
    refusals: u64,
    /// The failed sign-ins from unknown networks counted here for each
    /// account since the helper started, or since a day without one, and when
    /// the last one was, for the other servers.
    struck: BTreeMap<(Kind, String), (u64, u64)>,
    /// The accounts' known networks as the other servers get them; none once
    /// something in them changed.
    shared: Option<signals::Part<signals::Known>>,
    /// The other servers' signals, by their IDs.
    others: BTreeMap<String, signals::Heard>,
    /// Whether something changed since the file was written.
    changed: bool,
    /// When what is no longer known was last dropped.
    pruned: u64,
}

impl Guard {
    /// Reads the file at `path`, or starts with nothing recorded when there
    /// is none.
    pub fn open(path: &Path) -> Result<Guard, String> {
        let (state, accounts) = read(path)?;
        Ok(Guard {
            path: path.to_owned(),
            state,
            accounts,
            minutes: Minutes::default(),
            strangers: HashMap::new(),
            refusals: 0,
            struck: BTreeMap::new(),
            shared: None,
            others: BTreeMap::new(),
            changed: false,
            pruned: 0,
        })
    }

    /// Reads the file again, as after the primary's copy replaced it. The VPN
    /// sign-ins seen here stay.
    pub fn reread(&mut self) -> Result<(), String> {
        let seen_here = std::mem::take(&mut self.state.sessions);
        (self.state, self.accounts) = read(&self.path)?;
        for (name, last) in seen_here {
            let kept = self.state.sessions.entry(name).or_insert(last);
            *kept = last.max(*kept);
        }
        self.shared = None;
        self.changed = false;
        Ok(())
    }

    /// Writes what changed since the last time.
    pub fn save(&mut self) -> Result<(), String> {
        if !self.changed {
            return Ok(());
        }
        let file = GuardFile {
            version: FORMAT_VERSION,
            state: self.state.clone(),
            accounts: self
                .accounts
                .iter()
                .map(|((kind, name), seen)| Entry {
                    kind: *kind,
                    name: name.clone(),
                    seen: seen.clone(),
                })
                .collect(),
        };
        let json = serde_json::to_vec(&file)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        files::write_private(&self.path, &json)?;
        self.changed = false;
        Ok(())
    }

    /// Whether the server records already.
    pub fn records(&self) -> bool {
        self.state.since > 0
    }

    /// Begins to record at `now`. `providers` are the ones the location
    /// checks recorded for each account, which count from the first day.
    pub fn begin(
        &mut self,
        providers: impl Iterator<Item = (Kind, String, BTreeMap<u32, u64>)>,
        now: u64,
    ) -> Result<(), String> {
        self.state = State {
            id: secret::token()?,
            since: now,
            ..State::default()
        };
        self.accounts = providers
            .filter(|(_kind, _name, providers)| !providers.is_empty())
            .map(|(kind, name, providers)| {
                let seen = Seen {
                    providers,
                    ..Seen::default()
                };
                ((kind, name), seen)
            })
            .collect();
        self.shared = None;
        self.changed = true;
        Ok(())
    }

    /// Forgets everything, as when the attack protection is turned off.
    pub fn stop(&mut self) {
        self.state = State::default();
        self.accounts.clear();
        self.minutes = Minutes::default();
        self.strangers.clear();
        self.refusals = 0;
        self.struck.clear();
        self.shared = None;
        self.others.clear();
        self.changed = true;
    }

    /// Every account with something recorded.
    pub fn accounts(&self) -> impl Iterator<Item = (Kind, &str, &Seen)> {
        self.accounts
            .iter()
            .map(|((kind, name), seen)| (*kind, name.as_str(), seen))
    }

    /// Whether the account signed in before, by what is recorded of it.
    pub fn has_account(&self, kind: Kind, name: &str) -> bool {
        self.accounts
            .get(&(kind, name.to_owned()))
            .is_some_and(|seen| {
                !seen.networks.is_empty() || !seen.providers.is_empty() || !seen.browsers.is_empty()
            })
    }

    /// The networks the accounts signed in from, and the numbers of their
    /// internet providers while a provider's other networks count as known
    /// too.
    pub fn known(&self, rules: &Rules, now: u64) -> (BTreeSet<String>, BTreeSet<u32>) {
        let (mut networks, mut providers) = (BTreeSet::new(), BTreeSet::new());
        for seen in self.accounts.values() {
            networks.extend(rules.known_of(&seen.networks, now).cloned());
            if rules.known == Known::Providers {
                providers.extend(rules.known_of(&seen.providers, now).copied());
            }
        }
        (networks, providers)
    }

    /// Whether the account signed in from where `sign_in` came from before,
    /// or with one of the tokens in the browser's `cookie`.
    pub fn knows(&self, sign_in: &SignIn, cookie: Option<&str>, rules: &Rules, now: u64) -> bool {
        if sign_in.origin.trusted {
            return true;
        }
        self.accounts
            .get(&(sign_in.kind, sign_in.name.clone()))
            .is_some_and(|seen| {
                seen.has(&sign_in.origin, rules, now) || seen.uses(&digests(cookie), rules, now)
            })
    }

    /// Whether any account of the kind signed in from `origin` before, or
    /// with one of the tokens in the browser's `cookie`: for a sign-in whose
    /// account is known only once a directory accepted its password.
    pub fn anyone_knows(
        &self,
        kind: Kind,
        origin: &Origin,
        cookie: Option<&str>,
        rules: &Rules,
        now: u64,
    ) -> bool {
        let digests = digests(cookie);
        origin.trusted
            || self
                .accounts
                .iter()
                .filter(|((of, _name), _seen)| *of == kind)
                .any(|(_account, seen)| {
                    seen.has(origin, rules, now) || seen.uses(&digests, rules, now)
                })
    }

    /// Whether it is recorded at `now` that the account's password was
    /// probably guessed, so that the admins need not be told again.
    pub fn is_guessed(&self, kind: Kind, name: &str, now: u64) -> bool {
        self.accounts
            .get(&(kind, name.to_owned()))
            .and_then(|seen| seen.strikes.guessed.as_ref())
            .is_some_and(|guess| guess.lasts || now < guess.at + TOLD_FOR)
    }

    /// Whether the account's sign-in from the network of `sign_in` was
    /// recorded within a day before `now`.
    pub fn seen_today(&self, sign_in: &SignIn, now: u64) -> bool {
        self.accounts
            .get(&(sign_in.kind, sign_in.name.clone()))
            .and_then(|seen| seen.networks.get(&sign_in.origin.network))
            .is_some_and(|last| now < *last + DAY)
    }

    /// Why a sign-in with the name `name` from an unknown network is refused
    /// at `now`; none while it is not.
    pub fn paused(&self, kind: Kind, name: &str, now: u64) -> Option<Pause> {
        if let Some(lockdown) = &self.state.lockdown {
            return Some(Pause::Lockdown(lockdown.until));
        }
        let own = self
            .accounts
            .get(&(kind, name.to_owned()))
            .map(|seen| &seen.strikes);
        let locked = own
            .into_iter()
            .chain(self.strangers.get(&hashed(&(kind, name))))
            .find(|strikes| strikes.locked(now))?;
        Some(Pause::Account(
            locked.until.filter(|_until| !locked.lasts()),
        ))
    }

    /// The cookie for the browser that has `cookie`, once the account signed
    /// in with it, and what to note of it: the browser's own token for the
    /// account, or a new one in front of those of the accounts that used the
    /// browser before. The cookie is none when it stays as it is.
    pub fn browser(
        &self,
        kind: Kind,
        name: &str,
        cookie: Option<&str>,
    ) -> Result<(Option<String>, Noted), String> {
        let noted = |digest| Noted::Browser {
            kind,
            name: name.to_owned(),
            digest,
        };
        if let Some(seen) = self.accounts.get(&(kind, name.to_owned()))
            && let Some(digest) = digests(cookie)
                .into_iter()
                .find(|digest| seen.browsers.contains_key(digest))
        {
            return Ok((None, noted(digest)));
        }
        let token = secret::token()?;
        let digest = digest_of(&token);
        let mut tokens = vec![token];
        tokens.extend(
            tokens_in(cookie)
                .take(TOKENS_PER_BROWSER - 1)
                .map(str::to_owned),
        );
        Ok((Some(tokens.join(".")), noted(digest)))
    }

    /// Records `noted` at `now`, and what followed from it.
    #[cfg(any(test, debug_assertions))]
    pub fn note(&mut self, noted: &Noted, rules: &Rules, now: u64) -> Vec<Happened> {
        self.note_late(noted, rules, now, now)
    }

    /// Records `noted`, which happened at `at` and is known since `now`. It
    /// counts at its own time, and an attack and a lockdown begin now. A lock
    /// that ended before is left out of what followed.
    pub fn note_late(&mut self, noted: &Noted, rules: &Rules, at: u64, now: u64) -> Vec<Happened> {
        let mut happened = self.record(noted, rules, at.min(now));
        happened.retain(|one| !matches!(one, Happened::Limited { until, .. } if *until <= now));
        if matches!(
            noted,
            Noted::Failed { .. } | Noted::Refused { .. } | Noted::Refusals { .. }
        ) {
            self.weigh(rules, now, &mut happened);
        }
        happened
    }

    /// Records `noted` at `now` on a replica, whose primary decides what
    /// follows; what the primary is to be told at once.
    pub fn note_for_primary(&mut self, noted: Noted, rules: &Rules, now: u64) -> Option<Noted> {
        self.record(&noted, rules, now);
        if matches!(noted, Noted::Refused { .. }) {
            self.refusals += 1;
            return None;
        }
        Some(noted)
    }

    /// The sign-ins a replica refused since the last call, for its primary;
    /// none when there were none.
    pub fn refusals(&mut self) -> Option<Noted> {
        let count = std::mem::take(&mut self.refusals);
        (count > 0).then_some(Noted::Refusals { count })
    }

    fn record(&mut self, noted: &Noted, rules: &Rules, now: u64) -> Vec<Happened> {
        let mut happened = Vec::new();
        self.changed = true;
        match noted {
            Noted::Failed { sign_in, exists } => {
                self.count(sign_in, now);
                if *exists {
                    let key = (sign_in.kind, sign_in.name.clone());
                    let (failed, last) = self.struck.entry(key).or_insert((0, now));
                    *failed += 1;
                    *last = now.max(*last);
                }
                let limited = self.strike(sign_in.kind, &sign_in.name, *exists, 1, rules, now);
                happened.extend(limited);
            }
            Noted::Refused { sign_in } => self.count(sign_in, now),
            Noted::Refusals { count } => {
                self.minutes.at(now).failures += count;
                *self.state.periods.entry(now - now % WINDOW).or_insert(0) += count;
            }
            Noted::SignedIn { sign_in } => {
                if self.signed_in(sign_in, now) {
                    happened.push(Happened::NewNetwork);
                }
            }
            Noted::Browser { kind, name, digest } => {
                let seen = self.seen(*kind, name);
                seen.browsers.insert(digest.clone(), now);
                keep_newest(&mut seen.browsers, MOST_BROWSERS);
            }
            Noted::Guessed { kind, name, from } => {
                let guess = Guess {
                    at: now,
                    from: from.clone(),
                    elsewhere: false,
                    lasts: rules.guessed == OnGuess::Lock,
                };
                happened.extend(self.guessed(*kind, name, guess));
            }
            Noted::Cleared { kind, name } => {
                let seen = self.seen(*kind, name);
                seen.strikes = Strikes::default();
                seen.cleared = now;
                self.strangers.remove(&hashed(&(*kind, name)));
            }
            Noted::Forgotten { kind, name } => {
                let seen = self.seen(*kind, name);
                seen.networks.clear();
                seen.providers.clear();
                seen.browsers.clear();
                seen.forgotten = now;
                self.shared = None;
            }
            Noted::Removed { kind, name } => {
                let key = (*kind, name.clone());
                self.struck.remove(&key);
                self.strangers.remove(&hashed(&(*kind, name)));
                self.state.locked.remove(name);
                let seen = Seen {
                    removed: now,
                    ..Seen::default()
                };
                self.accounts.insert(key, seen);
                self.shared = None;
            }
            Noted::Locked { name } => {
                self.state.locked.insert(name.clone(), now);
            }
            Noted::Unlocked { name } => {
                self.state.locked.remove(name);
                self.seen(Kind::Vpn, name).unlocked = now;
            }
        }
        happened
    }

    /// Records that the account's password was probably guessed; what
    /// followed, unless that is known already or the account's lock was
    /// lifted since.
    fn guessed(&mut self, kind: Kind, name: &str, guess: Guess) -> Option<Happened> {
        let known = self.is_guessed(kind, name, guess.at);
        let seen = self.seen(kind, name);
        if known || guess.at <= seen.cleared {
            return None;
        }
        let from = guess.from.clone();
        seen.strikes.guessed = Some(guess);
        self.changed = true;
        Some(Happened::Guessed {
            kind,
            name: name.to_owned(),
            from,
        })
    }

    fn seen(&mut self, kind: Kind, name: &str) -> &mut Seen {
        self.accounts.entry((kind, name.to_owned())).or_default()
    }

    /// The failed sign-ins with the hashed name no account has.
    fn stranger(&mut self, name: u64) -> &mut Strikes {
        if self.strangers.len() >= MOST_STRANGERS && !self.strangers.contains_key(&name) {
            let oldest = self
                .strangers
                .iter()
                .min_by_key(|(_name, strikes)| strikes.last)
                .map(|(name, _strikes)| *name);
            if let Some(oldest) = oldest {
                self.strangers.remove(&oldest);
            }
        }
        self.strangers.entry(name).or_default()
    }

    /// Counts a failed or refused sign-in from an unknown network.
    fn count(&mut self, sign_in: &SignIn, now: u64) {
        self.minutes.add(sign_in, now);
        *self.state.periods.entry(now - now % WINDOW).or_insert(0) += 1;
    }

    /// Counts `more` failed sign-ins against the account, or against a name
    /// no account has; the lock that follows, when the account exists.
    fn strike(
        &mut self,
        kind: Kind,
        name: &str,
        exists: bool,
        more: u64,
        rules: &Rules,
        now: u64,
    ) -> Option<Happened> {
        let strikes = match exists {
            true => &mut self.seen(kind, name).strikes,
            false => self.stranger(hashed(&(kind, name))),
        };
        let until = strikes.count(more, rules, now)?;
        exists.then(|| Happened::Limited {
            kind,
            name: name.to_owned(),
            until,
        })
    }

    /// Records where the account signed in from; whether it did so for the
    /// first time. Its failed sign-ins from unknown networks are then taken
    /// for its own.
    fn signed_in(&mut self, sign_in: &SignIn, now: u64) -> bool {
        let origin = &sign_in.origin;
        if origin.trusted {
            return false;
        }
        let seen = self.seen(sign_in.kind, &sign_in.name);
        let earlier = seen.networks.insert(origin.network.clone(), now);
        if let Some(number) = origin.provider {
            seen.providers.insert(number, now);
            keep_newest(&mut seen.providers, MOST_NETWORKS);
        }
        keep_newest(&mut seen.networks, MOST_NETWORKS);
        if earlier.is_none() {
            seen.strikes.failed = 0;
        }
        if earlier.is_none_or(|earlier| earlier / DAY != now / DAY) {
            self.shared = None;
        }
        earlier.is_none()
    }

    /// The other servers' failed sign-ins from unknown networks within WINDOW
    /// seconds, by their names, where their signals count.
    fn elsewhere(&self, rules: &Rules, now: u64) -> BTreeMap<String, u64> {
        self.others
            .values()
            .filter(|_heard| rules.signals)
            .map(|heard| (heard.signals.name.clone(), heard.failures(now)))
            .filter(|(_name, failures)| *failures > 0)
            .collect()
    }

    /// The failed sign-ins from unknown networks within WINDOW seconds, on
    /// this server and on those whose signals count.
    pub fn failures(&self, rules: &Rules, now: u64) -> u64 {
        self.failures_within(WINDOW, rules, now)
    }

    /// The same within `seconds`, which are at most WINDOW.
    fn failures_within(&self, seconds: u64, rules: &Rules, now: u64) -> u64 {
        let elsewhere: u64 = self
            .others
            .values()
            .filter(|_heard| rules.signals)
            .map(|heard| heard.failures_within(seconds, now))
            .sum();
        self.minutes.within(seconds, now) + elsewhere
    }

    /// The same with the names and networks behind this server's own.
    pub fn tally(&self, rules: &Rules, now: u64) -> Tally {
        let (names, networks) = self.minutes.spread(now);
        Tally {
            failures: self.failures(rules, now),
            names,
            networks,
            elsewhere: self.elsewhere(rules, now),
        }
    }

    /// The failed sign-ins that show that an attack goes on after a lockdown.
    fn few(rules: &Rules) -> u64 {
        (rules.failures / WATCH_SHARE)
            .max(WATCH_LEAST)
            .min(rules.failures)
    }

    /// The failed sign-ins within WINDOW seconds that count as an attack at
    /// `now`.
    pub fn enough(&self, rules: &Rules, now: u64) -> u64 {
        match self.state.over > 0 && now < self.state.over + WATCH {
            true => Guard::few(rules),
            false => rules.failures,
        }
    }

    /// From when the server may lock itself down; none once it may.
    pub fn locks_from(&self, rules: &Rules, now: u64) -> Option<u64> {
        let from = (self.state.since + rules.recording).max(self.state.truce);
        (now < from).then_some(from)
    }

    /// Looks whether there are enough failed sign-ins for an attack at `now`,
    /// and locks the server down when it may.
    fn weigh(&mut self, rules: &Rules, now: u64, happened: &mut Vec<Happened>) {
        if self.failures(rules, now) < self.enough(rules, now) {
            return;
        }
        let new = match &mut self.state.attack {
            Some(attack) => {
                attack.last = now;
                false
            }
            None => true,
        };
        let locks_from = match rules.action {
            Action::Lockdown => self.locks_from(rules, now),
            Action::Alert | Action::Off => None,
        };
        let locks = rules.action == Action::Lockdown
            && self.state.lockdown.is_none()
            && locks_from.is_none();
        if !new && !locks {
            return;
        }
        let tally = self.tally(rules, now);
        if new {
            self.state.attack = Some(Attack {
                since: now,
                last: now,
                tally: tally.clone(),
            });
        }
        if locks {
            let length = match rules.minutes {
                0 => 0,
                _ => self.state.row.next(&rules.lockdowns(), now),
            };
            self.state.lockdown = Some(Lockdown {
                since: now,
                until: (length > 0).then(|| now + length),
                length,
                by: By::Itself,
                why: tally.words(),
            });
            happened.push(Happened::LockedDown);
        } else if self.state.lockdown.is_none() {
            happened.push(Happened::Attack { tally, locks_from });
        }
    }

    /// Locks the server down at `now`, for `length` seconds or, with none,
    /// until an admin ends it. A lockdown in force is replaced and keeps its
    /// beginning.
    pub fn lock_down(&mut self, by: By, why: &str, length: Option<u64>, now: u64) {
        let since = match &self.state.lockdown {
            Some(lockdown) => lockdown.since,
            None => now,
        };
        self.state.lockdown = Some(Lockdown {
            since,
            until: length.map(|length| now + length),
            length: length.unwrap_or(0),
            by,
            why: why.to_owned(),
        });
        self.changed = true;
    }

    /// Ends the lockdown at `now`; the one that ended. When an admin does it,
    /// the server begins none by itself for TRUCE seconds.
    pub fn end_lockdown(&mut self, by_admin: bool, now: u64) -> Option<Lockdown> {
        let lockdown = self.state.lockdown.take()?;
        if by_admin {
            self.state.truce = now + TRUCE;
        }
        if lockdown.by == By::Itself {
            self.state.row.ended = now;
        }
        self.state.over = now;
        self.state.attack = None;
        self.minutes = Minutes::default();
        self.changed = true;
        Some(lockdown)
    }

    /// What time brought by `now`: the end of a lockdown or its extension,
    /// and the end of an attack.
    pub fn tick(&mut self, rules: &Rules, now: u64) -> Vec<Happened> {
        let mut happened = Vec::new();
        self.minutes.forget(now);
        if let Some(over) = self.due(rules, now) {
            happened.push(over);
        }
        self.weigh(rules, now, &mut happened);
        let quiet = self
            .state
            .attack
            .as_ref()
            .is_some_and(|attack| now >= attack.last + WINDOW);
        if quiet {
            self.state.attack = None;
            self.changed = true;
            if self.state.lockdown.is_none() {
                happened.push(Happened::AttackOver);
            }
        } else if self.state.attack.is_some() {
            let tally = self.tally(rules, now);
            if let Some(attack) = &mut self.state.attack
                && attack.tally != tally
            {
                attack.tally = tally;
                self.changed = true;
            }
        }
        if now >= self.pruned + PRUNE_EVERY {
            self.prune(rules, now);
            self.pruned = now;
        }
        happened
    }

    /// Ends the lockdown when its time is over, or extends it when it is the
    /// server's own and the attack goes on: enough sign-ins failed since it
    /// began or was last extended.
    fn due(&mut self, rules: &Rules, now: u64) -> Option<Happened> {
        let lockdown = self.state.lockdown.as_ref()?;
        let lasted = match lockdown.until {
            Some(until) => now.saturating_sub(until.saturating_sub(lockdown.length)),
            None => 0,
        };
        let goes_on = self.failures_within(lasted.min(WINDOW), rules, now) >= Guard::few(rules);
        let lost = self.is_lost(now);
        let lockdown = self.state.lockdown.as_mut()?;
        let own = lockdown.by == By::Itself;
        let unwanted = match &lockdown.by {
            By::Itself => rules.action != Action::Lockdown,
            By::Server { .. } => rules.action != Action::Lockdown || !rules.signals,
            By::Admin { .. } => false,
        };
        if unwanted || lost {
            return self.end_lockdown(false, now).map(Happened::LockdownOver);
        }
        if lockdown.until.is_none_or(|until| now < until) {
            return None;
        }
        if own && goes_on {
            let until = now + lockdown.length;
            lockdown.until = Some(until);
            self.state.row.ended = until;
            self.changed = true;
            return Some(Happened::Extended);
        }
        self.end_lockdown(false, now).map(Happened::LockdownOver)
    }

    /// Drops what no longer counts at `now`.
    fn prune(&mut self, rules: &Rules, now: u64) {
        let kept = |guard: &Guard| {
            let State {
                periods, spared, ..
            } = &guard.state;
            (guard.accounts.len(), periods.len(), spared.len())
        };
        let before = kept(self);
        for seen in self.accounts.values_mut() {
            let was = seen.clone();
            seen.prune(rules, now);
            if *seen != was {
                self.changed = true;
                self.shared = None;
            }
        }
        self.accounts.retain(|_account, seen| !seen.is_empty());
        self.state.locked.retain(|_name, at| now < *at + MARKS_KEPT);
        self.state
            .sessions
            .retain(|_name, last| now < *last + SESSION_KEPT);
        self.strangers
            .retain(|_name, strikes| !strikes.is_over(now));
        self.struck
            .retain(|_account, (_failed, last)| now < *last + DAY);
        self.others
            .retain(|_id, heard| now < heard.at + signals::GONE);
        self.state.spared.retain(|spared| {
            now < spared.at + MOST_BLOCK_DAYS * DAY || self.others.contains_key(&spared.server)
        });
        self.state
            .periods
            .retain(|start, _failures| start + PERIODS_KEPT > now);
        self.state.blocks.retain(|_network, row| !row.is_over(now));
        self.changed |= before != kept(self);
    }

    /// When the period with the most failed sign-ins from unknown networks
    /// began, the last one of several, and how many it had.
    pub fn busiest(&self) -> Option<(u64, u64)> {
        self.state
            .periods
            .iter()
            .max_by_key(|(_start, failures)| **failures)
            .map(|(start, failures)| (*start, *failures))
    }

    /// Records that the VPN sign-ins `names` have open sessions at `now`.
    pub fn sessions_open<'a>(&mut self, names: impl Iterator<Item = &'a str>, now: u64) {
        for name in names {
            match self.state.sessions.get_mut(name) {
                Some(last) if now < *last + PRUNE_EVERY => continue,
                Some(last) => *last = now,
                None => {
                    self.state.sessions.insert(name.to_owned(), now);
                }
            }
            self.changed = true;
        }
    }

    /// Whether the VPN sign-in `name` had a session before.
    pub fn had_session(&self, name: &str) -> bool {
        self.state.sessions.contains_key(name)
    }

    /// How long the firewall blocks `network` this time, when `lengths` are
    /// those of a row of its blocks.
    pub fn block_length(&mut self, network: &str, lengths: &Lengths, now: u64) -> u64 {
        self.changed = true;
        self.state
            .blocks
            .entry(network.to_owned())
            .or_default()
            .next(lengths, now)
    }
}

/// Makes the file at `path`, which a restore put there, this server's own. It
/// gets a new ID, since the server the backup came from may run on beside
/// this one, and the attack and the lockdown of that time are over.
pub fn after_restore(path: &Path) -> Result<(), String> {
    let mut guard = Guard::open(path)?;
    if guard.records() {
        guard.state.id = secret::token()?;
        guard.state.attack = None;
        guard.state.lockdown = None;
        guard.changed = true;
    }
    guard.save()
}

/// Reads the file at `path`; nothing recorded when there is none.
fn read(path: &Path) -> Result<(State, Accounts), String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok((State::default(), Accounts::new()));
        }
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let file: GuardFile =
        serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    if file.version != FORMAT_VERSION {
        return Err(format!(
            "{}: format version {} is not the version {FORMAT_VERSION} this panel reads",
            path.display(),
            file.version
        ));
    }
    let accounts = file
        .accounts
        .into_iter()
        .map(|entry| ((entry.kind, entry.name), entry.seen))
        .collect();
    Ok((file.state, accounts))
}

/// The digest a browser's token is recorded by.
fn digest_of(token: &str) -> String {
    HEXLOWER.encode(&secret::digest(token))
}

/// The tokens in a browser's cookie, the newest first.
fn tokens_in(cookie: Option<&str>) -> impl Iterator<Item = &str> {
    cookie
        .into_iter()
        .flat_map(|cookie| cookie.split('.'))
        .filter(|token| !token.is_empty())
        .take(TOKENS_PER_BROWSER)
}

fn digests(cookie: Option<&str>) -> Vec<String> {
    tokens_in(cookie).map(digest_of).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testdir::TestDir;

    /// A moment at the start of a day, long after 1970.
    pub const NOW: u64 = 20_000 * DAY;

    pub fn rules() -> Rules {
        Rules::unset(900)
    }

    pub fn from(address: &str, provider: Option<u32>) -> Origin {
        Origin {
            network: network_of(address.parse().unwrap()),
            provider,
            trusted: false,
        }
    }

    pub fn sign_in(name: &str, address: &str) -> SignIn {
        SignIn {
            kind: Kind::Vpn,
            name: name.to_owned(),
            origin: from(address, None),
        }
    }

    pub fn failed(name: &str, address: &str) -> Noted {
        Noted::Failed {
            sign_in: sign_in(name, address),
            exists: true,
        }
    }

    pub fn signed_in(name: &str, address: &str) -> Noted {
        Noted::SignedIn {
            sign_in: sign_in(name, address),
        }
    }

    fn cleared(name: &str) -> Noted {
        Noted::Cleared {
            kind: Kind::Vpn,
            name: name.to_owned(),
        }
    }

    /// A guard in `dir` that has recorded for a year at NOW.
    pub fn guard(dir: &TestDir) -> Guard {
        let mut guard = Guard::open(&dir.path().join(FILE)).unwrap();
        assert!(!guard.records());
        guard.begin(std::iter::empty(), NOW - 365 * DAY).unwrap();
        assert!(guard.records());
        guard
    }

    /// `count` failed sign-ins at `now`, each with another name and from
    /// another network; what followed from them.
    pub fn spray(guard: &mut Guard, rules: &Rules, count: u32, now: u64) -> Vec<Happened> {
        (0..count)
            .flat_map(|n| {
                let address = format!("198.{}.{}.9", n / 250, n % 250);
                guard.note(&failed(&format!("user{n}"), &address), rules, now)
            })
            .collect()
    }

    #[test]
    fn the_settings_are_read_with_their_defaults_and_ranges() {
        let read = |set: &[(&str, &str)]| {
            Rules::read(
                &|name| {
                    Ok(set
                        .iter()
                        .find(|(known, _value)| *known == name)
                        .map(|(_known, value)| (*value).to_owned()))
                },
                900,
            )
        };
        assert_eq!(read(&[]).unwrap(), Rules::unset(900));
        assert_eq!(read(&[(ACTION, " "), (FAILURES, "")]).unwrap(), rules());
        let changed = read(&[
            (ACTION, "Alert"),
            (FAILURES, "20"),
            (MINUTES, "0"),
            (KNOWN, "networks"),
            (ACCOUNT_FAILURES, "0"),
            (GUESSED, "alert"),
            (DOUBLE, "false"),
            (SIGNALS, "false"),
            (RECORDING_DAYS, "3"),
            (KNOWN_DAYS, "30"),
            (LOCK_HOURS, "1"),
            (BLOCK_DAYS, "1"),
        ])
        .unwrap();
        assert_eq!(
            changed,
            Rules {
                action: Action::Alert,
                failures: 20,
                minutes: 0,
                recording: 3 * DAY,
                known: Known::Networks,
                known_for: 30 * DAY,
                account_failures: 0,
                guessed: OnGuess::Alert,
                double: false,
                longest_lock: 3600,
                longest_block: DAY,
                signals: false,
                lockout: 900,
            }
        );
        let most = read(&[
            (RECORDING_DAYS, "90"),
            (KNOWN_DAYS, "730"),
            (LOCK_HOURS, "720"),
            (BLOCK_DAYS, "365"),
        ])
        .unwrap();
        let times = [
            most.recording,
            most.known_for,
            most.longest_lock,
            most.longest_block,
        ];
        assert_eq!(times.map(|seconds| seconds / DAY), [90, 730, 30, 365]);
        assert!(changed.on());
        assert!(!read(&[(ACTION, "off")]).unwrap().on());
        for (name, value, refusal) in [
            (
                ACTION,
                "ban",
                "ATTACK_ACTION must be lockdown, alert or off, not 'ban'",
            ),
            (
                FAILURES,
                "4",
                "ATTACK_FAILED_SIGN_INS must be from 5 to 100000, not 4",
            ),
            (
                MINUTES,
                "1441",
                "ATTACK_LOCKDOWN_MINUTES must be from 0 to 1440, not 1441",
            ),
            (
                KNOWN,
                "all",
                "ATTACK_KNOWN_NETWORKS must be providers or networks, not 'all'",
            ),
            (
                ACCOUNT_FAILURES,
                "1001",
                "ATTACK_ACCOUNT_FAILED_SIGN_INS must be from 0 to 1000, not 1001",
            ),
            (
                DOUBLE,
                "yes",
                "ATTACK_LOCKS_DOUBLE must be true or false, not 'yes'",
            ),
            (
                RECORDING_DAYS,
                "2",
                "ATTACK_RECORDING_DAYS must be from 3 to 90, not 2",
            ),
            (
                RECORDING_DAYS,
                "91",
                "ATTACK_RECORDING_DAYS must be from 3 to 90, not 91",
            ),
            (
                KNOWN_DAYS,
                "29",
                "ATTACK_KNOWN_DAYS must be from 30 to 730, not 29",
            ),
            (
                KNOWN_DAYS,
                "1800",
                "ATTACK_KNOWN_DAYS must be from 30 to 730, not 1800",
            ),
            (
                LOCK_HOURS,
                "721",
                "ATTACK_LONGEST_LOCK_HOURS must be from 1 to 720, not 721",
            ),
            (
                BLOCK_DAYS,
                "0",
                "ATTACK_LONGEST_BLOCK_DAYS must be from 1 to 365, not 0",
            ),
            (
                BLOCK_DAYS,
                "366",
                "ATTACK_LONGEST_BLOCK_DAYS must be from 1 to 365, not 366",
            ),
            (
                SIGNALS,
                "1",
                "ATTACK_SIGNALS must be true or false, not '1'",
            ),
        ] {
            assert_eq!(read(&[(name, value)]).unwrap_err(), refusal);
        }
        for choices in [Action::CHOICES, Known::CHOICES] {
            for (value, _label) in choices {
                let name = match choices.len() {
                    3 => ACTION,
                    _ => KNOWN,
                };
                assert!(read(&[(name, value)]).is_ok(), "{value}");
            }
        }
    }

    #[test]
    fn an_address_counts_as_its_network() {
        for (address, network) in [
            ("203.0.113.77", "203.0.113.0/24"),
            ("::ffff:203.0.113.77", "203.0.113.0/24"),
            ("2001:db8:7:1234::5", "2001:db8:7::/48"),
        ] {
            assert_eq!(network_of(address.parse().unwrap()), network);
            crate::net::Network::parse(network).unwrap();
        }
    }

    #[test]
    fn an_account_knows_its_networks_and_providers_for_180_days() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let at = |address: &str, provider| SignIn {
            origin: from(address, provider),
            ..sign_in("sam", address)
        };
        let home = at("203.0.113.7", Some(64500));
        assert!(!guard.knows(&home, None, &rules(), NOW));
        let noted = Noted::SignedIn {
            sign_in: home.clone(),
        };
        assert_eq!(guard.note(&noted, &rules(), NOW), [Happened::NewNetwork]);
        assert_eq!(guard.note(&noted, &rules(), NOW + 9), []);
        let same_network = at("203.0.113.200", None);
        let same_provider = at("192.0.2.1", Some(64500));
        let elsewhere = at("192.0.2.1", Some(64501));
        let strict = Rules {
            known: Known::Networks,
            ..rules()
        };
        for (sign_in, by_provider, by_network) in [
            (&home, true, true),
            (&same_network, true, true),
            (&same_provider, true, false),
            (&elsewhere, false, false),
        ] {
            assert_eq!(guard.knows(sign_in, None, &rules(), NOW), by_provider);
            assert_eq!(guard.knows(sign_in, None, &strict, NOW), by_network);
        }
        let network = BTreeSet::from(["203.0.113.0/24".to_owned()]);
        let (networks, providers) = guard.known(&rules(), NOW);
        assert_eq!((&networks, providers), (&network, BTreeSet::from([64500])));
        assert_eq!(guard.known(&strict, NOW), (network, BTreeSet::new()));
        let other = SignIn {
            name: "lena".to_owned(),
            ..home.clone()
        };
        assert!(!guard.knows(&other, None, &rules(), NOW));
        let admin = SignIn {
            kind: Kind::Admin,
            ..home.clone()
        };
        assert!(!guard.knows(&admin, None, &rules(), NOW));
        let late = NOW + 9 + KNOWN_FOR;
        assert!(guard.knows(&home, None, &rules(), late));
        assert!(!guard.knows(&home, None, &rules(), late + 1));
        let (networks, providers) = guard.known(&rules(), late + 1);
        assert!(networks.is_empty() && providers.is_empty());
        assert_eq!(guard.tick(&rules(), late + 1), []);
        assert!(!guard.has_account(Kind::Vpn, "sam"));
        let trusted = SignIn {
            origin: Origin {
                trusted: true,
                ..from("192.168.1.4", None)
            },
            ..sign_in("nobody", "192.168.1.4")
        };
        assert!(guard.knows(&trusted, None, &rules(), NOW));
        let noted = Noted::SignedIn { sign_in: trusted };
        assert_eq!(guard.note(&noted, &rules(), NOW), []);
        assert!(!guard.has_account(Kind::Vpn, "nobody"));
    }

    #[test]
    fn the_settings_give_how_long_a_place_stays_known() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let home = sign_in("sam", "203.0.113.7");
        let away = sign_in("sam", "198.51.100.4");
        let (cookie, noted) = guard.browser(Kind::Vpn, "sam", None).unwrap();
        for noted in [signed_in("sam", "203.0.113.7"), noted] {
            guard.note(&noted, &rules(), NOW);
        }
        let [month, two_years] = [30, 730].map(|days| Rules {
            known_for: days * DAY,
            ..rules()
        });
        for (rules, days) in [(&month, 30), (&rules(), 180), (&two_years, 730)] {
            for (now, known) in [(NOW + days * DAY, true), (NOW + days * DAY + 1, false)] {
                assert_eq!(guard.knows(&home, None, rules, now), known, "{days}");
                assert_eq!(guard.knows(&away, cookie.as_deref(), rules, now), known);
                let anyone = guard.anyone_knows(Kind::Vpn, &home.origin, None, rules, now);
                assert_eq!(anyone, known);
                assert_eq!(guard.known(rules, now).0.len(), usize::from(known));
            }
        }
        let later = NOW + 31 * DAY;
        assert_eq!(guard.tick(&rules(), later), []);
        assert!(guard.has_account(Kind::Vpn, "sam"));
        assert_eq!(guard.tick(&month, later + PRUNE_EVERY), []);
        assert!(!guard.has_account(Kind::Vpn, "sam"));
    }

    #[test]
    fn an_account_s_locks_grow_up_to_the_longest_the_settings_allow() {
        for (hours, lengths) in [
            (1, [900, 1800, 3600, 3600]),
            (24, [900, 1800, 3600, 7200]),
            (720, [900, 1800, 3600, 7200]),
        ] {
            let rules = Rules {
                longest_lock: hours * 3600,
                ..rules()
            };
            assert_eq!(
                [0, 1, 2, 3].map(|before| rules.locks().after(before)),
                lengths
            );
            assert_eq!(rules.locks().after(40), hours * 3600);
            assert_eq!(rules.lockdowns().after(40), DAY);
        }
    }

    #[test]
    fn a_browser_is_known_by_its_token_for_each_account_that_used_it() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let away = sign_in("sam", "198.51.100.4");
        let (cookie, noted) = guard.browser(Kind::Vpn, "sam", None).unwrap();
        let sams = cookie.unwrap();
        guard.note(&noted, &rules(), NOW);
        assert!(guard.knows(&away, Some(&sams), &rules(), NOW));
        assert!(!guard.knows(&away, None, &rules(), NOW));
        assert!(!guard.knows(&away, Some("made-up"), &rules(), NOW));
        let lena = sign_in("lena", "198.51.100.4");
        assert!(!guard.knows(&lena, Some(&sams), &rules(), NOW));
        let (cookie, noted) = guard.browser(Kind::Vpn, "lena", Some(&sams)).unwrap();
        let both = cookie.unwrap();
        guard.note(&noted, &rules(), NOW);
        assert!(both.ends_with(&format!(".{sams}")), "{both}");
        for sign_in in [&away, &lena] {
            assert!(guard.knows(sign_in, Some(&both), &rules(), NOW));
        }
        let (cookie, noted) = guard.browser(Kind::Vpn, "sam", Some(&both)).unwrap();
        assert_eq!(cookie, None);
        guard.note(&noted, &rules(), NOW + 5);
        let (_kind, _name, seen) = guard
            .accounts()
            .find(|(_kind, name, _seen)| *name == "sam")
            .unwrap();
        assert_eq!(seen.browsers.values().collect::<Vec<_>>(), [&(NOW + 5)]);
        let mut cookie = Some(both);
        for n in 0..6 {
            let name = format!("user{n}");
            let (next, noted) = guard.browser(Kind::Vpn, &name, cookie.as_deref()).unwrap();
            guard.note(&noted, &rules(), NOW);
            cookie = next;
        }
        let cookie = cookie.unwrap();
        assert_eq!(cookie.split('.').count(), TOKENS_PER_BROWSER);
        assert!(!cookie.contains(&sams));
        let newest = sign_in("user5", "198.51.100.4");
        assert!(guard.knows(&newest, Some(&cookie), &rules(), NOW));
    }

    #[test]
    fn failed_sign_ins_lock_an_account_twice_as_long_each_time() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let noted = failed("sam", "198.51.100.4");
        let limited = |until| Happened::Limited {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
            until,
        };
        for n in 0..9 {
            assert_eq!(guard.note(&noted, &rules(), NOW + n), []);
        }
        assert_eq!(guard.paused(Kind::Vpn, "sam", NOW + 9), None);
        let until = NOW + 9 + 900;
        assert_eq!(guard.note(&noted, &rules(), NOW + 9), [limited(until)]);
        assert_eq!(
            guard.paused(Kind::Vpn, "sam", until - 1),
            Some(Pause::Account(Some(until)))
        );
        assert_eq!(guard.paused(Kind::Admin, "sam", until - 1), None);
        assert_eq!(guard.paused(Kind::Vpn, "sam", until), None);
        for n in 0..12 {
            assert_eq!(guard.note(&noted, &rules(), NOW + 10 + n), []);
        }
        let next = until + 60;
        assert_eq!(
            guard.note(&noted, &rules(), next),
            [limited(next + 1800)],
            "the attack on the account went on while it was locked"
        );
        let much_later = next + 1800 + DAY + 1;
        for n in 0..9 {
            assert_eq!(guard.note(&noted, &rules(), much_later + n), []);
        }
        assert_eq!(
            guard.note(&noted, &rules(), much_later + 9),
            [limited(much_later + 9 + 3600)]
        );
    }

    #[test]
    fn no_failed_sign_ins_lock_an_account_while_the_setting_is_0() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let never = Rules {
            account_failures: 0,
            ..rules()
        };
        for n in 0..30 {
            assert_eq!(
                guard.note(&failed("sam", "198.51.100.4"), &never, NOW + n),
                []
            );
        }
        assert_eq!(guard.paused(Kind::Vpn, "sam", NOW + 31), None);
    }

    #[test]
    fn signing_in_from_a_new_network_forgives_the_mistakes_made_there() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let noted = failed("sam", "198.51.100.4");
        for _failure in 0..9 {
            assert_eq!(guard.note(&noted, &rules(), NOW), []);
        }
        let at_home = signed_in("sam", "203.0.113.7");
        assert_eq!(guard.note(&at_home, &rules(), NOW), [Happened::NewNetwork]);
        for _failure in 0..9 {
            assert_eq!(guard.note(&noted, &rules(), NOW), []);
        }
        assert_eq!(guard.note(&at_home, &rules(), NOW), []);
        assert_eq!(
            guard.note(&noted, &rules(), NOW).len(),
            1,
            "a sign-in from a network known already forgives nothing"
        );
    }

    #[test]
    fn a_guessed_password_locks_the_account_until_it_is_cleared() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let guessed = Noted::Guessed {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
            from: "198.51.100.4".to_owned(),
        };
        assert_eq!(
            guard.note(&guessed, &rules(), NOW),
            [Happened::Guessed {
                kind: Kind::Vpn,
                name: "sam".to_owned(),
                from: "198.51.100.4".to_owned(),
            }]
        );
        assert_eq!(guard.note(&guessed, &rules(), NOW + 1), []);
        assert_eq!(guard.tick(&rules(), NOW + 90 * DAY), []);
        assert_eq!(
            guard.paused(Kind::Vpn, "sam", NOW + 90 * DAY),
            Some(Pause::Account(None))
        );
        guard.note(&cleared("sam"), &rules(), NOW + 91 * DAY);
        assert_eq!(guard.paused(Kind::Vpn, "sam", NOW + 91 * DAY), None);
        assert_eq!(guard.note(&guessed, &rules(), NOW + 92 * DAY).len(), 1);
    }

    #[test]
    fn a_guessed_password_can_leave_the_lock_as_it_is() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let alert = Rules {
            guessed: OnGuess::Alert,
            ..rules()
        };
        for _try in 0..10 {
            guard.note(&failed("sam", "198.51.100.4"), &alert, NOW);
        }
        let guessed = Noted::Guessed {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
            from: "198.51.100.4".to_owned(),
        };
        assert_eq!(guard.note(&guessed, &alert, NOW + 60).len(), 1);
        assert_eq!(guard.note(&guessed, &alert, NOW + 120), []);
        assert_eq!(
            guard.paused(Kind::Vpn, "sam", NOW + 120),
            Some(Pause::Account(Some(NOW + 900)))
        );
        assert_eq!(guard.paused(Kind::Vpn, "sam", NOW + 900), None);
        assert_eq!(guard.note(&guessed, &alert, NOW + 60 + TOLD_FOR).len(), 1);
    }

    #[test]
    fn a_replica_records_and_leaves_the_decision_to_its_primary() {
        let dir = TestDir::new();
        let mut replica = guard(&dir);
        let other = TestDir::new();
        let mut primary = super::tests::guard(&other);
        for number in 0..60 {
            let noted = failed(&format!("user-{number}"), "198.51.100.4");
            let told = replica.note_for_primary(noted.clone(), &rules(), NOW);
            assert_eq!(told, Some(noted));
        }
        assert_eq!(replica.state.attack, None);
        assert_eq!(replica.state.lockdown, None);
        assert_eq!(replica.refusals(), None);
        for _try in 0..3 {
            let refused = Noted::Refused {
                sign_in: sign_in("sam", "198.51.100.4"),
            };
            assert_eq!(replica.note_for_primary(refused, &rules(), NOW), None);
        }
        assert_eq!(replica.failures(&rules(), NOW), 63);
        let refusals = replica.refusals().unwrap();
        assert_eq!(refusals, Noted::Refusals { count: 3 });
        assert_eq!(replica.refusals(), None);

        assert_eq!(primary.note(&refusals, &rules(), NOW), []);
        assert_eq!(primary.failures(&rules(), NOW), 3);
        let many = Noted::Refusals { count: 47 };
        assert_eq!(primary.note(&many, &rules(), NOW), [Happened::LockedDown]);
    }

    #[test]
    fn a_network_or_browser_of_any_account_counts_before_a_directory_tells_whose_it_is() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        guard.note(&signed_in("sam", "203.0.113.7"), &rules(), NOW);
        let (cookie, noted) = guard.browser(Kind::Vpn, "sam", None).unwrap();
        guard.note(&noted, &rules(), NOW);
        let knows = |kind, address, cookie: Option<&str>| {
            let origin = sign_in("anyone", address).origin;
            guard.anyone_knows(kind, &origin, cookie, &rules(), NOW)
        };
        assert!(knows(Kind::Vpn, "203.0.113.99", None));
        assert!(knows(Kind::Vpn, "198.51.100.4", cookie.as_deref()));
        assert!(!knows(Kind::Vpn, "198.51.100.4", None));
        assert!(!knows(Kind::Admin, "203.0.113.99", cookie.as_deref()));
    }

    #[test]
    fn of_too_many_unknown_names_the_oldest_goes_first() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        for name in 0..MOST_STRANGERS as u64 {
            guard.stranger(name).last = NOW + name;
        }
        guard.stranger(1).last = NOW + DAY;
        guard.stranger(u64::MAX).last = NOW + DAY;
        guard.stranger(u64::MAX - 1).last = NOW + DAY;
        assert_eq!(guard.strangers.len(), MOST_STRANGERS);
        let kept = |name: u64| guard.strangers.contains_key(&name);
        assert_eq!(
            [0, 1, 2, 3, u64::MAX, u64::MAX - 1].map(kept),
            [false, true, false, true, true, true]
        );
    }

    #[test]
    fn names_no_account_has_pause_alike_and_are_not_written() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let noted = Noted::Failed {
            sign_in: sign_in("nobody", "198.51.100.4"),
            exists: false,
        };
        for _failure in 0..10 {
            assert_eq!(guard.note(&noted, &rules(), NOW), []);
        }
        assert_eq!(
            guard.paused(Kind::Vpn, "nobody", NOW),
            Some(Pause::Account(Some(NOW + 900)))
        );
        assert!(!guard.has_account(Kind::Vpn, "nobody"));
        guard.save().unwrap();
        let file = fs::read_to_string(dir.path().join(FILE)).unwrap();
        assert!(!file.contains("nobody"), "{file}");
        assert_eq!(guard.tick(&rules(), NOW + 30 * DAY), []);
        assert!(guard.strangers.is_empty());
    }

    #[test]
    fn the_name_of_a_removed_account_pauses_like_an_unknown_one() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        guard.note(&signed_in("sam", "203.0.113.7"), &rules(), NOW);
        assert!(guard.has_account(Kind::Vpn, "sam"));
        let removed = Noted::Removed {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
        };
        guard.note(&removed, &rules(), NOW);
        assert!(!guard.has_account(Kind::Vpn, "sam"));
        let noted = Noted::Failed {
            sign_in: sign_in("sam", "198.51.100.4"),
            exists: false,
        };
        for _failure in 0..10 {
            assert_eq!(guard.note(&noted, &rules(), NOW), []);
        }
        assert_eq!(
            guard.paused(Kind::Vpn, "sam", NOW),
            Some(Pause::Account(Some(NOW + 900)))
        );
    }

    #[test]
    fn many_failed_sign_ins_lock_the_server_down() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        assert_eq!(spray(&mut guard, &rules(), 49, NOW), []);
        assert_eq!(guard.paused(Kind::Vpn, "sam", NOW), None);
        let last = failed("sam", "192.0.2.4");
        assert_eq!(guard.note(&last, &rules(), NOW), [Happened::LockedDown]);
        let until = NOW + 900;
        assert_eq!(
            guard.state.lockdown,
            Some(Lockdown {
                since: NOW,
                until: Some(until),
                length: 900,
                by: By::Itself,
                why: "50 failed sign-ins with 50 names from 50 networks within 10 minutes"
                    .to_owned(),
            })
        );
        for name in ["sam", "lena", "nobody"] {
            assert_eq!(
                guard.paused(Kind::Admin, name, NOW),
                Some(Pause::Lockdown(Some(until)))
            );
        }
        assert_eq!(guard.note(&last, &rules(), NOW + 1), []);
        assert_eq!(guard.tick(&rules(), until - 1), []);
        let over = guard.tick(&rules(), until);
        assert!(matches!(over[..], [Happened::LockdownOver(_)]), "{over:?}");
        assert_eq!(guard.paused(Kind::Vpn, "sam", until), None);
        assert_eq!(guard.busiest(), Some((NOW, 51)));
    }

    #[test]
    fn failures_older_than_ten_minutes_do_not_count() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let no_locks = Rules {
            account_failures: 0,
            ..rules()
        };
        for minute in 0..60 {
            assert_eq!(spray(&mut guard, &no_locks, 4, NOW + minute * 60), []);
        }
        assert_eq!(guard.failures(&rules(), NOW + 59 * 60), 40);
        assert_eq!(guard.failures(&rules(), NOW + 69 * 60), 0);
        assert_eq!(guard.busiest(), Some((NOW + 50 * 60, 40)));
        assert_eq!(guard.tick(&rules(), NOW + PERIODS_KEPT + 3601), []);
        assert_eq!(guard.busiest(), None);
    }

    #[test]
    fn a_lockdown_lasts_as_long_as_the_attack_and_comes_back_sooner() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        assert_eq!(spray(&mut guard, &rules(), 50, NOW), [Happened::LockedDown]);
        let refused = Noted::Refused {
            sign_in: sign_in("sam", "198.51.100.4"),
        };
        for _attempt in 0..10 {
            assert_eq!(guard.note(&refused, &rules(), NOW + 800), []);
        }
        assert_eq!(guard.tick(&rules(), NOW + 900), [Happened::Extended]);
        let until = |guard: &Guard| guard.state.lockdown.as_ref().unwrap().until;
        assert_eq!(until(&guard), Some(NOW + 1800));
        for _attempt in 0..9 {
            assert_eq!(guard.note(&refused, &rules(), NOW + 1700), []);
        }
        let ended = NOW + 1800;
        assert_eq!(guard.tick(&rules(), ended).len(), 1);
        assert_eq!(guard.enough(&rules(), ended), 10);
        assert_eq!(guard.failures(&rules(), ended), 0);
        assert_eq!(spray(&mut guard, &rules(), 9, ended + 60), []);
        assert_eq!(
            spray(&mut guard, &rules(), 1, ended + 61),
            [Happened::LockedDown]
        );
        assert_eq!(until(&guard), Some(ended + 61 + 1800), "twice as long");
        let ended = ended + 61 + 1800;
        assert_eq!(guard.tick(&rules(), ended).len(), 1);
        assert_eq!(guard.enough(&rules(), ended + WATCH), 50);
        let quiet = ended + 8 * DAY;
        assert_eq!(
            spray(&mut guard, &rules(), 50, quiet),
            [Happened::LockedDown]
        );
        assert_eq!(until(&guard), Some(quiet + 900), "a first one again");
    }

    #[test]
    fn a_short_lockdown_does_not_go_on_for_what_began_it() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let rules = Rules {
            minutes: 2,
            ..rules()
        };
        assert_eq!(spray(&mut guard, &rules, 50, NOW), [Happened::LockedDown]);
        let refused = Noted::Refused {
            sign_in: sign_in("sam", "198.51.100.4"),
        };
        for _attempt in 0..10 {
            assert_eq!(guard.note(&refused, &rules, NOW + 70), []);
        }
        assert_eq!(guard.tick(&rules, NOW + 120), [Happened::Extended]);
        assert_eq!(guard.failures(&rules, NOW + 240), 60);
        assert_eq!(guard.tick(&rules, NOW + 240).len(), 1);
        assert_eq!(guard.state.lockdown, None);
    }

    #[test]
    fn what_is_known_late_counts_at_its_own_time_and_begins_now() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let rules = rules();
        assert_eq!(spray(&mut guard, &rules, 49, NOW), []);
        let hour_old = failed("kim", "203.0.113.9");
        for _attempt in 0..rules.account_failures {
            assert_eq!(guard.note_late(&hour_old, &rules, NOW - 3600, NOW), []);
        }
        assert_eq!(guard.failures(&rules, NOW), 49);
        let recent = failed("pat", "203.0.114.9");
        assert_eq!(
            guard.note_late(&recent, &rules, NOW - 300, NOW),
            [Happened::LockedDown]
        );
        let lockdown = guard.state.lockdown.clone().unwrap();
        assert_eq!((lockdown.since, lockdown.until), (NOW, Some(NOW + 900)));
    }

    #[test]
    fn a_server_that_still_records_only_alerts() {
        let dir = TestDir::new();
        let mut guard = Guard::open(&dir.path().join(FILE)).unwrap();
        guard.begin(std::iter::empty(), NOW).unwrap();
        let locks_from = Some(NOW + RECORDING);
        let happened = spray(&mut guard, &rules(), 60, NOW + 10);
        let [
            Happened::Attack {
                tally,
                locks_from: from,
            },
        ] = &happened[..]
        else {
            panic!("{happened:?}");
        };
        assert_eq!((tally.failures, *from), (50, locks_from));
        assert_eq!(guard.tick(&rules(), NOW + 20), []);
        assert_eq!(guard.state.attack.as_ref().unwrap().tally.failures, 60);
        assert_eq!(guard.tick(&rules(), NOW + 10 + WINDOW - 60), []);
        assert_eq!(
            guard.tick(&rules(), NOW + 10 + 2 * WINDOW),
            [Happened::AttackOver]
        );
        assert_eq!(guard.state.attack, None);
        let then = NOW + RECORDING;
        for (days, now, from) in [
            (3, NOW + 3 * DAY - 1, Some(NOW + 3 * DAY)),
            (3, NOW + 3 * DAY, None),
            (7, then - 1, Some(then)),
            (7, then, None),
            (90, then, Some(NOW + 90 * DAY)),
        ] {
            let rules = Rules {
                recording: days * DAY,
                ..rules()
            };
            assert_eq!(guard.locks_from(&rules, now), from, "{days}");
        }
        assert_eq!(
            spray(&mut guard, &rules(), 50, then),
            [Happened::LockedDown]
        );
    }

    #[test]
    fn alert_only_never_locks_the_server_down_and_ends_a_lockdown_of_its_own() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let alert = Rules {
            action: Action::Alert,
            ..rules()
        };
        let happened = spray(&mut guard, &alert, 70, NOW);
        assert!(
            matches!(
                happened[..],
                [Happened::Attack {
                    locks_from: None,
                    ..
                }]
            ),
            "{happened:?}"
        );
        assert_eq!(guard.tick(&rules(), NOW + 1), [Happened::LockedDown]);
        let happened = guard.tick(&alert, NOW + 11);
        assert!(
            matches!(happened[..], [Happened::LockdownOver(_)]),
            "{happened:?}"
        );
        assert_eq!(guard.state.lockdown, None);
    }

    #[test]
    fn an_admin_begins_and_ends_a_lockdown_and_none_follows_at_once() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let by = || By::Admin {
            name: "alex".to_owned(),
        };
        guard.lock_down(by(), "alex locked it down", None, NOW);
        assert_eq!(
            guard.paused(Kind::Vpn, "sam", NOW),
            Some(Pause::Lockdown(None))
        );
        assert_eq!(guard.tick(&rules(), NOW + 90 * DAY), []);
        guard.lock_down(by(), "alex locked it down", Some(3600), NOW + 60);
        let lockdown = guard.state.lockdown.clone().unwrap();
        assert_eq!(
            (lockdown.since, lockdown.until),
            (NOW, Some(NOW + 60 + 3600))
        );
        assert_eq!(spray(&mut guard, &rules(), 80, NOW + 100), []);
        assert_eq!(guard.end_lockdown(true, NOW + 120), Some(lockdown));
        assert_eq!(guard.end_lockdown(true, NOW + 120), None);
        let happened = spray(&mut guard, &rules(), 80, NOW + 130);
        let truce = Some(NOW + 120 + TRUCE);
        assert!(
            matches!(&happened[..], [Happened::Attack { locks_from, .. }] if *locks_from == truce),
            "{happened:?}"
        );
        assert_eq!(
            spray(&mut guard, &rules(), 50, NOW + 120 + TRUCE),
            [Happened::LockedDown]
        );
    }

    #[test]
    fn a_lockdown_without_an_end_waits_for_an_admin() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let endless = Rules {
            minutes: 0,
            ..rules()
        };
        assert_eq!(spray(&mut guard, &endless, 50, NOW), [Happened::LockedDown]);
        assert_eq!(guard.state.lockdown.as_ref().unwrap().until, None);
        assert_eq!(guard.tick(&endless, NOW + 60 * DAY), []);
        assert!(guard.end_lockdown(true, NOW + 60 * DAY).is_some());
    }

    #[test]
    fn a_vpn_sign_in_is_known_by_its_sessions_until_a_day_after_the_last() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        assert!(!guard.had_session("4dBd3Rk1"));
        guard.sessions_open(["4dBd3Rk1"].into_iter(), NOW);
        assert!(guard.had_session("4dBd3Rk1"));
        guard.save().unwrap();
        let mut replica = Guard::open(&dir.path().join(FILE)).unwrap();
        replica.sessions_open(["9xQz7Lm2"].into_iter(), NOW + 60);
        replica.reread().unwrap();
        assert!(replica.had_session("4dBd3Rk1") && replica.had_session("9xQz7Lm2"));
        guard.tick(&rules(), NOW + DAY - 1);
        assert!(guard.had_session("4dBd3Rk1"));
        guard.tick(&rules(), NOW + DAY + PRUNE_EVERY);
        assert!(!guard.had_session("4dBd3Rk1"));
    }

    #[test]
    fn what_is_recorded_is_read_back_and_other_formats_are_refused() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut guard = guard(&dir);
        let providers = [(
            Kind::Admin,
            "alex".to_owned(),
            BTreeMap::from([(64500, NOW)]),
        )];
        let empty = [(Kind::Vpn, "sam".to_owned(), BTreeMap::new())];
        guard
            .begin(providers.into_iter().chain(empty), NOW - RECORDING)
            .unwrap();
        assert!(!guard.has_account(Kind::Vpn, "sam"));
        guard.note(&signed_in("sam", "2001:db8:7::1"), &rules(), NOW);
        spray(&mut guard, &rules(), 50, NOW);
        let row = Lengths {
            first: DAY,
            longest: 30 * DAY,
            double: true,
        };
        assert_eq!(guard.block_length("192.0.2.7/32", &row, NOW), DAY);
        guard.note(
            &Noted::Locked {
                name: "sam".to_owned(),
            },
            &rules(),
            NOW,
        );
        guard.save().unwrap();
        let mut again = Guard::open(&path).unwrap();
        assert_eq!(again.state, guard.state);
        assert_eq!(again.accounts, guard.accounts);
        let alex = SignIn {
            kind: Kind::Admin,
            name: "alex".to_owned(),
            origin: from("192.0.2.200", Some(64500)),
        };
        assert!(again.knows(&alex, None, &rules(), NOW));
        assert_eq!(
            again.block_length("192.0.2.7/32", &row, NOW + 2 * DAY),
            2 * DAY
        );
        again.reread().unwrap();
        assert_eq!(again.state, guard.state);
        fs::remove_file(&path).unwrap();
        again.save().unwrap();
        assert!(!path.exists(), "nothing changed, so nothing is written");
        again.stop();
        again.save().unwrap();
        assert!(!Guard::open(&path).unwrap().records());
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("\"version\":1", "\"version\":2")).unwrap();
        let refusal = Guard::open(&path).err().unwrap();
        assert!(refusal.contains("format version 2 is not"), "{refusal}");
        fs::write(&path, "{}").unwrap();
        assert!(Guard::open(&path).is_err());
    }

    #[test]
    fn the_entries_used_longest_ago_go_first() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        for n in 0..MOST_NETWORKS as u64 + 5 {
            let address = format!("198.51.{n}.9");
            guard.note(&signed_in("sam", &address), &rules(), NOW + n);
        }
        let (_kind, _name, seen) = guard.accounts().next().unwrap();
        assert_eq!(seen.networks.len(), MOST_NETWORKS);
        assert_eq!(seen.networks.values().min(), Some(&(NOW + 5)));
        for n in 0..MOST_BROWSERS as u64 + 3 {
            let noted = Noted::Browser {
                kind: Kind::Vpn,
                name: "sam".to_owned(),
                digest: format!("{n:064}"),
            };
            guard.note(&noted, &rules(), NOW + n);
        }
        let (_kind, _name, seen) = guard.accounts().next().unwrap();
        assert_eq!(seen.browsers.len(), MOST_BROWSERS);
        assert_eq!(seen.browsers.values().min(), Some(&(NOW + 3)));
    }

    #[test]
    fn forgetting_and_removing_an_account_leave_nothing_known() {
        let dir = TestDir::new();
        let mut guard = guard(&dir);
        let home = sign_in("sam", "203.0.113.7");
        let (cookie, browser) = guard.browser(Kind::Vpn, "sam", None).unwrap();
        for noted in [
            Noted::Forgotten {
                kind: Kind::Vpn,
                name: "sam".to_owned(),
            },
            Noted::Removed {
                kind: Kind::Vpn,
                name: "sam".to_owned(),
            },
        ] {
            guard.note(&signed_in("sam", "203.0.113.7"), &rules(), NOW);
            guard.note(&browser, &rules(), NOW);
            assert!(guard.knows(&home, None, &rules(), NOW));
            guard.note(&noted, &rules(), NOW);
            assert!(!guard.knows(&home, cookie.as_deref(), &rules(), NOW));
        }
        let away = failed("sam", "198.51.100.4");
        for _failure in 0..10 {
            guard.note(&away, &rules(), NOW);
        }
        assert!(guard.paused(Kind::Vpn, "sam", NOW).is_some());
        guard.note(
            &Noted::Removed {
                kind: Kind::Vpn,
                name: "sam".to_owned(),
            },
            &rules(),
            NOW,
        );
        assert_eq!(guard.paused(Kind::Vpn, "sam", NOW), None);
    }

    #[test]
    fn the_numbers_are_told_in_words() {
        let one = Tally {
            failures: 1,
            names: 1,
            networks: 1,
            elsewhere: BTreeMap::new(),
        };
        assert_eq!(
            one.words(),
            "1 failed sign-in with 1 name from 1 network within 10 minutes"
        );
        let elsewhere = Tally {
            failures: 1250,
            names: 0,
            networks: 0,
            elsewhere: BTreeMap::from([("vpn-2".to_owned(), 1250)]),
        };
        assert_eq!(
            elsewhere.words(),
            "1,250 failed sign-ins within 10 minutes (1,250 on vpn-2)"
        );
        let both = Tally {
            failures: 1290,
            names: 2,
            networks: 1,
            elsewhere: BTreeMap::from([("vpn-2".to_owned(), 1250), ("vpn-3".to_owned(), 3)]),
        };
        assert_eq!(
            both.words(),
            "1,290 failed sign-ins within 10 minutes (37 with 2 names from 1 network, 1,250 on \
             vpn-2, 3 on vpn-3)"
        );
    }
}
