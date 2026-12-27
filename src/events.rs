//! The Live events feed. Connects and disconnects come from ocserv's session
//! script, which runs `ocpanel record-event`; failed sign-ins and bans come
//! from ocserv's log, which goes into the container log through
//! `ocpanel log-relay`. Each producer writes every event as a small JSON file
//! of its own into the spool directory PANEL_EVENTS_DIR, which only root can
//! use. The helper reads the files in order, removes each, and keeps the
//! events in memory for PANEL_HISTORY_HOURS. Suricata's alerts and the
//! firewall's logged matches can come by the thousand each second; threads of
//! the helper receive those and leave them in its [`Inbox`], and
//! [`crate::repeats`] has a flood of them counted.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
#[cfg(any(unix, test))]
use std::fs;
#[cfg(any(unix, test))]
use std::io::ErrorKind;
use std::io::{BufRead, Write};
use std::net::IpAddr;
#[cfg(any(unix, test))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(any(unix, test))]
use std::sync::Arc;
#[cfg(any(unix, test))]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(unix, test))]
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
#[cfg(any(unix, test))]
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::console::{self, Level};
use crate::files;
use crate::location::Device;
use crate::occtl::Session;

/// The variable that names the spool directory.
pub const SPOOL_VARIABLE: &str = "PANEL_EVENTS_DIR";

/// How many events this process has written to the spool.
static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// An event and when it happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Unix seconds.
    pub time: u64,
    pub what: What,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum What {
    /// A VPN session started.
    Connected {
        user: String,
        group: Option<String>,
        /// The session's ID, as occtl lists it.
        session: Option<u64>,
        /// The address the client connected from.
        from: Option<String>,
        vpn_ipv4: Option<String>,
        vpn_ipv6: Option<String>,
        /// The client's user agent.
        client: Option<String>,
        /// How the session signed in, as the session script's AUTH_METHOD
        /// gives it: plain, radius, oidc or certificate, or certificate+
        /// and the password module that was required with it.
        method: Option<String>,
        /// What the client reported about its device; none when it reported
        /// nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<Device>,
    },
    /// A VPN session ended.
    Disconnected {
        user: String,
        session: Option<u64>,
        from: Option<String>,
        /// How long the session lasted, in seconds.
        seconds: Option<u64>,
        /// Bytes the server received from the client.
        received: Option<u64>,
        /// Bytes the server sent to the client.
        sent: Option<u64>,
    },
    /// ocserv refused a sign-in.
    SignInFailed { user: String, from: Option<String> },
    /// ocserv banned an address.
    Banned {
        address: String,
        score: u64,
        /// Whether ocserv refuses the address. It bans one in the server's own
        /// networks too, but lets it connect. Its log line does not tell, so
        /// the service sets this when it takes the event in.
        #[serde(default = "refused")]
        refused: bool,
    },
    /// The location checks refused a VPN user's sign-in.
    LocationRefused {
        user: String,
        from: String,
        /// What the sign-in scored, 0 to 100.
        score: u32,
        /// Why it scored, in words.
        reasons: Vec<String>,
        /// Whether the user signed in to the user portal; false for the VPN.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        portal: bool,
    },
    /// The location checks let a VPN user's sign-in through and found it
    /// unusual.
    LocationFlagged {
        user: String,
        from: String,
        score: u32,
        reasons: Vec<String>,
        /// Whether the user signed in to the user portal; false for the VPN.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        portal: bool,
    },
    /// The location check of a VPN user's sign-in could not run, so the
    /// sign-in went through.
    LocationUnchecked {
        user: String,
        from: Option<String>,
        /// Why it could not run.
        problem: String,
        /// Whether the user signed in to the user portal; false for the VPN.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        portal: bool,
    },
    /// The device check refused a VPN sign-in, or ended a VPN session, whose
    /// device is not compliant.
    DeviceRefused {
        user: String,
        from: Option<String>,
        /// The group that needs a compliant device.
        group: String,
        /// Why the device does not count as compliant, in words.
        reason: String,
        /// Whether it ended a connected session; false for a sign-in.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        ended: bool,
    },
    /// The attack protection found or did something.
    Protection {
        did: Protected,
        /// The VPN user or the admin concerned; neither when it is the
        /// server.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        admin: Option<String>,
        /// The address it came from; none when it came from many.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
        /// Why, or until when, in words.
        detail: String,
    },
    /// A firewall rule that logs its matches allowed a connection from a VPN
    /// client, or denied a packet.
    FirewallMatch {
        /// The rule's id.
        rule: u64,
        allowed: bool,
        /// The VPN user whose session had the source address; none when no
        /// session did.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        from: String,
        to: String,
        /// "TCP", "UDP", "ICMP", "ICMPv6" or "protocol <number>".
        protocol: String,
        /// The destination port, for TCP and UDP.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        /// How many matches of the rule this row counts; the rest of it is
        /// the last one's.
        #[serde(default = "once", skip_serializing_if = "is_once")]
        times: u64,
    },
    /// One of Suricata's rules matched traffic into or out of a tunnel.
    IntrusionAlert {
        /// The rule's signature ID.
        sid: u64,
        /// The rule's message.
        signature: String,
        /// The rule's class in words, as its classtype names it; none when
        /// it has none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        category: Option<String>,
        /// The rule's priority, 1 the most severe.
        priority: u8,
        /// The VPN user whose session had either address; none when no
        /// session did.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        /// The source and destination of the packet that matched.
        from: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_port: Option<u16>,
        to: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_port: Option<u16>,
        /// "TCP", "UDP", "ICMP" and the like, as Suricata names it.
        protocol: String,
        /// Whether Suricata dropped the packet, as IDS_ACTIONS has it do for
        /// the rule's family.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        blocked: bool,
        /// What ocpanel then did to the user; none when it did nothing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        acted: Option<Acted>,
        /// How many alerts of the signature this row counts; the rest of it
        /// is the last one's.
        #[serde(default = "once", skip_serializing_if = "is_once")]
        times: u64,
    },
}

/// What the attack protection found or did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protected {
    /// It saw an attack, and the server is not locked down.
    Attack,
    /// That attack is over.
    AttackOver,
    /// It locked the server down.
    LockedDown,
    /// The lockdown was due to end, and goes on.
    Extended,
    /// The lockdown is over.
    LockdownOver,
    /// An account takes sign-ins only from its known networks for a while.
    Limited,
    /// An account's password was probably guessed.
    Guessed,
    /// It refused a VPN sign-in.
    Refused,
}

impl Protected {
    /// The state as the Live events page and the alerts name it.
    pub fn label(self) -> &'static str {
        match self {
            Protected::Attack => "Attack",
            Protected::AttackOver => "Attack over",
            Protected::LockedDown => "Locked down",
            Protected::Extended => "Lockdown goes on",
            Protected::LockdownOver => "Lockdown over",
            Protected::Limited => "Account locked",
            Protected::Guessed => "Password guessed",
            Protected::Refused => "Refused",
        }
    }

    /// Whether it ended something.
    pub fn is_end(self) -> bool {
        matches!(self, Protected::AttackOver | Protected::LockdownOver)
    }

    /// The title of an alert about it: with the account, when it concerns
    /// one.
    pub fn title(self, user: Option<&str>) -> String {
        match user {
            Some(user) => format!("{}: {user}", self.label()),
            None => self.label().to_owned(),
        }
    }
}

/// The number of alerts or matches in a row that does not name it.
fn once() -> u64 {
    1
}

fn is_once(times: &u64) -> bool {
    *times == 1
}

/// The value for a ban that was saved without the field.
fn refused() -> bool {
    true
}

/// What the panel and an alert say of a banned address that ocserv lets
/// connect.
pub const NOT_REFUSED: &str = "Not refused: the address is in this server's own network";

/// How many alerts or matches a row counts, in words; none for a single one.
pub fn times_words(times: u64) -> Option<String> {
    (times != 1).then(|| format!("{} times", crate::units::count(times)))
}

/// What ocpanel did to the VPN user whose session a blocked packet belongs
/// to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Acted {
    /// It ended that session.
    Disconnected,
    /// It locked the user and ended all their VPN sessions.
    Locked,
}

/// The kinds of event the Live events page can show alone. The log keeps a
/// number of rows of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Connection,
    Failure,
    Ban,
    Location,
    Device,
    Protection,
    Firewall,
    Intrusion,
}

impl Class {
    pub const ALL: [Class; 8] = [
        Class::Connection,
        Class::Failure,
        Class::Ban,
        Class::Location,
        Class::Device,
        Class::Protection,
        Class::Firewall,
        Class::Intrusion,
    ];

    pub fn of(what: &What) -> Class {
        match what {
            What::Connected { .. } | What::Disconnected { .. } => Class::Connection,
            What::SignInFailed { .. } => Class::Failure,
            What::Banned { .. } => Class::Ban,
            What::LocationRefused { .. }
            | What::LocationFlagged { .. }
            | What::LocationUnchecked { .. } => Class::Location,
            What::DeviceRefused { .. } => Class::Device,
            What::Protection { .. } => Class::Protection,
            What::FirewallMatch { .. } => Class::Firewall,
            What::IntrusionAlert { .. } => Class::Intrusion,
        }
    }

    /// The kind's name in the page's address and on its rows.
    pub fn key(self) -> &'static str {
        match self {
            Class::Connection => "connection",
            Class::Failure => "failure",
            Class::Ban => "ban",
            Class::Location => "location",
            Class::Device => "device",
            Class::Protection => "protection",
            Class::Firewall => "firewall",
            Class::Intrusion => "intrusion",
        }
    }

    pub fn parse(key: &str) -> Option<Class> {
        Class::ALL.into_iter().find(|class| class.key() == key)
    }
}

/// Which of the kept events a page lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shown {
    /// Only events of these kinds; of every kind when empty.
    pub classes: Vec<Class>,
    /// Only events that name this VPN user.
    pub user: Option<String>,
    /// Whether the alerts of muted signatures are listed too.
    pub muted: bool,
}

impl Shown {
    /// Whether an event is listed, with the signatures in `muted` muted.
    pub fn lists(&self, what: &What, muted: &BTreeSet<u64>) -> bool {
        let user = |user: &str| what.users().contains(&user);
        (self.classes.is_empty() || self.classes.contains(&Class::of(what)))
            && self.user.as_deref().is_none_or(user)
            && (self.muted || what.signature().is_none_or(|sid| !muted.contains(&sid)))
    }
}

/// The most live events listed at once.
pub const PAGE: usize = 100;

/// A kind of live event, as an alert channel takes it: one for each kind of
/// [`What`], named as the event's `kind` field names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Live {
    Connected,
    Disconnected,
    SignInFailed,
    Banned,
    LocationRefused,
    LocationFlagged,
    LocationUnchecked,
    DeviceRefused,
    Protection,
    FirewallMatch,
    IntrusionAlert,
}

impl Live {
    /// Every kind, in the order the Alerts page lists them.
    pub const ALL: [Live; 11] = [
        Live::Connected,
        Live::Disconnected,
        Live::SignInFailed,
        Live::Banned,
        Live::LocationRefused,
        Live::LocationFlagged,
        Live::LocationUnchecked,
        Live::DeviceRefused,
        Live::Protection,
        Live::FirewallMatch,
        Live::IntrusionAlert,
    ];

    /// The kind of `what`.
    pub fn of(what: &What) -> Live {
        match what {
            What::Connected { .. } => Live::Connected,
            What::Disconnected { .. } => Live::Disconnected,
            What::SignInFailed { .. } => Live::SignInFailed,
            What::Banned { .. } => Live::Banned,
            What::LocationRefused { .. } => Live::LocationRefused,
            What::LocationFlagged { .. } => Live::LocationFlagged,
            What::LocationUnchecked { .. } => Live::LocationUnchecked,
            What::DeviceRefused { .. } => Live::DeviceRefused,
            What::Protection { .. } => Live::Protection,
            What::FirewallMatch { .. } => Live::FirewallMatch,
            What::IntrusionAlert { .. } => Live::IntrusionAlert,
        }
    }

    /// The kind's name in forms and in the events a webhook receives.
    pub fn key(self) -> &'static str {
        match self {
            Live::Connected => "connected",
            Live::Disconnected => "disconnected",
            Live::SignInFailed => "sign_in_failed",
            Live::Banned => "banned",
            Live::LocationRefused => "location_refused",
            Live::LocationFlagged => "location_flagged",
            Live::LocationUnchecked => "location_unchecked",
            Live::DeviceRefused => "device_refused",
            Live::Protection => "protection",
            Live::FirewallMatch => "firewall_match",
            Live::IntrusionAlert => "intrusion_alert",
        }
    }

    pub fn parse(key: &str) -> Option<Live> {
        Live::ALL.into_iter().find(|kind| kind.key() == key)
    }

    /// The kind as the Alerts page names it, and as a message with one
    /// event of the kind is titled.
    pub fn label(self) -> &'static str {
        match self {
            Live::Connected => "VPN session started",
            Live::Disconnected => "VPN session ended",
            Live::SignInFailed => "VPN sign-in refused",
            Live::Banned => "Address banned",
            Live::LocationRefused => "Location check refused a sign-in",
            Live::LocationFlagged => "Location check flagged a sign-in",
            Live::LocationUnchecked => "Location check could not run",
            Live::DeviceRefused => "Device check refused a device",
            Live::Protection => "Attack protection",
            Live::FirewallMatch => "Firewall rule matched",
            Live::IntrusionAlert => "Intrusion alert",
        }
    }
}

/// The title line of what the location checks found of `user`'s sign-in, for
/// an alert or a message: `found` and the user, as "Refused: sam", or, for
/// the user portal, "Refused portal sign-in: sam".
pub fn location_title(found: &str, portal: bool, user: &str) -> String {
    match portal {
        true => format!("{found} portal sign-in: {user}"),
        false => format!("{found}: {user}"),
    }
}

/// How a location check that could not run is titled: "Check failed" for the
/// VPN and "Unchecked" for the user portal, whose title goes on with
/// "portal sign-in".
pub fn unchecked_title(portal: bool, user: &str) -> String {
    match portal {
        true => location_title("Unchecked", portal, user),
        false => location_title("Check failed", portal, user),
    }
}

/// The title line of what the device check did to `user`, for an alert or a
/// message: it refused a sign-in, or with `ended`, it ended a session.
pub fn device_title(ended: bool, user: &str) -> String {
    match ended {
        true => format!("Disconnected: {user}"),
        false => format!("Refused: {user}"),
    }
}

impl What {
    /// The event ocserv's session script reports, from the variables ocserv
    /// sets for it; none for a REASON other than connect and disconnect.
    pub fn from_script(get: impl Fn(&str) -> Option<String>) -> Result<Option<What>, String> {
        let text = |name: &str| get(name).filter(|value| !value.is_empty());
        let number = |name: &str| -> Result<Option<u64>, String> {
            match text(name) {
                None => Ok(None),
                Some(value) => value
                    .parse()
                    .map(Some)
                    .map_err(|error| format!("{name} is not a whole number: '{value}': {error}")),
            }
        };
        let user = || text("USERNAME").ok_or_else(|| "USERNAME is not set".to_owned());
        match text("REASON").as_deref() {
            Some("connect") => Ok(Some(What::Connected {
                user: user()?,
                group: text("GROUPNAME"),
                session: number("ID")?,
                from: text("IP_REAL"),
                vpn_ipv4: text("IP_REMOTE").filter(|address| !address.contains(':')),
                vpn_ipv6: text("IPV6_REMOTE"),
                client: text("USER_AGENT"),
                method: text("AUTH_METHOD"),
                device: Some(Device::from_script(text)).filter(|device| !device.is_empty()),
            })),
            Some("disconnect") => Ok(Some(What::Disconnected {
                user: user()?,
                session: number("ID")?,
                from: text("IP_REAL"),
                seconds: number("STATS_DURATION")?,
                received: number("STATS_BYTES_IN")?,
                sent: number("STATS_BYTES_OUT")?,
            })),
            Some(_) | None => Ok(None),
        }
    }

    /// The event a line of ocserv's log reports, if any: a refused sign-in,
    /// which a worker logs as `worker[NAME]: ADDRESS FILE:LINE: failed
    /// authentication for 'NAME'`, or a ban, which the main process logs as
    /// `main: added IP 'ADDRESS' (with score N) to ban list, ...`. A line whose
    /// own message starts like one of them but does not finish like it is an
    /// error.
    ///
    /// Anyone can try to sign in with a name that looks like the rest of a
    /// line, so the name of a refused sign-in is the one that is in both
    /// places, and a ban is a line that starts as one.
    pub fn from_log_line(line: &str) -> Result<Option<What>, String> {
        const FAILED: &str = "failed authentication for '";
        const BANNED: &str = "main: added IP '";
        const SCORE: &str = "' (with score ";
        let line = line.trim_end();
        if line.starts_with("worker") && line.contains(FAILED) {
            let refused = line.match_indices(FAILED).find_map(|(at, _)| {
                let user = line[at + FAILED.len()..].strip_suffix('\'')?;
                Some((user, after_name(&line[..at], user)?))
            });
            let Some((user, rest)) = refused else {
                let message = line.rsplit_once("]: ").map_or(line, |(_, message)| message);
                return match message.contains(FAILED) {
                    true => Err(format!(
                        "a failed sign-in line is not in the form ocserv writes: {line}"
                    )),
                    false => Ok(None),
                };
            };
            let from = rest
                .split_whitespace()
                .next()
                .filter(|address| address.parse::<IpAddr>().is_ok())
                .map(str::to_owned);
            return Ok(Some(What::SignInFailed {
                user: user.to_owned(),
                from,
            }));
        }
        if let Some(ban) = line.strip_prefix(BANNED) {
            let malformed = || format!("a ban line is not in the form ocserv writes: {line}");
            let (address, rest) = ban.split_once(SCORE).ok_or_else(malformed)?;
            address
                .parse::<IpAddr>()
                .map_err(|error| format!("{}: {error}", malformed()))?;
            let (score, _) = rest.split_once(')').ok_or_else(malformed)?;
            let score = score
                .parse()
                .map_err(|error| format!("{}: {error}", malformed()))?;
            return Ok(Some(What::Banned {
                address: address.to_owned(),
                score,
                refused: true,
            }));
        }
        Ok(None)
    }
}

/// What comes after the start of a worker's line, when the name in its
/// brackets is `user`: `worker[jo]: `. ocserv writes `worker: ` before it knows
/// a name, and `worker[vhost:vpn.example.com: jo]: ` when it has several
/// virtual hosts.
fn after_name<'line>(line: &'line str, user: &str) -> Option<&'line str> {
    if let Some(rest) = line.strip_prefix("worker: ") {
        return Some(rest);
    }
    let named = line.strip_prefix("worker[")?;
    if let Some(rest) = named.strip_prefix(format!("{user}]: ").as_str()) {
        return Some(rest);
    }
    let host = named.strip_prefix("vhost:")?.split([':', ']']).next()?;
    let start = match user {
        "" => format!("vhost:{host}]: "),
        user => format!("vhost:{host}: {user}]: "),
    };
    named.strip_prefix(start.as_str())
}

/// The spool directory PANEL_EVENTS_DIR names, which must be absolute.
pub fn spool_dir(get: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf, String> {
    let value = get(SPOOL_VARIABLE).ok_or_else(|| format!("{SPOOL_VARIABLE} is not set"))?;
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(format!(
            "{SPOOL_VARIABLE} must be an absolute path, not {}",
            path.display()
        ));
    }
    Ok(path)
}

/// The spool directory, where producers leave events and the helper picks
/// them up.
pub struct Spool {
    dir: PathBuf,
}

/// What reading the spool found.
#[cfg(any(unix, test))]
#[derive(Debug, Default)]
pub struct Drained {
    /// The events, oldest first.
    pub events: Vec<Event>,
    /// Files that could not be read, parsed or removed, and why.
    pub problems: Vec<String>,
}

impl Spool {
    pub fn new(dir: PathBuf) -> Spool {
        Spool { dir }
    }

    /// Writes `event` as a file of its own, named so that the files sort in
    /// the order they were written: the event's time, the writing process,
    /// and the number of events the process wrote before, which its threads
    /// share, so no two files of one process have the same name.
    pub fn write(&self, event: &Event) -> Result<(), String> {
        let json = serde_json::to_vec(event)
            .map_err(|error| format!("an event could not be encoded: {error}"))?;
        let sequence = WRITTEN.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "{:020}-{:010}-{sequence:010}.json",
            event.time,
            std::process::id()
        );
        files::write_private(&self.dir.join(name), &json)
    }

    /// Reads every event file, oldest first, and removes it. A file that is
    /// not an event is removed too and named in the problems; a file still
    /// being written, whose name ends in `.tmp`, is left for the next time.
    #[cfg(any(unix, test))]
    pub fn drain(&self) -> Drained {
        let mut drained = Drained::default();
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) => {
                drained
                    .problems
                    .push(format!("{}: {error}", self.dir.display()));
                return drained;
            }
        };
        let mut names = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => names.push(entry.file_name()),
                Err(error) => drained
                    .problems
                    .push(format!("an entry of {}: {error}", self.dir.display())),
            }
        }
        names.retain(|name| Path::new(name).extension().is_some_and(|ext| ext == "json"));
        names.sort();
        for name in names {
            let path = self.dir.join(&name);
            match fs::read(&path) {
                Ok(bytes) => match serde_json::from_slice::<Event>(&bytes) {
                    Ok(event) => drained.events.push(event),
                    Err(error) => drained.problems.push(format!(
                        "{} is not an event and was removed: {error}",
                        path.display()
                    )),
                },
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => {
                    drained
                        .problems
                        .push(format!("{}: {error}", path.display()));
                    continue;
                }
            }
            if let Err(error) = fs::remove_file(&path) {
                drained
                    .problems
                    .push(format!("{} could not be removed: {error}", path.display()));
            }
        }
        drained
    }
}

/// How many alerts and firewall matches the helper takes in at a time. A
/// flood brings some 50,000 a second.
#[cfg(any(unix, test))]
const TAKEN_AT_ONCE: usize = 10_000;

/// The most that wait for it, as while another request keeps the helper
/// busy.
#[cfg(any(unix, test))]
const MOST_WAITING: usize = 50_000;

/// Where the helper's threads that receive alerts and firewall matches leave
/// them.
#[cfg(any(unix, test))]
#[derive(Clone)]
pub struct Outbox {
    events: Sender<Event>,
    waiting: Arc<Waiting>,
}

/// Where the helper takes them from.
#[cfg(any(unix, test))]
pub struct Inbox {
    events: Receiver<Event>,
    waiting: Arc<Waiting>,
}

#[cfg(any(unix, test))]
#[derive(Default)]
struct Waiting {
    events: AtomicUsize,
    /// How many came while there was no room.
    refused: AtomicU64,
}

#[cfg(any(unix, test))]
pub fn inbox() -> (Outbox, Inbox) {
    let (sender, receiver) = channel();
    let waiting = Arc::new(Waiting::default());
    let outbox = Outbox {
        events: sender,
        waiting: Arc::clone(&waiting),
    };
    let inbox = Inbox {
        events: receiver,
        waiting,
    };
    (outbox, inbox)
}

#[cfg(any(unix, test))]
impl Outbox {
    /// Leaves `event` for the helper, or only counts it when there is no
    /// room.
    pub fn leave(&self, event: Event) -> Result<(), String> {
        if self.waiting.events.load(Ordering::Relaxed) >= MOST_WAITING {
            self.waiting.refused.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        self.waiting.events.fetch_add(1, Ordering::Relaxed);
        self.events
            .send(event)
            .map_err(|error| format!("live events are collected no more: {error}"))
    }
}

#[cfg(any(unix, test))]
impl Inbox {
    /// The events that come within `time`, in the order they came, and how
    /// many others there was no room for since the last call. A flood ends
    /// the wait early, so that it does not pile up.
    pub fn take(&self, time: Duration) -> (Vec<Event>, u64) {
        let until = Instant::now() + time;
        let mut events = Vec::new();
        while events.len() < TAKEN_AT_ONCE {
            let left = until.saturating_duration_since(Instant::now());
            match self.events.recv_timeout(left) {
                Ok(event) => events.push(event),
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => {
                    std::thread::sleep(left);
                    break;
                }
            }
        }
        self.waiting
            .events
            .fetch_sub(events.len(), Ordering::Relaxed);
        (events, self.waiting.refused.swap(0, Ordering::Relaxed))
    }
}

/// Writes each line of ocserv's log from `input` to `output` as `shape`
/// makes it from the line's level, source and text: WARN for a failed
/// sign-in or a ban, INFO for any other line, from ocserv. A line that is
/// already in the container log's shape keeps its own level and source: the
/// session script wrote it, whose output ocserv sends to its own log. Leaves
/// each failed sign-in and ban in `spool`, when there is one, stamped with
/// `now`. Ends at
/// the end of the input. An output that cannot be written ends it with an
/// error, since ocserv must not run without its log; an event that cannot be
/// recorded is reported on the output, as a WARN line from log-relay.
pub fn relay(
    input: &mut impl BufRead,
    output: &mut impl Write,
    spool: Option<&Spool>,
    now: impl Fn() -> Result<u64, String>,
    shape: impl Fn(Level, &str, &str) -> String,
) -> Result<(), String> {
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = input
            .read_until(b'\n', &mut line)
            .map_err(|error| format!("ocserv's log could not be read: {error}"))?;
        if read == 0 {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end_matches(['\n', '\r']);
        if let Some((level, source, message)) = console::parts(text) {
            write_line(output, &shape(level, source, message))?;
            continue;
        }
        let (level, recorded) = match What::from_log_line(text) {
            Ok(Some(what)) => (
                Level::Warn,
                match spool {
                    Some(spool) => now().and_then(|time| spool.write(&Event { time, what })),
                    None => Ok(()),
                },
            ),
            Ok(None) => (Level::Info, Ok(())),
            Err(problem) => (Level::Info, Err(problem)),
        };
        write_line(output, &shape(level, "ocserv", text))?;
        if let Err(problem) = recorded {
            let message = format!("an event was not recorded: {problem}");
            write_line(output, &shape(Level::Warn, "log-relay", &message))?;
        }
    }
}

/// Writes `text` and a line break to the container log at once.
fn write_line(output: &mut impl Write, text: &str) -> Result<(), String> {
    output
        .write_all(format!("{text}\n").as_bytes())
        .and_then(|()| output.flush())
        .map_err(|error| format!("the container log could not be written: {error}"))
}

/// Leaves the failed sign-in or ban a line of ocserv's log reports in
/// `spool`, stamped with `now`; any other line leaves nothing.
pub fn record_log_line(
    line: &str,
    spool: &Spool,
    now: impl Fn() -> Result<u64, String>,
) -> Result<(), String> {
    match What::from_log_line(line)? {
        Some(what) => spool.write(&Event { time: now()?, what }),
        None => Ok(()),
    }
}

/// The message of a line a syslog daemon wrote for ocserv: the text after
/// the line's program tag, the last word before its first ": ", when that
/// tag is `ocserv` or `ocserv[PID]`, as rsyslog and BusyBox syslogd write
/// them. None for a line another program wrote.
pub fn syslog_message(line: &str) -> Option<&str> {
    let (head, message) = line.split_once(": ")?;
    let program = match head.rsplit_once(' ') {
        Some((_, program)) => program,
        None => head,
    };
    let ours = program == "ocserv"
        || program
            .strip_prefix("ocserv[")
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()));
    ours.then_some(message)
}

/// VPN sessions by the addresses they have in the VPN, as `IpAddr` writes
/// them. occtl writes some in another way.
pub struct Holders<'all>(HashMap<String, Vec<&'all Session>>);

impl<'all> Holders<'all> {
    pub fn of(sessions: &'all [Session]) -> Holders<'all> {
        let mut found: HashMap<String, Vec<&Session>> = HashMap::new();
        for session in sessions {
            for own in [&session.vpn_ipv4, &session.vpn_ipv6].into_iter().flatten() {
                if let Ok::<IpAddr, _>(address) = own.parse() {
                    found.entry(address.to_string()).or_default().push(session);
                }
            }
        }
        Holders(found)
    }

    /// The session that had the VPN address `address` at `time`, in Unix
    /// seconds. One that began later got the address after its owner then.
    pub fn at(&self, address: &str, time: u64) -> Option<&'all Session> {
        self.0
            .get(address)?
            .iter()
            .copied()
            .find(|session| session.connected_at <= time)
    }
}

/// Names the VPN user behind each firewall match and intrusion alert in
/// `events` that has none: the user whose session in `sessions` had the
/// match's source address then, or either of the alert's addresses, its
/// source first.
pub fn name_users(events: &mut [Event], sessions: &[Session]) {
    let holders = Holders::of(sessions);
    name_by(events, |address, time| {
        holders
            .at(address, time)
            .map(|session| session.user.clone())
    });
}

/// Names the users [`name_users`] does by `user_at`, which gives the user who
/// had an address at a time.
fn name_by(events: &mut [Event], user_at: impl Fn(&str, u64) -> Option<String>) {
    for event in events {
        let time = event.time;
        if let What::FirewallMatch { user, from, .. } = &mut event.what
            && user.is_none()
        {
            *user = user_at(from, time);
        }
        if let What::IntrusionAlert { user, from, to, .. } = &mut event.what
            && user.is_none()
        {
            *user = user_at(from, time).or_else(|| user_at(to, time));
        }
    }
}

/// Who got each VPN address and when, as connect events tell. A session can
/// have ended before the events of its packets are collected, and the server
/// lists it no more.
pub struct Connects(HashMap<String, Vec<(u64, String)>>);

impl Connects {
    /// The connects among `events`.
    pub fn of<'all>(events: impl Iterator<Item = &'all Event>) -> Connects {
        let mut found: HashMap<String, Vec<(u64, String)>> = HashMap::new();
        for event in events {
            if let What::Connected {
                user,
                vpn_ipv4,
                vpn_ipv6,
                ..
            } = &event.what
            {
                for address in [vpn_ipv4, vpn_ipv6].into_iter().flatten() {
                    let written = match address.parse::<IpAddr>() {
                        Ok(address) => address.to_string(),
                        Err(_not_an_address) => address.clone(),
                    };
                    found
                        .entry(written)
                        .or_default()
                        .push((event.time, user.clone()));
                }
            }
        }
        Connects(found)
    }

    /// The user who got the VPN address `address` last, up to `time`.
    pub fn user_at(&self, address: &str, time: u64) -> Option<&str> {
        self.0
            .get(address)?
            .iter()
            .filter(|(at, _user)| *at <= time)
            .max_by_key(|(at, _user)| *at)
            .map(|(_at, user)| user.as_str())
    }
}

/// Names the VPN user behind each firewall match and intrusion alert in
/// `events` that has none, as [`name_users`] does, from `connects`.
pub fn name_from_connects(events: &mut [Event], connects: &Connects) {
    name_by(events, |address, time| {
        connects.user_at(address, time).map(str::to_owned)
    });
}

/// Whether `events` contains a firewall match or an intrusion alert whose user
/// is not named yet.
pub fn names_wanted(events: &[Event]) -> bool {
    events.iter().any(|event| {
        matches!(
            &event.what,
            What::FirewallMatch { user: None, .. } | What::IntrusionAlert { user: None, .. }
        )
    })
}

/// An event as the helper keeps it: numbered in the order it arrived, and,
/// for a failed sign-in, why it failed when the user file tells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Logged {
    pub number: u64,
    pub event: Event,
    pub reason: Option<String>,
}

/// The most rows the log keeps, so that events that come without end do not
/// fill the memory.
const MOST_KEPT: usize = 200_000;

/// The events of the last `keep` seconds, at most `most`. When there are
/// more, the [`Class`] with the most rows loses its oldest ones, so a kind
/// that comes without end does not take the place of the others.
pub struct EventLog {
    keep: u64,
    most: usize,
    /// In the order of their numbers.
    events: VecDeque<Logged>,
    next: u64,
}

/// The most rows a kind keeps so that all of them, with `rows` each, have at
/// most `most` together. What the small kinds do not need goes to the large
/// ones.
fn even_share(mut rows: Vec<usize>, most: usize) -> usize {
    rows.sort_unstable();
    let mut left = most;
    for (place, count) in rows.iter().enumerate() {
        let share = left / (rows.len() - place);
        if *count > share {
            return share;
        }
        left -= count;
    }
    most
}

impl EventLog {
    /// A log keeping `hours` of events.
    pub fn new(hours: u64) -> EventLog {
        EventLog {
            keep: hours.saturating_mul(3600),
            most: MOST_KEPT,
            events: VecDeque::new(),
            next: 1,
        }
    }

    /// The log's retention, in hours.
    pub fn hours(&self) -> u64 {
        self.keep / 3600
    }

    pub fn add(&mut self, event: Event, reason: Option<String>) {
        self.events.push_back(Logged {
            number: self.next,
            event,
            reason,
        });
        self.next += 1;
    }

    /// Takes in `logged`, the events a stop saved, on a log nothing has been
    /// added to: each keeps its number, new events are numbered after the
    /// highest, and those older than the log keeps at `now` are dropped.
    pub fn restore(&mut self, mut logged: Vec<Logged>, now: u64) {
        logged.sort_by_key(|logged| logged.number);
        if let Some(last) = logged.last() {
            self.next = self.next.max(last.number.saturating_add(1));
        }
        let mut events = VecDeque::from(logged);
        events.append(&mut self.events);
        self.events = events;
        self.prune(now);
    }

    /// Drops the events older than the log keeps at `now`, and when there
    /// are still too many, the oldest of the kinds with the most rows.
    pub fn prune(&mut self, now: u64) {
        let oldest = now.saturating_sub(self.keep);
        self.events.retain(|logged| logged.event.time >= oldest);
        if self.events.len() <= self.most {
            return;
        }
        let mut rows: HashMap<Class, usize> = HashMap::new();
        for logged in &self.events {
            *rows.entry(Class::of(&logged.event.what)).or_insert(0) += 1;
        }
        let share = even_share(rows.values().copied().collect(), self.most);
        self.events.retain(
            |logged| match rows.get_mut(&Class::of(&logged.event.what)) {
                Some(left) if *left > share => {
                    *left -= 1;
                    false
                }
                Some(_) | None => true,
            },
        );
    }

    /// The events numbered after `after`, oldest first.
    pub fn after(&self, after: u64) -> impl Iterator<Item = &Logged> {
        let first = self.events.partition_point(|logged| logged.number <= after);
        self.events.range(first..)
    }

    /// The newest `count` of the events that `shown` lets through, newest
    /// first, among those numbered after `after` and, when it is given,
    /// before `before`; and when it lets older ones through, the number they
    /// come before.
    pub fn page(
        &self,
        after: u64,
        before: Option<u64>,
        count: usize,
        shown: impl Fn(&Logged) -> bool,
    ) -> (Vec<Logged>, Option<u64>) {
        let end = match before {
            Some(before) => self.events.partition_point(|logged| logged.number < before),
            None => self.events.len(),
        };
        let start = self.events.partition_point(|logged| logged.number <= after);
        let among = self.events.range(start.min(end)..end);
        let mut found = among.rev().filter(|logged| shown(logged));
        let page: Vec<Logged> = found.by_ref().take(count).cloned().collect();
        let older = found.next().and(page.last()).map(|last| last.number);
        (page, older)
    }

    /// Every event kept, oldest first.
    pub fn kept(&self) -> impl DoubleEndedIterator<Item = &Logged> {
        self.events.iter()
    }

    /// The number the newest event took; 0 before the first.
    pub fn newest(&self) -> u64 {
        self.next - 1
    }

    /// The number of the oldest event kept, or of the next to come when
    /// none is kept.
    pub fn oldest(&self) -> u64 {
        match self.events.front() {
            Some(logged) => logged.number,
            None => self.next,
        }
    }
}

impl What {
    /// The VPN users the event names.
    pub fn users(&self) -> Vec<&str> {
        match self {
            What::Connected { user, .. }
            | What::Disconnected { user, .. }
            | What::SignInFailed { user, .. }
            | What::LocationRefused { user, .. }
            | What::LocationFlagged { user, .. }
            | What::LocationUnchecked { user, .. }
            | What::DeviceRefused { user, .. } => vec![user.as_str()],
            What::FirewallMatch { user, .. }
            | What::IntrusionAlert { user, .. }
            | What::Protection { user, .. } => user.as_deref().into_iter().collect(),
            What::Banned { .. } => Vec::new(),
        }
    }

    /// How many alerts or firewall matches the event counts; 1 for an event
    /// of another kind.
    pub fn times(&self) -> u64 {
        match self {
            What::FirewallMatch { times, .. } | What::IntrusionAlert { times, .. } => *times,
            What::Connected { .. }
            | What::Disconnected { .. }
            | What::SignInFailed { .. }
            | What::Banned { .. }
            | What::LocationRefused { .. }
            | What::LocationFlagged { .. }
            | What::LocationUnchecked { .. }
            | What::DeviceRefused { .. }
            | What::Protection { .. } => 1,
        }
    }

    /// Has an alert or a firewall match count `more` of its kind.
    pub fn repeated(&mut self, more: u64) {
        if let What::FirewallMatch { times, .. } | What::IntrusionAlert { times, .. } = self {
            *times = times.saturating_add(more);
        }
    }

    /// The signature an intrusion alert is of.
    pub fn signature(&self) -> Option<u64> {
        match self {
            What::IntrusionAlert { sid, .. } => Some(*sid),
            What::Connected { .. }
            | What::Disconnected { .. }
            | What::SignInFailed { .. }
            | What::Banned { .. }
            | What::LocationRefused { .. }
            | What::LocationFlagged { .. }
            | What::LocationUnchecked { .. }
            | What::DeviceRefused { .. }
            | What::Protection { .. }
            | What::FirewallMatch { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;
    use std::collections::HashMap;
    use std::io::Cursor;

    fn script(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn a_connect_is_read_from_the_script_variables() {
        let what = What::from_script(script(&[
            ("REASON", "connect"),
            ("USERNAME", "alex"),
            ("GROUPNAME", ""),
            ("ID", "245"),
            ("IP_REAL", "203.0.113.20"),
            ("IP_REMOTE", "192.168.255.2"),
            ("REMOTE_HOSTNAME", "alex-laptop"),
            ("DEVICE_PLATFORM", "linux-64"),
            ("USER_AGENT", "Open AnyConnect VPN Agent v9.12"),
            ("AUTH_METHOD", "certificate+radius"),
        ]))
        .unwrap();
        assert_eq!(
            what,
            Some(What::Connected {
                user: "alex".to_owned(),
                group: None,
                session: Some(245),
                from: Some("203.0.113.20".to_owned()),
                vpn_ipv4: Some("192.168.255.2".to_owned()),
                vpn_ipv6: None,
                client: Some("Open AnyConnect VPN Agent v9.12".to_owned()),
                method: Some("certificate+radius".to_owned()),
                device: Some(Device {
                    name: Some("alex-laptop".to_owned()),
                    kind: None,
                    platform: Some("linux-64".to_owned()),
                    agent: Some("Open AnyConnect VPN Agent v9.12".to_owned()),
                }),
            })
        );
        let earlier = br#"{"time":5,"what":{"kind":"connected","user":"sam","group":null,
            "session":null,"from":null,"vpn_ipv4":null,"vpn_ipv6":null,"client":null,
            "method":null}}"#;
        assert!(matches!(
            serde_json::from_slice::<Event>(earlier),
            Ok(Event {
                what: What::Connected { device: None, .. },
                ..
            })
        ));
    }

    #[test]
    fn a_disconnect_includes_its_statistics() {
        let what = What::from_script(script(&[
            ("REASON", "disconnect"),
            ("USERNAME", "sam"),
            ("ID", "246"),
            ("STATS_DURATION", "7380"),
            ("STATS_BYTES_IN", "3120554"),
            ("STATS_BYTES_OUT", "18220901"),
        ]))
        .unwrap();
        assert_eq!(
            what,
            Some(What::Disconnected {
                user: "sam".to_owned(),
                session: Some(246),
                from: None,
                seconds: Some(7380),
                received: Some(3_120_554),
                sent: Some(18_220_901),
            })
        );
    }

    #[test]
    fn other_script_reasons_are_not_events_and_bad_numbers_are_errors() {
        assert_eq!(
            What::from_script(script(&[("REASON", "host-update"), ("USERNAME", "a")])).unwrap(),
            None
        );
        assert!(
            What::from_script(script(&[
                ("REASON", "connect"),
                ("USERNAME", "a"),
                ("ID", "x")
            ]))
            .is_err()
        );
        assert!(What::from_script(script(&[("REASON", "connect")])).is_err());
    }

    #[test]
    fn failed_sign_ins_and_bans_are_read_from_the_log() {
        assert_eq!(
            What::from_log_line(
                "worker[jo]: 203.0.113.9 worker-auth.c:2251: failed authentication for 'jo'\n"
            )
            .unwrap(),
            Some(What::SignInFailed {
                user: "jo".to_owned(),
                from: Some("203.0.113.9".to_owned()),
            })
        );
        assert_eq!(
            What::from_log_line(
                "worker: 2001:db8::7 worker-auth.c:2251: failed authentication for ''"
            )
            .unwrap(),
            Some(What::SignInFailed {
                user: String::new(),
                from: Some("2001:db8::7".to_owned()),
            })
        );
        assert_eq!(
            What::from_log_line(
                "main: added IP '203.0.113.250' (with score 92) to ban list, will be reset at: \
                 Thu Nov 26 06:31:58 2026"
            )
            .unwrap(),
            Some(What::Banned {
                address: "203.0.113.250".to_owned(),
                score: 92,
                refused: true,
            })
        );
    }

    #[test]
    fn a_name_in_the_shape_of_a_log_line_is_read_as_a_name() {
        for name in [
            "x]: 198.51.100.77 y",
            "failed authentication for 'admin",
            "x]: 198.51.100.77 worker-auth.c:1: failed authentication for 'admin",
            "vhost:a: jo",
            "main: added IP '198.51.100.77' (with score 80) to ban list",
        ] {
            let line = format!(
                "worker[{name}]: 203.0.113.9 worker-auth.c:2257: failed authentication for \
                 '{name}'"
            );
            assert_eq!(
                What::from_log_line(&line).unwrap(),
                Some(What::SignInFailed {
                    user: name.to_owned(),
                    from: Some("203.0.113.9".to_owned()),
                }),
                "{line}"
            );
        }
        for line in [
            "main[added IP '198.51.100.77' (with score 80) to ban list]:203.0.113.9:51234 user \
             logged in",
            "main:203.0.113.9:51234 failed authentication attempt for user 'added IP \
             '198.51.100.77' (with score 80)'",
            "worker[q': 198.51.100.77 failed authentication for 'jo]: 203.0.113.9 \
             worker-auth.c:2265: failed reading password",
        ] {
            assert_eq!(What::from_log_line(line).unwrap(), None, "{line}");
        }
        for line in [
            "main: added IP 'nowhere' (with score 80) to",
            "worker[jo]: 203.0.113.9 worker-auth.c:2257: failed authentication for 'jo' (locked)",
        ] {
            assert!(What::from_log_line(line).is_err(), "{line}");
        }
    }

    #[test]
    fn a_failed_sign_in_at_a_virtual_host_has_its_name_and_address() {
        for (named, user) in [
            ("vhost:vpn.example.com: jo", "jo"),
            ("vhost:vpn.example.com", ""),
        ] {
            let line = format!(
                "worker[{named}]: 203.0.113.9 worker-auth.c:2257: failed authentication for \
                 '{user}'"
            );
            assert_eq!(
                What::from_log_line(&line).unwrap(),
                Some(What::SignInFailed {
                    user: user.to_owned(),
                    from: Some("203.0.113.9".to_owned()),
                }),
                "{line}"
            );
        }
    }

    #[test]
    fn ocservs_lines_are_read_from_a_syslog_file_and_others_left_out() {
        let failed = "worker[jo]: 203.0.113.9 worker-auth.c:2251: failed authentication for 'jo'";
        for line in [
            format!("Dec  2 12:00:01 vpn ocserv[1234]: {failed}"),
            format!("Dec  2 12:00:01 vpn daemon.info ocserv[1234]: {failed}"),
            format!("2026-12-02T12:00:01.512+00:00 vpn ocserv[7]: {failed}"),
            format!("Dec  2 12:00:01 vpn ocserv: {failed}"),
        ] {
            assert_eq!(syslog_message(&line), Some(failed), "{line}");
        }
        for line in [
            "Dec  2 12:00:01 ocserv sshd[99]: Accepted password for ocserv: from 203.0.113.9",
            "Dec  2 12:00:01 vpn ocserv-helper[5]: worker: 203.0.113.9 failed",
            "Dec  2 12:00:01 vpn ocserv[]: main: added IP",
            "Dec  2 12:00:01 vpn kernel",
        ] {
            assert_eq!(syslog_message(line), None, "{line}");
        }
    }

    #[test]
    fn a_log_line_leaves_its_event_in_the_spool() {
        let dir = crate::testdir::TestDir::new();
        let spool = Spool::new(dir.path().to_owned());
        record_log_line(
            "main: added IP '203.0.113.250' (with score 92) to ban list, will be reset at: x",
            &spool,
            || Ok(1_764_670_000),
        )
        .unwrap();
        record_log_line("main: worker started", &spool, || Ok(1_764_670_001)).unwrap();
        let drained = spool.drain();
        assert!(drained.problems.is_empty(), "{:?}", drained.problems);
        assert_eq!(
            drained.events,
            [Event {
                time: 1_764_670_000,
                what: What::Banned {
                    address: "203.0.113.250".to_owned(),
                    score: 92,
                    refused: true,
                },
            }]
        );
    }

    #[test]
    fn other_log_lines_are_not_events_and_broken_ones_are_errors() {
        for line in [
            "main[jo]:203.0.113.9:51234 user logged in",
            "worker: 203.0.113.9 failed cookie authentication attempt",
            "note: the line mentions failed authentication for 'x' but is not a worker's",
            "",
        ] {
            assert_eq!(What::from_log_line(line).unwrap(), None, "{line}");
        }
        assert!(What::from_log_line("main: added IP '1.2.3.4' to ban list").is_err());
        assert!(What::from_log_line("main: added IP '1.2.3.4' (with score lots) ...").is_err());
        assert!(What::from_log_line("worker: 1.2.3.4 failed authentication for 'jo").is_err());
    }

    #[test]
    fn the_relay_writes_every_line_with_its_level_and_spools_the_events() {
        let dir = TestDir::new();
        let spool = Spool::new(dir.path().to_path_buf());
        let script = console::line(
            Level::Warn,
            "session",
            "refused user jo from 203.0.113.9: locked",
            "2026-12-02 12:00:01 UTC",
            console::Depth::True,
        );
        let log = "ocserv started\n\
                   [2026-12-02 12:00:01 UTC] [INFO ] [session]    user jo connected\n\
                   SCRIPT\n\
                   worker[jo]: 203.0.113.9 worker-auth.c:2251: failed authentication for 'jo'\r\n\
                   main: added IP 'broken (with score\n\
                   main: added IP '203.0.113.9' (with score 80) to ban list, will be reset at: x\n\
                   a last line without an end"
            .replace("SCRIPT", &script);
        let mut output = Vec::new();
        relay(
            &mut Cursor::new(log),
            &mut output,
            Some(&spool),
            || Ok(1_795_669_200),
            |level, source, text| format!("{level:?} {source}: {text}"),
        )
        .unwrap();
        let written = String::from_utf8(output).unwrap();
        assert_eq!(
            written.lines().collect::<Vec<_>>(),
            [
                "Info ocserv: ocserv started",
                "Info session: user jo connected",
                "Warn session: refused user jo from 203.0.113.9: locked",
                "Warn ocserv: worker[jo]: 203.0.113.9 worker-auth.c:2251: failed authentication \
                 for 'jo'",
                "Info ocserv: main: added IP 'broken (with score",
                "Warn log-relay: an event was not recorded: a ban line is not in the form \
                 ocserv writes: main: added IP 'broken (with score",
                "Warn ocserv: main: added IP '203.0.113.9' (with score 80) to ban list, will be \
                 reset at: x",
                "Info ocserv: a last line without an end",
            ]
        );
        assert!(
            written.ends_with("a last line without an end\n"),
            "{written}"
        );
        let drained = spool.drain();
        assert!(drained.problems.is_empty(), "{:?}", drained.problems);
        let kinds: Vec<&What> = drained.events.iter().map(|event| &event.what).collect();
        assert!(matches!(
            kinds[..],
            [What::SignInFailed { .. }, What::Banned { score: 80, .. }]
        ));
        assert!(spool.drain().events.is_empty());
    }

    #[test]
    fn without_a_spool_the_relay_shapes_every_line_and_records_nothing() {
        let log = "ocserv started\n\
                   worker[jo]: 203.0.113.9 worker-auth.c:2251: failed authentication for 'jo'\n";
        let mut output = Vec::new();
        relay(
            &mut Cursor::new(log),
            &mut output,
            None,
            || Err("no clock is read without a spool".to_owned()),
            |level, source, text| format!("{level:?} {source}: {text}"),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            "Info ocserv: ocserv started\n\
             Warn ocserv: worker[jo]: 203.0.113.9 worker-auth.c:2251: failed authentication \
             for 'jo'\n"
        );
    }

    #[test]
    fn the_spool_is_drained_in_order_and_bad_files_are_reported() {
        let dir = TestDir::new();
        let spool = Spool::new(dir.path().to_path_buf());
        let banned = |time, score| Event {
            time,
            what: What::Banned {
                address: "192.0.2.1".to_owned(),
                score,
                refused: true,
            },
        };
        spool.write(&banned(20, 2)).unwrap();
        spool.write(&banned(10, 1)).unwrap();
        fs::write(dir.path().join("00000000000000000015-x.json"), b"not json").unwrap();
        fs::write(dir.path().join("00000000000000000016-x.json.tmp"), b"half").unwrap();
        let drained = spool.drain();
        assert_eq!(drained.events, [banned(10, 1), banned(20, 2)]);
        assert_eq!(drained.problems.len(), 1, "{:?}", drained.problems);
        assert!(dir.path().join("00000000000000000016-x.json.tmp").exists());
        assert!(spool.drain().events.is_empty());
    }

    #[test]
    fn the_log_keeps_its_hours_and_numbers_events_in_order() {
        let mut log = EventLog::new(1);
        let at = |time| Event {
            time,
            what: What::SignInFailed {
                user: "jo".to_owned(),
                from: None,
            },
        };
        log.add(at(100), None);
        log.add(at(4000), Some("the account is locked".to_owned()));
        log.prune(3800);
        let kept: Vec<&Logged> = log.after(0).collect();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].number, 2);
        assert_eq!(kept[0].reason.as_deref(), Some("the account is locked"));
        log.add(at(4100), None);
        assert_eq!(log.after(2).count(), 1);
        assert_eq!(log.after(3).count(), 0);
    }

    fn banned(score: u64) -> Event {
        Event {
            time: 100,
            what: What::Banned {
                address: "203.0.113.9".to_owned(),
                score,
                refused: true,
            },
        }
    }

    fn refused(user: &str) -> Event {
        Event {
            time: 100,
            what: What::SignInFailed {
                user: user.to_owned(),
                from: None,
            },
        }
    }

    #[test]
    fn a_kind_that_comes_without_end_takes_no_other_kinds_place() {
        let mut log = EventLog {
            most: 5,
            ..EventLog::new(1)
        };
        log.add(refused("jo"), None);
        for score in 80..90 {
            log.add(banned(score), None);
        }
        log.add(refused("sam"), None);
        log.prune(200);
        let kept: Vec<u64> = log.kept().map(|logged| logged.number).collect();
        assert_eq!(kept, [1, 9, 10, 11, 12]);
        log.prune(200);
        assert_eq!(log.kept().count(), 5);
        assert_eq!((log.oldest(), log.newest()), (1, 12));
        assert_eq!(MOST_KEPT, EventLog::new(1).most);
    }

    #[test]
    fn the_kinds_with_the_most_rows_share_what_the_others_leave() {
        for (rows, most, share) in [
            (vec![10], 4, 4),
            (vec![2, 10], 5, 3),
            (vec![10, 1, 10], 9, 4),
            (vec![3, 3, 3], 8, 2),
            (vec![1, 2, 3], 6, 6),
            (Vec::new(), 6, 6),
        ] {
            assert_eq!(even_share(rows.clone(), most), share, "{rows:?}");
            let kept: usize = rows.iter().map(|count| *count.min(&share)).sum();
            assert!(kept <= most, "{rows:?}");
        }
    }

    #[test]
    fn events_are_paged_from_the_newest() {
        let mut log = EventLog::new(1);
        assert_eq!(log.page(0, None, 3, |_| true), (Vec::new(), None));
        for score in 1..=4 {
            log.add(banned(score), None);
            log.add(refused("jo"), None);
        }
        let bans = |logged: &Logged| Class::of(&logged.event.what) == Class::Ban;
        let page = |after, before, count| {
            let (events, older) = log.page(after, before, count, bans);
            let numbers: Vec<u64> = events.iter().map(|logged| logged.number).collect();
            (numbers, older)
        };
        assert_eq!(page(0, None, 3), (vec![7, 5, 3], Some(3)));
        assert_eq!(page(0, Some(3), 3), (vec![1], None));
        assert_eq!(page(0, None, 4), (vec![7, 5, 3, 1], None));
        assert_eq!(page(0, Some(1), 4), (Vec::new(), None));
        assert_eq!(page(0, Some(100), 1), (vec![7], Some(7)));
        assert_eq!(page(3, None, 4), (vec![7, 5], None));
        assert_eq!(page(3, None, 1), (vec![7], Some(7)));
        assert_eq!(page(3, Some(7), 4), (vec![5], None));
        for after in [7, 8, 100] {
            assert_eq!(page(after, None, 4), (Vec::new(), None));
            assert_eq!(page(after, Some(5), 4), (Vec::new(), None));
        }
        assert_eq!(log.page(0, None, 8, |_| true).0.len(), 8);
    }

    #[test]
    fn a_list_names_a_kind_a_user_and_whether_muted_alerts_are_in_it() {
        let alert = What::IntrusionAlert {
            sid: 7,
            signature: "ET SCAN Nmap".to_owned(),
            category: None,
            priority: 3,
            user: Some("sam".to_owned()),
            from: "192.168.255.3".to_owned(),
            from_port: None,
            to: "203.0.113.5".to_owned(),
            to_port: None,
            protocol: "ICMP".to_owned(),
            blocked: false,
            acted: None,
            times: 1,
        };
        let refusal = refused("jo").what;
        let ban = banned(80).what;
        let listed = |shown: &Shown, muted: &[u64]| {
            let muted: BTreeSet<u64> = muted.iter().copied().collect();
            [&alert, &refusal, &ban].map(|what| shown.lists(what, &muted))
        };
        let all = Shown::default();
        assert_eq!(listed(&all, &[]), [true, true, true]);
        assert_eq!(listed(&all, &[7]), [false, true, true]);
        let with_muted = Shown {
            muted: true,
            ..Shown::default()
        };
        assert_eq!(listed(&with_muted, &[7]), [true, true, true]);
        let of_kinds = |classes: &[Class]| Shown {
            classes: classes.to_vec(),
            ..Shown::default()
        };
        let bans = of_kinds(&[Class::Ban]);
        assert_eq!(listed(&bans, &[]), [false, false, true]);
        let two = of_kinds(&[Class::Ban, Class::Failure]);
        assert_eq!(listed(&two, &[]), [false, true, true]);
        for (user, expected) in [
            ("sam", [true, false, false]),
            ("jo", [false, true, false]),
            ("j", [false, false, false]),
        ] {
            let of_user = Shown {
                user: Some(user.to_owned()),
                ..Shown::default()
            };
            assert_eq!(listed(&of_user, &[]), expected, "{user}");
        }
    }

    #[test]
    fn alerts_wait_for_the_helper_in_the_order_they_came() {
        let (outbox, inbox) = inbox();
        let other = outbox.clone();
        let take = || inbox.take(Duration::ZERO);
        outbox.leave(banned(1)).unwrap();
        other.leave(banned(2)).unwrap();
        assert_eq!(take(), (vec![banned(1), banned(2)], 0));
        assert_eq!(take(), (Vec::new(), 0));
        inbox.waiting.events.store(MOST_WAITING, Ordering::Relaxed);
        outbox.leave(banned(3)).unwrap();
        assert_eq!(take(), (Vec::new(), 1));
        inbox.waiting.events.store(0, Ordering::Relaxed);
        outbox.leave(banned(4)).unwrap();
        assert_eq!(take(), (vec![banned(4)], 0));
        drop(inbox);
        assert!(outbox.leave(banned(5)).is_err());
    }

    #[test]
    fn a_flood_ends_the_wait_for_events_and_their_end_does_not() {
        let (outbox, inbox) = inbox();
        for _event in 0..=TAKEN_AT_ONCE {
            outbox.leave(banned(1)).unwrap();
        }
        let started = Instant::now();
        assert_eq!(inbox.take(Duration::from_secs(60)).0.len(), TAKEN_AT_ONCE);
        assert!(started.elapsed() < Duration::from_secs(30));
        let wait = Duration::from_millis(50);
        assert_eq!(inbox.take(wait).0.len(), 1);
        drop(outbox);
        let ended = Instant::now();
        assert_eq!(inbox.take(wait), (Vec::new(), 0));
        assert!(ended.elapsed() >= wait);
    }

    #[test]
    fn the_classes_are_named_and_read() {
        for class in Class::ALL {
            assert_eq!(serde_json::to_value(class).unwrap(), class.key());
            assert_eq!(Class::parse(class.key()), Some(class));
        }
        assert_eq!(Class::parse("all"), None);
        assert_eq!(Class::of(&banned(1).what), Class::Ban);
    }

    #[test]
    fn a_match_saved_without_a_number_counts_once() {
        let saved = r#"{"kind":"firewall_match","rule":3,"allowed":false,"from":"192.168.255.2","to":"10.88.0.1","protocol":"TCP","port":22}"#;
        let mut read: What = serde_json::from_str(saved).unwrap();
        assert_eq!(read.times(), 1);
        assert_eq!(serde_json::to_string(&read).unwrap(), saved);
        read.repeated(4);
        assert_eq!(read.times(), 5);
        let written = serde_json::to_string(&read).unwrap();
        assert!(written.ends_with(r#""port":22,"times":5}"#), "{written}");
        assert_eq!(serde_json::from_str::<What>(&written).unwrap(), read);
        assert_eq!(banned(1).what.times(), 1);
    }

    #[test]
    fn matches_and_alerts_are_named_for_the_sessions_with_their_addresses() {
        let session = |user: &str, vpn_ipv4: &str, vpn_ipv6: &str| Session {
            id: 1,
            user: user.to_owned(),
            group: None,
            state: "connected".to_owned(),
            remote_ip: None,
            vpn_ipv4: Some(vpn_ipv4.to_owned()),
            vpn_ipv6: Some(vpn_ipv6.to_owned()),
            server_ipv4: None,
            server_ipv6: None,
            user_agent: None,
            hostname: None,
            connected_at: 0,
            received: None,
            sent: None,
            udp: false,
            tls_group: None,
            method: None,
            device: None,
            sign_in: None,
        };
        let sessions = [
            session("alex", "192.168.255.2", "fda9:4efe:7e3b:3a9d::2"),
            session("sam", "192.168.255.3", "fda9:4efe:7e3b:3a9d:0:0:0:3"),
            Session {
                connected_at: 11,
                ..session("riley", "192.168.255.9", "fda9:4efe:7e3b:3a9d::9")
            },
        ];
        let matched = |from: &str, user: Option<&str>| Event {
            time: 10,
            what: What::FirewallMatch {
                rule: 3,
                allowed: false,
                user: user.map(str::to_owned),
                from: from.to_owned(),
                to: "10.88.0.1".to_owned(),
                protocol: "TCP".to_owned(),
                port: Some(22),
                times: 1,
            },
        };
        let alerted = |from: &str, to: &str| Event {
            time: 10,
            what: What::IntrusionAlert {
                sid: 2100498,
                signature: "GPL ATTACK_RESPONSE id check returned root".to_owned(),
                category: None,
                priority: 2,
                user: None,
                from: from.to_owned(),
                from_port: Some(80),
                to: to.to_owned(),
                to_port: Some(51234),
                protocol: "TCP".to_owned(),
                blocked: false,
                acted: None,
                times: 1,
            },
        };
        let mut events = vec![
            matched("192.168.255.3", None),
            matched("fda9:4efe:7e3b:3a9d::3", None),
            matched("10.88.0.1", None),
            matched("192.168.255.2", Some("kept")),
            alerted("203.0.113.5", "192.168.255.2"),
            alerted("192.168.255.3", "203.0.113.5"),
            alerted("203.0.113.5", "198.51.100.7"),
            matched("192.168.255.9", None),
            alerted("203.0.113.5", "192.168.255.9"),
        ];
        assert!(names_wanted(&events));
        name_users(&mut events, &sessions);
        let users: Vec<Option<&str>> = events
            .iter()
            .map(|event| match &event.what {
                What::FirewallMatch { user, .. } | What::IntrusionAlert { user, .. } => {
                    user.as_deref()
                }
                other => panic!("not a firewall match or an alert: {other:?}"),
            })
            .collect();
        assert_eq!(
            users,
            [
                Some("sam"),
                Some("sam"),
                None,
                Some("kept"),
                Some("alex"),
                Some("sam"),
                None,
                None,
                None
            ]
        );
        let holders = Holders::of(&sessions);
        let holder = |address: &str| holders.at(address, 11).map(|held| held.user.as_str());
        assert_eq!(holder("192.168.255.9"), Some("riley"));
        assert_eq!(holder("fda9:4efe:7e3b:3a9d::3"), Some("sam"));
        assert_eq!(holder("192.168.255.8"), None);
        assert!(names_wanted(&events));
        assert!(!names_wanted(&events[..2]));

        let connected = |time, user: &str| Event {
            time,
            what: What::Connected {
                user: user.to_owned(),
                group: None,
                session: Some(7),
                from: None,
                vpn_ipv4: Some("192.168.255.9".to_owned()),
                vpn_ipv6: Some("fda9:4efe:7e3b:3a9d:0:0:0:9".to_owned()),
                client: None,
                method: None,
                device: None,
            },
        };
        let log = [
            connected(4, "kim"),
            connected(9, "lee"),
            connected(11, "riley"),
        ];
        let connects = Connects::of(log.iter());
        name_from_connects(&mut events, &connects);
        let named: Vec<Option<&str>> = events
            .iter()
            .map(|event| event.what.users().first().copied())
            .collect();
        assert_eq!(named[6..], [None, Some("lee"), Some("lee")]);
        assert_eq!(named[3], Some("kept"));
        assert_eq!(connects.user_at("fda9:4efe:7e3b:3a9d::9", 8), Some("kim"));
        assert_eq!(connects.user_at("192.168.255.9", 3), None);
        assert_eq!(connects.user_at("192.168.255.2", 30), None);
    }

    #[test]
    fn the_spool_directory_must_be_absolute() {
        let get = |value: &'static str| move |_: &str| Some(OsString::from(value));
        assert!(spool_dir(get("relative/events")).is_err());
        assert!(spool_dir(|_: &str| None).is_err());
        let absolute = if cfg!(windows) {
            r"C:\run\events"
        } else {
            "/run/events"
        };
        assert_eq!(spool_dir(get(absolute)).unwrap(), PathBuf::from(absolute));
    }

    #[test]
    fn a_live_kind_is_named_as_its_event_is() {
        for kind in Live::ALL {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.key());
            assert_eq!(Live::parse(kind.key()), Some(kind));
        }
        let what = What::Banned {
            address: "203.0.113.9".to_owned(),
            score: 80,
            refused: true,
        };
        assert_eq!(
            serde_json::to_value(&what).unwrap()["kind"],
            Live::of(&what).key()
        );
        assert_eq!(
            serde_json::from_str::<What>(r#"{"kind":"banned","address":"203.0.113.9","score":80}"#)
                .unwrap(),
            what
        );
        assert_eq!(Live::parse("nothing"), None);
    }
}
