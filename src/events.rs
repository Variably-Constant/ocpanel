//! The Live events feed. Connects and disconnects come from ocserv's session
//! script, which runs `ocpanel record-event`; failed sign-ins and bans come
//! from ocserv's log, which reaches the container log through
//! `ocpanel log-relay`. Each producer writes every event as a small JSON file
//! of its own into the spool directory PANEL_EVENTS_DIR, which only root can
//! use. The helper reads the files in order, removes each, and keeps the
//! events in memory for PANEL_HISTORY_HOURS.

use std::collections::VecDeque;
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
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::console::Level;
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
    Banned { address: String, score: u64 },
    /// The location checks refused a VPN sign-in.
    LocationRefused {
        user: String,
        from: String,
        /// What the sign-in scored, 0 to 100.
        score: u32,
        /// Why it scored, in words.
        reasons: Vec<String>,
    },
    /// The location checks let a VPN sign-in in and found it unusual.
    LocationFlagged {
        user: String,
        from: String,
        score: u32,
        reasons: Vec<String>,
    },
    /// The location check of a VPN sign-in could not run, so the client was
    /// let in.
    LocationUnchecked {
        user: String,
        from: Option<String>,
        /// Why it could not run.
        problem: String,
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
    },
}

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
    FirewallMatch,
    IntrusionAlert,
}

impl Live {
    /// Every kind, in the order the Alerts page lists them.
    pub const ALL: [Live; 9] = [
        Live::Connected,
        Live::Disconnected,
        Live::SignInFailed,
        Live::Banned,
        Live::LocationRefused,
        Live::LocationFlagged,
        Live::LocationUnchecked,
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
            Live::FirewallMatch => "Firewall rule matched",
            Live::IntrusionAlert => "Intrusion alert",
        }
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
    /// `main: added IP 'ADDRESS' (with score N) to ban list, ...`. A line that
    /// starts like one of them but does not finish like it is an error.
    pub fn from_log_line(line: &str) -> Result<Option<What>, String> {
        const FAILED: &str = "failed authentication for '";
        const BANNED: &str = "added IP '";
        const SCORE: &str = "' (with score ";
        let line = line.trim_end();
        if line.starts_with("worker")
            && let Some(at) = line.find(FAILED)
        {
            let user = line[at + FAILED.len()..]
                .strip_suffix('\'')
                .ok_or_else(|| format!("a failed sign-in line ends without its quote: {line}"))?;
            let from = line
                .split_once(": ")
                .and_then(|(_, rest)| rest.split_whitespace().next())
                .filter(|address| address.parse::<IpAddr>().is_ok())
                .map(str::to_owned);
            return Ok(Some(What::SignInFailed {
                user: user.to_owned(),
                from,
            }));
        }
        if line.starts_with("main")
            && let Some(at) = line.find(BANNED)
        {
            let malformed = || format!("a ban line is not in the form ocserv writes: {line}");
            let (address, rest) = line[at + BANNED.len()..]
                .split_once(SCORE)
                .ok_or_else(malformed)?;
            let (score, _) = rest.split_once(')').ok_or_else(malformed)?;
            let score = score
                .parse()
                .map_err(|error| format!("{}: {error}", malformed()))?;
            return Ok(Some(What::Banned {
                address: address.to_owned(),
                score,
            }));
        }
        Ok(None)
    }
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

/// Writes each line of ocserv's log from `input` to `output` as `shape`
/// makes it from the line's level, source and text: WARN for a failed
/// sign-in or a ban, INFO for any other line, from ocserv. Leaves each failed
/// sign-in and ban in `spool`, when there is one, stamped with `now`. Ends at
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

/// Names the VPN user behind each firewall match and intrusion alert in
/// `events` that has none: the user whose session in `sessions` had the
/// match's source address, or either of the alert's addresses.
pub fn name_users(events: &mut [Event], sessions: &[Session]) {
    let user_of = |address: &str| {
        sessions
            .iter()
            .find(|session| {
                [&session.vpn_ipv4, &session.vpn_ipv6]
                    .into_iter()
                    .flatten()
                    .any(|own| same_address(own, address))
            })
            .map(|session| session.user.clone())
    };
    for event in events {
        if let What::FirewallMatch { user, from, .. } = &mut event.what
            && user.is_none()
        {
            *user = user_of(from);
        }
        if let What::IntrusionAlert { user, from, to, .. } = &mut event.what
            && user.is_none()
        {
            *user = user_of(from).or_else(|| user_of(to));
        }
    }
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

/// Whether `reported`, an address as occtl writes it, is `written`, an
/// address as `IpAddr` writes it.
fn same_address(reported: &str, written: &str) -> bool {
    reported
        .parse::<IpAddr>()
        .is_ok_and(|address| address.to_string() == written)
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

/// The events of the last `keep` seconds.
pub struct EventLog {
    keep: u64,
    events: VecDeque<Logged>,
    next: u64,
}

impl EventLog {
    /// A log keeping `hours` of events.
    pub fn new(hours: u64) -> EventLog {
        EventLog {
            keep: hours.saturating_mul(3600),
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
        self.events.extend(logged);
        self.prune(now);
    }

    /// Drops the events older than the log keeps at `now`.
    pub fn prune(&mut self, now: u64) {
        let oldest = now.saturating_sub(self.keep);
        self.events.retain(|logged| logged.event.time >= oldest);
    }

    /// The events numbered after `after`, or all of them, oldest first.
    pub fn after(&self, after: Option<u64>) -> Vec<Logged> {
        self.events
            .iter()
            .filter(|logged| after.is_none_or(|number| logged.number > number))
            .cloned()
            .collect()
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
            | What::LocationUnchecked { user, .. } => vec![user.as_str()],
            What::FirewallMatch { user, .. } | What::IntrusionAlert { user, .. } => {
                user.as_deref().into_iter().collect()
            }
            What::Banned { .. } => Vec::new(),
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
            })
        );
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
        let log = "ocserv started\n\
                   worker[jo]: 203.0.113.9 worker-auth.c:2251: failed authentication for 'jo'\r\n\
                   main: added IP 'broken (with score\n\
                   main: added IP '203.0.113.9' (with score 80) to ban list, will be reset at: x\n\
                   a last line without an end";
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
        let kept = log.after(None);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].number, 2);
        assert_eq!(kept[0].reason.as_deref(), Some("the account is locked"));
        log.add(at(4100), None);
        assert_eq!(log.after(Some(2)).len(), 1);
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
            user_agent: None,
            hostname: None,
            connected_at: 0,
            received: None,
            sent: None,
            udp: false,
            tls_group: None,
            method: None,
        };
        let sessions = [
            session("alex", "192.168.255.2", "fda9:4efe:7e3b:3a9d::2"),
            session("sam", "192.168.255.3", "fda9:4efe:7e3b:3a9d:0:0:0:3"),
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
                None
            ]
        );
        assert!(names_wanted(&events));
        assert!(!names_wanted(&events[..2]));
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
        };
        assert_eq!(
            serde_json::to_value(&what).unwrap()["kind"],
            Live::of(&what).key()
        );
        assert_eq!(Live::parse("nothing"), None);
    }
}
