//! What the panel streams to SIEM destinations: the kinds of event a
//! destination can take, each event as the JSON object every format starts
//! from, the four wire formats (syslog over TLS as RFC 5424 messages in RFC
//! 5425 frames, Splunk's HTTP Event Collector, Datadog's logs intake, and a
//! plain JSON array), the queue each destination keeps on disk until its
//! events are delivered, and how long a failed send waits before the next.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::audit::{self, Outcome};
use crate::clock;
use crate::events::{Event, What};
use crate::files;

/// The APP-NAME of every syslog message and the source every format names.
pub const SOURCE: &str = "ocpanel";

/// The first wait after a failed send, in seconds.
pub const FIRST_RETRY: u64 = 5;

/// The longest wait between sends to a destination that keeps failing, in
/// seconds.
pub const LAST_RETRY: u64 = 300;

/// The most entries Datadog's logs intake takes in one request.
pub const DATADOG_ENTRIES: usize = 1000;

/// The most bytes Datadog's logs intake takes in one request, uncompressed.
pub const DATADOG_BYTES: usize = 5_000_000;

/// A kind of event a destination can take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The audit log's entries.
    Audit,
    /// VPN sessions that start and end.
    Sessions,
    /// VPN sign-ins ocserv refused.
    SignInFailed,
    /// Addresses ocserv banned.
    Banned,
    /// What the location checks refused, flagged or could not check.
    Location,
    /// VPN sign-ins and sessions the device check refused or ended.
    Device,
    /// What the attack protection found and did.
    Protection,
    /// Matches of firewall rules that log them.
    FirewallMatch,
    /// Suricata's alerts.
    IntrusionAlert,
}

/// Every kind, in the order a destination's form lists them.
pub const KINDS: [Kind; 9] = [
    Kind::Audit,
    Kind::Sessions,
    Kind::SignInFailed,
    Kind::Banned,
    Kind::Location,
    Kind::Device,
    Kind::Protection,
    Kind::FirewallMatch,
    Kind::IntrusionAlert,
];

impl Kind {
    /// The kinds a new destination takes: the audit log and VPN sessions.
    pub fn defaults() -> BTreeSet<Kind> {
        BTreeSet::from([Kind::Audit, Kind::Sessions])
    }

    /// The value a form sends for the kind.
    pub fn value(self) -> &'static str {
        match self {
            Kind::Audit => "audit",
            Kind::Sessions => "sessions",
            Kind::SignInFailed => "sign_in_failed",
            Kind::Banned => "banned",
            Kind::Location => "location",
            Kind::Device => "device",
            Kind::Protection => "protection",
            Kind::FirewallMatch => "firewall_match",
            Kind::IntrusionAlert => "intrusion_alert",
        }
    }

    /// The kind a form's `value` names.
    pub fn parse(value: &str) -> Result<Kind, String> {
        KINDS
            .into_iter()
            .find(|kind| kind.value() == value)
            .ok_or_else(|| format!("{value} is not a kind of event"))
    }

    /// The kind as the destination's form names it.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Audit => "Audit log",
            Kind::Sessions => "VPN sessions",
            Kind::SignInFailed => "Failed VPN sign-ins",
            Kind::Banned => "Bans",
            Kind::Location => "Location checks",
            Kind::Device => "Device check",
            Kind::Protection => "Attack protection",
            Kind::FirewallMatch => "Firewall rule matches",
            Kind::IntrusionAlert => "Intrusion alerts",
        }
    }

    /// The kind of the live event `what`.
    pub fn of(what: &What) -> Kind {
        match what {
            What::Connected { .. } | What::Disconnected { .. } => Kind::Sessions,
            What::SignInFailed { .. } => Kind::SignInFailed,
            What::Banned { .. } => Kind::Banned,
            What::LocationRefused { .. }
            | What::LocationFlagged { .. }
            | What::LocationUnchecked { .. } => Kind::Location,
            What::DeviceRefused { .. } => Kind::Device,
            What::Protection { .. } => Kind::Protection,
            What::FirewallMatch { .. } => Kind::FirewallMatch,
            What::IntrusionAlert { .. } => Kind::IntrusionAlert,
        }
    }
}

/// The facility of a syslog destination's messages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Facility {
    /// Log audit (13) for the audit log's entries, security and
    /// authorization (4) for every other event.
    #[default]
    ByKind,
    /// One of RFC 5424's facility codes, 0 to 23, for every message.
    Code(u8),
}

/// RFC 5424's facility codes, in code order, by the names syslog daemons
/// give them.
pub const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

impl Facility {
    /// The facility a form's `value` names: "by_kind" or a code from 0 to 23.
    pub fn parse(value: &str) -> Result<Facility, String> {
        if value == "by_kind" {
            return Ok(Facility::ByKind);
        }
        let code: u8 = value
            .parse()
            .map_err(|error| format!("{value} is not a syslog facility: {error}"))?;
        match FACILITIES.get(usize::from(code)) {
            Some(_name) => Ok(Facility::Code(code)),
            None => Err(format!(
                "{code} is not a syslog facility; the codes run from 0 to 23"
            )),
        }
    }

    /// The value a form sends for the facility.
    pub fn value(self) -> String {
        match self {
            Facility::ByKind => "by_kind".to_owned(),
            Facility::Code(code) => code.to_string(),
        }
    }

    /// The facility as a destination's form lists it.
    pub fn label(self) -> String {
        match self {
            Facility::ByKind => {
                "By event kind: audit (13) for the audit log, auth (4) for the rest".to_owned()
            }
            Facility::Code(code) => match FACILITIES.get(usize::from(code)) {
                Some(name) => format!("{name} ({code})"),
                None => code.to_string(),
            },
        }
    }

    /// Every facility a destination can choose, in the form's order.
    pub fn choices() -> Vec<Facility> {
        let mut choices = vec![Facility::ByKind];
        choices.extend(
            (0u8..)
                .zip(FACILITIES)
                .map(|(code, _name)| Facility::Code(code)),
        );
        choices
    }
}

/// One event to send: when it happened, in Unix seconds, its kind, and its
/// fields, `event` among them naming what happened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub time: u64,
    pub kind: Kind,
    pub fields: Map<String, Value>,
}

impl Item {
    /// The audit log's `record`, at the time it names.
    pub fn audit(record: &audit::Record) -> Result<Item, String> {
        let time = unix_time(&record.time)?;
        let mut fields = Map::new();
        fields.insert("event".to_owned(), json!("audit"));
        fields.insert("actor".to_owned(), json!(record.actor));
        fields.insert("from".to_owned(), json!(record.from));
        fields.insert("action".to_owned(), json!(record.action));
        fields.insert(
            "result".to_owned(),
            json!(match record.result {
                Outcome::Allowed => "allowed",
                Outcome::Denied => "denied",
            }),
        );
        fields.insert("detail".to_owned(), json!(record.detail));
        if let Some(server) = &record.server {
            fields.insert("server".to_owned(), json!(server));
        }
        Ok(Item {
            time,
            kind: Kind::Audit,
            fields,
        })
    }

    /// The live event `event`.
    pub fn event(event: &Event) -> Result<Item, String> {
        let Value::Object(mut fields) = serde_json::to_value(&event.what)
            .map_err(|error| format!("an event cannot be written as JSON: {error}"))?
        else {
            return Err("an event is not a JSON object".to_owned());
        };
        let Some(name) = fields.remove("kind") else {
            return Err("an event names no kind".to_owned());
        };
        fields.insert("event".to_owned(), name);
        Ok(Item {
            time: event.time,
            kind: Kind::of(&event.what),
            fields,
        })
    }

    /// The test event `by` sends at `now` from the Log streaming page. It
    /// travels as an audit entry, with the facility an audit entry gets.
    pub fn test(by: &str, now: u64) -> Item {
        let mut fields = Map::new();
        fields.insert("event".to_owned(), json!("test"));
        fields.insert("actor".to_owned(), json!(by));
        fields.insert("detail".to_owned(), json!("a test event from ocpanel"));
        Item {
            time: now,
            kind: Kind::Audit,
            fields,
        }
    }

    /// What happened, as its `event` field names it: "audit", "connected",
    /// "banned" and the like.
    pub fn name(&self) -> &str {
        match self.fields.get("event") {
            Some(Value::String(name)) => name,
            Some(_) | None => "event",
        }
    }

    /// The JSON object every format sends: the time in RFC 3339 UTC, the
    /// host that sent it, the source, then the item's fields.
    pub fn object(&self, host: &str) -> Value {
        Value::Object(self.object_fields(host))
    }

    /// The fields of [`Item::object`].
    fn object_fields(&self, host: &str) -> Map<String, Value> {
        let mut object = Map::new();
        object.insert("time".to_owned(), json!(clock::rfc3339(self.time)));
        object.insert("host".to_owned(), json!(host));
        object.insert("source".to_owned(), json!(SOURCE));
        for (key, value) in &self.fields {
            object.insert(key.clone(), value.clone());
        }
        object
    }

    /// A one-line summary: what happened, who, and from where.
    pub fn summary(&self) -> String {
        let text = |key: &str| match self.fields.get(key) {
            Some(Value::String(value)) => Some(value.as_str()),
            Some(_) | None => None,
        };
        let mut line = self.name().to_owned();
        for key in ["action", "result", "actor", "user", "address", "from", "to"] {
            if let Some(value) = text(key) {
                line.push(' ');
                line.push_str(key);
                line.push('=');
                line.push_str(value);
            }
        }
        line
    }

    /// The syslog severity: informational, notice for refusals and checks
    /// that found something, warning for bans, blocks of traffic and
    /// intrusion alerts.
    fn severity(&self) -> u8 {
        let text = |key: &str| match self.fields.get(key) {
            Some(Value::String(value)) => Some(value.as_str()),
            Some(_) | None => None,
        };
        match self.name() {
            "audit" if text("result") == Some("denied") => 5,
            "sign_in_failed" | "location_flagged" | "location_unchecked" => 5,
            "banned" | "location_refused" | "device_refused" | "intrusion_alert" => 4,
            "firewall_match" if self.fields.get("allowed") == Some(&json!(false)) => 4,
            _other => 6,
        }
    }

    /// The syslog facility `chosen` gives this item.
    fn facility(&self, chosen: Facility) -> u8 {
        match (chosen, self.kind) {
            (Facility::Code(code), _kind) => code,
            (Facility::ByKind, Kind::Audit) => 13,
            (Facility::ByKind, _other) => 4,
        }
    }

    /// The item as an RFC 5424 message: PRI from `facility` and the
    /// severity, version 1, the timestamp in UTC, `host`, the source as
    /// APP-NAME, no PROCID, what happened as MSGID, no structured data, and
    /// the JSON object as MSG.
    pub fn syslog(&self, host: &str, facility: Facility) -> String {
        let pri = u16::from(self.facility(facility)) * 8 + u16::from(self.severity());
        let printable = |text: &str, most: usize| {
            let usable = !text.is_empty()
                && text.len() <= most
                && text.bytes().all(|byte| (33..=126).contains(&byte));
            match usable {
                true => text.to_owned(),
                false => "-".to_owned(),
            }
        };
        format!(
            "<{pri}>1 {} {} {SOURCE} - {} - {}",
            clock::rfc3339(self.time),
            printable(host, 255),
            printable(self.name(), 32),
            self.object(host)
        )
    }
}

/// The Unix seconds of a UTC time as the audit log writes one,
/// YYYY-MM-DDThh:mm:ssZ.
fn unix_time(text: &str) -> Result<u64, String> {
    let wrong = || format!("{text} is not a time of the form YYYY-MM-DDThh:mm:ssZ");
    let (date, rest) = text.split_once('T').ok_or_else(wrong)?;
    let time = rest.strip_suffix('Z').ok_or_else(wrong)?;
    let mut parts = time.split(':');
    let mut next = |most: u64| -> Result<u64, String> {
        let part = parts.next().ok_or_else(wrong)?;
        let value: u64 = part
            .parse()
            .map_err(|error| format!("{}: {error}", wrong()))?;
        if part.len() != 2 || value > most {
            return Err(wrong());
        }
        Ok(value)
    };
    let seconds = next(23)? * 3600 + next(59)? * 60 + next(59)?;
    if parts.next().is_some() {
        return Err(wrong());
    }
    Ok(clock::date_start(date)? + seconds)
}

/// `message` in an RFC 5425 frame: its length in octets, a space, then the
/// message.
pub fn syslog_frame(message: &str) -> Vec<u8> {
    let mut frame = format!("{} ", message.len()).into_bytes();
    frame.extend_from_slice(message.as_bytes());
    frame
}

/// How a syslog destination separates its messages on the connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Framing {
    /// Each message after its length in octets and a space, as RFC 5425
    /// sets for syslog over TLS.
    #[default]
    OctetCounting,
    /// Each message on a line of its own, for collectors that read one
    /// message per line.
    Line,
}

impl Framing {
    /// Both framings, in the order a destination's form lists them.
    pub const ALL: [Framing; 2] = [Framing::OctetCounting, Framing::Line];

    /// The value a form sends for the framing.
    pub fn value(self) -> &'static str {
        match self {
            Framing::OctetCounting => "octet_counting",
            Framing::Line => "line",
        }
    }

    /// The framing as a destination's form lists it.
    pub fn label(self) -> &'static str {
        match self {
            Framing::OctetCounting => "Length first (RFC 5425)",
            Framing::Line => "One message per line",
        }
    }

    /// The framing a form's `value` names.
    pub fn parse(value: &str) -> Result<Framing, String> {
        Framing::ALL
            .into_iter()
            .find(|framing| framing.value() == value)
            .ok_or_else(|| format!("{value} is not a syslog framing"))
    }

    /// `message`, framed.
    pub fn frame(self, message: &str) -> Vec<u8> {
        match self {
            Framing::OctetCounting => syslog_frame(message),
            Framing::Line => {
                let mut line = message.as_bytes().to_vec();
                line.push(b'\n');
                line
            }
        }
    }
}

/// How a syslog destination writes its messages: the facility they have
/// and how they are separated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyslogFormat {
    pub facility: Facility,
    pub framing: Framing,
}

impl SyslogFormat {
    /// `item` from `host`, as one framed RFC 5424 message.
    pub fn frame(self, item: &Item, host: &str) -> Vec<u8> {
        self.framing.frame(&item.syslog(host, self.facility))
    }
}

/// `items` for Splunk's HTTP Event Collector: one event object each, one
/// after another, each with its time in seconds, the host, the source, the
/// sourcetype `ocpanel:<event>`, `index` when one is named, and the JSON
/// object as the event.
pub fn splunk_body(items: &[Item], host: &str, index: Option<&str>) -> String {
    let mut body = String::new();
    for item in items {
        let mut event = json!({
            "time": item.time,
            "host": host,
            "source": SOURCE,
            "sourcetype": format!("{SOURCE}:{}", item.name()),
            "event": item.object(host),
        });
        if let Some(index) = index {
            event["index"] = json!(index);
        }
        body.push_str(&event.to_string());
        body.push('\n');
    }
    body
}

/// `items` for Datadog's logs intake: an array of logs, each with the
/// source, the service, the host, a tag naming what happened followed by
/// `tags` when given, the summary as the message, and the JSON object's
/// fields as attributes.
pub fn datadog_body(items: &[Item], host: &str, tags: Option<&str>) -> String {
    let logs: Vec<Value> = items
        .iter()
        .map(|item| {
            let mut log = item.object_fields(host);
            log.insert("ddsource".to_owned(), json!(SOURCE));
            log.insert("service".to_owned(), json!(SOURCE));
            log.insert("hostname".to_owned(), json!(host));
            let ddtags = match tags {
                Some(tags) => format!("event:{},{tags}", item.name()),
                None => format!("event:{}", item.name()),
            };
            log.insert("ddtags".to_owned(), json!(ddtags));
            log.insert("message".to_owned(), json!(item.summary()));
            Value::Object(log)
        })
        .collect();
    Value::Array(logs).to_string()
}

/// `items` as a JSON array of their objects.
pub fn json_body(items: &[Item], host: &str) -> String {
    Value::Array(items.iter().map(|item| item.object(host)).collect()).to_string()
}

/// How many of `items`, from the first, go in one request to Datadog with
/// `tags`: at most DATADOG_ENTRIES and DATADOG_BYTES of body, and at least
/// one.
pub fn datadog_batch(items: &[Item], host: &str, tags: Option<&str>) -> usize {
    let mut bytes = 2;
    let mut taken = 0;
    for item in items.iter().take(DATADOG_ENTRIES) {
        let one = datadog_body(std::slice::from_ref(item), host, tags).len() - 1;
        if taken > 0 && bytes + one > DATADOG_BYTES {
            break;
        }
        bytes += one;
        taken += 1;
    }
    taken
}

/// How long to wait before the next send after `failures` failed sends in a
/// row, in seconds: FIRST_RETRY, doubling to LAST_RETRY.
pub fn retry_after(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(1).min(16);
    (FIRST_RETRY << doublings).min(LAST_RETRY)
}

/// Whether an HTTP `status` means the destination refuses what it was sent
/// or who sent it, so sending stops until the destination changes.
pub fn refuses(status: u16) -> bool {
    matches!(status, 400 | 401 | 403)
}

/// Items peeked from a queue, oldest first, with the byte count the file
/// has after each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peeked {
    pub items: Vec<Item>,
    ends: Vec<u64>,
}

impl Peeked {
    /// `items` that were never queued, as a test send sends; none of them
    /// can be marked taken.
    pub fn unqueued(items: Vec<Item>) -> Peeked {
        Peeked {
            items,
            ends: Vec::new(),
        }
    }

    /// The byte count the file has after the first `count` items, to
    /// mark them taken; none for no items.
    pub fn after(&self, count: usize) -> Option<u64> {
        count
            .checked_sub(1)
            .and_then(|last| self.ends.get(last))
            .copied()
    }
}

/// A destination's events waiting to be sent, kept in a file readable by
/// root alone, one JSON line each, beside a file recording how far the
/// destination has taken them. Nothing is dropped: the file grows while the
/// destination is down and starts over once every event is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queue {
    path: PathBuf,
    sent_path: PathBuf,
}

impl Queue {
    /// The queue in `path`, with how far it was sent in `path` and `.sent`.
    pub fn open(path: &Path) -> Queue {
        let mut sent_path = path.as_os_str().to_owned();
        sent_path.push(".sent");
        Queue {
            path: path.to_owned(),
            sent_path: PathBuf::from(sent_path),
        }
    }

    /// How many bytes of the file the destination has taken.
    fn sent(&self) -> Result<u64, String> {
        match fs::read_to_string(&self.sent_path) {
            Ok(text) => text.trim().parse().map_err(|error| {
                format!("{} has no byte count: {error}", self.sent_path.display())
            }),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(0),
            Err(error) => Err(format!("{}: {error}", self.sent_path.display())),
        }
    }

    /// Adds `items` at the end.
    pub fn push(&self, items: &[Item]) -> Result<(), String> {
        if items.is_empty() {
            return Ok(());
        }
        let mut text = String::new();
        for item in items {
            let line = serde_json::to_string(item)
                .map_err(|error| format!("an event cannot be queued: {error}"))?;
            text.push_str(&line);
            text.push('\n');
        }
        let mut file = files::open_private_append(&self.path)?;
        file.write_all(text.as_bytes())
            .map_err(|error| format!("{}: {error}", self.path.display()))
    }

    /// Up to `most` of the items not sent yet, from the oldest.
    pub fn peek(&self, most: usize) -> Result<Peeked, String> {
        let sent = self.sent()?;
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Peeked::default()),
            Err(error) => return Err(format!("{}: {error}", self.path.display())),
        };
        let mut reader = BufReader::new(file);
        reader
            .seek(SeekFrom::Start(sent))
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        let mut peeked = Peeked::default();
        let mut reached = sent;
        let mut line = String::new();
        while peeked.items.len() < most {
            line.clear();
            let read = reader
                .read_line(&mut line)
                .map_err(|error| format!("{}: {error}", self.path.display()))?;
            if read == 0 || !line.ends_with('\n') {
                break;
            }
            let item = serde_json::from_str(line.trim_end()).map_err(|error| {
                format!(
                    "{} has an event that cannot be read at byte {reached}: {error}",
                    self.path.display()
                )
            })?;
            reached += read as u64;
            peeked.items.push(item);
            peeked.ends.push(reached);
        }
        Ok(peeked)
    }

    /// Notes that the destination took everything before byte `reached`,
    /// and empties both files once it took the whole queue.
    pub fn taken(&self, reached: u64) -> Result<(), String> {
        let size = match fs::metadata(&self.path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == ErrorKind::NotFound => 0,
            Err(error) => return Err(format!("{}: {error}", self.path.display())),
        };
        if reached >= size {
            if size > 0 {
                OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&self.path)
                    .map_err(|error| format!("{}: {error}", self.path.display()))?;
            }
            return files::write_private(&self.sent_path, b"0");
        }
        files::write_private(&self.sent_path, reached.to_string().as_bytes())
    }

    /// How many bytes wait to be sent.
    pub fn waiting(&self) -> Result<u64, String> {
        let size = match fs::metadata(&self.path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == ErrorKind::NotFound => 0,
            Err(error) => return Err(format!("{}: {error}", self.path.display())),
        };
        Ok(size.saturating_sub(self.sent()?))
    }

    /// Removes both files, as when the destination is removed.
    pub fn remove(&self) -> Result<(), String> {
        for path in [&self.path, &self.sent_path] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(format!("{}: {error}", path.display())),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connected() -> Event {
        Event {
            time: 1_800_000_000,
            what: What::Connected {
                user: "kim".to_owned(),
                group: Some("staff".to_owned()),
                session: Some(7),
                from: Some("203.0.113.9".to_owned()),
                vpn_ipv4: Some("10.10.0.2".to_owned()),
                vpn_ipv6: None,
                client: None,
                method: Some("plain".to_owned()),
                device: None,
            },
        }
    }

    fn denied() -> audit::Record {
        audit::Record {
            time: clock::rfc3339(1_800_000_001),
            actor: "alex".to_owned(),
            from: "192.168.1.5".to_owned(),
            action: "vpn.user.remove".to_owned(),
            result: Outcome::Denied,
            detail: "there is no user named sam".to_owned(),
            server: None,
        }
    }

    #[test]
    fn events_and_audit_entries_become_items_of_their_kinds() {
        let item = Item::event(&connected()).unwrap();
        assert_eq!(item.kind, Kind::Sessions);
        assert_eq!(item.name(), "connected");
        assert_eq!(item.fields["user"], "kim");
        let audit = Item::audit(&denied()).unwrap();
        assert_eq!((audit.kind, audit.name()), (Kind::Audit, "audit"));
        assert_eq!(audit.fields["result"], "denied");
        assert_eq!(audit.time, 1_800_000_001);
        for wrong in [
            "2027-01-15 08:00:01Z",
            "2027-01-15T08:00:01",
            "2027-01-15T24:00:00Z",
            "2027-01-15T08:0:01Z",
            "2027-01-15T08:00:01:00Z",
        ] {
            let mut record = denied();
            record.time = wrong.to_owned();
            assert!(Item::audit(&record).is_err(), "{wrong}");
        }
        let test = Item::test("alex", 1_800_000_002);
        assert_eq!((test.kind, test.name()), (Kind::Audit, "test"));
        assert!(Kind::defaults().contains(&Kind::Audit));
        assert!(!Kind::defaults().contains(&Kind::Banned));
        for kind in KINDS {
            assert_eq!(Kind::parse(kind.value()).unwrap(), kind);
            assert_eq!(
                serde_json::to_value(kind).unwrap(),
                json!(kind.value()),
                "the form's value and the saved name are the same"
            );
        }
        assert!(Kind::parse("everything").is_err());
    }

    #[test]
    fn syslog_messages_follow_rfc_5424_in_rfc_5425_frames() {
        let item = Item::event(&connected()).unwrap();
        let message = item.syslog("vpn.example.com", Facility::ByKind);
        assert!(
            message
                .starts_with("<38>1 2027-01-15T08:00:00Z vpn.example.com ocpanel - connected - {"),
            "{message}"
        );
        let audit = Item::audit(&denied())
            .unwrap()
            .syslog("two words", Facility::ByKind);
        assert!(audit.starts_with("<109>1 "), "{audit}");
        assert!(audit.contains(" - ocpanel - audit - {"), "{audit}");
        let local0 = Facility::parse("16").unwrap();
        assert_eq!(local0.label(), "local0 (16)");
        let message = item.syslog("vpn.example.com", local0);
        assert!(message.starts_with("<134>1 "), "{message}");
        assert_eq!(Facility::parse("by_kind").unwrap(), Facility::ByKind);
        assert!(Facility::parse("24").is_err());
        assert!(Facility::parse("local0").is_err());
        let choices = Facility::choices();
        assert_eq!(choices.len(), 25);
        assert_eq!(choices[24].value(), "23");
        let frame = syslog_frame("<38>1 - - - - - - é");
        assert_eq!(
            frame,
            format!("{} <38>1 - - - - - - é", "<38>1 - - - - - - é".len()).into_bytes()
        );
        assert_eq!(Framing::default(), Framing::OctetCounting);
        assert_eq!(Framing::Line.frame("<38>1 -"), b"<38>1 -\n");
        assert_eq!(Framing::parse("line").unwrap(), Framing::Line);
        assert!(Framing::parse("lines").is_err());
        let format = SyslogFormat {
            facility: Facility::Code(16),
            framing: Framing::Line,
        };
        let line = format.frame(&item, "vpn");
        assert!(line.starts_with(b"<134>1 ") && line.ends_with(b"}\n"));
    }

    #[test]
    fn splunk_datadog_and_json_bodies_carry_each_item() {
        let items = [
            Item::event(&connected()).unwrap(),
            Item::audit(&denied()).unwrap(),
        ];
        let splunk = splunk_body(&items, "vpn", None);
        let lines: Vec<Value> = splunk
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["time"], 1_800_000_000);
        assert_eq!(lines[0]["sourcetype"], "ocpanel:connected");
        assert_eq!(lines[1]["event"]["action"], "vpn.user.remove");
        assert!(lines[0].get("index").is_none());
        let indexed = splunk_body(&items[..1], "vpn", Some("vpn_audit"));
        let indexed: Value = serde_json::from_str(indexed.trim_end()).unwrap();
        assert_eq!(indexed["index"], "vpn_audit");
        let datadog: Value = serde_json::from_str(&datadog_body(&items, "vpn", None)).unwrap();
        assert_eq!(datadog[0]["ddsource"], "ocpanel");
        assert_eq!(datadog[0]["ddtags"], "event:connected");
        let tagged = datadog_body(&items[..1], "vpn", Some("env:prod,team:security"));
        let tagged: Value = serde_json::from_str(&tagged).unwrap();
        assert_eq!(
            tagged[0]["ddtags"],
            "event:connected,env:prod,team:security"
        );
        assert_eq!(
            datadog[1]["message"],
            "audit action=vpn.user.remove result=denied actor=alex from=192.168.1.5"
        );
        let plain: Value = serde_json::from_str(&json_body(&items, "vpn")).unwrap();
        assert_eq!(plain[0]["time"], "2027-01-15T08:00:00Z");
        assert_eq!(plain[1]["host"], "vpn");
        assert_eq!(datadog_batch(&items, "vpn", None), 2);
    }

    #[test]
    fn a_failing_destination_waits_5_seconds_doubling_to_5_minutes() {
        let waits: Vec<u64> = (1..=9).map(retry_after).collect();
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(retry_after(u32::MAX), 300);
        assert!(refuses(401) && refuses(403) && refuses(400));
        assert!(!refuses(429) && !refuses(503));
    }

    #[test]
    fn the_queue_keeps_events_until_taken_and_starts_over_when_empty() {
        let dir = crate::testdir::TestDir::new();
        let path = dir.path().join("siem-1.queue");
        let queue = Queue::open(&path);
        assert_eq!(queue.peek(10).unwrap(), Peeked::default());
        let items: Vec<Item> = (0..3)
            .map(|second| {
                let mut record = denied();
                record.time = clock::rfc3339(1_800_000_000 + second);
                Item::audit(&record).unwrap()
            })
            .collect();
        queue.push(&items).unwrap();
        let first = queue.peek(2).unwrap();
        assert_eq!(first.items, items[..2]);
        assert_eq!(first.after(0), None);
        queue.taken(first.after(1).unwrap()).unwrap();
        assert!(queue.waiting().unwrap() > 0);
        let rest = queue.peek(10).unwrap();
        assert_eq!(rest.items, items[1..]);
        queue.taken(rest.after(rest.items.len()).unwrap()).unwrap();
        assert_eq!(queue.waiting().unwrap(), 0);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        queue.push(&items[..1]).unwrap();
        assert_eq!(queue.peek(10).unwrap().items, items[..1]);
        queue.remove().unwrap();
        assert!(!path.exists());
    }
}
