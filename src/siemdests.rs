//! The SIEM destinations owners add, kept in a file readable by root alone:
//! where each sends, the kinds of event it takes, its token, certificates
//! and key, and why it stopped when a refusal stopped it. Each
//! destination's queue lives beside the file.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::alerts::Secret;
use crate::files;
use crate::siem::{self, Facility, Framing, Kind, Queue, SyslogFormat};
use crate::siemsend::{self, Http, Trust};

/// The file in the panel's data directory.
pub const FILE: &str = "siem-destinations.json";

/// The batch size of a new Splunk or JSON destination, in events.
pub const BATCH: u32 = 1000;

/// How many waiting events one connection to a syslog collector sends, so
/// that a long queue goes out in sends that each finish within
/// `siemsend::REQUEST`.
pub const SYSLOG_BATCH: usize = 1000;

/// Datadog's sites, as its API reference lists them.
pub const DATADOG_SITES: [&str; 9] = [
    "datadoghq.com",
    "us3.datadoghq.com",
    "us5.datadoghq.com",
    "datadoghq.eu",
    "ap1.datadoghq.com",
    "ap2.datadoghq.com",
    "uk1.datadoghq.com",
    "ddog-gov.com",
    "us2.ddog-gov.com",
];

/// Where a destination sends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// A syslog collector over TLS at `address`, host or host:port, with
    /// messages of `facility` separated by `framing`.
    Syslog {
        address: String,
        facility: Facility,
        #[serde(default)]
        framing: Framing,
    },
    /// Splunk's HTTP Event Collector at `url`, into `index` when one is
    /// named, `batch` events a request.
    Splunk {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        index: Option<String>,
        batch: u32,
    },
    /// Datadog's logs intake for `site`, with `tags` added to each log's.
    Datadog {
        site: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tags: Option<String>,
    },
    /// A URL that takes a JSON array, with the token in the header `header`,
    /// `batch` events a request.
    Json {
        url: String,
        header: String,
        batch: u32,
    },
}

impl Target {
    /// The destination's type as forms and the audit log name it.
    pub fn key(&self) -> &'static str {
        match self {
            Target::Syslog { .. } => "syslog",
            Target::Splunk { .. } => "splunk",
            Target::Datadog { .. } => "datadog",
            Target::Json { .. } => "json",
        }
    }

    /// Where it sends, as the page shows it: never a token, and of a URL
    /// only its host and port.
    pub fn summary(&self) -> String {
        match self {
            Target::Syslog { address, .. } => format!("Syslog over TLS to {address}"),
            Target::Splunk { url, .. } => format!("Splunk HEC at {}", authority(url)),
            Target::Datadog { site, .. } => format!("Datadog, {site}"),
            Target::Json { url, .. } => format!("JSON to {}", authority(url)),
        }
    }

    /// Whether its events travel unencrypted, to an http:// URL.
    pub fn plain(&self) -> bool {
        match self {
            Target::Splunk { url, .. } | Target::Json { url, .. } => url
                .get(..7)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://")),
            Target::Syslog { .. } | Target::Datadog { .. } => false,
        }
    }

    /// How it sends.
    pub fn via(&self) -> Via {
        match self {
            Target::Syslog {
                address,
                facility,
                framing,
            } => Via::Syslog {
                address: address.clone(),
                format: SyslogFormat {
                    facility: *facility,
                    framing: *framing,
                },
            },
            Target::Splunk { url, index, .. } => Via::Http(Http::Splunk {
                url: url.clone(),
                index: index.clone(),
            }),
            Target::Datadog { site, tags } => Via::Http(Http::Datadog {
                site: site.clone(),
                tags: tags.clone(),
            }),
            Target::Json { url, header, .. } => Via::Http(Http::Json {
                url: url.clone(),
                header: header.clone(),
            }),
        }
    }

    /// The most waiting events one send takes; Datadog's sends may take
    /// fewer, to stay within its bytes a request.
    pub fn batch(&self) -> usize {
        match self {
            Target::Syslog { .. } => SYSLOG_BATCH,
            Target::Splunk { batch, .. } | Target::Json { batch, .. } => *batch as usize,
            Target::Datadog { .. } => siem::DATADOG_ENTRIES,
        }
    }

    /// Whether a CA and a client certificate apply: to syslog, and to
    /// Splunk and JSON at https:// URLs.
    fn takes_certificates(&self) -> bool {
        match self {
            Target::Syslog { .. } => true,
            Target::Splunk { .. } | Target::Json { .. } => !self.plain(),
            Target::Datadog { .. } => false,
        }
    }
}

/// How a destination sends: to a syslog collector at an address, each
/// message written in a format, or over HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    Syslog {
        address: String,
        format: SyslogFormat,
    },
    Http(Http),
}

/// A pasted client certificate chain and its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub certificate: String,
    pub key: Secret,
}

/// Why a destination stopped, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stopped {
    pub at: u64,
    pub why: String,
}

/// One destination an owner added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub id: u32,
    pub target: Target,
    pub kinds: BTreeSet<Kind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<Secret>,
    /// The CA its collector's certificate must chain to, in place of the
    /// public CAs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<Client>,
    /// The owner who added it, and when.
    pub by: String,
    pub added: u64,
    /// Set when the destination refused what it was sent or who sent it,
    /// until the destination changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<Stopped>,
}

impl Destination {
    /// What its TLS trusts and presents.
    pub fn trust(&self) -> Result<Trust, String> {
        let client = self
            .client
            .as_ref()
            .map(|client| (client.certificate.as_str(), client.key.expose()));
        Trust::read(self.ca.as_deref(), client)
    }
}

/// What an owner's form gives for a destination. A change that leaves the
/// token or the client key out keeps the one saved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Form {
    /// The destination's type: `syslog`, `splunk`, `datadog` or `json`.
    pub target: String,
    /// The syslog address, or the Splunk or JSON URL.
    pub address: String,
    pub site: String,
    pub facility: String,
    pub framing: String,
    pub index: String,
    pub tags: String,
    pub header: String,
    pub batch: String,
    pub kinds: BTreeSet<Kind>,
    pub token: Option<Secret>,
    pub ca: String,
    pub certificate: String,
    pub key: Option<Secret>,
}

impl Form {
    /// The target the form describes, checked.
    fn target(&self) -> Result<Target, String> {
        let optional = |value: &str| match value.trim() {
            "" => None,
            value => Some(value.to_owned()),
        };
        let target = match self.target.as_str() {
            "syslog" => Target::Syslog {
                address: self.address.trim().to_owned(),
                facility: match self.facility.trim() {
                    "" => Facility::ByKind,
                    facility => Facility::parse(facility)?,
                },
                framing: match self.framing.trim() {
                    "" => Framing::default(),
                    framing => Framing::parse(framing)?,
                },
            },
            "splunk" => Target::Splunk {
                url: self.address.trim().to_owned(),
                index: optional(&self.index),
                batch: batch(&self.batch)?,
            },
            "datadog" => Target::Datadog {
                site: self.site.trim().to_owned(),
                tags: optional(&self.tags),
            },
            "json" => Target::Json {
                url: self.address.trim().to_owned(),
                header: match self.header.trim() {
                    "" => siemsend::JSON_HEADER.to_owned(),
                    header => header.to_owned(),
                },
                batch: batch(&self.batch)?,
            },
            other => return Err(format!("{other} is not a kind of destination")),
        };
        check_target(&target)?;
        Ok(target)
    }
}

/// The batch size in `text`: a whole number of events, 1 or more; `BATCH`
/// when left empty.
fn batch(text: &str) -> Result<u32, String> {
    match text.trim() {
        "" => Ok(BATCH),
        text => match text.parse::<u32>() {
            Ok(0) => Err("the batch size is 1 event or more".to_owned()),
            Ok(batch) => Ok(batch),
            Err(error) => Err(format!(
                "the batch size {text} is not a whole number: {error}"
            )),
        },
    }
}

/// Checks a target as forms make it and the file keeps it.
fn check_target(target: &Target) -> Result<(), String> {
    match target {
        Target::Syslog {
            address, facility, ..
        } => {
            siemsend::syslog_address(address)?;
            match facility {
                Facility::ByKind => Ok(()),
                Facility::Code(code) => Facility::parse(&code.to_string()).map(|_facility| ()),
            }
        }
        Target::Splunk { url, batch, .. } => {
            check_url(url)?;
            check_batch(*batch)
        }
        Target::Datadog { site, .. } => match DATADOG_SITES.contains(&site.as_str()) {
            true => Ok(()),
            false => Err(format!("{site} is not one of Datadog's sites")),
        },
        Target::Json { url, header, batch } => {
            check_url(url)?;
            ureq::http::HeaderName::from_bytes(header.as_bytes())
                .map_err(|error| format!("{header} is not a header name: {error}"))?;
            check_batch(*batch)
        }
    }
}

fn check_batch(batch: u32) -> Result<(), String> {
    match batch {
        0 => Err("the batch size is 1 event or more".to_owned()),
        _events => Ok(()),
    }
}

/// Checks an HTTP destination's `url`: https:// or http://, a valid host and
/// port, and no spaces, user name, password or part after #.
pub fn check_url(url: &str) -> Result<(), String> {
    if url
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err("a URL has no spaces or line breaks".to_owned());
    }
    let (default, after) = match url.split_once("://") {
        Some((scheme, after)) if scheme.eq_ignore_ascii_case("https") => (443, after),
        Some((scheme, after)) if scheme.eq_ignore_ascii_case("http") => (80, after),
        Some(_) | None => {
            return Err("give the URL with https:// or http:// at the start".to_owned());
        }
    };
    let (authority, rest) = match after.find(['/', '?', '#']) {
        Some(end) => after.split_at(end),
        None => (after, ""),
    };
    if rest.contains('#') {
        return Err("leave the part after # out of the URL".to_owned());
    }
    if authority.contains('@') {
        return Err(
            "leave any user name and password out of the URL; the token has a field of its own"
                .to_owned(),
        );
    }
    siemsend::host_port(authority, default).map_err(|error| format!("the URL's host: {error}"))?;
    Ok(())
}

/// Whether `name`, a file beside the destinations file, is a destination's
/// queue or the count of what it took.
pub fn is_queue_file(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("siem-") else {
        return false;
    };
    let id = match (
        rest.strip_suffix(".queue.sent"),
        rest.strip_suffix(".queue"),
    ) {
        (Some(id), _queue) => id,
        (None, Some(id)) => id,
        (None, None) => return false,
    };
    !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit())
}

/// The host and port of `url`, up to its path.
fn authority(url: &str) -> &str {
    let after = match url.split_once("://") {
        Some((_scheme, after)) => after,
        None => url,
    };
    match after.find(['/', '?', '#']) {
        Some(end) => &after[..end],
        None => after,
    }
}

/// The token `form` gives for `target`, keeping `saved`'s when the form
/// leaves it out of a change to a destination of the same type.
fn token(
    form: &Form,
    target: &Target,
    saved: Option<&Destination>,
) -> Result<Option<Secret>, String> {
    let kept = saved
        .filter(|saved| saved.target.key() == target.key())
        .and_then(|saved| saved.token.clone());
    let token = match &form.token {
        Some(token) if !token.expose().trim().is_empty() => {
            Some(Secret::new(token.expose().trim().to_owned()))
        }
        Some(_) | None => kept,
    };
    let missing = match target {
        Target::Syslog { .. } | Target::Json { .. } => None,
        Target::Splunk { .. } => Some("paste the HEC token"),
        Target::Datadog { .. } => Some("paste the Datadog API key"),
    };
    if let (Some(missing), None) = (missing, &token) {
        return Err(missing.to_owned());
    }
    if matches!(target, Target::Syslog { .. }) && token.is_some() {
        return Err("a syslog destination takes no token".to_owned());
    }
    Ok(token)
}

/// The CA and client certificate `form` gives for `target`, keeping
/// `saved`'s client key when the form leaves it out, checked.
fn certificates(
    form: &Form,
    target: &Target,
    saved: Option<&Destination>,
) -> Result<(Option<String>, Option<Client>), String> {
    let ca = match form.ca.trim() {
        "" => None,
        pem => Some(pem.to_owned()),
    };
    let saved_key = saved
        .and_then(|saved| saved.client.as_ref())
        .map(|client| client.key.clone());
    let client = match (form.certificate.trim(), &form.key) {
        ("", Some(_key)) => {
            return Err("paste the client certificate the key belongs to".to_owned());
        }
        ("", None) => None,
        (certificate, Some(key)) => Some(Client {
            certificate: certificate.to_owned(),
            key: key.clone(),
        }),
        (certificate, None) => match saved_key {
            Some(key) => Some(Client {
                certificate: certificate.to_owned(),
                key,
            }),
            None => return Err("paste the client certificate's key".to_owned()),
        },
    };
    if (ca.is_some() || client.is_some()) && !target.takes_certificates() {
        return Err(match target {
            Target::Datadog { .. } => {
                "Datadog's intake takes no CA or client certificate".to_owned()
            }
            Target::Syslog { .. } | Target::Splunk { .. } | Target::Json { .. } => {
                "a CA or client certificate needs an https:// URL".to_owned()
            }
        });
    }
    Trust::read(
        ca.as_deref(),
        client
            .as_ref()
            .map(|client| (client.certificate.as_str(), client.key.expose())),
    )?;
    Ok((ca, client))
}

/// The destination `form` describes, with `id`, added by `by` at `now`,
/// keeping `saved`'s token and key where the form leaves them out.
fn build(
    form: &Form,
    id: u32,
    saved: Option<&Destination>,
    by: &str,
    now: u64,
) -> Result<Destination, String> {
    let target = form.target()?;
    if form.kinds.is_empty() {
        return Err("choose at least one kind of event".to_owned());
    }
    let token = token(form, &target, saved)?;
    let (ca, client) = certificates(form, &target, saved)?;
    Ok(Destination {
        id,
        target,
        kinds: form.kinds.clone(),
        token,
        ca,
        client,
        by: by.to_owned(),
        added: now,
        stopped: None,
    })
}

/// Checks a destination as the file keeps it.
fn check_destination(destination: &Destination) -> Result<(), String> {
    check_target(&destination.target)?;
    if destination.kinds.is_empty() {
        return Err(format!("destination {} takes no events", destination.id));
    }
    if (destination.ca.is_some() || destination.client.is_some())
        && !destination.target.takes_certificates()
    {
        return Err(format!(
            "destination {} has certificates its type does not use",
            destination.id
        ));
    }
    destination.trust()?;
    Ok(())
}

/// What the file contains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    #[serde(default)]
    destinations: Vec<Destination>,
    /// The ID the next destination gets, so that none is used twice.
    #[serde(default)]
    next: u32,
}

/// The destinations.
pub struct Destinations {
    path: PathBuf,
    saved: Saved,
}

impl Destinations {
    /// Reads the file at `path`; a missing file means no destination. A file
    /// with an ID used twice or a destination the panel would not save is
    /// refused, never repaired.
    pub fn open(path: &Path) -> Result<Destinations, String> {
        let saved: Saved = match fs::read(path) {
            Ok(mut bytes) => {
                let saved = serde_json::from_slice(&bytes);
                bytes.zeroize();
                saved.map_err(|error| format!("{}: {error}", path.display()))?
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Saved::default(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let mut ids = BTreeSet::new();
        for destination in &saved.destinations {
            if !ids.insert(destination.id) {
                return Err(format!(
                    "{}: destination {} is there twice",
                    path.display(),
                    destination.id
                ));
            }
            check_destination(destination)
                .map_err(|error| format!("{}: {error}", path.display()))?;
        }
        Ok(Destinations {
            path: path.to_owned(),
            saved,
        })
    }

    /// Reads the file again, as after failover replaced it with the
    /// primary's.
    pub fn reload(&mut self) -> Result<(), String> {
        *self = Destinations::open(&self.path)?;
        Ok(())
    }

    fn save(&self) -> Result<(), String> {
        let mut json = serde_json::to_vec_pretty(&self.saved)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        let written = files::write_private(&self.path, &json);
        json.zeroize();
        written
    }

    /// The destinations, oldest first.
    pub fn list(&self) -> &[Destination] {
        &self.saved.destinations
    }

    /// The destination `id`.
    pub fn get(&self, id: u32) -> Option<&Destination> {
        self.saved
            .destinations
            .iter()
            .find(|destination| destination.id == id)
    }

    /// The queue of destination `id`, beside the file.
    pub fn queue(&self, id: u32) -> Queue {
        Queue::open(&self.path.with_file_name(format!("siem-{id}.queue")))
    }

    /// Adds the destination `form` describes, added by `by` at `now`, and
    /// returns it.
    pub fn add(&mut self, form: &Form, by: &str, now: u64) -> Result<Destination, String> {
        let last = self.saved.destinations.iter().map(|known| known.id).max();
        let id = match last {
            Some(last) => last.max(self.saved.next.saturating_sub(1)),
            None => self.saved.next.saturating_sub(1),
        }
        .checked_add(1)
        .ok_or_else(|| "no destination ID is left".to_owned())?;
        let destination = build(form, id, None, by, now)?;
        self.saved.destinations.push(destination.clone());
        self.saved.next = id.saturating_add(1);
        self.save()?;
        Ok(destination)
    }

    /// Changes destination `id` to what `form` describes, which ends any
    /// stop, and returns it as it was and as it is; none when there is no
    /// such destination.
    pub fn change(
        &mut self,
        id: u32,
        form: &Form,
    ) -> Result<Option<(Destination, Destination)>, String> {
        let Some(known) = self
            .saved
            .destinations
            .iter_mut()
            .find(|known| known.id == id)
        else {
            return Ok(None);
        };
        let before = known.clone();
        let after = build(form, id, Some(&before), &before.by, before.added)?;
        *known = after.clone();
        self.save()?;
        Ok(Some((before, after)))
    }

    /// Removes destination `id` and its queue, and returns it; none when
    /// there is no such destination.
    pub fn remove(&mut self, id: u32) -> Result<Option<Destination>, String> {
        let Some(index) = self
            .saved
            .destinations
            .iter()
            .position(|known| known.id == id)
        else {
            return Ok(None);
        };
        let removed = self.saved.destinations.remove(index);
        self.save()?;
        self.queue(id).remove()?;
        Ok(Some(removed))
    }

    /// Stops destination `id` for `why` at `now`, until it changes; one
    /// removed meanwhile is left alone.
    pub fn stop(&mut self, id: u32, why: &str, now: u64) -> Result<(), String> {
        let Some(destination) = self
            .saved
            .destinations
            .iter_mut()
            .find(|known| known.id == id)
        else {
            return Ok(());
        };
        destination.stopped = Some(Stopped {
            at: now,
            why: why.to_owned(),
        });
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failover_fixtures as fixtures;
    use crate::testdir::TestDir;

    const HEC: &str = "https://splunk.example.com:8088/services/collector/event";

    fn splunk() -> Form {
        Form {
            target: "splunk".to_owned(),
            address: HEC.to_owned(),
            kinds: Kind::defaults(),
            token: Some(Secret::new("0f4c2a5e-hec-token".to_owned())),
            ..Form::default()
        }
    }

    fn syslog() -> Form {
        Form {
            target: "syslog".to_owned(),
            address: "logs.example.com".to_owned(),
            facility: "by_kind".to_owned(),
            kinds: Kind::defaults(),
            ..Form::default()
        }
    }

    #[test]
    fn destinations_are_added_changed_stopped_and_removed_keeping_their_secrets() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut destinations = Destinations::open(&path).unwrap();
        let added = destinations.add(&splunk(), "alex", 1_800_000_000).unwrap();
        assert_eq!(added.id, 1);
        assert_eq!(
            added.target,
            Target::Splunk {
                url: HEC.to_owned(),
                index: None,
                batch: BATCH,
            }
        );
        destinations
            .stop(1, "refused with status 403", 1_800_000_100)
            .unwrap();
        assert!(destinations.get(1).unwrap().stopped.is_some());
        let mut change = splunk();
        change.token = None;
        change.index = " vpn_audit ".to_owned();
        change.batch = "500".to_owned();
        let (before, after) = destinations.change(1, &change).unwrap().unwrap();
        assert!(before.stopped.is_some());
        assert_eq!(after.stopped, None);
        assert_eq!(
            after.token.as_ref().map(Secret::expose),
            Some("0f4c2a5e-hec-token")
        );
        assert_eq!(
            after.target,
            Target::Splunk {
                url: HEC.to_owned(),
                index: Some("vpn_audit".to_owned()),
                batch: 500,
            }
        );
        assert_eq!((after.by.as_str(), after.added), ("alex", 1_800_000_000));
        let reopened = Destinations::open(&path).unwrap();
        assert_eq!(reopened.list(), destinations.list());
        assert_eq!(
            destinations
                .add(&syslog(), "sam", 1_800_000_200)
                .unwrap()
                .id,
            2
        );
        fs::write(dir.path().join("siem-2.queue"), "{}\n").unwrap();
        assert_eq!(destinations.remove(2).unwrap().unwrap().id, 2);
        assert!(!dir.path().join("siem-2.queue").exists());
        assert_eq!(destinations.remove(2).unwrap(), None);
        assert_eq!(
            destinations
                .add(&syslog(), "sam", 1_800_000_300)
                .unwrap()
                .id,
            3
        );
        assert_eq!(destinations.change(9, &syslog()).unwrap(), None);
    }

    #[test]
    fn forms_are_checked_before_anything_is_saved() {
        let dir = TestDir::new();
        let mut destinations = Destinations::open(&dir.path().join(FILE)).unwrap();
        let refused = |form: Form, expected: &str, destinations: &mut Destinations| {
            let error = destinations.add(&form, "alex", 1_800_000_000).unwrap_err();
            assert!(error.contains(expected), "{error}");
        };
        let mut form = splunk();
        form.token = None;
        refused(form, "HEC token", &mut destinations);
        let mut form = splunk();
        form.kinds.clear();
        refused(form, "at least one kind", &mut destinations);
        for (batch, expected) in [("0", "1 event or more"), ("many", "not a whole number")] {
            let mut form = splunk();
            form.batch = batch.to_owned();
            refused(form, expected, &mut destinations);
        }
        for (url, expected) in [
            ("ftp://splunk.example.com/", "https:// or http://"),
            (
                "https://user:pw@splunk.example.com/",
                "user name and password",
            ),
            ("https://splunk.example.com/x#part", "after #"),
            ("https://two words/", "no spaces"),
            ("https://splunk_1.example.com/", "the URL's host"),
        ] {
            let mut form = splunk();
            form.address = url.to_owned();
            refused(form, expected, &mut destinations);
        }
        let mut form = splunk();
        form.address = "http://10.0.0.5:8088/services/collector/event".to_owned();
        form.ca = fixtures::ca().to_owned();
        refused(form, "needs an https:// URL", &mut destinations);
        let datadog = Form {
            target: "datadog".to_owned(),
            site: "datadoghq.org".to_owned(),
            kinds: Kind::defaults(),
            token: Some(Secret::new("api-key-1234".to_owned())),
            ..Form::default()
        };
        refused(datadog, "one of Datadog's sites", &mut destinations);
        let json = Form {
            target: "json".to_owned(),
            address: "https://collector.example.com/events".to_owned(),
            header: "Two Words".to_owned(),
            kinds: Kind::defaults(),
            ..Form::default()
        };
        refused(json, "not a header name", &mut destinations);
        let mut form = syslog();
        form.token = Some(Secret::new("not-for-syslog".to_owned()));
        refused(form, "takes no token", &mut destinations);
        let mut form = syslog();
        form.facility = "24".to_owned();
        refused(form, "not a syslog facility", &mut destinations);
        let mut form = syslog();
        form.framing = "newline".to_owned();
        refused(form, "not a syslog framing", &mut destinations);
        let mut form = syslog();
        form.ca = "not pem".to_owned();
        refused(form, "CA certificate", &mut destinations);
        let mut form = syslog();
        form.certificate = fixtures::beta().to_owned();
        refused(form, "client certificate's key", &mut destinations);
        assert!(destinations.list().is_empty());
        let mut form = syslog();
        form.ca = fixtures::ca().to_owned();
        form.certificate = fixtures::beta().to_owned();
        form.key = Some(Secret::new(fixtures::beta_key().to_owned()));
        let added = destinations.add(&form, "alex", 1_800_000_000).unwrap();
        added.trust().unwrap().syslog().unwrap();
        let mut keep_key = form.clone();
        keep_key.key = None;
        let (_before, after) = destinations.change(added.id, &keep_key).unwrap().unwrap();
        assert_eq!(after.client, added.client);
    }

    #[test]
    fn summaries_name_where_events_go_and_never_the_token() {
        let splunk = Target::Splunk {
            url: format!("{HEC}?channel=1"),
            index: None,
            batch: BATCH,
        };
        assert_eq!(splunk.summary(), "Splunk HEC at splunk.example.com:8088");
        let json = Target::Json {
            url: "http://10.0.0.5:8080/events".to_owned(),
            header: siemsend::JSON_HEADER.to_owned(),
            batch: 50,
        };
        assert_eq!(json.summary(), "JSON to 10.0.0.5:8080");
        assert!(json.plain() && !splunk.plain());
        assert_eq!(json.batch(), 50);
        let datadog = Target::Datadog {
            site: "datadoghq.eu".to_owned(),
            tags: None,
        };
        assert_eq!(datadog.summary(), "Datadog, datadoghq.eu");
        assert_eq!(datadog.batch(), siem::DATADOG_ENTRIES);
        let syslog = Target::Syslog {
            address: "logs.example.com:1514".to_owned(),
            facility: Facility::Code(16),
            framing: Framing::Line,
        };
        assert_eq!(syslog.summary(), "Syslog over TLS to logs.example.com:1514");
        assert_eq!(
            syslog.via(),
            Via::Syslog {
                address: "logs.example.com:1514".to_owned(),
                format: SyslogFormat {
                    facility: Facility::Code(16),
                    framing: Framing::Line,
                },
            }
        );
        assert_eq!(
            datadog.via(),
            Via::Http(Http::Datadog {
                site: "datadoghq.eu".to_owned(),
                tags: None,
            })
        );
    }

    #[test]
    fn a_file_with_a_repeated_id_or_a_destination_it_would_not_save_is_refused() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut destinations = Destinations::open(&path).unwrap();
        destinations.add(&syslog(), "alex", 1_800_000_000).unwrap();
        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let destination = saved["destinations"][0].clone();
        let twice = serde_json::json!({"destinations": [destination, destination], "next": 2});
        fs::write(&path, twice.to_string()).unwrap();
        let error = Destinations::open(&path).err().unwrap();
        assert!(error.contains("there twice"), "{error}");
        let mut wrong = destination;
        wrong["target"]["address"] = serde_json::json!("two words");
        let file = serde_json::json!({"destinations": [wrong], "next": 2});
        fs::write(&path, file.to_string()).unwrap();
        assert!(Destinations::open(&path).is_err());
    }
}
