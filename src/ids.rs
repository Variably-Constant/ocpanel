//! Suricata's intrusion detection on the tunnels' traffic, which
//! IDS_ENABLED turns on. The ET Open rules made for the running Suricata are
//! downloaded from rules.emergingthreats.net, checked against the MD5 sum
//! published beside them, kept as their archive in CONFIG_DIR/ids, and
//! unpacked into IDS_RUNTIME_DIR, where Suricata's own account reads them.
//! Suricata sends each alert as an eve record over a datagram socket in
//! IDS_RUNTIME_DIR: the helper reads them into Live events and the admins'
//! alerts, and `ocpanel ids-log` into the container log when the panel is
//! off. IDS_ALERT_PRIORITY and IDS_SKIP_FAMILIES choose the alerts that reach
//! the alert channels, owners mute signatures, and IDS_GROUP_MINUTES counts
//! the repeats of an alert into one message.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::events::What;
use crate::files;

/// The variable naming Suricata's runtime directory, which the entrypoint
/// sets when the IDS is on.
pub const RUNTIME_VARIABLE: &str = "IDS_RUNTIME_DIR";

/// The rules file, as ET Open's archive names it and Suricata's
/// configuration lists it.
pub const RULES_FILE: &str = "emerging-all.rules";

/// ET Open's archive of the rules file, as published and as kept.
const ARCHIVE: &str = "emerging-all.rules.tar.gz";

/// What the last check of ET Open found, kept beside the archive.
const STATE_FILE: &str = "rules.json";

/// The muted signatures, in the panel's data directory.
pub const MUTES_FILE: &str = "ids-mutes.json";

/// The datagram socket Suricata's alerts arrive on, under IDS_RUNTIME_DIR.
const SOCKET: &str = "alerts/alerts.sock";

/// Suricata's process ID, which the entrypoint records under
/// IDS_RUNTIME_DIR.
const PID_FILE: &str = "suricata.pid";

/// Where ET Open publishes the rules for each Suricata version.
const ET_OPEN: &str = "https://rules.emergingthreats.net/open";

/// How long a download from ET Open may take to connect, and in all.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// How long `ocpanel ids-rules` waits before asking ET Open again, after a
/// check that worked and after one that failed.
pub const UPDATE_EVERY: Duration = Duration::from_secs(86_400);
pub const RETRY_AFTER: Duration = Duration::from_secs(3_600);

/// IDS_ALERT_PRIORITY's default and its least severe choice: Suricata's
/// classification file gives priorities 1 to 4.
pub const DEFAULT_PRIORITY: u8 = 1;
pub const LEAST_SEVERE: u8 = 4;

/// IDS_GROUP_MINUTES's default.
pub const DEFAULT_GROUP_MINUTES: u64 = 10;

/// Where the IDS keeps its files: the checked archive and what the last
/// check found in CONFIG_DIR/ids, and the unpacked rules, the alert socket
/// and Suricata's process ID in IDS_RUNTIME_DIR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    pub kept: PathBuf,
    pub runtime: PathBuf,
}

impl Places {
    /// The places CONFIG_DIR and IDS_RUNTIME_DIR name; none when
    /// IDS_RUNTIME_DIR is unset, as it is while the IDS is off.
    pub fn from_env(get: &dyn Fn(&str) -> Option<OsString>) -> Result<Option<Places>, String> {
        let Some(runtime) = get(RUNTIME_VARIABLE) else {
            return Ok(None);
        };
        let runtime = PathBuf::from(runtime);
        if !runtime.is_absolute() {
            return Err(format!(
                "{RUNTIME_VARIABLE} must be an absolute path, not {}",
                runtime.display()
            ));
        }
        let config_dir = crate::config::config_dir(&get).map_err(|error| error.to_string())?;
        Ok(Some(Places {
            kept: kept_dir(&config_dir),
            runtime,
        }))
    }

    fn archive(&self) -> PathBuf {
        self.kept.join(ARCHIVE)
    }

    fn state(&self) -> PathBuf {
        self.kept.join(STATE_FILE)
    }

    fn rules_dir(&self) -> PathBuf {
        self.runtime.join("rules")
    }

    /// The socket Suricata sends its alerts to.
    pub fn socket(&self) -> PathBuf {
        self.runtime.join(SOCKET)
    }
}

/// The directory under CONFIG_DIR where the IDS keeps the checked archive;
/// backups leave it out, since a server downloads the rules again.
pub const KEPT_DIR: &str = "ids";

/// Where the IDS keeps the checked archive under `config_dir`.
pub fn kept_dir(config_dir: &Path) -> PathBuf {
    config_dir.join(KEPT_DIR)
}

/// What the last check of ET Open found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesState {
    /// ET Open's version of the rules kept; empty before the first download.
    pub version: String,
    /// When they were downloaded, in Unix seconds; 0 before.
    pub downloaded: u64,
    /// When ET Open was last asked for its version.
    pub checked: u64,
    /// Why that check or its download failed; none when it worked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// The active rules of each family.
    pub families: BTreeMap<String, u64>,
}

impl RulesState {
    /// The state kept in `kept`, the directory of [`kept_dir`]; none before
    /// the first check.
    pub fn read(kept: &Path) -> Result<Option<RulesState>, String> {
        let path = kept.join(STATE_FILE);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|error| format!("{}: {error}", path.display())),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    fn write(&self, path: &Path) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(self)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        files::write_private(path, &json)
    }

    /// The active rules of every family.
    pub fn rules(&self) -> u64 {
        self.families.values().sum()
    }
}

/// Fetches the body at a URL; [`et_open`] makes the one that asks ET Open.
pub type Fetch<'a> = &'a dyn Fn(&str) -> Result<Box<dyn Read>, String>;

/// Fetches from ET Open over https, with 10 s to connect and 5 minutes for
/// each whole request.
pub fn et_open() -> impl Fn(&str) -> Result<Box<dyn Read>, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(DOWNLOAD_TIMEOUT))
        .tls_config(crate::tls::client())
        .build()
        .into();
    move |url: &str| -> Result<Box<dyn Read>, String> {
        match agent.get(url).call() {
            Ok(response) => Ok(Box::new(response.into_body().into_reader())),
            Err(ureq::Error::StatusCode(code)) => Err(format!("{url} returned status {code}")),
            Err(error) => Err(format!("{url} cannot be reached: {error}")),
        }
    }
}

/// What [`update`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Updated {
    /// It downloaded, checked, kept and unpacked a new version, with this
    /// many active rules.
    New { version: String, rules: u64 },
    /// The version kept is ET Open's newest.
    Current { version: String },
}

/// What asking ET Open found, before the state records it.
enum Fetched {
    Current,
    New {
        version: String,
        families: BTreeMap<String, u64>,
    },
}

/// Asks ET Open, with `fetch`, for the newest rules made for Suricata
/// `suricata`, as "8.0.8"; downloads and checks them when they are not the
/// version kept, then keeps the archive and unpacks it. What the check found
/// is recorded at `now`, a failure with its reason.
pub fn update(places: &Places, fetch: Fetch, suricata: &str, now: u64) -> Result<Updated, String> {
    files::create_private_dir(&places.kept)?;
    let kept = RulesState::read(&places.kept)?;
    let base = format!("{ET_OPEN}/suricata-{suricata}");
    let version_kept = kept.as_ref().map_or("", |state| state.version.as_str());
    let (state, outcome) = match (newest(places, fetch, &base, version_kept), kept) {
        (Ok(Fetched::New { version, families }), _) => {
            let state = RulesState {
                version: version.clone(),
                downloaded: now,
                checked: now,
                problem: None,
                families,
            };
            let rules = state.rules();
            (state, Ok(Updated::New { version, rules }))
        }
        (Ok(Fetched::Current), Some(kept)) => {
            let version = kept.version.clone();
            let state = RulesState {
                checked: now,
                problem: None,
                ..kept
            };
            (state, Ok(Updated::Current { version }))
        }
        (Ok(Fetched::Current), None) => (
            RulesState {
                checked: now,
                ..RulesState::default()
            },
            Ok(Updated::Current {
                version: String::new(),
            }),
        ),
        (Err(problem), Some(kept)) => (
            RulesState {
                checked: now,
                problem: Some(problem.clone()),
                ..kept
            },
            Err(problem),
        ),
        (Err(problem), None) => (
            RulesState {
                checked: now,
                problem: Some(problem.clone()),
                ..RulesState::default()
            },
            Err(problem),
        ),
    };
    state.write(&places.state())?;
    outcome
}

/// The newest rules at `base`, or that the version `kept` is newest.
fn newest(places: &Places, fetch: Fetch, base: &str, kept: &str) -> Result<Fetched, String> {
    let version = text_at(fetch, &format!("{base}/version.txt"))?;
    if version.is_empty() || !version.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "ET Open's version.txt contains {version:?}, not a version number"
        ));
    }
    if version == kept && present(&places.archive())? {
        return Ok(Fetched::Current);
    }
    let sum = text_at(fetch, &format!("{base}/{ARCHIVE}.md5"))?.to_ascii_lowercase();
    if sum.len() != 32 || !sum.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "ET Open's {ARCHIVE}.md5 contains {sum:?}, not an MD5 sum"
        ));
    }
    let partial = places.kept.join(format!("{ARCHIVE}.tmp"));
    remove_if_present(&partial)?;
    let checked = fetch(&format!("{base}/{ARCHIVE}"))
        .and_then(|body| save(body, &partial))
        .and_then(|digest| match digest == sum {
            true => unpack(&partial, &places.rules_dir()),
            false => Err(format!(
                "the download's MD5 sum is {digest}, not the {sum} ET Open publishes"
            )),
        });
    match checked {
        Ok(families) => {
            files::rename_into_place(&partial, &places.archive())?;
            Ok(Fetched::New { version, families })
        }
        Err(problem) => Err(match fs::remove_file(&partial) {
            Ok(()) => problem,
            Err(error) if error.kind() == ErrorKind::NotFound => problem,
            Err(error) => format!("{problem}; {} stays: {error}", partial.display()),
        }),
    }
}

/// The text at `url`, without the spaces and line ends around it.
fn text_at(fetch: Fetch, url: &str) -> Result<String, String> {
    let mut text = String::new();
    fetch(url)?
        .read_to_string(&mut text)
        .map_err(|error| format!("{url} cannot be read: {error}"))?;
    Ok(text.trim().to_owned())
}

/// Whether `path` exists.
fn present(path: &Path) -> Result<bool, String> {
    match fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn remove_if_present(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Writes `body` to the new file `path` and returns its MD5 sum in hex.
fn save(mut body: Box<dyn Read>, path: &Path) -> Result<String, String> {
    let mut file = files::create_private(path)?;
    let mut digest = md5::Context::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = body
            .read(&mut buffer)
            .map_err(|error| format!("the download broke off: {error}"))?;
        if read == 0 {
            break;
        }
        digest.consume(&buffer[..read]);
        file.write_all(&buffer[..read])
            .map_err(|error| format!("{}: {error}", path.display()))?;
    }
    file.sync_all()
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(format!("{:x}", digest.finalize()))
}

/// Unpacks the rules file from `archive`, a gzipped tar, into `rules_dir`,
/// leaving out blank lines and commented-out rules, with mode 0644 so that
/// Suricata's account reads it; the active rules of each family.
pub fn unpack(archive: &Path, rules_dir: &Path) -> Result<BTreeMap<String, u64>, String> {
    let file = File::open(archive).map_err(|error| format!("{}: {error}", archive.display()))?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(BufReader::new(file)));
    let entries = tar
        .entries()
        .map_err(|error| format!("{}: {error}", archive.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", archive.display()))?;
        let name = entry
            .path()
            .map_err(|error| format!("{}: {error}", archive.display()))?
            .file_name()
            .map(OsStr::to_owned);
        if entry.header().entry_type().is_file() && name.as_deref() == Some(OsStr::new(RULES_FILE))
        {
            return write_rules(entry, rules_dir);
        }
    }
    Err(format!("{} contains no {RULES_FILE}", archive.display()))
}

/// Unpacks the archive kept in CONFIG_DIR/ids into IDS_RUNTIME_DIR; false
/// when none is kept yet.
pub fn unpack_kept(places: &Places) -> Result<bool, String> {
    if !present(&places.archive())? {
        return Ok(false);
    }
    unpack(&places.archive(), &places.rules_dir())?;
    Ok(true)
}

/// Writes the active rules `source` contains to the rules file in `dir`,
/// replacing it whole; the active rules of each family.
fn write_rules(source: impl Read, dir: &Path) -> Result<BTreeMap<String, u64>, String> {
    fs::create_dir_all(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let partial = dir.join(format!("{RULES_FILE}.tmp"));
    remove_if_present(&partial)?;
    let written = copy_active(source, &partial);
    let families = match written {
        Ok(families) => families,
        Err(problem) => {
            return Err(match fs::remove_file(&partial) {
                Ok(()) => problem,
                Err(error) => format!("{problem}; {} stays: {error}", partial.display()),
            });
        }
    };
    files::rename_into_place(&partial, &dir.join(RULES_FILE))?;
    Ok(families)
}

/// Copies the active rules of `source` to the new file `path`, synced.
fn copy_active(source: impl Read, path: &Path) -> Result<BTreeMap<String, u64>, String> {
    let mut out = BufWriter::new(files::create_readable(path)?);
    let mut lines = BufReader::new(source);
    let mut line = Vec::new();
    let mut families = BTreeMap::new();
    loop {
        line.clear();
        let read = lines
            .read_until(b'\n', &mut line)
            .map_err(|error| format!("the archive's {RULES_FILE} cannot be read: {error}"))?;
        if read == 0 {
            break;
        }
        let text = String::from_utf8_lossy(&line);
        let rule = text.trim();
        if rule.is_empty() || rule.starts_with('#') {
            continue;
        }
        if let Some(family) = rule_family(rule) {
            *families.entry(family).or_insert(0) += 1;
        }
        out.write_all(rule.as_bytes())
            .and_then(|()| out.write_all(b"\n"))
            .map_err(|error| format!("{}: {error}", path.display()))?;
    }
    let file = out
        .into_inner()
        .map_err(|error| format!("{}: {}", path.display(), error.error()))?;
    file.sync_all()
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(families)
}

/// The family of the rule `rule`: that of its message.
fn rule_family(rule: &str) -> Option<String> {
    let start = rule.find("msg:\"")? + "msg:\"".len();
    let message = &rule[start..];
    family(&message[..message.find('"')?])
}

/// The family of a rule's message or an alert's signature: its first two
/// words in capitals, as "ET INFO" or "GPL ATTACK_RESPONSE"; none for one of
/// fewer words.
pub fn family(signature: &str) -> Option<String> {
    let mut words = signature.split_whitespace();
    let first = words.next()?;
    let second = words.next()?;
    Some(format!(
        "{} {}",
        first.to_ascii_uppercase(),
        second.to_ascii_uppercase()
    ))
}

/// The families `text` lists, separated by commas, each the first two words
/// of its rules' messages; in capitals, as IDS_SKIP_FAMILIES keeps them.
pub fn families(text: &str) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    for item in text
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let words: Vec<&str> = item.split_whitespace().collect();
        let named = words.len() == 2
            && words.iter().all(|word| {
                word.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            });
        if !named {
            return Err(format!(
                "IDS_SKIP_FAMILIES: '{item}' is not a rule family, the first two words of its \
                 rules' messages, as ET INFO"
            ));
        }
        found.insert(format!(
            "{} {}",
            words[0].to_ascii_uppercase(),
            words[1].to_ascii_uppercase()
        ));
    }
    Ok(found)
}

/// `families` as IDS_SKIP_FAMILIES keeps them: separated by commas.
pub fn families_text(families: &BTreeSet<String>) -> String {
    families
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

/// Which alerts reach the alert channels, and how their repeats group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filters {
    /// IDS_ALERT_PRIORITY: the least severe priority sent, 1 the most severe.
    pub priority: u8,
    /// IDS_SKIP_FAMILIES: the families kept off the channels.
    pub skip: BTreeSet<String>,
    /// IDS_GROUP_MINUTES: the minutes after an alert in which its repeats
    /// are counted into one message; 0 sends each alone.
    pub group_minutes: u64,
}

impl Filters {
    /// The filters the settings `get` reads give, each setting's default
    /// where it names none.
    pub fn read(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<Filters, String> {
        let priority = match setting(get, "IDS_ALERT_PRIORITY")? {
            None => DEFAULT_PRIORITY,
            Some(text) => match text.parse::<u8>() {
                Ok(priority) if (1..=LEAST_SEVERE).contains(&priority) => priority,
                Ok(priority) => {
                    return Err(format!(
                        "IDS_ALERT_PRIORITY: {priority} is not from 1 to {LEAST_SEVERE}"
                    ));
                }
                Err(error) => {
                    return Err(format!(
                        "IDS_ALERT_PRIORITY: '{text}' is not a whole number: {error}"
                    ));
                }
            },
        };
        let skip = match setting(get, "IDS_SKIP_FAMILIES")? {
            None => BTreeSet::new(),
            Some(text) => families(&text)?,
        };
        let group_minutes = match setting(get, "IDS_GROUP_MINUTES")? {
            None => DEFAULT_GROUP_MINUTES,
            Some(text) => text.parse().map_err(|error| {
                format!("IDS_GROUP_MINUTES: '{text}' is not a whole number of minutes: {error}")
            })?,
        };
        Ok(Filters {
            priority,
            skip,
            group_minutes,
        })
    }

    /// Whether an alert of `priority` whose signature is `signature` reaches
    /// the alert channels.
    pub fn passes(&self, priority: u8, signature: &str) -> bool {
        priority <= self.priority
            && family(signature).is_none_or(|family| !self.skip.contains(&family))
    }

    /// The window in which repeats are counted, in seconds.
    pub fn window(&self) -> u64 {
        self.group_minutes.saturating_mul(60)
    }
}

/// A setting's value with its spaces trimmed, none when it is empty.
fn setting(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
    name: &str,
) -> Result<Option<String>, String> {
    Ok(get(name)?
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty()))
}

/// An eve record as Suricata sends it, with the fields an alert needs.
#[derive(Deserialize)]
struct EveRecord {
    event_type: String,
    #[serde(default)]
    src_ip: Option<String>,
    #[serde(default)]
    src_port: Option<u16>,
    #[serde(default)]
    dest_ip: Option<String>,
    #[serde(default)]
    dest_port: Option<u16>,
    #[serde(default)]
    proto: Option<String>,
    #[serde(default)]
    alert: Option<EveAlert>,
}

#[derive(Deserialize)]
struct EveAlert {
    signature_id: u64,
    signature: String,
    #[serde(default)]
    category: Option<String>,
    severity: u8,
}

/// The Live event an eve record from Suricata reports; none for a record
/// that is not an alert.
pub fn alert_event(record: &[u8]) -> Result<Option<What>, String> {
    let record: EveRecord = serde_json::from_slice(record)
        .map_err(|error| format!("Suricata sent a record that is not eve JSON: {error}"))?;
    if record.event_type != "alert" {
        return Ok(None);
    }
    let alert = record
        .alert
        .ok_or("Suricata sent an alert record without its alert")?;
    let address = |field: Option<String>, name: &str| -> Result<String, String> {
        let text = field.ok_or_else(|| format!("Suricata sent an alert without its {name}"))?;
        text.parse::<std::net::IpAddr>()
            .map(|address| address.to_string())
            .map_err(|error| format!("Suricata's alert has {text:?} as its {name}: {error}"))
    };
    Ok(Some(What::IntrusionAlert {
        sid: alert.signature_id,
        signature: alert.signature,
        category: alert.category.filter(|category| !category.is_empty()),
        priority: alert.severity,
        user: None,
        from: address(record.src_ip, "source")?,
        from_port: record.src_port,
        to: address(record.dest_ip, "destination")?,
        to_port: record.dest_port,
        protocol: match record.proto {
            Some(protocol) => protocol,
            None => "IP".to_owned(),
        },
    }))
}

/// An address and, when it has one, its port, as "203.0.113.5:80" or
/// "[2001:db8::5]:443".
pub fn endpoint(address: &str, port: Option<u16>) -> String {
    match (port, address.contains(':')) {
        (Some(port), true) => format!("[{address}]:{port}"),
        (Some(port), false) => format!("{address}:{port}"),
        (None, _) => address.to_owned(),
    }
}

/// The message of the line `ocpanel ids-log` writes to the container log
/// for an alert.
pub fn log_line(what: &What) -> Option<String> {
    let What::IntrusionAlert {
        sid,
        signature,
        category,
        priority,
        from,
        from_port,
        to,
        to_port,
        protocol,
        ..
    } = what
    else {
        return None;
    };
    let category = match category {
        Some(category) => format!(" ({category})"),
        None => String::new(),
    };
    Some(format!(
        "alert, priority {priority}, signature {sid}: {signature}{category}; {protocol} {} -> {}",
        endpoint(from, *from_port),
        endpoint(to, *to_port)
    ))
}

/// A signature an owner muted: its alerts stay off the alert channels and
/// are hidden on Live events unless an admin shows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Muted {
    pub signature: String,
    /// The owner who muted it, and when.
    pub by: String,
    pub at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MutesFile {
    muted: BTreeMap<u64, Muted>,
}

/// The muted signatures, by signature ID, as their file keeps them.
#[derive(Debug)]
pub struct Mutes {
    path: PathBuf,
    file: MutesFile,
}

impl Mutes {
    /// The mutes kept at `path`; none muted when it does not exist yet.
    pub fn open(path: &Path) -> Result<Mutes, String> {
        let file = match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => MutesFile::default(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(Mutes {
            path: path.to_owned(),
            file,
        })
    }

    pub fn is_muted(&self, sid: u64) -> bool {
        self.file.muted.contains_key(&sid)
    }

    pub fn muted(&self) -> &BTreeMap<u64, Muted> {
        &self.file.muted
    }

    /// Mutes the signature `sid`; false when it was muted already.
    pub fn mute(&mut self, sid: u64, muted: Muted) -> Result<bool, String> {
        if self.is_muted(sid) {
            return Ok(false);
        }
        self.file.muted.insert(sid, muted);
        self.save()?;
        Ok(true)
    }

    /// Unmutes the signature `sid`; what its mute was, when it was muted.
    pub fn unmute(&mut self, sid: u64) -> Result<Option<Muted>, String> {
        let removed = self.file.muted.remove(&sid);
        if removed.is_some() {
            self.save()?;
        }
        Ok(removed)
    }

    fn save(&self) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(&self.file)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        files::write_private(&self.path, &json)
    }
}

/// An alert that went to the alert channels and opened a window in which
/// the repeats of its signature from its source are counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub sid: u64,
    pub source: String,
    pub signature: String,
    /// The VPN user the alert named, if any.
    pub user: Option<String>,
    /// When it arrived, in Unix seconds.
    pub at: u64,
    /// The repeats counted since.
    pub repeats: u64,
}

/// What [`Groups::note`] determined about an alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Noted {
    /// The window of the same signature and source that had closed, when it
    /// counted repeats, whose count is due now.
    pub closed: Option<Opened>,
    /// Whether the alert goes to the alert channels now; otherwise it is a
    /// counted repeat.
    pub send: bool,
}

/// The open windows, by signature and source.
#[derive(Debug, Default)]
pub struct Groups {
    open: BTreeMap<(u64, String), Opened>,
}

impl Groups {
    /// Notes `alert`, which has no repeats yet, with windows of `window`
    /// seconds: it goes out now unless a window of its signature and source
    /// is open at its time, which counts it instead. With a window of 0
    /// every alert goes out.
    pub fn note(&mut self, alert: Opened, window: u64) -> Noted {
        if window == 0 {
            return Noted {
                closed: None,
                send: true,
            };
        }
        let key = (alert.sid, alert.source.clone());
        if let Some(open) = self.open.get_mut(&key)
            && alert.at < open.at.saturating_add(window)
        {
            open.repeats += 1;
            return Noted {
                closed: None,
                send: false,
            };
        }
        let closed = self.open.remove(&key).filter(|open| open.repeats > 0);
        self.open.insert(key, alert);
        Noted { closed, send: true }
    }

    /// Closes the windows of `window` seconds that ended by `now`; those
    /// that counted repeats, whose counts are due.
    pub fn close(&mut self, now: u64, window: u64) -> Vec<Opened> {
        let (ended, open): (Vec<_>, Vec<_>) = std::mem::take(&mut self.open)
            .into_iter()
            .partition(|(_, opened)| now >= opened.at.saturating_add(window));
        self.open = open.into_iter().collect();
        ended
            .into_iter()
            .map(|(_, opened)| opened)
            .filter(|opened| opened.repeats > 0)
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }
}

/// Binds the alert socket at `path` for Suricata's account to send to,
/// replacing one a run before left: mode 0666, since its directory admits
/// only root and Suricata's account.
#[cfg(unix)]
pub fn bind(path: &Path) -> Result<std::os::unix::net::UnixDatagram, String> {
    use std::os::unix::fs::PermissionsExt;
    remove_if_present(path)?;
    let socket = std::os::unix::net::UnixDatagram::bind(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(socket)
}

/// The next datagram on `socket`, whole at whatever size: the kernel tells
/// its length before it is read.
#[cfg(target_os = "linux")]
pub fn receive(socket: &std::os::unix::net::UnixDatagram) -> Result<Vec<u8>, String> {
    use nix::sys::socket::{MsgFlags, recv};
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    let mut probe = [0u8; 1];
    let size = recv(fd, &mut probe, MsgFlags::MSG_PEEK | MsgFlags::MSG_TRUNC)
        .map_err(|error| format!("the alert socket cannot be read: {error}"))?;
    let mut datagram = vec![0u8; size];
    let read = recv(fd, &mut datagram, MsgFlags::empty())
        .map_err(|error| format!("the alert socket cannot be read: {error}"))?;
    datagram.truncate(read);
    Ok(datagram)
}

/// Writes each alert Suricata sends to the socket in `places` to standard
/// output as a WARN line from ids, for the container log, until the socket
/// fails.
#[cfg(target_os = "linux")]
pub fn log_alerts(places: &Places) -> Result<(), String> {
    use crate::console::{Level, stdout_line};
    let socket = bind(&places.socket())?;
    let mut out = std::io::stdout().lock();
    loop {
        let datagram = receive(&socket)?;
        let message = match alert_event(&datagram) {
            Ok(Some(what)) => log_line(&what),
            Ok(None) => None,
            Err(problem) => Some(problem),
        };
        let line = message.map(|message| stdout_line(Level::Warn, "ids", &message));
        if let Some(line) = line {
            writeln!(out, "{line}")
                .and_then(|()| out.flush())
                .map_err(|error| format!("the container log cannot be written: {error}"))?;
        }
    }
}

/// Has Suricata load its rules again, with SIGUSR2 to the process the
/// entrypoint recorded when it is Suricata; false when Suricata is not
/// running.
#[cfg(target_os = "linux")]
pub fn reload(places: &Places) -> Result<bool, String> {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    let path = places.runtime.join(PID_FILE);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let pid: i32 = text.trim().parse().map_err(|error| {
        format!(
            "{}: {:?} is not a process ID: {error}",
            path.display(),
            text.trim()
        )
    })?;
    let comm = Path::new("/proc").join(pid.to_string()).join("comm");
    match fs::read_to_string(&comm) {
        Ok(name) if is_suricata(name.trim()) => {}
        Ok(name) => {
            return Err(format!("process {pid} is {}, not Suricata", name.trim()));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("{}: {error}", comm.display())),
    }
    kill(Pid::from_raw(pid), Signal::SIGUSR2)
        .map_err(|error| format!("Suricata, process {pid}, could not be signaled: {error}"))?;
    Ok(true)
}

/// Whether a process named `name` in /proc is Suricata: its main thread
/// names itself Suricata-Main once it starts.
fn is_suricata(name: &str) -> bool {
    name == "Suricata-Main" || name == "suricata"
}

/// Keeps the rules current for Suricata `suricata`: asks ET Open now, then
/// every day, or every hour after a failure, and has Suricata load each new
/// version. What each check did goes to the container log.
#[cfg(target_os = "linux")]
pub fn keep_current(places: &Places, suricata: &str) -> Result<(), String> {
    let fetch = et_open();
    loop {
        let now = crate::clock::now()?;
        let wait = match update(places, &fetch, suricata, now) {
            Ok(Updated::New { version, rules }) => {
                let loaded = match reload(places) {
                    Ok(true) => "; Suricata loads them now".to_owned(),
                    Ok(false) => "; Suricata loads them when it starts".to_owned(),
                    Err(problem) => format!("; Suricata could not be told to load them: {problem}"),
                };
                crate::console::log_note!(
                    "ids",
                    "ET Open {version} downloaded and checked: {} rules{loaded}",
                    crate::units::count(rules)
                );
                UPDATE_EVERY
            }
            Ok(Updated::Current { version }) => {
                crate::console::log_note!("ids", "ET Open {version} is the newest");
                UPDATE_EVERY
            }
            Err(problem) => {
                crate::console::log_warn!(
                    "ids",
                    "the ET Open rules could not be updated, trying again in an hour: {problem}"
                );
                RETRY_AFTER
            }
        };
        std::thread::sleep(wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io::Cursor;

    const RULES: &str = "\
# Emerging Threats
#
alert ip any any -> any any (msg:\"GPL ATTACK_RESPONSE id check returned root\"; content:\"uid=0|28|root|29|\"; classtype:bad-unknown; sid:2100498; rev:7;)

alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET INFO Observed DNS Query\"; sid:2000001; rev:1;)
# alert http any any -> any any (msg:\"ET INFO Retired\"; sid:2000002; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET INFO Another\"; sid:2000003; rev:1;)
";

    /// A gzipped tar containing `name` with `text`.
    fn archive(name: &str, text: &str) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(text.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, name, text.as_bytes())
                .unwrap();
            builder.finish().unwrap();
        }
        gz.finish().unwrap()
    }

    fn places(dir: &TestDir) -> Places {
        Places {
            kept: dir.path().join("config").join("ids"),
            runtime: dir.path().join("run").join("suricata"),
        }
    }

    /// Serves `bodies` by URL and counts what was asked.
    struct Server {
        bodies: HashMap<String, Vec<u8>>,
        asked: RefCell<Vec<String>>,
    }

    impl Server {
        fn new(version: &str, tar_gz: Vec<u8>, sum: Option<&str>) -> Server {
            let base = format!("{ET_OPEN}/suricata-8.0.8");
            let digest = match sum {
                Some(sum) => sum.to_owned(),
                None => format!("{:x}", md5::compute(&tar_gz)),
            };
            Server {
                bodies: HashMap::from([
                    (
                        format!("{base}/version.txt"),
                        format!("{version}\n").into_bytes(),
                    ),
                    (
                        format!("{base}/{ARCHIVE}.md5"),
                        format!("{digest}\n").into_bytes(),
                    ),
                    (format!("{base}/{ARCHIVE}"), tar_gz),
                ]),
                asked: RefCell::new(Vec::new()),
            }
        }

        fn fetch(&self, url: &str) -> Result<Box<dyn Read>, String> {
            self.asked.borrow_mut().push(url.to_owned());
            match self.bodies.get(url) {
                Some(body) => Ok(Box::new(Cursor::new(body.clone()))),
                None => Err(format!("{url} returned status 404")),
            }
        }
    }

    #[test]
    fn a_family_is_the_first_two_words_of_a_message() {
        assert_eq!(
            family("GPL ATTACK_RESPONSE id check returned root").as_deref(),
            Some("GPL ATTACK_RESPONSE")
        );
        assert_eq!(family("et info  Observed").as_deref(), Some("ET INFO"));
        assert_eq!(family("Lonely"), None);
        assert_eq!(
            rule_family("alert ip any any -> any any (msg:\"ET SCAN Nmap\"; sid:1;)").as_deref(),
            Some("ET SCAN")
        );
        assert_eq!(rule_family("alert ip any any -> any any (sid:1;)"), None);
    }

    #[test]
    fn skipped_families_are_read_in_capitals_and_refused_unless_two_words() {
        assert_eq!(
            families(" et info, GPL ATTACK_RESPONSE ,,ET INFO").unwrap(),
            BTreeSet::from(["ET INFO".to_owned(), "GPL ATTACK_RESPONSE".to_owned()])
        );
        assert_eq!(
            families_text(&families("ET POLICY,ET INFO").unwrap()),
            "ET INFO,ET POLICY"
        );
        for bad in ["ET", "ET INFO extra", "ET IN-FO", "ET \"INFO\""] {
            let error = families(bad).unwrap_err();
            assert!(error.contains("is not a rule family"), "{bad}: {error}");
        }
    }

    #[test]
    fn the_filters_take_their_defaults_and_pass_by_priority_and_family() {
        let none = |_name: &str| -> Result<Option<String>, String> { Ok(None) };
        let defaults = Filters::read(&none).unwrap();
        assert_eq!(
            defaults,
            Filters {
                priority: 1,
                skip: BTreeSet::new(),
                group_minutes: 10
            }
        );
        assert!(defaults.passes(1, "ET MALWARE Something"));
        assert!(!defaults.passes(2, "GPL ATTACK_RESPONSE id check returned root"));
        let set = |name: &str| -> Result<Option<String>, String> {
            Ok(match name {
                "IDS_ALERT_PRIORITY" => Some(" 2 ".to_owned()),
                "IDS_SKIP_FAMILIES" => Some("et info".to_owned()),
                "IDS_GROUP_MINUTES" => Some("0".to_owned()),
                _ => None,
            })
        };
        let filters = Filters::read(&set).unwrap();
        assert!(filters.passes(2, "GPL ATTACK_RESPONSE id check returned root"));
        assert!(!filters.passes(3, "GPL ATTACK_RESPONSE id check returned root"));
        assert!(!filters.passes(1, "ET INFO Observed DNS Query"));
        assert!(filters.passes(1, "Lonely"));
        assert_eq!(filters.window(), 0);
        let bad = |name: &str| -> Result<Option<String>, String> {
            Ok((name == "IDS_ALERT_PRIORITY").then(|| "5".to_owned()))
        };
        assert!(Filters::read(&bad).unwrap_err().contains("not from 1 to 4"));
    }

    #[test]
    fn an_eve_alert_becomes_an_intrusion_event() {
        let record = br#"{"timestamp":"2026-12-01T19:36:39.895841+0000","flow_id":2157069544330250,"event_type":"alert","src_ip":"203.0.113.5","src_port":80,"dest_ip":"192.168.255.2","dest_port":59242,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","alert":{"action":"allowed","gid":1,"signature_id":2100498,"rev":7,"signature":"GPL ATTACK_RESPONSE id check returned root","category":"Potentially Bad Traffic","severity":2},"direction":"to_client"}"#;
        let what = alert_event(record).unwrap().unwrap();
        assert_eq!(
            what,
            What::IntrusionAlert {
                sid: 2100498,
                signature: "GPL ATTACK_RESPONSE id check returned root".to_owned(),
                category: Some("Potentially Bad Traffic".to_owned()),
                priority: 2,
                user: None,
                from: "203.0.113.5".to_owned(),
                from_port: Some(80),
                to: "192.168.255.2".to_owned(),
                to_port: Some(59242),
                protocol: "TCP".to_owned(),
            }
        );
        assert_eq!(
            log_line(&what).unwrap(),
            "alert, priority 2, signature 2100498: GPL ATTACK_RESPONSE id check returned \
             root (Potentially Bad Traffic); TCP 203.0.113.5:80 -> 192.168.255.2:59242"
        );
        let stats = br#"{"event_type":"stats","stats":{}}"#;
        assert_eq!(alert_event(stats).unwrap(), None);
        assert!(
            alert_event(b"not json")
                .unwrap_err()
                .contains("not eve JSON")
        );
        let v6 = br#"{"event_type":"alert","src_ip":"2001:0db8::0005","dest_ip":"fd00::2","proto":"IPv6-ICMP","alert":{"signature_id":1,"signature":"ET SCAN Ping","category":"","severity":3}}"#;
        let What::IntrusionAlert { from, category, .. } = alert_event(v6).unwrap().unwrap() else {
            panic!("not an intrusion alert");
        };
        assert_eq!(from, "2001:db8::5");
        assert_eq!(category, None);
        assert_eq!(endpoint("2001:db8::5", Some(443)), "[2001:db8::5]:443");
        assert_eq!(endpoint("2001:db8::5", None), "2001:db8::5");
    }

    fn opened(sid: u64, source: &str, at: u64) -> Opened {
        Opened {
            sid,
            source: source.to_owned(),
            signature: "ET SCAN Nmap".to_owned(),
            user: Some("alex".to_owned()),
            at,
            repeats: 0,
        }
    }

    #[test]
    fn the_first_alert_goes_out_and_its_repeats_are_counted_until_the_window_closes() {
        let mut groups = Groups::default();
        let first = groups.note(opened(1, "203.0.113.5", 1_000), 600);
        assert_eq!(
            first,
            Noted {
                closed: None,
                send: true
            }
        );
        for at in [1_010, 1_200, 1_599] {
            assert!(!groups.note(opened(1, "203.0.113.5", at), 600).send);
        }
        assert!(groups.note(opened(1, "198.51.100.7", 1_100), 600).send);
        assert!(groups.note(opened(2, "203.0.113.5", 1_100), 600).send);
        assert_eq!(groups.close(1_599, 600), Vec::new());
        let closed = groups.close(1_600, 600);
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].repeats, 3);
        assert_eq!(closed[0].at, 1_000);
        assert!(!groups.is_empty());
        assert_eq!(groups.close(1_700, 600), Vec::new());
        assert!(groups.is_empty());
    }

    #[test]
    fn an_alert_after_a_window_closes_it_and_goes_out() {
        let mut groups = Groups::default();
        assert!(groups.note(opened(1, "203.0.113.5", 1_000), 600).send);
        assert!(!groups.note(opened(1, "203.0.113.5", 1_300), 600).send);
        let later = groups.note(opened(1, "203.0.113.5", 1_700), 600);
        assert!(later.send);
        assert_eq!(later.closed.map(|closed| closed.repeats), Some(1));
        let quiet = groups.note(opened(1, "203.0.113.5", 2_400), 600);
        assert_eq!(quiet.closed, None);
    }

    #[test]
    fn a_window_of_zero_sends_every_alert() {
        let mut groups = Groups::default();
        for at in [1_000, 1_000, 1_001] {
            assert!(groups.note(opened(1, "203.0.113.5", at), 0).send);
        }
        assert!(groups.is_empty());
    }

    #[test]
    fn mutes_are_kept_and_undone() {
        let dir = TestDir::new();
        let path = dir.path().join(MUTES_FILE);
        let mut mutes = Mutes::open(&path).unwrap();
        assert!(!mutes.is_muted(2100498));
        let muted = Muted {
            signature: "GPL ATTACK_RESPONSE id check returned root".to_owned(),
            by: "alex".to_owned(),
            at: 1_000,
        };
        assert!(mutes.mute(2100498, muted.clone()).unwrap());
        assert!(!mutes.mute(2100498, muted.clone()).unwrap());
        let reopened = Mutes::open(&path).unwrap();
        assert!(reopened.is_muted(2100498));
        assert_eq!(reopened.muted().get(&2100498), Some(&muted));
        let mut mutes = reopened;
        assert_eq!(mutes.unmute(2100498).unwrap(), Some(muted));
        assert_eq!(mutes.unmute(2100498).unwrap(), None);
        assert!(!Mutes::open(&path).unwrap().is_muted(2100498));
    }

    #[test]
    fn unpacking_keeps_the_active_rules_and_counts_their_families() {
        let dir = TestDir::new();
        let path = dir.path().join(ARCHIVE);
        fs::write(&path, archive(RULES_FILE, RULES)).unwrap();
        let rules_dir = dir.path().join("rules");
        let families = unpack(&path, &rules_dir).unwrap();
        assert_eq!(
            families,
            BTreeMap::from([
                ("ET INFO".to_owned(), 2),
                ("GPL ATTACK_RESPONSE".to_owned(), 1)
            ])
        );
        let unpacked = fs::read_to_string(rules_dir.join(RULES_FILE)).unwrap();
        assert_eq!(unpacked.lines().count(), 3);
        assert!(unpacked.lines().all(|line| line.starts_with("alert ")));
        assert!(!rules_dir.join(format!("{RULES_FILE}.tmp")).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(rules_dir.join(RULES_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o644);
        }
        fs::write(&path, archive("rules/other.rules", RULES)).unwrap();
        assert!(
            unpack(&path, &rules_dir)
                .unwrap_err()
                .contains("contains no emerging-all.rules")
        );
    }

    #[test]
    fn an_update_downloads_checks_keeps_and_unpacks_a_new_version_once() {
        let dir = TestDir::new();
        let places = places(&dir);
        assert!(!unpack_kept(&places).unwrap());
        let server = Server::new("11345", archive(RULES_FILE, RULES), None);
        let fetch = |url: &str| server.fetch(url);
        assert_eq!(
            update(&places, &fetch, "8.0.8", 1_000).unwrap(),
            Updated::New {
                version: "11345".to_owned(),
                rules: 3
            }
        );
        let state = RulesState::read(&places.kept).unwrap().unwrap();
        assert_eq!(state.version, "11345");
        assert_eq!((state.downloaded, state.checked), (1_000, 1_000));
        assert_eq!(state.problem, None);
        assert!(places.archive().exists());
        assert!(places.rules_dir().join(RULES_FILE).exists());
        assert_eq!(server.asked.borrow().len(), 3);

        assert_eq!(
            update(&places, &fetch, "8.0.8", 2_000).unwrap(),
            Updated::Current {
                version: "11345".to_owned()
            }
        );
        assert_eq!(server.asked.borrow().len(), 4);
        let state = RulesState::read(&places.kept).unwrap().unwrap();
        assert_eq!((state.downloaded, state.checked), (1_000, 2_000));

        fs::remove_file(places.rules_dir().join(RULES_FILE)).unwrap();
        assert!(unpack_kept(&places).unwrap());
        assert!(places.rules_dir().join(RULES_FILE).exists());
    }

    #[test]
    fn a_download_whose_sum_differs_is_refused_and_the_rules_kept_stay() {
        let dir = TestDir::new();
        let places = places(&dir);
        let good = Server::new("11345", archive(RULES_FILE, RULES), None);
        update(&places, &|url: &str| good.fetch(url), "8.0.8", 1_000).unwrap();
        let altered = Server::new(
            "11346",
            archive(
                RULES_FILE,
                "alert ip any any -> any any (msg:\"ET X Y\"; sid:1;)\n",
            ),
            Some("0123456789abcdef0123456789abcdef"),
        );
        let error = update(&places, &|url: &str| altered.fetch(url), "8.0.8", 2_000).unwrap_err();
        assert!(
            error.contains("not the 0123456789abcdef0123456789abcdef"),
            "{error}"
        );
        let state = RulesState::read(&places.kept).unwrap().unwrap();
        assert_eq!(state.version, "11345");
        assert_eq!(state.checked, 2_000);
        assert_eq!(state.problem.as_deref(), Some(error.as_str()));
        assert_eq!(state.rules(), 3);
        let unpacked = fs::read_to_string(places.rules_dir().join(RULES_FILE)).unwrap();
        assert_eq!(unpacked.lines().count(), 3);
        assert!(!places.kept.join(format!("{ARCHIVE}.tmp")).exists());
    }

    #[test]
    fn a_version_that_is_not_a_number_and_a_missing_file_are_failures() {
        let dir = TestDir::new();
        let places = places(&dir);
        let odd = Server::new("<html>", archive(RULES_FILE, RULES), None);
        let error = update(&places, &|url: &str| odd.fetch(url), "8.0.8", 1_000).unwrap_err();
        assert!(error.contains("not a version number"), "{error}");
        let missing = Server::new("11345", archive(RULES_FILE, RULES), None);
        let error = update(&places, &|url: &str| missing.fetch(url), "9.9.9", 1_000).unwrap_err();
        assert!(error.contains("status 404"), "{error}");
        let state = RulesState::read(&places.kept).unwrap().unwrap();
        assert_eq!(state.version, "");
        assert_eq!(state.problem.as_deref(), Some(error.as_str()));
    }

    #[test]
    fn suricata_is_known_by_its_process_names() {
        assert!(is_suricata("Suricata-Main"));
        assert!(is_suricata("suricata"));
        assert!(!is_suricata("ocpanel"));
    }

    #[test]
    fn the_places_need_an_absolute_runtime_directory() {
        let none = |_name: &str| -> Option<OsString> { None };
        assert_eq!(Places::from_env(&none).unwrap(), None);
        let runtime = if cfg!(windows) {
            r"C:\run\ocserv\suricata"
        } else {
            "/run/ocserv/suricata"
        };
        let set = |name: &str| -> Option<OsString> {
            (name == RUNTIME_VARIABLE).then(|| OsString::from(runtime))
        };
        let found = Places::from_env(&set).unwrap().unwrap();
        assert_eq!(
            found.socket(),
            Path::new(runtime).join("alerts").join("alerts.sock")
        );
        let relative = |name: &str| -> Option<OsString> {
            (name == RUNTIME_VARIABLE).then(|| OsString::from("run/suricata"))
        };
        assert!(
            Places::from_env(&relative)
                .unwrap_err()
                .contains("absolute")
        );
    }
}
