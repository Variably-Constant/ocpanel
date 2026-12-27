//! Suricata's intrusion detection on the tunnels' traffic, which
//! IDS_ENABLED turns on. The ET Open rules made for the running Suricata are
//! downloaded from rules.emergingthreats.net, checked against the MD5 sum
//! published beside them, kept as their archive in CONFIG_DIR/ids, and
//! unpacked into IDS_RUNTIME_DIR, where Suricata's own account reads them.
//! Suricata sends each alert as an eve record over a datagram socket in
//! IDS_RUNTIME_DIR: the helper reads them into Live events and the admins'
//! alerts, and `ocpanel ids-log` into the container log when the panel is
//! off. IDS_ALERT_PRIORITY and IDS_SKIP_FAMILIES choose the alerts sent to
//! the alert channels, owners mute signatures, and IDS_GROUP_MINUTES counts
//! the repeats of an alert into one message.
//!
//! IDS_ACTIONS names rule families that do more than alert. Their rules are
//! written as ones that drop what they match, and Suricata then takes the
//! tunnels' packets from the kernel's queues and lets each pass or drops it,
//! in place of reading copies. IDS_UNCHECKED chooses what the firewall and
//! Suricata do with a packet it cannot check then, and IDS_UNCHECKED_SERVER
//! what the firewall does with one to or from this server while Suricata does
//! not run. The helper writes what it wants blocked to IDS_RUNTIME_DIR, and
//! `ocpanel ids-rules`, the one process that writes the rules, has Suricata
//! load them or start again.
//!
//! In the image the entrypoint runs Suricata, writes its configuration and
//! loads the firewall's rules for it. On a plain host `ocpanel host-ids`, in
//! [`host`], does all that and keeps the rules too.

pub mod chains;
pub mod host;
pub mod program;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use crate::events::Event;
use crate::events::What;
use crate::files;
#[cfg(target_os = "linux")]
use crate::repeats::Repeats;

/// The variable naming Suricata's runtime directory, which the entrypoint
/// sets when the IDS is on.
pub const RUNTIME_VARIABLE: &str = "IDS_RUNTIME_DIR";

/// Whether the firewall can have the tunnels' packets wait for Suricata's
/// decision, `true` or `false`, which the entrypoint sets beside it.
const CAN_BLOCK_VARIABLE: &str = "IDS_CAN_BLOCK";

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

/// Suricata's process ID, which what runs it, the entrypoint or
/// `ocpanel host-ids`, records under IDS_RUNTIME_DIR.
const PID_FILE: &str = "suricata.pid";

/// When Suricata last ended by itself, in Unix seconds, and its exit status,
/// which what runs it records under IDS_RUNTIME_DIR.
const ENDED_FILE: &str = "suricata.ended";

/// Why Suricata cannot start on a plain host, which `ocpanel host-ids` leaves
/// under IDS_RUNTIME_DIR until it has started it.
pub const PROBLEM_FILE: &str = "suricata.problem";

/// What the rules shall block, and what the rules file was last written to
/// block, under IDS_RUNTIME_DIR.
const WANTED_FILE: &str = "blocking.json";
const WRITTEN_FILE: &str = "blocking-written.json";

/// Exists under IDS_RUNTIME_DIR while the rules block anything, and names
/// what happens to a packet Suricata cannot check. The entrypoint then starts
/// Suricata on the packets' queues, else on the copies.
const INLINE_FILE: &str = "inline";

/// Which way the Suricata of a plain host was started, as [`started_for`]
/// names it, which `ocpanel host-ids` records under IDS_RUNTIME_DIR.
const STARTED_FILE: &str = "suricata.started";

/// The datagram socket under IDS_RUNTIME_DIR on which `ocpanel ids-rules` is
/// told that what the rules shall block changed.
const WAKE_SOCKET: &str = "rules.sock";

/// The group the firewall copies the tunnels' packets to, as ids.sh numbers
/// it.
const LOG_GROUP: u64 = 8;

/// The first of the queues the firewall puts the tunnels' packets in, one
/// for each processor, and how many a server can have; as ids.sh numbers
/// them.
const FIRST_QUEUE: u64 = 800;
const MOST_QUEUES: u64 = 256;

/// The packets a queue has room for: Suricata sets four times its
/// max-pending-packets, which ids.sh sets.
const QUEUE_ROOM: u64 = 4_096;

/// Where ET Open publishes the rules for each Suricata version.
const ET_OPEN: &str = "https://rules.emergingthreats.net/open";

/// How long a download from ET Open may take to connect, and in all.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// How long `ocpanel ids-rules` waits before it checks ET Open again, after a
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
    /// Whether the firewall can have the tunnels' packets wait for
    /// Suricata's decision. Where it cannot, the rules block nothing.
    pub can_block: bool,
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
        let can_block = crate::config::flag(&get, CAN_BLOCK_VARIABLE, false)
            .map_err(|error| error.to_string())?;
        Ok(Some(Places {
            kept: kept_dir(&config_dir),
            runtime,
            can_block,
        }))
    }

    /// What of `blocking` the rules block here: nothing where the firewall
    /// cannot have packets wait for Suricata's decision.
    fn possible(&self, blocking: &Blocking) -> Blocking {
        match self.can_block {
            true => blocking.clone(),
            false => Blocking::default(),
        }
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

    fn wanted(&self) -> PathBuf {
        self.runtime.join(WANTED_FILE)
    }

    fn written(&self) -> PathBuf {
        self.runtime.join(WRITTEN_FILE)
    }

    fn inline(&self) -> PathBuf {
        self.runtime.join(INLINE_FILE)
    }

    #[cfg(unix)]
    fn wake_socket(&self) -> PathBuf {
        self.runtime.join(WAKE_SOCKET)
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
    /// When ET Open was last checked for its version.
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

/// Fetches the body at a URL; [`et_open`] makes the one for ET Open.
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
            Err(error) => Err(format!("cannot connect to {url}: {error}")),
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

/// What a check of ET Open found, before the state records it.
enum Fetched {
    Current,
    New {
        version: String,
        families: BTreeMap<String, u64>,
    },
}

/// Checks ET Open, with `fetch`, for the newest rules made for Suricata
/// `suricata`, as "8.0.8"; downloads and checks them when they are not the
/// version kept, then keeps the archive and unpacks it, to block what the
/// rules in place block. What the check found is recorded at `now`, a
/// failure with its reason.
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
    let blocking: Blocking = files::read_json(&places.written())?;
    let partial = places.kept.join(format!("{ARCHIVE}.tmp"));
    remove_if_present(&partial)?;
    let checked = fetch(&format!("{base}/{ARCHIVE}"))
        .and_then(|body| save(body, &partial))
        .and_then(|digest| match digest == sum {
            true => unpack(&partial, &places.rules_dir(), &blocking),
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
/// leaving out blank lines and commented-out rules, and having the rules
/// `blocking` names drop what they match, with mode 0644 so that Suricata's
/// account reads it; the active rules of each family.
fn unpack(
    archive: &Path,
    rules_dir: &Path,
    blocking: &Blocking,
) -> Result<BTreeMap<String, u64>, String> {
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
            return write_rules(entry, rules_dir, blocking);
        }
    }
    Err(format!("{} contains no {RULES_FILE}", archive.display()))
}

/// Unpacks the archive kept in CONFIG_DIR/ids into IDS_RUNTIME_DIR, to block
/// `blocking`, for the Suricata the entrypoint starts next; false when no
/// archive is kept yet.
pub fn unpack_kept(places: &Places, blocking: &Blocking) -> Result<bool, String> {
    let blocking = places.possible(blocking);
    files::write_private_json(&places.wanted(), &blocking)?;
    write_kept(places, &blocking)
}

/// Writes the rules file from the archive kept, when there is one, to block
/// `blocking`, and records that; whether there is one.
fn write_kept(places: &Places, blocking: &Blocking) -> Result<bool, String> {
    let kept = present(&places.archive())?;
    if kept {
        unpack(&places.archive(), &places.rules_dir(), blocking)?;
    }
    files::write_private_json(&places.written(), blocking)?;
    write_inline(places, blocking)?;
    Ok(kept)
}

/// Writes INLINE_FILE for rules that block `blocking`, or removes it when they
/// block nothing.
fn write_inline(places: &Places, blocking: &Blocking) -> Result<(), String> {
    match blocking.families.is_empty() {
        true => remove_if_present(&places.inline()),
        false => {
            let word = format!("{}\n", blocking.unchecked.key());
            files::write_private(&places.inline(), word.as_bytes())
        }
    }
}

/// Has `ocpanel ids-rules` write the rules to block `blocking`; false when it
/// was told so before.
pub fn block(places: &Places, blocking: &Blocking) -> Result<bool, String> {
    let blocking = places.possible(blocking);
    if files::read_json::<Blocking>(&places.wanted())? == blocking {
        return Ok(false);
    }
    files::write_private_json(&places.wanted(), &blocking)?;
    #[cfg(unix)]
    wake(&places.wake_socket())?;
    Ok(true)
}

/// What happens to a packet Suricata cannot check, while the rules it runs
/// with, or starts with next, block anything; none while they only alert.
fn blocks(places: &Places) -> Result<Option<Unchecked>, String> {
    let path = places.inline();
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    match Unchecked::parse(text.trim()) {
        Some(unchecked) => Ok(Some(unchecked)),
        None => Err(format!(
            "{}: {:?} is not pass, drop or drop_all",
            path.display(),
            text.trim()
        )),
    }
}

/// Wakes `ocpanel ids-rules`, which listens at `path`. While it does not
/// run there is nothing to wake, since it reads what is wanted as it starts.
#[cfg(unix)]
fn wake(path: &Path) -> Result<(), String> {
    let sent =
        std::os::unix::net::UnixDatagram::unbound().and_then(|socket| socket.send_to(b"", path));
    match sent {
        Ok(_bytes) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// What [`write_wanted`] did.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wrote {
    /// The rules file is as wanted already.
    Nothing,
    /// Other rules, which Suricata has to load.
    Rules,
    /// The first rules that block anything. Suricata has to start again, to
    /// take its packets from the queues.
    Blocking(Unchecked),
    /// Another choice for the packets Suricata cannot check, which has to
    /// start again with it.
    Unchecked(Unchecked),
    /// The first rules after them that only alert. Suricata has to start
    /// again, to read copies of the packets.
    Alerting,
}

/// Writes the rules file from the archive kept when what it shall block
/// changed since it was last written.
#[cfg(any(target_os = "linux", test))]
fn write_wanted(places: &Places) -> Result<Wrote, String> {
    let wanted: Blocking = files::read_json(&places.wanted())?;
    let written: Blocking = files::read_json(&places.written())?;
    if wanted == written {
        return Ok(Wrote::Nothing);
    }
    write_kept(places, &wanted)?;
    Ok(
        match (written.families.is_empty(), wanted.families.is_empty()) {
            (true, false) => Wrote::Blocking(wanted.unchecked),
            (false, true) => Wrote::Alerting,
            (false, false) if wanted.unchecked != written.unchecked => {
                Wrote::Unchecked(wanted.unchecked)
            }
            (true, true) | (false, false) => Wrote::Rules,
        },
    )
}

/// Writes the active rules `source` contains to the rules file in `dir`,
/// replacing it whole; the active rules of each family.
fn write_rules(
    source: impl Read,
    dir: &Path,
    blocking: &Blocking,
) -> Result<BTreeMap<String, u64>, String> {
    fs::create_dir_all(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    let partial = dir.join(format!("{RULES_FILE}.tmp"));
    remove_if_present(&partial)?;
    let written = copy_active(source, &partial, blocking);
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

/// Copies the active rules of `source` to the new file `path`, synced, those
/// `blocking` names as rules that drop what they match.
fn copy_active(
    source: impl Read,
    path: &Path,
    blocking: &Blocking,
) -> Result<BTreeMap<String, u64>, String> {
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
        let family = rule_family(rule);
        let dropped = family
            .as_deref()
            .and_then(|family| blocking.dropped(rule, family));
        let (action, rest) = match dropped {
            Some(rest) => ("drop ", rest),
            None => ("", rule),
        };
        writeln!(out, "{action}{rest}").map_err(|error| format!("{}: {error}", path.display()))?;
        if let Some(family) = family {
            *families.entry(family).or_insert(0) += 1;
        }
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
        let Some(family) = family_named(item) else {
            return Err(format!(
                "IDS_SKIP_FAMILIES: '{item}' is not a rule family, the first two words of its \
                 rules' messages, as ET INFO"
            ));
        };
        found.insert(family);
    }
    Ok(found)
}

/// The family `text` names, two words of letters, digits and underscores, in
/// capitals; none for any other text.
fn family_named(text: &str) -> Option<String> {
    let words = text.split_whitespace().count();
    let plain = text.split_whitespace().all(|word| {
        word.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    });
    (words == 2 && plain).then_some(text).and_then(family)
}

/// `families` as IDS_SKIP_FAMILIES keeps them: separated by commas.
pub fn families_text(families: &BTreeSet<String>) -> String {
    families
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(",")
}

/// What happens beside the alert when a rule of a family matches a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// Suricata drops the packet, and what its connection sends after it.
    Block,
    /// That, and the VPN session of the user who sent the packet ends.
    Disconnect,
    /// That, and the user who sent the packet is locked, which ends all their
    /// VPN sessions.
    Lock,
}

impl Action {
    pub const ALL: [Action; 3] = [Action::Block, Action::Disconnect, Action::Lock];

    /// The action's name in IDS_ACTIONS.
    pub fn key(self) -> &'static str {
        match self {
            Action::Block => "block",
            Action::Disconnect => "disconnect",
            Action::Lock => "lock",
        }
    }

    fn parse(key: &str) -> Option<Action> {
        Action::ALL
            .into_iter()
            .find(|action| action.key().eq_ignore_ascii_case(key))
    }
}

/// The families `text` lists with an action each, as
/// "ET MALWARE=block,ET EXPLOIT=lock".
pub fn actions(text: &str) -> Result<BTreeMap<String, Action>, String> {
    let mut found = BTreeMap::new();
    for item in text
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let named = item.split_once('=').and_then(|(family, action)| {
            Some((family_named(family)?, Action::parse(action.trim())?))
        });
        let Some((family, action)) = named else {
            return Err(format!(
                "IDS_ACTIONS: '{item}' is not a rule family with block, disconnect or lock, as \
                 ET MALWARE=block"
            ));
        };
        if let Some(other) = found.insert(family.clone(), action)
            && other != action
        {
            return Err(format!(
                "IDS_ACTIONS: {family} has both {} and {}",
                other.key(),
                action.key()
            ));
        }
    }
    Ok(found)
}

/// `actions` as IDS_ACTIONS keeps them.
pub fn actions_text(actions: &BTreeMap<String, Action>) -> String {
    actions
        .iter()
        .map(|(family, action)| format!("{family}={}", action.key()))
        .collect::<Vec<_>>()
        .join(",")
}

/// What happens to a packet that Suricata cannot check while its rules block:
/// more arrive than it can check, or it loads its rules, hangs or ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unchecked {
    /// It passes.
    #[default]
    Pass,
    /// It is dropped. One to or from this server passes all the same while
    /// Suricata does not run.
    Drop,
    /// It is dropped, to and from this server too.
    DropAll,
}

impl Unchecked {
    /// The choice's word in the file `inline`.
    pub fn key(self) -> &'static str {
        match self {
            Unchecked::Pass => "pass",
            Unchecked::Drop => "drop",
            Unchecked::DropAll => "drop_all",
        }
    }

    fn parse(key: &str) -> Option<Unchecked> {
        [Unchecked::Pass, Unchecked::Drop, Unchecked::DropAll]
            .into_iter()
            .find(|unchecked| unchecked.key() == key)
    }

    /// The choice that IDS_UNCHECKED and IDS_UNCHECKED_SERVER make together,
    /// as `get` reads them.
    fn read(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<Unchecked, String> {
        let others = drops(get, "IDS_UNCHECKED")?;
        let server = drops(get, "IDS_UNCHECKED_SERVER")?;
        Ok(match (others, server) {
            (false, _) => Unchecked::Pass,
            (true, false) => Unchecked::Drop,
            (true, true) => Unchecked::DropAll,
        })
    }

    /// Whether a packet that Suricata cannot check is dropped while it runs.
    pub fn drops(self) -> bool {
        self != Unchecked::Pass
    }

    /// Which VPN traffic passes while Suricata checks none, as the beginning
    /// of a sentence.
    pub fn passes(self) -> &'static str {
        match self {
            Unchecked::Pass => "VPN traffic passes unchecked",
            Unchecked::Drop => "Only VPN traffic to and from this server passes",
            Unchecked::DropAll => "No VPN traffic passes",
        }
    }

    /// The same of a time that is over.
    pub fn passed(self) -> &'static str {
        match self {
            Unchecked::Pass => "VPN traffic passed unchecked",
            Unchecked::Drop => "Only VPN traffic to and from this server passed",
            Unchecked::DropAll => "No VPN traffic passed",
        }
    }
}

/// Whether the setting `name`, as `get` reads it, is `drop` and not `pass`,
/// its default.
fn drops(get: &dyn Fn(&str) -> Result<Option<String>, String>, name: &str) -> Result<bool, String> {
    match setting(get, name)? {
        None => Ok(false),
        Some(text) if text.eq_ignore_ascii_case("pass") => Ok(false),
        Some(text) if text.eq_ignore_ascii_case("drop") => Ok(true),
        Some(text) => Err(format!("{name}: '{text}' is neither pass nor drop")),
    }
}

/// What the rules block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blocking {
    /// The families whose rules drop what they match.
    families: BTreeSet<String>,
    /// The muted signatures, whose rules only alert all the same.
    muted: BTreeSet<u64>,
    /// What happens to a packet Suricata cannot check; the default without
    /// a family, when none waits for it.
    unchecked: Unchecked,
}

impl Blocking {
    /// What `actions` has blocked, but for the signatures muted in `mutes`,
    /// with the choice for packets Suricata cannot check.
    pub fn of(actions: &BTreeMap<String, Action>, mutes: &Mutes, unchecked: Unchecked) -> Blocking {
        match actions.is_empty() {
            true => Blocking::default(),
            false => Blocking {
                families: actions.keys().cloned().collect(),
                muted: mutes.muted().keys().copied().collect(),
                unchecked,
            },
        }
    }

    /// What the rules block when the container starts: the families of the
    /// IDS_ACTIONS `get` reads, but for the signatures muted in the file at
    /// `mutes`, with its choice for packets Suricata cannot check.
    pub fn at_start(
        get: &dyn Fn(&str) -> Result<Option<String>, String>,
        mutes: &Path,
    ) -> Result<Blocking, String> {
        let actions = match setting(get, "IDS_ACTIONS")? {
            None => BTreeMap::new(),
            Some(text) => actions(&text)?,
        };
        Ok(Blocking::of(
            &actions,
            &Mutes::open(mutes)?,
            Unchecked::read(get)?,
        ))
    }

    /// What follows the action of `rule`, of the family `family`, when it has
    /// to drop what it matches; none when it stays as it is. A rule that
    /// raises no alert stays: it only marks a connection for other rules, so
    /// nobody would see what it dropped.
    fn dropped<'rule>(&self, rule: &'rule str, family: &str) -> Option<&'rule str> {
        if !self.families.contains(family) {
            return None;
        }
        let rest = rule.strip_prefix("alert ")?;
        let stays = options(rest).any(|(name, value)| match name {
            "noalert" => true,
            "flowbits" => value == "noalert",
            "sid" => self.muted.iter().any(|sid| sid.to_string() == value),
            _ => false,
        });
        (!stays).then_some(rest)
    }
}

/// The options between a rule's brackets, each its name and its value: "sid"
/// and "2100498" for `sid:2100498;`. One without a value has an empty one.
fn options(rule: &str) -> impl Iterator<Item = (&str, &str)> {
    let inside = match rule.split_once('(') {
        Some((_header, inside)) => inside,
        None => "",
    };
    let (mut quoted, mut escaped) = (false, false);
    inside
        .split(move |letter: char| {
            let ends = letter == ';' && !quoted && !escaped;
            quoted ^= letter == '"' && !escaped;
            escaped = letter == '\\' && !escaped;
            ends
        })
        .map(|option| match option.split_once(':') {
            Some((name, value)) => (name.trim(), value.trim()),
            None => (option.trim(), ""),
        })
}

/// What of IDS_ACTIONS a server cannot do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unmet {
    /// Block packets, nor disconnect or lock the users who sent them.
    Blocking,
    /// Disconnect or lock users.
    Users,
}

/// Which alerts go to the alert channels, how their repeats group, and what
/// happens beside the alert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filters {
    /// IDS_ALERT_PRIORITY: the least severe priority sent, 1 the most severe.
    pub priority: u8,
    /// IDS_SKIP_FAMILIES: the families kept off the channels.
    pub skip: BTreeSet<String>,
    /// IDS_GROUP_MINUTES: the minutes after an alert in which its repeats
    /// are counted into one message; 0 sends each alone.
    pub group_minutes: u64,
    /// IDS_ACTIONS: the families that do more than alert.
    pub actions: BTreeMap<String, Action>,
    /// IDS_UNCHECKED and IDS_UNCHECKED_SERVER: what happens to a packet
    /// Suricata cannot check while one of them blocks.
    pub unchecked: Unchecked,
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
        let actions = match setting(get, "IDS_ACTIONS")? {
            None => BTreeMap::new(),
            Some(text) => actions(&text)?,
        };
        Ok(Filters {
            priority,
            skip,
            group_minutes,
            actions,
            unchecked: Unchecked::read(get)?,
        })
    }

    /// Whether an alert of `priority` whose signature is `signature` goes to
    /// the alert channels. One whose packet Suricata dropped does whatever
    /// its priority.
    pub fn passes(&self, priority: u8, signature: &str, blocked: bool) -> bool {
        (blocked || priority <= self.priority)
            && family(signature).is_none_or(|family| !self.skip.contains(&family))
    }

    /// What happens beside an alert whose signature is `signature`; nothing
    /// when its family has no action.
    pub fn action(&self, signature: &str) -> Option<Action> {
        self.actions.get(&family(signature)?).copied()
    }

    /// Whether a family of IDS_ACTIONS disconnects or locks users.
    pub fn acts_on_users(&self) -> bool {
        self.actions
            .values()
            .any(|action| matches!(action, Action::Disconnect | Action::Lock))
    }

    /// What of the actions a server cannot do, from whether its firewall can
    /// have packets wait for Suricata's decision, `can_block`, and whether it
    /// checks where the tunnels' packets come from, `source_check`; none when
    /// it can do all.
    pub fn unmet(&self, can_block: bool, source_check: bool) -> Option<Unmet> {
        if !can_block && !self.actions.is_empty() {
            Some(Unmet::Blocking)
        } else if !source_check && self.acts_on_users() {
            Some(Unmet::Users)
        } else {
            None
        }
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
    #[serde(default)]
    timestamp: Option<String>,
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
    /// "blocked" when Suricata dropped the packet, else "allowed".
    #[serde(default)]
    action: Option<String>,
    signature_id: u64,
    signature: String,
    #[serde(default)]
    category: Option<String>,
    severity: u8,
}

/// An alert from Suricata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alerted {
    /// When the packet came, in Unix seconds; none when the record has no
    /// time.
    pub at: Option<u64>,
    pub what: What,
}

/// The alert an eve record from Suricata reports; none for a record that is
/// not an alert.
pub fn alert_event(record: &[u8]) -> Result<Option<Alerted>, String> {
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
    Ok(Some(Alerted {
        at: record.timestamp.as_deref().map(eve_time).transpose()?,
        what: What::IntrusionAlert {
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
            blocked: alert.action.as_deref() == Some("blocked"),
            acted: None,
            times: 1,
        },
    }))
}

/// The Unix seconds of an eve record's time: a date, a T, the time of day
/// with a fraction, and the offset from UTC as a sign and four digits.
fn eve_time(text: &str) -> Result<u64, String> {
    let odd = || format!("Suricata's alert has {text:?} as its time");
    let (date, rest) = text.split_once('T').ok_or_else(odd)?;
    let sign = rest.rfind(['+', '-']).ok_or_else(odd)?;
    let (clock, offset) = rest.split_at(sign);
    let two_digits = |of: &str, from: usize| -> Result<u64, String> {
        let digits = of.get(from..from + 2).ok_or_else(odd)?;
        match digits.bytes().all(|byte| byte.is_ascii_digit()) {
            true => digits
                .parse()
                .map_err(|error| format!("{}: {error}", odd())),
            false => Err(odd()),
        }
    };
    let seconds = two_digits(clock, 0)? * 3600 + two_digits(clock, 3)? * 60 + two_digits(clock, 6)?;
    let shift = two_digits(offset, 1)? * 3600 + two_digits(offset, 3)? * 60;
    let local = crate::clock::date_start(date)? + seconds;
    match offset.starts_with('-') {
        true => Ok(local + shift),
        false => local.checked_sub(shift).ok_or_else(odd),
    }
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
/// for an alert, or for the last of those a row counts.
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
        blocked,
        times,
        ..
    } = what
    else {
        return None;
    };
    let times = match times {
        1 => String::new(),
        times => format!(", {times} times"),
    };
    let category = match category {
        Some(category) => format!(" ({category})"),
        None => String::new(),
    };
    let outcome = match blocked {
        true => "blocked",
        false => "alert",
    };
    Some(format!(
        "{outcome}{times}, priority {priority}, signature {sid}: {signature}{category}; {protocol} {} -> {}",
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
    /// Notes `alert`, whose `repeats` are those that came with it, with
    /// windows of `window` seconds: it goes out now unless a window of its
    /// signature and source is open at its time, which counts it instead.
    /// With a window of 0, and with `always`, it goes out whatever window is
    /// open. What goes out gives its own number, so its window counts only
    /// what comes after it.
    pub fn note(&mut self, alert: Opened, window: u64, always: bool) -> Noted {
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
            if !always {
                open.repeats = open.repeats.saturating_add(alert.repeats + 1);
            }
            return Noted {
                closed: None,
                send: always,
            };
        }
        let closed = self.open.remove(&key).filter(|open| open.repeats > 0);
        let opened = Opened {
            repeats: 0,
            ..alert
        };
        self.open.insert(key, opened);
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
/// its length before it is read. None when none came within the socket's read
/// timeout.
#[cfg(target_os = "linux")]
pub fn receive(socket: &std::os::unix::net::UnixDatagram) -> Result<Option<Vec<u8>>, String> {
    use nix::errno::Errno;
    use nix::sys::socket::{MsgFlags, recv};
    use std::os::fd::AsRawFd;
    let fd = socket.as_raw_fd();
    let mut probe = [0u8; 1];
    let size = match recv(fd, &mut probe, MsgFlags::MSG_PEEK | MsgFlags::MSG_TRUNC) {
        Ok(size) => size,
        Err(Errno::EAGAIN) => return Ok(None),
        Err(error) => return Err(format!("the alert socket cannot be read: {error}")),
    };
    let mut datagram = vec![0u8; size];
    let read = recv(fd, &mut datagram, MsgFlags::empty())
        .map_err(|error| format!("the alert socket cannot be read: {error}"))?;
    datagram.truncate(read);
    Ok(Some(datagram))
}

/// Writes each alert Suricata sends to the socket in `places` to standard
/// output as a WARN line from ids, for the container log, until the socket
/// fails. A flood of alerts is counted, as on Live events.
#[cfg(target_os = "linux")]
pub fn log_alerts(places: &Places) -> Result<(), String> {
    use crate::console::{Level, stdout_line};
    let socket = bind(&places.socket())?;
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|error| format!("the alert socket takes no timeout: {error}"))?;
    let mut repeats = Repeats::default();
    let mut out = std::io::stdout().lock();
    loop {
        let datagram = receive(&socket)?;
        let now = crate::clock::now()?;
        let mut messages = Vec::new();
        let mut events = Vec::new();
        if let Some(datagram) = datagram {
            match alert_event(&datagram) {
                Ok(Some(alerted)) => events.push(Event {
                    time: now,
                    what: alerted.what,
                }),
                Ok(None) => {}
                Err(problem) => messages.push(problem),
            }
        }
        let rows = repeats.rows(events, now);
        messages.extend(rows.iter().filter_map(|row| log_line(&row.what)));
        for message in messages {
            writeln!(out, "{}", stdout_line(Level::Warn, "ids", &message))
                .and_then(|()| out.flush())
                .map_err(|error| format!("the container log cannot be written: {error}"))?;
        }
    }
}

/// The kernel's tables of the queues packets wait in for a program, and of
/// the groups packets are copied to for one. A queue or a group is listed
/// while a program reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tables {
    pub queues: PathBuf,
    pub copies: PathBuf,
}

impl Tables {
    /// Those of the network this process runs in.
    #[cfg(unix)]
    pub fn of_kernel() -> Tables {
        let dir = Path::new("/proc/net/netfilter");
        Tables {
            queues: dir.join("nfnetlink_queue"),
            copies: dir.join("nfnetlink_log"),
        }
    }
}

/// The first `COUNT` numbers of each line of the table at `path`; none while
/// the kernel has no such table, since no program uses what it lists.
fn numbers<const COUNT: usize>(path: &Path) -> Result<Vec<[u64; COUNT]>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    text.lines()
        .map(|line| {
            let mut found = [0; COUNT];
            let mut fields = line.split_whitespace();
            for number in &mut found {
                let field = fields
                    .next()
                    .ok_or_else(|| format!("{}: the line {line:?} is short", path.display()))?;
                *number = field
                    .parse()
                    .map_err(|error| format!("{}: the line {line:?}: {error}", path.display()))?;
            }
            Ok(found)
        })
        .collect()
}

/// What Suricata does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "suricata", rename_all = "snake_case", deny_unknown_fields)]
pub enum Checking {
    /// It checks the tunnels' packets. With `full`, more wait for it than it
    /// can check.
    Runs { full: bool },
    /// It loads its rules, and checks no packet until then.
    Starts,
    /// It ended by itself at `at`, in Unix seconds, with the exit status
    /// `status`, and has not checked a packet since.
    Stopped { at: u64, status: u64 },
    /// It cannot start on this plain host, for the reason [`problem`] has.
    Unable,
}

/// Suricata as a look finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Found {
    /// What it does.
    pub checking: Checking,
    /// While its rules block, each packet waits for it, and this happens to
    /// one it does not check. None while they only alert: it then reads
    /// copies, and every packet passes.
    pub blocking: Option<Unchecked>,
}

impl Found {
    /// What happens to a packet it does not check.
    pub fn unchecked(&self) -> Unchecked {
        self.blocking.unwrap_or(Unchecked::Pass)
    }
}

/// Suricata as it is now, from whether a program reads the packets the way
/// the rules in place need, and from what was recorded of its end and of a
/// problem at its start. Rules that only alert need copies, or the packets
/// themselves for a Suricata that reads no copies; rules that block need the
/// packets themselves.
pub fn look(places: &Places, tables: &Tables) -> Result<Found, String> {
    let blocking = blocks(places)?;
    let own: Vec<u64> = numbers::<3>(&tables.queues)?
        .into_iter()
        .filter(|[queue, _, _]| (FIRST_QUEUE..FIRST_QUEUE + MOST_QUEUES).contains(queue))
        .map(|[_, _, waiting]| waiting)
        .collect();
    let copies = blocking.is_none() && numbers::<1>(&tables.copies)?.contains(&[LOG_GROUP]);
    let read = copies || !own.is_empty();
    let full = own.iter().any(|waiting| *waiting >= QUEUE_ROOM);
    let checking = match (read, problem(places)?, ended(places)?) {
        (true, _, _) if starts_again(places, blocking)? => Checking::Starts,
        (true, _, _) => Checking::Runs { full },
        (false, Some(_why), _) => Checking::Unable,
        (false, None, Some((at, status))) => Checking::Stopped { at, status },
        (false, None, None) => Checking::Starts,
    };
    Ok(Found { checking, blocking })
}

/// The way a Suricata is started while its rules need `blocking`, as
/// STARTED_FILE has it.
fn started_for(blocking: Option<Unchecked>) -> &'static str {
    match blocking {
        Some(unchecked) => unchecked.key(),
        None => "alert",
    }
}

/// Whether the Suricata that still reads packets on this plain host was
/// started another way than its rules need with `blocking`, so that it starts
/// again in a moment. The image keeps no record of it.
fn starts_again(places: &Places, blocking: Option<Unchecked>) -> Result<bool, String> {
    let path = places.runtime.join(STARTED_FILE);
    match fs::read_to_string(&path) {
        Ok(text) => Ok(text.trim() != started_for(blocking)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Why Suricata cannot start on this plain host; none when nothing keeps it
/// from starting, and in the image.
pub fn problem(places: &Places) -> Result<Option<String>, String> {
    let path = places.runtime.join(PROBLEM_FILE);
    match fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text.trim().to_owned())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// When Suricata last ended by itself, in Unix seconds, and its exit status;
/// none when it has not since the server started, or since it was last started
/// again for another way of getting its packets.
pub fn ended(places: &Places) -> Result<Option<(u64, u64)>, String> {
    let path = places.runtime.join(ENDED_FILE);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let mut fields = text.split_whitespace().map(str::parse::<u64>);
    match (fields.next(), fields.next(), fields.next()) {
        (Some(Ok(at)), Some(Ok(status)), None) => Ok(Some((at, status))),
        _ => Err(format!(
            "{}: {:?} is not a time and an exit status",
            path.display(),
            text.trim()
        )),
    }
}

/// What became of Suricata since the last look, for the admins to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// It ended at `at` with the exit status `status` and does not check
    /// packets.
    Stopped { at: u64, status: u64 },
    /// It did, and checks packets again already.
    Restarted { at: u64, status: u64 },
    /// It checks packets again after a stop.
    Runs,
}

/// Suricata as the helper last found it, so that each stop is told once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Watch {
    /// What the last look found; none before the first.
    last: Option<Found>,
    /// When it last ended by itself, as the last look found.
    ended: Option<u64>,
    /// Whether the admins know of a stop it has not come back from.
    down: bool,
}

impl Watch {
    /// What the last look found; none before the first.
    pub fn last(&self) -> Option<Found> {
        self.last
    }

    /// Notes what a look found and the last end the entrypoint recorded; what
    /// of it the admins do not know yet. An end from before the first look is
    /// news only when Suricata has not come back.
    pub fn note(&mut self, found: Found, ended: Option<(u64, u64)>) -> Option<Change> {
        let runs = matches!(found.checking, Checking::Runs { .. });
        let first = self.last.replace(found).is_none();
        let fresh = ended.filter(|(at, _status)| self.ended != Some(*at) && !(first && runs));
        self.ended = ended.map(|(at, _status)| at);
        let was_down = self.down;
        self.down = !runs && (was_down || fresh.is_some());
        match (fresh, runs) {
            (Some((at, status)), true) if !was_down => Some(Change::Restarted { at, status }),
            (Some((at, status)), false) if !was_down => Some(Change::Stopped { at, status }),
            (_, true) if was_down => Some(Change::Runs),
            (_, _) => None,
        }
    }
}

/// Has Suricata load its rules again; false when it is not running. One that
/// is still starting loads them as soon as it has started.
#[cfg(target_os = "linux")]
fn reload(places: &Places) -> Result<bool, String> {
    signal(places, nix::sys::signal::Signal::SIGUSR2)
}

/// Ends Suricata, which the entrypoint then starts again; false when it is
/// not running.
#[cfg(target_os = "linux")]
fn restart(places: &Places) -> Result<bool, String> {
    signal(places, nix::sys::signal::Signal::SIGTERM)
}

/// Sends `signal` to the process that what runs Suricata recorded, when it is
/// Suricata; false when Suricata is not running.
#[cfg(target_os = "linux")]
fn signal(places: &Places, signal: nix::sys::signal::Signal) -> Result<bool, String> {
    let Some((pid, name)) = recorded(places)? else {
        return Ok(false);
    };
    if !is_suricata(&name) {
        return Err(format!("process {pid} is {name}, not Suricata"));
    }
    nix::sys::signal::kill(pid, signal)
        .map_err(|error| format!("Suricata, process {pid}, could not be signaled: {error}"))?;
    Ok(true)
}

/// The process that what runs Suricata recorded, with its name; none when
/// there is no such process any more.
#[cfg(target_os = "linux")]
fn recorded(places: &Places) -> Result<Option<(nix::unistd::Pid, String)>, String> {
    let path = places.runtime.join(PID_FILE);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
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
        Ok(name) => Ok(Some((
            nix::unistd::Pid::from_raw(pid),
            name.trim().to_owned(),
        ))),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", comm.display())),
    }
}

/// Whether a process named `name` in /proc is Suricata: its main thread
/// names itself Suricata-Main once it starts.
fn is_suricata(name: &str) -> bool {
    name == "Suricata-Main" || name == "suricata"
}

/// Keeps the rules current for Suricata `suricata`: checks ET Open now, then
/// every day, or every hour after a failure, and has Suricata load each new
/// version; and writes them again when what they shall block changes. What
/// each check and change did goes to the container log.
#[cfg(target_os = "linux")]
pub fn keep_current(places: &Places, suricata: &str) -> Result<(), String> {
    use std::time::Instant;
    let fetch = et_open();
    let woken = listen_for_wakes(&places.wake_socket())?;
    let mut due = Instant::now();
    loop {
        let left = due.saturating_duration_since(Instant::now());
        if left.is_zero() {
            due = Instant::now() + check_for_rules(places, &fetch, suricata)?;
        }
        follow_wanted(places);
        wait_for_wake(&woken, due.saturating_duration_since(Instant::now()))?;
    }
}

/// Checks ET Open and has Suricata load a new version; how long to wait
/// before the next check.
#[cfg(target_os = "linux")]
fn check_for_rules(places: &Places, fetch: Fetch, suricata: &str) -> Result<Duration, String> {
    Ok(
        match update(places, fetch, suricata, crate::clock::now()?) {
            Ok(Updated::New { version, rules }) => {
                crate::console::log_note!(
                    "ids",
                    "ET Open {version} downloaded and checked: {} rules{}",
                    crate::units::count(rules),
                    loads(reload(places))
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
        },
    )
}

/// How the note on new rules ends, by what telling Suricata of them gave.
#[cfg(target_os = "linux")]
fn loads(told: Result<bool, String>) -> String {
    match told {
        Ok(true) => "; Suricata loads them now".to_owned(),
        Ok(false) => "; Suricata loads them when it starts".to_owned(),
        Err(problem) => format!("; Suricata could not be told to load them: {problem}"),
    }
}

/// Writes the rules again when what they shall block changed, and has
/// Suricata load them, or start again when it has to get its packets the
/// other way from then on.
#[cfg(target_os = "linux")]
fn follow_wanted(places: &Places) {
    let wrote = match write_wanted(places) {
        Ok(wrote) => wrote,
        Err(problem) => {
            crate::console::log_warn!(
                "ids",
                "what the rules block could not be changed: {problem}"
            );
            return;
        }
    };
    let (change, unchecked) = match wrote {
        Wrote::Nothing => return,
        Wrote::Rules => {
            crate::console::log_note!(
                "ids",
                "what the rules block changed{}",
                loads(reload(places))
            );
            return;
        }
        Wrote::Blocking(unchecked) => (
            "the rules of the chosen families now block what they match",
            unchecked,
        ),
        Wrote::Unchecked(unchecked) => (
            match unchecked.drops() {
                true => "packets that Suricata cannot check are now dropped",
                false => "packets that Suricata cannot check now pass",
            },
            unchecked,
        ),
        Wrote::Alerting => ("the rules only alert again", Unchecked::Pass),
    };
    match restart(places) {
        Ok(_running) => crate::console::log_note!(
            "ids",
            "{change}; Suricata starts again for that. {} until it has loaded its rules",
            unchecked.passes()
        ),
        Err(problem) => crate::console::log_warn!(
            "ids",
            "{change}, but Suricata could not be started again for that: {problem}"
        ),
    }
}

/// The socket at `path` on which [`block`] wakes this process, replacing one
/// a run before left. Only root can send to it.
#[cfg(target_os = "linux")]
fn listen_for_wakes(path: &Path) -> Result<std::os::unix::net::UnixDatagram, String> {
    use std::os::unix::fs::PermissionsExt;
    remove_if_present(path)?;
    let socket = std::os::unix::net::UnixDatagram::bind(path)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(socket)
}

/// Waits on `socket` for a wake-up, `longest` at most.
#[cfg(target_os = "linux")]
fn wait_for_wake(
    socket: &std::os::unix::net::UnixDatagram,
    longest: Duration,
) -> Result<(), String> {
    let failed = |error: std::io::Error| format!("the wake-up socket cannot be read: {error}");
    // A wait of nothing would be one without an end.
    socket
        .set_read_timeout(Some(longest.max(Duration::from_millis(1))))
        .map_err(failed)?;
    match socket.recv(&mut [0u8; 1]) {
        Ok(_bytes) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(failed(error)),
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

    /// Rules of two families: one a mute names, two that raise no alert, one
    /// whose texts look like options, and one that is no alert rule.
    const MORE_RULES: &str = "\
alert tcp any any -> any any (msg:\"ET MALWARE Checkin\"; sid:1; rev:1;)
alert tcp any any -> any any (msg:\"ET MALWARE Muted\"; sid:2; rev:1;)
alert tcp any any -> any any (msg:\"ET MALWARE Marks\"; flowbits:set,ET.seen; flowbits:noalert; sid:3; rev:1;)
alert tcp any any -> any any (msg:\"ET MALWARE Silent\"; noalert; sid:4; rev:1;)
alert tcp any any -> any any (msg:\"ET MALWARE Says \\\"a\\; noalert\\;\"; content:\"; sid:2;\"; sid:5; rev:1;)
alert tcp any any -> any any (msg:\"ET INFO Other\"; sid:6; rev:1;)
pass tcp any any -> any any (msg:\"ET MALWARE Passed\"; sid:7; rev:1;)
";

    /// The places under `dir`, with the directory the entrypoint makes.
    fn places(dir: &TestDir) -> Places {
        let places = Places {
            kept: dir.path().join("config").join("ids"),
            runtime: dir.path().join("run").join("suricata"),
            can_block: true,
        };
        fs::create_dir_all(&places.runtime).unwrap();
        places
    }

    fn blocking(families: &[&str], muted: &[u64]) -> Blocking {
        Blocking {
            families: families.iter().map(|family| (*family).to_owned()).collect(),
            muted: muted.iter().copied().collect(),
            unchecked: Unchecked::Pass,
        }
    }

    /// Serves `bodies` by URL and counts the requests.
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
                group_minutes: 10,
                actions: BTreeMap::new(),
                unchecked: Unchecked::Pass
            }
        );
        let id_check = "GPL ATTACK_RESPONSE id check returned root";
        assert!(defaults.passes(1, "ET MALWARE Something", false));
        assert!(!defaults.passes(2, id_check, false));
        assert!(defaults.passes(2, id_check, true));
        assert_eq!(defaults.action(id_check), None);
        let set = |name: &str| -> Result<Option<String>, String> {
            Ok(match name {
                "IDS_ALERT_PRIORITY" => Some(" 2 ".to_owned()),
                "IDS_SKIP_FAMILIES" => Some("et info".to_owned()),
                "IDS_GROUP_MINUTES" => Some("0".to_owned()),
                "IDS_ACTIONS" => Some("gpl attack_response=lock".to_owned()),
                "IDS_UNCHECKED" => Some(" Drop ".to_owned()),
                _ => None,
            })
        };
        let filters = Filters::read(&set).unwrap();
        assert!(filters.passes(2, id_check, false));
        assert!(!filters.passes(3, id_check, false));
        assert!(!filters.passes(1, "ET INFO Observed DNS Query", false));
        assert!(!filters.passes(1, "ET INFO Observed DNS Query", true));
        assert!(filters.passes(1, "Lonely", false));
        assert_eq!(filters.window(), 0);
        assert_eq!(filters.action(id_check), Some(Action::Lock));
        assert_eq!(filters.action("ET INFO Observed DNS Query"), None);
        assert_eq!(filters.action("Lonely"), None);
        assert_eq!(filters.unchecked, Unchecked::Drop);
        for (setting, value, problem) in [
            ("IDS_ALERT_PRIORITY", "5", "not from 1 to 4"),
            ("IDS_UNCHECKED", "wait", "'wait' is neither pass nor drop"),
            (
                "IDS_UNCHECKED_SERVER",
                "drop_all",
                "IDS_UNCHECKED_SERVER: 'drop_all' is neither pass nor drop",
            ),
        ] {
            let bad = |name: &str| -> Result<Option<String>, String> {
                Ok((name == setting).then(|| value.to_owned()))
            };
            let error = Filters::read(&bad).unwrap_err();
            assert!(error.contains(problem), "{error}");
        }
    }

    #[test]
    fn this_servers_own_traffic_stops_only_where_unchecked_packets_are_dropped() {
        for (others, server, unchecked, passes, passed) in [
            (
                "",
                "",
                Unchecked::Pass,
                "VPN traffic passes unchecked",
                "VPN traffic passed unchecked",
            ),
            (
                "pass",
                "drop",
                Unchecked::Pass,
                "VPN traffic passes unchecked",
                "VPN traffic passed unchecked",
            ),
            (
                "drop",
                "",
                Unchecked::Drop,
                "Only VPN traffic to and from this server passes",
                "Only VPN traffic to and from this server passed",
            ),
            (
                "Drop",
                "pass",
                Unchecked::Drop,
                "Only VPN traffic to and from this server passes",
                "Only VPN traffic to and from this server passed",
            ),
            (
                "drop",
                " DROP ",
                Unchecked::DropAll,
                "No VPN traffic passes",
                "No VPN traffic passed",
            ),
        ] {
            let read = Unchecked::read(&|name| {
                Ok(match name {
                    "IDS_UNCHECKED" => Some(others.to_owned()),
                    "IDS_UNCHECKED_SERVER" => Some(server.to_owned()),
                    _ => None,
                })
            })
            .unwrap();
            assert_eq!(read, unchecked, "{others:?}, {server:?}");
            assert_eq!(read.drops(), unchecked != Unchecked::Pass);
            assert_eq!((read.passes(), read.passed()), (passes, passed));
        }
    }

    #[test]
    fn a_family_has_one_action_of_three() {
        let read = actions(" et malware=Block, ET EXPLOIT = lock,,ET SCAN=disconnect,").unwrap();
        assert_eq!(
            actions_text(&read),
            "ET EXPLOIT=lock,ET MALWARE=block,ET SCAN=disconnect"
        );
        assert_eq!(actions(&actions_text(&read)).unwrap(), read);
        assert_eq!(actions("").unwrap(), BTreeMap::new());
        assert_eq!(actions("ET SCAN=block,et scan=block").unwrap().len(), 1);
        for bad in [
            "ET MALWARE",
            "ET=block",
            "ET MALWARE=drop",
            "ET MALWARE=",
            "ET MALWARE extra=block",
        ] {
            let error = actions(bad).unwrap_err();
            assert!(
                error.contains("is not a rule family with block, disconnect or lock"),
                "{bad}: {error}"
            );
        }
        assert_eq!(
            actions("ET SCAN=block,ET SCAN=lock").unwrap_err(),
            "IDS_ACTIONS: ET SCAN has both block and lock"
        );
    }

    #[test]
    fn a_server_cannot_do_what_its_firewall_gives_no_ground_for() {
        for (actions, can_block, source_check, unmet) in [
            ("", false, false, None),
            ("ET SCAN=block", true, false, None),
            ("ET SCAN=block", false, true, Some(Unmet::Blocking)),
            ("ET SCAN=lock", true, true, None),
            ("ET SCAN=lock", true, false, Some(Unmet::Users)),
            ("ET SCAN=disconnect", false, false, Some(Unmet::Blocking)),
        ] {
            let filters =
                Filters::read(&|name| Ok((name == "IDS_ACTIONS").then(|| actions.to_owned())))
                    .unwrap();
            assert_eq!(
                filters.unmet(can_block, source_check),
                unmet,
                "{actions}, {can_block}, {source_check}"
            );
        }
    }

    #[test]
    fn at_the_containers_start_the_rules_block_the_chosen_families_but_not_the_muted() {
        let dir = TestDir::new();
        let path = dir.path().join(MUTES_FILE);
        let set = |name: &str| -> Result<Option<String>, String> {
            Ok((name == "IDS_ACTIONS").then(|| "ET SCAN=lock,ET MALWARE=block".to_owned()))
        };
        assert_eq!(
            Blocking::at_start(&set, &path).unwrap(),
            blocking(&["ET MALWARE", "ET SCAN"], &[])
        );
        let muted = Muted {
            signature: "ET SCAN Nmap".to_owned(),
            by: "alex".to_owned(),
            at: 1_000,
        };
        Mutes::open(&path).unwrap().mute(7, muted).unwrap();
        assert_eq!(
            Blocking::at_start(&set, &path).unwrap(),
            blocking(&["ET MALWARE", "ET SCAN"], &[7])
        );
        let drops = |name: &str| -> Result<Option<String>, String> {
            match name {
                "IDS_UNCHECKED" => Ok(Some("drop".to_owned())),
                _ => set(name),
            }
        };
        assert_eq!(
            Blocking::at_start(&drops, &path).unwrap(),
            Blocking {
                unchecked: Unchecked::Drop,
                ..blocking(&["ET MALWARE", "ET SCAN"], &[7])
            }
        );
        // Without a family no packet waits for Suricata.
        let only = |name: &str| -> Result<Option<String>, String> {
            Ok((name == "IDS_UNCHECKED").then(|| "drop".to_owned()))
        };
        assert_eq!(
            Blocking::at_start(&only, &path).unwrap(),
            Blocking::default()
        );
    }

    #[test]
    fn an_eve_alert_becomes_an_intrusion_event() {
        let record = br#"{"timestamp":"2026-12-01T19:36:39.895841+0000","flow_id":2157069544330250,"event_type":"alert","src_ip":"203.0.113.5","src_port":80,"dest_ip":"192.168.255.2","dest_port":59242,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","alert":{"action":"allowed","gid":1,"signature_id":2100498,"rev":7,"signature":"GPL ATTACK_RESPONSE id check returned root","category":"Potentially Bad Traffic","severity":2},"direction":"to_client"}"#;
        let Alerted { at, what } = alert_event(record).unwrap().unwrap();
        assert_eq!(at, Some(1_796_153_799));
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
                blocked: false,
                acted: None,
                times: 1,
            }
        );
        assert_eq!(
            log_line(&what).unwrap(),
            "alert, priority 2, signature 2100498: GPL ATTACK_RESPONSE id check returned \
             root (Potentially Bad Traffic); TCP 203.0.113.5:80 -> 192.168.255.2:59242"
        );
        let dropped = String::from_utf8_lossy(record).replace("\"allowed\"", "\"blocked\"");
        let mut dropped = alert_event(dropped.as_bytes()).unwrap().unwrap().what;
        let starts = |what: &What, with: &str| log_line(what).unwrap().starts_with(with);
        assert!(starts(&dropped, "blocked, priority 2, signature 2100498: "));
        dropped.repeated(949);
        assert!(starts(&dropped, "blocked, 950 times, priority 2, "));
        let stats = br#"{"event_type":"stats","stats":{}}"#;
        assert_eq!(alert_event(stats).unwrap(), None);
        assert!(
            alert_event(b"not json")
                .unwrap_err()
                .contains("not eve JSON")
        );
        let v6 = br#"{"event_type":"alert","src_ip":"2001:0db8::0005","dest_ip":"fd00::2","proto":"IPv6-ICMP","alert":{"signature_id":1,"signature":"ET SCAN Ping","category":"","severity":3}}"#;
        let Alerted { at, what } = alert_event(v6).unwrap().unwrap();
        let What::IntrusionAlert { from, category, .. } = what else {
            panic!("not an intrusion alert");
        };
        assert_eq!(at, None);
        assert_eq!(from, "2001:db8::5");
        assert_eq!(category, None);
        assert_eq!(endpoint("2001:db8::5", Some(443)), "[2001:db8::5]:443");
        assert_eq!(endpoint("2001:db8::5", None), "2001:db8::5");
    }

    #[test]
    fn a_records_time_is_read_with_its_offset_from_utc() {
        let noon = eve_time("2026-12-01T12:00:05.000001+0000").unwrap();
        assert_eq!(
            noon,
            crate::clock::date_start("2026-12-01").unwrap() + 12 * 3600 + 5
        );
        assert_eq!(eve_time("2026-12-01T07:00:05.5-0500").unwrap(), noon);
        assert_eq!(eve_time("2026-12-01T17:30:05.5+0530").unwrap(), noon);
        for odd in [
            "",
            "2026-12-01",
            "2026-12-01T12:00:05.000001",
            "2026-12-01T12:0+0000",
            "2026-12-01T12:0x:05+0000",
            "2026-12-01T12:00:05+00",
            "first of DecemberT12:00:05+0000",
        ] {
            assert!(eve_time(odd).is_err(), "{odd}");
        }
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
        let first = groups.note(opened(1, "203.0.113.5", 1_000), 600, false);
        assert_eq!(
            first,
            Noted {
                closed: None,
                send: true
            }
        );
        for at in [1_010, 1_200, 1_599] {
            assert!(!groups.note(opened(1, "203.0.113.5", at), 600, false).send);
        }
        assert!(groups.note(opened(1, "203.0.113.5", 1_598), 600, true).send);
        assert!(
            groups
                .note(opened(1, "198.51.100.7", 1_100), 600, false)
                .send
        );
        assert!(groups.note(opened(2, "203.0.113.5", 1_100), 600, true).send);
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
        assert!(
            groups
                .note(opened(1, "203.0.113.5", 1_000), 600, false)
                .send
        );
        assert!(
            !groups
                .note(opened(1, "203.0.113.5", 1_300), 600, false)
                .send
        );
        let later = groups.note(opened(1, "203.0.113.5", 1_700), 600, false);
        assert!(later.send);
        assert_eq!(later.closed.map(|closed| closed.repeats), Some(1));
        let quiet = groups.note(opened(1, "203.0.113.5", 2_400), 600, false);
        assert_eq!(quiet.closed, None);
    }

    #[test]
    fn a_counted_alert_adds_its_number_to_the_window() {
        let mut groups = Groups::default();
        let counted = |at, repeats| Opened {
            repeats,
            ..opened(1, "203.0.113.5", at)
        };
        assert!(groups.note(counted(1_000, 99), 600, false).send);
        assert!(!groups.note(counted(1_010, 899), 600, false).send);
        assert!(!groups.note(counted(1_020, 0), 600, false).send);
        assert!(groups.note(counted(1_030, 0), 600, true).send);
        assert_eq!(groups.close(1_600, 600)[0].repeats, 901);
    }

    #[test]
    fn a_window_of_zero_sends_every_alert() {
        let mut groups = Groups::default();
        for at in [1_000, 1_000, 1_001] {
            assert!(groups.note(opened(1, "203.0.113.5", at), 0, false).send);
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
        let families = unpack(&path, &rules_dir, &Blocking::default()).unwrap();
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
            unpack(&path, &rules_dir, &Blocking::default())
                .unwrap_err()
                .contains("contains no emerging-all.rules")
        );
    }

    #[test]
    fn the_rules_of_a_blocked_family_drop_unless_they_are_muted_or_raise_no_alert() {
        let dir = TestDir::new();
        let path = dir.path().join(ARCHIVE);
        fs::write(&path, archive(RULES_FILE, MORE_RULES)).unwrap();
        let rules_dir = dir.path().join("rules");
        let families = unpack(&path, &rules_dir, &blocking(&["ET MALWARE"], &[2])).unwrap();
        assert_eq!(families.get("ET MALWARE"), Some(&6));
        let written = fs::read_to_string(rules_dir.join(RULES_FILE)).unwrap();
        let actions: Vec<Option<&str>> = written
            .lines()
            .map(|line| line.split_whitespace().next())
            .collect();
        assert_eq!(
            actions,
            ["drop", "alert", "alert", "alert", "drop", "alert", "pass"].map(Some)
        );
        assert_eq!(written.replace("drop ", "alert "), MORE_RULES);
    }

    #[test]
    fn what_shall_be_blocked_is_written_once_and_a_new_version_blocks_the_same() {
        let dir = TestDir::new();
        let places = places(&dir);
        fs::create_dir_all(&places.kept).unwrap();
        fs::write(places.archive(), archive(RULES_FILE, MORE_RULES)).unwrap();
        let drops = || {
            fs::read_to_string(places.rules_dir().join(RULES_FILE))
                .unwrap()
                .lines()
                .filter(|line| line.starts_with("drop "))
                .count()
        };
        let none = Blocking::default();
        assert!(unpack_kept(&places, &none).unwrap());
        assert!(!block(&places, &none).unwrap());
        assert_eq!(write_wanted(&places).unwrap(), Wrote::Nothing);

        let malware = blocking(&["ET MALWARE"], &[]);
        assert!(block(&places, &malware).unwrap());
        assert!(!block(&places, &malware).unwrap());
        assert_eq!(blocks(&places).unwrap(), None);
        assert_eq!(drops(), 0);
        assert_eq!(
            write_wanted(&places).unwrap(),
            Wrote::Blocking(Unchecked::Pass)
        );
        assert_eq!(blocks(&places).unwrap(), Some(Unchecked::Pass));
        assert_eq!(drops(), 3);
        assert_eq!(write_wanted(&places).unwrap(), Wrote::Nothing);

        for unchecked in [Unchecked::Drop, Unchecked::DropAll, Unchecked::Pass] {
            let other = Blocking {
                unchecked,
                ..malware.clone()
            };
            assert!(block(&places, &other).unwrap());
            assert_eq!(write_wanted(&places).unwrap(), Wrote::Unchecked(unchecked));
            // The entrypoint reads the word with the line's end.
            let word = fs::read_to_string(places.inline()).unwrap();
            assert_eq!(word, format!("{}\n", unchecked.key()));
            assert_eq!(blocks(&places).unwrap(), Some(unchecked));
            assert_eq!(write_wanted(&places).unwrap(), Wrote::Nothing);
        }

        assert!(block(&places, &blocking(&["ET MALWARE"], &[1])).unwrap());
        assert_eq!(write_wanted(&places).unwrap(), Wrote::Rules);
        assert_eq!(drops(), 2);

        let more = format!(
            "{MORE_RULES}alert tcp any any -> any any (msg:\"ET MALWARE New\"; sid:8; rev:1;)\n"
        );
        let server = Server::new("11346", archive(RULES_FILE, &more), None);
        update(&places, &|url: &str| server.fetch(url), "8.0.8", 1_000).unwrap();
        assert_eq!(drops(), 3);
        assert_eq!(write_wanted(&places).unwrap(), Wrote::Nothing);

        assert!(block(&places, &none).unwrap());
        assert_eq!(write_wanted(&places).unwrap(), Wrote::Alerting);
        assert_eq!(blocks(&places).unwrap(), None);
        assert_eq!(drops(), 0);

        assert!(unpack_kept(&places, &malware).unwrap());
        assert_eq!(blocks(&places).unwrap(), Some(Unchecked::Pass));
        assert_eq!(drops(), 4);
        assert_eq!(write_wanted(&places).unwrap(), Wrote::Nothing);

        // On a kernel without packet queues nothing waits for a decision, so
        // no rule may count on one.
        let places = Places {
            can_block: false,
            ..places.clone()
        };
        let dropping = Blocking {
            unchecked: Unchecked::Drop,
            ..malware
        };
        assert!(unpack_kept(&places, &dropping).unwrap());
        assert_eq!(blocks(&places).unwrap(), None);
        assert_eq!(drops(), 0);
        assert!(!block(&places, &dropping).unwrap());
        assert_eq!(write_wanted(&places).unwrap(), Wrote::Nothing);
    }

    #[test]
    fn a_look_finds_whether_suricata_reads_the_packets_as_its_rules_need() {
        let dir = TestDir::new();
        let places = places(&dir);
        let tables = Tables {
            queues: dir.path().join("queues"),
            copies: dir.path().join("copies"),
        };
        let looked = || {
            let found = look(&places, &tables).unwrap();
            (found.checking, found.blocking)
        };
        assert_eq!(looked(), (Checking::Starts, None));
        let firewall_log = "    7    321     0 2 65535      0  1\n";
        fs::write(&tables.copies, firewall_log).unwrap();
        assert_eq!(looked(), (Checking::Starts, None));
        let both = format!("{firewall_log}    8    322     0 2 65535    100  1\n");
        fs::write(&tables.copies, both).unwrap();
        let runs = |full| Checking::Runs { full };
        assert_eq!(looked(), (runs(false), None));
        let unchecked = || look(&places, &tables).unwrap().unchecked();
        assert_eq!(unchecked(), Unchecked::Pass);

        for choice in [Unchecked::DropAll, Unchecked::Drop, Unchecked::Pass] {
            fs::write(places.inline(), format!("{}\n", choice.key())).unwrap();
            assert_eq!(looked(), (Checking::Starts, Some(choice)));
            assert_eq!(unchecked(), choice);
        }
        let passes = Some(Unchecked::Pass);
        let names = "   53    400     0 2 65535     0     0       12  1\n";
        fs::write(&tables.queues, names).unwrap();
        assert_eq!(looked(), (Checking::Starts, passes));
        let quiet = format!("{names}  800    500     3 2 65535     0     0     9000  1\n");
        fs::write(&tables.queues, &quiet).unwrap();
        assert_eq!(looked(), (runs(false), passes));
        let busy = format!("{quiet}  823    501  4096 2 65535     0     0     9000  1\n");
        fs::write(&tables.queues, busy).unwrap();
        assert_eq!(looked(), (runs(true), passes));

        let record = places.runtime.join(ENDED_FILE);
        fs::write(&record, "1234567890 139\n").unwrap();
        assert_eq!(looked(), (runs(true), passes));
        fs::write(&tables.queues, names).unwrap();
        let stopped = Checking::Stopped {
            at: 1_234_567_890,
            status: 139,
        };
        assert_eq!(looked(), (stopped, passes));
        fs::write(&record, "yesterday\n").unwrap();
        assert!(
            look(&places, &tables)
                .unwrap_err()
                .contains("is not a time and an exit status")
        );
        fs::write(&tables.queues, "800 500\n").unwrap();
        assert!(look(&places, &tables).unwrap_err().contains("is short"));
        fs::write(&tables.queues, "800 500 many\n").unwrap();
        assert!(look(&places, &tables).is_err());
        fs::write(places.inline(), "").unwrap();
        let error = look(&places, &tables).unwrap_err();
        assert!(error.contains("is not pass, drop or drop_all"), "{error}");
    }

    #[test]
    fn on_a_plain_host_suricata_may_alert_from_the_queues_and_says_why_it_cannot_start() {
        let dir = TestDir::new();
        let places = places(&dir);
        let tables = Tables {
            queues: dir.path().join("queues"),
            copies: dir.path().join("copies"),
        };
        let checking = || look(&places, &tables).unwrap().checking;
        fs::write(
            &tables.queues,
            "  800    500     3 2 65535     0     0     9000  1\n",
        )
        .unwrap();
        assert_eq!(checking(), Checking::Runs { full: false });

        // It reads the queues also for rules that only alert, so the queues
        // alone do not show whether it was started for rules that block.
        let started = |blocking| {
            let record = places.runtime.join(STARTED_FILE);
            fs::write(record, format!("{}\n", started_for(blocking))).unwrap();
        };
        started(None);
        assert_eq!(checking(), Checking::Runs { full: false });
        for choice in [Unchecked::Pass, Unchecked::Drop, Unchecked::DropAll] {
            fs::write(places.inline(), format!("{}\n", choice.key())).unwrap();
            assert_eq!(checking(), Checking::Starts);
            started(Some(choice));
            assert_eq!(checking(), Checking::Runs { full: false });
        }
        fs::remove_file(places.inline()).unwrap();
        assert_eq!(checking(), Checking::Starts);
        started(None);
        assert_eq!(checking(), Checking::Runs { full: false });

        fs::remove_file(&tables.queues).unwrap();
        assert_eq!(problem(&places).unwrap(), None);
        fs::write(places.runtime.join(ENDED_FILE), "1234567890 1\n").unwrap();
        fs::write(
            places.runtime.join(PROBLEM_FILE),
            "Suricata is not installed\n",
        )
        .unwrap();
        assert_eq!(checking(), Checking::Unable);
        assert_eq!(
            problem(&places).unwrap().as_deref(),
            Some("Suricata is not installed")
        );
    }

    #[test]
    fn each_stop_of_suricata_is_told_once_and_so_is_its_return() {
        let found = |checking| Found {
            checking,
            blocking: Some(Unchecked::Pass),
        };
        let runs = found(Checking::Runs { full: false });
        let starts = found(Checking::Starts);
        let stopped = |at| found(Checking::Stopped { at, status: 139 });
        let mut watch = Watch::default();
        assert_eq!(watch.note(starts, None), None);
        assert_eq!(watch.note(runs, None), None);
        assert_eq!(
            watch.note(stopped(10), Some((10, 139))),
            Some(Change::Stopped {
                at: 10,
                status: 139
            })
        );
        assert_eq!(watch.note(stopped(10), Some((10, 139))), None);
        assert_eq!(watch.note(stopped(40), Some((40, 139))), None);
        assert_eq!(watch.note(runs, Some((40, 139))), Some(Change::Runs));
        assert_eq!(watch.note(runs, Some((40, 139))), None);
        assert_eq!(
            watch.note(runs, Some((70, 137))),
            Some(Change::Restarted {
                at: 70,
                status: 137
            })
        );
        assert_eq!(watch.note(starts, None), None);
        assert_eq!(watch.note(runs, None), None);

        let mut back = Watch::default();
        assert_eq!(back.note(runs, Some((10, 139))), None);
        assert_eq!(back.note(runs, Some((10, 139))), None);
        let mut gone = Watch::default();
        assert_eq!(
            gone.note(stopped(10), Some((10, 139))),
            Some(Change::Stopped {
                at: 10,
                status: 139
            })
        );
    }

    #[test]
    fn an_update_downloads_checks_keeps_and_unpacks_a_new_version_once() {
        let dir = TestDir::new();
        let places = places(&dir);
        assert!(!unpack_kept(&places, &Blocking::default()).unwrap());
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
        assert!(unpack_kept(&places, &Blocking::default()).unwrap());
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
        assert!(!found.can_block);
        for (told, can_block) in [("true", true), ("false", false)] {
            let both = |name: &str| -> Option<OsString> {
                match name == CAN_BLOCK_VARIABLE {
                    true => Some(OsString::from(told)),
                    false => set(name),
                }
            };
            let found = Places::from_env(&both).unwrap().unwrap();
            assert_eq!(found.can_block, can_block);
        }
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
