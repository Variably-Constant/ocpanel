//! The CrowdSec bouncer. The helper pulls the ban decisions of a CrowdSec
//! local API (LAPI) into the firewall's crowdsec4 and crowdsec6 sets, each
//! address or range with the time its decision has left as its timeout, and
//! reports the panel's automatic blocks to the LAPI as alerts with a ban.
//! Each server keeps its own settings, since the LAPI keeps one place in its
//! decision stream for each bouncer key.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{BufReader, ErrorKind};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::secret_text;
use crate::files;
use crate::firewall::{Backend, TABLE};
use crate::net::Network;

/// The file in the panel's data directory with the settings saved on the
/// Bans page. It stays out of replication: each server has its own.
pub const FILE: &str = "crowdsec.json";

/// Seconds between pulls unless set otherwise, as crowdsec-firewall-bouncer
/// waits.
pub const DEFAULT_POLL: u64 = 10;

/// The firewall's sets of CrowdSec's bans.
pub const SET_V4: &str = "crowdsec4";
pub const SET_V6: &str = "crowdsec6";

/// The legacy iptables chain, which the firewall's start jumps to after the
/// blocklist, that contains the rules dropping the sources in the sets.
pub const IPTABLES_CHAIN: &str = "VPN_CROWDSEC";

/// The scenario of the alerts the panel reports, and the origin of their
/// bans.
pub const SCENARIO: &str = "ocpanel/vpn-sign-in-bans";
pub const ORIGIN: &str = "ocpanel";

/// The variables that set the bouncer, each fixing its field on the Bans
/// page.
pub const URL_VARIABLE: &str = "CROWDSEC_LAPI_URL";
pub const KEY_VARIABLE: &str = "CROWDSEC_BOUNCER_KEY";
pub const CA_VARIABLE: &str = "CROWDSEC_CA_FILE";
pub const MACHINE_VARIABLE: &str = "CROWDSEC_MACHINE_ID";
pub const PASSWORD_VARIABLE: &str = "CROWDSEC_MACHINE_PASSWORD";
pub const POLL_VARIABLE: &str = "CROWDSEC_POLL_SECONDS";

/// How long connecting to the LAPI may take, and one call in all: the
/// owner's choice, long enough for a full pull of the community blocklist over
/// links down to about 1 Mbps.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(60);

/// The elements one nft command names, so that a pull of many decisions
/// loads as many lines of moderate length.
const ELEMENTS_PER_COMMAND: usize = 1000;

/// The bouncer's settings as one place gives them, the container's
/// environment or the Bans page, each unset where that place leaves it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fields {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default)]
    pub machine_id: Option<String>,
    #[serde(default)]
    pub machine_password: Option<String>,
    #[serde(default)]
    pub poll_seconds: Option<u64>,
}

impl Fields {
    /// What the container's environment sets. A value is never repeated in
    /// an error, since the key and the password are secrets.
    pub fn from_env<F>(get: &F) -> Result<Fields, String>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let poll_seconds = match secret_text(get, POLL_VARIABLE)? {
            Some(value) => Some(poll(&value).map_err(|error| format!("{POLL_VARIABLE}: {error}"))?),
            None => None,
        };
        Ok(Fields {
            url: secret_text(get, URL_VARIABLE)?,
            key: secret_text(get, KEY_VARIABLE)?,
            ca_file: secret_text(get, CA_VARIABLE)?,
            machine_id: secret_text(get, MACHINE_VARIABLE)?,
            machine_password: secret_text(get, PASSWORD_VARIABLE)?,
            poll_seconds,
        })
    }

    /// What the Bans page saved at `path`; nothing without the file.
    pub fn open(path: &Path) -> Result<Fields, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Fields::default()),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    /// Writes these settings to `path`, readable by root alone, or removes
    /// the file when none is set.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if *self == Fields::default() {
            return match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                Err(error) => Err(format!("{}: {error}", path.display())),
            };
        }
        let json = serde_json::to_vec_pretty(self)
            .map_err(|error| format!("the CrowdSec settings could not be written: {error}"))?;
        files::write_private(path, &json)
    }
}

/// The machine login that reports the panel's automatic blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub id: String,
    pub password: String,
}

/// The settings the bouncer runs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The LAPI's address, without a trailing slash.
    pub url: String,
    pub key: String,
    /// A PEM file of the CAs an HTTPS LAPI's certificate must come from, in
    /// place of the public ones.
    pub ca_file: Option<PathBuf>,
    /// None leaves the automatic blocks unreported.
    pub machine: Option<Machine>,
    /// Seconds between pulls.
    pub poll: u64,
}

/// The settings in force: each field from the environment where it sets
/// one, else from the Bans page. None while no LAPI address or no bouncer
/// key is set. A CA file must lie under `config_dir`.
pub fn effective(
    environment: &Fields,
    stored: &Fields,
    config_dir: &Path,
) -> Result<Option<Settings>, String> {
    let pick = |from_env: &Option<String>, saved: &Option<String>| match from_env {
        Some(value) => Some(value.clone()),
        None => saved.clone(),
    };
    let (Some(url), Some(key)) = (
        pick(&environment.url, &stored.url),
        pick(&environment.key, &stored.key),
    ) else {
        return Ok(None);
    };
    let url = lapi_url(&url)?;
    check_key(&key)?;
    let ca_file = match pick(&environment.ca_file, &stored.ca_file) {
        Some(path) => Some(ca_path(&path, config_dir)?),
        None => None,
    };
    let machine = match (
        pick(&environment.machine_id, &stored.machine_id),
        pick(&environment.machine_password, &stored.machine_password),
    ) {
        (Some(id), Some(password)) => {
            check_machine(&id)?;
            Some(Machine { id, password })
        }
        (None, None) => None,
        (Some(id), None) => return Err(format!("the machine {id} has no password")),
        (None, Some(_password)) => {
            return Err("a machine password is set without a machine ID".to_owned());
        }
    };
    let poll = match environment.poll_seconds.or(stored.poll_seconds) {
        Some(seconds) => seconds,
        None => DEFAULT_POLL,
    };
    Ok(Some(Settings {
        url,
        key,
        ca_file,
        machine,
        poll,
    }))
}

/// `text` as the LAPI's address: `http://` or `https://` and a host,
/// without spaces, quotes, backslashes, a query or a fragment, its trailing
/// slashes dropped.
pub fn lapi_url(text: &str) -> Result<String, String> {
    let text = text.trim();
    let rest = match text.strip_prefix("http://") {
        Some(rest) => Some(rest),
        None => text.strip_prefix("https://"),
    };
    let unusable =
        |c: char| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '\\' | '?' | '#');
    let refused = || {
        format!(
            "the LAPI address must be http:// or https:// and a host, without spaces, quotes, \
             a query or a fragment (got '{text}')"
        )
    };
    match rest {
        Some(rest) if !rest.is_empty() && !rest.starts_with('/') && !text.contains(unusable) => {
            Ok(text.trim_end_matches('/').to_owned())
        }
        Some(_unusable) => Err(refused()),
        None => Err(refused()),
    }
}

/// Refuses a bouncer key that is empty or contains a space or a control
/// character, naming only its length.
pub fn check_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "the bouncer key ({} characters) must not be empty or contain spaces",
            key.chars().count()
        ));
    }
    Ok(())
}

/// Refuses a machine ID that is empty or contains a space or a control
/// character.
pub fn check_machine(id: &str) -> Result<(), String> {
    if id.is_empty() || id.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "the machine ID must not be empty or contain spaces (got '{id}')"
        ));
    }
    Ok(())
}

/// `text` as the CA file's path: an absolute path to a file under
/// `config_dir`, without `..`.
pub fn ca_path(text: &str, config_dir: &Path) -> Result<PathBuf, String> {
    let path = PathBuf::from(text);
    if !path.is_absolute()
        || !path.starts_with(config_dir)
        || path == config_dir
        || text.contains("..")
    {
        return Err(format!(
            "the CA file must be the path of a file under {} (got '{text}')",
            config_dir.display()
        ));
    }
    Ok(path)
}

/// `text` as the seconds between pulls: a whole number from 1.
pub fn poll(text: &str) -> Result<u64, String> {
    match text.trim().parse::<u64>() {
        Ok(seconds) if seconds >= 1 => Ok(seconds),
        Ok(_zero) => Err("the bouncer must wait at least 1 second between pulls".to_owned()),
        Err(error) => Err(format!("'{text}' is not a number of seconds: {error}")),
    }
}

/// One decision of the LAPI's stream.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Decision {
    pub id: i64,
    pub origin: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub scope: String,
    pub value: String,
    /// The time it has left as Go writes a duration, "3h59m58s", negative
    /// once it has run out.
    pub duration: String,
    pub scenario: String,
}

/// One response of the decision stream: the decisions made since the last
/// pull, or at startup every one in force, and those that ran out or were
/// deleted. A LAPI before 1.5 sends null for an empty list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Pulled {
    #[serde(default)]
    pub new: Option<Vec<Decision>>,
    #[serde(default)]
    pub deleted: Option<Vec<Decision>>,
}

/// The seconds a Go duration spans, "3h59m58.5s" or "-1m2s", rounded away
/// from zero to whole seconds.
pub fn duration_seconds(text: &str) -> Result<i64, String> {
    let refused = || format!("'{text}' is not a Go duration");
    let (negative, mut rest) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        Some(_) | None => (false, text),
    };
    if rest == "0" {
        return Ok(0);
    }
    if rest.is_empty() {
        return Err(refused());
    }
    let mut nanos: u128 = 0;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or_else(refused)?;
        let (number, after) = rest.split_at(digits);
        let unit_len: usize = after
            .chars()
            .take_while(|c| !c.is_ascii_digit() && *c != '.')
            .map(char::len_utf8)
            .sum();
        let (unit, next) = after.split_at(unit_len);
        let per: u128 = match unit {
            "ns" => 1,
            "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _other => return Err(refused()),
        };
        let (whole, fraction) = match number.split_once('.') {
            Some((whole, fraction)) => (whole, fraction),
            None => (number, ""),
        };
        if whole.is_empty() && fraction.is_empty() {
            return Err(refused());
        }
        let whole: u128 = match whole {
            "" => 0,
            digits => digits
                .parse()
                .map_err(|error| format!("'{text}' is not a Go duration: {error}"))?,
        };
        let mut part = whole.checked_mul(per).ok_or_else(refused)?;
        let mut scale = per;
        for digit in fraction.chars() {
            scale /= 10;
            let value = u128::from(digit.to_digit(10).ok_or_else(refused)?);
            part = part.checked_add(value * scale).ok_or_else(refused)?;
        }
        nanos = nanos.checked_add(part).ok_or_else(refused)?;
        rest = next;
    }
    let seconds = i64::try_from(nanos.div_ceil(1_000_000_000))
        .map_err(|error| format!("'{text}' is too long a duration: {error}"))?;
    Ok(if negative { -seconds } else { seconds })
}

/// A ban in force.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ban {
    network: Network,
    until: u64,
    origin: String,
    scenario: String,
}

/// A ban in force as the Bans page shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BanView {
    pub network: String,
    pub until: u64,
    pub origin: String,
    pub scenario: String,
}

/// What one pull changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Taken {
    pub added: usize,
    pub removed: usize,
    /// Decisions of another type than a ban, of another scope than an
    /// address or a range, or with no time left.
    pub skipped: usize,
    /// Decisions that could not be read, and why the first could not.
    pub unreadable: usize,
    pub problem: Option<String>,
}

/// The elements in the firewall's sets, or that should be: each network and the
/// time its timeout ends, in Unix seconds.
pub type Elements = BTreeMap<Network, u64>;

/// The elements that block every ban in force, and when the sets next need
/// a change the kernel does not make by itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    pub elements: Elements,
    /// The earliest end of an element that hides a ban lasting longer,
    /// which must then go in.
    pub next_change: Option<u64>,
}

/// The ban decisions in force, by decision ID: a decision that ends leaves
/// its address blocked while another decision still bans it.
#[derive(Debug, Default)]
pub struct Decisions {
    bans: BTreeMap<i64, Ban>,
}

impl Decisions {
    /// Takes in one pull at `now`. A startup pull lists every decision in
    /// force, so the bans it does not name are dropped.
    pub fn take(&mut self, pulled: Pulled, startup: bool, now: u64) -> Taken {
        let mut taken = Taken::default();
        if startup {
            taken.removed = self.bans.len();
            self.bans.clear();
        }
        if !startup {
            for decision in pulled.deleted.into_iter().flatten() {
                if self.bans.remove(&decision.id).is_some() {
                    taken.removed += 1;
                }
            }
        }
        for decision in pulled.new.into_iter().flatten() {
            match ban_of(&decision, now) {
                Ok(Some(ban)) => {
                    self.bans.insert(decision.id, ban);
                    taken.added += 1;
                }
                Ok(None) => taken.skipped += 1,
                Err(error) => {
                    taken.unreadable += 1;
                    if taken.problem.is_none() {
                        taken.problem = Some(error);
                    }
                }
            }
        }
        taken
    }

    /// Drops the bans that ran out by `now`; how many did.
    pub fn prune(&mut self, now: u64) -> usize {
        let before = self.bans.len();
        self.bans.retain(|_id, ban| now < ban.until);
        before - self.bans.len()
    }

    /// The elements that block every ban in force at `now`: each network
    /// once with the end of its longest ban, leaving out a network inside
    /// another, which blocks it already.
    pub fn layout(&self, now: u64) -> Layout {
        let mut longest: BTreeMap<Network, u64> = BTreeMap::new();
        for ban in self.bans.values().filter(|ban| now < ban.until) {
            let end = longest.entry(ban.network).or_insert(ban.until);
            if *end < ban.until {
                *end = ban.until;
            }
        }
        outermost(longest)
    }

    /// How many addresses and ranges the bans in force at `now` block, each
    /// counted once.
    pub fn blocked(&self, now: u64) -> usize {
        let mut networks: Vec<Network> = self
            .bans
            .values()
            .filter(|ban| now < ban.until)
            .map(|ban| ban.network)
            .collect();
        networks.sort();
        networks.dedup();
        networks.len()
    }

    /// The bans in force at `now` that block `address`, the longest first.
    pub fn blocking(&self, address: IpAddr, now: u64) -> Vec<BanView> {
        let mut found: Vec<BanView> = self
            .bans
            .values()
            .filter(|ban| now < ban.until && ban.network.contains(address))
            .map(|ban| BanView {
                network: ban.network.to_string(),
                until: ban.until,
                origin: ban.origin.clone(),
                scenario: ban.scenario.clone(),
            })
            .collect();
        found.sort_by(|a, b| {
            b.until
                .cmp(&a.until)
                .then_with(|| a.network.cmp(&b.network))
        });
        found
    }
}

/// The ban `decision` makes at `now`: none for a decision of another type
/// than a ban, of another scope than an address or a range, or with no time
/// left; an error when its value or its duration cannot be read.
fn ban_of(decision: &Decision, now: u64) -> Result<Option<Ban>, String> {
    let scoped =
        decision.scope.eq_ignore_ascii_case("ip") || decision.scope.eq_ignore_ascii_case("range");
    if !decision.kind.eq_ignore_ascii_case("ban") || !scoped {
        return Ok(None);
    }
    let network = normalized(&decision.value)
        .map_err(|error| format!("decision {}: {error}", decision.id))?;
    let left = duration_seconds(&decision.duration)
        .map_err(|error| format!("decision {}: {error}", decision.id))?;
    if left <= 0 {
        return Ok(None);
    }
    let left = u64::try_from(left).map_err(|error| format!("decision {}: {error}", decision.id))?;
    Ok(Some(Ban {
        network,
        until: now.saturating_add(left),
        origin: decision.origin.clone(),
        scenario: decision.scenario.clone(),
    }))
}

/// `value` as a network with the bits past its prefix cleared, so that one
/// network is always one key.
fn normalized(value: &str) -> Result<Network, String> {
    Network::parse(&Network::parse(value.trim())?.to_string())
}

/// An address as a number, IPv4 in the low 32 bits.
fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u128::from(u32::from(address)),
        IpAddr::V6(address) => u128::from(address),
    }
}

/// `networks` without the networks inside another of them. Networks in
/// CIDR notation either nest or share no address, so after sorting each
/// family by first address, and the wider of two with the same first
/// address ahead, a network is inside another when it starts before the last
/// kept one ends.
fn outermost(networks: BTreeMap<Network, u64>) -> Layout {
    let mut spans: Vec<(bool, u128, u128, Network, u64)> = networks
        .into_iter()
        .map(|(network, until)| {
            let (first, last) = network.edges();
            (
                !network.is_ipv4(),
                number(first),
                number(last),
                network,
                until,
            )
        })
        .collect();
    spans.sort_by(|a, b| {
        (a.0, a.1, std::cmp::Reverse(a.2)).cmp(&(b.0, b.1, std::cmp::Reverse(b.2)))
    });
    let mut layout = Layout::default();
    // The kept network the sweep is inside: its family, last address and
    // end, and the latest end of the bans it hides.
    let mut cover: Option<(bool, u128, u64, u64)> = None;
    let hidden_ends = |cover: Option<(bool, u128, u64, u64)>, layout: &mut Layout| {
        if let Some((_family, _last, end, hidden)) = cover
            && hidden > end
        {
            layout.next_change = Some(match layout.next_change {
                Some(next) => next.min(end),
                None => end,
            });
        }
    };
    for (v6, first, last, network, until) in spans {
        if let Some((family, cover_last, end, hidden)) = cover
            && family == v6
            && first <= cover_last
        {
            cover = Some((family, cover_last, end, hidden.max(until)));
            continue;
        }
        hidden_ends(cover, &mut layout);
        cover = Some((v6, last, until, 0));
        layout.elements.insert(network, until);
    }
    hidden_ends(cover, &mut layout);
    layout
}

/// The set an element belongs in.
fn set_of(network: &Network) -> &'static str {
    match network.is_ipv4() {
        true => SET_V4,
        false => SET_V6,
    }
}

/// Whether a command puts elements in a set or takes them out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Add,
    Delete,
}

/// Appends the commands that apply `verb` to `items` in `set`: with
/// nftables one command per ELEMENTS_PER_COMMAND of them, for `nft -f`;
/// with legacy iptables one line each, for `ipset -exist restore`.
fn element_commands(
    commands: &mut String,
    verb: Verb,
    set: &str,
    items: &[String],
    backend: Backend,
) {
    match backend {
        Backend::Nftables => {
            let verb = match verb {
                Verb::Add => "add",
                Verb::Delete => "delete",
            };
            for chunk in items.chunks(ELEMENTS_PER_COMMAND) {
                commands.push_str(&format!(
                    "{verb} element inet {TABLE} {set} {{ {} }}\n",
                    chunk.join(", ")
                ));
            }
        }
        Backend::Iptables => {
            let verb = match verb {
                Verb::Add => "add",
                Verb::Delete => "del",
            };
            for item in items {
                commands.push_str(&format!("{verb} {set} {item}\n"));
            }
        }
    }
}

/// The longest timeout an element is given, so that a ban lasting longer is
/// given this timeout and loaded again before it runs out. nft 1.0.9
/// refuses timeouts from 100,000,000 s, a little over three years, and the
/// kernel cuts an ipset timeout to 2,147,483 s, about 24 days.
fn longest_timeout(backend: Backend) -> u64 {
    match backend {
        Backend::Nftables => 365 * 86_400,
        Backend::Iptables => 2_147_483,
    }
}

/// The most elements an ipset set may contain: the largest count ipset takes,
/// so that the sets contain every ban, as nftables sets without a size do.
const IPSET_MAXELEM: u32 = u32::MAX;

/// One element as the bouncer loaded it: the end of its ban, and when the
/// kernel lifts it, sooner for a ban longer than the firewall's longest
/// timeout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    pub until: u64,
    pub expires: u64,
}

/// What the sets contain, as the bouncer loaded them.
pub type Loaded = BTreeMap<Network, Kept>;

/// The element of a ban ending at `until`, loaded at `now`.
fn kept(until: u64, now: u64, backend: Backend) -> Kept {
    Kept {
        until,
        expires: until.min(now.saturating_add(longest_timeout(backend))),
    }
}

/// Whether `kept`, an element whose ban outlasts its timeout, is past half
/// that timeout at `now`, and so loaded again with a fresh one.
fn due(kept: &Kept, now: u64, backend: Backend) -> bool {
    kept.expires < kept.until && kept.expires.saturating_sub(now) < longest_timeout(backend) / 2
}

/// The networks an element is written as: the network itself, or, since
/// ipset's hash:net sets take no prefix of length 0, the two halves of a
/// network that spans its whole family.
fn written(network: &Network, backend: Backend) -> Vec<String> {
    match backend {
        Backend::Nftables => vec![network.to_string()],
        Backend::Iptables => network.ipset_parts(),
    }
}

/// The elements of `network` as an add writes them, with the seconds the
/// timeout has at `now`, at least one and at most the longest timeout.
fn timed(network: &Network, until: u64, now: u64, backend: Backend) -> Vec<String> {
    let seconds = until.saturating_sub(now).clamp(1, longest_timeout(backend));
    let unit = match backend {
        Backend::Nftables => "s",
        Backend::Iptables => "",
    };
    written(network, backend)
        .into_iter()
        .map(|element| format!("{element} timeout {seconds}{unit}"))
        .collect()
}

/// The commands that change the sets from `loaded`, what the bouncer last
/// put in them, to `wanted` at `now`, with what the sets contain after them:
/// an element gone, ending at another time or due for a fresh timeout is
/// deleted while it may still be there, then an element new or changed is
/// added. None when the sets contain what is wanted. nft runs them in one
/// transaction, which a delete fails when the kernel retired its element
/// first, and `reload` then mends; ipset, given -exist, passes over such a
/// delete.
pub fn changes(
    loaded: &Loaded,
    wanted: &Elements,
    now: u64,
    backend: Backend,
) -> Option<(String, Loaded)> {
    let mut deleted: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut added: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut next = Loaded::new();
    let stays = |network: &Network, kept: &Kept| {
        wanted.get(network) == Some(&kept.until) && !due(kept, now, backend)
    };
    for (network, element) in loaded {
        // The kernel's timeout ends within a second after `expires`, since
        // the seconds it was given were counted from a whole second.
        let maybe_there = now < element.expires.saturating_add(1);
        if !stays(network, element) && maybe_there {
            deleted
                .entry(set_of(network))
                .or_default()
                .extend(written(network, backend));
        }
    }
    for (network, until) in wanted {
        match loaded.get(network) {
            Some(element) if stays(network, element) => {
                next.insert(*network, *element);
            }
            Some(_) | None => {
                added
                    .entry(set_of(network))
                    .or_default()
                    .extend(timed(network, *until, now, backend));
                next.insert(*network, kept(*until, now, backend));
            }
        }
    }
    if deleted.is_empty() && added.is_empty() {
        return None;
    }
    let mut commands = String::new();
    for (set, items) in &deleted {
        element_commands(&mut commands, Verb::Delete, set, items, backend);
    }
    for (set, items) in &added {
        element_commands(&mut commands, Verb::Add, set, items, backend);
    }
    Some((commands, next))
}

/// The commands that empty both sets and fill them with `wanted` at `now`,
/// with what the sets contain after them. For ipset they first create the
/// sets, which the firewall's start leaves to the bouncer.
pub fn reload(wanted: &Elements, now: u64, backend: Backend) -> (String, Loaded) {
    let mut commands = match backend {
        Backend::Nftables => {
            format!("flush set inet {TABLE} {SET_V4}\nflush set inet {TABLE} {SET_V6}\n")
        }
        Backend::Iptables => format!(
            "create {SET_V4} hash:net family inet timeout 0 maxelem {IPSET_MAXELEM}\n\
             create {SET_V6} hash:net family inet6 timeout 0 maxelem {IPSET_MAXELEM}\n\
             flush {SET_V4}\nflush {SET_V6}\n"
        ),
    };
    let mut added: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut next = Loaded::new();
    for (network, until) in wanted {
        added
            .entry(set_of(network))
            .or_default()
            .extend(timed(network, *until, now, backend));
        next.insert(*network, kept(*until, now, backend));
    }
    for (set, items) in &added {
        element_commands(&mut commands, Verb::Add, set, items, backend);
    }
    (commands, next)
}

/// The commands that empty both sets.
pub fn clear(backend: Backend) -> String {
    reload(&Elements::new(), 0, backend).0
}

/// A block the panel made by itself, to report to the LAPI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// The address or network in CIDR notation, as the blocklist writes it.
    pub network: String,
    /// When the block began, in Unix seconds, and how long it lasts.
    pub at: u64,
    pub seconds: u64,
    /// The bans that made it, and why, as the Bans page shows it.
    pub bans: u32,
    pub reason: String,
}

/// The scope and value the LAPI gives `network`: an address alone, or a
/// range.
fn scoped(network: &str) -> Result<(&'static str, String), String> {
    let network = normalized(network)?;
    let (first, last) = network.edges();
    Ok(match first == last {
        true => ("Ip", first.to_string()),
        false => ("Range", network.to_string()),
    })
}

/// The alert that reports `report`, as the LAPI's POST /v1/alerts takes
/// one: as cscli writes a ban, with the decision it contains, so that the
/// LAPI stores the ban as given.
pub fn alert(report: &Report) -> Result<Value, String> {
    let (scope, value) = scoped(&report.network)?;
    let time = crate::clock::rfc3339(report.at);
    let mut source = json!({ "scope": scope, "value": value });
    let convenience = match scope {
        "Ip" => "ip",
        _range => "range",
    };
    source[convenience] = json!(value);
    Ok(json!({
        "scenario": SCENARIO,
        "scenario_hash": "",
        "scenario_version": "",
        "message": format!("ocpanel blocked {value}: {}", report.reason),
        "events_count": report.bans,
        "start_at": time,
        "stop_at": time,
        "capacity": 0,
        "leakspeed": "0",
        "simulated": false,
        "remediation": true,
        "events": [],
        "source": source,
        "decisions": [{
            "duration": format!("{}s", report.seconds),
            "origin": ORIGIN,
            "scenario": SCENARIO,
            "scope": scope,
            "type": "ban",
            "value": value,
        }],
    }))
}

/// How a report ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reported {
    Sent,
    /// An allowlist of the LAPI contains the address: why, as the LAPI says.
    Allowlisted(String),
}

/// A client of one LAPI.
pub struct Lapi {
    agent: ureq::Agent,
    url: String,
    key: String,
    machine: Option<Machine>,
}

/// What an error of a call to the LAPI means for `what`.
fn failed(what: &str, error: ureq::Error) -> String {
    match error {
        ureq::Error::StatusCode(401 | 403) => format!("the LAPI refused {what}"),
        ureq::Error::StatusCode(code) => format!("the LAPI replied to {what} with HTTP {code}"),
        other => format!("the LAPI did not respond to {what}: {other}"),
    }
}

/// Why a call of a report failed, and whether to send it again: not after
/// a response that refuses the request itself.
fn unsent(what: &str, error: ureq::Error) -> Unsent {
    let refused = matches!(
        &error,
        ureq::Error::StatusCode(code)
            if (400..500).contains(code) && !matches!(code, 401 | 403 | 408 | 429)
    );
    Unsent {
        again: !refused,
        why: failed(what, error),
    }
}

/// Sends `request` with `body` as its JSON.
fn send_json(
    request: ureq::RequestBuilder<ureq::typestate::WithBody>,
    body: &Value,
) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    request
        .header("Content-Type", "application/json")
        .send(body.to_string())
}

/// The JSON reply of a call, read to its end without a size limit.
fn reply<T: DeserializeOwned>(
    what: &str,
    response: &mut ureq::http::Response<ureq::Body>,
) -> Result<T, String> {
    serde_json::from_reader(BufReader::new(response.body_mut().as_reader()))
        .map_err(|error| format!("the LAPI's response to {what} could not be read: {error}"))
}

impl Lapi {
    /// A client for `settings`, trusting the CA file in place of the public
    /// CAs when one is set.
    pub fn new(settings: &Settings) -> Result<Lapi, String> {
        let builder = ureq::Agent::config_builder()
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(CALL_TIMEOUT))
            .user_agent(format!("ocpanel/v{}", env!("CARGO_PKG_VERSION")));
        let builder = match &settings.ca_file {
            Some(path) => builder.tls_config(crate::tls::trusting(path)?),
            None => builder.tls_config(crate::tls::client()),
        };
        Ok(Lapi {
            agent: builder.build().into(),
            url: settings.url.clone(),
            key: settings.key.clone(),
            machine: settings.machine.clone(),
        })
    }

    /// The decisions made and ended since the last pull, or at `startup`
    /// every one in force.
    pub fn pull(&self, startup: bool) -> Result<Pulled, String> {
        let what = "the bouncer key's decision stream";
        let mut response = self
            .agent
            .get(format!(
                "{}/v1/decisions/stream?startup={startup}&scopes=ip,range",
                self.url
            ))
            .header("X-Api-Key", &self.key)
            .call()
            .map_err(|error| failed(what, error))?;
        reply(what, &mut response)
    }

    /// Reports `report` as an alert with a ban, signed in as the
    /// machine, unless an allowlist of the LAPI contains its address.
    pub fn report(&self, report: &Report) -> Result<Reported, Unsent> {
        let refused = |why: String| Unsent { again: false, why };
        let Some(machine) = &self.machine else {
            return Err(refused("no machine login is set to report with".to_owned()));
        };
        let (_scope, value) = scoped(&report.network).map_err(refused)?;
        let alert = alert(report).map_err(refused)?;
        let token = self.login(machine)?;
        if let Some(why) = self.allowlisted(&token, &value)? {
            return Ok(Reported::Allowlisted(why));
        }
        let request = self
            .agent
            .post(format!("{}/v1/alerts", self.url))
            .header("Authorization", &format!("Bearer {token}"));
        send_json(request, &json!([alert]))
            .map_err(|error| unsent("the report of a block", error))?;
        Ok(Reported::Sent)
    }

    /// A token for `machine`.
    fn login(&self, machine: &Machine) -> Result<String, Unsent> {
        #[derive(Deserialize)]
        struct Login {
            token: String,
        }
        let what = format!("the login of machine {}", machine.id);
        let request = self.agent.post(format!("{}/v1/watchers/login", self.url));
        let body = json!({
            "machine_id": machine.id,
            "password": machine.password,
            "scenarios": [SCENARIO],
        });
        let mut response = send_json(request, &body).map_err(|error| unsent(&what, error))?;
        let login: Login =
            reply(&what, &mut response).map_err(|why| Unsent { again: true, why })?;
        Ok(login.token)
    }

    /// Why an allowlist of the LAPI contains `value`, if one does. A LAPI from
    /// before allowlists replies 404 and has none.
    fn allowlisted(&self, token: &str, value: &str) -> Result<Option<String>, Unsent> {
        #[derive(Deserialize)]
        struct Checked {
            #[serde(default)]
            results: Option<Vec<Target>>,
        }
        #[derive(Deserialize)]
        struct Target {
            #[serde(default)]
            allowlists: Option<Vec<String>>,
        }
        let what = "the allowlist check";
        let request = self
            .agent
            .post(format!("{}/v1/allowlists/check", self.url))
            .header("Authorization", &format!("Bearer {token}"));
        let sent = send_json(request, &json!({ "targets": [value] }));
        let mut response = match sent {
            Ok(response) => response,
            Err(ureq::Error::StatusCode(404)) => return Ok(None),
            Err(error) => return Err(unsent(what, error)),
        };
        let checked: Checked =
            reply(what, &mut response).map_err(|why| Unsent { again: true, why })?;
        let reasons: Vec<String> = checked
            .results
            .into_iter()
            .flatten()
            .flat_map(|target| target.allowlists.into_iter().flatten())
            .collect();
        Ok((!reasons.is_empty()).then(|| reasons.join("; ")))
    }
}

/// When the last load of the sets, or the last report, ended, and what it
/// did or why it failed.
pub type Outcome = Option<(u64, Result<String, String>)>;

/// The fields the container's environment fixes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Locked {
    pub url: bool,
    pub key: bool,
    pub ca_file: bool,
    pub machine_id: bool,
    pub password: bool,
    pub poll: bool,
}

/// The bouncer as the Bans page shows it: its settings, never the key or
/// the password, and what it did last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct View {
    /// Whether the server runs the container's firewall, nftables or legacy
    /// iptables, which has the sets.
    pub firewall: bool,
    /// Whether the settings name a LAPI and a key, and work together.
    pub on: bool,
    /// Whether settings are saved on this panel, which removing drops.
    pub saved: bool,
    pub url: String,
    pub key_set: bool,
    pub ca_file: String,
    pub machine_id: String,
    pub password_set: bool,
    pub poll: u64,
    pub locked: Locked,
    /// Why the settings cannot run, when they cannot.
    pub problem: Option<String>,
    /// The addresses and ranges the bans block now.
    pub blocked: usize,
    pub last_pull: Outcome,
    pub last_report: Outcome,
    /// Reports waiting for the LAPI to respond.
    pub waiting: usize,
}

/// The settings as the Bans page's form sends them, each field as typed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Form {
    pub url: String,
    pub key: String,
    pub ca_file: String,
    pub machine_id: String,
    pub password: String,
    pub poll: String,
}

/// The work the bouncer's thread is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    /// Nothing to pull: no settings, settings that cannot run, or no
    /// firewall. `clear` names the firewall whose sets an earlier load
    /// filled, to empty them.
    Idle { clear: Option<Backend> },
    /// Pull with `settings`, every decision in force at `startup`, and send
    /// `reports`, then load the sets of `firewall`.
    Pull {
        settings: Settings,
        startup: bool,
        reports: Vec<Report>,
        firewall: Backend,
    },
}

/// The commands one pull needs, and what the sets contain once they ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Load {
    /// None when the sets already contain what is wanted; what they contain after
    /// these commands.
    pub commands: Option<String>,
    pub after: Loaded,
    /// The commands that empty and refill the sets, for when `commands`
    /// fail, and what they contain after them.
    pub fallback: String,
    pub refilled: Loaded,
    pub next_change: Option<u64>,
    /// What the pull changed, in words.
    pub summary: String,
}

/// Why a report did not reach the LAPI, and whether to send it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsent {
    pub again: bool,
    pub why: String,
}

/// A count with its noun, "1 decision" or "3 decisions".
fn counted(count: usize, noun: &str) -> String {
    match count {
        1 => format!("1 {noun}"),
        count => format!("{count} {noun}s"),
    }
}

/// The settings in words, for the audit log.
fn describe(settings: &Settings) -> String {
    let reporting = match &settings.machine {
        Some(machine) => format!("reporting as machine {}", machine.id),
        None => "without reporting".to_owned(),
    };
    format!(
        "the CrowdSec LAPI at {}, pulled every {} s, {reporting}",
        settings.url, settings.poll
    )
}

/// The bouncer's part of the helper's state.
pub struct Bouncer {
    environment: Fields,
    stored: PathBuf,
    config_dir: PathBuf,
    firewall: Option<Backend>,
    decisions: Decisions,
    /// What the sets contain, as the bouncer last loaded them; none until a
    /// load empties and fills them, which a start and new settings need.
    loaded: Option<Loaded>,
    /// The settings of the last pull, which new settings start over from.
    pulled_with: Option<Settings>,
    last_pull: Outcome,
    last_report: Outcome,
    reports: Vec<Report>,
    wake: Option<std::sync::mpsc::Sender<()>>,
}

impl Bouncer {
    /// The bouncer of the settings the environment gives and those saved at
    /// `stored`, for the server's firewall, none when it runs none. `wake`
    /// reaches the bouncer's thread.
    pub fn new(
        environment: Fields,
        stored: PathBuf,
        config_dir: PathBuf,
        firewall: Option<Backend>,
        wake: Option<std::sync::mpsc::Sender<()>>,
    ) -> Bouncer {
        Bouncer {
            environment,
            stored,
            config_dir,
            firewall,
            decisions: Decisions::default(),
            loaded: None,
            pulled_with: None,
            last_pull: None,
            last_report: None,
            reports: Vec::new(),
            wake,
        }
    }

    fn settings(&self) -> Result<Option<Settings>, String> {
        effective(
            &self.environment,
            &Fields::open(&self.stored)?,
            &self.config_dir,
        )
    }

    fn wake(&self) -> Result<(), String> {
        match &self.wake {
            Some(wake) => wake
                .send(())
                .map_err(|error| format!("the CrowdSec bouncer has stopped: {error}")),
            None => Ok(()),
        }
    }

    /// The work for the bouncer's thread now. Settings that changed since
    /// the last pull start over with a startup pull.
    pub fn job(&mut self) -> Job {
        let Some(firewall) = self.firewall else {
            return Job::Idle { clear: None };
        };
        let clear = self
            .loaded
            .as_ref()
            .is_some_and(|loaded| !loaded.is_empty())
            .then_some(firewall);
        let settings = match self.settings() {
            Ok(Some(settings)) => settings,
            Ok(None) => {
                self.decisions = Decisions::default();
                self.pulled_with = None;
                return Job::Idle { clear };
            }
            Err(error) => {
                crate::console::log_warn!("helper", "the CrowdSec bouncer is idle, since {error}");
                self.decisions = Decisions::default();
                self.pulled_with = None;
                return Job::Idle { clear };
            }
        };
        let startup = self.loaded.is_none() || self.pulled_with.as_ref() != Some(&settings);
        let reports = match settings.machine {
            Some(_) => std::mem::take(&mut self.reports),
            None => {
                self.reports.clear();
                Vec::new()
            }
        };
        Job::Pull {
            settings,
            startup,
            reports,
            firewall,
        }
    }

    /// Takes in a pull made with `settings` at `now`, and returns the
    /// commands that bring the sets of `firewall` in line.
    pub fn absorb(
        &mut self,
        settings: Settings,
        startup: bool,
        firewall: Backend,
        pulled: Pulled,
        now: u64,
    ) -> Load {
        let taken = self.decisions.take(pulled, startup, now);
        let ended = self.decisions.prune(now);
        let layout = self.decisions.layout(now);
        let (fallback, refilled) = reload(&layout.elements, now, firewall);
        let (commands, after) = match (&self.loaded, startup) {
            (Some(loaded), false) => match changes(loaded, &layout.elements, now, firewall) {
                Some((commands, after)) => (Some(commands), after),
                None => (None, loaded.clone()),
            },
            (Some(_), true) | (None, _) => (Some(fallback.clone()), refilled.clone()),
        };
        let mut summary = match startup {
            true => format!("loaded {}", counted(taken.added, "decision")),
            false => format!(
                "{} new, {} ended",
                counted(taken.added, "decision"),
                taken.removed + ended
            ),
        };
        if taken.skipped > 0 {
            summary.push_str(&format!(
                "; left out {} that are not bans of an address or a range",
                taken.skipped
            ));
        }
        if taken.unreadable > 0
            && let Some(problem) = &taken.problem
        {
            summary.push_str(&format!(
                "; {} could not be read, the first since {problem}",
                counted(taken.unreadable, "decision")
            ));
        }
        self.pulled_with = Some(settings);
        Load {
            commands,
            after,
            fallback,
            refilled,
            next_change: layout.next_change,
            summary,
        }
    }

    /// Records the end of a load at `now`: what the sets contain when it
    /// worked, or a fresh start at the next pull when it did not.
    pub fn loaded(&mut self, now: u64, contents: Loaded, outcome: Result<String, String>) {
        if outcome.is_ok() {
            self.loaded = Some(contents);
        } else {
            self.loaded = None;
            self.pulled_with = None;
        }
        self.last_pull = Some((now, outcome));
    }

    /// Records a pull that failed at `now`. The sets keep what they contain,
    /// each element until its timeout.
    pub fn unpulled(&mut self, now: u64, error: String) {
        self.last_pull = Some((now, Err(error)));
    }

    /// Records that the sets were emptied, or why they could not be.
    pub fn cleared(&mut self, now: u64, outcome: Result<(), String>) {
        match outcome {
            Ok(()) => self.loaded = None,
            Err(error) => self.last_pull = Some((now, Err(error))),
        }
    }

    /// Queues `report` when a machine login is set, and wakes the thread.
    pub fn queue(&mut self, report: Report) -> Result<(), String> {
        let reporting = self
            .settings()?
            .is_some_and(|settings| settings.machine.is_some());
        if !reporting {
            return Ok(());
        }
        self.reports.push(report);
        self.wake()
    }

    /// Records how the reports sent at `now` ended; those to send again go
    /// back in the queue.
    pub fn reported(&mut self, now: u64, outcomes: Vec<(Report, Result<Reported, Unsent>)>) {
        for (report, outcome) in outcomes {
            let (_scope, value) = match scoped(&report.network) {
                Ok(scoped) => scoped,
                Err(error) => ("", format!("{} ({error})", report.network)),
            };
            self.last_report = Some((
                now,
                match outcome {
                    Ok(Reported::Sent) => Ok(format!("reported the block of {value}")),
                    Ok(Reported::Allowlisted(why)) => Ok(format!(
                        "left the block of {value} unreported, since it is on a CrowdSec allowlist: {why}"
                    )),
                    Err(unsent) => {
                        if unsent.again {
                            self.reports.push(report);
                        }
                        Err(unsent.why)
                    }
                },
            ));
        }
    }

    /// The bans in force at `now` that block `address`.
    pub fn blocking(&self, address: IpAddr, now: u64) -> Vec<BanView> {
        self.decisions.blocking(address, now)
    }

    /// The bouncer as the Bans page shows it at `now`.
    pub fn view(&self, now: u64) -> View {
        let (saved, unreadable) = match Fields::open(&self.stored) {
            Ok(saved) => (saved, None),
            Err(error) => (Fields::default(), Some(error)),
        };
        let pick = |from_env: &Option<String>, saved: &Option<String>| match from_env {
            Some(value) => value.clone(),
            None => match saved {
                Some(value) => value.clone(),
                None => String::new(),
            },
        };
        let environment = &self.environment;
        let problem = match unreadable {
            Some(error) => Some(error),
            None => effective(environment, &saved, &self.config_dir).err(),
        };
        let poll = match environment.poll_seconds.or(saved.poll_seconds) {
            Some(seconds) => seconds,
            None => DEFAULT_POLL,
        };
        let url = pick(&environment.url, &saved.url);
        let key_set = environment.key.is_some() || saved.key.is_some();
        View {
            firewall: self.firewall.is_some(),
            on: problem.is_none() && !url.is_empty() && key_set,
            saved: saved != Fields::default(),
            url,
            key_set,
            ca_file: pick(&environment.ca_file, &saved.ca_file),
            machine_id: pick(&environment.machine_id, &saved.machine_id),
            password_set: environment.machine_password.is_some()
                || saved.machine_password.is_some(),
            poll,
            locked: Locked {
                url: environment.url.is_some(),
                key: environment.key.is_some(),
                ca_file: environment.ca_file.is_some(),
                machine_id: environment.machine_id.is_some(),
                password: environment.machine_password.is_some(),
                poll: environment.poll_seconds.is_some(),
            },
            problem,
            blocked: self.decisions.blocked(now),
            last_pull: self.last_pull.clone(),
            last_report: self.last_report.clone(),
            waiting: self.reports.len(),
        }
    }

    /// Saves `form` in place of the saved settings: an empty key or
    /// password keeps the saved one, and an empty machine ID drops the
    /// password. The settings in force must then name a LAPI and a key and
    /// work together, and a CA file must load. The settings in words.
    pub fn save(&mut self, form: &Form) -> Result<String, String> {
        let saved = Fields::open(&self.stored)?;
        let text = |value: &str| {
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_owned())
        };
        let poll_seconds = match text(&form.poll) {
            Some(value) => Some(poll(&value)?),
            None => None,
        };
        let machine_id = text(&form.machine_id);
        let machine_password = match (&machine_id, text(&form.password)) {
            (None, _) => None,
            (Some(_id), Some(password)) => Some(password),
            (Some(_id), None) => saved.machine_password.clone(),
        };
        let fields = Fields {
            url: text(&form.url),
            key: match text(&form.key) {
                Some(key) => Some(key),
                None => saved.key.clone(),
            },
            ca_file: text(&form.ca_file),
            machine_id,
            machine_password,
            poll_seconds,
        };
        let Some(settings) = effective(&self.environment, &fields, &self.config_dir)? else {
            return Err("the bouncer needs a LAPI address and a bouncer key".to_owned());
        };
        if let Some(path) = &settings.ca_file {
            crate::tls::trusting(path)?;
        }
        fields.save(&self.stored)?;
        self.wake()?;
        Ok(describe(&settings))
    }

    /// Removes the saved settings; those the environment sets stay.
    pub fn remove(&mut self) -> Result<(), String> {
        Fields::default().save(&self.stored)?;
        self.wake()
    }

    /// Whether any settings are saved to remove.
    pub fn saved(&self) -> Result<bool, String> {
        Ok(Fields::open(&self.stored)? != Fields::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn decision(id: i64, kind: &str, scope: &str, value: &str, duration: &str) -> Decision {
        Decision {
            id,
            origin: "crowdsec".to_owned(),
            kind: kind.to_owned(),
            scope: scope.to_owned(),
            value: value.to_owned(),
            duration: duration.to_owned(),
            scenario: "crowdsecurity/ssh-bf".to_owned(),
        }
    }

    fn net(text: &str) -> Network {
        Network::parse(text).unwrap()
    }

    fn pulled(new: Vec<Decision>, deleted: Vec<Decision>) -> Pulled {
        Pulled {
            new: Some(new),
            deleted: Some(deleted),
        }
    }

    #[test]
    fn go_durations_read_as_seconds_rounded_away_from_zero() {
        for (text, seconds) in [
            ("3h59m58s", 14_398),
            ("1.5s", 2),
            ("-1m2s", -62),
            ("0", 0),
            ("0s", 0),
            ("500ms", 1),
            ("2h", 7_200),
            ("1h30m", 5_400),
            ("87599h59m59s", 315_359_999),
            ("1.5h", 5_400),
            ("+4s", 4),
        ] {
            assert_eq!(duration_seconds(text).unwrap(), seconds, "{text}");
        }
        for text in ["", "abc", "5", "1x", "-", "1h-2m", ".s", "1.2.3s"] {
            assert!(duration_seconds(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_pull_adds_bans_and_drops_the_deleted_by_decision() {
        let mut decisions = Decisions::default();
        let taken = decisions.take(
            pulled(
                vec![
                    decision(1, "ban", "Ip", "192.0.2.7", "4h"),
                    decision(2, "ban", "Ip", "192.0.2.7", "1h"),
                    decision(3, "captcha", "Ip", "192.0.2.8", "4h"),
                    decision(4, "ban", "Country", "CN", "4h"),
                    decision(5, "ban", "Range", "198.51.100.0/24", "-3s"),
                    decision(6, "ban", "range", "2001:db8::/64", "30m"),
                    decision(7, "ban", "Ip", "nonsense", "4h"),
                ],
                Vec::new(),
            ),
            true,
            1_000,
        );
        assert_eq!((taken.added, taken.skipped, taken.unreadable), (3, 3, 1));
        assert!(taken.problem.unwrap().contains("decision 7"));
        assert_eq!(decisions.blocked(1_000), 2);
        let removed = decisions.take(
            pulled(
                Vec::new(),
                vec![decision(1, "ban", "Ip", "192.0.2.7", "-1s")],
            ),
            false,
            1_001,
        );
        assert_eq!(removed.removed, 1);
        let still = decisions.blocking("192.0.2.7".parse().unwrap(), 1_001);
        assert_eq!(still.len(), 1, "decision 2 still bans the address");
        assert_eq!(still[0].until, 1_000 + 3_600);
        let restart = decisions.take(pulled(Vec::new(), Vec::new()), true, 1_002);
        assert_eq!(restart.removed, 2);
        assert_eq!(decisions.blocked(1_002), 0);
    }

    #[test]
    fn a_lapi_response_with_null_lists_reads_as_empty() {
        let pulled: Pulled = serde_json::from_str(
            r#"{"new": null, "deleted": [{"duration":"-2s","id":9,"origin":"CAPI","scenario":"ssh","scope":"Ip","type":"ban","uuid":"x","value":"192.0.2.1"}]}"#,
        )
        .unwrap();
        assert_eq!(pulled.new, None);
        assert_eq!(pulled.deleted.unwrap()[0].id, 9);
    }

    #[test]
    fn the_layout_keeps_each_network_once_and_none_inside_another() {
        let mut decisions = Decisions::default();
        decisions.take(
            pulled(
                vec![
                    decision(1, "ban", "Range", "10.1.0.0/16", "1h"),
                    decision(2, "ban", "Ip", "10.1.2.3", "2h"),
                    decision(3, "ban", "Range", "10.1.4.0/24", "30m"),
                    decision(4, "ban", "Ip", "10.2.0.1", "1h"),
                    decision(5, "ban", "Ip", "10.2.0.1", "3h"),
                    decision(6, "ban", "Range", "2001:db8::/48", "1h"),
                    decision(7, "ban", "Ip", "2001:db8::1", "1h"),
                    decision(8, "ban", "Range", "10.1.0.0/16", "1h"),
                ],
                Vec::new(),
            ),
            true,
            0,
        );
        let layout = decisions.layout(0);
        let elements: Vec<(String, u64)> = layout
            .elements
            .iter()
            .map(|(network, until)| (network.to_string(), *until))
            .collect();
        assert_eq!(
            elements,
            [
                ("10.1.0.0/16".to_owned(), 3_600),
                ("10.2.0.1/32".to_owned(), 10_800),
                ("2001:db8::/48".to_owned(), 3_600),
            ]
        );
        assert_eq!(
            layout.next_change,
            Some(3_600),
            "10.1.2.3 outlasts the /16 that hides it"
        );
        assert_eq!(decisions.prune(3_600), 6);
        let after = decisions.layout(3_600);
        assert!(after.elements.contains_key(&net("10.1.2.3/32")));
        assert_eq!(after.next_change, None);
    }

    fn until(until: u64) -> Kept {
        Kept {
            until,
            expires: until,
        }
    }

    #[test]
    fn changes_add_new_elements_and_delete_those_gone_while_they_last() {
        let mut loaded = Loaded::new();
        loaded.insert(net("192.0.2.7/32"), until(2_000));
        loaded.insert(net("192.0.2.8/32"), until(2_000));
        loaded.insert(net("192.0.2.9/32"), until(900));
        loaded.insert(net("2001:db8::/64"), until(5_000));
        let mut wanted = Elements::new();
        wanted.insert(net("192.0.2.7/32"), 2_000);
        wanted.insert(net("192.0.2.8/32"), 4_000);
        wanted.insert(net("198.51.100.0/24"), 1_060);
        let (commands, after) = changes(&loaded, &wanted, 1_000, Backend::Nftables).unwrap();
        assert_eq!(
            commands,
            "delete element inet vpn_gateway crowdsec4 { 192.0.2.8/32 }\n\
             delete element inet vpn_gateway crowdsec6 { 2001:db8::/64 }\n\
             add element inet vpn_gateway crowdsec4 { 192.0.2.8/32 timeout 3000s, 198.51.100.0/24 timeout 60s }\n"
        );
        assert_eq!(after, reload(&wanted, 1_000, Backend::Nftables).1);
        assert_eq!(changes(&after, &wanted, 1_000, Backend::Nftables), None);
        let (commands, after) = changes(&loaded, &wanted, 1_000, Backend::Iptables).unwrap();
        assert_eq!(
            commands,
            "del crowdsec4 192.0.2.8/32\n\
             del crowdsec6 2001:db8::/64\n\
             add crowdsec4 192.0.2.8/32 timeout 3000\n\
             add crowdsec4 198.51.100.0/24 timeout 60\n"
        );
        assert_eq!(changes(&after, &wanted, 1_000, Backend::Iptables), None);
    }

    #[test]
    fn a_ban_longer_than_a_timeout_goes_in_again_past_half_of_it() {
        let year = longest_timeout(Backend::Nftables);
        let mut wanted = Elements::new();
        wanted.insert(net("192.0.2.7/32"), 3 * year);
        let (commands, loaded) = reload(&wanted, 0, Backend::Nftables);
        assert!(
            commands.contains(&format!("192.0.2.7/32 timeout {year}s")),
            "{commands}"
        );
        assert_eq!(
            loaded[&net("192.0.2.7/32")],
            Kept {
                until: 3 * year,
                expires: year
            }
        );
        assert_eq!(changes(&loaded, &wanted, year / 2, Backend::Nftables), None);
        let (commands, after) = changes(&loaded, &wanted, year / 2 + 1, Backend::Nftables).unwrap();
        assert_eq!(
            commands,
            format!(
                "delete element inet vpn_gateway crowdsec4 {{ 192.0.2.7/32 }}\n\
                 add element inet vpn_gateway crowdsec4 {{ 192.0.2.7/32 timeout {year}s }}\n"
            )
        );
        assert_eq!(after[&net("192.0.2.7/32")].expires, year / 2 + 1 + year);
    }

    #[test]
    fn a_long_list_loads_in_lines_of_a_thousand() {
        let mut wanted = Elements::new();
        for host in 0..1_001u32 {
            let address = std::net::Ipv4Addr::from(0x0a00_0000 + host);
            wanted.insert(Network::host(IpAddr::V4(address)), 100);
        }
        let (commands, _loaded) = reload(&wanted, 0, Backend::Nftables);
        let lines: Vec<&str> = commands.lines().collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0], "flush set inet vpn_gateway crowdsec4");
        assert_eq!(lines[1], "flush set inet vpn_gateway crowdsec6");
        assert_eq!(lines[2].matches("timeout 100s").count(), 1_000);
        assert_eq!(
            lines[3],
            "add element inet vpn_gateway crowdsec4 { 10.0.3.232/32 timeout 100s }"
        );
        assert_eq!(
            clear(Backend::Nftables),
            "flush set inet vpn_gateway crowdsec4\nflush set inet vpn_gateway crowdsec6\n"
        );
    }

    #[test]
    fn ipset_sets_are_made_for_every_ban_then_filled_one_line_each() {
        let mut wanted = Elements::new();
        wanted.insert(net("192.0.2.7/32"), 100);
        wanted.insert(net("2001:db8::/64"), 50);
        let (commands, loaded) = reload(&wanted, 0, Backend::Iptables);
        assert_eq!(
            commands,
            "create crowdsec4 hash:net family inet timeout 0 maxelem 4294967295\n\
             create crowdsec6 hash:net family inet6 timeout 0 maxelem 4294967295\n\
             flush crowdsec4\n\
             flush crowdsec6\n\
             add crowdsec4 192.0.2.7/32 timeout 100\n\
             add crowdsec6 2001:db8::/64 timeout 50\n"
        );
        assert_eq!(loaded, reload(&wanted, 0, Backend::Nftables).1);
        assert!(
            clear(Backend::Iptables).ends_with("flush crowdsec4\nflush crowdsec6\n"),
            "{}",
            clear(Backend::Iptables)
        );
    }

    #[test]
    fn an_ipset_timeout_stops_at_the_kernels_longest_and_goes_in_again_past_half() {
        let longest = longest_timeout(Backend::Iptables);
        assert_eq!(longest, 2_147_483);
        let mut wanted = Elements::new();
        wanted.insert(net("192.0.2.7/32"), 3 * longest);
        let (commands, loaded) = reload(&wanted, 0, Backend::Iptables);
        assert!(
            commands.ends_with(&format!("add crowdsec4 192.0.2.7/32 timeout {longest}\n")),
            "{commands}"
        );
        assert_eq!(loaded[&net("192.0.2.7/32")].expires, longest);
        // Due once less than half the timeout, rounded down, is left.
        let half_left = longest - longest / 2;
        assert_eq!(
            changes(&loaded, &wanted, half_left, Backend::Iptables),
            None
        );
        let (commands, _after) =
            changes(&loaded, &wanted, half_left + 1, Backend::Iptables).unwrap();
        assert_eq!(
            commands,
            format!("del crowdsec4 192.0.2.7/32\nadd crowdsec4 192.0.2.7/32 timeout {longest}\n")
        );
    }

    #[test]
    fn a_ban_on_a_whole_family_goes_into_ipset_as_its_two_halves() {
        let mut wanted = Elements::new();
        wanted.insert(net("0.0.0.0/0"), 100);
        wanted.insert(net("::/0"), 100);
        let (commands, loaded) = reload(&wanted, 0, Backend::Iptables);
        assert!(
            commands.ends_with(
                "add crowdsec4 0.0.0.0/1 timeout 100\n\
                 add crowdsec4 128.0.0.0/1 timeout 100\n\
                 add crowdsec6 ::/1 timeout 100\n\
                 add crowdsec6 8000::/1 timeout 100\n"
            ),
            "{commands}"
        );
        let (commands, _after) = changes(&loaded, &Elements::new(), 50, Backend::Iptables).unwrap();
        assert_eq!(
            commands,
            "del crowdsec4 0.0.0.0/1\ndel crowdsec4 128.0.0.0/1\ndel crowdsec6 ::/1\ndel crowdsec6 8000::/1\n"
        );
        let (commands, _loaded) = reload(&wanted, 0, Backend::Nftables);
        assert!(
            commands.contains("{ 0.0.0.0/0 timeout 100s }"),
            "{commands}"
        );
    }

    #[test]
    fn the_environment_sets_each_field_it_names() {
        let get = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _value)| *key == name)
                    .map(|(_key, value)| OsString::from(value))
            }
        };
        let environment = Fields::from_env(&get(&[
            (URL_VARIABLE, " http://crowdsec:8080/ "),
            (POLL_VARIABLE, "30"),
        ]))
        .unwrap();
        let stored = Fields {
            url: Some("http://elsewhere:8080".to_owned()),
            key: Some("abc123".to_owned()),
            poll_seconds: Some(5),
            ..Fields::default()
        };
        let config = Path::new("/config");
        let settings = effective(&environment, &stored, config).unwrap().unwrap();
        assert_eq!(settings.url, "http://crowdsec:8080");
        assert_eq!((settings.key.as_str(), settings.poll), ("abc123", 30));
        assert_eq!(settings.machine, None);
        assert_eq!(
            effective(&Fields::default(), &Fields::default(), config).unwrap(),
            None
        );
        assert!(Fields::from_env(&get(&[(POLL_VARIABLE, "0")])).is_err());
        let half = Fields {
            machine_id: Some("vpn".to_owned()),
            ..stored.clone()
        };
        assert!(
            effective(&Fields::default(), &half, config)
                .unwrap_err()
                .contains("no password")
        );
        let outside = Fields {
            ca_file: Some("/etc/ssl/ca.pem".to_owned()),
            ..stored
        };
        assert!(
            effective(&Fields::default(), &outside, config)
                .unwrap_err()
                .contains("under /config")
        );
    }

    #[test]
    fn lapi_addresses_and_keys_are_checked() {
        assert_eq!(
            lapi_url("https://lapi.example:8080//").unwrap(),
            "https://lapi.example:8080"
        );
        for bad in [
            "crowdsec:8080",
            "http://",
            "http:///x",
            "http://a b",
            "http://a?x=1",
        ] {
            assert!(lapi_url(bad).is_err(), "{bad}");
        }
        assert!(check_key("abc 123").unwrap_err().contains("7 characters"));
        assert!(check_key("").is_err());
        assert_eq!(poll("10").unwrap(), 10);
        assert!(poll("ten").is_err());
    }

    #[test]
    fn settings_saved_on_the_page_read_back_and_none_removes_the_file() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        assert_eq!(Fields::open(&path).unwrap(), Fields::default());
        let fields = Fields {
            url: Some("http://crowdsec:8080".to_owned()),
            key: Some("abc123".to_owned()),
            machine_id: Some("vpn".to_owned()),
            machine_password: Some("secret".to_owned()),
            ..Fields::default()
        };
        fields.save(&path).unwrap();
        assert_eq!(Fields::open(&path).unwrap(), fields);
        Fields::default().save(&path).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn a_report_is_an_alert_with_a_ban_of_the_block() {
        let report = Report {
            network: "198.51.100.9/32".to_owned(),
            at: 1_234_567_890,
            seconds: 86_400,
            bans: 3,
            reason: "banned 3 times within 1 day".to_owned(),
        };
        let ipv4 = alert(&report).unwrap();
        assert_eq!(ipv4["scenario"], SCENARIO);
        assert_eq!(ipv4["events_count"], 3);
        assert_eq!(ipv4["start_at"], "2009-02-13T23:31:30Z");
        assert_eq!(ipv4["source"]["scope"], "Ip");
        assert_eq!(ipv4["source"]["ip"], "198.51.100.9");
        assert_eq!(
            ipv4["decisions"][0],
            json!({
                "duration": "86400s",
                "origin": ORIGIN,
                "scenario": SCENARIO,
                "scope": "Ip",
                "type": "ban",
                "value": "198.51.100.9",
            })
        );
        let v6 = alert(&Report {
            network: "2001:db8:4:2::/64".to_owned(),
            ..report
        })
        .unwrap();
        assert_eq!(v6["source"]["scope"], "Range");
        assert_eq!(v6["source"]["range"], "2001:db8:4:2::/64");
        assert_eq!(v6["decisions"][0]["value"], "2001:db8:4:2::/64");
    }

    fn bouncer(dir: &TestDir, environment: Fields, firewall: Option<Backend>) -> Bouncer {
        Bouncer::new(
            environment,
            dir.path().join(FILE),
            dir.path().to_owned(),
            firewall,
            None,
        )
    }

    fn form(url: &str, key: &str, machine_id: &str, password: &str) -> Form {
        Form {
            url: url.to_owned(),
            key: key.to_owned(),
            machine_id: machine_id.to_owned(),
            password: password.to_owned(),
            ..Form::default()
        }
    }

    fn pull_of(job: Job) -> (Settings, bool, Vec<Report>) {
        match job {
            Job::Pull {
                settings,
                startup,
                reports,
                firewall: _,
            } => (settings, startup, reports),
            Job::Idle { clear } => panic!("the bouncer is idle (clear: {clear:?})"),
        }
    }

    #[test]
    fn the_bouncer_starts_with_a_full_pull_and_then_takes_changes() {
        let dir = TestDir::new();
        let mut bouncer = bouncer(&dir, Fields::default(), Some(Backend::Nftables));
        assert_eq!(bouncer.job(), Job::Idle { clear: None });
        bouncer
            .save(&form("http://crowdsec:8080", "abc123", "", ""))
            .unwrap();
        let (settings, startup, _reports) = pull_of(bouncer.job());
        assert!(startup);
        let load = bouncer.absorb(
            settings.clone(),
            true,
            Backend::Nftables,
            pulled(
                vec![decision(1, "ban", "Ip", "192.0.2.7", "1h")],
                Vec::new(),
            ),
            100,
        );
        assert_eq!(load.summary, "loaded 1 decision");
        assert!(load.commands.unwrap().starts_with("flush set"));
        bouncer.loaded(100, load.after, Ok(load.summary));
        let (settings, startup, _reports) = pull_of(bouncer.job());
        assert!(!startup);
        let load = bouncer.absorb(
            settings,
            false,
            Backend::Nftables,
            pulled(
                vec![decision(2, "ban", "Ip", "192.0.2.8", "1h")],
                vec![decision(1, "ban", "Ip", "192.0.2.7", "-1s")],
            ),
            110,
        );
        assert_eq!(load.summary, "1 decision new, 1 ended");
        assert_eq!(
            load.commands.unwrap(),
            "delete element inet vpn_gateway crowdsec4 { 192.0.2.7/32 }\n\
             add element inet vpn_gateway crowdsec4 { 192.0.2.8/32 timeout 3600s }\n"
        );
        bouncer.loaded(110, load.after, Err("nft refused it".to_owned()));
        assert!(pull_of(bouncer.job()).1, "a failed load starts over");
        bouncer.remove().unwrap();
        assert_eq!(bouncer.job(), Job::Idle { clear: None });
    }

    #[test]
    fn with_legacy_iptables_the_bouncer_pulls_into_ipset_and_clears_it_when_removed() {
        let dir = TestDir::new();
        let mut bouncer = bouncer(&dir, Fields::default(), Some(Backend::Iptables));
        bouncer
            .save(&form("http://crowdsec:8080", "abc123", "", ""))
            .unwrap();
        let job = bouncer.job();
        let Job::Pull {
            settings, firewall, ..
        } = job
        else {
            panic!("the bouncer is idle: {job:?}");
        };
        assert_eq!(firewall, Backend::Iptables);
        let load = bouncer.absorb(
            settings,
            true,
            firewall,
            pulled(
                vec![decision(1, "ban", "Ip", "192.0.2.7", "1h")],
                Vec::new(),
            ),
            100,
        );
        assert!(
            load.commands.as_deref().is_some_and(
                |commands| commands.ends_with("add crowdsec4 192.0.2.7/32 timeout 3600\n")
            ),
            "{load:?}"
        );
        bouncer.loaded(100, load.after, Ok(load.summary));
        assert!(bouncer.view(100).firewall);
        bouncer.remove().unwrap();
        assert_eq!(
            bouncer.job(),
            Job::Idle {
                clear: Some(Backend::Iptables)
            }
        );
    }

    #[test]
    fn without_a_firewall_the_bouncer_stays_idle() {
        let dir = TestDir::new();
        let mut bouncer = bouncer(&dir, Fields::default(), None);
        bouncer
            .save(&form("http://crowdsec:8080", "abc123", "", ""))
            .unwrap();
        assert_eq!(bouncer.job(), Job::Idle { clear: None });
        assert!(!bouncer.view(0).firewall);
    }

    #[test]
    fn the_form_keeps_a_saved_key_and_password_and_the_view_shows_neither() {
        let dir = TestDir::new();
        let environment = Fields {
            poll_seconds: Some(30),
            ..Fields::default()
        };
        let mut bouncer = bouncer(&dir, environment, Some(Backend::Nftables));
        assert!(
            bouncer
                .save(&form("http://crowdsec:8080", "", "", ""))
                .unwrap_err()
                .contains("needs a LAPI address and a bouncer key")
        );
        let said = bouncer
            .save(&form("http://crowdsec:8080", "abc123", "vpn", "secret"))
            .unwrap();
        assert_eq!(
            said,
            "the CrowdSec LAPI at http://crowdsec:8080, pulled every 30 s, reporting as machine vpn"
        );
        bouncer
            .save(&form("http://crowdsec:8081", "", "vpn", ""))
            .unwrap();
        let saved = Fields::open(&dir.path().join(FILE)).unwrap();
        assert_eq!(saved.key.as_deref(), Some("abc123"));
        assert_eq!(saved.machine_password.as_deref(), Some("secret"));
        let view = bouncer.view(0);
        assert!(view.on && view.key_set && view.password_set);
        assert_eq!((view.url.as_str(), view.poll), ("http://crowdsec:8081", 30));
        assert!(view.locked.poll && !view.locked.url);
        let shown = serde_json::to_string(&view).unwrap();
        assert!(!shown.contains("abc123") && !shown.contains("secret"));
        bouncer
            .save(&form("http://crowdsec:8081", "", "", "ignored"))
            .unwrap();
        assert_eq!(
            Fields::open(&dir.path().join(FILE))
                .unwrap()
                .machine_password,
            None
        );
        assert!(bouncer.saved().unwrap());
        bouncer.remove().unwrap();
        assert!(!bouncer.saved().unwrap());
    }

    #[test]
    fn reports_wait_for_a_machine_login_and_go_again_after_a_passing_failure() {
        let dir = TestDir::new();
        let mut bouncer = bouncer(&dir, Fields::default(), Some(Backend::Nftables));
        let report = Report {
            network: "198.51.100.9/32".to_owned(),
            at: 0,
            seconds: 3_600,
            bans: 3,
            reason: "banned 3 times within 1 day".to_owned(),
        };
        bouncer
            .save(&form("http://crowdsec:8080", "abc123", "", ""))
            .unwrap();
        bouncer.queue(report.clone()).unwrap();
        assert!(pull_of(bouncer.job()).2.is_empty(), "no machine, no report");
        bouncer
            .save(&form("http://crowdsec:8080", "", "vpn", "secret"))
            .unwrap();
        bouncer.queue(report.clone()).unwrap();
        let (_settings, _startup, reports) = pull_of(bouncer.job());
        assert_eq!(reports, std::slice::from_ref(&report));
        bouncer.reported(
            5,
            vec![(
                report.clone(),
                Err(Unsent {
                    again: true,
                    why: "the LAPI did not respond".to_owned(),
                }),
            )],
        );
        assert_eq!(bouncer.view(5).waiting, 1);
        let (_settings, _startup, reports) = pull_of(bouncer.job());
        bouncer.reported(6, vec![(reports[0].clone(), Ok(Reported::Sent))]);
        let view = bouncer.view(6);
        assert_eq!(view.waiting, 0);
        assert_eq!(
            view.last_report,
            Some((6, Ok("reported the block of 198.51.100.9".to_owned())))
        );
    }
}
