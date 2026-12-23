//! The network scan's probes and what their replies show: the addresses a
//! scan covers, an ICMP echo request and its reply, a reverse DNS (PTR)
//! query and its reply, and a NetBIOS node status query and the
//! workstation name in its reply.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::exclusive::Exclusive;
use crate::net::Network;

/// What a scan probes, and how.
pub struct Plan {
    pub network: Network,
    pub ports: Vec<u16>,
    /// Probes a second; none to send as fast as the sockets go.
    pub rate: Option<u32>,
    /// How long each probe waits for its reply.
    pub wait: Duration,
    /// The resolver reverse lookups go to; none to make none.
    pub resolver: Option<IpAddr>,
}

/// A host that replied to a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Found {
    pub address: IpAddr,
    /// Whether it replied to the echo request.
    pub pinged: bool,
    /// Its open ports from the plan's list.
    pub open: Vec<u16>,
    /// Its name in reverse DNS.
    pub dns_name: Option<String>,
    /// Its NetBIOS workstation name.
    pub netbios_name: Option<String>,
}

/// What a scan reports as it goes.
pub enum Step {
    /// One more address has had every probe.
    Probed,
    Found(Found),
    /// A reply or a query went wrong without stopping the scan.
    Problem(String),
}

/// What runs a scan, on a thread of its own: the scanner on Linux, a
/// stand-in elsewhere. It writes each step into the progress, sets the
/// progress's state when it ends, and ends early once the flag is set.
pub type Engine = fn(Plan, Arc<AtomicBool>, Arc<Exclusive<Progress>>);

/// A scan the helper started: the progress its thread writes, and the flag
/// that stops it.
pub struct Running {
    pub progress: Arc<Exclusive<Progress>>,
    pub stop: Arc<AtomicBool>,
}

/// The engine of the development server and the tests: of the network's
/// addresses, the first replies as a router and the fifteenth as a printer,
/// and every address counts as probed, unless the flag stops it first.
#[cfg(any(test, debug_assertions))]
pub fn sample_engine(plan: Plan, stop: Arc<AtomicBool>, progress: Arc<Exclusive<Progress>>) {
    let found = |address: IpAddr, index: usize| match index {
        0 => Some(Found {
            address,
            pinged: true,
            open: vec![22, 53, 443],
            dns_name: Some("router.lab.example".to_owned()),
            netbios_name: None,
        }),
        14 => Some(Found {
            address,
            pinged: false,
            open: vec![80, 443],
            dns_name: None,
            netbios_name: Some("LAB-PRINTER".to_owned()),
        }),
        _ => None,
    };
    let mut progress = match progress.claim() {
        Ok(progress) => progress,
        Err(broken) => {
            eprintln!("ocpanel: the sample scan's progress is unusable after a failure: {broken}");
            return;
        }
    };
    for (index, address) in Hosts::of(&plan.network).enumerate() {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            progress.state = State::Stopped;
            return;
        }
        if let Some(found) = found(address, index) {
            progress.step(Step::Found(found));
        }
        progress.step(Step::Probed);
    }
    progress.state = State::Finished;
}

/// The first nameserver the text of /etc/resolv.conf names, without a
/// zone index; none when it names none.
pub fn first_nameserver(text: &str) -> Result<Option<IpAddr>, String> {
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(written) = words.next() else {
            continue;
        };
        let address = match written.split_once('%') {
            Some((address, _zone)) => address,
            None => written,
        };
        return address.parse().map(Some).map_err(|error| {
            format!("it names the nameserver '{written}', which is not an address: {error}")
        });
    }
    Ok(None)
}

/// The file in the data directory with the scan settings.
pub const SETTINGS_FILE: &str = "scan-settings.json";

/// The ports a scan tries unless an admin sets others: common services.
pub const DEFAULT_PORTS: [u16; 11] = [21, 22, 23, 53, 80, 139, 443, 445, 3389, 8080, 8443];

/// How long each probe waits for its reply unless an admin sets otherwise.
pub const DEFAULT_WAIT_SECONDS: u32 = 2;

/// How an admin set scans to run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Probes a second; none to send as fast as the server can.
    #[serde(default)]
    pub rate: Option<u32>,
    /// The TCP ports each address is tried on.
    pub ports: Vec<u16>,
    /// How long each probe waits for its reply, in seconds.
    pub wait_seconds: u32,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            rate: None,
            ports: DEFAULT_PORTS.to_vec(),
            wait_seconds: DEFAULT_WAIT_SECONDS,
        }
    }
}

impl Settings {
    /// The settings stored at `path`, or the defaults when there is none.
    pub fn open(path: &std::path::Path) -> Result<Settings, String> {
        match std::fs::read(path) {
            Ok(bytes) => {
                let settings: Settings = serde_json::from_slice(&bytes)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                settings.check()?;
                Ok(settings)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }

    /// Refuses settings a scan cannot run by: a rate of no probes, a wait
    /// of no time, port 0, or a port listed twice.
    pub fn check(&self) -> Result<(), String> {
        if self.rate == Some(0) {
            return Err("a scan's rate must be at least 1 probe a second".to_owned());
        }
        if self.wait_seconds == 0 {
            return Err("a probe must wait at least 1 s for its reply".to_owned());
        }
        let mut seen = std::collections::BTreeSet::new();
        for port in &self.ports {
            if *port == 0 {
                return Err("port 0 cannot be tried".to_owned());
            }
            if !seen.insert(*port) {
                return Err(format!("port {port} is listed twice"));
            }
        }
        Ok(())
    }

    /// Stores the settings at `path`, readable by root only.
    pub fn save(&self, path: &std::path::Path) -> Result<(), String> {
        self.check()?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| format!("the scan settings could not be encoded: {error}"))?;
        crate::files::write_private(path, &bytes)
    }
}

/// A u128 as its decimal text.
mod u128_text {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Where a scan stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Running,
    Stopped,
    Finished,
    /// The scan ended early, for this reason.
    Failed(String),
}

/// A scan's progress and what it found so far.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    /// The network scanned, as written.
    pub network: String,
    /// The admin who started it, and when, in Unix seconds.
    pub by: String,
    pub started: u64,
    /// The addresses it covers, and how many have had every probe, as
    /// decimal text in messages, since the tagged enums they travel in buffer
    /// numbers no wider than 64 bits.
    #[serde(with = "u128_text")]
    pub total: u128,
    #[serde(with = "u128_text")]
    pub probed: u128,
    pub found: Vec<Found>,
    /// How many replies or queries went wrong without stopping it, and the
    /// first of them; each also goes to the container log.
    pub problems: u64,
    pub first_problem: Option<String>,
    pub state: State,
}

impl Progress {
    /// A scan of `network` that `by` starts at `now`.
    pub fn start(network: Network, by: &str, now: u64) -> Progress {
        Progress {
            network: network.to_string(),
            by: by.to_owned(),
            started: now,
            total: address_count(&network),
            probed: 0,
            found: Vec::new(),
            problems: 0,
            first_problem: None,
            state: State::Running,
        }
    }

    /// Takes in what the scan reported.
    pub fn step(&mut self, step: Step) {
        match step {
            Step::Probed => self.probed += 1,
            Step::Found(found) => self.found.push(found),
            Step::Problem(problem) => {
                self.problems += 1;
                if self.first_problem.is_none() {
                    self.first_problem = Some(problem);
                }
            }
        }
    }
}

/// ICMP's echo request and reply types, for IPv4 and for IPv6.
const ECHO_REQUEST_V4: u8 = 8;
const ECHO_REPLY_V4: u8 = 0;
const ECHO_REQUEST_V6: u8 = 128;
const ECHO_REPLY_V6: u8 = 129;

/// What an echo request contains after its header.
const ECHO_PAYLOAD: &[u8; 8] = b"ocpanel\0";

/// DNS's PTR record type and its Internet class.
const TYPE_PTR: u16 = 12;
const CLASS_IN: u16 = 1;

/// NetBIOS's node status record type.
const TYPE_NBSTAT: u16 = 0x21;

/// A NetBIOS name entry's group flag.
const NAME_GROUP: u16 = 0x8000;

/// The first and last addresses a scan of `network` probes, as numbers:
/// every address of an IPv4 network but its network and broadcast
/// addresses, unless it has two or fewer; every address of an IPv6
/// network but its first, the subnet-router anycast address, unless it
/// has one.
fn host_span(network: &Network) -> (u128, u128) {
    let (first, last) = match network.edges() {
        (IpAddr::V4(first), IpAddr::V4(last)) => {
            (u128::from(u32::from(first)), u128::from(u32::from(last)))
        }
        (IpAddr::V6(first), IpAddr::V6(last)) => (u128::from(first), u128::from(last)),
        (IpAddr::V4(first), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(first)) => {
            let only = u128::from(u32::from(first));
            return (only, only);
        }
    };
    match (network.is_ipv4(), last - first) {
        (true, 0 | 1) | (false, 0) => (first, last),
        (true, _) => (first + 1, last - 1),
        (false, _) => (first + 1, last),
    }
}

/// How many addresses a scan of `network` probes.
pub fn address_count(network: &Network) -> u128 {
    let (first, last) = host_span(network);
    last - first + 1
}

/// The addresses a scan of a network probes, in order.
pub struct Hosts {
    next: u128,
    last: u128,
    v4: bool,
    done: bool,
}

impl Hosts {
    pub fn of(network: &Network) -> Hosts {
        let (next, last) = host_span(network);
        Hosts {
            next,
            last,
            v4: network.is_ipv4(),
            done: false,
        }
    }
}

impl Iterator for Hosts {
    type Item = IpAddr;

    fn next(&mut self) -> Option<IpAddr> {
        if self.done {
            return None;
        }
        // An IPv4 span lies within 32 bits, so the mask keeps every bit.
        let address = match self.v4 {
            true => IpAddr::V4(Ipv4Addr::from((self.next & 0xffff_ffff) as u32)),
            false => IpAddr::V6(Ipv6Addr::from(self.next)),
        };
        match self.next < self.last {
            true => self.next += 1,
            false => self.done = true,
        }
        Some(address)
    }
}

/// The ones' complement sum of `data` as 16-bit big-endian words, folded
/// and complemented: the Internet checksum.
fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in data.chunks(2) {
        let word = match pair {
            [high, low] => u16::from_be_bytes([*high, *low]),
            [high] => u16::from_be_bytes([*high, 0]),
            _ => 0,
        };
        sum += u32::from(word);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An echo request with `id` and `sequence`: for IPv4 with its checksum,
/// for IPv6 with none, since the kernel fills an ICMPv6 checksum in.
pub fn echo_request(v6: bool, id: u16, sequence: u16) -> Vec<u8> {
    let kind = match v6 {
        true => ECHO_REQUEST_V6,
        false => ECHO_REQUEST_V4,
    };
    let mut packet = vec![kind, 0, 0, 0];
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(ECHO_PAYLOAD);
    if !v6 {
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

/// The id and sequence of the echo reply `packet` contains: for IPv4 after
/// the IP header a raw socket reads with it, for IPv6 alone. None for any
/// other ICMP message.
pub fn echo_reply(v6: bool, packet: &[u8]) -> Option<(u16, u16)> {
    let (message, reply) = match v6 {
        true => (packet, ECHO_REPLY_V6),
        false => {
            let header = usize::from(packet.first()? & 0x0f) * 4;
            (packet.get(header..)?, ECHO_REPLY_V4)
        }
    };
    match message {
        [
            kind,
            0,
            _,
            _,
            id_high,
            id_low,
            sequence_high,
            sequence_low,
            ..,
        ] if *kind == reply => Some((
            u16::from_be_bytes([*id_high, *id_low]),
            u16::from_be_bytes([*sequence_high, *sequence_low]),
        )),
        _ => None,
    }
}

/// The name a PTR query for `address` asks about: the address's octets, or
/// for IPv6 its nibbles, in reverse, under in-addr.arpa or ip6.arpa.
pub fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut name = String::new();
            for byte in v6.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

/// A DNS query numbered `id` for the PTR record of `address`, asking for
/// recursion.
pub fn ptr_query(id: u16, address: IpAddr) -> Vec<u8> {
    let mut packet = Vec::with_capacity(96);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    // A reverse name's labels are a number of up to three digits, a nibble,
    // "in-addr", "ip6" or "arpa", each far shorter than a byte counts.
    for label in reverse_name(address).split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&TYPE_PTR.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    packet
}

/// The two bytes of `packet` at `at`, big-endian.
fn word(packet: &[u8], at: usize) -> Result<u16, String> {
    match packet.get(at..at + 2) {
        Some([high, low]) => Ok(u16::from_be_bytes([*high, *low])),
        Some(_) | None => Err(format!(
            "a reply of {} bytes ends before byte {}",
            packet.len(),
            at + 2
        )),
    }
}

/// The domain name at `at` in `packet`, following compression pointers,
/// and where the name's own bytes end.
fn name_at(packet: &[u8], at: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut position = at;
    let mut end = None;
    for _ in 0..128 {
        let length = *packet
            .get(position)
            .ok_or_else(|| format!("a name runs past the reply's end at byte {position}"))?;
        match length {
            0 => {
                let end = match end {
                    Some(end) => end,
                    None => position + 1,
                };
                return Ok((labels.join("."), end));
            }
            pointer if pointer & 0xc0 == 0xc0 => {
                let target = usize::from(word(packet, position)? & 0x3fff);
                if end.is_none() {
                    end = Some(position + 2);
                }
                position = target;
            }
            length => {
                let start = position + 1;
                let label = packet
                    .get(start..start + usize::from(length))
                    .ok_or_else(|| format!("a label runs past the reply's end at byte {start}"))?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                position = start + usize::from(length);
            }
        }
    }
    Err("a name in the reply points in a loop".to_owned())
}

/// The name the DNS reply `packet` to query `id` gives in its first PTR
/// record; none when it has no PTR record or reports that the name does not
/// exist. A reply to another query, or a malformed one, is an error.
pub fn ptr_name(id: u16, packet: &[u8]) -> Result<Option<String>, String> {
    if word(packet, 0)? != id {
        return Err("the reply is to another query".to_owned());
    }
    let flags = word(packet, 2)?;
    if flags & 0x8000 == 0 {
        return Err("the packet is a query, not a reply".to_owned());
    }
    if flags & 0x000f != 0 {
        return Ok(None);
    }
    let questions = word(packet, 4)?;
    let records = word(packet, 6)?;
    let mut at = 12;
    for _ in 0..questions {
        let (_name, end) = name_at(packet, at)?;
        at = end + 4;
    }
    for _ in 0..records {
        let (_name, end) = name_at(packet, at)?;
        let kind = word(packet, end)?;
        let length = usize::from(word(packet, end + 8)?);
        let data = end + 10;
        if kind == TYPE_PTR {
            let (name, _) = name_at(packet, data)?;
            return Ok(Some(name));
        }
        at = data + length;
    }
    Ok(None)
}

/// A NetBIOS node status query numbered `id`, for the wildcard name.
pub fn nbstat_query(id: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(50);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    packet.push(32);
    let mut name = [0u8; 16];
    name[0] = b'*';
    for byte in name {
        packet.push(b'A' + (byte >> 4));
        packet.push(b'A' + (byte & 0x0f));
    }
    packet.push(0);
    packet.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    packet
}

/// The workstation name the node status reply `packet` to query `id`
/// lists: its first unique name of suffix 0x00, without the padding. None
/// when it lists none; a reply to another query or a malformed one is an
/// error.
pub fn nbstat_name(id: u16, packet: &[u8]) -> Result<Option<String>, String> {
    if word(packet, 0)? != id {
        return Err("the reply is to another query".to_owned());
    }
    let (_name, end) = name_at(packet, 12)?;
    if word(packet, end)? != TYPE_NBSTAT {
        return Ok(None);
    }
    let data = end + 10;
    let count = *packet
        .get(data)
        .ok_or("the node status reply ends before its name count")?;
    for index in 0..usize::from(count) {
        let entry = data + 1 + index * 18;
        let name = packet
            .get(entry..entry + 15)
            .ok_or("the node status reply ends inside its names")?;
        let suffix = *packet
            .get(entry + 15)
            .ok_or("the node status reply ends inside its names")?;
        let flags = word(packet, entry + 16)?;
        if suffix == 0 && flags & NAME_GROUP == 0 {
            let text = String::from_utf8_lossy(name).trim_end().to_owned();
            if !text.is_empty() {
                return Ok(Some(text));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(text: &str) -> Network {
        Network::parse(text).unwrap()
    }

    #[test]
    fn settings_default_to_common_ports_no_rate_and_two_seconds() {
        let dir = crate::testdir::TestDir::new();
        let path = dir.path().join(SETTINGS_FILE);
        let settings = Settings::open(&path).unwrap();
        assert_eq!(settings, Settings::default());
        assert_eq!((settings.rate, settings.wait_seconds), (None, 2));
        assert_eq!(settings.ports.len(), 11);
        let chosen = Settings {
            rate: Some(500),
            ports: vec![22, 443],
            wait_seconds: 5,
        };
        chosen.save(&path).unwrap();
        assert_eq!(Settings::open(&path).unwrap(), chosen);
    }

    #[test]
    fn settings_a_scan_cannot_run_by_are_refused() {
        let refused = |rate, ports: &[u16], wait_seconds| {
            Settings {
                rate,
                ports: ports.to_vec(),
                wait_seconds,
            }
            .check()
            .unwrap_err()
        };
        assert!(refused(Some(0), &[22], 2).contains("at least 1 probe"));
        assert!(refused(None, &[22], 0).contains("at least 1 s"));
        assert!(refused(None, &[0], 2).contains("port 0"));
        assert!(refused(None, &[22, 80, 22], 2).contains("port 22 is listed twice"));
        Settings {
            rate: None,
            ports: Vec::new(),
            wait_seconds: 1,
        }
        .check()
        .unwrap();
    }

    #[test]
    fn progress_counts_addresses_finds_and_problems() {
        let mut progress = Progress::start(network("10.20.0.0/30"), "alex", 100);
        assert_eq!(
            (progress.total, progress.state.clone()),
            (2, State::Running)
        );
        progress.step(Step::Probed);
        progress.step(Step::Problem("the resolver refused".to_owned()));
        progress.step(Step::Problem("the resolver refused again".to_owned()));
        progress.step(Step::Found(Found {
            address: "10.20.0.2".parse().unwrap(),
            pinged: true,
            open: vec![22],
            dns_name: None,
            netbios_name: Some("LAB-PC".to_owned()),
        }));
        progress.step(Step::Probed);
        assert_eq!(
            (progress.probed, progress.found.len(), progress.problems),
            (2, 1, 2)
        );
        assert_eq!(
            progress.first_problem.as_deref(),
            Some("the resolver refused")
        );
        assert_eq!(progress.network, "10.20.0.0/30");
    }

    #[test]
    fn a_scan_covers_the_hosts_of_a_network() {
        assert_eq!(address_count(&network("10.20.0.0/24")), 254);
        assert_eq!(address_count(&network("10.20.0.7/32")), 1);
        assert_eq!(address_count(&network("10.20.0.6/31")), 2);
        assert_eq!(address_count(&network("10.0.0.0/8")), 16_777_214);
        assert_eq!(address_count(&network("fd00::/120")), 255);
        assert_eq!(address_count(&network("fd00::/64")), (1u128 << 64) - 1);
        let hosts: Vec<String> = Hosts::of(&network("10.20.0.0/30"))
            .map(|address| address.to_string())
            .collect();
        assert_eq!(hosts, ["10.20.0.1", "10.20.0.2"]);
        let last: Vec<String> = Hosts::of(&network("255.255.255.255/32"))
            .map(|address| address.to_string())
            .collect();
        assert_eq!(last, ["255.255.255.255"]);
        let v6: Vec<String> = Hosts::of(&network("fd00::/126"))
            .map(|address| address.to_string())
            .collect();
        assert_eq!(v6, ["fd00::1", "fd00::2", "fd00::3"]);
    }

    #[test]
    fn an_echo_request_has_its_id_and_a_valid_checksum() {
        let request = echo_request(false, 0x1234, 7);
        assert_eq!(&request[..2], &[ECHO_REQUEST_V4, 0]);
        assert_eq!(&request[4..8], &[0x12, 0x34, 0, 7]);
        assert_eq!(checksum(&request), 0);
        let v6 = echo_request(true, 0x1234, 7);
        assert_eq!((v6[0], &v6[2..4]), (ECHO_REQUEST_V6, &[0u8, 0][..]));
    }

    #[test]
    fn an_echo_reply_is_read_past_the_ip_header() {
        let mut reply = vec![0x45, 0, 0, 36];
        reply.extend_from_slice(&[0; 16]);
        reply.extend_from_slice(&[ECHO_REPLY_V4, 0, 0, 0, 0x12, 0x34, 0, 7]);
        assert_eq!(echo_reply(false, &reply), Some((0x1234, 7)));
        let unreachable = [&reply[..20], &[3, 1, 0, 0, 0, 0, 0, 0][..]].concat();
        assert_eq!(echo_reply(false, &unreachable), None);
        let v6 = [ECHO_REPLY_V6, 0, 0, 0, 0x12, 0x34, 0, 7];
        assert_eq!(echo_reply(true, &v6), Some((0x1234, 7)));
        assert_eq!(echo_reply(false, &[0x45]), None);
    }

    #[test]
    fn reverse_names_turn_the_address_around() {
        assert_eq!(
            reverse_name("10.20.0.15".parse().unwrap()),
            "15.0.20.10.in-addr.arpa"
        );
        let v6 = reverse_name("fd00::5".parse().unwrap());
        assert!(v6.starts_with("5.0.0.0.0.0.0.0."), "{v6}");
        assert!(v6.ends_with("0.0.d.f.ip6.arpa"), "{v6}");
    }

    /// The reply a resolver gives to `query` with one PTR record naming
    /// `name`, pointing back at the question's name.
    fn ptr_reply(query: &[u8], name: &str) -> Vec<u8> {
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 1;
        reply.extend_from_slice(&[0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 60]);
        let mut data = Vec::new();
        for label in name.split('.') {
            data.push(u8::try_from(label.len()).unwrap());
            data.extend_from_slice(label.as_bytes());
        }
        data.push(0);
        reply.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        reply.extend_from_slice(&data);
        reply
    }

    #[test]
    fn a_ptr_reply_gives_the_name() {
        let query = ptr_query(0x4242, "10.20.0.15".parse().unwrap());
        let reply = ptr_reply(&query, "printer.lab.example");
        assert_eq!(
            ptr_name(0x4242, &reply).unwrap().as_deref(),
            Some("printer.lab.example")
        );
        assert!(ptr_name(0x4343, &reply).is_err());
        assert!(ptr_name(0x4242, &query).is_err());
        let mut missing = query.clone();
        missing[2] = 0x81;
        missing[3] = 0x83;
        assert_eq!(ptr_name(0x4242, &missing).unwrap(), None);
        assert!(ptr_name(0x4242, &reply[..reply.len() - 3]).is_err());
    }

    #[test]
    fn a_pointer_loop_is_an_error_not_a_hang() {
        let mut reply = ptr_query(1, "10.0.0.1".parse().unwrap());
        reply[2] = 0x81;
        reply[7] = 1;
        let at = reply.len();
        reply.extend_from_slice(&[0xc0, u8::try_from(at).unwrap()]);
        assert!(ptr_name(1, &reply).is_err());
    }

    /// A node status reply to `id` listing `names`, each with its suffix
    /// and whether it is a group name.
    fn nbstat_reply(id: u16, names: &[(&str, u8, bool)]) -> Vec<u8> {
        let mut reply = nbstat_query(id);
        reply[2] = 0x84;
        reply.truncate(reply.len() - 4);
        reply.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
        reply.extend_from_slice(&CLASS_IN.to_be_bytes());
        reply.extend_from_slice(&[0, 0, 0, 0]);
        let mut data = vec![u8::try_from(names.len()).unwrap()];
        for (name, suffix, group) in names {
            let mut padded = name.as_bytes().to_vec();
            padded.resize(15, b' ');
            data.extend_from_slice(&padded);
            data.push(*suffix);
            data.extend_from_slice(&(if *group { 0x8400u16 } else { 0x0400 }).to_be_bytes());
        }
        data.extend_from_slice(&[0; 6]);
        reply.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        reply.extend_from_slice(&data);
        reply
    }

    #[test]
    fn the_workstation_name_is_the_first_unique_name_of_suffix_zero() {
        let query = nbstat_query(9);
        assert_eq!(query.len(), 50);
        assert_eq!(&query[13..15], b"CK");
        let reply = nbstat_reply(
            9,
            &[
                ("WORKGROUP", 0, true),
                ("LAB-PC", 0x20, false),
                ("LAB-PC", 0, false),
            ],
        );
        assert_eq!(nbstat_name(9, &reply).unwrap().as_deref(), Some("LAB-PC"));
        let groups_only = nbstat_reply(9, &[("WORKGROUP", 0, true)]);
        assert_eq!(nbstat_name(9, &groups_only).unwrap(), None);
        assert!(nbstat_name(8, &reply).is_err());
        assert!(nbstat_name(9, &reply[..60]).is_err());
    }
}
