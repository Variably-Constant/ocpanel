//! The domain names in the firewall's rules: which names a rule covers, the
//! addresses DNS last gave them, and the firewall's sets those addresses go
//! into.
//!
//! A rule names one name, such as files.example.com, or with `*.` in front
//! every name below a domain. Each end of a rule that names some has a set
//! of its own beside the one of its networks. `policy_firewall` makes those
//! sets with the rules, and `domain_watch` fills them.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::firewall::TABLE;
use crate::host_firewall::TUNNELS;
use crate::server_settings::whole;

/// The file with the addresses of the names the rules cover, in the panel's
/// data directory, which a restart and the other servers of a cluster go on
/// from.
pub const FILE: &str = "domain-addresses.json";

/// The file beside it with the [`Hosts`] that clients were last given routes
/// to. Each server has its own.
pub const ROUTES_FILE: &str = "domain-routes.json";

/// The private addresses of single names that clients need routes to.
pub type Hosts = BTreeMap<Domain, BTreeSet<IpAddr>>;

/// The nftables table that has DNS replies to VPN clients wait for ocpanel,
/// and with iptables the chain that does.
pub const REPLIES_TABLE: &str = "inet vpn_dns";
pub const REPLIES_CHAIN: &str = "VPN_DNS";

/// The most characters a name has, without a dot at its end, and the most
/// between two of its dots.
const LONGEST_NAME: usize = 253;
const LONGEST_LABEL: usize = 63;

/// The seconds an address counts for a name at least and at most, once DNS
/// gave it. DNS itself says how long within these it does.
pub const SHORTEST_STAY: u64 = 3600;
pub const LONGEST_STAY: u64 = 86_400;

/// The settings for the domain names in the rules.
pub const MINUTES: &str = "DOMAIN_LOOKUP_MINUTES";
pub const ADDRESSES: &str = "DOMAIN_MAX_ADDRESSES";

/// What the settings say on the domain names in the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The minutes between two lookups of the single names.
    pub minutes: u64,
    /// The most addresses kept for all domains together. Whoever has a domain
    /// of their own below one in a rule can have DNS give a new address each
    /// time.
    pub addresses: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            minutes: 1,
            addresses: 250_000,
        }
    }
}

impl Limits {
    /// The limits the settings `get` reads give, each setting's default where
    /// it names none. Two lookups fit into the shortest time an address
    /// counts, so one that fails takes no address out of the firewall.
    pub fn read(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<Limits, String> {
        let unset = Limits::default();
        let addresses = (ADDRESSES, unset.addresses as u64, 1000, 1_000_000);
        Ok(Limits {
            minutes: whole(get, (MINUTES, unset.minutes, 1, SHORTEST_STAY / 60 / 2))?,
            addresses: usize::try_from(whole(get, addresses)?)
                .map_err(|error| format!("{ADDRESSES} does not fit: {error}"))?,
        })
    }
}

/// A domain name as a rule names it: one name, or every name below a domain,
/// at any depth, but not the domain itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Domain {
    /// The name, or the domain the names are below, in lower case.
    name: String,
    below: bool,
}

impl Domain {
    /// Reads `files.example.com` or `*.example.com`.
    pub fn parse(text: &str) -> Result<Domain, String> {
        let text = text.trim();
        if !text.is_ascii() {
            return Err(format!(
                "'{text}' has letters DNS does not take; write the name as DNS has it, with xn-- in front"
            ));
        }
        let lower = text.trim_end_matches('.').to_ascii_lowercase();
        let (name, below) = match lower.strip_prefix("*.") {
            Some(domain) => (domain, true),
            None => (lower.as_str(), false),
        };
        if name.contains('*') {
            return Err(format!(
                "'{text}' has a * where it cannot be; write *.example.com for every name below example.com"
            ));
        }
        let labels: Vec<&str> = name.split('.').collect();
        let plain = |label: &&str| {
            (1..=LONGEST_LABEL).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        };
        if name.len() > LONGEST_NAME || !labels.iter().all(plain) {
            return Err(format!(
                "'{text}' is no domain name: between its dots it has 1 to {LONGEST_LABEL} letters, digits, \
                 hyphens and underscores, and at most {LONGEST_NAME} characters in all"
            ));
        }
        if labels[labels.len() - 1]
            .bytes()
            .all(|byte| byte.is_ascii_digit())
        {
            return Err(format!("'{text}' ends in a number, as no domain name does"));
        }
        if !below && labels.len() == 1 {
            return Err(format!(
                "'{text}' has no dot; write the whole name, such as files.example.com"
            ));
        }
        Ok(Domain {
            name: name.to_owned(),
            below,
        })
    }

    /// Whether `name`, in lower case, is the name or one of those below the
    /// domain.
    pub fn covers(&self, name: &str) -> bool {
        match self.below {
            true => name
                .strip_suffix(self.name.as_str())
                .is_some_and(|front| front.len() > 1 && front.ends_with('.')),
            false => name == self.name,
        }
    }

    /// The one name it is; none when it is every name below a domain.
    pub fn exact(&self) -> Option<&str> {
        (!self.below).then_some(self.name.as_str())
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.below {
            f.write_str("*.")?;
        }
        f.write_str(&self.name)
    }
}

impl TryFrom<String> for Domain {
    type Error = String;

    fn try_from(text: String) -> Result<Domain, String> {
        Domain::parse(&text)
    }
}

impl From<Domain> for String {
    fn from(domain: Domain) -> String {
        domain.to_string()
    }
}

/// The names that some domains cover, for a quick look at each DNS reply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    exact: BTreeSet<String>,
    below: BTreeSet<String>,
}

impl Names {
    pub fn of<'a>(domains: impl IntoIterator<Item = &'a Domain>) -> Names {
        let mut names = Names::default();
        for domain in domains {
            let list = match domain.below {
                true => &mut names.below,
                false => &mut names.exact,
            };
            list.insert(domain.name.clone());
        }
        names
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.below.is_empty()
    }

    /// Adds single names.
    pub fn add<'a>(&mut self, names: impl IntoIterator<Item = &'a String>) {
        self.exact.extend(names.into_iter().cloned());
    }

    /// Whether one of the domains covers `name`, in lower case.
    pub fn cover(&self, name: &str) -> bool {
        self.exact.contains(name) || self.domains_above(name).next().is_some()
    }

    /// The domains that cover `name`, in lower case.
    pub fn covering(&self, name: &str) -> Vec<Domain> {
        let exact = self.exact.get(name).map(|name| (name, false));
        exact
            .into_iter()
            .chain(self.domains_above(name).map(|domain| (domain, true)))
            .map(|(name, below)| Domain {
                name: name.clone(),
                below,
            })
            .collect()
    }

    /// The domains that `name` is below.
    fn domains_above(&self, name: &str) -> impl Iterator<Item = &String> {
        name.match_indices('.')
            .filter_map(|(at, _dot)| self.below.get(&name[at + 1..]))
    }
}

/// What the rules in force name, and the DNS servers whose replies count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Followed {
    /// The domains of each end of a rule that names some, by the end's set
    /// without the digit of its family.
    pub ends: BTreeMap<String, BTreeSet<Domain>>,
    /// The domains in rules with a last day, whose earlier addresses are
    /// kept, so that the connections to them can end with the rule.
    pub dated: BTreeSet<Domain>,
    /// The DNS servers the VPN gives its clients.
    pub servers: BTreeSet<IpAddr>,
}

impl Followed {
    /// Every domain the rules name.
    pub fn domains(&self) -> BTreeSet<&Domain> {
        self.ends.values().flatten().chain(&self.dated).collect()
    }

    /// The single names among them, which ocpanel looks up itself.
    pub fn exact(&self) -> BTreeSet<String> {
        self.domains()
            .into_iter()
            .filter_map(Domain::exact)
            .map(str::to_owned)
            .collect()
    }
}

/// The addresses that go into the firewall's sets, by the set's name.
pub type Filled = BTreeMap<String, BTreeSet<IpAddr>>;

/// The set of the end `end` for addresses of one family.
pub fn set_of(end: &str, v4: bool) -> String {
    format!("{end}{}", if v4 { 4 } else { 6 })
}

/// How DNS gave an address, or a host, for a name that a domain covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Given {
    /// The name; the last of them when it gave it for several.
    pub name: String,
    /// When it last did, in Unix seconds.
    pub at: u64,
    /// The Unix second until which it counts.
    pub until: u64,
}

impl Given {
    /// `name`'s at `now`, to be kept for `seconds` by DNS.
    pub fn new(name: &str, seconds: u32, now: u64) -> Given {
        Given {
            name: name.to_owned(),
            at: now,
            until: now + u64::from(seconds).clamp(SHORTEST_STAY, LONGEST_STAY),
        }
    }

    /// The later of this and `other`, until the later of their two ends.
    fn with(self, other: Given) -> Given {
        let until = self.until.max(other.until);
        let last = if self.at > other.at { self } else { other };
        Given { until, ..last }
    }
}

/// The addresses DNS gave for each domain in the rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Table {
    domains: BTreeMap<Domain, BTreeMap<IpAddr, Given>>,
}

impl Table {
    /// A table without an address.
    #[cfg(test)]
    pub(crate) const fn new() -> Table {
        Table {
            domains: BTreeMap::new(),
        }
    }

    /// Has `address` count for `domain` as `given` says, or for as long as
    /// it did already; whether it did not count when it was given.
    pub fn note(&mut self, domain: &Domain, address: IpAddr, given: Given) -> bool {
        let known = self.domains.entry(domain.clone()).or_default();
        let at = given.at;
        let before = known.remove(&address);
        let new = !before.as_ref().is_some_and(|before| before.until > at);
        let kept = match before {
            Some(before) => before.with(given),
            None => given,
        };
        known.insert(address, kept);
        new
    }

    /// Adds what `other` has.
    pub fn merge(&mut self, other: &Table) {
        for (domain, addresses) in &other.domains {
            for (address, given) in addresses {
                self.note(domain, *address, given.clone());
            }
        }
    }

    /// How many addresses it has.
    pub fn count(&self) -> usize {
        self.domains.values().map(BTreeMap::len).sum()
    }

    /// Drops each address that no longer counts at `now`, but those of the
    /// domains in `dated`; whether that changed anything.
    pub fn forget(&mut self, now: u64, dated: &BTreeSet<Domain>) -> bool {
        let before = self.count();
        self.domains.retain(|domain, addresses| {
            if !dated.contains(domain) {
                addresses.retain(|_address, given| given.until > now);
            }
            !addresses.is_empty()
        });
        self.count() != before
    }

    /// With more than `most` addresses, goes on with half as many as that:
    /// for each domain the one DNS gave last, then the one before it, and so
    /// on, so that one with very many takes no place of another's. Whether
    /// addresses had to go.
    pub fn thin_out(&mut self, most: usize) -> bool {
        if self.count() <= most {
            return false;
        }
        let mut domains = Vec::new();
        let mut ranked = Vec::new();
        for (domain, addresses) in std::mem::take(&mut self.domains) {
            let mut addresses: Vec<(IpAddr, Given)> = addresses.into_iter().collect();
            addresses.sort_unstable_by_key(|(_address, given)| Reverse(given.at));
            for (place, (address, given)) in addresses.into_iter().enumerate() {
                let rank = (place, Reverse(given.at));
                ranked.push((rank, domains.len(), address, given));
            }
            domains.push(domain);
        }
        let room = (most / 2).max(1);
        if room < ranked.len() {
            ranked.select_nth_unstable_by_key(room, |(rank, ..)| *rank);
            ranked.truncate(room);
        }
        for (_rank, domain, address, given) in ranked {
            let kept = self.domains.entry(domains[domain].clone()).or_default();
            kept.insert(address, given);
        }
        true
    }

    /// Whether `address` counts for `domain` at `now`.
    pub fn counts(&self, domain: &Domain, address: IpAddr, now: u64) -> bool {
        self.domains
            .get(domain)
            .and_then(|addresses| addresses.get(&address))
            .is_some_and(|given| given.until > now)
    }

    /// The addresses that count for `domain` at `now`, each with how DNS gave
    /// it.
    pub fn counting(&self, domain: &Domain, now: u64) -> impl Iterator<Item = (IpAddr, &Given)> {
        self.domains
            .get(domain)
            .into_iter()
            .flatten()
            .filter(move |(_address, given)| given.until > now)
            .map(|(address, given)| (*address, given))
    }

    /// Every address DNS gave for `domains`, as far as it is kept.
    pub fn ever(&self, domains: &BTreeSet<Domain>) -> BTreeSet<IpAddr> {
        domains
            .iter()
            .filter_map(|domain| self.domains.get(domain))
            .flat_map(|addresses| addresses.keys().copied())
            .collect()
    }

    /// The addresses that count for `domains` at `now`.
    pub fn addresses(&self, domains: &BTreeSet<Domain>, now: u64) -> BTreeSet<IpAddr> {
        domains
            .iter()
            .flat_map(|domain| self.counting(domain, now))
            .map(|(address, _given)| address)
            .collect()
    }

    /// The firewall's sets for `followed` at `now`: both families' set of
    /// each end, an empty one included.
    pub fn sets(&self, followed: &Followed, now: u64) -> Filled {
        let mut sets = Filled::new();
        for (end, domains) in &followed.ends {
            let (v4, v6): (BTreeSet<IpAddr>, BTreeSet<IpAddr>) = self
                .addresses(domains, now)
                .into_iter()
                .partition(IpAddr::is_ipv4);
            sets.insert(set_of(end, true), v4);
            sets.insert(set_of(end, false), v6);
        }
        sets
    }
}

/// The set of the end `end` that `address` goes into.
pub fn set_for(end: &str, address: IpAddr) -> String {
    set_of(end, address.is_ipv4())
}

/// Whether an address DNS gives can be one a rule is about: a single
/// address of another host, not one that stands for the device itself, for
/// its own network segment, for many hosts or for none, as a DNS server that
/// blocks a name replies.
pub fn countable(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.octets()[0] == 0)
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some())
        }
    }
}

/// `addresses` as nft takes a set's elements.
fn elements<'a>(addresses: impl IntoIterator<Item = &'a IpAddr>) -> String {
    let texts: Vec<String> = addresses.into_iter().map(ToString::to_string).collect();
    texts.join(", ")
}

/// The nft command that makes `set`, of single addresses, where it is
/// missing.
pub fn nft_set(set: &str) -> String {
    let kind = match set.ends_with('4') {
        true => "ipv4_addr",
        false => "ipv6_addr",
    };
    format!("add set inet {TABLE} {set} {{ type {kind}; }}\n")
}

/// The nft commands that give each of `sets` its addresses in place of
/// those it has, in one transaction.
pub fn nft_refill(sets: &Filled) -> String {
    let mut commands = String::new();
    for (set, addresses) in sets {
        commands.push_str(&nft_set(set));
        commands.push_str(&format!("flush set inet {TABLE} {set}\n"));
        if !addresses.is_empty() {
            commands.push_str(&format!(
                "add element inet {TABLE} {set} {{ {} }}\n",
                elements(addresses)
            ));
        }
    }
    commands
}

/// The `ipset -exist restore` line that makes `set`, of single addresses.
pub fn ipset_set(set: &str) -> String {
    let family = match set.trim_end_matches("-next").ends_with('4') {
        true => "inet",
        false => "inet6",
    };
    format!(
        "create {set} hash:ip family {family} maxelem {}\n",
        u32::MAX
    )
}

/// The `ipset -exist restore` script that adds the addresses in `sets` to
/// those sets.
pub fn ipset_add(sets: &Filled) -> String {
    let mut script = String::new();
    for (set, addresses) in sets {
        script.push_str(&ipset_set(set));
        for address in addresses {
            script.push_str(&format!("add {set} {address}\n"));
        }
    }
    script
}

/// The `ipset -exist restore` script that gives each of `sets` its
/// addresses in place of those it has, a whole set at a time.
pub fn ipset_refill(sets: &Filled) -> String {
    let mut script = String::new();
    for (set, addresses) in sets {
        let next = format!("{set}-next");
        script.push_str(&format!(
            "{}{}flush {next}\n",
            ipset_set(set),
            ipset_set(&next)
        ));
        for address in addresses {
            script.push_str(&format!("add {next} {address}\n"));
        }
        script.push_str(&format!("swap {next} {set}\ndestroy {next}\n"));
    }
    script
}

/// The nft script that has the replies of `servers` to VPN clients' DNS
/// queries wait in the queue `queue` until ocpanel has read them, or that
/// takes that out again when there is no server. A reply is told by the
/// connection it belongs to, so the server is the one the client sent its
/// query to, whatever the host's own rules turn it into. While nothing reads
/// the queue, the replies pass.
pub fn nft_replies(servers: &BTreeSet<IpAddr>, queue: u16) -> String {
    let mut text = format!("table {REPLIES_TABLE}\ndelete table {REPLIES_TABLE}\n");
    if servers.is_empty() {
        return text;
    }
    text.push_str(&format!("table {REPLIES_TABLE} {{\n"));
    let mut reads = String::new();
    for (ip, kind, v4) in [("ip", "ipv4_addr", true), ("ip6", "ipv6_addr", false)] {
        let family: Vec<&IpAddr> = servers
            .iter()
            .filter(|server| server.is_ipv4() == v4)
            .collect();
        if family.is_empty() {
            continue;
        }
        let set = set_of("servers", v4);
        text.push_str(&format!(
            "    set {set} {{\n        type {kind}\n        elements = {{ {} }}\n    }}\n",
            elements(family)
        ));
        reads.push_str(&format!(
            "        ct direction reply meta l4proto {{ tcp, udp }} ct original proto-dst 53 \
             ct original {ip} daddr @{set} queue num {queue} bypass\n"
        ));
    }
    text.push_str(&format!(
        "    chain replies {{\n{reads}    }}\n    \
         chain forward {{\n        type filter hook forward priority 5; policy accept;\n        \
         iifname != \"{TUNNELS}*\" oifname \"{TUNNELS}*\" jump replies\n    }}\n    \
         chain output {{\n        type filter hook output priority 5; policy accept;\n        \
         oifname \"{TUNNELS}*\" jump replies\n    }}\n}}\n"
    ));
    text
}

/// The iptables-restore input, for `--noflush`, that fills the chain which
/// has DNS replies wait, for one family: as [`nft_replies`], but for the
/// start of a TCP connection, whose largest segment a later rule of the same
/// table sets.
pub fn iptables_replies(servers: &BTreeSet<IpAddr>, queue: u16, v4: bool) -> String {
    let mut input = format!("*mangle\n:{REPLIES_CHAIN} - [0:0]\n");
    for server in servers.iter().filter(|server| server.is_ipv4() == v4) {
        for protocol in ["udp", "tcp --tcp-flags SYN NONE"] {
            input.push_str(&format!(
                "-A {REPLIES_CHAIN} -p {protocol} -m conntrack --ctdir REPLY --ctorigdst {server} \
                 --ctorigdstport 53 -j NFQUEUE --queue-num {queue} --queue-bypass\n"
            ));
        }
    }
    input.push_str("COMMIT\n");
    input
}

/// The jumps to the chain of [`iptables_replies`]: the built-in chain of the
/// mangle table and the match, as iptables arguments.
pub fn iptables_jumps() -> [(&'static str, Vec<String>); 2] {
    let tunnel = format!("{TUNNELS}+");
    [
        (
            "FORWARD",
            vec![
                "!".to_owned(),
                "-i".to_owned(),
                tunnel.clone(),
                "-o".to_owned(),
                tunnel.clone(),
            ],
        ),
        ("OUTPUT", vec!["-o".to_owned(), tunnel]),
    ]
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn domain(text: &str) -> Domain {
        Domain::parse(text).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn ips(list: &[&str]) -> BTreeSet<IpAddr> {
        list.iter().map(|text| ip(text)).collect()
    }

    #[test]
    fn a_name_and_every_name_below_a_domain_are_read() {
        for (text, shown) in [
            ("Files.Example.com.", "files.example.com"),
            (" *.EXAMPLE.com ", "*.example.com"),
            ("*.lan", "*.lan"),
            ("_dmarc.example.com", "_dmarc.example.com"),
            ("xn--mnchen-3ya.example", "xn--mnchen-3ya.example"),
        ] {
            assert_eq!(domain(text).to_string(), shown);
        }
        for (text, fault) in [
            ("nas", "has no dot"),
            ("", "is no domain name"),
            ("*", "has a *"),
            ("*.", "has a *"),
            ("files.*.example.com", "has a *"),
            ("*files.example.com", "has a *"),
            ("10.0.0.5", "ends in a number"),
            ("*.0.10", "ends in a number"),
            ("files..example.com", "is no domain name"),
            ("files example.com", "is no domain name"),
            ("https://files.example.com/", "is no domain name"),
            ("münchen.example", "letters DNS does not take"),
        ] {
            let error = Domain::parse(text).unwrap_err();
            assert!(error.contains(fault), "{text}: {error}");
        }
        assert!(Domain::parse(&format!("{}.com", "a".repeat(64))).is_err());
        assert!(Domain::parse(&vec!["a".repeat(60); 5].join(".")).is_err());
    }

    #[test]
    fn a_domain_covers_its_own_name_or_those_below() {
        let one = domain("example.com");
        assert!(one.covers("example.com") && !one.covers("www.example.com"));
        assert_eq!(one.exact(), Some("example.com"));
        let below = domain("*.example.com");
        assert_eq!(below.exact(), None);
        let names = Names::of([&one, &below]);
        assert!(!names.is_empty() && Names::default().is_empty());
        for (name, covered) in [
            ("www.example.com", true),
            ("a.b.example.com", true),
            ("example.com", false),
            (".example.com", false),
            ("notexample.com", false),
            ("www.example.com.evil.example", false),
            ("com", false),
        ] {
            assert_eq!(below.covers(name), covered, "{name}");
            let either = covered || name == "example.com";
            if !name.starts_with('.') {
                assert_eq!(names.cover(name), either, "{name}");
            }
        }
        let mut more = Names::of([&one, &below, &domain("*.com"), &domain("a.example.com")]);
        assert_eq!(
            more.covering("a.example.com"),
            [
                domain("a.example.com"),
                domain("*.example.com"),
                domain("*.com")
            ]
        );
        assert!(more.covering("example.net").is_empty());
        assert!(!more.cover("node.example.net"));
        more.add(&["node.example.net".to_owned()]);
        assert!(more.cover("node.example.net"));
    }

    #[test]
    fn a_domain_is_kept_as_its_text() {
        let below = domain("*.example.com");
        let text = serde_json::to_string(&below).unwrap();
        assert_eq!(text, "\"*.example.com\"");
        assert_eq!(serde_json::from_str::<Domain>(&text).unwrap(), below);
        assert!(serde_json::from_str::<Domain>("\"nas\"").is_err());
    }

    /// What the rule 7, to a name and to every name below a domain, follows.
    pub(crate) fn followed(domains: &[&str]) -> Followed {
        Followed {
            ends: BTreeMap::from([(
                "dom_7_d".to_owned(),
                domains.iter().map(|text| domain(text)).collect(),
            )]),
            dated: BTreeSet::new(),
            servers: ips(&["10.0.0.53"]),
        }
    }

    /// `name`'s from the Unix second `at` to `until`.
    pub(crate) fn given(name: &str, at: u64, until: u64) -> Given {
        Given {
            name: name.to_owned(),
            at,
            until,
        }
    }

    #[test]
    fn dns_says_how_long_an_address_counts_within_an_hour_and_a_day() {
        for (seconds, stay) in [
            (0, SHORTEST_STAY),
            (300, SHORTEST_STAY),
            (7200, 7200),
            (u32::MAX, LONGEST_STAY),
        ] {
            let given = Given::new("a.example.com", seconds, 1000);
            assert_eq!((given.at, given.until), (1000, 1000 + stay), "{seconds}");
        }
    }

    #[test]
    fn an_address_counts_until_its_time_and_the_longer_time_stays() {
        let mut table = Table::default();
        let below = domain("*.example.com");
        let address = ip("203.0.113.5");
        assert!(table.note(&below, address, given("a.example.com", 100, 200)));
        assert!(!table.note(&below, address, given("a.example.com", 110, 150)));
        assert!(!table.note(&below, address, given("b.example.com", 199, 300)));
        assert!(table.note(&domain("*.com"), address, given("b.example.com", 199, 250)));
        let counting: Vec<(IpAddr, &Given)> = table.counting(&below, 299).collect();
        assert_eq!(counting, [(address, &given("b.example.com", 199, 300))]);
        assert_eq!(table.counting(&domain("example.com"), 200).count(), 0);
        assert!(table.counts(&below, address, 299) && !table.counts(&below, address, 300));
        assert!(!table.counts(&domain("*.com"), address, 250));
        assert_eq!(
            table.addresses(&[below.clone(), domain("*.com")].into(), 299),
            ips(&["203.0.113.5"])
        );
        assert!(table.note(&below, address, given("a.example.com", 300, 400)));
    }

    #[test]
    fn a_table_forgets_what_no_longer_counts_but_for_rules_with_a_last_day() {
        let mut table = Table::default();
        let below = domain("*.example.com");
        let one = domain("b.example.net");
        table.note(&below, ip("203.0.113.5"), given("a.example.com", 100, 200));
        table.note(&below, ip("203.0.113.6"), given("a.example.com", 100, 300));
        table.note(&one, ip("203.0.113.7"), given("b.example.net", 100, 200));
        let dated = BTreeSet::from([one]);
        assert!(!table.forget(199, &dated));
        assert!(table.forget(200, &dated));
        assert!(!table.forget(200, &dated));
        assert_eq!(table.ever(&[below].into()), ips(&["203.0.113.6"]));
        assert_eq!(table.ever(&dated), ips(&["203.0.113.7"]));
        assert!(table.addresses(&dated, 200).is_empty());
        assert!(table.forget(300, &BTreeSet::new()));
        assert_eq!(table, Table::default());
    }

    #[test]
    fn the_settings_are_read_within_their_ranges() {
        let read = |minutes: &'static str, addresses: &'static str| {
            Limits::read(&|name| {
                let text = match name {
                    MINUTES => minutes,
                    ADDRESSES => addresses,
                    other => return Err(format!("{other} is not one of them")),
                };
                Ok(Some(text.to_owned()))
            })
        };
        assert_eq!(read("", " "), Ok(Limits::default()));
        let most = Limits {
            minutes: 30,
            addresses: 1_000_000,
        };
        assert_eq!(read(" 30 ", "1000000"), Ok(most));
        for (minutes, addresses, fault) in [
            ("0", "", "DOMAIN_LOOKUP_MINUTES must be from 1 to 30, not 0"),
            (
                "31",
                "",
                "DOMAIN_LOOKUP_MINUTES must be from 1 to 30, not 31",
            ),
            (
                "",
                "999",
                "DOMAIN_MAX_ADDRESSES must be from 1000 to 1000000, not 999",
            ),
            (
                "",
                "many",
                "DOMAIN_MAX_ADDRESSES must be a whole number, not 'many'",
            ),
        ] {
            let error = read(minutes, addresses).unwrap_err();
            assert!(error.starts_with(fault), "{error}");
        }
    }

    #[test]
    fn a_table_past_its_limit_goes_on_with_half_as_many_addresses() {
        let mut table = Table::default();
        let below = domain("*.example.com");
        for last in 0..10u8 {
            let address = IpAddr::from([203, 0, 113, last]);
            let at = 100 + u64::from(last);
            table.note(&below, address, given("a.example.com", at, 9000 - at));
        }
        assert!(!table.thin_out(10));
        assert_eq!(table.count(), 10);
        assert!(table.thin_out(9));
        assert_eq!(
            table.ever(&[below.clone()].into()),
            ips(&["203.0.113.6", "203.0.113.7", "203.0.113.8", "203.0.113.9"])
        );
        assert!(table.thin_out(1));
        assert_eq!(table.ever(&[below.clone()].into()), ips(&["203.0.113.9"]));
        let mut at_once = Table::default();
        for last in 0..10u8 {
            let address = IpAddr::from([203, 0, 113, last]);
            at_once.note(&below, address, given("a.example.com", 100, 200));
        }
        assert!(at_once.thin_out(4));
        assert_eq!(at_once.count(), 2);
    }

    #[test]
    fn a_domain_with_very_many_addresses_takes_no_place_of_anothers() {
        let mut table = Table::default();
        let (few, many) = (domain("files.example.com"), domain("*.example.net"));
        for last in 0..3u8 {
            let address = IpAddr::from([203, 0, 113, last]);
            table.note(&few, address, given("files.example.com", 100, 9000));
        }
        for last in 0..100u8 {
            let address = IpAddr::from([198, 51, 100, last]);
            let at = 200 + u64::from(last);
            table.note(&many, address, given("a.example.net", at, 9000));
        }
        assert!(table.thin_out(100));
        assert_eq!(table.count(), 50);
        assert_eq!(table.ever(&[few].into()).len(), 3);
        let latest = table.ever(&[many].into());
        assert!(latest.contains(&ip("198.51.100.99")) && latest.contains(&ip("198.51.100.53")));
        assert!(!latest.contains(&ip("198.51.100.52")));
    }

    #[test]
    fn tables_merge_and_are_kept_as_domains_and_addresses() {
        let mut table = Table::default();
        let below = domain("*.example.com");
        table.note(&below, ip("203.0.113.5"), given("a.example.com", 100, 200));
        let mut other = Table::default();
        other.note(&below, ip("203.0.113.5"), given("b.example.com", 90, 250));
        other.note(&below, ip("2001:db8::5"), given("b.example.com", 90, 260));
        table.merge(&other);
        let text = serde_json::to_string(&table).unwrap();
        assert_eq!(
            text,
            r#"{"*.example.com":{"203.0.113.5":{"name":"a.example.com","at":100,"until":250},"2001:db8::5":{"name":"b.example.com","at":90,"until":260}}}"#
        );
        assert_eq!(serde_json::from_str::<Table>(&text).unwrap(), table);
    }

    #[test]
    fn each_end_of_a_rule_gets_a_set_of_each_family() {
        let mut table = Table::default();
        let below = domain("*.example.com");
        for address in ["203.0.113.5", "2001:db8::5"] {
            table.note(&below, ip(address), given("a.example.com", 100, 200));
        }
        let other = domain("other.example");
        table.note(&other, ip("203.0.113.9"), given("other.example", 100, 200));
        let sets = table.sets(&followed(&["*.example.com", "files.example.net"]), 150);
        assert_eq!(
            sets,
            Filled::from([
                ("dom_7_d4".to_owned(), ips(&["203.0.113.5"])),
                ("dom_7_d6".to_owned(), ips(&["2001:db8::5"])),
            ])
        );
        assert_eq!(set_for("dom_7_d", ip("2001:db8::5")), "dom_7_d6");
        assert_eq!(
            nft_refill(&sets),
            "add set inet vpn_gateway dom_7_d4 { type ipv4_addr; }\n\
             flush set inet vpn_gateway dom_7_d4\n\
             add element inet vpn_gateway dom_7_d4 { 203.0.113.5 }\n\
             add set inet vpn_gateway dom_7_d6 { type ipv6_addr; }\n\
             flush set inet vpn_gateway dom_7_d6\n\
             add element inet vpn_gateway dom_7_d6 { 2001:db8::5 }\n"
        );
        let empty = table.sets(&followed(&["*.example.com"]), 200);
        assert_eq!(empty.len(), 2);
        assert!(!nft_refill(&empty).contains("add element"));
        let one = Filled::from([("dom_7_d4".to_owned(), ips(&["203.0.113.5"]))]);
        assert_eq!(
            ipset_add(&one),
            "create dom_7_d4 hash:ip family inet maxelem 4294967295\nadd dom_7_d4 203.0.113.5\n"
        );
        assert_eq!(
            ipset_refill(&one),
            "create dom_7_d4 hash:ip family inet maxelem 4294967295\n\
             create dom_7_d4-next hash:ip family inet maxelem 4294967295\n\
             flush dom_7_d4-next\nadd dom_7_d4-next 203.0.113.5\n\
             swap dom_7_d4-next dom_7_d4\ndestroy dom_7_d4-next\n"
        );
        assert!(ipset_set("dom_7_s6-next").contains("family inet6"));
    }

    #[test]
    fn addresses_that_mean_no_other_host_never_count() {
        for (address, counts) in [
            ("203.0.113.5", true),
            ("10.0.0.5", true),
            ("2001:db8::5", true),
            ("fd00::5", true),
            ("0.0.0.0", false),
            ("0.1.2.3", false),
            ("127.0.0.1", false),
            ("169.254.169.254", false),
            ("224.0.0.1", false),
            ("255.255.255.255", false),
            ("::", false),
            ("::1", false),
            ("fe80::1", false),
            ("ff02::1", false),
            ("::ffff:10.0.0.5", false),
        ] {
            assert_eq!(countable(ip(address)), counts, "{address}");
        }
    }

    #[test]
    fn nftables_has_the_servers_replies_wait_in_the_queue() {
        assert_eq!(
            nft_replies(&BTreeSet::new(), 53),
            "table inet vpn_dns\ndelete table inet vpn_dns\n"
        );
        let text = nft_replies(&ips(&["10.0.0.53", "192.168.1.1"]), 53);
        assert_eq!(
            text,
            "table inet vpn_dns\n\
             delete table inet vpn_dns\n\
             table inet vpn_dns {\n    \
             set servers4 {\n        \
             type ipv4_addr\n        \
             elements = { 10.0.0.53, 192.168.1.1 }\n    \
             }\n    \
             chain replies {\n        \
             ct direction reply meta l4proto { tcp, udp } ct original proto-dst 53 \
             ct original ip daddr @servers4 queue num 53 bypass\n    \
             }\n    \
             chain forward {\n        \
             type filter hook forward priority 5; policy accept;\n        \
             iifname != \"vpns*\" oifname \"vpns*\" jump replies\n    \
             }\n    \
             chain output {\n        \
             type filter hook output priority 5; policy accept;\n        \
             oifname \"vpns*\" jump replies\n    \
             }\n\
             }\n"
        );
        let both = nft_replies(&ips(&["10.0.0.53", "fd00::53"]), 53);
        assert!(both.contains("ct original ip6 daddr @servers6 queue num 53 bypass"));
    }

    #[test]
    fn iptables_has_the_servers_replies_wait_in_the_queue() {
        assert_eq!(
            iptables_replies(&ips(&["10.0.0.53", "fd00::53"]), 53, true),
            "*mangle\n:VPN_DNS - [0:0]\n\
             -A VPN_DNS -p udp -m conntrack --ctdir REPLY --ctorigdst 10.0.0.53 --ctorigdstport 53 \
             -j NFQUEUE --queue-num 53 --queue-bypass\n\
             -A VPN_DNS -p tcp --tcp-flags SYN NONE -m conntrack --ctdir REPLY --ctorigdst 10.0.0.53 \
             --ctorigdstport 53 -j NFQUEUE --queue-num 53 --queue-bypass\n\
             COMMIT\n"
        );
        assert_eq!(
            iptables_replies(&BTreeSet::new(), 53, false),
            "*mangle\n:VPN_DNS - [0:0]\nCOMMIT\n"
        );
        let [(forward, matched), (output, _)] = iptables_jumps();
        assert_eq!((forward, output), ("FORWARD", "OUTPUT"));
        assert_eq!(matched.join(" "), "! -i vpns+ -o vpns+");
    }
}
