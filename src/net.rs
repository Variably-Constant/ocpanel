//! IP networks in CIDR notation, as PANEL_LAN_NETWORKS and the other network
//! lists are written.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An IPv4 or IPv6 network: an address and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

/// As text in CIDR form.
impl Serialize for Network {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Network {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Network, D::Error> {
        let text = String::deserialize(deserializer)?;
        Network::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl Network {
    /// Parses `address/prefix`, or a bare address as a single-host network.
    /// Bits beyond the prefix are ignored, so `192.168.1.7/24` is
    /// `192.168.1.0/24`.
    pub fn parse(value: &str) -> Result<Network, String> {
        let (address_text, prefix_text) = match value.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (value, None),
        };
        let address: IpAddr = address_text
            .parse()
            .map_err(|error| format!("'{value}' is not an IP network: {error}"))?;
        let max = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = match prefix_text {
            None => max,
            Some(text) => {
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(format!(
                        "'{value}' is not an IP network: the prefix must be a number"
                    ));
                }
                let prefix: u8 = text.parse().map_err(|error| {
                    format!("'{value}' is not an IP network: the prefix is {error}")
                })?;
                if prefix > max {
                    return Err(format!(
                        "'{value}' is not an IP network: the prefix is longer than {max}"
                    ));
                }
                prefix
            }
        };
        Ok(Network { address, prefix })
    }

    /// The network of the single address `address`.
    pub fn host(address: IpAddr) -> Network {
        let prefix = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Network { address, prefix }
    }

    /// Whether `address` is inside this network. IPv4 addresses written as
    /// IPv4-mapped IPv6 addresses (`::ffff:192.168.1.20`), as a dual-stack
    /// socket reports IPv4 clients, match IPv4 networks.
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = mask_u32(self.prefix);
                u32::from(network) & mask == u32::from(candidate) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = mask_u128(self.prefix);
                u128::from(network) & mask == u128::from(candidate) & mask
            }
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
        }
    }

    /// Whether the two networks have an address in common, which is when one
    /// of them is inside the other.
    pub fn overlaps(&self, other: &Network) -> bool {
        self.contains(other.address) || other.contains(self.address)
    }

    pub fn is_ipv4(&self) -> bool {
        self.address.is_ipv4()
    }

    /// The length of the network's prefix, in bits.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether the network contains every address of its family, as
    /// `0.0.0.0/0` and `::/0` do.
    pub fn is_every_address(&self) -> bool {
        self.prefix == 0
    }

    /// The network as ipset's hash:net sets store it: itself, or, since they
    /// take no prefix of length 0, the two halves of a network that spans
    /// its whole family.
    pub fn ipset_parts(&self) -> Vec<String> {
        match (self.prefix, self.address) {
            (0, IpAddr::V4(_)) => vec!["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()],
            (0, IpAddr::V6(_)) => vec!["::/1".to_owned(), "8000::/1".to_owned()],
            (_, IpAddr::V4(_) | IpAddr::V6(_)) => vec![self.to_string()],
        }
    }

    /// The network's first and last addresses; for IPv4, its network and
    /// broadcast addresses.
    pub fn edges(&self) -> (IpAddr, IpAddr) {
        match self.address {
            IpAddr::V4(address) => {
                let mask = mask_u32(self.prefix);
                let first = u32::from(address) & mask;
                (
                    IpAddr::V4(std::net::Ipv4Addr::from(first)),
                    IpAddr::V4(std::net::Ipv4Addr::from(first | !mask)),
                )
            }
            IpAddr::V6(address) => {
                let mask = mask_u128(self.prefix);
                let first = u128::from(address) & mask;
                (
                    IpAddr::V6(std::net::Ipv6Addr::from(first)),
                    IpAddr::V6(std::net::Ipv6Addr::from(first | !mask)),
                )
            }
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.address {
            IpAddr::V4(address) => {
                let masked = u32::from(address) & mask_u32(self.prefix);
                write!(f, "{}/{}", std::net::Ipv4Addr::from(masked), self.prefix)
            }
            IpAddr::V6(address) => {
                let masked = u128::from(address) & mask_u128(self.prefix);
                write!(f, "{}/{}", std::net::Ipv6Addr::from(masked), self.prefix)
            }
        }
    }
}

/// Parses a list of networks separated by commas, spaces or both.
pub fn parse_list(value: &str) -> Result<Vec<Network>, String> {
    value
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|item| !item.is_empty())
        .map(Network::parse)
        .collect()
}

/// Whether `address` is inside any of `networks`.
pub fn any_contains(networks: &[Network], address: IpAddr) -> bool {
    networks.iter().any(|network| network.contains(address))
}

/// Networks, to find out whether another one overlaps any of them without
/// comparing it with each.
#[derive(Debug, Default)]
pub struct Covered {
    /// The first and the last address of each network that is inside no other
    /// one. Networks that overlap are inside each other, so none of these do.
    spans: BTreeMap<IpAddr, IpAddr>,
}

impl Covered {
    pub fn add(&mut self, network: &Network) {
        let (first, last) = span(network);
        let before = self.spans.range(..=first).next_back();
        if before.is_some_and(|(_first, end)| *end >= last) {
            return;
        }
        let inside = self.spans.range(first..=last);
        let inside: Vec<IpAddr> = inside.map(|(start, _end)| *start).collect();
        for start in inside {
            self.spans.remove(&start);
        }
        self.spans.insert(first, last);
    }

    /// Whether one of the networks has an address in common with `network`.
    pub fn overlaps(&self, network: &Network) -> bool {
        let (first, last) = span(network);
        let before = self.spans.range(..=last).next_back();
        before.is_some_and(|(_first, end)| *end >= first)
    }
}

/// The edges of `network`, those of IPv4-mapped IPv6 addresses as IPv4.
fn span(network: &Network) -> (IpAddr, IpAddr) {
    let (first, last) = network.edges();
    match (first.to_canonical(), last.to_canonical()) {
        (IpAddr::V4(first), IpAddr::V4(last)) => (IpAddr::V4(first), IpAddr::V4(last)),
        (_, _) => (first, last),
    }
}

fn mask_u32(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        bits => u32::MAX << (32 - u32::from(bits)),
    }
}

fn mask_u128(prefix: u8) -> u128 {
    match prefix {
        0 => 0,
        bits => u128::MAX << (128 - u32::from(bits)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn ipv4_networks() {
        let lan = Network::parse("192.168.1.0/24").unwrap();
        assert!(lan.contains(ip("192.168.1.20")));
        assert!(lan.contains(ip("192.168.1.255")));
        assert!(!lan.contains(ip("192.168.2.1")));
        assert!(!lan.contains(ip("fd3e::1")));
    }

    #[test]
    fn host_bits_are_ignored() {
        let lan = Network::parse("192.168.1.7/24").unwrap();
        assert!(lan.contains(ip("192.168.1.200")));
        assert_eq!(lan.to_string(), "192.168.1.0/24");
    }

    #[test]
    fn a_set_of_networks_overlaps_what_one_of_them_overlaps() {
        let parsed = |texts: &[&str]| -> Vec<Network> {
            let networks = texts.iter().map(|text| Network::parse(text));
            networks.collect::<Result<_, _>>().unwrap()
        };
        let networks = parsed(&[
            "10.1.2.3",
            "10.0.0.0/8",
            "192.0.2.0/24",
            "192.0.2.128/25",
            "198.51.100.7",
            "2001:db8:5::/64",
            "2001:db8:6::1",
            "2001:db8::/32",
            "::/0",
            "0.0.0.0/0",
        ]);
        let others = parsed(&[
            "9.255.255.255",
            "10.200.0.0/16",
            "11.0.0.0/8",
            "192.0.2.1",
            "192.0.3.0/24",
            "198.51.100.0/24",
            "198.51.100.8",
            "203.0.113.0/24",
            "203.0.113.9",
            "2001:db8:5::7",
            "2001:db9::/32",
            "fd00::/8",
            "8000::/1",
            "128.0.0.0/1",
        ]);
        for count in 0..=networks.len() {
            let mut covered = Covered::default();
            for network in &networks[..count] {
                covered.add(network);
            }
            for network in networks.iter().chain(&others) {
                let one_by_one = networks[..count].iter().any(|one| one.overlaps(network));
                assert_eq!(covered.overlaps(network), one_by_one, "{count}: {network}");
            }
        }
        let mapped = parsed(&["::ffff:203.0.113.9", "203.0.113.0/24", "::/0"]);
        let mut covered = Covered::default();
        covered.add(&mapped[0]);
        let found: Vec<bool> = mapped.iter().map(|one| covered.overlaps(one)).collect();
        assert_eq!(found, [true, true, false]);
    }

    #[test]
    fn networks_overlap_when_one_is_inside_the_other() {
        let overlaps = |one: &str, other: &str| {
            let (one, other) = (Network::parse(one).unwrap(), Network::parse(other).unwrap());
            assert_eq!(one.overlaps(&other), other.overlaps(&one));
            one.overlaps(&other)
        };
        assert!(overlaps("192.0.2.0/24", "192.0.2.7"));
        assert!(overlaps("192.0.2.7/24", "192.0.2.128/25"));
        assert!(overlaps("0.0.0.0/0", "192.0.2.7"));
        assert!(overlaps("2001:db8::/32", "2001:db8:5::/64"));
        assert!(!overlaps("192.0.2.0/25", "192.0.2.128/25"));
        assert!(!overlaps("0.0.0.0/0", "::/0"));
        assert!(!overlaps("2001:db8:5::/64", "2001:db8:6::/64"));
    }

    #[test]
    fn a_bare_address_is_one_host() {
        let host = Network::parse("10.0.0.5").unwrap();
        assert!(host.contains(ip("10.0.0.5")));
        assert!(!host.contains(ip("10.0.0.6")));
        assert_eq!(host.to_string(), "10.0.0.5/32");
    }

    #[test]
    fn ipv6_networks() {
        let pool = Network::parse("fd3e:7a0c:5b19::/48").unwrap();
        assert!(pool.contains(ip("fd3e:7a0c:5b19::e")));
        assert!(pool.contains(ip("fd3e:7a0c:5b19:ffff::1")));
        assert!(!pool.contains(ip("fd3e:7a0c:5b1a::1")));
        assert!(!pool.contains(ip("192.168.1.1")));
    }

    #[test]
    fn mapped_ipv4_matches_ipv4_networks() {
        let lan = Network::parse("192.168.1.0/24").unwrap();
        assert!(lan.contains(ip("::ffff:192.168.1.20")));
        assert!(!lan.contains(ip("::ffff:192.168.2.20")));
    }

    #[test]
    fn prefix_zero_is_everything_of_one_family() {
        let all4 = Network::parse("0.0.0.0/0").unwrap();
        assert!(all4.contains(ip("203.0.113.9")));
        assert!(!all4.contains(ip("2001:db8::1")));
        let all6 = Network::parse("::/0").unwrap();
        assert!(all6.contains(ip("2001:db8::1")));
    }

    #[test]
    fn invalid_networks_are_refused() {
        for value in [
            "",
            "192.168.1.0/",
            "192.168.1.0/33",
            "fd00::/129",
            "192.168.1.0/+8",
            "192.168.1.0/2a",
            "192.168.1/24",
            "lan",
            "192.168.1.0/24/8",
        ] {
            assert!(Network::parse(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn lists_split_on_commas_and_spaces() {
        let list = parse_list("192.168.1.0/24, 10.0.0.0/8 fd00::/8,,").unwrap();
        assert_eq!(list.len(), 3);
        assert!(any_contains(&list, ip("10.1.2.3")));
        assert!(any_contains(&list, ip("fd12::1")));
        assert!(!any_contains(&list, ip("172.16.0.1")));
        assert_eq!(parse_list("").unwrap(), Vec::new());
        assert!(parse_list("192.168.1.0/24, nope").is_err());
    }
}
