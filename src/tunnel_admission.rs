//! Which addresses the container's firewall lets in to strongSwan: those of
//! the IPsec tunnels' gateways and no others, unless a gateway connects from
//! any address. The rules have an nftables table of their own, or with
//! legacy iptables a chain, beside the ones firewall.sh loads.

use std::collections::BTreeSet;
use std::net::IpAddr;

/// The nftables table with the rules.
pub const TABLE: &str = "vpn_tunnels";

/// The iptables chain with the rules.
pub const CHAIN: &str = "VPN_TUNNELS";

/// What strongSwan listens for: IKE on its two UDP ports, and the encrypted
/// packets themselves, as arguments that match each in iptables.
pub const PACKETS: [&[&str]; 3] = [
    &["-p", "udp", "--dport", "500"],
    &["-p", "udp", "--dport", "4500"],
    &["-p", "esp"],
];

/// Where the tunnels' gateways are; none stands for a gateway that connects
/// from any address.
pub type Gateways = BTreeSet<Option<IpAddr>>;

/// The addresses that may connect, from where each gateway is; none when one
/// of them is at any address.
pub fn admitted(gateways: &Gateways) -> Option<BTreeSet<IpAddr>> {
    gateways.iter().copied().collect()
}

/// A set of the addresses of one family, as nft reads it.
fn set(name: &str, kind: &str, addresses: &[&IpAddr]) -> String {
    let texts: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    let elements = match texts.is_empty() {
        true => String::new(),
        false => format!("        elements = {{ {} }}\n", texts.join(", ")),
    };
    format!("    set {name} {{\n        type {kind}\n{elements}    }}\n")
}

/// The nft commands that replace the table: with rules that let in the
/// addresses in `from` alone, or with none for a gateway at any address.
pub fn nft_commands(from: Option<&BTreeSet<IpAddr>>) -> String {
    let gone = format!("table inet {TABLE}\ndelete table inet {TABLE}\n");
    let Some(from) = from else {
        return gone;
    };
    let (v4, v6): (Vec<&IpAddr>, Vec<&IpAddr>) = from.iter().partition(|address| address.is_ipv4());
    format!(
        "{gone}table inet {TABLE} {{\n\
         {}{}\
         \x20   chain gateways {{\n\
         \x20       ip saddr @gateways4 return\n\
         \x20       ip6 saddr @gateways6 return\n\
         \x20       drop\n\
         \x20   }}\n\
         \x20   chain input {{\n\
         \x20       type filter hook input priority filter; policy accept;\n\
         \x20       udp dport {{ 500, 4500 }} jump gateways\n\
         \x20       meta l4proto esp jump gateways\n\
         \x20   }}\n\
         }}\n",
        set("gateways4", "ipv4_addr", &v4),
        set("gateways6", "ipv6_addr", &v6),
    )
}

/// The iptables-restore input, for `--noflush`, that replaces the rules of
/// one family's chain in the same way.
pub fn iptables_input(from: Option<&BTreeSet<IpAddr>>, v4: bool) -> String {
    let mut input = format!("*filter\n:{CHAIN} - [0:0]\n");
    if let Some(from) = from {
        for address in from.iter().filter(|address| address.is_ipv4() == v4) {
            input.push_str(&format!("-A {CHAIN} -s {address} -j RETURN\n"));
        }
        input.push_str(&format!("-A {CHAIN} -j DROP\n"));
    }
    input.push_str("COMMIT\n");
    input
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(addresses: &[&str]) -> BTreeSet<IpAddr> {
        addresses.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn a_gateway_at_any_address_admits_every_address() {
        let known = |text: &str| Some(text.parse().unwrap());
        let two = BTreeSet::from([known("203.0.113.5"), known("2001:db8::5")]);
        assert_eq!(admitted(&two), Some(at(&["203.0.113.5", "2001:db8::5"])));
        assert_eq!(
            admitted(&BTreeSet::from([known("203.0.113.5"), None])),
            None
        );
        assert_eq!(admitted(&BTreeSet::new()), Some(BTreeSet::new()));
    }

    #[test]
    fn nft_lets_in_the_gateways_alone() {
        let from = at(&["203.0.113.5", "203.0.113.6", "2001:db8::5"]);
        assert_eq!(
            nft_commands(Some(&from)),
            "table inet vpn_tunnels\n\
             delete table inet vpn_tunnels\n\
             table inet vpn_tunnels {\n\
             \x20   set gateways4 {\n\
             \x20       type ipv4_addr\n\
             \x20       elements = { 203.0.113.5, 203.0.113.6 }\n\
             \x20   }\n\
             \x20   set gateways6 {\n\
             \x20       type ipv6_addr\n\
             \x20       elements = { 2001:db8::5 }\n\
             \x20   }\n\
             \x20   chain gateways {\n\
             \x20       ip saddr @gateways4 return\n\
             \x20       ip6 saddr @gateways6 return\n\
             \x20       drop\n\
             \x20   }\n\
             \x20   chain input {\n\
             \x20       type filter hook input priority filter; policy accept;\n\
             \x20       udp dport { 500, 4500 } jump gateways\n\
             \x20       meta l4proto esp jump gateways\n\
             \x20   }\n\
             }\n"
        );
        // A set without an address has no elements line, which nft refuses
        // empty.
        assert!(!nft_commands(Some(&at(&["203.0.113.5"]))).contains("{  }"));
        assert_eq!(
            nft_commands(None),
            "table inet vpn_tunnels\ndelete table inet vpn_tunnels\n"
        );
    }

    #[test]
    fn iptables_lets_in_the_gateways_of_the_family_alone() {
        let from = at(&["203.0.113.5", "2001:db8::5"]);
        assert_eq!(
            iptables_input(Some(&from), true),
            "*filter\n:VPN_TUNNELS - [0:0]\n\
             -A VPN_TUNNELS -s 203.0.113.5 -j RETURN\n\
             -A VPN_TUNNELS -j DROP\nCOMMIT\n"
        );
        assert_eq!(
            iptables_input(Some(&from), false),
            "*filter\n:VPN_TUNNELS - [0:0]\n\
             -A VPN_TUNNELS -s 2001:db8::5 -j RETURN\n\
             -A VPN_TUNNELS -j DROP\nCOMMIT\n"
        );
        assert_eq!(
            iptables_input(None, true),
            "*filter\n:VPN_TUNNELS - [0:0]\nCOMMIT\n"
        );
    }
}
