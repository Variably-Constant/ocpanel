//! Public DNS services that do not resolve the names on their block lists. A
//! group's or a user's settings offer them by name in place of typed
//! addresses. The addresses, and what each filter blocks, are those on the
//! service's own pages.

use std::collections::BTreeSet;

/// One of a service's filters.
pub struct Filter {
    /// What a settings form sends for it.
    pub key: &'static str,
    /// The service, and what the filter blocks.
    pub label: &'static str,
    /// Its servers' addresses, in the order the service lists them.
    ipv4: [&'static str; 2],
    ipv6: &'static [&'static str],
}

/// Every filter, in the order of the services' names.
pub const FILTERS: &[Filter] = &[
    Filter {
        key: "adguard",
        label: "AdGuard DNS: ads, tracking and phishing",
        ipv4: ["94.140.14.14", "94.140.15.15"],
        ipv6: &["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
    },
    Filter {
        key: "adguard-family",
        label: "AdGuard DNS: ads, tracking, phishing and adult websites",
        ipv4: ["94.140.14.15", "94.140.15.16"],
        ipv6: &["2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff"],
    },
    Filter {
        key: "cleanbrowsing-security",
        label: "CleanBrowsing: malware, phishing and spam",
        ipv4: ["185.228.168.9", "185.228.169.9"],
        ipv6: &["2a0d:2a00:1::2", "2a0d:2a00:2::2"],
    },
    Filter {
        key: "cleanbrowsing-adult",
        label: "CleanBrowsing: malware, phishing and adult content",
        ipv4: ["185.228.168.10", "185.228.169.11"],
        ipv6: &["2a0d:2a00:1::1", "2a0d:2a00:2::1"],
    },
    Filter {
        key: "cleanbrowsing-family",
        label: "CleanBrowsing: malware, phishing, adult and mixed content, and proxies",
        ipv4: ["185.228.168.168", "185.228.169.168"],
        ipv6: &["2a0d:2a00:1::", "2a0d:2a00:2::"],
    },
    Filter {
        key: "cloudflare-malware",
        label: "Cloudflare: malware and phishing",
        ipv4: ["1.1.1.2", "1.0.0.2"],
        ipv6: &["2606:4700:4700::1112", "2606:4700:4700::1002"],
    },
    Filter {
        key: "cloudflare-family",
        label: "Cloudflare: malware, phishing and adult content",
        ipv4: ["1.1.1.3", "1.0.0.3"],
        ipv6: &["2606:4700:4700::1113", "2606:4700:4700::1003"],
    },
    Filter {
        key: "controld-malware",
        label: "Control D: malware",
        ipv4: ["76.76.2.1", "76.76.10.1"],
        ipv6: &["2606:1a40::1", "2606:1a40:1::1"],
    },
    Filter {
        key: "controld-ads",
        label: "Control D: malware, ads and trackers",
        ipv4: ["76.76.2.2", "76.76.10.2"],
        ipv6: &["2606:1a40::2", "2606:1a40:1::2"],
    },
    Filter {
        key: "controld-social",
        label: "Control D: major social media",
        ipv4: ["76.76.2.3", "76.76.10.3"],
        ipv6: &["2606:1a40::3", "2606:1a40:1::3"],
    },
    Filter {
        key: "controld-family",
        label: "Control D: malware, ads, trackers, adult content, drugs and alcohol",
        ipv4: ["76.76.2.4", "76.76.10.4"],
        ipv6: &["2606:1a40::4", "2606:1a40:1::4"],
    },
    Filter {
        key: "dns4eu",
        label: "DNS4EU: malware and phishing",
        ipv4: ["86.54.11.1", "86.54.11.201"],
        ipv6: &["2a13:1001::86:54:11:1", "2a13:1001::86:54:11:201"],
    },
    Filter {
        key: "dns4eu-child",
        label: "DNS4EU: malware, phishing and content unsuitable for children",
        ipv4: ["86.54.11.12", "86.54.11.212"],
        ipv6: &["2a13:1001::86:54:11:12", "2a13:1001::86:54:11:212"],
    },
    Filter {
        key: "dns4eu-ads",
        label: "DNS4EU: malware, phishing, ads and tracking",
        ipv4: ["86.54.11.13", "86.54.11.213"],
        ipv6: &["2a13:1001::86:54:11:13", "2a13:1001::86:54:11:213"],
    },
    Filter {
        key: "dns4eu-child-ads",
        label: "DNS4EU: malware, phishing, ads, tracking and content unsuitable for children",
        ipv4: ["86.54.11.11", "86.54.11.211"],
        ipv6: &["2a13:1001::86:54:11:11", "2a13:1001::86:54:11:211"],
    },
    Filter {
        key: "familyshield",
        label: "OpenDNS FamilyShield: adult content",
        ipv4: ["208.67.222.123", "208.67.220.123"],
        ipv6: &[],
    },
    Filter {
        key: "quad9",
        label: "Quad9: malware",
        ipv4: ["9.9.9.9", "149.112.112.112"],
        ipv6: &["2620:fe::fe", "2620:fe::9"],
    },
];

impl Filter {
    /// The addresses of its servers; those with IPv6 only when `ipv6`.
    pub fn servers(&self, ipv6: bool) -> Vec<String> {
        let more = match ipv6 {
            true => self.ipv6,
            false => &[],
        };
        self.ipv4
            .iter()
            .chain(more)
            .map(|server| (*server).to_owned())
            .collect()
    }
}

/// The filter a settings form names by `key`.
pub fn named(key: &str) -> Option<&'static Filter> {
    FILTERS.iter().find(|filter| filter.key == key)
}

/// The filter whose servers `servers` are, with or without those that have
/// an IPv6 address.
pub fn of(servers: &[String]) -> Option<&'static Filter> {
    let given: BTreeSet<&String> = servers.iter().collect();
    FILTERS.iter().find(|filter| {
        [false, true].into_iter().any(|ipv6| {
            let own = filter.servers(ipv6);
            own.iter().collect::<BTreeSet<&String>>() == given
        })
    })
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn every_filter_has_a_key_a_label_and_servers_of_its_own() {
        let mut keys = BTreeSet::new();
        let mut labels = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        for filter in FILTERS {
            assert!(keys.insert(filter.key), "{}", filter.key);
            assert!(labels.insert(filter.label), "{}", filter.label);
            for server in filter.servers(true) {
                let address: IpAddr = server.parse().unwrap();
                assert_eq!(address.to_string(), server);
                assert!(addresses.insert(address), "{server}");
            }
            assert!(filter.servers(false).iter().all(|own| !own.contains(':')));
        }
        assert!(labels.iter().is_sorted_by_key(|label| {
            let service = label.split(": ").next();
            service.map(str::to_lowercase)
        }));
    }

    #[test]
    fn a_filter_is_known_by_its_key_and_by_its_servers() {
        for filter in FILTERS {
            assert_eq!(named(filter.key).unwrap().label, filter.label);
            for ipv6 in [false, true] {
                let mut servers = filter.servers(ipv6);
                servers.reverse();
                assert_eq!(of(&servers).unwrap().key, filter.key);
                servers.pop();
                assert!(of(&servers).is_none(), "{servers:?}");
            }
        }
        assert!(named("typed").is_none());
        assert!(of(&[]).is_none());
        let mixed = ["9.9.9.9", "149.112.112.112", "10.0.0.53"].map(str::to_owned);
        assert!(of(&mixed).is_none());
    }
}
