//! The firewall's part of a lockdown. While the attack protection lets only
//! known networks sign in, new connections to ocserv's ports from any other
//! network are dropped, so that nobody there can try passwords. The rules
//! load the way the country rules do, into a table of their own.

use std::collections::BTreeSet;
use std::path::Path;

use maxminddb::{Reader, WithinOptions, geoip2};

use crate::countries::{Rule, RuleInput};
use crate::net::Network;

/// Whom the firewall lets connect to ocserv during a lockdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wall {
    /// ocserv's TCP and UDP ports, each once.
    pub ports: Vec<u16>,
    /// The networks that always connect, besides the private ones.
    pub exempt: Vec<Network>,
    /// The networks the accounts signed in from.
    pub networks: BTreeSet<String>,
    /// The internet providers of those networks, by number, while all of a
    /// provider's networks count as known.
    pub providers: BTreeSet<u32>,
}

impl Wall {
    /// What the rules do, without the networks that connect.
    fn input(&self) -> RuleInput {
        RuleInput {
            rule: Rule::Allow,
            codes: Vec::new(),
            ports: self.ports.clone(),
            exempt: self.exempt.clone(),
        }
    }

    /// The IPv4 and the IPv6 networks that connect: those the accounts signed
    /// in from, and every one the network database at `database` lists for
    /// their providers.
    fn listed(&self, database: Option<&Path>) -> Result<(Vec<Network>, Vec<Network>), String> {
        let mut listed = Vec::new();
        for text in &self.networks {
            listed.push(Network::parse(text)?);
        }
        if let Some(path) = database
            && !self.providers.is_empty()
        {
            let reader = Reader::open_readfile(path).map_err(|error| {
                format!(
                    "the network database {} cannot be read: {error}",
                    path.display()
                )
            })?;
            listed.extend(networks_of(&reader, &self.providers)?);
        }
        Ok(listed.into_iter().partition(Network::is_ipv4))
    }
}

/// Every network a network database lists for one of `providers`.
fn networks_of(
    database: &Reader<Vec<u8>>,
    providers: &BTreeSet<u32>,
) -> Result<Vec<Network>, String> {
    let mut networks = Vec::new();
    let walk = database
        .networks(WithinOptions::default())
        .map_err(|error| format!("the network database cannot be walked: {error}"))?;
    for item in walk {
        let found =
            item.map_err(|error| format!("the network database cannot be read: {error}"))?;
        let record: Option<geoip2::Asn> = found
            .decode()
            .map_err(|error| format!("a record of the network database cannot be read: {error}"))?;
        let number = record.and_then(|record| record.autonomous_system_number);
        if number.is_none_or(|number| !providers.contains(&number)) {
            continue;
        }
        let network = found.network().map_err(|error| {
            format!("a network of the network database cannot be read: {error}")
        })?;
        networks.push(Network::parse(&network.to_string())?);
    }
    Ok(networks)
}

/// Loads the rules while the helper runs, and takes them out for good as it
/// stops.
#[cfg(unix)]
pub struct Loader {
    config_dir: std::path::PathBuf,
    backend: crate::firewall::Backend,
    /// Whether the helper is stopping.
    stopped: crate::exclusive::Exclusive<bool>,
}

#[cfg(unix)]
impl Loader {
    /// A loader for the firewall `backend` that finds the network database
    /// under `config_dir`.
    pub fn new(config_dir: std::path::PathBuf, backend: crate::firewall::Backend) -> Loader {
        Loader {
            config_dir,
            backend,
            stopped: crate::exclusive::Exclusive::new(false),
        }
    }

    /// Makes the rules match `wall`, or takes them out while there is none.
    /// Once the helper is stopping, it changes nothing.
    pub fn load(&self, wall: Option<&Wall>) -> Result<(), String> {
        use crate::geoip::{Locator, key_is_set, locator_copy};
        let stopped = self.stopped.claim().map_err(unusable)?;
        if *stopped {
            return Ok(());
        }
        let place = crate::countries::LOCKDOWN;
        let Some(wall) = wall else {
            return place.unload(self.backend);
        };
        let key_set = key_is_set(&self.config_dir)?;
        let database = locator_copy(&self.config_dir, Locator::Network, key_set)?;
        let (v4, v6) = wall.listed(database.as_deref())?;
        place.load(&wall.input(), (&v4, &v6), self.backend)
    }

    /// Takes the rules out, so that no lockdown outlasts the helper that
    /// would end it.
    pub fn stop(&self) -> Result<(), String> {
        let mut stopped = self.stopped.claim().map_err(unusable)?;
        *stopped = true;
        crate::countries::LOCKDOWN.unload(self.backend)
    }
}

#[cfg(unix)]
fn unusable(broken: crate::exclusive::Broken) -> String {
    format!("the lockdown's rules cannot be changed after a failure: {broken}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::countries::sample::{database_of, map, string, uint32};
    use crate::testdir::TestDir;

    /// A network database that gives provider 64500 two networks and provider
    /// 64501 one.
    fn database(dir: &TestDir) -> std::path::PathBuf {
        let provider = |number: u32, name: &str| {
            map(&[
                ("autonomous_system_number", uint32(number)),
                ("autonomous_system_organization", string(name)),
            ])
        };
        let path = dir.path().join("networks.mmdb");
        let bytes = database_of(
            "Test-ASN",
            &[
                ("198.51.100.0/24", provider(64500, "First")),
                ("203.0.113.0/25", provider(64501, "Second")),
                ("203.0.113.128/25", provider(64500, "First")),
            ],
        );
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn wall(networks: &[&str], providers: &[u32]) -> Wall {
        Wall {
            ports: vec![443],
            exempt: vec![Network::parse("192.0.2.0/24").unwrap()],
            networks: networks.iter().map(|text| (*text).to_owned()).collect(),
            providers: providers.iter().copied().collect(),
        }
    }

    fn texts(networks: &[Network]) -> Vec<String> {
        networks.iter().map(Network::to_string).collect()
    }

    #[test]
    fn known_networks_and_all_of_their_providers_connect() {
        let dir = TestDir::new();
        let path = database(&dir);
        let networks = ["192.0.2.0/24", "2001:db8:7::/48"];
        let (v4, v6) = wall(&networks, &[64500]).listed(Some(&path)).unwrap();
        assert_eq!(
            texts(&v4),
            ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.128/25"]
        );
        assert_eq!(texts(&v6), ["2001:db8:7::/48"]);

        let (v4, _v6) = wall(&networks, &[]).listed(Some(&path)).unwrap();
        assert_eq!(texts(&v4), ["192.0.2.0/24"]);
        let (v4, _v6) = wall(&networks, &[64500]).listed(None).unwrap();
        assert_eq!(texts(&v4), ["192.0.2.0/24"]);
    }

    #[test]
    fn a_network_or_a_database_that_cannot_be_read_is_named() {
        let dir = TestDir::new();
        let missing = dir.path().join("missing.mmdb");
        let error = wall(&[], &[64500]).listed(Some(&missing)).unwrap_err();
        assert!(error.contains("missing.mmdb"), "{error}");
        assert!(wall(&["elsewhere"], &[]).listed(None).is_err());
    }

    #[test]
    fn everyone_else_is_dropped_at_the_vpns_ports() {
        let input = wall(&["198.51.100.0/24"], &[]).input();
        assert_eq!(input.rule, Rule::Allow);
        assert_eq!(input.ports, [443]);
        assert_eq!(texts(&input.exempt), ["192.0.2.0/24"]);
    }
}
