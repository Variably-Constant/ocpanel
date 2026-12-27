//! Address translation (NAT) and forwarding for VPN clients on a plain host,
//! which the NAT setting turns on there: what clients send to other networks
//! leaves with the host's own address, so no other network needs a route back
//! to them. The rules are part of ocpanel's own firewall. Forwarding is a
//! setting of the kernel, which stays on until the host restarts, since other
//! programs can rely on it too.
//!
//! Another firewall on the host, such as ufw, can still drop what clients
//! send. ocpanel's rules count the packets they let pass and those that leave
//! the host, so the panel can say when none leaves.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::attention::Concern;
use crate::exposure;
use crate::net::{Covered, Network};

/// The setting, which the image's entrypoint reads too.
pub const SETTING: &str = "NAT";

/// The seconds between two looks at the counts.
const EVERY: u64 = 60;

/// How many looks in a row must find that clients tried and nothing left. A
/// client can spend one of them on an address the other firewall blocks on
/// purpose.
const LOOKS: u64 = 2;

/// Whether `stored`, the settings the panel stored, turn the translation on.
/// A host starts without it, since its own firewall can do it already.
pub fn enabled(stored: &BTreeMap<String, String>) -> bool {
    stored.get(SETTING).is_some_and(|value| value == "true")
}

/// The networks whose traffic leaves translated: those VPN clients get their
/// addresses from, as the ocserv.conf at `config` and its groups' files give
/// them, while `stored` turns the translation on, and none otherwise.
pub fn networks(stored: &BTreeMap<String, String>, config: &Path) -> Result<Vec<Network>, String> {
    match enabled(stored) {
        true => Ok(outermost(exposure::host_pools(config)?)),
        false => Ok(Vec::new()),
    }
}

/// `networks` without those inside another one, which an nftables set of
/// ranges refuses.
fn outermost(mut networks: Vec<Network>) -> Vec<Network> {
    networks.sort_by_key(Network::prefix);
    let mut covered = Covered::default();
    networks.retain(|network| {
        let outer = !covered.overlaps(network);
        if outer {
            covered.add(network);
        }
        outer
    });
    networks
}

/// The kernel's network settings.
pub const KERNEL: &str = "/proc/sys/net";

/// The kernel's table of IPv6 routes.
pub const ROUTES6: &str = "/proc/net/ipv6_route";

/// Has the kernel forward packets of each address family in `networks`.
/// `kernel` is KERNEL, and `routes6` reads ROUTES6.
///
/// A kernel that forwards IPv6 removes the default routes it took from router
/// advertisements and takes no more, except on an interface whose accept_ra
/// is 2. The interfaces with such a route get that value first.
pub fn forward(
    networks: &[Network],
    kernel: &Path,
    routes6: &dyn Fn() -> Result<String, String>,
) -> Result<(), String> {
    if networks.iter().any(Network::is_ipv4) {
        turn_on(&kernel.join("ipv4").join("ip_forward"))?;
    }
    if networks.iter().all(Network::is_ipv4) {
        return Ok(());
    }
    let interfaces = kernel.join("ipv6").join("conf");
    let switch = interfaces.join("all").join("forwarding");
    if value_of(&switch)? == "1" {
        return Ok(());
    }
    for interface in announced(&routes6()?)? {
        let accepts = interfaces.join(interface).join("accept_ra");
        if value_of(&accepts)? == "1" {
            set(&accepts, "2")?;
        }
    }
    turn_on(&switch)
}

/// The default routes in `table`, what ROUTES6 contains, each with its flags
/// and its interface.
fn default_routes6(table: &str) -> Result<Vec<(u32, String)>, String> {
    let mut routes = Vec::new();
    for line in table.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [
            destination,
            prefix,
            _source,
            _source_prefix,
            _gateway,
            _metric,
            _refs,
            _use,
            flags,
            interface,
        ] = fields.as_slice()
        else {
            return Err(format!(
                "a {ROUTES6} line does not have 10 fields: '{line}'"
            ));
        };
        let flags = u32::from_str_radix(flags, 16)
            .map_err(|error| format!("'{flags}' in {ROUTES6} is not hexadecimal: {error}"))?;
        if *prefix == "00" && destination.bytes().all(|digit| digit == b'0') {
            routes.push((flags, (*interface).to_owned()));
        }
    }
    Ok(routes)
}

/// The interfaces whose default route came from a router advertisement, in
/// `table`, what ROUTES6 contains.
fn announced(table: &str) -> Result<BTreeSet<String>, String> {
    // RTF_DEFAULT and RTF_ADDRCONF, the flags of the routes the kernel removes.
    const ANNOUNCED: u32 = 0x0005_0000;
    let routes = default_routes6(table)?.into_iter();
    Ok(routes
        .filter(|(flags, _interface)| flags & ANNOUNCED != 0)
        .map(|(_flags, interface)| interface)
        .collect())
}

/// firewalld with the interfaces it has in no zone: those in `table4` and
/// `table6`, the kernel's tables of IPv4 and of IPv6 routes, that `zones`,
/// what `firewall-cmd --get-active-zones` prints, does not name.
#[cfg(any(unix, test))]
fn firewalld(table4: &str, table6: &str, zones: &str) -> Result<OtherFirewall, String> {
    // RTF_REJECT, the flag of the route by which the kernel refuses what no
    // other route takes.
    const REFUSES: u32 = 0x0200;
    let zoned: Vec<&str> = zones
        .lines()
        .filter_map(|line| line.trim().strip_prefix("interfaces:"))
        .flat_map(str::split_whitespace)
        .collect();
    // A name that ends in + stands for every interface that begins with the
    // rest.
    let in_a_zone = |interface: &str| {
        zoned.iter().any(|name| match name.strip_suffix('+') {
            Some(beginning) => interface.starts_with(beginning),
            None => interface == *name,
        })
    };
    let mut interfaces = exposure::interfaces(table4)?;
    for (flags, interface) in default_routes6(table6)? {
        if flags & REFUSES == 0 {
            interfaces.insert(interface, true);
        }
    }
    let (mut cards, mut others) = (Vec::new(), Vec::new());
    for (interface, default) in interfaces {
        match default {
            _ if in_a_zone(&interface) => {}
            true => cards.push(interface),
            false => others.push(interface),
        }
    }
    Ok(OtherFirewall::Firewalld { cards, others })
}

/// The kernel setting at `path`.
fn value_of(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .map(|text| text.trim().to_owned())
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn set(path: &Path, value: &str) -> Result<(), String> {
    fs::write(path, format!("{value}\n")).map_err(|error| format!("{}: {error}", path.display()))
}

/// Sets the kernel setting at `path` to 1 unless it is.
fn turn_on(path: &Path) -> Result<(), String> {
    match value_of(path)? == "1" {
        true => Ok(()),
        false => set(path, "1"),
    }
}

/// The packets of new connections from VPN clients to other networks that
/// ocpanel's rules counted since they were loaded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Those ocpanel's own rules let pass, before the host's other rules.
    pub tried: u64,
    /// Those that left the host, behind all rules.
    pub left: u64,
}

/// Another firewall on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum OtherFirewall {
    Ufw,
    Firewalld {
        /// The interfaces of the default routes that are in none of its zones.
        /// It lets nothing out through them that another computer sent.
        cards: Vec<String>,
        /// The interfaces of other routes that are in none of its zones.
        others: Vec<String>,
    },
    /// One that ocpanel does not know.
    Unknown,
}

/// What the translation needs of the host.
pub trait Host: Send {
    /// Has ocpanel's firewall translate what comes from `networks`, and from
    /// no others.
    fn translate(&mut self, networks: &[Network]) -> Result<(), String>;
    /// Has the kernel forward packets of each address family in `networks`.
    fn forward(&mut self, networks: &[Network]) -> Result<(), String>;
    fn counts(&mut self) -> Result<Counts, String>;
    fn other_firewall(&mut self) -> Result<OtherFirewall, String>;
}

/// Since when nothing that clients sent has left the host.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stopped {
    since: u64,
    /// How many looks in a row found it.
    looks: u64,
    by: OtherFirewall,
}

/// The translation as the helper keeps it.
pub struct Nat {
    host: Box<dyn Host>,
    /// The networks to translate, as the settings last gave them; none before
    /// the helper first read these.
    networks: Option<Vec<Network>>,
    /// Why the rules or the forwarding are not in place; none once they are.
    problem: Option<String>,
    /// The counts of the last look.
    last: Counts,
    stopped: Option<Stopped>,
    /// When the last look was, in Unix seconds.
    looked: u64,
}

impl Nat {
    pub fn new(host: Box<dyn Host>) -> Nat {
        Nat {
            host,
            networks: None,
            problem: None,
            last: Counts::default(),
            stopped: None,
            looked: 0,
        }
    }

    /// Has the host translate and forward what comes from `networks`, unless
    /// it was told so before.
    pub fn settle(&mut self, networks: Vec<Network>) -> Result<(), String> {
        if self.networks.as_ref() == Some(&networks) {
            return Ok(());
        }
        self.networks = Some(networks);
        self.stopped = None;
        self.apply()
    }

    fn apply(&mut self) -> Result<(), String> {
        let networks = self.networks.as_deref().unwrap_or(&[]);
        self.last = Counts::default();
        let applied = self
            .host
            .translate(networks)
            .and_then(|()| self.host.forward(networks));
        self.problem = applied.as_ref().err().cloned();
        applied
    }

    /// Whether the next look is due at `now`.
    pub fn is_due(&self, now: u64) -> bool {
        now.saturating_sub(self.looked) >= EVERY
    }

    /// Tries again what failed, turns forwarding on again when another program
    /// turned it off, and compares the counts with those of the last look.
    pub fn look(&mut self, now: u64) -> Result<(), String> {
        self.looked = now;
        let Some(networks) = self.networks.as_deref().filter(|found| !found.is_empty()) else {
            return Ok(());
        };
        if self.problem.is_some() {
            self.apply()?;
        } else {
            let forwarded = self.host.forward(networks);
            self.problem = forwarded.as_ref().err().cloned();
            forwarded?;
        }
        let counts = self.host.counts()?;
        let last = std::mem::replace(&mut self.last, counts);
        // The counts begin at 0 again when the firewall is loaded again.
        let before = match counts.tried < last.tried || counts.left < last.left {
            true => Counts::default(),
            false => last,
        };
        if counts.left > before.left {
            self.stopped = None;
        } else if counts.tried > before.tried {
            let by = self.host.other_firewall()?;
            self.stopped = Some(match self.stopped.take() {
                Some(stopped) => Stopped {
                    looks: stopped.looks.saturating_add(1),
                    by,
                    ..stopped
                },
                None => Stopped {
                    since: now,
                    looks: 1,
                    by,
                },
            });
        }
        Ok(())
    }

    /// The Needs attention problem: that the rules or the forwarding are not in
    /// place, or that another firewall stops what the clients send.
    pub fn concern(&self) -> Option<Concern> {
        if let Some(why) = &self.problem {
            return Some(Concern::NatFailed { why: why.clone() });
        }
        let stopped = self
            .stopped
            .as_ref()
            .filter(|stopped| stopped.looks >= LOOKS)?;
        Some(Concern::ClientsStopped {
            since: stopped.since,
            by: stopped.by.clone(),
            networks: self
                .networks
                .iter()
                .flatten()
                .map(ToString::to_string)
                .collect(),
        })
    }
}

/// Whether `text`, what /etc/ufw/ufw.conf contains, has ufw on.
#[cfg(any(unix, test))]
fn ufw_is_on(text: &str) -> bool {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .any(|(name, value)| {
            name.trim() == "ENABLED" && value.trim().trim_matches('"').eq_ignore_ascii_case("yes")
        })
}
#[cfg(unix)]
mod system {
    use std::fs;
    use std::io::ErrorKind;
    use std::path::Path;

    use super::{Counts, Host, KERNEL, OtherFirewall, ROUTES6, firewalld, ufw_is_on};
    use crate::command;
    use crate::console::log_warn;
    use crate::exposure::ROUTES;
    use crate::firewall::Backend;
    use crate::host_firewall;
    use crate::net::Network;

    /// Where ufw keeps whether it is on.
    const UFW: &str = "/etc/ufw/ufw.conf";

    /// This host, whose firewall ocpanel's rules are in.
    pub struct ThisHost {
        pub backend: Backend,
    }

    /// Has this host's kernel forward packets of each address family in
    /// `networks`.
    pub fn forward_here(networks: &[Network]) -> Result<(), String> {
        super::forward(networks, Path::new(KERNEL), &|| {
            fs::read_to_string(ROUTES6).map_err(|error| format!("{ROUTES6}: {error}"))
        })
        .map_err(|error| {
            format!("the kernel could not be told to forward the clients' packets: {error}")
        })
    }

    impl Host for ThisHost {
        fn translate(&mut self, networks: &[Network]) -> Result<(), String> {
            host_firewall::translate(networks, self.backend)
        }

        fn forward(&mut self, networks: &[Network]) -> Result<(), String> {
            forward_here(networks)
        }

        fn counts(&mut self) -> Result<Counts, String> {
            host_firewall::client_counts(self.backend)
        }

        fn other_firewall(&mut self) -> Result<OtherFirewall, String> {
            let ufw = match fs::read_to_string(UFW) {
                Ok(text) => ufw_is_on(&text),
                Err(error) if error.kind() == ErrorKind::NotFound => false,
                Err(error) => return Err(format!("{UFW}: {error}")),
            };
            if ufw {
                return Ok(OtherFirewall::Ufw);
            }
            if !host_firewall::firewalld_runs(self.backend)? {
                return Ok(OtherFirewall::Unknown);
            }
            Ok(match firewalld_here() {
                Ok(firewalld) => firewalld,
                Err(error) => {
                    log_warn!(
                        "helper",
                        "firewalld could not be asked for the zones of the network cards: {error}"
                    );
                    OtherFirewall::Firewalld {
                        cards: Vec::new(),
                        others: Vec::new(),
                    }
                }
            })
        }
    }

    /// This host's firewalld with the interfaces it has in no zone.
    fn firewalld_here() -> Result<OtherFirewall, String> {
        let table4 = fs::read_to_string(ROUTES).map_err(|error| format!("{ROUTES}: {error}"))?;
        let table6 = match fs::read_to_string(ROUTES6) {
            Ok(table) => table,
            // The kernel runs without IPv6.
            Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
            Err(error) => return Err(format!("{ROUTES6}: {error}")),
        };
        let zones = command::run("firewall-cmd", &["--get-active-zones"], b"")?;
        if !zones.status.success() {
            return Err(zones.failed("firewall-cmd --get-active-zones"));
        }
        firewalld(&table4, &table6, &zones.stdout)
    }
}

#[cfg(unix)]
pub use system::{ThisHost, forward_here};

/// A host that records what it is told, for the tests and the development
/// server.
#[cfg(any(test, debug_assertions))]
#[derive(Clone, Default)]
pub struct Fake {
    pub told: std::sync::Arc<crate::exclusive::Exclusive<Told>>,
}

/// What a [`Fake`] was told, and what it says.
#[cfg(any(test, debug_assertions))]
#[derive(Default)]
pub struct Told {
    pub translated: Vec<String>,
    pub forwarded: Vec<String>,
    pub counts: Counts,
    /// Why the kernel does not forward; none while it does.
    pub refuses: Option<String>,
    /// The firewall that stops all clients, one of whom tries before each
    /// look; none while it lets them out.
    pub stops: Option<OtherFirewall>,
}

#[cfg(any(test, debug_assertions))]
impl Fake {
    pub fn with<T>(&self, change: impl FnOnce(&mut Told) -> T) -> Result<T, String> {
        let mut told = self
            .told
            .claim()
            .map_err(|error| format!("the fake host is unusable: {error}"))?;
        Ok(change(&mut told))
    }
}

#[cfg(any(test, debug_assertions))]
impl Host for Fake {
    fn translate(&mut self, networks: &[Network]) -> Result<(), String> {
        self.with(|told| told.translated = networks.iter().map(ToString::to_string).collect())
    }

    fn forward(&mut self, networks: &[Network]) -> Result<(), String> {
        self.with(|told| match &told.refuses {
            Some(why) if !networks.is_empty() => Err(why.clone()),
            _ => {
                told.forwarded = networks.iter().map(ToString::to_string).collect();
                Ok(())
            }
        })?
    }

    fn counts(&mut self) -> Result<Counts, String> {
        self.with(|told| {
            if told.stops.is_some() {
                told.counts.tried += 1;
            }
            told.counts
        })
    }

    fn other_firewall(&mut self) -> Result<OtherFirewall, String> {
        self.with(|told| match &told.stops {
            Some(by) => by.clone(),
            None => OtherFirewall::Ufw,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn nets(texts: &[&str]) -> Vec<Network> {
        texts
            .iter()
            .map(|text| Network::parse(text).unwrap())
            .collect()
    }

    #[test]
    fn a_host_translates_its_pools_once_the_setting_is_on() {
        let dir = TestDir::new();
        let config = dir.path().join("ocserv.conf");
        fs::write(
            &config,
            "ipv4-network = 192.168.255.0/24\nipv6-network = fd3e:7a0c:5b19::/64\n",
        )
        .unwrap();
        let stored = |value: &str| BTreeMap::from([(SETTING.to_owned(), value.to_owned())]);
        assert_eq!(networks(&BTreeMap::new(), &config).unwrap(), []);
        assert_eq!(networks(&stored("false"), &config).unwrap(), []);
        assert_eq!(
            networks(&stored("true"), &config).unwrap(),
            nets(&["192.168.255.0/24", "fd3e:7a0c:5b19::/64"])
        );
    }

    #[test]
    fn a_network_inside_another_is_left_out() {
        assert_eq!(
            outermost(nets(&[
                "10.20.1.0/24",
                "10.20.0.0/16",
                "10.21.0.0/24",
                "10.21.0.0/24",
                "fd00::/64",
            ])),
            nets(&["10.20.0.0/16", "10.21.0.0/24", "fd00::/64"])
        );
    }

    /// A kernel's settings with forwarding off, and accept_ra as `accepts`
    /// gives it for each interface.
    fn kernel(accepts: &[(&str, &str)]) -> TestDir {
        let dir = TestDir::new();
        let put = |path: &str, value: &str| {
            let file = dir.path().join(path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, format!("{value}\n")).unwrap();
        };
        put("ipv4/ip_forward", "0");
        put("ipv6/conf/all/forwarding", "0");
        for (interface, value) in accepts {
            put(&format!("ipv6/conf/{interface}/accept_ra"), value);
        }
        dir
    }

    fn read(dir: &TestDir, path: &str) -> String {
        fs::read_to_string(dir.path().join(path))
            .unwrap()
            .trim()
            .to_owned()
    }

    const TABLE6: &str = "\
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe80000000000000021122fffe334455 00000400 00000001 00000000 00450003     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe80000000000000021122fffe334456 00000400 00000001 00000000 00000003     eth1
";

    #[test]
    fn forwarding_ipv6_keeps_the_default_route_a_router_announced() {
        let dir = kernel(&[("eth0", "1"), ("eth1", "1"), ("vpns0", "1")]);
        let pools = nets(&["192.168.255.0/24", "fd00::/64"]);
        forward(&pools, dir.path(), &|| Ok(TABLE6.to_owned())).unwrap();
        assert_eq!(read(&dir, "ipv4/ip_forward"), "1");
        assert_eq!(read(&dir, "ipv6/conf/all/forwarding"), "1");
        assert_eq!(read(&dir, "ipv6/conf/eth0/accept_ra"), "2");
        assert_eq!(read(&dir, "ipv6/conf/eth1/accept_ra"), "1");
        assert_eq!(read(&dir, "ipv6/conf/vpns0/accept_ra"), "1");

        let off = kernel(&[("eth0", "0")]);
        forward(&pools, off.path(), &|| Ok(TABLE6.to_owned())).unwrap();
        assert_eq!(read(&off, "ipv6/conf/eth0/accept_ra"), "0");
        assert_eq!(read(&off, "ipv6/conf/all/forwarding"), "1");
        assert!(announced("one two\n").is_err());
    }

    #[test]
    fn firewalld_is_told_with_the_cards_it_has_in_no_zone() {
        let table4 = "Iface\tDestination\tGateway\n\
             ens3\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
             ens4\t00000A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
             vpns0\t0200A8C0\t00000000\t0005\t0\t0\t0\tFFFFFFFF\t0\t0\t0\n";
        let refusing = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 \
             00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo\n";
        let found = |table6: &str, zones: &str| match firewalld(table4, table6, zones).unwrap() {
            OtherFirewall::Firewalld { cards, others } => (cards.join(" "), others.join(" ")),
            other => panic!("{other:?}"),
        };
        let expected = |cards: &str, others: &str| (cards.to_owned(), others.to_owned());
        for none in ["", "public (default)\n"] {
            assert_eq!(found(refusing, none), expected("ens3", "ens4"));
        }
        assert_eq!(
            found("", "public\n  interfaces: ens4\n"),
            expected("ens3", "")
        );
        assert_eq!(
            found(
                &format!("{TABLE6}{refusing}"),
                "internal\n  interfaces: ens4\n\
                 public (default)\n  interfaces: eth1 ens3 vpns+\n  sources: 10.0.0.0/8\n"
            ),
            expected("eth0", "")
        );
        assert_eq!(found("", "public\n  interfaces: ens+\n"), expected("", ""));
        assert_eq!(
            found("", "public\n  interfaces: ens\n"),
            expected("ens3", "ens4")
        );
        assert!(firewalld(table4, "one two\n", "").is_err());
    }

    #[test]
    fn only_the_families_of_the_networks_are_forwarded() {
        let dir = kernel(&[("eth0", "1")]);
        let unread = || -> Result<String, String> { Err("read without need".to_owned()) };
        forward(&[], dir.path(), &unread).unwrap();
        assert_eq!(read(&dir, "ipv4/ip_forward"), "0");
        forward(&nets(&["10.0.0.0/8"]), dir.path(), &unread).unwrap();
        assert_eq!(read(&dir, "ipv4/ip_forward"), "1");
        assert_eq!(read(&dir, "ipv6/conf/all/forwarding"), "0");
    }

    #[test]
    fn another_firewall_is_named_once_nothing_leaves_for_two_looks() {
        let host = Fake::default();
        let mut nat = Nat::new(Box::new(host.clone()));
        let count = |tried, left| {
            host.with(|told| told.counts = Counts { tried, left })
                .unwrap();
        };
        nat.settle(nets(&["192.168.255.0/24"])).unwrap();
        assert_eq!(
            host.with(|told| (told.translated.clone(), told.forwarded.clone()))
                .unwrap(),
            (
                vec!["192.168.255.0/24".to_owned()],
                vec!["192.168.255.0/24".to_owned()]
            )
        );
        assert!(nat.is_due(60));
        nat.look(60).unwrap();
        assert!(!nat.is_due(119));
        assert_eq!(nat.concern(), None);
        count(5, 0);
        nat.look(120).unwrap();
        assert_eq!(nat.concern(), None);
        nat.look(180).unwrap();
        assert_eq!(nat.concern(), None);
        count(9, 0);
        nat.look(240).unwrap();
        assert_eq!(
            nat.concern(),
            Some(Concern::ClientsStopped {
                since: 120,
                by: OtherFirewall::Ufw,
                networks: vec!["192.168.255.0/24".to_owned()],
            })
        );
        count(12, 3);
        nat.look(300).unwrap();
        assert_eq!(nat.concern(), None);
        // The firewall was loaded again, and a client connected through it.
        count(2, 2);
        nat.look(360).unwrap();
        assert_eq!(nat.concern(), None);
    }

    #[test]
    fn what_failed_is_told_and_tried_again() {
        let host = Fake::default();
        let mut nat = Nat::new(Box::new(host.clone()));
        host.with(|told| told.refuses = Some("read-only".to_owned()))
            .unwrap();
        nat.settle(Vec::new()).unwrap();
        assert_eq!(nat.concern(), None);
        assert!(nat.settle(nets(&["10.0.0.0/8"])).is_err());
        assert_eq!(
            nat.concern(),
            Some(Concern::NatFailed {
                why: "read-only".to_owned()
            })
        );
        nat.settle(nets(&["10.0.0.0/8"])).unwrap();
        assert!(nat.look(60).is_err());
        host.with(|told| told.refuses = None).unwrap();
        nat.look(120).unwrap();
        assert_eq!(nat.concern(), None);
        nat.settle(Vec::new()).unwrap();
        assert!(host.with(|told| told.translated.is_empty()).unwrap());
    }

    #[test]
    fn ufw_is_on_only_where_its_file_says_so() {
        assert!(ufw_is_on("# ufw\nENABLED=yes\nLOGLEVEL=low\n"));
        assert!(!ufw_is_on("ENABLED=no\n"));
        assert!(!ufw_is_on("# ENABLED=yes\n"));
    }
}
