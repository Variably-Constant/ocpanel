//! The parts of the container firewall that change while it runs. The
//! blocklist, which the helper changes as it changes: the `blocked4` and
//! `blocked6` sets of the nftables table firewall.sh loads, or with legacy
//! iptables, the drop rules of its VPN_BLOCK chains. And the site-to-site
//! and policy part, which `sites` plans and the helper and `ocpanel
//! site-sync` load, with the open connections that a rule let through whose
//! last day has passed.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(any(test, debug_assertions))]
use std::sync::Arc;

use crate::conntrack::Connection;
use crate::countries::RuleInput;
#[cfg(any(test, debug_assertions))]
use crate::exclusive::Exclusive;
use crate::net::Network;
use crate::sites::Plan;

/// The firewall the helper changes.
pub trait Firewall: Send {
    /// Admits packets from the networks `lifted` again, and drops every packet
    /// from those in `added` from now on.
    fn change_blocks(&mut self, added: &[Network], lifted: &[Network]) -> Result<(), String>;
    /// Drops every packet from `network` from now on.
    fn block(&mut self, network: &Network) -> Result<(), String> {
        self.change_blocks(std::slice::from_ref(network), &[])
    }
    /// Admits packets from `network` again.
    fn unblock(&mut self, network: &Network) -> Result<(), String> {
        self.change_blocks(&[], std::slice::from_ref(network))
    }
    /// Makes the site-to-site part match the plan `plan` returns, and
    /// returns that plan. `plan` runs under the lock that keeps two of these
    /// from interleaving, so the sessions it reads are still the sessions
    /// when the plan loads.
    fn sync_sites(
        &mut self,
        plan: &mut dyn FnMut() -> Result<Plan, String>,
    ) -> Result<Plan, String>;
    /// Ends each open connection `over` names a rule for; how many it ended,
    /// by rule.
    fn end_connections(
        &mut self,
        over: &dyn Fn(&Connection) -> Option<u64>,
    ) -> Result<BTreeMap<u64, u64>, String>;
    /// Makes the country rules match `input`, or removes them while it is
    /// none.
    fn load_countries(&mut self, input: Option<&RuleInput>) -> Result<(), String>;
    /// The packets each policy rule matched, by its counter's name, as
    /// `policy_firewall::counter_name` gives it.
    fn policy_counts(&mut self) -> Result<BTreeMap<String, u64>, String>;
    /// Has the ports behind Cloudflare's proxy admit Cloudflare's published
    /// `ranges`, in place of the ranges they admitted, in one change.
    fn set_cloudflare(&mut self, ranges: &[Network]) -> Result<(), String>;
    /// The firewall firewall.sh loaded.
    fn backend(&self) -> Backend;
}

/// The nftables sets of Cloudflare's IPv4 and IPv6 ranges, which the ports
/// behind Cloudflare's proxy admit.
pub const CLOUDFLARE4: &str = "cloudflare4";
pub const CLOUDFLARE6: &str = "cloudflare6";

/// With iptables, the chain the ports behind Cloudflare's proxy jump to
/// after their admitted networks: it leaves Cloudflare's ranges to the
/// rules after ocpanel's and drops every other address.
pub const CLOUDFLARE_CHAIN: &str = "VPN_CLOUDFLARE";

/// The nft commands that replace the Cloudflare sets' elements with
/// `ranges`, as one transaction; each set is made first if missing.
pub fn nft_cloudflare(ranges: &[Network]) -> String {
    let mut commands = String::new();
    for (set, kind, v4) in [
        (CLOUDFLARE4, "ipv4_addr", true),
        (CLOUDFLARE6, "ipv6_addr", false),
    ] {
        commands.push_str(&format!(
            "add set inet {TABLE} {set} {{ type {kind}; flags interval; }}\n\
             flush set inet {TABLE} {set}\n"
        ));
        let members: Vec<String> = ranges
            .iter()
            .filter(|range| range.is_ipv4() == v4)
            .map(ToString::to_string)
            .collect();
        if !members.is_empty() {
            commands.push_str(&format!(
                "add element inet {TABLE} {set} {{ {} }}\n",
                members.join(", ")
            ));
        }
    }
    commands
}

/// The rules of the family's Cloudflare chain for `ranges`: each range of
/// the family returns, and every other address is dropped.
pub fn cloudflare_chain_rules(ranges: &[Network], v4: bool) -> Vec<String> {
    let mut rules: Vec<String> = ranges
        .iter()
        .filter(|range| range.is_ipv4() == v4)
        .map(|range| format!("-s {range} -j RETURN"))
        .collect();
    rules.push("-j DROP".to_owned());
    rules
}

/// The iptables-restore input, for `--noflush`, that replaces the rules of
/// the family's Cloudflare chain with those `ranges` give; the chain is made
/// first if missing.
pub fn iptables_cloudflare(ranges: &[Network], v4: bool) -> String {
    let mut input = format!("*filter\n:{CLOUDFLARE_CHAIN} - [0:0]\n-F {CLOUDFLARE_CHAIN}\n");
    for rule in cloudflare_chain_rules(ranges, v4) {
        input.push_str(&format!("-A {CLOUDFLARE_CHAIN} {rule}\n"));
    }
    input.push_str("COMMIT\n");
    input
}

/// The firewall firewall.sh loaded, as the entrypoint passes it in
/// PANEL_FIREWALL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Nftables,
    Iptables,
}

impl Backend {
    pub fn parse(value: &str) -> Result<Backend, String> {
        match value {
            "nftables" => Ok(Backend::Nftables),
            "iptables" => Ok(Backend::Iptables),
            other => Err(format!("'{other}' is not nftables or iptables")),
        }
    }
}

/// The nftables tables firewall.sh loads, one for filtering and one for
/// each family's address translation.
pub const TABLE: &str = "vpn_gateway";

/// Whether this process serves a plain host, as PANEL_HOST=true says; the
/// image leaves it unset.
pub fn plain_host() -> bool {
    std::env::var_os("PANEL_HOST").is_some_and(|value| value == "true")
}

/// A family's iptables command: the image's legacy one, which its fallback
/// loads, or on a plain host the host's own iptables or ip6tables, whichever
/// kernel interface it drives.
pub fn iptables(v4: bool) -> &'static str {
    match (plain_host(), v4) {
        (false, true) => "iptables-legacy",
        (false, false) => "ip6tables-legacy",
        (true, true) => "iptables",
        (true, false) => "ip6tables",
    }
}

/// The restore command of the family's [`iptables`].
pub fn iptables_restore(v4: bool) -> &'static str {
    match (plain_host(), v4) {
        (false, true) => "iptables-legacy-restore",
        (false, false) => "ip6tables-legacy-restore",
        (true, true) => "iptables-restore",
        (true, false) => "ip6tables-restore",
    }
}

/// The nft commands that take the networks `lifted` out of the blocklist's sets
/// and add those in `added`, as one transaction.
fn nft_blocks(added: &[Network], lifted: &[Network]) -> String {
    let mut commands = String::new();
    for (verb, networks) in [("delete", lifted), ("add", added)] {
        for (set, v4) in [("blocked4", true), ("blocked6", false)] {
            let members: Vec<String> = networks
                .iter()
                .filter(|network| network.is_ipv4() == v4)
                .map(ToString::to_string)
                .collect();
            if !members.is_empty() {
                commands.push_str(&format!(
                    "{verb} element inet {TABLE} {set} {{ {} }}\n",
                    members.join(", ")
                ));
            }
        }
    }
    commands
}

/// The iptables-restore input, for `--noflush`, that takes the rules of the
/// family's networks in `lifted` out of the blocklist's chain and adds those
/// of its networks in `added`; none when the family has none of either.
fn iptables_blocks(added: &[Network], lifted: &[Network], v4: bool) -> Option<String> {
    let rules: Vec<String> = [("-D", lifted), ("-A", added)]
        .into_iter()
        .flat_map(|(verb, networks)| {
            networks
                .iter()
                .filter(|network| network.is_ipv4() == v4)
                .map(move |network| format!("{verb} VPN_BLOCK -s {network} -j DROP\n"))
        })
        .collect();
    (!rules.is_empty()).then(|| format!("*filter\n{}COMMIT\n", rules.concat()))
}

/// The container's own firewall, changed with nft or iptables-legacy.
#[cfg(unix)]
pub struct System {
    pub backend: Backend,
    /// The file whose lock keeps the helper's site syncs and those of
    /// ocserv's session scripts from interleaving.
    pub site_lock: PathBuf,
    /// The config directory, where an admin's MaxMind database lives.
    pub config_dir: PathBuf,
}

#[cfg(unix)]
impl System {
    /// Loads the site-to-site part `plan` describes: with nftables in one
    /// transaction, with iptables one family at a time.
    fn load_sites(&self, plan: &Plan) -> Result<(), String> {
        match self.backend {
            Backend::Nftables => {
                let sets = run("nft", &["list", "sets", "inet"], b"")?;
                let counters = run("nft", &["list", "counters", "inet"], b"")?;
                let tables = run("nft", &["list", "tables"], b"")?;
                let (nat4, nat6) = crate::sites::nat_tables(&tables);
                let commands = crate::sites::nft_commands(
                    plan,
                    &crate::sites::sets_in(&sets),
                    &crate::policy_firewall::counters_in(&counters),
                    nat4,
                    nat6,
                );
                // The schedules' hours are in UTC, and nft reads an hour in
                // the time zone it runs in.
                run("env", &["TZ=UTC", "nft", "-f", "-"], commands.as_bytes())?;
            }
            Backend::Iptables => {
                let mut inputs = Vec::new();
                let mut sets = crate::policy_firewall::IpsetSets::default();
                for (v4, program) in [
                    (true, iptables_restore(true)),
                    (false, iptables_restore(false)),
                ] {
                    if !v4 && !has_ipv6() {
                        continue;
                    }
                    let (input, family_sets) = crate::sites::iptables_input(plan, v4);
                    sets.extend(family_sets);
                    inputs.push((program, input));
                }
                if !sets.is_empty() {
                    let script = crate::policy_firewall::ipset_script(&sets);
                    run("ipset", &["-exist", "restore"], script.as_bytes())?;
                }
                for (program, input) in inputs {
                    run(program, &["--noflush", "-w"], input.as_bytes())?;
                }
                destroy_policy_sets(&sets)?;
            }
        }
        Ok(())
    }
}

/// Destroys the policy's ipset sets that no rule reads once the chains are
/// loaded. When no rule reads a set and ipset cannot list its sets, it has
/// none to destroy, as on a host without ipset or its modules.
#[cfg(unix)]
fn destroy_policy_sets(wanted: &crate::policy_firewall::IpsetSets) -> Result<(), String> {
    let listed = crate::command::run_if_installed("ipset", &["-n", "list"], b"")?;
    let Some(listing) = listed else {
        return Ok(());
    };
    if !listing.status.success() {
        if wanted.is_empty() {
            return Ok(());
        }
        return Err(listing.failed("ipset -n list"));
    }
    for name in listing.stdout.lines() {
        if crate::policy_firewall::is_policy_set(name) && !wanted.contains(name) {
            run("ipset", &["destroy", name], b"")?;
        }
    }
    Ok(())
}

/// Runs a firewall command and returns what it printed; an error when it
/// fails.
#[cfg(unix)]
pub(crate) fn run(program: &str, args: &[&str], input: &[u8]) -> Result<String, String> {
    let ran = crate::command::run(program, args, input)?;
    if !ran.status.success() {
        return Err(ran.failed(&format!("{program} {}", args.join(" "))));
    }
    Ok(ran.stdout)
}

/// Whether the kernel has IPv6, without which no ip6tables command works.
#[cfg(unix)]
pub(crate) fn has_ipv6() -> bool {
    Path::new("/proc/sys/net/ipv6").exists()
}

/// Makes `change` under the lock of the file `lock`, which keeps the
/// changes that several processes make to the firewall from interleaving.
#[cfg(unix)]
pub(crate) fn locked<T>(
    lock: &Path,
    change: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let named = |error: std::io::Error| format!("{}: {error}", lock.display());
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock)
        .map_err(named)?;
    file.lock().map_err(named)?;
    let changed = change();
    drop(file);
    changed
}

#[cfg(unix)]
impl Firewall for System {
    /// With iptables, each family's rules change in a step of their own. When
    /// the second step fails, the first is taken back.
    fn change_blocks(&mut self, added: &[Network], lifted: &[Network]) -> Result<(), String> {
        match self.backend {
            Backend::Nftables => {
                let commands = nft_blocks(added, lifted);
                if !commands.is_empty() {
                    run("nft", &["-f", "-"], commands.as_bytes())?;
                }
                Ok(())
            }
            Backend::Iptables => {
                let restore = |v4: bool, input: &str| {
                    run(iptables_restore(v4), &["--noflush", "-w"], input.as_bytes())
                };
                if let Some(input) = iptables_blocks(added, lifted, true) {
                    restore(true, &input)?;
                }
                // Without IPv6 in the kernel no packet comes from such a
                // network, and ip6tables fails.
                let second = iptables_blocks(added, lifted, false).filter(|_input| has_ipv6());
                let Some(input) = second else {
                    return Ok(());
                };
                let Err(error) = restore(false, &input) else {
                    return Ok(());
                };
                let undone = match iptables_blocks(lifted, added, true) {
                    Some(undo) => restore(true, &undo).err(),
                    None => None,
                };
                Err(match undone {
                    Some(undo) => format!("{error}; the IPv4 blocks stay changed: {undo}"),
                    None => error,
                })
            }
        }
    }

    fn sync_sites(
        &mut self,
        plan: &mut dyn FnMut() -> Result<Plan, String>,
    ) -> Result<Plan, String> {
        locked(&self.site_lock, || {
            let plan = plan()?;
            self.load_sites(&plan)?;
            Ok(plan)
        })
    }

    fn end_connections(
        &mut self,
        over: &dyn Fn(&Connection) -> Option<u64>,
    ) -> Result<BTreeMap<u64, u64>, String> {
        crate::conntrack::end(over)
    }

    fn load_countries(&mut self, input: Option<&RuleInput>) -> Result<(), String> {
        crate::countries::load(input, &self.config_dir, self.backend)
    }

    fn policy_counts(&mut self) -> Result<BTreeMap<String, u64>, String> {
        match self.backend {
            Backend::Nftables => {
                let listing = run("nft", &["list", "counters", "table", "inet", TABLE], b"")?;
                crate::policy_firewall::counts_in(&listing)
            }
            Backend::Iptables => {
                let mut counts = BTreeMap::new();
                for (v4, program) in [(true, iptables(true)), (false, iptables(false))] {
                    if !v4 && !has_ipv6() {
                        continue;
                    }
                    let listing = run(program, &["-w", "-L", "VPN_POLICY", "-v", "-x", "-n"], b"")?;
                    for (name, packets) in crate::policy_firewall::iptables_counts(&listing)? {
                        *counts.entry(name).or_insert(0) += packets;
                    }
                }
                Ok(counts)
            }
        }
    }

    fn set_cloudflare(&mut self, ranges: &[Network]) -> Result<(), String> {
        match self.backend {
            Backend::Nftables => {
                run("nft", &["-f", "-"], nft_cloudflare(ranges).as_bytes())?;
            }
            Backend::Iptables => {
                for v4 in [true, false] {
                    if !v4 && !has_ipv6() {
                        continue;
                    }
                    run(
                        iptables_restore(v4),
                        &["--noflush", "-w"],
                        iptables_cloudflare(ranges, v4).as_bytes(),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn backend(&self) -> Backend {
        self.backend
    }
}

/// A firewall that only records the networks it drops and the last
/// site-to-site plan it loaded, for the tests and the development server.
#[cfg(any(test, debug_assertions))]
#[derive(Clone, Default)]
pub struct Fake {
    pub blocked: Arc<Exclusive<Vec<String>>>,
    pub sites: Arc<Exclusive<Option<Plan>>>,
    /// Why it loads no plan and changes no block; none while it does.
    pub refuses: Arc<Exclusive<Option<String>>>,
    /// The connections that are open.
    pub connections: Arc<Exclusive<Vec<Connection>>>,
    /// Why the open connections cannot be read; none while they can.
    pub unreadable: Arc<Exclusive<Option<String>>>,
    /// The country rules each load requested, in order.
    pub countries: Arc<Exclusive<Vec<Option<RuleInput>>>>,
    /// The packets it reports for each policy counter.
    pub counts: Arc<Exclusive<BTreeMap<String, u64>>>,
    /// The Cloudflare ranges the last change had the ports admit.
    pub cloudflare: Arc<Exclusive<Vec<String>>>,
    /// Whether it stands for legacy iptables rather than nftables.
    pub iptables: bool,
}

#[cfg(any(test, debug_assertions))]
impl Fake {
    fn with_list<T>(&self, change: impl FnOnce(&mut Vec<String>) -> T) -> Result<T, String> {
        let mut blocked = self
            .blocked
            .claim()
            .map_err(|error| format!("the fake firewall is unusable: {error}"))?;
        Ok(change(&mut blocked))
    }

    /// Fails while it refuses plans and blocks.
    fn accepts(&self) -> Result<(), String> {
        let refuses = self
            .refuses
            .claim()
            .map_err(|error| format!("the fake firewall is unusable: {error}"))?;
        match refuses.as_ref() {
            Some(why) => Err(why.clone()),
            None => Ok(()),
        }
    }
}

#[cfg(any(test, debug_assertions))]
impl Firewall for Fake {
    fn change_blocks(&mut self, added: &[Network], lifted: &[Network]) -> Result<(), String> {
        let named = |networks: &[Network]| -> Vec<String> {
            networks.iter().map(ToString::to_string).collect()
        };
        let lifted = named(lifted);
        self.accepts()?;
        self.with_list(|blocked| {
            blocked.retain(|known| !lifted.contains(known));
            blocked.extend(named(added));
        })
    }

    fn sync_sites(
        &mut self,
        plan: &mut dyn FnMut() -> Result<Plan, String>,
    ) -> Result<Plan, String> {
        let plan = plan()?;
        self.accepts()?;
        let unusable = |error| format!("the fake firewall is unusable: {error}");
        *self.sites.claim().map_err(unusable)? = Some(plan.clone());
        Ok(plan)
    }

    fn end_connections(
        &mut self,
        over: &dyn Fn(&Connection) -> Option<u64>,
    ) -> Result<BTreeMap<u64, u64>, String> {
        let unreadable = self
            .unreadable
            .claim()
            .map_err(|error| format!("the fake firewall is unusable: {error}"))?
            .clone();
        if let Some(why) = unreadable {
            return Err(why);
        }
        let mut open = self
            .connections
            .claim()
            .map_err(|error| format!("the fake firewall is unusable: {error}"))?;
        let mut ended = BTreeMap::new();
        open.retain(|connection| match over(connection) {
            Some(rule) => {
                *ended.entry(rule).or_insert(0) += 1;
                false
            }
            None => true,
        });
        Ok(ended)
    }

    fn load_countries(&mut self, input: Option<&RuleInput>) -> Result<(), String> {
        let mut loads = self
            .countries
            .claim()
            .map_err(|error| format!("the fake firewall is unusable: {error}"))?;
        loads.push(input.cloned());
        Ok(())
    }

    fn policy_counts(&mut self) -> Result<BTreeMap<String, u64>, String> {
        let counts = self
            .counts
            .claim()
            .map_err(|error| format!("the fake firewall is unusable: {error}"))?;
        Ok(counts.clone())
    }

    fn set_cloudflare(&mut self, ranges: &[Network]) -> Result<(), String> {
        let mut admitted = self
            .cloudflare
            .claim()
            .map_err(|error| format!("the fake firewall is unusable: {error}"))?;
        *admitted = ranges.iter().map(ToString::to_string).collect();
        Ok(())
    }

    fn backend(&self) -> Backend {
        if self.iptables {
            Backend::Iptables
        } else {
            Backend::Nftables
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ranges() -> Vec<Network> {
        ["173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"]
            .iter()
            .map(|text| Network::parse(text).unwrap())
            .collect()
    }

    #[test]
    fn nftables_replaces_each_family_s_cloudflare_set_in_one_transaction() {
        assert_eq!(
            nft_cloudflare(&ranges()),
            "add set inet vpn_gateway cloudflare4 { type ipv4_addr; flags interval; }\n\
             flush set inet vpn_gateway cloudflare4\n\
             add element inet vpn_gateway cloudflare4 { 173.245.48.0/20, 103.21.244.0/22 }\n\
             add set inet vpn_gateway cloudflare6 { type ipv6_addr; flags interval; }\n\
             flush set inet vpn_gateway cloudflare6\n\
             add element inet vpn_gateway cloudflare6 { 2400:cb00::/32 }\n"
        );
        assert!(!nft_cloudflare(&[]).contains("add element"));
    }

    #[test]
    fn many_blocks_change_in_one_step() {
        let networks = |texts: &[&str]| -> Vec<Network> {
            texts
                .iter()
                .map(|text| Network::parse(text).unwrap())
                .collect()
        };
        let added = networks(&["192.0.2.7", "2001:db8:5::/64", "198.51.100.0/24"]);
        let lifted = networks(&["203.0.113.9"]);
        assert_eq!(
            nft_blocks(&added, &lifted),
            "delete element inet vpn_gateway blocked4 { 203.0.113.9/32 }\n\
             add element inet vpn_gateway blocked4 { 192.0.2.7/32, 198.51.100.0/24 }\n\
             add element inet vpn_gateway blocked6 { 2001:db8:5::/64 }\n"
        );
        assert_eq!(nft_blocks(&[], &[]), "");
        assert_eq!(
            iptables_blocks(&added, &lifted, true).as_deref(),
            Some(
                "*filter\n\
                 -D VPN_BLOCK -s 203.0.113.9/32 -j DROP\n\
                 -A VPN_BLOCK -s 192.0.2.7/32 -j DROP\n\
                 -A VPN_BLOCK -s 198.51.100.0/24 -j DROP\n\
                 COMMIT\n"
            )
        );
        assert_eq!(
            iptables_blocks(&added, &lifted, false).as_deref(),
            Some("*filter\n-A VPN_BLOCK -s 2001:db8:5::/64 -j DROP\nCOMMIT\n")
        );
        assert_eq!(iptables_blocks(&[], &lifted, false), None);
    }

    #[test]
    fn iptables_replaces_the_family_s_cloudflare_chain() {
        assert_eq!(
            iptables_cloudflare(&ranges(), true),
            "*filter\n:VPN_CLOUDFLARE - [0:0]\n-F VPN_CLOUDFLARE\n\
             -A VPN_CLOUDFLARE -s 173.245.48.0/20 -j RETURN\n\
             -A VPN_CLOUDFLARE -s 103.21.244.0/22 -j RETURN\n\
             -A VPN_CLOUDFLARE -j DROP\nCOMMIT\n"
        );
        assert_eq!(
            iptables_cloudflare(&ranges(), false),
            "*filter\n:VPN_CLOUDFLARE - [0:0]\n-F VPN_CLOUDFLARE\n\
             -A VPN_CLOUDFLARE -s 2400:cb00::/32 -j RETURN\n\
             -A VPN_CLOUDFLARE -j DROP\nCOMMIT\n"
        );
        assert_eq!(
            iptables_cloudflare(&[], true),
            "*filter\n:VPN_CLOUDFLARE - [0:0]\n-F VPN_CLOUDFLARE\n\
             -A VPN_CLOUDFLARE -j DROP\nCOMMIT\n"
        );
    }
}
