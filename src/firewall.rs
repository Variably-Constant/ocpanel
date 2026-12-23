//! The parts of the container firewall that change while it runs. The
//! blocklist, which the helper changes as it changes: the `blocked4` and
//! `blocked6` sets of the nftables table firewall.sh loads, or with legacy
//! iptables, the drop rules of its VPN_BLOCK chains. And the site-to-site
//! and policy part, which `sites` plans and the helper and `ocpanel
//! site-sync` load.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(any(test, debug_assertions))]
use std::sync::Arc;

use crate::countries::RuleInput;
#[cfg(any(test, debug_assertions))]
use crate::exclusive::Exclusive;
use crate::net::Network;
use crate::sites::Plan;

/// The firewall the helper changes.
pub trait Firewall: Send {
    /// Drops every packet from `network` from now on.
    fn block(&mut self, network: &Network) -> Result<(), String>;
    /// Admits packets from `network` again.
    fn unblock(&mut self, network: &Network) -> Result<(), String>;
    /// Makes the site-to-site part match the plan `plan` returns. `plan`
    /// runs under the lock that keeps two of these from interleaving, so the
    /// sessions it reads are still the sessions when the plan loads.
    fn sync_sites(&mut self, plan: &mut dyn FnMut() -> Result<Plan, String>) -> Result<(), String>;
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
    fn change(&self, network: &Network, add: bool) -> Result<(), String> {
        let text = network.to_string();
        let (program, args): (&str, Vec<&str>) = match self.backend {
            Backend::Nftables => {
                let set = if network.is_ipv4() {
                    "blocked4"
                } else {
                    "blocked6"
                };
                let verb = if add { "add" } else { "delete" };
                (
                    "nft",
                    vec![verb, "element", "inet", TABLE, set, "{", &text, "}"],
                )
            }
            Backend::Iptables => {
                let program = iptables(network.is_ipv4());
                let verb = if add { "-A" } else { "-D" };
                (
                    program,
                    vec!["-w", verb, "VPN_BLOCK", "-s", &text, "-j", "DROP"],
                )
            }
        };
        run(program, &args, b"")?;
        Ok(())
    }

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
                let mut sets = crate::policy_firewall::IpsetSets::new();
                for (v4, program) in [
                    (true, iptables_restore(true)),
                    (false, iptables_restore(false)),
                ] {
                    if !v4 && !std::path::Path::new("/proc/sys/net/ipv6").exists() {
                        continue;
                    }
                    let (input, family_sets) = crate::sites::iptables_input(plan, v4);
                    sets.extend(family_sets);
                    inputs.push((program, input));
                }
                if !sets.is_empty() {
                    let script = crate::policy_firewall::ipset_script(&sets)?;
                    run("ipset", &["-exist", "restore"], script.as_bytes())?;
                }
                for (program, input) in inputs {
                    run(program, &["--noflush"], input.as_bytes())?;
                }
                destroy_policy_sets(&sets)?;
            }
        }
        Ok(())
    }
}

/// Destroys the policy's ipset sets that no rule reads once the chains are
/// loaded. When no rule reads a set and ipset cannot list its sets, it has
/// none to destroy, as on a host without ipset's modules.
#[cfg(unix)]
fn destroy_policy_sets(wanted: &crate::policy_firewall::IpsetSets) -> Result<(), String> {
    let listing = crate::command::run("ipset", &["-n", "list"], b"")?;
    if !listing.status.success() {
        if wanted.is_empty() {
            return Ok(());
        }
        return Err(listing.failed("ipset -n list"));
    }
    for name in listing.stdout.lines() {
        if name.starts_with("pol_") && !wanted.contains_key(name) {
            run("ipset", &["destroy", name], b"")?;
        }
    }
    Ok(())
}

/// Runs a firewall command and returns what it printed; an error when it
/// fails.
#[cfg(unix)]
fn run(program: &str, args: &[&str], input: &[u8]) -> Result<String, String> {
    let ran = crate::command::run(program, args, input)?;
    if !ran.status.success() {
        return Err(ran.failed(&format!("{program} {}", args.join(" "))));
    }
    Ok(ran.stdout)
}

#[cfg(unix)]
impl Firewall for System {
    fn block(&mut self, network: &Network) -> Result<(), String> {
        self.change(network, true)
    }

    fn unblock(&mut self, network: &Network) -> Result<(), String> {
        self.change(network, false)
    }

    fn sync_sites(&mut self, plan: &mut dyn FnMut() -> Result<Plan, String>) -> Result<(), String> {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.site_lock)
            .map_err(|error| format!("{}: {error}", self.site_lock.display()))?;
        lock.lock()
            .map_err(|error| format!("{}: {error}", self.site_lock.display()))?;
        let loaded = plan().and_then(|plan| self.load_sites(&plan));
        drop(lock);
        loaded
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
                    if !v4 && !std::path::Path::new("/proc/sys/net/ipv6").exists() {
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
                    if !v4 && !std::path::Path::new("/proc/sys/net/ipv6").exists() {
                        continue;
                    }
                    run(
                        iptables_restore(v4),
                        &["--noflush"],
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
}

#[cfg(any(test, debug_assertions))]
impl Firewall for Fake {
    fn block(&mut self, network: &Network) -> Result<(), String> {
        self.with_list(|blocked| blocked.push(network.to_string()))
    }

    fn unblock(&mut self, network: &Network) -> Result<(), String> {
        let text = network.to_string();
        self.with_list(|blocked| blocked.retain(|known| *known != text))
    }

    fn sync_sites(&mut self, plan: &mut dyn FnMut() -> Result<Plan, String>) -> Result<(), String> {
        let plan = plan()?;
        let mut loaded = self
            .sites
            .claim()
            .map_err(|error| format!("the fake firewall is unusable: {error}"))?;
        *loaded = Some(plan);
        Ok(())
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
