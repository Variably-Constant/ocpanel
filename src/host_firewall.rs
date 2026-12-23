//! ocpanel's own firewall on a plain host, beside the admin's, whose rules
//! it never changes. With nftables it is one table for filtering and one for
//! each family's translation, named as the image's; with iptables, chains of
//! its own, each reached by one jump from a built-in chain. A blocked or
//! banned address loses ocserv's and ocpanel's ports; ocpanel's own ports
//! admit only their networks; traffic from a tunnel passes the tunnel checks
//! and the firewall policy; and a new connection into a tunnel from
//! elsewhere is dropped. What VPN clients send to the host itself, and
//! traffic outside the tunnels, are the admin's firewall's. Its rules only
//! drop a packet or leave it to the host's own rules, which still determine
//! what passes. `ocpanel host-firewall` loads it at the service's start and
//! takes it out at uninstall.

use std::collections::BTreeMap;

use crate::config::Settings;
use crate::firewall::TABLE;
use crate::net::Network;
use crate::serverconf::ServerConfig;

/// The prefix of the tunnels' interface names, which ocserv takes from its
/// default device.
pub const TUNNELS: &str = "vpns";

/// Checks that ocserv names its tunnels as ocpanel's firewall matches them:
/// ocserv.conf leaves `device` at its default, or gives it that name.
pub fn check_device(config: &ServerConfig) -> Result<(), String> {
    match config.last(&["device"]) {
        None => Ok(()),
        Some(device) if device == TUNNELS => Ok(()),
        Some(device) => Err(format!(
            "ocserv.conf names its tunnels {device}, and ocpanel's firewall matches them by \
             ocserv's default name, {TUNNELS}; remove the device line or set it to {TUNNELS}, \
             then restart ocserv"
        )),
    }
}

/// The firewall's description on a plain host, from the panel's settings,
/// the ocserv.conf ocserv runs with, and the blocklist's networks in force:
/// ocserv's TCP and UDP ports and the panel's, the portal's, the web apps',
/// the metrics and the failover port, which a block closes, and the
/// networks each of ocpanel's ports admits.
pub fn spec_of(
    settings: &Settings,
    config: &ServerConfig,
    blocked: Vec<Network>,
) -> Result<Spec, String> {
    let port = |option: &str| -> Result<Option<u16>, String> {
        match config.last(&[option]) {
            Some(value) => value.parse().map(Some).map_err(|error| {
                format!("ocserv.conf's {option} '{value}' is not a port: {error}")
            }),
            None => Ok(None),
        }
    };
    let ocserv_tcp = port("tcp-port")?
        .ok_or("ocserv.conf gives no tcp-port, the port ocpanel's firewall guards for ocserv")?;
    let mut tcp = vec![ocserv_tcp, settings.port];
    let mut admitted = vec![(settings.port, crate::exposure::on_this_host(settings)?)];
    if let Some(portal) = &settings.portal {
        let networks = crate::exposure::portal_on_this_host(settings)?;
        for port in [portal.port, portal.apps_port] {
            tcp.push(port);
            if !networks.is_empty() {
                admitted.push((port, networks.clone()));
            }
        }
    }
    if let Some(metrics) = &settings.metrics {
        tcp.push(metrics.port);
        admitted.push((metrics.port, metrics.networks.clone()));
    }
    if let Some(failover) = &settings.failover {
        tcp.push(failover.port);
    }
    tcp.sort_unstable();
    tcp.dedup();
    Ok(Spec {
        tcp,
        udp: port("udp-port")?.into_iter().collect(),
        admitted,
        cloudflare: crate::cloudflare_ranges::ports(settings),
        cloudflare_ranges: crate::cloudflare_ranges::in_force(settings)?,
        blocked,
        source_check: settings.source_check,
    })
}

/// COUNTRY_PORTS and COUNTRY_EXEMPT, which firewall.sh exports in the
/// image: the ports `spec` guards but the failover port, which the image's
/// country rules leave to the cluster's members too, and the LAN networks,
/// which always pass.
pub fn country_variables(spec: &Spec, settings: &Settings) -> BTreeMap<String, String> {
    let failover = settings.failover.as_ref().map(|failover| failover.port);
    let mut ports: Vec<u16> = spec
        .tcp
        .iter()
        .chain(&spec.udp)
        .copied()
        .filter(|port| Some(*port) != failover)
        .collect();
    ports.sort_unstable();
    ports.dedup();
    let words: Vec<String> = ports.iter().map(ToString::to_string).collect();
    let exempt: Vec<String> = settings
        .lan_networks
        .iter()
        .map(ToString::to_string)
        .collect();
    BTreeMap::from([
        ("COUNTRY_PORTS".to_owned(), words.join(" ")),
        ("COUNTRY_EXEMPT".to_owned(), exempt.join(",")),
    ])
}

/// The cloud metadata address of each family, which no tunnel may reach.
const METADATA: [&str; 2] = ["169.254.169.254", "fd00:ec2::254"];

/// What the host's firewall guards and admits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    /// The TCP ports a blocked or banned address loses: ocserv's and
    /// ocpanel's, the failover port among them.
    pub tcp: Vec<u16>,
    /// The UDP ports it loses: ocserv's, while DTLS is on.
    pub udp: Vec<u16>,
    /// ocpanel's ports that admit only some networks, each with them.
    pub admitted: Vec<(u16, Vec<Network>)>,
    /// The ports among them behind Cloudflare's proxy, which also admit
    /// Cloudflare's published ranges.
    pub cloudflare: Vec<u16>,
    /// Cloudflare's ranges in force when the firewall loads; the helper
    /// replaces them as Cloudflare changes its list.
    pub cloudflare_ranges: Vec<Network>,
    /// The blocklist's networks in force when the firewall loads.
    pub blocked: Vec<Network>,
    /// Whether a tunnel's packet whose source is not routed back through that
    /// tunnel is dropped.
    pub source_check: bool,
}

/// The networks of one family, as nft and iptables write them.
fn family(networks: &[Network], v4: bool) -> Vec<String> {
    networks
        .iter()
        .filter(|network| network.is_ipv4() == v4)
        .map(ToString::to_string)
        .collect()
}

/// An nft set of `kind` with `flags`, containing `elements`.
fn nft_set(name: &str, kind: &str, flags: Option<&str>, elements: &[String]) -> String {
    let mut set = format!("    set {name} {{\n        type {kind}\n");
    if let Some(flags) = flags {
        set.push_str(&format!("        flags {flags}\n"));
    }
    if !elements.is_empty() {
        set.push_str(&format!(
            "        elements = {{ {} }}\n",
            elements.join(", ")
        ));
    }
    set.push_str("    }\n");
    set
}

/// The nft script that replaces ocpanel's tables with the ones `spec`
/// describes. The firewall_policy chain drops everything until `ocpanel
/// site-sync` loads the policy into it, so the policy is never open.
pub fn nft_ruleset(spec: &Spec) -> String {
    let ports = |list: &[u16]| -> Vec<String> { list.iter().map(ToString::to_string).collect() };
    let mut text =
        format!("table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n");
    text.push_str(&nft_set(
        "blocked4",
        "ipv4_addr",
        Some("interval"),
        &family(&spec.blocked, true),
    ));
    text.push_str(&nft_set(
        "blocked6",
        "ipv6_addr",
        Some("interval"),
        &family(&spec.blocked, false),
    ));
    text.push_str(&nft_set("site_closed4", "ipv4_addr", Some("interval"), &[]));
    text.push_str(&nft_set("site_closed6", "ipv6_addr", Some("interval"), &[]));
    text.push_str(&nft_set(
        "crowdsec4",
        "ipv4_addr",
        Some("interval, timeout"),
        &[],
    ));
    text.push_str(&nft_set(
        "crowdsec6",
        "ipv6_addr",
        Some("interval, timeout"),
        &[],
    ));
    text.push_str(&nft_set(
        crate::firewall::CLOUDFLARE4,
        "ipv4_addr",
        Some("interval"),
        &family(&spec.cloudflare_ranges, true),
    ));
    text.push_str(&nft_set(
        crate::firewall::CLOUDFLARE6,
        "ipv6_addr",
        Some("interval"),
        &family(&spec.cloudflare_ranges, false),
    ));
    text.push_str(&nft_set(
        "guarded_tcp",
        "inet_service",
        None,
        &ports(&spec.tcp),
    ));
    text.push_str(&nft_set(
        "guarded_udp",
        "inet_service",
        None,
        &ports(&spec.udp),
    ));
    text.push_str("    chain firewall_policy {\n        drop\n    }\n");
    text.push_str(
        "    chain input {\n        type filter hook input priority filter; policy accept;\n        \
         iifname \"lo\" accept\n",
    );
    for set in ["blocked", "crowdsec"] {
        for protocol in ["tcp", "udp"] {
            for (ip, digit) in [("ip", 4), ("ip6", 6)] {
                text.push_str(&format!(
                    "        {protocol} dport @guarded_{protocol} {ip} saddr @{set}{digit} drop\n"
                ));
            }
        }
    }
    for (port, networks) in &spec.admitted {
        for (ip, v4) in [("ip", true), ("ip6", false)] {
            for network in family(networks, v4) {
                text.push_str(&format!(
                    "        tcp dport {port} {ip} saddr {network} accept\n"
                ));
            }
        }
        if spec.cloudflare.contains(port) {
            text.push_str(&format!(
                "        tcp dport {port} ip saddr @{} accept\n        \
                 tcp dport {port} ip6 saddr @{} accept\n",
                crate::firewall::CLOUDFLARE4,
                crate::firewall::CLOUDFLARE6
            ));
        }
        text.push_str(&format!("        tcp dport {port} drop\n"));
    }
    text.push_str("    }\n");
    let tunnel = format!("\"{TUNNELS}*\"");
    text.push_str(&format!(
        "    chain forward {{\n        type filter hook forward priority filter; policy accept;\n        \
         iifname {tunnel} ct state invalid drop\n        \
         oifname {tunnel} ct state invalid drop\n"
    ));
    if spec.source_check {
        text.push_str(&format!(
            "        iifname {tunnel} fib saddr . iif oif missing drop\n"
        ));
    }
    for direction in ["iifname", "oifname"] {
        text.push_str(&format!(
            "        {direction} {tunnel} tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n"
        ));
    }
    text.push_str(&format!(
        "        ct state established,related accept\n        \
         iifname {tunnel} ip daddr {} drop\n        \
         iifname {tunnel} ip6 daddr {} drop\n        \
         iifname {tunnel} oifname != {tunnel} ip saddr @site_closed4 drop\n        \
         iifname {tunnel} oifname != {tunnel} ip6 saddr @site_closed6 drop\n        \
         iifname {tunnel} jump firewall_policy\n        \
         oifname {tunnel} ct state new drop\n    }}\n}}\n",
        METADATA[0], METADATA[1]
    ));
    text
}

/// The nft script that replaces ocpanel's translation table of `family`,
/// "ip" or "ip6": the networks VPN users publish that the Sites page lets
/// out, in its site_egress set, which `ocpanel site-sync` fills, leave
/// translated. Nothing else is translated; the pools' own translation stays
/// the admin's.
pub fn nft_nat_ruleset(family: &str) -> String {
    let kind = match family {
        "ip6" => "ipv6_addr",
        _other => "ipv4_addr",
    };
    format!(
        "table {family} {TABLE}\ndelete table {family} {TABLE}\ntable {family} {TABLE} {{\n\
         {}    chain postrouting {{\n        type nat hook postrouting priority srcnat; policy accept;\n        \
         {family} saddr @site_egress oifname != \"{TUNNELS}*\" masquerade\n    }}\n}}\n",
        nft_set("site_egress", kind, Some("interval"), &[])
    )
}

/// The nft script that takes out every table ocpanel loads on a host, the
/// country rules' among them; a table that is not there is no error.
pub fn nft_removal() -> String {
    let mut text = String::new();
    for table in [
        format!("inet {TABLE}"),
        format!("ip {TABLE}"),
        format!("ip6 {TABLE}"),
        crate::countries::TABLE.to_owned(),
    ] {
        text.push_str(&format!("table {table}\ndelete table {table}\n"));
    }
    text
}

/// One family's iptables part: the chains, each made or emptied and given
/// its rules, and the jumps to them from built-in chains, each put at the
/// top once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IptablesPlan {
    /// The table, the chain, and each rule's arguments after `-A chain`, in
    /// the order the chains are made.
    pub chains: Vec<(&'static str, &'static str, Vec<Vec<String>>)>,
    /// The table, the built-in chain, the match, and the chain it jumps to,
    /// in the order the jumps stand from the top.
    pub jumps: Vec<(&'static str, &'static str, Vec<String>, &'static str)>,
}

/// Splits a rule written as one line into its arguments.
fn words(rule: &str) -> Vec<String> {
    rule.split_whitespace().map(str::to_owned).collect()
}

/// The iptables part of one family that `spec` describes. The policy's
/// chain drops everything until `ocpanel site-sync` loads the policy into
/// it, and an allowed packet returns to the host's own rules, as every rule
/// here that does not drop.
pub fn iptables_plan(spec: &Spec, v4: bool) -> IptablesPlan {
    let tunnel = format!("{TUNNELS}+");
    let metadata = METADATA[usize::from(!v4)];
    let multiport = |protocol: &str, ports: &[u16]| -> Vec<String> {
        let list: Vec<String> = ports.iter().map(ToString::to_string).collect();
        words(&format!(
            "-p {protocol} -m multiport --dports {}",
            list.join(",")
        ))
    };
    let mut block = vec![words("-i lo -j RETURN")];
    for network in family(&spec.blocked, v4) {
        block.push(words(&format!("-s {network} -j DROP")));
    }
    let mut input = Vec::new();
    for (port, networks) in &spec.admitted {
        for network in family(networks, v4) {
            input.push(words(&format!(
                "-p tcp --dport {port} -s {network} -j RETURN"
            )));
        }
        let last = match spec.cloudflare.contains(port) {
            true => crate::firewall::CLOUDFLARE_CHAIN,
            false => "DROP",
        };
        input.push(words(&format!("-p tcp --dport {port} -j {last}")));
    }
    let cloudflare = crate::firewall::cloudflare_chain_rules(&spec.cloudflare_ranges, v4)
        .iter()
        .map(|rule| words(rule))
        .collect();
    let forward = vec![
        words(&format!(
            "-i {tunnel} -m conntrack --ctstate INVALID -j DROP"
        )),
        words(&format!(
            "-o {tunnel} -m conntrack --ctstate INVALID -j DROP"
        )),
        words("-m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"),
        words(&format!("-i {tunnel} -d {metadata} -j DROP")),
        words(&format!("-i {tunnel} ! -o {tunnel} -j VPN_SITES_CLOSED")),
        words(&format!("-i {tunnel} -j VPN_POLICY")),
        words(&format!(
            "! -i {tunnel} -o {tunnel} -m conntrack --ctstate NEW -j DROP"
        )),
    ];
    let mss = ["-i", "-o"]
        .into_iter()
        .map(|direction| {
            words(&format!(
                "{direction} {tunnel} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
            ))
        })
        .collect();
    let mut chains = vec![
        ("filter", "VPN_BLOCK", block),
        ("filter", "VPN_CROWDSEC", Vec::new()),
        ("filter", crate::firewall::CLOUDFLARE_CHAIN, cloudflare),
        ("filter", "VPN_INPUT", input),
        ("filter", "VPN_SITES_CLOSED", Vec::new()),
        ("filter", "VPN_POLICY", vec![words("-j DROP")]),
        ("filter", "VPN_FORWARD", forward),
        ("mangle", "VPN_MSS", mss),
        ("nat", "VPN_SITES_NAT", Vec::new()),
        ("nat", "VPN_NAT", vec![words("-j VPN_SITES_NAT")]),
    ];
    let mut jumps = Vec::new();
    for chain in ["VPN_BLOCK", "VPN_CROWDSEC"] {
        jumps.push(("filter", "INPUT", multiport("tcp", &spec.tcp), chain));
        if !spec.udp.is_empty() {
            jumps.push(("filter", "INPUT", multiport("udp", &spec.udp), chain));
        }
    }
    jumps.push(("filter", "INPUT", Vec::new(), "VPN_INPUT"));
    jumps.push(("filter", "FORWARD", Vec::new(), "VPN_FORWARD"));
    jumps.push(("mangle", "FORWARD", Vec::new(), "VPN_MSS"));
    jumps.push(("nat", "POSTROUTING", Vec::new(), "VPN_NAT"));
    if spec.source_check {
        chains.push((
            "raw",
            "VPN_SPOOF",
            vec![words(&format!("-i {tunnel} -m rpfilter --invert -j DROP"))],
        ));
        jumps.push(("raw", "PREROUTING", Vec::new(), "VPN_SPOOF"));
    }
    IptablesPlan { chains, jumps }
}

/// Every chain ocpanel may make on a host, with its table: its own and the
/// country rules'.
const IPTABLES_CHAINS: [(&str, &str); 13] = [
    ("filter", "VPN_BLOCK"),
    ("filter", "VPN_CROWDSEC"),
    ("filter", crate::firewall::CLOUDFLARE_CHAIN),
    ("filter", "VPN_INPUT"),
    ("filter", "VPN_SITES_CLOSED"),
    ("filter", "VPN_POLICY"),
    ("filter", "VPN_FORWARD"),
    ("mangle", "VPN_MSS"),
    ("nat", "VPN_SITES_NAT"),
    ("nat", "VPN_NAT"),
    ("raw", "VPN_SPOOF"),
    ("filter", crate::countries::IPTABLES_CHAIN),
    ("filter", crate::countries::IPTABLES_DROP_CHAIN),
];

#[cfg(unix)]
mod system {
    use super::{IPTABLES_CHAINS, IptablesPlan, Spec};
    use crate::firewall::Backend;

    /// Runs `program` and reports whether it succeeded.
    fn succeeds(program: &str, args: &[&str]) -> Result<bool, String> {
        Ok(crate::command::run(program, args, b"")?.status.success())
    }

    /// Runs `program`; an error naming it and its arguments when it fails.
    fn run(program: &str, args: &[&str], input: &[u8]) -> Result<(), String> {
        let ran = crate::command::run(program, args, input)?;
        match ran.status.success() {
            true => Ok(()),
            false => Err(ran.failed(&format!("{program} {}", args.join(" ")))),
        }
    }

    /// Loads ocpanel's firewall that `spec` describes on `backend`. The
    /// IPv6 translation table, and with iptables every IPv6 chain, is left
    /// out with a warning on a host whose kernel refuses it, as in the image.
    pub fn load(spec: &Spec, backend: Backend) -> Result<(), String> {
        match backend {
            Backend::Nftables => {
                run(
                    "nft",
                    &["-f", "-"],
                    format!(
                        "{}{}",
                        super::nft_ruleset(spec),
                        super::nft_nat_ruleset("ip")
                    )
                    .as_bytes(),
                )?;
                if let Err(error) = run(
                    "nft",
                    &["-f", "-"],
                    super::nft_nat_ruleset("ip6").as_bytes(),
                ) {
                    eprintln!(
                        "ocpanel host-firewall: the IPv6 translation table could not load, so a published IPv6 network does not leave translated: {error}"
                    );
                }
                Ok(())
            }
            Backend::Iptables => {
                load_iptables(&super::iptables_plan(spec, true), true)?;
                if let Err(error) = load_iptables(&super::iptables_plan(spec, false), false) {
                    eprintln!(
                        "ocpanel host-firewall: the IPv6 rules could not load, so IPv6 through the VPN is not filtered by ocpanel: {error}"
                    );
                }
                Ok(())
            }
        }
    }

    /// Loads one family's iptables part: each chain made or emptied, then
    /// filled, then each jump put at the top where it is missing.
    fn load_iptables(plan: &IptablesPlan, v4: bool) -> Result<(), String> {
        let program = crate::firewall::iptables(v4);
        for (table, chain, _rules) in &plan.chains {
            if succeeds(program, &["-w", "-t", table, "-S", chain])? {
                run(program, &["-w", "-t", table, "-F", chain], b"")?;
            } else {
                run(program, &["-w", "-t", table, "-N", chain], b"")?;
            }
        }
        for (table, chain, rules) in &plan.chains {
            for rule in rules {
                let mut args = vec!["-w", "-t", table, "-A", chain];
                args.extend(rule.iter().map(String::as_str));
                run(program, &args, b"")?;
            }
        }
        for (table, parent, matched, chain) in plan.jumps.iter().rev() {
            let mut check = vec!["-w", "-t", table, "-C", parent];
            check.extend(matched.iter().map(String::as_str));
            check.extend(["-j", chain]);
            if succeeds(program, &check)? {
                continue;
            }
            let mut insert = vec!["-w", "-t", table, "-I", parent, "1"];
            insert.extend(matched.iter().map(String::as_str));
            insert.extend(["-j", chain]);
            run(program, &insert, b"")?;
        }
        Ok(())
    }

    /// Takes out everything ocpanel loads on a host on `backend`: its
    /// tables, or its chains with the jumps to them, then the ipset sets they
    /// read. What is not there is no error.
    pub fn remove(backend: Backend) -> Result<(), String> {
        match backend {
            Backend::Nftables => run("nft", &["-f", "-"], super::nft_removal().as_bytes()),
            Backend::Iptables => {
                for v4 in [true, false] {
                    let program = crate::firewall::iptables(v4);
                    if !succeeds(program, &["-w", "-S", "INPUT"])? {
                        continue;
                    }
                    remove_iptables(program)?;
                }
                remove_ipsets()
            }
        }
    }

    /// Takes out one family's chains of ocpanel's and every jump to them.
    fn remove_iptables(program: &str) -> Result<(), String> {
        for (table, chain) in IPTABLES_CHAINS {
            let listing = crate::command::run(program, &["-w", "-t", table, "-S"], b"")?;
            if !listing.status.success() {
                continue;
            }
            for line in listing.stdout.lines() {
                let jumps_here = line.starts_with("-A ")
                    && line.ends_with(&format!("-j {chain}"))
                    && !line.starts_with(&format!("-A {chain} "));
                if !jumps_here {
                    continue;
                }
                let mut args = vec!["-w", "-t", table, "-D"];
                args.extend(line.trim_start_matches("-A ").split_whitespace());
                run(program, &args, b"")?;
            }
        }
        for (table, chain) in IPTABLES_CHAINS {
            if succeeds(program, &["-w", "-t", table, "-S", chain])? {
                run(program, &["-w", "-t", table, "-F", chain], b"")?;
            }
        }
        for (table, chain) in IPTABLES_CHAINS {
            if succeeds(program, &["-w", "-t", table, "-S", chain])? {
                run(program, &["-w", "-t", table, "-X", chain], b"")?;
            }
        }
        Ok(())
    }

    /// Destroys the ipset sets ocpanel's rules read: the CrowdSec bans', the
    /// policy's and the country rules'. A host without ipset has none.
    fn remove_ipsets() -> Result<(), String> {
        let listing = crate::command::run("ipset", &["-n", "list"], b"")?;
        if !listing.status.success() {
            return Ok(());
        }
        for name in listing.stdout.lines() {
            let ours = name == crate::crowdsec::SET_V4
                || name == crate::crowdsec::SET_V6
                || name.starts_with("pol_")
                || name.starts_with("countries-");
            if ours {
                run("ipset", &["destroy", name], b"")?;
            }
        }
        Ok(())
    }

    /// Whether the kernel can drop a tunnel's packet whose source is not
    /// routed back through that tunnel, with nftables' fib lookup or
    /// iptables' rpfilter match: a rule using it loads into a table or chain
    /// of its own, which is then taken out.
    pub fn source_check_works(backend: Backend) -> Result<bool, String> {
        match backend {
            Backend::Nftables => {
                let probe = "table inet ocpanel_probe {\n    chain probe {\n        \
                             fib saddr . iif oif missing drop\n    }\n}\n";
                let loaded = succeeds_with_input("nft", &["-f", "-"], probe.as_bytes())?;
                run(
                    "nft",
                    &["-f", "-"],
                    b"table inet ocpanel_probe\ndelete table inet ocpanel_probe\n",
                )?;
                Ok(loaded)
            }
            Backend::Iptables => {
                let program = crate::firewall::iptables(true);
                run(program, &["-w", "-t", "raw", "-N", "OCPANEL_PROBE"], b"")?;
                let loaded = succeeds(
                    program,
                    &[
                        "-w",
                        "-t",
                        "raw",
                        "-A",
                        "OCPANEL_PROBE",
                        "-m",
                        "rpfilter",
                        "--invert",
                        "-j",
                        "DROP",
                    ],
                )?;
                run(program, &["-w", "-t", "raw", "-F", "OCPANEL_PROBE"], b"")?;
                run(program, &["-w", "-t", "raw", "-X", "OCPANEL_PROBE"], b"")?;
                Ok(loaded)
            }
        }
    }

    /// Runs `program` with `input` and reports whether it succeeded.
    fn succeeds_with_input(program: &str, args: &[&str], input: &[u8]) -> Result<bool, String> {
        Ok(crate::command::run(program, args, input)?.status.success())
    }
}

#[cfg(unix)]
pub use system::{load, remove, source_check_works};

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Spec {
        Spec {
            tcp: vec![443, 8443],
            udp: vec![443],
            admitted: vec![(
                8443,
                vec![
                    Network::parse("127.0.0.0/8").unwrap(),
                    Network::parse("::1/128").unwrap(),
                    Network::parse("192.168.99.0/24").unwrap(),
                ],
            )],
            cloudflare: Vec::new(),
            cloudflare_ranges: Vec::new(),
            blocked: vec![
                Network::parse("203.0.113.7").unwrap(),
                Network::parse("2001:db8::/64").unwrap(),
            ],
            source_check: true,
        }
    }

    #[test]
    fn a_port_behind_cloudflare_s_proxy_admits_its_ranges_before_it_drops_the_rest() {
        let proxied = Spec {
            cloudflare: vec![8443],
            cloudflare_ranges: vec![
                Network::parse("173.245.48.0/20").unwrap(),
                Network::parse("2400:cb00::/32").unwrap(),
            ],
            ..spec()
        };
        let text = nft_ruleset(&proxied);
        assert!(
            text.contains("set cloudflare4 {\n        type ipv4_addr\n        flags interval\n        elements = { 173.245.48.0/20 }\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "tcp dport 8443 ip saddr @cloudflare4 accept\n        \
                 tcp dport 8443 ip6 saddr @cloudflare6 accept\n        \
                 tcp dport 8443 drop\n"
            ),
            "{text}"
        );
        assert!(!nft_ruleset(&spec()).contains("saddr @cloudflare"));
        let plan = iptables_plan(&proxied, true);
        let rules = |name: &str| -> Vec<String> {
            plan.chains
                .iter()
                .find(|(_table, chain, _rules)| *chain == name)
                .map(|(_table, _chain, rules)| rules.iter().map(|rule| rule.join(" ")).collect())
                .unwrap()
        };
        assert_eq!(
            rules("VPN_CLOUDFLARE"),
            ["-s 173.245.48.0/20 -j RETURN", "-j DROP"]
        );
        let input = rules("VPN_INPUT");
        assert_eq!(
            input.last().map(String::as_str),
            Some("-p tcp --dport 8443 -j VPN_CLOUDFLARE")
        );
        assert!(!input.contains(&"-p tcp --dport 8443 -j DROP".to_owned()));
    }

    #[test]
    fn the_host_table_guards_only_ocservs_and_ocpanels_ports_and_judges_only_tunnels() {
        let text = nft_ruleset(&spec());
        assert!(text.starts_with("table inet vpn_gateway\ndelete table inet vpn_gateway\n"));
        assert!(text.contains("set blocked4 {\n        type ipv4_addr\n        flags interval\n        elements = { 203.0.113.7/32 }\n"), "{text}");
        assert!(text.contains("elements = { 2001:db8::/64 }"), "{text}");
        assert!(
            text.contains(
                "set guarded_tcp {\n        type inet_service\n        elements = { 443, 8443 }\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("tcp dport @guarded_tcp ip saddr @blocked4 drop\n"),
            "{text}"
        );
        assert!(
            text.contains("udp dport @guarded_udp ip6 saddr @crowdsec6 drop\n"),
            "{text}"
        );
        assert!(text.contains("tcp dport 8443 ip saddr 192.168.99.0/24 accept\n        tcp dport 8443 ip6 saddr ::1/128 accept\n"), "{text}");
        assert!(text.contains("tcp dport 8443 drop\n"), "{text}");
        assert!(
            text.contains("chain firewall_policy {\n        drop\n    }"),
            "{text}"
        );
        assert!(
            text.contains("type filter hook forward priority filter; policy accept;"),
            "{text}"
        );
        assert!(
            text.contains("iifname \"vpns*\" fib saddr . iif oif missing drop\n"),
            "{text}"
        );
        assert!(text.contains("iifname \"vpns*\" jump firewall_policy\n        oifname \"vpns*\" ct state new drop\n"), "{text}");
        assert!(!text.contains("policy drop"), "{text}");
        assert!(!text.contains("iifname \"vpns*\" drop"), "{text}");
        let unchecked = nft_ruleset(&Spec {
            source_check: false,
            ..spec()
        });
        assert!(!unchecked.contains("fib"), "{unchecked}");
    }

    #[test]
    fn a_hosts_ports_come_from_ocserv_conf_and_the_panels_settings() {
        let dir = crate::testdir::TestDir::new();
        let conf = dir.path().join("ocserv.conf");
        std::fs::write(
            &conf,
            "tcp-port = 443\nudp-port = 443\nipv4-network = 192.168.99.0/24\n",
        )
        .unwrap();
        let conf_path = conf.display().to_string();
        let settings = Settings::from_env(|name: &str| {
            match name {
                "PANEL_HOSTNAME" => Some("vpn.example.com"),
                "PANEL_HOST" => Some("true"),
                "OCSERV_CONFIG" => Some(conf_path.as_str()),
                "PANEL_LAN_NETWORKS" => Some("192.168.1.0/24"),
                "METRICS_PORT" => Some("9100"),
                "METRICS_NETWORKS" => Some("10.0.0.0/8"),
                _ => None,
            }
            .map(std::ffi::OsString::from)
        })
        .unwrap();
        let config = ServerConfig::read(&conf).unwrap();
        let spec = spec_of(&settings, &config, Vec::new()).unwrap();
        assert_eq!(spec.tcp, [443, 8443, 9100]);
        assert_eq!(spec.udp, [443]);
        assert_eq!(
            spec.admitted[1],
            (9100, vec![Network::parse("10.0.0.0/8").unwrap()])
        );
        let panel: Vec<String> = spec.admitted[0].1.iter().map(ToString::to_string).collect();
        assert!(panel.contains(&"192.168.99.0/24".to_owned()), "{panel:?}");
        assert!(panel.contains(&"192.168.1.0/24".to_owned()), "{panel:?}");
        let variables = country_variables(&spec, &settings);
        assert_eq!(variables["COUNTRY_PORTS"], "443 8443 9100");
        assert_eq!(variables["COUNTRY_EXEMPT"], "192.168.1.0/24");
        assert!(check_device(&config).is_ok());
        assert!(check_device(&ServerConfig::parse("device = vpns\n")).is_ok());
        let error = check_device(&ServerConfig::parse("device = tun\n")).unwrap_err();
        assert!(error.contains("tun"), "{error}");
        let error = spec_of(&settings, &ServerConfig::parse(""), Vec::new()).unwrap_err();
        assert!(error.contains("tcp-port"), "{error}");
        let clustered = Settings::from_env(|name: &str| {
            match name {
                "PANEL_HOSTNAME" => Some("vpn.example.com"),
                "PANEL_HOST" => Some("true"),
                "OCSERV_CONFIG" => Some(conf_path.as_str()),
                "FAILOVER_ENABLED" => Some("true"),
                "FAILOVER_NAME" => Some("vpn1"),
                _ => None,
            }
            .map(std::ffi::OsString::from)
        })
        .unwrap();
        let spec = spec_of(&clustered, &config, Vec::new()).unwrap();
        assert_eq!(spec.tcp, [443, 8443, 8445]);
        assert_eq!(
            country_variables(&spec, &clustered)["COUNTRY_PORTS"],
            "443 8443"
        );
        let with_portal = Settings::from_env(|name: &str| {
            match name {
                "PANEL_HOSTNAME" => Some("vpn.example.com"),
                "PANEL_HOST" => Some("true"),
                "OCSERV_CONFIG" => Some(conf_path.as_str()),
                "PANEL_PORTAL_ENABLED" => Some("true"),
                "PANEL_PORTAL_NETWORKS" => Some("10.0.0.0/8"),
                _ => None,
            }
            .map(std::ffi::OsString::from)
        })
        .unwrap();
        let spec = spec_of(&with_portal, &config, Vec::new()).unwrap();
        assert_eq!(spec.tcp, [443, 8443, 8444, 8448]);
        let narrowed: Vec<u16> = spec
            .admitted
            .iter()
            .skip(1)
            .map(|(port, _)| *port)
            .collect();
        assert_eq!(narrowed, [8444, 8448]);
        assert_eq!(
            country_variables(&spec, &with_portal)["COUNTRY_PORTS"],
            "443 8443 8444 8448"
        );
    }

    #[test]
    fn the_host_translates_only_the_published_networks_let_out() {
        let text = nft_nat_ruleset("ip6");
        assert!(text.contains("table ip6 vpn_gateway {\n    set site_egress {\n        type ipv6_addr\n        flags interval\n    }\n"), "{text}");
        assert!(
            text.contains("ip6 saddr @site_egress oifname != \"vpns*\" masquerade\n"),
            "{text}"
        );
        assert_eq!(text.matches("masquerade").count(), 1, "{text}");
        let removal = nft_removal();
        assert!(removal.contains("table inet vpn_countries\ndelete table inet vpn_countries\n"));
        assert!(removal.contains("table ip6 vpn_gateway\ndelete table ip6 vpn_gateway\n"));
    }

    #[test]
    fn iptables_on_a_host_never_accepts_past_the_hosts_rules() {
        let plan = iptables_plan(&spec(), true);
        for (_table, _chain, rules) in &plan.chains {
            for rule in rules {
                assert!(!rule.contains(&"ACCEPT".to_owned()), "{rule:?}");
                assert!(!rule.contains(&"MASQUERADE".to_owned()), "{rule:?}");
            }
        }
        let chain = |name: &str| -> Vec<String> {
            plan.chains
                .iter()
                .find(|(_, chain, _)| *chain == name)
                .unwrap()
                .2
                .iter()
                .map(|rule| rule.join(" "))
                .collect()
        };
        assert_eq!(
            chain("VPN_BLOCK"),
            ["-i lo -j RETURN", "-s 203.0.113.7/32 -j DROP"]
        );
        assert_eq!(
            chain("VPN_INPUT"),
            [
                "-p tcp --dport 8443 -s 127.0.0.0/8 -j RETURN",
                "-p tcp --dport 8443 -s 192.168.99.0/24 -j RETURN",
                "-p tcp --dport 8443 -j DROP"
            ]
        );
        assert_eq!(chain("VPN_POLICY"), ["-j DROP"]);
        assert!(
            chain("VPN_FORWARD")
                .contains(&"! -i vpns+ -o vpns+ -m conntrack --ctstate NEW -j DROP".to_owned())
        );
        assert!(chain("VPN_FORWARD").contains(&"-i vpns+ -d 169.254.169.254 -j DROP".to_owned()));
        let jumps: Vec<String> = plan
            .jumps
            .iter()
            .map(|(table, parent, matched, chain)| {
                format!("{table} {parent} {} -j {chain}", matched.join(" "))
            })
            .collect();
        assert_eq!(
            jumps[..3],
            [
                "filter INPUT -p tcp -m multiport --dports 443,8443 -j VPN_BLOCK",
                "filter INPUT -p udp -m multiport --dports 443 -j VPN_BLOCK",
                "filter INPUT -p tcp -m multiport --dports 443,8443 -j VPN_CROWDSEC"
            ]
        );
        assert!(
            jumps.contains(&"raw PREROUTING  -j VPN_SPOOF".to_owned()),
            "{jumps:?}"
        );
        let v6 = iptables_plan(&spec(), false);
        let v6_block: Vec<String> = v6.chains[0].2.iter().map(|rule| rule.join(" ")).collect();
        assert_eq!(v6_block, ["-i lo -j RETURN", "-s 2001:db8::/64 -j DROP"]);
        assert!(v6.chains.iter().any(|(_, chain, rules)| {
            *chain == "VPN_FORWARD"
                && rules
                    .iter()
                    .any(|rule| rule.join(" ") == "-i vpns+ -d fd00:ec2::254 -j DROP")
        }));
    }
}
