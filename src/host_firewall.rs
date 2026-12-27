//! ocpanel's own firewall on a plain host, beside the admin's, whose rules
//! it never changes. With nftables it is one table for filtering and one for
//! each family's translation, named as the image's; with iptables, chains of
//! its own, each entered by one jump from a built-in chain. A blocked or
//! banned address loses ocserv's and ocpanel's ports; ocpanel's own ports
//! admit only their networks, and the portal's admits VPN clients besides;
//! traffic from a tunnel passes the tunnel checks and the firewall policy;
//! and a new connection into a tunnel from elsewhere is dropped. What VPN
//! clients send to the host itself, and traffic outside the tunnels, are the
//! admin's firewall's. Its rules only drop a packet or leave it to the
//! host's own rules, which still determine what passes. While the NAT setting
//! is on, clients' traffic leaves with the host's own address. `ocpanel
//! host-firewall` loads it at the service's start and takes it out at
//! uninstall, and the helper loads it again when another program takes it
//! out.

use std::collections::BTreeMap;
#[cfg(any(unix, test))]
use std::collections::BTreeSet;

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
/// the ocserv.conf ocserv runs with, the blocklist's networks in force and
/// the VPN's networks to translate: ocserv's TCP and UDP ports and the
/// panel's, the portal's, the web apps', the metrics and the failover port,
/// which a block closes, and the networks each of ocpanel's ports admits.
/// The portal's port also admits VPN clients, whom the web process shows the
/// page that finds out their device and nothing else.
pub fn spec_of(
    settings: &Settings,
    config: &ServerConfig,
    blocked: Vec<Network>,
    translated: Vec<Network>,
) -> Result<Spec, String> {
    let ocserv_tcp = config
        .port("tcp-port")?
        .ok_or("ocserv.conf gives no tcp-port, the port ocpanel's firewall guards for ocserv")?;
    let mut tcp = vec![ocserv_tcp, settings.port];
    let mut admitted = vec![(settings.port, crate::exposure::on_this_host(settings)?)];
    let mut from_tunnels = Vec::new();
    if let Some(portal) = &settings.portal {
        let networks = crate::exposure::portal_on_this_host(settings)?;
        if !networks.is_empty() {
            from_tunnels.push(portal.port);
        }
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
        udp: config.port("udp-port")?.into_iter().collect(),
        admitted,
        from_tunnels,
        cloudflare: crate::cloudflare_ranges::ports(settings),
        cloudflare_ranges: crate::cloudflare_ranges::in_force(settings)?,
        blocked,
        source_check: settings.source_check,
        translated,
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

/// The cloud metadata address of each family, which no tunnel may connect to.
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
    /// The ports among them that also admit VPN clients, whose packets come
    /// from a tunnel.
    pub from_tunnels: Vec<u16>,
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
    /// The VPN's networks whose traffic leaves with the host's own address:
    /// none while the NAT setting is off. The helper replaces them as they
    /// change.
    pub translated: Vec<Network>,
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
/// site-sync` loads the policy into it, so the policy is never open. The
/// forward chain runs before the other firewalls' and before the count of
/// what it let pass.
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
    let tunnel = format!("\"{TUNNELS}*\"");
    for (port, networks) in &spec.admitted {
        if spec.from_tunnels.contains(port) {
            text.push_str(&format!(
                "        iifname {tunnel} tcp dport {port} accept\n"
            ));
        }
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
    text.push_str(&format!(
        "    chain forward {{\n        type filter hook forward priority filter - 2; policy accept;\n        \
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

/// The set of the VPN's networks whose traffic leaves translated, in the
/// translation table of each address family.
const TRANSLATED: &str = "vpn_networks";

/// The counters of the packets of new connections from those networks: what
/// ocpanel's own rules let pass, and what leaves the host behind the rules of
/// every other firewall.
const TRIED: &str = "vpn_tried";
const LEFT: &str = "vpn_left";

/// The address families of nftables, each with whether it is IPv4.
const FAMILIES: [(&str, bool); 2] = [("ip", true), ("ip6", false)];

/// The nft script that replaces ocpanel's translation table for IPv4 when
/// `v4`, or for IPv6: the networks VPN users publish that the Sites page lets
/// out, in its site_egress set, which `ocpanel site-sync` fills, leave
/// translated, and so do those of `translated`, whose new connections are
/// counted on their way out. Nothing else is translated.
pub fn nft_nat_ruleset(translated: &[Network], v4: bool) -> String {
    let (family, kind) = match v4 {
        true => ("ip", "ipv4_addr"),
        false => ("ip6", "ipv6_addr"),
    };
    let from = format!("{family} saddr @{TRANSLATED} oifname != \"{TUNNELS}*\"");
    format!(
        "table {family} {TABLE}\ndelete table {family} {TABLE}\ntable {family} {TABLE} {{\n\
         {}{}    counter {TRIED} {{ }}\n    counter {LEFT} {{ }}\n    \
         chain tried {{\n        type filter hook forward priority filter - 1; policy accept;\n        \
         iifname \"{TUNNELS}*\" {from} ct state new counter name \"{TRIED}\"\n    }}\n    \
         chain left {{\n        type filter hook postrouting priority filter - 1; policy accept;\n        \
         {from} ct state new counter name \"{LEFT}\"\n    }}\n    \
         chain postrouting {{\n        type nat hook postrouting priority srcnat; policy accept;\n        \
         {family} saddr @site_egress oifname != \"{TUNNELS}*\" masquerade\n        \
         {from} masquerade\n    }}\n}}\n",
        nft_set("site_egress", kind, Some("interval"), &[]),
        nft_set(
            TRANSLATED,
            kind,
            Some("interval"),
            &self::family(translated, v4)
        )
    )
}

/// The nft commands that have the translation table of one address family
/// translate `networks` in place of those it did, as one transaction.
fn nft_translated(networks: &[Network], v4: bool) -> String {
    let table = match v4 {
        true => format!("ip {TABLE}"),
        false => format!("ip6 {TABLE}"),
    };
    let mut commands = format!("flush set {table} {TRANSLATED}\n");
    let networks = family(networks, v4);
    if !networks.is_empty() {
        commands.push_str(&format!(
            "add element {table} {TRANSLATED} {{ {} }}\n",
            networks.join(", ")
        ));
    }
    commands
}

/// With iptables, the chains that count the new connections and translate
/// them, each with its table: one rule for each of the VPN's networks.
const COUNT_TRIED: (&str, &str) = ("filter", "VPN_TRIED");
const COUNT_LEFT: (&str, &str) = ("mangle", "VPN_LEFT");
const TRANSLATE: (&str, &str) = ("nat", "VPN_NETWORKS_NAT");

/// Each of those chains with its rules for the `networks` of one address
/// family. A rule without a target only counts.
fn translated_chains(
    networks: &[Network],
    v4: bool,
) -> [((&'static str, &'static str), Vec<String>); 3] {
    let networks = family(networks, v4);
    let rules = |rest: &str| -> Vec<String> {
        networks
            .iter()
            .map(|network| format!("-s {network} ! -o {TUNNELS}+ {rest}"))
            .collect()
    };
    let count = "-m conntrack --ctstate NEW";
    [
        (COUNT_TRIED, rules(count)),
        (COUNT_LEFT, rules(count)),
        (TRANSLATE, rules("-j MASQUERADE")),
    ]
}

/// The input of iptables-restore with `--noflush` that has one address family
/// translate `networks` in place of those it did.
fn iptables_translated(networks: &[Network], v4: bool) -> String {
    translated_chains(networks, v4)
        .into_iter()
        .map(|((table, chain), rules)| {
            let rules: String = rules
                .iter()
                .map(|rule| format!("-A {chain} {rule}\n"))
                .collect();
            format!("*{table}\n:{chain} - [0:0]\n{rules}COMMIT\n")
        })
        .collect()
}

/// The packets that the rules of a chain counted together, in `listing`, what
/// `iptables -L <chain> -v -x -n` printed.
fn iptables_packets(listing: &str) -> Result<u64, String> {
    // The chain's name and the names of the columns come before the rules.
    listing
        .lines()
        .skip(2)
        .filter_map(|line| line.split_whitespace().next())
        .map(|packets| {
            packets.parse::<u64>().map_err(|error| {
                format!("iptables printed '{packets}' as a rule's packets: {error}")
            })
        })
        .try_fold(0_u64, |sum, packets| Ok(sum.saturating_add(packets?)))
}

/// The nft script that takes out every table ocpanel loads on a host, the
/// country rules', a lockdown's, the one that reads DNS replies and the one
/// that gives Suricata the tunnels' packets among them; a table that is not
/// there is no error.
pub fn nft_removal() -> String {
    let mut text = String::new();
    for table in [
        format!("inet {TABLE}"),
        format!("ip {TABLE}"),
        format!("ip6 {TABLE}"),
        crate::countries::TABLE.to_owned(),
        crate::countries::LOCKDOWN.table.to_owned(),
        crate::domains::REPLIES_TABLE.to_owned(),
        crate::ids::chains::TABLE.to_owned(),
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
        if spec.from_tunnels.contains(port) {
            input.push(words(&format!(
                "-i {tunnel} -p tcp --dport {port} -j RETURN"
            )));
        }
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
        words(&format!("-i {tunnel} -j {}", COUNT_TRIED.1)),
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
        (
            "nat",
            "VPN_NAT",
            vec![
                words("-j VPN_SITES_NAT"),
                words(&format!("-j {}", TRANSLATE.1)),
            ],
        ),
    ];
    chains.extend(translated_chains(&spec.translated, v4).into_iter().map(
        |((table, chain), rules)| (table, chain, rules.iter().map(|rule| words(rule)).collect()),
    ));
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
    jumps.push(("mangle", "POSTROUTING", Vec::new(), COUNT_LEFT.1));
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

/// Every chain ocpanel may make on a host, with its table: its own, the
/// country rules', a lockdown's and the one that reads DNS replies.
const IPTABLES_CHAINS: [(&str, &str); 19] = [
    COUNT_TRIED,
    COUNT_LEFT,
    TRANSLATE,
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
    ("filter", crate::countries::LOCKDOWN.chain),
    ("filter", crate::countries::LOCKDOWN.drops),
    ("mangle", crate::domains::REPLIES_CHAIN),
];

/// The built-in iptables chains with a jump to a chain of the firewall that
/// `load` loads, each with its table.
#[cfg(any(unix, test))]
const IPTABLES_ENTRANCES: [(&str, &str); 6] = [
    ("filter", "INPUT"),
    ("filter", "FORWARD"),
    ("mangle", "FORWARD"),
    ("mangle", "POSTROUTING"),
    ("nat", "POSTROUTING"),
    ("raw", "PREROUTING"),
];

/// The chains those jumps lead to. The country rules' and a lockdown's are not
/// among them, since these come and go while ocpanel runs.
#[cfg(any(unix, test))]
const IPTABLES_ENTERED: [&str; 8] = [
    "VPN_BLOCK",
    "VPN_CROWDSEC",
    "VPN_INPUT",
    "VPN_FORWARD",
    "VPN_MSS",
    COUNT_LEFT.1,
    "VPN_NAT",
    "VPN_SPOOF",
];

/// The tables that `load` loads among those `nft list tables` printed as
/// `listing`.
#[cfg(any(unix, test))]
fn own_tables(listing: &str) -> BTreeSet<String> {
    let own = ["inet", "ip", "ip6"].map(|family| format!("table {family} {TABLE}"));
    listing
        .lines()
        .map(|line| line.trim().to_owned())
        .filter(|line| own.contains(line))
        .collect()
}

/// The chains of IPTABLES_ENTERED that a rule jumps to in the built-in chain
/// `iptables -S` printed as `listing`.
#[cfg(any(unix, test))]
fn entered(listing: &str) -> BTreeSet<&str> {
    listing
        .lines()
        .filter_map(|line| line.rsplit_once(" -j "))
        .map(|(_matched, chain)| chain.trim())
        .filter(|chain| IPTABLES_ENTERED.contains(chain))
        .collect()
}

/// Waits until a part of the firewall is gone that an earlier look found, or
/// all of it, and returns once `load` has loaded it again. `parts` lists the
/// parts in place and `pause` waits between two looks. After a failure, which
/// goes to `tell`, the next look tries again.
#[cfg(any(unix, test))]
pub fn mend(
    parts: &mut dyn FnMut() -> Result<BTreeSet<String>, String>,
    load: &mut dyn FnMut() -> Result<(), String>,
    pause: &mut dyn FnMut(),
    tell: &mut dyn FnMut(&str),
) {
    let mut known = BTreeSet::new();
    loop {
        let mended = parts().and_then(|found| {
            if found.is_empty() || !found.is_superset(&known) {
                return load().map(|()| true);
            }
            known = found;
            Ok(false)
        });
        match mended {
            Ok(true) => return,
            Ok(false) => {}
            Err(error) => tell(&error),
        }
        pause();
    }
}

#[cfg(unix)]
mod system {
    use std::collections::BTreeSet;

    use super::{
        COUNT_LEFT, COUNT_TRIED, FAMILIES, IPTABLES_CHAINS, IPTABLES_ENTRANCES, IptablesPlan, LEFT,
        Spec, TRIED, iptables_packets, iptables_translated, nft_translated,
    };
    use crate::firewall::{Backend, TABLE};
    use crate::host_nat::Counts;
    use crate::net::Network;

    /// The parts of ocpanel's own firewall that are in place on `backend`: its
    /// tables, or the jumps to its chains. Another program can take them out,
    /// as the nftables service of Debian and Alpine does whenever it loads
    /// the host's own rules.
    pub fn parts(backend: Backend) -> Result<BTreeSet<String>, String> {
        match backend {
            Backend::Nftables => {
                let ran = crate::command::run("nft", &["list", "tables"], b"")?;
                match ran.status.success() {
                    true => Ok(super::own_tables(&ran.stdout)),
                    false => Err(ran.failed("nft list tables")),
                }
            }
            Backend::Iptables => {
                let mut parts = BTreeSet::new();
                for v4 in [true, false] {
                    if !v4 && !crate::firewall::has_ipv6() {
                        continue;
                    }
                    let program = crate::firewall::iptables(v4);
                    for (table, chain) in IPTABLES_ENTRANCES {
                        let args = ["-w", "-t", table, "-S", chain];
                        let ran = crate::command::run(program, &args, b"")?;
                        // A kernel can lack a table for IPv6, whose rules are
                        // then not loaded.
                        if !ran.status.success() && !v4 {
                            continue;
                        }
                        if !ran.status.success() {
                            return Err(ran.failed(&format!("{program} {}", args.join(" "))));
                        }
                        parts.extend(
                            super::entered(&ran.stdout)
                                .iter()
                                .map(|name| format!("{program} {table} {chain} {name}")),
                        );
                    }
                }
                Ok(parts)
            }
        }
    }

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
                        super::nft_nat_ruleset(&spec.translated, true)
                    )
                    .as_bytes(),
                )?;
                if let Err(error) = run(
                    "nft",
                    &["-f", "-"],
                    super::nft_nat_ruleset(&spec.translated, false).as_bytes(),
                ) {
                    eprintln!(
                        "ocpanel host-firewall: the IPv6 translation table could not load, so no IPv6 network leaves translated: {error}"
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

    /// Has the loaded firewall translate `networks` in place of those it did.
    pub fn translate(networks: &[Network], backend: Backend) -> Result<(), String> {
        match backend {
            Backend::Nftables => {
                run(
                    "nft",
                    &["-f", "-"],
                    nft_translated(networks, true).as_bytes(),
                )?;
                // A kernel that refused the IPv6 table translates no IPv6.
                let ipv6 = networks.iter().any(|network| !network.is_ipv4());
                match ipv6 || parts(backend)?.contains(&format!("table ip6 {TABLE}")) {
                    true => run(
                        "nft",
                        &["-f", "-"],
                        nft_translated(networks, false).as_bytes(),
                    ),
                    false => Ok(()),
                }
            }
            Backend::Iptables => {
                for (_family, v4) in FAMILIES {
                    if !v4 && !crate::firewall::has_ipv6() {
                        continue;
                    }
                    run(
                        crate::firewall::iptables_restore(v4),
                        &["--noflush", "-w"],
                        iptables_translated(networks, v4).as_bytes(),
                    )?;
                }
                Ok(())
            }
        }
    }

    /// What the loaded firewall has counted of the clients' new connections.
    pub fn client_counts(backend: Backend) -> Result<Counts, String> {
        let mut counts = Counts::default();
        match backend {
            Backend::Nftables => {
                let tables = parts(backend)?;
                for (family, _v4) in FAMILIES {
                    if !tables.contains(&format!("table {family} {TABLE}")) {
                        continue;
                    }
                    let args = ["list", "counters", "table", family, TABLE];
                    let ran = crate::command::run("nft", &args, b"")?;
                    if !ran.status.success() {
                        return Err(ran.failed(&format!("nft {}", args.join(" "))));
                    }
                    let found = crate::policy_firewall::counts_in(&ran.stdout)?;
                    let packets = |name: &str| found.get(name).copied().unwrap_or(0);
                    counts.tried = counts.tried.saturating_add(packets(TRIED));
                    counts.left = counts.left.saturating_add(packets(LEFT));
                }
            }
            Backend::Iptables => {
                for (_family, v4) in FAMILIES {
                    if !v4 && !crate::firewall::has_ipv6() {
                        continue;
                    }
                    let program = crate::firewall::iptables(v4);
                    let packets = |(table, chain): (&str, &str)| -> Result<u64, String> {
                        let args = ["-w", "-t", table, "-L", chain, "-v", "-x", "-n"];
                        let ran = crate::command::run(program, &args, b"")?;
                        match ran.status.success() {
                            true => iptables_packets(&ran.stdout),
                            // The IPv6 rules are left out on a kernel that
                            // refuses them.
                            false if !v4 => Ok(0),
                            false => Err(ran.failed(&format!("{program} {}", args.join(" ")))),
                        }
                    };
                    counts.tried = counts.tried.saturating_add(packets(COUNT_TRIED)?);
                    counts.left = counts.left.saturating_add(packets(COUNT_LEFT)?);
                }
            }
        }
        Ok(counts)
    }

    /// Whether firewalld has its rules loaded: a table of its own, or with
    /// iptables chains of its own.
    pub fn firewalld_runs(backend: Backend) -> Result<bool, String> {
        let (program, args, sign): (&str, &[&str], &str) = match backend {
            Backend::Nftables => ("nft", &["list", "tables"], "table inet firewalld"),
            Backend::Iptables => ("iptables", &["-w", "-S"], "-N FORWARD_direct"),
        };
        let ran = crate::command::run(program, args, b"")?;
        match ran.status.success() {
            true => Ok(ran.stdout.lines().any(|line| line.trim() == sign)),
            false => Err(ran.failed(&format!("{program} {}", args.join(" ")))),
        }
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
                crate::ids::chains::remove(backend)?;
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
    /// policy's, the country rules' and a lockdown's. A host without ipset or
    /// its modules has none.
    fn remove_ipsets() -> Result<(), String> {
        let listed = crate::command::run_if_installed("ipset", &["-n", "list"], b"")?;
        let Some(listing) = listed.filter(|listing| listing.status.success()) else {
            return Ok(());
        };
        for name in listing.stdout.lines() {
            let ours = name == crate::crowdsec::SET_V4
                || name == crate::crowdsec::SET_V6
                || crate::policy_firewall::is_policy_set(name)
                || name.starts_with("countries-")
                || name.starts_with("lockdown-");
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
pub use system::{
    client_counts, firewalld_runs, load, parts, remove, source_check_works, translate,
};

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
            from_tunnels: Vec::new(),
            cloudflare: Vec::new(),
            cloudflare_ranges: Vec::new(),
            blocked: vec![
                Network::parse("203.0.113.7").unwrap(),
                Network::parse("2001:db8::/64").unwrap(),
            ],
            source_check: true,
            translated: Vec::new(),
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
    fn a_narrowed_portal_admits_vpn_clients_on_its_own_port_alone() {
        let narrowed = |port: u16| (port, vec![Network::parse("10.0.0.0/8").unwrap()]);
        let portal = Spec {
            admitted: vec![narrowed(8444), narrowed(8448)],
            from_tunnels: vec![8444],
            ..spec()
        };
        let text = nft_ruleset(&portal);
        assert!(
            text.contains(
                "        iifname \"vpns*\" tcp dport 8444 accept\n        \
                 tcp dport 8444 ip saddr 10.0.0.0/8 accept\n        \
                 tcp dport 8444 drop\n        \
                 tcp dport 8448 ip saddr 10.0.0.0/8 accept\n        \
                 tcp dport 8448 drop\n"
            ),
            "{text}"
        );
        for (v4, networks) in [
            (true, "-p tcp --dport PORT -s 10.0.0.0/8 -j RETURN"),
            (false, ""),
        ] {
            let plan = iptables_plan(&portal, v4);
            let input = plan
                .chains
                .iter()
                .find(|(_table, chain, _rules)| *chain == "VPN_INPUT")
                .map(|(_table, _chain, rules)| {
                    rules
                        .iter()
                        .map(|rule| rule.join(" "))
                        .collect::<Vec<String>>()
                })
                .unwrap();
            let expected: Vec<String> = [
                "-i vpns+ -p tcp --dport 8444 -j RETURN".to_owned(),
                networks.replace("PORT", "8444"),
                "-p tcp --dport 8444 -j DROP".to_owned(),
                networks.replace("PORT", "8448"),
                "-p tcp --dport 8448 -j DROP".to_owned(),
            ]
            .into_iter()
            .filter(|rule| !rule.is_empty())
            .collect();
            assert_eq!(input, expected);
        }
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
            text.contains("type filter hook forward priority filter - 2; policy accept;"),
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
        let spec = spec_of(&settings, &config, Vec::new(), Vec::new()).unwrap();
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
        let empty = ServerConfig::parse("");
        let error = spec_of(&settings, &empty, Vec::new(), Vec::new()).unwrap_err();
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
        let spec = spec_of(&clustered, &config, Vec::new(), Vec::new()).unwrap();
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
        let spec = spec_of(&with_portal, &config, Vec::new(), Vec::new()).unwrap();
        assert_eq!(spec.tcp, [443, 8443, 8444, 8448]);
        let narrowed: Vec<u16> = spec
            .admitted
            .iter()
            .skip(1)
            .map(|(port, _)| *port)
            .collect();
        assert_eq!(narrowed, [8444, 8448]);
        assert_eq!(spec.from_tunnels, [8444]);
        let open_portal = Settings::from_env(|name: &str| {
            match name {
                "PANEL_HOSTNAME" => Some("vpn.example.com"),
                "PANEL_HOST" => Some("true"),
                "OCSERV_CONFIG" => Some(conf_path.as_str()),
                "PANEL_PORTAL_ENABLED" => Some("true"),
                _ => None,
            }
            .map(std::ffi::OsString::from)
        })
        .unwrap();
        let open = spec_of(&open_portal, &config, Vec::new(), Vec::new()).unwrap();
        assert_eq!(open.admitted.len(), 1, "{open:?}");
        assert!(open.from_tunnels.is_empty(), "{open:?}");
        assert_eq!(
            country_variables(&spec, &with_portal)["COUNTRY_PORTS"],
            "443 8443 8444 8448"
        );
    }

    #[test]
    fn the_host_translates_the_networks_let_out_and_counts_the_vpns() {
        let pools = ["192.168.255.0/24", "fd00::/64"].map(|text| Network::parse(text).unwrap());
        let text = nft_nat_ruleset(&pools, false);
        assert!(
            text.contains(
                "table ip6 vpn_gateway {\n    set site_egress {\n        type ipv6_addr\n        \
                 flags interval\n    }\n    set vpn_networks {\n        type ipv6_addr\n        \
                 flags interval\n        elements = { fd00::/64 }\n    }\n    \
                 counter vpn_tried { }\n    counter vpn_left { }\n"
            ),
            "{text}"
        );
        let from = "ip6 saddr @vpn_networks oifname != \"vpns*\"";
        for rule in [
            format!(
                "hook forward priority filter - 1; policy accept;\n        iifname \"vpns*\" {from} ct state new counter name \"vpn_tried\"\n"
            ),
            format!(
                "hook postrouting priority filter - 1; policy accept;\n        {from} ct state new counter name \"vpn_left\"\n"
            ),
            format!(
                "        ip6 saddr @site_egress oifname != \"vpns*\" masquerade\n        {from} masquerade\n"
            ),
        ] {
            assert!(text.contains(&rule), "{rule} is not in {text}");
        }
        assert!(!nft_nat_ruleset(&[], true).contains("elements"));
        assert_eq!(
            nft_translated(&pools, true),
            "flush set ip vpn_gateway vpn_networks\n\
             add element ip vpn_gateway vpn_networks { 192.168.255.0/24 }\n"
        );
        assert_eq!(
            nft_translated(&[], false),
            "flush set ip6 vpn_gateway vpn_networks\n"
        );
        let removal = nft_removal();
        for table in ["vpn_countries", "vpn_lockdown", "vpn_dns", "vpn_ids"] {
            let taken_out = format!("table inet {table}\ndelete table inet {table}\n");
            assert!(removal.contains(&taken_out), "{removal}");
        }
        assert!(removal.contains("table ip6 vpn_gateway\ndelete table ip6 vpn_gateway\n"));
    }

    /// Runs `mend` over `looks`, what each look finds in place, and gives the
    /// number of looks and loads and what went wrong. The first `failures`
    /// loads fail.
    fn mended(looks: &[Result<&[&str], &str>], failures: usize) -> (usize, usize, Vec<String>) {
        let (mut looked, mut loaded, mut told) = (0, 0, Vec::new());
        mend(
            &mut || {
                looked += 1;
                match looks[looked - 1] {
                    Ok(parts) => Ok(parts.iter().map(|part| (*part).to_owned()).collect()),
                    Err(error) => Err(error.to_owned()),
                }
            },
            &mut || {
                loaded += 1;
                match loaded > failures {
                    true => Ok(()),
                    false => Err("the kernel refuses".to_owned()),
                }
            },
            &mut || (),
            &mut |error| told.push(error.to_owned()),
        );
        (looked, loaded, told)
    }

    #[test]
    fn rules_another_program_takes_out_are_loaded_again() {
        let both: &[&str] = &["one", "two"];
        assert_eq!(mended(&[Ok(both), Ok(both), Ok(&[])], 0), (3, 1, vec![]));
        assert_eq!(
            mended(&[Ok(both), Ok(&["two"])], 0),
            (2, 1, vec![]),
            "one part of two"
        );
        assert_eq!(
            mended(&[Ok(&["one"]), Ok(both), Ok(&["one"])], 0),
            (3, 1, vec![]),
            "a part that a later look found first"
        );
        assert_eq!(mended(&[Ok(&[])], 0), (1, 1, vec![]), "none from the start");
        assert_eq!(
            mended(&[Ok(both), Err("nft is missing"), Ok(&[]), Ok(&[])], 1),
            (
                4,
                2,
                vec!["nft is missing".to_owned(), "the kernel refuses".to_owned()]
            )
        );
    }

    #[test]
    fn a_look_at_the_firewall_finds_ocpanels_own_part_alone() {
        let listing = "table inet filter\ntable inet vpn_gateway\ntable ip vpn_gateway\n\
                       table inet vpn_countries\ntable inet vpn_gateway_two\n";
        assert_eq!(
            own_tables(listing),
            BTreeSet::from(["table inet vpn_gateway", "table ip vpn_gateway"].map(str::to_owned))
        );
        assert_eq!(own_tables(""), BTreeSet::new());
        let listing = "-P INPUT DROP\n\
                       -A INPUT -p tcp -m multiport --dports 443,8443 -j VPN_BLOCK\n\
                       -A INPUT -p udp -m multiport --dports 443 -j VPN_BLOCK\n\
                       -A INPUT -j VPN_INPUT\n\
                       -A INPUT -j VPN_LOCKDOWN\n\
                       -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n";
        assert_eq!(entered(listing), BTreeSet::from(["VPN_BLOCK", "VPN_INPUT"]));
    }

    #[test]
    fn a_look_at_iptables_covers_every_jump_a_host_gets() {
        for v4 in [true, false] {
            let plan = iptables_plan(
                &Spec {
                    source_check: true,
                    ..spec()
                },
                v4,
            );
            let places: BTreeSet<_> = plan.jumps.iter().map(|jump| (jump.0, jump.1)).collect();
            assert_eq!(places, BTreeSet::from(IPTABLES_ENTRANCES));
            let chains: BTreeSet<_> = plan.jumps.iter().map(|jump| jump.3).collect();
            assert_eq!(chains, BTreeSet::from(IPTABLES_ENTERED));
        }
    }

    #[test]
    fn iptables_counts_and_translates_the_vpns_networks() {
        let pools = ["192.168.255.0/24", "fd00::/64"].map(|text| Network::parse(text).unwrap());
        assert_eq!(
            iptables_translated(&pools, true),
            "*filter\n:VPN_TRIED - [0:0]\n\
             -A VPN_TRIED -s 192.168.255.0/24 ! -o vpns+ -m conntrack --ctstate NEW\nCOMMIT\n\
             *mangle\n:VPN_LEFT - [0:0]\n\
             -A VPN_LEFT -s 192.168.255.0/24 ! -o vpns+ -m conntrack --ctstate NEW\nCOMMIT\n\
             *nat\n:VPN_NETWORKS_NAT - [0:0]\n\
             -A VPN_NETWORKS_NAT -s 192.168.255.0/24 ! -o vpns+ -j MASQUERADE\nCOMMIT\n"
        );
        let plan = iptables_plan(
            &Spec {
                translated: pools.to_vec(),
                ..spec()
            },
            false,
        );
        let rules = |name: &str| -> Vec<String> {
            plan.chains
                .iter()
                .filter(|(_, chain, _)| *chain == name)
                .flat_map(|(_, _, rules)| rules.iter().map(|rule| rule.join(" ")))
                .collect()
        };
        assert_eq!(
            rules("VPN_NETWORKS_NAT"),
            ["-s fd00::/64 ! -o vpns+ -j MASQUERADE"]
        );
        assert_eq!(
            rules("VPN_NAT"),
            ["-j VPN_SITES_NAT", "-j VPN_NETWORKS_NAT"]
        );
        let last = rules("VPN_FORWARD").pop();
        assert_eq!(last.as_deref(), Some("-i vpns+ -j VPN_TRIED"));
    }

    #[test]
    fn the_packets_a_chain_counted_are_added_up() {
        let listing = "Chain VPN_LEFT (1 references)\n    pkts      bytes target     prot opt in     out     source               destination         \n      12      720            all  --  *      !vpns+  192.168.255.0/24     0.0.0.0/0            ctstate NEW\n       3      180            all  --  *      !vpns+  10.20.0.0/24         0.0.0.0/0            ctstate NEW\n";
        assert_eq!(iptables_packets(listing).unwrap(), 15);
        assert_eq!(
            iptables_packets("Chain VPN_LEFT (1 references)\n").unwrap(),
            0
        );
        assert!(iptables_packets("a\nb\nmany  1\n").is_err());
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
