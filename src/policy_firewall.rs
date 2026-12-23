//! The firewall policy as the container firewall enforces it: the `policy`
//! chain, the `pol_` sets and the `pol_` counters of the nftables table
//! firewall.sh loads, or with legacy iptables its VPN_POLICY chains. The
//! panel rebuilds them in one transaction at start, at every connect and
//! disconnect, and when an admin applies a policy.
//!
//! Each end of a rule that names addresses becomes a set of its own, filled
//! with the networks it contains and the VPN addresses of the users and groups
//! it names, so a rule stays as it is while sessions come and go. Each rule
//! counts its matches in a named counter, which outlives the rebuilds, so a
//! rule's count starts over only when the rule goes or the firewall starts.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::firewall::TABLE;
use crate::net::Network;
use crate::policy::{Action, Address, Day, Entry, Members, Policy, Rule, Schedule};

/// The NFLOG group logged matches go to, which the helper reads.
pub const LOG_GROUP: u16 = 7;

/// The nftables chain the policy's rules fill, which the firewall creates
/// and sends tunnel traffic to. nft reads `policy` as a keyword, so the
/// chain cannot take that name.
pub const CHAIN: &str = "firewall_policy";

/// Minutes in a week.
const WEEK: i32 = 7 * 1440;

/// The VPN addresses of the sessions of each user and each group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sessions {
    pub users: BTreeMap<String, BTreeSet<IpAddr>>,
    pub groups: BTreeMap<String, BTreeSet<IpAddr>>,
}

/// What the policy chain is built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Input<'a> {
    pub policy: &'a Policy,
    pub sessions: &'a Sessions,
    /// Whether the firewall drops each packet from a tunnel whose source is
    /// not routed back through that tunnel. Without that check a client
    /// could send as any other, so a rule that allows only some sources
    /// opens nothing.
    pub checked: bool,
    /// The server's time zone's offset east of UTC, in minutes, now.
    pub utc_offset: i32,
}

/// The name of the counter of the rule `id`.
pub fn counter_name(id: u64) -> String {
    format!("pol_r{id}")
}

/// The counter of the deny that ends the list.
pub const END_COUNTER: &str = "pol_end";

/// The offset east of UTC, in minutes, that `zone` has at `now`, in Unix
/// seconds.
pub fn utc_offset(zone: &tz::TimeZone, now: u64) -> Result<i32, String> {
    let seconds = i64::try_from(now).map_err(|error| format!("{now} is too far on: {error}"))?;
    let offset = zone
        .find_local_time_type(seconds)
        .map_err(|error| format!("the time zone has no offset for {now}: {error}"))?
        .ut_offset();
    Ok(offset / 60)
}

/// The set of one end of the rule `id`, the source or the destination, of
/// IPv4 or IPv6.
fn set_name(id: u64, source: bool, v4: bool) -> String {
    format!(
        "pol_{id}_{}{}",
        if source { 's' } else { 'd' },
        if v4 { 4 } else { 6 }
    )
}

/// What one end of a rule matches.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Side {
    /// Every address.
    Any,
    /// Whatever comes through a tunnel: as a destination, a packet routed into a
    /// tunnel.
    Tunnel,
    /// The addresses of each family; empty where it has none.
    Addresses { v4: Vec<String>, v6: Vec<String> },
}

impl Side {
    fn of(policy: &Policy, sessions: &Sessions, address: &Address) -> Side {
        let members = policy.members(address);
        if members.anywhere {
            return Side::Any;
        }
        if members.clients {
            return Side::Tunnel;
        }
        let (v4, v6) = addresses(&members, sessions);
        Side::Addresses { v4, v6 }
    }
}

/// The networks and session addresses `members` contains, IPv4 and IPv6, each
/// once, sorted.
fn addresses(members: &Members, sessions: &Sessions) -> (Vec<String>, Vec<String>) {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    let mut add = |network: Network| match network.is_ipv4() {
        true => v4.insert(network),
        false => v6.insert(network),
    };
    for network in &members.networks {
        add(*network);
    }
    let session_addresses = members
        .users
        .iter()
        .filter_map(|user| sessions.users.get(user))
        .chain(
            members
                .groups
                .iter()
                .filter_map(|group| sessions.groups.get(group)),
        );
    for addresses in session_addresses {
        for address in addresses {
            add(Network::host(*address));
        }
    }
    let text =
        |set: BTreeSet<Network>| set.into_iter().map(|network| network.to_string()).collect();
    (text(v4), text(v6))
}

/// The protocol matches one rule needs: one per protocol its service
/// covers, or one that matches every protocol.
fn protocol_matches(policy: &Policy, rule: &Rule, family: Option<bool>) -> Vec<String> {
    let Some(entries) = policy.entries(&rule.service) else {
        return vec![String::new()];
    };
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    let mut icmp = false;
    for entry in &entries {
        match entry {
            Entry::Tcp(ports) => tcp.push(ports.to_string()),
            Entry::Udp(ports) => udp.push(ports.to_string()),
            Entry::Icmp => icmp = true,
        }
    }
    let mut matches = Vec::new();
    if !tcp.is_empty() {
        matches.push(format!("tcp dport {{ {} }} ", tcp.join(", ")));
    }
    if !udp.is_empty() {
        matches.push(format!("udp dport {{ {} }} ", udp.join(", ")));
    }
    if icmp {
        matches.push(match family {
            Some(true) => "meta l4proto icmp ".to_owned(),
            Some(false) => "meta l4proto ipv6-icmp ".to_owned(),
            None => "meta l4proto { icmp, ipv6-icmp } ".to_owned(),
        });
    }
    matches
}

/// One stretch of a week in UTC: the days it falls on and its minutes,
/// `start` included and `end` not.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Window {
    pub days: BTreeSet<Day>,
    pub start: u16,
    pub end: u16,
}

/// The UTC stretches `schedule` covers, for a time zone `utc_offset`
/// minutes east of UTC: each day's local hours moved to UTC, cut at UTC
/// midnight, with the stretches of the same hours on different days
/// together.
pub fn utc_windows(schedule: &Schedule, utc_offset: i32) -> Vec<Window> {
    let start = i32::from(schedule.start.minutes());
    let mut end = i32::from(schedule.end.minutes());
    if end <= start {
        end += 1440;
    }
    let mut pieces: BTreeMap<(u16, u16), BTreeSet<Day>> = BTreeMap::new();
    for day in &schedule.days {
        let base = *day as i32 * 1440;
        let mut from = (base + start - utc_offset).rem_euclid(WEEK);
        let mut left = end - start;
        while left > 0 {
            let into_day = from % 1440;
            let take = left.min(1440 - into_day);
            pieces
                .entry((into_day as u16, (into_day + take) as u16))
                .or_default()
                .insert(Day::ALL[(from / 1440) as usize]);
            from = (from + take) % WEEK;
            left -= take;
        }
    }
    pieces
        .into_iter()
        .map(|((start, end), days)| Window { days, start, end })
        .collect()
}

/// The nft matches of `window`: its days and its hours, its last minute
/// written to its last second since nftables counts both ends in.
fn window_match(window: &Window) -> String {
    let days: Vec<String> = window
        .days
        .iter()
        .map(|day| format!("\"{}\"", day.name()))
        .collect();
    let last = window.end - 1;
    format!(
        "meta day {{ {} }} meta hour \"{:02}:{:02}\"-\"{:02}:{:02}:59\" ",
        days.join(", "),
        window.start / 60,
        window.start % 60,
        last / 60,
        last % 60
    )
}

/// The schedule matches of `rule`: one per UTC window, or one that matches
/// at any time.
fn schedule_matches(rule: &Rule, utc_offset: i32) -> Vec<String> {
    match &rule.schedule {
        None => vec![String::new()],
        Some(schedule) => utc_windows(schedule, utc_offset)
            .iter()
            .map(window_match)
            .collect(),
    }
}

/// Whether the firewall enforces `rule`: it is on, and, as an allow rule
/// that lets only some sources through, relies on the source check.
fn enforced(rule: &Rule, checked: bool) -> bool {
    rule.enabled
        && (checked
            || rule.action == Action::Deny
            || matches!(rule.from, Address::Anywhere | Address::Clients))
}

/// The statements that end a rule: its counter, its log and its verdict.
fn verdict(rule: &Rule) -> String {
    let log = match rule.log {
        true => format!(
            "log group {LOG_GROUP} prefix \"pol {} {}\" ",
            rule.id,
            rule.action.word()
        ),
        false => String::new(),
    };
    let decision = match rule.action {
        Action::Allow => "accept",
        Action::Deny => "drop",
    };
    format!("counter name \"{}\" {log}{decision}", counter_name(rule.id))
}

/// The nft commands that make the firewall's policy part match `input` in
/// one transaction: the chain emptied, the sets the policy no longer needs
/// deleted and the others made and filled, a counter for each rule, the
/// rules added in order and the deny that ends the list, then the counters
/// of rules that are gone deleted. `sets` and `counters` name the sets and
/// counters the firewall's table has now.
pub fn nft_commands(input: &Input, sets: &[String], counters: &[String]) -> String {
    let table = format!("inet {TABLE}");
    let mut commands = format!("flush chain {table} {CHAIN}\n");
    let mut wanted_sets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rules = String::new();
    let mut wanted_counters = BTreeSet::new();
    for rule in &input.policy.rules {
        wanted_counters.insert(counter_name(rule.id));
        if !enforced(rule, input.checked) {
            continue;
        }
        let from = Side::of(input.policy, input.sessions, &rule.from);
        let to = Side::of(input.policy, input.sessions, &rule.to);
        let families: Vec<Option<bool>> = match (&from, &to) {
            (Side::Addresses { .. }, _) | (_, Side::Addresses { .. }) => {
                vec![Some(true), Some(false)]
            }
            _ => vec![None],
        };
        for family in families {
            let mut side = |end: &Side, source: bool| -> Option<String> {
                match (end, family) {
                    (Side::Any, _) => Some(String::new()),
                    (Side::Tunnel, _) => Some(match source {
                        true => String::new(),
                        false => "oifname \"vpns*\" ".to_owned(),
                    }),
                    (Side::Addresses { v4, v6 }, Some(v4_family)) => {
                        let elements = if v4_family { v4 } else { v6 };
                        if elements.is_empty() {
                            return None;
                        }
                        let set = set_name(rule.id, source, v4_family);
                        wanted_sets.insert(set.clone(), elements.clone());
                        let field = if source { "saddr" } else { "daddr" };
                        Some(format!(
                            "{} {field} @{set} ",
                            if v4_family { "ip" } else { "ip6" }
                        ))
                    }
                    (Side::Addresses { .. }, None) => None,
                }
            };
            let source = side(&from, true);
            let destination = side(&to, false);
            let (Some(source), Some(destination)) = (source, destination) else {
                continue;
            };
            for protocol in protocol_matches(input.policy, rule, family) {
                for when in schedule_matches(rule, input.utc_offset) {
                    rules.push_str(&format!(
                        "add rule {table} {CHAIN} {source}{destination}{protocol}{when}{}\n",
                        verdict(rule)
                    ));
                }
            }
        }
    }
    for set in sets {
        if set.starts_with("pol_") && !wanted_sets.contains_key(set) {
            commands.push_str(&format!("delete set {table} {set}\n"));
        }
    }
    for (set, elements) in &wanted_sets {
        let kind = match set.ends_with('4') {
            true => "ipv4_addr",
            false => "ipv6_addr",
        };
        commands.push_str(&format!(
            "add set {table} {set} {{ type {kind}; flags interval; auto-merge; }}\n\
             flush set {table} {set}\nadd element {table} {set} {{ {} }}\n",
            elements.join(", ")
        ));
    }
    wanted_counters.insert(END_COUNTER.to_owned());
    for counter in &wanted_counters {
        commands.push_str(&format!("add counter {table} {counter}\n"));
    }
    commands.push_str(&rules);
    commands.push_str(&format!(
        "add rule {table} {CHAIN} counter name \"{END_COUNTER}\" drop\n"
    ));
    for counter in counters {
        if counter.starts_with("pol_") && !wanted_counters.contains(counter) {
            commands.push_str(&format!("delete counter {table} {counter}\n"));
        }
    }
    commands
}

/// The sets one family's policy rules read, by name, with their networks.
pub type IpsetSets = BTreeMap<String, Vec<String>>;

/// One end of a rule as iptables matches it, and the set it reads, by name
/// and with its networks, when it reads one.
type IptablesEnd = (String, Option<(String, Vec<String>)>);

/// The rules of the VPN_POLICY chain of one family, as iptables-restore
/// reads them, for an input that declares the chain, and the ipset sets
/// they read: an end that names addresses matches a set of them, which
/// `ipset_script` loads and the sync refills as sessions come and go, so a
/// rule stays one rule whatever its ends contain. Every rule has a
/// comment naming the policy rule, which the hit counts add up by.
pub fn iptables_input(input: &Input, v4: bool) -> (String, IpsetSets) {
    let allow = match crate::firewall::plain_host() {
        true => "RETURN",
        false => "ACCEPT",
    };
    iptables_rules(input, v4, allow)
}

/// [`iptables_input`] with `allow` as the target of an allow rule: ACCEPT
/// in the image, and on a plain host RETURN, which hands the packet on to
/// the admin's own FORWARD rules rather than accepting it past them.
fn iptables_rules(input: &Input, v4: bool, allow: &str) -> (String, IpsetSets) {
    let mut lines = String::new();
    let mut sets = IpsetSets::new();
    for rule in &input.policy.rules {
        if !enforced(rule, input.checked) {
            continue;
        }
        let from = Side::of(input.policy, input.sessions, &rule.from);
        let to = Side::of(input.policy, input.sessions, &rule.to);
        let side = |end: &Side, source: bool| -> Option<IptablesEnd> {
            match end {
                Side::Any => Some((String::new(), None)),
                Side::Tunnel => Some((
                    match source {
                        true => String::new(),
                        false => "-o vpns+ ".to_owned(),
                    },
                    None,
                )),
                Side::Addresses { v4: four, v6: six } => {
                    let elements = if v4 { four } else { six };
                    if elements.is_empty() {
                        return None;
                    }
                    let set = set_name(rule.id, source, v4);
                    let direction = if source { "src" } else { "dst" };
                    Some((
                        format!("-m set --match-set {set} {direction} "),
                        Some((set, elements.clone())),
                    ))
                }
            }
        };
        let (Some((source, source_set)), Some((destination, destination_set))) =
            (side(&from, true), side(&to, false))
        else {
            continue;
        };
        sets.extend(source_set);
        sets.extend(destination_set);
        let comment = format!("-m comment --comment \"pol {}\" ", rule.id);
        for protocol in iptables_protocols(input.policy, rule, v4) {
            for when in iptables_schedule(rule, input.utc_offset) {
                let matched =
                    format!("-A VPN_POLICY {source}{destination}{protocol}{when}{comment}");
                if rule.log {
                    lines.push_str(&format!(
                        "{matched}-j NFLOG --nflog-group {LOG_GROUP} --nflog-prefix \"pol {} {}\"\n",
                        rule.id,
                        rule.action.word()
                    ));
                }
                let target = match rule.action {
                    Action::Allow => allow,
                    Action::Deny => "DROP",
                };
                lines.push_str(&format!("{matched}-j {target}\n"));
            }
        }
    }
    lines.push_str("-A VPN_POLICY -m comment --comment \"pol end\" -j DROP\n");
    (lines, sets)
}

/// The `ipset -exist restore` script that loads `sets`, the policy's
/// hash:net sets, IPv4 or IPv6 by their names' last digit: each made where
/// missing, and its -next twin made, filled, swapped in and dropped, so the
/// rules only ever read whole sets.
pub fn ipset_script(sets: &IpsetSets) -> Result<String, String> {
    let mut script = String::new();
    for (name, elements) in sets {
        let family = match name.ends_with('4') {
            true => "inet",
            false => "inet6",
        };
        let kind = format!("hash:net family {family} maxelem {}", u32::MAX);
        script.push_str(&format!(
            "create {name} {kind}\ncreate {name}-next {kind}\nflush {name}-next\n"
        ));
        for element in elements {
            for part in Network::parse(element)?.ipset_parts() {
                script.push_str(&format!("add {name}-next {part}\n"));
            }
        }
        script.push_str(&format!("swap {name}-next {name}\ndestroy {name}-next\n"));
    }
    Ok(script)
}

/// The iptables protocol matches of `rule`'s service for one family: TCP
/// and UDP ports through multiport, at most fifteen to a rule, which is
/// what multiport takes.
fn iptables_protocols(policy: &Policy, rule: &Rule, v4: bool) -> Vec<String> {
    let Some(entries) = policy.entries(&rule.service) else {
        return vec![String::new()];
    };
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    let mut icmp = false;
    for entry in &entries {
        match entry {
            Entry::Tcp(ports) => tcp.push(ports.to_string().replace('-', ":")),
            Entry::Udp(ports) => udp.push(ports.to_string().replace('-', ":")),
            Entry::Icmp => icmp = true,
        }
    }
    let mut matches = Vec::new();
    for (protocol, ports) in [("tcp", &tcp), ("udp", &udp)] {
        for chunk in ports.chunks(15) {
            matches.push(format!(
                "-p {protocol} -m multiport --dports {} ",
                chunk.join(",")
            ));
        }
    }
    if icmp {
        matches.push(match v4 {
            true => "-p icmp ".to_owned(),
            false => "-p ipv6-icmp ".to_owned(),
        });
    }
    matches
}

/// The iptables time matches of `rule`, in UTC: one per window, or one
/// that matches at any time.
fn iptables_schedule(rule: &Rule, utc_offset: i32) -> Vec<String> {
    let Some(schedule) = &rule.schedule else {
        return vec![String::new()];
    };
    utc_windows(schedule, utc_offset)
        .iter()
        .map(|window| {
            let days: Vec<&str> = window.days.iter().map(|day| &day.name()[..3]).collect();
            let last = window.end - 1;
            format!(
                "-m time --timestart {:02}:{:02} --timestop {:02}:{:02}:59 --weekdays {} ",
                window.start / 60,
                window.start % 60,
                last / 60,
                last % 60,
                days.join(",")
            )
        })
        .collect()
}

/// The names of the counters in the firewall's table, from what
/// `nft list counters inet` prints.
pub fn counters_in(listing: &str) -> Vec<String> {
    let wanted = format!("inet {TABLE}");
    let mut in_table = false;
    let mut counters = Vec::new();
    for line in listing.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("table ") {
            in_table = rest.trim_end_matches('{').trim() == wanted;
        } else if in_table && let Some(rest) = line.strip_prefix("counter ") {
            counters.push(rest.trim_end_matches('{').trim().to_owned());
        }
    }
    counters
}

/// The packets each counter of the firewall's table counted, by name, from
/// what `nft list counters table inet vpn_gateway` prints.
pub fn counts_in(listing: &str) -> Result<BTreeMap<String, u64>, String> {
    let mut counts = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in listing.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("counter ") {
            current = Some(rest.trim_end_matches('{').trim().to_owned());
        } else if let (Some(name), Some(rest)) = (&current, line.strip_prefix("packets ")) {
            let packets = rest
                .split_whitespace()
                .next()
                .ok_or_else(|| format!("nft printed no packet count for the counter {name}"))?;
            let number = packets.parse::<u64>().map_err(|error| {
                format!("nft printed '{packets}' as the packets of the counter {name}: {error}")
            })?;
            counts.insert(name.clone(), number);
            current = None;
        }
    }
    Ok(counts)
}

/// The packets each policy rule matched, by counter name, from what
/// `iptables-legacy -L VPN_POLICY -v -x -n` prints: the rules of one policy
/// rule added up by their comment, the logging rules left out.
pub fn iptables_counts(listing: &str) -> Result<BTreeMap<String, u64>, String> {
    let mut counts = BTreeMap::new();
    for line in listing.lines() {
        let Some(start) = line.find("/* pol ") else {
            continue;
        };
        let words: Vec<&str> = line.split_whitespace().collect();
        let (Some(packets), Some(target)) = (words.first(), words.get(2)) else {
            return Err(format!("iptables printed a rule without counts: {line}"));
        };
        if *target == "NFLOG" {
            continue;
        }
        let rest = &line[start + 7..];
        let Some(end) = rest.find(" */") else {
            return Err(format!("iptables printed an unclosed comment: {line}"));
        };
        let key = match &rest[..end] {
            "end" => END_COUNTER.to_owned(),
            id => format!("pol_r{id}"),
        };
        let number = packets
            .parse::<u64>()
            .map_err(|error| format!("iptables printed '{packets}' as a packet count: {error}"))?;
        *counts.entry(key).or_insert(0) += number;
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{
        AddressGroup, Device, Minute, NetworkObject, Ports, Service, ServiceObject,
    };

    fn rule(id: u64, action: Action, from: Address, to: Address) -> Rule {
        Rule {
            id,
            action,
            from,
            to,
            service: Service::Any,
            enabled: true,
            log: false,
            schedule: None,
            remark: String::new(),
            kept: None,
            by: "alex".to_owned(),
            created: 1,
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn sample() -> (Policy, Sessions) {
        let policy = Policy {
            rules: vec![
                Rule {
                    service: Service::Named("web".to_owned()),
                    log: true,
                    ..rule(
                        4,
                        Action::Allow,
                        Address::Group("staff".to_owned()),
                        Address::Object("servers".to_owned()),
                    )
                },
                rule(
                    5,
                    Action::Deny,
                    Address::User("guest".to_owned()),
                    Address::Network(Network::parse("10.0.0.0/8").unwrap()),
                ),
                rule(6, Action::Deny, Address::Clients, Address::Clients),
                rule(7, Action::Allow, Address::Clients, Address::Anywhere),
            ],
            networks: vec![NetworkObject {
                name: "lab".to_owned(),
                networks: vec![
                    Network::parse("10.2.0.0/24").unwrap(),
                    Network::parse("fd00:2::/64").unwrap(),
                ],
                note: String::new(),
            }],
            devices: vec![Device {
                name: "nas".to_owned(),
                address: ip("10.0.0.5"),
                mac: None,
                note: String::new(),
            }],
            address_groups: vec![AddressGroup {
                name: "servers".to_owned(),
                members: vec![
                    Address::Object("lab".to_owned()),
                    Address::Object("nas".to_owned()),
                ],
                note: String::new(),
            }],
            services: vec![ServiceObject {
                name: "web".to_owned(),
                entries: vec![
                    Entry::Tcp(Ports::parse("443").unwrap()),
                    Entry::Tcp(Ports::parse("8000-8080").unwrap()),
                    Entry::Icmp,
                ],
                note: String::new(),
            }],
            ..Policy::default()
        };
        policy.check().unwrap();
        let sessions = Sessions {
            users: [(
                "guest".to_owned(),
                [ip("192.168.255.7")].into_iter().collect(),
            )]
            .into_iter()
            .collect(),
            groups: [(
                "staff".to_owned(),
                [ip("192.168.255.3"), ip("fd3e::3")].into_iter().collect(),
            )]
            .into_iter()
            .collect(),
        };
        (policy, sessions)
    }

    #[test]
    fn nft_commands_rebuild_the_policy_in_one_transaction_with_counters_that_outlive_it() {
        let (policy, sessions) = sample();
        let input = Input {
            policy: &policy,
            sessions: &sessions,
            checked: true,
            utc_offset: 0,
        };
        let commands = nft_commands(
            &input,
            &[
                "blocked4".to_owned(),
                "pol_9_s4".to_owned(),
                "pol_4_d4".to_owned(),
            ],
            &[
                "pol_r4".to_owned(),
                "pol_r9".to_owned(),
                "pol_end".to_owned(),
            ],
        );
        let expected = [
            "flush chain inet vpn_gateway firewall_policy",
            "delete set inet vpn_gateway pol_9_s4",
            "add set inet vpn_gateway pol_4_d4 { type ipv4_addr; flags interval; auto-merge; }",
            "flush set inet vpn_gateway pol_4_d4",
            "add element inet vpn_gateway pol_4_d4 { 10.0.0.5/32, 10.2.0.0/24 }",
            "add set inet vpn_gateway pol_4_d6 { type ipv6_addr; flags interval; auto-merge; }",
            "flush set inet vpn_gateway pol_4_d6",
            "add element inet vpn_gateway pol_4_d6 { fd00:2::/64 }",
            "add set inet vpn_gateway pol_4_s4 { type ipv4_addr; flags interval; auto-merge; }",
            "flush set inet vpn_gateway pol_4_s4",
            "add element inet vpn_gateway pol_4_s4 { 192.168.255.3/32 }",
            "add set inet vpn_gateway pol_4_s6 { type ipv6_addr; flags interval; auto-merge; }",
            "flush set inet vpn_gateway pol_4_s6",
            "add element inet vpn_gateway pol_4_s6 { fd3e::3/128 }",
            "add set inet vpn_gateway pol_5_d4 { type ipv4_addr; flags interval; auto-merge; }",
            "flush set inet vpn_gateway pol_5_d4",
            "add element inet vpn_gateway pol_5_d4 { 10.0.0.0/8 }",
            "add set inet vpn_gateway pol_5_s4 { type ipv4_addr; flags interval; auto-merge; }",
            "flush set inet vpn_gateway pol_5_s4",
            "add element inet vpn_gateway pol_5_s4 { 192.168.255.7/32 }",
            "add counter inet vpn_gateway pol_end",
            "add counter inet vpn_gateway pol_r4",
            "add counter inet vpn_gateway pol_r5",
            "add counter inet vpn_gateway pol_r6",
            "add counter inet vpn_gateway pol_r7",
            "add rule inet vpn_gateway firewall_policy ip saddr @pol_4_s4 ip daddr @pol_4_d4 tcp dport { 443, 8000-8080 } counter name \"pol_r4\" log group 7 prefix \"pol 4 allow\" accept",
            "add rule inet vpn_gateway firewall_policy ip saddr @pol_4_s4 ip daddr @pol_4_d4 meta l4proto icmp counter name \"pol_r4\" log group 7 prefix \"pol 4 allow\" accept",
            "add rule inet vpn_gateway firewall_policy ip6 saddr @pol_4_s6 ip6 daddr @pol_4_d6 tcp dport { 443, 8000-8080 } counter name \"pol_r4\" log group 7 prefix \"pol 4 allow\" accept",
            "add rule inet vpn_gateway firewall_policy ip6 saddr @pol_4_s6 ip6 daddr @pol_4_d6 meta l4proto ipv6-icmp counter name \"pol_r4\" log group 7 prefix \"pol 4 allow\" accept",
            "add rule inet vpn_gateway firewall_policy ip saddr @pol_5_s4 ip daddr @pol_5_d4 counter name \"pol_r5\" drop",
            "add rule inet vpn_gateway firewall_policy oifname \"vpns*\" counter name \"pol_r6\" drop",
            "add rule inet vpn_gateway firewall_policy counter name \"pol_r7\" accept",
            "add rule inet vpn_gateway firewall_policy counter name \"pol_end\" drop",
            "delete counter inet vpn_gateway pol_r9",
        ];
        assert_eq!(commands.lines().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn without_the_source_check_an_allow_rule_for_some_sources_opens_nothing() {
        let (policy, sessions) = sample();
        let input = Input {
            policy: &policy,
            sessions: &sessions,
            checked: false,
            utc_offset: 0,
        };
        let commands = nft_commands(&input, &[], &[]);
        assert!(!commands.contains("pol_4_s4"), "{commands}");
        assert!(commands.contains("@pol_5_s4"), "{commands}");
        assert!(
            commands.contains("counter name \"pol_r7\" accept"),
            "{commands}"
        );
        assert!(
            commands.contains("add counter inet vpn_gateway pol_r4"),
            "{commands}"
        );
    }

    #[test]
    fn a_turned_off_rule_and_an_end_with_no_address_of_a_family_add_nothing() {
        let (mut policy, sessions) = sample();
        policy.rules[2].enabled = false;
        let none = Sessions::default();
        let input = Input {
            policy: &policy,
            sessions: &none,
            checked: true,
            utc_offset: 0,
        };
        let commands = nft_commands(&input, &[], &[]);
        assert!(!commands.contains("pol_r6\" drop"), "{commands}");
        assert!(!commands.contains("@pol_4_s"), "{commands}");
        assert!(!commands.contains("@pol_5_s"), "{commands}");
        let with = Input {
            sessions: &sessions,
            ..input
        };
        assert!(!nft_commands(&with, &[], &[]).contains("pol_5_s6"));
    }

    #[test]
    fn schedules_move_to_utc_and_split_at_midnight() {
        let schedule = Schedule {
            days: [Day::Monday, Day::Tuesday].into_iter().collect(),
            start: Minute::parse("09:00").unwrap(),
            end: Minute::parse("17:00").unwrap(),
        };
        assert_eq!(
            utc_windows(&schedule, -300),
            [Window {
                days: [Day::Monday, Day::Tuesday].into_iter().collect(),
                start: 840,
                end: 1320,
            }]
        );
        let windows = utc_windows(&schedule, 600);
        assert_eq!(
            windows,
            [
                Window {
                    days: [Day::Monday, Day::Tuesday].into_iter().collect(),
                    start: 0,
                    end: 420,
                },
                Window {
                    days: [Day::Monday, Day::Sunday].into_iter().collect(),
                    start: 1380,
                    end: 1440,
                },
            ]
        );
        assert_eq!(
            window_match(&windows[1]),
            "meta day { \"Monday\", \"Sunday\" } meta hour \"23:00\"-\"23:59:59\" "
        );
        let overnight = Schedule {
            days: [Day::Sunday].into_iter().collect(),
            start: Minute::parse("22:00").unwrap(),
            end: Minute::parse("06:00").unwrap(),
        };
        assert_eq!(
            utc_windows(&overnight, 0),
            [
                Window {
                    days: [Day::Monday].into_iter().collect(),
                    start: 0,
                    end: 360,
                },
                Window {
                    days: [Day::Sunday].into_iter().collect(),
                    start: 1320,
                    end: 1440,
                },
            ]
        );
    }

    #[test]
    fn a_scheduled_rule_gets_one_nft_rule_per_window() {
        let policy = Policy {
            rules: vec![Rule {
                schedule: Some(Schedule {
                    days: [Day::Friday].into_iter().collect(),
                    start: Minute::parse("22:00").unwrap(),
                    end: Minute::parse("02:00").unwrap(),
                }),
                ..rule(1, Action::Allow, Address::Clients, Address::Anywhere)
            }],
            ..Policy::default()
        };
        let sessions = Sessions::default();
        let input = Input {
            policy: &policy,
            sessions: &sessions,
            checked: true,
            utc_offset: 0,
        };
        let rules: Vec<String> = nft_commands(&input, &[], &[])
            .lines()
            .filter(|line| line.contains("pol_r1\" accept"))
            .map(str::to_owned)
            .collect();
        assert_eq!(
            rules,
            [
                "add rule inet vpn_gateway firewall_policy meta day { \"Saturday\" } meta hour \"00:00\"-\"01:59:59\" counter name \"pol_r1\" accept",
                "add rule inet vpn_gateway firewall_policy meta day { \"Friday\" } meta hour \"22:00\"-\"23:59:59\" counter name \"pol_r1\" accept",
            ]
        );
    }

    #[test]
    fn on_a_plain_host_an_allow_rule_hands_the_packet_back_to_the_hosts_rules() {
        let (policy, sessions) = sample();
        let input = Input {
            policy: &policy,
            sessions: &sessions,
            checked: true,
            utc_offset: 0,
        };
        let (image, _) = iptables_rules(&input, true, "ACCEPT");
        let (host, _) = iptables_rules(&input, true, "RETURN");
        assert_eq!(host, image.replace("-j ACCEPT", "-j RETURN"));
        assert!(host.contains("\"pol 7\" -j RETURN\n"), "{host}");
        assert!(host.ends_with("\"pol end\" -j DROP\n"), "{host}");
        assert!(!host.contains("ACCEPT"), "{host}");
    }

    #[test]
    fn iptables_matches_each_end_s_ipset_set_and_comments_every_rule() {
        let (policy, sessions) = sample();
        let input = Input {
            policy: &policy,
            sessions: &sessions,
            checked: true,
            utc_offset: 0,
        };
        let (lines, sets) = iptables_input(&input, true);
        let staff_to_servers = "-m set --match-set pol_4_s4 src -m set --match-set pol_4_d4 dst";
        assert_eq!(
            lines,
            format!(
                "-A VPN_POLICY {staff_to_servers} -p tcp -m multiport --dports 443,8000:8080 -m comment --comment \"pol 4\" -j NFLOG --nflog-group 7 --nflog-prefix \"pol 4 allow\"\n\
                 -A VPN_POLICY {staff_to_servers} -p tcp -m multiport --dports 443,8000:8080 -m comment --comment \"pol 4\" -j ACCEPT\n\
                 -A VPN_POLICY {staff_to_servers} -p icmp -m comment --comment \"pol 4\" -j NFLOG --nflog-group 7 --nflog-prefix \"pol 4 allow\"\n\
                 -A VPN_POLICY {staff_to_servers} -p icmp -m comment --comment \"pol 4\" -j ACCEPT\n\
                 -A VPN_POLICY -m set --match-set pol_5_s4 src -m set --match-set pol_5_d4 dst -m comment --comment \"pol 5\" -j DROP\n\
                 -A VPN_POLICY -o vpns+ -m comment --comment \"pol 6\" -j DROP\n\
                 -A VPN_POLICY -m comment --comment \"pol 7\" -j ACCEPT\n\
                 -A VPN_POLICY -m comment --comment \"pol end\" -j DROP\n"
            )
        );
        assert_eq!(sets["pol_4_s4"], ["192.168.255.3/32"]);
        assert_eq!(sets["pol_4_d4"], ["10.0.0.5/32", "10.2.0.0/24"]);
        assert_eq!(sets["pol_5_s4"], ["192.168.255.7/32"]);
        assert_eq!(sets.len(), 4);
        let (v6, v6_sets) = iptables_input(&input, false);
        assert!(
            v6.contains(
                "-m set --match-set pol_4_s6 src -m set --match-set pol_4_d6 dst -p ipv6-icmp"
            ),
            "{v6}"
        );
        assert!(!v6.contains("pol 5\""), "{v6}");
        assert!(!v6_sets.contains_key("pol_5_s6"), "{v6_sets:?}");
        let script = ipset_script(&v6_sets).unwrap();
        assert!(
            script.starts_with(
                "create pol_4_d6 hash:net family inet6 maxelem 4294967295\n\
                 create pol_4_d6-next hash:net family inet6 maxelem 4294967295\n\
                 flush pol_4_d6-next\n\
                 add pol_4_d6-next fd00:2::/64\n\
                 swap pol_4_d6-next pol_4_d6\n\
                 destroy pol_4_d6-next\n"
            ),
            "{script}"
        );
        assert!(
            script.contains("add pol_4_s6-next fd3e::3/128\n"),
            "{script}"
        );
    }

    #[test]
    fn counts_are_read_from_nft_and_iptables_listings() {
        let nft = "table inet vpn_gateway {\n\tcounter pol_r4 {\n\t\tpackets 12 bytes 3400\n\t}\n\tcounter pol_end {\n\t\tpackets 3 bytes 180\n\t}\n}\n";
        assert_eq!(counters_in(nft), ["pol_r4", "pol_end"]);
        assert_eq!(
            counts_in(nft).unwrap(),
            [("pol_end".to_owned(), 3), ("pol_r4".to_owned(), 12)]
                .into_iter()
                .collect()
        );
        assert!(
            counts_in("counter pol_r1 {\n packets many bytes 1\n}\n")
                .unwrap_err()
                .contains("'many'")
        );
        let iptables = "Chain VPN_POLICY (1 references)\n    pkts      bytes target     prot opt in     out     source               destination\n       5      300 NFLOG      tcp  --  *      *       192.168.255.3        10.0.0.5             multiport dports 443 /* pol 4 */ nflog-prefix  \"pol 4 allow\" nflog-group 7\n       5      300 ACCEPT     tcp  --  *      *       192.168.255.3        10.0.0.5             multiport dports 443 /* pol 4 */\n       2      120 ACCEPT     icmp --  *      *       192.168.255.3        10.0.0.5             /* pol 4 */\n       9      540 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0            /* pol end */\n";
        assert_eq!(
            iptables_counts(iptables).unwrap(),
            [("pol_end".to_owned(), 9), ("pol_r4".to_owned(), 7)]
                .into_iter()
                .collect()
        );
    }
}
