//! The firewall policy as the container firewall enforces it: the `policy`
//! chain, the `pol_` sets and the `pol_` counters of the nftables table
//! firewall.sh loads, or with legacy iptables its VPN_POLICY chains. The
//! panel rebuilds them in one transaction at start, at every connect and
//! disconnect, and when an admin applies a policy.
//!
//! Each end of a rule that names addresses becomes a set of its own, filled
//! with the networks it contains and the VPN addresses of the users and groups
//! it names, so a rule stays as it is while sessions come and go. An end that
//! names domain names gets a second set, a `dom_` one, for the addresses of
//! those names, which a rebuild makes and leaves as it is: `domain_watch`
//! fills it. Each rule counts its matches in a named counter, which outlives
//! the rebuilds, so a rule's count starts over only when the rule goes or the
//! firewall starts.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::conntrack::{Connection, ICMP, ICMPV6, TCP, UDP};
use crate::domains::{self, Followed, Table};
use crate::firewall::TABLE;
use crate::net::{Network, any_contains};
use crate::policy::{Action, Address, Day, Entry, Members, Policy, Ports, Rule, Schedule};
use crate::quota::When;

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
    /// The server's date, after whose day a rule is no longer in force, and
    /// its time zone's offset, which the rules' hours are moved to UTC by.
    pub time: &'a ServerTime,
}

/// The name of the counter of the rule `id`.
pub fn counter_name(id: u64) -> String {
    format!("pol_r{id}")
}

/// The counter of the deny that ends the list.
pub const END_COUNTER: &str = "pol_end";

/// The offset east of UTC, in minutes, that `zone` has at `now`, in Unix
/// seconds.
fn utc_offset(zone: &tz::TimeZone, now: u64) -> Result<i32, String> {
    let seconds = i64::try_from(now).map_err(|error| format!("{now} is too far on: {error}"))?;
    let offset = zone
        .find_local_time_type(seconds)
        .map_err(|error| format!("the time zone has no offset for {now}: {error}"))?
        .ut_offset();
    Ok(offset / 60)
}

/// A moment as the firewall reads schedules: the day of the week and the
/// minutes since midnight, in UTC, and the server's time zone's offset east
/// of UTC, in minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    pub day: Day,
    pub minute: u16,
    pub offset: i32,
}

impl Moment {
    /// Unix seconds `now` on a server in `zone`: 1 January 1970 was a
    /// Thursday.
    pub fn at(zone: &tz::TimeZone, now: u64) -> Result<Moment, String> {
        let days = now / 86_400;
        Ok(Moment {
            day: Day::ALL[((days + 3) % 7) as usize],
            minute: ((now % 86_400) / 60) as u16,
            offset: utc_offset(zone, now)?,
        })
    }

    /// Whether `schedule` covers it.
    pub fn within(self, schedule: &Schedule) -> bool {
        utc_windows(schedule, self.offset).iter().any(|window| {
            window.days.contains(&self.day)
                && window.start <= self.minute
                && self.minute < window.end
        })
    }

    /// The day and time in the server's time zone, such as "Monday 09:30".
    pub fn local(self) -> String {
        let minutes = self.day as i32 * 1440 + i32::from(self.minute) + self.offset;
        let into_week = minutes.rem_euclid(WEEK);
        let into_day = into_week % 1440;
        format!(
            "{} {:02}:{:02}",
            Day::ALL[(into_week / 1440) as usize].name(),
            into_day / 60,
            into_day % 60
        )
    }
}

/// A moment on the server's clock, as the firewall's rules and the portal's
/// apps read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerTime {
    /// The date in the server's time zone, written YYYY-MM-DD.
    pub today: String,
    pub moment: Moment,
}

impl ServerTime {
    /// Unix seconds `now` on a server in `zone`.
    pub fn at(zone: &tz::TimeZone, now: u64) -> Result<ServerTime, String> {
        Ok(ServerTime {
            today: When::at(zone, now)?.date(),
            moment: Moment::at(zone, now)?,
        })
    }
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

/// The set of the domain names at one end of the rule `id`, without the
/// digit of its family.
fn names_end(id: u64, source: bool) -> String {
    format!("dom_{id}_{}", if source { 's' } else { 'd' })
}

/// Whether the policy made the set `name`: one of networks and sessions, or
/// one of domain names' addresses.
pub fn is_policy_set(name: &str) -> bool {
    name.starts_with("pol_") || name.starts_with("dom_")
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
    Addresses {
        v4: Vec<Network>,
        v6: Vec<Network>,
        /// Whether domain names are among them, whose addresses are in sets
        /// of their own.
        named: bool,
    },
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
        Side::Addresses {
            v4,
            v6,
            named: !members.domains.is_empty(),
        }
    }

    /// [`Side::of`] with every address that `known` still has for the domain
    /// names among them.
    fn opened(input: &Input, address: &Address, known: &Table) -> Side {
        match Side::of(input.policy, input.sessions, address) {
            Side::Addresses {
                mut v4,
                mut v6,
                named: true,
            } => {
                let (four, six): (Vec<Network>, Vec<Network>) = known
                    .ever(&input.policy.members(address).domains)
                    .into_iter()
                    .map(Network::host)
                    .partition(Network::is_ipv4);
                v4.extend(four);
                v6.extend(six);
                Side::Addresses {
                    v4,
                    v6,
                    named: true,
                }
            }
            other => other,
        }
    }
}

/// The domain names the rules of `input` name, for the firewall's sets of
/// their addresses, and `servers` as the DNS servers whose replies count.
pub fn followed(input: &Input, servers: BTreeSet<IpAddr>) -> Followed {
    let mut followed = Followed {
        servers,
        ..Followed::default()
    };
    for rule in &input.policy.rules {
        for (address, source) in [(&rule.from, true), (&rule.to, false)] {
            let domains = input.policy.members(address).domains;
            if domains.is_empty() || !enforceable(rule, input.checked) {
                continue;
            }
            if rule.last_day.is_some() {
                followed.dated.extend(domains.iter().cloned());
            }
            if enforced(rule, input) {
                followed.ends.insert(names_end(rule.id, source), domains);
            }
        }
    }
    followed
}

/// The networks and session addresses `members` contains, IPv4 and IPv6, each
/// once, sorted.
fn addresses(members: &Members, sessions: &Sessions) -> (Vec<Network>, Vec<Network>) {
    let users = members
        .users
        .iter()
        .filter_map(|user| sessions.users.get(user));
    let groups = members
        .groups
        .iter()
        .filter_map(|group| sessions.groups.get(group));
    let hosts = users
        .chain(groups)
        .flatten()
        .map(|address| Network::host(*address));
    let networks: BTreeSet<Network> = members.networks.iter().copied().chain(hosts).collect();
    networks.into_iter().partition(Network::is_ipv4)
}

/// `networks` as nft takes a set's elements.
fn elements(networks: &[Network]) -> String {
    let texts: Vec<String> = networks.iter().map(ToString::to_string).collect();
    texts.join(", ")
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

/// Whether the firewall can enforce `rule`: it is on, and, as an allow rule
/// that lets only some sources through, relies on the source check.
fn enforceable(rule: &Rule, checked: bool) -> bool {
    rule.enabled
        && (checked
            || rule.action == Action::Deny
            || matches!(rule.from, Address::Anywhere | Address::Clients))
}

/// Whether the firewall enforces `rule` for `input`: it can, and the rule's
/// last day has not passed.
fn enforced(rule: &Rule, input: &Input) -> bool {
    enforceable(rule, input.checked) && !rule.ended(&input.time.today)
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
/// deleted and the others made and filled, but for those of domain names'
/// addresses, which are made where they are missing, a counter for each
/// rule, the rules added in order and the deny that ends the list, then the
/// counters of rules that are gone deleted. `sets` and `counters` name the
/// sets and counters the firewall's table has now.
pub fn nft_commands(input: &Input, sets: &[String], counters: &[String]) -> String {
    let table = format!("inet {TABLE}");
    let mut commands = format!("flush chain {table} {CHAIN}\n");
    let mut wanted_sets: BTreeMap<String, String> = BTreeMap::new();
    let mut names_sets: BTreeSet<String> = BTreeSet::new();
    let mut rules = String::new();
    let mut wanted_counters = BTreeSet::new();
    for rule in &input.policy.rules {
        wanted_counters.insert(counter_name(rule.id));
        if !enforced(rule, input) {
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
            // The matches of one end, one for each set it reads; none when it
            // has no address of the family.
            let mut side = |end: &Side, source: bool| -> Vec<String> {
                match (end, family) {
                    (Side::Any, _) => vec![String::new()],
                    (Side::Tunnel, _) => vec![match source {
                        true => String::new(),
                        false => "oifname \"vpns*\" ".to_owned(),
                    }],
                    (Side::Addresses { v4, v6, named }, Some(v4_family)) => {
                        let networks = if v4_family { v4 } else { v6 };
                        let mut read = Vec::new();
                        if !networks.is_empty() {
                            let set = set_name(rule.id, source, v4_family);
                            wanted_sets.insert(set.clone(), elements(networks));
                            read.push(set);
                        }
                        if *named {
                            let set = domains::set_of(&names_end(rule.id, source), v4_family);
                            names_sets.insert(set.clone());
                            read.push(set);
                        }
                        let ip = if v4_family { "ip" } else { "ip6" };
                        let field = if source { "saddr" } else { "daddr" };
                        read.iter()
                            .map(|set| format!("{ip} {field} @{set} "))
                            .collect()
                    }
                    (Side::Addresses { .. }, None) => Vec::new(),
                }
            };
            let sources = side(&from, true);
            let destinations = side(&to, false);
            for source in &sources {
                for destination in &destinations {
                    for protocol in protocol_matches(input.policy, rule, family) {
                        for when in schedule_matches(rule, input.time.moment.offset) {
                            rules.push_str(&format!(
                                "add rule {table} {CHAIN} {source}{destination}{protocol}{when}{}\n",
                                verdict(rule)
                            ));
                        }
                    }
                }
            }
        }
    }
    for set in sets {
        if is_policy_set(set) && !wanted_sets.contains_key(set) && !names_sets.contains(set) {
            commands.push_str(&format!("delete set {table} {set}\n"));
        }
    }
    for set in &names_sets {
        commands.push_str(&domains::nft_set(set));
    }
    for (set, elements) in &wanted_sets {
        let kind = match set.ends_with('4') {
            true => "ipv4_addr",
            false => "ipv6_addr",
        };
        commands.push_str(&format!(
            "add set {table} {set} {{ type {kind}; flags interval; auto-merge; }}\n\
             flush set {table} {set}\nadd element {table} {set} {{ {elements} }}\n"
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

/// The ipset sets the policy's rules read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpsetSets {
    /// Those of networks and sessions, by name, each with what it contains.
    pub networks: BTreeMap<String, Vec<Network>>,
    /// Those of domain names' addresses, which `domain_watch` fills.
    pub names: BTreeSet<String>,
}

impl IpsetSets {
    pub fn is_empty(&self) -> bool {
        self.networks.is_empty() && self.names.is_empty()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.networks.contains_key(name) || self.names.contains(name)
    }

    pub fn extend(&mut self, other: IpsetSets) {
        self.networks.extend(other.networks);
        self.names.extend(other.names);
    }
}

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
/// in the image, and on a plain host RETURN, which passes the packet on to
/// the admin's own FORWARD rules rather than accepting it past them.
fn iptables_rules(input: &Input, v4: bool, allow: &str) -> (String, IpsetSets) {
    let mut lines = String::new();
    let mut sets = IpsetSets::default();
    for rule in &input.policy.rules {
        if !enforced(rule, input) {
            continue;
        }
        let from = Side::of(input.policy, input.sessions, &rule.from);
        let to = Side::of(input.policy, input.sessions, &rule.to);
        // The matches of one end, one for each set it reads; none when it has
        // no address of the family.
        let side = |end: &Side, source: bool, sets: &mut IpsetSets| -> Vec<String> {
            match end {
                Side::Any => vec![String::new()],
                Side::Tunnel => vec![match source {
                    true => String::new(),
                    false => "-o vpns+ ".to_owned(),
                }],
                Side::Addresses {
                    v4: four,
                    v6: six,
                    named,
                } => {
                    let networks = if v4 { four } else { six };
                    let mut read = Vec::new();
                    if !networks.is_empty() {
                        let set = set_name(rule.id, source, v4);
                        sets.networks.insert(set.clone(), networks.clone());
                        read.push(set);
                    }
                    if *named {
                        let set = domains::set_of(&names_end(rule.id, source), v4);
                        sets.names.insert(set.clone());
                        read.push(set);
                    }
                    let direction = if source { "src" } else { "dst" };
                    read.iter()
                        .map(|set| format!("-m set --match-set {set} {direction} "))
                        .collect()
                }
            }
        };
        let mut read = IpsetSets::default();
        let sources = side(&from, true, &mut read);
        let destinations = side(&to, false, &mut read);
        if sources.is_empty() || destinations.is_empty() {
            continue;
        }
        sets.extend(read);
        let comment = format!("-m comment --comment \"pol {}\" ", rule.id);
        for (source, destination) in sources
            .iter()
            .flat_map(|source| destinations.iter().map(move |end| (source, end)))
        {
            for protocol in iptables_protocols(input.policy, rule, v4) {
                for when in iptables_schedule(rule, input.time.moment.offset) {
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
    }
    lines.push_str("-A VPN_POLICY -m comment --comment \"pol end\" -j DROP\n");
    (lines, sets)
}

/// The `ipset -exist restore` script that loads `sets`, IPv4 or IPv6 by
/// their names' last digit. A set of networks is made where missing, and its
/// -next twin made, filled, swapped in and dropped, so the rules only ever
/// read whole sets; one of domain names' addresses is only made.
pub fn ipset_script(sets: &IpsetSets) -> String {
    let mut script = String::new();
    for name in &sets.names {
        script.push_str(&domains::ipset_set(name));
    }
    for (name, networks) in &sets.networks {
        let family = match name.ends_with('4') {
            true => "inet",
            false => "inet6",
        };
        let kind = format!("hash:net family {family} maxelem {}", u32::MAX);
        script.push_str(&format!(
            "create {name} {kind}\ncreate {name}-next {kind}\nflush {name}-next\n"
        ));
        for part in networks.iter().flat_map(Network::ipset_parts) {
            script.push_str(&format!("add {name}-next {part}\n"));
        }
        script.push_str(&format!("swap {name}-next {name}\ndestroy {name}-next\n"));
    }
    script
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

/// The policy's rules as they judge the connections that are open, to find
/// those that a rule let through whose last day has passed.
pub struct EndedRules {
    rules: Vec<OpenRule>,
    /// The sessions' VPN addresses and the networks behind them: the rules
    /// judge the connections these open.
    inside: Vec<Network>,
    /// The server's own addresses: the rules judge no connection to them.
    own: Vec<IpAddr>,
}

/// A rule as it judges an open connection.
struct OpenRule {
    id: u64,
    action: Action,
    /// Whether its last day has passed.
    ended: bool,
    /// Whether it is in force on some days and at some hours only.
    scheduled: bool,
    from: Side,
    to: Side,
    /// The protocols and ports it covers; none when it covers every one.
    entries: Option<BTreeSet<Entry>>,
}

impl EndedRules {
    /// The rules of `input` for the connections `inside` opens to addresses
    /// other than `own`, a domain name's addresses being all that `known`
    /// has for it; none while there is no allow rule whose last day has
    /// passed.
    pub fn of(
        input: &Input,
        inside: Vec<Network>,
        own: Vec<IpAddr>,
        known: &Table,
    ) -> Option<EndedRules> {
        let rules: Vec<OpenRule> = input
            .policy
            .rules
            .iter()
            .filter(|rule| enforceable(rule, input.checked))
            .map(|rule| OpenRule {
                id: rule.id,
                action: rule.action,
                ended: rule.ended(&input.time.today),
                scheduled: rule.schedule.is_some(),
                from: Side::opened(input, &rule.from, known),
                to: Side::opened(input, &rule.to, known),
                entries: input.policy.entries(&rule.service),
            })
            .collect();
        rules
            .iter()
            .any(|rule| rule.ended && rule.action == Action::Allow)
            .then_some(EndedRules { rules, inside, own })
    }

    /// The allow rule past its last day that let `connection` through; none
    /// when a rule in force lets it through too, at whatever hour, or no
    /// such rule did. A deny rule in force at every hour keeps the rules
    /// after it from letting it through.
    pub fn over(&self, connection: &Connection) -> Option<u64> {
        if !any_contains(&self.inside, connection.from) || self.own.contains(&connection.to) {
            return None;
        }
        let mut over = None;
        for rule in &self.rules {
            if !self.matches(rule, connection) {
                continue;
            }
            match (rule.ended, rule.action) {
                (true, Action::Allow) => over = over.or(Some(rule.id)),
                (false, Action::Allow) => return None,
                (false, Action::Deny) if !rule.scheduled => break,
                (_, Action::Deny) => {}
            }
        }
        over
    }

    /// Whether `connection` is one `rule` covers, at whatever hour.
    fn matches(&self, rule: &OpenRule, connection: &Connection) -> bool {
        let at = |side: &Side, address: IpAddr| match side {
            Side::Any => true,
            Side::Tunnel => any_contains(&self.inside, address),
            Side::Addresses { v4, v6, .. } => {
                any_contains(v4, address) || any_contains(v6, address)
            }
        };
        let to_ports = |protocol: u8, ports: &Ports| {
            connection.protocol == protocol
                && connection
                    .port
                    .is_some_and(|port| (ports.first..=ports.last).contains(&port))
        };
        let covers = |entry: &Entry| match entry {
            Entry::Tcp(ports) => to_ports(TCP, ports),
            Entry::Udp(ports) => to_ports(UDP, ports),
            Entry::Icmp => matches!(connection.protocol, ICMP | ICMPV6),
        };
        at(&rule.from, connection.from)
            && at(&rule.to, connection.to)
            && rule
                .entries
                .as_ref()
                .is_none_or(|entries| entries.iter().any(covers))
    }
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
            last_day: None,
            remark: String::new(),
            kept: None,
            by: "alex".to_owned(),
            created: 1,
        }
    }

    /// `rule` with a last day the day before `morning`.
    fn ended(rule: Rule) -> Rule {
        Rule {
            last_day: Some("2026-12-23".to_owned()),
            ..rule
        }
    }

    /// A morning on a server in UTC.
    fn morning() -> ServerTime {
        ServerTime {
            today: "2026-12-24".to_owned(),
            moment: Moment {
                day: Day::Thursday,
                minute: 600,
                offset: 0,
            },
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
                domains: Vec::new(),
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
            time: &morning(),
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
            time: &morning(),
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
            time: &morning(),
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
    fn a_rule_past_its_last_day_leaves_the_firewall_and_keeps_its_counter() {
        let (mut policy, sessions) = sample();
        policy.rules[0] = ended(policy.rules[0].clone());
        policy.rules[1].last_day = Some(morning().today);
        let input = Input {
            policy: &policy,
            sessions: &sessions,
            checked: true,
            time: &morning(),
        };
        let commands = nft_commands(&input, &[], &[]);
        assert!(!commands.contains("pol_4_"), "{commands}");
        assert!(commands.contains("@pol_5_s4"), "{commands}");
        assert!(
            commands.contains("add counter inet vpn_gateway pol_r4\n"),
            "{commands}"
        );
        let (lines, sets) = iptables_input(&input, true);
        assert!(!lines.contains("\"pol 4\""), "{lines}");
        assert!(lines.contains("\"pol 5\""), "{lines}");
        assert!(!sets.contains("pol_4_s4"), "{sets:?}");
    }

    fn domain(text: &str) -> Address {
        Address::Domain(crate::domains::Domain::parse(text).unwrap())
    }

    /// A policy whose rule 3 lets the group staff connect to a network and
    /// two domains by HTTPS, and whose rule 4 keeps every client from a
    /// domain.
    fn with_domains() -> Policy {
        let policy = Policy {
            rules: vec![
                Rule {
                    service: Service::Entries(vec![Entry::Tcp(Ports::parse("443").unwrap())]),
                    ..rule(
                        3,
                        Action::Allow,
                        Address::Group("staff".to_owned()),
                        Address::Object("office".to_owned()),
                    )
                },
                rule(4, Action::Deny, Address::Clients, domain("*.example.org")),
            ],
            networks: vec![NetworkObject {
                name: "office".to_owned(),
                networks: vec![Network::parse("10.2.0.0/24").unwrap()],
                domains: ["files.example.com", "*.example.net"]
                    .map(|text| crate::domains::Domain::parse(text).unwrap())
                    .to_vec(),
                note: String::new(),
            }],
            ..Policy::default()
        };
        policy.check().unwrap();
        policy
    }

    #[test]
    fn domain_names_get_sets_of_their_own_that_a_rebuild_leaves_as_they_are() {
        let policy = with_domains();
        let (_, sessions) = sample();
        let input = Input {
            policy: &policy,
            sessions: &sessions,
            checked: true,
            time: &morning(),
        };
        let has = ["dom_3_d4", "dom_9_d4", "pol_3_d4"].map(str::to_owned);
        let commands = nft_commands(&input, &has, &[]);
        for line in [
            "delete set inet vpn_gateway dom_9_d4",
            "add set inet vpn_gateway dom_3_d4 { type ipv4_addr; }",
            "add set inet vpn_gateway dom_3_d6 { type ipv6_addr; }",
            "add set inet vpn_gateway dom_4_d4 { type ipv4_addr; }",
            "add rule inet vpn_gateway firewall_policy ip saddr @pol_3_s4 ip daddr @pol_3_d4 tcp dport { 443 } counter name \"pol_r3\" accept",
            "add rule inet vpn_gateway firewall_policy ip saddr @pol_3_s4 ip daddr @dom_3_d4 tcp dport { 443 } counter name \"pol_r3\" accept",
            "add rule inet vpn_gateway firewall_policy ip6 saddr @pol_3_s6 ip6 daddr @dom_3_d6 tcp dport { 443 } counter name \"pol_r3\" accept",
            "add rule inet vpn_gateway firewall_policy ip daddr @dom_4_d4 counter name \"pol_r4\" drop",
            "add rule inet vpn_gateway firewall_policy ip6 daddr @dom_4_d6 counter name \"pol_r4\" drop",
        ] {
            assert!(
                commands.lines().any(|command| command == line),
                "{line}\n{commands}"
            );
        }
        for absent in ["flush set inet vpn_gateway dom_", "vpn_gateway dom_3_d4 {}"] {
            assert!(!commands.contains(absent), "{commands}");
        }
        assert!(!commands.contains("delete set inet vpn_gateway dom_3"));
        let (lines, sets) = iptables_input(&input, true);
        let staff = "-A VPN_POLICY -m set --match-set pol_3_s4 src -m set --match-set";
        for set in ["pol_3_d4", "dom_3_d4"] {
            let line = format!(
                "{staff} {set} dst -p tcp -m multiport --dports 443 -m comment --comment \"pol 3\" -j ACCEPT\n"
            );
            assert!(lines.contains(&line), "{line}\n{lines}");
        }
        assert!(
            lines.contains("-A VPN_POLICY -m set --match-set dom_4_d4 dst -m comment"),
            "{lines}"
        );
        assert_eq!(
            sets.names,
            ["dom_3_d4", "dom_4_d4"].map(str::to_owned).into()
        );
        assert!(sets.contains("dom_3_d4") && sets.contains("pol_3_d4") && !sets.is_empty());
        let script = ipset_script(&sets);
        assert!(
            script.starts_with(
                "create dom_3_d4 hash:ip family inet maxelem 4294967295\n\
                 create dom_4_d4 hash:ip family inet maxelem 4294967295\n\
                 create pol_3_d4 hash:net family inet maxelem 4294967295\n"
            ),
            "{script}"
        );
        assert!(!script.contains("dom_3_d4-next"), "{script}");
    }

    #[test]
    fn the_domains_of_the_rules_in_force_are_followed() {
        let mut policy = with_domains();
        let (_, sessions) = sample();
        let servers: BTreeSet<IpAddr> = [ip("10.0.0.53")].into();
        let of = |policy: &Policy, checked: bool| {
            let input = Input {
                policy,
                sessions: &sessions,
                checked,
                time: &morning(),
            };
            followed(&input, servers.clone())
        };
        let all = of(&policy, true);
        assert_eq!(all.servers, servers);
        assert_eq!(all.ends.keys().collect::<Vec<_>>(), ["dom_3_d", "dom_4_d"]);
        assert_eq!(all.ends["dom_3_d"].len(), 2);
        assert!(all.dated.is_empty());
        assert_eq!(all.exact(), ["files.example.com".to_owned()].into());
        let unchecked = of(&policy, false);
        assert_eq!(unchecked.ends.keys().collect::<Vec<_>>(), ["dom_4_d"]);
        policy.rules[0] = ended(policy.rules[0].clone());
        policy.rules[1].enabled = false;
        let past = of(&policy, true);
        assert!(past.ends.is_empty());
        assert_eq!(past.dated.len(), 2);
    }

    #[test]
    fn a_rule_to_a_domain_past_its_last_day_ends_the_connections_to_every_address_it_had() {
        let (_, sessions) = sample();
        let mut policy = with_domains();
        policy.rules[0] = ended(policy.rules[0].clone());
        let input = Input {
            policy: &policy,
            sessions: &sessions,
            checked: true,
            time: &morning(),
        };
        let mut known = Table::default();
        for (name, address) in [
            ("files.example.com", "203.0.113.5"),
            ("other.example.com", "203.0.113.6"),
        ] {
            known.note(
                &crate::domains::tests::domain(name),
                ip(address),
                crate::domains::tests::given(name, 10, 20),
            );
        }
        let inside = vec![Network::parse("192.168.255.0/24").unwrap()];
        let rules = EndedRules::of(&input, inside, Vec::new(), &known).unwrap();
        for (to, port, over) in [
            ("203.0.113.5", 443, Some(3)),
            ("10.2.0.9", 443, Some(3)),
            ("203.0.113.5", 80, None),
            ("203.0.113.6", 443, None),
        ] {
            let connection = Connection {
                from: ip("192.168.255.3"),
                to: ip(to),
                protocol: TCP,
                port: Some(port),
            };
            assert_eq!(rules.over(&connection), over, "{to} {port}");
        }
    }

    /// The rule that ends `connection` with `rules` as the policy's, beside
    /// the objects and sessions of `sample`; none when no rule could end
    /// any. The VPN is 192.168.255.0/24 and fd3e::/64, and the server has
    /// 10.2.0.1 in the lab's network.
    fn over(rules: Vec<Rule>, connection: &Connection) -> Option<Option<u64>> {
        let (sample, sessions) = sample();
        let policy = Policy { rules, ..sample };
        let input = Input {
            policy: &policy,
            sessions: &sessions,
            checked: true,
            time: &morning(),
        };
        let inside = ["192.168.255.0/24", "fd3e::/64"].map(|text| Network::parse(text).unwrap());
        EndedRules::of(
            &input,
            inside.to_vec(),
            vec![ip("10.2.0.1")],
            &Table::default(),
        )
        .map(|rules| rules.over(connection))
    }

    #[test]
    fn a_connection_ends_when_only_rules_past_their_last_day_let_it_through() {
        let allow = |id| {
            rule(
                id,
                Action::Allow,
                Address::Group("staff".to_owned()),
                Address::Object("servers".to_owned()),
            )
        };
        let deny = |id| rule(id, Action::Deny, Address::Clients, Address::Anywhere);
        let at_night = |rule: Rule| Rule {
            schedule: Some(Schedule {
                days: Day::ALL.into_iter().collect(),
                start: Minute::parse("22:00").unwrap(),
                end: Minute::parse("06:00").unwrap(),
            }),
            ..rule
        };
        let off = |rule: Rule| Rule {
            enabled: false,
            ..rule
        };
        let connection = Connection {
            from: ip("192.168.255.3"),
            to: ip("10.0.0.5"),
            protocol: TCP,
            port: Some(443),
        };
        for (rules, expected) in [
            (vec![allow(1)], None),
            (vec![ended(deny(1))], None),
            (vec![off(ended(allow(1)))], None),
            (vec![ended(allow(1))], Some(Some(1))),
            (vec![ended(at_night(allow(1)))], Some(Some(1))),
            (vec![ended(allow(1)), ended(allow(2))], Some(Some(1))),
            (vec![ended(allow(1)), allow(2)], Some(None)),
            (vec![ended(allow(1)), at_night(allow(2))], Some(None)),
            (vec![at_night(allow(1)), ended(allow(2))], Some(None)),
            (vec![ended(allow(1)), off(allow(2))], Some(Some(1))),
            (vec![ended(allow(1)), deny(2), allow(3)], Some(Some(1))),
            (
                vec![ended(allow(1)), at_night(deny(2)), allow(3)],
                Some(None),
            ),
            (vec![ended(allow(1)), ended(deny(2)), allow(3)], Some(None)),
            (vec![deny(1), ended(allow(2))], Some(None)),
            (vec![at_night(deny(1)), ended(allow(2))], Some(Some(2))),
        ] {
            assert_eq!(over(rules.clone(), &connection), expected, "{rules:?}");
        }
    }

    #[test]
    fn a_rule_past_its_last_day_ends_only_the_connections_it_covers() {
        let web = Rule {
            service: Service::Named("web".to_owned()),
            ..ended(rule(
                4,
                Action::Allow,
                Address::Group("staff".to_owned()),
                Address::Object("servers".to_owned()),
            ))
        };
        let between = ended(rule(6, Action::Allow, Address::Clients, Address::Clients));
        let rules = vec![web, between];
        for (from, to, protocol, port, expected) in [
            ("192.168.255.3", "10.0.0.5", TCP, Some(443), Some(4)),
            ("192.168.255.3", "10.2.0.77", TCP, Some(8080), Some(4)),
            ("192.168.255.3", "10.0.0.5", ICMP, None, Some(4)),
            ("fd3e::3", "fd00:2::9", ICMPV6, None, Some(4)),
            ("192.168.255.3", "10.0.0.5", TCP, Some(8081), None),
            ("192.168.255.3", "10.0.0.5", UDP, Some(443), None),
            ("192.168.255.3", "10.0.0.6", TCP, Some(443), None),
            ("192.168.255.7", "10.0.0.5", TCP, Some(443), None),
            ("192.168.255.3", "10.2.0.1", TCP, Some(443), None),
            ("203.0.113.9", "10.0.0.5", TCP, Some(443), None),
            ("192.168.255.7", "192.168.255.3", UDP, Some(5000), Some(6)),
            ("192.168.255.7", "192.168.255.3", 47, None, Some(6)),
            ("203.0.113.9", "192.168.255.3", TCP, Some(22), None),
        ] {
            let connection = Connection {
                from: ip(from),
                to: ip(to),
                protocol,
                port,
            };
            assert_eq!(
                over(rules.clone(), &connection),
                Some(expected),
                "{connection:?}"
            );
        }
    }

    #[test]
    fn a_moment_has_its_day_and_minute_in_utc_and_the_server_s_offset() {
        let zone = |text: &str| tz::TimeZone::from_posix_tz(text).unwrap();
        for (now, day, minute) in [
            (0, Day::Thursday, 0),
            (4 * 86_400 + 9 * 3_600, Day::Monday, 540),
            (1_796_688_842, Day::Tuesday, 14),
        ] {
            let moment = Moment {
                day,
                minute,
                offset: 0,
            };
            assert_eq!(Moment::at(&zone("UTC0"), now), Ok(moment), "{now}");
        }
        let ahead = ServerTime::at(&zone("<+0530>-5:30"), 4 * 86_400 + 19 * 3_600).unwrap();
        assert_eq!(ahead.today, "1970-01-06");
        assert_eq!(ahead.moment.offset, 330);
        assert_eq!(ahead.moment.local(), "Tuesday 00:30");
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
            time: &morning(),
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
            time: &morning(),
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
            time: &morning(),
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
        let networks = &sets.networks;
        assert_eq!(elements(&networks["pol_4_s4"]), "192.168.255.3/32");
        assert_eq!(elements(&networks["pol_4_d4"]), "10.0.0.5/32, 10.2.0.0/24");
        assert_eq!(elements(&networks["pol_5_s4"]), "192.168.255.7/32");
        assert_eq!((networks.len(), sets.names.len()), (4, 0));
        let (v6, v6_sets) = iptables_input(&input, false);
        assert!(
            v6.contains(
                "-m set --match-set pol_4_s6 src -m set --match-set pol_4_d6 dst -p ipv6-icmp"
            ),
            "{v6}"
        );
        assert!(!v6.contains("pol 5\""), "{v6}");
        assert!(!v6_sets.contains("pol_5_s6"), "{v6_sets:?}");
        let script = ipset_script(&v6_sets);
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
