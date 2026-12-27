//! Site-to-site access: which networks VPN users publish behind them connect
//! beyond the VPN, and the part of the container firewall that changes as
//! sessions come and go.
//!
//! A VPN user publishes the networks of a site whose router signs in as
//! that user. Who connects to those networks is the firewall policy's to say; a
//! site's networks connect beyond the VPN only while its egress is on. Rules
//! found in the file are read once, when the policy starts from them, and
//! then cleared.
//!
//! The container firewall keeps the published networks in the `site_closed`
//! and `site_egress` sets of its nftables tables, or with legacy iptables
//! in its VPN_SITES_CLOSED and VPN_SITES_NAT chains, and the policy in the
//! `policy` chain or VPN_POLICY. `ocpanel site-sync` brings that part up to
//! date at start and at every connect and disconnect, and the helper does
//! whenever the policy, the published networks or the egress choices
//! change.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::domains::Table;
use crate::files;
use crate::firewall::TABLE;
use crate::ipsec::Tunnel;
use crate::net::Network;
use crate::occtl::Session;
use crate::overrides::Owner;
use crate::policy::Policy;
use crate::policy_firewall::{self, EndedRules, Input, ServerTime, Sessions};
use crate::vpnusers;

/// One end of a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    /// Every VPN client: the addresses of the server's pools and of the
    /// groups' own pools. A source only.
    Clients,
    /// The sessions of a group.
    Group(String),
    /// A network, kept in CIDR form.
    Network(Network),
    /// The sessions of a user, as a source of the firewall policy's rules.
    User(String),
}

impl End {
    /// The end in words, as `add` names a rule that is there already.
    #[cfg(any(test, debug_assertions))]
    pub fn describe(&self) -> String {
        match self {
            End::Clients => "every VPN client".to_owned(),
            End::User(name) => format!("user {name}"),
            End::Group(name) => format!("group {name}"),
            End::Network(network) => network.to_string(),
        }
    }
}

/// A rule: `from` may open connections to `to`, whose replies come back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: u64,
    pub from: End,
    pub to: End,
    /// The admin who added it.
    pub by: String,
    /// When, in Unix seconds.
    pub created: u64,
}

/// The file's contents.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    rules: Vec<Rule>,
    /// The users whose published networks connect beyond the VPN.
    egress: BTreeSet<String>,
}

/// The rules and the egress choices, kept in a file.
#[derive(Debug)]
pub struct Sites {
    path: PathBuf,
    saved: Saved,
}

impl Sites {
    /// Reads the file at `path`; a missing file means no rule and lets no
    /// site out.
    pub fn open(path: &Path) -> Result<Sites, String> {
        let saved: Saved = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => Saved::default(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        for rule in &saved.rules {
            check(&rule.from, &rule.to)
                .map_err(|error| format!("{}: rule {}: {error}", path.display(), rule.id))?;
        }
        Ok(Sites {
            path: path.to_owned(),
            saved,
        })
    }

    pub fn rules(&self) -> &[Rule] {
        &self.saved.rules
    }

    /// Whether the networks `user` publishes connect beyond the VPN.
    pub fn egress(&self, user: &str) -> bool {
        self.saved.egress.contains(user)
    }

    /// Adds a rule from `from` to `to`, made by `by` at `now`, and saves the
    /// rules; the rule's id. `check` must accept it, and no rule may repeat
    /// it. For the development server's samples and the tests, whose
    /// policies start from these rules.
    #[cfg(any(test, debug_assertions))]
    pub fn add(&mut self, from: End, to: End, by: &str, now: u64) -> Result<u64, String> {
        check(&from, &to)?;
        if self
            .saved
            .rules
            .iter()
            .any(|rule| rule.from == from && rule.to == to)
        {
            return Err(format!(
                "a rule from {} to {} is there already",
                from.describe(),
                to.describe()
            ));
        }
        let id = self
            .saved
            .rules
            .iter()
            .map(|rule| rule.id)
            .max()
            .map_or(1, |last| last + 1);
        self.saved.rules.push(Rule {
            id,
            from,
            to,
            by: by.to_owned(),
            created: now,
        });
        self.save()?;
        Ok(id)
    }

    /// Drops every rule and saves; the firewall policy has them since it
    /// started from them.
    pub fn clear_rules(&mut self) -> Result<(), String> {
        if self.saved.rules.is_empty() {
            return Ok(());
        }
        let rules = std::mem::take(&mut self.saved.rules);
        if let Err(error) = self.save() {
            self.saved.rules = rules;
            return Err(error);
        }
        Ok(())
    }

    /// Lets the networks `user` publishes connect beyond the VPN, or keeps
    /// them inside it, and saves; whether that changed anything.
    pub fn set_egress(&mut self, user: &str, on: bool) -> Result<bool, String> {
        let changed = if on {
            self.saved.egress.insert(user.to_owned())
        } else {
            self.saved.egress.remove(user)
        };
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.saved)
            .map_err(|error| format!("the site-to-site rules could not be written: {error}"))?;
        files::write_private(&self.path, &text)
    }
}

/// Refuses a rule that cannot work: one that leads to every VPN client,
/// which is a source only; one naming a group by a name no group can have;
/// one between an IPv4 and an IPv6 network; and one from a network to
/// itself.
pub fn check(from: &End, to: &End) -> Result<(), String> {
    if *to == End::Clients {
        return Err("every VPN client can be where a rule starts, not where it leads".to_owned());
    }
    for end in [from, to] {
        match end {
            End::Group(name) => vpnusers::check_name(name, "group name")?,
            End::User(name) => vpnusers::check_name(name, "user name")?,
            End::Clients | End::Network(_) => {}
        }
    }
    if let (End::Network(source), End::Network(destination)) = (from, to) {
        if source.is_ipv4() != destination.is_ipv4() {
            return Err(format!(
                "{source} and {destination} are not both IPv4 or both IPv6"
            ));
        }
        if source == destination {
            return Err(format!("a rule from {source} to itself opens nothing"));
        }
    }
    Ok(())
}

/// A session's start or end, as ocserv's session script reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Connect {
        user: String,
        group: Option<String>,
        addresses: Vec<IpAddr>,
    },
    Disconnect {
        addresses: Vec<IpAddr>,
    },
}

impl Event {
    /// The event ocserv's session script reports with `reason`, from the
    /// variables ocserv sets for it: USERNAME, GROUPNAME, IP_REMOTE and
    /// IPV6_REMOTE.
    pub fn from_script(
        reason: &str,
        variable: impl Fn(&str) -> Option<String>,
    ) -> Result<Event, String> {
        let mut addresses = Vec::new();
        for name in ["IP_REMOTE", "IPV6_REMOTE"] {
            if let Some(text) = variable(name).filter(|text| !text.is_empty()) {
                addresses.push(
                    text.parse::<IpAddr>().map_err(|error| {
                        format!("{name} is '{text}', not an IP address: {error}")
                    })?,
                );
            }
        }
        match reason {
            "connect" => Ok(Event::Connect {
                user: variable("USERNAME")
                    .filter(|user| !user.is_empty())
                    .ok_or("ocserv set no USERNAME for the session script")?,
                group: variable("GROUPNAME").filter(|group| !group.is_empty()),
                addresses,
            }),
            "disconnect" => Ok(Event::Disconnect { addresses }),
            other => Err(format!("'{other}' is not connect or disconnect")),
        }
    }
}

/// A VPN session as the firewall sees it: its user, its group and its VPN
/// addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub user: String,
    pub group: Option<String>,
    pub addresses: Vec<IpAddr>,
}

impl Member {
    /// The sessions occtl lists.
    pub fn of_sessions(sessions: &[Session]) -> Result<Vec<Member>, String> {
        let mut members = Vec::new();
        for session in sessions {
            let mut addresses = Vec::new();
            for text in [&session.vpn_ipv4, &session.vpn_ipv6].into_iter().flatten() {
                addresses.push(
                    text.parse::<IpAddr>().map_err(|error| {
                        format!("occtl gave '{text}' as a VPN address: {error}")
                    })?,
                );
            }
            members.push(Member {
                user: session.user.clone(),
                group: session.group.clone(),
                addresses,
            });
        }
        Ok(members)
    }
}

/// The networks behind VPN users, groups and IPsec tunnels, by whether they
/// connect beyond the VPN.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteNetworks {
    /// Those that stay inside the VPN.
    pub closed: Vec<Network>,
    /// Those that connect beyond it.
    pub open: Vec<Network>,
}

impl SiteNetworks {
    /// The networks in `published`, each with its user or group, by the
    /// egress choices of `sites`, and those behind the `tunnels` that are on.
    pub fn of(
        sites: &Sites,
        published: &[(Owner, String, Network)],
        tunnels: &[Tunnel],
    ) -> SiteNetworks {
        let users = published.iter().map(|(owner, name, network)| {
            let out = *owner == Owner::User && sites.egress(name);
            (out, *network)
        });
        let behind = tunnels
            .iter()
            .filter(|tunnel| tunnel.on)
            .flat_map(|tunnel| {
                tunnel
                    .networks
                    .iter()
                    .map(|network| (tunnel.egress, *network))
            });
        let mut networks = SiteNetworks::default();
        for (out, network) in users.chain(behind) {
            match out {
                true => networks.open.push(network),
                false => networks.closed.push(network),
            }
        }
        networks
    }
}

/// What the firewall's site and policy parts contain at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The firewall policy the admins applied.
    pub policy: Policy,
    /// The VPN addresses of each user's and each group's sessions.
    pub sessions: Sessions,
    /// The networks behind users, groups and tunnels.
    pub networks: SiteNetworks,
    /// Whether the firewall drops each packet from a tunnel whose source is
    /// not routed back through that tunnel.
    pub checked: bool,
    /// The moment, on the server's clock.
    pub time: ServerTime,
}

impl Plan {
    /// The plan at `time` for `policy` and the `networks` behind users,
    /// groups and tunnels, and the `sessions` occtl lists with `event`
    /// applied to them: ocserv can list a session before its script runs,
    /// and after.
    pub fn new(
        policy: &Policy,
        networks: &SiteNetworks,
        sessions: &[Member],
        event: Option<&Event>,
        checked: bool,
        time: &ServerTime,
    ) -> Plan {
        let mut members: Vec<Member> = sessions.to_vec();
        if let Some(event) = event {
            let (gone, came) = match event {
                Event::Connect {
                    user,
                    group,
                    addresses,
                } => (
                    addresses,
                    Some(Member {
                        user: user.clone(),
                        group: group.clone(),
                        addresses: addresses.clone(),
                    }),
                ),
                Event::Disconnect { addresses } => (addresses, None),
            };
            for member in &mut members {
                member.addresses.retain(|address| !gone.contains(address));
            }
            members.extend(came);
        }
        let mut by = Sessions::default();
        for member in members.iter().filter(|member| !member.addresses.is_empty()) {
            by.users
                .entry(member.user.clone())
                .or_default()
                .extend(member.addresses.iter().copied());
            if let Some(group) = &member.group {
                by.groups
                    .entry(group.clone())
                    .or_default()
                    .extend(member.addresses.iter().copied());
            }
        }
        Plan {
            policy: policy.clone(),
            sessions: by,
            networks: networks.clone(),
            checked,
            time: time.clone(),
        }
    }

    /// What the policy chain is built from.
    pub fn input(&self) -> Input<'_> {
        Input {
            policy: &self.policy,
            sessions: &self.sessions,
            checked: self.checked,
            time: &self.time,
        }
    }

    /// The rules as they judge the open connections of the sessions and of
    /// the published networks, on a server whose own addresses are `own`,
    /// with the addresses `known` has for the rules' domain names; none
    /// while there is no allow rule whose last day has passed.
    pub fn ended_rules(&self, own: Vec<IpAddr>, known: &Table) -> Option<EndedRules> {
        let hosts = self
            .sessions
            .users
            .values()
            .flatten()
            .map(|address| Network::host(*address));
        let SiteNetworks { closed, open } = &self.networks;
        let networks = closed.iter().chain(open).copied();
        EndedRules::of(&self.input(), hosts.chain(networks).collect(), own, known)
    }
}

/// The networks of one family, as nft and iptables write them.
fn of_family(networks: &[Network], v4: bool) -> Vec<String> {
    networks
        .iter()
        .filter(|network| network.is_ipv4() == v4)
        .map(ToString::to_string)
        .collect()
}

/// The nft commands that make the firewall's site and policy parts match
/// `plan` in one transaction: the sets of published networks filled, the
/// policy rebuilt, and the published networks that connect beyond the VPN
/// let out. `sets` and `counters` name the sets and counters the
/// firewall's table has now; `nat4` and `nat6` say whether firewall.sh
/// loaded the address translation table of each family, whose
/// `site_egress` set lets the open networks out.
pub fn nft_commands(
    plan: &Plan,
    sets: &[String],
    counters: &[String],
    nat4: bool,
    nat6: bool,
) -> String {
    let table = format!("inet {TABLE}");
    let mut commands = String::new();
    for (v4, set) in [(true, "site_closed4"), (false, "site_closed6")] {
        commands.push_str(&format!("flush set {table} {set}\n"));
        let closed = of_family(&plan.networks.closed, v4);
        add_elements(&mut commands, &table, set, &closed);
    }
    commands.push_str(&policy_firewall::nft_commands(
        &plan.input(),
        sets,
        counters,
    ));
    for (v4, nat, family) in [(true, nat4, "ip"), (false, nat6, "ip6")] {
        if nat {
            let nat_table = format!("{family} {TABLE}");
            commands.push_str(&format!("flush set {nat_table} site_egress\n"));
            add_elements(
                &mut commands,
                &nat_table,
                "site_egress",
                &of_family(&plan.networks.open, v4),
            );
        }
    }
    commands
}

/// Adds `elements` to `set`, when there are any.
fn add_elements(commands: &mut String, table: &str, set: &str, elements: &[String]) {
    if !elements.is_empty() {
        commands.push_str(&format!(
            "add element {table} {set} {{ {} }}\n",
            elements.join(", ")
        ));
    }
}

/// The iptables-restore input that makes the site and policy chains of one
/// family match `plan`, for `iptables-legacy-restore --noflush`, which
/// empties each chain it names before filling it, and the ipset sets the
/// policy's rules read, which must contain their networks before it runs.
pub fn iptables_input(plan: &Plan, v4: bool) -> (String, policy_firewall::IpsetSets) {
    let mut input = String::from("*filter\n:VPN_SITES_CLOSED - [0:0]\n:VPN_POLICY - [0:0]\n");
    for network in of_family(&plan.networks.closed, v4) {
        input.push_str(&format!("-A VPN_SITES_CLOSED -s {network} -j DROP\n"));
    }
    let (policy, sets) = policy_firewall::iptables_input(&plan.input(), v4);
    input.push_str(&policy);
    input.push_str("COMMIT\n*nat\n:VPN_SITES_NAT - [0:0]\n");
    for network in of_family(&plan.networks.open, v4) {
        input.push_str(&format!(
            "-A VPN_SITES_NAT -s {network} ! -o vpns+ -j MASQUERADE\n"
        ));
    }
    input.push_str("COMMIT\n");
    (input, sets)
}

/// The names of the sets in the firewall's table, from what
/// `nft list sets inet` prints.
pub fn sets_in(listing: &str) -> Vec<String> {
    let wanted = format!("inet {TABLE}");
    let mut in_table = false;
    let mut sets = Vec::new();
    for line in listing.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("table ") {
            in_table = rest.trim_end_matches('{').trim() == wanted;
        } else if in_table && let Some(rest) = line.strip_prefix("set ") {
            sets.push(rest.trim_end_matches('{').trim().to_owned());
        }
    }
    sets
}

/// Whether `nft list tables` lists the address translation table that
/// firewall.sh loads for IPv4, and the one for IPv6.
pub fn nat_tables(listing: &str) -> (bool, bool) {
    let listed = |family: &str| {
        let wanted = format!("table {family} {TABLE}");
        listing.lines().any(|line| line.trim() == wanted)
    };
    (listed("ip"), listed("ip6"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conntrack::{Connection, TCP};
    use crate::ipsec::samples::{form, tunnel};
    use crate::testdir::TestDir;

    fn net(text: &str) -> Network {
        Network::parse(text).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn group(name: &str) -> End {
        End::Group(name.to_owned())
    }

    #[test]
    fn rules_and_egress_are_kept_across_opens_until_the_rules_are_cleared() {
        let dir = TestDir::new();
        let path = dir.path().join("site-rules.json");
        let mut sites = Sites::open(&path).unwrap();
        assert!(sites.rules().is_empty());
        let first = sites
            .add(
                group("staff"),
                End::Network(net("10.10.0.0/24")),
                "alex",
                100,
            )
            .unwrap();
        let second = sites.add(End::Clients, group("lab"), "alex", 200).unwrap();
        assert_eq!((first, second), (1, 2));
        let error = sites
            .add(
                group("staff"),
                End::Network(net("10.10.0.0/24")),
                "sam",
                300,
            )
            .unwrap_err();
        assert!(error.contains("is there already"), "{error}");
        assert!(sites.set_egress("branch", true).unwrap());
        assert!(!sites.set_egress("branch", true).unwrap());
        let mut sites = Sites::open(&path).unwrap();
        assert_eq!(sites.rules().len(), 2);
        assert_eq!(sites.rules()[0].by, "alex");
        assert!(sites.egress("branch") && !sites.egress("alex"));
        sites.clear_rules().unwrap();
        let mut sites = Sites::open(&path).unwrap();
        assert!(sites.rules().is_empty());
        assert!(sites.egress("branch"));
        assert!(sites.set_egress("branch", false).unwrap());
        assert!(!Sites::open(&path).unwrap().egress("branch"));
    }

    #[test]
    fn rules_that_cannot_work_are_refused() {
        for (from, to, fault) in [
            (group("staff"), End::Clients, "not where it leads"),
            (
                group("two words"),
                End::Network(net("10.10.0.0/24")),
                "group name",
            ),
            (
                End::Network(net("10.10.0.0/24")),
                End::Network(net("fd00::/64")),
                "not both IPv4 or both IPv6",
            ),
            (
                End::Network(net("10.10.0.0/24")),
                End::Network(net("10.10.0.0/24")),
                "to itself",
            ),
        ] {
            let error = check(&from, &to).unwrap_err();
            assert!(error.contains(fault), "{error}");
        }
        check(&group("lab"), &group("lab")).unwrap();
        check(&End::Clients, &End::Network(net("fd00::/64"))).unwrap();
    }

    #[test]
    fn a_damaged_file_is_an_error() {
        let dir = TestDir::new();
        let path = dir.path().join("site-rules.json");
        files::write_private(
            &path,
            br#"{"rules":[{"id":7,"from":"clients","to":"clients","by":"a","created":1}],"egress":[]}"#,
        )
        .unwrap();
        let error = Sites::open(&path).unwrap_err();
        assert!(error.contains("rule 7"), "{error}");
        files::write_private(
            &path,
            br#"{"rules":[{"id":1,"from":{"network":"nonsense"},"to":"clients","by":"a","created":1}],"egress":[]}"#,
        )
        .unwrap();
        assert!(Sites::open(&path).is_err());
    }

    /// The example file in the wiki's site-to-site how-to.
    #[test]
    fn the_rules_file_the_wiki_shows_is_read() {
        let dir = TestDir::new();
        let path = dir.path().join("site-rules.json");
        files::write_private(
            &path,
            br#"{
  "rules": [
    {
      "id": 1,
      "from": "clients",
      "to": { "network": "10.10.0.0/24" },
      "by": "admin",
      "created": 0
    },
    {
      "id": 2,
      "from": { "network": "10.10.0.0/24" },
      "to": { "network": "192.168.50.0/24" },
      "by": "admin",
      "created": 0
    }
  ],
  "egress": ["branch-office"]
}"#,
        )
        .unwrap();
        let sites = Sites::open(&path).unwrap();
        let ends: Vec<(End, End)> = sites
            .rules()
            .iter()
            .map(|rule| (rule.from.clone(), rule.to.clone()))
            .collect();
        assert_eq!(
            ends,
            [
                (End::Clients, End::Network(net("10.10.0.0/24"))),
                (
                    End::Network(net("10.10.0.0/24")),
                    End::Network(net("192.168.50.0/24"))
                ),
            ]
        );
        assert!(sites.egress("branch-office"));
    }

    /// Sam in lab and Alex in staff connected, Robin listed without an
    /// address yet.
    fn sessions() -> Vec<Member> {
        vec![
            Member {
                user: "sam".to_owned(),
                group: Some("lab".to_owned()),
                addresses: vec![ip("10.30.0.5")],
            },
            Member {
                user: "alex".to_owned(),
                group: Some("staff".to_owned()),
                addresses: vec![ip("192.168.255.3"), ip("fd3e:7a0c:5b19::3")],
            },
            Member {
                user: "robin".to_owned(),
                group: None,
                addresses: Vec::new(),
            },
        ]
    }

    /// The branch office's and headquarters' networks, published by their
    /// users, and the labs group's IPv6 network.
    fn published() -> Vec<(Owner, String, Network)> {
        vec![
            (Owner::User, "branch".to_owned(), net("10.10.0.0/24")),
            (Owner::User, "hq".to_owned(), net("10.20.0.0/16")),
            (Owner::Group, "labs".to_owned(), net("fd00:10::/64")),
        ]
    }

    /// One rule: every VPN client to anywhere.
    fn open_policy() -> Policy {
        serde_json::from_str(
            r#"{"rules":[{"id":1,"action":"allow","from":"clients","to":"anywhere",
                "service":"any","enabled":true,"log":false,"by":"a","created":1}]}"#,
        )
        .unwrap()
    }

    /// Sites with headquarters connecting beyond the VPN.
    fn egress(dir: &TestDir) -> Sites {
        let mut sites = Sites::open(&dir.path().join("site-rules.json")).unwrap();
        sites.set_egress("hq", true).unwrap();
        sites
    }

    /// The published networks, with headquarters' connecting beyond the VPN.
    fn behind() -> SiteNetworks {
        SiteNetworks::of(&egress(&TestDir::new()), &published(), &[])
    }

    /// The start of 1970 on a server one hour east of UTC.
    fn time() -> ServerTime {
        ServerTime::at(&tz::TimeZone::from_posix_tz("<+01>-1").unwrap(), 0).unwrap()
    }

    #[test]
    fn the_plan_follows_the_sessions_and_the_event() {
        let networks = behind();
        let policy = open_policy();
        let plan = Plan::new(&policy, &networks, &sessions(), None, true, &time());
        assert_eq!(
            plan.sessions.groups["lab"],
            [ip("10.30.0.5")].into_iter().collect()
        );
        assert_eq!(plan.sessions.users["alex"].len(), 2);
        assert!(!plan.sessions.users.contains_key("robin"));
        assert_eq!(plan.networks, networks);
        assert_eq!((plan.checked, plan.time.moment.offset), (true, 60));
        let connect = Event::Connect {
            user: "robin".to_owned(),
            group: Some("lab".to_owned()),
            addresses: vec![ip("192.168.255.9")],
        };
        let joined = Some(&connect);
        let plan = Plan::new(&policy, &networks, &sessions(), joined, true, &time());
        assert_eq!(
            plan.sessions.groups["lab"],
            [ip("10.30.0.5"), ip("192.168.255.9")].into_iter().collect()
        );
        assert_eq!(
            plan.sessions.users["robin"],
            [ip("192.168.255.9")].into_iter().collect()
        );
        let disconnect = Event::Disconnect {
            addresses: vec![ip("10.30.0.5")],
        };
        let left = Some(&disconnect);
        let plan = Plan::new(&policy, &networks, &sessions(), left, true, &time());
        assert!(!plan.sessions.groups.contains_key("lab"));
        assert!(!plan.sessions.users.contains_key("sam"));
    }

    #[test]
    fn networks_behind_tunnels_stay_inside_the_vpn_unless_the_tunnel_lets_them_out() {
        let inside = tunnel(
            1,
            &form("Office", "203.0.113.5", "10.40.0.0/16\nfd00:40::/64"),
        );
        let mut out = tunnel(2, &form("Cloud", "203.0.113.6", "10.50.0.0/16"));
        out.egress = true;
        let mut off = tunnel(3, &form("Lab", "203.0.113.7", "10.60.0.0/16"));
        off.on = false;
        let dir = TestDir::new();
        let networks = SiteNetworks::of(&egress(&dir), &published(), &[inside, out, off]);
        assert_eq!(
            networks.closed,
            [
                net("10.10.0.0/24"),
                net("fd00:10::/64"),
                net("10.40.0.0/16"),
                net("fd00:40::/64")
            ]
        );
        assert_eq!(networks.open, [net("10.20.0.0/16"), net("10.50.0.0/16")]);
    }

    #[test]
    fn a_rule_past_its_last_day_judges_the_sessions_and_the_published_networks() {
        let mut policy = open_policy();
        policy.rules[0].last_day = Some("1969-12-31".to_owned());
        let plan = |policy: &Policy| Plan::new(policy, &behind(), &sessions(), None, true, &time());
        let known = Table::default();
        assert!(
            plan(&open_policy())
                .ended_rules(Vec::new(), &known)
                .is_none()
        );
        let rules = plan(&policy)
            .ended_rules(vec![ip("10.30.0.1")], &known)
            .unwrap();
        for (from, to, over) in [
            ("192.168.255.3", "10.0.0.5", Some(1)),
            ("fd3e:7a0c:5b19::3", "2001:db8::9", Some(1)),
            ("10.10.0.44", "10.30.0.5", Some(1)),
            ("10.20.7.7", "198.51.100.2", Some(1)),
            ("192.168.255.3", "10.30.0.1", None),
            ("192.168.255.9", "10.0.0.5", None),
        ] {
            let connection = Connection {
                from: ip(from),
                to: ip(to),
                protocol: TCP,
                port: Some(22),
            };
            assert_eq!(rules.over(&connection), over, "{from} to {to}");
        }
    }

    #[test]
    fn nft_commands_fill_the_site_sets_and_rebuild_the_policy_in_one_transaction() {
        let policy = open_policy();
        let plan = Plan::new(&policy, &behind(), &sessions(), None, true, &time());
        assert_eq!(
            nft_commands(&plan, &[], &[], true, false),
            "flush set inet vpn_gateway site_closed4\n\
             add element inet vpn_gateway site_closed4 { 10.10.0.0/24 }\n\
             flush set inet vpn_gateway site_closed6\n\
             add element inet vpn_gateway site_closed6 { fd00:10::/64 }\n\
             flush chain inet vpn_gateway firewall_policy\n\
             add counter inet vpn_gateway pol_end\n\
             add counter inet vpn_gateway pol_r1\n\
             add rule inet vpn_gateway firewall_policy counter name \"pol_r1\" accept\n\
             add rule inet vpn_gateway firewall_policy counter name \"pol_end\" drop\n\
             flush set ip vpn_gateway site_egress\n\
             add element ip vpn_gateway site_egress { 10.20.0.0/16 }\n"
        );
    }

    #[test]
    fn iptables_fills_the_closed_networks_the_policy_and_the_egress() {
        let policy = open_policy();
        let plan = Plan::new(&policy, &behind(), &sessions(), None, true, &time());
        let (input, sets) = iptables_input(&plan, true);
        assert_eq!(
            input,
            "*filter\n:VPN_SITES_CLOSED - [0:0]\n:VPN_POLICY - [0:0]\n\
             -A VPN_SITES_CLOSED -s 10.10.0.0/24 -j DROP\n\
             -A VPN_POLICY -m comment --comment \"pol 1\" -j ACCEPT\n\
             -A VPN_POLICY -m comment --comment \"pol end\" -j DROP\n\
             COMMIT\n*nat\n:VPN_SITES_NAT - [0:0]\n\
             -A VPN_SITES_NAT -s 10.20.0.0/16 ! -o vpns+ -j MASQUERADE\nCOMMIT\n"
        );
        assert!(sets.is_empty(), "{sets:?}");
        assert!(
            iptables_input(&plan, false)
                .0
                .contains("-A VPN_SITES_CLOSED -s fd00:10::/64 -j DROP\n")
        );
    }

    #[test]
    fn listings_show_the_firewalls_sets_and_tables() {
        let sets = "table inet vpn_gateway {\n\
                    \tset blocked4 {\n\
                    \t\ttype ipv4_addr\n\
                    \t\tflags interval\n\
                    \t}\n\
                    \tset site_g0_4 {\n\
                    \t\ttype ipv4_addr\n\
                    \t}\n\
                    }\n\
                    table inet ocserv_fw {\n\
                    \tset site_g9_4 {\n\
                    \t\ttype ipv4_addr\n\
                    \t}\n\
                    }\n";
        assert_eq!(sets_in(sets), ["blocked4", "site_g0_4"]);
        let tables = "table inet vpn_gateway\ntable ip vpn_gateway\ntable inet ocserv_fw\n";
        assert_eq!(nat_tables(tables), (true, false));
        assert_eq!(nat_tables(""), (false, false));
    }

    #[test]
    fn script_events_come_from_ocservs_variables() {
        let variables = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _value)| *key == name)
                    .map(|(_key, value)| (*value).to_owned())
            }
        };
        assert_eq!(
            Event::from_script(
                "connect",
                variables(&[
                    ("USERNAME", "sam"),
                    ("GROUPNAME", "lab"),
                    ("IP_REMOTE", "192.168.255.9"),
                    ("IPV6_REMOTE", "")
                ])
            )
            .unwrap(),
            Event::Connect {
                user: "sam".to_owned(),
                group: Some("lab".to_owned()),
                addresses: vec![ip("192.168.255.9")],
            }
        );
        assert_eq!(
            Event::from_script(
                "connect",
                variables(&[
                    ("USERNAME", "robin"),
                    ("GROUPNAME", ""),
                    ("IP_REMOTE", "192.168.255.9")
                ])
            )
            .unwrap(),
            Event::Connect {
                user: "robin".to_owned(),
                group: None,
                addresses: vec![ip("192.168.255.9")],
            }
        );
        assert!(
            Event::from_script("connect", variables(&[("IP_REMOTE", "192.168.255.9")]))
                .unwrap_err()
                .contains("USERNAME")
        );
        assert_eq!(
            Event::from_script(
                "disconnect",
                variables(&[("IP_REMOTE", "192.168.255.9"), ("IPV6_REMOTE", "fd3e::9")])
            )
            .unwrap(),
            Event::Disconnect {
                addresses: vec![ip("192.168.255.9"), ip("fd3e::9")],
            }
        );
        assert!(Event::from_script("connect", variables(&[("IP_REMOTE", "nonsense")])).is_err());
        assert!(Event::from_script("reconnect", variables(&[])).is_err());
    }
}
