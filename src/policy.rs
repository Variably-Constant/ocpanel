//! The firewall policy: the ordered rules that determine where VPN clients'
//! traffic may go, and the named objects the rules use.
//!
//! Every packet from a tunnel passes the protected rules first, which no
//! admin can change, then these rules in order, where the first that matches
//! applies, then a deny that ends the list. Admins edit a draft; applying it
//! replaces the policy the firewall enforces.
//!
//! The panel keeps both in its data directory, in firewall-policy.json. When
//! that file is missing, the policy starts from the site-to-site rules in
//! site-rules.json, then client isolation unless CLIENT_TO_CLIENT is on, then
//! one rule that lets every VPN client connect anywhere.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::alerts::is_private;
use crate::clock;
use crate::domains::{Domain, Hosts, Table};
use crate::files;
use crate::net::Network;
use crate::sites::{End, Sites};
use crate::vpnusers;

/// The layout of the policy file.
const VERSION: u32 = 1;

/// The longest name an object can have.
const MAX_OBJECT_NAME: usize = 64;

/// The admin named in rules the panel writes itself.
pub const PANEL: &str = "ocpanel";

/// Where a rule starts or leads, or a member of an address group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Address {
    /// Any address.
    Anywhere,
    /// Every VPN client and the networks they publish: whatever comes
    /// through a tunnel.
    Clients,
    /// The sessions of a VPN user.
    User(String),
    /// The sessions of a group.
    Group(String),
    /// A network typed in.
    Network(#[serde(with = "network_text")] Network),
    /// The addresses of a domain name, or of every name below a domain.
    Domain(Domain),
    /// A named network, device or address group.
    Object(String),
}

impl Address {
    /// The address as the Firewall page and the audit log name it.
    pub fn describe(&self) -> String {
        match self {
            Address::Anywhere => "anywhere".to_owned(),
            Address::Clients => "every VPN client".to_owned(),
            Address::User(name) => format!("user {name}"),
            Address::Group(name) => format!("group {name}"),
            Address::Network(network) => network.to_string(),
            Address::Domain(domain) => format!("domain {domain}"),
            Address::Object(name) => name.clone(),
        }
    }

    /// The address a site-to-site rule's end becomes.
    fn of_site(end: &End) -> Address {
        match end {
            End::Clients => Address::Clients,
            End::User(name) => Address::User(name.clone()),
            End::Group(name) => Address::Group(name.clone()),
            End::Network(network) => Address::Network(*network),
        }
    }
}

/// A network as the text `Network` reads and writes.
mod network_text {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::net::Network;

    pub fn serialize<S: Serializer>(network: &Network, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(network)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Network, D::Error> {
        let text = String::deserialize(deserializer)?;
        Network::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A port or a range of ports, both ends included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ports {
    pub first: u16,
    pub last: u16,
}

impl Ports {
    /// Parses `80` or `8000-8080`; ports run from 1 to 65535.
    pub fn parse(text: &str) -> Result<Ports, String> {
        let port = |part: &str| {
            let port: u16 = part
                .trim()
                .parse()
                .map_err(|error| format!("'{text}' is not a port or a range of ports: {error}"))?;
            if port == 0 {
                return Err(format!("'{text}' names port 0; ports run from 1 to 65535"));
            }
            Ok(port)
        };
        let (first, last) = match text.split_once('-') {
            Some((first, last)) => (port(first)?, port(last)?),
            None => {
                let only = port(text)?;
                (only, only)
            }
        };
        if first > last {
            return Err(format!(
                "'{text}' runs backwards; write the lower port first"
            ));
        }
        Ok(Ports { first, last })
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.first == self.last {
            true => write!(f, "{}", self.first),
            false => write!(f, "{}-{}", self.first, self.last),
        }
    }
}

/// Ports as the text `Ports` reads and writes.
mod ports_text {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::Ports;

    pub fn serialize<S: Serializer>(ports: &Ports, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(ports)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Ports, D::Error> {
        let text = String::deserialize(deserializer)?;
        Ports::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// One protocol, with its ports, that a service covers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Entry {
    Tcp(#[serde(with = "ports_text")] Ports),
    Udp(#[serde(with = "ports_text")] Ports),
    /// ICMP, and ICMPv6 for IPv6.
    Icmp,
}

/// What a rule covers beyond its addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    /// Every protocol and port.
    Any,
    /// A named service or service group.
    Named(String),
    /// Protocols and ports typed into the rule.
    Entries(Vec<Entry>),
}

impl Service {
    /// "any service", a service object's name, or each protocol once with
    /// its ports: "TCP 22 and 8000-8080, UDP 53, ICMP".
    pub fn describe(&self) -> String {
        match self {
            Service::Any => "any service".to_owned(),
            Service::Named(name) => name.clone(),
            Service::Entries(entries) => {
                let ports = |udp: bool| -> Vec<String> {
                    entries
                        .iter()
                        .filter_map(|entry| match (entry, udp) {
                            (Entry::Tcp(ports), false) | (Entry::Udp(ports), true) => {
                                Some(ports.to_string())
                            }
                            (Entry::Tcp(_) | Entry::Udp(_) | Entry::Icmp, _) => None,
                        })
                        .collect()
                };
                let mut parts = Vec::new();
                for (protocol, ports) in [("TCP", ports(false)), ("UDP", ports(true))] {
                    if !ports.is_empty() {
                        parts.push(format!("{protocol} {}", and_list(&ports)));
                    }
                }
                if entries.contains(&Entry::Icmp) {
                    parts.push("ICMP".to_owned());
                }
                parts.join(", ")
            }
        }
    }
}

/// "a", "a and b", "a, b and c".
fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// A day of the week, Monday first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Day {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

impl Day {
    pub const ALL: [Day; 7] = [
        Day::Monday,
        Day::Tuesday,
        Day::Wednesday,
        Day::Thursday,
        Day::Friday,
        Day::Saturday,
        Day::Sunday,
    ];

    /// The day as nftables and the page write it: "Monday".
    pub fn name(self) -> &'static str {
        match self {
            Day::Monday => "Monday",
            Day::Tuesday => "Tuesday",
            Day::Wednesday => "Wednesday",
            Day::Thursday => "Thursday",
            Day::Friday => "Friday",
            Day::Saturday => "Saturday",
            Day::Sunday => "Sunday",
        }
    }

    /// The day `count` days later.
    pub fn after(self, count: usize) -> Day {
        Day::ALL[(self as usize + count) % 7]
    }
}

/// A time of day as minutes after midnight, written "09:30".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Minute(u16);

impl Minute {
    pub fn parse(text: &str) -> Result<Minute, String> {
        let wrong = || format!("'{text}' is not a time of day such as 09:30");
        let (hours, minutes) = text.split_once(':').ok_or_else(wrong)?;
        if hours.len() != 2 || minutes.len() != 2 {
            return Err(wrong());
        }
        let hours: u16 = hours
            .parse()
            .map_err(|error| format!("{}: {error}", wrong()))?;
        let minutes: u16 = minutes
            .parse()
            .map_err(|error| format!("{}: {error}", wrong()))?;
        if hours > 23 || minutes > 59 {
            return Err(wrong());
        }
        Ok(Minute(hours * 60 + minutes))
    }

    pub fn minutes(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Minute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.0 / 60, self.0 % 60)
    }
}

/// A time as the text `Minute` reads and writes.
mod minute_text {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::Minute;

    pub fn serialize<S: Serializer>(minute: &Minute, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(minute)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Minute, D::Error> {
        let text = String::deserialize(deserializer)?;
        Minute::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// When a rule applies: on the days it names, from `start` until `end`, in
/// the server's time zone. An `end` before `start` runs past midnight into
/// the next day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub days: BTreeSet<Day>,
    #[serde(with = "minute_text")]
    pub start: Minute,
    #[serde(with = "minute_text")]
    pub end: Minute,
}

impl Schedule {
    /// Checks that it names a day and covers some time.
    pub fn check(&self) -> Result<(), String> {
        if self.days.is_empty() {
            return Err("a schedule needs at least one day".to_owned());
        }
        if self.start == self.end {
            return Err(format!(
                "a schedule from {} until {} covers no time",
                self.start, self.end
            ));
        }
        Ok(())
    }

    /// "Monday to Friday from 09:00 until 17:00", "Monday and Friday from
    /// ...", or "every day from ...": three or more days in a row read as a
    /// range.
    pub fn describe(&self) -> String {
        let mut runs: Vec<Vec<Day>> = Vec::new();
        for day in Day::ALL.into_iter().filter(|day| self.days.contains(day)) {
            match runs.last_mut() {
                Some(run) if run.last().is_some_and(|last| last.after(1) == day) => run.push(day),
                Some(_) | None => runs.push(vec![day]),
            }
        }
        let named = match self.days.len() {
            7 => "every day".to_owned(),
            _ => {
                let parts: Vec<String> = runs
                    .iter()
                    .flat_map(|run| match run.len() {
                        3.. => vec![format!(
                            "{} to {}",
                            run[0].name(),
                            run[run.len() - 1].name()
                        )],
                        _ => run.iter().map(|day| day.name().to_owned()).collect(),
                    })
                    .collect();
                and_list(&parts)
            }
        };
        format!("{named} from {} until {}", self.start, self.end)
    }
}

/// What a rule does with the connections it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Deny,
}

impl Action {
    pub fn word(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Deny => "deny",
        }
    }
}

/// A setting of the environment that keeps a rule while it is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Keeper {
    /// Client isolation: the rule that denies every VPN client every other,
    /// on while CLIENT_TO_CLIENT is false.
    ClientToClient,
}

/// A rule: connections from `from` to `to` that `service` covers get
/// `action`, and their replies come back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: u64,
    pub action: Action,
    pub from: Address,
    pub to: Address,
    pub service: Service,
    /// Off, the firewall passes over the rule.
    pub enabled: bool,
    /// Whether each connection the rule matches goes on Live events.
    pub log: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
    /// The last day the rule is in force, written YYYY-MM-DD, in the
    /// server's time zone; none for a rule without an end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_day: Option<String>,
    /// The admins' note on the rule.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remark: String,
    /// The setting that keeps the rule while the environment sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept: Option<Keeper>,
    /// The admin who added it.
    pub by: String,
    /// When, in Unix seconds.
    pub created: u64,
}

impl Rule {
    /// "allow group staff to 10.10.0.0/24, TCP 443".
    pub fn describe(&self) -> String {
        format!("{} {}", self.action.word(), self.traffic())
    }

    /// The traffic the rule matches, without its action:
    /// "group staff to 10.10.0.0/24, TCP 443".
    pub fn traffic(&self) -> String {
        let mut words = format!(
            "{} to {}, {}",
            self.from.describe(),
            self.to.describe(),
            self.service.describe()
        );
        if let Some(schedule) = &self.schedule {
            words.push_str(&format!(", {}", schedule.describe()));
        }
        if let Some(last_day) = &self.last_day {
            words.push_str(&format!(", last day {last_day}"));
        }
        words
    }

    /// Whether the rule's last day is before `today`, written YYYY-MM-DD in
    /// the server's time zone. Days written that way sort as text.
    pub fn ended(&self, today: &str) -> bool {
        self.last_day
            .as_deref()
            .is_some_and(|last_day| last_day < today)
    }
}

/// A named set of networks, single addresses and domain names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkObject {
    pub name: String,
    #[serde(with = "network_list", default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<Network>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<Domain>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

impl NetworkObject {
    /// Its networks, then its domain names, each as an admin writes it.
    pub fn contents(&self) -> Vec<String> {
        let networks = self.networks.iter().map(ToString::to_string);
        networks
            .chain(self.domains.iter().map(ToString::to_string))
            .collect()
    }
}

/// Networks as a list of the text `Network` reads and writes.
mod network_list {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::net::Network;

    pub fn serialize<S: Serializer>(
        networks: &[Network],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let texts: Vec<String> = networks.iter().map(ToString::to_string).collect();
        texts.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Network>, D::Error> {
        let texts = Vec::<String>::deserialize(deserializer)?;
        texts
            .iter()
            .map(|text| Network::parse(text).map_err(serde::de::Error::custom))
            .collect()
    }
}

/// A named device: one address, typed in or found by a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub name: String,
    pub address: IpAddr,
    /// Its hardware address, where the container saw one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// A named set of protocols and ports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceObject {
    pub name: String,
    pub entries: Vec<Entry>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// A named set of addresses: networks, devices, domain names, other groups,
/// users and groups of VPN users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressGroup {
    pub name: String,
    pub members: Vec<Address>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// A named set of services and other service groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceGroup {
    pub name: String,
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// The rules in order and the objects they name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub rules: Vec<Rule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NetworkObject>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<Device>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceObject>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub address_groups: Vec<AddressGroup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_groups: Vec<ServiceGroup>,
}

/// What a name in the address namespace names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressObject<'a> {
    Network(&'a NetworkObject),
    Device(&'a Device),
    Group(&'a AddressGroup),
}

/// What a name in the service namespace names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceItem<'a> {
    Service(&'a ServiceObject),
    Group(&'a ServiceGroup),
}

impl Policy {
    /// The network, device or address group called `name`. Names are
    /// compared without regard to case.
    pub fn address_object(&self, name: &str) -> Option<AddressObject<'_>> {
        let same = |other: &str| other.eq_ignore_ascii_case(name);
        if let Some(network) = self.networks.iter().find(|object| same(&object.name)) {
            return Some(AddressObject::Network(network));
        }
        if let Some(device) = self.devices.iter().find(|object| same(&object.name)) {
            return Some(AddressObject::Device(device));
        }
        self.address_groups
            .iter()
            .find(|object| same(&object.name))
            .map(AddressObject::Group)
    }

    /// The service or service group called `name`.
    pub fn service_item(&self, name: &str) -> Option<ServiceItem<'_>> {
        let same = |other: &str| other.eq_ignore_ascii_case(name);
        if let Some(service) = self.services.iter().find(|object| same(&object.name)) {
            return Some(ServiceItem::Service(service));
        }
        self.service_groups
            .iter()
            .find(|object| same(&object.name))
            .map(ServiceItem::Group)
    }

    /// The id after every rule's here and in `other`, so a rule added to a
    /// draft never takes the id of one the applied policy still has.
    pub fn next_id(&self, other: &Policy) -> u64 {
        self.rules
            .iter()
            .chain(&other.rules)
            .map(|rule| rule.id)
            .max()
            .map_or(1, |last| last + 1)
    }

    /// Refuses a policy the firewall cannot enforce as written: a name that
    /// is not unique or not allowed, a name that names nothing, a group that
    /// contains itself, an empty object, a schedule that covers no time, a
    /// last day that is no date, two rules with one id, and a rule between an
    /// IPv4 and an IPv6 network.
    pub fn check(&self) -> Result<(), String> {
        let mut address_names = BTreeSet::new();
        let names = self
            .networks
            .iter()
            .map(|object| (&object.name, "network"))
            .chain(self.devices.iter().map(|object| (&object.name, "device")))
            .chain(
                self.address_groups
                    .iter()
                    .map(|object| (&object.name, "address group")),
            );
        for (name, kind) in names {
            check_object_name(name, kind)?;
            if !address_names.insert(name.to_ascii_lowercase()) {
                return Err(format!(
                    "two networks, devices or address groups are called '{name}'"
                ));
            }
        }
        let mut service_names = BTreeSet::new();
        let names = self
            .services
            .iter()
            .map(|object| (&object.name, "service"))
            .chain(
                self.service_groups
                    .iter()
                    .map(|object| (&object.name, "service group")),
            );
        for (name, kind) in names {
            check_object_name(name, kind)?;
            if !service_names.insert(name.to_ascii_lowercase()) {
                return Err(format!(
                    "two services or service groups are called '{name}'"
                ));
            }
        }
        for network in &self.networks {
            if network.networks.is_empty() && network.domains.is_empty() {
                return Err(format!(
                    "the network '{}' has no address and no domain name",
                    network.name
                ));
            }
        }
        for service in &self.services {
            if service.entries.is_empty() {
                return Err(format!("the service '{}' covers nothing", service.name));
            }
        }
        for group in &self.address_groups {
            if group.members.is_empty() {
                return Err(format!("the address group '{}' has no member", group.name));
            }
            for member in &group.members {
                match member {
                    Address::Anywhere | Address::Clients => {
                        return Err(format!(
                            "the address group '{}' cannot contain {}; a rule names it itself",
                            group.name,
                            member.describe()
                        ));
                    }
                    other => self
                        .check_address(other)
                        .map_err(|error| format!("the address group '{}': {error}", group.name))?,
                }
            }
            self.check_no_loop(&group.name)?;
        }
        for group in &self.service_groups {
            if group.members.is_empty() {
                return Err(format!("the service group '{}' has no member", group.name));
            }
            for member in &group.members {
                if self.service_item(member).is_none() {
                    return Err(format!(
                        "the service group '{}' names '{member}', which is no service or service group",
                        group.name
                    ));
                }
            }
            self.check_no_service_loop(&group.name)?;
        }
        let mut ids = BTreeSet::new();
        for rule in &self.rules {
            if !ids.insert(rule.id) {
                return Err(format!("two rules have the id {}", rule.id));
            }
            self.check_rule(rule)
                .map_err(|error| format!("rule {}: {error}", rule.id))?;
        }
        Ok(())
    }

    /// Refuses a rule that names nothing, has a schedule that covers no
    /// time or a last day that is no date, or runs between an IPv4 and an
    /// IPv6 network.
    pub fn check_rule(&self, rule: &Rule) -> Result<(), String> {
        self.check_address(&rule.from)?;
        self.check_address(&rule.to)?;
        match &rule.service {
            Service::Any => {}
            Service::Named(name) => {
                if self.service_item(name).is_none() {
                    return Err(format!("'{name}' is no service or service group"));
                }
            }
            Service::Entries(entries) => {
                if entries.is_empty() {
                    return Err("the rule's service covers nothing".to_owned());
                }
            }
        }
        if let Some(schedule) = &rule.schedule {
            schedule.check()?;
        }
        if let Some(last_day) = &rule.last_day {
            clock::date_start(last_day).map_err(|error| format!("the rule's last day: {error}"))?;
        }
        if let (Address::Network(source), Address::Network(destination)) = (&rule.from, &rule.to)
            && source.is_ipv4() != destination.is_ipv4()
        {
            return Err(format!(
                "{source} and {destination} are not both IPv4 or both IPv6"
            ));
        }
        Ok(())
    }

    fn check_address(&self, address: &Address) -> Result<(), String> {
        match address {
            Address::Anywhere | Address::Clients | Address::Network(_) | Address::Domain(_) => {
                Ok(())
            }
            Address::User(name) => vpnusers::check_name(name, "user name"),
            Address::Group(name) => vpnusers::check_name(name, "group name"),
            Address::Object(name) => match self.address_object(name) {
                Some(_object) => Ok(()),
                None => Err(format!("'{name}' is no network, device or address group")),
            },
        }
    }

    /// Refuses an address group that contains itself, directly or through
    /// other groups.
    fn check_no_loop(&self, start: &str) -> Result<(), String> {
        let mut path = vec![start.to_ascii_lowercase()];
        self.walk_address_group(start, &mut path)
    }

    fn walk_address_group(&self, name: &str, path: &mut Vec<String>) -> Result<(), String> {
        let Some(AddressObject::Group(group)) = self.address_object(name) else {
            return Ok(());
        };
        for member in &group.members {
            if let Address::Object(inner) = member {
                let key = inner.to_ascii_lowercase();
                if path.contains(&key) {
                    return Err(format!(
                        "the address group '{}' contains itself through '{inner}'",
                        path[0]
                    ));
                }
                path.push(key);
                self.walk_address_group(inner, path)?;
                path.pop();
            }
        }
        Ok(())
    }

    /// Refuses a service group that contains itself.
    fn check_no_service_loop(&self, start: &str) -> Result<(), String> {
        let mut path = vec![start.to_ascii_lowercase()];
        self.walk_service_group(start, &mut path)
    }

    fn walk_service_group(&self, name: &str, path: &mut Vec<String>) -> Result<(), String> {
        let Some(ServiceItem::Group(group)) = self.service_item(name) else {
            return Ok(());
        };
        for member in &group.members {
            let key = member.to_ascii_lowercase();
            if path.contains(&key) {
                return Err(format!(
                    "the service group '{}' contains itself through '{member}'",
                    path[0]
                ));
            }
            path.push(key);
            self.walk_service_group(member, path)?;
            path.pop();
        }
        Ok(())
    }

    /// Every protocol and port `service` covers, groups opened; none for
    /// any service.
    pub fn entries(&self, service: &Service) -> Option<BTreeSet<Entry>> {
        match service {
            Service::Any => None,
            Service::Entries(entries) => Some(entries.iter().cloned().collect()),
            Service::Named(name) => {
                let mut found = BTreeSet::new();
                let mut seen = BTreeSet::new();
                self.collect_entries(name, &mut found, &mut seen);
                Some(found)
            }
        }
    }

    fn collect_entries(
        &self,
        name: &str,
        found: &mut BTreeSet<Entry>,
        seen: &mut BTreeSet<String>,
    ) {
        if !seen.insert(name.to_ascii_lowercase()) {
            return;
        }
        match self.service_item(name) {
            Some(ServiceItem::Service(service)) => found.extend(service.entries.iter().cloned()),
            Some(ServiceItem::Group(group)) => {
                for member in &group.members {
                    self.collect_entries(member, found, seen);
                }
            }
            None => {}
        }
    }

    /// What `address` stands for, groups opened: its networks, single
    /// addresses and domain names, and the users and groups whose sessions it
    /// covers.
    pub fn members(&self, address: &Address) -> Members {
        let mut members = Members::default();
        let mut seen = BTreeSet::new();
        self.collect_members(address, &mut members, &mut seen);
        members
    }

    fn collect_members(
        &self,
        address: &Address,
        members: &mut Members,
        seen: &mut BTreeSet<String>,
    ) {
        match address {
            Address::Anywhere => members.anywhere = true,
            Address::Clients => members.clients = true,
            Address::User(name) => {
                members.users.insert(name.clone());
            }
            Address::Group(name) => {
                members.groups.insert(name.clone());
            }
            Address::Network(network) => {
                members.networks.insert(*network);
            }
            Address::Domain(domain) => {
                members.domains.insert(domain.clone());
            }
            Address::Object(name) => {
                if !seen.insert(name.to_ascii_lowercase()) {
                    return;
                }
                match self.address_object(name) {
                    Some(AddressObject::Network(object)) => {
                        members.networks.extend(object.networks.iter().copied());
                        members.domains.extend(object.domains.iter().cloned());
                    }
                    Some(AddressObject::Device(device)) => {
                        members.networks.insert(Network::host(device.address));
                    }
                    Some(AddressObject::Group(group)) => {
                        for member in &group.members {
                            self.collect_members(member, members, seen);
                        }
                    }
                    None => {}
                }
            }
        }
    }

    /// The rules and groups that name the address object `name`.
    pub fn uses_of_address(&self, name: &str) -> Vec<String> {
        let names_it = |address: &Address| matches!(address, Address::Object(other) if other.eq_ignore_ascii_case(name));
        let mut uses: Vec<String> = self
            .rules
            .iter()
            .filter(|rule| names_it(&rule.from) || names_it(&rule.to))
            .map(|rule| format!("rule {}", rule.id))
            .collect();
        uses.extend(
            self.address_groups
                .iter()
                .filter(|group| group.members.iter().any(names_it))
                .map(|group| format!("the address group '{}'", group.name)),
        );
        uses
    }

    /// The names, in lower case, of the address objects some rule names:
    /// each one a rule names, and every member of an address group among
    /// them, however deep.
    pub fn objects_in_rules(&self) -> BTreeSet<String> {
        let mut reached = BTreeSet::new();
        for rule in &self.rules {
            for end in [&rule.from, &rule.to] {
                self.collect_objects(end, &mut reached);
            }
        }
        reached
    }

    /// Whether an allow rule in force on `today` takes traffic from `user`,
    /// in `groups`: from anywhere, from every client, or from the user or one
    /// of the groups, directly or through an address group.
    pub fn allows_from(&self, user: &str, groups: &[String], today: &str) -> bool {
        self.allows(today, |from| {
            from.users.contains(user) || groups.iter().any(|group| from.groups.contains(group))
        })
    }

    /// Whether an allow rule in force on `today` takes traffic from every
    /// member of `group`: from anywhere, from every client, or from the
    /// group, directly or through an address group.
    pub fn allows_group(&self, group: &str, today: &str) -> bool {
        self.allows(today, |from| from.groups.contains(group))
    }

    /// Whether an allow rule in force on `today` takes traffic from
    /// anywhere, from every client, or from a source `named` picks out of its
    /// members.
    fn allows(&self, today: &str, named: impl Fn(&Members) -> bool) -> bool {
        self.allow_rules(today).any(|rule| {
            let from = self.members(&rule.from);
            from.anywhere || from.clients || named(&from)
        })
    }

    /// The allow rules that are on and whose last day has not passed on
    /// `today`.
    fn allow_rules(&self, today: &str) -> impl Iterator<Item = &Rule> {
        self.rules
            .iter()
            .filter(move |rule| rule.enabled && rule.action == Action::Allow && !rule.ended(today))
    }

    fn collect_objects(&self, address: &Address, reached: &mut BTreeSet<String>) {
        let Address::Object(name) = address else {
            return;
        };
        if !reached.insert(name.to_ascii_lowercase()) {
            return;
        }
        if let Some(AddressObject::Group(group)) = self.address_object(name) {
            for member in &group.members {
                self.collect_objects(member, reached);
            }
        }
    }

    /// The rules and groups that name the service or service group `name`.
    pub fn uses_of_service(&self, name: &str) -> Vec<String> {
        let named = |service: &Service| matches!(service, Service::Named(other) if other.eq_ignore_ascii_case(name));
        let mut uses: Vec<String> = self
            .rules
            .iter()
            .filter(|rule| named(&rule.service))
            .map(|rule| format!("rule {}", rule.id))
            .collect();
        uses.extend(
            self.service_groups
                .iter()
                .filter(|group| {
                    group
                        .members
                        .iter()
                        .any(|member| member.eq_ignore_ascii_case(name))
                })
                .map(|group| format!("the service group '{}'", group.name)),
        );
        uses
    }

    /// Whether a rule that is on names a user or a group, directly or
    /// through an address group, so the firewall follows sessions. A rule
    /// whose last day has passed counts too: the next connect or disconnect
    /// then takes it out of the firewall.
    pub fn follows_sessions(&self) -> bool {
        self.rules.iter().filter(|rule| rule.enabled).any(|rule| {
            [&rule.from, &rule.to].into_iter().any(|end| {
                let members = self.members(end);
                !members.users.is_empty() || !members.groups.is_empty()
            })
        })
    }

    /// The private addresses that count in `names` at `now` for the single
    /// names the allow rules in force on `today` lead to. A public address
    /// can be that of many sites, and a route to it would send the traffic of
    /// them all through the tunnel.
    pub fn named_hosts(&self, today: &str, names: &Table, now: u64) -> Hosts {
        let mut hosts = Hosts::new();
        for rule in self.allow_rules(today) {
            let to = self.members(&rule.to);
            if to.anywhere || to.clients {
                continue;
            }
            for domain in to.domains {
                let private: BTreeSet<IpAddr> = names
                    .counting(&domain, now)
                    .map(|(address, _given)| address)
                    .filter(|address| is_private(*address).is_ok_and(|private| private))
                    .collect();
                if domain.exact().is_some() && !private.is_empty() {
                    hosts.insert(domain, private);
                }
            }
        }
        hosts
    }

    /// The sources and destinations whose routes clients need, as
    /// site-to-site ends: those of each allow rule in force on `today`,
    /// objects opened and domain names as their addresses in `hosts`. A rule
    /// to anywhere or to every VPN client needs no route of its own, and a
    /// user's sessions take none as a destination.
    pub fn route_pairs(&self, today: &str, hosts: &Hosts) -> Vec<(End, End)> {
        let mut pairs = Vec::new();
        for rule in self.allow_rules(today) {
            let from = self.members(&rule.from);
            let to = self.members(&rule.to);
            if to.anywhere || to.clients {
                continue;
            }
            let sources: Vec<End> = match from.anywhere || from.clients {
                true => vec![End::Clients],
                false => from
                    .networks
                    .iter()
                    .map(|network| End::Network(*network))
                    .chain(from.users.iter().map(|user| End::User(user.clone())))
                    .chain(from.groups.iter().map(|group| End::Group(group.clone())))
                    .collect(),
            };
            let named = to.domains.iter().filter_map(|domain| hosts.get(domain));
            let destinations: Vec<End> = to
                .networks
                .iter()
                .copied()
                .chain(named.flatten().copied().map(Network::host))
                .map(End::Network)
                .chain(to.groups.iter().map(|group| End::Group(group.clone())))
                .collect();
            for source in &sources {
                for destination in &destinations {
                    pairs.push((source.clone(), destination.clone()));
                }
            }
        }
        pairs
    }
}

/// Removes the CLIENT_TO_CLIENT line from the panel's stored settings at
/// `path`, since the isolation rule now stores what it said; whether there was
/// one.
pub fn drop_stored_client_to_client(path: &Path) -> Result<bool, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| !line.starts_with("CLIENT_TO_CLIENT="))
        .collect();
    if kept.len() == text.lines().count() {
        return Ok(false);
    }
    let mut written = kept.join("\n");
    if !written.is_empty() {
        written.push('\n');
    }
    files::write_private(path, written.as_bytes())?;
    Ok(true)
}

/// What an address stands for once its groups are opened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Members {
    pub anywhere: bool,
    pub clients: bool,
    pub networks: BTreeSet<Network>,
    pub domains: BTreeSet<Domain>,
    pub users: BTreeSet<String>,
    pub groups: BTreeSet<String>,
}

/// Refuses an object name the page cannot show plainly: 1 to 64 letters,
/// digits, spaces, dots, underscores and hyphens, starting and ending with
/// a letter or digit.
pub fn check_object_name(name: &str, kind: &str) -> Result<(), String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || " ._-".contains(c);
    let edge = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    if name.is_empty()
        || name.len() > MAX_OBJECT_NAME
        || !name.chars().all(allowed)
        || !edge(name.chars().next())
        || !edge(name.chars().last())
    {
        return Err(format!(
            "'{name}' cannot name a {kind}: use 1 to {MAX_OBJECT_NAME} letters, digits, spaces, dots, \
             underscores and hyphens, starting and ending with a letter or digit"
        ));
    }
    Ok(())
}

/// CLIENT_TO_CLIENT as the container started with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientToClient {
    /// Whether VPN clients may connect to each other.
    pub on: bool,
    /// Whether the environment set it, which keeps the isolation rule.
    pub from_environment: bool,
}

/// The file's contents.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    version: u32,
    /// The policy the firewall enforces.
    applied: Policy,
    /// Who applied it, and when, in Unix seconds.
    applied_by: String,
    applied_at: u64,
    /// The admins' edits not applied yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    draft: Option<Policy>,
}

/// The applied policy and the draft, kept in a file.
#[derive(Debug)]
pub struct PolicyFile {
    path: PathBuf,
    saved: Saved,
}

impl PolicyFile {
    /// Reads the policy at `path`; none when there is no file.
    pub fn open(path: &Path) -> Result<Option<PolicyFile>, String> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let saved: Saved =
            serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
        if saved.version != VERSION {
            return Err(format!(
                "{}: the policy file has layout {}, and this panel reads layout {VERSION}",
                path.display(),
                saved.version
            ));
        }
        saved
            .applied
            .check()
            .map_err(|error| format!("{}: the applied policy: {error}", path.display()))?;
        if let Some(draft) = &saved.draft {
            draft
                .check()
                .map_err(|error| format!("{}: the draft: {error}", path.display()))?;
        }
        Ok(Some(PolicyFile {
            path: path.to_owned(),
            saved,
        }))
    }

    /// Reads the policy at `path`, or starts it when there is none: the
    /// rules of `sites` become allow rules, in their order, which leaves
    /// `sites` without rules; client isolation follows unless
    /// `client_to_client` is on; then a rule lets every VPN client connect
    /// anywhere. Either way the isolation rule then follows the
    /// environment, as `keep` does.
    pub fn open_or_start(
        path: &Path,
        sites: &mut Sites,
        client_to_client: ClientToClient,
        now: u64,
    ) -> Result<PolicyFile, String> {
        let mut file = match PolicyFile::open(path)? {
            Some(file) => file,
            None => {
                let applied = starting_policy(sites, client_to_client, now);
                applied.check()?;
                let file = PolicyFile {
                    path: path.to_owned(),
                    saved: Saved {
                        version: VERSION,
                        applied,
                        applied_by: PANEL.to_owned(),
                        applied_at: now,
                        draft: None,
                    },
                };
                file.save()?;
                sites.clear_rules()?;
                file
            }
        };
        file.keep(client_to_client, now)?;
        Ok(file)
    }

    /// The policy the firewall enforces.
    pub fn applied(&self) -> &Policy {
        &self.saved.applied
    }

    /// Who applied the enforced policy, and when.
    pub fn applied_by(&self) -> (&str, u64) {
        (&self.saved.applied_by, self.saved.applied_at)
    }

    /// The draft, if the admins have edits not applied yet.
    pub fn draft(&self) -> Option<&Policy> {
        self.saved.draft.as_ref()
    }

    /// Changes the draft with `change`, starting one from the applied
    /// policy when there is none, and saves it; the draft must pass
    /// `Policy::check` after the change, or nothing is kept.
    pub fn edit<T>(
        &mut self,
        change: impl FnOnce(&mut Policy, &Policy) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut draft = match &self.saved.draft {
            Some(draft) => draft.clone(),
            None => self.saved.applied.clone(),
        };
        let result = change(&mut draft, &self.saved.applied)?;
        draft.check()?;
        let before = self.saved.draft.replace(draft);
        if let Err(error) = self.save() {
            self.saved.draft = before;
            return Err(error);
        }
        Ok(result)
    }

    /// Makes the draft the applied policy, applied by `by` at `now`, and
    /// saves; the policy that was applied before. Without a draft there is
    /// nothing to apply.
    pub fn apply(&mut self, by: &str, now: u64) -> Result<Policy, String> {
        let Some(draft) = self.saved.draft.clone() else {
            return Err("there are no changes to apply".to_owned());
        };
        draft.check()?;
        let before = self.saved.clone();
        let previous = std::mem::replace(&mut self.saved.applied, draft);
        self.saved.draft = None;
        self.saved.applied_by = by.to_owned();
        self.saved.applied_at = now;
        if let Err(error) = self.save() {
            self.saved = before;
            return Err(error);
        }
        Ok(previous)
    }

    /// Puts back `previous`, the policy `apply` replaced, as the applied
    /// policy applied by `by` at `at`, when the firewall refused the new
    /// one; the refused policy becomes the draft again.
    pub fn restore(&mut self, previous: Policy, by: String, at: u64) -> Result<(), String> {
        let refused = std::mem::replace(&mut self.saved.applied, previous);
        self.saved.draft = Some(refused);
        self.saved.applied_by = by;
        self.saved.applied_at = at;
        self.save()
    }

    /// Drops the draft and saves; whether there was one.
    pub fn discard(&mut self) -> Result<bool, String> {
        let had = self.saved.draft.take();
        let dropped = had.is_some();
        if dropped && let Err(error) = self.save() {
            self.saved.draft = had;
            return Err(error);
        }
        Ok(dropped)
    }

    /// Makes the isolation rule follow CLIENT_TO_CLIENT while the
    /// environment sets it, in the applied policy and the draft: the rule
    /// denies every VPN client every other while the setting is off, and is
    /// turned off while it is on. A policy without the rule gets it above
    /// the first rule that lets every VPN client connect anywhere, or at the
    /// end. Saves when anything changed.
    pub fn keep(&mut self, client_to_client: ClientToClient, now: u64) -> Result<(), String> {
        if !client_to_client.from_environment {
            return Ok(());
        }
        let mut changed = keep_isolation(&mut self.saved.applied, client_to_client, now);
        let kept_id = self
            .saved
            .applied
            .rules
            .iter()
            .find(|rule| rule.kept.is_some())
            .map(|rule| rule.id);
        if let Some(draft) = &mut self.saved.draft {
            changed |= keep_isolation(draft, client_to_client, now);
            if let Some(id) = kept_id
                && !draft_has_id(&draft.rules, id)
                && let Some(rule) = draft.rules.iter_mut().find(|rule| rule.kept.is_some())
            {
                rule.id = id;
            }
        }
        match changed {
            true => self.save(),
            false => Ok(()),
        }
    }

    /// Writes the policy, making the panel's data directory when the first
    /// start gets to it before anything else has.
    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.saved)
            .map_err(|error| format!("the firewall policy could not be written: {error}"))?;
        if let Some(dir) = self.path.parent() {
            files::create_private_dir(dir)?;
        }
        files::write_private(&self.path, &text)
    }
}

/// Whether a rule in `rules` has the id `id`.
fn draft_has_id(rules: &[Rule], id: u64) -> bool {
    rules.iter().any(|rule| rule.id == id)
}

/// The policy a server starts with: `sites`' rules as allow rules, then
/// client isolation unless `client_to_client` is on, then every VPN client
/// to anywhere.
fn starting_policy(sites: &Sites, client_to_client: ClientToClient, now: u64) -> Policy {
    let mut rules: Vec<Rule> = sites
        .rules()
        .iter()
        .zip(1u64..)
        .map(|(rule, id)| Rule {
            id,
            action: Action::Allow,
            from: Address::of_site(&rule.from),
            to: Address::of_site(&rule.to),
            service: Service::Any,
            enabled: true,
            log: false,
            schedule: None,
            last_day: None,
            remark: "From the Sites page".to_owned(),
            kept: None,
            by: rule.by.clone(),
            created: rule.created,
        })
        .collect();
    let mut next = rules.len() as u64 + 1;
    if !client_to_client.on {
        rules.push(isolation_rule(next, client_to_client, now));
        next += 1;
    }
    rules.push(Rule {
        id: next,
        action: Action::Allow,
        from: Address::Clients,
        to: Address::Anywhere,
        service: Service::Any,
        enabled: true,
        log: false,
        schedule: None,
        last_day: None,
        remark: String::new(),
        kept: None,
        by: PANEL.to_owned(),
        created: now,
    });
    Policy {
        rules,
        ..Policy::default()
    }
}

/// The rule that keeps VPN clients from each other, on while
/// CLIENT_TO_CLIENT is off.
fn isolation_rule(id: u64, client_to_client: ClientToClient, now: u64) -> Rule {
    Rule {
        id,
        action: Action::Deny,
        from: Address::Clients,
        to: Address::Clients,
        service: Service::Any,
        enabled: !client_to_client.on,
        log: false,
        schedule: None,
        last_day: None,
        remark: String::new(),
        kept: client_to_client
            .from_environment
            .then_some(Keeper::ClientToClient),
        by: PANEL.to_owned(),
        created: now,
    }
}

/// Makes `policy`'s isolation rule what the environment's
/// CLIENT_TO_CLIENT says, keeping its id, position, author, remark and
/// logging; whether anything changed.
fn keep_isolation(policy: &mut Policy, client_to_client: ClientToClient, now: u64) -> bool {
    let isolates = |rule: &Rule| {
        rule.kept == Some(Keeper::ClientToClient)
            || (rule.action == Action::Deny
                && rule.from == Address::Clients
                && rule.to == Address::Clients
                && rule.service == Service::Any
                && rule.schedule.is_none()
                && rule.last_day.is_none())
    };
    match policy.rules.iter().position(isolates) {
        Some(index) => {
            let old = &policy.rules[index];
            let mut wanted = isolation_rule(old.id, client_to_client, old.created);
            wanted.by = old.by.clone();
            wanted.remark = old.remark.clone();
            wanted.log = old.log;
            let changed = *old != wanted;
            policy.rules[index] = wanted;
            changed
        }
        None => {
            let id = policy.next_id(&Policy::default());
            let starting = policy.rules.iter().position(|rule| {
                rule.action == Action::Allow
                    && rule.from == Address::Clients
                    && rule.to == Address::Anywhere
            });
            let at = match starting {
                Some(index) => index,
                None => policy.rules.len(),
            };
            policy
                .rules
                .insert(at, isolation_rule(id, client_to_client, now));
            true
        }
    }
}

/// The changes a draft makes to the applied policy, for the preview Apply
/// shows: each line names a rule or an object.
pub fn changes(applied: &Policy, draft: &Policy) -> Vec<String> {
    let mut lines = Vec::new();
    let before: BTreeMap<u64, &Rule> = applied.rules.iter().map(|rule| (rule.id, rule)).collect();
    let after: BTreeMap<u64, &Rule> = draft.rules.iter().map(|rule| (rule.id, rule)).collect();
    for (id, rule) in &before {
        if !after.contains_key(id) {
            lines.push(format!("Removes rule {id}: {}", rule.describe()));
        }
    }
    for (index, rule) in draft.rules.iter().enumerate() {
        match before.get(&rule.id) {
            None => lines.push(format!(
                "Adds rule {} at position {}: {}",
                rule.id,
                index + 1,
                rule.describe()
            )),
            Some(old) => {
                let mut what = Vec::new();
                if old.enabled != rule.enabled {
                    what.push(match rule.enabled {
                        true => "turns it on".to_owned(),
                        false => "turns it off".to_owned(),
                    });
                }
                if old.describe() != rule.describe() {
                    what.push(format!("makes it {}", rule.describe()));
                }
                if old.log != rule.log {
                    what.push(match rule.log {
                        true => "logs its matches".to_owned(),
                        false => "stops logging".to_owned(),
                    });
                }
                if old.remark != rule.remark {
                    what.push("changes its remark".to_owned());
                }
                if !what.is_empty() {
                    lines.push(format!("Changes rule {}: {}", rule.id, what.join("; ")));
                }
            }
        }
    }
    let kept_order: Vec<u64> = applied
        .rules
        .iter()
        .map(|rule| rule.id)
        .filter(|id| after.contains_key(id))
        .collect();
    let new_order: Vec<u64> = draft
        .rules
        .iter()
        .map(|rule| rule.id)
        .filter(|id| before.contains_key(id))
        .collect();
    let added_inside = draft
        .rules
        .iter()
        .enumerate()
        .any(|(index, rule)| !before.contains_key(&rule.id) && index + 1 < draft.rules.len());
    if kept_order != new_order || added_inside {
        let order: Vec<String> = draft.rules.iter().map(|rule| rule.id.to_string()).collect();
        lines.push(format!("Puts the rules in the order {}", order.join(", ")));
    }
    object_changes(
        &mut lines,
        "network",
        named(&applied.networks, |object| &object.name),
        named(&draft.networks, |object| &object.name),
    );
    object_changes(
        &mut lines,
        "device",
        named(&applied.devices, |object| &object.name),
        named(&draft.devices, |object| &object.name),
    );
    object_changes(
        &mut lines,
        "service",
        named(&applied.services, |object| &object.name),
        named(&draft.services, |object| &object.name),
    );
    object_changes(
        &mut lines,
        "address group",
        named(&applied.address_groups, |object| &object.name),
        named(&draft.address_groups, |object| &object.name),
    );
    object_changes(
        &mut lines,
        "service group",
        named(&applied.service_groups, |object| &object.name),
        named(&draft.service_groups, |object| &object.name),
    );
    lines
}

/// Objects by their name, lowercased, each with its name as written.
fn named<T>(objects: &[T], name: impl Fn(&T) -> &String) -> BTreeMap<String, (&String, &T)> {
    objects
        .iter()
        .map(|object| (name(object).to_ascii_lowercase(), (name(object), object)))
        .collect()
}

/// Adds a line for each object of `kind` that `after` adds, changes or
/// removes against `before`.
fn object_changes<T: PartialEq>(
    lines: &mut Vec<String>,
    kind: &str,
    before: BTreeMap<String, (&String, &T)>,
    after: BTreeMap<String, (&String, &T)>,
) {
    for (key, (name, object)) in &after {
        match before.get(key) {
            None => lines.push(format!("Adds the {kind} '{name}'")),
            Some((_old_name, old)) => {
                if *old != *object {
                    lines.push(format!("Changes the {kind} '{name}'"));
                }
            }
        }
    }
    for (key, (name, _object)) in &before {
        if !after.contains_key(key) {
            lines.push(format!("Removes the {kind} '{name}'"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::tests::{domain, given};
    use crate::testdir::TestDir;

    fn net(text: &str) -> Network {
        Network::parse(text).unwrap()
    }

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
            created: 1_000,
        }
    }

    const ISOLATED: ClientToClient = ClientToClient {
        on: false,
        from_environment: false,
    };

    /// The day on the server in tests without a last day.
    const TODAY: &str = "2026-12-24";

    #[test]
    fn ports_read_a_port_and_a_range_and_refuse_the_rest() {
        assert_eq!(
            Ports::parse("443").unwrap(),
            Ports {
                first: 443,
                last: 443
            }
        );
        assert_eq!(Ports::parse("8000-8080").unwrap().to_string(), "8000-8080");
        for wrong in ["0", "65536", "90-80", "", "http", "1-", "-5"] {
            assert!(Ports::parse(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn times_read_hours_and_minutes() {
        assert_eq!(Minute::parse("09:30").unwrap().minutes(), 570);
        assert_eq!(Minute::parse("23:59").unwrap().to_string(), "23:59");
        for wrong in ["24:00", "9:30", "09:60", "0930", ""] {
            assert!(Minute::parse(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn the_file_layout_reads_back_what_it_wrote() {
        let policy = Policy {
            rules: vec![Rule {
                service: Service::Entries(vec![
                    Entry::Tcp(Ports::parse("443").unwrap()),
                    Entry::Udp(Ports::parse("500-501").unwrap()),
                    Entry::Icmp,
                ]),
                schedule: Some(Schedule {
                    days: [Day::Monday, Day::Friday].into_iter().collect(),
                    start: Minute::parse("22:00").unwrap(),
                    end: Minute::parse("06:00").unwrap(),
                }),
                last_day: Some("2026-12-31".to_owned()),
                log: true,
                remark: "night backups".to_owned(),
                ..rule(
                    1,
                    Action::Allow,
                    Address::Group("ops".to_owned()),
                    Address::Object("NAS".to_owned()),
                )
            }],
            devices: vec![Device {
                name: "NAS".to_owned(),
                address: "10.0.0.5".parse().unwrap(),
                mac: Some("00:11:22:33:44:55".to_owned()),
                note: String::new(),
            }],
            ..Policy::default()
        };
        let text = serde_json::to_string_pretty(&policy).unwrap();
        assert!(text.contains("\"tcp\": \"443\""), "{text}");
        assert!(text.contains("\"start\": \"22:00\""), "{text}");
        assert!(text.contains("\"friday\""), "{text}");
        assert!(text.contains("\"last_day\": \"2026-12-31\""), "{text}");
        assert_eq!(serde_json::from_str::<Policy>(&text).unwrap(), policy);
        policy.check().unwrap();
        assert_eq!(
            policy.rules[0].describe(),
            "allow group ops to NAS, TCP 443, UDP 500-501, ICMP, Monday and Friday from 22:00 until 06:00, last day 2026-12-31"
        );
        let open = rule(2, Action::Allow, Address::Clients, Address::Anywhere);
        let text = serde_json::to_string(&open).unwrap();
        assert!(!text.contains("last_day"), "{text}");
    }

    #[test]
    fn a_rule_is_in_force_through_its_last_day_and_then_allows_nothing() {
        let mut policy = Policy {
            rules: vec![Rule {
                last_day: Some("2026-12-31".to_owned()),
                ..rule(
                    1,
                    Action::Allow,
                    Address::User("sam".to_owned()),
                    Address::Network(net("10.0.0.0/8")),
                )
            }],
            ..Policy::default()
        };
        policy.check().unwrap();
        for (today, ended) in [
            ("2026-12-30", false),
            ("2026-12-31", false),
            ("2027-01-01", true),
        ] {
            assert_eq!(policy.rules[0].ended(today), ended, "{today}");
            assert_eq!(policy.allows_from("sam", &[], today), !ended, "{today}");
            let pairs = policy.route_pairs(today, &Hosts::new());
            assert_eq!(pairs.is_empty(), ended, "{today}");
        }
        assert!(policy.follows_sessions());
        policy.rules[0].from = Address::Clients;
        assert!(policy.allows_group("staff", "2026-12-31"));
        assert!(!policy.allows_group("staff", "2027-01-01"));
        policy.rules[0].last_day = None;
        assert!(policy.allows_group("staff", "2027-01-01"));
        for wrong in ["2026-02-30", "31.12.2026", "2026-1-1", ""] {
            policy.rules[0].last_day = Some(wrong.to_owned());
            let refusal = policy.check().unwrap_err();
            assert!(
                refusal.starts_with("rule 1: the rule's last day: "),
                "{refusal}"
            );
        }
    }

    #[test]
    fn names_are_unique_without_regard_to_case_and_must_name_something() {
        let mut policy = Policy {
            networks: vec![NetworkObject {
                name: "Office".to_owned(),
                networks: vec![net("10.1.0.0/16")],
                domains: Vec::new(),
                note: String::new(),
            }],
            devices: vec![Device {
                name: "office".to_owned(),
                address: "10.1.0.9".parse().unwrap(),
                mac: None,
                note: String::new(),
            }],
            ..Policy::default()
        };
        assert!(policy.check().unwrap_err().contains("'office'"));
        policy.devices[0].name = "Printer".to_owned();
        policy.check().unwrap();
        policy.rules.push(rule(
            1,
            Action::Allow,
            Address::Clients,
            Address::Object("printers".to_owned()),
        ));
        assert!(
            policy
                .check()
                .unwrap_err()
                .contains("no network, device or address group")
        );
        policy.rules[0].to = Address::Object("PRINTER".to_owned());
        policy.check().unwrap();
        let long = "x".repeat(65);
        for wrong in ["", " lead", "trail ", "semi;colon", long.as_str()] {
            assert!(check_object_name(wrong, "network").is_err(), "{wrong}");
        }
        check_object_name("Head office 2", "network").unwrap();
    }

    #[test]
    fn a_rule_and_a_network_name_domains() {
        let every = domain("*.example.com");
        let mut policy = Policy {
            networks: vec![NetworkObject {
                name: "Wiki".to_owned(),
                networks: Vec::new(),
                domains: vec![domain("wiki.example.net")],
                note: String::new(),
            }],
            address_groups: vec![AddressGroup {
                name: "Sites".to_owned(),
                members: vec![
                    Address::Domain(every.clone()),
                    Address::Object("wiki".to_owned()),
                ],
                note: String::new(),
            }],
            rules: vec![rule(
                1,
                Action::Allow,
                Address::Clients,
                Address::Domain(every.clone()),
            )],
            ..Policy::default()
        };
        policy.check().unwrap();
        let text = serde_json::to_string(&policy).unwrap();
        assert!(
            text.contains(r#""to":{"domain":"*.example.com"}"#),
            "{text}"
        );
        assert!(
            text.contains(r#"{"name":"Wiki","domains":["wiki.example.net"]}"#),
            "{text}"
        );
        assert_eq!(serde_json::from_str::<Policy>(&text).unwrap(), policy);
        assert_eq!(
            policy.rules[0].describe(),
            "allow every VPN client to domain *.example.com, any service"
        );
        assert_eq!(
            policy.members(&Address::Object("sites".to_owned())),
            Members {
                domains: [every, domain("wiki.example.net")].into(),
                ..Members::default()
            }
        );
        assert!(policy.route_pairs(TODAY, &Hosts::new()).is_empty());
        policy.networks[0].domains.clear();
        assert_eq!(
            policy.check().unwrap_err(),
            "the network 'Wiki' has no address and no domain name"
        );
    }

    #[test]
    fn a_single_name_in_an_allow_rule_gives_routes_to_its_private_addresses() {
        let one = domain("files.example.com");
        let every = domain("*.example.com");
        let mut names = Table::new();
        for (domain, address, until) in [
            (&one, "10.0.0.5", 200),
            (&one, "10.0.0.6", 100),
            (&one, "203.0.113.5", 200),
            (&one, "fd00::5", 200),
            (&every, "10.0.0.7", 200),
        ] {
            let given = given("files.example.com", 50, until);
            names.note(domain, address.parse().unwrap(), given);
        }
        let staff = Address::Group("staff".to_owned());
        let mut policy = Policy {
            rules: vec![
                rule(1, Action::Allow, staff, Address::Domain(one)),
                rule(2, Action::Allow, Address::Clients, Address::Domain(every)),
            ],
            ..Policy::default()
        };
        let route = |network: &str| {
            let destination = End::Network(net(network));
            (End::Group("staff".to_owned()), destination)
        };
        let hosts = policy.named_hosts(TODAY, &names, 100);
        assert_eq!(
            policy.route_pairs(TODAY, &hosts),
            [route("10.0.0.5/32"), route("fd00::5/128")]
        );
        policy.rules[0].action = Action::Deny;
        assert!(policy.route_pairs(TODAY, &hosts).is_empty());
        assert!(policy.named_hosts(TODAY, &names, 100).is_empty());
    }

    #[test]
    fn groups_that_contain_themselves_are_refused() {
        let group = |name: &str, member: &str| AddressGroup {
            name: name.to_owned(),
            members: vec![Address::Object(member.to_owned())],
            note: String::new(),
        };
        let policy = Policy {
            address_groups: vec![group("a", "b"), group("b", "c"), group("c", "A")],
            ..Policy::default()
        };
        assert!(policy.check().unwrap_err().contains("contains itself"));
        let services = Policy {
            services: vec![ServiceObject {
                name: "web".to_owned(),
                entries: vec![Entry::Tcp(Ports::parse("443").unwrap())],
                note: String::new(),
            }],
            service_groups: vec![
                ServiceGroup {
                    name: "front".to_owned(),
                    members: vec!["web".to_owned(), "back".to_owned()],
                    note: String::new(),
                },
                ServiceGroup {
                    name: "back".to_owned(),
                    members: vec!["front".to_owned()],
                    note: String::new(),
                },
            ],
            ..Policy::default()
        };
        assert!(services.check().unwrap_err().contains("contains itself"));
    }

    #[test]
    fn members_open_groups_and_entries_open_service_groups() {
        let policy = Policy {
            networks: vec![NetworkObject {
                name: "lab".to_owned(),
                networks: vec![net("10.2.0.0/24")],
                domains: Vec::new(),
                note: String::new(),
            }],
            devices: vec![Device {
                name: "nas".to_owned(),
                address: "10.0.0.5".parse().unwrap(),
                mac: None,
                note: String::new(),
            }],
            address_groups: vec![
                AddressGroup {
                    name: "inner".to_owned(),
                    members: vec![
                        Address::Object("nas".to_owned()),
                        Address::User("sam".to_owned()),
                    ],
                    note: String::new(),
                },
                AddressGroup {
                    name: "outer".to_owned(),
                    members: vec![
                        Address::Object("inner".to_owned()),
                        Address::Object("lab".to_owned()),
                        Address::Group("staff".to_owned()),
                    ],
                    note: String::new(),
                },
            ],
            services: vec![ServiceObject {
                name: "web".to_owned(),
                entries: vec![
                    Entry::Tcp(Ports::parse("80").unwrap()),
                    Entry::Tcp(Ports::parse("443").unwrap()),
                ],
                note: String::new(),
            }],
            service_groups: vec![ServiceGroup {
                name: "all web".to_owned(),
                members: vec!["web".to_owned()],
                note: String::new(),
            }],
            ..Policy::default()
        };
        policy.check().unwrap();
        let members = policy.members(&Address::Object("outer".to_owned()));
        assert_eq!(
            members.networks,
            [net("10.0.0.5/32"), net("10.2.0.0/24")]
                .into_iter()
                .collect()
        );
        assert_eq!(members.users, ["sam".to_owned()].into_iter().collect());
        assert_eq!(members.groups, ["staff".to_owned()].into_iter().collect());
        assert!(!members.anywhere && !members.clients);
        assert_eq!(
            policy
                .entries(&Service::Named("ALL WEB".to_owned()))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(policy.entries(&Service::Any), None);
        assert_eq!(policy.uses_of_address("NAS"), ["the address group 'inner'"]);
        assert_eq!(
            policy.uses_of_service("web"),
            ["the service group 'all web'"]
        );
        assert!(policy.objects_in_rules().is_empty());
        let mut used = policy.clone();
        used.rules.push(rule(
            1,
            Action::Allow,
            Address::Object("Inner".to_owned()),
            Address::Anywhere,
        ));
        assert_eq!(
            used.objects_in_rules(),
            ["inner", "nas"].map(str::to_owned).into_iter().collect()
        );
        assert!(used.allows_from("sam", &[], TODAY));
        assert!(!used.allows_from("alex", &[], TODAY));
        assert!(!policy.allows_from("sam", &["staff".to_owned()], TODAY));
        assert!(!used.allows_group("staff", TODAY));
        let mut denied = policy.clone();
        denied
            .rules
            .push(rule(1, Action::Deny, Address::Clients, Address::Anywhere));
        assert!(!denied.allows_group("staff", TODAY));
        assert!(!denied.allows_from("sam", &[], TODAY));
        used.rules.push(rule(
            2,
            Action::Allow,
            Address::Object("outer".to_owned()),
            Address::Anywhere,
        ));
        assert!(used.allows_group("staff", TODAY));
        assert!(!used.allows_group("lab", TODAY));
        assert!(used.allows_from("alex", &["staff".to_owned()], TODAY));
    }

    #[test]
    fn a_rule_between_families_and_an_empty_schedule_are_refused() {
        let policy = Policy::default();
        let mut between = rule(
            1,
            Action::Allow,
            Address::Network(net("10.0.0.0/8")),
            Address::Network(net("fd00::/64")),
        );
        assert!(
            policy
                .check_rule(&between)
                .unwrap_err()
                .contains("both IPv4")
        );
        between.to = Address::Network(net("192.168.0.0/16"));
        policy.check_rule(&between).unwrap();
        between.schedule = Some(Schedule {
            days: BTreeSet::new(),
            start: Minute::parse("09:00").unwrap(),
            end: Minute::parse("17:00").unwrap(),
        });
        assert!(
            policy
                .check_rule(&between)
                .unwrap_err()
                .contains("at least one day")
        );
        between.schedule = Some(Schedule {
            days: [Day::Sunday].into_iter().collect(),
            start: Minute::parse("09:00").unwrap(),
            end: Minute::parse("09:00").unwrap(),
        });
        assert!(policy.check_rule(&between).unwrap_err().contains("no time"));
    }

    #[test]
    fn a_new_policy_starts_from_the_site_rules_isolation_and_one_rule_to_anywhere() {
        let dir = TestDir::new();
        let mut sites = Sites::open(&dir.path().join("site-rules.json")).unwrap();
        sites
            .add(
                End::Group("staff".to_owned()),
                End::Network(net("10.10.0.0/24")),
                "alex",
                500,
            )
            .unwrap();
        sites
            .add(End::Clients, End::Group("lab".to_owned()), "sam", 600)
            .unwrap();
        sites.set_egress("branch", true).unwrap();
        let path = dir.path().join("firewall-policy.json");
        let file = PolicyFile::open_or_start(&path, &mut sites, ISOLATED, 9_000).unwrap();
        let described: Vec<String> = file.applied().rules.iter().map(Rule::describe).collect();
        assert_eq!(
            described,
            [
                "allow group staff to 10.10.0.0/24, any service",
                "allow every VPN client to group lab, any service",
                "deny every VPN client to every VPN client, any service",
                "allow every VPN client to anywhere, any service",
            ]
        );
        assert_eq!(file.applied().rules[0].by, "alex");
        assert_eq!(file.applied().rules[3].by, PANEL);
        assert_eq!(file.applied().rules[2].kept, None);
        assert!(file.draft().is_none());
        let sites = Sites::open(&dir.path().join("site-rules.json")).unwrap();
        assert!(sites.rules().is_empty());
        assert!(sites.egress("branch"));
        let again = PolicyFile::open(&path).unwrap().unwrap();
        assert_eq!(again.applied(), file.applied());
    }

    #[test]
    fn with_client_to_client_on_the_new_policy_has_no_isolation_rule() {
        let dir = TestDir::new();
        let mut sites = Sites::open(&dir.path().join("site-rules.json")).unwrap();
        let open = ClientToClient {
            on: true,
            from_environment: false,
        };
        let file =
            PolicyFile::open_or_start(&dir.path().join("p.json"), &mut sites, open, 1).unwrap();
        assert_eq!(file.applied().rules.len(), 1);
        assert_eq!(
            file.applied().rules[0].describe(),
            "allow every VPN client to anywhere, any service"
        );
    }

    #[test]
    fn the_first_start_makes_the_directory_it_writes_the_policy_in() {
        let dir = TestDir::new();
        let mut sites = Sites::open(&dir.path().join("site-rules.json")).unwrap();
        let path = dir.path().join("panel").join("firewall-policy.json");
        PolicyFile::open_or_start(&path, &mut sites, ISOLATED, 1).unwrap();
        assert!(path.exists());
    }

    #[test]
    fn the_environment_keeps_the_isolation_rule_and_lets_it_go_when_unset() {
        let dir = TestDir::new();
        let path = dir.path().join("firewall-policy.json");
        let mut sites = Sites::open(&dir.path().join("site-rules.json")).unwrap();
        let set_off = ClientToClient {
            on: false,
            from_environment: true,
        };
        let mut file = PolicyFile::open_or_start(&path, &mut sites, set_off, 1).unwrap();
        assert_eq!(file.applied().rules[0].kept, Some(Keeper::ClientToClient));
        assert!(file.applied().rules[0].enabled);
        let id = file.applied().rules[0].id;
        file.edit(|draft, _applied| {
            draft.rules.retain(|rule| rule.id != id);
            Ok(())
        })
        .unwrap();
        let set_on = ClientToClient {
            on: true,
            from_environment: true,
        };
        let file = PolicyFile::open_or_start(&path, &mut sites, set_on, 2).unwrap();
        let applied = &file.applied().rules[0];
        assert_eq!(
            (applied.id, applied.enabled, applied.kept),
            (id, false, Some(Keeper::ClientToClient))
        );
        let draft = &file.draft().unwrap().rules[0];
        assert_eq!((draft.id, draft.enabled), (id, false));
        let unset = ClientToClient {
            on: false,
            from_environment: false,
        };
        let mut file = PolicyFile::open_or_start(&path, &mut sites, unset, 3).unwrap();
        file.edit(|draft, _applied| {
            draft.rules[0].enabled = true;
            draft.rules[0].remark = "kept by hand".to_owned();
            Ok(())
        })
        .unwrap();
        assert!(file.draft().unwrap().rules[0].enabled);
    }

    #[test]
    fn edits_go_to_a_draft_until_applied_and_a_bad_edit_keeps_nothing() {
        let dir = TestDir::new();
        let path = dir.path().join("firewall-policy.json");
        let mut sites = Sites::open(&dir.path().join("site-rules.json")).unwrap();
        let mut file = PolicyFile::open_or_start(&path, &mut sites, ISOLATED, 1).unwrap();
        let applied = file.applied().clone();
        let refused = file.edit(|draft, _applied| {
            draft.rules[0].to = Address::Object("nowhere".to_owned());
            Ok(())
        });
        assert!(refused.unwrap_err().contains("nowhere"));
        assert!(file.draft().is_none());
        let id = file
            .edit(|draft, applied| {
                let id = draft.next_id(applied);
                draft.rules.insert(
                    0,
                    rule(
                        id,
                        Action::Deny,
                        Address::Group("guests".to_owned()),
                        Address::Network(net("10.0.0.0/8")),
                    ),
                );
                Ok(id)
            })
            .unwrap();
        assert_eq!(id, 3);
        assert_eq!(file.applied(), &applied);
        assert_eq!(file.draft().unwrap().rules[0].id, 3);
        assert_eq!(
            changes(file.applied(), file.draft().unwrap()),
            [
                "Adds rule 3 at position 1: deny group guests to 10.0.0.0/8, any service",
                "Puts the rules in the order 3, 1, 2",
            ]
        );
        let reopened = PolicyFile::open(&path).unwrap().unwrap();
        assert_eq!(reopened.draft(), file.draft());
        let previous = file.apply("sam", 50).unwrap();
        assert_eq!(previous, applied);
        assert_eq!(file.applied_by(), ("sam", 50));
        assert!(file.draft().is_none());
        assert_eq!(file.applied().rules[0].id, 3);
        file.restore(previous, PANEL.to_owned(), 1).unwrap();
        assert_eq!(file.applied(), &applied);
        assert_eq!(file.draft().unwrap().rules[0].id, 3);
        assert!(file.discard().unwrap());
        assert!(!file.discard().unwrap());
        assert!(file.apply("sam", 60).unwrap_err().contains("no changes"));
    }

    #[test]
    fn changes_name_each_rule_and_object_a_draft_alters() {
        let applied = Policy {
            rules: vec![
                rule(
                    1,
                    Action::Allow,
                    Address::Clients,
                    Address::Network(net("10.0.0.0/8")),
                ),
                rule(2, Action::Allow, Address::Clients, Address::Anywhere),
            ],
            services: vec![ServiceObject {
                name: "web".to_owned(),
                entries: vec![Entry::Tcp(Ports::parse("443").unwrap())],
                note: String::new(),
            }],
            ..Policy::default()
        };
        let mut draft = applied.clone();
        draft.rules[1].last_day = Some("2026-12-31".to_owned());
        assert_eq!(
            changes(&applied, &draft),
            [
                "Changes rule 2: makes it allow every VPN client to anywhere, any service, last day 2026-12-31"
            ]
        );
        draft.rules[0].enabled = false;
        draft.rules[0].log = true;
        draft.rules.remove(1);
        draft.services[0]
            .entries
            .push(Entry::Tcp(Ports::parse("80").unwrap()));
        draft.devices.push(Device {
            name: "nas".to_owned(),
            address: "10.0.0.5".parse().unwrap(),
            mac: None,
            note: String::new(),
        });
        assert_eq!(
            changes(&applied, &draft),
            [
                "Removes rule 2: allow every VPN client to anywhere, any service",
                "Changes rule 1: turns it off; logs its matches",
                "Adds the device 'nas'",
                "Changes the service 'web'",
            ]
        );
        assert!(changes(&applied, &applied).is_empty());
    }

    #[test]
    fn a_damaged_or_newer_file_is_an_error() {
        let dir = TestDir::new();
        let path = dir.path().join("firewall-policy.json");
        files::write_private(
            &path,
            br#"{"version":2,"applied":{"rules":[]},"applied_by":"a","applied_at":1}"#,
        )
        .unwrap();
        assert!(PolicyFile::open(&path).unwrap_err().contains("layout 2"));
        files::write_private(
            &path,
            br#"{"version":1,"applied":{"rules":[{"id":1,"action":"allow","from":"clients","to":{"object":"x"},"service":"any","enabled":true,"log":false,"by":"a","created":1}]},"applied_by":"a","applied_at":1}"#,
        )
        .unwrap();
        assert!(PolicyFile::open(&path).unwrap_err().contains("rule 1"));
        assert!(
            PolicyFile::open(&dir.path().join("missing.json"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn days_wrap_round_the_week() {
        assert_eq!(Day::Sunday.after(1), Day::Monday);
        assert_eq!(Day::Friday.after(3), Day::Monday);
        let schedule = Schedule {
            days: Day::ALL.into_iter().collect(),
            start: Minute::parse("08:00").unwrap(),
            end: Minute::parse("18:00").unwrap(),
        };
        assert_eq!(schedule.describe(), "every day from 08:00 until 18:00");
    }

    #[test]
    fn a_schedule_names_three_days_in_a_row_as_a_range() {
        let on = |days: &[Day]| Schedule {
            days: days.iter().copied().collect(),
            start: Minute::parse("09:00").unwrap(),
            end: Minute::parse("17:00").unwrap(),
        };
        use Day::*;
        assert_eq!(
            on(&[Monday, Tuesday, Wednesday, Thursday, Friday]).describe(),
            "Monday to Friday from 09:00 until 17:00"
        );
        assert_eq!(
            on(&[Monday, Tuesday, Thursday, Saturday, Sunday]).describe(),
            "Monday, Tuesday, Thursday, Saturday and Sunday from 09:00 until 17:00"
        );
        assert_eq!(
            on(&[Monday, Tuesday, Wednesday, Friday, Saturday, Sunday]).describe(),
            "Monday to Wednesday and Friday to Sunday from 09:00 until 17:00"
        );
    }

    #[test]
    fn a_service_names_each_protocol_once() {
        let port = |text: &str| Ports::parse(text).unwrap();
        let service = Service::Entries(vec![
            Entry::Tcp(port("22")),
            Entry::Udp(port("53")),
            Entry::Tcp(port("80")),
            Entry::Icmp,
            Entry::Tcp(port("8000-8080")),
        ]);
        assert_eq!(service.describe(), "TCP 22, 80 and 8000-8080, UDP 53, ICMP");
        let two = Service::Entries(vec![Entry::Tcp(port("22")), Entry::Tcp(port("443"))]);
        assert_eq!(two.describe(), "TCP 22 and 443");
    }
}
