//! The panel's search: how well what an admin typed matches each page,
//! heading, setting, object and piece of live data the panel shows, where
//! each hit jumps to, and the order hits are listed in.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::domains::Domain;
use crate::events::{Logged, What};
use crate::ipsec::Tunnel;
use crate::neighbors::Neighbor;
use crate::net::Network;
use crate::occtl::Session;
use crate::overrides::Owner;
use crate::policy::{Address, Policy, Service};
use crate::protocol::ClientCertificate;
use crate::scan::Found;
use crate::server_settings::{self, SPECS};
use crate::store::Role;
use crate::vpnusers::VpnUser;

/// Points for a title equal to the query, case aside, and for an address,
/// network, hardware address or number the query writes.
const EXACT: u32 = 100;
/// Points for a network covering the address or network the query writes.
const COVERING: u32 = 80;
/// Points for a title that starts with the query.
const PREFIX: u32 = 70;
/// Points for an address or network inside the network the query writes.
const INSIDE: u32 = 60;
/// Points for a title with a word that starts with the query.
const WORD: u32 = 50;
/// Points for a title containing the query anywhere else.
const ANYWHERE: u32 = 30;
/// How far below a match a place that names it ranks.
const REFERENCE: u32 = 10;

/// What a hit is, in the order ties are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Page,
    Heading,
    Setting,
    Device,
    Neighbor,
    Found,
    User,
    Group,
    Network,
    AddressGroup,
    Service,
    ServiceGroup,
    Rule,
    Site,
    Tunnel,
    Admin,
    Certificate,
    Session,
    Event,
}

impl Kind {
    /// The kind as the search's drop-down labels a hit.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Page => "Page",
            Kind::Heading => "Section",
            Kind::Setting => "Setting",
            Kind::Device => "Device",
            Kind::Neighbor => "Neighbor",
            Kind::Found => "Scan result",
            Kind::User => "VPN user",
            Kind::Group => "Group",
            Kind::Network => "Network",
            Kind::AddressGroup => "Address group",
            Kind::Service => "Service",
            Kind::ServiceGroup => "Service group",
            Kind::Rule => "Rule",
            Kind::Site => "Site",
            Kind::Tunnel => "IPsec tunnel",
            Kind::Admin => "Admin",
            Kind::Certificate => "Certificate",
            Kind::Session => "Session",
            Kind::Event => "Live events",
        }
    }
}

/// A place a search found, and how well it matched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hit {
    pub kind: Kind,
    pub title: String,
    /// A line under the title saying where or what it is.
    pub detail: String,
    /// Where following it goes, with the row's fragment when it has one.
    pub href: String,
    pub score: u32,
}

/// How well `title` matches `query`, case aside: 100 when they are equal,
/// 70 when the title starts with it, 50 when a word of it does, 30 when the
/// title contains it anywhere; none when it does not contain it.
pub fn score(title: &str, query: &str) -> Option<u32> {
    let title = title.to_lowercase();
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return None;
    }
    if title == query {
        Some(EXACT)
    } else if title.starts_with(&query) {
        Some(PREFIX)
    } else if title
        .split(|c: char| !c.is_alphanumeric())
        .any(|word| word.starts_with(&query))
    {
        Some(WORD)
    } else if title.contains(&query) {
        Some(ANYWHERE)
    } else {
        None
    }
}

/// Lists `hits` best first: by score, then by kind, then by title.
pub fn rank(hits: &mut [Hit]) {
    hits.sort_by(|one, other| {
        other
            .score
            .cmp(&one.score)
            .then(one.kind.cmp(&other.kind))
            .then(one.title.cmp(&other.title))
    });
}

/// The id a row has so a hit can jump to it: `kind`, a colon, then
/// `name` with ASCII letters, digits, dots and colons kept, a space as "+",
/// and every other byte as "_" and two hexadecimal digits. No two names of
/// a kind share an id, and no other id the panel's pages use contains a colon.
pub fn anchor(kind: impl AsRef<str>, name: impl AsRef<str>) -> String {
    let mut id = format!("{}:", kind.as_ref());
    for c in name.as_ref().chars() {
        match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | ':' => id.push(c),
            ' ' => id.push('+'),
            other => {
                let mut bytes = [0u8; 4];
                for byte in other.encode_utf8(&mut bytes).bytes() {
                    id.push_str(&format!("_{byte:02x}"));
                }
            }
        }
    }
    id
}

/// The best of `points`.
fn best<const N: usize>(points: [Option<u32>; N]) -> Option<u32> {
    points.into_iter().flatten().max()
}

/// The points of a place that names a match of `points`.
fn referring(points: u32) -> u32 {
    points.saturating_sub(REFERENCE)
}

/// `count` and its noun: "1 member", "3 members".
fn counted(count: usize, one: &str, many: &str) -> String {
    match count {
        1 => format!("1 {one}"),
        count => format!("{count} {many}"),
    }
}

/// Whether `query` writes an address for which `test` is true.
fn writes_address(query: &str, test: impl Fn(IpAddr) -> bool) -> bool {
    query.trim().parse::<IpAddr>().is_ok_and(test)
}

/// Whether `query` writes a network, with its prefix, for which `test`
/// is true.
fn writes_network(query: &str, test: impl Fn(&Network) -> bool) -> bool {
    let query = query.trim();
    query.contains('/') && Network::parse(query).is_ok_and(|typed| test(&typed))
}

/// Whether every address of `inner` is in `outer`.
fn within(inner: &Network, outer: &Network) -> bool {
    let (first, last) = inner.edges();
    outer.contains(first) && outer.contains(last)
}

/// How well `address` matches what `query` writes: 100 when it writes the
/// address, 60 when it writes a network containing it.
fn address_shape(address: IpAddr, query: &str) -> Option<u32> {
    let address = address.to_canonical();
    if writes_address(query, |typed| typed.to_canonical() == address) {
        Some(EXACT)
    } else if writes_network(query, |typed| typed.contains(address)) {
        Some(INSIDE)
    } else {
        None
    }
}

/// How well `address` matches `query`: by its text, or by what the query
/// writes.
fn address_points(address: IpAddr, query: &str) -> Option<u32> {
    best([
        score(&address.to_canonical().to_string(), query),
        address_shape(address, query),
    ])
}

/// How well `written` matches `query`: by its text, and when it writes an
/// address, as that address matches what the query writes.
fn written_points(written: &str, query: &str) -> Option<u32> {
    let reaches = |points: &u32| {
        written
            .parse::<IpAddr>()
            .is_ok_and(|address| address_shape(address, query) == Some(*points))
    };
    best([
        score(written, query),
        [EXACT, INSIDE].into_iter().find(reaches),
    ])
}

/// How well `network` matches `query`: by its text; 100 when the query
/// writes the network, 80 when it writes an address or a network inside
/// it, 60 when it writes a network containing it.
fn network_points(network: &Network, query: &str) -> Option<u32> {
    let shape = if writes_network(query, |typed| typed.edges() == network.edges()) {
        Some(EXACT)
    } else if writes_address(query, |typed| network.contains(typed))
        || writes_network(query, |typed| within(typed, network))
    {
        Some(COVERING)
    } else if writes_network(query, |typed| within(network, typed)) {
        Some(INSIDE)
    } else {
        None
    };
    best([score(&network.to_string(), query), shape])
}

/// How well `domain` matches `query`: by its text, or 80 when it covers the
/// name the query writes.
fn domain_points(domain: &Domain, query: &str) -> Option<u32> {
    let typed = query.trim().trim_end_matches('.').to_ascii_lowercase();
    best([
        score(&domain.to_string(), query),
        domain.covers(&typed).then_some(COVERING),
    ])
}

/// The twelve hexadecimal digits, lowercase, of the hardware address `text`
/// writes, bare or in groups between colons, hyphens or dots.
fn mac_digits(text: &str) -> Option<String> {
    let text = text.trim();
    let digits: String = text
        .chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let written = text
        .chars()
        .all(|c| c.is_ascii_hexdigit() || ":-.".contains(c));
    (written && digits.len() == 12).then_some(digits)
}

/// How well the hardware address `mac` matches `query`: by its text, or 100
/// when the query writes the same address some other way.
fn mac_points(mac: &str, query: &str) -> Option<u32> {
    let same = mac_digits(query).is_some_and(|typed| mac_digits(mac) == Some(typed));
    best([score(mac, query), same.then_some(EXACT)])
}

/// Whether `query` writes the number `number`: bare, after "#", or after
/// "rule ".
fn writes_number(query: &str, number: u64) -> bool {
    let query = query.trim().to_lowercase();
    let digits = match query.strip_prefix('#') {
        Some(digits) => digits,
        None => match query.strip_prefix("rule ") {
            Some(digits) => digits.trim(),
            None => query.as_str(),
        },
    };
    digits.parse::<u64>().is_ok_and(|typed| typed == number)
}

/// A page, tab or section heading of the panel, as a search finds it.
struct Place {
    title: &'static str,
    /// Where it is: its group in the menu, or its page and tab.
    within: &'static str,
    href: &'static str,
    /// Whether only owners can open it.
    owners: bool,
}

const fn place(
    title: &'static str,
    within: &'static str,
    href: &'static str,
    owners: bool,
) -> Place {
    Place {
        title,
        within,
        href,
        owners,
    }
}

/// The panel's pages, as its menu lists them, and their tabs.
const PAGES: [Place; 27] = [
    place("Dashboard", "Monitor", "/", false),
    place("Sessions", "Monitor", "/sessions", false),
    place("Live events", "Monitor", "/events", false),
    place("Alerts", "Monitor", "/alerts", false),
    place("VPN users", "Access", "/users", false),
    place("Groups", "Access", "/groups", false),
    place("Bans", "Access", "/bans", false),
    place("Sites", "Access", "/sites", false),
    place("Firewall", "Access", "/firewall", false),
    place("Addresses", "Firewall", "/firewall?tab=addresses", false),
    place("Devices", "Firewall", "/firewall?tab=devices", false),
    place("Services", "Firewall", "/firewall?tab=services", false),
    place("Apps", "Access", "/web-apps", false),
    place("Settings", "Server", "/settings", true),
    place("Failover", "Server", "/failover", true),
    place("Servers", "Server", "/servers", false),
    place(
        "Sessions on every server",
        "Servers",
        "/servers/sessions",
        false,
    ),
    place(
        "VPN users on every server",
        "Servers",
        "/servers/users",
        false,
    ),
    place(
        "Firewall rules of every server",
        "Servers",
        "/servers/firewall",
        false,
    ),
    place(
        "Blocks on every server",
        "Servers",
        "/servers/blocks",
        false,
    ),
    place("Keys and certificates", "Server", "/certificates", false),
    place("Admins", "Access", "/admins", true),
    place("Identity providers", "Access", "/identity-providers", true),
    place("Audit log", "Monitor", "/audit", true),
    place("Log streaming", "Monitor", "/log-streaming", true),
    place("API", "Server", "/api", false),
    place("Your account", "User menu", "/account", false),
];

/// The section headings every admin who opens their page sees, besides the
/// Settings page's tabs, which `setting_hits` finds.
const HEADINGS: [Place; 39] = [
    place("Connected sessions", "Dashboard", "/#chart-sessions", false),
    place("Throughput, Mbps", "Dashboard", "/#chart-throughput", false),
    place("Recent events", "Dashboard", "/#recent-title", false),
    place("What alerts you", "Alerts", "/alerts#topics-title", false),
    place("Where alerts go", "Alerts", "/alerts#channels-title", false),
    place("Mail server", "Alerts", "/alerts#mail-title", false),
    place("Banned addresses", "Bans", "/bans#banned-title", false),
    place(
        "Addresses with ban points",
        "Bans",
        "/bans#points-title",
        false,
    ),
    place("Firewall blocklist", "Bans", "/bans#blocks-title", false),
    place("CrowdSec", "Bans", "/bans/crowdsec#crowdsec-title", false),
    place(
        "Countries",
        "Bans",
        "/bans/countries#countries-title",
        false,
    ),
    place(
        "Failed sign-ins by country",
        "Bans",
        "/bans/countries#by-country-title",
        false,
    ),
    place(
        "Country database",
        "Bans",
        "/bans/countries#database-title",
        false,
    ),
    place(
        "Location checks",
        "Bans",
        "/bans/locations#locations-title",
        false,
    ),
    place(
        "Attack protection",
        "Bans",
        "/bans/attacks#attack-title",
        false,
    ),
    place(
        "Accounts",
        "Bans, Attack protection",
        "/bans/attacks#attack-accounts-title",
        false,
    ),
    place(
        "Protected rules",
        "Firewall",
        "/firewall#protected-title",
        false,
    ),
    place("Rules", "Firewall", "/firewall#rules-title", false),
    place(
        "Networks",
        "Firewall, Addresses",
        "/firewall?tab=addresses#network-title",
        false,
    ),
    place(
        "Devices",
        "Firewall, Addresses",
        "/firewall?tab=addresses#device-title",
        false,
    ),
    place(
        "Address groups",
        "Firewall, Addresses",
        "/firewall?tab=addresses#address_group-title",
        false,
    ),
    place(
        "Network scan",
        "Firewall, Devices",
        "/firewall?tab=devices#scan-title",
        false,
    ),
    place(
        "Seen on the server's networks",
        "Firewall, Devices",
        "/firewall?tab=devices#neighbors-title",
        false,
    ),
    place(
        "Connected VPN clients",
        "Firewall, Devices",
        "/firewall?tab=devices#clients-title",
        false,
    ),
    place(
        "Service groups",
        "Firewall, Services",
        "/firewall?tab=services#service_group-title",
        false,
    ),
    place("IPsec tunnels", "Sites", "/sites#tunnels-title", false),
    place(
        "Key exchange",
        "Keys and certificates",
        "/certificates#kx-title",
        false,
    ),
    place(
        "VPN users' certificates",
        "Keys and certificates",
        "/certificates#clients-title",
        false,
    ),
    place("Admin groups", "Servers", "/servers#groups-title", true),
    place(
        "Tokens",
        "Settings, Metrics",
        "/settings/metrics#metrics-tokens-title",
        true,
    ),
    place(
        "Rules",
        "Settings, Intrusion detection",
        "/settings/intrusion-detection#ids-rules-title",
        true,
    ),
    place(
        "Muted signatures",
        "Settings, Intrusion detection",
        "/settings/intrusion-detection#ids-muted-title",
        true,
    ),
    place(
        "Back up this server",
        "Settings, Backups",
        "/settings/backups#backup-title",
        true,
    ),
    place(
        "Restore a backup",
        "Settings, Backups",
        "/settings/backups#restore-title",
        true,
    ),
    place("Password", "Your account", "/account#password-title", false),
    place(
        "Authenticator app",
        "Your account",
        "/account#app-title",
        false,
    ),
    place("Passkeys", "Your account", "/account#passkeys-title", false),
    place("Vacation", "Your account", "/account#vacation-title", false),
    place(
        "Where you are signed in",
        "Your account",
        "/account#sessions-title",
        false,
    ),
];

/// The pages, tabs and section headings that match `query` by title, of
/// those an owner, or when `owner` is false any admin, can open.
pub fn page_hits(query: &str, owner: bool) -> Vec<Hit> {
    let pages = PAGES.iter().map(|page| (Kind::Page, page));
    let headings = HEADINGS.iter().map(|heading| (Kind::Heading, heading));
    pages
        .chain(headings)
        .filter(|(_kind, place)| owner || !place.owners)
        .filter_map(|(kind, place)| {
            score(place.title, query).map(|score| Hit {
                kind,
                title: place.title.to_owned(),
                detail: place.within.to_owned(),
                href: place.href.to_owned(),
                score,
            })
        })
        .collect()
}

/// The Settings page's tabs that match `query` by title, and its settings
/// that match by label or by variable name. Only owners open the page.
pub fn setting_hits(query: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut tabs: Vec<&str> = Vec::new();
    for spec in SPECS {
        let slug = server_settings::section_slug(spec.section);
        if !tabs.contains(&spec.section) {
            tabs.push(spec.section);
            if let Some(found) = score(spec.section, query) {
                hits.push(Hit {
                    kind: Kind::Heading,
                    title: spec.section.to_owned(),
                    detail: "Settings".to_owned(),
                    href: format!("/settings/{slug}"),
                    score: found,
                });
            }
        }
        if let Some(found) = best([score(spec.label, query), score(spec.name, query)]) {
            hits.push(Hit {
                kind: Kind::Setting,
                title: spec.label.to_owned(),
                detail: format!("Settings, {}", spec.section),
                href: format!("/settings/{slug}#{}", spec.field_anchor()),
                score: found,
            });
        }
    }
    hits
}

/// The address the Firewall page's Addresses tab shows the row `id` at.
fn addresses_tab(id: &str) -> String {
    format!("/firewall?tab=addresses#{id}")
}

/// The address the Firewall page's Services tab shows the row `id` at.
fn services_tab(id: &str) -> String {
    format!("/firewall?tab=services#{id}")
}

/// The address the Firewall page's Devices tab shows the row `id` at.
fn devices_tab(id: &str) -> String {
    format!("/firewall?tab=devices#{id}")
}

/// How well what a rule or address group names matches `query`: an object
/// by the points `objects` has for its name in lowercase, a user or group
/// by name, and a network or a domain by what the query writes.
fn member_points(address: &Address, objects: &BTreeMap<String, u32>, query: &str) -> Option<u32> {
    match address {
        Address::Object(name) => objects.get(&name.to_lowercase()).copied(),
        Address::User(name) | Address::Group(name) => score(name, query),
        Address::Network(network) => network_points(network, query),
        Address::Domain(domain) => domain_points(domain, query),
        Address::Anywhere | Address::Clients => None,
    }
}

/// The objects and rules of `policy`, the policy the Firewall page shows,
/// that match `query`.
///
/// A device matches by its name, address and hardware address, a network
/// object by its name, networks and domain names, and an address group by its
/// name; an address group containing a match ranks 10 below it, and a group
/// containing that group 10 lower again. Services and service groups match
/// the same way by name. A rule matches by its number and remark, and 10
/// below the best object, user, group, network, domain or service it names.
pub fn policy_hits(policy: &Policy, query: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut objects: BTreeMap<String, u32> = BTreeMap::new();
    for device in &policy.devices {
        let mac = device.mac.as_deref().and_then(|mac| mac_points(mac, query));
        let found = best([
            score(&device.name, query),
            address_points(device.address, query),
            mac,
        ]);
        let Some(found) = found else {
            continue;
        };
        objects.insert(device.name.to_lowercase(), found);
        hits.push(Hit {
            kind: Kind::Device,
            title: device.name.clone(),
            detail: device.address.to_string(),
            href: addresses_tab(&anchor("device", &device.name)),
            score: found,
        });
    }
    for object in &policy.networks {
        let by_network = object
            .networks
            .iter()
            .filter_map(|network| network_points(network, query))
            .max();
        let by_domain = object
            .domains
            .iter()
            .filter_map(|domain| domain_points(domain, query))
            .max();
        let Some(found) = best([score(&object.name, query), by_network, by_domain]) else {
            continue;
        };
        objects.insert(object.name.to_lowercase(), found);
        hits.push(Hit {
            kind: Kind::Network,
            title: object.name.clone(),
            detail: object.contents().join(", "),
            href: addresses_tab(&anchor("network", &object.name)),
            score: found,
        });
    }
    // Each address group's points, by its name in lowercase, and the member
    // that earned them when its own name did not.
    let mut groups: BTreeMap<String, (u32, Option<String>)> = BTreeMap::new();
    for group in &policy.address_groups {
        if let Some(found) = score(&group.name, query) {
            objects.insert(group.name.to_lowercase(), found);
            groups.insert(group.name.to_lowercase(), (found, None));
        }
    }
    let mut grew = true;
    while grew {
        grew = false;
        for group in &policy.address_groups {
            let contained = group
                .members
                .iter()
                .filter_map(|member| {
                    member_points(member, &objects, query).map(|found| (referring(found), member))
                })
                .max_by_key(|(found, _member)| *found);
            let Some((found, member)) = contained else {
                continue;
            };
            let key = group.name.to_lowercase();
            let known = objects.get(&key).copied();
            if found > 0 && known.is_none_or(|known| found > known) {
                objects.insert(key.clone(), found);
                groups.insert(key, (found, Some(member.describe())));
                grew = true;
            }
        }
    }
    for group in &policy.address_groups {
        let Some((found, member)) = groups.get(&group.name.to_lowercase()) else {
            continue;
        };
        let detail = match member {
            Some(member) => format!("Contains {member}"),
            None => "Address group".to_owned(),
        };
        hits.push(Hit {
            kind: Kind::AddressGroup,
            title: group.name.clone(),
            detail,
            href: addresses_tab(&anchor("address_group", &group.name)),
            score: *found,
        });
    }
    let mut services: BTreeMap<String, u32> = BTreeMap::new();
    for service in &policy.services {
        let Some(found) = score(&service.name, query) else {
            continue;
        };
        services.insert(service.name.to_lowercase(), found);
        hits.push(Hit {
            kind: Kind::Service,
            title: service.name.clone(),
            detail: "Service".to_owned(),
            href: services_tab(&anchor("service", &service.name)),
            score: found,
        });
    }
    for group in &policy.service_groups {
        let contained = group
            .members
            .iter()
            .filter_map(|member| {
                services
                    .get(&member.to_lowercase())
                    .map(|found| (referring(*found), member))
            })
            .filter(|(found, _member)| *found > 0)
            .max_by_key(|(found, _member)| *found)
            .map(|(found, member)| (found, format!("Contains {member}")));
        let own = score(&group.name, query).map(|found| (found, "Service group".to_owned()));
        let Some((found, detail)) = [contained, own]
            .into_iter()
            .flatten()
            .max_by_key(|(found, _detail)| *found)
        else {
            continue;
        };
        services.insert(group.name.to_lowercase(), found);
        hits.push(Hit {
            kind: Kind::ServiceGroup,
            title: group.name.clone(),
            detail,
            href: services_tab(&anchor("service_group", &group.name)),
            score: found,
        });
    }
    for rule in &policy.rules {
        let ends = [&rule.from, &rule.to]
            .into_iter()
            .filter_map(|end| member_points(end, &objects, query))
            .max()
            .map(referring);
        let service = match &rule.service {
            Service::Named(name) => services.get(&name.to_lowercase()).copied().map(referring),
            Service::Any | Service::Entries(_) => None,
        };
        let number = writes_number(query, rule.id).then_some(EXACT);
        let found = best([number, score(&rule.remark, query), ends, service]);
        let Some(found) = found.filter(|found| *found > 0) else {
            continue;
        };
        hits.push(Hit {
            kind: Kind::Rule,
            title: format!("Rule {}", rule.id),
            detail: rule.describe(),
            href: format!("/firewall#{}", anchor("rule", rule.id.to_string())),
            score: found,
        });
    }
    hits
}

/// The VPN users that match `query` by name or by an email the panel keeps
/// for them. `emails` has each user's addresses by name.
pub fn user_hits(
    users: &[VpnUser],
    emails: &BTreeMap<String, Vec<String>>,
    query: &str,
) -> Vec<Hit> {
    users
        .iter()
        .filter_map(|user| {
            let by_email = emails
                .get(&user.name)
                .into_iter()
                .flatten()
                .filter_map(|email| score(email, query))
                .max();
            let found = best([score(&user.name, query), by_email])?;
            let detail = match user.groups.as_slice() {
                [] => "In no group".to_owned(),
                groups => format!("In {}", groups.join(", ")),
            };
            Some(Hit {
                kind: Kind::User,
                title: user.name.clone(),
                detail,
                href: format!("/users#{}", anchor("user", &user.name)),
                score: found,
            })
        })
        .collect()
}

/// The VPN groups that match `query` by name, and 10 lower, those containing a
/// user it matches by name. `groups` has each group's members by name.
pub fn group_hits(groups: &BTreeMap<String, Vec<String>>, query: &str) -> Vec<Hit> {
    groups
        .iter()
        .filter_map(|(name, members)| {
            let contained = members
                .iter()
                .filter_map(|member| score(member, query).map(|found| (referring(found), member)))
                .max_by_key(|(found, _member)| *found)
                .map(|(found, member)| (found, format!("Contains {member}")));
            let own = score(name, query)
                .map(|found| (found, counted(members.len(), "member", "members")));
            let (found, detail) = [contained, own]
                .into_iter()
                .flatten()
                .max_by_key(|(found, _detail)| *found)?;
            Some(Hit {
                kind: Kind::Group,
                title: name.clone(),
                detail,
                href: format!("/groups#{}", anchor("group", name)),
                score: found,
            })
        })
        .collect()
}

/// The admins that match `query` by name. `admins` has each admin's name
/// and role.
pub fn admin_hits(admins: &[(&str, Role)], query: &str) -> Vec<Hit> {
    admins
        .iter()
        .filter_map(|(name, role)| {
            let found = score(name, query)?;
            let role = match role {
                Role::Owner => "Owner",
                Role::Operator => "Operator",
                Role::Viewer => "Viewer",
            };
            Some(Hit {
                kind: Kind::Admin,
                title: (*name).to_owned(),
                detail: role.to_owned(),
                href: format!("/admins#{}", anchor("admin", name)),
                score: found,
            })
        })
        .collect()
}

/// The sites that match `query` by name or by a network they publish.
/// `publishers` has each user or group and a network it publishes.
pub fn site_hits(publishers: &[(Owner, String, Network)], query: &str) -> Vec<Hit> {
    let mut sites: Vec<(Owner, &str, Vec<&Network>)> = Vec::new();
    for (owner, name, network) in publishers {
        match sites
            .iter_mut()
            .find(|(known, known_name, _networks)| known == owner && *known_name == name.as_str())
        {
            Some((_owner, _name, networks)) => networks.push(network),
            None => sites.push((*owner, name.as_str(), vec![network])),
        }
    }
    sites
        .into_iter()
        .filter_map(|(owner, name, networks)| {
            let by_network = networks
                .iter()
                .filter_map(|network| network_points(network, query))
                .max();
            let found = best([score(name, query), by_network])?;
            let written: Vec<String> = networks.iter().map(ToString::to_string).collect();
            Some(Hit {
                kind: Kind::Site,
                title: name.to_owned(),
                detail: format!("Publishes {}", written.join(", ")),
                href: format!("/sites#{}", anchor(format!("{}_site", owner.noun()), name)),
                score: found,
            })
        })
        .collect()
}

/// The IPsec tunnels that match `query` by name, by where their gateway is or
/// by a network behind it.
pub fn tunnel_hits(tunnels: &[Tunnel], query: &str) -> Vec<Hit> {
    tunnels
        .iter()
        .filter_map(|tunnel| {
            let by_address = tunnel
                .gateways
                .iter()
                .filter_map(|gateway| score(&gateway.address, query))
                .max();
            let by_network = tunnel
                .networks
                .iter()
                .filter_map(|network| network_points(network, query))
                .max();
            let found = best([score(&tunnel.name, query), by_address, by_network])?;
            Some(Hit {
                kind: Kind::Tunnel,
                title: tunnel.name.clone(),
                detail: tunnel.gateway(),
                href: format!("/sites/tunnels/{}", tunnel.id),
                score: found,
            })
        })
        .collect()
}

/// The VPN users' client certificates that match `query` by serial number,
/// and 10 lower, by the user they were issued to.
pub fn certificate_hits(certificates: &[ClientCertificate], query: &str) -> Vec<Hit> {
    certificates
        .iter()
        .filter_map(|certificate| {
            let found = best([
                score(&certificate.serial, query),
                score(&certificate.user, query).map(referring),
            ])?;
            let detail = match certificate.revoked.is_some() {
                true => format!("Revoked certificate {}", certificate.serial),
                false => format!("Certificate {}", certificate.serial),
            };
            Some(Hit {
                kind: Kind::Certificate,
                title: certificate.user.clone(),
                detail,
                href: format!(
                    "/certificates#{}",
                    anchor("certificate", &certificate.serial)
                ),
                score: found,
            })
        })
        .collect()
}

/// The connected sessions that match `query` by their tunnel addresses or
/// the address they connected from, and 10 lower, by their user.
pub fn session_hits(sessions: &[Session], query: &str) -> Vec<Hit> {
    sessions
        .iter()
        .filter_map(|session| {
            let own = [&session.vpn_ipv4, &session.vpn_ipv6, &session.remote_ip]
                .into_iter()
                .flatten()
                .filter_map(|written| written_points(written, query))
                .max();
            let by_user = score(&session.user, query).map(referring);
            let found = best([own, by_user])?;
            let from = match &session.remote_ip {
                Some(from) => format!("Connected from {from}"),
                None => "Connected".to_owned(),
            };
            Some(Hit {
                kind: Kind::Session,
                title: session.user.clone(),
                detail: from,
                href: format!("/sessions#{}", anchor("session", session.id.to_string())),
                score: found,
            })
        })
        .collect()
}

/// The neighbor table's entries that match `query` by address or hardware
/// address.
pub fn neighbor_hits(neighbors: &[Neighbor], query: &str) -> Vec<Hit> {
    neighbors
        .iter()
        .filter_map(|neighbor| {
            let found = best([
                address_points(neighbor.address, query),
                mac_points(&neighbor.mac, query),
            ])?;
            let address = neighbor.address.to_string();
            Some(Hit {
                kind: Kind::Neighbor,
                title: address.clone(),
                detail: format!("Hardware address {}", neighbor.mac),
                href: devices_tab(&anchor("neighbor", &address)),
                score: found,
            })
        })
        .collect()
}

/// The hosts the last scan found that match `query` by their address,
/// NetBIOS name or reverse DNS name.
pub fn found_hits(found: &[Found], query: &str) -> Vec<Hit> {
    found
        .iter()
        .filter_map(|host| {
            let names = [&host.netbios_name, &host.dns_name]
                .into_iter()
                .flatten()
                .filter_map(|name| score(name, query))
                .max();
            let points = best([address_points(host.address, query), names])?;
            let address = host.address.to_string();
            let title = match (&host.netbios_name, &host.dns_name) {
                (Some(name), _) | (None, Some(name)) => name.clone(),
                (None, None) => address.clone(),
            };
            Some(Hit {
                kind: Kind::Found,
                title,
                detail: format!("Found by the scan at {address}"),
                href: devices_tab(&anchor("found", &address)),
                score: points,
            })
        })
        .collect()
}

/// The users, groups, addresses and alert signatures an event names.
fn event_values(what: &What) -> Vec<&str> {
    match what {
        What::Connected {
            user,
            group,
            from,
            vpn_ipv4,
            vpn_ipv6,
            ..
        } => [
            Some(user.as_str()),
            group.as_deref(),
            from.as_deref(),
            vpn_ipv4.as_deref(),
            vpn_ipv6.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect(),
        What::Disconnected { user, from, .. }
        | What::SignInFailed { user, from }
        | What::LocationUnchecked { user, from, .. } => [Some(user.as_str()), from.as_deref()]
            .into_iter()
            .flatten()
            .collect(),
        What::Banned { address, .. } => vec![address.as_str()],
        What::LocationRefused { user, from, .. } | What::LocationFlagged { user, from, .. } => {
            vec![user.as_str(), from.as_str()]
        }
        What::DeviceRefused {
            user, from, group, ..
        } => [Some(user.as_str()), from.as_deref(), Some(group.as_str())]
            .into_iter()
            .flatten()
            .collect(),
        What::Protection {
            user, admin, from, ..
        } => [user.as_deref(), admin.as_deref(), from.as_deref()]
            .into_iter()
            .flatten()
            .collect(),
        What::FirewallMatch { user, from, to, .. } => {
            [user.as_deref(), Some(from.as_str()), Some(to.as_str())]
                .into_iter()
                .flatten()
                .collect()
        }
        What::IntrusionAlert {
            signature,
            user,
            from,
            to,
            ..
        } => [
            Some(signature.as_str()),
            user.as_deref(),
            Some(from.as_str()),
            Some(to.as_str()),
        ]
        .into_iter()
        .flatten()
        .collect(),
    }
}

/// The users, groups, addresses and alert signatures the kept events name
/// that match `query`: a hit each, 10 below a match of its own, counting the
/// events that name it and jumping to the newest. The alerts of `muted`
/// signatures, which Live events hides, are left out.
pub fn event_hits<'a>(
    events: impl IntoIterator<Item = &'a Logged>,
    muted: &BTreeSet<u64>,
    query: &str,
) -> Vec<Hit> {
    // Each value's points, the events naming it, and the newest one's number.
    let mut named: BTreeMap<&str, (u32, usize, u64)> = BTreeMap::new();
    for logged in events {
        if let What::IntrusionAlert { sid, .. } = &logged.event.what
            && muted.contains(sid)
        {
            continue;
        }
        let values: BTreeSet<&str> = event_values(&logged.event.what).into_iter().collect();
        for value in values {
            let Some(found) = written_points(value, query) else {
                continue;
            };
            let entry = named.entry(value).or_insert((found, 0, logged.number));
            entry.1 += 1;
            entry.2 = entry.2.max(logged.number);
        }
    }
    named
        .into_iter()
        .map(|(value, (found, count, newest))| Hit {
            kind: Kind::Event,
            title: value.to_owned(),
            detail: counted(count, "live event", "live events"),
            href: format!(
                "/events?before={}#{}",
                newest + 1,
                anchor("event", newest.to_string())
            ),
            score: referring(found),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Event;
    use crate::ipsec::samples;
    use crate::policy::{
        Action, AddressGroup, Device, NetworkObject, Rule, ServiceGroup, ServiceObject,
    };

    fn rule(id: u64, to: Address) -> Rule {
        Rule {
            id,
            action: Action::Allow,
            from: Address::Clients,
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

    fn device(name: &str, address: &str) -> Device {
        Device {
            name: name.to_owned(),
            address: address.parse().unwrap(),
            mac: None,
            note: String::new(),
        }
    }

    fn ranked(mut hits: Vec<Hit>) -> Vec<(Kind, String, u32)> {
        rank(&mut hits);
        hits.into_iter()
            .map(|hit| (hit.kind, hit.title, hit.score))
            .collect()
    }

    fn row(kind: Kind, title: &str, score: u32) -> (Kind, String, u32) {
        (kind, title.to_owned(), score)
    }

    #[test]
    fn a_title_scores_by_how_it_contains_the_query() {
        assert_eq!(score("Sessions", "sessions"), Some(100));
        assert_eq!(score("Lab printer", "lab"), Some(70));
        assert_eq!(score("Lab printer", "print"), Some(50));
        assert_eq!(score("router.lab.example", "lab"), Some(50));
        assert_eq!(score("Dashboard", "board"), Some(30));
        assert_eq!(score("Dashboard", "printer"), None);
        assert_eq!(score("Dashboard", "  "), None);
    }

    #[test]
    fn hits_rank_by_score_then_kind_then_title() {
        let hit = |kind, title: &str, score| Hit {
            kind,
            title: title.to_owned(),
            detail: String::new(),
            href: String::new(),
            score,
        };
        let hits = vec![
            hit(Kind::Rule, "Lab printer rule", 70),
            hit(Kind::Device, "Lab printer", 100),
            hit(Kind::Page, "Devices", 30),
            hit(Kind::Group, "Lab", 70),
        ];
        let order: Vec<String> = ranked(hits)
            .into_iter()
            .map(|(_kind, title, _score)| title)
            .collect();
        assert_eq!(order, ["Lab printer", "Lab", "Lab printer rule", "Devices"]);
    }

    #[test]
    fn anchors_keep_every_name_apart() {
        assert_eq!(anchor("device", "Lab printer"), "device:Lab+printer");
        assert_eq!(anchor("neighbor", "10.20.0.15"), "neighbor:10.20.0.15");
        assert_eq!(anchor("neighbor", "fe80::1"), "neighbor:fe80::1");
        assert_eq!(anchor("user", "a-b"), "user:a_2db");
        assert_eq!(anchor("user", "a_2db"), "user:a_5f2db");
        assert_eq!(anchor("user", "a+b"), "user:a_2bb");
        assert_eq!(anchor("group", "Caf\u{e9}"), "group:Caf_c3_a9");
        assert_ne!(anchor("user", "Alex"), anchor("user", "alex"));
    }

    #[test]
    fn a_device_is_found_before_the_rule_and_group_naming_it() {
        let policy = Policy {
            rules: vec![rule(3, Address::Object("Lab printer".to_owned()))],
            devices: vec![device("Lab printer", "10.20.0.15")],
            address_groups: vec![AddressGroup {
                name: "Second floor".to_owned(),
                members: vec![Address::Object("lab printer".to_owned())],
                note: String::new(),
            }],
            ..Policy::default()
        };
        let hits = policy_hits(&policy, "printer");
        let device = hits.iter().find(|hit| hit.kind == Kind::Device).unwrap();
        assert_eq!(device.href, "/firewall?tab=addresses#device:Lab+printer");
        let named = hits.iter().find(|hit| hit.kind == Kind::Rule).unwrap();
        assert_eq!(named.href, "/firewall#rule:3");
        let group = hits
            .iter()
            .find(|hit| hit.kind == Kind::AddressGroup)
            .unwrap();
        assert_eq!(group.detail, "Contains lab printer");
        assert_eq!(
            ranked(hits),
            [
                row(Kind::Device, "Lab printer", 50),
                row(Kind::AddressGroup, "Second floor", 40),
                row(Kind::Rule, "Rule 3", 40),
            ]
        );
        assert!(policy_hits(&policy, "scanner").is_empty());
    }

    #[test]
    fn an_address_finds_the_device_at_it_then_the_groups_networks_and_rules_containing_it() {
        let policy = Policy {
            rules: vec![
                rule(4, Address::Object("Lab".to_owned())),
                rule(5, Address::Object("Upstairs".to_owned())),
            ],
            devices: vec![
                device("Lab printer", "10.20.0.15"),
                device("Front desk", "10.20.0.150"),
            ],
            networks: vec![NetworkObject {
                name: "Lab".to_owned(),
                networks: vec![Network::parse("10.20.0.0/24").unwrap()],
                domains: Vec::new(),
                note: String::new(),
            }],
            address_groups: vec![
                AddressGroup {
                    name: "Second floor".to_owned(),
                    members: vec![Address::Object("Lab printer".to_owned())],
                    note: String::new(),
                },
                AddressGroup {
                    name: "Upstairs".to_owned(),
                    members: vec![Address::Object("Second floor".to_owned())],
                    note: String::new(),
                },
            ],
            ..Policy::default()
        };
        assert_eq!(
            ranked(policy_hits(&policy, "10.20.0.15")),
            [
                row(Kind::Device, "Lab printer", 100),
                row(Kind::AddressGroup, "Second floor", 90),
                row(Kind::Network, "Lab", 80),
                row(Kind::AddressGroup, "Upstairs", 80),
                row(Kind::Device, "Front desk", 70),
                row(Kind::Rule, "Rule 4", 70),
                row(Kind::Rule, "Rule 5", 70),
            ]
        );
    }

    #[test]
    fn a_network_scores_by_what_the_query_writes() {
        let lab = Network::parse("10.20.0.0/24").unwrap();
        assert_eq!(network_points(&lab, "10.20.0.0/24"), Some(100));
        assert_eq!(network_points(&lab, "10.20.0.7/24"), Some(100));
        assert_eq!(network_points(&lab, "10.20.0.15"), Some(80));
        assert_eq!(network_points(&lab, "10.20.0.128/25"), Some(80));
        assert_eq!(network_points(&lab, "10.20.0.0/16"), Some(60));
        assert_eq!(network_points(&lab, "10.20"), Some(70));
        assert_eq!(network_points(&lab, "10.21.0.0/16"), None);
        let printer: IpAddr = "10.20.0.15".parse().unwrap();
        assert_eq!(address_points(printer, "10.20.0.0/24"), Some(60));
        assert_eq!(address_points(printer, "::ffff:10.20.0.15"), Some(100));
    }

    #[test]
    fn a_name_finds_the_networks_and_rules_with_a_domain_it_is_in() {
        let every = Domain::parse("*.example.com").unwrap();
        let policy = Policy {
            rules: vec![
                rule(4, Address::Object("Sites".to_owned())),
                rule(5, Address::Domain(every.clone())),
            ],
            networks: vec![NetworkObject {
                name: "Sites".to_owned(),
                networks: vec![Network::parse("10.20.0.0/24").unwrap()],
                domains: vec![every, Domain::parse("wiki.example.net").unwrap()],
                note: String::new(),
            }],
            ..Policy::default()
        };
        for (typed, points) in [
            ("*.example.com", 100),
            ("Files.Example.com.", 80),
            ("example", 50),
            ("ample.com", 30),
        ] {
            assert_eq!(
                ranked(policy_hits(&policy, typed)),
                [
                    row(Kind::Network, "Sites", points),
                    row(Kind::Rule, "Rule 4", points - 10),
                    row(Kind::Rule, "Rule 5", points - 10),
                ],
                "{typed}"
            );
        }
        let wiki = policy_hits(&policy, "wiki.example.net");
        assert_eq!(
            wiki[0].detail,
            "10.20.0.0/24, *.example.com, wiki.example.net"
        );
        assert!(policy_hits(&policy, "files.example.org").is_empty());
    }

    #[test]
    fn a_hardware_address_matches_however_it_is_written() {
        assert_eq!(
            mac_points("aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF"),
            Some(100)
        );
        assert_eq!(mac_points("aa:bb:cc:dd:ee:ff", "aabb.ccdd.eeff"), Some(100));
        assert_eq!(mac_points("aa:bb:cc:dd:ee:ff", "aa:bb:cc"), Some(70));
        assert_eq!(mac_points("aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"), None);
    }

    #[test]
    fn a_rule_is_found_by_its_number() {
        let policy = Policy {
            rules: vec![rule(3, Address::Anywhere), rule(30, Address::Anywhere)],
            ..Policy::default()
        };
        for typed in ["3", "#3", "Rule 3", "rule 3"] {
            assert_eq!(
                ranked(policy_hits(&policy, typed)),
                [row(Kind::Rule, "Rule 3", 100)],
                "{typed}"
            );
        }
    }

    #[test]
    fn a_service_is_found_before_the_group_and_rule_naming_it() {
        let mut named = rule(7, Address::Anywhere);
        named.service = Service::Named("Web".to_owned());
        let policy = Policy {
            rules: vec![named],
            services: vec![ServiceObject {
                name: "Web".to_owned(),
                entries: Vec::new(),
                note: String::new(),
            }],
            service_groups: vec![ServiceGroup {
                name: "Office".to_owned(),
                members: vec!["web".to_owned()],
                note: String::new(),
            }],
            ..Policy::default()
        };
        assert_eq!(
            ranked(policy_hits(&policy, "web")),
            [
                row(Kind::Service, "Web", 100),
                row(Kind::ServiceGroup, "Office", 90),
                row(Kind::Rule, "Rule 7", 90),
            ]
        );
    }

    #[test]
    fn a_session_is_found_by_its_addresses_and_below_them_by_its_user() {
        let template = crate::occtl::Fake::sample(0).sessions.remove(0);
        let session = Session {
            id: 42,
            user: "alex".to_owned(),
            remote_ip: Some("203.0.113.7".to_owned()),
            vpn_ipv4: Some("192.168.99.10".to_owned()),
            ..template
        };
        let sessions = [session];
        let by_user = session_hits(&sessions, "alex");
        assert_eq!(
            (by_user[0].score, by_user[0].href.as_str()),
            (90, "/sessions#session:42")
        );
        assert_eq!(by_user[0].detail, "Connected from 203.0.113.7");
        assert_eq!(session_hits(&sessions, "192.168.99.10")[0].score, 100);
        assert_eq!(session_hits(&sessions, "192.168.99")[0].score, 70);
        assert_eq!(session_hits(&sessions, "192.168.99.0/24")[0].score, 60);
        assert!(session_hits(&sessions, "sam").is_empty());
    }

    #[test]
    fn users_groups_and_certificates_are_found_by_name() {
        let alex = VpnUser {
            name: "alex".to_owned(),
            groups: vec!["staff".to_owned()],
            locked: false,
            otp: false,
        };
        let emails = BTreeMap::from([("alex".to_owned(), vec!["alex@example.com".to_owned()])]);
        let users = [alex];
        let found = user_hits(&users, &emails, "alex@example.com");
        assert_eq!(
            (found[0].score, found[0].detail.as_str()),
            (100, "In staff")
        );
        assert_eq!(found[0].href, "/users#user:alex");
        let groups = BTreeMap::from([("staff".to_owned(), vec!["alex".to_owned()])]);
        assert_eq!(
            ranked(group_hits(&groups, "alex")),
            [row(Kind::Group, "staff", 90)]
        );
        assert_eq!(group_hits(&groups, "staff")[0].detail, "1 member");
    }

    #[test]
    fn a_tunnel_is_found_by_its_name_its_gateway_and_a_network_behind_it() {
        let form = samples::form("Head office", "203.0.113.7", "10.20.0.0/16");
        let tunnels = [samples::tunnel(4, &form)];
        for query in ["head", "203.0.113.7", "10.20.3.9"] {
            let found = tunnel_hits(&tunnels, query);
            assert_eq!(found.len(), 1, "{query}");
            assert_eq!(found[0].title, "Head office");
            assert_eq!(found[0].href, "/sites/tunnels/4");
            assert!(found[0].detail.ends_with("at 203.0.113.7"), "{query}");
        }
        assert!(tunnel_hits(&tunnels, "10.21.0.1").is_empty());
    }

    #[test]
    fn neighbors_and_scan_results_are_found_by_address_and_name() {
        let neighbors = [Neighbor {
            address: "10.20.0.40".parse().unwrap(),
            mac: "aa:bb:cc:dd:ee:ff".to_owned(),
        }];
        let hits = neighbor_hits(&neighbors, "AA-BB-CC-DD-EE-FF");
        assert_eq!(hits[0].score, 100);
        assert_eq!(hits[0].href, "/firewall?tab=devices#neighbor:10.20.0.40");
        let found = [Found {
            address: "10.20.0.40".parse().unwrap(),
            pinged: true,
            open: vec![445],
            dns_name: None,
            netbios_name: Some("LAB-PC".to_owned()),
        }];
        let hits = found_hits(&found, "lab-pc");
        assert_eq!((hits[0].title.as_str(), hits[0].score), ("LAB-PC", 100));
        assert_eq!(hits[0].href, "/firewall?tab=devices#found:10.20.0.40");
    }

    #[test]
    fn events_are_found_a_hit_per_name_leading_to_the_newest() {
        let logged = |number, what| Logged {
            number,
            event: Event {
                time: 1_000 + number,
                what,
            },
            reason: None,
        };
        let failed = |user: &str, from: Option<&str>| What::SignInFailed {
            user: user.to_owned(),
            from: from.map(str::to_owned),
        };
        let alert = What::IntrusionAlert {
            sid: 2_001,
            signature: "ET SCAN alex".to_owned(),
            category: None,
            priority: 2,
            user: Some("alex".to_owned()),
            from: "203.0.113.9".to_owned(),
            from_port: None,
            to: "10.20.0.15".to_owned(),
            to_port: None,
            protocol: "TCP".to_owned(),
            blocked: false,
            acted: None,
            times: 1,
        };
        let events = [
            logged(1, failed("alex", Some("203.0.113.7"))),
            logged(2, failed("alex", Some("203.0.113.8"))),
            logged(3, failed("alice", None)),
            logged(4, alert),
        ];
        let muted = BTreeSet::from([2_001]);
        let hits = event_hits(&events, &muted, "al");
        let alex = hits.iter().find(|hit| hit.title == "alex").unwrap();
        assert_eq!(
            (alex.detail.as_str(), alex.href.as_str()),
            ("2 live events", "/events?before=3#event:2")
        );
        assert_eq!(
            ranked(hits),
            [row(Kind::Event, "alex", 60), row(Kind::Event, "alice", 60)]
        );
        assert_eq!(
            ranked(event_hits(&events, &muted, "203.0.113.0/24")),
            [
                row(Kind::Event, "203.0.113.7", 50),
                row(Kind::Event, "203.0.113.8", 50),
            ]
        );
        assert_eq!(
            ranked(event_hits(&events, &BTreeSet::new(), "alex")),
            [
                row(Kind::Event, "alex", 90),
                row(Kind::Event, "ET SCAN alex", 40),
            ]
        );
    }

    #[test]
    fn typing_a_page_name_finds_the_pages_the_role_opens() {
        assert_eq!(
            ranked(page_hits("sessions", false)),
            [
                row(Kind::Page, "Sessions", 100),
                row(Kind::Page, "Sessions on every server", 70),
                row(Kind::Heading, "Connected sessions", 50),
            ]
        );
        let firewall: Vec<String> = page_hits("firewall", false)
            .into_iter()
            .map(|hit| hit.title)
            .collect();
        assert_eq!(
            firewall,
            [
                "Firewall",
                "Firewall rules of every server",
                "Firewall blocklist"
            ]
        );
        assert!(page_hits("audit", false).is_empty());
        assert_eq!(page_hits("audit", true)[0].href, "/audit");
        assert!(page_hits("muted signatures", false).is_empty());
    }

    #[test]
    fn every_heading_is_on_its_page() {
        let template = |href: &str| match href.split(['#', '?']).next() {
            Some("/") => "dashboard.html",
            Some("/alerts") => "alerts.html",
            Some("/bans") => "bans.html",
            Some("/bans/attacks") => "attacks.html",
            Some(path) if path.starts_with("/bans/") => "bans.html",
            Some("/firewall") => "firewall.html",
            Some("/sites") => "sites.html",
            Some("/certificates") => "certificates.html",
            Some("/account") => "account.html",
            Some("/servers") => "servers.html",
            Some(path) if path.starts_with("/settings/") => "server_settings.html",
            other => panic!("no template is known for {other:?}"),
        };
        for heading in &HEADINGS {
            let (_page, id) = heading.href.split_once('#').unwrap();
            let file = format!(
                "{}/templates/{}",
                env!("CARGO_MANIFEST_DIR"),
                template(heading.href)
            );
            let text = std::fs::read_to_string(&file).unwrap();
            let dynamic = id.ends_with("-title") && text.contains("id=\"{{ card.kind }}-title\"");
            assert!(
                text.contains(&format!("id=\"{id}\"")) || dynamic,
                "{file} has no element {id}"
            );
            assert!(
                text.contains(&format!(">{}</h2>", heading.title.replace('\'', "&#x27;")))
                    || text.contains(&format!(">{}</h2>", heading.title))
                    || dynamic,
                "{file} has no heading {}",
                heading.title
            );
        }
    }

    #[test]
    fn a_setting_is_found_by_its_label_or_its_variable() {
        let by_label = setting_hits("dns servers");
        let hit = by_label
            .iter()
            .find(|hit| hit.kind == Kind::Setting)
            .unwrap();
        assert_eq!(
            (hit.title.as_str(), hit.href.as_str(), hit.score),
            ("DNS servers", "/settings/dns#s-dns-servers-field", 100)
        );
        let by_name = setting_hits("DNS_SERVERS");
        assert!(
            by_name
                .iter()
                .any(|hit| hit.title == "DNS servers" && hit.score == 100)
        );
        let tab = setting_hits("dns");
        assert!(
            tab.iter()
                .any(|hit| hit.kind == Kind::Heading && hit.href == "/settings/dns")
        );
    }
}
