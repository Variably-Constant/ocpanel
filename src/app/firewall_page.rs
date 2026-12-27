//! The Firewall page: the protected rules, the policy's rules in order with
//! each one's hit count, the deny that ends the list, the networks,
//! devices, services and groups the rules name, the VPN clients and the
//! neighbors the server has seen, and the draft of changes an admin applies
//! or drops. Every change that asks for input or a confirmation opens in a
//! modal dialog.

use std::net::IpAddr;

use super::form_fields::{Fields, ScheduleFields, schedule};
use super::*;
use crate::domains::Domain;
use crate::neighbors::Neighbor;
use crate::net::Network;
use crate::occtl::Session as VpnSession;
use crate::policy::{
    Action, Address, AddressGroup, Device as PolicyDevice, Entry, Keeper, NetworkObject, Policy,
    Ports, Rule, Service, ServiceGroup, ServiceObject,
};
use crate::policy_firewall::{END_COUNTER, counter_name};
use crate::protocol::{DomainsView, FirewallEdit, FirewallView, RuleForm};
use crate::scan::{Progress as ScanProgress, Settings as ScanSettings, State as ScanState};

/// The protected rules, which come before the policy's and no admin can
/// change, as the page lists them.
const PROTECTED: [&str; 5] = [
    "Replies to allowed connections pass",
    "Invalid packets drop",
    "A client sending from an address not its own drops",
    "Clients connect to this server only for ICMP and the panel or portal where admitted",
    "The cloud metadata addresses 169.254.169.254 and fd00:ec2::254 drop",
];

/// The protected rules on a plain host, where the policy judges only traffic
/// through the VPN and what VPN clients send to the host itself is left to the
/// host's own firewall.
const HOST_PROTECTED: [&str; 4] = [
    "Replies to allowed connections pass",
    "Invalid packets drop",
    "A client sending from an address not its own drops",
    "The cloud metadata addresses 169.254.169.254 and fd00:ec2::254 drop",
];

/// The protected rules this server has.
fn protected_rules() -> &'static [&'static str] {
    match crate::firewall::plain_host() {
        true => &HOST_PROTECTED,
        false => &PROTECTED,
    }
}

/// The ends a rule's form offers, as form values and labels.
pub(super) const ADDRESS_KINDS: [(&str, &str); 7] = [
    ("anywhere", "Anywhere"),
    ("clients", "Every VPN client"),
    ("user", "A user"),
    ("group", "A group"),
    ("network", "A network"),
    ("domain", "A domain name"),
    ("object", "A named network, device or group"),
];

/// The services a rule's form offers, as form values and labels.
pub(super) const SERVICE_KINDS: [(&str, &str); 3] = [
    ("any", "Any service"),
    ("entries", "Ports and protocols"),
    ("named", "A named service or group"),
];

/// The fields a rule's form posts.
pub(super) const RULE_FIELDS: [&str; 20] = [
    "csrf",
    "id",
    "action",
    "from",
    "from_value",
    "to",
    "to_value",
    "service",
    "tcp",
    "udp",
    "icmp",
    "service_name",
    "when",
    "day",
    "start",
    "end",
    "last_day",
    "place",
    "remark",
    "log",
];

/// The fields an object's form posts.
const OBJECT_FIELDS: [&str; 14] = [
    "csrf",
    "tab",
    "kind",
    "replacing",
    "name",
    "note",
    "networks",
    "address",
    "mac",
    "tcp",
    "udp",
    "icmp",
    "members",
    "member",
];

/// The page's sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Rules,
    Addresses,
    Devices,
    Services,
}

impl Tab {
    const ALL: [Tab; 4] = [Tab::Rules, Tab::Addresses, Tab::Devices, Tab::Services];

    /// The section a `tab` query or form field names; the rules when it is
    /// empty.
    fn named(tab: &str) -> Result<Tab, String> {
        match tab {
            "" | "rules" => Ok(Tab::Rules),
            "addresses" => Ok(Tab::Addresses),
            "devices" => Ok(Tab::Devices),
            "services" => Ok(Tab::Services),
            other => Err(format!("'{other}' is not a section of the Firewall page")),
        }
    }

    /// The section that lists objects of `kind`.
    fn of_kind(kind: &str) -> Tab {
        match kind {
            "service" | "service_group" => Tab::Services,
            _ => Tab::Addresses,
        }
    }

    fn slug(self) -> &'static str {
        match self {
            Tab::Rules => "rules",
            Tab::Addresses => "addresses",
            Tab::Devices => "devices",
            Tab::Services => "services",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tab::Rules => "Rules",
            Tab::Addresses => "Addresses",
            Tab::Devices => "Devices",
            Tab::Services => "Services",
        }
    }

    /// The section's address, with `done` naming what was just done.
    fn href(self, done: Option<&str>) -> String {
        match (self, done) {
            (Tab::Rules, None) => "/firewall".to_owned(),
            (Tab::Rules, Some(done)) => format!("/firewall?done={done}"),
            (tab, None) => format!("/firewall?tab={}", tab.slug()),
            (tab, Some(done)) => format!("/firewall?tab={}&done={done}", tab.slug()),
        }
    }
}

#[derive(Template)]
#[template(path = "firewall.html")]
struct FirewallPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    notes: Vec<&'static str>,
    csrf: String,
    can_operate: bool,
    /// The section shown: "rules", "addresses" or "services".
    tab: &'static str,
    tabs: Vec<TabLink>,
    protected: &'static [&'static str],
    rules: Vec<RuleRow>,
    /// Packets the deny that ends the list dropped.
    end_count: u64,
    /// The dialog that adds a rule, then one for each rule an admin can
    /// change.
    rule_dialogs: Vec<RuleDialog>,
    address_kinds: [(&'static str, &'static str); 7],
    service_kinds: [(&'static str, &'static str); 3],
    /// The section's object cards, on the Addresses and Services tabs.
    cards: Vec<ObjectCard>,
    /// The dialogs that add and change the section's objects.
    object_dialogs: Vec<ObjectDialog>,
    /// On the Addresses tab, what is known of the domain names in the rules
    /// in force; none while no rule names one.
    names: Option<NamesCard>,
    /// On the Devices tab, the VPN clients connected now, the neighbors the
    /// server has seen, and why either could not be read.
    clients: Vec<ClientRow>,
    neighbors: Vec<NeighborRow>,
    device_problems: Vec<String>,
    /// On the Devices tab, the last scan, and the scan settings as their
    /// dialog shows them.
    scan: Option<ScanCard>,
    scan_running: bool,
    scan_form: ScanForm,
    /// What the draft changes, a line each; empty without a draft.
    changes: Vec<String>,
    /// Who applied the policy the firewall enforces, and when.
    applied_by: String,
    applied_at: Stamp,
    /// Whether the panel made the enforced policy itself when it started,
    /// and no admin has applied one since.
    started: bool,
    icon: &'static str,
    lock_icon: &'static str,
    warning_icon: &'static str,
}

/// A VPN client connected now, as the Devices tab lists it.
struct ClientRow {
    user: String,
    /// The group it signed in with, if any.
    group: Option<String>,
    /// Its addresses in the tunnel.
    addresses: Vec<String>,
    /// The address it connected from, when occtl gave one.
    from: Option<String>,
}

/// A neighbor the server has seen, as the Devices tab lists it.
struct NeighborRow {
    /// What its Add as device dialog's element ids start with.
    key: String,
    address: String,
    mac: String,
    /// The device object that has its address, if one does.
    named: Option<String>,
}

/// The last scan, as the Devices tab shows it.
struct ScanCard {
    network: String,
    by: String,
    started: Stamp,
    /// "Running", "Stopped", "Finished" or "Failed".
    state: &'static str,
    running: bool,
    /// Why it ended early, when it failed.
    failure: Option<String>,
    probed: String,
    total: String,
    problems: u64,
    first_problem: Option<String>,
    found: Vec<FoundRow>,
    /// Whether a found host has no device yet, so it can be added.
    addable: bool,
    /// The address group the found hosts go into unless the admin names
    /// another: the network, with hyphens for its slash and colons.
    group: String,
}

/// A host a scan found, as the Devices tab lists it.
struct FoundRow {
    address: String,
    /// Its NetBIOS and reverse DNS names.
    names: Vec<String>,
    /// Its open ports, and whether it replied to the ping.
    open: String,
    pinged: bool,
    /// Its hardware address from the neighbor table; empty when it is
    /// not there.
    mac: String,
    /// The device object that has its address, if one does.
    named: Option<String>,
}

/// The scan settings as their dialog's fields have them.
struct ScanForm {
    rate: String,
    ports: String,
    wait: String,
}

impl ScanForm {
    fn of(settings: &ScanSettings) -> ScanForm {
        ScanForm {
            rate: match settings.rate {
                Some(rate) => rate.to_string(),
                None => String::new(),
            },
            ports: settings
                .ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<String>>()
                .join(", "),
            wait: settings.wait_seconds.to_string(),
        }
    }
}

/// The Devices tab's card of the scan `progress`, with the hardware
/// addresses of `neighbors` and the devices of `policy`.
fn scan_card(progress: ScanProgress, neighbors: &[Neighbor], policy: &Policy) -> ScanCard {
    let (state, failure) = match progress.state {
        ScanState::Running => ("Running", None),
        ScanState::Stopped => ("Stopped", None),
        ScanState::Finished => ("Finished", None),
        ScanState::Failed(reason) => ("Failed", Some(sentence(&reason))),
    };
    let found: Vec<FoundRow> = progress
        .found
        .iter()
        .map(|found| FoundRow {
            address: found.address.to_string(),
            names: found
                .netbios_name
                .iter()
                .chain(found.dns_name.iter())
                .cloned()
                .collect(),
            open: found
                .open
                .iter()
                .map(u16::to_string)
                .collect::<Vec<String>>()
                .join(", "),
            pinged: found.pinged,
            mac: match neighbors
                .iter()
                .find(|neighbor| neighbor.address == found.address)
            {
                Some(neighbor) => neighbor.mac.clone(),
                None => String::new(),
            },
            named: policy
                .devices
                .iter()
                .find(|device| device.address == found.address)
                .map(|device| device.name.clone()),
        })
        .collect();
    ScanCard {
        group: progress
            .network
            .replace(['/', ':'], "-")
            .trim_matches('-')
            .to_owned(),
        network: progress.network,
        by: progress.by,
        started: stamp(progress.started),
        state,
        running: state == "Running",
        failure,
        probed: progress.probed.to_string(),
        total: progress.total.to_string(),
        problems: progress.problems,
        first_problem: progress.first_problem.map(|problem| sentence(&problem)),
        addable: found.iter().any(|row| row.named.is_none()),
        found,
    }
}

/// The domain names in the rules in force, as the Addresses tab lists them.
struct NamesCard {
    rows: Vec<NameRow>,
    /// The DNS servers whose replies to VPN clients are read, separated by
    /// commas.
    servers: String,
    /// What keeps addresses from the firewall.
    problems: Vec<String>,
}

/// A domain name in the rules in force.
struct NameRow {
    domain: String,
    /// The ids of the rules that name it.
    rules: Vec<u64>,
    /// How many addresses count for it, and the page that lists them.
    addresses: String,
    href: String,
    /// When ocpanel last looked it up, and why that gave no address; none
    /// for every name below a domain.
    looked_up: Option<Stamp>,
    problem: Option<String>,
    /// Why the last address a VPN client got for it does not count, and
    /// when the client got it.
    doubt: Option<(Stamp, String)>,
}

/// The page with the addresses that count for a domain name in the rules.
#[derive(Template)]
#[template(path = "firewall_domain.html")]
struct DomainPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    domain: String,
    /// How many there are, those on this page, and the pages before and
    /// after it.
    total: String,
    rows: Vec<NamedRow>,
    previous: Option<String>,
    next: Option<String>,
}

/// An address DNS gave for a name that the domain covers.
struct NamedRow {
    address: String,
    name: String,
    at: Stamp,
    until: Stamp,
}

/// The page `page`, counted from 1, of the addresses of `domain`.
fn domain_href(domain: &Domain, page: usize) -> String {
    let name = crate::totp::percent_encode(&domain.to_string());
    match page {
        1 => format!("/firewall/domain?name={name}"),
        page => format!("/firewall/domain?name={name}&page={page}"),
    }
}

/// The Addresses tab's card of the domain names in `view`; none without one.
fn names_card(view: &DomainsView) -> Option<NamesCard> {
    if view.domains.is_empty() {
        return None;
    }
    let rows = view
        .domains
        .iter()
        .map(|row| NameRow {
            domain: row.domain.to_string(),
            rules: row.rules.clone(),
            addresses: crate::units::count(row.addresses as u64),
            href: domain_href(&row.domain, 1),
            looked_up: row.lookup.as_ref().map(|lookup| stamp(lookup.at)),
            problem: row
                .lookup
                .as_ref()
                .and_then(|lookup| lookup.problem.as_ref())
                .map(|problem| sentence(problem)),
            doubt: row
                .doubt
                .as_ref()
                .map(|doubt| (stamp(doubt.at), sentence(&doubt.why))),
        })
        .collect();
    let servers: Vec<String> = view.servers.iter().map(IpAddr::to_string).collect();
    Some(NamesCard {
        rows,
        servers: servers.join(", "),
        problems: view
            .problems
            .iter()
            .map(|problem| sentence(problem))
            .collect(),
    })
}

#[derive(Deserialize)]
pub(super) struct DomainQuery {
    name: String,
    #[serde(default = "first_page")]
    page: usize,
}

/// The page a link without a page number opens.
fn first_page() -> usize {
    1
}

/// The page with the addresses that count for a domain name in the rules.
pub(super) async fn domain(
    State(app): State<App>,
    Query(query): Query<DomainQuery>,
    headers: HeaderMap,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let reply = app
        .helper
        .call(Call::DomainAddresses {
            session: who.session.clone(),
            domain: query.name,
            page: query.page,
        })
        .await;
    let (domain, total, page, pages, addresses) = match reply {
        Ok(Reply::DomainAddresses {
            domain,
            total,
            page,
            pages,
            addresses,
        }) => (domain, total, page, pages, addresses),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => return bad_request(&message),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a request for a domain name's addresses with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    html(&DomainPage {
        title: "Firewall - OpenConnect admin",
        page: app.links(),
        shell: shell(&app, &who, "/firewall"),
        total: crate::units::count(total as u64),
        rows: addresses
            .into_iter()
            .map(|(address, given)| NamedRow {
                address: address.to_string(),
                name: given.name,
                at: stamp(given.at),
                until: stamp(given.until),
            })
            .collect(),
        previous: (page > 1).then(|| domain_href(&domain, page - 1)),
        next: (page < pages).then(|| domain_href(&domain, page + 1)),
        domain: domain.to_string(),
    })
}

/// A section's link above the page's cards.
struct TabLink {
    label: &'static str,
    href: String,
    current: bool,
}

/// A rule as the page lists it.
struct RuleRow {
    id: u64,
    /// Its place counting from 0, for the forms that move it.
    index: usize,
    allow: bool,
    /// The traffic it matches, which the page shows beside its action.
    text: String,
    /// The whole rule as a sentence, for the dialog that removes it.
    sentence: String,
    remark: String,
    /// Whether each match goes on Live events.
    log: bool,
    count: u64,
    on: bool,
    /// Whether its last day has passed.
    ended: bool,
    /// Whether CLIENT_TO_CLIENT in the environment sets the rule.
    kept: bool,
    first: bool,
    last: bool,
}

/// A dialog that adds or changes a rule, with the values its fields start
/// with.
pub(super) struct RuleDialog {
    /// What the dialog's element ids start with.
    pub(super) key: String,
    pub(super) title: String,
    /// Where the form posts.
    pub(super) action: &'static str,
    pub(super) submit: &'static str,
    /// The rule it changes; none for a new rule.
    pub(super) id: Option<u64>,
    pub(super) allow: bool,
    pub(super) from: &'static str,
    pub(super) from_value: String,
    pub(super) to: &'static str,
    pub(super) to_value: String,
    pub(super) service: ServiceFields,
    pub(super) when: ScheduleFields,
    /// Its last day, written YYYY-MM-DD; empty for a rule without an end.
    pub(super) last_day: String,
    pub(super) remark: String,
    pub(super) log: bool,
}

/// A service as a rule's form writes it.
pub(super) struct ServiceFields {
    /// "any", "entries" or "named".
    pub(super) kind: &'static str,
    /// TCP ports, separated by commas.
    pub(super) tcp: String,
    /// UDP ports, separated by commas.
    pub(super) udp: String,
    pub(super) icmp: bool,
    /// The service or service group it names.
    pub(super) name: String,
}

impl ServiceFields {
    fn of(service: &Service) -> ServiceFields {
        let (kind, name) = match service {
            Service::Any => ("any", String::new()),
            Service::Named(name) => ("named", name.clone()),
            Service::Entries(_entries) => ("entries", String::new()),
        };
        let entries: &[Entry] = match service {
            Service::Entries(entries) => entries,
            Service::Any | Service::Named(_) => &[],
        };
        ServiceFields {
            kind,
            tcp: ports_text(entries, false),
            udp: ports_text(entries, true),
            icmp: entries.contains(&Entry::Icmp),
            name,
        }
    }
}

/// The TCP ports in `entries`, or the UDP ports when `udp`, separated by
/// commas.
fn ports_text(entries: &[Entry], udp: bool) -> String {
    entries
        .iter()
        .filter_map(|entry| match (entry, udp) {
            (Entry::Tcp(ports), false) | (Entry::Udp(ports), true) => Some(ports.to_string()),
            (Entry::Tcp(_) | Entry::Udp(_) | Entry::Icmp, _) => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// An end of a rule as its form writes it: the kind and the name or
/// network typed beside it.
fn address_fields(address: &Address) -> (&'static str, String) {
    match address {
        Address::Anywhere => ("anywhere", String::new()),
        Address::Clients => ("clients", String::new()),
        Address::User(name) => ("user", name.clone()),
        Address::Group(name) => ("group", name.clone()),
        Address::Network(network) => ("network", network.to_string()),
        Address::Domain(domain) => ("domain", domain.to_string()),
        Address::Object(name) => ("object", name.clone()),
    }
}

impl RuleDialog {
    /// The dialog that adds a rule, starting from every VPN client to
    /// anywhere, any service, always. Its form posts to `action`, with
    /// `submit` as the words of its button.
    pub(super) fn new_rule(action: &'static str, submit: &'static str) -> RuleDialog {
        RuleDialog {
            key: "add-rule".to_owned(),
            title: "Add a rule".to_owned(),
            action,
            submit,
            id: None,
            allow: true,
            from: "clients",
            from_value: String::new(),
            to: "anywhere",
            to_value: String::new(),
            service: ServiceFields::of(&Service::Any),
            when: ScheduleFields::of(None),
            last_day: String::new(),
            remark: String::new(),
            log: false,
        }
    }

    /// The dialog that changes `rule`.
    fn of(rule: &Rule) -> RuleDialog {
        let (from, from_value) = address_fields(&rule.from);
        let (to, to_value) = address_fields(&rule.to);
        RuleDialog {
            key: format!("rule-{}", rule.id),
            title: format!("Change rule {}", rule.id),
            action: "/firewall/rules/update",
            submit: "Save in the draft",
            id: Some(rule.id),
            allow: rule.action == Action::Allow,
            from,
            from_value,
            to,
            to_value,
            service: ServiceFields::of(&rule.service),
            when: ScheduleFields::of(rule.schedule.as_ref()),
            last_day: match &rule.last_day {
                Some(day) => day.clone(),
                None => String::new(),
            },
            remark: rule.remark.clone(),
            log: rule.log,
        }
    }
}

/// A card of one kind of object, on the Addresses or Services tab.
struct ObjectCard {
    /// The kind's form value: "network", "device", "service",
    /// "address_group" or "service_group".
    kind: &'static str,
    title: &'static str,
    icon: &'static str,
    /// The add button's words.
    add: &'static str,
    /// What the column of contents is called.
    contents_label: &'static str,
    /// Whether the contents are addresses, drawn in the fixed-width face.
    mono: bool,
    /// What the card says while there are none.
    empty: &'static str,
    rows: Vec<ObjectRow>,
}

/// An object as its card lists it.
struct ObjectRow {
    /// What its dialogs' element ids start with.
    key: String,
    name: String,
    /// What it contains, an item each.
    contents: Vec<String>,
    note: String,
    /// The rules and groups that name it, which keep it from being
    /// removed; empty when nothing does.
    used_by: String,
    /// Whether no rule names this network, device or address group,
    /// directly or through the address groups that contain it.
    unused: bool,
}

/// A service group's possible member.
struct Choice {
    name: String,
    on: bool,
}

/// A dialog that adds or changes an object, with the values its fields
/// start with.
struct ObjectDialog {
    kind: &'static str,
    /// What the dialog's element ids start with.
    key: String,
    title: String,
    submit: &'static str,
    /// The name of the object it changes; empty for a new one.
    replacing: String,
    name: String,
    note: String,
    /// A network's networks or an address group's members, one per line,
    /// or a device's address.
    text: String,
    /// A device's hardware address, kept as the container saw it.
    mac: String,
    /// A service's protocols and ports.
    service: ServiceFields,
    /// Every service and service group a service group can contain, and
    /// whether it does.
    choices: Vec<Choice>,
    /// The section the form returns to; empty for the one listing the
    /// object's kind.
    tab: &'static str,
}

impl ObjectDialog {
    /// The dialog that adds an object of `kind`.
    fn new_object(kind: &'static str, title: &str, policy: &Policy) -> ObjectDialog {
        ObjectDialog {
            kind,
            key: format!("add-{kind}"),
            title: title.to_owned(),
            submit: "Add to the draft",
            replacing: String::new(),
            name: String::new(),
            note: String::new(),
            text: String::new(),
            mac: String::new(),
            service: ServiceFields::of(&Service::Any),
            choices: choices(policy, None),
            tab: "",
        }
    }

    /// The dialog that adds the neighbor `row` as a device from the Devices
    /// tab, its address and hardware address filled in, named `name` until
    /// the admin names it.
    fn neighbor(row: &NeighborRow, name: String) -> ObjectDialog {
        ObjectDialog {
            kind: "device",
            key: row.key.clone(),
            title: format!("Add {} as a device", row.address),
            submit: "Add to the draft",
            replacing: String::new(),
            name,
            note: String::new(),
            text: row.address.clone(),
            mac: row.mac.clone(),
            service: ServiceFields::of(&Service::Any),
            choices: Vec::new(),
            tab: "devices",
        }
    }

    /// The dialog that changes the object `name` of `kind`, the row `key`.
    fn changing(kind: &'static str, key: &str, name: &str, note: &str) -> ObjectDialog {
        ObjectDialog {
            kind,
            key: key.to_owned(),
            title: format!("Change {name}"),
            submit: "Save in the draft",
            replacing: name.to_owned(),
            name: name.to_owned(),
            note: note.to_owned(),
            text: String::new(),
            mac: String::new(),
            service: ServiceFields::of(&Service::Any),
            choices: Vec::new(),
            tab: "",
        }
    }
}

/// A name a device object can take from `address` until the admin names it:
/// the address, with an IPv6 address's colons as hyphens.
fn device_name(address: IpAddr) -> String {
    address
        .to_string()
        .replace(':', "-")
        .trim_matches('-')
        .to_owned()
}

/// The Devices tab's rows for the VPN sessions `sessions`, by user.
fn client_rows(sessions: Vec<VpnSession>) -> Vec<ClientRow> {
    let mut rows: Vec<ClientRow> = sessions
        .into_iter()
        .map(|session| ClientRow {
            user: session.user,
            group: session.group,
            addresses: session
                .vpn_ipv4
                .into_iter()
                .chain(session.vpn_ipv6)
                .collect(),
            from: session.remote_ip,
        })
        .collect();
    rows.sort_by(|one, other| one.user.cmp(&other.user));
    rows
}

/// The services and service groups a service group can contain, without the
/// group `group` itself, checked where it contains them.
fn choices(policy: &Policy, group: Option<&ServiceGroup>) -> Vec<Choice> {
    let names = policy
        .services
        .iter()
        .map(|service| &service.name)
        .chain(policy.service_groups.iter().map(|other| &other.name));
    names
        .filter(|name| !group.is_some_and(|group| group.name.eq_ignore_ascii_case(name)))
        .map(|name| Choice {
            name: name.clone(),
            on: group.is_some_and(|group| {
                group
                    .members
                    .iter()
                    .any(|member| member.eq_ignore_ascii_case(name))
            }),
        })
        .collect()
}

/// The rules and groups that name an object, for its row.
fn used_by(uses: Vec<String>) -> String {
    match uses.is_empty() {
        true => String::new(),
        false => capitalized(&uses.join(", ")),
    }
}

#[derive(Deserialize)]
pub(super) struct FirewallQuery {
    done: Option<String>,
    tab: Option<String>,
}

/// The Firewall page, with the draft when there is one.
pub(super) async fn page(
    State(app): State<App>,
    Query(query): Query<FirewallQuery>,
    headers: HeaderMap,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let tab = match Tab::named(match &query.tab {
        Some(tab) => tab,
        None => "",
    }) {
        Ok(tab) => tab,
        Err(message) => return bad_request(&message),
    };
    let notice = query.done.as_deref().and_then(|done| match done {
        "edited" => Some(Notice::done(
            "Saved in the draft. Apply it to change the firewall.",
        )),
        "applied" => Some(Notice::done(
            "Applied. The firewall enforces the policy now.",
        )),
        "discarded" => Some(Notice::done("Dropped the draft.")),
        "scanning" => Some(Notice::done(
            "The scan started. Reload the page to see what it finds.",
        )),
        "stopping" => Some(Notice::done(
            "The scan stops once the probes under way end.",
        )),
        "scan-settings" => Some(Notice::done("Saved the scan settings.")),
        _ => None,
    });
    view(&app, &who, tab, notice).await
}

/// The Firewall page's section `tab` with `notice` above it.
async fn view(app: &App, who: &Who, tab: Tab, notice: Option<Notice>) -> Response {
    let reply = app
        .helper
        .call(Call::Firewall {
            session: who.session.clone(),
        })
        .await;
    let view: Box<FirewallView> = match reply {
        Ok(Reply::Firewall { view }) => view,
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a firewall request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let shown = match &view.draft {
        Some(draft) => draft,
        None => &view.applied,
    };
    let count = |name: &str| match view.counts.get(name) {
        Some(count) => *count,
        None => 0,
    };
    let can_operate = !matches!(who.role, Role::Viewer) && who.accepts_changes();
    let kept = |rule: &Rule| view.isolation_kept && rule.kept == Some(Keeper::ClientToClient);
    let mut rules = Vec::new();
    let mut rule_dialogs = Vec::new();
    let mut cards = Vec::new();
    let mut names = None;
    let mut object_dialogs = Vec::new();
    let mut clients = Vec::new();
    let mut neighbors = Vec::new();
    let mut device_problems = Vec::new();
    let mut scan = None;
    let mut scan_form = ScanForm::of(&ScanSettings::default());
    match tab {
        Tab::Rules => {
            let last = shown.rules.len().saturating_sub(1);
            rules = shown
                .rules
                .iter()
                .enumerate()
                .map(|(index, rule)| RuleRow {
                    id: rule.id,
                    index,
                    allow: rule.action == Action::Allow,
                    text: capitalized(&format!("from {}", rule.traffic())),
                    sentence: capitalized(&rule.describe()),
                    remark: rule.remark.clone(),
                    log: rule.log,
                    count: count(&counter_name(rule.id)),
                    on: rule.enabled,
                    ended: rule.ended(&view.today),
                    kept: kept(rule),
                    first: index == 0,
                    last: index == last,
                })
                .collect();
            if can_operate {
                rule_dialogs.push(RuleDialog::new_rule(
                    "/firewall/rules/add",
                    "Add to the draft",
                ));
                rule_dialogs.extend(
                    shown
                        .rules
                        .iter()
                        .filter(|rule| !kept(rule))
                        .map(RuleDialog::of),
                );
            }
        }
        Tab::Addresses => {
            names = names_card(&view.names);
            cards = address_cards(shown);
            if can_operate {
                object_dialogs = address_dialogs(shown);
            }
        }
        Tab::Services => {
            cards = service_cards(shown);
            if can_operate {
                object_dialogs = service_dialogs(shown);
            }
        }
        Tab::Devices => {
            let reply = app
                .helper
                .call(Call::NetworkDevices {
                    session: who.session.clone(),
                })
                .await;
            let (sessions, seen, problems, progress, settings) = match reply {
                Ok(Reply::NetworkDevices {
                    clients,
                    neighbors,
                    problems,
                    scan,
                    scan_settings,
                }) => (clients, neighbors, problems, scan, scan_settings),
                Ok(Reply::Denied) => return see_other("/login", &[]),
                Ok(other) => {
                    return failure(&format!(
                        "the helper replied to a request for the network's devices with {other:?}"
                    ));
                }
                Err(error) => return failure(&error),
            };
            clients = client_rows(sessions);
            for (index, neighbor) in seen.iter().enumerate() {
                let row = NeighborRow {
                    key: format!("neighbor-{index}"),
                    address: neighbor.address.to_string(),
                    mac: neighbor.mac.clone(),
                    named: shown
                        .devices
                        .iter()
                        .find(|device| device.address == neighbor.address)
                        .map(|device| device.name.clone()),
                };
                if can_operate && row.named.is_none() {
                    object_dialogs
                        .push(ObjectDialog::neighbor(&row, device_name(neighbor.address)));
                }
                neighbors.push(row);
            }
            device_problems = problems.iter().map(|problem| sentence(problem)).collect();
            scan = progress.map(|progress| scan_card(progress, &seen, shown));
            scan_form = ScanForm::of(&settings);
        }
    }
    let mut notes = Vec::new();
    if !view.checked {
        notes.push(
            "This kernel cannot check where tunnel traffic comes from. A VPN client could pose \
             as another, so a rule that allows only some sources opens nothing.",
        );
    }
    if view.iptables {
        notes.push(
            "The firewall is legacy iptables. Hit counts start over as sessions come and go.",
        );
    }
    let tabs = Tab::ALL
        .into_iter()
        .map(|each| TabLink {
            label: each.label(),
            href: each.href(None),
            current: each == tab,
        })
        .collect();
    html(&FirewallPage {
        title: "Firewall - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/firewall"),
        notice,
        notes,
        csrf: who.csrf.clone(),
        can_operate,
        tab: tab.slug(),
        tabs,
        protected: protected_rules(),
        rules,
        end_count: count(END_COUNTER),
        rule_dialogs,
        address_kinds: ADDRESS_KINDS,
        service_kinds: SERVICE_KINDS,
        cards,
        object_dialogs,
        names,
        clients,
        neighbors,
        device_problems,
        scan_running: scan.as_ref().is_some_and(|card| card.running),
        scan,
        scan_form,
        changes: view.changes.clone(),
        applied_by: view.applied_by.clone(),
        applied_at: stamp(view.applied_at),
        started: view.applied_by == crate::policy::PANEL,
        icon: icons::SHIELD_STAR,
        lock_icon: icons::LOCK,
        warning_icon: icons::WARNING,
    })
}

/// The Addresses tab's cards: networks, devices and address groups.
fn address_cards(policy: &Policy) -> Vec<ObjectCard> {
    let reached = policy.objects_in_rules();
    let unused = |name: &str| !reached.contains(&name.to_ascii_lowercase());
    let networks = policy
        .networks
        .iter()
        .enumerate()
        .map(|(index, object)| ObjectRow {
            key: format!("network-{index}"),
            name: object.name.clone(),
            contents: object.contents(),
            note: object.note.clone(),
            used_by: used_by(policy.uses_of_address(&object.name)),
            unused: unused(&object.name),
        })
        .collect();
    let devices = policy
        .devices
        .iter()
        .enumerate()
        .map(|(index, device)| {
            let mut contents = vec![device.address.to_string()];
            contents.extend(device.mac.clone());
            ObjectRow {
                key: format!("device-{index}"),
                name: device.name.clone(),
                contents,
                note: device.note.clone(),
                used_by: used_by(policy.uses_of_address(&device.name)),
                unused: unused(&device.name),
            }
        })
        .collect();
    let groups = policy
        .address_groups
        .iter()
        .enumerate()
        .map(|(index, group)| ObjectRow {
            key: format!("address_group-{index}"),
            name: group.name.clone(),
            contents: group.members.iter().map(Address::describe).collect(),
            note: group.note.clone(),
            used_by: used_by(policy.uses_of_address(&group.name)),
            unused: unused(&group.name),
        })
        .collect();
    vec![
        ObjectCard {
            kind: "network",
            title: "Networks",
            icon: icons::TREE_STRUCTURE,
            add: "Add a network",
            contents_label: "Addresses and names",
            mono: true,
            empty: "None yet. A network names addresses or domain names that a rule's traffic goes to or comes from.",
            rows: networks,
        },
        ObjectCard {
            kind: "device",
            title: "Devices",
            icon: icons::DEVICES,
            add: "Add a device",
            contents_label: "Address",
            mono: true,
            empty: "None yet. A device names one address, such as a printer or a server.",
            rows: devices,
        },
        ObjectCard {
            kind: "address_group",
            title: "Address groups",
            icon: icons::STACK,
            add: "Add an address group",
            contents_label: "Members",
            mono: false,
            empty: "None yet. A group gathers networks, devices, users and groups under one name.",
            rows: groups,
        },
    ]
}

/// The dialogs that add and change the Addresses tab's objects.
fn address_dialogs(policy: &Policy) -> Vec<ObjectDialog> {
    let mut dialogs = vec![
        ObjectDialog::new_object("network", "Add a network", policy),
        ObjectDialog::new_object("device", "Add a device", policy),
        ObjectDialog::new_object("address_group", "Add an address group", policy),
    ];
    for (index, object) in policy.networks.iter().enumerate() {
        let mut dialog = ObjectDialog::changing(
            "network",
            &format!("network-{index}"),
            &object.name,
            &object.note,
        );
        dialog.text = object.contents().join("\n");
        dialogs.push(dialog);
    }
    for (index, device) in policy.devices.iter().enumerate() {
        let mut dialog = ObjectDialog::changing(
            "device",
            &format!("device-{index}"),
            &device.name,
            &device.note,
        );
        dialog.text = device.address.to_string();
        dialog.mac = match &device.mac {
            Some(mac) => mac.clone(),
            None => String::new(),
        };
        dialogs.push(dialog);
    }
    for (index, group) in policy.address_groups.iter().enumerate() {
        let mut dialog = ObjectDialog::changing(
            "address_group",
            &format!("address_group-{index}"),
            &group.name,
            &group.note,
        );
        dialog.text = group
            .members
            .iter()
            .map(Address::describe)
            .collect::<Vec<_>>()
            .join("\n");
        dialogs.push(dialog);
    }
    dialogs
}

/// The Services tab's cards: services and service groups.
fn service_cards(policy: &Policy) -> Vec<ObjectCard> {
    let services = policy
        .services
        .iter()
        .enumerate()
        .map(|(index, service)| ObjectRow {
            key: format!("service-{index}"),
            name: service.name.clone(),
            contents: vec![Service::Entries(service.entries.clone()).describe()],
            note: service.note.clone(),
            used_by: used_by(policy.uses_of_service(&service.name)),
            unused: false,
        })
        .collect();
    let groups = policy
        .service_groups
        .iter()
        .enumerate()
        .map(|(index, group)| ObjectRow {
            key: format!("service_group-{index}"),
            name: group.name.clone(),
            contents: group.members.clone(),
            note: group.note.clone(),
            used_by: used_by(policy.uses_of_service(&group.name)),
            unused: false,
        })
        .collect();
    vec![
        ObjectCard {
            kind: "service",
            title: "Services",
            icon: icons::DOOR_OPEN,
            add: "Add a service",
            contents_label: "Covers",
            mono: false,
            empty: "None yet. A service names ports and protocols, such as TCP 443 for HTTPS.",
            rows: services,
        },
        ObjectCard {
            kind: "service_group",
            title: "Service groups",
            icon: icons::STACK,
            add: "Add a service group",
            contents_label: "Members",
            mono: false,
            empty: "None yet. A group gathers services under one name.",
            rows: groups,
        },
    ]
}

/// The dialogs that add and change the Services tab's objects.
fn service_dialogs(policy: &Policy) -> Vec<ObjectDialog> {
    let mut dialogs = vec![
        ObjectDialog::new_object("service", "Add a service", policy),
        ObjectDialog::new_object("service_group", "Add a service group", policy),
    ];
    for (index, service) in policy.services.iter().enumerate() {
        let mut dialog = ObjectDialog::changing(
            "service",
            &format!("service-{index}"),
            &service.name,
            &service.note,
        );
        dialog.service = ServiceFields::of(&Service::Entries(service.entries.clone()));
        dialogs.push(dialog);
    }
    for (index, group) in policy.service_groups.iter().enumerate() {
        let mut dialog = ObjectDialog::changing(
            "service_group",
            &format!("service_group-{index}"),
            &group.name,
            &group.note,
        );
        dialog.choices = choices(policy, Some(group));
        dialogs.push(dialog);
    }
    dialogs
}

/// The page after a change: section `tab` saying the change is made, or
/// again with why it was refused or failed.
async fn after(
    app: &App,
    who: &Who,
    reply: Result<Reply, String>,
    tab: Tab,
    done: &str,
) -> Response {
    match reply {
        Ok(Reply::Done) => see_other_to(&tab.href(Some(done))),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message } | Reply::Error { message }) => {
            view(app, who, tab, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a firewall change with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The rule end a form names: "anywhere", "clients", or "user", "group",
/// "network", "domain" or "object" with the name or network typed beside it,
/// whose label is `field`.
fn address(kind: &str, value: &str, field: &str) -> Result<Address, String> {
    let value = value.trim();
    let named = |what: &str| match value.is_empty() {
        true => Err(format!("{field} names a {what}, but none is typed")),
        false => Ok(value.to_owned()),
    };
    match kind {
        "anywhere" => Ok(Address::Anywhere),
        "clients" => Ok(Address::Clients),
        "user" => named("user").map(Address::User),
        "group" => named("group").map(Address::Group),
        "object" => named("network, device or address group").map(Address::Object),
        "network" => Network::parse(&named("network")?).map(Address::Network),
        "domain" => Domain::parse(&named("domain name")?).map(Address::Domain),
        other => Err(format!("'{other}' is not a choice for {field}")),
    }
}

/// The protocols and ports typed into a form: TCP and UDP ports separated
/// by commas, and ICMP when `icmp`.
fn entries(tcp: &str, udp: &str, icmp: bool) -> Result<Vec<Entry>, String> {
    let ports = |text: &str| -> Result<Vec<Ports>, String> {
        text.split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(Ports::parse)
            .collect()
    };
    let mut entries: Vec<Entry> = ports(tcp)?.into_iter().map(Entry::Tcp).collect();
    entries.extend(ports(udp)?.into_iter().map(Entry::Udp));
    if icmp {
        entries.push(Entry::Icmp);
    }
    Ok(entries)
}

/// The service a rule's form names: any, ports and protocols, or a service
/// or service group by name.
fn service(fields: &Fields) -> Result<Service, String> {
    match fields.one("service") {
        "any" => Ok(Service::Any),
        "named" => match fields.one("service_name").trim() {
            "" => Err("the rule names a service, but none is typed".to_owned()),
            name => Ok(Service::Named(name.to_owned())),
        },
        "entries" => {
            let entries = entries(fields.one("tcp"), fields.one("udp"), fields.has("icmp"))?;
            match entries.is_empty() {
                true => Err("the rule names ports and protocols, but none is given".to_owned()),
                false => Ok(Service::Entries(entries)),
            }
        }
        other => Err(format!("'{other}' is not a service the page offers")),
    }
}

/// The rule a rule's form describes, whose fields RULE_FIELDS names.
pub(super) fn rule_form(fields: &Fields) -> Result<RuleForm, String> {
    let action = match fields.one("action") {
        "allow" => Action::Allow,
        "deny" => Action::Deny,
        other => return Err(format!("'{other}' is not allow or deny")),
    };
    Ok(RuleForm {
        action,
        from: address(fields.one("from"), fields.one("from_value"), "From")?,
        to: address(fields.one("to"), fields.one("to_value"), "To")?,
        service: service(fields)?,
        log: fields.has("log"),
        schedule: schedule(fields)?,
        last_day: match fields.one("last_day").trim() {
            "" => None,
            day => Some(day.to_owned()),
        },
        remark: fields.one("remark").trim().to_owned(),
    })
}

/// Sends `edit` of the draft to the helper, then shows section `tab`.
async fn send(app: &App, who: &Who, csrf: &str, edit: FirewallEdit, tab: Tab) -> Response {
    let reply = app
        .helper
        .call(Call::EditFirewall {
            session: who.session.clone(),
            csrf: csrf.to_owned(),
            edit,
        })
        .await;
    after(app, who, reply, tab, "edited").await
}

/// Adds a rule to the draft.
pub(super) async fn add_rule(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let fields = Fields(form);
    let read = fields.only(&RULE_FIELDS).and_then(|()| {
        let at = match fields.one("place") {
            "top" => Ok(Some(0)),
            "end" => Ok(None),
            other => Err(format!("'{other}' is not first or last")),
        };
        Ok(FirewallEdit::AddRule {
            at: at?,
            rule: rule_form(&fields)?,
        })
    });
    match read {
        Ok(edit) => send(&app, &who, fields.one("csrf"), edit, Tab::Rules).await,
        Err(message) => {
            view(
                &app,
                &who,
                Tab::Rules,
                Some(Notice::refused(sentence(&message))),
            )
            .await
        }
    }
}

/// Changes a rule in the draft.
pub(super) async fn update_rule(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let fields = Fields(form);
    let read = fields.only(&RULE_FIELDS).and_then(|()| {
        let id = fields.one("id");
        Ok(FirewallEdit::UpdateRule {
            id: id
                .parse()
                .map_err(|error| format!("'{id}' is not a rule's number: {error}"))?,
            rule: rule_form(&fields)?,
        })
    });
    match read {
        Ok(edit) => send(&app, &who, fields.one("csrf"), edit, Tab::Rules).await,
        Err(message) => {
            view(
                &app,
                &who,
                Tab::Rules,
                Some(Notice::refused(sentence(&message))),
            )
            .await
        }
    }
}

#[derive(Deserialize)]
pub(super) struct ChangeForm {
    csrf: String,
    id: u64,
    /// "move", "on", "off" or "remove".
    change: String,
    /// Where "move" puts the rule, counting from 0.
    #[serde(default)]
    to: usize,
}

/// Moves a rule, turns it on or off, or removes it, in the draft.
pub(super) async fn change_rule(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ChangeForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let edit = match form.change.as_str() {
        "move" => FirewallEdit::MoveRule {
            id: form.id,
            to: form.to,
        },
        "on" => FirewallEdit::SetRuleOn {
            id: form.id,
            on: true,
        },
        "off" => FirewallEdit::SetRuleOn {
            id: form.id,
            on: false,
        },
        "remove" => FirewallEdit::RemoveRule { id: form.id },
        other => {
            let notice = Notice::refused(sentence(&format!("'{other}' is not a change to a rule")));
            return view(&app, &who, Tab::Rules, Some(notice)).await;
        }
    };
    send(&app, &who, &form.csrf, edit, Tab::Rules).await
}

/// An address group's member as its form writes it: "user alice", "group
/// staff", "domain files.example.com", a network, or the name of a network,
/// device or address group. No such name has a `*`, so a domain with one
/// needs no word in front.
fn member(line: &str) -> Result<Address, String> {
    if let Some(name) = line.strip_prefix("user ") {
        return Ok(Address::User(name.trim().to_owned()));
    }
    if let Some(name) = line.strip_prefix("group ") {
        return Ok(Address::Group(name.trim().to_owned()));
    }
    if let Some(name) = line.strip_prefix("domain ") {
        return Domain::parse(name).map(Address::Domain);
    }
    if line.contains('*') {
        return Domain::parse(line).map(Address::Domain);
    }
    let name_like = line
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c));
    match Network::parse(line) {
        Ok(network) => Ok(Address::Network(network)),
        Err(error) => match name_like {
            true => Ok(Address::Object(line.to_owned())),
            false => Err(error),
        },
    }
}

/// Whether `part` of what a network's form lists is a network or an address,
/// and not a domain name.
fn writes_network(part: &str) -> bool {
    part.contains([':', '/']) || part.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// The object an object's form describes, as the edit that puts it in the
/// draft.
fn object_edit(fields: &Fields) -> Result<FirewallEdit, String> {
    let name = fields.one("name").trim().to_owned();
    let note = fields.one("note").trim().to_owned();
    let replacing = match fields.one("replacing") {
        "" => None,
        old => Some(old.to_owned()),
    };
    match fields.one("kind") {
        "network" => {
            let (networks, domains): (Vec<&str>, Vec<&str>) = fields
                .one("networks")
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|part| !part.is_empty())
                .partition(|part| writes_network(part));
            Ok(FirewallEdit::PutNetwork {
                object: NetworkObject {
                    name,
                    networks: networks
                        .into_iter()
                        .map(Network::parse)
                        .collect::<Result<_, _>>()?,
                    domains: domains
                        .into_iter()
                        .map(Domain::parse)
                        .collect::<Result<_, _>>()?,
                    note,
                },
                replacing,
            })
        }
        "device" => {
            let typed = fields.one("address").trim();
            let address: IpAddr = typed
                .parse()
                .map_err(|error| format!("'{typed}' is not an IP address: {error}"))?;
            let mac = match fields.one("mac") {
                "" => None,
                mac => Some(mac.to_owned()),
            };
            Ok(FirewallEdit::PutDevice {
                object: PolicyDevice {
                    name,
                    address,
                    mac,
                    note,
                },
                replacing,
            })
        }
        "service" => Ok(FirewallEdit::PutService {
            object: ServiceObject {
                name,
                entries: entries(fields.one("tcp"), fields.one("udp"), fields.has("icmp"))?,
                note,
            },
            replacing,
        }),
        "address_group" => {
            let members = fields
                .one("members")
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(member)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(FirewallEdit::PutAddressGroup {
                object: AddressGroup {
                    name,
                    members,
                    note,
                },
                replacing,
            })
        }
        "service_group" => Ok(FirewallEdit::PutServiceGroup {
            object: ServiceGroup {
                name,
                members: fields.all("member").map(str::to_owned).collect(),
                note,
            },
            replacing,
        }),
        other => Err(format!("'{other}' is not a kind of object")),
    }
}

/// Adds an object to the draft, or changes one.
pub(super) async fn put_object(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let fields = Fields(form);
    let tab = match fields.one("tab") {
        "" => Tab::of_kind(fields.one("kind")),
        named => match Tab::named(named) {
            Ok(tab) => tab,
            Err(message) => return bad_request(&message),
        },
    };
    match fields
        .only(&OBJECT_FIELDS)
        .and_then(|()| object_edit(&fields))
    {
        Ok(edit) => send(&app, &who, fields.one("csrf"), edit, tab).await,
        Err(message) => view(&app, &who, tab, Some(Notice::refused(sentence(&message)))).await,
    }
}

#[derive(Deserialize)]
pub(super) struct RemoveForm {
    csrf: String,
    kind: String,
    name: String,
}

/// Removes an object from the draft.
pub(super) async fn remove_object(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let tab = Tab::of_kind(&form.kind);
    let name = form.name;
    let edit = match form.kind.as_str() {
        "network" => FirewallEdit::RemoveNetwork { name },
        "device" => FirewallEdit::RemoveDevice { name },
        "address_group" => FirewallEdit::RemoveAddressGroup { name },
        "service" => FirewallEdit::RemoveService { name },
        "service_group" => FirewallEdit::RemoveServiceGroup { name },
        other => {
            let notice = Notice::refused(sentence(&format!("'{other}' is not a kind of object")));
            return view(&app, &who, tab, Some(notice)).await;
        }
    };
    send(&app, &who, &form.csrf, edit, tab).await
}

#[derive(Deserialize)]
pub(super) struct DraftForm {
    csrf: String,
    /// The section the form was sent from, which the page returns to.
    #[serde(default)]
    tab: String,
}

/// Applies the draft.
pub(super) async fn apply(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DraftForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let tab = match Tab::named(&form.tab) {
        Ok(tab) => tab,
        Err(message) => return bad_request(&message),
    };
    let reply = app
        .helper
        .call(Call::ApplyFirewall {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    after(&app, &who, reply, tab, "applied").await
}

/// Drops the draft.
pub(super) async fn discard(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DraftForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let tab = match Tab::named(&form.tab) {
        Ok(tab) => tab,
        Err(message) => return bad_request(&message),
    };
    let reply = app
        .helper
        .call(Call::DiscardFirewall {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    after(&app, &who, reply, tab, "discarded").await
}

/// The scan settings a form gives: an empty rate for no limit, the ports
/// separated by commas or spaces, and the seconds each probe waits.
fn scan_settings(fields: &Fields) -> Result<ScanSettings, String> {
    let rate =
        match fields.one("rate").trim() {
            "" => None,
            typed => Some(typed.parse::<u32>().map_err(|error| {
                format!("'{typed}' is not a number of probes a second: {error}")
            })?),
        };
    let ports = fields
        .one("ports")
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|part| !part.is_empty())
        .map(|part| {
            part.parse::<u16>()
                .map_err(|error| format!("'{part}' is not a port: {error}"))
        })
        .collect::<Result<Vec<u16>, String>>()?;
    let typed = fields.one("wait").trim();
    let wait_seconds = typed
        .parse::<u32>()
        .map_err(|error| format!("'{typed}' is not a number of seconds: {error}"))?;
    Ok(ScanSettings {
        rate,
        ports,
        wait_seconds,
    })
}

/// Who posted a form, and its fields, which must be among `known`.
async fn posted(
    app: &App,
    headers: &HeaderMap,
    form: Vec<(String, String)>,
    known: &[&str],
) -> Result<(Who, Fields), Box<Response>> {
    let who = match signed_in(app, headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return Err(Box::new(see_other("/login", &[]))),
        Err(error) => return Err(Box::new(failure(&error))),
    };
    let fields = Fields(form);
    match fields.only(known) {
        Ok(()) => Ok((who, fields)),
        Err(message) => Err(Box::new(bad_request(&message))),
    }
}

/// Starts a scan of the network the form names.
pub(super) async fn start_scan(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (who, fields) = match posted(&app, &headers, form, &["csrf", "network"]).await {
        Ok(posted) => posted,
        Err(response) => return *response,
    };
    let reply = app
        .helper
        .call(Call::StartScan {
            session: who.session.clone(),
            csrf: fields.one("csrf").to_owned(),
            network: fields.one("network").to_owned(),
        })
        .await;
    after(&app, &who, reply, Tab::Devices, "scanning").await
}

/// Stops the running scan.
pub(super) async fn stop_scan(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (who, fields) = match posted(&app, &headers, form, &["csrf"]).await {
        Ok(posted) => posted,
        Err(response) => return *response,
    };
    let reply = app
        .helper
        .call(Call::StopScan {
            session: who.session.clone(),
            csrf: fields.one("csrf").to_owned(),
        })
        .await;
    after(&app, &who, reply, Tab::Devices, "stopping").await
}

/// Stores how scans run.
pub(super) async fn save_scan_settings(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (who, fields) = match posted(&app, &headers, form, &["csrf", "rate", "ports", "wait"]).await
    {
        Ok(posted) => posted,
        Err(response) => return *response,
    };
    let settings = match scan_settings(&fields) {
        Ok(settings) => settings,
        Err(message) => {
            return view(
                &app,
                &who,
                Tab::Devices,
                Some(Notice::refused(sentence(&message))),
            )
            .await;
        }
    };
    let reply = app
        .helper
        .call(Call::SaveScanSettings {
            session: who.session.clone(),
            csrf: fields.one("csrf").to_owned(),
            settings,
        })
        .await;
    after(&app, &who, reply, Tab::Devices, "scan-settings").await
}

/// Puts the found hosts the form checks into the draft, with the address
/// group the form names.
pub(super) async fn add_found(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (who, fields) = match posted(&app, &headers, form, &["csrf", "address", "group"]).await {
        Ok(posted) => posted,
        Err(response) => return *response,
    };
    let addresses = match fields
        .all("address")
        .map(|typed| {
            typed
                .parse::<IpAddr>()
                .map_err(|error| format!("'{typed}' is not an IP address: {error}"))
        })
        .collect::<Result<Vec<IpAddr>, String>>()
    {
        Ok(addresses) => addresses,
        Err(message) => return bad_request(&message),
    };
    let reply = app
        .helper
        .call(Call::AddFound {
            session: who.session.clone(),
            csrf: fields.one("csrf").to_owned(),
            addresses,
            group: fields.one("group").to_owned(),
        })
        .await;
    after(&app, &who, reply, Tab::Devices, "edited").await
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::super::testing::{self, got};
    use super::*;
    use crate::client::PendingReply;
    use crate::domain_watch::{Doubt, Lookup};
    use crate::domains::tests::{domain, given};
    use crate::policy::{Day, Minute, Schedule};
    use crate::protocol::DomainView;

    const NOW: u64 = 1_800_000_000;

    fn fields(pairs: &[(&str, &str)]) -> Fields {
        Fields::from_pairs(pairs)
    }

    /// The domain names in two rules: every name below lab.example.com, and
    /// build.example.net, which has no address.
    fn names() -> DomainsView {
        let doubt = Doubt {
            at: NOW,
            why: "10.0.0.5 is a private address".to_owned(),
        };
        let lookup = Lookup {
            at: NOW,
            problem: Some("9.9.9.9 has no address for it".to_owned()),
        };
        DomainsView {
            domains: vec![
                DomainView {
                    domain: domain("*.lab.example.com"),
                    rules: vec![3, 7],
                    addresses: 1250,
                    lookup: None,
                    doubt: Some(doubt),
                },
                DomainView {
                    domain: domain("build.example.net"),
                    rules: vec![3],
                    addresses: 0,
                    lookup: Some(lookup),
                    doubt: None,
                },
            ],
            servers: vec![IpAddr::from([9, 9, 9, 9]), IpAddr::from([10, 20, 0, 53])],
            problems: vec!["addresses are missing from the firewall: nft failed".to_owned()],
        }
    }

    /// What a helper with those names in its rules replies to the owner.
    fn replied(request: Call) -> Reply {
        match request {
            Call::Whoami { session } if session == "token" => testing::owner(),
            Call::Firewall { .. } => Reply::Firewall {
                view: Box::new(FirewallView {
                    applied: Policy::default(),
                    draft: None,
                    changes: Vec::new(),
                    counts: BTreeMap::new(),
                    isolation_kept: false,
                    applied_by: "alex".to_owned(),
                    applied_at: NOW,
                    checked: true,
                    iptables: false,
                    today: "2027-01-15".to_owned(),
                    names: names(),
                }),
            },
            Call::DomainAddresses { domain, page, .. } if domain == "*.lab.example.com" => {
                let of_git = given("git.lab.example.com", NOW, NOW + 3600);
                Reply::DomainAddresses {
                    domain: names().domains[0].domain.clone(),
                    total: 1250,
                    page,
                    pages: 13,
                    addresses: vec![(IpAddr::from([203, 0, 113, 5]), of_git)],
                }
            }
            Call::DomainAddresses { domain, .. } => Reply::Invalid {
                message: format!("no rule in force names {domain}"),
            },
            _other => Reply::Denied,
        }
    }

    /// The panel on a port of its own, over the helper of [`replied`].
    async fn panel() -> u16 {
        let helper = Helper::new(|request| -> PendingReply {
            let reply = replied(request);
            Box::pin(async move { Ok(reply) })
        });
        testing::serve(router(testing::app(helper))).await
    }

    #[test]
    fn the_addresses_tab_lists_the_domain_names_in_the_rules() {
        testing::run(async {
            let port = panel().await;
            let (status, _, page) = got(port, "/firewall?tab=addresses", None).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            for part in [
                "Domain names in the rules",
                "href=\"/firewall/domain?name=%2A.lab.example.com\">1,250</a>",
                "href=\"/firewall#rule:7\">7</a>",
                "By VPN clients",
                "10.0.0.5 is a private address.",
                "9.9.9.9 has no address for it.",
                "Replies to VPN clients are read from 9.9.9.9, 10.20.0.53.",
                "Addresses are missing from the firewall: nft failed.",
            ] {
                assert!(page.contains(part), "{part}: {page}");
            }
            let (_, _, rules) = got(port, "/firewall", None).await;
            assert!(!rules.contains("Domain names in the rules"), "{rules}");
        });
    }

    #[test]
    fn a_domains_page_lists_its_addresses_and_leads_to_the_next_ones() {
        testing::run(async {
            let port = panel().await;
            let page = "/firewall/domain?name=%2A.lab.example.com";
            let (status, _, first) = got(port, page, None).await;
            assert_eq!(status, StatusCode::OK, "{first}");
            for part in [
                "<h1 class=\"h1 wrap-any\">*.lab.example.com</h1>",
                ">1,250</span>",
                "203.0.113.5",
                "git.lab.example.com",
                "href=\"/firewall/domain?name=%2A.lab.example.com&#38;page=2\"",
            ] {
                assert!(first.contains(part), "{part}: {first}");
            }
            assert!(!first.contains("Previous addresses"), "{first}");
            let (_, _, last) = got(port, &format!("{page}&page=13"), None).await;
            assert!(!last.contains("Next addresses"), "{last}");
            let previous = "href=\"/firewall/domain?name=%2A.lab.example.com&#38;page=12\"";
            assert!(last.contains(previous), "{last}");
            let (status, _, other) = got(port, "/firewall/domain?name=a.example.org", None).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{other}");
            assert!(
                other.contains("o rule in force names a.example.org"),
                "{other}"
            );
        });
    }

    /// The fields a browser posts from `dialog` as it starts.
    fn posted(dialog: &RuleDialog) -> Fields {
        let mut pairs = vec![
            (
                "action".to_owned(),
                (if dialog.allow { "allow" } else { "deny" }).to_owned(),
            ),
            ("from".to_owned(), dialog.from.to_owned()),
            ("from_value".to_owned(), dialog.from_value.clone()),
            ("to".to_owned(), dialog.to.to_owned()),
            ("to_value".to_owned(), dialog.to_value.clone()),
            ("service".to_owned(), dialog.service.kind.to_owned()),
            ("tcp".to_owned(), dialog.service.tcp.clone()),
            ("udp".to_owned(), dialog.service.udp.clone()),
            ("service_name".to_owned(), dialog.service.name.clone()),
            ("last_day".to_owned(), dialog.last_day.clone()),
            ("remark".to_owned(), dialog.remark.clone()),
        ];
        pairs.extend(dialog.when.posted());
        if dialog.service.icmp {
            pairs.push(("icmp".to_owned(), "on".to_owned()));
        }
        if dialog.log {
            pairs.push(("log".to_owned(), "on".to_owned()));
        }
        Fields(pairs)
    }

    #[test]
    fn a_plain_host_lists_no_rule_for_what_clients_send_to_it() {
        let dropped: Vec<&str> = PROTECTED
            .iter()
            .filter(|rule| !HOST_PROTECTED.contains(rule))
            .copied()
            .collect();
        assert_eq!(
            dropped,
            ["Clients connect to this server only for ICMP and the panel or portal where admitted"]
        );
    }

    #[test]
    fn a_form_names_an_end_and_a_service() {
        assert_eq!(address("clients", "", "From"), Ok(Address::Clients));
        assert_eq!(
            address("group", " staff ", "From"),
            Ok(Address::Group("staff".to_owned()))
        );
        assert_eq!(
            address("network", "10.10.0.0/24", "To"),
            Network::parse("10.10.0.0/24").map(Address::Network)
        );
        assert!(
            address("user", "", "From")
                .unwrap_err()
                .contains("none is typed")
        );
        assert_eq!(
            address("domain", " *.Example.com ", "To"),
            Domain::parse("*.example.com").map(Address::Domain)
        );
        assert!(address("domain", "nas", "To").is_err());
        assert!(address("everyone", "", "To").is_err());
        let any = fields(&[("service", "any")]);
        assert_eq!(service(&any), Ok(Service::Any));
        let ports = fields(&[
            ("service", "entries"),
            ("tcp", "22, 8000-8080"),
            ("udp", "53"),
            ("icmp", "on"),
        ]);
        assert_eq!(
            service(&ports),
            Ok(Service::Entries(vec![
                Entry::Tcp(Ports::parse("22").unwrap()),
                Entry::Tcp(Ports::parse("8000-8080").unwrap()),
                Entry::Udp(Ports::parse("53").unwrap()),
                Entry::Icmp,
            ]))
        );
        let none = fields(&[("service", "entries"), ("tcp", " ")]);
        assert!(service(&none).unwrap_err().contains("none is given"));
        let named = fields(&[("service", "named"), ("service_name", " Web ")]);
        assert_eq!(service(&named), Ok(Service::Named("Web".to_owned())));
        let wide = fields(&[("service", "entries"), ("tcp", "70000")]);
        assert!(service(&wide).is_err());
    }

    #[test]
    fn a_rules_dialog_posts_the_rule_back_unchanged() {
        let rule = Rule {
            id: 6,
            action: Action::Deny,
            from: Address::Group("staff".to_owned()),
            to: Address::Network(Network::parse("10.20.0.0/16").unwrap()),
            service: Service::Entries(vec![
                Entry::Tcp(Ports::parse("22").unwrap()),
                Entry::Udp(Ports::parse("500-501").unwrap()),
                Entry::Icmp,
            ]),
            enabled: true,
            log: true,
            schedule: Some(Schedule {
                days: BTreeSet::from([Day::Monday, Day::Friday]),
                start: Minute::parse("22:00").unwrap(),
                end: Minute::parse("06:00").unwrap(),
            }),
            last_day: Some("2027-03-31".to_owned()),
            remark: "Lab".to_owned(),
            kept: None,
            by: "sam".to_owned(),
            created: 50,
        };
        let dialog = posted(&RuleDialog::of(&rule));
        assert_eq!(dialog.only(&RULE_FIELDS), Ok(()));
        let back = rule_form(&dialog).unwrap();
        assert_eq!(back.action, rule.action);
        assert_eq!(back.from, rule.from);
        assert_eq!(back.to, rule.to);
        assert_eq!(back.service, rule.service);
        assert_eq!(back.schedule, rule.schedule);
        assert_eq!(back.last_day, rule.last_day);
        assert_eq!(back.remark, rule.remark);
        assert!(back.log);
        let fresh = RuleDialog::new_rule("/firewall/rules/add", "Add to the draft");
        let fresh = rule_form(&posted(&fresh)).unwrap();
        assert_eq!(fresh.from, Address::Clients);
        assert_eq!(fresh.to, Address::Anywhere);
        assert_eq!(fresh.service, Service::Any);
        assert_eq!(fresh.schedule, None);
        assert_eq!(fresh.last_day, None);
    }

    #[test]
    fn a_member_line_names_a_user_group_network_or_object() {
        assert_eq!(member("user alice"), Ok(Address::User("alice".to_owned())));
        assert_eq!(
            member("group staff"),
            Ok(Address::Group("staff".to_owned()))
        );
        assert_eq!(
            member("10.0.0.0/8"),
            Network::parse("10.0.0.0/8").map(Address::Network)
        );
        assert_eq!(
            member("Lab printers"),
            Ok(Address::Object("Lab printers".to_owned()))
        );
        assert!(member("10.0.0.0/33").is_err());
        for (line, shown) in [
            ("domain files.example.com", "files.example.com"),
            ("domain *.example.com", "*.example.com"),
            ("*.example.com", "*.example.com"),
        ] {
            let read = member(line).unwrap();
            assert_eq!(read, Domain::parse(shown).map(Address::Domain).unwrap());
            assert_eq!(member(&read.describe()), Ok(read));
        }
        assert!(member("files.*.com").is_err());
    }

    #[test]
    fn an_object_form_describes_each_kind() {
        let network = fields(&[
            ("kind", "network"),
            ("name", " Lab "),
            (
                "networks",
                "10.20.0.0/16\n*.example.com\n10.30.0.0/16, 2001:db8::/48 wiki.example.net",
            ),
        ]);
        match object_edit(&network).unwrap() {
            FirewallEdit::PutNetwork { object, replacing } => {
                assert_eq!(object.name, "Lab");
                assert_eq!(
                    object.contents(),
                    [
                        "10.20.0.0/16",
                        "10.30.0.0/16",
                        "2001:db8::/48",
                        "*.example.com",
                        "wiki.example.net"
                    ]
                );
                assert_eq!(replacing, None);
            }
            other => panic!("a network form made {other:?}"),
        }
        for wrong in ["10.20.0.0/33", "10.20.0", "https://example.com/", "nas"] {
            let form = fields(&[("kind", "network"), ("name", "Lab"), ("networks", wrong)]);
            assert!(object_edit(&form).is_err(), "{wrong}");
        }
        let device = fields(&[
            ("kind", "device"),
            ("name", "Printer"),
            ("address", "10.20.0.15"),
            ("mac", "aa:bb:cc:dd:ee:ff"),
            ("replacing", "Old printer"),
        ]);
        match object_edit(&device).unwrap() {
            FirewallEdit::PutDevice { object, replacing } => {
                assert_eq!(object.address.to_string(), "10.20.0.15");
                assert_eq!(object.mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
                assert_eq!(replacing.as_deref(), Some("Old printer"));
            }
            other => panic!("a device form made {other:?}"),
        }
        let group = fields(&[
            ("kind", "service_group"),
            ("name", "Web"),
            ("member", "HTTPS"),
            ("member", "HTTP"),
        ]);
        match object_edit(&group).unwrap() {
            FirewallEdit::PutServiceGroup { object, .. } => {
                assert_eq!(object.members, ["HTTPS", "HTTP"]);
            }
            other => panic!("a service group form made {other:?}"),
        }
        let address = fields(&[("kind", "device"), ("address", "printer")]);
        assert!(
            object_edit(&address)
                .unwrap_err()
                .contains("not an IP address")
        );
        assert!(object_edit(&fields(&[("kind", "rule")])).is_err());
    }

    #[test]
    fn the_sections_link_to_themselves() {
        assert_eq!(Tab::named(""), Ok(Tab::Rules));
        assert_eq!(Tab::named("services"), Ok(Tab::Services));
        assert!(Tab::named("objects").is_err());
        assert_eq!(Tab::Rules.href(Some("applied")), "/firewall?done=applied");
        assert_eq!(
            Tab::Addresses.href(Some("edited")),
            "/firewall?tab=addresses&done=edited"
        );
        assert_eq!(Tab::of_kind("service_group"), Tab::Services);
        assert_eq!(Tab::of_kind("device"), Tab::Addresses);
        assert_eq!(Tab::named("devices"), Ok(Tab::Devices));
        assert_eq!(Tab::Devices.href(None), "/firewall?tab=devices");
    }

    #[test]
    fn the_scan_settings_form_reads_an_empty_rate_as_no_limit() {
        let settings = scan_settings(&fields(&[
            ("rate", " "),
            ("ports", "22, 443  8080"),
            ("wait", "3"),
        ]))
        .unwrap();
        assert_eq!(
            (settings.rate, settings.ports, settings.wait_seconds),
            (None, vec![22, 443, 8080], 3)
        );
        let rated = scan_settings(&fields(&[("rate", "200"), ("ports", ""), ("wait", "2")]));
        assert_eq!(rated.unwrap().rate, Some(200));
        assert!(
            scan_settings(&fields(&[("ports", "ssh"), ("wait", "2")]))
                .unwrap_err()
                .contains("not a port")
        );
        assert!(scan_settings(&fields(&[("wait", "")])).is_err());
    }

    #[test]
    fn a_neighbor_opens_a_device_dialog_filled_in() {
        for (address, name) in [("10.20.0.31", "10.20.0.31"), ("fd00:20::40", "fd00-20--40")] {
            let address: IpAddr = address.parse().unwrap();
            let row = NeighborRow {
                key: "neighbor-2".to_owned(),
                address: address.to_string(),
                mac: "a4:83:e7:5e:00:31".to_owned(),
                named: None,
            };
            let dialog = ObjectDialog::neighbor(&row, device_name(address));
            assert_eq!(
                (dialog.kind, dialog.key.as_str(), dialog.tab),
                ("device", "neighbor-2", "devices")
            );
            assert_eq!(
                (dialog.text, dialog.mac),
                (address.to_string(), row.mac.clone())
            );
            assert_eq!(dialog.name, name);
            crate::policy::check_object_name(&dialog.name, "device").unwrap();
        }
    }

    #[test]
    fn clients_are_listed_by_user_with_their_tunnel_addresses() {
        let template = crate::occtl::Fake::sample(0).sessions.remove(0);
        let session = |user: &str, ipv6: Option<&str>| VpnSession {
            user: user.to_owned(),
            group: None,
            vpn_ipv4: Some("192.168.99.10".to_owned()),
            vpn_ipv6: ipv6.map(str::to_owned),
            remote_ip: Some("203.0.113.7".to_owned()),
            ..template.clone()
        };
        let rows = client_rows(vec![
            session("sam", None),
            session("alex", Some("fd3e::10")),
        ]);
        let users: Vec<&str> = rows.iter().map(|row| row.user.as_str()).collect();
        assert_eq!(users, ["alex", "sam"]);
        assert_eq!(rows[0].addresses, ["192.168.99.10", "fd3e::10"]);
        assert_eq!(
            (rows[1].group.as_deref(), rows[1].from.as_deref()),
            (None, Some("203.0.113.7"))
        );
    }
}
