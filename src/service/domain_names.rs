//! The domain names in the firewall's rules, as the service has them
//! followed. It tells the watch what the rules in force name, which DNS
//! servers the VPN gives its clients and whether this server saves the
//! addresses. It shows what the watch knows, and with split tunnel it gives
//! clients routes to the private addresses of single names.

use std::sync::Arc;

use super::*;
use crate::console::log_warn;
use crate::domain_watch::{Message, Orders, View, Watched};
use crate::domains::{self, Domain, Followed, Given, Hosts, Limits};
use crate::files;
use crate::policy_firewall::{self, Input};
use crate::protocol::{DomainView, DomainsView};
use crate::session_lists::Lists;

/// The seconds between two looks at the configuration's DNS servers, which an
/// admin can change by hand.
const LOOK_EVERY: u64 = 60;

/// How many addresses a page lists.
const PER_PAGE: usize = 100;

/// The seconds after which routes that could not be brought up to date are
/// tried again.
const ROUTES_AGAIN_AFTER: u64 = 60;

/// The service's end of the watch.
pub(super) struct DomainNames {
    watched: Watched,
    /// What the watch was told last.
    told: Option<Orders>,
    /// When that was last compared with the rules and the configuration, in
    /// Unix seconds.
    looked: u64,
    /// Why some of it could not be told.
    problem: Option<String>,
    /// The file with the addresses clients have routes to, for
    /// `ocpanel site-routes`, which runs while the configuration is built.
    routes_file: PathBuf,
    /// Those addresses; none when it is not known whether the routes are up
    /// to date.
    routed: Option<Hosts>,
    /// When the routes last could not be brought up to date, in Unix
    /// seconds, and why.
    unrouted: Option<(u64, String)>,
}

impl DomainNames {
    pub(super) fn new(watched: Watched, routes_file: PathBuf) -> DomainNames {
        DomainNames {
            watched,
            told: None,
            looked: 0,
            problem: None,
            routes_file,
            routed: None,
            unrouted: None,
        }
    }

    /// Whether the routes were made for exactly `hosts`. A server without
    /// the file never had routes to a name.
    fn has_routes_to(&self, hosts: &Hosts) -> bool {
        match &self.routed {
            Some(routed) => routed == hosts,
            None => hosts.is_empty() && !self.routes_file.exists(),
        }
    }

    /// Saves `hosts` before routes are made to them.
    pub(super) fn save_hosts(&mut self, hosts: &Hosts) -> Result<(), String> {
        let saved = self.has_routes_to(hosts);
        self.routed = None;
        match saved {
            true => Ok(()),
            false => files::write_private_json(&self.routes_file, hosts),
        }
    }

    /// Notes that clients have routes to `hosts` and to no other address of
    /// a name.
    pub(super) fn routed_to(&mut self, hosts: Hosts) {
        self.routed = Some(hosts);
        self.unrouted = None;
    }

    /// What the watch knows now.
    pub(super) fn view(&self) -> Arc<View> {
        self.watched.view()
    }

    /// Has the next check read the settings and the DNS servers again, as
    /// after a change to them.
    pub(super) fn configuration_changed(&mut self) {
        self.looked = 0;
    }

    /// Has the watch read the saved addresses again, which came from the
    /// primary.
    pub(super) fn reread(&self) -> Result<(), String> {
        self.watched.send(Message::Reread)
    }
}

/// The DNS servers that `config` and the users' and groups' files in
/// `directories` give VPN clients, and what is wrong with the rest.
fn dns_servers(
    config: &ServerConfig,
    directories: &Directories,
) -> (BTreeSet<IpAddr>, Vec<String>) {
    let mut servers = BTreeSet::new();
    let mut problems = Vec::new();
    let mut named: Vec<(String, String)> = Lists::of(config)
        .dns
        .into_iter()
        .map(|server| ("the VPN server's configuration".to_owned(), server))
        .collect();
    for owner in [Owner::User, Owner::Group] {
        let names = match directories.names(owner) {
            Ok(names) => names,
            Err(error) => {
                problems.push(error);
                continue;
            }
        };
        for name in names {
            match directories.lists(owner, &name) {
                Ok(file) => named.extend(
                    file.into_iter()
                        .flat_map(|file| file.own.dns)
                        .map(|server| (format!("{} {name}", owner.noun()), server)),
                ),
                Err(error) => problems.push(error),
            }
        }
    }
    for (whose, server) in named {
        match server.parse() {
            Ok(address) => {
                servers.insert(address);
            }
            Err(error) => {
                problems.push(format!("the DNS server '{server}' of {whose}: {error}"));
            }
        }
    }
    (servers, problems)
}

/// "rule 3", "rules 3, 5".
fn rules_text(rules: &[u64]) -> String {
    let ids: Vec<String> = rules.iter().map(u64::to_string).collect();
    match ids.len() {
        1 => format!("rule {}", ids[0]),
        _ => format!("rules {}", ids.join(", ")),
    }
}

impl Service {
    /// Has the names in the rules in force at `now` followed, as after the
    /// firewall got the rules anew, whose sets can be empty.
    pub(super) fn follow_domains(&mut self, now: u64) {
        self.tell_watch(now, true);
    }

    /// Has the names followed again once the rules in force at `now`, the
    /// DNS servers in the configuration, the settings or this server's part
    /// in a cluster are others than the watch was told, and makes the routes
    /// to single names anew once their addresses are others.
    pub fn keep_domains(&mut self, now: u64) {
        if now >= self.domain_names.looked + LOOK_EVERY {
            self.tell_watch(now, false);
        }
        self.keep_domain_routes(now);
    }

    /// Saves the addresses that are not saved yet, before the server stops.
    #[cfg(unix)]
    pub fn save_domain_addresses(&self) -> Result<(), String> {
        self.domain_names.watched.save()
    }

    /// The private addresses of single names that the rules in force at
    /// `now` have clients need routes to.
    pub(super) fn named_hosts(&self, now: u64) -> Result<Hosts, String> {
        let view = self.domain_names.view();
        if view.table.count() == 0 {
            return Ok(Hosts::new());
        }
        let today = self.server_time(now)?.today;
        let policy = self.firewall_policy.applied();
        Ok(policy.named_hosts(&today, &view.table, now))
    }

    /// Makes the routes anew unless clients have those to the addresses at
    /// `now`. A new problem with it is logged.
    fn keep_domain_routes(&mut self, now: u64) {
        let failed = self.domain_names.unrouted.as_ref();
        if failed.is_some_and(|(at, _why)| now.abs_diff(*at) < ROUTES_AGAIN_AFTER) {
            return;
        }
        let last = self.domain_names.unrouted.take();
        let made =
            self.named_hosts(now)
                .and_then(|hosts| match self.domain_names.has_routes_to(&hosts) {
                    true => Ok(()),
                    false => self.sync_site_routes(now),
                });
        if let Err(why) = made {
            if last.is_none_or(|(_at, last)| last != why) {
                log_warn!(
                    "helper",
                    "the split-tunnel routes to the domain names in the firewall's rules: {why}"
                );
            }
            self.domain_names.unrouted = Some((now, why));
        }
    }

    /// Tells the watch what there is to follow at `now`, when it is another
    /// than last or `always`. A new problem with it is logged.
    fn tell_watch(&mut self, now: u64, always: bool) {
        self.domain_names.looked = now;
        let mut problems = Vec::new();
        match self.names_in_force(now) {
            Ok((followed, unread)) => {
                problems = unread;
                let limits = match self.setting(Limits::read) {
                    Ok(limits) => limits,
                    Err(error) => {
                        problems.push(error);
                        Limits::default()
                    }
                };
                let orders = Orders {
                    followed,
                    saves: !self.is_replica(),
                    limits,
                };
                if always || self.domain_names.told.as_ref() != Some(&orders) {
                    match self
                        .domain_names
                        .watched
                        .send(Message::Follow(orders.clone()))
                    {
                        Ok(()) => self.domain_names.told = Some(orders),
                        Err(error) => problems.push(error),
                    }
                }
            }
            Err(error) => problems.push(error),
        }
        let problem = (!problems.is_empty()).then(|| problems.join("; "));
        if let Some(problem) = &problem
            && self.domain_names.problem.as_ref() != Some(problem)
        {
            log_warn!(
                "helper",
                "the domain names in the firewall's rules: {problem}"
            );
        }
        self.domain_names.problem = problem;
    }

    /// What the rules in force at `now` name, with the DNS servers the VPN
    /// gives its clients, and which of those could not be read.
    fn names_in_force(&self, now: u64) -> Result<(Followed, Vec<String>), String> {
        let input = Input {
            policy: self.firewall_policy.applied(),
            sessions: &policy_firewall::Sessions::default(),
            checked: self.source_check,
            time: &self.server_time(now)?,
        };
        let followed = policy_firewall::followed(&input, BTreeSet::new());
        if followed.domains().is_empty() {
            return Ok((followed, Vec::new()));
        }
        let config = ServerConfig::read(&self.ocserv_config)?;
        let (servers, problems) = dns_servers(&config, &Directories::of(&config));
        Ok((
            Followed {
                servers,
                ..followed
            },
            problems,
        ))
    }

    /// The domain names in the rules in force on `today`, each with the
    /// rules that name it.
    fn named_domains(&self, today: &str) -> BTreeMap<Domain, Vec<u64>> {
        let policy = self.firewall_policy.applied();
        let mut named: BTreeMap<Domain, Vec<u64>> = BTreeMap::new();
        for rule in &policy.rules {
            if !rule.enabled || rule.ended(today) {
                continue;
            }
            let mut domains = policy.members(&rule.from).domains;
            domains.extend(policy.members(&rule.to).domains);
            for domain in domains {
                named.entry(domain).or_default().push(rule.id);
            }
        }
        named
    }

    /// What is known at `now`, on the day `today`, of the domain names in
    /// the rules in force.
    pub(super) fn domains_view(&self, now: u64, today: &str) -> DomainsView {
        let view = self.domain_names.view();
        let domains: Vec<DomainView> = self
            .named_domains(today)
            .into_iter()
            .map(|(domain, rules)| DomainView {
                rules,
                addresses: view.table.counting(&domain, now).count(),
                lookup: domain
                    .exact()
                    .and_then(|name| view.lookups.get(name))
                    .cloned(),
                doubt: view.doubts.get(&domain).cloned(),
                domain,
            })
            .collect();
        let mut problems: Vec<String> = self.domain_names.problem.iter().cloned().collect();
        if let Some((_at, why)) = &self.domain_names.unrouted {
            problems.push(format!(
                "with split tunnel, clients may have no route to a name's private address: {why}"
            ));
        }
        if let Some(why) = &view.unread {
            problems.push(format!(
                "DNS replies to VPN clients cannot be read, so no new address of a name below a domain counts: {why}"
            ));
        }
        if let Some(why) = &view.unfilled {
            problems.push(format!("addresses are missing from the firewall: {why}"));
        }
        if let Some(most) = view.overflowed {
            problems.push(format!(
                "the names in the rules have more than {} addresses, the limit {} sets, so ocpanel goes on with half as many, those DNS gave last for each name",
                crate::units::count(most as u64),
                domains::ADDRESSES
            ));
        }
        let below = domains.iter().any(|row| row.domain.exact().is_none());
        let told = self.domain_names.told.as_ref();
        if below && told.is_some_and(|orders| orders.followed.servers.is_empty()) {
            problems.push(
                "the VPN gives its clients no DNS server, so no address of a name below a domain is known"
                    .to_owned(),
            );
        }
        DomainsView {
            domains,
            servers: view.servers.iter().copied().collect(),
            problems,
        }
    }

    /// The Needs attention problem while something keeps the firewall from
    /// the addresses of the names in the rules in force at `now`.
    pub(super) fn domain_names_concern(&self, now: u64) -> Result<Option<Concern>, String> {
        let today = self.server_time(now)?.today;
        let DomainsView {
            domains,
            mut problems,
            ..
        } = self.domains_view(now, &today);
        for row in domains.iter().filter(|row| row.addresses == 0) {
            if let Some(why) = row
                .lookup
                .as_ref()
                .and_then(|lookup| lookup.problem.as_ref())
            {
                problems.push(format!(
                    "{} in {} has no address: {why}",
                    row.domain,
                    rules_text(&row.rules)
                ));
            }
        }
        Ok((!problems.is_empty()).then(|| Concern::DomainNamesFailing {
            why: problems.join("; "),
        }))
    }

    /// A page of the addresses that count for the domain `domain` in the
    /// rules, counted from 1. Needs a session with full access.
    pub(super) fn domain_addresses(
        &mut self,
        token: &str,
        domain: &str,
        page: usize,
        now: u64,
    ) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        let domain = match Domain::parse(domain) {
            Ok(domain) => domain,
            Err(message) => return Ok(Response::Invalid { message }),
        };
        let today = self.server_time(now)?.today;
        if !self.named_domains(&today).contains_key(&domain) {
            return Ok(Response::Invalid {
                message: format!("no rule in force names {domain}"),
            });
        }
        let view = self.domain_names.view();
        let total = view.table.counting(&domain, now).count();
        let pages = total.div_ceil(PER_PAGE).max(1);
        let page = page.clamp(1, pages);
        let addresses: Vec<(IpAddr, Given)> = view
            .table
            .counting(&domain, now)
            .skip((page - 1) * PER_PAGE)
            .take(PER_PAGE)
            .map(|(address, given)| (address, given.clone()))
            .collect();
        Ok(Response::DomainAddresses {
            domain,
            total,
            page,
            pages,
            addresses,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tests::{
        Fixture, LAN, MOMENT, PASSWORD, api_token, api_with, change_settings, firewall_view,
        in_cluster, only_rule, pull, record, signed_in, staff_rule,
    };
    use super::*;
    use crate::domain_watch::{Doubt, Lookup};
    use crate::domains::Table;
    use crate::domains::tests::{domain, given};
    use crate::policy::{Action, Address};
    use crate::protocol::RuleForm;

    /// An admin's session and its form token.
    type Session = (String, String);

    /// A service whose one rule in force allows group staff to `to`, an
    /// admin's session there, and the rule's id.
    fn with_rule_to(to: &str) -> (Fixture, Session, u64) {
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        let rule = RuleForm {
            action: Action::Allow,
            to: Address::Domain(domain(to)),
            ..staff_rule()
        };
        let id = only_rule(&mut fixture, (&session, &csrf), rule);
        (fixture, (session, csrf), id)
    }

    /// What the watch was told to do since the last call.
    fn told(fixture: &Fixture) -> Vec<Orders> {
        fixture
            .names
            .sent()
            .into_iter()
            .map(|message| match message {
                Message::Follow(orders) => orders,
                other => panic!("expected orders, got {other:?}"),
            })
            .collect()
    }

    /// The orders to follow `to` as the destination of the rule `id`, with
    /// what `servers` reply.
    fn orders(id: u64, to: &str, servers: &[&str]) -> Orders {
        Orders {
            followed: Followed {
                ends: [(format!("dom_{id}_d"), [domain(to)].into())].into(),
                dated: BTreeSet::new(),
                servers: servers
                    .iter()
                    .map(|server| server.parse().unwrap())
                    .collect(),
            },
            saves: true,
            limits: Limits::default(),
        }
    }

    /// Writes the settings file of group staff.
    fn group_file(fixture: &Fixture, text: &str) {
        let file = fixture.dir.path().join("config-per-group").join("staff");
        fs::write(file, text).unwrap();
    }

    /// Why the Needs attention card names the domain names; none when it
    /// does not.
    fn concern(fixture: &Fixture) -> Option<String> {
        match fixture.service.domain_names_concern(MOMENT).unwrap() {
            Some(Concern::DomainNamesFailing { why }) => Some(why),
            Some(other) => panic!("expected the domain names, got {other:?}"),
            None => None,
        }
    }

    /// Has the server send clients only the network 10.30.0.0/16.
    fn split_tunnel(fixture: &Fixture) {
        for file in ["ocserv.conf", "rendered.conf"] {
            let path = fixture.dir.path().join(file);
            let config = fs::read_to_string(&path).unwrap();
            let split = config.replace("route = default", "route = 10.30.0.0/16");
            fs::write(&path, split).unwrap();
        }
    }

    /// Has the watch give files.example.com `addresses`, which count for 100
    /// seconds.
    fn addresses(fixture: &Fixture, addresses: &[&str]) {
        let name = "files.example.com";
        let mut table = Table::new();
        for address in addresses {
            let given = given(name, MOMENT, MOMENT + 100);
            table.note(&domain(name), address.parse().unwrap(), given);
        }
        fixture.names.publish(View {
            table,
            ..View::default()
        });
    }

    /// The routes that the rules give sam, a user in group staff.
    fn routes(fixture: &Fixture) -> Vec<String> {
        let (_config, directories, _server) = fixture.service.server_settings().unwrap();
        directories.site_routes(Owner::User, "sam").unwrap()
    }

    /// The addresses saved for `ocpanel site-routes`.
    fn saved_hosts(fixture: &Fixture) -> Hosts {
        files::read_json(&fixture.dir.path().join(domains::ROUTES_FILE)).unwrap()
    }

    #[test]
    fn clients_get_routes_to_a_single_names_private_addresses() {
        let (mut fixture, _admin, _id) = with_rule_to("files.example.com");
        split_tunnel(&fixture);
        let file = fixture.dir.path().join(domains::ROUTES_FILE);
        fixture.service.keep_domains(MOMENT);
        assert!(!file.exists());
        addresses(&fixture, &["10.20.0.5", "203.0.113.5"]);
        fixture.service.keep_domains(MOMENT + 2);
        assert_eq!(routes(&fixture), ["10.30.0.0/16", "10.20.0.5/32"]);
        let private = BTreeSet::from([IpAddr::from([10, 20, 0, 5])]);
        let hosts = Hosts::from([(domain("files.example.com"), private)]);
        assert_eq!(saved_hosts(&fixture), hosts);
        fixture.service.keep_domains(MOMENT + 99);
        assert_eq!(routes(&fixture).len(), 2);
        fixture.service.keep_domains(MOMENT + 100);
        assert!(routes(&fixture).is_empty());
        assert_eq!(saved_hosts(&fixture), Hosts::new());
    }

    #[test]
    fn routes_that_cannot_be_made_are_tried_again_after_a_minute() {
        let (mut fixture, _admin, _id) = with_rule_to("files.example.com");
        split_tunnel(&fixture);
        let in_the_way = fixture.dir.path().join(domains::ROUTES_FILE);
        fs::create_dir(&in_the_way).unwrap();
        addresses(&fixture, &["10.20.0.5"]);
        fixture.service.keep_domains(MOMENT);
        let why = concern(&fixture).unwrap();
        assert!(
            why.starts_with(
                "with split tunnel, clients may have no route to a name's private address: "
            ),
            "{why}"
        );
        fs::remove_dir(&in_the_way).unwrap();
        fixture
            .service
            .keep_domains(MOMENT + ROUTES_AGAIN_AFTER - 1);
        assert!(routes(&fixture).is_empty());
        fixture.service.keep_domains(MOMENT + ROUTES_AGAIN_AFTER);
        assert_eq!(routes(&fixture), ["10.30.0.0/16", "10.20.0.5/32"]);
        assert_eq!(concern(&fixture), None);
    }

    #[test]
    fn a_replica_leaves_the_users_files_to_its_primary() {
        let (mut replica, _admin, _id) = with_rule_to("files.example.com");
        split_tunnel(&replica);
        in_cluster(&mut replica, "beta");
        addresses(&replica, &["10.20.0.5"]);
        replica.service.keep_domains(MOMENT);
        assert!(routes(&replica).is_empty());
        assert_eq!(saved_hosts(&replica).len(), 1);
    }

    #[test]
    fn applied_rules_have_their_names_followed() {
        let (mut fixture, _admin, id) = with_rule_to("*.example.com");
        assert_eq!(
            told(&fixture).last(),
            Some(&orders(id, "*.example.com", &["9.9.9.9"]))
        );
        fixture.service.keep_domains(MOMENT + LOOK_EVERY);
        assert!(told(&fixture).is_empty());
        group_file(&fixture, "ipv4-dns = 10.20.0.53\ndns = 9.9.9.9\n");
        fixture.service.keep_domains(MOMENT + 2 * LOOK_EVERY - 1);
        assert!(told(&fixture).is_empty());
        fixture.service.keep_domains(MOMENT + 2 * LOOK_EVERY);
        assert_eq!(
            told(&fixture),
            [orders(id, "*.example.com", &["9.9.9.9", "10.20.0.53"])]
        );
    }

    #[test]
    fn changed_settings_go_to_the_watch() {
        let (mut fixture, (session, csrf), id) = with_rule_to("files.example.com");
        record(
            &fixture,
            "DOMAIN_LOOKUP_MINUTES\treload\tdefault\t1\nDOMAIN_MAX_ADDRESSES\treload\tdefault\t250000\n",
        );
        told(&fixture);
        let mut change =
            |values: &[(&str, &str)]| change_settings(&mut fixture, &session, &csrf, values);
        for (name, value) in [
            (domains::MINUTES, "31"),
            (domains::MINUTES, "0"),
            (domains::ADDRESSES, "999"),
            (domains::ADDRESSES, "1000001"),
        ] {
            let refused = change(&[(name, value)]);
            assert!(matches!(refused, Response::Invalid { .. }), "{refused:?}");
        }
        let saved = change(&[(domains::MINUTES, "10"), (domains::ADDRESSES, "5000")]);
        assert!(!matches!(saved, Response::Invalid { .. }), "{saved:?}");
        fixture.service.keep_domains(MOMENT + 1);
        let limits = Limits {
            minutes: 10,
            addresses: 5000,
        };
        assert_eq!(
            told(&fixture).last(),
            Some(&Orders {
                limits,
                ..orders(id, "files.example.com", &["9.9.9.9"])
            })
        );
    }

    #[test]
    fn a_dns_server_that_cannot_be_read_needs_attention_while_the_others_count() {
        let (mut fixture, _admin, id) = with_rule_to("*.example.com");
        assert_eq!(concern(&fixture), None);
        told(&fixture);
        group_file(&fixture, "dns = nas\ndns = 10.20.0.53\n");
        fixture.service.keep_domains(MOMENT + LOOK_EVERY);
        assert_eq!(
            told(&fixture),
            [orders(id, "*.example.com", &["9.9.9.9", "10.20.0.53"])]
        );
        let why = concern(&fixture).unwrap();
        assert!(
            why.starts_with("the DNS server 'nas' of group staff: "),
            "{why}"
        );
        group_file(&fixture, "");
        let config = fixture.dir.path().join("ocserv.conf");
        let without = fs::read_to_string(&config)
            .unwrap()
            .replace("dns = 9.9.9.9\n", "");
        fs::write(&config, without).unwrap();
        fixture.service.keep_domains(MOMENT + 2 * LOOK_EVERY);
        assert_eq!(told(&fixture), [orders(id, "*.example.com", &[])]);
        assert_eq!(
            concern(&fixture).unwrap(),
            "the VPN gives its clients no DNS server, so no address of a name below a domain is known"
        );
    }

    #[test]
    fn a_domains_addresses_are_listed_in_pages() {
        let (mut fixture, (session, _csrf), id) = with_rule_to("*.example.com");
        let every = domain("*.example.com");
        let mut table = Table::new();
        for last in 0..250u8 {
            let address = IpAddr::from([203, 0, 113, last]);
            table.note(&every, address, given("a.example.com", MOMENT, MOMENT + 9));
        }
        let old = given("old.example.com", MOMENT - 9, MOMENT);
        table.note(&every, IpAddr::from([198, 51, 100, 1]), old);
        let doubt = Doubt {
            at: MOMENT,
            why: "10.0.0.5 is a private address".to_owned(),
        };
        fixture.names.publish(View {
            table,
            doubts: [(every.clone(), doubt.clone())].into(),
            servers: [IpAddr::from([9, 9, 9, 9])].into(),
            ..View::default()
        });
        let view = firewall_view(&mut fixture, &session).names;
        assert_eq!(
            view,
            DomainsView {
                domains: vec![DomainView {
                    domain: every.clone(),
                    rules: vec![id],
                    addresses: 250,
                    lookup: None,
                    doubt: Some(doubt),
                }],
                servers: vec![IpAddr::from([9, 9, 9, 9])],
                problems: Vec::new(),
            }
        );
        let mut page = |session: &str, name: &str, page: usize| {
            let request = Request::DomainAddresses {
                session: session.to_owned(),
                domain: name.to_owned(),
                page,
            };
            fixture.service.handle(request, MOMENT)
        };
        for (asked, shown, first, count) in [
            (1, 1, 0u8, 100),
            (0, 1, 0, 100),
            (3, 3, 200, 50),
            (9, 3, 200, 50),
        ] {
            let reply = page(&session, " *.Example.com. ", asked);
            let Response::DomainAddresses {
                domain,
                total,
                page,
                pages,
                addresses,
            } = reply
            else {
                panic!("expected addresses, got {reply:?}");
            };
            assert_eq!((domain, total, page, pages), (every.clone(), 250, shown, 3));
            assert_eq!(addresses.len(), count);
            assert_eq!(addresses[0].0, IpAddr::from([203, 0, 113, first]));
        }
        assert_eq!(page("no session", "*.example.com", 1), Response::Denied);
        for (name, why) in [
            (
                "files.example.com",
                "no rule in force names files.example.com",
            ),
            (
                "nas",
                "'nas' has no dot; write the whole name, such as files.example.com",
            ),
        ] {
            let refused = Response::Invalid {
                message: why.to_owned(),
            };
            assert_eq!(page(&session, name, 1), refused);
        }
    }

    #[test]
    fn the_rest_api_lists_the_names_and_their_addresses() {
        let (mut fixture, (session, csrf), id) = with_rule_to("*.example.com");
        let token = api_token(&mut fixture, &session, &csrf, "reader", Some(Role::Viewer));
        let mut table = Table::new();
        for last in 0..=100u8 {
            let address = IpAddr::from([203, 0, 113, last]);
            let given = given("a.example.com", MOMENT, MOMENT + 9);
            table.note(&domain("*.example.com"), address, given);
        }
        fixture.names.publish(View {
            table,
            ..View::default()
        });
        let mut get = |path: &str, params: &[(&str, &str)]| {
            let (code, body, _) = api_with(&mut fixture, &token, "GET", path, params, "");
            (code, body.unwrap())
        };
        let (code, firewall) = get("/firewall", &[]);
        assert_eq!(code, 200, "{firewall}");
        assert_eq!(
            firewall["domain_names"]["domains"],
            json!([{
                "domain": "*.example.com",
                "rules": [id],
                "addresses": 101,
                "lookup": null,
                "doubt": null,
            }])
        );
        let every = "/firewall/domains/*.example.com";
        let last = json!({
            "domain": "*.example.com",
            "total": 101,
            "page": 2,
            "pages": 2,
            "addresses": [{
                "address": "203.0.113.100",
                "name": "a.example.com",
                "at": MOMENT,
                "until": MOMENT + 9,
            }],
        });
        assert_eq!(get(every, &[("page", "2")]), (200, last));
        let first = get(every, &[]).1;
        assert_eq!(first["addresses"].as_array().unwrap().len(), PER_PAGE);
        for (path, param, code) in [
            (every, Some(("page", "0")), 400),
            (every, Some(("page", "two")), 400),
            (every, Some(("size", "5")), 400),
            ("/firewall/domains/other.example.com", None, 404),
            ("/firewall/domains/nas", None, 404),
        ] {
            let params: Vec<(&str, &str)> = param.into_iter().collect();
            let refused = get(path, &params);
            assert_eq!(refused.0, code, "{path} {param:?}: {refused:?}");
        }
    }

    #[test]
    fn what_keeps_addresses_from_the_rules_needs_attention() {
        let (fixture, _admin, id) = with_rule_to("files.example.com");
        assert_eq!(concern(&fixture), None);
        let name = "files.example.com".to_owned();
        let lookup = Lookup {
            at: MOMENT,
            problem: Some("9.9.9.9 has no address for it".to_owned()),
        };
        let failed = View {
            lookups: [(name.clone(), lookup)].into(),
            ..View::default()
        };
        fixture.names.publish(failed.clone());
        assert_eq!(
            concern(&fixture).unwrap(),
            format!("files.example.com in rule {id} has no address: 9.9.9.9 has no address for it")
        );
        // Its earlier address counts for a while longer.
        let mut table = Table::new();
        let earlier = given(&name, MOMENT - 60, MOMENT + 60);
        table.note(&domain(&name), IpAddr::from([10, 0, 0, 5]), earlier);
        fixture.names.publish(View { table, ..failed });
        assert_eq!(concern(&fixture), None);
        fixture.names.publish(View {
            unread: Some("the kernel has no packet queue".to_owned()),
            unfilled: Some("nft failed".to_owned()),
            overflowed: Some(250_000),
            ..View::default()
        });
        assert_eq!(
            concern(&fixture).unwrap(),
            [
                "DNS replies to VPN clients cannot be read, so no new address of a name below a domain counts: the kernel has no packet queue",
                "addresses are missing from the firewall: nft failed",
                "the names in the rules have more than 250,000 addresses, the limit DOMAIN_MAX_ADDRESSES sets, so ocpanel goes on with half as many, those DNS gave last for each name",
            ]
            .join("; ")
        );
    }

    #[test]
    fn a_replica_uses_the_addresses_its_primary_saves() {
        let mut primary = Fixture::new(|_admin| {});
        in_cluster(&mut primary, "alpha");
        let mut replica = Fixture::new(|_admin| {});
        in_cluster(&mut replica, "beta");
        pull(&mut replica, &mut primary, MOMENT);
        replica.names.sent();
        replica.service.follow_domains(MOMENT + 1);
        assert!(told(&replica).iter().all(|orders| !orders.saves));
        let saved = primary.dir.path().join(domains::FILE);
        files::write_private_json(&saved, &Table::new()).unwrap();
        pull(&mut replica, &mut primary, MOMENT + 3);
        let sent = replica.names.sent();
        assert!(
            sent.iter()
                .any(|message| matches!(message, Message::Reread)),
            "{sent:?}"
        );
        assert!(replica.dir.path().join(domains::FILE).exists());
    }
}
