//! The development server's sample of other servers: two that reply as other
//! ocpanel servers do, each from memory, and one that is down.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{Value, json};

use super::sample_attacks::is_attacked;
use crate::alerts::Secret;
use crate::devicecheck::loopback::{self, Reply};
use crate::net::Network;
use crate::policy::{Action, Address, Entry, Ports, Rule, Service};
use crate::servers::{Access, FILE, Form, Servers};
use crate::store::Role;
use crate::{blocklist, clock};

/// The port nothing listens on, where the server that is down is.
const NOWHERE: &str = "http://127.0.0.1:9";

/// What a sample server replies to each path after /api/v1.
type Parts = BTreeMap<&'static str, Value>;

/// The reply of the server with `parts` to `request`: what it has at the
/// path, and done for any change.
fn reply(request: &str, parts: &Parts) -> Reply {
    let mut words = match request.lines().next() {
        Some(line) => line.split(' '),
        None => "".split(' '),
    };
    match (words.next(), words.next()) {
        (Some("GET"), Some(path)) => match parts.get(path.trim_start_matches("/api/v1/")) {
            Some(part) => ("200 OK", part.to_string()),
            None => (
                "404 Not Found",
                json!({ "detail": "the API has no such path" }).to_string(),
            ),
        },
        (Some("POST"), Some("/api/v1/users")) => {
            ("201 Created", json!({ "address": parts["at"] }).to_string())
        }
        (Some("POST"), Some("/api/v1/attack-protection/signals")) => match clock::now() {
            Ok(now) => ("200 OK", signals(parts, now).to_string()),
            Err(error) => ("500 Internal Server Error", error),
        },
        _change => ("204 No Content", String::new()),
    }
}

/// What the server with `parts` tells of attacks at `now`: its failed sign-ins
/// of the last minutes, the newest first, and the addresses its firewall
/// blocked by itself.
fn signals(parts: &Parts, now: u64) -> Value {
    let blocks: Vec<Value> = parts["blocks"]["blocks"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|block| block["by"] == blocklist::AUTOMATIC)
        .map(|block| {
            json!({
                "network": block["network"], "since": block["since"], "until": block["until"],
                "why": block["reason"],
            })
        })
        .collect();
    json!({
        "server": {
            "id": parts["at"], "now": now, "failures": parts["failures"],
            "blocks": { "tag": "sample", "list": blocks },
        },
        "acts": true,
    })
}

/// A firewall rule of a sample server.
fn rule(id: u64, action: Action, from: Address, to: Address, service: Service, now: u64) -> Rule {
    Rule {
        id,
        action,
        from,
        to,
        service,
        enabled: true,
        log: false,
        schedule: None,
        last_day: None,
        remark: String::new(),
        kept: None,
        by: "admin".to_owned(),
        created: now - 30 * 86_400,
    }
}

/// One VPN session of a sample server.
fn session(id: u64, user: &str, group: &str, from: &str, vpn: &str, since: u64) -> Value {
    json!({
        "id": id, "user": user, "group": group, "remote_ip": from, "vpn_ipv4": vpn,
        "user_agent": "AnyConnect Windows 5.1.8", "hostname": format!("{user}-laptop"),
        "connected_at": since, "received": id * 21_337, "sent": id * 402_113,
    })
}

/// A VPN user of a sample server.
fn user(name: &str, groups: &[&str], locked: bool) -> Value {
    json!({ "name": name, "groups": groups, "locked": locked })
}

/// The server at fra.example.com: an operator's token, three sessions.
fn frankfurt(now: u64) -> Result<Parts, String> {
    let staff = || Address::Group("staff".to_owned());
    let https = Service::Entries(vec![Entry::Tcp(Ports::parse("443")?)]);
    let intranet = Address::Network(Network::parse("10.60.0.0/16")?);
    let rules = [
        rule(
            1,
            Action::Deny,
            Address::Clients,
            Address::Clients,
            Service::Any,
            now,
        ),
        rule(3, Action::Allow, staff(), intranet, https, now),
        rule(
            2,
            Action::Allow,
            Address::Clients,
            Address::Anywhere,
            Service::Any,
            now,
        ),
    ];
    let failures = match is_attacked() {
        true => json!([2, 9, 6, 3]),
        false => json!([0, 1, 0, 0, 2]),
    };
    Ok(BTreeMap::from([
        ("at", json!("fra.example.com")),
        ("failures", failures),
        (
            "token",
            json!({ "name": "central panel", "kind": "service", "role": "operator" }),
        ),
        (
            "status",
            json!({
                "state": "online", "up_since": now - 9 * 86_400 - 11_000, "active_sessions": 3,
                "server": {
                    "name": "fra.example.com", "ocpanel": env!("CARGO_PKG_VERSION"),
                    "ocserv": "1.6.1", "image": "3.1.0",
                },
            }),
        ),
        (
            "sessions",
            json!({ "sessions": [
                session(5121, "alex", "staff", "198.51.100.24", "192.168.60.2", now - 5_400),
                session(5168, "kim", "staff", "203.0.113.90", "192.168.60.3", now - 2_760),
                session(5204, "lee", "contractors", "192.0.2.61", "192.168.60.4", now - 780),
            ] }),
        ),
        (
            "users",
            json!({ "users": [
                user("alex", &["staff"], false),
                user("kim", &["admins", "staff"], false),
                user("lee", &["contractors"], false),
                user("riley", &["contractors"], true),
            ] }),
        ),
        (
            "groups",
            json!({ "groups": [
                { "name": "admins" }, { "name": "contractors" }, { "name": "staff" },
            ] }),
        ),
        (
            "firewall",
            json!({ "applied": { "rules": rules }, "changes": [] }),
        ),
        (
            "blocks",
            json!({ "blocks": [
                {
                    "network": "203.0.113.0/24", "since": now - 86_400, "until": null,
                    "by": "admin", "reason": "blocked by hand",
                },
                {
                    "network": "192.0.2.200/32", "since": now - 3_600, "until": now + 82_800,
                    "by": "automatic", "reason": "3 bans within a day",
                },
            ] }),
        ),
    ]))
}

/// The server at ore.example.com: a viewer's token that ends soon, one
/// session.
fn oregon(now: u64) -> Parts {
    let rules = [
        rule(
            1,
            Action::Deny,
            Address::Clients,
            Address::Clients,
            Service::Any,
            now,
        ),
        rule(
            2,
            Action::Allow,
            Address::Clients,
            Address::Anywhere,
            Service::Any,
            now,
        ),
    ];
    BTreeMap::from([
        ("at", json!("ore.example.com")),
        ("failures", json!([])),
        (
            "token",
            json!({
                "name": "central panel", "kind": "service", "role": "viewer",
                "expires": now + 12 * 86_400,
            }),
        ),
        (
            "status",
            json!({
                "state": "online", "up_since": now - 33 * 86_400, "active_sessions": 1,
                "server": {
                    "name": "ore.example.com", "ocpanel": env!("CARGO_PKG_VERSION"),
                    "ocserv": "1.6.1", "image": null,
                },
            }),
        ),
        (
            "sessions",
            json!({ "sessions": [
                session(911, "sam", "staff", "198.51.100.180", "192.168.61.2", now - 14_300),
            ] }),
        ),
        (
            "users",
            json!({ "users": [user("alex", &["staff"], false), user("sam", &["staff"], false)] }),
        ),
        ("groups", json!({ "groups": [{ "name": "staff" }] })),
        (
            "firewall",
            json!({ "applied": { "rules": rules }, "changes": [] }),
        ),
        (
            "blocks",
            json!({ "blocks": [{
                "network": "203.0.113.0/24", "since": now - 80_000, "until": null,
                "by": "admin", "reason": "blocked by hand",
            }] }),
        ),
    ])
}

/// The sample servers kept in `dir`, with their stand-ins started: Frankfurt
/// for every admin, Oregon for operators, a group of admins and a group of
/// the sign-in provider, and Singapore, which is down, for owners.
pub(super) fn sample_servers(dir: &Path, now: u64) -> Result<Servers, String> {
    let chosen = |roles: &[Role], groups: &[&str], own_groups: &[u32]| Access::Chosen {
        roles: roles.iter().copied().collect(),
        admins: BTreeSet::new(),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        own_groups: own_groups.iter().copied().collect(),
    };
    let mut places = BTreeMap::new();
    let mut servers = Servers::open(&dir.join(FILE))?;
    let (_before, team) = servers.put_group(None, "US team", &BTreeSet::new())?;
    for (name, host, parts, access) in [
        ("Frankfurt", "fra", Some(frankfurt(now)?), Access::Everyone),
        (
            "Oregon",
            "ore",
            Some(oregon(now)),
            chosen(&[Role::Operator], &["us-admins"], &[team.id]),
        ),
        ("Singapore", "sgp", None, chosen(&[], &[], &[])),
    ] {
        let address = format!("https://{host}.example.com:8443");
        let place = match parts {
            Some(parts) => loopback::start(move |request| Some(reply(request, &parts)))?.login,
            None => NOWHERE.to_owned(),
        };
        places.insert(address.clone(), place);
        let form = Form {
            name: name.to_owned(),
            address,
            token: Some(Secret::new(format!("ocp_sample_token_of_{host}"))),
            access,
            signals: true,
            ..Form::default()
        };
        if let Some(draft) = servers.draft(&form, None, "admin", now - 20 * 86_400)? {
            servers.put(draft)?;
        }
    }
    crate::serverapi::stand_in(places);
    Ok(servers)
}
