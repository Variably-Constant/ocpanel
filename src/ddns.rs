//! Dynamic DNS: keeps a name's A and AAAA records at Cloudflare or DuckDNS on
//! the server's public addresses, and checks that the VPN's name points at
//! them. DDNS_PROVIDER, DDNS_NAME, DDNS_TOKEN or DDNS_TOKEN_FILE and
//! DDNS_ZONE_ID set the updater: each from the environment where it is set,
//! else from the Settings page.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::mpsc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::alerts::Secret;
use crate::config::Host;

/// The service that holds the name's records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Cloudflare,
    Duckdns,
}

impl Provider {
    pub fn parse(value: &str) -> Result<Provider, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "cloudflare" => Ok(Provider::Cloudflare),
            "duckdns" => Ok(Provider::Duckdns),
            other => Err(format!("'{other}' is not cloudflare or duckdns")),
        }
    }
}

/// What the updater works from: the provider, the full name, the token, and
/// for Cloudflare the zone's ID when the token cannot look the zone up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    pub provider: Provider,
    pub name: String,
    pub token: Secret,
    pub zone_id: Option<String>,
}

/// Checks `setup` as the updater will use it: a host name, not an address;
/// for DuckDNS one under duckdns.org and no zone ID; a token of printable
/// characters without spaces; a zone ID of up to 32 hex digits.
pub fn check(setup: &Setup) -> Result<(), String> {
    match Host::parse(&setup.name)? {
        Host::Address(_address) => {
            return Err(format!(
                "{} is an address; dynamic DNS needs a host name",
                setup.name
            ));
        }
        Host::Name(_name) => {}
    }
    if setup.provider == Provider::Duckdns {
        duckdns_domain(&setup.name)?;
        if setup.zone_id.is_some() {
            return Err("a zone ID is for Cloudflare, not DuckDNS".to_owned());
        }
    }
    let token = setup.token.expose();
    if token.is_empty() || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("the token is printable characters without spaces".to_owned());
    }
    if let Some(zone) = &setup.zone_id
        && (zone.is_empty() || zone.len() > 32 || !zone.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(format!("'{zone}' is not a zone ID of up to 32 hex digits"));
    }
    Ok(())
}

/// The variables that set the updater. The environment sets each for
/// itself or leaves it to the Settings page, but for DDNS_TOKEN_FILE, which
/// only the environment sets.
pub const VARIABLES: [&str; 5] = [
    "DDNS_PROVIDER",
    "DDNS_NAME",
    "DDNS_TOKEN",
    "DDNS_TOKEN_FILE",
    "DDNS_ZONE_ID",
];

/// The DDNS_ variables `get` reads from the environment, each without
/// surrounding spaces; one set empty counts as unset.
pub fn environment<F>(get: &F) -> Result<BTreeMap<String, String>, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let mut found = BTreeMap::new();
    for name in VARIABLES {
        if let Some(value) = crate::config::text(get, name).map_err(|error| error.to_string())? {
            let value = value.trim();
            if !value.is_empty() {
                found.insert(name.to_owned(), value.to_owned());
            }
        }
    }
    Ok(found)
}

/// The setup in force: each DDNS_ variable `environment` sets, else the one
/// the Settings page stored in `stored`. A token file the environment names
/// stands in for DDNS_TOKEN and is read each time. None while no variable
/// is set.
pub fn setup_in_force(
    environment: &BTreeMap<String, String>,
    stored: &BTreeMap<String, String>,
) -> Result<Option<Setup>, String> {
    let value = |name: &str| match environment.get(name) {
        Some(value) => Some(value.clone()),
        None => stored
            .get(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
    };
    let provider = value("DDNS_PROVIDER");
    let name = value("DDNS_NAME");
    let zone_id = value("DDNS_ZONE_ID");
    let token = match (
        environment.get("DDNS_TOKEN"),
        environment.get("DDNS_TOKEN_FILE"),
    ) {
        (Some(_token), Some(_file)) => {
            return Err("DDNS_TOKEN and DDNS_TOKEN_FILE are both set; set one".to_owned());
        }
        (Some(token), None) => Some(token.clone()),
        (None, Some(file)) => Some(
            fs::read_to_string(file)
                .map_err(|error| format!("DDNS_TOKEN_FILE {file}: {error}"))?
                .trim()
                .to_owned(),
        ),
        (None, None) => value("DDNS_TOKEN"),
    };
    if provider.is_none() && name.is_none() && token.is_none() && zone_id.is_none() {
        return Ok(None);
    }
    let Some(provider) = provider else {
        return Err("DDNS_PROVIDER is not set, but another DDNS_ setting is".to_owned());
    };
    let provider = Provider::parse(&provider).map_err(|error| format!("DDNS_PROVIDER: {error}"))?;
    let Some(name) = name else {
        return Err("DDNS_NAME is not set, but DDNS_PROVIDER is".to_owned());
    };
    let Some(token) = token else {
        return Err("DDNS_TOKEN or DDNS_TOKEN_FILE is needed with DDNS_PROVIDER".to_owned());
    };
    let setup = Setup {
        provider,
        name: name.to_ascii_lowercase(),
        token: Secret::new(token),
        zone_id,
    };
    check(&setup)?;
    Ok(Some(setup))
}

/// The address in the ip= line of Cloudflare's /cdn-cgi/trace reply.
pub fn trace_address(body: &str) -> Result<IpAddr, String> {
    let Some(value) = body.lines().find_map(|line| line.strip_prefix("ip=")) else {
        return Err("Cloudflare's trace reply has no ip= line".to_owned());
    };
    value.trim().parse().map_err(|error| {
        format!(
            "Cloudflare's trace names '{}', not an address: {error}",
            value.trim()
        )
    })
}

/// The address ipify replies with, its whole body.
pub fn ipify_address(body: &str) -> Result<IpAddr, String> {
    body.trim()
        .parse()
        .map_err(|error| format!("ipify replied '{}', not an address: {error}", body.trim()))
}

/// The DuckDNS domain of `name`: the label before duckdns.org.
pub fn duckdns_domain(name: &str) -> Result<&str, String> {
    match name.strip_suffix(".duckdns.org") {
        Some(domain) if !domain.is_empty() && !domain.contains('.') => Ok(domain),
        Some(_) | None => Err(format!(
            "{name} is not a name directly under duckdns.org, such as myvpn.duckdns.org"
        )),
    }
}

/// The DuckDNS update address for `domain` with `token`, naming each address
/// the host has; with an IPv6 address named, DuckDNS does not guess the IPv4
/// one.
pub fn duckdns_url(
    domain: &str,
    token: &str,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
) -> String {
    let mut url = format!("https://www.duckdns.org/update?domains={domain}&token={token}");
    if let Some(v4) = v4 {
        url.push_str(&format!("&ip={v4}"));
    }
    if let Some(v6) = v6 {
        url.push_str(&format!("&ipv6={v6}"));
    }
    url
}

/// DuckDNS's reply to an update: OK, else why it failed.
pub fn duckdns_reply(body: &str) -> Result<(), String> {
    match body.trim() {
        "OK" => Ok(()),
        "KO" => Err("DuckDNS refused the update: check the token and the name".to_owned()),
        other => Err(format!("DuckDNS replied '{other}'")),
    }
}

/// A reply's status and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: String,
}

/// The HTTPS calls the updater and the check make, kept apart so tests
/// stand in the services.
pub trait Web {
    /// A GET of `url` with the request headers `headers`.
    fn get(&mut self, url: &str, headers: &[(&str, &str)]) -> Result<Reply, String>;
    /// `method` with the JSON `body` to `url`, with `bearer` as its token.
    fn send(&mut self, method: &str, url: &str, bearer: &str, body: &str) -> Result<Reply, String>;
}

const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";

/// Cloudflare's DNS over HTTPS resolver, which answers in JSON to a GET with
/// an Accept of application/dns-json.
const DNS_OVER_HTTPS: &str = "https://cloudflare-dns.com/dns-query";

/// How often the helper checks the host's addresses, the records and the
/// VPN's name: at start, then this often.
pub const CHECK_EVERY: Duration = Duration::from_secs(5 * 60);

/// The updater's HTTPS calls, through the crate's TLS settings and held to
/// the alert senders' connect and overall limits.
#[cfg(unix)]
pub struct Https {
    agent: ureq::Agent,
}

#[cfg(unix)]
impl Https {
    pub fn new() -> Https {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .https_only(true)
            .http_status_as_error(false)
            .timeout_connect(Some(crate::alerts::CONNECT_TIMEOUT))
            .timeout_global(Some(crate::alerts::TRY_TIMEOUT))
            .tls_config(crate::tls::client())
            .build()
            .into();
        Https { agent }
    }
}

/// `url` without its query, which may carry a token, for messages.
fn without_query(url: &str) -> &str {
    match url.split_once('?') {
        Some((head, _query)) => head,
        None => url,
    }
}

#[cfg(unix)]
fn read_reply(
    result: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    url: &str,
) -> Result<Reply, String> {
    let mut response =
        result.map_err(|error| format!("{} cannot be reached: {error}", without_query(url)))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .read_to_string()
        .map_err(|error| format!("{}'s reply cannot be read: {error}", without_query(url)))?;
    Ok(Reply { status, body })
}

#[cfg(unix)]
impl Web for Https {
    fn get(&mut self, url: &str, headers: &[(&str, &str)]) -> Result<Reply, String> {
        let mut request = self.agent.get(url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        read_reply(request.call(), url)
    }

    fn send(&mut self, method: &str, url: &str, bearer: &str, body: &str) -> Result<Reply, String> {
        let request = match method {
            "PATCH" => self.agent.patch(url),
            "POST" => self.agent.post(url),
            other => return Err(format!("{other} is not a method the updater sends")),
        };
        let sent = request
            .header("Authorization", format!("Bearer {bearer}"))
            .header("Content-Type", "application/json")
            .send(body);
        read_reply(sent, url)
    }
}

/// The address `trace` gives, else the one `ipify` gives, both asked over the
/// same kind of address, with both failures when neither answers.
fn public_address(web: &mut dyn Web, trace: &str, ipify: &str) -> Result<IpAddr, String> {
    let first = web
        .get(trace, &[])
        .and_then(|reply| trace_address(&reply.body));
    match first {
        Ok(address) => Ok(address),
        Err(trace_error) => match web
            .get(ipify, &[])
            .and_then(|reply| ipify_address(&reply.body))
        {
            Ok(address) => Ok(address),
            Err(ipify_error) => Err(format!("{trace_error}; then {ipify_error}")),
        },
    }
}

/// The host's public IPv4 address: Cloudflare's trace on 1.1.1.1, else
/// ipify's IPv4 service.
pub fn public_v4(web: &mut dyn Web) -> Result<Ipv4Addr, String> {
    match public_address(
        web,
        "https://1.1.1.1/cdn-cgi/trace",
        "https://api.ipify.org",
    )? {
        IpAddr::V4(v4) => Ok(v4),
        IpAddr::V6(v6) => Err(format!("asked over IPv4, the reply named {v6}")),
    }
}

/// The host's public IPv6 address: Cloudflare's trace on its IPv6 resolver
/// address, else ipify's IPv6 service.
pub fn public_v6(web: &mut dyn Web) -> Result<Ipv6Addr, String> {
    match public_address(
        web,
        "https://[2606:4700:4700::1111]/cdn-cgi/trace",
        "https://api6.ipify.org",
    )? {
        IpAddr::V6(v6) => Ok(v6),
        IpAddr::V4(v4) => Err(format!("asked over IPv6, the reply named {v4}")),
    }
}

/// What a sync did to one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Unchanged,
    Updated { from: String, to: String },
    Created { to: String },
}

/// The `result` of a Cloudflare reply, or why the call failed.
fn cloudflare_result(reply: &Reply, what: &str) -> Result<serde_json::Value, String> {
    let value: serde_json::Value = serde_json::from_str(&reply.body)
        .map_err(|error| format!("Cloudflare's reply to {what} is not JSON: {error}"))?;
    if value["success"] != serde_json::Value::Bool(true) {
        let messages: Vec<String> = match value["errors"].as_array() {
            Some(errors) => errors
                .iter()
                .map(|error| format!("{} {}", error["code"], error["message"]))
                .collect(),
            None => Vec::new(),
        };
        return Err(format!(
            "Cloudflare refused {what} (status {}): {}",
            reply.status,
            messages.join("; ")
        ));
    }
    Ok(value["result"].clone())
}

/// The Authorization header's value for `setup`'s token.
fn bearer(setup: &Setup) -> String {
    format!("Bearer {}", setup.token.expose())
}

/// The zone holding `setup`'s name: DDNS_ZONE_ID when set, else the zone
/// Cloudflare lists under the name or one of its parents, which takes a
/// token with Zone Read.
pub fn cloudflare_zone(web: &mut dyn Web, setup: &Setup) -> Result<String, String> {
    if let Some(zone) = &setup.zone_id {
        return Ok(zone.clone());
    }
    let auth = bearer(setup);
    let labels: Vec<&str> = setup.name.split('.').collect();
    for start in 0..labels.len().saturating_sub(1) {
        let candidate = labels[start..].join(".");
        let reply = web.get(
            &format!("{CLOUDFLARE_API}/zones?name={candidate}"),
            &[("Authorization", &auth)],
        )?;
        let result = cloudflare_result(&reply, "the zone lookup")?;
        if let Some(id) = result.get(0).and_then(|zone| zone["id"].as_str()) {
            return Ok(id.to_owned());
        }
    }
    Err(format!(
        "Cloudflare lists no zone for {} to this token; give the token Zone Read, or set DDNS_ZONE_ID",
        setup.name
    ))
}

/// Points `setup`'s record of `address`'s kind (A or AAAA) at `address` in
/// `zone`: the first such record is changed in place, keeping its proxy and
/// TTL settings, or one is made, not proxied, since Cloudflare's proxy does
/// not carry the VPN.
pub fn cloudflare_sync(
    web: &mut dyn Web,
    setup: &Setup,
    zone: &str,
    address: IpAddr,
) -> Result<Change, String> {
    let kind = match address {
        IpAddr::V4(_v4) => "A",
        IpAddr::V6(_v6) => "AAAA",
    };
    let auth = bearer(setup);
    let records_url = format!("{CLOUDFLARE_API}/zones/{zone}/dns_records");
    let reply = web.get(
        &format!("{records_url}?type={kind}&name={}", setup.name),
        &[("Authorization", &auth)],
    )?;
    let records = cloudflare_result(&reply, &format!("listing the {kind} records"))?;
    let to = address.to_string();
    match records.get(0) {
        Some(record) => {
            let from = record["content"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| {
                    format!(
                        "Cloudflare's {kind} record of {} has no content",
                        setup.name
                    )
                })?;
            if from.parse::<IpAddr>() == Ok(address) {
                return Ok(Change::Unchanged);
            }
            let id = record["id"]
                .as_str()
                .ok_or_else(|| format!("Cloudflare's {kind} record of {} has no ID", setup.name))?;
            let body = serde_json::json!({ "content": to }).to_string();
            let reply = web.send(
                "PATCH",
                &format!("{records_url}/{id}"),
                setup.token.expose(),
                &body,
            )?;
            cloudflare_result(&reply, &format!("the {kind} record's update"))?;
            Ok(Change::Updated { from, to })
        }
        None => {
            let body = serde_json::json!({
                "type": kind,
                "name": setup.name,
                "content": to,
                "ttl": 1,
                "proxied": false,
            })
            .to_string();
            let reply = web.send("POST", &records_url, setup.token.expose(), &body)?;
            cloudflare_result(&reply, &format!("making the {kind} record"))?;
            Ok(Change::Created { to })
        }
    }
}

/// What public DNS gives for one kind of a name's records: the addresses,
/// and the shortest time the resolver keeps them, in seconds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Published {
    pub addresses: Vec<IpAddr>,
    pub ttl: Option<u64>,
}

/// The records of type `kind`, 1 for A and 28 for AAAA, in a DNS over HTTPS
/// JSON reply; none when the name does not exist.
pub fn doh_answer(body: &str, kind: u64) -> Result<Published, String> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|error| format!("Cloudflare's DNS reply is not JSON: {error}"))?;
    match value["Status"].as_u64() {
        Some(0 | 3) => {}
        Some(status) => {
            return Err(format!(
                "Cloudflare's DNS could not look the name up (DNS status {status})"
            ));
        }
        None => return Err("Cloudflare's DNS reply has no status".to_owned()),
    }
    let answers: &[serde_json::Value] = match value["Answer"].as_array() {
        Some(answers) => answers,
        None => &[],
    };
    let mut published = Published::default();
    for answer in answers
        .iter()
        .filter(|answer| answer["type"].as_u64() == Some(kind))
    {
        let Some(data) = answer["data"].as_str() else {
            return Err("Cloudflare's DNS reply has a record without data".to_owned());
        };
        let address: IpAddr = data
            .parse()
            .map_err(|error| format!("Cloudflare's DNS gave '{data}', not an address: {error}"))?;
        published.addresses.push(address);
        if let Some(seconds) = answer["TTL"].as_u64() {
            published.ttl = Some(match published.ttl {
                Some(shortest) => shortest.min(seconds),
                None => seconds,
            });
        }
    }
    Ok(published)
}

/// The A and AAAA records Cloudflare's DNS over HTTPS resolver gives `name`.
fn public_records(web: &mut dyn Web, name: &str) -> Result<(Published, Published), String> {
    let mut lookup = |kind: &str, number: u64| -> Result<Published, String> {
        let reply = web.get(
            &format!("{DNS_OVER_HTTPS}?name={name}&type={kind}"),
            &[("Accept", "application/dns-json")],
        )?;
        if reply.status != 200 {
            return Err(format!(
                "Cloudflare's DNS answered with HTTP status {}",
                reply.status
            ));
        }
        doh_answer(&reply.body, number)
    };
    let a = lookup("A", 1)?;
    let aaaa = lookup("AAAA", 28)?;
    Ok((a, aaaa))
}

/// What a check of the VPN's name found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameCheck {
    /// Public DNS points the name at this server's public addresses.
    Matches,
    /// Public DNS gives the name no address, or only addresses on private
    /// networks, and it has `addresses` on the LAN: a name for the LAN,
    /// which needs no warning.
    Local { addresses: Vec<IpAddr> },
    /// Public DNS points the name elsewhere: each kind that differs.
    Elsewhere { differences: Vec<Difference> },
    /// Neither public DNS nor this server's resolver gives the name an
    /// address, and why.
    Unresolved { why: String },
    /// The check could not tell, and why.
    Unknown { why: String },
}

/// One kind of a name's public records that does not give this server's
/// address: what public DNS gives, empty when it has no record of the kind;
/// the server's public address of that kind; and how long the resolver
/// keeps its copy, in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Difference {
    pub published: Vec<IpAddr>,
    pub server: IpAddr,
    pub ttl: Option<u64>,
}

/// Whether `address` is one only a LAN or this host reaches: private,
/// shared, link-local, loopback or unspecified.
fn on_a_lan(address: IpAddr) -> Result<bool, String> {
    Ok(address.is_loopback() || address.is_unspecified() || crate::alerts::is_private(address)?)
}

/// `addresses` separated by commas.
fn listed(addresses: &[IpAddr]) -> String {
    addresses
        .iter()
        .map(IpAddr::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Checks `name` against the server's public addresses `v4` and `v6`
/// through Cloudflare's DNS over HTTPS, then `resolve`, this server's
/// resolver, for a name only the LAN's DNS serves or when Cloudflare's DNS
/// cannot be reached. A server with a public IPv4 address needs it among
/// the name's IPv4 records; its IPv6 address must be among the name's IPv6
/// records when the name has some, or when the server has no IPv4 address.
pub fn check_name(
    web: &mut dyn Web,
    resolve: &dyn Fn(&str) -> Result<Vec<IpAddr>, String>,
    name: &str,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
) -> Result<NameCheck, String> {
    let (a, aaaa) = match public_records(web, name) {
        Ok(records) => records,
        Err(public) => return Ok(resolver_check(resolve, name, v4, v6, &public)),
    };
    let mut public = Vec::new();
    let mut private = Vec::new();
    for address in a.addresses.iter().chain(&aaaa.addresses) {
        match on_a_lan(*address)? {
            true => private.push(*address),
            false => public.push(*address),
        }
    }
    if public.is_empty() {
        return Ok(match (resolve(name), private.is_empty()) {
            (Ok(local), _) if !local.is_empty() => NameCheck::Local { addresses: local },
            (Ok(_none), false) => NameCheck::Local { addresses: private },
            (Err(_unresolved), false) => NameCheck::Local { addresses: private },
            (Ok(_none), true) => NameCheck::Unresolved {
                why: "public DNS and this server's resolver give it no address".to_owned(),
            },
            (Err(error), true) => NameCheck::Unresolved {
                why: format!("public DNS gives it no address, and {error}"),
            },
        });
    }
    if v4.is_none() && v6.is_none() {
        return Ok(NameCheck::Unknown {
            why: "this server's public address could not be found".to_owned(),
        });
    }
    let mut differences = Vec::new();
    if let Some(v4) = v4 {
        let server = IpAddr::V4(v4);
        if !a.addresses.contains(&server) {
            differences.push(Difference {
                published: a.addresses.clone(),
                server,
                ttl: a.ttl,
            });
        }
    }
    if let Some(v6) = v6 {
        let server = IpAddr::V6(v6);
        let needed = !aaaa.addresses.is_empty() || v4.is_none();
        if needed && !aaaa.addresses.contains(&server) {
            differences.push(Difference {
                published: aaaa.addresses.clone(),
                server,
                ttl: aaaa.ttl,
            });
        }
    }
    Ok(match differences.is_empty() {
        true => NameCheck::Matches,
        false => NameCheck::Elsewhere { differences },
    })
}

/// The check by this server's resolver alone, for when Cloudflare's DNS
/// cannot be reached, `public` saying why: a match with the server's public
/// addresses, else no verdict, since the LAN's DNS may give a name a
/// private address.
fn resolver_check(
    resolve: &dyn Fn(&str) -> Result<Vec<IpAddr>, String>,
    name: &str,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    public: &str,
) -> NameCheck {
    let server = |address: &IpAddr| match address {
        IpAddr::V4(found) => v4 == Some(*found),
        IpAddr::V6(found) => v6 == Some(*found),
    };
    match resolve(name) {
        Ok(local) if local.iter().any(server) => NameCheck::Matches,
        Ok(local) if local.is_empty() => NameCheck::Unknown {
            why: format!("{public}; this server's resolver gives it no address"),
        },
        Ok(local) => NameCheck::Unknown {
            why: format!(
                "{public}; this server's resolver gives {}, which may be the LAN's own answer",
                listed(&local)
            ),
        },
        Err(error) => NameCheck::Unknown {
            why: format!("{public}; {error}"),
        },
    }
}

/// The addresses this server's resolver gives `name`.
pub fn system_lookup(name: &str) -> Result<Vec<IpAddr>, String> {
    let found = (name, 0)
        .to_socket_addrs()
        .map_err(|error| format!("this server's resolver finds no address for {name}: {error}"))?;
    let mut addresses: Vec<IpAddr> = found.map(|socket| socket.ip()).collect();
    addresses.sort();
    addresses.dedup();
    Ok(addresses)
}

/// One kind of the host's address as a check found it: the address, or why
/// there is none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Found<T> {
    Address(T),
    Missing(String),
}

impl<T: Copy> Found<T> {
    fn from_lookup(lookup: Result<T, String>) -> Found<T> {
        match lookup {
            Ok(address) => Found::Address(address),
            Err(why) => Found::Missing(why),
        }
    }

    /// The address, when the host has one of this kind.
    pub fn address(&self) -> Option<T> {
        match self {
            Found::Address(address) => Some(*address),
            Found::Missing(_why) => None,
        }
    }
}

/// What the updater did in one pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Update {
    /// The records of `name` give the host's addresses; `changes` says in
    /// words what changed, and is empty when nothing did.
    Done { name: String, changes: Vec<String> },
    /// The records of `name` could not be updated, and why.
    Failed { name: String, why: String },
    /// The setup could not be read, and why.
    Unreadable { why: String },
}

/// What one pass of the helper's thread does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The updater's setup: none while no DDNS_ setting is set, or why it
    /// cannot be read.
    pub setup: Result<Option<Setup>, String>,
    /// The VPN's name, when the address clients connect to is a name.
    pub name: Option<String>,
    /// The host's public addresses the last pass found, which tell what a
    /// DuckDNS update changed.
    pub before: (Option<Ipv4Addr>, Option<Ipv6Addr>),
}

/// One pass: the host's public addresses; what the updater did, none
/// without a setup; and the VPN's name with what its check found, none when
/// clients connect to an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub v4: Found<Ipv4Addr>,
    pub v6: Found<Ipv6Addr>,
    pub update: Option<Update>,
    pub check: Option<(String, NameCheck)>,
}

/// Runs one pass of `plan` through `web` and `resolve`, this server's
/// resolver: finds the host's public addresses, points the setup's records
/// at them, then checks the VPN's name.
pub fn run(
    web: &mut dyn Web,
    resolve: &dyn Fn(&str) -> Result<Vec<IpAddr>, String>,
    plan: &Plan,
) -> Outcome {
    let v4 = Found::from_lookup(public_v4(web));
    let v6 = Found::from_lookup(public_v6(web));
    let update = match &plan.setup {
        Ok(None) => None,
        Err(why) => Some(Update::Unreadable { why: why.clone() }),
        Ok(Some(setup)) => Some(
            match sync(web, setup, (v4.address(), v6.address()), plan.before) {
                Ok(changes) => Update::Done {
                    name: setup.name.clone(),
                    changes,
                },
                Err(why) => Update::Failed {
                    name: setup.name.clone(),
                    why,
                },
            },
        ),
    };
    let check = plan.name.as_ref().map(|name| {
        let found = match check_name(web, resolve, name, v4.address(), v6.address()) {
            Ok(found) => found,
            Err(why) => NameCheck::Unknown { why },
        };
        (name.clone(), found)
    });
    Outcome {
        v4,
        v6,
        update,
        check,
    }
}

/// `v4` and `v6`, whichever the host has, in words.
fn addresses_words(v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr>) -> String {
    match (v4, v6) {
        (Some(v4), Some(v6)) => format!("{v4} and {v6}"),
        (Some(v4), None) => v4.to_string(),
        (None, Some(v6)) => v6.to_string(),
        (None, None) => "no address".to_owned(),
    }
}

/// Points `setup`'s records at the host's addresses, `now`, saying in words
/// what changed. DuckDNS does not say whether an update changed anything,
/// so an update there counts as a change when `now` differs from `before`,
/// what the last pass found.
fn sync(
    web: &mut dyn Web,
    setup: &Setup,
    now: (Option<Ipv4Addr>, Option<Ipv6Addr>),
    before: (Option<Ipv4Addr>, Option<Ipv6Addr>),
) -> Result<Vec<String>, String> {
    let (v4, v6) = now;
    match setup.provider {
        Provider::Cloudflare => cloudflare_update(web, setup, v4, v6),
        Provider::Duckdns => {
            duckdns_sync(web, setup, v4, v6)?;
            Ok(match now == before {
                true => Vec::new(),
                false => vec![format!(
                    "pointed {} at {}",
                    setup.name,
                    addresses_words(v4, v6)
                )],
            })
        }
    }
}

/// Points `setup`'s Cloudflare records at the addresses the host has, saying
/// what changed.
fn cloudflare_update(
    web: &mut dyn Web,
    setup: &Setup,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
) -> Result<Vec<String>, String> {
    let addresses: Vec<IpAddr> = v4
        .map(IpAddr::V4)
        .into_iter()
        .chain(v6.map(IpAddr::V6))
        .collect();
    if addresses.is_empty() {
        return Err("the host has no public address to give Cloudflare".to_owned());
    }
    let zone = cloudflare_zone(web, setup)?;
    let mut done = Vec::new();
    for address in addresses {
        match cloudflare_sync(web, setup, &zone, address)? {
            Change::Unchanged => {}
            Change::Updated { from, to } => {
                done.push(format!("pointed {} from {from} to {to}", setup.name));
            }
            Change::Created { to } => done.push(format!("made {} point at {to}", setup.name)),
        }
    }
    Ok(done)
}

/// Points `setup`'s DuckDNS name at `v4` and `v6`, whichever the host has.
pub fn duckdns_sync(
    web: &mut dyn Web,
    setup: &Setup,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
) -> Result<(), String> {
    if v4.is_none() && v6.is_none() {
        return Err("the host has no public address to give DuckDNS".to_owned());
    }
    let domain = duckdns_domain(&setup.name)?;
    let reply = web.get(&duckdns_url(domain, setup.token.expose(), v4, v6), &[])?;
    duckdns_reply(&reply.body)
}

/// The updater as the helper keeps it.
pub struct Updater {
    /// The DDNS_ variables the environment sets, read at start.
    pub environment: BTreeMap<String, String>,
    /// Wakes the updater's thread, as after a save; none where there is no
    /// such thread.
    pub wake: Option<mpsc::Sender<()>>,
    /// The last pass: when it ran, in Unix seconds, and what it found.
    pub last: Option<(u64, Outcome)>,
}

impl Updater {
    /// Has the thread make a pass now.
    pub fn wake(&self) -> Result<(), String> {
        match &self.wake {
            Some(wake) => wake
                .send(())
                .map_err(|error| format!("the dynamic DNS thread has stopped: {error}")),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn the_environment_gives_each_ddns_variable_it_sets() {
        let found = environment(&get(&[
            ("DDNS_PROVIDER", " cloudflare "),
            ("DDNS_NAME", ""),
            ("DDNS_TOKEN", "abc123"),
            ("OTHER", "x"),
        ]))
        .unwrap();
        assert_eq!(
            found,
            map(&[("DDNS_PROVIDER", "cloudflare"), ("DDNS_TOKEN", "abc123")])
        );
    }

    #[test]
    fn each_setting_comes_from_the_environment_else_the_settings_page() {
        let none = BTreeMap::new();
        assert_eq!(setup_in_force(&none, &none).unwrap(), None);
        let stored = map(&[
            ("DDNS_PROVIDER", "cloudflare"),
            ("DDNS_NAME", "VPN.example.com"),
            ("DDNS_TOKEN", "stored-token"),
        ]);
        let setup = setup_in_force(&none, &stored).unwrap().unwrap();
        assert_eq!(setup.provider, Provider::Cloudflare);
        assert_eq!(setup.name, "vpn.example.com");
        assert_eq!(setup.token.expose(), "stored-token");
        assert_eq!(setup.zone_id, None);
        assert!(!format!("{setup:?}").contains("stored-token"));
        let environment = map(&[
            ("DDNS_NAME", "other.example.com"),
            ("DDNS_TOKEN", "env-token"),
        ]);
        let setup = setup_in_force(&environment, &stored).unwrap().unwrap();
        assert_eq!(setup.name, "other.example.com");
        assert_eq!(setup.token.expose(), "env-token");
        for (environment, stored, said) in [
            (
                map(&[("DDNS_NAME", "vpn.example.com")]),
                map(&[]),
                "DDNS_PROVIDER is not set",
            ),
            (
                map(&[]),
                map(&[("DDNS_PROVIDER", "cloudflare")]),
                "DDNS_NAME is not set",
            ),
            (
                map(&[("DDNS_PROVIDER", "cloudflare")]),
                map(&[("DDNS_NAME", "vpn.example.com")]),
                "DDNS_TOKEN or DDNS_TOKEN_FILE",
            ),
            (
                map(&[
                    ("DDNS_TOKEN", "a"),
                    ("DDNS_TOKEN_FILE", "/run/secrets/ddns"),
                ]),
                map(&[]),
                "both set",
            ),
            (
                map(&[]),
                map(&[
                    ("DDNS_PROVIDER", "noip"),
                    ("DDNS_NAME", "vpn.example.com"),
                    ("DDNS_TOKEN", "a"),
                ]),
                "not cloudflare or duckdns",
            ),
            (
                map(&[]),
                map(&[
                    ("DDNS_PROVIDER", "duckdns"),
                    ("DDNS_NAME", "vpn.example.com"),
                    ("DDNS_TOKEN", "a"),
                ]),
                "under duckdns.org",
            ),
            (
                map(&[]),
                map(&[
                    ("DDNS_PROVIDER", "cloudflare"),
                    ("DDNS_NAME", "192.0.2.7"),
                    ("DDNS_TOKEN", "a"),
                ]),
                "needs a host name",
            ),
            (
                map(&[]),
                map(&[
                    ("DDNS_PROVIDER", "cloudflare"),
                    ("DDNS_NAME", "vpn.example.com"),
                    ("DDNS_TOKEN", "a"),
                    ("DDNS_ZONE_ID", "not-hex"),
                ]),
                "zone ID",
            ),
        ] {
            let error = setup_in_force(&environment, &stored).unwrap_err();
            assert!(error.contains(said), "{error}");
        }
    }

    #[test]
    fn a_token_file_in_the_environment_stands_in_for_the_token() {
        let dir = std::env::temp_dir().join(format!("ocpanel-ddns-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        fs::write(&file, "file-token\n").unwrap();
        let path = file.to_string_lossy().into_owned();
        let environment = map(&[("DDNS_TOKEN_FILE", path.as_str())]);
        let stored = map(&[
            ("DDNS_PROVIDER", "duckdns"),
            ("DDNS_NAME", "myvpn.duckdns.org"),
            ("DDNS_TOKEN", "stored-token"),
        ]);
        let setup = setup_in_force(&environment, &stored).unwrap().unwrap();
        assert_eq!(setup.token.expose(), "file-token");
        fs::remove_file(&file).unwrap();
        fs::remove_dir(&dir).unwrap();
        let error = setup_in_force(&environment, &stored).unwrap_err();
        assert!(error.starts_with("DDNS_TOKEN_FILE"), "{error}");
    }

    #[test]
    fn addresses_are_read_from_the_trace_and_ipify() {
        let trace = "fl=123\nh=1.1.1.1\nip=203.0.113.9\nts=1.0\nloc=US\n";
        assert_eq!(trace_address(trace), Ok("203.0.113.9".parse().unwrap()));
        assert_eq!(
            trace_address("ip=2001:db8::9\n"),
            Ok("2001:db8::9".parse().unwrap())
        );
        assert!(
            trace_address("loc=US\n")
                .unwrap_err()
                .contains("no ip= line")
        );
        assert!(
            trace_address("ip=nonsense\n")
                .unwrap_err()
                .contains("not an address")
        );
        assert_eq!(
            ipify_address("198.51.100.4\n"),
            Ok("198.51.100.4".parse().unwrap())
        );
        assert!(
            ipify_address("<html>")
                .unwrap_err()
                .contains("not an address")
        );
    }

    /// The services as the tests script them: each call takes the next
    /// reply whose method and address it matches, and is recorded.
    struct StandIn {
        replies: Vec<(&'static str, String, String)>,
        calls: Vec<(String, String, String)>,
    }

    impl StandIn {
        fn new(replies: Vec<(&'static str, String, String)>) -> StandIn {
            StandIn {
                replies,
                calls: Vec::new(),
            }
        }

        fn reply(&mut self, method: &str, url: &str) -> Result<Reply, String> {
            let found = self
                .replies
                .iter()
                .position(|(m, u, _)| *m == method && u == url)
                .ok_or_else(|| format!("no scripted reply to {method} {url}"))?;
            let (_, _, body) = self.replies.remove(found);
            Ok(Reply { status: 200, body })
        }
    }

    impl Web for StandIn {
        fn get(&mut self, url: &str, headers: &[(&str, &str)]) -> Result<Reply, String> {
            let expected: &[(&str, &str)] = if url.starts_with(CLOUDFLARE_API) {
                &[("Authorization", "Bearer tok")]
            } else if url.starts_with(DNS_OVER_HTTPS) {
                &[("Accept", "application/dns-json")]
            } else {
                &[]
            };
            assert_eq!(headers, expected, "{url}");
            self.calls
                .push(("GET".to_owned(), url.to_owned(), String::new()));
            self.reply("GET", url)
        }

        fn send(
            &mut self,
            method: &str,
            url: &str,
            bearer: &str,
            body: &str,
        ) -> Result<Reply, String> {
            assert_eq!(bearer, "tok");
            self.calls
                .push((method.to_owned(), url.to_owned(), body.to_owned()));
            self.reply(method, url)
        }
    }

    fn cloudflare_setup(zone_id: Option<&str>) -> Setup {
        Setup {
            provider: Provider::Cloudflare,
            name: "vpn.example.com".to_owned(),
            token: Secret::new("tok".to_owned()),
            zone_id: zone_id.map(str::to_owned),
        }
    }

    const ZONES: &str = "https://api.cloudflare.com/client/v4/zones";

    fn reply(method: &'static str, url: &str, body: &str) -> (&'static str, String, String) {
        (method, url.to_owned(), body.to_owned())
    }

    /// Cloudflare's DNS over HTTPS reply giving `name`'s records of type
    /// `kind` the addresses `data`, each kept 300 seconds.
    fn doh(name: &str, kind: &str, data: &[&str]) -> (&'static str, String, String) {
        let number = match kind {
            "A" => 1,
            _aaaa => 28,
        };
        let answers: Vec<String> = data
            .iter()
            .map(|address| {
                format!(r#"{{"name":"{name}.","type":{number},"TTL":300,"data":"{address}"}}"#)
            })
            .collect();
        reply(
            "GET",
            &format!("{DNS_OVER_HTTPS}?name={name}&type={kind}"),
            &format!(r#"{{"Status":0,"Answer":[{}]}}"#, answers.join(",")),
        )
    }

    #[test]
    fn the_zone_is_the_set_id_or_the_nearest_listed_parent() {
        let mut web = StandIn::new(Vec::new());
        assert_eq!(
            cloudflare_zone(&mut web, &cloudflare_setup(Some("abc"))),
            Ok("abc".to_owned())
        );
        assert!(web.calls.is_empty());
        let mut web = StandIn::new(vec![
            reply(
                "GET",
                &format!("{ZONES}?name=vpn.example.com"),
                r#"{"success":true,"result":[]}"#,
            ),
            reply(
                "GET",
                &format!("{ZONES}?name=example.com"),
                r#"{"success":true,"result":[{"id":"z1"}]}"#,
            ),
        ]);
        assert_eq!(
            cloudflare_zone(&mut web, &cloudflare_setup(None)),
            Ok("z1".to_owned())
        );
        let mut web = StandIn::new(vec![reply(
            "GET",
            &format!("{ZONES}?name=vpn.example.com"),
            r#"{"success":false,"errors":[{"code":9109,"message":"Unauthorized to access requested resource"}]}"#,
        )]);
        let error = cloudflare_zone(&mut web, &cloudflare_setup(None)).unwrap_err();
        assert!(error.contains("9109"), "{error}");
    }

    #[test]
    fn a_record_is_left_changed_in_place_or_made() {
        let records = format!("{ZONES}/z1/dns_records");
        let address: IpAddr = "203.0.113.9".parse().unwrap();
        let mut web = StandIn::new(vec![reply(
            "GET",
            &format!("{records}?type=A&name=vpn.example.com"),
            r#"{"success":true,"result":[{"id":"r1","content":"203.0.113.9","proxied":false}]}"#,
        )]);
        assert_eq!(
            cloudflare_sync(&mut web, &cloudflare_setup(None), "z1", address),
            Ok(Change::Unchanged)
        );
        let mut web = StandIn::new(vec![
            reply(
                "GET",
                &format!("{records}?type=A&name=vpn.example.com"),
                r#"{"success":true,"result":[{"id":"r1","content":"198.51.100.4","proxied":true}]}"#,
            ),
            reply(
                "PATCH",
                &format!("{records}/r1"),
                r#"{"success":true,"result":{}}"#,
            ),
        ]);
        assert_eq!(
            cloudflare_sync(&mut web, &cloudflare_setup(None), "z1", address),
            Ok(Change::Updated {
                from: "198.51.100.4".to_owned(),
                to: "203.0.113.9".to_owned()
            })
        );
        assert_eq!(web.calls[1].2, r#"{"content":"203.0.113.9"}"#);
        let v6: IpAddr = "2001:db8::9".parse().unwrap();
        let mut web = StandIn::new(vec![
            reply(
                "GET",
                &format!("{records}?type=AAAA&name=vpn.example.com"),
                r#"{"success":true,"result":[]}"#,
            ),
            reply("POST", &records, r#"{"success":true,"result":{}}"#),
        ]);
        assert_eq!(
            cloudflare_sync(&mut web, &cloudflare_setup(None), "z1", v6),
            Ok(Change::Created {
                to: "2001:db8::9".to_owned()
            })
        );
        let made: serde_json::Value = serde_json::from_str(&web.calls[1].2).unwrap();
        assert_eq!(made["type"], "AAAA");
        assert_eq!(made["proxied"], false);
    }

    #[test]
    fn each_address_comes_from_the_trace_else_ipify() {
        let mut web = StandIn::new(vec![reply(
            "GET",
            "https://1.1.1.1/cdn-cgi/trace",
            "ip=203.0.113.9\n",
        )]);
        assert_eq!(public_v4(&mut web), Ok("203.0.113.9".parse().unwrap()));
        let mut web = StandIn::new(vec![
            reply(
                "GET",
                "https://[2606:4700:4700::1111]/cdn-cgi/trace",
                "loc=US\n",
            ),
            reply("GET", "https://api6.ipify.org", "2001:db8::9"),
        ]);
        assert_eq!(public_v6(&mut web), Ok("2001:db8::9".parse().unwrap()));
        let mut web = StandIn::new(Vec::new());
        let error = public_v6(&mut web).unwrap_err();
        assert!(error.contains("then no scripted reply"), "{error}");
        assert_eq!(
            without_query("https://www.duckdns.org/update?domains=a&token=t"),
            "https://www.duckdns.org/update"
        );
    }

    #[test]
    fn duckdns_takes_its_domain_and_the_hosts_addresses() {
        assert_eq!(duckdns_domain("myvpn.duckdns.org").unwrap(), "myvpn");
        assert!(duckdns_domain("a.b.duckdns.org").is_err());
        assert!(duckdns_domain("duckdns.org").is_err());
        let url = duckdns_url(
            "myvpn",
            "tok",
            Some("203.0.113.9".parse().unwrap()),
            Some("2001:db8::9".parse().unwrap()),
        );
        assert_eq!(
            url,
            "https://www.duckdns.org/update?domains=myvpn&token=tok&ip=203.0.113.9&ipv6=2001:db8::9"
        );
        assert_eq!(
            duckdns_url("myvpn", "tok", None, Some("2001:db8::9".parse().unwrap())),
            "https://www.duckdns.org/update?domains=myvpn&token=tok&ipv6=2001:db8::9"
        );
        assert_eq!(duckdns_reply("OK\n"), Ok(()));
        assert!(duckdns_reply("KO").unwrap_err().contains("refused"));
        let setup = Setup {
            provider: Provider::Duckdns,
            name: "myvpn.duckdns.org".to_owned(),
            token: Secret::new("tok".to_owned()),
            zone_id: None,
        };
        let v4 = Some("203.0.113.9".parse().unwrap());
        let mut web = StandIn::new(vec![reply(
            "GET",
            "https://www.duckdns.org/update?domains=myvpn&token=tok&ip=203.0.113.9",
            "OK",
        )]);
        assert_eq!(duckdns_sync(&mut web, &setup, v4, None), Ok(()));
        let mut web = StandIn::new(Vec::new());
        assert!(duckdns_sync(&mut web, &setup, None, None).is_err());
        assert!(web.calls.is_empty());
    }

    #[test]
    fn public_dns_answers_are_read_by_type_with_the_shortest_ttl() {
        let body = r#"{"Status":0,"Answer":[
            {"name":"vpn.example.com.","type":5,"TTL":60,"data":"host.example.net."},
            {"name":"host.example.net.","type":1,"TTL":300,"data":"203.0.113.9"},
            {"name":"host.example.net.","type":1,"TTL":120,"data":"203.0.113.10"}]}"#;
        assert_eq!(
            doh_answer(body, 1),
            Ok(Published {
                addresses: vec![
                    "203.0.113.9".parse().unwrap(),
                    "203.0.113.10".parse().unwrap()
                ],
                ttl: Some(120)
            })
        );
        assert_eq!(doh_answer(body, 28), Ok(Published::default()));
        assert_eq!(
            doh_answer(r#"{"Status":3,"Question":[]}"#, 1),
            Ok(Published::default())
        );
        assert!(
            doh_answer(r#"{"Status":2}"#, 1)
                .unwrap_err()
                .contains("DNS status 2")
        );
        assert!(doh_answer("<html>", 1).is_err());
    }

    const NAME: &str = "vpn.example.com";

    fn v4() -> Option<Ipv4Addr> {
        Some("203.0.113.9".parse().unwrap())
    }

    fn v6() -> Option<Ipv6Addr> {
        Some("2001:db8::9".parse().unwrap())
    }

    fn resolves(
        addresses: &'static [&'static str],
    ) -> impl Fn(&str) -> Result<Vec<IpAddr>, String> {
        move |_name: &str| Ok(addresses.iter().map(|text| text.parse().unwrap()).collect())
    }

    fn unresolvable(_name: &str) -> Result<Vec<IpAddr>, String> {
        Err("this server's resolver finds no address for vpn.example.com".to_owned())
    }

    #[test]
    fn a_name_matches_when_public_dns_gives_the_servers_addresses() {
        let mut web = StandIn::new(vec![
            doh(NAME, "A", &["203.0.113.9"]),
            doh(NAME, "AAAA", &[]),
        ]);
        assert_eq!(
            check_name(&mut web, &unresolvable, NAME, v4(), v6()),
            Ok(NameCheck::Matches)
        );
        let mut web = StandIn::new(vec![
            doh(NAME, "A", &["203.0.113.9"]),
            doh(NAME, "AAAA", &["2001:db8::9"]),
        ]);
        assert_eq!(
            check_name(&mut web, &unresolvable, NAME, v4(), v6()),
            Ok(NameCheck::Matches)
        );
    }

    #[test]
    fn a_name_is_elsewhere_when_a_record_of_the_servers_kind_differs_or_is_missing() {
        let mut web = StandIn::new(vec![
            doh(NAME, "A", &["198.51.100.4"]),
            doh(NAME, "AAAA", &["2001:db8::9"]),
        ]);
        assert_eq!(
            check_name(&mut web, &unresolvable, NAME, v4(), v6()),
            Ok(NameCheck::Elsewhere {
                differences: vec![Difference {
                    published: vec!["198.51.100.4".parse().unwrap()],
                    server: "203.0.113.9".parse().unwrap(),
                    ttl: Some(300)
                }]
            })
        );
        let mut web = StandIn::new(vec![
            doh(NAME, "A", &[]),
            doh(NAME, "AAAA", &["2001:db8::9"]),
        ]);
        assert_eq!(
            check_name(&mut web, &unresolvable, NAME, v4(), v6()),
            Ok(NameCheck::Elsewhere {
                differences: vec![Difference {
                    published: Vec::new(),
                    server: "203.0.113.9".parse().unwrap(),
                    ttl: None
                }]
            })
        );
        let mut web = StandIn::new(vec![
            doh(NAME, "A", &["203.0.113.9"]),
            doh(NAME, "AAAA", &["2001:db8::1"]),
        ]);
        assert!(matches!(
            check_name(&mut web, &unresolvable, NAME, v4(), v6()),
            Ok(NameCheck::Elsewhere { .. })
        ));
    }

    #[test]
    fn a_name_only_the_lan_serves_is_local_and_none_is_unresolved() {
        let mut web = StandIn::new(vec![doh(NAME, "A", &[]), doh(NAME, "AAAA", &[])]);
        assert_eq!(
            check_name(&mut web, &resolves(&["192.168.1.10"]), NAME, v4(), v6()),
            Ok(NameCheck::Local {
                addresses: vec!["192.168.1.10".parse().unwrap()]
            })
        );
        let mut web = StandIn::new(vec![
            doh(NAME, "A", &["192.168.1.10"]),
            doh(NAME, "AAAA", &[]),
        ]);
        assert_eq!(
            check_name(&mut web, &unresolvable, NAME, v4(), v6()),
            Ok(NameCheck::Local {
                addresses: vec!["192.168.1.10".parse().unwrap()]
            })
        );
        let mut web = StandIn::new(vec![doh(NAME, "A", &[]), doh(NAME, "AAAA", &[])]);
        assert!(matches!(
            check_name(&mut web, &unresolvable, NAME, v4(), v6()),
            Ok(NameCheck::Unresolved { .. })
        ));
    }

    #[test]
    fn without_public_dns_the_resolver_can_only_confirm_a_match() {
        let mut web = StandIn::new(Vec::new());
        assert_eq!(
            check_name(&mut web, &resolves(&["203.0.113.9"]), NAME, v4(), None),
            Ok(NameCheck::Matches)
        );
        let mut web = StandIn::new(Vec::new());
        assert!(matches!(
            check_name(&mut web, &resolves(&["192.168.1.10"]), NAME, v4(), None),
            Ok(NameCheck::Unknown { .. })
        ));
        let mut web = StandIn::new(vec![
            doh(NAME, "A", &["198.51.100.4"]),
            doh(NAME, "AAAA", &[]),
        ]);
        assert!(matches!(
            check_name(&mut web, &unresolvable, NAME, None, None),
            Ok(NameCheck::Unknown { .. })
        ));
    }

    #[test]
    fn a_pass_updates_then_checks_and_counts_a_duckdns_update_once_the_address_moves() {
        let trace = || reply("GET", "https://1.1.1.1/cdn-cgi/trace", "ip=203.0.113.9\n");
        let plan = Plan {
            setup: Ok(Some(cloudflare_setup(Some("z1")))),
            name: Some(NAME.to_owned()),
            before: (None, None),
        };
        let mut web = StandIn::new(vec![
            trace(),
            reply(
                "GET",
                &format!("{ZONES}/z1/dns_records?type=A&name=vpn.example.com"),
                r#"{"success":true,"result":[{"id":"r1","content":"203.0.113.9"}]}"#,
            ),
            doh(NAME, "A", &["203.0.113.9"]),
            doh(NAME, "AAAA", &[]),
        ]);
        let outcome = run(&mut web, &unresolvable, &plan);
        assert_eq!(outcome.v4, Found::Address("203.0.113.9".parse().unwrap()));
        assert!(matches!(outcome.v6, Found::Missing(_)));
        assert_eq!(
            outcome.update,
            Some(Update::Done {
                name: NAME.to_owned(),
                changes: Vec::new()
            })
        );
        assert_eq!(outcome.check, Some((NAME.to_owned(), NameCheck::Matches)));
        let duckdns = Setup {
            provider: Provider::Duckdns,
            name: "myvpn.duckdns.org".to_owned(),
            token: Secret::new("tok".to_owned()),
            zone_id: None,
        };
        let update = "https://www.duckdns.org/update?domains=myvpn&token=tok&ip=203.0.113.9";
        for (before, changes) in [
            (
                (None, None),
                vec!["pointed myvpn.duckdns.org at 203.0.113.9".to_owned()],
            ),
            ((v4(), None), Vec::new()),
        ] {
            let plan = Plan {
                setup: Ok(Some(duckdns.clone())),
                name: None,
                before,
            };
            let mut web = StandIn::new(vec![trace(), reply("GET", update, "OK")]);
            let outcome = run(&mut web, &unresolvable, &plan);
            assert_eq!(
                outcome.update,
                Some(Update::Done {
                    name: "myvpn.duckdns.org".to_owned(),
                    changes
                })
            );
            assert_eq!(outcome.check, None);
        }
        let plan = Plan {
            setup: Err("DDNS_NAME is not set, but DDNS_PROVIDER is".to_owned()),
            name: None,
            before: (None, None),
        };
        let mut web = StandIn::new(vec![trace()]);
        assert_eq!(
            run(&mut web, &unresolvable, &plan).update,
            Some(Update::Unreadable {
                why: "DDNS_NAME is not set, but DDNS_PROVIDER is".to_owned()
            })
        );
    }
}
