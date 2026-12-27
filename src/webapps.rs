//! The internal web apps the user portal opens at /apps/<name>/: each one's
//! title, the address the server connects to, and the VPN users and groups
//! that may open it. Admins keep the list on the panel; the file is root's
//! alone, and the web process gets what it needs from the helper.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use data_encoding::HEXLOWER;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore,
    SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subetha_cxc::claim::Claim;

use crate::appchecks::Checks;
use crate::applook::Look;
use crate::catalog::{self, Catalog};
use crate::config::Host;
use crate::domains::{Domain, Table};
use crate::net::Network;
use crate::policy::{Action, Entry, Policy};
use crate::policy_firewall::Moment;
use crate::{app_hosts, vpnusers};

/// The file in the panel's data directory that stores the web apps.
pub const FILE: &str = "web-apps.json";

/// The longest name; the name is also the app's path under /apps/.
pub const MAX_NAME_LEN: usize = 32;

/// The longest title the portal shows.
pub const MAX_TITLE_LEN: usize = 64;

/// The longest address an admin can type.
pub const MAX_TARGET_LEN: usize = 512;

/// How the proxy speaks to an app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    /// "http" or "https".
    pub fn word(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

/// Where the server connects to an app: `https://nas.lan:5001/` or
/// `http://10.0.0.5:8080/wiki/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub scheme: Scheme,
    pub host: Host,
    pub port: u16,
    /// The path the app's pages start at, starting and ending with a slash.
    pub base: String,
}

impl Target {
    /// Reads an address as an admin types it: http:// or https://, a host
    /// name or address (an IPv6 address in brackets), an optional port and
    /// an optional path. A user name, a query or a fragment is refused.
    pub fn parse(text: &str) -> Result<Target, String> {
        let text = text.trim();
        if text.len() > MAX_TARGET_LEN {
            return Err(format!("an address is at most {MAX_TARGET_LEN} characters"));
        }
        if text
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err("an address has no spaces or line breaks".to_owned());
        }
        let lower = text.to_ascii_lowercase();
        let (scheme, rest) = match (lower.starts_with("https://"), lower.starts_with("http://")) {
            (true, _) => (Scheme::Https, &text["https://".len()..]),
            (false, true) => (Scheme::Http, &text["http://".len()..]),
            (false, false) => {
                return Err(format!("'{text}' does not start with http:// or https://"));
            }
        };
        let (authority, path) = match rest.find(['/', '?', '#']) {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        if path.contains(['?', '#']) {
            return Err(
                "leave any query or fragment out; the address is where the app's pages start"
                    .to_owned(),
            );
        }
        if authority.contains('@') {
            return Err("leave any user name and password out of the address".to_owned());
        }
        let (host_text, port_text) = match authority.strip_prefix('[') {
            Some(inside) => match inside.split_once(']') {
                Some((address, "")) => (address, None),
                Some((address, after)) => match after.strip_prefix(':') {
                    Some(port) => (address, Some(port)),
                    None => return Err(format!("'{authority}' is not a host and port")),
                },
                None => {
                    return Err(format!(
                        "'{authority}' opens an IPv6 address but never closes it"
                    ));
                }
            },
            None if authority.matches(':').count() > 1 => {
                return Err(format!(
                    "write an IPv6 address in brackets, as http://[{authority}]/"
                ));
            }
            None => match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let host =
            Host::parse(host_text).map_err(|error| format!("the address's host: {error}"))?;
        let port = match port_text {
            None => scheme.default_port(),
            Some(port) => parse_port(port)?,
        };
        Ok(Target {
            scheme,
            host,
            port,
            base: base_path(path)?,
        })
    }

    /// The address, when the host is one, rather than a name to resolve.
    pub fn address(&self) -> Option<IpAddr> {
        match self.host {
            Host::Address(address) => Some(address),
            Host::Name(_) => None,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme.word(), self.host.authority())?;
        if self.port != self.scheme.default_port() {
            write!(f, ":{}", self.port)?;
        }
        f.write_str(&self.base)
    }
}

/// A port from 1 to 65535, written in digits.
pub fn parse_port(text: &str) -> Result<u16, String> {
    let refused = || format!("'{text}' is not a port from 1 to 65535");
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refused());
    }
    match text.parse::<u16>() {
        Ok(0) => Err(refused()),
        Ok(port) => Ok(port),
        Err(error) => Err(format!("{} ({error})", refused())),
    }
}

/// The path an app's pages start at, ending with a slash: `/wiki` becomes
/// `/wiki/`. Its characters are those a URL path allows as they are, with
/// percent escapes; a `.` or `..` part is refused.
fn base_path(path: &str) -> Result<String, String> {
    let allowed = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@%/".contains(&byte);
    if !path.bytes().all(allowed) {
        return Err(format!(
            "'{path}' contains a character a URL path writes as a percent escape"
        ));
    }
    if path.split('/').any(|part| part == "." || part == "..") {
        return Err(format!("'{path}' has a . or .. part"));
    }
    let mut base = path.to_owned();
    if !base.ends_with('/') {
        base.push('/');
    }
    Ok(base)
}

/// A target as the text `Target` reads and writes.
mod target_text {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::Target;

    pub fn serialize<S: Serializer>(target: &Target, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(target)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Target, D::Error> {
        let text = String::deserialize(deserializer)?;
        Target::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Checks an app's name, which is also its path under /apps/: 1 to 32
/// lower-case letters, digits and hyphens, starting with a letter or digit
/// and not ending with a hyphen.
pub fn check_name(name: &str) -> Result<(), String> {
    if !is_path_name(name) {
        return Err(format!(
            "an app's name has 1 to {MAX_NAME_LEN} lower-case letters, digits and hyphens, and \
             does not start or end with a hyphen"
        ));
    }
    Ok(())
}

/// Whether a name can be a path part under the portal: 1 to 32 lower-case
/// letters, digits and hyphens, not starting or ending with a hyphen.
pub fn is_path_name(name: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name.bytes().all(allowed)
}

/// Checks a title the portal shows: 1 to 64 characters, with no line break
/// or control character.
pub fn check_title(title: &str) -> Result<(), String> {
    let title = title.trim();
    if title.is_empty() || title.chars().count() > MAX_TITLE_LEN {
        return Err(format!("a title has 1 to {MAX_TITLE_LEN} characters"));
    }
    if title.chars().any(char::is_control) {
        return Err("a title has no line breaks or control characters".to_owned());
    }
    Ok(())
}

/// Checks a pin: the SHA-256 of a certificate, 64 lower-case hex digits.
pub fn check_pin(pin: &str) -> Result<(), String> {
    if pin.len() != 64
        || !pin
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "'{pin}' is not a certificate's SHA-256: 64 lower-case hex digits"
        ));
    }
    Ok(())
}

/// One web app the portal proxies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebApp {
    /// What the portal's list calls it, such as "Team wiki".
    pub title: String,
    #[serde(with = "target_text")]
    pub target: Target,
    /// The host name an admin gave it to open at, in lower case, in place of
    /// its name under PORTAL_APPS_DOMAIN or its path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// For an https app whose certificate no trusted CA signed: the SHA-256
    /// of the one certificate the proxy accepts from it, in lower-case hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// The VPN users who may open it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    /// The groups whose users may open it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Look::is_plain")]
    pub look: Look,
    #[serde(default, skip_serializing_if = "Checks::is_none")]
    pub checks: Checks,
}

impl WebApp {
    /// Checks the title, the host name, the pin and the names of the users
    /// and groups.
    pub fn check(&self) -> Result<(), String> {
        check_title(&self.title)?;
        if let Some(host) = &self.host
            && app_hosts::parse(host)?.as_ref() != Some(host)
        {
            return Err(format!("write the host name {host} in lower case"));
        }
        match (&self.pin, self.target.scheme) {
            (Some(_), Scheme::Http) => {
                return Err("only an https:// address has a certificate to pin".to_owned());
            }
            (Some(pin), Scheme::Https) => check_pin(pin)?,
            (None, _) => {}
        }
        for user in &self.users {
            vpnusers::check_name(user, "user name")?;
        }
        for group in &self.groups {
            vpnusers::check_name(group, "group name")?;
        }
        Ok(())
    }
}

/// Every web app by name, kept in a file readable by root alone.
pub type WebApps = Catalog<WebApp>;

impl catalog::Entry for WebApp {
    const KIND: &'static str = "web app";
    const KEY: &'static str = "web";

    fn check(&self) -> Result<(), String> {
        WebApp::check(self)
    }

    fn check_name(name: &str) -> Result<(), String> {
        check_name(name)
    }

    fn title(&self) -> &str {
        &self.title
    }

    fn users(&self) -> &[String] {
        &self.users
    }

    fn users_mut(&mut self) -> &mut Vec<String> {
        &mut self.users
    }

    fn groups(&self) -> &[String] {
        &self.groups
    }

    fn look(&self) -> &Look {
        &self.look
    }

    fn checks(&self) -> &Checks {
        &self.checks
    }

    fn checks_mut(&mut self) -> &mut Checks {
        &mut self.checks
    }
}

/// A connection the proxy would open for a VPN user, as the firewall policy
/// judges it.
#[derive(Debug, Clone, Copy)]
pub struct Reach<'a> {
    /// The VPN user who opens the app, and their groups.
    pub user: &'a str,
    pub groups: &'a [String],
    /// The app's host, as an admin entered it, and the address of it the
    /// proxy would connect to.
    pub host: &'a Host,
    pub address: IpAddr,
    pub port: u16,
    /// The addresses DNS gave for the domain names in the rules, and the
    /// Unix second they are read at.
    pub names: &'a Table,
    pub now: u64,
    /// The date the rules' last days are read at, and the moment their
    /// schedules are.
    pub today: &'a str,
    pub moment: Moment,
    /// The VPN's address pools, where sessions get their addresses.
    pub pools: &'a [Network],
    /// The server's own addresses.
    pub own: &'a [IpAddr],
}

/// The cloud metadata addresses, which the firewall drops for every client.
const METADATA: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
];

/// Whether the firewall policy lets the VPN user connect to the address, and if
/// not, why. The proxy's connections start on the server, outside any
/// tunnel, so the policy is read as for a connection from the user's
/// sessions: the first enabled rule in its schedule and not past its last
/// day that matches applies, and the list ends in a deny. A deny rule that
/// might match counts, an allow rule only one that surely does, so a rule
/// from a network or a domain name, or to the VPN's sessions inside its
/// pools, refuses and never allows. A rule to a domain name matches an app
/// at a host the domain covers, and one at an address DNS gave for it. As
/// for every VPN client, the server's own addresses and the cloud metadata
/// addresses are never allowed.
pub fn reach(policy: &Policy, reach: &Reach) -> Result<(), Refusal> {
    let address = reach.address.to_canonical();
    let broadcast = matches!(address, IpAddr::V4(v4) if v4.is_broadcast());
    if address.is_loopback()
        || address.is_unspecified()
        || address.is_multicast()
        || broadcast
        || reach.own.iter().any(|own| own.to_canonical() == address)
    {
        return Err(Refusal::OwnAddress(address));
    }
    if METADATA.contains(&address) {
        return Err(Refusal::Metadata(address));
    }
    let in_pool = reach.pools.iter().any(|pool| pool.contains(address));
    let host = match reach.host {
        Host::Name(name) => name.to_ascii_lowercase(),
        Host::Address(_) => String::new(),
    };
    let named =
        |domain: &Domain| domain.covers(&host) || reach.names.counts(domain, address, reach.now);
    let in_force = policy
        .rules
        .iter()
        .filter(|rule| rule.enabled && !rule.ended(reach.today));
    for rule in in_force {
        let scheduled = match &rule.schedule {
            Some(schedule) => reach.moment.within(schedule),
            None => true,
        };
        let served = match policy.entries(&rule.service) {
            None => true,
            Some(entries) => entries.iter().any(|entry| {
                matches!(entry, Entry::Tcp(ports) if ports.first <= reach.port && reach.port <= ports.last)
            }),
        };
        if !scheduled || !served {
            continue;
        }
        let from = policy.members(&rule.from);
        let to = policy.members(&rule.to);
        let from_sure = from.anywhere
            || from.clients
            || from.users.contains(reach.user)
            || reach.groups.iter().any(|group| from.groups.contains(group));
        let from_maybe = from_sure || !from.networks.is_empty() || !from.domains.is_empty();
        let to_sure = to.anywhere
            || to.networks.iter().any(|network| network.contains(address))
            || to.domains.iter().any(named);
        let to_maybe =
            to_sure || (in_pool && (to.clients || !to.users.is_empty() || !to.groups.is_empty()));
        match rule.action {
            Action::Allow if from_sure && to_sure => return Ok(()),
            Action::Deny if from_maybe && to_maybe => {
                return Err(Refusal::Rule {
                    id: rule.id,
                    words: rule.describe(),
                });
            }
            Action::Allow | Action::Deny => {}
        }
    }
    Err(Refusal::NoRule)
}

/// Why the proxy may not open a connection for a VPN user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// One of this server's own addresses, which the portal never opens.
    OwnAddress(IpAddr),
    /// A cloud metadata address, which no VPN client may connect to.
    Metadata(IpAddr),
    /// The firewall policy's deny rule `id`, described as `words`.
    Rule { id: u64, words: String },
    /// No rule allows it, and the policy ends in a deny.
    NoRule,
}

impl Refusal {
    /// The refusal as the panel labels it beside a user or group.
    pub fn label(&self) -> String {
        match self {
            Refusal::OwnAddress(_) => "Server's own address".to_owned(),
            Refusal::Metadata(_) => "Cloud metadata address".to_owned(),
            Refusal::Rule { id, .. } => format!("Denied by rule {id}"),
            Refusal::NoRule => "No allow rule".to_owned(),
        }
    }

    /// The refusal as a VPN user is told it, without the policy's rules.
    pub fn for_user(&self) -> &'static str {
        match self {
            Refusal::OwnAddress(_) | Refusal::Metadata(_) => "the portal does not open its address",
            Refusal::Rule { .. } | Refusal::NoRule => "the firewall policy blocks it",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::OwnAddress(address) => write!(f, "{address} is this server's own address"),
            Refusal::Metadata(address) => write!(f, "{address} is a cloud metadata address"),
            Refusal::Rule { id, words } => write!(f, "rule {id} denies it: {words}"),
            Refusal::NoRule => f.write_str("no rule allows it"),
        }
    }
}

/// How long the helper waits on an app's address while it reads the app's
/// certificate.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// What an https app's certificate is, as the server reads it: its SHA-256
/// in lower-case hex, its subject, and what the check against the public CAs
/// refused it for, for the app's host, when it did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    pub sha256: String,
    pub subject: String,
    pub untrusted: Option<String>,
}

/// The addresses the app's host stands for: the address it is, or each
/// address its name resolves to now, in the resolver's order.
pub fn resolve(target: &Target) -> Result<Vec<IpAddr>, String> {
    let name = match &target.host {
        Host::Address(address) => return Ok(vec![*address]),
        Host::Name(name) => name,
    };
    let mut found: Vec<IpAddr> = Vec::new();
    let resolved = (name.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|error| format!("{name} cannot be resolved: {error}"))?;
    for socket in resolved {
        if !found.contains(&socket.ip()) {
            found.push(socket.ip());
        }
    }
    if found.is_empty() {
        return Err(format!("{name} resolves to no address"));
    }
    Ok(found)
}

/// Connects to `address` for the https app `target` and reads the
/// certificate it presents, judged against the public CAs for the app's
/// host. Waits at most ten seconds for each step.
pub fn probe(target: &Target, address: IpAddr) -> Result<Presented, String> {
    let provider = crate::tls::provider();
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .map_err(|error| format!("the public CAs could not be set up: {error}"))?;
    let recording = Arc::new(Recording {
        inner,
        seen: Claim::new(None),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS could not be set up: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&recording) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    let name = server_name(&target.host)?;
    let mut connection = ClientConnection::new(Arc::new(config), name)
        .map_err(|error| format!("TLS could not start: {error}"))?;
    let mut socket =
        TcpStream::connect_timeout(&SocketAddr::new(address, target.port), PROBE_TIMEOUT)
            .map_err(|error| format!("cannot connect to {target} at {address}: {error}"))?;
    socket
        .set_read_timeout(Some(PROBE_TIMEOUT))
        .and_then(|()| socket.set_write_timeout(Some(PROBE_TIMEOUT)))
        .map_err(|error| format!("{target}: {error}"))?;
    while connection.is_handshaking() {
        connection
            .complete_io(&mut socket)
            .map_err(|error| format!("{target} did not finish a TLS handshake: {error}"))?;
    }
    let seen = recording.seen.claim().take();
    let (der, untrusted) = seen.ok_or_else(|| format!("{target} presented no certificate"))?;
    Ok(Presented {
        sha256: HEXLOWER.encode(&Sha256::digest(&der)),
        subject: subject_of(&der),
        untrusted,
    })
}

/// The TLS settings the proxy connects to an https app with: its certificate
/// checked against the public CAs for its host, or against `pin`, the
/// SHA-256 of the one certificate an admin trusted for it.
pub fn client_config(pin: Option<&str>) -> Result<Arc<ClientConfig>, String> {
    let provider = crate::tls::provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS could not be set up: {error}"))?;
    let mut config = match pin {
        None => builder
            .with_root_certificates(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth(),
        Some(pin) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(crate::peer::Pinned::new(
                pinned_digest(pin)?,
                provider,
                "the app's certificate is not the one pinned for it",
            )))
            .with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The 32 bytes a pin's 64 hex digits stand for.
fn pinned_digest(pin: &str) -> Result<[u8; 32], String> {
    let bytes = HEXLOWER
        .decode(pin.as_bytes())
        .map_err(|error| format!("the pin {pin} is not lower-case hex: {error}"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|error| format!("the pin {pin} is not a SHA-256: {error}"))
}

/// The name TLS checks a certificate against: the host name, or the address.
pub fn server_name(host: &Host) -> Result<ServerName<'static>, String> {
    match host {
        Host::Address(address) => Ok(ServerName::IpAddress((*address).into())),
        Host::Name(name) => ServerName::try_from(name.clone())
            .map_err(|error| format!("{name} is no name TLS can check: {error}")),
    }
}

/// A certificate's subject as text, or a note that it could not be read.
fn subject_of(der: &[u8]) -> String {
    match x509_parser::parse_x509_certificate(der) {
        Ok((_, certificate)) => certificate.subject().to_string(),
        Err(error) => format!("a subject that could not be read: {error}"),
    }
}

/// What the check against the public CAs refused the certificate `der` for
/// with `error`, in the words the admin reads before trusting it.
fn why_refused(der: &[u8], error: &rustls::Error) -> String {
    let certificate = match x509_parser::parse_x509_certificate(der) {
        Ok((_, certificate)) => certificate,
        Err(unread) => return format!("it could not be read: {unread}"),
    };
    let rustls::Error::InvalidCertificate(found) = error else {
        return format!("the check against the public CAs failed: {error}");
    };
    let self_signed = certificate.subject() == certificate.issuer();
    let validity = certificate.validity();
    let (starts, ends) = (
        validity.not_before.to_datetime().date(),
        validity.not_after.to_datetime().date(),
    );
    match found {
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            if self_signed {
                format!("it is self-signed and expired on {ends}")
            } else {
                format!("it expired on {ends}")
            }
        }
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            if self_signed {
                format!("it is self-signed and not valid before {starts}")
            } else {
                format!("it is not valid before {starts}")
            }
        }
        _ if self_signed => "no public CA vouches for it: it is self-signed".to_owned(),
        CertificateError::UnknownIssuer => format!(
            "no public CA vouches for it: the app sent no certificate that links its issuer, {}, to one",
            certificate.issuer()
        ),
        CertificateError::NotValidForNameContext { expected, .. } => {
            let expected = expected.to_str();
            match crate::kit::facts_of(der) {
                Ok(facts) if facts.names.is_empty() => {
                    format!("it names no host, and so not {expected}")
                }
                Ok(facts) => format!("it is for {}, not {expected}", facts.names.join(", ")),
                Err(error) => format!("it is not for {expected}: {error}"),
            }
        }
        CertificateError::Other(_) if certificate.is_ca() => {
            "it is a CA's own certificate, not a server's".to_owned()
        }
        other => format!("the check against the public CAs failed: {other}"),
    }
}

/// Lets the public CAs judge the certificate, keeps it and the verdict, and
/// lets the handshake finish, so the certificate can be shown either way.
#[derive(Debug)]
struct Recording {
    inner: Arc<WebPkiServerVerifier>,
    seen: Claim<Option<(Vec<u8>, Option<String>)>>,
}

impl ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verdict = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        let untrusted = match verdict {
            Ok(_verified) => None,
            Err(error) => Some(why_refused(end_entity.as_ref(), &error)),
        };
        let kept = Some((end_entity.as_ref().to_vec(), untrusted));
        *self.seen.claim() = kept;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// This server's own addresses, from its network interfaces.
#[cfg(unix)]
pub fn own_addresses() -> Result<Vec<IpAddr>, String> {
    let interfaces = nix::ifaddrs::getifaddrs()
        .map_err(|error| format!("the server's addresses could not be read: {error}"))?;
    let mut found = Vec::new();
    for interface in interfaces {
        let Some(address) = interface.address else {
            continue;
        };
        let ip = match (address.as_sockaddr_in(), address.as_sockaddr_in6()) {
            (Some(v4), _) => IpAddr::V4(v4.ip()),
            (None, Some(v6)) => IpAddr::V6(v6.ip()),
            (None, None) => continue,
        };
        if !found.contains(&ip) {
            found.push(ip);
        }
    }
    Ok(found)
}

/// This server's own addresses; none off Linux and the BSDs, where only the
/// development server runs.
#[cfg(not(unix))]
pub fn own_addresses() -> Result<Vec<IpAddr>, String> {
    Ok(Vec::new())
}

/// Serializes and reads `Scheme` as its word, for forms and the protocol.
impl Serialize for Scheme {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

impl<'de> Deserialize<'de> for Scheme {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Scheme, D::Error> {
        match String::deserialize(deserializer)?.as_str() {
            "http" => Ok(Scheme::Http),
            "https" => Ok(Scheme::Https),
            other => Err(serde::de::Error::custom(format!(
                "'{other}' is not http or https"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer};

    use super::*;
    use crate::catalog::Entry as _;
    use crate::config::KeyType;
    use crate::domains::{Given, SHORTEST_STAY};
    use crate::policy::{Address, Day, Minute, Ports, Rule, Schedule, Service, ServiceObject};
    use crate::testdir::TestDir;
    use crate::{clock, pki};

    fn rule(id: u64, action: Action, from: Address, to: Address, service: Service) -> Rule {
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
            by: "owner".to_owned(),
            created: 0,
        }
    }

    fn network(text: &str) -> Address {
        Address::Network(Network::parse(text).unwrap())
    }

    #[test]
    fn the_proxy_trusts_the_public_cas_or_one_pinned_certificate() {
        let trusted = client_config(None).unwrap();
        assert_eq!(trusted.alpn_protocols, [b"http/1.1".to_vec()]);
        assert!(client_config(Some(&"ab".repeat(32))).is_ok());
        assert!(client_config(Some("ab")).is_err());
        assert!(client_config(Some(&"zz".repeat(32))).is_err());
    }

    /// The settings of a certificate `CN=<name>` for `hosts`, a CA's when
    /// `ca`, valid from the first of `days` until the second.
    fn certificate(name: &str, hosts: &[&str], ca: bool, days: [&str; 2]) -> CertificateParams {
        let hosts = hosts.iter().map(|host| (*host).to_owned()).collect();
        let mut params = pki::params(hosts).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        if ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        }
        let [starts, ends] = days.map(|day| pki::at(clock::date_start(day).unwrap()).unwrap());
        params.not_before = starts;
        params.not_after = ends;
        params
    }

    /// What the check refuses `presented` for, on the day the tests take for
    /// today and for an app at 10.0.0.5, with `root` beside the public CAs.
    fn refused_for(
        presented: &CertificateDer<'_>,
        root: Option<&CertificateDer<'static>>,
    ) -> Option<String> {
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(root) = root {
            roots.add(root.clone()).unwrap();
        }
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), crate::tls::provider())
                .build()
                .unwrap();
        let recording = Recording {
            inner,
            seen: Claim::new(None),
        };
        let host = server_name(&Host::Address("10.0.0.5".parse().unwrap())).unwrap();
        let today = Duration::from_secs(clock::date_start("2027-01-18").unwrap());
        recording
            .verify_server_cert(
                presented,
                &[],
                &host,
                &[],
                UnixTime::since_unix_epoch(today),
            )
            .unwrap();
        let (kept, why) = recording.seen.claim().take().unwrap();
        assert_eq!(kept, presented.as_ref());
        why
    }

    const IN_FORCE: [&str; 2] = ["2026-01-01", "2028-01-01"];
    const EXPIRED: [&str; 2] = ["2026-01-01", "2026-12-20"];
    const COMING: [&str; 2] = ["2027-02-01", "2028-01-01"];

    #[test]
    fn a_self_signed_certificate_is_refused_as_one() {
        let refused = |ca: bool, days: [&str; 2]| {
            let key = pki::new_key(KeyType::P256).unwrap();
            let signed = certificate("nas.local", &["10.0.0.5"], ca, days)
                .self_signed(&key)
                .unwrap();
            refused_for(signed.der(), None).unwrap()
        };
        for ca in [true, false] {
            assert_eq!(
                refused(ca, IN_FORCE),
                "no public CA vouches for it: it is self-signed"
            );
            assert_eq!(
                refused(ca, EXPIRED),
                "it is self-signed and expired on 2026-12-20"
            );
            assert_eq!(
                refused(ca, COMING),
                "it is self-signed and not valid before 2027-02-01"
            );
        }
    }

    #[test]
    fn a_refused_certificate_is_described_by_its_issuer_dates_and_hosts() {
        let ca_key = pki::new_key(KeyType::P256).unwrap();
        let ca_params = certificate("Home CA", &[], true, IN_FORCE);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let issued = |hosts: &[&str], is_ca: bool, days: [&str; 2]| {
            let key = pki::new_key(KeyType::P256).unwrap();
            certificate("app", hosts, is_ca, days)
                .signed_by(&key, &issuer)
                .unwrap()
        };
        let good = issued(&["10.0.0.5"], false, IN_FORCE);
        assert_eq!(refused_for(good.der(), Some(ca.der())), None);
        assert_eq!(
            refused_for(good.der(), None).unwrap(),
            "no public CA vouches for it: the app sent no certificate that links its issuer, CN=Home CA, to one"
        );
        for (hosts, is_ca, days, why) in [
            (
                &["nas.example.com", "10.0.0.6"][..],
                false,
                IN_FORCE,
                "it is for nas.example.com, 10.0.0.6, not 10.0.0.5",
            ),
            (
                &[][..],
                false,
                IN_FORCE,
                "it names no host, and so not 10.0.0.5",
            ),
            (
                &["10.0.0.5"][..],
                false,
                EXPIRED,
                "it expired on 2026-12-20",
            ),
            (
                &["10.0.0.5"][..],
                false,
                COMING,
                "it is not valid before 2027-02-01",
            ),
            (
                &["10.0.0.5"][..],
                true,
                IN_FORCE,
                "it is a CA's own certificate, not a server's",
            ),
        ] {
            let presented = issued(hosts, is_ca, days);
            assert_eq!(refused_for(presented.der(), Some(ca.der())).unwrap(), why);
        }
    }

    fn tcp(port: u16) -> Service {
        Service::Entries(vec![Entry::Tcp(Ports {
            first: port,
            last: port,
        })])
    }

    fn reaching<'a>(user: &'a str, groups: &'a [String], to: &str, port: u16) -> Reach<'a> {
        const POOLS: &[Network] = &[];
        static NAMES: Table = Table::new();
        Reach {
            user,
            groups,
            host: &Host::Address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            address: to.parse().unwrap(),
            names: &NAMES,
            now: 0,
            port,
            today: "2027-01-18",
            moment: Moment {
                day: Day::Monday,
                minute: 10 * 60,
                offset: 0,
            },
            pools: POOLS,
            own: &[],
        }
    }

    #[test]
    fn a_rule_to_a_domain_judges_an_app_by_its_host_and_by_its_address() {
        let below = Domain::parse("*.example.com").unwrap();
        let policy = |action: Action, from: Address, to: Address| Policy {
            rules: vec![
                rule(1, action, from, to, Service::Any),
                rule(
                    2,
                    match action {
                        Action::Allow => Action::Deny,
                        Action::Deny => Action::Allow,
                    },
                    Address::Clients,
                    Address::Anywhere,
                    Service::Any,
                ),
            ],
            ..Policy::default()
        };
        let mut names = Table::new();
        let given = Given::new("wiki.example.com", 0, 1000);
        names.note(&below, "10.0.0.5".parse().unwrap(), given);
        let by_name = Host::Name("Files.example.com".to_owned());
        let other = Host::Name("files.example.net".to_owned());
        let by_address = Host::Address("10.0.0.5".parse().unwrap());
        let opens = |policy: &Policy, host: &Host, to: &str, now: u64| {
            let at = Reach {
                host,
                names: &names,
                now,
                ..reaching("alex", &[], to, 443)
            };
            reach(policy, &at).is_ok()
        };
        let to_domain = Address::Domain(below.clone());
        for (action, matched) in [(Action::Allow, true), (Action::Deny, false)] {
            let policy = policy(action, Address::Clients, to_domain.clone());
            assert_eq!(opens(&policy, &by_name, "203.0.113.9", 1001), matched);
            assert_eq!(opens(&policy, &by_address, "10.0.0.5", 1001), matched);
            assert_eq!(opens(&policy, &other, "10.0.0.5", 1001), matched);
            assert_eq!(opens(&policy, &other, "10.0.0.6", 1001), !matched);
            let ended = 1000 + SHORTEST_STAY;
            assert_eq!(opens(&policy, &other, "10.0.0.5", ended), !matched);
        }
        // A client can have an address of the domain, so a deny from there
        // counts and an allow does not.
        let from = policy(Action::Deny, to_domain.clone(), Address::Anywhere);
        assert!(!opens(&from, &other, "203.0.113.9", 1001));
        let from = policy(Action::Allow, to_domain, Address::Anywhere);
        assert!(!opens(&from, &other, "203.0.113.9", 1001));
    }

    #[test]
    fn the_first_rule_that_surely_matches_allows_and_the_list_ends_in_a_deny() {
        let staff = ["staff".to_owned()];
        let policy = Policy {
            rules: vec![rule(
                1,
                Action::Allow,
                Address::Group("staff".to_owned()),
                network("10.0.0.0/24"),
                tcp(443),
            )],
            ..Policy::default()
        };
        assert_eq!(
            reach(&policy, &reaching("alex", &staff, "10.0.0.5", 443)),
            Ok(())
        );
        assert_eq!(
            reach(&policy, &reaching("alex", &staff, "10.0.0.5", 80)),
            Err(Refusal::NoRule)
        );
        assert!(reach(&policy, &reaching("alex", &[], "10.0.0.5", 443)).is_err());
        assert!(reach(&policy, &reaching("alex", &staff, "10.0.1.5", 443)).is_err());
        let by_name = Policy {
            rules: vec![rule(
                1,
                Action::Allow,
                Address::User("alex".to_owned()),
                Address::Anywhere,
                Service::Named("web".to_owned()),
            )],
            services: vec![ServiceObject {
                name: "web".to_owned(),
                entries: vec![Entry::Tcp(Ports {
                    first: 8000,
                    last: 8080,
                })],
                note: String::new(),
            }],
            ..Policy::default()
        };
        assert_eq!(
            reach(&by_name, &reaching("alex", &[], "192.0.2.7", 8080)),
            Ok(())
        );
        assert!(reach(&by_name, &reaching("alex", &[], "192.0.2.7", 8081)).is_err());
    }

    #[test]
    fn a_rule_that_might_match_denies_but_never_allows() {
        let from_pool = Policy {
            rules: vec![
                rule(
                    1,
                    Action::Deny,
                    network("192.168.255.0/24"),
                    Address::Anywhere,
                    Service::Any,
                ),
                rule(
                    2,
                    Action::Allow,
                    Address::Clients,
                    Address::Anywhere,
                    Service::Any,
                ),
            ],
            ..Policy::default()
        };
        let refused = reach(&from_pool, &reaching("alex", &[], "10.0.0.5", 443)).unwrap_err();
        assert!(matches!(refused, Refusal::Rule { id: 1, .. }), "{refused}");
        assert_eq!(refused.label(), "Denied by rule 1");
        let only_from_a_network = Policy {
            rules: vec![rule(
                1,
                Action::Allow,
                network("192.168.255.0/24"),
                Address::Anywhere,
                Service::Any,
            )],
            ..Policy::default()
        };
        assert!(
            reach(
                &only_from_a_network,
                &reaching("alex", &[], "10.0.0.5", 443)
            )
            .is_err()
        );
        let mut disabled = from_pool.clone();
        disabled.rules[0].enabled = false;
        assert_eq!(
            reach(&disabled, &reaching("alex", &[], "10.0.0.5", 443)),
            Ok(())
        );
    }

    #[test]
    fn client_isolation_refuses_only_addresses_in_the_pools() {
        let policy = Policy {
            rules: vec![
                rule(
                    1,
                    Action::Deny,
                    Address::Clients,
                    Address::Clients,
                    Service::Any,
                ),
                rule(
                    2,
                    Action::Allow,
                    Address::Clients,
                    Address::Anywhere,
                    Service::Any,
                ),
            ],
            ..Policy::default()
        };
        let pools = [Network::parse("192.168.255.0/24").unwrap()];
        let mut lan = reaching("alex", &[], "10.0.0.5", 443);
        lan.pools = &pools;
        assert_eq!(reach(&policy, &lan), Ok(()));
        let mut client = reaching("alex", &[], "192.168.255.7", 443);
        client.pools = &pools;
        assert!(matches!(
            reach(&policy, &client),
            Err(Refusal::Rule { id: 1, .. })
        ));
    }

    #[test]
    fn a_scheduled_rule_applies_only_in_its_hours() {
        let mut office_hours = rule(
            1,
            Action::Allow,
            Address::Clients,
            Address::Anywhere,
            Service::Any,
        );
        office_hours.schedule = Some(Schedule {
            days: [Day::Monday].into_iter().collect(),
            start: Minute::parse("09:00").unwrap(),
            end: Minute::parse("17:00").unwrap(),
        });
        let policy = Policy {
            rules: vec![office_hours],
            ..Policy::default()
        };
        for (day, minute, offset, open) in [
            (Day::Monday, 10 * 60, 0, true),
            (Day::Monday, 18 * 60, 0, false),
            (Day::Monday, 15 * 60, -5 * 60, true),
            (Day::Monday, 23 * 60, -5 * 60, false),
            (Day::Tuesday, 10 * 60, 0, false),
        ] {
            let mut at = reaching("alex", &[], "10.0.0.5", 443);
            at.moment = Moment {
                day,
                minute,
                offset,
            };
            assert_eq!(
                reach(&policy, &at).is_ok(),
                open,
                "{day:?} {minute} {offset}"
            );
        }
    }

    #[test]
    fn a_rule_applies_through_its_last_day() {
        let until = |id: u64, action: Action| Rule {
            last_day: Some("2027-01-18".to_owned()),
            ..rule(
                id,
                action,
                Address::Clients,
                Address::Anywhere,
                Service::Any,
            )
        };
        let allowed = |rules: Vec<Rule>, today: &str| {
            let policy = Policy {
                rules,
                ..Policy::default()
            };
            let mut at = reaching("alex", &[], "10.0.0.5", 443);
            at.today = today;
            reach(&policy, &at)
        };
        let allow = until(1, Action::Allow);
        assert_eq!(allowed(vec![allow.clone()], "2027-01-18"), Ok(()));
        assert_eq!(
            allowed(vec![allow.clone()], "2027-01-19"),
            Err(Refusal::NoRule)
        );
        let always = Rule {
            last_day: None,
            ..allow
        };
        let rules = vec![until(2, Action::Deny), always];
        assert!(matches!(
            allowed(rules.clone(), "2027-01-18"),
            Err(Refusal::Rule { id: 2, .. })
        ));
        assert_eq!(allowed(rules, "2027-01-19"), Ok(()));
    }

    #[test]
    fn the_server_itself_and_the_metadata_addresses_are_never_allowed() {
        let policy = Policy {
            rules: vec![rule(
                1,
                Action::Allow,
                Address::Anywhere,
                Address::Anywhere,
                Service::Any,
            )],
            ..Policy::default()
        };
        for address in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            let refused = reach(&policy, &reaching("alex", &[], address, 80)).unwrap_err();
            assert!(
                matches!(refused, Refusal::OwnAddress(_)),
                "{address}: {refused}"
            );
        }
        for address in ["169.254.169.254", "fd00:ec2::254", "::ffff:169.254.169.254"] {
            let refused = reach(&policy, &reaching("alex", &[], address, 80)).unwrap_err();
            assert!(
                matches!(refused, Refusal::Metadata(_)),
                "{address}: {refused}"
            );
        }
        let own: [IpAddr; 1] = ["192.0.2.1".parse().unwrap()];
        let mut itself = reaching("alex", &[], "192.0.2.1", 443);
        itself.own = &own;
        assert!(matches!(
            reach(&policy, &itself),
            Err(Refusal::OwnAddress(_))
        ));
        assert_eq!(
            reach(&policy, &reaching("alex", &[], "192.0.2.2", 443)),
            Ok(())
        );
    }

    fn app(target: &str) -> WebApp {
        WebApp {
            title: "Team wiki".to_owned(),
            target: Target::parse(target).unwrap(),
            host: None,
            pin: None,
            users: vec!["alex".to_owned()],
            groups: vec!["staff".to_owned()],
            look: Look::default(),
            checks: Checks::default(),
        }
    }

    /// The date the tests open apps on.
    const TODAY: &str = "2027-01-15";

    #[test]
    fn an_address_is_read_with_its_scheme_host_port_and_base() {
        let target = Target::parse(" https://NAS.lan:5001 ").unwrap();
        assert_eq!(target.scheme, Scheme::Https);
        assert_eq!(target.host, Host::Name("nas.lan".to_owned()));
        assert_eq!(target.port, 5001);
        assert_eq!(target.base, "/");
        assert_eq!(target.to_string(), "https://nas.lan:5001/");
        let target = Target::parse("http://10.0.0.5:8080/wiki").unwrap();
        assert_eq!(target.address(), Some("10.0.0.5".parse().unwrap()));
        assert_eq!(target.base, "/wiki/");
        assert_eq!(target.to_string(), "http://10.0.0.5:8080/wiki/");
        let target = Target::parse("HTTP://[fd00::5]/app/").unwrap();
        assert_eq!(
            target.address(),
            Some(IpAddr::V6("fd00::5".parse::<Ipv6Addr>().unwrap()))
        );
        assert_eq!(target.port, 80);
        assert_eq!(target.to_string(), "http://[fd00::5]/app/");
        assert_eq!(
            Target::parse("https://[fd00::5]:8443").unwrap().to_string(),
            "https://[fd00::5]:8443/"
        );
        assert_eq!(
            Target::parse("https://printer:443/").unwrap().to_string(),
            "https://printer/"
        );
    }

    #[test]
    fn an_address_that_is_not_an_app_s_start_is_refused() {
        for (text, problem) in [
            ("ftp://nas.lan/", "does not start with http:// or https://"),
            ("nas.lan", "does not start with http:// or https://"),
            ("http://alex@nas.lan/", "user name and password"),
            ("http://nas.lan/?page=1", "query or fragment"),
            ("http://nas.lan/#top", "query or fragment"),
            ("http://fd00::5/", "in brackets"),
            ("http://[fd00::5/", "never closes"),
            ("http://[fd00::5]x/", "is not a host and port"),
            ("http://nas.lan:0/", "is not a port"),
            ("http://nas.lan:70000/", "is not a port"),
            ("http://nas.lan:/", "is not a port"),
            ("http://nas lan/", "no spaces"),
            ("http://nas.lan/a/../b", "has a . or .. part"),
            ("http://nas.lan/a b", "no spaces"),
            ("http://nas.lan/<x>", "percent escape"),
            ("http://-nas.lan/", "the address's host"),
        ] {
            let error = Target::parse(text).unwrap_err();
            assert!(error.contains(problem), "{text}: {error}");
        }
        assert!(Target::parse(&format!("http://nas.lan/{}", "a".repeat(MAX_TARGET_LEN))).is_err());
    }

    #[test]
    fn names_are_the_app_s_path() {
        for name in ["nas", "wiki-2", "a", &"x".repeat(MAX_NAME_LEN)] {
            assert_eq!(check_name(name), Ok(()), "{name}");
        }
        for name in [
            "",
            "-nas",
            "nas-",
            "NAS",
            "a/b",
            "a.b",
            "a b",
            &"x".repeat(MAX_NAME_LEN + 1),
        ] {
            assert!(check_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn an_app_s_title_pin_users_and_groups_are_checked() {
        assert_eq!(app("https://nas.lan/").check(), Ok(()));
        let mut untitled = app("https://nas.lan/");
        untitled.title = " ".to_owned();
        assert!(untitled.check().is_err());
        let mut long = app("https://nas.lan/");
        long.title = "t".repeat(MAX_TITLE_LEN + 1);
        assert!(long.check().is_err());
        let mut broken = app("https://nas.lan/");
        broken.title = "two\nlines".to_owned();
        assert!(broken.check().is_err());
        let mut pinned = app("https://nas.lan/");
        pinned.pin = Some("ab".repeat(32));
        assert_eq!(pinned.check(), Ok(()));
        pinned.pin = Some("AB".repeat(32));
        assert!(pinned.check().is_err());
        let mut plain = app("http://nas.lan/");
        plain.pin = Some("ab".repeat(32));
        assert!(
            plain
                .check()
                .unwrap_err()
                .contains("only an https:// address")
        );
        let mut odd_user = app("https://nas.lan/");
        odd_user.users = vec!["-x".to_owned()];
        assert!(odd_user.check().is_err());
        let mut odd_group = app("https://nas.lan/");
        odd_group.groups = vec!["a b".to_owned()];
        assert!(odd_group.check().is_err());
    }

    #[test]
    fn an_app_opens_for_its_users_and_its_groups_alone() {
        let wiki = app("https://wiki.lan/");
        assert!(wiki.opens_for("alex", &[], TODAY));
        assert!(wiki.opens_for("sam", &["staff".to_owned()], TODAY));
        assert!(!wiki.opens_for("sam", &["guests".to_owned()], TODAY));
        assert!(!wiki.opens_for("alexander", &[], TODAY));
    }

    #[test]
    fn a_user_or_group_opens_an_app_through_its_last_day() {
        let staff = ["staff".to_owned()];
        let mut wiki = app("https://wiki.lan/");
        wiki.checks
            .user_last_days
            .insert("alex".to_owned(), "2027-01-14".to_owned());
        wiki.checks
            .group_last_days
            .insert("staff".to_owned(), TODAY.to_owned());
        assert!(wiki.opens_for("alex", &[], "2027-01-14"));
        assert!(!wiki.opens_for("alex", &[], TODAY));
        assert!(wiki.opens_for("alex", &staff, TODAY));
        assert!(wiki.opens_for("sam", &staff, TODAY));
        assert!(!wiki.opens_for("sam", &staff, "2027-01-16"));
    }

    #[test]
    fn the_apps_are_kept_listed_by_user_and_forget_a_removed_user() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut apps = WebApps::open(&path).unwrap();
        assert!(apps.all().is_empty());
        assert!(apps.put("wiki", app("https://wiki.lan/")).unwrap());
        let mut nas = app("http://10.0.0.5:5000/");
        nas.users = vec!["sam".to_owned()];
        nas.groups = Vec::new();
        nas.checks
            .user_last_days
            .insert("sam".to_owned(), "2027-01-31".to_owned());
        assert!(apps.put("nas", nas.clone()).unwrap());
        nas.users = vec!["kim".to_owned()];
        let refused = apps.put("nas", nas).unwrap_err();
        assert!(refused.contains("the user sam has a last day"), "{refused}");
        assert!(!apps.put("wiki", app("https://wiki.lan/docs")).unwrap());
        assert!(apps.put("Bad", app("https://wiki.lan/")).is_err());
        let reopened = WebApps::open(&path).unwrap();
        assert_eq!(reopened.all(), apps.all());
        assert_eq!(reopened.get("wiki").unwrap().target.base, "/docs/");
        let staff = ["staff".to_owned()];
        let sams: Vec<&str> = reopened
            .for_user("sam", &staff, TODAY)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(sams, ["nas", "wiki"]);
        let later: Vec<&str> = reopened
            .for_user("sam", &staff, "2027-02-01")
            .map(|(name, _)| name)
            .collect();
        assert_eq!(later, ["wiki"]);
        let alexs: Vec<&str> = reopened
            .for_user("alex", &[], TODAY)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(alexs, ["wiki"]);
        assert!(apps.forget_user("sam").unwrap());
        assert!(!apps.forget_user("sam").unwrap());
        let reopened = WebApps::open(&path).unwrap();
        assert!(reopened.get("nas").unwrap().checks.is_none());
        let sams: Vec<&str> = reopened
            .for_user("sam", &staff, TODAY)
            .map(|(name, _)| name)
            .collect();
        assert_eq!(sams, ["wiki"]);
        assert!(reopened.for_user("sam", &[], TODAY).next().is_none());
        assert!(apps.remove("nas").unwrap());
        assert!(!apps.remove("nas").unwrap());
        assert_eq!(WebApps::open(&path).unwrap().all().len(), 1);
    }

    #[test]
    fn a_hand_edited_file_with_a_bad_app_is_refused_by_name() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        fs::write(
            &path,
            r#"{"nas": {"title": "NAS", "target": "http://nas.lan/", "pin": "00"}}"#,
        )
        .unwrap();
        let error = WebApps::open(&path).unwrap_err();
        assert!(error.contains("the web app 'nas'"), "{error}");
        fs::write(
            &path,
            r#"{"nas": {"title": "NAS", "target": "gopher://nas.lan/"}}"#,
        )
        .unwrap();
        assert!(WebApps::open(&path).is_err());
    }
}
