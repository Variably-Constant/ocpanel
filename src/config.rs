//! The settings the panel reads from its environment.
//!
//! Every value is validated; an invalid one stops the command with a message
//! that names the variable. An empty variable counts as unset, as it does in
//! the entrypoint.

use std::ffi::OsString;
use std::fmt;
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::blocklist::AutoBlock;
use crate::firewall::Backend;
use crate::net::{self, Network};
use crate::policy::ClientToClient;
#[cfg(any(unix, test))]
use crate::service::Policy;
use crate::vpnusers;

/// The port the panel listens on when PANEL_PORT is unset.
pub const DEFAULT_PORT: u16 = 8443;

/// The port the user portal listens on when PANEL_PORTAL_PORT is unset.
pub const DEFAULT_PORTAL_PORT: u16 = 8444;

/// The port the web apps are served on when PANEL_APPS_PORT is unset: past
/// failover's 8445 and 8446, and the 8447 the Settings page suggests for the
/// metrics.
pub const DEFAULT_APPS_PORT: u16 = 8448;

/// The longest DNS name in characters, without a trailing dot.
pub const MAX_NAME_LEN: usize = 253;

/// The longest DNS label in characters.
const MAX_LABEL_LEN: usize = 63;

/// The longest Linux user name the image creates, in characters.
const MAX_USER_LEN: usize = 32;

/// The OWASP minimum Argon2id memory cost, in KiB, with two passes.
pub const MIN_ARGON2_MEMORY_KIB: u32 = 19_456;

/// The OWASP minimum Argon2id passes, with 19 MiB of memory.
pub const MIN_ARGON2_PASSES: u32 = 2;

/// The host name or address browsers open the panel at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// A DNS name in lower case, without a trailing dot.
    Name(String),
    /// An IPv4 or IPv6 address.
    Address(IpAddr),
}

impl Host {
    /// Parses an IP address or a host name. As in browsers, a value that
    /// contains a colon is an IPv6 address and a value whose last
    /// dot-separated part is all digits is an IPv4 address; either must parse
    /// strictly. Anything else must be a host name of letters, digits and
    /// hyphens in dot-separated labels, and is folded to lower case.
    pub fn parse(value: &str) -> Result<Host, String> {
        if value.contains(':') {
            return value
                .parse::<Ipv6Addr>()
                .map(|address| Host::Address(IpAddr::V6(address)))
                .map_err(|error| format!("'{value}' is not an IPv6 address: {error}"));
        }
        let last_label = match value.rsplit_once('.') {
            Some((_, last)) => last,
            None => value,
        };
        if !last_label.is_empty() && last_label.bytes().all(|byte| byte.is_ascii_digit()) {
            return value
                .parse::<Ipv4Addr>()
                .map(|address| Host::Address(IpAddr::V4(address)))
                .map_err(|error| format!("'{value}' is not an IPv4 address: {error}"));
        }
        let name = value.to_ascii_lowercase();
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return Err(format!(
                "'{value}' is not a host name: it must be 1 to {MAX_NAME_LEN} characters long"
            ));
        }
        for label in name.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return Err(format!(
                    "'{value}' is not a host name: each dot-separated part must be 1 to \
                     {MAX_LABEL_LEN} characters long"
                ));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(format!(
                    "'{value}' is not a host name: a part cannot start or end with a hyphen"
                ));
            }
            if !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                return Err(format!(
                    "'{value}' is not a host name: only letters, digits, hyphens and dots are \
                     allowed"
                ));
            }
        }
        Ok(Host::Name(name))
    }

    /// Parses a host name someone types, in lower case. For the address of a
    /// page, the error says what to leave out of it.
    pub fn typed_name(text: &str) -> Result<String, String> {
        match Host::parse(text) {
            Ok(Host::Name(name)) => Ok(name),
            Ok(Host::Address(address)) => Err(format!("{address} is an address, not a host name")),
            Err(error) => Err(
                match (text.contains(['/', '?', '#', '@']), text.contains(':')) {
                    (true, _) => format!(
                        "'{text}' is not a host name: leave https:// and any path out, as in \
                         wiki.example.com"
                    ),
                    (false, true) => format!("'{text}' is not a host name: leave the port out"),
                    (false, false) => error,
                },
            ),
        }
    }

    /// The host as it appears in the authority of an https URL.
    pub fn authority(&self) -> String {
        match self {
            Host::Name(name) => name.clone(),
            Host::Address(IpAddr::V4(address)) => address.to_string(),
            Host::Address(IpAddr::V6(address)) => format!("[{address}]"),
        }
    }
}

/// Parses an https origin: `https://`, a host as [`Host::parse`] takes it
/// (an IPv6 address in brackets), an optional port, and nothing after it but
/// an optional slash. Returns the origin without the slash or a port of 443,
/// and its host.
pub fn parse_origin(value: &str) -> Result<(String, Host), String> {
    let malformed = || {
        format!(
            "'{value}' is not an https address of a host: write https:// and a host, with an \
             optional port and nothing after it"
        )
    };
    let Some(rest) = value.strip_prefix("https://") else {
        return Err(malformed());
    };
    let authority = match rest.strip_suffix('/') {
        Some(trimmed) => trimmed,
        None => rest,
    };
    if authority.is_empty() || authority.contains(['/', '?', '#', '@', '\\']) {
        return Err(malformed());
    }
    let (host_text, port_text) = match authority.strip_prefix('[') {
        Some(bracketed) => match bracketed.split_once(']') {
            Some((address, "")) => (address, None),
            Some((address, after)) => match after.strip_prefix(':') {
                Some(port) => (address, Some(port)),
                None => return Err(malformed()),
            },
            None => return Err(malformed()),
        },
        None => match authority.split_once(':') {
            Some((_, port)) if port.contains(':') => {
                return Err(format!(
                    "'{value}' names an IPv6 address without brackets: write https://[address]"
                ));
            }
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let host = Host::parse(host_text)?;
    if authority.starts_with('[') != matches!(host, Host::Address(IpAddr::V6(_))) {
        return Err(malformed());
    }
    let port = match port_text {
        None => None,
        Some(text) => match text.parse::<u16>() {
            Ok(0) => return Err(format!("'{value}' names port 0")),
            Ok(443) => None,
            Ok(port) => Some(port),
            Err(error) => return Err(format!("'{value}' names no valid port: {error}")),
        },
    };
    let origin = match port {
        Some(port) => format!("https://{}:{port}", host.authority()),
        None => format!("https://{}", host.authority()),
    };
    Ok((origin, host))
}

/// Where browsers open the panel or the user portal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Site<'a> {
    /// Its own host and port.
    pub host: &'a Host,
    pub port: u16,
    /// Its address behind a proxy, as [`parse_origin`] returns it.
    pub public_url: Option<&'a str>,
}

/// A variable that is invalid, or required and missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// The environment variable at fault.
    pub variable: &'static str,
    /// What is wrong with it.
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.variable, self.message)
    }
}

impl std::error::Error for ConfigError {}

/// The panel's validated settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// PANEL_HOSTNAME, else SRV_CN: the name or address browsers use.
    pub host: Host,
    /// PANEL_PORT: the HTTPS port inside the container.
    pub port: u16,
    /// PANEL_PUBLIC_URL: the panel's address behind a proxy, which its links
    /// and the address identity providers send admins back to use in place
    /// of the host and port. The panel replies at its host too, and passkeys
    /// belong to it.
    pub public_url: Option<String>,
    /// $CONFIG_DIR/panel: admins, the settings layer, the audit log and the
    /// panel's certificate.
    pub data_dir: PathBuf,
    /// PANEL_RUNTIME_DIR: where helper.sock is created.
    pub runtime_dir: PathBuf,
    /// PASSWD_FILE, else $CONFIG_DIR/ocpasswd, as the entrypoint sets it:
    /// the VPN users' password file.
    pub passwd_file: PathBuf,
    /// OTP_FILE, else $CONFIG_DIR/users.oath, as the entrypoint sets it: the
    /// VPN users' one-time password file.
    pub otp_file: PathBuf,
    /// OCSERV_CONFIG, else $RUNTIME_DIR/ocserv.conf, as the entrypoint sets
    /// it: the configuration the VPN server runs with.
    pub ocserv_config: PathBuf,
    /// VPN_ADDRESS, else SRV_CN or PANEL_HOSTNAME with LISTEN_PORT: the
    /// address VPN clients connect to, which a published port or a load
    /// balancer can make differ from the server's own.
    pub vpn_address: VpnAddress,
    /// PANEL_USER: the account the web process runs as.
    pub service_user: String,
    /// PANEL_ADMIN_USER: the name of the first admin.
    pub admin_user: String,
    /// PANEL_ADMIN_PASSWORD_FILE: the first admin's password, such as a
    /// Docker secret.
    pub admin_password_file: Option<PathBuf>,
    /// PANEL_LAN_NETWORKS: where a password alone signs in.
    pub lan_networks: Vec<Network>,
    /// PANEL_ALLOWED_NETWORKS: more networks that may connect to the panel,
    /// beyond loopback, the Docker host and the VPN pools.
    pub allowed_networks: Vec<Network>,
    /// PANEL_ACCESS_TEAM_DOMAIN, PANEL_ACCESS_AUD, PANEL_PORTAL_ACCESS_AUD and
    /// PANEL_ACCESS_CONNECTORS: the Cloudflare Access team and applications
    /// in front of the panel and the portal, when set.
    pub access: Option<AccessSettings>,
    /// PANEL_ALLOW_VPN: whether connected VPN clients may open the panel.
    pub allow_vpn: bool,
    /// PANEL_REQUIRE_CLIENT_CERT: whether a browser must present a client
    /// certificate from the image's CA.
    pub require_client_cert: bool,
    /// PANEL_CERT and PANEL_KEY: the operator's own certificate and key, used
    /// instead of the panel's certificate from the image's CA.
    pub own_certificate: Option<(PathBuf, PathBuf)>,
    /// PANEL_HISTORY_HOURS: how much dashboard history is kept in memory.
    pub history_hours: u64,
    /// PANEL_SAMPLE_SECONDS: how often the dashboard samples ocserv.
    pub sample_seconds: u64,
    /// PANEL_SESSION_IDLE_MINUTES.
    pub session_idle_minutes: u64,
    /// PANEL_SESSION_MAX_HOURS.
    pub session_max_hours: u64,
    /// PANEL_REAUTH_MINUTES: how old a sign-in may be for sensitive actions.
    pub reauth_minutes: u64,
    /// PANEL_SECOND_FACTOR_MINUTES: how long a sign-in waits for its second
    /// factor.
    pub second_factor_minutes: u64,
    /// PANEL_LOGIN_MAX_FAILURES.
    pub max_failures: u32,
    /// PANEL_LOCKOUT_MINUTES.
    pub lockout_minutes: u64,
    /// PANEL_MIN_PASSWORD_LENGTH: the shortest admin password.
    pub min_password_length: usize,
    /// PANEL_ARGON2_MEMORY_KIB.
    pub argon2_memory_kib: u32,
    /// PANEL_ARGON2_PASSES.
    pub argon2_passes: u32,
    /// PANEL_VPN_PASSWORD_ROUNDS: the SHA-512-crypt rounds of each VPN
    /// password hash the panel writes.
    pub vpn_password_rounds: u32,
    /// The VPN user portal, when PANEL_PORTAL_ENABLED=true.
    pub portal: Option<PortalSettings>,
    /// PANEL_BLOCK_AFTER_BANS, PANEL_BLOCK_WINDOW_HOURS and PANEL_BLOCK_HOURS:
    /// an address ocserv bans that many times within the window is blocked
    /// at the firewall for that long; 0 bans blocks nothing by itself.
    pub blocking: AutoBlock,
    /// PANEL_FIREWALL, which the entrypoint sets: the firewall it loaded.
    pub firewall: Option<Backend>,
    /// PANEL_HOST, false unless set: whether the panel runs on a plain
    /// Linux host beside the admin's own ocserv, whose ocserv.conf the
    /// Settings page edits in place.
    pub plain_host: bool,
    /// PANEL_OCSERV_SERVICE, else ocserv: the systemd unit or OpenRC service
    /// ocserv runs as on a plain host, which an owner's restart restarts and
    /// whose journal the helper follows.
    pub ocserv_service: String,
    /// PANEL_OCSERV_LOG: the syslog file a plain host's ocserv logs to, which
    /// the helper follows in place of the journal or /var/log/messages.
    pub ocserv_log: Option<PathBuf>,
    /// $CONFIG_DIR/certs: the client CA that signs VPN users' certificates,
    /// its revocation list and the revoked certificates.
    pub certs_dir: PathBuf,
    /// PANEL_CLIENT_CERT_DAYS: how long a VPN user's certificate is valid.
    pub client_cert_days: u64,
    /// CERT_KEY_TYPE: the kind of key the panel makes for its client CA and
    /// for a VPN user's key file.
    pub key_type: KeyType,
    /// CLIENT_CA_CERT and CLIENT_CA_KEY: the admin's own CA and key, which
    /// sign VPN users' certificates and their revocation list in place of
    /// the client CA in certs_dir.
    pub client_ca: Option<(PathBuf, PathBuf)>,
    /// CA_ORG: the organization the client CA the panel makes names, none
    /// unless set.
    pub ca_org: Option<String>,
    /// CA_DAYS, else 3650: the expiration_days of the client CA the panel
    /// makes.
    pub ca_days: u64,
    /// SRV_DAYS, else 397: how long the certificates the image's CA issues
    /// for the web apps' host names are valid, as the server's.
    pub server_days: u64,
    /// PANEL_SOURCE_CHECK, which firewall.sh sets: whether the firewall
    /// drops each packet from a tunnel whose source is not routed back
    /// through that tunnel, without which the site-to-site rules open
    /// nothing.
    pub source_check: bool,
    /// $RUNTIME_DIR/site-firewall.lock: the lock that keeps the helper's
    /// site syncs and those of ocserv's session scripts from interleaving.
    pub site_lock: PathBuf,
    /// This server's part in a cluster, when FAILOVER_ENABLED=true.
    pub failover: Option<FailoverSettings>,
    /// The plain metrics port, when METRICS_PORT names one.
    pub metrics: Option<MetricsSettings>,
}

/// The plain metrics port's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsSettings {
    /// METRICS_PORT: the port inside the container.
    pub port: u16,
    /// METRICS_NETWORKS: the networks that may connect to it; never empty.
    pub networks: Vec<Network>,
}

/// METRICS_PORT and METRICS_NETWORKS; none while METRICS_PORT is unset. The
/// port may be none of the container's other ports, and it admits only the
/// networks listed, so it needs at least one and takes none that contains every
/// address.
pub fn metrics_settings<F>(
    get: &F,
    panel_port: u16,
    portal: Option<PortalPorts>,
    failover: Option<&FailoverSettings>,
) -> Result<Option<MetricsSettings>, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let networks = match text(get, "METRICS_NETWORKS")? {
        Some(value) => net::parse_list(&value).map_err(|message| ConfigError {
            variable: "METRICS_NETWORKS",
            message,
        })?,
        None => Vec::new(),
    };
    if text(get, "METRICS_PORT")?.is_none() {
        if networks.is_empty() {
            return Ok(None);
        }
        return Err(ConfigError {
            variable: "METRICS_NETWORKS",
            message: "is set without METRICS_PORT".to_owned(),
        });
    }
    let port = number(get, "METRICS_PORT", 1, 1, u16::MAX)?;
    let taken = other_ports(get, panel_port, portal, failover)?;
    if let Some((_, whose)) = taken.iter().find(|(used, _)| *used == port) {
        return Err(ConfigError {
            variable: "METRICS_PORT",
            message: format!("{port} is already {whose} port; choose another"),
        });
    }
    if networks.is_empty() {
        return Err(ConfigError {
            variable: "METRICS_NETWORKS",
            message: "lists no network; the plain metrics port admits only the networks it lists"
                .to_owned(),
        });
    }
    if let Some(everyone) = networks.iter().find(|network| network.is_every_address()) {
        return Err(ConfigError {
            variable: "METRICS_NETWORKS",
            message: format!(
                "admits every address through {everyone}; the plain metrics port has neither \
                 TLS nor a token, so list only the networks of the hosts that scrape it"
            ),
        });
    }
    Ok(Some(MetricsSettings { port, networks }))
}

/// The container's ports that METRICS_PORT may not take, each with whose it
/// is: the panel's, the VPN's, and the portal's, the web apps' and
/// failover's when on.
pub fn other_ports<F>(
    get: &F,
    panel_port: u16,
    portal: Option<PortalPorts>,
    failover: Option<&FailoverSettings>,
) -> Result<Vec<(u16, &'static str)>, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let mut taken = vec![
        (panel_port, "the panel's"),
        (number(get, "LISTEN_PORT", 4443, 1, u16::MAX)?, "the VPN's"),
    ];
    if let Some(portal) = portal {
        taken.push((portal.portal, "the user portal's"));
        taken.push((portal.apps, "the web apps'"));
    }
    if let Some(failover) = failover {
        taken.push((failover.port, "failover's"));
        taken.push((failover.status_port, "failover's status"));
    }
    Ok(taken)
}

/// What `ocpanel site-sync` reads, which the entrypoint sets whether the
/// panel is on or off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteSync {
    /// $CONFIG_DIR/panel/site-rules.json: the egress choices, and the rules
    /// the policy starts from.
    pub sites_file: PathBuf,
    /// $CONFIG_DIR/panel/firewall-policy.json: the firewall policy.
    pub policy_file: PathBuf,
    /// $CONFIG_DIR/panel/settings.env: the values the panel stored.
    pub stored_settings: PathBuf,
    /// PANEL_CLIENT_TO_CLIENT and PANEL_CLIENT_TO_CLIENT_SET: client
    /// isolation, and whether the environment set it.
    pub client_to_client: ClientToClient,
    /// OCSERV_CONFIG, else $RUNTIME_DIR/ocserv.conf: the configuration
    /// ocserv runs with, which names the pools and the per-user and
    /// per-group directories.
    pub ocserv_config: PathBuf,
    /// PANEL_FIREWALL: the firewall firewall.sh loaded.
    pub firewall: Backend,
    /// PANEL_SOURCE_CHECK, as for the helper.
    pub source_check: bool,
    /// $RUNTIME_DIR/site-firewall.lock, as for the helper.
    pub site_lock: PathBuf,
}

impl SiteSync {
    /// Reads the settings through `get`, as `Settings::from_env` does.
    pub fn from_env<F>(get: F) -> Result<SiteSync, ConfigError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let config_dir = absolute_path(&get, "CONFIG_DIR", "/config")?;
        let runtime_dir = absolute_path(&get, "RUNTIME_DIR", "/run/ocserv")?;
        Ok(SiteSync {
            sites_file: config_dir.join("panel").join("site-rules.json"),
            policy_file: config_dir.join("panel").join("firewall-policy.json"),
            stored_settings: config_dir.join("panel").join("settings.env"),
            client_to_client: ClientToClient {
                on: flag(&get, "PANEL_CLIENT_TO_CLIENT", false)?,
                from_environment: flag(&get, "PANEL_CLIENT_TO_CLIENT_SET", false)?,
            },
            ocserv_config: match text(&get, "OCSERV_CONFIG")? {
                Some(value) => require_absolute("OCSERV_CONFIG", &value)?,
                None => runtime_dir.join("ocserv.conf"),
            },
            firewall: match text(&get, "PANEL_FIREWALL")? {
                Some(value) => Backend::parse(&value).map_err(|message| ConfigError {
                    variable: "PANEL_FIREWALL",
                    message,
                })?,
                None => {
                    return Err(ConfigError {
                        variable: "PANEL_FIREWALL",
                        message: "not set; firewall.sh sets it to the firewall it loaded"
                            .to_owned(),
                    });
                }
            },
            source_check: flag(&get, "PANEL_SOURCE_CHECK", false)?,
            site_lock: runtime_dir.join("site-firewall.lock"),
        })
    }
}

/// A kind of private key the panel makes, as CERT_KEY_TYPE and
/// FAILOVER_KEY_TYPE name it; serialized as that name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyType {
    /// ECDSA on P-256, which no setting makes unless it names it.
    P256,
    /// ECDSA on P-384.
    P384,
    /// ECDSA on P-521.
    P521,
    /// RSA with 3072 bits.
    Rsa3072,
    /// RSA with 4096 bits.
    Rsa4096,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
}

impl KeyType {
    /// The value that names this kind in a setting, such as `p384`.
    pub fn setting(self) -> &'static str {
        match self {
            KeyType::P256 => "p256",
            KeyType::P384 => "p384",
            KeyType::P521 => "p521",
            KeyType::Rsa3072 => "rsa3072",
            KeyType::Rsa4096 => "rsa4096",
            KeyType::MlDsa44 => "mldsa44",
            KeyType::MlDsa65 => "mldsa65",
            KeyType::MlDsa87 => "mldsa87",
        }
    }

    /// The kind's name in a sentence, such as `P-384` or `ML-DSA-65`.
    pub fn label(self) -> &'static str {
        match self {
            KeyType::P256 => "P-256",
            KeyType::P384 => "P-384",
            KeyType::P521 => "P-521",
            KeyType::Rsa3072 => "RSA 3072",
            KeyType::Rsa4096 => "RSA 4096",
            KeyType::MlDsa44 => "ML-DSA-44",
            KeyType::MlDsa65 => "ML-DSA-65",
            KeyType::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Whether this is an ML-DSA kind.
    pub fn is_ml_dsa(self) -> bool {
        matches!(self, KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87)
    }

    /// The classical kind beside this one: this kind itself, or P-384 for an
    /// ML-DSA kind.
    pub fn classical(self) -> KeyType {
        match self.is_ml_dsa() {
            true => KeyType::P384,
            false => self,
        }
    }

    /// The ML-DSA kind beside this one: this kind itself, or ML-DSA-65 for a
    /// classical kind.
    pub fn ml_dsa(self) -> KeyType {
        match self.is_ml_dsa() {
            true => self,
            false => KeyType::MlDsa65,
        }
    }

    /// The kind a setting's value names exactly, such as `p384`.
    pub fn from_setting(value: &str) -> Option<KeyType> {
        CERT_KEY_TYPES
            .into_iter()
            .find(|kind| kind.setting() == value)
    }
}

/// The kinds CERT_KEY_TYPE takes.
pub const CERT_KEY_TYPES: [KeyType; 8] = [
    KeyType::P384,
    KeyType::P521,
    KeyType::Rsa3072,
    KeyType::Rsa4096,
    KeyType::MlDsa44,
    KeyType::MlDsa65,
    KeyType::MlDsa87,
    KeyType::P256,
];

/// The kinds FAILOVER_KEY_TYPE takes: none on P-256.
pub const FAILOVER_KEY_TYPES: [KeyType; 7] = [
    KeyType::MlDsa87,
    KeyType::MlDsa65,
    KeyType::MlDsa44,
    KeyType::P384,
    KeyType::P521,
    KeyType::Rsa3072,
    KeyType::Rsa4096,
];

/// The VPN user portal's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalSettings {
    /// PANEL_PORTAL_PORT: the portal's HTTPS port inside the container.
    pub port: u16,
    /// PANEL_APPS_PORT: the HTTPS port inside the container that serves the
    /// web apps, an origin apart from the portal's.
    pub apps_port: u16,
    /// PANEL_PORTAL_NETWORKS: the networks that may connect to the portal and the
    /// web apps; every address when empty.
    pub networks: Vec<Network>,
    /// PANEL_PORTAL_CERT and PANEL_PORTAL_KEY: a certificate and key the
    /// portal and the web apps use instead of the panel's own.
    pub own_certificate: Option<(PathBuf, PathBuf)>,
    /// PANEL_PORTAL_PUBLIC_URL: the portal's address behind a proxy, for the
    /// links that point at it and the issuer of its OpenID Connect tokens.
    /// The portal replies at its host too, and passkeys belong to it.
    pub public_url: Option<String>,
    /// PANEL_PORTAL_APPS_PUBLIC_URL: the web apps' address behind a proxy,
    /// for the links the portal's Apps tab gives. The apps' port replies at
    /// its host too.
    pub apps_public_url: Option<String>,
    /// PANEL_PORTAL_APPS_CERT and PANEL_PORTAL_APPS_KEY: a certificate and
    /// key for the web apps' own host names, where the portal's certificate
    /// does not cover them.
    pub apps_certificate: Option<(PathBuf, PathBuf)>,
}

impl PortalSettings {
    /// The portal's port and the web apps' port.
    pub fn ports(&self) -> PortalPorts {
        PortalPorts {
            portal: self.port,
            apps: self.apps_port,
        }
    }
}

/// The ports the user portal takes when it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortalPorts {
    /// PANEL_PORTAL_PORT.
    pub portal: u16,
    /// PANEL_APPS_PORT.
    pub apps: u16,
}

/// PANEL_PORTAL_PORT and PANEL_APPS_PORT when PANEL_PORTAL_ENABLED=true,
/// read through `get`: neither may be the panel's `panel_port`, the VPN's
/// or the other.
fn portal_ports<F>(get: &F, panel_port: u16) -> Result<Option<PortalPorts>, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    if !flag(get, "PANEL_PORTAL_ENABLED", false)? {
        return Ok(None);
    }
    let listen_port = number(get, "LISTEN_PORT", 4443, 1, u16::MAX)?;
    let portal = number(get, "PANEL_PORTAL_PORT", DEFAULT_PORTAL_PORT, 1, u16::MAX)?;
    if portal == panel_port || portal == listen_port {
        return Err(ConfigError {
            variable: "PANEL_PORTAL_PORT",
            message: format!("{portal} is already the panel's port or the VPN's; choose another"),
        });
    }
    let apps = number(get, "PANEL_APPS_PORT", DEFAULT_APPS_PORT, 1, u16::MAX)?;
    if apps == panel_port || apps == listen_port || apps == portal {
        return Err(ConfigError {
            variable: "PANEL_APPS_PORT",
            message: format!(
                "{apps} is already the panel's port, the portal's or the VPN's; choose another"
            ),
        });
    }
    Ok(Some(PortalPorts { portal, apps }))
}

/// This server's part in a cluster, when FAILOVER_ENABLED=true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverSettings {
    /// FAILOVER_NAME, else HOSTNAME in lower case: its member name.
    pub name: String,
    /// FAILOVER_ADDRESS: the host the other members connect to; when it is
    /// unset, the primary takes the address its join came from.
    pub host: Option<String>,
    /// FAILOVER_PORT: the failover port inside the container.
    pub port: u16,
    /// FAILOVER_STATUS_PORT: the port on 127.0.0.1 that reports its role.
    pub status_port: u16,
    /// FAILOVER_PRIMARY and FAILOVER_JOIN_TOKEN, set together: the cluster
    /// a server in none joins at its start.
    pub join: Option<JoinSettings>,
    /// FAILOVER_PROMOTE_SECONDS, FAILOVER_FAILBACK_MINUTES and
    /// FAILOVER_TOKEN_MINUTES: how long failover's steps take.
    pub timings: crate::failover::Timings,
    /// FAILOVER_MAX_CONNECTIONS: the most connections the failover port
    /// serves at once; the ones past it are closed without a reply.
    pub max_connections: usize,
    /// FAILOVER_KEY_TYPE: the kind of key this member makes for itself and,
    /// when it founds a cluster, for the cluster's CA.
    pub key_type: KeyType,
}

/// The cluster a new member joins: where its primary's failover port is,
/// as `host:port`, and the token an owner made there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinSettings {
    pub primary: String,
    pub token: String,
}

/// What `ocpanel failover-start` reads, before the entrypoint has read the
/// rest of the settings: where the shared files are, and the failover
/// settings when FAILOVER_ENABLED=true.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartSettings {
    pub config_dir: PathBuf,
    pub passwd_file: PathBuf,
    pub otp_file: PathBuf,
    pub failover: Option<FailoverSettings>,
    /// PANEL_OCSERV_SERVICE: the service ocserv runs as on a plain host.
    pub ocserv_service: String,
}

impl StartSettings {
    /// Reads the settings through `get`, which returns a variable's value or
    /// `None` when it is unset.
    pub fn from_env<F>(get: F) -> Result<StartSettings, ConfigError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let config_dir = absolute_path(&get, "CONFIG_DIR", "/config")?;
        let panel_port = match text(&get, "PANEL_PORT")? {
            Some(value) => parse_port(&value)?,
            None => DEFAULT_PORT,
        };
        let portal = portal_ports(&get, panel_port)?;
        Ok(StartSettings {
            passwd_file: match text(&get, "PASSWD_FILE")? {
                Some(value) => require_absolute("PASSWD_FILE", &value)?,
                None => config_dir.join("ocpasswd"),
            },
            otp_file: match text(&get, "OTP_FILE")? {
                Some(value) => require_absolute("OTP_FILE", &value)?,
                None => config_dir.join("users.oath"),
            },
            failover: failover_settings(&get, panel_port, portal, false)?,
            ocserv_service: unit_name(&get, "PANEL_OCSERV_SERVICE", "ocserv")?,
            config_dir,
        })
    }
}

/// What `ocpanel witness` reads: CONFIG_DIR, and the failover settings as
/// a server reads them, which a witness needs whether FAILOVER_ENABLED is
/// set or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessSettings {
    /// $CONFIG_DIR/panel, where the witness keeps its place in the cluster.
    pub data_dir: PathBuf,
    pub failover: FailoverSettings,
}

impl WitnessSettings {
    /// Reads the settings through `get`, which returns a variable's value or
    /// `None` when it is unset.
    pub fn from_env<F>(get: F) -> Result<WitnessSettings, ConfigError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let config_dir = absolute_path(&get, "CONFIG_DIR", "/config")?;
        let Some(failover) = failover_settings(&get, DEFAULT_PORT, None, true)? else {
            return Err(ConfigError {
                variable: "FAILOVER_ENABLED",
                message: "the witness reads its failover settings whether this is set or not"
                    .to_owned(),
            });
        };
        Ok(WitnessSettings {
            data_dir: config_dir.join("panel"),
            failover,
        })
    }
}

impl Settings {
    /// Reads the settings through `get`, which returns a variable's value or
    /// `None` when it is unset.
    pub fn from_env<F>(get: F) -> Result<Settings, ConfigError>
    where
        F: Fn(&str) -> Option<OsString>,
    {
        let host = match text(&get, "PANEL_HOSTNAME")? {
            Some(value) => parse_host("PANEL_HOSTNAME", &value)?,
            None => match text(&get, "SRV_CN")? {
                Some(value) => parse_host("SRV_CN", &value)?,
                None => {
                    return Err(ConfigError {
                        variable: "PANEL_HOSTNAME",
                        message: "not set, and SRV_CN is not set either".to_owned(),
                    });
                }
            },
        };
        let port = match text(&get, "PANEL_PORT")? {
            Some(value) => parse_port(&value)?,
            None => DEFAULT_PORT,
        };
        let public_url = public_origin(&get, "PANEL_PUBLIC_URL")?;
        let config_dir = absolute_path(&get, "CONFIG_DIR", "/config")?;
        let lan_networks = match text(&get, "PANEL_LAN_NETWORKS")? {
            Some(value) => net::parse_list(&value).map_err(|message| ConfigError {
                variable: "PANEL_LAN_NETWORKS",
                message,
            })?,
            None => Vec::new(),
        };
        let allowed_networks = match text(&get, "PANEL_ALLOWED_NETWORKS")? {
            Some(value) => net::parse_list(&value).map_err(|message| ConfigError {
                variable: "PANEL_ALLOWED_NETWORKS",
                message,
            })?,
            None => Vec::new(),
        };
        let own_certificate = certificate_pair(&get, "PANEL_CERT", "PANEL_KEY")?;
        let portal = match portal_ports(&get, port)? {
            Some(ports) => Some(PortalSettings {
                port: ports.portal,
                apps_port: ports.apps,
                networks: match text(&get, "PANEL_PORTAL_NETWORKS")? {
                    Some(value) => net::parse_list(&value).map_err(|message| ConfigError {
                        variable: "PANEL_PORTAL_NETWORKS",
                        message,
                    })?,
                    None => Vec::new(),
                },
                own_certificate: certificate_pair(&get, "PANEL_PORTAL_CERT", "PANEL_PORTAL_KEY")?,
                public_url: public_origin(&get, "PANEL_PORTAL_PUBLIC_URL")?,
                apps_public_url: public_origin(&get, "PANEL_PORTAL_APPS_PUBLIC_URL")?,
                apps_certificate: certificate_pair(
                    &get,
                    "PANEL_PORTAL_APPS_CERT",
                    "PANEL_PORTAL_APPS_KEY",
                )?,
            }),
            None => None,
        };
        if let Some(portal) = &portal {
            let panel = public_url.as_deref();
            let own = portal.public_url.as_deref();
            apart_from(&[panel], "PANEL_PORTAL_PUBLIC_URL", own)?;
            apart_from(
                &[panel, own],
                "PANEL_PORTAL_APPS_PUBLIC_URL",
                portal.apps_public_url.as_deref(),
            )?;
        }
        let admin_password_file = match text(&get, "PANEL_ADMIN_PASSWORD_FILE")? {
            Some(value) => Some(require_absolute("PANEL_ADMIN_PASSWORD_FILE", &value)?),
            None => None,
        };
        let portal_ports = portal.as_ref().map(PortalSettings::ports);
        let failover = failover_settings(&get, port, portal_ports, false)?;
        let metrics = metrics_settings(&get, port, portal_ports, failover.as_ref())?;
        let access = access_settings(&get, portal.is_some())?;
        Ok(Settings {
            host,
            port,
            public_url,
            data_dir: config_dir.join("panel"),
            runtime_dir: panel_runtime_dir(&get)?,
            passwd_file: match text(&get, "PASSWD_FILE")? {
                Some(value) => require_absolute("PASSWD_FILE", &value)?,
                None => config_dir.join("ocpasswd"),
            },
            otp_file: match text(&get, "OTP_FILE")? {
                Some(value) => require_absolute("OTP_FILE", &value)?,
                None => config_dir.join("users.oath"),
            },
            ocserv_config: match text(&get, "OCSERV_CONFIG")? {
                Some(value) => require_absolute("OCSERV_CONFIG", &value)?,
                None => absolute_path(&get, "RUNTIME_DIR", "/run/ocserv")?.join("ocserv.conf"),
            },
            vpn_address: vpn_address(&get)?,
            service_user: user_name(&get, "PANEL_USER", "ocpanel")?,
            admin_user: match text(&get, "PANEL_ADMIN_USER")? {
                Some(value) => value,
                None => "admin".to_owned(),
            },
            admin_password_file,
            lan_networks,
            allowed_networks,
            access,
            allow_vpn: flag(&get, "PANEL_ALLOW_VPN", true)?,
            require_client_cert: flag(&get, "PANEL_REQUIRE_CLIENT_CERT", false)?,
            own_certificate,
            history_hours: number(&get, "PANEL_HISTORY_HOURS", 24, 1, 168)?,
            sample_seconds: number(&get, "PANEL_SAMPLE_SECONDS", 10, 1, 3600)?,
            session_idle_minutes: number(&get, "PANEL_SESSION_IDLE_MINUTES", 30, 1, 1440)?,
            session_max_hours: number(&get, "PANEL_SESSION_MAX_HOURS", 12, 1, 168)?,
            reauth_minutes: number(&get, "PANEL_REAUTH_MINUTES", 10, 1, 1440)?,
            second_factor_minutes: number(&get, "PANEL_SECOND_FACTOR_MINUTES", 5, 1, 60)?,
            max_failures: number(&get, "PANEL_LOGIN_MAX_FAILURES", 5, 1, 100)?,
            lockout_minutes: number(&get, "PANEL_LOCKOUT_MINUTES", 15, 1, 1440)?,
            min_password_length: number(&get, "PANEL_MIN_PASSWORD_LENGTH", 12, 8, 128)?,
            argon2_memory_kib: number(
                &get,
                "PANEL_ARGON2_MEMORY_KIB",
                MIN_ARGON2_MEMORY_KIB,
                MIN_ARGON2_MEMORY_KIB,
                4_194_304,
            )?,
            argon2_passes: number(
                &get,
                "PANEL_ARGON2_PASSES",
                MIN_ARGON2_PASSES,
                MIN_ARGON2_PASSES,
                64,
            )?,
            vpn_password_rounds: number(
                &get,
                "PANEL_VPN_PASSWORD_ROUNDS",
                vpnusers::DEFAULT_HASH_ROUNDS,
                vpnusers::MIN_HASH_ROUNDS,
                vpnusers::MAX_HASH_ROUNDS,
            )?,
            portal,
            blocking: AutoBlock {
                bans: number(&get, "PANEL_BLOCK_AFTER_BANS", 3, 0, 100)?,
                window: number(&get, "PANEL_BLOCK_WINDOW_HOURS", 24, 1, 720)? * 3600,
                duration: number(&get, "PANEL_BLOCK_HOURS", 24, 1, 8760)? * 3600,
            },
            firewall: match text(&get, "PANEL_FIREWALL")? {
                Some(value) => Some(Backend::parse(&value).map_err(|message| ConfigError {
                    variable: "PANEL_FIREWALL",
                    message,
                })?),
                None => None,
            },
            plain_host: flag(&get, "PANEL_HOST", false)?,
            ocserv_service: unit_name(&get, "PANEL_OCSERV_SERVICE", "ocserv")?,
            ocserv_log: match text(&get, "PANEL_OCSERV_LOG")? {
                Some(value) => Some(require_absolute("PANEL_OCSERV_LOG", &value)?),
                None => None,
            },
            certs_dir: config_dir.join("certs"),
            client_cert_days: number(&get, "PANEL_CLIENT_CERT_DAYS", 365, 1, 3650)?,
            key_type: key_type(&get, "CERT_KEY_TYPE", KeyType::P384, &CERT_KEY_TYPES)?,
            client_ca: certificate_pair(&get, "CLIENT_CA_CERT", "CLIENT_CA_KEY")?,
            ca_org: match text(&get, "CA_ORG")? {
                Some(value) if value.contains(['"', '\\', '\n']) => {
                    return Err(ConfigError {
                        variable: "CA_ORG",
                        message: "must not contain double quotes, backslashes or newlines"
                            .to_owned(),
                    });
                }
                organization => organization,
            },
            ca_days: number(&get, "CA_DAYS", 3650, 0, u64::MAX)?,
            server_days: number(&get, "SRV_DAYS", 397, 0, u64::MAX)?,
            source_check: flag(&get, "PANEL_SOURCE_CHECK", false)?,
            site_lock: absolute_path(&get, "RUNTIME_DIR", "/run/ocserv")?
                .join("site-firewall.lock"),
            failover,
            metrics,
        })
    }

    /// Where browsers open the panel.
    pub fn panel_site(&self) -> Site<'_> {
        Site {
            host: &self.host,
            port: self.port,
            public_url: self.public_url.as_deref(),
        }
    }

    /// Where browsers open the user portal, when it is on.
    pub fn portal_site(&self) -> Option<Site<'_>> {
        self.portal.as_ref().map(|portal| Site {
            host: &self.vpn_address.host,
            port: portal.port,
            public_url: portal.public_url.as_deref(),
        })
    }

    /// The host names that lead to the panel, the portal, the address the web
    /// apps share or the VPN, each once: no web app opens at one of them.
    pub fn own_hosts(&self) -> Result<Vec<String>, String> {
        let mut hosts = vec![self.host.clone(), self.vpn_address.host.clone()];
        let portal = self.portal.as_ref();
        let urls = [
            self.public_url.as_deref(),
            portal.and_then(|portal| portal.public_url.as_deref()),
            portal.and_then(|portal| portal.apps_public_url.as_deref()),
        ];
        for url in urls.into_iter().flatten() {
            hosts.push(parse_origin(url)?.1);
        }
        let mut names = Vec::new();
        for host in hosts {
            if let Host::Name(name) = host
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
        Ok(names)
    }

    /// The sign-in rules the helper applies.
    #[cfg(any(unix, test))]
    pub fn policy(&self) -> Policy {
        Policy {
            lan_networks: self.lan_networks.clone(),
            max_failures: self.max_failures,
            lockout: self.lockout_minutes * 60,
            min_password_length: self.min_password_length,
            reauth: self.reauth_minutes * 60,
        }
    }
}

/// Cloudflare Access in front of the panel, the portal or both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessSettings {
    /// The team's domain as a URL, `https://<team>.cloudflareaccess.com`. It
    /// issues the team's tokens and serves their keys.
    pub team: String,
    /// The AUD tag of the panel's Access application.
    pub panel_aud: Option<String>,
    /// The AUD tag of the portal's Access application.
    pub portal_aud: Option<String>,
    /// The networks of the Cloudflare Tunnel connectors that serve the panel
    /// and the portal. A request from one of them needs a valid token, even
    /// from inside PANEL_LAN_NETWORKS.
    pub connectors: Vec<Network>,
    /// PANEL_ACCESS_PROXIED: whether the panel and the portal sit behind
    /// Cloudflare's proxy, so that their ports admit Cloudflare's published
    /// ranges.
    pub proxied: bool,
}

/// An Access application's AUD tag from `variable`: letters and digits.
fn aud_tag<F>(get: &F, variable: &'static str) -> Result<Option<String>, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    match text(get, variable)? {
        Some(value) if value.chars().all(|c| c.is_ascii_alphanumeric()) => Ok(Some(value)),
        Some(value) => Err(ConfigError {
            variable,
            message: format!("{value:?} is not an AUD tag, which has only letters and digits"),
        }),
        None => Ok(None),
    }
}

/// Reads PANEL_ACCESS_TEAM_DOMAIN, PANEL_ACCESS_AUD, PANEL_PORTAL_ACCESS_AUD,
/// PANEL_ACCESS_CONNECTORS and PANEL_ACCESS_PROXIED. Either none is set, or
/// the team's domain name is set with at least one application's AUD tag.
/// The portal's tag needs `portal` to be true. The connectors' networks are
/// optional, and PANEL_ACCESS_PROXIED is false unless set.
fn access_settings<F>(get: &F, portal: bool) -> Result<Option<AccessSettings>, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let team = text(get, "PANEL_ACCESS_TEAM_DOMAIN")?;
    let panel_aud = aud_tag(get, "PANEL_ACCESS_AUD")?;
    let portal_aud = aud_tag(get, "PANEL_PORTAL_ACCESS_AUD")?;
    let connectors = match text(get, "PANEL_ACCESS_CONNECTORS")? {
        Some(value) => net::parse_list(&value).map_err(|message| ConfigError {
            variable: "PANEL_ACCESS_CONNECTORS",
            message,
        })?,
        None => Vec::new(),
    };
    let proxied = flag(get, "PANEL_ACCESS_PROXIED", false)?;
    if portal_aud.is_some() && !portal {
        return Err(ConfigError {
            variable: "PANEL_PORTAL_ACCESS_AUD",
            message: "set, but the user portal is not enabled".to_owned(),
        });
    }
    let Some(team) = team else {
        if !connectors.is_empty() {
            return Err(ConfigError {
                variable: "PANEL_ACCESS_CONNECTORS",
                message: "set, but PANEL_ACCESS_TEAM_DOMAIN is not".to_owned(),
            });
        }
        if proxied {
            return Err(ConfigError {
                variable: "PANEL_ACCESS_PROXIED",
                message: "true, but PANEL_ACCESS_TEAM_DOMAIN is not set".to_owned(),
            });
        }
        return match (&panel_aud, &portal_aud) {
            (None, None) => Ok(None),
            _ => Err(ConfigError {
                variable: "PANEL_ACCESS_TEAM_DOMAIN",
                message: "not set, while an Access application's AUD tag is".to_owned(),
            }),
        };
    };
    if panel_aud.is_none() && portal_aud.is_none() {
        return Err(ConfigError {
            variable: "PANEL_ACCESS_AUD",
            message: "not set, and neither is PANEL_PORTAL_ACCESS_AUD, while \
                      PANEL_ACCESS_TEAM_DOMAIN is"
                .to_owned(),
        });
    }
    match parse_host("PANEL_ACCESS_TEAM_DOMAIN", &team)? {
        Host::Name(name) => Ok(Some(AccessSettings {
            team: format!("https://{name}"),
            panel_aud,
            portal_aud,
            connectors,
            proxied,
        })),
        Host::Address(_) => Err(ConfigError {
            variable: "PANEL_ACCESS_TEAM_DOMAIN",
            message: format!("{team:?} is an address, not the team's domain name"),
        }),
    }
}

/// Returns a variable's value: `None` when it is unset or empty, an error
/// when it is not valid UTF-8.
pub fn text<F>(get: &F, variable: &'static str) -> Result<Option<String>, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    match get(variable) {
        None => Ok(None),
        Some(raw) => match raw.into_string() {
            Ok(value) if value.is_empty() => Ok(None),
            Ok(value) => Ok(Some(value)),
            Err(raw) => Err(ConfigError {
                variable,
                message: format!("{raw:?} is not valid UTF-8"),
            }),
        },
    }
}

/// A variable's value, trimmed; none when it is unset or empty. A value that
/// is not UTF-8 or contains a control character is refused, naming only the
/// variable and the value's length, since some of these values are secrets.
pub fn secret_text<F>(get: &F, variable: &str) -> Result<Option<String>, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let value = match get(variable) {
        Some(value) => value.into_string().map_err(|value| {
            format!(
                "{variable} is not valid UTF-8 ({} bytes)",
                value.as_encoded_bytes().len()
            )
        })?,
        None => return Ok(None),
    };
    let value = value.trim();
    if value.chars().any(char::is_control) {
        return Err(format!(
            "{variable} must not contain tabs, line breaks or other control characters"
        ));
    }
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

/// The kind of key `variable` names among `allowed`, else `default`.
/// `ecdsa` names P-384 and `rsa` names RSA 3072.
fn key_type<F>(
    get: &F,
    variable: &'static str,
    default: KeyType,
    allowed: &[KeyType],
) -> Result<KeyType, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let Some(value) = text(get, variable)?.map(|value| value.to_ascii_lowercase()) else {
        return Ok(default);
    };
    let named = match value.as_str() {
        "ecdsa" => Some(KeyType::P384),
        "rsa" => Some(KeyType::Rsa3072),
        setting => allowed
            .iter()
            .copied()
            .find(|kind| kind.setting() == setting),
    };
    match named {
        Some(kind) if allowed.contains(&kind) => Ok(kind),
        Some(_) | None => {
            let choices: Vec<&str> = allowed.iter().map(|kind| kind.setting()).collect();
            Err(ConfigError {
                variable,
                message: format!("'{value}' is not one of {}", choices.join(", ")),
            })
        }
    }
}

/// Reads `true` or `false`, the spelling the entrypoint uses.
pub fn flag<F>(get: &F, variable: &'static str, default: bool) -> Result<bool, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    match text(get, variable)?.as_deref() {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(ConfigError {
            variable,
            message: format!("'{other}' is not true or false"),
        }),
    }
}

/// A certificate and key given as a pair of absolute paths in `cert` and
/// `key`; none when neither is set.
fn certificate_pair<F>(
    get: &F,
    cert: &'static str,
    key: &'static str,
) -> Result<Option<(PathBuf, PathBuf)>, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    match (text(get, cert)?, text(get, key)?) {
        (None, None) => Ok(None),
        (Some(cert_path), Some(key_path)) => Ok(Some((
            require_absolute(cert, &cert_path)?,
            require_absolute(key, &key_path)?,
        ))),
        (Some(_set), None) => Err(ConfigError {
            variable: key,
            message: format!("not set, but {cert} is; set both or neither"),
        }),
        (None, Some(_set)) => Err(ConfigError {
            variable: cert,
            message: format!("not set, but {key} is; set both or neither"),
        }),
    }
}

fn parse_host(variable: &'static str, value: &str) -> Result<Host, ConfigError> {
    Host::parse(value).map_err(|message| ConfigError { variable, message })
}

/// The public address setting `variable`, read through `get`: an https
/// origin as [`parse_origin`] gives it, or none when unset.
fn public_origin<F>(get: &F, variable: &'static str) -> Result<Option<String>, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    match text(get, variable)? {
        Some(value) => parse_origin(&value)
            .map(|(origin, _host)| Some(origin))
            .map_err(|message| ConfigError { variable, message }),
        None => Ok(None),
    }
}

/// Refuses `url` as the address `variable` gives when it is one of `taken`:
/// a browser lets the pages of one origin act on each other, so the panel,
/// the portal and the web apps each need an origin of their own.
fn apart_from(
    taken: &[Option<&str>],
    variable: &'static str,
    url: Option<&str>,
) -> Result<(), ConfigError> {
    match url {
        Some(url) if taken.contains(&Some(url)) => Err(ConfigError {
            variable,
            message: format!(
                "{url} is already the panel's address or the portal's; choose another"
            ),
        }),
        Some(_) | None => Ok(()),
    }
}

/// This server's part in a cluster, read through `get`, when
/// FAILOVER_ENABLED=true or `always` is set; its ports may not be the
/// panel's `panel_port`, the `portal` ports or the VPN's.
fn failover_settings<F>(
    get: &F,
    panel_port: u16,
    portal: Option<PortalPorts>,
    always: bool,
) -> Result<Option<FailoverSettings>, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    if !always && !flag(get, "FAILOVER_ENABLED", false)? {
        return Ok(None);
    }
    let name = match text(get, "FAILOVER_NAME")? {
        Some(value) => value,
        None => match text(get, "HOSTNAME")? {
            Some(value) => value.to_ascii_lowercase(),
            None => {
                return Err(ConfigError {
                    variable: "FAILOVER_NAME",
                    message: "not set, and HOSTNAME is not set either".to_owned(),
                });
            }
        },
    };
    if let Some(problem) = crate::cluster::name_problem(&name) {
        return Err(ConfigError {
            variable: "FAILOVER_NAME",
            message: format!("'{name}' is not a member name: {problem}"),
        });
    }
    let host = match text(get, "FAILOVER_ADDRESS")? {
        Some(value) => Some(match parse_host("FAILOVER_ADDRESS", &value)? {
            Host::Name(name) => name,
            Host::Address(address) => address.to_string(),
        }),
        None => None,
    };
    let listen_port = number(get, "LISTEN_PORT", 4443, 1, u16::MAX)?;
    let taken = |port: u16| {
        port == panel_port
            || port == listen_port
            || portal.is_some_and(|portal| port == portal.portal || port == portal.apps)
    };
    let port = number(get, "FAILOVER_PORT", crate::peer::DEFAULT_PORT, 1, u16::MAX)?;
    if taken(port) {
        return Err(ConfigError {
            variable: "FAILOVER_PORT",
            message: format!(
                "{port} is already the panel's port, the portal's, the web apps' or the VPN's; \
                 choose another"
            ),
        });
    }
    let status_port = number(get, "FAILOVER_STATUS_PORT", 8446, 1, u16::MAX)?;
    if taken(status_port) || status_port == port {
        return Err(ConfigError {
            variable: "FAILOVER_STATUS_PORT",
            message: format!(
                "{status_port} is already the panel's port, the portal's, the web apps', the \
                 VPN's or the failover port; choose another"
            ),
        });
    }
    let join = match (
        text(get, "FAILOVER_PRIMARY")?,
        text(get, "FAILOVER_JOIN_TOKEN")?,
    ) {
        (Some(primary), Some(token)) => {
            let reachable = primary
                .rsplit_once(':')
                .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
            if !reachable {
                return Err(ConfigError {
                    variable: "FAILOVER_PRIMARY",
                    message: format!(
                        "'{primary}' is not host:port, the primary's address and failover port"
                    ),
                });
            }
            if let Err(problem) = crate::failover::JoinToken::parse(&token) {
                return Err(ConfigError {
                    variable: "FAILOVER_JOIN_TOKEN",
                    message: problem,
                });
            }
            Some(JoinSettings { primary, token })
        }
        (None, None) => None,
        (Some(_), None) => {
            return Err(ConfigError {
                variable: "FAILOVER_JOIN_TOKEN",
                message: "not set, though FAILOVER_PRIMARY is; a new member needs both".to_owned(),
            });
        }
        (None, Some(_)) => {
            return Err(ConfigError {
                variable: "FAILOVER_PRIMARY",
                message: "not set, though FAILOVER_JOIN_TOKEN is; a new member needs both"
                    .to_owned(),
            });
        }
    };
    let usual = crate::failover::Timings::DEFAULT;
    let timings = crate::failover::Timings {
        promote_after: number(
            get,
            "FAILOVER_PROMOTE_SECONDS",
            usual.promote_after,
            10,
            3600,
        )?,
        fail_back_after: number(
            get,
            "FAILOVER_FAILBACK_MINUTES",
            usual.fail_back_after / 60,
            0,
            1440,
        )? * 60,
        token_lifetime: number(
            get,
            "FAILOVER_TOKEN_MINUTES",
            usual.token_lifetime / 60,
            5,
            1440,
        )? * 60,
    };
    Ok(Some(FailoverSettings {
        name,
        host,
        port,
        status_port,
        join,
        timings,
        max_connections: number(get, "FAILOVER_MAX_CONNECTIONS", 32, 4, 1024)?,
        key_type: key_type(
            get,
            "FAILOVER_KEY_TYPE",
            KeyType::MlDsa87,
            &FAILOVER_KEY_TYPES,
        )?,
    }))
}

/// Parses a port number from 1 to 65535, written in decimal digits only.
fn parse_port(value: &str) -> Result<u16, ConfigError> {
    number_text("PANEL_PORT", value, 1, u16::MAX)
}

/// The address VPN clients connect to, as the onboarding kit gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnAddress {
    pub host: Host,
    pub port: u16,
}

impl VpnAddress {
    /// `vpn.example.com:4443`, or `vpn.example.com` on port 443.
    pub fn text(&self) -> String {
        match self.port {
            443 => self.host.authority(),
            port => format!("{}:{port}", self.host.authority()),
        }
    }
}

impl VpnAddress {
    /// Parses a host name or address and an optional port, which is 443
    /// when left out; an IPv6 address goes in brackets.
    pub fn parse(value: &str) -> Result<VpnAddress, String> {
        if value.contains('/') {
            return Err(format!(
                "'{value}' is not a host and port: give them without a scheme or path, such \
                 as vpn.example.com:443"
            ));
        }
        let (host, port) = match value.strip_prefix('[') {
            Some(rest) => {
                let (inside, after) = rest.split_once(']').ok_or_else(|| {
                    format!("'{value}' opens an IPv6 address with [ but never closes it")
                })?;
                let port = match after {
                    "" => None,
                    after => Some(after.strip_prefix(':').ok_or_else(|| {
                        format!("'{value}' has something other than :port after the ]")
                    })?),
                };
                (inside, port)
            }
            None => match value.rsplit_once(':') {
                Some((host, _)) if host.contains(':') => {
                    return Err(format!(
                        "'{value}' is an IPv6 address without brackets: write it as \
                         [address]:port"
                    ));
                }
                Some((host, port)) => (host, Some(port)),
                None => (value, None),
            },
        };
        let host = Host::parse(host)?;
        let port = match port {
            Some(port) => {
                number_text("VPN_ADDRESS", port, 1, u16::MAX).map_err(|error| error.message)?
            }
            None => 443,
        };
        Ok(VpnAddress { host, port })
    }
}

/// Parses VPN_ADDRESS with [`VpnAddress::parse`].
fn parse_vpn_address(value: &str) -> Result<VpnAddress, ConfigError> {
    VpnAddress::parse(value).map_err(|message| ConfigError {
        variable: "VPN_ADDRESS",
        message,
    })
}

/// The name that stands for the server's while no setting gives it one.
pub const UNNAMED: &str = "vpn.example.com";

/// The address VPN clients connect to, read through `get`: VPN_ADDRESS,
/// else SRV_CN with LISTEN_PORT, else PANEL_HOSTNAME with LISTEN_PORT, as
/// on a plain host, where `ocpanel setup` writes the host's name and
/// ocserv's port but no SRV_CN.
pub fn vpn_address<F>(get: &F) -> Result<VpnAddress, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    match text(get, "VPN_ADDRESS")? {
        Some(value) => parse_vpn_address(&value),
        None => Ok(VpnAddress {
            host: match (text(get, "SRV_CN")?, text(get, "PANEL_HOSTNAME")?) {
                (Some(value), _) => parse_host("SRV_CN", &value)?,
                (None, Some(value)) => parse_host("PANEL_HOSTNAME", &value)?,
                (None, None) => Host::Name(UNNAMED.to_owned()),
            },
            port: number(get, "LISTEN_PORT", 4443, 1, u16::MAX)?,
        }),
    }
}

/// Reads a whole number written in decimal digits only, from `min` to `max`.
fn number<F, T>(
    get: &F,
    variable: &'static str,
    default: T,
    min: T,
    max: T,
) -> Result<T, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
    T: FromStr + PartialOrd + Display + Copy,
    <T as FromStr>::Err: Display,
{
    match text(get, variable)? {
        Some(value) => number_text(variable, &value, min, max),
        None => Ok(default),
    }
}

fn number_text<T>(variable: &'static str, value: &str, min: T, max: T) -> Result<T, ConfigError>
where
    T: FromStr + PartialOrd + Display + Copy,
    <T as FromStr>::Err: Display,
{
    let invalid = |detail: String| ConfigError {
        variable,
        message: format!("'{value}' is not a whole number from {min} to {max}{detail}"),
    };
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid(String::new()));
    }
    let parsed: T = value
        .parse()
        .map_err(|error| invalid(format!(" ({error})")))?;
    if parsed < min || parsed > max {
        return Err(invalid(String::new()));
    }
    Ok(parsed)
}

/// CONFIG_DIR, else /config, which the entrypoint uses without exporting.
pub fn config_dir<F>(get: &F) -> Result<PathBuf, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    absolute_path(get, "CONFIG_DIR", "/config")
}

/// The panel's runtime directory, PANEL_RUNTIME_DIR or else /run/ocpanel:
/// where the helper keeps its socket and finds the record of a restore the
/// start applied before it ran.
pub fn panel_runtime_dir<F>(get: &F) -> Result<PathBuf, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    absolute_path(get, "PANEL_RUNTIME_DIR", "/run/ocpanel")
}

fn absolute_path<F>(get: &F, variable: &'static str, default: &str) -> Result<PathBuf, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    match text(get, variable)? {
        Some(value) => require_absolute(variable, &value),
        None => Ok(PathBuf::from(default)),
    }
}

fn require_absolute(variable: &'static str, value: &str) -> Result<PathBuf, ConfigError> {
    let path = Path::new(value);
    if !path.has_root() {
        return Err(ConfigError {
            variable,
            message: format!("'{value}' is not an absolute path"),
        });
    }
    Ok(path.to_owned())
}

/// A Linux user name: a lower-case letter or underscore, then lower-case
/// letters, digits, underscores and hyphens.
fn user_name<F>(get: &F, variable: &'static str, default: &str) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let value = match text(get, variable)? {
        Some(value) => value,
        None => return Ok(default.to_owned()),
    };
    let mut bytes = value.bytes();
    let first_ok = matches!(bytes.next(), Some(b'a'..=b'z' | b'_'));
    let rest_ok = bytes.all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'));
    if !first_ok || !rest_ok || value.len() > MAX_USER_LEN {
        return Err(ConfigError {
            variable,
            message: format!("'{value}' is not a user name"),
        });
    }
    Ok(value)
}

/// A systemd unit name: an ASCII letter or digit, then letters, digits and
/// the characters systemd allows in unit names, so systemctl never takes
/// it for an option.
fn unit_name<F>(get: &F, variable: &'static str, default: &str) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<OsString>,
{
    let value = match text(get, variable)? {
        Some(value) => value,
        None => return Ok(default.to_owned()),
    };
    let mut bytes = value.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric());
    let rest_ok = bytes.all(|byte| byte.is_ascii_alphanumeric() || b"@._:-\\".contains(&byte));
    if !first_ok || !rest_ok || value.len() > 255 {
        return Err(ConfigError {
            variable,
            message: format!("'{value}' is not a systemd unit name"),
        });
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> + use<> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), OsString::from(*value)))
            .collect();
        move |name| map.get(name).cloned()
    }

    fn settings(pairs: &[(&str, &str)]) -> Result<Settings, ConfigError> {
        let mut all = vec![("PANEL_HOSTNAME", "vpn.example.com")];
        all.extend_from_slice(pairs);
        Settings::from_env(env(&all))
    }

    #[test]
    fn failover_takes_the_owners_timings_unless_the_environment_sets_others() {
        use crate::failover::Timings;
        let start = |pairs: &[(&str, &str)]| {
            let mut all = vec![("FAILOVER_ENABLED", "true"), ("HOSTNAME", "VPN1")];
            all.extend_from_slice(pairs);
            StartSettings::from_env(env(&all))
        };
        let failover = start(&[]).unwrap().failover.unwrap();
        assert_eq!(failover.name, "vpn1");
        assert_eq!((failover.port, failover.status_port), (8445, 8446));
        assert_eq!(failover.timings, Timings::DEFAULT);
        assert_eq!(failover.max_connections, 32);
        let tuned = start(&[
            ("FAILOVER_PROMOTE_SECONDS", "10"),
            ("FAILOVER_FAILBACK_MINUTES", "0"),
            ("FAILOVER_TOKEN_MINUTES", "15"),
            ("FAILOVER_MAX_CONNECTIONS", "8"),
        ])
        .unwrap()
        .failover
        .unwrap();
        let quick = Timings {
            promote_after: 10,
            fail_back_after: 0,
            token_lifetime: 900,
        };
        assert_eq!((tuned.timings, tuned.max_connections), (quick, 8));
        for (variable, value) in [
            ("FAILOVER_PROMOTE_SECONDS", "9"),
            ("FAILOVER_PROMOTE_SECONDS", "3601"),
            ("FAILOVER_FAILBACK_MINUTES", "1441"),
            ("FAILOVER_TOKEN_MINUTES", "4"),
            ("FAILOVER_TOKEN_MINUTES", "1441"),
            ("FAILOVER_MAX_CONNECTIONS", "3"),
            ("FAILOVER_MAX_CONNECTIONS", "1025"),
        ] {
            let error = start(&[(variable, value)]).unwrap_err();
            assert_eq!(error.variable, variable, "{error}");
        }
        let off = StartSettings::from_env(env(&[("HOSTNAME", "vpn1")])).unwrap();
        assert!(off.failover.is_none());
    }

    #[test]
    fn each_kind_has_a_classical_and_an_ml_dsa_kind_beside_it_and_travels_by_its_setting() {
        assert_eq!(KeyType::MlDsa87.classical(), KeyType::P384);
        assert_eq!(KeyType::Rsa4096.classical(), KeyType::Rsa4096);
        assert_eq!(KeyType::P384.ml_dsa(), KeyType::MlDsa65);
        assert_eq!(KeyType::MlDsa44.ml_dsa(), KeyType::MlDsa44);
        for kind in CERT_KEY_TYPES {
            assert_eq!(KeyType::from_setting(kind.setting()), Some(kind));
            let sent = serde_json::to_string(&kind).unwrap();
            assert_eq!(sent, format!("\"{}\"", kind.setting()));
            assert_eq!(serde_json::from_str::<KeyType>(&sent).unwrap(), kind);
        }
        assert_eq!(KeyType::from_setting("ecdsa"), None);
    }

    #[test]
    fn keys_are_p384_for_certificates_and_ml_dsa_87_for_failover_unless_set() {
        assert_eq!(settings(&[]).unwrap().key_type, KeyType::P384);
        for (value, kind) in [
            ("ecdsa", KeyType::P384),
            ("RSA", KeyType::Rsa3072),
            ("p256", KeyType::P256),
            ("p521", KeyType::P521),
            ("rsa4096", KeyType::Rsa4096),
            ("mldsa65", KeyType::MlDsa65),
        ] {
            let chosen = settings(&[("CERT_KEY_TYPE", value)]).unwrap().key_type;
            assert_eq!(chosen, kind, "{value}");
        }
        let error = settings(&[("CERT_KEY_TYPE", "dsa")]).unwrap_err();
        assert_eq!(error.variable, "CERT_KEY_TYPE");
        assert_eq!(
            error.message,
            "'dsa' is not one of p384, p521, rsa3072, rsa4096, mldsa44, mldsa65, mldsa87, p256"
        );
        let failover = |pairs: &[(&str, &str)]| {
            let mut all = vec![("FAILOVER_ENABLED", "true"), ("HOSTNAME", "vpn1")];
            all.extend_from_slice(pairs);
            StartSettings::from_env(env(&all)).map(|start| start.failover.unwrap().key_type)
        };
        assert_eq!(failover(&[]).unwrap(), KeyType::MlDsa87);
        assert_eq!(
            failover(&[("FAILOVER_KEY_TYPE", "p521")]).unwrap(),
            KeyType::P521
        );
        let error = failover(&[("FAILOVER_KEY_TYPE", "p256")]).unwrap_err();
        assert_eq!(error.variable, "FAILOVER_KEY_TYPE");
        assert_eq!(
            error.message,
            "'p256' is not one of mldsa87, mldsa65, mldsa44, p384, p521, rsa3072, rsa4096"
        );
    }

    #[test]
    fn defaults() {
        let settings = Settings::from_env(env(&[("PANEL_HOSTNAME", "vpn.example.com")])).unwrap();
        assert_eq!(settings.host, Host::Name("vpn.example.com".to_owned()));
        assert_eq!(settings.port, DEFAULT_PORT);
        assert_eq!(settings.data_dir, PathBuf::from("/config/panel"));
        assert_eq!(settings.runtime_dir, PathBuf::from("/run/ocpanel"));
        assert_eq!(
            settings.ocserv_config,
            PathBuf::from("/run/ocserv/ocserv.conf")
        );
        assert_eq!(settings.service_user, "ocpanel");
        assert_eq!(settings.admin_user, "admin");
        assert_eq!(settings.admin_password_file, None);
        assert!(settings.lan_networks.is_empty());
        assert_eq!(settings.session_idle_minutes, 30);
        assert_eq!(settings.session_max_hours, 12);
        assert_eq!(settings.reauth_minutes, 10);
        assert_eq!(settings.second_factor_minutes, 5);
        assert_eq!(settings.max_failures, 5);
        assert_eq!(settings.lockout_minutes, 15);
        assert_eq!(settings.min_password_length, 12);
        assert_eq!(settings.argon2_memory_kib, 19_456);
        assert_eq!(settings.argon2_passes, 2);
        assert_eq!(settings.vpn_password_rounds, 200_000);
        assert_eq!(settings.policy().lockout, 900);
        assert!(settings.allowed_networks.is_empty());
        assert!(settings.allow_vpn);
        assert!(!settings.require_client_cert);
        assert_eq!(settings.own_certificate, None);
        assert_eq!(settings.history_hours, 24);
        assert_eq!(settings.sample_seconds, 10);
    }

    #[test]
    fn flags_are_true_or_false() {
        let set = settings(&[
            ("PANEL_ALLOW_VPN", "false"),
            ("PANEL_REQUIRE_CLIENT_CERT", "true"),
        ])
        .unwrap();
        assert!(!set.allow_vpn);
        assert!(set.require_client_cert);
        for value in ["yes", "TRUE", "1", "off"] {
            let error = settings(&[("PANEL_ALLOW_VPN", value)]).unwrap_err();
            assert_eq!(error.variable, "PANEL_ALLOW_VPN", "for {value:?}");
        }
    }

    #[test]
    fn an_own_certificate_needs_both_files() {
        let set = settings(&[
            ("PANEL_CERT", "/certs/panel.pem"),
            ("PANEL_KEY", "/certs/panel.key"),
        ])
        .unwrap();
        assert_eq!(
            set.own_certificate,
            Some((
                PathBuf::from("/certs/panel.pem"),
                PathBuf::from("/certs/panel.key")
            ))
        );
        let error = settings(&[("PANEL_CERT", "/certs/panel.pem")]).unwrap_err();
        assert_eq!(error.variable, "PANEL_KEY");
        let error = settings(&[("PANEL_KEY", "/certs/panel.key")]).unwrap_err();
        assert_eq!(error.variable, "PANEL_CERT");
        let error = settings(&[
            ("PANEL_CERT", "panel.pem"),
            ("PANEL_KEY", "/certs/panel.key"),
        ])
        .unwrap_err();
        assert_eq!(error.variable, "PANEL_CERT");
    }

    #[test]
    fn the_admins_client_ca_needs_both_files_and_the_ca_names_take_the_images_rules() {
        let defaults = settings(&[]).unwrap();
        assert_eq!(defaults.client_ca, None);
        assert_eq!(defaults.ca_org, None);
        assert_eq!((defaults.ca_days, defaults.server_days), (3650, 397));
        let empty = settings(&[("CA_ORG", "")]).unwrap();
        assert_eq!(empty.ca_org, None);
        let set = settings(&[
            ("CLIENT_CA_CERT", "/etc/pki/vpn-ca.pem"),
            ("CLIENT_CA_KEY", "/etc/pki/vpn-ca.key"),
            ("CA_ORG", "Example Ltd"),
            ("CA_DAYS", "0"),
            ("SRV_DAYS", "90"),
        ])
        .unwrap();
        assert_eq!(set.server_days, 90);
        assert_eq!(
            set.client_ca,
            Some((
                PathBuf::from("/etc/pki/vpn-ca.pem"),
                PathBuf::from("/etc/pki/vpn-ca.key")
            ))
        );
        assert_eq!(set.ca_org.as_deref(), Some("Example Ltd"));
        assert_eq!(set.ca_days, 0);
        let error = settings(&[("CLIENT_CA_CERT", "/etc/pki/vpn-ca.pem")]).unwrap_err();
        assert_eq!(error.variable, "CLIENT_CA_KEY");
        let error = settings(&[
            ("CLIENT_CA_CERT", "vpn-ca.pem"),
            ("CLIENT_CA_KEY", "/etc/pki/vpn-ca.key"),
        ])
        .unwrap_err();
        assert_eq!(error.variable, "CLIENT_CA_CERT");
        for value in ["Example \"Ltd\"", "Example\\Ltd", "Example\nLtd"] {
            let error = settings(&[("CA_ORG", value)]).unwrap_err();
            assert_eq!(error.variable, "CA_ORG", "for {value:?}");
        }
        let error = settings(&[("CA_DAYS", "-1")]).unwrap_err();
        assert_eq!(error.variable, "CA_DAYS");
    }

    #[test]
    fn allowed_networks_are_parsed() {
        let set = settings(&[("PANEL_ALLOWED_NETWORKS", "10.0.0.0/8, 192.168.50.7")]).unwrap();
        assert_eq!(set.allowed_networks.len(), 2);
        let error = settings(&[("PANEL_ALLOWED_NETWORKS", "office")]).unwrap_err();
        assert_eq!(error.variable, "PANEL_ALLOWED_NETWORKS");
    }

    #[test]
    fn panel_hostname_overrides_srv_cn() {
        let get = env(&[
            ("PANEL_HOSTNAME", "panel.example.com"),
            ("SRV_CN", "vpn.example.com"),
        ]);
        let settings = Settings::from_env(get).unwrap();
        assert_eq!(settings.host, Host::Name("panel.example.com".to_owned()));
    }

    #[test]
    fn falls_back_to_srv_cn() {
        let settings = Settings::from_env(env(&[("SRV_CN", "vpn.example.com")])).unwrap();
        assert_eq!(settings.host, Host::Name("vpn.example.com".to_owned()));
    }

    #[test]
    fn empty_counts_as_unset() {
        let get = env(&[
            ("PANEL_HOSTNAME", ""),
            ("SRV_CN", "vpn.example.com"),
            ("PANEL_PORT", ""),
        ]);
        let settings = Settings::from_env(get).unwrap();
        assert_eq!(settings.host, Host::Name("vpn.example.com".to_owned()));
        assert_eq!(settings.port, DEFAULT_PORT);
    }

    #[test]
    fn missing_host_names_the_variable() {
        let error = Settings::from_env(env(&[])).unwrap_err();
        assert_eq!(error.variable, "PANEL_HOSTNAME");
        assert!(error.message.contains("SRV_CN"));
    }

    #[test]
    fn invalid_srv_cn_names_srv_cn() {
        let error = Settings::from_env(env(&[("SRV_CN", "bad name")])).unwrap_err();
        assert_eq!(error.variable, "SRV_CN");
    }

    #[test]
    fn host_names_fold_to_lower_case() {
        assert_eq!(
            Host::parse("VPN.Example.COM"),
            Ok(Host::Name("vpn.example.com".to_owned()))
        );
    }

    #[test]
    fn single_label_names_are_names() {
        assert_eq!(Host::parse("vpn"), Ok(Host::Name("vpn".to_owned())));
    }

    #[test]
    fn invalid_host_names_are_refused() {
        let long_label = "a".repeat(MAX_LABEL_LEN + 1);
        let long_name = ["a"; 128].join(".");
        for value in [
            "",
            "vpn..example.com",
            "vpn.example.com.",
            "-vpn.example.com",
            "vpn-.example.com",
            "vpn_1.example.com",
            "vpn example.com",
            "https://vpn.example.com",
            "v\u{e9}pn.example.com",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert!(Host::parse(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn addresses_are_addresses() {
        assert_eq!(
            Host::parse("192.168.1.20"),
            Ok(Host::Address(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))))
        );
        assert_eq!(
            Host::parse("fd3e:7a0c:5b19::1"),
            Ok(Host::Address(IpAddr::V6(Ipv6Addr::new(
                0xfd3e, 0x7a0c, 0x5b19, 0, 0, 0, 0, 1
            ))))
        );
    }

    #[test]
    fn malformed_addresses_are_refused_not_taken_as_names() {
        for value in [
            "1.2.3.999",
            "1.2.3",
            "123",
            "fd3e:::1",
            "vpn.example.com:8443",
        ] {
            assert!(Host::parse(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn authority_brackets_ipv6_only() {
        assert_eq!(
            Host::parse("vpn.example.com").unwrap().authority(),
            "vpn.example.com"
        );
        assert_eq!(
            Host::parse("192.168.1.20").unwrap().authority(),
            "192.168.1.20"
        );
        assert_eq!(Host::parse("fd3e::1").unwrap().authority(), "[fd3e::1]");
    }

    #[test]
    fn ports_from_1_to_65535() {
        for (value, port) in [("1", 1), ("8443", 8443), ("08443", 8443), ("65535", 65535)] {
            assert_eq!(settings(&[("PANEL_PORT", value)]).unwrap().port, port);
        }
        for value in [
            "0",
            "65536",
            "+8443",
            "-1",
            "84 43",
            "8443a",
            "99999999999999999999",
        ] {
            let error = settings(&[("PANEL_PORT", value)]).unwrap_err();
            assert_eq!(error.variable, "PANEL_PORT", "for {value:?}");
        }
    }

    #[test]
    fn the_portal_is_off_unless_enabled_and_listens_on_8444() {
        assert_eq!(settings(&[]).unwrap().portal, None);
        let on = ("PANEL_PORTAL_ENABLED", "true");
        let portal = settings(&[on]).unwrap().portal.unwrap();
        assert_eq!(portal.port, 8444);
        assert!(portal.networks.is_empty());
        assert_eq!(portal.own_certificate, None);
        let narrowed = settings(&[
            on,
            ("PANEL_PORTAL_NETWORKS", "10.0.0.0/8"),
            ("PANEL_PORTAL_CERT", "/certs/portal.pem"),
            ("PANEL_PORTAL_KEY", "/certs/portal-key.pem"),
        ])
        .unwrap()
        .portal
        .unwrap();
        assert_eq!(narrowed.networks.len(), 1);
        assert_eq!(
            narrowed.own_certificate,
            Some((
                PathBuf::from("/certs/portal.pem"),
                PathBuf::from("/certs/portal-key.pem")
            ))
        );
        for clash in ["8443", "4443"] {
            let error = settings(&[on, ("PANEL_PORTAL_PORT", clash)]).unwrap_err();
            assert_eq!(error.variable, "PANEL_PORTAL_PORT", "{clash}");
        }
        let half = settings(&[on, ("PANEL_PORTAL_CERT", "/certs/portal.pem")]).unwrap_err();
        assert_eq!(half.variable, "PANEL_PORTAL_KEY");
    }

    #[test]
    fn the_web_apps_host_names_can_have_a_certificate_of_their_own() {
        let on = ("PANEL_PORTAL_ENABLED", "true");
        let cert = ("PANEL_PORTAL_APPS_CERT", "/certs/apps.pem");
        let key = ("PANEL_PORTAL_APPS_KEY", "/certs/apps-key.pem");
        let portal = |pairs: &[(&str, &str)]| settings(pairs).unwrap().portal.unwrap();
        assert_eq!(portal(&[on]).apps_certificate, None);
        let own = portal(&[on, cert, key]);
        assert_eq!(
            own.apps_certificate,
            Some((
                PathBuf::from("/certs/apps.pem"),
                PathBuf::from("/certs/apps-key.pem")
            ))
        );
        assert_eq!(own.own_certificate, None);
        for (one, missing) in [
            (cert, "PANEL_PORTAL_APPS_KEY"),
            (key, "PANEL_PORTAL_APPS_CERT"),
        ] {
            let error = settings(&[on, one]).unwrap_err();
            assert_eq!(error.variable, missing);
        }
    }

    #[test]
    fn the_web_apps_take_a_port_of_their_own_beside_the_portal() {
        let on = ("PANEL_PORTAL_ENABLED", "true");
        let portal = settings(&[on]).unwrap().portal.unwrap();
        assert_eq!(portal.apps_port, 8448);
        assert_eq!(
            portal.ports(),
            PortalPorts {
                portal: 8444,
                apps: 8448
            }
        );
        let moved = settings(&[on, ("PANEL_APPS_PORT", "9448")]).unwrap();
        assert_eq!(moved.portal.unwrap().apps_port, 9448);
        for clash in ["8443", "4443", "8444"] {
            let error = settings(&[on, ("PANEL_APPS_PORT", clash)]).unwrap_err();
            assert_eq!(error.variable, "PANEL_APPS_PORT", "{clash}");
        }
        let failover = settings(&[
            on,
            ("FAILOVER_ENABLED", "true"),
            ("FAILOVER_NAME", "vpn1"),
            ("FAILOVER_PORT", "8448"),
        ])
        .unwrap_err();
        assert_eq!(failover.variable, "FAILOVER_PORT");
        let metrics = settings(&[
            on,
            ("METRICS_PORT", "8448"),
            ("METRICS_NETWORKS", "10.0.0.0/8"),
        ])
        .unwrap_err();
        assert_eq!(metrics.variable, "METRICS_PORT");
        assert!(
            metrics.message.contains("the web apps'"),
            "{}",
            metrics.message
        );
    }

    #[test]
    fn the_plain_metrics_port_needs_a_port_of_its_own_and_its_networks() {
        assert_eq!(settings(&[]).unwrap().metrics, None);
        let metrics = settings(&[
            ("METRICS_PORT", "8447"),
            ("METRICS_NETWORKS", "10.0.0.0/8, 2001:db8::/32"),
        ])
        .unwrap()
        .metrics
        .unwrap();
        assert_eq!(metrics.port, 8447);
        assert_eq!(metrics.networks.len(), 2);
        let refused = |pairs: &[(&str, &str)]| settings(pairs).unwrap_err().variable;
        assert_eq!(refused(&[("METRICS_PORT", "8447")]), "METRICS_NETWORKS");
        assert_eq!(
            refused(&[("METRICS_NETWORKS", "10.0.0.0/8")]),
            "METRICS_NETWORKS"
        );
        let networks = ("METRICS_NETWORKS", "10.0.0.0/8");
        for port in ["8443", "4443", "0", "65536", "port"] {
            assert_eq!(
                refused(&[("METRICS_PORT", port), networks]),
                "METRICS_PORT",
                "{port}"
            );
        }
        let portal = [
            ("PANEL_PORTAL_ENABLED", "true"),
            ("METRICS_PORT", "8444"),
            networks,
        ];
        assert_eq!(refused(&portal), "METRICS_PORT");
        assert_eq!(
            refused(&[
                ("METRICS_PORT", "8447"),
                ("METRICS_NETWORKS", "10.0.0.0/255.0.0.0")
            ]),
            "METRICS_NETWORKS"
        );
        for everyone in ["0.0.0.0/0", "::/0", "10.0.0.0/8, ::/0"] {
            assert_eq!(
                refused(&[("METRICS_PORT", "8447"), ("METRICS_NETWORKS", everyone)]),
                "METRICS_NETWORKS",
                "{everyone}"
            );
        }
    }

    #[test]
    fn numbers_stay_inside_their_ranges() {
        let set = settings(&[
            ("PANEL_SESSION_IDLE_MINUTES", "45"),
            ("PANEL_LOGIN_MAX_FAILURES", "10"),
            ("PANEL_ARGON2_MEMORY_KIB", "65536"),
            ("PANEL_ARGON2_PASSES", "3"),
            ("PANEL_VPN_PASSWORD_ROUNDS", "9999999"),
        ])
        .unwrap();
        assert_eq!(set.session_idle_minutes, 45);
        assert_eq!(set.max_failures, 10);
        assert_eq!(set.argon2_memory_kib, 65_536);
        assert_eq!(set.argon2_passes, 3);
        assert_eq!(set.vpn_password_rounds, 9_999_999);
        for (variable, value) in [
            ("PANEL_SESSION_IDLE_MINUTES", "0"),
            ("PANEL_SESSION_MAX_HOURS", "169"),
            ("PANEL_LOGIN_MAX_FAILURES", "0"),
            ("PANEL_MIN_PASSWORD_LENGTH", "7"),
            ("PANEL_ARGON2_MEMORY_KIB", "19455"),
            ("PANEL_ARGON2_PASSES", "1"),
            ("PANEL_VPN_PASSWORD_ROUNDS", "999"),
            ("PANEL_VPN_PASSWORD_ROUNDS", "10000000"),
            ("PANEL_LOCKOUT_MINUTES", "ten"),
        ] {
            let error = settings(&[(variable, value)]).unwrap_err();
            assert_eq!(error.variable, variable, "for {value:?}");
        }
    }

    #[test]
    fn public_addresses_are_https_origins() {
        for (value, origin) in [
            ("https://VPN.example.com", "https://vpn.example.com"),
            ("https://vpn.example.com/", "https://vpn.example.com"),
            ("https://vpn.example.com:443", "https://vpn.example.com"),
            (
                "https://vpn.example.com:8443/",
                "https://vpn.example.com:8443",
            ),
            ("https://192.0.2.7:9443", "https://192.0.2.7:9443"),
            ("https://[2001:db8::7]", "https://[2001:db8::7]"),
            ("https://[2001:db8::7]:8443", "https://[2001:db8::7]:8443"),
        ] {
            assert_eq!(
                parse_origin(value).map(|(origin, _host)| origin),
                Ok(origin.to_owned()),
                "{value}"
            );
        }
        for value in [
            "http://vpn.example.com",
            "vpn.example.com",
            "https://",
            "https://vpn.example.com/panel",
            "https://vpn.example.com?x",
            "https://user@vpn.example.com",
            "https://vpn.example.com:0",
            "https://vpn.example.com:70000",
            "https://2001:db8::7",
            "https://[vpn.example.com]",
        ] {
            assert!(parse_origin(value).is_err(), "{value}");
        }
        let set = settings(&[
            ("PANEL_PUBLIC_URL", "https://panel.example.com/"),
            ("PANEL_PORTAL_ENABLED", "true"),
            ("PANEL_PORTAL_PUBLIC_URL", "https://portal.example.com"),
            (
                "PANEL_PORTAL_APPS_PUBLIC_URL",
                "https://apps.example.com:9443",
            ),
        ])
        .unwrap();
        assert_eq!(set.public_url.as_deref(), Some("https://panel.example.com"));
        let portal = set.portal.unwrap();
        assert_eq!(
            portal.public_url.as_deref(),
            Some("https://portal.example.com")
        );
        assert_eq!(
            portal.apps_public_url.as_deref(),
            Some("https://apps.example.com:9443")
        );
        let error = settings(&[("PANEL_PUBLIC_URL", "http://panel.example.com")]).unwrap_err();
        assert_eq!(error.variable, "PANEL_PUBLIC_URL");
        assert_eq!(settings(&[]).unwrap().public_url, None);
    }

    #[test]
    fn the_panel_the_portal_and_the_apps_each_need_a_public_address_of_their_own() {
        let on = ("PANEL_PORTAL_ENABLED", "true");
        let panel = ("PANEL_PUBLIC_URL", "https://vpn.example.com");
        let refused = |pairs: &[(&str, &str)]| settings(pairs).unwrap_err();
        let shared = refused(&[
            on,
            panel,
            ("PANEL_PORTAL_PUBLIC_URL", "https://VPN.example.com:443/"),
        ]);
        assert_eq!(shared.variable, "PANEL_PORTAL_PUBLIC_URL");
        assert!(
            shared.message.contains("https://vpn.example.com is"),
            "{}",
            shared.message
        );
        for taken in ["https://vpn.example.com", "https://portal.example.com"] {
            let shared = refused(&[
                on,
                panel,
                ("PANEL_PORTAL_PUBLIC_URL", "https://portal.example.com"),
                ("PANEL_PORTAL_APPS_PUBLIC_URL", taken),
            ]);
            assert_eq!(shared.variable, "PANEL_PORTAL_APPS_PUBLIC_URL", "{taken}");
        }
        let by_port = settings(&[
            on,
            panel,
            ("PANEL_PORTAL_PUBLIC_URL", "https://vpn.example.com:8444"),
            (
                "PANEL_PORTAL_APPS_PUBLIC_URL",
                "https://vpn.example.com:8448",
            ),
        ]);
        assert!(by_port.is_ok(), "{by_port:?}");
    }

    #[test]
    fn the_panel_and_the_portal_open_at_their_hosts_ports_and_public_addresses() {
        let plain = settings(&[("PANEL_HOSTNAME", "vpn.example.com")]).unwrap();
        let host = Host::Name("vpn.example.com".to_owned());
        assert_eq!(
            plain.panel_site(),
            Site {
                host: &host,
                port: 8443,
                public_url: None
            }
        );
        assert_eq!(plain.portal_site(), None);
        let behind = settings(&[
            ("PANEL_HOSTNAME", "vpn.example.com"),
            ("PANEL_PUBLIC_URL", "https://panel.example.com"),
            ("PANEL_PORTAL_ENABLED", "true"),
            ("PANEL_PORTAL_PUBLIC_URL", "https://portal.example.com"),
            ("VPN_ADDRESS", "gateway.example.com:4443"),
        ])
        .unwrap();
        assert_eq!(
            behind.panel_site().public_url,
            Some("https://panel.example.com")
        );
        assert_eq!(
            behind.portal_site(),
            Some(Site {
                host: &Host::Name("gateway.example.com".to_owned()),
                port: 8444,
                public_url: Some("https://portal.example.com")
            })
        );
    }

    #[test]
    fn the_server_s_own_host_names_are_each_listed_once() {
        let hosts = |pairs: &[(&str, &str)]| settings(pairs).unwrap().own_hosts().unwrap();
        assert_eq!(hosts(&[]), ["vpn.example.com"]);
        let on = ("PANEL_PORTAL_ENABLED", "true");
        assert_eq!(
            hosts(&[
                on,
                ("VPN_ADDRESS", "gateway.example.com:4443"),
                ("PANEL_PUBLIC_URL", "https://panel.example.com"),
                ("PANEL_PORTAL_PUBLIC_URL", "https://Portal.example.com:9444"),
                ("PANEL_PORTAL_APPS_PUBLIC_URL", "https://portal.example.com"),
            ]),
            [
                "vpn.example.com",
                "gateway.example.com",
                "panel.example.com",
                "portal.example.com"
            ]
        );
        let numbered = hosts(&[
            ("PANEL_HOSTNAME", "192.0.2.7"),
            ("PANEL_PUBLIC_URL", "https://[2001:db8::7]:8443"),
        ]);
        assert_eq!(numbered, Vec::<String>::new());
    }

    #[test]
    fn access_needs_its_team_and_an_application_and_the_portal_for_the_portals() {
        assert_eq!(settings(&[]).unwrap().access, None);
        let panel = settings(&[
            ("PANEL_ACCESS_TEAM_DOMAIN", "YourTeam.cloudflareaccess.com"),
            ("PANEL_ACCESS_AUD", "32eafc7626e974616deaf0dc3ce63d7b"),
        ])
        .unwrap()
        .access
        .unwrap();
        assert_eq!(panel.team, "https://yourteam.cloudflareaccess.com");
        assert_eq!(
            panel.panel_aud.as_deref(),
            Some("32eafc7626e974616deaf0dc3ce63d7b")
        );
        assert_eq!(panel.portal_aud, None);
        assert!(panel.connectors.is_empty());
        assert!(!panel.proxied);
        let proxied = settings(&[
            ("PANEL_ACCESS_TEAM_DOMAIN", "yourteam.cloudflareaccess.com"),
            ("PANEL_ACCESS_AUD", "aaaa"),
            ("PANEL_ACCESS_PROXIED", "true"),
        ])
        .unwrap()
        .access
        .unwrap();
        assert!(proxied.proxied);
        let tunneled = settings(&[
            ("PANEL_ACCESS_TEAM_DOMAIN", "yourteam.cloudflareaccess.com"),
            ("PANEL_ACCESS_AUD", "aaaa"),
            ("PANEL_ACCESS_CONNECTORS", "192.168.1.20/32, fd00::20/128"),
        ])
        .unwrap()
        .access
        .unwrap();
        assert_eq!(tunneled.connectors.len(), 2);
        let both = settings(&[
            ("PANEL_PORTAL_ENABLED", "true"),
            ("PANEL_ACCESS_TEAM_DOMAIN", "yourteam.cloudflareaccess.com"),
            ("PANEL_ACCESS_AUD", "aaaa"),
            ("PANEL_PORTAL_ACCESS_AUD", "bbbb"),
        ])
        .unwrap()
        .access
        .unwrap();
        assert_eq!(both.portal_aud.as_deref(), Some("bbbb"));
        let refused = |pairs: &[(&str, &str)], variable: &str| {
            assert_eq!(settings(pairs).unwrap_err().variable, variable, "{pairs:?}");
        };
        refused(&[("PANEL_ACCESS_AUD", "aaaa")], "PANEL_ACCESS_TEAM_DOMAIN");
        refused(
            &[("PANEL_ACCESS_CONNECTORS", "192.168.1.20/32")],
            "PANEL_ACCESS_CONNECTORS",
        );
        refused(&[("PANEL_ACCESS_PROXIED", "true")], "PANEL_ACCESS_PROXIED");
        refused(
            &[
                ("PANEL_ACCESS_TEAM_DOMAIN", "yourteam.cloudflareaccess.com"),
                ("PANEL_ACCESS_AUD", "aaaa"),
                ("PANEL_ACCESS_PROXIED", "yes"),
            ],
            "PANEL_ACCESS_PROXIED",
        );
        refused(
            &[
                ("PANEL_ACCESS_TEAM_DOMAIN", "yourteam.cloudflareaccess.com"),
                ("PANEL_ACCESS_AUD", "aaaa"),
                ("PANEL_ACCESS_CONNECTORS", "the tunnel"),
            ],
            "PANEL_ACCESS_CONNECTORS",
        );
        refused(
            &[("PANEL_ACCESS_TEAM_DOMAIN", "yourteam.cloudflareaccess.com")],
            "PANEL_ACCESS_AUD",
        );
        refused(
            &[
                ("PANEL_ACCESS_TEAM_DOMAIN", "yourteam.cloudflareaccess.com"),
                ("PANEL_PORTAL_ACCESS_AUD", "bbbb"),
            ],
            "PANEL_PORTAL_ACCESS_AUD",
        );
        refused(
            &[
                ("PANEL_ACCESS_TEAM_DOMAIN", "192.0.2.7"),
                ("PANEL_ACCESS_AUD", "aaaa"),
            ],
            "PANEL_ACCESS_TEAM_DOMAIN",
        );
        refused(
            &[
                ("PANEL_ACCESS_TEAM_DOMAIN", "yourteam.cloudflareaccess.com"),
                ("PANEL_ACCESS_AUD", "aa aa"),
            ],
            "PANEL_ACCESS_AUD",
        );
    }

    #[test]
    fn lan_networks_are_parsed() {
        let set = settings(&[("PANEL_LAN_NETWORKS", "192.168.1.0/24, fd00::/8")]).unwrap();
        assert_eq!(set.lan_networks.len(), 2);
        let error = settings(&[("PANEL_LAN_NETWORKS", "192.168.1.0/24, lan")]).unwrap_err();
        assert_eq!(error.variable, "PANEL_LAN_NETWORKS");
    }

    #[test]
    fn paths_must_be_absolute() {
        let set = settings(&[
            ("CONFIG_DIR", "/srv/vpn"),
            ("PANEL_ADMIN_PASSWORD_FILE", "/run/secrets/admin"),
        ])
        .unwrap();
        assert_eq!(set.data_dir, PathBuf::from("/srv/vpn/panel"));
        assert_eq!(
            set.admin_password_file,
            Some(PathBuf::from("/run/secrets/admin"))
        );
        let runtime = settings(&[("RUNTIME_DIR", "/var/run/vpn")]).unwrap();
        assert_eq!(
            runtime.ocserv_config,
            PathBuf::from("/var/run/vpn/ocserv.conf")
        );
        let own = settings(&[("OCSERV_CONFIG", "/config/ocserv.conf")]).unwrap();
        assert_eq!(own.ocserv_config, PathBuf::from("/config/ocserv.conf"));
        for variable in [
            "CONFIG_DIR",
            "PANEL_RUNTIME_DIR",
            "PANEL_ADMIN_PASSWORD_FILE",
            "RUNTIME_DIR",
            "OCSERV_CONFIG",
        ] {
            let error = settings(&[(variable, "relative/path")]).unwrap_err();
            assert_eq!(error.variable, variable);
        }
    }

    #[test]
    fn the_vpn_address_defaults_to_srv_cn_or_the_panels_host_and_the_listening_port() {
        let defaults = settings(&[]).unwrap();
        assert_eq!(defaults.vpn_address.text(), "vpn.example.com:4443");
        let named = settings(&[("SRV_CN", "VPN.Corp.Example"), ("LISTEN_PORT", "443")]).unwrap();
        assert_eq!(named.vpn_address.text(), "vpn.corp.example");
        let host = settings(&[
            ("PANEL_HOSTNAME", "Gate.Corp.Example"),
            ("LISTEN_PORT", "443"),
        ])
        .unwrap();
        assert_eq!(host.vpn_address.text(), "gate.corp.example");
        let both = settings(&[
            ("PANEL_HOSTNAME", "gate.corp.example"),
            ("SRV_CN", "vpn.corp.example"),
        ])
        .unwrap();
        assert_eq!(both.vpn_address.text(), "vpn.corp.example:4443");
        for (value, text) in [
            ("vpn.example.com:10443", "vpn.example.com:10443"),
            ("vpn.example.com", "vpn.example.com"),
            ("203.0.113.5:4443", "203.0.113.5:4443"),
            ("[2001:db8::5]:443", "[2001:db8::5]"),
            ("[2001:db8::5]", "[2001:db8::5]"),
        ] {
            let set = settings(&[("VPN_ADDRESS", value)]).unwrap();
            assert_eq!(set.vpn_address.text(), text, "{value}");
        }
        for bad in [
            "https://vpn.example.com",
            "vpn.example.com/path",
            "2001:db8::5",
            "[2001:db8::5",
            "[2001:db8::5]x",
            "vpn.example.com:0",
            "vpn.example.com:http",
            "bad_host:443",
        ] {
            let error = settings(&[("VPN_ADDRESS", bad)]).unwrap_err();
            assert_eq!(error.variable, "VPN_ADDRESS", "{bad}");
        }
    }

    #[test]
    fn service_user_names() {
        assert_eq!(
            settings(&[("PANEL_USER", "web_1")]).unwrap().service_user,
            "web_1"
        );
        for bad in ["Web", "1web", "web user", "-web", &"w".repeat(33)] {
            let error = settings(&[("PANEL_USER", bad)]).unwrap_err();
            assert_eq!(error.variable, "PANEL_USER", "for {bad:?}");
        }
    }

    #[test]
    fn site_sync_reads_what_the_entrypoint_sets() {
        let sync = SiteSync::from_env(env(&[("PANEL_FIREWALL", "nftables")])).unwrap();
        assert_eq!(
            sync,
            SiteSync {
                sites_file: PathBuf::from("/config/panel/site-rules.json"),
                policy_file: PathBuf::from("/config/panel/firewall-policy.json"),
                stored_settings: PathBuf::from("/config/panel/settings.env"),
                client_to_client: ClientToClient {
                    on: false,
                    from_environment: false,
                },
                ocserv_config: PathBuf::from("/run/ocserv/ocserv.conf"),
                firewall: Backend::Nftables,
                source_check: false,
                site_lock: PathBuf::from("/run/ocserv/site-firewall.lock"),
            }
        );
        let moved = SiteSync::from_env(env(&[
            ("PANEL_FIREWALL", "iptables"),
            ("PANEL_SOURCE_CHECK", "true"),
            ("PANEL_CLIENT_TO_CLIENT", "true"),
            ("PANEL_CLIENT_TO_CLIENT_SET", "true"),
            ("CONFIG_DIR", "/srv/vpn"),
            ("RUNTIME_DIR", "/var/run/vpn"),
            ("OCSERV_CONFIG", "/srv/vpn/ocserv.conf"),
        ]))
        .unwrap();
        assert_eq!(
            moved.client_to_client,
            ClientToClient {
                on: true,
                from_environment: true,
            }
        );
        assert_eq!(
            moved.policy_file,
            PathBuf::from("/srv/vpn/panel/firewall-policy.json")
        );
        assert_eq!(
            (
                moved.sites_file,
                moved.ocserv_config,
                moved.firewall,
                moved.source_check,
                moved.site_lock
            ),
            (
                PathBuf::from("/srv/vpn/panel/site-rules.json"),
                PathBuf::from("/srv/vpn/ocserv.conf"),
                Backend::Iptables,
                true,
                PathBuf::from("/var/run/vpn/site-firewall.lock")
            )
        );
        assert_eq!(
            SiteSync::from_env(env(&[])).unwrap_err().variable,
            "PANEL_FIREWALL"
        );
        let helper = settings(&[("PANEL_SOURCE_CHECK", "true")]).unwrap();
        assert!(helper.source_check);
        assert_eq!(
            helper.site_lock,
            PathBuf::from("/run/ocserv/site-firewall.lock")
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_values_are_refused() {
        use std::os::unix::ffi::OsStringExt;
        let get = |name: &str| (name == "PANEL_HOSTNAME").then(|| OsString::from_vec(vec![0xff]));
        let error = Settings::from_env(get).unwrap_err();
        assert_eq!(error.variable, "PANEL_HOSTNAME");
    }
}
