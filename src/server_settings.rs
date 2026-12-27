//! The server settings an owner may change on the Settings page. The
//! entrypoint reads them from the panel's settings file beneath the
//! environment, so a setting the environment gives is never the panel's,
//! and at every start it records where each setting came from. The helper
//! checks a value with the rules the entrypoint applies before storing it.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::files;
use crate::guard;
use crate::net::Network;
use crate::serverconf::ServerConfig;

/// The kind of value a setting takes, which sets how a value is checked
/// and how the page shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `true` or `false`.
    Switch,
    /// A whole number of the unit named: a unit symbol for a measure, as
    /// "s", or a noun for a count, as "clients".
    Number(&'static str),
    /// A whole number of at least 1 of the unit named, as for `Number`.
    Positive(&'static str),
    /// A bandwidth limit, typed in Mbps and stored in bytes per second, the
    /// variable's own unit.
    Rate,
    /// One line of text without double quotes or backslashes.
    Text,
    /// An `http://` or `https://` address without spaces, double quotes or
    /// backslashes, in which ocserv puts the user's name for `%{U}` and the
    /// group's for `%{G}`.
    Url,
    /// Groups separated by commas, each optionally followed straight away by
    /// the name the sign-in form shows, in brackets.
    GroupChoices,
    /// Servers separated by commas, each a host name or address with an
    /// optional port, optionally followed straight away by the name users
    /// see, in brackets; see anyconnect.rs.
    Servers,
    /// A secret, without spaces or control characters, which the page never
    /// shows: an empty field keeps the stored one.
    Secret,
    /// A host name or address with an optional port; an IPv6 address goes in
    /// brackets.
    HostPort,
    /// A host name, not an address, without a port; stored in lowercase.
    HostName,
    /// An `https://` address with a host, without spaces, double quotes or
    /// backslashes.
    Https,
    /// Letters, digits, dots, underscores, colons and hyphens.
    Identifier,
    /// The path of a file under /config, without `..`, spaces, double quotes
    /// or backslashes; the entrypoint reads the file at start.
    ConfigPath,
    /// IP addresses separated by commas; at least one.
    Addresses,
    /// Domain names separated by commas.
    Domains,
    /// Domain names separated by spaces.
    SearchDomains,
    /// Networks separated by commas, as `address/prefix` or
    /// `address/netmask`.
    Routes,
    /// A TCP port, from 1 to 65535.
    Port,
    /// Networks separated by commas, each an address or `address/prefix`,
    /// as the panel's own network settings take them.
    Networks,
    /// One of the values listed, each with the label the page shows.
    Choice(&'static [(&'static str, &'static str)]),
    /// Rule families separated by commas, each the first two words of its
    /// rules' messages, as ET INFO; the page offers the families of the
    /// rules in force as checkboxes.
    Families,
    /// Rule families separated by commas, each with what its rules' matches
    /// do, as ET MALWARE=block; the page offers a choice for each family of
    /// the rules in force.
    FamilyActions,
}

/// A setting the Settings page offers: the variable the entrypoint reads,
/// the kind of value it takes, the section of the page and its label there.
pub struct Spec {
    pub name: &'static str,
    pub kind: Kind,
    pub section: &'static str,
    pub label: &'static str,
}

const fn spec(name: &'static str, kind: Kind, section: &'static str, label: &'static str) -> Spec {
    Spec {
        name,
        kind,
        section,
        label,
    }
}

impl Spec {
    /// The id of the setting's input on the Settings page.
    pub fn field_id(&self) -> String {
        format!("s-{}", self.name.to_ascii_lowercase().replace('_', "-"))
    }

    /// The id of the block containing the setting's label, input and hint.
    pub fn field_anchor(&self) -> String {
        format!("{}-field", self.field_id())
    }
}

/// The Settings page's tab for the section `title`: its words, lowercase,
/// between hyphens.
pub fn section_slug(title: &str) -> String {
    title
        .to_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

const SECONDS: Kind = Kind::Number("s");

/// The settings in the order the page shows them; the same variables as
/// PANEL_SETTINGS in docker-openconnect's settings.sh, which its tests check
/// against what `ocpanel panel-settings` prints.
pub const SPECS: &[Spec] = &[
    spec("DNS_SERVERS", Kind::Addresses, "DNS", "DNS servers"),
    spec(
        "SPLIT_DNS_DOMAINS",
        Kind::Domains,
        "DNS",
        "Domains resolved through the VPN only",
    ),
    spec(
        "DEFAULT_DOMAIN",
        Kind::SearchDomains,
        "DNS",
        "Search domains",
    ),
    spec(
        "TUNNEL_ALL_DNS",
        Kind::Switch,
        "DNS",
        "Send every DNS query through the tunnel",
    ),
    spec(
        "PROXY_PAC_URL",
        Kind::Url,
        "Web proxy",
        "Proxy auto-config (PAC) URL",
    ),
    spec("BANNER", Kind::Text, "Messages", "Message after connecting"),
    spec(
        "PRE_LOGIN_BANNER",
        Kind::Text,
        "Messages",
        "Message before signing in",
    ),
    spec(
        "MAX_CLIENTS",
        Kind::Number("clients"),
        "Connections",
        "Most clients at once",
    ),
    spec(
        "MAX_SAME_CLIENTS",
        Kind::Number("sessions"),
        "Connections",
        "Most sessions per user",
    ),
    spec(
        "IDLE_TIMEOUT",
        SECONDS,
        "Connections",
        "Disconnect after idle",
    ),
    spec(
        "MOBILE_IDLE_TIMEOUT",
        SECONDS,
        "Connections",
        "Disconnect phones after idle",
    ),
    spec("SESSION_TIMEOUT", SECONDS, "Connections", "Longest session"),
    spec("AUTH_TIMEOUT", SECONDS, "Connections", "Time to sign in"),
    spec(
        "COOKIE_TIMEOUT",
        SECONDS,
        "Connections",
        "Time to reconnect without signing in",
    ),
    spec(
        "SAVE_SESSIONS",
        Kind::Switch,
        "Connections",
        "Keep users signed in through a restart",
    ),
    spec(
        "PACKET_BURSTS",
        Kind::Switch,
        "Connections",
        "Pass packets in bursts",
    ),
    spec(
        "DYNAMIC_DNS",
        Kind::Switch,
        "Connections",
        "Look up the server's name on every reconnect (dynamic DNS)",
    ),
    spec("KEEPALIVE", SECONDS, "Connections", "Keepalive"),
    spec("DPD", SECONDS, "Connections", "Dead peer detection"),
    spec(
        "MOBILE_DPD",
        SECONDS,
        "Connections",
        "Dead peer detection for phones",
    ),
    spec(
        "SWITCH_TO_TCP_TIMEOUT",
        SECONDS,
        "Connections",
        "Fall back to TCP after UDP is silent",
    ),
    spec("MTU", Kind::Number("B"), "Connections", "MTU"),
    spec(
        "RX_DATA_PER_SEC",
        Kind::Rate,
        "Connections",
        "Upload limit per user",
    ),
    spec(
        "TX_DATA_PER_SEC",
        Kind::Rate,
        "Connections",
        "Download limit per user",
    ),
    spec(
        "MAX_BAN_SCORE",
        Kind::Number("points"),
        "Bans",
        "Ban an address at",
    ),
    spec("BAN_TIME", SECONDS, "Bans", "Ban for"),
    spec("BAN_RESET_TIME", SECONDS, "Bans", "Forget points after"),
    spec(
        "BAN_POINTS_WRONG_PASSWORD",
        Kind::Number("points"),
        "Bans",
        "Points for a wrong password",
    ),
    spec(
        "RATE_LIMIT_MS",
        Kind::Number("ms"),
        "Bans",
        "Accept a new connection every",
    ),
    spec(
        "PROXY_PROTOCOL",
        Kind::Switch,
        "Load balancer",
        "PROXY protocol from a load balancer",
    ),
    spec(
        "SERVER_DRAIN_MS",
        Kind::Number("ms"),
        "Load balancer",
        "On stop, refuse new connections and wait",
    ),
    spec(
        "BACKUP_SERVERS",
        Kind::Servers,
        "Cisco clients",
        "Backup servers",
    ),
    spec(
        "AUTH_MODE",
        Kind::Choice(&[
            ("password", "Password"),
            ("certificate", "Certificate"),
            ("both", "Password and certificate"),
            ("either", "Password or certificate"),
        ]),
        "Sign-in",
        "How VPN users sign in",
    ),
    spec(
        "SIGN_IN_GROUPS",
        Kind::GroupChoices,
        "Groups at sign-in",
        "Groups offered at sign-in",
    ),
    spec(
        "GROUP_BY_URL",
        Kind::Switch,
        "Groups at sign-in",
        "Connect to a group at the server's address plus its name",
    ),
    spec(
        "DTLS",
        Kind::Switch,
        "Tunnel and firewall",
        "UDP channel (DTLS)",
    ),
    spec(
        "TUNNEL_MODE",
        Kind::Choice(&[
            ("all", "Every network"),
            ("split-include", "Only the listed networks"),
        ]),
        "Tunnel and firewall",
        "Tunnel mode",
    ),
    spec(
        "TUNNEL_ROUTES",
        Kind::Routes,
        "Tunnel and firewall",
        "Networks through the tunnel",
    ),
    spec(
        "NO_ROUTES",
        Kind::Routes,
        "Tunnel and firewall",
        "Networks kept out of the tunnel",
    ),
    spec(
        "RESTRICT_TO_ROUTES",
        Kind::Choice(&[
            ("auto", "Automatic"),
            ("true", "Always"),
            ("false", "Never"),
        ]),
        "Tunnel and firewall",
        "Restrict clients to their routes",
    ),
    spec(
        "NAT",
        Kind::Switch,
        "Tunnel and firewall",
        "Translate client addresses (NAT)",
    ),
    spec(
        "CISCO_COMPAT",
        Kind::Switch,
        "Tunnel and firewall",
        "Cisco client compatibility",
    ),
    spec(
        "FIPS_MODE",
        Kind::Switch,
        "Tunnel and firewall",
        "FIPS mode",
    ),
    spec(
        "LOG_LEVEL",
        Kind::Choice(&[
            ("0", "Default"),
            ("1", "Basic"),
            ("2", "Information"),
            ("3", "Debugging"),
            ("4", "HTTP"),
            ("8", "Sensitive data"),
            ("9", "TLS"),
        ]),
        "Tunnel and firewall",
        "Log level",
    ),
    spec(
        crate::domains::MINUTES,
        Kind::Positive("min"),
        DOMAIN_NAMES,
        "Look up single names every",
    ),
    spec(
        crate::domains::ADDRESSES,
        Kind::Positive("addresses"),
        DOMAIN_NAMES,
        "Most addresses kept",
    ),
    spec("RADIUS_SERVER", Kind::HostPort, "RADIUS", "RADIUS server"),
    spec("RADIUS_SECRET", Kind::Secret, "RADIUS", "Shared secret"),
    spec(
        "RADIUS_SIGN_IN",
        Kind::Switch,
        "RADIUS",
        "Check VPN users' passwords with it",
    ),
    spec(
        "RADIUS_ACCOUNTING",
        Kind::Switch,
        "RADIUS",
        "Send it each session's accounting",
    ),
    spec(
        "RADIUS_NAS_IDENTIFIER",
        Kind::Identifier,
        "RADIUS",
        "NAS identifier",
    ),
    spec(
        "RADIUS_TIMEOUT",
        Kind::Positive("s"),
        "RADIUS",
        "Wait for each reply",
    ),
    spec(
        "RADIUS_RETRIES",
        Kind::Number("times"),
        "RADIUS",
        "Send a request again",
    ),
    spec(
        "OIDC_ISSUER",
        Kind::Https,
        SINGLE_SIGN_ON,
        "Provider's issuer",
    ),
    spec("OIDC_CLIENT_ID", Kind::Text, SINGLE_SIGN_ON, "Client ID"),
    spec(
        "OIDC_CLIENT_SECRET",
        Kind::Secret,
        SINGLE_SIGN_ON,
        "Client secret",
    ),
    spec(
        "OIDC_REDIRECT_URI",
        Kind::Https,
        SINGLE_SIGN_ON,
        "Redirect URI",
    ),
    spec(
        "OIDC_USER_CLAIM",
        Kind::Identifier,
        SINGLE_SIGN_ON,
        "Claim that names the user",
    ),
    spec(
        "OIDC_GROUPS_CLAIM",
        Kind::Identifier,
        SINGLE_SIGN_ON,
        "Claim that lists the groups",
    ),
    spec(
        "OIDC_CA_FILE",
        Kind::ConfigPath,
        SINGLE_SIGN_ON,
        "Provider's CA certificate file",
    ),
    spec(
        "OIDC_UNREACHABLE",
        Kind::Choice(&[
            ("passwords", "Start with passwords only"),
            ("wait", "Wait for the provider"),
            ("stop", "Stop the container"),
        ]),
        SINGLE_SIGN_ON,
        "When the provider does not respond at start",
    ),
    spec(
        crate::devicecheck::CLOUD,
        Kind::Choice(crate::devicecheck::Cloud::CHOICES),
        DEVICE_CHECK,
        "Microsoft cloud",
    ),
    spec(
        crate::devicecheck::TENANT,
        Kind::Identifier,
        DEVICE_CHECK,
        "Directory (tenant) ID",
    ),
    spec(
        crate::devicecheck::CLIENT_ID,
        Kind::Identifier,
        DEVICE_CHECK,
        "Application (client) ID",
    ),
    spec(
        crate::devicecheck::CLIENT_SECRET,
        Kind::Secret,
        DEVICE_CHECK,
        "Client secret",
    ),
    spec(
        crate::devicecheck::MINUTES,
        Kind::Positive("min"),
        DEVICE_CHECK,
        "Time between device checks",
    ),
    spec(
        "DDNS_PROVIDER",
        Kind::Choice(&[
            ("", "Off"),
            ("cloudflare", "Cloudflare"),
            ("duckdns", "DuckDNS"),
        ]),
        DDNS,
        "Keep the name current at",
    ),
    spec("DDNS_NAME", Kind::HostName, DDNS, "Name"),
    spec("DDNS_TOKEN", Kind::Secret, DDNS, "Token"),
    spec("DDNS_ZONE_ID", Kind::Identifier, DDNS, "Cloudflare zone ID"),
    spec("METRICS_PORT", Kind::Port, METRICS, "Plain metrics port"),
    spec(
        "METRICS_NETWORKS",
        Kind::Networks,
        METRICS,
        "Networks that may connect to it",
    ),
    spec(
        "METRICS_PER_USER",
        Kind::Switch,
        METRICS,
        "Each user's sessions and bytes",
    ),
    spec(
        "IDS_ENABLED",
        Kind::Switch,
        INTRUSION_DETECTION,
        "Watch the tunnels' traffic with Suricata",
    ),
    spec(
        "IDS_ALERT_PRIORITY",
        Kind::Choice(&[
            ("1", "1, the most severe"),
            ("2", "1 and 2"),
            ("3", "1 to 3"),
            ("4", "1 to 4"),
        ]),
        INTRUSION_DETECTION,
        "Priorities sent to the alert channels",
    ),
    spec(
        "IDS_SKIP_FAMILIES",
        Kind::Families,
        INTRUSION_DETECTION,
        "Rule families kept off the alert channels",
    ),
    spec(
        "IDS_GROUP_MINUTES",
        Kind::Number("min"),
        INTRUSION_DETECTION,
        "Count an alert's repeats for",
    ),
    spec(
        "IDS_ACTIONS",
        Kind::FamilyActions,
        INTRUSION_DETECTION,
        "What each rule family does",
    ),
    spec(
        "IDS_UNCHECKED",
        Kind::Choice(&[("pass", "Let them pass"), ("drop", "Drop them")]),
        INTRUSION_DETECTION,
        "Packets Suricata cannot check",
    ),
    spec(
        "IDS_UNCHECKED_SERVER",
        Kind::Choice(&[("pass", "Let it pass"), ("drop", "Drop it")]),
        INTRUSION_DETECTION,
        "VPN traffic to this server while Suricata is not running",
    ),
    spec(
        guard::ACTION,
        Kind::Choice(guard::Action::CHOICES),
        ATTACK_PROTECTION,
        "When many sign-ins fail",
    ),
    spec(
        guard::FAILURES,
        Kind::Positive("sign-ins"),
        ATTACK_PROTECTION,
        "Failed sign-ins that count as an attack",
    ),
    spec(
        guard::MINUTES,
        Kind::Number("min"),
        ATTACK_PROTECTION,
        "The first lockdown lasts",
    ),
    spec(
        guard::RECORDING_DAYS,
        Kind::Positive("days"),
        ATTACK_PROTECTION,
        "Recording before the first lockdown",
    ),
    spec(
        guard::KNOWN,
        Kind::Choice(guard::Known::CHOICES),
        ATTACK_PROTECTION,
        "Networks known for an account",
    ),
    spec(
        guard::KNOWN_DAYS,
        Kind::Positive("days"),
        ATTACK_PROTECTION,
        "A network stays known for",
    ),
    spec(
        guard::ACCOUNT_FAILURES,
        Kind::Number("sign-ins"),
        ATTACK_PROTECTION,
        "Failed sign-ins that lock one account",
    ),
    spec(
        guard::GUESSED,
        Kind::Choice(guard::OnGuess::CHOICES),
        ATTACK_PROTECTION,
        "The right password for a locked account",
    ),
    spec(
        guard::DOUBLE,
        Kind::Switch,
        ATTACK_PROTECTION,
        "Make each repeated lock twice as long",
    ),
    spec(
        guard::LOCK_HOURS,
        Kind::Positive("h"),
        ATTACK_PROTECTION,
        "A repeated lock lasts at most",
    ),
    spec(
        guard::BLOCK_DAYS,
        Kind::Positive("days"),
        ATTACK_PROTECTION,
        "A repeated block at the firewall lasts at most",
    ),
    spec(
        guard::SIGNALS,
        Kind::Switch,
        ATTACK_PROTECTION,
        "Act on what other servers see",
    ),
    spec(
        "BACKUP_MAX_MB",
        Kind::Positive("MB"),
        BACKUPS,
        "Largest backup",
    ),
    spec(
        "BACKUP_UNPACKED_MAX_MB",
        Kind::Positive("MB"),
        BACKUPS,
        "Most a backup unpacks to",
    ),
    spec(
        "BACKUP_PASSPHRASE_MIN_LENGTH",
        Kind::Positive("characters"),
        BACKUPS,
        "Shortest passphrase",
    ),
    spec(
        "BACKUP_WORK_FACTOR",
        Kind::Choice(&[
            ("15", "2¹⁵, 32 MB of memory"),
            ("16", "2¹⁶, 64 MB of memory"),
            ("17", "2¹⁷, 128 MB of memory"),
            ("18", "2¹⁸, 256 MB of memory"),
            ("19", "2¹⁹, 512 MB of memory"),
            ("20", "2²⁰, 1 GB of memory"),
            ("21", "2²¹, 2 GB of memory"),
            ("22", "2²², 4 GB of memory"),
        ]),
        BACKUPS,
        "Passphrase work factor",
    ),
    spec(
        "QUOTA_PERIODS",
        Kind::Choice(&[
            ("calendar", "Calendar days and months"),
            ("rolling", "The last 24 hours and 30 days"),
        ]),
        QUOTAS,
        "Periods",
    ),
    spec(
        "QUOTA_COUNTS",
        Kind::Choice(&[
            ("both", "Download and upload"),
            ("download", "Download only"),
            ("upload", "Upload only"),
        ]),
        QUOTAS,
        "What counts",
    ),
    spec(
        "QUOTA_WARN_PERCENT",
        Kind::Positive("%"),
        QUOTAS,
        "Alert at",
    ),
    spec(
        "ONBOARDING_LINK_HOURS",
        Kind::Positive("h"),
        ONBOARDING,
        "Setup links last",
    ),
    spec(
        "ONBOARDING_EMAIL_KIT",
        Kind::Switch,
        ONBOARDING,
        "Email the kit while the user portal is off",
    ),
    spec(
        "GOOGLE_PULL_MINUTES",
        Kind::Positive("min"),
        ONBOARDING,
        "Pull Google Workspace groups every",
    ),
    spec(
        "PORTAL_CONNECTIONS_KEEP_ALIVE",
        Kind::Switch,
        USER_PORTAL,
        "Open terminals, desktops and file pages keep the portal session alive",
    ),
    spec(
        "OIDC_KEY_ROTATION_DAYS",
        Kind::Positive("days"),
        USER_PORTAL,
        "Replace the single sign-on key every",
    ),
    spec(
        "PORTAL_APPS_DOMAIN",
        Kind::HostName,
        USER_PORTAL,
        "Domain for web apps",
    ),
    spec(
        "PORTAL_UPLOAD_MAX_MB",
        Kind::Number("MB"),
        USER_PORTAL,
        "Largest uploaded file",
    ),
    spec(
        "PORTAL_APPS_VIEW",
        Kind::Choice(&[
            ("icons", "Icons"),
            ("list", "List"),
            ("details", "Details"),
            ("panels", "Panels"),
        ]),
        USER_PORTAL,
        "The Apps page opens in",
    ),
    spec(
        "PORTAL_APPS_ICONS",
        Kind::Switch,
        USER_PORTAL,
        "Offer the Icons view",
    ),
    spec(
        "PORTAL_APPS_LIST",
        Kind::Switch,
        USER_PORTAL,
        "Offer the List view",
    ),
    spec(
        "PORTAL_APPS_DETAILS",
        Kind::Switch,
        USER_PORTAL,
        "Offer the Details view",
    ),
    spec(
        "PORTAL_APPS_PANELS",
        Kind::Switch,
        USER_PORTAL,
        "Offer the Panels view",
    ),
];

/// The Settings page's section for the domain names in the firewall's rules.
pub const DOMAIN_NAMES: &str = "Domain names in rules";

/// The Settings page's section for data allowances and last days, which
/// each user's and group's settings page sets.
pub const QUOTAS: &str = "Quotas";

/// The Settings page's section for onboarding VPN users by email, which
/// adding a user and resetting a password offer.
pub const ONBOARDING: &str = "Onboarding";

/// The Settings page's section for the user portal's terminals and
/// desktops.
pub const USER_PORTAL: &str = "User portal";

/// The Settings page's section for backups, whose tab also makes and
/// restores them.
pub const BACKUPS: &str = "Backups";

/// The Settings page's section for the OIDC browser login.
pub const SINGLE_SIGN_ON: &str = "Single sign-on (OIDC)";

/// The Settings page's section for the check of VPN users' devices in
/// Microsoft Entra ID, whose tab also sets the devices' CA and lists the
/// devices.
pub const DEVICE_CHECK: &str = "Device check";

/// The Settings page's section for keeping a name's DNS records on the
/// server's public addresses, whose tab also shows the last check of them
/// and of the VPN's name.
pub const DDNS: &str = "Dynamic DNS";

/// The Settings page's section for the Prometheus metrics, whose tab also
/// lists the tokens that let a scraper read them.
pub const METRICS: &str = "Metrics";

/// The Settings page's section for Suricata's intrusion detection on the
/// tunnels' traffic, whose tab also lists the signatures muted from Live
/// events.
pub const INTRUSION_DETECTION: &str = "Intrusion detection";

/// The Settings page's section for what happens when many sign-ins fail,
/// whose state the Bans page's tab of the same name shows.
pub const ATTACK_PROTECTION: &str = "Attack protection";

/// The setting named `name`, if the page offers it.
pub fn spec_of(name: &str) -> Option<&'static Spec> {
    SPECS.iter().find(|spec| spec.name == name)
}

/// When a change applies to ocserv.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Apply {
    /// With a reload, while sessions stay.
    Reload,
    /// At the next container start.
    Start,
}

/// Where the value a setting has came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "by", rename_all = "snake_case")]
pub enum Source {
    Environment,
    Panel,
    Default,
    /// The file or OCSERV_CONF_* variable that sets the ocserv option the
    /// setting becomes.
    Override(String),
    /// The image's ocserv was built without the module the setting needs,
    /// as the default image's without single sign-on.
    Image,
    /// A feature of the image that a plain host does not have.
    Host,
}

impl Source {
    /// Whether the panel may change the setting.
    pub fn is_open(&self) -> bool {
        matches!(self, Source::Panel | Source::Default)
    }

    /// Why the panel may not change the setting, as the Settings page says
    /// it; none when it may.
    pub fn locked_text(&self) -> Option<String> {
        match self {
            Source::Environment => Some("Set by the container's environment.".to_owned()),
            Source::Override(by) => Some(format!("Set by {by}.")),
            Source::Image => Some("Not in this image.".to_owned()),
            Source::Host => Some("Not on this host.".to_owned()),
            Source::Panel | Source::Default => None,
        }
    }
}

/// A setting as the server uses it and as the panel stored it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub name: String,
    pub apply: Apply,
    pub source: Source,
    /// The value the server uses; empty when the setting is unset or
    /// overridden.
    pub running: String,
    /// The value the panel stored, which waits for the next start when it
    /// differs from `running` and `apply` is `Start`.
    pub stored: Option<String>,
}

impl Setting {
    /// Whether the stored value waits for the next start; never for a
    /// setting the panel may not change, whose stored value never applies.
    pub fn pending(&self) -> bool {
        self.apply == Apply::Start
            && self.source.is_open()
            && match &self.stored {
                Some(stored) => *stored != self.running,
                None => self.source == Source::Panel,
            }
    }
}

/// One line of the state the entrypoint writes at start.
pub type StateLine = (String, Apply, Source, String);

/// The state the entrypoint wrote at start: one line per setting with its
/// name, when a change applies, its source and its value, separated by
/// tabs. None when there is no file, as when the server runs an operator's
/// own configuration file.
pub fn read_state(path: &Path) -> Result<Option<Vec<StateLine>>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let mut state = Vec::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let fields: Vec<&str> = line.splitn(4, '\t').collect();
        let [name, apply, source, value] = fields[..] else {
            return Err(format!("{}: '{line}' has too few fields", path.display()));
        };
        let apply = match apply {
            "reload" => Apply::Reload,
            "start" => Apply::Start,
            other => {
                return Err(format!(
                    "{}: '{other}' is not reload or start",
                    path.display()
                ));
            }
        };
        let source = match source {
            "environment" => Source::Environment,
            "panel" => Source::Panel,
            "default" => Source::Default,
            "image" => Source::Image,
            "host" => Source::Host,
            other => Source::Override(other.to_owned()),
        };
        state.push((name.to_owned(), apply, source, value.to_owned()));
    }
    Ok(Some(state))
}

/// Writes `record` in the form `read_state` reads.
pub fn write_state(path: &Path, record: &[StateLine]) -> Result<(), String> {
    let mut text = String::new();
    for (name, apply, source, value) in record {
        let apply = match apply {
            Apply::Reload => "reload",
            Apply::Start => "start",
        };
        let source = match source {
            Source::Environment => "environment",
            Source::Panel => "panel",
            Source::Default => "default",
            Source::Image => "image",
            Source::Host => "host",
            Source::Override(by) => by.as_str(),
        };
        text.push_str(&format!("{name}\t{apply}\t{source}\t{value}\n"));
    }
    fs::write(path, text).map_err(|error| format!("{}: {error}", path.display()))
}

/// The values the panel stored, by setting.
pub fn read_stored(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let mut stored = BTreeMap::new();
    for line in text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let Some((name, value)) = line.split_once('=') else {
            return Err(format!("{}: '{line}' has no equals sign", path.display()));
        };
        if spec_of(name).is_none() {
            return Err(format!(
                "{}: {name} is not a setting the panel manages",
                path.display()
            ));
        }
        stored.insert(name.to_owned(), value.to_owned());
    }
    Ok(stored)
}

/// Replaces the stored values, readable by root only.
pub fn write_stored(path: &Path, stored: &BTreeMap<String, String>) -> Result<(), String> {
    let mut text =
        String::from("# Written by the admin panel; the environment overrides every line.\n");
    for (name, value) in stored {
        text.push_str(&format!("{name}={value}\n"));
    }
    files::write_private(path, text.as_bytes())
}

/// The value of a number setting that `get` reads, checked against its range,
/// and its default while it is unset. The setting is its name, default,
/// lowest and highest value.
pub fn whole(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
    (name, default, low, high): (&str, u64, u64, u64),
) -> Result<u64, String> {
    let text = match get(name)? {
        Some(text) if !text.trim().is_empty() => text,
        Some(_) | None => return Ok(default),
    };
    let value: u64 = text
        .trim()
        .parse()
        .map_err(|error| format!("{name} must be a whole number, not '{text}': {error}"))?;
    if !(low..=high).contains(&value) {
        return Err(format!("{name} must be from {low} to {high}, not {value}"));
    }
    Ok(value)
}

/// The value to store for `value` typed into the field of the setting
/// `spec`, in the form the entrypoint reads, or none for an empty field,
/// which returns the setting to its default.
pub fn check(spec: &Spec, value: &str) -> Result<Option<String>, String> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let name = spec.name;
    let items: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    let checked = match spec.kind {
        Kind::Switch => match value.to_ascii_lowercase().as_str() {
            "true" => "true".to_owned(),
            "false" => "false".to_owned(),
            _ => return Err(format!("{name} must be true or false")),
        },
        Kind::Number(_) | Kind::Positive(_) => {
            if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(format!("{name} must be a whole number"));
            }
            let number = value
                .parse::<u64>()
                .map_err(|error| format!("{name} must be a whole number: {error}"))?;
            if number == 0 && matches!(spec.kind, Kind::Positive(_)) {
                return Err(format!("{name} must be at least 1"));
            }
            value.to_owned()
        }
        Kind::Rate => match crate::overrides::limit(value, name)? {
            Some(bytes) => bytes.to_string(),
            None => return Ok(None),
        },
        Kind::Text => {
            if value.contains(['"', '\\', '\n', '\r', '\t']) {
                return Err(format!(
                    "{name} must not contain double quotes, backslashes, tabs or line breaks"
                ));
            }
            value.to_owned()
        }
        Kind::Url => {
            let rest = value
                .strip_prefix("http://")
                .or_else(|| value.strip_prefix("https://"));
            match rest {
                Some(rest)
                    if !rest.is_empty()
                        && !value
                            .contains(|c: char| c.is_whitespace() || c == '"' || c == '\\') =>
                {
                    value.to_owned()
                }
                Some(_) | None => {
                    return Err(format!(
                        "{name} must be an http:// or https:// address without spaces, double \
                         quotes or backslashes"
                    ));
                }
            }
        }
        Kind::GroupChoices => {
            let groups = sign_in_groups(value)?;
            if groups.is_empty() {
                return Ok(None);
            }
            sign_in_groups_text(&groups)
        }
        Kind::Servers => {
            let servers = crate::anyconnect::parse(value)?;
            if servers.is_empty() {
                return Ok(None);
            }
            crate::anyconnect::text(&servers)
        }
        Kind::Secret => {
            if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(format!(
                    "{name} must not contain spaces, tabs or line breaks"
                ));
            }
            value.to_owned()
        }
        Kind::HostPort => {
            crate::config::VpnAddress::parse(value)
                .map_err(|problem| format!("{name}: {problem}"))?;
            value.to_owned()
        }
        Kind::HostName => crate::config::Host::typed_name(value)
            .map_err(|problem| format!("{name}: {problem}"))?,
        Kind::Https => match value.strip_prefix("https://") {
            Some(rest)
                if !rest.is_empty()
                    && !rest.starts_with('/')
                    && !value.contains(|c: char| c.is_whitespace() || c == '"' || c == '\\') =>
            {
                value.to_owned()
            }
            Some(_) | None => {
                return Err(format!(
                    "{name} must be an https:// address with a host and without spaces, \
                     double quotes or backslashes"
                ));
            }
        },
        Kind::Identifier => {
            if !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
            {
                return Err(format!(
                    "{name} must be letters, digits, dots, underscores, colons and hyphens"
                ));
            }
            value.to_owned()
        }
        Kind::ConfigPath => {
            let inside = value.strip_prefix("/config/").is_some_and(|rest| {
                !rest.is_empty() && !rest.split('/').any(|part| part.is_empty() || part == "..")
            });
            if !inside || value.contains(|c: char| c.is_whitespace() || c == '"' || c == '\\') {
                return Err(format!(
                    "{name} must be the path of a file under /config, without .., spaces, \
                     double quotes or backslashes"
                ));
            }
            value.to_owned()
        }
        Kind::Addresses => {
            for item in &items {
                item.parse::<IpAddr>()
                    .map_err(|error| format!("{name}: '{item}' is not an IP address: {error}"))?;
            }
            items.join(",")
        }
        Kind::Domains => {
            for item in &items {
                if !item
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
                {
                    return Err(format!("{name}: '{item}' is not a domain name"));
                }
            }
            items.join(",")
        }
        Kind::SearchDomains => {
            if !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".- ".contains(&byte))
            {
                return Err(format!("{name} must be domain names separated by spaces"));
            }
            value.split_whitespace().collect::<Vec<_>>().join(" ")
        }
        Kind::Routes => {
            for item in &items {
                check_route(item).map_err(|reason| format!("{name}: {reason}"))?;
            }
            items.join(",")
        }
        Kind::Port => {
            let port = value
                .parse::<u16>()
                .map_err(|error| format!("{name} must be a port from 1 to 65535: {error}"))?;
            if port == 0 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(format!("{name} must be a port from 1 to 65535"));
            }
            port.to_string()
        }
        Kind::Networks => {
            for item in &items {
                Network::parse(item).map_err(|reason| format!("{name}: {reason}"))?;
            }
            items.join(",")
        }
        Kind::Choice(choices) => {
            let lower = value.to_ascii_lowercase();
            if !choices.iter().any(|(choice, _)| *choice == lower) {
                let values: Vec<&str> = choices.iter().map(|(choice, _)| *choice).collect();
                return Err(format!("{name} must be one of {}", values.join(", ")));
            }
            lower
        }
        Kind::Families => crate::ids::families_text(&crate::ids::families(value)?),
        Kind::FamilyActions => crate::ids::actions_text(&crate::ids::actions(value)?),
    };
    Ok((!checked.is_empty()).then_some(checked))
}

/// The bytes ocserv leaves a group's name and the name users see together:
/// it writes each offered group into a 128-byte buffer as
/// `<option value="group">label</option>` and a newline, and cuts off a
/// longer one, which breaks the sign-in form for every user.
const SIGN_IN_OPTION_BYTES: usize = 100;

/// The groups SIGN_IN_GROUPS offers at sign-in, in order, each with the
/// name the sign-in form shows when one is given in brackets. The same
/// entries the entrypoint accepts: a group name the password file can store,
/// with no space before its brackets once trimmed, and no group twice.
pub fn sign_in_groups(text: &str) -> Result<Vec<(String, Option<String>)>, String> {
    let mut groups: Vec<(String, Option<String>)> = Vec::new();
    for entry in text
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let not_an_entry = || {
            format!(
                "SIGN_IN_GROUPS: '{entry}' is not a group name followed by a name in brackets; \
                 commas separate the groups"
            )
        };
        let (name, label) = match entry.split_once('[') {
            Some((name, rest)) => match rest.strip_suffix(']') {
                Some(label) if !label.contains(['[', ']']) => {
                    let label = label.trim();
                    if label.is_empty() {
                        return Err(format!(
                            "SIGN_IN_GROUPS: '{entry}' has no name in its brackets"
                        ));
                    }
                    if label.contains(['"', '\\', '\n', '\r', '\t']) {
                        return Err(format!(
                            "SIGN_IN_GROUPS: the name in '{entry}' must not contain double \
                             quotes, backslashes, tabs or line breaks"
                        ));
                    }
                    (name.trim_end(), Some(label.to_owned()))
                }
                Some(_) | None => return Err(not_an_entry()),
            },
            None if entry.contains(']') => return Err(not_an_entry()),
            None => (entry, None),
        };
        crate::vpnusers::check_name(name, "group name").map_err(|problem| {
            format!("SIGN_IN_GROUPS: '{name}' is not a group name: {problem}")
        })?;
        if groups.iter().any(|(known, _)| known == name) {
            return Err(format!("SIGN_IN_GROUPS names the group '{name}' twice"));
        }
        let shown = match &label {
            Some(label) => label.len(),
            None => name.len(),
        };
        let bytes = name.len() + shown;
        if bytes > SIGN_IN_OPTION_BYTES {
            return Err(format!(
                "SIGN_IN_GROUPS: '{entry}' is too long for ocserv's sign-in form: a group's name \
                 and the name users see may take {SIGN_IN_OPTION_BYTES} bytes together, a group \
                 shown by its own name counting it twice, and these take {bytes}"
            ));
        }
        groups.push((name.to_owned(), label));
    }
    Ok(groups)
}

/// The groups in the form SIGN_IN_GROUPS takes.
pub fn sign_in_groups_text(groups: &[(String, Option<String>)]) -> String {
    groups
        .iter()
        .map(|(name, label)| match label {
            Some(label) => format!("{name}[{label}]"),
            None => name.clone(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Checks a route given as `address/prefix` or IPv4 `address/netmask`.
fn check_route(route: &str) -> Result<(), String> {
    let Some((address, mask)) = route.split_once('/') else {
        return Err(format!("'{route}' needs a prefix or a netmask"));
    };
    if !mask.contains('.') {
        return Network::parse(route).map(|_network| ());
    }
    address
        .parse::<Ipv4Addr>()
        .map_err(|error| format!("'{route}' is not a route: {error}"))?;
    let bits = u32::from(
        mask.parse::<Ipv4Addr>()
            .map_err(|error| format!("'{route}' has no valid netmask: {error}"))?,
    );
    if bits.leading_ones() + bits.trailing_zeros() != 32 {
        return Err(format!(
            "'{route}' has no valid netmask: its ones are not contiguous"
        ));
    }
    Ok(())
}

/// Where the entrypoint's record of the settings and the panel's stored
/// values live.
pub struct Files {
    /// The entrypoint's record of each setting at start, rewritten when a
    /// reload applies stored values.
    pub state: PathBuf,
    /// The values the panel stored, which the entrypoint reads at start.
    pub stored: PathBuf,
}

/// Builds the server's configuration again from the stored settings.
pub trait Renderer: Send {
    /// Writes the configuration to `config` and the settings' record to
    /// `state`, keeping the settings that wait for the next start at the
    /// values the server started with.
    fn render(&mut self, config: &Path, state: &Path) -> Result<(), String>;

    /// Whether the configuration is edited in place, as an admin's own
    /// ocserv.conf on a plain host: every build is installed, with the
    /// file it replaces kept beside it, since no start builds it again.
    fn in_place(&self) -> bool {
        false
    }

    /// Writes the record again after ocserv restarted with the
    /// configuration as it is, so no setting waits any longer. Nothing to
    /// do for a configuration a start builds again.
    fn restarted(&mut self) -> Result<(), String> {
        Ok(())
    }

    /// Gives a configuration that is edited in place the options for saved
    /// sessions and packet bursts when the host's ocserv has them, as after
    /// an update, and removes them when it lacks them. Returns whether the
    /// configuration changed; a problem goes to the log.
    fn place_options(&mut self) -> bool {
        false
    }

    /// Whether the ocserv that runs with the configuration has the option
    /// `option`. The image's has every option ocpanel sets.
    fn has_option(&self, _option: &str) -> Result<bool, String> {
        Ok(true)
    }

    /// Why the GnuTLS of the ocserv that runs with the configuration cannot
    /// run in FIPS mode; none where it can, as the image's.
    fn fips_refusal(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
}

/// The entrypoint's own builder, which ocserv checks the result of.
#[cfg(unix)]
pub struct System;

#[cfg(unix)]
impl Renderer for System {
    fn render(&mut self, config: &Path, state: &Path) -> Result<(), String> {
        let text = |path: &Path| {
            path.to_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{} is not a UTF-8 path", path.display()))
        };
        let ran = crate::command::run(
            "/usr/local/libexec/ocserv-docker/render-config",
            &[&text(config)?, &text(state)?],
            &[],
        )?;
        if ran.status.success() {
            return Ok(());
        }
        Err(ran.failed("the server's configuration could not be built"))
    }
}

/// A builder for the tests and the development server: the configuration
/// stays as it is, apart from the devices' CA, and the record takes the
/// stored values the way the entrypoint would.
#[cfg(any(test, debug_assertions))]
pub struct Fake {
    /// The record at start.
    pub start: Vec<StateLine>,
    pub config: PathBuf,
    pub stored: PathBuf,
    /// The certificate of the devices' CA, which the configuration names
    /// while the file exists.
    pub device_ca: PathBuf,
}

#[cfg(any(test, debug_assertions))]
impl Renderer for Fake {
    fn render(&mut self, config: &Path, state: &Path) -> Result<(), String> {
        let stored = read_stored(&self.stored)?;
        let record: Vec<StateLine> = self
            .start
            .iter()
            .map(|(name, apply, source, value)| {
                let (source, value) = match stored.get(name) {
                    Some(stored) if source.is_open() && *apply == Apply::Reload => {
                        (Source::Panel, stored.clone())
                    }
                    Some(_) | None => (source.clone(), value.clone()),
                };
                (name.clone(), *apply, source, value)
            })
            .collect();
        let text = fs::read_to_string(&self.config)
            .map_err(|error| format!("{}: {error}", self.config.display()))?;
        let text = crate::host_config::with_device_ca(&text, &self.device_ca)?;
        fs::write(config, text).map_err(|error| format!("{}: {error}", config.display()))?;
        write_state(state, &record)
    }
}

/// The ocserv options that a reload does not change; a new configuration
/// that differs in any of them waits for the next start.
const NOT_RELOADED: &[&str] = &[
    "auth",
    "enable-auth",
    "acct",
    "listen-host",
    "udp-listen-host",
    "listen-netns",
    "tcp-port",
    "udp-port",
    "run-as-user",
    "run-as-group",
    "occtl-socket-file",
    "socket-file",
    "chroot-dir",
    "server-cert",
    "server-key",
    "dh-params",
    "pin-file",
    "srk-pin-file",
    "key-pin",
    "srk-pin",
    "ca-cert",
    "sec-mod-scale",
    "server-stats-reset-time",
    "pid-file",
    "log-level",
    "syslog-facility",
];

/// Builds the configuration again with `renderer`, beside `config` and the
/// settings' record `state`, and installs both when a reload applies every
/// option that changed, or always when the renderer edits in place, then
/// keeping the file it replaces as `.conf.previous` when anything changed.
/// Returns the options that changed and whether it installed them.
pub fn rebuild(
    renderer: &mut dyn Renderer,
    config: &Path,
    state: &Path,
) -> Result<(Vec<String>, bool), String> {
    let next_config = config.with_extension("conf.next");
    let next_state = state.with_extension("next");
    renderer.render(&next_config, &next_state)?;
    let running = ServerConfig::read(config)?;
    let next = ServerConfig::read(&next_config)?;
    let (changed, reloadable) = difference(&running, &next);
    let in_place = renderer.in_place();
    if !reloadable && !in_place {
        for path in [&next_config, &next_state] {
            fs::remove_file(path).map_err(|error| format!("{}: {error}", path.display()))?;
        }
        return Ok((changed, false));
    }
    if in_place && !changed.is_empty() {
        let previous = config.with_extension("conf.previous");
        fs::copy(config, &previous).map_err(|error| format!("{}: {error}", previous.display()))?;
    }
    fs::rename(&next_config, config).map_err(|error| format!("{}: {error}", config.display()))?;
    fs::rename(&next_state, state).map_err(|error| format!("{}: {error}", state.display()))?;
    Ok((changed, true))
}

/// Whether a reload applies a change to the ocserv option `option`.
pub fn reloads(option: &str) -> bool {
    !NOT_RELOADED.contains(&option)
}

/// The options whose values differ between two configurations, and
/// whether a reload applies every one of them.
pub fn difference(running: &ServerConfig, next: &ServerConfig) -> (Vec<String>, bool) {
    let mut names: Vec<&str> = running.names().chain(next.names()).collect();
    names.sort_unstable();
    names.dedup();
    let changed: Vec<String> = names
        .into_iter()
        .filter(|name| running.values(name) != next.values(name))
        .map(str::to_owned)
        .collect();
    let reloadable = changed
        .iter()
        .all(|name| !NOT_RELOADED.contains(&name.as_str()));
    (changed, reloadable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn checked(name: &str, value: &str) -> Result<Option<String>, String> {
        check(spec_of(name).unwrap(), value)
    }

    #[test]
    fn values_are_checked_and_normalized_like_the_entrypoint_does() {
        assert_eq!(
            checked("DNS_SERVERS", " 10.0.0.53 , fd00::53,").unwrap(),
            Some("10.0.0.53,fd00::53".to_owned())
        );
        assert!(checked("DNS_SERVERS", "dns.example.com").is_err());
        assert_eq!(checked("IDLE_TIMEOUT", "").unwrap(), None);
        assert!(checked("IDLE_TIMEOUT", "-5").is_err());
        assert!(checked("IDLE_TIMEOUT", "99999999999999999999999").is_err());
        assert_eq!(checked("NAT", "False").unwrap(), Some("false".to_owned()));
        assert!(checked("NAT", "maybe").is_err());
        assert!(checked("BANNER", "say \"hi\"").is_err());
        assert_eq!(
            checked("PROXY_PAC_URL", " https://proxy.example.com/%{U}.pac ").unwrap(),
            Some("https://proxy.example.com/%{U}.pac".to_owned())
        );
        assert!(checked("PROXY_PAC_URL", "proxy.example.com/proxy.pac").is_err());
        assert!(checked("PROXY_PAC_URL", "http://").is_err());
        assert!(checked("PROXY_PAC_URL", "http://proxy example.com/").is_err());
        assert!(checked("PROXY_PAC_URL", "http://proxy.example.com/\"x\"").is_err());
        assert_eq!(
            checked("SIGN_IN_GROUPS", " staff [Staff network] , guests").unwrap(),
            Some("staff[Staff network],guests".to_owned())
        );
        assert_eq!(checked("SIGN_IN_GROUPS", " , ").unwrap(), None);
        assert!(checked("SIGN_IN_GROUPS", "-staff").is_err());
        assert!(checked("SIGN_IN_GROUPS", "staff[Staff").is_err());
        assert!(checked("SIGN_IN_GROUPS", "staff]").is_err());
        assert!(checked("SIGN_IN_GROUPS", "staff[]").is_err());
        assert!(checked("SIGN_IN_GROUPS", "staff,staff[Staff]").is_err());
        assert!(checked("SIGN_IN_GROUPS", "staff[say \"hi\"]").is_err());
        let fifty = "g".repeat(50);
        assert_eq!(
            checked("SIGN_IN_GROUPS", &fifty).unwrap(),
            Some(fifty.clone())
        );
        assert!(checked("SIGN_IN_GROUPS", &"g".repeat(51)).is_err());
        let labelled = format!("{fifty}[{}]", "l".repeat(50));
        assert_eq!(
            checked("SIGN_IN_GROUPS", &labelled).unwrap(),
            Some(labelled.clone())
        );
        assert!(checked("SIGN_IN_GROUPS", &format!("{fifty}[{}]", "l".repeat(51))).is_err());
        assert_eq!(
            checked("GROUP_BY_URL", "TRUE").unwrap(),
            Some("true".to_owned())
        );
        assert!(checked("BANNER", "one\ttwo").is_err());
        assert_eq!(
            checked("TUNNEL_ROUTES", "10.0.0.0/255.0.0.0, 192.168.1.0/24").unwrap(),
            Some("10.0.0.0/255.0.0.0,192.168.1.0/24".to_owned())
        );
        assert!(checked("TUNNEL_ROUTES", "10.0.0.0/255.0.255.0").is_err());
        assert!(checked("TUNNEL_ROUTES", "10.0.0.0").is_err());
        assert!(checked("SPLIT_DNS_DOMAINS", "corp.example.com, bad domain").is_err());
        assert_eq!(
            checked("DEFAULT_DOMAIN", "a.example  b.example").unwrap(),
            Some("a.example b.example".to_owned())
        );
        assert!(checked("TUNNEL_MODE", "split").is_err());
        assert!(checked("LOG_LEVEL", "5").is_err());
        assert_eq!(
            checked("RADIUS_SERVER", " radius.example.com:1812 ").unwrap(),
            Some("radius.example.com:1812".to_owned())
        );
        assert!(checked("RADIUS_SERVER", "[2001:db8::5]").is_ok());
        assert!(checked("RADIUS_SERVER", "radius.example.com:0").is_err());
        assert!(checked("RADIUS_SECRET", "two words").is_err());
        assert_eq!(
            checked("RADIUS_SECRET", "s3cret").unwrap(),
            Some("s3cret".to_owned())
        );
        assert_eq!(
            checked("RADIUS_NAS_IDENTIFIER", "vpn:1").unwrap(),
            Some("vpn:1".to_owned())
        );
        assert!(checked("RADIUS_TIMEOUT", "0").is_err());
        assert_eq!(
            checked("RADIUS_TIMEOUT", "60").unwrap(),
            Some("60".to_owned())
        );
        assert_eq!(
            checked("RADIUS_RETRIES", "0").unwrap(),
            Some("0".to_owned())
        );
        assert!(checked("RADIUS_NAS_IDENTIFIER", "a,b").is_err());
        assert!(checked("OIDC_ISSUER", "https://id.example.com/realms/vpn").is_ok());
        assert!(checked("OIDC_ISSUER", "http://id.example.com").is_err());
        assert!(checked("OIDC_REDIRECT_URI", "https:///sso/callback").is_err());
        assert!(checked("OIDC_GROUPS_CLAIM", "group names").is_err());
        assert_eq!(
            checked("OIDC_CA_FILE", "/config/certs/oidc-ca.pem").unwrap(),
            Some("/config/certs/oidc-ca.pem".to_owned())
        );
        assert!(checked("OIDC_CA_FILE", "/etc/ssl/ca.pem").is_err());
        assert!(checked("OIDC_CA_FILE", "/config/../etc/shadow").is_err());
        assert!(checked("OIDC_CA_FILE", "/config/").is_err());
        assert!(checked("OIDC_UNREACHABLE", "wait").is_ok());
        assert!(checked("OIDC_UNREACHABLE", "retry").is_err());
        assert_eq!(
            checked("METRICS_PORT", "8447").unwrap(),
            Some("8447".to_owned())
        );
        for port in ["0", "+80", "70000", "84 47"] {
            assert!(checked("METRICS_PORT", port).is_err(), "{port}");
        }
        assert_eq!(
            checked("METRICS_NETWORKS", "10.0.0.0/8 , 192.0.2.7").unwrap(),
            Some("10.0.0.0/8,192.0.2.7".to_owned())
        );
        assert!(checked("METRICS_NETWORKS", "10.0.0.0/255.0.0.0").is_err());
        assert_eq!(checked("LOG_LEVEL", "3").unwrap(), Some("3".to_owned()));
        assert_eq!(
            checked("RESTRICT_TO_ROUTES", "Auto").unwrap(),
            Some("auto".to_owned())
        );
    }

    #[test]
    fn a_host_name_setting_says_what_to_leave_out_of_an_address() {
        assert_eq!(
            checked("PORTAL_APPS_DOMAIN", " Apps.Example.com ").unwrap(),
            Some("apps.example.com".to_owned())
        );
        for (value, reason) in [
            (
                "https://apps.example.com",
                "leave https:// and any path out",
            ),
            ("apps.example.com:8448", "leave the port out"),
            ("192.0.2.7", "is an address"),
            ("apps example.com", "only letters, digits, hyphens and dots"),
        ] {
            let error = checked("PORTAL_APPS_DOMAIN", value).unwrap_err();
            assert!(error.starts_with("PORTAL_APPS_DOMAIN: "), "{error}");
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn every_setting_appears_once() {
        for (index, spec) in SPECS.iter().enumerate() {
            assert!(
                SPECS[..index].iter().all(|other| other.name != spec.name),
                "{} twice",
                spec.name
            );
        }
    }

    #[test]
    fn the_state_and_the_stored_values_are_read() {
        let dir = TestDir::new();
        let state = dir.path().join("panel-settings");
        assert_eq!(read_state(&state).unwrap(), None);
        fs::write(
            &state,
            "DNS_SERVERS\treload\tpanel\t10.0.0.53\nMAX_CLIENTS\treload\tenvironment\t64\n\
             IDLE_TIMEOUT\treload\tOCSERV_CONF_IDLE_TIMEOUT\t\nNAT\tstart\tdefault\ttrue\n",
        )
        .unwrap();
        let read = read_state(&state).unwrap().unwrap();
        assert_eq!(read.len(), 4);
        assert_eq!(
            read[2].2,
            Source::Override("OCSERV_CONF_IDLE_TIMEOUT".to_owned())
        );
        assert_eq!((read[3].1, read[3].3.as_str()), (Apply::Start, "true"));
        let stored_path = dir.path().join("settings.env");
        let mut stored = BTreeMap::new();
        stored.insert("NAT".to_owned(), "false".to_owned());
        write_stored(&stored_path, &stored).unwrap();
        assert_eq!(read_stored(&stored_path).unwrap(), stored);
        fs::write(&stored_path, "LISTEN_PORT=1\n").unwrap();
        assert!(read_stored(&stored_path).is_err());
    }

    #[test]
    fn a_start_setting_is_pending_until_the_server_uses_the_stored_value() {
        let setting = |stored: Option<&str>, source| Setting {
            name: "NAT".to_owned(),
            apply: Apply::Start,
            source,
            running: "true".to_owned(),
            stored: stored.map(str::to_owned),
        };
        assert!(setting(Some("false"), Source::Default).pending());
        assert!(!setting(Some("true"), Source::Panel).pending());
        assert!(setting(None, Source::Panel).pending());
        assert!(!setting(None, Source::Default).pending());
    }

    #[test]
    fn only_reloadable_differences_are_reloaded() {
        let running = ServerConfig::parse("dns = 9.9.9.9\nidle-timeout = 600\nauth = \"plain\"\n");
        let dns = ServerConfig::parse("dns = 10.0.0.53\nidle-timeout = 600\nauth = \"plain\"\n");
        assert_eq!(difference(&running, &dns), (vec!["dns".to_owned()], true));
        let auth =
            ServerConfig::parse("dns = 9.9.9.9\nidle-timeout = 600\nauth = \"plain[otp]\"\n");
        assert_eq!(
            difference(&running, &auth),
            (vec!["auth".to_owned()], false)
        );
        assert_eq!(difference(&running, &running), (Vec::new(), true));
    }
}
