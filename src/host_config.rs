//! A plain Linux host's ocserv.conf, which the Settings page edits in place,
//! and what the panel takes from it there: ocserv's certificate, its CA and
//! its version. Only the lines of the options a stored setting writes
//! change: comments, blank lines, every other option and every section stay
//! as written.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::server_settings::{self, Apply, Renderer, SPECS, Source, StateLine};
use crate::serverconf::ServerConfig;

/// How a setting reaches a host's ocserv.conf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// One line with the value as stored.
    Plain(&'static str),
    /// One line with the value in double quotes.
    Quoted(&'static str),
    /// A line for each comma-separated item.
    Each(&'static str),
    /// A select-group line for each group offered at sign-in, in double
    /// quotes, with the name users see in brackets after it.
    Groups,
    /// A line set to true while the value is true, and none otherwise.
    WhenTrue(&'static str),
    /// The route lines, which TUNNEL_MODE and TUNNEL_ROUTES give together.
    Routes,
    /// cisco-client-compat and dtls-legacy, with match-tls-dtls-ciphers
    /// set to true while they are false.
    Cisco,
    /// An option the admin's own lines set, such as authentication, which
    /// the panel leaves to ocserv.conf.
    Kept,
    /// A feature a plain host does not have.
    Missing,
    /// A setting of the panel's own, which ocserv.conf does not contain.
    Panel,
}

/// Each setting's way into ocserv.conf, and when a change reaches ocserv.
const WAYS: &[(&str, Apply, Way)] = &[
    ("DNS_SERVERS", Apply::Reload, Way::Each("dns")),
    ("SPLIT_DNS_DOMAINS", Apply::Reload, Way::Each("split-dns")),
    (
        "DEFAULT_DOMAIN",
        Apply::Reload,
        Way::Quoted("default-domain"),
    ),
    (
        "TUNNEL_ALL_DNS",
        Apply::Reload,
        Way::Plain("tunnel-all-dns"),
    ),
    ("PROXY_PAC_URL", Apply::Reload, Way::Quoted("proxy-url")),
    ("BANNER", Apply::Reload, Way::Quoted("banner")),
    (
        "PRE_LOGIN_BANNER",
        Apply::Reload,
        Way::Quoted("pre-login-banner"),
    ),
    ("MAX_CLIENTS", Apply::Reload, Way::Plain("max-clients")),
    (
        "MAX_SAME_CLIENTS",
        Apply::Reload,
        Way::Plain("max-same-clients"),
    ),
    ("IDLE_TIMEOUT", Apply::Reload, Way::Plain("idle-timeout")),
    (
        "MOBILE_IDLE_TIMEOUT",
        Apply::Reload,
        Way::Plain("mobile-idle-timeout"),
    ),
    (
        "SESSION_TIMEOUT",
        Apply::Reload,
        Way::Plain("session-timeout"),
    ),
    (
        "RX_DATA_PER_SEC",
        Apply::Reload,
        Way::Plain("rx-data-per-sec"),
    ),
    (
        "TX_DATA_PER_SEC",
        Apply::Reload,
        Way::Plain("tx-data-per-sec"),
    ),
    ("AUTH_TIMEOUT", Apply::Reload, Way::Plain("auth-timeout")),
    (
        "COOKIE_TIMEOUT",
        Apply::Reload,
        Way::Plain("cookie-timeout"),
    ),
    (
        "DYNAMIC_DNS",
        Apply::Reload,
        Way::Plain("listen-host-is-dyndns"),
    ),
    ("MAX_BAN_SCORE", Apply::Reload, Way::Plain("max-ban-score")),
    ("BAN_TIME", Apply::Reload, Way::Plain("ban-time")),
    (
        "BAN_RESET_TIME",
        Apply::Reload,
        Way::Plain("ban-reset-time"),
    ),
    (
        "BAN_POINTS_WRONG_PASSWORD",
        Apply::Reload,
        Way::Plain("ban-points-wrong-password"),
    ),
    ("RATE_LIMIT_MS", Apply::Reload, Way::Plain("rate-limit-ms")),
    ("KEEPALIVE", Apply::Reload, Way::Plain("keepalive")),
    ("DPD", Apply::Reload, Way::Plain("dpd")),
    ("MOBILE_DPD", Apply::Reload, Way::Plain("mobile-dpd")),
    (
        "SWITCH_TO_TCP_TIMEOUT",
        Apply::Reload,
        Way::Plain("switch-to-tcp-timeout"),
    ),
    ("MTU", Apply::Reload, Way::Plain("mtu")),
    (
        "SERVER_DRAIN_MS",
        Apply::Reload,
        Way::Plain("server-drain-ms"),
    ),
    ("BACKUP_SERVERS", Apply::Reload, Way::Kept),
    (
        "PROXY_PROTOCOL",
        Apply::Reload,
        Way::Plain("listen-proxy-proto"),
    ),
    ("SIGN_IN_GROUPS", Apply::Reload, Way::Groups),
    (
        "GROUP_BY_URL",
        Apply::Reload,
        Way::WhenTrue("select-group-by-url"),
    ),
    ("AUTH_MODE", Apply::Start, Way::Kept),
    ("DTLS", Apply::Start, Way::Kept),
    ("TUNNEL_MODE", Apply::Start, Way::Routes),
    ("TUNNEL_ROUTES", Apply::Start, Way::Routes),
    ("NO_ROUTES", Apply::Start, Way::Each("no-route")),
    (
        "RESTRICT_TO_ROUTES",
        Apply::Start,
        Way::Plain("restrict-user-to-routes"),
    ),
    ("NAT", Apply::Start, Way::Missing),
    ("CISCO_COMPAT", Apply::Start, Way::Cisco),
    ("FIPS_MODE", Apply::Start, Way::Missing),
    ("LOG_LEVEL", Apply::Start, Way::Plain("log-level")),
    ("RADIUS_SERVER", Apply::Start, Way::Kept),
    ("RADIUS_SECRET", Apply::Start, Way::Kept),
    ("RADIUS_SIGN_IN", Apply::Start, Way::Kept),
    ("RADIUS_ACCOUNTING", Apply::Start, Way::Kept),
    ("RADIUS_NAS_IDENTIFIER", Apply::Start, Way::Kept),
    ("RADIUS_TIMEOUT", Apply::Start, Way::Kept),
    ("RADIUS_RETRIES", Apply::Start, Way::Kept),
    ("OIDC_ISSUER", Apply::Start, Way::Kept),
    ("OIDC_CLIENT_ID", Apply::Start, Way::Kept),
    ("OIDC_CLIENT_SECRET", Apply::Start, Way::Kept),
    ("OIDC_REDIRECT_URI", Apply::Start, Way::Kept),
    ("OIDC_USER_CLAIM", Apply::Start, Way::Kept),
    ("OIDC_GROUPS_CLAIM", Apply::Start, Way::Kept),
    ("OIDC_CA_FILE", Apply::Start, Way::Kept),
    ("OIDC_UNREACHABLE", Apply::Start, Way::Kept),
    ("DDNS_PROVIDER", Apply::Reload, Way::Panel),
    ("DDNS_NAME", Apply::Reload, Way::Panel),
    ("DDNS_TOKEN", Apply::Reload, Way::Panel),
    ("DDNS_ZONE_ID", Apply::Reload, Way::Panel),
    ("METRICS_PORT", Apply::Reload, Way::Panel),
    ("METRICS_NETWORKS", Apply::Reload, Way::Panel),
    ("METRICS_PER_USER", Apply::Reload, Way::Panel),
    ("IDS_ENABLED", Apply::Start, Way::Missing),
    ("IDS_ALERT_PRIORITY", Apply::Reload, Way::Missing),
    ("IDS_SKIP_FAMILIES", Apply::Reload, Way::Missing),
    ("IDS_GROUP_MINUTES", Apply::Reload, Way::Missing),
    ("BACKUP_MAX_MB", Apply::Reload, Way::Panel),
    ("BACKUP_UNPACKED_MAX_MB", Apply::Reload, Way::Panel),
    ("BACKUP_PASSPHRASE_MIN_LENGTH", Apply::Reload, Way::Panel),
    ("BACKUP_WORK_FACTOR", Apply::Reload, Way::Panel),
    ("QUOTA_PERIODS", Apply::Reload, Way::Panel),
    ("QUOTA_COUNTS", Apply::Reload, Way::Panel),
    ("QUOTA_WARN_PERCENT", Apply::Reload, Way::Panel),
    ("ONBOARDING_LINK_HOURS", Apply::Reload, Way::Panel),
    ("GOOGLE_PULL_MINUTES", Apply::Reload, Way::Panel),
    ("ONBOARDING_EMAIL_KIT", Apply::Reload, Way::Panel),
    ("PORTAL_CONNECTIONS_KEEP_ALIVE", Apply::Reload, Way::Panel),
    ("OIDC_KEY_ROTATION_DAYS", Apply::Reload, Way::Panel),
    ("PORTAL_APPS_VIEW", Apply::Reload, Way::Panel),
    ("PORTAL_APPS_ICONS", Apply::Reload, Way::Panel),
    ("PORTAL_APPS_LIST", Apply::Reload, Way::Panel),
    ("PORTAL_APPS_DETAILS", Apply::Reload, Way::Panel),
    ("PORTAL_APPS_PANELS", Apply::Reload, Way::Panel),
];

/// The setting `name`'s row of WAYS.
fn way_of(name: &str) -> Result<(Apply, Way), String> {
    match WAYS.iter().find(|(known, _, _)| *known == name) {
        Some((_, apply, way)) => Ok((*apply, *way)),
        None => Err(format!("{name} has no way into a host's ocserv.conf")),
    }
}

/// Whether `line` gives the global option `option`.
fn gives(line: &str, option: &str) -> bool {
    let line = line.trim();
    !line.starts_with('#')
        && line
            .split_once('=')
            .is_some_and(|(name, _)| name.trim() == option)
}

/// Whether `line` is a comment that gives the option `option`, as ocserv's
/// sample configuration shows the options it leaves unset.
fn shows(line: &str, option: &str) -> bool {
    line.trim()
        .strip_prefix('#')
        .is_some_and(|rest| gives(rest, option))
}

/// `text` with the global option `option` given `values`, a line each. The
/// first line that gave it gives the first value and the rest follow it,
/// and the option's other lines go. An option no line gave goes after the
/// last comment that shows it, or else before the first section, or else
/// at the end; no values remove every line that gives it. Nothing else
/// changes.
pub fn with_option(text: &str, option: &str, values: &[String]) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let global = match lines
        .iter()
        .position(|line| line.trim_start().starts_with('['))
    {
        Some(section) => section,
        None => lines.len(),
    };
    let written: String = values
        .iter()
        .map(|value| format!("{option} = {value}\n"))
        .collect();
    let given: Vec<usize> = (0..global)
        .filter(|index| gives(lines[*index], option))
        .collect();
    let at = match given.first() {
        Some(first) => *first,
        None => match (0..global).rev().find(|index| shows(lines[*index], option)) {
            Some(comment) => comment + 1,
            None => global,
        },
    };
    let mut out = String::with_capacity(text.len() + written.len());
    for (index, line) in lines.iter().enumerate() {
        if index == at {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&written);
        }
        if !given.contains(&index) {
            out.push_str(line);
        }
    }
    if at == lines.len() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&written);
    }
    out
}

/// Gives the global option `option` the `values` in the ocserv.conf at
/// `path`, as [`with_option`] does, for the installer: the new text
/// replaces the file in one rename and keeps its owner and mode.
pub fn set_option_in_file(path: &Path, option: &str, values: &[String]) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let metadata = fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut next = path.as_os_str().to_owned();
    next.push(".next");
    let next = PathBuf::from(next);
    fs::write(&next, with_option(&text, option, values))
        .map_err(|error| format!("{}: {error}", next.display()))?;
    let placed = keep_owner_and_mode(&next, &metadata).and_then(|()| {
        fs::rename(&next, path).map_err(|error| format!("{}: {error}", path.display()))
    });
    if let Err(error) = placed {
        return Err(match fs::remove_file(&next) {
            Ok(()) => error,
            Err(left) => format!("{error}; {} was left behind: {left}", next.display()),
        });
    }
    Ok(())
}

/// Gives the file at `path` the owner and mode `metadata` describes.
fn keep_owner_and_mode(path: &Path, metadata: &fs::Metadata) -> Result<(), String> {
    fs::set_permissions(path, metadata.permissions())
        .map_err(|error| format!("{}: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        nix::unistd::chown(
            path,
            Some(nix::unistd::Uid::from_raw(metadata.uid())),
            Some(nix::unistd::Gid::from_raw(metadata.gid())),
        )
        .map_err(|error| format!("{}: {error}", path.display()))?;
    }
    Ok(())
}

/// The comma-separated items of a stored list.
fn items(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The lines `way` gives for the stored `value`, as option and values;
/// none for a way the routes, the admin or the panel itself handle.
fn lines_for(way: Way, value: &str) -> Result<Vec<(&'static str, Vec<String>)>, String> {
    Ok(match way {
        Way::Plain(option) => vec![(option, vec![value.to_owned()])],
        Way::Quoted(option) => vec![(option, vec![format!("\"{value}\"")])],
        Way::Each(option) => vec![(option, items(value))],
        Way::Groups => {
            let offered = server_settings::sign_in_groups(value)?
                .into_iter()
                .map(|(group, label)| match label {
                    Some(label) => format!("\"{group}[{label}]\""),
                    None => format!("\"{group}\""),
                })
                .collect();
            vec![("select-group", offered)]
        }
        Way::WhenTrue(option) => match value == "true" {
            true => vec![(option, vec!["true".to_owned()])],
            false => vec![(option, Vec::new())],
        },
        Way::Cisco => {
            let ciphers = match value == "false" {
                true => vec!["true".to_owned()],
                false => Vec::new(),
            };
            vec![
                ("cisco-client-compat", vec![value.to_owned()]),
                ("dtls-legacy", vec![value.to_owned()]),
                ("match-tls-dtls-ciphers", ciphers),
            ]
        }
        Way::Routes | Way::Kept | Way::Missing | Way::Panel => Vec::new(),
    })
}

/// The options `way` writes, which a cleared setting removes.
fn options_of(way: Way) -> Vec<&'static str> {
    match way {
        Way::Plain(option) | Way::Quoted(option) | Way::Each(option) | Way::WhenTrue(option) => {
            vec![option]
        }
        Way::Groups => vec!["select-group"],
        Way::Cisco => vec![
            "cisco-client-compat",
            "dtls-legacy",
            "match-tls-dtls-ciphers",
        ],
        Way::Routes => vec!["route"],
        Way::Kept | Way::Missing | Way::Panel => Vec::new(),
    }
}

/// ocserv's own values of the yes-or-no options the Settings page offers as
/// a choice, which an ocserv.conf without their lines leaves them at.
const OCSERV_DEFAULTS: &[(&str, &str)] = &[
    ("tunnel-all-dns", "false"),
    ("listen-host-is-dyndns", "false"),
    ("listen-proxy-proto", "false"),
    ("restrict-user-to-routes", "false"),
    ("cisco-client-compat", "true"),
];

/// The value the setting `name` has in `conf`, in the form the panel stores
/// it: ocserv's own for a yes-or-no option without a line, and empty for
/// any other option ocserv.conf leaves at its default or does not contain.
fn value_in(name: &str, way: Way, conf: &ServerConfig) -> String {
    let routes = conf.values("route");
    let own = |option: &str| match OCSERV_DEFAULTS.iter().find(|(known, _)| *known == option) {
        Some((_, value)) => (*value).to_owned(),
        None => String::new(),
    };
    match way {
        Way::Plain(option) | Way::Quoted(option) => match conf.last(&[option]) {
            Some(value) => value.to_owned(),
            None => own(option),
        },
        Way::Each(option) => conf.values(option).join(","),
        Way::Groups => conf.values("select-group").join(","),
        Way::WhenTrue(option) => match conf.last(&[option]) == Some("true") {
            true => "true".to_owned(),
            false => "false".to_owned(),
        },
        Way::Cisco => match conf.last(&["cisco-client-compat"]) {
            Some(value) => value.to_owned(),
            None => own("cisco-client-compat"),
        },
        Way::Routes if name == "TUNNEL_MODE" => {
            let split = !routes.is_empty() && !routes.contains(&"default");
            match split {
                true => "split-include".to_owned(),
                false => "all".to_owned(),
            }
        }
        Way::Routes => routes
            .into_iter()
            .filter(|route| *route != "default")
            .collect::<Vec<_>>()
            .join(","),
        Way::Kept | Way::Missing | Way::Panel => String::new(),
    }
}

/// `live`, a host's ocserv.conf, with the options of the stored settings
/// rewritten and those of settings the panel set before and no longer
/// stores removed, returning them to ocserv's defaults; and the record of
/// each setting after it. `before` is the record the last build wrote,
/// none before the first. A setting that waits for ocserv's restart keeps,
/// in the record, the value ocserv started with.
pub fn build(
    live: &str,
    stored: &BTreeMap<String, String>,
    before: Option<&[StateLine]>,
) -> Result<(String, Vec<StateLine>), String> {
    let earlier = |name: &str| before.into_iter().flatten().find(|line| line.0 == name);
    let was_set = |name: &str| earlier(name).is_some_and(|line| line.2 == Source::Panel);
    let mut text = live.to_owned();
    let mut routes_managed = false;
    for (name, _, way) in WAYS {
        match (stored.get(*name), *way) {
            (Some(_), Way::Routes) => routes_managed = true,
            (None, Way::Routes) if was_set(name) => routes_managed = true,
            (Some(value), way) => {
                for (option, values) in lines_for(way, value)? {
                    text = with_option(&text, option, &values);
                }
            }
            (None, way) if was_set(name) => {
                for option in options_of(way) {
                    text = with_option(&text, option, &[]);
                }
            }
            (None, _) => {}
        }
    }
    if routes_managed {
        let conf = ServerConfig::parse(live);
        let effective = |name: &str| match stored.get(name) {
            Some(value) => value.clone(),
            None if was_set(name) => String::new(),
            None => value_in(name, Way::Routes, &conf),
        };
        let lines = match effective("TUNNEL_MODE").as_str() {
            "split-include" => items(&effective("TUNNEL_ROUTES")),
            _ => vec!["default".to_owned()],
        };
        text = with_option(&text, "route", &lines);
    }
    let conf = ServerConfig::parse(&text);
    let mut record = Vec::with_capacity(SPECS.len());
    for spec in SPECS {
        let (apply, way) = way_of(spec.name)?;
        let line = match (way, apply, earlier(spec.name)) {
            (Way::Kept, _, _) => (Source::Override("ocserv.conf".to_owned()), String::new()),
            (Way::Missing, _, _) => (Source::Host, String::new()),
            (_, Apply::Start, Some((_, _, source, value))) => (source.clone(), value.clone()),
            (_, _, _) => match stored.get(spec.name) {
                Some(value) if way == Way::Panel => (Source::Panel, value.clone()),
                Some(_) => (Source::Panel, value_in(spec.name, way, &conf)),
                None => (Source::Default, value_in(spec.name, way, &conf)),
            },
        };
        // Other accounts can read the record, so it says only that a secret
        // is set, as the image's entrypoint writes it.
        let value = match spec.kind == server_settings::Kind::Secret && !line.1.is_empty() {
            true => "set".to_owned(),
            false => line.1,
        };
        record.push((spec.name.to_owned(), apply, line.0, value));
    }
    Ok((text, record))
}

/// Restarts ocserv on a plain host, ending every session, so that the
/// options a reload does not apply take effect.
pub trait Restart: Send {
    fn restart(&mut self) -> Result<(), String>;
}

/// The restart of ocserv's systemd unit.
#[cfg(unix)]
pub struct Systemd {
    /// PANEL_OCSERV_SERVICE: the unit ocserv runs as.
    pub unit: String,
}

#[cfg(unix)]
impl Restart for Systemd {
    fn restart(&mut self) -> Result<(), String> {
        let ran = crate::command::run("systemctl", &["restart", &self.unit], &[])?;
        if ran.status.success() {
            return Ok(());
        }
        Err(ran.failed(&format!("systemctl could not restart {}", self.unit)))
    }
}

/// What reads a variable: the environment, and for one it leaves unset, the
/// value `extra` gives.
pub fn with_extra(extra: BTreeMap<String, String>) -> impl Fn(&str) -> Option<std::ffi::OsString> {
    move |name: &str| match std::env::var_os(name) {
        Some(value) => Some(value),
        None => extra.get(name).map(std::ffi::OsString::from),
    }
}

/// The panel's settings from the environment, and on a plain host, where no
/// entrypoint loads the panel's stored settings into the environment, from
/// the stored file for each one the environment leaves unset.
pub fn settings() -> Result<crate::config::Settings, String> {
    use crate::config::Settings;
    let settings = Settings::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    if !settings.plain_host {
        return Ok(settings);
    }
    let stored = server_settings::read_stored(&settings.data_dir.join("settings.env"))?;
    Settings::from_env(with_extra(stored)).map_err(|error| error.to_string())
}

/// The service manager of a plain host: systemd while it runs the host, as
/// /run/systemd/system shows, and otherwise OpenRC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Init {
    Systemd,
    OpenRc,
}

impl Init {
    pub fn of_this_host() -> Init {
        match Path::new("/run/systemd/system").is_dir() {
            true => Init::Systemd,
            false => Init::OpenRc,
        }
    }
}

/// The restart of ocserv's OpenRC service.
#[cfg(unix)]
pub struct OpenRc {
    /// PANEL_OCSERV_SERVICE: the service ocserv runs as.
    pub service: String,
}

#[cfg(unix)]
impl Restart for OpenRc {
    fn restart(&mut self) -> Result<(), String> {
        let ran = crate::command::run("rc-service", &[&self.service, "restart"], &[])?;
        if ran.status.success() {
            return Ok(());
        }
        Err(ran.failed(&format!("rc-service could not restart {}", self.service)))
    }
}

/// The file ocserv.conf's last `option` line names, which must be an absolute
/// path; `remedy` says what to set when it names none.
fn file_option(config: &ServerConfig, option: &str, remedy: &str) -> Result<PathBuf, String> {
    let value = config
        .last(&[option])
        .ok_or_else(|| format!("ocserv.conf gives no {option}; {remedy}"))?;
    let path = Path::new(value);
    if !path.has_root() {
        return Err(format!(
            "ocserv.conf's {option} '{value}' is not a file's absolute path; {remedy}"
        ));
    }
    Ok(path.to_owned())
}

/// The certificate chain and private key ocserv serves, which the panel
/// serves on a plain host unless PANEL_CERT and PANEL_KEY name its own.
pub fn server_certificate(config: &ServerConfig) -> Result<(PathBuf, PathBuf), String> {
    const REMEDY: &str = "set PANEL_CERT and PANEL_KEY to the panel's certificate and key";
    Ok((
        file_option(config, "server-cert", REMEDY)?,
        file_option(config, "server-key", REMEDY)?,
    ))
}

/// The CA ocserv checks client certificates against, which a browser's
/// certificate must come from on a plain host when
/// PANEL_REQUIRE_CLIENT_CERT=true.
pub fn client_ca(config: &ServerConfig) -> Result<PathBuf, String> {
    file_option(
        config,
        "ca-cert",
        "PANEL_REQUIRE_CLIENT_CERT needs the CA ocserv checks client certificates against",
    )
}

/// The version of the host's ocserv, from what `ocserv --version` prints.
pub fn ocserv_version() -> Result<String, String> {
    let ran = crate::command::run("ocserv", &["--version"], &[])?;
    if !ran.status.success() {
        return Err(ran.failed("ocserv --version failed"));
    }
    version_in(&format!("{}\n{}", ran.stdout, ran.stderr))
}

/// The version `ocserv --version` printed in `output`: the first number on
/// its first line, as in "OpenConnect VPN Server 1.3.0" or "ocserv 1.6.0".
fn version_in(output: &str) -> Result<String, String> {
    match output
        .lines()
        .find(|line| !line.trim().is_empty())
        .and_then(|line| {
            line.split_whitespace()
                .find(|word| word.starts_with(|first: char| first.is_ascii_digit()))
        }) {
        Some(version) => Ok(version.to_owned()),
        None => Err(format!(
            "ocserv --version printed no version: '{}'",
            output.trim()
        )),
    }
}

/// The Settings page's builder on a plain host: the host's own ocserv.conf
/// with the lines of the stored settings' options rewritten in place.
pub struct Host {
    /// The ocserv.conf ocserv runs with.
    pub config: PathBuf,
    /// The record of each setting the last build wrote.
    pub state: PathBuf,
    /// The values the panel stored.
    pub stored: PathBuf,
}

impl Host {
    /// Writes the record of each setting from ocserv.conf as it is, for the
    /// panel's start, keeping from the record before it the values ocserv
    /// started with of the settings that wait for its restart. Changes
    /// nothing in ocserv.conf.
    pub fn record(&self) -> Result<(), String> {
        let live = fs::read_to_string(&self.config)
            .map_err(|error| format!("{}: {error}", self.config.display()))?;
        let stored = server_settings::read_stored(&self.stored)?;
        let before = server_settings::read_state(&self.state)?;
        let (_, record) = build(&live, &stored, before.as_deref())?;
        server_settings::write_state(&self.state, &record)
    }
}

impl Renderer for Host {
    fn render(&mut self, config: &Path, state: &Path) -> Result<(), String> {
        let live = fs::read_to_string(&self.config)
            .map_err(|error| format!("{}: {error}", self.config.display()))?;
        let stored = server_settings::read_stored(&self.stored)?;
        let before = server_settings::read_state(&self.state)?;
        let (text, record) = build(&live, &stored, before.as_deref())?;
        fs::write(config, text).map_err(|error| format!("{}: {error}", config.display()))?;
        let permissions = fs::metadata(&self.config)
            .map_err(|error| format!("{}: {error}", self.config.display()))?
            .permissions();
        fs::set_permissions(config, permissions)
            .map_err(|error| format!("{}: {error}", config.display()))?;
        server_settings::write_state(state, &record)
    }

    fn in_place(&self) -> bool {
        true
    }

    fn restarted(&mut self) -> Result<(), String> {
        let live = fs::read_to_string(&self.config)
            .map_err(|error| format!("{}: {error}", self.config.display()))?;
        let stored = server_settings::read_stored(&self.stored)?;
        let (_, record) = build(&live, &stored, None)?;
        server_settings::write_state(&self.state, &record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn record_of<'a>(record: &'a [StateLine], name: &str) -> &'a StateLine {
        record.iter().find(|line| line.0 == name).unwrap()
    }

    const SAMPLE: &str = "# The VPN server\nauth = \"plain[passwd=/etc/ocserv/ocpasswd]\"\n\n# dns = 192.168.1.2\ndns = 1.1.1.1\nmax-clients = 16 \n# A comment between\ndns = 8.8.8.8\n[vhost:www.example.com]\ndns = 9.9.9.9\n";

    #[test]
    fn every_setting_has_one_way_and_every_way_a_setting() {
        for spec in SPECS {
            let rows = WAYS
                .iter()
                .filter(|(name, _, _)| *name == spec.name)
                .count();
            assert_eq!(rows, 1, "{}", spec.name);
        }
        for (name, _, _) in WAYS {
            assert!(server_settings::spec_of(name).is_some(), "{name}");
        }
    }

    #[test]
    fn an_option_is_rewritten_where_it_was_and_nothing_else_moves() {
        let values = ["10.0.0.53".to_owned(), "fd00::53".to_owned()];
        assert_eq!(
            with_option(SAMPLE, "dns", &values),
            "# The VPN server\nauth = \"plain[passwd=/etc/ocserv/ocpasswd]\"\n\n# dns = 192.168.1.2\ndns = 10.0.0.53\ndns = fd00::53\nmax-clients = 16 \n# A comment between\n[vhost:www.example.com]\ndns = 9.9.9.9\n"
        );
        assert_eq!(
            with_option(SAMPLE, "dns", &[]),
            "# The VPN server\nauth = \"plain[passwd=/etc/ocserv/ocpasswd]\"\n\n# dns = 192.168.1.2\nmax-clients = 16 \n# A comment between\n[vhost:www.example.com]\ndns = 9.9.9.9\n"
        );
    }

    #[test]
    fn a_new_option_goes_after_its_sample_comment_or_before_the_sections() {
        let sample = "# split-dns = example.com\nmax-clients = 16\n[vhost:a]\n";
        assert_eq!(
            with_option(sample, "split-dns", &["corp.example".to_owned()]),
            "# split-dns = example.com\nsplit-dns = corp.example\nmax-clients = 16\n[vhost:a]\n"
        );
        assert_eq!(
            with_option(sample, "mtu", &["1400".to_owned()]),
            "# split-dns = example.com\nmax-clients = 16\nmtu = 1400\n[vhost:a]\n"
        );
        assert_eq!(
            with_option("max-clients = 16", "mtu", &["1400".to_owned()]),
            "max-clients = 16\nmtu = 1400\n"
        );
        assert_eq!(with_option("", "mtu", &["1400".to_owned()]), "mtu = 1400\n");
    }

    #[test]
    fn stored_settings_are_written_and_hand_edits_to_others_kept() {
        let (text, record) = build(
            SAMPLE,
            &stored(&[
                ("BANNER", "Welcome"),
                ("SIGN_IN_GROUPS", "staff[Staff network],guests"),
                ("GROUP_BY_URL", "true"),
            ]),
            None,
        )
        .unwrap();
        assert!(text.contains("banner = \"Welcome\"\n"), "{text}");
        assert!(
            text.contains("select-group = \"staff[Staff network]\"\nselect-group = \"guests\"\n"),
            "{text}"
        );
        assert!(text.contains("select-group-by-url = true\n"), "{text}");
        assert!(text.contains("dns = 1.1.1.1\n") && text.contains("dns = 8.8.8.8\n"));
        assert!(text.contains("max-clients = 16 \n"));
        assert_eq!(
            record_of(&record, "DNS_SERVERS"),
            &(
                "DNS_SERVERS".to_owned(),
                Apply::Reload,
                Source::Default,
                "1.1.1.1,8.8.8.8".to_owned()
            )
        );
        assert_eq!(record_of(&record, "BANNER").2, Source::Panel);
        assert_eq!(record_of(&record, "BANNER").3, "Welcome");
        assert_eq!(
            record_of(&record, "AUTH_MODE").2,
            Source::Override("ocserv.conf".to_owned())
        );
        assert_eq!(record_of(&record, "NAT").2, Source::Host);
        assert_eq!(record_of(&record, "QUOTA_PERIODS").2, Source::Default);
    }

    #[test]
    fn a_cleared_setting_takes_its_lines_back_out() {
        let (set, record) = build(SAMPLE, &stored(&[("MTU", "1400")]), None).unwrap();
        assert!(set.contains("mtu = 1400\n"));
        let (cleared, _) = build(&set, &stored(&[]), Some(&record)).unwrap();
        assert!(!cleared.contains("mtu"), "{cleared}");
        let (kept, _) = build("mtu = 1300\n", &stored(&[]), None).unwrap();
        assert_eq!(kept, "mtu = 1300\n");
    }

    #[test]
    fn a_setting_that_waits_for_a_restart_keeps_its_running_value() {
        let (_, record) = build(SAMPLE, &stored(&[]), None).unwrap();
        assert_eq!(record_of(&record, "LOG_LEVEL").3, "");
        let (text, after) = build(
            SAMPLE,
            &stored(&[("LOG_LEVEL", "3"), ("MTU", "1400")]),
            Some(&record),
        )
        .unwrap();
        assert!(text.contains("log-level = 3\n"));
        assert_eq!(record_of(&after, "LOG_LEVEL").2, Source::Default);
        assert_eq!(record_of(&after, "LOG_LEVEL").3, "");
        assert_eq!(record_of(&after, "MTU").3, "1400");
    }

    #[test]
    fn the_metrics_settings_run_as_saved_without_waiting() {
        let (_, record) = build(SAMPLE, &stored(&[]), None).unwrap();
        let saved = stored(&[("METRICS_PORT", "9100"), ("METRICS_NETWORKS", "10.0.0.0/8")]);
        let (text, after) = build(SAMPLE, &saved, Some(&record)).unwrap();
        assert_eq!(text, SAMPLE);
        for (name, value) in [("METRICS_PORT", "9100"), ("METRICS_NETWORKS", "10.0.0.0/8")] {
            let line = record_of(&after, name);
            assert_eq!(
                (line.1, &line.2, line.3.as_str()),
                (Apply::Reload, &Source::Panel, value),
                "{name}"
            );
        }
    }

    #[test]
    fn routes_follow_the_tunnel_mode_and_its_networks() {
        let conf = "route = 10.0.0.0/8\nroute = 192.168.0.0/16\n";
        let (_, record) = build(conf, &stored(&[]), None).unwrap();
        assert_eq!(record_of(&record, "TUNNEL_MODE").3, "split-include");
        assert_eq!(
            record_of(&record, "TUNNEL_ROUTES").3,
            "10.0.0.0/8,192.168.0.0/16"
        );
        let (all, _) = build(conf, &stored(&[("TUNNEL_MODE", "all")]), Some(&record)).unwrap();
        assert_eq!(all, "route = default\n");
        let (split, _) = build(
            "route = default\n",
            &stored(&[
                ("TUNNEL_MODE", "split-include"),
                ("TUNNEL_ROUTES", "10.1.0.0/16"),
            ]),
            None,
        )
        .unwrap();
        assert_eq!(split, "route = 10.1.0.0/16\n");
    }

    #[cfg(unix)]
    #[test]
    fn the_session_hook_refuses_and_hands_off_as_a_host_needs() {
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/packaging/session-hook-test.sh"
        );
        let ran = std::process::Command::new("sh")
            .arg(script)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&ran.stdout);
        assert!(ran.status.success(), "{text}");
    }

    #[test]
    fn the_installer_sets_and_removes_an_option_keeping_the_files_mode() {
        let dir = crate::testdir::TestDir::new();
        let conf = dir.path().join("ocserv.conf");
        fs::write(&conf, SAMPLE).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&conf, fs::Permissions::from_mode(0o640)).unwrap();
        }
        let hook = ["/usr/local/libexec/ocpanel/session-hook".to_owned()];
        set_option_in_file(&conf, "connect-script", &hook).unwrap();
        assert_eq!(
            fs::read_to_string(&conf).unwrap(),
            with_option(SAMPLE, "connect-script", &hook)
        );
        assert!(!dir.path().join("ocserv.conf.next").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&conf).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o640);
        }
        set_option_in_file(&conf, "connect-script", &[]).unwrap();
        assert_eq!(fs::read_to_string(&conf).unwrap(), SAMPLE);
        let missing = dir.path().join("missing.conf");
        assert!(set_option_in_file(&missing, "connect-script", &hook).is_err());
    }

    #[test]
    fn the_panel_takes_ocservs_certificate_and_ca_as_absolute_paths() {
        let config = ServerConfig::parse(
            "server-cert = /etc/ocserv/fullchain.pem\nserver-key = /etc/ocserv/key.pem\n\
             ca-cert = /etc/ocserv/ca.pem\n",
        );
        assert_eq!(
            server_certificate(&config).unwrap(),
            (
                PathBuf::from("/etc/ocserv/fullchain.pem"),
                PathBuf::from("/etc/ocserv/key.pem")
            )
        );
        assert_eq!(
            client_ca(&config).unwrap(),
            PathBuf::from("/etc/ocserv/ca.pem")
        );
        let relative =
            ServerConfig::parse("server-cert = cert.pem\nserver-key = /etc/ocserv/key.pem\n");
        let error = server_certificate(&relative).unwrap_err();
        assert!(error.contains("PANEL_CERT"), "{error}");
        let token = ServerConfig::parse(
            "server-cert = /etc/ocserv/cert.pem\nserver-key = pkcs11:object=vpn\n",
        );
        assert!(server_certificate(&token).is_err());
        let error = client_ca(&ServerConfig::parse("")).unwrap_err();
        assert!(error.contains("ca-cert"), "{error}");
    }

    #[test]
    fn the_version_comes_from_the_line_that_names_ocserv() {
        let printed = "ocserv 1.3.0\n\nCompiled with: seccomp, tcp-wrappers, PAM\n";
        assert_eq!(version_in(printed).unwrap(), "1.3.0");
        let debian = "OpenConnect VPN Server 1.3.0\nCompiled with: seccomp, oath, radius\n";
        assert_eq!(version_in(debian).unwrap(), "1.3.0");
        assert!(version_in("sh: ocserv: not found\n").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_installer_and_the_openrc_service_are_sh_and_the_installer_reads_its_options() {
        let path = |script: &str| format!("{}/packaging/{script}", env!("CARGO_MANIFEST_DIR"));
        for script in [
            "install.sh",
            "ocpanel.openrc",
            "ocpanel-failover.openrc",
            "ocpanel-witness.openrc",
            "host-smoke.sh",
            "host-failover-smoke.sh",
            "package-postinstall.sh",
            "package-preremove.sh",
            "package-postremove.sh",
            "witness-postinstall.sh",
            "witness-preremove.sh",
            "build-packages.sh",
            "build-repositories.sh",
            "apk-index.sh",
        ] {
            let ran = std::process::Command::new("sh")
                .arg("-n")
                .arg(path(script))
                .output()
                .unwrap();
            assert!(
                ran.status.success(),
                "{script}: {}",
                String::from_utf8_lossy(&ran.stderr)
            );
        }
        let help = std::process::Command::new("sh")
            .arg(path("install.sh"))
            .arg("--help")
            .output()
            .unwrap();
        assert!(help.status.success());
        assert!(String::from_utf8_lossy(&help.stdout).contains("--uninstall [--purge]"));
        assert!(String::from_utf8_lossy(&help.stdout).contains("[--packaged]"));
        let wrong = std::process::Command::new("sh")
            .arg(path("install.sh"))
            .arg("--frobnicate")
            .output()
            .unwrap();
        assert!(!wrong.status.success());
        assert!(String::from_utf8_lossy(&wrong.stderr).contains("--frobnicate is not an option"));
    }

    #[test]
    fn cisco_compatibility_sets_its_three_options() {
        let (off, _) = build("", &stored(&[("CISCO_COMPAT", "false")]), None).unwrap();
        assert_eq!(
            off,
            "cisco-client-compat = false\ndtls-legacy = false\nmatch-tls-dtls-ciphers = true\n"
        );
        let (on, _) = build(&off, &stored(&[("CISCO_COMPAT", "true")]), None).unwrap();
        assert_eq!(on, "cisco-client-compat = true\ndtls-legacy = true\n");
    }
}
