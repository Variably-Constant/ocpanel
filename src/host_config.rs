//! A plain Linux host's ocserv.conf, which the Settings page edits in place,
//! and what the panel takes from it there: ocserv's certificate, its CA and
//! its version. Only the lines of the options a stored setting writes
//! change: comments, blank lines, every other option and every section stay
//! as written.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::console::log_warn;
use crate::devicecheck;
use crate::guard;
use crate::server_settings::{self, Apply, Renderer, SPECS, Source, StateLine};
use crate::serverconf::ServerConfig;
use crate::session_copies;

pub mod fips;

/// How a setting gets into a host's ocserv.conf.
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
    /// The directories of saved sessions, which [`SessionDirs`] writes.
    Sessions,
    /// The option of packet bursts, which [`with_bursts`] writes.
    Bursts,
    /// The lines of FIPS mode, which [`fips::with_lines`] writes.
    Fips,
    /// An option the admin's own lines set, such as authentication, which
    /// the panel leaves to ocserv.conf.
    Kept,
    /// Rules of ocpanel's own firewall, which [`crate::host_nat`] keeps, off
    /// while nothing is stored.
    Firewall,
    /// A setting of the panel's own, which ocserv.conf does not contain.
    Panel,
}

/// Each setting's way into ocserv.conf, and when a change applies to ocserv.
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
    ("SAVE_SESSIONS", Apply::Reload, Way::Sessions),
    ("PACKET_BURSTS", Apply::Reload, Way::Bursts),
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
    (crate::host_nat::SETTING, Apply::Reload, Way::Firewall),
    ("CISCO_COMPAT", Apply::Start, Way::Cisco),
    (fips::SETTING, Apply::Start, Way::Fips),
    ("LOG_LEVEL", Apply::Start, Way::Plain("log-level")),
    (crate::domains::MINUTES, Apply::Reload, Way::Panel),
    (crate::domains::ADDRESSES, Apply::Reload, Way::Panel),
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
    (devicecheck::CLOUD, Apply::Reload, Way::Panel),
    (devicecheck::TENANT, Apply::Reload, Way::Panel),
    (devicecheck::CLIENT_ID, Apply::Reload, Way::Panel),
    (devicecheck::CLIENT_SECRET, Apply::Reload, Way::Panel),
    (devicecheck::MINUTES, Apply::Reload, Way::Panel),
    ("DDNS_PROVIDER", Apply::Reload, Way::Panel),
    ("DDNS_NAME", Apply::Reload, Way::Panel),
    ("DDNS_TOKEN", Apply::Reload, Way::Panel),
    ("DDNS_ZONE_ID", Apply::Reload, Way::Panel),
    ("METRICS_PORT", Apply::Reload, Way::Panel),
    ("METRICS_NETWORKS", Apply::Reload, Way::Panel),
    ("METRICS_PER_USER", Apply::Reload, Way::Panel),
    ("IDS_ENABLED", Apply::Reload, Way::Panel),
    ("IDS_ALERT_PRIORITY", Apply::Reload, Way::Panel),
    ("IDS_SKIP_FAMILIES", Apply::Reload, Way::Panel),
    ("IDS_GROUP_MINUTES", Apply::Reload, Way::Panel),
    ("IDS_ACTIONS", Apply::Reload, Way::Panel),
    ("IDS_UNCHECKED", Apply::Reload, Way::Panel),
    ("IDS_UNCHECKED_SERVER", Apply::Reload, Way::Panel),
    (guard::ACTION, Apply::Reload, Way::Panel),
    (guard::FAILURES, Apply::Reload, Way::Panel),
    (guard::MINUTES, Apply::Reload, Way::Panel),
    (guard::RECORDING_DAYS, Apply::Reload, Way::Panel),
    (guard::KNOWN, Apply::Reload, Way::Panel),
    (guard::KNOWN_DAYS, Apply::Reload, Way::Panel),
    (guard::ACCOUNT_FAILURES, Apply::Reload, Way::Panel),
    (guard::GUESSED, Apply::Reload, Way::Panel),
    (guard::DOUBLE, Apply::Reload, Way::Panel),
    (guard::LOCK_HOURS, Apply::Reload, Way::Panel),
    (guard::BLOCK_DAYS, Apply::Reload, Way::Panel),
    (guard::SIGNALS, Apply::Reload, Way::Panel),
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
    ("PORTAL_APPS_DOMAIN", Apply::Reload, Way::Panel),
    ("PORTAL_UPLOAD_MAX_MB", Apply::Reload, Way::Panel),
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

/// Whether the setting `name` is the panel's own, so that a plain host's
/// ocserv.conf does not contain it.
pub fn panel_stores(name: &str) -> Result<bool, String> {
    way_of(name).map(|(_apply, way)| way == Way::Panel)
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

/// `text` with device-ca-cert naming `file`, the certificate of the devices'
/// CA, while that file exists. Once it is gone, the line that names it goes
/// too. A line for another file is the admin's own and stays.
pub fn with_device_ca(text: &str, file: &Path) -> Result<String, String> {
    let own = file.display().to_string();
    let exists = file
        .try_exists()
        .map_err(|error| format!("{own}: {error}"))?;
    let config = ServerConfig::parse(text);
    Ok(match (config.last(&[devicecheck::CA_OPTION]), exists) {
        (None, true) => with_option(text, devicecheck::CA_OPTION, &[own]),
        (Some(named), false) if named == own => with_option(text, devicecheck::CA_OPTION, &[]),
        (None, false) | (Some(_), _) => text.to_owned(),
    })
}

/// Where a plain host's ocserv saves its sessions.
pub struct SessionDirs {
    own: PathBuf,
    /// The copies of the sessions of a cluster's other servers.
    peers: PathBuf,
    in_cluster: bool,
}

impl SessionDirs {
    /// The directories of a host with its configuration in `config_dir` and
    /// the panel's own files in `data_dir`.
    pub fn of(config_dir: &Path, data_dir: &Path, in_cluster: bool) -> SessionDirs {
        SessionDirs {
            own: config_dir.join(session_copies::OWN_DIR),
            peers: data_dir.join(session_copies::PEER_DIR),
            in_cluster,
        }
    }

    /// `text` with the lines that have ocserv save its sessions, and in a
    /// cluster look into the other servers' copies, or without them when it
    /// is not to `save` any. A line for another directory is the admin's own
    /// and stays while sessions are saved.
    fn in_text(&self, text: &str, save: bool) -> String {
        let text = with_dir(text, session_copies::OWN_OPTION, &self.own, save, save);
        with_dir(
            &text,
            session_copies::PEER_OPTION,
            &self.peers,
            save,
            save && self.in_cluster,
        )
    }
}

/// `text` with a line that gives `option` the directory `dir` while it is
/// `wanted`. The line of another directory stays while sessions are saved,
/// as `save` says.
fn with_dir(text: &str, option: &str, dir: &Path, save: bool, wanted: bool) -> String {
    let dir = dir.display().to_string();
    let config = ServerConfig::parse(text);
    match config.last(&[option]) {
        None if wanted => with_option(text, option, &[dir]),
        Some(named) if !save || (!wanted && named == dir) => with_option(text, option, &[]),
        None | Some(_) => text.to_owned(),
    }
}

/// ocserv's option to pass many packets to and from the kernel with one
/// call, which only the ocserv of packages.ocpanel.app has.
pub const BURSTS_OPTION: &str = "packet-bursts";

/// `text` with packet bursts turned on or off as `chosen`. Without a choice
/// a line of the admin's own stays, and a text without one turns them on.
fn with_bursts(text: &str, chosen: Option<bool>) -> String {
    let given = ServerConfig::parse(text).last(&[BURSTS_OPTION]).is_some();
    match chosen {
        None if given => text.to_owned(),
        None | Some(true) => with_option(text, BURSTS_OPTION, &["true".to_owned()]),
        Some(false) => with_option(text, BURSTS_OPTION, &[]),
    }
}

/// Gives the global option `option` the `values` in the ocserv.conf at
/// `path`, as [`with_option`] does, for the installer.
pub fn set_option_in_file(path: &Path, option: &str, values: &[String]) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    replace_config(path, &with_option(&text, option, values))
}

/// Replaces the ocserv.conf at `path` with `text` in one rename, keeping its
/// owner and mode.
fn replace_config(path: &Path, text: &str) -> Result<(), String> {
    let metadata = fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut next = path.as_os_str().to_owned();
    next.push(".next");
    let next = PathBuf::from(next);
    fs::write(&next, text).map_err(|error| format!("{}: {error}", next.display()))?;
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
        Way::Routes
        | Way::Sessions
        | Way::Bursts
        | Way::Fips
        | Way::Kept
        | Way::Firewall
        | Way::Panel => Vec::new(),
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
        Way::Sessions | Way::Bursts | Way::Fips | Way::Kept | Way::Firewall | Way::Panel => {
            Vec::new()
        }
    }
}

/// ocserv's own values of the yes-or-no options the Settings page offers as
/// a choice, which an ocserv.conf without their lines leaves them at.
const OCSERV_DEFAULTS: &[(&str, &str)] = &[
    ("tunnel-all-dns", "false"),
    ("listen-host-is-dyndns", "false"),
    ("listen-proxy-proto", "false"),
    ("restrict-user-to-routes", "false"),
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
        Way::Cisco => conf.cisco_compatible().to_string(),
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
        Way::Sessions => conf
            .last(&[session_copies::OWN_OPTION])
            .is_some()
            .to_string(),
        Way::Bursts => (conf.last(&[BURSTS_OPTION]) == Some("true")).to_string(),
        Way::Fips => (conf.last(&[fips::OPTION]) == Some(fips::PRIORITIES)).to_string(),
        Way::Firewall => "false".to_owned(),
        Way::Kept | Way::Panel => String::new(),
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
    let mut text = fips::without_lines(live);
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
    if fips::wanted(stored) {
        text = fips::with_lines(&text);
    }
    let conf = ServerConfig::parse(&text);
    let mut record = Vec::with_capacity(SPECS.len());
    for spec in SPECS {
        let (apply, way) = way_of(spec.name)?;
        let line = match (way, apply, earlier(spec.name)) {
            (Way::Kept, _, _) => (Source::Override("ocserv.conf".to_owned()), String::new()),
            // A record of an ocpanel that did not have the setting on a
            // plain host names no value.
            (_, Apply::Start, Some((_, _, source, value))) if *source != Source::Host => {
                (source.clone(), value.clone())
            }
            (_, _, _) => match stored.get(spec.name) {
                Some(value) if matches!(way, Way::Panel | Way::Firewall) => {
                    (Source::Panel, value.clone())
                }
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

/// ocserv's service on a plain host.
pub trait Restart: Send {
    /// Restarts ocserv, so that the options a reload does not apply take
    /// effect.
    fn restart(&mut self) -> Result<(), String>;

    /// Has the service start ocserv with GnuTLS in FIPS mode from its next
    /// start on, or without when not `on`.
    fn fips_mode(&mut self, on: bool) -> Result<(), String>;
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

    fn fips_mode(&mut self, on: bool) -> Result<(), String> {
        if !fips::set_for_systemd(Path::new("/etc/systemd/system"), &self.unit, on)? {
            return Ok(());
        }
        let ran = crate::command::run("systemctl", &["daemon-reload"], &[])?;
        if ran.status.success() {
            return Ok(());
        }
        Err(ran.failed("systemctl could not read the units again"))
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
/// the stored file for each one the environment leaves unset. There, this
/// process's TLS follows the stored FIPS_MODE from then on.
pub fn settings() -> Result<crate::config::Settings, String> {
    use crate::config::Settings;
    let settings = Settings::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    if !settings.plain_host {
        return Ok(settings);
    }
    let file = settings.data_dir.join("settings.env");
    let stored = server_settings::read_stored(&file)?;
    crate::tls::follow_fips_mode_in(file);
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

    fn fips_mode(&mut self, on: bool) -> Result<(), String> {
        fips::set_for_openrc(Path::new("/etc/conf.d"), &self.service, on)
    }
}

/// The service `name`, which runs ocserv, with the service manager of this
/// host.
#[cfg(unix)]
pub fn service_of_this_host(name: &str) -> Box<dyn Restart> {
    match Init::of_this_host() {
        Init::Systemd => Box::new(Systemd {
            unit: name.to_owned(),
        }),
        Init::OpenRc => Box::new(OpenRc {
            service: name.to_owned(),
        }),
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

/// Whether `printed`, by ocserv's check of a configuration, has the warning
/// for an option that ocserv does not have.
fn skips(printed: &str, option: &str) -> bool {
    printed.contains(&format!("skipping unknown option '{option}'"))
}

/// Writes to the log why ocserv.conf keeps the lines of the options that
/// [`Host::with_own_options`] sets.
fn note_unplaced(problem: &str) {
    log_warn!(
        "helper",
        "ocserv.conf keeps its lines about saved sessions and packet bursts as they are: {problem}"
    );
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
    /// The certificate of the devices' CA, which ocserv.conf names while
    /// the file exists.
    pub device_ca: PathBuf,
    /// Where ocserv saves its sessions.
    pub sessions: SessionDirs,
}

impl Host {
    /// The builder of the host `settings` are for, with its configuration in
    /// `config_dir`.
    pub fn of(settings: &crate::config::Settings, config_dir: &Path) -> Host {
        let data_dir = &settings.data_dir;
        Host {
            config: settings.ocserv_config.clone(),
            state: data_dir.join("settings-record"),
            stored: data_dir.join("settings.env"),
            device_ca: settings.certs_dir.join(devicecheck::CA_FILE),
            sessions: SessionDirs::of(config_dir, data_dir, settings.failover.is_some()),
        }
    }

    /// `live` with the lines of [`SessionDirs`] and [`with_bursts`] as their
    /// settings ask for in `stored`, each on unless its setting says
    /// otherwise, and without the lines of an option this ocserv lacks.
    fn with_own_options(
        &self,
        live: &str,
        stored: &BTreeMap<String, String>,
    ) -> Result<String, String> {
        let chosen = |setting: &str| stored.get(setting).map(|value| value == "true");
        let save = chosen("SAVE_SESSIONS") != Some(false)
            && self.has_option(session_copies::OWN_OPTION)?;
        let bursts = chosen("PACKET_BURSTS");
        let bursts = match bursts != Some(false) && self.has_option(BURSTS_OPTION)? {
            true => bursts,
            false => Some(false),
        };
        Ok(with_bursts(&self.sessions.in_text(live, save), bursts))
    }

    /// Gives ocserv.conf the lines of saved sessions and packet bursts as
    /// they belong there, changing nothing else, before the panel starts.
    /// Returns whether it changed, so that ocserv has to read it again.
    pub fn place_own_options(&self) -> Result<bool, String> {
        let live = fs::read_to_string(&self.config)
            .map_err(|error| format!("{}: {error}", self.config.display()))?;
        let text = self.with_own_options(&live, &server_settings::read_stored(&self.stored)?)?;
        let changed = text != live;
        if changed {
            replace_config(&self.config, &text)?;
        }
        Ok(changed)
    }

    /// Has ocserv check the configuration `text`, which only root can read in
    /// a file beside the record of the settings.
    fn checked(&self, text: &str) -> Result<crate::command::Ran, String> {
        let copy = self.state.with_extension("probe");
        let path = copy
            .to_str()
            .ok_or_else(|| format!("{} is not a UTF-8 path", copy.display()))?;
        crate::files::write_private(&copy, text.as_bytes())?;
        let ran = crate::command::run("ocserv", &["--test-config", "--config", path], &[]);
        fs::remove_file(&copy).map_err(|error| format!("{}: {error}", copy.display()))?;
        ran
    }

    /// Whether Cisco's older UDP channel stays on with `text`, an ocserv.conf
    /// with FIPS mode's lines, since ocserv without a patch of ocpanel's turns
    /// it on for cisco-client-compat. An ocserv that cannot check `text`
    /// counts as one that does.
    fn keeps_old_channel(&self, text: &str) -> bool {
        match self.checked(text) {
            Ok(ran) => fips::channel_stays(&ran.stderr) || fips::channel_stays(&ran.stdout),
            Err(problem) => {
                log_warn!(
                    "helper",
                    "FIPS mode turns ocserv's UDP port off, since ocserv could not say whether \
                     it turns off Cisco's older UDP channel: {problem}"
                );
                true
            }
        }
    }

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
        let live = match self.with_own_options(&live, &stored) {
            Ok(text) => text,
            Err(problem) => {
                note_unplaced(&problem);
                live
            }
        };
        let (text, record) = build(&live, &stored, before.as_deref())?;
        let text = match fips::wanted(&stored) && self.keeps_old_channel(&text) {
            true => fips::without_udp(&text),
            false => text,
        };
        let text = with_device_ca(&text, &self.device_ca)?;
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

    fn place_options(&mut self) -> bool {
        match self.place_own_options() {
            Ok(changed) => changed,
            Err(problem) => {
                note_unplaced(&problem);
                false
            }
        }
    }

    fn fips_refusal(&self) -> Result<Option<String>, String> {
        crate::gnutls::fips_refusal()
    }

    /// Has ocserv check a copy of its configuration that sets the option,
    /// since an ocserv without the option warns that it skips it.
    fn has_option(&self, option: &str) -> Result<bool, String> {
        let live = fs::read_to_string(&self.config)
            .map_err(|error| format!("{}: {error}", self.config.display()))?;
        let value = match option {
            BURSTS_OPTION => "true".to_owned(),
            session_copies::OWN_OPTION => self.sessions.own.display().to_string(),
            _ => self.device_ca.display().to_string(),
        };
        let ran = self.checked(&with_option(&live, option, &[value]))?;
        if skips(&ran.stderr, option) || skips(&ran.stdout, option) {
            return Ok(false);
        }
        match ran.status.success() {
            true => Ok(true),
            false => Err(ran.failed("ocserv could not check its configuration")),
        }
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

    /// The Settings page says of a whole tab whether ocserv.conf contains its
    /// settings.
    #[test]
    fn a_sections_settings_are_all_the_panels_own_or_none_is() {
        let mut sections: BTreeMap<&str, bool> = BTreeMap::new();
        for spec in SPECS {
            let own = panel_stores(spec.name).unwrap();
            let first = *sections.entry(spec.section).or_insert(own);
            assert_eq!(own, first, "{} in {}", spec.name, spec.section);
        }
        assert!(!sections["DNS"]);
        assert!(sections[server_settings::INTRUSION_DETECTION]);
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
        let nat = record_of(&record, "NAT");
        assert_eq!((&nat.2, nat.3.as_str()), (&Source::Default, "false"));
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
    fn fips_mode_is_in_ocserv_conf_at_the_save_and_in_the_record_at_the_restart() {
        let live = "tls-priorities = \"NORMAL\"\nmax-clients = 8\n";
        let off = stored(&[]);
        let on = stored(&[(fips::SETTING, "true")]);
        let (same, before) = build(live, &off, None).unwrap();
        assert_eq!(same, live);
        let line = |source: Source, value: &str| {
            (
                fips::SETTING.to_owned(),
                Apply::Start,
                source,
                value.to_owned(),
            )
        };
        let without = line(Source::Default, "false");
        assert_eq!(record_of(&before, fips::SETTING), &without);

        let (text, waiting) = build(live, &on, Some(&before)).unwrap();
        let conf = ServerConfig::parse(&text);
        assert_eq!(conf.last(&[fips::OPTION]), Some(fips::PRIORITIES));
        assert_eq!(record_of(&waiting, fips::SETTING), &without);
        let (again, restarted) = build(&text, &on, None).unwrap();
        assert_eq!(again, text);
        assert_eq!(
            record_of(&restarted, fips::SETTING),
            &line(Source::Panel, "true")
        );
        let (back, _) = build(&text, &off, Some(&restarted)).unwrap();
        assert_eq!(back, live);

        // The record of an ocpanel that did not have the setting on a host.
        let mut older = before.clone();
        for entry in &mut older {
            if entry.0 == fips::SETTING {
                entry.2 = Source::Host;
                entry.3 = String::new();
            }
        }
        let (_, taken_up) = build(live, &off, Some(&older)).unwrap();
        assert_eq!(record_of(&taken_up, fips::SETTING), &without);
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
    fn the_devices_ca_has_a_line_while_its_file_exists_and_an_admins_own_line_stays() {
        let dir = crate::testdir::TestDir::new();
        let file = dir.path().join("device-ca.pem");
        let naming = |path: &str| with_option(SAMPLE, devicecheck::CA_OPTION, &[path.to_owned()]);
        let own = naming(&file.display().to_string());
        let admins = naming("/etc/pki/devices.pem");
        let built = |text: &str| with_device_ca(text, &file).unwrap();
        for text in [SAMPLE, &admins] {
            assert_eq!(built(text), text);
        }
        assert_eq!(built(&own), SAMPLE);
        fs::write(&file, "the CA's certificate").unwrap();
        for text in [SAMPLE, &own] {
            assert_eq!(built(text), own);
        }
        assert_eq!(built(&admins), admins);
    }

    #[test]
    fn the_directories_of_saved_sessions_come_and_go_with_the_setting_and_the_cluster() {
        let alone = SessionDirs::of(Path::new("/srv/vpn"), Path::new("/srv/vpn/panel"), false);
        let in_cluster = SessionDirs {
            in_cluster: true,
            ..SessionDirs::of(Path::new("/srv/vpn"), Path::new("/srv/vpn/panel"), false)
        };
        let named = |text: &str| {
            let config = ServerConfig::parse(text);
            [session_copies::OWN_OPTION, session_copies::PEER_OPTION]
                .map(|option| config.last(&[option]).map(|dir| dir.replace('\\', "/")))
        };
        let own = || Some("/srv/vpn/sessions".to_owned());
        let peers = || Some("/srv/vpn/panel/peer-sessions".to_owned());
        assert_eq!(alone.in_text(SAMPLE, false), SAMPLE);
        let saved = alone.in_text(SAMPLE, true);
        assert_eq!(named(&saved), [own(), None]);
        let shared = in_cluster.in_text(&saved, true);
        assert_eq!(named(&shared), [own(), peers()]);
        for (dirs, text) in [(&alone, &saved), (&in_cluster, &shared)] {
            assert_eq!(&dirs.in_text(text, true), text);
        }
        assert_eq!(alone.in_text(&shared, true), saved, "it left the cluster");
        assert_eq!(in_cluster.in_text(&shared, false), SAMPLE);

        let admins = with_option(
            SAMPLE,
            session_copies::OWN_OPTION,
            &["/var/spool/vpn".to_owned()],
        );
        assert_eq!(alone.in_text(&admins, true), admins);
        assert_eq!(alone.in_text(&admins, false), SAMPLE);
        for (text, value) in [(SAMPLE, "false"), (&saved, "true"), (&admins, "true")] {
            let (built, record) = build(text, &stored(&[]), None).unwrap();
            assert_eq!(built, text);
            assert_eq!(record_of(&record, "SAVE_SESSIONS").3, value);
        }
    }

    #[test]
    fn packet_bursts_are_on_until_the_setting_or_a_line_of_the_admins_own_turns_them_off() {
        let on = with_bursts(SAMPLE, None);
        assert!(
            on.contains("dns = 8.8.8.8\npacket-bursts = true\n[vhost:"),
            "{on}"
        );
        let admins = with_option(SAMPLE, BURSTS_OPTION, &["false".to_owned()]);
        for (text, chosen, expected) in [
            (&*on, None, &*on),
            (&on, Some(true), &on),
            (&on, Some(false), SAMPLE),
            (SAMPLE, Some(false), SAMPLE),
            (&admins, None, &admins),
            (&admins, Some(true), &on),
            (&admins, Some(false), SAMPLE),
        ] {
            assert_eq!(with_bursts(text, chosen), expected, "{chosen:?}");
        }
        for (text, value) in [(SAMPLE, "false"), (&on, "true"), (&admins, "false")] {
            let (built, record) = build(text, &stored(&[]), None).unwrap();
            assert_eq!(built, text);
            assert_eq!(record_of(&record, "PACKET_BURSTS").3, value);
        }
    }

    #[test]
    fn an_ocserv_without_an_option_warns_that_it_skips_it() {
        let printed = "warning: skipping unknown option 'device-ca-cert'\n";
        assert!(skips(printed, "device-ca-cert"));
        assert!(!skips(printed, "device-ca"));
        assert!(!skips("", "device-ca-cert"));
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
            "ocpanel-ids.openrc",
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
