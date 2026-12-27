//! ocpanel, the web administration panel of docker-openconnect.
//!
//! `check-config` validates the panel's settings and reports what they
//! enable; the entrypoint runs it before it starts the panel. `helper` is the
//! root side of the panel, and it starts `web`, the unprivileged side.
//!
//! The helper and the web process run only on Linux. Elsewhere only the tests
//! and the development server run, so the code that only those two processes
//! call is unused there.
#![cfg_attr(not(unix), allow(dead_code))]

mod adminviews;
mod alert_send;
mod alerts;
mod anyconnect;
mod apitokens;
mod app;
mod app_certs;
mod app_hosts;
mod appchecks;
mod applook;
mod assets;
mod attention;
mod audit;
mod audit_actions;
mod backup;
mod backup_command;
mod blocklist;
mod brands;
mod catalog;
mod charon;
mod check_slots;
mod client;
mod clientcerts;
mod clock;
mod cloudflare_ranges;
mod cluster;
mod command;
mod config;
mod conntrack;
mod console;
mod countries;
mod crowdsec;
mod ddns;
#[cfg(debug_assertions)]
mod demo;
mod der;
#[cfg(debug_assertions)]
mod dev;
mod devicecheck;
mod dns_filters;
mod dnslookup;
mod dnswire;
#[cfg(target_os = "linux")]
mod domain_system;
mod domain_watch;
mod domains;
mod event_text;
mod events;
mod exclusive;
mod exposure;
mod extras;
mod failover;
#[cfg(any(test, debug_assertions))]
mod failover_fixtures;
#[cfg(unix)]
mod failover_run;
mod fanout;
mod files;
mod fileshares;
mod firewall;
mod geoip;
mod gnutls;
mod googlepull;
mod guard;
#[cfg(unix)]
mod helper;
mod history;
mod host_config;
mod host_firewall;
mod host_nat;
mod icons;
mod identities;
mod ids;
mod imageca;
mod ipsec;
mod kit;
#[cfg(unix)]
mod launch;
mod ldapclient;
mod ldapdirs;
mod location;
mod lockdown;
mod locks;
mod member_slots;
mod metrics;
mod mmdb;
mod neighbors;
mod net;
mod netlink;
mod nflog;
mod nfqueue;
mod nftset;
mod notifications;
mod occtl;
mod oidc;
mod oidcclient;
mod oidcclients;
mod oidcexchange;
mod oidcgrants;
mod oidckeys;
mod oidcprovider;
mod oidcsubjects;
mod onboarding;
mod otpfile;
mod outbox;
mod overrides;
mod passkey;
mod passphrase;
mod password;
mod peer;
mod pki;
mod policy;
mod policy_firewall;
mod portal;
mod private_key;
mod profiles;
mod protocol;
mod qr;
mod quota;
mod rdpdesktops;
mod rdpwire;
mod refusals;
mod repeats;
mod replica;
mod replication;
mod restapi;
mod rtnetlink;
mod scan;
#[cfg(target_os = "linux")]
mod scanner;
mod scim;
mod scimdirs;
mod search;
mod secret;
mod server;
mod server_settings;
mod serverapi;
mod serverconf;
mod serverkey;
mod servers;
mod service;
mod session_copies;
mod session_lists;
mod sessions;
mod settings_file;
mod settings_help;
mod siem;
mod siemdests;
mod siemsend;
mod signin;
mod site_routes;
mod sites;
mod speed;
mod sshhosts;
#[cfg(unix)]
mod stops;
mod store;
#[cfg(test)]
mod testdir;
mod tls;
mod totp;
mod tunnel_admission;
#[cfg(target_os = "linux")]
mod tunnel_daemon;
mod tunnel_keeper;
#[cfg(target_os = "linux")]
mod tunnel_run;
mod units;
mod vici;
mod views;
mod vncdesktops;
mod vpnusers;
#[cfg(unix)]
mod web;
mod webapps;
#[cfg(unix)]
mod witness;

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::ExitCode;

use console::log_error;

const USAGE: &str = "\
Usage: ocpanel <command>

Commands:
  check-config      Check the PANEL_* settings and report what they enable; on
                    a plain host those in /etc/ocpanel/ocpanel.env, as root
  allowed-networks  Print the networks that may connect to the panel, one per line
  port              Print the port the panel listens on
  blocked-networks  Print the networks on the firewall blocklist, one per line
  check-address <address>
                    Exit with 1, naming the block, when the address is on the
                    firewall blocklist; ocserv's session script refuses it
  check-user <name> Exit with 1, saying why, when a data allowance or last day
                    refuses the user, or certificates sign users in and the
                    user is locked or not in the password file
  check-device      Exit with 1, saying why, when a group of the VPN user whose
                    sign-in ocserv's session script reports needs a compliant
                    device, and the device is not compliant or could not be
                    checked
  check-location    Exit with 1, saying why, when the location checks refuse
                    the VPN sign-in ocserv's session script reports; a check
                    that cannot run allows the sign-in
  site-sync [connect | disconnect]
                    Bring the firewall's site-to-site part up to date: at
                    start, with the site rules' routes in the users' and
                    groups' files, or for the session ocserv's session script
                    reports
  site-routes       Print the routes the site rules give every VPN client,
                    one a line, for the server's routes in split-tunnel mode
  quota-report-time Print the seconds between ocserv's reports of each
                    session's traffic that data allowances need, when any
                    allowance is set
  panel-settings    Print the variables the Settings page changes, one a line:
                    the PANEL_SETTINGS of docker-openconnect's entrypoint
  ocserv-option <file> <option>
                    Print each value the global options of an ocserv
                    configuration give the option, one a line
  set-ocserv-option <file> <option> [<value>...]
                    Give the option those values, a line each, in the global
                    options of an ocserv configuration, or remove it, keeping
                    every other line and the file's owner and mode
  host-firewall [--remove | --probe]
                    On a plain host, load ocpanel's own firewall, the firewall
                    policy and the country rules; --remove takes all of it out,
                    and --probe prints whether the kernel can check where
                    tunnel traffic comes from
  host-options      On a plain host, put the lines into ocserv.conf that have
                    ocserv save its sessions and pass packets in bursts, or
                    remove them, as the Settings page says, and have a
                    running ocserv read it again
  host-ids [--wanted | --prepare | --stopped]
                    On a plain host, run Suricata on the VPN's traffic, as the
                    service ocpanel-ids does; --wanted exits with 1 while
                    intrusion detection is off, --prepare loads Suricata's
                    firewall rules before ocserv starts, and --stopped takes
                    them out when intrusion detection is off
  host-tunnels --remove
                    On a plain host, end ocpanel's IPsec tunnels in the host's
                    strongSwan and remove their interfaces
  setup [<option>...]
                    After installing ocpanel's .deb, .rpm or .apk, set it up
                    beside this host's ocserv: write /etc/ocpanel/ocpanel.env,
                    make the session hook ocserv's connect-script and
                    disconnect-script, and start ocpanel; setup --help lists
                    the options, and setup --uninstall undoes it
  sign-in-methods   Print the AUTH_METHOD values the panel names, one a line
  anyconnect-profile <path>
                    Write to the path the AnyConnect profile that lists the
                    servers in BACKUP_SERVERS, each a backup of the others;
                    with CAMOUFLAGE_SECRET, every address contains the secret
                    and the clients' captive portal detection is off
  oidc-config <path>
                    Write to the path, for root only, the configuration of the
                    OIDC browser login OIDC_ISSUER and OIDC_CLIENT_ID turn on
  oidc-check        Exit with 1, saying why, unless the provider OIDC_ISSUER
                    names returns its metadata and keys, checked against the CA
                    bundle ocserv's libcurl reads
  country-sync      Load the country rules, the environment's or the panel's,
                    into the firewall, or remove them while the rule is off
  country-defaults  Start a new server's country rules: block Iran and North
                    Korea, unless the country database places this server's
                    address in one of them, or rules are stored already
  geoip-update      With a MaxMind key, download GeoLite2 Country when there is
                    no copy or the copy is three days old
  ids-unpack        Unpack the ET Open rules kept in CONFIG_DIR/ids into
                    IDS_RUNTIME_DIR for Suricata; exit with 3 when none are kept
  ids-rules <suricata version>
                    Keep the ET Open rules for that Suricata current: check now,
                    then daily, or hourly after a failure, and have Suricata load
                    each new set
  ids-log           Write each alert Suricata sends to IDS_RUNTIME_DIR's socket
                    to the container log, one line each, while the panel is off
  failover-start    With FAILOVER_ENABLED, join the cluster FAILOVER_PRIMARY
                    names with FAILOVER_JOIN_TOKEN when in none, and on a
                    replica take the primary's shared files before ocserv starts
  role              Print this server's role in its cluster: primary, replica,
                    witness or none; exit with 0 only on the primary, for a
                    keepalived check script
  backup [--plain] [--with-location-databases] [--passphrase-file <path>]
                    Write a backup of CONFIG_DIR to standard output, encrypted
                    with the passphrase in OCPANEL_PASSPHRASE or the file, or
                    plain with --plain
  restore [--lay-over] [--discard-replaced] [--passphrase-file <path>]
                    Check the backup on standard input and stage it for the
                    next start, which replaces CONFIG_DIR with it, keeping what
                    it replaces unless --discard-replaced; --lay-over keeps
                    files that are not in the backup
  restore-staged    Move a staged restore into place; the entrypoint runs it at
                    every start
  witness           Run a cluster's witness, as FAILOVER_ROLE=witness does
  witness --check   Exit with 1, saying why, where the witness stays off: on a
                    plain host with ocpanel's server installed
  helper           Run the root side of the panel, which starts the web side
  web <socket>      Run the unprivileged side of the panel (started by the helper)
  log-relay         Copy ocserv's log from standard input to standard error,
                    each line in the container log's shape, and record its
                    failed sign-ins and bans in $PANEL_EVENTS_DIR when it is set
  log <info|warn|error> <source> <message>...
                    Write one line to the container log, INFO to standard
                    output and WARN and ERROR to standard error, colored as
                    LOG_COLOR, NO_COLOR and the terminal allow
  banner            Print the banner the container starts with: the ocpanel
                    logo beside its name, version, company and author
  record-event      Record the connect or disconnect that ocserv's session
                    script reports in $PANEL_EVENTS_DIR
  --version         Print the version
  --help            Print this help
";

/// Exit status for a usage error or an invalid setting.
const EXIT_USAGE: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command] if command == "--version" || command == "-V" => {
            println!("ocpanel {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [command] if command == "--help" || command == "-h" => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        [command] if command == "check-config" => check_config(),
        [command] if command == "allowed-networks" => allowed_networks(),
        [command] if command == "port" => port(),
        [command] if command == "portal-port" => portal_port(),
        [command] if command == "apps-port" => apps_port(),
        [command] if command == "metrics-port" => metrics_port(),
        [command] if command == "metrics-networks" => metrics_networks(),
        [command] if command == "blocked-networks" => blocked_networks(),
        [command] if command == "panel-settings" => {
            for spec in server_settings::SPECS {
                println!("{}", spec.name);
            }
            ExitCode::SUCCESS
        }
        [command] if command == "sign-in-methods" => {
            for (method, _) in app::SIGN_IN_METHODS {
                println!("{method}");
            }
            ExitCode::SUCCESS
        }
        [command, file, option] if command == "ocserv-option" => {
            ocserv_option(Path::new(file), &option.to_string_lossy())
        }
        [command, file, option, values @ ..] if command == "set-ocserv-option" => {
            set_ocserv_option(Path::new(file), &option.to_string_lossy(), values)
        }
        #[cfg(unix)]
        [command, rest @ ..] if command == "host-firewall" => host_firewall(rest),
        #[cfg(unix)]
        [command] if command == "host-options" => match host_options() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("ocpanel host-options: {error}");
                ExitCode::FAILURE
            }
        },
        #[cfg(target_os = "linux")]
        [command, rest @ ..] if command == "host-ids" => host_ids(rest),
        #[cfg(target_os = "linux")]
        [command, option] if command == "host-tunnels" && option == "--remove" => {
            match tunnel_run::end_on_host() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ocpanel host-tunnels: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(unix)]
        [command, rest @ ..] if command == "setup" => setup(rest),
        [command, address] if command == "check-address" => {
            check_address(&address.to_string_lossy())
        }
        [command, name] if command == "check-user" => check_user(&name.to_string_lossy()),
        [command, path] if command == "anyconnect-profile" => {
            match anyconnect::write(&|name: &str| std::env::var_os(name), Path::new(path)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ocpanel anyconnect-profile: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        [command, path] if command == "oidc-config" => {
            match oidc::write(&|name: &str| std::env::var_os(name), Path::new(path)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ocpanel oidc-config: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        [command] if command == "oidc-check" => {
            match oidc::check(
                &|name: &str| std::env::var_os(name),
                Path::new(oidc::CA_BUNDLE),
            ) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("{error}");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(unix)]
        [command] if command == "check-device" => check_device(),
        #[cfg(unix)]
        [command] if command == "check-location" => check_location(),
        [command] if command == "portal-networks" => portal_networks(),
        [command] if command == "cloudflare-ports" => cloudflare_ports(),
        [command] if command == "log-relay" => log_relay(),
        [command, level, source, message @ ..] if command == "log" => {
            log_line(level, source, message)
        }
        [command] if command == "banner" => {
            match console::print_banner(env!("CARGO_PKG_VERSION")) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ocpanel banner: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        [command] if command == "record-event" => record_event(),
        #[cfg(unix)]
        [command] if command == "site-sync" => site_sync(None),
        #[cfg(unix)]
        [command, reason] if command == "site-sync" => site_sync(Some(&reason.to_string_lossy())),
        #[cfg(unix)]
        [command] if command == "site-routes" => print_site_routes(),
        #[cfg(unix)]
        [command] if command == "quota-report-time" => print_quota_report_time(),
        [command] if command == "country-defaults" => {
            match countries::start_new_server_rules(&|name: &str| std::env::var_os(name)) {
                Ok(note) => {
                    println!("{note}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("ocpanel country-defaults: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(unix)]
        [command] if command == "country-sync" => {
            match countries::sync(&|name: &str| std::env::var_os(name)) {
                Ok(None) => ExitCode::SUCCESS,
                Ok(Some(note)) => {
                    eprintln!("ocpanel country-sync: {note}");
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("ocpanel country-sync: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        #[cfg(unix)]
        [command] if command == "geoip-update" => geoip_update(),
        [command] if command == "ids-unpack" => ids_unpack(),
        #[cfg(target_os = "linux")]
        [command, version] if command == "ids-rules" => ids_rules(&version.to_string_lossy()),
        #[cfg(target_os = "linux")]
        [command] if command == "ids-log" => ids_log(),
        #[cfg(unix)]
        [command] if command == "failover-start" => failover_start(),
        [command] if command == "role" => role(),
        [command, rest @ ..] if command == "backup" => backup_command::backup(rest),
        [command, rest @ ..] if command == "restore" => backup_command::restore(rest),
        [command] if command == "restore-staged" => backup_command::restore_staged(),
        #[cfg(unix)]
        [command, flag] if command == "witness" && flag == "--check" => {
            match witness::stands_down_here() {
                Some(reason) => {
                    println!("{reason}");
                    ExitCode::FAILURE
                }
                None => ExitCode::SUCCESS,
            }
        }
        #[cfg(unix)]
        [command] if command == "witness" => match witness::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                log_error!("witness", "{error}");
                ExitCode::FAILURE
            }
        },
        #[cfg(debug_assertions)]
        [command, port] if command == "dev-server" => dev::run(&port.to_string_lossy()),
        #[cfg(debug_assertions)]
        [command] if command == "demo-server" => demo::run(),
        #[cfg(unix)]
        [command] if command == "helper" => helper::run(),
        #[cfg(unix)]
        [command, socket] if command == "web" => web::run(std::path::Path::new(socket)),
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints each value the global options of the ocserv configuration at
/// `file` give `option`, one a line, for the installer.
fn ocserv_option(file: &Path, option: &str) -> ExitCode {
    match serverconf::ServerConfig::read(file) {
        Ok(config) => {
            for value in config.values(option) {
                println!("{value}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel ocserv-option: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Gives `option` the `values` in the global options of the ocserv
/// configuration at `file`, or removes it, for the installer.
fn set_ocserv_option(file: &Path, option: &str, values: &[std::ffi::OsString]) -> ExitCode {
    let set = values
        .iter()
        .map(|value| {
            value
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{value:?} is not UTF-8 text"))
        })
        .collect::<Result<Vec<_>, _>>()
        .and_then(|values| host_config::set_option_in_file(file, option, &values));
    match set {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel set-ocserv-option: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The installer ocpanel's .deb, .rpm and .apk put beside the session hook.
#[cfg(unix)]
const PACKAGED_INSTALLER: &str = "/usr/libexec/ocpanel/install.sh";

/// `ocpanel setup`: runs the packaged installer with --packaged and the
/// options given. The installer prints what it did and why it failed.
#[cfg(unix)]
fn setup(options: &[std::ffi::OsString]) -> ExitCode {
    let ran = std::process::Command::new("/bin/sh")
        .arg(PACKAGED_INSTALLER)
        .arg("--packaged")
        .args(options)
        .status();
    match ran {
        Ok(status) => {
            if status.success() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("ocpanel setup: {PACKAGED_INSTALLER}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `ocpanel host-firewall`: loads ocpanel's own firewall on a plain host,
/// then the firewall policy and the country rules, as firewall.sh does in
/// the image; with --remove takes all of it out, and with --probe prints
/// whether the kernel can check where tunnel traffic comes from.
#[cfg(unix)]
fn host_firewall(args: &[std::ffi::OsString]) -> ExitCode {
    let done = match args {
        [] => load_host_firewall(),
        [flag] if flag == "--remove" => host_backend().and_then(host_firewall::remove),
        [flag] if flag == "--probe" => host_backend()
            .and_then(host_firewall::source_check_works)
            .map(|works| println!("{works}")),
        _other => {
            eprint!("{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel host-firewall: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `ocpanel host-options`: gives a plain host's ocserv.conf the lines that
/// have ocserv save its sessions and pass packets in bursts, as the panel's
/// settings say, and has a running ocserv read it again when that changed
/// it. It runs before the panel's helper, so that the installer, which edits
/// the file once the panel is started, never does so at the same time.
#[cfg(unix)]
fn host_options() -> Result<(), String> {
    use occtl::Control;
    let settings = host_config::settings()?;
    if !settings.plain_host {
        return Err("PANEL_HOST is not true; in the image the entrypoint does this".to_owned());
    }
    let config_dir = config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    files::create_private_dir(&settings.data_dir)?;
    if host_config::Host::of(&settings, &config_dir).place_own_options()?
        && occtl::Occtl.status()? != occtl::Status::Offline
    {
        occtl::Occtl.reload().map_err(|error| {
            format!(
                "{} changed, which ocserv takes up when it reads it again: {error}",
                settings.ocserv_config.display()
            )
        })?;
    }
    Ok(())
}

/// `ocpanel host-ids`: runs a plain host's Suricata, and with an option what
/// its service does before and after that. `--wanted` exits with 255 when it
/// cannot tell, since systemd takes a smaller status for a no.
#[cfg(target_os = "linux")]
fn host_ids(rest: &[OsString]) -> ExitCode {
    let ran = match rest {
        [] => ids::host::run(),
        [option] if option == "--prepare" => ids::host::prepare(),
        [option] if option == "--stopped" => ids::host::stopped(),
        [option] if option == "--wanted" => {
            return match ids::host::wanted() {
                Ok(true) => ExitCode::SUCCESS,
                Ok(false) => ExitCode::FAILURE,
                Err(error) => {
                    log_error!("ids", "{error}");
                    ExitCode::from(u8::MAX)
                }
            };
        }
        _ => {
            eprintln!("ocpanel host-ids takes --wanted, --prepare or --stopped, or nothing");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match ran {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log_error!("ids", "{error}");
            ExitCode::FAILURE
        }
    }
}

/// The firewall PANEL_FIREWALL names on a plain host.
#[cfg(unix)]
fn host_backend() -> Result<firewall::Backend, String> {
    match config::text(&|name: &str| std::env::var_os(name), "PANEL_FIREWALL")
        .map_err(|error| error.to_string())?
    {
        Some(value) => firewall::Backend::parse(&value),
        None => Err("PANEL_FIREWALL is not set; install.sh writes it".to_owned()),
    }
}

#[cfg(unix)]
fn load_host_firewall() -> Result<(), String> {
    let settings = host_config::settings()?;
    if !settings.plain_host {
        return Err(
            "PANEL_HOST is not true; in the image firewall.sh loads the firewall".to_owned(),
        );
    }
    let config = serverconf::ServerConfig::read(&settings.ocserv_config)?;
    host_firewall::check_device(&config)?;
    let now = clock::now()?;
    let blocked =
        blocklist::Blocklist::open(&settings.data_dir.join("blocklist.json"), settings.blocking)?
            .active(now)
            .map(|block| net::Network::parse(&block.network))
            .collect::<Result<Vec<_>, _>>()?;
    let stored = server_settings::read_stored(&settings.data_dir.join("settings.env"))?;
    let translated = host_nat::networks(&stored, &settings.ocserv_config)?;
    let spec = host_firewall::spec_of(&settings, &config, blocked, translated)?;
    host_firewall::load(&spec, host_backend()?)?;
    if let Err(error) = host_nat::forward_here(&spec.translated) {
        eprintln!("ocpanel host-firewall: {error}");
    }
    sync_sites(None)?;
    if let Some(note) = countries::sync(&host_config::with_extra(
        host_firewall::country_variables(&spec, &settings),
    ))? {
        eprintln!("ocpanel host-firewall: {note}");
    }
    Ok(())
}

/// Exit status of `ocpanel ids-unpack` when no rules are kept yet.
const EXIT_NO_RULES: u8 = 3;

/// The IDS's places for `command`, or the exit status of a command that
/// cannot run without them.
fn ids_places(command: &str) -> Result<ids::Places, ExitCode> {
    match ids::Places::from_env(&|name: &str| std::env::var_os(name)) {
        Ok(Some(places)) => Ok(places),
        Ok(None) => {
            eprintln!(
                "ocpanel {command}: {} is not set; the entrypoint sets it when the IDS is on",
                ids::RUNTIME_VARIABLE
            );
            Err(ExitCode::from(EXIT_USAGE))
        }
        Err(error) => {
            eprintln!("ocpanel {command}: {error}");
            Err(ExitCode::from(EXIT_USAGE))
        }
    }
}

/// What the rules shall block: the families IDS_ACTIONS names in the
/// environment, but for the signatures muted in the panel.
fn ids_blocking() -> Result<ids::Blocking, String> {
    let config_dir = config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let get = |name: &str| match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(format!("{name}: {error}")),
    };
    ids::Blocking::at_start(&get, &config_dir.join("panel").join(ids::MUTES_FILE))
}

/// Unpacks the ET Open rules kept in CONFIG_DIR/ids for Suricata, which the
/// entrypoint does at every start with the IDS on.
fn ids_unpack() -> ExitCode {
    let places = match ids_places("ids-unpack") {
        Ok(places) => places,
        Err(code) => return code,
    };
    match ids_blocking().and_then(|blocking| ids::unpack_kept(&places, &blocking)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(EXIT_NO_RULES),
        Err(error) => {
            eprintln!("ocpanel ids-unpack: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Keeps the ET Open rules for Suricata `version` current; returns only
/// when it cannot go on.
#[cfg(target_os = "linux")]
fn ids_rules(version: &str) -> ExitCode {
    let numbered = !version.is_empty()
        && version
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()));
    if !numbered {
        eprintln!("ocpanel ids-rules: '{version}' is not a Suricata version, as 8.0.8");
        return ExitCode::from(EXIT_USAGE);
    }
    let places = match ids_places("ids-rules") {
        Ok(places) => places,
        Err(code) => return code,
    };
    match ids::keep_current(&places, version) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log_error!("ids", "{error}");
            ExitCode::FAILURE
        }
    }
}

/// Writes Suricata's alerts to the container log while the panel is off;
/// returns only when it cannot go on.
#[cfg(target_os = "linux")]
fn ids_log() -> ExitCode {
    let places = match ids_places("ids-log") {
        Ok(places) => places,
        Err(code) => return code,
    };
    match ids::log_alerts(&places) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log_error!("ids", "{error}");
            ExitCode::FAILURE
        }
    }
}

/// Joins the cluster FAILOVER_PRIMARY names, once, when FAILOVER_ENABLED is
/// on and this server is in none, then pulls once on a replica. A failed
/// join stops the container's start; a failed pull leaves the server with
/// the shared files it has.
#[cfg(unix)]
fn failover_start() -> ExitCode {
    let settings = match config::StartSettings::from_env(|name| std::env::var_os(name)) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("ocpanel failover-start: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let Some(failover) = &settings.failover else {
        return ExitCode::SUCCESS;
    };
    let data_dir = settings.config_dir.join("panel");
    // On a plain host the env file names ocserv.conf, whose per-user and
    // per-group directories contain files the cluster shares, and into which
    // the cluster's settings are written before ocserv starts.
    let host_config = match (
        std::env::var_os("PANEL_HOST"),
        std::env::var_os("OCSERV_CONFIG"),
    ) {
        (Some(host), Some(conf)) if host == "true" => Some(std::path::PathBuf::from(conf)),
        (Some(_) | None, Some(_) | None) => None,
    };
    if host_config.is_some() {
        tls::follow_fips_mode_in(data_dir.join("settings.env"));
    }
    let in_cluster = match cluster::Cluster::open(&data_dir) {
        Ok(found) => found.is_some(),
        Err(error) => {
            eprintln!("ocpanel failover-start: {error}");
            return ExitCode::FAILURE;
        }
    };
    if !in_cluster {
        let Some(join) = &failover.join else {
            println!(
                "failover: {} is in no cluster; an owner founds one by making a join token on \
                 its Failover page",
                failover.name
            );
            return ExitCode::SUCCESS;
        };
        match replica::join(
            &data_dir,
            failover::Kind::Server,
            failover,
            join,
            &mut cluster::System {
                key_type: failover.key_type,
            },
        ) {
            Ok(_joined) => println!(
                "failover: {} joined the cluster of {}",
                failover.name, join.primary
            ),
            Err(error) => {
                eprintln!("ocpanel failover-start: the join failed: {error}");
                return ExitCode::FAILURE;
            }
        }
    }
    let places = replication::Places::in_config_dir(
        settings.config_dir.clone(),
        data_dir.clone(),
        settings.passwd_file.clone(),
        settings.otp_file.clone(),
    );
    let places = match &host_config {
        Some(conf) => match places.on_host(conf) {
            Ok(places) => places,
            Err(error) => {
                eprintln!("ocpanel failover-start: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => places,
    };
    let beat = failover.timings.beat();
    let pulled = clock::now().and_then(|now| replica::pull_once(&data_dir, &places, now, beat));
    match pulled {
        Ok(words) => println!("failover: {words}"),
        Err(error) => eprintln!(
            "ocpanel failover-start: the pull before start failed, so this server starts with \
             the shared files it already has: {error}"
        ),
    }
    if let Some(conf) = &host_config
        && let Err(error) = write_host_settings(&settings.config_dir, &data_dir, conf)
    {
        eprintln!(
            "ocpanel failover-start: the cluster's settings could not be written into {}: {error}",
            conf.display()
        );
        return ExitCode::FAILURE;
    }
    if host_config.is_some()
        && let Err(error) = set_host_fips(&data_dir, &settings.ocserv_service)
    {
        eprintln!(
            "ocpanel failover-start: the service {} could not be set for FIPS mode: {error}",
            settings.ocserv_service
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Has `service`, which runs ocserv on this plain host, start it in FIPS
/// mode or not, as the panel's stored settings in `data_dir` say.
#[cfg(unix)]
fn set_host_fips(data_dir: &Path, service: &str) -> Result<(), String> {
    let stored = server_settings::read_stored(&data_dir.join("settings.env"))?;
    host_config::service_of_this_host(service).fips_mode(host_config::fips::wanted(&stored))
}

/// Writes the panel's stored settings, in `data_dir`, the devices' CA and
/// the directories of saved sessions, in `config_dir`, into this plain
/// host's ocserv.conf at `config` before ocserv starts. Every setting is
/// written, since none is yet a value ocserv started with; the file it
/// replaces stays beside it.
#[cfg(unix)]
fn write_host_settings(config_dir: &Path, data_dir: &Path, config: &Path) -> Result<(), String> {
    let state = data_dir.join("settings-record");
    match std::fs::remove_file(&state) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", state.display())),
    }
    let mut host = host_config::Host {
        config: config.to_owned(),
        state: state.clone(),
        stored: data_dir.join("settings.env"),
        device_ca: config_dir.join("certs").join(devicecheck::CA_FILE),
        sessions: host_config::SessionDirs::of(config_dir, data_dir, true),
    };
    server_settings::rebuild(&mut host, config, &state).map(|_installed| ())
}

/// Prints this server's role in its cluster and exits with 0 only on a
/// primary that accepts changes, so a keepalived check script can run it. In
/// a cluster it reads the helper's status port, which alone reports whether
/// the primary accepts changes now.
fn role() -> ExitCode {
    let environment = match settings_file::Environment::load() {
        Ok(environment) => environment,
        Err(error) => {
            eprintln!("ocpanel role: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let config_dir = match config::config_dir(&|name: &str| environment.get(name)) {
        Ok(dir) => dir,
        Err(error) => {
            eprintln!("ocpanel role: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match cluster::Cluster::open(&config_dir.join("panel")) {
        Ok(None) => {
            println!("none");
            ExitCode::FAILURE
        }
        Ok(Some(found)) if found.state.kind == failover::Kind::Witness => {
            println!("witness");
            ExitCode::FAILURE
        }
        Ok(Some(_server)) => {
            let settings = match config::StartSettings::from_env(|name| environment.get(name)) {
                Ok(settings) => settings,
                Err(error) => {
                    eprintln!("ocpanel role: {error}");
                    return ExitCode::from(EXIT_USAGE);
                }
            };
            let Some(failover) = settings.failover else {
                println!("none");
                return ExitCode::FAILURE;
            };
            match status_reply(failover.status_port) {
                Ok(reply) => {
                    println!("{reply}");
                    match reply.as_str() {
                        "primary" => ExitCode::SUCCESS,
                        _ => ExitCode::FAILURE,
                    }
                }
                Err(error) => {
                    eprintln!(
                        "ocpanel role: the helper does not respond on 127.0.0.1:{}: {error}",
                        failover.status_port
                    );
                    ExitCode::FAILURE
                }
            }
        }
        Err(error) => {
            eprintln!("ocpanel role: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The line the helper's status port on 127.0.0.1:`port` replies with.
fn status_reply(port: u16) -> Result<String, String> {
    use std::io::Read;
    let wait = std::time::Duration::from_secs(2);
    let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream =
        std::net::TcpStream::connect_timeout(&address, wait).map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(wait))
        .map_err(|error| error.to_string())?;
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .map_err(|error| error.to_string())?;
    Ok(reply.trim().to_owned())
}

/// Copies ocserv's log from standard input to standard error, line by line,
/// and records the failed sign-ins and bans it reports. Ends with ocserv's
/// log; the entrypoint stops the container if it ends sooner.
fn log_relay() -> ExitCode {
    let spool = match std::env::var_os(events::SPOOL_VARIABLE) {
        None => None,
        Some(_) => match events::spool_dir(|name: &str| std::env::var_os(name)) {
            Ok(dir) => Some(events::Spool::new(dir)),
            Err(error) => {
                log_error!("log-relay", "{error}");
                return ExitCode::from(EXIT_USAGE);
            }
        },
    };
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stderr().lock();
    match events::relay(
        &mut input,
        &mut output,
        spool.as_ref(),
        clock::now,
        console::stderr_line,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log_error!("log-relay", "{error}");
            ExitCode::FAILURE
        }
    }
}

/// Writes one container log line for the entrypoint: its level, its source
/// and its message, the message's words joined by spaces.
fn log_line(level: &OsStr, source: &OsStr, message: &[OsString]) -> ExitCode {
    let level = match console::Level::parse(&level.to_string_lossy()) {
        Ok(level) => level,
        Err(error) => {
            eprintln!("ocpanel log: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let words: Vec<String> = message
        .iter()
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    match console::log(level, &source.to_string_lossy(), &words.join(" ")) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel log: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Records the connect or disconnect that ocserv's session script reports,
/// from the variables ocserv sets for it.
fn record_event() -> ExitCode {
    let variable =
        |name: &str| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned());
    let recorded = events::spool_dir(|name: &str| std::env::var_os(name)).and_then(|dir| {
        match events::What::from_script(variable)? {
            Some(what) => events::Spool::new(dir).write(&events::Event {
                time: clock::now()?,
                what,
            }),
            None => Ok(()),
        }
    });
    match recorded {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel record-event: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Prints the networks that may connect to the panel, one per line: the list the
/// web process admits, for the container firewall's rules on the panel port.
fn allowed_networks() -> ExitCode {
    let listed = config::Settings::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())
        .and_then(|settings| exposure::on_this_host(&settings));
    match listed {
        Ok(networks) => {
            for network in networks {
                println!("{network}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the port the panel listens on, in decimal, for the container
/// firewall's rules on it.
fn port() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            println!("{}", settings.port);
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the networks the firewall blocklist has in force now, one per
/// line, for the container firewall to load at start.
fn blocked_networks() -> ExitCode {
    let listed = config::Settings::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())
        .and_then(|settings| {
            let list = blocklist::Blocklist::open(
                &settings.data_dir.join("blocklist.json"),
                settings.blocking,
            )?;
            let now = clock::now()?;
            Ok(list
                .active(now)
                .map(|block| block.network.clone())
                .collect::<Vec<String>>())
        });
    match listed {
        Ok(networks) => {
            for network in networks {
                println!("{network}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Exits with 0 when no block of the firewall blocklist in force covers
/// `address`, and with 1, printing the block, when one does. ocserv's session
/// script calls it with IP_REAL, the address a connecting client comes from,
/// which behind a load balancer only ocserv knows: the firewall sees the
/// balancer's address.
fn check_address(address: &str) -> ExitCode {
    let host = address
        .split_once('%')
        .map_or(address, |(host, _scope)| host);
    let verdict = host
        .parse::<std::net::IpAddr>()
        .map_err(|error| format!("'{address}' is not an IP address: {error}"))
        .and_then(|address| {
            let settings = config::Settings::from_env(|name: &str| std::env::var_os(name))
                .map_err(|error| error.to_string())?;
            let list = blocklist::Blocklist::open(
                &settings.data_dir.join("blocklist.json"),
                settings.blocking,
            )?;
            let now = clock::now()?;
            Ok(list
                .blocking(address, now)?
                .map(|block| format!("{} is on the admin panel's blocklist", block.network)))
        });
    match verdict {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(block)) => {
            println!("{block}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Exits with 1, printing why, when the helper's list says a data allowance
/// or last day refuses `name`, or when certificates sign users in and `name`
/// is locked or not a VPN user; with 0 otherwise. ocserv's session script
/// calls it with USERNAME: a certificate signs a user in without ocserv
/// reading the password file, where a user is locked or removed. A list or
/// file that cannot be read refuses.
fn check_user(name: &str) -> ExitCode {
    let verdict = config::Settings::from_env(|variable: &str| std::env::var_os(variable))
        .map_err(|error| error.to_string())
        .and_then(|settings| {
            let refused = quota::read_refused(&settings.runtime_dir.join(quota::REFUSED_FILE))?;
            if let Some(reason) = refused.get(name) {
                return Ok(Some(reason.clone()));
            }
            if !serverconf::ServerConfig::read(&settings.ocserv_config)?.certificate_sign_in() {
                return Ok(None);
            }
            let path = &settings.passwd_file;
            let text = std::fs::read_to_string(path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            let users = vpnusers::parse_passwd(&text, &[])?;
            Ok(match users.iter().find(|user| user.name == name) {
                None => Some(format!("{name} is not a VPN user")),
                Some(user) if user.locked => Some(format!("{name} is locked")),
                Some(_) => None,
            })
        });
    match verdict {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(reason)) => {
            println!("{reason}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// The variable `name` as ocserv sets it for its session script.
#[cfg(unix)]
fn script_variable(name: &str) -> Option<String> {
    std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
}

/// Exits with 1, printing why, when the device check refuses the VPN sign-in
/// ocserv's session script reports; with 0 otherwise, printing a line for the
/// container log when the check could not run and none of the user's groups
/// needs a compliant device.
#[cfg(unix)]
fn check_device() -> ExitCode {
    let refusal = config::Settings::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())
        .and_then(|settings| device_refusal(&settings));
    match refusal {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(reason)) => {
            println!("{reason}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Why the VPN sign-in ocserv's session script reports is refused for its
/// device; none when it is let in. The helper makes the check. When it
/// cannot, a user with a group that needs a compliant device is refused, and
/// an event for the panel has the reason. Nothing is checked while no group
/// needs a compliant device, the devices' CA is not set on the panel and the
/// client sent no certificate.
#[cfg(unix)]
fn device_refusal(settings: &config::Settings) -> Result<Option<String>, String> {
    use protocol::{DeviceSignIn, DeviceVerdict};

    let needs = devicecheck::Needs::read(&settings.data_dir.join(devicecheck::NEEDS_FILE))?;
    let ca = settings.certs_dir.join(devicecheck::CA_FILE);
    let ca_set = ca
        .try_exists()
        .map_err(|error| format!("{}: {error}", ca.display()))?;
    let sign_in = DeviceSignIn::from_script(script_variable);
    let sent = sign_in
        .as_ref()
        .is_ok_and(|sign_in| sign_in.presented.is_certificate());
    if needs.groups.is_empty() && !ca_set && !sent {
        return Ok(None);
    }
    let replied = match &sign_in {
        Ok(sign_in) => ask_helper::<_, DeviceVerdict>(
            &settings.runtime_dir.join(helper::DEVICE_SOCKET_NAME),
            sign_in,
            devicecheck::CHECK_WAIT_SECONDS,
        ),
        Err(problem) => Err(problem.clone()),
    };
    let problem = match replied {
        Ok(DeviceVerdict::Allow) => return Ok(None),
        Ok(DeviceVerdict::Refuse { reason }) => return Ok(Some(reason)),
        Ok(DeviceVerdict::Unchecked { problem }) | Err(problem) => problem,
    };
    if needs.groups.is_empty() {
        println!("the device check could not run: {problem}");
        return Ok(None);
    }
    let sign_in = sign_in?;
    let passwd = vpnusers::read_if_present(&settings.passwd_file)?;
    let users = vpnusers::parse_passwd(&passwd, &[])?;
    let groups = devicecheck::groups_of(&sign_in.user, sign_in.group.as_deref(), &users);
    let Some(group) = needs.of(&groups) else {
        println!("the device check could not run: {problem}");
        return Ok(None);
    };
    let reason = format!("the device could not be checked: {problem}");
    let refusal = format!("the group {group} needs a compliant device, and {reason}");
    if let Err(error) = leave_event(events::What::DeviceRefused {
        user: sign_in.user,
        from: sign_in.from,
        group: group.clone(),
        reason,
        ended: false,
    }) {
        println!("the admin panel could not record that: {error}");
    }
    Ok(Some(refusal))
}

/// Has the helper check whether the VPN sign-in ocserv's session script
/// reports fits where the user signs in from. Exits with 1, printing why,
/// when the location checks or the attack protection refuse it, and with 0
/// otherwise, printing a line for the container log when the sign-in is
/// unusual or was let in unchecked. A check that gets no reply from the
/// helper leaves an event for the panel that says it could not run.
#[cfg(unix)]
fn check_location() -> ExitCode {
    use protocol::LocationVerdict;

    let asked = protocol::VpnSignIn::from_script(script_variable)
        .and_then(|sign_in| ask_location(&sign_in));
    match asked {
        Ok(None | Some(LocationVerdict::Allow)) => ExitCode::SUCCESS,
        Ok(Some(LocationVerdict::Flag { score, reasons })) => {
            println!(
                "unusual for the location checks, scored {score} of 100: {}",
                reasons.join("; ")
            );
            ExitCode::SUCCESS
        }
        Ok(Some(LocationVerdict::Refuse { score, reasons })) => {
            println!(
                "the location checks scored the sign-in {score} of 100: {}",
                reasons.join("; ")
            );
            ExitCode::FAILURE
        }
        Ok(Some(LocationVerdict::Locked { why })) => {
            println!("the attack protection refused the sign-in: {why}");
            ExitCode::FAILURE
        }
        Ok(Some(LocationVerdict::Unchecked { problem })) => {
            println!("let in without a location check, which could not run: {problem}");
            ExitCode::SUCCESS
        }
        Err(problem) => {
            println!("let in without a location check, which could not run: {problem}");
            let recorded = match script_variable("USERNAME") {
                Some(user) => leave_event(events::What::LocationUnchecked {
                    user,
                    from: script_variable("IP_REAL"),
                    problem,
                    portal: false,
                }),
                None => Err("ocserv named no user".to_owned()),
            };
            if let Err(error) = recorded {
                println!("the admin panel could not record that: {error}");
            }
            ExitCode::SUCCESS
        }
    }
}

/// Leaves an event in $PANEL_EVENTS_DIR that says `what` happened now, for
/// the helper to take in.
#[cfg(unix)]
fn leave_event(what: events::What) -> Result<(), String> {
    let dir = events::spool_dir(|name: &str| std::env::var_os(name))?;
    events::Spool::new(dir).write(&events::Event {
        time: clock::now()?,
        what,
    })
}

/// The helper's verdict on `sign_in`, requested on the location socket with
/// VPN_CHECK_WAIT_SECONDS to reply. While the location checks are off, only
/// the attack protection can refuse a sign-in, and none is requested from a
/// helper that does not listen.
#[cfg(unix)]
fn ask_location(
    sign_in: &protocol::VpnSignIn,
) -> Result<Option<protocol::LocationVerdict>, String> {
    let get = |name: &str| std::env::var_os(name);
    let settings = config::Settings::from_env(get).map_err(|error| error.to_string())?;
    let environment = location::Environment::from_env(&get)?;
    let checks_on = location::Stored::open(&settings.data_dir.join(location::STORED_FILE))?
        .in_force(&environment)
        .on;
    let socket = settings.runtime_dir.join(helper::LOCATION_SOCKET_NAME);
    let listens = socket
        .try_exists()
        .map_err(|error| format!("{}: {error}", socket.display()))?;
    if !checks_on && !listens {
        return Ok(None);
    }
    ask_helper(&socket, sign_in, location::VPN_CHECK_WAIT_SECONDS).map(Some)
}

/// The helper's reply to `request` on its socket at `path`, which it has
/// `seconds` to send.
#[cfg(unix)]
fn ask_helper<Q: serde::Serialize, R: serde::de::DeserializeOwned>(
    path: &Path,
    request: &Q,
    seconds: u64,
) -> Result<R, String> {
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let wait = Duration::from_secs(seconds);
    let started = Instant::now();
    let mut stream = UnixStream::connect(path)
        .map_err(|error| format!("cannot connect to the admin panel's helper: {error}"))?;
    stream
        .set_read_timeout(Some(wait))
        .and_then(|()| stream.set_write_timeout(Some(wait)))
        .map_err(|error| format!("the connection to the helper could not be set up: {error}"))?;
    protocol::encode(request).and_then(|bytes| protocol::write_message(&mut stream, &bytes))?;
    let reply = match protocol::read_message(&mut stream) {
        Ok(Some(reply)) => reply,
        Ok(None) => {
            return Err(
                "the admin panel's helper closed the connection without replying".to_owned(),
            );
        }
        Err(error) if started.elapsed() >= wait => {
            return Err(format!(
                "the admin panel's helper did not reply within {seconds} seconds: {error}"
            ));
        }
        Err(error) => return Err(format!("the admin panel's helper did not reply: {error}")),
    };
    protocol::decode(&reply)
}

/// Fetches MaxMind GeoLite2 at start when a key is set and the copy is
/// missing or due. What it did goes to standard output; a warning about a
/// copy nothing keeps current, or a download that failed, goes to standard
/// error with a failure status, and the firewall script reports it.
#[cfg(unix)]
fn geoip_update() -> ExitCode {
    let get = |name: &str| std::env::var_os(name);
    let updated = config::config_dir(&get)
        .map_err(|error| error.to_string())
        .and_then(|config_dir| geoip::update(&config_dir, geoip::environment_key(&get)?));
    match updated {
        Ok(geoip::Said::Nothing) => ExitCode::SUCCESS,
        Ok(geoip::Said::Done(done)) => {
            println!("{done}");
            ExitCode::SUCCESS
        }
        Ok(geoip::Said::Warning(warning)) => {
            eprintln!("{warning}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!(
                "MaxMind GeoLite2 was not downloaded, so the countries come from the copy in \
                 place or DB-IP Lite: {error}"
            );
            ExitCode::FAILURE
        }
    }
}

/// Brings the firewall's site-to-site part up to date: at start with no
/// `reason`, before ocserv runs, and from ocserv's session script with
/// `connect` or `disconnect`, for the session its variables describe.
#[cfg(unix)]
fn site_sync(reason: Option<&str>) -> ExitCode {
    match sync_sites(reason) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel site-sync: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Unix seconds `now` on the server's clock, in the time zone TZ names.
#[cfg(unix)]
fn server_time(now: u64) -> Result<policy_firewall::ServerTime, String> {
    let tz = std::env::var_os("TZ").map(|value| value.to_string_lossy().into_owned());
    policy_firewall::ServerTime::at(&quota::server_zone(tz.as_deref())?, now)
}

#[cfg(unix)]
fn sync_sites(reason: Option<&str>) -> Result<(), String> {
    use firewall::Firewall;
    use occtl::Control;

    let settings = config::SiteSync::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let event = match reason {
        Some(reason) => Some(sites::Event::from_script(reason, |name: &str| {
            std::env::var_os(name).map(|value| value.to_string_lossy().into_owned())
        })?),
        None => None,
    };
    let mut sites = sites::Sites::open(&settings.sites_file)?;
    let now = clock::now()?;
    let policy = policy::PolicyFile::open_or_start(
        &settings.policy_file,
        &mut sites,
        settings.client_to_client,
        now,
    )?;
    if event.is_none() {
        policy::drop_stored_client_to_client(&settings.stored_settings)?;
    } else if !policy.applied().follows_sessions() {
        return Ok(());
    }
    let config = serverconf::ServerConfig::read(&settings.ocserv_config)?;
    let directories = overrides::Directories::of(&config);
    let tunnels = ipsec::Tunnels::open(&settings.sites_file.with_file_name(ipsec::FILE))?;
    let networks = sites::SiteNetworks::of(&sites, &directories.publishers()?, tunnels.list());
    let time = server_time(now)?;
    let mut system = firewall::System {
        backend: settings.firewall,
        site_lock: settings.site_lock,
        config_dir: config::config_dir(&|name: &str| std::env::var_os(name))
            .map_err(|error| error.to_string())?,
    };
    system.sync_sites(&mut || {
        let sessions = if event.is_some() {
            sites::Member::of_sessions(&occtl::Occtl.sessions()?)?
        } else {
            Vec::new()
        };
        Ok(sites::Plan::new(
            policy.applied(),
            &networks,
            &sessions,
            event.as_ref(),
            settings.source_check,
            &time,
        ))
    })?;
    if event.is_none() {
        let hosts = named_hosts(&settings.policy_file.with_file_name(domains::ROUTES_FILE));
        let pairs = policy.applied().route_pairs(&time.today, &hosts);
        sync_site_route_files(&pairs, &config, &directories)?;
    }
    Ok(())
}

/// The addresses of domain names that clients have routes to, as the helper
/// saved them in `file`. Without a file that can be read, the helper gives
/// clients those routes itself soon after its start.
#[cfg(unix)]
fn named_hosts(file: &std::path::Path) -> domains::Hosts {
    match files::read_json(file) {
        Ok(hosts) => hosts,
        Err(error) => {
            eprintln!(
                "ocpanel: the addresses of domain names with a route cannot be read: {error}"
            );
            domains::Hosts::new()
        }
    }
}

/// Rewrites the routes that `pairs`, the ends of the policy's allow rules,
/// give in the users' and groups' files at start, with the users from the
/// password file and the server's routes as the entrypoint built them.
#[cfg(unix)]
fn sync_site_route_files(
    pairs: &[(sites::End, sites::End)],
    config: &serverconf::ServerConfig,
    directories: &overrides::Directories,
) -> Result<(), String> {
    use vpnusers::UserFile;

    let config_dir = config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let passwd_file = match std::env::var_os("PASSWD_FILE") {
        Some(path) => std::path::PathBuf::from(path),
        None => config_dir.join("ocpasswd"),
    };
    let mut file = vpnusers::Ocpasswd {
        passwd_file,
        otp_file: config_dir.join("users.oath"),
        hash_rounds: vpnusers::DEFAULT_HASH_ROUNDS,
    };
    let users: Vec<(String, Vec<String>)> = file
        .list()?
        .into_iter()
        .map(|user| (user.name, user.groups))
        .collect();
    let server_routes: Vec<String> = config
        .values("route")
        .into_iter()
        .map(str::to_owned)
        .collect();
    site_routes::sync_files(pairs, directories, &users, &server_routes)?;
    Ok(())
}

/// Prints the routes the site rules give every VPN client, one a line, for
/// the entrypoint to add to the server's routes in split-tunnel mode.
#[cfg(unix)]
fn print_site_routes() -> ExitCode {
    match server_site_routes() {
        Ok(routes) => {
            for route in routes {
                println!("{route}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel site-routes: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Prints the seconds between ocserv's reports of each session's traffic
/// that the data allowances need when any is set, and nothing otherwise,
/// for the entrypoint's stats-report-time.
#[cfg(unix)]
fn print_quota_report_time() -> ExitCode {
    let any = config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())
        .and_then(|config_dir| quota::Quotas::read(&config_dir.join("panel").join(quota::FILE)))
        .map(|quotas| quotas.any_allowance());
    match any {
        Ok(true) => {
            println!("{}", quota::REPORT_SECONDS);
            ExitCode::SUCCESS
        }
        Ok(false) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel quota-report-time: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The routes allow rules from every VPN client give, from the firewall
/// policy and the groups' files beneath $CONFIG_DIR. The entrypoint runs
/// this while it builds the configuration, so they cannot come from that;
/// before the policy's first start, the site-to-site rules it starts from
/// give them.
#[cfg(unix)]
fn server_site_routes() -> Result<Vec<net::Network>, String> {
    let config_dir = config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let panel_dir = config_dir.join("panel");
    let existing = |name: &str| {
        let dir = config_dir.join(name);
        dir.is_dir().then_some(dir)
    };
    let directories = overrides::Directories {
        users: existing("config-per-user"),
        groups: existing("config-per-group"),
    };
    let pairs: Vec<(sites::End, sites::End)> =
        match policy::PolicyFile::open(&panel_dir.join("firewall-policy.json"))? {
            Some(file) => {
                let today = server_time(clock::now()?)?.today;
                let hosts = named_hosts(&panel_dir.join(domains::ROUTES_FILE));
                file.applied().route_pairs(&today, &hosts)
            }
            None => sites::Sites::open(&panel_dir.join("site-rules.json"))?
                .rules()
                .iter()
                .map(|rule| (rule.from.clone(), rule.to.clone()))
                .collect(),
        };
    Ok(site_routes::server_routes(
        &pairs,
        &directories.group_pools(None)?,
    ))
}

/// Prints the user portal's port, in decimal, when the portal is on, for the
/// container firewall's rules on it; nothing when it is off.
fn portal_port() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            if let Some(portal) = settings.portal {
                println!("{}", portal.port);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the port the user portal's web apps are served on, in decimal,
/// when the portal is on, for the container firewall's rules on it;
/// nothing when it is off.
fn apps_port() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            if let Some(portal) = settings.portal {
                println!("{}", portal.apps_port);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the networks the user portal and its web apps are narrowed to,
/// one per line, for the container firewall's rules on their ports: those
/// Cloudflare Access in front of the portal leaves, or PANEL_PORTAL_NETWORKS;
/// nothing when the portal is off or open to every address.
fn portal_networks() -> ExitCode {
    let listed = config::Settings::from_env(|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())
        .and_then(|settings| exposure::portal_on_this_host(&settings));
    match listed {
        Ok(networks) => {
            for network in networks {
                println!("{network}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the ports behind Cloudflare's proxy, one per line, for the
/// container firewall's rules that admit Cloudflare's ranges on them;
/// nothing unless PANEL_ACCESS_PROXIED is true.
fn cloudflare_ports() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            for port in cloudflare_ranges::ports(&settings) {
                println!("{port}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the plain metrics port, in decimal, for the container firewall's
/// rules on it; nothing while METRICS_PORT is unset.
fn metrics_port() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            if let Some(metrics) = settings.metrics {
                println!("{}", metrics.port);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the networks METRICS_NETWORKS admits to the plain metrics port,
/// one per line; nothing while METRICS_PORT is unset.
fn metrics_networks() -> ExitCode {
    match config::Settings::from_env(|name: &str| std::env::var_os(name)) {
        Ok(settings) => {
            for network in settings
                .metrics
                .into_iter()
                .flat_map(|metrics| metrics.networks)
            {
                println!("{network}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ocpanel: {error}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

/// Prints the panel's address and what its settings enable.
fn check_config() -> ExitCode {
    let environment = match settings_file::Environment::load() {
        Ok(environment) => environment,
        Err(error) => {
            eprintln!("ocpanel check-config: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let settings = match config::Settings::from_env(|name: &str| environment.get(name)) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("ocpanel: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    println!(
        "panel: https://{}:{}",
        settings.host.authority(),
        settings.port
    );
    if let Some(url) = &settings.public_url {
        println!("panel's public address: {url}");
    }
    match passkey::relying_party(
        passkey::PANEL_NAME,
        &settings.panel_site(),
        std::time::Duration::from_secs(settings.second_factor_minutes * 60),
    )
    .and_then(|party| party.self_test().map(|()| party))
    {
        Ok(party) => println!("passkeys: available, bound to {}", party.id),
        Err(reason) => {
            println!("passkeys: unavailable, {reason}; the authenticator app is the second factor")
        }
    }
    if settings.lan_networks.is_empty() {
        println!("lan networks: none; a second factor is required from every address");
    } else {
        let networks: Vec<String> = settings
            .lan_networks
            .iter()
            .map(ToString::to_string)
            .collect();
        println!(
            "lan networks: {}; a password alone signs in from them",
            networks.join(", ")
        );
    }
    match &settings.access {
        None => println!("cloudflare access: off"),
        Some(access) => {
            let fronted: Vec<&str> = [
                access.panel_aud.as_ref().map(|_| "the panel"),
                access.portal_aud.as_ref().map(|_| "the portal"),
            ]
            .into_iter()
            .flatten()
            .collect();
            println!(
                "cloudflare access: {} in front of {}; requests from outside the lan networks \
                 need its token",
                access.team,
                fronted.join(" and ")
            );
            if !access.connectors.is_empty() {
                let connectors: Vec<String> =
                    access.connectors.iter().map(ToString::to_string).collect();
                println!(
                    "cloudflare tunnel connectors: {}; requests from them need the token too",
                    connectors.join(", ")
                );
            }
            if access.proxied {
                println!(
                    "cloudflare proxy: the ports behind access admit cloudflare's published \
                     ranges, read every 5 minutes"
                );
            }
        }
    }
    println!(
        "sessions: end after {} idle minutes or {} hours",
        settings.session_idle_minutes, settings.session_max_hours
    );
    println!(
        "sign-in: {} wrong passwords lock an account for {} minutes",
        settings.max_failures, settings.lockout_minutes
    );
    match settings.portal.as_ref().zip(settings.portal_site()) {
        None => println!("user portal: off"),
        Some((portal, site)) => {
            let reach = if portal.networks.is_empty() {
                "every address".to_owned()
            } else {
                let networks: Vec<String> =
                    portal.networks.iter().map(ToString::to_string).collect();
                networks.join(", ")
            };
            println!(
                "user portal: https://{}:{}, open to {reach}",
                settings.vpn_address.host.authority(),
                portal.port
            );
            if let Some(url) = &portal.public_url {
                println!("user portal's public address: {url}");
            }
            if let Some(url) = &portal.apps_public_url {
                println!("web apps' public address: {url}");
            }
            if let Some((certificate, _key)) = &portal.apps_certificate {
                println!("web apps' certificate: {}", certificate.display());
            }
            match passkey::relying_party(
                passkey::PORTAL_NAME,
                &site,
                std::time::Duration::from_secs(settings.second_factor_minutes * 60),
            )
            .and_then(|party| party.self_test().map(|()| party))
            {
                Ok(party) => println!("portal passkeys: available, bound to {}", party.id),
                Err(reason) => println!(
                    "portal passkeys: unavailable, {}; VPN users sign in with their password",
                    reason.portal_reason()
                ),
            }
        }
    }
    ExitCode::SUCCESS
}
