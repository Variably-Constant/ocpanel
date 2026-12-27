//! `ocpanel helper`, the root side of the panel. It owns the admin store,
//! the audit log and every session; it creates helper.sock for the web
//! process and serves only connections from the panel's own account; and it
//! starts the web process as that account, again whenever it exits.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::sys::stat::{Mode, umask};
use nix::unistd::{Gid, Pid, Uid, User, chown, geteuid};
use serde::de::DeserializeOwned;
use subetha_cxc::claim::{Claim, Claimed};
use zeroize::Zeroizing;

use crate::alerts::Alerts;
use crate::app_certs::Sources;
use crate::audit::Audit;
use crate::blocklist::Blocklist;
use crate::check_slots::CheckSlots;
use crate::cluster::Cluster;
use crate::config::{FailoverSettings, Settings};
use crate::console::{self, log_error, log_note, log_warn};
use crate::events::{self, EventLog, Spool};
use crate::exclusive::Exclusive;
use crate::failover::Kind;
use crate::history::History;
use crate::host_config::Init;
use crate::launch::{Launch, MetricsLaunch, PortalLaunch, ViewsLaunch};
use crate::occtl::{Control, Occtl};
use crate::password::Hasher;
use crate::protocol::{self, DeviceSignIn, Request, Response, Slot, VpnSignIn};
use crate::replication::Places;
use crate::server_settings;
use crate::service::{
    self, Bootstrap, CertificateFile, DeviceCheck, DevicePlace, Failover, Maker, Membership,
    Prepared, Ran, Service, StepAt, Vpn, VpnCheck,
};
use crate::sessions::Sessions;
use crate::stops::Stops;
use crate::store::Store;
use crate::tunnel_run::Strongswan;
use crate::vpnusers::Ocpasswd;
use crate::{
    alert_send, alerts, clientcerts, clock, countries, ddns, devicecheck, exposure, failover_run,
    files, firewall, geoip, googlepull, guard, location, lockdown, oidcexchange, passkey, policy,
    quota, session_copies, sites, tunnel_daemon, tunnel_run,
};

/// The socket the web process talks to, in the runtime directory.
pub const SOCKET_NAME: &str = "helper.sock";

/// The socket ocserv's session script requests VPN sign-in location checks
/// on, in the runtime directory: root's alone, and it serves nothing else.
pub const LOCATION_SOCKET_NAME: &str = "location.sock";

/// The socket ocserv's session script requests the device check of a VPN
/// sign-in on, in the runtime directory: root's alone, and it serves nothing
/// else.
pub const DEVICE_SOCKET_NAME: &str = "device.sock";

/// The first wait before the web process is started again after it exits.
const FIRST_RESTART_DELAY: Duration = Duration::from_secs(1);

/// The longest wait before the web process is started again.
const MAX_RESTART_DELAY: Duration = Duration::from_secs(60);

/// A web process that ran this long resets the restart delay.
const STABLE_RUN: Duration = Duration::from_secs(60);

/// How often the event spool is read: the most an event waits before the
/// Live events page can show it.
const EVENT_POLL: Duration = Duration::from_secs(2);

/// How often the container log can say how many alerts and firewall matches
/// were not read.
const UNREAD_TOLD_EVERY: Duration = Duration::from_secs(60);

/// How often a plain host's helper looks whether its firewall rules are in
/// place.
#[cfg(target_os = "linux")]
const RULES_EVERY: Duration = Duration::from_secs(5);

/// The status the helper ends with to be started again. Any failure has the
/// service manager do that.
#[cfg(target_os = "linux")]
const START_AGAIN: i32 = 75;

pub fn run() -> ExitCode {
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            log_error!("helper", "{error}");
            ExitCode::FAILURE
        }
    }
}

/// The location checks' state at start: the environment, the owner's
/// setting, what was recorded, and the databases, read only while the checks
/// are on. A database that cannot be read is reported, and the checks wait
/// for the next download.
fn location_setup(
    settings: &Settings,
    config_dir: &Path,
    wake: mpsc::Sender<()>,
) -> Result<service::Locations, String> {
    let environment = location::Environment::from_env(&|name: &str| std::env::var_os(name))?;
    let stored = settings.data_dir.join(location::STORED_FILE);
    let on = location::Stored::open(&stored)?.in_force(&environment).on;
    let key_set = geoip::key_is_set(config_dir)?;
    let atlas = match on {
        false => None,
        true => match location::load_atlas(config_dir, key_set) {
            Ok(atlas) => atlas,
            Err(error) => {
                log_warn!("helper", "location checks: {error}");
                None
            }
        },
    };
    Ok(service::Locations {
        environment,
        stored,
        atlas,
        learning: location::Learning::open(&settings.data_dir.join("locations.json"))?,
        wake: Some(wake),
        last: None,
        users_page: format!("{}/users", panel_origin(settings)),
    })
}

/// The panel's fixed address, for the links in alerts and the address
/// identity providers send admins back to: PANEL_PUBLIC_URL, else its host
/// and port.
fn panel_origin(settings: &Settings) -> String {
    match &settings.public_url {
        Some(url) => url.clone(),
        None => crate::app::https_origin(&settings.host.authority(), settings.port),
    }
}

/// Keeps the location databases current while the location checks are on:
/// checks FIRST_CHECK after the helper starts, then on the refresh schedule,
/// and at once when the service wakes it, as when an owner turns the checks
/// on. Downloads run with the service released; a pass that installed a
/// database has the service read the databases again. What each pass did
/// goes to the container log.
fn keep_locations_current(service: &Exclusive<Service>, woken: &Receiver<()>, config_dir: &Path) {
    let mut wait = geoip::FIRST_CHECK;
    loop {
        match woken.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        wait = geoip::CHECK_EVERY;
        let plan = match service.claim() {
            Ok(service) => service.location_plan(),
            Err(broken) => Err(format!(
                "the helper's state is unusable after a failure: {broken}"
            )),
        };
        let (key, refresh) = match plan {
            Ok(Some(plan)) => plan,
            Ok(None) => continue,
            Err(error) => {
                log_warn!("helper", "location databases: {error}");
                continue;
            }
        };
        wait = Duration::from_secs(refresh);
        let now = match clock::now() {
            Ok(now) => now,
            Err(error) => {
                log_warn!("helper", "location databases: {error}");
                continue;
            }
        };
        let done = geoip::update_locators(config_dir, key.as_ref(), now);
        let installed = match &done {
            Ok(installed) => {
                for copy in installed {
                    log_note!("helper", "location databases: downloaded {copy}");
                }
                !installed.is_empty()
            }
            Err(error) => {
                log_warn!("helper", "the location database download failed: {error}");
                false
            }
        };
        let reloaded = match service.claim() {
            Ok(mut service) => {
                let reloaded = if installed || service.needs_atlas() {
                    service.reload_atlas(config_dir)
                } else {
                    Ok(())
                };
                let outcome = match (&reloaded, done) {
                    (Ok(()), done) => done,
                    (Err(problem), Ok(_installed)) => {
                        Err(format!("the databases could not be read: {problem}"))
                    }
                    (Err(problem), Err(download)) => Err(format!(
                        "{download}; and the databases could not be read: {problem}"
                    )),
                };
                service.note_location_check(now, outcome);
                reloaded
            }
            Err(broken) => Err(format!(
                "the helper's state is unusable after a failure: {broken}"
            )),
        };
        if let Err(error) = reloaded {
            log_warn!("helper", "location databases: {error}");
        }
    }
}

/// Sends what each log streaming destination has waiting: at start, at once
/// when the service wakes it, as events are queued or destinations change,
/// when the wait after a failed send ends, and every `siem::LAST_RETRY`
/// seconds besides. The sends run with the service released, one
/// destination after another; a send that fails or is refused goes into the
/// container log as the service records it.
fn keep_streaming(service: &Exclusive<Service>, woken: &Receiver<()>) {
    let mut wait = Duration::ZERO;
    loop {
        match woken.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let idle = Duration::from_secs(crate::siem::LAST_RETRY);
        let now = match clock::now() {
            Ok(now) => now,
            Err(error) => {
                log_warn!("helper", "log streaming: {error}");
                wait = idle;
                continue;
            }
        };
        let (jobs, next) = match service.claim() {
            Ok(mut service) => service.streaming_jobs(now),
            Err(broken) => {
                log_warn!(
                    "helper",
                    "log streaming: the helper's state is unusable after a failure: {broken}"
                );
                wait = idle;
                continue;
            }
        };
        let sent = !jobs.is_empty();
        let done: Vec<_> = jobs.into_iter().map(|job| job.run()).collect();
        if sent {
            let recorded = match (clock::now(), service.claim()) {
                (Ok(now), Ok(mut service)) => service.record_streaming(now, done),
                (Err(error), _locked) => Err(error),
                (Ok(_now), Err(broken)) => Err(format!(
                    "the helper's state is unusable after a failure: {broken}"
                )),
            };
            if let Err(error) = recorded {
                log_warn!("helper", "log streaming: {error}");
            }
        }
        wait = match (sent, next) {
            (true, _next) => Duration::ZERO,
            (false, Some(next)) => Duration::from_secs(next.saturating_sub(now)).min(idle),
            (false, None) => idle,
        };
    }
}

/// Pulls the people of each Google Workspace pull directory: at start, every
/// GOOGLE_PULL_MINUTES after, and at once when the service wakes it, as
/// after an owner adds a pull or starts one. The reads from Google, the new
/// users' password hashes, in `slots`, and the setup links' emails run with
/// the service released; a pull that newly fails goes to the container log.
fn keep_pulling(service: &Exclusive<Service>, slots: &CheckSlots, woken: &Receiver<()>) {
    let mut wait = Duration::ZERO;
    loop {
        match woken.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let now = match clock::now() {
            Ok(now) => now,
            Err(error) => {
                log_warn!("helper", "Google Workspace pull: {error}");
                wait = Duration::from_secs(googlepull::DEFAULT_MINUTES * 60);
                continue;
            }
        };
        let (jobs, minutes) = match service.claim() {
            Ok(mut service) => (service.pull_jobs(now), service.pull_minutes()),
            Err(broken) => {
                log_warn!(
                    "helper",
                    "Google Workspace pull: the helper's state is unusable after a failure: \
                     {broken}"
                );
                wait = Duration::from_secs(googlepull::DEFAULT_MINUTES * 60);
                continue;
            }
        };
        wait = match minutes {
            Ok(minutes) => Duration::from_secs(minutes.saturating_mul(60)),
            Err(error) => {
                log_warn!(
                    "helper",
                    "Google Workspace pull: {error}; pulling every {} minutes",
                    googlepull::DEFAULT_MINUTES
                );
                Duration::from_secs(googlepull::DEFAULT_MINUTES * 60)
            }
        };
        if jobs.is_empty() {
            continue;
        }
        let pulled: Vec<googlepull::Pulled> =
            jobs.iter().map(|job| googlepull::read(job, now)).collect();
        let mut prepared = Prepared::default();
        let recorded = loop {
            let ran = match service.claim() {
                Ok(mut service) => service.with_prepared(prepared, |service| {
                    service.record_pulls(now, pulled.clone())
                }),
                Err(broken) => {
                    break Err(format!(
                        "the helper's state is unusable after a failure: {broken}"
                    ));
                }
            };
            match ran {
                Ran::Done(recorded) => break recorded,
                Ran::Lacking(lacking) => prepared = lacking.prepare(slots),
            }
        };
        let work = match recorded {
            Ok((work, failures)) => {
                for failure in failures {
                    log_warn!("helper", "Google Workspace pull: {failure}");
                }
                work
            }
            Err(error) => {
                log_warn!("helper", "Google Workspace pull: {error}");
                continue;
            }
        };
        let Some(work) = work else {
            continue;
        };
        let done = work.run();
        let finished = match (clock::now(), service.claim()) {
            (Ok(now), Ok(mut service)) => service.finish_alone(done, now),
            (Err(message), _locked) => Response::Error { message },
            (Ok(_now), Err(broken)) => Response::Error {
                message: format!("the helper's state is unusable after a failure: {broken}"),
            },
        };
        if let Response::Error { message } = finished {
            log_warn!(
                "helper",
                "Google Workspace pull: the setup links could not be recorded: {message}"
            );
        }
    }
}

/// Keeps the dynamic DNS name current and checks the VPN's name: at start,
/// every ddns::CHECK_EVERY after, and at once when the service wakes it, as
/// after a save. A pass's lookups and updates run with the service
/// released, and an update that newly fails goes to the container log.
fn keep_dns_current(service: &Exclusive<Service>, woken: &Receiver<()>) {
    let mut wait = Duration::ZERO;
    loop {
        match woken.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        wait = ddns::CHECK_EVERY;
        let now = match clock::now() {
            Ok(now) => now,
            Err(error) => {
                log_warn!("helper", "dynamic DNS: {error}");
                continue;
            }
        };
        let plan = match service.claim() {
            Ok(mut service) => service.ddns_plan(now),
            Err(broken) => {
                log_warn!(
                    "helper",
                    "dynamic DNS: the helper's state is unusable after a failure: {broken}"
                );
                continue;
            }
        };
        let Some(plan) = plan else {
            continue;
        };
        let outcome = ddns::run(&mut ddns::Https::new(), &ddns::system_lookup, &plan);
        let recorded = match service.claim() {
            Ok(mut service) => service.record_ddns(now, outcome),
            Err(broken) => Err(format!(
                "the helper's state is unusable after a failure: {broken}"
            )),
        };
        match recorded {
            Ok(Some(failure)) => log_warn!("helper", "dynamic DNS: {failure}"),
            Ok(None) => {}
            Err(error) => log_warn!("helper", "dynamic DNS: {error}"),
        }
    }
}

/// Keeps Cloudflare's published ranges current on the ports behind
/// Cloudflare's proxy: loads the list `file` keeps into the firewall at
/// once, then reads Cloudflare's IPs API at start and every
/// cloudflare_ranges::CHECK_EVERY after, with the service released. A list
/// whose etag differs from the one kept is kept, loaded into the firewall,
/// and `launch` wakes the launch check, so that the web process admits it
/// too. A read that fails leaves the list in force, and goes to the
/// container log until a read succeeds or fails otherwise.
fn keep_cloudflare_ranges(service: &Exclusive<Service>, file: &Path, launch: &Sender<()>) {
    let mut kept = match crate::cloudflare_ranges::kept(file) {
        Ok(kept) => kept,
        Err(error) => {
            log_warn!(
                "helper",
                "the Cloudflare ranges kept are unreadable, so the next read sets them: {error}"
            );
            None
        }
    };
    if let Some(ranges) = &kept {
        admit_cloudflare(service, ranges);
    }
    let mut reported: Option<String> = None;
    loop {
        match crate::cloudflare_ranges::read() {
            Ok(read) => {
                reported = None;
                let changed = match &kept {
                    Some(kept) => kept.etag != read.etag,
                    None => true,
                };
                if changed {
                    if let Err(error) = crate::cloudflare_ranges::keep(file, &read) {
                        log_warn!(
                            "helper",
                            "the Cloudflare ranges could not be kept for a restart: {error}"
                        );
                    }
                    admit_cloudflare(service, &read);
                    if let Err(stopped) = launch.send(()) {
                        log_warn!(
                            "helper",
                            "the web process admits the new Cloudflare ranges at its next launch check: {stopped}"
                        );
                    }
                    log_note!(
                        "helper",
                        "Cloudflare's ranges: {} admitted, list {}",
                        read.networks.len(),
                        read.etag
                    );
                    kept = Some(read);
                }
            }
            Err(error) => {
                if reported.as_ref() != Some(&error) {
                    log_warn!(
                        "helper",
                        "Cloudflare's ranges could not be read, so the ports keep those they admit: {error}"
                    );
                    reported = Some(error);
                }
            }
        }
        thread::sleep(crate::cloudflare_ranges::CHECK_EVERY);
    }
}

/// Has the firewall admit `ranges` on the ports behind Cloudflare's proxy;
/// a failure goes to the container log.
fn admit_cloudflare(service: &Exclusive<Service>, ranges: &crate::cloudflare_ranges::Ranges) {
    let admitted = ranges
        .networks()
        .and_then(|networks| match service.claim() {
            Ok(mut service) => service.admit_cloudflare(&networks),
            Err(broken) => Err(format!(
                "the helper's state is unusable after a failure: {broken}"
            )),
        });
    if let Err(error) = admitted {
        log_warn!(
            "helper",
            "the firewall could not admit Cloudflare's ranges: {error}"
        );
    }
}

fn serve() -> Result<(), String> {
    if !geteuid().is_root() {
        return Err("the helper must run as root".to_owned());
    }
    let stops =
        Stops::take().map_err(|error| format!("TERM and INT could not be taken: {error}"))?;
    let settings = crate::host_config::settings()?;
    let config_dir = crate::config::config_dir(&|name: &str| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let intrusion_places = crate::ids::Places::from_env(&|name: &str| std::env::var_os(name))?;
    umask(Mode::from_bits_truncate(0o077));
    let account = User::from_name(&settings.service_user)
        .map_err(|error| {
            format!(
                "the user '{}' could not be looked up: {error}",
                settings.service_user
            )
        })?
        .ok_or_else(|| format!("the user '{}' does not exist", settings.service_user))?;

    files::create_private_dir(&settings.data_dir)?;
    let mut store = Store::open(&settings.data_dir.join("admins.json"))?;
    let mut audit = Audit::open(&settings.data_dir.join("audit.log"))?;
    let hasher = Hasher::new(settings.argon2_memory_kib, settings.argon2_passes)?;
    let policy = settings.policy();
    let created = service::bootstrap(
        &mut store,
        &mut audit,
        &hasher,
        &policy,
        &settings.admin_user,
        settings.admin_password_file.as_deref(),
        clock::now()?,
    )?;
    match created {
        Bootstrap::Existing => {}
        Bootstrap::FromFile { name } => say(&format!(
            "first admin '{name}' created as owner with the password from PANEL_ADMIN_PASSWORD_FILE"
        ))?,
        Bootstrap::OneTime { name, password } => say(&format!(
            "first admin '{name}' created as owner; one-time password: {password} \
             (shown only now; it must be replaced at the first sign-in)"
        ))?,
    }
    let started = clock::now()?;
    let failover = match &settings.failover {
        Some(chosen) => Some(failover_setup(chosen, &settings, &config_dir, started)?),
        None => None,
    };
    if let Some(failover) = &failover {
        service::prepare_audit(&mut audit, failover)?;
    }
    let restored = settings.runtime_dir.join(crate::backup::RESTORED);
    if let Some(record) = crate::backup::take_restored(&restored)? {
        audit.record(
            started,
            &record.by,
            "local",
            "backup.restore.apply",
            crate::audit::Outcome::Allowed,
            &record.detail,
        )?;
    }

    let spool_dir = events::spool_dir(|name: &str| std::env::var_os(name))?;
    if settings.plain_host {
        files::create_private_dir(&spool_dir)?;
    }
    let spool = Spool::new(spool_dir.clone());
    let (wake, woken) = mpsc::channel();
    let (alert_wake, alert_woken) = mpsc::channel();
    let alerts = Alerts::open(
        &settings.data_dir.join("alerts.json"),
        &settings.data_dir.join("country-drops.json"),
        alerts::environment_mail(&|name: &str| std::env::var_os(name))?,
        settings.host.authority(),
        Some(alert_wake),
        clock::now()?,
    )?;
    let (crowdsec_wake, crowdsec_woken) = mpsc::channel();
    let (location_wake, location_woken) = mpsc::channel();
    let (ddns_wake, ddns_woken) = mpsc::channel();
    let (pull_wake, pull_woken) = mpsc::channel();
    let (stream_wake, stream_woken) = mpsc::channel();
    let (servers_wake, servers_woken) = mpsc::channel();
    let (tunnels_wake, tunnels_woken) = mpsc::channel();
    let (launch_wake, launch_woken) = mpsc::channel();
    let (device_wake, device_woken) = mpsc::channel();
    let (guard_wake, guard_woken) = mpsc::channel();
    let ranges_wake = launch_wake.clone();
    let locations = location_setup(&settings, &config_dir, location_wake)?;
    let listener = bind_socket(&settings.runtime_dir, account.uid, account.gid)?;
    let location_listener = bind_script_socket(&settings.runtime_dir, LOCATION_SOCKET_NAME)?;
    let device_listener = bind_script_socket(&settings.runtime_dir, DEVICE_SOCKET_NAME)?;
    let backup_places = crate::backup::Places::new(
        config_dir.clone(),
        settings.plain_host,
        &settings.passwd_file,
        &settings.otp_file,
        &settings.ocserv_config,
    );
    for left in crate::backup::clear_leftovers(&backup_places)? {
        say(&format!(
            "removed {left}, which an interrupted backup or restore left behind"
        ))?;
    }
    let settings_files = server_settings::Files {
        state: match settings.plain_host {
            true => settings.data_dir.join("settings-record"),
            false => settings.ocserv_config.with_file_name("panel-settings"),
        },
        stored: settings.data_dir.join("settings.env"),
    };
    // A plain host has no firewall.sh to export the country rules' ports and
    // exempt networks; they come from ocpanel's own firewall's description.
    let country_variables = match settings.plain_host {
        true => {
            let config = crate::serverconf::ServerConfig::read(&settings.ocserv_config)?;
            let spec = crate::host_firewall::spec_of(&settings, &config, Vec::new(), Vec::new())?;
            crate::host_firewall::country_variables(&spec, &settings)
        }
        false => BTreeMap::new(),
    };
    let renderer: Box<dyn server_settings::Renderer> = match settings.plain_host {
        true => {
            let host = crate::host_config::Host::of(&settings, &config_dir);
            host.record()?;
            Box::new(host)
        }
        false => Box::new(server_settings::System),
    };
    let authority = clientcerts::System {
        ca: clientcerts::CaFiles::of(&settings.certs_dir, settings.client_ca.as_ref()),
        key_type: settings.key_type,
        // ocserv names this CA to whoever connects while certificates sign
        // users in.
        name: format!("{} client CA", settings.vpn_address.host.authority()),
        organization: settings.ca_org.clone(),
        days: settings.ca_days,
    };
    if settings.plain_host {
        match authority.ensure() {
            Ok(true) => say(&format!(
                "made the CA for VPN users' client certificates, {}",
                authority.ca.certificate.display()
            ))?,
            Ok(false) => {}
            Err(error) => log_warn!(
                "helper",
                "the CA for VPN users' client certificates cannot issue or revoke: {error}"
            ),
        }
    }
    if !settings.plain_host {
        match crate::imageca::Files::of(&settings.certs_dir.join("ca.pem")).finish_retire() {
            Ok(true) => say("finished retiring the image's old CA")?,
            Ok(false) => {}
            Err(error) => log_warn!(
                "helper",
                "the retirement of the image's old CA could not be finished: {error}"
            ),
        }
        if settings.own_certificate.is_none() {
            let tls = settings.data_dir.join("tls");
            let panel = crate::imageca::Issued {
                certificate: tls.join("cert.pem"),
                key: tls.join("key.pem"),
                marker: Some(tls.join(".generated")),
                private: true,
            };
            match crate::imageca::finish_new_key(&panel) {
                Ok(true) => say("finished moving the panel to its new key")?,
                Ok(false) => {}
                Err(error) => log_warn!(
                    "helper",
                    "the panel's move to its new key could not be finished: {error}"
                ),
            }
        }
    }
    let backend = settings
        .firewall
        .ok_or("PANEL_FIREWALL is not set; the entrypoint sets it to the firewall it loaded")?;
    let names = crate::domain_watch::Channel::new();
    let (suricata_wake, suricata_woken) = mpsc::channel();
    if let Some(places) = &intrusion_places {
        suricata_wake
            .send(places.socket())
            .map_err(|error| format!("the intrusion alert thread: {error}"))?;
    }
    let suricata_host = settings.plain_host.then(|| crate::ids::host::Control {
        kept: crate::ids::kept_dir(&config_dir),
        runtime: PathBuf::from(crate::ids::host::RUNTIME),
        unit: Box::new(crate::ids::host::Service {
            init: Init::of_this_host(),
            backend,
        }),
        receive: Some(suricata_wake),
    });
    let routes = read_text(Path::new("/proc/net/route"))?;
    let mut service = Service::new(
        policy,
        store,
        audit,
        hasher,
        Sessions::new(
            settings.session_idle_minutes * 60,
            settings.session_max_hours * 3600,
        ),
        settings.second_factor_minutes * 60,
        Vpn {
            control: Box::new(Occtl),
            users: Box::new(Ocpasswd {
                passwd_file: settings.passwd_file.clone(),
                otp_file: settings.otp_file.clone(),
                hash_rounds: settings.vpn_password_rounds,
            }),
            history: History::new(settings.history_hours, settings.sample_seconds)?,
            ocserv_config: settings.ocserv_config.clone(),
            events: EventLog::new(settings.history_hours),
            address: settings.vpn_address.clone(),
            blocklist: Blocklist::open(
                &settings.data_dir.join("blocklist.json"),
                settings.blocking,
            )?,
            firewall: Box::new(firewall::System {
                backend,
                site_lock: settings.site_lock.clone(),
                config_dir: config_dir.clone(),
            }),
            docker_hosts: docker_hosts(&settings)?,
            settings: settings_files,
            renderer,
            restart: settings
                .plain_host
                .then(|| crate::host_config::service_of_this_host(&settings.ocserv_service)),
            nat: settings.plain_host.then(|| {
                crate::host_nat::Nat::new(Box::new(crate::host_nat::ThisHost { backend }))
            }),
            launch_wake: Some(launch_wake),
            certificate_files: certificate_files(&settings)?,
            client_certificates: clientcerts::Records::open(
                &settings.data_dir.join("client-certificates.json"),
            )?,
            authority: Box::new(authority),
            client_cert_days: settings.client_cert_days,
            local_networks: exposure::local_networks(&routes)?,
            own_networks: exposure::own_networks(&routes, &ipv6_addresses()?)?,
            sites: sites::Sites::open(&settings.data_dir.join("site-rules.json"))?,
            firewall_policy: policy::PolicyFile::open(
                &settings.data_dir.join("firewall-policy.json"),
            )?
            .ok_or("the firewall policy is missing, which the container's start makes")?,
            source_check: settings.source_check,
            countries: countries::Setup {
                environment: countries::Environment::from_env(&crate::host_config::with_extra(
                    country_variables,
                ))?,
                stored: countries::stored_path(&config_dir),
                database: countries::database_path(&config_dir)
                    .and_then(|path| countries::Named::open(&path)),
                maxmind: geoip::Maxmind {
                    environment: geoip::environment_key(&|name: &str| std::env::var_os(name))?,
                    key_file: geoip::key_file(&config_dir),
                    database_file: geoip::database_file(&config_dir),
                    candidate: None,
                    reread: false,
                    busy: false,
                    last: None,
                    wake: Some(wake),
                    lite: settings.plain_host.then(|| config_dir.clone()),
                },
            },
            alerts,
            crowdsec: crate::crowdsec::Bouncer::new(
                crate::crowdsec::Fields::from_env(&|name: &str| std::env::var_os(name))?,
                settings.data_dir.join(crate::crowdsec::FILE),
                config_dir.clone(),
                settings.firewall,
                Some(crowdsec_wake),
            ),
            passkeys: passkey::relying_party(
                passkey::PANEL_NAME,
                &settings.panel_site(),
                Duration::from_secs(settings.second_factor_minutes * 60),
            )
            .and_then(|party| party.self_test().map(|()| party)),
            portal_passkeys: match settings.portal_site() {
                Some(site) => passkey::relying_party(
                    passkey::PORTAL_NAME,
                    &site,
                    Duration::from_secs(settings.second_factor_minutes * 60),
                )
                .and_then(|party| party.self_test().map(|()| party)),
                None => Err(passkey::Unavailable::PortalOff),
            },
            locations,
            failover,
            metrics_tokens: crate::metrics::Tokens::open(
                &settings.data_dir.join("metrics-tokens.json"),
            )?,
            read_drops: countries::read_drop_counter,
            join_matrix: crate::alert_send::join_matrix,
            read_neighbors: crate::neighbors::read_table,
            read_speed: crate::speed::read,
            scan_engine: run_scan,
            scan_settings: settings.data_dir.join(crate::scan::SETTINGS_FILE),
            other_ports: crate::config::other_ports(
                &|name: &str| std::env::var_os(name),
                settings.port,
                settings
                    .portal
                    .as_ref()
                    .map(crate::config::PortalSettings::ports),
                settings.failover.as_ref(),
            )
            .map_err(|error| error.to_string())?,
            backups: service::Backups::new(
                backup_places,
                read_text(Path::new(HOST_NAME_FILE))?.trim().to_owned(),
            ),
            quotas: quota::Keeper::open(quota::Place {
                limits: settings.data_dir.join(quota::FILE),
                usage: settings.data_dir.join(quota::USAGE_FILE),
                counted: settings.runtime_dir.join(quota::COUNTED_FILE),
                refused: settings.runtime_dir.join(quota::REFUSED_FILE),
                zone: quota::server_zone(time_zone()?.as_deref())?,
            })?,
            profiles: crate::profiles::Profiles::open(
                &settings.data_dir.join(crate::profiles::FILE),
            )?,
            onboarding: service::Onboarding {
                links: crate::onboarding::Links::open(
                    &settings.data_dir.join(crate::onboarding::FILE),
                )?,
                portal: settings
                    .portal
                    .as_ref()
                    .map(|portal| match &portal.public_url {
                        Some(url) => url.clone(),
                        None => format!(
                            "https://{}:{}",
                            settings.vpn_address.host.authority(),
                            portal.port
                        ),
                    }),
                hello: settings.host.clone(),
                send: crate::alert_send::send_mail,
            },
            intrusions: service::Intrusions {
                places: intrusion_places,
                host: suricata_host,
                why: None,
                tables: crate::ids::Tables::of_kernel(),
                watch: crate::ids::Watch::default(),
                kept: crate::ids::kept_dir(&config_dir),
                mutes: settings.data_dir.join(crate::ids::MUTES_FILE),
                groups: crate::ids::Groups::default(),
                events_page: format!("{}/events?kind=intrusion", panel_origin(&settings)),
            },
            web_apps: crate::webapps::WebApps::open(&settings.data_dir.join(crate::webapps::FILE))?,
            app_sign_ins: crate::app_hosts::SignIns::new()?,
            own_hosts: settings.own_hosts()?,
            ssh_hosts: crate::sshhosts::SshHosts::open(
                &settings.data_dir.join(crate::sshhosts::FILE),
            )?,
            known_hosts: crate::sshhosts::KnownHosts::open(
                &settings.data_dir.join(crate::sshhosts::KNOWN_FILE),
            )?,
            vnc_desktops: crate::vncdesktops::VncDesktops::open(
                &settings.data_dir.join(crate::vncdesktops::FILE),
            )?,
            desktop_keys: crate::vncdesktops::DesktopKeys::open(
                &settings.data_dir.join(crate::vncdesktops::KNOWN_FILE),
            )?,
            rdp_desktops: crate::rdpdesktops::RdpDesktops::open(
                &settings.data_dir.join(crate::rdpdesktops::FILE),
            )?,
            desktop_certificates: crate::rdpdesktops::DesktopCertificates::open(
                &settings.data_dir.join(crate::rdpdesktops::KNOWN_FILE),
            )?,
            file_shares: crate::fileshares::FileShares::open(
                &settings.data_dir.join(crate::fileshares::FILE),
            )?,
            file_known_hosts: crate::fileshares::KnownHosts::open(
                &settings.data_dir.join(crate::fileshares::KNOWN_FILE),
            )?,
            app_images: crate::applook::Images::new(&settings.data_dir),
            oidc_keys: crate::oidckeys::SigningKeys::open(
                &settings.data_dir.join(crate::oidckeys::FILE),
            )?,
            oidc_clients: crate::oidcclients::OidcClients::open(
                &settings.data_dir.join(crate::oidcclients::FILE),
            )?,
            oidc_subjects: crate::oidcsubjects::Subjects::open(
                &settings.data_dir.join(crate::oidcsubjects::FILE),
            )?,
            notifications: crate::notifications::Notifications::open(
                &settings.data_dir.join(crate::notifications::FILE),
                &settings.data_dir.join(crate::notifications::MARKS_FILE),
                clock::now()?,
            )?,
            admin_views: crate::adminviews::AdminViews::open(
                &settings.data_dir.join(crate::adminviews::FILE),
            )?,
            identity_providers: crate::identities::Providers::open(
                &settings.data_dir.join(crate::identities::FILE),
            )?,
            panel_origin: panel_origin(&settings),
            panel_public_url: settings.public_url.clone(),
            panel_host: settings.host.authority(),
            ddns: ddns::Updater {
                environment: ddns::environment(&|name: &str| std::env::var_os(name))?,
                wake: Some(ddns_wake),
                last: None,
            },
            scim: crate::scimdirs::Directories::open(
                &settings.data_dir.join(crate::scimdirs::FILE),
            )?,
            pull_wake: Some(pull_wake),
            log_destinations: crate::siemdests::Destinations::open(
                &settings.data_dir.join(crate::siemdests::FILE),
            )?,
            stream_wake: Some(stream_wake),
            other_servers: crate::servers::Servers::open(
                &settings.data_dir.join(crate::servers::FILE),
            )?,
            servers_wake: Some(servers_wake),
            ipsec_tunnels: crate::ipsec::Tunnels::open(
                &settings.data_dir.join(crate::ipsec::FILE),
            )?,
            tunnels_wake: Some(tunnels_wake.clone()),
            api_tokens: crate::apitokens::Tokens::open(
                &settings.data_dir.join(crate::apitokens::FILE),
            )?,
            devices: DeviceCheck::open(DevicePlace {
                needs: settings.data_dir.join(devicecheck::NEEDS_FILE),
                results: settings.data_dir.join(devicecheck::RESULTS_FILE),
                sessions: settings.runtime_dir.join(devicecheck::SESSIONS_FILE),
                ca: settings.certs_dir.join(devicecheck::CA_FILE),
                environment: devicecheck::environment(&|name: &str| std::env::var_os(name))?,
                endpoints: None,
                step: settings
                    .portal
                    .as_ref()
                    .map(|portal| StepAt::Port(portal.port)),
                wake: Some(device_wake),
            })?,
            domain_names: names.watched.clone(),
            domain_routes: settings.data_dir.join(crate::domains::ROUTES_FILE),
            guard: guard::Guard::open(&settings.data_dir.join(guard::FILE))?,
            guard_wake: Some(guard_wake),
        },
    );
    service.set_access(settings.access.clone());
    service.add_untaken_usage()?;
    if let Err(error) = service.sync_fips() {
        log_warn!("helper", "{error}");
    }
    if let Err(error) = service.sync_nat() {
        log_warn!("helper", "{error}");
    }
    if let Err(error) = service.settle_suricata() {
        log_warn!("helper", "{error}");
    }
    if let Err(error) = service.sync_blocking() {
        log_warn!(
            "helper",
            "Suricata's rules could not be told what to block: {error}"
        );
    }
    let saved_history = settings.data_dir.join(crate::history::SAVED_FILE);
    match crate::history::read_saved(&saved_history) {
        Ok(restored) => {
            if let Some(first) = restored.unreadable.first() {
                log_warn!(
                    "helper",
                    "{}: left out {} saved entries that no longer parse; the first, {first}",
                    saved_history.display(),
                    restored.unreadable.len()
                );
            }
            let (samples, events) = service.restore_history(restored, started);
            if samples + events > 0 {
                say(&format!(
                    "kept {samples} dashboard samples and {events} Live events from before the last stop"
                ))?;
            }
        }
        Err(error) => log_warn!(
            "helper",
            "the dashboard and Live events start empty, since what the last stop saved cannot be read: {error}"
        ),
    }
    let views = match publish_views(&settings.runtime_dir, account.gid, &mut service) {
        Ok(views) => Some(views),
        Err(error) => {
            log_warn!(
                "helper",
                "the pages' shared views are off, so every poll goes to the helper: {error}"
            );
            None
        }
    };
    let service = Arc::new(Exclusive::with_release(service, Service::publish));
    let walls = Arc::new(lockdown::Loader::new(config_dir.clone(), backend));
    #[cfg(target_os = "linux")]
    if settings.plain_host {
        let (kept, kept_walls) = (Arc::clone(&service), Arc::clone(&walls));
        let kept_history = saved_history.clone();
        thread::Builder::new()
            .name("host-firewall".to_owned())
            .spawn(move || keep_host_firewall(backend, &kept, &kept_history, &kept_walls))
            .map_err(|error| format!("the host firewall's thread could not start: {error}"))?;
    }
    let stopped = Arc::clone(&service);
    let stopped_walls = Arc::clone(&walls);
    thread::Builder::new()
        .name("stop".to_owned())
        .spawn(move || stop_on_signal(stops, &stopped, &saved_history, &stopped_walls))
        .map_err(|error| format!("the stop thread could not start: {error}"))?;
    let guarded = Arc::clone(&service);
    thread::Builder::new()
        .name("attacks".to_owned())
        .spawn(move || {
            service::keep_watching_attacks(&guarded, &guard_woken, &|wall| walls.load(wall));
        })
        .map_err(|error| format!("the attack protection's thread could not start: {error}"))?;
    match &settings.failover {
        Some(chosen) => failover_run::start(
            &service,
            chosen,
            &settings.ocserv_config,
            &settings.data_dir,
        )?,
        None => {
            // Copies from a cluster this server has left.
            let copies = settings.data_dir.join(session_copies::PEER_DIR);
            if let Err(error) = session_copies::clear_others(&copies, &[]) {
                log_warn!(
                    "helper",
                    "old copies of other servers' VPN sessions could not be removed: {error}"
                );
            }
        }
    }
    let sampled = Arc::clone(&service);
    let interval = Duration::from_secs(settings.sample_seconds);
    thread::Builder::new()
        .name("sampler".to_owned())
        .spawn(move || sample_every(&sampled, interval))
        .map_err(|error| format!("the sampling thread could not start: {error}"))?;
    // The event thread gives clients routes to the names' saved addresses,
    // which the open watch publishes.
    #[cfg(target_os = "linux")]
    let watch = {
        let host = crate::domain_system::System::new(backend, settings.site_lock.clone(), &names);
        let saved = settings.data_dir.join(crate::domains::FILE);
        crate::domain_watch::Watch::open(host, names, saved)
    };
    let collected = Arc::clone(&service);
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    let (outbox, inbox) = events::inbox();
    thread::Builder::new()
        .name("events".to_owned())
        .spawn(move || collect_events(&collected, &spool, &inbox))
        .map_err(|error| format!("the event thread could not start: {error}"))?;
    if settings.plain_host {
        let log = OcservLog::of(&settings, Init::of_this_host());
        let followed = Spool::new(spool_dir.clone());
        say(&format!("following ocserv's log, {}", log.describe()))?;
        thread::Builder::new()
            .name("ocserv-log".to_owned())
            .spawn(move || follow_ocserv_log(&log, &followed))
            .map_err(|error| format!("the ocserv log thread could not start: {error}"))?;
        let listed = Arc::clone(&service);
        thread::Builder::new()
            .name("revocations".to_owned())
            .spawn(move || keep_revocation_list_current(&listed))
            .map_err(|error| format!("the revocation list thread could not start: {error}"))?;
    }
    #[cfg(target_os = "linux")]
    {
        let alerted = outbox.clone();
        thread::Builder::new()
            .name("intrusions".to_owned())
            .spawn(move || receive_alerts(&suricata_woken, &alerted))
            .map_err(|error| format!("the intrusion alert thread could not start: {error}"))?;
        thread::Builder::new()
            .name("firewall-log".to_owned())
            .spawn(move || firewall_log(&outbox))
            .map_err(|error| format!("the firewall log thread could not start: {error}"))?;
        thread::Builder::new()
            .name("domain-names".to_owned())
            .spawn(move || watch.run())
            .map_err(|error| format!("the domain name thread could not start: {error}"))?;
    }
    let downloads = Arc::clone(&service);
    let geoip_dir = config_dir.clone();
    thread::Builder::new()
        .name("geoip".to_owned())
        .spawn(move || keep_geoip_current(&downloads, &woken, &geoip_dir))
        .map_err(|error| format!("the GeoLite2 download thread could not start: {error}"))?;
    let bouncing = Arc::clone(&service);
    thread::Builder::new()
        .name("crowdsec".to_owned())
        .spawn(move || keep_crowdsec(&bouncing, &crowdsec_woken))
        .map_err(|error| format!("the CrowdSec bouncer thread could not start: {error}"))?;
    let located = Arc::clone(&service);
    let locations_dir = config_dir.clone();
    thread::Builder::new()
        .name("locations".to_owned())
        .spawn(move || keep_locations_current(&located, &location_woken, &locations_dir))
        .map_err(|error| {
            format!("the location database download thread could not start: {error}")
        })?;
    let named = Arc::clone(&service);
    thread::Builder::new()
        .name("ddns".to_owned())
        .spawn(move || keep_dns_current(&named, &ddns_woken))
        .map_err(|error| format!("the dynamic DNS thread could not start: {error}"))?;
    let connected = Arc::clone(&service);
    thread::Builder::new()
        .name("devices".to_owned())
        .spawn(move || service::keep_checking(&connected, &device_woken))
        .map_err(|error| format!("the device check thread could not start: {error}"))?;
    if !crate::cloudflare_ranges::ports(&settings).is_empty() {
        let admitting = Arc::clone(&service);
        let ranges_file = settings
            .data_dir
            .join(crate::cloudflare_ranges::RANGES_FILE);
        thread::Builder::new()
            .name("cloudflare".to_owned())
            .spawn(move || keep_cloudflare_ranges(&admitting, &ranges_file, &ranges_wake))
            .map_err(|error| format!("the Cloudflare ranges thread could not start: {error}"))?;
    }
    let slots = Arc::new(CheckSlots::new()?);
    let puller = Arc::clone(&service);
    let pull_slots = Arc::clone(&slots);
    thread::Builder::new()
        .name("google-pull".to_owned())
        .spawn(move || keep_pulling(&puller, &pull_slots, &pull_woken))
        .map_err(|error| format!("the Google Workspace pull thread could not start: {error}"))?;
    let streamer = Arc::clone(&service);
    thread::Builder::new()
        .name("log-streaming".to_owned())
        .spawn(move || keep_streaming(&streamer, &stream_woken))
        .map_err(|error| format!("the log streaming thread could not start: {error}"))?;
    let checking = Arc::clone(&service);
    thread::Builder::new()
        .name("servers".to_owned())
        .spawn(move || service::keep_checking_servers(&checking, &servers_woken))
        .map_err(|error| {
            format!("the thread that checks the other servers could not start: {error}")
        })?;
    let exchanging = Arc::clone(&service);
    thread::Builder::new()
        .name("attack-signals".to_owned())
        .spawn(move || service::keep_exchanging_signals(&exchanging))
        .map_err(|error| {
            format!("the thread that exchanges attack signals could not start: {error}")
        })?;
    let strongswan = match settings.plain_host {
        true => Strongswan::Host,
        false => Strongswan::Own {
            dir: PathBuf::from(tunnel_daemon::FOLDER),
            firewall: settings.firewall,
        },
    };
    tunnel_run::start(&service, strongswan, tunnels_wake, tunnels_woken)?;
    let sender = Arc::clone(&service);
    let hello = settings.host.clone();
    thread::Builder::new()
        .name("alerts".to_owned())
        .spawn(move || {
            alert_send::keep_sending(
                &sender,
                &alert_woken,
                &countries::reset_drop_counter,
                &|delivery| alert_send::send(delivery, &hello),
            );
        })
        .map_err(|error| format!("the alert thread could not start: {error}"))?;
    let checked = Arc::clone(&service);
    thread::Builder::new()
        .name("location-accept".to_owned())
        .spawn(move || accept_checks(&location_listener, &checked, "location", check_location))
        .map_err(|error| format!("the location check thread could not start: {error}"))?;
    let checked = Arc::clone(&service);
    thread::Builder::new()
        .name("device-accept".to_owned())
        .spawn(move || accept_checks(&device_listener, &checked, "device", check_device))
        .map_err(|error| format!("the sign-in device check thread could not start: {error}"))?;
    let web = Arc::new(WebSide {
        settings: settings.clone(),
        service: Arc::clone(&service),
        views,
        state: Claim::new(WebState::default()),
        apps_problem: Exclusive::default(),
        tunnels_problem: Exclusive::default(),
    });
    let checked = Arc::clone(&web);
    thread::Builder::new()
        .name("launch".to_owned())
        .spawn(move || keep_launch_current(&checked, &launch_woken, interval))
        .map_err(|error| format!("the launch check thread could not start: {error}"))?;
    let web_uid = account.uid;
    let serving = Arc::clone(&web);
    let acceptor = thread::Builder::new()
        .name("accept".to_owned())
        .spawn(move || accept(&listener, &service, &slots, web_uid, &serving))
        .map_err(|error| format!("the connection thread could not start: {error}"))?;
    say(&format!(
        "helper listening on {}",
        settings.runtime_dir.join(SOCKET_NAME).display()
    ))?;
    supervise_web(
        &settings,
        &settings.runtime_dir.join(SOCKET_NAME),
        account.uid,
        account.gid,
        &acceptor,
        &web,
    )
}

/// The web process as the helper runs it, with what its launch message is
/// built from.
struct WebSide {
    settings: Settings,
    service: Arc<Exclusive<Service>>,
    /// Where this start publishes the views, when it does.
    views: Option<ViewsLaunch>,
    state: Claim<WebState>,
    /// The last reported reason why a host name of the web apps has no
    /// certificate; none when nothing is wrong. Claimed while the
    /// certificates are read and issued, which one caller at a time does.
    apps_problem: Exclusive<Option<String>>,
    /// The last reported reason why the VPN's networks cannot be read; none
    /// while they can.
    tunnels_problem: Exclusive<Option<String>>,
}

/// The web process's ID while it runs and is not reaped, and the launch
/// message it serves with.
#[derive(Default)]
struct WebState {
    pid: Option<Pid>,
    served: Option<Launch>,
}

impl WebSide {
    fn state(&self) -> Claimed<'_, WebState> {
        self.state.claim()
    }

    /// The launch message as it is now, with the ocserv version the web
    /// process started with; none before its first start.
    fn launch_now(&self) -> Result<Option<Launch>, String> {
        let version = match &self.state().served {
            Some(served) => served.ocserv_version.clone(),
            None => return Ok(None),
        };
        self.launch(version).map(Some)
    }

    /// Gives the service the ocserv version, which the REST API reports.
    fn note_version(&self, version: &str) -> Result<(), String> {
        self.service
            .claim()
            .map_err(|broken| format!("the helper's state is unusable after a failure: {broken}"))?
            .set_ocserv_version(version);
        Ok(())
    }

    /// The launch message for a web process that shows the ocserv version
    /// `version`.
    fn launch(&self, version: String) -> Result<Launch, String> {
        let mut launch = launch_message(&self.settings, version, self.views.as_ref())?;
        if let (Some(portal), Some(settings)) = (&mut launch.portal, &self.settings.portal) {
            let sources = Sources::of(&self.settings, settings);
            self.certify_apps(portal, &sources)?;
            portal.tunnels = self.tunnel_networks()?;
        }
        Ok(launch)
    }

    /// The VPN's own networks as CIDR text, for the portal's page inside the
    /// VPN; none while no app needs a compliant device, so that page is not
    /// served. While ocserv's configuration does not give them, which is
    /// logged once, the page opens to no address.
    fn tunnel_networks(&self) -> Result<Vec<String>, String> {
        let served = self
            .service
            .claim()
            .map_err(|broken| format!("the helper's state is unusable after a failure: {broken}"))?
            .finds_devices();
        if !served {
            return Ok(Vec::new());
        }
        let mut reported = self.tunnels_problem.claim().map_err(|broken| {
            format!("the VPN's networks are unusable after a failure: {broken}")
        })?;
        match exposure::host_pools(&self.settings.ocserv_config) {
            Ok(pools) => {
                *reported = None;
                Ok(pools.iter().map(ToString::to_string).collect())
            }
            Err(error) => {
                if reported.as_ref() != Some(&error) {
                    log_warn!(
                        "helper",
                        "the portal cannot find out users' devices, since the VPN's networks cannot be read: {error}"
                    );
                    *reported = Some(error);
                }
                Ok(Vec::new())
            }
        }
    }

    /// Adds the certificates `sources` have for the web apps' host names to
    /// `portal`, and tells the Apps page which names are covered. What is
    /// wrong with them is logged once and shown there, and the web process
    /// serves without them.
    fn certify_apps(&self, portal: &mut PortalLaunch, sources: &Sources) -> Result<(), String> {
        let unusable = |broken| format!("the helper's state is unusable after a failure: {broken}");
        let mut reported = self.apps_problem.claim().map_err(unusable)?;
        let needed = |covered: &[String]| {
            self.service
                .claim()
                .map_err(unusable)?
                .app_names_to_certify(covered)
        };
        let (certificates, certified) =
            sources.certificates(&portal.chain_pem, needed, clock::now()?);
        portal.apps_certificates = certificates;
        if certified.problem != *reported {
            if let Some(problem) = &certified.problem {
                log_warn!(
                    "helper",
                    "a host name of the web apps may have no certificate: {problem}"
                );
            }
            reported.clone_from(&certified.problem);
        }
        self.service
            .claim()
            .map_err(unusable)?
            .set_apps_certified(certified);
        Ok(())
    }

    /// The reply to the web process's launch request after a SIGHUP; what
    /// it replies with is what the web process serves with from then on.
    fn reply_to_launch(&self) -> Response {
        match self.launch_now() {
            Ok(Some(launch)) => {
                self.state().served = Some(launch.clone());
                Response::Launch {
                    launch: Box::new(launch),
                }
            }
            Ok(None) => Response::Error {
                message: "the web process has not started yet".to_owned(),
            },
            Err(message) => Response::Error { message },
        }
    }
}

/// Has the web process load the launch message again, with SIGHUP, when the
/// message differs from what it serves with: after a certificate renewal,
/// a change to the allowed networks or to the web apps' host names, or on a
/// plain host a save of the metrics settings. Checks every `interval` and
/// when woken, as after a settings save. A launch message that cannot be
/// built is reported once, until it builds again or fails otherwise.
fn keep_launch_current(web: &WebSide, woken: &Receiver<()>, interval: Duration) {
    let mut reported: Option<String> = None;
    loop {
        match woken.recv_timeout(interval) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let fresh = match web.launch_now() {
            Ok(Some(fresh)) => fresh,
            Ok(None) => continue,
            Err(error) => {
                if reported.as_ref() != Some(&error) {
                    log_warn!(
                        "helper",
                        "the web process keeps what it serves with, since its launch message could not be built: {error}"
                    );
                    reported = Some(error);
                }
                continue;
            }
        };
        reported = None;
        let state = web.state();
        if let (Some(pid), Some(served)) = (state.pid, &state.served)
            && *served != fresh
            && let Err(error) = kill(pid, Signal::SIGHUP)
        {
            log_warn!(
                "helper",
                "the web process could not be told to load its launch message again: {error}"
            );
        }
    }
}

/// Waits for the web process to end without reaping it, so its ID cannot
/// pass to another process while the launch check may still signal it.
#[cfg(target_os = "linux")]
fn wait_unreaped(pid: Pid) -> Result<(), String> {
    use nix::errno::Errno;
    use nix::sys::wait::{Id, WaitPidFlag, waitid};
    loop {
        match waitid(Id::Pid(pid), WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT) {
            Ok(_ended) => return Ok(()),
            Err(Errno::EINTR) => {}
            Err(error) => return Err(format!("the web process could not be waited for: {error}")),
        }
    }
}

/// Without waitid the web process is not signaled: its ID is not kept once it
/// starts, and it serves the launch message it starts with.
#[cfg(not(target_os = "linux"))]
fn wait_unreaped(_pid: Pid) -> Result<(), String> {
    Ok(())
}

/// This server's part in a cluster as FAILOVER_ENABLED and the rest choose
/// it, with its place in the cluster it founded or joined, if any.
fn failover_setup(
    chosen: &FailoverSettings,
    settings: &Settings,
    config_dir: &Path,
    now: u64,
) -> Result<Failover, String> {
    let member = match Cluster::open(&settings.data_dir)? {
        Some(cluster) if cluster.state.kind == Kind::Witness => {
            return Err(format!(
                "{} contains a witness's failover state, which a VPN server cannot use",
                cluster.dir().display()
            ));
        }
        Some(cluster) => Some(Membership::new(cluster)?),
        None => None,
    };
    Ok(Failover {
        name: chosen.name.clone(),
        port: chosen.port,
        host: chosen.host.clone(),
        data_dir: settings.data_dir.clone(),
        places: {
            let places = Places::in_config_dir(
                config_dir.to_owned(),
                settings.data_dir.clone(),
                settings.passwd_file.clone(),
                settings.otp_file.clone(),
            );
            match settings.plain_host {
                true => places.on_host(&settings.ocserv_config)?,
                false => places,
            }
        },
        certificates: Box::new(crate::cluster::System {
            key_type: chosen.key_type,
        }),
        started: now,
        timings: chosen.timings,
        member,
    })
}

/// Creates the runtime directory, root:<account> 0750, and the socket in
/// it, <account> 0600. Until the socket's owner and mode are set it is
/// root's under the 077 umask, so nobody else can connect in between.
/// TZ, the server's time zone; none when it is unset.
fn time_zone() -> Result<Option<String>, String> {
    match std::env::var("TZ") {
        Ok(zone) => Ok(Some(zone)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(zone)) => Err(format!("TZ is not UTF-8: {zone:?}")),
    }
}

/// What the directories of the views each start publishes are named after,
/// with the helper's process ID.
const VIEWS_PREFIX: &str = "views-";

/// Makes this start's directory for the views in `runtime_dir`, owned by
/// root and readable by the web account's group `gid` alone, after removing
/// those of earlier starts, which a web process still running may keep
/// reading until it exits; and has `service` publish into it. What the web
/// process's launch message names.
fn publish_views(
    runtime_dir: &Path,
    gid: Gid,
    service: &mut Service,
) -> Result<ViewsLaunch, String> {
    let listed =
        fs::read_dir(runtime_dir).map_err(|error| format!("{}: {error}", runtime_dir.display()))?;
    for entry in listed {
        let entry = entry.map_err(|error| format!("{}: {error}", runtime_dir.display()))?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(VIEWS_PREFIX.as_bytes())
        {
            fs::remove_dir_all(entry.path())
                .map_err(|error| format!("{}: {error}", entry.path().display()))?;
        }
    }
    let dir = runtime_dir.join(format!("{VIEWS_PREFIX}{}", std::process::id()));
    let shown = |error: &dyn std::fmt::Display, path: &Path| format!("{}: {error}", path.display());
    fs::create_dir(&dir).map_err(|error| shown(&error, &dir))?;
    chown(&dir, Some(Uid::from_raw(0)), Some(gid)).map_err(|error| shown(&error, &dir))?;
    fs::set_permissions(&dir, Permissions::from_mode(0o750))
        .map_err(|error| shown(&error, &dir))?;
    for name in crate::views::FILES {
        let path = dir.join(name);
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o640)
            .open(&path)
            .map_err(|error| shown(&error, &path))?;
        chown(&path, Some(Uid::from_raw(0)), Some(gid)).map_err(|error| shown(&error, &path))?;
        fs::set_permissions(&path, Permissions::from_mode(0o640))
            .map_err(|error| shown(&error, &path))?;
    }
    let history = service.history_capacity();
    service.publish_into(crate::views::Writer::reset(&dir, history)?);
    Ok(ViewsLaunch {
        dir: dir.display().to_string(),
        history,
    })
}

fn bind_socket(runtime_dir: &Path, uid: Uid, gid: Gid) -> Result<UnixListener, String> {
    fs::create_dir_all(runtime_dir)
        .map_err(|error| format!("{}: {error}", runtime_dir.display()))?;
    chown(runtime_dir, Some(Uid::from_raw(0)), Some(gid))
        .map_err(|error| format!("{}: {error}", runtime_dir.display()))?;
    fs::set_permissions(runtime_dir, Permissions::from_mode(0o750))
        .map_err(|error| format!("{}: {error}", runtime_dir.display()))?;
    let path = runtime_dir.join(SOCKET_NAME);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", path.display())),
    }
    let listener =
        UnixListener::bind(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    chown(&path, Some(uid), Some(gid)).map_err(|error| format!("{}: {error}", path.display()))?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(listener)
}

fn accept(
    listener: &UnixListener,
    service: &Arc<Exclusive<Service>>,
    slots: &Arc<CheckSlots>,
    web_uid: Uid,
    web: &Arc<WebSide>,
) {
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let service = Arc::clone(service);
                let slots = Arc::clone(slots);
                let web = Arc::clone(web);
                let started = thread::Builder::new()
                    .name("connection".to_owned())
                    .spawn(move || serve_connection(stream, &service, &slots, web_uid, &web));
                if let Err(error) = started {
                    log_warn!("helper", "a connection thread could not start: {error}");
                }
            }
            Err(error) => log_warn!("helper", "a connection could not be accepted: {error}"),
        }
    }
}

/// Creates the socket `name` for ocserv's session script in the runtime
/// directory, root's and mode 0600, so the web process's account cannot
/// connect to it.
fn bind_script_socket(runtime_dir: &Path, name: &str) -> Result<UnixListener, String> {
    let path = runtime_dir.join(name);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{}: {error}", path.display())),
    }
    let listener =
        UnixListener::bind(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(listener)
}

/// Replies to the checks of VPN sign-ins that ocserv's session script requests
/// on `listener`, one a connection, each by `check` in a thread of its own.
/// `what` names the check in the log.
fn accept_checks(
    listener: &UnixListener,
    service: &Arc<Exclusive<Service>>,
    what: &'static str,
    check: fn(UnixStream, &Exclusive<Service>),
) {
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                let service = Arc::clone(service);
                let started = thread::Builder::new()
                    .name(format!("{what}-check"))
                    .spawn(move || check(stream, &service));
                if let Err(error) = started {
                    log_warn!("helper", "a {what} check thread could not start: {error}");
                }
            }
            Err(error) => log_warn!(
                "helper",
                "a {what} check connection could not be accepted: {error}"
            ),
        }
    }
}

/// The VPN sign-in to check that ocserv's session script sends on `stream`,
/// where each read and write may take `seconds`. None, with the reason in the
/// log, when the peer is not root or its request cannot be read; its
/// connection then closes without a reply. `what` names the check in the log.
fn read_sign_in<T: DeserializeOwned>(
    stream: &mut UnixStream,
    what: &str,
    seconds: u64,
) -> Option<T> {
    match getsockopt(&*stream, PeerCredentials) {
        Ok(credentials) if credentials.uid() == 0 => {}
        Ok(credentials) => {
            log_warn!(
                "helper",
                "refused a {what} check from uid {} pid {}",
                credentials.uid(),
                credentials.pid()
            );
            return None;
        }
        Err(error) => {
            log_warn!(
                "helper",
                "a {what} check's credentials could not be read: {error}"
            );
            return None;
        }
    }
    let wait = Duration::from_secs(seconds);
    let read = stream
        .set_read_timeout(Some(wait))
        .and_then(|()| stream.set_write_timeout(Some(wait)))
        .map_err(|error| format!("its connection could not be set up: {error}"))
        .and_then(|()| protocol::read_message(stream))
        .and_then(|message| match message {
            Some(message) => protocol::decode(&message),
            None => Err("the connection closed before the request".to_owned()),
        });
    match read {
        Ok(sign_in) => Some(sign_in),
        Err(error) => {
            log_warn!("helper", "a {what} check could not be read: {error}");
            None
        }
    }
}

/// Replies to one device check. Without a reply, the session script refuses
/// the sign-in of a user with a group that needs a compliant device.
fn check_device(mut stream: UnixStream, service: &Exclusive<Service>) {
    let Some(sign_in) =
        read_sign_in::<DeviceSignIn>(&mut stream, "device", devicecheck::CHECK_WAIT_SECONDS)
    else {
        return;
    };
    let agent = oidcexchange::public_agent();
    let checked = service::check_device(service, &agent, &sign_in, &mut |verdict| {
        protocol::encode(verdict).and_then(|bytes| protocol::write_message(&mut stream, &bytes))
    });
    if let Err(problem) = checked {
        log_warn!(
            "helper",
            "the device check of {}'s VPN sign-in could not be completed: {problem}",
            sign_in.user
        );
    }
}

/// Replies to one location check. Without a reply, the session script lets
/// its client in unchecked.
fn check_location(mut stream: UnixStream, service: &Exclusive<Service>) {
    let Some(sign_in) =
        read_sign_in::<VpnSignIn>(&mut stream, "location", location::VPN_CHECK_WAIT_SECONDS)
    else {
        return;
    };
    let mut service = match service.claim() {
        Ok(service) => service,
        Err(broken) => {
            log_warn!(
                "helper",
                "the location check of {}'s VPN sign-in could not run: the \
                 helper's state is unusable after a failure: {broken}",
                sign_in.user
            );
            return;
        }
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => {
            log_warn!(
                "helper",
                "the location check of {}'s VPN sign-in could not run: {error}",
                sign_in.user
            );
            return;
        }
    };
    let checked = service.check_vpn_sign_in(&sign_in, now, &mut |verdict| {
        protocol::encode(verdict).and_then(|bytes| protocol::write_message(&mut stream, &bytes))
    });
    drop(service);
    match checked {
        VpnCheck::Delivered {
            unsaved: Some(problem),
        } => log_warn!(
            "helper",
            "what {}'s VPN sign-in showed could not be saved: {problem}",
            sign_in.user
        ),
        VpnCheck::Delivered { unsaved: None } => {}
        VpnCheck::Undelivered { problem } => log_warn!(
            "helper",
            "the result of the location check of {}'s VPN sign-in did not get to \
             the session script, so the client connects unchecked: {problem}",
            sign_in.user
        ),
    }
}

/// Replies to requests on one connection until the peer closes it: a launch
/// request from `web`, every other one from the service. A peer that is not
/// the panel's account is disconnected without a reply.
fn serve_connection(
    mut stream: UnixStream,
    service: &Exclusive<Service>,
    slots: &CheckSlots,
    web_uid: Uid,
    web: &WebSide,
) {
    match getsockopt(&stream, PeerCredentials) {
        Ok(credentials) if credentials.uid() == web_uid.as_raw() => {}
        Ok(credentials) => {
            log_warn!(
                "helper",
                "refused a connection from uid {} pid {}",
                credentials.uid(),
                credentials.pid()
            );
            return;
        }
        Err(error) => {
            log_warn!(
                "helper",
                "a connection's credentials could not be read: {error}"
            );
            return;
        }
    }
    loop {
        let message = match protocol::read_message(&mut stream) {
            Ok(Some(message)) => Zeroizing::new(message),
            Ok(None) => return,
            Err(error) => {
                log_warn!("helper", "{error}");
                return;
            }
        };
        let response = match protocol::decode::<Request>(&message) {
            Ok(Request::Launch) => web.reply_to_launch(),
            Ok(request) => handle(service, slots, request),
            Err(message) => Response::Invalid { message },
        };
        drop(message);
        let sent = protocol::encode(&response)
            .and_then(|bytes| protocol::write_message(&mut stream, &bytes));
        if let Err(error) = sent {
            log_warn!("helper", "{error}");
            return;
        }
    }
}

/// The certificates the Keys and certificates page shows besides the VPN
/// server's and the failover cluster's: in the image, its CA in
/// CONFIG_DIR/certs and the panel's own; on a plain host, which has no such
/// CA and whose panel serves ocserv's certificate, the panel's only when
/// PANEL_CERT names one; the user portal's when it has one of its own; those
/// of the web apps' host names; and the CA of VPN users' certificates.
fn certificate_files(settings: &Settings) -> Result<Vec<CertificateFile>, String> {
    let config_dir = settings
        .data_dir
        .parent()
        .ok_or_else(|| format!("{} has no parent", settings.data_dir.display()))?;
    let mut files = Vec::new();
    if !settings.plain_host {
        files.push(CertificateFile {
            slot: Slot::ImageCa,
            path: config_dir.join("certs").join("ca.pem"),
            maker: Maker::Ours,
        });
        files.push(CertificateFile {
            slot: Slot::ImageCaNext,
            path: config_dir.join("certs").join("ca-next.pem"),
            maker: Maker::Ours,
        });
    }
    match (&settings.own_certificate, settings.plain_host) {
        (Some((cert, _key)), _) => files.push(CertificateFile {
            slot: Slot::Panel,
            path: cert.clone(),
            maker: Maker::Admin,
        }),
        (None, true) => {}
        (None, false) => {
            let tls = settings.data_dir.join("tls");
            files.push(CertificateFile {
                slot: Slot::Panel,
                path: tls.join("cert.pem"),
                maker: Maker::Marked(tls.join(".generated")),
            });
        }
    }
    if let Some(portal) = &settings.portal {
        for (slot, pair) in [
            (Slot::Portal, &portal.own_certificate),
            (Slot::WebApps, &portal.apps_certificate),
        ] {
            if let Some((cert, _key)) = pair {
                files.push(CertificateFile {
                    slot,
                    path: cert.clone(),
                    maker: Maker::Admin,
                });
            }
        }
        if !settings.plain_host {
            files.push(CertificateFile {
                slot: Slot::WebApps,
                path: settings.data_dir.join("tls").join(crate::app_certs::FILE),
                maker: Maker::Ours,
            });
        }
    }
    let client_ca = clientcerts::CaFiles::of(&settings.certs_dir, settings.client_ca.as_ref());
    files.push(CertificateFile {
        slot: Slot::ClientCa,
        path: client_ca.certificate,
        maker: match client_ca.own {
            true => Maker::Ours,
            false => Maker::Admin,
        },
    });
    files.push(CertificateFile {
        slot: Slot::ClientCaNext,
        path: client_ca.next_certificate,
        maker: Maker::Ours,
    });
    Ok(files)
}

/// The Docker host's address, from the default route, as the panel admits
/// it: the firewall blocklist never contains it. A plain host has none.
fn docker_hosts(settings: &Settings) -> Result<Vec<IpAddr>, String> {
    if settings.plain_host {
        return Ok(Vec::new());
    }
    let table = fs::read_to_string("/proc/net/route")
        .map_err(|error| format!("/proc/net/route: {error}"))?;
    Ok(exposure::default_gateway(&table)?
        .map(IpAddr::V4)
        .into_iter()
        .collect())
}

/// Samples the VPN server into the dashboard's history every `interval`, and
/// looks whether Suricata still checks the tunnels' packets and whether a
/// plain host lets out what clients send; a failed sample is reported in the
/// container log and sampling goes on.
fn sample_every(service: &Exclusive<Service>, interval: Duration) {
    loop {
        thread::sleep(interval);
        let sampled = clock::now().and_then(|now| match service.claim() {
            Ok(mut service) => {
                if let Err(error) = service.expire_blocks(now) {
                    log_warn!("helper", "a block whose time ran out stays: {error}");
                }
                if let Err(error) = service.count_refusals(false, now) {
                    log_warn!("helper", "refused sign-ins were not counted: {error}");
                }
                let sampled = service.sample(now);
                if let Err(error) = service.watch_suricata(now) {
                    log_warn!("helper", "whether Suricata runs is unknown: {error}");
                }
                if let Err(error) = service.watch_nat(now) {
                    log_warn!("helper", "the translation of the VPN's addresses: {error}");
                }
                if let Err(error) = service.notice_attention(now) {
                    log_warn!(
                        "helper",
                        "new Needs attention problems could not be checked for notifications: {error}"
                    );
                }
                sampled
            }
            Err(broken) => Err(format!(
                "the helper's state is unusable after a failure: {broken}"
            )),
        });
        if let Err(error) = sampled {
            log_warn!("helper", "the VPN server could not be sampled: {error}");
        }
    }
}

/// How often a plain host's helper writes the client CA's revocation list
/// again, well inside the 365 days each list is valid.
const REVOCATION_LIST_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// Writes the client CA's revocation list again every
/// `REVOCATION_LIST_EVERY` on a plain host, where no entrypoint does; a
/// failure is reported in ocpanel's log and the next day tries again.
fn keep_revocation_list_current(service: &Exclusive<Service>) {
    loop {
        thread::sleep(REVOCATION_LIST_EVERY);
        let written = match service.claim() {
            Ok(mut service) => service.refresh_revocation_list(),
            Err(broken) => Err(format!(
                "the helper's state is unusable after a failure: {broken}"
            )),
        };
        if let Err(error) = written {
            log_warn!(
                "helper",
                "the revocation list of VPN users' certificates could not be written again, and certificate sign-in stops when the one in place expires: {error}"
            );
        }
    }
}

/// Moves the events in the spool and the alerts and firewall matches in
/// `inbox` into the live events every `EVENT_POLL`, naming the user behind
/// each match and alert from the sessions occtl lists then, applies the
/// firewall rules' last days and hours, and has the domain names in the rules
/// followed. A file or a step that fails is reported in the container log,
/// and collecting goes on.
fn collect_events(service: &Exclusive<Service>, spool: &Spool, inbox: &events::Inbox) {
    let mut unread = 0;
    let mut told: Option<Instant> = None;
    loop {
        let (received, refused) = inbox.take(EVENT_POLL);
        unread += refused;
        if unread > 0 && told.is_none_or(|at| at.elapsed() >= UNREAD_TOLD_EVERY) {
            log_warn!(
                "helper",
                "{unread} alerts and firewall matches came faster than they could be read, and Live events does not count them"
            );
            unread = 0;
            told = Some(Instant::now());
        }
        let drained = spool.drain();
        for problem in &drained.problems {
            log_warn!("helper", "an event file: {problem}");
        }
        let mut found = drained.events;
        found.extend(received);
        found.sort_by_key(|event| event.time);
        if events::names_wanted(&found) {
            match Occtl.sessions() {
                Ok(sessions) => events::name_users(&mut found, &sessions),
                Err(error) => log_warn!(
                    "helper",
                    "firewall matches and intrusion alerts were recorded without their users, since occtl did not list the sessions: {error}"
                ),
            }
        }
        let recorded = clock::now().and_then(|now| match service.claim() {
            Ok(mut service) => {
                let recorded = service.record_events(now, found);
                if let Err(error) = service.keep_rule_times(now) {
                    log_warn!(
                        "helper",
                        "a firewall rule's last day or hours could not be applied: {error}"
                    );
                }
                service.keep_domains(now);
                recorded
            }
            Err(broken) => Err(format!(
                "the helper's state is unusable after a failure: {broken}"
            )),
        });
        if let Err(error) = recorded {
            log_warn!("helper", "the live events could not be updated: {error}");
        }
    }
}

/// Where a plain host's ocserv logs: the journal of its systemd unit, or a
/// syslog file.
enum OcservLog {
    Journal(String),
    File(PathBuf),
}

impl OcservLog {
    /// PANEL_OCSERV_LOG's file when it names one; otherwise the journal of
    /// ocserv's unit under systemd, or under OpenRC /var/log/messages, where
    /// the syslog daemon writes.
    fn of(settings: &Settings, init: Init) -> OcservLog {
        match (&settings.ocserv_log, init) {
            (Some(file), _) => OcservLog::File(file.clone()),
            (None, Init::Systemd) => OcservLog::Journal(settings.ocserv_service.clone()),
            (None, Init::OpenRc) => OcservLog::File(PathBuf::from("/var/log/messages")),
        }
    }

    fn describe(&self) -> String {
        match self {
            OcservLog::Journal(unit) => format!("the journal of {unit}"),
            OcservLog::File(path) => path.display().to_string(),
        }
    }

    /// The command that prints each line the log gains from now on.
    fn follower(&self) -> Command {
        match self {
            OcservLog::Journal(unit) => {
                let mut command = Command::new("journalctl");
                command.args([
                    "--quiet", "--unit", unit, "--follow", "--output", "cat", "--lines", "0",
                ]);
                command
            }
            OcservLog::File(path) => {
                let mut command = Command::new("tail");
                command.args(["-n", "0", "-F"]).arg(path);
                command
            }
        }
    }

    /// What ocserv wrote in a line the follower printed: the whole line from
    /// the journal, and from a syslog file the message of a line with
    /// ocserv's tag; none for another program's line.
    fn message<'line>(&self, line: &'line str) -> Option<&'line str> {
        match self {
            OcservLog::Journal(_) => Some(line),
            OcservLog::File(_) => events::syslog_message(line),
        }
    }
}

/// Leaves each failed sign-in and ban a plain host's ocserv logs in the
/// spool, from the lines a follower of `log` prints. A follower that ends is
/// started again, waiting longer after each quick end, as the web process
/// is.
fn follow_ocserv_log(log: &OcservLog, spool: &Spool) {
    let mut delay = FIRST_RESTART_DELAY;
    loop {
        let started = Instant::now();
        let ended = follow_once(log, spool);
        if started.elapsed() >= STABLE_RUN {
            delay = FIRST_RESTART_DELAY;
        }
        match ended {
            Ok(status) => log_warn!(
                "helper",
                "following ocserv's log, {}, ended ({status}); following it again in {} s",
                log.describe(),
                delay.as_secs()
            ),
            Err(error) => log_warn!(
                "helper",
                "ocserv's log, {}, cannot be followed ({error}); trying again in {} s",
                log.describe(),
                delay.as_secs()
            ),
        }
        thread::sleep(delay);
        delay = (delay * 2).min(MAX_RESTART_DELAY);
    }
}

/// Follows `log` until its follower ends, recording what each line reports.
fn follow_once(log: &OcservLog, spool: &Spool) -> Result<std::process::ExitStatus, String> {
    let mut child = log
        .follower()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|error| format!("its follower could not start: {error}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or("its follower has no standard output")?;
    let mut reader = BufReader::new(stdout);
    let mut line = Vec::new();
    let read = loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) => break Ok(()),
            Ok(_) => {
                let text = String::from_utf8_lossy(&line);
                if let Some(message) = log.message(text.trim_end())
                    && let Err(error) = events::record_log_line(message, spool, clock::now)
                {
                    log_warn!("helper", "a line of ocserv's log: {error}");
                }
            }
            Err(error) => break Err(format!("its follower's output could not be read: {error}")),
        }
    };
    if let Err(error) = read {
        let stopped = child.kill().and_then(|()| child.wait());
        return Err(match stopped {
            Ok(status) => format!("{error}; the follower was stopped ({status})"),
            Err(stop) => format!("{error}; the follower could not be stopped: {stop}"),
        });
    }
    child
        .wait()
        .map_err(|error| format!("its follower could not be waited for: {error}"))
}

/// Leaves each match a logging firewall rule reports in `outbox`, until the
/// firewall log cannot be read. A match that cannot be read is reported in
/// the container log.
#[cfg(target_os = "linux")]
fn firewall_log(outbox: &events::Outbox) {
    let mut problems = console::Seldom::default();
    let ended = crate::nflog::listen(crate::policy_firewall::LOG_GROUP, |found| {
        let recorded = found.and_then(|matched| {
            clock::now().and_then(|time| {
                outbox.leave(events::Event {
                    time,
                    what: matched.what(),
                })
            })
        });
        if let Err(error) = recorded
            && let Some(line) = problems.line(&error, Instant::now())
        {
            log_warn!("helper", "a firewall log entry: {line}");
        }
    });
    if let Err(error) = ended {
        log_warn!("helper", "the firewall log stopped: {error}");
    }
}

/// Receives Suricata's alerts at each socket `woken` names: one as the helper
/// starts in the image, and on a plain host one whenever an owner turns
/// intrusion detection on.
#[cfg(target_os = "linux")]
fn receive_alerts(woken: &Receiver<PathBuf>, outbox: &events::Outbox) {
    for path in woken {
        match crate::ids::bind(&path) {
            Ok(socket) => intrusion_log(&socket, outbox),
            Err(error) => log_warn!(
                "helper",
                "Suricata's alerts cannot be received, so Live events shows none: {error}"
            ),
        }
    }
}

/// Leaves each alert Suricata sends to `socket` in `outbox`, until the
/// socket fails. A datagram that is not an eve record is reported in the
/// container log.
#[cfg(target_os = "linux")]
fn intrusion_log(socket: &std::os::unix::net::UnixDatagram, outbox: &events::Outbox) {
    let mut problems = console::Seldom::default();
    loop {
        let datagram = match crate::ids::receive(socket) {
            Ok(Some(datagram)) => datagram,
            Ok(None) => continue,
            Err(error) => {
                log_warn!("helper", "Suricata's alerts stopped arriving: {error}");
                return;
            }
        };
        let recorded = match crate::ids::alert_event(&datagram) {
            Ok(Some(alerted)) => match alerted.at {
                Some(time) => Ok(time),
                None => clock::now(),
            }
            .and_then(|time| {
                outbox.leave(events::Event {
                    time,
                    what: alerted.what,
                })
            }),
            Ok(None) => Ok(()),
            Err(problem) => Err(problem),
        };
        if let Err(error) = recorded
            && let Some(line) = problems.line(&error, Instant::now())
        {
            log_warn!("helper", "an alert from Suricata: {line}");
        }
    }
}

/// Keeps the country database current: MaxMind GeoLite2 while a key is set,
/// as docker-sftp does, and without one on a plain host DB-IP Country Lite,
/// a newer copy each month. Checks FIRST_CHECK after the helper starts, or
/// at once while there is no country database yet, as at a plain host's
/// first start, and every CHECK_EVERY after that, at once when the service
/// wakes it for a key
/// an admin saved or removed, and again at once after a job that worked, so
/// a job that follows it, as DB-IP's copy after a key's removal, does not
/// wait; one that failed waits for the next check. Downloads run with the service released; what each did goes to
/// the service, which shows it on the Bans page, and to the container log.
fn keep_geoip_current(service: &Exclusive<Service>, woken: &Receiver<()>, config_dir: &Path) {
    let mut wait = if countries::database_path(config_dir).is_ok() {
        geoip::FIRST_CHECK
    } else {
        Duration::ZERO
    };
    loop {
        match woken.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        wait = geoip::CHECK_EVERY;
        let job = clock::now().and_then(|now| match service.claim() {
            Ok(mut service) => service.take_geoip_job(now),
            Err(broken) => Err(format!(
                "the helper's state is unusable after a failure: {broken}"
            )),
        });
        let reread =
            || countries::database_path(config_dir).and_then(|path| countries::Named::open(&path));
        let (outcome, database) = match job {
            Ok(geoip::Job::Idle) => continue,
            Ok(geoip::Job::Download { key, save }) => {
                let fetched = geoip::download_maxmind(config_dir, &key, geoip::Locator::Country)
                    .and_then(|()| match save {
                        true => geoip::save_key(&geoip::key_file(config_dir), &key),
                        false => Ok(()),
                    })
                    .map(|()| "downloaded MaxMind GeoLite2 Country".to_owned());
                let database = fetched.is_ok().then(reread);
                (fetched, database)
            }
            Ok(geoip::Job::Reread) => (
                Ok("read the country database again".to_owned()),
                Some(reread()),
            ),
            Ok(geoip::Job::Lite(months)) => match fetch_country_lite(config_dir, &months) {
                Ok(Some(done)) => (Ok(done), Some(reread())),
                Ok(None) => continue,
                Err(why) => (Err(why), None),
            },
            Err(error) => {
                log_warn!("helper", "the country database: {error}");
                continue;
            }
        };
        if let Err(why) = &outcome {
            log_warn!("helper", "the country database download failed: {why}");
        }
        let worked = outcome.is_ok();
        let finished = clock::now().and_then(|now| match service.claim() {
            Ok(mut service) => service.finish_geoip(now, outcome, database),
            Err(broken) => Err(format!(
                "the helper's state is unusable after a failure: {broken}"
            )),
        });
        if let Err(error) = finished {
            log_warn!("helper", "the country database: {error}");
        }
        if worked {
            wait = Duration::ZERO;
        }
    }
}

/// Downloads DB-IP Country Lite for the first of `months` DB-IP has
/// published, checks it and installs it in place of the older copies; what
/// it installed, or none while DB-IP has published none of those months.
fn fetch_country_lite(
    config_dir: &Path,
    months: &[geoip::Month],
) -> Result<Option<String>, String> {
    let country = geoip::Locator::Country;
    for &month in months {
        match geoip::download_lite(config_dir, country, month)? {
            geoip::Lite::Installed => {
                return Ok(Some(format!(
                    "downloaded DB-IP {}-{:04}-{:02}",
                    country.lite(),
                    month.0,
                    month.1
                )));
            }
            geoip::Lite::NotOut => {}
        }
    }
    Ok(None)
}

/// Loads `commands` into the CrowdSec sets of `firewall`: nftables takes
/// them in one transaction; with legacy iptables ipset runs them, and each
/// set's drop rule then goes in the chain the firewall's start made for it.
fn load_crowdsec_sets(commands: &str, firewall: firewall::Backend) -> Result<(), String> {
    let (program, args): (&str, &[&str]) = match firewall {
        firewall::Backend::Nftables => ("nft", &["-f", "-"]),
        firewall::Backend::Iptables => ("ipset", &["-exist", "restore"]),
    };
    let ran = crate::command::run(program, args, commands.as_bytes())?;
    if !ran.status.success() {
        return Err(ran.failed(program));
    }
    match firewall {
        firewall::Backend::Nftables => Ok(()),
        firewall::Backend::Iptables => crowdsec_drop_rules(),
    }
}

/// Puts the rule dropping the sources in each CrowdSec ipset in the chain
/// of its family, once. IPv6 keeps none when its chain is missing, as on a
/// host whose ip6tables the firewall's start could not load.
fn crowdsec_drop_rules() -> Result<(), String> {
    let chain = crate::crowdsec::IPTABLES_CHAIN;
    for (program, set, needed) in [
        (firewall::iptables(true), crate::crowdsec::SET_V4, true),
        (firewall::iptables(false), crate::crowdsec::SET_V6, false),
    ] {
        let listed = crate::command::run(program, &["-w", "-S", chain], b"")?;
        if !listed.status.success() {
            if needed {
                return Err(listed.failed(program));
            }
            continue;
        }
        let rule = ["-m", "set", "--match-set", set, "src", "-j", "DROP"];
        let checked = crate::command::run(
            program,
            &[&["-w", "-C", chain][..], &rule[..]].concat(),
            b"",
        )?;
        if checked.status.success() {
            continue;
        }
        let added = crate::command::run(
            program,
            &[&["-w", "-A", chain][..], &rule[..]].concat(),
            b"",
        )?;
        if !added.status.success() {
            return Err(added.failed(program));
        }
    }
    Ok(())
}

/// Runs `step` on the CrowdSec bouncer with the service claimed; none when
/// the service is unusable, which the container log then says.
fn with_bouncer<T>(
    service: &Exclusive<Service>,
    step: impl FnOnce(&mut crate::crowdsec::Bouncer) -> T,
) -> Option<T> {
    match service.claim() {
        Ok(mut service) => Some(step(service.crowdsec())),
        Err(broken) => {
            log_warn!(
                "helper",
                "the CrowdSec bouncer stopped, since the helper's state is unusable after a failure: {broken}"
            );
            None
        }
    }
}

/// Pulls CrowdSec's decisions into the firewall's sets while the bouncer
/// has settings: at once, then every poll interval, sooner when a wider ban
/// that hides a longer one ends, and when the service wakes it for new
/// settings or a report. Calls to the LAPI and nft run with the service
/// released; what each did goes to the service, which shows it on the
/// Bans page, and a change between working and failing to the container
/// log.
fn keep_crowdsec(service: &Exclusive<Service>, woken: &Receiver<()>) {
    let mut wait = Some(Duration::ZERO);
    let mut client: Option<(crate::crowdsec::Settings, crate::crowdsec::Lapi)> = None;
    let mut failing: Option<String> = None;
    loop {
        match wait {
            Some(wait) => match woken.recv_timeout(wait) {
                Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            },
            None => match woken.recv() {
                Ok(()) => {}
                Err(mpsc::RecvError) => return,
            },
        }
        let Some(job) = with_bouncer(service, |bouncer| bouncer.job()) else {
            return;
        };
        let now = match clock::now() {
            Ok(now) => now,
            Err(error) => {
                log_warn!("helper", "the CrowdSec bouncer has no clock: {error}");
                wait = Some(Duration::from_secs(crate::crowdsec::DEFAULT_POLL));
                continue;
            }
        };
        let (settings, startup, reports, firewall) = match job {
            crate::crowdsec::Job::Idle { clear } => {
                client = None;
                wait = None;
                if let Some(firewall) = clear {
                    let outcome = load_crowdsec_sets(&crate::crowdsec::clear(firewall), firewall);
                    if let Err(error) = &outcome {
                        log_warn!("helper", "the CrowdSec sets could not be emptied: {error}");
                    }
                    if with_bouncer(service, |bouncer| bouncer.cleared(now, outcome)).is_none() {
                        return;
                    }
                }
                continue;
            }
            crate::crowdsec::Job::Pull {
                settings,
                startup,
                reports,
                firewall,
            } => (settings, startup, reports, firewall),
        };
        let poll = Duration::from_secs(settings.poll);
        if client
            .as_ref()
            .is_none_or(|(made_for, _lapi)| *made_for != settings)
        {
            client = match crate::crowdsec::Lapi::new(&settings) {
                Ok(lapi) => Some((settings.clone(), lapi)),
                Err(error) => {
                    let said = format!("the CrowdSec bouncer cannot connect to its LAPI: {error}");
                    if failing.as_deref() != Some(said.as_str()) {
                        log_warn!("helper", "{said}");
                    }
                    failing = Some(said);
                    if with_bouncer(service, |bouncer| bouncer.unpulled(now, error)).is_none() {
                        return;
                    }
                    wait = Some(poll);
                    continue;
                }
            };
        }
        let Some((_made_for, lapi)) = &client else {
            continue;
        };
        let pulled = lapi.pull(startup);
        let reported: Vec<_> = reports
            .into_iter()
            .map(|report| {
                let outcome = lapi.report(&report);
                (report, outcome)
            })
            .collect();
        match &pulled {
            Ok(_pulled) => {
                if failing.take().is_some() {
                    log_note!("helper", "the CrowdSec LAPI responds again");
                }
            }
            Err(error) => {
                if failing.as_deref() != Some(error.as_str()) {
                    log_warn!("helper", "CrowdSec: {error}");
                }
                failing = Some(error.clone());
            }
        }
        let absorbed = with_bouncer(service, |bouncer| {
            bouncer.reported(now, reported);
            match pulled {
                Ok(pulled) => Some(bouncer.absorb(settings, startup, firewall, pulled, now)),
                Err(error) => {
                    bouncer.unpulled(now, error);
                    None
                }
            }
        });
        let load = match absorbed {
            Some(Some(load)) => load,
            Some(None) => {
                wait = Some(poll);
                continue;
            }
            None => return,
        };
        let (outcome, contents) = match &load.commands {
            None => (Ok(load.summary.clone()), load.after),
            Some(commands) => match load_crowdsec_sets(commands, firewall) {
                Ok(()) => (Ok(load.summary.clone()), load.after),
                Err(refused) => match load_crowdsec_sets(&load.fallback, firewall) {
                    Ok(()) => (
                        Ok(format!(
                            "{}; reloaded the sets after the firewall refused a change: {refused}",
                            load.summary
                        )),
                        load.refilled,
                    ),
                    Err(error) => (
                        Err(format!("the firewall refused the CrowdSec sets: {error}")),
                        load.refilled,
                    ),
                },
            },
        };
        if let Err(error) = &outcome {
            log_warn!("helper", "{error}");
        }
        let until_change = load
            .next_change
            .map(|at| Duration::from_secs(at.saturating_sub(now).max(1)));
        wait = Some(match until_change {
            Some(until_change) => until_change.min(poll),
            None => poll,
        });
        if with_bouncer(service, |bouncer| bouncer.loaded(now, contents, outcome)).is_none() {
            return;
        }
    }
}

fn handle(service: &Exclusive<Service>, slots: &CheckSlots, request: Request) -> Response {
    service::respond(service, slots, request)
}

/// The file the image build writes the ocserv version into.
const OCSERV_VERSION_FILE: &str = "/usr/local/share/ocserv-docker/ocserv-version";

/// The kernel's host name, which inside a container is the container's.
const HOST_NAME_FILE: &str = "/proc/sys/kernel/hostname";

/// The ocserv version the sidebar names: the image's, from the file its
/// build writes, or on a plain host the one `ocserv --version` reports,
/// where one it cannot read is reported and shown as unknown.
fn ocserv_version(settings: &Settings) -> Result<String, String> {
    match settings.plain_host {
        true => match crate::host_config::ocserv_version() {
            Ok(version) => Ok(version),
            Err(error) => {
                log_warn!("helper", "the sidebar names no ocserv version: {error}");
                Ok("unknown".to_owned())
            }
        },
        false => Ok(read_text(Path::new(OCSERV_VERSION_FILE))?.trim().to_owned()),
    }
}

/// Runs the web process as the panel's account with an empty environment,
/// and starts it again whenever it exits, waiting longer after each quick
/// exit. Returns only when the socket stops accepting connections.
fn supervise_web(
    settings: &Settings,
    socket: &Path,
    uid: Uid,
    gid: Gid,
    acceptor: &JoinHandle<()>,
    web: &WebSide,
) -> Result<(), String> {
    let program: PathBuf = std::env::current_exe()
        .map_err(|error| format!("the helper's own program could not be found: {error}"))?;
    let mut delay = FIRST_RESTART_DELAY;
    loop {
        if acceptor.is_finished() {
            return Err("the socket stopped accepting connections".to_owned());
        }
        let started = Instant::now();
        let status = ocserv_version(settings)
            .and_then(|version| web.note_version(&version).map(|()| version))
            .and_then(|version| web.launch(version))
            .and_then(|launch| run_web(&program, socket, uid, gid, &launch, web));
        if started.elapsed() >= STABLE_RUN {
            delay = FIRST_RESTART_DELAY;
        }
        match status {
            Ok(status) => say(&format!(
                "the web process exited ({status}); starting it again in {} s",
                delay.as_secs()
            ))?,
            Err(error) => log_warn!(
                "helper",
                "the web process could not start ({error}); trying again in {} s",
                delay.as_secs()
            ),
        }
        thread::sleep(delay);
        delay = (delay * 2).min(MAX_RESTART_DELAY);
    }
}

/// Starts the web process, writes the launch message to its standard input,
/// closes it, and waits for the process to end. While it runs, `web` has
/// its ID and the launch message, for the launch check.
fn run_web(
    program: &Path,
    socket: &Path,
    uid: Uid,
    gid: Gid,
    launch: &Launch,
    web: &WebSide,
) -> Result<std::process::ExitStatus, String> {
    let message = launch.encode()?;
    let mut child = Command::new(program)
        .arg("web")
        .arg(socket)
        .env_clear()
        .envs(crate::console::environment())
        .current_dir("/")
        .gid(gid.as_raw())
        .uid(uid.as_raw())
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    {
        let mut state = web.state();
        state.pid = match i32::try_from(child.id()) {
            Ok(raw) => Some(Pid::from_raw(raw)),
            Err(error) => {
                log_warn!(
                    "helper",
                    "the web process's ID {} cannot be signaled, so it serves its first launch message until it ends: {error}",
                    child.id()
                );
                None
            }
        };
        state.served = Some(launch.clone());
    }
    let written = match child.stdin.take() {
        Some(mut stdin) => stdin
            .write_all(&message)
            .map_err(|error| format!("the launch message could not be written: {error}")),
        None => Err("the web process has no standard input".to_owned()),
    };
    if let Err(error) = written {
        log_warn!("helper", "{error}");
    }
    let running = web.state().pid;
    if let Some(pid) = running {
        let waited = wait_unreaped(pid);
        web.state().pid = None;
        if let Err(error) = waited {
            log_warn!("helper", "{error}");
        }
    }
    child
        .wait()
        .map_err(|error| format!("the web process could not be waited for: {error}"))
}

/// The launch message for the web process, built afresh at each of its
/// starts and each launch check, so a renewed certificate is served within a
/// check. On a plain host the panel serves the certificate ocserv.conf gives
/// ocserv unless PANEL_CERT names its own, takes client certificates from
/// ocserv's CA, and opens the metrics port the Settings page stored.
fn launch_message(
    settings: &Settings,
    ocserv_version: String,
    views: Option<&ViewsLaunch>,
) -> Result<Launch, String> {
    let config_dir = settings
        .data_dir
        .parent()
        .ok_or("the panel's data directory has no parent")?;
    let ca_path = config_dir.join("certs").join("ca.pem");
    let host = match settings.plain_host {
        true => Some(crate::serverconf::ServerConfig::read(
            &settings.ocserv_config,
        )?),
        false => None,
    };
    let (chain_pem, key_path) = match (&settings.own_certificate, &host) {
        (Some((cert, key)), _) => (read_text(cert)?, key.clone()),
        (None, Some(config)) => {
            let (cert, key) = crate::host_config::server_certificate(config)?;
            (read_text(&cert)?, key)
        }
        (None, None) => {
            let tls = settings.data_dir.join("tls");
            let leaf = read_text(&tls.join("cert.pem"))?;
            (
                format!("{leaf}\n{}", read_text(&ca_path)?),
                tls.join("key.pem"),
            )
        }
    };
    let client_ca_pem = match (settings.require_client_cert, &host) {
        (false, _) => None,
        (true, Some(config)) => Some(read_text(&crate::host_config::client_ca(config)?)?),
        (true, None) => {
            let mut trusted = read_text(&ca_path)?;
            if let Some(next) =
                crate::serverkey::read_optional(&ca_path.with_file_name("ca-next.pem"))?
            {
                trusted.push('\n');
                trusted.push_str(&next);
            }
            Some(trusted)
        }
    };
    let cloudflare = crate::cloudflare_ranges::in_force(settings)?;
    let behind_proxy = crate::cloudflare_ranges::ports(settings);
    let admitted = |mut networks: Vec<crate::net::Network>, port: u16| -> Vec<String> {
        if behind_proxy.contains(&port) {
            networks.extend(cloudflare.iter().copied());
        }
        networks.iter().map(ToString::to_string).collect()
    };
    let allowed = admitted(exposure::on_this_host(settings)?, settings.port);
    let portal = match &settings.portal {
        None => None,
        Some(portal) => {
            let (portal_chain, portal_key) = match &portal.own_certificate {
                Some((cert, key)) => (read_text(cert)?, read_text(key)?),
                None => (chain_pem.clone(), read_text(&key_path)?),
            };
            Some(PortalLaunch {
                port: portal.port,
                apps_port: portal.apps_port,
                host: settings.vpn_address.host.authority(),
                allowed: admitted(exposure::portal_on_this_host(settings)?, portal.port),
                tunnels: Vec::new(),
                chain_pem: portal_chain,
                key_pem: portal_key,
                apps_certificates: Vec::new(),
                passkeys: settings
                    .portal_site()
                    .is_some_and(|site| passkey::host_name(&site).is_ok()),
                access: settings
                    .access
                    .as_ref()
                    .is_some_and(|access| access.portal_aud.is_some()),
                public_url: portal.public_url.clone(),
                apps_public_url: portal.apps_public_url.clone(),
            })
        }
    };
    let metrics = match settings.plain_host {
        true => crate::config::metrics_settings(
            &crate::host_config::with_extra(server_settings::read_stored(
                &settings.data_dir.join("settings.env"),
            )?),
            settings.port,
            settings
                .portal
                .as_ref()
                .map(crate::config::PortalSettings::ports),
            settings.failover.as_ref(),
        )
        .map_err(|error| error.to_string())?,
        false => settings.metrics.clone(),
    };
    Ok(Launch {
        port: settings.port,
        host: settings.host.authority(),
        public_url: settings.public_url.clone(),
        allowed,
        chain_pem,
        key_pem: read_text(&key_path)?,
        client_ca_pem,
        fips_mode: crate::tls::fips_approved(),
        ocserv_version,
        image_version: crate::peer::image_version().to_owned(),
        config_dir: config_dir.display().to_string(),
        instance: read_text(Path::new(HOST_NAME_FILE))?.trim().to_owned(),
        min_password_length: settings.min_password_length,
        access: settings
            .access
            .as_ref()
            .is_some_and(|access| access.panel_aud.is_some()),
        portal,
        metrics: metrics.map(|metrics| MetricsLaunch {
            port: metrics.port,
            allowed: metrics.networks.iter().map(ToString::to_string).collect(),
        }),
        views: views.cloned(),
    })
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

/// The kernel's table of this server's IPv6 addresses, which is empty where
/// the kernel has no IPv6.
fn ipv6_addresses() -> Result<String, String> {
    let path = "/proc/net/if_inet6";
    match fs::read_to_string(path) {
        Ok(table) => Ok(table),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(format!("{path}: {error}")),
    }
}

/// Runs a scan with the scanner, reverse lookups going to the first
/// nameserver of /etc/resolv.conf, writing each step into `progress` and each
/// problem to the container log, and setting how the scan ended.
#[cfg(target_os = "linux")]
fn run_scan(
    mut plan: crate::scan::Plan,
    stop: Arc<std::sync::atomic::AtomicBool>,
    progress: Arc<Exclusive<crate::scan::Progress>>,
) {
    use crate::scan::{State, Step};
    let network = plan.network;
    let record = |step: Step| {
        if let Step::Problem(problem) = &step {
            log_warn!("helper", "scan of {network}: {problem}");
        }
        match progress.claim() {
            Ok(mut progress) => progress.step(step),
            Err(broken) => log_warn!(
                "helper",
                "scan of {network}: its progress is unusable after a failure: {broken}"
            ),
        }
    };
    match fs::read_to_string("/etc/resolv.conf")
        .map_err(|error| format!("/etc/resolv.conf could not be read: {error}"))
        .and_then(|text| crate::scan::first_nameserver(&text))
    {
        Ok(resolver) => plan.resolver = resolver,
        Err(error) => record(Step::Problem(format!(
            "reverse lookups are left out: {error}"
        ))),
    }
    let state = match crate::scanner::run(&plan, &stop, record) {
        Ok(()) if stop.load(std::sync::atomic::Ordering::Relaxed) => State::Stopped,
        Ok(()) => State::Finished,
        Err(error) => {
            log_warn!("helper", "scan of {network} ended early: {error}");
            State::Failed(error)
        }
    };
    match progress.claim() {
        Ok(mut progress) => progress.state = state,
        Err(broken) => log_warn!(
            "helper",
            "scan of {network}: its progress is unusable after a failure: {broken}"
        ),
    }
}

/// Scans run only on Linux, whose sockets the scanner uses.
#[cfg(not(target_os = "linux"))]
fn run_scan(
    _plan: crate::scan::Plan,
    _stop: Arc<std::sync::atomic::AtomicBool>,
    progress: Arc<Exclusive<crate::scan::Progress>>,
) {
    match progress.claim() {
        Ok(mut progress) => {
            progress.state = crate::scan::State::Failed("scans run only on Linux".to_owned());
        }
        Err(broken) => {
            log_warn!(
                "helper",
                "the scan's progress is unusable after a failure: {broken}"
            );
        }
    }
}

/// What the helper keeps as it stops, `how` saying on or for what: the
/// country rules' drops since their last reading, folded into the day's
/// before the firewall goes, the usage counted since it was last written, the
/// latest addresses of the domain names in the firewall's rules, and the
/// history, saved to `saved`. Each that fails is reported; the status is 1
/// when any did.
fn keep_at_stop(service: &mut Service, saved: &Path, how: &str) -> i32 {
    let mut failed = false;
    match clock::now() {
        Ok(now) => {
            if let Err(error) = service.fold_drops(now, countries::reset_drop_counter()) {
                log_warn!(
                    "helper",
                    "stopping {how} without keeping the country rules' latest drops: {error}"
                );
                failed = true;
            }
            if let Err(error) = service.save_usage_at_stop(now) {
                log_warn!(
                    "helper",
                    "stopping {how} without writing the latest usage: {error}"
                );
                failed = true;
            }
            if let Err(error) = service.count_refusals(true, now) {
                log_warn!(
                    "helper",
                    "stopping {how} without the number of the last refused sign-ins in the audit log: {error}"
                );
                failed = true;
            }
            if let Err(error) = service.save_attacks(now) {
                log_warn!(
                    "helper",
                    "stopping {how} without writing what the attack protection recorded last: {error}"
                );
                failed = true;
            }
        }
        Err(error) => {
            log_warn!(
                "helper",
                "stopping {how} without keeping the latest drops and usage, since the clock could not be read: {error}"
            );
            failed = true;
        }
    }
    if let Err(error) = service.save_openings() {
        log_warn!(
            "helper",
            "stopping {how} without saving the latest app openings: {error}"
        );
        failed = true;
    }
    if let Err(error) = service.save_domain_addresses() {
        log_warn!(
            "helper",
            "stopping {how} without saving the latest addresses of the domain names in the firewall's rules: {error}"
        );
        failed = true;
    }
    match service.save_history(saved) {
        Ok(()) => {
            if let Err(error) = say(&format!(
                "helper stopping {how}; the dashboard and Live events are saved for the next start"
            )) {
                log_warn!("helper", "{error}");
            }
        }
        Err(error) => {
            log_warn!(
                "helper",
                "stopping {how} without saving the dashboard and Live events: {error}"
            );
            failed = true;
        }
    }
    match failed {
        true => 1,
        false => 0,
    }
}

/// Waits for one of the signals that stop the helper, then finishes its work
/// and ends it, which sends the web process TERM. The helper ends with
/// failure when any of it could not be kept.
fn stop_on_signal(
    stops: Stops,
    service: &Exclusive<Service>,
    saved: &Path,
    walls: &lockdown::Loader,
) {
    let signal = stops.wait();
    std::process::exit(finish(service, saved, walls, &format!("on {signal}")));
}

/// Watches on a plain host over the firewall rules that ocpanel loaded at its
/// start. When another program has taken them out, it loads them again and
/// has the service manager start the helper again, since the parts of the
/// helper with rules of their own load these as they start.
#[cfg(target_os = "linux")]
fn keep_host_firewall(
    backend: firewall::Backend,
    service: &Exclusive<Service>,
    saved: &Path,
    walls: &lockdown::Loader,
) {
    let mut problems = console::Seldom::default();
    crate::host_firewall::mend(
        &mut || crate::host_firewall::parts(backend),
        &mut crate::load_host_firewall,
        &mut || thread::sleep(RULES_EVERY),
        &mut |error| {
            if let Some(line) = problems.line(error, Instant::now()) {
                log_warn!("helper", "ocpanel's firewall rules: {line}");
            }
        },
    );
    log_warn!(
        "helper",
        "another program removed ocpanel's firewall rules; they are loaded again, and ocpanel restarts"
    );
    finish(service, saved, walls, "to start again");
    std::process::exit(START_AGAIN);
}

/// Finishes the helper's work before it ends, `how` saying on or for what:
/// takes a lockdown's rules out, keeps what keep_at_stop keeps and ends the
/// daemon of the IPsec tunnels. The status is 1 when any of it could not be
/// kept.
fn finish(service: &Exclusive<Service>, saved: &Path, walls: &lockdown::Loader, how: &str) -> i32 {
    if let Err(error) = walls.stop() {
        log_warn!(
            "helper",
            "stopping {how} without opening the firewall again after the lockdown: {error}"
        );
    }
    let status = match service.claim() {
        Ok(mut service) => keep_at_stop(&mut service, saved, how),
        Err(broken) => {
            log_warn!(
                "helper",
                "stopping {how} without saving the dashboard and Live events, since the helper's state is unusable after a failure: {broken}"
            );
            1
        }
    };
    tunnel_daemon::stop();
    status
}

/// Writes an INFO line from the panel to standard output, the container log.
fn say(line: &str) -> Result<(), String> {
    console::info("panel", line)
}
