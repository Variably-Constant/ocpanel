//! `ocpanel dev-server <port>`, in debug builds only: the real pages over
//! plain HTTP on localhost, served by the real service in memory, with its
//! data in a temporary directory of its own and the first admin's one-time
//! password printed at start. Ctrl+C, or a POST to /dev/stop, stops it and
//! removes the directory. Release builds have no such command.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Extension, Router};
use data_encoding::HEXLOWER;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rcgen::{BasicConstraints, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use crate::alerts::{self, Alerts, Counter, Delivery, Target, Topic, Tried};
use crate::app::{self, App};
use crate::assets::Assets;
use crate::audit::Audit;
use crate::blocklist::{AutoBlock, Blocklist};
use crate::check_slots::CheckSlots;
use crate::client::{Helper, PendingReply};
use crate::config::{Host, VpnAddress};
use crate::dnswire::Reply;
use crate::domain_watch::{Heard, Message};
use crate::domains::{Domain, Filled};
use crate::events::{Acted, Event, EventLog, What};
use crate::exclusive::Exclusive;
use crate::history::{History, Sample};
use crate::net::Network;
use crate::occtl::Fake;
use crate::password::Hasher;
use crate::protocol::{AccessPlace, Slot};
use crate::quota::{Allowance, Bytes, Keeper, Limit, Per, Place, Quotas, Usage, When, server_zone};
use crate::server::{self, Peer};
use crate::servers::Servers;
use crate::service::{self, Bootstrap, CertificateFile, Maker, Policy, Service, Vpn};
use crate::sessions::Sessions;
use crate::sites::{End, Sites};
use crate::store::Store;
use crate::vpnusers::{FakeUsers, VpnUser};
use crate::{
    alert_send, clientcerts, clock, config, countries, devicecheck, files, firewall, geoip, kit,
    location, passkey, pki, server_settings,
};

mod sample_attacks;
mod sample_servers;
mod sample_tunnels;

use sample_attacks::sample_guard;
use sample_servers::sample_servers;
use sample_tunnels::sample_tunnels;

/// The entrypoint's record of the server settings at start, at the image's
/// defaults but for one setting the environment gives and one an extra
/// configuration file overrides.
const SAMPLE_SETTINGS_STATE: &str = "DNS_SERVERS\treload\tdefault\t9.9.9.9,1.1.1.1
SPLIT_DNS_DOMAINS\treload\tdefault\t
DEFAULT_DOMAIN\treload\tdefault\t
TUNNEL_ALL_DNS\treload\tdefault\ttrue
PROXY_PAC_URL\treload\tdefault\t
BANNER\treload\tdefault\t
PRE_LOGIN_BANNER\treload\tdefault\t
MAX_CLIENTS\treload\tenvironment\t64
MAX_SAME_CLIENTS\treload\tdefault\t4
IDLE_TIMEOUT\treload\t/config/ocserv-extra.conf\t
MOBILE_IDLE_TIMEOUT\treload\tdefault\t
SESSION_TIMEOUT\treload\tdefault\t
AUTH_TIMEOUT\treload\tdefault\t240
COOKIE_TIMEOUT\treload\tdefault\t300
SAVE_SESSIONS\treload\tdefault\ttrue
PACKET_BURSTS\treload\tdefault\ttrue
DYNAMIC_DNS\treload\tdefault\tfalse
KEEPALIVE\treload\tdefault\t32400
DPD\treload\tdefault\t90
MOBILE_DPD\treload\tdefault\t1800
SWITCH_TO_TCP_TIMEOUT\treload\tdefault\t25
MTU\treload\tdefault\t
RX_DATA_PER_SEC\treload\tdefault\t
TX_DATA_PER_SEC\treload\tdefault\t
MAX_BAN_SCORE\treload\tdefault\t80
BAN_TIME\treload\tdefault\t300
BAN_RESET_TIME\treload\tdefault\t1200
BAN_POINTS_WRONG_PASSWORD\treload\tdefault\t10
RATE_LIMIT_MS\treload\tdefault\t100
PROXY_PROTOCOL\treload\tdefault\tfalse
SERVER_DRAIN_MS\treload\tdefault\t
BACKUP_SERVERS\treload\tdefault\t
AUTH_MODE\tstart\tdefault\tpassword
SIGN_IN_GROUPS\treload\tdefault\t
GROUP_BY_URL\treload\tdefault\tfalse
DTLS\tstart\tdefault\ttrue
TUNNEL_MODE\tstart\tdefault\tall
TUNNEL_ROUTES\tstart\tdefault\t
NO_ROUTES\tstart\tdefault\t
RESTRICT_TO_ROUTES\tstart\tdefault\tauto
NAT\tstart\tdefault\ttrue
CISCO_COMPAT\tstart\tdefault\ttrue
FIPS_MODE\tstart\tdefault\tfalse
LOG_LEVEL\tstart\tdefault\t2
DOMAIN_LOOKUP_MINUTES\treload\tdefault\t1
DOMAIN_MAX_ADDRESSES\treload\tdefault\t250000
RADIUS_SERVER\tstart\tdefault\t
RADIUS_SECRET\tstart\tdefault\t
RADIUS_SIGN_IN\tstart\tdefault\ttrue
RADIUS_ACCOUNTING\tstart\tdefault\ttrue
RADIUS_NAS_IDENTIFIER\tstart\tdefault\t
RADIUS_TIMEOUT\tstart\tdefault\t10
RADIUS_RETRIES\tstart\tdefault\t3
OIDC_ISSUER\tstart\tdefault\t
OIDC_CLIENT_ID\tstart\tdefault\t
OIDC_CLIENT_SECRET\tstart\tdefault\t
OIDC_REDIRECT_URI\tstart\tdefault\t
OIDC_USER_CLAIM\tstart\tdefault\t
OIDC_GROUPS_CLAIM\tstart\tdefault\t
OIDC_CA_FILE\tstart\tdefault\t
OIDC_UNREACHABLE\tstart\tdefault\tpasswords
DDNS_PROVIDER\treload\tdefault\t
DDNS_NAME\treload\tdefault\t
DDNS_TOKEN\treload\tdefault\t
DDNS_ZONE_ID\treload\tdefault\t
DEVICE_CHECK_CLOUD\treload\tdefault\tworldwide
DEVICE_CHECK_TENANT\treload\tdefault\t
DEVICE_CHECK_CLIENT_ID\treload\tdefault\t
DEVICE_CHECK_CLIENT_SECRET\treload\tdefault\t
DEVICE_CHECK_MINUTES\treload\tdefault\t5
METRICS_PORT\tstart\tdefault\t
METRICS_NETWORKS\tstart\tdefault\t
METRICS_PER_USER\treload\tdefault\tfalse
IDS_ENABLED\tstart\tpanel\ttrue
IDS_ALERT_PRIORITY\treload\tdefault\t1
IDS_SKIP_FAMILIES\treload\tdefault\t
IDS_GROUP_MINUTES\treload\tdefault\t10
IDS_ACTIONS\treload\tpanel\tET EXPLOIT_KIT=block,ET MALWARE=disconnect
IDS_UNCHECKED\treload\tdefault\tpass
IDS_UNCHECKED_SERVER\treload\tdefault\tpass
ATTACK_ACTION\treload\tdefault\tlockdown
ATTACK_FAILED_SIGN_INS\treload\tdefault\t50
ATTACK_LOCKDOWN_MINUTES\treload\tdefault\t15
ATTACK_RECORDING_DAYS\treload\tdefault\t7
ATTACK_KNOWN_NETWORKS\treload\tdefault\tproviders
ATTACK_KNOWN_DAYS\treload\tdefault\t180
ATTACK_ACCOUNT_FAILED_SIGN_INS\treload\tdefault\t10
ATTACK_GUESSED_PASSWORD\treload\tdefault\tlock
ATTACK_LOCKS_DOUBLE\treload\tdefault\ttrue
ATTACK_LONGEST_LOCK_HOURS\treload\tdefault\t24
ATTACK_LONGEST_BLOCK_DAYS\treload\tdefault\t30
ATTACK_SIGNALS\treload\tdefault\ttrue
BACKUP_MAX_MB\treload\tdefault\t256
BACKUP_UNPACKED_MAX_MB\treload\tdefault\t1024
BACKUP_PASSPHRASE_MIN_LENGTH\treload\tdefault\t16
BACKUP_WORK_FACTOR\treload\tdefault\t18
QUOTA_PERIODS\treload\tdefault\tcalendar
QUOTA_COUNTS\treload\tdefault\tboth
QUOTA_WARN_PERCENT\treload\tdefault\t80
ONBOARDING_LINK_HOURS\treload\tdefault\t72
ONBOARDING_EMAIL_KIT\treload\tdefault\tfalse
GOOGLE_PULL_MINUTES\treload\tdefault\t15
PORTAL_CONNECTIONS_KEEP_ALIVE\treload\tdefault\tfalse
OIDC_KEY_ROTATION_DAYS\treload\tdefault\t90
PORTAL_APPS_VIEW\treload\tdefault\ticons
PORTAL_APPS_ICONS\treload\tdefault\ttrue
PORTAL_APPS_LIST\treload\tdefault\ttrue
PORTAL_APPS_DETAILS\treload\tdefault\ttrue
PORTAL_APPS_PANELS\treload\tdefault\ttrue
PORTAL_APPS_DOMAIN\treload\tdefault\t
PORTAL_UPLOAD_MAX_MB\treload\tdefault\t1024
";

/// A configuration like the one the entrypoint builds from the defaults;
/// the server adds the settings directories in its own temporary directory.
const SAMPLE_OCSERV_CONFIG: &str =
    "auth = \"plain[passwd=/config/ocpasswd,otp=/config/users.oath]\"
cisco-client-compat = true
tcp-port = 4443
udp-port = 4443
ipv4-network = 192.168.255.0/24
dns = 9.9.9.9
dns = 1.1.1.1
route = default
max-ban-score = 80
ban-time = 300
ban-reset-time = 1200
ban-points-wrong-password = 10
";

/// A day of made-up samples every 10 seconds up to `now`, so the dashboard's
/// charts have something to draw: busier from the ninth hour to the
/// eighteenth, and `connected` sessions in the last hour, the count the
/// sample VPN server gives.
fn sample_history(now: u64, connected: u64) -> Result<History, String> {
    let mut history = History::new(24, 10)?;
    let start = now - 24 * 3600;
    let samples = (0..8640u64)
        .map(|step| {
            let hour = step / 360;
            let busy = if (8..18).contains(&hour) { 3 } else { 1 };
            let wobble = (step / 30 * 7919) % 13;
            Sample {
                time: start + step * 10,
                sessions: if hour == 23 {
                    connected
                } else {
                    busy * 2 + wobble % 3
                },
                to_clients: Some(busy * 900_000 + wobble * 85_000),
                from_clients: Some(busy * 120_000 + wobble * 9_000),
            }
        })
        .collect();
    history.backfill(samples);
    Ok(history)
}

/// A restart of ocserv on a plain host that succeeds without restarting
/// anything, for `OCPANEL_DEV_HOST`.
struct Restarted;

impl crate::host_config::Restart for Restarted {
    fn restart(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn fips_mode(&mut self, _on: bool) -> Result<(), String> {
        Ok(())
    }
}

/// Where alex's session comes from: a cloud desktop, which the Sessions page
/// and the live events place in a country.
const ALEX_FROM: &str = "16.170.10.4";

/// The signature sample_intrusions mutes, whose sample alert Live events
/// hides until an admin shows it.
const SAMPLE_MUTED: u64 = 2027757;

/// The device alex's sample session runs on.
fn alex_laptop() -> location::Device {
    location::Device {
        name: Some("alex-laptop".to_owned()),
        kind: None,
        platform: Some("linux-64".to_owned()),
        agent: Some("Open AnyConnect VPN Agent v9.12".to_owned()),
    }
}

/// A device the stand-in for Microsoft lists.
struct SampleDevice {
    /// Its ID in Entra ID.
    id: &'static str,
    name: &'static str,
    system: &'static str,
    version: &'static str,
    compliant: bool,
}

/// The device each of alex's and sam's sample sessions runs on, then two that
/// are not connected.
const SAMPLE_DEVICES: [SampleDevice; 4] = [
    SampleDevice {
        id: "5b1c6a0e-2f4d-4c7a-9b38-61d0e7f2a9c4",
        name: "alex-laptop",
        system: "Linux",
        version: "24.04",
        compliant: true,
    },
    SampleDevice {
        id: "c2e8f7b1-90ad-4e15-8d6c-3a7b5f1e2d08",
        name: "sam-desktop",
        system: "Windows",
        version: "10.0.26200.7171",
        compliant: true,
    },
    SampleDevice {
        id: "0d9f3b6e-7c52-4a81-b1e4-f82c6d5a3e97",
        name: "riley-laptop",
        system: "Windows",
        version: "10.0.26100.7171",
        compliant: false,
    },
    SampleDevice {
        id: "e47a1c95-3b08-4d6f-a2c7-95b0f6d8e213",
        name: "kai-phone",
        system: "iOS",
        version: "26.1",
        compliant: false,
    },
];

/// The client secret the stand-in for Microsoft refuses, as Microsoft refuses
/// one that is not the app registration's.
const REFUSED_CLIENT_SECRET: &str = "wrong";

/// The tenant whose directory at the stand-in lists SAMPLE_DEVICES. Any other
/// tenant's lists no device.
const SAMPLE_TENANT: &str = "example.com";

/// What the stand-in for Microsoft replies to `request`: a token for the
/// tenant's directory to any client secret but REFUSED_CLIENT_SECRET, and how
/// each device of the token's directory stands.
fn reply_as_microsoft(request: &str) -> devicecheck::loopback::Reply {
    let body = match request.split_once("\r\n\r\n") {
        Some((_head, body)) => body,
        None => "",
    };
    if !request.starts_with("POST /v1.0/$batch ") {
        return match body.contains(&format!("client_secret={REFUSED_CLIENT_SECRET}&")) {
            true => (
                "401 Unauthorized",
                json!({
                    "error": "invalid_client",
                    "error_description": "AADSTS7000215: Invalid client secret provided. Ensure \
                                          the secret being sent in the request is the client \
                                          secret value, not the client secret ID.",
                })
                .to_string(),
            ),
            false => {
                let token = match request.starts_with(&format!("POST /{SAMPLE_TENANT}/")) {
                    true => "sample",
                    false => "other",
                };
                let reply =
                    json!({ "token_type": "Bearer", "expires_in": 3599, "access_token": token });
                ("200 OK", reply.to_string())
            }
        };
    }
    let listed: &[SampleDevice] = match request.contains("Bearer sample\r\n") {
        true => &SAMPLE_DEVICES,
        false => &[],
    };
    let batch = match serde_json::from_str::<Value>(body) {
        Ok(batch) => batch,
        Err(error) => {
            let message = error.to_string();
            return (
                "400 Bad Request",
                json!({ "error": { "message": message } }).to_string(),
            );
        }
    };
    let responses: Vec<Value> = match batch["requests"].as_array() {
        Some(requests) => requests
            .iter()
            .map(|request| {
                let url = request["url"].to_string();
                let (status, body) = match listed.iter().find(|one| url.contains(one.id)) {
                    Some(device) => (
                        200,
                        json!({
                            "deviceId": device.id, "displayName": device.name,
                            "operatingSystem": device.system,
                            "operatingSystemVersion": device.version,
                            "isCompliant": device.compliant, "accountEnabled": true,
                        }),
                    ),
                    None if url.contains("$top=1") => (200, json!({ "value": [] })),
                    None => (
                        404,
                        json!({ "error": { "message": "The device does not exist." } }),
                    ),
                };
                json!({ "id": request["id"], "status": status, "body": body })
            })
            .collect(),
        None => Vec::new(),
    };
    ("200 OK", json!({ "responses": responses }).to_string())
}

/// Where the stand-in for Microsoft is, one for every instance of this
/// process.
fn sample_microsoft() -> Result<devicecheck::Endpoints, String> {
    static STARTED: OnceLock<Result<devicecheck::Endpoints, String>> = OnceLock::new();
    STARTED
        .get_or_init(|| devicecheck::loopback::start(|request| Some(reply_as_microsoft(request))))
        .clone()
}

/// Sets the device check up in `dir`: the devices' CA, the groups whose
/// members need a compliant device, the devices alex and sam presented for
/// their sessions among `sessions`, and the last results of the others: one
/// that is not compliant, and one whose compliance ended.
fn sample_devices(dir: &Path, now: u64, sessions: &[crate::occtl::Session]) -> Result<(), String> {
    use devicecheck::{DeviceId, Devices, Entry, Found, Kept, Needs, Presented, Results, Standing};

    let (ca, _key) = sample_ca(
        "Example Device CA",
        config::KeyType::P384,
        now - 400 * 86_400,
    )?;
    files::write_readable(&dir.join(devicecheck::CA_FILE), ca.as_bytes())?;
    let needs = Needs {
        groups: ["contractors", "staff"].map(str::to_owned).into(),
    };
    needs.write(&dir.join(devicecheck::NEEDS_FILE))?;
    let [alex, sam, riley, kai] = &SAMPLE_DEVICES;
    let mut presented = Devices::default();
    for (user, device) in [("alex", alex), ("sam", sam)] {
        for session in sessions.iter().filter(|session| session.user == user) {
            let entry = Entry {
                user: user.to_owned(),
                at: session.connected_at + 2,
                presented: Presented::Device(DeviceId::try_from(device.id.to_owned())?),
            };
            presented.note(session.id, entry);
        }
    }
    presented.write(&dir.join(devicecheck::SESSIONS_FILE))?;
    let ended = Standing::Compliant {
        until: Some(now - 1800),
    };
    let mut results = Results::new();
    for (user, device, ago, standing) in [
        ("riley", riley, 1100, Standing::NotCompliant),
        ("kai", kai, 5400, ended),
    ] {
        let kept = Kept {
            found: Found {
                at: now - ago,
                standing,
                name: device.name.to_owned(),
                system: format!("{} {}", device.system, device.version),
            },
            user: Some(user.to_owned()),
        };
        results.insert(DeviceId::try_from(device.id.to_owned())?, kept);
    }
    files::write_private_json(&dir.join(devicecheck::RESULTS_FILE), &results)
}

/// The history file at `path`, with alex's devices: the laptop of the
/// sample session, and a phone last seen two days ago.
fn sample_learning(path: &std::path::Path, now: u64) -> Result<location::Learning, String> {
    let mut learning = location::Learning::open(path)?;
    let phone = location::Device {
        name: Some("alex-phone".to_owned()),
        kind: Some("iPhone14,2".to_owned()),
        platform: Some("apple-ios".to_owned()),
        agent: Some("AnyConnect iPhone 4.10.08029".to_owned()),
    };
    let history = learning.history_mut(location::Kind::Vpn, "alex");
    for (device, first_seen, last_seen) in [
        (alex_laptop(), now - 40 * 86_400, now - 1740),
        (phone, now - 12 * 86_400, now - 2 * 86_400),
    ] {
        if let Some(fingerprint) = device.fingerprint() {
            history.fingerprints.insert(
                fingerprint,
                location::KnownDevice {
                    device,
                    first_seen,
                    last_seen,
                },
            );
        }
    }
    Ok(learning)
}

/// What Suricata blocks, as SAMPLE_SETTINGS_STATE has it.
const SAMPLE_ACTIONS: &str = "ET EXPLOIT_KIT=block,ET MALWARE=disconnect";

/// How `OCPANEL_DEV_FIPS` has the sample server stand to FIPS mode: with
/// ML-DSA keys when it is unset, which FIPS mode refuses, with P-384 keys and
/// a GnuTLS that has FIPS mode with `ready`, and with P-384 keys and a GnuTLS
/// without it with `missing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SampleFips {
    OtherKeys,
    Ready,
    Missing,
}

impl SampleFips {
    fn chosen() -> Result<SampleFips, String> {
        match std::env::var("OCPANEL_DEV_FIPS") {
            Ok(chosen) if chosen == "ready" => Ok(SampleFips::Ready),
            Ok(chosen) if chosen == "missing" => Ok(SampleFips::Missing),
            Ok(other) => Err(format!(
                "OCPANEL_DEV_FIPS is '{other}', and takes only 'ready' or 'missing'"
            )),
            Err(std::env::VarError::NotPresent) => Ok(SampleFips::OtherKeys),
            Err(error) => Err(format!("OCPANEL_DEV_FIPS: {error}")),
        }
    }

    fn key_type(self) -> config::KeyType {
        match self {
            SampleFips::OtherKeys => config::KeyType::MlDsa65,
            SampleFips::Ready | SampleFips::Missing => config::KeyType::P384,
        }
    }
}

/// The builder of the sample plain host's configuration.
struct SampleHost {
    host: crate::host_config::Host,
    fips: SampleFips,
}

impl server_settings::Renderer for SampleHost {
    fn render(&mut self, config: &Path, state: &Path) -> Result<(), String> {
        self.host.render(config, state)
    }

    fn in_place(&self) -> bool {
        self.host.in_place()
    }

    fn restarted(&mut self) -> Result<(), String> {
        self.host.restarted()
    }

    fn place_options(&mut self) -> bool {
        self.host.place_options()
    }

    fn has_option(&self, option: &str) -> Result<bool, String> {
        self.host.has_option(option)
    }

    fn fips_refusal(&self) -> Result<Option<String>, String> {
        match self.fips {
            SampleFips::OtherKeys | SampleFips::Ready => Ok(None),
            SampleFips::Missing => Ok(Some("this server's GnuTLS has no FIPS mode".to_owned())),
        }
    }
}

/// How `OCPANEL_DEV_SURICATA` has Suricata be: running when it is unset, not
/// installed on the plain host with `missing`, or unable to start on it with
/// `fails`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SampleSuricata {
    Runs,
    Missing,
    Fails,
}

impl SampleSuricata {
    fn chosen() -> Result<SampleSuricata, String> {
        match std::env::var("OCPANEL_DEV_SURICATA") {
            Ok(chosen) if chosen == "missing" => Ok(SampleSuricata::Missing),
            Ok(chosen) if chosen == "fails" => Ok(SampleSuricata::Fails),
            Ok(other) => Err(format!(
                "OCPANEL_DEV_SURICATA is '{other}', and takes only 'missing' or 'fails'"
            )),
            Err(std::env::VarError::NotPresent) => Ok(SampleSuricata::Runs),
            Err(error) => Err(format!("OCPANEL_DEV_SURICATA: {error}")),
        }
    }
}

/// The plain host's address translation. The firewall that
/// `OCPANEL_DEV_FIREWALL` names, ufw or firewalld, has stopped all VPN clients
/// for four minutes at `now`.
fn sample_nat(now: u64) -> Result<crate::host_nat::Nat, String> {
    use crate::host_nat::{Fake, Nat, OtherFirewall};
    let host = Fake::default();
    let mut nat = Nat::new(Box::new(host.clone()));
    let by = match std::env::var("OCPANEL_DEV_FIREWALL") {
        Ok(chosen) if chosen == "ufw" => OtherFirewall::Ufw,
        Ok(chosen) if chosen == "firewalld" => OtherFirewall::Firewalld {
            cards: Vec::new(),
            others: vec!["eth1".to_owned()],
        },
        Ok(other) => {
            return Err(format!(
                "OCPANEL_DEV_FIREWALL is '{other}', and takes only 'ufw' or 'firewalld'"
            ));
        }
        Err(std::env::VarError::NotPresent) => return Ok(nat),
        Err(error) => return Err(format!("OCPANEL_DEV_FIREWALL: {error}")),
    };
    host.with(|told| told.stops = Some(by))?;
    nat.settle(vec![
        Network::parse("192.168.255.0/24")?,
        Network::parse("fd3e:7a0c:5b19::/64")?,
    ])?;
    nat.look(now - 240)?;
    nat.look(now - 180)?;
    Ok(nat)
}

/// The service of a plain host's Suricata, which runs nothing.
struct SampleUnit {
    on: bool,
    suricata: SampleSuricata,
}

impl crate::ids::host::Unit for SampleUnit {
    fn start(&mut self) -> Result<(), String> {
        self.on = true;
        Ok(())
    }
    fn stop(&mut self) -> Result<(), String> {
        self.on = false;
        Ok(())
    }
    fn is_on(&mut self) -> Result<bool, String> {
        Ok(self.on)
    }
    fn runs(&mut self) -> Result<bool, String> {
        Ok(self.on)
    }
    fn start_command(&self) -> String {
        format!("sudo systemctl start {}", crate::ids::host::SERVICE)
    }
    fn can_block(&mut self) -> Result<bool, String> {
        Ok(true)
    }
    fn install(&self) -> Option<String> {
        (self.suricata == SampleSuricata::Missing).then(|| {
            "sudo apt install suricata && sudo systemctl disable --now suricata".to_owned()
        })
    }
}

/// Suricata's files under `dir` while it blocks what SAMPLE_ACTIONS names,
/// and the kernel's tables, in which it reads one queue unless it cannot
/// start.
fn sample_suricata(
    dir: &std::path::Path,
    suricata: SampleSuricata,
) -> Result<(crate::ids::Places, crate::ids::Tables), String> {
    let places = crate::ids::Places {
        kept: crate::ids::kept_dir(dir),
        runtime: dir.join("suricata"),
        can_block: true,
    };
    files::create_private_dir(&places.runtime)?;
    let blocking = crate::ids::Blocking::at_start(
        &|name| Ok((name == "IDS_ACTIONS").then(|| SAMPLE_ACTIONS.to_owned())),
        &dir.join(crate::ids::MUTES_FILE),
    )?;
    crate::ids::unpack_kept(&places, &blocking)?;
    let tables = crate::ids::Tables {
        queues: dir.join("packet-queues"),
        copies: dir.join("packet-copies"),
    };
    match suricata {
        SampleSuricata::Runs | SampleSuricata::Missing => files::write_private(
            &tables.queues,
            b"  800      1     0 2 65535     0     0        1  1\n",
        )?,
        SampleSuricata::Fails => files::write_private(
            &places.runtime.join(crate::ids::PROBLEM_FILE),
            b"/etc/ocserv/ocserv.conf gives VPN clients no network, so there is no traffic to \
              check",
        )?,
    }
    Ok((places, tables))
}

/// The IDS as a server running ET Open 11345 keeps it, with the active
/// rules of each family as that version counts them, checked an hour ago,
/// and SAMPLE_MUTED muted by admin; the directory of the rules' state.
fn sample_intrusions(dir: &std::path::Path, now: u64) -> Result<PathBuf, String> {
    let families: &[(&str, u64)] = &[
        ("ET MALWARE", 19_542),
        ("ET DYN_DNS", 6_108),
        ("ET WEB_SPECIFIC_APPS", 6_102),
        ("ET INFO", 4_545),
        ("ET PHISHING", 2_951),
        ("ET EXPLOIT_KIT", 2_718),
        ("ET EXPLOIT", 1_680),
        ("ET HUNTING", 1_422),
        ("ET MOBILE_MALWARE", 1_146),
        ("ET WEB_SERVER", 695),
        ("ET ADWARE_PUP", 682),
        ("ET ATTACK_RESPONSE", 679),
        ("ET WEB_CLIENT", 475),
        ("ET RETIRED", 408),
        ("GPL NETBIOS", 356),
        ("ET USER_AGENTS", 280),
        ("ET SCAN", 274),
        ("GPL SQL", 190),
        ("ET FILE_SHARING", 190),
        ("ET ACTIVEX", 185),
        ("ET TA_ABUSED_SERVICES", 120),
        ("ET JA3", 102),
        ("ET SCADA", 90),
        ("ET REMOTE_ACCESS", 86),
        ("GPL RPC", 82),
        ("ET P2P", 80),
        ("ET CURRENT_EVENTS", 60),
        ("ET DOS", 59),
        ("GPL FTP", 49),
        ("ET SHELLCODE", 43),
        ("GPL EXPLOIT", 38),
        ("ET CHAT", 37),
        ("ET NETBIOS", 36),
        ("GPL WEB_SERVER", 26),
        ("ET COINMINER", 25),
        ("ET GAMES", 23),
        ("GPL MISC", 21),
        ("ET DNS", 20),
        ("GPL IMAP", 17),
        ("GPL CHAT", 17),
        ("GPL SHELLCODE", 14),
        ("GPL ICMP", 14),
        ("GPL SCAN", 12),
        ("ET VOIP", 12),
        ("GPL ATTACK_RESPONSE", 11),
        ("ET SMTP", 10),
        ("GPL RETIRED", 9),
        ("GPL POP3", 9),
        ("ET FTP", 9),
        ("GPL SNMP", 8),
        ("ET WORM", 8),
        ("ET SNMP", 8),
        ("GPL SMTP", 7),
        ("ET TFTP", 7),
        ("GPL TFTP", 6),
        ("GPL DNS", 6),
        ("GPL P2P", 5),
        ("GPL INFO", 5),
        ("GPL VOIP", 4),
        ("GPL TELNET", 4),
        ("ET TELNET", 4),
        ("GPL WORM", 1),
        ("GPL WEB_SPECIFIC_APPS", 1),
        ("GPL REMOTE_ACCESS", 1),
        ("ET SQL", 1),
        ("ET RPC", 1),
        ("ET INAPPROPRIATE", 1),
    ];
    let kept = crate::ids::kept_dir(dir);
    files::create_private_dir(&kept)?;
    let state = crate::ids::RulesState {
        version: "11345".to_owned(),
        downloaded: now - 30_000,
        checked: now - 3_600,
        problem: None,
        families: families
            .iter()
            .map(|(family, rules)| ((*family).to_owned(), *rules))
            .collect(),
    };
    let json = serde_json::to_vec_pretty(&state).map_err(|error| error.to_string())?;
    files::write_private(&kept.join("rules.json"), &json)?;
    let mut mutes = crate::ids::Mutes::open(&dir.join(crate::ids::MUTES_FILE))?;
    mutes.mute(
        SAMPLE_MUTED,
        crate::ids::Muted {
            signature: "ET INFO Observed DNS Query to .cloud TLD".to_owned(),
            by: "admin".to_owned(),
            at: now - 86_400,
        },
    )?;
    Ok(kept)
}

/// Gives the sample firewall policy objects and services, logging on its
/// first rule from the Sites page, and a logged night-time deny for the lab
/// ahead of the rest, as rule 5, applied by admin.
/// The CrowdSec card's sample: settings saved with a machine login, a
/// startup pull of five bans, one a range containing another's address, and a
/// block it reported two minutes ago.
fn sample_crowdsec(dir: &std::path::Path, now: u64) -> Result<crate::crowdsec::Bouncer, String> {
    use crate::crowdsec::{Bouncer, Decision, Fields, Form, Job, Pulled, Report, Reported};
    let mut bouncer = Bouncer::new(
        Fields::default(),
        dir.join(crate::crowdsec::FILE),
        dir.to_owned(),
        Some(crate::firewall::Backend::Nftables),
        None,
    );
    bouncer.save(&Form {
        url: "http://crowdsec:8080".to_owned(),
        key: "dev-bouncer-key".to_owned(),
        machine_id: "vpn-gateway".to_owned(),
        password: "dev-machine-password".to_owned(),
        ..Form::default()
    })?;
    let Job::Pull {
        settings, firewall, ..
    } = bouncer.job()
    else {
        return Err("the sample CrowdSec bouncer is idle".to_owned());
    };
    let ban = |id: i64, scope: &str, value: &str, duration: &str, origin: &str, scenario: &str| {
        Decision {
            id,
            origin: origin.to_owned(),
            kind: "ban".to_owned(),
            scope: scope.to_owned(),
            value: value.to_owned(),
            duration: duration.to_owned(),
            scenario: scenario.to_owned(),
        }
    };
    let pulled = Pulled {
        new: Some(vec![
            ban(
                1,
                "Ip",
                "203.0.113.45",
                "3h12m4s",
                "crowdsec",
                "crowdsecurity/ssh-bf",
            ),
            ban(
                2,
                "Ip",
                "198.51.100.23",
                "22h40m0s",
                "CAPI",
                "crowdsecurity/http-probing",
            ),
            ban(
                3,
                "Range",
                "192.0.2.0/24",
                "167h0m0s",
                "lists",
                "firehol_level1",
            ),
            ban(
                4,
                "Ip",
                "192.0.2.77",
                "4h0m0s",
                "crowdsec",
                "crowdsecurity/ssh-slow-bf",
            ),
            ban(
                5,
                "Ip",
                "2001:db8:dead::1",
                "1h30m0s",
                "cscli",
                "manual ban",
            ),
        ]),
        deleted: Some(Vec::new()),
    };
    let load = bouncer.absorb(settings, true, firewall, pulled, now - 5);
    bouncer.loaded(now - 5, load.after, Ok(load.summary));
    bouncer.reported(
        now - 120,
        vec![(
            Report {
                network: "198.51.100.9/32".to_owned(),
                at: now - 120,
                seconds: 86_400,
                bans: 3,
                reason: "banned 3 times within 1 day".to_owned(),
            },
            Ok(Reported::Sent),
        )],
    );
    Ok(bouncer)
}

fn sample_firewall(file: &mut crate::policy::PolicyFile, now: u64) -> Result<(), String> {
    use crate::policy::{
        Action, Address, AddressGroup, Day, Device as PolicyDevice, Entry, Minute, NetworkObject,
        Ports, Rule, Schedule, Service, ServiceGroup, ServiceObject,
    };
    file.edit(|draft, applied| {
        draft.networks.push(NetworkObject {
            name: "Lab networks".to_owned(),
            networks: vec![
                Network::parse("10.20.0.0/16")?,
                Network::parse("10.30.0.0/16")?,
            ],
            domains: vec![
                Domain::parse("*.lab.example.com")?,
                Domain::parse("build.example.net")?,
            ],
            note: String::new(),
        });
        draft.devices.push(PolicyDevice {
            name: "Lab printer".to_owned(),
            address: "10.20.0.15"
                .parse()
                .map_err(|error| format!("the sample printer's address: {error}"))?,
            mac: None,
            note: "Second floor".to_owned(),
        });
        draft.address_groups.push(AddressGroup {
            name: "Lab and staff".to_owned(),
            members: vec![
                Address::Object("Lab networks".to_owned()),
                Address::Object("Lab printer".to_owned()),
                Address::Group("staff".to_owned()),
            ],
            note: String::new(),
        });
        draft.services.push(ServiceObject {
            name: "HTTPS".to_owned(),
            entries: vec![Entry::Tcp(Ports::parse("443")?)],
            note: String::new(),
        });
        draft.services.push(ServiceObject {
            name: "DNS".to_owned(),
            entries: vec![
                Entry::Tcp(Ports::parse("53")?),
                Entry::Udp(Ports::parse("53")?),
            ],
            note: String::new(),
        });
        draft.service_groups.push(ServiceGroup {
            name: "Web".to_owned(),
            members: vec!["HTTPS".to_owned()],
            note: String::new(),
        });
        if let Some(first) = draft.rules.first_mut() {
            first.log = true;
        }
        let id = draft.next_id(applied);
        draft.rules.insert(
            0,
            Rule {
                id,
                action: Action::Deny,
                from: Address::Object("Lab and staff".to_owned()),
                to: Address::Network(Network::parse("10.40.0.0/16")?),
                service: Service::Named("Web".to_owned()),
                enabled: true,
                log: true,
                schedule: Some(Schedule {
                    days: [
                        Day::Monday,
                        Day::Tuesday,
                        Day::Wednesday,
                        Day::Thursday,
                        Day::Friday,
                    ]
                    .into(),
                    start: Minute::parse("22:00")?,
                    end: Minute::parse("06:00")?,
                }),
                last_day: None,
                remark: "Night freeze".to_owned(),
                kept: None,
                by: "admin".to_owned(),
                created: now - 3600,
            },
        );
        let id = draft.next_id(applied);
        draft.rules.insert(
            1,
            Rule {
                id,
                action: Action::Allow,
                from: Address::Group("contractors".to_owned()),
                to: Address::Object("Lab networks".to_owned()),
                service: Service::Named("HTTPS".to_owned()),
                enabled: true,
                log: false,
                schedule: None,
                last_day: Some(clock::rfc3339(now + 30 * 86_400)[..10].to_owned()),
                remark: "Lab migration".to_owned(),
                kept: None,
                by: "admin".to_owned(),
                created: now - 3000,
            },
        );
        Ok(())
    })?;
    file.apply("admin", now - 1800)?;
    Ok(())
}

/// The host as the development server's watch of domain names has it: no
/// firewall changes, and a lookup gives each name a sample address.
struct SampleNames {
    /// Where the lookups' results go; none on the public demo, which looks
    /// nothing up.
    outbox: Option<Sender<Message>>,
}

/// A DNS server's sample reply that `name` has `addresses`.
fn sample_reply(name: &str, addresses: &[IpAddr]) -> Reply {
    Reply {
        id: 0,
        question: name.to_owned(),
        kind: crate::dnswire::A,
        cut: false,
        settled: true,
        aliases: Vec::new(),
        addresses: addresses.iter().map(|address| (*address, 300)).collect(),
        hosts: Vec::new(),
    }
}

/// What a lookup of `name` at `servers` gives: a public address made from
/// the name, and none for a name that begins with "missing".
fn sample_lookup<'a>(
    name: &str,
    servers: impl IntoIterator<Item = &'a IpAddr>,
) -> crate::dnslookup::Found {
    let digest = Sha256::digest(name.as_bytes());
    let address = IpAddr::from([203, 0, 113, digest[0].clamp(1, 254)]);
    let addresses: &[IpAddr] = match name.starts_with("missing") {
        true => &[],
        false => &[address],
    };
    crate::dnslookup::Found {
        name: name.to_owned(),
        replies: servers
            .into_iter()
            .map(|server| (*server, sample_reply(name, addresses)))
            .collect(),
        ..crate::dnslookup::Found::default()
    }
}

impl SampleNames {
    fn found(&self, message: Message) -> Result<(), String> {
        match &self.outbox {
            Some(outbox) => outbox
                .send(message)
                .map_err(|error| format!("the sample lookup is lost: {error}")),
            None => Ok(()),
        }
    }
}

impl crate::domain_watch::Host for SampleNames {
    fn add(&mut self, _sets: &Filled) -> Result<(), String> {
        Ok(())
    }

    fn refill(&mut self, _sets: &Filled) -> Result<(), String> {
        Ok(())
    }

    fn read_replies(&mut self, _servers: &BTreeSet<IpAddr>) -> Result<(), String> {
        Ok(())
    }

    fn let_through(&mut self, _packet: u32) -> Result<(), String> {
        Ok(())
    }

    fn check(&mut self, server: IpAddr, name: &str) -> Result<(), String> {
        self.found(Message::Checked {
            server,
            found: sample_lookup(name, [&server]),
        })
    }

    fn look_up(&mut self, names: Vec<String>, servers: BTreeSet<IpAddr>) -> Result<(), String> {
        self.found(Message::LookedUp {
            found: names
                .iter()
                .map(|name| sample_lookup(name, &servers))
                .collect(),
            problems: Vec::new(),
        })
    }
}

/// What the sample VPN's DNS servers replied to its clients: the lab's own
/// server the hosts there, and where lookups run, a public one a private
/// address its lookup does not give again.
fn sample_heard(looks_up: bool) -> Vec<Message> {
    let heard = |server: [u8; 4], name: &str, addresses: &[IpAddr]| Message::Heard {
        packet: 0,
        heard: Heard::Reply {
            server: server.into(),
            client: [192, 168, 255, 2].into(),
            reply: sample_reply(name, addresses),
        },
    };
    let mut replies = vec![
        heard(
            [10, 20, 0, 53],
            "git.lab.example.com",
            &[
                [10, 20, 4, 10].into(),
                [0xfd00, 0x20, 0, 0, 0, 0, 4, 0x10].into(),
            ],
        ),
        heard(
            [10, 20, 0, 53],
            "wiki.lab.example.com",
            &[[10, 20, 4, 11].into()],
        ),
    ];
    if looks_up {
        replies.push(heard(
            [9, 9, 9, 9],
            "printer.lab.example.com",
            &[[10, 20, 0, 15].into()],
        ));
    }
    replies
}

/// The neighbors a server on a small office's network has seen: its
/// router, the lab printer the sample draft names as a device, a desktop,
/// the container host's bridge and an IPv6 file server.
fn sample_neighbors() -> Result<Vec<crate::neighbors::Neighbor>, String> {
    let neighbor = |address: std::net::IpAddr, mac: &str| crate::neighbors::Neighbor {
        address,
        mac: mac.to_owned(),
    };
    Ok(vec![
        neighbor([10, 20, 0, 1].into(), "00:1a:2b:3c:4d:01"),
        neighbor([10, 20, 0, 15].into(), "3c:2a:f4:10:20:15"),
        neighbor([10, 20, 0, 31].into(), "a4:83:e7:5e:00:31"),
        neighbor([172, 17, 0, 1].into(), "02:42:5c:8a:2b:11"),
        neighbor(
            [0xfd00, 0x20, 0, 0, 0, 0, 0, 0x40].into(),
            "a4:83:e7:5e:00:40",
        ),
    ])
}

/// Both sample sessions pass their packets in bursts, as the sample settings
/// of the image have it, and neither does on the plain host, whose sample
/// ocserv.conf does not turn them on. The processor has instructions for AES.
fn sample_speed() -> Result<crate::speed::Found, String> {
    Ok(crate::speed::Found {
        sessions: 2,
        in_bursts: match plain_host() {
            true => 0,
            false => 2,
        },
        aes: Some(true),
    })
}

/// A small server's recent events: scanners' refused sign-ins from five
/// countries over the hours before; then two connects, a disconnect, three
/// refused sign-ins for different reasons, the ban that the guessing at one
/// address earned, two firewall matches of which one counts many, three
/// intrusion alerts of which sample_intrusions mutes one and SAMPLE_ACTIONS
/// had one's user disconnected, and a sign-in the location checks flagged,
/// two they refused and one they could not check.
fn sample_events(now: u64) -> Vec<Event> {
    let at = |ago: u64, what| Event {
        time: now - ago,
        what,
    };
    let alerted = |sid: u64,
                   signature: &str,
                   (category, priority): (&str, u8),
                   (user, acted): (&str, Option<Acted>),
                   (from, from_port): (&str, u16),
                   (to, to_port): (&str, u16),
                   protocol: &str| What::IntrusionAlert {
        sid,
        signature: signature.to_owned(),
        category: Some(category.to_owned()),
        priority,
        user: Some(user.to_owned()),
        from: from.to_owned(),
        from_port: Some(from_port),
        to: to.to_owned(),
        to_port: Some(to_port),
        protocol: protocol.to_owned(),
        blocked: acted.is_some(),
        acted,
        times: 1,
    };
    let failed = |user: &str, from: &str| What::SignInFailed {
        user: user.to_owned(),
        from: Some(from.to_owned()),
    };
    // Scanners on cloud servers in five countries, as the Bans page's
    // Countries card charts them, every ten minutes from an hour ago back.
    let scans = [
        ("47.92.18.36", 14),
        ("51.250.7.91", 6),
        ("18.228.40.12", 3),
        ("13.232.95.4", 2),
        ("116.202.33.8", 1),
    ];
    let mut events: Vec<Event> = scans
        .iter()
        .flat_map(|&(from, count)| (0..count).map(move |attempt| (from, attempt)))
        .map(|(from, attempt)| at(3600 + attempt * 600, failed("admin", from)))
        .collect();
    events.sort_by_key(|event| event.time);
    events.extend([
        at(
            1740,
            What::Connected {
                user: "alex".to_owned(),
                group: None,
                session: Some(245),
                from: Some(ALEX_FROM.to_owned()),
                vpn_ipv4: Some("192.168.255.2".to_owned()),
                vpn_ipv6: None,
                client: Some("Open AnyConnect VPN Agent v9.12".to_owned()),
                method: Some("plain".to_owned()),
                device: Some(alex_laptop()),
            },
        ),
        at(
            1312,
            What::FirewallMatch {
                rule: 5,
                allowed: false,
                user: Some("sam".to_owned()),
                from: "192.168.255.3".to_owned(),
                to: "10.40.0.8".to_owned(),
                protocol: "TCP".to_owned(),
                port: Some(443),
                times: 340,
            },
        ),
        at(
            1311,
            What::FirewallMatch {
                rule: 1,
                allowed: true,
                user: Some("sam".to_owned()),
                from: "192.168.255.3".to_owned(),
                to: "10.10.0.5".to_owned(),
                protocol: "TCP".to_owned(),
                port: Some(443),
                times: 1,
            },
        ),
        at(
            1306,
            alerted(
                2100498,
                "GPL ATTACK_RESPONSE id check returned root",
                ("Potentially Bad Traffic", 2),
                ("alex", None),
                ("203.0.113.80", 80),
                ("192.168.255.2", 51514),
                "TCP",
            ),
        ),
        at(
            1290,
            alerted(
                SAMPLE_MUTED,
                "ET INFO Observed DNS Query to .cloud TLD",
                ("Potentially Bad Traffic", 2),
                ("sam", None),
                ("192.168.255.3", 53111),
                ("1.1.1.1", 53),
                "UDP",
            ),
        ),
        at(
            905,
            alerted(
                2024915,
                "ET MALWARE Possible Mirai Variant CnC Checkin",
                ("A Network Trojan was detected", 1),
                ("sam", Some(Acted::Disconnected)),
                ("192.168.255.3", 41022),
                ("198.51.100.9", 23),
                "TCP",
            ),
        ),
        at(1310, failed("riley", "198.51.100.23")),
        at(1250, failed("admin", "203.0.113.250")),
        at(1248, failed("root", "203.0.113.250")),
        at(
            1247,
            What::Banned {
                address: "203.0.113.250".to_owned(),
                score: 92,
                refused: true,
            },
        ),
        at(
            905,
            What::Disconnected {
                user: "sam".to_owned(),
                session: Some(231),
                from: Some("198.51.100.7".to_owned()),
                seconds: Some(7380),
                received: Some(3_120_554),
                sent: Some(18_220_901),
            },
        ),
        at(
            640,
            What::Connected {
                user: "sam".to_owned(),
                group: Some("staff".to_owned()),
                session: Some(246),
                from: Some("198.51.100.7".to_owned()),
                vpn_ipv4: Some("192.168.255.3".to_owned()),
                vpn_ipv6: Some("fd3e:7a0c:5b19::3".to_owned()),
                client: Some("AnyConnect Windows 4.10.07073".to_owned()),
                method: Some("oidc".to_owned()),
                device: Some(location::Device {
                    name: Some("sam-desktop".to_owned()),
                    kind: None,
                    platform: Some("win".to_owned()),
                    agent: Some("AnyConnect Windows 4.10.07073".to_owned()),
                }),
            },
        ),
        at(95, failed("alex", "203.0.113.9")),
        at(
            480,
            What::LocationFlagged {
                user: "sam".to_owned(),
                from: "13.232.95.4".to_owned(),
                score: 50,
                reasons: vec![
                    "a network not used before (AS16509)".to_owned(),
                    "a country not used before (IN)".to_owned(),
                    "a device not used before: sam-laptop, Windows, AnyConnect Windows".to_owned(),
                ],
                portal: false,
            },
        ),
        at(
            300,
            What::LocationRefused {
                user: "alex".to_owned(),
                from: "116.202.33.8".to_owned(),
                score: 100,
                reasons: vec![
                    "a session is open 1050 km away".to_owned(),
                    "1050 km from every usual place".to_owned(),
                    "a network not used before (AS24940)".to_owned(),
                    "a country not used before (DE)".to_owned(),
                ],
                portal: false,
            },
        ),
        at(
            150,
            What::LocationRefused {
                user: "riley".to_owned(),
                from: "18.228.40.12".to_owned(),
                score: 90,
                reasons: vec![
                    "9400 km from every usual place".to_owned(),
                    "a network not used before (AS16509)".to_owned(),
                    "a country not used before (BR)".to_owned(),
                ],
                portal: false,
            },
        ),
        at(
            200,
            What::LocationUnchecked {
                user: "kai".to_owned(),
                from: Some("192.0.2.44".to_owned()),
                problem: "the admin panel's helper did not reply within 5 seconds: a message \
                          could not be read: Resource temporarily unavailable (os error 11)"
                    .to_owned(),
                portal: false,
            },
        ),
        at(
            1100,
            What::DeviceRefused {
                user: "riley".to_owned(),
                from: Some("198.51.100.23".to_owned()),
                group: "contractors".to_owned(),
                reason: "the device riley-laptop is not compliant in Entra ID".to_owned(),
                ended: false,
            },
        ),
        at(
            1790,
            What::DeviceRefused {
                user: "kai".to_owned(),
                from: Some("192.0.2.44".to_owned()),
                group: "staff".to_owned(),
                reason: format!(
                    "the compliance of kai-phone in Entra ID ended at {}",
                    clock::rfc3339(now - 1800)
                ),
                ended: true,
            },
        ),
    ]);
    events.sort_by_key(|event| event.time);
    events
}

/// The dev server's stand-in for sending, which sends nothing: ntfy,
/// Teams, Gotify, Matrix and email count as sent, email without a mail
/// server fails as the real sender fails, Telegram fails, Pushover refuses
/// as it does an unknown user key, and the webhook replies as a
/// rate-limited service does, so the Alerts page shows each state.
fn dev_send(delivery: &Delivery) -> Tried {
    match &delivery.target {
        Target::Email { .. } if delivery.mail.is_none() => {
            alert_send::send(delivery, &Host::Name("localhost".to_owned()))
        }
        Target::Telegram { .. } => {
            Tried::Failed("Telegram replied with status 502: Bad Gateway".to_owned())
        }
        Target::Pushover { .. } => Tried::Refused(
            "Pushover replied with status 400: user identifier is invalid".to_owned(),
        ),
        Target::Webhook { .. } => Tried::Limited {
            after: 300,
            why: "the webhook replied with status 429: You are being rate limited.".to_owned(),
        },
        Target::Ntfy { .. }
        | Target::Teams { .. }
        | Target::Gotify { .. }
        | Target::Matrix { .. }
        | Target::Email { .. } => Tried::Sent,
    }
}

/// With `OCPANEL_DEV_FLOOD`, has sam's device set off one signature a
/// thousand times a second, so that Live events counts its alerts, has older
/// pages and gets another row every few seconds.
fn keep_flooding(service: &Exclusive<Service>) {
    let alert = |time| Event {
        time,
        what: What::IntrusionAlert {
            sid: 2_100_498,
            signature: "GPL ATTACK_RESPONSE id check returned root".to_owned(),
            category: Some("Potentially Bad Traffic".to_owned()),
            priority: 2,
            user: Some("sam".to_owned()),
            from: "192.168.255.3".to_owned(),
            from_port: Some(40_000),
            to: "203.0.113.80".to_owned(),
            to_port: Some(9),
            protocol: "UDP".to_owned(),
            blocked: false,
            acted: None,
            times: 1,
        },
    };
    loop {
        let recorded = crate::clock::now().and_then(|now| match service.claim() {
            Ok(mut service) => service.record_events(now, vec![alert(now); 1_000]),
            Err(broken) => Err(format!("the service is unusable after a failure: {broken}")),
        });
        if let Err(error) = recorded {
            crate::console::log_warn!("dev-server", "the flood of alerts: {error}");
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Whether `OCPANEL_DEV_SEND=real` has the dev server send alerts, join
/// Matrix rooms and look devices up at Microsoft for real, as a live check
/// against servers of its own needs; unset, stand-ins take their place.
fn sends_for_real() -> Result<bool, String> {
    match std::env::var("OCPANEL_DEV_SEND") {
        Ok(chosen) if chosen == "real" => Ok(true),
        Ok(other) => Err(format!(
            "OCPANEL_DEV_SEND is '{other}', and takes only 'real'"
        )),
        Err(std::env::VarError::NotPresent) => Ok(false),
        Err(error) => Err(format!("OCPANEL_DEV_SEND: {error}")),
    }
}

/// The dev server's stand-in for joining a Matrix room, which connects to no
/// homeserver: a room ID returns itself, and an alias one room's ID.
fn dev_join_matrix(_server: &str, room: &str, _token: &str, _now: u64) -> Result<String, String> {
    match room.starts_with('!') {
        true => Ok(room.to_owned()),
        false => Ok("!QxVtZqkjsNbYmLpRwd:example.org".to_owned()),
    }
}

/// The dev server's stand-in for sending a setup link's email, which prints
/// it and the names of the files attached to it to the server's output instead,
/// so its link can be followed.
fn dev_mail(
    _server: &crate::alerts::MailServer,
    address: &str,
    subject: &str,
    text: &str,
    attached: &[crate::alert_send::Attached],
    _hello: &Host,
) -> Result<(), String> {
    println!("dev-server: email to {address}, \"{subject}\":\n{text}");
    for file in attached {
        println!(
            "dev-server: attached {}, {}, {} bytes",
            file.name,
            file.media_type,
            file.bytes.len()
        );
    }
    Ok(())
}

/// The dev admin's notifications: an alert of four topics, the older two
/// seen, so the bell, its toasts and the Notifications page have samples.
fn sample_notifications(
    dir: &Path,
    now: u64,
) -> Result<crate::notifications::Notifications, String> {
    use crate::notifications::{self, Notifications, What};
    let mut sample = Notifications::open(
        &dir.join(notifications::FILE),
        &dir.join(notifications::MARKS_FILE),
        now,
    )?;
    if !sample.of("admin", now, None).is_empty() {
        return Ok(sample);
    }
    let admin = std::collections::BTreeSet::from(["admin".to_owned()]);
    for (ago, topic, text) in [
        (
            7200,
            Topic::Blocks,
            "Blocked 47.92.18.36/32 (China) at the firewall for 1 day: banned 3 times within 1 day",
        ),
        (
            3600,
            Topic::SignIns,
            "admin signed in to the panel from 203.0.113.9 (Sweden), outside the trusted \
             networks, with a password and an authenticator code",
        ),
        (
            1800,
            Topic::Quotas,
            "riley has used 18.4 GB of 20 GB a month, from the group staff, more than 90%",
        ),
        (
            600,
            Topic::Intrusions,
            "ET SCAN Suspicious inbound to MSSQL port 1433 from 198.51.100.23 to \
             192.168.255.12:1433",
        ),
    ] {
        sample.add(
            now - ago,
            What::Alert {
                topic,
                text: text.to_owned(),
            },
            admin.clone(),
        )?;
    }
    sample.see("admin", 2)?;
    Ok(sample)
}

/// The dev admin's alerts: a channel of each kind, and a few messages gone
/// through them by the stand-in, so each status the Alerts page shows has a
/// sample.
fn sample_alerts(dir: &Path, now: u64, wake: Sender<()>) -> Result<Alerts, String> {
    let mut alerts = Alerts::open(
        &dir.join("alerts.json"),
        &dir.join("country-drops.json"),
        None,
        "vpn.example.com".to_owned(),
        Some(wake),
        now,
    )?;
    alerts.set_topics("admin", BTreeSet::from([Topic::Blocks, Topic::SignIns]))?;
    let added = now - 2 * 86_400;
    let events = || alerts::Events::defaults(true);
    let ntfy = alerts::ntfy("", "openconnect-alerts-7f3k9q2m", "")?;
    alerts.add("admin", ntfy, events(), added)??;
    let bot = alerts::telegram("123456789:sample-key-of-a-telegram-bot", "123456789")?;
    alerts.add("admin", bot, events(), added + 60)??;
    let hook = alerts::webhook(
        "http://192.168.1.20:8123/api/webhook/openconnect-k2v9q",
        "",
        "whsec_7Hc2mQx9Lr4Vt8Np",
    )?;
    alerts.add("admin", hook, events(), added + 120)??;
    let mail = alerts::email("admin@example.com")?;
    alerts.add("admin", mail, alerts::Events::default(), added + 180)??;
    let push = alerts::pushover(
        "uQiRzpo4DXghDmr9QzzfQu27cmVRsG",
        "azGDORePK8gMaC0QOYAMyEEuzJnyUi",
        "0",
    )?;
    alerts.add("admin", push, events(), added + 240)??;
    let room = alerts::matrix_room(
        "https://matrix.example.org",
        "#vpn-alerts:example.org",
        "syt_YWRtaW4_dEvToKeNsTaNdInGq_0x1Zc9",
    )?
    .joined("!QxVtZqkjsNbYmLpRwd:example.org")?;
    alerts.add("admin", room, events(), added + 300)??;
    let first = now - 1800;
    let started = crate::event_text::live(
        &Event {
            time: first + 30,
            what: What::Connected {
                user: "alex".to_owned(),
                group: Some("staff".to_owned()),
                session: Some(41),
                from: Some(ALEX_FROM.to_owned()),
                vpn_ipv4: Some("10.10.0.5".to_owned()),
                vpn_ipv6: None,
                client: None,
                method: Some("plain".to_owned()),
                device: None,
            },
        },
        None,
        &|_address| " (Sweden)".to_owned(),
    )?;
    alerts.raise_event(
        alerts::Taken::Live(crate::events::Live::Connected),
        &started,
        &|_admin| true,
    );
    alerts.raise(
        first,
        Topic::Blocks,
        "Blocked 47.92.18.36/32 (China) at the firewall for 1 day: banned 3 times within 1 day",
        &|_admin| true,
        &|_admin| true,
    );
    alerts.raise(
        first + 20,
        Topic::SignIns,
        &format!(
            "admin signed in to the panel from {ALEX_FROM} (Sweden), outside the trusted \
             networks, with a password and an authenticator code"
        ),
        &|_admin| true,
        &|_admin| true,
    );
    for at in [first + 20, first + 80, first + 620] {
        for delivery in alerts.take_due(at) {
            alerts.finish(at + 2, delivery.channel, dev_send(&delivery));
        }
    }
    Ok(alerts)
}

/// Sample data allowances: a month's for the group staff and for alex, a
/// day's for the group admins, and a month's with a last day two months on
/// for the group contractors.
fn sample_quotas(now: u64) -> Quotas {
    let limit = |tenths, per, last_day: Option<String>| Limit {
        allowance: Some(Allowance { tenths, per }),
        last_day,
    };
    let mut quotas = Quotas::default();
    quotas
        .groups
        .insert("staff".to_owned(), limit(1000, Per::Month, None));
    quotas
        .groups
        .insert("admins".to_owned(), limit(50, Per::Day, None));
    quotas.groups.insert(
        "contractors".to_owned(),
        limit(
            200,
            Per::Month,
            Some(clock::rfc3339(now + 60 * 86_400)[..10].to_owned()),
        ),
    );
    quotas
        .users
        .insert("alex".to_owned(), limit(500, Per::Month, None));
    quotas.users.insert(
        "branch-office".to_owned(),
        Limit {
            allowance: None,
            last_day: Some(clock::rfc3339(now - 86_400)[..10].to_owned()),
        },
    );
    quotas
}

/// Sample usage, counted at `when`: most of the group admins' day for sam,
/// and more than the group contractors' month for riley.
fn sample_usage(when: When) -> Usage {
    let mut usage = Usage::default();
    for (user, down, up) in [
        ("sam", 3_900_000_000, 400_000_000),
        ("riley", 19_000_000_000, 1_500_000_000),
    ] {
        usage
            .users
            .entry(user.to_owned())
            .or_default()
            .add(when, Bytes { down, up });
    }
    usage
}

/// A small CONFIG_DIR of made-up files under `dir`, for the Backups tab to
/// back up and name the secrets of.
fn sample_config(dir: &Path) -> Result<std::path::PathBuf, String> {
    let config = dir.join("config");
    for (path, text) in [
        ("ocpasswd", "alex:*:$5$sample$hash\n"),
        ("certs/ca.pem", "a sample certificate\n"),
        ("certs/ca-key.pem", "a sample key\n"),
        ("panel/admins.json", "{}\n"),
        ("panel/audit.log", "{}\n"),
        ("geoip/maxmind.conf", "AccountID 1\nLicenseKey sample\n"),
    ] {
        let file = path
            .split('/')
            .fold(config.clone(), |joined, part| joined.join(part));
        let parent = file.parent().ok_or("a sample file has no directory")?;
        files::create_private_dir(parent)?;
        files::write_private(&file, text.as_bytes())?;
    }
    Ok(config)
}

/// The cluster OCPANEL_DEV_FAILOVER chooses: `primary` makes this server
/// vpn1, the primary of a cluster with vpn2 and a join token waiting;
/// `replica` makes it vpn2, a replica of vpn1 in a cluster with a witness.
/// `primary-other-version` and `replica-other-version` are the same with
/// syncing paused, vpn2 running an older version or vpn1 one older than
/// this server's. Unset, failover is off.
fn sample_failover(dir: &Path, now: u64) -> Result<Option<service::Failover>, String> {
    use crate::cluster::{self, Cluster, Joined};
    use crate::failover::{Kind, Member, Term};
    use crate::failover_fixtures as fixtures;
    let chosen = match std::env::var("OCPANEL_DEV_FAILOVER") {
        Ok(chosen) => chosen,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(error) => return Err(format!("OCPANEL_DEV_FAILOVER: {error}")),
    };
    let member = |name: &str, kind: Kind, certificate: &str, joined: u64| {
        Ok::<Member, String>(Member {
            name: name.to_owned(),
            kind,
            address: format!("{name}.example.com:8445"),
            fingerprint: crate::peer::fingerprint_of(certificate)?,
            joined,
        })
    };
    let days = |count: u64| now - count * 86_400;
    let (name, mut cluster, heard) = match chosen.as_str() {
        "primary" | "primary-other-version" | "primary-replacing" => {
            let mut founded = Cluster::found(
                dir,
                "vpn1",
                "vpn1.example.com:8445",
                &mut cluster::Fake,
                days(3),
            )?;
            founded
                .members
                .push(member("vpn2", Kind::Server, fixtures::beta(), days(2))?);
            founded.save_members()?;
            founded.make_token(
                Kind::Server,
                "alex",
                now - 600,
                crate::failover::Timings::DEFAULT.token_lifetime,
            )?;
            ("vpn1", founded, vec![("vpn2", now - 2)])
        }
        "replica" | "replica-other-version" => {
            let joined = Cluster::joined(
                dir,
                "vpn2",
                Kind::Server,
                Joined {
                    certificate: fixtures::beta().to_owned(),
                    key: zeroize::Zeroizing::new(fixtures::beta_key().to_owned()),
                    ca: fixtures::ca().to_owned(),
                    members: vec![
                        member("vpn1", Kind::Server, fixtures::alpha(), days(3))?,
                        member("vpn2", Kind::Server, fixtures::beta(), days(2))?,
                        member("witness", Kind::Witness, fixtures::witness(), days(2))?,
                    ],
                    term: Term::founded("vpn1"),
                },
            )?;
            (
                "vpn2",
                joined,
                vec![("vpn1", now - 1), ("witness", now - 2)],
            )
        }
        other => {
            return Err(format!(
                "OCPANEL_DEV_FAILOVER is primary, replica, primary-other-version, \
                 replica-other-version or primary-replacing, not '{other}'"
            ));
        }
    };
    let replacing = chosen == "primary-replacing";
    if replacing {
        use cluster::Certificates;
        let (ca, ca_key) = cluster::Fake.authority()?;
        cluster.start_rotation(ca, &ca_key, "alex", now - 120)?;
        if let Some(rotation) = cluster.rotation.as_mut() {
            for (name, certificate) in [("vpn1", fixtures::alpha()), ("vpn2", fixtures::beta())] {
                let issued = crate::failover::Issued {
                    certificate: certificate.to_owned(),
                    fingerprint: crate::peer::fingerprint_of(certificate)?,
                };
                rotation.issued.insert(name.to_owned(), issued);
            }
        }
        cluster.save_rotation()?;
    }
    let replica = !cluster.is_primary();
    let mut membership = service::Membership::new(cluster)?;
    for (member, at) in heard {
        membership.heard.insert(member.to_owned(), at);
    }
    let (server, count) = if replica { ("vpn1", 12) } else { ("vpn2", 0) };
    membership.sessions.insert(server.to_owned(), Ok(count));
    if replacing {
        let switched = crate::failover::Progress {
            switched: true,
            ..crate::failover::Progress::default()
        };
        membership.progress.insert("vpn1".to_owned(), switched);
    }
    let other_version = chosen.ends_with("-other-version");
    if replica {
        membership.primary_heard = Some(now - 1);
        match other_version {
            true => {
                membership.primary_other_version = Some(now - 300);
                membership
                    .problems
                    .insert("vpn1".to_owned(), crate::peer::older_primary_words("vpn1"));
            }
            false => membership.in_step_since = Some(now - 1_800),
        }
    } else if other_version {
        membership.other_versions.insert("vpn2".to_owned(), None);
    }
    Ok(Some(service::Failover {
        name: name.to_owned(),
        port: crate::peer::DEFAULT_PORT,
        host: None,
        data_dir: dir.to_owned(),
        places: crate::replication::Places::in_config_dir(
            dir.to_owned(),
            dir.to_owned(),
            dir.join("ocpasswd"),
            dir.join("users.oath"),
        ),
        certificates: Box::new(cluster::Fake),
        started: now,
        timings: crate::failover::Timings::DEFAULT,
        member: Some(membership),
    }))
}

/// The dev server's directory: one no earlier run used, made at start in the
/// system's temporary directory and removed when the server stops.
/// The admin and the VPN user a public demo's sign-in pages name, each with
/// their password.
pub const DEMO_ADMIN: (&str, &str) = ("admin", "ocpanel-demo");
pub const DEMO_VPN_USER: (&str, &str) = ("sam", "sam-password");

/// Where an instance's pages open.
pub enum Reach {
    /// `ocpanel dev-server`'s plain HTTP at localhost: the panel at `port`,
    /// the portal at the port after it, and the portal's web apps at the
    /// port after that.
    Local { port: u16 },
    /// `ocpanel demo-server`'s HTTPS behind a TLS proxy, at the host names
    /// `panel` and `portal`.
    Public { panel: String, portal: String },
}

impl Reach {
    /// The panel's port as its pages name it.
    fn port(&self) -> u16 {
        match self {
            Reach::Local { port } => *port,
            Reach::Public { .. } => 443,
        }
    }

    /// The panel's host, without a port.
    fn host(&self) -> String {
        match self {
            Reach::Local { .. } => "localhost".to_owned(),
            Reach::Public { panel, .. } => panel.clone(),
        }
    }

    /// The host names of the instance's own pages, which no web app opens at.
    fn own_hosts(&self) -> Vec<String> {
        match self {
            Reach::Local { .. } => vec!["localhost".to_owned()],
            Reach::Public { panel, portal } => vec![panel.clone(), portal.clone()],
        }
    }

    /// The panel's origin, such as `http://localhost:8090`.
    fn panel_origin(&self) -> String {
        match self {
            Reach::Local { port } => format!("http://localhost:{port}"),
            Reach::Public { panel, .. } => format!("https://{panel}"),
        }
    }

    /// The portal's origin; none at localhost when no port follows the
    /// panel's.
    fn portal_origin(&self) -> Option<String> {
        match self {
            Reach::Local { port } => port
                .checked_add(1)
                .map(|portal| format!("http://localhost:{portal}")),
            Reach::Public { portal, .. } => Some(format!("https://{portal}")),
        }
    }

    /// Where the page that finds out a portal user's device is; none when no
    /// port follows the panel's. On this machine it is at another host than
    /// the portal, as a page inside the VPN is.
    fn device_step(&self) -> Option<service::StepAt> {
        let origin = match self {
            Reach::Local { port } => port
                .checked_add(1)
                .map(|portal| format!("http://{}:{portal}", Ipv4Addr::LOCALHOST)),
            Reach::Public { .. } => self.portal_origin(),
        };
        origin.map(service::StepAt::Origin)
    }

    /// The portal's web apps' origin: two ports past the panel's at
    /// localhost, and none for a public demo, which serves no web app.
    fn apps_origin(&self) -> Option<String> {
        match self {
            Reach::Local { port } => port
                .checked_add(2)
                .map(|apps| format!("http://localhost:{apps}")),
            Reach::Public { .. } => None,
        }
    }
}

/// One server's pages over sample data, and the folder that contains the data,
/// removed with it.
pub struct Instance {
    pub panel: Router,
    pub portal: Router,
    pub apps: Router,
    /// What the portal's pages know, for the back-channel logout sender.
    pub portal_app: App,
    _dir: DevDir,
}

struct DevDir {
    path: PathBuf,
}

impl DevDir {
    fn new() -> Result<DevDir, String> {
        let name: String = crate::secret::random_bytes::<8>()?
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let path = std::env::temp_dir().join(format!("ocpanel-dev-{name}"));
        std::fs::create_dir(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        files::create_private_dir(&path)?;
        Ok(DevDir { path })
    }
}

impl Drop for DevDir {
    fn drop(&mut self) {
        match std::fs::remove_dir_all(&self.path) {
            Ok(()) => println!("dev-server: removed {}", self.path.display()),
            Err(error) => eprintln!(
                "ocpanel dev-server: {} was not removed: {error}",
                self.path.display()
            ),
        }
    }
}

pub fn run(port: &str) -> ExitCode {
    match serve(port) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel dev-server: {error}");
            ExitCode::FAILURE
        }
    }
}

fn serve(port: &str) -> Result<(), String> {
    let port: u16 = port
        .parse()
        .map_err(|error| format!("'{port}' is not a port: {error}"))?;
    set_image_version()?;
    let instance = instance(&Reach::Local { port })?;
    let portal_port = port
        .checked_add(1)
        .ok_or("the user portal needs the port after the panel's, and there is none")?;
    let apps_port = port
        .checked_add(2)
        .ok_or("the web apps need the port two after the panel's, and there is none")?;
    let (stop, mut stopped) = tokio::sync::mpsc::channel::<()>(1);
    let panel = instance.panel.clone().route(
        "/dev/stop",
        post(move || {
            let stop = stop.clone();
            async move {
                match stop.try_send(()) {
                    Ok(()) => (StatusCode::ACCEPTED, "stopping\n".to_owned()),
                    Err(error) => (
                        StatusCode::CONFLICT,
                        format!("the dev server is stopping already: {error}\n"),
                    ),
                }
            }
        }),
    );
    let portal = instance.portal.clone();
    let apps = instance.apps.clone();
    let portal_app = instance.portal_app.clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("the runtime could not start: {error}"))?;
    runtime.block_on(async move {
        let panel_listener = bind_local(port).await?;
        let portal_listener = bind_local(portal_port).await?;
        let apps_listener = bind_local(apps_port).await?;
        println!("dev-server: http://localhost:{port}/");
        println!("dev-server: user portal at http://localhost:{portal_port}/");
        println!("dev-server: the portal's web apps at http://localhost:{apps_port}/apps/");
        let mut servers = JoinSet::new();
        servers.spawn(serve_plain(panel_listener, panel));
        servers.spawn(serve_plain(portal_listener, portal));
        servers.spawn(serve_plain(apps_listener, apps));
        tokio::spawn(app::backchannel::run(portal_app));
        tokio::spawn(async {
            if let Err(error) = crate::fanout::follow(app::act_on).await {
                eprintln!(
                    "ocpanel dev-server: sign-outs end terminals at their next check: {error}"
                );
            }
        });
        servers.spawn(async move {
            match stopped.recv().await {
                Some(()) => println!("dev-server: stopping after a POST to /dev/stop"),
                None => println!("dev-server: stopping"),
            }
        });
        servers.spawn(async {
            match tokio::signal::ctrl_c().await {
                Ok(()) => println!("dev-server: stopping on Ctrl+C"),
                Err(error) => {
                    eprintln!(
                        "ocpanel dev-server: Ctrl+C cannot be caught, so stop the server with a \
                         POST to /dev/stop: {error}"
                    );
                    std::future::pending::<()>().await;
                }
            }
        });
        match servers.join_next().await {
            Some(Ok(())) | None => Ok(()),
            Some(Err(error)) => Err(format!("a server stopped: {error}")),
        }
    })
}

/// Whether `OCPANEL_DEV_HOST` runs the panel as on a plain host: the
/// Settings page edits the sample ocserv.conf in place, a restart succeeds
/// without restarting anything, and no image version is named.
fn plain_host() -> bool {
    std::env::var_os("OCPANEL_DEV_HOST").is_some()
}

/// The minutes without use that end a panel or portal session: those
/// `OCPANEL_DEV_IDLE_MINUTES` names, from 1 to 1440 as for
/// PANEL_SESSION_IDLE_MINUTES, or 30 when it is unset.
fn idle_minutes() -> Result<u64, String> {
    let text = match std::env::var("OCPANEL_DEV_IDLE_MINUTES") {
        Ok(text) => text,
        Err(std::env::VarError::NotPresent) => return Ok(30),
        Err(error) => return Err(format!("OCPANEL_DEV_IDLE_MINUTES: {error}")),
    };
    match text.trim().parse::<u64>() {
        Ok(minutes) if (1..=1440).contains(&minutes) => Ok(minutes),
        Ok(minutes) => Err(format!(
            "OCPANEL_DEV_IDLE_MINUTES: {minutes} is not from 1 to 1440"
        )),
        Err(error) => Err(format!("OCPANEL_DEV_IDLE_MINUTES: '{text}': {error}")),
    }
}

/// Whether `OCPANEL_DEV_CA_REPLACING` starts the panel with a replacement of
/// the VPN users' CA that ocserv trusts already, so the old one can retire.
fn ca_replacing() -> bool {
    std::env::var_os("OCPANEL_DEV_CA_REPLACING").is_some()
}

/// Sets the image version the sidebar, failover's messages and backups
/// name, once for the process and before the first instance: none on a
/// plain host, else OCPANEL_DEV_IMAGE_VERSION, or 3.0.0 when that is unset.
pub fn set_image_version() -> Result<(), String> {
    if plain_host() {
        return crate::peer::set_image_version("");
    }
    match std::env::var("OCPANEL_DEV_IMAGE_VERSION") {
        Ok(version) => crate::peer::set_image_version(&version),
        Err(std::env::VarError::NotPresent) => crate::peer::set_image_version("3.0.0"),
        Err(error) => Err(format!("OCPANEL_DEV_IMAGE_VERSION: {error}")),
    }
}

/// A CA named `name` with a new key of kind `kind`, valid for ten years from
/// `from`: its certificate in PEM, and its key.
fn sample_ca(name: &str, kind: config::KeyType, from: u64) -> Result<(String, KeyPair), String> {
    let key = pki::new_key(kind)?;
    let mut params = pki::issued(pki::params(Vec::new())?)?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = pki::at(from)?;
    params.not_after = pki::at(from + 3650 * 86_400)?;
    let certificate = params
        .self_signed(&key)
        .map_err(|error| format!("the sample CA {name}: {error}"))?;
    Ok((certificate.pem(), key))
}

/// A certificate for `name`, and for the host names `dns_names`, with a new
/// key of kind `kind`, from `issuer`, valid from `from` for `days` days; in
/// PEM.
fn sample_signed(
    name: &str,
    dns_names: Vec<String>,
    kind: config::KeyType,
    issuer: &Issuer<'_, &KeyPair>,
    from: u64,
    days: u64,
) -> Result<String, String> {
    let key = pki::new_key(kind)?;
    let mut params = pki::issued(pki::params(dns_names)?)?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.not_before = pki::at(from)?;
    params.not_after = pki::at(from + days * 86_400)?;
    let certificate = params
        .signed_by(&key, issuer)
        .map_err(|error| format!("the sample certificate for {name}: {error}"))?;
    Ok(certificate.pem())
}

/// A certificate the image issued for vpn.example.com on a key of kind
/// `kind` from `issuer`, valid from `from` for 825 days, in `certificate`,
/// with its key in `key` and the marker that records it as the image's own
/// in `marker`.
fn sample_issued(
    certificate: &Path,
    key: &Path,
    marker: &Path,
    kind: config::KeyType,
    issuer: &Issuer<'_, &KeyPair>,
    from: u64,
) -> Result<(), String> {
    let pair = pki::new_key(kind)?;
    let mut params = pki::issued(pki::params(vec!["vpn.example.com".to_owned()])?)?;
    params
        .distinguished_name
        .push(DnType::CommonName, "vpn.example.com");
    let expires = from + 825 * 86_400;
    params.not_before = pki::at(from)?;
    params.not_after = pki::at(expires)?;
    let pem = params
        .signed_by(&pair, issuer)
        .map_err(|error| format!("the sample certificate {}: {error}", certificate.display()))?
        .pem();
    files::write_private(certificate, pem.as_bytes())?;
    files::write_private(key, pair.serialize_pem().as_bytes())?;
    files::write_private(
        marker,
        format!(
            "cert_sha256={}\nexpires={expires}\nsubject=vpn.example.com\n",
            HEXLOWER.encode(&Sha256::digest(pem.as_bytes()))
        )
        .as_bytes(),
    )
}

/// The sample certificates the Keys and certificates page lists besides the
/// VPN server's, and the VPN users' certificates: the image's CA and the
/// panel's certificate on P-384, which a plain host has none of, and the CA
/// of VPN users' certificates on P-384, which issued alex's on P-256 in a
/// key file and sam's on P-384 from a signing request. In the image, the
/// image's CA also issues the VPN server's certificate.
fn sample_certificates(
    dir: &Path,
    plain_host: bool,
    now: u64,
) -> Result<(Vec<CertificateFile>, clientcerts::Records), String> {
    use config::KeyType;
    let mut listed = Vec::new();
    if !plain_host {
        let (ca, ca_key) = sample_ca("vpn.example.com CA", KeyType::P384, now - 400 * 86_400)?;
        let issuer = Issuer::from_ca_cert_pem(&ca, &ca_key)
            .map_err(|error| format!("the sample CA: {error}"))?;
        files::write_readable(&dir.join("ca.pem"), ca.as_bytes())?;
        files::write_private(&dir.join("ca-key.pem"), ca_key.serialize_pem().as_bytes())?;
        sample_issued(
            &dir.join("server-cert.pem"),
            &dir.join("server-key.pem"),
            &dir.join(".generated"),
            KeyType::P256,
            &issuer,
            now - 400 * 86_400,
        )?;
        let tls = dir.join("tls");
        files::create_private_dir(&tls)?;
        sample_issued(
            &tls.join("cert.pem"),
            &tls.join("key.pem"),
            &tls.join(".generated"),
            KeyType::P384,
            &issuer,
            now - 400 * 86_400,
        )?;
        listed.push(CertificateFile {
            slot: Slot::ImageCa,
            path: dir.join("ca.pem"),
            maker: Maker::Ours,
        });
        listed.push(CertificateFile {
            slot: Slot::ImageCaNext,
            path: dir.join("ca-next.pem"),
            maker: Maker::Ours,
        });
        listed.push(CertificateFile {
            slot: Slot::Panel,
            path: tls.join("cert.pem"),
            maker: Maker::Ours,
        });
    }
    let users_ca_name = "vpn.example.com client CA";
    let (users_ca, users_ca_key) = sample_ca(users_ca_name, KeyType::P384, now - 400 * 86_400)?;
    let issuer = Issuer::from_ca_cert_pem(&users_ca, &users_ca_key)
        .map_err(|error| format!("the sample client CA: {error}"))?;
    files::write_readable(&dir.join("client-ca.pem"), users_ca.as_bytes())?;
    listed.push(CertificateFile {
        slot: Slot::ClientCa,
        path: dir.join("client-ca.pem"),
        maker: Maker::Ours,
    });
    listed.push(CertificateFile {
        slot: Slot::ClientCaNext,
        path: dir.join("client-ca-next.pem"),
        maker: Maker::Ours,
    });
    // With `OCPANEL_DEV_CA_REPLACING`, a post-quantum CA replaces it, which
    // sam's certificate comes from.
    let next = match ca_replacing() {
        true => Some(sample_ca(
            users_ca_name,
            KeyType::MlDsa65,
            now - 4 * 86_400,
        )?),
        false => None,
    };
    let next_issuer = match &next {
        Some((pem, key)) => Some(
            Issuer::from_ca_cert_pem(pem, key)
                .map_err(|error| format!("the sample replacing client CA: {error}"))?,
        ),
        None => None,
    };
    // The bundle ocserv.conf's ca-cert names.
    let mut bundle = users_ca.clone();
    if let Some((pem, _key)) = &next {
        files::write_readable(&dir.join("client-ca-next.pem"), pem.as_bytes())?;
        bundle.push_str(pem);
    }
    files::write_readable(&dir.join("client-ca-bundle.pem"), bundle.as_bytes())?;
    let mut records = clientcerts::Records::open(&dir.join("client-certificates.json"))?;
    for (user, groups, kind, method, cipher, days_ago) in [
        (
            "alex",
            Vec::new(),
            KeyType::P256,
            clientcerts::Method::KeyFile,
            Some(clientcerts::Cipher::Aes256),
            200,
        ),
        (
            "sam",
            vec!["staff".to_owned()],
            KeyType::P384,
            clientcerts::Method::Request,
            None,
            20,
        ),
    ] {
        let issued = now - days_ago * 86_400;
        let from = match (&next_issuer, user) {
            (Some(next), "sam") => next,
            _ => &issuer,
        };
        let pem = sample_signed(user, Vec::new(), kind, from, issued, 365)?;
        records.add(clientcerts::Issued {
            serial: kit::certificate_serial(&pem)?,
            user: user.to_owned(),
            groups,
            method,
            cipher,
            by: DEMO_ADMIN.0.to_owned(),
            issued,
            not_after: issued + 365 * 86_400,
            revoked: None,
            pem,
        })?;
    }
    Ok((listed, records))
}

/// A new instance whose pages open at `reach`, its data in a new temporary folder.
pub fn instance(reach: &Reach) -> Result<Instance, String> {
    let port = reach.port();
    let plain_host = plain_host();
    // CONFIG_DIR as the pages name it: the directory a real server keeps,
    // since this server's own is a temporary folder.
    let shown_dir = match plain_host {
        true => "/var/lib/ocpanel",
        false => "/config",
    };
    let own_dir = DevDir::new()?;
    let dir = own_dir.path.clone();
    let mut store = Store::open(&dir.join("admins.json"))?;
    let mut audit = Audit::open(&dir.join("audit.log"))?;
    let hasher = Hasher::new(config::MIN_ARGON2_MEMORY_KIB, config::MIN_ARGON2_PASSES)?;
    // `OCPANEL_DEV_LAN_NETWORKS` replaces the trusted loopback network, so a
    // browser on this machine signs in as from outside and gets the
    // second-factor pages.
    let lan_networks = match std::env::var_os("OCPANEL_DEV_LAN_NETWORKS") {
        Some(value) => crate::net::parse_list(
            value
                .to_str()
                .ok_or("`OCPANEL_DEV_LAN_NETWORKS` is not UTF-8 text")?,
        )?,
        None => vec![Network::parse("127.0.0.0/8")?],
    };
    let policy = Policy {
        lan_networks,
        max_failures: 5,
        lockout: 900,
        min_password_length: 12,
        reauth: 600,
    };
    let failover = sample_failover(&dir, clock::now()?)?;
    let password_file = match reach {
        Reach::Local { .. } => None,
        Reach::Public { .. } => {
            let path = dir.join("admin-password");
            files::write_private(&path, DEMO_ADMIN.1.as_bytes())?;
            Some(path)
        }
    };
    let created = service::bootstrap(
        &mut store,
        &mut audit,
        &hasher,
        &policy,
        DEMO_ADMIN.0,
        password_file.as_deref(),
        clock::now()?,
    )?;
    let replica = failover
        .as_ref()
        .and_then(|failover| failover.member.as_ref())
        .is_some_and(|membership| !membership.cluster.is_primary());
    match created {
        // A replica's admins arrive from its primary, where the first admin
        // has already replaced the one-time password; the replica refuses
        // that change itself.
        Bootstrap::OneTime { name, password } if replica => {
            let admin = store
                .get_mut(&name)
                .ok_or_else(|| format!("the admin '{name}' just made is missing"))?;
            admin.must_change_password = false;
            store.save()?;
            println!("dev-server: admin '{name}', password {password}");
        }
        Bootstrap::OneTime { name, password } => {
            println!("dev-server: admin '{name}', one-time password {password}");
        }
        Bootstrap::FromFile { .. } => {}
        Bootstrap::Existing => {
            return Err(format!(
                "{} has an admin already, though the dev server starts only in a new \
                 directory",
                dir.display()
            ));
        }
    }
    let ocserv_config = dir.join("ocserv.conf");
    let users_dir = dir.join("config-per-user");
    let groups_dir = dir.join("config-per-group");
    files::create_private_dir(&users_dir)?;
    files::create_private_dir(&groups_dir)?;
    files::write_private(
        &groups_dir.join("contractors"),
        b"route = 10.20.0.0/16\ndns = 10.20.0.53\ntx-data-per-sec = 6250000\n\
          rx-data-per-sec = 1250000\nrestrict-user-to-routes = true\n",
    )?;
    files::write_private(
        &users_dir.join("branch-office"),
        b"iroute = 10.10.0.0/24\niroute = 10.10.1.0/24\n",
    )?;
    files::write_private(&users_dir.join("alex"), b"iroute = 192.168.50.0/24\n")?;
    // The image's server certificate comes from its CA in
    // `sample_certificates`; a plain host's is a fixed sample.
    let server_cert = dir.join("server-cert.pem");
    if plain_host {
        files::write_private(&server_cert, kit::SAMPLE_CERT.as_bytes())?;
        files::write_private(
            &dir.join(".generated"),
            format!(
                "cert_sha256={}\n",
                HEXLOWER.encode(&Sha256::digest(kit::SAMPLE_CERT.as_bytes()))
            )
            .as_bytes(),
        )?;
    }
    // `OCPANEL_DEV_RADIUS` has a RADIUS server check the passwords in place
    // of the password file, as RADIUS_SIGN_IN does.
    let sample = match std::env::var_os("OCPANEL_DEV_RADIUS") {
        Some(_) => SAMPLE_OCSERV_CONFIG.replace(
            "auth = \"plain[passwd=/config/ocpasswd,otp=/config/users.oath]\"",
            "auth = \"radius[config=/run/ocserv/radcli/radiusclient.conf]\"",
        ),
        None => SAMPLE_OCSERV_CONFIG.to_owned(),
    };
    let device_ca = dir.join(devicecheck::CA_FILE);
    let mut config = format!(
        "{sample}config-per-user = {}\nconfig-per-group = {}\nserver-cert = {}\nca-cert = {}\n\
         {} = {}\n",
        users_dir.display(),
        groups_dir.display(),
        server_cert.display(),
        dir.join("client-ca-bundle.pem").display(),
        devicecheck::CA_OPTION,
        device_ca.display()
    );
    if !plain_host {
        config.push_str(&format!(
            "server-key = {}\n",
            dir.join("server-key.pem").display()
        ));
    }
    std::fs::write(&ocserv_config, config)
        .map_err(|error| format!("{} could not be written: {error}", ocserv_config.display()))?;
    let settings_state = dir.join("panel-settings");
    // `OCPANEL_DEV_NO_OIDC` records the OIDC settings as the default image's
    // entrypoint does, whose ocserv has no OIDC module.
    let state = match std::env::var_os("OCPANEL_DEV_NO_OIDC") {
        Some(_) => SAMPLE_SETTINGS_STATE
            .lines()
            .map(|line| match line.split_once("\tstart\tdefault\t") {
                Some((name, _)) if name.starts_with("OIDC_") => format!("{name}\tstart\timage\t\n"),
                Some(_) | None => format!("{line}\n"),
            })
            .collect::<String>(),
        None => SAMPLE_SETTINGS_STATE.to_owned(),
    };
    std::fs::write(&settings_state, state)
        .map_err(|error| format!("{} could not be written: {error}", settings_state.display()))?;
    // The panel turned the IDS on, as the record above says it runs, chose
    // what it blocks, and set the connection of the device check.
    let stored = dir.join("settings.env");
    let suricata = SampleSuricata::chosen()?;
    std::fs::write(
        &stored,
        format!(
            "IDS_ENABLED={}\nIDS_ACTIONS={SAMPLE_ACTIONS}\n{}={SAMPLE_TENANT}\n\
             {}=7d3f0c1a-5e92-4b86-a0d7-2c9e8b4f6a15\n{}=sample\n",
            suricata != SampleSuricata::Missing,
            devicecheck::TENANT,
            devicecheck::CLIENT_ID,
            devicecheck::CLIENT_SECRET
        ),
    )
    .map_err(|error| format!("{} could not be written: {error}", stored.display()))?;
    // `OCPANEL_DEV_OIDC_UNREACHABLE` leaves the record the entrypoint writes
    // when it starts ocserv without single sign-on because the provider did
    // not respond.
    if std::env::var_os("OCPANEL_DEV_OIDC_UNREACHABLE").is_some() {
        let off = dir.join("oidc-unreachable");
        std::fs::write(
            &off,
            "https://id.example.com/realms/vpn/.well-known/openid-configuration did not \
             reply: Connection refused (os error 111)\n",
        )
        .map_err(|error| format!("{} could not be written: {error}", off.display()))?;
    }
    let mut renderer: Box<dyn server_settings::Renderer> = match plain_host {
        true => {
            let host = crate::host_config::Host {
                config: ocserv_config.clone(),
                state: settings_state.clone(),
                stored: dir.join("settings.env"),
                device_ca: device_ca.clone(),
                sessions: crate::host_config::SessionDirs::of(&dir, &dir, false),
            };
            host.record()?;
            Box::new(SampleHost {
                host,
                fips: SampleFips::chosen()?,
            })
        }
        false => Box::new(server_settings::Fake {
            start: server_settings::read_state(&settings_state)?
                .ok_or_else(|| format!("{} vanished", settings_state.display()))?,
            config: ocserv_config.clone(),
            stored: dir.join("settings.env"),
            device_ca: device_ca.clone(),
        }),
    };
    let now = clock::now()?;
    let mut control = Fake::sample(now - 3 * 86_400 - 4 * 3600);
    for vpn in &mut control.sessions {
        if vpn.user == "alex" {
            vpn.remote_ip = Some(ALEX_FROM.to_owned());
        }
    }
    let sessions = control.sessions.clone();
    sample_devices(&dir, now, &sessions)?;
    let (suricata_places, suricata_tables) = sample_suricata(&dir, suricata)?;
    if !plain_host {
        // The record takes the stored values, as at the container's start.
        server_settings::rebuild(renderer.as_mut(), &ocserv_config, &settings_state)?;
    }
    let (certificate_files, client_certificates) = sample_certificates(&dir, plain_host, now)?;
    let mut users = FakeUsers::sample();
    for user in &mut users.users {
        if user.name == "sam" {
            user.groups.push("admins".to_owned());
        }
    }
    users.users.push(VpnUser {
        name: "branch-office".to_owned(),
        groups: Vec::new(),
        locked: false,
        otp: false,
    });
    let mut sites = Sites::open(&dir.join("site-rules.json"))?;
    let branch = End::Network(Network::parse("10.10.0.0/24")?);
    let staff = End::Group("staff".to_owned());
    sites.add(staff.clone(), branch.clone(), "admin", now - 2 * 86_400)?;
    sites.add(branch, staff, "admin", now - 2 * 86_400 + 60)?;
    sites.set_egress("branch-office", true)?;
    let mut firewall_policy = crate::policy::PolicyFile::open_or_start(
        &dir.join("firewall-policy.json"),
        &mut sites,
        crate::policy::ClientToClient {
            on: false,
            from_environment: false,
        },
        now,
    )?;
    sample_firewall(&mut firewall_policy, now)?;
    sample_quotas(now).write(&dir.join(crate::quota::FILE))?;
    sample_usage(When::at(&server_zone(None)?, now)?).write(&dir.join(crate::quota::USAGE_FILE))?;
    let (alert_wake, alert_woken) = mpsc::channel();
    let alerts = sample_alerts(&dir, now, alert_wake)?;
    let (device_wake, device_woken) = mpsc::channel();
    let (servers_wake, servers_woken) = mpsc::channel();
    let (tunnels_wake, tunnels_woken) = mpsc::channel();
    let (guard_wake, guard_woken) = mpsc::channel();
    let (panel_party, portal_party) = relying_parties(reach);
    let portal_passkeys = portal_party.is_ok();
    let panel_origin = reach.panel_origin();
    let portal_origin = reach.portal_origin();
    let looks_up = matches!(reach, Reach::Local { .. });
    let names = crate::domain_watch::Channel::new();
    let mut service = Service::new(
        policy,
        store,
        audit,
        hasher,
        Sessions::new(idle_minutes()? * 60, 43_200),
        300,
        Vpn {
            control: Box::new(control),
            users: Box::new(users),
            history: sample_history(
                now,
                u64::try_from(sessions.len())
                    .map_err(|error| format!("the session count does not fit: {error}"))?,
            )?,
            ocserv_config,
            events: EventLog::new(24),
            address: VpnAddress {
                host: Host::Name("vpn.example.com".to_owned()),
                port: 4443,
            },
            blocklist: Blocklist::open(
                &dir.join("blocklist.json"),
                AutoBlock {
                    bans: 3,
                    window: 86_400,
                    duration: 86_400,
                },
            )?,
            firewall: Box::new(firewall::Fake::default()),
            docker_hosts: Vec::new(),
            settings: server_settings::Files {
                state: settings_state,
                stored: dir.join("settings.env"),
            },
            renderer,
            restart: match plain_host {
                true => Some(Box::new(Restarted)),
                false => None,
            },
            nat: match plain_host {
                true => Some(sample_nat(now)?),
                false => None,
            },
            launch_wake: None,
            certificate_files,
            client_certificates,
            authority: Box::new(clientcerts::Fake {
                replacing: ca_replacing(),
                files: Some(clientcerts::CaFiles::of(&dir, None)),
                kind: SampleFips::chosen()?.key_type(),
                ..clientcerts::Fake::new(now)
            }),
            client_cert_days: 365,
            local_networks: Vec::new(),
            own_networks: Vec::new(),
            sites,
            firewall_policy,
            source_check: true,
            countries: countries::Setup {
                environment: countries::Environment {
                    ports: vec![4443, 8443],
                    ..countries::Environment::default()
                },
                stored: dir.join("country-rules.json"),
                database: match std::env::var_os("OCPANEL_DEV_COUNTRY_DB") {
                    Some(path) => countries::Named::open(std::path::Path::new(&path)),
                    None => Err("OCPANEL_DEV_COUNTRY_DB names no country database".to_owned()),
                },
                maxmind: geoip::Maxmind {
                    environment: None,
                    key_file: geoip::key_file(&dir),
                    database_file: geoip::database_file(&dir),
                    candidate: None,
                    reread: false,
                    busy: false,
                    last: None,
                    wake: None,
                    lite: plain_host.then(|| dir.to_path_buf()),
                },
            },
            alerts,
            crowdsec: sample_crowdsec(&dir, now)?,
            passkeys: panel_party,
            portal_passkeys: portal_party,
            locations: service::Locations {
                environment: location::Environment::from_env(&|name: &str| std::env::var_os(name))?,
                stored: dir.join("location-checks.json"),
                // `OCPANEL_DEV_LOCATION_DIR` names a folder laid out as
                // CONFIG_DIR, whose geoip folder contains the city and network
                // copies the location checks read.
                atlas: match std::env::var_os("OCPANEL_DEV_LOCATION_DIR") {
                    Some(path) => location::load_atlas(std::path::Path::new(&path), false)?,
                    None => None,
                },
                learning: sample_learning(&dir.join("locations.json"), now)?,
                wake: None,
                last: Some((
                    now - 7200,
                    Ok(vec![
                        "DB-IP dbip-city-lite-2026-11".to_owned(),
                        "DB-IP dbip-asn-lite-2026-11".to_owned(),
                    ]),
                )),
                users_page: format!("{panel_origin}/users"),
            },
            failover,
            metrics_tokens: crate::metrics::Tokens::open(&dir.join("metrics-tokens.json"))?,
            read_drops: || Counter::Read {
                packets: 37,
                bytes: 2_220,
            },
            join_matrix: match sends_for_real()? {
                true => alert_send::join_matrix,
                false => dev_join_matrix,
            },
            read_neighbors: sample_neighbors,
            read_speed: sample_speed,
            scan_engine: crate::scan::sample_engine,
            scan_settings: dir.join(crate::scan::SETTINGS_FILE),
            other_ports: vec![(port, "the panel's"), (4443, "the VPN's")],
            backups: crate::service::Backups::new(
                crate::backup::Places {
                    config_dir: sample_config(&dir)?,
                    host_files: Vec::new(),
                },
                "vpn1".to_owned(),
            )
            .shown_as(shown_dir),
            quotas: Keeper::open(Place {
                limits: dir.join(crate::quota::FILE),
                usage: dir.join(crate::quota::USAGE_FILE),
                counted: dir.join(crate::quota::COUNTED_FILE),
                refused: dir.join(crate::quota::REFUSED_FILE),
                zone: server_zone(None)?,
            })?,
            profiles: crate::profiles::Profiles::open(&dir.join(crate::profiles::FILE))?,
            onboarding: service::Onboarding {
                links: crate::onboarding::Links::open(&dir.join(crate::onboarding::FILE))?,
                // `OCPANEL_DEV_PORTAL_OFF` onboards as with the user portal
                // off: no setup links, and the kit by email once the
                // Onboarding tab allows it.
                portal: match std::env::var_os("OCPANEL_DEV_PORTAL_OFF") {
                    Some(_) => None,
                    None => portal_origin.clone(),
                },
                hello: Host::Name("localhost".to_owned()),
                send: dev_mail,
            },
            intrusions: service::Intrusions {
                host: plain_host.then(|| crate::ids::host::Control {
                    kept: suricata_places.kept.clone(),
                    runtime: suricata_places.runtime.clone(),
                    unit: Box::new(SampleUnit {
                        on: false,
                        suricata,
                    }),
                    receive: None,
                }),
                places: (!plain_host).then_some(suricata_places),
                why: None,
                tables: suricata_tables,
                watch: crate::ids::Watch::default(),
                kept: sample_intrusions(&dir, now)?,
                mutes: dir.join(crate::ids::MUTES_FILE),
                groups: crate::ids::Groups::default(),
                events_page: format!("{panel_origin}/events?kind=intrusion"),
            },
            web_apps: crate::webapps::WebApps::open(&dir.join(crate::webapps::FILE))?,
            app_sign_ins: crate::app_hosts::SignIns::new()?,
            own_hosts: reach.own_hosts(),
            ssh_hosts: crate::sshhosts::SshHosts::open(&dir.join(crate::sshhosts::FILE))?,
            known_hosts: crate::sshhosts::KnownHosts::open(&dir.join(crate::sshhosts::KNOWN_FILE))?,
            vnc_desktops: crate::vncdesktops::VncDesktops::open(
                &dir.join(crate::vncdesktops::FILE),
            )?,
            desktop_keys: crate::vncdesktops::DesktopKeys::open(
                &dir.join(crate::vncdesktops::KNOWN_FILE),
            )?,
            rdp_desktops: crate::rdpdesktops::RdpDesktops::open(
                &dir.join(crate::rdpdesktops::FILE),
            )?,
            desktop_certificates: crate::rdpdesktops::DesktopCertificates::open(
                &dir.join(crate::rdpdesktops::KNOWN_FILE),
            )?,
            file_shares: crate::fileshares::FileShares::open(&dir.join(crate::fileshares::FILE))?,
            file_known_hosts: crate::fileshares::KnownHosts::open(
                &dir.join(crate::fileshares::KNOWN_FILE),
            )?,
            app_images: crate::applook::Images::new(&dir),
            oidc_keys: crate::oidckeys::SigningKeys::open(&dir.join(crate::oidckeys::FILE))?,
            oidc_clients: crate::oidcclients::OidcClients::open(
                &dir.join(crate::oidcclients::FILE),
            )?,
            oidc_subjects: crate::oidcsubjects::Subjects::open(
                &dir.join(crate::oidcsubjects::FILE),
            )?,
            notifications: sample_notifications(&dir, now)?,
            admin_views: crate::adminviews::AdminViews::open(&dir.join(crate::adminviews::FILE))?,
            identity_providers: crate::identities::Providers::open(
                &dir.join(crate::identities::FILE),
            )?,
            panel_origin: panel_origin.clone(),
            panel_public_url: Some(panel_origin.clone()),
            panel_host: reach.host(),
            ddns: crate::ddns::Updater {
                environment: BTreeMap::new(),
                wake: None,
                last: None,
            },
            scim: crate::scimdirs::Directories::open(&dir.join(crate::scimdirs::FILE))?,
            pull_wake: None,
            log_destinations: crate::siemdests::Destinations::open(
                &dir.join(crate::siemdests::FILE),
            )?,
            stream_wake: None,
            other_servers: match reach {
                Reach::Local { .. } => sample_servers(&dir, now)?,
                Reach::Public { .. } => Servers::open(&dir.join(crate::servers::FILE))?,
            },
            servers_wake: match reach {
                Reach::Local { .. } => Some(servers_wake),
                Reach::Public { .. } => None,
            },
            ipsec_tunnels: sample_tunnels(&dir, now)?,
            tunnels_wake: Some(tunnels_wake),
            api_tokens: crate::apitokens::Tokens::open(&dir.join(crate::apitokens::FILE))?,
            devices: service::DeviceCheck::open(service::DevicePlace {
                needs: dir.join(devicecheck::NEEDS_FILE),
                results: dir.join(devicecheck::RESULTS_FILE),
                sessions: dir.join(devicecheck::SESSIONS_FILE),
                ca: device_ca,
                environment: BTreeMap::new(),
                endpoints: match sends_for_real()? {
                    true => None,
                    false => Some(sample_microsoft()?),
                },
                wake: match reach {
                    Reach::Local { .. } => Some(device_wake),
                    Reach::Public { .. } => None,
                },
                step: reach.device_step(),
            })?,
            domain_names: names.watched.clone(),
            domain_routes: dir.join(crate::domains::ROUTES_FILE),
            guard: sample_guard(&dir, now)?,
            guard_wake: Some(guard_wake),
        },
    );
    service.set_ocserv_version("1.6.1");
    service.keep_domains(now);
    for message in sample_heard(looks_up) {
        names.watched.send(message)?;
    }
    let host = SampleNames {
        outbox: looks_up.then(|| names.outbox()),
    };
    let watch = crate::domain_watch::Watch::open(host, names, dir.join(crate::domains::FILE));
    std::thread::Builder::new()
        .name("domain-names".to_owned())
        .spawn(move || watch.run())
        .map_err(|error| format!("the domain name thread could not start: {error}"))?;
    service.record_events(now, sample_events(now))?;
    service.watch_suricata(now)?;
    service.keep_quotas(now, &sessions)?;
    sample_tunnels::stand(&mut service, now)?;
    service.notice_attention(now)?;
    let access = match reach {
        Reach::Local { .. } => dev_access(&mut service, &dir, now)?,
        Reach::Public { .. } => false,
    };
    let views_dir = dir.join("views");
    std::fs::create_dir_all(&views_dir)
        .map_err(|error| format!("{}: {error}", views_dir.display()))?;
    let history = service.history_capacity();
    service.publish_into(crate::views::Writer::reset(&views_dir, history)?);
    let views = Arc::new(crate::views::Reader::open(&views_dir, history)?);
    let service = Arc::new(Exclusive::with_release(service, Service::publish));
    service::check_sessions(&service, &crate::oidcexchange::public_agent())?;
    let tunneled = Arc::clone(&service);
    std::thread::Builder::new()
        .name("tunnels".to_owned())
        .spawn(move || sample_tunnels::keep_standing(&tunneled, &tunnels_woken, now))
        .map_err(|error| format!("the tunnels' thread could not start: {error}"))?;
    let guarded = Arc::clone(&service);
    std::thread::Builder::new()
        .name("attacks".to_owned())
        .spawn(move || service::keep_watching_attacks(&guarded, &guard_woken, &|_wall| Ok(())))
        .map_err(|error| format!("the attack protection's thread could not start: {error}"))?;
    if std::env::var_os("OCPANEL_DEV_FLOOD").is_some() {
        let flooded = Arc::clone(&service);
        std::thread::Builder::new()
            .name("flood".to_owned())
            .spawn(move || keep_flooding(&flooded))
            .map_err(|error| format!("the flood's thread could not start: {error}"))?;
    }
    match reach {
        Reach::Local { .. } => {
            let connected = Arc::clone(&service);
            std::thread::Builder::new()
                .name("devices".to_owned())
                .spawn(move || service::keep_checking(&connected, &device_woken))
                .map_err(|error| format!("the device check thread could not start: {error}"))?;
            let checking = Arc::clone(&service);
            std::thread::Builder::new()
                .name("servers".to_owned())
                .spawn(move || service::keep_checking_servers(&checking, &servers_woken))
                .map_err(|error| format!("the servers' thread could not start: {error}"))?;
            let exchanging = Arc::clone(&service);
            std::thread::Builder::new()
                .name("attack-signals".to_owned())
                .spawn(move || service::keep_exchanging_signals(&exchanging))
                .map_err(|error| format!("the signals' thread could not start: {error}"))?;
            let sender = Arc::clone(&service);
            let real = sends_for_real()?;
            std::thread::Builder::new()
                .name("alerts".to_owned())
                .spawn(move || {
                    let real_send = |delivery: &Delivery| {
                        alert_send::send(delivery, &Host::Name("localhost".to_owned()))
                    };
                    let send: &dyn Fn(&Delivery) -> Tried = match real {
                        true => &real_send,
                        false => &dev_send,
                    };
                    alert_send::keep_sending(&sender, &alert_woken, &|| Counter::Absent, send);
                })
                .map_err(|error| format!("the alert thread could not start: {error}"))?;
        }
        // A public demo sends no alert: its wake-ups are read and dropped
        // until the instance ends.
        Reach::Public { .. } => {
            std::thread::Builder::new()
                .name("alerts-unsent".to_owned())
                .spawn(move || for _woken in alert_woken.iter() {})
                .map_err(|error| format!("the alert thread could not start: {error}"))?;
        }
    }
    let slots = Arc::new(CheckSlots::new()?);
    let helper = Helper::new(move |request| -> PendingReply {
        let service = Arc::clone(&service);
        let slots = Arc::clone(&slots);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || crate::service::respond(&service, &slots, request))
                .await
                .map_err(|error| format!("the development helper stopped: {error}"))
        })
    });
    let assets = Arc::new(Assets::new());
    let app = |site: &'static str, portal_passkeys: bool| App {
        helper: helper.clone(),
        bulk: helper.clone(),
        host: match (reach, site) {
            (Reach::Local { .. }, _) => "localhost".to_owned(),
            (Reach::Public { portal, .. }, "portal") => portal.clone(),
            (Reach::Public { panel, .. }, _) => panel.clone(),
        },
        other_hosts: Vec::new(),
        public_origin: None,
        site,
        scheme: match reach {
            Reach::Local { .. } => "http",
            Reach::Public { .. } => "https",
        },
        assets: Arc::clone(&assets),
        ocserv_version: "1.6.1".to_owned(),
        image_version: crate::peer::image_version().to_owned(),
        config_dir: shown_dir.to_owned(),
        instance: "vpn1".to_owned(),
        min_password_length: 12,
        portal_passkeys,
        portal_origin: reach.portal_origin(),
        portal_origins: reach.portal_origin().into_iter().collect(),
        apps_origin: reach.apps_origin(),
        access: match (access, site) {
            (false, _site) => None,
            (true, "panel") => Some(AccessPlace::Panel),
            (true, _portal_or_apps) => Some(AccessPlace::Portal),
        },
        views: match site {
            "panel" => Some(Arc::clone(&views)),
            _other => None,
        },
    };
    let portal_app = app("portal", portal_passkeys);
    // Every browser that opens the page inside the VPN comes through the
    // session of the demo's VPN user.
    let inside = app::inside_router(portal_app.clone())
        .reset_fallback()
        .layer(Extension(Peer(sample_address(&sessions, DEMO_VPN_USER.0)?)));
    Ok(Instance {
        panel: app::router(app("panel", false)),
        portal: app::portal_router(portal_app.clone()).merge(inside),
        apps: app::apps_router(app("web apps port", false)),
        portal_app,
        _dir: own_dir,
    })
}

/// The address in the VPN of the client of `user`'s session among `sessions`.
fn sample_address(sessions: &[crate::occtl::Session], user: &str) -> Result<IpAddr, String> {
    let address = sessions
        .iter()
        .filter(|session| session.user == user)
        .find_map(|session| session.vpn_ipv4.as_deref())
        .ok_or_else(|| format!("no sample session of {user} has an address in the VPN"))?;
    address
        .parse()
        .map_err(|error| format!("{user}'s address in the VPN, {address}: {error}"))
}

/// Cloudflare Access's team and the AUD tags of its applications on the
/// development server.
const DEV_ACCESS_TEAM: &str = "https://dev-team.cloudflareaccess.com";
const DEV_PANEL_AUD: &str = "devpanel";
const DEV_PORTAL_AUD: &str = "devportal";

/// With `OCPANEL_DEV_ACCESS`, puts Cloudflare Access in front of the panel,
/// the portal and the web apps port, with keys this server makes, and
/// returns true. It writes tokens to access-tokens.json in `dir` for a
/// browser to send as Cf-Access-Jwt-Assertion: for the panel and the portal,
/// one for ida and one for ben, whose user IDs are linked to no account yet,
/// and a service token for the panel. They stay valid for a day.
fn dev_access(service: &mut Service, dir: &Path, now: u64) -> Result<bool, String> {
    if std::env::var_os("OCPANEL_DEV_ACCESS").is_none() {
        return Ok(false);
    }
    service.set_access(Some(config::AccessSettings {
        team: DEV_ACCESS_TEAM.to_owned(),
        panel_aud: Some(DEV_PANEL_AUD.to_owned()),
        portal_aud: Some(DEV_PORTAL_AUD.to_owned()),
        connectors: Vec::new(),
        proxied: false,
    }));
    let mut keys = crate::oidckeys::SigningKeys::open(&dir.join("access-keys.json"))?;
    keys.ensure(now, 90)?;
    service.store_access_keys(crate::oidcclient::parse_jwks(&keys.jwks(now).to_string())?);
    let token = |aud: &str, sub: &str, email: &str| {
        let mut claims = serde_json::json!({
            "aud": [aud], "exp": now + 24 * 3600, "iat": now, "nbf": now,
            "iss": DEV_ACCESS_TEAM, "type": "app", "sub": sub, "country": "US"
        });
        if !email.is_empty() {
            claims["email"] = serde_json::json!(email);
        }
        keys.sign(None, &claims)
    };
    let tokens = serde_json::json!({
        "panel": {
            "ida": token(DEV_PANEL_AUD, "dev-ida", "ida@example.com")?,
            "ben": token(DEV_PANEL_AUD, "dev-ben", "ben@example.com")?,
            "service": token(DEV_PANEL_AUD, "", "")?,
        },
        "portal": {
            "ida": token(DEV_PORTAL_AUD, "dev-ida", "ida@example.com")?,
            "ben": token(DEV_PORTAL_AUD, "dev-ben", "ben@example.com")?,
        },
    });
    let path = dir.join("access-tokens.json");
    files::write_private(&path, tokens.to_string().as_bytes())?;
    println!(
        "dev-server: Cloudflare Access is in front; tokens in {}",
        path.display()
    );
    Ok(true)
}

/// The panel's and the portal's passkey relying parties at `reach`. At
/// localhost, `OCPANEL_DEV_NO_PASSKEYS` leaves both without passkeys, as at
/// an IP address, and `OCPANEL_DEV_PORTAL_OFF` turns the portal off.
fn relying_parties(
    reach: &Reach,
) -> (
    Result<passkey::RelyingParty, passkey::Unavailable>,
    Result<passkey::RelyingParty, passkey::Unavailable>,
) {
    let timeout = Duration::from_secs(300);
    match reach {
        Reach::Local { .. } if std::env::var_os("OCPANEL_DEV_NO_PASSKEYS").is_some() => (
            Err(passkey::Unavailable::IpAddress),
            Err(passkey::Unavailable::IpAddress),
        ),
        Reach::Local { port } => (
            passkey::local_relying_party(passkey::PANEL_NAME, *port, timeout),
            match (
                std::env::var_os("OCPANEL_DEV_PORTAL_OFF"),
                port.checked_add(1),
            ) {
                (None, Some(portal)) => {
                    passkey::local_relying_party(passkey::PORTAL_NAME, portal, timeout)
                }
                (Some(_), _) | (None, None) => Err(passkey::Unavailable::PortalOff),
            },
        ),
        Reach::Public { panel, portal } => {
            let party = |name: &str, host: &str| {
                let site = config::Site {
                    host: &Host::Name(host.to_owned()),
                    port: 443,
                    public_url: None,
                };
                passkey::relying_party(name, &site, timeout)
            };
            (
                party(passkey::PANEL_NAME, panel),
                party(passkey::PORTAL_NAME, portal),
            )
        }
    }
}

async fn bind_local(port: u16) -> Result<TcpListener, String> {
    TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .map_err(|error| format!("port {port} could not be bound: {error}"))
}

/// Serves plain HTTP connections to `router` for as long as the process runs.
async fn serve_plain(listener: TcpListener, router: Router) {
    loop {
        let (stream, address) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                eprintln!("ocpanel dev-server: a connection could not be accepted: {error}");
                continue;
            }
        };
        let peer = Peer(server::canonical(address.ip()));
        let service = TowerToHyperService::new(router.clone().layer(Extension(peer)));
        tokio::spawn(async move {
            if let Err(error) = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await
            {
                eprintln!("ocpanel dev-server: a connection failed: {error}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Settings page needs a line for each of its settings, as the
    /// entrypoint writes one for each.
    #[test]
    fn the_sample_record_has_a_line_for_every_setting() {
        for spec in crate::server_settings::SPECS {
            assert!(
                SAMPLE_SETTINGS_STATE
                    .lines()
                    .any(|line| line.split('\t').next() == Some(spec.name)),
                "{}",
                spec.name
            );
        }
    }
}
