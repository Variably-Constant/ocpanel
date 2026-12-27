//! The development server's IPsec tunnels: one that is up, one whose gateway
//! does not respond and one that waits for its gateway, and a stand-in for
//! the thread that keeps tunnels up, with which any other tunnel comes up by
//! itself.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

use crate::clock;
use crate::exclusive::Exclusive;
use crate::extras::Context;
use crate::ipsec::{Connected, FILE, Form, GatewayForm, Maker, SignInForm, State, Suite, Tunnels};
use crate::net::Network;
use crate::pki::{Graded, Standing};
use crate::service::{Service, TunnelReport};

/// The IDs the samples get, in the order they are made.
const OFFICE: u32 = 1;
const CLOUD: u32 = 2;
const WAREHOUSE: u32 = 3;

/// The CA of the warehouse's gateway, made for the sample.
fn gateway_ca(now: u64) -> Result<String, String> {
    let mut params = crate::pki::params(Vec::new())?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Warehouse firewall CA");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    crate::pki::dated(&mut params, now, 3 * 365 * 86_400)?;
    let key = crate::pki::new_key(crate::config::KeyType::P384)?;
    match params.self_signed(&key) {
        Ok(ca) => Ok(ca.pem()),
        Err(error) => Err(format!("the sample gateway's CA: {error}")),
    }
}

/// The sample tunnels, kept in `dir`.
pub fn sample_tunnels(dir: &Path, now: u64) -> Result<Tunnels, String> {
    let mut tunnels = Tunnels::open(&dir.join(FILE))?;
    let at = |address: &str, id: &str| GatewayForm {
        address: address.to_owned(),
        id: id.to_owned(),
        key: None,
    };
    let forms = [
        Form {
            name: "Head office".to_owned(),
            maker: Maker::Fortigate,
            first: at("203.0.113.20", ""),
            networks: "10.40.0.0/16\n10.41.0.0/16".to_owned(),
            ..Form::default()
        },
        Form {
            name: "Cloud network".to_owned(),
            maker: Maker::Aws,
            first: at("198.51.100.11", ""),
            second: at("198.51.100.12", ""),
            networks: "10.50.0.0/16".to_owned(),
            ..Form::default()
        },
        Form {
            name: "Warehouse".to_owned(),
            maker: Maker::Pfsense,
            first: at("", "warehouse.example.com"),
            networks: "10.60.0.0/24".to_owned(),
            local_id: "vpn.example.com".to_owned(),
            sign_in: SignInForm::Made {
                gateway_ca: gateway_ca(now)?,
            },
            gateway_starts: true,
            ..Form::default()
        },
    ];
    let pool = Network::parse("192.168.255.0/24")?;
    for form in forms {
        let context = Context {
            pool: Some(&pool),
            pool6: None,
            group_pools: &[],
            published: &tunnels.published(None),
            local: &[],
        };
        let added = now - 20 * 86_400;
        let draft = tunnels.draft(&form, None, &context, "alex", added)?;
        let draft = draft.ok_or_else(|| format!("the sample tunnel {} is missing", form.name))?;
        tunnels.put(draft.tunnel)?;
    }
    Ok(tunnels)
}

/// How a tunnel stands that is up since `since` with the gateway at `there`.
fn up(since: u64, there: &str, translated: bool, bytes: (u64, u64)) -> State {
    let hybrid = Graded {
        label: "P-384 with ML-KEM-768".to_owned(),
        standing: Standing::PostQuantum,
    };
    State::Up(Box::new(Connected {
        since,
        gateway: 0,
        here: "192.0.2.10".to_owned(),
        there: there.to_owned(),
        local_id: "192.0.2.10".to_owned(),
        remote_id: there.to_owned(),
        translated,
        first: Suite {
            cipher: "AES-256-GCM".to_owned(),
            exchange: Some(hybrid.clone()),
        },
        second: Suite {
            cipher: "AES-256-GCM".to_owned(),
            exchange: Some(hybrid),
        },
        bytes_in: bytes.0,
        bytes_out: bytes.1,
    }))
}

/// How the tunnels of `service` stand at `now`, on a server that started at
/// `started`: the samples as they are, and any other up.
fn report(service: &Service, started: u64, now: u64) -> Result<TunnelReport, String> {
    let mut states = BTreeMap::new();
    let wanted = service.wanted_tunnels()?;
    for tunnel in wanted.tunnels {
        let there = match tunnel.gateways.first() {
            Some(gateway) if gateway.address.is_empty() => "198.51.100.77",
            Some(gateway) => gateway.address.as_str(),
            None => "198.51.100.77",
        };
        let state = match tunnel.id {
            OFFICE => {
                let seconds = now.saturating_sub(started);
                let bytes = (
                    48_318_382_080 + seconds * 91_500,
                    7_516_192_768 + seconds * 14_200,
                );
                up(started - 3 * 86_400 - 4 * 3_600, there, true, bytes)
            }
            CLOUD => State::Down {
                since: started - 420,
                why: Some("the gateway does not respond on UDP ports 500 and 4500".to_owned()),
            },
            WAREHOUSE => State::Down {
                since: started - 86_400,
                why: None,
            },
            _added => up(tunnel.added, there, true, (0, 0)),
        };
        states.insert(tunnel.id, state);
    }
    Ok(TunnelReport {
        own: Some(std::net::IpAddr::from([192, 0, 2, 10])),
        states: Ok(states),
        blocked: wanted.blocked,
    })
}

/// Tells `service` how its tunnels stand, as at the start of a server that
/// has been running for a while.
pub fn stand(service: &mut Service, now: u64) -> Result<(), String> {
    let found = report(service, now, now)?;
    service.note_tunnels(found, now);
    Ok(())
}

/// Stands in for the thread that keeps the tunnels up: it looks every few
/// seconds and whenever it is woken.
pub fn keep_standing(service: &Exclusive<Service>, woken: &Receiver<()>, started: u64) {
    loop {
        match woken.recv_timeout(Duration::from_secs(3)) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        let noted = clock::now().and_then(|now| match service.claim() {
            Ok(mut service) => {
                let found = report(&service, started, now)?;
                service.note_tunnels(found, now);
                Ok(())
            }
            Err(broken) => Err(format!("the service is unusable after a failure: {broken}")),
        });
        if let Err(error) = noted {
            crate::console::log_warn!("dev-server", "IPsec tunnels: {error}");
        }
    }
}
