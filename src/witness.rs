//! `ocpanel witness`: a cluster's witness, the whole of a container started
//! with FAILOVER_ROLE=witness or of the ocpanel-witness service on a plain
//! host, where it stays off while ocpanel's server is installed beside it,
//! since the server takes precedence. It keeps no shared file. It replies to each
//! server's status every beat, keeping when it last heard from each, and
//! grants a term to a server whose primary is lost, so a broken link
//! between two servers never makes two primaries. It keeps the term it
//! granted on disk and the member list as the primary last sent it.

use std::collections::BTreeMap;
use std::net::{IpAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use rustls::ServerConfig;

use crate::cluster::{self, Cluster};
use crate::config::WitnessSettings;
use crate::console::{log_note, log_warn};
use crate::exclusive::Exclusive;
use crate::failover::{Kind, Witness};
use crate::failover_run::{bind, plain};
use crate::member_slots::{Slot, Slots};
use crate::peer::{self, Incoming, Reply, Request};
use crate::{clock, replica};

/// Where ocpanel's server service is defined once it is installed on a plain
/// host: the packages' systemd unit, the release archive's, and the OpenRC
/// service.
const SERVER_SERVICES: [&str; 3] = [
    "/usr/lib/systemd/system/ocpanel.service",
    "/etc/systemd/system/ocpanel.service",
    "/etc/init.d/ocpanel",
];

/// What the witness says when ocpanel's server on the same host keeps it
/// off.
pub const STANDS_DOWN: &str = "ocpanel's server is installed on this host and takes \
                               precedence, so the witness stays off. Run the witness on \
                               another host.";

/// Why the witness stays off here, if it does: ocpanel's server is
/// installed beside it on a plain host. Never in the image.
pub fn stands_down_here() -> Option<&'static str> {
    stands_down(!peer::image_version().is_empty(), &SERVER_SERVICES)
}

/// [`STANDS_DOWN`] outside the image when any of `services` exists.
fn stands_down(in_image: bool, services: &[&str]) -> Option<&'static str> {
    match !in_image && services.iter().any(|service| Path::new(service).exists()) {
        true => Some(STANDS_DOWN),
        false => None,
    }
}

/// The witness's record and its place in the cluster, shared by its
/// connections, with the settings it replies to them with and what makes its
/// certificates.
struct Standing {
    cluster: Cluster,
    witness: Witness,
    config: Arc<ServerConfig>,
    certificates: cluster::System,
    /// The last refusal written to standard output for each server, so a
    /// server that sends a request every beat is not logged every beat.
    refused: BTreeMap<String, String>,
}

impl Standing {
    /// Whether the certificate with `fingerprint` is one of a member of the
    /// cluster.
    fn knows_member(&self, fingerprint: Option<&str>) -> bool {
        fingerprint.is_some_and(|fingerprint| self.cluster.member_with(fingerprint).is_some())
    }
}

/// Joins the cluster when the witness is in none, then replies on the
/// failover port until the container stops.
pub fn run() -> Result<(), String> {
    if let Some(reason) = stands_down_here() {
        log_note!("witness", "{reason}");
        return Ok(());
    }
    let settings = WitnessSettings::from_env(|name| std::env::var_os(name))
        .map_err(|error| error.to_string())?;
    let failover = &settings.failover;
    let cluster = match Cluster::open(&settings.data_dir)? {
        Some(cluster) if cluster.state.kind == Kind::Witness => cluster,
        Some(cluster) => {
            return Err(format!(
                "{} contains a server's failover state, which the witness cannot use",
                cluster.dir().display()
            ));
        }
        None => match &failover.join {
            Some(join) => {
                let cluster = replica::join(
                    &settings.data_dir,
                    Kind::Witness,
                    failover,
                    join,
                    &mut cluster::System {
                        key_type: failover.key_type,
                    },
                )?;
                log_note!(
                    "witness",
                    "{} joined the cluster of {}",
                    failover.name,
                    join.primary
                );
                cluster
            }
            None => {
                return Err(
                    "the witness is in no cluster: set FAILOVER_PRIMARY and FAILOVER_JOIN_TOKEN \
                     from a join token made for the witness on the primary's Failover page"
                        .to_owned(),
                );
            }
        },
    };
    let config = peer::listener_config(&cluster.identity()?)?;
    let listener = bind(failover.port)?;
    log_note!(
        "witness",
        "{} listens on port {}, in term {} with the primary {}",
        cluster.state.name,
        failover.port,
        cluster.state.term.number,
        cluster.state.term.primary
    );
    let witness = Witness::new(cluster.state.term.clone(), clock::now()?, failover.timings);
    let standing = Arc::new(Exclusive::new(Standing {
        cluster,
        witness,
        config,
        certificates: cluster::System {
            key_type: failover.key_type,
        },
        refused: BTreeMap::new(),
    }));
    let beat = failover.timings.beat();
    let mut slots = Slots::new(failover.max_connections, beat);
    for connection in listener.incoming() {
        let stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                log_warn!("witness", "a connection could not be accepted: {error}");
                continue;
            }
        };
        let from = match stream.peer_addr() {
            Ok(address) => plain(address.ip()),
            Err(error) => {
                log_warn!("witness", "a connection has no address: {error}");
                continue;
            }
        };
        let Some(slot) = slots.take(from, Instant::now()) else {
            continue;
        };
        let standing = Arc::clone(&standing);
        let started = thread::Builder::new()
            .name("witness-connection".to_owned())
            .spawn(move || serve(stream, from, &slot, &standing, beat));
        if let Err(error) = started {
            log_warn!("witness", "a connection's thread could not start: {error}");
        }
    }
    Ok(())
}

/// Replies to one connection, which came from `from` and has `slot`, with the
/// settings the witness replies with as they stand when it comes.
fn serve(stream: TcpStream, from: IpAddr, slot: &Slot, standing: &Exclusive<Standing>, beat: u64) {
    let config = match standing.claim() {
        Ok(standing) => Arc::clone(&standing.config),
        Err(broken) => {
            log_warn!(
                "witness",
                "the witness's state is unusable after a failure: {broken}"
            );
            return;
        }
    };
    let mut incoming = match Incoming::accept(&config, stream, beat) {
        Ok(incoming) => incoming,
        Err(error) => {
            log_warn!("witness", "a connection from {from}: {error}");
            return;
        }
    };
    let fingerprint = incoming.fingerprint();
    let member = match standing.claim() {
        Ok(standing) => standing.knows_member(fingerprint.as_deref()),
        Err(broken) => {
            log_warn!(
                "witness",
                "the witness's state is unusable after a failure: {broken}"
            );
            return;
        }
    };
    if member {
        slot.is_a_members();
    }
    let request = match incoming.request(member) {
        Ok(request) => request,
        Err(error) => {
            log_warn!("witness", "a request from {from}: {error}");
            return;
        }
    };
    let reply = match (clock::now(), standing.claim()) {
        (Ok(now), Ok(mut standing)) => {
            match reply_to(&mut standing, fingerprint.as_deref(), request, now) {
                Ok(reply) => reply,
                Err(error) => {
                    log_warn!("witness", "a request from {from} failed: {error}");
                    Reply::Refused { reason: error }
                }
            }
        }
        (Err(error), _) => Reply::Refused { reason: error },
        (Ok(_), Err(broken)) => Reply::Refused {
            reason: format!("the witness's state is unusable after a failure: {broken}"),
        },
    };
    if let Err(error) = incoming.reply(&reply) {
        log_warn!("witness", "the reply to {from} could not be sent: {error}");
    }
}

fn refused(reason: &str) -> Reply {
    Reply::Refused {
        reason: reason.to_owned(),
    }
}

/// What the witness replies to `request` from the member whose certificate
/// has `fingerprint`: a status, or a grant.
fn reply_to(
    standing: &mut Standing,
    fingerprint: Option<&str>,
    request: Request,
    now: u64,
) -> Result<Reply, String> {
    let Some(fingerprint) = fingerprint else {
        return Ok(refused(
            "the witness takes no join; a member joins through the primary",
        ));
    };
    let Some(server) = standing.cluster.member_with(fingerprint).cloned() else {
        return Ok(refused("no member of the cluster has this certificate"));
    };
    if server.kind != Kind::Server {
        return Ok(refused("only a server talks to the witness"));
    }
    match request {
        Request::Status {
            term,
            digest,
            members,
        } => {
            let before = standing.witness.term.clone();
            standing.witness.status(&server.name, &term, &digest, now);
            if standing.witness.term != before {
                standing.cluster.state.term = standing.witness.term.clone();
                standing.cluster.save_state()?;
                log_note!(
                    "witness",
                    "term {} from {}; its primary is {}",
                    standing.witness.term.number,
                    server.name,
                    standing.witness.term.primary
                );
            }
            if server.name == standing.witness.term.primary
                && !members.is_empty()
                && members != standing.cluster.members
            {
                standing.cluster.members = members;
                standing.cluster.save_members()?;
            }
            let primary = &standing.witness.term.primary;
            let primary_silent = standing
                .witness
                .heard
                .get(primary)
                .map(|heard| now.saturating_sub(heard.at));
            Ok(Reply::Status {
                term: standing.witness.term.clone(),
                primary_silent,
            })
        }
        Request::Grant { term, ask } => {
            let outcome = standing.witness.grant(&server.name, term, &ask, now);
            grant_reply(standing, &server.name, outcome)
        }
        Request::Renew {
            term,
            replacement,
            certificate,
            stage,
        } => {
            if term.is_after(&standing.witness.term) {
                standing.witness.term = term.clone();
                standing.cluster.state.term = term;
                standing.cluster.save_state()?;
            }
            if server.name != standing.witness.term.primary {
                return Ok(refused(&format!(
                    "{} is not the primary of term {}, the latest the witness knows",
                    server.name, standing.witness.term.number
                )));
            }
            let Standing {
                cluster,
                certificates,
                config,
                ..
            } = standing;
            let renewed =
                cluster.renew(&replacement, certificate.as_deref(), stage, certificates)?;
            if renewed.changed {
                *config = peer::listener_config(&cluster.identity()?)?;
                let now_stands = match (renewed.settled, renewed.switched) {
                    (true, _) => "trusts only the new failover CA",
                    (false, true) => "presents its certificate from the new failover CA",
                    (false, false) => "trusts the new failover CA beside the old one",
                };
                log_note!("witness", "{} {now_stands}", cluster.state.name);
            }
            Ok(Reply::Renewing {
                request: renewed.request,
                replacement_digest: renewed.replacement_digest,
                switched: renewed.switched,
                settled: renewed.settled,
            })
        }
        Request::Join { .. }
        | Request::Pull(_)
        | Request::HandOver { .. }
        | Request::Sessions(_) => Ok(refused(
            "the witness handles only status, requests for a term and the replacement of the \
             failover CA",
        )),
    }
}

/// The reply to `server`'s request for a term, from the witness's
/// `outcome`; a grant is kept on disk.
fn grant_reply(
    standing: &mut Standing,
    server: &str,
    outcome: Result<crate::failover::Term, String>,
) -> Result<Reply, String> {
    match outcome {
        Ok(granted) => {
            standing.cluster.state.term = granted.clone();
            standing.cluster.save_state()?;
            standing.refused.remove(server);
            log_note!(
                "witness",
                "granted term {} to {}",
                granted.number,
                granted.primary
            );
            Ok(Reply::Granted { term: granted })
        }
        Err(reason) => {
            if standing.refused.get(server) != Some(&reason) {
                log_note!("witness", "refused {server} the next term: {reason}");
                standing.refused.insert(server.to_owned(), reason.clone());
            }
            Ok(Reply::Refused { reason })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    #[test]
    fn the_witness_stays_off_beside_the_server_on_a_plain_host_alone() {
        let dir = TestDir::new();
        let unit = dir.path().join("ocpanel.service");
        std::fs::write(&unit, "[Unit]\n").unwrap();
        let installed = unit.to_str().unwrap();
        let missing = dir.path().join("absent.service");
        let missing = missing.to_str().unwrap();
        assert_eq!(stands_down(false, &[missing, installed]), Some(STANDS_DOWN));
        assert_eq!(stands_down(true, &[installed]), None);
        assert_eq!(stands_down(false, &[missing]), None);
    }
}
