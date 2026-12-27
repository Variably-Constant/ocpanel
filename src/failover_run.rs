//! The helper's failover threads: the failover port, where the helper
//! replies to the other members' requests; the beat, which makes this
//! server's own exchanges every few seconds; the copies of the other
//! servers' VPN sessions; and the status port on 127.0.0.1, which tells a
//! keepalived beside the container this server's role.

use std::any::Any;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::clock;
use crate::config::FailoverSettings;
use crate::console::{log_note, log_warn};
use crate::exclusive::Exclusive;
use crate::member_slots::{Slot, Slots};
use crate::peer::{self, Incoming, Seen, Sessions};
use crate::serverconf::ServerConfig;
use crate::service::{Heard, Service, SessionSources};
use crate::session_copies::{self, Copies, Saved};

/// The VPN sessions this server saves, for the other servers.
struct OwnSessions {
    /// ocserv's configuration, which names the directory they are in.
    config: PathBuf,
    saved: Exclusive<Saved>,
}

impl OwnSessions {
    /// What changed in them since `seen`, for the server whose certificate
    /// has `fingerprint`.
    fn since(
        &self,
        service: &Exclusive<Service>,
        fingerprint: Option<&str>,
        seen: &Seen,
        now: u64,
    ) -> Result<Sessions, String> {
        service
            .claim()
            .map_err(unusable)?
            .may_copy_sessions(fingerprint)?;
        let dir = directory(&self.config, session_copies::OWN_OPTION)?;
        let mut saved = self.saved.claim().map_err(unusable)?;
        saved.since(dir.as_deref(), seen, now)
    }
}

/// The directory `option` names in ocserv's configuration at `config`; none
/// when no line gives it.
fn directory(config: &Path, option: &str) -> Result<Option<PathBuf>, String> {
    Ok(ServerConfig::read(config)?
        .last(&[option])
        .map(PathBuf::from))
}

/// Starts the failover threads. Each member keeps a few connections open at
/// a time, so the failover port closes the ones past
/// `settings.max_connections` without a reply, as it does those for which
/// [`Slots`] has no room, and a flood from elsewhere uses up neither the
/// helper's threads nor the members' share of the port. `ocserv_config` is
/// ocserv's configuration, and `data_dir` the panel's own directory.
pub fn start(
    service: &Arc<Exclusive<Service>>,
    settings: &FailoverSettings,
    ocserv_config: &Path,
    data_dir: &Path,
) -> Result<(), String> {
    let status =
        TcpListener::bind((Ipv4Addr::LOCALHOST, settings.status_port)).map_err(|error| {
            format!(
                "the failover status port 127.0.0.1:{} could not be opened: {error}",
                settings.status_port
            )
        })?;
    let listened = Arc::clone(service);
    let port = settings.port;
    let most = settings.max_connections;
    let every = settings.timings.beat();
    let own = Arc::new(OwnSessions {
        config: ocserv_config.to_owned(),
        saved: Exclusive::new(Saved::new()?),
    });
    thread::Builder::new()
        .name("failover".to_owned())
        .spawn(move || listen(&listened, &own, port, most, every))
        .map_err(|error| format!("the failover port's thread could not start: {error}"))?;
    let beaten = Arc::clone(service);
    thread::Builder::new()
        .name("failover-beat".to_owned())
        .spawn(move || beat(&beaten, every))
        .map_err(|error| format!("the failover beat's thread could not start: {error}"))?;
    let copied = Arc::clone(service);
    let config = ocserv_config.to_owned();
    let usual = data_dir.join(session_copies::PEER_DIR);
    thread::Builder::new()
        .name("failover-sessions".to_owned())
        .spawn(move || copy_sessions(&copied, &config, &usual, every))
        .map_err(|error| format!("the thread that copies sessions could not start: {error}"))?;
    let serving = Arc::clone(service);
    thread::Builder::new()
        .name("failover-status".to_owned())
        .spawn(move || serve_status(&status, &serving))
        .map_err(|error| format!("the failover status port's thread could not start: {error}"))?;
    Ok(())
}

fn unusable(broken: impl std::fmt::Display) -> String {
    format!("the helper's state is unusable after a failure: {broken}")
}

/// Opens the failover port once this server is in a cluster, looking every
/// beat of `every` seconds, and serves each connection on a thread of its
/// own, at most `most` at once.
fn listen(
    service: &Arc<Exclusive<Service>>,
    own: &Arc<OwnSessions>,
    port: u16,
    most: usize,
    every: u64,
) {
    loop {
        match service.claim() {
            Ok(service) if service.failover_listener().is_some() => break,
            Ok(_outside) => {}
            Err(broken) => {
                log_warn!(
                    "failover",
                    "the failover port cannot open: {}",
                    unusable(broken)
                );
            }
        }
        thread::sleep(Duration::from_secs(every));
    }
    let listener = match bind(port) {
        Ok(listener) => listener,
        Err(error) => {
            log_warn!("failover", "{error}");
            return;
        }
    };
    log_note!("failover", "failover port {port} open");
    let mut slots = Slots::new(most, every);
    for connection in listener.incoming() {
        let stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                log_warn!(
                    "failover",
                    "a failover connection could not be accepted: {error}"
                );
                continue;
            }
        };
        let from = match stream.peer_addr() {
            Ok(address) => plain(address.ip()),
            Err(error) => {
                log_warn!("failover", "a failover connection has no address: {error}");
                continue;
            }
        };
        let Some(slot) = slots.take(from, Instant::now()) else {
            continue;
        };
        let service = Arc::clone(service);
        let own = Arc::clone(own);
        let started = thread::Builder::new()
            .name("failover-connection".to_owned())
            .spawn(move || serve(stream, from, &slot, &service, &own, every));
        if let Err(error) = started {
            log_warn!(
                "failover",
                "a failover connection's thread could not start: {error}"
            );
        }
    }
}

/// The failover port on every address, IPv6 and IPv4 alike, or on every
/// IPv4 address where the container has no IPv6.
pub fn bind(port: u16) -> Result<TcpListener, String> {
    match TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)) {
        Ok(listener) => Ok(listener),
        Err(six) => TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).map_err(|four| {
            format!("the failover port {port} could not be opened: {six}; on IPv4 alone: {four}")
        }),
    }
}

/// An address as a member reports it: an IPv4 address that connected to an IPv6
/// socket is written as itself.
pub fn plain(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(six) => match six.to_ipv4_mapped() {
            Some(four) => IpAddr::V4(four),
            None => IpAddr::V6(six),
        },
        IpAddr::V4(four) => IpAddr::V4(four),
    }
}

/// Replies to one request on the failover port, on a connection that came
/// from `from` and has `slot`, waiting on it as a beat of `every` seconds
/// allows, with the settings this server replies with as they stand when the
/// connection comes. What changed in its sessions, `own`, is read without the
/// service, whose other work goes on meanwhile.
fn serve(
    stream: TcpStream,
    from: IpAddr,
    slot: &Slot,
    service: &Exclusive<Service>,
    own: &OwnSessions,
    every: u64,
) {
    let config = match service.claim() {
        Ok(service) => service.failover_listener(),
        Err(broken) => {
            log_warn!("failover", "{}", unusable(broken));
            return;
        }
    };
    let Some(config) = config else {
        log_warn!(
            "failover",
            "a failover connection from {from} came while this server is in no cluster"
        );
        return;
    };
    let mut incoming = match Incoming::accept(&config, stream, every) {
        Ok(incoming) => incoming,
        Err(error) => {
            log_warn!("failover", "a failover connection from {from}: {error}");
            return;
        }
    };
    let fingerprint = incoming.fingerprint();
    let member = match service.claim() {
        Ok(service) => service.knows_member(fingerprint.as_deref()),
        Err(broken) => {
            log_warn!("failover", "{}", unusable(broken));
            return;
        }
    };
    if member {
        slot.is_a_members();
    }
    let request = match incoming.request(member) {
        Ok(request) => request,
        Err(error) => {
            log_warn!("failover", "a failover request from {from}: {error}");
            return;
        }
    };
    let reply = match clock::now() {
        Err(error) => peer::Reply::Refused { reason: error },
        Ok(now) => match request {
            peer::Request::Sessions(seen) => {
                match own.since(service, fingerprint.as_deref(), &seen, now) {
                    Ok(sessions) => peer::Reply::Sessions(Box::new(sessions)),
                    Err(reason) => peer::Reply::Refused { reason },
                }
            }
            request => match service.claim() {
                Ok(mut service) => {
                    service.failover_reply(fingerprint.as_deref(), from, request, now)
                }
                Err(broken) => peer::Reply::Refused {
                    reason: unusable(broken),
                },
            },
        },
    };
    if let Err(error) = incoming.reply(&reply) {
        log_warn!("failover", "the reply to {from} could not be sent: {error}");
    }
}

/// Makes this server's exchanges every beat of `every` seconds. A failure
/// is written to standard error when it is new, and again once the
/// exchanges go well.
fn beat(service: &Arc<Exclusive<Service>>, every: u64) {
    let mut last: Option<String> = None;
    loop {
        thread::sleep(Duration::from_secs(every));
        match beat_once(service, every) {
            Ok(()) => {
                if last.take().is_some() {
                    log_note!("failover", "every member replied this beat");
                }
            }
            Err(problem) => {
                if last.as_deref() != Some(problem.as_str()) {
                    log_warn!("failover", "{problem}");
                }
                last = Some(problem);
            }
        }
    }
}

/// One beat: what to send is chosen with the service claimed, sent with it
/// released, each exchange on its own thread, and what came back taken
/// with it claimed again.
fn beat_once(service: &Exclusive<Service>, every: u64) -> Result<(), String> {
    let now = clock::now()?;
    let planned = match service.claim() {
        Ok(mut service) => service.failover_beat(now)?,
        Err(broken) => return Err(unusable(broken)),
    };
    let Some(beat) = planned else {
        return Ok(());
    };
    let client = &beat.client;
    let heard = thread::scope(|scope| {
        let handles: Vec<_> = beat
            .exchanges
            .into_iter()
            .map(|exchange| {
                scope.spawn(move || {
                    let reply = peer::exchange(
                        client,
                        &exchange.to.address,
                        Some(&exchange.accept),
                        &exchange.request,
                        every,
                    );
                    Heard { exchange, reply }
                })
            })
            .collect();
        let mut heard = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(one) => heard.push(one),
                Err(panic) => {
                    return Err(format!(
                        "a failover exchange stopped: {}",
                        panic_text(panic.as_ref())
                    ));
                }
            }
        }
        Ok(heard)
    })?;
    let now = clock::now()?;
    match service.claim() {
        Ok(mut service) => service.failover_heard(heard, now),
        Err(broken) => Err(unusable(broken)),
    }
}

/// Copies what changed in the other servers' VPN sessions every beat of
/// `every` seconds, and gives the Failover page how that went. `config` is
/// ocserv's configuration, and `usual` where the copies are unless it names
/// another directory.
fn copy_sessions(service: &Exclusive<Service>, config: &Path, usual: &Path, every: u64) {
    let mut copies = Copies::default();
    let mut shown = BTreeMap::new();
    let mut last: Option<String> = None;
    loop {
        thread::sleep(Duration::from_secs(every));
        let copied = copy_once(service, &mut copies, config, usual, every);
        if let Err(problem) = &copied
            && last.as_ref() != Some(problem)
        {
            log_warn!(
                "failover",
                "the copies of the other servers' VPN sessions: {problem}"
            );
        }
        last = copied.err();
        let outcomes = copies.outcomes();
        if outcomes != shown {
            match service.claim() {
                Ok(mut service) => service.sessions_copied(outcomes.clone()),
                Err(broken) => log_warn!("failover", "{}", unusable(broken)),
            }
            shown = outcomes;
        }
    }
}

/// One beat of the copies: the servers are chosen with the service claimed,
/// and their replies, which come on a thread for each, are written with it
/// released. While ocserv's configuration has no directory for copies, or
/// this server is in no cluster, there are none.
fn copy_once(
    service: &Exclusive<Service>,
    copies: &mut Copies,
    config: &Path,
    usual: &Path,
    every: u64,
) -> Result<(), String> {
    let now = clock::now()?;
    let sources = service.claim().map_err(unusable)?.session_sources();
    let named = directory(config, session_copies::PEER_OPTION)?;
    let (Some(SessionSources { client, servers }), Some(dir)) = (sources, &named) else {
        *copies = Copies::default();
        return session_copies::clear_others(named.as_deref().unwrap_or(usual), &[]);
    };
    let names: Vec<&str> = servers
        .iter()
        .map(|(server, _accept)| server.name.as_str())
        .collect();
    let due = copies.due(&names, now);
    let tidied = copies.tidy(dir, now);
    let replies = thread::scope(|scope| {
        let mut handles = Vec::new();
        for (name, seen) in due {
            let Some((server, accept)) =
                servers.iter().find(|(server, _accept)| server.name == name)
            else {
                continue;
            };
            let client = &client;
            handles.push(scope.spawn(move || {
                let request = peer::Request::Sessions(seen);
                let reply = peer::exchange(client, &server.address, Some(accept), &request, every);
                (name, reply)
            }));
        }
        let mut replies = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(reply) => replies.push(reply),
                Err(panic) => {
                    return Err(format!(
                        "a request for sessions stopped: {}",
                        panic_text(panic.as_ref())
                    ));
                }
            }
        }
        Ok(replies)
    })?;
    let now = clock::now()?;
    for (name, reply) in replies {
        match copies.take(dir, &name, reply, every, now) {
            Some(Err(problem)) => log_warn!(
                "failover",
                "the VPN sessions of {name} were not copied: {problem}"
            ),
            Some(Ok(())) => log_note!("failover", "the VPN sessions of {name} are copied again"),
            None => {}
        }
    }
    tidied
}

/// What a thread that panicked said.
fn panic_text(payload: &(dyn Any + Send)) -> String {
    match payload.downcast_ref::<&str>() {
        Some(text) => (*text).to_owned(),
        None => match payload.downcast_ref::<String>() {
            Some(text) => text.clone(),
            None => "it said nothing".to_owned(),
        },
    }
}

/// Replies to each connection to the status port with this server's role and
/// a newline: primary, replica or none.
fn serve_status(listener: &TcpListener, service: &Exclusive<Service>) {
    for connection in listener.incoming() {
        let mut stream = match connection {
            Ok(stream) => stream,
            Err(error) => {
                log_warn!(
                    "failover",
                    "a status connection could not be accepted: {error}"
                );
                continue;
            }
        };
        let role = match (clock::now(), service.claim()) {
            (Ok(now), Ok(service)) => service.status_role(now),
            (Err(error), _) => {
                log_warn!("failover", "the status port cannot tell the role: {error}");
                "none"
            }
            (_, Err(broken)) => {
                log_warn!("failover", "{}", unusable(broken));
                "none"
            }
        };
        if let Err(error) = stream.write_all(format!("{role}\n").as_bytes()) {
            log_warn!(
                "failover",
                "the role could not be sent to a status connection: {error}"
            );
        }
    }
}
