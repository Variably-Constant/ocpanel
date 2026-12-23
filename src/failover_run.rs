//! The helper's failover threads: the failover port, where the helper
//! replies to the other members' requests; the beat, which makes this
//! server's own exchanges every few seconds; and the status port on
//! 127.0.0.1, which tells a keepalived beside the container this
//! server's role.

use std::any::Any;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::clock;
use crate::config::FailoverSettings;
use crate::console::{log_note, log_warn};
use crate::exclusive::Exclusive;
use crate::peer::{self, Incoming};
use crate::service::{Heard, Service};

/// Starts the failover threads. Each member keeps one or two connections
/// open at a time, so the failover port closes the ones past
/// `settings.max_connections` without a reply, and a flood from elsewhere
/// cannot use up the helper's threads.
pub fn start(service: &Arc<Exclusive<Service>>, settings: &FailoverSettings) -> Result<(), String> {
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
    thread::Builder::new()
        .name("failover".to_owned())
        .spawn(move || listen(&listened, port, most, every))
        .map_err(|error| format!("the failover port's thread could not start: {error}"))?;
    let beaten = Arc::clone(service);
    thread::Builder::new()
        .name("failover-beat".to_owned())
        .spawn(move || beat(&beaten, every))
        .map_err(|error| format!("the failover beat's thread could not start: {error}"))?;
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
fn listen(service: &Arc<Exclusive<Service>>, port: u16, most: usize, every: u64) {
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
    let open = Arc::new(AtomicUsize::new(0));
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
        if open.load(Ordering::SeqCst) >= most {
            continue;
        }
        open.fetch_add(1, Ordering::SeqCst);
        let service = Arc::clone(service);
        let counted = Arc::clone(&open);
        let started = thread::Builder::new()
            .name("failover-connection".to_owned())
            .spawn(move || {
                serve(stream, &service, every);
                counted.fetch_sub(1, Ordering::SeqCst);
            });
        if let Err(error) = started {
            open.fetch_sub(1, Ordering::SeqCst);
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

/// An address as a member reports it: an IPv4 address that reached an IPv6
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

/// Replies to one request on the failover port, waiting on it as a beat of
/// `every` seconds allows, with the settings this server replies with as
/// they stand when the connection comes.
fn serve(stream: TcpStream, service: &Exclusive<Service>, every: u64) {
    let from = match stream.peer_addr() {
        Ok(address) => plain(address.ip()),
        Err(error) => {
            log_warn!("failover", "a failover connection has no address: {error}");
            return;
        }
    };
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
    let request = match incoming.request() {
        Ok(request) => request,
        Err(error) => {
            log_warn!("failover", "a failover request from {from}: {error}");
            return;
        }
    };
    let reply = match clock::now() {
        Err(error) => peer::Reply::Refused { reason: error },
        Ok(now) => match service.claim() {
            Ok(mut service) => service.failover_reply(fingerprint.as_deref(), from, request, now),
            Err(broken) => peer::Reply::Refused {
                reason: unusable(broken),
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

/// One beat: what to send is chosen holding the service, sent with it
/// released, each exchange on its own thread, and what came back taken
/// holding it again.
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
