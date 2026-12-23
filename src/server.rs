//! The web process's listeners. Every worker accepts on a socket of its own
//! for each port, the kernel sharing a port's connections among them.
//! Connections from addresses outside the allowed networks are dropped
//! before any TLS; at most MAX_CONNECTIONS are served at once on a port,
//! counted across the workers; the TLS handshake and each request's headers
//! have time limits; everything else is HTTP/1.1 into the app's router, over
//! TLS but on the plain metrics port. A reload replaces a port's certificate
//! and allowed networks from its next connection on, in every worker.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use subetha_core::SwapCell;
use tokio::net::{TcpListener, TcpSocket};
use tokio_rustls::TlsAcceptor;

use crate::net::{self, Network};

/// The most connections served at once on a port, across the workers; more
/// are closed on arrival.
pub const MAX_CONNECTIONS: usize = 256;

/// How many connections a port's socket queues before they are accepted,
/// as mio's listeners queue.
const BACKLOG: u32 = 1024;

/// How long a client has to finish the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a client has to send a request's headers.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// The pause after a failed accept, such as when file descriptors run out.
const ACCEPT_PAUSE: Duration = Duration::from_millis(250);

/// The address a request's connection came from, with an IPv4 address
/// mapped into IPv6 written as IPv4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer(pub IpAddr);

/// The address as IPv4 when it is an IPv4 address mapped into IPv6.
pub fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

/// Binds this worker's socket for the port on every IPv6 and IPv4 address,
/// or on every IPv4 address when the container has no IPv6, shared with the
/// other workers' sockets on the port. Runs inside the worker's runtime.
pub fn bind(port: u16) -> Result<TcpListener, String> {
    match shared(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))) {
        Ok(listener) => Ok(listener),
        Err(v6) => shared(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
            .map_err(|v4| format!("port {port} could not be bound: {v4} (on IPv6: {v6})")),
    }
}

/// A socket listening on `address` that the other workers' sockets on the
/// same address share through SO_REUSEPORT. Elsewhere than Unix, where only
/// the tests bind, it takes neither SO_REUSEADDR nor SO_REUSEPORT.
fn shared(address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = match address {
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
    };
    #[cfg(unix)]
    {
        socket.set_reuseaddr(true)?;
        socket.set_reuseport(true)?;
    }
    socket.bind(address)?;
    socket.listen(BACKLOG)
}

/// What a port serves with: its TLS configuration, none on the plain
/// metrics port, and the networks whose addresses may connect.
pub struct Serving {
    pub tls: Option<Arc<rustls::ServerConfig>>,
    pub allowed: Vec<Network>,
}

/// A port's [`Serving`], shared by the workers that accept on it and the
/// reload that replaces it.
pub type Live = Arc<SwapCell<Serving>>;

/// A [`Live`] that serves with `tls` to `allowed`.
pub fn live(tls: Option<Arc<rustls::ServerConfig>>, allowed: Vec<Network>) -> Live {
    Arc::new(SwapCell::new(Serving { tls, allowed }))
}

/// Has every worker on the port behind `live` serve with `serving` from its
/// next connection on; a connection one took keeps what it started with.
pub fn replace(live: &Live, serving: Serving) {
    live.store(Arc::new(serving));
}

/// The connections served now on one port, counted across the workers.
#[derive(Clone, Default)]
pub struct Slots(Arc<AtomicUsize>);

/// One connection's place among its port's [`Slots`], given back when it
/// drops.
struct Slot(Arc<AtomicUsize>);

impl Slots {
    /// A place for one more connection, while the port serves fewer than
    /// MAX_CONNECTIONS.
    fn take(&self) -> Option<Slot> {
        let mut served = self.0.load(Ordering::Relaxed);
        loop {
            if served >= MAX_CONNECTIONS {
                return None;
            }
            match self.0.compare_exchange_weak(
                served,
                served + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_previous) => return Some(Slot(Arc::clone(&self.0))),
                Err(now) => served = now,
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

/// Serves this worker's connections on `listener` for as long as the
/// worker runs, each with what `live` contains when it arrives: over TLS
/// with its configuration, and in plain HTTP without one. `slots` counts
/// the port's connections across the workers.
pub async fn serve(listener: TcpListener, live: Live, slots: Slots, app: Router) {
    loop {
        let (stream, address) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                crate::console::log_warn!("web", "a connection could not be accepted: {error}");
                tokio::time::sleep(ACCEPT_PAUSE).await;
                continue;
            }
        };
        let peer = canonical(address.ip());
        let tls = {
            let serving = live.load();
            if !net::any_contains(&serving.allowed, peer) {
                continue;
            }
            serving.tls.clone()
        };
        let Some(slot) = slots.take() else {
            continue;
        };
        let acceptor = tls.map(TlsAcceptor::from);
        let app = app.clone();
        tokio::spawn(async move {
            match acceptor {
                Some(acceptor) => {
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => http(tls, app, peer).await,
                        Ok(Err(error)) => {
                            crate::console::log_warn!(
                                "web",
                                "a TLS handshake from {peer} failed: {error}"
                            );
                        }
                        Err(elapsed) => {
                            crate::console::log_warn!(
                                "web",
                                "a TLS handshake from {peer} stopped after {elapsed}"
                            );
                        }
                    }
                }
                None => http(stream, app, peer).await,
            }
            drop(slot);
        });
    }
}

/// Serves one connection's HTTP/1.1 requests into the app; a request the
/// app replies to with 101 Switching Protocols passes the connection on.
async fn http<T>(io: T, app: Router, peer: IpAddr)
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = TowerToHyperService::new(app.layer(Extension(Peer(peer))));
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    if let Err(error) = builder
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades()
        .await
        && !error.is_incomplete_message()
    {
        crate::console::log_warn!("web", "a connection from {peer} failed: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_s_workers_share_one_count_that_stops_at_the_limit() {
        let slots = Slots::default();
        let other_worker = slots.clone();
        let mut taken: Vec<Slot> = (0..MAX_CONNECTIONS)
            .map(|_connection| slots.take().unwrap())
            .collect();
        assert!(other_worker.take().is_none());
        taken.pop();
        assert!(other_worker.take().is_some());
        drop(taken);
        assert_eq!(slots.0.load(Ordering::Relaxed), 0);
    }

    /// A P-384 CA and a certificate it issued for localhost: the chain in
    /// PEM, the certificate's key in PEM, and the CA in DER.
    fn p384_chain() -> (String, String, Vec<u8>) {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_ca_cert_pem(&ca.pem(), &ca_key).unwrap();
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let certificate = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        (
            format!("{}{}", certificate.pem(), ca.pem()),
            key.serialize_pem(),
            ca.der().to_vec(),
        )
    }

    /// Full TLS handshakes a second with a P-384 certificate on one worker
    /// per core, each a thread with a runtime of its own on a socket of its
    /// own, as the web process serves, while as many client threads make
    /// handshakes that resume nothing for 5 s.
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn timing_full_handshakes_per_second() {
        let workers = std::thread::available_parallelism().unwrap().get();
        let (chain, key, ca) = p384_chain();
        let served = crate::tls::server_config(&chain, &key, None).unwrap();
        let everyone = vec![
            Network::parse("0.0.0.0/0").unwrap(),
            Network::parse("::/0").unwrap(),
        ];
        let port_live = live(Some(served), everyone);
        let slots = Slots::default();
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        for _worker in 0..workers {
            let port_live = Arc::clone(&port_live);
            let slots = slots.clone();
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async move {
                    let listener = bind(port).unwrap();
                    serve(listener, port_live, slots, Router::new()).await;
                });
            });
        }
        std::thread::sleep(Duration::from_millis(500));
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(ca))
            .unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.resumption = rustls::client::Resumption::disabled();
        let client = Arc::new(client);
        let window = Duration::from_secs(5);
        let until = std::time::Instant::now() + window;
        let clients: Vec<_> = (0..workers)
            .map(|_client| {
                let client = Arc::clone(&client);
                std::thread::spawn(move || {
                    let mut made = 0u64;
                    while std::time::Instant::now() < until {
                        let mut stream =
                            std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
                        let name = rustls::pki_types::ServerName::try_from("localhost".to_owned())
                            .unwrap();
                        let mut connection =
                            rustls::ClientConnection::new(Arc::clone(&client), name).unwrap();
                        while connection.is_handshaking() {
                            connection.complete_io(&mut stream).unwrap();
                        }
                        while connection.wants_write() {
                            connection.write_tls(&mut stream).unwrap();
                        }
                        made += 1;
                    }
                    made
                })
            })
            .collect();
        let made: u64 = clients
            .into_iter()
            .map(|client| client.join().unwrap())
            .sum();
        println!(
            "full handshakes on {workers} workers: {:.0}/s ({made} in {} s, {workers} clients)",
            made as f64 / window.as_secs_f64(),
            window.as_secs()
        );
    }

    #[test]
    fn mapped_ipv4_is_written_as_ipv4() {
        let mapped: IpAddr = "::ffff:192.168.1.20".parse().unwrap();
        assert_eq!(canonical(mapped), "192.168.1.20".parse::<IpAddr>().unwrap());
        let v6: IpAddr = "fd3e::1".parse().unwrap();
        assert_eq!(canonical(v6), v6);
    }
}
