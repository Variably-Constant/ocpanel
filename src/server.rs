//! The web process's listeners. Every worker accepts on a socket of its own
//! for each port, the kernel sharing a port's connections among them.
//! Connections from addresses outside the allowed networks are dropped
//! before any TLS; at most MAX_CONNECTIONS are served at once on a port,
//! counted across the workers; the TLS handshake and each request's headers
//! have time limits; everything else is HTTP/1.1 into the app's router, over
//! TLS but on the plain metrics port. The portal's port also has pages in
//! plain HTTP, for the VPN's own networks alone. A reload replaces a port's
//! certificate and allowed networks from its next connection on, in every
//! worker.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use subetha_core::SwapCell;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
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

/// The first byte of a TLS handshake, its record's type, which no HTTP
/// request begins with.
const TLS_HANDSHAKE: u8 = 22;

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

/// What a port serves with.
pub struct Serving {
    /// Its TLS configuration; none on the plain metrics port.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// The networks whose addresses may connect.
    pub allowed: Vec<Network>,
    /// The VPN's own networks, whose addresses may connect to the port's
    /// [`Pages::inside`] too; none on a port without any.
    pub tunnels: Vec<Network>,
}

/// The pages of a port.
#[derive(Clone)]
pub struct Pages {
    /// Those for the networks that may connect.
    pub app: Router,
    /// Those for the VPN's own networks, in plain HTTP beside the port's
    /// TLS: a browser gets them at the server's address inside a tunnel,
    /// which no certificate names. None on a port that has none.
    pub inside: Option<Router>,
}

/// A port's [`Serving`], shared by the workers that accept on it and the
/// reload that replaces it.
pub type Live = Arc<SwapCell<Serving>>;

/// A [`Live`] that serves with `serving`.
pub fn live(serving: Serving) -> Live {
    Arc::new(SwapCell::new(serving))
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

/// Serves `pages` on this worker's connections on `listener` for as long as
/// the worker runs, each with what `live` contains when it arrives. `slots`
/// counts the port's connections across the workers.
pub async fn serve(listener: TcpListener, live: Live, slots: Slots, pages: Pages) {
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
        let (tls, app, inside) = {
            let serving = live.load();
            let in_a_tunnel = net::any_contains(&serving.tunnels, peer);
            (
                serving.tls.clone(),
                net::any_contains(&serving.allowed, peer).then(|| pages.app.clone()),
                pages.inside.clone().filter(|_pages| in_a_tunnel),
            )
        };
        if app.is_none() && inside.is_none() {
            continue;
        }
        let Some(slot) = slots.take() else {
            continue;
        };
        tokio::spawn(async move {
            connection(stream, peer, tls, app, inside).await;
            drop(slot);
        });
    }
}

/// Serves one connection from `peer`: `inside`, when there is any, to a
/// client that begins in plain HTTP, and `app` to any other, over TLS with
/// `tls` and in plain HTTP without it. Without `app` it is closed.
async fn connection(
    stream: TcpStream,
    peer: IpAddr,
    tls: Option<Arc<rustls::ServerConfig>>,
    app: Option<Router>,
    inside: Option<Router>,
) {
    if let Some(inside) = inside {
        match begins_with_tls(&stream).await {
            Ok(true) => {}
            Ok(false) => return http(stream, inside, peer).await,
            Err(error) => {
                crate::console::log_warn!(
                    "web",
                    "a connection from {peer} ended before its first request: {error}"
                );
                return;
            }
        }
    }
    let Some(app) = app else {
        return;
    };
    let Some(tls) = tls else {
        return http(stream, app, peer).await;
    };
    let handshake = TlsAcceptor::from(tls).accept(stream);
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(tls)) => http(tls, app, peer).await,
        Ok(Err(error)) => {
            crate::console::log_warn!("web", "a TLS handshake from {peer} failed: {error}");
        }
        Err(elapsed) => {
            crate::console::log_warn!("web", "a TLS handshake from {peer} stopped after {elapsed}");
        }
    }
}

/// Whether the client of `stream` begins with a TLS handshake, as its first
/// byte shows, which stays to be read; or why no byte came.
async fn begins_with_tls(stream: &TcpStream) -> Result<bool, String> {
    let mut first = [0u8; 1];
    let read = tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first))
        .await
        .map_err(|elapsed| format!("the client sent nothing: {elapsed}"))?
        .map_err(|error| error.to_string())?;
    match read {
        0 => Err("the client closed it".to_owned()),
        _ => Ok(first[0] == TLS_HANDSHAKE),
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

    /// TLS settings of a client that trusts the CA `ca` alone, in DER.
    fn trusting(ca: Vec<u8>) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(ca))
            .unwrap();
        rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth()
    }

    /// A port served with `serving`, whose pages are `app` and `inside`.
    async fn served(serving: Serving) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let page = |text: &'static str| {
            Router::new().route("/", axum::routing::get(move || async move { text }))
        };
        let pages = Pages {
            app: page("app"),
            inside: Some(page("inside")),
        };
        tokio::spawn(serve(listener, live(serving), Slots::default(), pages));
        port
    }

    /// The page a client gets over `stream`; none when the connection ends
    /// without a response.
    async fn page_over<T>(mut stream: T) -> Option<String>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let request = b"GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n";
        let mut received = Vec::new();
        let ended = match stream.write_all(request).await {
            Ok(()) => stream.read_to_end(&mut received).await,
            Err(error) => Err(error),
        };
        println!("the connection ended: {ended:?}");
        String::from_utf8_lossy(&received)
            .split_once("\r\n\r\n")
            .map(|(_head, body)| body.to_owned())
    }

    #[test]
    fn only_the_vpns_own_networks_get_the_pages_inside_and_in_plain_http() {
        let (chain, key, ca) = p384_chain();
        let tls = crate::tls::server_config(&chain, &key, None).unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(trusting(ca)));
        let here = || vec![Network::parse("127.0.0.0/8").unwrap()];
        let elsewhere = || vec![Network::parse("192.0.2.0/24").unwrap()];
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            for (allowed, tunnels, over_tls, plain) in [
                (here(), elsewhere(), Some("app"), None),
                (here(), here(), Some("app"), Some("inside")),
                (elsewhere(), here(), None, Some("inside")),
                (elsewhere(), elsewhere(), None, None),
            ] {
                let case = format!("{allowed:?}, {tunnels:?}");
                let port = served(Serving {
                    tls: Some(Arc::clone(&tls)),
                    allowed,
                    tunnels,
                })
                .await;
                let connected = || TcpStream::connect((Ipv4Addr::LOCALHOST, port));
                let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
                let page = match connector.connect(name, connected().await.unwrap()).await {
                    Ok(stream) => page_over(stream).await,
                    Err(error) => {
                        println!("no TLS: {error}");
                        None
                    }
                };
                assert_eq!(page.as_deref(), over_tls, "over TLS: {case}");
                let page = page_over(connected().await.unwrap()).await;
                assert_eq!(page.as_deref(), plain, "in plain HTTP: {case}");
            }
            let port = served(Serving {
                tls: None,
                allowed: here(),
                tunnels: Vec::new(),
            })
            .await;
            let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            assert_eq!(page_over(stream).await.as_deref(), Some("app"));
        });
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
        let port_live = live(Serving {
            tls: Some(served),
            allowed: everyone,
            tunnels: Vec::new(),
        });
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
                    let pages = Pages {
                        app: Router::new(),
                        inside: None,
                    };
                    serve(listener, port_live, slots, pages).await;
                });
            });
        }
        std::thread::sleep(Duration::from_millis(500));
        let mut client = trusting(ca);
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
