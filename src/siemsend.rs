//! Sending a SIEM destination's events: to a syslog collector over TLS as
//! RFC 5425 frames, or over HTTP to Splunk's HTTP Event Collector, to
//! Datadog's logs intake, or to a URL that takes a JSON array. A send gets
//! CONNECT to connect and REQUEST in all, and an error reply is kept whole
//! for the destination's last error.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use zeroize::Zeroizing;

use crate::config::Host;
use crate::siem::{self, Item, SyslogFormat};

/// How long connecting to a destination may take.
pub const CONNECT: Duration = Duration::from_secs(5);

/// How long one send to a destination may take in all.
pub const REQUEST: Duration = Duration::from_secs(60);

/// The port of syslog over TLS, for an address that names none.
pub const SYSLOG_PORT: u16 = 6514;

/// The header a JSON destination's token goes in unless another is named.
pub const JSON_HEADER: &str = "Authorization";

/// Where an HTTP destination is and what it takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http {
    /// Splunk's HTTP Event Collector at `url`, such as
    /// https://splunk.example.com:8088/services/collector/event, into
    /// `index` when one is named, else the token's default index.
    Splunk { url: String, index: Option<String> },
    /// Datadog's logs intake for the site `site`, such as datadoghq.eu, with
    /// `tags`, comma-separated, added to every log's.
    Datadog { site: String, tags: Option<String> },
    /// A URL that takes a JSON array of events, with the token in the header
    /// `header`: as "Bearer <token>" when that is Authorization, else as it
    /// is.
    Json { url: String, header: String },
}

/// What a send came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    Delivered,
    /// The destination refused what it was sent or who sent it, so sending
    /// stops until the destination changes.
    Refused(String),
    /// The send failed and is tried again after the wait.
    Failed(String),
}

impl Http {
    /// The address requests go to.
    pub fn url(&self) -> String {
        match self {
            Http::Splunk { url, .. } | Http::Json { url, .. } => url.clone(),
            Http::Datadog { site, .. } => format!("https://http-intake.logs.{site}/api/v2/logs"),
        }
    }

    /// The body that carries `items` from `host`, and the headers that name
    /// its type and carry `token`.
    fn request(
        &self,
        items: &[Item],
        host: &str,
        token: Option<&str>,
    ) -> (String, Vec<(String, String)>) {
        let mut headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
        let (body, auth) = match self {
            Http::Splunk { index, .. } => (
                siem::splunk_body(items, host, index.as_deref()),
                token.map(|token| ("Authorization".to_owned(), format!("Splunk {token}"))),
            ),
            Http::Datadog { tags, .. } => (
                siem::datadog_body(items, host, tags.as_deref()),
                token.map(|token| ("DD-API-KEY".to_owned(), token.to_owned())),
            ),
            Http::Json { header, .. } => (
                siem::json_body(items, host),
                token.map(|token| match header.eq_ignore_ascii_case(JSON_HEADER) {
                    true => (header.clone(), format!("Bearer {token}")),
                    false => (header.clone(), token.to_owned()),
                }),
            ),
        };
        headers.extend(auth);
        (body, headers)
    }
}

/// What a destination's TLS trusts and presents: the public CAs or a pasted
/// CA, and a pasted client certificate chain and key for a collector that
/// asks for one. The key is read through `private_key`, as the panel's own
/// keys are.
pub struct Trust {
    ca: Option<Vec<CertificateDer<'static>>>,
    client: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
}

impl Trust {
    /// Reads the pasted `ca` and the pasted client certificate chain and key
    /// in `client`.
    pub fn read(ca: Option<&str>, client: Option<(&str, &str)>) -> Result<Trust, String> {
        let ca = match ca {
            Some(pem) => Some(crate::tls::certificates(pem, "the CA certificate")?),
            None => None,
        };
        let client = match client {
            Some((chain, key)) => Some((
                crate::tls::certificates(chain, "the client certificate")?,
                crate::private_key::private_key(key, "the client key")?,
            )),
            None => None,
        };
        Ok(Trust { ca, client })
    }

    /// The TLS settings of an HTTPS destination.
    pub fn http(&self) -> Result<ureq::tls::TlsConfig, String> {
        let mut builder = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(crate::tls::provider());
        if let Some(ca) = &self.ca {
            builder =
                builder.root_certs(ureq::tls::RootCerts::new_with_certs(&ureq_certificates(ca)));
        }
        if let Some((chain, key)) = &self.client {
            builder = builder.client_cert(Some(ureq::tls::ClientCert::new_with_certs(
                &ureq_certificates(chain),
                ureq_key(key)?,
            )));
        }
        Ok(builder.build())
    }

    /// The TLS settings of a syslog destination: TLS 1.3 or 1.2 with the
    /// panel's crypto provider.
    pub fn syslog(&self) -> Result<Arc<ClientConfig>, String> {
        let roots = match &self.ca {
            Some(ca) => {
                let mut roots = RootCertStore::empty();
                for certificate in ca {
                    roots
                        .add(certificate.clone())
                        .map_err(|error| format!("the CA certificate is not usable: {error}"))?;
                }
                roots
            }
            None => RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
        };
        let builder = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| format!("TLS could not be set up: {error}"))?
            .with_root_certificates(roots);
        let config = match &self.client {
            None => builder.with_no_client_auth(),
            Some((chain, key)) => builder
                .with_client_auth_cert(chain.clone(), key.clone_key())
                .map_err(|error| {
                    format!("the client certificate and key do not form a usable pair: {error}")
                })?,
        };
        Ok(Arc::new(config))
    }
}

/// `certificates` as ureq takes them.
fn ureq_certificates(
    certificates: &[CertificateDer<'static>],
) -> Vec<ureq::tls::Certificate<'static>> {
    certificates
        .iter()
        .map(|certificate| ureq::tls::Certificate::from_der(certificate.as_ref()).to_owned())
        .collect()
}

/// `key` as ureq takes it: written back as PEM, which ureq reads, the text
/// wiped once read.
fn ureq_key(key: &PrivateKeyDer<'static>) -> Result<ureq::tls::PrivateKey<'static>, String> {
    let (label, der) = match key {
        PrivateKeyDer::Pkcs1(der) => ("RSA PRIVATE KEY", der.secret_pkcs1_der()),
        PrivateKeyDer::Sec1(der) => ("EC PRIVATE KEY", der.secret_sec1_der()),
        PrivateKeyDer::Pkcs8(der) => ("PRIVATE KEY", der.secret_pkcs8_der()),
        _other => return Err("the client key is of a kind this panel cannot use".to_owned()),
    };
    let body = Zeroizing::new(data_encoding::BASE64.encode(der));
    let mut pem = Zeroizing::new(format!("-----BEGIN {label}-----\n"));
    for line in body.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    ureq::tls::PrivateKey::from_pem(pem.as_bytes())
        .map_err(|error| format!("the client key could not be read: {error}"))
}

/// The HTTP client of a destination with the TLS settings `tls`: CONNECT and
/// REQUEST, no redirects, and statuses read rather than turned into errors.
pub fn agent(tls: ureq::tls::TlsConfig) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(CONNECT))
        .timeout_global(Some(REQUEST))
        .max_redirects(0)
        .http_status_as_error(false)
        .tls_config(tls)
        .build()
        .into()
}

/// Sends `items` from `host` to `target` with `token`. An error reply is
/// read whole, however long, into what the send came to.
pub fn send(
    agent: &ureq::Agent,
    target: &Http,
    token: Option<&str>,
    host: &str,
    items: &[Item],
) -> Sent {
    let url = target.url();
    let (body, headers) = target.request(items, host, token);
    let mut request = agent.post(&url);
    for (name, value) in &headers {
        request = request.header(name.as_str(), value.as_str());
    }
    let mut response = match request.send(body) {
        Ok(response) => response,
        Err(error) => return Sent::Failed(format!("{url} cannot be reached: {error}")),
    };
    let status = response.status();
    if status.is_success() {
        return Sent::Delivered;
    }
    let code = status.as_u16();
    if status.is_redirection() {
        let to = match response.headers().get("location") {
            Some(location) => format!(" to {}", String::from_utf8_lossy(location.as_bytes())),
            None => String::new(),
        };
        return Sent::Failed(format!(
            "{url} replied with a redirect ({code}){to}, which is not followed; give the URL it \
             redirects to"
        ));
    }
    let answer = match response.body_mut().with_config().read_to_vec() {
        Ok(reply) => match String::from_utf8_lossy(&reply).trim() {
            "" => format!("{url} replied with status {code}"),
            reply => format!("{url} replied with status {code}: {reply}"),
        },
        Err(error) => {
            format!("{url} replied with status {code}, and its reply cannot be read: {error}")
        }
    };
    match siem::refuses(code) {
        true => Sent::Refused(answer),
        false => Sent::Failed(answer),
    }
}

/// The host and port of a syslog destination's `address`, SYSLOG_PORT when
/// it names none.
pub fn syslog_address(address: &str) -> Result<(String, u16), String> {
    host_port(address, SYSLOG_PORT)
}

/// The host and port in `address`: a valid host name or address, then
/// `:port` unless the port is `default`, with an IPv6 address in brackets
/// when a port follows it.
pub fn host_port(address: &str, default: u16) -> Result<(String, u16), String> {
    let address = address.trim();
    let (host, port) = match address.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((host, "")) => (host, None),
            Some((host, after)) => match after.strip_prefix(':') {
                Some(port) => (host, Some(port)),
                None => return Err(format!("{address} is not host:port")),
            },
            None => return Err(format!("{address} opens a bracket it does not close")),
        },
        None => match address.split_once(':') {
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            Some(_) | None => (address, None),
        },
    };
    if host.is_empty() {
        return Err(format!("{address} names no host"));
    }
    Host::parse(host)?;
    let port = match port {
        None => default,
        Some(port) => match port.parse::<u16>() {
            Ok(0) => return Err(format!("{address} names port 0, which cannot be used")),
            Ok(port) => port,
            Err(error) => return Err(format!("{address} names {port} as its port: {error}")),
        },
    };
    Ok((host.to_owned(), port))
}

/// Sends `items` from `host` to the syslog collector at `address` over TLS
/// with `config`, each framed as `format` says. Syslog over TLS has no
/// reply, so a send is delivered once every frame is written and the
/// collector has closed the connection or kept it open past the time left.
pub fn send_syslog(
    config: &Arc<ClientConfig>,
    address: &str,
    format: SyslogFormat,
    host: &str,
    items: &[Item],
) -> Sent {
    let started = Instant::now();
    let (name, port) = match syslog_address(address) {
        Ok(found) => found,
        Err(error) => return Sent::Failed(error),
    };
    let stream = match connect(&name, port) {
        Ok(stream) => stream,
        Err(error) => return Sent::Failed(format!("{address} cannot be reached: {error}")),
    };
    match write_frames(config, &name, stream, started, format, host, items) {
        Ok(()) => Sent::Delivered,
        Err(error) => Sent::Failed(format!("{address}: {error}")),
    }
}

/// A connection to `name` on `port`, trying each of its addresses for at
/// most CONNECT.
fn connect(name: &str, port: u16) -> Result<TcpStream, String> {
    let addresses: Vec<SocketAddr> = (name, port)
        .to_socket_addrs()
        .map_err(|error| format!("{name} cannot be looked up: {error}"))?
        .collect();
    let mut failures = Vec::new();
    for address in &addresses {
        match TcpStream::connect_timeout(address, CONNECT) {
            Ok(stream) => return Ok(stream),
            Err(error) => failures.push(format!("{address}: {error}")),
        }
    }
    match failures.is_empty() {
        true => Err(format!("{name} has no address")),
        false => Err(failures.join("; ")),
    }
}

/// Writes `items` from `host` over TLS on `stream` to the server `name`,
/// each framed as `format` says, within REQUEST of `started`, then closes
/// the connection.
fn write_frames(
    config: &Arc<ClientConfig>,
    name: &str,
    stream: TcpStream,
    started: Instant,
    format: SyslogFormat,
    host: &str,
    items: &[Item],
) -> Result<(), String> {
    let server = ServerName::try_from(name.to_owned())
        .map_err(|error| format!("{name} is not a usable server name: {error}"))?;
    let connection = ClientConnection::new(Arc::clone(config), server)
        .map_err(|error| format!("TLS could not start: {error}"))?;
    let mut tls = StreamOwned::new(connection, stream);
    for item in items {
        within(&tls.sock, started)?;
        tls.write_all(&format.frame(item, host))
            .map_err(|error| format!("the events could not be sent: {error}"))?;
    }
    within(&tls.sock, started)?;
    tls.conn.send_close_notify();
    tls.flush()
        .and_then(|()| tls.sock.shutdown(Shutdown::Write))
        .map_err(|error| format!("the events could not be sent: {error}"))?;
    drain(&mut tls.sock, started)
}

/// Gives `socket`'s reads and writes the time left of REQUEST since
/// `started`, or says it ran out.
fn within(socket: &TcpStream, started: Instant) -> Result<(), String> {
    let left = REQUEST.saturating_sub(started.elapsed());
    if left.is_zero() {
        return Err(format!(
            "the send took longer than {} seconds",
            REQUEST.as_secs()
        ));
    }
    socket
        .set_write_timeout(Some(left))
        .and_then(|()| socket.set_read_timeout(Some(left)))
        .map_err(|error| format!("the connection's time limit cannot be set: {error}"))
}

/// Reads and drops what the collector still sends, such as TLS session
/// tickets and its own close, until it closes the connection or the time
/// left of REQUEST since `started` runs out. A socket closed on bytes it
/// never read is reset, and the reset drops frames still on their way.
fn drain(socket: &mut TcpStream, started: Instant) -> Result<(), String> {
    let mut rest = [0; 4096];
    loop {
        let left = REQUEST.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Ok(());
        }
        let read = socket
            .set_read_timeout(Some(left))
            .and_then(|()| socket.read(&mut rest));
        match read {
            Ok(0) => return Ok(()),
            Ok(_bytes) => {}
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            // A collector that keeps the connection open past the time left
            // has had every frame, the close after them included.
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Ok(());
            }
            Err(error) => {
                return Err(format!(
                    "the collector broke the connection after the events were written: {error}"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    use super::*;
    use crate::audit::{self, Outcome};
    use crate::failover_fixtures as fixtures;
    use crate::siem::Facility;

    fn item() -> Item {
        Item::audit(&audit::Record {
            time: crate::clock::rfc3339(1_800_000_000),
            actor: "alex".to_owned(),
            from: "192.168.1.5".to_owned(),
            action: "vpn.user.add".to_owned(),
            result: Outcome::Allowed,
            detail: "added kim".to_owned(),
            server: None,
        })
        .unwrap()
    }

    /// Answers one HTTP request on a loopback port with `status`, the header
    /// lines `extra` and the body `reply`, and passes on the request it read.
    fn http_once(
        status: &'static str,
        extra: &'static str,
        reply: &'static str,
    ) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/services/collector/event",
            listener.local_addr().unwrap()
        );
        let (sender, received) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _peer) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                request.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            request.push_str(&String::from_utf8(body).unwrap());
            let mut stream = stream;
            write!(
                stream,
                "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
            sender.send(request).unwrap();
        });
        (url, received)
    }

    #[test]
    fn each_destination_gets_its_address_body_and_token_header() {
        let datadog = Http::Datadog {
            site: "datadoghq.eu".to_owned(),
            tags: None,
        };
        assert_eq!(
            datadog.url(),
            "https://http-intake.logs.datadoghq.eu/api/v2/logs"
        );
        let (body, headers) = datadog.request(&[item()], "vpn", Some("key"));
        assert!(body.starts_with('['), "{body}");
        assert!(headers.contains(&("DD-API-KEY".to_owned(), "key".to_owned())));
        let splunk = Http::Splunk {
            url: "https://splunk.example.com:8088/services/collector/event".to_owned(),
            index: None,
        };
        let (body, headers) = splunk.request(&[item()], "vpn", Some("guid"));
        assert!(body.contains("\"sourcetype\":\"ocpanel:audit\""), "{body}");
        assert!(headers.contains(&("Authorization".to_owned(), "Splunk guid".to_owned())));
        let json = Http::Json {
            url: "https://collector.example.com/events".to_owned(),
            header: JSON_HEADER.to_owned(),
        };
        let (_body, headers) = json.request(&[item()], "vpn", None);
        assert_eq!(
            headers,
            [("Content-Type".to_owned(), "application/json".to_owned())]
        );
        let (_body, headers) = json.request(&[item()], "vpn", Some("tk"));
        assert!(headers.contains(&("Authorization".to_owned(), "Bearer tk".to_owned())));
    }

    #[test]
    fn a_json_destination_sends_its_token_in_the_header_it_names() {
        let (url, received) = http_once("202 Accepted", "", "");
        let target = Http::Json {
            url,
            header: "X-Api-Key".to_owned(),
        };
        let agent = agent(crate::tls::client());
        assert_eq!(
            send(&agent, &target, Some("secret-1"), "vpn", &[item()]),
            Sent::Delivered
        );
        let request = received.recv().unwrap().to_ascii_lowercase();
        assert!(request.contains("x-api-key: secret-1"), "{request}");
        assert!(!request.contains("authorization"), "{request}");
        assert!(request.contains("\"action\":\"vpn.user.add\""), "{request}");
    }

    #[test]
    fn a_refusal_stops_with_the_whole_reply_and_other_errors_are_tried_again() {
        let agent = agent(crate::tls::client());
        let (url, _refused) = http_once(
            "403 Forbidden",
            "Content-Type: application/json\r\n",
            "{\"text\":\"Invalid token\",\"code\":4}",
        );
        let target = Http::Splunk {
            url: url.clone(),
            index: None,
        };
        assert_eq!(
            send(&agent, &target, Some("guid"), "vpn", &[item()]),
            Sent::Refused(format!(
                "{url} replied with status 403: {{\"text\":\"Invalid token\",\"code\":4}}"
            ))
        );
        let (url, _busy) = http_once("503 Service Unavailable", "", "Server is busy");
        let target = Http::Splunk {
            url: url.clone(),
            index: None,
        };
        assert_eq!(
            send(&agent, &target, Some("guid"), "vpn", &[item()]),
            Sent::Failed(format!("{url} replied with status 503: Server is busy"))
        );
        let (url, _moved) = http_once(
            "301 Moved Permanently",
            "Location: https://splunk.example.com/services/collector/event\r\n",
            "",
        );
        let target = Http::Json {
            url,
            header: JSON_HEADER.to_owned(),
        };
        let Sent::Failed(why) = send(&agent, &target, None, "vpn", &[item()]) else {
            panic!("a redirect is a failure to try again");
        };
        assert!(
            why.contains("redirect (301) to https://splunk.example.com/services/collector/event"),
            "{why}"
        );
    }

    #[test]
    fn syslog_addresses_take_a_port_or_default_to_6514() {
        assert_eq!(
            syslog_address("logs.example.com").unwrap(),
            ("logs.example.com".to_owned(), 6514)
        );
        assert_eq!(
            syslog_address(" logs.example.com:1514 ").unwrap(),
            ("logs.example.com".to_owned(), 1514)
        );
        assert_eq!(
            syslog_address("[2001:db8::5]:6515").unwrap(),
            ("2001:db8::5".to_owned(), 6515)
        );
        assert_eq!(
            syslog_address("2001:db8::5").unwrap(),
            ("2001:db8::5".to_owned(), 6514)
        );
        for wrong in [
            "",
            ":6514",
            "logs:0",
            "logs:syslog",
            "[2001:db8::5",
            "[2001:db8::5]6514",
            "two words:6514",
            "logs_1.example.com",
        ] {
            assert!(syslog_address(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn pasted_certificates_and_keys_make_both_kinds_of_tls_settings() {
        let trust = Trust::read(
            Some(fixtures::ca()),
            Some((fixtures::beta(), fixtures::beta_key())),
        )
        .unwrap();
        trust.http().unwrap();
        trust.syslog().unwrap();
        assert!(Trust::read(Some("not pem"), None).is_err());
        assert!(Trust::read(None, Some((fixtures::beta(), "not pem"))).is_err());
    }

    #[test]
    fn syslog_frames_arrive_over_mutual_tls_and_the_connection_closes_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = crate::tls::server_config(
            fixtures::alpha(),
            fixtures::alpha_key(),
            Some(fixtures::ca()),
        )
        .unwrap();
        let (sender, received) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _peer) = listener.accept().unwrap();
            let connection = rustls::ServerConnection::new(server).unwrap();
            let mut tls = StreamOwned::new(connection, stream);
            let mut bytes = Vec::new();
            tls.read_to_end(&mut bytes).unwrap();
            let presented = tls.conn.peer_certificates().is_some();
            sender.send((bytes, presented)).unwrap();
        });
        let trust = Trust::read(
            Some(fixtures::ca()),
            Some((fixtures::beta(), fixtures::beta_key())),
        )
        .unwrap();
        let items = [item(), item()];
        let stream = TcpStream::connect(address).unwrap();
        write_frames(
            &trust.syslog().unwrap(),
            "member.failover.invalid",
            stream,
            Instant::now(),
            SyslogFormat::default(),
            "vpn",
            &items,
        )
        .unwrap();
        let (bytes, presented) = received.recv().unwrap();
        assert!(presented, "the collector saw no client certificate");
        let mut frames = siem::syslog_frame(&items[0].syslog("vpn", Facility::ByKind));
        frames.extend(SyslogFormat::default().frame(&items[1], "vpn"));
        assert_eq!(bytes, frames);
    }
}
