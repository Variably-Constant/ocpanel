//! How the members of a cluster talk: one request and one reply, each a
//! line of JSON, over TLS 1.3 to a member's failover port. Members prove
//! who they are with certificates from the cluster's own CA, and a
//! connection belongs to the member whose recorded fingerprint its
//! certificate has. A new member, which has no certificate yet, connects
//! without one and sends a join token, after checking the primary's
//! certificate against the pin the token contains.

use std::cmp::Ordering;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, ServerConfig,
    ServerConnection, SignatureScheme, StreamOwned,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::failover::{Ask, Kind, Member, Replacement, Stage, Term};
use crate::outbox::Entry;
use crate::replication::{Change, Have, LogChange, Position};
use crate::secret;

/// The name every member's certificate has, which no real host has.
pub const MEMBER_NAME: &str = "member.failover.invalid";

/// The failover port when FAILOVER_PORT is unset.
pub const DEFAULT_PORT: u16 = 8445;

/// The panel version this member runs. Members sync only on the same
/// version: a pull or a join includes it, and a primary on another version
/// takes neither.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where the image keeps its own version.
pub const IMAGE_VERSION_FILE: &str = "/usr/local/share/ocserv-docker/image-version";

/// The image's version once [`image_version`] has read it.
static IMAGE_VERSION: OnceLock<String> = OnceLock::new();

/// The version of the image this member runs in, read from
/// [`IMAGE_VERSION_FILE`] once; empty outside the image.
pub fn image_version() -> &'static str {
    IMAGE_VERSION.get_or_init(|| match std::fs::read_to_string(IMAGE_VERSION_FILE) {
        Ok(text) => text.trim().to_owned(),
        Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
        Err(error) => {
            eprintln!("ocpanel: {IMAGE_VERSION_FILE}: {error}");
            String::new()
        }
    })
}

/// Makes [`image_version`] return `version` in the development server,
/// which runs outside the image; it must come before the first read.
#[cfg(debug_assertions)]
pub fn set_image_version(version: &str) -> Result<(), String> {
    match IMAGE_VERSION.set(version.to_owned()) {
        Ok(()) => Ok(()),
        Err(refused) => Err(format!(
            "the image version was read before it could be set to {refused}"
        )),
    }
}

/// A member's versions, as a pull or a join includes them: the panel's,
/// which determines whether two members sync, and the image's, which messages
/// name beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versions {
    pub panel: String,
    pub image: Option<String>,
}

impl Versions {
    /// This member's versions.
    pub fn own() -> Versions {
        Versions {
            panel: VERSION.to_owned(),
            image: Some(image_version().to_owned()),
        }
    }
}

/// "image 3.0.0 (ocpanel 1.0.0)", or "ocpanel 1.0.0" for a member whose
/// image gives no version.
impl std::fmt::Display for Versions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.image.as_deref() {
            Some(image) if !image.is_empty() => {
                write!(f, "image {image} (ocpanel {})", self.panel)
            }
            _ => write!(f, "ocpanel {}", self.panel),
        }
    }
}

/// What a read reports when the far end closes the connection without
/// sending anything. A primary on an older panel, which cannot read a
/// request that includes a version, does this with a pull or a join.
pub const SENT_NOTHING: &str = "the far end closed the connection without sending anything";

/// Orders two dotted versions part by part, a part with more digits being
/// the larger, so 2.10.0 comes after 2.9.0.
pub fn version_order(one: &str, other: &str) -> Ordering {
    version_parts(one).cmp(&version_parts(other))
}

fn version_parts(version: &str) -> Vec<(usize, &str)> {
    version.split('.').map(|part| (part.len(), part)).collect()
}

/// On a replica: why syncing with `primary`, which runs `theirs`, waits,
/// and which server to upgrade.
pub fn primary_version_words(primary: &str, theirs: &Versions) -> String {
    let upgrade = match version_order(VERSION, &theirs.panel) {
        Ordering::Greater => format!("upgrade {primary}, or promote this server first"),
        Ordering::Less => "upgrade this server".to_owned(),
        Ordering::Equal => "run the same version on both".to_owned(),
    };
    format!(
        "syncing waits because {primary} runs {theirs} and this server runs {}: {upgrade}",
        Versions::own()
    )
}

/// What a primary that closed the connection without replying runs: an
/// older image in the image, and on a plain host an older version, of which
/// this server knows only that it is older.
fn older_than(in_image: bool) -> &'static str {
    match in_image {
        true => "an image older than",
        false => "an older version than",
    }
}

/// On a replica: why syncing waits when `primary` closed the connection
/// without replying to a pull, as a primary on an older version does.
pub fn older_primary_words(primary: &str) -> String {
    older_primary_words_in(primary, !image_version().is_empty())
}

/// [`older_primary_words`], in the image when `in_image`.
fn older_primary_words_in(primary: &str, in_image: bool) -> String {
    format!(
        "syncing waits because {primary} runs {} this server's {}: upgrade {primary}, or \
         promote this server first",
        older_than(in_image),
        Versions::own()
    )
}

/// On a server joining `primary`, which runs `theirs`: why it cannot join,
/// and which server to upgrade.
pub fn join_version_words(primary: &str, theirs: &Versions) -> String {
    let upgrade = match version_order(VERSION, &theirs.panel) {
        Ordering::Greater => {
            format!("start this server on {theirs} to join, or upgrade {primary}")
        }
        Ordering::Less => "upgrade this server".to_owned(),
        Ordering::Equal => "run the same version on both".to_owned(),
    };
    format!(
        "{primary} runs {theirs} and this server runs {}, so this server cannot join: \
         {upgrade}",
        Versions::own()
    )
}

/// On a server joining `primary`: why it cannot join when `primary` closed
/// the connection without replying, as a primary on an older version does.
pub fn older_primary_join_words(primary: &str) -> String {
    older_primary_join_words_in(primary, !image_version().is_empty())
}

/// [`older_primary_join_words`], in the image when `in_image`.
fn older_primary_join_words_in(primary: &str, in_image: bool) -> String {
    let start = match in_image {
        true => format!("start this server on the image {primary} runs to join"),
        false => format!("install the version {primary} runs on this server to join"),
    };
    format!(
        "{primary} runs {} this server's {}, so this server cannot join: {start}, or upgrade \
         {primary}",
        older_than(in_image),
        Versions::own()
    )
}

/// The longest request that someone who is no member of the cluster may
/// send: a join contains a name, an address, a token and a certificate
/// request, all short.
const STRANGER_LIMIT: u64 = 64 * 1024;

/// How long a connection waits to be made: a beat of `beat` seconds.
fn connect_wait(beat: u64) -> Duration {
    Duration::from_secs(beat)
}

/// How long an open connection waits to hear the far end: two beats, so
/// the far end has one to do its work, and a beat cycle stays well inside
/// the time a primary goes without hearing from the others before it stands
/// down.
fn read_wait(beat: u64) -> Duration {
    Duration::from_secs(beat * 2)
}

/// What one member requests from another.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// A new member presenting a join token, on a connection without a
    /// member's certificate: the token's secret in unpadded base64url, the
    /// name it requests, what it is, the host the others connect to when
    /// it has one, its failover port, its certificate request, and the
    /// address it connected to the primary at.
    Join {
        secret: String,
        name: String,
        kind: Kind,
        host: Option<String>,
        port: u16,
        request: String,
        primary: String,
        /// The panel version the new member runs; none from an older
        /// member, which sends no version.
        #[serde(default)]
        version: Option<String>,
        /// The version of the image it runs in.
        #[serde(default)]
        image: Option<String>,
    },
    /// A member's status, sent every beat to every other member: the term
    /// it knows, the digest of its shared files and its copy of the members.
    Status {
        term: Term,
        digest: String,
        members: Vec<Member>,
    },
    /// A replica requesting changes from its primary.
    Pull(Box<Pull>),
    /// A server requesting the term after `term` from the witness.
    Grant { term: u64, ask: Ask },
    /// A replica requesting that the primary hand it the role: the server an
    /// automatic promotion replaced, requesting its role back, when
    /// `failback` is set, or else one an owner promoted on its panel.
    HandOver { failback: bool },
    /// The primary replacing the cluster's CA, every beat until every
    /// member took the new CA as the cluster's: the term it knows, the
    /// replacement, the receiver's certificate from the new CA once signed,
    /// and what the receiver does now.
    Renew {
        term: Term,
        replacement: Replacement,
        certificate: Option<String>,
        stage: Stage,
    },
    /// A server requesting the VPN sessions the receiver saves, whichever
    /// role and version either has: what it has seen of them.
    Sessions(Seen),
}

/// What a server has seen of the sessions another one saves: the name of
/// that server's list and the number of the last change taken from it, both
/// empty before the first. Servers on different versions exchange this and
/// [`Sessions`], since sessions have to outlast an upgrade: a version
/// ignores a field it does not know, and a field that is missing has its
/// default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Seen {
    pub start: String,
    pub number: u64,
}

/// What changed in the sessions a server saves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sessions {
    /// The name of the server's list, and the number of the last change
    /// that is in `files` and `gone`.
    pub start: String,
    pub number: u64,
    /// Whether this begins the whole list, so that a file it does not name
    /// is of no session any more.
    pub all: bool,
    /// Whether there are more changes than fit into one reply.
    pub more: bool,
    /// The files that are new or were written again.
    pub files: Vec<SessionFile>,
    /// The names of the files that are gone.
    pub gone: Vec<String>,
    /// The seconds since ocserv last ran there; none when it never saved a
    /// session.
    pub alive: Option<u64>,
}

/// A file of a saved session, its bytes in base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFile {
    pub name: String,
    pub bytes: String,
}

/// What a replica sends its primary each beat.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pull {
    /// The term the replica knows.
    pub term: Term,
    /// The digest of each shared file it has.
    pub have: Have,
    /// Where its audit log stands.
    pub log: Position,
    /// Its users.oath, when sign-ins on it changed the file since it last
    /// took the primary's.
    pub codes: Option<String>,
    /// What happened on it that the primary has not taken yet.
    pub outbox: Vec<Entry>,
    /// The digest that tells whether it has every change.
    pub digest: String,
    /// The panel version the replica runs; none from an older replica,
    /// which sends no version.
    #[serde(default)]
    pub version: Option<String>,
    /// The version of the image it runs in.
    #[serde(default)]
    pub image: Option<String>,
}

impl Pull {
    /// The versions the replica sent; none from an older replica.
    pub fn versions(&self) -> Option<Versions> {
        self.version.as_ref().map(|panel| Versions {
            panel: panel.clone(),
            image: self.image.clone(),
        })
    }
}

/// What a primary sends a replica that pulled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Changes {
    pub term: Term,
    pub changes: Vec<Change>,
    pub log: Option<LogChange>,
    /// The highest number in the replica's outbox the primary has taken.
    pub taken: u64,
    /// The primary's digest, which the replica has once it is in step.
    pub digest: String,
    /// The digest of the primary's users.oath: a replica whose own differs
    /// sends its copy with its next pull, so the codes it took go to the
    /// primary.
    pub codes: Option<String>,
    /// Set while the primary takes no changes because it is handing its
    /// role to this replica.
    pub handing_over: bool,
}

/// A member's reply.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    /// The join is taken: the new member's certificate, the cluster's CA,
    /// the members and the current term.
    Joined {
        certificate: String,
        ca: String,
        members: Vec<Member>,
        term: Term,
    },
    /// The reply to a status: the term the receiver knows and, from the
    /// witness, how many seconds ago it last heard from that term's
    /// primary; none when it has not heard from it since it started.
    Status {
        term: Term,
        primary_silent: Option<u64>,
    },
    /// A primary's changes for a replica that pulled.
    Changes(Box<Changes>),
    /// The receiver is not the primary of the latest term it knows.
    NotPrimary { term: Term },
    /// The witness granted a term.
    Granted { term: Term },
    /// The primary takes no more changes and hands its role back once the
    /// requesting server is in step.
    HandingOver,
    /// Where the receiver stands in a replacement of the cluster's CA: a
    /// request for a certificate from the new CA while it has none that
    /// fits its new key, the digest of the replacement it keeps, whether it
    /// presents its certificate from the new CA, and whether it took the new
    /// CA as the cluster's.
    Renewing {
        request: Option<String>,
        replacement_digest: Option<String>,
        switched: bool,
        settled: bool,
    },
    /// The request was refused, and why.
    Refused { reason: String },
    /// The receiver runs another panel version, `version`, in the image
    /// `image`, and takes no pull or join until both members run the same
    /// panel version.
    OtherVersion {
        version: String,
        #[serde(default)]
        image: Option<String>,
    },
    /// What changed in the sessions the receiver saves.
    Sessions(Box<Sessions>),
}

impl Reply {
    /// The reply of a member on another panel version: this member's own
    /// versions.
    pub fn other_version() -> Reply {
        Reply::OtherVersion {
            version: VERSION.to_owned(),
            image: Some(image_version().to_owned()),
        }
    }
}

/// A member's certificate and key, and the cluster's CA, all as PEM.
pub struct Identity {
    pub ca: String,
    pub certificate: String,
    pub key: Zeroizing<String>,
}

fn provider() -> Arc<CryptoProvider> {
    crate::tls::provider()
}

/// Every certificate in a PEM text, in order; none is an error.
fn certificates(pem: &str, what: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("{what} is not valid PEM: {error}"))?;
    if certificates.is_empty() {
        return Err(format!("{what} contains no certificate"));
    }
    Ok(certificates)
}

fn roots(ca: &str) -> Result<Arc<RootCertStore>, String> {
    let mut roots = RootCertStore::empty();
    for certificate in certificates(ca, "the cluster's CA")? {
        roots
            .add(certificate)
            .map_err(|error| format!("the cluster's CA is not usable: {error}"))?;
    }
    Ok(Arc::new(roots))
}

fn key(identity: &Identity) -> Result<PrivateKeyDer<'static>, String> {
    crate::private_key::private_key(&identity.key, "the failover key")
}

/// `host:port`, with an IPv6 address in brackets.
pub fn address_of(host: &str, port: u16) -> String {
    match host.contains(':') && !host.starts_with('[') {
        true => format!("[{host}]:{port}"),
        false => format!("{host}:{port}"),
    }
}

/// The SHA-256 digest of a certificate in lower-case hex: what tells one
/// member from another.
pub fn fingerprint(certificate: &CertificateDer<'_>) -> String {
    HEXLOWER.encode(&Sha256::digest(certificate.as_ref()))
}

/// The fingerprint of the first certificate in `pem`.
pub fn fingerprint_of(pem: &str) -> Result<String, String> {
    Ok(fingerprint(&certificates(pem, "the certificate")?[0]))
}

/// Whether `certificate` is for the private key `key`, both PEM.
pub fn fits(certificate: &str, key: &str) -> Result<bool, String> {
    let chain = certificates(certificate, "the certificate")?;
    let key = crate::private_key::private_key(key, "the key")?;
    match rustls::sign::CertifiedKey::from_der(chain, key, &provider()) {
        Ok(_certified) => Ok(true),
        Err(rustls::Error::InconsistentKeys(_mismatch)) => Ok(false),
        Err(error) => Err(format!(
            "the certificate and its key could not be read: {error}"
        )),
    }
}

/// The pin a join token contains for the certificate `pem`: its digest.
pub fn pin_of(pem: &str) -> Result<[u8; 32], String> {
    let certificate = &certificates(pem, "the certificate")?[0];
    let mut pin = [0u8; 32];
    pin.copy_from_slice(&Sha256::digest(certificate.as_ref()));
    Ok(pin)
}

/// The settings of a member's failover port: TLS 1.3, its certificate, and
/// a member's certificate from the cluster's CA required of every connection,
/// though a connection without one is let through to send a join.
pub fn listener_config(identity: &Identity) -> Result<Arc<ServerConfig>, String> {
    let provider = provider();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(roots(&identity.ca)?, Arc::clone(&provider))
            .allow_unauthenticated()
            .build()
            .map_err(|error| format!("member certificates could not be set up: {error}"))?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("TLS could not be set up: {error}"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            certificates(&identity.certificate, "the failover certificate")?,
            key(identity)?,
        )
        .map_err(|error| {
            format!("the failover certificate and key do not form a usable pair: {error}")
        })?;
    Ok(Arc::new(config))
}

/// The settings a member connects to another with: TLS 1.3, the far end's
/// certificate checked against the cluster's CA, and its own presented.
pub fn member_config(identity: &Identity) -> Result<Arc<ClientConfig>, String> {
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("TLS could not be set up: {error}"))?
        .with_root_certificates(roots(&identity.ca)?)
        .with_client_auth_cert(
            certificates(&identity.certificate, "the failover certificate")?,
            key(identity)?,
        )
        .map_err(|error| {
            format!("the failover certificate and key do not form a usable pair: {error}")
        })?;
    Ok(Arc::new(config))
}

/// The settings a new member joins with: TLS 1.3, no certificate of its
/// own, and the far end's certificate checked against `pin`, from the join token.
pub fn join_config(pin: [u8; 32]) -> Result<Arc<ClientConfig>, String> {
    let provider = provider();
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| format!("TLS could not be set up: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned::new(
            pin,
            provider,
            "the far end's certificate is not the one the join token pins",
        )))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Accepts the one certificate whose SHA-256 is `pin`, refusing any other
/// with `refusal`, and checks the handshake's signatures as rustls does.
#[derive(Debug)]
pub struct Pinned {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
    refusal: &'static str,
}

impl Pinned {
    pub fn new(pin: [u8; 32], provider: Arc<CryptoProvider>, refusal: &'static str) -> Pinned {
        Pinned {
            pin,
            provider,
            refusal,
        }
    }
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match secret::equal(&Sha256::digest(end_entity.as_ref()), &self.pin) {
            true => Ok(ServerCertVerified::assertion()),
            false => Err(rustls::Error::General(self.refusal.to_owned())),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The socket of a connection to this member's failover port. Each read and
/// each write waits for the far end no longer than `wait`, and none goes on
/// after `until`, so a far end that sends a byte now and then does not keep
/// the connection open.
struct Waiting {
    stream: TcpStream,
    wait: Duration,
    until: Option<Instant>,
}

impl Waiting {
    /// How long the next read or write may take.
    fn left(&self) -> std::io::Result<Duration> {
        let Some(until) = self.until else {
            return Ok(self.wait);
        };
        let left = until.saturating_duration_since(Instant::now());
        match left.is_zero() {
            true => Err(std::io::Error::new(
                ErrorKind::TimedOut,
                "the far end took too long",
            )),
            false => Ok(left.min(self.wait)),
        }
    }
}

impl Read for Waiting {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buffer)
    }
}

impl Write for Waiting {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A connection to this member's failover port, its handshake done.
pub struct Incoming {
    tls: StreamOwned<ServerConnection, Waiting>,
}

impl Incoming {
    /// Takes `stream` through TLS, all of which may last as long as one wait
    /// at a beat of `beat` seconds.
    pub fn accept(
        config: &Arc<ServerConfig>,
        stream: TcpStream,
        beat: u64,
    ) -> Result<Incoming, String> {
        let connection = ServerConnection::new(Arc::clone(config))
            .map_err(|error| format!("TLS could not start: {error}"))?;
        let wait = read_wait(beat);
        let socket = Waiting {
            stream,
            wait,
            until: Some(Instant::now() + wait),
        };
        let mut tls = StreamOwned::new(connection, socket);
        handshake(&mut tls.conn, &mut tls.sock)?;
        Ok(Incoming { tls })
    }

    /// The fingerprint of the certificate the far end presented; none for
    /// a connection without one.
    pub fn fingerprint(&self) -> Option<String> {
        self.tls
            .conn
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .map(fingerprint)
    }

    /// Reads the request. Whoever is no `member` of the cluster may send only
    /// a short one, all of it within one wait, and the error quotes nothing of
    /// it.
    pub fn request(&mut self, member: bool) -> Result<Request, String> {
        let limit = match member {
            true => None,
            false => Some(STRANGER_LIMIT),
        };
        let wait = self.tls.sock.wait;
        self.tls.sock.until = limit.map(|_bytes| Instant::now() + wait);
        let line = read_line(&mut self.tls, limit)?;
        self.tls.sock.until = None;
        serde_json::from_slice(&line).map_err(|error| match member {
            true => format!("the request is not one this panel reads: {error}"),
            false => format!(
                "the request is not one this panel reads from its character {} on",
                error.column()
            ),
        })
    }

    /// Writes `reply` and closes the connection.
    pub fn reply(mut self, reply: &Reply) -> Result<(), String> {
        write_line(&mut self.tls, reply)?;
        self.tls.conn.send_close_notify();
        self.tls
            .flush()
            .map_err(|error| format!("the reply could not be sent: {error}"))
    }
}

/// Sends `request` to the member at `address`, `host:port`, and reads its
/// reply, waiting as a beat of `beat` seconds allows. With `expect`, the
/// member there must have one of those fingerprints.
pub fn exchange(
    config: &Arc<ClientConfig>,
    address: &str,
    expect: Option<&[String]>,
    request: &Request,
    beat: u64,
) -> Result<Reply, String> {
    let stream = connect(address, beat)?;
    let name = ServerName::try_from(MEMBER_NAME)
        .map_err(|error| format!("{MEMBER_NAME} is not a usable name: {error}"))?;
    let connection = ClientConnection::new(Arc::clone(config), name)
        .map_err(|error| format!("{address}: TLS could not start: {error}"))?;
    let mut tls = StreamOwned::new(connection, stream);
    handshake(&mut tls.conn, &mut tls.sock).map_err(|error| format!("{address}: {error}"))?;
    if let Some(expect) = expect {
        let found = tls
            .conn
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .map(fingerprint);
        let known = found.is_some_and(|found| expect.contains(&found));
        if !known {
            return Err(format!(
                "{address} replied with a certificate other than the member's it should have"
            ));
        }
    }
    write_line(&mut tls, request).map_err(|error| format!("{address}: {error}"))?;
    let line = read_line(&mut tls, None).map_err(|error| format!("{address}: {error}"))?;
    serde_json::from_slice(&line)
        .map_err(|error| format!("{address}: the reply is not one this panel reads: {error}"))
}

/// Drives a TLS handshake on a blocking socket to its end.
fn handshake<C, D>(connection: &mut C, socket: &mut (impl Read + Write)) -> Result<(), String>
where
    C: std::ops::DerefMut<Target = rustls::ConnectionCommon<D>>,
{
    while connection.is_handshaking() {
        connection
            .complete_io(socket)
            .map_err(|error| format!("the TLS handshake failed: {error}"))?;
    }
    Ok(())
}

/// A connection to `address`, trying each address its name resolves to.
fn connect(address: &str, beat: u64) -> Result<TcpStream, String> {
    let candidates: Vec<SocketAddr> = address
        .to_socket_addrs()
        .map_err(|error| format!("{address}: {error}"))?
        .collect();
    let mut failures = Vec::new();
    for candidate in candidates {
        match TcpStream::connect_timeout(&candidate, connect_wait(beat)) {
            Ok(stream) => {
                set_waits(&stream, beat)?;
                return Ok(stream);
            }
            Err(error) => failures.push(format!("{candidate}: {error}")),
        }
    }
    match failures.is_empty() {
        true => Err(format!("{address} names no address")),
        false => Err(format!("{address}: {}", failures.join("; "))),
    }
}

fn set_waits(stream: &TcpStream, beat: u64) -> Result<(), String> {
    stream
        .set_read_timeout(Some(read_wait(beat)))
        .and_then(|()| stream.set_write_timeout(Some(read_wait(beat))))
        .map_err(|error| format!("the connection's waits could not be set: {error}"))
}

/// One line from `stream`, without its newline; with `limit`, a line longer
/// than that is refused.
fn read_line(stream: &mut impl Read, limit: Option<u64>) -> Result<Vec<u8>, String> {
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    let read = match limit {
        Some(limit) => (&mut reader).take(limit).read_until(b'\n', &mut line),
        None => reader.read_until(b'\n', &mut line),
    };
    if let Err(error) = read {
        return Err(
            match line.is_empty() && error.kind() == ErrorKind::UnexpectedEof {
                true => SENT_NOTHING.to_owned(),
                false => format!("the connection failed: {error}"),
            },
        );
    }
    if line.is_empty() {
        return Err(SENT_NOTHING.to_owned());
    }
    if line.last() != Some(&b'\n') {
        return Err(match limit {
            Some(limit) if u64::try_from(line.len()).is_ok_and(|length| length >= limit) => {
                format!(
                    "the request is longer than the {limit} bytes a connection without a \
                     member's certificate may send"
                )
            }
            Some(_) | None => "the connection closed before a whole line came".to_owned(),
        });
    }
    line.pop();
    Ok(line)
}

fn write_line(stream: &mut impl Write, value: &impl Serialize) -> Result<(), String> {
    let mut line = serde_json::to_vec(value)
        .map_err(|error| format!("the message could not be written: {error}"))?;
    line.push(b'\n');
    stream
        .write_all(&line)
        .and_then(|()| stream.flush())
        .map_err(|error| format!("the connection failed: {error}"))
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    use super::*;
    use crate::failover_fixtures as fixtures;

    fn identity(certificate: &str, key: &str) -> Identity {
        Identity {
            ca: fixtures::ca().to_owned(),
            certificate: certificate.to_owned(),
            key: Zeroizing::new(key.to_owned()),
        }
    }

    /// What a test listener found: the far end's fingerprint and request.
    type Seen = mpsc::Receiver<Result<(Option<String>, Request), String>>;

    /// A request to send between members in the tests.
    const HANDOVER: Request = Request::HandOver { failback: true };

    /// The beat the tests wait by.
    const BEAT: u64 = crate::failover::Timings::DEFAULT.beat();

    /// A failover port for `server` on the loopback that takes one
    /// connection and replies to its request; what it found comes back on the
    /// channel.
    fn listen(server: Identity) -> (String, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let config = listener_config(&server).unwrap();
        let (found, seen) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let result = Incoming::accept(&config, stream, BEAT).and_then(|mut incoming| {
                let peer = incoming.fingerprint();
                let request = incoming.request(peer.is_some())?;
                incoming.reply(&Reply::HandingOver)?;
                Ok((peer, request))
            });
            found.send(result).unwrap();
        });
        (address, seen)
    }

    /// As [`listen`], but the port reads the request and closes the
    /// connection without a reply, as a primary that cannot read it does.
    fn listen_without_reply(server: Identity) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let config = listener_config(&server).unwrap();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut incoming = Incoming::accept(&config, stream, BEAT).unwrap();
            incoming.request(true).unwrap();
        });
        address
    }

    #[test]
    fn a_far_end_that_closes_without_a_reply_has_sent_nothing() {
        let address = listen_without_reply(identity(fixtures::alpha(), fixtures::alpha_key()));
        let config = member_config(&identity(fixtures::beta(), fixtures::beta_key())).unwrap();
        let alpha = fingerprint_of(fixtures::alpha()).unwrap();
        let expect = Some(std::slice::from_ref(&alpha));
        let error = exchange(&config, &address, expect, &HANDOVER, BEAT).unwrap_err();
        assert_eq!(error, format!("{address}: {SENT_NOTHING}"));
        assert_eq!(read_line(&mut &b""[..], None).unwrap_err(), SENT_NOTHING);
        let cut = read_line(&mut &b"{\"hand"[..], None).unwrap_err();
        assert_eq!(cut, "the connection closed before a whole line came");
    }

    #[test]
    fn a_primary_that_sends_no_reply_is_older_by_its_image_or_on_a_host_by_its_version() {
        let own = Versions::own();
        assert_eq!(
            older_primary_words_in("alpha", true),
            format!(
                "syncing waits because alpha runs an image older than this server's {own}: \
                 upgrade alpha, or promote this server first"
            )
        );
        assert_eq!(
            older_primary_words_in("alpha", false),
            format!(
                "syncing waits because alpha runs an older version than this server's {own}: \
                 upgrade alpha, or promote this server first"
            )
        );
        assert_eq!(
            older_primary_join_words_in("alpha", true),
            format!(
                "alpha runs an image older than this server's {own}, so this server cannot \
                 join: start this server on the image alpha runs to join, or upgrade alpha"
            )
        );
        assert_eq!(
            older_primary_join_words_in("alpha", false),
            format!(
                "alpha runs an older version than this server's {own}, so this server cannot \
                 join: install the version alpha runs on this server to join, or upgrade alpha"
            )
        );
    }

    #[test]
    fn a_member_key_with_a_zero_before_its_private_value_still_forms_a_pair() {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let certificate = rcgen::CertificateParams::new(vec![MEMBER_NAME.to_owned()])
            .unwrap()
            .self_signed(&pair)
            .unwrap()
            .pem();
        let member = identity(
            &certificate,
            &crate::private_key::tests::padded_p256_pem(&pair),
        );
        listener_config(&member).unwrap();
        member_config(&member).unwrap();
    }

    #[test]
    fn members_agree_on_the_hybrid_post_quantum_key_exchange() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let config = listener_config(&identity(fixtures::alpha(), fixtures::alpha_key())).unwrap();
        let accepted = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut connection = rustls::ServerConnection::new(config).unwrap();
            while connection.is_handshaking() {
                connection.complete_io(&mut stream).unwrap();
            }
            connection
                .negotiated_key_exchange_group()
                .map(|group| group.name())
        });
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        let mut connection = rustls::ClientConnection::new(
            member_config(&identity(fixtures::beta(), fixtures::beta_key())).unwrap(),
            ServerName::try_from(MEMBER_NAME).unwrap(),
        )
        .unwrap();
        while connection.is_handshaking() {
            connection.complete_io(&mut stream).unwrap();
        }
        let group = connection
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
        assert_eq!(accepted.join().unwrap(), group);
    }

    #[test]
    fn versions_compare_part_by_part_and_the_older_server_is_the_one_to_upgrade() {
        assert_eq!(version_order("2.10.0", "2.9.0"), Ordering::Greater);
        assert_eq!(version_order("10.0.0", "9.9.9"), Ordering::Greater);
        assert_eq!(version_order("2.1.0", "2.1.1"), Ordering::Less);
        assert_eq!(version_order("2.1.0", "2.1.0"), Ordering::Equal);
        let own = Versions::own();
        let older = Versions {
            panel: "0.1.0".to_owned(),
            image: Some("2.9.0".to_owned()),
        };
        let newer = Versions {
            panel: "999.0.0".to_owned(),
            image: None,
        };
        assert_eq!(
            primary_version_words("alpha", &older),
            format!(
                "syncing waits because alpha runs image 2.9.0 (ocpanel 0.1.0) and this server \
                 runs {own}: upgrade alpha, or promote this server first"
            )
        );
        assert_eq!(
            primary_version_words("alpha", &newer),
            format!(
                "syncing waits because alpha runs ocpanel 999.0.0 and this server runs {own}: \
                 upgrade this server"
            )
        );
        assert_eq!(
            join_version_words("alpha", &older),
            format!(
                "alpha runs image 2.9.0 (ocpanel 0.1.0) and this server runs {own}, so this \
                 server cannot join: start this server on image 2.9.0 (ocpanel 0.1.0) to join, \
                 or upgrade alpha"
            )
        );
        assert!(join_version_words("alpha", &newer).ends_with("cannot join: upgrade this server"));
    }

    #[test]
    fn a_members_versions_name_its_image_when_the_image_gives_one() {
        let both = Versions {
            panel: "1.0.0".to_owned(),
            image: Some("3.0.0".to_owned()),
        };
        assert_eq!(both.to_string(), "image 3.0.0 (ocpanel 1.0.0)");
        let blank = Versions {
            panel: "1.0.0".to_owned(),
            image: Some(String::new()),
        };
        assert_eq!(blank.to_string(), "ocpanel 1.0.0");
        let none = Versions {
            panel: "1.0.0".to_owned(),
            image: None,
        };
        assert_eq!(none.to_string(), "ocpanel 1.0.0");
    }

    #[test]
    fn members_know_each_other_by_their_certificates() {
        let (address, seen) = listen(identity(fixtures::alpha(), fixtures::alpha_key()));
        let config = member_config(&identity(fixtures::beta(), fixtures::beta_key())).unwrap();
        let alpha = fingerprint_of(fixtures::alpha()).unwrap();
        let expect = Some(std::slice::from_ref(&alpha));
        let reply = exchange(&config, &address, expect, &HANDOVER, BEAT).unwrap();
        assert_eq!(reply, Reply::HandingOver);
        let (peer, request) = seen.recv().unwrap().unwrap();
        assert_eq!(peer, Some(fingerprint_of(fixtures::beta()).unwrap()));
        assert_eq!(request, HANDOVER);
    }

    #[test]
    fn a_member_that_replies_with_another_certificate_is_refused() {
        let (address, _seen) = listen(identity(fixtures::alpha(), fixtures::alpha_key()));
        let config = member_config(&identity(fixtures::beta(), fixtures::beta_key())).unwrap();
        let witness = fingerprint_of(fixtures::witness()).unwrap();
        let expect = Some(std::slice::from_ref(&witness));
        let error = exchange(&config, &address, expect, &HANDOVER, BEAT).unwrap_err();
        assert!(error.contains("certificate other than"), "{error}");
    }

    #[test]
    fn a_certificate_from_another_ca_does_not_get_through_the_handshake() {
        let (address, seen) = listen(identity(fixtures::alpha(), fixtures::alpha_key()));
        let outsider = Identity {
            ca: fixtures::ca().to_owned(),
            certificate: fixtures::outsider().to_owned(),
            key: Zeroizing::new(fixtures::outsider_key().to_owned()),
        };
        let config = member_config(&outsider).unwrap();
        assert!(exchange(&config, &address, None, &HANDOVER, BEAT).is_err());
        let error = seen.recv().unwrap().unwrap_err();
        assert!(error.contains("handshake"), "{error}");
    }

    #[test]
    fn a_new_member_joins_only_the_server_its_token_pins() {
        let (address, seen) = listen(identity(fixtures::alpha(), fixtures::alpha_key()));
        let pinned = join_config(pin_of(fixtures::alpha()).unwrap()).unwrap();
        let join = Request::Join {
            secret: "s".to_owned(),
            name: "gamma".to_owned(),
            kind: Kind::Server,
            host: None,
            port: DEFAULT_PORT,
            request: "csr".to_owned(),
            primary: "alpha.example:8445".to_owned(),
            version: Some(VERSION.to_owned()),
            image: Some("3.0.0".to_owned()),
        };
        assert_eq!(
            exchange(&pinned, &address, None, &join, BEAT).unwrap(),
            Reply::HandingOver
        );
        let (peer, request) = seen.recv().unwrap().unwrap();
        assert_eq!(peer, None);
        assert_eq!(request, join);
        let (address, _seen) = listen(identity(fixtures::alpha(), fixtures::alpha_key()));
        let other = join_config(pin_of(fixtures::beta()).unwrap()).unwrap();
        let error = exchange(&other, &address, None, &join, BEAT).unwrap_err();
        assert!(error.contains("handshake"), "{error}");
    }

    #[test]
    fn a_long_request_without_a_members_certificate_is_refused() {
        let (address, seen) = listen(identity(fixtures::alpha(), fixtures::alpha_key()));
        let pinned = join_config(pin_of(fixtures::alpha()).unwrap()).unwrap();
        let join = Request::Join {
            secret: "s".repeat(70 * 1024),
            name: "gamma".to_owned(),
            kind: Kind::Server,
            host: None,
            port: DEFAULT_PORT,
            request: "csr".to_owned(),
            primary: "alpha.example:8445".to_owned(),
            version: Some(VERSION.to_owned()),
            image: Some("3.0.0".to_owned()),
        };
        assert!(exchange(&pinned, &address, None, &join, BEAT).is_err());
        let error = seen.recv().unwrap().unwrap_err();
        assert!(error.contains("longer than"), "{error}");
    }

    /// What alpha's failover port makes, at a beat of one second, of a
    /// connection that `send` writes to, and how long it takes.
    fn slowly(
        send: impl FnOnce(TcpStream) + Send + 'static,
    ) -> (Result<Request, String>, Duration) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let config = listener_config(&identity(fixtures::alpha(), fixtures::alpha_key())).unwrap();
        thread::spawn(move || send(TcpStream::connect(address).unwrap()));
        let (stream, _) = listener.accept().unwrap();
        let started = Instant::now();
        let outcome = Incoming::accept(&config, stream, 1).and_then(|mut incoming| {
            let member = incoming.fingerprint().is_some();
            incoming.request(member)
        });
        (outcome, started.elapsed())
    }

    /// Writes `bytes` one by one, `pause` milliseconds apart, and leaves it to
    /// the far end to close the connection.
    fn trickle(connection: &mut (impl Read + Write), bytes: &[u8], pause: u64) {
        for byte in bytes {
            let sent = connection
                .write_all(&[*byte])
                .and_then(|()| connection.flush());
            if sent.is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(pause));
        }
        let mut open = true;
        while open {
            open = connection.read(&mut [0; 64]).is_ok_and(|read| read > 0);
        }
    }

    /// A connection of `config` over `stream`.
    fn over(
        config: Arc<ClientConfig>,
        stream: TcpStream,
    ) -> StreamOwned<ClientConnection, TcpStream> {
        let name = ServerName::try_from(MEMBER_NAME).unwrap();
        StreamOwned::new(ClientConnection::new(config, name).unwrap(), stream)
    }

    #[test]
    fn a_handshake_sent_byte_by_byte_ends_after_one_wait() {
        let (outcome, took) = slowly(|mut stream| {
            let start_of_a_long_record = [&[22, 3, 1, 2, 0][..], &[1; 40][..]].concat();
            trickle(&mut stream, &start_of_a_long_record, 250);
        });
        let error = outcome.unwrap_err();
        assert!(error.contains("handshake"), "{error}");
        assert!((1_500..4_000).contains(&took.as_millis()), "{took:?}");
    }

    #[test]
    fn a_request_sent_byte_by_byte_without_a_members_certificate_ends_after_one_wait() {
        let (outcome, took) = slowly(|stream| {
            let pinned = join_config(pin_of(fixtures::alpha()).unwrap()).unwrap();
            trickle(&mut over(pinned, stream), &[b' '; 40], 250);
        });
        let error = outcome.unwrap_err();
        assert!(error.starts_with("the connection failed"), "{error}");
        assert!((1_500..5_000).contains(&took.as_millis()), "{took:?}");
    }

    #[test]
    fn an_error_quotes_a_members_request_and_no_strangers() {
        let sent = |config: Arc<ClientConfig>| {
            let (outcome, _took) =
                slowly(move |stream| trickle(&mut over(config, stream), b"{\"mark\":1}\n", 0));
            outcome.unwrap_err()
        };
        let stranger = sent(join_config(pin_of(fixtures::alpha()).unwrap()).unwrap());
        assert!(stranger.contains("from its character"), "{stranger}");
        assert!(!stranger.contains("mark"), "{stranger}");
        let member =
            sent(member_config(&identity(fixtures::beta(), fixtures::beta_key())).unwrap());
        assert!(member.contains("`mark`"), "{member}");
    }

    #[test]
    fn a_members_request_may_take_longer_than_one_wait() {
        let (outcome, took) = slowly(|stream| {
            let beta = member_config(&identity(fixtures::beta(), fixtures::beta_key())).unwrap();
            let mut line = serde_json::to_vec(&HANDOVER).unwrap();
            line.push(b'\n');
            trickle(&mut over(beta, stream), &line, 100);
        });
        assert_eq!(outcome.unwrap(), HANDOVER);
        assert!(took > read_wait(1), "{took:?}");
    }
}
