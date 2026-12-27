//! The panel's TLS settings, built from the PEM text in the launch message:
//! TLS 1.3 and 1.2 with rustls's safe defaults and the aws-lc-rs provider,
//! whose key exchange prefers the hybrid post-quantum X25519MLKEM768,
//! HTTP/1.1 only, and client certificates from the image's CA when they are
//! required. With FIPS_MODE on, every connection uses only FIPS-approved
//! algorithms: AES-GCM, and key exchange over P-384 on the panel's and the
//! portal's HTTPS and over P-384 or P-256 elsewhere; TLS 1.2 connections to
//! the panel's own ports must use the extended master secret.
//! Also the TLS settings of the panel's own HTTPS calls, with the public CAs
//! or a bundle of their own.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls::{ConfigBuilder, InconsistentKeys, RootCertStore, ServerConfig, WantsVerifier};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use crate::app_certs::Certificates;
use crate::console::log_warn;
use crate::kit;

/// Builds the server configuration. `chain_pem` has the panel's
/// certificate first and the CA after it; `client_ca_pem`, when given, is the
/// CA every browser's certificate must chain to.
pub fn server_config(
    chain_pem: &str,
    key_pem: &str,
    client_ca_pem: Option<&str>,
) -> Result<Arc<ServerConfig>, String> {
    let chain = certificates(chain_pem, "the certificate chain")?;
    let key = crate::private_key::private_key(key_pem, "the private key")?;
    let provider = served_provider();
    let builder = serving(&provider)?;
    let builder = match client_ca_pem {
        None => builder.with_no_client_auth(),
        Some(pem) => {
            let mut roots = RootCertStore::empty();
            for certificate in certificates(pem, "the client certificate CA")? {
                roots
                    .add(certificate)
                    .map_err(|error| format!("the client certificate CA is not usable: {error}"))?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|error| format!("client certificates could not be set up: {error}"))?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let config = builder.with_single_cert(chain, key).map_err(|error| {
        format!("the panel's certificate and key do not form a usable pair: {error}")
    })?;
    Ok(finished(config))
}

/// Builds the server configuration of the web apps' port, which many host
/// names lead to: the portal's certificate, `chain_pem` with its key, and
/// those in `more`. A connection gets the first one that covers the host name
/// it is for, and the portal's when none does. Beside the configuration, the
/// reasons why some of `more` are left out.
pub fn server_config_by_name(
    chain_pem: &str,
    key_pem: &str,
    more: &[Certificates],
) -> Result<(Arc<ServerConfig>, Vec<String>), String> {
    let provider = served_provider();
    let mut problems = Vec::new();
    let mut served = vec![Named {
        pair: pair(chain_pem, "", &signing_key(key_pem, &provider)?)?,
        names: names_in(chain_pem, &mut problems),
    }];
    for further in more {
        let key = match signing_key(&further.key_pem, &provider) {
            Ok(key) => key,
            Err(problem) => {
                problems.push(problem);
                continue;
            }
        };
        for pem in &further.certificates {
            match pair(pem, &further.chain_pem, &key) {
                Ok(pair) => served.push(Named {
                    pair,
                    names: names_in(pem, &mut problems),
                }),
                Err(problem) => problems.push(problem),
            }
        }
    }
    let config = serving(&provider)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ByName(served)));
    Ok((finished(config), problems))
}

/// The start of every HTTPS port's configuration.
fn serving(
    provider: &Arc<CryptoProvider>,
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, String> {
    ServerConfig::builder_with_provider(Arc::clone(provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS could not be set up: {error}"))
}

/// `config` with what every HTTPS port shares: HTTP/1.1 alone, and in FIPS
/// mode the extended master secret.
fn finished(mut config: ServerConfig) -> Arc<ServerConfig> {
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.require_ems = fips_approved();
    Arc::new(config)
}

/// The private key in `pem`, to sign handshakes with.
fn signing_key(pem: &str, provider: &CryptoProvider) -> Result<Arc<dyn SigningKey>, String> {
    let key = crate::private_key::private_key(pem, "the private key")?;
    provider
        .key_provider
        .load_private_key(key)
        .map_err(|error| format!("the private key is not usable: {error}"))
}

/// The certificate `pem`, followed by those in `chain_pem`, with its key.
fn pair(
    pem: &str,
    chain_pem: &str,
    key: &Arc<dyn SigningKey>,
) -> Result<Arc<CertifiedKey>, String> {
    let chain = certificates(&format!("{pem}\n{chain_pem}"), "the certificate chain")?;
    let pair = CertifiedKey::new(chain, Arc::clone(key));
    match pair.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(InconsistentKeys::Unknown)) => {
            Ok(Arc::new(pair))
        }
        Err(error) => Err(format!(
            "a certificate and its key do not form a usable pair: {error}"
        )),
    }
}

/// Checks that the key in `key_pem` belongs to the first certificate in
/// `chain_pem`.
pub fn check_pair(chain_pem: &str, key_pem: &str) -> Result<(), String> {
    let key = signing_key(key_pem, &provider())?;
    pair(chain_pem, "", &key).map(|_pair| ())
}

/// The names the certificate `pem` covers; none, with the reason added to
/// `problems`, when they cannot be read.
fn names_in(pem: &str, problems: &mut Vec<String>) -> Vec<String> {
    match kit::certificate_facts(pem) {
        Ok(facts) => facts.names,
        Err(problem) => {
            problems.push(format!("a certificate's names cannot be read: {problem}"));
            Vec::new()
        }
    }
}

/// Whether the name `name` in a certificate, such as `*.example.com`, covers
/// the host name `host`. A wildcard stands for one label.
pub fn covers(name: &str, host: &str) -> bool {
    match name.strip_prefix("*.") {
        Some(parent) => host
            .split_once('.')
            .is_some_and(|(_label, rest)| rest.eq_ignore_ascii_case(parent)),
        None => name.eq_ignore_ascii_case(host),
    }
}

/// A certificate with its key, and the names it covers.
#[derive(Debug)]
struct Named {
    pair: Arc<CertifiedKey>,
    names: Vec<String>,
}

/// The certificates of a port that many host names lead to, never empty.
#[derive(Debug)]
struct ByName(Vec<Named>);

impl ByName {
    /// The first certificate that covers `host`, else the first of all.
    fn of(&self, host: Option<&str>) -> Option<&Named> {
        host.and_then(|host| {
            self.0
                .iter()
                .find(|served| served.names.iter().any(|name| covers(name, host)))
        })
        .or_else(|| self.0.first())
    }
}

impl ResolvesServerCert for ByName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.of(hello.server_name())
            .map(|served| Arc::clone(&served.pair))
    }
}

/// Every certificate in a PEM text, in order; none is an error.
pub(crate) fn certificates(pem: &str, what: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let certificates = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("{what} is not valid PEM: {error}"))?;
    if certificates.is_empty() {
        return Err(format!("{what} contains no certificate"));
    }
    Ok(certificates)
}

/// What the last launch message says about FIPS mode, in the web process:
/// UNTOLD before the first one, and in every other process.
static TOLD: AtomicU8 = AtomicU8::new(UNTOLD);
const UNTOLD: u8 = 0;
const OFF: u8 = 1;
const ON: u8 = 2;

/// The settings a plain host's panel stored, whose FIPS_MODE this process's
/// TLS follows.
static STORED: OnceLock<PathBuf> = OnceLock::new();

/// Sets, for the web process, whose environment is cleared, whether its TLS
/// uses only FIPS-approved algorithms, as its launch message says. TLS
/// settings built before stay as they are.
pub fn set_fips_approved(on: bool) {
    TOLD.store(if on { ON } else { OFF }, Ordering::Relaxed);
}

/// Has this process's TLS follow FIPS_MODE in `file`, a plain host's stored
/// settings, from now on. The first file stays.
pub fn follow_fips_mode_in(file: PathBuf) {
    STORED.get_or_init(|| file);
}

/// Whether this process's TLS uses only FIPS-approved algorithms: as the
/// launch message told the web process, else as PANEL_FIPS_MODE or a plain
/// host's stored settings say.
pub fn fips_approved() -> bool {
    match TOLD.load(Ordering::Relaxed) {
        ON => true,
        OFF => false,
        _ => fips_in_environment() || STORED.get().is_some_and(|file| fips_stored_in(file)),
    }
}

/// Whether PANEL_FIPS_MODE is on, which the entrypoint sets to FIPS_MODE's
/// value, read the way it reads a yes-or-no setting.
fn fips_in_environment() -> bool {
    match std::env::var_os("PANEL_FIPS_MODE") {
        Some(value) => matches!(
            value.to_string_lossy().to_ascii_lowercase().as_str(),
            "1" | "y" | "yes" | "true" | "on"
        ),
        None => false,
    }
}

/// Whether FIPS_MODE is on in `file`, a plain host's stored settings. While
/// they cannot be read, only the approved algorithms are used.
fn fips_stored_in(file: &Path) -> bool {
    match crate::server_settings::read_stored(file) {
        Ok(stored) => crate::host_config::fips::wanted(&stored),
        Err(error) => {
            log_warn!(
                "tls",
                "only FIPS-approved algorithms are used, since the settings cannot be read: {error}"
            );
            true
        }
    }
}

/// The crypto provider of every TLS connection ocpanel opens, and of the
/// cluster members' port: aws-lc-rs, which prefers X25519MLKEM768 for key
/// exchange, limited to FIPS-approved algorithms when `fips_approved`.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(narrowed(
        rustls::crypto::aws_lc_rs::default_provider(),
        fips_approved(),
        End::Dialed,
    ))
}

/// The crypto provider of the panel's and the portal's HTTPS: `provider`,
/// with its key exchange groups in the order in which a server prefers them,
/// and P-384 alone with FIPS mode on.
fn served_provider() -> Arc<CryptoProvider> {
    Arc::new(narrowed(
        rustls::crypto::aws_lc_rs::default_provider(),
        fips_approved(),
        End::Served,
    ))
}

/// The names of the key exchange groups of the panel's and the portal's
/// HTTPS, the one they prefer first.
pub fn served_groups() -> Vec<String> {
    served_provider()
        .kx_groups
        .iter()
        .map(|group| format!("{:?}", group.name()))
        .collect()
}

/// Which end of a connection a crypto provider serves: the panel's and the
/// portal's HTTPS, which browsers open, or a connection the panel opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Served,
    Dialed,
}

/// `provider` for `end`. Where browsers connect, its key exchange groups are
/// in the order in which rustls picks one: the hybrid, then P-384, then the
/// browser's first of X25519 and P-256. When `fips`, its FIPS-approved part:
/// the AES-GCM cipher suites of TLS 1.3 and 1.2, and key exchange over P-384
/// alone where browsers connect, else over P-384, then P-256.
fn narrowed(mut provider: CryptoProvider, fips: bool, end: End) -> CryptoProvider {
    if fips {
        provider.cipher_suites = vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ];
    }
    provider.kx_groups = match (end, fips) {
        (End::Served, true) => vec![kx_group::SECP384R1],
        (End::Dialed, true) => vec![kx_group::SECP384R1, kx_group::SECP256R1],
        (End::Served, false) => vec![
            kx_group::X25519MLKEM768,
            kx_group::SECP384R1,
            kx_group::X25519,
            kx_group::SECP256R1,
        ],
        (End::Dialed, false) => return provider,
    };
    provider
}

/// The TLS settings of an HTTPS client that trusts the public CAs.
pub fn client() -> ureq::tls::TlsConfig {
    ureq::tls::TlsConfig::builder()
        .unversioned_rustls_crypto_provider(provider())
        .build()
}

/// The TLS settings of an HTTPS client that trusts the certificates in the
/// PEM file `bundle`, in place of the public CAs.
pub fn trusting(bundle: &std::path::Path) -> Result<ureq::tls::TlsConfig, String> {
    let pem = std::fs::read(bundle).map_err(|error| format!("{}: {error}", bundle.display()))?;
    trusting_pem(&pem, &bundle.display().to_string())
}

/// The TLS settings of an HTTPS client that trusts the certificates in the
/// PEM text `pem`, named `what` in errors, in place of the public CAs.
pub fn trusting_pem(pem: &[u8], what: &str) -> Result<ureq::tls::TlsConfig, String> {
    let mut certs = Vec::new();
    for item in ureq::tls::parse_pem(pem) {
        match item {
            Ok(ureq::tls::PemItem::Certificate(cert)) => certs.push(cert),
            // A key or another kind of section is no CA to trust.
            Ok(_other) => {}
            Err(error) => return Err(format!("{what}: {error}")),
        }
    }
    if certs.is_empty() {
        return Err(format!("{what} contains no certificate"));
    }
    Ok(ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::new_with_certs(&certs))
        .unversioned_rustls_crypto_provider(provider())
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;
    use rustls::crypto::SupportedKxGroup;
    use rustls::{
        ClientConfig, ClientConnection, ConnectionCommon, NamedGroup, ServerConnection, SideData,
    };
    use rustls_pki_types::ServerName;

    #[test]
    fn text_without_a_certificate_is_refused() {
        let error = server_config("not pem", "not pem", None).unwrap_err();
        assert!(error.contains("certificate chain"), "{error}");
    }

    #[test]
    fn fips_mode_uses_only_aes_gcm_and_serves_p384_alone() {
        use rustls::CipherSuite;
        let groups = |provider: &CryptoProvider| -> Vec<NamedGroup> {
            provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect()
        };
        for end in [End::Served, End::Dialed] {
            let fips = narrowed(rustls::crypto::aws_lc_rs::default_provider(), true, end);
            let suites: Vec<CipherSuite> = fips
                .cipher_suites
                .iter()
                .map(|suite| suite.suite())
                .collect();
            assert_eq!(
                suites,
                [
                    CipherSuite::TLS13_AES_256_GCM_SHA384,
                    CipherSuite::TLS13_AES_128_GCM_SHA256,
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                ],
                "{end:?}"
            );
            let usual = narrowed(rustls::crypto::aws_lc_rs::default_provider(), false, end);
            assert_eq!(
                usual.kx_groups.first().map(|group| group.name()),
                Some(NamedGroup::X25519MLKEM768),
                "{end:?}"
            );
            assert!(
                usual
                    .cipher_suites
                    .iter()
                    .any(|suite| suite.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
                "{end:?}"
            );
        }
        let served = narrowed(
            rustls::crypto::aws_lc_rs::default_provider(),
            true,
            End::Served,
        );
        assert_eq!(groups(&served), [NamedGroup::secp384r1]);
        let dialed = narrowed(
            rustls::crypto::aws_lc_rs::default_provider(),
            true,
            End::Dialed,
        );
        assert_eq!(
            groups(&dialed),
            [NamedGroup::secp384r1, NamedGroup::secp256r1]
        );
    }

    /// Passes the TLS records that wait in `from` on to `to`.
    fn pass<A: SideData, B: SideData>(
        from: &mut ConnectionCommon<A>,
        to: &mut ConnectionCommon<B>,
    ) {
        let mut sent = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut sent).unwrap();
        }
        let mut sent = sent.as_slice();
        while !sent.is_empty() {
            to.read_tls(&mut sent).unwrap();
            to.process_new_packets().unwrap();
        }
    }

    /// The key exchange that a server with `config` agrees on with a browser
    /// that trusts the CA `ca` and lists `groups` in this order.
    fn agreed(
        config: &Arc<ServerConfig>,
        ca: &str,
        groups: &[&'static dyn SupportedKxGroup],
    ) -> NamedGroup {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = groups.to_vec();
        let mut roots = RootCertStore::empty();
        for certificate in certificates(ca, "the CA").unwrap() {
            roots.add(certificate).unwrap();
        }
        let browser = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("panel.example.com").unwrap();
        let mut browser = ClientConnection::new(Arc::new(browser), name).unwrap();
        let mut server = ServerConnection::new(Arc::clone(config)).unwrap();
        while browser.is_handshaking() || server.is_handshaking() {
            pass(&mut browser, &mut server);
            pass(&mut server, &mut browser);
        }
        server.negotiated_key_exchange_group().unwrap().name()
    }

    #[test]
    fn a_page_is_served_with_the_strongest_key_exchange_the_browser_has() {
        use kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
        let dir = TestDir::new();
        let [_server, panel] = crate::imageca::tests::image_with_panel(dir.path());
        let read = |path: &std::path::Path| std::fs::read_to_string(path).unwrap();
        let ca = read(&dir.path().join("ca.pem"));
        let config = server_config(&read(&panel.certificate), &read(&panel.key), None).unwrap();
        let all = [X25519, SECP256R1, SECP384R1, X25519MLKEM768];
        assert_eq!(agreed(&config, &ca, &all), NamedGroup::X25519MLKEM768);
        assert_eq!(agreed(&config, &ca, &all[..3]), NamedGroup::secp384r1);
        assert_eq!(agreed(&config, &ca, &all[..2]), NamedGroup::X25519);
        assert_eq!(
            agreed(&config, &ca, &[SECP256R1, X25519]),
            NamedGroup::secp256r1
        );
        assert_eq!(
            served_groups(),
            ["X25519MLKEM768", "secp384r1", "X25519", "secp256r1"]
        );
    }
}
