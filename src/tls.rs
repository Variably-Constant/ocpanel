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

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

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
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS could not be set up: {error}"))?;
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
    let mut config = builder.with_single_cert(chain, key).map_err(|error| {
        format!("the panel's certificate and key do not form a usable pair: {error}")
    })?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.require_ems = fips_approved();
    Ok(Arc::new(config))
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

/// Whether this process's TLS uses only FIPS-approved algorithms, once set:
/// by `set_fips_approved` in the web process, else from PANEL_FIPS_MODE at
/// the first connection.
static FIPS_APPROVED: OnceLock<bool> = OnceLock::new();

/// Sets, for the web process, whose environment is cleared, whether its TLS
/// uses only FIPS-approved algorithms, as its launch message says. Fails
/// after the first connection.
pub fn set_fips_approved(on: bool) -> Result<(), String> {
    FIPS_APPROVED.set(on).map_err(|refused| {
        format!("FIPS mode {refused} must be set before the first TLS connection")
    })
}

/// Whether this process's TLS uses only FIPS-approved algorithms: as set for
/// the web process, else as PANEL_FIPS_MODE says, which the entrypoint sets
/// to FIPS_MODE's value, read the way it reads a yes-or-no setting.
pub fn fips_approved() -> bool {
    *FIPS_APPROVED.get_or_init(|| match std::env::var_os("PANEL_FIPS_MODE") {
        Some(value) => matches!(
            value.to_string_lossy().to_ascii_lowercase().as_str(),
            "1" | "y" | "yes" | "true" | "on"
        ),
        None => false,
    })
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
/// except that with FIPS mode on its key exchange is over P-384 alone.
fn served_provider() -> Arc<CryptoProvider> {
    Arc::new(narrowed(
        rustls::crypto::aws_lc_rs::default_provider(),
        fips_approved(),
        End::Served,
    ))
}

/// Which end of a connection a crypto provider serves: the panel's and the
/// portal's HTTPS, which browsers open, or a connection the panel opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Served,
    Dialed,
}

/// `provider` as it is, or, when `fips`, its FIPS-approved part: the
/// AES-GCM cipher suites of TLS 1.3 and 1.2, and key exchange over P-384
/// alone where browsers connect, else over P-384, then P-256. A rustls
/// server takes the first group in the client's list that it supports, and
/// browsers list P-256 before P-384.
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
        provider.kx_groups = match end {
            End::Served => vec![kx_group::SECP384R1],
            End::Dialed => vec![kx_group::SECP384R1, kx_group::SECP256R1],
        };
    }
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

    #[test]
    fn text_without_a_certificate_is_refused() {
        let error = server_config("not pem", "not pem", None).unwrap_err();
        assert!(error.contains("certificate chain"), "{error}");
    }

    #[test]
    fn fips_mode_uses_only_aes_gcm_and_serves_p384_alone() {
        use rustls::{CipherSuite, NamedGroup};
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
}
