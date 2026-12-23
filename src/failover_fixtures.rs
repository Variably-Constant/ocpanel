//! Certificates and keys for the failover tests and the development server
//! alone: a cluster CA, the members alpha, beta and witness that it signed,
//! and, for the tests, outsider, signed by another CA. Every key is
//! ML-DSA-87, and every member certificate names member.failover.invalid and
//! serves both TLS ends, as the ones the panel issues by default do. They
//! are made once per process when first asked for, so no private key is
//! ever written to the repository. Release builds leave them out.

use std::sync::OnceLock;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};

/// One certificate and its private key, in PEM.
struct Identity {
    cert: String,
    key: String,
}

/// The cluster CA's certificate and the identities it and another CA
/// signed.
struct Fixtures {
    ca: String,
    alpha: Identity,
    beta: Identity,
    witness: Identity,
    #[cfg(test)]
    outsider: Identity,
}

/// A CA named `name` and its key.
fn authority(name: &str) -> Result<(String, Issuer<'static, KeyPair>), rcgen::Error> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), Issuer::new(params, key)))
}

/// The member `name`, signed by `issuer`, for both TLS ends.
fn member(name: &str, issuer: &Issuer<'static, KeyPair>) -> Result<Identity, rcgen::Error> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?;
    let mut params = CertificateParams::new(vec!["member.failover.invalid".to_owned()])?;
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let cert = params.signed_by(&key, issuer)?;
    Ok(Identity {
        cert: cert.pem(),
        key: key.serialize_pem(),
    })
}

fn generate() -> Result<Fixtures, rcgen::Error> {
    let (ca, issuer) = authority("ca")?;
    Ok(Fixtures {
        ca,
        alpha: member("alpha", &issuer)?,
        beta: member("beta", &issuer)?,
        witness: member("witness", &issuer)?,
        #[cfg(test)]
        outsider: member("outsider", &authority("other ca")?.1)?,
    })
}

fn fixtures() -> &'static Fixtures {
    static FIXTURES: OnceLock<Fixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| match generate() {
        Ok(fixtures) => fixtures,
        Err(error) => panic!("the failover fixtures could not be generated: {error}"),
    })
}

/// The cluster CA's certificate.
pub fn ca() -> &'static str {
    &fixtures().ca
}

pub fn alpha() -> &'static str {
    &fixtures().alpha.cert
}

pub fn alpha_key() -> &'static str {
    &fixtures().alpha.key
}

pub fn beta() -> &'static str {
    &fixtures().beta.cert
}

pub fn beta_key() -> &'static str {
    &fixtures().beta.key
}

pub fn witness() -> &'static str {
    &fixtures().witness.cert
}

pub fn witness_key() -> &'static str {
    &fixtures().witness.key
}

/// A member certificate another CA signed, which the cluster refuses.
#[cfg(test)]
pub fn outsider() -> &'static str {
    &fixtures().outsider.cert
}

#[cfg(test)]
pub fn outsider_key() -> &'static str {
    &fixtures().outsider.key
}
