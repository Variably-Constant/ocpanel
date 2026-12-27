//! The image's VPN server key moved to a new one in stages: the new key
//! and its certificate wait beside the server's own, kits and the portal
//! give clients both keys' pins meanwhile, and the new pair then takes the
//! first pair's place.

use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use rcgen::string::Ia5String;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyUsagePurpose, SanType};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

use crate::config::KeyType;
use crate::pki::{self, Signer};
use crate::{files, kit, peer};

/// Where a new certificate waits beside the server certificate
/// `certificate`.
pub fn next_certificate(certificate: &Path) -> PathBuf {
    certificate.with_file_name("server-cert-next.pem")
}

/// The image's server certificate and key, the CA that issued them, and the
/// marker that records the certificate the image made, all in one
/// directory.
pub struct Files {
    certificate: PathBuf,
    key: PathBuf,
    ca: PathBuf,
    ca_key: PathBuf,
    marker: PathBuf,
}

impl Files {
    /// The files beside the server certificate `certificate`, whose key is
    /// `key`.
    pub fn of(certificate: &Path, key: &Path) -> Files {
        Files {
            certificate: certificate.to_owned(),
            key: key.to_owned(),
            ca: certificate.with_file_name("ca.pem"),
            ca_key: certificate.with_file_name("ca-key.pem"),
            marker: certificate.with_file_name(".generated"),
        }
    }

    fn next_key(&self) -> PathBuf {
        self.key.with_file_name("server-key-next.pem")
    }

    /// Whether the image made the server certificate in place: its marker
    /// records this certificate.
    pub fn ours(&self) -> Result<bool, String> {
        let (Some(marker), Some(certificate)) = (
            read_optional(&self.marker)?,
            read_optional(&self.certificate)?,
        ) else {
            return Ok(false);
        };
        let recorded = marker
            .lines()
            .find_map(|line| line.strip_prefix("cert_sha256="));
        Ok(recorded == Some(digest(&certificate).as_str()))
    }

    /// Whether a new key waits to take the server key's place.
    pub fn waiting(&self) -> bool {
        next_certificate(&self.certificate).exists()
    }

    /// Makes a new key of kind `kind` at `now`, and a certificate for it
    /// from the image's CA with the server certificate's names and
    /// lifetime, to wait beside the server's own.
    pub fn prepare(&self, kind: KeyType, now: u64) -> Result<(), String> {
        let current = read(&self.certificate)?;
        let (mut params, lifetime) = params_like(&current)
            .map_err(|error| format!("{}: {error}", self.certificate.display()))?;
        pki::dated(&mut params, now, lifetime)?;
        params.key_usages = match kind {
            KeyType::Rsa3072 | KeyType::Rsa4096 => vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ],
            KeyType::P256
            | KeyType::P384
            | KeyType::P521
            | KeyType::MlDsa44
            | KeyType::MlDsa65
            | KeyType::MlDsa87 => vec![KeyUsagePurpose::DigitalSignature],
        };
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let key = pki::new_key(kind)?;
        let signer = Signer::from_pem(&read(&self.ca_key)?, "the image's CA key")?;
        let issuer = Issuer::from_ca_cert_pem(&read(&self.ca)?, &signer)
            .map_err(|error| format!("{}: {error}", self.ca.display()))?;
        let certificate = params
            .signed_by(&key, &issuer)
            .map_err(|error| format!("the new server certificate: {error}"))?;
        files::write_private(&self.next_key(), key.serialize_pem().as_bytes())?;
        files::write_readable(
            &next_certificate(&self.certificate),
            certificate.pem().as_bytes(),
        )
    }

    /// Moves the server to the new key that waits. The marker records the
    /// new certificate first, so the image keeps renewing it as its own;
    /// then the new key takes the server key's place, then the new
    /// certificate the server certificate's, which the image finishes at
    /// its next start when a switch stops between the two. ocserv presents
    /// the new pair once it reloads.
    pub fn switch(&self) -> Result<(), String> {
        let next = next_certificate(&self.certificate);
        let certificate = read(&next)?;
        let key = Zeroizing::new(read(&self.next_key())?);
        if !peer::fits(&certificate, &key)? {
            return Err("the new certificate is not for the new key".to_owned());
        }
        let facts = kit::certificate_facts(&certificate)?;
        let mut marker = format!(
            "cert_sha256={}\nexpires={}\n",
            digest(&certificate),
            facts.not_after
        );
        if let Some(subject) = read_optional(&self.marker)?.and_then(|marker| {
            marker
                .lines()
                .find_map(|line| line.strip_prefix("subject="))
                .map(str::to_owned)
        }) {
            marker.push_str(&format!("subject={subject}\n"));
        }
        files::write_readable(&self.marker, marker.as_bytes())?;
        rename(&self.next_key(), &self.key)?;
        rename(&next, &self.certificate)
    }
}

/// The organization that says which VPN server it is. Whoever connects sees
/// a certificate's names, with camouflage on too.
const VPN_SERVER: &str = "OCSERV";

/// Settings for a certificate with the subject's common name and
/// organization, and the alternative names, of the certificate `pem`, and
/// its lifetime in seconds. The organization [`VPN_SERVER`] is left out.
pub(crate) fn params_like(pem: &str) -> Result<(CertificateParams, u64), String> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|error| format!("it is not a PEM certificate: {error}"))?;
    let (_rest, x509) = X509Certificate::from_der(der.as_ref())
        .map_err(|error| format!("it cannot be read: {error}"))?;
    let mut params = pki::params(Vec::new())?;
    let subject = x509.subject();
    for name in subject.iter_common_name() {
        let name = name
            .as_str()
            .map_err(|error| format!("its common name cannot be read: {error}"))?;
        params.distinguished_name.push(DnType::CommonName, name);
    }
    for organization in subject.iter_organization() {
        let organization = organization
            .as_str()
            .map_err(|error| format!("its organization cannot be read: {error}"))?;
        if organization != VPN_SERVER {
            params
                .distinguished_name
                .push(DnType::OrganizationName, organization);
        }
    }
    let alternatives = x509
        .subject_alternative_name()
        .map_err(|error| format!("its alternative names cannot be read: {error}"))?;
    for name in alternatives
        .iter()
        .flat_map(|extension| &extension.value.general_names)
    {
        let san = match name {
            GeneralName::DNSName(dns) => SanType::DnsName(
                Ia5String::try_from(*dns).map_err(|error| format!("{dns}: {error}"))?,
            ),
            GeneralName::IPAddress(octets) => SanType::IpAddress(ip_of(octets)?),
            other => return Err(format!("it names {other}, which the image never issues")),
        };
        params.subject_alt_names.push(san);
    }
    let validity = x509.validity();
    let lifetime = validity
        .not_after
        .timestamp()
        .saturating_sub(validity.not_before.timestamp());
    let lifetime = u64::try_from(lifetime).map_err(|error| format!("its lifetime: {error}"))?;
    Ok((params, lifetime))
}

/// The IP address of an alternative name's four or sixteen octets.
fn ip_of(octets: &[u8]) -> Result<IpAddr, String> {
    match octets.len() {
        4 => <[u8; 4]>::try_from(octets)
            .map(IpAddr::from)
            .map_err(|error| error.to_string()),
        16 => <[u8; 16]>::try_from(octets)
            .map(IpAddr::from)
            .map_err(|error| error.to_string()),
        length => Err(format!("an IP address of {length} bytes")),
    }
}

/// The SHA-256 digest of `text` in lower-case hex, as sha256sum prints a
/// file's.
pub(crate) fn digest(text: &str) -> String {
    HEXLOWER.encode(&Sha256::digest(text.as_bytes()))
}

pub(crate) fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

pub(crate) fn read_optional(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

pub(crate) fn rename(from: &Path, to: &Path) -> Result<(), String> {
    fs::rename(from, to).map_err(|error| {
        format!(
            "{} could not take {}'s place: {error}",
            from.display(),
            to.display()
        )
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use rcgen::{BasicConstraints, IsCa};

    use super::*;
    use crate::testdir::TestDir;

    /// An image's certificates in `dir`, whose names say that it is a VPN:
    /// a P-384 CA, `VPN CA` of `OCSERV`, and a P-256 server certificate it
    /// issued for vpn.example.com, recorded in the marker.
    pub(crate) fn image(dir: &Path) -> Files {
        image_of(dir, "VPN CA", VPN_SERVER)
    }

    /// `image`'s certificates with a CA named `ca`, and `organization` in
    /// both.
    pub(crate) fn image_of(dir: &Path, ca: &str, organization: &str) -> Files {
        let ca_key = pki::new_key(KeyType::P384).unwrap();
        let mut ca_params = pki::params(Vec::new()).unwrap();
        ca_params.distinguished_name.push(DnType::CommonName, ca);
        ca_params
            .distinguished_name
            .push(DnType::OrganizationName, organization);
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let ca = ca_params.self_signed(&ca_key).unwrap();
        fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
        fs::write(dir.join("ca-key.pem"), ca_key.serialize_pem()).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let key = pki::new_key(KeyType::P256).unwrap();
        let mut params = pki::params(vec!["vpn.example.com".to_owned()]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "vpn.example.com");
        params
            .distinguished_name
            .push(DnType::OrganizationName, organization);
        params.not_before = pki::at(1_700_000_000).unwrap();
        params.not_after = pki::at(1_700_000_000 + 825 * 86_400).unwrap();
        let certificate = params.signed_by(&key, &issuer).unwrap().pem();
        fs::write(dir.join("server-cert.pem"), &certificate).unwrap();
        fs::write(dir.join("server-key.pem"), key.serialize_pem()).unwrap();
        let marker = format!(
            "cert_sha256={}\nexpires=1771280000\nsubject=vpn.example.com\n",
            digest(&certificate)
        );
        fs::write(dir.join(".generated"), marker).unwrap();
        Files::of(&dir.join("server-cert.pem"), &dir.join("server-key.pem"))
    }

    /// The whole subject and issuer of the certificate `pem`.
    pub(crate) fn names(pem: &str) -> (String, String) {
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let (_rest, certificate) = X509Certificate::from_der(der.as_ref()).unwrap();
        (
            certificate.subject().to_string(),
            certificate.issuer().to_string(),
        )
    }

    #[test]
    fn a_new_key_waits_with_the_server_s_names_then_takes_its_place() {
        let dir = TestDir::new();
        let files = image(dir.path());
        assert!(files.ours().unwrap());
        assert!(!files.waiting());
        let before = kit::certificate_facts(&read(&files.certificate).unwrap()).unwrap();
        files.prepare(KeyType::P384, 1_800_000_000).unwrap();
        assert!(files.waiting());
        let next = read(&next_certificate(&files.certificate)).unwrap();
        let after = kit::certificate_facts(&next).unwrap();
        assert_eq!(after.names, before.names);
        assert_eq!(after.not_after - after.not_before, 825 * 86_400);
        assert_eq!(after.key.label, "P-384");
        assert!(
            files.ours().unwrap(),
            "the server certificate is still in place"
        );
        files.switch().unwrap();
        assert!(!files.waiting());
        assert!(!dir.path().join("server-key-next.pem").exists());
        assert_eq!(read(&files.certificate).unwrap(), next);
        let key = read(&files.key).unwrap();
        assert!(peer::fits(&next, &key).unwrap());
        assert!(
            files.ours().unwrap(),
            "the marker records the new certificate"
        );
        let marker = read(&dir.path().join(".generated")).unwrap();
        assert!(marker.contains("subject=vpn.example.com\n"), "{marker}");
        assert!(
            marker.contains(&format!("expires={}\n", after.not_after)),
            "{marker}"
        );
    }

    #[test]
    fn a_new_key_s_certificate_keeps_every_organization_but_the_vpn_server_s_own() {
        for (organization, subject) in [
            (VPN_SERVER, "CN=vpn.example.com"),
            ("Example Ltd", "CN=vpn.example.com, O=Example Ltd"),
        ] {
            let dir = TestDir::new();
            let files = image_of(dir.path(), "Example CA", organization);
            files.prepare(KeyType::P384, 1_800_000_000).unwrap();
            let next = read(&next_certificate(&files.certificate)).unwrap();
            assert_eq!(names(&next).0, subject, "from {organization}");
        }
    }

    #[test]
    fn a_certificate_the_marker_does_not_record_is_not_the_image_s() {
        let dir = TestDir::new();
        let files = image(dir.path());
        fs::write(dir.path().join("server-cert.pem"), "the admin's own").unwrap();
        assert!(!files.ours().unwrap());
        fs::remove_file(dir.path().join(".generated")).unwrap();
        assert!(!files.ours().unwrap());
    }
}
