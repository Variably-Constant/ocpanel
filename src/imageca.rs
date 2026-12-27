//! The image's own CA, which issues the VPN server's and the admin panel's
//! certificates: the files that contain it and the CA that replaces it, and the
//! certificates clients install to trust the server.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use rcgen::{
    BasicConstraints, DnType, DnValue, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyUsagePurpose,
    PublicKeyData,
};
use zeroize::Zeroizing;

use crate::config::KeyType;
use crate::kit::{self, CaFile};
use crate::pki::Signer;
use crate::{files, pki, serverkey};

/// A certificate the image issues from its CA: its file, its key's, the
/// marker that records it as the image's own when it has one, and whether
/// only its owner may read it.
pub struct Issued {
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub marker: Option<PathBuf>,
    pub private: bool,
}

/// The name clients get the image CA's certificate under.
pub const FILE: &str = "ca.crt";

/// The name clients get the replacing CA's certificate under.
pub const NEXT_FILE: &str = "ca-new.crt";

/// The name of a CA that says it is a VPN's. Whoever connects sees the name
/// of the CA that issued the server's certificate, with camouflage on too.
const VPN_CA: &str = "VPN CA";

/// The most characters a certificate's common name may have. A longer host
/// name is in the alternative names alone, which clients check.
const MAX_COMMON_NAME: usize = 64;

/// The image CA's certificate and key, those of the CA that replaces it
/// while it waits, and the VPN users given that CA, one name a line, in one
/// directory.
pub struct Files {
    certificate: PathBuf,
    key: PathBuf,
    next_certificate: PathBuf,
    next_key: PathBuf,
    given: PathBuf,
}

impl Files {
    /// The files beside the image CA's certificate `certificate`.
    pub fn of(certificate: &Path) -> Files {
        Files {
            certificate: certificate.to_owned(),
            key: certificate.with_file_name("ca-key.pem"),
            next_certificate: certificate.with_file_name("ca-next.pem"),
            next_key: certificate.with_file_name("ca-next-key.pem"),
            given: certificate.with_file_name("ca-next-given"),
        }
    }

    /// Records that `user` was given the CA that waits, in a kit or on the
    /// portal.
    pub fn give(&self, user: &str) -> Result<(), String> {
        let mut given = self.given()?;
        if given.insert(user.to_owned()) {
            let text: String = given.iter().map(|name| format!("{name}\n")).collect();
            files::write_readable(&self.given, text.as_bytes())?;
        }
        Ok(())
    }

    /// The VPN users given the CA that waits since it was made.
    pub fn given(&self) -> Result<BTreeSet<String>, String> {
        Ok(match serverkey::read_optional(&self.given)? {
            Some(text) => text
                .lines()
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect(),
            None => BTreeSet::new(),
        })
    }

    /// Whether the image made the CA and has its key, so that it can be
    /// replaced.
    pub fn ours(&self) -> bool {
        self.certificate.is_file() && self.key.is_file()
    }

    /// Whether a CA waits to replace the image's.
    pub fn waiting(&self) -> bool {
        self.next_certificate.exists()
    }

    /// Makes the CA that replaces the image's, on a key of kind `kind` at
    /// `now`, with the CA's names and lifetime: its key, then its
    /// certificate, beside the CA's own. One that replaces a CA named
    /// [`VPN_CA`] is named for `server`, the address clients connect to.
    pub fn replace(&self, server: &str, kind: KeyType, now: u64) -> Result<(), String> {
        let current = serverkey::read(&self.certificate)?;
        let (mut params, lifetime) = serverkey::params_like(&current)
            .map_err(|error| format!("{}: {error}", self.certificate.display()))?;
        let names = &mut params.distinguished_name;
        if names.get(&DnType::CommonName) == Some(&DnValue::from(VPN_CA)) {
            names.push(DnType::CommonName, format!("{server} CA"));
        }
        pki::dated(&mut params, now, lifetime)?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = pki::new_key(kind)?;
        let certificate = params
            .self_signed(&key)
            .map_err(|error| format!("the new CA: {error}"))?;
        remove_optional(&self.given)?;
        files::write_private(&self.next_key, key.serialize_pem().as_bytes())?;
        files::write_readable(&self.next_certificate, certificate.pem().as_bytes())
    }

    /// Retires the image's CA for the one that waits, at `now`: each of
    /// `issued` that either CA issued is issued again from the new CA with
    /// its own key, then the new key takes the CA key's place, then the new
    /// certificate the CA's. Until the last move a retirement can run again.
    pub fn retire(&self, issued: &[Issued], now: u64) -> Result<(), String> {
        let next = serverkey::read(&self.next_certificate)?;
        let next_key = Zeroizing::new(serverkey::read(&self.next_key)?);
        let current = serverkey::read(&self.certificate)?;
        let ours = [own_id(&current)?, own_id(&next)?];
        let name = kit::certificate_facts(&current)?.subject;
        let signer = Signer::from_pem(&next_key, "the new CA's key")?;
        let issuer = Issuer::from_ca_cert_pem(&next, &signer)
            .map_err(|error| format!("{}: {error}", self.next_certificate.display()))?;
        for target in issued {
            reissue(target, &issuer, &ours, Some(&name), now)?;
        }
        serverkey::rename(&self.next_key, &self.key)?;
        serverkey::rename(&self.next_certificate, &self.certificate)?;
        remove_optional(&self.given)
    }

    /// Finishes a retirement cut short between moving the new CA's key and
    /// its certificate into the CA's names: the certificate follows the key.
    /// True when there was one.
    pub fn finish_retire(&self) -> Result<bool, String> {
        if !(self.next_certificate.is_file() && !self.next_key.is_file()) {
            return Ok(false);
        }
        serverkey::rename(&self.next_certificate, &self.certificate)?;
        Ok(true)
    }

    /// Issues `target` again from the image's CA, at `now`, when its marker
    /// records it and another CA issued it, as after a cluster's primary
    /// retired the CA it came from. True when it did.
    pub fn renew(&self, target: &Issued, now: u64) -> Result<bool, String> {
        let (Some(marker), Some(pem)) = (
            target
                .marker
                .as_deref()
                .map(serverkey::read_optional)
                .transpose()?
                .flatten(),
            serverkey::read_optional(&target.certificate)?,
        ) else {
            return Ok(false);
        };
        let recorded = marker
            .lines()
            .find_map(|line| line.strip_prefix("cert_sha256="));
        let current = serverkey::read(&self.certificate)?;
        let own = own_id(&current)?;
        let issued_by = kit::key_ids(&pem)
            .map_err(|error| format!("{}: {error}", target.certificate.display()))?
            .issuer;
        if recorded != Some(serverkey::digest(&pem).as_str())
            || issued_by.is_none()
            || issued_by == own
        {
            return Ok(false);
        }
        let key = Zeroizing::new(serverkey::read(&self.key)?);
        let signer = Signer::from_pem(&key, "the CA's key")?;
        let issuer = Issuer::from_ca_cert_pem(&current, &signer)
            .map_err(|error| format!("{}: {error}", self.certificate.display()))?;
        reissue(target, &issuer, &[issued_by], None, now)
    }

    /// Moves `target` to a new key of kind `kind` at `now`, with a
    /// certificate for it from the image's CA with the certificate's names
    /// and lifetime: the pair waits beside it, the marker records the new
    /// certificate, then the key takes its place, then the certificate.
    /// Refused while the marker does not record the certificate in place.
    pub fn new_key(&self, target: &Issued, kind: KeyType, now: u64) -> Result<(), String> {
        let marker = target
            .marker
            .as_deref()
            .ok_or_else(|| format!("{} has no marker", target.certificate.display()))?;
        let pem = serverkey::read(&target.certificate)?;
        let old = serverkey::read(marker)?;
        if !records(&old, &pem) {
            return Err(format!(
                "{} is not a certificate the image made",
                target.certificate.display()
            ));
        }
        let ca = serverkey::read(&self.certificate)?;
        let ca_key = Zeroizing::new(serverkey::read(&self.key)?);
        let signer = Signer::from_pem(&ca_key, "the CA's key")?;
        let issuer = Issuer::from_ca_cert_pem(&ca, &signer)
            .map_err(|error| format!("{}: {error}", self.certificate.display()))?;
        let key = pki::new_key(kind)?;
        let (mut params, lifetime) = serverkey::params_like(&pem)
            .map_err(|error| format!("{}: {error}", target.certificate.display()))?;
        pki::dated(&mut params, now, lifetime)?;
        params.key_usages = usages(matches!(kind, KeyType::Rsa3072 | KeyType::Rsa4096));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let certificate = params
            .signed_by(&key, &issuer)
            .map_err(|error| format!("{}: {error}", target.certificate.display()))?
            .pem();
        let (next_key, next_certificate) = next_of(target);
        files::write_private(&next_key, key.serialize_pem().as_bytes())?;
        files::write_private(&next_certificate, certificate.as_bytes())?;
        write_marker(marker, &certificate, &old)?;
        serverkey::rename(&next_key, &target.key)?;
        serverkey::rename(&next_certificate, &target.certificate)
    }

    /// The CA's certificate.
    pub fn pem(&self) -> Result<String, String> {
        serverkey::read(&self.certificate)
    }

    /// A certificate from the image's CA for each of the host names `names`,
    /// in their order, all for the TLS server key `key`, made at `now` and
    /// valid for `lifetime` seconds.
    pub fn issue(
        &self,
        names: &[&str],
        key: &Signer,
        lifetime: u64,
        now: u64,
    ) -> Result<Vec<String>, String> {
        let ca = self.pem()?;
        let ca_key = Zeroizing::new(serverkey::read(&self.key)?);
        let signer = Signer::from_pem(&ca_key, "the CA's key")?;
        let issuer = Issuer::from_ca_cert_pem(&ca, &signer)
            .map_err(|error| format!("{}: {error}", self.certificate.display()))?;
        let rsa = pki::key_of(&key.subject_public_key_info())
            .label
            .starts_with("RSA");
        names
            .iter()
            .map(|name| {
                let mut params = pki::params(vec![(*name).to_owned()])?;
                if name.len() <= MAX_COMMON_NAME {
                    params.distinguished_name.push(DnType::CommonName, *name);
                }
                pki::dated(&mut params, now, lifetime)?;
                params.key_usages = usages(rsa);
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
                params.use_authority_key_identifier_extension = true;
                params
                    .signed_by(key, &issuer)
                    .map(|certificate| certificate.pem())
                    .map_err(|error| format!("the certificate for {name}: {error}"))
            })
            .collect()
    }

    /// The certificates clients install to trust the server: the CA's, then
    /// the replacing CA's while one waits.
    pub fn offered(&self) -> Result<Vec<CaFile>, String> {
        let mut offered = Vec::new();
        for (path, name) in [
            (&self.certificate, FILE),
            (&self.next_certificate, NEXT_FILE),
        ] {
            match fs::read_to_string(path) {
                Ok(pem) => offered.push(CaFile {
                    name: name.to_owned(),
                    pem,
                }),
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(format!("{}: {error}", path.display())),
            }
        }
        Ok(offered)
    }
}

/// The subject key identifier of the certificate `pem`.
fn own_id(pem: &str) -> Result<Option<String>, String> {
    Ok(kit::key_ids(pem)?.own)
}

/// Removes the file `path`, when there is one.
fn remove_optional(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{} could not be removed: {error}", path.display())),
    }
}

/// Issues `target` again from `issuer`, at `now`, with its names, lifetime
/// and key, when one of the CAs whose key identifiers are `ours` issued it,
/// or, for a certificate that names no issuer key, a CA named `name`; and
/// rewrites its marker to record the new certificate. True when it did.
fn reissue(
    target: &Issued,
    issuer: &Issuer<'_, &Signer>,
    ours: &[Option<String>],
    name: Option<&str>,
    now: u64,
) -> Result<bool, String> {
    let Some(pem) = serverkey::read_optional(&target.certificate)? else {
        return Ok(false);
    };
    let issued_by = kit::key_ids(&pem)
        .map_err(|error| format!("{}: {error}", target.certificate.display()))?
        .issuer;
    let image_s = match (&issued_by, name) {
        (Some(_), _) => ours.contains(&issued_by),
        (None, Some(name)) => kit::certificate_facts(&pem)?.issuer == name,
        (None, None) => false,
    };
    if !image_s {
        return Ok(false);
    }
    let Some(key) = serverkey::read_optional(&target.key)?.map(Zeroizing::new) else {
        return Ok(false);
    };
    let subject = Signer::from_pem(&key, &target.key.display().to_string())?;
    let (mut params, lifetime) = serverkey::params_like(&pem)
        .map_err(|error| format!("{}: {error}", target.certificate.display()))?;
    pki::dated(&mut params, now, lifetime)?;
    params.key_usages = usages(kit::certificate_facts(&pem)?.key.label.starts_with("RSA"));
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let certificate = params
        .signed_by(&subject, issuer)
        .map_err(|error| format!("{}: {error}", target.certificate.display()))?
        .pem();
    match target.private {
        true => files::write_private(&target.certificate, certificate.as_bytes())?,
        false => files::write_readable(&target.certificate, certificate.as_bytes())?,
    }
    if let Some(marker) = &target.marker
        && let Some(old) = serverkey::read_optional(marker)?
    {
        write_marker(marker, &certificate, &old)?;
    }
    Ok(true)
}

/// Writes the marker `marker` to record `certificate` as the image's own,
/// keeping the subject line of `old`, the marker it replaces.
fn write_marker(marker: &Path, certificate: &str, old: &str) -> Result<(), String> {
    let facts = kit::certificate_facts(certificate)?;
    let mut text = format!(
        "cert_sha256={}\nexpires={}\n",
        serverkey::digest(certificate),
        facts.not_after
    );
    if let Some(subject) = old.lines().find_map(|line| line.strip_prefix("subject=")) {
        text.push_str(&format!("subject={subject}\n"));
    }
    files::write_readable(marker, text.as_bytes())
}

/// Whether `target`'s marker records the certificate in place, so the
/// image made it.
pub fn made(target: &Issued) -> Result<bool, String> {
    let (Some(marker), Some(pem)) = (
        target
            .marker
            .as_deref()
            .map(serverkey::read_optional)
            .transpose()?
            .flatten(),
        serverkey::read_optional(&target.certificate)?,
    ) else {
        return Ok(false);
    };
    Ok(records(&marker, &pem))
}

/// The key usages of a TLS server's certificate: an RSA key also
/// enciphers.
fn usages(rsa: bool) -> Vec<KeyUsagePurpose> {
    match rsa {
        true => vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ],
        false => vec![KeyUsagePurpose::DigitalSignature],
    }
}

/// Whether the marker text `marker` records the certificate `pem`.
fn records(marker: &str, pem: &str) -> bool {
    marker
        .lines()
        .find_map(|line| line.strip_prefix("cert_sha256="))
        == Some(serverkey::digest(pem).as_str())
}

/// Where a new key and its certificate wait beside `target`'s.
fn next_of(target: &Issued) -> (PathBuf, PathBuf) {
    (
        target.key.with_file_name("key-next.pem"),
        target.certificate.with_file_name("cert-next.pem"),
    )
}

/// Finishes a move of `target` to a new key that a stop cut short: when the
/// key moved already, or the marker records the waiting certificate, the
/// waiting key and then the certificate take their places. True when there
/// was one.
pub fn finish_new_key(target: &Issued) -> Result<bool, String> {
    let (next_key, next_certificate) = next_of(target);
    let Some(waiting) = serverkey::read_optional(&next_certificate)? else {
        return Ok(false);
    };
    let key_moved = !next_key.is_file();
    let marked = match target.marker.as_deref() {
        Some(marker) => serverkey::read_optional(marker)?
            .as_deref()
            .is_some_and(|text| records(text, &waiting)),
        None => false,
    };
    if !(key_moved || marked) {
        return Ok(false);
    }
    if !key_moved {
        serverkey::rename(&next_key, &target.key)?;
    }
    serverkey::rename(&next_certificate, &target.certificate)?;
    Ok(true)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testdir::TestDir;

    /// The address the tests' clients connect to.
    const SERVER: &str = "vpn.example.com";

    #[test]
    fn a_replacing_ca_takes_the_ca_s_names_and_lifetime_on_a_new_key() {
        let dir = TestDir::new();
        serverkey::tests::image_of(dir.path(), "Example CA", "Example Ltd");
        let files = Files::of(&dir.path().join("ca.pem"));
        assert!(files.ours());
        assert!(!files.waiting());
        files.replace(SERVER, KeyType::P521, 1_800_000_000).unwrap();
        assert!(files.waiting());
        assert!(dir.path().join("ca-next-key.pem").is_file());
        let next = fs::read_to_string(dir.path().join("ca-next.pem")).unwrap();
        let facts = crate::kit::certificate_facts(&next).unwrap();
        let own = "CN=Example CA, O=Example Ltd".to_owned();
        assert_eq!(serverkey::tests::names(&next), (own.clone(), own));
        assert_eq!(facts.key.label, "P-521");
        assert_eq!(facts.not_before, 1_800_000_000 - pki::EARLY);
        let first = fs::read_to_string(dir.path().join("ca.pem")).unwrap();
        let before = crate::kit::certificate_facts(&first).unwrap();
        assert_eq!(
            facts.not_after - facts.not_before,
            before.not_after - before.not_before
        );
        assert_eq!(files.offered().unwrap().len(), 2);
    }

    #[test]
    fn a_ca_named_for_the_server_replaces_one_whose_names_say_it_is_a_vpn_s() {
        let dir = TestDir::new();
        let targets = image_with_panel(dir.path());
        let first = fs::read_to_string(dir.path().join("ca.pem")).unwrap();
        assert_eq!(serverkey::tests::names(&first).0, "CN=VPN CA, O=OCSERV");
        let files = Files::of(&dir.path().join("ca.pem"));
        files.replace(SERVER, KeyType::P384, 1_800_000_000).unwrap();
        files.retire(&targets, 1_800_000_100).unwrap();
        let ca = "CN=vpn.example.com CA".to_owned();
        for (path, subject) in [
            (dir.path().join("ca.pem"), ca.clone()),
            (
                targets[0].certificate.clone(),
                "CN=vpn.example.com".to_owned(),
            ),
            (
                targets[1].certificate.clone(),
                "CN=panel.example.com".to_owned(),
            ),
        ] {
            let pem = fs::read_to_string(&path).unwrap();
            let names = serverkey::tests::names(&pem);
            assert_eq!(names, (subject, ca.clone()), "{}", path.display());
        }
    }

    /// The image's certificates in `dir`, as serverkey's tests make them,
    /// and a panel certificate from the same CA in its tls directory: the
    /// server's target, then the panel's.
    pub(crate) fn image_with_panel(dir: &Path) -> [Issued; 2] {
        serverkey::tests::image(dir);
        let tls = dir.join("tls");
        fs::create_dir(&tls).unwrap();
        let ca = fs::read_to_string(dir.join("ca.pem")).unwrap();
        let ca_key = fs::read_to_string(dir.join("ca-key.pem")).unwrap();
        let signer = Signer::from_pem(&ca_key, "the CA's key").unwrap();
        let issuer = Issuer::from_ca_cert_pem(&ca, &signer).unwrap();
        let key = pki::new_key(KeyType::P384).unwrap();
        let mut params =
            pki::issued(pki::params(vec!["panel.example.com".to_owned()]).unwrap()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "panel.example.com");
        let pem = params.signed_by(&key, &issuer).unwrap().pem();
        fs::write(tls.join("cert.pem"), &pem).unwrap();
        fs::write(tls.join("key.pem"), key.serialize_pem()).unwrap();
        let marker = format!(
            "cert_sha256={}\nexpires=1\nsubject=panel.example.com\n",
            serverkey::digest(&pem)
        );
        fs::write(tls.join(".generated"), marker).unwrap();
        [
            Issued {
                certificate: dir.join("server-cert.pem"),
                key: dir.join("server-key.pem"),
                marker: Some(dir.join(".generated")),
                private: false,
            },
            Issued {
                certificate: tls.join("cert.pem"),
                key: tls.join("key.pem"),
                marker: Some(tls.join(".generated")),
                private: true,
            },
        ]
    }

    /// Whether the certificate in `path` came from the CA `ca`, and its
    /// marker `marker` records it.
    pub(crate) fn from_and_recorded(path: &Path, marker: &Path, ca: &str) -> (bool, bool) {
        let pem = fs::read_to_string(path).unwrap();
        let issued_by = kit::key_ids(&pem).unwrap().issuer;
        let recorded = fs::read_to_string(marker)
            .unwrap()
            .contains(&format!("cert_sha256={}\n", serverkey::digest(&pem)));
        (issued_by == own_id(ca).unwrap(), recorded)
    }

    #[test]
    fn retiring_issues_the_server_s_and_the_panel_s_certificates_from_the_new_ca() {
        let dir = TestDir::new();
        let targets = image_with_panel(dir.path());
        let files = Files::of(&dir.path().join("ca.pem"));
        files.replace(SERVER, KeyType::P384, 1_800_000_000).unwrap();
        let new_ca = fs::read_to_string(dir.path().join("ca-next.pem")).unwrap();
        let server = dir.path().join("server-cert.pem");
        let pin = kit::key_pin(&fs::read_to_string(&server).unwrap()).unwrap();
        files.retire(&targets, 1_800_000_100).unwrap();
        assert!(!files.waiting());
        assert!(!dir.path().join("ca-next-key.pem").exists());
        assert_eq!(
            fs::read_to_string(dir.path().join("ca.pem")).unwrap(),
            new_ca
        );
        for target in &targets {
            let marker = target.marker.as_deref().unwrap();
            assert_eq!(
                from_and_recorded(&target.certificate, marker, &new_ca),
                (true, true),
                "{}",
                target.certificate.display()
            );
        }
        let reissued = fs::read_to_string(&server).unwrap();
        assert_eq!(
            kit::key_pin(&reissued).unwrap(),
            pin,
            "the server keeps its key"
        );
        assert_eq!(
            kit::certificate_facts(&reissued).unwrap().not_before,
            1_800_000_100 - pki::EARLY
        );
        let marker = fs::read_to_string(dir.path().join(".generated")).unwrap();
        assert!(marker.contains("subject=vpn.example.com\n"), "{marker}");
    }

    #[test]
    fn the_panel_moves_to_a_new_key_with_a_certificate_from_the_ca() {
        let dir = TestDir::new();
        let [_server, panel] = image_with_panel(dir.path());
        let files = Files::of(&dir.path().join("ca.pem"));
        assert!(made(&panel).unwrap());
        let before = fs::read_to_string(&panel.certificate).unwrap();
        files.new_key(&panel, KeyType::P521, 1_800_000_000).unwrap();
        let after = fs::read_to_string(&panel.certificate).unwrap();
        assert_ne!(
            kit::key_pin(&after).unwrap(),
            kit::key_pin(&before).unwrap()
        );
        assert_eq!(kit::certificate_facts(&after).unwrap().key.label, "P-521");
        let key = fs::read_to_string(&panel.key).unwrap();
        assert!(
            crate::peer::fits(&after, &key).unwrap(),
            "the key is the certificate's"
        );
        let ca = fs::read_to_string(dir.path().join("ca.pem")).unwrap();
        let marker = panel.marker.as_deref().unwrap();
        assert_eq!(
            from_and_recorded(&panel.certificate, marker, &ca),
            (true, true)
        );
        assert!(
            fs::read_to_string(marker)
                .unwrap()
                .contains("subject=panel.example.com\n")
        );
        assert!(!finish_new_key(&panel).unwrap(), "nothing waits");
    }

    #[test]
    fn a_move_to_a_new_key_cut_short_is_finished() {
        let dir = TestDir::new();
        let [_server, panel] = image_with_panel(dir.path());
        let tls = dir.path().join("tls");
        fs::write(tls.join("cert-next.pem"), "waiting\n").unwrap();
        fs::write(tls.join("key-next.pem"), "key\n").unwrap();
        assert!(
            !finish_new_key(&panel).unwrap(),
            "a pair the marker does not record stays waiting"
        );
        fs::remove_file(tls.join("key-next.pem")).unwrap();
        assert!(
            finish_new_key(&panel).unwrap(),
            "the key moved, so the certificate follows"
        );
        assert_eq!(fs::read_to_string(&panel.certificate).unwrap(), "waiting\n");
        assert!(!tls.join("cert-next.pem").exists());
    }

    #[test]
    fn a_retirement_cut_short_after_the_key_moved_is_finished() {
        let dir = TestDir::new();
        serverkey::tests::image(dir.path());
        let files = Files::of(&dir.path().join("ca.pem"));
        assert!(!files.finish_retire().unwrap());
        files.replace(SERVER, KeyType::P384, 1_800_000_000).unwrap();
        assert!(!files.finish_retire().unwrap(), "a replacement waits");
        let new_ca = fs::read_to_string(dir.path().join("ca-next.pem")).unwrap();
        fs::rename(
            dir.path().join("ca-next-key.pem"),
            dir.path().join("ca-key.pem"),
        )
        .unwrap();
        assert!(files.finish_retire().unwrap());
        assert_eq!(
            fs::read_to_string(dir.path().join("ca.pem")).unwrap(),
            new_ca
        );
        assert!(!files.waiting());
    }

    #[test]
    fn a_server_renews_its_own_certificate_from_a_ca_its_primary_retired_to() {
        let dir = TestDir::new();
        let [_server, panel] = image_with_panel(dir.path());
        let files = Files::of(&dir.path().join("ca.pem"));
        assert!(
            !files.renew(&panel, 1_800_000_000).unwrap(),
            "the CA issued it"
        );
        files.replace(SERVER, KeyType::P384, 1_800_000_000).unwrap();
        files.retire(&[], 1_800_000_100).unwrap();
        let ca = fs::read_to_string(dir.path().join("ca.pem")).unwrap();
        let marker = panel.marker.as_deref().unwrap();
        assert_eq!(
            from_and_recorded(&panel.certificate, marker, &ca),
            (false, true)
        );
        assert!(files.renew(&panel, 1_800_000_200).unwrap());
        assert_eq!(
            from_and_recorded(&panel.certificate, marker, &ca),
            (true, true)
        );
        assert!(!files.renew(&panel, 1_800_000_300).unwrap());
    }

    #[test]
    fn clients_are_offered_the_ca_then_the_one_that_replaces_it() {
        let dir = TestDir::new();
        let files = Files::of(&dir.path().join("ca.pem"));
        assert_eq!(files.offered().unwrap(), []);
        fs::write(dir.path().join("ca.pem"), "first\n").unwrap();
        assert_eq!(
            files.offered().unwrap(),
            [CaFile {
                name: FILE.to_owned(),
                pem: "first\n".to_owned(),
            }]
        );
        fs::write(dir.path().join("ca-next.pem"), "second\n").unwrap();
        let names: Vec<_> = files
            .offered()
            .unwrap()
            .into_iter()
            .map(|file| (file.name, file.pem))
            .collect();
        assert_eq!(
            names,
            [
                (FILE.to_owned(), "first\n".to_owned()),
                (NEXT_FILE.to_owned(), "second\n".to_owned()),
            ]
        );
    }
}
