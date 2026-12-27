//! VPN users' client certificates. A client CA that signs nothing else
//! issues them through certtool: the one in CONFIG_DIR/certs, which the
//! entrypoint or, on a plain host, the helper makes, or the admin's own that
//! CLIENT_CA_CERT and CLIENT_CA_KEY name. The helper keeps a record of each
//! certificate, and revokes one by adding it to the revocation list, which
//! it writes with the CA's key.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::files;

/// How a certificate's private key came to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// The helper made the key and issued it once, in a key file.
    KeyFile,
    /// The user made the key and sent a signing request.
    Request,
}

/// How a key file is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cipher {
    /// AES-256 with a SHA-256 MAC, for current systems.
    Aes256,
    /// 3DES with a SHA-1 MAC, the format macOS 14 and earlier, iOS 17 and
    /// earlier and some Android versions import.
    TripleDes,
}

/// When a certificate was revoked, and by which admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    pub at: u64,
    pub by: String,
}

/// One certificate the panel issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issued {
    /// The serial number in lowercase hexadecimal.
    pub serial: String,
    pub user: String,
    /// The groups it names: the user's when it was issued.
    pub groups: Vec<String>,
    pub method: Method,
    /// How its key file was encrypted, which a renewal repeats; none for a
    /// certificate from a signing request.
    pub cipher: Option<Cipher>,
    /// The admin who issued it, and when.
    pub by: String,
    pub issued: u64,
    pub not_after: u64,
    pub revoked: Option<Revocation>,
    /// The certificate in PEM.
    pub pem: String,
}

impl Issued {
    /// Whether it signs in at `now`: neither revoked nor expired.
    pub fn active(&self, now: u64) -> bool {
        self.revoked.is_none() && now < self.not_after
    }
}

/// The certificates the panel issued, kept in its data directory.
pub struct Records {
    path: PathBuf,
    list: Vec<Issued>,
}

impl Records {
    /// Reads the records at `path`; a missing file means none.
    pub fn open(path: &Path) -> Result<Records, String> {
        let list = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(Records {
            path: path.to_owned(),
            list,
        })
    }

    /// Every record, the newest first.
    pub fn newest_first(&self) -> impl Iterator<Item = &Issued> {
        self.list.iter().rev()
    }

    pub fn find(&self, serial: &str) -> Option<&Issued> {
        self.list.iter().find(|issued| issued.serial == serial)
    }

    /// Adds `issued` and saves the records.
    pub fn add(&mut self, issued: Issued) -> Result<(), String> {
        if self.find(&issued.serial).is_some() {
            return Err(format!(
                "a certificate with the serial number {} is already recorded",
                issued.serial
            ));
        }
        self.list.push(issued);
        self.save()
    }

    /// Marks the certificate `serial` revoked and saves the records.
    pub fn revoke(&mut self, serial: &str, revocation: Revocation) -> Result<(), String> {
        let Some(found) = self.list.iter_mut().find(|issued| issued.serial == serial) else {
            return Err(format!("no certificate has the serial number {serial}"));
        };
        found.revoked = Some(revocation);
        self.save()
    }

    /// The user's certificates that still sign in at `now`.
    pub fn active_of(&self, user: &str, now: u64) -> Vec<Issued> {
        self.list
            .iter()
            .filter(|issued| issued.user == user && issued.active(now))
            .cloned()
            .collect()
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.list)
            .map_err(|error| format!("the certificate records could not be written: {error}"))?;
        files::write_private(&self.path, &text)
    }
}

/// Who a certificate is for: the user it signs in as and the groups it
/// names.
pub struct Subject<'a> {
    pub user: &'a str,
    pub groups: &'a [String],
}

impl Subject<'_> {
    /// The certtool template of a certificate valid for `days` days: the
    /// user as user ID and common name, each group as an organizational
    /// unit, and the TLS client purpose.
    pub fn template(&self, days: u64) -> Result<String, String> {
        for text in std::iter::once(self.user).chain(self.groups.iter().map(String::as_str)) {
            if text.is_empty()
                || text.chars().any(|character| {
                    character == '"' || character == '\\' || character.is_control()
                })
            {
                return Err(format!("'{text}' cannot be written into a certificate"));
            }
        }
        let mut template = format!("uid = \"{0}\"\ncn = \"{0}\"\n", self.user);
        for group in self.groups {
            template.push_str(&format!("unit = \"{group}\"\n"));
        }
        template.push_str(&format!(
            "expiration_days = {days}\nsigning_key\ntls_www_client\n"
        ));
        Ok(template)
    }
}

/// A certificate the client CA signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub pem: String,
    pub serial: String,
    pub not_after: u64,
}

/// A new certificate with the PKCS#12 file that contains it and its key.
pub struct KeyFile {
    pub signed: Signed,
    pub p12: Zeroizing<Vec<u8>>,
}

/// Where the client CA's files are: the CA certificate and its key, the
/// CA that replaces the panel's own while both are trusted, the bundle of
/// every CA ocserv trusts that ocserv.conf's ca-cert names, the
/// certificates revoked, and the revocation list that ocserv.conf's crl
/// names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaFiles {
    pub certificate: PathBuf,
    pub key: PathBuf,
    /// Whether the CA is the panel's own in certs_dir, made when its files
    /// are missing, rather than the admin's.
    pub own: bool,
    /// The certificate and key of the CA that replaces the panel's own,
    /// which exist from its making until the first CA is retired.
    pub next_certificate: PathBuf,
    pub next_key: PathBuf,
    pub bundle: PathBuf,
    pub revoked: PathBuf,
    pub list: PathBuf,
}

impl CaFiles {
    /// The admin's CA and key in `pair`, else the panel's own in
    /// `certs_dir`; the revoked certificates and the revocation list are in
    /// `certs_dir` either way.
    pub fn of(certs_dir: &Path, pair: Option<&(PathBuf, PathBuf)>) -> CaFiles {
        let (certificate, key, own) = match pair {
            Some((certificate, key)) => (certificate.clone(), key.clone(), false),
            None => (
                certs_dir.join("client-ca.pem"),
                certs_dir.join("client-ca-key.pem"),
                true,
            ),
        };
        CaFiles {
            certificate,
            key,
            own,
            next_certificate: certs_dir.join("client-ca-next.pem"),
            next_key: certs_dir.join("client-ca-next-key.pem"),
            bundle: certs_dir.join("client-ca-bundle.pem"),
            revoked: certs_dir.join("client-revoked"),
            list: certs_dir.join("client-crl.pem"),
        }
    }
}

/// The certtool template of a client CA named `name`, of `organization` when
/// there is one, valid for `days` days, that signs certificates and
/// revocation lists and no CA below it.
pub fn ca_template(name: &str, organization: Option<&str>, days: u64) -> Result<String, String> {
    let mut template = String::new();
    for (field, value) in [("cn", Some(name)), ("organization", organization)] {
        let Some(value) = value else { continue };
        if value.contains(['"', '\\', '\n']) {
            return Err(format!("'{value}' cannot be written into a certificate"));
        }
        template.push_str(&format!("{field} = \"{value}\"\n"));
    }
    template.push_str(&format!(
        "expiration_days = {days}\nca\npath_len = 0\ncert_signing_key\ncrl_signing_key\n"
    ));
    Ok(template)
}

/// The certtool template of a revocation list numbered `number`, valid for
/// 365 days. GnuTLS refuses every certificate once the list's next update
/// has passed, so the list must be written again before then.
pub fn revocation_template(number: u64) -> String {
    format!("crl_next_update = 365\ncrl_number = {number}\n")
}

/// The OID of the user ID, which a certificate the client CA issues has
/// the user's name in.
const USER_ID_OID: &str = "0.9.2342.19200300.100.1.1";

/// The lines ocserv.conf needs to sign VPN users in with the certificates
/// the CAs in `ca` issue: the bundle of the CAs, their revocation lists,
/// and the field that names the user.
pub fn ocserv_lines(ca: &CaFiles) -> Vec<String> {
    vec![
        format!("ca-cert = {}", ca.bundle.display()),
        format!("crl = {}", ca.list.display()),
        format!("cert-user-oid = {USER_ID_OID}"),
    ]
}

/// The bundle of the CA certificates in the PEM files at `paths`, in order,
/// each ending in one line break; a file missing after the first is left
/// out, as the replacing CA's is while none waits.
#[cfg(any(unix, test, debug_assertions))]
fn bundle_of(paths: &[&Path]) -> Result<String, String> {
    let mut bundle = String::new();
    for (index, path) in paths.iter().enumerate() {
        match fs::read_to_string(path) {
            Ok(pem) => {
                bundle.push_str(pem.trim_end());
                bundle.push('\n');
            }
            Err(error) if error.kind() == ErrorKind::NotFound && index > 0 => {}
            Err(error) => return Err(format!("{}: {error}", path.display())),
        }
    }
    Ok(bundle)
}

/// The GnuTLS security levels a signing request's key may have: RSA 2048
/// is Medium, and P-256 and Ed25519 are High.
const STRONG_ENOUGH: &[&str] = &["Medium", "High", "Ultra", "Future"];

/// The client CA, which signs and revokes VPN users' certificates.
pub trait Authority: Send {
    /// A new private key and a certificate for it, packed into a PKCS#12
    /// file under `passphrase` with `cipher`. The key exists nowhere else
    /// once this returns.
    fn key_file(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        cipher: Cipher,
        passphrase: &str,
    ) -> Result<KeyFile, String>;

    /// A certificate for the key in the PEM signing request `request`, whose
    /// own names are ignored; or, inside, why the request is refused: it is
    /// not one, its signature does not match it, or its key is weaker than
    /// RSA 2048.
    fn sign_request(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        request: &str,
    ) -> Result<Result<Signed, String>, String>;

    /// A new certificate for the key of the PEM certificate `certificate`.
    fn sign_again(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        certificate: &str,
    ) -> Result<Signed, String>;

    /// Adds the PEM certificate `certificate`, whose serial number is
    /// `serial`, to the revoked certificates and writes the revocation list
    /// again.
    fn revoke(&mut self, serial: &str, certificate: &str) -> Result<(), String>;

    /// Writes the revocation list again with the certificates revoked so
    /// far, which must happen before the list in place is due for its next
    /// update.
    fn refresh(&mut self) -> Result<(), String>;

    /// The lines ocserv.conf needs to sign VPN users in with this CA's
    /// certificates.
    fn ocserv_lines(&self) -> Vec<String>;

    /// The kind of key a replacing CA is made on.
    fn kind(&self) -> crate::config::KeyType;

    /// Makes the CA that replaces the panel's own: from then on it signs
    /// every new certificate, and ocserv trusts both CAs until the first is
    /// retired. `ca_cert` is the file ocserv.conf's ca-cert names, if any.
    /// Inside, why it is refused: the CA is the admin's own, a replacement
    /// already waits, or `ca_cert` is another file than the bundle of CAs,
    /// so ocserv would never trust the new one.
    fn start_replacement(&mut self, ca_cert: Option<&Path>) -> Result<Result<(), String>, String>;

    /// Retires the first CA, so ocserv trusts the replacing CA alone; inside,
    /// why it is refused when no replacement waits.
    fn retire(&mut self) -> Result<Result<(), String>, String>;
}

/// Finishes a retirement of the panel's own CA in `ca` cut short between
/// moving the replacing CA's key and its certificate into the first CA's
/// names: the certificate follows the key. True when there was one.
#[cfg(any(unix, test))]
fn finish_retire(ca: &CaFiles) -> Result<bool, String> {
    if !(ca.own && ca.next_certificate.is_file() && !ca.next_key.is_file()) {
        return Ok(false);
    }
    fs::rename(&ca.next_certificate, &ca.certificate).map_err(|error| {
        format!(
            "{} could not take {}'s place: {error}",
            ca.next_certificate.display(),
            ca.certificate.display()
        )
    })?;
    Ok(true)
}

/// Why a replacing CA would never be trusted: `ca_cert`, the file
/// ocserv.conf's ca-cert names, is another file than `bundle`; none when it
/// names the bundle or no file at all.
#[cfg(any(unix, test, debug_assertions))]
fn named_elsewhere(ca_cert: Option<&Path>, bundle: &Path) -> Option<String> {
    match ca_cert {
        Some(named) if named != bundle => Some(format!(
            "ocserv.conf's ca-cert names {}, so ocserv would not trust a new CA: name {} there \
             and restart ocserv first",
            named.display(),
            bundle.display()
        )),
        Some(_) | None => None,
    }
}

/// The refusal of a second replacement while one waits.
#[cfg(any(unix, test, debug_assertions))]
const WAITING: &str = "a new CA already waits; retire the old one first";

/// The refusal to retire a CA with no replacement waiting.
#[cfg(any(unix, test, debug_assertions))]
const NONE_WAITING: &str = "no new CA waits to take the old one's place";

/// The word after "Algorithm Security Level:" in certtool's description of
/// a key, such as "Medium".
fn security_level(description: &str) -> Option<&str> {
    description.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Algorithm Security Level:")
            .and_then(|level| level.split_whitespace().next())
    })
}

/// Why a signing request described by `certtool --crq-info` is refused, if
/// it is.
pub fn refusal_of(description: &str) -> Option<String> {
    if !description
        .lines()
        .any(|line| line.trim() == "Self signature: verified")
    {
        return Some("the signing request's signature does not match its contents".to_owned());
    }
    match security_level(description) {
        Some(level) if STRONG_ENOUGH.contains(&level) => None,
        Some(level) => Some(format!(
            "the signing request's key is too weak ({level}); use RSA 2048 or stronger, or an \
             elliptic-curve key"
        )),
        None => Some("certtool did not say how strong the signing request's key is".to_owned()),
    }
}

#[cfg(unix)]
pub use system::System;

#[cfg(unix)]
mod system {
    use std::fs;
    use std::io::ErrorKind;
    use std::path::Path;

    use zeroize::Zeroizing;

    use super::{
        Authority, CaFiles, Cipher, KeyFile, NONE_WAITING, Signed, Subject, WAITING, ca_template,
        refusal_of, revocation_template,
    };
    use crate::config::KeyType;
    use crate::files::WorkDir;
    use crate::{clock, files, gnutls, kit};

    /// How many keys certtool may make before one has its private value at
    /// its curve's length; each does at about even odds.
    const KEY_ATTEMPTS: usize = 32;

    /// The client CA that `ca` locates, driven through certtool.
    pub struct System {
        pub ca: CaFiles,
        pub key_type: KeyType,
        /// The name of the panel's own CA when the helper makes it, and
        /// CA_ORG and CA_DAYS for it.
        pub name: String,
        pub organization: Option<String>,
        pub days: u64,
    }

    /// The working files of one certificate.
    fn work() -> Result<WorkDir, String> {
        WorkDir::new("certificate")
    }

    fn text(path: &Path) -> Result<&str, String> {
        path.to_str()
            .ok_or_else(|| format!("{} is not a UTF-8 path", path.display()))
    }

    /// Runs certtool; its standard output when it succeeds.
    fn certtool(args: &[&str]) -> Result<String, String> {
        let ran = gnutls::run("certtool", args)?;
        if ran.status.success() {
            return Ok(ran.stdout);
        }
        Err(ran.failed("certtool failed"))
    }

    /// The refusal of a replacement for a CA the admin brought.
    const ADMIN_CA: &str = "the CA is your own, named by CLIENT_CA_CERT and CLIENT_CA_KEY; ask \
                            your CA or vendor for a new one and name its files there";

    /// The PEM revocation list of the CA whose certificate is at
    /// `certificate` and key at `key`, listing the PEM certificates
    /// `revoked`, numbered by the time and valid for 365 days.
    fn revocation_list(certificate: &Path, key: &Path, revoked: &[&str]) -> Result<String, String> {
        let work = work()?;
        let template = work.file("crl.tmpl");
        files::write_private(&template, revocation_template(clock::now()?).as_bytes())?;
        let bundle = work.file("revoked.pem");
        let list = work.file("crl.pem");
        let mut args = vec![
            "--generate-crl",
            "--load-ca-privkey",
            text(key)?,
            "--load-ca-certificate",
            text(certificate)?,
        ];
        if !revoked.is_empty() {
            let mut pems = String::new();
            for pem in revoked {
                pems.push_str(pem.trim_end());
                pems.push('\n');
            }
            files::write_private(&bundle, pems.as_bytes())?;
            args.extend_from_slice(&["--load-certificate", text(&bundle)?]);
        }
        args.extend_from_slice(&["--template", text(&template)?, "--outfile", text(&list)?]);
        certtool(&args)?;
        work.text("crl.pem")
    }

    impl System {
        /// Writes a new private key of the configured kind to `path`.
        fn generate_key(&self, path: &Path) -> Result<(), String> {
            let kind: &[&str] = match self.key_type {
                KeyType::P256 => &["--key-type=ecdsa", "--curve=secp256r1"],
                KeyType::P384 => &["--key-type=ecdsa", "--curve=secp384r1"],
                KeyType::P521 => &["--key-type=ecdsa", "--curve=secp521r1"],
                KeyType::Rsa3072 => &["--key-type=rsa", "--bits=3072"],
                KeyType::Rsa4096 => &["--key-type=rsa", "--bits=4096"],
                KeyType::MlDsa44 => &["--key-type=mldsa44"],
                KeyType::MlDsa65 => &["--key-type=mldsa65"],
                KeyType::MlDsa87 => &["--key-type=mldsa87"],
            };
            let mut args = vec!["--generate-privkey"];
            args.extend_from_slice(kind);
            args.extend_from_slice(&["--outfile", text(path)?]);
            // certtool from GnuTLS 3.8.9, Debian 13's, writes about half of
            // its elliptic-curve keys with the private value a byte off the
            // curve's length, and Windows refuses such a key in a key file,
            // so the key is made again until it is at the length.
            for _attempt in 0..KEY_ATTEMPTS {
                match certtool(&args) {
                    Ok(_output) => {}
                    Err(error) if self.key_type.is_ml_dsa() => {
                        return Err(format!(
                            "certtool could not make an {} key: {error}. CERT_KEY_TYPE takes \
                             ML-DSA only where this host's GnuTLS, which ocserv uses too, \
                             supports it; otherwise choose p384, p521, rsa3072 or rsa4096",
                            self.key_type.label()
                        ));
                    }
                    Err(error) => return Err(error),
                }
                let pem = Zeroizing::new(
                    fs::read_to_string(path)
                        .map_err(|error| format!("{}: {error}", path.display()))?,
                );
                if crate::private_key::at_curve_length(&pem, "the new key")? {
                    return Ok(());
                }
            }
            Err(format!(
                "certtool wrote {KEY_ATTEMPTS} keys in a row with the private value off its \
                 curve's length"
            ))
        }

        /// Finishes a retirement cut short, makes the panel's own CA when its
        /// certificate or key is missing, then writes the bundle and the
        /// revocation list again; true when it made the CA. The admin's CA
        /// must exist already.
        pub fn ensure(&self) -> Result<bool, String> {
            super::finish_retire(&self.ca)?;
            let present = self.ca.certificate.is_file() && self.ca.key.is_file();
            let made = match (present, self.ca.own) {
                (true, _) => false,
                (false, true) => {
                    self.make(&self.ca.certificate, &self.ca.key)?;
                    true
                }
                (false, false) => {
                    return Err(format!(
                        "CLIENT_CA_CERT ({}) and CLIENT_CA_KEY ({}) must both exist",
                        self.ca.certificate.display(),
                        self.ca.key.display()
                    ));
                }
            };
            self.write_bundle()?;
            self.write_revocation_list()?;
            Ok(made)
        }

        /// Makes a CA of the panel's own from `ca_template` at `certificate`
        /// and `key_path`: a new key, which only root reads, and a
        /// self-signed certificate. The key is put in place first, so a CA
        /// cut short has no certificate and is made again.
        fn make(&self, certificate_path: &Path, key_path: &Path) -> Result<(), String> {
            let work = work()?;
            let key = work.file("ca-key.pem");
            self.generate_key(&key)?;
            let template = work.file("ca.tmpl");
            files::write_private(
                &template,
                ca_template(&self.name, self.organization.as_deref(), self.days)?.as_bytes(),
            )?;
            let certificate = work.file("ca.pem");
            certtool(&[
                "--generate-self-signed",
                "--load-privkey",
                text(&key)?,
                "--template",
                text(&template)?,
                "--outfile",
                text(&certificate)?,
            ])?;
            if let Some(dir) = key_path.parent() {
                files::create_private_dir(dir)?;
            }
            let key_pem = Zeroizing::new(
                fs::read(&key).map_err(|error| format!("{}: {error}", key.display()))?,
            );
            files::write_private(key_path, &key_pem)?;
            files::write_readable(certificate_path, work.text("ca.pem")?.as_bytes())
        }

        /// The CA new certificates come from: the replacing CA while its
        /// certificate and key both exist, else the first.
        fn issuing(&self) -> (&Path, &Path) {
            match self.ca.next_certificate.is_file() && self.ca.next_key.is_file() {
                true => (&self.ca.next_certificate, &self.ca.next_key),
                false => (&self.ca.certificate, &self.ca.key),
            }
        }

        /// Writes the bundle ocserv.conf's ca-cert names: the first CA's
        /// certificate, then the replacing CA's while it exists. A bundle
        /// that contains them already is left alone, so its modification time
        /// is when the CAs ocserv trusts last changed.
        fn write_bundle(&self) -> Result<(), String> {
            let bundle = super::bundle_of(&[
                self.ca.certificate.as_path(),
                self.ca.next_certificate.as_path(),
            ])?;
            match fs::read(&self.ca.bundle) {
                Ok(present) if present == bundle.as_bytes() => Ok(()),
                Ok(_) => files::write_readable(&self.ca.bundle, bundle.as_bytes()),
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    files::write_readable(&self.ca.bundle, bundle.as_bytes())
                }
                Err(error) => Err(format!("{}: {error}", self.ca.bundle.display())),
            }
        }

        /// Writes the revocation list of every certificate in the revoked
        /// directory, numbered by the time and valid for 365 days, and puts
        /// it in place in one rename, so ocserv never reads half of one.
        pub fn write_revocation_list(&self) -> Result<(), String> {
            let mut revoked = Vec::new();
            match fs::read_dir(&self.ca.revoked) {
                Ok(entries) => {
                    for entry in entries {
                        let path = entry
                            .map_err(|error| format!("{}: {error}", self.ca.revoked.display()))?
                            .path();
                        if path.extension().is_some_and(|extension| extension == "pem") {
                            revoked.push(path);
                        }
                    }
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(format!("{}: {error}", self.ca.revoked.display())),
            }
            revoked.sort();
            let mut certificates = Vec::new();
            for path in &revoked {
                let pem = fs::read_to_string(path)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                let issuer = kit::key_ids(&pem)
                    .map_err(|error| format!("{}: {error}", path.display()))?
                    .issuer;
                certificates.push((pem, issuer));
            }
            let mut cas = vec![(self.ca.certificate.as_path(), self.ca.key.as_path())];
            if self.ca.next_certificate.is_file() && self.ca.next_key.is_file() {
                cas.push((
                    self.ca.next_certificate.as_path(),
                    self.ca.next_key.as_path(),
                ));
            }
            let mut owns = Vec::new();
            for (certificate, _key) in &cas {
                let pem = fs::read_to_string(certificate)
                    .map_err(|error| format!("{}: {error}", certificate.display()))?;
                owns.push(kit::key_ids(&pem)?.own);
            }
            let mut lists = String::new();
            for (index, (certificate, key)) in cas.iter().enumerate() {
                let mine: Vec<&str> = certificates
                    .iter()
                    .filter(|(_pem, issuer)| {
                        let by = issuer.as_ref().and_then(|issuer| {
                            owns.iter().position(|own| own.as_ref() == Some(issuer))
                        });
                        match by {
                            Some(position) => position == index,
                            None => index == 0,
                        }
                    })
                    .map(|(pem, _issuer)| pem.as_str())
                    .collect();
                lists.push_str(&revocation_list(certificate, key, &mine)?);
            }
            if let Some(dir) = self.ca.list.parent() {
                files::create_private_dir(dir)?;
            }
            files::write_readable(&self.ca.list, lists.as_bytes())
        }

        /// Signs a certificate for the key that `key_option` loads from
        /// `key`: --load-privkey for a private key, --load-pubkey for a
        /// public one.
        fn sign(
            &self,
            work: &WorkDir,
            subject: &Subject<'_>,
            days: u64,
            key_option: &str,
            key: &Path,
        ) -> Result<Signed, String> {
            let template = work.file("certificate.tmpl");
            files::write_private(&template, subject.template(days)?.as_bytes())?;
            let certificate = work.file("certificate.pem");
            let (ca_certificate, ca_key) = self.issuing();
            certtool(&[
                "--generate-certificate",
                key_option,
                text(key)?,
                "--load-ca-certificate",
                text(ca_certificate)?,
                "--load-ca-privkey",
                text(ca_key)?,
                "--template",
                text(&template)?,
                "--outfile",
                text(&certificate)?,
            ])?;
            let pem = work.text("certificate.pem")?;
            Ok(Signed {
                serial: kit::certificate_serial(&pem)?,
                not_after: kit::certificate_facts(&pem)?.not_after,
                pem,
            })
        }
    }

    impl Authority for System {
        fn key_file(
            &mut self,
            subject: &Subject<'_>,
            days: u64,
            cipher: Cipher,
            passphrase: &str,
        ) -> Result<KeyFile, String> {
            if passphrase.contains(['"', '\\', '\n', '\r']) {
                return Err("the passphrase cannot be written into a template".to_owned());
            }
            let work = work()?;
            let key = work.file("key.pem");
            self.generate_key(&key)?;
            let signed = self.sign(&work, subject, days, "--load-privkey", &key)?;
            let protection = work.file("p12.tmpl");
            files::write_private(
                &protection,
                Zeroizing::new(format!("password = \"{passphrase}\"\n")).as_bytes(),
            )?;
            let p12 = work.file("key.p12");
            let certificate = work.file("certificate.pem");
            let encryption: &[&str] = match cipher {
                Cipher::Aes256 => &["--pkcs-cipher", "aes-256"],
                Cipher::TripleDes => &["--pkcs-cipher", "3des-pkcs12", "--hash", "SHA1"],
            };
            let mut args = vec![
                "--to-p12",
                "--load-privkey",
                text(&key)?,
                "--load-certificate",
                text(&certificate)?,
                "--p12-name",
                subject.user,
                "--template",
                text(&protection)?,
                "--outder",
                "--outfile",
                text(&p12)?,
            ];
            args.extend_from_slice(encryption);
            certtool(&args)?;
            let p12 = Zeroizing::new(
                fs::read(&p12).map_err(|error| format!("{}: {error}", p12.display()))?,
            );
            Ok(KeyFile { signed, p12 })
        }

        fn sign_request(
            &mut self,
            subject: &Subject<'_>,
            days: u64,
            request: &str,
        ) -> Result<Result<Signed, String>, String> {
            let work = work()?;
            let path = work.file("request.pem");
            files::write_private(&path, request.as_bytes())?;
            let described = gnutls::run("certtool", &["--crq-info", "--infile", text(&path)?])?;
            if !described.status.success() {
                let reason = described.stderr.lines().next().map_or("", str::trim);
                return Ok(Err(format!(
                    "this is not a certificate signing request: {reason}"
                )));
            }
            if let Some(refusal) = refusal_of(&described.stdout) {
                return Ok(Err(refusal));
            }
            let public = work.file("public.pem");
            certtool(&[
                "--pubkey-info",
                "--load-request",
                text(&path)?,
                "--outfile",
                text(&public)?,
            ])?;
            Ok(Ok(self.sign(
                &work,
                subject,
                days,
                "--load-pubkey",
                &public,
            )?))
        }

        fn sign_again(
            &mut self,
            subject: &Subject<'_>,
            days: u64,
            certificate: &str,
        ) -> Result<Signed, String> {
            let work = work()?;
            let old = work.file("old.pem");
            files::write_private(&old, certificate.as_bytes())?;
            let public = work.file("public.pem");
            certtool(&[
                "--pubkey-info",
                "--load-certificate",
                text(&old)?,
                "--outfile",
                text(&public)?,
            ])?;
            self.sign(&work, subject, days, "--load-pubkey", &public)
        }

        fn revoke(&mut self, serial: &str, certificate: &str) -> Result<(), String> {
            if serial.is_empty() || !serial.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(format!("'{serial}' is not a serial number"));
            }
            files::create_private_dir(&self.ca.revoked)?;
            files::write_private(
                &self.ca.revoked.join(format!("{serial}.pem")),
                certificate.as_bytes(),
            )?;
            self.write_revocation_list()
        }

        fn refresh(&mut self) -> Result<(), String> {
            self.write_revocation_list()
        }

        fn ocserv_lines(&self) -> Vec<String> {
            super::ocserv_lines(&self.ca)
        }

        fn kind(&self) -> KeyType {
            self.key_type
        }

        fn start_replacement(
            &mut self,
            ca_cert: Option<&Path>,
        ) -> Result<Result<(), String>, String> {
            if !self.ca.own {
                return Ok(Err(ADMIN_CA.to_owned()));
            }
            if self.ca.next_certificate.is_file() {
                return Ok(Err(WAITING.to_owned()));
            }
            if let Some(refusal) = super::named_elsewhere(ca_cert, &self.ca.bundle) {
                return Ok(Err(refusal));
            }
            self.make(&self.ca.next_certificate, &self.ca.next_key)?;
            self.write_bundle()?;
            self.write_revocation_list()?;
            Ok(Ok(()))
        }

        /// Moves the replacing CA's key, then its certificate, into the first
        /// CA's names; a retire cut short between the two finishes on the
        /// next one.
        fn retire(&mut self) -> Result<Result<(), String>, String> {
            if !self.ca.next_certificate.is_file() {
                return Ok(Err(NONE_WAITING.to_owned()));
            }
            let moved = |from: &Path, to: &Path| {
                fs::rename(from, to).map_err(|error| {
                    format!(
                        "{} could not take {}'s place: {error}",
                        from.display(),
                        to.display()
                    )
                })
            };
            if self.ca.next_key.is_file() {
                moved(&self.ca.next_key, &self.ca.key)?;
            }
            moved(&self.ca.next_certificate, &self.ca.certificate)?;
            self.write_bundle()?;
            self.write_revocation_list()?;
            Ok(Ok(()))
        }
    }
}

/// A client CA for the tests and the development server: it makes
/// self-signed P-384 certificates in place of signed ones, numbers them with
/// serial numbers that count up, and records what it revoked.
#[cfg(any(test, debug_assertions))]
pub struct Fake {
    /// The time certificates are valid from.
    pub now: u64,
    pub next_serial: u64,
    pub revoked: Vec<String>,
    /// How many times the revocation list was written again.
    pub refreshed: u32,
    /// Whether a replacing CA waits.
    pub replacing: bool,
    /// The CA files the development server shows, which replacing and
    /// retiring write; none in the tests.
    pub files: Option<CaFiles>,
    /// The kind of key a replacing CA is made on.
    pub kind: crate::config::KeyType,
}

#[cfg(any(test, debug_assertions))]
impl Fake {
    pub fn new(now: u64) -> Fake {
        Fake {
            now,
            next_serial: 1,
            revoked: Vec::new(),
            refreshed: 0,
            replacing: false,
            files: None,
            kind: crate::config::KeyType::P384,
        }
    }

    /// The CA files this CA stands for: the development server's, else the
    /// ones a plain host's helper keeps.
    fn ca(&self) -> CaFiles {
        match &self.files {
            Some(files) => files.clone(),
            None => CaFiles::of(Path::new("/var/lib/ocpanel/certs"), None),
        }
    }

    /// A made-up client CA certificate in PEM on a key of `kind`, valid for
    /// ten years from the time certificates are valid from.
    fn made_up_ca(&self) -> Result<String, String> {
        let key = crate::pki::new_key(self.kind)?;
        let mut params = crate::pki::params(Vec::new())?;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "vpn.example.com client CA");
        params.not_before = crate::pki::at(self.now)?;
        params.not_after = crate::pki::at(self.now + 3650 * 86_400)?;
        let certificate = params
            .self_signed(&key)
            .map_err(|error| format!("a made-up client CA: {error}"))?;
        Ok(certificate.pem())
    }

    fn signed(&mut self, subject: &Subject<'_>, days: u64) -> Result<Signed, String> {
        subject.template(days)?;
        let serial = format!("{:08x}{}", self.next_serial, "0".repeat(32));
        self.next_serial += 1;
        let not_after = self.now + days * 86_400;
        let key = crate::pki::new_key(crate::config::KeyType::P384)?;
        let mut params = crate::pki::params(Vec::new())?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, subject.user);
        params.not_before = crate::pki::at(self.now)?;
        params.not_after = crate::pki::at(not_after)?;
        let certificate = params
            .self_signed(&key)
            .map_err(|error| format!("a made-up certificate for {}: {error}", subject.user))?;
        Ok(Signed {
            pem: certificate.pem(),
            serial,
            not_after,
        })
    }
}

#[cfg(any(test, debug_assertions))]
impl Authority for Fake {
    fn key_file(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        cipher: Cipher,
        passphrase: &str,
    ) -> Result<KeyFile, String> {
        let signed = self.signed(subject, days)?;
        let p12 = Zeroizing::new(format!("{cipher:?} {passphrase} {}", signed.serial).into_bytes());
        Ok(KeyFile { signed, p12 })
    }

    fn sign_request(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        request: &str,
    ) -> Result<Result<Signed, String>, String> {
        if !request.contains("BEGIN CERTIFICATE REQUEST") {
            return Ok(Err(
                "this is not a certificate signing request: no PEM request found".to_owned(),
            ));
        }
        Ok(Ok(self.signed(subject, days)?))
    }

    fn sign_again(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        _certificate: &str,
    ) -> Result<Signed, String> {
        self.signed(subject, days)
    }

    fn revoke(&mut self, serial: &str, _certificate: &str) -> Result<(), String> {
        self.revoked.push(serial.to_owned());
        Ok(())
    }

    fn refresh(&mut self) -> Result<(), String> {
        self.refreshed += 1;
        Ok(())
    }

    fn ocserv_lines(&self) -> Vec<String> {
        ocserv_lines(&self.ca())
    }

    fn kind(&self) -> crate::config::KeyType {
        self.kind
    }

    fn start_replacement(&mut self, ca_cert: Option<&Path>) -> Result<Result<(), String>, String> {
        if self.replacing {
            return Ok(Err(WAITING.to_owned()));
        }
        if let Some(refusal) = named_elsewhere(ca_cert, &self.ca().bundle) {
            return Ok(Err(refusal));
        }
        if let Some(ca) = &self.files {
            files::write_readable(&ca.next_certificate, self.made_up_ca()?.as_bytes())?;
            write_fake_bundle(ca)?;
        }
        self.replacing = true;
        Ok(Ok(()))
    }

    fn retire(&mut self) -> Result<Result<(), String>, String> {
        if !self.replacing {
            return Ok(Err(NONE_WAITING.to_owned()));
        }
        if let Some(ca) = &self.files {
            fs::rename(&ca.next_certificate, &ca.certificate).map_err(|error| {
                format!(
                    "{} could not take {}'s place: {error}",
                    ca.next_certificate.display(),
                    ca.certificate.display()
                )
            })?;
            write_fake_bundle(ca)?;
        }
        self.replacing = false;
        Ok(Ok(()))
    }
}

/// Writes the bundle of the development server's CAs in `ca`.
#[cfg(any(test, debug_assertions))]
fn write_fake_bundle(ca: &CaFiles) -> Result<(), String> {
    let bundle = bundle_of(&[ca.certificate.as_path(), ca.next_certificate.as_path()])?;
    files::write_readable(&ca.bundle, bundle.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn issued(serial: &str, user: &str, not_after: u64) -> Issued {
        Issued {
            serial: serial.to_owned(),
            user: user.to_owned(),
            groups: vec!["staff".to_owned()],
            method: Method::KeyFile,
            cipher: Some(Cipher::Aes256),
            by: "admin".to_owned(),
            issued: 100,
            not_after,
            revoked: None,
            pem: "pem".to_owned(),
        }
    }

    #[test]
    fn records_are_kept_across_opens_and_revocations_stick() {
        let dir = TestDir::new();
        let path = dir.path().join("client-certificates.json");
        let mut records = Records::open(&path).unwrap();
        records.add(issued("0a", "alex", 1_000)).unwrap();
        records.add(issued("0b", "alex", 2_000)).unwrap();
        records.add(issued("0c", "sam", 2_000)).unwrap();
        assert!(records.add(issued("0a", "alex", 1_000)).is_err());
        records
            .revoke(
                "0b",
                Revocation {
                    at: 500,
                    by: "admin".to_owned(),
                },
            )
            .unwrap();
        assert!(
            records
                .revoke(
                    "ff",
                    Revocation {
                        at: 1,
                        by: "a".to_owned()
                    }
                )
                .is_err()
        );
        let records = Records::open(&path).unwrap();
        let serials: Vec<&str> = records
            .newest_first()
            .map(|issued| issued.serial.as_str())
            .collect();
        assert_eq!(serials, ["0c", "0b", "0a"]);
        let active: Vec<String> = records
            .active_of("alex", 999)
            .into_iter()
            .map(|issued| issued.serial)
            .collect();
        assert_eq!(active, ["0a"]);
        assert!(records.active_of("alex", 1_000).is_empty());
    }

    #[test]
    fn the_ca_files_are_the_panels_own_unless_the_admin_names_a_pair() {
        let certs = Path::new("/var/lib/ocpanel/certs");
        let own = CaFiles::of(certs, None);
        assert!(own.own);
        assert_eq!(own.certificate, certs.join("client-ca.pem"));
        assert_eq!(own.key, certs.join("client-ca-key.pem"));
        let pair = (
            PathBuf::from("/etc/pki/vpn-ca.pem"),
            PathBuf::from("/etc/pki/vpn-ca.key"),
        );
        let admins = CaFiles::of(certs, Some(&pair));
        assert!(!admins.own);
        assert_eq!(admins.certificate, pair.0);
        assert_eq!(admins.key, pair.1);
        for files in [own, admins] {
            assert_eq!(files.revoked, certs.join("client-revoked"));
            assert_eq!(files.list, certs.join("client-crl.pem"));
        }
    }

    #[test]
    fn ocserv_conf_names_the_bundle_of_cas_their_lists_and_the_users_field() {
        let certs = Path::new("/var/lib/ocpanel/certs");
        let pair = (
            PathBuf::from("/etc/pki/vpn-ca.pem"),
            PathBuf::from("/etc/pki/vpn-ca.key"),
        );
        assert_eq!(
            ocserv_lines(&CaFiles::of(certs, Some(&pair))),
            [
                format!("ca-cert = {}", certs.join("client-ca-bundle.pem").display()),
                format!("crl = {}", certs.join("client-crl.pem").display()),
                "cert-user-oid = 0.9.2342.19200300.100.1.1".to_owned(),
            ]
        );
    }

    #[test]
    fn a_replacement_waits_for_ca_cert_to_name_the_bundle() {
        let bundle = Path::new("/var/lib/ocpanel/certs/client-ca-bundle.pem");
        assert_eq!(named_elsewhere(None, bundle), None);
        assert_eq!(named_elsewhere(Some(bundle), bundle), None);
        let refusal = named_elsewhere(Some(Path::new("/etc/ocserv/ca.pem")), bundle).unwrap();
        assert!(
            refusal.starts_with("ocserv.conf's ca-cert names /etc/ocserv/ca.pem"),
            "{refusal}"
        );
    }

    #[test]
    fn a_retirement_cut_short_is_finished_and_nothing_else_moves() {
        let dir = TestDir::new();
        let ca = CaFiles::of(dir.path(), None);
        fs::write(&ca.certificate, "old").unwrap();
        fs::write(&ca.key, "new key").unwrap();
        fs::write(&ca.next_certificate, "new").unwrap();
        assert!(finish_retire(&ca).unwrap());
        assert_eq!(fs::read_to_string(&ca.certificate).unwrap(), "new");
        assert!(!ca.next_certificate.exists());
        assert!(!finish_retire(&ca).unwrap());
        fs::write(&ca.next_certificate, "next").unwrap();
        fs::write(&ca.next_key, "next key").unwrap();
        assert!(!finish_retire(&ca).unwrap(), "a waiting replacement stays");
        assert_eq!(fs::read_to_string(&ca.next_certificate).unwrap(), "next");
        let other = TestDir::new();
        let pair = (other.path().join("ca.pem"), other.path().join("ca-key.pem"));
        let theirs = CaFiles::of(other.path(), Some(&pair));
        fs::write(&theirs.next_certificate, "next").unwrap();
        assert!(
            !finish_retire(&theirs).unwrap(),
            "the admin's own CA is not the panel's to move"
        );
    }

    #[test]
    fn the_ca_template_signs_certificates_and_lists_only() {
        let name = "vpn.example.com client CA";
        assert_eq!(
            ca_template(name, Some("Example Ltd"), 3650).unwrap(),
            "cn = \"vpn.example.com client CA\"\norganization = \"Example Ltd\"\n\
             expiration_days = 3650\nca\npath_len = 0\ncert_signing_key\ncrl_signing_key\n"
        );
        assert_eq!(
            ca_template(name, None, 3650).unwrap(),
            "cn = \"vpn.example.com client CA\"\n\
             expiration_days = 3650\nca\npath_len = 0\ncert_signing_key\ncrl_signing_key\n",
            "a CA without an organization names none"
        );
        for refused in ["Example \"Ltd\"", "Example\\Ltd", "Example\nLtd"] {
            for template in [
                ca_template(name, Some(refused), 3650),
                ca_template(refused, None, 3650),
            ] {
                assert!(template.is_err(), "for {refused:?}");
            }
        }
        assert_eq!(
            revocation_template(1_796_322_407),
            "crl_next_update = 365\ncrl_number = 1796322407\n"
        );
    }

    #[test]
    fn the_template_names_the_user_and_each_group() {
        let groups = vec!["staff".to_owned(), "lab".to_owned()];
        let subject = Subject {
            user: "alex",
            groups: &groups,
        };
        assert_eq!(
            subject.template(365).unwrap(),
            "uid = \"alex\"\ncn = \"alex\"\nunit = \"staff\"\nunit = \"lab\"\n\
             expiration_days = 365\nsigning_key\ntls_www_client\n"
        );
        for bad in ["al\"ex", "al\\ex", "al\nex", ""] {
            let subject = Subject {
                user: bad,
                groups: &[],
            };
            assert!(subject.template(1).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_request_must_be_self_signed_with_a_key_of_rsa_2048_or_stronger() {
        let described = |signature: &str, level: &str| {
            format!(
                "\tSubject: UID=root,CN=evil\n\tSubject Public Key Algorithm: RSA\n\t\
                 Algorithm Security Level: {level}\nSelf signature: {signature}\n"
            )
        };
        assert_eq!(
            refusal_of(&described("verified", "Medium (2048 bits)")),
            None
        );
        assert_eq!(refusal_of(&described("verified", "High (256 bits)")), None);
        let weak = refusal_of(&described("verified", "Low (1024 bits)")).unwrap();
        assert!(weak.contains("too weak (Low)"), "{weak}");
        let forged = refusal_of(&described("FAILED", "High (256 bits)")).unwrap();
        assert!(forged.contains("signature does not match"), "{forged}");
        assert!(refusal_of("Self signature: verified\n").is_some());
    }
}
