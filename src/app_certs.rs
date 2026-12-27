//! The certificates of the host names web apps open at that the portal's
//! certificate does not cover: the one an admin brings with
//! PANEL_PORTAL_APPS_CERT, and those ocpanel issues from the image's CA for
//! the names that one does not cover either. A browser that trusts the
//! server's CA then trusts every app's address. Whoever connects sees all the
//! names in the certificate they get, so each host name of an app's own has a
//! certificate to itself, and the names under PORTAL_APPS_DOMAIN share a
//! wildcard one, which names no app. All that ocpanel issues are for one key,
//! in one file of this server's.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use rcgen::PublicKeyData;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{KeyType, PortalSettings, Settings};
use crate::kit::{self, Facts};
use crate::pki::{self, KeyKind, Signer};
use crate::private_key::HIDDEN_KEY;
use crate::protocol::MAX_MESSAGE;
use crate::{files, imageca, peer, serverkey};

/// The file's name in the panel's tls directory. The key comes first in it,
/// then the certificates.
pub const FILE: &str = "apps.pem";

const DAY: u64 = 86_400;

/// Seconds before its end at which a certificate is issued again, as the
/// image does with the server's, or a third of its lifetime when that is
/// less.
const RENEW_BEFORE: u64 = 30 * DAY;

/// The most bytes of certificates the web process gets in one message, which
/// has everything else it serves with beside them.
const ROOM: usize = (MAX_MESSAGE >> 1) as usize;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// Certificates for host names of web apps, all for one private key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificates {
    /// Each in PEM, for names of its own.
    pub certificates: Vec<String>,
    /// The certificates in PEM that a browser gets after each of them.
    pub chain_pem: String,
    /// The private key in PEM.
    pub key_pem: String,
}

impl Drop for Certificates {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

impl fmt::Debug for Certificates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Certificates")
            .field("certificates", &self.certificates)
            .field("chain_pem", &self.chain_pem)
            .field("key_pem", &HIDDEN_KEY)
            .finish()
    }
}

impl Certificates {
    /// Keeps the first of the certificates that have `room` bytes together,
    /// and returns how many more there were.
    fn keep_fitting(&mut self, room: usize) -> usize {
        let all = self.certificates.len();
        let mut used = 0;
        self.certificates.retain(|pem| {
            used += pem.len();
            used <= room
        });
        all - self.certificates.len()
    }
}

/// What the certificates of the web apps' port cover, for the Apps page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Certified {
    /// The names they are for, the portal's included.
    pub names: Vec<String>,
    /// Whether browsers get the certificate of a proxy in front of the port
    /// in place of the port's own.
    pub behind_proxy: bool,
    /// Why a certificate is missing.
    pub problem: Option<String>,
}

/// Where the certificates of the web apps' port come from beside the
/// portal's.
pub struct Sources {
    /// PANEL_PORTAL_APPS_CERT and PANEL_PORTAL_APPS_KEY, when set.
    brought: Option<(PathBuf, PathBuf)>,
    /// None on a plain host, which has no CA of the image's.
    issuing: Option<Issuing>,
    behind_proxy: bool,
}

impl Sources {
    /// As `settings` have them, for their user portal's `portal`.
    pub fn of(settings: &Settings, portal: &PortalSettings) -> Sources {
        Sources {
            brought: portal.apps_certificate.clone(),
            issuing: (!settings.plain_host).then(|| Issuing {
                file: settings.data_dir.join("tls").join(FILE),
                ca: imageca::Files::of(&settings.certs_dir.join("ca.pem")),
                kind: settings.key_type.classical(),
                lifetime: settings.server_days.max(1).saturating_mul(DAY),
            }),
            behind_proxy: portal.apps_public_url.is_some(),
        }
    }

    /// The certificates at `now`, for a portal that has the certificate
    /// `portal_pem`, and what all of them cover. `needed` returns the names
    /// that certificates for the names it is given leave out. A part that
    /// fails is left out, with its reason in the result.
    pub fn certificates(
        &self,
        portal_pem: &str,
        needed: impl FnOnce(&[String]) -> Result<BTreeSet<String>, String>,
        now: u64,
    ) -> (Vec<Certificates>, Certified) {
        let mut certificates = Vec::new();
        let mut names = Vec::new();
        let mut problems = Vec::new();
        match kit::certificate_facts(portal_pem) {
            Ok(facts) => names = facts.names,
            Err(error) => problems.push(format!("the portal's certificate: {error}")),
        }
        if let Some((certificate, key)) = &self.brought {
            match brought(certificate, key) {
                Ok((brought, covered)) => {
                    names.extend(covered);
                    certificates.push(brought);
                }
                Err(error) => problems.push(format!("PANEL_PORTAL_APPS_CERT: {error}")),
            }
        }
        if let Some(issuing) = self.issuing.as_ref().filter(|issuing| issuing.ca.ours()) {
            let issued = needed(&names).and_then(|missing| {
                let issued = issuing.certificates_for(&missing, now)?;
                Ok(issued.map(|issued| (issued, missing)))
            });
            match issued {
                Ok(Some((mut issued, missing))) => {
                    let left_out = issued.keep_fitting(ROOM);
                    if left_out > 0 {
                        problems.push(format!(
                            "there is no room for the certificates of {left_out} host names; \
                             apps under PORTAL_APPS_DOMAIN share one"
                        ));
                    }
                    names.extend(missing.into_iter().take(issued.certificates.len()));
                    certificates.push(issued);
                }
                Ok(None) => {}
                Err(error) => problems.push(error),
            }
        }
        let certified = Certified {
            names,
            behind_proxy: self.behind_proxy,
            problem: (!problems.is_empty()).then(|| problems.join("; ")),
        };
        (certificates, certified)
    }
}

/// The certificate an admin brought for the apps, in the file `certificate`
/// with its key in `key`, and the names it covers.
fn brought(certificate: &Path, key: &Path) -> Result<(Certificates, Vec<String>), String> {
    let of_file = |error: String| format!("{}: {error}", certificate.display());
    let pem = serverkey::read(certificate)?;
    let key_pem = Zeroizing::new(serverkey::read(key)?);
    let names = kit::certificate_facts(&pem).map_err(of_file)?.names;
    if !peer::fits(&pem, &key_pem).map_err(of_file)? {
        return Err(format!(
            "{} is not the key of the certificate {}",
            key.display(),
            certificate.display()
        ));
    }
    let brought = Certificates {
        certificates: vec![pem],
        chain_pem: String::new(),
        key_pem: key_pem.to_string(),
    };
    Ok((brought, names))
}

/// What certificates are issued with and kept in.
struct Issuing {
    /// The file with the key and the certificates.
    file: PathBuf,
    ca: imageca::Files,
    /// The kind of a new key.
    kind: KeyType,
    /// How many seconds a certificate is valid for.
    lifetime: u64,
}

impl Issuing {
    /// The certificates for `names` at `now`, in their order: those in the
    /// file that are still good, and new ones for the other names, which the
    /// file then has too. They are all new, for a new key, when the file's key
    /// is of another kind than the one set. None when no name needs one.
    fn certificates_for(
        &self,
        names: &BTreeSet<String>,
        now: u64,
    ) -> Result<Option<Certificates>, String> {
        if names.is_empty() {
            return Ok(None);
        }
        let of_file = |error: String| format!("{}: {error}", self.file.display());
        let mut kept = match read(&self.file)? {
            Some(kept) => kept,
            None => self.with_new_key()?,
        };
        let mut key = kept.signer().map_err(of_file)?;
        let wanted = KeyKind::from(self.kind).label();
        if pki::key_of(&key.subject_public_key_info()).label != wanted {
            kept = self.with_new_key()?;
            key = kept.signer().map_err(of_file)?;
        }
        let pin = kit::pin_of(&key.subject_public_key_info());
        let ca_pem = self.ca.pem()?;
        let ca_id = kit::key_ids(&ca_pem)?.own;
        let mut certificates = BTreeMap::new();
        for pem in &kept.certificates {
            if let Some(name) = good_for(pem, &pin, ca_id.as_deref(), now).map_err(of_file)?
                && names.contains(&name)
            {
                certificates.insert(name, pem.clone());
            }
        }
        let missing: Vec<&str> = names
            .iter()
            .filter(|name| !certificates.contains_key(*name))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() || kept.certificates.len() != names.len() {
            let made = self.ca.issue(&missing, &key, self.lifetime, now)?;
            for (name, pem) in missing.into_iter().zip(made) {
                certificates.insert(name.to_owned(), one_line_end(&pem));
            }
            write(&self.file, &kept.key_pem, certificates.values())?;
        }
        Ok(Some(Certificates {
            certificates: certificates.into_values().collect(),
            chain_pem: ca_pem,
            key_pem: kept.key_pem.to_string(),
        }))
    }

    /// A new key, which has no certificates yet.
    fn with_new_key(&self) -> Result<Kept, String> {
        Ok(Kept {
            key_pem: Zeroizing::new(pki::new_key(self.kind)?.serialize_pem()),
            certificates: Vec::new(),
        })
    }
}

/// The key and the certificates in the file.
struct Kept {
    key_pem: Zeroizing<String>,
    certificates: Vec<String>,
}

impl Kept {
    fn signer(&self) -> Result<Signer, String> {
        Signer::from_pem(&self.key_pem, "the key")
    }
}

/// The one name the certificate `pem` is for, when it is for the key whose
/// pin is `pin`, came from the CA whose key identifier is `ca_id`, and is not
/// due to be issued again at `now`.
fn good_for(pem: &str, pin: &str, ca_id: Option<&str>, now: u64) -> Result<Option<String>, String> {
    let facts = kit::certificate_facts(pem)?;
    let lifetime = facts.not_after.saturating_sub(facts.not_before);
    let due = facts.not_after - RENEW_BEFORE.min(lifetime / 3);
    let of_ca = ca_id.is_none() || kit::key_ids(pem)?.issuer.as_deref() == ca_id;
    let good = facts.pin == pin && of_ca && (facts.not_before..due).contains(&now);
    Ok(match (good, facts.names.as_slice()) {
        (true, [name]) => Some(name.clone()),
        _other => None,
    })
}

/// The facts of the certificates in the file's text `text` together: those
/// of the first to end, with the names of all.
pub fn facts_in(text: &str) -> Result<Facts, String> {
    let mut all = split(text)
        .1
        .iter()
        .map(|pem| kit::certificate_facts(pem))
        .collect::<Result<Vec<Facts>, String>>()?;
    all.sort_by_key(|facts| facts.not_after);
    let names = all.iter().flat_map(|facts| facts.names.clone()).collect();
    match all.into_iter().next() {
        Some(first) => Ok(Facts { names, ..first }),
        None => Err("it contains no PEM certificate".to_owned()),
    }
}

/// What the file `path` has; none before its first certificate is made.
fn read(path: &Path) -> Result<Option<Kept>, String> {
    let Some(text) = serverkey::read_optional(path)?.map(Zeroizing::new) else {
        return Ok(None);
    };
    let (key, certificates) = split(&text);
    Ok(Some(Kept {
        key_pem: Zeroizing::new(key.to_owned()),
        certificates,
    }))
}

/// The key in the file's text `text` and each certificate after it, in PEM.
fn split(text: &str) -> (&str, Vec<String>) {
    let (key, certificates) = match text.find(BEGIN) {
        Some(at) => text.split_at(at),
        None => (text, ""),
    };
    let certificates = certificates
        .split_inclusive(END)
        .filter(|part| part.ends_with(END))
        .map(one_line_end)
        .collect();
    (key, certificates)
}

/// The PEM text `pem` with nothing around it but one line end.
fn one_line_end(pem: &str) -> String {
    format!("{}\n", pem.trim())
}

/// Writes the file whole, in a directory made for it when there is none, so
/// that only root can read it.
fn write<'a>(
    path: &Path,
    key_pem: &str,
    certificates: impl Iterator<Item = &'a String>,
) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        files::create_private_dir(dir)?;
    }
    let mut text = Zeroizing::new(key_pem.to_owned());
    for certificate in certificates {
        text.push_str(certificate);
    }
    files::write_private(path, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;

    use rustls::RootCertStore;
    use rustls_pki_types::ServerName;

    use super::*;
    use crate::testdir::TestDir;

    const NOW: u64 = 1_800_000_000;

    fn names(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    /// What the image in `dir` issues certificates with, on P-384 for `days`
    /// days.
    fn issuing(dir: &TestDir, days: u64) -> Issuing {
        Issuing {
            file: dir.path().join("tls").join(FILE),
            ca: imageca::Files::of(&dir.path().join("ca.pem")),
            kind: KeyType::P384,
            lifetime: days * DAY,
        }
    }

    /// The certificates for `list` at `now` in the image in `dir`.
    fn made(dir: &TestDir, list: &[&str], days: u64, now: u64) -> Certificates {
        issuing(dir, days)
            .certificates_for(&names(list), now)
            .unwrap()
            .unwrap()
    }

    /// The names the certificates in the image's file in `dir` are for.
    fn kept_names(dir: &TestDir) -> Vec<String> {
        let text = fs::read_to_string(dir.path().join("tls").join(FILE)).unwrap();
        facts_in(&text).unwrap().names
    }

    /// An image with a CA in a directory of its own.
    fn image() -> TestDir {
        let dir = TestDir::new();
        serverkey::tests::image(dir.path());
        dir
    }

    #[test]
    fn each_name_has_a_certificate_of_its_own_for_one_key() {
        let dir = image();
        let all = made(&dir, &["*.apps.example.com", "docs.example.com"], 397, NOW);
        assert_eq!(all.certificates.len(), 2);
        for (pem, name) in all
            .certificates
            .iter()
            .zip(["*.apps.example.com", "docs.example.com"])
        {
            let facts = kit::certificate_facts(pem).unwrap();
            assert_eq!(facts.names, [name]);
            assert_eq!(facts.subject, name);
            assert_eq!(facts.not_before, NOW - pki::EARLY);
            assert_eq!(facts.not_after - facts.not_before, 397 * DAY);
            assert_eq!(facts.key.label, "P-384");
            assert!(crate::peer::fits(pem, &all.key_pem).unwrap());
        }
        let ca = fs::read_to_string(dir.path().join("ca.pem")).unwrap();
        assert_eq!(all.chain_pem, ca);
        assert_eq!(kept_names(&dir), ["*.apps.example.com", "docs.example.com"]);
    }

    #[test]
    fn a_name_longer_than_a_common_name_is_an_alternative_name_alone() {
        let dir = image();
        let long = format!("{}.example.com", "a".repeat(60));
        let all = made(&dir, &[&long], 397, NOW);
        let facts = kit::certificate_facts(&all.certificates[0]).unwrap();
        assert_eq!(facts.names, [long]);
        assert_eq!(serverkey::tests::names(&all.certificates[0]).0, "");
    }

    #[test]
    fn a_good_certificate_stays_and_a_new_name_gets_one_beside_it() {
        let dir = image();
        let first = made(&dir, &["docs.example.com"], 397, NOW);
        assert_eq!(made(&dir, &["docs.example.com"], 397, NOW + DAY), first);
        let two = made(
            &dir,
            &["docs.example.com", "nas.example.com"],
            397,
            NOW + DAY,
        );
        assert_eq!(two.key_pem, first.key_pem);
        assert_eq!(two.certificates[0], first.certificates[0]);
        assert_eq!(two.certificates.len(), 2);
        let one = made(&dir, &["nas.example.com"], 397, NOW + 2 * DAY);
        assert_eq!(one.certificates, two.certificates[1..]);
        assert_eq!(kept_names(&dir), ["nas.example.com"]);
    }

    #[test]
    fn a_certificate_is_issued_again_before_it_ends() {
        let dir = image();
        let name = ["docs.example.com"];
        for (days, renewed_before) in [(397, 30), (30, 10)] {
            let first = made(&dir, &name, days, NOW);
            let due = NOW - pki::EARLY + (days - renewed_before) * DAY;
            assert_eq!(made(&dir, &name, days, due - 1), first, "{days} days");
            let again = made(&dir, &name, days, due);
            assert_ne!(again.certificates, first.certificates, "{days} days");
            assert_eq!(again.key_pem, first.key_pem);
            fs::remove_file(issuing(&dir, days).file).unwrap();
        }
    }

    #[test]
    fn a_retired_ca_s_certificates_are_issued_again_from_the_new_one() {
        let dir = image();
        let first = made(&dir, &["docs.example.com"], 397, NOW);
        let ca = imageca::Files::of(&dir.path().join("ca.pem"));
        ca.replace("vpn.example.com", KeyType::P384, NOW).unwrap();
        assert_eq!(made(&dir, &["docs.example.com"], 397, NOW), first);
        ca.retire(&[], NOW).unwrap();
        let again = made(&dir, &["docs.example.com"], 397, NOW);
        assert_ne!(again.certificates, first.certificates);
        assert_eq!(again.chain_pem, ca.pem().unwrap());
        let issuer = kit::key_ids(&again.certificates[0]).unwrap().issuer;
        assert_eq!(issuer, kit::key_ids(&again.chain_pem).unwrap().own);
    }

    #[test]
    fn another_kind_of_key_means_a_new_key_with_new_certificates() {
        let dir = image();
        let name = names(&["docs.example.com"]);
        let first = made(&dir, &["docs.example.com"], 397, NOW);
        let other = Issuing {
            kind: KeyType::P256,
            ..issuing(&dir, 397)
        };
        let again = other.certificates_for(&name, NOW).unwrap().unwrap();
        assert_ne!(again.key_pem, first.key_pem);
        let facts = kit::certificate_facts(&again.certificates[0]).unwrap();
        assert_eq!(facts.key.label, "P-256");
        assert_eq!(other.certificates_for(&name, NOW).unwrap(), Some(again));
    }

    #[test]
    fn an_admin_s_certificate_needs_its_own_key() {
        let dir = TestDir::new();
        let [_server, panel] = imageca::tests::image_with_panel(dir.path());
        let (taken, covered) = brought(&panel.certificate, &panel.key).unwrap();
        assert_eq!(covered, ["panel.example.com"]);
        assert_eq!(taken.certificates.len(), 1);
        let other_key = dir.path().join("server-key.pem");
        let error = brought(&panel.certificate, &other_key).unwrap_err();
        assert!(error.contains("is not the key of"), "{error}");
        let error = brought(&dir.path().join("none.pem"), &panel.key).unwrap_err();
        assert!(error.contains("none.pem"), "{error}");
    }

    #[test]
    fn a_file_that_cannot_be_read_is_named() {
        let dir = image();
        let issuing = issuing(&dir, 397);
        fs::create_dir(dir.path().join("tls")).unwrap();
        fs::write(&issuing.file, "no key").unwrap();
        let error = issuing
            .certificates_for(&names(&["a.example.com"]), NOW)
            .unwrap_err();
        assert!(error.contains(FILE), "{error}");
        let none = issuing.certificates_for(&names(&[]), NOW).unwrap();
        assert!(none.is_none());
        assert!(facts_in("no key").is_err());
    }

    #[test]
    fn the_image_s_ca_covers_what_the_portal_s_and_the_admin_s_do_not() {
        let dir = TestDir::new();
        let [_server, panel] = imageca::tests::image_with_panel(dir.path());
        let portal_pem = fs::read_to_string(&panel.certificate).unwrap();
        let of = |brought: Option<(PathBuf, PathBuf)>, issues: bool| {
            let sources = Sources {
                brought,
                issuing: issues.then(|| issuing(&dir, 397)),
                behind_proxy: false,
            };
            let needed = |covered: &[String]| {
                assert_eq!(covered[0], "panel.example.com");
                Ok(names(&["docs.example.com", "nas.example.com"]))
            };
            sources.certificates(&portal_pem, needed, NOW)
        };
        let (certificates, certified) = of(None, true);
        assert_eq!(certificates.len(), 1);
        assert_eq!(certificates[0].certificates.len(), 2);
        assert_eq!(
            certified,
            Certified {
                names: ["panel.example.com", "docs.example.com", "nas.example.com"]
                    .map(str::to_owned)
                    .to_vec(),
                behind_proxy: false,
                problem: None,
            }
        );
        let server = |key: &str| Some((dir.path().join("server-cert.pem"), dir.path().join(key)));
        let (certificates, certified) = of(server("server-key.pem"), false);
        assert_eq!(certificates.len(), 1);
        assert_eq!(certified.names, ["panel.example.com", "vpn.example.com"]);
        assert_eq!(certified.problem, None);
        let (certificates, certified) = of(server("ca-key.pem"), true);
        assert_eq!(certificates.len(), 1);
        assert_eq!(certified.names.len(), 3);
        let problem = certified.problem.unwrap();
        assert!(problem.starts_with("PANEL_PORTAL_APPS_CERT: "), "{problem}");
    }

    #[test]
    fn certificates_past_the_room_for_them_are_left_out() {
        let mut all = Certificates {
            certificates: ["one", "three", "five5"].map(str::to_owned).to_vec(),
            chain_pem: String::new(),
            key_pem: String::new(),
        };
        assert_eq!(all.keep_fitting(13), 0);
        assert_eq!(all.keep_fitting(12), 1);
        assert_eq!(all.certificates, ["one", "three"]);
    }

    /// The names in the certificate a client that trusts the CA `ca` gets for
    /// `host` from a server with `config`, after a whole handshake.
    fn served(config: &Arc<rustls::ServerConfig>, ca: &str, host: &str) -> Vec<String> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let config = Arc::clone(config);
        let server = std::thread::spawn(move || {
            let (mut stream, _from) = listener.accept().unwrap();
            let mut tls = rustls::ServerConnection::new(config).unwrap();
            let mut tls = rustls::Stream::new(&mut tls, &mut stream);
            let mut word = [0u8; 4];
            tls.read_exact(&mut word).unwrap();
            tls.write_all(&word).unwrap();
        });
        let mut roots = RootCertStore::empty();
        for certificate in crate::tls::certificates(ca, "the CA").unwrap() {
            roots.add(certificate).unwrap();
        }
        let client = rustls::ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from(host.to_owned()).unwrap();
        let mut tls = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
        let mut stream = TcpStream::connect(address).unwrap();
        rustls::Stream::new(&mut tls, &mut stream)
            .write_all(b"ping")
            .unwrap();
        let mut word = [0u8; 4];
        rustls::Stream::new(&mut tls, &mut stream)
            .read_exact(&mut word)
            .unwrap();
        assert_eq!(&word, b"ping");
        server.join().unwrap();
        let shown = &tls.peer_certificates().unwrap()[0];
        kit::facts_of(shown.as_ref()).unwrap().names
    }

    #[test]
    fn a_connection_gets_the_certificate_for_the_host_name_it_is_for() {
        let dir = TestDir::new();
        let [_server, panel] = imageca::tests::image_with_panel(dir.path());
        let now = crate::clock::now().unwrap();
        let ca = fs::read_to_string(dir.path().join("ca.pem")).unwrap();
        let leaf = fs::read_to_string(&panel.certificate).unwrap();
        let key = fs::read_to_string(&panel.key).unwrap();
        let more = made(&dir, &["*.apps.example.com", "docs.example.com"], 397, now);
        let (config, problems) = crate::tls::server_config_by_name(
            &format!("{leaf}\n{ca}"),
            &key,
            std::slice::from_ref(&more),
        )
        .unwrap();
        assert_eq!(problems, Vec::<String>::new());
        for (host, name) in [
            ("panel.example.com", "panel.example.com"),
            ("wiki.apps.example.com", "*.apps.example.com"),
            ("NAS.apps.example.com", "*.apps.example.com"),
            ("docs.example.com", "docs.example.com"),
        ] {
            assert_eq!(served(&config, &ca, host), [name], "{host}");
        }
        let mut foreign = more.clone();
        foreign.key_pem = key.clone();
        let (_config, problems) =
            crate::tls::server_config_by_name(&leaf, &key, &[foreign]).unwrap();
        assert_eq!(problems.len(), 2);
        assert!(problems[0].contains("usable pair"), "{problems:?}");
    }
}
