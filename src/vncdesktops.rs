//! The VNC desktops the user portal opens at /vnc/<name>/: each one's title,
//! the host and port of its VNC server, which this server relays the
//! browser to, and the VPN users and groups that may open it. Beside them,
//! per VPN user, the server keys the user accepted for desktops that sign in
//! with RSA keys (RealVNC's RA2). Admins keep the desktops on the panel;
//! both files are root's alone, and the web process gets what it needs from
//! the helper.

use std::net::IpAddr;

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};

use crate::appchecks::Checks;
use crate::applook::Look;
use crate::catalog::{self, Catalog, KnownKeys};
use crate::config::Host;
use crate::webapps;

/// The file in the panel's data directory that stores the VNC desktops.
pub const FILE: &str = "vnc-desktops.json";

/// The file in the panel's data directory that stores the desktop keys VPN
/// users accepted.
pub const KNOWN_FILE: &str = "vnc-known-keys.json";

/// The algorithm a desktop key is kept under.
pub const KEY_ALGORITHM: &str = "rsa";

/// The port a VNC server listens on unless an admin names another: that of
/// its first display.
pub const DEFAULT_PORT: u16 = 5900;

/// One desktop the portal opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VncDesktop {
    /// What the portal's list calls it, such as "Lab workstation".
    pub title: String,
    /// The host name or address of its VNC server; an IPv6 address is
    /// written without brackets.
    #[serde(with = "catalog::host_text")]
    pub host: Host,
    pub port: u16,
    /// The VPN users who may open it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    /// The groups whose users may open it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Look::is_plain")]
    pub look: Look,
    #[serde(default, skip_serializing_if = "Checks::is_none")]
    pub checks: Checks,
}

impl VncDesktop {
    /// The host and port as the panel shows them: `lab.lan`,
    /// `10.0.0.7:5901` or `[fd00::7]:5901`, the port left out when it is
    /// 5900.
    pub fn place(&self) -> String {
        match self.port {
            DEFAULT_PORT => self.host.authority(),
            port => format!("{}:{port}", self.host.authority()),
        }
    }

    /// The host as the form takes it back: a name, or an address with an
    /// IPv6 address bare.
    pub fn host_text(&self) -> String {
        match &self.host {
            Host::Name(name) => name.clone(),
            Host::Address(address) => address.to_string(),
        }
    }

    /// The address, when the host is one rather than a name to resolve.
    pub fn address(&self) -> Option<IpAddr> {
        match self.host {
            Host::Address(address) => Some(address),
            Host::Name(_) => None,
        }
    }
}

impl catalog::Entry for VncDesktop {
    const KIND: &'static str = "VNC desktop";
    const KEY: &'static str = "vnc";

    fn check(&self) -> Result<(), String> {
        catalog::check_host_entry(&self.title, self.port, &self.users, &self.groups)
    }

    fn check_name(name: &str) -> Result<(), String> {
        check_name(name)
    }

    fn title(&self) -> &str {
        &self.title
    }

    fn users(&self) -> &[String] {
        &self.users
    }

    fn users_mut(&mut self) -> &mut Vec<String> {
        &mut self.users
    }

    fn groups(&self) -> &[String] {
        &self.groups
    }

    fn look(&self) -> &Look {
        &self.look
    }

    fn checks(&self) -> &Checks {
        &self.checks
    }

    fn checks_mut(&mut self) -> &mut Checks {
        &mut self.checks
    }
}

/// Every VNC desktop by name, kept in a file readable by root alone.
pub type VncDesktops = Catalog<VncDesktop>;

/// The desktop keys VPN users accepted: by user, then by the desktop's name,
/// each key as [`check_key`] reads it.
pub type DesktopKeys = KnownKeys<VncDesktop>;

/// Checks a desktop key as the viewer sends it: `rsa`, one space, and in
/// base64 the RA2 public key the desktop sent: its length in bits in 4
/// bytes, 1024 to 8192, then its modulus and its exponent, each that many
/// bits long. Returns the key's length in bits.
pub fn check_key(key: &str) -> Result<u32, String> {
    let bytes = key_bytes(key)?;
    let Some((length, rest)) = bytes.split_first_chunk::<4>() else {
        return Err("a desktop key starts with its length".to_owned());
    };
    let bits = u32::from_be_bytes(*length);
    if !(1024..=8192).contains(&bits) {
        return Err(format!("a desktop key has 1024 to 8192 bits, not {bits}"));
    }
    let size = usize::try_from(bits.div_ceil(8)).map_err(|error| error.to_string())?;
    if rest.len() != size * 2 {
        return Err(format!(
            "a desktop key of {bits} bits has {} bytes after its length, not {}",
            rest.len(),
            size * 2
        ));
    }
    Ok(bits)
}

/// A desktop key's signature as RealVNC shows it: the first 8 bytes of the
/// SHA-1 of its RA2 public key, in hexadecimal pairs joined by hyphens.
pub fn signature(key: &str) -> Result<String, String> {
    check_key(key)?;
    let digest = Sha1::digest(key_bytes(key)?);
    Ok(digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<String>>()
        .join("-"))
}

/// The RA2 public key a desktop key contains.
fn key_bytes(key: &str) -> Result<Vec<u8>, String> {
    catalog::check_key(key)?;
    match key.split_once(' ') {
        Some((KEY_ALGORITHM, blob)) => BASE64
            .decode(blob.as_bytes())
            .map_err(|error| format!("a desktop key is in base64: {error}")),
        Some((algorithm, _)) => Err(format!(
            "a desktop key is an {KEY_ALGORITHM} key, not {algorithm}"
        )),
        None => Err("a desktop key is its algorithm, a space and the key in base64".to_owned()),
    }
}

/// Checks a desktop's name, which is also its path under /vnc/: 1 to 32
/// lower-case letters, digits and hyphens, starting with a letter or digit
/// and not ending with a hyphen.
pub fn check_name(name: &str) -> Result<(), String> {
    if webapps::is_path_name(name) {
        return Ok(());
    }
    Err(format!(
        "a desktop's name has 1 to {} lower-case letters, digits and hyphens, and does not \
         start or end with a hyphen",
        webapps::MAX_NAME_LEN
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::catalog::Entry;
    use crate::testdir::TestDir;

    fn desktop(text: &str, port: u16) -> VncDesktop {
        VncDesktop {
            title: "Lab workstation".to_owned(),
            host: catalog::parse_host(text).unwrap(),
            port,
            users: vec!["alex".to_owned()],
            groups: vec!["staff".to_owned()],
            look: Look::default(),
            checks: Checks::default(),
        }
    }

    #[test]
    fn desktops_are_kept_as_text_host_parse_reads_and_shown_with_their_port() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut desktops = VncDesktops::open(&path).unwrap();
        assert!(desktops.put("lab", desktop("Lab.LAN", 5900)).unwrap());
        assert!(desktops.put("vault", desktop("[fd00::7]", 5901)).unwrap());
        assert!(desktops.put("kiosk", desktop("10.0.0.7", 5902)).unwrap());
        assert!(!desktops.put("lab", desktop("lab.lan", 5900)).unwrap());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"host\": \"lab.lan\""), "{text}");
        assert!(text.contains("\"host\": \"fd00::7\""), "{text}");
        let reopened = VncDesktops::open(&path).unwrap();
        assert_eq!(reopened.get("lab").unwrap().place(), "lab.lan");
        assert_eq!(reopened.get("vault").unwrap().place(), "[fd00::7]:5901");
        assert_eq!(reopened.get("kiosk").unwrap().place(), "10.0.0.7:5902");
        assert_eq!(reopened.get("vault").unwrap().host_text(), "fd00::7");
        assert_eq!(
            reopened.get("kiosk").unwrap().address(),
            Some("10.0.0.7".parse().unwrap())
        );
        assert_eq!(reopened.get("lab").unwrap().address(), None);
        let staff = ["staff".to_owned()];
        let mine: Vec<&str> = reopened
            .for_user("sam", &staff, "2027-01-15")
            .map(|(name, _)| name)
            .collect();
        assert_eq!(mine, ["kiosk", "lab", "vault"]);
        assert_eq!(reopened.for_user("riley", &[], "2027-01-15").count(), 0);
    }

    #[test]
    fn names_titles_and_ports_are_checked() {
        assert!(check_name("lab-1").is_ok());
        for name in ["", "-lab", "lab-", "Lab", "a/b"] {
            assert!(check_name(name).is_err(), "{name}");
        }
        assert!(desktop("lab.lan", 0).check().is_err());
        let mut untitled = desktop("lab.lan", 5900);
        untitled.title = " ".to_owned();
        assert!(untitled.check().is_err());
        let mut stranger = desktop("lab.lan", 5900);
        stranger.users = vec!["Not A Name".to_owned()];
        assert!(stranger.check().is_err());
        let dir = TestDir::new();
        let mut desktops = VncDesktops::open(&dir.path().join(FILE)).unwrap();
        assert!(desktops.put("Bad", desktop("lab.lan", 5900)).is_err());
        assert!(desktops.remove("lab").is_ok_and(|removed| !removed));
    }

    /// An RA2 public key of `bits` bits with `extra` bytes too many after
    /// its modulus and exponent, as a desktop key: a modulus of ones and the
    /// exponent 65537.
    fn rsa_key(bits: u32, extra: usize) -> String {
        let size = usize::try_from(bits.div_ceil(8)).unwrap();
        let mut bytes = bits.to_be_bytes().to_vec();
        bytes.extend(std::iter::repeat_n(1u8, size));
        bytes.extend(std::iter::repeat_n(0u8, size - 3));
        bytes.extend([1, 0, 1]);
        bytes.extend(std::iter::repeat_n(0u8, extra));
        format!("{KEY_ALGORITHM} {}", BASE64.encode(&bytes))
    }

    #[test]
    fn a_desktop_key_is_an_ra2_public_key_signed_as_realvnc_shows_it() {
        let key = rsa_key(2048, 0);
        assert_eq!(check_key(&key), Ok(2048));
        assert_eq!(signature(&key).unwrap(), "45-50-9e-0b-17-c7-f2-0b");
        assert!(check_key(&rsa_key(2048, 1)).is_err());
        assert!(check_key(&rsa_key(512, 0)).is_err());
        assert!(check_key(&key.replacen(KEY_ALGORITHM, "dsa", 1)).is_err());
        assert!(check_key("rsa AAAA").is_err());
        assert!(check_key("rsa").is_err());
    }

    #[test]
    fn accepted_desktop_keys_are_kept_per_user_and_desktop() {
        let dir = TestDir::new();
        let path = dir.path().join(KNOWN_FILE);
        let key = rsa_key(2048, 0);
        let mut known = DesktopKeys::open(&path).unwrap();
        assert!(known.accept("alex", "lab", &key).unwrap());
        assert!(!known.accept("alex", "lab", &key).unwrap());
        assert!(known.accept("alex", "Lab", &key).is_err());
        let mut known = DesktopKeys::open(&path).unwrap();
        assert_eq!(known.get("alex", "lab"), Some(key.as_str()));
        assert_eq!(known.get("sam", "lab"), None);
        assert!(known.forget_entry("lab").unwrap());
        assert_eq!(DesktopKeys::open(&path).unwrap().get("alex", "lab"), None);
    }
}
