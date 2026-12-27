//! The RDP desktops the user portal opens at /rdp/<name>/: each one's title,
//! the host and port of its RDP server, which this server's gateway connects
//! the browser's RDP client to, and the VPN users and groups that may open
//! it. Beside them, per VPN user, the TLS certificate the user accepted for
//! each desktop, kept as its SHA-256. Admins keep the desktops on the panel;
//! both files are root's alone, and the web process gets what it needs from
//! the helper.

use std::net::IpAddr;

use data_encoding::{BASE64, HEXUPPER};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::appchecks::Checks;
use crate::applook::Look;
use crate::catalog::{self, Catalog, KnownKeys};
use crate::config::Host;
use crate::webapps;

/// The file in the panel's data directory that stores the RDP desktops.
pub const FILE: &str = "rdp-desktops.json";

/// The file in the panel's data directory that stores the desktop
/// certificates VPN users accepted.
pub const KNOWN_FILE: &str = "rdp-known-certificates.json";

/// The digest an accepted certificate is kept as.
pub const CERTIFICATE_DIGEST: &str = "sha256";

/// The port an RDP server listens on unless an admin names another.
pub const DEFAULT_PORT: u16 = 3389;

/// The most bytes a RemoteApp program takes as UTF-16, the limit MS-RDPERP's
/// Client Execute PDU puts on it.
const MAX_PROGRAM_BYTES: usize = 520;

/// Checks a RemoteApp program: one line that fits the Client Execute PDU.
pub fn check_program(program: &str) -> Result<(), String> {
    if program.chars().any(char::is_control) {
        return Err("a program is one line, without tabs or line breaks".to_owned());
    }
    if program.encode_utf16().count() * 2 > MAX_PROGRAM_BYTES {
        return Err(format!(
            "a program is at most {} characters",
            MAX_PROGRAM_BYTES / 2
        ));
    }
    Ok(())
}

/// One desktop the portal opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdpDesktop {
    /// What the portal's list calls it, such as "Finance PC".
    pub title: String,
    /// The host name or address of its RDP server; an IPv6 address is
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
    /// The program the portal runs on it as a RemoteApp, a RemoteApp alias
    /// such as `||notepad` or a path the host allows; empty for the whole
    /// desktop.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub program: String,
    #[serde(default, skip_serializing_if = "Checks::is_none")]
    pub checks: Checks,
}

impl RdpDesktop {
    /// The host and port as the panel shows them: `pc.lan`,
    /// `10.0.0.8:3390` or `[fd00::8]:3390`, the port left out when it is
    /// 3389.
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

impl catalog::Entry for RdpDesktop {
    const KIND: &'static str = "RDP desktop";
    const KEY: &'static str = "rdp";

    fn check(&self) -> Result<(), String> {
        catalog::check_host_entry(&self.title, self.port, &self.users, &self.groups)?;
        check_program(&self.program)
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

/// Every RDP desktop by name, kept in a file readable by root alone.
pub type RdpDesktops = Catalog<RdpDesktop>;

/// The desktop certificates VPN users accepted: by user, then by the
/// desktop's name, each as [`certificate_key`] writes it.
pub type DesktopCertificates = KnownKeys<RdpDesktop>;

/// A desktop's certificate, in DER, as it is kept once accepted: `sha256`,
/// one space, and the SHA-256 of the certificate in base64.
pub fn certificate_key(der: &[u8]) -> String {
    format!(
        "{CERTIFICATE_DIGEST} {}",
        BASE64.encode(Sha256::digest(der).as_slice())
    )
}

/// The SHA-256 a kept certificate entry contains, after checking it is one.
pub fn digest(key: &str) -> Result<Vec<u8>, String> {
    catalog::check_key(key)?;
    let bytes = match key.split_once(' ') {
        Some((CERTIFICATE_DIGEST, blob)) => BASE64
            .decode(blob.as_bytes())
            .map_err(|error| format!("a desktop certificate is kept in base64: {error}"))?,
        Some((digest, _)) => {
            return Err(format!(
                "a desktop certificate is kept as its {CERTIFICATE_DIGEST}, not {digest}"
            ));
        }
        None => {
            return Err(
                "a desktop certificate is kept as sha256, a space and its digest".to_owned(),
            );
        }
    };
    if bytes.len() != 32 {
        return Err(format!(
            "a desktop certificate's SHA-256 has 32 bytes, not {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Checks a certificate as it is kept once accepted.
pub fn check_certificate(key: &str) -> Result<(), String> {
    digest(key).map(|_| ())
}

/// A kept certificate's SHA-256 fingerprint as `openssl x509 -fingerprint
/// -sha256` prints it: upper-case hexadecimal pairs joined by colons.
pub fn fingerprint(key: &str) -> Result<String, String> {
    let digest = digest(key)?;
    Ok(digest
        .chunks(1)
        .map(|byte| HEXUPPER.encode(byte))
        .collect::<Vec<String>>()
        .join(":"))
}

/// Checks a desktop's name, which is also its path under /rdp/: 1 to 32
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

    fn desktop(text: &str, port: u16) -> RdpDesktop {
        RdpDesktop {
            title: "Finance PC".to_owned(),
            host: catalog::parse_host(text).unwrap(),
            port,
            users: vec!["alex".to_owned()],
            groups: vec!["staff".to_owned()],
            look: Look::default(),
            program: String::new(),
            checks: Checks::default(),
        }
    }

    #[test]
    fn a_program_is_one_line_that_fits_the_execute_pdu() {
        let mut app = desktop("10.0.0.8", DEFAULT_PORT);
        app.program = "||notepad".to_owned();
        assert_eq!(app.check(), Ok(()));
        app.program = "x".repeat(260);
        assert_eq!(app.check(), Ok(()));
        app.program.push('x');
        assert_eq!(
            app.check(),
            Err("a program is at most 260 characters".to_owned())
        );
        app.program = "notepad.exe\nother.exe".to_owned();
        assert!(app.check().is_err());
        let text = serde_json::to_string(&desktop("10.0.0.8", DEFAULT_PORT)).unwrap();
        assert!(!text.contains("program"));
    }

    #[test]
    fn desktops_are_kept_as_text_host_parse_reads_and_shown_with_their_port() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut desktops = RdpDesktops::open(&path).unwrap();
        assert!(desktops.put("finance", desktop("PC.LAN", 3389)).unwrap());
        assert!(desktops.put("vault", desktop("[fd00::8]", 3390)).unwrap());
        assert!(desktops.put("kiosk", desktop("10.0.0.8", 3391)).unwrap());
        assert!(!desktops.put("finance", desktop("pc.lan", 3389)).unwrap());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"host\": \"pc.lan\""), "{text}");
        assert!(text.contains("\"host\": \"fd00::8\""), "{text}");
        let reopened = RdpDesktops::open(&path).unwrap();
        assert_eq!(reopened.get("finance").unwrap().place(), "pc.lan");
        assert_eq!(reopened.get("vault").unwrap().place(), "[fd00::8]:3390");
        assert_eq!(reopened.get("kiosk").unwrap().place(), "10.0.0.8:3391");
        assert_eq!(reopened.get("vault").unwrap().host_text(), "fd00::8");
        assert_eq!(
            reopened.get("kiosk").unwrap().address(),
            Some("10.0.0.8".parse().unwrap())
        );
        assert_eq!(reopened.get("finance").unwrap().address(), None);
        let staff = ["staff".to_owned()];
        let mine: Vec<&str> = reopened
            .for_user("sam", &staff, "2027-01-15")
            .map(|(name, _)| name)
            .collect();
        assert_eq!(mine, ["finance", "kiosk", "vault"]);
        assert_eq!(reopened.for_user("riley", &[], "2027-01-15").count(), 0);
    }

    #[test]
    fn names_titles_and_ports_are_checked() {
        assert!(check_name("finance-1").is_ok());
        for name in ["", "-pc", "pc-", "PC", "a/b"] {
            assert!(check_name(name).is_err(), "{name}");
        }
        assert!(desktop("pc.lan", 0).check().is_err());
        let mut untitled = desktop("pc.lan", 3389);
        untitled.title = " ".to_owned();
        assert!(untitled.check().is_err());
        let mut stranger = desktop("pc.lan", 3389);
        stranger.users = vec!["Not A Name".to_owned()];
        assert!(stranger.check().is_err());
        let dir = TestDir::new();
        let mut desktops = RdpDesktops::open(&dir.path().join(FILE)).unwrap();
        assert!(desktops.put("Bad", desktop("pc.lan", 3389)).is_err());
        assert!(desktops.remove("pc").is_ok_and(|removed| !removed));
    }

    #[test]
    fn a_certificate_is_kept_as_its_sha256_and_shown_as_openssl_prints_it() {
        let key = certificate_key(b"abc");
        assert_eq!(key, "sha256 ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
        assert!(check_certificate(&key).is_ok());
        assert_eq!(
            fingerprint(&key).unwrap(),
            "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
        );
        assert!(check_certificate("sha1 qZk+NkcGgWq6PiVxeFDCbJzQ2J0=").is_err());
        assert!(check_certificate("sha256 AAAA").is_err());
        assert!(check_certificate("sha256").is_err());
    }

    #[test]
    fn accepted_certificates_are_kept_per_user_and_desktop() {
        let dir = TestDir::new();
        let path = dir.path().join(KNOWN_FILE);
        let key = certificate_key(b"certificate");
        let mut known = DesktopCertificates::open(&path).unwrap();
        assert!(known.accept("alex", "finance", &key).unwrap());
        assert!(!known.accept("alex", "finance", &key).unwrap());
        assert!(known.accept("alex", "Finance", &key).is_err());
        let mut known = DesktopCertificates::open(&path).unwrap();
        assert_eq!(known.get("alex", "finance"), Some(key.as_str()));
        assert_eq!(known.get("sam", "finance"), None);
        assert!(known.forget_entry("finance").unwrap());
        assert_eq!(
            DesktopCertificates::open(&path)
                .unwrap()
                .get("alex", "finance"),
            None
        );
    }
}
