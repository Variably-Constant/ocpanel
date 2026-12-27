//! The SSH hosts the user portal opens terminals to, at /ssh/<name>/: each
//! one's title, the host and port the server connects to, and the VPN users
//! and groups that may open it. Beside them, per VPN user, the host keys the
//! user accepted, kept as [`KnownKeys`]. Admins keep the hosts on the panel;
//! both files are root's alone, and the web process gets what it needs from
//! the helper.

use std::net::IpAddr;

use data_encoding::{BASE64, BASE64_NOPAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::appchecks::Checks;
use crate::applook::Look;
use crate::catalog::{self, Catalog, KnownKeys};
use crate::config::Host;
use crate::webapps;

/// The file in the panel's data directory that stores the SSH hosts.
pub const FILE: &str = "ssh-hosts.json";

/// The file in the panel's data directory that stores the host keys VPN
/// users accepted.
pub const KNOWN_FILE: &str = "ssh-known-hosts.json";

/// The port an SSH host listens on unless an admin names another.
pub const DEFAULT_PORT: u16 = 22;

/// One host the portal opens terminals to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshHost {
    /// What the portal's list calls it, such as "Build server".
    pub title: String,
    /// The host name or address the server connects to; an IPv6 address is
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

impl SshHost {
    /// The host and port as the panel shows them: `build.lan`,
    /// `10.0.0.5:2222` or `[fd00::5]:2222`, the port left out when it is 22.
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

impl catalog::Entry for SshHost {
    const KIND: &'static str = "SSH host";
    const KEY: &'static str = "ssh";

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

/// Every SSH host by name, kept in a file readable by root alone.
pub type SshHosts = Catalog<SshHost>;

/// Checks a host's name, which is also its path under /ssh/: 1 to 32
/// lower-case letters, digits and hyphens, starting with a letter or digit
/// and not ending with a hyphen.
pub fn check_name(name: &str) -> Result<(), String> {
    if webapps::is_path_name(name) {
        return Ok(());
    }
    Err(format!(
        "a host's name has 1 to {} lower-case letters, digits and hyphens, and does not start \
         or end with a hyphen",
        webapps::MAX_NAME_LEN
    ))
}

/// A host key's SHA-256 fingerprint as OpenSSH shows it: `SHA256:` and the
/// digest of the key's bytes in base64 without padding.
pub fn fingerprint(key: &str) -> Result<String, String> {
    catalog::check_key(key)?;
    let blob = match key.split_once(' ') {
        Some((_, blob)) => blob,
        None => key,
    };
    let bytes = BASE64
        .decode(blob.as_bytes())
        .map_err(|error| format!("a host key is in base64: {error}"))?;
    Ok(format!(
        "SHA256:{}",
        BASE64_NOPAD.encode(&Sha256::digest(&bytes))
    ))
}

/// The host keys VPN users accepted: by user, then by the host's name in the
/// list, the key as OpenSSH writes it, such as `ssh-ed25519 AAAA...`.
pub type KnownHosts = KnownKeys<SshHost>;

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::catalog::{Entry, check_key};
    use crate::testdir::TestDir;

    const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    fn host(text: &str, port: u16) -> SshHost {
        SshHost {
            title: "Build server".to_owned(),
            host: catalog::parse_host(text).unwrap(),
            port,
            users: vec!["alex".to_owned()],
            groups: vec!["staff".to_owned()],
            look: Look::default(),
            checks: Checks::default(),
        }
    }

    #[test]
    fn hosts_are_kept_as_text_host_parse_reads_and_shown_with_their_port() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut hosts = SshHosts::open(&path).unwrap();
        assert!(hosts.put("build", host("Build.LAN", 22)).unwrap());
        assert!(hosts.put("vault", host("[fd00::5]", 2222)).unwrap());
        assert!(hosts.put("nas", host("10.0.0.5", 2200)).unwrap());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"host\": \"build.lan\""), "{text}");
        assert!(text.contains("\"host\": \"fd00::5\""), "{text}");
        let reopened = SshHosts::open(&path).unwrap();
        assert_eq!(reopened.get("build").unwrap().place(), "build.lan");
        assert_eq!(reopened.get("vault").unwrap().place(), "[fd00::5]:2222");
        assert_eq!(reopened.get("nas").unwrap().place(), "10.0.0.5:2200");
        assert_eq!(
            reopened.get("nas").unwrap().address(),
            Some("10.0.0.5".parse().unwrap())
        );
        assert_eq!(reopened.get("build").unwrap().address(), None);
        let staff = ["staff".to_owned()];
        let mine: Vec<&str> = reopened
            .for_user("sam", &staff, "2027-01-15")
            .map(|(name, _)| name)
            .collect();
        assert_eq!(mine, ["build", "nas", "vault"]);
        assert_eq!(reopened.for_user("riley", &[], "2027-01-15").count(), 0);
    }

    #[test]
    fn names_titles_and_ports_are_checked() {
        assert!(check_name("build-1").is_ok());
        for name in ["", "-build", "build-", "Build", "a/b"] {
            assert!(check_name(name).is_err(), "{name}");
        }
        assert!(host("build.lan", 0).check().is_err());
        let mut untitled = host("build.lan", 22);
        untitled.title = " ".to_owned();
        assert!(untitled.check().is_err());
        assert!(catalog::parse_host("build server").is_err());
        let dir = TestDir::new();
        let mut hosts = SshHosts::open(&dir.path().join(FILE)).unwrap();
        assert!(hosts.put("Bad", host("build.lan", 22)).is_err());
    }

    #[test]
    fn accepted_keys_are_kept_per_user_and_host_and_forgotten_with_either() {
        let dir = TestDir::new();
        let path = dir.path().join(KNOWN_FILE);
        let mut known = KnownHosts::open(&path).unwrap();
        assert!(known.accept("alex", "build", ED25519).unwrap());
        assert!(!known.accept("alex", "build", ED25519).unwrap());
        assert!(known.accept("sam", "build", ED25519).unwrap());
        assert!(known.accept("sam", "nas", ED25519).unwrap());
        let reopened = KnownHosts::open(&path).unwrap();
        assert_eq!(reopened.get("alex", "build"), Some(ED25519));
        assert_eq!(reopened.get("alex", "nas"), None);
        let mut known = reopened;
        assert!(known.forget_entry("build").unwrap());
        assert_eq!(known.get("alex", "build"), None);
        assert_eq!(known.get("sam", "nas"), Some(ED25519));
        assert!(!known.forget_user("alex").unwrap());
        assert!(known.forget_user("sam").unwrap());
        assert_eq!(KnownHosts::open(&path).unwrap().get("sam", "nas"), None);
    }

    #[test]
    fn a_host_key_is_an_algorithm_and_base64() {
        assert!(check_key(ED25519).is_ok());
        for bad in [
            "",
            "ssh-ed25519",
            "ssh-ed25519 ",
            "ssh ed25519 AAAA",
            "ssh-ed25519 not*base64",
            "ssh-ed25519 AAAA more",
        ] {
            assert!(check_key(bad).is_err(), "{bad}");
        }
        let dir = TestDir::new();
        let mut known = KnownHosts::open(&dir.path().join(KNOWN_FILE)).unwrap();
        assert!(known.accept("alex", "build", "ssh-ed25519 !!").is_err());
        assert!(known.accept("alex", "Build", ED25519).is_err());
    }
}
