//! The file shares the user portal opens, at /files/<name>/: each one's title,
//! the server and folder it opens over SMB or SFTP, and the VPN users and
//! groups that may open it. Beside them, per VPN user, the SSH host keys the
//! user accepted for the shares over SFTP, kept as [`KnownKeys`]. Admins keep
//! the shares on the panel; both files are root's alone, and the web process
//! gets what it needs from the helper.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::appchecks::Checks;
use crate::applook::Look;
use crate::catalog::{self, Catalog, KnownKeys};
use crate::config::Host;
use crate::{sshhosts, webapps};

/// The file in the panel's data directory that stores the file shares.
pub const FILE: &str = "file-shares.json";

/// The file in the panel's data directory that stores the host keys VPN
/// users accepted for the shares over SFTP.
pub const KNOWN_FILE: &str = "file-known-hosts.json";

/// The port a server of SMB shares listens on unless an admin names another.
const SMB_PORT: u16 = 445;

/// The longest name of an SMB share, in characters.
const MAX_SHARE_NAME: usize = 80;

/// The largest file a user may upload unless PORTAL_UPLOAD_MAX_MB names
/// another size, in megabytes.
pub const DEFAULT_UPLOAD_MB: u64 = 1024;

/// What a file share is opened over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Over {
    Smb {
        /// The share's name on its server.
        share: String,
        /// Whether the connection is encrypted; a server that cannot do so is
        /// then refused.
        encrypt: bool,
    },
    Sftp,
}

impl Over {
    /// The port its servers listen on unless an admin names another.
    pub fn default_port(&self) -> u16 {
        match self {
            Over::Smb { .. } => SMB_PORT,
            Over::Sftp => sshhosts::DEFAULT_PORT,
        }
    }

    /// What its addresses start with, and the word forms use for it.
    pub fn scheme(&self) -> &'static str {
        match self {
            Over::Smb { .. } => "smb",
            Over::Sftp => "sftp",
        }
    }

    /// Checks a name a user gives a file or folder on such a server.
    pub fn check_new_name(&self, name: &str) -> Result<(), String> {
        self.check_name(name)?;
        match (self, device_name(name)) {
            (Over::Smb { .. }, Some(device)) => {
                Err(format!("Windows keeps the name {device} for a device"))
            }
            (Over::Smb { .. } | Over::Sftp, _) => Ok(()),
        }
    }

    /// Checks that a file or folder on such a server can have the name.
    fn check_name(&self, name: &str) -> Result<(), String> {
        if name.is_empty() {
            return Err("a name has at least one character".to_owned());
        }
        if name == "." || name == ".." {
            return Err(format!("'{name}' is not a name"));
        }
        if name.contains('/') || name.chars().any(char::is_control) {
            return Err("a name cannot contain a slash or control characters".to_owned());
        }
        match self {
            Over::Smb { .. } if name.contains(FORBIDDEN_IN_SMB_NAMES) => {
                Err("a name on this server cannot contain \\ : * ? \" < > or |".to_owned())
            }
            Over::Smb { .. } if name.ends_with(['.', ' ']) => {
                Err("a name on this server cannot end with a dot or a space".to_owned())
            }
            Over::Smb { .. } | Over::Sftp => Ok(()),
        }
    }
}

/// The characters Windows file systems keep out of names, besides the slash.
const FORBIDDEN_IN_SMB_NAMES: [char; 8] = ['\\', ':', '*', '?', '"', '<', '>', '|'];

/// The part of `name` that Windows takes for a device in place of a file, in
/// any case and with any ending, such as the `aux` of `aux.txt`.
fn device_name(name: &str) -> Option<&str> {
    let start = name.split_once('.').map_or(name, |(start, _ending)| start);
    let start = start.trim_end_matches(' ');
    let lower = start.to_ascii_lowercase();
    let port = lower
        .strip_prefix("com")
        .or_else(|| lower.strip_prefix("lpt"));
    let is_device = match port {
        Some(number) => PORT_NUMBERS.contains(&number),
        None => matches!(lower.as_str(), "con" | "prn" | "aux" | "nul"),
    };
    is_device.then_some(start)
}

/// What follows COM and LPT in the names Windows has for ports.
const PORT_NUMBERS: [&str; 12] = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"];

/// The characters no SMB share's name contains, besides control characters
/// ([MS-FSCC] 2.1.6).
const FORBIDDEN_IN_SHARE_NAMES: [char; 15] = [
    '"', '\\', '/', '[', ']', ':', '|', '<', '>', '+', '=', ';', ',', '*', '?',
];

/// One folder of files the portal opens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileShare {
    /// What the portal's list calls it, such as "Team files".
    pub title: String,
    pub over: Over,
    /// The host name or address the server connects to; an IPv6 address is
    /// written without brackets.
    #[serde(with = "catalog::host_text")]
    pub host: Host,
    pub port: u16,
    /// The folder its users see as the top one, its parts divided by
    /// slashes: in the share over SMB; over SFTP on the whole server when it
    /// starts with a slash, else in the account's home folder. Empty for the
    /// whole share or the home folder.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub folder: String,
    /// Whether its users may look at and download files but change nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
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

impl FileShare {
    /// What it opens as the panel shows it: `smb://nas.lan/team/plans` or
    /// `sftp://10.0.0.5:2222/srv/files`, the port left out when it is the
    /// usual one. A folder in an SFTP account's home folder comes after `~`.
    pub fn place(&self) -> String {
        let host = self.host.authority();
        let server = match self.port == self.over.default_port() {
            true => format!("{}://{host}", self.over.scheme()),
            false => format!("{}://{host}:{}", self.over.scheme(), self.port),
        };
        match (&self.over, self.folder.as_str()) {
            (Over::Smb { share, .. }, "") => format!("{server}/{share}"),
            (Over::Smb { share, .. }, folder) => format!("{server}/{share}/{folder}"),
            (Over::Sftp, "") => server,
            (Over::Sftp, folder) if folder.starts_with('/') => format!("{server}{folder}"),
            (Over::Sftp, folder) => format!("{server}/~/{folder}"),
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

    /// Whether the host keys its users accepted still count once it is
    /// `other`: both are opened over SFTP on the same host and port.
    pub fn same_host_key(&self, other: &FileShare) -> bool {
        self.over == Over::Sftp
            && other.over == Over::Sftp
            && self.host == other.host
            && self.port == other.port
    }
}

impl catalog::Entry for FileShare {
    const KIND: &'static str = "file share";
    const KEY: &'static str = "files";

    fn check(&self) -> Result<(), String> {
        catalog::check_host_entry(&self.title, self.port, &self.users, &self.groups)?;
        if let Over::Smb { share, .. } = &self.over {
            check_share_name(share)?;
        }
        if parse_folder(&self.over, &self.folder)? != self.folder {
            return Err(format!(
                "the folder '{}' is not written plainly",
                self.folder
            ));
        }
        Ok(())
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

/// Every file share by name, kept in a file readable by root alone.
pub type FileShares = Catalog<FileShare>;

/// The SSH host keys VPN users accepted for file shares over SFTP: by user,
/// then by the share's name in the list.
pub type KnownHosts = KnownKeys<FileShare>;

/// Checks a file share's name in the panel's list, which is also its path
/// under /files/: 1 to 32 lower-case letters, digits and hyphens, starting
/// with a letter or digit and not ending with a hyphen.
pub fn check_name(name: &str) -> Result<(), String> {
    if webapps::is_path_name(name) {
        return Ok(());
    }
    Err(format!(
        "a file share's name has 1 to {} lower-case letters, digits and hyphens, and does not \
         start or end with a hyphen",
        webapps::MAX_NAME_LEN
    ))
}

/// Checks the name an SMB share has on its server.
fn check_share_name(share: &str) -> Result<(), String> {
    if share.is_empty() {
        return Err("a file share over SMB needs the name of a share on the server".to_owned());
    }
    if share.contains(['/', '\\']) {
        return Err(
            "enter only the share's name, such as team: the server goes in the Host field and a \
             folder in the Folder field"
                .to_owned(),
        );
    }
    if share.contains(FORBIDDEN_IN_SHARE_NAMES) || share.chars().any(char::is_control) {
        return Err(
            "a share's name cannot contain \" [ ] : | < > + = ; , * ? or control characters"
                .to_owned(),
        );
    }
    if share.chars().count() > MAX_SHARE_NAME {
        return Err(format!(
            "a share's name has at most {MAX_SHARE_NAME} characters"
        ));
    }
    Ok(())
}

/// Reads a folder as an admin types it for a share opened over `over`, and
/// returns it as [`FileShare::folder`] has it.
pub fn parse_folder(over: &Over, text: &str) -> Result<String, String> {
    let text = text.trim();
    let slashed = match over {
        Over::Smb { .. } => text.replace('\\', "/"),
        Over::Sftp => text.to_owned(),
    };
    if *over == Over::Sftp && (slashed == "~" || slashed.starts_with("~/")) {
        return Err(
            "leave ~/ out: a folder without a slash in front is in the account's home folder"
                .to_owned(),
        );
    }
    let parts: Vec<&str> = slashed.split('/').filter(|part| !part.is_empty()).collect();
    for part in &parts {
        over.check_name(part)
            .map_err(|error| format!("the folder '{text}': {error}"))?;
    }
    let joined = parts.join("/");
    Ok(match over {
        Over::Sftp if slashed.starts_with('/') => format!("/{joined}"),
        Over::Smb { .. } | Over::Sftp => joined,
    })
}

/// PORTAL_UPLOAD_MAX_MB as the settings `get` reads it: the bytes of the
/// largest file a user may upload to a file share, none for no limit.
pub fn upload_limit(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
) -> Result<Option<u64>, String> {
    let megabytes = match get("PORTAL_UPLOAD_MAX_MB")?.as_deref().map(str::trim) {
        None | Some("") => DEFAULT_UPLOAD_MB,
        Some(text) => text
            .parse::<u64>()
            .map_err(|error| format!("PORTAL_UPLOAD_MAX_MB: '{text}' is no number: {error}"))?,
    };
    Ok(match megabytes {
        0 => None,
        megabytes => Some(megabytes.saturating_mul(1024 * 1024)),
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::catalog::Entry;
    use crate::testdir::TestDir;

    fn smb(share: &str) -> Over {
        Over::Smb {
            share: share.to_owned(),
            encrypt: true,
        }
    }

    fn share(over: Over, host: &str, port: u16, folder: &str) -> FileShare {
        FileShare {
            title: "Team files".to_owned(),
            host: catalog::parse_host(host).unwrap(),
            port,
            folder: parse_folder(&over, folder).unwrap(),
            over,
            read_only: false,
            users: vec!["alex".to_owned()],
            groups: vec!["staff".to_owned()],
            look: Look::default(),
            checks: Checks::default(),
        }
    }

    #[test]
    fn shares_are_kept_as_text_and_shown_as_the_addresses_they_open() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut shares = FileShares::open(&path).unwrap();
        for (name, share, place) in [
            (
                "team",
                share(smb("Team"), "NAS.lan", 445, r"\plans\2026\"),
                "smb://nas.lan/Team/plans/2026",
            ),
            (
                "all",
                share(smb("data$"), "fd00::5", 1445, ""),
                "smb://[fd00::5]:1445/data$",
            ),
            (
                "home",
                share(Over::Sftp, "10.0.0.5", 22, ""),
                "sftp://10.0.0.5",
            ),
            (
                "reports",
                share(Over::Sftp, "10.0.0.5", 2222, "reports//new/"),
                "sftp://10.0.0.5:2222/~/reports/new",
            ),
            (
                "srv",
                share(Over::Sftp, "10.0.0.5", 22, "/srv/files/"),
                "sftp://10.0.0.5/srv/files",
            ),
            (
                "root",
                share(Over::Sftp, "10.0.0.5", 22, "/"),
                "sftp://10.0.0.5/",
            ),
        ] {
            assert_eq!(share.place(), place);
            assert!(shares.put(name, share).unwrap());
        }
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"over\": \"sftp\""), "{text}");
        assert!(text.contains("\"share\": \"Team\""), "{text}");
        assert!(!text.contains("read_only"), "{text}");
        let reopened = FileShares::open(&path).unwrap();
        assert_eq!(reopened.all(), shares.all());
        assert_eq!(
            reopened.get("home").unwrap().address(),
            Some("10.0.0.5".parse().unwrap())
        );
        assert_eq!(reopened.get("team").unwrap().address(), None);
        let staff = ["staff".to_owned()];
        assert_eq!(reopened.for_user("sam", &staff, "2027-01-15").count(), 6);
        assert_eq!(reopened.for_user("riley", &[], "2027-01-15").count(), 0);
    }

    #[test]
    fn a_share_is_named_alone_and_a_folder_leads_nowhere_else() {
        for name in ["team", "data$", "Team files", "Zürich"] {
            assert!(check_share_name(name).is_ok(), "{name}");
        }
        let long = "x".repeat(MAX_SHARE_NAME + 1);
        for name in ["", r"\\nas\team", "team/plans", "a:b", "a*", "a\nb", &long] {
            assert!(check_share_name(name).is_err(), "{name}");
        }
        for folder in ["..", "plans/../..", "./plans", "a:b", "plans ", "plans./x"] {
            let refused = parse_folder(&smb("team"), folder);
            assert_eq!(
                refused.is_err(),
                folder != "plans ",
                "{folder}: {refused:?}"
            );
        }
        for folder in ["..", "/srv/../etc", "~", "~/files", "a\u{0}b"] {
            assert!(parse_folder(&Over::Sftp, folder).is_err(), "{folder}");
        }
        assert_eq!(
            parse_folder(&Over::Sftp, "/C:/Users/alex").unwrap(),
            "/C:/Users/alex"
        );
        let mut kept = share(smb("team"), "nas.lan", 445, "plans");
        assert!(kept.check().is_ok());
        kept.folder = "/plans/".to_owned();
        assert!(kept.check().is_err());
        kept.folder = "../plans".to_owned();
        assert!(kept.check().is_err());
        kept.folder = String::new();
        kept.port = 0;
        assert!(kept.check().is_err());
    }

    #[test]
    fn a_new_name_is_one_the_server_can_keep() {
        for name in ["report.pdf", ".profile", "Zürich 2026", "a:b", "end."] {
            assert!(Over::Sftp.check_new_name(name).is_ok(), "{name}");
        }
        for name in ["", ".", "..", "a/b", "a\nb", "a\u{0}"] {
            assert!(Over::Sftp.check_new_name(name).is_err(), "{name}");
            assert!(smb("team").check_new_name(name).is_err(), "{name}");
        }
        for name in ["a:b", "a\\b", "what?", "end.", "end "] {
            assert!(smb("team").check_new_name(name).is_err(), "{name}");
        }
        assert!(smb("team").check_new_name("Zürich 2026.pdf").is_ok());
    }

    #[test]
    fn a_name_windows_keeps_for_a_device_is_refused_over_smb() {
        for (name, device) in [
            ("con", "con"),
            ("Aux.txt", "Aux"),
            ("nul.tar.gz", "nul"),
            ("prn .txt", "prn"),
            ("COM1", "COM1"),
            ("lpt9.log", "lpt9"),
            ("com³.log", "com³"),
        ] {
            assert_eq!(
                smb("team").check_new_name(name),
                Err(format!("Windows keeps the name {device} for a device")),
                "{name}"
            );
            assert!(Over::Sftp.check_new_name(name).is_ok(), "{name}");
        }
        for name in [
            "console",
            "auxiliary.txt",
            "my.con",
            ".con",
            "com",
            "com0",
            "com10",
            "lpt1 list",
        ] {
            assert!(smb("team").check_new_name(name).is_ok(), "{name}");
        }
        let folder = parse_folder(&smb("team"), "aux/plans");
        assert_eq!(folder.unwrap(), "aux/plans");
    }

    #[test]
    fn accepted_host_keys_last_while_the_share_stays_on_its_host() {
        let sftp = share(Over::Sftp, "10.0.0.5", 22, "");
        let folder = share(Over::Sftp, "10.0.0.5", 22, "/srv");
        assert!(sftp.same_host_key(&folder));
        assert!(!sftp.same_host_key(&share(Over::Sftp, "10.0.0.5", 2222, "")));
        assert!(!sftp.same_host_key(&share(Over::Sftp, "10.0.0.6", 22, "")));
        assert!(!sftp.same_host_key(&share(smb("team"), "10.0.0.5", 22, "")));
    }

    #[test]
    fn the_largest_upload_is_a_gigabyte_until_an_admin_names_another() {
        let limit = |value: Option<&str>| {
            upload_limit(&|name: &str| {
                assert_eq!(name, "PORTAL_UPLOAD_MAX_MB");
                Ok(value.map(str::to_owned))
            })
        };
        assert_eq!(limit(None).unwrap(), Some(1_073_741_824));
        assert_eq!(limit(Some("")).unwrap(), Some(1_073_741_824));
        assert_eq!(limit(Some(" 5 ")).unwrap(), Some(5_242_880));
        assert_eq!(limit(Some("0")).unwrap(), None);
        assert!(
            limit(Some("lots"))
                .unwrap_err()
                .contains("PORTAL_UPLOAD_MAX_MB")
        );
    }
}
