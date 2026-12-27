//! The Suricata a plain host has: where its program is, its version and what
//! it was built with, the configuration ocpanel gives it, the options that
//! choose where it gets its packets, and the lines it prints. Versions 7 and
//! 8 both take the configuration and the options.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::console::Level;
use crate::net::Network;

use super::chains::range;
use super::{LOG_GROUP, RULES_FILE, SOCKET, Unchecked};

/// Its name, and the directories it can be in beside those of PATH, which a
/// service manager may leave short.
const NAME: &str = "suricata";
const DIRECTORIES: [&str; 6] = [
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/bin",
    "/sbin",
];

/// The files of Suricata's own that its configuration names, and where a
/// distribution keeps them. Suricata's account cannot read them everywhere,
/// so it gets copies.
pub const LISTS: [&str; 2] = ["classification.config", "reference.config"];
const LIST_DIRECTORIES: [&str; 3] = [
    "/etc/suricata",
    "/usr/share/suricata",
    "/usr/local/etc/suricata",
];

/// The file of exceptions the configuration names, which stays empty:
/// without the name, Suricata reads the one of the host's own Suricata.
pub const THRESHOLDS: &str = "threshold.config";

/// The configuration under IDS_RUNTIME_DIR.
pub const CONFIG: &str = "suricata.yaml";

/// Suricata as this host has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub path: PathBuf,
    /// Its version, which names the ET Open rules made for it.
    pub version: String,
    /// Whether it reads copies of packets from an NFLOG group. Fedora's and
    /// EPEL's packages do not.
    pub copies: bool,
    /// Whether it reads packets from netfilter queues.
    pub queues: bool,
    /// Which file it is, so that an update shows.
    pub file: Stamp,
}

/// What tells a file from the one an update puts in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    length: u64,
    modified: SystemTime,
    #[cfg(unix)]
    inode: u64,
}

impl Stamp {
    /// The file at `path` as it is now.
    pub fn of(path: &Path) -> Result<Stamp, String> {
        let failed = |error: std::io::Error| format!("{}: {error}", path.display());
        let metadata = fs::metadata(path).map_err(failed)?;
        Ok(Stamp {
            length: metadata.len(),
            modified: metadata.modified().map_err(failed)?,
            #[cfg(unix)]
            inode: std::os::unix::fs::MetadataExt::ino(&metadata),
        })
    }
}

/// Where the program is, in `path`, the value of PATH, or in one of the
/// usual directories; none when Suricata is not installed.
pub fn locate(path: Option<OsString>) -> Option<PathBuf> {
    let named: Vec<PathBuf> = match &path {
        Some(path) => std::env::split_paths(path).collect(),
        None => Vec::new(),
    };
    named
        .into_iter()
        .chain(DIRECTORIES.map(PathBuf::from))
        .map(|directory| directory.join(NAME))
        .find(|file| file.is_file())
}

impl Program {
    /// This host's Suricata; none when it is not installed.
    pub fn find() -> Result<Option<Program>, String> {
        let Some(path) = locate(std::env::var_os("PATH")) else {
            return Ok(None);
        };
        let file = Stamp::of(&path)?;
        let name = path.to_string_lossy().into_owned();
        let asked = |option: &str| -> Result<String, String> {
            let ran = crate::command::run(&name, &[option], b"")?;
            match ran.status.success() {
                true => Ok(format!("{}\n{}", ran.stdout, ran.stderr)),
                false => Err(ran.failed(&format!("{name} {option}"))),
            }
        };
        let version = version_in(&asked("-V")?)?;
        let build = asked("--build-info")?;
        Ok(Some(Program {
            version,
            copies: has(&build, "NFLOG support:"),
            queues: has(&build, "NFQueue support:"),
            path,
            file,
        }))
    }
}

/// The version `suricata -V` printed in `text`, as 7.0.10 in "This is
/// Suricata version 7.0.10 RELEASE".
fn version_in(text: &str) -> Result<String, String> {
    let mut words = text.split_whitespace();
    words
        .by_ref()
        .find(|word| *word == "version")
        .and_then(|_word| words.next())
        .map(|word| {
            word.chars()
                .take_while(|letter| letter.is_ascii_digit() || *letter == '.')
                .collect::<String>()
        })
        .filter(|version| version.contains('.') && version.split('.').all(|part| !part.is_empty()))
        .ok_or_else(|| format!("suricata -V printed no version: {:?}", text.trim()))
}

/// Whether what `suricata --build-info` printed says yes to `feature`.
fn has(build: &str, feature: &str) -> bool {
    build
        .lines()
        .filter_map(|line| line.trim().strip_prefix(feature))
        .any(|answer| answer.trim() == "yes")
}

/// The contents of Suricata's own file `name`, from the first directory that
/// has it.
pub fn list(name: &str) -> Result<Vec<u8>, String> {
    let there = LIST_DIRECTORIES
        .iter()
        .map(|directory| Path::new(directory).join(name))
        .find(|file| file.is_file());
    match there {
        Some(file) => fs::read(&file).map_err(|error| format!("{}: {error}", file.display())),
        None => Err(format!(
            "Suricata's file {name} is in none of {}",
            LIST_DIRECTORIES.join(", ")
        )),
    }
}

/// Where Suricata gets its packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Copies of them, from the NFLOG group. The packets themselves pass.
    Copies,
    /// The packets themselves, from the queues, with what happens to one it
    /// cannot check.
    Queues(Unchecked),
}

impl Source {
    /// The source for rules that block, with `blocks` for the packets
    /// Suricata cannot check, or that only alert while it is none. A Suricata
    /// that reads no copies gets the packets themselves either way, and lets
    /// each pass while its rules only alert.
    pub fn of(blocks: Option<Unchecked>, copies: bool) -> Source {
        match blocks {
            Some(unchecked) => Source::Queues(unchecked),
            None if copies => Source::Copies,
            None => Source::Queues(Unchecked::Pass),
        }
    }

    /// What the firewall does with a packet while Suricata does not run.
    pub fn unchecked(self) -> Unchecked {
        match self {
            Source::Copies => Unchecked::Pass,
            Source::Queues(unchecked) => unchecked,
        }
    }

    /// The options for `queues` queues. The kernel finishes the checksum of a
    /// packet it queues, but not of a copy, so Suricata checks the queued
    /// ones only. While what it cannot check is dropped, it has checked every
    /// packet that passes: the kernel drops what does not fit into a queue;
    /// Suricata drops a packet it has no memory for and one that does not fit
    /// into its TCP connection; and it follows the connections that were open
    /// before it started from then on.
    pub fn options(self, queues: u64) -> Vec<String> {
        let set = |options: &mut Vec<String>, values: &[&str]| {
            for value in values {
                options.push("--set".to_owned());
                options.push((*value).to_owned());
            }
        };
        let unchecked = match self {
            Source::Copies => {
                let mut options = vec!["--nflog".to_owned()];
                set(&mut options, &["stream.checksum-validation=no"]);
                return options;
            }
            Source::Queues(unchecked) => unchecked,
        };
        let mut options = vec![
            "-q".to_owned(),
            range(queues, ':'),
            "--runmode".to_owned(),
            "workers".to_owned(),
        ];
        if unchecked.drops() {
            set(
                &mut options,
                &[
                    "nfq.fail-open=no",
                    "stream.midstream=yes",
                    "stream.drop-invalid=yes",
                    "flow.memcap-policy=drop-packet",
                    "defrag.memcap-policy=drop-packet",
                    "stream.memcap-policy=drop-packet",
                    "stream.reassembly.memcap-policy=drop-packet",
                ],
            );
        }
        options
    }
}

/// Suricata's configuration for its files in `runtime`, with `home`, the VPN
/// clients' networks, as HOME_NET, the side of an alert that is a client:
/// ET Open's rules, and each alert as one eve record to the datagram socket.
/// Each connection and HTTP body is inspected whole, within the stream memory
/// caps of Suricata's own sample configuration, whose parser settings it also
/// takes; settings it leaves out take Suricata's defaults.
///
/// Copied packets wait in a receive buffer of 16 MB, which Suricata doubles
/// up to 128 MB when it overflows. From the queues, only a rule drops
/// packets: a full queue lets packets pass, and so do a connection that was
/// open before Suricata started and one of which packets passed unseen;
/// [`Source::options`] changes that where what it cannot check is dropped.
/// Decisions go to the kernel 64 at a time while packets wait, else at once.
/// A queue has room for four times max-pending-packets, which
/// [`super::QUEUE_ROOM`] has.
pub fn config(runtime: &Path, home: &[Network]) -> String {
    let home: Vec<String> = home.iter().map(ToString::to_string).collect();
    let home = home.join(",");
    let at = runtime.display();
    let [classification, reference] = LISTS;
    format!(
        r#"%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[{home}]"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544
    SIP_PORTS: "[5060, 5061]"

default-log-dir: {at}/log
default-rule-path: {at}/rules
rule-files:
  - {RULES_FILE}
classification-file: {at}/{classification}
reference-config-file: {at}/{reference}
threshold-file: {at}/{THRESHOLDS}

nflog:
  - group: {LOG_GROUP}
    buffer-size: 16777216
    max-size: 134217728
  - group: default
    qthreshold: 1
    qtimeout: 100

max-pending-packets: 1024
nfq:
  mode: accept
  fail-open: yes
  batchcount: 64
exception-policy: ignore

outputs:
  - eve-log:
      enabled: yes
      filetype: unix_dgram
      filename: {at}/{SOCKET}
      types:
        - alert:
            payload: no
            packet: no
            http-body: no
            tagged-packets: no
            metadata: no

logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes

stats:
  enabled: no

unix-command:
  enabled: no

detect:
  sgh-mpm-caching: no

stream:
  drop-invalid: no
  memcap: 64mb
  checksum-validation: yes
  reassembly:
    memcap: 256mb
    depth: 0
    toserver-chunk-size: 2560
    toclient-chunk-size: 2560
    randomize-chunk-size: yes

app-layer:
  protocols:
    http:
      enabled: yes
      libhtp:
        default-config:
          personality: IDS
          request-body-limit: 0
          response-body-limit: 0
    pgsql:
      enabled: no
    imap:
      enabled: detection-only
    modbus:
      enabled: no
    dnp3:
      enabled: no
    enip:
      enabled: no
"#
    )
}

/// How a line that Suricata printed goes into ocpanel's log: with the level
/// its first letter stands for, E for an error and W for a warning, and as
/// what Suricata says. Two warnings need nothing done and become notes: that
/// it has loaded no rules, at a start without any, when `without_rules`; and
/// that it cannot send its alerts yet, since the panel can open their socket
/// after Suricata starts.
pub fn said(line: &str, without_rules: bool) -> (Level, String) {
    let level = match line.get(..3) {
        Some("E: ") => Level::Error,
        Some("W: ") if without_rules && line.ends_with("no rules were loaded!") => Level::Info,
        Some("W: ") if line.ends_with("(will keep trying)") => Level::Info,
        Some("W: ") => Level::Warn,
        Some(_) | None => Level::Info,
    };
    let text = match line.split_once(": ") {
        Some((letter, rest)) if letter.len() == 1 => rest,
        Some(_) | None => line,
    };
    let text = match text.strip_prefix("suricata: ") {
        Some(rest) => rest,
        None => text,
    };
    (level, format!("Suricata: {text}"))
}

/// The command that installs Suricata where the package manager `manager`
/// is, as the distributions this panel supports have it. Debian's and
/// Ubuntu's package starts a Suricata of its own on the network card, which
/// ocpanel has no use for.
fn install_with(manager: &str) -> String {
    match manager {
        "apt" => "sudo apt install suricata && sudo systemctl disable --now suricata".to_owned(),
        "apk" => "apk add suricata".to_owned(),
        other => format!("sudo {other} install suricata"),
    }
}

/// The command that installs Suricata on this host.
pub fn install_command() -> String {
    let there = |name: &str| {
        DIRECTORIES
            .iter()
            .any(|directory| Path::new(directory).join(name).is_file())
    };
    let manager = [("apt-get", "apt"), ("dnf", "dnf"), ("apk", "apk")]
        .into_iter()
        .find(|(program, _manager)| there(program))
        .map_or("apt", |(_program, manager)| manager);
    install_with(manager)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    #[test]
    fn the_version_comes_from_what_suricata_prints() {
        for (printed, version) in [
            ("This is Suricata version 7.0.10 RELEASE\n", "7.0.10"),
            ("This is Suricata version 8.0.8 RELEASE", "8.0.8"),
            ("This is Suricata version 8.0.0-rc1 RELEASE", "8.0.0"),
        ] {
            assert_eq!(version_in(printed).unwrap(), version);
        }
        for printed in ["", "Suricata", "version", "version RELEASE", "version 8."] {
            assert!(version_in(printed).is_err(), "{printed}");
        }
    }

    #[test]
    fn the_build_info_says_where_suricata_can_get_packets() {
        let debian = "  NFQueue support:                         yes\n  \
                      NFLOG support:                           yes\n";
        let fedora = "  NFQueue support:                         yes\n  \
                      NFLOG support:                           no\n";
        assert!(has(debian, "NFLOG support:") && has(debian, "NFQueue support:"));
        assert!(!has(fedora, "NFLOG support:") && has(fedora, "NFQueue support:"));
        assert!(!has("", "NFLOG support:"));
    }

    #[test]
    fn the_program_is_found_in_path_first() {
        let dir = TestDir::new();
        assert_ne!(
            locate(Some(dir.path().as_os_str().to_owned())),
            Some(dir.path().join("suricata"))
        );
        std::fs::write(dir.path().join("suricata"), "").unwrap();
        assert_eq!(
            locate(Some(dir.path().as_os_str().to_owned())),
            Some(dir.path().join("suricata"))
        );
    }

    #[test]
    fn an_update_of_the_program_shows() {
        let dir = TestDir::new();
        let file = dir.path().join("suricata");
        std::fs::write(&file, "one").unwrap();
        let before = Stamp::of(&file).unwrap();
        assert_eq!(Stamp::of(&file).unwrap(), before);
        std::fs::write(dir.path().join("new"), "another").unwrap();
        std::fs::rename(dir.path().join("new"), &file).unwrap();
        assert_ne!(Stamp::of(&file).unwrap(), before);
        std::fs::remove_file(&file).unwrap();
        assert!(Stamp::of(&file).is_err());
    }

    #[test]
    fn a_suricata_without_copies_gets_the_packets_themselves() {
        assert_eq!(Source::of(None, true), Source::Copies);
        assert_eq!(Source::of(None, false), Source::Queues(Unchecked::Pass));
        for copies in [true, false] {
            assert_eq!(
                Source::of(Some(Unchecked::Drop), copies),
                Source::Queues(Unchecked::Drop)
            );
        }
        assert_eq!(Source::Copies.unchecked(), Unchecked::Pass);
        assert_eq!(
            Source::Queues(Unchecked::DropAll).unchecked(),
            Unchecked::DropAll
        );
    }

    #[test]
    fn the_options_follow_the_source() {
        assert_eq!(
            Source::Copies.options(8),
            ["--nflog", "--set", "stream.checksum-validation=no"]
        );
        assert_eq!(
            Source::Queues(Unchecked::Pass).options(8),
            ["-q", "800:807", "--runmode", "workers"]
        );
        assert_eq!(
            Source::Queues(Unchecked::Pass).options(1),
            ["-q", "800", "--runmode", "workers"]
        );
        for unchecked in [Unchecked::Drop, Unchecked::DropAll] {
            let options = Source::Queues(unchecked).options(8).join(" ");
            for part in ["flow", "defrag", "stream", "stream.reassembly"] {
                assert!(options.contains(&format!("--set {part}.memcap-policy=drop-packet")));
            }
            assert!(options.contains("--set nfq.fail-open=no"));
            assert!(options.contains("--set stream.midstream=yes --set stream.drop-invalid=yes"));
        }
    }

    #[test]
    fn the_configuration_names_the_clients_networks_and_ocpanels_own_files() {
        let home = ["10.9.8.0/24", "fd00:9::/64"].map(|text| Network::parse(text).unwrap());
        let text = config(Path::new("/run/ocpanel-ids"), &home);
        assert!(text.contains("    HOME_NET: \"[10.9.8.0/24,fd00:9::/64]\"\n"));
        assert!(text.contains("    EXTERNAL_NET: \"!$HOME_NET\"\n"));
        assert!(text.contains("default-rule-path: /run/ocpanel-ids/rules\n"));
        assert!(text.contains("  - emerging-all.rules\n"));
        assert!(text.contains("filename: /run/ocpanel-ids/alerts/alerts.sock\n"));
        for name in LISTS.iter().chain([&THRESHOLDS]) {
            assert!(
                text.contains(&format!("-file: /run/ocpanel-ids/{name}\n")),
                "{name}"
            );
        }
        assert!(text.contains("  - group: 8\n"));
        // Suricata before version 8 reads no size as MiB.
        assert!(!text.contains("MiB"));
        assert_eq!(super::super::QUEUE_ROOM, 4 * 1024);
        assert!(text.contains("max-pending-packets: 1024\n"));
    }

    #[test]
    fn what_suricata_prints_keeps_its_level() {
        let shown = |line| said(line, true);
        assert_eq!(
            shown("i: suricata: This is Suricata version 7.0.10 RELEASE running in SYSTEM mode"),
            (
                Level::Info,
                "Suricata: This is Suricata version 7.0.10 RELEASE running in SYSTEM mode"
                    .to_owned()
            )
        );
        assert_eq!(
            shown("E: stream-tcp: Error parsing stream.memcap from conf file - 64 MiB."),
            (
                Level::Error,
                "Suricata: stream-tcp: Error parsing stream.memcap from conf file - 64 MiB."
                    .to_owned()
            )
        );
        assert_eq!(
            shown("W: nflog: something else").0,
            Level::Warn,
            "a warning stays one"
        );
        let socket = "W: logopenfile: Error connecting to socket \"/x\": No such file or \
                      directory (will keep trying)";
        assert_eq!(shown(socket).0, Level::Info);
        let empty = "W: detect: 1 rule files specified, but no rules were loaded!";
        assert_eq!(said(empty, true).0, Level::Info);
        assert_eq!(said(empty, false).0, Level::Warn);
        assert_eq!(shown("plain words").1, "Suricata: plain words");
        assert_eq!(shown("é: x").0, Level::Info, "a letter of two bytes");
    }

    #[test]
    fn the_install_command_is_the_distributions() {
        assert_eq!(
            install_with("apt"),
            "sudo apt install suricata && sudo systemctl disable --now suricata"
        );
        assert_eq!(install_with("dnf"), "sudo dnf install suricata");
        assert_eq!(install_with("apk"), "apk add suricata");
    }
}
