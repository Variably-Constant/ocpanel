//! What this server uses to move the VPN's traffic faster, as the kernel
//! shows it: the sessions that pass their packets in bursts, and the
//! processor's instructions for AES.

use std::io::ErrorKind;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// The flag of a network device that passes many packets at once, each
/// group behind a header: IFF_VNET_HDR.
const BURSTS: u32 = 0x4000;

/// What the kernel shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Found {
    /// The VPN sessions on this server.
    pub sessions: usize,
    /// How many of them pass their packets in bursts.
    pub in_bursts: usize,
    /// Whether the processor has instructions for AES; none when the kernel
    /// does not list its features.
    pub aes: Option<bool>,
}

/// Whether the network device whose tun_flags file contains `text` passes
/// packets in bursts.
fn passes_bursts(text: &str) -> Result<bool, String> {
    let flags = text.trim();
    let digits = flags.strip_prefix("0x").unwrap_or(flags);
    match u32::from_str_radix(digits, 16) {
        Ok(flags) => Ok(flags & BURSTS != 0),
        Err(error) => Err(format!("'{flags}' is not a device's flags: {error}")),
    }
}

/// Whether `name` is the network device of a VPN session, which ocserv
/// names vpns and a number. The interface of an IPsec tunnel, such as
/// vpnsite7, is not one.
fn of_a_session(name: &str) -> bool {
    name.strip_prefix("vpns").is_some_and(|number| {
        !number.is_empty() && number.bytes().all(|digit| digit.is_ascii_digit())
    })
}

/// The VPN sessions with a network device in `devices`, the folder
/// /sys/class/net, and how many of them pass their packets in bursts. A
/// session that ends while its device is read is not counted.
fn sessions_in(devices: &Path) -> Result<(usize, usize), String> {
    let failed = |path: &Path, error: std::io::Error| format!("{}: {error}", path.display());
    let (mut all, mut in_bursts) = (0, 0);
    for entry in std::fs::read_dir(devices).map_err(|error| failed(devices, error))? {
        let entry = entry.map_err(|error| failed(devices, error))?;
        if !entry.file_name().to_str().is_some_and(of_a_session) {
            continue;
        }
        let flags = entry.path().join("tun_flags");
        match std::fs::read_to_string(&flags) {
            Ok(text) => {
                all += 1;
                in_bursts += usize::from(passes_bursts(&text)?);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(failed(&flags, error)),
        }
    }
    Ok((all, in_bursts))
}

/// Whether the processor has instructions for AES, from `text`, what
/// /proc/cpuinfo contains; none when no line lists its features.
fn has_aes(text: &str) -> Option<bool> {
    text.lines().find_map(|line| {
        let (name, features) = line.split_once(':')?;
        matches!(name.trim(), "flags" | "Features")
            .then(|| features.split_whitespace().any(|feature| feature == "aes"))
    })
}

/// What the kernel shows below `root`, the root of the file system.
fn read_below(root: &Path) -> Result<Found, String> {
    let processor = root.join("proc/cpuinfo");
    let text = std::fs::read_to_string(&processor)
        .map_err(|error| format!("{}: {error}", processor.display()))?;
    let (sessions, in_bursts) = sessions_in(&root.join("sys/class/net"))?;
    Ok(Found {
        sessions,
        in_bursts,
        aes: has_aes(&text),
    })
}

/// What the kernel shows now.
pub fn read() -> Result<Found, String> {
    read_below(Path::new("/"))
}

/// Whether ocserv prefers ChaCha20 to AES with `priorities`, its GnuTLS
/// priority string. GnuTLS's own lists have AES first, so ChaCha20 comes
/// first only in a string that removes every cipher and adds it before AES.
pub fn prefers_chacha20(priorities: &str) -> bool {
    priorities
        .rsplit_once("-CIPHER-ALL")
        .and_then(|(_before, after)| {
            after
                .split(':')
                .find(|item| item.starts_with("+AES-") || item.starts_with("+CHACHA20-"))
        })
        .is_some_and(|first| first.starts_with("+CHACHA20-"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    /// A folder with a processor of `features` and a tun_flags file for each
    /// of `devices`.
    fn kernel(features: &str, devices: &[(&str, &str)]) -> TestDir {
        let root = TestDir::new();
        std::fs::create_dir_all(root.path().join("proc")).unwrap();
        std::fs::write(root.path().join("proc/cpuinfo"), features).unwrap();
        std::fs::create_dir_all(root.path().join("sys/class/net/lo")).unwrap();
        for (name, flags) in devices {
            let folder = root.path().join("sys/class/net").join(name);
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("tun_flags"), flags).unwrap();
        }
        root
    }

    #[test]
    fn the_sessions_in_bursts_are_counted_by_their_devices_flags() {
        let root = kernel(
            "processor\t: 0\nflags\t\t: fpu sse2 aes avx\n",
            &[
                ("vpns0", "0x5001\n"),
                ("vpns1", "0x1001\n"),
                ("vpns12", "0x5001\n"),
                ("vpnsite7", "0x5001\n"),
                ("tun0", "0x5001\n"),
            ],
        );
        assert_eq!(
            read_below(root.path()).unwrap(),
            Found {
                sessions: 3,
                in_bursts: 2,
                aes: Some(true),
            }
        );
        let root = kernel("flags\t\t: fpu sse2\n", &[("vpns0", "many\n")]);
        let error = read_below(root.path()).unwrap_err();
        assert!(error.contains("'many' is not a device's flags"), "{error}");
        let empty = TestDir::new();
        let error = read_below(empty.path()).unwrap_err();
        assert!(error.contains("cpuinfo"), "{error}");
    }

    #[test]
    fn aes_instructions_are_read_from_any_kind_of_processors_line() {
        assert_eq!(
            has_aes("flags\t\t: fpu vme aes avx2\nbugs\t: x\n"),
            Some(true)
        );
        assert_eq!(has_aes("flags\t\t: fpu vme aesx vaes\n"), Some(false));
        assert_eq!(
            has_aes("BogoMIPS\t: 48.00\nFeatures\t: fp asimd aes pmull\n"),
            Some(true)
        );
        assert_eq!(
            has_aes("BogoMIPS\t: 108.00\nFeatures\t: fp asimd evtstrm crc32 cpuid\n"),
            Some(false)
        );
        assert_eq!(has_aes("processor\t: 0\nisa\t\t: rv64imafdc\n"), None);
        assert_eq!(has_aes(""), None);
    }

    #[test]
    fn chacha20_is_preferred_only_when_it_is_added_before_aes() {
        assert!(!prefers_chacha20("NORMAL:%SERVER_PRECEDENCE:%COMPAT"));
        assert!(!prefers_chacha20("NORMAL:+CHACHA20-POLY1305"));
        assert!(!prefers_chacha20(
            "NORMAL:-CIPHER-ALL:+AES-256-GCM:+CHACHA20-POLY1305"
        ));
        assert!(prefers_chacha20(
            "NORMAL:-GROUP-ALL:+GROUP-SECP384R1:-CIPHER-ALL:+CHACHA20-POLY1305:+AES-256-GCM"
        ));
        assert!(!prefers_chacha20("NORMAL:-CIPHER-ALL"));
    }
}
