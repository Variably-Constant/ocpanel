//! The development server's sample of the attack protection: a server that
//! has recorded for forty days where its accounts sign in from. While
//! OCPANEL_DEV_ATTACK is set, someone tries passwords on it: the server locks
//! itself down, one account is locked, and the password of another one was
//! probably guessed.

use std::net::IpAddr;
use std::path::Path;

use crate::guard::{FILE, Guard, Noted, Origin, Rules, SignIn, network_of};
use crate::location::Kind;

const DAY: u64 = 86_400;

/// The sign-ins of the sample accounts: the address, the number of its
/// internet provider, and the hours since the last one.
const SIGN_INS: [(Kind, &str, &str, u32, u64); 8] = [
    (Kind::Admin, "admin", "2001:db8:1207::9", 64500, 900),
    (Kind::Vpn, "alex", "2001:db8:1207::4", 64500, 310),
    (Kind::Vpn, "riley", "203.0.113.77", 64496, 170),
    (Kind::Vpn, "alex", "203.0.113.41", 64496, 52),
    (Kind::Vpn, "branch-office", "2001:db8:b0::1", 64511, 26),
    (Kind::Vpn, "sam", "198.51.100.7", 64497, 3),
    (Kind::Admin, "admin", super::ALEX_FROM, 16509, 2),
    (Kind::Vpn, "alex", super::ALEX_FROM, 16509, 1),
];

/// The browsers the sample accounts signed in with, each with the hours since
/// the last time.
const BROWSERS: [(Kind, &str, &str, u64); 4] = [
    (Kind::Vpn, "sam", "sam's phone", 74),
    (Kind::Vpn, "alex", "alex's phone", 52),
    (Kind::Vpn, "alex", "alex's laptop", 30),
    (Kind::Admin, "admin", "the admin's laptop", 2),
];

/// The names someone tries on a server under attack, besides riley's.
const TRIED: [&str; 9] = [
    "admin", "root", "test", "user", "support", "vpn", "guest", "backup", "office",
];

/// Whether the sample server is under attack.
pub(super) fn is_attacked() -> bool {
    std::env::var_os("OCPANEL_DEV_ATTACK").is_some()
}

fn sign_in(kind: Kind, name: &str, from: &str, provider: Option<u32>) -> Result<SignIn, String> {
    let address: IpAddr = from
        .parse()
        .map_err(|error| format!("{from} is not an address: {error}"))?;
    Ok(SignIn {
        kind,
        name: name.to_owned(),
        origin: Origin {
            network: network_of(address),
            provider,
            trusted: false,
        },
    })
}

/// What the sample server recorded, in its file under `dir`.
pub(super) fn sample_guard(dir: &Path, now: u64) -> Result<Guard, String> {
    let mut guard = Guard::open(&dir.join(FILE))?;
    guard.begin(std::iter::empty(), now - 40 * DAY)?;
    let rules = Rules::unset(900);
    for (kind, name, from, provider, hours) in SIGN_INS {
        let sign_in = sign_in(kind, name, from, Some(provider))?;
        guard.note(&Noted::SignedIn { sign_in }, &rules, now - hours * 3600);
    }
    for (kind, name, browser, hours) in BROWSERS {
        let browser = Noted::Browser {
            kind,
            name: name.to_owned(),
            digest: browser.to_owned(),
        };
        guard.note(&browser, &rules, now - hours * 3600);
    }
    if is_attacked() {
        for n in 0..10 {
            let sign_in = sign_in(Kind::Vpn, "riley", &format!("192.0.{n}.24"), None)?;
            let failed = Noted::Failed {
                sign_in,
                exists: true,
            };
            guard.note(&failed, &rules, now - 200 + n);
        }
        let guessed = Noted::Guessed {
            kind: Kind::Vpn,
            name: "sam".to_owned(),
            from: "192.0.2.24".to_owned(),
        };
        guard.note(&guessed, &rules, now - 180);
        for (n, name) in (0..27).zip(TRIED.iter().cycle()) {
            let sign_in = sign_in(Kind::Vpn, name, &format!("192.0.{}.31", n % 14), None)?;
            let failed = Noted::Failed {
                sign_in,
                exists: false,
            };
            guard.note(&failed, &rules, now - 120 + n);
        }
    }
    Ok(guard)
}
