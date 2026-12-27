//! Keeps a flood of refused sign-ins from filling the audit log, and the disk
//! with it. As many of them have a line of their own as a [`Pace`] allows.
//! What comes beyond that is counted, and the next line that can be written
//! gives the number.

use crate::repeats::Pace;
use crate::units;

/// The action of the line that gives the number.
pub const ACTION: &str = "login.refused";

/// Whether `action` is a sign-in, at the panel or at the portal.
pub fn is_sign_in(action: &str) -> bool {
    let sign_in = match action.split_once('.') {
        Some(("portal", rest)) => rest,
        Some(_) | None => action,
    };
    sign_in == "login" || sign_in.starts_with("login.")
}

/// The lines that refused sign-ins can still have, and those without one.
#[derive(Debug)]
pub struct Refusals {
    pace: Pace,
    left_out: Option<LeftOut>,
}

/// The refused sign-ins that have no line of their own.
#[derive(Debug)]
struct LeftOut {
    /// When the first of them was refused, in Unix seconds.
    since: u64,
    panel: u64,
    portal: u64,
    /// The name and the address of the last one.
    last: (String, String),
}

impl Refusals {
    pub fn new() -> Refusals {
        Refusals {
            pace: Pace::new(0),
            left_out: None,
        }
    }

    /// Whether the sign-in `action` as `name` from the address `from`, which
    /// was refused at `now`, has a line of its own. One that has none is
    /// counted.
    pub fn admits(&mut self, action: &str, name: &str, from: &str, now: u64) -> bool {
        self.pace.count_to(now);
        if self.left_out.is_none() && self.pace.take() {
            return true;
        }
        let last = (name.to_owned(), from.to_owned());
        let left_out = self.left_out.get_or_insert_with(|| LeftOut {
            since: now,
            panel: 0,
            portal: 0,
            last: last.clone(),
        });
        match action.starts_with("portal.") {
            true => left_out.portal += 1,
            false => left_out.panel += 1,
        }
        left_out.last = last;
        false
    }

    /// What the line at `now` tells of those without one; none when there
    /// are none or no line can be written now.
    pub fn due(&mut self, now: u64) -> Option<String> {
        self.pace.count_to(now);
        if self.left_out.is_none() || !self.pace.take() {
            return None;
        }
        self.rest(now)
    }

    /// The same whether or not a line can be written, for a stop.
    pub fn rest(&mut self, now: u64) -> Option<String> {
        let LeftOut {
            since,
            panel,
            portal,
            last: (name, from),
        } = self.left_out.take()?;
        let sign_ins = match panel + portal {
            1 => "1 more sign-in was".to_owned(),
            more => format!("{} more sign-ins were", units::count(more)),
        };
        Some(format!(
            "{sign_ins} refused within {} s, {} at the panel and {} at the portal; the last one as \
             {name} from {from}",
            units::count(now.saturating_sub(since) + 1),
            units::count(panel),
            units::count(portal),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repeats::{ROW_EVERY, ROWS_AT_ONCE};

    const NOW: u64 = 1_700_000_000;

    #[test]
    fn sign_ins_at_both_sites_count() {
        for action in [
            "login",
            "login.totp",
            "portal.login",
            "portal.login.provider",
        ] {
            assert!(is_sign_in(action), "{action}");
        }
        for action in [
            "portal.key.confirm",
            "loginx",
            "portal",
            "admin.login",
            "vpn.lock",
        ] {
            assert!(!is_sign_in(action), "{action}");
        }
    }

    #[test]
    fn a_flood_has_a_line_each_ten_seconds_with_the_number() {
        let mut refusals = Refusals::new();
        for n in 0..ROWS_AT_ONCE {
            assert!(refusals.admits("login", "root", "192.0.2.7", NOW), "{n}");
            assert_eq!(refusals.due(NOW), None);
        }
        for n in 0..1234 {
            let action = if n % 4 == 0 {
                "login.passkey"
            } else {
                "portal.login"
            };
            assert!(!refusals.admits(action, &format!("nobody-{n}"), "192.0.2.8", NOW + 2));
        }
        assert_eq!(refusals.due(NOW + ROW_EVERY - 1), None);
        let told = refusals.due(NOW + ROW_EVERY).unwrap();
        assert_eq!(
            told,
            "1,234 more sign-ins were refused within 9 s, 309 at the panel and 925 at the portal; \
             the last one as nobody-1233 from 192.0.2.8"
        );
        assert_eq!(refusals.due(NOW + ROW_EVERY), None);

        // The next one waits for the next line, and a stop writes it at once.
        assert!(!refusals.admits("login", "root", "192.0.2.9", NOW + ROW_EVERY));
        assert_eq!(refusals.due(NOW + ROW_EVERY), None);
        assert_eq!(
            refusals.rest(NOW + ROW_EVERY).unwrap(),
            "1 more sign-in was refused within 1 s, 1 at the panel and 0 at the portal; the last \
             one as root from 192.0.2.9"
        );
        assert_eq!(refusals.rest(NOW + ROW_EVERY), None);
    }

    #[test]
    fn once_a_flood_is_over_each_has_a_line_again() {
        let mut refusals = Refusals::new();
        for _ in 0..=ROWS_AT_ONCE {
            refusals.admits("login", "root", "192.0.2.7", NOW);
        }
        assert!(refusals.due(NOW + 60).is_some());
        for n in 0..5 {
            assert!(
                refusals.admits("login", "sam", "192.0.2.7", NOW + 61),
                "{n}"
            );
        }
        assert!(!refusals.admits("login", "sam", "192.0.2.7", NOW + 61));
    }
}
