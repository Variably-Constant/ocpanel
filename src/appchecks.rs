//! The extra checks an admin can set on an app of the user portal, each app
//! its own: a passkey or one-time code used lately, a device Entra ID lists
//! as compliant, the days and hours the app opens in, and the last day each
//! user and group may open it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::clock;
use crate::policy::Schedule;
use crate::policy_firewall::ServerTime;

/// The minutes a passkey or one-time code opens an app for, unless an admin
/// sets another number.
pub const DEFAULT_CONFIRM_MINUTES: u16 = 15;

/// The most minutes one can open an app for: the longest a portal session
/// can last, 168 hours.
pub const MAX_CONFIRM_MINUTES: u16 = 168 * 60;

/// The checks of one app; none is set on a new one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checks {
    /// For how many minutes a passkey or one-time code opens the app; none
    /// when the app needs neither.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<u16>,
    /// Whether the app opens only on a device that Entra ID lists as
    /// compliant and that is connected to the VPN.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub device: bool,
    /// The days and hours the app opens in; none when it always opens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hours: Option<Schedule>,
    /// The last day each of these users may open it, written YYYY-MM-DD, in
    /// the server's time zone.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub user_last_days: BTreeMap<String, String>,
    /// The last day the users of each of these groups may open it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_last_days: BTreeMap<String, String>,
}

impl Checks {
    /// Whether the app has no extra check.
    pub fn is_none(&self) -> bool {
        *self == Checks::default()
    }

    /// Checks the minutes, the hours and the last days of an app that names
    /// `users` and `groups`: each last day is a date, and its user or group
    /// one the app names.
    pub fn check(&self, users: &[String], groups: &[String]) -> Result<(), String> {
        if let Some(minutes) = self.confirm
            && !(1..=MAX_CONFIRM_MINUTES).contains(&minutes)
        {
            return Err(format!(
                "a passkey or code opens an app for 1 to {MAX_CONFIRM_MINUTES} minutes"
            ));
        }
        if let Some(hours) = &self.hours {
            hours.check()?;
        }
        let ends = [
            ("user", &self.user_last_days, users),
            ("group", &self.group_last_days, groups),
        ];
        for (kind, last_days, named) in ends {
            for (name, day) in last_days {
                clock::date_start(day)
                    .map_err(|error| format!("the last day of the {kind} {name}: {error}"))?;
                if !named.contains(name) {
                    return Err(format!(
                        "the {kind} {name} has a last day, and the app does not name them"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Takes out the last days of the users and groups that `users` and
    /// `groups` do not name.
    pub fn keep_only(&mut self, users: &[String], groups: &[String]) {
        self.user_last_days.retain(|name, _| users.contains(name));
        self.group_last_days.retain(|name, _| groups.contains(name));
    }

    /// Whether the last day of the user `name` is yet to pass on `today`, or
    /// they have none.
    pub fn user_lasts(&self, name: &str, today: &str) -> bool {
        lasts(&self.user_last_days, name, today)
    }

    /// Whether the last day of the group `name` is yet to pass on `today`,
    /// or it has none.
    pub fn group_lasts(&self, name: &str, today: &str) -> bool {
        lasts(&self.group_last_days, name, today)
    }

    /// For how many seconds a passkey or one-time code opens the app; none
    /// when the app needs neither.
    pub fn window(&self) -> Option<u64> {
        self.confirm.map(|minutes| u64::from(minutes) * 60)
    }

    /// The days and hours the app opens in, in words, while it is closed at
    /// `time`; none while it is open.
    pub fn opens(&self, time: &ServerTime) -> Option<String> {
        let hours = self.hours.as_ref()?;
        (!time.moment.within(hours)).then(|| hours.describe())
    }

    /// Why the app is closed at `time`, as its users are told it; none while
    /// it is open.
    pub fn closed(&self, time: &ServerTime) -> Option<String> {
        self.opens(time).map(|hours| {
            format!(
                "it opens {hours} (server time, now {})",
                time.moment.local()
            )
        })
    }

    /// Each user and group whose last day has passed on `today`, with that
    /// day: "the user sam", "the group staff".
    pub fn ended(&self, today: &str) -> Vec<(String, &str)> {
        let of = |kind: &'static str, last_days| {
            let last_days: &BTreeMap<String, String> = last_days;
            last_days
                .iter()
                .filter(|(_, last_day)| today > last_day.as_str())
                .map(move |(name, last_day)| (format!("the {kind} {name}"), last_day.as_str()))
        };
        of("user", &self.user_last_days)
            .chain(of("group", &self.group_last_days))
            .collect()
    }
}

/// Whether `last_days` lets `name` in on `today`: its last day is today or
/// later, or it has none. Dates written YYYY-MM-DD sort as text.
fn lasts(last_days: &BTreeMap<String, String>, name: &str, today: &str) -> bool {
    last_days
        .get(name)
        .is_none_or(|last_day| today <= last_day.as_str())
}

/// Each of `names`, followed by "until" and its last day when it has one.
fn with_last_days(names: &[String], last_days: &BTreeMap<String, String>) -> String {
    let parts: Vec<String> = names
        .iter()
        .map(|name| match last_days.get(name) {
            Some(last_day) => format!("{name} until {last_day}"),
            None => name.clone(),
        })
        .collect();
    parts.join(", ")
}

/// How lately a passkey or one-time code must have been used: "the last
/// minute" or "the last 15 minutes".
pub fn lately(minutes: u16) -> String {
    match minutes {
        1 => "the last minute".to_owned(),
        _ => format!("the last {minutes} minutes"),
    }
}

/// Who may open an app, and when, as the audit log writes it after the app's
/// title and address.
pub fn access_words(users: &[String], groups: &[String], checks: &Checks) -> String {
    let mut words = String::new();
    if !users.is_empty() {
        words.push_str(&format!(
            ", for the users {}",
            with_last_days(users, &checks.user_last_days)
        ));
    }
    if !groups.is_empty() {
        words.push_str(&format!(
            ", for the groups {}",
            with_last_days(groups, &checks.group_last_days)
        ));
    }
    if users.is_empty() && groups.is_empty() {
        words.push_str(", for nobody yet");
    }
    if let Some(minutes) = checks.confirm {
        words.push_str(&format!(
            ", with a passkey or code used in {}",
            lately(minutes)
        ));
    }
    if checks.device {
        words.push_str(", on a compliant device");
    }
    if let Some(hours) = &checks.hours {
        words.push_str(&format!(", open {}", hours.describe()));
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Day, Minute};

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    fn office_hours() -> Schedule {
        Schedule {
            days: Day::ALL[..5].iter().copied().collect(),
            start: Minute::parse("09:00").unwrap(),
            end: Minute::parse("17:00").unwrap(),
        }
    }

    fn last_days(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, day)| ((*name).to_owned(), (*day).to_owned()))
            .collect()
    }

    #[test]
    fn an_app_without_checks_writes_none_and_reads_back() {
        assert!(Checks::default().is_none());
        assert_eq!(serde_json::to_string(&Checks::default()).unwrap(), "{}");
        let set = Checks {
            confirm: Some(DEFAULT_CONFIRM_MINUTES),
            device: true,
            hours: Some(office_hours()),
            user_last_days: last_days(&[("sam", "2027-01-31")]),
            group_last_days: BTreeMap::new(),
        };
        assert!(!set.is_none());
        let text = serde_json::to_string(&set).unwrap();
        assert_eq!(serde_json::from_str::<Checks>(&text).unwrap(), set);
        assert!(serde_json::from_str::<Checks>(r#"{"country": true}"#).is_err());
    }

    #[test]
    fn minutes_hours_and_last_days_are_checked() {
        let (users, groups) = (names(&["sam", "kim"]), names(&["staff"]));
        let checked = |checks: Checks| checks.check(&users, &groups);
        assert_eq!(checked(Checks::default()), Ok(()));
        for minutes in [1, 15, MAX_CONFIRM_MINUTES] {
            let confirm = Some(minutes);
            assert_eq!(
                checked(Checks {
                    confirm,
                    ..Checks::default()
                }),
                Ok(()),
                "{minutes}"
            );
        }
        for minutes in [0, MAX_CONFIRM_MINUTES + 1] {
            let confirm = Some(minutes);
            let error = checked(Checks {
                confirm,
                ..Checks::default()
            })
            .unwrap_err();
            assert!(error.contains("1 to 10080 minutes"), "{error}");
        }
        let mut no_days = office_hours();
        no_days.days.clear();
        let error = checked(Checks {
            hours: Some(no_days),
            ..Checks::default()
        })
        .unwrap_err();
        assert!(error.contains("at least one day"), "{error}");
        for (users_end, groups_end, problem) in [
            (last_days(&[("sam", "2027-01-31")]), last_days(&[]), ""),
            (last_days(&[]), last_days(&[("staff", "2027-01-31")]), ""),
            (
                last_days(&[("sam", "2027-02-30")]),
                last_days(&[]),
                "the last day of the user sam: 2027-02-30 is not a day",
            ),
            (
                last_days(&[("alex", "2027-01-31")]),
                last_days(&[]),
                "the user alex has a last day, and the app does not name them",
            ),
            (
                last_days(&[]),
                last_days(&[("guests", "2027-01-31")]),
                "the group guests has a last day",
            ),
        ] {
            let result = checked(Checks {
                user_last_days: users_end,
                group_last_days: groups_end,
                ..Checks::default()
            });
            match problem {
                "" => assert_eq!(result, Ok(())),
                _ => {
                    let error = result.unwrap_err();
                    assert!(error.contains(problem), "{error}");
                }
            }
        }
    }

    #[test]
    fn a_last_day_is_the_last_one_in_and_goes_with_its_name() {
        let mut checks = Checks {
            user_last_days: last_days(&[("sam", "2027-01-31")]),
            group_last_days: last_days(&[("staff", "2027-02-28")]),
            ..Checks::default()
        };
        assert!(checks.user_lasts("sam", "2026-12-23"));
        assert!(checks.user_lasts("sam", "2027-01-31"));
        assert!(!checks.user_lasts("sam", "2027-02-01"));
        assert!(checks.user_lasts("kim", "2099-01-01"));
        assert!(checks.group_lasts("staff", "2027-02-28"));
        assert!(!checks.group_lasts("staff", "2027-03-01"));
        checks.keep_only(&names(&["kim"]), &names(&["staff"]));
        assert!(checks.user_last_days.is_empty());
        assert_eq!(checks.group_last_days.len(), 1);
    }

    #[test]
    fn an_app_is_closed_outside_its_hours_in_the_server_s_time_zone() {
        let zone = |text: &str| tz::TimeZone::from_posix_tz(text).unwrap();
        let now = 1_798_032_000;
        let utc = ServerTime::at(&zone("UTC0"), now).unwrap();
        assert_eq!(utc.today, "2026-12-23");
        assert_eq!(utc.moment.local(), "Wednesday 13:20");
        let checks = Checks {
            hours: Some(office_hours()),
            ..Checks::default()
        };
        assert_eq!((checks.opens(&utc), checks.closed(&utc)), (None, None));
        assert_eq!(Checks::default().closed(&utc), None);
        let behind = ServerTime::at(&zone("<-05>5"), now).unwrap();
        assert_eq!(
            checks.opens(&behind).unwrap(),
            "Monday to Friday from 09:00 until 17:00"
        );
        assert_eq!(
            checks.closed(&behind).unwrap(),
            "it opens Monday to Friday from 09:00 until 17:00 (server time, now Wednesday 08:20)"
        );
        let ahead = ServerTime::at(&zone("<+12>-12"), now).unwrap();
        assert_eq!(ahead.today, "2026-12-24");
        assert!(
            checks
                .closed(&ahead)
                .unwrap()
                .ends_with("(server time, now Thursday 01:20)")
        );
    }

    #[test]
    fn a_passkey_or_code_opens_an_app_for_its_minutes() {
        assert_eq!(Checks::default().window(), None);
        let confirm = Some(DEFAULT_CONFIRM_MINUTES);
        let checks = Checks {
            confirm,
            ..Checks::default()
        };
        assert_eq!(checks.window(), Some(900));
    }

    #[test]
    fn a_last_day_that_passed_is_named_with_its_user_or_group() {
        let checks = Checks {
            user_last_days: last_days(&[("kim", "2027-02-28"), ("sam", "2027-01-31")]),
            group_last_days: last_days(&[("staff", "2027-01-30")]),
            ..Checks::default()
        };
        assert_eq!(checks.ended("2027-01-30"), []);
        assert_eq!(
            checks.ended("2027-01-31"),
            [("the group staff".to_owned(), "2027-01-30")]
        );
        assert_eq!(
            checks.ended("2027-02-01"),
            [
                ("the user sam".to_owned(), "2027-01-31"),
                ("the group staff".to_owned(), "2027-01-30"),
            ]
        );
    }

    #[test]
    fn the_audit_log_names_who_may_open_an_app_and_when() {
        assert_eq!(
            access_words(&[], &[], &Checks::default()),
            ", for nobody yet"
        );
        let checks = Checks {
            confirm: Some(15),
            device: true,
            hours: Some(office_hours()),
            user_last_days: last_days(&[("sam", "2027-01-31")]),
            group_last_days: BTreeMap::new(),
        };
        assert_eq!(
            access_words(&names(&["sam", "kim"]), &names(&["staff"]), &checks),
            ", for the users sam until 2027-01-31, kim, for the groups staff, with a passkey or \
             code used in the last 15 minutes, on a compliant device, open Monday to Friday from \
             09:00 until 17:00"
        );
        assert_eq!(lately(1), "the last minute");
    }
}
