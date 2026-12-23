//! The panel's notifications: each alert an admin can be sent and each new
//! Needs attention problem, kept 30 days. They are kept in the panel's data
//! directory, one JSON line each in `notifications.jsonl`, and what each
//! admin has seen and archived in `notification-marks.json`; each server
//! keeps its own.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::alerts::Topic;
use crate::attention::Concern;
use crate::files;

/// The log's name in the data directory.
pub const FILE: &str = "notifications.jsonl";

/// The marks' name in the data directory.
pub const MARKS_FILE: &str = "notification-marks.json";

const DAY: u64 = 86_400;

/// How long a notification is kept: 30 days, in seconds.
pub const KEPT: u64 = 30 * DAY;

/// What a notification tells.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum What {
    /// An alert about `topic`, in the words of its message.
    Alert { topic: Topic, text: String },
    /// A problem the dashboard's Needs attention card began to list.
    Attention { concern: Concern },
}

/// A notification: its number, when it came, what it tells, and the admins
/// it is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notification {
    pub number: u64,
    pub time: u64,
    pub what: What,
    pub admins: BTreeSet<String>,
}

/// A notification as one admin has it: whether they have seen it, and
/// whether they archived it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listed {
    pub number: u64,
    pub time: u64,
    pub what: What,
    pub seen: bool,
    pub archived: bool,
}

/// What each admin has seen and archived, the keys of the Needs attention
/// problems the last check found, and the number the next notification
/// takes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marks {
    /// The newest notification each admin has seen, by number.
    seen: BTreeMap<String, u64>,
    /// The notifications each admin archived, by number.
    archived: BTreeMap<String, BTreeSet<u64>>,
    listed: BTreeSet<String>,
    next: u64,
}

/// The notifications kept, oldest first, and the admins' marks.
pub struct Notifications {
    log: PathBuf,
    file: File,
    marks_path: PathBuf,
    kept: Vec<Notification>,
    marks: Marks,
    next: u64,
    /// The day, counted from 1970, on which the log last lost the
    /// notifications kept longer than KEPT.
    swept: u64,
    changes: Changes,
}

/// What changed since [`Notifications::take_changes`] last took it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// The notifications added, and those an admin archived.
    pub numbers: BTreeSet<u64>,
    /// Whether what an admin has seen or archived, or which notifications
    /// are kept, changed.
    pub marks: bool,
}

impl Notifications {
    /// Opens the notifications in `log` and the marks in `marks`, each
    /// created readable by root only, at `now`.
    pub fn open(log: &Path, marks: &Path, now: u64) -> Result<Notifications, String> {
        let kept = read(log)?;
        let found: Marks = match fs::read(marks) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| format!("{}: {error}", marks.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => Marks::default(),
            Err(error) => return Err(format!("{}: {error}", marks.display())),
        };
        let next = kept
            .iter()
            .map(|notification| notification.number + 1)
            .chain(found.seen.values().map(|number| number + 1))
            .fold(found.next.max(1), u64::max);
        let mut notifications = Notifications {
            log: log.to_owned(),
            file: files::open_private_append(log)?,
            marks_path: marks.to_owned(),
            kept,
            marks: found,
            next,
            swept: 0,
            changes: Changes::default(),
        };
        notifications.sweep(now)?;
        Ok(notifications)
    }

    /// What changed since this was last asked.
    pub fn take_changes(&mut self) -> Changes {
        std::mem::take(&mut self.changes)
    }

    /// The notification numbered `number`, while it is kept.
    pub fn get(&self, number: u64) -> Option<&Notification> {
        self.kept
            .iter()
            .find(|notification| notification.number == number)
    }

    /// Every notification kept, oldest first.
    pub fn kept(&self) -> &[Notification] {
        &self.kept
    }

    /// The admins who archived the notification numbered `number`.
    pub fn archived_by(&self, number: u64) -> BTreeSet<String> {
        self.marks
            .archived
            .iter()
            .filter(|(_admin, numbers)| numbers.contains(&number))
            .map(|(admin, _numbers)| admin.clone())
            .collect()
    }

    /// The number of the oldest notification kept, or of the next to come
    /// when none is kept.
    pub fn oldest(&self) -> u64 {
        match self.kept.first() {
            Some(first) => first.number,
            None => self.next,
        }
    }

    /// The number the newest notification took; 0 before the first.
    pub fn last_number(&self) -> u64 {
        self.next.saturating_sub(1)
    }

    /// When the count of `admin`'s unread notifications at `now` next falls
    /// by itself, as the oldest it counts grows too old to keep; never when
    /// it counts none.
    pub fn stale(&self, admin: &str, now: u64) -> u64 {
        let seen = self.seen_by(admin);
        let archived = self.marks.archived.get(admin);
        self.kept
            .iter()
            .filter(|notification| {
                notification.number > seen
                    && fresh(notification, now)
                    && notification.admins.contains(admin)
                    && !archived.is_some_and(|numbers| numbers.contains(&notification.number))
            })
            .map(|notification| notification.time.saturating_add(KEPT))
            .fold(u64::MAX, u64::min)
    }

    /// Adds a notification of `what` at `now` for `admins`, synced to disk
    /// before this returns; nothing when it is for no admin.
    pub fn add(&mut self, now: u64, what: What, admins: BTreeSet<String>) -> Result<(), String> {
        if admins.is_empty() {
            return Ok(());
        }
        self.sweep(now)?;
        let notification = Notification {
            number: self.next,
            time: now,
            what,
            admins,
        };
        let line = line_of(&notification, &self.log)?;
        self.file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.sync_data())
            .map_err(|error| format!("{}: {error}", self.log.display()))?;
        self.changes.numbers.insert(notification.number);
        self.changes.marks = true;
        self.next += 1;
        self.kept.push(notification);
        Ok(())
    }

    /// `admin`'s notifications kept at `now`, newest first; only those
    /// numbered after `after` when it is given.
    pub fn of(&self, admin: &str, now: u64, after: Option<u64>) -> Vec<Listed> {
        let seen = self.seen_by(admin);
        let archived = self.marks.archived.get(admin);
        self.kept
            .iter()
            .rev()
            .filter(|notification| {
                after.is_none_or(|after| notification.number > after)
                    && fresh(notification, now)
                    && notification.admins.contains(admin)
            })
            .map(|notification| Listed {
                number: notification.number,
                time: notification.time,
                what: notification.what.clone(),
                seen: notification.number <= seen,
                archived: archived.is_some_and(|numbers| numbers.contains(&notification.number)),
            })
            .collect()
    }

    /// The number of `admin`'s newest notification kept at `now`; 0 when
    /// they have none.
    pub fn newest(&self, admin: &str, now: u64) -> u64 {
        match self
            .kept
            .iter()
            .rev()
            .find(|notification| fresh(notification, now) && notification.admins.contains(admin))
        {
            Some(notification) => notification.number,
            None => 0,
        }
    }

    /// How many of `admin`'s notifications kept at `now` they have neither
    /// seen nor archived.
    pub fn unread(&self, admin: &str, now: u64) -> usize {
        let seen = self.seen_by(admin);
        let archived = self.marks.archived.get(admin);
        self.kept
            .iter()
            .filter(|notification| {
                notification.number > seen
                    && fresh(notification, now)
                    && notification.admins.contains(admin)
                    && !archived.is_some_and(|numbers| numbers.contains(&notification.number))
            })
            .count()
    }

    /// Records that `admin` has seen their notifications through number
    /// `through`.
    pub fn see(&mut self, admin: &str, through: u64) -> Result<(), String> {
        let through = through.min(self.next - 1);
        if through <= self.seen_by(admin) {
            return Ok(());
        }
        self.marks.seen.insert(admin.to_owned(), through);
        self.changes.marks = true;
        self.save_marks()
    }

    /// Archives `admin`'s notifications numbered in `numbers`; a number that
    /// is not one of theirs is left out.
    pub fn archive(&mut self, admin: &str, numbers: &[u64]) -> Result<(), String> {
        let theirs: Vec<u64> = numbers
            .iter()
            .copied()
            .filter(|number| {
                self.kept.iter().any(|notification| {
                    notification.number == *number && notification.admins.contains(admin)
                })
            })
            .collect();
        let archived = self.marks.archived.entry(admin.to_owned()).or_default();
        let before = archived.len();
        archived.extend(theirs.iter().copied());
        if archived.len() == before {
            return Ok(());
        }
        self.changes.numbers.extend(theirs);
        self.changes.marks = true;
        self.save_marks()
    }

    /// Adds a notification at `now` for each problem in `found`, a key, the
    /// problem and the admins it is for, whose key the last check did not
    /// list; then lists `found`'s keys.
    pub fn attention(
        &mut self,
        now: u64,
        found: Vec<(String, Concern, BTreeSet<String>)>,
    ) -> Result<(), String> {
        let keys: BTreeSet<String> = found.iter().map(|(key, _, _)| key.clone()).collect();
        for (key, concern, admins) in found {
            if !self.marks.listed.contains(&key) {
                self.add(now, What::Attention { concern }, admins)?;
            }
        }
        if keys == self.marks.listed {
            return Ok(());
        }
        self.marks.listed = keys;
        self.save_marks()
    }

    /// The newest notification `admin` has seen, by number; 0 for none.
    pub fn seen_by(&self, admin: &str) -> u64 {
        match self.marks.seen.get(admin) {
            Some(number) => *number,
            None => 0,
        }
    }

    /// Rewrites the log without the notifications kept longer than KEPT at
    /// `now`, and the marks without their numbers, once a day at most.
    fn sweep(&mut self, now: u64) -> Result<(), String> {
        let today = now / DAY;
        if today == self.swept {
            return Ok(());
        }
        self.swept = today;
        if self
            .kept
            .iter()
            .all(|notification| fresh(notification, now))
        {
            return Ok(());
        }
        let kept: Vec<Notification> = self
            .kept
            .iter()
            .filter(|notification| fresh(notification, now))
            .cloned()
            .collect();
        let mut text = String::new();
        for notification in &kept {
            text.push_str(&line_of(notification, &self.log)?);
        }
        files::write_private(&self.log, text.as_bytes())?;
        self.file = files::open_private_append(&self.log)?;
        let oldest = match kept.first() {
            Some(first) => first.number,
            None => self.next,
        };
        self.kept = kept;
        self.changes.marks = true;
        for numbers in self.marks.archived.values_mut() {
            numbers.retain(|number| *number >= oldest);
        }
        self.marks
            .archived
            .retain(|_admin, numbers| !numbers.is_empty());
        self.save_marks()
    }

    fn save_marks(&mut self) -> Result<(), String> {
        self.marks.next = self.next;
        let bytes = serde_json::to_vec(&self.marks)
            .map_err(|error| format!("{}: {error}", self.marks_path.display()))?;
        files::write_private(&self.marks_path, &bytes)
    }
}

/// Whether `notification` is still kept at `now`.
pub fn fresh(notification: &Notification, now: u64) -> bool {
    now < notification.time.saturating_add(KEPT)
}

/// `notification` as one line of the log.
fn line_of(notification: &Notification, path: &Path) -> Result<String, String> {
    let mut line = serde_json::to_string(notification)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    line.push('\n');
    Ok(line)
}

/// The notifications in the log at `path`, oldest first; none when there is
/// no file. A last line without its newline was cut short by a stop while
/// it was written, so it is left out with a message rather than refused.
fn read(path: &Path) -> Result<Vec<Notification>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let complete = match text.rfind('\n') {
        Some(end) => &text[..=end],
        None => "",
    };
    if complete.len() < text.len() {
        eprintln!(
            "ocpanel: {}: the last line was cut short when it was written and is left out",
            path.display()
        );
    }
    complete
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            serde_json::from_str(line)
                .map_err(|error| format!("{} line {}: {error}", path.display(), index + 1))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    const NOW: u64 = 1_795_000_000;

    fn open(dir: &TestDir, now: u64) -> Notifications {
        Notifications::open(
            &dir.path().join("notifications.jsonl"),
            &dir.path().join("notification-marks.json"),
            now,
        )
        .unwrap()
    }

    fn admins(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn alert(text: &str) -> What {
        What::Alert {
            topic: Topic::Blocks,
            text: text.to_owned(),
        }
    }

    fn numbers(listed: &[Listed]) -> Vec<u64> {
        listed.iter().map(|listed| listed.number).collect()
    }

    #[test]
    fn each_admin_sees_and_archives_their_own() {
        let dir = TestDir::new();
        let mut notifications = open(&dir, NOW);
        notifications
            .add(NOW, alert("first"), admins(&["alex", "sam"]))
            .unwrap();
        notifications
            .add(NOW + 1, alert("second"), admins(&["alex"]))
            .unwrap();
        notifications
            .add(NOW + 2, alert("nobody's"), admins(&[]))
            .unwrap();
        assert_eq!(numbers(&notifications.of("alex", NOW + 3, None)), [2, 1]);
        assert_eq!(numbers(&notifications.of("sam", NOW + 3, None)), [1]);
        assert_eq!(numbers(&notifications.of("alex", NOW + 3, Some(1))), [2]);
        assert_eq!(notifications.unread("alex", NOW + 3), 2);
        notifications.see("alex", 1).unwrap();
        assert_eq!(notifications.unread("alex", NOW + 3), 1);
        assert_eq!(notifications.unread("sam", NOW + 3), 1);
        notifications.archive("alex", &[2]).unwrap();
        notifications.archive("sam", &[2]).unwrap();
        assert_eq!(notifications.unread("alex", NOW + 3), 0);
        let reopened = open(&dir, NOW + 4);
        let alex = reopened.of("alex", NOW + 4, None);
        assert_eq!(
            alex.iter()
                .map(|listed| (listed.number, listed.seen, listed.archived))
                .collect::<Vec<_>>(),
            [(2, false, true), (1, true, false)]
        );
        assert!(!reopened.of("sam", NOW + 4, None)[0].archived);
    }

    #[test]
    fn notifications_go_after_30_days_and_numbers_keep_rising() {
        let dir = TestDir::new();
        let mut notifications = open(&dir, NOW);
        notifications
            .add(NOW, alert("old"), admins(&["alex"]))
            .unwrap();
        notifications.see("alex", 1).unwrap();
        notifications.archive("alex", &[1]).unwrap();
        assert_eq!(
            numbers(&notifications.of("alex", NOW + KEPT - 1, None)),
            [1]
        );
        assert!(notifications.of("alex", NOW + KEPT, None).is_empty());
        let mut later = open(&dir, NOW + KEPT);
        let log = fs::read_to_string(dir.path().join("notifications.jsonl")).unwrap();
        assert!(log.is_empty(), "{log}");
        later
            .add(NOW + KEPT, alert("new"), admins(&["alex"]))
            .unwrap();
        let listed = later.of("alex", NOW + KEPT, None);
        assert_eq!(numbers(&listed), [2]);
        assert!(!listed[0].seen && !listed[0].archived);
        assert_eq!(later.unread("alex", NOW + KEPT), 1);
    }

    #[test]
    fn a_problem_notifies_when_it_begins_and_again_after_it_ends() {
        let dir = TestDir::new();
        let keyless = |users| {
            (
                "keyless".to_owned(),
                Concern::Keyless { users },
                admins(&["alex"]),
            )
        };
        let refused = (
            "refused".to_owned(),
            Concern::Refused { sign_ins: 1 },
            admins(&["alex", "sam"]),
        );
        let mut notifications = open(&dir, NOW);
        notifications
            .attention(NOW, vec![keyless(1), refused.clone()])
            .unwrap();
        assert_eq!(numbers(&notifications.of("alex", NOW, None)), [2, 1]);
        assert_eq!(numbers(&notifications.of("sam", NOW, None)), [2]);
        let mut notifications = open(&dir, NOW + 10);
        notifications
            .attention(NOW + 10, vec![keyless(2), refused.clone()])
            .unwrap();
        assert_eq!(numbers(&notifications.of("alex", NOW + 10, None)), [2, 1]);
        notifications.attention(NOW + 20, vec![keyless(2)]).unwrap();
        notifications
            .attention(NOW + 30, vec![keyless(2), refused])
            .unwrap();
        let alex = notifications.of("alex", NOW + 30, None);
        assert_eq!(numbers(&alex), [3, 2, 1]);
        assert_eq!(
            alex[0].what,
            What::Attention {
                concern: Concern::Refused { sign_ins: 1 }
            }
        );
    }

    #[test]
    fn a_line_cut_short_is_left_out() {
        let dir = TestDir::new();
        let mut notifications = open(&dir, NOW);
        notifications
            .add(NOW, alert("whole"), admins(&["alex"]))
            .unwrap();
        drop(notifications);
        let path = dir.path().join("notifications.jsonl");
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("{\"number\":2,\"ti");
        fs::write(&path, text).unwrap();
        let reopened = open(&dir, NOW + 1);
        assert_eq!(numbers(&reopened.of("alex", NOW + 1, None)), [1]);
    }
}
