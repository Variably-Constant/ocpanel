//! How long locks last. The first lock of a row has the length its setting
//! gives, and each further one lasts twice as long as the one before, up to a
//! longest one. A row is over once CALM passes without another lock.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;

use serde::{Deserialize, Serialize};

const DAY: u64 = 86_400;

/// How often Lockouts drops what no longer counts, in seconds.
const PRUNE_EVERY: u64 = 60;

/// How long after a lock's end the next one still belongs to its row, in
/// seconds.
pub const CALM: u64 = 7 * DAY;

/// The longest a lock on signing in lasts by growing, in seconds, while the
/// settings give no other length.
pub const LONGEST_LOCK: u64 = DAY;

/// The same for a block at the firewall.
pub const LONGEST_BLOCK: u64 = 30 * DAY;

/// The lengths of the locks of a row, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lengths {
    pub first: u64,
    /// The longest one; a first lock longer than this keeps its own length.
    pub longest: u64,
    /// Whether each lasts twice as long as the one before.
    pub double: bool,
}

impl Lengths {
    /// The length of a lock with `before` others ahead of it in its row.
    pub fn after(&self, before: u32) -> u64 {
        let longest = self.longest.max(self.first);
        match (self.double, 1u64.checked_shl(before)) {
            (true, Some(times)) => self.first.saturating_mul(times).min(longest),
            (true, None) => longest,
            (false, _) => self.first,
        }
    }
}

/// The locks something had in a row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub locks: u32,
    /// When the last of them ends, in Unix seconds.
    pub ended: u64,
}

impl Row {
    /// Whether the row is over at `now`, so the next lock is a first one.
    pub fn is_over(&self, now: u64) -> bool {
        now > self.ended.saturating_add(CALM)
    }

    /// Adds the lock that begins at `now`; how long it lasts.
    pub fn next(&mut self, lengths: &Lengths, now: u64) -> u64 {
        if self.is_over(now) {
            self.locks = 0;
        }
        let length = lengths.after(self.locks);
        self.locks = self.locks.saturating_add(1);
        self.ended = now.saturating_add(length);
        length
    }

    /// Whether nothing is recorded, as before the first lock.
    pub fn is_empty(&self) -> bool {
        *self == Row::default()
    }
}

/// Failures in a row and the lock that followed them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Failures {
    count: u32,
    last: u64,
    /// When the lock ends, in Unix seconds; 0 before the first.
    until: u64,
    row: Row,
}

/// The failures in a row of each address or user. After `max` of them, each
/// within the first lock's length of the one before, it is locked.
pub struct Lockouts<K> {
    entries: HashMap<K, Failures>,
    max: u32,
    lengths: Lengths,
    /// When what no longer counts was last dropped.
    pruned: u64,
}

impl<K: Eq + Hash> Lockouts<K> {
    /// Locks of `length` seconds after `max` failures.
    pub fn new(max: u32, length: u64) -> Lockouts<K> {
        Lockouts {
            entries: HashMap::new(),
            max,
            lengths: Lengths {
                first: length,
                longest: LONGEST_LOCK,
                double: false,
            },
            pruned: 0,
        }
    }

    /// Sets whether each further lock of a row lasts twice as long as the one
    /// before, and how many seconds it lasts at most by that.
    pub fn set_growth(&mut self, double: bool, longest: u64) {
        self.lengths.double = double;
        self.lengths.longest = longest;
    }

    /// Seconds until `key` may try again; none when it may now.
    pub fn locked<Q>(&self, key: &Q, now: u64) -> Option<u64>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        let until = self.entries.get(key)?.until;
        (now < until).then(|| until - now)
    }

    /// Counts a failure of `key`; how many seconds it is locked for when this
    /// one locks it.
    pub fn failure(&mut self, key: K, now: u64) -> Option<u64> {
        let window = self.lengths.first;
        if now >= self.pruned + PRUNE_EVERY {
            self.entries.retain(|_key, failures| {
                now < failures.last + window
                    || !failures.row.is_empty() && !failures.row.is_over(now)
            });
            self.pruned = now;
        }
        let failures = self.entries.entry(key).or_default();
        if now >= failures.last + window {
            failures.count = 0;
        }
        failures.count += 1;
        failures.last = now;
        if failures.count < self.max {
            return None;
        }
        failures.count = 0;
        let length = failures.row.next(&self.lengths, now);
        failures.until = now + length;
        Some(length)
    }

    /// Forgets the failures and locks of `key` after a success.
    pub fn success<Q>(&mut self, key: &Q)
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
    {
        self.entries.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LENGTHS: Lengths = Lengths {
        first: 900,
        longest: LONGEST_LOCK,
        double: true,
    };

    #[test]
    fn each_lock_of_a_row_lasts_twice_as_long_up_to_the_longest() {
        let mut row = Row::default();
        assert!(row.is_empty());
        let mut now = 1_000_000;
        let mut lengths = Vec::new();
        for _lock in 0..9 {
            let length = row.next(&LENGTHS, now);
            assert_eq!(row.ended, now + length);
            lengths.push(length / 60);
            now += length + 60;
        }
        assert_eq!(lengths, [15, 30, 60, 120, 240, 480, 960, 1440, 1440]);
        assert_eq!(row.locks, 9);
        assert!(!row.is_empty());
    }

    #[test]
    fn a_row_is_over_after_seven_quiet_days() {
        let mut row = Row::default();
        assert_eq!(row.next(&LENGTHS, 1000), 900);
        let quiet = 1900 + CALM;
        assert!(!row.is_over(quiet));
        assert_eq!(row.next(&LENGTHS, quiet), 1800);
        let quiet = quiet + 1800 + CALM + 1;
        assert!(row.is_over(quiet));
        assert_eq!(row.next(&LENGTHS, quiet), 900);
        assert_eq!(row.locks, 1);
    }

    /// The failures of `key` from `now` on, one a second, until one locks it:
    /// when it did, and for how long.
    fn locked_by(lockouts: &mut Lockouts<String>, key: &str, now: u64) -> (u64, u64) {
        (now..now + 10)
            .find_map(|now| {
                lockouts
                    .failure(key.to_owned(), now)
                    .map(|length| (now, length))
            })
            .unwrap()
    }

    #[test]
    fn each_lockout_lasts_twice_as_long_once_that_is_on() {
        let mut lockouts = Lockouts::<String>::new(3, 900);
        assert_eq!(locked_by(&mut lockouts, "sam", 1000), (1002, 900));
        assert_eq!(lockouts.locked("sam", 1003), Some(899));
        assert_eq!(lockouts.locked("sam", 1902), None);
        assert_eq!(locked_by(&mut lockouts, "sam", 1902), (1904, 900));
        lockouts.set_growth(true, LONGEST_LOCK);
        assert_eq!(locked_by(&mut lockouts, "sam", 3000), (3002, 3600));
        assert_eq!(lockouts.locked("sam", 6601), Some(1));
        assert_eq!(locked_by(&mut lockouts, "riley", 6601), (6603, 900));
        assert_eq!(locked_by(&mut lockouts, "sam", 6602), (6604, 7200));
        lockouts.success("sam");
        assert_eq!(lockouts.locked("sam", 6605), None);
        assert_eq!(locked_by(&mut lockouts, "sam", 6605), (6607, 900));
        lockouts.set_growth(true, 3600);
        for (now, length) in [(8000, 1800), (10_000, 3600), (14_000, 3600)] {
            assert_eq!(locked_by(&mut lockouts, "sam", now), (now + 2, length));
        }
    }

    #[test]
    fn a_row_of_lockouts_is_dropped_once_it_is_over() {
        let mut lockouts = Lockouts::<String>::new(2, 900);
        lockouts.set_growth(true, LONGEST_LOCK);
        locked_by(&mut lockouts, "sam", 1000);
        lockouts.failure("riley".to_owned(), 1000);
        let later = 1900 + CALM;
        lockouts.failure("kai".to_owned(), later);
        assert_eq!(lockouts.entries.len(), 2);
        assert_eq!(locked_by(&mut lockouts, "sam", later), (later + 1, 1800));
        lockouts.failure("kai".to_owned(), later + 1801 + CALM + 1);
        assert_eq!(lockouts.entries.len(), 1);
    }

    #[test]
    fn locks_that_do_not_grow_and_long_first_ones_keep_their_length() {
        let steady = Lengths {
            double: false,
            ..LENGTHS
        };
        assert_eq!([0, 1, 40, 200].map(|before| steady.after(before)), [900; 4]);
        let long = Lengths {
            first: LONGEST_LOCK * 3,
            ..LENGTHS
        };
        assert_eq!(
            [0, 1, 63, 64].map(|before| long.after(before)),
            [LONGEST_LOCK * 3; 4]
        );
        assert_eq!(
            [62, 63, 64, u32::MAX].map(|before| LENGTHS.after(before)),
            [LONGEST_LOCK; 4]
        );
        let mut row = Row {
            locks: u32::MAX,
            ended: u64::MAX,
        };
        assert_eq!(row.next(&LENGTHS, u64::MAX), LONGEST_LOCK);
        assert_eq!(row.locks, u32::MAX);
    }
}
