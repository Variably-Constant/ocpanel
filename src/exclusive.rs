//! A value one caller at a time takes, through SubEtha's claim word: one
//! compare-and-swap to take it and one to give it back while no one else
//! wants it, and a first-in, first-out queue when someone does. A caller that
//! panics while it holds the value leaves the value broken, and every later
//! claim is refused, so nothing runs on a value a failure left half changed.
//! A value may name a release, run on it as each holder gives it back and
//! before the next can take it.

use std::fmt;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};

use subetha_cxc::claim::{Claim, Claimed};

/// A value reached through [`Exclusive::claim`], by one caller at a time.
pub struct Exclusive<T> {
    claim: Claim<T>,
    broken: AtomicBool,
    release: Option<fn(&mut T)>,
}

/// The refusal of a claim on a value a caller failed while holding.
#[derive(Debug)]
pub struct Broken;

impl fmt::Display for Broken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a caller failed while it held it")
    }
}

impl<T> Exclusive<T> {
    pub fn new(value: T) -> Exclusive<T> {
        Exclusive {
            claim: Claim::new(value),
            broken: AtomicBool::new(false),
            release: None,
        }
    }

    /// The value, with `release` run on it as each holder gives it back,
    /// still holding it.
    pub fn with_release(value: T, release: fn(&mut T)) -> Exclusive<T> {
        Exclusive {
            release: Some(release),
            ..Exclusive::new(value)
        }
    }

    /// The value, for this caller alone until the returned guard drops,
    /// waiting while another caller holds it; refused once a caller has
    /// failed while it held the value.
    pub fn claim(&self) -> Result<Held<'_, T>, Broken> {
        let claimed = self.claim.claim();
        if self.broken.load(Ordering::Acquire) {
            return Err(Broken);
        }
        Ok(Held {
            claimed,
            broken: &self.broken,
            release: self.release,
        })
    }
}

impl<T: Default> Default for Exclusive<T> {
    fn default() -> Exclusive<T> {
        Exclusive::new(T::default())
    }
}

/// The value while one caller holds it.
pub struct Held<'a, T> {
    claimed: Claimed<'a, T>,
    broken: &'a AtomicBool,
    release: Option<fn(&mut T)>,
}

/// Marks the value broken when what runs while it lives panics.
struct Breaks<'a>(&'a AtomicBool);

impl Drop for Breaks<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.store(true, Ordering::Release);
        }
    }
}

impl<T> Deref for Held<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.claimed
    }
}

impl<T> DerefMut for Held<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.claimed
    }
}

impl<T> Drop for Held<'_, T> {
    /// Marks the value broken when its holder is unwinding from a panic,
    /// and otherwise runs the value's release, before the claim itself is
    /// given back; a release that panics breaks the value too.
    fn drop(&mut self) {
        let breaks = Breaks(self.broken);
        if std::thread::panicking() {
            return;
        }
        if let Some(release) = self.release {
            release(&mut self.claimed);
        }
        drop(breaks);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn one_caller_at_a_time_changes_the_value() {
        let shared = Arc::new(Exclusive::new(0u64));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        let mut held = shared.claim().unwrap();
                        let seen = *held;
                        *held = seen + 1;
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(*shared.claim().unwrap(), 80_000);
    }

    #[test]
    fn a_failure_while_held_refuses_every_later_claim() {
        let shared = Arc::new(Exclusive::new(String::from("before")));
        let failed = std::thread::spawn({
            let shared = Arc::clone(&shared);
            move || {
                let mut held = shared.claim().unwrap();
                held.push_str(" and half");
                panic!("a failure in the middle of a change");
            }
        })
        .join();
        assert!(failed.is_err());
        let refused = shared.claim().err().map(|broken| broken.to_string());
        assert_eq!(refused.as_deref(), Some("a caller failed while it held it"));
    }

    #[test]
    fn the_release_runs_as_each_holder_gives_the_value_back() {
        let shared = Exclusive::with_release((0u32, 0u32), |pair| pair.1 = pair.0);
        for _ in 0..3 {
            let mut held = shared.claim().unwrap();
            held.0 += 1;
            assert_eq!(held.1 + 1, held.0, "released before the holder was done");
        }
        assert_eq!(*shared.claim().unwrap(), (3, 3));
    }

    #[test]
    fn a_release_that_fails_breaks_the_value() {
        let shared = Arc::new(Exclusive::with_release(0u8, |_value| {
            panic!("a release that fails");
        }));
        let failed = std::thread::spawn({
            let shared = Arc::clone(&shared);
            move || drop(shared.claim().unwrap())
        })
        .join();
        assert!(failed.is_err());
        assert!(shared.claim().is_err());
    }

    #[test]
    fn a_failure_after_the_value_is_given_back_leaves_it_usable() {
        let shared = Arc::new(Exclusive::new(1u32));
        let failed = std::thread::spawn({
            let shared = Arc::clone(&shared);
            move || {
                *shared.claim().unwrap() += 1;
                panic!("a failure with nothing held");
            }
        })
        .join();
        assert!(failed.is_err());
        assert_eq!(*shared.claim().unwrap(), 2);
    }
}
