//! Where the helper's password work runs: checking a typed password and
//! hashing a new one, with its service released, and at most one piece on
//! each core at a time, so Argon2id or crypt work never holds up a page,
//! and a burst of sign-ins never takes every core. Each slot is a SubEtha
//! claim word; work takes the slots in turn.

use std::sync::atomic::{AtomicUsize, Ordering};

use subetha_cxc::claim::Claim;

/// One slot for each core the process may run on.
pub struct CheckSlots {
    slots: Box<[Claim<()>]>,
    next: AtomicUsize,
}

impl CheckSlots {
    pub fn new() -> Result<CheckSlots, String> {
        let cores = std::thread::available_parallelism()
            .map_err(|error| format!("the number of cores could not be read: {error}"))?;
        Ok(CheckSlots::with(cores.get()))
    }

    /// `count` slots, at least one.
    pub fn with(count: usize) -> CheckSlots {
        CheckSlots {
            slots: (0..count.max(1)).map(|_slot| Claim::new(())).collect(),
            next: AtomicUsize::new(0),
        }
    }

    /// What `check` returns, run while it holds the next slot in turn,
    /// waiting while an earlier check holds that slot.
    pub fn run<T>(&self, check: impl FnOnce() -> T) -> T {
        let slot = self.next.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let _turn = self.slots[slot].claim();
        check()
    }

    /// How many slots there are: the most pieces of work that run at once.
    pub fn count(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use super::*;

    #[test]
    fn no_more_checks_run_at_once_than_there_are_slots() {
        let slots = Arc::new(CheckSlots::with(2));
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let checks: Vec<_> = (0..8)
            .map(|_check| {
                let slots = Arc::clone(&slots);
                let running = Arc::clone(&running);
                let most = Arc::clone(&most);
                std::thread::spawn(move || {
                    slots.run(|| {
                        let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                        most.fetch_max(now, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(20));
                        running.fetch_sub(1, Ordering::SeqCst);
                    })
                })
            })
            .collect();
        for check in checks {
            check.join().unwrap();
        }
        let most = most.load(Ordering::SeqCst);
        assert!((1..=2).contains(&most), "{most} checks ran at once");
    }

    #[test]
    fn a_check_gives_back_what_it_returns() {
        let slots = CheckSlots::with(0);
        assert_eq!(slots.count(), 1);
        assert_eq!(slots.run(|| 7), 7);
        assert_eq!(slots.run(|| "twice"), "twice");
    }
}
