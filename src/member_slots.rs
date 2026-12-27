//! The connections a failover port serves at once. Only the cluster's members
//! have business there, so addresses that no member has connected from get at
//! most half of the port's slots, and each of them at most a few. Someone who
//! connects again and again, from one address or from many, then leaves the
//! members room for their exchanges.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The most connections served at once from one address that no member has
/// connected from.
const STRANGERS_EACH: usize = 4;

/// For how many beats an address counts as a member's after a member
/// connected from it.
const REMEMBERED_BEATS: u64 = 20;

/// A connection the port serves now.
struct Served {
    from: IpAddr,
    /// Whether it is a member's, shared with the connection's [`Slot`] for as
    /// long as that lasts.
    member: Arc<AtomicBool>,
}

/// A failover port's slots, kept by the thread that accepts its connections.
pub struct Slots {
    most: usize,
    remembered: Duration,
    served: Vec<Served>,
    /// When a member was last seen to connect from each address.
    members: HashMap<IpAddr, Instant>,
}

/// One connection's place among its port's [`Slots`], free again once it
/// drops.
pub struct Slot(Arc<AtomicBool>);

impl Slot {
    /// Notes that the connection is a member's.
    pub fn is_a_members(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Slots {
    /// The slots of a port that serves at most `most` connections at once and
    /// whose members connect every beat of `beat` seconds.
    pub fn new(most: usize, beat: u64) -> Slots {
        Slots {
            most,
            remembered: Duration::from_secs(beat * REMEMBERED_BEATS),
            served: Vec::new(),
            members: HashMap::new(),
        }
    }

    /// A slot for a connection that came from `from` at `now`, while there is
    /// one for that address.
    pub fn take(&mut self, from: IpAddr, now: Instant) -> Option<Slot> {
        self.look(now);
        let from = subscriber(from);
        let room = match self.members.contains_key(&from) {
            true => true,
            false => {
                let strangers = || {
                    self.served
                        .iter()
                        .filter(|served| !self.members.contains_key(&served.from))
                };
                let same = strangers().filter(|served| served.from == from).count();
                strangers().count() < self.most / 2 && same < STRANGERS_EACH
            }
        };
        if !room || self.served.len() >= self.most {
            return None;
        }
        let member = Arc::new(AtomicBool::new(false));
        self.served.push(Served {
            from,
            member: Arc::clone(&member),
        });
        Some(Slot(member))
    }

    /// Frees the slots of connections that ended, and brings the addresses
    /// that count as members' up to date.
    fn look(&mut self, now: Instant) {
        let Slots {
            remembered,
            served,
            members,
            most: _,
        } = self;
        served.retain_mut(|served| {
            let ended = Arc::get_mut(&mut served.member).is_some();
            if served.member.load(Ordering::Relaxed) {
                members.insert(served.from, now);
            }
            !ended
        });
        members.retain(|_from, seen| now.saturating_duration_since(*seen) < *remembered);
    }
}

/// What counts as one address: an IPv4 address, or the network of 64 bits an
/// IPv6 address is in, all of which one subscriber has.
fn subscriber(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(four) => IpAddr::V4(four),
        IpAddr::V6(six) => IpAddr::V6(Ipv6Addr::from_bits(six.to_bits() & !u128::from(u64::MAX))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BEAT: u64 = 3;

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The slots a port gives to `count` connections from `from` that all
    /// stay open.
    fn flood(slots: &mut Slots, from: &str, count: usize, now: Instant) -> Vec<Slot> {
        (0..count)
            .filter_map(|_one| slots.take(address(from), now))
            .collect()
    }

    #[test]
    fn one_stranger_gets_a_few_slots_and_leaves_the_rest() {
        let now = Instant::now();
        let mut slots = Slots::new(32, BEAT);
        let mut held = flood(&mut slots, "192.0.2.1", 100, now);
        assert_eq!(held.len(), 4);
        assert!(slots.take(address("192.0.2.2"), now).is_some());
        held.pop();
        assert_eq!(flood(&mut slots, "192.0.2.1", 100, now).len(), 1);
    }

    #[test]
    fn strangers_from_many_addresses_leave_a_member_room() {
        let now = Instant::now();
        let mut slots = Slots::new(32, BEAT);
        slots
            .take(address("192.0.2.200"), now)
            .unwrap()
            .is_a_members();
        let held: Vec<Slot> = (1..=100)
            .flat_map(|last| flood(&mut slots, &format!("198.51.100.{last}"), 4, now))
            .collect();
        assert_eq!(held.len(), 16);
        assert_eq!(flood(&mut slots, "192.0.2.200", 100, now).len(), 16);
    }

    #[test]
    fn an_address_counts_as_a_members_while_members_go_on_connecting() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let mut slots = Slots::new(32, BEAT);
        slots
            .take(address("192.0.2.200"), start)
            .unwrap()
            .is_a_members();
        assert_eq!(flood(&mut slots, "192.0.2.200", 8, start).len(), 8);
        let still = slots.take(address("192.0.2.200"), after(59)).unwrap();
        still.is_a_members();
        assert_eq!(flood(&mut slots, "192.0.2.200", 8, after(60)).len(), 8);
        drop(still);
        assert_eq!(flood(&mut slots, "192.0.2.200", 8, after(61)).len(), 8);
        assert_eq!(flood(&mut slots, "192.0.2.200", 8, after(200)).len(), 4);
    }

    #[test]
    fn a_stranger_with_a_network_of_ipv6_addresses_is_one_address() {
        let now = Instant::now();
        let mut slots = Slots::new(32, BEAT);
        let held: Vec<Slot> = (1..=20)
            .filter_map(|last| slots.take(address(&format!("2001:db8:5:7::{last}")), now))
            .collect();
        assert_eq!(held.len(), 4);
        assert!(slots.take(address("2001:db8:5:8::1"), now).is_some());
    }

    #[test]
    fn the_smallest_port_has_a_slot_for_a_member_and_for_a_new_one() {
        let now = Instant::now();
        let mut slots = Slots::new(4, BEAT);
        slots
            .take(address("192.0.2.200"), now)
            .unwrap()
            .is_a_members();
        let held = flood(&mut slots, "198.51.100.1", 9, now);
        assert_eq!(held.len(), 2);
        assert_eq!(flood(&mut slots, "192.0.2.200", 9, now).len(), 2);
    }

    #[test]
    fn a_connection_whose_thread_panics_frees_its_slot() {
        let now = Instant::now();
        let mut slots = Slots::new(32, BEAT);
        for _again in 0..10 {
            let slot = slots.take(address("192.0.2.1"), now).unwrap();
            let ended = std::thread::spawn(move || {
                slot.is_a_members();
                panic!("a connection's thread");
            });
            assert!(ended.join().is_err());
        }
        assert!(slots.served.len() <= 1);
    }
}
