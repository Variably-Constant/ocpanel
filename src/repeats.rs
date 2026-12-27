//! Keeps a flood of Suricata's alerts or of firewall matches from becoming as
//! many live events. Each VPN user can add [`ROWS_AT_ONCE`] rows at once, and
//! then another every [`ROW_EVERY`] seconds. What comes beyond that is
//! counted, each signature and each rule on its own, and one row gives the
//! number as soon as the user can add a row again. What names no user has one
//! allowance together.

use std::collections::{HashMap, VecDeque};

use crate::events::{Event, What};

/// How many rows a user can add at once.
pub const ROWS_AT_ONCE: u64 = 100;

/// After how many seconds a user who has added them all can add another.
pub const ROW_EVERY: u64 = 10;

/// The allowance of each user who used some of it lately.
#[derive(Debug, Default)]
pub struct Repeats {
    users: HashMap<Option<String>, Allowance>,
}

/// How many rows or lines can be added: [`ROWS_AT_ONCE`] at once, and then
/// another every [`ROW_EVERY`] seconds.
#[derive(Debug)]
pub struct Pace {
    left: u64,
    /// The time up to which `left` is counted, in Unix seconds.
    counted_to: u64,
}

impl Pace {
    pub fn new(now: u64) -> Pace {
        Pace {
            left: ROWS_AT_ONCE,
            counted_to: now,
        }
    }

    /// Adds what came back by `now`. A clock that was set back starts the
    /// count again.
    pub fn count_to(&mut self, now: u64) {
        let back = now.saturating_sub(self.counted_to) / ROW_EVERY;
        self.left = self.left.saturating_add(back).min(ROWS_AT_ONCE);
        if now < self.counted_to || self.is_whole() {
            self.counted_to = now;
        } else {
            self.counted_to += back * ROW_EVERY;
        }
    }

    /// Uses one of those that are left; whether there was one.
    pub fn take(&mut self) -> bool {
        let is_left = self.left > 0;
        self.left = self.left.saturating_sub(1);
        is_left
    }

    /// Whether none of them is used up.
    fn is_whole(&self) -> bool {
        self.left == ROWS_AT_ONCE
    }
}

/// The rows one user can add, and what waits for one.
#[derive(Debug)]
struct Allowance {
    pace: Pace,
    /// The last event of each kind that waits for a row, with how many came.
    waiting: HashMap<Same, Event>,
    /// Those kinds, the one that waits longest first.
    order: VecDeque<Same>,
}

/// What two alerts or two firewall matches have in common when they count as
/// one another's repeats.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Same {
    Alert { sid: u64, blocked: bool },
    Match { rule: u64, allowed: bool },
}

impl Same {
    /// None for an event of another kind, which always gets its row.
    fn of(what: &What) -> Option<Same> {
        match what {
            What::IntrusionAlert { sid, blocked, .. } => Some(Same::Alert {
                sid: *sid,
                blocked: *blocked,
            }),
            What::FirewallMatch { rule, allowed, .. } => Some(Same::Match {
                rule: *rule,
                allowed: *allowed,
            }),
            What::Connected { .. }
            | What::Disconnected { .. }
            | What::SignInFailed { .. }
            | What::Banned { .. }
            | What::LocationRefused { .. }
            | What::LocationFlagged { .. }
            | What::LocationUnchecked { .. }
            | What::DeviceRefused { .. }
            | What::Protection { .. } => None,
        }
    }
}

impl Repeats {
    /// The rows that `events`, which came by `now`, add to the live events:
    /// what was counted before and gets a row now, then every event a user
    /// has a row for. An alert after which ocpanel did something to a user
    /// always has its own.
    pub fn rows(&mut self, events: Vec<Event>, now: u64) -> Vec<Event> {
        let mut rows = Vec::new();
        for allowance in self.users.values_mut() {
            allowance.pace.count_to(now);
            rows.extend(allowance.due());
        }
        rows.sort_by_key(|row: &Event| row.time);
        for event in events {
            let acted = matches!(event.what, What::IntrusionAlert { acted: Some(_), .. });
            let Some(same) = Same::of(&event.what).filter(|_same| !acted) else {
                rows.push(event);
                continue;
            };
            let user = event.what.users().first().map(|user| (*user).to_owned());
            let allowance = self
                .users
                .entry(user)
                .or_insert_with(|| Allowance::new(now));
            rows.extend(allowance.take(same, event));
        }
        self.users.retain(|_user, allowance| !allowance.is_whole());
        rows
    }

    /// The rows of everything that waits for one, for a stop.
    pub fn rest(&mut self) -> Vec<Event> {
        let mut rest: Vec<Event> = std::mem::take(&mut self.users)
            .into_values()
            .flat_map(|allowance| allowance.waiting.into_values())
            .collect();
        rest.sort_by_key(|event| event.time);
        rest
    }
}

impl Allowance {
    fn new(now: u64) -> Allowance {
        Allowance {
            pace: Pace::new(now),
            waiting: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// `event`, when it gets a row now. Else it is counted with its repeats.
    fn take(&mut self, same: Same, mut event: Event) -> Option<Event> {
        if let Some(last) = self.waiting.get_mut(&same) {
            event.what.repeated(last.what.times());
            *last = event;
            return None;
        }
        if self.pace.take() {
            return Some(event);
        }
        self.order.push_back(same.clone());
        self.waiting.insert(same, event);
        None
    }

    /// As many of the waiting events as the user has rows for.
    fn due(&mut self) -> Vec<Event> {
        let mut due = Vec::new();
        while !self.order.is_empty() && self.pace.take() {
            let first = self.order.pop_front();
            due.extend(first.and_then(|same| self.waiting.remove(&same)));
        }
        due
    }

    /// Whether the user can add every row again and nothing waits.
    fn is_whole(&self) -> bool {
        self.pace.is_whole() && self.waiting.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Acted;

    const NOW: u64 = 1_700_000_000;

    fn alert(user: Option<&str>, sid: u64, port: u16) -> Event {
        Event {
            time: NOW,
            what: What::IntrusionAlert {
                sid,
                signature: "GPL ATTACK_RESPONSE id check returned root".to_owned(),
                category: None,
                priority: 2,
                user: user.map(str::to_owned),
                from: "192.168.255.2".to_owned(),
                from_port: Some(port),
                to: "203.0.113.5".to_owned(),
                to_port: Some(80),
                protocol: "UDP".to_owned(),
                blocked: false,
                acted: None,
                times: 1,
            },
        }
    }

    fn denied(user: &str, rule: u64) -> Event {
        Event {
            time: NOW,
            what: What::FirewallMatch {
                rule,
                allowed: false,
                user: Some(user.to_owned()),
                from: "192.168.255.2".to_owned(),
                to: "10.88.0.1".to_owned(),
                protocol: "TCP".to_owned(),
                port: Some(22),
                times: 1,
            },
        }
    }

    /// The signature or rule and the number of each row.
    fn numbers(rows: &[Event]) -> Vec<(u64, u64)> {
        rows.iter()
            .map(|row| match &row.what {
                What::IntrusionAlert { sid, times, .. } => (*sid, *times),
                What::FirewallMatch { rule, times, .. } => (*rule, *times),
                other => panic!("not an alert or a match: {other:?}"),
            })
            .collect()
    }

    fn flood(user: Option<&str>, sid: u64, count: u16) -> Vec<Event> {
        (1..=count).map(|port| alert(user, sid, port)).collect()
    }

    #[test]
    fn what_goes_beyond_the_allowance_is_counted_in_one_row() {
        let mut repeats = Repeats::default();
        let events = flood(Some("alex"), 7, 1_000);
        let rows = repeats.rows(events.clone(), NOW);
        assert_eq!(rows, events[..100]);
        assert!(repeats.rows(Vec::new(), NOW + 9).is_empty());
        let rows = repeats.rows(flood(Some("alex"), 7, 50), NOW + 10);
        assert_eq!(numbers(&rows), [(7, 900)]);
        assert!(matches!(
            rows[0].what,
            What::IntrusionAlert {
                from_port: Some(1_000),
                ..
            }
        ));
        assert_eq!(numbers(&repeats.rows(Vec::new(), NOW + 20)), [(7, 50)]);
        let rows = repeats.rows(flood(Some("alex"), 7, 5), NOW + 49);
        assert_eq!(numbers(&rows), [(7, 1), (7, 1)]);
        assert_eq!(numbers(&repeats.rows(Vec::new(), NOW + 50)), [(7, 3)]);
    }

    #[test]
    fn a_flood_of_one_user_leaves_the_others_their_rows() {
        let mut repeats = Repeats::default();
        let mut events = flood(Some("alex"), 7, 500);
        events.push(alert(Some("sam"), 7, 1));
        events.push(alert(None, 7, 1));
        let rows = repeats.rows(events, NOW);
        assert_eq!(rows.len(), 102);
        assert_eq!(rows[100..], [alert(Some("sam"), 7, 1), alert(None, 7, 1)]);
    }

    #[test]
    fn each_signature_and_rule_gets_its_turn() {
        let mut repeats = Repeats::default();
        repeats.rows(flood(Some("alex"), 1, 100), NOW);
        let round = |repeats: &mut Repeats, at| {
            let mut events = flood(Some("alex"), 7, 300);
            events.extend([alert(Some("alex"), 8, 1), denied("alex", 3)]);
            numbers(&repeats.rows(events, at))
        };
        assert_eq!(round(&mut repeats, NOW + 1), []);
        assert_eq!(round(&mut repeats, NOW + 10), [(7, 300)]);
        assert_eq!(round(&mut repeats, NOW + 20), [(8, 2)]);
        assert_eq!(round(&mut repeats, NOW + 30), [(3, 3)]);
        assert_eq!(round(&mut repeats, NOW + 40), [(7, 900)]);
    }

    #[test]
    fn blocked_and_passed_packets_are_counted_apart_and_an_action_has_its_row() {
        let mut repeats = Repeats::default();
        repeats.rows(flood(Some("alex"), 1, 100), NOW);
        let with = |blocked_is, acted_is| {
            let mut event = alert(Some("alex"), 7, 1);
            if let What::IntrusionAlert { blocked, acted, .. } = &mut event.what {
                *blocked = blocked_is;
                *acted = acted_is;
            }
            event
        };
        let locked = with(true, Some(Acted::Locked));
        let events = vec![
            with(false, None),
            with(true, None),
            locked.clone(),
            with(true, None),
        ];
        assert_eq!(repeats.rows(events, NOW), [locked]);
        let rows = repeats.rows(Vec::new(), NOW + 20);
        assert_eq!(numbers(&rows), [(7, 1), (7, 2)]);
    }

    #[test]
    fn no_alert_is_missing_from_the_numbers() {
        let mut repeats = Repeats::default();
        let mut came = 0;
        let mut counted = 0;
        let mut rows = 0;
        for second in 0..600 {
            let count = u16::try_from((second * 37) % 211).unwrap();
            let events: Vec<Event> = (0..count)
                .map(|port| alert(Some("alex"), u64::from(port % 13), port))
                .collect();
            came += u64::from(count);
            for (_sid, times) in numbers(&repeats.rows(events, NOW + second)) {
                counted += times;
                rows += 1;
            }
        }
        counted += numbers(&repeats.rest())
            .iter()
            .map(|(_sid, times)| times)
            .sum::<u64>();
        assert_eq!(counted, came);
        assert_eq!(rows, ROWS_AT_ONCE + 599 / ROW_EVERY);
        assert!(repeats.rest().is_empty());
    }

    #[test]
    fn a_clock_that_is_set_back_does_not_end_the_rows() {
        let mut repeats = Repeats::default();
        repeats.rows(flood(Some("alex"), 7, 101), NOW);
        assert!(repeats.rows(Vec::new(), NOW - 86_400).is_empty());
        assert_eq!(numbers(&repeats.rows(Vec::new(), NOW - 86_390)), [(7, 1)]);
    }

    #[test]
    fn a_user_whose_rows_are_back_is_forgotten() {
        let mut repeats = Repeats::default();
        repeats.rows(vec![alert(Some("alex"), 7, 1)], NOW);
        assert_eq!(repeats.users.len(), 1);
        repeats.rows(Vec::new(), NOW + ROW_EVERY);
        assert!(repeats.users.is_empty());
    }
}
