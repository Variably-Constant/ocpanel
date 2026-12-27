//! The dashboard's history: connected sessions and throughput, sampled from
//! occtl every PANEL_SAMPLE_SECONDS and kept for PANEL_HISTORY_HOURS.
//! Throughput comes from each session's byte counters, compared with the
//! previous sample by session ID.
//!
//! When the helper stops, the samples, the Live events and the refused
//! sign-ins cleared from them go into SAVED_FILE, which the next start reads
//! back.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::{BufReader, ErrorKind};
use std::marker::PhantomData;
use std::path::Path;

use serde::de::{DeserializeOwned, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::events::{EventLog, Logged};
use crate::files;
use crate::occtl::Session;

/// The file in the data directory that keeps the history from the
/// helper's stop to its next start.
pub const SAVED_FILE: &str = "history.json";

/// One point of the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    /// Unix seconds.
    pub time: u64,
    pub sessions: u64,
    /// Bytes per second the server sent to clients since the previous
    /// sample; none for the first sample, which only sets the baseline.
    pub to_clients: Option<u64>,
    /// Bytes per second the server received from clients.
    pub from_clients: Option<u64>,
}

/// The samples of the last `capacity` intervals.
pub struct History {
    /// Seconds between samples.
    interval: u64,
    /// Seconds of samples kept.
    keep: u64,
    capacity: usize,
    samples: VecDeque<Sample>,
    /// Each session's counters (sent, received) at the previous sample.
    previous: HashMap<u64, (u64, u64)>,
    previous_time: Option<u64>,
    /// How many samples have been added, kept or not.
    taken: u64,
}

impl History {
    /// A history of `hours` of samples taken every `interval` seconds.
    pub fn new(hours: u64, interval: u64) -> Result<History, String> {
        let capacity = usize::try_from(hours * 3600 / interval.max(1))
            .map_err(|error| format!("{hours} hours of samples do not fit in memory: {error}"))?;
        Ok(History {
            interval,
            keep: hours.saturating_mul(3600),
            capacity,
            samples: VecDeque::new(),
            previous: HashMap::new(),
            previous_time: None,
            taken: 0,
        })
    }

    /// Seconds between samples.
    pub fn interval(&self) -> u64 {
        self.interval
    }

    /// How many samples the history keeps at most.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn samples(&self) -> Vec<Sample> {
        self.samples.iter().cloned().collect()
    }

    /// How many samples have been added, kept or not: the place of the
    /// newest in the order they were added.
    pub fn taken(&self) -> u64 {
        self.taken
    }

    /// The newest `count` samples kept, oldest first.
    pub fn newest(&self, count: usize) -> impl Iterator<Item = &Sample> {
        self.samples
            .iter()
            .skip(self.samples.len().saturating_sub(count))
    }

    /// Fills the history with `samples` as if they had been taken, for the
    /// development server's charts.
    #[cfg(debug_assertions)]
    pub fn backfill(&mut self, samples: Vec<Sample>) {
        self.taken += samples.len() as u64;
        self.samples.extend(samples);
        while self.samples.len() > self.capacity {
            self.samples.pop_front();
        }
    }

    /// Adds the sample for `sessions` at `now`. A session seen before counts
    /// the growth of its counters; one that connected since the previous
    /// sample counts its whole counters; one already connected when sampling
    /// began counts nothing until the next sample.
    pub fn record(&mut self, now: u64, sessions: &[Session]) -> Result<(), String> {
        let mut sent_total = 0u64;
        let mut received_total = 0u64;
        let mut current = HashMap::new();
        for session in sessions {
            let (Some(sent), Some(received)) = (session.sent, session.received) else {
                continue;
            };
            current.insert(session.id, (sent, received));
            let (sent_before, received_before) = match self.previous.get(&session.id) {
                Some(before) => *before,
                None if self
                    .previous_time
                    .is_some_and(|time| session.connected_at >= time) =>
                {
                    (0, 0)
                }
                None => (sent, received),
            };
            sent_total = sent_total.saturating_add(sent.saturating_sub(sent_before));
            received_total =
                received_total.saturating_add(received.saturating_sub(received_before));
        }
        let elapsed = self
            .previous_time
            .map(|time| now.saturating_sub(time))
            .filter(|elapsed| *elapsed > 0);
        self.samples.push_back(Sample {
            time: now,
            sessions: u64::try_from(sessions.len())
                .map_err(|error| format!("the session count does not fit: {error}"))?,
            to_clients: elapsed.map(|seconds| sent_total / seconds),
            from_clients: elapsed.map(|seconds| received_total / seconds),
        });
        self.taken += 1;
        while self.samples.len() > self.capacity {
            self.samples.pop_front();
        }
        self.previous = current;
        self.previous_time = Some(now);
        Ok(())
    }

    /// Takes in `samples` a stop saved, on a history nothing has been
    /// recorded in: those of the hours it keeps at `now`, and none later than
    /// `now`, in time order. The next sample sets a new baseline, since no
    /// session's counters are kept.
    pub fn restore(&mut self, mut samples: Vec<Sample>, now: u64) {
        let oldest = now.saturating_sub(self.keep);
        samples.retain(|sample| (oldest..=now).contains(&sample.time));
        samples.sort_by_key(|sample| sample.time);
        self.taken += samples.len() as u64;
        self.samples.extend(samples);
        while self.samples.len() > self.capacity {
            self.samples.pop_front();
        }
    }
}

/// The history as `save` writes it.
#[derive(Serialize)]
struct Saving<'a> {
    samples: Vec<&'a Sample>,
    events: Vec<&'a Logged>,
    /// The numbers of the refused sign-ins cleared from the VPN users page.
    cleared: &'a BTreeSet<u64>,
}

/// The history as `read_saved` reads it.
#[derive(Deserialize)]
struct Saved {
    #[serde(default)]
    samples: Entries<Sample>,
    #[serde(default)]
    events: Entries<Logged>,
    #[serde(default)]
    cleared: Entries<u64>,
}

/// The entries of a saved list. Each is read apart from the others, so one
/// that no longer parses is left out alone.
struct Entries<T> {
    read: Vec<T>,
    /// Why each entry left out could not be read.
    unreadable: Vec<String>,
}

impl<T> Default for Entries<T> {
    fn default() -> Entries<T> {
        Entries {
            read: Vec::new(),
            unreadable: Vec::new(),
        }
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for Entries<T> {
    fn deserialize<D: Deserializer<'de>>(list: D) -> Result<Entries<T>, D::Error> {
        list.deserialize_seq(EntriesReader(PhantomData))
    }
}

struct EntriesReader<T>(PhantomData<T>);

impl<'de, T: DeserializeOwned> Visitor<'de> for EntriesReader<T> {
    type Value = Entries<T>;

    fn expecting(&self, text: &mut fmt::Formatter<'_>) -> fmt::Result {
        text.write_str("a list")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Entries<T>, A::Error> {
        let mut entries = Entries::default();
        while let Some(value) = list.next_element::<serde_json::Value>()? {
            match serde_json::from_value(value) {
                Ok(entry) => entries.read.push(entry),
                Err(error) => entries.unreadable.push(error.to_string()),
            }
        }
        Ok(entries)
    }
}

/// What a stop saved, as the next start reads it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub samples: Vec<Sample>,
    pub events: Vec<Logged>,
    pub cleared: BTreeSet<u64>,
    /// Why each entry left out could not be read.
    pub unreadable: Vec<String>,
}

/// Writes the samples of `history`, the events of `log` and the numbers of
/// the refusals `cleared` from them to `path`, readable by root only.
pub fn save(
    path: &Path,
    history: &History,
    log: &EventLog,
    cleared: &BTreeSet<u64>,
) -> Result<(), String> {
    let saving = Saving {
        samples: history.samples.iter().collect(),
        events: log.kept().collect(),
        cleared,
    };
    files::stream_private_json(path, &saving)
}

/// Reads what `save` left at `path`, or nothing when there is no file. An
/// entry that no longer parses is left out, with the reason.
pub fn read_saved(path: &Path) -> Result<Restored, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Restored::default()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let saved: Saved = serde_json::from_reader(BufReader::new(file))
        .map_err(|error| format!("{}: {error}", path.display()))?;
    let mut unreadable = Vec::new();
    for (what, reasons) in [
        ("a sample", saved.samples.unreadable),
        ("an event", saved.events.unreadable),
        ("a cleared refusal", saved.cleared.unreadable),
    ] {
        unreadable.extend(
            reasons
                .into_iter()
                .map(|reason| format!("{what}: {reason}")),
        );
    }
    Ok(Restored {
        samples: saved.samples.read,
        events: saved.events.read,
        cleared: saved.cleared.read.into_iter().collect(),
        unreadable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::occtl::Fake;

    fn sessions(sent: &[(u64, u64, u64)]) -> Vec<Session> {
        let template = Fake::sample(0).sessions.remove(0);
        sent.iter()
            .map(|&(id, sent, connected_at)| Session {
                id,
                sent: Some(sent),
                received: Some(sent / 10),
                connected_at,
                ..template.clone()
            })
            .collect()
    }

    #[test]
    fn the_first_sample_sets_the_baseline() {
        let mut history = History::new(24, 10).unwrap();
        history
            .record(1000, &sessions(&[(1, 5_000_000, 0)]))
            .unwrap();
        let first = &history.samples()[0];
        assert_eq!(
            (first.sessions, first.to_clients, first.from_clients),
            (1, None, None)
        );
    }

    #[test]
    fn throughput_is_counter_growth_per_second() {
        let mut history = History::new(24, 10).unwrap();
        history
            .record(1000, &sessions(&[(1, 5_000_000, 0)]))
            .unwrap();
        history
            .record(1010, &sessions(&[(1, 5_100_000, 0), (2, 20_000, 1005)]))
            .unwrap();
        let second = &history.samples()[1];
        assert_eq!(second.sessions, 2);
        assert_eq!(second.to_clients, Some((100_000 + 20_000) / 10));
        assert_eq!(second.from_clients, Some((10_000 + 2_000) / 10));
    }

    #[test]
    fn a_session_seen_late_counts_from_the_next_sample() {
        let mut history = History::new(24, 10).unwrap();
        history.record(1000, &sessions(&[])).unwrap();
        history
            .record(1010, &sessions(&[(7, 9_000_000, 500)]))
            .unwrap();
        assert_eq!(history.samples()[1].to_clients, Some(0));
    }

    fn refusal(number: u64, time: u64) -> Logged {
        Logged {
            number,
            event: crate::events::Event {
                time,
                what: crate::events::What::SignInFailed {
                    user: format!("user{number}"),
                    from: Some("203.0.113.9".to_owned()),
                },
            },
            reason: Some("wrong password".to_owned()),
        }
    }

    fn sample(time: u64) -> Sample {
        Sample {
            time,
            sessions: 2,
            to_clients: Some(1000),
            from_clients: Some(100),
        }
    }

    #[test]
    fn a_stop_saves_what_the_next_start_reads_back() {
        let dir = crate::testdir::TestDir::new();
        let path = dir.path().join(SAVED_FILE);
        let mut history = History::new(24, 10).unwrap();
        history.record(1000, &sessions(&[(1, 5_000, 0)])).unwrap();
        history.record(1010, &sessions(&[(1, 6_000, 0)])).unwrap();
        let mut log = EventLog::new(24);
        log.add(refusal(0, 1005).event, Some("wrong password".to_owned()));
        log.add(refusal(0, 1008).event, None);
        let cleared = BTreeSet::from([2]);
        save(&path, &history, &log, &cleared).unwrap();
        let restored = read_saved(&path).unwrap();
        assert_eq!(restored.samples, history.samples());
        assert!(restored.events.iter().eq(log.kept()));
        assert_eq!((restored.cleared, restored.unreadable.len()), (cleared, 0));
    }

    #[test]
    fn a_missing_file_restores_nothing_and_an_unreadable_one_is_an_error() {
        let dir = crate::testdir::TestDir::new();
        let path = dir.path().join(SAVED_FILE);
        assert_eq!(read_saved(&path).unwrap(), Restored::default());
        std::fs::write(&path, "{\"samples\": [").unwrap();
        assert!(read_saved(&path).is_err());
    }

    #[test]
    fn entries_that_no_longer_parse_are_left_out_alone() {
        let dir = crate::testdir::TestDir::new();
        let path = dir.path().join(SAVED_FILE);
        let text = serde_json::json!({
            "samples": [sample(100), {"time": 110, "sessions": 1, "speed": 3}],
            "events": [refusal(4, 105), {"number": 5, "event": {"time": 1, "what": {"kind": "gone"}}}],
            "cleared": [4, "five"],
            "added_later": true
        });
        std::fs::write(&path, text.to_string()).unwrap();
        let restored = read_saved(&path).unwrap();
        assert_eq!(restored.samples, [sample(100)]);
        assert_eq!(restored.events, [refusal(4, 105)]);
        assert_eq!(restored.cleared, BTreeSet::from([4]));
        assert_eq!(restored.unreadable.len(), 3, "{:?}", restored.unreadable);
    }

    #[test]
    fn a_restore_keeps_the_window_and_the_next_sample_sets_a_baseline() {
        let mut history = History::new(1, 600).unwrap();
        let now = 10_000;
        let saved = vec![
            sample(now - 3700),
            sample(now - 1800),
            sample(now - 600),
            sample(now + 50),
        ];
        history.restore(saved, now);
        let times: Vec<u64> = history.samples().iter().map(|sample| sample.time).collect();
        assert_eq!(times, [now - 1800, now - 600]);
        history
            .record(now + 600, &sessions(&[(1, 5_000, 0)]))
            .unwrap();
        let last = history.samples().pop().unwrap();
        assert_eq!((last.to_clients, last.from_clients), (None, None));
    }

    #[test]
    fn restored_events_keep_their_numbers_and_new_ones_follow() {
        let mut log = EventLog::new(1);
        let now = 10_000;
        log.restore(
            vec![
                refusal(9, now - 60),
                refusal(3, now - 4000),
                refusal(7, now - 120),
            ],
            now,
        );
        let numbers: Vec<u64> = log.kept().map(|logged| logged.number).collect();
        assert_eq!(numbers, [7, 9]);
        log.add(refusal(0, now).event, None);
        let after: Vec<u64> = log.after(9).map(|logged| logged.number).collect();
        assert_eq!(after, [10]);
    }

    #[test]
    fn only_the_last_hours_are_kept() {
        let mut history = History::new(1, 1800).unwrap();
        for step in 0..5 {
            history.record(1000 + step * 1800, &sessions(&[])).unwrap();
        }
        let times: Vec<u64> = history.samples().iter().map(|sample| sample.time).collect();
        assert_eq!(times, [1000 + 3 * 1800, 1000 + 4 * 1800]);
    }
}
