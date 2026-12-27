//! Log streaming as the helper runs it: the SIEM destinations owners keep
//! on the Log streaming page, the events queued for each as they happen,
//! the sends the streaming thread makes outside the service's lock, and the
//! problems the dashboard lists. The primary queues the audit log's lines,
//! its own live events and the live events its replicas forward; a server
//! sends whatever is in its queues.

use std::sync::mpsc::Sender;

use serde_json::json;

use super::slow::{Slow, Step, Work};
use super::*;
use crate::alerts::Secret;
use crate::protocol::{LogDestinationView, LogStreamingView};
use crate::siem::{self, Item, Peeked};
use crate::siemdests::{Destination, Destinations, Form, Via};
use crate::siemsend::{self, Sent, Trust};

/// The refusal an admin who is not an owner gets on the Log streaming page.
const STREAMING_OWNERS: &str = "only owners can manage the log streaming destinations";

/// Who the audit log names when a destination stops itself.
const STREAMER: &str = "log streaming";

/// How many of the audit log's lines go into a new destination's queue at
/// a time when it starts with what the panel has recorded.
const HISTORY_CHUNK: usize = 1000;

/// How sending to one destination stands since the helper started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sending {
    /// Failed sends in a row.
    pub failures: u32,
    /// The Unix time before which no send starts.
    pub next: u64,
    /// When the last send failed and why, until a send delivers.
    pub failed: Option<(u64, String)>,
    /// When a send last delivered.
    pub delivered: Option<u64>,
    /// Counts the destination's changes, so that a send which started
    /// before one cannot stop the destination as it is now.
    revision: u64,
}

/// What log streaming keeps.
pub struct Streaming {
    pub destinations: Destinations,
    pub sending: BTreeMap<u32, Sending>,
    /// The name events say they come from.
    pub host: String,
    /// Wakes the streaming thread; none where no thread runs.
    pub wake: Option<Sender<()>>,
    /// Why live events could not be queued, when the last try failed.
    pub failure: Option<String>,
}

impl Streaming {
    /// The destinations in `destinations`, none sent to yet, with events
    /// from `host`, and `wake` to wake the streaming thread.
    pub fn new(destinations: Destinations, host: String, wake: Option<Sender<()>>) -> Streaming {
        Streaming {
            destinations,
            sending: BTreeMap::new(),
            host,
            wake,
            failure: None,
        }
    }

    /// Whether any destination takes events of `kind`.
    fn takes(&self, kind: siem::Kind) -> bool {
        self.destinations
            .list()
            .iter()
            .any(|destination| destination.kinds.contains(&kind))
    }

    /// The queues of the destinations that take the audit log's lines.
    fn audit_queues(&self) -> Vec<siem::Queue> {
        self.destinations
            .list()
            .iter()
            .filter(|destination| destination.kinds.contains(&siem::Kind::Audit))
            .map(|destination| self.destinations.queue(destination.id))
            .collect()
    }
}

/// One send the streaming thread makes outside the service's lock, or the
/// test event an owner sends.
pub struct Job {
    id: u32,
    revision: u64,
    via: Via,
    token: Option<Secret>,
    trust: Result<Trust, String>,
    peeked: Peeked,
    host: String,
}

/// What one send came to.
pub struct JobDone {
    id: u32,
    revision: u64,
    sent: Sent,
    /// The byte count of the queue to mark taken, once the send delivered.
    reached: Option<u64>,
}

impl Job {
    /// A send of `peeked` to `destination` as it is at `revision`.
    fn new(destination: &Destination, revision: u64, peeked: Peeked, host: &str) -> Job {
        Job {
            id: destination.id,
            revision,
            via: destination.target.via(),
            token: destination.token.clone(),
            trust: destination.trust(),
            peeked,
            host: host.to_owned(),
        }
    }

    /// Sends what the job peeked: all of it, or to Datadog as much as one
    /// of its requests takes.
    pub fn run(self) -> JobDone {
        let items = &self.peeked.items;
        let count = match &self.via {
            Via::Http(siemsend::Http::Datadog { tags, .. }) => {
                siem::datadog_batch(items, &self.host, tags.as_deref())
            }
            Via::Syslog { .. } | Via::Http(_) => items.len(),
        };
        let sending = &items[..count];
        let sent = match (&self.via, &self.trust) {
            (_via, Err(error)) => Sent::Failed(error.clone()),
            (Via::Syslog { address, format }, Ok(trust)) => match trust.syslog() {
                Ok(config) => siemsend::send_syslog(&config, address, *format, &self.host, sending),
                Err(error) => Sent::Failed(error),
            },
            (Via::Http(http), Ok(trust)) => match trust.http() {
                Ok(tls) => siemsend::send(
                    &siemsend::agent(tls),
                    http,
                    self.token.as_ref().map(Secret::expose),
                    &self.host,
                    sending,
                ),
                Err(error) => Sent::Failed(error),
            },
        };
        let reached = match &sent {
            Sent::Delivered => self.peeked.after(count),
            Sent::Refused(_why) | Sent::Failed(_why) => None,
        };
        JobDone {
            id: self.id,
            revision: self.revision,
            sent,
            reached,
        }
    }
}

impl Service {
    /// Wakes the streaming thread, if one runs.
    pub(super) fn wake_streaming(&self) {
        let Some(wake) = &self.streaming.wake else {
            return;
        };
        if let Err(error) = wake.send(()) {
            crate::console::log_warn!("helper", "log streaming: {error}");
        }
    }

    /// Points the audit log at the queues of the destinations that take its
    /// lines, as the destinations are now.
    pub(crate) fn feed_audit(&mut self) {
        let queues = self.streaming.audit_queues();
        let wake = self.streaming.wake.clone();
        self.audit.feed(queues, wake);
    }

    /// Reads the destinations again, as after failover replaced the file
    /// with the primary's.
    pub(super) fn reload_streaming(&mut self) -> Result<(), String> {
        self.streaming.destinations.reload()?;
        let known: BTreeSet<u32> = self
            .streaming
            .destinations
            .list()
            .iter()
            .map(|destination| destination.id)
            .collect();
        self.streaming
            .sending
            .retain(|id, _sending| known.contains(id));
        self.feed_audit();
        self.wake_streaming();
        Ok(())
    }

    /// Streams the live event `event` this server recorded: on a primary
    /// it is queued for the destinations that take its kind, and a replica
    /// forwards it to its primary.
    pub(super) fn stream_event(&mut self, event: &Event) -> Result<(), String> {
        if !self.streaming.takes(siem::Kind::of(&event.what)) {
            return Ok(());
        }
        if self.is_replica() {
            return self.forward(Forwarded::Live {
                event: event.clone(),
            });
        }
        self.queue_event(event, None);
        Ok(())
    }

    /// Queues `event`, from the replica `server` when one forwarded it, for
    /// the destinations that take its kind.
    pub(super) fn queue_event(&mut self, event: &Event, server: Option<&str>) {
        let mut item = match Item::event(event) {
            Ok(item) => item,
            Err(error) => {
                self.streaming.failure = Some(error);
                return;
            }
        };
        if let Some(server) = server {
            item.fields.insert("server".to_owned(), json!(server));
        }
        self.queue_items(&[item]);
    }

    /// Queues each of `items` for the destinations that take its kind, and
    /// wakes the streaming thread when any was queued.
    fn queue_items(&mut self, items: &[Item]) {
        let mut queued = false;
        let mut failure = None;
        for destination in self.streaming.destinations.list() {
            let taken: Vec<Item> = items
                .iter()
                .filter(|item| destination.kinds.contains(&item.kind))
                .cloned()
                .collect();
            if taken.is_empty() {
                continue;
            }
            match self
                .streaming
                .destinations
                .queue(destination.id)
                .push(&taken)
            {
                Ok(()) => queued = true,
                Err(error) => failure = Some(error),
            }
        }
        self.streaming.failure = failure;
        if queued {
            self.wake_streaming();
        }
    }

    /// Queues for `destination` what the panel has already recorded of the kinds
    /// it takes: the audit log's lines, then the live events still in the
    /// event log; returns how many.
    fn queue_history(&self, destination: &Destination) -> Result<usize, String> {
        let queue = self.streaming.destinations.queue(destination.id);
        let mut count = 0;
        if destination.kinds.contains(&siem::Kind::Audit) {
            let mut chunk = Vec::new();
            for record in self.audit.lines()? {
                chunk.push(Item::audit(&record?)?);
                if chunk.len() == HISTORY_CHUNK {
                    queue.push(&chunk)?;
                    count += chunk.len();
                    chunk.clear();
                }
            }
            queue.push(&chunk)?;
            count += chunk.len();
        }
        let mut events = Vec::new();
        for logged in self.events.kept() {
            let item = Item::event(&logged.event)?;
            if destination.kinds.contains(&item.kind) {
                events.push(item);
            }
        }
        queue.push(&events)?;
        Ok(count + events.len())
    }

    /// The sends the streaming thread makes now, one for each destination
    /// that has events waiting, is not stopped and whose wait after a failed
    /// send is over; and the Unix time the next such wait ends, if any.
    pub fn streaming_jobs(&mut self, now: u64) -> (Vec<Job>, Option<u64>) {
        let streaming = &mut self.streaming;
        let mut jobs = Vec::new();
        let mut next: Option<u64> = None;
        for destination in streaming.destinations.list() {
            if destination.stopped.is_some() {
                continue;
            }
            let queue = streaming.destinations.queue(destination.id);
            let sending = streaming.sending.entry(destination.id).or_default();
            match queue.waiting() {
                Ok(0) => continue,
                Ok(_bytes) => {}
                Err(error) => {
                    sending.failed = Some((now, error));
                    continue;
                }
            }
            if sending.next > now {
                next = Some(match next {
                    Some(next) => next.min(sending.next),
                    None => sending.next,
                });
                continue;
            }
            match queue.peek(destination.target.batch()) {
                Ok(peeked) if peeked.items.is_empty() => {}
                Ok(peeked) => jobs.push(Job::new(
                    destination,
                    sending.revision,
                    peeked,
                    &streaming.host,
                )),
                Err(error) => sending.failed = Some((now, error)),
            }
        }
        (jobs, next)
    }

    /// Records what the streaming thread's sends came to at `now`: what was
    /// delivered leaves its queue, a failed send waits longer before the
    /// next, and a refused one stops its destination until it changes. The
    /// errors are returned after every send is recorded.
    pub fn record_streaming(&mut self, now: u64, done: Vec<JobDone>) -> Result<(), String> {
        let mut errors = Vec::new();
        for done in done {
            let Some(destination) = self.streaming.destinations.get(done.id) else {
                continue;
            };
            let summary = destination.target.summary();
            let queue = self.streaming.destinations.queue(done.id);
            let sending = self.streaming.sending.entry(done.id).or_default();
            let current = sending.revision == done.revision;
            match done.sent {
                Sent::Delivered => {
                    if let Some(reached) = done.reached
                        && let Err(error) = queue.taken(reached)
                    {
                        errors.push(format!("{summary}: {error}"));
                    }
                    sending.failures = 0;
                    sending.next = now;
                    sending.failed = None;
                    sending.delivered = Some(now);
                }
                Sent::Failed(why) => {
                    if sending.failed.is_none() {
                        crate::console::log_warn!(
                            "helper",
                            "log streaming to {summary} failed: {why}"
                        );
                    }
                    sending.failures = sending.failures.saturating_add(1);
                    sending.next = now.saturating_add(siem::retry_after(sending.failures));
                    sending.failed = Some((now, why));
                }
                Sent::Refused(why) => {
                    sending.failed = Some((now, why.clone()));
                    if !current {
                        continue;
                    }
                    crate::console::log_warn!(
                        "helper",
                        "log streaming to {summary} stopped: {why}"
                    );
                    if let Err(error) = self.streaming.destinations.stop(done.id, &why, now) {
                        errors.push(format!("{summary}: {error}"));
                    }
                    if let Err(error) = self.audit.record(
                        now,
                        STREAMER,
                        LOCAL,
                        "log.destination.stop",
                        Outcome::Denied,
                        &format!("stopped sending to {summary}, which refused: {why}"),
                    ) {
                        errors.push(error);
                    }
                }
            }
        }
        match errors.is_empty() {
            true => Ok(()),
            false => Err(errors.join("; ")),
        }
    }

    /// The problems the dashboard lists: each destination stopped by a
    /// refusal or whose last send failed, and events that could not be
    /// queued.
    pub(super) fn streaming_concerns(&self) -> Vec<Concern> {
        let mut concerns = Vec::new();
        for destination in self.streaming.destinations.list() {
            let failed = self
                .streaming
                .sending
                .get(&destination.id)
                .and_then(|sending| sending.failed.as_ref());
            match (&destination.stopped, failed) {
                (Some(stopped), _failed) => concerns.push(Concern::LogDestinationStopped {
                    destination: destination.target.summary(),
                    why: stopped.why.clone(),
                }),
                (None, Some((_at, why))) => concerns.push(Concern::LogDestinationFailing {
                    destination: destination.target.summary(),
                    why: why.clone(),
                }),
                (None, None) => {}
            }
        }
        let unqueued = match (&self.streaming.failure, self.audit.feed_failure()) {
            (Some(why), _audit) => Some(why.clone()),
            (None, Some(why)) => Some(why.to_owned()),
            (None, None) => None,
        };
        if let Some(why) = unqueued {
            concerns.push(Concern::LogEventsUnqueued { why });
        }
        concerns
    }

    /// The Log streaming page, for an owner.
    pub(super) fn log_streaming(&mut self, token: &str, now: u64) -> Result<Response, String> {
        match self.owner_session(token, "log.destination.list", STREAMING_OWNERS, now)? {
            Ok(_session) => Ok(Response::LogStreaming {
                view: self.streaming_view(now),
            }),
            Err(refusal) => Ok(refusal),
        }
    }

    /// What the Log streaming page shows at `now`.
    fn streaming_view(&self, now: u64) -> LogStreamingView {
        let destinations = self
            .streaming
            .destinations
            .list()
            .iter()
            .map(|destination| {
                let sending = self.streaming.sending.get(&destination.id);
                LogDestinationView {
                    id: destination.id,
                    summary: destination.target.summary(),
                    target: destination.target.clone(),
                    kinds: destination.kinds.clone(),
                    token: destination.token.as_ref().map(Secret::hint),
                    ca: destination.ca.clone(),
                    certificate: destination
                        .client
                        .as_ref()
                        .map(|client| client.certificate.clone()),
                    by: destination.by.clone(),
                    added: destination.added,
                    plain: destination.target.plain(),
                    stopped: destination.stopped.clone(),
                    waiting: self.streaming.destinations.queue(destination.id).waiting(),
                    failed: sending.and_then(|sending| sending.failed.clone()),
                    delivered: sending.and_then(|sending| sending.delivered),
                }
            })
            .collect();
        let failure = match (&self.streaming.failure, self.audit.feed_failure()) {
            (Some(why), _audit) => Some(why.clone()),
            (None, Some(why)) => Some(why.to_owned()),
            (None, None) => None,
        };
        LogStreamingView {
            destinations,
            elsewhere: self.refusing_changes(now),
            failure,
        }
    }

    /// Adds the destination `form` describes; with `history`, it also gets
    /// what the panel has already recorded of the kinds it takes.
    pub(super) fn add_log_destination(
        &mut self,
        token: &str,
        csrf: &str,
        form: &Form,
        history: bool,
        now: u64,
    ) -> Result<Response, String> {
        let action = "log.destination.add";
        let session = match self.owner_change(token, csrf, action, STREAMING_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let added = match self.streaming.destinations.add(form, &session.admin, now) {
            Ok(added) => added,
            Err(message) => return self.change_outcome(&session, action, Err(message), now),
        };
        let mut detail = format!("added {}", added.target.summary());
        if history {
            match self.queue_history(&added) {
                Ok(count) => detail.push_str(&format!(" with {count} events already recorded")),
                Err(error) => detail.push_str(&format!(
                    ", but not every event already recorded could be queued: {error}"
                )),
            }
        }
        self.feed_audit();
        self.wake_streaming();
        self.change_outcome(&session, action, Ok(detail), now)
    }

    /// Changes destination `id` to what `form` describes, which ends any
    /// stop and any wait after a failed send.
    pub(super) fn change_log_destination(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        form: &Form,
        now: u64,
    ) -> Result<Response, String> {
        let action = "log.destination.change";
        let session = match self.owner_change(token, csrf, action, STREAMING_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let (before, after) = match self.streaming.destinations.change(id, form) {
            Ok(Some(changed)) => changed,
            Ok(None) => {
                let message = format!("there is no log streaming destination numbered {id}");
                return self.change_outcome(&session, action, Err(message), now);
            }
            Err(message) => return self.change_outcome(&session, action, Err(message), now),
        };
        let sending = self.streaming.sending.entry(id).or_default();
        *sending = Sending {
            revision: sending.revision.wrapping_add(1),
            ..Sending::default()
        };
        self.feed_audit();
        self.wake_streaming();
        let detail = match before.stopped {
            Some(_stopped) => format!(
                "changed {} and started sending to it again",
                after.target.summary()
            ),
            None => format!("changed {}", after.target.summary()),
        };
        self.change_outcome(&session, action, Ok(detail), now)
    }

    /// Removes destination `id` and the events it had waiting.
    pub(super) fn remove_log_destination(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        now: u64,
    ) -> Result<Response, String> {
        let action = "log.destination.remove";
        let session = match self.owner_change(token, csrf, action, STREAMING_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let removed = match self.streaming.destinations.remove(id) {
            Ok(Some(removed)) => removed,
            Ok(None) => {
                let message = format!("there is no log streaming destination numbered {id}");
                return self.change_outcome(&session, action, Err(message), now);
            }
            Err(message) => return self.change_outcome(&session, action, Err(message), now),
        };
        self.streaming.sending.remove(&id);
        self.feed_audit();
        let detail = format!(
            "removed {} and the events it had waiting",
            removed.target.summary()
        );
        self.change_outcome(&session, action, Ok(detail), now)
    }

    /// Sends destination `id` a test event, outside the service's lock.
    pub(super) fn test_log_destination(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        now: u64,
    ) -> Result<Step, String> {
        let action = "log.destination.test";
        let session = match self.owner_change(token, csrf, action, STREAMING_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Step::Ready(refusal)),
        };
        let Some(destination) = self.streaming.destinations.get(id) else {
            let message = format!("there is no log streaming destination numbered {id}");
            return self
                .change_outcome(&session, action, Err(message), now)
                .map(Step::Ready);
        };
        let test = Peeked::unqueued(vec![Item::test(&session.admin, now)]);
        let job = Job::new(destination, 0, test, &self.streaming.host);
        Ok(Step::Slow(Work {
            slow: Slow::LogTest(Box::new(job)),
            admin: session.admin,
            from: session.from.to_string(),
            now,
        }))
    }

    /// Audits and returns what a test send by `admin` from `from` came to.
    pub(super) fn finished_log_test(
        &mut self,
        done: JobDone,
        admin: &str,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        let summary = match self.streaming.destinations.get(done.id) {
            Some(destination) => destination.target.summary(),
            None => format!("destination {}", done.id),
        };
        let (result, detail, response) = match done.sent {
            Sent::Delivered => (
                Outcome::Allowed,
                format!("sent a test event to {summary}"),
                Response::Done,
            ),
            Sent::Refused(why) | Sent::Failed(why) => (
                Outcome::Denied,
                format!("a test event to {summary} failed: {why}"),
                Response::Invalid { message: why },
            ),
        };
        self.audit
            .record(now, admin, from, "log.destination.test", result, &detail)?;
        Ok(response)
    }
}
