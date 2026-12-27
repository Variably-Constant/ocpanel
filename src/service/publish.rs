//! What the helper publishes for the web process to read without a request, as
//! the views module describes. [`Service::publish`] writes what changed and runs
//! as each holder gives the service back, so a change is in the files
//! before any other request can use the service.

use crate::clock;
use crate::views::{
    self, AdminView, PublishedEvent, PublishedNotification, SampleSlot, SessionView, Writer,
};

use super::*;

/// The files, and how far each is written.
pub struct Published {
    writer: Writer,
    /// The history samples written, by their place in the order taken.
    samples: u64,
    /// The newest event written, and the oldest the events file says the
    /// helper keeps; 0 until the file is first written.
    events: u64,
    events_oldest: u64,
    /// Whether every notification kept has been written, as the first
    /// write does.
    notifications: bool,
    /// When the unread counts written fall by themselves.
    marks_stale: u64,
    /// The sessions marked ended in the sessions file since it was last
    /// emptied.
    ended: usize,
    /// Whether a write failed, after which nothing is written and the web
    /// process requests everything from the helper.
    stopped: bool,
}

impl Published {
    /// The files of `writer`, nothing written yet.
    pub fn new(writer: Writer) -> Published {
        Published {
            writer,
            samples: 0,
            events: 0,
            events_oldest: 0,
            notifications: false,
            marks_stale: 0,
            ended: 0,
            stopped: false,
        }
    }
}

impl Service {
    /// How many samples the dashboard's history keeps, which the history
    /// file has room for.
    pub fn history_capacity(&self) -> usize {
        self.history.capacity()
    }

    /// Publishes into `writer` from now on, starting with everything the
    /// files show.
    pub fn publish_into(&mut self, writer: Writer) {
        self.published = Some(Published::new(writer));
        self.publish();
    }

    /// Writes what changed since the last call into the files, when the
    /// helper publishes them. A write that fails stops publishing, after
    /// the files are emptied, so that every poll goes to the helper.
    pub fn publish(&mut self) {
        let Some(mut published) = self.published.take() else {
            return;
        };
        if !published.stopped {
            let written = match clock::now() {
                Ok(now) => self.write_views(&mut published, now),
                Err(error) => Err(error),
            };
            if let Err(error) = written {
                crate::console::log_warn!(
                    "helper",
                    "the pages' shared views stopped, so every poll goes to the helper: {error}"
                );
                published.stopped = true;
                if let Err(error) = published.writer.withdraw() {
                    crate::console::log_warn!(
                        "helper",
                        "the pages' shared views could not be emptied: {error}"
                    );
                }
            }
        }
        self.published = Some(published);
    }

    fn write_views(&mut self, published: &mut Published, now: u64) -> Result<(), String> {
        self.write_sessions(published)?;
        self.write_history(published)?;
        self.write_events(published)?;
        self.write_notifications(published, now)
    }

    /// The session with `digest` as its polls check it.
    fn session_view<'a>(&self, digest: [u8; 32], session: &'a Session) -> SessionView<'a> {
        let (idle, max) = self.sessions.limits();
        let password_due = match self.store.get(&session.admin) {
            Some(admin) => admin.must_change_password,
            None => true,
        };
        SessionView {
            digest,
            name: &session.admin,
            dashboard: matches!(session.scope, Scope::Full) && !password_due,
            last_seen: session.last_seen,
            idle,
            ends: session.created.saturating_add(max),
        }
    }

    /// Writes the sessions started, touched or ended, and writes them all
    /// again into an emptied file once ended ones fill a quarter of it. A
    /// REST API request's session is never written.
    fn write_sessions(&mut self, published: &mut Published) -> Result<(), String> {
        for (digest, session) in self.sessions.take_changes() {
            match session {
                Some(session) if session.api => {}
                Some(session) => {
                    published
                        .writer
                        .session(&self.session_view(digest, &session))?;
                }
                None => {
                    if published.writer.end_session(&digest)? {
                        published.ended += 1;
                    }
                }
            }
        }
        if published.ended < views::SESSION_SLOTS / 4 {
            return Ok(());
        }
        published.writer.clear_sessions()?;
        published.ended = 0;
        for (digest, session) in self.sessions.every() {
            if !session.api {
                published
                    .writer
                    .session(&self.session_view(*digest, session))?;
            }
        }
        Ok(())
    }

    /// Writes the samples taken since the last write.
    fn write_history(&self, published: &mut Published) -> Result<(), String> {
        let taken = self.history.taken();
        if taken <= published.samples {
            return Ok(());
        }
        let fresh = usize::try_from(taken - published.samples)
            .map_err(|error| format!("the samples to write do not fit: {error}"))?;
        let newest: Vec<&history::Sample> = self.history.newest(fresh).collect();
        let first = taken - newest.len() as u64 + 1;
        for (offset, sample) in (0u64..).zip(newest) {
            let slot = SampleSlot {
                place: 0,
                time: sample.time,
                sessions: sample.sessions,
                to_clients: sample.to_clients,
                from_clients: sample.from_clients,
            };
            published
                .writer
                .sample(first + offset, slot, self.history.interval())?;
        }
        published.samples = taken;
        Ok(())
    }

    /// Writes the events added since the last write, each with the places
    /// of its addresses, its signature when muted and the VPN users it names
    /// who have an account, and where the kept events start.
    fn write_events(&mut self, published: &mut Published) -> Result<(), String> {
        let newest = self.events.newest();
        let oldest = self.events.oldest();
        if newest > published.events {
            let muted = self.muted_signatures()?;
            let users: BTreeSet<String> = self
                .users
                .list()?
                .into_iter()
                .map(|user| user.name)
                .collect();
            // After a start the log can have more than the file has room for.
            let room = newest.saturating_sub(views::ITEM_SLOTS as u64);
            for logged in self.events.after(published.events.max(room)) {
                let places = self.places(event_addresses(logged))?;
                let event = PublishedEvent {
                    muted: logged
                        .event
                        .what
                        .signature()
                        .filter(|sid| muted.contains(sid))
                        .into_iter()
                        .collect(),
                    local: logged
                        .event
                        .what
                        .users()
                        .into_iter()
                        .filter(|user| users.contains(*user))
                        .map(str::to_owned)
                        .collect(),
                    places,
                    logged: logged.clone(),
                };
                let json = serde_json::to_vec(&event)
                    .map_err(|error| format!("an event could not be written as JSON: {error}"))?;
                published.writer.event(event.logged.number, oldest, &json)?;
            }
            published.events = newest;
        } else if oldest != published.events_oldest {
            published.writer.kept_from(false, oldest, newest)?;
        }
        published.events_oldest = oldest;
        Ok(())
    }

    /// Writes the notifications added or archived since the last write, all
    /// of them the first time, and each admin's marks when they changed or
    /// their unread count fell by itself.
    fn write_notifications(&mut self, published: &mut Published, now: u64) -> Result<(), String> {
        let changes = self.notifications.take_changes();
        let numbers: Vec<u64> = match published.notifications {
            true => changes.numbers.into_iter().collect(),
            false => self
                .notifications
                .kept()
                .iter()
                .map(|notification| notification.number)
                .collect(),
        };
        let oldest = self.notifications.oldest();
        for number in numbers {
            let Some(notification) = self.notifications.get(number) else {
                continue;
            };
            let entry = PublishedNotification {
                notification: notification.clone(),
                archived_by: self.notifications.archived_by(number),
            };
            let json = serde_json::to_vec(&entry)
                .map_err(|error| format!("a notification could not be written as JSON: {error}"))?;
            published.writer.notification(number, oldest, &json)?;
        }
        if published.notifications && !changes.marks && now < published.marks_stale {
            return Ok(());
        }
        published
            .writer
            .kept_from(true, oldest, self.notifications.last_number())?;
        let mut stale = u64::MAX;
        for admin in self.store.list() {
            let name = admin.name.as_str();
            let counted_until = self.notifications.stale(name, now);
            stale = stale.min(counted_until);
            let unread = u64::try_from(self.notifications.unread(name, now))
                .map_err(|error| format!("an unread count does not fit: {error}"))?;
            published.writer.admin(&AdminView {
                name,
                seen: self.notifications.seen_by(name),
                unread,
                stale: counted_until,
            })?;
        }
        published.marks_stale = stale;
        published.notifications = true;
        Ok(())
    }
}
