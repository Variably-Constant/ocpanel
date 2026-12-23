//! The join of a Matrix channel's room, which waits on the homeserver and
//! so runs as slow work with the service's lock released: when an admin
//! adds the channel, which is saved with the room ID the homeserver answers,
//! and when they test it, which joins again first, so a channel whose
//! account left the room or whose alias moved works again.

use super::slow::{Slow, Step, Work};
use super::*;
use crate::alerts::{Events, MatrixRoom};

/// What joins a Matrix channel's account to its room: the homeserver's URL,
/// the room's ID or alias, the access token and the time; the room's ID,
/// or why it could not join, with no secret in it.
pub type JoinMatrix = fn(&str, &str, &str, u64) -> Result<String, String>;

/// A join of a Matrix room, and what it is for.
pub struct Job {
    join: JoinMatrix,
    room: MatrixRoom,
    purpose: Purpose,
}

enum Purpose {
    /// Adds the channel once its account joined, taking `events`.
    Add { events: Events },
    /// Queues a test message for the channel `id` once its account joined.
    Test { id: u32 },
}

/// What a join came to.
pub struct Done {
    room: MatrixRoom,
    purpose: Purpose,
    joined: Result<String, String>,
}

impl Job {
    /// Joins the room; it needs no lock.
    pub fn run(self, now: u64) -> Done {
        let Job {
            join,
            room,
            purpose,
        } = self;
        let joined = join(&room.server, &room.room, room.token.expose(), now);
        Done {
            room,
            purpose,
            joined,
        }
    }
}

/// Why the account could not join `room`.
fn not_joined(room: &MatrixRoom, why: &str) -> String {
    format!("the Matrix account could not join {}: {why}", room.room)
}

impl Service {
    /// Adds a channel for the session's admin: a Matrix channel once its
    /// account joins the room, outside the lock; any other at once.
    pub(super) fn begin_alert_channel(
        &mut self,
        token: &str,
        csrf: &str,
        entry: &ChannelEntry,
        events: &EventsEntry,
        now: u64,
    ) -> Result<Step, String> {
        let ChannelEntry::Matrix {
            server,
            room,
            token: access,
        } = entry
        else {
            return self
                .add_alert_channel(token, csrf, entry, events, now)
                .map(Step::Ready);
        };
        let action = "alert.channel.add";
        let session = match self.alert_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Step::Ready(refusal)),
        };
        let owner = owns(&self.store, &session.admin);
        let full = self
            .alerts
            .choice(&session.admin)
            .is_some_and(|choice| choice.channels.len() >= alerts::MAX_CHANNELS);
        let checked = match full {
            true => Err(format!(
                "you have {} channels, the most allowed; remove one first",
                alerts::MAX_CHANNELS
            )),
            false => alerts::matrix_room(server, room, access).and_then(|room| {
                alert_events::chosen_events(events, owner).map(|events| (room, events))
            }),
        };
        match checked {
            Err(message) => self
                .audited(&session, action, Err(message), now)
                .map(Step::Ready),
            Ok((room, events)) => Ok(Step::Slow(Work {
                slow: Slow::Matrix(Box::new(Job {
                    join: self.join_matrix,
                    room,
                    purpose: Purpose::Add { events },
                })),
                admin: session.admin,
                from: session.from.to_string(),
                now,
            })),
        }
    }

    /// Sends a test message to the session's admin's channel `id`: for a
    /// Matrix channel once its account joins the room again, outside the
    /// lock; for any other at once.
    pub(super) fn begin_alert_test(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        now: u64,
    ) -> Result<Step, String> {
        let action = "alert.test";
        let session = match self.alert_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Step::Ready(refusal)),
        };
        let matrix = match self
            .alerts
            .channel(&session.admin, id)
            .map(|channel| &channel.target)
        {
            Some(Target::Matrix {
                server,
                room,
                token,
                ..
            }) => Some(MatrixRoom {
                server: server.clone(),
                room: room.clone(),
                token: token.clone(),
            }),
            Some(_other) => None,
            None => None,
        };
        let Some(room) = matrix else {
            return self.queue_alert_test(&session, id, now).map(Step::Ready);
        };
        Ok(Step::Slow(Work {
            slow: Slow::Matrix(Box::new(Job {
                join: self.join_matrix,
                room,
                purpose: Purpose::Test { id },
            })),
            admin: session.admin,
            from: session.from.to_string(),
            now,
        }))
    }

    /// Adds or tests the channel once its account joined the room, as
    /// `admin` from `from` asked, and audits what that came to.
    pub(super) fn finished_matrix_join(
        &mut self,
        done: Done,
        admin: &str,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        let Done {
            room,
            purpose,
            joined,
        } = done;
        let (action, outcome) = match (purpose, joined) {
            (Purpose::Add { .. }, Err(why)) => ("alert.channel.add", Err(not_joined(&room, &why))),
            (Purpose::Add { events }, Ok(room_id)) => {
                let outcome = match room.joined(&room_id) {
                    Err(message) => Err(message),
                    Ok(target) => {
                        let added = format!(
                            "added {} channel taking {}: {}",
                            target.kind_with_article(),
                            alert_events::events_words(&events),
                            target.label()
                        );
                        self.alerts
                            .add(admin, target, events, now)?
                            .map(|_id| added)
                    }
                };
                self.want_audit_events();
                ("alert.channel.add", outcome)
            }
            (Purpose::Test { .. }, Err(why)) => ("alert.test", Err(not_joined(&room, &why))),
            (Purpose::Test { id }, Ok(room_id)) => {
                let outcome = match room.joined(&room_id) {
                    Err(message) => Err(message),
                    Ok(_checked) => match self.alerts.rejoined(admin, id, &room_id)? {
                        Some(label) => match self.alerts.test(admin, id, now) {
                            true => Ok(format!(
                                "asked for a test message on the Matrix channel {label}"
                            )),
                            false => Err("you have no such channel".to_owned()),
                        },
                        None => Err("you have no such channel".to_owned()),
                    },
                };
                ("alert.test", outcome)
            }
        };
        let (result, detail, response) = match outcome {
            Ok(detail) => (Outcome::Allowed, detail, Response::Done),
            Err(message) => (
                Outcome::Denied,
                message.clone(),
                Response::Invalid { message },
            ),
        };
        self.audit
            .record(now, admin, from, action, result, &detail)?;
        Ok(response)
    }
}
