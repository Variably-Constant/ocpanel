//! Live events and audit lines as alert channels take them: queued as they
//! happen for each channel that ticked them, the audit log told which
//! actions to keep for the channels, and a channel's choice saved from its
//! Events dialog. Every admin's channels may take live events, which every
//! role sees on the Live events page; audit lines reach owners' channels
//! only, as only owners read the audit log.

use super::*;
use crate::alerts::{Events, Taken};
use crate::audit_actions;
use crate::event_text;
use crate::events::Live;
use crate::protocol::EventsEntry;

impl Service {
    /// Queues live event `event` for the channels that take its kind;
    /// `reason` says why a refused sign-in was refused, when that is known.
    pub(super) fn raise_live_event(&mut self, event: &Event, reason: Option<&str>) {
        let line = match event_text::live(event, reason, &|address| self.address_words(address)) {
            Ok(line) => line,
            Err(error) => {
                crate::console::log_warn!(
                    "helper",
                    "alerts: a live event could not be put in a message: {error}"
                );
                return;
            }
        };
        self.alerts
            .raise_event(Taken::Live(Live::of(&event.what)), &line, &|_admin| true);
    }

    /// Queues the audit lines kept since the last call for the owners'
    /// channels that take their actions.
    pub(super) fn raise_audit_events(&mut self) {
        let records = self.audit.take_raised();
        let store = &self.store;
        let owner = |name: &str| owns(store, name);
        for record in records {
            match event_text::audit(&record) {
                Ok(line) => {
                    self.alerts
                        .raise_event(Taken::Action(&record.action), &line, &owner);
                }
                Err(error) => crate::console::log_warn!(
                    "helper",
                    "alerts: an audit line could not be put in a message: {error}"
                ),
            }
        }
    }

    /// Tells the audit log which actions the channels take now.
    pub(super) fn want_audit_events(&mut self) {
        let wanted = self.alerts.wanted_actions();
        let wake = self.alerts.waker();
        self.audit.want(wanted, wake);
    }

    /// Replaces the events the session's admin's channel `id` takes.
    pub(super) fn set_channel_events(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        entry: &EventsEntry,
        now: u64,
    ) -> Result<Response, String> {
        let action = "alert.channel.events";
        let session = match self.alert_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let owner = owns(&self.store, &session.admin);
        let outcome = match chosen_events(entry, owner) {
            Ok(events) => {
                let words = events_words(&events);
                match self.alerts.set_events(&session.admin, id, events)? {
                    Some(channel) => Ok(format!(
                        "chose {words} for the {} channel {}",
                        channel.target.kind(),
                        channel.target.label()
                    )),
                    None => Err("you have no such channel".to_owned()),
                }
            }
            Err(message) => Err(message),
        };
        self.want_audit_events();
        self.audited(&session, action, outcome, now)
    }
}

/// The events ticked in a channel's dialog, refused when they name an audit
/// action no channel can take, or any audit action for an admin who is not
/// an owner.
pub(super) fn chosen_events(entry: &EventsEntry, owner: bool) -> Result<Events, String> {
    if !owner && !entry.actions.is_empty() {
        return Err(
            "only owners can choose audit log events, as only owners read the audit log".to_owned(),
        );
    }
    if let Some(action) = entry
        .actions
        .iter()
        .find(|action| !audit_actions::takeable(action))
    {
        return Err(format!(
            "{action} is not an audit action a channel can take"
        ));
    }
    Ok(Events {
        live: entry.live.iter().copied().collect(),
        actions: entry.actions.iter().cloned().collect(),
    })
}

/// The events a channel takes, in words for the audit log.
pub(super) fn events_words(events: &Events) -> String {
    match events.count() {
        0 => "no events".to_owned(),
        count => {
            let names: Vec<&str> = events
                .live
                .iter()
                .map(|kind| kind.key())
                .chain(events.actions.iter().map(String::as_str))
                .collect();
            let noun = match count {
                1 => "event",
                _many => "events",
            };
            format!("the {noun} {}", names.join(", "))
        }
    }
}
