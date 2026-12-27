//! Suricata's alerts as the helper handles them: which go to the admins'
//! alert channels, the windows that count their repeats, the users whose
//! blocked packets have them disconnected or locked, the signatures owners
//! mute from Live events, whether Suricata still checks the tunnels' packets,
//! and what the Settings page's Intrusion detection tab shows.

use std::collections::HashSet;

use super::*;
use crate::events::{Acted, Connects, Holders, times_words};
use crate::ids::{
    Action, Blocking, Change, Checking, Filters, Found, Muted, Mutes, Opened, RulesState,
};
use crate::protocol::{IntrusionsView, MutedView, SuricataView};

/// The refusal for an admin who is not an owner muting a signature.
const MUTE_OWNERS: &str = "only owners can mute and unmute signatures";

impl Service {
    /// The IDS filters in force: each stored value, else the one the server
    /// runs with, else its default.
    fn intrusion_filters(&self) -> Result<Filters, String> {
        let state = server_settings::read_state(&self.settings.state)?;
        let stored = server_settings::read_stored(&self.settings.stored)?;
        Filters::read(&|name| match &state {
            Some(state) if state.iter().any(|line| line.0 == name) => {
                effective(name, &stored, state).map(Some)
            }
            Some(_) | None => Ok(stored.get(name).cloned()),
        })
    }

    /// The signatures owners muted.
    pub(super) fn muted_signatures(&self) -> Result<BTreeSet<u64>, String> {
        Ok(Mutes::open(&self.intrusions.mutes)?
            .muted()
            .keys()
            .copied()
            .collect())
    }

    /// On a plain host, starts Suricata's service when the settings turned
    /// intrusion detection on, and ends it when they turned it off. The image
    /// does that at the container's start.
    pub(crate) fn sync_suricata(&mut self) -> Result<(), String> {
        let Intrusions {
            host: Some(host),
            places,
            watch,
            why,
            ..
        } = &mut self.intrusions
        else {
            return Ok(());
        };
        let on = crate::ids::host::enabled(&server_settings::read_stored(&self.settings.stored)?);
        match (on, places.is_some()) {
            (true, false) => {
                let found = host
                    .places()
                    .inspect_err(|error| *why = Some(error.clone()))?;
                *places = Some(found);
                host.start()
                    .map_err(|error| format!("Suricata's service did not start: {error}"))?;
            }
            (false, true) => {
                host.unit
                    .stop()
                    .map_err(|error| format!("Suricata's service did not stop: {error}"))?;
                *places = None;
                *watch = crate::ids::Watch::default();
                *why = None;
            }
            (false, false) => *why = None,
            (true, true) => {}
        }
        Ok(())
    }

    /// Brings Suricata's service in line with the settings as the helper
    /// starts. It can be on while they say off, as after the restore of a
    /// backup.
    #[cfg(any(unix, test))]
    pub(crate) fn settle_suricata(&mut self) -> Result<(), String> {
        self.sync_suricata()?;
        if self.intrusions.places.is_none()
            && let Some(host) = &mut self.intrusions.host
            && host.unit.is_on()?
        {
            host.unit.stop()?;
        }
        Ok(())
    }

    /// The command that installs Suricata, on a plain host without it.
    pub(super) fn suricata_missing(&self) -> Option<String> {
        self.intrusions.host.as_ref()?.unit.install()
    }

    /// Suricata as it is now, and why it cannot start when it cannot; none
    /// while intrusion detection is off. The service of a plain host records
    /// neither when an admin stopped it.
    fn look_at_suricata(&mut self) -> Result<Option<(Found, Option<String>)>, String> {
        let Intrusions {
            places,
            host,
            tables,
            ..
        } = &mut self.intrusions;
        let Some(places) = places else {
            return Ok(None);
        };
        let mut found = crate::ids::look(places, tables)?;
        let mut why = crate::ids::problem(places)?;
        if found.checking == Checking::Starts
            && let Some(host) = host
            && !host.unit.runs()?
        {
            found.checking = Checking::Unable;
            why = Some(format!(
                "its service {} does not run. Start it with: {}",
                crate::ids::host::SERVICE,
                host.unit.start_command()
            ));
        }
        Ok(Some((found, why)))
    }

    /// Has Suricata's rules block what IDS_ACTIONS and the mutes say now, with
    /// IDS_UNCHECKED's choice, while intrusion detection is on.
    pub(crate) fn sync_blocking(&self) -> Result<(), String> {
        let Some(places) = &self.intrusions.places else {
            return Ok(());
        };
        let filters = self.intrusion_filters()?;
        let mutes = Mutes::open(&self.intrusions.mutes)?;
        let wanted = Blocking::of(&filters.actions, &mutes, filters.unchecked);
        crate::ids::block(places, &wanted).map(|_changed| ())
    }

    /// Disconnects or locks the VPN user whose device sent a packet Suricata
    /// blocked, when IDS_ACTIONS has the rule's family do so, and notes on the
    /// alert what it did. A blocked packet that was sent to a user does
    /// nothing to them, since anyone could get a user locked with one.
    /// Neither does any packet while the kernel cannot check where the
    /// tunnels' packets come from, since a device could then send one in
    /// another user's name.
    pub(super) fn act_on_intrusions(
        &mut self,
        events: &mut [Event],
        now: u64,
    ) -> Result<(), String> {
        let blocked =
            |event: &Event| matches!(event.what, What::IntrusionAlert { blocked: true, .. });
        if !self.source_check || !events.iter().any(blocked) {
            return Ok(());
        }
        let filters = self.intrusion_filters()?;
        if !filters.acts_on_users() {
            return Ok(());
        }
        let mutes = Mutes::open(&self.intrusions.mutes)?;
        let mut errors = Vec::new();
        let sessions = match self.control.sessions() {
            Ok(sessions) => sessions,
            Err(error) => {
                errors.push(error);
                Vec::new()
            }
        };
        let kept = self.events.kept().map(|logged| &logged.event);
        let connects = Connects::of(kept.chain(events.iter()));
        let holders = Holders::of(&sessions);
        // A flood brings many packets of one user at once. What the first of
        // them has done to the user, the others need not.
        let mut handled = HashSet::new();
        for event in events {
            let time = event.time;
            let What::IntrusionAlert {
                sid,
                signature,
                from,
                blocked: true,
                acted: acted @ None,
                ..
            } = &mut event.what
            else {
                continue;
            };
            let Some(action) = filters.action(signature) else {
                continue;
            };
            if mutes.is_muted(*sid) {
                continue;
            }
            let session = holders.at(from, time);
            let user = match session {
                Some(session) => session.user.as_str(),
                None => match connects.user_at(from, time) {
                    Some(user) => user,
                    None => continue,
                },
            };
            let session = session.map(|session| session.id);
            if !handled.insert((action, user, session)) {
                continue;
            }
            let packet = format!("a packet from {from} matched signature {sid}, {signature}");
            match self.act_on(action, user, session, &packet, now) {
                Ok(done) => *acted = done,
                Err(error) => errors.push(format!("{user}: {error}")),
            }
        }
        match errors.is_empty() {
            true => Ok(()),
            false => Err(errors.join("; ")),
        }
    }

    /// Does what `action` says to the VPN user `user`, whose device sent the
    /// blocked packet `packet` tells of: ends the session `session` it came
    /// through when that is still open, or locks the user, which ends all
    /// their sessions. A user who is not in the VPN password file cannot be
    /// locked, and only has their sessions ended. The audit log gets what was
    /// done; none when nothing was left to do.
    fn act_on(
        &mut self,
        action: Action,
        user: &str,
        session: Option<u64>,
        packet: &str,
        now: u64,
    ) -> Result<Option<Acted>, String> {
        let known = match action {
            Action::Lock => self
                .users
                .list()?
                .into_iter()
                .find(|known| known.name == user),
            Action::Block | Action::Disconnect => None,
        };
        let (acted, name, done) = match (action, known) {
            (Action::Block, _) => return Ok(None),
            (Action::Disconnect, _) => {
                let open = match session {
                    Some(id) => self.control.end_session(id)?,
                    None => false,
                };
                if !open {
                    return Ok(None);
                }
                (
                    Acted::Disconnected,
                    "ids.disconnect",
                    format!("disconnected {user}"),
                )
            }
            (Action::Lock, Some(known)) if !known.locked => {
                let locked = self.users.lock(user);
                let open = self.control.end_user_sessions(user);
                locked?;
                let done = match open {
                    Ok(open) => ended(format!("locked {user}"), open),
                    Err(error) => {
                        format!("locked {user}, but their sessions could not be ended ({error})")
                    }
                };
                (Acted::Locked, "ids.lock", done)
            }
            (Action::Lock, known) => {
                if !self.control.end_user_sessions(user)? {
                    return Ok(None);
                }
                let why = match known {
                    Some(_locked) => "who is locked already",
                    None => "who is not in the VPN password file and cannot be locked",
                };
                (
                    Acted::Disconnected,
                    "ids.disconnect",
                    format!("disconnected {user}, {why}"),
                )
            }
        };
        // A lock that failed to go to the primary is in the log all the same.
        let forwarded = match acted {
            Acted::Locked => {
                let sent = self.forward(Forwarded::Locked {
                    user: user.to_owned(),
                });
                attacks::both(sent, self.user_locked(user, now))
            }
            Acted::Disconnected => Ok(()),
        };
        self.audit.record(
            now,
            blocklist::AUTOMATIC,
            LOCAL,
            name,
            Outcome::Allowed,
            &format!("{done}: {packet}"),
        )?;
        forwarded.map(|()| Some(acted))
    }

    /// Looks whether Suricata still checks the tunnels' packets, while
    /// intrusion detection is on, and tells the alert channels when it stopped
    /// and when it checks them again.
    #[cfg(any(unix, test, debug_assertions))]
    pub(crate) fn watch_suricata(&mut self, now: u64) -> Result<(), String> {
        if self.intrusions.host.is_some() {
            self.sync_suricata()?;
            // The service says itself what the rules block as it starts, from
            // the settings it read a moment before.
            self.sync_blocking()?;
        }
        let Some((found, why)) = self.look_at_suricata()? else {
            return Ok(());
        };
        self.intrusions.why = why;
        let ended = match &self.intrusions.places {
            Some(places) => crate::ids::ended(places)?,
            None => None,
        };
        let Some(change) = self.intrusions.watch.note(found, ended) else {
            return Ok(());
        };
        let text = change_text(change, found.unchecked());
        // The dashboard's Needs attention list, which has a stop that lasts,
        // puts it among the notifications.
        if matches!(change, Change::Restarted { .. }) {
            self.alert_admins(Topic::Intrusions, &text, now);
            return Ok(());
        }
        let store = &self.store;
        self.alerts.raise(
            now,
            Topic::Intrusions,
            &text,
            &|_admin| true,
            &|name: &str| owns(store, name),
        );
        Ok(())
    }

    /// That Suricata stopped, when it had not come back at the last look, or
    /// that it cannot start.
    pub(super) fn suricata_concern(&self) -> Option<Concern> {
        let found = self.intrusions.watch.last()?;
        match (found.checking, &self.intrusions.why) {
            (Checking::Stopped { at, .. }, _) => Some(Concern::SuricataStopped {
                at,
                unchecked: found.unchecked(),
            }),
            (Checking::Unable, Some(why)) => Some(Concern::SuricataUnable {
                why: why.clone(),
                unchecked: found.unchecked(),
            }),
            (Checking::Unable, None) | (Checking::Runs { .. } | Checking::Starts, _) => None,
        }
    }

    /// Sends the alert channels each of `alerts` that the mutes and the IDS
    /// filters let through, unless it repeats one whose window is open, which
    /// counts it instead; then the counts of the windows that closed by `now`.
    /// An alert that had its user disconnected or locked passes the filters,
    /// and a user's lock is not counted with the repeats.
    pub(super) fn alert_intrusions(&mut self, alerts: &[Event], now: u64) -> Result<(), String> {
        if alerts.is_empty() && self.intrusions.groups.is_empty() {
            return Ok(());
        }
        let filters = self.intrusion_filters()?;
        let mutes = Mutes::open(&self.intrusions.mutes)?;
        let window = filters.window();
        let mut texts = Vec::new();
        for event in alerts {
            let What::IntrusionAlert {
                sid,
                signature,
                priority,
                user,
                from,
                from_port,
                to,
                to_port,
                protocol,
                blocked,
                acted,
                times,
                ..
            } = &event.what
            else {
                continue;
            };
            let passes = acted.is_some() || filters.passes(*priority, signature, *blocked);
            if mutes.is_muted(*sid) || !passes {
                continue;
            }
            let noted = self.intrusions.groups.note(
                Opened {
                    sid: *sid,
                    source: from.clone(),
                    signature: signature.clone(),
                    user: user.clone(),
                    at: event.time,
                    repeats: times.saturating_sub(1),
                },
                window,
                *acted == Some(Acted::Locked),
            );
            if let Some(closed) = noted.closed {
                texts.push((now, repeats_text(&closed, filters.group_minutes)));
            }
            if noted.send {
                let became: Vec<String> = outcome(*blocked, *acted)
                    .map(str::to_owned)
                    .into_iter()
                    .chain(times_words(*times))
                    .collect();
                texts.push((
                    event.time,
                    alert_text(
                        *priority,
                        signature,
                        user.as_deref(),
                        &became.join(" · "),
                        &format!(
                            "{} → {} · {protocol}",
                            crate::ids::endpoint(from, *from_port),
                            crate::ids::endpoint(to, *to_port)
                        ),
                        &self.intrusions.events_page,
                    ),
                ));
            }
        }
        for closed in self.intrusions.groups.close(now, window) {
            texts.push((now, repeats_text(&closed, filters.group_minutes)));
        }
        let store = &self.store;
        let owner = |name: &str| owns(store, name);
        for (time, text) in texts {
            self.alerts
                .raise(time, Topic::Intrusions, &text, &|_admin| true, &owner);
            notify(
                store,
                &mut self.notifications,
                time,
                Topic::Intrusions,
                &text,
                &|_admin| true,
            )?;
        }
        Ok(())
    }

    /// What the Settings page's Intrusion detection tab shows.
    pub(super) fn intrusions_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        let mutes = Mutes::open(&self.intrusions.mutes)?;
        let looked = self.look_at_suricata();
        let suricata = match &self.intrusions.places {
            Some(places) => {
                let unmet = self
                    .intrusion_filters()?
                    .unmet(places.can_block, self.source_check);
                let (found, why) = match looked {
                    Ok(Some((found, why))) => (Ok(found), why),
                    Ok(None) => (Err("its files are gone".to_owned()), None),
                    Err(problem) => (Err(problem), None),
                };
                Some(SuricataView { found, why, unmet })
            }
            None => self.intrusions.why.clone().map(|problem| SuricataView {
                found: Err(problem),
                why: None,
                unmet: None,
            }),
        };
        Ok(Response::Intrusions {
            view: IntrusionsView {
                suricata,
                install: self.suricata_missing(),
                rules: RulesState::read(&self.intrusions.kept)?,
                muted: mutes
                    .muted()
                    .iter()
                    .map(|(sid, muted)| MutedView {
                        sid: *sid,
                        signature: muted.signature.clone(),
                        by: muted.by.clone(),
                        at: muted.at,
                    })
                    .collect(),
            },
        })
    }

    /// Mutes the signature `sid`, which an alert on Live events names.
    /// Needs an owner.
    pub(super) fn mute_signature(
        &mut self,
        token: &str,
        csrf: &str,
        sid: u64,
        now: u64,
    ) -> Result<Response, String> {
        let action = "ids.mute";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Response::Denied);
        }
        let outcome = if matches!(self.role_of(&session)?, Role::Owner) {
            match self.alerted_signature(sid) {
                Some(signature) => {
                    let mut mutes = Mutes::open(&self.intrusions.mutes)?;
                    let muted = Muted {
                        signature: signature.clone(),
                        by: session.admin.clone(),
                        at: now,
                    };
                    match mutes.mute(sid, muted)? {
                        true => Ok(format!("muted signature {sid}, {signature}")),
                        false => Err(format!("signature {sid} is muted already")),
                    }
                }
                None => Err(format!("no alert of signature {sid} is on Live events")),
            }
        } else {
            Err(MUTE_OWNERS.to_owned())
        };
        self.record_mute(&session, action, outcome, now)
    }

    /// Unmutes the signature `sid`. Needs an owner.
    pub(super) fn unmute_signature(
        &mut self,
        token: &str,
        csrf: &str,
        sid: u64,
        now: u64,
    ) -> Result<Response, String> {
        let action = "ids.unmute";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Response::Denied);
        }
        let outcome = if matches!(self.role_of(&session)?, Role::Owner) {
            match Mutes::open(&self.intrusions.mutes)?.unmute(sid)? {
                Some(muted) => Ok(format!("unmuted signature {sid}, {}", muted.signature)),
                None => Err(format!("signature {sid} is not muted")),
            }
        } else {
            Err(MUTE_OWNERS.to_owned())
        };
        self.record_mute(&session, action, outcome, now)
    }

    /// Audits what a mute or unmute did as `action`, has Suricata's rules
    /// follow it, and replies with it.
    fn record_mute(
        &mut self,
        session: &Session,
        action: &str,
        outcome: Result<String, String>,
        now: u64,
    ) -> Result<Response, String> {
        let from = session.from.to_string();
        match outcome {
            Ok(detail) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Allowed,
                    &detail,
                )?;
                self.sync_blocking().map_err(|error| {
                    format!("{detail}, but Suricata's rules could not be changed: {error}")
                })?;
                Ok(Response::Done)
            }
            Err(message) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Denied,
                    &message,
                )?;
                Ok(Response::Invalid { message })
            }
        }
    }

    /// The signature of the newest alert of `sid` on Live events.
    fn alerted_signature(&self, sid: u64) -> Option<String> {
        self.events
            .kept()
            .rev()
            .find_map(|logged| match &logged.event.what {
                What::IntrusionAlert {
                    sid: alerted,
                    signature,
                    ..
                } if *alerted == sid => Some(signature.clone()),
                What::IntrusionAlert { .. }
                | What::Connected { .. }
                | What::Disconnected { .. }
                | What::SignInFailed { .. }
                | What::Banned { .. }
                | What::LocationRefused { .. }
                | What::LocationFlagged { .. }
                | What::LocationUnchecked { .. }
                | What::DeviceRefused { .. }
                | What::Protection { .. }
                | What::FirewallMatch { .. } => None,
            })
    }
}

/// What became of an alert's packet and of the user whose device sent it, as
/// a line of the alert channels' message; none when the packet passed.
fn outcome(blocked: bool, acted: Option<Acted>) -> Option<&'static str> {
    match (acted, blocked) {
        (Some(Acted::Locked), _) => Some("Blocked · User locked"),
        (Some(Acted::Disconnected), _) => Some("Blocked · User disconnected"),
        (None, true) => Some("Blocked"),
        (None, false) => None,
    }
}

/// An intrusion alert as the alert channels get it: the priority and the
/// VPN user, the signature, what became of the packet and how many there
/// were, if there is something to tell of it, the addresses, and the Live
/// events page.
fn alert_text(
    priority: u8,
    signature: &str,
    user: Option<&str>,
    became: &str,
    addresses: &str,
    page: &str,
) -> String {
    let first = match user {
        Some(user) => format!("Priority {priority}: {user}"),
        None => format!("Priority {priority}"),
    };
    let became = match became {
        "" => String::new(),
        became => format!("\n{became}"),
    };
    format!("{first}\n{signature}{became}\n{addresses}\nLive events: {page}")
}

/// What the alert channels get when Suricata stopped or checks the tunnels'
/// packets again. `unchecked` is what happens to a packet while it does not.
#[cfg(any(unix, test, debug_assertions))]
fn change_text(change: Change, unchecked: crate::ids::Unchecked) -> String {
    let ended = |at: u64, status: u64| {
        format!(
            "Exit status {status} at {} UTC",
            crate::alerts::clock_time(at)
        )
    };
    match change {
        Change::Stopped { at, status } => format!(
            "Suricata stopped\n{}\n{} until it runs again.",
            ended(at, status),
            unchecked.passes()
        ),
        Change::Restarted { at, status } => format!(
            "Suricata stopped and runs again\n{}\n{} in between.",
            ended(at, status),
            unchecked.passed()
        ),
        Change::Runs => "Suricata runs again\nIt checks VPN traffic from now on.".to_owned(),
    }
}

/// The count of the repeats an alert's window of `minutes` counted.
fn repeats_text(closed: &Opened, minutes: u64) -> String {
    let count = match closed.repeats {
        1 => "1 repeat".to_owned(),
        repeats => format!("{repeats} repeats"),
    };
    let first = match &closed.user {
        Some(user) => format!("{count}: {user}"),
        None => count,
    };
    format!(
        "{first}\n{}\nFrom {} in the {minutes} min after {} UTC",
        closed.signature,
        closed.source,
        crate::alerts::clock_time(closed.at)
    )
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        Fixture, LAN, MOMENT, PASSWORD, add_channel, change_settings, hook, in_cluster, pull,
        record, sent, signed_in,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};

    use super::*;
    use crate::files;
    use crate::ids::Unchecked;
    use crate::ids::host::{Control, Unit};
    use crate::occtl::{Fake, Session as Connection};
    use crate::vpnusers::Ocpasswd;

    const SID: u64 = 2_100_498;
    const SIGNATURE: &str = "GPL ATTACK_RESPONSE id check returned root";

    /// The VPN addresses alex and sam have in the sample sessions, and a
    /// server on the internet.
    const ALEX: &str = "192.168.255.2";
    const SAM: &str = "192.168.255.3";
    const FAR: &str = "203.0.113.5";

    /// A packet of `signature` from `from` to `to` at `time`, blocked or not.
    fn matched(time: u64, signature: &str, (from, to): (&str, &str), blocked: bool) -> Event {
        Event {
            time,
            what: What::IntrusionAlert {
                sid: SID,
                signature: signature.to_owned(),
                category: None,
                priority: 2,
                user: None,
                from: from.to_owned(),
                from_port: Some(40_000),
                to: to.to_owned(),
                to_port: Some(80),
                protocol: "TCP".to_owned(),
                blocked,
                acted: None,
                times: 1,
            },
        }
    }

    /// A packet Suricata blocked at `time`.
    fn dropped(time: u64, from: &str, to: &str) -> Event {
        matched(time, SIGNATURE, (from, to), true)
    }

    /// A service whose family of SIGNATURE does `action`, and the session and
    /// form token of its owner alex, whose channel gets the alerts.
    fn with_action(action: &str) -> (Fixture, (String, String)) {
        let mut fixture = Fixture::new(|_admin| {});
        record(&fixture, "IDS_ACTIONS\treload\tdefault\t\n");
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        add_channel(&mut fixture, &session, &csrf, hook(1));
        let actions = format!("GPL ATTACK_RESPONSE={action}");
        let saved = change_settings(&mut fixture, &session, &csrf, &[("IDS_ACTIONS", &actions)]);
        assert!(
            matches!(saved, Response::ServerSettingsSaved { .. }),
            "{saved:?}"
        );
        (fixture, (session, csrf))
    }

    /// Has the service record `events` at `now` as the helper's collector
    /// does, which names their users from the sessions the server lists.
    fn recorded(fixture: &mut Fixture, now: u64, mut events: Vec<Event>) {
        let sessions = fixture.service.control.sessions().unwrap();
        crate::events::name_users(&mut events, &sessions);
        fixture.service.record_events(now, events).unwrap();
    }

    /// The IDs of the sessions still open.
    fn open(fixture: &mut Fixture) -> Vec<u64> {
        let sessions = fixture.service.control.sessions().unwrap();
        sessions.iter().map(|session| session.id).collect()
    }

    fn is_locked(fixture: &mut Fixture, name: &str) -> bool {
        let users = fixture.service.users.list().unwrap();
        users.iter().any(|user| user.name == name && user.locked)
    }

    /// The user and what was done to them of each alert on Live events, oldest
    /// first.
    fn shown(fixture: &Fixture) -> Vec<(Option<String>, Option<Acted>)> {
        fixture
            .service
            .events
            .kept()
            .filter_map(|logged| match &logged.event.what {
                What::IntrusionAlert { user, acted, .. } => Some((user.clone(), *acted)),
                _other => None,
            })
            .collect()
    }

    fn named(user: &str, acted: Option<Acted>) -> (Option<String>, Option<Acted>) {
        (Some(user.to_owned()), acted)
    }

    /// What the rules shall block, as the helper wrote it for `ids-rules`.
    fn wanted(fixture: &Fixture) -> Blocking {
        files::read_json(&fixture.dir.path().join("blocking.json")).unwrap()
    }

    #[test]
    fn the_sender_of_a_blocked_packet_is_locked_and_the_admins_are_told() {
        let (mut fixture, _owner) = with_action("lock");
        let events = vec![dropped(MOMENT, SAM, FAR), dropped(MOMENT + 1, SAM, FAR)];
        recorded(&mut fixture, MOMENT + 2, events);
        assert_eq!(open(&mut fixture), [245]);
        assert!(is_locked(&mut fixture, "sam"));
        assert_eq!(
            shown(&fixture),
            [named("sam", Some(Acted::Locked)), named("sam", None)]
        );
        let audit = fixture.audit();
        assert_eq!(audit.matches("ids.lock").count(), 1);
        assert!(
            audit.contains(
                "locked sam and ended their sessions: a packet from 192.168.255.3 matched \
                 signature 2100498, GPL ATTACK_RESPONSE id check returned root"
            ),
            "{audit}"
        );
        let messages = sent(&mut fixture, MOMENT + 2);
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(
            messages[0].contains(
                "Priority 2: sam\nGPL ATTACK_RESPONSE id check returned root\nBlocked · User \
                 locked\n192.168.255.3:40000 → 203.0.113.5:80 · TCP"
            ),
            "{messages:?}"
        );
    }

    #[test]
    fn a_disconnect_ends_only_the_session_the_packet_came_through() {
        let (mut fixture, _owner) = with_action("disconnect");
        let mut control = Fake::sample(0);
        control.sessions.push(Connection {
            id: 247,
            vpn_ipv4: Some("192.168.255.9".to_owned()),
            ..control.sessions[1].clone()
        });
        fixture.service.control = Box::new(control);
        let events = vec![dropped(MOMENT, SAM, FAR), dropped(MOMENT + 1, SAM, FAR)];
        recorded(&mut fixture, MOMENT + 2, events);
        assert_eq!(open(&mut fixture), [245, 247]);
        assert!(!is_locked(&mut fixture, "sam"));
        assert_eq!(
            shown(&fixture),
            [named("sam", Some(Acted::Disconnected)), named("sam", None)]
        );
        assert!(
            fixture
                .audit()
                .contains("disconnected sam: a packet from 192.168.255.3 matched")
        );
        let messages = sent(&mut fixture, MOMENT + 2);
        assert!(
            messages[0].contains("\nBlocked · User disconnected\n"),
            "{messages:?}"
        );
    }

    #[test]
    fn a_flood_acts_once_on_its_user_and_fills_neither_the_page_nor_the_channel() {
        for (action, acted) in [("disconnect", Acted::Disconnected), ("lock", Acted::Locked)] {
            let (mut fixture, _owner) = with_action(action);
            let control = Fake::sample(0);
            let endings = std::sync::Arc::clone(&control.endings);
            fixture.service.control = Box::new(control);
            recorded(
                &mut fixture,
                MOMENT,
                vec![dropped(MOMENT, SAM, FAR); 20_000],
            );
            assert_eq!(endings.load(std::sync::atomic::Ordering::Relaxed), 1);
            assert_eq!(open(&mut fixture), [245], "{action}");
            let rows = shown(&fixture);
            assert_eq!(rows.len(), 101, "{action}");
            assert_eq!(rows[0], named("sam", Some(acted)));
            assert!(rows[1..].iter().all(|row| *row == named("sam", None)));
            fixture
                .service
                .record_events(MOMENT + 10, Vec::new())
                .unwrap();
            let last = fixture.service.events.kept().last().unwrap();
            assert_eq!(last.event.what.times(), 20_000 - 101, "{action}");
            assert_eq!(sent(&mut fixture, MOMENT + 10).len(), 1, "{action}");
        }
    }

    #[test]
    fn a_counted_alert_tells_the_channel_how_many_there_were() {
        for (blocked, line) in [(true, "Blocked · 12,345 times"), (false, "12,345 times")] {
            let (mut fixture, _owner) = with_action("block");
            let mut flood = matched(MOMENT, SIGNATURE, (SAM, FAR), blocked);
            flood.what.repeated(12_344);
            if let What::IntrusionAlert { priority, .. } = &mut flood.what {
                *priority = 1;
            }
            recorded(&mut fixture, MOMENT, vec![flood]);
            let messages = sent(&mut fixture, MOMENT).concat();
            let text = format!("\n{SIGNATURE}\n{line}\n192.168.255.3:40000");
            assert!(messages.contains(&text), "{messages}");
        }
    }

    #[test]
    fn nobody_else_is_acted_on() {
        let (mut fixture, _owner) = with_action("lock");
        let events = vec![
            dropped(MOMENT, FAR, SAM),
            matched(MOMENT, SIGNATURE, (SAM, FAR), false),
            matched(MOMENT, "ET SCAN Nmap", (SAM, FAR), true),
            dropped(MOMENT, "192.168.255.200", FAR),
        ];
        recorded(&mut fixture, MOMENT, events);
        // sam's session began two hours after this one's time, so another
        // user had the address then.
        let early = vec![dropped(7_000, SAM, FAR)];
        recorded(&mut fixture, MOMENT, early);
        fixture.service.source_check = false;
        let unchecked = vec![dropped(MOMENT, SAM, FAR)];
        recorded(&mut fixture, MOMENT, unchecked);
        assert_eq!(open(&mut fixture), [245, 246]);
        assert!(!is_locked(&mut fixture, "sam"));
        assert_eq!(
            shown(&fixture),
            [
                named("sam", None),
                named("sam", None),
                named("sam", None),
                (None, None),
                named("sam", None),
            ]
        );
        assert!(!fixture.audit().contains("ids.lock"));
    }

    #[test]
    fn a_muted_signature_neither_blocks_nor_acts() {
        let (mut fixture, (session, csrf)) = with_action("lock");
        let actions = crate::ids::actions("GPL ATTACK_RESPONSE=lock").unwrap();
        let blocking = |fixture: &Fixture, unchecked| {
            let mutes = Mutes::open(&fixture.service.intrusions.mutes).unwrap();
            Blocking::of(&actions, &mutes, unchecked)
        };
        assert_eq!(wanted(&fixture), blocking(&fixture, Unchecked::Pass));
        let seen = vec![matched(MOMENT, SIGNATURE, (ALEX, FAR), false)];
        recorded(&mut fixture, MOMENT, seen);
        let mute = Request::MuteSignature {
            session: session.clone(),
            csrf: csrf.clone(),
            sid: SID,
        };
        let before = wanted(&fixture);
        assert_eq!(fixture.service.handle(mute, MOMENT), Response::Done);
        assert_ne!(wanted(&fixture), before);
        assert_eq!(wanted(&fixture), blocking(&fixture, Unchecked::Pass));
        let events = vec![dropped(MOMENT, SAM, FAR)];
        recorded(&mut fixture, MOMENT, events);
        assert_eq!(open(&mut fixture), [245, 246]);
        let unmute = Request::UnmuteSignature {
            session: session.clone(),
            csrf: csrf.clone(),
            sid: SID,
        };
        assert_eq!(fixture.service.handle(unmute, MOMENT), Response::Done);
        assert_eq!(wanted(&fixture), before);

        record(&fixture, "IDS_ACTIONS\treload\tdefault\t\n");
        let refused = change_settings(
            &mut fixture,
            &session,
            &csrf,
            &[("IDS_ACTIONS", "GPL ATTACK_RESPONSE=stop")],
        );
        assert!(matches!(refused, Response::Invalid { .. }), "{refused:?}");
        assert_eq!(wanted(&fixture), before);

        let save = |fixture: &mut Fixture, name: &str, value: &str| {
            record(fixture, &format!("{name}\treload\tdefault\t\n"));
            let saved = change_settings(fixture, &session, &csrf, &[(name, value)]);
            assert!(
                matches!(saved, Response::ServerSettingsSaved { .. }),
                "{saved:?}"
            );
        };
        for (name, value, unchecked) in [
            ("IDS_UNCHECKED_SERVER", "drop", Unchecked::Pass),
            ("IDS_UNCHECKED", "drop", Unchecked::DropAll),
            ("IDS_UNCHECKED_SERVER", "pass", Unchecked::Drop),
            ("IDS_UNCHECKED", "pass", Unchecked::Pass),
        ] {
            save(&mut fixture, name, value);
            assert_eq!(wanted(&fixture), blocking(&fixture, unchecked));
        }
        save(&mut fixture, "IDS_ACTIONS", "");
        assert_eq!(wanted(&fixture), Blocking::default());
    }

    #[test]
    fn a_sender_who_left_at_once_is_locked_all_the_same() {
        let (mut fixture, _owner) = with_action("lock");
        let mut control = Fake::sample(0);
        control.sessions.retain(|session| session.user != "sam");
        fixture.service.control = Box::new(control);
        let came = Event {
            time: MOMENT - 5,
            what: What::Connected {
                user: "sam".to_owned(),
                group: None,
                session: Some(260),
                from: None,
                vpn_ipv4: Some(SAM.to_owned()),
                vpn_ipv6: None,
                client: None,
                method: None,
                device: None,
            },
        };
        let events = vec![came, dropped(MOMENT - 4, SAM, FAR)];
        recorded(&mut fixture, MOMENT, events);
        assert!(is_locked(&mut fixture, "sam"));
        assert_eq!(shown(&fixture), [named("sam", Some(Acted::Locked))]);
        assert!(
            fixture
                .audit()
                .contains("locked sam: a packet from 192.168.255.3 matched")
        );
    }

    #[test]
    fn a_user_who_cannot_be_locked_is_disconnected() {
        let (mut fixture, _owner) = with_action("lock");
        let mut control = Fake::sample(0);
        control.sessions[1].user = "kim".to_owned();
        control.sessions[0].user = "riley".to_owned();
        fixture.service.control = Box::new(control);
        let events = vec![dropped(MOMENT, SAM, FAR), dropped(MOMENT, ALEX, FAR)];
        recorded(&mut fixture, MOMENT, events);
        assert!(open(&mut fixture).is_empty());
        assert_eq!(
            shown(&fixture),
            [
                named("kim", Some(Acted::Disconnected)),
                named("riley", Some(Acted::Disconnected)),
            ]
        );
        let audit = fixture.audit();
        assert!(
            audit.contains(
                "disconnected kim, who is not in the VPN password file and cannot be locked: a \
                 packet from"
            ),
            "{audit}"
        );
        assert!(
            audit.contains("disconnected riley, who is locked already: a packet from"),
            "{audit}"
        );
    }

    #[test]
    fn a_lock_is_in_the_audit_log_also_when_the_sessions_cannot_be_ended() {
        let (mut fixture, _owner) = with_action("lock");
        fixture.service.control = Box::new(Fake {
            offline: true,
            ..Fake::sample(0)
        });
        let events = vec![dropped(MOMENT, SAM, FAR)];
        recorded(&mut fixture, MOMENT, events);
        assert!(is_locked(&mut fixture, "sam"));
        assert_eq!(shown(&fixture), [named("sam", Some(Acted::Locked))]);
        let audit = fixture.audit();
        assert!(
            audit.contains(
                "locked sam, but their sessions could not be ended (the VPN server does not \
                 run): a packet from 192.168.255.3 matched"
            ),
            "{audit}"
        );
    }

    #[test]
    fn a_replicas_lock_goes_to_its_primary() {
        let mut primary = Fixture::new(|_admin| {});
        let mut replica = Fixture::new(|_admin| {});
        for fixture in [&primary, &replica] {
            record(
                fixture,
                "IDS_ACTIONS\treload\tdefault\tGPL ATTACK_RESPONSE=lock\n",
            );
        }
        in_cluster(&mut primary, "alpha");
        in_cluster(&mut replica, "beta");
        let events = vec![dropped(MOMENT, SAM, FAR)];
        recorded(&mut replica, MOMENT, events);
        assert!(is_locked(&mut replica, "sam"));
        assert_eq!(open(&mut replica), [245]);
        assert!(!is_locked(&mut primary, "sam"));
        pull(&mut replica, &mut primary, MOMENT + 3);
        assert!(is_locked(&mut primary, "sam"));
        assert_eq!(open(&mut primary), [245]);
        let audit = primary.audit();
        assert!(
            audit
                .lines()
                .any(|line| line.contains("ids.lock") && line.contains("beta")),
            "{audit}"
        );
    }

    #[test]
    fn a_replica_ends_the_sessions_of_users_its_primary_locked_or_removed() {
        let mut primary = Fixture::new(|_admin| {});
        let mut replica = Fixture::new(|_admin| {});
        in_cluster(&mut primary, "alpha");
        in_cluster(&mut replica, "beta");
        let passwd = |fixture: &Fixture| fixture.dir.path().join("ocpasswd");
        let before = "alex:*:$6$salt$hash\nsam:staff:$6$salt$hash\nkim:*:$6$salt$hash\n";
        for fixture in [&primary, &replica] {
            fs::write(passwd(fixture), before).unwrap();
        }
        replica.service.users = Box::new(Ocpasswd {
            passwd_file: passwd(&replica),
            otp_file: replica.dir.path().join("users.oath"),
            hash_rounds: 5_000,
        });
        let mut control = Fake::sample(0);
        for (id, user) in [(247, "kim"), (248, "guest")] {
            control.sessions.push(Connection {
                id,
                user: user.to_owned(),
                ..control.sessions[0].clone()
            });
        }
        replica.service.control = Box::new(control);
        pull(&mut replica, &mut primary, MOMENT + 3);
        assert_eq!(open(&mut replica), [245, 246, 247, 248]);
        let after = "alex:*:$6$salt$hash\nsam:staff:!$6$salt$hash\n";
        fs::write(passwd(&primary), after).unwrap();
        pull(&mut replica, &mut primary, MOMENT + 6);
        assert_eq!(fs::read_to_string(passwd(&replica)).unwrap(), after);
        assert_eq!(open(&mut replica), [245, 248]);
    }

    #[test]
    fn a_stop_of_suricata_is_told_once_and_listed_until_it_runs_again() {
        let (mut fixture, (session, _csrf)) = with_action("block");
        let places = fixture.service.intrusions.places.clone().unwrap();
        crate::ids::unpack_kept(&places, &wanted(&fixture)).unwrap();
        let queues = fixture.service.intrusions.tables.queues.clone();
        let reads = "  800      1     0 2 65535     0     0        1  1\n";
        fs::write(&queues, reads).unwrap();
        fixture.service.watch_suricata(MOMENT).unwrap();
        assert_eq!(fixture.service.suricata_concern(), None);
        assert!(sent(&mut fixture, MOMENT).is_empty());

        fs::write(&queues, "").unwrap();
        let ended = format!("{} 139\n", MOMENT + 5);
        fs::write(fixture.dir.path().join("suricata.ended"), ended).unwrap();
        for look in [MOMENT + 10, MOMENT + 20] {
            fixture.service.watch_suricata(look).unwrap();
        }
        assert_eq!(
            fixture.service.suricata_concern(),
            Some(Concern::SuricataStopped {
                at: MOMENT + 5,
                unchecked: Unchecked::Pass
            })
        );
        let told = sent(&mut fixture, MOMENT + 20);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(
            told[0].contains(
                "Suricata stopped\nExit status 139 at 23:31 UTC\nVPN traffic passes unchecked \
                 until it runs again."
            ),
            "{told:?}"
        );
        let request = Request::Intrusions {
            session: session.clone(),
        };
        let Response::Intrusions { view } = fixture.service.handle(request, MOMENT + 20) else {
            panic!("no view of the intrusion detection");
        };
        assert_eq!(
            view.suricata,
            Some(SuricataView {
                found: Ok(Found {
                    checking: Checking::Stopped {
                        at: MOMENT + 5,
                        status: 139
                    },
                    blocking: Some(Unchecked::Pass)
                }),
                why: None,
                unmet: None
            })
        );

        fs::write(&queues, reads).unwrap();
        fixture.service.watch_suricata(MOMENT + 600).unwrap();
        assert_eq!(fixture.service.suricata_concern(), None);
        let told = sent(&mut fixture, MOMENT + 600);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(
            told[0].contains("Suricata runs again\nIt checks VPN traffic from now on."),
            "{told:?}"
        );
    }

    /// What the tests have a plain host be: whether Suricata is installed,
    /// whether its service starts when it is told to, and whether it is on.
    #[derive(Default)]
    struct HostState {
        installed: AtomicBool,
        starts: AtomicBool,
        on: AtomicBool,
    }

    /// The service of a plain host in that state, which passes on what it is
    /// told.
    struct Steered {
        told: mpsc::Sender<&'static str>,
        state: Arc<HostState>,
    }

    impl Unit for Steered {
        fn start(&mut self) -> Result<(), String> {
            self.told.send("start").map_err(|error| error.to_string())?;
            match self.state.starts.load(Ordering::Relaxed) {
                true => {
                    self.state.on.store(true, Ordering::Relaxed);
                    Ok(())
                }
                false => Err("no such service".to_owned()),
            }
        }
        fn stop(&mut self) -> Result<(), String> {
            self.state.on.store(false, Ordering::Relaxed);
            self.told.send("stop").map_err(|error| error.to_string())
        }
        fn is_on(&mut self) -> Result<bool, String> {
            Ok(self.state.on.load(Ordering::Relaxed))
        }
        fn runs(&mut self) -> Result<bool, String> {
            self.is_on()
        }
        fn start_command(&self) -> String {
            "sudo systemctl start ocpanel-ids".to_owned()
        }
        fn can_block(&mut self) -> Result<bool, String> {
            Ok(true)
        }
        fn install(&self) -> Option<String> {
            (!self.state.installed.load(Ordering::Relaxed))
                .then(|| "sudo apt install suricata".to_owned())
        }
    }

    /// A service on a plain host with Suricata installed and intrusion
    /// detection off, the session and form token of its owner, the host's
    /// state and what its service was told.
    fn on_a_plain_host() -> (
        Fixture,
        (String, String),
        Arc<HostState>,
        mpsc::Receiver<&'static str>,
    ) {
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        let (told, heard) = mpsc::channel();
        let state = Arc::new(HostState::default());
        state.installed.store(true, Ordering::Relaxed);
        state.starts.store(true, Ordering::Relaxed);
        let places = fixture.service.intrusions.places.take().unwrap();
        fixture.service.intrusions.host = Some(Control {
            kept: places.kept,
            runtime: places.runtime,
            unit: Box::new(Steered {
                told,
                state: Arc::clone(&state),
            }),
            receive: None,
        });
        (fixture, (session, csrf), state, heard)
    }

    #[test]
    fn a_plain_hosts_suricata_starts_and_ends_with_the_setting() {
        let (mut fixture, (session, csrf), state, heard) = on_a_plain_host();
        // The fixture's record has no line for these settings, before and
        // after each save.
        let set = |fixture: &mut Fixture, name: &str, value: &str| {
            record(fixture, &format!("{name}\treload\tdefault\t\n"));
            change_settings(fixture, &session, &csrf, &[(name, value)])
        };
        state.installed.store(false, Ordering::Relaxed);
        let refused = format!("{:?}", set(&mut fixture, "IDS_ENABLED", "true"));
        assert!(
            refused.contains("Suricata is not installed on this server")
                && refused.contains("sudo apt install suricata"),
            "{refused}"
        );
        assert_eq!(heard.try_iter().count(), 0);

        state.installed.store(true, Ordering::Relaxed);
        let saved = set(&mut fixture, "IDS_ENABLED", "true");
        assert!(
            matches!(
                saved,
                Response::ServerSettingsSaved {
                    effect: SettingsEffect::AtOnce,
                    ..
                }
            ),
            "{saved:?}"
        );
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), ["start"]);
        assert_eq!(wanted(&fixture), Blocking::default());
        let actions = "GPL ATTACK_RESPONSE=block";
        let saved = set(&mut fixture, "IDS_ACTIONS", actions);
        assert!(
            matches!(saved, Response::ServerSettingsSaved { .. }),
            "{saved:?}"
        );
        assert_ne!(wanted(&fixture), Blocking::default());

        fixture.service.watch_suricata(MOMENT).unwrap();
        assert_eq!(fixture.service.suricata_concern(), None, "it is starting");
        state.on.store(false, Ordering::Relaxed);
        fixture.service.watch_suricata(MOMENT + 10).unwrap();
        assert_eq!(
            fixture.service.suricata_concern(),
            Some(Concern::SuricataUnable {
                why: "its service ocpanel-ids does not run. Start it with: sudo systemctl start \
                      ocpanel-ids"
                    .to_owned(),
                unchecked: Unchecked::Pass
            })
        );
        assert_eq!(
            heard.try_iter().count(),
            0,
            "a service an admin stopped stays stopped"
        );

        set(&mut fixture, "IDS_ENABLED", "false");
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), ["stop"]);
        assert_eq!(fixture.service.intrusions.places, None);
        fixture.service.watch_suricata(MOMENT + 20).unwrap();
        assert_eq!(fixture.service.suricata_concern(), None);
    }

    #[test]
    fn a_plain_hosts_suricata_that_does_not_start_leaves_the_setting_as_it_was() {
        let (mut fixture, (session, csrf), state, heard) = on_a_plain_host();
        state.starts.store(false, Ordering::Relaxed);
        record(&fixture, "IDS_ENABLED\treload\tdefault\t\n");
        let refused = change_settings(&mut fixture, &session, &csrf, &[("IDS_ENABLED", "true")]);
        assert!(
            format!("{refused:?}")
                .contains("nothing was saved: Suricata's service did not start: no such service"),
            "{refused:?}"
        );
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), ["start", "stop"]);
        let stored = server_settings::read_stored(&fixture.service.settings.stored).unwrap();
        assert_eq!(stored.get("IDS_ENABLED"), None);
        assert_eq!(fixture.service.intrusions.places, None);
    }

    #[test]
    fn the_helpers_start_brings_a_plain_hosts_service_in_line_with_the_setting() {
        let (mut fixture, _owner, state, heard) = on_a_plain_host();
        fixture.service.settle_suricata().unwrap();
        assert_eq!(heard.try_iter().count(), 0);
        state.on.store(true, Ordering::Relaxed);
        fixture.service.settle_suricata().unwrap();
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), ["stop"]);

        let stored = fixture.service.settings.stored.clone();
        fs::write(&stored, "IDS_ENABLED=true\n").unwrap();
        state.starts.store(false, Ordering::Relaxed);
        let error = fixture.service.settle_suricata().unwrap_err();
        assert_eq!(error, "Suricata's service did not start: no such service");
        // An admin sees that it does not run, and can start it by hand.
        fixture.service.watch_suricata(MOMENT).unwrap();
        assert!(matches!(
            fixture.service.suricata_concern(),
            Some(Concern::SuricataUnable { .. })
        ));
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), ["start"]);
    }

    #[test]
    fn a_stop_that_ends_the_vpns_traffic_is_told_as_one() {
        for (server, unchecked, told) in [
            (
                "pass",
                Unchecked::Drop,
                "\nOnly VPN traffic to and from this server passes until it runs again.",
            ),
            (
                "drop",
                Unchecked::DropAll,
                "\nNo VPN traffic passes until it runs again.",
            ),
        ] {
            let (mut fixture, (session, csrf)) = with_action("block");
            record(&fixture, "IDS_UNCHECKED\treload\tdefault\tpass\n");
            record(&fixture, "IDS_UNCHECKED_SERVER\treload\tdefault\tpass\n");
            let choice = [("IDS_UNCHECKED", "drop"), ("IDS_UNCHECKED_SERVER", server)];
            change_settings(&mut fixture, &session, &csrf, &choice);
            let places = fixture.service.intrusions.places.clone().unwrap();
            crate::ids::unpack_kept(&places, &wanted(&fixture)).unwrap();
            fixture.service.watch_suricata(MOMENT).unwrap();
            assert_eq!(fixture.service.suricata_concern(), None);

            let ended = format!("{} 139\n", MOMENT + 5);
            fs::write(fixture.dir.path().join("suricata.ended"), ended).unwrap();
            fixture.service.watch_suricata(MOMENT + 10).unwrap();
            assert_eq!(
                fixture.service.suricata_concern(),
                Some(Concern::SuricataStopped {
                    at: MOMENT + 5,
                    unchecked
                })
            );
            let messages = sent(&mut fixture, MOMENT + 10);
            assert_eq!(messages.len(), 1, "{messages:?}");
            assert!(messages[0].ends_with(told), "{messages:?}");
        }
    }

    #[test]
    fn a_blocked_alert_goes_out_whatever_its_priority_unless_its_family_is_skipped() {
        let (mut fixture, (session, csrf)) = with_action("block");
        record(&fixture, "IDS_SKIP_FAMILIES\treload\tdefault\t\n");
        let events = vec![
            matched(MOMENT, "ET SCAN Nmap", (SAM, FAR), false),
            dropped(MOMENT, SAM, FAR),
        ];
        recorded(&mut fixture, MOMENT, events);
        let messages = sent(&mut fixture, MOMENT);
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(messages[0].contains("\nBlocked\n"), "{messages:?}");
        assert!(!messages[0].contains("ET SCAN"), "{messages:?}");
        let skip = [("IDS_SKIP_FAMILIES", "GPL ATTACK_RESPONSE")];
        change_settings(&mut fixture, &session, &csrf, &skip);
        let later = vec![dropped(MOMENT + 5_000, SAM, FAR)];
        recorded(&mut fixture, MOMENT + 5_000, later);
        assert!(sent(&mut fixture, MOMENT + 5_000).is_empty());
    }

    #[test]
    fn an_alert_reads_as_a_block_with_its_priority_user_signature_and_link() {
        assert_eq!(
            alert_text(
                2,
                "GPL ATTACK_RESPONSE id check returned root",
                Some("alex"),
                "",
                "203.0.113.5:80 → 192.168.255.2:51234 · TCP",
                "https://vpn.example.com:8443/events?kind=intrusion"
            ),
            "Priority 2: alex\nGPL ATTACK_RESPONSE id check returned root\n203.0.113.5:80 → \
             192.168.255.2:51234 · TCP\nLive events: \
             https://vpn.example.com:8443/events?kind=intrusion"
        );
        assert_eq!(
            alert_text(
                1,
                "ET SCAN Nmap",
                None,
                outcome(true, Some(Acted::Disconnected)).unwrap(),
                "a → b · TCP",
                "page"
            ),
            "Priority 1\nET SCAN Nmap\nBlocked · User disconnected\na → b · TCP\nLive events: page"
        );
        assert_eq!(outcome(true, None), Some("Blocked"));
        assert_eq!(outcome(false, None), None);
        let restarted = Change::Restarted {
            at: 1_234_567_890,
            status: 137,
        };
        for (unchecked, passed) in [
            (Unchecked::Pass, "VPN traffic passed unchecked in between."),
            (
                Unchecked::Drop,
                "Only VPN traffic to and from this server passed in between.",
            ),
            (Unchecked::DropAll, "No VPN traffic passed in between."),
        ] {
            assert_eq!(
                change_text(restarted, unchecked),
                format!("Suricata stopped and runs again\nExit status 137 at 23:31 UTC\n{passed}")
            );
        }
    }

    #[test]
    fn a_count_names_its_repeats_source_and_window() {
        let closed = Opened {
            sid: 2100498,
            source: "203.0.113.5".to_owned(),
            signature: "GPL ATTACK_RESPONSE id check returned root".to_owned(),
            user: Some("alex".to_owned()),
            at: 1_234_567_890,
            repeats: 37,
        };
        assert_eq!(
            repeats_text(&closed, 10),
            "37 repeats: alex\nGPL ATTACK_RESPONSE id check returned root\nFrom 203.0.113.5 in \
             the 10 min after 23:31 UTC"
        );
        let once = Opened {
            repeats: 1,
            user: None,
            ..closed
        };
        assert!(repeats_text(&once, 10).starts_with("1 repeat\n"));
    }
}
