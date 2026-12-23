//! Suricata's alerts as the helper handles them: which reach the admins'
//! alert channels, the windows that count their repeats, the signatures
//! owners mute from Live events, and what the Settings page's Intrusion
//! detection tab shows.

use super::*;
use crate::ids::{Filters, Muted, Mutes, Opened, RulesState};
use crate::protocol::{IntrusionsView, MutedView};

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

    /// Sends the alert channels each of `alerts` that the mutes and the IDS
    /// filters let through, unless it repeats one whose window is open, which
    /// counts it instead; then the counts of the windows that closed by `now`.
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
                ..
            } = &event.what
            else {
                continue;
            };
            if mutes.is_muted(*sid) || !filters.passes(*priority, signature) {
                continue;
            }
            let noted = self.intrusions.groups.note(
                Opened {
                    sid: *sid,
                    source: from.clone(),
                    signature: signature.clone(),
                    user: user.clone(),
                    at: event.time,
                    repeats: 0,
                },
                window,
            );
            if let Some(closed) = noted.closed {
                texts.push((now, repeats_text(&closed, filters.group_minutes)));
            }
            if noted.send {
                texts.push((
                    event.time,
                    alert_text(
                        *priority,
                        signature,
                        user.as_deref(),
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
        Ok(Response::Intrusions {
            view: IntrusionsView {
                running: self.intrusions.running,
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

    /// Audits what a mute or unmute did as `action` and replies with it.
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
                | What::FirewallMatch { .. } => None,
            })
    }
}

/// An intrusion alert as the alert channels get it: the priority and the
/// VPN user, the signature, the addresses, and the Live events page.
fn alert_text(
    priority: u8,
    signature: &str,
    user: Option<&str>,
    addresses: &str,
    page: &str,
) -> String {
    let first = match user {
        Some(user) => format!("Priority {priority}: {user}"),
        None => format!("Priority {priority}"),
    };
    format!("{first}\n{signature}\n{addresses}\nLive events: {page}")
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
    use super::*;

    #[test]
    fn an_alert_reads_as_a_block_with_its_priority_user_signature_and_link() {
        assert_eq!(
            alert_text(
                2,
                "GPL ATTACK_RESPONSE id check returned root",
                Some("alex"),
                "203.0.113.5:80 → 192.168.255.2:51234 · TCP",
                "https://vpn.example.com:8443/events?kind=intrusion"
            ),
            "Priority 2: alex\nGPL ATTACK_RESPONSE id check returned root\n203.0.113.5:80 → \
             192.168.255.2:51234 · TCP\nLive events: \
             https://vpn.example.com:8443/events?kind=intrusion"
        );
        assert!(
            alert_text(1, "ET SCAN Nmap", None, "a → b · TCP", "page").starts_with("Priority 1\n")
        );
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
