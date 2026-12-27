//! The dynamic DNS updater and the check of the VPN's name as the helper
//! runs them: what its thread does each pass, what a pass found, the
//! problems the dashboard lists, and what the Settings page's Dynamic DNS
//! tab shows.

use super::*;
use crate::config::Host;
use crate::ddns;
use crate::protocol::DynamicDnsView;

/// The audit action of a record the updater changed.
const DDNS_UPDATE: &str = "ddns.update";

/// Why the update in `outcome` failed, in words; none when it did not.
fn update_failure(outcome: &ddns::Outcome) -> Option<String> {
    match &outcome.update {
        Some(ddns::Update::Failed { name, why }) => {
            Some(format!("{name} could not be updated: {why}"))
        }
        Some(ddns::Update::Unreadable { why }) => {
            Some(format!("the settings cannot be used: {why}"))
        }
        Some(ddns::Update::Done { .. }) | None => None,
    }
}

impl Service {
    /// What the dynamic DNS thread does this pass, at `now`. None on a
    /// server that takes no changes, as a replica, whose primary keeps the
    /// name current and checks it; none too with neither a setup nor a VPN
    /// name to check. Without a pass, the last pass's outcome is dropped.
    pub fn ddns_plan(&mut self, now: u64) -> Option<ddns::Plan> {
        let name = match &self.vpn_address.host {
            Host::Name(name) => Some(name.clone()),
            Host::Address(_address) => None,
        };
        let setup = self.ddns_setup();
        if self.refusing_changes(now).is_some() || (name.is_none() && setup == Ok(None)) {
            self.ddns.last = None;
            return None;
        }
        let before = match &self.ddns.last {
            Some((_at, last)) => (last.v4.address(), last.v6.address()),
            None => (None, None),
        };
        Some(ddns::Plan {
            setup,
            name,
            before,
        })
    }

    /// The dynamic DNS setup in force: each DDNS_ variable the environment
    /// sets, else the one the Settings page stored.
    fn ddns_setup(&self) -> Result<Option<ddns::Setup>, String> {
        let stored = server_settings::read_stored(&self.settings.stored)?;
        ddns::setup_in_force(&self.ddns.environment, &stored)
    }

    /// Why the DDNS_ settings in `stored`, under the environment's, cannot
    /// run the updater; none when they can or set none.
    pub(super) fn ddns_problem(&self, stored: &BTreeMap<String, String>) -> Option<String> {
        ddns::setup_in_force(&self.ddns.environment, stored).err()
    }

    /// Keeps `outcome`, the pass at `now`, for the dashboard and the
    /// Settings page, and audits each record change it made. Returns why the
    /// update failed when the pass before did not fail the same way, for the
    /// log.
    pub fn record_ddns(
        &mut self,
        now: u64,
        outcome: ddns::Outcome,
    ) -> Result<Option<String>, String> {
        if let Some(ddns::Update::Done { changes, .. }) = &outcome.update {
            for change in changes {
                self.audit.record(
                    now,
                    blocklist::AUTOMATIC,
                    LOCAL,
                    DDNS_UPDATE,
                    Outcome::Allowed,
                    change,
                )?;
            }
        }
        let failed = update_failure(&outcome);
        let before = match &self.ddns.last {
            Some((_at, last)) => update_failure(last),
            None => None,
        };
        self.ddns.last = Some((now, outcome));
        Ok(match failed {
            Some(text) if before.as_ref() != Some(&text) => Some(text),
            Some(_repeated) => None,
            None => None,
        })
    }

    /// The dynamic DNS problems the dashboard lists: a failed update, for
    /// the owners, who set the updater up; and the VPN's name pointing
    /// elsewhere or nowhere, for everyone.
    pub(super) fn ddns_concerns(&self) -> Vec<(Concern, Audience)> {
        let Some((_at, last)) = &self.ddns.last else {
            return Vec::new();
        };
        let mut concerns = Vec::new();
        if let Some(concern) = attention::dns_update(last) {
            concerns.push((concern, Audience::Owners));
        }
        if let Some(concern) = attention::vpn_name(last) {
            concerns.push((concern, Audience::Everyone));
        }
        concerns
    }

    /// Has the dynamic DNS thread make a pass now, as after a change to its
    /// settings or when this server becomes the primary. A thread that
    /// cannot be woken is reported, and its next pass makes up for it.
    pub(super) fn wake_ddns(&self) {
        if let Err(error) = self.ddns.wake() {
            crate::console::log_warn!("helper", "dynamic DNS: {error}");
        }
    }

    /// What the Settings page's Dynamic DNS tab shows, for a session with
    /// full access.
    pub(super) fn dynamic_dns_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        let idle = self
            .refusing_changes(now)
            .map(|why| format!("Only the server that takes changes checks the name: {why}."));
        Ok(Response::DynamicDns {
            view: DynamicDnsView {
                idle,
                last: self.ddns.last.clone(),
            },
        })
    }
}
