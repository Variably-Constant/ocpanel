//! The Firewall page's requests: the firewall policy, its draft and what
//! the draft changes, each rule's hit count, edits to the draft, applying
//! the draft to the firewall, and dropping it; and for its Devices tab, the
//! VPN clients and the neighbors the server has seen.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::*;
use crate::exclusive::Exclusive;
use crate::net::Network;
use crate::policy::{
    Address, AddressGroup, Device as PolicyDevice, Keeper, Policy, Rule as PolicyRule,
    Service as PolicyService,
};
use crate::protocol::{FirewallEdit, FirewallView, RuleForm};
use crate::scan;
use crate::webapps;

/// What the audit log calls the end of a firewall rule whose last day has
/// passed, and of the open connections it let through.
pub(super) const RULE_END: &str = "firewall.rule.end";

/// What the firewall's rules were last built for, and what came after.
#[derive(Debug, Default)]
pub(super) struct RuleTimes {
    /// The server's date and its time zone's offset, in minutes east of
    /// UTC; none has the next check build the rules.
    built: Option<(String, i32)>,
    /// Whether the next check goes through the open connections, since a
    /// client connected or the last check could not end them.
    came: bool,
    /// Whether the routes of a rule that ended are still to be taken back.
    routes: bool,
    /// Why the last check failed, until one succeeds.
    failed: Option<String>,
}

impl RuleTimes {
    /// Has the next check build the rules, as after a change to them.
    pub(super) fn rules_changed(&mut self) {
        self.built = None;
    }

    /// Has the next check go through the open connections, since a client
    /// connected.
    pub(super) fn client_came(&mut self) {
        self.came = true;
    }
}

/// Whether CLIENT_TO_CLIENT in the environment keeps the isolation rule,
/// as firewall.sh passes it to the helper.
pub(super) fn isolation_kept() -> bool {
    std::env::var_os("PANEL_CLIENT_TO_CLIENT_SET").is_some_and(|value| value == "true")
}

/// A device name for `found`: its NetBIOS name, else the first label of its
/// reverse DNS name, else its address. A character a name does not allow
/// becomes a hyphen, and the name stays within 56 characters, leaving room for a
/// number after it.
fn found_name(found: &scan::Found) -> String {
    let label = found
        .dns_name
        .as_deref()
        .and_then(|name| name.split('.').next());
    let raw = match (found.netbios_name.as_deref(), label) {
        (Some(name), _) => name.to_owned(),
        (None, Some(label)) if !label.is_empty() => label.to_owned(),
        (None, Some(_) | None) => found.address.to_string(),
    };
    let allowed = |c: char| c.is_ascii_alphanumeric() || " ._-".contains(c);
    let cleaned: String = raw
        .chars()
        .map(|c| match allowed(c) {
            true => c,
            false => '-',
        })
        .collect();
    let short: String = cleaned
        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .chars()
        .take(56)
        .collect();
    let short = short.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
    match short.is_empty() {
        true => found
            .address
            .to_string()
            .replace(':', "-")
            .trim_matches('-')
            .to_owned(),
        false => short.to_owned(),
    }
}

/// `base`, or `base` with the first number from 2 after it that no address
/// object of `policy` is named.
fn free_name(policy: &Policy, base: &str) -> String {
    let mut name = base.to_owned();
    let mut number = 2u32;
    while policy.address_object(&name).is_some() {
        name = format!("{base} {number}");
        number += 1;
    }
    name
}

impl Service {
    /// The Firewall page's contents. Needs a session with full access.
    pub(super) fn firewall_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        let counts = self.firewall.policy_counts()?;
        let today = self.server_time(now)?.today;
        let file = &self.firewall_policy;
        let changes = match file.draft() {
            Some(draft) => crate::policy::changes(file.applied(), draft),
            None => Vec::new(),
        };
        let (by, at) = file.applied_by();
        Ok(Response::Firewall {
            view: Box::new(FirewallView {
                applied: file.applied().clone(),
                draft: file.draft().cloned(),
                changes,
                counts,
                isolation_kept: isolation_kept(),
                applied_by: by.to_owned(),
                applied_at: at,
                checked: self.source_check,
                iptables: self.firewall.backend() == Backend::Iptables,
                names: self.domains_view(now, &today),
                today,
            }),
        })
    }

    /// The last days that have passed at `now` for the rules that are on:
    /// for each, the key its alert is kept by and the alert's text.
    pub(super) fn ended_rules(&self, now: u64) -> Result<Vec<(String, String)>, String> {
        let today = self.server_time(now)?.today;
        let rules = &self.firewall_policy.applied().rules;
        Ok(rules
            .iter()
            .filter(|rule| rule.enabled && rule.ended(&today))
            .filter_map(|rule| {
                let last_day = rule.last_day.as_deref()?;
                Some((
                    quota::expired_key(&format!("rule/{}", rule.id), last_day),
                    format!("firewall rule {} has ended: {}", rule.id, rule.describe()),
                ))
            })
            .collect())
    }

    /// Applies the rules' last days and hours at `now`, as
    /// `check_rule_times` does, and records a failure in the audit log. The
    /// same failure is recorded and returned once, until a check succeeds.
    pub fn keep_rule_times(&mut self, now: u64) -> Result<(), String> {
        let failed = match self.check_rule_times(now) {
            Ok(true) => None,
            Ok(false) => return Ok(()),
            Err(error) => Some(error),
        };
        if failed == self.rule_times.failed {
            return Ok(());
        }
        self.rule_times.failed.clone_from(&failed);
        let Some(error) = failed else {
            return Ok(());
        };
        self.audit.record(
            now,
            blocklist::AUTOMATIC,
            LOCAL,
            RULE_END,
            Outcome::Denied,
            &error,
        )?;
        Err(error)
    }

    /// Builds the firewall's rules once the server's date or its offset from
    /// UTC is another than they were built for, while a rule that is on has
    /// a last day or hours. While one of them is past its last day, also
    /// ends the open connections it let through, then and after each client
    /// that connects, since a client can come back to the address and the
    /// connections it had. The next check tries again what failed. Whether
    /// the rules in the firewall are those for `now`: false while the VPN
    /// server is down, when a later check builds them.
    fn check_rule_times(&mut self, now: u64) -> Result<bool, String> {
        let time = self.server_time(now)?;
        let mut on = self
            .firewall_policy
            .applied()
            .rules
            .iter()
            .filter(|rule| rule.enabled);
        let ended = on.clone().any(|rule| rule.ended(&time.today));
        let timed = on.any(|rule| rule.last_day.is_some() || rule.schedule.is_some());
        let built_for = (time.today, time.moment.offset);
        let due = timed && self.rule_times.built.as_ref() != Some(&built_for);
        let routes_due = due || self.rule_times.routes;
        if !due && !(ended && (self.rule_times.came || self.rule_times.routes)) {
            self.rule_times.came = false;
            self.rule_times.routes = false;
            return Ok(true);
        }
        if !matches!(self.control.status()?, VpnStatus::Online { .. }) {
            return Ok(false);
        }
        let plan = self.sync_sites(now).map_err(|error| {
            format!("the rules could not be built for {}: {error}", built_for.0)
        })?;
        self.rule_times.built = Some(built_for);
        self.rule_times.came = false;
        self.rule_times.routes = false;
        if !ended {
            return Ok(true);
        }
        let connections = self
            .end_connections(&plan, now)
            .map_err(|error| format!("the connections of a rule that ended stay open: {error}"));
        self.rule_times.came = connections.is_err();
        let routes = match routes_due {
            true => self.sync_site_routes(now).map_err(|error| {
                format!("the routes of a rule that ended could not be taken back: {error}")
            }),
            false => Ok(()),
        };
        self.rule_times.routes = routes.is_err();
        match (connections, routes) {
            (Ok(()), Ok(())) => Ok(true),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Err(first), Err(second)) => Err(format!("{first}; {second}")),
        }
    }

    /// Ends the open connections that the allow rules of `plan` past their
    /// last day let through, and records how many for each of those rules in
    /// the audit log.
    fn end_connections(&mut self, plan: &Plan, now: u64) -> Result<(), String> {
        let names = self.domain_names.view();
        let Some(rules) = plan.ended_rules(webapps::own_addresses()?, &names.table) else {
            return Ok(());
        };
        let counts = self
            .firewall
            .end_connections(&|connection| rules.over(connection))?;
        for (id, count) in counts {
            let connections = match count {
                1 => "1 open connection".to_owned(),
                count => format!("{count} open connections"),
            };
            self.audit.record(
                now,
                blocklist::AUTOMATIC,
                LOCAL,
                RULE_END,
                Outcome::Allowed,
                &format!("ended {connections} that rule {id} let through until its last day"),
            )?;
        }
        Ok(())
    }

    /// The Needs attention problem after a check of the rules' last days and
    /// hours that failed, until one succeeds.
    pub(super) fn rule_times_concern(&self) -> Option<Concern> {
        self.rule_times
            .failed
            .clone()
            .map(|why| Concern::RuleTimesNotApplied { why })
    }

    /// The Devices tab's VPN sessions and neighbor table, with why either
    /// could not be read. Needs a session with full access.
    pub(super) fn network_devices(&mut self, token: &str, now: u64) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        let mut problems = Vec::new();
        let clients = match self.control.sessions() {
            Ok(clients) => clients,
            Err(error) => {
                problems.push(format!("the VPN sessions could not be read: {error}"));
                Vec::new()
            }
        };
        let neighbors = match (self.read_neighbors)() {
            Ok(neighbors) => neighbors,
            Err(error) => {
                problems.push(format!("the neighbor table could not be read: {error}"));
                Vec::new()
            }
        };
        let settings = match scan::Settings::open(&self.scan_settings) {
            Ok(settings) => settings,
            Err(error) => {
                problems.push(format!("the scan settings could not be read: {error}"));
                scan::Settings::default()
            }
        };
        Ok(Response::NetworkDevices {
            clients,
            neighbors,
            problems,
            scan: self.scan_progress()?,
            scan_settings: settings,
        })
    }

    /// The last scan's progress, when one ran since the helper started.
    pub(super) fn scan_progress(&self) -> Result<Option<scan::Progress>, String> {
        match &self.scan {
            None => Ok(None),
            Some(running) => match running.progress.claim() {
                Ok(progress) => Ok(Some(progress.clone())),
                Err(broken) => Err(format!(
                    "the scan's progress is unusable after a failure: {broken}"
                )),
            },
        }
    }

    /// Starts a scan of `network` by the scan settings, unless one is
    /// running. Needs an owner or operator.
    pub(super) fn start_scan(
        &mut self,
        token: &str,
        csrf: &str,
        network: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, "firewall.scan", now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let network = match Network::parse(network.trim()) {
            Ok(network) => network,
            Err(message) => return Ok(Response::Invalid { message }),
        };
        if let Some(progress) = self.scan_progress()?
            && progress.state == scan::State::Running
        {
            return Ok(Response::Invalid {
                message: format!(
                    "the scan of {} is still running; stop it first",
                    progress.network
                ),
            });
        }
        let settings = scan::Settings::open(&self.scan_settings)?;
        let progress = Arc::new(Exclusive::new(scan::Progress::start(
            network,
            &session.admin,
            now,
        )));
        let stop = Arc::new(AtomicBool::new(false));
        let plan = scan::Plan {
            network,
            ports: settings.ports,
            rate: settings.rate,
            wait: Duration::from_secs(u64::from(settings.wait_seconds)),
            resolver: None,
        };
        let engine = self.scan_engine;
        let (written, stopped) = (Arc::clone(&progress), Arc::clone(&stop));
        std::thread::Builder::new()
            .name("scan".to_owned())
            .spawn(move || engine(plan, stopped, written))
            .map_err(|error| format!("the scan could not start: {error}"))?;
        self.scan = Some(scan::Running { progress, stop });
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            "firewall.scan",
            Outcome::Allowed,
            &format!(
                "started a scan of {network}, {} addresses",
                scan::address_count(&network)
            ),
        )?;
        Ok(Response::Done)
    }

    /// Stops the running scan. Needs an owner or operator.
    pub(super) fn stop_scan(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, "firewall.scan", now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let progress = match self.scan_progress()? {
            Some(progress) if progress.state == scan::State::Running => progress,
            Some(_) | None => {
                return Ok(Response::Invalid {
                    message: "no scan is running".to_owned(),
                });
            }
        };
        if let Some(running) = &self.scan {
            running.stop.store(true, Ordering::Relaxed);
        }
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            "firewall.scan",
            Outcome::Allowed,
            &format!("stopped the scan of {}", progress.network),
        )?;
        Ok(Response::Done)
    }

    /// Stores how scans run. Needs an owner or operator.
    pub(super) fn save_scan_settings(
        &mut self,
        token: &str,
        csrf: &str,
        settings: scan::Settings,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, "firewall.scan", now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if let Err(message) = settings.check() {
            return Ok(Response::Invalid { message });
        }
        settings.save(&self.scan_settings)?;
        let rate = match settings.rate {
            Some(rate) => format!("{rate} probes a second"),
            None => "no limit on probes".to_owned(),
        };
        let ports: Vec<String> = settings.ports.iter().map(u16::to_string).collect();
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            "firewall.scan",
            Outcome::Allowed,
            &format!(
                "set scans to {rate}, ports {}, and {} s for each probe's reply",
                ports.join(", "),
                settings.wait_seconds
            ),
        )?;
        Ok(Response::Done)
    }

    /// Puts the hosts at `addresses` the last scan found into the draft:
    /// each as a device, unless a device has its address already, and an
    /// address group `group` containing them all. Needs an owner or operator.
    pub(super) fn add_found(
        &mut self,
        token: &str,
        csrf: &str,
        addresses: &[IpAddr],
        group: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, "firewall.edit", now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(progress) = self.scan_progress()? else {
            return Ok(Response::Invalid {
                message: "no scan has found hosts to add".to_owned(),
            });
        };
        let chosen: Vec<scan::Found> = progress
            .found
            .iter()
            .filter(|found| addresses.contains(&found.address))
            .cloned()
            .collect();
        if chosen.is_empty() {
            return Ok(Response::Invalid {
                message: "choose at least one host the scan found".to_owned(),
            });
        }
        let (neighbors, unread) = match (self.read_neighbors)() {
            Ok(neighbors) => (neighbors, String::new()),
            Err(error) => (
                Vec::new(),
                format!("; their hardware addresses could not be read: {error}"),
            ),
        };
        let kept = isolation_kept();
        let admin = session.admin.clone();
        let network = progress.network.clone();
        let group = group.trim().to_owned();
        let made = self.firewall_policy.edit(|draft, applied| {
            let mut members = Vec::new();
            let mut added = 0;
            for found in &chosen {
                let name = match draft
                    .devices
                    .iter()
                    .find(|device| device.address == found.address)
                {
                    Some(device) => device.name.clone(),
                    None => {
                        let name = free_name(draft, &found_name(found));
                        let edit = FirewallEdit::PutDevice {
                            object: PolicyDevice {
                                name: name.clone(),
                                address: found.address,
                                mac: neighbors
                                    .iter()
                                    .find(|neighbor| neighbor.address == found.address)
                                    .map(|neighbor| neighbor.mac.clone()),
                                note: format!("Found by the scan of {network}"),
                            },
                            replacing: None,
                        };
                        change_draft(draft, applied, &edit, kept, &admin, now)?;
                        added += 1;
                        name
                    }
                };
                members.push(Address::Object(name));
            }
            let edit = FirewallEdit::PutAddressGroup {
                object: AddressGroup {
                    name: group.clone(),
                    members,
                    note: format!("Hosts the scan of {network} found"),
                },
                replacing: None,
            };
            change_draft(draft, applied, &edit, kept, &admin, now)?;
            let devices = match added {
                1 => "1 device".to_owned(),
                count => format!("{count} devices"),
            };
            let hosts = match chosen.len() {
                1 => "1 host".to_owned(),
                count => format!("{count} hosts"),
            };
            Ok(format!(
                "added to the draft {devices} the scan of {network} found, and the address group \
                 {group} containing {hosts}{unread}"
            ))
        });
        match made {
            Ok(detail) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &session.from.to_string(),
                    "firewall.edit",
                    Outcome::Allowed,
                    &detail,
                )?;
                Ok(Response::Done)
            }
            Err(message) => Ok(Response::Invalid { message }),
        }
    }

    /// Makes `edit` in the draft. Needs an owner or operator.
    pub(super) fn edit_firewall(
        &mut self,
        token: &str,
        csrf: &str,
        edit: FirewallEdit,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, "firewall.edit", now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let kept = isolation_kept();
        let admin = session.admin.clone();
        let made = self
            .firewall_policy
            .edit(|draft, applied| change_draft(draft, applied, &edit, kept, &admin, now));
        match made {
            Ok(detail) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &session.from.to_string(),
                    "firewall.edit",
                    Outcome::Allowed,
                    &detail,
                )?;
                Ok(Response::Done)
            }
            Err(message) => Ok(Response::Invalid { message }),
        }
    }

    /// Makes the draft the policy the firewall enforces and loads it, with
    /// the routes its allow rules give; when the firewall refuses it, the
    /// policy before goes back and the draft stays. Needs an owner or
    /// operator.
    pub(super) fn apply_firewall(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, "firewall.apply", now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(draft) = self.firewall_policy.draft() else {
            return Ok(Response::Invalid {
                message: "there are no changes to apply".to_owned(),
            });
        };
        let changes = crate::policy::changes(self.firewall_policy.applied(), draft);
        let (by, at) = self.firewall_policy.applied_by();
        let (by, at) = (by.to_owned(), at);
        let previous = self.firewall_policy.apply(&session.admin, now)?;
        let loaded = self
            .sync_sites(now)
            .and_then(|_plan| self.sync_site_routes(now));
        if let Err(error) = loaded {
            let put_back = self
                .firewall_policy
                .restore(previous, by, at)
                .and_then(|()| self.sync_sites(now));
            return Err(match put_back {
                Ok(_plan) => error,
                Err(undo) => {
                    format!("{error}; the policy before could not be put back either: {undo}")
                }
            });
        }
        self.rule_times.rules_changed();
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            "firewall.apply",
            Outcome::Allowed,
            &format!("applied the firewall policy: {}", changes.join("; ")),
        )?;
        Ok(Response::Done)
    }

    /// Drops the draft. Needs an owner or operator.
    pub(super) fn discard_firewall(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, "firewall.discard", now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if self.firewall_policy.discard()? {
            self.audit.record(
                now,
                &session.admin,
                &session.from.to_string(),
                "firewall.discard",
                Outcome::Allowed,
                "dropped the firewall policy's draft",
            )?;
        }
        Ok(Response::Done)
    }
}

/// The rule `form` describes, with the id `id`, added by `by` at `created`.
fn rule_of(id: u64, form: &RuleForm, by: &str, created: u64) -> PolicyRule {
    PolicyRule {
        id,
        action: form.action,
        from: form.from.clone(),
        to: form.to.clone(),
        service: form.service.clone(),
        enabled: true,
        log: form.log,
        schedule: form.schedule.clone(),
        last_day: form.last_day.clone(),
        remark: form.remark.trim().to_owned(),
        kept: None,
        by: by.to_owned(),
        created,
    }
}

/// The text of `edit` an admin words freely, and what it is called: a rule's
/// remark or an object's note.
fn free_text(edit: &FirewallEdit) -> Option<(&'static str, &str)> {
    match edit {
        FirewallEdit::AddRule { rule, .. } | FirewallEdit::UpdateRule { rule, .. } => {
            Some(("remark", &rule.remark))
        }
        FirewallEdit::PutNetwork { object, .. } => Some(("note", &object.note)),
        FirewallEdit::PutDevice { object, .. } => Some(("note", &object.note)),
        FirewallEdit::PutService { object, .. } => Some(("note", &object.note)),
        FirewallEdit::PutAddressGroup { object, .. } => Some(("note", &object.note)),
        FirewallEdit::PutServiceGroup { object, .. } => Some(("note", &object.note)),
        FirewallEdit::MoveRule { .. }
        | FirewallEdit::SetRuleOn { .. }
        | FirewallEdit::RemoveRule { .. }
        | FirewallEdit::RemoveNetwork { .. }
        | FirewallEdit::RemoveDevice { .. }
        | FirewallEdit::RemoveService { .. }
        | FirewallEdit::RemoveAddressGroup { .. }
        | FirewallEdit::RemoveServiceGroup { .. } => None,
    }
}

/// Makes `edit` in `draft`, whose applied policy is `applied`, for `admin`
/// at `now`; what it did, for the audit log. While `kept`, the isolation
/// rule is CLIENT_TO_CLIENT's to set, and only its place can change.
pub(super) fn change_draft(
    draft: &mut Policy,
    applied: &Policy,
    edit: &FirewallEdit,
    kept: bool,
    admin: &str,
    now: u64,
) -> Result<String, String> {
    let guard = |rule: &PolicyRule| match kept && rule.kept == Some(Keeper::ClientToClient) {
        true => Err("CLIENT_TO_CLIENT in the environment sets this rule".to_owned()),
        false => Ok(()),
    };
    let position = |draft: &Policy, id: u64| {
        draft
            .rules
            .iter()
            .position(|rule| rule.id == id)
            .ok_or_else(|| format!("there is no rule {id}"))
    };
    if let Some((what, text)) = free_text(edit)
        && text.trim().chars().any(char::is_control)
    {
        return Err(format!(
            "a {what} cannot contain tabs, line breaks or other control characters"
        ));
    }
    match edit {
        FirewallEdit::AddRule { at, rule } => {
            let id = draft.next_id(applied);
            let added = rule_of(id, rule, admin, now);
            let words = added.describe();
            let end = draft.rules.len();
            let index = at.map_or(end, |at| at.min(end));
            draft.rules.insert(index, added);
            Ok(format!("added rule {id} to the draft: {words}"))
        }
        FirewallEdit::UpdateRule { id, rule } => {
            let index = position(draft, *id)?;
            guard(&draft.rules[index])?;
            let old = &draft.rules[index];
            let mut changed = rule_of(*id, rule, &old.by, old.created);
            changed.enabled = old.enabled;
            changed.kept = old.kept;
            let words = changed.describe();
            draft.rules[index] = changed;
            Ok(format!("changed rule {id} in the draft: {words}"))
        }
        FirewallEdit::MoveRule { id, to } => {
            let index = position(draft, *id)?;
            let moved = draft.rules.remove(index);
            let to = (*to).min(draft.rules.len());
            draft.rules.insert(to, moved);
            Ok(format!(
                "moved rule {id} to position {} in the draft",
                to + 1
            ))
        }
        FirewallEdit::SetRuleOn { id, on } => {
            let index = position(draft, *id)?;
            guard(&draft.rules[index])?;
            draft.rules[index].enabled = *on;
            Ok(format!(
                "turned rule {id} {} in the draft",
                if *on { "on" } else { "off" }
            ))
        }
        FirewallEdit::RemoveRule { id } => {
            let index = position(draft, *id)?;
            guard(&draft.rules[index])?;
            let removed = draft.rules.remove(index);
            Ok(format!(
                "removed rule {id} from the draft: {}",
                removed.describe()
            ))
        }
        FirewallEdit::PutNetwork { object, replacing } => {
            put_address(draft, replacing, &object.name, "network", |draft| {
                put(&mut draft.networks, object.clone(), replacing, |o| &o.name)
            })
        }
        FirewallEdit::PutDevice { object, replacing } => {
            put_address(draft, replacing, &object.name, "device", |draft| {
                put(&mut draft.devices, object.clone(), replacing, |o| &o.name)
            })
        }
        FirewallEdit::PutAddressGroup { object, replacing } => {
            put_address(draft, replacing, &object.name, "address group", |draft| {
                put(&mut draft.address_groups, object.clone(), replacing, |o| {
                    &o.name
                })
            })
        }
        FirewallEdit::PutService { object, replacing } => {
            put_service(draft, replacing, &object.name, "service", |draft| {
                put(&mut draft.services, object.clone(), replacing, |o| &o.name)
            })
        }
        FirewallEdit::PutServiceGroup { object, replacing } => {
            put_service(draft, replacing, &object.name, "service group", |draft| {
                put(&mut draft.service_groups, object.clone(), replacing, |o| {
                    &o.name
                })
            })
        }
        FirewallEdit::RemoveNetwork { name } => {
            let uses = draft.uses_of_address(name);
            remove(&mut draft.networks, name, |o| &o.name, &uses, "network")
        }
        FirewallEdit::RemoveDevice { name } => {
            let uses = draft.uses_of_address(name);
            remove(&mut draft.devices, name, |o| &o.name, &uses, "device")
        }
        FirewallEdit::RemoveAddressGroup { name } => {
            let uses = draft.uses_of_address(name);
            remove(
                &mut draft.address_groups,
                name,
                |o| &o.name,
                &uses,
                "address group",
            )
        }
        FirewallEdit::RemoveService { name } => {
            let uses = draft.uses_of_service(name);
            remove(&mut draft.services, name, |o| &o.name, &uses, "service")
        }
        FirewallEdit::RemoveServiceGroup { name } => {
            let uses = draft.uses_of_service(name);
            remove(
                &mut draft.service_groups,
                name,
                |o| &o.name,
                &uses,
                "service group",
            )
        }
    }
}

/// Adds `object` to `objects`, or puts it in place of the one called
/// `replacing`.
fn put<T>(
    objects: &mut Vec<T>,
    object: T,
    replacing: &Option<String>,
    name: impl Fn(&T) -> &String,
) -> Result<(), String> {
    match replacing {
        Some(old) => {
            let index = objects
                .iter()
                .position(|existing| name(existing).eq_ignore_ascii_case(old))
                .ok_or_else(|| format!("there is nothing called '{old}' to change"))?;
            objects[index] = object;
        }
        None => objects.push(object),
    }
    Ok(())
}

/// Puts an address object with `put`, and when it replaces one of another
/// name, makes every rule and address group that named the old name name
/// the new one.
fn put_address(
    draft: &mut Policy,
    replacing: &Option<String>,
    new_name: &str,
    kind: &str,
    put: impl FnOnce(&mut Policy) -> Result<(), String>,
) -> Result<String, String> {
    put(draft)?;
    if let Some(old) = replacing
        && !old.eq_ignore_ascii_case(new_name)
    {
        let renamed = |address: &mut Address| {
            if let Address::Object(name) = address
                && name.eq_ignore_ascii_case(old)
            {
                *name = new_name.to_owned();
            }
        };
        for rule in &mut draft.rules {
            renamed(&mut rule.from);
            renamed(&mut rule.to);
        }
        for group in &mut draft.address_groups {
            group.members.iter_mut().for_each(renamed);
        }
    }
    Ok(match replacing {
        Some(_old) => format!("changed the {kind} '{new_name}' in the draft"),
        None => format!("added the {kind} '{new_name}' to the draft"),
    })
}

/// Puts a service object with `put`, and when it replaces one of another
/// name, makes every rule and service group that named the old name name
/// the new one.
fn put_service(
    draft: &mut Policy,
    replacing: &Option<String>,
    new_name: &str,
    kind: &str,
    put: impl FnOnce(&mut Policy) -> Result<(), String>,
) -> Result<String, String> {
    put(draft)?;
    if let Some(old) = replacing
        && !old.eq_ignore_ascii_case(new_name)
    {
        for rule in &mut draft.rules {
            if let PolicyService::Named(name) = &mut rule.service
                && name.eq_ignore_ascii_case(old)
            {
                *name = new_name.to_owned();
            }
        }
        for group in &mut draft.service_groups {
            for member in &mut group.members {
                if member.eq_ignore_ascii_case(old) {
                    *member = new_name.to_owned();
                }
            }
        }
    }
    Ok(match replacing {
        Some(_old) => format!("changed the {kind} '{new_name}' in the draft"),
        None => format!("added the {kind} '{new_name}' to the draft"),
    })
}

/// Removes the object called `wanted` from `objects`, refusing while
/// `uses` names a rule or group that still uses it.
fn remove<T>(
    objects: &mut Vec<T>,
    wanted: &str,
    name: impl Fn(&T) -> &String,
    uses: &[String],
    kind: &str,
) -> Result<String, String> {
    if !uses.is_empty() {
        return Err(format!(
            "the {kind} '{wanted}' is still used by {}",
            uses.join(", ")
        ));
    }
    let index = objects
        .iter()
        .position(|existing| name(existing).eq_ignore_ascii_case(wanted))
        .ok_or_else(|| format!("there is no {kind} called '{wanted}'"))?;
    objects.remove(index);
    Ok(format!("removed the {kind} '{wanted}' from the draft"))
}
