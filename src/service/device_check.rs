//! The device check as the helper runs it: the verdict on each VPN sign-in,
//! the checks of the running sessions' devices, the problem the dashboard
//! lists, and what the Settings page's Device check tab and a group's
//! settings page show and set.

use std::io::ErrorKind;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use super::slow::{Slow, Step, Work};
use super::*;
use crate::devicecheck::{
    self, CA_OPTION, DeviceId, Devices, Endpoints, Entry, Job, Kept, Needs, Outcome as LookedUp,
    Presented, Results, SessionDevice, Setup, Token,
};
use crate::events::device_title;
use crate::exclusive::{Exclusive, Held};
use crate::protocol::{
    DeviceCa, DeviceCheckView, DeviceNeedView, DeviceSignIn, DeviceVerdict, SeenDevice,
};
use crate::{clock, files};

/// The audit action of a session the device check ended.
const REFUSE: &str = "device.refuse";

/// The audit action of an owner's check of the devices now.
const TEST: &str = "device.test";

/// The audit action of a change to the devices' CA.
const SET_CA: &str = "device.ca";

/// The audit action of a change to whether a group needs a compliant device.
const SET_NEED: &str = "vpn.group.device";

/// Why nothing can be looked up while the tenant, the client ID and the
/// client secret are unset.
const NOT_SET: &str = "the connection to Microsoft is not set";

/// How many devices one page of the Device check tab lists.
const DEVICES_PAGE: usize = 50;

/// The fewest seconds between two passes of the device thread when nothing
/// wakes it.
const SHORTEST_WAIT: u64 = 60;

/// Where the device check keeps what it stores, what the environment sets,
/// and what wakes its thread.
pub struct DevicePlace {
    /// The groups whose members need a compliant device.
    pub needs: PathBuf,
    /// The last result for each device, which a replica has from its
    /// primary.
    pub results: PathBuf,
    /// What each running VPN session presented of its device.
    pub sessions: PathBuf,
    /// The certificate of the devices' CA, which the Device check tab
    /// writes.
    pub ca: PathBuf,
    /// The DEVICE_CHECK_ variables the environment sets.
    pub environment: BTreeMap<String, String>,
    /// Where Microsoft is, in place of the chosen cloud's addresses: a
    /// stand-in, for the tests and the development server.
    pub endpoints: Option<Endpoints>,
    /// Where a portal user's browser finds out which device it runs on;
    /// none while the portal is off.
    pub step: Option<StepAt>,
    /// Wakes the thread that checks the running sessions' devices; none
    /// where none runs.
    pub wake: Option<Sender<()>>,
}

/// Where the page is that finds out which device a browser runs on. The
/// address a browser comes there from is one VPN session's, whose client
/// presented a certificate of its device.
pub enum StepAt {
    /// On this port, the portal's, at the server's own address in each
    /// tunnel.
    Port(u16),
    /// At this origin for every tunnel: a stand-in, for the tests and the
    /// development server.
    #[cfg(any(test, debug_assertions))]
    Origin(String),
}

/// What the device check keeps between its checks.
pub struct DeviceCheck {
    pub(super) place: DevicePlace,
    pub(super) presented: Devices,
    /// The last result for each device, from this server's own lookups and
    /// from its primary's file.
    results: Results,
    /// The token for the next lookup.
    token: Option<Token>,
    /// When the devices were last checked, and how many were looked up or
    /// why they could not be.
    last: Option<(u64, Result<usize, String>)>,
}

impl DeviceCheck {
    /// The check with what `place` has stored.
    pub fn open(place: DevicePlace) -> Result<DeviceCheck, String> {
        Ok(DeviceCheck {
            presented: Devices::read(&place.sessions)?,
            results: files::read_json(&place.results)?,
            place,
            token: None,
            last: None,
        })
    }

    /// Adds the results the primary's file has at `now`, after a replica
    /// received it.
    pub(super) fn reread(&mut self, now: u64) -> Result<(), String> {
        let received: Results = files::read_json(&self.place.results)?;
        devicecheck::merge(&mut self.results, received, now);
        Ok(())
    }
}

/// Why a device is refused.
struct Refusal {
    /// The group that needs a compliant device.
    group: String,
    /// What is wrong with the device, in words.
    reason: String,
}

impl Refusal {
    fn words(&self) -> String {
        format!(
            "the group {} needs a compliant device: {}",
            self.group, self.reason
        )
    }
}

/// What needs a compliant device.
struct Needing {
    /// A group or an app by its kind and name, as in "the web app wiki".
    who: String,
    /// "group" or "app".
    kind: &'static str,
}

impl Needing {
    /// Why `what`, a part of the device check, stays while it needs one.
    fn takes(&self, what: &str) -> String {
        format!(
            "{} needs a compliant device, which takes {what}; turn that off for the {} first",
            self.who, self.kind
        )
    }
}

/// A VPN sign-in whose device has to be looked up.
struct Waiting {
    user: String,
    /// The group that needs a compliant device.
    group: String,
    device: DeviceId,
    job: Job,
}

/// How far the check of a VPN sign-in got without a lookup.
enum Checked {
    /// The sign-in is let in, or refused for a reason.
    Settled(Option<Refusal>),
    Waiting(Box<Waiting>),
}

/// What a pass of the device thread came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePass {
    /// Why devices cannot be looked up, when the last pass did not fail for
    /// the same reason.
    pub failure: Option<String>,
    /// The seconds until the next pass.
    pub wait: u64,
}

fn claimed(service: &Exclusive<Service>) -> Result<Held<'_, Service>, String> {
    service
        .claim()
        .map_err(|broken| format!("the helper's state is unusable after a failure: {broken}"))
}

/// Checks the device of the VPN sign-in `sign_in` that ocserv's session
/// script reports, and passes the verdict to `deliver`. A lookup at Microsoft
/// runs with the service released. Returns why the check could not run, or
/// why its verdict was not delivered. Then the script refuses the sign-in of
/// a user with a group that needs a compliant device.
pub fn check_device(
    service: &Exclusive<Service>,
    agent: &ureq::Agent,
    sign_in: &DeviceSignIn,
    deliver: &mut dyn FnMut(&DeviceVerdict) -> Result<(), String>,
) -> Result<(), String> {
    let settled = settle(service, agent, sign_in);
    deliver(&match &settled {
        Ok(None) => DeviceVerdict::Allow,
        Ok(Some(refusal)) => DeviceVerdict::Refuse {
            reason: refusal.words(),
        },
        Err(problem) => DeviceVerdict::Unchecked {
            problem: problem.clone(),
        },
    })?;
    let Some(Refusal { group, reason }) = settled? else {
        return Ok(());
    };
    let now = clock::now()?;
    let what = What::DeviceRefused {
        user: sign_in.user.clone(),
        from: sign_in.from.clone(),
        group,
        reason,
        ended: false,
    };
    claimed(service)?.note_device(Event { time: now, what }, now);
    Ok(())
}

/// Why the VPN sign-in `sign_in` is refused for its device; none when it is
/// let in.
fn settle(
    service: &Exclusive<Service>,
    agent: &ureq::Agent,
    sign_in: &DeviceSignIn,
) -> Result<Option<Refusal>, String> {
    let checked = claimed(service)?.begin_device_check(sign_in, clock::now()?)?;
    let waiting = match checked {
        Checked::Settled(settled) => return Ok(settled),
        Checked::Waiting(waiting) => *waiting,
    };
    let Waiting {
        user,
        group,
        device,
        job,
    } = waiting;
    let looked_up = job.run(agent, clock::now()?);
    let now = clock::now()?;
    let mut service = claimed(service)?;
    let users = BTreeMap::from([(device.clone(), user)]);
    if let Err(error) = service.keep_looked_up(&looked_up, &users, now) {
        crate::console::log_warn!("helper", "device check: {error}");
    }
    Ok(service
        .device_refusal(&device, looked_up.problem(&device), now)
        .map(|reason| Refusal { group, reason }))
}

/// One pass of the thread that checks the running sessions' devices: looks up
/// those that are due, with the service released, and ends the sessions
/// refused by what is known then.
pub fn check_sessions(
    service: &Exclusive<Service>,
    agent: &ureq::Agent,
) -> Result<DevicePass, String> {
    let now = clock::now()?;
    let job = claimed(service)?.device_job(now)?;
    let looked_up = job.map(|usable| usable.map(|job| job.run(agent, now)));
    let now = clock::now()?;
    claimed(service)?.enforce_devices(looked_up, now)
}

/// Checks the devices of the running VPN sessions until nothing can wake it
/// any longer: at start, each time a device's last result is
/// DEVICE_CHECK_MINUTES old, and at once when the service wakes it, as after
/// a save. One pass serves every wake that came before it. A lookup that
/// newly fails goes to the container log.
pub fn keep_checking(service: &Exclusive<Service>, woken: &Receiver<()>) {
    let agent = crate::oidcexchange::public_agent();
    let mut wait = Duration::ZERO;
    loop {
        match woken.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while woken.try_recv().is_ok() {}
        wait = match check_sessions(service, &agent) {
            Ok(pass) => {
                if let Some(failure) = pass.failure {
                    crate::console::log_warn!("helper", "device check: {failure}");
                }
                Duration::from_secs(pass.wait)
            }
            Err(error) => {
                crate::console::log_warn!("helper", "device check: {error}");
                Duration::from_secs(devicecheck::DEFAULT_MINUTES * 60)
            }
        };
    }
}

/// Writes `bytes` to `path` for ocserv to read, or removes the file with
/// none.
fn put_file(path: &Path, bytes: Option<&[u8]>) -> Result<(), String> {
    match bytes {
        Some(bytes) => files::write_readable(path, bytes),
        None => match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!("{}: {error}", path.display())),
        },
    }
}

impl Service {
    /// Begins the device check of the VPN sign-in `sign_in` at `now`: notes
    /// what the client presented for the session's later checks, and settles
    /// the sign-in where that takes no lookup.
    fn begin_device_check(&mut self, sign_in: &DeviceSignIn, now: u64) -> Result<Checked, String> {
        let users = self.users.list()?;
        let groups = devicecheck::groups_of(&sign_in.user, sign_in.group.as_deref(), &users);
        let needs = Needs::read(&self.devices.place.needs)?;
        let noted = self.note_presented(sign_in, now);
        let Some(group) = needs.of(&groups) else {
            match noted {
                Ok(()) if sign_in.presented.device().is_ok() => self.wake_devices(),
                Ok(()) => {}
                Err(error) => crate::console::log_warn!(
                    "helper",
                    "the device of {}'s VPN session could not be noted: {error}",
                    sign_in.user
                ),
            }
            return Ok(Checked::Settled(None));
        };
        noted?;
        let refusal = |reason: String| Refusal {
            group: group.clone(),
            reason,
        };
        let device = match sign_in.presented.device() {
            Ok(device) => device,
            Err(reason) => return Ok(Checked::Settled(Some(refusal(reason)))),
        };
        let interval = self.device_interval()?;
        if self.devices.results.get(device).is_some_and(|kept| {
            kept.found.is_compliant(now) && now < kept.found.at.saturating_add(interval)
        }) {
            return Ok(Checked::Settled(None));
        }
        let unusable = match self.device_setup() {
            Ok(Some(setup)) => {
                return Ok(Checked::Waiting(Box::new(Waiting {
                    user: sign_in.user.clone(),
                    group: group.clone(),
                    device: device.clone(),
                    job: Job {
                        setup,
                        token: self.devices.token.clone(),
                        devices: vec![device.clone()],
                    },
                })));
            }
            Ok(None) => NOT_SET.to_owned(),
            Err(problem) => problem,
        };
        Ok(Checked::Settled(
            self.device_refusal(device, Some(&unusable), now)
                .map(refusal),
        ))
    }

    /// Stores what the session of `sign_in` presented at `now`, for its later
    /// checks.
    fn note_presented(&mut self, sign_in: &DeviceSignIn, now: u64) -> Result<(), String> {
        let session = sign_in
            .session
            .ok_or_else(|| "ocserv gave the session no ID".to_owned())?;
        self.devices.presented.note(
            session,
            Entry {
                user: sign_in.user.clone(),
                at: now,
                presented: sign_in.presented.clone(),
            },
        );
        self.devices.presented.write(&self.devices.place.sessions)
    }

    /// Why `device` is refused at `now` by its last result; none when that
    /// lets it in. `failure` is why the latest lookup found nothing newer.
    pub(super) fn device_refusal(
        &self,
        device: &DeviceId,
        failure: Option<&str>,
        now: u64,
    ) -> Option<String> {
        let found = self.devices.results.get(device).map(|kept| &kept.found);
        devicecheck::refusal(device, found, failure, now)
    }

    /// The connection to Microsoft in force; none while it is not set.
    fn device_setup(&self) -> Result<Option<Setup>, String> {
        self.device_setup_in(&server_settings::read_stored(&self.settings.stored)?)
    }

    /// The connection to Microsoft that the environment and the stored
    /// settings `stored` give.
    fn device_setup_in(&self, stored: &BTreeMap<String, String>) -> Result<Option<Setup>, String> {
        let place = &self.devices.place;
        let setup = devicecheck::setup_in_force(&place.environment, stored)?;
        Ok(match (setup, &place.endpoints) {
            (Some(setup), Some(endpoints)) => Some(Setup {
                endpoints: endpoints.clone(),
                ..setup
            }),
            (setup, _) => setup,
        })
    }

    /// The seconds between checks of the running sessions' devices.
    fn device_interval(&self) -> Result<u64, String> {
        Ok(self.setting(devicecheck::minutes)? * 60)
    }

    /// Keeps what a lookup at `now` found, with the user `users` names for
    /// each device, and the token for the next lookup. A replica leaves the
    /// file with the results to its primary.
    fn keep_looked_up(
        &mut self,
        looked_up: &LookedUp,
        users: &BTreeMap<DeviceId, String>,
        now: u64,
    ) -> Result<(), String> {
        if looked_up.token.is_some() {
            self.devices.token.clone_from(&looked_up.token);
        }
        if looked_up.found.is_empty() {
            return Ok(());
        }
        let newer = looked_up
            .found
            .iter()
            .map(|(device, found)| {
                (
                    device.clone(),
                    Kept {
                        found: found.clone(),
                        user: users.get(device).cloned(),
                    },
                )
            })
            .collect();
        devicecheck::merge(&mut self.devices.results, newer, now);
        match self.is_replica() {
            true => Ok(()),
            false => files::write_private_json(&self.devices.place.results, &self.devices.results),
        }
    }

    /// Whether there is a result for `device` that is used at `now`.
    pub(super) fn is_looked_up(&self, device: &DeviceId, now: u64) -> bool {
        self.devices
            .results
            .get(device)
            .is_some_and(|kept| kept.found.is_usable(now))
    }

    /// `device` by its display name in Entra ID, else by its ID.
    pub(super) fn device_name(&self, device: &DeviceId, now: u64) -> String {
        let found = self.devices.results.get(device).map(|kept| &kept.found);
        SessionDevice::of(device, found, now).name
    }

    /// Why devices could not be looked up at the last check; none when they
    /// could, or before the first.
    pub(super) fn device_failure(&self) -> Option<&str> {
        match &self.devices.last {
            Some((_at, Err(why))) => Some(why),
            Some((_at, Ok(_count))) => None,
            None => None,
        }
    }

    /// The VPN server's sessions; none while it does not run.
    pub(super) fn vpn_sessions(&mut self) -> Result<Vec<VpnSession>, String> {
        match self.control.status()? {
            VpnStatus::Online { .. } => self.control.sessions(),
            VpnStatus::Offline => Ok(Vec::new()),
        }
    }

    /// The device of each of `sessions` that presented one, with the
    /// session's user.
    fn running_devices(&self, sessions: &[VpnSession]) -> BTreeMap<DeviceId, String> {
        sessions
            .iter()
            .filter_map(|session| match self.devices.presented.of(session) {
                Some(Presented::Device(device)) => Some((device.clone(), session.user.clone())),
                Some(_other) => None,
                None => None,
            })
            .collect()
    }

    /// The device of `session` as the panel shows it at `now`; none when it
    /// presented none.
    pub(super) fn session_device(&self, session: &VpnSession, now: u64) -> Option<SessionDevice> {
        match self.devices.presented.of(session)? {
            Presented::Device(device) => {
                let found = self.devices.results.get(device).map(|kept| &kept.found);
                Some(SessionDevice::of(device, found, now))
            }
            Presented::Unsupported
            | Presented::Nothing
            | Presented::Nameless
            | Presented::Unreadable(..) => None,
        }
    }

    /// What the device thread looks up at `now`: the devices of the running
    /// sessions whose last result is as old as the time between two checks.
    /// With none of those it checks as often whether the connection to
    /// Microsoft works. None when nothing is due, or while no connection is
    /// set and no group or app needs one; an inner error when the connection
    /// cannot be used.
    fn device_job(&mut self, now: u64) -> Result<Option<Result<Job, String>>, String> {
        let sessions = self.vpn_sessions()?;
        if self.devices.presented.keep(&sessions, now) {
            self.devices.presented.write(&self.devices.place.sessions)?;
        }
        let setup = match self.device_setup() {
            Ok(Some(setup)) => setup,
            Ok(None) if self.needing_device()?.is_none() => {
                self.devices.last = None;
                return Ok(None);
            }
            Ok(None) => return Ok(Some(Err(NOT_SET.to_owned()))),
            Err(problem) => return Ok(Some(Err(problem))),
        };
        let interval = self.device_interval()?;
        let due = |at: u64| at.saturating_add(interval) <= now;
        let devices: Vec<DeviceId> = self
            .running_devices(&sessions)
            .into_keys()
            .filter(|device| {
                self.devices
                    .results
                    .get(device)
                    .is_none_or(|kept| due(kept.found.at))
            })
            .collect();
        let checked = self.devices.last.as_ref().is_some_and(|(at, _)| !due(*at));
        if devices.is_empty() && checked {
            return Ok(None);
        }
        Ok(Some(Ok(Job {
            setup,
            token: self.devices.token.clone(),
            devices,
        })))
    }

    /// Keeps what the device thread looked up by `now`, and ends each
    /// connected session with a group that needs a compliant device and
    /// without such a device. A session that cannot be ended does not stop
    /// the others from ending.
    fn enforce_devices(
        &mut self,
        looked_up: Option<Result<LookedUp, String>>,
        now: u64,
    ) -> Result<DevicePass, String> {
        let interval = self.device_interval()?;
        let sessions = self.vpn_sessions()?;
        let needs = Needs::read(&self.devices.place.needs)?;
        let needed = self.needing_device()?.is_some();
        let mut errors = Vec::new();
        let failure = match &looked_up {
            None => None,
            Some(Ok(found)) => {
                let users = self.running_devices(&sessions);
                if let Err(error) = self.keep_looked_up(found, &users, now) {
                    errors.push(error);
                }
                self.keep_last(found.summary(), needed, now)
            }
            Some(Err(problem)) => self.keep_last(Err(problem.clone()), needed, now),
        };
        if !needs.groups.is_empty() {
            let users = self.users.list()?;
            for session in sessions
                .iter()
                .filter(|session| session.state == "connected")
            {
                let groups =
                    devicecheck::groups_of(&session.user, session.group.as_deref(), &users);
                let Some(group) = needs.of(&groups) else {
                    continue;
                };
                let reason = match self.devices.presented.of(session).map(Presented::device) {
                    None => Some("the session began before its device was noted".to_owned()),
                    Some(Err(reason)) => Some(reason),
                    Some(Ok(device)) => {
                        let problem = match &looked_up {
                            None => None,
                            Some(Ok(found)) => found.problem(device),
                            Some(Err(problem)) => Some(problem.as_str()),
                        };
                        self.device_refusal(device, problem, now)
                    }
                };
                let Some(reason) = reason else {
                    continue;
                };
                let refusal = Refusal {
                    group: group.clone(),
                    reason,
                };
                if let Err(error) = self.end_for_device(session, refusal, now) {
                    errors.push(error);
                }
            }
        }
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        let wait = match &self.devices.last {
            Some(_checked) => self.device_wait(&sessions, interval, now),
            None => interval,
        };
        Ok(DevicePass { failure, wait })
    }

    /// Keeps how the check of the devices at `now` went. When lookups stop
    /// working while a compliant device is `needed` by a group or an app, the
    /// admins who chose device check alerts get one. Returns why they fail,
    /// when the last check did not fail for the same reason.
    fn keep_last(
        &mut self,
        outcome: Result<usize, String>,
        needed: bool,
        now: u64,
    ) -> Option<String> {
        let before = match &self.devices.last {
            Some((_at, Err(why))) => Some(why.clone()),
            Some((_at, Ok(_count))) => None,
            None => None,
        };
        let failure = match &outcome {
            Ok(_count) => None,
            Err(why) => Some(why.clone()),
        };
        self.devices.last = Some((now, outcome));
        if let Some(why) = &failure
            && before.is_none()
            && needed
        {
            let text = location_block(
                "The device check cannot look devices up",
                "Results up to 24 hours old are used until it can",
                std::slice::from_ref(why),
                None,
            );
            self.alert_admins(Topic::Devices, &text, now);
        }
        failure.filter(|why| before.as_ref() != Some(why))
    }

    /// The seconds from `now` until the device thread's next pass: until the
    /// last result for a device of `sessions` is `interval` seconds old, and
    /// at least SHORTEST_WAIT.
    fn device_wait(&self, sessions: &[VpnSession], interval: u64, now: u64) -> u64 {
        let latest = now.saturating_add(interval);
        self.running_devices(sessions)
            .keys()
            .map(|device| match self.devices.results.get(device) {
                Some(kept) => kept.found.at.saturating_add(interval),
                None => now,
            })
            .fold(latest, u64::min)
            .saturating_sub(now)
            .max(SHORTEST_WAIT)
    }

    /// Ends `session` at `now` for `refusal`, audits it and puts it on the
    /// Live events page.
    fn end_for_device(
        &mut self,
        session: &VpnSession,
        refusal: Refusal,
        now: u64,
    ) -> Result<(), String> {
        if !self.control.end_session(session.id)? {
            return Ok(());
        }
        let detail = format!(
            "ended VPN session {} of {}: {}",
            session.id,
            session.user,
            refusal.words()
        );
        let what = What::DeviceRefused {
            user: session.user.clone(),
            from: session.remote_ip.clone(),
            group: refusal.group,
            reason: refusal.reason,
            ended: true,
        };
        self.note_device(Event { time: now, what }, now);
        self.audit.record(
            now,
            blocklist::AUTOMATIC,
            LOCAL,
            REFUSE,
            Outcome::Allowed,
            &detail,
        )
    }

    /// Puts what the device check did to a VPN user's sign-in or session on
    /// the Live events page, and alerts the admins who chose device check
    /// alerts to it.
    pub(super) fn note_device(&mut self, event: Event, now: u64) {
        let What::DeviceRefused {
            user,
            from,
            group,
            reason,
            ended,
        } = &event.what
        else {
            return;
        };
        let group = format!("Group {group}");
        let second = match from {
            Some(from) => format!("{from}{} · {group}", self.address_words(from)),
            None => group,
        };
        let text = location_block(
            &device_title(*ended, user),
            &second,
            std::slice::from_ref(reason),
            None,
        );
        self.note_finding(event, Topic::Devices, &text, now);
    }

    /// The device check's problem for the dashboard's owners: devices cannot
    /// be looked up.
    pub(super) fn device_concern(&self) -> Option<Concern> {
        self.device_failure()
            .map(|why| Concern::DeviceCheckFailing {
                why: why.to_owned(),
            })
    }

    /// Has the device thread make a pass now. A thread that cannot be woken
    /// is reported, and its next pass makes up for it.
    pub(super) fn wake_devices(&self) {
        if let Some(wake) = &self.devices.place.wake
            && let Err(error) = wake.send(())
        {
            crate::console::log_warn!("helper", "device check: {error}");
        }
    }

    /// Has the device thread check the connection to Microsoft after its
    /// settings changed.
    pub(super) fn device_settings_changed(&mut self) {
        self.devices.last = None;
        self.wake_devices();
    }

    /// Why the DEVICE_CHECK_ settings in `stored`, under the environment's,
    /// cannot be saved; none when they can.
    pub(super) fn device_problem(
        &self,
        stored: &BTreeMap<String, String>,
    ) -> Result<Option<String>, String> {
        let minutes = devicecheck::minutes(&|name: &str| Ok(stored.get(name).cloned()));
        if let Err(problem) = minutes {
            return Ok(Some(problem));
        }
        match self.device_setup_in(stored) {
            Err(problem) => Ok(Some(problem)),
            Ok(Some(_setup)) => Ok(None),
            Ok(None) => Ok(self
                .needing_device()?
                .map(|needing| needing.takes("the connection to Microsoft"))),
        }
    }

    /// The first group whose members need a compliant device, else the first
    /// app in the user portal that needs one; none when none does.
    fn needing_device(&self) -> Result<Option<Needing>, String> {
        let group = Needs::read(&self.devices.place.needs)?.groups.pop_first();
        if let Some(group) = group {
            return Ok(Some(Needing {
                who: format!("the group {group}"),
                kind: "group",
            }));
        }
        let app = self.apps_on_devices().into_iter().next();
        Ok(app.map(|(who, _title)| Needing { who, kind: "app" }))
    }

    /// The file of the CA whose certificates name the devices: the one
    /// `config`, ocserv's configuration, names, else the stored one it does
    /// not name yet.
    pub(super) fn device_ca_file(&self, config: &ServerConfig) -> Result<Option<PathBuf>, String> {
        if let Some(named) = config.last(&[CA_OPTION]) {
            return Ok(Some(PathBuf::from(named)));
        }
        let own = &self.devices.place.ca;
        let stored = own
            .try_exists()
            .map_err(|error| format!("{}: {error}", own.display()))?;
        Ok(stored.then(|| own.clone()))
    }

    /// The CA whose certificates name the devices, with each of its
    /// certificates; none when there is none.
    fn device_ca(&self) -> Result<Option<DeviceCa>, String> {
        let config = ServerConfig::read(&self.ocserv_config)?;
        let Some(file) = self.device_ca_file(&config)? else {
            return Ok(None);
        };
        let certificates = fs::read_to_string(&file)
            .map_err(|error| format!("{}: {error}", file.display()))
            .and_then(|pem| crate::tls::certificates(&pem, &file.display().to_string()))
            .and_then(|found| {
                found
                    .iter()
                    .map(|certificate| kit::facts_of(certificate.as_ref()))
                    .collect()
            });
        Ok(Some(DeviceCa {
            own: file == self.devices.place.ca,
            named: config.last(&[CA_OPTION]).is_some(),
            file: file.display().to_string(),
            certificates,
        }))
    }

    /// What the Settings page's Device check tab shows, with the page `page`
    /// of its devices, for an owner.
    pub(super) fn device_check_view(
        &mut self,
        token: &str,
        page: usize,
        now: u64,
    ) -> Result<Response, String> {
        if let Err(refused) = self.owner_session(token, "settings.read", CHANGE_SETTINGS, now)? {
            return Ok(refused);
        }
        let sessions = self.vpn_sessions()?;
        let running = self.running_devices(&sessions);
        let mut devices: Vec<SeenDevice> = self
            .devices
            .results
            .iter()
            .filter(|(_, kept)| kept.found.is_usable(now))
            .map(|(id, kept)| SeenDevice {
                id: id.clone(),
                found: kept.found.clone(),
                compliant: kept.found.is_compliant(now),
                user: kept.user.clone(),
                connected: running.contains_key(id),
            })
            .collect();
        devices.sort_by_cached_key(|device| {
            let name = device.found.called(&device.id).to_lowercase();
            (device.compliant, name, device.id.clone())
        });
        let total = devices.len();
        let not_compliant = devices.iter().filter(|device| !device.compliant).count();
        let pages = total.div_ceil(DEVICES_PAGE).max(1);
        let page = page.min(pages - 1);
        Ok(Response::DeviceCheck {
            view: Box::new(DeviceCheckView {
                unset: match self.device_setup() {
                    Ok(Some(_setup)) => None,
                    Ok(None) => Some(NOT_SET.to_owned()),
                    Err(problem) => Some(problem),
                },
                last: self.devices.last.clone(),
                minutes: self.setting(devicecheck::minutes)?,
                ca: self.device_ca()?,
                unsupported: sessions.iter().any(|session| {
                    matches!(
                        self.devices.presented.of(session),
                        Some(Presented::Unsupported)
                    )
                }),
                groups: Needs::read(&self.devices.place.needs)?
                    .groups
                    .into_iter()
                    .collect(),
                apps: self.apps_on_devices(),
                devices: devices
                    .into_iter()
                    .skip(page * DEVICES_PAGE)
                    .take(DEVICES_PAGE)
                    .collect(),
                page,
                pages,
                total,
                not_compliant,
            }),
        })
    }

    /// Begins an owner's check of the devices now: the lookup of the running
    /// sessions' devices, or with none, of whether the connection to
    /// Microsoft works.
    pub(super) fn begin_device_test(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Step, String> {
        let session = match self.owner_change(token, csrf, TEST, CHANGE_SETTINGS, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(Step::Ready(refused)),
        };
        let unusable = match self.device_setup() {
            Ok(Some(setup)) => {
                let sessions = self.vpn_sessions()?;
                let job = Job {
                    setup,
                    token: self.devices.token.clone(),
                    devices: self.running_devices(&sessions).into_keys().collect(),
                };
                return Ok(Step::Slow(Work {
                    slow: Slow::Devices(Box::new(job)),
                    from: session.from.to_string(),
                    admin: session.admin,
                    now,
                }));
            }
            Ok(None) => NOT_SET.to_owned(),
            Err(problem) => problem,
        };
        self.change_outcome(&session, TEST, Err(unusable), now)
            .map(Step::Ready)
    }

    /// Records what `admin`'s check of the devices from `from` found.
    pub(super) fn finished_device_test(
        &mut self,
        looked_up: LookedUp,
        admin: &str,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        let summary = looked_up.summary();
        let (outcome, detail) = match &summary {
            Ok(0) => (
                Outcome::Allowed,
                "checked the connection to Microsoft".to_owned(),
            ),
            Ok(1) => (Outcome::Allowed, "looked 1 device up".to_owned()),
            Ok(count) => (Outcome::Allowed, format!("looked {count} devices up")),
            Err(why) => (Outcome::Denied, why.clone()),
        };
        self.audit
            .record(now, admin, from, TEST, outcome, &detail)?;
        self.enforce_devices(Some(Ok(looked_up)), now)?;
        Ok(match summary {
            Ok(_count) => Response::Done,
            Err(message) => Response::Invalid { message },
        })
    }

    /// Stores `certificate`, in PEM, as the devices' CA, or removes the
    /// stored one with none, for an owner.
    pub(super) fn set_device_ca(
        &mut self,
        token: &str,
        csrf: &str,
        certificate: Option<&str>,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.owner_change(token, csrf, SET_CA, CHANGE_SETTINGS, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        let config = ServerConfig::read(&self.ocserv_config)?;
        let admins = self
            .device_ca_file(&config)?
            .filter(|file| *file != self.devices.place.ca);
        let outcome = match (admins, certificate) {
            (Some(file), _) => Err(format!(
                "ocserv's configuration names {} as the devices' CA; change it there",
                file.display()
            )),
            (None, Some(text)) => self.put_device_ca(text, now)?,
            (None, None) => self.remove_device_ca()?,
        };
        self.change_outcome(&session, SET_CA, outcome, now)
    }

    /// Stores the certificates in `text` as the devices' CA. What it did, in
    /// words, or why it was refused.
    fn put_device_ca(&mut self, text: &str, now: u64) -> Result<Result<String, String>, String> {
        let (pem, names) = match devicecheck::read_ca(text, now) {
            Ok(read) => read,
            Err(problem) => return Ok(Err(problem)),
        };
        if !self.renderer.has_option(CA_OPTION)? {
            return Ok(Err(
                "this host's ocserv cannot ask clients for a device certificate; install ocserv \
                 from packages.ocpanel.app, which can"
                    .to_owned(),
            ));
        }
        Ok(self
            .replace_device_ca(Some(&pem))
            .map(|()| format!("set the devices' CA to {}", names.join(", "))))
    }

    /// Removes the stored certificate of the devices' CA. What it did, in
    /// words, or why it was refused.
    fn remove_device_ca(&mut self) -> Result<Result<String, String>, String> {
        if let Some(needing) = self.needing_device()? {
            return Ok(Err(needing.takes("the devices' CA")));
        }
        Ok(self
            .replace_device_ca(None)
            .map(|()| "removed the devices' CA".to_owned()))
    }

    /// Writes `pem` as the devices' CA, or removes the file with none, and
    /// has ocserv take the change up. When that fails, the file and ocserv's
    /// configuration are as they were before.
    fn replace_device_ca(&mut self, pem: Option<&str>) -> Result<(), String> {
        let path = self.devices.place.ca.clone();
        let before = match fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        put_file(&path, pem.map(str::as_bytes))?;
        let Err(error) = self.apply_device_ca() else {
            return Ok(());
        };
        let put_back = put_file(&path, before.as_deref()).and_then(|()| {
            server_settings::rebuild(
                self.renderer.as_mut(),
                &self.ocserv_config,
                &self.settings.state,
            )
        });
        Err(match put_back {
            Ok(_rebuilt) => format!("nothing was saved: {error}"),
            Err(left) => format!("{error}; the CA from before could not be put back: {left}"),
        })
    }

    /// Has ocserv's configuration name the devices' CA while its file
    /// exists, and ocserv read both again. A configuration file of the
    /// admin's own stays as it is.
    pub(super) fn apply_device_ca(&mut self) -> Result<(), String> {
        if server_settings::read_state(&self.settings.state)?.is_none() {
            return Ok(());
        }
        match self.apply_settings()? {
            true => Ok(()),
            false => self.control.reload(),
        }
    }

    /// What has to be set up before a group or an app can need a compliant
    /// device; none when everything is.
    pub(super) fn device_missing(&self) -> Result<Option<String>, String> {
        match self.device_setup() {
            Ok(Some(_setup)) => {}
            Ok(None) => return Ok(Some(NOT_SET.to_owned())),
            Err(problem) => return Ok(Some(problem)),
        }
        match &self.devices.last {
            Some((_at, Ok(_count))) => {}
            Some((_at, Err(why))) => {
                return Ok(Some(format!(
                    "the last check of the connection to Microsoft failed: {why}"
                )));
            }
            None => {
                return Ok(Some(
                    "the connection to Microsoft is not checked yet; try again in a moment"
                        .to_owned(),
                ));
            }
        }
        Ok(match self.device_ca()? {
            None => Some("the CA of the devices' certificates is not set".to_owned()),
            Some(DeviceCa {
                certificates: Err(problem),
                ..
            }) => Some(format!("the devices' CA cannot be read: {problem}")),
            Some(DeviceCa {
                named: false, file, ..
            }) => Some(format!(
                "ocserv's configuration has no line {CA_OPTION} = {file}"
            )),
            Some(_named) => None,
        })
    }

    /// Whether the members of `group` need a compliant device for the VPN,
    /// for a session with full access.
    pub(super) fn device_need(
        &mut self,
        token: &str,
        group: &str,
        now: u64,
    ) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        if let Err(message) = overrides::check_owner_name(group, Owner::Group) {
            return Ok(Response::Invalid { message });
        }
        let needs = Needs::read(&self.devices.place.needs)?;
        Ok(Response::DeviceNeed {
            view: DeviceNeedView {
                needed: needs.groups.contains(group),
                missing: self.device_missing()?,
            },
        })
    }

    /// Sets whether the members of `group` need a compliant device for the
    /// VPN, for an owner or operator. Members connected without one are
    /// disconnected.
    pub(super) fn set_device_need(
        &mut self,
        token: &str,
        csrf: &str,
        group: &str,
        needed: bool,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, SET_NEED, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if let Err(message) = overrides::check_owner_name(group, Owner::Group) {
            return Ok(Response::Invalid { message });
        }
        let mut needs = Needs::read(&self.devices.place.needs)?;
        if needs.groups.contains(group) == needed {
            return Ok(Response::Done);
        }
        if needed && let Some(missing) = self.device_missing()? {
            let refusal = format!("{missing}, so no group can need a compliant device yet");
            return self.change_outcome(&session, SET_NEED, Err(refusal), now);
        }
        let detail = match needed {
            true => {
                needs.groups.insert(group.to_owned());
                format!("the members of the group {group} need a compliant device")
            }
            false => {
                needs.groups.remove(group);
                format!("the members of the group {group} no longer need a compliant device")
            }
        };
        needs.write(&self.devices.place.needs)?;
        self.wake_devices();
        self.change_outcome(&session, SET_NEED, Ok(detail), now)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver};

    use serde_json::json;

    use super::*;
    use crate::devicecheck::tests::{authority, compliant, id, listed, stand_in, token_reply};
    use crate::devicecheck::{Found, Standing, USED_FOR};
    use crate::oidcexchange::public_agent;
    use crate::service::tests::{
        Fixture, LAN, MOMENT, PASSWORD, add_channel, change_settings, choose, hook, in_cluster,
        pull, record, sent, signed_in,
    };
    use crate::testdir::TestDir;

    /// sam's laptop, which the stand-in for Microsoft lists.
    pub(crate) const LAPTOP: &str = "1f0e7a52-9c1d-4b8a-8a39-2f6f6f0c1d2e";

    /// A device the stand-in does not list.
    pub(crate) const OTHER: &str = "2b7f6b1e-53a0-4b0c-9a55-0d3c1f5a7e91";

    pub(crate) const DOWN: &str = "Microsoft Graph replied with HTTP 503";

    /// A stand-in for Microsoft that lists sam's laptop.
    pub(crate) struct Microsoft {
        endpoints: Endpoints,
        received: Receiver<String>,
        /// Whether it lists the laptop as compliant.
        pub(crate) compliant: Arc<AtomicBool>,
        /// Whether lookups work.
        pub(crate) working: Arc<AtomicBool>,
    }

    impl Microsoft {
        pub(crate) fn new() -> Microsoft {
            let is_compliant = Arc::new(AtomicBool::new(true));
            let working = Arc::new(AtomicBool::new(true));
            let (rated, works) = (Arc::clone(&is_compliant), Arc::clone(&working));
            let (endpoints, received) = stand_in(move |request| {
                if request.contains("/token ") {
                    return token_reply("token-1");
                }
                if !works.load(Ordering::Acquire) {
                    return ("503 Service Unavailable", "{}".to_owned());
                }
                listed(request, |url| {
                    if url.contains("$top=1") {
                        return (200, json!({ "value": [] }));
                    }
                    match (url.contains(LAPTOP), rated.load(Ordering::Acquire)) {
                        (true, true) => compliant("LAPTOP-7"),
                        (true, false) => (
                            200,
                            json!({
                                "displayName": "LAPTOP-7", "isCompliant": false,
                                "accountEnabled": true,
                            }),
                        ),
                        (false, _) => (404, json!({ "error": { "message": "Not found." } })),
                    }
                })
            });
            Microsoft {
                endpoints,
                received,
                compliant: is_compliant,
                working,
            }
        }

        /// How many requests came since the last count.
        fn requests(&self) -> usize {
            self.received.try_iter().count()
        }
    }

    /// Connects `service` to `microsoft`, with members of `groups` needing a
    /// compliant device.
    pub(crate) fn connect(service: &mut Service, microsoft: &Microsoft, groups: &[&str]) {
        service.devices.place.endpoints = Some(microsoft.endpoints.clone());
        service.devices.place.environment = BTreeMap::from(
            [
                (devicecheck::TENANT, "contoso.example"),
                (devicecheck::CLIENT_ID, "client-1"),
                (devicecheck::CLIENT_SECRET, "a secret"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        );
        need(service, groups);
    }

    /// Has the members of `groups`, and of no other group, need a compliant
    /// device.
    fn need(service: &Service, groups: &[&str]) {
        let needs = Needs {
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        };
        needs.write(&service.devices.place.needs).unwrap();
    }

    pub(crate) fn laptop() -> Presented {
        Presented::Device(id(LAPTOP))
    }

    /// `user`'s VPN sign-in in the session `session`, whose client presented
    /// `presented`.
    fn sign_in(user: &str, session: u64, presented: Presented) -> DeviceSignIn {
        DeviceSignIn {
            user: user.to_owned(),
            group: None,
            from: Some("198.51.100.7".to_owned()),
            session: Some(session),
            presented,
        }
    }

    /// The fixture's service as the helper's threads share it, and the
    /// folder with its files.
    fn shared(fixture: Fixture) -> (TestDir, Exclusive<Service>) {
        (fixture.dir, Exclusive::new(fixture.service))
    }

    /// The verdict the session script gets on `sign_in`.
    fn verdict(service: &Exclusive<Service>, sign_in: &DeviceSignIn) -> DeviceVerdict {
        let mut delivered = None;
        check_device(service, &public_agent(), sign_in, &mut |verdict| {
            delivered = Some(verdict.clone());
            Ok(())
        })
        .unwrap();
        delivered.unwrap()
    }

    /// The refusal of a member of the group staff for `reason`.
    fn refused(reason: &str) -> DeviceVerdict {
        DeviceVerdict::Refuse {
            reason: format!("the group staff needs a compliant device: {reason}"),
        }
    }

    /// Why sam's sign-ins were refused or sessions ended by the Live events
    /// page, oldest first, each with whether it ended a session.
    fn events(service: &Service) -> Vec<(String, bool)> {
        service
            .events
            .kept()
            .filter_map(|logged| match &logged.event.what {
                What::DeviceRefused {
                    user,
                    from,
                    group,
                    reason,
                    ended,
                } => {
                    assert_eq!(
                        (user.as_str(), from.as_deref(), group.as_str()),
                        ("sam", Some("198.51.100.7"), "staff")
                    );
                    Some((reason.clone(), *ended))
                }
                _other => None,
            })
            .collect()
    }

    pub(crate) fn kept(name: &str, standing: Standing, at: u64) -> Kept {
        Kept {
            found: Found {
                at,
                standing,
                name: name.to_owned(),
                system: "Windows 10.0.26100.1".to_owned(),
            },
            user: None,
        }
    }

    pub(crate) const COMPLIANT: Standing = Standing::Compliant { until: None };

    /// Puts `results` in place of what the device check knows.
    pub(crate) fn know(fixture: &mut Fixture, results: Results) {
        fixture.service.devices.results = results;
    }

    /// One pass of the device thread at `now`.
    pub(crate) fn pass(fixture: &mut Fixture, now: u64) -> DevicePass {
        let job = fixture.service.device_job(now).unwrap();
        let looked_up = job.map(|usable| usable.map(|job| job.run(&public_agent(), now)));
        fixture.service.enforce_devices(looked_up, now).unwrap()
    }

    fn passed(wait: u64) -> DevicePass {
        DevicePass {
            failure: None,
            wait,
        }
    }

    /// The IDs of the running VPN sessions.
    fn running(fixture: &mut Fixture) -> Vec<u64> {
        let sessions = fixture.service.control.sessions().unwrap();
        sessions.iter().map(|session| session.id).collect()
    }

    /// Notes that sam's running session presented `presented`.
    fn noted(fixture: &mut Fixture, presented: Presented) {
        noted_in(fixture, 246, presented);
    }

    /// Notes that sam's session `session` presented `presented`.
    pub(crate) fn noted_in(fixture: &mut Fixture, session: u64, presented: Presented) {
        fixture
            .service
            .note_presented(&sign_in("sam", session, presented), MOMENT)
            .unwrap();
    }

    #[test]
    fn a_member_signs_in_only_with_a_compliant_device() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        connect(&mut fixture.service, &microsoft, &["staff"]);
        let (dir, service) = shared(fixture);
        let on = |user: &str, session: u64, presented: Presented| {
            verdict(&service, &sign_in(user, session, presented))
        };
        assert_eq!(on("alex", 300, Presented::Nothing), DeviceVerdict::Allow);
        let without = "the client sent no certificate from the devices' CA";
        assert_eq!(on("sam", 301, Presented::Nothing), refused(without));
        assert_eq!(microsoft.requests(), 0);
        assert_eq!(on("sam", 302, laptop()), DeviceVerdict::Allow);
        assert_eq!(microsoft.requests(), 2);

        // A good result counts for the five minutes between two checks.
        microsoft.compliant.store(false, Ordering::Release);
        assert_eq!(on("sam", 303, laptop()), DeviceVerdict::Allow);
        assert_eq!(microsoft.requests(), 0);
        for kept in service.claim().unwrap().devices.results.values_mut() {
            kept.found.at -= 300;
        }
        let not_compliant = "the device LAPTOP-7 is not compliant in Entra ID";
        assert_eq!(on("sam", 304, laptop()), refused(not_compliant));
        // A bad one is looked up again at the next sign-in.
        microsoft.compliant.store(true, Ordering::Release);
        assert_eq!(on("sam", 305, laptop()), DeviceVerdict::Allow);
        let unlisted = format!("Entra ID has no device with the ID {OTHER}");
        assert_eq!(
            on("sam", 306, Presented::Device(id(OTHER))),
            refused(&unlisted)
        );

        let mut service = service.claim().unwrap();
        let expected = [without, not_compliant, &unlisted].map(|why| (why.to_owned(), false));
        assert_eq!(events(&service), expected);
        let results: Results =
            files::read_json(&dir.path().join(devicecheck::RESULTS_FILE)).unwrap();
        assert_eq!(results, service.devices.results);
        assert_eq!(results[&id(LAPTOP)].user.as_deref(), Some("sam"));
        let presented = Devices::read(&dir.path().join(devicecheck::SESSIONS_FILE)).unwrap();
        let mut session = service.control.sessions().unwrap()[1].clone();
        session.id = 305;
        assert_eq!(presented.of(&session), Some(&laptop()));
    }

    #[test]
    fn a_result_counts_for_24_hours_while_lookups_fail() {
        let microsoft = Microsoft::new();
        microsoft.working.store(false, Ordering::Release);
        let mut fixture = Fixture::new(|_admin| {});
        connect(&mut fixture.service, &microsoft, &["staff"]);
        let now = clock::now().unwrap();
        fixture.service.devices.results = Results::from([
            (id(LAPTOP), kept("LAPTOP-7", COMPLIANT, now - USED_FOR + 60)),
            (id(OTHER), kept("LAPTOP-8", COMPLIANT, now - USED_FOR - 1)),
        ]);
        let (_dir, service) = shared(fixture);
        let on = |device: &str| {
            verdict(
                &service,
                &sign_in("sam", 300, Presented::Device(id(device))),
            )
        };
        assert_eq!(on(LAPTOP), DeviceVerdict::Allow);
        let too_old = |why: &str| {
            refused(&format!(
                "the device {OTHER} could not be checked, and there is no result for it from the \
                 last 24 hours: {why}"
            ))
        };
        assert_eq!(on(OTHER), too_old(DOWN));
        service
            .claim()
            .unwrap()
            .devices
            .place
            .environment
            .remove(devicecheck::TENANT);
        assert_eq!(on(LAPTOP), DeviceVerdict::Allow);
        assert_eq!(
            on(OTHER),
            too_old(
                "the device check needs a tenant, a client ID and a client secret; not set: \
                 DEVICE_CHECK_TENANT"
            )
        );
        service.claim().unwrap().devices.place.environment.clear();
        assert_eq!(on(OTHER), too_old(NOT_SET));
    }

    #[test]
    fn a_check_that_cannot_run_is_no_verdict_and_an_undelivered_one_no_event() {
        let fixture = Fixture::new(|_admin| {});
        need(&fixture.service, &["staff"]);
        let (dir, service) = shared(fixture);
        let checked = |sign_in: &DeviceSignIn| {
            let mut delivered = None;
            let problem = check_device(&service, &public_agent(), sign_in, &mut |verdict| {
                delivered = Some(verdict.clone());
                Ok(())
            })
            .unwrap_err();
            assert_eq!(
                delivered,
                Some(DeviceVerdict::Unchecked {
                    problem: problem.clone()
                })
            );
            problem
        };
        let mut unnamed = sign_in("sam", 300, Presented::Nothing);
        unnamed.session = None;
        assert_eq!(checked(&unnamed), "ocserv gave the session no ID");
        let lost = check_device(
            &service,
            &public_agent(),
            &sign_in("sam", 300, Presented::Nothing),
            &mut |_verdict| Err("the session script ended".to_owned()),
        );
        assert_eq!(lost, Err("the session script ended".to_owned()));
        assert_eq!(events(&service.claim().unwrap()), []);
        let file = dir.path().join(devicecheck::NEEDS_FILE);
        fs::write(&file, "no JSON").unwrap();
        let problem = checked(&sign_in("sam", 300, Presented::Nothing));
        assert!(problem.contains(&file.display().to_string()), "{problem}");
    }

    #[test]
    fn a_session_ends_at_the_first_check_that_finds_its_device_not_compliant() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        connect(&mut fixture.service, &microsoft, &["staff"]);
        noted(&mut fixture, laptop());
        assert_eq!(pass(&mut fixture, MOMENT), passed(300));
        assert_eq!(microsoft.requests(), 2);
        microsoft.compliant.store(false, Ordering::Release);
        assert_eq!(pass(&mut fixture, MOMENT + 100), passed(200));
        assert_eq!(pass(&mut fixture, MOMENT + 290), passed(SHORTEST_WAIT));
        assert_eq!(microsoft.requests(), 0);
        assert_eq!(running(&mut fixture), [245, 246]);
        assert_eq!(pass(&mut fixture, MOMENT + 300), passed(300));
        assert_eq!(running(&mut fixture), [245]);
        assert_eq!(
            events(&fixture.service),
            [(
                "the device LAPTOP-7 is not compliant in Entra ID".to_owned(),
                true
            )]
        );
        let audit = fixture.audit();
        for part in [
            "\"device.refuse\"",
            "ended VPN session 246 of sam: the group staff needs a compliant device: the device \
             LAPTOP-7 is not compliant in Entra ID",
        ] {
            assert!(audit.contains(part), "{part}: {audit}");
        }
    }

    #[test]
    fn check_sessions_makes_a_pass_with_the_clocks_time() {
        let microsoft = Microsoft::new();
        microsoft.compliant.store(false, Ordering::Release);
        let mut fixture = Fixture::new(|_admin| {});
        connect(&mut fixture.service, &microsoft, &["staff"]);
        noted(&mut fixture, laptop());
        let (_dir, service) = shared(fixture);
        let made = check_sessions(&service, &public_agent()).unwrap();
        assert_eq!(made.failure, None);
        let mut service = service.claim().unwrap();
        let left = service.control.sessions().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].user, "alex");
        assert!(matches!(service.devices.last, Some((_at, Ok(1)))));
    }

    #[test]
    fn a_wake_has_the_devices_checked_at_once_and_the_checks_end_with_the_last_waker() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        connect(&mut fixture.service, &microsoft, &[]);
        noted(&mut fixture, Presented::Nothing);
        let (_dir, service) = shared(fixture);
        let service = &service;
        let (wake, woken) = mpsc::channel();
        std::thread::scope(|scope| {
            let checks = scope.spawn(move || keep_checking(service, &woken));
            // The first pass requests a token and tries the connection.
            for _request in 0..2 {
                microsoft.received.recv().unwrap();
            }
            need(&service.claim().unwrap(), &["staff"]);
            wake.send(()).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while service.claim().unwrap().control.sessions().unwrap().len() == 2 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the wake made no pass"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            drop(wake);
            checks.join().unwrap();
        });
    }

    #[test]
    fn a_session_whose_device_was_not_noted_ends_once_its_group_needs_one() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        connect(&mut fixture.service, &microsoft, &[]);
        pass(&mut fixture, MOMENT);
        assert_eq!(running(&mut fixture), [245, 246]);
        need(&fixture.service, &["staff"]);
        // The session script of a session still signing in checks its device.
        let mut server = crate::occtl::Fake::sample(0);
        server.sessions[1].state = "authenticating".to_owned();
        fixture.service.control = Box::new(server);
        pass(&mut fixture, MOMENT + 1);
        assert_eq!(running(&mut fixture), [245, 246]);
        fixture.service.control = Box::new(crate::occtl::Fake::sample(0));
        pass(&mut fixture, MOMENT + 2);
        assert_eq!(running(&mut fixture), [245]);
        assert_eq!(
            events(&fixture.service),
            [(
                "the session began before its device was noted".to_owned(),
                true
            )]
        );
    }

    #[test]
    fn lookups_that_begin_to_fail_alert_once_and_show_on_the_dashboard() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        choose(&mut fixture, &session, &csrf, &[Topic::Devices]);
        add_channel(&mut fixture, &session, &csrf, hook(1));
        connect(&mut fixture.service, &microsoft, &["staff"]);
        noted(&mut fixture, laptop());
        pass(&mut fixture, MOMENT);
        assert_eq!(fixture.service.device_concern(), None);

        microsoft.working.store(false, Ordering::Release);
        let failed = pass(&mut fixture, MOMENT + 300);
        assert_eq!(failed.failure.as_deref(), Some(DOWN));
        // The result from five minutes before is used.
        assert_eq!(running(&mut fixture), [245, 246]);
        assert_eq!(
            fixture.service.device_concern(),
            Some(Concern::DeviceCheckFailing {
                why: DOWN.to_owned()
            })
        );
        let messages = sent(&mut fixture, MOMENT + 300);
        assert_eq!(messages.len(), 1, "{messages:?}");
        for part in [
            "The device check cannot look devices up",
            "Results up to 24 hours old are used until it can",
            DOWN,
        ] {
            assert!(messages[0].contains(part), "{part}: {messages:?}");
        }
        assert_eq!(pass(&mut fixture, MOMENT + 600).failure, None);
        assert_eq!(sent(&mut fixture, MOMENT + 600), Vec::<String>::new());

        // A day after its last result the device is refused.
        let later = MOMENT + USED_FOR + 1;
        pass(&mut fixture, later);
        assert_eq!(running(&mut fixture), [245]);
        let messages = sent(&mut fixture, later);
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(messages[0].contains("sam"), "{messages:?}");
        assert!(messages[0].contains("Group staff"), "{messages:?}");

        microsoft.working.store(true, Ordering::Release);
        pass(&mut fixture, later + 300);
        assert_eq!(fixture.service.device_concern(), None);
    }

    #[test]
    fn a_pass_without_devices_shows_whether_the_connection_works() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        assert_eq!(pass(&mut fixture, MOMENT), passed(300));
        assert_eq!(fixture.service.devices.last, None);
        // riley, the group's one member, is not connected.
        need(&fixture.service, &["contractors"]);
        assert_eq!(pass(&mut fixture, MOMENT).failure.as_deref(), Some(NOT_SET));
        connect(&mut fixture.service, &microsoft, &["contractors"]);
        assert_eq!(pass(&mut fixture, MOMENT + 300), passed(300));
        assert_eq!(fixture.service.devices.last, Some((MOMENT + 300, Ok(0))));
        assert_eq!(microsoft.requests(), 2);
        pass(&mut fixture, MOMENT + 400);
        assert_eq!(microsoft.requests(), 0);
        assert_eq!(running(&mut fixture), [245, 246]);
    }

    #[test]
    fn a_replica_leaves_the_file_with_the_results_to_its_primary() {
        let microsoft = Microsoft::new();
        let mut replica = Fixture::new(|_admin| {});
        in_cluster(&mut replica, "beta");
        connect(&mut replica.service, &microsoft, &["staff"]);
        noted(&mut replica, laptop());
        pass(&mut replica, MOMENT);
        let file = replica.dir.path().join(devicecheck::RESULTS_FILE);
        assert!(!file.exists());
        let own = replica.service.devices.results.clone();
        assert_eq!(own.keys().collect::<Vec<_>>(), [&id(LAPTOP)]);
        let received = Results::from([
            (id(OTHER), kept("LAPTOP-8", COMPLIANT, MOMENT)),
            (id(LAPTOP), kept("LAPTOP-7", COMPLIANT, MOMENT - 1)),
        ]);
        files::write_private_json(&file, &received).unwrap();
        replica.service.devices.reread(MOMENT).unwrap();
        let results = &replica.service.devices.results;
        assert_eq!(results.len(), 2);
        assert_eq!(results[&id(LAPTOP)], own[&id(LAPTOP)]);
    }

    /// The lines of ocserv's configuration that name the devices' CA.
    fn named_ca(fixture: &Fixture) -> Vec<String> {
        let config = fs::read_to_string(&fixture.service.ocserv_config).unwrap();
        config
            .lines()
            .filter(|line| line.starts_with(CA_OPTION))
            .map(str::to_owned)
            .collect()
    }

    /// The first page of what the Device check tab shows.
    fn view(fixture: &mut Fixture, session: &str) -> DeviceCheckView {
        let request = Request::DeviceCheck {
            session: session.to_owned(),
            page: 0,
        };
        match fixture.service.handle(request, MOMENT) {
            Response::DeviceCheck { view } => *view,
            other => panic!("expected the Device check tab, got {other:?}"),
        }
    }

    fn set_ca(fixture: &mut Fixture, admin: (&str, &str), certificate: Option<&str>) -> Response {
        let request = Request::SetDeviceCa {
            session: admin.0.to_owned(),
            csrf: admin.1.to_owned(),
            certificate: certificate.map(str::to_owned),
        };
        fixture.service.handle(request, MOMENT)
    }

    fn invalid(response: Response) -> String {
        match response {
            Response::Invalid { message } => message,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn an_owner_sets_the_devices_ca_and_ocservs_configuration_names_it() {
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        let admin = (session.as_str(), csrf.as_str());
        let ca = fixture.dir.path().join(devicecheck::CA_FILE);
        assert_eq!(view(&mut fixture, &session).ca, None);
        let first = authority("Devices CA", true);
        assert_eq!(set_ca(&mut fixture, admin, Some(&first)), Response::Done);
        let line = format!("{CA_OPTION} = {}", ca.display());
        assert_eq!(named_ca(&fixture), std::slice::from_ref(&line));
        let shown = |fixture: &mut Fixture| {
            let ca = view(fixture, &session).ca.unwrap();
            assert!(ca.own && ca.named, "{ca:?}");
            let certificates = ca.certificates.unwrap();
            certificates
                .into_iter()
                .map(|facts| facts.subject)
                .collect::<Vec<_>>()
        };
        assert_eq!(shown(&mut fixture), ["Devices CA"]);
        for refused in [authority("LAPTOP-7", false), "no certificate".to_owned()] {
            invalid(set_ca(&mut fixture, admin, Some(&refused)));
        }
        assert_eq!(shown(&mut fixture), ["Devices CA"]);
        let both = format!("{first}{}", authority("Next devices CA", true));
        assert_eq!(set_ca(&mut fixture, admin, Some(&both)), Response::Done);
        assert_eq!(shown(&mut fixture), ["Devices CA", "Next devices CA"]);
        assert_eq!(named_ca(&fixture), [line]);

        need(&fixture.service, &["staff"]);
        assert_eq!(
            invalid(set_ca(&mut fixture, admin, None)),
            "the group staff needs a compliant device, which takes the devices' CA; turn that \
             off for the group first"
        );
        assert!(ca.exists());
        need(&fixture.service, &[]);
        assert_eq!(set_ca(&mut fixture, admin, None), Response::Done);
        assert!(!ca.exists());
        assert_eq!(named_ca(&fixture), Vec::<String>::new());
        assert_eq!(view(&mut fixture, &session).ca, None);
        let audit = fixture.audit();
        for part in [
            "set the devices' CA to Devices CA, Next devices CA",
            "removed the devices' CA",
        ] {
            assert!(audit.contains(part), "{part}: {audit}");
        }
    }

    #[test]
    fn a_ca_that_ocservs_configuration_names_itself_changes_only_there() {
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        let admin = (session.as_str(), csrf.as_str());
        let theirs = fixture.dir.path().join("their-devices.pem");
        fs::write(&theirs, authority("Their devices CA", true)).unwrap();
        let named = theirs.display().to_string();
        crate::host_config::set_option_in_file(
            &fixture.service.ocserv_config,
            CA_OPTION,
            std::slice::from_ref(&named),
        )
        .unwrap();
        let ca = view(&mut fixture, &session).ca.unwrap();
        assert!(!ca.own && ca.named, "{ca:?}");
        assert_eq!(ca.file, named);
        let own = authority("Devices CA", true);
        for change in [Some(own.as_str()), None] {
            assert_eq!(
                invalid(set_ca(&mut fixture, admin, change)),
                format!("ocserv's configuration names {named} as the devices' CA; change it there")
            );
        }
        assert!(!fixture.dir.path().join(devicecheck::CA_FILE).exists());
        assert_eq!(named_ca(&fixture), [format!("{CA_OPTION} = {named}")]);
    }

    #[test]
    fn a_replica_takes_up_its_primarys_devices_ca_results_and_groups() {
        let mut primary = Fixture::new(|_admin| {});
        in_cluster(&mut primary, "alpha");
        let mut replica = Fixture::new(|_admin| {});
        in_cluster(&mut replica, "beta");
        for fixture in [&mut primary, &mut replica] {
            let certs = fixture.dir.path().join("certs");
            fs::create_dir_all(&certs).unwrap();
            let ca = certs.join(devicecheck::CA_FILE);
            let mut builder = Builder::of(fixture);
            builder.inner.device_ca.clone_from(&ca);
            fixture.service.renderer = Box::new(builder);
            fixture.service.devices.place.ca = ca;
        }
        let (wake, woken) = mpsc::channel();
        replica.service.devices.place.wake = Some(wake);
        let (session, csrf, _scope) = signed_in(primary.login("alex", PASSWORD, LAN, MOMENT));
        let admin = (session.as_str(), csrf.as_str());

        let certificate = authority("Devices CA", true);
        assert_eq!(
            set_ca(&mut primary, admin, Some(&certificate)),
            Response::Done
        );
        need(&primary.service, &["staff"]);
        let results = Results::from([(id(LAPTOP), kept("LAPTOP-7", COMPLIANT, MOMENT))]);
        files::write_private_json(&primary.service.devices.place.results, &results).unwrap();
        pull(&mut replica, &mut primary, MOMENT);
        let ca = replica.service.devices.place.ca.clone();
        assert_eq!(
            fs::read_to_string(&ca).unwrap(),
            fs::read_to_string(&primary.service.devices.place.ca).unwrap()
        );
        assert_eq!(
            named_ca(&replica),
            [format!("{CA_OPTION} = {}", ca.display())]
        );
        assert_eq!(replica.service.devices.results, results);
        assert_eq!(woken.try_iter().count(), 1);

        need(&primary.service, &[]);
        assert_eq!(set_ca(&mut primary, admin, None), Response::Done);
        pull(&mut replica, &mut primary, MOMENT + 3);
        assert!(!ca.exists());
        assert_eq!(named_ca(&replica), Vec::<String>::new());
        assert_eq!(woken.try_iter().count(), 1);
    }

    #[test]
    fn the_keys_page_lists_the_devices_ca_with_its_end_or_its_problem() {
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        let admin = (session.as_str(), csrf.as_str());
        let listed = |fixture: &Fixture| {
            let config = ServerConfig::read(&fixture.service.ocserv_config).unwrap();
            let (certificates, _next) = fixture.service.certificate_entries(&config).unwrap();
            certificates
                .into_iter()
                .find(|entry| entry.slot == Slot::DeviceCa)
        };
        assert!(listed(&fixture).is_none());
        let ca = authority("Devices CA", true);
        assert_eq!(set_ca(&mut fixture, admin, Some(&ca)), Response::Done);
        let entry = listed(&fixture).unwrap();
        let file = fixture.dir.path().join(devicecheck::CA_FILE);
        assert_eq!(entry.path, file.display().to_string());
        assert!(entry.brought && entry.download.is_none());
        let facts = entry.facts.unwrap();
        assert_eq!(facts.subject, "Devices CA");
        assert_eq!(
            facts.not_after,
            clock::date_start("2030-01-01").unwrap(),
            "the dashboard warns before this"
        );
        fs::remove_file(&file).unwrap();
        let problem = listed(&fixture).unwrap().problem.unwrap();
        assert!(problem.starts_with("it cannot be read"), "{problem}");
    }

    /// The settings of the device check in the record of a server that has
    /// none of them set.
    const UNSET: &str = "DEVICE_CHECK_CLOUD\treload\tdefault\tworldwide\n\
                         DEVICE_CHECK_TENANT\treload\tdefault\t\n\
                         DEVICE_CHECK_CLIENT_ID\treload\tdefault\t\n\
                         DEVICE_CHECK_CLIENT_SECRET\treload\tdefault\t\n\
                         DEVICE_CHECK_MINUTES\treload\tdefault\t5\n";

    /// The fixture's builder of ocserv's configuration with the settings
    /// UNSET in its record, whose next `failures` builds fail.
    struct Builder {
        inner: server_settings::Fake,
        failures: usize,
        /// Whether the ocserv it builds for has the device CA's option.
        patched: bool,
    }

    impl Builder {
        fn of(fixture: &Fixture) -> Builder {
            record(fixture, UNSET);
            let at = |name: &str| fixture.dir.path().join(name);
            let start = server_settings::read_state(&fixture.service.settings.state).unwrap();
            Builder {
                inner: server_settings::Fake {
                    start: start.unwrap(),
                    config: at("rendered.conf"),
                    stored: fixture.service.settings.stored.clone(),
                    device_ca: at(devicecheck::CA_FILE),
                },
                failures: 0,
                patched: true,
            }
        }
    }

    impl Renderer for Builder {
        fn render(&mut self, config: &Path, state: &Path) -> Result<(), String> {
            if self.failures > 0 {
                self.failures -= 1;
                return Err("ocserv refused the configuration".to_owned());
            }
            self.inner.render(config, state)
        }

        fn has_option(&self, _option: &str) -> Result<bool, String> {
            Ok(self.patched)
        }
    }

    #[test]
    fn a_ca_ocserv_cannot_take_up_is_not_stored() {
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        let admin = (session.as_str(), csrf.as_str());
        let file = fixture.dir.path().join(devicecheck::CA_FILE);
        let first = authority("Devices CA", true);
        let builds = |fixture: &mut Fixture, failures: usize, patched: bool| {
            let mut builder = Builder::of(fixture);
            builder.failures = failures;
            builder.patched = patched;
            fixture.service.renderer = Box::new(builder);
        };
        builds(&mut fixture, 0, false);
        let refusal = invalid(set_ca(&mut fixture, admin, Some(&first)));
        assert!(refusal.contains("packages.ocpanel.app"), "{refusal}");
        assert!(!file.exists());

        let failed = "nothing was saved: ocserv refused the configuration";
        builds(&mut fixture, 1, true);
        assert_eq!(invalid(set_ca(&mut fixture, admin, Some(&first))), failed);
        assert!(!file.exists());
        assert_eq!(set_ca(&mut fixture, admin, Some(&first)), Response::Done);
        let stored = fs::read_to_string(&file).unwrap();
        let named = named_ca(&fixture);
        assert_eq!(named.len(), 1);
        for change in [Some(authority("Next devices CA", true)), None] {
            builds(&mut fixture, 1, true);
            let refusal = invalid(set_ca(&mut fixture, admin, change.as_deref()));
            assert_eq!(refusal, failed);
            assert_eq!(fs::read_to_string(&file).unwrap(), stored);
            assert_eq!(named_ca(&fixture), named);
        }
        builds(&mut fixture, 2, true);
        let refusal = invalid(set_ca(&mut fixture, admin, None));
        assert!(
            refusal.contains("the CA from before could not be put back"),
            "{refusal}"
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), stored);
    }

    #[test]
    fn a_group_can_need_a_device_once_the_connection_works_and_the_ca_is_named() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        let shown = |fixture: &mut Fixture| {
            let request = Request::DeviceNeed {
                session: session.clone(),
                group: "staff".to_owned(),
            };
            match fixture.service.handle(request, MOMENT) {
                Response::DeviceNeed { view } => view,
                other => panic!("expected whether the group needs a device, got {other:?}"),
            }
        };
        let set = |fixture: &mut Fixture, needed: bool| {
            let request = Request::SetDeviceNeed {
                session: session.clone(),
                csrf: csrf.clone(),
                group: "staff".to_owned(),
                needed,
            };
            fixture.service.handle(request, MOMENT)
        };
        let missing = |fixture: &mut Fixture, what: &str| {
            assert_eq!(
                shown(fixture),
                DeviceNeedView {
                    needed: false,
                    missing: Some(what.to_owned())
                }
            );
            assert_eq!(
                invalid(set(fixture, true)),
                format!("{what}, so no group can need a compliant device yet")
            );
        };
        missing(&mut fixture, NOT_SET);
        connect(&mut fixture.service, &microsoft, &[]);
        missing(
            &mut fixture,
            "the connection to Microsoft is not checked yet; try again in a moment",
        );
        microsoft.working.store(false, Ordering::Release);
        pass(&mut fixture, MOMENT);
        missing(
            &mut fixture,
            &format!("the last check of the connection to Microsoft failed: {DOWN}"),
        );
        microsoft.working.store(true, Ordering::Release);
        pass(&mut fixture, MOMENT + 300);
        missing(
            &mut fixture,
            "the CA of the devices' certificates is not set",
        );
        let ca = fixture.dir.path().join(devicecheck::CA_FILE);
        fs::write(&ca, authority("Devices CA", true)).unwrap();
        missing(
            &mut fixture,
            &format!(
                "ocserv's configuration has no line {CA_OPTION} = {}",
                ca.display()
            ),
        );
        fixture.service.apply_device_ca().unwrap();

        let (wake, woken) = mpsc::channel();
        fixture.service.devices.place.wake = Some(wake);
        for needed in [true, false] {
            assert_eq!(set(&mut fixture, needed), Response::Done);
            assert_eq!(set(&mut fixture, needed), Response::Done);
            assert_eq!(
                shown(&mut fixture),
                DeviceNeedView {
                    needed,
                    missing: None
                }
            );
            assert_eq!(woken.try_iter().count(), 1);
        }
        let audit = fixture.audit();
        for detail in [
            "the members of the group staff need a compliant device",
            "the members of the group staff no longer need a compliant device",
        ] {
            assert_eq!(audit.matches(detail).count(), 1, "{detail}: {audit}");
        }
    }

    #[test]
    fn who_may_see_and_set_what_follows_the_admins_role() {
        for role in [Role::Operator, Role::Viewer] {
            let mut fixture = Fixture::new(|admin| admin.role = role);
            let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
            let mut reply = |request| fixture.service.handle(request, MOMENT);
            let group = || "staff".to_owned();
            assert!(matches!(
                reply(Request::DeviceNeed {
                    session: session.clone(),
                    group: group(),
                }),
                Response::DeviceNeed { .. }
            ));
            let refusal = invalid(reply(Request::SetDeviceNeed {
                session: session.clone(),
                csrf: csrf.clone(),
                group: group(),
                needed: true,
            }));
            // An operator is refused only for what is not set up yet.
            assert_eq!(
                refusal.starts_with(NOT_SET),
                matches!(role, Role::Operator),
                "{refusal}"
            );
            for request in [
                Request::DeviceCheck {
                    session: session.clone(),
                    page: 0,
                },
                Request::CheckDevices {
                    session: session.clone(),
                    csrf: csrf.clone(),
                },
                Request::SetDeviceCa {
                    session: session.clone(),
                    csrf: csrf.clone(),
                    certificate: None,
                },
            ] {
                let refusal = invalid(reply(request));
                assert!(refusal.contains("only owners"), "{refusal}");
            }
        }
    }

    #[test]
    fn the_connection_is_saved_as_a_whole_and_kept_while_a_group_needs_it() {
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        fixture.service.renderer = Box::new(Builder::of(&fixture));
        let (wake, woken) = mpsc::channel();
        fixture.service.devices.place.wake = Some(wake);
        let save = |fixture: &mut Fixture, values: &[(&str, &str)]| {
            change_settings(fixture, &session, &csrf, values)
        };
        let saved = Response::ServerSettingsSaved {
            effect: SettingsEffect::AtOnce,
        };
        assert_eq!(
            invalid(save(
                &mut fixture,
                &[(devicecheck::TENANT, "contoso.example")]
            )),
            "the device check needs a tenant, a client ID and a client secret; not set: \
             DEVICE_CHECK_CLIENT_ID, DEVICE_CHECK_CLIENT_SECRET"
        );
        assert_eq!(woken.try_iter().count(), 0);
        assert_eq!(
            save(
                &mut fixture,
                &[
                    (devicecheck::CLOUD, "us-gov-high"),
                    (devicecheck::TENANT, "contoso.example"),
                    (devicecheck::CLIENT_ID, "client-1"),
                    (devicecheck::CLIENT_SECRET, "s3cret-value"),
                ]
            ),
            saved
        );
        assert_eq!(woken.try_iter().count(), 1);
        let setup = fixture.service.device_setup().unwrap().unwrap();
        assert_eq!(setup.tenant, "contoso.example");
        assert_eq!(setup.endpoints.graph, "https://graph.microsoft.us");
        assert_eq!(fixture.service.device_interval(), Ok(300));
        assert_eq!(save(&mut fixture, &[(devicecheck::MINUTES, "30")]), saved);
        assert_eq!(fixture.service.device_interval(), Ok(1800));
        let too_long = invalid(save(&mut fixture, &[(devicecheck::MINUTES, "1441")]));
        assert!(too_long.contains("from 1 to 1440"), "{too_long}");

        let cleared = [(devicecheck::TENANT, ""), (devicecheck::CLIENT_ID, "")];
        need(&fixture.service, &["staff"]);
        assert_eq!(
            invalid(save(&mut fixture, &cleared)),
            "the group staff needs a compliant device, which takes the connection to Microsoft; \
             turn that off for the group first"
        );
        need(&fixture.service, &[]);
        assert_eq!(save(&mut fixture, &cleared), saved);
        assert_eq!(fixture.service.device_setup(), Ok(None));
        let stored = fs::read_to_string(&fixture.service.settings.stored).unwrap();
        assert!(!stored.contains("s3cret-value"), "{stored}");
        assert!(!fixture.audit().contains("s3cret-value"));
    }

    #[test]
    fn owners_see_the_devices_with_those_not_compliant_first() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        let (session, _csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        let unset = view(&mut fixture, &session);
        assert_eq!(unset.unset.as_deref(), Some(NOT_SET));
        assert_eq!((unset.total, unset.page, unset.pages), (0, 0, 1));
        connect(&mut fixture.service, &microsoft, &["staff"]);
        noted(&mut fixture, laptop());
        let numbered =
            |number: usize| id(&format!("00000000-0000-0000-0000-0000000000{number:02}"));
        let mut results: Results = (0..51)
            .map(|number| {
                let name = format!("PC-{number:02}");
                (numbered(number), kept(&name, COMPLIANT, MOMENT - 60))
            })
            .collect();
        results.insert(id(OTHER), kept("", Standing::Missing, MOMENT - 60));
        results.insert(
            id(LAPTOP),
            kept("laptop-7", Standing::NotCompliant, MOMENT - 60),
        );
        results.insert(numbered(99), kept("OLD", COMPLIANT, MOMENT - USED_FOR - 1));
        fixture.service.devices.results = results;
        let page_at = |fixture: &mut Fixture, page: usize| {
            let request = Request::DeviceCheck {
                session: session.clone(),
                page,
            };
            match fixture.service.handle(request, MOMENT) {
                Response::DeviceCheck { view } => *view,
                other => panic!("expected the Device check tab, got {other:?}"),
            }
        };
        let first = page_at(&mut fixture, 0);
        assert_eq!(first.unset, None);
        assert_eq!((first.total, first.not_compliant), (53, 2));
        assert_eq!((first.page, first.pages, first.devices.len()), (0, 2, 50));
        assert_eq!(first.groups, ["staff"]);
        assert_eq!((first.minutes, first.last), (5, None));
        assert!(!first.unsupported);
        let row = |seen: &SeenDevice| (seen.id.clone(), seen.compliant, seen.connected);
        assert_eq!(
            first.devices[..3].iter().map(row).collect::<Vec<_>>(),
            [
                (id(OTHER), false, false),
                (id(LAPTOP), false, true),
                (numbered(0), true, false),
            ]
        );
        let last = page_at(&mut fixture, 9);
        assert_eq!((last.page, last.devices.len()), (1, 3));
        assert_eq!(last.devices[2].id, numbered(50));
        fixture
            .service
            .note_presented(&sign_in("alex", 245, Presented::Unsupported), MOMENT)
            .unwrap();
        assert!(page_at(&mut fixture, 0).unsupported);

        let sessions = match fixture.service.handle(
            Request::ListSessions {
                session: session.clone(),
            },
            MOMENT,
        ) {
            Response::Sessions { sessions, .. } => sessions,
            other => panic!("expected the sessions, got {other:?}"),
        };
        assert_eq!(sessions[0].device, None);
        assert_eq!(
            sessions[1].device,
            Some(SessionDevice {
                name: "laptop-7".to_owned(),
                compliant: Some(false),
            })
        );
    }

    #[test]
    fn an_owner_checks_the_devices_now() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        let check = |fixture: &mut Fixture| {
            let request = Request::CheckDevices {
                session: session.clone(),
                csrf: csrf.clone(),
            };
            fixture.service.handle(request, MOMENT)
        };
        assert_eq!(invalid(check(&mut fixture)), NOT_SET);
        connect(&mut fixture.service, &microsoft, &["staff"]);
        noted(&mut fixture, laptop());
        assert_eq!(check(&mut fixture), Response::Done);
        assert_eq!(fixture.service.devices.last, Some((MOMENT, Ok(1))));
        assert_eq!(running(&mut fixture), [245, 246]);
        microsoft.working.store(false, Ordering::Release);
        assert_eq!(invalid(check(&mut fixture)), DOWN);
        microsoft.working.store(true, Ordering::Release);
        microsoft.compliant.store(false, Ordering::Release);
        assert_eq!(check(&mut fixture), Response::Done);
        assert_eq!(running(&mut fixture), [245]);
        assert_eq!(check(&mut fixture), Response::Done);
        let audit = fixture.audit();
        for detail in [
            "looked 1 device up",
            DOWN,
            "checked the connection to Microsoft",
        ] {
            assert!(audit.contains(detail), "{detail}: {audit}");
        }
    }
}
