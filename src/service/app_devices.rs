//! The device check on the user portal's apps. An app that needs a compliant
//! device opens in a portal session whose browser was found to run on one
//! that is connected to the VPN. A browser shows the portal no certificate,
//! so a page at the server's own address inside the VPN finds out its
//! device: the address the browser comes there from is one VPN session's,
//! whose client presented the device's certificate. The browser then takes
//! a proof back to the portal, good in its own portal session alone, so a
//! link to that page made for one sign-in tells nothing about another's.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use super::*;
use crate::app_hosts::Refused;
use crate::appchecks::Checks;
use crate::catalog::{Catalog, Entry};
use crate::devicecheck::{self, DeviceId, Presented};
use crate::protocol::{DeviceStep, TunnelEnd};

/// The audit action of finding out which device a portal user's browser runs
/// on.
const FIND: &str = "portal.device";

/// Each entry of `catalog` that needs a compliant device, by its kind and
/// name, and its title.
fn on_devices<T: Entry>(catalog: &Catalog<T>) -> Vec<(String, String)> {
    catalog
        .all()
        .iter()
        .filter(|(_name, entry)| entry.checks().device)
        .map(|(name, entry)| (format!("the {} {name}", T::KIND), entry.title().to_owned()))
        .collect()
}

/// The server's own address in the tunnel of `vpn`, IPv4 before IPv6; none
/// when occtl lists none.
fn tunnel_end(vpn: &VpnSession) -> Result<Option<IpAddr>, String> {
    [&vpn.server_ipv4, &vpn.server_ipv6]
        .into_iter()
        .flatten()
        .next()
        .map(|text| {
            text.parse::<IpAddr>().map_err(|error| {
                format!("occtl gave '{text}' as the server's address in a tunnel: {error}")
            })
        })
        .transpose()
}

/// The session in `sessions` whose client has the address `from` in the VPN.
fn session_from(sessions: &[VpnSession], from: IpAddr) -> Result<Option<&VpnSession>, String> {
    let id = vpn_session_at(sessions, from)?;
    Ok(sessions.iter().find(|vpn| Some(vpn.id) == id))
}

impl Service {
    /// The apps in the user portal that need a compliant device, each by its
    /// kind and name, as in "the web app wiki", and its title.
    pub(super) fn apps_on_devices(&self) -> Vec<(String, String)> {
        let mut found = on_devices(&self.web_apps);
        found.extend(on_devices(&self.ssh_hosts));
        found.extend(on_devices(&self.vnc_desktops));
        found.extend(on_devices(&self.rdp_desktops));
        found.extend(on_devices(&self.file_shares));
        found.extend(on_devices(&self.oidc_clients));
        found
    }

    /// Whether the page inside the VPN that finds out users' devices is
    /// served: while an app needs a compliant device.
    pub(crate) fn finds_devices(&self) -> bool {
        !self.apps_on_devices().is_empty()
    }

    /// Checks that an entry of `catalog` with the new checks `checks` gets a
    /// need for a compliant device only once the device check is set up. One
    /// called `was`, which had the need before, keeps it. The page inside the
    /// VPN opens with the first such entry, so a new need has the helper look
    /// at once at what the web process serves, once this request ends.
    pub(super) fn check_device_set_up<T: Entry>(
        &self,
        catalog: &Catalog<T>,
        was: Option<&str>,
        checks: &Checks,
    ) -> Result<(), String> {
        let had = was
            .and_then(|old| catalog.get(old))
            .is_some_and(|entry| entry.checks().device);
        if !checks.device || had {
            return Ok(());
        }
        match self.device_missing()? {
            Some(missing) => Err(format!(
                "{missing}, so no app can need a compliant device yet"
            )),
            None => {
                self.wake_launch();
                Ok(())
            }
        }
    }

    /// The connected VPN sessions, of `user` alone when one is given.
    fn connected_sessions(&mut self, user: Option<&str>) -> Result<Vec<VpnSession>, String> {
        let mut sessions = self.vpn_sessions()?;
        sessions.retain(|vpn| vpn.state == "connected" && user.is_none_or(|user| vpn.user == user));
        Ok(sessions)
    }

    /// The device that the client of `vpn` presented, when Entra ID lists it
    /// as compliant at `now`; or else why it will not do.
    fn compliant_device(&self, vpn: &VpnSession, now: u64) -> Result<DeviceId, String> {
        let Some(presented) = self.devices.presented.of(vpn) else {
            return Err(
                "the VPN connection began before its device was noted; connect again".to_owned(),
            );
        };
        let device = presented.device()?;
        let failure = self.device_failure();
        if failure.is_none() && !self.is_looked_up(device, now) {
            self.wake_devices();
            return Err(format!(
                "the device {device} is being looked up in Entra ID; try again in a moment"
            ));
        }
        match self.device_refusal(device, failure, now) {
            None => Ok(device.clone()),
            Some(reason) => Err(reason),
        }
    }

    /// Why an app that needs a compliant device does not open at `now` in the
    /// portal session `session`, as its user is told it; none when it opens:
    /// the browser was found to run on a device that is connected to the VPN
    /// and that Entra ID lists as compliant.
    pub(super) fn device_lacking(
        &mut self,
        session: &SessionDigest,
        now: u64,
    ) -> Result<Option<String>, String> {
        let Some(portal) = self.portal_sessions.peek(session, now) else {
            return Ok(Some("the sign-in to the portal has ended".to_owned()));
        };
        let reason = match &portal.device {
            None => Some("which device this browser runs on is not known yet".to_owned()),
            Some(device) => {
                let connected = self
                    .connected_sessions(Some(&portal.user))?
                    .iter()
                    .any(|vpn| {
                        matches!(
                            self.devices.presented.of(vpn),
                            Some(Presented::Device(presented)) if presented == device
                        )
                    });
                match connected {
                    true => self.device_refusal(device, self.device_failure(), now),
                    false => Some(format!(
                        "the device {} is not connected to the VPN",
                        self.device_name(device, now)
                    )),
                }
            }
        };
        Ok(reason.map(|reason| format!("it opens only on a compliant device, and {reason}")))
    }

    /// The portal's page before an app titled `title`, which needs a
    /// compliant device, opens for `session`, whose token is `token`; none
    /// when it opens. A request that came through the VPN, as its address
    /// `from` shows, tells the browser's device by itself.
    pub(super) fn device_page(
        &mut self,
        token: &str,
        session: &PortalSession,
        title: &str,
        from: IpAddr,
        now: u64,
    ) -> Result<Option<PortalResponse>, String> {
        if self
            .device_lacking(&crate::secret::digest(token), now)?
            .is_none()
        {
            return Ok(None);
        }
        let connected = self.connected_sessions(Some(&session.user))?;
        let through = session_from(&connected, from)?;
        let step = match through.map(|vpn| self.compliant_device(vpn, now)) {
            Some(Ok(device)) => {
                self.keep_device(token, session, device, now)?;
                return Ok(None);
            }
            Some(Err(reason)) => DeviceStep::Refused {
                reasons: vec![reason],
                minutes: self.setting(devicecheck::minutes)?,
            },
            None => self.device_step(&connected, now)?,
        };
        Ok(Some(PortalResponse::DevicePage {
            user: session.user.clone(),
            csrf: session.csrf.clone(),
            title: title.to_owned(),
            step,
        }))
    }

    /// What a user whose VPN sessions `connected` are does next, on a browser
    /// that runs on one of their devices or on another.
    fn device_step(&self, connected: &[VpnSession], now: u64) -> Result<DeviceStep, String> {
        let mut tunnels: BTreeMap<IpAddr, BTreeSet<String>> = BTreeMap::new();
        let mut reasons = BTreeSet::new();
        for vpn in connected {
            match (self.compliant_device(vpn, now), tunnel_end(vpn)?) {
                (Ok(device), Some(at)) => {
                    let names = tunnels.entry(at).or_default();
                    names.insert(self.device_name(&device, now));
                }
                (Ok(device), None) => {
                    reasons.insert(format!(
                        "the VPN server lists no address of its own for the device {}",
                        self.device_name(&device, now)
                    ));
                }
                (Err(reason), _) => {
                    reasons.insert(reason);
                }
            }
        }
        Ok(match (tunnels.is_empty(), reasons.is_empty()) {
            (false, _) => DeviceStep::Find {
                tunnels: tunnels
                    .into_iter()
                    .map(|(at, devices)| TunnelEnd {
                        at,
                        devices: devices.into_iter().collect(),
                    })
                    .collect(),
            },
            (true, false) => DeviceStep::Refused {
                reasons: reasons.into_iter().collect(),
                minutes: self.setting(devicecheck::minutes)?,
            },
            (true, true) => DeviceStep::Connect,
        })
    }

    /// The address of the page inside the VPN, at the server's address `at`
    /// in a tunnel of the user's, that finds out which device the browser of
    /// the portal session `token` runs on. It sends the browser back to
    /// `page`.
    pub(super) fn portal_device_link(
        &mut self,
        token: &str,
        csrf: &str,
        at: IpAddr,
        page: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let session = match self.portal_checked(token, csrf, now) {
            Some(session) if matches!(session.scope, PortalScope::Full) => session,
            Some(_) | None => return Ok(PortalResponse::Denied),
        };
        let connected = self.connected_sessions(Some(&session.user))?;
        let ends: Vec<Option<IpAddr>> =
            connected.iter().map(tunnel_end).collect::<Result<_, _>>()?;
        if !ends.contains(&Some(at)) {
            return Ok(PortalResponse::Invalid {
                message: "that device is no longer connected to the VPN".to_owned(),
            });
        }
        let origin = match &self.devices.place.step {
            Some(StepAt::Port(port)) => format!("http://{}", SocketAddr::new(at, *port)),
            #[cfg(any(test, debug_assertions))]
            Some(StepAt::Origin(origin)) => origin.clone(),
            None => {
                return Err("a portal user's device was looked for with the portal off".to_owned());
            }
        };
        let code = self
            .app_sign_ins
            .device_step(&crate::secret::digest(token), page, now);
        Ok(PortalResponse::DeviceLink {
            url: format!(
                "{origin}{}{code}?page={}",
                devicecheck::STEP_PATH,
                crate::oidcprovider::encode(page)
            ),
        })
    }

    /// The device of a browser that came from `from`, its address in the
    /// VPN, to the page inside the VPN with `code`, and the proof of it for
    /// the portal session the code was made for. The browser goes back to
    /// `page`, which the code was made for too.
    pub(super) fn portal_device_step(
        &mut self,
        code: &str,
        page: &str,
        from: IpAddr,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let digest = match self.app_sign_ins.step_for(code, page, now) {
            Ok(session) => session,
            Err(Refused::Expired) => return Ok(PortalResponse::Expired),
            Err(Refused::NotBase64(_) | Refused::WrongLength(_) | Refused::Forged) => {
                return Ok(PortalResponse::Denied);
            }
        };
        let Some(session) = self.portal_sessions.peek(&digest, now) else {
            return Ok(PortalResponse::Expired);
        };
        let connected = self.connected_sessions(None)?;
        let found = match session_from(&connected, from)? {
            None => Err("the request did not come through the VPN".to_owned()),
            Some(vpn) if vpn.user != session.user => Err(format!(
                "this device is connected to the VPN as {}, not as {}",
                vpn.user, session.user
            )),
            Some(vpn) => self.compliant_device(vpn, now),
        };
        match found {
            Ok(device) => Ok(PortalResponse::DeviceFound {
                proof: self.app_sign_ins.device_proof(&digest, &device, now),
                device,
            }),
            Err(message) => {
                self.audit.record(
                    now,
                    &session.user,
                    &from.to_string(),
                    FIND,
                    Outcome::Denied,
                    &message,
                )?;
                Ok(PortalResponse::Invalid { message })
            }
        }
    }

    /// Keeps `device` as the one the browser of the portal session `token`
    /// runs on, when `proof` proves it for that session.
    pub(super) fn portal_device_proof(
        &mut self,
        token: &str,
        device: DeviceId,
        proof: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let session = match self.portal_sessions.touch(token, now) {
            Some(session) if matches!(session.scope, PortalScope::Full) => session,
            Some(_) | None => return Ok(PortalResponse::Denied),
        };
        let problem = match self.app_sign_ins.proven(proof, &device, now) {
            Ok(proven) if proven == crate::secret::digest(token) => None,
            Ok(_another) => Some("the device was checked for another sign-in; check it again"),
            Err(Refused::Expired) => Some("the check of the device took too long; try again"),
            Err(Refused::NotBase64(_) | Refused::WrongLength(_) | Refused::Forged) => {
                Some("the device could not be checked; try again")
            }
        };
        if let Some(problem) = problem {
            return Ok(PortalResponse::Invalid {
                message: problem.to_owned(),
            });
        }
        self.keep_device(token, &session, device, now)?;
        Ok(PortalResponse::Done)
    }

    /// Keeps `device` as the one the browser of `session`, whose token is
    /// `token`, runs on, and audits a new one.
    fn keep_device(
        &mut self,
        token: &str,
        session: &PortalSession,
        device: DeviceId,
        now: u64,
    ) -> Result<(), String> {
        if session.device.as_ref() == Some(&device) {
            return Ok(());
        }
        let detail = format!(
            "found that the user's browser runs on the device {} ({device})",
            self.device_name(&device, now)
        );
        self.portal_sessions
            .found_on(&crate::secret::digest(token), device);
        self.audit.record(
            now,
            &session.user,
            &session.from.to_string(),
            FIND,
            Outcome::Allowed,
            &detail,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;

    use super::*;
    use crate::devicecheck::tests::{authority, id};
    use crate::occtl::Fake;
    use crate::protocol::Visit;
    use crate::service::device_check::tests::{
        COMPLIANT, DOWN, LAPTOP, Microsoft, OTHER, connect, kept, know, laptop, noted_in, pass,
    };
    use crate::service::tests::{
        APP_KINDS, Fixture, MOMENT, connects, grafana_exchange, grafana_gets_no_new_tokens,
        grafana_sign_in, grafana_user_info, invalid, portal_at, portal_password_session, put_app,
        put_grafana, save_app, sent_to_grafana, visit_app,
    };

    /// sam's VPN session in the sample, and that of a second device of
    /// theirs.
    const FIRST: u64 = 246;
    const SECOND: u64 = 300;

    /// The addresses in the VPN of sam's laptop and of alex's.
    const SAMS: &str = "192.168.255.3";
    const ALEXS: &str = "192.168.255.2";

    /// The server's own address in their tunnels.
    const SERVER: &str = "192.168.255.1";

    /// The public address sam connects to the VPN from.
    const OUTSIDE: &str = "198.51.100.7";

    /// The portal's page a browser comes back to from the page inside the
    /// VPN.
    const PAGE: &str = "https://vpn.example.com:8444/confirm/device?to=/ssh/build/";

    /// The checks of an app that needs a compliant device.
    fn on_a_device() -> Checks {
        Checks {
            device: true,
            ..Checks::default()
        }
    }

    /// Sets the device check up with `microsoft`, so that apps can need a
    /// compliant device, while sam is connected to the VPN from their laptop.
    fn set_up(fixture: &mut Fixture, microsoft: &Microsoft) {
        connect(&mut fixture.service, microsoft, &[]);
        noted_in(fixture, FIRST, laptop());
        pass(fixture, MOMENT);
        let ca = fixture.dir.path().join(devicecheck::CA_FILE);
        fs::write(&ca, authority("Devices CA", true)).unwrap();
        fixture.service.apply_device_ca().unwrap();
    }

    /// The portal's page before `app` opens, at `now`, for a browser at
    /// `from` in the portal session `session`.
    fn page_at(
        fixture: &mut Fixture,
        session: &str,
        app: &str,
        from: &str,
        now: u64,
    ) -> PortalResponse {
        let request = PortalRequest::ConfirmPage {
            session: session.to_owned(),
            app: app.to_owned(),
            from: from.parse().unwrap(),
        };
        portal_at(fixture, request, now)
    }

    /// What that page has the user do before the SSH host `build` opens.
    fn step_at(fixture: &mut Fixture, session: &str, from: &str, now: u64) -> DeviceStep {
        match page_at(fixture, session, "ssh/build", from, now) {
            PortalResponse::DevicePage { title, step, .. } => {
                assert_eq!(title, "Build server");
                step
            }
            other => panic!("expected the page for the device, got {other:?}"),
        }
    }

    /// The reply to the portal session `session` with the token `csrf` when
    /// it asks at `now` for the page inside the VPN at `at`.
    fn link(
        fixture: &mut Fixture,
        (session, csrf): (&str, &str),
        at: &str,
        now: u64,
    ) -> PortalResponse {
        let request = PortalRequest::DeviceLink {
            session: session.to_owned(),
            csrf: csrf.to_owned(),
            at: at.parse().unwrap(),
            page: PAGE.to_owned(),
        };
        portal_at(fixture, request, now)
    }

    /// The code in the address `reply` gives, which is at `origin` and leads
    /// back to [`PAGE`].
    fn code_at(origin: &str, reply: &PortalResponse) -> String {
        let PortalResponse::DeviceLink { url } = reply else {
            panic!("expected the page inside the VPN, got {reply:?}");
        };
        let (code, query) = url
            .strip_prefix(&format!("{origin}/device/"))
            .and_then(|rest| rest.split_once('?'))
            .unwrap_or_else(|| panic!("{url} is not at {origin}"));
        let page = "page=https%3A%2F%2Fvpn.example.com%3A8444%2Fconfirm%2Fdevice%3Fto%3D%2Fssh\
                    %2Fbuild%2F";
        assert_eq!(query, page);
        code.to_owned()
    }

    /// The code sam's portal session `own` gets for the page inside the VPN.
    fn code_for(fixture: &mut Fixture, own: (&str, &str), now: u64) -> String {
        let reply = link(fixture, own, SERVER, now);
        code_at("http://192.168.255.1:8444", &reply)
    }

    /// The reply at `now` to a browser that comes from `from` to the page
    /// inside the VPN with `code`, to go back to `page`.
    fn arrive(
        fixture: &mut Fixture,
        code: &str,
        page: &str,
        from: &str,
        now: u64,
    ) -> PortalResponse {
        let request = PortalRequest::DeviceStep {
            code: code.to_owned(),
            page: page.to_owned(),
            from: from.parse().unwrap(),
        };
        portal_at(fixture, request, now)
    }

    /// The proof of sam's laptop that their browser gets there for the
    /// portal session `own`.
    fn proof_of_laptop(fixture: &mut Fixture, own: (&str, &str), now: u64) -> String {
        let code = code_for(fixture, own, now);
        match arrive(fixture, &code, PAGE, SAMS, now) {
            PortalResponse::DeviceFound { device, proof } => {
                assert_eq!(device, id(LAPTOP));
                proof
            }
            other => panic!("the laptop was not found: {other:?}"),
        }
    }

    /// The reply at `now` when a browser comes back to the portal session
    /// `session` with `device` and `proof`.
    fn come_back(
        fixture: &mut Fixture,
        session: &str,
        device: &str,
        proof: &str,
        now: u64,
    ) -> PortalResponse {
        let request = PortalRequest::DeviceProof {
            session: session.to_owned(),
            device: id(device),
            proof: proof.to_owned(),
        };
        portal_at(fixture, request, now)
    }

    #[test]
    fn an_app_can_need_a_device_once_the_check_is_set_up_and_keeps_the_need_after() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        let not_set = Response::Invalid {
            message: "the connection to Microsoft is not set, so no app can need a compliant \
                      device yet"
                .to_owned(),
        };
        for key in APP_KINDS {
            let saved = save_app(&mut fixture, key, None, on_a_device());
            assert_eq!(saved, not_set, "{key}");
        }
        assert!(!fixture.service.finds_devices());

        set_up(&mut fixture, &microsoft);
        let (wake, woken) = mpsc::channel();
        fixture.service.launch_wake = Some(wake);
        for key in APP_KINDS {
            put_app(&mut fixture, key, on_a_device());
            assert!(woken.try_iter().count() > 0, "{key}");
        }
        assert!(fixture.service.finds_devices());

        fixture.service.devices.place.environment.clear();
        assert_eq!(
            fixture.service.device_problem(&BTreeMap::new()),
            Ok(Some(
                "the web app build needs a compliant device, which takes the connection to \
                 Microsoft; turn that off for the app first"
                    .to_owned()
            ))
        );
        let was = Some("build");
        for key in APP_KINDS {
            for checks in [on_a_device(), Checks::default()] {
                let saved = save_app(&mut fixture, key, was, checks);
                assert_eq!(saved, Response::Done, "{key}");
            }
            let saved = save_app(&mut fixture, key, was, on_a_device());
            assert_eq!(saved, not_set, "{key}");
        }
        assert!(!fixture.service.finds_devices());
    }

    #[test]
    fn an_app_opens_on_a_compliant_device_and_closes_once_it_is_none_any_longer() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        set_up(&mut fixture, &microsoft);
        for key in APP_KINDS {
            put_app(&mut fixture, key, on_a_device());
        }
        let (session, csrf) = portal_password_session(&mut fixture, "sam");
        let own = (session.as_str(), csrf.as_str());
        // Every app opens and stays open, or for `lacking` none does.
        let apps = |fixture: &mut Fixture, now: u64, lacking: Option<&str>| {
            for key in APP_KINDS {
                let [opened, used] = [Visit::Opening, Visit::Open { active: true }]
                    .map(|visit| visit_app(fixture, key, &session, visit, now));
                match lacking {
                    None => {
                        assert!(connects(&opened), "{key}: {opened:?}");
                        assert!(connects(&used), "{key}: {used:?}");
                    }
                    Some(lacking) => {
                        let reason = format!("it opens only on a compliant device, and {lacking}");
                        assert_eq!(opened, PortalResponse::Confirm, "{key}");
                        assert_eq!(used, PortalResponse::Unreachable { reason }, "{key}");
                    }
                }
            }
        };
        let mut now = MOMENT;
        let unknown = "which device this browser runs on is not known yet";
        apps(&mut fixture, now, Some(unknown));
        assert_eq!(
            step_at(&mut fixture, &session, OUTSIDE, now),
            DeviceStep::Find {
                tunnels: vec![TunnelEnd {
                    at: SERVER.parse().unwrap(),
                    devices: vec!["LAPTOP-7".to_owned()],
                }]
            }
        );
        let proof = proof_of_laptop(&mut fixture, own, now);
        assert_eq!(
            come_back(&mut fixture, &session, LAPTOP, &proof, now),
            PortalResponse::Done
        );
        assert_eq!(
            page_at(&mut fixture, &session, "ssh/build", OUTSIDE, now),
            PortalResponse::Done
        );
        apps(&mut fixture, now, None);

        now += 300;
        microsoft.compliant.store(false, Ordering::Release);
        pass(&mut fixture, now);
        let not_compliant = "the device LAPTOP-7 is not compliant in Entra ID";
        apps(&mut fixture, now, Some(not_compliant));
        assert_eq!(
            step_at(&mut fixture, &session, OUTSIDE, now),
            DeviceStep::Refused {
                reasons: vec![not_compliant.to_owned()],
                minutes: 5,
            }
        );

        now += 300;
        microsoft.compliant.store(true, Ordering::Release);
        pass(&mut fixture, now);
        apps(&mut fixture, now, None);
        assert!(fixture.service.control.end_session(FIRST).unwrap());
        let gone = "the device LAPTOP-7 is not connected to the VPN";
        apps(&mut fixture, now, Some(gone));
        assert_eq!(
            step_at(&mut fixture, &session, OUTSIDE, now),
            DeviceStep::Connect
        );

        let audit = fixture.audit();
        let found = format!("found that the user's browser runs on the device LAPTOP-7 ({LAPTOP})");
        assert_eq!(audit.matches(&found).count(), 1, "{audit}");
        assert!(audit.contains("\"portal.device\""), "{audit}");
    }

    #[test]
    fn a_browser_that_comes_through_the_vpn_is_on_a_known_device_at_once() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        set_up(&mut fixture, &microsoft);
        let checks = Checks {
            confirm: Some(15),
            ..on_a_device()
        };
        put_app(&mut fixture, "ssh", checks);
        let (session, _csrf) = portal_password_session(&mut fixture, "sam");
        // alex's address says nothing about a device of sam's.
        for from in [OUTSIDE, ALEXS] {
            let step = step_at(&mut fixture, &session, from, MOMENT);
            assert!(matches!(step, DeviceStep::Find { .. }), "{from}: {step:?}");
        }
        for from in [SAMS, OUTSIDE] {
            let page = page_at(&mut fixture, &session, "ssh/build", from, MOMENT);
            assert!(
                matches!(page, PortalResponse::ConfirmPage { minutes: 15, .. }),
                "{from}: {page:?}"
            );
        }
        let opened = visit_app(&mut fixture, "ssh", &session, Visit::Opening, MOMENT);
        assert_eq!(opened, PortalResponse::Confirm, "it needs a code too");
    }

    #[test]
    fn a_user_is_told_why_none_of_their_devices_will_do() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        set_up(&mut fixture, &microsoft);
        put_app(&mut fixture, "ssh", on_a_device());
        let refused = |reason: &str| DeviceStep::Refused {
            reasons: vec![reason.to_owned()],
            minutes: 5,
        };
        let (alex, _csrf) = portal_password_session(&mut fixture, "alex");
        let (sam, _csrf) = portal_password_session(&mut fixture, "sam");
        assert_eq!(
            step_at(&mut fixture, &alex, OUTSIDE, MOMENT),
            refused("the VPN connection began before its device was noted; connect again")
        );
        noted_in(&mut fixture, FIRST, Presented::Nothing);
        for from in [OUTSIDE, SAMS] {
            assert_eq!(
                step_at(&mut fixture, &sam, from, MOMENT),
                refused("the client sent no certificate from the devices' CA"),
                "{from}"
            );
        }
        noted_in(&mut fixture, FIRST, Presented::Device(id(OTHER)));
        let (wake, woken) = mpsc::channel();
        fixture.service.devices.place.wake = Some(wake);
        assert_eq!(
            step_at(&mut fixture, &sam, OUTSIDE, MOMENT),
            refused(&format!(
                "the device {OTHER} is being looked up in Entra ID; try again in a moment"
            ))
        );
        assert_eq!(woken.try_iter().count(), 1);
        microsoft.working.store(false, Ordering::Release);
        pass(&mut fixture, MOMENT);
        assert_eq!(
            step_at(&mut fixture, &sam, OUTSIDE, MOMENT),
            refused(&format!(
                "the device {OTHER} could not be checked, and there is no result for it from the \
                 last 24 hours: {DOWN}"
            ))
        );
    }

    #[test]
    fn each_tunnel_that_ends_at_a_compliant_device_is_offered_once() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        set_up(&mut fixture, &microsoft);
        put_app(&mut fixture, "ssh", on_a_device());
        let (session, _csrf) = portal_password_session(&mut fixture, "sam");
        noted_in(&mut fixture, SECOND, Presented::Device(id(OTHER)));
        let results = devicecheck::Results::from([
            (id(LAPTOP), kept("LAPTOP-7", COMPLIANT, MOMENT)),
            (id(OTHER), kept("TABLET", COMPLIANT, MOMENT)),
        ]);
        know(&mut fixture, results);
        // What the page shows while sam is connected with both devices, each
        // session as `edit` changes it.
        let mut shown = |edit: fn(&mut VpnSession, &mut VpnSession)| {
            let mut server = Fake::sample(0);
            let mut laptop = server.sessions.remove(1);
            let mut tablet = laptop.clone();
            tablet.id = SECOND;
            tablet.vpn_ipv4 = Some("192.168.255.4".to_owned());
            edit(&mut laptop, &mut tablet);
            server.sessions.extend([laptop, tablet]);
            fixture.service.control = Box::new(server);
            step_at(&mut fixture, &session, OUTSIDE, MOMENT)
        };
        let find = |tunnels: &[(&str, &[&str])]| DeviceStep::Find {
            tunnels: tunnels
                .iter()
                .map(|(at, devices)| TunnelEnd {
                    at: at.parse().unwrap(),
                    devices: devices.iter().map(|name| (*name).to_owned()).collect(),
                })
                .collect(),
        };
        assert_eq!(
            shown(|_laptop, _tablet| {}),
            find(&[(SERVER, &["LAPTOP-7", "TABLET"])])
        );
        assert_eq!(
            shown(|_laptop, tablet| tablet.server_ipv4 = Some("10.30.0.1".to_owned())),
            find(&[("10.30.0.1", &["TABLET"]), (SERVER, &["LAPTOP-7"])])
        );
        assert_eq!(
            shown(|_laptop, tablet| {
                tablet.server_ipv4 = None;
                tablet.server_ipv6 = Some("fda9::1".to_owned());
            }),
            find(&[(SERVER, &["LAPTOP-7"]), ("fda9::1", &["TABLET"])])
        );
        assert_eq!(
            shown(|laptop, _tablet| laptop.state = "authenticating".to_owned()),
            find(&[(SERVER, &["TABLET"])])
        );
        assert_eq!(
            shown(|laptop, tablet| {
                laptop.server_ipv4 = None;
                tablet.server_ipv4 = None;
            }),
            DeviceStep::Refused {
                reasons: ["LAPTOP-7", "TABLET"]
                    .map(|name| {
                        format!("the VPN server lists no address of its own for the device {name}")
                    })
                    .to_vec(),
                minutes: 5,
            }
        );
        assert_eq!(
            shown(|laptop, tablet| {
                laptop.state = "pre-auth".to_owned();
                tablet.state = "authenticating".to_owned();
            }),
            DeviceStep::Connect
        );
    }

    #[test]
    fn a_code_for_the_page_inside_the_vpn_works_for_its_users_devices_for_a_minute() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        set_up(&mut fixture, &microsoft);
        let (session, csrf) = portal_password_session(&mut fixture, "sam");
        let own = (session.as_str(), csrf.as_str());
        assert_eq!(
            link(&mut fixture, (&session, "forged"), SERVER, MOMENT),
            PortalResponse::Denied
        );
        assert_eq!(
            link(&mut fixture, own, "10.30.0.1", MOMENT),
            invalid("that device is no longer connected to the VPN")
        );
        let code = code_for(&mut fixture, own, MOMENT);
        for (from, refused) in [
            (
                ALEXS,
                "this device is connected to the VPN as alex, not as sam",
            ),
            (OUTSIDE, "the request did not come through the VPN"),
        ] {
            assert_eq!(
                arrive(&mut fixture, &code, PAGE, from, MOMENT),
                invalid(refused)
            );
            assert!(fixture.audit().contains(refused), "{refused}");
        }
        let elsewhere = PAGE.replace("build", "other");
        let (known, denied) = (code.as_str(), PortalResponse::Denied);
        for (code, page, now, reply) in [
            ("forged", PAGE, MOMENT, denied.clone()),
            (known, elsewhere.as_str(), MOMENT, denied),
            (known, PAGE, MOMENT + 60, PortalResponse::Expired),
        ] {
            let given = arrive(&mut fixture, code, page, SAMS, now);
            assert_eq!(given, reply, "{code} for {page} at {now}");
        }
        let given = arrive(&mut fixture, &code, PAGE, SAMS, MOMENT + 59);
        assert!(
            matches!(given, PortalResponse::DeviceFound { .. }),
            "{given:?}"
        );
        let sign_out = PortalRequest::Logout {
            session: session.clone(),
            csrf: csrf.clone(),
        };
        portal_at(&mut fixture, sign_out, MOMENT);
        assert_eq!(
            arrive(&mut fixture, &code, PAGE, SAMS, MOMENT),
            PortalResponse::Expired
        );
    }

    #[test]
    fn the_page_inside_the_vpn_is_at_the_servers_address_in_the_tunnel() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        set_up(&mut fixture, &microsoft);
        let (session, csrf) = portal_password_session(&mut fixture, "sam");
        let own = (session.as_str(), csrf.as_str());
        let mut server = Fake::sample(0);
        server.sessions[1].server_ipv4 = None;
        server.sessions[1].server_ipv6 = Some("fda9::1".to_owned());
        fixture.service.control = Box::new(server);
        let at_ipv6 = link(&mut fixture, own, "fda9::1", MOMENT);
        assert!(!code_at("http://[fda9::1]:8444", &at_ipv6).is_empty());
        let stand_in = "http://127.0.0.1:9000";
        fixture.service.devices.place.step = Some(StepAt::Origin(stand_in.to_owned()));
        let elsewhere = link(&mut fixture, own, "fda9::1", MOMENT);
        assert!(!code_at(stand_in, &elsewhere).is_empty());
    }

    #[test]
    fn a_proof_counts_for_a_minute_in_its_own_session_with_its_own_device() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        set_up(&mut fixture, &microsoft);
        put_app(&mut fixture, "ssh", on_a_device());
        let [(own, csrf), (other, _csrf)] =
            [(); 2].map(|()| portal_password_session(&mut fixture, "sam"));
        let code = code_for(&mut fixture, (&own, &csrf), MOMENT);
        let proof = proof_of_laptop(&mut fixture, (&own, &csrf), MOMENT);
        let unproven = || invalid("the device could not be checked; try again");
        let late = invalid("the check of the device took too long; try again");
        let not_theirs = invalid("the device was checked for another sign-in; check it again");
        let (mine, second, proven) = (own.as_str(), other.as_str(), proof.as_str());
        for (session, device, given, now, reply) in [
            ("forged", LAPTOP, proven, MOMENT, PortalResponse::Denied),
            (second, LAPTOP, proven, MOMENT, not_theirs),
            (mine, OTHER, proven, MOMENT, unproven()),
            (mine, LAPTOP, code.as_str(), MOMENT, unproven()),
            (mine, LAPTOP, "forged", MOMENT, unproven()),
            (mine, LAPTOP, proven, MOMENT + 60, late),
        ] {
            let got = come_back(&mut fixture, session, device, given, now);
            assert_eq!(got, reply, "{device} at {now}");
        }
        let opens = |fixture: &mut Fixture| {
            [&own, &other].map(|session| {
                let opened = visit_app(fixture, "ssh", session, Visit::Opening, MOMENT);
                connects(&opened)
            })
        };
        assert_eq!(opens(&mut fixture), [false, false]);
        for _time in 0..2 {
            let got = come_back(&mut fixture, &own, LAPTOP, &proof, MOMENT + 59);
            assert_eq!(got, PortalResponse::Done);
        }
        assert_eq!(opens(&mut fixture), [true, false]);
        let audit = fixture.audit();
        let found = "found that the user's browser runs on the device LAPTOP-7";
        assert_eq!(audit.matches(found).count(), 1, "{audit}");
    }

    #[test]
    fn a_single_sign_on_app_gets_tokens_only_on_a_compliant_device() {
        let microsoft = Microsoft::new();
        let mut fixture = Fixture::new(|_admin| {});
        set_up(&mut fixture, &microsoft);
        let secret = put_grafana(&mut fixture, on_a_device());
        let (session, _csrf) = portal_password_session(&mut fixture, "sam");
        let asks = |fixture: &mut Fixture, now: u64| {
            let shown = grafana_sign_in(fixture, &session, false, now);
            assert_eq!(shown, PortalResponse::Confirm);
            let silent = grafana_sign_in(fixture, &session, true, now);
            assert_eq!(sent_to_grafana(&silent, "error"), "interaction_required");
        };
        asks(&mut fixture, MOMENT);
        let page = page_at(&mut fixture, &session, "sso/grafana", SAMS, MOMENT);
        assert_eq!(page, PortalResponse::Done);
        let signed = grafana_sign_in(&mut fixture, &session, false, MOMENT);
        let (access, refresh) = grafana_exchange(&mut fixture, &secret, &signed, MOMENT);
        assert_eq!(grafana_user_info(&mut fixture, &access, MOMENT), 200);

        let later = MOMENT + 300;
        microsoft.compliant.store(false, Ordering::Release);
        pass(&mut fixture, later);
        assert_eq!(grafana_user_info(&mut fixture, &access, later), 401);
        grafana_gets_no_new_tokens(&mut fixture, &secret, &refresh, later);
        asks(&mut fixture, later);
    }
}
