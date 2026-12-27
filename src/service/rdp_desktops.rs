//! The RDP desktops on the panel's Apps page, and what the user portal's gateway
//! requests from the helper: where it may connect for a VPN user, the
//! certificate the user accepted, and the audit log's record of each viewer.
//! The helper does no network I/O for RDP: the web process resolves a
//! desktop's name, reads its certificate and relays the connection.

use std::collections::HashMap;
use std::net::IpAddr;

use super::app_checks::listed;
use super::web_apps::Access;
use super::*;
use crate::appchecks;
use crate::catalog::{self, Entry};
use crate::policy_firewall::ServerTime;
use crate::protocol::{OpenRdp, PortalApp, RdpDesktopForm, Visit};
use crate::rdpdesktops::{self, DEFAULT_PORT, RdpDesktop};
use crate::webapps;

/// An RDP viewer that started, kept for the record of its end.
#[derive(Debug)]
struct Viewer {
    user: String,
    from: String,
    /// What it opened, as the audit log names it: the RDP desktop or the
    /// remote app and its name.
    opened: String,
    started: u64,
}

/// The portal's RDP viewers that started and have not ended, by number.
#[derive(Debug, Default)]
pub(super) struct RdpViewers {
    open: HashMap<u64, Viewer>,
    next: u64,
}

impl Service {
    /// Adds the RDP desktop `name` from `form`, or puts it in place of the
    /// one called `was`. Needs an owner or operator.
    pub(super) fn put_rdp_desktop(
        &mut self,
        token: &str,
        csrf: &str,
        was: Option<&str>,
        name: &str,
        form: &RdpDesktopForm,
        now: u64,
    ) -> Result<Response, String> {
        let action = "rdpdesktop.put";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let from = session.from.to_string();
        let checked = desktop_from(form).and_then(|mut desktop| {
            desktop.look = self.look_from(&form.look)?;
            desktop.check_all()?;
            rdpdesktops::check_name(name)?;
            let taken = self.rdp_desktops.get(name).is_some();
            match was {
                Some(old) if self.rdp_desktops.get(old).is_none() => {
                    Err(format!("there is no RDP desktop named {old} to change"))
                }
                Some(old) if old != name && taken => {
                    Err(format!("an RDP desktop named {name} exists already"))
                }
                None if taken => Err(format!("an RDP desktop named {name} exists already")),
                Some(_) | None => {
                    self.check_device_set_up(&self.rdp_desktops, was, &desktop.checks)?;
                    Ok(desktop)
                }
            }
        });
        let desktop = match checked {
            Ok(desktop) => desktop,
            Err(message) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Denied,
                    &message,
                )?;
                return Ok(Response::Invalid { message });
            }
        };
        let words = describe(&desktop);
        let detail = match was {
            Some(old) if old != name => {
                self.rdp_desktops.remove(old)?;
                self.desktop_certificates.forget_entry(old)?;
                self.profiles.forget_app(&format!("rdp/{old}"))?;
                self.rdp_desktops.put(name, desktop)?;
                format!("renamed the RDP desktop {old} to {name}: {words}")
            }
            Some(_) => {
                let moved = self.rdp_desktops.get(name).is_some_and(|before| {
                    before.host != desktop.host || before.port != desktop.port
                });
                if moved {
                    self.desktop_certificates.forget_entry(name)?;
                }
                self.rdp_desktops.put(name, desktop)?;
                format!("changed the RDP desktop {name}: {words}")
            }
            None => {
                self.desktop_certificates.forget_entry(name)?;
                self.rdp_desktops.put(name, desktop)?;
                format!("added the RDP desktop {name}: {words}")
            }
        };
        self.sweep_app_images(now);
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

    /// Takes the RDP desktop `name` out, with the certificates users
    /// accepted for it. Needs an owner or operator.
    pub(super) fn remove_rdp_desktop(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "rdpdesktop.remove";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.rdp_desktops.remove(name)? {
            return Ok(Response::Invalid {
                message: format!("there is no RDP desktop named {name}"),
            });
        }
        self.desktop_certificates.forget_entry(name)?;
        self.profiles.forget_app(&format!("rdp/{name}"))?;
        self.sweep_app_images(now);
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("removed the RDP desktop {name}"),
        )?;
        Ok(Response::Done)
    }

    /// The whole RDP desktops `user`, in `groups`, may open at `time`, for
    /// the portal's home page.
    pub(super) fn portal_rdp_desktops(
        &self,
        user: &str,
        groups: &[String],
        time: &ServerTime,
    ) -> Vec<PortalApp> {
        self.portal_rdp_entries(user, groups, time, false)
    }

    /// The programs `user`, in `groups`, may open as RemoteApps at `time`,
    /// for the portal's home page.
    pub(super) fn portal_remote_apps(
        &self,
        user: &str,
        groups: &[String],
        time: &ServerTime,
    ) -> Vec<PortalApp> {
        self.portal_rdp_entries(user, groups, time, true)
    }

    /// The RDP entries `user`, in `groups`, may open at `time` that name a
    /// program, or that do not.
    fn portal_rdp_entries(
        &self,
        user: &str,
        groups: &[String],
        time: &ServerTime,
        programs: bool,
    ) -> Vec<PortalApp> {
        self.rdp_desktops
            .for_user(user, groups, &time.today)
            .filter(|(_, desktop)| desktop.program.is_empty() != programs)
            .map(|(name, desktop)| listed(name, desktop, desktop.place(), time))
            .collect()
    }

    /// Where the portal's gateway connects for the RDP desktop `name`, when
    /// the portal session's user may open it: the first of the desktop's
    /// addresses the firewall policy lets the user connect to, with the
    /// certificate the user accepted for it. A desktop whose host is a name
    /// needs `addresses`, which the web process resolves; without them the
    /// reply names the host.
    pub(super) fn portal_rdp(
        &mut self,
        token: &str,
        name: &str,
        addresses: &[IpAddr],
        visit: Visit,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let opened = match self.opened(token, name, |service| &service.rdp_desktops, visit, now)? {
            Ok(opened) => opened,
            Err(refusal) => return Ok(refusal),
        };
        let desktop = &opened.entry;
        let addresses = match desktop.address() {
            Some(address) => vec![address],
            None if addresses.is_empty() => {
                return Ok(PortalResponse::AppHost {
                    host: desktop.host_text(),
                    port: desktop.port,
                });
            }
            None => addresses.to_vec(),
        };
        let at = (&desktop.host, desktop.port);
        let address = match self.allowed_address(&opened, at, &addresses, now)? {
            Ok(address) => address,
            Err(reason) => return Ok(PortalResponse::Unreachable { reason }),
        };
        let known_certificate = self.desktop_certificates.get(&opened.user, name);
        Ok(PortalResponse::Rdp {
            rdp: Box::new(OpenRdp {
                title: desktop.title.clone(),
                place: desktop.place(),
                address,
                port: desktop.port,
                known_certificate: known_certificate.map(str::to_owned),
                program: desktop.program.clone(),
            }),
        })
    }

    /// Keeps `certificate` as the one the portal session's user accepted for
    /// the RDP desktop `name`.
    pub(super) fn portal_rdp_trust(
        &mut self,
        token: &str,
        name: &str,
        certificate: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let used = Visit::Open { active: true };
        let user = match self.opened(token, name, |service| &service.rdp_desktops, used, now)? {
            Ok(opened) => opened.user,
            Err(_refusal) => return Ok(PortalResponse::Denied),
        };
        let fingerprint = match rdpdesktops::fingerprint(certificate) {
            Ok(fingerprint) => fingerprint,
            Err(message) => return Ok(PortalResponse::Invalid { message }),
        };
        if self.desktop_certificates.accept(&user, name, certificate)? {
            let from = self.portal_from(token, now);
            self.audit.record(
                now,
                &user,
                &from,
                "portal.rdp.trust",
                Outcome::Allowed,
                &format!("accepted the certificate {fingerprint} of the RDP desktop {name}"),
            )?;
        }
        Ok(PortalResponse::Done)
    }

    /// Records that the gateway connected the portal session's user to the
    /// RDP desktop `name` at `address`, and numbers the viewer.
    pub(super) fn portal_rdp_started(
        &mut self,
        token: &str,
        name: &str,
        address: IpAddr,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let used = Visit::Open { active: true };
        let (user, desktop) =
            match self.opened(token, name, |service| &service.rdp_desktops, used, now)? {
                Ok(opened) => (opened.user, opened.entry),
                Err(_refusal) => return Ok(PortalResponse::Denied),
            };
        self.note_opening(&user, "rdp", name, now);
        let from = self.portal_from(token, now);
        let (opened, place) = match desktop.program.is_empty() {
            true => (format!("the RDP desktop {name}"), desktop.place()),
            false => (
                format!("the remote app {name}"),
                format!("{} on {}", desktop.program, desktop.place()),
            ),
        };
        self.audit.record(
            now,
            &user,
            &from,
            "portal.rdp.start",
            Outcome::Allowed,
            &format!("opened {opened} ({place}) at {address}"),
        )?;
        self.rdp_viewers.next += 1;
        let viewer = self.rdp_viewers.next;
        self.rdp_viewers.open.insert(
            viewer,
            Viewer {
                user,
                from,
                opened,
                started: now,
            },
        );
        Ok(PortalResponse::Viewer { viewer })
    }

    /// Records that the RDP viewer numbered `viewer` ended, for `reason`.
    pub(super) fn portal_rdp_ended(
        &mut self,
        viewer: u64,
        reason: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(ended) = self.rdp_viewers.open.remove(&viewer) else {
            return Ok(PortalResponse::Invalid {
                message: format!("no RDP viewer numbered {viewer} is open"),
            });
        };
        let reason: String = reason
            .chars()
            .filter(|character| !character.is_control())
            .take(200)
            .collect();
        self.audit.record(
            now,
            &ended.user,
            &ended.from,
            "portal.rdp.end",
            Outcome::Allowed,
            &format!(
                "closed {} after {} s: {reason}",
                ended.opened,
                now.saturating_sub(ended.started)
            ),
        )?;
        Ok(PortalResponse::Done)
    }
}

/// The desktop a form describes, checked.
fn desktop_from(form: &RdpDesktopForm) -> Result<RdpDesktop, String> {
    let port = match form.port.trim() {
        "" => DEFAULT_PORT,
        text => webapps::parse_port(text)?,
    };
    let access = Access::from_form(&form.users, &form.groups, &form.checks)?;
    let desktop = RdpDesktop {
        title: form.title.trim().to_owned(),
        host: catalog::parse_host(&form.host)?,
        port,
        users: access.users,
        groups: access.groups,
        look: crate::applook::Look::default(),
        program: form.program.trim().to_owned(),
        checks: access.checks,
    };
    desktop.check()?;
    Ok(desktop)
}

/// A desktop in words, for the audit log.
fn describe(desktop: &RdpDesktop) -> String {
    let access = appchecks::access_words(&desktop.users, &desktop.groups, &desktop.checks);
    format!("{}, {}{access}", desktop.title, desktop.place())
}
