//! The VNC desktops on the panel's Apps page, and what the user portal's relay
//! requests from the helper: where it may connect for a VPN user, the server
//! key the user accepted, and the audit log's record of each viewer. The
//! helper does no network I/O for VNC: the web process resolves a desktop's
//! name and relays the connection.

use std::collections::HashMap;
use std::net::IpAddr;

use super::app_checks::listed;
use super::web_apps::Access;
use super::*;
use crate::appchecks;
use crate::catalog::{self, Entry};
use crate::policy_firewall::ServerTime;
use crate::protocol::{OpenVnc, PortalApp, Visit, VncDesktopForm};
use crate::vncdesktops::{self, DEFAULT_PORT, VncDesktop};
use crate::webapps;

/// A viewer that started, kept for the record of its end.
#[derive(Debug)]
struct Viewer {
    user: String,
    from: String,
    desktop: String,
    started: u64,
}

/// The portal's VNC viewers that started and have not ended, by number.
#[derive(Debug, Default)]
pub(super) struct Viewers {
    open: HashMap<u64, Viewer>,
    next: u64,
}

impl Service {
    /// Adds the VNC desktop `name` from `form`, or puts it in place of the
    /// one called `was`. Needs an owner or operator.
    pub(super) fn put_vnc_desktop(
        &mut self,
        token: &str,
        csrf: &str,
        was: Option<&str>,
        name: &str,
        form: &VncDesktopForm,
        now: u64,
    ) -> Result<Response, String> {
        let action = "vncdesktop.put";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let from = session.from.to_string();
        let checked = desktop_from(form).and_then(|mut desktop| {
            desktop.look = self.look_from(&form.look)?;
            desktop.check_all()?;
            vncdesktops::check_name(name)?;
            let taken = self.vnc_desktops.get(name).is_some();
            match was {
                Some(old) if self.vnc_desktops.get(old).is_none() => {
                    Err(format!("there is no VNC desktop named {old} to change"))
                }
                Some(old) if old != name && taken => {
                    Err(format!("a VNC desktop named {name} exists already"))
                }
                None if taken => Err(format!("a VNC desktop named {name} exists already")),
                Some(_) | None => {
                    self.check_device_set_up(&self.vnc_desktops, was, &desktop.checks)?;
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
                self.vnc_desktops.remove(old)?;
                self.desktop_keys.forget_entry(old)?;
                self.profiles.forget_app(&format!("vnc/{old}"))?;
                self.vnc_desktops.put(name, desktop)?;
                format!("renamed the VNC desktop {old} to {name}: {words}")
            }
            Some(_) => {
                let moved = self.vnc_desktops.get(name).is_some_and(|before| {
                    before.host != desktop.host || before.port != desktop.port
                });
                if moved {
                    self.desktop_keys.forget_entry(name)?;
                }
                self.vnc_desktops.put(name, desktop)?;
                format!("changed the VNC desktop {name}: {words}")
            }
            None => {
                self.desktop_keys.forget_entry(name)?;
                self.vnc_desktops.put(name, desktop)?;
                format!("added the VNC desktop {name}: {words}")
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

    /// Takes the VNC desktop `name` out, with the keys users accepted for it.
    /// Needs an owner or operator.
    pub(super) fn remove_vnc_desktop(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "vncdesktop.remove";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.vnc_desktops.remove(name)? {
            return Ok(Response::Invalid {
                message: format!("there is no VNC desktop named {name}"),
            });
        }
        self.desktop_keys.forget_entry(name)?;
        self.profiles.forget_app(&format!("vnc/{name}"))?;
        self.sweep_app_images(now);
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("removed the VNC desktop {name}"),
        )?;
        Ok(Response::Done)
    }

    /// The VNC desktops `user`, in `groups`, may open at `time`, for the
    /// portal's home page.
    pub(super) fn portal_vnc_desktops(
        &self,
        user: &str,
        groups: &[String],
        time: &ServerTime,
    ) -> Vec<PortalApp> {
        self.vnc_desktops
            .for_user(user, groups, &time.today)
            .map(|(name, desktop)| listed(name, desktop, desktop.place(), time))
            .collect()
    }

    /// Where the portal's relay connects for the VNC desktop `name`, when
    /// the portal session's user may open it: the first of the desktop's
    /// addresses the firewall policy lets the user connect to, with the key the
    /// user accepted for it. A desktop whose host is a name needs
    /// `addresses`, which the web process resolves; without them the reply
    /// names the host.
    pub(super) fn portal_vnc(
        &mut self,
        token: &str,
        name: &str,
        addresses: &[IpAddr],
        visit: Visit,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let opened = match self.opened(token, name, |service| &service.vnc_desktops, visit, now)? {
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
        let known_key = self.desktop_keys.get(&opened.user, name);
        Ok(PortalResponse::Vnc {
            vnc: Box::new(OpenVnc {
                title: desktop.title.clone(),
                place: desktop.place(),
                address,
                port: desktop.port,
                known_key: known_key.map(str::to_owned),
            }),
        })
    }

    /// Keeps `key` as the server key the portal session's user accepted for
    /// the VNC desktop `name`.
    pub(super) fn portal_vnc_trust(
        &mut self,
        token: &str,
        name: &str,
        key: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let used = Visit::Open { active: true };
        let user = match self.opened(token, name, |service| &service.vnc_desktops, used, now)? {
            Ok(opened) => opened.user,
            Err(_refusal) => return Ok(PortalResponse::Denied),
        };
        let signature = match vncdesktops::signature(key) {
            Ok(signature) => signature,
            Err(message) => return Ok(PortalResponse::Invalid { message }),
        };
        if self.desktop_keys.accept(&user, name, key)? {
            let from = self.portal_from(token, now);
            self.audit.record(
                now,
                &user,
                &from,
                "portal.vnc.trust",
                Outcome::Allowed,
                &format!("accepted the key {signature} of the VNC desktop {name}"),
            )?;
        }
        Ok(PortalResponse::Done)
    }

    /// Records that the relay connected the portal session's user to the
    /// VNC desktop `name` at `address`, and numbers the viewer.
    pub(super) fn portal_vnc_started(
        &mut self,
        token: &str,
        name: &str,
        address: IpAddr,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let used = Visit::Open { active: true };
        let (user, desktop) =
            match self.opened(token, name, |service| &service.vnc_desktops, used, now)? {
                Ok(opened) => (opened.user, opened.entry),
                Err(_refusal) => return Ok(PortalResponse::Denied),
            };
        self.note_opening(&user, "vnc", name, now);
        let from = self.portal_from(token, now);
        self.audit.record(
            now,
            &user,
            &from,
            "portal.vnc.start",
            Outcome::Allowed,
            &format!(
                "opened the VNC desktop {name} ({}) at {address}",
                desktop.place()
            ),
        )?;
        self.viewers.next += 1;
        let viewer = self.viewers.next;
        self.viewers.open.insert(
            viewer,
            Viewer {
                user,
                from,
                desktop: name.to_owned(),
                started: now,
            },
        );
        Ok(PortalResponse::Viewer { viewer })
    }

    /// Records that the viewer numbered `viewer` ended, for `reason`.
    pub(super) fn portal_vnc_ended(
        &mut self,
        viewer: u64,
        reason: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(ended) = self.viewers.open.remove(&viewer) else {
            return Ok(PortalResponse::Invalid {
                message: format!("no viewer numbered {viewer} is open"),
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
            "portal.vnc.end",
            Outcome::Allowed,
            &format!(
                "closed the VNC desktop {} after {} s: {reason}",
                ended.desktop,
                now.saturating_sub(ended.started)
            ),
        )?;
        Ok(PortalResponse::Done)
    }
}

/// The desktop a form describes, checked.
fn desktop_from(form: &VncDesktopForm) -> Result<VncDesktop, String> {
    let port = match form.port.trim() {
        "" => DEFAULT_PORT,
        text => webapps::parse_port(text)?,
    };
    let access = Access::from_form(&form.users, &form.groups, &form.checks)?;
    let desktop = VncDesktop {
        title: form.title.trim().to_owned(),
        host: catalog::parse_host(&form.host)?,
        port,
        users: access.users,
        groups: access.groups,
        look: crate::applook::Look::default(),
        checks: access.checks,
    };
    desktop.check()?;
    Ok(desktop)
}

/// A desktop in words, for the audit log.
fn describe(desktop: &VncDesktop) -> String {
    let access = appchecks::access_words(&desktop.users, &desktop.groups, &desktop.checks);
    format!("{}, {}{access}", desktop.title, desktop.place())
}
