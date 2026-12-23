//! The VNC desktops on the panel's Apps page, and what the user portal's relay
//! asks the helper: where it may connect for a VPN user, the server key the
//! user accepted, and the audit log's record of each viewer. The helper does
//! no network I/O for VNC: the web process resolves a desktop's name and
//! relays the connection.

use std::collections::HashMap;
use std::net::IpAddr;

use super::web_apps::names;
use super::*;
use crate::catalog::{self, Entry};
use crate::protocol::{OpenVnc, PortalApp, VncDesktopForm};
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
                Some(_) | None => Ok(desktop),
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

    /// The VNC desktops `user`, in `groups`, may open, for the portal's home
    /// page.
    pub(super) fn portal_vnc_desktops(&self, user: &str, groups: &[String]) -> Vec<PortalApp> {
        self.vnc_desktops
            .for_user(user, groups)
            .map(|(name, desktop)| PortalApp {
                name: name.to_owned(),
                title: desktop.title.clone(),
                look: desktop.look.clone(),
                place: desktop.place(),
                opened: None,
                pinned: false,
            })
            .collect()
    }

    /// Where the portal's relay connects for the VNC desktop `name`, when
    /// the portal session's user may open it: the first of the desktop's
    /// addresses the firewall policy lets the user reach, with the key the
    /// user accepted for it. A desktop whose host is a name needs
    /// `addresses`, which the web process resolves; without them the reply
    /// names the host. `active` says the user gave the desktop input since
    /// the last check.
    pub(super) fn portal_vnc(
        &mut self,
        token: &str,
        name: &str,
        addresses: &[IpAddr],
        active: bool,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some((user, desktop)) = self.viewer_desktop(token, name, active, now)? else {
            return Ok(self.connection_refused(token, now));
        };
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
        let groups = self.user_groups(&user)?;
        let judging = self.judging(now)?;
        let mut first_refusal = None;
        for address in addresses {
            let reach = judging.reach(&user, &groups, address, desktop.port);
            match webapps::reach(self.firewall_policy.applied(), &reach) {
                Ok(()) => {
                    return Ok(PortalResponse::Vnc {
                        vnc: Box::new(OpenVnc {
                            title: desktop.title.clone(),
                            place: desktop.place(),
                            address,
                            port: desktop.port,
                            known_key: self.desktop_keys.get(&user, name).map(str::to_owned),
                        }),
                    });
                }
                Err(refusal) => {
                    if first_refusal.is_none() {
                        first_refusal = Some(refusal);
                    }
                }
            }
        }
        Ok(PortalResponse::Unreachable {
            reason: match first_refusal {
                Some(refusal) => refusal.for_user().to_owned(),
                None => "its host resolves to no address".to_owned(),
            },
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
        let Some((user, _)) = self.viewer_desktop(token, name, true, now)? else {
            return Ok(PortalResponse::Denied);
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
        let Some((user, desktop)) = self.viewer_desktop(token, name, true, now)? else {
            return Ok(PortalResponse::Denied);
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

    /// The portal session's user and the VNC desktop `name`, when the
    /// session has full access and its user may open the desktop. The
    /// session's idle timer restarts when `active` or when open connections
    /// keep it alive.
    fn viewer_desktop(
        &mut self,
        token: &str,
        name: &str,
        active: bool,
        now: u64,
    ) -> Result<Option<(String, VncDesktop)>, String> {
        let user = match self.connection_session(token, active, now)? {
            Some(session) if matches!(session.scope, PortalScope::Full) => session.user.clone(),
            Some(_) | None => return Ok(None),
        };
        let groups = self.user_groups(&user)?;
        Ok(match self.vnc_desktops.get(name) {
            Some(desktop) if desktop.opens_for(&user, &groups) => Some((user, desktop.clone())),
            Some(_) | None => None,
        })
    }
}

/// The desktop a form describes, checked.
fn desktop_from(form: &VncDesktopForm) -> Result<VncDesktop, String> {
    let port = match form.port.trim() {
        "" => DEFAULT_PORT,
        text => webapps::parse_port(text)?,
    };
    let desktop = VncDesktop {
        title: form.title.trim().to_owned(),
        host: catalog::parse_host(&form.host)?,
        port,
        users: names(&form.users, "user name")?,
        groups: names(&form.groups, "group name")?,
        look: crate::applook::Look::default(),
    };
    desktop.check()?;
    Ok(desktop)
}

/// A desktop in words, for the audit log.
fn describe(desktop: &VncDesktop) -> String {
    let mut words = format!("{}, {}", desktop.title, desktop.place());
    if !desktop.users.is_empty() {
        words.push_str(&format!(", for the users {}", desktop.users.join(", ")));
    }
    if !desktop.groups.is_empty() {
        words.push_str(&format!(", for the groups {}", desktop.groups.join(", ")));
    }
    if desktop.users.is_empty() && desktop.groups.is_empty() {
        words.push_str(", for nobody yet");
    }
    words
}
