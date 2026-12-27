//! The SSH hosts on the panel's Apps page, and what the user portal's terminal
//! requests from the helper: where it may connect for a VPN user, the host
//! key the user accepted, and the audit log's record of each terminal. The
//! helper does no network I/O for SSH: the web process resolves a host's
//! name and keeps the SSH connection.

use std::collections::HashMap;
use std::net::IpAddr;

use super::app_checks::listed;
use super::web_apps::Access;
use super::*;
use crate::appchecks;
use crate::catalog::{self, Entry};
use crate::policy_firewall::ServerTime;
use crate::protocol::{OpenSsh, PortalApp, SshHostForm, Visit};
use crate::sshhosts::{self, DEFAULT_PORT, SshHost};
use crate::webapps;

/// A terminal that started, kept for the record of its end.
#[derive(Debug)]
struct Terminal {
    user: String,
    from: String,
    host: String,
    ssh_user: String,
    started: u64,
}

/// The portal's terminals that started and have not ended, by number.
#[derive(Debug, Default)]
pub(super) struct Terminals {
    open: HashMap<u64, Terminal>,
    next: u64,
}

impl Service {
    /// Adds the SSH host `name` from `form`, or puts it in place of the one
    /// called `was`. Needs an owner or operator. Renaming a host, or pointing
    /// it at another host or port, forgets the keys users accepted for it.
    pub(super) fn put_ssh_host(
        &mut self,
        token: &str,
        csrf: &str,
        was: Option<&str>,
        name: &str,
        form: &SshHostForm,
        now: u64,
    ) -> Result<Response, String> {
        let action = "sshhost.put";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let from = session.from.to_string();
        let checked = host_from(form).and_then(|mut host| {
            host.look = self.look_from(&form.look)?;
            host.check_all()?;
            sshhosts::check_name(name)?;
            let taken = self.ssh_hosts.get(name).is_some();
            match was {
                Some(old) if self.ssh_hosts.get(old).is_none() => {
                    Err(format!("there is no SSH host named {old} to change"))
                }
                Some(old) if old != name && taken => {
                    Err(format!("an SSH host named {name} exists already"))
                }
                None if taken => Err(format!("an SSH host named {name} exists already")),
                Some(_) | None => {
                    self.check_device_set_up(&self.ssh_hosts, was, &host.checks)?;
                    Ok(host)
                }
            }
        });
        let host = match checked {
            Ok(host) => host,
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
        let words = describe(&host);
        let detail = match was {
            Some(old) if old != name => {
                self.ssh_hosts.remove(old)?;
                self.known_hosts.forget_entry(old)?;
                self.profiles.forget_app(&format!("ssh/{old}"))?;
                self.ssh_hosts.put(name, host)?;
                format!("renamed the SSH host {old} to {name}: {words}")
            }
            Some(_) => {
                let moved = self
                    .ssh_hosts
                    .get(name)
                    .is_some_and(|before| before.host != host.host || before.port != host.port);
                if moved {
                    self.known_hosts.forget_entry(name)?;
                }
                self.ssh_hosts.put(name, host)?;
                format!("changed the SSH host {name}: {words}")
            }
            None => {
                self.known_hosts.forget_entry(name)?;
                self.ssh_hosts.put(name, host)?;
                format!("added the SSH host {name}: {words}")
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

    /// Takes the SSH host `name` out, with the keys users accepted for it.
    /// Needs an owner or operator.
    pub(super) fn remove_ssh_host(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "sshhost.remove";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.ssh_hosts.remove(name)? {
            return Ok(Response::Invalid {
                message: format!("there is no SSH host named {name}"),
            });
        }
        self.known_hosts.forget_entry(name)?;
        self.profiles.forget_app(&format!("ssh/{name}"))?;
        self.sweep_app_images(now);
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("removed the SSH host {name}"),
        )?;
        Ok(Response::Done)
    }

    /// The SSH hosts `user`, in `groups`, may open a terminal to at `time`,
    /// for the portal's home page.
    pub(super) fn portal_ssh_hosts(
        &self,
        user: &str,
        groups: &[String],
        time: &ServerTime,
    ) -> Vec<PortalApp> {
        self.ssh_hosts
            .for_user(user, groups, &time.today)
            .map(|(name, host)| listed(name, host, host.place(), time))
            .collect()
    }

    /// Where the portal's terminal connects for the SSH host `name`, when
    /// the portal session's user may open it: the first of the host's
    /// addresses the firewall policy lets the user connect to, with the key the
    /// user accepted for it. A host that is a name needs `addresses`, which
    /// the web process resolves; without them the reply names the host.
    pub(super) fn portal_ssh(
        &mut self,
        token: &str,
        name: &str,
        addresses: &[IpAddr],
        visit: Visit,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let opened = match self.opened(token, name, |service| &service.ssh_hosts, visit, now)? {
            Ok(opened) => opened,
            Err(refusal) => return Ok(refusal),
        };
        let host = &opened.entry;
        let addresses = match host.address() {
            Some(address) => vec![address],
            None if addresses.is_empty() => {
                return Ok(PortalResponse::AppHost {
                    host: host.host_text(),
                    port: host.port,
                });
            }
            None => addresses.to_vec(),
        };
        let at = (&host.host, host.port);
        let address = match self.allowed_address(&opened, at, &addresses, now)? {
            Ok(address) => address,
            Err(reason) => return Ok(PortalResponse::Unreachable { reason }),
        };
        let known_key = self.known_hosts.get(&opened.user, name);
        Ok(PortalResponse::Ssh {
            ssh: Box::new(OpenSsh {
                title: host.title.clone(),
                place: host.place(),
                address,
                port: host.port,
                known_key: known_key.map(str::to_owned),
            }),
        })
    }

    /// Keeps `key` as the host key the portal session's user accepted for
    /// the SSH host `name`.
    pub(super) fn portal_ssh_trust(
        &mut self,
        token: &str,
        name: &str,
        key: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let used = Visit::Open { active: true };
        let user = match self.opened(token, name, |service| &service.ssh_hosts, used, now)? {
            Ok(opened) => opened.user,
            Err(_refusal) => return Ok(PortalResponse::Denied),
        };
        let fingerprint = match sshhosts::fingerprint(key) {
            Ok(fingerprint) => fingerprint,
            Err(message) => return Ok(PortalResponse::Invalid { message }),
        };
        if self.known_hosts.accept(&user, name, key)? {
            let from = self.portal_from(token, now);
            self.audit.record(
                now,
                &user,
                &from,
                "portal.ssh.trust",
                Outcome::Allowed,
                &format!("accepted the host key {fingerprint} of the SSH host {name}"),
            )?;
        }
        Ok(PortalResponse::Done)
    }

    /// Records that the portal session's user signed in to the SSH host
    /// `name` as `ssh_user`, at `address`, and numbers the terminal.
    pub(super) fn portal_ssh_started(
        &mut self,
        token: &str,
        name: &str,
        ssh_user: &str,
        address: IpAddr,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let used = Visit::Open { active: true };
        let (user, host) =
            match self.opened(token, name, |service| &service.ssh_hosts, used, now)? {
                Ok(opened) => (opened.user, opened.entry),
                Err(_refusal) => return Ok(PortalResponse::Denied),
            };
        self.note_opening(&user, "ssh", name, now);
        let from = self.portal_from(token, now);
        let shown = shown_user(ssh_user);
        self.audit.record(
            now,
            &user,
            &from,
            "portal.ssh.start",
            Outcome::Allowed,
            &format!(
                "opened a terminal to the SSH host {name} ({}) at {address} as {shown}",
                host.place()
            ),
        )?;
        self.terminals.next += 1;
        let terminal = self.terminals.next;
        self.terminals.open.insert(
            terminal,
            Terminal {
                user,
                from,
                host: name.to_owned(),
                ssh_user: shown,
                started: now,
            },
        );
        Ok(PortalResponse::Terminal { terminal })
    }

    /// Records that the terminal numbered `terminal` ended, for `reason`.
    pub(super) fn portal_ssh_ended(
        &mut self,
        terminal: u64,
        reason: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(ended) = self.terminals.open.remove(&terminal) else {
            return Ok(PortalResponse::Invalid {
                message: format!("no terminal numbered {terminal} is open"),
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
            "portal.ssh.end",
            Outcome::Allowed,
            &format!(
                "closed the terminal to the SSH host {} as {} after {} s: {reason}",
                ended.host,
                ended.ssh_user,
                now.saturating_sub(ended.started)
            ),
        )?;
        Ok(PortalResponse::Done)
    }

    /// The address the portal session signed in from, for the audit log.
    pub(super) fn portal_from(&mut self, token: &str, now: u64) -> String {
        match self.portal_sessions.touch(token, now) {
            Some(session) => session.from.to_string(),
            None => "unknown".to_owned(),
        }
    }
}

/// The host a form describes, checked.
fn host_from(form: &SshHostForm) -> Result<SshHost, String> {
    let port = match form.port.trim() {
        "" => DEFAULT_PORT,
        text => webapps::parse_port(text)?,
    };
    let access = Access::from_form(&form.users, &form.groups, &form.checks)?;
    let host = SshHost {
        title: form.title.trim().to_owned(),
        host: catalog::parse_host(&form.host)?,
        port,
        users: access.users,
        groups: access.groups,
        look: crate::applook::Look::default(),
        checks: access.checks,
    };
    host.check()?;
    Ok(host)
}

/// A host in words, for the audit log.
fn describe(host: &SshHost) -> String {
    let access = appchecks::access_words(&host.users, &host.groups, &host.checks);
    format!("{}, {}{access}", host.title, host.place())
}

/// The SSH user name as the audit log writes it: control characters out,
/// at most 64 characters.
fn shown_user(ssh_user: &str) -> String {
    ssh_user
        .chars()
        .filter(|character| !character.is_control())
        .take(64)
        .collect()
}
