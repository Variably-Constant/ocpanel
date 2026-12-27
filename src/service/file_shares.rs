//! The file shares on the panel's Apps page, and what the user portal's file
//! pages request from the helper: where they may connect for a VPN user, the
//! SSH host key the user accepted, and the audit log's record of each visit
//! and of what the user did in it. The helper does no network I/O for files:
//! the web process resolves a host's name and keeps the connection.

use std::collections::HashMap;
use std::net::IpAddr;

use super::app_checks::listed;
use super::web_apps::Access;
use super::*;
use crate::appchecks;
use crate::catalog::{self, Entry};
use crate::fileshares::{self, FileShare, Over};
use crate::policy_firewall::ServerTime;
use crate::protocol::{FileAction, FileShareForm, FileShareView, OpenFiles, PortalApp, Visit};
use crate::{sshhosts, units, webapps};

/// A visit to a file share that started, kept for the records that follow.
#[derive(Debug)]
struct Visited {
    user: String,
    from: String,
    share: String,
    account: String,
    started: u64,
}

/// The visits to file shares that started and have not ended, by number.
#[derive(Debug, Default)]
pub(super) struct FileVisits {
    open: HashMap<u64, Visited>,
    next: u64,
}

impl Service {
    /// The file shares as the panel's Apps page lists them.
    pub(super) fn file_share_views(&self) -> Vec<FileShareView> {
        self.file_shares
            .all()
            .iter()
            .map(|(name, share)| FileShareView {
                name: name.clone(),
                title: share.title.clone(),
                over: share.over.clone(),
                host: share.host_text(),
                port: share.port,
                folder: share.folder.clone(),
                read_only: share.read_only,
                place: share.place(),
                users: share.users.clone(),
                groups: share.groups.clone(),
                look: share.look.clone(),
                checks: share.checks.clone(),
            })
            .collect()
    }

    /// Adds the file share `name` from `form`, or puts it in place of the one
    /// called `was`. Needs an owner or operator. Renaming a share over SFTP,
    /// or pointing it at another host or port, forgets the host keys users
    /// accepted for it.
    pub(super) fn put_file_share(
        &mut self,
        token: &str,
        csrf: &str,
        was: Option<&str>,
        name: &str,
        form: &FileShareForm,
        now: u64,
    ) -> Result<Response, String> {
        let action = "fileshare.put";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let from = session.from.to_string();
        let checked = share_from(form).and_then(|mut share| {
            share.look = self.look_from(&form.look)?;
            share.check_all()?;
            fileshares::check_name(name)?;
            let taken = self.file_shares.get(name).is_some();
            match was {
                Some(old) if self.file_shares.get(old).is_none() => {
                    Err(format!("there is no file share named {old} to change"))
                }
                Some(old) if old != name && taken => {
                    Err(format!("a file share named {name} exists already"))
                }
                None if taken => Err(format!("a file share named {name} exists already")),
                Some(_) | None => {
                    self.check_device_set_up(&self.file_shares, was, &share.checks)?;
                    Ok(share)
                }
            }
        });
        let share = match checked {
            Ok(share) => share,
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
        let words = describe(&share);
        let detail = match was {
            Some(old) if old != name => {
                self.file_shares.remove(old)?;
                self.file_known_hosts.forget_entry(old)?;
                self.profiles.forget_app(&format!("files/{old}"))?;
                self.file_shares.put(name, share)?;
                format!("renamed the file share {old} to {name}: {words}")
            }
            Some(_) => {
                let same_key = self
                    .file_shares
                    .get(name)
                    .is_some_and(|before| before.same_host_key(&share));
                if !same_key {
                    self.file_known_hosts.forget_entry(name)?;
                }
                self.file_shares.put(name, share)?;
                format!("changed the file share {name}: {words}")
            }
            None => {
                self.file_known_hosts.forget_entry(name)?;
                self.file_shares.put(name, share)?;
                format!("added the file share {name}: {words}")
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

    /// Takes the file share `name` out, with the host keys users accepted for
    /// it. Needs an owner or operator.
    pub(super) fn remove_file_share(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "fileshare.remove";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.file_shares.remove(name)? {
            return Ok(Response::Invalid {
                message: format!("there is no file share named {name}"),
            });
        }
        self.file_known_hosts.forget_entry(name)?;
        self.profiles.forget_app(&format!("files/{name}"))?;
        self.sweep_app_images(now);
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("removed the file share {name}"),
        )?;
        Ok(Response::Done)
    }

    /// The file shares `user`, in `groups`, may open at `time`, for the
    /// portal's home page.
    pub(super) fn portal_file_shares(
        &self,
        user: &str,
        groups: &[String],
        time: &ServerTime,
    ) -> Vec<PortalApp> {
        self.file_shares
            .for_user(user, groups, &time.today)
            .map(|(name, share)| listed(name, share, share.place(), time))
            .collect()
    }

    /// Where the portal's file pages connect for the file share `name`, when
    /// the portal session's user may open it: the first of its host's
    /// addresses the firewall policy lets the user connect to. A host that is a
    /// name needs `addresses`, which the web process resolves; without them
    /// the reply names the host.
    pub(super) fn portal_files(
        &mut self,
        token: &str,
        name: &str,
        addresses: &[IpAddr],
        visit: Visit,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let opened = match self.opened(token, name, |service| &service.file_shares, visit, now)? {
            Ok(opened) => opened,
            Err(refusal) => return Ok(refusal),
        };
        let share = &opened.entry;
        let addresses = match share.address() {
            Some(address) => vec![address],
            None if addresses.is_empty() => {
                return Ok(PortalResponse::AppHost {
                    host: share.host_text(),
                    port: share.port,
                });
            }
            None => addresses.to_vec(),
        };
        let at = (&share.host, share.port);
        let address = match self.allowed_address(&opened, at, &addresses, now)? {
            Ok(address) => address,
            Err(reason) => return Ok(PortalResponse::Unreachable { reason }),
        };
        let upload_limit = self.setting(fileshares::upload_limit)?;
        let known_key = self.file_known_hosts.get(&opened.user, name);
        Ok(PortalResponse::Files {
            files: Box::new(OpenFiles {
                title: share.title.clone(),
                place: share.place(),
                server: share.host_text(),
                address,
                port: share.port,
                over: share.over.clone(),
                folder: share.folder.clone(),
                read_only: share.read_only,
                upload_limit,
                known_key: known_key.map(str::to_owned),
            }),
        })
    }

    /// Keeps `key` as the host key the portal session's user accepted for
    /// the file share `name`, which opens over SFTP.
    pub(super) fn portal_files_trust(
        &mut self,
        token: &str,
        name: &str,
        key: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let used = Visit::Open { active: true };
        let (user, over) =
            match self.opened(token, name, |service| &service.file_shares, used, now)? {
                Ok(opened) => (opened.user, opened.entry.over),
                Err(_refusal) => return Ok(PortalResponse::Denied),
            };
        if over != Over::Sftp {
            return Ok(PortalResponse::Invalid {
                message: format!("the file share {name} has no SSH host key"),
            });
        }
        let fingerprint = match sshhosts::fingerprint(key) {
            Ok(fingerprint) => fingerprint,
            Err(message) => return Ok(PortalResponse::Invalid { message }),
        };
        if self.file_known_hosts.accept(&user, name, key)? {
            let from = self.portal_from(token, now);
            self.audit.record(
                now,
                &user,
                &from,
                "portal.files.trust",
                Outcome::Allowed,
                &format!("accepted the host key {fingerprint} of the file share {name}"),
            )?;
        }
        Ok(PortalResponse::Done)
    }

    /// Records that the portal session's user signed in to the file share
    /// `name` as `account`, at `address`, and numbers the visit.
    pub(super) fn portal_files_started(
        &mut self,
        token: &str,
        name: &str,
        account: &str,
        address: IpAddr,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let used = Visit::Open { active: true };
        let (user, share) =
            match self.opened(token, name, |service| &service.file_shares, used, now)? {
                Ok(opened) => (opened.user, opened.entry),
                Err(_refusal) => return Ok(PortalResponse::Denied),
            };
        self.note_opening(&user, FileShare::KEY, name, now);
        let from = self.portal_from(token, now);
        let account = printable(account);
        self.audit.record(
            now,
            &user,
            &from,
            "portal.files.start",
            Outcome::Allowed,
            &format!(
                "opened the file share {name} ({}) at {address} as {account}",
                share.place()
            ),
        )?;
        self.file_visits.next += 1;
        let files = self.file_visits.next;
        self.file_visits.open.insert(
            files,
            Visited {
                user,
                from,
                share: name.to_owned(),
                account,
                started: now,
            },
        );
        Ok(PortalResponse::FilesOpened { files })
    }

    /// Records what the user did in the visit numbered `files`.
    pub(super) fn portal_files_did(
        &mut self,
        files: u64,
        did: &FileAction,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(visit) = self.file_visits.open.get(&files) else {
            return Ok(no_visit(files));
        };
        let (action, words) = in_words(did);
        self.audit.record(
            now,
            &visit.user,
            &visit.from,
            action,
            Outcome::Allowed,
            &format!(
                "{words} the file share {} as {}",
                visit.share, visit.account
            ),
        )?;
        Ok(PortalResponse::Done)
    }

    /// Records that the visit numbered `files` ended, for `reason`.
    pub(super) fn portal_files_ended(
        &mut self,
        files: u64,
        reason: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(ended) = self.file_visits.open.remove(&files) else {
            return Ok(no_visit(files));
        };
        self.audit.record(
            now,
            &ended.user,
            &ended.from,
            "portal.files.end",
            Outcome::Allowed,
            &format!(
                "closed the file share {} as {} after {} s: {}",
                ended.share,
                ended.account,
                now.saturating_sub(ended.started),
                printable(reason)
            ),
        )?;
        Ok(PortalResponse::Done)
    }
}

/// The reply to a record of a visit that is not open.
fn no_visit(files: u64) -> PortalResponse {
    PortalResponse::Invalid {
        message: format!("no visit to a file share numbered {files} is open"),
    }
}

/// The share a form describes, checked.
fn share_from(form: &FileShareForm) -> Result<FileShare, String> {
    let over = match form.over.as_str() {
        "smb" => Over::Smb {
            share: form.share.trim().to_owned(),
            encrypt: form.encrypt,
        },
        "sftp" => Over::Sftp,
        other => {
            return Err(format!(
                "a file share opens over smb or sftp, not '{other}'"
            ));
        }
    };
    let port = match form.port.trim() {
        "" => over.default_port(),
        text => webapps::parse_port(text)?,
    };
    let access = Access::from_form(&form.users, &form.groups, &form.checks)?;
    let share = FileShare {
        title: form.title.trim().to_owned(),
        host: catalog::parse_host(&form.host)?,
        port,
        folder: fileshares::parse_folder(&over, &form.folder)?,
        over,
        read_only: form.read_only,
        users: access.users,
        groups: access.groups,
        look: crate::applook::Look::default(),
        checks: access.checks,
    };
    share.check()?;
    Ok(share)
}

/// A share in words, for the audit log.
fn describe(share: &FileShare) -> String {
    let access = appchecks::access_words(&share.users, &share.groups, &share.checks);
    let encrypted = match &share.over {
        Over::Smb { encrypt: false, .. } => ", encryption not required",
        Over::Smb { encrypt: true, .. } | Over::Sftp => "",
    };
    let read_only = match share.read_only {
        true => ", read-only",
        false => "",
    };
    format!(
        "{}, {}{encrypted}{read_only}{access}",
        share.title,
        share.place()
    )
}

/// What the audit log calls `did`, and its words up to the file share's name.
fn in_words(did: &FileAction) -> (&'static str, String) {
    match did {
        FileAction::Downloaded { path, size } => (
            "portal.files.download",
            format!(
                "downloaded {} ({}) from",
                printable(path),
                units::amount(*size)
            ),
        ),
        FileAction::Shown { path, size } => (
            "portal.files.show",
            format!("opened {} ({}) in", printable(path), units::amount(*size)),
        ),
        FileAction::Uploaded {
            path,
            size,
            replaced,
            temporary,
        } => (
            "portal.files.upload",
            format!(
                "uploaded {} ({}{}{}) to",
                printable(path),
                units::amount(*size),
                match replaced {
                    true => ", replacing the file there",
                    false => "",
                },
                temporary.as_deref().map_or(String::new(), |name| {
                    format!("; the temporary file {} is still there", printable(name))
                }),
            ),
        ),
        FileAction::UploadBroken {
            path,
            size,
            temporary,
        } => (
            "portal.files.upload",
            format!(
                "did not finish uploading {} ({}; the temporary file {} is still there) to",
                printable(path),
                units::amount(*size),
                printable(temporary)
            ),
        ),
        FileAction::UploadCopyBroken {
            path,
            size,
            temporary,
        } => (
            "portal.files.upload",
            format!(
                "uploaded only a part of {} ({}; all of it is in the temporary file {}) to",
                printable(path),
                units::amount(*size),
                printable(temporary)
            ),
        ),
        FileAction::FolderMade { path } => (
            "portal.files.folder",
            format!("made the folder {} in", printable(path)),
        ),
        FileAction::Renamed { path, name } => (
            "portal.files.rename",
            format!("renamed {} to {} in", printable(path), printable(name)),
        ),
        FileAction::Deleted {
            path,
            folder,
            complete,
        } => (
            "portal.files.delete",
            match (folder, complete) {
                (true, true) => format!(
                    "deleted the folder {} and everything in it from",
                    printable(path)
                ),
                (true, false) => format!(
                    "deleted some of what is in the folder {} of",
                    printable(path)
                ),
                (false, _) => format!("deleted {} from", printable(path)),
            },
        ),
    }
}

/// `text` as the audit log writes it: a control character becomes a question
/// mark.
fn printable(text: &str) -> String {
    text.chars()
        .map(|character| match character.is_control() {
            true => '?',
            false => character,
        })
        .collect()
}
