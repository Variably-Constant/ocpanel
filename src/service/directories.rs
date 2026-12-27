//! Sign-in through LDAP and Active Directory directories on the service's
//! side: the directories an owner sets up, tests and removes, their buttons
//! on the sign-in pages, and a sign-in's steps around the directory's check
//! of the password, which runs as slow work with the service's lock
//! released. A person's directory groups map to an admin role and VPN
//! groups as a provider's do; an admin's second factor, or the VPN's code,
//! then follows as after a password.

use super::identity::{self, Applied, Made};
use super::portal_identity::VpnApplied;
use super::slow::{Slow, Step, Work};
use super::*;
use crate::ldapclient::{self, Failure, Person};
use crate::ldapdirs::{self, Bind, Directory};
use crate::protocol::{BindView, DirectoryButton, DirectoryFound, DirectoryView, ProviderPurpose};
use crate::signin::{self, Purpose, Source, Verified};

/// The audit log's action for a sign-in to the panel through a directory.
const ACTION: &str = "login.directory";

/// The audit log's action for a sign-in to the portal through a directory.
const PORTAL_ACTION: &str = "portal.login.directory";

/// The audit log's action for an owner's test of a directory.
const TEST_ACTION: &str = "identity.directory.test";

/// The audit action of a sign-in through a directory, on the portal when
/// `portal`.
fn action(portal: bool) -> &'static str {
    match portal {
        true => PORTAL_ACTION,
        false => ACTION,
    }
}

/// Whether `directory` signs people in to the portal when `portal`, or else
/// to the panel.
fn signs_in(directory: &Directory, portal: bool) -> bool {
    match portal {
        true => directory.applies.portal(),
        false => directory.applies.panel(),
    }
}

/// A sign-in through a directory as the browser sent it.
struct Asked {
    directory: String,
    name: String,
    password: Zeroizing<String>,
    from: String,
    /// The browser's cookie of earlier sign-ins.
    browser: Option<String>,
    purpose: ProviderPurpose,
}

/// Whose accounts sign in to the portal, or else to the panel.
fn kind(portal: bool) -> AccountKind {
    match portal {
        true => AccountKind::Vpn,
        false => AccountKind::Admin,
    }
}

/// The name typed for a sign-in as the attack protection records it.
fn typed(name: &str, portal: bool) -> String {
    match portal {
        true => name.trim().to_owned(),
        false => name.trim().to_lowercase(),
    }
}

/// A directory step prepared under the service's lock and run without it.
pub(super) enum Job {
    SignIn {
        directory: Directory,
        name: String,
        password: Zeroizing<String>,
        purpose: Purpose,
        /// The digest of the link invitation the sign-in spends once the
        /// directory accepts the password.
        invitation: Option<[u8; 32]>,
        address: IpAddr,
        browser: Option<String>,
    },
    Test {
        directory: Directory,
        name: String,
        password: Option<Zeroizing<String>>,
    },
}

/// What a directory step brought back.
#[derive(Clone)]
pub(super) enum Done {
    SignIn {
        directory: Directory,
        name: String,
        read: Result<Person, Failure>,
        purpose: Purpose,
        invitation: Option<[u8; 32]>,
        address: IpAddr,
        browser: Option<String>,
    },
    Test {
        directory: Directory,
        name: String,
        read: Result<Person, Failure>,
        password_checked: bool,
    },
}

impl Job {
    /// Sends the directory its requests; it needs no lock.
    pub(super) fn run(self) -> Done {
        match self {
            Job::SignIn {
                directory,
                name,
                password,
                purpose,
                invitation,
                address,
                browser,
            } => {
                let read = ldapclient::sign_in(&directory, &name, &password);
                Done::SignIn {
                    directory,
                    name,
                    read,
                    purpose,
                    invitation,
                    address,
                    browser,
                }
            }
            Job::Test {
                directory,
                name,
                password,
            } => {
                let read = match &password {
                    Some(password) => ldapclient::sign_in(&directory, &name, password),
                    None => ldapclient::look_up(&directory, &name),
                };
                Done::Test {
                    directory,
                    name,
                    read,
                    password_checked: password.is_some(),
                }
            }
        }
    }
}

/// `directory` as the Identity providers page shows it.
pub(super) fn view(directory: &Directory) -> DirectoryView {
    DirectoryView {
        id: directory.id.clone(),
        name: directory.name.clone(),
        url: directory.url.clone(),
        starttls: directory.starttls,
        ca_certificate: directory.ca_certificate.clone(),
        bind: match &directory.bind {
            Bind::Search {
                service_dn,
                service_password,
                base,
                attribute,
            } => BindView::Search {
                service_dn: service_dn.clone(),
                password_hint: service_password.hint(),
                base: base.clone(),
                attribute: attribute.clone(),
            },
            Bind::Pattern { pattern } => BindView::Pattern {
                pattern: pattern.clone(),
            },
        },
        groups: directory.groups.clone(),
        stable_id: directory.stable_id.clone(),
        email_attribute: directory.email_attribute.clone(),
        email_from: directory.email_from,
        applies: directory.applies,
        mappings: directory.mappings.clone(),
    }
}

/// The person `directory` signed in, as the sign-in outcomes take them:
/// known by the directory's issuer and their stable ID, named by the name
/// they typed.
fn verified(directory: &Directory, name: &str, person: &Person) -> Verified {
    Verified {
        issuer: directory.issuer(),
        subject: person.stable_id.clone(),
        preferred_username: Some(name.trim().to_owned()),
        email: person.email.clone(),
        groups: person.groups.iter().map(|group| group.dn.clone()).collect(),
    }
}

impl Service {
    /// A button for each directory that signs people in to the portal when
    /// `portal`, or else to the panel.
    pub(super) fn directory_buttons(&self, portal: bool) -> Vec<DirectoryButton> {
        self.identity_providers
            .directories()
            .iter()
            .filter(|directory| signs_in(directory, portal))
            .map(|directory| DirectoryButton {
                id: directory.id.clone(),
                name: directory.name.clone(),
            })
            .collect()
    }

    /// The first step of a request that needs a directory, as slow work or a
    /// reply.
    pub(super) fn begin_directory(&mut self, request: Request, now: u64) -> Result<Step, String> {
        let portal = matches!(request, Request::Portal { .. });
        let planned = match request {
            Request::DirectorySignIn {
                directory,
                name,
                password,
                from,
                browser,
                purpose,
            }
            | Request::Portal {
                request:
                    PortalRequest::DirectorySignIn {
                        directory,
                        name,
                        password,
                        from,
                        browser,
                        purpose,
                    },
            } => {
                let asked = Asked {
                    directory,
                    name,
                    password: Zeroizing::new(password),
                    from,
                    browser,
                    purpose,
                };
                self.plan_directory_sign_in(asked, portal, now)?
            }
            Request::TestDirectory {
                session,
                csrf,
                id,
                name,
                password,
            } => {
                let password = password.map(Zeroizing::new);
                self.plan_directory_test(&session, &csrf, &id, name, password, now)?
            }
            _ => Err(Response::Invalid {
                message: "the request needs no directory".to_owned(),
            }),
        };
        Ok(match planned {
            Ok((job, admin, from)) => Step::Slow(Work {
                slow: Slow::Directory(Box::new(job)),
                admin,
                from,
                now,
            }),
            Err(response) if portal => Step::Ready(Response::Portal {
                response: identity::portal_reply(response),
            }),
            Err(response) => Step::Ready(response),
        })
    }

    fn plan_directory_sign_in(
        &mut self,
        asked: Asked,
        portal: bool,
        now: u64,
    ) -> Result<Result<(Job, String, String), Response>, String> {
        let Asked {
            directory: id,
            name,
            password,
            from,
            browser,
            purpose,
        } = asked;
        let address = Self::sign_in_address(&from)?;
        let blocked = match portal {
            true => self.portal_limiter.blocked(address, now),
            false => self.limiter.blocked(address, now),
        };
        if let Some(retry_after) = blocked {
            self.audit.record(
                now,
                &name,
                &address.to_string(),
                action(portal),
                Outcome::Denied,
                &format!("address blocked for {retry_after} more seconds after repeated failures"),
            )?;
            return Ok(Err(Response::Locked { retry_after }));
        }
        let Some(directory) = self
            .identity_providers
            .directory(&id)
            .filter(|directory| signs_in(directory, portal))
            .cloned()
        else {
            return Ok(Err(Response::ProviderRefused {
                message: match portal {
                    true => "That sign-in option is not set up on this portal.",
                    false => "That sign-in option is not set up on this panel.",
                }
                .to_owned(),
            }));
        };
        let known = typed(&name, portal);
        let spot = self.typed_spot(kind(portal), &known, address, browser.as_deref(), now);
        if self.paused(kind(portal), &known, spot, action(portal), now)? {
            return Ok(Err(Response::Paused));
        }
        let (purpose, invitation) = match self.resolve_purpose(purpose, portal, false, now)? {
            Ok(resolved) => resolved,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let job = Job::SignIn {
            directory,
            name,
            password,
            purpose,
            invitation,
            address,
            browser,
        };
        Ok(Ok((job, String::new(), address.to_string())))
    }

    fn plan_directory_test(
        &mut self,
        session: &str,
        csrf: &str,
        id: &str,
        name: String,
        password: Option<Zeroizing<String>>,
        now: u64,
    ) -> Result<Result<(Job, String, String), Response>, String> {
        let session = match self.owner_checked(session, csrf, TEST_ACTION, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(directory) = self.identity_providers.directory(id).cloned() else {
            return Ok(Err(Response::Invalid {
                message: format!("there is no directory '{id}'"),
            }));
        };
        if password.is_none() && matches!(directory.bind, Bind::Pattern { .. }) {
            return Ok(Err(Response::Invalid {
                message: "this directory binds to a DN pattern, so a test needs the person's \
                          password"
                    .to_owned(),
            }));
        }
        let job = Job::Test {
            directory,
            name,
            password,
        };
        Ok(Ok((job, session.admin, session.from.to_string())))
    }

    /// Records what a directory step brought back and replies.
    pub(super) fn finished_directory(
        &mut self,
        done: Done,
        admin: &str,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        match done {
            Done::SignIn {
                directory,
                name,
                read,
                purpose,
                invitation,
                address,
                browser,
            } => {
                let portal = purpose.portal();
                let place = (address, browser.as_deref());
                let person = match read {
                    Ok(person) => person,
                    Err(failure) => {
                        return self
                            .directory_refused(&directory, &name, failure, portal, place, now);
                    }
                };
                if let Some(digest) = invitation
                    && !self.spend_invitation(&digest, portal)
                {
                    let message = format!(
                        "This link invitation has expired or was already used. Ask {} for a new one.",
                        match portal {
                            true => "an admin",
                            false => "an owner",
                        }
                    );
                    return Ok(match portal {
                        true => Response::Portal {
                            response: PortalResponse::ProviderRefused { message },
                        },
                        false => Response::ProviderRefused { message },
                    });
                }
                let verified = verified(&directory, &name, &person);
                let source = Source {
                    id: &directory.id,
                    name: &directory.name,
                    mapped: ldapdirs::map_groups(&directory.mappings, &person.groups),
                };
                match portal {
                    true => Ok(Response::Portal {
                        response: self.finished_portal_directory(
                            &directory, &source, &verified, &purpose, place, now,
                        )?,
                    }),
                    false => self.finished_panel_directory(
                        &directory, &source, &verified, &purpose, place, now,
                    ),
                }
            }
            Done::Test {
                directory,
                name,
                read,
                password_checked,
            } => {
                let (outcome, detail, response) = match read {
                    Ok(person) => {
                        let mapped = ldapdirs::map_groups(&directory.mappings, &person.groups);
                        let detail = format!(
                            "looked up {name} at {}{}: {} groups",
                            directory.name,
                            match password_checked {
                                true => " with their password",
                                false => "",
                            },
                            person.groups.len()
                        );
                        let found = DirectoryFound {
                            dn: person.dn,
                            stable_id: person.stable_id,
                            email: person.email,
                            groups: person
                                .groups
                                .into_iter()
                                .map(|group| (group.dn, group.name))
                                .collect(),
                            role: mapped.role,
                            vpn_groups: mapped.vpn_groups,
                            password_checked,
                        };
                        (
                            Outcome::Allowed,
                            detail,
                            Response::DirectoryChecked {
                                found: Box::new(found),
                            },
                        )
                    }
                    Err(Failure::Refused(reason) | Failure::Unavailable(reason)) => (
                        Outcome::Denied,
                        format!("{} could not look up {name}: {reason}", directory.name),
                        Response::Invalid { message: reason },
                    ),
                };
                self.audit
                    .record(now, admin, from, TEST_ACTION, outcome, &detail)?;
                Ok(response)
            }
        }
    }

    /// The reply to a sign-in the directory did not accept. A wrong name or
    /// password counts against the address, and from an unknown place for the
    /// attack protection; a directory that could not reply does not.
    fn directory_refused(
        &mut self,
        directory: &Directory,
        name: &str,
        failure: Failure,
        portal: bool,
        (address, browser): (IpAddr, Option<&str>),
        now: u64,
    ) -> Result<Response, String> {
        let from = address.to_string();
        let message = match failure {
            Failure::Refused(reason) => {
                match portal {
                    true => self.portal_limiter.failure(address, now),
                    false => self.limiter.failure(address, now),
                };
                let known = typed(name, portal);
                let spot = self.typed_spot(kind(portal), &known, address, browser, now);
                self.failed_elsewhere(kind(portal), &known, spot, false, now)?;
                self.audit.record(
                    now,
                    name,
                    &from,
                    action(portal),
                    Outcome::Denied,
                    &format!("{} refused the sign-in: {reason}", directory.name),
                )?;
                format!("{} did not accept that name and password.", directory.name)
            }
            Failure::Unavailable(reason) => {
                self.audit.record(
                    now,
                    name,
                    &from,
                    action(portal),
                    Outcome::Denied,
                    &format!("{} could not check the sign-in: {reason}", directory.name),
                )?;
                format!(
                    "{} cannot check passwords right now. Try again later.",
                    directory.name
                )
            }
        };
        Ok(match portal {
            true => Response::Portal {
                response: PortalResponse::ProviderRefused { message },
            },
            false => Response::ProviderRefused { message },
        })
    }

    /// An admin sign-in the directory accepted: the outcome of the person's
    /// link and groups, then the panel's second factor as after a password.
    fn finished_panel_directory(
        &mut self,
        directory: &Directory,
        source: &Source,
        verified: &Verified,
        purpose: &Purpose,
        (address, browser): (IpAddr, Option<&str>),
        now: u64,
    ) -> Result<Response, String> {
        let from = address.to_string();
        let outcome = signin::admin_outcome_from(self.store.list(), source, verified, purpose);
        let made = Made {
            enrollment_open: true,
            action: ACTION,
        };
        let name = match self.apply_admin_outcome(outcome, source, verified, &made, &from, now)? {
            Applied::Reply(response) => return Ok(response),
            Applied::SignIn(name) => name,
        };
        let spot = self.spot(AccountKind::Admin, &name, address, browser, now);
        if self.paused_although_right(AccountKind::Admin, &name, spot, ACTION, now)? {
            return Ok(Response::Paused);
        }
        let entry = self.admin_mut(&name)?;
        if let Some(until) = entry.locked_until
            && now < until
        {
            let retry_after = until - now;
            self.audit.record(
                now,
                &name,
                &from,
                ACTION,
                Outcome::Denied,
                &format!("account locked for {retry_after} more seconds"),
            )?;
            return Ok(Response::Locked { retry_after });
        }
        for linked in &mut entry.identities {
            if linked.is(&verified.issuer, &verified.subject) {
                linked.last_used = Some(now);
                linked.label = identity::label(verified);
            }
        }
        let admin = entry.clone();
        self.store.save()?;
        self.limiter.success(address);
        let groups: Vec<ldapdirs::Group> = verified
            .groups
            .iter()
            .map(|dn| ldapdirs::Group::of(dn))
            .collect();
        let accepted = Accepted::directory(&directory.name, &groups);
        self.password_accepted(&admin, spot, &accepted, now)
    }

    /// A portal sign-in the directory accepted: the outcome of the person's
    /// link and groups, then the VPN's code as after a VPN password.
    fn finished_portal_directory(
        &mut self,
        directory: &Directory,
        source: &Source,
        verified: &Verified,
        purpose: &Purpose,
        (address, browser): (IpAddr, Option<&str>),
        now: u64,
    ) -> Result<PortalResponse, String> {
        let from = address.to_string();
        let names: Vec<String> = self
            .users
            .list()?
            .iter()
            .map(|user| user.name.clone())
            .collect();
        let outcome = signin::vpn_outcome_from(
            &names,
            &self.profiles,
            source,
            verified,
            purpose,
            !self.identity_providers.portal_password_refused(),
        );
        let applied = self.apply_vpn_outcome(
            outcome,
            source,
            directory.email_from,
            verified,
            PORTAL_ACTION,
            &from,
            now,
        )?;
        let (name, created, note) = match applied {
            VpnApplied::Reply(response) => return Ok(response),
            VpnApplied::SignIn {
                name,
                created,
                note,
            } => (name, created, note),
        };
        let spot = self.spot(AccountKind::Vpn, &name, address, browser, now);
        if self.paused_although_right(AccountKind::Vpn, &name, spot, PORTAL_ACTION, now)? {
            return Ok(PortalResponse::Paused);
        }
        if let Some(retry_after) = self.portal_lockout.locked(&name, now) {
            self.audit.record(
                now,
                &name,
                &from,
                PORTAL_ACTION,
                Outcome::Denied,
                &format!("refused for {retry_after} more seconds after repeated failures"),
            )?;
            return Ok(PortalResponse::Locked { retry_after });
        }
        self.portal_limiter.success(address);
        self.profiles.used_identity(
            &name,
            &verified.issuer,
            &verified.subject,
            identity::label(verified),
            now,
        )?;
        let what = format!("{} directory password{note}", directory.name);
        let mut response = self.portal_password_accepted(&name, spot, None, &what, now)?;
        if let PortalResponse::SignedIn { created: made, .. } = &mut response {
            *made = created;
        }
        Ok(response)
    }

    pub(super) fn put_directory(
        &mut self,
        token: &str,
        csrf: &str,
        mut directory: Directory,
        adding: bool,
        now: u64,
    ) -> Result<Response, String> {
        let action = "identity.directory.put";
        let session = match self.owner_checked(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let id = directory.id.clone();
        let name = directory.name.clone();
        let result = match (adding, self.identity_providers.directory(&id).cloned()) {
            (true, Some(_saved)) => {
                Err(format!("a directory with the ID '{id}' is already set up"))
            }
            (false, None) => Err(format!("there is no directory '{id}'")),
            (true, None) => self
                .identity_providers
                .put_directory(directory)
                .map(|()| format!("added the directory {name} ({id})")),
            (false, Some(saved)) => {
                if let (
                    Bind::Search {
                        service_password, ..
                    },
                    Bind::Search {
                        service_password: saved_password,
                        ..
                    },
                ) = (&mut directory.bind, &saved.bind)
                    && service_password.expose().is_empty()
                {
                    *service_password = saved_password.clone();
                }
                self.identity_providers
                    .put_directory(directory)
                    .map(|()| format!("changed the directory {name} ({id})"))
            }
        };
        self.record_provider_change(&session, action, result, now)
    }

    pub(super) fn remove_directory(
        &mut self,
        token: &str,
        csrf: &str,
        id: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "identity.directory.remove";
        let session = match self.owner_checked(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let result = match self.identity_providers.remove_directory(id) {
            true => {
                let admins = self.release_roles(id)?;
                let users = self.profiles.release_groups(id)?;
                Ok(format!(
                    "removed the directory {id}{}",
                    identity::released_words(&admins, &users)
                ))
            }
            false => Err(format!("there is no directory '{id}'")),
        };
        self.record_provider_change(&session, action, result, now)
    }
}
