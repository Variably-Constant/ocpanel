//! Sign-in to the user portal through outside identity providers, on the
//! service's side: the buttons the portal's sign-in page shows, what a
//! verified sign-in comes to for a VPN user, and linking and unlinking
//! VPN users' provider accounts, by the users themselves or through a link
//! invitation an owner or operator creates.

use super::identity::{INVITATION_FOR, INVITATION_PATH, Through, label, who};
use super::*;
use crate::identities::{ACCESS_NAME, ACCESS_PROVIDER, EmailFrom, LinkedIdentity, Provider};
use crate::oidcexchange::Cached;
use crate::protocol::ProviderButton;
use crate::signin::{self, Pending, Source, Verified, VpnOutcome};

/// The audit log's action for a portal sign-in through a provider.
pub(super) const ACTION: &str = "portal.login.provider";

/// What a portal sign-in's outcome came to: a VPN user to sign in, made by
/// this sign-in when `created`, with `note` for the end of the audit entry;
/// or the reply that ends the sign-in.
pub(super) enum VpnApplied {
    SignIn {
        name: String,
        created: bool,
        note: String,
    },
    Reply(PortalResponse),
}

/// The account `verified` names at the provider or directory `source`,
/// linked at `now`.
fn linked_identity(source: &str, verified: &Verified, now: u64) -> LinkedIdentity {
    LinkedIdentity {
        provider: source.to_owned(),
        issuer: verified.issuer.clone(),
        subject: verified.subject.clone(),
        label: label(verified),
        linked: now,
        last_used: None,
    }
}

/// The email `verified` names at `source`, when it is one the mail server
/// sends to.
fn usable_email<'a>(verified: &'a Verified, source: &str) -> Result<Option<&'a str>, String> {
    let Some(email) = verified.email.as_deref().map(str::trim) else {
        return Ok(None);
    };
    match crate::alerts::check_address(email) {
        Ok(()) => Ok(Some(email)),
        Err(reason) => Err(format!(
            "the email {email} from {source} was not used: {reason}"
        )),
    }
}

impl Service {
    /// The providers whose buttons the portal's sign-in page shows, and
    /// whether it shows the password form.
    pub(super) fn portal_sign_in_providers(&self) -> PortalResponse {
        PortalResponse::SignInProviders {
            providers: self.portal_buttons(),
            directories: self.directory_buttons(true),
            password_form: !self.identity_providers.portal_password_refused(),
        }
    }

    /// A button for each provider that signs VPN users in to the portal.
    pub(super) fn portal_buttons(&self) -> Vec<ProviderButton> {
        self.identity_providers
            .list()
            .iter()
            .filter(|provider| provider.applies.portal())
            .map(|provider| ProviderButton {
                id: provider.id.clone(),
                name: provider.name.clone(),
                preset: provider.preset,
            })
            .collect()
    }

    /// The name of the provider or directory `id`, or its ID once it is
    /// removed.
    pub(super) fn provider_name(&self, id: &str) -> String {
        if id == ACCESS_PROVIDER {
            return ACCESS_NAME.to_owned();
        }
        let provider = self
            .identity_providers
            .get(id)
            .map(|provider| &provider.name);
        let directory = self
            .identity_providers
            .directory(id)
            .map(|directory| &directory.name);
        match provider.or(directory) {
            Some(name) => name.clone(),
            None => id.to_owned(),
        }
    }

    /// Records what a verified portal sign-in comes to, and replies to the
    /// portal.
    pub(super) fn finished_portal_finish(
        &mut self,
        provider: &Provider,
        read: Result<Box<(Verified, Cached)>, String>,
        pending: &Pending,
        address: IpAddr,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let from = address.to_string();
        let (verified, cached) = match read {
            Ok(pair) => *pair,
            Err(error) => {
                self.audit.record(
                    now,
                    "-",
                    &from,
                    ACTION,
                    Outcome::Denied,
                    &format!("the sign-in through {} failed: {error}", provider.name),
                )?;
                return Ok(PortalResponse::ProviderRefused {
                    message: format!(
                        "The sign-in at {} could not be completed. Try again.",
                        provider.name
                    ),
                });
            }
        };
        self.provider_cache.insert(provider.id.clone(), cached);
        let source = Source::provider(provider, &verified);
        let names: Vec<String> = self
            .users
            .list()?
            .iter()
            .map(|user| user.name.clone())
            .collect();
        let outcome = signin::vpn_outcome_from(
            &names,
            &self.profiles,
            &source,
            &verified,
            &pending.purpose,
            !self.identity_providers.portal_password_refused(),
        );
        match self.apply_vpn_outcome(
            outcome,
            &source,
            provider.email_from,
            &verified,
            ACTION,
            &from,
            now,
        )? {
            VpnApplied::Reply(response) => Ok(response),
            VpnApplied::SignIn {
                name,
                created,
                note,
            } => self.portal_provider_session(
                &name,
                &Through::provider(provider, &verified),
                address,
                created,
                &note,
                now,
            ),
        }
    }

    /// Applies `outcome` to the person `verified` names at `source`:
    /// refuses them, audited as `action`, links their identity, makes their
    /// VPN user, or sets their VPN groups from their groups and, as
    /// `email_from` says, their email.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_vpn_outcome(
        &mut self,
        outcome: VpnOutcome,
        source: &Source,
        email_from: EmailFrom,
        verified: &Verified,
        action: &str,
        from: &str,
        now: u64,
    ) -> Result<VpnApplied, String> {
        let account = who(verified);
        let refused =
            |message: String| VpnApplied::Reply(PortalResponse::ProviderRefused { message });
        match outcome {
            VpnOutcome::Refuse { audit, message } => {
                self.audit
                    .record(now, &account, from, action, Outcome::Denied, &audit)?;
                Ok(refused(message))
            }
            VpnOutcome::Link { name, already } => {
                if !already {
                    if let Some(reason) = self.refusing_changes(now) {
                        return Ok(refused(format!(
                            "Linking cannot be done on this server now: {reason}"
                        )));
                    }
                    self.profiles
                        .link(&name, linked_identity(source.id, verified, now))?;
                    self.audit.record(
                        now,
                        &name,
                        from,
                        "portal.identity.link",
                        Outcome::Allowed,
                        &format!("linked the {} account {account}", source.name),
                    )?;
                }
                Ok(VpnApplied::Reply(PortalResponse::IdentityLinked {
                    user: name,
                    already,
                }))
            }
            VpnOutcome::Create { name, groups } => {
                if let Some(email) = verified.email.as_deref()
                    && let Some(pulled) = self.pulled_user_with_email(source.id, email)
                {
                    self.audit.record(
                        now,
                        &account,
                        from,
                        action,
                        Outcome::Denied,
                        &format!(
                            "the {} account {account} is not the Google account the pull linked \
                             to {pulled}; refused instead of adding a second VPN user",
                            source.name
                        ),
                    )?;
                    return Ok(refused(
                        "Your VPN account is linked to another Google account. Ask an admin."
                            .to_owned(),
                    ));
                }
                if let Some(reason) = self.refusing_changes(now) {
                    return Ok(refused(format!(
                        "Your first sign-in through {} creates your VPN account, which this \
                         server cannot do now: {reason}",
                        source.name
                    )));
                }
                let (_unknown, hash) = self.new_vpn_password()?;
                self.users.set_password_hash(&name, &groups, &hash)?;
                self.profiles
                    .link(&name, linked_identity(source.id, verified, now))?;
                self.profiles.set_groups_from(&name, Some(source.id))?;
                let mut detail = format!(
                    "added {name} in {} at the first portal sign-in of the {} account {account}, \
                     from its groups",
                    groups.join(", "),
                    source.name
                );
                match usable_email(verified, source.name) {
                    Ok(Some(email)) => {
                        self.profiles.set_email(&name, email)?;
                        detail.push_str(&format!("; their email is {email}"));
                    }
                    Ok(None) => {}
                    Err(note) => detail.push_str(&format!("; {note}")),
                }
                self.audit
                    .record(now, &name, from, "vpn.user.add", Outcome::Allowed, &detail)?;
                Ok(VpnApplied::SignIn {
                    name,
                    created: true,
                    note: String::new(),
                })
            }
            VpnOutcome::SignIn { name, groups } => {
                let users = self.users.list()?;
                let Some(user) = users.iter().find(|user| user.name == name) else {
                    return Ok(refused(
                        "Your VPN account no longer exists. Ask an admin.".to_owned(),
                    ));
                };
                if user.locked {
                    self.audit.record(
                        now,
                        &name,
                        from,
                        action,
                        Outcome::Denied,
                        &format!(
                            "the VPN user is locked; refused the {} account {account}",
                            source.name
                        ),
                    )?;
                    return Ok(refused(
                        "Your VPN account is locked. Ask an admin.".to_owned(),
                    ));
                }
                let new_groups = groups.filter(|groups| {
                    *groups != user.groups || self.profiles.groups_from(&name) != Some(source.id)
                });
                let (new_email, note) = match email_from {
                    EmailFrom::FirstSignIn => (None, String::new()),
                    EmailFrom::EverySignIn => match usable_email(verified, source.name) {
                        Ok(Some(email)) if self.profiles.email(&name) != Some(email) => {
                            (Some(email.to_owned()), String::new())
                        }
                        Ok(_) => (None, String::new()),
                        Err(note) => (None, format!("; {note}")),
                    },
                };
                if (new_groups.is_some() || new_email.is_some())
                    && let Some(reason) = self.refusing_changes(now)
                {
                    return Ok(refused(format!(
                        "Your account at {} changed, which this server cannot record now: \
                         {reason}",
                        source.name
                    )));
                }
                if let Some(groups) = new_groups {
                    if groups != user.groups {
                        self.users.set_groups(&name, &groups)?;
                        self.audit.record(
                            now,
                            &name,
                            from,
                            "vpn.user.groups",
                            Outcome::Allowed,
                            &format!(
                                "set {name}'s groups to {} from their groups at {}",
                                groups.join(", "),
                                source.name
                            ),
                        )?;
                    }
                    self.profiles.set_groups_from(&name, Some(source.id))?;
                }
                if let Some(email) = new_email {
                    self.profiles.set_email(&name, &email)?;
                    self.audit.record(
                        now,
                        &name,
                        from,
                        "vpn.user.email",
                        Outcome::Allowed,
                        &format!(
                            "set {name}'s email to {email} from their {} account",
                            source.name
                        ),
                    )?;
                }
                Ok(VpnApplied::SignIn {
                    name,
                    created: false,
                    note,
                })
            }
        }
    }

    /// Signs in the VPN user `name` to the portal through the outside
    /// identity `through`, as a password sign-in does after its code is
    /// checked, with a full session. The checks of the provider, or of
    /// Cloudflare Access, count as the second factor. `created` is true when
    /// this sign-in created the user. `note` goes at the end of the audit
    /// entry. The location checks may refuse it, as any portal sign-in.
    pub(super) fn portal_provider_session(
        &mut self,
        name: &str,
        through: &Through,
        address: IpAddr,
        created: bool,
        note: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        if self.portal_place_refused(name, address, now)? {
            return Ok(PortalResponse::LocationRefused);
        }
        self.portal_limiter.success(address);
        self.portal_lockout.success(name);
        self.signed_in_from(AccountKind::Vpn, name, address, now)?;
        self.profiles.used_identity(
            name,
            through.issuer,
            through.subject,
            through.label.clone(),
            now,
        )?;
        let issued = self
            .portal_sessions
            .create_through(name, through.id, address, now)?;
        self.audit.record(
            now,
            name,
            &address.to_string(),
            ACTION,
            Outcome::Allowed,
            &format!(
                "signed in through {} as {}{note}",
                through.by, through.account
            ),
        )?;
        Ok(PortalResponse::SignedIn {
            session: issued.token,
            csrf: issued.csrf,
            user: name.to_owned(),
            scope: PortalScope::Full,
            expires: issued.expires,
            created,
        })
    }

    /// Unlinks the provider account (`issuer`, `subject`) from the portal
    /// session's own user.
    pub(super) fn portal_unlink_identity(
        &mut self,
        token: &str,
        csrf: &str,
        (issuer, subject): (&str, &str),
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(session) = self.portal_checked(token, csrf, now) else {
            return Ok(PortalResponse::Denied);
        };
        if session.scope != PortalScope::Full {
            return Ok(PortalResponse::Denied);
        }
        let Some(removed) = self.profiles.unlink(&session.user, issuer, subject)? else {
            return Ok(PortalResponse::Invalid {
                message: "that sign-in is not linked to your account".to_owned(),
            });
        };
        self.audit.record(
            now,
            &session.user,
            &session.from.to_string(),
            "portal.identity.unlink",
            Outcome::Allowed,
            &format!(
                "unlinked their {} sign-in",
                self.provider_name(&removed.provider)
            ),
        )?;
        Ok(PortalResponse::Done)
    }

    /// Unlinks the provider account (`issuer`, `subject`) from the VPN user
    /// `user`, for an owner or an operator.
    pub(super) fn unlink_vpn_identity(
        &mut self,
        token: &str,
        csrf: &str,
        user: &str,
        (issuer, subject): (&str, &str),
        now: u64,
    ) -> Result<Response, String> {
        let action = "vpn.user.identity.unlink";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(removed) = self.profiles.unlink(user, issuer, subject)? else {
            return Ok(Response::Invalid {
                message: "that sign-in is not linked to the VPN user".to_owned(),
            });
        };
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!(
                "unlinked {user}'s {} sign-in",
                self.provider_name(&removed.provider)
            ),
        )?;
        Ok(Response::Done)
    }

    /// A one-time link invitation on the user portal for the VPN user
    /// `user`, for an owner or an operator.
    pub(super) fn make_vpn_link_invitation(
        &mut self,
        token: &str,
        csrf: &str,
        user: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "vpn.user.invitation";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(origin) = self.onboarding.portal.clone() else {
            return Ok(Response::Invalid {
                message: "the user portal is off, so a link invitation has nowhere to lead"
                    .to_owned(),
            });
        };
        if !self.identity_providers.any_for_portal()
            && !self.access_fronts(crate::protocol::AccessPlace::Portal)
        {
            return Ok(Response::Invalid {
                message: "no identity provider signs VPN users in to the portal".to_owned(),
            });
        }
        if !self.users.list()?.iter().any(|known| known.name == user) {
            return Ok(Response::Invalid {
                message: format!("there is no user named {user}"),
            });
        }
        self.vpn_link_invitations
            .retain(|_, (_, expires)| *expires > now);
        let invitation = secret::token()?;
        let expires = now + INVITATION_FOR;
        self.vpn_link_invitations
            .insert(secret::digest(&invitation), (user.to_owned(), expires));
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("made a link invitation for {user}"),
        )?;
        Ok(Response::LinkInvitation {
            url: format!("{origin}{INVITATION_PATH}?token={invitation}"),
            expires,
        })
    }
}
