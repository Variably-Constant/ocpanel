//! Sign-in through outside identity providers on the service's side: the
//! buttons the sign-in page shows, the providers an owner sets up, linking
//! and unlinking provider accounts and owners' link invitations, and a
//! sign-in's steps around the requests to the provider, which run as slow
//! work with the service's lock released.

use super::app_checks::Proof;
use super::slow::{Slow, Step, Work};
use super::*;
use crate::identities::{self, LinkedIdentity, PasswordForm, PortalPasswordForm, Preset, Provider};
use crate::oidcclient;
use crate::oidcexchange::{self, Cached, Callback, Sources};
use crate::protocol::{GroupSourceView, ProviderButton, ProviderPurpose, ProviderView};
use crate::signin::{self, AdminOutcome, Pending, Purpose, Source, Verified};

/// The refusal for an admin who is not an owner on the Identity providers
/// page.
const SIGN_IN_OWNERS: &str = "only owners can set up sign-in through identity providers";

/// The refusal for linking an account from a session whose sign-in is not
/// recent.
pub(super) const LINK_NEEDS_SIGN_IN: &str = "Sign in again before you link an account.";

/// The refusal for linking an account from a portal session whose user gives
/// a passkey or one-time code first.
pub(super) const LINK_NEEDS_CONFIRMING: &str = "Confirm it is you before you link an account.";

/// The refusal for linking an account from a portal session that lacks
/// `proof`.
pub(super) fn link_refusal(proof: Proof) -> String {
    match proof {
        Proof::Confirm => LINK_NEEDS_CONFIRMING,
        Proof::SignIn => LINK_NEEDS_SIGN_IN,
    }
    .to_owned()
}

/// Seconds a link invitation stays usable.
pub(super) const INVITATION_FOR: u64 = 24 * 3600;

/// The path identity providers send admins back to.
pub const CALLBACK_PATH: &str = "/signin/callback";

/// The path a link invitation opens.
pub const INVITATION_PATH: &str = "/signin/invitation";

/// A step of a provider sign-in that sends requests to the provider,
/// prepared under the service's lock and run without it.
pub(super) enum ProviderJob {
    Begin {
        provider: Provider,
        cached: Option<Cached>,
        purpose: Purpose,
        address: IpAddr,
        redirect_uri: String,
    },
    Finish {
        provider: Provider,
        cached: Option<Cached>,
        pending: Pending,
        code: String,
        address: IpAddr,
        redirect_uri: String,
    },
    Test {
        provider: Provider,
    },
}

/// What a provider's redirect back to the panel contained: the code to
/// exchange or the error it named, and the issuer it named, if any.
struct ProviderReply {
    code: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}

/// What a provider job brought back.
#[derive(Clone)]
pub(super) enum ProviderDone {
    Begin {
        provider: Provider,
        read: Result<Cached, String>,
        purpose: Purpose,
        address: IpAddr,
        redirect_uri: String,
    },
    Finish {
        provider: Provider,
        read: Result<Box<(Verified, Cached)>, String>,
        pending: Pending,
        address: IpAddr,
    },
    Test {
        provider: Provider,
        read: Result<Cached, String>,
    },
}

/// What an outside sign-in's outcome came to: an admin to sign in, or the
/// reply that ends the sign-in.
#[allow(clippy::large_enum_variant)]
pub(super) enum Applied {
    SignIn(String),
    Reply(Response),
}

/// A sign-in's purpose with the digest of the link invitation it names, or
/// the reply that refuses it.
pub(super) type Resolved = Result<(Purpose, Option<[u8; 32]>), Response>;

/// How an outside sign-in source makes accounts and audits its refusals.
pub(super) struct Made {
    /// Whether an admin made at a first sign-in may set up a second factor
    /// from anywhere once, as an admin an owner adds may.
    pub(super) enrollment_open: bool,
    /// The audit action of a refusal.
    pub(super) action: &'static str,
}

/// The outside identity a sign-in came through.
pub(super) struct Through<'a> {
    /// The provider's ID, or [`identities::ACCESS_PROVIDER`].
    pub(super) id: &'a str,
    /// What the audit log and alerts call it.
    pub(super) by: &'a str,
    pub(super) issuer: &'a str,
    pub(super) subject: &'a str,
    /// What the pages show for the account: its email or user name.
    pub(super) label: Option<String>,
    /// How the audit log names the account.
    pub(super) account: String,
    /// The account's groups, as the provider wrote them.
    pub(super) groups: &'a [String],
}

impl<'a> Through<'a> {
    /// The account `verified` names at `provider`.
    pub(super) fn provider(provider: &'a Provider, verified: &'a Verified) -> Through<'a> {
        Through {
            id: &provider.id,
            by: &provider.name,
            issuer: &verified.issuer,
            subject: &verified.subject,
            label: label(verified),
            account: who(verified),
            groups: &verified.groups,
        }
    }
}

impl ProviderJob {
    /// Sends the job's requests to the provider; it needs no lock.
    pub(super) fn run(self, now: u64) -> ProviderDone {
        match self {
            ProviderJob::Begin {
                provider,
                cached,
                purpose,
                address,
                redirect_uri,
            } => {
                let read = oidcexchange::agent(&provider)
                    .and_then(|agent| oidcexchange::fresh(&agent, &provider, cached, now));
                ProviderDone::Begin {
                    provider,
                    read,
                    purpose,
                    address,
                    redirect_uri,
                }
            }
            ProviderJob::Finish {
                provider,
                cached,
                pending,
                code,
                address,
                redirect_uri,
            } => {
                let read = oidcexchange::agent(&provider).and_then(|agent| {
                    let mut cached = oidcexchange::fresh(&agent, &provider, cached, now)?;
                    let callback = Callback {
                        code: &code,
                        redirect_uri: &redirect_uri,
                    };
                    let verified = oidcexchange::finish(
                        &agent,
                        &provider,
                        &mut cached,
                        &Sources::default(),
                        &pending,
                        callback,
                        now,
                    )?;
                    Ok(Box::new((verified, cached)))
                });
                ProviderDone::Finish {
                    provider,
                    read,
                    pending,
                    address,
                }
            }
            ProviderJob::Test { provider } => {
                let read = oidcexchange::agent(&provider)
                    .and_then(|agent| oidcexchange::discover(&agent, &provider, now));
                ProviderDone::Test { provider, read }
            }
        }
    }
}

/// The scopes a sign-in through `provider` requests beside `openid`: the
/// profile and email, its own, and for Microsoft Entra ID the User.Read
/// permission Microsoft Graph needs to list the person's groups.
fn scopes(provider: &Provider) -> Vec<String> {
    let mut scopes = vec!["profile".to_owned(), "email".to_owned()];
    if provider.preset == Preset::Entra {
        scopes.push("User.Read".to_owned());
    }
    for scope in &provider.scopes {
        if !scopes.contains(scope) {
            scopes.push(scope.clone());
        }
    }
    scopes
}

/// The name a refusal or audit entry gives the provider's account.
pub(super) fn who(verified: &Verified) -> String {
    match (&verified.email, &verified.preferred_username) {
        (Some(email), _) => email.clone(),
        (None, Some(name)) => name.clone(),
        (None, None) => verified.subject.clone(),
    }
}

/// The name the account pages, Admins and VPN users show for `verified`'s
/// account: its email, else its user name, at most 254 characters.
pub(super) fn label(verified: &Verified) -> Option<String> {
    verified
        .email
        .as_ref()
        .or(verified.preferred_username.as_ref())
        .map(|name| name.chars().take(254).collect())
}

/// An error code a provider sent back, as letters, digits and underscores,
/// so it can be shown and logged safely.
fn safe_code(code: &str) -> String {
    let kept: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect();
    match kept.is_empty() {
        true => "an unnamed error".to_owned(),
        false => kept,
    }
}

/// The audit log's action for a sign-in through a provider: on the portal
/// when `portal`, or else on the panel.
fn sign_in_action(portal: bool) -> &'static str {
    match portal {
        true => "portal.login.provider",
        false => "login.provider",
    }
}

/// The end of the audit entry of a provider's or directory's removal: the
/// `admins` whose roles and the `users` whose VPN groups its groups no
/// longer set.
pub(super) fn released_words(admins: &[String], users: &[String]) -> String {
    let mut words = String::new();
    if !admins.is_empty() {
        words.push_str(&format!(
            ", whose groups no longer set the roles of {}",
            admins.join(", ")
        ));
    }
    if !users.is_empty() {
        words.push_str(&format!(
            "{} the VPN groups of {}",
            match admins.is_empty() {
                true => ", whose groups no longer set",
                false => " or",
            },
            users.join(", ")
        ));
    }
    words
}

/// `response`, a provider step's reply to the panel, as the portal's.
pub(super) fn portal_reply(response: Response) -> PortalResponse {
    match response {
        Response::Locked { retry_after } => PortalResponse::Locked { retry_after },
        Response::Paused => PortalResponse::Paused,
        Response::ProviderRefused { message } => PortalResponse::ProviderRefused { message },
        Response::ProviderRedirect { url, binding } => {
            PortalResponse::ProviderRedirect { url, binding }
        }
        Response::Denied => PortalResponse::Denied,
        Response::Invalid { message } => PortalResponse::Invalid { message },
        Response::Error { message } => PortalResponse::Error { message },
        Response::Portal { response } => response,
        other => PortalResponse::Error {
            message: format!("a provider step for the portal replied with {other:?}"),
        },
    }
}

/// `provider` as the Identity providers page shows it.
fn view(provider: &Provider) -> ProviderView {
    ProviderView {
        id: provider.id.clone(),
        name: provider.name.clone(),
        preset: provider.preset,
        issuer: provider.issuer.clone(),
        client_id: provider.client_id.clone(),
        secret_hint: match provider.client_secret.expose().is_empty() {
            true => String::new(),
            false => provider.client_secret.hint(),
        },
        scopes: provider.scopes.clone(),
        applies: provider.applies,
        groups: match &provider.groups {
            identities::GroupSource::Claim { name } => {
                GroupSourceView::Claim { name: name.clone() }
            }
            identities::GroupSource::MicrosoftGraph => GroupSourceView::MicrosoftGraph,
            identities::GroupSource::GoogleAdmin {
                service_account,
                admin,
            } => GroupSourceView::GoogleAdmin {
                service_account: serde_json::from_str::<serde_json::Value>(
                    service_account.expose(),
                )
                .map_err(|error| error.to_string())
                .and_then(|value| {
                    value
                        .get("client_email")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .ok_or_else(|| "no client_email".to_owned())
                })
                .unwrap_or_else(|reason| format!("unreadable: {reason}")),
                admin: admin.clone(),
            },
            identities::GroupSource::None => GroupSourceView::None,
        },
        allowed_domains: provider.allowed_domains.clone(),
        ca_certificate: provider.ca_certificate.clone(),
        mappings: provider.mappings.clone(),
        email_from: provider.email_from,
    }
}

impl Service {
    /// The address identity providers send admins back to.
    fn callback_uri(&self) -> String {
        format!("{}{CALLBACK_PATH}", self.panel_origin)
    }

    /// The providers and directories whose buttons the panel's sign-in page
    /// shows, and who may still use the password form.
    pub(super) fn sign_in_providers(&self) -> Response {
        Response::SignInProviders {
            providers: self
                .identity_providers
                .list()
                .iter()
                .filter(|provider| provider.applies.panel())
                .map(|provider| ProviderButton {
                    id: provider.id.clone(),
                    name: provider.name.clone(),
                    preset: provider.preset,
                })
                .collect(),
            directories: self.directory_buttons(false),
            password_form: self.identity_providers.password_form(),
        }
    }

    /// Whether the password form refuses `admin`: when the owner limited it
    /// to owners and a provider or directory signs admins in.
    pub(super) fn password_form_refuses(&self, admin: &Admin) -> bool {
        self.identity_providers.password_form() == PasswordForm::OwnersOnly
            && admin.role != Role::Owner
            && self.identity_providers.any_for_panel()
    }

    /// The first step of a provider request, as slow work or a reply.
    pub(super) fn begin_provider(&mut self, request: Request, now: u64) -> Result<Step, String> {
        let portal = matches!(request, Request::Portal { .. });
        let planned = match request {
            Request::ProviderSignInBegin {
                provider,
                from,
                purpose,
            }
            | Request::Portal {
                request:
                    PortalRequest::ProviderSignInBegin {
                        provider,
                        from,
                        purpose,
                    },
            } => self.plan_begin(&provider, &from, purpose, portal, now)?,
            Request::ProviderSignInFinish {
                state,
                code,
                error,
                iss,
                binding,
                from,
            }
            | Request::Portal {
                request:
                    PortalRequest::ProviderSignInFinish {
                        state,
                        code,
                        error,
                        iss,
                        binding,
                        from,
                    },
            } => {
                let reply = ProviderReply { code, error, iss };
                self.plan_finish(&state, reply, &binding, &from, portal, now)?
            }
            Request::TestIdentityProvider { session, csrf, id } => {
                self.plan_test(&session, &csrf, &id, now)?
            }
            _ => Err(Response::Invalid {
                message: "the request sends nothing to an identity provider".to_owned(),
            }),
        };
        Ok(match planned {
            Ok((job, admin, from)) => Step::Slow(Work {
                slow: Slow::Provider(Box::new(job)),
                admin,
                from,
                now,
            }),
            Err(response) if portal => Step::Ready(Response::Portal {
                response: portal_reply(response),
            }),
            Err(response) => Step::Ready(response),
        })
    }

    /// The address a request came from, as the sign-ins record it.
    pub(super) fn sign_in_address(from: &str) -> Result<IpAddr, String> {
        Ok(from
            .parse::<IpAddr>()
            .map_err(|error| format!("'{from}' is not an IP address: {error}"))?
            .to_canonical())
    }

    fn plan_begin(
        &mut self,
        provider_id: &str,
        from: &str,
        purpose: ProviderPurpose,
        portal: bool,
        now: u64,
    ) -> Result<Result<(ProviderJob, String, String), Response>, String> {
        let address = Self::sign_in_address(from)?;
        let blocked = match portal {
            true => self.portal_limiter.blocked(address, now),
            false => self.limiter.blocked(address, now),
        };
        if let Some(retry_after) = blocked {
            return Ok(Err(Response::Locked { retry_after }));
        }
        let Some(redirect_uri) = self.redirect_uri(portal) else {
            return Ok(Err(Response::ProviderRefused {
                message: "The user portal is off.".to_owned(),
            }));
        };
        let Some(provider) = self
            .identity_providers
            .get(provider_id)
            .filter(|provider| match portal {
                true => provider.applies.portal(),
                false => provider.applies.panel(),
            })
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
        let purpose = match self.resolve_purpose(purpose, portal, true, now)? {
            Ok((purpose, _spent)) => purpose,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let job = ProviderJob::Begin {
            cached: self.provider_cache.get(&provider.id).cloned(),
            provider,
            purpose,
            address,
            redirect_uri,
        };
        Ok(Ok((job, String::new(), address.to_string())))
    }

    /// The sign-in purpose `purpose` names, on the portal when `portal`: a
    /// link's session checked, which needs a recent sign-in or, on the
    /// portal, what [`Service::proof_needed`] returns, since the linked
    /// account signs in too, an invitation's account read. With `spend`
    /// the invitation is spent now; without it, its digest comes back for
    /// [`Service::spend_invitation`] once the sign-in links.
    pub(super) fn resolve_purpose(
        &mut self,
        purpose: ProviderPurpose,
        portal: bool,
        spend: bool,
        now: u64,
    ) -> Result<Resolved, String> {
        Ok(Ok(match (purpose, portal) {
            (ProviderPurpose::SignIn, false) => (Purpose::SignIn, None),
            (ProviderPurpose::SignIn, true) => (Purpose::PortalSignIn, None),
            (ProviderPurpose::Link { session, csrf }, false) => {
                let session = match self.checked_session(&session, &csrf, "identity.link", now)? {
                    Ok(session) if matches!(session.scope, Scope::Full) => session,
                    Ok(_session) => return Ok(Err(Response::Denied)),
                    Err(refusal) => return Ok(Err(refusal)),
                };
                if now >= session.authenticated.saturating_add(self.policy.reauth) {
                    return Ok(Err(Response::ProviderRefused {
                        message: LINK_NEEDS_SIGN_IN.to_owned(),
                    }));
                }
                (
                    Purpose::Link {
                        admin: session.admin,
                    },
                    None,
                )
            }
            (ProviderPurpose::Link { session, csrf }, true) => {
                let session = match self.portal_checked(&session, &csrf, now) {
                    Some(session) if session.scope == PortalScope::Full => session,
                    Some(_) | None => return Ok(Err(Response::Denied)),
                };
                if let Some(proof) = self.proof_needed(&session, now)? {
                    return Ok(Err(Response::ProviderRefused {
                        message: link_refusal(proof),
                    }));
                }
                (Purpose::PortalLink { user: session.user }, None)
            }
            (ProviderPurpose::Invitation { token }, portal) => {
                let digest = secret::digest(&token);
                let invitations = match portal {
                    true => &mut self.vpn_link_invitations,
                    false => &mut self.link_invitations,
                };
                invitations.retain(|_, (_, expires)| *expires > now);
                let named = match spend {
                    true => invitations.remove(&digest),
                    false => invitations.get(&digest).cloned(),
                };
                match (named, portal) {
                    (Some((admin, _expires)), false) => (Purpose::Link { admin }, Some(digest)),
                    (Some((user, _expires)), true) => (Purpose::PortalLink { user }, Some(digest)),
                    (None, false) => {
                        return Ok(Err(Response::ProviderRefused {
                            message: "This link invitation has expired or was already used. \
                                      Ask an owner for a new one."
                                .to_owned(),
                        }));
                    }
                    (None, true) => {
                        return Ok(Err(Response::ProviderRefused {
                            message: "This link invitation has expired or was already used. \
                                      Ask an admin for a new one."
                                .to_owned(),
                        }));
                    }
                }
            }
        }))
    }

    /// Spends the link invitation whose token has `digest`: one for a VPN
    /// user when `portal`, else for an admin. False when it is gone.
    pub(super) fn spend_invitation(&mut self, digest: &[u8; 32], portal: bool) -> bool {
        match portal {
            true => self.vpn_link_invitations.remove(digest).is_some(),
            false => self.link_invitations.remove(digest).is_some(),
        }
    }

    /// The address providers send people back to: on the portal when
    /// `portal`, which has none while the portal is off, or else on the
    /// panel.
    fn redirect_uri(&self, portal: bool) -> Option<String> {
        match portal {
            true => self.portal_callback_uri(),
            false => Some(self.callback_uri()),
        }
    }

    /// The address identity providers send VPN users back to on the user
    /// portal; none while the portal is off.
    pub(super) fn portal_callback_uri(&self) -> Option<String> {
        self.onboarding
            .portal
            .as_ref()
            .map(|origin| format!("{origin}{CALLBACK_PATH}"))
    }

    fn plan_finish(
        &mut self,
        state: &str,
        reply: ProviderReply,
        binding: &str,
        from: &str,
        portal: bool,
        now: u64,
    ) -> Result<Result<(ProviderJob, String, String), Response>, String> {
        let ProviderReply { code, error, iss } = reply;
        let address = Self::sign_in_address(from)?;
        let from = address.to_string();
        let action = sign_in_action(portal);
        let blocked = match portal {
            true => self.portal_limiter.blocked(address, now),
            false => self.limiter.blocked(address, now),
        };
        if let Some(retry_after) = blocked {
            return Ok(Err(Response::Locked { retry_after }));
        }
        let Some(pending) = self.provider_pending.take(state, binding, now) else {
            self.audit.record(
                now,
                "-",
                &from,
                action,
                Outcome::Denied,
                "a sign-in came back from a provider with a state that is unknown, spent, \
                 expired or from another browser",
            )?;
            return Ok(Err(Response::ProviderRefused {
                message: "This sign-in has expired or did not start in this browser. Start it \
                          again."
                    .to_owned(),
            }));
        };
        if pending.purpose.portal() != portal {
            self.audit.record(
                now,
                "-",
                &from,
                action,
                Outcome::Denied,
                match portal {
                    true => "a sign-in started on the panel came back to the user portal",
                    false => "a sign-in started on the user portal came back to the panel",
                },
            )?;
            return Ok(Err(Response::ProviderRefused {
                message: "This sign-in started elsewhere. Start it again here.".to_owned(),
            }));
        }
        let Some(redirect_uri) = self.redirect_uri(portal) else {
            return Ok(Err(Response::ProviderRefused {
                message: "The user portal is off.".to_owned(),
            }));
        };
        let Some(provider) = self.identity_providers.get(&pending.provider).cloned() else {
            return Ok(Err(Response::ProviderRefused {
                message: "That sign-in option was removed while you were signing in.".to_owned(),
            }));
        };
        if let Some(iss) = iss
            && iss != provider.issuer
        {
            self.audit.record(
                now,
                "-",
                &from,
                action,
                Outcome::Denied,
                &format!(
                    "a sign-in started at {} came back naming the issuer {iss}",
                    provider.name
                ),
            )?;
            return Ok(Err(Response::ProviderRefused {
                message: "This sign-in came back from another provider than it started at. Start \
                          it again."
                    .to_owned(),
            }));
        }
        if let Some(error) = error {
            let error = safe_code(&error);
            self.audit.record(
                now,
                "-",
                &from,
                action,
                Outcome::Denied,
                &format!("{} sent back the error {error}", provider.name),
            )?;
            return Ok(Err(Response::ProviderRefused {
                message: format!(
                    "The sign-in at {} did not complete ({error}).",
                    provider.name
                ),
            }));
        }
        let Some(code) = code else {
            return Ok(Err(Response::ProviderRefused {
                message: format!("{} sent back no sign-in code.", provider.name),
            }));
        };
        let job = ProviderJob::Finish {
            cached: self.provider_cache.get(&provider.id).cloned(),
            provider,
            pending,
            code,
            address,
            redirect_uri,
        };
        Ok(Ok((job, String::new(), from)))
    }

    fn plan_test(
        &mut self,
        session: &str,
        csrf: &str,
        id: &str,
        now: u64,
    ) -> Result<Result<(ProviderJob, String, String), Response>, String> {
        let action = "identity.provider.test";
        let session = match self.owner_checked(session, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let Some(provider) = self.identity_providers.get(id).cloned() else {
            return Ok(Err(Response::Invalid {
                message: format!("there is no identity provider '{id}'"),
            }));
        };
        Ok(Ok((
            ProviderJob::Test { provider },
            session.admin,
            session.from.to_string(),
        )))
    }

    /// The live session for `token` with `csrf` when its admin is an owner;
    /// otherwise the refusal, audited as `action`.
    pub(super) fn owner_checked(
        &mut self,
        token: &str,
        csrf: &str,
        action: &str,
        now: u64,
    ) -> Result<Result<Session, Response>, String> {
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Err(Response::Denied));
        }
        if !matches!(self.role_of(&session)?, Role::Owner) {
            self.audit.record(
                now,
                &session.admin,
                &session.from.to_string(),
                action,
                Outcome::Denied,
                SIGN_IN_OWNERS,
            )?;
            return Ok(Err(Response::Invalid {
                message: SIGN_IN_OWNERS.to_owned(),
            }));
        }
        Ok(Ok(session))
    }

    /// Records what a provider job brought back and replies.
    pub(super) fn finished_provider(
        &mut self,
        done: ProviderDone,
        admin: &str,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        match done {
            ProviderDone::Begin {
                provider,
                read,
                purpose,
                address,
                redirect_uri,
            } => {
                let portal = purpose.portal();
                let response =
                    self.finished_begin(provider, read, purpose, address, &redirect_uri, now)?;
                Ok(match portal {
                    true => Response::Portal {
                        response: portal_reply(response),
                    },
                    false => response,
                })
            }
            ProviderDone::Finish {
                provider,
                read,
                pending,
                address,
            } => match pending.purpose.portal() {
                true => Ok(Response::Portal {
                    response: self
                        .finished_portal_finish(&provider, read, &pending, address, now)?,
                }),
                false => self.finished_finish(&provider, read, &pending, address, now),
            },
            ProviderDone::Test { provider, read } => {
                let (outcome, detail, response) = match read {
                    Ok(cached) => {
                        let detail = format!(
                            "read {}'s discovery document and {} signing keys",
                            provider.name,
                            cached.keys.len()
                        );
                        let response = Response::ProviderChecked {
                            issuer: cached.discovery.issuer.clone(),
                            keys: cached.keys.len(),
                        };
                        self.provider_cache.insert(provider.id.clone(), cached);
                        (Outcome::Allowed, detail, response)
                    }
                    Err(error) => (
                        Outcome::Denied,
                        format!("{} could not be read: {error}", provider.name),
                        Response::Invalid { message: error },
                    ),
                };
                self.audit
                    .record(now, admin, from, "identity.provider.test", outcome, &detail)?;
                Ok(response)
            }
        }
    }

    fn finished_begin(
        &mut self,
        provider: Provider,
        read: Result<Cached, String>,
        purpose: Purpose,
        address: IpAddr,
        redirect_uri: &str,
        now: u64,
    ) -> Result<Response, String> {
        let from = address.to_string();
        let cached = match read {
            Ok(cached) => cached,
            Err(error) => {
                self.audit.record(
                    now,
                    "-",
                    &from,
                    sign_in_action(purpose.portal()),
                    Outcome::Denied,
                    &format!("cannot connect to {}: {error}", provider.name),
                )?;
                return Ok(Response::ProviderRefused {
                    message: format!(
                        "{} is not responding right now. Try again, or sign in with your password.",
                        provider.name
                    ),
                });
            }
        };
        let started = oidcclient::start(
            &cached.discovery,
            &provider.client_id,
            redirect_uri,
            &scopes(&provider),
        )?;
        self.provider_cache.insert(provider.id.clone(), cached);
        let binding = secret::token()?;
        let pending = Pending {
            provider: provider.id,
            nonce: started.nonce,
            verifier: started.verifier,
            purpose,
            binding: secret::digest(&binding),
            from,
            started: now,
        };
        self.provider_pending.insert(&started.state, pending, now);
        Ok(Response::ProviderRedirect {
            url: started.url,
            binding,
        })
    }

    fn finished_finish(
        &mut self,
        provider: &Provider,
        read: Result<Box<(Verified, Cached)>, String>,
        pending: &Pending,
        address: IpAddr,
        now: u64,
    ) -> Result<Response, String> {
        let from = address.to_string();
        let (verified, cached) = match read {
            Ok(pair) => *pair,
            Err(error) => {
                self.audit.record(
                    now,
                    "-",
                    &from,
                    "login.provider",
                    Outcome::Denied,
                    &format!("the sign-in through {} failed: {error}", provider.name),
                )?;
                return Ok(Response::ProviderRefused {
                    message: format!(
                        "The sign-in at {} could not be completed. Try again, or sign in with \
                         your password.",
                        provider.name
                    ),
                });
            }
        };
        self.provider_cache.insert(provider.id.clone(), cached);
        let source = Source::provider(provider, &verified);
        let outcome =
            signin::admin_outcome_from(self.store.list(), &source, &verified, &pending.purpose);
        let made = Made {
            enrollment_open: false,
            action: "login.provider",
        };
        match self.apply_admin_outcome(outcome, &source, &verified, &made, &from, now)? {
            Applied::Reply(response) => Ok(response),
            Applied::SignIn(name) => {
                self.provider_session(&name, &Through::provider(provider, &verified), address, now)
            }
        }
    }

    /// Applies `outcome` to the person `verified` names at `source`:
    /// refuses them, links their identity, makes their admin account as
    /// `made` says, or sets their role from their groups. The admin to sign
    /// in, or the reply that ends the sign-in.
    pub(super) fn apply_admin_outcome(
        &mut self,
        outcome: AdminOutcome,
        source: &Source,
        verified: &Verified,
        made: &Made,
        from: &str,
        now: u64,
    ) -> Result<Applied, String> {
        let account = who(verified);
        let identity = || LinkedIdentity {
            provider: source.id.to_owned(),
            issuer: verified.issuer.clone(),
            subject: verified.subject.clone(),
            label: label(verified),
            linked: now,
            last_used: None,
        };
        match outcome {
            AdminOutcome::Refuse { audit, message } => {
                self.audit
                    .record(now, &account, from, made.action, Outcome::Denied, &audit)?;
                Ok(Applied::Reply(Response::ProviderRefused { message }))
            }
            AdminOutcome::Link { name, already } => {
                if !already {
                    if let Some(reason) = self.refusing_changes(now) {
                        return Ok(Applied::Reply(Response::ProviderRefused {
                            message: format!("Linking cannot be done on this server now: {reason}"),
                        }));
                    }
                    self.admin_mut(&name)?.identities.push(identity());
                    self.store.save()?;
                    self.audit.record(
                        now,
                        &name,
                        from,
                        "identity.link",
                        Outcome::Allowed,
                        &format!("linked the {} account {account}", source.name),
                    )?;
                }
                Ok(Applied::Reply(Response::IdentityLinked {
                    admin: name,
                    already,
                }))
            }
            AdminOutcome::Create { name, role } => {
                if let Some(reason) = self.refusing_changes(now) {
                    return Ok(Applied::Reply(Response::ProviderRefused {
                        message: format!(
                            "Your first sign-in through {} makes your account, which this server \
                             cannot do now: {reason}",
                            source.name
                        ),
                    }));
                }
                let password_hash = self.unknown_admin_hash()?;
                self.store.add(Admin {
                    name: name.clone(),
                    role,
                    password_hash,
                    must_change_password: false,
                    totp_secret: None,
                    last_totp_step: None,
                    enrollment_open: made.enrollment_open,
                    failed_logins: 0,
                    locked_until: None,
                    lockouts: Row::default(),
                    created: now,
                    last_login: None,
                    passkeys: Vec::new(),
                    passkey_user: None,
                    identities: vec![identity()],
                    role_from: Some(source.id.to_owned()),
                })?;
                self.store.save()?;
                self.audit.record(
                    now,
                    &name,
                    from,
                    "admin.add",
                    Outcome::Allowed,
                    &format!(
                        "made the admin {name} as {} at the first sign-in of the {} account {account}, from its groups",
                        role_with_article(role),
                        source.name
                    ),
                )?;
                Ok(Applied::SignIn(name))
            }
            AdminOutcome::SignIn { name, role } => {
                let current = self
                    .store
                    .get(&name)
                    .ok_or_else(|| format!("the admin '{name}' does not exist"))?
                    .role;
                if let Some(role) = role {
                    let entry = self.store.get(&name).cloned();
                    let changes = entry.as_ref().is_some_and(|entry| {
                        entry.role != role || entry.role_from.as_deref() != Some(source.id)
                    });
                    if changes {
                        if let Some(reason) = self.refusing_changes(now) {
                            return Ok(Applied::Reply(Response::ProviderRefused {
                                message: format!(
                                    "Your role at {} changed, which this server cannot record now: {reason}",
                                    source.name
                                ),
                            }));
                        }
                        let entry = self.admin_mut(&name)?;
                        entry.role = role;
                        entry.role_from = Some(source.id.to_owned());
                        self.store.save()?;
                        if current != role {
                            self.audit.record(
                                now,
                                &name,
                                from,
                                "admin.role",
                                Outcome::Allowed,
                                &format!(
                                    "changed {name}'s role from {} to {} from their groups at {}",
                                    role_word(current),
                                    role_word(role),
                                    source.name
                                ),
                            )?;
                        }
                    }
                }
                Ok(Applied::SignIn(name))
            }
        }
    }

    /// Signs in the admin `name` through the outside identity `through`. It
    /// does what a password sign-in does after its second factor: the
    /// location checks, the account's sign-in times, a session with full
    /// access, the audit entry and the alert. The checks of the provider, or
    /// of Cloudflare Access, take the place of the second factor.
    pub(super) fn provider_session(
        &mut self,
        name: &str,
        through: &Through,
        address: IpAddr,
        now: u64,
    ) -> Result<Response, String> {
        let from = address.to_string();
        self.limiter.success(address);
        if let Some(refusal) = self.check_admin_place(name, address, now)? {
            return Ok(refusal);
        }
        let entry = self.admin_mut(name)?;
        entry.forgiven();
        entry.last_login = Some(now);
        for identity in &mut entry.identities {
            if identity.is(through.issuer, through.subject) {
                identity.last_used = Some(now);
                identity.label = through.label.clone();
            }
        }
        let admin = entry.clone();
        self.store.save()?;
        self.forward(Forwarded::SignedIn {
            admin: admin.name.clone(),
            at: now,
            step: None,
            passkey: None,
        })?;
        let issued = self
            .sessions
            .create(&admin.name, admin.role, Scope::Full, address, now)?;
        self.sessions
            .set_groups(&issued.token, &Arc::from(through.groups));
        self.learn_admin_place(&admin.name, address, now)?;
        self.audit.record(
            now,
            &admin.name,
            &from,
            "login.provider",
            Outcome::Allowed,
            &format!("signed in through {} as {}", through.by, through.account),
        )?;
        if !net::any_contains(&self.policy.lan_networks, address) {
            self.alert_sign_in(
                &admin.name,
                address,
                &format!("through {}", through.by),
                now,
            );
        }
        Ok(Response::SignedIn {
            session: issued.token,
            csrf: issued.csrf,
            admin: admin.name,
            role: admin.role,
            scope: Scope::Full,
            must_change_password: admin.must_change_password,
            expires: issued.expires,
        })
    }

    /// The identity providers for the Identity providers page.
    pub(super) fn identity_providers_view(
        &mut self,
        token: &str,
        now: u64,
    ) -> Result<Response, String> {
        match self.owner_session(token, "identity.provider.list", SIGN_IN_OWNERS, now)? {
            Ok(_session) => Ok(Response::IdentityProviders {
                providers: self.identity_providers.list().iter().map(view).collect(),
                directories: self
                    .identity_providers
                    .directories()
                    .iter()
                    .map(super::directories::view)
                    .collect(),
                password_form: self.identity_providers.password_form(),
                portal_password_form: self.identity_providers.portal_password_form(),
                redirect_uri: self.callback_uri(),
                portal_redirect_uri: self.portal_callback_uri(),
            }),
            Err(refusal) => Ok(refusal),
        }
    }

    /// Records an owner's change to the identity providers, audited as
    /// `action` with `detail` when it is made.
    pub(super) fn record_provider_change(
        &mut self,
        session: &Session,
        action: &str,
        result: Result<String, String>,
        now: u64,
    ) -> Result<Response, String> {
        let from = session.from.to_string();
        match result {
            Ok(detail) => {
                self.identity_providers.save()?;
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
            Err(message) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Denied,
                    &message,
                )?;
                Ok(Response::Invalid { message })
            }
        }
    }

    pub(super) fn put_identity_provider(
        &mut self,
        token: &str,
        csrf: &str,
        mut provider: Provider,
        adding: bool,
        now: u64,
    ) -> Result<Response, String> {
        let action = "identity.provider.put";
        let session = match self.owner_checked(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let id = provider.id.clone();
        let name = provider.name.clone();
        let result = match (adding, self.identity_providers.get(&id).cloned()) {
            (true, Some(_saved)) => Err(format!("a provider with the ID '{id}' is already set up")),
            (false, None) => Err(format!("there is no identity provider '{id}'")),
            (true, None) => self
                .identity_providers
                .put(provider)
                .map(|()| format!("added the identity provider {name} ({id})")),
            (false, Some(saved)) => {
                if provider.client_secret.expose().is_empty() {
                    provider.client_secret = saved.client_secret.clone();
                }
                if let (
                    identities::GroupSource::GoogleAdmin {
                        service_account, ..
                    },
                    identities::GroupSource::GoogleAdmin {
                        service_account: saved_account,
                        ..
                    },
                ) = (&mut provider.groups, &saved.groups)
                    && service_account.expose().is_empty()
                {
                    *service_account = saved_account.clone();
                }
                self.identity_providers
                    .put(provider)
                    .map(|()| format!("changed the identity provider {name} ({id})"))
            }
        };
        if result.is_ok() {
            self.provider_cache.remove(&id);
        }
        self.record_provider_change(&session, action, result, now)
    }

    pub(super) fn remove_identity_provider(
        &mut self,
        token: &str,
        csrf: &str,
        id: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "identity.provider.remove";
        let session = match self.owner_checked(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let result = match self.identity_providers.remove(id) {
            true => {
                self.provider_cache.remove(id);
                let admins = self.release_roles(id)?;
                let users = self.profiles.release_groups(id)?;
                Ok(format!(
                    "removed the identity provider {id}{}",
                    released_words(&admins, &users)
                ))
            }
            false => Err(format!("there is no identity provider '{id}'")),
        };
        self.record_provider_change(&session, action, result, now)
    }

    /// Stops the provider or directory `id`'s groups setting admins' roles:
    /// each admin whose role they set keeps it, set by nothing from then on.
    /// The names of those admins.
    pub(super) fn release_roles(&mut self, id: &str) -> Result<Vec<String>, String> {
        let names: Vec<String> = self
            .store
            .list()
            .iter()
            .filter(|admin| admin.role_from.as_deref() == Some(id))
            .map(|admin| admin.name.clone())
            .collect();
        for name in &names {
            self.admin_mut(name)?.role_from = None;
        }
        if !names.is_empty() {
            self.store.save()?;
        }
        Ok(names)
    }

    pub(super) fn set_password_form(
        &mut self,
        token: &str,
        csrf: &str,
        form: PasswordForm,
        now: u64,
    ) -> Result<Response, String> {
        let action = "identity.password_form";
        let session = match self.owner_checked(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        self.identity_providers.set_password_form(form);
        let detail = match form {
            PasswordForm::Everyone => "let every admin sign in with a password",
            PasswordForm::OwnersOnly => {
                "let only owners sign in with a password while a provider signs admins in"
            }
        };
        self.record_provider_change(&session, action, Ok(detail.to_owned()), now)
    }

    pub(super) fn set_portal_password_form(
        &mut self,
        token: &str,
        csrf: &str,
        form: PortalPasswordForm,
        now: u64,
    ) -> Result<Response, String> {
        let action = "identity.portal_password_form";
        let session = match self.owner_checked(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        self.identity_providers.set_portal_password_form(form);
        let detail = match form {
            PortalPasswordForm::Everyone => "let VPN users sign in to the portal with a password",
            PortalPasswordForm::ProviderOnly => {
                "let VPN users sign in to the portal only through a provider while one signs \
                 them in"
            }
        };
        self.record_provider_change(&session, action, Ok(detail.to_owned()), now)
    }

    /// Unlinks the provider account (`issuer`, `subject`) from the admin
    /// `admin`: the session's own account, or anyone's for an owner.
    pub(super) fn unlink_identity(
        &mut self,
        token: &str,
        csrf: &str,
        admin: &str,
        (issuer, subject): (&str, &str),
        now: u64,
    ) -> Result<Response, String> {
        let action = "identity.unlink";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) if matches!(session.scope, Scope::Full) => session,
            Ok(_session) => return Ok(Response::Denied),
            Err(refusal) => return Ok(refusal),
        };
        let from = session.from.to_string();
        let own = session.admin == admin;
        if !own && !matches!(self.role_of(&session)?, Role::Owner) {
            let message = "only owners can unlink another admin's sign-in".to_owned();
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
        let Some(entry) = self.store.get_mut(admin) else {
            return Ok(Response::Invalid {
                message: "there is no admin of that name".to_owned(),
            });
        };
        let before = entry.identities.len();
        entry
            .identities
            .retain(|identity| !identity.is(issuer, subject));
        if entry.identities.len() == before {
            return Ok(Response::Invalid {
                message: "that sign-in is not linked to the account".to_owned(),
            });
        }
        let still_linked = entry.role_from.as_ref().is_some_and(|from| {
            entry
                .identities
                .iter()
                .any(|identity| identity.provider == *from)
        });
        if !still_linked {
            entry.role_from = None;
        }
        self.store.save()?;
        self.audit.record(
            now,
            &session.admin,
            &from,
            action,
            Outcome::Allowed,
            &format!("unlinked a provider sign-in from {admin}"),
        )?;
        Ok(Response::Done)
    }

    /// A one-time link invitation for the admin `admin`, for an owner, at
    /// PANEL_PUBLIC_URL, else at `origin`, the address the request came in
    /// on, which must name the panel's host.
    pub(super) fn make_link_invitation(
        &mut self,
        token: &str,
        csrf: &str,
        admin: &str,
        origin: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "identity.invitation";
        let session = match self.owner_checked(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if self.store.get(admin).is_none() {
            return Ok(Response::Invalid {
                message: "there is no admin of that name".to_owned(),
            });
        }
        let base = match &self.panel_public_url {
            Some(url) => url.clone(),
            None => match crate::config::parse_origin(origin) {
                Ok((checked, host)) if host.authority() == self.panel_host => checked,
                Ok((_checked, host)) => {
                    return Ok(Response::Invalid {
                        message: format!(
                            "this panel's address is {}, not {}",
                            self.panel_host,
                            host.authority()
                        ),
                    });
                }
                Err(message) => return Ok(Response::Invalid { message }),
            },
        };
        self.link_invitations
            .retain(|_, (_, expires)| *expires > now);
        let invitation = secret::token()?;
        let expires = now + INVITATION_FOR;
        self.link_invitations
            .insert(secret::digest(&invitation), (admin.to_owned(), expires));
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("made a link invitation for {admin}"),
        )?;
        Ok(Response::LinkInvitation {
            url: format!("{base}{INVITATION_PATH}?token={invitation}"),
            expires,
        })
    }
}
