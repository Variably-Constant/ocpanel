//! Cloudflare Access in front of the panel and the portal, on the service's
//! side. Each request to either gets a check of its Access token. The keys
//! Access signs tokens with are read outside the lock. A token whose user ID
//! is linked to an account signs that account in, and a person can link
//! their Access identity to their account.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::Thread;
use std::time::Instant;

use serde_json::Value;

use super::identity::{LINK_NEEDS_SIGN_IN, Through, link_refusal};
use super::portal_identity::ACTION as PORTAL_ACTION;
use super::slow::{Slow, Step, Work};
use super::*;
use crate::config::AccessSettings;
use crate::identities::{ACCESS_NAME, ACCESS_PROVIDER, LinkedIdentity};
use crate::oidcclient::{self, Jwk};
use crate::oidcexchange::{self, REQUEST_TIMEOUT};
use crate::protocol::{AccessPlace, AccessVerdict, ProviderPurpose};

/// How many seconds must pass after one read of Access's keys starts before
/// another may start. A token signed with a key ocpanel does not have starts
/// a read.
const REREAD_AFTER: u64 = 60;

/// The refusal of a service token where a user is needed.
const NO_USER: &str = "the Access token names no user, as a service token's does";

/// Cloudflare Access in front of the panel or the portal: its settings, the
/// keys it signs tokens with, and the reads of those keys.
#[derive(Default)]
pub(super) struct Front {
    settings: Option<AccessSettings>,
    /// The keys from the last read that worked.
    keys: Vec<Jwk>,
    /// When the last read started.
    started: Option<u64>,
    /// Whether a read is running now.
    reading: bool,
    /// Why the last read failed, if it did.
    failed: Option<String>,
    /// Counts the reads that have finished. A waiting request watches this
    /// count to detect that a read ended.
    finished: Arc<AtomicU64>,
    /// The threads of the requests waiting for the running read.
    waiting: Vec<Thread>,
}

/// A token waiting for its check: the token, where its request went, and
/// whether that request lets a service token pass.
pub(super) struct Asked {
    token: String,
    place: AccessPlace,
    service_tokens: bool,
}

/// The slow part of a check: a read of Access's keys, or a wait for a read
/// that is already running.
pub(super) enum Job {
    Read {
        team: String,
        asked: Asked,
    },
    Wait {
        finished: Arc<AtomicU64>,
        seen: u64,
        asked: Asked,
    },
}

/// What an Access job returns.
pub(super) enum Done {
    Read {
        read: Result<Vec<Jwk>, String>,
        asked: Asked,
    },
    Waited {
        asked: Asked,
    },
}

impl Job {
    /// Reads Access's keys, or waits for the running read to finish, for no
    /// longer than one read may take. Runs without the lock.
    pub(super) fn run(self) -> Done {
        match self {
            Job::Read { team, asked } => Done::Read {
                read: oidcexchange::access_keys(&oidcexchange::public_agent(), &team),
                asked,
            },
            Job::Wait {
                finished,
                seen,
                asked,
            } => {
                let until = Instant::now() + REQUEST_TIMEOUT;
                while finished.load(Ordering::Acquire) == seen {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    std::thread::park_timeout(left);
                }
                Done::Waited { asked }
            }
        }
    }
}

/// A token that passed every check: its user ID and the email it names.
struct Passed {
    sub: String,
    email: Option<String>,
}

/// The result of checking a token with the keys ocpanel has.
enum Checked {
    Passed(Passed),
    /// A valid service token. It names no user.
    Service,
    Refused(String),
    /// The token is signed with the key `0`, which ocpanel does not have.
    UnknownKey(String),
}

/// The AUD tag of the Access application in front of `place`, if there is
/// one.
fn aud_of(settings: &AccessSettings, place: AccessPlace) -> Option<&str> {
    match place {
        AccessPlace::Panel => settings.panel_aud.as_deref(),
        AccessPlace::Portal => settings.portal_aud.as_deref(),
    }
}

/// The refusal for a request to `place` while Access is not in front of it.
fn not_in_front(place: AccessPlace) -> String {
    match place {
        AccessPlace::Panel => "Cloudflare Access is not set up for the panel",
        AccessPlace::Portal => "Cloudflare Access is not set up for the user portal",
    }
    .to_owned()
}

/// The refusal of a token signed with the key `kid`, which Access does not
/// publish.
fn unknown_key(kid: &str) -> String {
    format!("the Access token names the key {kid}, which Cloudflare Access does not publish")
}

/// The refusal while Access's key set cannot be read.
fn unreadable(error: &str) -> String {
    format!("Cloudflare Access's key set cannot be read: {error}")
}

/// What the pages show for the account `passed` names: its email, at most
/// 254 characters.
fn label_of(passed: &Passed) -> Option<String> {
    passed
        .email
        .as_ref()
        .map(|email| email.chars().take(254).collect())
}

/// How the audit log names the account `passed` names: its email, else its
/// user ID.
fn account(passed: &Passed) -> String {
    match &passed.email {
        Some(email) => email.clone(),
        None => passed.sub.clone(),
    }
}

#[cfg(any(test, debug_assertions))]
impl Service {
    /// Stores `keys` as Access's keys, as a read that worked does. For the
    /// tests and the development server, which sign their own tokens.
    pub fn store_access_keys(&mut self, keys: Vec<Jwk>) {
        self.access.keys = keys;
    }
}

impl Service {
    /// Puts Cloudflare Access in front of the panel or the portal, as the
    /// settings name it.
    pub fn set_access(&mut self, access: Option<AccessSettings>) {
        self.access.settings = access;
    }

    /// Has the ports behind Cloudflare's proxy admit Cloudflare's published
    /// `ranges`, in place of those they admitted.
    pub fn admit_cloudflare(&mut self, ranges: &[crate::net::Network]) -> Result<(), String> {
        self.firewall.set_cloudflare(ranges)
    }

    /// Whether an Access application is in front of `place`.
    pub(super) fn access_fronts(&self, place: AccessPlace) -> bool {
        self.access
            .settings
            .as_ref()
            .is_some_and(|settings| aud_of(settings, place).is_some())
    }

    /// Starts the check of a request to `place` from the address `from`,
    /// with its token if it has one. With the keys ocpanel has, the reply is
    /// ready at once. A token signed with a key ocpanel does not have needs
    /// slow work outside the lock: a read of the keys, or a wait for a read
    /// that is already running. A service token passes only when
    /// `service_tokens` is true.
    pub(super) fn begin_access(
        &mut self,
        token: Option<String>,
        place: AccessPlace,
        from: &str,
        service_tokens: bool,
        now: u64,
    ) -> Step {
        let verdict = match token {
            None => self.tokenless(place, from),
            Some(token) => match self.check_token(&token, place, now) {
                Checked::UnknownKey(kid) => {
                    let asked = Asked {
                        token,
                        place,
                        service_tokens,
                    };
                    return self.read_for(asked, &kid, now);
                }
                checked => self.judged(checked, place, service_tokens),
            },
        };
        Step::Ready(Response::AccessVerdict { verdict })
    }

    /// Turns the result of a token check into the reply for a request to
    /// `place`. A service token passes only when `service_tokens` is true.
    fn judged(&self, checked: Checked, place: AccessPlace, service_tokens: bool) -> AccessVerdict {
        match checked {
            Checked::Passed(passed) => self.verdict(passed, place),
            Checked::Service if service_tokens => AccessVerdict::Service,
            Checked::Service => AccessVerdict::Refused {
                reason: NO_USER.to_owned(),
            },
            Checked::Refused(reason) => AccessVerdict::Refused { reason },
            Checked::UnknownKey(kid) => AccessVerdict::Refused {
                reason: unknown_key(&kid),
            },
        }
    }

    /// The reply for a request to `place` from `from` that has no token: the
    /// normal sign-in from the LAN, unless the request came through a tunnel
    /// connector, and a refusal from anywhere else.
    fn tokenless(&self, place: AccessPlace, from: &str) -> AccessVerdict {
        let refused = |reason: String| AccessVerdict::Refused { reason };
        let Some(settings) = &self.access.settings else {
            return refused(not_in_front(place));
        };
        if aud_of(settings, place).is_none() {
            return refused(not_in_front(place));
        }
        let address = match Self::sign_in_address(from) {
            Ok(address) => address,
            Err(reason) => return refused(reason),
        };
        if net::any_contains(&settings.connectors, address) {
            refused(
                "a request through the Cloudflare Tunnel connector needs Cloudflare Access's token"
                    .to_owned(),
            )
        } else if net::any_contains(&self.policy.lan_networks, address) {
            AccessVerdict::Open
        } else {
            refused("a request from outside the LAN needs Cloudflare Access's token".to_owned())
        }
    }

    /// Checks `token`, from a request to `place`, with the keys ocpanel has.
    fn check_token(&self, token: &str, place: AccessPlace, now: u64) -> Checked {
        let Some(settings) = &self.access.settings else {
            return Checked::Refused(not_in_front(place));
        };
        let Some(aud) = aud_of(settings, place) else {
            return Checked::Refused(not_in_front(place));
        };
        let claims = match oidcclient::verify_access_token(
            token,
            &self.access.keys,
            &settings.team,
            aud,
            now,
        ) {
            Ok(claims) => claims,
            Err(oidcclient::Refused::UnknownKey(kid)) => return Checked::UnknownKey(kid),
            Err(oidcclient::Refused::Invalid(reason)) => return Checked::Refused(reason),
        };
        match claims.get("sub").and_then(Value::as_str) {
            Some(sub) if !sub.is_empty() => Checked::Passed(Passed {
                sub: sub.to_owned(),
                email: claims
                    .get("email")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            }),
            Some(_) | None => Checked::Service,
        }
    }

    /// The reply for a token that passed: the account its user ID is linked
    /// to, or none.
    fn verdict(&self, passed: Passed, place: AccessPlace) -> AccessVerdict {
        match self.linked_account(&passed.sub, place) {
            Some(name) => AccessVerdict::Linked { name },
            None => AccessVerdict::Unlinked {
                sub: passed.sub,
                email: passed.email,
            },
        }
    }

    /// The admin, for the panel, or the VPN user, for the portal, whose
    /// account the user ID `sub` is linked to.
    fn linked_account(&self, sub: &str, place: AccessPlace) -> Option<String> {
        let team = &self.access.settings.as_ref()?.team;
        match place {
            AccessPlace::Panel => self
                .store
                .list()
                .iter()
                .find(|admin| {
                    admin
                        .identities
                        .iter()
                        .any(|identity| identity.is(team, sub))
                })
                .map(|admin| admin.name.clone()),
            AccessPlace::Portal => self.profiles.linked_user(team, sub).map(str::to_owned),
        }
    }

    /// What to do with a token signed with the key `kid`, which ocpanel does
    /// not have: wait for the read that is already running, start a new
    /// read, or refuse the token while the last read is less than a minute
    /// old.
    fn read_for(&mut self, asked: Asked, kid: &str, now: u64) -> Step {
        let refused = |reason: String| {
            Step::Ready(Response::AccessVerdict {
                verdict: AccessVerdict::Refused { reason },
            })
        };
        let Some(team) = self
            .access
            .settings
            .as_ref()
            .map(|settings| settings.team.clone())
        else {
            return refused(not_in_front(asked.place));
        };
        let front = &mut self.access;
        let under_way = front.reading
            && front
                .started
                .is_some_and(|started| now <= started + REQUEST_TIMEOUT.as_secs());
        let job = if under_way {
            front.waiting.push(std::thread::current());
            Job::Wait {
                seen: front.finished.load(Ordering::Acquire),
                finished: Arc::clone(&front.finished),
                asked,
            }
        } else if front
            .started
            .is_some_and(|started| now < started + REREAD_AFTER)
        {
            return refused(match &front.failed {
                Some(error) => unreadable(error),
                None => unknown_key(kid),
            });
        } else {
            front.reading = true;
            front.started = Some(now);
            Job::Read { team, asked }
        };
        Step::Slow(Work {
            slow: Slow::Access(job),
            admin: String::new(),
            from: String::new(),
            now,
        })
    }

    /// Stores what a read returned and replies to the check. A finished read
    /// wakes the requests waiting for it.
    pub(super) fn finished_access(&mut self, done: Done, now: u64) -> Response {
        let asked = match done {
            Done::Read { read, asked } => {
                let front = &mut self.access;
                front.reading = false;
                match read {
                    Ok(keys) => {
                        front.keys = keys;
                        front.failed = None;
                    }
                    Err(error) => front.failed = Some(error),
                }
                front.finished.fetch_add(1, Ordering::Release);
                for thread in front.waiting.drain(..) {
                    thread.unpark();
                }
                asked
            }
            Done::Waited { asked } => asked,
        };
        let verdict = match self.check_token(&asked.token, asked.place, now) {
            Checked::UnknownKey(kid) => AccessVerdict::Refused {
                reason: match &self.access.failed {
                    Some(error) => unreadable(error),
                    None => unknown_key(&kid),
                },
            },
            checked => self.judged(checked, asked.place, asked.service_tokens),
        };
        Response::AccessVerdict { verdict }
    }

    /// Checks `token`, from a request to `place`, with the keys ocpanel has,
    /// for a sign-in or a link. Returns the identity it names, or the
    /// message to show the person.
    fn passed_now(&self, token: &str, place: AccessPlace, now: u64) -> Result<Passed, String> {
        let refused = |reason: &str| format!("Cloudflare Access's token was refused: {reason}.");
        match self.check_token(token, place, now) {
            Checked::Passed(passed) => Ok(passed),
            Checked::Service => Err(refused(NO_USER)),
            Checked::Refused(reason) => Err(refused(&reason)),
            Checked::UnknownKey(_kid) => {
                Err("Cloudflare Access's keys are being read. Reload the page.".to_owned())
            }
        }
    }

    /// Uses `token`, sent to the panel from `from`, for `purpose`. It signs
    /// in the admin linked to the token's user ID, as a provider sign-in
    /// does. Or it links the user ID to the admin of a session or of a link
    /// invitation.
    pub(super) fn access_sign_in(
        &mut self,
        token: &str,
        purpose: ProviderPurpose,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        let address = Self::sign_in_address(from)?;
        let refused = |message: String| Ok(Response::ProviderRefused { message });
        let passed = match self.passed_now(token, AccessPlace::Panel, now) {
            Ok(passed) => passed,
            Err(message) => return refused(message),
        };
        let Some(team) = self
            .access
            .settings
            .as_ref()
            .map(|settings| settings.team.clone())
        else {
            return refused(not_in_front(AccessPlace::Panel));
        };
        let linked = self.linked_account(&passed.sub, AccessPlace::Panel);
        let through = Through {
            id: ACCESS_PROVIDER,
            by: ACCESS_NAME,
            issuer: &team,
            subject: &passed.sub,
            label: label_of(&passed),
            account: account(&passed),
            groups: &[],
        };
        let (admin, invitation) = match purpose {
            ProviderPurpose::SignIn => {
                let Some(name) = linked else {
                    self.audit.record(
                        now,
                        &through.account,
                        from,
                        "login.provider",
                        Outcome::Denied,
                        &format!(
                            "no admin is linked to the Cloudflare Access account {}",
                            through.account
                        ),
                    )?;
                    return refused(
                        "No ocpanel account is linked to your Cloudflare Access identity. Sign in \
                         with your password and link it on your Account page, or ask an owner."
                            .to_owned(),
                    );
                };
                return self.provider_session(&name, &through, address, now);
            }
            ProviderPurpose::Link { session, csrf } => {
                let session = match self.checked_session(&session, &csrf, "identity.link", now)? {
                    Ok(session) if matches!(session.scope, Scope::Full) => session,
                    Ok(_session) => return Ok(Response::Denied),
                    Err(refusal) => return Ok(refusal),
                };
                if now >= session.authenticated.saturating_add(self.policy.reauth) {
                    return refused(LINK_NEEDS_SIGN_IN.to_owned());
                }
                (session.admin, None)
            }
            ProviderPurpose::Invitation { token: invitation } => {
                self.link_invitations
                    .retain(|_, (_, expires)| *expires > now);
                let digest = secret::digest(&invitation);
                match self.link_invitations.get(&digest) {
                    Some((admin, _expires)) => (admin.clone(), Some(digest)),
                    None => {
                        return refused(
                            "This link invitation has expired or was already used. Ask an owner \
                             for a new one."
                                .to_owned(),
                        );
                    }
                }
            }
        };
        let already = match linked {
            Some(other) if other != admin => {
                self.audit.record(
                    now,
                    &admin,
                    from,
                    "identity.link",
                    Outcome::Denied,
                    &format!(
                        "the Cloudflare Access account {} is already linked to the admin {other}",
                        through.account
                    ),
                )?;
                return refused(
                    "That Cloudflare Access identity is already linked to another ocpanel \
                     account. Unlink it there first."
                        .to_owned(),
                );
            }
            Some(_same) => true,
            None => {
                if let Some(reason) = self.refusing_changes(now) {
                    return refused(format!(
                        "Linking cannot be done on this server now: {reason}"
                    ));
                }
                self.admin_mut(&admin)?.identities.push(LinkedIdentity {
                    provider: ACCESS_PROVIDER.to_owned(),
                    issuer: team.clone(),
                    subject: passed.sub.clone(),
                    label: label_of(&passed),
                    linked: now,
                    last_used: None,
                });
                self.store.save()?;
                self.audit.record(
                    now,
                    &admin,
                    from,
                    "identity.link",
                    Outcome::Allowed,
                    &format!("linked the Cloudflare Access account {}", through.account),
                )?;
                false
            }
        };
        if let Some(digest) = invitation {
            self.link_invitations.remove(&digest);
        }
        Ok(Response::IdentityLinked { admin, already })
    }

    /// Does for the portal and its VPN users what
    /// [`Service::access_sign_in`] does for the panel.
    pub(super) fn portal_access_sign_in(
        &mut self,
        token: &str,
        purpose: ProviderPurpose,
        from: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let address = Self::sign_in_address(from)?;
        let refused = |message: String| Ok(PortalResponse::ProviderRefused { message });
        let passed = match self.passed_now(token, AccessPlace::Portal, now) {
            Ok(passed) => passed,
            Err(message) => return refused(message),
        };
        let Some(team) = self
            .access
            .settings
            .as_ref()
            .map(|settings| settings.team.clone())
        else {
            return refused(not_in_front(AccessPlace::Portal));
        };
        let linked = self.linked_account(&passed.sub, AccessPlace::Portal);
        let through = Through {
            id: ACCESS_PROVIDER,
            by: ACCESS_NAME,
            issuer: &team,
            subject: &passed.sub,
            label: label_of(&passed),
            account: account(&passed),
            groups: &[],
        };
        let (user, invitation) = match purpose {
            ProviderPurpose::SignIn => {
                let Some(name) = linked else {
                    self.audit.record(
                        now,
                        &through.account,
                        from,
                        PORTAL_ACTION,
                        Outcome::Denied,
                        &format!(
                            "no VPN user is linked to the Cloudflare Access account {}",
                            through.account
                        ),
                    )?;
                    return refused(
                        "No VPN account is linked to your Cloudflare Access identity. Sign in with \
                         your VPN password and link it on your Account page, or ask an admin."
                            .to_owned(),
                    );
                };
                let users = self.users.list()?;
                let Some(user) = users.iter().find(|user| user.name == name) else {
                    return refused("Your VPN account no longer exists. Ask an admin.".to_owned());
                };
                if user.locked {
                    self.audit.record(
                        now,
                        &name,
                        from,
                        PORTAL_ACTION,
                        Outcome::Denied,
                        &format!(
                            "the VPN user is locked; refused the Cloudflare Access account {}",
                            through.account
                        ),
                    )?;
                    return refused("Your VPN account is locked. Ask an admin.".to_owned());
                }
                return self.portal_provider_session(&name, &through, address, false, "", now);
            }
            ProviderPurpose::Link { session, csrf } => {
                let session = match self.portal_checked(&session, &csrf, now) {
                    Some(session) if session.scope == PortalScope::Full => session,
                    Some(_) | None => return Ok(PortalResponse::Denied),
                };
                if let Some(proof) = self.proof_needed(&session, now)? {
                    return refused(link_refusal(proof));
                }
                (session.user, None)
            }
            ProviderPurpose::Invitation { token: invitation } => {
                self.vpn_link_invitations
                    .retain(|_, (_, expires)| *expires > now);
                let digest = secret::digest(&invitation);
                match self.vpn_link_invitations.get(&digest) {
                    Some((user, _expires)) => (user.clone(), Some(digest)),
                    None => {
                        return refused(
                            "This link invitation has expired or was already used. Ask an admin \
                             for a new one."
                                .to_owned(),
                        );
                    }
                }
            }
        };
        let already = match linked {
            Some(other) if other != user => {
                self.audit.record(
                    now,
                    &user,
                    from,
                    "portal.identity.link",
                    Outcome::Denied,
                    &format!(
                        "the Cloudflare Access account {} is already linked to the VPN user {other}",
                        through.account
                    ),
                )?;
                return refused(
                    "That Cloudflare Access identity is already linked to another VPN account. \
                     Unlink it there first."
                        .to_owned(),
                );
            }
            Some(_same) => true,
            None => {
                if let Some(reason) = self.refusing_changes(now) {
                    return refused(format!(
                        "Linking cannot be done on this server now: {reason}"
                    ));
                }
                self.profiles.link(
                    &user,
                    LinkedIdentity {
                        provider: ACCESS_PROVIDER.to_owned(),
                        issuer: team.clone(),
                        subject: passed.sub.clone(),
                        label: label_of(&passed),
                        linked: now,
                        last_used: None,
                    },
                )?;
                self.audit.record(
                    now,
                    &user,
                    from,
                    "portal.identity.link",
                    Outcome::Allowed,
                    &format!("linked the Cloudflare Access account {}", through.account),
                )?;
                false
            }
        };
        if let Some(digest) = invitation {
            self.vpn_link_invitations.remove(&digest);
        }
        Ok(PortalResponse::IdentityLinked { user, already })
    }
}
