//! The extra checks on the user portal's apps, as the helper applies them:
//! an app's hours and last days, and the compliant device some apps need, at
//! every request for it, and the passkey or one-time code that some apps
//! need before they open. A user of such an app gives one before a change to
//! what signs them in, too.

use std::net::IpAddr;

use super::*;
use crate::appchecks::Checks;
use crate::catalog::{Catalog, Entry};
use crate::config::Host;
use crate::fileshares::FileShare;
use crate::oidcclients::OidcClient;
use crate::policy_firewall::ServerTime;
use crate::protocol::{OWN_ACCOUNT, PortalApp, Visit};
use crate::rdpdesktops::RdpDesktop;
use crate::sshhosts::SshHost;
use crate::vncdesktops::VncDesktop;
use crate::webapps::{self, WebApp};

/// What the audit log calls a passkey or one-time code given to open an app
/// or to change what signs its user in.
const CONFIRM: &str = "portal.confirm";

/// What the audit log calls the end of a user's or group's access to an app.
pub(super) const ACCESS_END: &str = "apps.access.end";

/// A passkey prompt that confirms the user of a portal session, waiting for
/// the browser's response.
pub(super) struct ConfirmChallenge {
    state: PasskeyAuthentication,
    created: u64,
}

/// What an app's own checks make of a request for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Checked {
    Passed,
    /// The app is closed at this time, or an open one closes, for the reason
    /// its users are told.
    Closed(String),
    /// The app opens after a passkey or one-time code, or once the browser
    /// is known to run on a compliant device.
    Confirm,
}

/// An app the user of a portal session may open now.
pub(super) struct Opened<T> {
    pub(super) user: String,
    pub(super) groups: Vec<String>,
    pub(super) entry: T,
}

/// What a passkey or one-time code is asked for: to open an app, or to change
/// what signs the user in.
struct Named {
    title: String,
    /// The purpose as the audit log puts it, such as "open the web app wiki".
    purpose: String,
    /// For how many minutes a passkey or code is good; none when none is
    /// needed.
    minutes: Option<u16>,
    /// Whether it opens only on a compliant device.
    device: bool,
}

/// How the user of a portal session proves who they are before a change to
/// what signs them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Proof {
    /// With a passkey or one-time code, on the page that asks for one.
    Confirm,
    /// With a new sign-in.
    SignIn,
}

impl Proof {
    /// Tells the user to give it before they do `what`.
    pub(super) fn before(self, what: &str) -> String {
        match self {
            Proof::Confirm => format!("confirm it is you before you {what}"),
            Proof::SignIn => format!("sign in again before you {what}"),
        }
    }
}

/// The entry `name` of `catalog`, when `user`, in `groups`, may open it on
/// the date `today`.
fn named<T: Entry>(
    catalog: &Catalog<T>,
    name: &str,
    user: &str,
    groups: &[String],
    today: &str,
) -> Option<Named> {
    catalog
        .get(name)
        .filter(|entry| entry.opens_for(user, groups, today))
        .map(|entry| Named {
            title: entry.title().to_owned(),
            purpose: format!("open the {} {name}", T::KIND),
            minutes: entry.checks().confirm,
            device: entry.checks().device,
        })
}

/// The shortest time, in seconds, that a passkey or one-time code opens any
/// of the entries of `catalog` that `user`, in `groups`, may open on the
/// date `today`; none when none of them needs one.
fn shortest_window<T: Entry>(
    catalog: &Catalog<T>,
    user: &str,
    groups: &[String],
    today: &str,
) -> Option<u64> {
    catalog
        .for_user(user, groups, today)
        .filter_map(|(_, entry)| entry.checks().window())
        .min()
}

/// The last days that have passed on `today` for the users and groups of
/// `catalog`'s entries: for each, the key its alert is kept by and the
/// alert's text.
fn ended<T: Entry>(catalog: &Catalog<T>, today: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (name, entry) in catalog.all() {
        for (who, day) in entry.checks().ended(today) {
            found.push((
                quota::expired_key(&format!("{}/{name} {who}", T::KEY), day),
                format!(
                    "{who}'s access to the {} {name} has ended: its last day was {day}",
                    T::KIND
                ),
            ));
        }
    }
    found
}

/// The app `name` as the portal lists it at `time`; `place` is the address or
/// host it opens.
pub(super) fn listed<T: Entry>(
    name: &str,
    entry: &T,
    place: String,
    time: &ServerTime,
) -> PortalApp {
    PortalApp {
        name: name.to_owned(),
        title: entry.title().to_owned(),
        look: entry.look().clone(),
        place,
        host: None,
        opened: None,
        pinned: false,
        opens: entry.checks().opens(time),
    }
}

impl Service {
    /// Unix seconds `now` on this server's clock.
    pub(super) fn server_time(&self, now: u64) -> Result<ServerTime, String> {
        ServerTime::at(&self.quotas.place.zone, now)
    }

    /// Applies `checks`, those of the app `app`, to `visit` in the portal
    /// session `session`. `app` is its kind and name, such as `web/wiki`.
    /// Only an opening needs a passkey or code; an app that is open stays
    /// open, and using it counts for its next opening. An app that needs a
    /// compliant device closes once the browser's is none any longer.
    pub(super) fn check_app(
        &mut self,
        session: &SessionDigest,
        app: &str,
        checks: &Checks,
        visit: Visit,
        now: u64,
    ) -> Result<Checked, String> {
        if let Some(reason) = checks.closed(&self.server_time(now)?) {
            return Ok(Checked::Closed(reason));
        }
        if checks.device
            && let Some(reason) = self.device_lacking(session, now)?
        {
            return Ok(match visit {
                Visit::Opening => Checked::Confirm,
                Visit::Open { .. } => Checked::Closed(reason),
            });
        }
        let Some(window) = checks.window() else {
            return Ok(Checked::Passed);
        };
        let confirmed = visit.is_use() && self.portal_sessions.use_app(session, app, window, now);
        Ok(match visit {
            Visit::Opening if !confirmed => Checked::Confirm,
            Visit::Opening | Visit::Open { .. } => Checked::Passed,
        })
    }

    /// The entry `name` of `catalog` for `visit` in the portal session
    /// `token`, when the session has full access, its user may open the app
    /// and the app's own checks pass; or else the reply that refuses it. The
    /// session's idle timer restarts when the user opened or used the app,
    /// or when open connections keep it alive.
    pub(super) fn opened<T: Entry>(
        &mut self,
        token: &str,
        name: &str,
        catalog: fn(&Service) -> &Catalog<T>,
        visit: Visit,
        now: u64,
    ) -> Result<Result<Opened<T>, PortalResponse>, String> {
        self.opened_in(&crate::secret::digest(token), name, catalog, visit, now)
    }

    /// As [`Service::opened`], in the portal session whose token's SHA-256 is
    /// `session`.
    pub(super) fn opened_in<T: Entry>(
        &mut self,
        session: &SessionDigest,
        name: &str,
        catalog: fn(&Service) -> &Catalog<T>,
        visit: Visit,
        now: u64,
    ) -> Result<Result<Opened<T>, PortalResponse>, String> {
        let user = match self.connection_session(session, visit.is_use(), now)? {
            Some(session) if matches!(session.scope, PortalScope::Full) => session.user,
            Some(_) | None => return Ok(Err(self.connection_refused(session, now))),
        };
        let groups = self.user_groups(&user)?;
        let today = self.server_time(now)?.today;
        let entry = match catalog(self).get(name) {
            Some(entry) if entry.opens_for(&user, &groups, &today) => entry.clone(),
            Some(_) | None => return Ok(Err(self.connection_refused(session, now))),
        };
        let app = format!("{}/{name}", T::KEY);
        Ok(
            match self.check_app(session, &app, entry.checks(), visit, now)? {
                Checked::Passed => Ok(Opened {
                    user,
                    groups,
                    entry,
                }),
                Checked::Closed(reason) => Err(PortalResponse::Unreachable { reason }),
                Checked::Confirm => Err(PortalResponse::Confirm),
            },
        )
    }

    /// The first of `addresses`, those of `host`, that the firewall policy
    /// lets the user of `opened` connect to on `port` at `now`; or else why it
    /// lets them connect to none, as they are told it.
    pub(super) fn allowed_address<T>(
        &self,
        opened: &Opened<T>,
        (host, port): (&Host, u16),
        addresses: &[IpAddr],
        now: u64,
    ) -> Result<Result<IpAddr, String>, String> {
        let judging = self.judging(now)?;
        let mut first_refusal = None;
        for address in addresses {
            let reach = judging.reach(&opened.user, &opened.groups, host, (*address, port));
            match webapps::reach(self.firewall_policy.applied(), &reach) {
                Ok(()) => return Ok(Ok(*address)),
                Err(refusal) => {
                    if first_refusal.is_none() {
                        first_refusal = Some(refusal);
                    }
                }
            }
        }
        Ok(Err(match first_refusal {
            Some(refusal) => refusal.for_user().to_owned(),
            None => "its host resolves to no address".to_owned(),
        }))
    }

    /// What `app` names, when `user` may confirm for it at `now`: an app by
    /// its kind and name, when they may open it, or [`OWN_ACCOUNT`], when
    /// they have a passkey or key to confirm with.
    fn named(&mut self, user: &str, app: &str, now: u64) -> Result<Option<Named>, String> {
        if app == OWN_ACCOUNT {
            if !self.can_confirm(user)? {
                return Ok(None);
            }
            let window = self.proof_window(user, now)?.0;
            let minutes = u16::try_from(window / 60)
                .map_err(|error| format!("{window} seconds are too many minutes: {error}"))?;
            return Ok(Some(Named {
                title: "Your account".to_owned(),
                purpose: "change what signs them in".to_owned(),
                minutes: Some(minutes),
                device: false,
            }));
        }
        let Some((kind, name)) = app.split_once('/') else {
            return Ok(None);
        };
        let groups = self.user_groups(user)?;
        let today = self.server_time(now)?.today;
        Ok(match kind {
            WebApp::KEY => named(&self.web_apps, name, user, &groups, &today),
            SshHost::KEY => named(&self.ssh_hosts, name, user, &groups, &today),
            VncDesktop::KEY => named(&self.vnc_desktops, name, user, &groups, &today),
            RdpDesktop::KEY => named(&self.rdp_desktops, name, user, &groups, &today),
            FileShare::KEY => named(&self.file_shares, name, user, &groups, &today),
            OidcClient::KEY => named(&self.oidc_clients, name, user, &groups, &today),
            _ => None,
        })
    }

    /// What the user of `session` gives first, at `now`, to change their
    /// password; none when nothing is missing. A sign-in, passkey or code
    /// within PANEL_REAUTH_MINUTES is enough beside the current password. A
    /// session that signed in through a provider sets one without the
    /// current password, so there it needs what [`Service::proof_needed`]
    /// returns.
    pub(super) fn password_proof_needed(
        &mut self,
        session: &PortalSession,
        now: u64,
    ) -> Result<Option<Proof>, String> {
        match &session.provider {
            Some(_provider) => self.proof_needed(session, now),
            None => {
                let can_confirm = self.can_confirm(&session.user)?;
                Ok(proof(session, self.policy.reauth, true, can_confirm, now))
            }
        }
    }

    /// What the user of `session` gives first, at `now`, to add or remove
    /// what signs them in: a first authenticator key, a passkey or a linked
    /// account; none when nothing is missing. A sign-in, passkey or code
    /// within [`Service::proof_window`] is enough, except that a user with a
    /// passkey or key gives one of those once an app of theirs needs one: a
    /// provider may complete a sign-in without asking them anything.
    pub(super) fn proof_needed(
        &mut self,
        session: &PortalSession,
        now: u64,
    ) -> Result<Option<Proof>, String> {
        let can_confirm = self.can_confirm(&session.user)?;
        let (window, an_app_needs_one) = self.proof_window(&session.user, now)?;
        let sign_in_counts = !(can_confirm && an_app_needs_one);
        Ok(proof(session, window, sign_in_counts, can_confirm, now))
    }

    /// For how many seconds a sign-in, passkey or code lets `user` change
    /// what signs them in, and whether an app they may open at `now` needs a
    /// passkey or code. It is PANEL_REAUTH_MINUTES, or the shortest time one
    /// opens such an app when that is less, so a session left open for
    /// longer adds nothing that opens the app.
    fn proof_window(&mut self, user: &str, now: u64) -> Result<(u64, bool), String> {
        let groups = self.user_groups(user)?;
        let today = self.server_time(now)?.today;
        let strictest = [
            shortest_window(&self.web_apps, user, &groups, &today),
            shortest_window(&self.ssh_hosts, user, &groups, &today),
            shortest_window(&self.vnc_desktops, user, &groups, &today),
            shortest_window(&self.rdp_desktops, user, &groups, &today),
            shortest_window(&self.file_shares, user, &groups, &today),
            shortest_window(&self.oidc_clients, user, &groups, &today),
        ]
        .into_iter()
        .flatten()
        .min();
        Ok(match strictest {
            Some(window) => (window.min(self.policy.reauth), true),
            None => (self.policy.reauth, false),
        })
    }

    /// Whether `user` has a passkey that works at the portal's address, or
    /// an authenticator key while the VPN asks for codes.
    fn can_confirm(&mut self, user: &str) -> Result<bool, String> {
        Ok(self.has_portal_passkey(user) || matches!(self.codes_and_key(user)?, (true, true)))
    }

    /// Whether `user` has a passkey that works at the portal's address.
    fn has_portal_passkey(&self, user: &str) -> bool {
        self.portal_passkeys.is_ok() && !self.profiles.passkeys(user).is_empty()
    }

    /// What the portal's page before the app `app` opens, or before the user
    /// changes what signs them in, shows a browser at `from`: how a compliant
    /// device is found out first, then what asks for a passkey or one-time
    /// code. `Done` when neither is needed now.
    pub(super) fn portal_confirm_page(
        &mut self,
        token: &str,
        app: &str,
        from: IpAddr,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let session = match self.portal_sessions.touch(token, now) {
            Some(session) if matches!(session.scope, PortalScope::Full) => session,
            Some(_) | None => return Ok(PortalResponse::Denied),
        };
        let named = match self.named(&session.user, app, now)? {
            Some(named) => named,
            None if app == OWN_ACCOUNT => return Ok(PortalResponse::Done),
            None => return Ok(not_theirs(app)),
        };
        if named.device
            && let Some(page) = self.device_page(token, &session, &named.title, from, now)?
        {
            return Ok(page);
        }
        let Some(minutes) = named.minutes else {
            return Ok(PortalResponse::Done);
        };
        if session.is_confirmed(app, u64::from(minutes) * 60, now) {
            return Ok(PortalResponse::Done);
        }
        let (codes, has_key) = self.codes_and_key(&session.user)?;
        Ok(PortalResponse::ConfirmPage {
            title: named.title,
            minutes,
            codes,
            has_key,
            has_passkey: self.has_portal_passkey(&session.user),
            passkeys_unavailable: self.portal_passkeys_unavailable(),
            user: session.user,
            csrf: session.csrf,
        })
    }

    /// The portal session `token`, for confirming its user for `app`, as
    /// [`Service::named`] takes it, and the purpose in words; or else the
    /// reply that refuses it: the session ended, its address or user is
    /// refused after repeated failures, or the user may not open the app.
    fn confirming(
        &mut self,
        token: &str,
        csrf: &str,
        app: &str,
        now: u64,
    ) -> Result<Result<(PortalSession, String), PortalResponse>, String> {
        let session = match self.portal_checked(token, csrf, now) {
            Some(session) if matches!(session.scope, PortalScope::Full) => session,
            Some(_) | None => return Ok(Err(PortalResponse::Denied)),
        };
        let blocked = match self.portal_limiter.blocked(session.from, now) {
            Some(retry_after) => Some(retry_after),
            None => self.portal_lockout.locked(&session.user, now),
        };
        if let Some(retry_after) = blocked {
            return Ok(Err(PortalResponse::Locked { retry_after }));
        }
        Ok(match self.named(&session.user, app, now)? {
            Some(named) => Ok((session, named.purpose)),
            None => Err(not_theirs(app)),
        })
    }

    /// Confirms the session's user with `code`, from their authenticator
    /// app. A wrong or used code counts against the user and the address as
    /// a failed sign-in does.
    pub(super) fn portal_confirm_code(
        &mut self,
        token: &str,
        csrf: &str,
        app: &str,
        code: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let (session, purpose) = match self.confirming(token, csrf, app, now)? {
            Ok(found) => found,
            Err(refusal) => return Ok(refusal),
        };
        let has_key = matches!(self.codes_and_key(&session.user)?, (true, true));
        let checked = match has_key {
            true => self.users.check_code(&session.user, code, now)?,
            false => CodeCheck::NoSecret,
        };
        let (reason, message) = match checked {
            CodeCheck::Accepted => {
                return self.confirmed(token, &session, &purpose, "an authenticator code", now);
            }
            CodeCheck::Wrong => ("wrong code", "that code did not match"),
            CodeCheck::Used => (
                "a code used already",
                "that code was used already; wait for the next one",
            ),
            CodeCheck::NoSecret => {
                return Ok(PortalResponse::Invalid {
                    message: "you have no authenticator app set up here".to_owned(),
                });
            }
        };
        self.portal_mistake(
            &session,
            CONFIRM,
            &format!("{reason}, to {purpose}"),
            message,
            now,
        )
    }

    /// Starts confirming the session's user with one of their passkeys: the
    /// options for the browser's prompt, which list them. The prompt is the
    /// session's own, so no response to a sign-in's prompt confirms, and no
    /// response to this one signs in.
    pub(super) fn portal_confirm_passkey_begin(
        &mut self,
        token: &str,
        csrf: &str,
        app: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let session = match self.confirming(token, csrf, app, now)? {
            Ok((session, _purpose)) => session,
            Err(refusal) => return Ok(refusal),
        };
        let party = match &self.portal_passkeys {
            Ok(party) => party,
            Err(unavailable) => {
                return Ok(PortalResponse::Invalid {
                    message: format!(
                        "passkeys cannot be used here: {}",
                        unavailable.portal_reason()
                    ),
                });
            }
        };
        let passkeys = self
            .profiles
            .passkeys(&session.user)
            .iter()
            .map(passkey::credential_of)
            .collect::<Result<Vec<_>, _>>()?;
        if passkeys.is_empty() {
            return Ok(PortalResponse::Invalid {
                message: "you have no passkey here".to_owned(),
            });
        }
        let (options, state) = party.begin_sign_in(&passkeys)?;
        let window = self.second_factor_window;
        let prompts = &mut self.portal_confirm_challenges;
        prompts.retain(|_digest, prompt| now < prompt.created + window);
        prompts.insert(
            secret::digest(token),
            ConfirmChallenge {
                state,
                created: now,
            },
        );
        Ok(PortalResponse::PasskeyOptions {
            options,
            pending: None,
        })
    }

    /// Completes that confirmation with the browser's response to its
    /// prompt, as JSON. A refused response counts against the user and the
    /// address as a failed sign-in does.
    pub(super) fn portal_confirm_passkey(
        &mut self,
        token: &str,
        csrf: &str,
        app: &str,
        credential: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let (session, purpose) = match self.confirming(token, csrf, app, now)? {
            Ok(found) => found,
            Err(refusal) => return Ok(refusal),
        };
        let prompt = self
            .portal_confirm_challenges
            .remove(&secret::digest(token))
            .filter(|prompt| now < prompt.created + self.second_factor_window);
        let Some(prompt) = prompt else {
            return Ok(PortalResponse::Invalid {
                message: "the passkey prompt has ended; try again".to_owned(),
            });
        };
        match self.portal_passkey_used(&session.user, credential, &prompt.state, now)? {
            Ok(passkey) => {
                let how = format!("the passkey '{passkey}'");
                self.confirmed(token, &session, &purpose, &how, now)
            }
            Err(reason) => self.portal_mistake(
                &session,
                CONFIRM,
                &format!("{reason}, to {purpose}"),
                "that passkey did not match",
                now,
            ),
        }
    }

    /// Notes that the user of `session`, whose token is `token`, confirmed
    /// with `how` for `purpose`.
    fn confirmed(
        &mut self,
        token: &str,
        session: &PortalSession,
        purpose: &str,
        how: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        if !self.portal_sessions.confirm(token, now) {
            return Ok(PortalResponse::Denied);
        }
        self.audit.record(
            now,
            &session.user,
            &session.from.to_string(),
            CONFIRM,
            Outcome::Allowed,
            &format!("gave {how} to {purpose}"),
        )?;
        Ok(PortalResponse::Done)
    }

    /// The last days that have passed at `now` for the users and groups the
    /// apps name: for each, the key its alert is kept by and the alert's
    /// text.
    pub(super) fn ended_access(&self, now: u64) -> Result<Vec<(String, String)>, String> {
        let today = self.server_time(now)?.today;
        let mut found = ended(&self.web_apps, &today);
        found.extend(ended(&self.ssh_hosts, &today));
        found.extend(ended(&self.vnc_desktops, &today));
        found.extend(ended(&self.rdp_desktops, &today));
        found.extend(ended(&self.file_shares, &today));
        found.extend(ended(&self.oidc_clients, &today));
        Ok(found)
    }
}

/// What the user of `session` gives before a change that needs a passkey or
/// code, or a sign-in when `sign_in_counts`, within the last `window` seconds
/// at `now`; none when they gave one. A user who `can_confirm` gives a
/// passkey or code, any other signs in again.
fn proof(
    session: &PortalSession,
    window: u64,
    sign_in_counts: bool,
    can_confirm: bool,
    now: u64,
) -> Option<Proof> {
    let lasts = |at: u64| now < at.saturating_add(window);
    let given =
        session.confirmed.is_some_and(lasts) || (sign_in_counts && lasts(session.authenticated));
    match (given, can_confirm) {
        (true, _) => None,
        (false, true) => Some(Proof::Confirm),
        (false, false) => Some(Proof::SignIn),
    }
}

/// The reply to a user who names an app they may not open.
fn not_theirs(app: &str) -> PortalResponse {
    PortalResponse::Invalid {
        message: format!("{app} is not an app you may open"),
    }
}
