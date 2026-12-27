//! The user portal as an OpenID Connect provider. On the panel's Apps page:
//! registering an app, giving it a new client secret, taking it out, and
//! replacing the portal's signing key; a secret is shown once, when it is
//! made, and the catalog keeps only its SHA-256. For the portal: replying to
//! an app's authorization request from the portal session, to its token
//! requests and UserInfo, and serving the discovery document and JWK Set. What a
//! replica would have to write, a subject or a key, is left to the primary.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::app_checks::Checked;
use super::web_apps::Access;
use super::*;
use crate::appchecks;
use crate::catalog::Entry;
use crate::oidcclients::{self, OidcClient};
use crate::oidcgrants::{Grant, Issued, TokenError};
use crate::oidcprovider::{self, Decision, IdToken, Person, Refusal, Signed};
use crate::protocol::{LogoutNotice, OidcClientForm, ShownToken, Visit};

/// Why an admin who is not an owner cannot replace the signing key.
const ROTATE_OWNERS: &str = "only an owner can replace the portal's signing key";

impl Service {
    /// Registers the app `name` from `form`, or puts it in place of the one
    /// called `was`, which keeps its secret; a new app gets a secret,
    /// shown once. Needs an owner or operator.
    pub(super) fn put_oidc_client(
        &mut self,
        token: &str,
        csrf: &str,
        was: Option<&str>,
        name: &str,
        form: &OidcClientForm,
        now: u64,
    ) -> Result<Response, String> {
        let action = "oidcclient.put";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let from = session.from.to_string();
        let kept = match was {
            Some(old) => self
                .oidc_clients
                .get(old)
                .map(|client| client.secret_sha256.clone()),
            None => None,
        };
        let (secret, secret_sha256) = match kept {
            Some(digest) => (None, digest),
            None => {
                let (secret, digest) = oidcclients::new_secret()?;
                (Some(secret), digest)
            }
        };
        let checked = client_from(form, secret_sha256).and_then(|client| {
            client.check_all()?;
            oidcclients::check_name(name)?;
            let taken = self.oidc_clients.get(name).is_some();
            match was {
                Some(old) if self.oidc_clients.get(old).is_none() => {
                    Err(format!("there is no app named {old} to change"))
                }
                Some(old) if old != name && taken => {
                    Err(format!("an app with the client ID {name} exists already"))
                }
                None if taken => Err(format!("an app with the client ID {name} exists already")),
                Some(_) | None => {
                    self.check_device_set_up(&self.oidc_clients, was, &client.checks)?;
                    Ok(client)
                }
            }
        });
        let client = match checked {
            Ok(client) => client,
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
        let words = describe(&client);
        let detail = match was {
            Some(old) if old != name => {
                self.oidc_clients.remove(old)?;
                self.oidc_grants.forget_client(old);
                self.oidc_clients.put(name, client)?;
                format!("renamed the single sign-on app {old} to {name}: {words}")
            }
            Some(_) => {
                self.oidc_clients.put(name, client)?;
                format!("changed the single sign-on app {name}: {words}")
            }
            None => {
                self.oidc_clients.put(name, client)?;
                format!("added the single sign-on app {name} with a new client secret: {words}")
            }
        };
        self.audit.record(
            now,
            &session.admin,
            &from,
            action,
            Outcome::Allowed,
            &detail,
        )?;
        Ok(Response::OidcSaved {
            secret: secret.map(ShownToken),
        })
    }

    /// Gives the app `name` a new client secret, shown once, and ends
    /// every code and token the old one was issued. Needs an owner or
    /// operator.
    pub(super) fn new_oidc_secret(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "oidcclient.secret";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(mut client) = self.oidc_clients.get(name).cloned() else {
            return Ok(Response::Invalid {
                message: format!("there is no app named {name}"),
            });
        };
        let (secret, digest) = oidcclients::new_secret()?;
        client.secret_sha256 = digest;
        self.oidc_clients.put(name, client)?;
        self.oidc_grants.forget_client(name);
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("gave the single sign-on app {name} a new client secret"),
        )?;
        Ok(Response::OidcSaved {
            secret: Some(ShownToken(secret)),
        })
    }

    /// Takes the app `name` out and ends every code and token it was
    /// issued. Needs an owner or operator.
    pub(super) fn remove_oidc_client(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "oidcclient.remove";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.oidc_clients.remove(name)? {
            return Ok(Response::Invalid {
                message: format!("there is no app named {name}"),
            });
        }
        self.oidc_grants.forget_client(name);
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("removed the single sign-on app {name}"),
        )?;
        Ok(Response::Done)
    }

    /// Replaces the portal's signing key now; the old one stays published for
    /// seven days. Needs an owner.
    pub(super) fn rotate_oidc_key(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "oidc.key.rotate";
        if let Err(refusal) = self.checked_session(token, csrf, action, now)? {
            return Ok(refusal);
        }
        let session = match self.owner_session(token, action, ROTATE_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        self.oidc_keys.rotate(now)?;
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            "replaced the portal's signing key; the old one stays published for 7 days",
        )?;
        Ok(Response::Done)
    }
}

impl Service {
    /// The provider's issuer: the portal's own origin, as its emailed links
    /// use it; none while the portal is off.
    fn oidc_issuer(&self) -> Option<String> {
        self.onboarding.portal.clone()
    }

    /// Makes the first signing key, and replaces the current one once it is
    /// OIDC_KEY_ROTATION_DAYS old, on a server that takes changes; a replica
    /// signs with the keys its primary's copy brings.
    fn oidc_keys_ready(&mut self, now: u64) -> Result<(), String> {
        if self.refusing_changes(now).is_none() {
            let days = self.setting(crate::oidckeys::rotation_days)?;
            self.oidc_keys.ensure(now, days)?;
        }
        Ok(())
    }

    /// The subject of `user`: made the first time on a server that takes
    /// changes, and none on one that does not until the primary's comes to
    /// it, so that no two servers give one user two subjects.
    fn oidc_subject(&mut self, user: &str, now: u64) -> Result<Option<String>, String> {
        if let Some(sub) = self.oidc_subjects.get(user) {
            return Ok(Some(sub.to_owned()));
        }
        match self.refusing_changes(now) {
            None => self.oidc_subjects.of(user).map(Some),
            Some(_) => Ok(None),
        }
    }

    /// What the portal tells apps about `user`, whose subject is `sub`.
    fn oidc_person(&mut self, user: &str, sub: String) -> Result<Person, String> {
        Ok(Person {
            sub,
            name: user.to_owned(),
            email: self.profiles.email(user).map(str::to_owned),
            groups: self.user_groups(user)?,
        })
    }

    /// Replies to an app's authorization request: a code at its redirect URI
    /// for a signed-in user it names, the portal's sign-in first when that
    /// is due, or the error at its redirect URI, or on the portal's page
    /// when the request cannot be trusted with a response.
    pub(super) fn portal_oidc_authorize(
        &mut self,
        session: Option<&str>,
        parameters: &BTreeMap<String, String>,
        since: u64,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(issuer) = self.oidc_issuer() else {
            return Ok(PortalResponse::OidcProblem {
                message: "Single sign-on needs the user portal.".to_owned(),
            });
        };
        let clients = &self.oidc_clients;
        let request = match oidcprovider::authorization(parameters, &|id| clients.get(id).cloned())
        {
            Ok(request) => request,
            Err(Refusal::Page(message)) => return Ok(PortalResponse::OidcProblem { message }),
            Err(Refusal::Redirect {
                redirect_uri,
                state,
                error,
                description,
            }) => {
                return Ok(PortalResponse::OidcRedirect {
                    location: oidcprovider::error_redirect(
                        &redirect_uri,
                        error,
                        &description,
                        state.as_deref(),
                        &issuer,
                    ),
                });
            }
        };
        let refused = |error: &str, description: &str| PortalResponse::OidcRedirect {
            location: oidcprovider::error_redirect(
                &request.redirect_uri,
                error,
                description,
                request.state.as_deref(),
                &issuer,
            ),
        };
        let Some(client) = self.oidc_clients.get(&request.client).cloned() else {
            return Ok(PortalResponse::OidcProblem {
                message: format!("The app {} is no longer registered.", request.client),
            });
        };
        let found = match session {
            Some(token) => self
                .portal_sessions
                .touch(token, now)
                .filter(|portal| matches!(portal.scope, PortalScope::Full))
                .map(|portal| (token.to_owned(), portal)),
            None => None,
        };
        let signed = match &found {
            Some((_, portal)) => Some(Signed {
                user: portal.user.clone(),
                groups: self.user_groups(&portal.user)?,
                authenticated: portal.authenticated,
            }),
            None => None,
        };
        let hinted = match (&request.id_token_hint, &signed) {
            (None, _) | (Some(_), None) => None,
            (Some(hint), Some(signed)) => match self.oidc_keys.verify(hint, now) {
                Ok(claims) => Some(
                    claims
                        .get("sub")
                        .and_then(Value::as_str)
                        .and_then(|sub| self.oidc_subjects.user_of(sub))
                        == Some(signed.user.as_str()),
                ),
                Err(why) => {
                    return Ok(refused(
                        "invalid_request",
                        &format!("the id_token_hint is not one this portal issued: {why}"),
                    ));
                }
            },
        };
        let today = self.server_time(now)?.today;
        let decision = oidcprovider::determine(
            &request,
            &client,
            signed.as_ref(),
            hinted,
            since,
            now,
            &today,
        );
        match decision {
            Decision::SignIn => Ok(PortalResponse::OidcSignIn),
            Decision::Refused { error, description } => Ok(refused(error, &description)),
            Decision::Code => {
                let Some((token, portal)) = found else {
                    return Err("an app's sign-in was granted without a portal session".to_owned());
                };
                let app = format!("{}/{}", OidcClient::KEY, request.client);
                let session = crate::secret::digest(&token);
                match self.check_app(&session, &app, &client.checks, Visit::Opening, now)? {
                    Checked::Passed => {}
                    Checked::Closed(reason) => {
                        return Ok(match request.silent {
                            true => {
                                refused("access_denied", &format!("the app is closed: {reason}"))
                            }
                            false => PortalResponse::OidcProblem {
                                message: format!("{} is closed now: {reason}.", client.title),
                            },
                        });
                    }
                    Checked::Confirm => {
                        return Ok(match request.silent {
                            true => refused(
                                "interaction_required",
                                "the user has to pass the portal's checks for the app first",
                            ),
                            false => PortalResponse::Confirm,
                        });
                    }
                }
                self.oidc_keys_ready(now)?;
                if self.oidc_subject(&portal.user, now)?.is_none() {
                    return Ok(refused(
                        "temporarily_unavailable",
                        "this server cannot sign the user in yet; try again later",
                    ));
                }
                let grant = Grant {
                    client: request.client.clone(),
                    user: portal.user.clone(),
                    session: secret::digest(&token),
                    scope: request.scope.clone(),
                    auth_time: portal.authenticated,
                };
                let code = self.oidc_grants.issue_code(
                    grant,
                    &request.redirect_uri,
                    request.nonce.clone(),
                    request.challenge.clone(),
                    now,
                )?;
                let from = self.portal_from(&token, now);
                self.audit.record(
                    now,
                    &portal.user,
                    &from,
                    "portal.oidc.signin",
                    Outcome::Allowed,
                    &format!(
                        "signed in to the single sign-on app {} ({})",
                        request.client, client.title
                    ),
                )?;
                Ok(PortalResponse::OidcRedirect {
                    location: oidcprovider::code_redirect(
                        &request.redirect_uri,
                        &code,
                        request.state.as_deref(),
                        &issuer,
                    ),
                })
            }
        }
    }

    /// Handles the token endpoint: authenticates the app, by HTTP Basic or
    /// by the form, then exchanges a code or a refresh token for tokens.
    pub(super) fn portal_oidc_token(
        &mut self,
        basic: Option<(String, String)>,
        form: &BTreeMap<String, String>,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some(issuer) = self.oidc_issuer() else {
            return Ok(token_error(
                400,
                "invalid_request",
                "single sign-on needs the user portal",
                None,
            ));
        };
        let challenge = basic
            .as_ref()
            .map(|_| r#"Basic realm="ocpanel""#.to_owned());
        let (client_id, presented) = match (basic, form.get("client_secret")) {
            (Some(_), Some(_)) => {
                return Ok(token_error(
                    400,
                    "invalid_request",
                    "the app authenticates one way only",
                    None,
                ));
            }
            (Some((id, secret)), None) => match form.get("client_id") {
                Some(named) if named != &id => {
                    return Ok(token_error(
                        400,
                        "invalid_request",
                        "two client IDs were sent",
                        None,
                    ));
                }
                Some(_) | None => (id, secret),
            },
            (None, Some(secret)) => match form.get("client_id") {
                Some(id) => (id.clone(), secret.clone()),
                None => {
                    return Ok(token_error(
                        400,
                        "invalid_request",
                        "the client ID is missing",
                        None,
                    ));
                }
            },
            (None, None) => {
                return Ok(token_error(
                    401,
                    "invalid_client",
                    "the app did not authenticate",
                    challenge,
                ));
            }
        };
        let authenticated = self
            .oidc_clients
            .get(&client_id)
            .is_some_and(|client| client.secret_matches(&presented));
        if !authenticated {
            return Ok(token_error(
                401,
                "invalid_client",
                "the app's ID or secret is wrong",
                challenge,
            ));
        }
        let sessions = &self.portal_sessions;
        let session_end = |digest: &[u8; 32]| sessions.end_of(digest, now);
        let given = |name: &str| form.get(name).map(String::as_str);
        let issued = match given("grant_type") {
            Some("authorization_code") => {
                let Some(code) = given("code") else {
                    return Ok(token_error(
                        400,
                        "invalid_request",
                        "the code is missing",
                        None,
                    ));
                };
                self.oidc_grants.redeem_code(
                    code,
                    &client_id,
                    given("redirect_uri"),
                    given("code_verifier"),
                    &session_end,
                    now,
                )
            }
            Some("refresh_token") => {
                let Some(token) = given("refresh_token") else {
                    return Ok(token_error(
                        400,
                        "invalid_request",
                        "the refresh token is missing",
                        None,
                    ));
                };
                self.oidc_grants
                    .refresh(token, &client_id, &session_end, now)
            }
            Some(_) => {
                return Ok(token_error(
                    400,
                    "unsupported_grant_type",
                    "the grant types are authorization_code and refresh_token",
                    None,
                ));
            }
            None => {
                return Ok(token_error(
                    400,
                    "invalid_request",
                    "the grant type is missing",
                    None,
                ));
            }
        };
        let issued = match issued {
            Ok(issued) => issued,
            Err(TokenError::Internal(why)) => return Err(why),
            Err(refused) => {
                if let TokenError::Replayed { user } = &refused {
                    self.audit.record(
                        now,
                        user,
                        LOCAL,
                        "portal.oidc.signin",
                        Outcome::Denied,
                        &format!(
                            "the single sign-on app {client_id} sent a sign-in's code a second \
                             time; ended the tokens it got for that sign-in"
                        ),
                    )?;
                }
                return Ok(token_error(
                    400,
                    refused.code(),
                    "the code or refresh token is not good for this request",
                    None,
                ));
            }
        };
        self.oidc_tokens(&issuer, issued, now)
    }

    /// Why the app of `grant` gets no token or claims of its user at `now`: it
    /// is no longer registered, the user may no longer sign in to it, it is
    /// closed, or it needs a compliant device and the user's browser runs on
    /// none. None when it gets them.
    fn oidc_refusal(&mut self, grant: &Grant, now: u64) -> Result<Option<&'static str>, String> {
        let groups = self.user_groups(&grant.user)?;
        let time = self.server_time(now)?;
        let needs_device = match self.oidc_clients.get(&grant.client) {
            None => return Ok(Some("the app is no longer registered")),
            Some(app) if !app.opens_for(&grant.user, &groups, &time.today) => {
                return Ok(Some("the user may no longer sign in to the app"));
            }
            Some(app) if app.checks.opens(&time).is_some() => {
                return Ok(Some("the app is closed at this time"));
            }
            Some(app) => app.checks.device,
        };
        if needs_device && self.device_lacking(&grant.session, now)?.is_some() {
            return Ok(Some(
                "the user's device is not a compliant one connected to the VPN",
            ));
        }
        Ok(None)
    }

    /// The token endpoint's response for `issued`: the tokens and an ID token,
    /// or a refusal for a user who may not sign in to the app now.
    fn oidc_tokens(
        &mut self,
        issuer: &str,
        issued: Issued,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let user = issued.grant.user.clone();
        if let Some(why) = self.oidc_refusal(&issued.grant, now)? {
            return Ok(token_error(400, "invalid_grant", why, None));
        }
        let Some(sub) = self.oidc_subjects.get(&user).map(str::to_owned) else {
            return Ok(token_error(
                400,
                "invalid_grant",
                "the user has no subject on this server",
                None,
            ));
        };
        let person = self.oidc_person(&user, sub)?;
        let sid = crate::oidcgrants::sid(&issued.grant.session);
        let claims = IdToken {
            issuer,
            client: &issued.grant.client,
            person: &person,
            scope: &issued.grant.scope,
            auth_time: issued.grant.auth_time,
            nonce: issued.nonce.as_deref(),
            sid: &sid,
        }
        .claims(now);
        self.oidc_keys_ready(now)?;
        let id_token = self.oidc_keys.sign(Some("JWT"), &claims)?;
        let body = json!({
            "access_token": issued.access_token,
            "token_type": "Bearer",
            "expires_in": issued.expires_in,
            "refresh_token": issued.refresh_token,
            "id_token": id_token,
            "scope": issued.grant.scope.join(" "),
        });
        Ok(PortalResponse::OidcJson {
            http_status: 200,
            body: body.to_string(),
            challenge: None,
        })
    }

    /// Serves UserInfo: the claims the access token's scope releases, while
    /// it and its portal session last and the user may sign in to the app.
    pub(super) fn portal_oidc_userinfo(
        &mut self,
        access_token: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let invalid = || PortalResponse::OidcJson {
            http_status: 401,
            body: String::new(),
            challenge: Some(r#"Bearer error="invalid_token""#.to_owned()),
        };
        let sessions = &self.portal_sessions;
        let session_end = |digest: &[u8; 32]| sessions.end_of(digest, now);
        let Some(grant) = self.oidc_grants.access(access_token, &session_end, now) else {
            return Ok(invalid());
        };
        if self.oidc_refusal(&grant, now)?.is_some() {
            return Ok(invalid());
        }
        let Some(sub) = self.oidc_subjects.get(&grant.user).map(str::to_owned) else {
            return Ok(invalid());
        };
        let person = self.oidc_person(&grant.user, sub)?;
        Ok(PortalResponse::OidcJson {
            http_status: 200,
            body: Value::Object(oidcprovider::person_claims(&person, &grant.scope)).to_string(),
            challenge: None,
        })
    }

    /// Ends the codes and tokens of every portal session that signed in to
    /// an app and has ended since the last call, and gives a logout token
    /// for each of those apps that takes back-channel logouts.
    pub(super) fn portal_oidc_logouts(&mut self, now: u64) -> Result<PortalResponse, String> {
        let sessions = &self.portal_sessions;
        let session_end = |digest: &[u8; 32]| sessions.end_of(digest, now);
        let ended = self.oidc_grants.end_ended(&session_end);
        let mut notices = Vec::new();
        let Some(issuer) = self.oidc_issuer() else {
            return Ok(PortalResponse::OidcLogouts { notices });
        };
        for (session, signed_in) in ended {
            let sub = self.oidc_subjects.get(&signed_in.user).map(str::to_owned);
            let sid = crate::oidcgrants::sid(&session);
            for client in signed_in.clients {
                let Some(uri) = self
                    .oidc_clients
                    .get(&client)
                    .and_then(|app| app.backchannel_logout_uri.clone())
                else {
                    continue;
                };
                let jti = secret::token()?;
                let claims =
                    oidcprovider::logout_claims(&issuer, &client, sub.as_deref(), &sid, &jti, now);
                let token = self.oidc_keys.sign(Some("logout+jwt"), &claims)?;
                notices.push(LogoutNotice {
                    client,
                    uri,
                    token,
                    expires: now + oidcprovider::LOGOUT_TOKEN_LIFETIME,
                });
            }
        }
        Ok(PortalResponse::OidcLogouts { notices })
    }

    /// Records that the app `client` was not told of a sign-out in `tries`
    /// tries, the last failing for `reason`.
    pub(super) fn portal_oidc_logout_undelivered(
        &mut self,
        client: &str,
        tries: u32,
        reason: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let reason: String = reason
            .chars()
            .filter(|character| !character.is_control())
            .take(200)
            .collect();
        let client: String = client
            .chars()
            .filter(|character| !character.is_control())
            .collect();
        self.audit.record(
            now,
            blocklist::AUTOMATIC,
            LOCAL,
            "oidc.backchannel",
            Outcome::Denied,
            &format!(
                "could not tell the single sign-on app {client} of a sign-out after {tries} \
                 tries: {reason}"
            ),
        )?;
        Ok(PortalResponse::Done)
    }

    /// The discovery document and the JWK Set.
    pub(super) fn portal_oidc_public(&mut self, now: u64) -> Result<PortalResponse, String> {
        let Some(issuer) = self.oidc_issuer() else {
            return Ok(PortalResponse::OidcProblem {
                message: "Single sign-on needs the user portal.".to_owned(),
            });
        };
        self.oidc_keys_ready(now)?;
        Ok(PortalResponse::OidcPublic {
            discovery: oidcprovider::discovery(&issuer).to_string(),
            jwks: self.oidc_keys.jwks(now).to_string(),
        })
    }
}

impl Service {
    /// Replies to an app's end-session request, as RP-Initiated Logout 1.0
    /// specifies: signs the browser out of the portal at once when the request's
    /// id_token_hint names this portal session, or when the user confirmed
    /// with the session's CSRF token, and asks first otherwise; then sends
    /// the browser to the app's registered post-logout address with the
    /// request's state, which only a valid hint for that app allows.
    pub(super) fn portal_oidc_logout(
        &mut self,
        session: Option<&str>,
        parameters: &BTreeMap<String, String>,
        confirmed: Option<&str>,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let given = |name: &str| {
            parameters
                .get(name)
                .map(String::as_str)
                .filter(|value| !value.is_empty())
        };
        let problem = |message: &str| PortalResponse::OidcProblem {
            message: message.to_owned(),
        };
        let hint = match given("id_token_hint") {
            None => None,
            Some(hint) => match self.oidc_keys.verify(hint, now) {
                Ok(claims) => Some(claims),
                Err(why) => {
                    return Ok(problem(&format!(
                        "The sign-out request has a token this portal did not issue: {why}."
                    )));
                }
            },
        };
        let audience = hint
            .as_ref()
            .and_then(|claims| claims.get("aud"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let client_id = match (audience, given("client_id")) {
            (Some(audience), Some(named)) if audience != named => {
                return Ok(problem("The sign-out request names two different apps."));
            }
            (Some(audience), _) => Some(audience),
            (None, named) => named.map(str::to_owned),
        };
        let client = match &client_id {
            Some(id) => self.oidc_clients.get(id).cloned(),
            None => None,
        };
        let back = match (given("post_logout_redirect_uri"), &client, &hint) {
            (None, _, _) => None,
            (Some(uri), Some(client), Some(_))
                if client
                    .post_logout_redirect_uris
                    .iter()
                    .any(|kept| kept == uri) =>
            {
                Some(uri.to_owned())
            }
            (Some(_), _, _) => {
                return Ok(problem(
                    "The app may not send you back to that address after signing out.",
                ));
            }
        };
        let leave = |back: Option<String>| match back {
            Some(uri) => PortalResponse::OidcRedirect {
                location: match given("state") {
                    Some(state) => oidcprovider::with_query(&uri, &[("state", state)]),
                    None => uri,
                },
            },
            None => PortalResponse::OidcSignedOut,
        };
        let found = match session {
            Some(token) => self
                .portal_sessions
                .touch(token, now)
                .map(|portal| (token.to_owned(), portal)),
            None => None,
        };
        let Some((token, portal)) = found else {
            return Ok(leave(back));
        };
        let this_session = crate::oidcgrants::sid(&secret::digest(&token));
        let named = hint.as_ref().is_some_and(|claims| {
            claims.get("sid").and_then(Value::as_str) == Some(this_session.as_str())
        });
        let agreed =
            confirmed.is_some_and(|csrf| secret::equal(csrf.as_bytes(), portal.csrf.as_bytes()));
        if !named && !agreed {
            return Ok(PortalResponse::OidcConfirmLogout {
                app: client.map(|client| client.title),
                csrf: portal.csrf,
            });
        }
        match self.portal_logout(&token, &portal.csrf, now)? {
            PortalResponse::Done | PortalResponse::Denied => Ok(leave(back)),
            other => Err(format!(
                "the portal's sign-out replied to an app's sign-out request with {other:?}"
            )),
        }
    }
}

/// A token endpoint error as RFC 6749 section 5.2 writes it.
fn token_error(
    status: u16,
    error: &str,
    description: &str,
    challenge: Option<String>,
) -> PortalResponse {
    PortalResponse::OidcJson {
        http_status: status,
        body: json!({ "error": error, "error_description": description }).to_string(),
        challenge,
    }
}

/// The URIs a form field lists one per line, blank lines left out.
fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The app a form describes, with `secret_sha256` as its secret.
fn client_from(form: &OidcClientForm, secret_sha256: String) -> Result<OidcClient, String> {
    let backchannel = form.backchannel_logout_uri.trim();
    let access = Access::from_form(&form.users, &form.groups, &form.checks)?;
    Ok(OidcClient {
        title: form.title.trim().to_owned(),
        redirect_uris: lines(&form.redirect_uris),
        post_logout_redirect_uris: lines(&form.post_logout_redirect_uris),
        backchannel_logout_uri: (!backchannel.is_empty()).then(|| backchannel.to_owned()),
        secret_sha256,
        users: access.users,
        groups: access.groups,
        checks: access.checks,
    })
}

/// An app in words, for the audit log.
fn describe(client: &OidcClient) -> String {
    let mut words = format!(
        "{}, returning to {}",
        client.title,
        client.redirect_uris.join(", ")
    );
    if let Some(uri) = &client.backchannel_logout_uri {
        words.push_str(&format!(", told of sign-outs at {uri}"));
    }
    words.push_str(&appchecks::access_words(
        &client.users,
        &client.groups,
        &client.checks,
    ));
    words
}
