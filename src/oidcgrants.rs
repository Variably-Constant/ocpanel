//! What the user portal's OpenID Connect provider keeps in memory between a
//! sign-in and an app's requests: authorization codes, access tokens and
//! refresh tokens. Each is kept as the SHA-256 of its value and tied to the
//! portal session it came from, whose end ends them all, and the apps each
//! session signed in to are remembered for the logout tokens that end sends.

use std::collections::{BTreeSet, HashMap};

use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};

use crate::secret;

/// How long an authorization code is good for, in seconds.
pub const CODE_LIFETIME: u64 = 60;

/// How long an access token is good for at most, in seconds; never past the
/// end its portal session had when it was issued.
pub const ACCESS_LIFETIME: u64 = 600;

/// Why the token endpoint turns a request down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    /// RFC 6749's invalid_request: a parameter is missing or malformed.
    InvalidRequest,
    /// RFC 6749's invalid_grant: the code or refresh token is not good for
    /// this request.
    InvalidGrant,
    /// The app sent a code it had exchanged already, which ended the tokens
    /// it got for that sign-in by `user`; invalid_grant to the app.
    Replayed { user: String },
    /// This server failed to make a token; the request itself was good.
    Internal(String),
}

impl TokenError {
    /// The error code the token endpoint's response names.
    pub fn code(&self) -> &'static str {
        match self {
            TokenError::InvalidRequest => "invalid_request",
            TokenError::InvalidGrant | TokenError::Replayed { .. } => "invalid_grant",
            TokenError::Internal(_) => "server_error",
        }
    }
}

/// What a sign-in lets an app have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The client ID of the app.
    pub client: String,
    /// The VPN user who signed in.
    pub user: String,
    /// The SHA-256 of the portal session's token.
    pub session: [u8; 32],
    /// The scope values granted, in request order.
    pub scope: Vec<String>,
    /// When the user last proved who they are, in Unix seconds.
    pub auth_time: u64,
}

struct Code {
    grant: Grant,
    redirect_uri: String,
    nonce: Option<String>,
    challenge: Option<String>,
    expires: u64,
}

struct Access {
    grant: Grant,
    /// The number of the sign-in it came from.
    sign_in: u64,
    expires: u64,
}

struct Refresh {
    grant: Grant,
    /// The number of the sign-in it came from.
    sign_in: u64,
}

/// A code that was exchanged for tokens.
struct Spent {
    grant: Grant,
    /// The number of the sign-in it began.
    sign_in: u64,
}

/// The tokens one code or refresh token is exchanged for.
#[derive(Debug)]
pub struct Issued {
    pub access_token: String,
    /// Seconds until the access token ends.
    pub expires_in: u64,
    pub refresh_token: String,
    pub grant: Grant,
    /// The nonce in the authorization request, for the ID token.
    pub nonce: Option<String>,
}

/// The apps a portal session signed in to, and its user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedIn {
    pub user: String,
    pub clients: BTreeSet<String>,
}

/// Codes and tokens by the SHA-256 of their values, and the apps each
/// portal session signed in to.
#[derive(Default)]
pub struct Grants {
    codes: HashMap<[u8; 32], Code>,
    access: HashMap<[u8; 32], Access>,
    refresh: HashMap<[u8; 32], Refresh>,
    /// The codes exchanged already, kept while their portal session lasts to
    /// tell one sent again.
    spent: HashMap<[u8; 32], Spent>,
    signed_in: HashMap<[u8; 32], SignedIn>,
    /// The number of the newest sign-in that got tokens.
    newest: u64,
}

/// Whether `verifier` is a PKCE code verifier: 43 to 128 of RFC 3986's
/// unreserved characters.
fn is_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
}

/// The S256 code challenge of `verifier`.
pub fn s256(verifier: &str) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes()))
}

/// The session ID apps are told for the portal session whose token's
/// SHA-256 is `session`: one per session, and nothing of the token.
pub fn sid(session: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ocpanel portal session ");
    hasher.update(session);
    BASE64URL_NOPAD.encode(&hasher.finalize())
}

impl Grants {
    /// A new code for `grant`, good once for `CODE_LIFETIME` seconds at
    /// `redirect_uri`, with the request's nonce and S256 challenge.
    pub fn issue_code(
        &mut self,
        grant: Grant,
        redirect_uri: &str,
        nonce: Option<String>,
        challenge: Option<String>,
        now: u64,
    ) -> Result<String, String> {
        self.sweep(now);
        let code = secret::token()?;
        self.codes.insert(
            secret::digest(&code),
            Code {
                grant,
                redirect_uri: redirect_uri.to_owned(),
                nonce,
                challenge,
                expires: now + CODE_LIFETIME,
            },
        );
        Ok(code)
    }

    /// Exchanges `code` for tokens, once: for the client that requested it,
    /// at the same redirect URI, with the verifier of its challenge when it
    /// had one and with none when it had none, while its portal session
    /// lasts. `session_end` says when a live session ends, and nothing for
    /// one that has ended. A code its client sends again ends the tokens it
    /// was exchanged for and those they were renewed with, as RFC 6749
    /// section 4.1.2 requires.
    pub fn redeem_code(
        &mut self,
        code: &str,
        client: &str,
        redirect_uri: Option<&str>,
        verifier: Option<&str>,
        session_end: &dyn Fn(&[u8; 32]) -> Option<u64>,
        now: u64,
    ) -> Result<Issued, TokenError> {
        let digest = secret::digest(code);
        let Some(found) = self.codes.remove(&digest) else {
            return Err(self.replayed(&digest, client));
        };
        if now >= found.expires || found.grant.client != client {
            return Err(TokenError::InvalidGrant);
        }
        match redirect_uri {
            None => return Err(TokenError::InvalidRequest),
            Some(uri) if uri != found.redirect_uri => return Err(TokenError::InvalidGrant),
            Some(_) => {}
        }
        match (&found.challenge, verifier) {
            (None, None) => {}
            (Some(challenge), Some(verifier)) if is_verifier(verifier) => {
                if !secret::equal(s256(verifier).as_bytes(), challenge.as_bytes()) {
                    return Err(TokenError::InvalidGrant);
                }
            }
            (Some(_), _) | (None, Some(_)) => return Err(TokenError::InvalidGrant),
        }
        let Some(ends) = session_end(&found.grant.session) else {
            return Err(TokenError::InvalidGrant);
        };
        self.signed_in
            .entry(found.grant.session)
            .or_insert_with(|| SignedIn {
                user: found.grant.user.clone(),
                clients: BTreeSet::new(),
            })
            .clients
            .insert(found.grant.client.clone());
        self.newest += 1;
        let sign_in = self.newest;
        self.spent.insert(
            digest,
            Spent {
                grant: found.grant.clone(),
                sign_in,
            },
        );
        self.tokens(found.grant, sign_in, found.nonce, ends, now)
    }

    /// Exchanges `token` for new tokens while its portal session lasts; the
    /// refresh token is good once, and its successor replaces it. One sent
    /// again is refused and ends nothing: an app that renews from several
    /// requests at once sends the same one in each, and its secret keeps
    /// anyone else from using it.
    pub fn refresh(
        &mut self,
        token: &str,
        client: &str,
        session_end: &dyn Fn(&[u8; 32]) -> Option<u64>,
        now: u64,
    ) -> Result<Issued, TokenError> {
        let Some(found) = self.refresh.remove(&secret::digest(token)) else {
            return Err(TokenError::InvalidGrant);
        };
        if found.grant.client != client {
            return Err(TokenError::InvalidGrant);
        }
        let Some(ends) = session_end(&found.grant.session) else {
            return Err(TokenError::InvalidGrant);
        };
        self.tokens(found.grant, found.sign_in, None, ends, now)
    }

    /// Why the code with the SHA-256 `digest`, which is not waiting to be
    /// exchanged, is turned down. When `client` exchanged it before, every
    /// token of that sign-in ends.
    fn replayed(&mut self, digest: &[u8; 32], client: &str) -> TokenError {
        let Some(spent) = self.spent.get(digest) else {
            return TokenError::InvalidGrant;
        };
        if spent.grant.client != client {
            return TokenError::InvalidGrant;
        }
        let (sign_in, user) = (spent.sign_in, spent.grant.user.clone());
        self.access.retain(|_, access| access.sign_in != sign_in);
        self.refresh.retain(|_, refresh| refresh.sign_in != sign_in);
        TokenError::Replayed { user }
    }

    /// New tokens for `grant`, which the sign-in numbered `sign_in` gave.
    fn tokens(
        &mut self,
        grant: Grant,
        sign_in: u64,
        nonce: Option<String>,
        session_ends: u64,
        now: u64,
    ) -> Result<Issued, TokenError> {
        if session_ends <= now {
            return Err(TokenError::InvalidGrant);
        }
        let access_token = secret::token().map_err(TokenError::Internal)?;
        let refresh_token = secret::token().map_err(TokenError::Internal)?;
        let expires = (now + ACCESS_LIFETIME).min(session_ends);
        self.sweep(now);
        self.access.insert(
            secret::digest(&access_token),
            Access {
                grant: grant.clone(),
                sign_in,
                expires,
            },
        );
        self.refresh.insert(
            secret::digest(&refresh_token),
            Refresh {
                grant: grant.clone(),
                sign_in,
            },
        );
        Ok(Issued {
            access_token,
            expires_in: expires - now,
            refresh_token,
            grant,
            nonce,
        })
    }

    /// What the access token `token` grants, while it and its portal
    /// session last.
    pub fn access(
        &mut self,
        token: &str,
        session_end: &dyn Fn(&[u8; 32]) -> Option<u64>,
        now: u64,
    ) -> Option<Grant> {
        let digest = secret::digest(token);
        let found = self.access.get(&digest)?;
        if now >= found.expires || session_end(&found.grant.session).is_none() {
            self.access.remove(&digest);
            return None;
        }
        Some(found.grant.clone())
    }

    /// Ends every code and token of the portal session whose token's
    /// SHA-256 is `session`, and says which apps it had signed in to, when
    /// it had signed in to any.
    pub fn end_session(&mut self, session: &[u8; 32]) -> Option<SignedIn> {
        self.codes.retain(|_, code| code.grant.session != *session);
        self.access
            .retain(|_, access| access.grant.session != *session);
        self.refresh
            .retain(|_, refresh| refresh.grant.session != *session);
        self.spent
            .retain(|_, spent| spent.grant.session != *session);
        self.signed_in.remove(session)
    }

    /// Ends, as [`Grants::end_session`] does, every portal session that
    /// signed in to an app and that `session_end` says has ended, and gives
    /// each one's SHA-256 with the apps it had signed in to.
    pub fn end_ended(
        &mut self,
        session_end: &dyn Fn(&[u8; 32]) -> Option<u64>,
    ) -> Vec<([u8; 32], SignedIn)> {
        let ended: Vec<[u8; 32]> = self
            .signed_in
            .keys()
            .filter(|session| session_end(session).is_none())
            .copied()
            .collect();
        ended
            .into_iter()
            .filter_map(|session| {
                self.end_session(&session)
                    .map(|signed_in| (session, signed_in))
            })
            .collect()
    }

    /// Ends every code and token issued to the app `client`, as removing it
    /// or giving it a new secret does.
    pub fn forget_client(&mut self, client: &str) {
        self.codes.retain(|_, code| code.grant.client != client);
        self.access
            .retain(|_, access| access.grant.client != client);
        self.refresh
            .retain(|_, refresh| refresh.grant.client != client);
        self.spent.retain(|_, spent| spent.grant.client != client);
        for signed_in in self.signed_in.values_mut() {
            signed_in.clients.remove(client);
        }
        self.signed_in
            .retain(|_, signed_in| !signed_in.clients.is_empty());
    }

    fn sweep(&mut self, now: u64) {
        self.codes.retain(|_, code| now < code.expires);
        self.access.retain(|_, access| now < access.expires);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: [u8; 32] = [7; 32];
    const URI: &str = "https://grafana.example.com/login/generic_oauth";
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    fn grant() -> Grant {
        Grant {
            client: "grafana".to_owned(),
            user: "ida".to_owned(),
            session: SESSION,
            scope: vec!["openid".to_owned(), "email".to_owned()],
            auth_time: 900,
        }
    }

    fn live(_session: &[u8; 32]) -> Option<u64> {
        Some(10_000)
    }

    fn ended(_session: &[u8; 32]) -> Option<u64> {
        None
    }

    #[test]
    fn s256_is_rfc_7636s_worked_example() {
        assert_eq!(
            s256(VERIFIER),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_code_is_exchanged_once_for_tokens_bound_to_its_session() {
        let mut grants = Grants::default();
        let code = grants
            .issue_code(
                grant(),
                URI,
                Some("n-1".to_owned()),
                Some(s256(VERIFIER)),
                1_000,
            )
            .unwrap();
        let issued = grants
            .redeem_code(&code, "grafana", Some(URI), Some(VERIFIER), &live, 1_010)
            .unwrap();
        assert_eq!(issued.grant, grant());
        assert_eq!(issued.nonce.as_deref(), Some("n-1"));
        assert_eq!(issued.expires_in, ACCESS_LIFETIME);
        assert_eq!(
            grants.access(&issued.access_token, &live, 1_020),
            Some(grant())
        );
        assert_eq!(grants.access(&issued.access_token, &ended, 1_020), None);
        assert_eq!(grants.access(&issued.access_token, &live, 1_021), None);
    }

    /// Tokens for the app `client` from a new sign-in, and the code they
    /// were exchanged for.
    fn signed_in(grants: &mut Grants, client: &str) -> (String, Issued) {
        let mut granted = grant();
        granted.client = client.to_owned();
        let code = grants.issue_code(granted, URI, None, None, 1_000).unwrap();
        let issued = grants
            .redeem_code(&code, client, Some(URI), None, &live, 1_001)
            .unwrap();
        (code, issued)
    }

    #[test]
    fn a_code_sent_again_ends_the_tokens_of_its_sign_in_alone() {
        let replayed = TokenError::Replayed {
            user: "ida".to_owned(),
        };
        assert_eq!(replayed.code(), "invalid_grant");
        let mut grants = Grants::default();
        let (_, other_app) = signed_in(&mut grants, "immich");
        let (_, other_sign_in) = signed_in(&mut grants, "grafana");
        let (code, first) = signed_in(&mut grants, "grafana");
        let second = grants
            .refresh(&first.refresh_token, "grafana", &live, 1_100)
            .unwrap();
        assert_eq!(
            grants
                .redeem_code(&code, "immich", Some(URI), None, &live, 1_101)
                .unwrap_err(),
            TokenError::InvalidGrant,
            "another app's code ends nothing"
        );
        for kept in [&first, &second] {
            assert!(grants.access(&kept.access_token, &live, 1_102).is_some());
        }
        assert_eq!(
            grants
                .redeem_code(&code, "grafana", Some(URI), None, &live, 1_103)
                .unwrap_err(),
            replayed
        );
        for ended in [&first, &second] {
            assert_eq!(grants.access(&ended.access_token, &live, 1_104), None);
        }
        assert_eq!(
            grants
                .refresh(&second.refresh_token, "grafana", &live, 1_104)
                .unwrap_err(),
            TokenError::InvalidGrant
        );
        for kept in [&other_app, &other_sign_in] {
            assert!(grants.access(&kept.access_token, &live, 1_105).is_some());
        }
        grants.end_session(&SESSION);
        assert!(grants.spent.is_empty());
        assert_eq!(
            grants
                .redeem_code(&code, "grafana", Some(URI), None, &live, 1_106)
                .unwrap_err(),
            TokenError::InvalidGrant,
            "a code is remembered as long as its session"
        );
    }

    #[test]
    fn a_code_is_refused_late_to_another_app_at_another_uri_or_after_its_session() {
        type Case<'a> = (
            &'a str,
            Option<&'a str>,
            u64,
            &'a dyn Fn(&[u8; 32]) -> Option<u64>,
            TokenError,
        );
        let mut grants = Grants::default();
        let cases: [Case; 5] = [
            (
                "grafana",
                Some(URI),
                1_000 + CODE_LIFETIME,
                &live,
                TokenError::InvalidGrant,
            ),
            (
                "nextcloud",
                Some(URI),
                1_001,
                &live,
                TokenError::InvalidGrant,
            ),
            (
                "grafana",
                Some("https://grafana.example.com/other"),
                1_001,
                &live,
                TokenError::InvalidGrant,
            ),
            ("grafana", None, 1_001, &live, TokenError::InvalidRequest),
            (
                "grafana",
                Some(URI),
                1_001,
                &ended,
                TokenError::InvalidGrant,
            ),
        ];
        for (client, uri, at, session, error) in cases {
            let code = grants.issue_code(grant(), URI, None, None, 1_000).unwrap();
            assert_eq!(
                grants
                    .redeem_code(&code, client, uri, None, session, at)
                    .unwrap_err(),
                error,
                "{client} {uri:?} {at}"
            );
        }
    }

    #[test]
    fn pkce_is_enforced_when_asked_for_and_refused_when_not() {
        let mut grants = Grants::default();
        let pkce = |grants: &mut Grants, challenge: Option<String>, verifier: Option<&str>| {
            let code = grants
                .issue_code(grant(), URI, None, challenge, 1_000)
                .unwrap();
            grants.redeem_code(&code, "grafana", Some(URI), verifier, &live, 1_001)
        };
        assert!(pkce(&mut grants, Some(s256(VERIFIER)), Some(VERIFIER)).is_ok());
        assert!(pkce(&mut grants, None, None).is_ok());
        assert!(pkce(&mut grants, Some(s256(VERIFIER)), None).is_err());
        assert!(pkce(&mut grants, Some(s256(VERIFIER)), Some(&VERIFIER[1..])).is_err());
        assert!(pkce(&mut grants, Some(s256(VERIFIER)), Some("short")).is_err());
        assert!(pkce(&mut grants, None, Some(VERIFIER)).is_err());
    }

    #[test]
    fn a_refresh_token_works_once_and_never_past_its_session() {
        let mut grants = Grants::default();
        let code = grants.issue_code(grant(), URI, None, None, 1_000).unwrap();
        let first = grants
            .redeem_code(&code, "grafana", Some(URI), None, &live, 1_001)
            .unwrap();
        let second = grants
            .refresh(&first.refresh_token, "grafana", &live, 1_500)
            .unwrap();
        assert_eq!(second.grant.auth_time, 900);
        assert_eq!(
            grants
                .refresh(&first.refresh_token, "grafana", &live, 1_501)
                .unwrap_err(),
            TokenError::InvalidGrant
        );
        for kept in [&first, &second] {
            assert!(
                grants.access(&kept.access_token, &live, 1_502).is_some(),
                "a refresh token sent by two requests at once ends nothing"
            );
        }
        assert_eq!(grants.access.len(), 2);
        assert!(
            grants
                .refresh(&second.refresh_token, "nextcloud", &live, 1_502)
                .is_err()
        );
        let code = grants.issue_code(grant(), URI, None, None, 2_000).unwrap();
        let third = grants
            .redeem_code(&code, "grafana", Some(URI), None, &live, 2_001)
            .unwrap();
        assert!(
            grants
                .refresh(&third.refresh_token, "grafana", &ended, 2_002)
                .is_err()
        );
        let near = |_session: &[u8; 32]| Some(2_100);
        let code = grants.issue_code(grant(), URI, None, None, 2_000).unwrap();
        let short = grants
            .redeem_code(&code, "grafana", Some(URI), None, &near, 2_001)
            .unwrap();
        assert_eq!(short.expires_in, 99);
    }

    #[test]
    fn ending_a_session_ends_its_tokens_and_names_the_apps_it_signed_in_to() {
        let mut grants = Grants::default();
        let mut tokens = Vec::new();
        for client in ["grafana", "immich"] {
            let mut granted = grant();
            granted.client = client.to_owned();
            let code = grants.issue_code(granted, URI, None, None, 1_000).unwrap();
            tokens.push(
                grants
                    .redeem_code(&code, client, Some(URI), None, &live, 1_001)
                    .unwrap(),
            );
        }
        let mut other = grant();
        other.session = [8; 32];
        let code = grants.issue_code(other, URI, None, None, 1_000).unwrap();
        let kept = grants
            .redeem_code(&code, "grafana", Some(URI), None, &live, 1_001)
            .unwrap();
        let ended = grants.end_session(&SESSION).unwrap();
        assert_eq!(ended.user, "ida");
        assert_eq!(Vec::from_iter(ended.clients), ["grafana", "immich"]);
        assert_eq!(grants.end_session(&SESSION), None);
        for issued in &tokens {
            assert_eq!(grants.access(&issued.access_token, &live, 1_002), None);
            assert!(
                grants
                    .refresh(&issued.refresh_token, &issued.grant.client, &live, 1_002)
                    .is_err()
            );
        }
        assert!(grants.access(&kept.access_token, &live, 1_002).is_some());
        grants.forget_client("grafana");
        assert_eq!(grants.access(&kept.access_token, &live, 1_003), None);
        assert_eq!(grants.end_session(&[8; 32]), None);
    }

    #[test]
    fn only_sessions_that_ended_are_ended_and_named() {
        let mut grants = Grants::default();
        for session in [SESSION, [8; 32]] {
            let mut granted = grant();
            granted.session = session;
            let code = grants.issue_code(granted, URI, None, None, 1_000).unwrap();
            grants
                .redeem_code(&code, "grafana", Some(URI), None, &live, 1_001)
                .unwrap();
        }
        let gone = |session: &[u8; 32]| (*session != SESSION).then_some(5_000);
        let ended = grants.end_ended(&gone);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].0, SESSION);
        assert_eq!(ended[0].1.user, "ida");
        assert_eq!(Vec::from_iter(ended[0].1.clients.clone()), ["grafana"]);
        assert!(grants.end_ended(&gone).is_empty());
        assert!(grants.end_session(&[8; 32]).is_some());
    }

    #[test]
    fn a_session_id_is_stable_per_session_and_shows_nothing_of_it() {
        assert_eq!(sid(&SESSION), sid(&SESSION));
        assert_ne!(sid(&SESSION), sid(&[8; 32]));
        assert!(!sid(&SESSION).contains(&BASE64URL_NOPAD.encode(&SESSION)));
    }
}
