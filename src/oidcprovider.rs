//! The rules of the user portal's OpenID Connect provider that need no
//! state: reading an authorization request, determining what it gets, the
//! redirects that respond to it, the claims in tokens and UserInfo, and the
//! discovery document. The endpoints apply them to the portal session and
//! the registered clients.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::catalog::Entry as _;
use crate::oidcclients::OidcClient;

/// How long an ID token is good for, in seconds.
pub const ID_TOKEN_LIFETIME: u64 = 600;

/// How long a logout token is good for, in seconds, as Back-Channel Logout
/// 1.0 recommends at most.
pub const LOGOUT_TOKEN_LIFETIME: u64 = 120;

/// The longest state or nonce taken, in bytes.
pub const MAX_PARAMETER_LEN: usize = 2048;

/// The scope values that release claims, in the order discovery lists them.
pub const SCOPES: [&str; 5] = ["openid", "profile", "email", "groups", "offline_access"];

/// The event a logout token declares, as Back-Channel Logout 1.0 names it.
pub const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// Where each endpoint is, below the issuer.
pub const AUTHORIZE_PATH: &str = "/oidc/authorize";
pub const TOKEN_PATH: &str = "/oidc/token";
pub const USERINFO_PATH: &str = "/oidc/userinfo";
pub const JWKS_PATH: &str = "/oidc/jwks";
pub const LOGOUT_PATH: &str = "/oidc/logout";
pub const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

/// An authorization request the provider takes: its client, where to send the
/// response, and what it requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    pub client: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub scope: Vec<String>,
    /// The S256 challenge, when the client sent one.
    pub challenge: Option<String>,
    /// prompt=none: respond without showing the user anything.
    pub silent: bool,
    /// prompt=login: sign the user in again.
    pub login: bool,
    pub max_age: Option<u64>,
    pub id_token_hint: Option<String>,
}

/// Why an authorization request is turned down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Told to the user on the portal's own page: the client or redirect URI
    /// cannot be trusted with a response.
    Page(String),
    /// Sent to the app at its redirect URI with this error code and text.
    Redirect {
        redirect_uri: String,
        state: Option<String>,
        error: &'static str,
        description: String,
    },
}

/// Reads an authorization request's parameters for the clients there are.
pub fn authorization(
    parameters: &BTreeMap<String, String>,
    clients: &dyn Fn(&str) -> Option<OidcClient>,
) -> Result<Authorization, Refusal> {
    let given = |name: &str| {
        parameters
            .get(name)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    };
    let Some(client_id) = given("client_id") else {
        return Err(Refusal::Page(
            "The sign-in request names no app.".to_owned(),
        ));
    };
    let Some(client) = clients(client_id) else {
        return Err(Refusal::Page(format!(
            "The sign-in request names the app {client_id}, which this portal does not know."
        )));
    };
    let Some(redirect_uri) = given("redirect_uri") else {
        return Err(Refusal::Page(
            "The sign-in request names no address to return to.".to_owned(),
        ));
    };
    if !client.redirect_uris.iter().any(|uri| uri == redirect_uri) {
        return Err(Refusal::Page(format!(
            "The app {client_id} may not be sent to {redirect_uri}; an admin registers each \
             address it uses."
        )));
    }
    if let Some(mode) = given("response_mode")
        && mode != "query"
    {
        return Err(Refusal::Page(format!(
            "The sign-in request names the response mode {mode}, which this portal does not use."
        )));
    }
    let state = given("state").map(str::to_owned);
    let refuse = |error: &'static str, description: &str| Refusal::Redirect {
        redirect_uri: redirect_uri.to_owned(),
        state: state.clone(),
        error,
        description: description.to_owned(),
    };
    if state
        .as_ref()
        .is_some_and(|state| state.len() > MAX_PARAMETER_LEN)
    {
        return Err(refuse("invalid_request", "the state is too long"));
    }
    if given("request").is_some() {
        return Err(refuse(
            "request_not_supported",
            "request objects are not taken",
        ));
    }
    if given("request_uri").is_some() {
        return Err(refuse(
            "request_uri_not_supported",
            "request objects are not taken",
        ));
    }
    if given("registration").is_some() {
        return Err(refuse(
            "registration_not_supported",
            "registration is not taken",
        ));
    }
    if given("response_type") != Some("code") {
        return Err(refuse(
            "unsupported_response_type",
            "the response type is code",
        ));
    }
    let scope: Vec<String> = match given("scope") {
        Some(scope) => scope
            .split(' ')
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect(),
        None => Vec::new(),
    };
    if !scope.iter().any(|value| value == "openid") {
        return Err(refuse("invalid_scope", "the scope includes openid"));
    }
    let challenge = match (given("code_challenge"), given("code_challenge_method")) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err(refuse(
                "invalid_request",
                "a challenge method needs a challenge",
            ));
        }
        (Some(_), None) => {
            return Err(refuse(
                "invalid_request",
                "the code challenge method is S256",
            ));
        }
        (Some(_), Some(method)) if method != "S256" => {
            return Err(refuse(
                "invalid_request",
                "the code challenge method is S256",
            ));
        }
        (Some(challenge), Some(_)) => {
            let unreserved = challenge
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte));
            if !(43..=128).contains(&challenge.len()) || !unreserved {
                return Err(refuse(
                    "invalid_request",
                    "the code challenge is not S256's",
                ));
            }
            Some(challenge.to_owned())
        }
    };
    let nonce = given("nonce").map(str::to_owned);
    if nonce
        .as_ref()
        .is_some_and(|nonce| nonce.len() > MAX_PARAMETER_LEN)
    {
        return Err(refuse("invalid_request", "the nonce is too long"));
    }
    let prompts: Vec<&str> = match given("prompt") {
        Some(prompt) => prompt
            .split(' ')
            .filter(|value| !value.is_empty())
            .collect(),
        None => Vec::new(),
    };
    let silent = prompts.contains(&"none");
    if silent && prompts.len() > 1 {
        return Err(refuse("invalid_request", "prompt none stands alone"));
    }
    let max_age = match given("max_age") {
        None => None,
        Some(text) => match text.parse::<u64>() {
            Ok(seconds) => Some(seconds),
            Err(error) => {
                return Err(refuse(
                    "invalid_request",
                    &format!("max_age is a number of seconds: {error}"),
                ));
            }
        },
    };
    Ok(Authorization {
        client: client_id.to_owned(),
        redirect_uri: redirect_uri.to_owned(),
        state,
        nonce,
        scope,
        challenge,
        silent,
        login: prompts.contains(&"login") || max_age == Some(0),
        max_age,
        id_token_hint: given("id_token_hint").map(str::to_owned),
    })
}

/// The portal session an authorization request arrives with, as the
/// provider weighs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub user: String,
    pub groups: Vec<String>,
    /// When the user last proved who they are.
    pub authenticated: u64,
}

/// What an authorization request gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// A code for the signed-in user.
    Code,
    /// The portal's sign-in first, then this request again.
    SignIn,
    /// An error at the app's redirect URI.
    Refused {
        error: &'static str,
        description: String,
    },
}

/// What `request` gets with `session`, for `client`, at `now`, on the date
/// `today` in the server's time zone. `since` is when the request first came
/// to the portal: a sign-in after it satisfies prompt=login and max_age.
/// `hinted` is whether an id_token_hint names the session's user, when one
/// was sent.
pub fn determine(
    request: &Authorization,
    client: &OidcClient,
    session: Option<&Signed>,
    hinted: Option<bool>,
    since: u64,
    now: u64,
    today: &str,
) -> Decision {
    let refused = |error: &'static str, description: &str| Decision::Refused {
        error,
        description: description.to_owned(),
    };
    let Some(signed) = session else {
        return match request.silent {
            true => refused("login_required", "the user is not signed in to the portal"),
            false => Decision::SignIn,
        };
    };
    let fresh = signed.authenticated >= since;
    let too_old = request
        .max_age
        .is_some_and(|age| now.saturating_sub(signed.authenticated) > age);
    if (request.login || too_old) && !fresh {
        return match request.silent {
            true => refused("login_required", "the user's sign-in is older than allowed"),
            false => Decision::SignIn,
        };
    }
    if hinted == Some(false) {
        return refused("login_required", "the hint names another user");
    }
    if !client.opens_for(&signed.user, &signed.groups, today) {
        return refused("access_denied", "this user may not sign in to the app");
    }
    Decision::Code
}

/// Percent-encodes `text` for a query string, leaving only RFC 3986's
/// unreserved characters as they are.
pub fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `redirect_uri` with `parameters` added to its query string.
pub fn with_query(redirect_uri: &str, parameters: &[(&str, &str)]) -> String {
    let mut out = redirect_uri.to_owned();
    let mut separator = if redirect_uri.contains('?') { '&' } else { '?' };
    for (name, value) in parameters {
        out.push(separator);
        out.push_str(name);
        out.push('=');
        out.push_str(&encode(value));
        separator = '&';
    }
    out
}

/// Where a refused request sends the user: the redirect URI with the error,
/// its text, the request's state and the issuer, as RFC 9207 adds it.
pub fn error_redirect(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
    issuer: &str,
) -> String {
    let mut parameters = vec![("error", error), ("error_description", description)];
    if let Some(state) = state {
        parameters.push(("state", state));
    }
    parameters.push(("iss", issuer));
    with_query(redirect_uri, &parameters)
}

/// Where a granted request sends the user: the redirect URI with the code,
/// the request's state and the issuer.
pub fn code_redirect(redirect_uri: &str, code: &str, state: Option<&str>, issuer: &str) -> String {
    let mut parameters = vec![("code", code)];
    if let Some(state) = state {
        parameters.push(("state", state));
    }
    parameters.push(("iss", issuer));
    with_query(redirect_uri, &parameters)
}

/// What the portal tells apps about a VPN user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The user's subject identifier, which never names anyone else.
    pub sub: String,
    /// The VPN user name.
    pub name: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
}

/// The claims `scope` releases about `person`, with `sub` always.
pub fn person_claims(person: &Person, scope: &[String]) -> Map<String, Value> {
    let asked = |value: &str| scope.iter().any(|given| given == value);
    let mut claims = Map::new();
    claims.insert("sub".to_owned(), Value::from(person.sub.as_str()));
    if asked("profile") {
        claims.insert("name".to_owned(), Value::from(person.name.as_str()));
        claims.insert(
            "preferred_username".to_owned(),
            Value::from(person.name.as_str()),
        );
    }
    if asked("email")
        && let Some(email) = &person.email
    {
        claims.insert("email".to_owned(), Value::from(email.as_str()));
        claims.insert("email_verified".to_owned(), Value::from(false));
    }
    if asked("groups") {
        claims.insert("groups".to_owned(), json!(person.groups));
    }
    claims
}

/// The claims of an ID token for `client` about `person`.
pub struct IdToken<'a> {
    pub issuer: &'a str,
    pub client: &'a str,
    pub person: &'a Person,
    pub scope: &'a [String],
    pub auth_time: u64,
    pub nonce: Option<&'a str>,
    pub sid: &'a str,
}

impl IdToken<'_> {
    /// The claims, issued at `now`.
    pub fn claims(&self, now: u64) -> Value {
        let mut claims = person_claims(self.person, self.scope);
        claims.insert("iss".to_owned(), Value::from(self.issuer));
        claims.insert("aud".to_owned(), Value::from(self.client));
        claims.insert("iat".to_owned(), Value::from(now));
        claims.insert("exp".to_owned(), Value::from(now + ID_TOKEN_LIFETIME));
        claims.insert("auth_time".to_owned(), Value::from(self.auth_time));
        claims.insert("sid".to_owned(), Value::from(self.sid));
        if let Some(nonce) = self.nonce {
            claims.insert("nonce".to_owned(), Value::from(nonce));
        }
        Value::Object(claims)
    }
}

/// The claims of a logout token telling `client` that the portal session
/// `sid` ended, of the user whose subject is `sub` when it is known, with
/// `jti` its own ID.
pub fn logout_claims(
    issuer: &str,
    client: &str,
    sub: Option<&str>,
    sid: &str,
    jti: &str,
    now: u64,
) -> Value {
    let mut claims = json!({
        "iss": issuer,
        "aud": client,
        "sid": sid,
        "iat": now,
        "exp": now + LOGOUT_TOKEN_LIFETIME,
        "jti": jti,
        "events": { LOGOUT_EVENT: {} },
    });
    if let (Some(sub), Some(object)) = (sub, claims.as_object_mut()) {
        object.insert("sub".to_owned(), Value::from(sub));
    }
    claims
}

/// The discovery document of the provider at `issuer`.
pub fn discovery(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}{AUTHORIZE_PATH}"),
        "token_endpoint": format!("{issuer}{TOKEN_PATH}"),
        "userinfo_endpoint": format!("{issuer}{USERINFO_PATH}"),
        "jwks_uri": format!("{issuer}{JWKS_PATH}"),
        "end_session_endpoint": format!("{issuer}{LOGOUT_PATH}"),
        "scopes_supported": SCOPES,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": [
            "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid",
            "name", "preferred_username", "email", "email_verified", "groups"
        ],
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appchecks::Checks;

    const ISSUER: &str = "https://vpn.example.com:8444";
    const URI: &str = "https://grafana.example.com/login/generic_oauth";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const TODAY: &str = "2027-01-15";

    fn grafana() -> OidcClient {
        OidcClient {
            title: "Grafana".to_owned(),
            redirect_uris: vec![URI.to_owned()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            secret_sha256: "x".repeat(43),
            users: vec!["ida".to_owned()],
            groups: vec!["staff".to_owned()],
            checks: Checks::default(),
        }
    }

    fn known(id: &str) -> Option<OidcClient> {
        (id == "grafana").then(grafana)
    }

    fn request(extra: &[(&str, &str)]) -> BTreeMap<String, String> {
        let mut parameters: BTreeMap<String, String> = [
            ("response_type", "code"),
            ("client_id", "grafana"),
            ("redirect_uri", URI),
            ("scope", "openid profile email groups"),
            ("state", "af0ifjsldkj"),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
        for (name, value) in extra {
            parameters.insert((*name).to_owned(), (*value).to_owned());
        }
        parameters
    }

    fn error_of(result: Result<Authorization, Refusal>) -> &'static str {
        match result {
            Err(Refusal::Redirect { error, .. }) => error,
            other => panic!("not a redirected refusal: {other:?}"),
        }
    }

    #[test]
    fn a_code_request_is_read_with_its_pkce_and_prompts() {
        let read = authorization(
            &request(&[
                ("code_challenge", CHALLENGE),
                ("code_challenge_method", "S256"),
                ("nonce", "n-0S6_WzA2Mj"),
                ("prompt", "login consent"),
                ("max_age", "3600"),
                ("display", "touch"),
                ("ui_locales", "fr-CA"),
                ("acr_values", "urn:x"),
                ("claims", r#"{"userinfo":{"email":null}}"#),
            ]),
            &known,
        )
        .unwrap();
        assert_eq!(read.client, "grafana");
        assert_eq!(read.state.as_deref(), Some("af0ifjsldkj"));
        assert_eq!(read.nonce.as_deref(), Some("n-0S6_WzA2Mj"));
        assert_eq!(read.scope, ["openid", "profile", "email", "groups"]);
        assert_eq!(read.challenge.as_deref(), Some(CHALLENGE));
        assert!(read.login && !read.silent);
        assert_eq!(read.max_age, Some(3600));
    }

    #[test]
    fn an_unknown_app_or_address_is_told_on_the_page_never_redirected() {
        for (name, value) in [
            ("client_id", "nobody"),
            ("client_id", ""),
            ("redirect_uri", "https://evil.example.com/cb"),
            (
                "redirect_uri",
                "https://grafana.example.com/login/generic_oauth/",
            ),
            ("response_mode", "fragment"),
        ] {
            assert!(
                matches!(
                    authorization(&request(&[(name, value)]), &known),
                    Err(Refusal::Page(_))
                ),
                "{name}={value}"
            );
        }
    }

    #[test]
    fn other_faults_go_back_to_the_app_with_its_state() {
        let cases: [(&[(&str, &str)], &str); 9] = [
            (&[("response_type", "token")], "unsupported_response_type"),
            (&[("scope", "profile email")], "invalid_scope"),
            (&[("code_challenge", CHALLENGE)], "invalid_request"),
            (
                &[
                    ("code_challenge", CHALLENGE),
                    ("code_challenge_method", "plain"),
                ],
                "invalid_request",
            ),
            (&[("code_challenge_method", "S256")], "invalid_request"),
            (&[("prompt", "none login")], "invalid_request"),
            (&[("max_age", "soon")], "invalid_request"),
            (&[("request", "eyJ")], "request_not_supported"),
            (
                &[("request_uri", "https://grafana.example.com/r")],
                "request_uri_not_supported",
            ),
        ];
        for (extra, expected) in cases {
            assert_eq!(
                error_of(authorization(&request(extra), &known)),
                expected,
                "{extra:?}"
            );
        }
        match authorization(&request(&[("response_type", "id_token")]), &known) {
            Err(Refusal::Redirect {
                redirect_uri,
                state,
                ..
            }) => {
                assert_eq!(redirect_uri, URI);
                assert_eq!(state.as_deref(), Some("af0ifjsldkj"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_decision_weighs_the_session_its_age_the_hint_and_the_app_s_users() {
        let client = grafana();
        let plain = authorization(&request(&[]), &known).unwrap();
        let silent = authorization(&request(&[("prompt", "none")]), &known).unwrap();
        let again = authorization(&request(&[("prompt", "login")]), &known).unwrap();
        let aged = authorization(&request(&[("max_age", "60")]), &known).unwrap();
        let ida = Signed {
            user: "ida".to_owned(),
            groups: Vec::new(),
            authenticated: 1_000,
        };
        let sam = Signed {
            user: "sam".to_owned(),
            groups: vec!["staff".to_owned()],
            authenticated: 1_000,
        };
        let lee = Signed {
            user: "lee".to_owned(),
            groups: vec!["guests".to_owned()],
            authenticated: 1_000,
        };
        let on = |request, session, hinted, since, now| {
            determine(request, &client, session, hinted, since, now, TODAY)
        };
        assert_eq!(on(&plain, None, None, 1_100, 1_100), Decision::SignIn);
        assert!(matches!(
            on(&silent, None, None, 1_100, 1_100),
            Decision::Refused {
                error: "login_required",
                ..
            }
        ));
        assert_eq!(on(&plain, Some(&ida), None, 1_100, 1_100), Decision::Code);
        assert_eq!(on(&plain, Some(&sam), None, 1_100, 1_100), Decision::Code);
        assert!(matches!(
            on(&plain, Some(&lee), None, 1_100, 1_100),
            Decision::Refused {
                error: "access_denied",
                ..
            }
        ));
        assert_eq!(on(&again, Some(&ida), None, 1_100, 1_100), Decision::SignIn);
        assert_eq!(on(&again, Some(&ida), None, 900, 1_100), Decision::Code);
        assert_eq!(on(&aged, Some(&ida), None, 1_100, 1_100), Decision::SignIn);
        assert_eq!(on(&aged, Some(&ida), None, 1_100, 1_050), Decision::Code);
        assert!(matches!(
            on(&plain, Some(&ida), Some(false), 1_100, 1_100),
            Decision::Refused {
                error: "login_required",
                ..
            }
        ));
    }

    #[test]
    fn a_user_or_group_signs_in_to_an_app_through_its_last_day() {
        let mut client = grafana();
        let last_day = |name: &str| [(name.to_owned(), TODAY.to_owned())].into();
        client.checks.user_last_days = last_day("ida");
        client.checks.group_last_days = last_day("staff");
        let request = authorization(&request(&[]), &known).unwrap();
        for (user, groups) in [("ida", Vec::new()), ("sam", vec!["staff".to_owned()])] {
            let signed = Signed {
                user: user.to_owned(),
                groups,
                authenticated: 1_000,
            };
            let on = |today| determine(&request, &client, Some(&signed), None, 900, 1_100, today);
            assert_eq!(on(TODAY), Decision::Code, "{user}");
            assert!(
                matches!(
                    on("2027-01-16"),
                    Decision::Refused {
                        error: "access_denied",
                        ..
                    }
                ),
                "{user}"
            );
        }
    }

    #[test]
    fn responses_include_the_state_and_the_issuer_percent_encoded() {
        assert_eq!(
            code_redirect(URI, "Splx", Some("a b&c"), ISSUER),
            format!("{URI}?code=Splx&state=a%20b%26c&iss=https%3A%2F%2Fvpn.example.com%3A8444")
        );
        assert_eq!(
            error_redirect(
                "https://app.example.com/cb?x=1",
                "access_denied",
                "no",
                None,
                ISSUER
            ),
            "https://app.example.com/cb?x=1&error=access_denied&error_description=no\
             &iss=https%3A%2F%2Fvpn.example.com%3A8444"
        );
        assert_eq!(encode("é~"), "%C3%A9~");
    }

    #[test]
    fn claims_follow_the_scopes_asked_for() {
        let person = Person {
            sub: "s-1".to_owned(),
            name: "ida".to_owned(),
            email: Some("ida@example.com".to_owned()),
            groups: vec!["staff".to_owned()],
        };
        let openid = ["openid".to_owned()];
        assert_eq!(
            Value::Object(person_claims(&person, &openid)),
            json!({ "sub": "s-1" })
        );
        let all: Vec<String> = SCOPES.iter().map(|scope| (*scope).to_owned()).collect();
        assert_eq!(
            Value::Object(person_claims(&person, &all)),
            json!({
                "sub": "s-1", "name": "ida", "preferred_username": "ida",
                "email": "ida@example.com", "email_verified": false, "groups": ["staff"]
            })
        );
        let token = IdToken {
            issuer: ISSUER,
            client: "grafana",
            person: &person,
            scope: &openid,
            auth_time: 900,
            nonce: Some("n-1"),
            sid: "sid-1",
        }
        .claims(1_000);
        assert_eq!(
            token,
            json!({
                "sub": "s-1", "iss": ISSUER, "aud": "grafana", "iat": 1_000,
                "exp": 1_000 + ID_TOKEN_LIFETIME, "auth_time": 900, "sid": "sid-1", "nonce": "n-1"
            })
        );
    }

    #[test]
    fn a_logout_token_declares_its_event_and_has_no_nonce() {
        let claims = logout_claims(ISSUER, "grafana", Some("s-1"), "sid-1", "j-1", 1_000);
        assert_eq!(claims["events"][LOGOUT_EVENT], json!({}));
        assert_eq!(claims["exp"], 1_000 + LOGOUT_TOKEN_LIFETIME);
        assert_eq!(claims["sub"], "s-1");
        assert_eq!(claims["sid"], "sid-1");
        assert!(claims.get("nonce").is_none());
        let unknown = logout_claims(ISSUER, "grafana", None, "sid-1", "j-1", 1_000);
        assert!(unknown.get("sub").is_none());
        assert_eq!(unknown["sid"], "sid-1");
    }

    #[test]
    fn discovery_names_every_endpoint_under_the_issuer() {
        let document = discovery(ISSUER);
        assert_eq!(document["issuer"], ISSUER);
        assert_eq!(document["token_endpoint"], format!("{ISSUER}/oidc/token"));
        assert_eq!(document["jwks_uri"], format!("{ISSUER}/oidc/jwks"));
        assert_eq!(
            document["code_challenge_methods_supported"],
            json!(["S256"])
        );
        assert_eq!(
            document["id_token_signing_alg_values_supported"],
            json!(["RS256"])
        );
        assert_eq!(
            document["authorization_response_iss_parameter_supported"],
            true
        );
    }
}
