//! The user portal's OpenID Connect endpoints. The helper determines every
//! response; this passes each request on, keeps an authorization request
//! across the portal's sign-in, and writes the responses with the headers the
//! specifications require.
//!
//! An app sends the browser to the authorization endpoint from another
//! site, and the portal's cookies are SameSite=Strict, so that first request
//! has no portal session. Its parameters go into a cookie signed with a
//! key this process makes, with when the request arrived, and a page of the
//! portal's own sends the browser on to /oidc/resume, which then has the
//! session; after a sign-in the portal returns there too. An app's
//! end-session request travels the same way, to /oidc/logout/continue.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use askama::Template;
use aws_lc_rs::hmac;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use serde::{Deserialize, Serialize};

use super::*;

/// The cookie that keeps an authorization request across the portal's
/// sign-in.
pub(super) const SSO_COOKIE: &str = "__Host-ocportal-sso";

/// How long a pending authorization request stays good, in seconds.
const PENDING_LIFETIME: u64 = 600;

/// Where the browser goes on once the request is in its cookie.
pub(super) const RESUME_PATH: &str = "/oidc/resume";

/// The cookie that keeps an app's end-session request for the portal's
/// own page.
const LOGOUT_COOKIE: &str = "__Host-ocportal-sso-out";

/// Where the browser goes on once the end-session request is in its cookie.
pub(super) const LOGOUT_CONTINUE_PATH: &str = "/oidc/logout/continue";

/// An app's request as its cookie keeps it.
#[derive(Serialize, Deserialize)]
struct Pending {
    parameters: BTreeMap<String, String>,
    /// When the request first came to the portal.
    since: u64,
}

/// Why a pending request cannot be used.
#[derive(Debug, PartialEq, Eq)]
enum Unopened {
    /// The cookie is not in the form this writes.
    Malformed(String),
    /// Its signature is not this process's.
    Forged,
    /// Its time ran out.
    Expired,
}

fn now_seconds() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|error| format!("the clock is before 1970: {error}"))
}

/// The key pending requests are signed with, made once per process.
fn pending_key() -> Result<&'static hmac::Key, String> {
    static KEY: OnceLock<hmac::Key> = OnceLock::new();
    if let Some(key) = KEY.get() {
        return Ok(key);
    }
    let bytes = crate::secret::random_bytes::<32>()?;
    Ok(KEY.get_or_init(|| hmac::Key::new(hmac::HMAC_SHA256, &bytes)))
}

/// The cookie value for `pending`, good until `expires`: their JSON in
/// base64url, then a dot and its HMAC.
fn seal(pending: &Pending, expires: u64) -> Result<String, String> {
    let text = serde_json::to_vec(&(pending, expires))
        .map_err(|error| format!("an app's request could not be written: {error}"))?;
    let data = BASE64URL_NOPAD.encode(&text);
    let tag = hmac::sign(pending_key()?, data.as_bytes());
    Ok(format!("{data}.{}", BASE64URL_NOPAD.encode(tag.as_ref())))
}

/// The request in a cookie value, when this process signed it and it
/// is still good at `now`.
fn open(value: &str, now: u64) -> Result<Result<Pending, Unopened>, String> {
    let Some((data, tag)) = value.split_once('.') else {
        return Ok(Err(Unopened::Malformed(
            "the app's request in its cookie has no signature".to_owned(),
        )));
    };
    let tag = match BASE64URL_NOPAD.decode(tag.as_bytes()) {
        Ok(tag) => tag,
        Err(error) => {
            return Ok(Err(Unopened::Malformed(format!(
                "the signature of the app's request is not base64url: {error}"
            ))));
        }
    };
    if hmac::verify(pending_key()?, data.as_bytes(), &tag).is_err() {
        return Ok(Err(Unopened::Forged));
    }
    let text = BASE64URL_NOPAD
        .decode(data.as_bytes())
        .map_err(|error| format!("a signed request of an app's is not base64url: {error}"))?;
    let (pending, expires): (Pending, u64) = serde_json::from_slice(&text)
        .map_err(|error| format!("a signed request of an app's is not one this writes: {error}"))?;
    Ok(match now < expires {
        true => Ok(pending),
        false => Err(Unopened::Expired),
    })
}

/// The cookie `name` with `value`, for a way the browser goes on after the
/// portal's sign-in.
pub(super) fn pending_cookie(name: &str, value: &str) -> Result<HeaderValue, String> {
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={PENDING_LIFETIME}"
    ))
    .map_err(|error| format!("the {name} cookie could not be set: {error}"))
}

pub(super) fn sso_cleared() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-ocportal-sso=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

/// Where a sign-in at the portal leads: back to the app's sign-in while the
/// browser is in the middle of one, on to the web app it signs in for, else
/// home.
pub(super) fn landing(headers: &HeaderMap) -> Result<&'static str, String> {
    if cookie(headers, SSO_COOKIE)?.is_some() {
        return Ok(RESUME_PATH);
    }
    Ok(match app_open::is_waiting(headers)? {
        true => app_open::RESUME_PATH,
        false => "/",
    })
}

/// The client ID of the app whose sign-in the browser is in the middle of;
/// none without one, or when its request expired or was not made here.
pub(super) fn pending_client(headers: &HeaderMap) -> Result<Option<String>, String> {
    let Some(value) = cookie(headers, SSO_COOKIE)? else {
        return Ok(None);
    };
    Ok(match open(&value, now_seconds()?)? {
        Ok(pending) => pending.parameters.get("client_id").cloned(),
        Err(Unopened::Expired | Unopened::Forged | Unopened::Malformed(_)) => None,
    })
}

/// A JSON response: the endpoints' tokens never cached, and the public
/// documents readable from any origin.
fn json(status: u16, body: String, challenge: Option<String>, public: bool) -> Response {
    let code = match StatusCode::from_u16(status) {
        Ok(code) => code,
        Err(error) => return failure(&format!("the helper replied with status {status}: {error}")),
    };
    let mut response = (code, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if public {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
    } else {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
    if let Some(challenge) = challenge {
        match HeaderValue::from_str(&challenge) {
            Ok(value) => {
                headers.insert(header::WWW_AUTHENTICATE, value);
            }
            Err(error) => return failure(&format!("a challenge is no header: {error}")),
        }
    }
    response
}

/// An RFC 6749 error response for a request this process could not read.
fn unreadable(why: &str, challenge: Option<&str>) -> Response {
    let body = serde_json::json!({ "error": "invalid_request", "error_description": why });
    json(400, body.to_string(), challenge.map(str::to_owned), false)
}

/// The discovery document.
pub(super) async fn discovery(State(app): State<App>) -> Response {
    match portal_call(&app, PortalRequest::OidcPublic).await {
        Ok(PortalResponse::OidcPublic { discovery, .. }) => json(200, discovery, None, true),
        Ok(PortalResponse::OidcProblem { message }) => plain(StatusCode::NOT_FOUND, &message),
        Ok(other) => failure(&format!("the helper replied to discovery with {other:?}")),
        Err(error) => failure(&error),
    }
}

/// The JWK Set.
pub(super) async fn jwks(State(app): State<App>) -> Response {
    match portal_call(&app, PortalRequest::OidcPublic).await {
        Ok(PortalResponse::OidcPublic { jwks, .. }) => json(200, jwks, None, true),
        Ok(PortalResponse::OidcProblem { message }) => plain(StatusCode::NOT_FOUND, &message),
        Ok(other) => failure(&format!("the helper replied to the key set with {other:?}")),
        Err(error) => failure(&error),
    }
}

/// The page that sends the browser on to /oidc/resume from the portal's own
/// origin, so that its SameSite=Strict session cookie goes along.
const CONTINUE_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta http-equiv=\"refresh\" content=\"0;url=/oidc/resume\"><title>Signing in</title></head>\
<body><p><a href=\"/oidc/resume\">Continue</a></p></body></html>";

/// Keeps an app's request in the cookie `name` and sends the browser on
/// from the portal's own page, `page`. A sign-in leads to one place, so an
/// app's sign-in ends the way to a web app that waits for one.
fn set_pending(parameters: BTreeMap<String, String>, name: &str, page: &'static str) -> Response {
    let now = match now_seconds() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let sealed = match seal(
        &Pending {
            parameters,
            since: now,
        },
        now + PENDING_LIFETIME,
    ) {
        Ok(sealed) => sealed,
        Err(error) => return failure(&error),
    };
    let cookie = match pending_cookie(name, &sealed) {
        Ok(cookie) => cookie,
        Err(error) => return failure(&error),
    };
    let mut response = (StatusCode::OK, page).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.append(header::SET_COOKIE, cookie);
    if name == SSO_COOKIE {
        headers.append(header::SET_COOKIE, app_open::waiting_cleared());
    }
    response
}

/// The authorization endpoint by GET.
pub(super) async fn authorize_get(Query(parameters): Query<BTreeMap<String, String>>) -> Response {
    set_pending(parameters, SSO_COOKIE, CONTINUE_PAGE)
}

/// The authorization endpoint by POST.
pub(super) async fn authorize_post(Form(parameters): Form<BTreeMap<String, String>>) -> Response {
    set_pending(parameters, SSO_COOKIE, CONTINUE_PAGE)
}

/// The page that sends the browser on to `location`, an app's address with
/// the portal's response added, setting `cookies`. The portal's sign-in and
/// sign-out pages are forms, and under the portal's form-action policy a
/// form's response may not redirect to another site. Never cached, since the
/// address can contain an authorization code.
fn back_to_app(
    app: &App,
    title: &'static str,
    location: &str,
    cookies: &[HeaderValue],
) -> Response {
    let mut response = identity_pages::continue_page_titled(
        app,
        title,
        "Going back to the app",
        location,
        "Continue to the app",
        cookies,
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// A sign-in problem on the portal's page, with the pending request dropped.
fn problem(message: &str) -> Response {
    let mut response = plain(StatusCode::BAD_REQUEST, message);
    response
        .headers_mut()
        .append(header::SET_COOKIE, sso_cleared());
    response
}

/// Replies to the pending authorization request with the browser's portal
/// session: a redirect to the app, the portal's sign-in or its page for a
/// passkey, a one-time code or a compliant device first, or the problem on the
/// portal's page.
pub(super) async fn resume(State(app): State<App>, headers: HeaderMap) -> Response {
    let now = match now_seconds() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let value = match cookie(&headers, SSO_COOKIE) {
        Ok(Some(value)) => value,
        Ok(None) => return see_other("/", &[]),
        Err(error) => return bad_request(&error),
    };
    let pending = match open(&value, now) {
        Ok(Ok(pending)) => pending,
        Ok(Err(Unopened::Expired)) => {
            return problem("The sign-in request expired. Start the sign-in at the app again.");
        }
        Ok(Err(Unopened::Forged)) => {
            return problem(
                "The sign-in request was not one this portal made. Start the sign-in at the app \
                 again.",
            );
        }
        Ok(Err(Unopened::Malformed(why))) => return problem(&sentence(&why)),
        Err(error) => return failure(&error),
    };
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(session) => session,
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::OidcAuthorize {
            session,
            parameters: pending.parameters,
            since: pending.since,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::OidcRedirect { location }) => back_to_app(
            &app,
            "Signing in - OpenConnect VPN",
            &location,
            &[sso_cleared()],
        ),
        Ok(PortalResponse::OidcSignIn) => see_other("/login", &[]),
        Ok(PortalResponse::Confirm) => see_other_to(&confirm_page::address(RESUME_PATH)),
        Ok(PortalResponse::OidcProblem { message }) => problem(&message),
        Ok(other) => failure(&format!(
            "the helper replied to an app's sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The page that sends the browser on to /oidc/logout/continue from the
/// portal's own origin.
const LOGOUT_CONTINUE_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta http-equiv=\"refresh\" content=\"0;url=/oidc/logout/continue\"><title>Signing out</title></head>\
<body><p><a href=\"/oidc/logout/continue\">Continue</a></p></body></html>";

/// The end-session endpoint by GET.
pub(super) async fn logout_get(Query(parameters): Query<BTreeMap<String, String>>) -> Response {
    set_pending(parameters, LOGOUT_COOKIE, LOGOUT_CONTINUE_PAGE)
}

/// The end-session endpoint by POST.
pub(super) async fn logout_post(Form(parameters): Form<BTreeMap<String, String>>) -> Response {
    set_pending(parameters, LOGOUT_COOKIE, LOGOUT_CONTINUE_PAGE)
}

/// The user's yes to an app's sign-out request.
#[derive(Deserialize)]
pub(super) struct LogoutConfirm {
    csrf: String,
}

/// The pending end-session request, handled with the browser's session.
pub(super) async fn logout_continue_get(State(app): State<App>, headers: HeaderMap) -> Response {
    logout_continue(app, headers, None).await
}

/// The pending end-session request, with the user's yes.
pub(super) async fn logout_continue_post(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<LogoutConfirm>,
) -> Response {
    logout_continue(app, headers, Some(form.csrf)).await
}

#[derive(Template)]
#[template(path = "portal_signout.html")]
struct PortalSignOutPage {
    title: &'static str,
    page: PageLinks,
    host: String,
    /// The question for the user, when the portal shows one before signing them
    /// out.
    ask: Option<String>,
    /// The session's CSRF token, sent with the user's yes.
    csrf: String,
    /// Why the request was refused.
    error: Option<String>,
}

/// The portal's sign-out page: the question `ask` with its CSRF token, the
/// refusal `error`, or else word that the user is signed out. Never cached.
fn sign_out_page(
    app: &App,
    status: StatusCode,
    ask: Option<(String, String)>,
    error: Option<String>,
    cookies: &[HeaderValue],
) -> Response {
    let (ask, csrf) = match ask {
        Some((question, csrf)) => (Some(question), csrf),
        None => (None, String::new()),
    };
    let page = PortalSignOutPage {
        title: "Sign out - OpenConnect VPN",
        page: app.links(),
        host: app.host.clone(),
        ask,
        csrf,
        error,
    };
    let body = match page.render() {
        Ok(body) => body,
        Err(error) => return failure(&format!("a page could not be built: {error}")),
    };
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie.clone());
    }
    response
}

fn logout_cleared() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-ocportal-sso-out=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

async fn logout_continue(app: App, headers: HeaderMap, confirmed: Option<String>) -> Response {
    let now = match now_seconds() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let refused = |message: String| {
        sign_out_page(
            &app,
            StatusCode::BAD_REQUEST,
            None,
            Some(message),
            &[logout_cleared()],
        )
    };
    let parameters = match cookie(&headers, LOGOUT_COOKIE) {
        Ok(Some(value)) => match open(&value, now) {
            Ok(Ok(pending)) => pending.parameters,
            Ok(Err(Unopened::Expired)) if confirmed.is_some() => BTreeMap::new(),
            Ok(Err(Unopened::Expired)) => {
                return refused(
                    "The sign-out request expired. Sign out at the app again.".to_owned(),
                );
            }
            Ok(Err(Unopened::Forged)) => {
                return refused("The sign-out request was not one this portal made.".to_owned());
            }
            Ok(Err(Unopened::Malformed(why))) => return refused(sentence(&why)),
            Err(error) => return failure(&error),
        },
        Ok(None) if confirmed.is_some() => BTreeMap::new(),
        Ok(None) => return see_other("/", &[]),
        Err(error) => return bad_request(&error),
    };
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(session) => session,
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::OidcLogout {
            session: session.clone(),
            parameters,
            confirmed,
        },
    )
    .await;
    let signed_out = || {
        if let Some(session) = &session {
            forget_portal_session(session);
        }
        super::backchannel::wake();
        [
            logout_cleared(),
            cleared(PORTAL_COOKIE),
            cleared(PORTAL_PENDING_COOKIE),
        ]
    };
    match reply {
        Ok(PortalResponse::OidcRedirect { location }) => {
            back_to_app(&app, "Sign out - OpenConnect VPN", &location, &signed_out())
        }
        Ok(PortalResponse::OidcSignedOut) => {
            sign_out_page(&app, StatusCode::OK, None, None, &signed_out())
        }
        Ok(PortalResponse::OidcConfirmLogout { app: title, csrf }) => {
            let question = match title {
                Some(title) => format!("{title} asks to sign you out of the portal."),
                None => "An app asks to sign you out of the portal.".to_owned(),
            };
            sign_out_page(&app, StatusCode::OK, Some((question, csrf)), None, &[])
        }
        Ok(PortalResponse::OidcProblem { message }) => refused(message),
        Ok(other) => failure(&format!(
            "the helper replied to an app's sign-out with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The value of `text`, form-urlencoded as RFC 6749 section 2.3.1 has HTTP
/// Basic credentials written.
fn form_decoded(text: &str) -> Result<String, String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        match byte {
            b'+' => {
                bytes.push(b' ');
                rest = after;
            }
            b'%' => {
                let hex = after
                    .get(..2)
                    .ok_or_else(|| "a credential ends inside a percent escape".to_owned())?;
                let text = std::str::from_utf8(hex)
                    .map_err(|error| format!("a percent escape is not hex: {error}"))?;
                let value = u8::from_str_radix(text, 16)
                    .map_err(|error| format!("a percent escape is not hex: {error}"))?;
                bytes.push(value);
                rest = &after[2..];
            }
            other => {
                bytes.push(other);
                rest = after;
            }
        }
    }
    String::from_utf8(bytes).map_err(|error| format!("a credential is not UTF-8: {error}"))
}

/// The client ID and secret of an `Authorization: Basic` header, when the
/// request has one.
fn basic_credentials(headers: &HeaderMap) -> Result<Option<(String, String)>, String> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let text = value
        .to_str()
        .map_err(|error| format!("the Authorization header is not text: {error}"))?;
    let Some((scheme, encoded)) = text.split_once(' ') else {
        return Err("the Authorization header names no scheme".to_owned());
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(format!(
            "the token endpoint takes Basic credentials, not {scheme}"
        ));
    }
    let decoded = BASE64
        .decode(encoded.trim().as_bytes())
        .map_err(|error| format!("the Basic credentials are not base64: {error}"))?;
    let decoded = String::from_utf8(decoded)
        .map_err(|error| format!("the Basic credentials are not UTF-8: {error}"))?;
    let Some((id, secret)) = decoded.split_once(':') else {
        return Err("the Basic credentials have no colon".to_owned());
    };
    Ok(Some((form_decoded(id)?, form_decoded(secret)?)))
}

/// The token endpoint.
pub(super) async fn token(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<BTreeMap<String, String>>,
) -> Response {
    let basic = match basic_credentials(&headers) {
        Ok(basic) => basic,
        Err(why) => return unreadable(&why, None),
    };
    match portal_call(&app, PortalRequest::OidcToken { basic, form }).await {
        Ok(PortalResponse::OidcJson {
            http_status,
            body,
            challenge,
        }) => json(http_status, body, challenge, false),
        Ok(other) => failure(&format!(
            "the helper replied to a token request with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The token of an `Authorization: Bearer` header, when the request has
/// one.
fn bearer(headers: &HeaderMap) -> Result<Option<String>, String> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let text = value
        .to_str()
        .map_err(|error| format!("the Authorization header is not text: {error}"))?;
    match text.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => {
            Ok(Some(token.trim().to_owned()))
        }
        Some((scheme, _)) => Err(format!("UserInfo takes a Bearer token, not {scheme}")),
        None => Err("the Authorization header names no scheme".to_owned()),
    }
}

/// UserInfo by GET, with the access token in the Authorization header.
pub(super) async fn userinfo_get(State(app): State<App>, headers: HeaderMap) -> Response {
    match bearer(&headers) {
        Ok(token) => userinfo(app, token).await,
        Err(why) => unreadable(&why, Some(r#"Bearer error="invalid_request""#)),
    }
}

/// UserInfo by POST: the access token in the Authorization header or the
/// form.
pub(super) async fn userinfo_post(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<BTreeMap<String, String>>,
) -> Response {
    let token = match bearer(&headers) {
        Ok(Some(token)) => Some(token),
        Ok(None) => form.get("access_token").cloned(),
        Err(why) => return unreadable(&why, Some(r#"Bearer error="invalid_request""#)),
    };
    userinfo(app, token).await
}

async fn userinfo(app: App, token: Option<String>) -> Response {
    let Some(access_token) = token else {
        return json(401, String::new(), Some("Bearer".to_owned()), false);
    };
    match portal_call(&app, PortalRequest::OidcUserInfo { access_token }).await {
        Ok(PortalResponse::OidcJson {
            http_status,
            body,
            challenge,
        }) => json(http_status, body, challenge, false),
        Ok(other) => failure(&format!("the helper replied to UserInfo with {other:?}")),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pending_request_opens_only_unchanged_and_in_time() {
        let pending = Pending {
            parameters: BTreeMap::from([("client_id".to_owned(), "grafana".to_owned())]),
            since: 1_000,
        };
        let sealed = seal(&pending, 1_600).unwrap();
        let opened = open(&sealed, 1_599).unwrap().unwrap();
        assert_eq!(opened.since, 1_000);
        assert_eq!(opened.parameters["client_id"], "grafana");
        assert_eq!(open(&sealed, 1_600).unwrap().err(), Some(Unopened::Expired));
        let (data, tag) = sealed.split_once('.').unwrap();
        let forged = BASE64URL_NOPAD.encode(br#"[{"parameters":{},"since":0},9999999999]"#);
        assert_eq!(
            open(&format!("{forged}.{tag}"), 1_100).unwrap().err(),
            Some(Unopened::Forged)
        );
        assert_eq!(
            open(&format!("{data}.A{tag}"), 1_100).unwrap().err(),
            Some(Unopened::Forged)
        );
        assert!(matches!(
            open("no dot", 1_100).unwrap(),
            Err(Unopened::Malformed(_))
        ));
    }

    #[test]
    fn a_sign_in_in_progress_names_its_app() {
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                HeaderValue::from_str(&format!("{SSO_COOKIE}={value}")).unwrap(),
            );
            pending_client(&headers).unwrap()
        };
        let pending = Pending {
            parameters: BTreeMap::from([("client_id".to_owned(), "grafana".to_owned())]),
            since: 1_000,
        };
        let later = now_seconds().unwrap() + 60;
        assert_eq!(
            with(&seal(&pending, later).unwrap()),
            Some("grafana".to_owned())
        );
        assert_eq!(with(&seal(&pending, 1_600).unwrap()), None);
        assert_eq!(with("forged.AAAA"), None);
        assert_eq!(pending_client(&HeaderMap::new()).unwrap(), None);
    }

    #[test]
    fn basic_credentials_are_base64_of_form_encoded_id_and_secret() {
        let mut headers = HeaderMap::new();
        let encoded = BASE64.encode(b"my%3Aapp:s%2Bc+r%25t");
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {encoded}")).unwrap(),
        );
        assert_eq!(
            basic_credentials(&headers).unwrap(),
            Some(("my:app".to_owned(), "s+c r%t".to_owned()))
        );
        assert!(bearer(&headers).is_err());
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert!(basic_credentials(&headers).is_err());
        assert_eq!(bearer(&headers).unwrap().as_deref(), Some("abc"));
        assert_eq!(basic_credentials(&HeaderMap::new()).unwrap(), None);
        assert_eq!(bearer(&HeaderMap::new()).unwrap(), None);
    }
}
