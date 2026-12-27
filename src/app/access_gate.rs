//! Cloudflare Access in front of the panel, the portal and the portal's web
//! apps port. The helper checks each request's token, or its lack of one,
//! before the pages see the request. A refused request gets a refusal. A
//! request that passes takes what Access said on to the pages, which sign
//! a linked identity in and offer to link one that is not.

use super::*;
use crate::protocol::{AccessPlace, AccessVerdict};

/// The request header with Cloudflare Access's token.
const TOKEN_HEADER: &str = "cf-access-jwt-assertion";

/// How the names of all of Cloudflare Access's request headers begin.
pub(super) const HEADERS: &str = "cf-access-";

/// The cookie a browser sends the same token in.
pub(super) const TOKEN_COOKIE: &str = "CF_Authorization";

/// The cookie that marks a browser that has signed in to the panel. While it
/// is there, the sign-in page waits for a click before it signs in through
/// Access, so a sign-out or an ended session stays ended.
pub(super) const MARK_COOKIE: &str = "__Host-ocpanel-access";

/// The portal's mark, as [`MARK_COOKIE`] is the panel's.
pub(super) const PORTAL_MARK_COOKIE: &str = "__Host-ocportal-access";

/// What Access said about a request. None on a site without Access, for a
/// request from the LAN without a token, and for a service token.
#[derive(Clone)]
pub(super) struct AccessSeen(pub(super) Option<Seen>);

impl AccessSeen {
    /// For an identity linked to no account, the email its token names, or
    /// an empty text when it names none. The pages offer to link it.
    pub(super) fn unlinked_email(&self) -> Option<String> {
        match &self.0 {
            Some(Seen {
                linked: None,
                email,
                ..
            }) => Some(match email {
                Some(email) => email.clone(),
                None => String::new(),
            }),
            Some(Seen {
                linked: Some(_), ..
            })
            | None => None,
        }
    }
}

/// A token that passed, with the account its user ID is linked to, if any.
#[derive(Clone)]
pub(super) struct Seen {
    pub(super) token: String,
    /// The admin, or the VPN user on the portal, the user ID is linked to.
    pub(super) linked: Option<String>,
    /// The email address the token names.
    pub(super) email: Option<String>,
}

/// Whether `path` is one the portal's server-to-server callers request
/// directly, without Access: the OpenID Connect discovery, signing keys,
/// token endpoint and UserInfo, and the SCIM endpoint directories push to.
/// Each has its own protection.
fn direct(path: &str) -> bool {
    [
        crate::oidcprovider::DISCOVERY_PATH,
        crate::oidcprovider::JWKS_PATH,
        crate::oidcprovider::TOKEN_PATH,
        crate::oidcprovider::USERINFO_PATH,
    ]
    .contains(&path)
        || super::scim_endpoint::is_scim(path)
}

/// Checks each request to a site behind Access before the pages see it.
pub(super) async fn gate(State(app): State<App>, mut request: Request, next: Next) -> Response {
    if app.access == Some(AccessPlace::Portal) && direct(request.uri().path()) {
        request.extensions_mut().insert(AccessSeen(None));
        return next.run(request).await;
    }
    let request = match admitted(&app, request).await {
        Ok(request) => request,
        Err(refused) => return *refused,
    };
    let through_access = request
        .extensions()
        .get::<AccessSeen>()
        .is_some_and(|AccessSeen(seen)| seen.is_some());
    let mut response = next.run(request).await;
    if let Some(place) = app.access
        && through_access
    {
        mark(&mut response, place);
    }
    response
}

/// `request` with what Access said about it, when the site lets it on to its
/// pages, and the refusal otherwise. Every path is checked.
pub(super) async fn admitted(app: &App, mut request: Request) -> Result<Request, Box<Response>> {
    let Some(place) = app.access else {
        request.extensions_mut().insert(AccessSeen(None));
        return Ok(request);
    };
    let refused = |response: Response| Err(Box::new(response));
    let Some(Peer(address)) = request.extensions().get::<Peer>().copied() else {
        return refused(failure("the request's address is not known"));
    };
    let token = match header_text(request.headers(), &HeaderName::from_static(TOKEN_HEADER)) {
        Ok(token) => token.map(str::to_owned),
        Err(error) => return refused(bad_request(&error)),
    };
    let path = request.uri().path();
    let ask = Call::AccessCheck {
        token: token.clone(),
        place,
        from: address.to_string(),
        service_tokens: place == AccessPlace::Panel
            && (path == "/metrics" || super::api::is_api(path)),
    };
    let verdict = match app.helper.call(ask).await {
        Ok(Reply::AccessVerdict { verdict }) => verdict,
        Ok(other) => {
            return refused(failure(&format!(
                "the helper replied to a Cloudflare Access check with {other:?}"
            )));
        }
        Err(error) => return refused(failure(&error)),
    };
    let seen = match (verdict, token) {
        (AccessVerdict::Refused { reason }, _token) => {
            return refused(plain(StatusCode::FORBIDDEN, &sentence(&reason)));
        }
        (AccessVerdict::Open | AccessVerdict::Service, _token) => None,
        (AccessVerdict::Linked { name }, Some(token)) => Some(Seen {
            token,
            linked: Some(name),
            email: None,
        }),
        (AccessVerdict::Unlinked { email, .. }, Some(token)) => Some(Seen {
            token,
            linked: None,
            email,
        }),
        (AccessVerdict::Linked { .. } | AccessVerdict::Unlinked { .. }, None) => {
            return refused(failure(
                "the helper named an Access identity for a request with no token",
            ));
        }
    };
    request.extensions_mut().insert(AccessSeen(seen));
    Ok(request)
}

/// Adds the mark to a response that signs someone in, so that a later visit
/// to the sign-in page waits for a click.
fn mark(response: &mut Response, place: AccessPlace) {
    let (session, mark) = match place {
        AccessPlace::Panel => (
            SESSION_COOKIE,
            HeaderValue::from_static(
                "__Host-ocpanel-access=1; Path=/; Secure; HttpOnly; SameSite=Lax",
            ),
        ),
        AccessPlace::Portal => (
            PORTAL_COOKIE,
            HeaderValue::from_static(
                "__Host-ocportal-access=1; Path=/; Secure; HttpOnly; SameSite=Lax",
            ),
        ),
    };
    let set = format!("{session}=");
    let cleared = format!("{session}=;");
    let signs_in = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|value| {
            let bytes = value.as_bytes();
            bytes.starts_with(set.as_bytes()) && !bytes.starts_with(cleared.as_bytes())
        });
    if signs_in {
        response.headers_mut().append(header::SET_COOKIE, mark);
    }
}

/// Whether the browser has signed in to `place` before, in this browser
/// session.
pub(super) fn marked(headers: &HeaderMap, place: AccessPlace) -> Result<bool, String> {
    let name = match place {
        AccessPlace::Panel => MARK_COOKIE,
        AccessPlace::Portal => PORTAL_MARK_COOKIE,
    };
    Ok(cookie(headers, name)?.is_some())
}
