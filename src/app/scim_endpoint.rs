//! The user portal's SCIM 2.0 endpoint, /scim/v2, which directories call
//! server to server: the portal checks a request's bearer token with the
//! helper before it reads the body, then hands the request to the helper
//! and sends back the helper's answer.

use super::*;
use axum::body::Body;
use axum::extract::Query;
use axum::http::Uri;

/// Where the endpoint is on the portal's port.
pub(super) const BASE: &str = "/scim/v2";

/// Whether `path` is the SCIM endpoint's. Its requests come from
/// directories with no Origin and no Access token; the bearer token is
/// their protection.
pub(super) fn is_scim(path: &str) -> bool {
    path == BASE || path.starts_with("/scim/v2/")
}

/// A SCIM reply of `status` with `body`, in SCIM's media type.
fn scim_reply(status: StatusCode, body: String) -> Response {
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(crate::scim::CONTENT_TYPE),
    );
    response
}

/// A SCIM error reply of `status` saying `detail`.
fn scim_error(status: StatusCode, detail: &str) -> Response {
    let error = crate::scim::ScimError {
        status: status.as_u16(),
        scim_type: None,
        detail: detail.to_owned(),
    };
    scim_reply(status, error.body().to_string())
}

/// The bearer token of `headers`' Authorization: none without one, or why
/// the header cannot be read.
pub(super) fn bearer(headers: &HeaderMap) -> Result<Option<String>, String> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let text = value
        .to_str()
        .map_err(|error| format!("the Authorization header is not text: {error}"))?;
    let Some((scheme, token)) = text.split_once(' ') else {
        return Ok(None);
    };
    Ok(
        match scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
            true => Some(token.trim().to_owned()),
            false => None,
        },
    )
}

/// Serves one SCIM request: refused with 401 before its body is read when
/// its token names no directory, else read whole and answered by the
/// helper.
pub(super) async fn handle(
    State(app): State<App>,
    method: Method,
    uri: Uri,
    Query(params): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let token = match bearer(&headers) {
        Ok(Some(token)) => token,
        Ok(None) => return scim_error(StatusCode::UNAUTHORIZED, "a bearer token is needed"),
        Err(problem) => return scim_error(StatusCode::UNAUTHORIZED, &problem),
    };
    match app
        .helper
        .call(Call::ScimToken {
            token: token.clone(),
        })
        .await
    {
        Ok(Reply::ScimTokenValid { valid: true }) => {}
        Ok(Reply::ScimTokenValid { valid: false }) => {
            return scim_error(
                StatusCode::UNAUTHORIZED,
                "the bearer token names no directory",
            );
        }
        Ok(other) => {
            return scim_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("the helper replied to a SCIM token with {other:?}"),
            );
        }
        Err(error) => return scim_error(StatusCode::SERVICE_UNAVAILABLE, &error),
    }
    let bytes = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(bytes) => bytes,
        Err(error) => {
            return scim_error(
                StatusCode::BAD_REQUEST,
                &format!("the body cannot be read: {error}"),
            );
        }
    };
    let body = match String::from_utf8(bytes.to_vec()) {
        Ok(text) => text,
        Err(error) => {
            return scim_error(
                StatusCode::BAD_REQUEST,
                &format!("the body is not UTF-8: {error}"),
            );
        }
    };
    let path = match uri.path().strip_prefix(BASE) {
        Some(rest) => rest.to_owned(),
        None => String::new(),
    };
    let reply = app
        .helper
        .call(Call::Scim {
            token,
            method: method.as_str().to_owned(),
            path,
            params,
            body,
        })
        .await;
    match reply {
        Ok(Reply::Scim { code, body }) => match StatusCode::from_u16(code) {
            Ok(status) => scim_reply(status, body),
            Err(error) => scim_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("the helper answered with the status {code}, which is not one: {error}"),
            ),
        },
        Ok(other) => scim_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("the helper replied to a SCIM request with {other:?}"),
        ),
        Err(error) => scim_error(StatusCode::SERVICE_UNAVAILABLE, &error),
    }
}
