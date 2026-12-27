//! The REST API, /api/v1, on the panel's port. Scripts and integrations
//! call it with a bearer token, which is its only protection: the panel's
//! cookie never signs a request in here, so a page on another site cannot
//! make one. The web process reads each request whole and the helper
//! replies to it; the audit log alone is read a helper's page at a time into
//! one response. The OpenAPI description is served to anyone.

use axum::body::{Body, Bytes};
use axum::http::Uri;
use serde_json::Value;

use super::*;
use crate::protocol::MAX_MESSAGE;
use crate::restapi::{self, ACTING_FOR, BASE, PROBLEM};

/// The OpenAPI description of the API.
const DESCRIPTION: &str = include_str!("../../assets/openapi.json");

/// Whether `path` is the API's.
pub(super) fn is_api(path: &str) -> bool {
    path.strip_prefix(BASE)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// A response of `status` with `body`, as a problem detail when `problem`,
/// with `headers`; a failure for a header that cannot be sent.
fn answer(
    status: StatusCode,
    body: Option<&Value>,
    problem: bool,
    headers: &[(String, String)],
) -> Response {
    let mut response = match body {
        Some(body) => (status, body.to_string()).into_response(),
        None => status.into_response(),
    };
    let fields = response.headers_mut();
    if body.is_some() {
        let kind = match problem {
            true => PROBLEM,
            false => "application/json",
        };
        fields.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    }
    fields.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    for (name, value) in headers {
        let field = match HeaderName::from_bytes(name.as_bytes()) {
            Ok(field) => field,
            Err(error) => {
                return failed(&format!(
                    "the helper named a header {name} that cannot be sent: {error}"
                ));
            }
        };
        let value = match HeaderValue::from_str(value) {
            Ok(value) => value,
            Err(error) => {
                return failed(&format!(
                    "the helper gave the header {name} a value that cannot be sent: {error}"
                ));
            }
        };
        fields.append(field, value);
    }
    response
}

/// A problem detail of `status` saying `detail`, with `headers`.
fn problem(status: StatusCode, detail: &str, headers: &[(String, String)]) -> Response {
    answer(
        status,
        Some(&restapi::problem(status, detail)),
        true,
        headers,
    )
}

/// The 500 for a request the web process could not serve.
fn failed(detail: &str) -> Response {
    problem(StatusCode::INTERNAL_SERVER_ERROR, detail, &[])
}

/// The response to the helper's `reply` to an API request.
fn from_reply(reply: Result<Reply, String>) -> Response {
    match reply {
        Ok(Reply::Api {
            code,
            body,
            problem: is_problem,
            headers,
        }) => match StatusCode::from_u16(code) {
            Ok(status) => answer(status, body.as_ref(), is_problem, &headers),
            Err(error) => failed(&format!(
                "the helper replied with {code}, which is not an HTTP status: {error}"
            )),
        },
        Ok(other) => failed(&format!(
            "the helper replied to an API request with {other:?}"
        )),
        Err(error) => problem(StatusCode::SERVICE_UNAVAILABLE, &error, &[]),
    }
}

/// The OpenAPI description.
fn description() -> Response {
    let mut response = DESCRIPTION.into_response();
    let fields = response.headers_mut();
    fields.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    fields.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// The bytes kept in a message to the helper for what goes with a request's
/// body.
const BESIDE_BODY: usize = 16 << 10;

/// Whether `body` fits into a message to the helper, as a JSON string.
fn fits(body: &str) -> bool {
    let written: usize = body
        .bytes()
        .map(|byte| match byte {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 2,
            0..=0x1f => 6,
            _plain => 1,
        })
        .sum();
    written <= MAX_MESSAGE as usize - BESIDE_BODY
}

/// Serves one request to the API: the description to anyone, and anything
/// else only with a bearer token, read whole and passed to the helper.
pub(super) async fn handle(
    State(app): State<App>,
    method: Method,
    uri: Uri,
    Extension(Peer(address)): Extension<Peer>,
    Query(params): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let path = match uri.path().strip_prefix(BASE) {
        Some(rest) => apps_proxy::percent_decoded(rest),
        None => String::new(),
    };
    if path == "/openapi.json" {
        return match method {
            Method::GET | Method::HEAD => description(),
            _other => problem(
                StatusCode::METHOD_NOT_ALLOWED,
                "the description takes GET",
                &[("allow".to_owned(), "GET".to_owned())],
            ),
        };
    }
    let token = match scim_endpoint::bearer(&headers) {
        Ok(Some(token)) => token,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "the API takes a token in an Authorization: Bearer header",
                &[("www-authenticate".to_owned(), restapi::challenge(None, ""))],
            );
        }
        Err(detail) => {
            let challenge = restapi::challenge(Some("invalid_request"), &detail);
            return problem(
                StatusCode::BAD_REQUEST,
                &detail,
                &[("www-authenticate".to_owned(), challenge)],
            );
        }
    };
    let limit = MAX_MESSAGE as usize;
    let bytes = match axum::body::to_bytes(body, limit).await {
        Ok(bytes) => bytes,
        Err(error) => {
            let error = error.into_inner();
            return match error.downcast_ref::<http_body_util::LengthLimitError>() {
                Some(_too_long) => problem(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &format!("the body is larger than the {limit} bytes one request may have"),
                    &[],
                ),
                None => problem(
                    StatusCode::BAD_REQUEST,
                    &format!("the body cannot be read: {error}"),
                    &[],
                ),
            };
        }
    };
    let body = match String::from_utf8(bytes.to_vec()) {
        Ok(text) => text,
        Err(error) => {
            return problem(
                StatusCode::BAD_REQUEST,
                &format!("the body is not UTF-8: {error}"),
                &[],
            );
        }
    };
    if !fits(&body) {
        return problem(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the body is too long for one request; quotes and line breaks count twice",
            &[],
        );
    }
    let from = address.to_string();
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let paged = params
        .iter()
        .any(|(name, _value)| name == "before" || name == "count");
    if method == Method::GET && parts == ["audit"] && !paged {
        return whole_audit(&app.helper, token, from, params).await;
    }
    let acting_for = headers
        .get(ACTING_FOR)
        .map(|name| apps_proxy::percent_decoded(&String::from_utf8_lossy(name.as_bytes())));
    let reply = app
        .helper
        .call(Call::Api {
            token,
            acting_for,
            from,
            method: method.as_str().to_owned(),
            path,
            params,
            body,
        })
        .await;
    from_reply(reply)
}

/// A request for a page of the audit log, from the line before `before` or
/// from the newest.
fn audit_call(token: &str, from: &str, params: &[(String, String)], before: Option<u64>) -> Call {
    let mut params = params.to_vec();
    if let Some(before) = before {
        params.push(("before".to_owned(), before.to_string()));
    }
    Call::Api {
        token: token.to_owned(),
        acting_for: None,
        from: from.to_owned(),
        method: "GET".to_owned(),
        path: "/audit".to_owned(),
        params,
        body: String::new(),
    }
}

/// A page of the audit log as the helper returns one: its lines, and the
/// `before` of the next page, none after the oldest.
type AuditPage = (Vec<Value>, Option<u64>);

/// The page in the helper's reply `body`.
fn page_of(body: Value) -> Result<AuditPage, String> {
    let Value::Object(mut members) = body else {
        return Err("the helper's page of the audit log is not an object".to_owned());
    };
    let records = match members.remove("records") {
        Some(Value::Array(records)) => records,
        Some(_) | None => {
            return Err("the helper's page of the audit log has no list of lines".to_owned());
        }
    };
    let older = match members.remove("older") {
        Some(Value::Number(at)) => Some(
            at.as_u64()
                .ok_or_else(|| format!("the audit log's position {at} is not one"))?,
        ),
        Some(Value::Null) | None => None,
        Some(other) => return Err(format!("the audit log's position {other} is not one")),
    };
    Ok((records, older))
}

/// `records` as the members of a JSON array, after a comma when lines went
/// out before them.
fn members(records: &[Value], sent: bool) -> String {
    let joined = records
        .iter()
        .map(Value::to_string)
        .collect::<Vec<String>>()
        .join(",");
    match sent && !joined.is_empty() {
        true => format!(",{joined}"),
        false => joined,
    }
}

/// Where a response with the whole audit log stands.
struct Reading {
    helper: Helper,
    token: String,
    from: String,
    params: Vec<(String, String)>,
    /// The response's start, with the first page's lines, until it is sent.
    head: Option<String>,
    /// Whether a line went out yet, so the next one follows a comma.
    sent: bool,
    /// The `before` of the page to read next; none once the oldest was read.
    before: Option<u64>,
    /// Whether the response's end went out.
    closed: bool,
}

/// Every audit log line the filter in `params` matches, newest first, in
/// one response. The first page sets its status; the rest are read from
/// the helper a page at a time while it is sent.
async fn whole_audit(
    helper: &Helper,
    token: String,
    from: String,
    params: Vec<(String, String)>,
) -> Response {
    let reply = helper.call(audit_call(&token, &from, &params, None)).await;
    let (records, older) = match reply {
        Ok(Reply::Api {
            code: 200,
            body: Some(body),
            ..
        }) => match page_of(body) {
            Ok(page) => page,
            Err(error) => return failed(&error),
        },
        other => return from_reply(other),
    };
    let reading = Reading {
        helper: helper.clone(),
        token,
        from,
        params,
        head: Some(format!("{{\"records\":[{}", members(&records, false))),
        sent: !records.is_empty(),
        before: older,
        closed: false,
    };
    let pieces = futures_util::stream::unfold(Some(reading), |state| async move {
        let mut reading = state?;
        if let Some(head) = reading.head.take() {
            return Some((Ok(Bytes::from(head)), Some(reading)));
        }
        let Some(before) = reading.before else {
            return match reading.closed {
                true => None,
                false => {
                    reading.closed = true;
                    Some((Ok(Bytes::from_static(b"],\"older\":null}")), Some(reading)))
                }
            };
        };
        let call = audit_call(&reading.token, &reading.from, &reading.params, Some(before));
        let page = match reading.helper.call(call).await {
            Ok(Reply::Api {
                code: 200,
                body: Some(body),
                ..
            }) => page_of(body),
            Ok(Reply::Api { code, body, .. }) => Err(format!(
                "the helper refused a page of the audit log with {code}: {body:?}"
            )),
            Ok(other) => Err(format!(
                "the helper replied to a page of the audit log with {other:?}"
            )),
            Err(error) => Err(error),
        };
        match page {
            Ok((records, older)) => {
                let piece = members(&records, reading.sent);
                reading.sent |= !records.is_empty();
                reading.before = older;
                Some((Ok(Bytes::from(piece)), Some(reading)))
            }
            Err(error) => Some((Err(error), None)),
        }
    });
    let mut response = Response::new(Body::from_stream(pieces));
    let fields = response.headers_mut();
    fields.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    fields.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_api_s_own_paths_are_the_api_s() {
        for path in [
            "/api/v1",
            "/api/v1/",
            "/api/v1/users",
            "/api/v1/openapi.json",
        ] {
            assert!(is_api(path), "{path}");
        }
        for path in ["/api", "/api/v10", "/api/v1x/users", "/apis/v1"] {
            assert!(!is_api(path), "{path}");
        }
    }

    #[test]
    fn a_body_fits_as_the_json_string_the_helper_gets() {
        let whole = MAX_MESSAGE as usize - BESIDE_BODY;
        assert!(fits(&"x".repeat(whole)));
        assert!(!fits(&"x".repeat(whole + 1)));
        for one in [
            "\"", "\\", "\n", "\r", "\t", "\u{8}", "\u{c}", "\u{1}", "\u{1f}", "\u{7f}", "é",
        ] {
            let written = serde_json::to_string(one).unwrap().len() - 2;
            assert!(fits(&one.repeat(whole / written)), "{one:?}");
            assert!(!fits(&one.repeat(whole / written + 1)), "{one:?}");
        }
    }

    #[test]
    fn audit_pages_join_into_one_array() {
        let first = vec![serde_json::json!({ "n": 3 }), serde_json::json!({ "n": 2 })];
        let second = vec![serde_json::json!({ "n": 1 })];
        let joined = format!(
            "{{\"records\":[{}{}{}],\"older\":null}}",
            members(&first, false),
            members(&[], true),
            members(&second, true)
        );
        let parsed: Value = serde_json::from_str(&joined).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "records": [{ "n": 3 }, { "n": 2 }, { "n": 1 }],
                "older": null,
            })
        );
        assert_eq!(
            page_of(serde_json::json!({ "records": [], "older": 42 })).unwrap(),
            (Vec::new(), Some(42))
        );
        assert!(page_of(serde_json::json!({ "older": 42 })).is_err());
    }

    #[test]
    fn the_description_is_an_openapi_3_1_document_of_every_path() {
        let description: Value = serde_json::from_str(DESCRIPTION).unwrap();
        assert_eq!(description["openapi"], "3.1.0");
        let paths = description["paths"].as_object().unwrap();
        for path in [
            "/users",
            "/users/{name}",
            "/users/{name}/lock",
            "/users/{name}/unlock",
            "/users/{name}/reset-usage",
            "/users/{name}/password",
            "/users/{name}/key",
            "/groups",
            "/groups/{name}",
            "/firewall",
            "/firewall/rules",
            "/firewall/rules/{id}",
            "/firewall/apply",
            "/firewall/discard",
            "/firewall/domains/{domain}",
            "/sessions",
            "/sessions/{id}",
            "/bans",
            "/bans/{address}",
            "/blocks",
            "/blocks/{network}",
            "/blocks/{network}/keep",
            "/status",
            "/token",
            "/settings",
            "/audit",
            "/attack-protection",
            "/attack-protection/lockdown",
            "/attack-protection/signals",
        ] {
            assert!(paths.contains_key(path), "{path}");
        }
        assert_eq!(paths.len(), 29);
    }
}
