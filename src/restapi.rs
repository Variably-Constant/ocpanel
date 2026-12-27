//! What the REST API's two halves share, the web process that takes its
//! requests and the helper that replies to them: where it is on the panel's
//! port, and how its refusals read, as problem details (RFC 9457) with
//! bearer challenges (RFC 6750).

use axum::http::StatusCode;
use serde_json::{Value, json};

/// Where the API is on the panel's port.
pub const BASE: &str = "/api/v1";

/// The media type of a problem detail.
pub const PROBLEM: &str = "application/problem+json";

/// The request header in which a program names the person it acts for,
/// percent-encoded. The audit log has that name beside the token's.
pub const ACTING_FOR: &str = "ocpanel-acting-for";

/// A problem detail of `code` saying `detail`. It is an `about:blank`
/// problem, so its title is the status's phrase, which every status the
/// API returns has.
pub fn problem(code: StatusCode, detail: &str) -> Value {
    json!({
        "type": "about:blank",
        "title": code.canonical_reason(),
        "status": code.as_u16(),
        "detail": detail,
    })
}

/// The WWW-Authenticate value of a bearer challenge naming `error`,
/// described by `detail`; the bare challenge with no error, for a request
/// without a token.
pub fn challenge(error: Option<&str>, detail: &str) -> String {
    let Some(error) = error else {
        return "Bearer".to_owned();
    };
    let description: String = detail
        .chars()
        .filter(|character| matches!(character, ' '..='!' | '#'..='[' | ']'..='~'))
        .collect();
    format!("Bearer error=\"{error}\", error_description=\"{description}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn problems_carry_the_status_and_its_phrase() {
        assert_eq!(
            problem(StatusCode::METHOD_NOT_ALLOWED, "this path takes GET"),
            json!({
                "type": "about:blank",
                "title": "Method Not Allowed",
                "status": 405,
                "detail": "this path takes GET",
            })
        );
    }

    #[test]
    fn a_challenge_keeps_only_what_its_quoted_text_may_hold() {
        assert_eq!(challenge(None, "no token"), "Bearer");
        assert_eq!(
            challenge(Some("invalid_token"), "the \"token\" \\ is gone"),
            "Bearer error=\"invalid_token\", error_description=\"the token  is gone\""
        );
    }
}
