//! The metrics on the panel's port: Prometheus's scrape with a bearer
//! token, the tokens an owner makes and revokes on the Settings page's
//! Metrics tab, each change in a modal dialog, and the Grafana dashboard
//! files that tab offers.

use super::*;
use crate::metrics::DASHBOARDS;
use crate::protocol::MetricsToken;

/// The Metrics tab's slug, where the token changes come back to.
pub(super) const TAB: &str = "metrics";

/// A metrics token as the Metrics tab lists it.
pub(super) struct TokenRow {
    pub(super) id: u64,
    pub(super) name: String,
    pub(super) by: String,
    pub(super) created: Stamp,
    /// When a scraper last presented it since the panel's helper started.
    pub(super) last_used: Option<Stamp>,
}

/// A metrics token made just now, shown only this once.
pub(super) struct TokenShown {
    pub(super) name: String,
    pub(super) token: String,
}

pub(super) fn rows(tokens: Vec<MetricsToken>) -> Vec<TokenRow> {
    tokens
        .into_iter()
        .map(|token| TokenRow {
            id: token.id,
            name: token.name,
            by: token.by,
            created: stamp(token.created),
            last_used: token.last_used.map(stamp),
        })
        .collect()
}

/// The token a request's Authorization header bears; empty when it bears
/// none.
fn bearer(headers: &HeaderMap) -> Result<String, String> {
    let Some(value) = header_text(headers, &header::AUTHORIZATION)? else {
        return Ok(String::new());
    };
    Ok(match value.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim().to_owned(),
        Some(_) | None => String::new(),
    })
}

/// Prometheus's scrape of the panel's port. Without a token there are no
/// metrics here; a scraper without one of the tokens is refused.
pub(super) async fn scrape(State(app): State<App>, headers: HeaderMap) -> Response {
    let token = match bearer(&headers) {
        Ok(token) => token,
        Err(error) => return bad_request(&error),
    };
    match app.helper.call(Call::Metrics { token }).await {
        Ok(Reply::Metrics { text }) => exposition(text),
        Ok(Reply::MetricsOff) => not_found().await,
        Ok(Reply::Denied) => {
            let mut response = plain(
                StatusCode::UNAUTHORIZED,
                "The metrics need a token an owner made on the Settings page's Metrics tab.",
            );
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"metrics\""),
            );
            response
        }
        Ok(other) => failure(&format!(
            "the helper replied to a metrics scrape with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Prometheus's scrape of the plain metrics port, whose listener admits the
/// networks METRICS_NETWORKS lists and no others.
pub(super) async fn plain_scrape(State(app): State<App>) -> Response {
    match app.helper.call(Call::MetricsPlain).await {
        Ok(Reply::Metrics { text }) => exposition(text),
        Ok(Reply::Denied) => plain(
            StatusCode::FORBIDDEN,
            "The plain metrics port was not opened at the container's start.",
        ),
        Ok(other) => failure(&format!(
            "the helper replied to a scrape of the plain metrics port with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// A Grafana dashboard file by its name, as a download for anyone signed in
/// to the panel.
pub(super) async fn dashboard(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    match signed_in(&app, &headers).await {
        Ok(Some(who)) if who.landing() == "/" => {}
        Ok(Some(_) | None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    }
    let Some(file) = DASHBOARDS.iter().find(|file| file.name == name) else {
        return not_found().await;
    };
    let disposition =
        match HeaderValue::from_str(&format!("attachment; filename=\"{}\"", file.name)) {
            Ok(disposition) => disposition,
            Err(error) => {
                return failure(&format!(
                    "the dashboard's name {} cannot be sent: {error}",
                    file.name
                ));
            }
        };
    let mut response = file.text.into_response();
    let fields = response.headers_mut();
    fields.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    fields.insert(header::CONTENT_DISPOSITION, disposition);
    fields.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// The metrics as Prometheus reads them.
fn exposition(text: String) -> Response {
    let mut response = text.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    response
}

#[derive(Deserialize)]
pub(super) struct AddForm {
    csrf: String,
    name: String,
}

/// Makes a metrics token and shows it once, on the Metrics tab.
pub(super) async fn add_token(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<AddForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::AddMetricsToken {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::MetricsTokenAdded { name, token, .. }) => {
            let shown = TokenShown {
                name,
                token: token.0,
            };
            server_settings_view_with(&app, &who, None, Some(TAB), Some(shown), &[], 0).await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            server_settings_view(&app, &who, notice, Some(TAB)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a request for a metrics token with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct RevokeForm {
    csrf: String,
    id: u64,
}

/// Revokes a metrics token; a scraper that presents it is refused from then
/// on.
pub(super) async fn revoke_token(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveMetricsToken {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/settings/metrics?done=revoked", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            server_settings_view(&app, &who, notice, Some(TAB)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a token's revocation with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_is_read_from_a_bearer_authorization() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer(&headers).unwrap(), "");
        for (value, token) in [
            ("Bearer abc", "abc"),
            ("bearer  abc ", "abc"),
            ("BEARER abc", "abc"),
            ("Basic YWxleDpzZWNyZXQ=", ""),
            ("Bearer", ""),
        ] {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static(value));
            assert_eq!(bearer(&headers).unwrap(), token, "{value}");
        }
    }
}
