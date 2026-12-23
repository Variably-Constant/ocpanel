//! The REST API on the pages: each admin's own tokens on the Account page,
//! and the API page, with the service tokens owners make, the API's
//! OpenAPI description and its explorer. Each change happens in a modal
//! dialog, and a token made is shown once.

use super::*;
use crate::protocol::{ApiTokenView, ApiTokensView};

/// Where the API page is.
pub(super) const PAGE: &str = "/api";

/// A token as the pages list it.
pub(super) struct TokenRow {
    pub(super) id: u64,
    pub(super) name: String,
    /// A service token's role, as the pages name it.
    pub(super) role: Option<&'static str>,
    pub(super) by: String,
    pub(super) created: Stamp,
    /// The last day it works, in UTC; none while it lasts until removed.
    pub(super) last_day: Option<String>,
    /// When a client last presented it since the panel's helper started.
    pub(super) last_used: Option<Stamp>,
}

/// A token made just now, shown only this once.
pub(super) struct TokenShown {
    pub(super) name: String,
    pub(super) token: String,
}

pub(super) fn rows(views: Vec<ApiTokenView>) -> Vec<TokenRow> {
    views
        .into_iter()
        .map(|view| TokenRow {
            id: view.id,
            name: view.name,
            role: view.role.map(role_name),
            by: view.by,
            created: stamp(view.created),
            last_day: view
                .expires
                .map(|expires| date_of(expires.saturating_sub(1))),
            last_used: view.last_used.map(stamp),
        })
        .collect()
}

/// The tokens the session's admin sees, their own and for an owner the
/// service tokens; or the response that stands in for the page.
pub(super) async fn tokens(app: &App, who: &Who) -> Result<ApiTokensView, Box<Response>> {
    let reply = app
        .helper
        .call(Call::ApiTokens {
            session: who.session.clone(),
        })
        .await;
    match reply {
        Ok(Reply::ApiTokens { view }) => Ok(view),
        Ok(Reply::Denied) => Err(Box::new(see_other("/login", &[]))),
        Ok(other) => Err(Box::new(failure(&format!(
            "the helper replied to a request for the API tokens with {other:?}"
        )))),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

/// When a token whose last day is `last_day`, YYYY-MM-DD in UTC, stops
/// working: as that day ends. None for an empty field.
fn expiry(last_day: &str) -> Result<Option<u64>, String> {
    let last_day = last_day.trim();
    match last_day.is_empty() {
        true => Ok(None),
        false => Ok(Some(clock::date_start(last_day)?.saturating_add(86_400))),
    }
}

/// A refusal as a page's notice.
fn refused(message: &str) -> Option<Notice> {
    Some(Notice::refused(sentence(message)))
}

#[derive(Deserialize)]
pub(super) struct MakeForm {
    csrf: String,
    name: String,
    /// The last day the token works, YYYY-MM-DD in UTC; empty for no end.
    #[serde(default)]
    last_day: String,
    /// A service token's role.
    #[serde(default)]
    role: String,
}

#[derive(Deserialize)]
pub(super) struct RemoveForm {
    csrf: String,
    id: u64,
}

/// Makes a token of the session's admin and shows it once, on the Account
/// page.
pub(super) async fn make_personal(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<MakeForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let expires = match expiry(&form.last_day) {
        Ok(expires) => expires,
        Err(message) => return account_view(&app, &who, refused(&message), &access).await,
    };
    let reply = app
        .helper
        .call(Call::AddApiToken {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
            role: None,
            expires,
        })
        .await;
    match reply {
        Ok(Reply::ApiTokenAdded { name, token, .. }) => {
            let shown = TokenShown {
                name,
                token: token.0,
            };
            account_view_with(&app, &who, None, &access, Some(shown)).await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            account_view(&app, &who, refused(&message), &access).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a request for an API token with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Removes one of the session admin's own tokens.
pub(super) async fn remove_personal(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveApiToken {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/account?done=api_token_removed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            account_view(&app, &who, refused(&message), &access).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to the removal of an API token with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "api.html")]
struct ApiPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    csrf: String,
    /// The service tokens, for an owner; none for another admin.
    service: Option<Vec<TokenRow>>,
    made_token: Option<TokenShown>,
    /// The first day a token's last day may be: today, in UTC.
    first_day: String,
    explorer: crate::assets::Linked,
    explorer_css: crate::assets::Linked,
    script: crate::assets::Linked,
}

/// The API page.
pub(super) async fn page(
    State(app): State<App>,
    Query(query): Query<DoneQuery>,
    headers: HeaderMap,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let notice = match query.done.as_deref() {
        Some("removed") => Some(Notice::done("Removed the service token.")),
        Some(_) | None => None,
    };
    api_view(&app, &who, notice, None).await
}

/// The API page, with `notice` at its top and `made` shown once.
async fn api_view(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    made: Option<TokenShown>,
) -> Response {
    let view = match tokens(app, who).await {
        Ok(view) => view,
        Err(response) => return *response,
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let assets = &app.assets;
    html(&ApiPage {
        title: "API - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, PAGE),
        notice,
        csrf: who.csrf.clone(),
        service: view.service.map(rows),
        made_token: made,
        first_day: date_of(now),
        explorer: assets.linked("swagger-ui-5.36.0.js"),
        explorer_css: assets.linked("swagger-ui-5.36.0.css"),
        script: assets.linked("api-explorer.js"),
    })
}

/// Makes a service token with the role the form names, for an owner, and
/// shows it once.
pub(super) async fn make_service(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<MakeForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let Some(role) = role_of(form.role.trim()) else {
        return api_view(&app, &who, refused("pick the token's role"), None).await;
    };
    let expires = match expiry(&form.last_day) {
        Ok(expires) => expires,
        Err(message) => return api_view(&app, &who, refused(&message), None).await,
    };
    let reply = app
        .helper
        .call(Call::AddApiToken {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
            role: Some(role),
            expires,
        })
        .await;
    match reply {
        Ok(Reply::ApiTokenAdded { name, token, .. }) => {
            let shown = TokenShown {
                name,
                token: token.0,
            };
            api_view(&app, &who, None, Some(shown)).await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => api_view(&app, &who, refused(&message), None).await,
        Ok(other) => failure(&format!(
            "the helper replied to a request for a service token with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Removes a service token, for an owner.
pub(super) async fn remove_service(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveApiToken {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/api?done=removed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => api_view(&app, &who, refused(&message), None).await,
        Ok(other) => failure(&format!(
            "the helper replied to the removal of a service token with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_last_day_ends_as_its_day_ends_in_utc() {
        assert_eq!(expiry(""), Ok(None));
        assert_eq!(expiry(" 2027-01-31 "), Ok(Some(1_801_440_000)));
        assert!(expiry("31/01/2027").is_err());
        let listed = rows(vec![ApiTokenView {
            id: 4,
            name: "deploy".to_owned(),
            role: None,
            by: "alex".to_owned(),
            created: 1_800_000_000,
            expires: Some(1_801_440_000),
            last_used: None,
        }]);
        let row = &listed[0];
        assert_eq!(row.last_day.as_deref(), Some("2027-01-31"));
        assert_eq!(row.role, None);
    }
}
