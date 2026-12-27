//! The portal's page that asks for a passkey or one-time code before an app
//! opens, for the apps whose settings need one, and before a user changes
//! what signs them in. It names the app or the account, and goes on to it
//! once the helper accepts the passkey or code. For an app that needs a
//! compliant device, the address first shows the step in [`device_step`].

use std::net::IpAddr;

use super::*;
use crate::protocol::OWN_ACCOUNT;
use crate::webapps;

/// The page's address.
pub(super) const PATH: &str = "/confirm";

/// The user's account page, where they change what signs them in.
pub(super) const ACCOUNT_PATH: &str = "/account";

/// The page's address for a browser on its way to `to`: an app's path on the
/// portal or on the web apps' port, or [`ACCOUNT_PATH`].
pub(super) fn address(to: &str) -> String {
    format!("{PATH}?to={}", crate::oidcprovider::encode(to))
}

/// What a browser is on its way to, and where it opens.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Destination {
    /// The app's kind and name, such as `web/wiki`, or [`OWN_ACCOUNT`].
    app: String,
    location: String,
}

/// Where the path `to` leads: into a web app at `apps_origin`, to the
/// portal's step that opens a web app elsewhere, to a terminal's, desktop's
/// or file share's page, to the user's account, or back to a sign-in in
/// progress at the app whose client ID is `client`; none for any other path.
fn destination(to: &str, apps_origin: Option<&str>, client: Option<&str>) -> Option<Destination> {
    if !to.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    if to == ACCOUNT_PATH {
        return Some(Destination {
            app: OWN_ACCOUNT.to_owned(),
            location: to.to_owned(),
        });
    }
    if to == oidc_endpoints::RESUME_PATH {
        return client.map(|client| Destination {
            app: format!("sso/{client}"),
            location: to.to_owned(),
        });
    }
    if let Some(name) = app_open::app_ahead(to) {
        return Some(Destination {
            app: format!("web/{name}"),
            location: to.to_owned(),
        });
    }
    let (kind, rest) = to.strip_prefix('/')?.split_once('/')?;
    let (name, rest) = rest.split_once('/')?;
    if !webapps::is_path_name(name) {
        return None;
    }
    match (kind, rest) {
        ("apps", _path) => apps_origin.map(|origin| Destination {
            app: format!("web/{name}"),
            location: format!("{origin}{to}"),
        }),
        ("ssh" | "vnc" | "rdp" | "files", "") => Some(Destination {
            app: format!("{kind}/{name}"),
            location: to.to_owned(),
        }),
        _other => None,
    }
}

/// Why a request to confirm goes no further.
pub(super) enum Stopped {
    /// The browser has no portal session.
    SignedOut,
    /// Its path leads to no app.
    Nowhere,
    /// A cookie cannot be read.
    Unreadable(String),
}

impl Stopped {
    /// The page's response to a browser on its way to `to`. The portal's own
    /// response to a sign-in at an app says what became of the sign-in.
    pub(super) async fn page(self, to: &str) -> Response {
        match self {
            Stopped::SignedOut => see_other("/login", &[]),
            Stopped::Nowhere if to == oidc_endpoints::RESUME_PATH => {
                see_other(oidc_endpoints::RESUME_PATH, &[])
            }
            Stopped::Nowhere => not_found().await,
            Stopped::Unreadable(error) => bad_request(&error),
        }
    }

    /// The response to the page's script.
    fn json(self) -> Response {
        match self {
            Stopped::SignedOut => json_error(StatusCode::UNAUTHORIZED, PORTAL_SESSION_ENDED, &[]),
            Stopped::Nowhere => json_error(StatusCode::BAD_REQUEST, "Open the app again.", &[]),
            Stopped::Unreadable(error) => bad_request(&error),
        }
    }
}

/// The browser's portal session, and where `to` leads.
pub(super) fn on_its_way(
    app: &App,
    headers: &HeaderMap,
    to: &str,
) -> Result<(String, Destination), Stopped> {
    let session = cookie(headers, PORTAL_COOKIE)
        .map_err(Stopped::Unreadable)?
        .ok_or(Stopped::SignedOut)?;
    let client = match to == oidc_endpoints::RESUME_PATH {
        true => oidc_endpoints::pending_client(headers).map_err(Stopped::Unreadable)?,
        false => None,
    };
    destination(to, app.apps_origin.as_deref(), client.as_deref())
        .map(|destination| (session, destination))
        .ok_or(Stopped::Nowhere)
}

/// Sends the browser on to `location`. Under the portal's form-action policy
/// a form's response may not redirect to the web apps' port, which is
/// another origin, so a page of the portal's own goes on from there.
fn onward(app: &App, location: &str) -> Response {
    match location.starts_with('/') {
        true => see_other_to(location),
        false => identity_pages::continue_page_titled(
            app,
            "Confirm - OpenConnect VPN",
            "Confirmed",
            location,
            "Continue to the app",
            &[],
        ),
    }
}

/// What a user with no passkey and no authenticator app is told.
struct Lacking {
    text: &'static str,
    /// Whether their Account page adds what they lack.
    account: bool,
}

/// What a user with neither is told, on a VPN that asks for codes or not, at
/// a portal that offers passkeys or not.
fn lacking(codes: bool, passkeys: bool) -> Lacking {
    let (text, account) = match (codes, passkeys) {
        (true, true) => (
            "This app needs a passkey or a code from an authenticator app. Add one on your \
             Account page.",
            true,
        ),
        (false, true) => (
            "This app needs a passkey. Add one on your Account page.",
            true,
        ),
        (true, false) => (
            "This app needs a code from an authenticator app. Set one up on your Account page.",
            true,
        ),
        (false, false) => (
            "This app needs a passkey or a one-time code, and this portal offers neither. Tell \
             your admin.",
            false,
        ),
    };
    Lacking { text, account }
}

/// What the page tells the user a passkey or code is for.
struct Asks {
    /// The line above the passkey's button and the code's field.
    ask: &'static str,
    /// For how long one is good.
    lasts: String,
    /// Where the page's last link leads, and its text.
    back: &'static str,
    back_text: &'static str,
}

/// What the page tells a user on their way to `app`, for which a passkey or
/// code is good for `minutes`.
fn asks(app: &str, minutes: u16) -> Asks {
    let span = units::span(u64::from(minutes) * 60);
    if app == OWN_ACCOUNT {
        return Asks {
            ask: "Confirm it is you to change how you sign in.",
            lasts: format!("Good for {span}."),
            back: ACCOUNT_PATH,
            back_text: "Back to your account",
        };
    }
    let use_of_it = match app.starts_with("sso/") {
        true => "sign in to the app",
        false => "use the app",
    };
    Asks {
        ask: "Confirm it is you to open this app.",
        lasts: format!("Asks again {span} after you last {use_of_it}."),
        back: "/",
        back_text: "Back to your apps",
    }
}

#[derive(Template)]
#[template(path = "portal_confirm.html")]
struct ConfirmPage {
    title: &'static str,
    page: PageLinks,
    /// The app's title or the account's.
    heading: String,
    user: String,
    error: Option<String>,
    csrf: String,
    /// The path the browser is on its way to.
    to: String,
    /// Whether the page offers the user's passkeys, and whether it takes a
    /// code.
    passkey: bool,
    code: bool,
    lacking: Option<Lacking>,
    asks: Asks,
}

/// The page for the portal session `session` on its way to `destination`, at
/// the path `to`, with `error` at its top; or the destination itself, when
/// it needs nothing more now. The browser connected from `from`.
pub(super) async fn view(
    app: &App,
    session: String,
    to: String,
    destination: Destination,
    error: Option<String>,
    from: IpAddr,
) -> Response {
    let asked = PortalRequest::ConfirmPage {
        session,
        app: destination.app.clone(),
        from,
    };
    match portal_call(app, asked).await {
        Ok(PortalResponse::DevicePage {
            user,
            csrf,
            title,
            step,
        }) => {
            let shown = device_step::Shown {
                user,
                csrf,
                title,
                step,
            };
            device_step::view(app, to, error, shown)
        }
        Ok(PortalResponse::ConfirmPage {
            user,
            csrf,
            title,
            minutes,
            codes,
            has_key,
            has_passkey,
            passkeys_unavailable,
        }) => {
            let code = codes && has_key;
            html(&ConfirmPage {
                title: "Confirm - OpenConnect VPN",
                page: app.links(),
                heading: title,
                user,
                error,
                csrf,
                to,
                passkey: has_passkey,
                code,
                lacking: (!has_passkey && !code)
                    .then(|| lacking(codes, passkeys_unavailable.is_none())),
                asks: asks(&destination.app, minutes),
            })
        }
        Ok(PortalResponse::Done) => onward(app, &destination.location),
        Ok(PortalResponse::Invalid { .. }) => not_found().await,
        Ok(PortalResponse::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to the page that confirms a user with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Where the page goes on to, in its address.
#[derive(Deserialize)]
pub(super) struct Way {
    #[serde(default)]
    to: String,
}

/// GET /confirm.
pub(super) async fn page(
    State(app): State<App>,
    Extension(Peer(from)): Extension<Peer>,
    headers: HeaderMap,
    Query(way): Query<Way>,
) -> Response {
    match on_its_way(&app, &headers, &way.to) {
        Ok((session, destination)) => view(&app, session, way.to, destination, None, from).await,
        Err(stopped) => stopped.page(&way.to).await,
    }
}

#[derive(Deserialize)]
pub(super) struct CodeForm {
    csrf: String,
    to: String,
    code: String,
}

/// Confirms the user with a code from their authenticator app and goes on to
/// their destination; a refused code shows the page again.
pub(super) async fn code(
    State(app): State<App>,
    Extension(Peer(from)): Extension<Peer>,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    let (session, destination) = match on_its_way(&app, &headers, &form.to) {
        Ok(found) => found,
        Err(stopped) => return stopped.page(&form.to).await,
    };
    let asked = PortalRequest::ConfirmCode {
        session: session.clone(),
        csrf: form.csrf,
        app: destination.app.clone(),
        code: form.code,
    };
    match portal_call(&app, asked).await {
        Ok(PortalResponse::Done) => onward(&app, &destination.location),
        Ok(PortalResponse::Invalid { message }) => {
            let error = Some(sentence(&message));
            view(&app, session, form.to, destination, error, from).await
        }
        Ok(PortalResponse::Locked { retry_after }) => portal_locked_out(&app, retry_after).await,
        Ok(PortalResponse::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a code for an app with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct StartForm {
    csrf: String,
    to: String,
}

/// The options for the browser's passkey prompt, for the page's script.
pub(super) async fn passkey_begin(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<StartForm>,
) -> Response {
    let (session, destination) = match on_its_way(&app, &headers, &form.to) {
        Ok(found) => found,
        Err(stopped) => return stopped.json(),
    };
    let asked = PortalRequest::ConfirmPasskeyBegin {
        session,
        csrf: form.csrf,
        app: destination.app,
    };
    match portal_call(&app, asked).await {
        Ok(PortalResponse::PasskeyOptions {
            options,
            pending: None,
        }) => json_body(StatusCode::OK, options, &[]),
        other => refused(other),
    }
}

#[derive(Deserialize)]
pub(super) struct PasskeyForm {
    csrf: String,
    to: String,
    credential: String,
}

/// Confirms the user with the browser's response to that prompt, and tells
/// the page's script where to go.
pub(super) async fn passkey_finish(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasskeyForm>,
) -> Response {
    let (session, destination) = match on_its_way(&app, &headers, &form.to) {
        Ok(found) => found,
        Err(stopped) => return stopped.json(),
    };
    let asked = PortalRequest::ConfirmPasskey {
        session,
        csrf: form.csrf,
        app: destination.app,
        credential: form.credential,
    };
    match portal_call(&app, asked).await {
        Ok(PortalResponse::Done) => json_next(&destination.location, &[]),
        other => refused(other),
    }
}

/// What the page's script is told when the helper does not go on with a
/// passkey.
fn refused(reply: Result<PortalResponse, String>) -> Response {
    match reply {
        Ok(PortalResponse::Denied) => {
            json_error(StatusCode::UNAUTHORIZED, PORTAL_SESSION_ENDED, &[])
        }
        Ok(PortalResponse::Locked { retry_after }) => json_error(
            StatusCode::TOO_MANY_REQUESTS,
            &locked(retry_after),
            &[cleared(PORTAL_COOKIE)],
        ),
        Ok(PortalResponse::Invalid { message }) => {
            json_error(StatusCode::BAD_REQUEST, &sentence(&message), &[])
        }
        Ok(other) => failure(&format!(
            "the helper replied to a passkey for an app with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_rdcleanpath::RDCleanPathPdu;

    use super::super::testing;
    use super::*;
    use crate::client::PendingReply;
    use crate::identities::Preset;
    use crate::protocol::{PasskeyView, ProviderButton, Visit};

    const APPS: &str = "https://vpn.example.com:8448";

    fn leads(to: &str, client: Option<&str>) -> Option<(String, String)> {
        destination(to, Some(APPS), client).map(|found| (found.app, found.location))
    }

    #[test]
    fn a_path_leads_only_to_the_app_it_names() {
        for (to, app, location) in [
            (
                "/apps/wiki/",
                "web/wiki",
                "https://vpn.example.com:8448/apps/wiki/",
            ),
            (
                "/apps/wiki/a%20b/?q=1&r=\\2",
                "web/wiki",
                "https://vpn.example.com:8448/apps/wiki/a%20b/?q=1&r=\\2",
            ),
            ("/ssh/box/", "ssh/box", "/ssh/box/"),
            ("/vnc/desk-1/", "vnc/desk-1", "/vnc/desk-1/"),
            ("/rdp/pc/", "rdp/pc", "/rdp/pc/"),
            ("/account", "account", "/account"),
            ("/open/wiki/continue", "web/wiki", "/open/wiki/continue"),
            (
                "/open/wiki/continue?to=%2Fa&again=1",
                "web/wiki",
                "/open/wiki/continue?to=%2Fa&again=1",
            ),
        ] {
            assert_eq!(
                leads(to, None),
                Some((app.to_owned(), location.to_owned())),
                "{to}"
            );
        }
        for to in [
            "",
            "/",
            "/apps",
            "/apps/",
            "/apps/wiki",
            "/apps//x",
            "/apps/Wiki/",
            "/apps/../x/",
            "/apps/wiki/a b",
            "/apps/wiki/\r\nx",
            "//evil.example/apps/wiki/",
            "https://evil.example/apps/wiki/",
            "apps/wiki/",
            "/ssh/box",
            "/ssh/box/socket",
            "/rdp/pc/?x",
            "/account/",
            "/account/x/",
            "/account?done=key",
            "/oidc/resume",
            "/oidc/resume/",
            "/open",
            "/open/",
            "/open/wiki",
            "/open/wiki?to=a",
            "/open/wiki/",
            "/open/wiki/continued",
            "/open/wiki/continue/x",
            "/open/Wiki/continue",
            "/open/../continue",
            "/open//continue",
            "/open/wiki/continue?to=a b",
        ] {
            assert_eq!(leads(to, None), None, "{to}");
        }
        assert_eq!(destination("/apps/wiki/", None, None), None);
        assert_eq!(
            leads("/oidc/resume", Some("grafana")),
            Some(("sso/grafana".to_owned(), "/oidc/resume".to_owned()))
        );
    }

    #[test]
    fn the_page_is_given_its_path_as_one_parameter() {
        let to = "/apps/wiki/a%20b?q=1&r=2";
        let address = address(to);
        assert_eq!(
            address,
            "/confirm?to=%2Fapps%2Fwiki%2Fa%2520b%3Fq%3D1%26r%3D2"
        );
        let way: Way = serde_json::from_value(serde_json::json!({ "to": to })).unwrap();
        assert_eq!(way.to, to);
    }

    /// The account page's reply for a user whose sign-in is not recent, with
    /// an authenticator key when `codes` and one passkey when `passkeys`.
    fn account(codes: bool, passkeys: bool) -> PortalResponse {
        let phone = PasskeyView {
            name: "Phone".to_owned(),
            created: 0,
            last_used: None,
        };
        let staff = ProviderButton {
            id: "staff".to_owned(),
            name: "Staff".to_owned(),
            preset: Preset::Other,
        };
        PortalResponse::Account {
            user: "sam".to_owned(),
            csrf: "form-token".to_owned(),
            codes,
            has_key: codes,
            recent: false,
            may_add: false,
            sessions: Vec::new(),
            this_session: None,
            passkeys: passkeys.then_some(phone).into_iter().collect(),
            passkeys_unavailable: None,
            provider: None,
            linked: Vec::new(),
            link_options: vec![staff],
            link_directories: Vec::new(),
        }
    }

    /// A helper whose one user signed in as `token` and confirms with the
    /// code 123456 or the passkey response `good`; `web/open` needs neither.
    fn helper(codes: bool, passkeys: bool) -> Helper {
        Helper::new(move |request| -> PendingReply {
            Box::pin(async move {
                let Call::Portal { request } = request else {
                    return Err(format!("the test helper got {request:?}"));
                };
                let done = |right: bool, message: &str| match right {
                    true => PortalResponse::Done,
                    false => PortalResponse::Invalid {
                        message: message.to_owned(),
                    },
                };
                let response = match request {
                    PortalRequest::ConfirmPage { session, app, .. } if session == "token" => {
                        match app.as_str() {
                            "web/open" => PortalResponse::Done,
                            "web/theirs" => done(false, "not an app you may open"),
                            app => {
                                let (title, minutes) = match app == OWN_ACCOUNT {
                                    true => ("Your account", 10),
                                    false => ("Wiki <1>", 90),
                                };
                                PortalResponse::ConfirmPage {
                                    user: "sam".to_owned(),
                                    csrf: "form-token".to_owned(),
                                    title: title.to_owned(),
                                    minutes,
                                    codes,
                                    has_key: codes,
                                    has_passkey: passkeys,
                                    passkeys_unavailable: None,
                                }
                            }
                        }
                    }
                    PortalRequest::Account { session } if session == "token" => {
                        account(codes, passkeys)
                    }
                    PortalRequest::ConfirmCode {
                        session,
                        csrf,
                        code,
                        ..
                    } if session == "token" && csrf == "form-token" => match code.as_str() {
                        "000000" => PortalResponse::Locked { retry_after: 60 },
                        code => done(code == "123456", "that code did not match"),
                    },
                    PortalRequest::ConfirmPasskeyBegin { session, csrf, .. }
                        if session == "token" && csrf == "form-token" =>
                    {
                        PortalResponse::PasskeyOptions {
                            options: "{\"publicKey\":{}}".to_owned(),
                            pending: None,
                        }
                    }
                    PortalRequest::ConfirmPasskey {
                        session,
                        csrf,
                        credential,
                        ..
                    } if session == "token" && csrf == "form-token" => {
                        done(credential == "good", "that passkey did not match")
                    }
                    PortalRequest::SignInProviders => PortalResponse::SignInProviders {
                        providers: Vec::new(),
                        directories: Vec::new(),
                        password_form: true,
                    },
                    PortalRequest::Whoami { session } if session == "token" => {
                        PortalResponse::User {
                            user: "sam".to_owned(),
                            scope: PortalScope::Full,
                            csrf: "form-token".to_owned(),
                            expires: u64::MAX,
                        }
                    }
                    PortalRequest::Ssh { session, visit, .. }
                    | PortalRequest::Vnc { session, visit, .. }
                    | PortalRequest::Rdp { session, visit, .. }
                    | PortalRequest::Files { session, visit, .. }
                        if session == "token" && visit == Visit::Opening =>
                    {
                        PortalResponse::Confirm
                    }
                    _other => PortalResponse::Denied,
                };
                Ok(Reply::Portal { response })
            })
        })
    }

    /// The portal on a port of its own, over [`helper`].
    async fn portal(codes: bool, passkeys: bool) -> u16 {
        let app = App {
            apps_origin: Some(APPS.to_owned()),
            ..testing::app(helper(codes, passkeys))
        };
        testing::serve(portal_router(app)).await
    }

    const SIGNED_IN: (&str, &str) = ("cookie", "__Host-ocportal=token");

    /// What GET `path` returns to the browser with `cookie`: the status, the
    /// Location header, if any, and the body.
    async fn shown(
        port: u16,
        path: &str,
        cookie: (&str, &str),
    ) -> (StatusCode, Vec<String>, String) {
        let request = testing::request(port, "GET", path, &[cookie], "");
        let response = testing::send(port, request).await;
        let status = response.status();
        let location = testing::all(response.headers(), "location");
        (status, location, testing::body_of(response).await)
    }

    /// What the form `body` returns at `path`, as [`shown`] has it.
    async fn sent(
        port: u16,
        path: &str,
        body: &'static str,
        cookie: (&str, &str),
    ) -> (StatusCode, Vec<String>, String) {
        let origin = format!("http://localhost:{port}");
        let pairs = [
            cookie,
            ("origin", origin.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ];
        let request = testing::request(port, "POST", path, &pairs, body);
        let response = testing::send(port, request).await;
        let status = response.status();
        let location = testing::all(response.headers(), "location");
        (status, location, testing::body_of(response).await)
    }

    #[test]
    fn the_page_asks_for_what_the_user_has() {
        testing::run(async {
            let wiki = address("/apps/wiki/?a=1");
            let both = portal(true, true).await;
            let (status, _, body) = shown(both, &wiki, SIGNED_IN).await;
            assert_eq!(status, StatusCode::OK);
            for part in [
                "Wiki &#60;1&#62;",
                "Signed in as sam",
                "data-csrf=\"form-token\" data-to=\"/apps/wiki/?a=1\"",
                "name=\"to\" value=\"/apps/wiki/?a=1\"",
                "Confirm it is you to open this app.",
                "Asks again 1 h 30 min after you last use the app.",
                "<a href=\"/\">Back to your apps</a>",
            ] {
                assert!(body.contains(part), "{part} is not in {body}");
            }
            let (_, _, body) = shown(portal(true, false).await, &wiki, SIGNED_IN).await;
            assert!(body.contains("name=\"code\"") && !body.contains("data-passkey-sign-in"));
            let (_, _, body) = shown(portal(false, true).await, &wiki, SIGNED_IN).await;
            assert!(!body.contains("name=\"code\"") && body.contains("data-passkey-sign-in"));
            let (_, _, body) = shown(portal(false, false).await, &wiki, SIGNED_IN).await;
            assert!(body.contains("This app needs a passkey. Add one on your Account page."));
            assert!(body.contains("href=\"/account\"") && !body.contains("name=\"code\""));
        });
    }

    #[test]
    fn the_account_page_leads_here_only_for_a_user_with_a_passkey_or_key() {
        testing::run(async {
            let link = "<a href=\"/confirm?to=%2Faccount\">Confirm it is you</a> before you ";
            for (codes, passkeys, confirms) in [
                (true, true, true),
                (true, false, true),
                (false, true, true),
                (false, false, false),
            ] {
                let port = portal(codes, passkeys).await;
                let (status, _, body) = shown(port, ACCOUNT_PATH, SIGNED_IN).await;
                assert_eq!(status, StatusCode::OK);
                let ways =
                    [link, "Sign out and sign in again"].map(|way| body.matches(way).count());
                let expected = if confirms { [3, 0] } else { [0, 3] };
                assert_eq!(ways, expected, "{codes}, {passkeys}: {body}");
            }
        });
    }

    #[test]
    fn a_user_confirms_for_their_account_and_goes_back_to_it() {
        testing::run(async {
            let port = portal(true, true).await;
            let (status, _, body) = shown(port, &address(ACCOUNT_PATH), SIGNED_IN).await;
            assert_eq!(status, StatusCode::OK);
            for part in [
                "Your account",
                "Confirm it is you to change how you sign in.",
                "Good for 10 min.",
                "name=\"to\" value=\"/account\"",
                "<a href=\"/account\">Back to your account</a>",
            ] {
                assert!(body.contains(part), "{part} is not in {body}");
            }
            let form = "csrf=form-token&to=%2Faccount&code=123456";
            let (status, location, _) = sent(port, PATH, form, SIGNED_IN).await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            assert_eq!(location, ["/account"]);
            let form = "csrf=form-token&to=%2Faccount&credential=good";
            let (_, _, body) = sent(port, "/confirm/passkey", form, SIGNED_IN).await;
            assert!(body.contains("\"next\":\"/account\""), "{body}");
        });
    }

    #[test]
    fn a_browser_with_nothing_to_confirm_goes_where_it_belongs() {
        testing::run(async {
            let port = portal(true, true).await;
            let signed_out = ("cookie", "other=1");
            let (status, location, _) = shown(port, &address("/apps/wiki/"), signed_out).await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            assert_eq!(location, ["/login"]);
            let ended = ("cookie", "__Host-ocportal=ended");
            let (_, location, _) = shown(port, &address("/ssh/box/"), ended).await;
            assert_eq!(location, ["/login"]);
            for path in [
                "/confirm",
                "/confirm?to=https%3A%2F%2Fevil.example%2F",
                &address("/apps/theirs/"),
            ] {
                let (status, _, _) = shown(port, path, SIGNED_IN).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
            }
            let (status, _, body) = shown(port, &address("/apps/open/x"), SIGNED_IN).await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains("0;url=https://vpn.example.com:8448/apps/open/x"));
            let (_, location, _) = shown(port, &address("/oidc/resume"), SIGNED_IN).await;
            assert_eq!(location, ["/oidc/resume"]);
        });
    }

    #[test]
    fn a_page_at_a_host_that_needs_it_leads_here() {
        testing::run(async {
            let port = portal(true, true).await;
            for kind in ["ssh", "vnc", "rdp", "files"] {
                let path = format!("/{kind}/box/");
                let (status, location, _) = shown(port, &path, SIGNED_IN).await;
                assert_eq!(status, StatusCode::SEE_OTHER, "{kind}");
                assert_eq!(location, [address(&path)], "{kind}");
            }
            for path in ["/ssh/box/socket", "/files/box/socket"] {
                let page = testing::frames(port, path, SIGNED_IN, &[]).await;
                assert_eq!(page[0], (1, br#"{"type":"confirm"}"#.to_vec()), "{path}");
                assert_eq!(page[1].0, 8, "{path}");
            }
            let viewer = testing::frames(port, "/vnc/box/socket", SIGNED_IN, &[]).await;
            assert_eq!(viewer[0].0, 8);
            assert_eq!(viewer[0].1[..2], 4002_u16.to_be_bytes());
            let request =
                RDCleanPathPdu::new_request(vec![1], "portal".to_owned(), String::new(), None)
                    .unwrap()
                    .to_der()
                    .unwrap();
            let desktop = testing::frames(port, "/rdp/box/socket", SIGNED_IN, &request).await;
            let reply = RDCleanPathPdu::from_der(&desktop[0].1).unwrap();
            assert_eq!(reply.error.unwrap().error_code, 0x4003);
            assert_eq!(desktop[1].0, 8);
        });
    }

    #[test]
    fn a_code_opens_the_app_and_a_wrong_one_shows_the_page_again() {
        testing::run(async {
            let port = portal(true, true).await;
            let (status, _, body) = sent(
                port,
                PATH,
                "csrf=form-token&to=%2Fapps%2Fwiki%2F%3Fa%3D1&code=123456",
                SIGNED_IN,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains("0;url=https://vpn.example.com:8448/apps/wiki/?a=1"));
            let (status, location, _) = sent(
                port,
                PATH,
                "csrf=form-token&to=%2Fssh%2Fbox%2F&code=123456",
                SIGNED_IN,
            )
            .await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            assert_eq!(location, ["/ssh/box/"]);
            let (status, _, body) = sent(
                port,
                PATH,
                "csrf=form-token&to=%2Fssh%2Fbox%2F&code=1",
                SIGNED_IN,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains("That code did not match."));
            assert!(body.contains("name=\"to\" value=\"/ssh/box/\""));
            let (_, _, body) = sent(
                port,
                PATH,
                "csrf=form-token&to=%2Fssh%2Fbox%2F&code=000000",
                SIGNED_IN,
            )
            .await;
            assert!(body.contains("Too many failed sign-ins. Try again in 1 minute."));
            let (_, location, _) = sent(
                port,
                PATH,
                "csrf=other&to=%2Fssh%2Fbox%2F&code=123456",
                SIGNED_IN,
            )
            .await;
            assert_eq!(location, ["/login"]);
        });
    }

    #[test]
    fn a_passkey_tells_the_script_where_to_go() {
        testing::run(async {
            let port = portal(true, true).await;
            let start = "/confirm/passkey/start";
            let (status, _, body) = sent(
                port,
                start,
                "csrf=form-token&to=%2Fapps%2Fwiki%2F",
                SIGNED_IN,
            )
            .await;
            assert_eq!(
                (status, body.as_str()),
                (StatusCode::OK, "{\"publicKey\":{}}")
            );
            let (status, _, body) = sent(port, start, "csrf=form-token&to=%2F", SIGNED_IN).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(body.contains("Open the app again."));
            let finish = "/confirm/passkey";
            let (status, _, body) = sent(
                port,
                finish,
                "csrf=form-token&to=%2Fapps%2Fwiki%2F&credential=good",
                SIGNED_IN,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert!(body.contains("\"next\":\"https://vpn.example.com:8448/apps/wiki/\""));
            let (status, _, body) = sent(
                port,
                finish,
                "csrf=form-token&to=%2Frdp%2Fpc%2F&credential=bad",
                SIGNED_IN,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(body.contains("That passkey did not match."));
            let (status, _, _) = sent(
                port,
                finish,
                "csrf=form-token&to=%2Frdp%2Fpc%2F&credential=good",
                ("cookie", "other=1"),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        });
    }
}
