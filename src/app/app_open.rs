//! A browser's way from the portal to a web app at an address where it has
//! no portal session: a host name of the app's own, or the address the apps
//! share when that is not the portal's. A page of the portal's posts a code
//! to the web apps' port there, and the page it gets back sets a sign-in for
//! the app and goes on to it. The code is posted, since a service worker of
//! an app's may respond to any address the browser goes to there.

use axum::extract::FromRequest;
use axum::http::Uri;
use data_encoding::BASE64;

use super::apps_proxy::{climbs, no_app_here, prefix, unreachable, without_port};
use super::*;
use crate::webapps;

/// The paths the web apps' port keeps for its own pages at every host name,
/// none of which is requested from an app.
pub(super) const RESERVED: &str = "/__ocpanel/";

/// Where a browser enters an app, before the app's name.
const ENTRANCE: &str = "/__ocpanel/open/";

/// Where the portal's sign-in goes on to the app it was needed for.
pub(super) const RESUME_PATH: &str = "/open";

/// The cookie that keeps the way to an app while its user signs in.
const WAITING_COOKIE: &str = "__Host-ocportal-app";

/// The most bytes a cookie's name and value may have together for every
/// browser to keep it.
const MAX_COOKIE: usize = 4096;

const TITLE: &str = "Opening the app - OpenConnect VPN";
const HEADING: &str = "Opening the app";
const LABEL: &str = "Continue to the app";

/// The styles of the pages that have no files beside them.
pub(super) const STYLE: &str = "body{font:16px/1.5 system-ui,sans-serif;max-width:26rem;margin:20vh auto;\
                     padding:0 1rem;text-align:center}h1{font-size:1.25rem}";

/// What an address on the way to an app says in its query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub(super) struct Way {
    /// The page of the app: a path on the app's server, or what follows the
    /// app's own address; empty for the app's first page.
    #[serde(default)]
    to: String,
    /// Not empty once the browser arrived at the app without a good code.
    #[serde(default)]
    again: String,
}

impl Way {
    pub(super) fn to(page: &str) -> Way {
        Way {
            to: page.to_owned(),
            again: String::new(),
        }
    }

    /// The query with its question mark, or nothing for an app's first page.
    fn query(&self) -> String {
        let to = crate::oidcprovider::encode(&self.to);
        match (self.to.is_empty(), self.again.is_empty()) {
            (true, true) => String::new(),
            (false, true) => format!("?to={to}"),
            (true, false) => "?again=1".to_owned(),
            (false, false) => format!("?to={to}&again=1"),
        }
    }
}

/// The path on the portal that opens the app `name`.
pub(super) fn address(name: &str, way: &Way) -> String {
    format!("{RESUME_PATH}/{name}{}", way.query())
}

/// Where the portal's own page, requested at the host `named`, links the app
/// `name`: the app's path under `apps_origin` when it opens there and the
/// browser sends its portal session to that host, else the path on the portal
/// that opens it.
pub(super) fn link(name: &str, host: Option<&str>, apps_origin: &str, named: &str) -> String {
    let same_host = apps_origin
        .split_once("://")
        .is_some_and(|(_scheme, shared)| {
            without_port(shared).eq_ignore_ascii_case(without_port(named))
        });
    match host.is_none() && same_host {
        true => format!("{apps_origin}{}", prefix(name)),
        false => address(name, &Way::default()),
    }
}

/// The path the portal goes on at from a page of its own.
fn step(name: &str, way: &Way) -> String {
    format!("{RESUME_PATH}/{name}/continue{}", way.query())
}

/// The name of the app that `path` leads to, when it is one [`step`] makes.
pub(super) fn app_ahead(path: &str) -> Option<&str> {
    let (name, rest) = path
        .strip_prefix(RESUME_PATH)?
        .strip_prefix('/')?
        .split_once('/')?;
    let goes_on = rest == "continue" || rest.starts_with("continue?");
    let plain = path.bytes().all(|byte| byte.is_ascii_graphic());
    (goes_on && plain && webapps::is_path_name(name)).then_some(name)
}

/// `to` when it can be a page of an app, written as [`Way::to`] has it, and
/// the app's first page otherwise.
fn page_in_app(to: &str) -> &str {
    let path = match to.split_once('?') {
        Some((path, _query)) => path,
        None => to,
    };
    let fine = to.bytes().all(|byte| byte.is_ascii_graphic())
        && match to.starts_with('/') {
            true => !["//", "/\\", RESERVED]
                .iter()
                .any(|start| to.starts_with(start)),
            false => !climbs(path),
        };
    match fine {
        true => to,
        false => "",
    }
}

/// Where the app `name` opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Opens {
    pub(super) name: String,
    /// Its own host name; none when it opens at its path.
    pub(super) host: Option<String>,
    /// The path of its address on its own server.
    pub(super) base: String,
}

impl Opens {
    /// The origin it opens at, where the apps share `apps_origin`.
    fn origin(&self, apps_origin: &str) -> Result<String, String> {
        match &self.host {
            Some(host) => origin_at(apps_origin, host),
            None => Ok(apps_origin.to_owned()),
        }
    }

    /// The path and query of its page `to` at that origin. A page of its
    /// server outside its address has none at its path.
    fn page(&self, to: &str) -> String {
        let to = page_in_app(to);
        let below = match to.starts_with('/') {
            true => to
                .strip_prefix(self.base.as_str())
                .filter(|below| page_in_app(below) == *below),
            false => Some(to),
        };
        match (&self.host, below) {
            (Some(_), _) if to.starts_with('/') => to.to_owned(),
            (Some(_), Some(below)) => format!("{}{below}", self.base),
            (Some(_), None) => self.base.clone(),
            (None, Some(below)) => format!("{}{below}", prefix(&self.name)),
            (None, None) => prefix(&self.name),
        }
    }

    /// The whole address of its page `to`.
    pub(super) fn url(&self, apps_origin: &str, to: &str) -> Result<String, String> {
        Ok(format!("{}{}", self.origin(apps_origin)?, self.page(to)))
    }
}

/// The web apps' port's origin at `host`: the scheme and port are those of
/// `apps_origin`, the one the apps without a host name share.
pub(super) fn origin_at(apps_origin: &str, host: &str) -> Result<String, String> {
    let shared: Uri = apps_origin
        .parse()
        .map_err(|error| format!("{apps_origin} is not an origin: {error}"))?;
    match (shared.scheme_str(), shared.port()) {
        (Some(scheme), Some(port)) => Ok(format!("{scheme}://{host}:{port}")),
        (Some(scheme), None) => Ok(format!("{scheme}://{host}")),
        (None, _) => Err(format!("{apps_origin} names no scheme")),
    }
}

/// GET /open/{name}: opens the app `name` for a request with a portal
/// session. A browser that comes from another site leaves its session out, so
/// a page of the portal's own goes on from there.
pub(super) async fn begin(
    State(app): State<App>,
    Path(name): Path<String>,
    Query(way): Query<Way>,
    headers: HeaderMap,
) -> Response {
    if !webapps::is_path_name(&name) {
        return no_page();
    }
    match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => send_on(&app, &headers, session, &name, &way).await,
        Ok(None) => identity_pages::continue_page_titled(
            &app,
            TITLE,
            HEADING,
            &step(&name, &way),
            LABEL,
            &[],
        ),
        Err(error) => bad_request(&error),
    }
}

/// GET /open/{name}/continue: opens the app `name`, after a sign-in when the
/// browser has no portal session.
pub(super) async fn go_on(
    State(app): State<App>,
    Path(name): Path<String>,
    Query(way): Query<Way>,
    headers: HeaderMap,
) -> Response {
    if !webapps::is_path_name(&name) {
        return no_page();
    }
    match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => send_on(&app, &headers, session, &name, &way).await,
        Ok(None) => sign_in_first(&name, &way),
        Err(error) => bad_request(&error),
    }
}

/// GET /open: goes on to the app a sign-in was needed for, else home.
pub(super) async fn resume(headers: HeaderMap) -> Response {
    let next = match cookie(&headers, WAITING_COOKIE) {
        Ok(Some(path)) if app_ahead(&path).is_some() => path,
        Ok(Some(_) | None) => "/".to_owned(),
        Err(error) => return bad_request(&error),
    };
    let mut response = see_other_to(&next);
    response
        .headers_mut()
        .append(header::SET_COOKIE, waiting_cleared());
    response
}

/// Whether the browser signs in on its way to an app.
pub(super) fn is_waiting(headers: &HeaderMap) -> Result<bool, String> {
    Ok(cookie(headers, WAITING_COOKIE)?.is_some())
}

pub(super) fn waiting_cleared() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-ocportal-app=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

/// Sends the browser to the portal's sign-in, which then goes on to the app
/// `name`: to its first page when the way is too long for a cookie.
fn sign_in_first(name: &str, way: &Way) -> Response {
    let whole = step(name, &Way::to(&way.to));
    let path = match WAITING_COOKIE.len() + whole.len() < MAX_COOKIE {
        true => whole,
        false => step(name, &Way::default()),
    };
    match oidc_endpoints::pending_cookie(WAITING_COOKIE, &path) {
        Ok(cookie) => see_other("/login", &[cookie, oidc_endpoints::sso_cleared()]),
        Err(error) => failure(&error),
    }
}

/// The response to the portal session `session` on its way to the app
/// `name`: the page that takes it there with a code, or what is needed
/// first.
async fn send_on(
    app: &App,
    headers: &HeaderMap,
    session: String,
    name: &str,
    way: &Way,
) -> Response {
    let asked = PortalRequest::AppCode {
        session,
        name: name.to_owned(),
    };
    match portal_call(app, asked).await {
        Ok(PortalResponse::AppCode { host, base, code }) => {
            let opens = Opens {
                name: name.to_owned(),
                host,
                base,
            };
            code_page(app, &opens, way, code)
        }
        Ok(PortalResponse::Confirm) => see_other_to(&confirm_page::address(&step(name, way))),
        Ok(PortalResponse::Expired) => sign_in_first(name, way),
        Ok(PortalResponse::Unreachable { reason }) => unreachable(name, &reason),
        Ok(PortalResponse::Denied) => match portal_who(app, headers).await {
            Ok(Some(PortalWho {
                scope: PortalScope::Full,
                ..
            })) => no_page(),
            Ok(Some(_) | None) => see_other("/", &[]),
            Err(error) => failure(&error),
        },
        Ok(other) => failure(&format!(
            "the helper replied to a request for a web app's code with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "portal_open.html")]
struct CodePage {
    title: &'static str,
    page: PageLinks,
    heading: &'static str,
    label: &'static str,
    /// Where the form with the code is posted.
    action: String,
    code: String,
}

/// The portal's page that posts `code` to where the app opens. A sign-in page
/// of a proxy in front of the app may take the form first, so its policy lets
/// the form go to any site.
fn code_page(app: &App, opens: &Opens, way: &Way, code: String) -> Response {
    let Some(apps_origin) = &app.apps_origin else {
        return no_page();
    };
    let origin = match opens.origin(apps_origin) {
        Ok(origin) => origin,
        Err(error) => return failure(&error),
    };
    let way = Way {
        to: opens.page(&way.to),
        again: way.again.clone(),
    };
    let policy = CONTENT_SECURITY_POLICY.replace(
        "form-action 'self'",
        &format!("form-action {}:", app.scheme),
    );
    let policy = match HeaderValue::from_str(&policy) {
        Ok(policy) => policy,
        Err(error) => return failure(&format!("a page's policy is not a header value: {error}")),
    };
    let mut response = html(&CodePage {
        title: TITLE,
        page: app.links(),
        heading: HEADING,
        label: LABEL,
        action: format!("{origin}{ENTRANCE}{}{}", opens.name, way.query()),
        code,
    });
    let extensions = response.extensions_mut();
    extensions.insert(PagePolicy(policy));
    // Under the site's own policy the browser would send the form with
    // `Origin: null`, and the app's side checks that it is the portal's.
    extensions.insert(PageReferrer(HeaderValue::from_static("strict-origin")));
    response
}

/// Any request under [`RESERVED`] at the address the apps share.
pub(super) async fn shared_page(State(app): State<App>, request: Request) -> Response {
    own_page(&app, None, request).await
}

/// The page of the port's own that `request` is for, at the host name `host`
/// or at the address the apps share.
pub(super) async fn own_page(app: &App, host: Option<&str>, request: Request) -> Response {
    let name = match request.uri().path().strip_prefix(ENTRANCE) {
        Some(name) if webapps::is_path_name(name) => name.to_owned(),
        Some(_) | None => return no_page(),
    };
    let way = match Query::<Way>::try_from_uri(request.uri()) {
        Ok(Query(way)) => way,
        Err(error) => return bad_request(&error.to_string()),
    };
    match *request.method() {
        Method::POST => enter(app, host, &name, &way, request).await,
        Method::GET | Method::HEAD => back(app, host, &name, &way),
        _ => {
            let mut response = plain(
                StatusCode::METHOD_NOT_ALLOWED,
                "This page takes only GET and POST requests.",
            );
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD, POST"));
            response
        }
    }
}

/// The form of [`CodePage`].
#[derive(Deserialize)]
struct Entering {
    code: String,
}

/// Turns the code the portal's page posted into the browser's sign-in here.
async fn enter(app: &App, host: Option<&str>, name: &str, way: &Way, request: Request) -> Response {
    let from_portal = match header_text(request.headers(), &header::ORIGIN) {
        Ok(origin) => origin.is_some_and(|origin| {
            app.portal_origins
                .iter()
                .any(|portal| origin.eq_ignore_ascii_case(portal))
        }),
        Err(error) => return bad_request(&error),
    };
    if !from_portal {
        return plain(
            StatusCode::FORBIDDEN,
            "Web apps open from the portal's own pages.",
        );
    }
    let code = match Form::<Entering>::from_request(request, &()).await {
        Ok(Form(entering)) => entering.code,
        Err(error) => return bad_request(&error.to_string()),
    };
    let asked = PortalRequest::AppEnter {
        host: host.map(str::to_owned),
        code,
    };
    match portal_call(app, asked).await {
        Ok(PortalResponse::AppToken { token }) => entered(host, name, way, &token),
        Ok(PortalResponse::Denied) => back(app, host, name, way),
        Ok(PortalResponse::NoApp) => no_app_here(app),
        Ok(other) => failure(&format!(
            "the helper replied to a web app's code with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The page that gives the browser its sign-in `token` and goes on to the
/// app. The cookie is SameSite=Lax, so that a link on another site opens the
/// app too.
fn entered(host: Option<&str>, name: &str, way: &Way, token: &str) -> Response {
    let cookie = match HeaderValue::from_str(&format!(
        "{APP_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Lax"
    )) {
        Ok(cookie) => cookie,
        Err(error) => {
            return failure(&format!(
                "the {APP_COOKIE} cookie could not be set: {error}"
            ));
        }
    };
    let mut response = render(
        StatusCode::OK,
        &OwnPage {
            title: TITLE,
            style: STYLE,
            heading: HEADING,
            text: None,
            next: page_here(host, name, &way.to),
            label: LABEL,
            goes_on: true,
        },
    );
    response.headers_mut().append(header::SET_COOKIE, cookie);
    response
}

/// `to`, a path and query the portal's page named, when it is one of the app
/// `name` at this address, and the first page here otherwise.
fn page_here(host: Option<&str>, name: &str, to: &str) -> String {
    let to = page_in_app(to);
    let (first, fine) = match host {
        Some(_) => ("/".to_owned(), to.starts_with('/')),
        None => {
            let first = prefix(name);
            let fine = to
                .strip_prefix(first.as_str())
                .is_some_and(|below| page_in_app(below) == below);
            (first, fine)
        }
    };
    match fine {
        true => to.to_owned(),
        false => first,
    }
}

/// Sends a browser that arrived without a good code back to the portal for
/// one: a proxy's sign-in page takes the form with it, and a code lasts a
/// minute. The second time the user goes on, not the browser.
fn back(app: &App, host: Option<&str>, name: &str, way: &Way) -> Response {
    let Some(portal) = &app.portal_origin else {
        return no_page();
    };
    let page = match host {
        Some(_) => Some(way.to.as_str()),
        None => way.to.strip_prefix(prefix(name).as_str()),
    };
    let to = match page {
        Some(page) => page_in_app(page),
        None => "",
    };
    match way.again.is_empty() {
        true => {
            let again = Way {
                again: "1".to_owned(),
                ..Way::to(to)
            };
            see_other_to(&format!("{portal}{}", address(name, &again)))
        }
        false => open_again(portal, name, to, "The sign-in to this app did not finish."),
    }
}

/// The page with a link to the portal that opens the page `to` of the app
/// `name`, for a browser that cannot go on by itself, for the reason `text`.
fn open_again(portal: &str, name: &str, to: &str, text: &str) -> Response {
    render(
        StatusCode::FORBIDDEN,
        &OwnPage {
            title: "Open the app again - OpenConnect VPN",
            style: STYLE,
            heading: "Open the app again",
            text: Some(text.to_owned()),
            next: format!("{portal}{}", address(name, &Way::to(to))),
            label: "Open the app",
            goes_on: false,
        },
    )
}

/// The response to a request at `host` that opens the page `to` of the app
/// `name` and has no sign-in: the portal, which gives it one. A browser that
/// comes here from [`entered`]'s page did not keep the cookie it was given.
pub(super) fn to_portal(
    app: &App,
    headers: &HeaderMap,
    host: &str,
    name: &str,
    to: &str,
) -> Response {
    let Some(portal) = &app.portal_origin else {
        return no_page();
    };
    let refuses_cookies = app_headers::cookie_sent(headers, APP_COOKIE).is_none()
        && headers
            .get(header::REFERER)
            .is_some_and(|referer| left_entrance(&String::from_utf8_lossy(referer.as_bytes())));
    match refuses_cookies {
        true => open_again(
            portal,
            name,
            to,
            &format!(
                "Your browser did not keep the sign-in to this app. Allow cookies for {host} first."
            ),
        ),
        false => see_other_to(&format!("{portal}{}", address(name, &Way::to(to)))),
    }
}

/// Whether the page at `referer` is where a browser enters an app.
fn left_entrance(referer: &str) -> bool {
    referer
        .split_once("://")
        .and_then(|(_scheme, rest)| rest.find('/').map(|at| &rest[at..]))
        .is_some_and(|path| path.starts_with(ENTRANCE))
}

/// A page whole in itself, for a port or an address that serves no files.
#[derive(Template)]
#[template(path = "app_entrance.html")]
pub(super) struct OwnPage {
    pub(super) title: &'static str,
    pub(super) style: &'static str,
    pub(super) heading: &'static str,
    pub(super) text: Option<String>,
    /// Where its link leads, and its words.
    pub(super) next: String,
    pub(super) label: &'static str,
    /// Whether the browser goes there by itself.
    pub(super) goes_on: bool,
}

/// `page` as a response with a policy that lets nothing load but its styles.
pub(super) fn render(status: StatusCode, page: &OwnPage) -> Response {
    let hash = BASE64.encode(&crate::secret::digest(page.style));
    let policy = format!(
        "default-src 'none'; style-src 'sha256-{hash}'; form-action 'none'; \
         frame-ancestors 'none'; base-uri 'none'"
    );
    let policy = match HeaderValue::from_str(&policy) {
        Ok(policy) => policy,
        Err(error) => return failure(&format!("a page's policy is not a header value: {error}")),
    };
    let mut response = html(page);
    if response.status() == StatusCode::OK {
        *response.status_mut() = status;
    }
    response.extensions_mut().insert(PagePolicy(policy));
    response
}

#[cfg(test)]
mod tests {
    use super::super::testing;
    use super::*;
    use crate::client::PendingReply;

    /// The host name the test helper's app `wiki` opens at. Its app `nas`
    /// opens at its path.
    const HOST: &str = "wiki.apps.example.com";

    const APPS: &str = "https://vpn.example.com:8448";

    /// The origin of the portal's pages in [`testing::app`].
    const PORTAL: &str = "http://localhost:1";

    #[test]
    fn a_way_is_written_into_an_address_and_read_back() {
        let again = |to: &str| Way {
            again: "1".to_owned(),
            ..Way::to(to)
        };
        for (way, query) in [
            (Way::default(), ""),
            (Way::to("a%20b?q=1&r=2"), "?to=a%2520b%3Fq%3D1%26r%3D2"),
            (again(""), "?again=1"),
            (again("/docs/"), "?to=%2Fdocs%2F&again=1"),
        ] {
            let address = address("wiki", &way);
            assert_eq!(address, format!("/open/wiki{query}"));
            let Query(read) = Query::<Way>::try_from_uri(&address.parse().unwrap()).unwrap();
            assert_eq!(read, way);
            let step = step("wiki", &way);
            assert_eq!(step, format!("/open/wiki/continue{query}"));
            assert_eq!(app_ahead(&step), Some("wiki"));
        }
    }

    #[test]
    fn only_a_page_of_the_app_s_server_is_opened() {
        for fine in ["", "a/b?q=../c", "/", "/docs/a?q=1", "/a//b", "a..b/c"] {
            assert_eq!(page_in_app(fine), fine, "{fine}");
        }
        for other in [
            "//evil.example/",
            "/\\evil.example/",
            "/__ocpanel/open/wiki",
            "../secret",
            "a/%2e%2E/b",
            "a b",
            "a\r\nb",
            "caf\u{e9}",
        ] {
            assert_eq!(page_in_app(other), "", "{other}");
        }
    }

    #[test]
    fn a_page_has_its_address_at_the_app_s_host_name_or_under_its_path() {
        let opens = |host: Option<&str>| Opens {
            name: "wiki".to_owned(),
            host: host.map(str::to_owned),
            base: "/docs/".to_owned(),
        };
        let (at_host, at_path) = (opens(Some(HOST)), opens(None));
        for (to, of_host, of_path) in [
            ("", "/docs/", "/apps/wiki/"),
            ("a?q=1", "/docs/a?q=1", "/apps/wiki/a?q=1"),
            ("/docs/a?q=1", "/docs/a?q=1", "/apps/wiki/a?q=1"),
            ("/other", "/other", "/apps/wiki/"),
            ("/docs/../secret", "/docs/../secret", "/apps/wiki/"),
            ("//evil.example/", "/docs/", "/apps/wiki/"),
            ("../secret", "/docs/", "/apps/wiki/"),
        ] {
            assert_eq!(
                at_host.url(APPS, to).unwrap(),
                format!("https://{HOST}:8448{of_host}"),
                "{to}"
            );
            assert_eq!(
                at_path.url(APPS, to).unwrap(),
                format!("{APPS}{of_path}"),
                "{to}"
            );
        }
        assert_eq!(
            origin_at("https://apps.example.com", HOST).unwrap(),
            format!("https://{HOST}")
        );
        let error = origin_at("apps.example.com", HOST).unwrap_err();
        assert!(error.contains("names no scheme"), "{error}");
    }

    #[test]
    fn the_portal_links_an_app_s_path_where_the_browser_sends_its_session() {
        let to = |host: Option<&str>, apps_origin: &str, named: &str| {
            link("wiki", host, apps_origin, named)
        };
        for named in ["vpn.example.com:8444", "VPN.example.com"] {
            assert_eq!(to(None, APPS, named), format!("{APPS}/apps/wiki/"));
            assert_eq!(to(Some(HOST), APPS, named), "/open/wiki");
        }
        assert_eq!(
            to(None, "https://[fd00::5]:8448", "[fd00::5]:8444"),
            "https://[fd00::5]:8448/apps/wiki/"
        );
        assert_eq!(
            to(None, "https://apps.example.com", "vpn.example.com"),
            "/open/wiki"
        );
    }

    #[test]
    fn a_browser_goes_on_to_a_page_of_the_app_or_to_its_first() {
        for (host, to, page) in [
            (Some(HOST), "/docs/a?q=1", "/docs/a?q=1"),
            (Some(HOST), "docs/", "/"),
            (Some(HOST), "//evil.example/", "/"),
            (Some(HOST), "", "/"),
            (None, "/apps/wiki/a?q=1", "/apps/wiki/a?q=1"),
            (None, "/apps/nas/", "/apps/wiki/"),
            (None, "/apps/wiki/../nas/", "/apps/wiki/"),
            (None, "", "/apps/wiki/"),
        ] {
            assert_eq!(page_here(host, "wiki", to), page, "{to}");
        }
    }

    #[test]
    fn a_referer_shows_whether_a_browser_just_entered_an_app() {
        for (referer, entered) in [
            (
                "https://wiki.apps.example.com:8448/__ocpanel/open/wiki?to=%2F",
                true,
            ),
            (
                "https://wiki.apps.example.com/docs/__ocpanel/open/wiki",
                false,
            ),
            ("https://wiki.apps.example.com", false),
            ("/__ocpanel/open/wiki", false),
        ] {
            assert_eq!(left_entrance(referer), entered, "{referer}");
        }
    }

    #[test]
    fn a_sign_in_leads_to_what_the_browser_waits_for() {
        let landing = |cookies: &'static str| {
            let headers =
                HeaderMap::from_iter([(header::COOKIE, HeaderValue::from_static(cookies))]);
            oidc_endpoints::landing(&headers).unwrap()
        };
        assert_eq!(landing("other=1"), "/");
        assert_eq!(
            landing("__Host-ocportal-app=/open/wiki/continue"),
            RESUME_PATH
        );
        assert_eq!(
            landing("__Host-ocportal-app=/open/wiki/continue; __Host-ocportal-sso=x"),
            "/oidc/resume"
        );
    }

    /// A helper whose session `token` may open `wiki`, at [`HOST`], and
    /// `nas`, at its path, and gets the code `good` for either.
    fn helper() -> Helper {
        Helper::new(|request| -> PendingReply {
            Box::pin(async move {
                let Call::Portal { request } = request else {
                    return Err(format!("the test helper got {request:?}"));
                };
                let code = |host: Option<&str>, base: &str| PortalResponse::AppCode {
                    host: host.map(str::to_owned),
                    base: base.to_owned(),
                    code: "good".to_owned(),
                };
                let response = match request {
                    PortalRequest::AppCode { session, name } => {
                        match (session.as_str(), name.as_str()) {
                            ("token", "wiki") => code(Some(HOST), "/docs/"),
                            ("token", "nas") => code(None, "/"),
                            ("token", "closed") => PortalResponse::Unreachable {
                                reason: "it opens at 09:00".to_owned(),
                            },
                            ("token" | "enrolling", _) => PortalResponse::Denied,
                            ("unconfirmed", _) => PortalResponse::Confirm,
                            (_ended, _) => PortalResponse::Expired,
                        }
                    }
                    PortalRequest::AppEnter { host, code } => {
                        match (host.as_deref(), code.as_str()) {
                            (Some(HOST) | None, "good") => PortalResponse::AppToken {
                                token: "app-token".to_owned(),
                            },
                            (Some(HOST) | None, _) => PortalResponse::Denied,
                            (Some(_), _) => PortalResponse::NoApp,
                        }
                    }
                    PortalRequest::Whoami { session } => PortalResponse::User {
                        user: "sam".to_owned(),
                        scope: match session.as_str() {
                            "token" => PortalScope::Full,
                            _enrolling => PortalScope::EnrollKey,
                        },
                        csrf: "form-token".to_owned(),
                        expires: u64::MAX,
                    },
                    other => return Err(format!("the test helper got {other:?}")),
                };
                Ok(Reply::Portal { response })
            })
        })
    }

    /// The portal and the web apps' port over [`helper`], each on a port of
    /// its own.
    async fn sites() -> (u16, u16) {
        let app = App {
            apps_origin: Some("http://localhost:2".to_owned()),
            ..testing::app(helper())
        };
        let portal = testing::serve(portal_router(app.clone())).await;
        let apps = testing::serve(apps_router(app)).await;
        (portal, apps)
    }

    /// A response whose body has been read.
    struct Got {
        status: StatusCode,
        headers: HeaderMap,
        body: String,
    }

    impl Got {
        fn all(&self, name: &str) -> Vec<String> {
            testing::all(&self.headers, name)
        }
    }

    async fn sent(
        port: u16,
        method: &str,
        path: &str,
        pairs: &[(&str, &str)],
        body: &'static str,
    ) -> Got {
        let request = testing::request(port, method, path, pairs, body);
        let response = testing::send(port, request).await;
        Got {
            status: response.status(),
            headers: response.headers().clone(),
            body: testing::body_of(response).await,
        }
    }

    /// What the form `body`, sent by a page of the portal's, gets at `path`
    /// of the host `host`.
    async fn entering(port: u16, host: &str, path: &str, body: &'static str) -> Got {
        let pairs = [("host", host), ("origin", PORTAL), FORM];
        sent(port, "POST", path, &pairs, body).await
    }

    const FORM: (&str, &str) = ("content-type", "application/x-www-form-urlencoded");

    #[test]
    fn a_signed_in_browser_gets_a_page_that_posts_a_code_to_the_app() {
        testing::run(async {
            let (portal, _apps) = sites().await;
            for (path, action) in [
                (
                    "/open/wiki",
                    "http://wiki.apps.example.com:2/__ocpanel/open/wiki?to=%2Fdocs%2F",
                ),
                (
                    "/open/wiki/continue?to=a%3Fq%3D1",
                    "http://wiki.apps.example.com:2/__ocpanel/open/wiki?to=%2Fdocs%2Fa%3Fq%3D1",
                ),
                (
                    "/open/nas?to=a&again=1",
                    "http://localhost:2/__ocpanel/open/nas?to=%2Fapps%2Fnas%2Fa&#38;again=1",
                ),
            ] {
                let signed_in = [("cookie", "__Host-ocportal=token")];
                let page = sent(portal, "GET", path, &signed_in, "").await;
                assert_eq!(page.status, StatusCode::OK, "{path}");
                for part in [
                    &format!("method=\"post\" action=\"{action}\" data-submit-on-load"),
                    "name=\"code\" value=\"good\"",
                ] {
                    assert!(page.body.contains(part), "{part} is not in {}", page.body);
                }
                assert_eq!(page.all("referrer-policy"), ["strict-origin"]);
                let policy = page.all("content-security-policy").concat();
                assert!(policy.contains("form-action http:"), "{policy}");
                assert!(!policy.contains("form-action 'self'"), "{policy}");
            }
        });
    }

    #[test]
    fn a_browser_without_a_session_signs_in_on_its_way_to_the_app() {
        testing::run(async {
            let (portal, _apps) = sites().await;
            let from_elsewhere = sent(portal, "GET", "/open/wiki?to=a", &[], "").await;
            assert_eq!(from_elsewhere.status, StatusCode::OK);
            assert!(
                from_elsewhere
                    .body
                    .contains("0;url=/open/wiki/continue?to=a"),
                "{}",
                from_elsewhere.body
            );
            let ended = [("cookie", "__Host-ocportal=ended")];
            let long = format!("/open/wiki/continue?to={}", "a".repeat(MAX_COOKIE));
            for (path, pairs, waiting) in [
                (
                    "/open/wiki/continue?to=a",
                    &[][..],
                    "/open/wiki/continue?to=a",
                ),
                (
                    "/open/wiki/continue?to=a",
                    &ended,
                    "/open/wiki/continue?to=a",
                ),
                (
                    "/open/wiki?to=a&again=1",
                    &ended,
                    "/open/wiki/continue?to=a",
                ),
                (&long, &[], "/open/wiki/continue"),
            ] {
                let first = sent(portal, "GET", path, pairs, "").await;
                assert_eq!(first.status, StatusCode::SEE_OTHER);
                assert_eq!(first.all("location"), ["/login"]);
                let cookies = first.all("set-cookie");
                assert_eq!(
                    cookies[0],
                    format!(
                        "__Host-ocportal-app={waiting}; Path=/; Secure; HttpOnly; \
                         SameSite=Strict; Max-Age=600"
                    )
                );
                assert!(
                    cookies[1].starts_with("__Host-ocportal-sso=; "),
                    "{cookies:?}"
                );
            }
        });
    }

    #[test]
    fn a_sign_in_goes_on_to_the_app_it_was_needed_for_and_nowhere_else() {
        testing::run(async {
            let (portal, _apps) = sites().await;
            for (cookie, next) in [
                (
                    "__Host-ocportal-app=/open/wiki/continue?to=a",
                    "/open/wiki/continue?to=a",
                ),
                ("__Host-ocportal-app=/open/wiki", "/"),
                ("__Host-ocportal-app=https://evil.example/", "/"),
                ("__Host-ocportal-app=//evil.example/open/wiki/continue", "/"),
                ("other=1", "/"),
            ] {
                let on = sent(portal, "GET", "/open", &[("cookie", cookie)], "").await;
                assert_eq!(on.status, StatusCode::SEE_OTHER);
                assert_eq!(on.all("location"), [next], "{cookie}");
                assert_eq!(
                    on.all("set-cookie"),
                    [
                        "__Host-ocportal-app=; Path=/; Secure; HttpOnly; SameSite=Strict; \
                      Max-Age=0"
                    ]
                );
            }
        });
    }

    #[test]
    fn what_a_user_needs_first_comes_before_the_app() {
        testing::run(async {
            let (portal, _apps) = sites().await;
            for (session, path, status, location) in [
                (
                    "unconfirmed",
                    "/open/wiki?to=a",
                    StatusCode::SEE_OTHER,
                    &["/confirm?to=%2Fopen%2Fwiki%2Fcontinue%3Fto%3Da"][..],
                ),
                ("enrolling", "/open/wiki", StatusCode::SEE_OTHER, &["/"]),
                ("token", "/open/closed", StatusCode::BAD_GATEWAY, &[]),
                ("token", "/open/theirs", StatusCode::NOT_FOUND, &[]),
                ("token", "/open/Wiki", StatusCode::NOT_FOUND, &[]),
                ("token", "/open/-x/continue", StatusCode::NOT_FOUND, &[]),
            ] {
                let cookie = format!("__Host-ocportal={session}");
                let got = sent(portal, "GET", path, &[("cookie", &cookie)], "").await;
                assert_eq!(got.status, status, "{path}");
                assert_eq!(got.all("location"), location, "{path}");
                assert!(!got.body.contains("good"), "{path}: {}", got.body);
                assert_eq!(
                    got.body.contains("it opens at 09:00"),
                    path == "/open/closed",
                    "{}",
                    got.body
                );
            }
        });
    }

    #[test]
    fn a_code_from_the_portal_becomes_a_sign_in_at_the_app() {
        testing::run(async {
            let (_portal, apps) = sites().await;
            for (host, path, next) in [
                (
                    HOST,
                    "/__ocpanel/open/wiki?to=%2Fdocs%2Fa%3Fq%3D1",
                    "/docs/a?q=1",
                ),
                (HOST, "/__ocpanel/open/wiki", "/"),
                (
                    "localhost",
                    "/__ocpanel/open/nas?to=%2Fapps%2Fnas%2Fa",
                    "/apps/nas/a",
                ),
                (
                    "localhost",
                    "/__ocpanel/open/nas?to=%2Fapps%2Fwiki%2F",
                    "/apps/nas/",
                ),
            ] {
                let entered = entering(apps, host, path, "code=good").await;
                assert_eq!(entered.status, StatusCode::OK, "{path}");
                assert_eq!(
                    entered.all("set-cookie"),
                    ["__Host-ocapp=app-token; Path=/; Secure; HttpOnly; SameSite=Lax"]
                );
                let on = format!("content=\"0;url={next}\"");
                assert!(
                    entered.body.contains(&on),
                    "{on} is not in {}",
                    entered.body
                );
                let policy = entered.all("content-security-policy").concat();
                assert!(
                    policy.starts_with("default-src 'none'; style-src 'sha256-"),
                    "{policy}"
                );
            }
        });
    }

    #[test]
    fn a_browser_without_a_good_code_gets_a_new_one_once_by_itself() {
        testing::run(async {
            let (_portal, apps) = sites().await;
            for (host, entrance, way) in [
                (HOST, "wiki?to=%2Fdocs%2F", "wiki?to=%2Fdocs%2F"),
                ("localhost", "nas?to=%2Fapps%2Fnas%2Fa", "nas?to=a"),
            ] {
                let path = format!("/__ocpanel/open/{entrance}");
                let pairs = [("host", host)];
                for got in [
                    entering(apps, host, &path, "code=stale").await,
                    sent(apps, "GET", &path, &pairs, "").await,
                ] {
                    assert_eq!(got.status, StatusCode::SEE_OTHER, "{path}");
                    assert_eq!(
                        got.all("location"),
                        [format!("{PORTAL}/open/{way}&again=1")]
                    );
                    assert!(got.all("set-cookie").is_empty());
                }
                let second = entering(apps, host, &format!("{path}&again=1"), "code=stale").await;
                assert_eq!(second.status, StatusCode::FORBIDDEN, "{path}");
                for part in [
                    "The sign-in to this app did not finish.",
                    &format!("<a href=\"{PORTAL}/open/{way}\">Open the app</a>"),
                ] {
                    assert!(
                        second.body.contains(part),
                        "{part} is not in {}",
                        second.body
                    );
                }
                assert!(!second.body.contains("http-equiv"), "{}", second.body);
            }
        });
    }

    #[test]
    fn only_the_portal_s_own_pages_take_a_browser_into_an_app() {
        testing::run(async {
            let (_portal, apps) = sites().await;
            for host in [HOST, "localhost"] {
                for origin in [
                    &[][..],
                    &[("origin", "null")],
                    &[("origin", "https://evil.example")],
                    &[("origin", "http://localhost:2")],
                    &[("origin", "http://wiki.apps.example.com:2")],
                ] {
                    let pairs = [&[("host", host), FORM], origin].concat();
                    let path = "/__ocpanel/open/wiki";
                    let refused = sent(apps, "POST", path, &pairs, "code=good").await;
                    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{host} {origin:?}");
                    assert!(refused.all("set-cookie").is_empty());
                }
            }
        });
    }

    #[test]
    fn the_port_s_own_addresses_lead_to_no_app() {
        testing::run(async {
            let (_portal, apps) = sites().await;
            for host in [HOST, "localhost"] {
                for (method, path, status) in [
                    ("GET", "/__ocpanel/open/Wiki", StatusCode::NOT_FOUND),
                    ("GET", "/__ocpanel/other", StatusCode::NOT_FOUND),
                    (
                        "DELETE",
                        "/__ocpanel/open/wiki",
                        StatusCode::METHOD_NOT_ALLOWED,
                    ),
                ] {
                    let got = sent(apps, method, path, &[("host", host)], "").await;
                    assert_eq!(got.status, status, "{host} {method} {path}");
                }
                let nothing = entering(apps, host, "/__ocpanel/open/wiki", "other=1").await;
                assert_eq!(nothing.status, StatusCode::BAD_REQUEST, "{host}");
            }
            let nobody = "nobody.apps.example.com";
            let no_app = entering(apps, nobody, "/__ocpanel/open/wiki", "code=good").await;
            assert_eq!(no_app.status, StatusCode::MISDIRECTED_REQUEST);
            assert!(no_app.all("set-cookie").is_empty());
        });
    }
}
