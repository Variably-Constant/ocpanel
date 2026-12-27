//! The headers between a browser and a web app, as the web apps' port
//! rewrites them. An app under /apps/<name>/ has its redirects, links and
//! cookies moved under that prefix. An app at a host name of its own keeps
//! its paths and the names of its cookies. No app is ever sent a cookie of
//! the panel or the portal, or a user's Cloudflare Access token.

use std::net::IpAddr;

use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue, InvalidHeaderValue};

use super::{PERMISSIONS_POLICY, access_gate, app_open};
use crate::protocol::OpenApp;

/// The cookie prefix that requires a cookie to have the path /, away from its
/// app's prefix. The panel's and the portal's cookies have it; those of an
/// app under a prefix are renamed with `HOST_COOKIE_STAND_IN`.
const HOST_COOKIE: &str = "__Host-";

/// What the `__Host-` cookie of an app under a prefix is called in the
/// browser.
const HOST_COOKIE_STAND_IN: &str = "__Secure-ochost-";

/// How the names of the panel's, the portal's and the web apps' port's own
/// cookies begin.
const OWN_COOKIES: [&str; 3] = ["__Host-ocpanel", "__Host-ocportal", "__Host-ocapp"];

/// Headers that describe one connection or one hop's exchange, never
/// passed on.
const HOP_BY_HOP: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
    "expect",
];

/// Request headers with which a browser could pose as the proxy, or steer
/// an app's own routing past the path it requested; never passed on.
const UNTRUSTED: [&str; 10] = [
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-prefix",
    "x-forwarded-port",
    "x-forwarded-server",
    "x-real-ip",
    "x-original-url",
    "x-rewrite-url",
];

/// Response headers with which an app under a prefix could act beyond its
/// own pages: clear every cookie of the host, widen a service worker to the
/// whole origin, move the origin to another protocol or port, or set the
/// host's HSTS.
const BEYOND_THE_PREFIX: [&str; 4] = [
    "clear-site-data",
    "service-worker-allowed",
    "alt-svc",
    "strict-transport-security",
];

/// What an app at a host name of its own may have a browser clear: what the
/// browser keeps for that host name alone. Cookies are not among them, since
/// a browser clears those of the whole registered domain, the portal's
/// included.
const CLEARABLE: [&str; 6] = [
    "\"cache\"",
    "\"storage\"",
    "\"executionContexts\"",
    "\"clientHints\"",
    "\"prefetchCache\"",
    "\"prerenderCache\"",
];

/// Where an app's pages are in the browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Mount {
    /// Under this prefix, `/apps/<name>/`, of the origin the apps without a
    /// host name share.
    Prefix(String),
    /// At a host name of the app's own, with the app's own paths.
    Root,
}

/// What rewriting a browser's request for an app needs to know.
pub(super) struct Inbound<'a> {
    /// The browser's address.
    pub(super) peer: IpAddr,
    /// "https", or "http" for the development server.
    pub(super) scheme: &'a str,
    /// The Host the browser named, and the origin it makes with `scheme`.
    pub(super) host: &'a str,
    pub(super) origin: &'a str,
    pub(super) mount: &'a Mount,
    pub(super) app: &'a OpenApp,
    /// The protocol the browser requests to switch to.
    pub(super) upgrade: Option<&'a HeaderValue>,
}

/// The headers every response goes out with at the address the apps under a
/// prefix share. An app keeps its own Content-Security-Policy,
/// Cross-Origin-Embedder-Policy and Cache-Control, which is no-store when it
/// sends none; it keeps its X-Frame-Options DENY, its Referrer-Policy
/// no-referrer and its Cross-Origin-Opener-Policy, and the rest are the
/// proxy's.
pub(super) fn secure(headers: &mut HeaderMap, https: bool) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    let denies = headers
        .get(header::X_FRAME_OPTIONS)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"deny"));
    if !denies {
        headers.insert(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("SAMEORIGIN"),
        );
    }
    let no_referrer = headers
        .get(header::REFERRER_POLICY)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"no-referrer"));
    if !no_referrer {
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        );
    }
    let opener = HeaderName::from_static("cross-origin-opener-policy");
    if !headers.contains_key(&opener) {
        headers.insert(opener, HeaderValue::from_static("same-origin-allow-popups"));
    }
    let fixed: [(HeaderName, &'static str); 3] = [
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("permissions-policy"),
            PERMISSIONS_POLICY,
        ),
        (
            HeaderName::from_static("x-permitted-cross-domain-policies"),
            "none",
        ),
    ];
    for (name, value) in fixed {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    never_cached_unless_said(headers);
}

/// Adds `Cache-Control: no-store` to a response that has no Cache-Control.
fn never_cached_unless_said(headers: &mut HeaderMap) {
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// A header's value as text with one character for each byte, whatever the
/// bytes are, so that [`value_of`] makes the same bytes of it again.
fn text_of(value: &HeaderValue) -> String {
    value.as_bytes().iter().copied().map(char::from).collect()
}

/// Why text cannot be a header's value.
#[derive(Debug)]
enum NoValue {
    /// It has a character that stands for no byte.
    Character(std::char::TryFromCharError),
    /// It has a byte no header value may have.
    Byte(InvalidHeaderValue),
}

impl From<std::char::TryFromCharError> for NoValue {
    fn from(error: std::char::TryFromCharError) -> NoValue {
        NoValue::Character(error)
    }
}

impl From<InvalidHeaderValue> for NoValue {
    fn from(error: InvalidHeaderValue) -> NoValue {
        NoValue::Byte(error)
    }
}

impl std::fmt::Display for NoValue {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoValue::Character(error) => error.fmt(out),
            NoValue::Byte(error) => error.fmt(out),
        }
    }
}

/// The header value whose bytes are the characters of `text`, one each.
fn value_of(text: &str) -> Result<HeaderValue, NoValue> {
    let bytes = text
        .chars()
        .map(u8::try_from)
        .collect::<Result<Vec<u8>, _>>()?;
    Ok(HeaderValue::from_bytes(&bytes)?)
}

/// Sets `name` to `text`, leaving it out when `text` is no header value.
fn put(headers: &mut HeaderMap, name: HeaderName, text: &str) {
    match value_of(text) {
        Ok(value) => {
            headers.insert(name, value);
        }
        Err(error) => {
            crate::console::log_warn!(
                "web",
                "the {name} header {text:?} is not a header value: {error}"
            );
        }
    }
}

/// The header names a Connection header lists, in lower case.
fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| {
            text_of(value)
                .split(',')
                .map(|token| token.trim().to_ascii_lowercase())
                .filter(|token| !token.is_empty())
                .collect::<Vec<String>>()
        })
        .collect()
}

/// The protocol a request names to switch to: its Upgrade header, when its
/// Connection header lists upgrade.
pub(super) fn upgrade_of(headers: &HeaderMap) -> Option<HeaderValue> {
    match connection_tokens(headers)
        .iter()
        .any(|token| token == "upgrade")
    {
        true => headers.get(header::UPGRADE).cloned(),
        false => None,
    }
}

/// The value of the cookie `name` that a browser sent for an app, whatever
/// characters the app's own cookies beside it have; none when it is empty.
pub(super) fn cookie_sent(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|value| {
            text_of(value)
                .split(';')
                .filter_map(|pair| pair.trim().split_once('='))
                .filter(|(key, value)| *key == name && !value.is_empty())
                .map(|(_key, value)| value.to_owned())
                .collect::<Vec<String>>()
        })
        .next_back()
}

/// The headers the app is sent: the browser's end-to-end headers without
/// Cloudflare Access's, with the app's own Host, the browser's cookies
/// without any of the panel's or the portal's, its Origin and Referer moved
/// to the app's origin, and the proxy's X-Forwarded headers in place of any
/// the browser sent.
pub(super) fn request_headers(from: &HeaderMap, inbound: &Inbound) -> HeaderMap {
    let listed = connection_tokens(from);
    let rewritten = [
        header::HOST,
        header::COOKIE,
        header::ORIGIN,
        header::REFERER,
    ];
    let mut out = HeaderMap::new();
    for (name, value) in from {
        let lower = name.as_str();
        let skipped = HOP_BY_HOP.contains(&lower)
            || UNTRUSTED.contains(&lower)
            || lower.starts_with(access_gate::HEADERS)
            || listed.iter().any(|token| token == lower)
            || rewritten.contains(name);
        if !skipped {
            out.append(name.clone(), value.clone());
        }
    }
    put(&mut out, header::HOST, &authority(inbound.app));
    let cookies: Vec<String> = from.get_all(header::COOKIE).iter().map(text_of).collect();
    if let Some(kept) = app_cookies(&cookies.join("; "), inbound.mount) {
        put(&mut out, header::COOKIE, &kept);
    }
    if let Some(origin) = from.get(header::ORIGIN) {
        match origin
            .as_bytes()
            .eq_ignore_ascii_case(inbound.origin.as_bytes())
        {
            true => put(&mut out, header::ORIGIN, &app_origin(inbound.app)),
            false => {
                out.insert(header::ORIGIN, origin.clone());
            }
        }
    }
    if let Some(referer) = from.get(header::REFERER)
        && let Some(moved) = referer_for_app(&text_of(referer), inbound)
    {
        put(&mut out, header::REFERER, &moved);
    }
    put(
        &mut out,
        HeaderName::from_static("x-forwarded-for"),
        &inbound.peer.to_string(),
    );
    put(
        &mut out,
        HeaderName::from_static("x-forwarded-proto"),
        inbound.scheme,
    );
    put(
        &mut out,
        HeaderName::from_static("x-forwarded-host"),
        inbound.host,
    );
    if let Mount::Prefix(prefix) = inbound.mount {
        put(
            &mut out,
            HeaderName::from_static("x-forwarded-prefix"),
            prefix.trim_end_matches('/'),
        );
    }
    if let Some(protocol) = inbound.upgrade {
        out.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        out.insert(header::UPGRADE, protocol.clone());
    }
    out
}

/// The Referer an app is sent for a page of the browser's: one of the app's
/// own pages moves to the app's own address; one of another app, or of the
/// web apps' port itself, is left out; another site's passes as it is.
fn referer_for_app(referer: &str, inbound: &Inbound) -> Option<String> {
    let path = match referer.strip_prefix(inbound.origin) {
        Some(path) if path.is_empty() || path.starts_with('/') => path,
        Some(_) | None => return Some(referer.to_owned()),
    };
    let app = app_origin(inbound.app);
    match inbound.mount {
        Mount::Prefix(prefix) => path
            .strip_prefix(prefix.as_str())
            .map(|rest| format!("{app}{}{rest}", inbound.app.base)),
        Mount::Root if path.starts_with(app_open::RESERVED) => None,
        Mount::Root => Some(format!("{app}{path}")),
    }
}

/// The app's host and port as its Host header names them, without the
/// port when it is the scheme's own.
fn authority(app: &OpenApp) -> String {
    let default = match app.scheme.as_str() {
        "https" => 443,
        _http => 80,
    };
    match app.port == default {
        true => app.host.clone(),
        false => format!("{}:{}", app.host, app.port),
    }
}

/// The app's origin as its own pages name it: `https://host[:port]`.
fn app_origin(app: &OpenApp) -> String {
    format!("{}://{}", app.scheme, authority(app))
}

/// The Cookie header an app is sent, without the cookie that has Cloudflare
/// Access's token; none when nothing is left. An app under a prefix gets no
/// `__Host-` cookie of the host it shares, and its own back under their
/// names. An app at a host name gets every cookie but the panel's, the
/// portal's and this port's, which an earlier use of the name can have left.
fn app_cookies(header: &str, mount: &Mount) -> Option<String> {
    let kept: Vec<String> = header
        .split(';')
        .map(str::trim)
        .filter(|pair| !pair.is_empty() && cookie_name(pair) != access_gate::TOKEN_COOKIE)
        .filter_map(|pair| match mount {
            Mount::Prefix(_) if starts_with_ignoring_case(pair, HOST_COOKIE) => None,
            Mount::Prefix(_) => Some(match pair.strip_prefix(HOST_COOKIE_STAND_IN) {
                Some(rest) => format!("{HOST_COOKIE}{rest}"),
                None => pair.to_owned(),
            }),
            Mount::Root => (!is_own_cookie(pair)).then(|| pair.to_owned()),
        })
        .collect();
    match kept.is_empty() {
        true => None,
        false => Some(kept.join("; ")),
    }
}

/// Whether a `name=value` pair is a cookie of the panel's, the portal's or
/// the web apps' port's.
fn is_own_cookie(pair: &str) -> bool {
    OWN_COOKIES
        .iter()
        .any(|own| starts_with_ignoring_case(pair, own))
}

/// The name in a `name=value` pair of a Cookie header.
fn cookie_name(pair: &str) -> &str {
    match pair.split_once('=') {
        Some((name, _value)) => name.trim_end(),
        None => pair,
    }
}

/// Whether `text` starts with `start`, in any case.
fn starts_with_ignoring_case(text: &str, start: &str) -> bool {
    text.get(..start.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(start))
}

/// The headers the browser is sent with an app's response: its end-to-end
/// headers without any that act beyond its own pages, with its redirects,
/// links and cookies as the browser should follow and keep them.
pub(super) fn response_headers(from: &HeaderMap, app: &OpenApp, mount: &Mount) -> HeaderMap {
    let listed = connection_tokens(from);
    let mut out = HeaderMap::new();
    for (name, value) in from {
        let lower = name.as_str();
        if HOP_BY_HOP.contains(&lower) || listed.iter().any(|token| token == lower) {
            continue;
        }
        let rewritten = if name == header::LOCATION || name == header::CONTENT_LOCATION {
            Some(location(&text_of(value), app, mount))
        } else if name == header::SET_COOKIE {
            set_cookie(&text_of(value), &app.base, mount)
        } else if name == header::LINK {
            Some(link(&text_of(value), app, mount))
        } else {
            match (mount, lower) {
                (Mount::Prefix(_), _) if BEYOND_THE_PREFIX.contains(&lower) => None,
                (Mount::Root, "alt-svc") => None,
                (Mount::Root, "clear-site-data") => cleared_data(&text_of(value)),
                (Mount::Prefix(_) | Mount::Root, _) => {
                    out.append(name.clone(), value.clone());
                    continue;
                }
            }
        };
        match rewritten.as_deref().map(value_of) {
            Some(Ok(value)) => {
                out.append(name.clone(), value);
            }
            Some(Err(error)) => {
                crate::console::log_warn!(
                    "web",
                    "the web app at {} sent a {name} header the proxy could not rewrite: {error}",
                    app.host
                );
            }
            None => {}
        }
    }
    never_cached_unless_said(&mut out);
    out
}

/// What is left of a Clear-Site-Data value that may clear only what the
/// browser keeps for the app's host name; none when nothing is.
fn cleared_data(value: &str) -> Option<String> {
    let kinds: Vec<&str> = value.split(',').map(str::trim).collect();
    let everything = kinds.contains(&"\"*\"");
    let kept: Vec<&str> = CLEARABLE
        .into_iter()
        .enumerate()
        .filter(|(at, kind)| kinds.contains(kind) || (everything && *at < 3))
        .map(|(_at, kind)| kind)
        .collect();
    (!kept.is_empty()).then(|| kept.join(", "))
}

/// A redirect's Location as the browser should follow it. Under a prefix, one
/// that points into the app, by its own origin or by a path under its base,
/// is moved under the prefix. At a host name, one that names the app's own
/// origin becomes a path there. Any other is left as it is.
fn location(value: &str, app: &OpenApp, mount: &Mount) -> String {
    let own = value
        .strip_prefix(&app_origin(app))
        .filter(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
        .map(|rest| match rest.starts_with('/') {
            true => rest.to_owned(),
            false => format!("/{rest}"),
        });
    let path = match own {
        Some(path) => path,
        None if value.starts_with('/') && !value.starts_with("//") => value.to_owned(),
        None => return value.to_owned(),
    };
    let prefix = match mount {
        Mount::Prefix(prefix) => prefix,
        Mount::Root => return path,
    };
    match path.strip_prefix(&app.base) {
        Some(rest) => format!("{prefix}{rest}"),
        None if path == app.base.trim_end_matches('/') => prefix.to_owned(),
        None => value.to_owned(),
    }
}

/// A Link header with each `<target>` that points into the app moved as
/// `location` moves a redirect.
fn link(value: &str, app: &OpenApp, mount: &Mount) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find('<') {
        let Some(length) = rest[start..].find('>') else {
            break;
        };
        out.push_str(&rest[..=start]);
        out.push_str(&location(&rest[start + 1..start + length], app, mount));
        rest = &rest[start + length..];
    }
    out.push_str(rest);
    out
}

/// A Set-Cookie value as the browser keeps it, its Domain taken out and
/// Secure added. Under a prefix its Path is moved there, or set to it, and an
/// `__Host-` name is changed with HOST_COOKIE_STAND_IN, since that prefix
/// requires a cookie to have the path /. At a host name its Path and name
/// stay; none for a cookie with a name of ocpanel's own.
fn set_cookie(value: &str, base: &str, mount: &Mount) -> Option<String> {
    let (pair, attributes) = match value.split_once(';') {
        Some((pair, attributes)) => (pair.trim(), attributes),
        None => (value.trim(), ""),
    };
    let prefix = match mount {
        Mount::Prefix(prefix) => Some(prefix.as_str()),
        Mount::Root if is_own_cookie(pair) => return None,
        Mount::Root => None,
    };
    let mut out = match prefix.is_some() && starts_with_ignoring_case(pair, HOST_COOKIE) {
        true => format!("{HOST_COOKIE_STAND_IN}{}", &pair[HOST_COOKIE.len()..]),
        false => pair.to_owned(),
    };
    let mut path_set = false;
    let mut secure = false;
    for attribute in attributes
        .split(';')
        .map(str::trim)
        .filter(|attribute| !attribute.is_empty())
    {
        let (name, set_to) = match attribute.split_once('=') {
            Some((name, set_to)) => (name.trim(), Some(set_to.trim())),
            None => (attribute, None),
        };
        if name.eq_ignore_ascii_case("domain") {
            continue;
        }
        if let Some(prefix) = prefix
            && name.eq_ignore_ascii_case("path")
        {
            let under = match set_to.and_then(|path| path.strip_prefix(base)) {
                Some(rest) => format!("{prefix}{rest}"),
                None => prefix.to_owned(),
            };
            out.push_str(&format!("; Path={under}"));
            path_set = true;
            continue;
        }
        secure |= name.eq_ignore_ascii_case("secure");
        out.push_str("; ");
        out.push_str(attribute);
    }
    if let Some(prefix) = prefix
        && !path_set
    {
        out.push_str(&format!("; Path={prefix}"));
    }
    if !secure {
        out.push_str("; Secure");
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::super::testing::all;
    use super::*;

    fn wiki() -> OpenApp {
        OpenApp {
            title: "Wiki".to_owned(),
            scheme: "https".to_owned(),
            host: "wiki.lan".to_owned(),
            address: "10.0.0.5".parse().unwrap(),
            port: 443,
            base: "/docs/".to_owned(),
            pin: None,
        }
    }

    fn under_its_prefix() -> Mount {
        Mount::Prefix("/apps/wiki/".to_owned())
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    /// A browser's request to an app at `mount`: at the address the apps
    /// share, or at the app's own host name.
    fn inbound<'a>(mount: &'a Mount, app: &'a OpenApp) -> Inbound<'a> {
        let (host, origin) = match mount {
            Mount::Prefix(_) => ("vpn.example.com:8448", "https://vpn.example.com:8448"),
            Mount::Root => (
                "wiki.apps.example.com:8448",
                "https://wiki.apps.example.com:8448",
            ),
        };
        Inbound {
            peer: "198.51.100.4".parse().unwrap(),
            scheme: "https",
            host,
            origin,
            mount,
            app,
            upgrade: None,
        }
    }

    #[test]
    fn redirects_into_the_app_move_under_its_prefix() {
        let app = wiki();
        let prefix = under_its_prefix();
        for (sent, followed) in [
            ("https://wiki.lan/docs/page", "/apps/wiki/page"),
            ("/docs/page?x=1", "/apps/wiki/page?x=1"),
            ("/docs", "/apps/wiki/"),
            ("page2", "page2"),
            ("https://elsewhere.example/", "https://elsewhere.example/"),
            ("https://wiki.lan.example/", "https://wiki.lan.example/"),
            ("/other", "/other"),
            ("//evil.example/x", "//evil.example/x"),
        ] {
            assert_eq!(location(sent, &app, &prefix), followed, "{sent}");
        }
        let mut odd_port = wiki();
        odd_port.port = 8443;
        assert_eq!(
            location("https://wiki.lan:8443/docs/x", &odd_port, &prefix),
            "/apps/wiki/x"
        );
    }

    #[test]
    fn redirects_at_a_host_name_leave_the_app_s_own_origin_out() {
        let app = wiki();
        for (sent, followed) in [
            ("https://wiki.lan/docs/page", "/docs/page"),
            ("https://wiki.lan/login?next=%2Fdocs", "/login?next=%2Fdocs"),
            ("https://wiki.lan", "/"),
            ("https://wiki.lan?x=1", "/?x=1"),
            ("/docs/page?x=1", "/docs/page?x=1"),
            ("/other", "/other"),
            ("page2", "page2"),
            ("https://wiki.lan:8443/docs/", "https://wiki.lan:8443/docs/"),
            ("https://wiki.lan.example/", "https://wiki.lan.example/"),
            ("//evil.example/x", "//evil.example/x"),
        ] {
            assert_eq!(location(sent, &app, &Mount::Root), followed, "{sent}");
        }
    }

    #[test]
    fn links_into_the_app_move_with_its_redirects() {
        let app = wiki();
        let sent =
            "<https://wiki.lan/docs/a.css>; rel=preload, <https://cdn.example/b.js>; rel=preload";
        assert_eq!(
            link(sent, &app, &under_its_prefix()),
            "</apps/wiki/a.css>; rel=preload, <https://cdn.example/b.js>; rel=preload"
        );
        assert_eq!(
            link(sent, &app, &Mount::Root),
            "</docs/a.css>; rel=preload, <https://cdn.example/b.js>; rel=preload"
        );
        assert_eq!(link("<broken", &app, &under_its_prefix()), "<broken");
    }

    #[test]
    fn cookies_stay_with_the_app_under_its_prefix() {
        for (sent, kept) in [
            (
                "sid=1; Path=/docs/admin; Domain=wiki.lan; HttpOnly",
                "sid=1; Path=/apps/wiki/admin; HttpOnly; Secure",
            ),
            ("sid=1; Secure", "sid=1; Secure; Path=/apps/wiki/"),
            ("sid=1; path=/", "sid=1; Path=/apps/wiki/; Secure"),
            ("sid=1; path", "sid=1; Path=/apps/wiki/; Secure"),
            (
                "__Host-csrf=2; Path=/; Secure; SameSite=Strict",
                "__Secure-ochost-csrf=2; Path=/apps/wiki/; Secure; SameSite=Strict",
            ),
        ] {
            let set = set_cookie(sent, "/docs/", &under_its_prefix());
            assert_eq!(set.as_deref(), Some(kept), "{sent}");
        }
    }

    #[test]
    fn cookies_at_a_host_name_keep_their_names_and_paths() {
        for (sent, kept) in [
            (
                "sid=1; Path=/docs/admin; Domain=wiki.lan; HttpOnly",
                "sid=1; Path=/docs/admin; HttpOnly; Secure",
            ),
            ("sid=1; Secure", "sid=1; Secure"),
            (
                "__Host-csrf=2; Path=/; Secure; SameSite=Strict",
                "__Host-csrf=2; Path=/; Secure; SameSite=Strict",
            ),
        ] {
            let set = set_cookie(sent, "/docs/", &Mount::Root);
            assert_eq!(set.as_deref(), Some(kept), "{sent}");
        }
        for ours in [
            "__Host-ocapp=x; Path=/; Secure",
            "__host-OCAPP=x; Path=/; Secure",
            "__Host-ocportal=x; Path=/; Secure",
            "__Host-ocpanel-access=1; Path=/; Secure",
        ] {
            assert_eq!(set_cookie(ours, "/docs/", &Mount::Root), None, "{ours}");
        }
    }

    #[test]
    fn no_panel_or_portal_cookie_is_sent_to_an_app() {
        let prefix = under_its_prefix();
        assert_eq!(
            app_cookies(
                "__Host-ocportal=secret; sid=1; __Secure-ochost-csrf=2; __host-ocpanel=admin; \
                 theme=dark; __Host-ocapp=token",
                &prefix
            ),
            Some("sid=1; __Host-csrf=2; theme=dark".to_owned())
        );
        assert_eq!(
            app_cookies("__Host-ocportal=secret; __Host-ocpanel-pending=x", &prefix),
            None
        );
        assert_eq!(app_cookies("", &prefix), None);
        assert_eq!(
            app_cookies(
                "__Host-ocapp=token; __Host-csrf=2; __Host-ocportal=old; sid=1; __host-ocpanel=x; \
                 __Secure-ochost-csrf=3",
                &Mount::Root
            ),
            Some("__Host-csrf=2; sid=1; __Secure-ochost-csrf=3".to_owned())
        );
        assert_eq!(app_cookies("__Host-ocapp=token", &Mount::Root), None);
    }

    #[test]
    fn no_cloudflare_access_token_is_sent_to_an_app() {
        let app = wiki();
        for mount in [under_its_prefix(), Mount::Root] {
            assert_eq!(
                app_cookies(
                    "CF_Authorization=header.payload.tag; CF_Authorization_note=1; sid=1",
                    &mount
                ),
                Some("CF_Authorization_note=1; sid=1".to_owned())
            );
            assert_eq!(
                app_cookies("sid=1;CF_Authorization =x", &mount),
                Some("sid=1".to_owned())
            );
            assert_eq!(app_cookies("CF_Authorization", &mount), None);
            let through_access = headers(&[
                ("host", "vpn.example.com:8448"),
                ("cookie", "CF_Authorization=header.payload.tag"),
                ("cf-access-jwt-assertion", "header.payload.tag"),
                ("cf-access-authenticated-user-email", "alex@example.com"),
                ("cf-access-client-secret", "secret"),
                ("cf-ray", "1"),
            ]);
            let sent = request_headers(&through_access, &inbound(&mount, &app));
            assert_eq!(all(&sent, "cf-ray"), ["1"]);
            for gone in [
                "cookie",
                "cf-access-jwt-assertion",
                "cf-access-authenticated-user-email",
                "cf-access-client-secret",
            ] {
                assert!(sent.get(gone).is_none(), "{gone}");
            }
        }
    }

    #[test]
    fn the_app_gets_its_own_host_origin_and_the_proxys_forwarding() {
        let app = wiki();
        let prefix = under_its_prefix();
        let browser = headers(&[
            ("host", "vpn.example.com:8448"),
            ("cookie", "__Host-ocportal=secret; sid=1"),
            ("origin", "https://vpn.example.com:8448"),
            ("referer", "https://vpn.example.com:8448/apps/wiki/page?x=1"),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-real-ip", "203.0.113.9"),
            ("x-original-url", "/admin"),
            ("connection", "keep-alive, x-trace"),
            ("x-trace", "1"),
            ("keep-alive", "timeout=5"),
            ("accept", "text/html"),
        ]);
        let sent = request_headers(&browser, &inbound(&prefix, &app));
        assert_eq!(all(&sent, "host"), ["wiki.lan"]);
        assert_eq!(all(&sent, "cookie"), ["sid=1"]);
        assert_eq!(all(&sent, "origin"), ["https://wiki.lan"]);
        assert_eq!(all(&sent, "referer"), ["https://wiki.lan/docs/page?x=1"]);
        assert_eq!(all(&sent, "x-forwarded-for"), ["198.51.100.4"]);
        assert_eq!(all(&sent, "x-forwarded-proto"), ["https"]);
        assert_eq!(all(&sent, "x-forwarded-host"), ["vpn.example.com:8448"]);
        assert_eq!(all(&sent, "x-forwarded-prefix"), ["/apps/wiki"]);
        assert_eq!(all(&sent, "accept"), ["text/html"]);
        for gone in [
            "x-real-ip",
            "x-original-url",
            "connection",
            "x-trace",
            "keep-alive",
        ] {
            assert!(sent.get(gone).is_none(), "{gone}");
        }
    }

    #[test]
    fn an_app_at_a_host_name_gets_its_own_paths_and_no_prefix() {
        let app = wiki();
        let browser = headers(&[
            ("host", "wiki.apps.example.com:8448"),
            ("cookie", "__Host-ocapp=token; __Host-sid=1"),
            ("origin", "https://wiki.apps.example.com:8448"),
            ("referer", "https://wiki.apps.example.com:8448/search?q=x"),
            ("x-forwarded-prefix", "/admin"),
        ]);
        let sent = request_headers(&browser, &inbound(&Mount::Root, &app));
        assert_eq!(all(&sent, "host"), ["wiki.lan"]);
        assert_eq!(all(&sent, "cookie"), ["__Host-sid=1"]);
        assert_eq!(all(&sent, "origin"), ["https://wiki.lan"]);
        assert_eq!(all(&sent, "referer"), ["https://wiki.lan/search?q=x"]);
        assert_eq!(
            all(&sent, "x-forwarded-host"),
            ["wiki.apps.example.com:8448"]
        );
        assert!(sent.get("x-forwarded-prefix").is_none());
    }

    #[test]
    fn another_apps_page_is_no_referer_and_other_sites_pass() {
        let app = wiki();
        let prefix = under_its_prefix();
        let shared = inbound(&prefix, &app);
        let own = inbound(&Mount::Root, &app);
        let search = "https://search.example/?q=wiki";
        assert_eq!(
            referer_for_app("https://vpn.example.com:8448/apps/nas/files", &shared),
            None
        );
        assert_eq!(
            referer_for_app(
                "https://wiki.apps.example.com:8448/__ocpanel/open/wiki?to=%2Fdocs%2F",
                &own
            ),
            None
        );
        let look_alike = "https://wiki.apps.example.com:84481.example/";
        for inbound in [&shared, &own] {
            for foreign in [search, look_alike] {
                assert_eq!(
                    referer_for_app(foreign, inbound).as_deref(),
                    Some(foreign),
                    "{foreign}"
                );
            }
        }
        let foreign = headers(&[
            ("host", "vpn.example.com:8448"),
            ("origin", "https://other.example"),
        ]);
        assert_eq!(
            all(&request_headers(&foreign, &shared), "origin"),
            ["https://other.example"]
        );
    }

    #[test]
    fn a_websocket_asks_the_app_to_switch() {
        let app = wiki();
        let prefix = under_its_prefix();
        let browser = headers(&[
            ("host", "vpn.example.com:8448"),
            ("connection", "Upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
        ]);
        let upgrade = upgrade_of(&browser);
        assert_eq!(upgrade, Some(HeaderValue::from_static("websocket")));
        let sent = request_headers(
            &browser,
            &Inbound {
                upgrade: upgrade.as_ref(),
                ..inbound(&prefix, &app)
            },
        );
        assert_eq!(all(&sent, "connection"), ["upgrade"]);
        assert_eq!(all(&sent, "upgrade"), ["websocket"]);
        assert_eq!(all(&sent, "sec-websocket-version"), ["13"]);
        assert_eq!(upgrade_of(&headers(&[("upgrade", "websocket")])), None);
    }

    /// An app's response with every header the proxy changes or drops.
    fn from_the_app() -> HeaderMap {
        headers(&[
            ("location", "https://wiki.lan/docs/next"),
            ("set-cookie", "a=1; Path=/docs/"),
            ("set-cookie", "__Host-b=2; Path=/; Secure"),
            ("set-cookie", "__Host-ocapp=3; Path=/; Secure"),
            ("link", "</docs/a.css>; rel=preload"),
            ("clear-site-data", "\"cookies\", \"cache\""),
            ("service-worker-allowed", "/"),
            ("alt-svc", "h3=\":443\""),
            (
                "strict-transport-security",
                "max-age=63072000; includeSubDomains",
            ),
            ("connection", "close, x-hop"),
            ("x-hop", "1"),
            ("transfer-encoding", "chunked"),
            ("content-type", "text/html"),
            ("content-security-policy", "default-src 'self'"),
            ("x-frame-options", "ALLOWALL"),
        ])
    }

    #[test]
    fn an_apps_response_stays_within_its_prefix_and_its_own_pages() {
        let sent = response_headers(&from_the_app(), &wiki(), &under_its_prefix());
        assert_eq!(all(&sent, "location"), ["/apps/wiki/next"]);
        assert_eq!(
            all(&sent, "set-cookie"),
            [
                "a=1; Path=/apps/wiki/; Secure",
                "__Secure-ochost-b=2; Path=/apps/wiki/; Secure",
                "__Secure-ochost-ocapp=3; Path=/apps/wiki/; Secure"
            ]
        );
        assert_eq!(all(&sent, "link"), ["</apps/wiki/a.css>; rel=preload"]);
        assert_eq!(all(&sent, "content-type"), ["text/html"]);
        assert_eq!(all(&sent, "cache-control"), ["no-store"]);
        assert_eq!(
            all(&sent, "content-security-policy"),
            ["default-src 'self'"]
        );
        for gone in [
            "clear-site-data",
            "service-worker-allowed",
            "alt-svc",
            "strict-transport-security",
            "connection",
            "x-hop",
            "transfer-encoding",
        ] {
            assert!(sent.get(gone).is_none(), "{gone}");
        }
    }

    #[test]
    fn an_apps_response_at_a_host_name_passes_but_for_what_acts_beyond_it() {
        let sent = response_headers(&from_the_app(), &wiki(), &Mount::Root);
        assert_eq!(all(&sent, "location"), ["/docs/next"]);
        assert_eq!(
            all(&sent, "set-cookie"),
            ["a=1; Path=/docs/; Secure", "__Host-b=2; Path=/; Secure"]
        );
        for (name, value) in [
            ("link", "</docs/a.css>; rel=preload"),
            ("clear-site-data", "\"cache\""),
            ("service-worker-allowed", "/"),
            (
                "strict-transport-security",
                "max-age=63072000; includeSubDomains",
            ),
            ("content-security-policy", "default-src 'self'"),
            ("x-frame-options", "ALLOWALL"),
            ("cache-control", "no-store"),
        ] {
            assert_eq!(all(&sent, name), [value], "{name}");
        }
        for gone in ["alt-svc", "connection", "x-hop", "transfer-encoding"] {
            assert!(sent.get(gone).is_none(), "{gone}");
        }
        let cached = headers(&[("cache-control", "public, max-age=600")]);
        assert_eq!(
            all(
                &response_headers(&cached, &wiki(), &Mount::Root),
                "cache-control"
            ),
            ["public, max-age=600"]
        );
    }

    #[test]
    fn an_app_at_a_host_name_clears_only_what_is_kept_for_it_alone() {
        for (sent, left) in [
            ("\"cache\"", Some("\"cache\"")),
            ("\"cookies\"", None),
            (
                "\"storage\",\"cookies\" , \"cache\"",
                Some("\"cache\", \"storage\""),
            ),
            (
                "\"*\"",
                Some("\"cache\", \"storage\", \"executionContexts\""),
            ),
            ("cache", None),
            ("", None),
        ] {
            assert_eq!(cleared_data(sent).as_deref(), left, "{sent}");
        }
    }

    #[test]
    fn characters_outside_ascii_pass_in_cookies_and_redirects() {
        let app = wiki();
        let utf8 = "name=Jos\u{e9}";
        let latin1: &[u8] = b"name=Jos\xe9; Path=/docs/";
        for mount in [under_its_prefix(), Mount::Root] {
            let mut browser = HeaderMap::new();
            browser.insert(
                header::COOKIE,
                HeaderValue::from_bytes(format!("{utf8}; __Host-ocapp=token").as_bytes()).unwrap(),
            );
            let sent = request_headers(&browser, &inbound(&mount, &app));
            assert_eq!(
                sent.get(header::COOKIE).unwrap().as_bytes(),
                utf8.as_bytes()
            );
            assert_eq!(
                cookie_sent(&browser, "__Host-ocapp").as_deref(),
                Some("token")
            );
            let mut answered = HeaderMap::new();
            answered.insert(header::SET_COOKIE, HeaderValue::from_bytes(latin1).unwrap());
            answered.insert(
                header::LOCATION,
                HeaderValue::from_bytes("https://wiki.lan/docs/\u{e9}t\u{e9}".as_bytes()).unwrap(),
            );
            let back = response_headers(&answered, &app, &mount);
            let set = back.get(header::SET_COOKIE).unwrap().as_bytes();
            assert!(set.starts_with(b"name=Jos\xe9; Path=/"), "{set:?}");
            let place = back.get(header::LOCATION).unwrap().as_bytes();
            assert!(place.ends_with("/\u{e9}t\u{e9}".as_bytes()), "{place:?}");
        }
    }

    #[test]
    fn a_sign_in_is_read_from_any_cookie_header() {
        let mut browser = headers(&[
            ("cookie", "sid=1; __Host-ocapp="),
            ("cookie", "__Host-ocapp_note=2; __Host-ocapp=token"),
        ]);
        assert_eq!(
            cookie_sent(&browser, "__Host-ocapp").as_deref(),
            Some("token")
        );
        browser.remove(header::COOKIE);
        assert_eq!(cookie_sent(&browser, "__Host-ocapp"), None);
    }

    #[test]
    fn the_proxys_headers_keep_an_apps_stricter_own() {
        let mut plain_response = HeaderMap::new();
        secure(&mut plain_response, true);
        assert_eq!(all(&plain_response, "x-frame-options"), ["SAMEORIGIN"]);
        assert_eq!(all(&plain_response, "referrer-policy"), ["same-origin"]);
        assert_eq!(
            all(&plain_response, "cross-origin-opener-policy"),
            ["same-origin-allow-popups"]
        );
        assert_eq!(
            all(&plain_response, "cross-origin-resource-policy"),
            ["same-origin"]
        );
        assert_eq!(all(&plain_response, "cache-control"), ["no-store"]);
        assert_eq!(
            all(&plain_response, "strict-transport-security"),
            ["max-age=31536000"]
        );
        assert!(plain_response.get("content-security-policy").is_none());
        let mut strict = headers(&[
            ("x-frame-options", "DENY"),
            ("referrer-policy", "no-referrer"),
            ("cross-origin-opener-policy", "same-origin"),
            ("cache-control", "public, max-age=600"),
            ("x-content-type-options", "off"),
        ]);
        secure(&mut strict, false);
        assert_eq!(all(&strict, "x-frame-options"), ["DENY"]);
        assert_eq!(all(&strict, "referrer-policy"), ["no-referrer"]);
        assert_eq!(all(&strict, "cross-origin-opener-policy"), ["same-origin"]);
        assert_eq!(all(&strict, "cache-control"), ["public, max-age=600"]);
        assert_eq!(all(&strict, "x-content-type-options"), ["nosniff"]);
        assert!(strict.get("strict-transport-security").is_none());
    }
}
