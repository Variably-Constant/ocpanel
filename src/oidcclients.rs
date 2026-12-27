//! The apps the user portal signs users in to as an OpenID Connect provider,
//! as an admin registers them: each a client whose ID is its name, with the
//! redirect URIs it may use, where it is told of a sign-out, and the VPN users
//! and groups who may sign in to it. Only the SHA-256 of a client's secret is
//! kept; the panel shows the secret once, when it is made. The file is root's
//! alone, and the web process gets what it needs from the helper.

use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::appchecks::Checks;
use crate::catalog::{self, Catalog};
use crate::{secret, vpnusers, webapps};

/// The file in the panel's data directory that stores the clients.
pub const FILE: &str = "oidc-clients.json";

/// The longest URI a client registers, in bytes.
pub const MAX_URI_LEN: usize = 2048;

/// The most redirect URIs, or post-logout redirect URIs, one client has.
pub const MAX_URIS: usize = 16;

/// One app registered as a client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcClient {
    /// What the panel calls it, such as "Grafana".
    pub title: String,
    /// Where the portal may send a user back with a code, each compared
    /// with the one a request names as exactly equal strings.
    pub redirect_uris: Vec<String>,
    /// Where the portal may send a user after signing out at the app's
    /// request, compared the same way.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    /// Where the portal posts a logout token when a session that signed in
    /// to the app ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    /// The client secret's SHA-256, base64url.
    pub secret_sha256: String,
    /// The VPN users who may sign in to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    /// The groups whose users may sign in to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Checks::is_none")]
    pub checks: Checks,
}

impl OidcClient {
    /// Whether `presented` is this client's secret, compared in constant
    /// time.
    pub fn secret_matches(&self, presented: &str) -> bool {
        secret::equal(
            secret_digest(presented).as_bytes(),
            self.secret_sha256.as_bytes(),
        )
    }
}

impl catalog::Entry for OidcClient {
    const KIND: &'static str = "single sign-on app";
    const KEY: &'static str = "sso";

    fn check(&self) -> Result<(), String> {
        webapps::check_title(&self.title)?;
        if self.redirect_uris.is_empty() {
            return Err("an app has at least one redirect URI".to_owned());
        }
        for (what, uris) in [
            ("redirect URIs", &self.redirect_uris),
            ("post-logout redirect URIs", &self.post_logout_redirect_uris),
        ] {
            if uris.len() > MAX_URIS {
                return Err(format!("an app has at most {MAX_URIS} {what}"));
            }
            for uri in uris {
                check_redirect_uri(uri)?;
            }
        }
        if let Some(uri) = &self.backchannel_logout_uri {
            check_backchannel_uri(uri)?;
        }
        if BASE64URL_NOPAD
            .decode(self.secret_sha256.as_bytes())
            .map_or(true, |digest| digest.len() != 32)
        {
            return Err("an app's secret is kept as its SHA-256 in base64url".to_owned());
        }
        for user in &self.users {
            vpnusers::check_name(user, "user name")?;
        }
        for group in &self.groups {
            vpnusers::check_name(group, "group name")?;
        }
        Ok(())
    }

    fn check_name(name: &str) -> Result<(), String> {
        check_name(name)
    }

    fn title(&self) -> &str {
        &self.title
    }

    fn users(&self) -> &[String] {
        &self.users
    }

    fn users_mut(&mut self) -> &mut Vec<String> {
        &mut self.users
    }

    fn groups(&self) -> &[String] {
        &self.groups
    }

    fn look(&self) -> &crate::applook::Look {
        &crate::applook::PLAIN
    }

    fn checks(&self) -> &Checks {
        &self.checks
    }

    fn checks_mut(&mut self) -> &mut Checks {
        &mut self.checks
    }
}

/// Every client by its ID, kept in a file readable by root alone.
pub type OidcClients = Catalog<OidcClient>;

/// A new client secret, 32 random bytes in base64url, and the SHA-256 the
/// client keeps of it.
pub fn new_secret() -> Result<(String, String), String> {
    let secret = BASE64URL_NOPAD.encode(&secret::random_bytes::<32>()?);
    let digest = secret_digest(&secret);
    Ok((secret, digest))
}

/// The SHA-256 of a secret as a client keeps it: base64url.
fn secret_digest(secret: &str) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(secret.as_bytes()))
}

/// Checks a client ID, which is also how the panel names the app: 1 to 32
/// lower-case letters, digits and hyphens, starting with a letter or digit
/// and not ending with a hyphen.
pub fn check_name(name: &str) -> Result<(), String> {
    if webapps::is_path_name(name) {
        return Ok(());
    }
    Err(format!(
        "an app's client ID has 1 to {} lower-case letters, digits and hyphens, and does not \
         start or end with a hyphen",
        webapps::MAX_NAME_LEN
    ))
}

/// The scheme and what follows its colon, when `uri` is an absolute URI of
/// printable characters with no fragment.
fn split_uri<'a>(uri: &'a str, what: &str) -> Result<(String, &'a str), String> {
    if uri.is_empty() || uri.len() > MAX_URI_LEN {
        return Err(format!("{what} has 1 to {MAX_URI_LEN} characters"));
    }
    if uri
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(format!(
            "{what} has no spaces or control characters: '{uri}'"
        ));
    }
    if uri.contains('#') {
        return Err(format!("{what} has no fragment: '{uri}'"));
    }
    let Some((scheme, rest)) = uri.split_once(':') else {
        return Err(format!(
            "{what} starts with its scheme, such as https: '{uri}'"
        ));
    };
    let mut characters = scheme.chars();
    let lead = characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic());
    if !lead
        || !characters
            .all(|character| character.is_ascii_alphanumeric() || "+-.".contains(character))
    {
        return Err(format!(
            "{what} starts with its scheme, such as https: '{uri}'"
        ));
    }
    Ok((scheme.to_ascii_lowercase(), rest))
}

/// The host of an http or https URI's authority, without its port; IPv6
/// addresses keep their brackets.
fn host_of(rest: &str) -> Option<&str> {
    let authority = rest.strip_prefix("//")?;
    let authority = authority
        .split(['/', '?'])
        .next()
        .filter(|authority| !authority.is_empty())?;
    if authority.contains('@') {
        return None;
    }
    let host = match authority.strip_prefix('[') {
        Some(inside) => {
            let end = inside.find(']')?;
            &authority[..end + 2]
        }
        None => authority.split(':').next()?,
    };
    (!host.is_empty()).then_some(host)
}

/// Whether `host` names this device itself: localhost, 127.0.0.1 or [::1].
fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

/// Checks a redirect URI as RFC 9700 allows one: https with a host, a
/// native app's own scheme, or http to this device's own address.
pub fn check_redirect_uri(uri: &str) -> Result<(), String> {
    let what = "a redirect URI";
    let (scheme, rest) = split_uri(uri, what)?;
    match scheme.as_str() {
        "https" => match host_of(rest) {
            Some(_) => Ok(()),
            None => Err(format!("{what} names a host, without a user name: '{uri}'")),
        },
        "http" => match host_of(rest) {
            Some(host) if is_loopback(host) => Ok(()),
            Some(_) => Err(format!(
                "{what} uses https, or http only to localhost, 127.0.0.1 or [::1]: '{uri}'"
            )),
            None => Err(format!("{what} names a host, without a user name: '{uri}'")),
        },
        _ => Ok(()),
    }
}

/// Where a back-channel logout is posted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backchannel {
    pub https: bool,
    /// The host, an IPv6 address without its brackets.
    pub host: String,
    /// The host and port as the Host header names them.
    pub authority: String,
    pub port: u16,
    /// The path and query, "/" when the URI has no path.
    pub target: String,
}

/// Checks a back-channel logout URI: http or https with a host, and no
/// fragment.
pub fn check_backchannel_uri(uri: &str) -> Result<(), String> {
    backchannel(uri).map(|_target| ())
}

/// The parts of a back-channel logout URI that
/// [`check_backchannel_uri`] accepts.
pub fn backchannel(uri: &str) -> Result<Backchannel, String> {
    let what = "a back-channel logout URI";
    let (scheme, rest) = split_uri(uri, what)?;
    let https = match scheme.as_str() {
        "https" => true,
        "http" => false,
        _ => return Err(format!("{what} uses https or http: '{uri}'")),
    };
    let Some(host) = host_of(rest) else {
        return Err(format!("{what} names a host, without a user name: '{uri}'"));
    };
    let after_slashes = &rest[2..];
    let end = match after_slashes.find(['/', '?']) {
        Some(end) => end,
        None => after_slashes.len(),
    };
    let authority = &after_slashes[..end];
    let port = match authority[host.len()..].strip_prefix(':') {
        None if https => 443,
        None => 80,
        Some(digits) => match digits.parse::<u16>() {
            Ok(0) => return Err(format!("{what} names a port from 1 to 65535: '{uri}'")),
            Ok(port) => port,
            Err(error) => {
                return Err(format!(
                    "{what} names a port from 1 to 65535: '{uri}': {error}"
                ));
            }
        },
    };
    let target = match &after_slashes[end..] {
        "" => "/".to_owned(),
        query if query.starts_with('?') => format!("/{query}"),
        path => path.to_owned(),
    };
    Ok(Backchannel {
        https,
        host: host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned(),
        authority: authority.to_owned(),
        port,
        target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Entry;
    use crate::files::WorkDir;

    fn client(redirect: &str) -> (OidcClient, String) {
        let (secret, secret_sha256) = new_secret().unwrap();
        let client = OidcClient {
            title: "Grafana".to_owned(),
            redirect_uris: vec![redirect.to_owned()],
            post_logout_redirect_uris: Vec::new(),
            backchannel_logout_uri: None,
            secret_sha256,
            users: vec!["ida".to_owned()],
            groups: vec!["staff".to_owned()],
            checks: Checks::default(),
        };
        (client, secret)
    }

    #[test]
    fn redirect_uris_are_https_a_native_scheme_or_http_to_this_device() {
        for good in [
            "https://grafana.example.com/login/generic_oauth",
            "https://10.0.0.8:3000/login/generic_oauth?x=1",
            "https://[fd00::8]:8443/cb",
            "app.immich:///oauth-callback",
            "http://localhost:8400/callback",
            "http://127.0.0.1/cb",
            "http://[::1]:9/cb",
        ] {
            assert_eq!(check_redirect_uri(good), Ok(()), "{good}");
        }
        for bad in [
            "",
            "http://10.0.0.8:2283/auth/login",
            "http://localhost.example.com/cb",
            "https:///cb",
            "https://user@grafana.example.com/cb",
            "https://grafana.example.com/cb#here",
            "https://grafana.example.com/a b",
            "/login/generic_oauth",
            "1https://grafana.example.com/cb",
        ] {
            assert!(check_redirect_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_backchannel_uri_parts_are_its_scheme_host_port_and_target() {
        assert_eq!(
            backchannel("http://10.0.0.8:2283/api/oauth/backchannel-logout?realm=a").unwrap(),
            Backchannel {
                https: false,
                host: "10.0.0.8".to_owned(),
                authority: "10.0.0.8:2283".to_owned(),
                port: 2283,
                target: "/api/oauth/backchannel-logout?realm=a".to_owned(),
            }
        );
        let plain = backchannel("https://nc.example.com").unwrap();
        assert_eq!((plain.port, plain.target.as_str()), (443, "/"));
        let query = backchannel("http://app.internal?logout=1").unwrap();
        assert_eq!((query.port, query.target.as_str()), (80, "/?logout=1"));
        let six = backchannel("https://[fd00::8]:8443/logout").unwrap();
        assert_eq!(
            (six.host.as_str(), six.authority.as_str(), six.port),
            ("fd00::8", "[fd00::8]:8443", 8443)
        );
        assert!(backchannel("https://nc.example.com:0/logout").is_err());
        assert!(backchannel("https://nc.example.com:65536/logout").is_err());
        assert!(backchannel("https://nc.example.com:x/logout").is_err());
    }

    #[test]
    fn a_backchannel_uri_is_http_or_https_with_a_host() {
        assert_eq!(
            check_backchannel_uri("http://10.0.0.8:2283/api/oauth/backchannel-logout"),
            Ok(())
        );
        assert_eq!(
            check_backchannel_uri(
                "https://nc.example.com/index.php/apps/user_oidc/backchannel-logout/portal"
            ),
            Ok(())
        );
        assert!(check_backchannel_uri("app.immich:///logout").is_err());
        assert!(check_backchannel_uri("https://nc.example.com/logout#x").is_err());
    }

    #[test]
    fn a_secret_is_32_random_bytes_kept_only_as_its_sha256() {
        let (client, secret) = client("https://grafana.example.com/login/generic_oauth");
        assert_eq!(secret.len(), 43);
        assert!(!client.secret_sha256.contains(&secret));
        assert!(client.secret_matches(&secret));
        assert!(!client.secret_matches(&format!("{secret}x")));
        assert!(!client.secret_matches(""));
        let (other, _) = new_secret().unwrap();
        assert_ne!(other, secret);
    }

    #[test]
    fn a_client_is_checked_whole() {
        let (good, _) = client("https://grafana.example.com/login/generic_oauth");
        assert_eq!(good.check(), Ok(()));
        let mut none = good.clone();
        none.redirect_uris.clear();
        assert!(none.check().is_err());
        let mut plain = good.clone();
        plain.post_logout_redirect_uris = vec!["http://10.0.0.8/".to_owned()];
        assert!(plain.check().is_err());
        let mut digest = good.clone();
        digest.secret_sha256 = "short".to_owned();
        assert!(digest.check().is_err());
        let mut user = good.clone();
        user.users = vec!["no spaces".to_owned()];
        assert!(user.check().is_err());
        assert!(check_name("grafana").is_ok());
        assert!(check_name("Grafana").is_err());
        assert!(check_name("-grafana").is_err());
    }

    #[test]
    fn clients_are_kept_by_id_for_their_users_and_groups() {
        let dir = WorkDir::new("oidcclients").unwrap();
        let path = dir.file(FILE);
        let mut clients = OidcClients::open(&path).unwrap();
        let (grafana, secret) = client("https://grafana.example.com/login/generic_oauth");
        assert!(clients.put("grafana", grafana.clone()).unwrap());
        let again = OidcClients::open(&path).unwrap();
        assert_eq!(again.get("grafana"), Some(&grafana));
        assert!(again.get("grafana").unwrap().secret_matches(&secret));
        let staff = ["staff".to_owned()];
        let today = "2027-01-15";
        assert_eq!(again.for_user("sam", &staff, today).count(), 1);
        assert_eq!(again.for_user("ida", &[], today).count(), 1);
        assert_eq!(again.for_user("sam", &[], today).count(), 0);
        assert!(!dir.text(FILE).unwrap().contains(&secret));
    }
}
