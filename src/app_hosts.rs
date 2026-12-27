//! The host names web apps open at: one an admin gives an app, or the app's
//! name under the domain PORTAL_APPS_DOMAIN gives them all. At a host name an
//! app has a browser origin to itself, which the portal's session cookie is
//! never sent to. A browser signed in to the portal gets there with a short
//! code, and the token it then keeps for that app refers to the portal
//! session, so it ends with it.

use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::error::Unspecified;
use aws_lc_rs::hmac;
use data_encoding::{BASE64URL_NOPAD, DecodeError};

use crate::config::{Host, MAX_NAME_LEN};
use crate::devicecheck::DeviceId;
use crate::oidcgrants::CODE_LIFETIME;
use crate::portal::SessionDigest;
use crate::secret;
use crate::tls::covers;
use crate::webapps::{self, WebApp};

/// Bytes in a session's digest and in an HMAC-SHA256 tag.
const DIGEST_LEN: usize = 32;

/// Bytes in the time a code ends at.
const TIME_LEN: usize = 8;

/// Bytes in a token: the session's digest and the tag.
const TOKEN_LEN: usize = DIGEST_LEN * 2;

/// Bytes in a code: the session's digest, the time it ends at and the tag.
const CODE_LEN: usize = DIGEST_LEN * 2 + TIME_LEN;

/// What a tag is made over begins with one of these, so that what was made for
/// one use is never taken for another.
const TOKEN_LABEL: &[u8] = b"app token\0";
const CODE_LABEL: &[u8] = b"app code\0";
const DEVICE_STEP_LABEL: &[u8] = b"device step\0";
const DEVICE_PROOF_LABEL: &[u8] = b"device proof\0";

/// Reads the host name an admin types for one app, in lower case; none for
/// an empty field.
pub fn parse(text: &str) -> Result<Option<String>, String> {
    match text.trim() {
        "" => Ok(None),
        text => Host::typed_name(text).map(Some),
    }
}

/// PORTAL_APPS_DOMAIN as the settings `get` reads it: the domain every app
/// without a host name of its own opens under, or none.
pub fn domain(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
) -> Result<Option<String>, String> {
    match get("PORTAL_APPS_DOMAIN")? {
        Some(value) => parse(&value).map_err(|error| format!("PORTAL_APPS_DOMAIN: {error}")),
        None => Ok(None),
    }
}

/// The web apps by name, with the names that lead to them.
#[derive(Debug, Clone)]
pub struct Names<'a> {
    apps: &'a BTreeMap<String, WebApp>,
    /// The domain apps without a host name of their own open under.
    domain: Option<String>,
    /// The host names of the server's own pages and of the VPN.
    own: &'a [String],
}

impl<'a> Names<'a> {
    pub fn new(
        apps: &'a BTreeMap<String, WebApp>,
        domain: Option<String>,
        own: &'a [String],
    ) -> Names<'a> {
        Names { apps, domain, own }
    }

    /// The app that opens at `host`, a name in lower case: the one an admin
    /// gave it, else, under the domain, the one its first label names. None
    /// at a name of the server's own.
    pub fn app_at(&self, host: &str) -> Option<&'a str> {
        if self.own.iter().any(|own| own == host) {
            return None;
        }
        let mut apps = self.apps.iter();
        if let Some((name, _app)) = apps.find(|(_name, app)| app.host.as_deref() == Some(host)) {
            return Some(name);
        }
        let label = host
            .strip_suffix(self.domain.as_deref()?)?
            .strip_suffix('.')?;
        let (name, app) = self.apps.get_key_value(label)?;
        app.host.is_none().then_some(name.as_str())
    }

    /// The name of the app a request at `host` is for: the one that opens
    /// there, else, under the domain, whatever name its first label is. An
    /// app of that name need not exist, so that a browser that is not signed
    /// in cannot find out which do. None at any other host name.
    pub fn meant_by(&self, host: &str) -> Option<String> {
        if let Some(name) = self.app_at(host) {
            return Some(name.to_owned());
        }
        if self.own.iter().any(|own| own == host) {
            return None;
        }
        let label = host
            .strip_suffix(self.domain.as_deref()?)?
            .strip_suffix('.')?;
        webapps::is_path_name(label).then(|| label.to_owned())
    }

    /// The host name the app `name` opens at; none when it opens at its
    /// path.
    pub fn host_of(&self, name: &str) -> Option<String> {
        self.wanted(name)
            .filter(|host| host.len() <= MAX_NAME_LEN && self.app_at(host) == Some(name))
    }

    /// Why the app `name` opens at its path in place of the host name it
    /// should have; none when it opens where it should.
    pub fn problem(&self, name: &str) -> Option<String> {
        match self.host_of(name) {
            Some(_host) => None,
            None => self.check(name).err(),
        }
    }

    /// Whether the app `name` can have the host name it should have: one of
    /// a DNS name's length that leads neither to the server's own pages nor
    /// to another app.
    pub fn check(&self, name: &str) -> Result<(), String> {
        let Some(host) = self.wanted(name) else {
            return Ok(());
        };
        if host.len() > MAX_NAME_LEN {
            return Err(format!(
                "the host name {host} has {} characters, and at most {MAX_NAME_LEN} are allowed",
                host.len()
            ));
        }
        if self.own.contains(&host) {
            return Err(format!(
                "the host name {host} is this server's own; give the app another one"
            ));
        }
        let taken = self
            .apps
            .keys()
            .find(|other| *other != name && self.wanted(other).as_ref() == Some(&host));
        match taken {
            Some(other) => Err(format!(
                "the host name {host} is where the web app {other} opens"
            )),
            None => Ok(()),
        }
    }

    /// The names certificates are needed for, so that browsers trust every
    /// host name an app opens at. Those under the domain share a wildcard,
    /// which names no app. Browsers take no wildcard right below a domain of
    /// one label, so there each app's host name is listed.
    pub fn certificate_names(&self) -> BTreeSet<String> {
        let mut names: BTreeSet<String> = self
            .domain
            .iter()
            .filter(|domain| domain.contains('.'))
            .map(|domain| format!("*.{domain}"))
            .filter(|name| name.len() <= MAX_NAME_LEN)
            .collect();
        for host in self.apps.keys().filter_map(|name| self.host_of(name)) {
            if !names.iter().any(|name| covers(name, &host)) {
                names.insert(host);
            }
        }
        names
    }

    /// The host name the app `name` should have: its own, else its name
    /// under the domain.
    fn wanted(&self, name: &str) -> Option<String> {
        let app = self.apps.get(name)?;
        match (&app.host, &self.domain) {
            (Some(host), _) => Some(host.clone()),
            (None, Some(domain)) => Some(format!("{name}.{domain}")),
            (None, None) => None,
        }
    }
}

/// The apps a code or token is good for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience<'a> {
    /// The one of this name, at its host name.
    App(&'a str),
    /// All that open at their paths, which share one origin.
    Paths,
}

impl Audience<'_> {
    /// The app's name, which is never empty, or nothing for the shared
    /// origin.
    fn text(&self) -> &str {
        match self {
            Audience::App(name) => name,
            Audience::Paths => "",
        }
    }
}

/// Why a code or token is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// It is not base64url text.
    NotBase64(DecodeError),
    /// It is base64url text of the wrong length, which this is in bytes.
    WrongLength(usize),
    /// Its tag does not match: this helper did not make it for those apps.
    Forged,
    /// The code's time is over.
    Expired,
}

impl From<DecodeError> for Refused {
    fn from(error: DecodeError) -> Refused {
        Refused::NotBase64(error)
    }
}

/// A tag that does not match is the only way its check fails.
impl From<Unspecified> for Refused {
    fn from(_: Unspecified) -> Refused {
        Refused::Forged
    }
}

/// Makes and checks the codes and tokens that take a portal session to the
/// web apps, and those that tell it which device its browser runs on. Each
/// has the digest the session is kept under and a tag made with a key this
/// helper alone has, until it stops.
pub struct SignIns {
    key: hmac::Key,
}

impl SignIns {
    /// Starts with a new random key.
    pub fn new() -> Result<SignIns, String> {
        let bytes = secret::random_bytes::<DIGEST_LEN>()?;
        Ok(SignIns {
            key: hmac::Key::new(hmac::HMAC_SHA256, &bytes),
        })
    }

    /// The token a browser keeps to open `audience` in the portal session
    /// `session`.
    pub fn token(&self, session: &SessionDigest, audience: Audience) -> String {
        let tag = hmac::sign(&self.key, &token_text(session, audience));
        BASE64URL_NOPAD.encode(&[session.as_slice(), tag.as_ref()].concat())
    }

    /// The portal session a token for `audience` refers to, which may have
    /// ended.
    pub fn session_of(&self, token: &str, audience: Audience) -> Result<SessionDigest, Refused> {
        let bytes = decoded(token, TOKEN_LEN)?;
        let (session, tag) = split(&bytes);
        hmac::verify(&self.key, &token_text(&session, audience), tag)?;
        Ok(session)
    }

    /// A code that takes the portal session `session` to `audience` within
    /// [`CODE_LIFETIME`] seconds of `now`.
    pub fn code(&self, session: &SessionDigest, audience: Audience, now: u64) -> String {
        self.signed(CODE_LABEL, session, audience.text(), now)
    }

    /// The portal session a code takes to `audience`.
    pub fn redeem(
        &self,
        code: &str,
        audience: Audience,
        now: u64,
    ) -> Result<SessionDigest, Refused> {
        self.checked(CODE_LABEL, code, audience.text(), now)
    }

    /// A code with which a page inside the VPN finds out, within
    /// [`CODE_LIFETIME`] seconds of `now`, which device the browser of the
    /// portal session `session` runs on, and sends the browser back to the
    /// portal's page `page` alone.
    pub fn device_step(&self, session: &SessionDigest, page: &str, now: u64) -> String {
        self.signed(DEVICE_STEP_LABEL, session, page, now)
    }

    /// The portal session such a code was made for, when the browser goes
    /// back to `page`.
    pub fn step_for(&self, code: &str, page: &str, now: u64) -> Result<SessionDigest, Refused> {
        self.checked(DEVICE_STEP_LABEL, code, page, now)
    }

    /// The proof that the browser of the portal session `session` runs on
    /// `device`, good for [`CODE_LIFETIME`] seconds from `now`.
    pub fn device_proof(&self, session: &SessionDigest, device: &DeviceId, now: u64) -> String {
        self.signed(DEVICE_PROOF_LABEL, session, device.as_str(), now)
    }

    /// The portal session that `proof` proves to run on `device`.
    pub fn proven(
        &self,
        proof: &str,
        device: &DeviceId,
        now: u64,
    ) -> Result<SessionDigest, Refused> {
        self.checked(DEVICE_PROOF_LABEL, proof, device.as_str(), now)
    }

    /// `session` and the time [`CODE_LIFETIME`] seconds from `now`, with a
    /// tag over them, over what `label` says they are for, and over `about`.
    fn signed(&self, label: &[u8], session: &SessionDigest, about: &str, now: u64) -> String {
        let expires = (now + CODE_LIFETIME).to_be_bytes();
        let tag = hmac::sign(&self.key, &code_text(label, session, &expires, about));
        BASE64URL_NOPAD.encode(&[session.as_slice(), &expires, tag.as_ref()].concat())
    }

    /// The session in `code`, when this helper made it for `label` and
    /// `about` and its time is not over.
    fn checked(
        &self,
        label: &[u8],
        code: &str,
        about: &str,
        now: u64,
    ) -> Result<SessionDigest, Refused> {
        let bytes = decoded(code, CODE_LEN)?;
        let (session, rest) = split(&bytes);
        let (time, tag) = rest.split_at(TIME_LEN);
        let mut expires = [0u8; TIME_LEN];
        expires.copy_from_slice(time);
        hmac::verify(&self.key, &code_text(label, &session, &expires, about), tag)?;
        if now >= u64::from_be_bytes(expires) {
            return Err(Refused::Expired);
        }
        Ok(session)
    }
}

/// The portal session a token refers to, for the web process, which has no
/// key to check the token's tag with: only for a token the helper accepted.
pub fn session_in(token: &str) -> Result<SessionDigest, Refused> {
    Ok(split(&decoded(token, TOKEN_LEN)?).0)
}

/// What a token's tag is made over.
fn token_text(session: &SessionDigest, audience: Audience) -> Vec<u8> {
    [TOKEN_LABEL, session.as_slice(), audience.text().as_bytes()].concat()
}

/// What the tag of a code or proof is made over.
fn code_text(
    label: &[u8],
    session: &SessionDigest,
    expires: &[u8; TIME_LEN],
    about: &str,
) -> Vec<u8> {
    [label, session.as_slice(), expires, about.as_bytes()].concat()
}

/// The bytes of a code or token, when there are `length` of them.
fn decoded(text: &str, length: usize) -> Result<Vec<u8>, Refused> {
    let bytes = BASE64URL_NOPAD.decode(text.as_bytes())?;
    if bytes.len() != length {
        return Err(Refused::WrongLength(bytes.len()));
    }
    Ok(bytes)
}

/// The session's digest a code or token begins with, and the rest of it.
fn split(bytes: &[u8]) -> (SessionDigest, &[u8]) {
    let (first, rest) = bytes.split_at(DIGEST_LEN);
    let mut session = [0u8; DIGEST_LEN];
    session.copy_from_slice(first);
    (session, rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appchecks::Checks;
    use crate::applook::Look;
    use crate::webapps::Target;

    const DOMAIN: &str = "apps.example.com";

    /// The names of the server's own pages in these tests.
    fn own() -> Vec<String> {
        ["vpn.example.com", "portal.apps.example.com"]
            .map(str::to_owned)
            .to_vec()
    }

    /// Apps by name, each with the host name an admin gave it, if any.
    fn apps(list: &[(&str, Option<&str>)]) -> BTreeMap<String, WebApp> {
        list.iter()
            .map(|(name, host)| {
                let app = WebApp {
                    title: format!("App {name}"),
                    target: Target::parse("http://10.0.0.5/").unwrap(),
                    host: host.map(str::to_owned),
                    pin: None,
                    users: vec!["alex".to_owned()],
                    groups: Vec::new(),
                    look: Look::default(),
                    checks: Checks::default(),
                };
                ((*name).to_owned(), app)
            })
            .collect()
    }

    #[test]
    fn a_typed_host_name_is_read_in_lower_case_and_nothing_else_is_taken() {
        assert_eq!(parse("  "), Ok(None));
        assert_eq!(
            parse(" Wiki.Example.COM "),
            Ok(Some("wiki.example.com".to_owned()))
        );
        assert_eq!(parse("wiki"), Ok(Some("wiki".to_owned())));
        for (text, reason) in [
            ("https://wiki.example.com", "leave https://"),
            ("wiki.example.com/docs", "any path out"),
            ("wiki.example.com:8448", "leave the port out"),
            ("192.0.2.7", "is an address"),
            ("fd00::5", "is an address"),
            ("*.example.com", "only letters, digits, hyphens and dots"),
            ("wiki..example.com", "each dot-separated part"),
        ] {
            let error = parse(text).unwrap_err();
            assert!(error.contains(reason), "{text}: {error}");
        }
    }

    #[test]
    fn the_domain_comes_from_its_setting() {
        let read = |value: Option<&str>| {
            domain(&|name: &str| {
                assert_eq!(name, "PORTAL_APPS_DOMAIN");
                Ok(value.map(str::to_owned))
            })
        };
        assert_eq!(read(None), Ok(None));
        assert_eq!(read(Some("")), Ok(None));
        assert_eq!(read(Some("Apps.Example.com")), Ok(Some(DOMAIN.to_owned())));
        let error = read(Some("https://apps.example.com")).unwrap_err();
        assert!(error.starts_with("PORTAL_APPS_DOMAIN: "), "{error}");
    }

    #[test]
    fn each_app_opens_at_its_own_host_name_or_its_name_under_the_domain() {
        let own = own();
        let apps = apps(&[("nas", None), ("wiki", Some("docs.example.com"))]);
        let names = Names::new(&apps, Some(DOMAIN.to_owned()), &own);
        assert_eq!(names.app_at("nas.apps.example.com"), Some("nas"));
        assert_eq!(names.app_at("docs.example.com"), Some("wiki"));
        assert_eq!(names.host_of("nas").unwrap(), "nas.apps.example.com");
        assert_eq!(names.host_of("wiki").unwrap(), "docs.example.com");
        for host in [
            "wiki.apps.example.com",
            "apps.example.com",
            ".apps.example.com",
            "a.nas.apps.example.com",
            "nas.apps.example.com.evil.example",
            "nasapps.example.com",
            "other.apps.example.com",
            "vpn.example.com",
        ] {
            assert_eq!(names.app_at(host), None, "{host}");
        }
        let without = Names::new(&apps, None, &own);
        assert_eq!(without.host_of("nas"), None);
        assert_eq!(without.problem("nas"), None);
        assert_eq!(without.app_at("nas.apps.example.com"), None);
        assert_eq!(without.app_at("docs.example.com"), Some("wiki"));
        assert_eq!(without.host_of("missing"), None);
        assert_eq!(without.check("missing"), Ok(()));
    }

    #[test]
    fn a_name_under_the_domain_is_an_app_s_whether_or_not_one_has_it() {
        let own = own();
        let apps = apps(&[("nas", None), ("wiki", Some("docs.example.com"))]);
        let names = Names::new(&apps, Some(DOMAIN.to_owned()), &own);
        for (host, name) in [
            ("nas.apps.example.com", "nas"),
            ("docs.example.com", "wiki"),
            ("wiki.apps.example.com", "wiki"),
            ("missing.apps.example.com", "missing"),
        ] {
            assert_eq!(names.meant_by(host).as_deref(), Some(name), "{host}");
        }
        for host in [
            "apps.example.com",
            "a.nas.apps.example.com",
            "-nas.apps.example.com",
            "missing.example.com",
            "vpn.example.com",
            "portal.apps.example.com",
        ] {
            assert_eq!(names.meant_by(host), None, "{host}");
        }
        let without = Names::new(&apps, None, &own);
        assert_eq!(without.meant_by("nas.apps.example.com"), None);
        assert_eq!(
            without.meant_by("docs.example.com").as_deref(),
            Some("wiki")
        );
    }

    #[test]
    fn a_host_name_leads_to_one_app_and_never_to_the_server_s_own_pages() {
        let own = own();
        let apps = apps(&[
            ("alpha", Some("shared.example.com")),
            ("beta", Some("shared.example.com")),
            ("gamma", Some("nas.apps.example.com")),
            ("mail", Some("vpn.example.com")),
            ("nas", None),
            ("portal", None),
            ("wiki", None),
        ]);
        let names = Names::new(&apps, Some(DOMAIN.to_owned()), &own);
        assert_eq!(names.app_at("shared.example.com"), Some("alpha"));
        assert_eq!(names.app_at("nas.apps.example.com"), Some("gamma"));
        assert_eq!(names.app_at("vpn.example.com"), None);
        assert_eq!(names.app_at("portal.apps.example.com"), None);
        for (name, reason) in [
            ("beta", "shared.example.com is where the web app alpha"),
            ("nas", "nas.apps.example.com is where the web app gamma"),
            ("mail", "vpn.example.com is this server's own"),
            ("portal", "portal.apps.example.com is this server's own"),
        ] {
            assert_eq!(names.host_of(name), None, "{name}");
            let problem = names.problem(name).unwrap();
            let start = format!("the host name {reason}");
            assert!(problem.starts_with(&start), "{name}: {problem}");
        }
        for name in ["alpha", "gamma", "wiki"] {
            assert_eq!(names.problem(name), None, "{name}");
        }
        assert!(names.check("alpha").is_err());
        assert!(names.check("gamma").is_err());
        assert_eq!(names.check("wiki"), Ok(()));
        let longest = Names::new(&apps, Some(vec!["a"; 125].join(".")), &own);
        assert_eq!(longest.host_of("nas").unwrap().len(), MAX_NAME_LEN);
        assert_eq!(longest.host_of("wiki"), None);
        let problem = longest.problem("wiki").unwrap();
        assert!(problem.contains("at most 253"), "{problem}");
    }

    #[test]
    fn names_under_the_domain_share_a_wildcard_and_every_other_has_its_own_certificate() {
        let own = own();
        let apps = apps(&[
            ("docs", Some("docs.example.com")),
            ("inner", Some("inner.apps.example.com")),
            ("mail", Some("vpn.example.com")),
            ("nas", None),
        ]);
        let listed = |domain: Option<&str>| -> Vec<String> {
            Names::new(&apps, domain.map(str::to_owned), &own)
                .certificate_names()
                .into_iter()
                .collect()
        };
        assert_eq!(
            listed(Some(DOMAIN)),
            ["*.apps.example.com", "docs.example.com"]
        );
        assert_eq!(listed(None), ["docs.example.com", "inner.apps.example.com"]);
        assert_eq!(
            listed(Some("lan")),
            ["docs.example.com", "inner.apps.example.com", "nas.lan"]
        );
        let longest = vec!["a"; 127].join(".");
        assert_eq!(longest.len(), MAX_NAME_LEN);
        assert_eq!(
            listed(Some(&longest)),
            ["docs.example.com", "inner.apps.example.com"]
        );
    }

    #[test]
    fn a_token_is_good_for_its_own_apps_and_helper_alone() {
        let sign_ins = SignIns::new().unwrap();
        let session = secret::digest("session");
        let wiki = sign_ins.token(&session, Audience::App("wiki"));
        assert_eq!(wiki.len(), 86);
        assert_eq!(
            sign_ins.session_of(&wiki, Audience::App("wiki")),
            Ok(session)
        );
        let paths = sign_ins.token(&session, Audience::Paths);
        assert_eq!(sign_ins.session_of(&paths, Audience::Paths), Ok(session));
        assert_eq!(session_in(&wiki), Ok(session));
        assert_eq!(session_in(&paths), Ok(session));
        assert_eq!(session_in("wiki"), Err(Refused::WrongLength(3)));
        for (token, audience) in [
            (&wiki, Audience::App("nas")),
            (&wiki, Audience::Paths),
            (&paths, Audience::App("wiki")),
        ] {
            let refused = sign_ins.session_of(token, audience);
            assert_eq!(refused, Err(Refused::Forged), "{audience:?}");
        }
        let restarted = SignIns::new().unwrap();
        assert_eq!(
            restarted.session_of(&wiki, Audience::App("wiki")),
            Err(Refused::Forged)
        );
        let mut altered = BASE64URL_NOPAD.decode(wiki.as_bytes()).unwrap();
        altered[0] ^= 1;
        assert_eq!(
            sign_ins.session_of(&BASE64URL_NOPAD.encode(&altered), Audience::App("wiki")),
            Err(Refused::Forged)
        );
        assert_eq!(
            sign_ins.session_of("", Audience::App("wiki")),
            Err(Refused::WrongLength(0))
        );
        assert!(matches!(
            sign_ins.session_of("not base64url!", Audience::App("wiki")),
            Err(Refused::NotBase64(_))
        ));
    }

    #[test]
    fn a_code_is_good_for_a_minute_and_for_its_own_apps_and_helper_alone() {
        let sign_ins = SignIns::new().unwrap();
        let session = secret::digest("session");
        let wiki = Audience::App("wiki");
        let code = sign_ins.code(&session, wiki, 1_000);
        assert_eq!(code.len(), 96);
        assert_eq!(sign_ins.redeem(&code, wiki, 1_000), Ok(session));
        assert_eq!(sign_ins.redeem(&code, wiki, 1_059), Ok(session));
        let end = 1_000 + CODE_LIFETIME;
        assert_eq!(sign_ins.redeem(&code, wiki, end), Err(Refused::Expired));
        for audience in [Audience::App("nas"), Audience::Paths] {
            assert_eq!(
                sign_ins.redeem(&code, audience, 1_000),
                Err(Refused::Forged),
                "{audience:?}"
            );
        }
        let restarted = SignIns::new().unwrap();
        assert_eq!(restarted.redeem(&code, wiki, 1_000), Err(Refused::Forged));
        let mut later = BASE64URL_NOPAD.decode(code.as_bytes()).unwrap();
        later[DIGEST_LEN] = 1;
        assert_eq!(
            sign_ins.redeem(&BASE64URL_NOPAD.encode(&later), wiki, end),
            Err(Refused::Forged)
        );
        assert_eq!(
            sign_ins.session_of(&code, wiki),
            Err(Refused::WrongLength(CODE_LEN))
        );
        let token = sign_ins.token(&session, wiki);
        assert_eq!(
            sign_ins.redeem(&token, wiki, 1_000),
            Err(Refused::WrongLength(TOKEN_LEN))
        );
    }

    #[test]
    fn a_code_that_finds_a_device_and_its_proof_are_each_good_for_their_own_use_alone() {
        let sign_ins = SignIns::new().unwrap();
        let session = secret::digest("session");
        let page = "https://portal.example.com/confirm/device?to=%2Fssh%2Fbox%2F";
        let step = sign_ins.device_step(&session, page, 1_000);
        assert_eq!(sign_ins.step_for(&step, page, 1_059), Ok(session));
        let end = 1_000 + CODE_LIFETIME;
        assert_eq!(sign_ins.step_for(&step, page, end), Err(Refused::Expired));
        for other in [
            "https://evil.example/confirm/device?to=%2Fssh%2Fbox%2F",
            "https://portal.example.com/confirm/device?to=%2Fssh%2Fbox",
            "",
        ] {
            let refused = sign_ins.step_for(&step, other, 1_000);
            assert_eq!(refused, Err(Refused::Forged), "{other}");
        }
        let laptop = DeviceId::parse("1f0e7a52-9c1d-4b8a-8a39-2f6f6f0c1d2e").unwrap();
        let tablet = DeviceId::parse("2b7f6b1e-53a0-4b0c-9a55-0d3c1f5a7e91").unwrap();
        let proof = sign_ins.device_proof(&session, &laptop, 1_000);
        assert_eq!(sign_ins.proven(&proof, &laptop, 1_059), Ok(session));
        let expired = sign_ins.proven(&proof, &laptop, end);
        assert_eq!(expired, Err(Refused::Expired));
        let another = sign_ins.proven(&proof, &tablet, 1_000);
        assert_eq!(another, Err(Refused::Forged));
        // An app may be called as a device's ID is written.
        let app = Audience::App(laptop.as_str());
        let code = sign_ins.code(&session, app, 1_000);
        for refused in [
            sign_ins.redeem(&proof, app, 1_000),
            sign_ins.proven(&code, &laptop, 1_000),
            sign_ins.proven(&step, &laptop, 1_000),
            sign_ins.step_for(&proof, laptop.as_str(), 1_000),
        ] {
            assert_eq!(refused, Err(Refused::Forged));
        }
    }
}
