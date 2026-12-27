//! What the helper keeps in memory for the VPN user portal: portal sessions
//! and failed sign-ins per VPN user, apart from the admin panel's, so that
//! no admin request accepts a portal token and the two lockouts never mix.
//! Tokens are kept only as their SHA-256 digests.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

use crate::devicecheck::DeviceId;
use crate::locks::Lockouts;
use crate::secret;
use crate::sessions::Issued;

/// What a portal session may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortalScope {
    /// Everything the portal offers a VPN user.
    Full,
    /// Only enrolling the user's first authenticator key: a user without a
    /// key, signed in with the password alone while the VPN asks for codes.
    EnrollKey,
    /// Only setting the user's password: a user who opened the setup link an
    /// admin emailed them.
    Setup,
}

/// A VPN user signed in to the portal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalSession {
    pub user: String,
    pub scope: PortalScope,
    pub from: IpAddr,
    /// The token every change made in this session must include.
    pub csrf: String,
    pub created: u64,
    pub last_seen: u64,
    /// When the user last proved who they are.
    pub authenticated: u64,
    /// Whether the sign-in took a second factor of a key the user had
    /// already: an authenticator code or a passkey. A key enrolled in this
    /// session does not count.
    pub second_factor: bool,
    /// The ID of the identity provider the user signed in through, whose
    /// own checks count as the second factor; none for a sign-in here.
    pub provider: Option<String>,
    /// When the user last used a passkey or an authenticator code here, for
    /// the apps that need one; a sign-in through a provider is none.
    pub confirmed: Option<u64>,
    /// When the user last used each app that needs one, by its kind and
    /// name, such as `web/wiki`.
    pub used: BTreeMap<String, u64>,
    /// The device the session's browser was found to run on, for the apps
    /// that need a compliant one.
    pub device: Option<DeviceId>,
    /// The web apps opened in this session, by name: the audit log gets one
    /// line for each.
    pub opened: BTreeSet<String>,
}

impl PortalSession {
    /// Whether the app `app` opens at `now` without another passkey or code:
    /// the user gave one, or used the app, within the last `window` seconds.
    pub fn is_confirmed(&self, app: &str, window: u64, now: u64) -> bool {
        [self.confirmed.as_ref(), self.used.get(app)]
            .into_iter()
            .flatten()
            .any(|at| now < at.saturating_add(window))
    }
}

/// PORTAL_CONNECTIONS_KEEP_ALIVE as the settings `get` reads it, or false
/// when it names none: whether an open SSH terminal or VNC desktop keeps its
/// portal session alive while the user neither types nor clicks.
pub fn connections_keep_alive(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
) -> Result<bool, String> {
    match get("PORTAL_CONNECTIONS_KEEP_ALIVE")?
        .as_deref()
        .map(str::trim)
    {
        None | Some("" | "false") => Ok(false),
        Some("true") => Ok(true),
        Some(other) => Err(format!(
            "PORTAL_CONNECTIONS_KEEP_ALIVE: '{other}' is not true or false"
        )),
    }
}

/// The SHA-256 of a portal session's token. It names the session and signs
/// no one in.
pub type SessionDigest = [u8; 32];

/// Live portal sessions with an idle limit and an absolute limit, in
/// seconds.
pub struct PortalSessions {
    by_digest: HashMap<SessionDigest, PortalSession>,
    idle: u64,
    max: u64,
}

impl PortalSessions {
    pub fn new(idle: u64, max: u64) -> PortalSessions {
        PortalSessions {
            by_digest: HashMap::new(),
            idle,
            max,
        }
    }

    /// When `session` ends unless it is used again.
    pub fn expires(&self, session: &PortalSession) -> u64 {
        (session.last_seen + self.idle).min(session.created + self.max)
    }

    /// Starts a session for `user`, signed in with a second factor when
    /// `second_factor`, and returns its tokens.
    pub fn create(
        &mut self,
        user: &str,
        scope: PortalScope,
        from: IpAddr,
        second_factor: bool,
        now: u64,
    ) -> Result<Issued, String> {
        self.open(user, scope, from, second_factor, None, now)
    }

    /// Starts a full session for `user`, signed in through the identity
    /// provider `provider`, and returns its tokens.
    pub fn create_through(
        &mut self,
        user: &str,
        provider: &str,
        from: IpAddr,
        now: u64,
    ) -> Result<Issued, String> {
        self.open(
            user,
            PortalScope::Full,
            from,
            true,
            Some(provider.to_owned()),
            now,
        )
    }

    fn open(
        &mut self,
        user: &str,
        scope: PortalScope,
        from: IpAddr,
        second_factor: bool,
        provider: Option<String>,
        now: u64,
    ) -> Result<Issued, String> {
        self.by_digest.retain(|_digest, session| {
            now < (session.last_seen + self.idle).min(session.created + self.max)
        });
        let token = secret::token()?;
        let csrf = secret::token()?;
        let session = PortalSession {
            user: user.to_owned(),
            scope,
            from,
            csrf: csrf.clone(),
            created: now,
            last_seen: now,
            authenticated: now,
            second_factor,
            confirmed: (second_factor && provider.is_none()).then_some(now),
            provider,
            used: BTreeMap::new(),
            device: None,
            opened: BTreeSet::new(),
        };
        let expires = self.expires(&session);
        self.by_digest.insert(secret::digest(&token), session);
        Ok(Issued {
            token,
            csrf,
            expires,
        })
    }

    /// Where `user`'s live sessions were signed in from.
    pub fn addresses_of(&self, user: &str, now: u64) -> Vec<IpAddr> {
        self.by_digest
            .values()
            .filter(|session| session.user == user && now < self.expires(session))
            .map(|session| session.from)
            .collect()
    }

    /// When the live full-access session whose token's SHA-256 is `digest`
    /// ends, its idle timer left as it is; none once it has ended.
    pub fn end_of(&self, digest: &SessionDigest, now: u64) -> Option<u64> {
        let session = self.by_digest.get(digest)?;
        let expires = self.expires(session);
        (now < expires && session.scope == PortalScope::Full).then_some(expires)
    }

    /// The live session for `token`, with its idle timer restarted. An
    /// expired session is removed and not returned.
    pub fn touch(&mut self, token: &str, now: u64) -> Option<PortalSession> {
        self.touch_digest(&secret::digest(token), now)
    }

    /// The live session whose token's SHA-256 is `digest`, with its idle
    /// timer restarted. An expired session is removed and not returned.
    pub fn touch_digest(&mut self, digest: &SessionDigest, now: u64) -> Option<PortalSession> {
        if !self.lives(digest, now) {
            return None;
        }
        let session = self.by_digest.get_mut(digest)?;
        session.last_seen = now;
        Some(session.clone())
    }

    /// The live session whose token's SHA-256 is `digest`, its idle timer
    /// left running. An expired session is removed and not returned.
    pub fn peek(&mut self, digest: &SessionDigest, now: u64) -> Option<PortalSession> {
        match self.lives(digest, now) {
            true => self.by_digest.get(digest).cloned(),
            false => None,
        }
    }

    /// Whether the session whose token's SHA-256 is `digest` is live at
    /// `now`. An expired one is removed.
    fn lives(&mut self, digest: &SessionDigest, now: u64) -> bool {
        let live = self
            .by_digest
            .get(digest)
            .is_some_and(|session| now < self.expires(session));
        if !live {
            self.by_digest.remove(digest);
        }
        live
    }

    /// Gives the session for `token` the scope `scope`: the full portal once
    /// its user has enrolled a key, or whatever follows a setup link's
    /// password.
    pub fn rescope(&mut self, token: &str, scope: PortalScope) -> bool {
        match self.by_digest.get_mut(&secret::digest(token)) {
            Some(session) => {
                session.scope = scope;
                true
            }
            None => false,
        }
    }

    /// Records that the user of the session for `token` gave a passkey or an
    /// authenticator code at `now`; false when there is no such session.
    pub fn confirm(&mut self, token: &str, now: u64) -> bool {
        match self.by_digest.get_mut(&secret::digest(token)) {
            Some(session) => {
                session.confirmed = Some(now);
                true
            }
            None => false,
        }
    }

    /// Whether the app `app` opens in the session whose token's SHA-256 is
    /// `digest` without another passkey or code, as
    /// [`PortalSession::is_confirmed`] tells. A use that needs none is
    /// recorded, so an app in use goes on opening; one that needs another
    /// leaves the times as they are.
    pub fn use_app(&mut self, digest: &SessionDigest, app: &str, window: u64, now: u64) -> bool {
        match self.by_digest.get_mut(digest) {
            Some(session) if session.is_confirmed(app, window, now) => {
                session.used.insert(app.to_owned(), now);
                true
            }
            Some(_) | None => false,
        }
    }

    /// Records that the browser of the session whose token's SHA-256 is
    /// `digest` runs on `device`; false when there is no such session.
    pub fn found_on(&mut self, digest: &SessionDigest, device: DeviceId) -> bool {
        match self.by_digest.get_mut(digest) {
            Some(session) => {
                session.device = Some(device);
                true
            }
            None => false,
        }
    }

    /// Records that the web app `name` was opened in the session whose
    /// token's SHA-256 is `digest`. The first time, returns the address the
    /// session was signed in from.
    pub fn first_opening(&mut self, digest: &SessionDigest, name: &str) -> Option<IpAddr> {
        let session = self.by_digest.get_mut(digest)?;
        session
            .opened
            .insert(name.to_owned())
            .then_some(session.from)
    }

    pub fn end(&mut self, token: &str) -> bool {
        self.by_digest.remove(&secret::digest(token)).is_some()
    }

    /// Ends every session of `user` but the one for `keep`; how many ended.
    pub fn end_user(&mut self, user: &str, keep: Option<&str>) -> usize {
        let kept = keep.map(secret::digest);
        let before = self.by_digest.len();
        self.by_digest
            .retain(|digest, session| session.user != user || kept.as_ref() == Some(digest));
        before - self.by_digest.len()
    }
}

/// Failed portal sign-ins in a row per VPN user: `max` of them lock the user
/// out of the portal for `window` seconds, or longer when they were locked
/// out before and each lock lasts twice as long.
pub struct UserLockout(Lockouts<String>);

impl UserLockout {
    pub fn new(max: u32, window: u64) -> UserLockout {
        UserLockout(Lockouts::new(max, window))
    }

    /// Sets whether each further lockout of a user lasts twice as long as the
    /// one before, and how many seconds it lasts at most by that.
    pub fn set_growth(&mut self, double: bool, longest: u64) {
        self.0.set_growth(double, longest);
    }

    /// Seconds left of `user`'s lockout, if they are locked out.
    pub fn locked(&self, user: &str, now: u64) -> Option<u64> {
        self.0.locked(user, now)
    }

    /// Counts a failure; how many seconds the user is locked out for when
    /// this one does it.
    pub fn failure(&mut self, user: &str, now: u64) -> Option<u64> {
        self.0.failure(user.to_owned(), now)
    }

    pub fn success(&mut self, user: &str) {
        self.0.success(user);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));

    #[test]
    fn open_connections_keep_a_session_alive_only_once_the_setting_says_true() {
        let keep = |value: Option<&str>| {
            connections_keep_alive(&|name: &str| {
                assert_eq!(name, "PORTAL_CONNECTIONS_KEEP_ALIVE");
                Ok(value.map(str::to_owned))
            })
        };
        assert!(!keep(None).unwrap());
        assert!(!keep(Some(" false ")).unwrap());
        assert!(keep(Some("true")).unwrap());
        assert!(
            keep(Some("maybe"))
                .unwrap_err()
                .contains("PORTAL_CONNECTIONS_KEEP_ALIVE")
        );
    }

    #[test]
    fn peeking_finds_a_live_session_without_keeping_it_alive() {
        let mut sessions = PortalSessions::new(60, 300);
        let issued = sessions
            .create("sam", PortalScope::Full, FROM, false, 0)
            .unwrap();
        let digest = secret::digest(&issued.token);
        assert_eq!(sessions.peek(&digest, 50).unwrap().user, "sam");
        assert!(sessions.peek(&digest, 61).is_none());
        assert!(sessions.touch(&issued.token, 61).is_none());
        let touched = sessions
            .create("sam", PortalScope::Full, FROM, false, 0)
            .unwrap();
        let digest = secret::digest(&touched.token);
        assert!(sessions.touch(&touched.token, 50).is_some());
        assert!(sessions.peek(&digest, 100).is_some());
        assert_eq!(
            sessions.touch_digest(&digest, 105).unwrap().last_seen,
            105,
            "the digest restarts the timer as the token does"
        );
        assert!(sessions.peek(&digest, 160).is_some());
        assert!(sessions.touch_digest(&digest, 165).is_none());
        assert!(sessions.peek(&secret::digest("no-such-token"), 0).is_none());
    }

    #[test]
    fn a_session_lives_until_idle_or_old_and_can_be_widened_and_ended() {
        let mut sessions = PortalSessions::new(60, 300);
        let issued = sessions
            .create("sam", PortalScope::EnrollKey, FROM, false, 0)
            .unwrap();
        let session = sessions.touch(&issued.token, 50).unwrap();
        assert_eq!(
            (session.user.as_str(), session.scope, session.second_factor),
            ("sam", PortalScope::EnrollKey, false)
        );
        assert!(sessions.rescope(&issued.token, PortalScope::Full));
        let widened = sessions.touch(&issued.token, 100).unwrap();
        assert_eq!(
            (widened.scope, widened.second_factor),
            (PortalScope::Full, false),
            "a key enrolled in the session is no second factor"
        );
        assert!(sessions.touch(&issued.token, 161).is_none());
        let long = sessions
            .create("sam", PortalScope::Full, FROM, true, 0)
            .unwrap();
        assert!(sessions.touch(&long.token, 1).unwrap().second_factor);
        for now in [50, 100, 150, 200, 250] {
            assert!(sessions.touch(&long.token, now).is_some());
        }
        assert!(sessions.touch(&long.token, 300).is_none());
        let first = sessions
            .create("sam", PortalScope::Full, FROM, false, 400)
            .unwrap();
        let second = sessions
            .create("sam", PortalScope::Full, FROM, false, 400)
            .unwrap();
        let other = sessions
            .create("riley", PortalScope::Full, FROM, false, 400)
            .unwrap();
        assert_eq!(sessions.end_user("sam", Some(&first.token)), 1);
        assert!(sessions.touch(&first.token, 401).is_some());
        assert!(sessions.touch(&second.token, 401).is_none());
        assert!(sessions.end(&other.token));
        assert!(!sessions.end(&other.token));
    }

    #[test]
    fn an_app_opens_while_a_passkey_or_code_or_its_last_use_is_recent() {
        let mut sessions = PortalSessions::new(600, 3_600);
        let signed_in = sessions
            .create("sam", PortalScope::Full, FROM, true, 0)
            .unwrap()
            .token;
        let digest = secret::digest(&signed_in);
        assert!(sessions.use_app(&digest, "web/wiki", 60, 59));
        assert!(!sessions.use_app(&digest, "ssh/build", 60, 60));
        for now in [118, 177, 236] {
            assert!(
                sessions.use_app(&digest, "web/wiki", 60, now),
                "an app in use goes on opening at {now}"
            );
        }
        assert!(!sessions.use_app(&digest, "web/wiki", 60, 296));
        assert!(
            !sessions.use_app(&digest, "web/wiki", 60, 297),
            "a refused use renews nothing"
        );
        assert!(
            sessions.use_app(&digest, "web/wiki", 120, 297),
            "the time is the app's own"
        );
        assert!(sessions.confirm(&signed_in, 300));
        assert!(sessions.use_app(&digest, "ssh/build", 60, 301));
        assert!(!sessions.confirm("no-such-token", 300));
        assert!(!sessions.use_app(&secret::digest("no-such-token"), "ssh/build", 60, 301));
    }

    #[test]
    fn a_session_keeps_the_device_its_browser_was_found_on_last() {
        let mut sessions = PortalSessions::new(600, 3_600);
        let issued = sessions
            .create("sam", PortalScope::Full, FROM, true, 0)
            .unwrap();
        let digest = secret::digest(&issued.token);
        assert_eq!(sessions.peek(&digest, 1).unwrap().device, None);
        for text in [
            "1f0e7a52-9c1d-4b8a-8a39-2f6f6f0c1d2e",
            "2b7f6b1e-53a0-4b0c-9a55-0d3c1f5a7e91",
        ] {
            let device = DeviceId::parse(text).unwrap();
            assert!(sessions.found_on(&digest, device.clone()));
            assert_eq!(sessions.peek(&digest, 1).unwrap().device, Some(device));
        }
        let unknown = secret::digest("no-such-token");
        let device = DeviceId::parse("1f0e7a52-9c1d-4b8a-8a39-2f6f6f0c1d2e").unwrap();
        assert!(!sessions.found_on(&unknown, device));
    }

    #[test]
    fn each_app_is_opened_for_the_first_time_once_in_a_session() {
        let mut sessions = PortalSessions::new(600, 3_600);
        let digests: Vec<SessionDigest> = (0..2)
            .map(|_| {
                let issued = sessions
                    .create("sam", PortalScope::Full, FROM, false, 0)
                    .unwrap();
                secret::digest(&issued.token)
            })
            .collect();
        for digest in &digests {
            assert_eq!(sessions.first_opening(digest, "wiki"), Some(FROM));
            assert_eq!(sessions.first_opening(digest, "wiki"), None);
            assert_eq!(sessions.first_opening(digest, "nas"), Some(FROM));
        }
        let unknown = secret::digest("no-such-token");
        assert_eq!(sessions.first_opening(&unknown, "wiki"), None);
    }

    #[test]
    fn only_a_passkey_or_code_given_here_confirms_a_sign_in() {
        let mut sessions = PortalSessions::new(600, 3_600);
        let password = sessions
            .create("sam", PortalScope::Full, FROM, false, 0)
            .unwrap()
            .token;
        let provider = sessions
            .create_through("sam", "google", FROM, 0)
            .unwrap()
            .token;
        for token in [password, provider] {
            let digest = secret::digest(&token);
            assert!(!sessions.use_app(&digest, "web/wiki", 60, 1));
            assert!(sessions.confirm(&token, 1));
            assert!(sessions.use_app(&digest, "web/wiki", 60, 2));
        }
    }

    #[test]
    fn the_addresses_of_a_user_are_those_of_their_live_sessions() {
        let mut sessions = PortalSessions::new(60, 300);
        let away = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9));
        sessions
            .create("sam", PortalScope::Full, FROM, false, 0)
            .unwrap();
        sessions
            .create("sam", PortalScope::Full, away, false, 50)
            .unwrap();
        sessions
            .create("riley", PortalScope::Full, away, false, 50)
            .unwrap();
        let mut both = sessions.addresses_of("sam", 55);
        both.sort();
        assert_eq!(both, [away, FROM]);
        assert_eq!(sessions.addresses_of("sam", 70), [away]);
        assert!(sessions.addresses_of("sam", 400).is_empty());
        assert!(sessions.addresses_of("alex", 55).is_empty());
    }

    #[test]
    fn failures_in_a_row_lock_a_user_out_for_the_window() {
        let mut lockout = UserLockout::new(3, 900);
        assert_eq!(lockout.failure("sam", 10), None);
        assert_eq!(lockout.failure("sam", 11), None);
        assert_eq!(lockout.locked("sam", 12), None);
        assert_eq!(lockout.failure("sam", 12), Some(900));
        assert_eq!(lockout.locked("sam", 12), Some(900));
        assert_eq!(lockout.locked("riley", 12), None);
        assert_eq!(lockout.locked("sam", 912), None);
        lockout.success("sam");
        assert_eq!(lockout.locked("sam", 13), None);
    }
}
