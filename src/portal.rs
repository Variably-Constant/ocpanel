//! What the helper keeps in memory for the VPN user portal: portal sessions
//! and failed sign-ins per VPN user, apart from the admin panel's, so that
//! no admin request accepts a portal token and the two lockouts never mix.
//! Tokens are kept only as their SHA-256 digests.

use std::collections::HashMap;
use std::net::IpAddr;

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

/// Live portal sessions with an idle limit and an absolute limit, in
/// seconds.
pub struct PortalSessions {
    by_digest: HashMap<[u8; 32], PortalSession>,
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
            provider,
        };
        let expires = self.expires(&session);
        self.by_digest.insert(secret::digest(&token), session);
        Ok(Issued {
            token,
            csrf,
            expires,
        })
    }

    /// When the live full-access session whose token's SHA-256 is `digest`
    /// ends, its idle timer left as it is; none once it has ended.
    pub fn end_of(&self, digest: &[u8; 32], now: u64) -> Option<u64> {
        let session = self.by_digest.get(digest)?;
        let expires = self.expires(session);
        (now < expires && session.scope == PortalScope::Full).then_some(expires)
    }

    /// The live session for `token`, with its idle timer restarted. An
    /// expired session is removed and not returned.
    pub fn touch(&mut self, token: &str, now: u64) -> Option<PortalSession> {
        let key = secret::digest(token);
        let live = self
            .by_digest
            .get(&key)
            .is_some_and(|session| now < self.expires(session));
        if !live {
            self.by_digest.remove(&key);
            return None;
        }
        let session = self.by_digest.get_mut(&key)?;
        session.last_seen = now;
        Some(session.clone())
    }

    /// The live session for `token`, its idle timer left running. An expired
    /// session is removed and not returned.
    pub fn peek(&mut self, token: &str, now: u64) -> Option<PortalSession> {
        let key = secret::digest(token);
        let live = self
            .by_digest
            .get(&key)
            .is_some_and(|session| now < self.expires(session));
        if !live {
            self.by_digest.remove(&key);
            return None;
        }
        self.by_digest.get(&key).cloned()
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
/// out of the portal for `window` seconds after the last one.
pub struct UserLockout {
    failures: HashMap<String, (u32, u64)>,
    max: u32,
    window: u64,
}

impl UserLockout {
    pub fn new(max: u32, window: u64) -> UserLockout {
        UserLockout {
            failures: HashMap::new(),
            max,
            window,
        }
    }

    /// Seconds left of `user`'s lockout, if they are locked out.
    pub fn locked(&self, user: &str, now: u64) -> Option<u64> {
        let (count, last) = self.failures.get(user)?;
        let until = last + self.window;
        (*count >= self.max && now < until).then_some(until - now)
    }

    /// Counts a failure; true when it locks the user out.
    pub fn failure(&mut self, user: &str, now: u64) -> bool {
        let window = self.window;
        self.failures
            .retain(|_user, (_count, last)| now < *last + window);
        let entry = self.failures.entry(user.to_owned()).or_insert((0, now));
        entry.0 += 1;
        entry.1 = now;
        entry.0 >= self.max
    }

    pub fn success(&mut self, user: &str) {
        self.failures.remove(user);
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
        assert_eq!(sessions.peek(&issued.token, 50).unwrap().user, "sam");
        assert!(sessions.peek(&issued.token, 61).is_none());
        assert!(sessions.touch(&issued.token, 61).is_none());
        let touched = sessions
            .create("sam", PortalScope::Full, FROM, false, 0)
            .unwrap();
        assert!(sessions.touch(&touched.token, 50).is_some());
        assert!(sessions.peek(&touched.token, 100).is_some());
        assert!(sessions.peek(&touched.token, 111).is_none());
        assert!(sessions.peek("no-such-token", 0).is_none());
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
    fn failures_in_a_row_lock_a_user_out_for_the_window() {
        let mut lockout = UserLockout::new(3, 900);
        assert!(!lockout.failure("sam", 10));
        assert!(!lockout.failure("sam", 11));
        assert_eq!(lockout.locked("sam", 12), None);
        assert!(lockout.failure("sam", 12));
        assert_eq!(lockout.locked("sam", 12), Some(900));
        assert_eq!(lockout.locked("riley", 12), None);
        assert_eq!(lockout.locked("sam", 912), None);
        lockout.success("sam");
        assert_eq!(lockout.locked("sam", 13), None);
    }
}
