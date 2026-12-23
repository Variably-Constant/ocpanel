//! Signing in with a password: an admin's at the panel, checked against an
//! Argon2id hash, and a VPN user's at the portal, checked against the
//! password file's crypt hash. Each check is password work done with the
//! service released, as the prepared module tells.

use super::*;

impl Service {
    /// Signs an admin in at the panel with their password. A name no admin
    /// has is checked against the decoy hash, so that the reply takes as
    /// long as a real check. Failures count per address and per account,
    /// and every attempt is audited.
    pub(super) fn login(
        &mut self,
        name: &str,
        password: &str,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        let address = sign_in_address(from)?;
        let from = address.to_string();
        if let Some(retry_after) = self.limiter.blocked(address, now) {
            self.audit.record(
                now,
                name,
                &from,
                "login",
                Outcome::Denied,
                &format!("address blocked for {retry_after} more seconds after repeated failures"),
            )?;
            return Ok(Response::Locked { retry_after });
        }
        if let Some(problem) = store::name_problem(name) {
            let reason = format!("not an admin name: {problem}");
            return self.refuse_unknown(name, password, address, &reason, now);
        }
        let Some(admin) = self.store.get(&store::canonical_name(name)?).cloned() else {
            return self.refuse_unknown(name, password, address, "no admin of that name", now);
        };
        if let Some(until) = admin.locked_until
            && now < until
        {
            let retry_after = until - now;
            self.audit.record(
                now,
                &admin.name,
                &from,
                "login",
                Outcome::Denied,
                &format!("account locked for {retry_after} more seconds"),
            )?;
            return Ok(Response::Locked { retry_after });
        }
        if !self.admin_password_right(password, &admin.password_hash)? {
            let locked = self.mistake(&admin.name, &from, address, Mistake::Password, now)?;
            return Ok(match locked {
                true => Response::Locked {
                    retry_after: self.policy.lockout,
                },
                false => Response::Denied,
            });
        }
        if self.password_form_refuses(&admin) {
            self.audit.record(
                now,
                &admin.name,
                &from,
                "login",
                Outcome::Denied,
                "password accepted, but only owners may sign in with a password while an identity provider signs admins in",
            )?;
            return Ok(Response::Invalid {
                message: "this account signs in through an identity provider: use its button on \
                          this page"
                    .to_owned(),
            });
        }
        self.limiter.success(address);
        self.password_accepted(&admin, address, &Accepted::password(), now)
    }

    /// Refuses a sign-in for a name no admin has, for `reason`, once the
    /// password was checked against the decoy hash.
    fn refuse_unknown(
        &mut self,
        name: &str,
        password: &str,
        address: IpAddr,
        reason: &str,
        now: u64,
    ) -> Result<Response, String> {
        let decoy = self.hasher.decoy().to_owned();
        if self.admin_password_right(password, &decoy)? {
            return Err("the decoy password hash matched a password".to_owned());
        }
        self.limiter.failure(address, now);
        self.audit.record(
            now,
            name,
            &address.to_string(),
            "login",
            Outcome::Denied,
            reason,
        )?;
        Ok(Response::Denied)
    }

    /// Signs a VPN user in to the portal: the password, then the code while
    /// the VPN asks for codes. While it does, a user without a key gets a
    /// session that can only enroll one. Failures count per address and per
    /// user, apart from the admin panel's, and every attempt is audited.
    pub(super) fn portal_login(
        &mut self,
        name: &str,
        password: &str,
        code: Option<&str>,
        from: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let address = sign_in_address(from)?;
        let from = address.to_string();
        if self.identity_providers.portal_password_refused() {
            self.audit.record(
                now,
                name,
                &from,
                "portal.login",
                Outcome::Denied,
                "the portal takes sign-ins only through an identity provider",
            )?;
            return Ok(PortalResponse::Invalid {
                message: PROVIDER_ONLY.to_owned(),
            });
        }
        let blocked = match self.portal_limiter.blocked(address, now) {
            Some(retry_after) => Some(retry_after),
            None => self.portal_lockout.locked(name, now),
        };
        if let Some(retry_after) = blocked {
            self.audit.record(
                now,
                name,
                &from,
                "portal.login",
                Outcome::Denied,
                &format!("refused for {retry_after} more seconds after repeated failures"),
            )?;
            return Ok(PortalResponse::Locked { retry_after });
        }
        let reason = match self.vpn_password_check(name, password)? {
            PasswordCheck::Accepted => None,
            PasswordCheck::Wrong => Some("wrong password".to_owned()),
            PasswordCheck::Unknown => Some("no VPN user of that name".to_owned()),
            PasswordCheck::Locked => Some("the VPN user is locked".to_owned()),
            PasswordCheck::Unsupported(reason) => Some(reason),
        };
        if let Some(reason) = reason {
            return self.portal_refused(name, &from, address, &reason, now);
        }
        self.portal_password_accepted(name, address, code, "password", now)
    }
}

/// A sign-in's address, in the form the limiters and the audit log key it by.
fn sign_in_address(from: &str) -> Result<IpAddr, String> {
    from.parse::<IpAddr>()
        .map(|address| address.to_canonical())
        .map_err(|error| format!("'{from}' is not an IP address: {error}"))
}
