//! The REST API's tokens on the pages: each admin's own on the Account page,
//! and the service tokens owners make on the API page. A request the API
//! itself serves never reaches these, so no token makes another.

use super::*;
use crate::apitokens::{Holder, Token};
use crate::protocol::{ApiTokenView, ApiTokensView, ShownToken};

/// The refusal for an admin who is not an owner, for a service token.
const SERVICE_OWNERS: &str = "only owners can manage service tokens";

impl Service {
    /// The tokens the session `token`'s admin sees: their own, and for an
    /// owner the service tokens.
    pub(super) fn api_tokens_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        let Some(session) = self.full_session(token, now) else {
            return Ok(Response::Denied);
        };
        if session.api {
            return Ok(Response::Denied);
        }
        let owner = matches!(self.role_of(&session)?, Role::Owner);
        Ok(Response::ApiTokens {
            view: self.api_token_views(&session.admin, owner),
        })
    }

    /// `admin`'s own tokens, and the service tokens when `owner`.
    fn api_token_views(&self, admin: &str, owner: bool) -> ApiTokensView {
        let view = |token: &Token| ApiTokenView {
            id: token.id,
            name: token.name.clone(),
            role: match &token.holder {
                Holder::Service { role } => Some(*role),
                Holder::Personal { .. } => None,
            },
            by: token.by.clone(),
            created: token.created,
            expires: token.expires,
            last_used: self.api_tokens.last_used(token.id),
        };
        let tokens = self.api_tokens.list();
        let service = match owner {
            true => Some(
                tokens
                    .iter()
                    .filter(|token| matches!(token.holder, Holder::Service { .. }))
                    .map(view)
                    .collect(),
            ),
            false => None,
        };
        ApiTokensView {
            personal: tokens
                .iter()
                .filter(|token| {
                    matches!(&token.holder, Holder::Personal { admin: holder } if holder == admin)
                })
                .map(view)
                .collect(),
            service,
        }
    }

    /// Makes a token named `name`, ending at `expires` when one is given:
    /// the session admin's own, or with `role` a service token, which needs
    /// an owner. Either needs a recent sign-in. The reply shows it once.
    pub(super) fn add_api_token(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        role: Option<Role>,
        expires: Option<u64>,
        now: u64,
    ) -> Result<Response, String> {
        let action = "api.token.add";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        if !matches!(session.scope, Scope::Full) || session.api {
            return Ok(Response::Denied);
        }
        let outcome = if role.is_some() && !matches!(self.role_of(&session)?, Role::Owner) {
            Err(SERVICE_OWNERS.to_owned())
        } else if now >= session.authenticated.saturating_add(self.policy.reauth) {
            Err("sign in again before you make an API token".to_owned())
        } else {
            let holder = match role {
                Some(role) => Holder::Service { role },
                None => Holder::Personal {
                    admin: session.admin.clone(),
                },
            };
            self.api_tokens
                .add(name, holder, &session.admin, expires, now)
        };
        let from = session.from.to_string();
        match outcome {
            Ok((kept, made)) => {
                let detail = match &kept.holder {
                    Holder::Personal { .. } => format!("made the API token {}", kept.name),
                    Holder::Service { role } => format!(
                        "made the service token {} with the {} role",
                        kept.name,
                        role_word(*role)
                    ),
                };
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Allowed,
                    &detail,
                )?;
                Ok(Response::ApiTokenAdded {
                    id: kept.id,
                    name: kept.name,
                    token: ShownToken(made),
                })
            }
            Err(message) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Denied,
                    &message,
                )?;
                Ok(Response::Invalid { message })
            }
        }
    }

    /// Removes the token `id`: one of the session admin's own, or a service
    /// token, which needs an owner. A client that presents it is refused
    /// from then on.
    pub(super) fn remove_api_token(
        &mut self,
        token: &str,
        csrf: &str,
        id: u64,
        now: u64,
    ) -> Result<Response, String> {
        let action = "api.token.remove";
        let session = match self.checked_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refused) => return Ok(refused),
        };
        if !matches!(session.scope, Scope::Full) || session.api {
            return Ok(Response::Denied);
        }
        let owner = matches!(self.role_of(&session)?, Role::Owner);
        let unknown = format!("there is no API token numbered {id}");
        let found = self
            .api_tokens
            .list()
            .iter()
            .find(|token| token.id == id)
            .map(|token| token.holder.clone());
        let allowed = match found {
            Some(Holder::Personal { admin }) if admin == session.admin => Ok(()),
            Some(Holder::Service { .. }) if owner => Ok(()),
            Some(Holder::Service { .. }) => Err(SERVICE_OWNERS.to_owned()),
            Some(Holder::Personal { .. }) | None => Err(unknown.clone()),
        };
        let outcome = match allowed {
            Ok(()) => match self.api_tokens.remove(id)? {
                Some(removed) => Ok(match removed.holder {
                    Holder::Personal { .. } => format!("removed the API token {}", removed.name),
                    Holder::Service { .. } => {
                        format!("removed the service token {}", removed.name)
                    }
                }),
                None => Err(unknown),
            },
            Err(message) => Err(message),
        };
        let from = session.from.to_string();
        match outcome {
            Ok(detail) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Allowed,
                    &detail,
                )?;
                Ok(Response::Done)
            }
            Err(message) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Denied,
                    &message,
                )?;
                Ok(Response::Invalid { message })
            }
        }
    }
}
