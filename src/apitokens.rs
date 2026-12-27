//! The REST API's tokens, kept in a file readable by root alone: each
//! admin's personal tokens, which act as that admin with whatever role the
//! admin has, and the service tokens owners make with a role of their own.
//! The file keeps a token's digest, never the token, and when each token
//! was last presented stays in memory, so that a request writes nothing.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};

use crate::files;
use crate::secret;
use crate::store::Role;

/// The file in the panel's data directory.
pub const FILE: &str = "api-tokens.json";

/// What every token starts with, so that secret scanners can tell one.
pub const PREFIX: &str = "ocp_";

/// Whose a token is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Holder {
    /// An admin's own, acting as that admin with the role they have.
    Personal { admin: String },
    /// An integration's, made by an owner, with a role of its own.
    Service { role: Role },
}

/// A token as the file keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    pub id: u64,
    /// What it is for, such as the script that presents it.
    pub name: String,
    /// The SHA-256 digest of the token, in lower-case hex.
    digest: String,
    pub holder: Holder,
    /// Who made it, and when, in Unix seconds.
    pub by: String,
    pub created: u64,
    /// When it stops working, in Unix seconds; none while it lasts until
    /// removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
}

/// What the file contains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    #[serde(default)]
    tokens: Vec<Token>,
    /// The ID the next token gets, so that none is used twice.
    #[serde(default)]
    next: u64,
}

/// The tokens, and when each was last presented since the helper started.
#[derive(Debug)]
pub struct Tokens {
    path: PathBuf,
    saved: Saved,
    used: BTreeMap<u64, u64>,
}

impl Tokens {
    /// Reads the file at `path`; a missing file means no token.
    pub fn open(path: &Path) -> Result<Tokens, String> {
        let saved = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => Saved::default(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(Tokens {
            path: path.to_owned(),
            saved,
            used: BTreeMap::new(),
        })
    }

    /// Reads the file again, as after failover replaced it with the
    /// primary's, keeping when each token was last presented.
    pub fn reload(&mut self) -> Result<(), String> {
        let used = std::mem::take(&mut self.used);
        *self = Tokens::open(&self.path)?;
        self.used = used;
        Ok(())
    }

    /// The tokens, oldest first.
    pub fn list(&self) -> &[Token] {
        &self.saved.tokens
    }

    /// When the token `id` was last presented since the helper started.
    pub fn last_used(&self, id: u64) -> Option<u64> {
        self.used.get(&id).copied()
    }

    /// Makes a token named `name` for `holder`, made by `by` at `now` and
    /// ending at `expires` when one is given, and saves the tokens; the token
    /// as the file keeps it, and the token itself, which is shown this once.
    pub fn add(
        &mut self,
        name: &str,
        holder: Holder,
        by: &str,
        expires: Option<u64>,
        now: u64,
    ) -> Result<(Token, String), String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("give the token a name, such as the script that presents it".to_owned());
        }
        if name.chars().any(char::is_control) {
            return Err("a token's name is one line of text".to_owned());
        }
        if self
            .saved
            .tokens
            .iter()
            .any(|token| token.holder == holder && token.name == name)
        {
            return Err(format!("a token named {name} is there already"));
        }
        if expires.is_some_and(|expires| expires <= now) {
            return Err("the token's expiry is not in the future".to_owned());
        }
        let last = self.saved.tokens.iter().map(|token| token.id).max();
        let id = match last {
            Some(last) => last.max(self.saved.next.saturating_sub(1)),
            None => self.saved.next.saturating_sub(1),
        }
        .checked_add(1)
        .ok_or_else(|| "no token ID is left".to_owned())?;
        let token = format!("{PREFIX}{}", secret::token()?);
        let kept = Token {
            id,
            name: name.to_owned(),
            digest: HEXLOWER.encode(&secret::digest(&token)),
            holder,
            by: by.to_owned(),
            created: now,
            expires,
        };
        self.saved.tokens.push(kept.clone());
        self.saved.next = id.saturating_add(1);
        self.save()?;
        Ok((kept, token))
    }

    /// Removes the token `id` and saves the tokens; the token, if there was
    /// one.
    pub fn remove(&mut self, id: u64) -> Result<Option<Token>, String> {
        let Some(index) = self.saved.tokens.iter().position(|token| token.id == id) else {
            return Ok(None);
        };
        let removed = self.saved.tokens.remove(index);
        self.used.remove(&id);
        self.save()?;
        Ok(Some(removed))
    }

    /// Removes the personal tokens of `admin`, as when the admin is
    /// removed, and saves the tokens; how many there were.
    pub fn remove_admin(&mut self, admin: &str) -> Result<usize, String> {
        let before = self.saved.tokens.len();
        self.saved.tokens.retain(
            |token| !matches!(&token.holder, Holder::Personal { admin: holder } if holder == admin),
        );
        let removed = before - self.saved.tokens.len();
        if removed > 0 {
            self.save()?;
        }
        Ok(removed)
    }

    /// The token `presented` is, noting that it was presented at `now`;
    /// none when it is no token or has expired. Every digest is compared in
    /// full, in time that does not depend on where the digests differ.
    pub fn check(&mut self, presented: &str, now: u64) -> Option<Token> {
        if !presented.starts_with(PREFIX) {
            return None;
        }
        let digest = HEXLOWER.encode(&secret::digest(presented));
        let mut found = None;
        for token in &self.saved.tokens {
            if secret::equal(token.digest.as_bytes(), digest.as_bytes()) {
                found = Some(token.clone());
            }
        }
        let found = found.filter(|token| token.expires.is_none_or(|expires| now < expires))?;
        self.used.insert(found.id, now);
        Some(found)
    }

    /// Whether `text` is one of these tokens, used or not.
    pub fn has(&self, text: &str) -> bool {
        let digest = HEXLOWER.encode(&secret::digest(text));
        self.saved.tokens.iter().any(|token| token.digest == digest)
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.saved)
            .map_err(|error| format!("the API tokens could not be written: {error}"))?;
        files::write_private(&self.path, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn personal(admin: &str) -> Holder {
        Holder::Personal {
            admin: admin.to_owned(),
        }
    }

    #[test]
    fn tokens_are_made_checked_expired_and_removed_with_their_admin() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut tokens = Tokens::open(&path).unwrap();
        let (mine, made) = tokens
            .add(" deploy ", personal("alex"), "alex", None, 1_800_000_000)
            .unwrap();
        assert!(made.starts_with(PREFIX), "{made}");
        assert_eq!(mine.name, "deploy");
        let (service, service_token) = tokens
            .add(
                "terraform",
                Holder::Service {
                    role: Role::Operator,
                },
                "alex",
                Some(1_800_000_100),
                1_800_000_000,
            )
            .unwrap();
        assert_eq!(
            tokens.check(&made, 1_800_000_050).map(|token| token.holder),
            Some(personal("alex"))
        );
        assert_eq!(tokens.last_used(mine.id), Some(1_800_000_050));
        assert_eq!(
            tokens
                .check(&service_token, 1_800_000_099)
                .map(|token| token.id),
            Some(service.id)
        );
        assert_eq!(tokens.check(&service_token, 1_800_000_100), None);
        assert_eq!(tokens.check("ocp_not-a-token", 1_800_000_000), None);
        assert_eq!(tokens.check(&made[PREFIX.len()..], 1_800_000_000), None);
        let error = tokens
            .add("deploy", personal("alex"), "alex", None, 1_800_000_000)
            .unwrap_err();
        assert!(error.contains("there already"), "{error}");
        tokens
            .add("deploy", personal("sam"), "sam", None, 1_800_000_000)
            .unwrap();
        let error = tokens
            .add("late", personal("sam"), "sam", Some(1), 1_800_000_000)
            .unwrap_err();
        assert!(error.contains("not in the future"), "{error}");
        let saved = fs::read_to_string(&path).unwrap();
        assert!(!saved.contains(&made) && !saved.contains(&service_token));
        let reopened = Tokens::open(&path).unwrap();
        assert_eq!(reopened.list(), tokens.list());
        assert_eq!(tokens.remove_admin("alex").unwrap(), 1);
        assert_eq!(tokens.check(&made, 1_800_000_060), None);
        assert_eq!(tokens.remove(service.id).unwrap().unwrap().id, service.id);
        assert_eq!(tokens.remove(service.id).unwrap(), None);
        let (next, _token) = tokens
            .add("again", personal("sam"), "sam", None, 1_800_000_200)
            .unwrap();
        assert!(next.id > service.id, "IDs are never used twice");
    }
}
