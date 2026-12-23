//! The subject identifier the user portal gives apps for each VPN user:
//! random, made the first time the user signs in to an app, and forgotten
//! with the user, so a later user of the same name gets another and no app
//! takes one for the other. The file is root's alone.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use data_encoding::BASE64URL_NOPAD;

use crate::{files, secret, vpnusers};

/// The file in the panel's data directory that stores the subjects.
pub const FILE: &str = "oidc-subjects.json";

/// Each VPN user's subject identifier.
#[derive(Debug)]
pub struct Subjects {
    path: PathBuf,
    by_user: BTreeMap<String, String>,
}

/// Whether `sub` is one this file makes: 16 random bytes in base64url.
fn is_subject(sub: &str) -> bool {
    sub.len() == 22
        && BASE64URL_NOPAD
            .decode(sub.as_bytes())
            .is_ok_and(|bytes| bytes.len() == 16)
}

impl Subjects {
    /// Reads the file at `path`, checking every user name and subject in it;
    /// a missing file means none yet.
    pub fn open(path: &Path) -> Result<Subjects, String> {
        let by_user: BTreeMap<String, String> = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        for (user, sub) in &by_user {
            vpnusers::check_name(user, "user name")
                .map_err(|error| format!("{}: {error}", path.display()))?;
            if !is_subject(sub) {
                return Err(format!(
                    "{}: {user}'s subject is not 16 bytes in base64url",
                    path.display()
                ));
            }
        }
        Ok(Subjects {
            path: path.to_owned(),
            by_user,
        })
    }

    /// The subject of `user`, made and kept the first time.
    pub fn of(&mut self, user: &str) -> Result<String, String> {
        if let Some(sub) = self.by_user.get(user) {
            return Ok(sub.clone());
        }
        vpnusers::check_name(user, "user name")?;
        let sub = BASE64URL_NOPAD.encode(&secret::random_bytes::<16>()?);
        self.by_user.insert(user.to_owned(), sub.clone());
        self.save()?;
        Ok(sub)
    }

    /// The subject of `user`, when one was made.
    pub fn get(&self, user: &str) -> Option<&str> {
        self.by_user.get(user).map(String::as_str)
    }

    /// The user whose subject is `sub`, if any.
    pub fn user_of(&self, sub: &str) -> Option<&str> {
        self.by_user
            .iter()
            .find(|(_, kept)| kept.as_str() == sub)
            .map(|(user, _)| user.as_str())
    }

    /// Forgets `user`'s subject, as removing the user does; whether there
    /// was one.
    pub fn forget_user(&mut self, user: &str) -> Result<bool, String> {
        if self.by_user.remove(user).is_none() {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.by_user)
            .map_err(|error| format!("the subjects cannot be written: {error}"))?;
        files::write_private(&self.path, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::WorkDir;

    #[test]
    fn a_user_keeps_one_random_subject_until_forgotten() {
        let dir = WorkDir::new("oidcsubjects").unwrap();
        let path = dir.file(FILE);
        let mut subjects = Subjects::open(&path).unwrap();
        let ida = subjects.of("ida").unwrap();
        assert!(is_subject(&ida));
        assert_eq!(subjects.of("ida").unwrap(), ida);
        assert_ne!(subjects.of("sam").unwrap(), ida);
        let again = Subjects::open(&path).unwrap();
        assert_eq!(again.user_of(&ida), Some("ida"));
        assert_eq!(again.user_of("nobody"), None);
        assert!(subjects.forget_user("ida").unwrap());
        assert!(!subjects.forget_user("ida").unwrap());
        assert_ne!(subjects.of("ida").unwrap(), ida);
        assert!(subjects.of("no spaces").is_err());
    }

    #[test]
    fn a_file_with_a_malformed_subject_is_refused() {
        let dir = WorkDir::new("oidcsubjects").unwrap();
        let path = dir.file(FILE);
        fs::write(&path, r#"{"ida": "short"}"#).unwrap();
        assert!(Subjects::open(&path).unwrap_err().contains("ida"));
    }
}
