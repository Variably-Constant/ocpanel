//! The directories that push users and groups to the user portal over SCIM,
//! and what each pushed, kept in a file readable by root alone. A directory
//! is known by the digest of its bearer token, never the token.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};

use crate::files;
use crate::scim::{GroupFields, UserFields};
use crate::secret;

/// The file in the panel's data directory.
pub const FILE: &str = "scim-directories.json";

/// A pushed group an owner maps to a VPN group, by the group's displayName.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    pub group: String,
    pub vpn_group: String,
}

/// What happens when a directory pushes a user whose name a VPN user no
/// directory made already has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Clash {
    /// The push waits for an owner to approve linking the VPN user.
    #[default]
    Approve,
    /// The VPN user is linked to the directory at once.
    Adopt,
    /// The push is refused.
    Refuse,
}

/// What removing a directory does to the VPN users it provided, as the
/// owner who removes it chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AfterRemoval {
    /// They stay as VPN users that admins manage.
    Keep,
    /// They are locked and their sessions end.
    Lock,
    /// They are removed and their sessions end.
    Remove,
}

/// A takeover an owner refused: the directory may not take over the VPN
/// user `user` until an owner allows it again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refused {
    pub directory: u64,
    pub user: String,
    pub by: String,
    pub at: u64,
}

/// The removed directory that provided a VPN user that stayed, and when it
/// was removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Former {
    pub directory: String,
    pub removed: u64,
}

/// Which directory provides a VPN user, by name, and when it was removed,
/// once it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub directory: String,
    pub removed: Option<u64>,
}

/// A pushed user that waits for an owner to approve linking it to the VPN
/// user of the same name: the directory, the SCIM id it will have, what the
/// directory sent, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub directory: u64,
    pub scim_id: String,
    pub fields: UserFields,
    pub asked: u64,
}

/// A directory that pushes over SCIM: the digest of its token, never the
/// token, who made it and when, its group mappings, and what a name clash
/// does. A directory the panel pulls from a Google Workspace identity
/// provider instead names the provider, has no token, and maps groups as
/// the provider does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    pub id: u64,
    pub name: String,
    pub digest: String,
    pub by: String,
    pub created: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mappings: Vec<Mapping>,
    #[serde(default)]
    pub clash: Clash,
    /// The identity provider whose Google Workspace groups the panel
    /// pulls; none for a directory that pushes over SCIM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull: Option<String>,
}

/// A user a directory pushed, and the VPN user it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub directory: u64,
    pub vpn_user: String,
    pub fields: UserFields,
    pub created: u64,
    pub modified: u64,
}

/// A group a directory pushed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub directory: u64,
    pub fields: GroupFields,
    pub created: u64,
    pub modified: u64,
}

/// What the file holds, users and groups by their SCIM id.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    #[serde(default)]
    directories: Vec<Directory>,
    #[serde(default)]
    users: BTreeMap<String, User>,
    #[serde(default)]
    groups: BTreeMap<String, Group>,
    /// Pushed users waiting for an owner's approval, by VPN user name.
    #[serde(default)]
    pending: BTreeMap<String, Pending>,
    /// VPN users that stayed when the directory that provided them was
    /// removed, by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    former: BTreeMap<String, Former>,
    /// Takeovers owners refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    refused: Vec<Refused>,
}

/// The directories and what they pushed.
pub struct Directories {
    path: PathBuf,
    saved: Saved,
}

impl Directories {
    /// Reads the file at `path`; a missing file means no directory.
    pub fn open(path: &Path) -> Result<Directories, String> {
        let saved = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => Saved::default(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(Directories {
            path: path.to_owned(),
            saved,
        })
    }

    /// Reads the file again, as after failover replaced it with the
    /// primary's.
    pub fn reload(&mut self) -> Result<(), String> {
        *self = Directories::open(&self.path)?;
        Ok(())
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_string_pretty(&self.saved)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        files::write_private(&self.path, text.as_bytes())
    }

    /// The directories, oldest first.
    pub fn list(&self) -> &[Directory] {
        &self.saved.directories
    }

    /// Gives the directory `id` a new token in place of its old one, which
    /// stops naming it, and saves. The directory's name and the new token,
    /// which is never kept; none when there is no such directory.
    pub fn new_token(&mut self, id: u64) -> Result<Option<(String, String)>, String> {
        let token = secret::token()?;
        let Some(directory) = self
            .saved
            .directories
            .iter_mut()
            .find(|known| known.id == id)
        else {
            return Ok(None);
        };
        if directory.pull.is_some() {
            return Err(format!(
                "{} is pulled from Google Workspace and has no token",
                directory.name
            ));
        }
        directory.digest = HEXLOWER.encode(&secret::digest(&token));
        let name = directory.name.clone();
        self.save()?;
        Ok(Some((name, token)))
    }

    /// Adds a directory named `name`, made by `by` at `now`, and returns it
    /// with its token, which is never kept.
    pub fn add(&mut self, name: &str, by: &str, now: u64) -> Result<(Directory, String), String> {
        let name = name.trim();
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err("give the directory a name of one line, such as Entra ID".to_owned());
        }
        if self
            .saved
            .directories
            .iter()
            .any(|known| known.name == name)
        {
            return Err(format!("a directory named {name} is there already"));
        }
        let token = secret::token()?;
        let directory = Directory {
            id: self.next_id(),
            name: name.to_owned(),
            digest: HEXLOWER.encode(&secret::digest(&token)),
            by: by.to_owned(),
            created: now,
            mappings: Vec::new(),
            clash: Clash::default(),
            pull: None,
        };
        self.saved.directories.push(directory.clone());
        self.save()?;
        Ok((directory, token))
    }

    /// The number the next directory gets.
    fn next_id(&self) -> u64 {
        match self.saved.directories.iter().map(|known| known.id).max() {
            Some(last) => last + 1,
            None => 1,
        }
    }

    /// Adds a directory named `name` that pulls the Google Workspace groups
    /// of the identity provider `provider`, made by `by` at `now`; refused
    /// when that provider is pulled already or the name is taken.
    pub fn add_pull(
        &mut self,
        provider: &str,
        name: &str,
        by: &str,
        now: u64,
    ) -> Result<Directory, String> {
        if self.pull_of(provider).is_some() {
            return Err(format!("{name} is pulled already"));
        }
        if self
            .saved
            .directories
            .iter()
            .any(|known| known.name == name)
        {
            return Err(format!("a directory named {name} is there already"));
        }
        let directory = Directory {
            id: self.next_id(),
            name: name.to_owned(),
            digest: String::new(),
            by: by.to_owned(),
            created: now,
            mappings: Vec::new(),
            clash: Clash::default(),
            pull: Some(provider.to_owned()),
        };
        self.saved.directories.push(directory.clone());
        self.save()?;
        Ok(directory)
    }

    /// The directory that pulls the groups of the identity provider
    /// `provider`.
    pub fn pull_of(&self, provider: &str) -> Option<&Directory> {
        self.saved
            .directories
            .iter()
            .find(|known| known.pull.as_deref() == Some(provider))
    }

    /// Removes the directory `id` at `now` with the users and groups it
    /// pushed, noting it as the former directory of each of its VPN users.
    /// The directory, if there was one, and its users.
    pub fn remove(&mut self, id: u64, now: u64) -> Result<Option<(Directory, Vec<User>)>, String> {
        let Some(index) = self
            .saved
            .directories
            .iter()
            .position(|known| known.id == id)
        else {
            return Ok(None);
        };
        let removed = self.saved.directories.remove(index);
        let users: Vec<User> = self
            .saved
            .users
            .values()
            .filter(|user| user.directory == id)
            .cloned()
            .collect();
        self.saved.users.retain(|_id, user| user.directory != id);
        self.saved.groups.retain(|_id, group| group.directory != id);
        self.saved
            .pending
            .retain(|_name, pending| pending.directory != id);
        self.saved.refused.retain(|refused| refused.directory != id);
        for user in &users {
            self.saved.former.insert(
                user.vpn_user.clone(),
                Former {
                    directory: removed.name.clone(),
                    removed: now,
                },
            );
        }
        self.save()?;
        Ok(Some((removed, users)))
    }

    /// Forgets every record of the VPN user `name`: the pushed user that is
    /// it, the memberships naming that, a push waiting for it, and its
    /// former directory. Saves when there was one.
    pub fn forget_vpn_user(&mut self, name: &str) -> Result<(), String> {
        let ids: Vec<String> = self
            .saved
            .users
            .iter()
            .filter(|(_id, user)| user.vpn_user == name)
            .map(|(id, _user)| id.clone())
            .collect();
        for id in &ids {
            self.saved.users.remove(id);
        }
        for group in self.saved.groups.values_mut() {
            group.fields.members.retain(|member| !ids.contains(member));
        }
        let waiting = self.saved.pending.remove(name).is_some();
        let former = self.saved.former.remove(name).is_some();
        let refusals = self.saved.refused.len();
        self.saved.refused.retain(|refused| refused.user != name);
        let unrefused = self.saved.refused.len() != refusals;
        match ids.is_empty() && !waiting && !former && !unrefused {
            true => Ok(()),
            false => self.save(),
        }
    }

    /// The takeovers owners refused, oldest first.
    pub fn refused(&self) -> &[Refused] {
        &self.saved.refused
    }

    /// Whether an owner refused the directory `id` taking over the VPN user
    /// `user`.
    pub fn is_refused(&self, id: u64, user: &str) -> bool {
        self.saved
            .refused
            .iter()
            .any(|refused| refused.directory == id && refused.user == user)
    }

    /// Keeps `refused`, in place of an earlier refusal of the same
    /// takeover, and saves.
    pub fn refuse(&mut self, refused: Refused) -> Result<(), String> {
        self.saved
            .refused
            .retain(|known| known.directory != refused.directory || known.user != refused.user);
        self.saved.refused.push(refused);
        self.save()
    }

    /// Drops the refusal of the directory `id` taking over the VPN user
    /// `user` and saves; whether there was one.
    pub fn allow(&mut self, id: u64, user: &str) -> Result<bool, String> {
        let before = self.saved.refused.len();
        self.saved
            .refused
            .retain(|refused| refused.directory != id || refused.user != user);
        if self.saved.refused.len() == before {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    /// Which directory provides each VPN user that one provides or
    /// provided, by name.
    pub fn sources(&self) -> BTreeMap<String, Source> {
        let mut sources: BTreeMap<String, Source> = self
            .saved
            .former
            .iter()
            .map(|(name, former)| {
                (
                    name.clone(),
                    Source {
                        directory: former.directory.clone(),
                        removed: Some(former.removed),
                    },
                )
            })
            .collect();
        for user in self.saved.users.values() {
            if let Some(directory) = self.directory(user.directory) {
                sources.insert(
                    user.vpn_user.clone(),
                    Source {
                        directory: directory.name.clone(),
                        removed: None,
                    },
                );
            }
        }
        sources
    }

    /// The directory whose token `presented` is; none when it is no token.
    /// Every digest is compared in full, in time that does not depend on
    /// where the digests differ.
    pub fn directory_of(&self, presented: &str) -> Option<u64> {
        let digest = HEXLOWER.encode(&secret::digest(presented));
        let mut found = None;
        for directory in self
            .saved
            .directories
            .iter()
            .filter(|directory| directory.pull.is_none())
        {
            if secret::equal(directory.digest.as_bytes(), digest.as_bytes()) {
                found = Some(directory.id);
            }
        }
        found
    }

    /// Replaces the group mappings of the directory `id`.
    pub fn set_mappings(&mut self, id: u64, mappings: Vec<Mapping>) -> Result<(), String> {
        let Some(directory) = self
            .saved
            .directories
            .iter_mut()
            .find(|known| known.id == id)
        else {
            return Err(format!("there is no directory {id}"));
        };
        directory.mappings = mappings;
        self.save()
    }

    /// The directory `id`.
    pub fn directory(&self, id: u64) -> Option<&Directory> {
        self.saved.directories.iter().find(|known| known.id == id)
    }

    /// Sets what a name clash does for the directory `id`.
    pub fn set_clash(&mut self, id: u64, clash: Clash) -> Result<(), String> {
        let Some(directory) = self
            .saved
            .directories
            .iter_mut()
            .find(|known| known.id == id)
        else {
            return Err(format!("there is no directory {id}"));
        };
        directory.clash = clash;
        self.save()
    }

    /// The pushed users waiting for an owner's approval, by VPN user name.
    pub fn pending(&self) -> &BTreeMap<String, Pending> {
        &self.saved.pending
    }

    /// Keeps `pending` for the VPN user `name` until an owner decides, in
    /// place of an earlier push for that name, and saves.
    pub fn add_pending(&mut self, name: &str, pending: Pending) -> Result<(), String> {
        self.saved.pending.insert(name.to_owned(), pending);
        self.save()
    }

    /// Takes the push waiting for the VPN user `name` and saves; none when
    /// there is none.
    pub fn take_pending(&mut self, name: &str) -> Result<Option<Pending>, String> {
        let taken = self.saved.pending.remove(name);
        if taken.is_some() {
            self.save()?;
        }
        Ok(taken)
    }

    /// The users the directory `id` pushed, by SCIM id.
    pub fn users_of(&self, id: u64) -> impl Iterator<Item = (&String, &User)> {
        self.saved
            .users
            .iter()
            .filter(move |(_scim_id, user)| user.directory == id)
    }

    /// The groups the directory `id` pushed, by SCIM id.
    pub fn groups_of(&self, id: u64) -> impl Iterator<Item = (&String, &Group)> {
        self.saved
            .groups
            .iter()
            .filter(move |(_scim_id, group)| group.directory == id)
    }

    /// The user `scim_id` of the directory `id`.
    pub fn user(&self, id: u64, scim_id: &str) -> Option<&User> {
        self.saved
            .users
            .get(scim_id)
            .filter(|user| user.directory == id)
    }

    /// The group `scim_id` of the directory `id`.
    pub fn group(&self, id: u64, scim_id: &str) -> Option<&Group> {
        self.saved
            .groups
            .get(scim_id)
            .filter(|group| group.directory == id)
    }

    /// The pushed user that is the VPN user `name`, of any directory.
    pub fn by_vpn_user(&self, name: &str) -> Option<(&String, &User)> {
        self.saved
            .users
            .iter()
            .find(|(_scim_id, user)| user.vpn_user == name)
    }

    /// Keeps `user` as `scim_id`, in place of any former directory of its
    /// VPN user, and saves.
    pub fn put_user(&mut self, scim_id: &str, user: User) -> Result<(), String> {
        self.saved.former.remove(&user.vpn_user);
        self.saved.users.insert(scim_id.to_owned(), user);
        self.save()
    }

    /// Removes the user `scim_id` of the directory `id` and the
    /// memberships naming it, and saves; the user, if there was one.
    pub fn remove_user(&mut self, id: u64, scim_id: &str) -> Result<Option<User>, String> {
        if self.user(id, scim_id).is_none() {
            return Ok(None);
        }
        let removed = self.saved.users.remove(scim_id);
        for group in self.saved.groups.values_mut() {
            group.fields.members.retain(|member| member != scim_id);
        }
        self.save()?;
        Ok(removed)
    }

    /// Keeps `group` as `scim_id` and saves.
    pub fn put_group(&mut self, scim_id: &str, group: Group) -> Result<(), String> {
        self.saved.groups.insert(scim_id.to_owned(), group);
        self.save()
    }

    /// Removes the group `scim_id` of the directory `id` and saves; the
    /// group, if there was one.
    pub fn remove_group(&mut self, id: u64, scim_id: &str) -> Result<Option<Group>, String> {
        if self.group(id, scim_id).is_none() {
            return Ok(None);
        }
        let removed = self.saved.groups.remove(scim_id);
        self.save()?;
        Ok(removed)
    }

    /// The VPN groups the user `scim_id` of the directory `id` belongs in:
    /// those its mappings give the groups that list the user, compared by
    /// displayName without case, sorted and each once.
    pub fn vpn_groups_of(&self, id: u64, scim_id: &str) -> Vec<String> {
        let Some(directory) = self.saved.directories.iter().find(|known| known.id == id) else {
            return Vec::new();
        };
        let mut found: Vec<String> = self
            .groups_of(id)
            .filter(|(_group_id, group)| {
                group.fields.members.iter().any(|member| member == scim_id)
            })
            .flat_map(|(_group_id, group)| {
                directory
                    .mappings
                    .iter()
                    .filter(|mapping| {
                        mapping
                            .group
                            .eq_ignore_ascii_case(&group.fields.display_name)
                    })
                    .map(|mapping| mapping.vpn_group.clone())
            })
            .collect();
        found.sort();
        found.dedup();
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scim::{group_from_json, user_from_json};
    use serde_json::json;

    fn temporary(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ocpanel-scimdirs-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir.join(FILE)
    }

    #[test]
    fn a_directory_is_found_by_its_token_and_keeps_only_the_digest() {
        let path = temporary("token");
        let mut directories = Directories::open(&path).unwrap();
        assert!(directories.list().is_empty());
        let (entra, token) = directories.add("Entra ID", "owner", 100).unwrap();
        assert_eq!(directories.directory_of(&token), Some(entra.id));
        assert_eq!(directories.directory_of("not-the-token"), None);
        assert!(!fs::read_to_string(&path).unwrap().contains(&token));
        assert!(directories.add("Entra ID", "owner", 101).is_err());
        let reopened = Directories::open(&path).unwrap();
        assert_eq!(reopened.directory_of(&token), Some(entra.id));
        let (name, renewed) = directories.new_token(entra.id).unwrap().unwrap();
        assert_eq!(name, "Entra ID");
        assert_eq!(directories.directory_of(&renewed), Some(entra.id));
        assert_eq!(directories.directory_of(&token), None);
        assert!(directories.new_token(entra.id + 1).unwrap().is_none());
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn mapped_groups_give_vpn_groups_and_removal_clears_memberships() {
        let path = temporary("groups");
        let mut directories = Directories::open(&path).unwrap();
        let (okta, _token) = directories.add("Okta", "owner", 100).unwrap();
        let alex = User {
            directory: okta.id,
            vpn_user: "alex".to_owned(),
            fields: user_from_json(&json!({"userName": "alex"})).unwrap(),
            created: 100,
            modified: 100,
        };
        directories.put_user("u-1", alex).unwrap();
        for (id, name) in [("g-1", "Staff"), ("g-2", "Contractors")] {
            let group = Group {
                directory: okta.id,
                fields: group_from_json(
                    &json!({"displayName": name, "members": [{"value": "u-1"}]}),
                )
                .unwrap(),
                created: 100,
                modified: 100,
            };
            directories.put_group(id, group).unwrap();
        }
        assert!(directories.vpn_groups_of(okta.id, "u-1").is_empty());
        directories
            .set_mappings(
                okta.id,
                vec![Mapping {
                    group: "staff".to_owned(),
                    vpn_group: "employees".to_owned(),
                }],
            )
            .unwrap();
        assert_eq!(directories.vpn_groups_of(okta.id, "u-1"), ["employees"]);
        assert_eq!(
            directories
                .by_vpn_user("alex")
                .map(|(id, _user)| id.as_str()),
            Some("u-1")
        );
        assert!(
            directories
                .remove_user(okta.id + 1, "u-1")
                .unwrap()
                .is_none()
        );
        assert!(directories.remove_user(okta.id, "u-1").unwrap().is_some());
        assert!(directories.vpn_groups_of(okta.id, "u-1").is_empty());
        let (removed, users) = directories.remove(okta.id, 200).unwrap().unwrap();
        assert_eq!(removed.name, "Okta");
        assert!(users.is_empty());
        assert_eq!(directories.groups_of(okta.id).count(), 0);
        fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_kept_user_names_its_removed_directory_until_linked_again_or_forgotten() {
        let path = temporary("former");
        let mut directories = Directories::open(&path).unwrap();
        let (entra, _token) = directories.add("Entra ID", "owner", 100).unwrap();
        let sam = |directory| User {
            directory,
            vpn_user: "sam".to_owned(),
            fields: user_from_json(&json!({"userName": "sam"})).unwrap(),
            created: 100,
            modified: 100,
        };
        let source = |directory: &str, removed| Source {
            directory: directory.to_owned(),
            removed,
        };
        directories.put_user("u-1", sam(entra.id)).unwrap();
        assert_eq!(
            directories.sources().get("sam"),
            Some(&source("Entra ID", None))
        );
        let (_removed, users) = directories.remove(entra.id, 200).unwrap().unwrap();
        assert_eq!(users.len(), 1);
        let reopened = Directories::open(&path).unwrap();
        assert_eq!(
            reopened.sources().get("sam"),
            Some(&source("Entra ID", Some(200)))
        );
        let (okta, _token) = directories.add("Okta", "owner", 300).unwrap();
        directories.put_user("u-2", sam(okta.id)).unwrap();
        assert_eq!(
            directories.sources().get("sam"),
            Some(&source("Okta", None))
        );
        directories.forget_vpn_user("sam").unwrap();
        assert!(directories.sources().is_empty());
        assert!(directories.by_vpn_user("sam").is_none());
        fs::remove_file(&path).unwrap();
    }
}
