//! A list of named entries an admin keeps on the panel, each opened in the
//! user portal by the VPN users and groups it names: the web apps, the SSH
//! hosts and the VNC desktops. Each list is one JSON object by name, in a
//! file root alone reads, and so are the keys VPN users accepted for an
//! entry's server.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use data_encoding::BASE64;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::appchecks::Checks;
use crate::applook::Look;
use crate::config::Host;
use crate::{files, vpnusers, webapps};

/// Checks the fields an entry that names a host has: its title, a port from
/// 1 to 65535, and the names of its users and groups.
pub fn check_host_entry(
    title: &str,
    port: u16,
    users: &[String],
    groups: &[String],
) -> Result<(), String> {
    webapps::check_title(title)?;
    if port == 0 {
        return Err("a port is from 1 to 65535".to_owned());
    }
    for user in users {
        vpnusers::check_name(user, "user name")?;
    }
    for group in groups {
        vpnusers::check_name(group, "group name")?;
    }
    Ok(())
}

/// Reads a host as an admin types it: a name or an address, an IPv6
/// address with or without brackets.
pub fn parse_host(text: &str) -> Result<Host, String> {
    let text = text.trim();
    let bare = match text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        Some(inside) => inside,
        None => text,
    };
    Host::parse(bare)
}

/// A host as the text `Host::parse` reads back, an IPv6 address without
/// brackets.
pub mod host_text {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::config::Host;

    pub fn serialize<S: Serializer>(host: &Host, serializer: S) -> Result<S::Ok, S::Error> {
        match host {
            Host::Name(name) => serializer.serialize_str(name),
            Host::Address(address) => serializer.collect_str(address),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Host, D::Error> {
        let text = String::deserialize(deserializer)?;
        Host::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// One entry of a catalog.
pub trait Entry: Clone + Serialize + DeserializeOwned {
    /// What messages call one entry, such as "web app".
    const KIND: &'static str;

    /// What comes before an entry's name where apps of every kind are named
    /// together: `web` in `web/wiki`.
    const KEY: &'static str;

    /// Checks the entry's own fields.
    fn check(&self) -> Result<(), String>;

    /// Checks everything the entry is kept with: its own fields, its look
    /// and its extra checks.
    fn check_all(&self) -> Result<(), String> {
        self.check()?;
        self.look().check()?;
        self.checks().check(self.users(), self.groups())
    }

    /// Checks a name the entry is kept under.
    fn check_name(name: &str) -> Result<(), String>;

    /// The title its users see.
    fn title(&self) -> &str;

    /// The VPN users the entry names.
    fn users(&self) -> &[String];

    fn users_mut(&mut self) -> &mut Vec<String>;

    /// The groups whose users it names.
    fn groups(&self) -> &[String];

    /// How the portal's Apps page shows it.
    fn look(&self) -> &Look;

    /// The checks an opening has to pass besides the names.
    fn checks(&self) -> &Checks;

    fn checks_mut(&mut self) -> &mut Checks;

    /// Whether it names the VPN user `user`, in `groups`, on the date
    /// `today`: the user's own last day and each group's are apart, so a
    /// user whose own last day has passed may still open it through a group.
    fn opens_for(&self, user: &str, groups: &[String], today: &str) -> bool {
        let checks = self.checks();
        self.users()
            .iter()
            .any(|name| name == user && checks.user_lasts(name, today))
            || self
                .groups()
                .iter()
                .any(|group| groups.contains(group) && checks.group_lasts(group, today))
    }
}

/// Every entry of one kind by name, kept in a file readable by root alone.
#[derive(Debug)]
pub struct Catalog<T> {
    path: PathBuf,
    entries: BTreeMap<String, T>,
}

impl<T: Entry> Catalog<T> {
    /// Reads the file at `path`, checking every entry in it; a missing file
    /// means no entry.
    pub fn open(path: &Path) -> Result<Catalog<T>, String> {
        let entries: BTreeMap<String, T> = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        for (name, entry) in &entries {
            T::check_name(name)
                .and_then(|()| entry.check_all())
                .map_err(|error| {
                    format!("{}: the {} '{name}': {error}", path.display(), T::KIND)
                })?;
        }
        Ok(Catalog {
            path: path.to_owned(),
            entries,
        })
    }

    /// Every entry, in name order.
    pub fn all(&self) -> &BTreeMap<String, T> {
        &self.entries
    }

    /// The uploaded images the entries' looks refer to.
    pub fn images(&self) -> impl Iterator<Item = &str> {
        self.entries
            .values()
            .flat_map(|entry| entry.look().images())
    }

    pub fn get(&self, name: &str) -> Option<&T> {
        self.entries.get(name)
    }

    /// The entries that name the VPN user `user`, in `groups`, on the date
    /// `today`, in name order.
    pub fn for_user<'a>(
        &'a self,
        user: &'a str,
        groups: &'a [String],
        today: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a T)> + 'a {
        self.entries
            .iter()
            .filter(move |(_, entry)| entry.opens_for(user, groups, today))
            .map(|(name, entry)| (name.as_str(), entry))
    }

    /// Adds the entry `name`, or replaces the one of that name, after
    /// checking both; whether it is new.
    pub fn put(&mut self, name: &str, entry: T) -> Result<bool, String> {
        T::check_name(name)?;
        entry.check_all()?;
        let new = self.entries.insert(name.to_owned(), entry).is_none();
        self.save()?;
        Ok(new)
    }

    /// Takes the entry `name` out; whether there was one.
    pub fn remove(&mut self, name: &str) -> Result<bool, String> {
        if self.entries.remove(name).is_none() {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    /// Takes the VPN user `name`, and their last day, off every entry, as
    /// removing the user does; whether any entry named them.
    pub fn forget_user(&mut self, name: &str) -> Result<bool, String> {
        let mut changed = false;
        for entry in self.entries.values_mut() {
            entry.checks_mut().user_last_days.remove(name);
            let users = entry.users_mut();
            let before = users.len();
            users.retain(|user| user != name);
            changed |= users.len() != before;
        }
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.entries)
            .map_err(|error| format!("the {}s cannot be written: {error}", T::KIND))?;
        files::write_private(&self.path, &text)
    }
}

/// The longest key kept, as one line of text.
pub const MAX_KEY_LEN: usize = 16 * 1024;

/// Checks a key as one line of text: its algorithm's name, one space, and
/// the key in base64.
pub fn check_key(key: &str) -> Result<(), String> {
    if key.len() > MAX_KEY_LEN {
        return Err(format!("a key is at most {MAX_KEY_LEN} characters"));
    }
    let Some((algorithm, blob)) = key.split_once(' ') else {
        return Err("a key is its algorithm, a space and the key in base64".to_owned());
    };
    let named = |byte: u8| byte.is_ascii_alphanumeric() || b"-@.".contains(&byte);
    if algorithm.is_empty() || !algorithm.bytes().all(named) {
        return Err(format!("'{algorithm}' is not a key algorithm's name"));
    }
    match BASE64.decode(blob.as_bytes()) {
        Ok(bytes) if !bytes.is_empty() => Ok(()),
        Ok(_) => Err("a key is not empty".to_owned()),
        Err(error) => Err(format!("a key is in base64: {error}")),
    }
}

/// The keys VPN users accepted for the servers of one catalog's entries: by
/// user, then by the entry's name, each key as [`check_key`] reads it.
#[derive(Debug)]
pub struct KnownKeys<T> {
    path: PathBuf,
    keys: BTreeMap<String, BTreeMap<String, String>>,
    entries: PhantomData<T>,
}

impl<T: Entry> KnownKeys<T> {
    /// Reads the file at `path`, checking every name and key in it; a
    /// missing file means no key.
    pub fn open(path: &Path) -> Result<KnownKeys<T>, String> {
        let keys: BTreeMap<String, BTreeMap<String, String>> = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        for (user, entries) in &keys {
            vpnusers::check_name(user, "user name")
                .map_err(|error| format!("{}: {error}", path.display()))?;
            for (name, key) in entries {
                T::check_name(name)
                    .and_then(|()| check_key(key))
                    .map_err(|error| {
                        format!("{}: {user}'s key for {name}: {error}", path.display())
                    })?;
            }
        }
        Ok(KnownKeys {
            path: path.to_owned(),
            keys,
            entries: PhantomData,
        })
    }

    /// The key `user` accepted for the entry `name`.
    pub fn get(&self, user: &str, name: &str) -> Option<&str> {
        self.keys
            .get(user)
            .and_then(|entries| entries.get(name))
            .map(String::as_str)
    }

    /// Keeps `key` as the one `user` accepted for the entry `name`, in place
    /// of any before it; whether that changed anything.
    pub fn accept(&mut self, user: &str, name: &str, key: &str) -> Result<bool, String> {
        vpnusers::check_name(user, "user name")?;
        T::check_name(name)?;
        check_key(key)?;
        let entries = self.keys.entry(user.to_owned()).or_default();
        if entries.get(name).is_some_and(|known| known == key) {
            return Ok(false);
        }
        entries.insert(name.to_owned(), key.to_owned());
        self.save()?;
        Ok(true)
    }

    /// Forgets every key `user` accepted, as removing the user does; whether
    /// there was any.
    pub fn forget_user(&mut self, user: &str) -> Result<bool, String> {
        if self.keys.remove(user).is_none() {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    /// Forgets every key accepted for the entry `name`, as removing it or
    /// pointing it elsewhere does; whether there was any.
    pub fn forget_entry(&mut self, name: &str) -> Result<bool, String> {
        let mut changed = false;
        for entries in self.keys.values_mut() {
            changed |= entries.remove(name).is_some();
        }
        self.keys.retain(|_, entries| !entries.is_empty());
        if changed {
            self.save()?;
        }
        Ok(changed)
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.keys)
            .map_err(|error| format!("the accepted {} keys cannot be written: {error}", T::KIND))?;
        files::write_private(&self.path, &text)
    }
}
