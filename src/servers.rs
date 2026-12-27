//! The other ocpanel servers owners add, so that this panel shows and manages
//! them through their REST API. The file is readable by root alone: it has
//! each server's address, the API token this panel presents to it, the CA its
//! certificate must chain to in place of the public ones, and which admins may
//! use it. The file also has the groups of admins the owners make for that.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::alerts::Secret;
use crate::apitokens::PREFIX;
use crate::files;
use crate::ldapdirs::group_key;
use crate::store::Role;

/// The file in the panel's data directory.
pub const FILE: &str = "servers.json";

/// The number that stands for this server where a page names one of its
/// servers, and its name there; the others have their numbers from 1.
pub const HERE: u32 = 0;
pub const HERE_NAME: &str = "This server";

/// The longest name of a server, in characters.
pub const MAX_NAME: usize = 64;

/// The port of an address that names none.
const HTTPS_PORT: u16 = 443;

/// A group of admins that owners make here, for servers to be open to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGroup {
    /// Its number in the file, from 1. A server's access names the group by
    /// its number, so a new name changes nothing there.
    pub id: u32,
    pub name: String,
    /// The names of the admins in it.
    #[serde(default)]
    pub members: BTreeSet<String>,
}

/// Which admins besides the owners may use a server. Owners may use every
/// one, since they choose this.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "for", rename_all = "snake_case", deny_unknown_fields)]
pub enum Access {
    /// Every admin.
    #[default]
    Everyone,
    /// The admins one of these names; none while all four are empty.
    Chosen {
        #[serde(default)]
        roles: BTreeSet<Role>,
        #[serde(default)]
        admins: BTreeSet<String>,
        /// Groups of the identity provider or directory an admin signs in
        /// through: a provider's as it writes them, a directory's by its
        /// name or DN.
        #[serde(default)]
        groups: BTreeSet<String>,
        /// The numbers of the owners' own groups of admins.
        #[serde(default)]
        own_groups: BTreeSet<u32>,
    },
}

/// An admin whose access to a server is checked.
#[derive(Debug, Clone, Copy)]
pub struct Visitor<'a> {
    pub name: &'a str,
    pub role: Role,
    /// The groups their provider or directory listed at this sign-in, as the
    /// session has them.
    pub groups: &'a [String],
    /// The numbers of the owners' own groups the admin is in.
    pub own_groups: &'a BTreeSet<u32>,
}

impl Access {
    /// Whether `visitor` may use the server.
    pub fn lets_in(&self, visitor: Visitor<'_>) -> bool {
        match self {
            _any if matches!(visitor.role, Role::Owner) => true,
            Access::Everyone => true,
            Access::Chosen {
                roles,
                admins,
                groups,
                own_groups,
            } => {
                roles.contains(&visitor.role)
                    || admins.contains(visitor.name)
                    || !own_groups.is_disjoint(visitor.own_groups)
                    || groups.iter().any(|group| {
                        visitor.groups.contains(group) || visitor.groups.contains(&group_key(group))
                    })
            }
        }
    }

    /// Who may use the server, in words. `made` has the owners' own groups.
    pub fn describe(&self, made: &[AdminGroup]) -> String {
        let Access::Chosen {
            roles,
            admins,
            groups,
            own_groups,
        } = self
        else {
            return "every admin".to_owned();
        };
        let mut who = vec!["owners".to_owned()];
        for role in roles {
            match role {
                Role::Owner => {}
                Role::Operator => who.push("operators".to_owned()),
                Role::Viewer => who.push("viewers".to_owned()),
            }
        }
        let admins: Vec<&str> = admins.iter().map(String::as_str).collect();
        let own: Vec<&str> = made
            .iter()
            .filter(|group| own_groups.contains(&group.id))
            .map(|group| group.name.as_str())
            .collect();
        let groups: Vec<&str> = groups.iter().map(String::as_str).collect();
        for (one, several, names) in [
            ("admin", "admins", admins),
            ("admin group", "admin groups", own),
            (
                "sign-in provider's group",
                "sign-in provider's groups",
                groups,
            ),
        ] {
            match names.len() {
                0 => {}
                1 => who.push(format!("the {one} {}", names.join(", "))),
                _more => who.push(format!("the {several} {}", names.join(", "))),
            }
        }
        match who.len() {
            1 => "owners only".to_owned(),
            _several => who.join("; "),
        }
    }
}

/// Another server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    /// Its number in the file, from 1; 0 for one that is not kept yet.
    pub id: u32,
    pub name: String,
    /// Where its panel is: a scheme, a host, and a port that is not 443.
    pub address: String,
    pub token: Secret,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    #[serde(default)]
    pub access: Access,
    /// Whether it and this server tell each other about attacks.
    #[serde(default = "yes")]
    pub signals: bool,
    /// Whether a user Suricata locks on one of the two is locked on the
    /// other.
    #[serde(default)]
    pub locks: bool,
    /// The owner who added it, and when.
    pub by: String,
    pub added: u64,
}

fn yes() -> bool {
    true
}

impl Server {
    /// Whether requests to `other` go to the same panel with the same token
    /// as this server's do, so that a check of one is true of both.
    pub fn is_same_panel(&self, other: &Server) -> bool {
        (&self.address, &self.token, &self.ca) == (&other.address, &other.token, &other.ca)
    }
}

/// What an owner's form gives for a server. A change without a token keeps
/// the one saved, which a new address does not get: whoever changes the
/// address could otherwise have it sent to a host of their own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Form {
    pub name: String,
    pub address: String,
    pub token: Option<Secret>,
    pub ca: String,
    pub access: Access,
    pub signals: bool,
    pub locks: bool,
}

/// The name of a `what`, a server or a group, in `text`, checked.
fn plain_name(text: &str, what: &str) -> Result<String, String> {
    let name = text.trim();
    if name.is_empty() {
        return Err(format!("give the {what} a name"));
    }
    if name.chars().count() > MAX_NAME {
        return Err(format!("a {what}'s name has at most {MAX_NAME} characters"));
    }
    if name.chars().any(char::is_control) {
        return Err(format!(
            "a {what}'s name has no line breaks or control characters"
        ));
    }
    Ok(name.to_owned())
}

/// The name of a server in `text`, checked.
fn name_of(text: &str) -> Result<String, String> {
    let name = plain_name(text, "server")?;
    match name.eq_ignore_ascii_case(HERE_NAME) {
        true => Err(format!(
            "the pages call the server you are signed in to \"{HERE_NAME}\"; choose another name"
        )),
        false => Ok(name),
    }
}

/// The address of the panel in `text`, as a browser shows it: the scheme, the
/// host in lower case, and the port unless it is 443. What follows them is
/// left out.
fn address_of(text: &str) -> Result<String, String> {
    let text = text.trim();
    let split = text.split_once("://").map(|(scheme, after)| {
        let end = match after.find(['/', '?', '#']) {
            Some(end) => end,
            None => after.len(),
        };
        (scheme.to_ascii_lowercase(), &after[..end])
    });
    let Some((scheme, authority)) = split else {
        return Err(
            "give the address with https:// at the start, as https://vpn2.example.com:8443"
                .to_owned(),
        );
    };
    if authority.contains('@') {
        return Err("leave any user name and password out of the address".to_owned());
    }
    let (host, port) = crate::siemsend::host_port(authority, HTTPS_PORT)
        .map_err(|error| format!("the address: {error}"))?;
    let host = match host.contains(':') {
        true => format!("[{}]", host.to_ascii_lowercase()),
        false => host.to_ascii_lowercase(),
    };
    let address = match port {
        HTTPS_PORT => format!("{scheme}://{host}"),
        port => format!("{scheme}://{host}:{port}"),
    };
    match crate::oidcclient::secure_url(&address) {
        true => Ok(address),
        false => Err(format!(
            "{address} does not begin with https://, so the token would be sent unencrypted"
        )),
    }
}

/// The API token in `text`, checked for what every ocpanel's tokens have in
/// common.
fn token_of(text: &Secret) -> Result<Secret, String> {
    let token = text.expose().trim();
    let plain = token.bytes().all(|byte| byte.is_ascii_graphic());
    match token.starts_with(PREFIX) && token.len() > PREFIX.len() && plain {
        true => Ok(Secret::new(token.to_owned())),
        false => Err(format!(
            "an API token begins with {PREFIX}; make one on the other server's REST API page"
        )),
    }
}

/// The names without the empty ones and without the spaces around the others.
fn trimmed(names: &BTreeSet<String>) -> BTreeSet<String> {
    names
        .iter()
        .map(|name| name.trim())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The access the form gives, with its names trimmed.
fn access_of(access: &Access) -> Access {
    match access {
        Access::Everyone => Access::Everyone,
        Access::Chosen {
            roles,
            admins,
            groups,
            own_groups,
        } => Access::Chosen {
            roles: roles.clone(),
            admins: trimmed(admins),
            groups: trimmed(groups),
            own_groups: own_groups.clone(),
        },
    }
}

/// Checks that a save would write `given`, a field's value in the file, as it
/// is there.
fn unchanged(field: &str, given: &str, kept: &str) -> Result<(), String> {
    match given == kept {
        true => Ok(()),
        false => Err(format!("{field} {given} would be saved as {kept}")),
    }
}

/// The ID after every one in `used` and after the last one given: `next` is
/// the one after that.
fn free_id(used: impl Iterator<Item = u32>, next: u32) -> Result<u32, String> {
    used.chain([next.saturating_sub(1)])
        .max()
        .and_then(|last| last.checked_add(1))
        .ok_or_else(|| "no ID is left".to_owned())
}

/// Checks a server as the file keeps it.
fn check(server: &Server) -> Result<(), String> {
    unchanged("the name", &server.name, &name_of(&server.name)?)?;
    unchanged(
        "the address",
        &server.address,
        &address_of(&server.address)?,
    )?;
    token_of(&server.token)?;
    match &server.ca {
        Some(ca) => crate::tls::trusting_pem(ca.as_bytes(), "the CA certificate").map(|_tls| ()),
        None => Ok(()),
    }
}

/// What the file contains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    #[serde(default)]
    servers: Vec<Server>,
    /// The ID the next server gets, so that none is used twice.
    #[serde(default)]
    next: u32,
    /// The owners' own groups of admins, and the ID the next one gets.
    #[serde(default)]
    groups: Vec<AdminGroup>,
    #[serde(default)]
    next_group: u32,
}

/// The servers.
#[derive(Debug)]
pub struct Servers {
    path: PathBuf,
    saved: Saved,
}

impl Servers {
    /// Reads the file at `path`; a missing file means no server. A file with
    /// an ID, a name or an address used twice, or with a server or a group the
    /// panel would not save, is refused, never repaired.
    pub fn open(path: &Path) -> Result<Servers, String> {
        let saved: Saved = match fs::read(path) {
            Ok(mut bytes) => {
                let saved = serde_json::from_slice(&bytes);
                bytes.zeroize();
                saved.map_err(|error| format!("{}: {error}", path.display()))?
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Saved::default(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let mut servers = Servers {
            path: path.to_owned(),
            saved: Saved {
                servers: Vec::with_capacity(saved.servers.len()),
                next: saved.next,
                groups: Vec::with_capacity(saved.groups.len()),
                next_group: saved.next_group,
            },
        };
        let of_file = |error: String| format!("{}: {error}", path.display());
        for group in saved.groups {
            let known = servers.group(group.id).is_some() || group.id == 0;
            let checked = match known {
                true => Err(format!("the ID {} cannot be another group's", group.id)),
                false => plain_name(&group.name, "group")
                    .and_then(|name| unchanged("the group's name", &group.name, &name))
                    .and_then(|()| servers.unlike_group(&group)),
            };
            checked.map_err(of_file)?;
            servers.saved.groups.push(group);
        }
        for server in saved.servers {
            let known = servers.get(server.id).is_some() || server.id == 0;
            let checked = match known {
                true => Err(format!("the ID {} cannot be another server's", server.id)),
                false => check(&server)
                    .and_then(|()| servers.unlike(&server))
                    .and_then(|()| servers.has_groups_of(&server.access)),
            };
            checked.map_err(of_file)?;
            servers.saved.servers.push(server);
        }
        Ok(servers)
    }

    /// Reads the file again, as after failover replaced it with the
    /// primary's.
    pub fn reload(&mut self) -> Result<(), String> {
        *self = Servers::open(&self.path)?;
        Ok(())
    }

    /// Writes `saved` to the file and goes on with it. When that fails, the
    /// servers and groups stay as they were.
    fn keep(&mut self, saved: Saved) -> Result<(), String> {
        let mut json = serde_json::to_vec_pretty(&saved)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        let written = files::write_private(&self.path, &json);
        json.zeroize();
        written?;
        self.saved = saved;
        Ok(())
    }

    /// The servers, oldest first.
    pub fn list(&self) -> &[Server] {
        &self.saved.servers
    }

    /// The server `id`.
    pub fn get(&self, id: u32) -> Option<&Server> {
        self.saved.servers.iter().find(|server| server.id == id)
    }

    /// Checks that no other server has the name or the address of `server`.
    fn unlike(&self, server: &Server) -> Result<(), String> {
        let others = || {
            self.saved
                .servers
                .iter()
                .filter(|other| other.id != server.id)
        };
        let name = server.name.to_lowercase();
        if others().any(|other| other.name.to_lowercase() == name) {
            return Err(format!("there is a server named {} already", server.name));
        }
        match others().find(|other| other.address == server.address) {
            Some(other) => Err(format!("{} is at {} already", other.name, other.address)),
            None => Ok(()),
        }
    }

    /// The groups of admins, in the order the owners made them.
    pub fn groups(&self) -> &[AdminGroup] {
        &self.saved.groups
    }

    /// The group `id`.
    pub fn group(&self, id: u32) -> Option<&AdminGroup> {
        self.saved.groups.iter().find(|group| group.id == id)
    }

    /// The numbers of the groups the admin `name` is in.
    pub fn groups_of(&self, name: &str) -> BTreeSet<u32> {
        self.saved
            .groups
            .iter()
            .filter(|group| group.members.contains(name))
            .map(|group| group.id)
            .collect()
    }

    /// Checks that no other group has the name of `group`.
    fn unlike_group(&self, group: &AdminGroup) -> Result<(), String> {
        let name = group.name.to_lowercase();
        let taken = self
            .saved
            .groups
            .iter()
            .any(|other| other.id != group.id && other.name.to_lowercase() == name);
        match taken {
            true => Err(format!("there is a group named {} already", group.name)),
            false => Ok(()),
        }
    }

    /// Checks that every group of admins `access` names is there.
    fn has_groups_of(&self, access: &Access) -> Result<(), String> {
        let Access::Chosen { own_groups, .. } = access else {
            return Ok(());
        };
        match own_groups.iter().all(|id| self.group(*id).is_some()) {
            true => Ok(()),
            false => Err("an admin group chosen here was removed; choose again".to_owned()),
        }
    }

    /// Keeps a group of admins: a new one, or group `id` with this name and
    /// these members. Returns the group as it was, when there was one, and
    /// the group kept.
    pub fn put_group(
        &mut self,
        id: Option<u32>,
        name: &str,
        members: &BTreeSet<String>,
    ) -> Result<(Option<AdminGroup>, AdminGroup), String> {
        let mut saved = self.saved.clone();
        let mut group = AdminGroup {
            id: id.unwrap_or(0),
            name: plain_name(name, "group")?,
            members: trimmed(members),
        };
        self.unlike_group(&group)?;
        let before = match id {
            Some(id) => match saved.groups.iter_mut().find(|known| known.id == id) {
                Some(place) => Some(std::mem::replace(place, group.clone())),
                None => return Err(format!("{} was removed meanwhile", group.name)),
            },
            None => {
                group.id = free_id(saved.groups.iter().map(|group| group.id), saved.next_group)?;
                saved.next_group = group.id.saturating_add(1);
                saved.groups.push(group.clone());
                None
            }
        };
        self.keep(saved)?;
        Ok((before, group))
    }

    /// Removes group `id` and takes it out of every server's access. Returns
    /// the group with the names of the servers that were open to it; none
    /// when there is no such group.
    pub fn remove_group(&mut self, id: u32) -> Result<Option<(AdminGroup, Vec<String>)>, String> {
        let mut saved = self.saved.clone();
        let Some(place) = saved.groups.iter().position(|group| group.id == id) else {
            return Ok(None);
        };
        let removed = saved.groups.remove(place);
        let mut open = Vec::new();
        for server in &mut saved.servers {
            if let Access::Chosen { own_groups, .. } = &mut server.access
                && own_groups.remove(&id)
            {
                open.push(server.name.clone());
            }
        }
        self.keep(saved)?;
        Ok(Some((removed, open)))
    }

    /// The server `form` describes, checked but not kept yet: a new one of
    /// `by` at `now`, or server `id` as the form changes it; none when there
    /// is no server `id`.
    pub fn draft(
        &self,
        form: &Form,
        id: Option<u32>,
        by: &str,
        now: u64,
    ) -> Result<Option<Server>, String> {
        let known = match id {
            Some(id) => match self.get(id) {
                Some(known) => Some(known),
                None => return Ok(None),
            },
            None => None,
        };
        let address = address_of(&form.address)?;
        let token = match (&form.token, known) {
            (Some(token), _known) => token_of(token)?,
            (None, Some(known)) if known.address == address => known.token.clone(),
            (None, Some(known)) => {
                return Err(format!(
                    "give an API token too: the saved one is sent to {} alone",
                    known.address
                ));
            }
            (None, None) => return Err("give the API token made on the other server".to_owned()),
        };
        let (id, by, added) = match known {
            Some(known) => (known.id, known.by.clone(), known.added),
            None => (0, by.to_owned(), now),
        };
        let server = Server {
            id,
            name: name_of(&form.name)?,
            address,
            token,
            ca: match form.ca.trim() {
                "" => None,
                ca => Some(format!("{ca}\n")),
            },
            access: access_of(&form.access),
            signals: form.signals,
            locks: form.locks,
            by,
            added,
        };
        check(&server)?;
        self.unlike(&server)?;
        self.has_groups_of(&server.access)?;
        Ok(Some(server))
    }

    /// Keeps `draft`: a new server under the next ID, a changed one in place
    /// of the server of its ID. Returns that server as it was, when there was
    /// one, and the server kept.
    pub fn put(&mut self, mut draft: Server) -> Result<(Option<Server>, Server), String> {
        self.unlike(&draft)?;
        self.has_groups_of(&draft.access)?;
        let mut saved = self.saved.clone();
        let before = match draft.id {
            0 => {
                draft.id = free_id(saved.servers.iter().map(|server| server.id), saved.next)?;
                saved.next = draft.id.saturating_add(1);
                saved.servers.push(draft.clone());
                None
            }
            id => match saved.servers.iter_mut().find(|server| server.id == id) {
                Some(place) => Some(std::mem::replace(place, draft.clone())),
                None => return Err(format!("{} was removed meanwhile", draft.name)),
            },
        };
        self.keep(saved)?;
        Ok((before, draft))
    }

    /// Removes server `id` with its token, and returns it; none when there is
    /// no such server.
    pub fn remove(&mut self, id: u32) -> Result<Option<Server>, String> {
        let mut saved = self.saved.clone();
        let place = saved.servers.iter().position(|server| server.id == id);
        let Some(place) = place else {
            return Ok(None);
        };
        let removed = saved.servers.remove(place);
        self.keep(saved)?;
        Ok(Some(removed))
    }

    /// Takes the removed admin `name` out of every group and every server's
    /// access, so that a later admin of that name gets neither.
    pub fn forget_admin(&mut self, name: &str) -> Result<(), String> {
        let mut saved = self.saved.clone();
        let mut found = false;
        for server in &mut saved.servers {
            if let Access::Chosen { admins, .. } = &mut server.access {
                found |= admins.remove(name);
            }
        }
        for group in &mut saved.groups {
            found |= group.members.remove(name);
        }
        match found {
            true => self.keep(saved),
            false => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failover_fixtures as fixtures;
    use crate::testdir::TestDir;

    const NOW: u64 = 1_800_000_000;

    fn form(name: &str, address: &str) -> Form {
        Form {
            name: name.to_owned(),
            address: address.to_owned(),
            token: Some(Secret::new("ocp_abcdefghijklmnop".to_owned())),
            ..Form::default()
        }
    }

    fn add(servers: &mut Servers, form: &Form) -> Result<Server, String> {
        let draft = servers.draft(form, None, "alex", NOW)?.unwrap();
        servers.put(draft).map(|(_before, server)| server)
    }

    fn names(of: &[&str]) -> BTreeSet<String> {
        of.iter().map(|name| (*name).to_owned()).collect()
    }

    /// An access that names nobody, so that owners alone may use the server.
    fn nobody() -> Access {
        Access::Chosen {
            roles: BTreeSet::new(),
            admins: BTreeSet::new(),
            groups: BTreeSet::new(),
            own_groups: BTreeSet::new(),
        }
    }

    #[test]
    fn servers_are_added_changed_and_removed_and_keep_their_token() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut servers = Servers::open(&path).unwrap();
        let first = add(
            &mut servers,
            &form(" vpn2 ", "https://VPN2.example.com/users?x=1"),
        )
        .unwrap();
        assert_eq!(
            (first.id, first.name.as_str(), first.address.as_str()),
            (1, "vpn2", "https://vpn2.example.com")
        );
        let second = add(&mut servers, &form("vpn3", "https://[2001:DB8::3]:8443")).unwrap();
        assert_eq!(second.address, "https://[2001:db8::3]:8443");

        let mut change = form("berlin", "https://vpn2.example.com:443");
        change.token = None;
        change.ca = fixtures::ca().to_owned();
        let draft = servers.draft(&change, Some(1), "sam", NOW + 5).unwrap();
        let (before, after) = servers.put(draft.unwrap()).unwrap();
        assert_eq!(before, Some(first.clone()));
        assert_eq!(after.name, "berlin");
        assert_eq!(
            (&after.token, &after.by, after.added),
            (&first.token, &first.by, NOW)
        );
        assert_eq!(Servers::open(&path).unwrap().list(), servers.list());

        for address in ["https://vpn2.example.com:8443", "https://vpn4.example.com"] {
            change.address = address.to_owned();
            assert_eq!(
                servers.draft(&change, Some(1), "sam", NOW).unwrap_err(),
                "give an API token too: the saved one is sent to https://vpn2.example.com alone"
            );
        }
        change.address = first.address;

        assert_eq!(servers.remove(2).unwrap(), Some(second));
        assert_eq!(servers.remove(2).unwrap(), None);
        let third = add(&mut servers, &form("vpn3", "https://vpn3.example.com")).unwrap();
        assert_eq!(third.id, 3);
        assert_eq!(servers.draft(&change, Some(2), "sam", NOW).unwrap(), None);

        let stale = servers
            .draft(&change, Some(1), "sam", NOW)
            .unwrap()
            .unwrap();
        servers.remove(1).unwrap();
        let error = servers.put(stale).unwrap_err();
        assert!(error.contains("removed meanwhile"), "{error}");
    }

    #[test]
    fn a_server_is_refused_for_what_would_not_work() {
        let dir = TestDir::new();
        let mut servers = Servers::open(&dir.path().join(FILE)).unwrap();
        add(&mut servers, &form("vpn2", "https://vpn2.example.com")).unwrap();
        let with = |change: &dyn Fn(&mut Form)| {
            let mut form = form("vpn9", "https://vpn9.example.com");
            change(&mut form);
            form
        };
        let token = |text: &str| Some(Secret::new(text.to_owned()));
        for (form, expected) in [
            (
                with(&|form| form.name = " ".to_owned()),
                "give the server a name",
            ),
            (with(&|form| form.name = "x".repeat(65)), "at most 64"),
            (with(&|form| form.name = "a\nb".to_owned()), "line breaks"),
            (
                with(&|form| form.name = "VPN2".to_owned()),
                "a server named VPN2",
            ),
            (
                with(&|form| form.name = "this server".to_owned()),
                "choose another name",
            ),
            (
                with(&|form| form.address = "https://vpn2.example.com:443/login".to_owned()),
                "vpn2 is at https://vpn2.example.com",
            ),
            (
                with(&|form| form.address = "vpn9.example.com".to_owned()),
                "https:// at the start",
            ),
            (
                with(&|form| form.address = "http://vpn9.example.com".to_owned()),
                "unencrypted",
            ),
            (
                with(&|form| form.address = "https://a:b@vpn9.example.com".to_owned()),
                "user name and password",
            ),
            (
                with(&|form| form.address = "https://".to_owned()),
                "names no host",
            ),
            (with(&|form| form.token = None), "give the API token"),
            (with(&|form| form.token = token("abc")), "begins with ocp_"),
            (
                with(&|form| form.token = token("ocp_a b")),
                "begins with ocp_",
            ),
            (
                with(&|form| form.ca = "no certificate".to_owned()),
                "the CA certificate",
            ),
        ] {
            let error = servers.draft(&form, None, "alex", NOW).unwrap_err();
            assert!(error.contains(expected), "{error} without {expected}");
        }
        let local = with(&|form| form.address = "http://localhost:8543/".to_owned());
        let draft = servers.draft(&local, None, "alex", NOW).unwrap().unwrap();
        assert_eq!(draft.address, "http://localhost:8543");
    }

    #[test]
    fn owners_use_every_server_and_others_the_ones_open_to_them() {
        let member = ["eu-admins".to_owned(), "staff".to_owned()];
        let none = BTreeSet::new();
        let visitor = |name: &'static str, role: Role| Visitor {
            name,
            role,
            groups: &[],
            own_groups: &none,
        };
        let group = |id: u32, name: &str| AdminGroup {
            id,
            name: name.to_owned(),
            members: BTreeSet::new(),
        };
        let made = [group(3, "Night shift"), group(4, "EU team")];
        let access = Access::Chosen {
            roles: BTreeSet::from([Role::Viewer]),
            admins: names(&["sam"]),
            groups: names(&["eu-admins"]),
            own_groups: BTreeSet::from([4]),
        };
        let nobody = nobody();
        assert!(Access::Everyone.lets_in(visitor("kim", Role::Viewer)));
        assert!(nobody.lets_in(visitor("alex", Role::Owner)));
        assert_eq!(Access::Everyone.describe(&made), "every admin");
        assert_eq!(nobody.describe(&made), "owners only");
        assert_eq!(
            access.describe(&made),
            "owners; viewers; the admin sam; the admin group EU team; \
             the sign-in provider's group eu-admins"
        );
        let several = Access::Chosen {
            roles: BTreeSet::new(),
            admins: names(&["sam", "kim"]),
            groups: names(&["staff", "eu-admins"]),
            own_groups: BTreeSet::from([4, 3]),
        };
        assert_eq!(
            several.describe(&made),
            "owners; the admins kim, sam; the admin groups Night shift, EU team; \
             the sign-in provider's groups eu-admins, staff"
        );
        for (name, role, groups, own, let_in) in [
            ("kim", Role::Viewer, &[][..], &[][..], true),
            ("sam", Role::Operator, &[], &[], true),
            ("kim", Role::Operator, &[], &[], false),
            ("kim", Role::Operator, &member[..], &[], true),
            ("kim", Role::Operator, &member[1..], &[], false),
            ("kim", Role::Operator, &[], &[3, 4], true),
            ("kim", Role::Operator, &[], &[3], false),
        ] {
            let own_groups: BTreeSet<u32> = own.iter().copied().collect();
            let who = Visitor {
                name,
                role,
                groups,
                own_groups: &own_groups,
            };
            assert_eq!(access.lets_in(who), let_in, "{who:?}");
            assert!(!nobody.lets_in(who));
        }
    }

    #[test]
    fn groups_of_admins_open_servers_until_they_are_removed() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut servers = Servers::open(&path).unwrap();
        let (before, night) = servers
            .put_group(None, " Night shift ", &names(&["kim", " sam ", ""]))
            .unwrap();
        assert_eq!(before, None);
        assert_eq!((night.id, night.name.as_str()), (1, "Night shift"));
        assert_eq!(night.members, names(&["kim", "sam"]));
        let (_before, team) = servers.put_group(None, "EU team", &names(&[])).unwrap();
        assert_eq!(team.id, 2);

        let open_to = |own: &[u32]| Access::Chosen {
            roles: BTreeSet::new(),
            admins: BTreeSet::new(),
            groups: BTreeSet::new(),
            own_groups: own.iter().copied().collect(),
        };
        for (name, address, own) in [
            ("vpn2", "https://vpn2.example.com", &[1][..]),
            ("vpn3", "https://vpn3.example.com", &[1, 2]),
            ("vpn4", "https://vpn4.example.com", &[2]),
        ] {
            let mut server = form(name, address);
            server.access = open_to(own);
            add(&mut servers, &server).unwrap();
        }
        assert_eq!(servers.groups_of("kim"), BTreeSet::from([1]));
        assert_eq!(servers.groups_of("riley"), BTreeSet::new());

        let (before, renamed) = servers
            .put_group(Some(1), "Late shift", &names(&["riley"]))
            .unwrap();
        assert_eq!(before, Some(night));
        assert_eq!((renamed.id, renamed.name.as_str()), (1, "Late shift"));
        assert_eq!(servers.groups_of("kim"), BTreeSet::new());
        assert_eq!(servers.groups_of("riley"), BTreeSet::from([1]));
        assert_eq!(servers.list()[0].access, open_to(&[1]));

        let mut reread = Servers::open(&path).unwrap();
        assert_eq!(reread.groups(), servers.groups());
        let (removed, opened) = reread.remove_group(1).unwrap().unwrap();
        assert_eq!((removed.name.as_str(), opened.len()), ("Late shift", 2));
        assert_eq!(opened, ["vpn2", "vpn3"]);
        assert_eq!(reread.list()[0].access, nobody());
        assert_eq!(reread.list()[1].access, open_to(&[2]));
        assert_eq!(reread.remove_group(1).unwrap(), None);

        let reread = &mut Servers::open(&path).unwrap();
        let (_before, next) = reread.put_group(None, "Weekend", &names(&[])).unwrap();
        assert_eq!(next.id, 3);
        let mut late = form("vpn5", "https://vpn5.example.com");
        late.access = open_to(&[1]);
        let error = reread.draft(&late, None, "alex", NOW).unwrap_err();
        assert!(error.contains("was removed"), "{error}");
        late.access = open_to(&[3]);
        let draft = reread.draft(&late, None, "alex", NOW).unwrap().unwrap();
        reread.remove_group(3).unwrap();
        let error = reread.put(draft).unwrap_err();
        assert!(error.contains("was removed"), "{error}");
    }

    #[test]
    fn a_group_is_refused_without_a_name_of_its_own() {
        let dir = TestDir::new();
        let mut servers = Servers::open(&dir.path().join(FILE)).unwrap();
        servers.put_group(None, "EU team", &names(&[])).unwrap();
        servers.put_group(None, "Night shift", &names(&[])).unwrap();
        let long = "x".repeat(65);
        for (id, name, expected) in [
            (None, " ", "give the group a name"),
            (None, long.as_str(), "a group's name has at most 64"),
            (None, "a\tb", "a group's name has no line breaks"),
            (None, "eu TEAM", "a group named eu TEAM"),
            (Some(2), "EU team", "a group named EU team"),
            (Some(9), "Weekend", "removed meanwhile"),
        ] {
            let error = servers.put_group(id, name, &names(&[])).unwrap_err();
            assert!(error.contains(expected), "{error} without {expected}");
        }
        servers.put_group(Some(1), "eu team", &names(&[])).unwrap();
        assert_eq!(servers.groups()[0].name, "eu team");
    }

    #[test]
    fn a_failed_write_changes_nothing() {
        let dir = TestDir::new();
        let folder = dir.path().join("panel");
        fs::create_dir(&folder).unwrap();
        let mut servers = Servers::open(&folder.join(FILE)).unwrap();
        let first = add(&mut servers, &form("vpn2", "https://vpn2.example.com")).unwrap();
        servers
            .put_group(None, "EU team", &names(&["kim"]))
            .unwrap();
        fs::rename(&folder, dir.path().join("moved")).unwrap();

        let mut change = first.clone();
        change.name = "berlin".to_owned();
        servers.put(change).unwrap_err();
        add(&mut servers, &form("vpn3", "https://vpn3.example.com")).unwrap_err();
        servers.remove(1).unwrap_err();
        servers.put_group(None, "Weekend", &names(&[])).unwrap_err();
        servers.remove_group(1).unwrap_err();
        servers.forget_admin("kim").unwrap_err();
        assert_eq!(servers.list(), [first]);
        assert_eq!(servers.groups().len(), 1);
        assert_eq!(servers.groups_of("kim"), BTreeSet::from([1]));
    }

    #[test]
    fn a_directory_s_group_is_named_by_its_name_or_its_dn() {
        let listed = [crate::ldapdirs::Group::of(
            "CN=VPN Admins,OU=Groups,DC=example,DC=com",
        )];
        let groups = crate::ldapdirs::group_keys(&listed);
        for (wanted, let_in) in [
            ("vpn admins", true),
            ("cn=vpn admins, ou=groups, dc=example, dc=com", true),
            ("cn=vpn admins,dc=example,dc=com", false),
            ("Admins", false),
        ] {
            let access = Access::Chosen {
                roles: BTreeSet::new(),
                admins: BTreeSet::new(),
                groups: names(&[wanted]),
                own_groups: BTreeSet::new(),
            };
            let who = Visitor {
                name: "kim",
                role: Role::Viewer,
                groups: &groups,
                own_groups: &BTreeSet::new(),
            };
            assert_eq!(access.lets_in(who), let_in, "{wanted}");
        }
    }

    #[test]
    fn a_removed_admin_is_taken_out_of_every_access_and_group() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut servers = Servers::open(&path).unwrap();
        servers
            .put_group(None, "EU team", &names(&["kim", "sam"]))
            .unwrap();
        let mut limited = form("vpn2", "https://vpn2.example.com");
        limited.access = Access::Chosen {
            roles: BTreeSet::new(),
            admins: names(&["sam", " kim ", ""]),
            groups: names(&[" eu-admins "]),
            own_groups: BTreeSet::from([1]),
        };
        add(&mut servers, &limited).unwrap();
        servers.forget_admin("sam").unwrap();
        servers.forget_admin("riley").unwrap();
        let kept = Servers::open(&path).unwrap();
        assert_eq!(
            kept.list()[0].access,
            Access::Chosen {
                roles: BTreeSet::new(),
                admins: names(&["kim"]),
                groups: names(&["eu-admins"]),
                own_groups: BTreeSet::from([1]),
            }
        );
        assert_eq!(kept.groups()[0].members, names(&["kim"]));
    }

    #[test]
    fn a_file_the_panel_would_not_write_is_refused() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let server = |id: u32, name: &str, address: &str| {
            format!(
                r#"{{"id":{id},"name":"{name}","address":"{address}","token":"ocp_abcdef","by":"alex","added":1}}"#
            )
        };
        let vpn2 = server(1, "vpn2", "https://vpn2.example.com");
        for (servers, expected) in [
            (
                vec![vpn2.clone(), server(1, "b", "https://b.example.com")],
                "the ID 1",
            ),
            (vec![server(0, "b", "https://b.example.com")], "the ID 0"),
            (
                vec![vpn2.clone(), server(2, "VPN2", "https://b.example.com")],
                "named VPN2",
            ),
            (
                vec![vpn2.clone(), server(2, "b", "https://vpn2.example.com")],
                "is at",
            ),
            (
                vec![server(1, "b", "https://b.example.com/x")],
                "would be saved as",
            ),
            (vec![r#"{"id":1}"#.to_owned()], "missing field"),
        ] {
            fs::write(&path, format!(r#"{{"servers":[{}]}}"#, servers.join(","))).unwrap();
            let error = Servers::open(&path).unwrap_err();
            assert!(error.contains(expected), "{error} without {expected}");
        }
        let limited = vpn2.replace(
            r#""by""#,
            r#""access":{"for":"chosen","own_groups":[2]},"by""#,
        );
        for (groups, expected) in [
            (
                r#"{"id":2,"name":"a"},{"id":2,"name":"b"}"#,
                "the ID 2 cannot be another group's",
            ),
            (
                r#"{"id":0,"name":"a"}"#,
                "the ID 0 cannot be another group's",
            ),
            (
                r#"{"id":2,"name":"a"},{"id":3,"name":"A"}"#,
                "a group named A",
            ),
            (r#"{"id":2,"name":" a"}"#, "would be saved as a"),
            (r#"{"id":1,"name":"a"}"#, "was removed"),
        ] {
            fs::write(
                &path,
                format!(r#"{{"servers":[{limited}],"groups":[{groups}]}}"#),
            )
            .unwrap();
            let error = Servers::open(&path).unwrap_err();
            assert!(error.contains(expected), "{error} without {expected}");
        }
        fs::write(&path, format!(r#"{{"servers":[{vpn2}],"next":7}}"#)).unwrap();
        let mut servers = Servers::open(&path).unwrap();
        let next = add(&mut servers, &form("b", "https://b.example.com")).unwrap();
        assert_eq!(next.id, 7);
    }
}
