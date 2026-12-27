//! Requests to the servers the Servers pages show, through their REST API:
//! what a server reports of itself, its sessions, users, groups, firewall
//! rules and blocks, and the changes an admin makes there. Replies are read
//! leniently: what a newer server says that this version does not know is
//! left out.

use std::fmt;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ureq::http::{Method, Request, Uri, header};

use crate::alerts::Secret;
use crate::guard::signals::{Offer, Return};
use crate::policy::Rule;
use crate::protocol::{MAX_MESSAGE, RuleForm};
use crate::restapi::{ACTING_FOR, BASE};
use crate::servers::Server;
use crate::store::Role;
use crate::totp::percent_encode;

/// How long connecting to a server may take.
const CONNECT: Duration = Duration::from_secs(5);

/// How long one request that reads may take in all.
const READ: Duration = Duration::from_secs(10);

/// How long one request that changes something may take in all: the server
/// may hash a password, send an email or load its firewall before it replies.
const CHANGE: Duration = Duration::from_secs(60);

/// What the refusal of a firewall change says while the server has others
/// that wait there.
const PENDING: &str = "it has firewall changes that are not applied yet, which this change would \
                       apply too; apply or discard them there first";

/// The most characters taken of a name, a version or a reason a server sends;
/// ocpanel's own are shorter.
const MAX_TEXT: usize = 500;

/// The longest part of a server, in bytes, that fits into one message of the
/// helper beside what is around it there.
const MAX_PART: usize = (MAX_MESSAGE - 1024) as usize;

/// Why a part of a server, or its whole reply, that is longer is not shown.
const TOO_LONG: &str = "its reply is longer than the 1 MB that fits here; open its own panel";

/// The API's path for the exchange of attack signals.
const SIGNALS: &[&str] = &["attack-protection", "signals"];

/// Why a panel without the path for a token's facts cannot be used.
const TOO_OLD: &str = "there is no ocpanel 1.3.0 or later at its address: update ocpanel there, or \
                       correct the address";

/// Why a server did not do what was requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "failure", content = "why", rename_all = "snake_case")]
pub enum Failure {
    /// It sent no reply this panel can use: it is down, its certificate is
    /// not trusted, or another program is at its address.
    Silent(String),
    /// It refuses the token.
    Token(String),
    /// It refused the request.
    Refused(String),
}

impl Failure {
    /// Why, in the words of whoever refused.
    pub fn why(&self) -> &str {
        match self {
            Failure::Silent(why) | Failure::Token(why) | Failure::Refused(why) => why,
        }
    }
}

/// The VPN server there while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Online {
    /// When it started, in Unix seconds.
    pub up_since: u64,
    pub active_sessions: u64,
}

/// The token this panel presents, as the server knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenFacts {
    pub name: String,
    pub role: Role,
    /// When it stops working, in Unix seconds; none while it has no end.
    #[serde(default)]
    pub expires: Option<u64>,
}

/// The versions a server runs, and the name it gives itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Versions {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub ocpanel: Option<String>,
    #[serde(default)]
    pub ocserv: Option<String>,
    /// The version of the docker-openconnect image; none on a plain host.
    #[serde(default)]
    pub image: Option<String>,
}

/// What a server reports of itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    /// None while its VPN server does not run.
    pub online: Option<Online>,
    pub versions: Versions,
    pub token: TokenFacts,
}

/// What a check of a server found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "found", rename_all = "snake_case")]
pub enum Checked {
    /// Its panel replied and accepts the token.
    Works(About),
    Fails(Failure),
}

/// What is wrong with a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble<'a> {
    /// Its panel sends no reply this panel can use, and why.
    Silent(&'a str),
    /// Its panel refuses the token, and why.
    Token(&'a str),
    /// Its panel works, and its VPN server does not run.
    Stopped,
}

impl Checked {
    /// What is wrong; none when nothing is.
    pub fn trouble(&self) -> Option<Trouble<'_>> {
        match self {
            Checked::Works(about) if about.online.is_some() => None,
            Checked::Works(_about) => Some(Trouble::Stopped),
            Checked::Fails(Failure::Token(why)) => Some(Trouble::Token(why)),
            Checked::Fails(Failure::Silent(why) | Failure::Refused(why)) => {
                Some(Trouble::Silent(why))
            }
        }
    }
}

/// The last check of a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// When it was made, in Unix seconds.
    pub at: u64,
    pub state: Checked,
    /// When the first of the checks in a row that found something wrong was
    /// made; none while the last one found nothing.
    pub trouble_since: Option<u64>,
}

/// One of a server's VPN sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSession {
    pub id: u64,
    pub user: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub remote_ip: Option<String>,
    #[serde(default)]
    pub vpn_ipv4: Option<String>,
    #[serde(default)]
    pub vpn_ipv6: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub connected_at: Option<u64>,
    /// The bytes received from the client and sent to it.
    #[serde(default)]
    pub received: Option<u64>,
    #[serde(default)]
    pub sent: Option<u64>,
}

/// One of a server's VPN users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteUser {
    pub name: String,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub locked: bool,
}

/// One address or network a server blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteBlock {
    pub network: String,
    /// When it lifts, in Unix seconds; none for a block that stays.
    #[serde(default)]
    pub until: Option<u64>,
    /// Who made it, and why.
    #[serde(default)]
    pub by: String,
    #[serde(default)]
    pub reason: String,
}

/// A server's firewall policy in force.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFirewall {
    pub rules: Vec<Rule>,
    /// For each rule this version cannot read, why.
    pub unread: Vec<String>,
    /// The changes its admins made that are not applied yet, in words.
    pub pending: Vec<String>,
}

/// What a page shows of a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Sessions,
    Users,
    /// The names of its groups.
    Groups,
    Firewall,
    Blocks,
}

/// A part of a server, read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "part", content = "found", rename_all = "snake_case")]
pub enum Found {
    Sessions(Vec<RemoteSession>),
    Users(Vec<RemoteUser>),
    Groups(Vec<String>),
    Firewall(RemoteFirewall),
    Blocks(Vec<RemoteBlock>),
}

/// A change an admin makes on a server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    EndSession {
        id: u64,
        user: String,
    },
    EndUserSessions {
        name: String,
    },
    AddUser {
        name: String,
        groups: Vec<String>,
        password: Secret,
        email: String,
    },
    LockUser {
        name: String,
    },
    UnlockUser {
        name: String,
    },
    RemoveUser {
        name: String,
    },
    SetGroups {
        name: String,
        groups: Vec<String>,
    },
    SetPassword {
        name: String,
        password: Secret,
    },
    /// Blocks a network for `hours`, or until it is lifted.
    AddBlock {
        network: String,
        hours: Option<u64>,
    },
    RemoveBlock {
        network: String,
    },
    /// Adds a rule at the top of the policy or at its end, and applies it.
    AddRule {
        rule: Box<RuleForm>,
        top: bool,
    },
    SetRuleOn {
        id: u64,
        on: bool,
    },
    RemoveRule {
        id: u64,
    },
}

impl Change {
    /// The change in words: what was done when `done`, else what was to be.
    pub fn describe(&self, done: bool) -> String {
        let say = |now: &str, past: &str, rest: String| {
            format!("{} {rest}", if done { past } else { now })
        };
        let groups = |groups: &[String]| match groups.is_empty() {
            true => "no group".to_owned(),
            false => groups.join(", "),
        };
        match self {
            Change::EndSession { id, user } => {
                say("end", "ended", format!("session {id} of {user}"))
            }
            Change::EndUserSessions { name } => say("disconnect", "disconnected", name.clone()),
            Change::AddUser {
                name, groups: of, ..
            } => say(
                "add",
                "added",
                format!("the VPN user {name} in {}", groups(of)),
            ),
            Change::LockUser { name } => say("lock", "locked", name.clone()),
            Change::UnlockUser { name } => say("unlock", "unlocked", name.clone()),
            Change::RemoveUser { name } => say("remove", "removed", format!("the VPN user {name}")),
            Change::SetGroups { name, groups: of } => {
                say("put", "put", format!("{name} in {}", groups(of)))
            }
            Change::SetPassword { name, .. } => {
                say("set", "set", format!("a new password for {name}"))
            }
            Change::AddBlock { network, hours } => {
                let how_long = match hours {
                    Some(1) => "for 1 hour".to_owned(),
                    Some(hours) => format!("for {hours} hours"),
                    None => "until it is lifted".to_owned(),
                };
                say("block", "blocked", format!("{network} {how_long}"))
            }
            Change::RemoveBlock { network } => {
                say("lift", "lifted", format!("the block of {network}"))
            }
            Change::AddRule { rule, top } => {
                let place = if *top { "at the top" } else { "at the end" };
                let traffic = format!(
                    "{} {} to {}, {}",
                    rule.action.word(),
                    rule.from.describe(),
                    rule.to.describe(),
                    rule.service.describe()
                );
                say(
                    "add",
                    "added",
                    format!("the firewall rule \"{traffic}\" {place}"),
                )
            }
            Change::SetRuleOn { id, on } => {
                let state = if *on { "on" } else { "off" };
                say("turn", "turned", format!("{state} firewall rule {id}"))
            }
            Change::RemoveRule { id } => say("remove", "removed", format!("firewall rule {id}")),
        }
    }

    /// What the audit log here records the change as.
    pub fn action(&self) -> &'static str {
        match self {
            Change::EndSession { .. } | Change::EndUserSessions { .. } => "servers.session.end",
            Change::AddUser { .. }
            | Change::LockUser { .. }
            | Change::UnlockUser { .. }
            | Change::RemoveUser { .. }
            | Change::SetGroups { .. }
            | Change::SetPassword { .. } => "servers.user",
            Change::AddBlock { .. } | Change::RemoveBlock { .. } => "servers.block",
            Change::AddRule { .. } | Change::SetRuleOn { .. } | Change::RemoveRule { .. } => {
                "servers.firewall"
            }
        }
    }
}

/// What a client needs to connect to a server, for a VPN user added there.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entrance {
    /// The address its clients type, and the secret they add to it while
    /// camouflage is on.
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub camouflage: Option<String>,
    /// The pin of the server's key, and that of the key that takes its place
    /// next.
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub next_pin: Option<String>,
    /// The authenticator key it made for the user, while it asks for codes.
    #[serde(default)]
    pub authenticator: Option<NewKey>,
}

impl Entrance {
    /// With each of its texts as one line.
    fn cut(self) -> Entrance {
        Entrance {
            address: line(&self.address),
            camouflage: lines(self.camouflage),
            pin: lines(self.pin),
            next_pin: lines(self.next_pin),
            authenticator: self.authenticator.map(|made| NewKey {
                key: line(&made.key),
            }),
        }
    }
}

impl fmt::Debug for Entrance {
    /// Leaves out the camouflage secret and the authenticator key.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Entrance")
            .field("address", &self.address)
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

/// An authenticator key a server made, as unpadded base32.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewKey {
    pub key: String,
}

/// A server's replies, wrapped as its API sends them.
#[derive(Deserialize)]
struct SessionList {
    sessions: Vec<RemoteSession>,
}

#[derive(Deserialize)]
struct UserList {
    users: Vec<RemoteUser>,
}

#[derive(Deserialize)]
struct GroupName {
    name: String,
}

#[derive(Deserialize)]
struct GroupList {
    groups: Vec<GroupName>,
}

#[derive(Deserialize)]
struct BlockList {
    blocks: Vec<RemoteBlock>,
}

#[derive(Deserialize)]
struct Applied {
    rules: Vec<Value>,
}

#[derive(Deserialize)]
struct Firewall {
    applied: Applied,
    #[serde(default)]
    changes: Vec<String>,
}

#[derive(Deserialize)]
struct Status {
    state: String,
    #[serde(default)]
    up_since: Option<u64>,
    #[serde(default)]
    active_sessions: Option<u64>,
    #[serde(default)]
    server: Versions,
}

/// A refusal, as the API sends it.
#[derive(Deserialize)]
struct Problem {
    detail: String,
}

/// The policy `firewall` has in force.
fn read_firewall(firewall: Firewall) -> RemoteFirewall {
    let mut found = RemoteFirewall {
        pending: firewall.changes,
        ..RemoteFirewall::default()
    };
    for rule in firewall.applied.rules {
        match serde_json::from_value(rule) {
            Ok(rule) => found.rules.push(rule),
            Err(error) => found.unread.push(line(&error.to_string())),
        }
    }
    found
}

/// A text a server sent, or an error that quotes one, as one line of at most
/// MAX_TEXT characters: whatever is at the server's address wrote it, and it
/// goes into pages, the audit log and alerts. Characters that change the
/// direction of what follows them are left out with the control characters.
pub(crate) fn line(text: &str) -> String {
    let mut line: String = text
        .chars()
        .take(MAX_TEXT)
        .map(|character| match character {
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => ' ',
            character if character.is_control() => ' ',
            character => character,
        })
        .collect();
    if text.chars().nth(MAX_TEXT).is_some() {
        line.push('…');
    }
    line
}

/// The same for a text a server may leave out.
fn lines(text: Option<String>) -> Option<String> {
    text.map(|text| line(&text))
}

/// The failure of a server that sent something ocpanel's API does not.
fn foreign(error: &serde_json::Error) -> Failure {
    Failure::Silent(format!(
        "its reply is not one of ocpanel's REST API: {}",
        line(&error.to_string())
    ))
}

/// Why no reply came to a request, which `changes` something or reads, in
/// words that begin with `what` unless the cause has its own.
fn no_reply(error: &ureq::Error, changes: bool, what: &str) -> Failure {
    let text = match error {
        ureq::Error::Io(error) => line(&error.to_string()),
        other => line(&other.to_string()),
    };
    Failure::Silent(match error {
        ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect) => {
            format!(
                "it accepted no connection within {} seconds",
                CONNECT.as_secs()
            )
        }
        ureq::Error::Timeout(_during) if changes => format!(
            "it did not reply within {} seconds; look there whether the change was made",
            CHANGE.as_secs()
        ),
        ureq::Error::Timeout(_during) => {
            format!("it did not reply within {} seconds", READ.as_secs())
        }
        ureq::Error::HostNotFound => "DNS has no address for its name".to_owned(),
        ureq::Error::BodyExceedsLimit(_most) => TOO_LONG.to_owned(),
        _other if text.contains("certificate") => {
            format!("its certificate is not trusted: {text}")
        }
        _other => format!("{what}: {text}"),
    })
}

/// What a reply of `status` with `body` comes to: its JSON, null for none, or
/// why the request was refused. `location` is where a redirect points.
fn outcome(status: u16, location: Option<&str>, body: &str) -> Result<Value, Failure> {
    if (200..300).contains(&status) {
        return match body.trim().is_empty() {
            true => Ok(Value::Null),
            false => serde_json::from_str(body).map_err(|error| foreign(&error)),
        };
    }
    if let (300..=399, Some(to)) = (status, location) {
        return Err(Failure::Silent(format!(
            "it redirects to {}; give the panel's own address, with no other sign-in in front of \
             it",
            line(to)
        )));
    }
    Err(match (status, serde_json::from_str::<Problem>(body)) {
        (401, Ok(problem)) => Failure::Token(line(&problem.detail)),
        (_, Ok(problem)) => Failure::Refused(line(&problem.detail)),
        (status, Err(error)) => Failure::Silent(format!(
            "it replied with HTTP {status}, which does not come from ocpanel's REST API: {}",
            line(&error.to_string())
        )),
    })
}

/// Where the development server's stand-ins for its sample servers are, by the
/// address of each.
#[cfg(debug_assertions)]
static STAND_INS: std::sync::OnceLock<std::collections::BTreeMap<String, String>> =
    std::sync::OnceLock::new();

/// Sends the requests for each address in `places` to the place it names; done
/// once in a process.
#[cfg(debug_assertions)]
pub fn stand_in(places: std::collections::BTreeMap<String, String>) {
    STAND_INS.get_or_init(|| places);
}

/// Where the requests for the server at `address` go.
fn place_of(address: &str) -> &str {
    #[cfg(debug_assertions)]
    if let Some(place) = STAND_INS.get().and_then(|places| places.get(address)) {
        return place;
    }
    address
}

/// A server's reply: its HTTP status, where a redirect points, and the body.
pub struct Reply {
    pub status: u16,
    pub location: Option<String>,
    pub body: String,
}

/// A server's REST API. Requests to another server go over the network, and
/// those to this one straight into its service.
pub trait Api {
    /// Sends `method` for the API's `path` with `body`; the server's reply.
    fn exchange(
        &mut self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
    ) -> Result<Reply, Failure>;

    /// Sends `method` for the API's `path` with `body`; the reply's JSON.
    fn send(
        &mut self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
    ) -> Result<Value, Failure> {
        let reply = self.exchange(method, path, body)?;
        outcome(reply.status, reply.location.as_deref(), &reply.body)
    }

    fn get<T: DeserializeOwned>(&mut self, path: &[&str]) -> Result<T, Failure> {
        let value = self.send(Method::GET, path, None)?;
        serde_json::from_value(value).map_err(|error| foreign(&error))
    }

    /// What the server reports of itself and of the token.
    fn about(&mut self) -> Result<About, Failure> {
        let reply = self.exchange(Method::GET, &["token"], None)?;
        if reply.status == 404 {
            return Err(Failure::Silent(TOO_OLD.to_owned()));
        }
        let facts = outcome(reply.status, reply.location.as_deref(), &reply.body)?;
        let token: TokenFacts = serde_json::from_value(facts).map_err(|error| foreign(&error))?;
        let status: Status = self.get(&["status"])?;
        let running = match status.state.as_str() {
            "online" => status.up_since.zip(status.active_sessions),
            _offline => None,
        };
        let Versions {
            name,
            ocpanel,
            ocserv,
            image,
        } = status.server;
        Ok(About {
            online: running.map(|(up_since, active_sessions)| Online {
                up_since,
                active_sessions,
            }),
            versions: Versions {
                name: lines(name),
                ocpanel: lines(ocpanel),
                ocserv: lines(ocserv),
                image: lines(image),
            },
            token: TokenFacts {
                name: line(&token.name),
                ..token
            },
        })
    }

    /// Reads `part` of the server, unless it is too long for a page.
    fn read(&mut self, part: Part) -> Result<Found, Failure> {
        let found = match part {
            Part::Sessions => Found::Sessions(self.get::<SessionList>(&["sessions"])?.sessions),
            Part::Users => Found::Users(self.get::<UserList>(&["users"])?.users),
            Part::Groups => Found::Groups(
                self.get::<GroupList>(&["groups"])?
                    .groups
                    .into_iter()
                    .map(|group| group.name)
                    .collect(),
            ),
            Part::Firewall => Found::Firewall(read_firewall(self.get(&["firewall"])?)),
            Part::Blocks => Found::Blocks(self.get::<BlockList>(&["blocks"])?.blocks),
        };
        let length = serde_json::to_vec(&found)
            .map_err(|error| foreign(&error))?
            .len();
        match length <= MAX_PART {
            true => Ok(found),
            false => Err(Failure::Silent(TOO_LONG.to_owned())),
        }
    }

    /// Makes `change` there; for a VPN user added, what their client needs.
    fn change(&mut self, change: &Change) -> Result<Option<Entrance>, Failure> {
        match change {
            Change::EndSession { id, user } => self.end_session(*id, user)?,
            Change::EndUserSessions { name } => self.end_user_sessions(name)?,
            Change::AddUser {
                name,
                groups,
                password,
                email,
            } => {
                let user = json!({
                    "name": name,
                    "groups": groups,
                    "password": password.expose(),
                    "email": email,
                });
                let kit = self.send(Method::POST, &["users"], Some(&user))?;
                let entrance: Option<Entrance> =
                    serde_json::from_value(kit).map_err(|error| foreign(&error))?;
                return Ok(entrance.map(Entrance::cut));
            }
            Change::LockUser { name } => self.send(Method::POST, &["users", name, "lock"], None)?,
            Change::UnlockUser { name } => {
                self.send(Method::POST, &["users", name, "unlock"], None)?
            }
            Change::RemoveUser { name } => self.send(Method::DELETE, &["users", name], None)?,
            Change::SetGroups { name, groups } => self.send(
                Method::PATCH,
                &["users", name],
                Some(&json!({ "groups": groups })),
            )?,
            Change::SetPassword { name, password } => self.send(
                Method::POST,
                &["users", name, "password"],
                Some(&json!({ "password": password.expose() })),
            )?,
            Change::AddBlock { network, hours } => self.send(
                Method::POST,
                &["blocks"],
                Some(&json!({ "network": network, "hours": hours })),
            )?,
            Change::RemoveBlock { network } => {
                self.send(Method::DELETE, &["blocks", network], None)?
            }
            Change::AddRule { rule, top } => {
                let new = json!({ "rule": rule, "at": top.then_some(0) });
                self.change_firewall(Method::POST, &["firewall", "rules"], Some(&new))?
            }
            Change::SetRuleOn { id, on } => self.change_firewall(
                Method::PATCH,
                &["firewall", "rules", &id.to_string()],
                Some(&json!({ "enabled": on })),
            )?,
            Change::RemoveRule { id } => self.change_firewall(
                Method::DELETE,
                &["firewall", "rules", &id.to_string()],
                None,
            )?,
        };
        Ok(None)
    }

    /// Ends session `id` while it is the VPN user `user`'s: a server gives
    /// the number of a session that ended to a later one.
    fn end_session(&mut self, id: u64, user: &str) -> Result<Value, Failure> {
        let list: SessionList = self.get(&["sessions"])?;
        let there = |session: &RemoteSession| session.id == id && session.user == user;
        match list.sessions.iter().any(there) {
            true => self.send(Method::DELETE, &["sessions", &id.to_string()], None),
            false => Err(Failure::Refused(format!(
                "session {id} of {user} has ended there"
            ))),
        }
    }

    /// Ends every session of the VPN user `name`, for CHANGE at the most. One
    /// that ended meanwhile is none to end.
    fn end_user_sessions(&mut self, name: &str) -> Result<Value, Failure> {
        let started = Instant::now();
        let list: SessionList = self.get(&["sessions"])?;
        let mut ended = false;
        for session in list.sessions.iter().filter(|session| session.user == name) {
            if started.elapsed() > CHANGE {
                return Err(Failure::Silent(format!(
                    "it did not end all of them within {} seconds",
                    CHANGE.as_secs()
                )));
            }
            match self.send(Method::DELETE, &["sessions", &session.id.to_string()], None) {
                Ok(_none) => ended = true,
                Err(Failure::Refused(why)) if why.starts_with("there is no VPN session") => {}
                Err(failure) => return Err(failure),
            }
        }
        match ended {
            true => Ok(Value::Null),
            false => Err(Failure::Refused(format!("{name} has no session there"))),
        }
    }

    /// Changes the firewall's draft with `method` for `path` and `body`, and
    /// applies it. A server whose draft has changes already is left alone,
    /// since applying would apply those too; a change that cannot be applied
    /// is taken back.
    fn change_firewall(
        &mut self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
    ) -> Result<Value, Failure> {
        let firewall: Firewall = self.get(&["firewall"])?;
        if !firewall.changes.is_empty() {
            return Err(Failure::Refused(PENDING.to_owned()));
        }
        self.send(method, path, body)?;
        match self.send(Method::POST, &["firewall", "apply"], None) {
            Ok(applied) => Ok(applied),
            Err(failure) => Err(
                match self.send(Method::POST, &["firewall", "discard"], None) {
                    Ok(_none) => failure,
                    Err(other) => Failure::Refused(format!(
                        "{}; the change stays there unapplied, since it could not be discarded: {}",
                        failure.why(),
                        other.why()
                    )),
                },
            ),
        }
    }
}

/// Another server that requests go to, for one admin of this panel, or for
/// the panel itself.
pub struct Link {
    reads: ureq::Agent,
    changes: ureq::Agent,
    base: String,
    token: Secret,
    admin: Option<String>,
}

impl Link {
    /// The link to `server` for requests that `admin` makes; none for the
    /// panel's own.
    pub fn new(server: &Server, admin: Option<&str>) -> Result<Link, String> {
        let tls = match &server.ca {
            Some(ca) => crate::tls::trusting_pem(ca.as_bytes(), "the CA certificate")?,
            None => crate::tls::client(),
        };
        let agent = |wait: Duration| -> ureq::Agent {
            ureq::Agent::config_builder()
                .timeout_connect(Some(CONNECT))
                .timeout_global(Some(wait))
                .max_redirects(0)
                .http_status_as_error(false)
                .user_agent(format!("ocpanel/v{}", env!("CARGO_PKG_VERSION")))
                .tls_config(tls.clone())
                .build()
                .into()
        };
        Ok(Link {
            reads: agent(READ),
            changes: agent(CHANGE),
            base: format!("{}{BASE}", place_of(&server.address)),
            token: server.token.clone(),
            admin: admin.map(percent_encode),
        })
    }
}

impl Link {
    /// The addresses the server's name has now.
    pub fn addresses(&self) -> Result<Vec<IpAddr>, String> {
        let unknown = |error: &dyn fmt::Display| format!("{}: {error}", self.base);
        let uri: Uri = self.base.parse().map_err(|error| unknown(&error))?;
        let host = match uri.host() {
            Some(host) => host.trim_matches(['[', ']']),
            None => return Err(unknown(&"the address names no host")),
        };
        let found = (host, uri.port_u16().unwrap_or(443))
            .to_socket_addrs()
            .map_err(|error| unknown(&error))?;
        Ok(found.map(|place| place.ip().to_canonical()).collect())
    }

    /// Sends the server the attack signals `offer`, and returns its own. It
    /// has as long to reply as for a request that only reads.
    pub fn signals(&self, offer: &Offer) -> Result<Return, Failure> {
        let body = serde_json::to_value(offer)
            .map_err(|error| Failure::Silent(format!("the signals cannot be sent: {error}")))?;
        let reply = self.request(Method::POST, SIGNALS, Some(&body), &self.reads, false)?;
        let back = outcome(reply.status, reply.location.as_deref(), &reply.body)?;
        serde_json::from_value(back).map_err(|error| foreign(&error))
    }

    /// Sends `method` for the API's `path` with `body` through `agent`; the
    /// server's reply. `changes` tells whether something may have changed
    /// there when none comes.
    fn request(
        &self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
        agent: &ureq::Agent,
        changes: bool,
    ) -> Result<Reply, Failure> {
        let posts = method == Method::POST;
        let mut url = self.base.clone();
        for part in path {
            url.push('/');
            url.push_str(&percent_encode(part));
        }
        let mut request = Request::builder()
            .method(method)
            .uri(url)
            .header(header::ACCEPT, "application/json")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", self.token.expose()),
            );
        if let Some(admin) = &self.admin {
            request = request.header(ACTING_FOR, admin);
        }
        let sent = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.to_string())
                .map(|request| agent.run(request)),
            // An empty text is sent with its length, 0; a POST with no body
            // at all would be sent in chunks.
            None if posts => request.body("").map(|request| agent.run(request)),
            None => request.body(()).map(|request| agent.run(request)),
        };
        let mut response = sent
            .map_err(|error| Failure::Silent(format!("the request cannot be sent: {error}")))?
            .map_err(|error| no_reply(&error, changes, "cannot connect to it"))?;
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get(header::LOCATION)
            .map(|location| String::from_utf8_lossy(location.as_bytes()).into_owned());
        let body = response
            .body_mut()
            .with_config()
            .limit(u64::from(MAX_MESSAGE))
            .read_to_string()
            .map_err(|error| no_reply(&error, changes, "its reply cannot be read"))?;
        Ok(Reply {
            status,
            location,
            body,
        })
    }
}

impl Api for Link {
    fn exchange(
        &mut self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
    ) -> Result<Reply, Failure> {
        let changes = method != Method::GET;
        let agent = match changes {
            true => &self.changes,
            false => &self.reads,
        };
        self.request(method, path, body, agent, changes)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::Receiver;

    use super::*;
    use crate::devicecheck::loopback::Reply;
    use crate::devicecheck::tests::stand_in;
    use crate::policy::{Action, Address, Service};
    use crate::servers::Access;

    fn server(address: &str) -> Server {
        Server {
            id: 1,
            name: "vpn2".to_owned(),
            address: address.to_owned(),
            token: Secret::new("ocp_secret".to_owned()),
            ca: None,
            access: Access::Everyone,
            signals: true,
            locks: false,
            by: "alex".to_owned(),
            added: 1,
        }
    }

    /// A link for alex to a server that replies as `reply` says, and the
    /// requests it gets.
    fn link(reply: impl Fn(&str) -> Reply + Send + 'static) -> (Link, Receiver<String>) {
        let (there, requests) = stand_in(reply);
        let link = Link::new(&server(&there.login), Some("alex b")).unwrap();
        (link, requests)
    }

    /// The first line of each request so far, and its body when it has one.
    fn sent(requests: &Receiver<String>) -> Vec<String> {
        requests
            .try_iter()
            .map(|request| {
                let line = request.lines().next().unwrap();
                let asked = line.strip_suffix(" HTTP/1.1").unwrap();
                match request.split_once("\r\n\r\n") {
                    Some((_head, body)) if !body.is_empty() => format!("{asked} {body}"),
                    Some(_) | None => asked.to_owned(),
                }
            })
            .collect()
    }

    fn problem(status: &'static str, detail: &str) -> Reply {
        (
            status,
            json!({ "title": "x", "detail": detail }).to_string(),
        )
    }

    fn done() -> Reply {
        ("204 No Content", String::new())
    }

    #[test]
    fn attack_signals_are_posted_and_the_server_s_own_come_back() {
        let (link, requests) = link(|request| match request.contains("\"guessed\":\"a tag\"") {
            true => (
                "200 OK",
                json!({ "server": { "id": "x", "now": 7 }, "acts": true }).to_string(),
            ),
            false => problem("409 Conflict", "it is off"),
        });
        let mut offer = Offer::default();
        assert_eq!(
            link.signals(&offer),
            Err(Failure::Refused("it is off".to_owned()))
        );
        offer.have.guessed = "a tag".to_owned();
        let back = link.signals(&offer).unwrap();
        assert_eq!((back.server.id.as_str(), back.server.now), ("x", 7));
        assert!(back.acts);
        let sent = sent(&requests);
        assert_eq!(sent.len(), 2);
        for line in sent {
            let path = "POST /api/v1/attack-protection/signals {";
            assert!(line.starts_with(path), "{line}");
        }
    }

    #[test]
    fn the_addresses_of_a_server_s_name_are_looked_up() {
        let addresses = |address: &str| {
            let link = Link::new(&server(address), None).unwrap();
            link.addresses()
        };
        let one = |text: &str| Ok(vec![text.parse::<IpAddr>().unwrap()]);
        assert_eq!(addresses("https://192.0.2.7:8443"), one("192.0.2.7"));
        assert_eq!(addresses("https://[2001:db8::7]"), one("2001:db8::7"));
        assert_eq!(addresses("http://[::ffff:192.0.2.7]:1"), one("192.0.2.7"));
        let local = addresses("https://localhost:8443").unwrap();
        assert!(local.iter().all(IpAddr::is_loopback), "{local:?}");
        let unread = addresses("https://a b").unwrap_err();
        assert!(unread.starts_with("https://a b"), "{unread}");
    }

    #[test]
    fn a_server_reports_itself_and_the_token() {
        let (mut link, requests) = link(|request| {
            let body = match request.starts_with("GET /api/v1/token ") {
                true => json!({ "name": "central", "role": "operator", "kind": "service" }),
                false => json!({
                    "state": "online", "up_since": 1_700, "active_sessions": 3, "new": [1],
                    "server": { "name": "vpn2", "ocpanel": "1.4.0", "ocserv": "1.6.1" },
                }),
            };
            ("200 OK", body.to_string())
        });
        let about = link.about().unwrap();
        let online = about.online.unwrap();
        assert_eq!((online.up_since, online.active_sessions), (1_700, 3));
        assert_eq!(about.versions.ocpanel.as_deref(), Some("1.4.0"));
        assert_eq!(about.versions.image, None);
        assert_eq!(
            (about.token.role, about.token.expires),
            (Role::Operator, None)
        );
        let first = requests.recv().unwrap().to_ascii_lowercase();
        assert!(
            first.contains("authorization: bearer ocp_secret\r\n"),
            "{first}"
        );
        assert!(
            first.contains("ocpanel-acting-for: alex%20b\r\n"),
            "{first}"
        );
    }

    #[test]
    fn a_rule_of_a_newer_version_is_named_and_the_others_are_read() {
        let (mut link, _requests) = link(|_request| {
            let rule = |from: Value| {
                json!({
                    "id": 5, "action": "allow", "from": from, "to": Address::Anywhere,
                    "service": Service::Any, "enabled": true, "log": false, "by": "alex",
                    "created": 7,
                })
            };
            let rules = [
                rule(json!(Address::Clients)),
                rule(json!({ "planet": "Mars" })),
            ];
            let body = json!({ "applied": { "rules": rules }, "changes": ["added rule 6"] });
            ("200 OK", body.to_string())
        });
        let Found::Firewall(firewall) = link.read(Part::Firewall).unwrap() else {
            panic!("no firewall");
        };
        assert_eq!(firewall.rules.len(), 1);
        assert_eq!(
            firewall.rules[0].describe(),
            "allow every VPN client to anywhere, any service"
        );
        assert_eq!(firewall.unread.len(), 1);
        assert!(firewall.unread[0].contains("planet"), "{firewall:?}");
        assert_eq!(firewall.pending, ["added rule 6"]);
    }

    #[test]
    fn what_a_server_refuses_and_what_is_no_server_are_told_apart() {
        let refusal = |reply: Reply| {
            let (mut link, _requests) = link(move |_request| reply.clone());
            link.read(Part::Users).unwrap_err()
        };
        assert_eq!(
            refusal(problem("401 Unauthorized", "the token has expired")),
            Failure::Token("the token has expired".to_owned())
        );
        assert_eq!(
            refusal(problem("403 Forbidden", "it lets it read")),
            Failure::Refused("it lets it read".to_owned())
        );
        for (status, body, expected) in [
            (
                "404 Not Found",
                "<html>",
                "it replied with HTTP 404, which does not come",
            ),
            ("200 OK", "<html>", "not one of ocpanel's REST API"),
            ("200 OK", "[]", "not one of ocpanel's REST API"),
        ] {
            let failure = refusal((status, body.to_owned()));
            assert!(
                matches!(&failure, Failure::Silent(why) if why.contains(expected)),
                "{failure:?} without {expected}"
            );
        }
        let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", nobody.local_addr().unwrap());
        drop(nobody);
        let mut link = Link::new(&server(&address), None).unwrap();
        let failure = link.about().unwrap_err();
        assert!(
            matches!(&failure, Failure::Silent(why) if why.contains("cannot connect")),
            "{failure:?}"
        );
        assert_eq!(
            outcome(302, Some("https://sso/"), "").unwrap_err().why(),
            "it redirects to https://sso/; give the panel's own address, with no other sign-in \
             in front of it"
        );
    }

    /// A text no page, log or alert may get as it is.
    fn hostile() -> String {
        format!("\u{7}a\nb\u{202e}{}", "x".repeat(20_000))
    }

    /// Checks that `text` is one short line without control characters.
    fn assert_line(text: &str) {
        let length = text.chars().count();
        assert!(length < 2 * MAX_TEXT, "{length} characters");
        let turns = |character: char| character.is_control() || character == '\u{202e}';
        assert!(!text.contains(turns), "{text}");
    }

    #[test]
    fn every_text_a_server_sends_comes_out_as_one_short_line() {
        let detail = json!({ "detail": hostile() }).to_string();
        for (status, body) in [
            ("403 Forbidden", detail.clone()),
            ("401 Unauthorized", detail),
            ("500 Internal Server Error", json!(hostile()).to_string()),
            ("200 OK", json!(hostile()).to_string()),
            ("200 OK", json!({ "users": hostile() }).to_string()),
        ] {
            let (mut link, _requests) = link(move |_request| (status, body.clone()));
            assert_line(link.read(Part::Users).unwrap_err().why());
        }
        assert_line(outcome(302, Some(&hostile()), "").unwrap_err().why());

        let (mut there, _requests) = link(|request| {
            let body = match request.starts_with("GET /api/v1/token ") {
                true => json!({ "name": hostile(), "role": "viewer", "kind": "service" }),
                false => json!({
                    "state": "offline",
                    "server": {
                        "name": hostile(), "ocpanel": hostile(), "ocserv": hostile(),
                        "image": hostile(),
                    },
                }),
            };
            ("200 OK", body.to_string())
        });
        let about = there.about().unwrap();
        let versions = about.versions;
        assert_line(&about.token.name);
        for text in [
            versions.name,
            versions.ocpanel,
            versions.ocserv,
            versions.image,
        ] {
            assert_line(&text.unwrap());
        }

        let (mut there, _requests) = link(|request| {
            let body = match request.starts_with("GET ") {
                true => json!({ "applied": { "rules": [{ "id": hostile() }] } }),
                false => json!({
                    "address": hostile(), "camouflage": hostile(), "pin": hostile(),
                    "next_pin": hostile(), "authenticator": { "key": hostile() },
                }),
            };
            ("200 OK", body.to_string())
        });
        let Found::Firewall(firewall) = there.read(Part::Firewall).unwrap() else {
            panic!("no firewall");
        };
        assert_line(&firewall.unread[0]);
        let added = Change::AddUser {
            name: "kim".to_owned(),
            groups: Vec::new(),
            password: Secret::new("a new one".to_owned()),
            email: String::new(),
        };
        let entrance = there.change(&added).unwrap().unwrap();
        for text in [
            Some(entrance.address),
            entrance.camouflage,
            entrance.pin,
            entrance.next_pin,
            entrance.authenticator.map(|made| made.key),
        ] {
            assert_line(&text.unwrap());
        }
    }

    #[test]
    fn a_list_that_does_not_fit_on_a_page_is_refused() {
        let (mut link, _requests) = link(|request| {
            let list = match request.starts_with("GET /api/v1/users ") {
                // Short enough to receive, and too long with every field.
                true => json!({ "users": vec![json!({ "name": "a" }); 40_000] }),
                false => json!({ "sessions": vec![json!({ "id": 1, "user": "a" }); 100_000] }),
            };
            ("200 OK", list.to_string())
        });
        for part in [Part::Users, Part::Sessions] {
            assert_eq!(link.read(part).unwrap_err().why(), TOO_LONG, "{part:?}");
        }
    }

    #[test]
    fn an_older_panel_is_told_to_update_and_the_panel_s_own_requests_name_no_admin() {
        let (there, requests) = stand_in(|_request| {
            (
                "404 Not Found",
                "There is no page at this address.".to_owned(),
            )
        });
        let mut link = Link::new(&server(&there.login), None).unwrap();
        assert_eq!(link.about(), Err(Failure::Silent(TOO_OLD.to_owned())));
        let request = requests.recv().unwrap().to_ascii_lowercase();
        assert!(!request.contains(ACTING_FOR), "{request}");
    }

    #[test]
    fn changes_become_the_api_s_requests() {
        let text = |text: &str| text.to_owned();
        let password = || Secret::new("a new one".to_owned());
        for (change, request) in [
            (
                Change::LockUser { name: text("sam") },
                "POST /api/v1/users/sam/lock",
            ),
            (
                Change::UnlockUser {
                    name: text("a/b c"),
                },
                "POST /api/v1/users/a%2Fb%20c/unlock",
            ),
            (
                Change::RemoveUser { name: text("sam") },
                "DELETE /api/v1/users/sam",
            ),
            (
                Change::SetGroups {
                    name: text("sam"),
                    groups: vec![text("staff")],
                },
                r#"PATCH /api/v1/users/sam {"groups":["staff"]}"#,
            ),
            (
                Change::SetPassword {
                    name: text("sam"),
                    password: password(),
                },
                r#"POST /api/v1/users/sam/password {"password":"a new one"}"#,
            ),
            (
                Change::AddBlock {
                    network: text("203.0.113.0/24"),
                    hours: Some(24),
                },
                r#"POST /api/v1/blocks {"hours":24,"network":"203.0.113.0/24"}"#,
            ),
            (
                Change::RemoveBlock {
                    network: text("203.0.113.0/24"),
                },
                "DELETE /api/v1/blocks/203.0.113.0%2F24",
            ),
        ] {
            let (mut link, requests) = link(|request| {
                let chunks = request.to_ascii_lowercase().contains("transfer-encoding");
                assert!(!chunks, "{request}");
                done()
            });
            assert_eq!(link.change(&change), Ok(None));
            assert_eq!(sent(&requests), [request]);
        }
        let (mut link, requests) = link(|_request| {
            let kit = json!({
                "user": "kim", "address": "vpn2.example.com", "pin": "pin-sha256:x",
                "authenticator": { "key": "ABCD", "uri": "otpauth://totp/x" },
            });
            ("201 Created", kit.to_string())
        });
        let added = Change::AddUser {
            name: text("kim"),
            groups: Vec::new(),
            password: password(),
            email: String::new(),
        };
        let entrance = link.change(&added).unwrap().unwrap();
        assert!(!format!("{entrance:?}").contains("ABCD"));
        assert_eq!(
            entrance,
            Entrance {
                address: text("vpn2.example.com"),
                camouflage: None,
                pin: Some(text("pin-sha256:x")),
                next_pin: None,
                authenticator: Some(NewKey { key: text("ABCD") }),
            }
        );
        assert_eq!(
            sent(&requests),
            [r#"POST /api/v1/users {"email":"","groups":[],"name":"kim","password":"a new one"}"#]
        );
    }

    #[test]
    fn sessions_end_by_their_number_and_user_or_all_of_a_user_s() {
        let sessions = |request: &str| -> Reply {
            if request.starts_with("DELETE /api/v1/sessions/3 ") {
                return problem("404 Not Found", "there is no VPN session numbered 3");
            }
            let list = [(1, "sam"), (2, "alex"), (3, "sam")]
                .map(|(id, user)| json!({ "id": id, "user": user }));
            match request.starts_with("GET ") {
                true => ("200 OK", json!({ "sessions": list }).to_string()),
                false => done(),
            }
        };
        let end = |name: &str| Change::EndUserSessions {
            name: name.to_owned(),
        };
        let (mut link, requests) = link(sessions);
        assert_eq!(link.change(&end("sam")), Ok(None));
        assert_eq!(
            sent(&requests),
            [
                "GET /api/v1/sessions",
                "DELETE /api/v1/sessions/1",
                "DELETE /api/v1/sessions/3"
            ]
        );
        assert_eq!(
            link.change(&end("kim")).unwrap_err().why(),
            "kim has no session there"
        );
        assert_eq!(sent(&requests), ["GET /api/v1/sessions"]);

        let one = |id: u64, user: &str| Change::EndSession {
            id,
            user: user.to_owned(),
        };
        assert_eq!(link.change(&one(1, "sam")), Ok(None));
        assert_eq!(
            sent(&requests),
            ["GET /api/v1/sessions", "DELETE /api/v1/sessions/1"]
        );
        assert_eq!(
            link.change(&one(2, "sam")).unwrap_err().why(),
            "session 2 of sam has ended there"
        );
        assert_eq!(sent(&requests), ["GET /api/v1/sessions"]);
    }

    fn rule() -> Box<RuleForm> {
        Box::new(RuleForm {
            action: Action::Deny,
            from: Address::Clients,
            to: Address::Anywhere,
            service: Service::Any,
            log: false,
            schedule: None,
            last_day: None,
            remark: String::new(),
        })
    }

    #[test]
    fn a_firewall_change_is_applied_or_taken_back() {
        let firewall = |changes: &[&str], apply: Reply| {
            let policy = json!({ "applied": { "rules": [] }, "changes": changes }).to_string();
            move |request: &str| -> Reply {
                if request.starts_with("GET ") {
                    ("200 OK", policy.clone())
                } else if request.starts_with("POST /api/v1/firewall/apply ") {
                    apply.clone()
                } else {
                    done()
                }
            }
        };
        let add = Change::AddRule {
            rule: rule(),
            top: true,
        };
        let (mut applied, requests) = link(firewall(&[], done()));
        assert_eq!(applied.change(&add), Ok(None));
        let requests = sent(&requests);
        assert_eq!(requests.len(), 3);
        assert!(requests[1].starts_with(r#"POST /api/v1/firewall/rules {"at":0,"rule":{"#));
        assert_eq!(requests[2], "POST /api/v1/firewall/apply");

        let refused = problem("422 Unprocessable Content", "there is no group staff");
        let (mut refusing, requests) = link(firewall(&[], refused));
        let off = Change::SetRuleOn { id: 5, on: false };
        assert_eq!(
            refusing.change(&off).unwrap_err().why(),
            "there is no group staff"
        );
        assert_eq!(
            sent(&requests)[1..],
            [
                r#"PATCH /api/v1/firewall/rules/5 {"enabled":false}"#,
                "POST /api/v1/firewall/apply",
                "POST /api/v1/firewall/discard"
            ]
        );

        let (mut waiting, requests) = link(firewall(&["added rule 6"], done()));
        let failure = waiting.change(&Change::RemoveRule { id: 5 }).unwrap_err();
        assert_eq!(failure, Failure::Refused(PENDING.to_owned()));
        assert_eq!(sent(&requests), ["GET /api/v1/firewall"]);
    }

    #[test]
    fn changes_are_described_before_and_after() {
        let block = Change::AddBlock {
            network: "203.0.113.7/32".to_owned(),
            hours: None,
        };
        assert_eq!(
            block.describe(false),
            "block 203.0.113.7/32 until it is lifted"
        );
        assert_eq!(
            block.describe(true),
            "blocked 203.0.113.7/32 until it is lifted"
        );
        let add = Change::AddRule {
            rule: rule(),
            top: false,
        };
        assert_eq!(
            add.describe(true),
            "added the firewall rule \"deny every VPN client to anywhere, any service\" at the end"
        );
        let user = Change::AddUser {
            name: "kim".to_owned(),
            groups: Vec::new(),
            password: Secret::new("never shown".to_owned()),
            email: String::new(),
        };
        assert_eq!(user.describe(true), "added the VPN user kim in no group");
        assert!(!format!("{user:?}").contains("never shown"));
    }
}
