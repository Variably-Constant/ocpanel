//! The other ocpanel servers as the helper manages them: the list owners keep
//! on the Servers page, the check of each every minute, what admins read and
//! change there through each server's REST API, the problems the dashboard
//! lists, and the alerts when a problem lasts and when it is over. Every
//! request to another server runs with the service released. The Servers
//! pages show and change this server through its own API in the same way.

use std::sync::mpsc::Sender;
#[cfg(any(unix, debug_assertions))]
use std::sync::mpsc::{Receiver, RecvTimeoutError};
#[cfg(any(unix, debug_assertions))]
use std::time::{Duration, Instant};

use serde_json::Value;
use ureq::http::Method;

use super::slow::{Slow, Step, Work};
use super::*;
#[cfg(any(unix, debug_assertions))]
use crate::clock;
#[cfg(any(unix, debug_assertions))]
use crate::exclusive::Exclusive;
use crate::protocol::{ServerKept, ServerView, ServersView};
use crate::serverapi::{
    Api, Change, Check, Checked, Entrance, Failure, Found, Link, Online, Part, Reply, Trouble,
    Versions,
};
use crate::servers::{AdminGroup, Form, HERE, Server, Servers, Visitor};

/// The refusal for an admin who is not an owner and adds, changes or removes
/// a server.
const SERVER_OWNERS: &str = "only owners can add, change and remove servers";

/// The refusal for an admin who is not an owner and adds, changes or removes
/// a group of admins.
const GROUP_OWNERS: &str = "only owners can add, change and remove admin groups";

/// The refusal of a server the admin may not use, which is that of one that
/// does not exist.
const NO_SERVER: &str = "there is no such server, or you may not use it";

/// The refusal of a group of admins that does not exist.
const NO_GROUP: &str = "there is no such admin group";

/// The refusal of a change whose words would break the audit log's line.
const CONTROLS: &str = "names, groups and addresses have no line breaks or control characters";

/// The refusal of a token this panel made itself.
const OWN_TOKEN: &str = "that token is one of this server's own; make one on the other server";

/// How often each server is checked, in seconds.
#[cfg(any(unix, debug_assertions))]
const CHECK_EVERY: u64 = 60;

/// How many checks in a row find something wrong before the dashboard lists
/// it and the alert channels hear of it.
const TOLD_AFTER: u32 = 2;

/// Seconds before a token's end from which the dashboard lists it.
const TOKEN_ENDS_SOON: u64 = attention::EXPIRY_WARNING_DAYS * 86_400;

/// How a server stands since the helper started, or since an owner last
/// changed its address, token or CA.
#[derive(Debug, Clone)]
struct Standing {
    check: Check,
    /// The checks in a row that found something wrong.
    troubled: u32,
    /// Whether the alert channels heard that something is wrong.
    told: bool,
}

/// What the helper keeps of the other servers.
pub struct OtherServers {
    list: Servers,
    standing: BTreeMap<u32, Standing>,
    /// The ocserv version of this server, once it is known.
    ocserv: Option<String>,
    /// Wakes the thread that checks the servers; none where none runs.
    wake: Option<Sender<()>>,
}

impl OtherServers {
    /// The servers in `list`, none checked yet, and `wake` to wake the thread
    /// that checks them.
    pub fn new(list: Servers, wake: Option<Sender<()>>) -> OtherServers {
        OtherServers {
            list,
            standing: BTreeMap::new(),
            ocserv: None,
            wake,
        }
    }

    /// The servers on the list.
    pub(super) fn listed(&self) -> &[Server] {
        self.list.list()
    }

    /// What the last check of the server `id` found; none before the first.
    pub(super) fn state_of(&self, id: u32) -> Option<&Checked> {
        self.standing.get(&id).map(|standing| &standing.check.state)
    }

    /// Keeps the server `form` describes, with `id` in place of that one, as
    /// if a check had just found that it works and that its token has `role`.
    #[cfg(test)]
    pub(super) fn keep_checked(&mut self, id: Option<u32>, form: &Form, role: Role) -> Server {
        let draft = self.list.draft(form, id, "alex", 1).unwrap().unwrap();
        let server = self.list.put(draft).unwrap().1;
        let about = crate::serverapi::About {
            online: Some(Online {
                up_since: 1,
                active_sessions: 0,
            }),
            versions: Versions::default(),
            token: crate::serverapi::TokenFacts {
                name: "central".to_owned(),
                role,
                expires: None,
            },
        };
        self.found(server.id, Checked::Works(about));
        server
    }

    /// Records that the last check of the server `id` found `state`.
    #[cfg(test)]
    pub(super) fn found(&mut self, id: u32, state: Checked) {
        let standing = Standing {
            check: Check {
                at: 1,
                state,
                trouble_since: None,
            },
            troubled: 0,
            told: false,
        };
        self.standing.insert(id, standing);
    }

    /// Takes the server `id` off the list.
    #[cfg(test)]
    pub(super) fn take_off(&mut self, id: u32) {
        assert!(self.list.remove(id).unwrap().is_some());
    }
}

/// Requests to another server, made with the service released.
pub enum Job {
    /// The check of a server an owner adds or changes, which is saved once
    /// it accepts the token.
    Keep(Box<Server>),
    /// A check an admin starts.
    Check(Box<Server>),
    Read {
        server: Box<Server>,
        part: Part,
    },
    Change {
        server: Box<Server>,
        change: Box<Change>,
    },
}

/// What a job came to.
pub enum Done {
    Keep {
        server: Box<Server>,
        state: Checked,
    },
    Check {
        server: Box<Server>,
        state: Checked,
    },
    Read(Result<Found, Failure>),
    Change {
        server: Box<Server>,
        change: Box<Change>,
        result: Result<Option<Entrance>, Failure>,
    },
}

/// The link to `server` for requests `admin` makes, or the panel itself.
fn link(server: &Server, admin: Option<&str>) -> Result<Link, Failure> {
    Link::new(server, admin).map_err(Failure::Silent)
}

/// This server's REST API as the Servers pages use it, for the admin with
/// `session` and its `csrf`.
struct Here<'a> {
    service: &'a mut Service,
    session: &'a str,
    csrf: &'a str,
    now: u64,
}

impl Api for Here<'_> {
    fn exchange(
        &mut self,
        method: Method,
        path: &[&str],
        body: Option<&Value>,
    ) -> Result<Reply, Failure> {
        let text = |body: Option<&Value>| match body {
            Some(body) => body.to_string(),
            None => String::new(),
        };
        let mut sent = text(body);
        let response = self.service.api_on_page(
            self.session,
            self.csrf,
            method.as_str(),
            path,
            &sent,
            self.now,
        );
        sent.zeroize();
        match response {
            Response::Api { code, body, .. } => Ok(Reply {
                status: code,
                location: None,
                body: text(body.as_ref()),
            }),
            other => Err(Failure::Refused(format!(
                "the panel replied with {other:?}"
            ))),
        }
    }
}

/// Checks `server` for `admin`, or for the panel itself.
fn check(server: &Server, admin: Option<&str>) -> Checked {
    match link(server, admin).and_then(|mut link| link.about()) {
        Ok(about) => Checked::Works(about),
        Err(failure) => Checked::Fails(failure),
    }
}

impl Job {
    /// Sends the job's requests, which `admin` makes.
    pub fn run(self, admin: &str) -> Done {
        match self {
            Job::Keep(server) => Done::Keep {
                state: check(&server, Some(admin)),
                server,
            },
            Job::Check(server) => Done::Check {
                state: check(&server, Some(admin)),
                server,
            },
            Job::Read { server, part } => {
                Done::Read(link(&server, Some(admin)).and_then(|mut link| link.read(part)))
            }
            Job::Change { server, change } => Done::Change {
                result: link(&server, Some(admin)).and_then(|mut link| link.change(&change)),
                server,
                change,
            },
        }
    }
}

/// Checks every server at once, with the service released, and records what
/// was found; whether there is any.
#[cfg(any(unix, debug_assertions))]
fn check_servers(service: &Exclusive<Service>) -> Result<bool, String> {
    let unusable = |broken: &dyn std::fmt::Display| {
        format!("the helper's state is unusable after a failure: {broken}")
    };
    let servers = match service.claim() {
        Ok(service) => service.others.list.list().to_vec(),
        Err(broken) => return Err(unusable(&broken)),
    };
    if servers.is_empty() {
        return Ok(false);
    }
    let states: Vec<Checked> = std::thread::scope(|scope| {
        let running: Vec<_> = servers
            .iter()
            .map(|server| scope.spawn(move || check(server, None)))
            .collect();
        running
            .into_iter()
            .map(|thread| match thread.join() {
                Ok(state) => state,
                Err(panicked) => std::panic::resume_unwind(panicked),
            })
            .collect()
    });
    let now = clock::now()?;
    let mut service = match service.claim() {
        Ok(service) => service,
        Err(broken) => return Err(unusable(&broken)),
    };
    for (server, state) in servers.iter().zip(states) {
        service.note_server(server, state, now);
    }
    Ok(true)
}

/// Checks the other servers until nothing can wake it any longer: at start,
/// every CHECK_EVERY seconds while there is any, and at once when the service
/// wakes it, as after an owner changed the list.
#[cfg(any(unix, debug_assertions))]
pub fn keep_checking_servers(service: &Exclusive<Service>, woken: &Receiver<()>) {
    loop {
        let started = Instant::now();
        while woken.try_recv().is_ok() {}
        let any = match check_servers(service) {
            Ok(any) => any,
            Err(error) => {
                crate::console::log_warn!("helper", "other servers: {error}");
                true
            }
        };
        let ended = match any {
            true => {
                let rest = Duration::from_secs(CHECK_EVERY).saturating_sub(started.elapsed());
                matches!(
                    woken.recv_timeout(rest),
                    Err(RecvTimeoutError::Disconnected)
                )
            }
            false => woken.recv().is_err(),
        };
        if ended {
            return;
        }
    }
}

impl Service {
    /// Wakes the thread that checks the servers, if one runs.
    fn wake_servers(&self) {
        if let Some(wake) = &self.others.wake
            && let Err(error) = wake.send(())
        {
            crate::console::log_warn!("helper", "other servers: {error}");
        }
    }

    /// Reads the servers again, as after failover replaced the file with the
    /// primary's.
    pub(super) fn reload_servers(&mut self) -> Result<(), String> {
        let before = self.others.list.list().to_vec();
        self.others.list.reload()?;
        let kept = &self.others.list;
        self.others.standing.retain(|id, _standing| {
            let was = before.iter().find(|server| server.id == *id);
            was.zip(kept.get(*id))
                .is_some_and(|(was, is)| was.is_same_panel(is))
        });
        self.wake_servers();
        Ok(())
    }

    /// Takes the removed admin `name` out of every group of admins and every
    /// server's access.
    pub(super) fn forget_servers_admin(&mut self, name: &str) -> Result<(), String> {
        self.others.list.forget_admin(name)
    }

    /// Records the ocserv version of this server.
    #[cfg(any(unix, debug_assertions))]
    pub fn set_ocserv_version(&mut self, version: &str) {
        self.others.ocserv = Some(version.to_owned());
    }

    /// The versions of this server, and the name it gives itself.
    pub(super) fn versions(&self) -> Versions {
        let image = crate::peer::image_version();
        Versions {
            name: Some(self.streaming.host.clone()),
            ocpanel: Some(crate::peer::VERSION.to_owned()),
            ocserv: self.others.ocserv.clone(),
            image: (!image.is_empty()).then(|| image.to_owned()),
        }
    }

    /// Whether the admin of `session` may use `server`.
    pub(super) fn may_use(&self, session: &Session, server: &Server) -> Result<bool, String> {
        Ok(server.access.lets_in(Visitor {
            name: &session.admin,
            role: self.role_of(session)?,
            groups: &session.groups,
            own_groups: &self.others.list.groups_of(&session.admin),
        }))
    }

    /// The server `id` for the admin of `session`; none when there is none
    /// or they may not use it.
    fn server_for(&self, session: &Session, id: u32) -> Result<Option<Box<Server>>, String> {
        let Some(server) = self.others.list.get(id) else {
            return Ok(None);
        };
        Ok(self
            .may_use(session, server)?
            .then(|| Box::new(server.clone())))
    }

    /// What the Servers page shows the session's admin: this server and the
    /// ones they may use, with what an owner's form filled in for an owner.
    pub(super) fn servers_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        let Some(session) = self.full_session(token, now) else {
            return Ok(Response::Denied);
        };
        let owner = matches!(self.role_of(&session)?, Role::Owner);
        let mut servers = Vec::new();
        for server in self.others.list.list() {
            if !self.may_use(&session, server)? {
                continue;
            }
            servers.push(ServerView {
                id: server.id,
                name: server.name.clone(),
                address: server.address.clone(),
                check: self
                    .others
                    .standing
                    .get(&server.id)
                    .map(|standing| standing.check.clone()),
                kept: owner.then(|| ServerKept {
                    token: server.token.hint(),
                    ca: server.ca.clone(),
                    access: server.access.clone(),
                    signals: server.signals,
                    locks: server.locks,
                    by: server.by.clone(),
                    added: server.added,
                }),
            });
        }
        let online = match self.control.status()? {
            VpnStatus::Online {
                up_since,
                active_sessions,
                ..
            } => Some(Online {
                up_since,
                active_sessions,
            }),
            VpnStatus::Offline => None,
        };
        let admins = match owner {
            true => self
                .store
                .list()
                .iter()
                .filter(|admin| !matches!(admin.role, Role::Owner))
                .map(|admin| admin.name.clone())
                .collect(),
            false => Vec::new(),
        };
        let groups = match owner {
            true => self.others.list.groups().to_vec(),
            false => Vec::new(),
        };
        Ok(Response::Servers {
            view: ServersView {
                online,
                versions: self.versions(),
                servers,
                admins,
                groups,
                elsewhere: self.refusing_changes(now),
            },
        })
    }

    /// Adds the server `form` describes, or with `id` changes that one: at
    /// once when only its name or access changes, else once a check finds
    /// that its panel accepts the token.
    pub(super) fn begin_keeping_server(
        &mut self,
        token: &str,
        csrf: &str,
        id: Option<u32>,
        form: &Form,
        now: u64,
    ) -> Result<Step, String> {
        let action = match id {
            Some(_id) => "servers.change",
            None => "servers.add",
        };
        let session = match self.owner_change(token, csrf, action, SERVER_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Step::Ready(refusal)),
        };
        let draft = match self.others.list.draft(form, id, &session.admin, now) {
            Ok(Some(draft)) if self.api_tokens.has(draft.token.expose()) => {
                Err(OWN_TOKEN.to_owned())
            }
            Ok(Some(draft)) => Ok(draft),
            Ok(None) => Err(NO_SERVER.to_owned()),
            Err(message) => Err(message),
        };
        let draft = match draft {
            Ok(draft) => draft,
            Err(message) => {
                return self
                    .change_outcome(&session, action, Err(message), now)
                    .map(Step::Ready);
            }
        };
        let known = self.others.list.get(draft.id);
        if known.is_some_and(|known| known.is_same_panel(&draft)) {
            let kept = self.keep_server(draft, None);
            return self
                .change_outcome(&session, action, kept, now)
                .map(Step::Ready);
        }
        Ok(self.server_step(&session, Job::Keep(Box::new(draft)), now))
    }

    /// `job` as slow work for the admin of `session`.
    fn server_step(&self, session: &Session, job: Job, now: u64) -> Step {
        Step::Slow(Work {
            slow: Slow::Server(Box::new(job)),
            admin: session.admin.clone(),
            from: session.from.to_string(),
            now,
        })
    }

    /// Saves `draft`, with the check of it when one was made; what was done,
    /// in words, or why it was not.
    fn keep_server(&mut self, draft: Server, checked: Option<Check>) -> Result<String, String> {
        let (before, server) = self.others.list.put(draft)?;
        let open_to = server.access.describe(self.others.list.groups());
        let mut detail = match &before {
            None => format!("added {}, {}, for {open_to}", server.name, server.address),
            Some(before) => {
                let mut changes = Vec::new();
                if before.name != server.name {
                    changes.push(format!("the name to {}", server.name));
                }
                if before.address != server.address {
                    changes.push(format!("the address to {}", server.address));
                }
                if before.token != server.token {
                    changes.push("the token".to_owned());
                }
                if before.ca != server.ca {
                    changes.push("the CA".to_owned());
                }
                if before.access != server.access {
                    changes.push(format!("who may use it to {open_to}"));
                }
                if before.signals != server.signals {
                    let now = if server.signals { "on" } else { "off" };
                    changes.push(format!("the exchange of attack signals to {now}"));
                }
                if before.locks != server.locks {
                    let now = if server.locks { "on" } else { "off" };
                    changes.push(format!("locking users Suricata locks there to {now}"));
                }
                match changes.is_empty() {
                    true => format!("saved {} unchanged", before.name),
                    false => format!("changed {}: {}", before.name, changes.join("; ")),
                }
            }
        };
        if let Some(check) = checked {
            if let Checked::Works(about) = &check.state {
                let role = role_with_article(about.token.role);
                detail.push_str(&format!("; its token is {role}'s"));
            }
            self.others.standing.insert(
                server.id,
                Standing {
                    check,
                    troubled: 0,
                    told: false,
                },
            );
            self.wake_servers();
        }
        Ok(detail)
    }

    /// Removes server `id` and its token.
    pub(super) fn remove_server(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        now: u64,
    ) -> Result<Response, String> {
        let action = "servers.remove";
        let session = match self.owner_change(token, csrf, action, SERVER_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let removed = match self.others.list.remove(id) {
            Ok(Some(removed)) => Ok(format!(
                "removed {}, {}, and its token here",
                removed.name, removed.address
            )),
            Ok(None) => Err(NO_SERVER.to_owned()),
            Err(message) => Err(message),
        };
        if removed.is_ok() {
            self.others.standing.remove(&id);
        }
        self.change_outcome(&session, action, removed, now)
    }

    /// Adds a group of admins, or with `id` gives that one this name and
    /// these members.
    pub(super) fn keep_admin_group(
        &mut self,
        token: &str,
        csrf: &str,
        id: Option<u32>,
        name: &str,
        members: &BTreeSet<String>,
        now: u64,
    ) -> Result<Response, String> {
        let action = match id {
            Some(_id) => "servers.group.change",
            None => "servers.group.add",
        };
        let session = match self.owner_change(token, csrf, action, GROUP_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let kept = self.save_admin_group(id, name, members);
        self.change_outcome(&session, action, kept, now)
    }

    /// Saves a group of admins; what was done, in words, or why it was not.
    fn save_admin_group(
        &mut self,
        id: Option<u32>,
        name: &str,
        members: &BTreeSet<String>,
    ) -> Result<String, String> {
        if let Some(unknown) = members.iter().find(|name| self.store.get(name).is_none()) {
            return Err(format!("there is no admin named {unknown}"));
        }
        let (before, group) = self.others.list.put_group(id, name, members)?;
        let Some(before) = before else {
            let members: Vec<&str> = group.members.iter().map(String::as_str).collect();
            return Ok(match members.is_empty() {
                true => format!("added the admin group {} without admins", group.name),
                false => format!(
                    "added the admin group {} with {}",
                    group.name,
                    members.join(", ")
                ),
            });
        };
        let changes = group_changes(&before, &group);
        Ok(match changes.is_empty() {
            true => format!("saved the admin group {} unchanged", before.name),
            false => format!(
                "changed the admin group {}: {}",
                before.name,
                changes.join("; ")
            ),
        })
    }

    /// Removes the group of admins `id`, also from the access of the servers
    /// that are open to it.
    pub(super) fn remove_admin_group(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        now: u64,
    ) -> Result<Response, String> {
        let action = "servers.group.remove";
        let session = match self.owner_change(token, csrf, action, GROUP_OWNERS, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let removed = match self.others.list.remove_group(id) {
            Ok(Some((group, open))) => Ok(match open.is_empty() {
                true => format!("removed the admin group {}", group.name),
                false => format!(
                    "removed the admin group {}, which had access to {}",
                    group.name,
                    open.join(", ")
                ),
            }),
            Ok(None) => Err(NO_GROUP.to_owned()),
            Err(message) => Err(message),
        };
        self.change_outcome(&session, action, removed, now)
    }

    /// Checks server `id` now, for an admin who may use it.
    pub(super) fn begin_server_check(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        now: u64,
    ) -> Result<Step, String> {
        let session = match self.checked_session(token, csrf, "servers.check", now)? {
            Ok(session) if matches!(session.scope, Scope::Full) => session,
            Ok(_enrolling) => return Ok(Step::Ready(Response::Denied)),
            Err(refusal) => return Ok(Step::Ready(refusal)),
        };
        Ok(match self.server_for(&session, id)? {
            Some(server) => self.server_step(&session, Job::Check(server), now),
            None => Step::Ready(no_server()),
        })
    }

    /// Reads `part` of server `id`, for an admin who may use it: of this
    /// server when `id` is HERE.
    pub(super) fn begin_server_read(
        &mut self,
        token: &str,
        id: u32,
        part: Part,
        now: u64,
    ) -> Result<Step, String> {
        let Some(session) = self.full_session(token, now) else {
            return Ok(Step::Ready(Response::Denied));
        };
        if id == HERE {
            let mut here = Here {
                service: self,
                session: token,
                csrf: "",
                now,
            };
            return Ok(Step::Ready(Response::ServerPart {
                result: here.read(part),
            }));
        }
        Ok(match self.server_for(&session, id)? {
            Some(server) => self.server_step(&session, Job::Read { server, part }, now),
            None => Step::Ready(no_server()),
        })
    }

    /// Makes `change` on server `id`, for an owner or operator who may use
    /// it. On this server, which HERE stands for, it is the change their own
    /// session makes on the page it belongs to, and is recorded as that.
    pub(super) fn begin_change_on_server(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        change: Box<Change>,
        now: u64,
    ) -> Result<Step, String> {
        let session = match self.operating_session(token, csrf, change.action(), now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Step::Ready(refusal)),
        };
        if change.describe(false).chars().any(char::is_control) {
            let refused = Err(CONTROLS.to_owned());
            return self
                .change_outcome(&session, change.action(), refused, now)
                .map(Step::Ready);
        }
        if id == HERE {
            let mut here = Here {
                service: self,
                session: token,
                csrf,
                now,
            };
            return Ok(Step::Ready(Response::ServerChanged {
                result: here.change(&change),
            }));
        }
        Ok(match self.server_for(&session, id)? {
            Some(server) => self.server_step(&session, Job::Change { server, change }, now),
            None => Step::Ready(no_server()),
        })
    }

    /// Records what a job of `admin` from `from` came to and replies.
    pub(super) fn finished_server(
        &mut self,
        done: Done,
        admin: &str,
        from: &str,
        now: u64,
    ) -> Result<Response, String> {
        match done {
            Done::Keep { server, state } => {
                let action = match server.id {
                    0 => "servers.add",
                    _known => "servers.change",
                };
                let kept = match state {
                    Checked::Fails(failure) => {
                        Err(format!("{} was not saved: {}", server.name, failure.why()))
                    }
                    Checked::Works(about) => {
                        let trouble_since = about.online.is_none().then_some(now);
                        let check = Check {
                            at: now,
                            state: Checked::Works(about),
                            trouble_since,
                        };
                        self.keep_server(*server, Some(check))
                    }
                };
                let (outcome, detail, response) = match kept {
                    Ok(detail) => (Outcome::Allowed, detail, Response::Done),
                    Err(message) => (
                        Outcome::Denied,
                        message.clone(),
                        Response::Invalid { message },
                    ),
                };
                self.audit
                    .record(now, admin, from, action, outcome, &detail)?;
                Ok(response)
            }
            Done::Check { server, state } => {
                let response = match &state {
                    Checked::Works(_about) => Response::Done,
                    Checked::Fails(failure) => Response::Invalid {
                        message: format!("{}: {}", server.name, failure.why()),
                    },
                };
                self.note_server(&server, state, now);
                Ok(response)
            }
            Done::Read(result) => Ok(Response::ServerPart { result }),
            Done::Change {
                server,
                change,
                result,
            } => {
                let (outcome, detail) = match &result {
                    Ok(_entrance) => (
                        Outcome::Allowed,
                        format!("{}: {}", server.name, change.describe(true)),
                    ),
                    Err(failure) => (
                        Outcome::Denied,
                        format!(
                            "{}: could not {}: {}",
                            server.name,
                            change.describe(false),
                            failure.why()
                        ),
                    ),
                };
                self.audit
                    .record(now, admin, from, change.action(), outcome, &detail)?;
                Ok(Response::ServerChanged { result })
            }
        }
    }

    /// Records what a check of `server` found at `now`, unless an owner
    /// removed the server or changed its address, token or CA meanwhile.
    /// Tells the alert channels when TOLD_AFTER checks in a row found
    /// something wrong, and when it is over; on a replica nothing is told,
    /// since the primary checks the same servers.
    fn note_server(&mut self, server: &Server, state: Checked, now: u64) {
        let kept = self.others.list.get(server.id);
        let Some(kept) = kept.filter(|kept| kept.is_same_panel(server)).cloned() else {
            return;
        };
        let before = self.others.standing.remove(&kept.id);
        let (troubled, told, since) = match &before {
            Some(before) => (before.troubled, before.told, before.check.trouble_since),
            None => (0, false, None),
        };
        let wrong = state.trouble().map(|trouble| match trouble {
            Trouble::Silent(why) => format!("{} does not respond: {why}", kept.name),
            Trouble::Token(why) => format!("{} refuses this panel's token: {why}", kept.name),
            Trouble::Stopped => format!("the VPN server on {} does not run", kept.name),
        });
        let mut standing = Standing {
            check: Check {
                at: now,
                state,
                trouble_since: wrong.as_ref().and_then(|_text| since.or(Some(now))),
            },
            troubled: match wrong {
                Some(_) => troubled.saturating_add(1),
                None => 0,
            },
            told: told && wrong.is_some(),
        };
        let tells = !self.is_replica();
        match wrong {
            Some(text) if tells && !told && standing.troubled >= TOLD_AFTER => {
                standing.told = true;
                // The dashboard's list, which has the problem from now on,
                // puts it among the notifications.
                self.tell_of_server(&kept, &text, false, now);
            }
            None if tells && told => {
                let lasted = since.map(|since| now.saturating_sub(since));
                let text = match lasted {
                    Some(lasted) => {
                        let span = crate::units::span(lasted);
                        format!("{} works again after {span}", kept.name)
                    }
                    None => format!("{} works again", kept.name),
                };
                self.tell_of_server(&kept, &text, true, now);
            }
            Some(_) | None => {}
        }
        self.others.standing.insert(kept.id, standing);
    }

    /// Sends `text` about `server` to the alert channels of the admins who
    /// may use it, and when `noted` puts it among their notifications. Which
    /// of the sign-in provider's groups an admin is in is known only while
    /// they are signed in, so an admin a server is open to through such a
    /// group alone does not hear of it.
    fn tell_of_server(&mut self, server: &Server, text: &str, noted: bool, now: u64) {
        let store = &self.store;
        let list = &self.others.list;
        let may_use = |name: &str| {
            store.get(name).is_some_and(|admin| {
                server.access.lets_in(Visitor {
                    name,
                    role: admin.role,
                    groups: &[],
                    own_groups: &list.groups_of(name),
                })
            })
        };
        let owner = |name: &str| owns(store, name);
        self.alerts
            .raise(now, Topic::Servers, text, &may_use, &owner);
        if noted
            && let Err(error) = notify(
                store,
                &mut self.notifications,
                now,
                Topic::Servers,
                text,
                &may_use,
            )
        {
            crate::console::log_warn!("helper", "a notification could not be saved: {error}");
        }
    }

    /// The problems the dashboard lists for owners: each server TOLD_AFTER
    /// checks in a row found something wrong with, and each whose token ends
    /// soon.
    pub(super) fn server_concerns(&self, now: u64) -> Vec<Concern> {
        let mut concerns = Vec::new();
        for server in self.others.list.list() {
            let Some(standing) = self.others.standing.get(&server.id) else {
                continue;
            };
            let name = server.name.clone();
            match standing.check.state.trouble() {
                Some(trouble) if standing.troubled >= TOLD_AFTER => concerns.push(match trouble {
                    Trouble::Silent(why) => Concern::ServerSilent {
                        server: name,
                        why: why.to_owned(),
                    },
                    Trouble::Token(why) => Concern::ServerTokenRefused {
                        server: name,
                        why: why.to_owned(),
                    },
                    Trouble::Stopped => Concern::ServerStopped { server: name },
                }),
                Some(_) | None => {
                    if let Checked::Works(about) = &standing.check.state
                        && let Some(expires) = about.token.expires
                        && expires <= now.saturating_add(TOKEN_ENDS_SOON)
                    {
                        concerns.push(Concern::ServerTokenEnds {
                            server: name,
                            at: expires,
                        });
                    }
                }
            }
        }
        concerns
    }
}

/// What is different between a group of admins `before` a change and `after`
/// it, in words.
fn group_changes(before: &AdminGroup, after: &AdminGroup) -> Vec<String> {
    let mut changes = Vec::new();
    if before.name != after.name {
        changes.push(format!("the name to {}", after.name));
    }
    for (what, those_of, not_in) in [
        ("added", &after.members, &before.members),
        ("took out", &before.members, &after.members),
    ] {
        let names: Vec<&str> = those_of.difference(not_in).map(String::as_str).collect();
        if !names.is_empty() {
            changes.push(format!("{what} {}", names.join(", ")));
        }
    }
    changes
}

/// The reply for a server the admin may not use, or that does not exist.
fn no_server() -> Response {
    Response::Invalid {
        message: NO_SERVER.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::io::Write;
    use std::net::TcpStream;
    use std::path::PathBuf;
    use std::sync::mpsc;

    use super::super::tests::{
        Fixture, LAN, MOMENT, PASSWORD, add_channel, api_token, change_admin, choose, hook,
        in_cluster, sent, signed_in, staff_rule,
    };
    use super::*;
    use crate::alerts::Secret;
    use crate::devicecheck::loopback;
    use crate::restapi::{ACTING_FOR, BASE};
    use crate::serverapi::{About, RemoteBlock, RemoteFirewall, RemoteUser, TokenFacts};
    use crate::servers::Access;

    /// An admin's session here and its CSRF token.
    type Signed = (String, String);

    /// The reply to a change that was made.
    const MADE: Response = Response::ServerChanged { result: Ok(None) };

    const LOOKS_ONLY: &str = "your role lets you look but not change anything";

    /// The helper of another panel, whose files are removed before the
    /// channel says that it ended.
    struct Panel {
        fixture: RefCell<Fixture>,
        _ended: mpsc::Sender<()>,
    }

    /// Another panel, which replies on a loopback port until it is dropped.
    struct There {
        address: String,
        token: String,
        audit: PathBuf,
        ended: mpsc::Receiver<()>,
    }

    impl There {
        /// A panel with the owner alex and a service token of `role`, named
        /// central.
        fn new(role: Role) -> There {
            There::with(role, |_fixture| {})
        }

        /// The same with what `edit` does to it.
        fn with(role: Role, edit: impl FnOnce(&mut Fixture)) -> There {
            let mut fixture = Fixture::new(|_admin| {});
            edit(&mut fixture);
            let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
            let token = api_token(&mut fixture, &session, &csrf, "central", Some(role));
            let audit = fixture.dir.path().join("audit.log");
            let (sender, ended) = mpsc::channel();
            let panel = Panel {
                fixture: RefCell::new(fixture),
                _ended: sender,
            };
            let place = loopback::start(move |request| {
                // Moves the panel in whole, with the sender it ends with.
                let running = &panel;
                match request.starts_with("GET /stop ") {
                    true => None,
                    false => Some(replied(&mut running.fixture.borrow_mut(), request)),
                }
            });
            There {
                address: place.unwrap().login,
                token,
                audit,
                ended,
            }
        }

        /// The form that adds this panel as `name` for every admin.
        fn form(&self, name: &str) -> Form {
            Form {
                name: name.to_owned(),
                address: self.address.clone(),
                token: Some(Secret::new(self.token.clone())),
                ..Form::default()
            }
        }

        fn audit(&self) -> String {
            fs::read_to_string(&self.audit).unwrap()
        }
    }

    impl Drop for There {
        fn drop(&mut self) {
            let host = self.address.trim_start_matches("http://");
            let mut last = TcpStream::connect(host).unwrap();
            last.write_all(b"GET /stop HTTP/1.1\r\n\r\n").unwrap();
            for () in &self.ended {}
        }
    }

    /// What `panel` replies to the HTTP request `text`, passed on as its web
    /// process does. Of the characters a path has encoded, the tests' have
    /// the slash alone.
    fn replied(panel: &mut Fixture, text: &str) -> loopback::Reply {
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        let header = |name: &str| {
            head.lines()
                .filter_map(|line| line.split_once(": "))
                .find(|(key, _value)| key.eq_ignore_ascii_case(name))
                .map(|(_key, value)| value.to_owned())
        };
        let mut line = head.split(' ');
        let (method, path) = (line.next().unwrap(), line.next().unwrap());
        let bearer = header("authorization").unwrap();
        let request = Request::Api {
            token: bearer.strip_prefix("Bearer ").unwrap().to_owned(),
            acting_for: header(ACTING_FOR),
            from: "192.0.2.10".to_owned(),
            method: method.to_owned(),
            path: path.strip_prefix(BASE).unwrap().replace("%2F", "/"),
            params: Vec::new(),
            body: body.to_owned(),
        };
        let Response::Api { code, body, .. } = panel.service.handle(request, MOMENT) else {
            panic!("no reply of the API to {text}");
        };
        let status = match code {
            200 => "200 OK",
            201 => "201 Created",
            204 => "204 No Content",
            401 => "401 Unauthorized",
            403 => "403 Forbidden",
            404 => "404 Not Found",
            409 => "409 Conflict",
            422 => "422 Unprocessable Content",
            other => panic!("a reply of {other} to {text}"),
        };
        let text = match body {
            Some(body) => body.to_string(),
            None => String::new(),
        };
        (status, text)
    }

    /// This panel, with the owner alex signed in.
    fn here() -> (Fixture, Signed) {
        let mut fixture = Fixture::new(|_admin| {});
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        (fixture, (session, csrf))
    }

    /// Adds the admin `name` with `role`, and signs them in as a member of
    /// `groups`.
    fn colleague(
        fixture: &mut Fixture,
        owner: &Signed,
        name: &str,
        role: Role,
        groups: &[&str],
    ) -> Signed {
        let add = AdminChange::Add {
            name: name.to_owned(),
            role,
        };
        let added = change_admin(fixture, &owner.0, &owner.1, add);
        assert!(matches!(added, Response::AdminChanged { .. }), "{added:?}");
        let sessions = &mut fixture.service.sessions;
        let from = LAN.parse().unwrap();
        let issued = sessions
            .create(name, role, Scope::Full, from, MOMENT)
            .unwrap();
        let groups: Arc<[String]> = groups.iter().map(|group| (*group).to_owned()).collect();
        sessions.set_groups(&issued.token, &groups);
        (issued.token, issued.csrf)
    }

    fn form(name: &str, address: &str) -> Form {
        Form {
            name: name.to_owned(),
            address: address.to_owned(),
            token: Some(Secret::new("ocp_abcdefghijklmnop".to_owned())),
            ..Form::default()
        }
    }

    /// Keeps the server `form` describes without a check of it.
    fn kept(fixture: &mut Fixture, form: &Form) -> Server {
        let list = &mut fixture.service.others.list;
        let draft = list.draft(form, None, "alex", MOMENT).unwrap().unwrap();
        list.put(draft).unwrap().1
    }

    fn chosen(roles: &[Role], admins: &[&str], groups: &[&str]) -> Access {
        let names = |of: &[&str]| of.iter().map(|name| (*name).to_owned()).collect();
        Access::Chosen {
            roles: roles.iter().copied().collect::<BTreeSet<Role>>(),
            admins: names(admins),
            groups: names(groups),
            own_groups: BTreeSet::new(),
        }
    }

    /// An access for the members of the owners' own groups of admins `own`.
    fn open_to(own: &[u32]) -> Access {
        Access::Chosen {
            roles: BTreeSet::new(),
            admins: BTreeSet::new(),
            groups: BTreeSet::new(),
            own_groups: own.iter().copied().collect(),
        }
    }

    fn view(fixture: &mut Fixture, admin: &Signed) -> ServersView {
        let request = Request::Servers {
            session: admin.0.clone(),
        };
        match fixture.service.handle(request, MOMENT) {
            Response::Servers { view } => view,
            other => panic!("no list of servers: {other:?}"),
        }
    }

    /// The reply when `admin` saves `form`: for a new server, or for `id`.
    fn save(fixture: &mut Fixture, admin: &Signed, id: Option<u32>, form: Form) -> Response {
        let (session, csrf) = admin.clone();
        let form = Box::new(form);
        let request = match id {
            None => Request::AddServer {
                session,
                csrf,
                form,
            },
            Some(id) => Request::ChangeServer {
                session,
                csrf,
                id,
                form,
            },
        };
        fixture.service.handle(request, MOMENT)
    }

    fn remove(fixture: &mut Fixture, admin: &Signed, id: u32) -> Response {
        let (session, csrf) = admin.clone();
        let request = Request::RemoveServer { session, csrf, id };
        fixture.service.handle(request, MOMENT)
    }

    /// The reply when `admin` saves a group of admins: a new one, or `id`.
    fn save_group(
        fixture: &mut Fixture,
        admin: &Signed,
        id: Option<u32>,
        name: &str,
        members: &[&str],
    ) -> Response {
        let (session, csrf) = admin.clone();
        let request = Request::KeepAdminGroup {
            session,
            csrf,
            id,
            name: name.to_owned(),
            members: names_of(members),
        };
        fixture.service.handle(request, MOMENT)
    }

    fn remove_group(fixture: &mut Fixture, admin: &Signed, id: u32) -> Response {
        let (session, csrf) = admin.clone();
        let request = Request::RemoveAdminGroup { session, csrf, id };
        fixture.service.handle(request, MOMENT)
    }

    fn check_now(fixture: &mut Fixture, admin: &Signed, id: u32) -> Response {
        let (session, csrf) = admin.clone();
        let request = Request::CheckServer { session, csrf, id };
        fixture.service.handle(request, MOMENT)
    }

    fn read(fixture: &mut Fixture, admin: &Signed, id: u32, part: Part) -> Response {
        let session = admin.0.clone();
        let request = Request::ReadServer { session, id, part };
        fixture.service.handle(request, MOMENT)
    }

    fn found(fixture: &mut Fixture, admin: &Signed, id: u32, part: Part) -> Found {
        match read(fixture, admin, id, part) {
            Response::ServerPart { result: Ok(found) } => found,
            other => panic!("{part:?} of server {id} was not read: {other:?}"),
        }
    }

    fn change(fixture: &mut Fixture, admin: &Signed, id: u32, change: Change) -> Response {
        let (session, csrf) = admin.clone();
        let change = Box::new(change);
        let request = Request::ChangeOnServer {
            session,
            csrf,
            id,
            change,
        };
        fixture.service.handle(request, MOMENT)
    }

    fn lock(name: &str) -> Change {
        Change::LockUser {
            name: name.to_owned(),
        }
    }

    fn invalid(message: &str) -> Response {
        Response::Invalid {
            message: message.to_owned(),
        }
    }

    /// The reply to a change the server refused for `why`.
    fn refused(why: &str) -> Response {
        let failure = Failure::Refused(why.to_owned());
        Response::ServerChanged {
            result: Err(failure),
        }
    }

    #[test]
    fn a_server_is_kept_once_it_accepts_the_token_which_is_never_shown() {
        let (mut fixture, alex) = here();
        let there = There::new(Role::Operator);
        let with = |token: &str| {
            let mut form = there.form("vpn2");
            form.token = Some(Secret::new(token.to_owned()));
            form
        };
        assert_eq!(
            save(&mut fixture, &alex, None, with("ocp_another")),
            invalid(
                "vpn2 was not saved: the token is not one the panel made, or it was removed or \
                 has expired"
            )
        );
        let own = api_token(&mut fixture, &alex.0, &alex.1, "own", None);
        assert_eq!(
            save(&mut fixture, &alex, None, with(&own)),
            invalid(OWN_TOKEN)
        );
        assert!(view(&mut fixture, &alex).servers.is_empty());

        let added = save(&mut fixture, &alex, None, there.form("vpn2"));
        assert_eq!(added, Response::Done);
        let shown = view(&mut fixture, &alex);
        let server = &shown.servers[0];
        assert_eq!(
            (server.id, server.name.as_str(), &server.address),
            (1, "vpn2", &there.address)
        );
        let Some(Check {
            state: Checked::Works(about),
            trouble_since: None,
            ..
        }) = &server.check
        else {
            panic!("it does not work: {server:?}");
        };
        assert_eq!(
            (about.token.name.as_str(), about.token.role),
            ("central", Role::Operator)
        );
        assert_eq!(about.online.unwrap().active_sessions, 2);
        assert_eq!(
            about.versions.ocpanel.as_deref(),
            Some(crate::peer::VERSION)
        );
        let audit = fixture.audit();
        let line = format!(
            "added vpn2, {}, for every admin; its token is an operator's",
            there.address
        );
        assert!(audit.contains(&line), "{line}: {audit}");
        for text in [format!("{shown:?}"), audit, there.audit()] {
            assert!(!text.contains(&there.token), "{text}");
        }
    }

    #[test]
    fn a_name_and_access_change_at_once_and_a_new_address_needs_a_token() {
        let (mut fixture, alex) = here();
        kept(&mut fixture, &form("vpn2", "https://vpn2.example.com"));
        let mut changed = form("berlin", "https://vpn2.example.com");
        changed.token = None;
        changed.access = chosen(&[Role::Viewer], &[], &[]);
        let saved = save(&mut fixture, &alex, Some(1), changed.clone());
        assert_eq!(saved, Response::Done);
        let again = save(&mut fixture, &alex, Some(1), changed.clone());
        assert_eq!(again, Response::Done);
        let mut moved = changed.clone();
        moved.address = "https://vpn3.example.com".to_owned();
        assert_eq!(
            save(&mut fixture, &alex, Some(1), moved),
            invalid(
                "give an API token too: the saved one is sent to https://vpn2.example.com alone"
            )
        );
        assert_eq!(
            save(&mut fixture, &alex, Some(7), changed),
            invalid(NO_SERVER)
        );
        let shown = view(&mut fixture, &alex);
        assert_eq!(
            (shown.servers[0].name.as_str(), &shown.servers[0].check),
            ("berlin", &None)
        );

        assert_eq!(remove(&mut fixture, &alex, 1), Response::Done);
        assert_eq!(remove(&mut fixture, &alex, 1), invalid(NO_SERVER));
        assert!(view(&mut fixture, &alex).servers.is_empty());
        let file = fs::read_to_string(fixture.dir.path().join(crate::servers::FILE)).unwrap();
        assert!(!file.contains("ocp_"), "{file}");
        let audit = fixture.audit();
        for line in [
            "changed vpn2: the name to berlin; who may use it to owners; viewers",
            "saved berlin unchanged",
            "removed berlin, https://vpn2.example.com, and its token here",
        ] {
            assert!(audit.contains(line), "{line}: {audit}");
        }
    }

    #[test]
    fn only_owners_change_the_list_and_the_others_use_what_is_open_to_them() {
        let (mut fixture, alex) = here();
        for (name, access) in [
            ("vpn2", chosen(&[Role::Operator], &[], &[])),
            ("vpn3", chosen(&[], &[], &["eu-admins"])),
            ("vpn4", chosen(&[], &["kim"], &[])),
        ] {
            let mut new = form(name, &format!("https://{name}.example.com"));
            new.access = access;
            kept(&mut fixture, &new);
        }
        let sam = colleague(&mut fixture, &alex, "sam", Role::Operator, &["eu-admins"]);
        let kim = colleague(&mut fixture, &alex, "kim", Role::Viewer, &[]);
        let names = |view: &ServersView| -> Vec<String> {
            let servers = view.servers.iter();
            servers.map(|server| server.name.clone()).collect()
        };
        let all = view(&mut fixture, &alex);
        assert_eq!(names(&all), ["vpn2", "vpn3", "vpn4"]);
        assert_eq!(BTreeSet::from_iter(all.admins), names_of(&["kim", "sam"]));
        assert!(all.servers.iter().all(|server| server.kept.is_some()));
        for (admin, open) in [(&sam, &["vpn2", "vpn3"][..]), (&kim, &["vpn4"])] {
            let shown = view(&mut fixture, admin);
            assert_eq!(names(&shown), open);
            assert!(shown.servers.iter().all(|server| server.kept.is_none()));
            assert!(shown.admins.is_empty());

            let new = form("vpn9", "https://vpn9.example.com");
            assert_eq!(
                save(&mut fixture, admin, None, new.clone()),
                invalid(SERVER_OWNERS)
            );
            assert_eq!(
                save(&mut fixture, admin, Some(1), new),
                invalid(SERVER_OWNERS)
            );
            assert_eq!(remove(&mut fixture, admin, 1), invalid(SERVER_OWNERS));
        }
        // Server 3, vpn4, is not open to sam, and there is no server 9: the
        // replies are the same.
        for id in [3, 9] {
            assert_eq!(
                read(&mut fixture, &sam, id, Part::Users),
                invalid(NO_SERVER)
            );
            assert_eq!(check_now(&mut fixture, &sam, id), invalid(NO_SERVER));
            assert_eq!(
                change(&mut fixture, &sam, id, lock("alex")),
                invalid(NO_SERVER)
            );
        }
        assert_eq!(
            change(&mut fixture, &kim, 3, lock("alex")),
            invalid(LOOKS_ONLY)
        );

        let left = AdminChange::Remove {
            name: "kim".to_owned(),
        };
        change_admin(&mut fixture, &alex.0, &alex.1, left);
        let nobody = &fixture.service.others.list.list()[2].access;
        assert_eq!(nobody, &chosen(&[], &[], &[]));
    }

    fn names_of(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn a_group_of_admins_opens_servers_to_its_members_alone() {
        let (mut fixture, alex) = here();
        let sam = colleague(&mut fixture, &alex, "sam", Role::Operator, &[]);
        // kim's sign-in provider has a group of the same name, which is
        // another one.
        let kim = colleague(&mut fixture, &alex, "kim", Role::Viewer, &["EU team"]);
        for (admin, place) in [(&sam, 2), (&kim, 3)] {
            choose(&mut fixture, &admin.0, &admin.1, &[Topic::Servers]);
            let channel = add_channel(&mut fixture, &admin.0, &admin.1, hook(place));
            assert_eq!(channel, Response::Done);
        }
        assert_eq!(
            save_group(&mut fixture, &alex, None, "EU team", &["sam"]),
            Response::Done
        );
        assert_eq!(
            save_group(&mut fixture, &alex, None, "Night shift", &["riley"]),
            invalid("there is no admin named riley")
        );
        let mut new = form("vpn2", "https://vpn2.example.com");
        new.access = open_to(&[1]);
        let server = kept(&mut fixture, &new);
        let open = |fixture: &mut Fixture| {
            let of = |fixture: &mut Fixture, admin| view(fixture, admin).servers.len();
            (of(fixture, &sam), of(fixture, &kim))
        };
        assert_eq!(open(&mut fixture), (1, 0));
        for minute in 0..2 {
            let at = MOMENT + minute * 60;
            fixture.service.note_server(&server, silent(), at);
        }
        let told = sent(&mut fixture, MOMENT + 60);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].starts_with("sam: "), "{told:?}");

        assert_eq!(
            save_group(&mut fixture, &alex, Some(1), "Berlin team", &["kim"]),
            Response::Done
        );
        assert_eq!(open(&mut fixture), (0, 1));
        assert_eq!(view(&mut fixture, &alex).groups[0].name, "Berlin team");
        for admin in [&sam, &kim] {
            assert!(view(&mut fixture, admin).groups.is_empty());
            for id in [None, Some(1)] {
                assert_eq!(
                    save_group(&mut fixture, admin, id, "EU team", &["sam", "kim"]),
                    invalid(GROUP_OWNERS)
                );
            }
            assert_eq!(remove_group(&mut fixture, admin, 1), invalid(GROUP_OWNERS));
        }

        assert_eq!(remove_group(&mut fixture, &alex, 1), Response::Done);
        assert_eq!(remove_group(&mut fixture, &alex, 1), invalid(NO_GROUP));
        assert_eq!(open(&mut fixture), (0, 0));
        assert_eq!(fixture.service.others.list.list()[0].access, open_to(&[]));
        assert_eq!(
            save_group(&mut fixture, &alex, None, "Weekend", &[]),
            Response::Done
        );
        let audit = fixture.audit();
        for line in [
            "added the admin group EU team with sam",
            "changed the admin group EU team: the name to Berlin team; added kim; took out sam",
            "removed the admin group Berlin team, which had access to vpn2",
            "added the admin group Weekend without admins",
        ] {
            assert!(audit.contains(line), "{line}: {audit}");
        }
    }

    /// Reads every part of server `id` as `admin` and makes every change
    /// there once.
    fn use_it_all(fixture: &mut Fixture, admin: &Signed, id: u32) {
        let user = |fixture: &mut Fixture, name: &str| -> Option<RemoteUser> {
            let Found::Users(users) = found(fixture, admin, id, Part::Users) else {
                panic!("no users");
            };
            users.into_iter().find(|user| user.name == name)
        };
        let sessions = |fixture: &mut Fixture| -> Vec<(u64, String)> {
            let Found::Sessions(sessions) = found(fixture, admin, id, Part::Sessions) else {
                panic!("no sessions");
            };
            let ones = sessions.into_iter();
            ones.map(|session| (session.id, session.user)).collect()
        };
        let firewall = |fixture: &mut Fixture| -> RemoteFirewall {
            let Found::Firewall(firewall) = found(fixture, admin, id, Part::Firewall) else {
                panic!("no firewall");
            };
            firewall
        };
        let blocks = |fixture: &mut Fixture| -> Vec<RemoteBlock> {
            let Found::Blocks(blocks) = found(fixture, admin, id, Part::Blocks) else {
                panic!("no blocks");
            };
            blocks
        };
        let name = || "kim".to_owned();
        let password = || Secret::new("four rivers under one bridge".to_owned());

        let added = change(
            fixture,
            admin,
            id,
            Change::AddUser {
                name: name(),
                groups: vec!["staff".to_owned()],
                password: password(),
                email: String::new(),
            },
        );
        let Response::ServerChanged {
            result: Ok(Some(entrance)),
        } = added
        else {
            panic!("no user was added: {added:?}");
        };
        assert!(entrance.address.contains("vpn.example.com"), "{entrance:?}");
        assert_eq!(user(fixture, "kim").unwrap().groups, ["staff"]);
        let Found::Groups(groups) = found(fixture, admin, id, Part::Groups) else {
            panic!("no groups");
        };
        assert!(groups.contains(&"staff".to_owned()), "{groups:?}");
        for made in [
            Change::SetGroups {
                name: name(),
                groups: Vec::new(),
            },
            Change::SetPassword {
                name: name(),
                password: password(),
            },
            Change::LockUser { name: name() },
        ] {
            assert_eq!(change(fixture, admin, id, made), MADE);
        }
        let kim = user(fixture, "kim").unwrap();
        assert_eq!((kim.groups.len(), kim.locked), (0, true));
        let unlock = Change::UnlockUser { name: name() };
        assert_eq!(change(fixture, admin, id, unlock), MADE);
        assert!(!user(fixture, "kim").unwrap().locked);
        let gone = Change::RemoveUser { name: name() };
        assert_eq!(change(fixture, admin, id, gone.clone()), MADE);
        assert_eq!(user(fixture, "kim"), None);
        assert_eq!(
            change(fixture, admin, id, gone),
            refused("there is no VPN user named kim")
        );

        let before = sessions(fixture);
        assert_eq!(before, [(245, "alex".to_owned()), (246, "sam".to_owned())]);
        let end = |id: u64, user: &str| Change::EndSession {
            id,
            user: user.to_owned(),
        };
        assert_eq!(
            change(fixture, admin, id, end(245, "sam")),
            refused("session 245 of sam has ended there")
        );
        assert_eq!(change(fixture, admin, id, end(245, "alex")), MADE);
        let all = Change::EndUserSessions {
            name: "sam".to_owned(),
        };
        assert_eq!(change(fixture, admin, id, all), MADE);
        assert!(sessions(fixture).is_empty());

        let policy = firewall(fixture);
        let add = Change::AddRule {
            rule: Box::new(staff_rule()),
            top: true,
        };
        assert_eq!(change(fixture, admin, id, add), MADE);
        let now = firewall(fixture);
        assert_eq!(
            (now.rules.len(), now.unread.len(), now.pending.len()),
            (policy.rules.len() + 1, 0, 0)
        );
        let (rule, on) = (now.rules[0].id, now.rules[0].enabled);
        assert!(on);
        let off = Change::SetRuleOn {
            id: rule,
            on: false,
        };
        assert_eq!(change(fixture, admin, id, off), MADE);
        assert!(!firewall(fixture).rules[0].enabled);
        assert_eq!(
            change(fixture, admin, id, Change::RemoveRule { id: rule }),
            MADE
        );
        assert_eq!(firewall(fixture), policy);

        let network = || "198.51.100.0/24".to_owned();
        let block = Change::AddBlock {
            network: network(),
            hours: Some(2),
        };
        assert_eq!(change(fixture, admin, id, block), MADE);
        let listed = blocks(fixture);
        assert_eq!(listed.len(), 1);
        assert_eq!(
            (listed[0].network.as_str(), listed[0].until),
            ("198.51.100.0/24", Some(MOMENT + 7200))
        );
        let lift = Change::RemoveBlock { network: network() };
        assert_eq!(change(fixture, admin, id, lift), MADE);
        assert!(blocks(fixture).is_empty());
    }

    #[test]
    fn a_server_is_managed_through_its_api_and_both_logs_name_the_admin() {
        let (mut fixture, alex) = here();
        let there = There::new(Role::Operator);
        let id = kept(&mut fixture, &there.form("vpn2")).id;
        let sam = colleague(&mut fixture, &alex, "sam", Role::Operator, &[]);
        use_it_all(&mut fixture, &sam, id);

        let (here_audit, there_audit) = (fixture.audit(), there.audit());
        for line in [
            "vpn2: added the VPN user kim in staff",
            "vpn2: set a new password for kim",
            "vpn2: locked kim",
            "vpn2: could not remove the VPN user kim: there is no VPN user named kim",
            "vpn2: ended session 245 of alex",
            "vpn2: disconnected sam",
            "vpn2: turned off firewall rule",
            "vpn2: blocked 198.51.100.0/24 for 2 hours",
        ] {
            let by_sam = |found: &str| found.contains(line) && found.contains("\"sam\"");
            assert!(here_audit.lines().any(by_sam), "{line}: {here_audit}");
        }
        assert!(
            there_audit.contains("token central for sam"),
            "{there_audit}"
        );
        assert!(there_audit.contains("locked kim"), "{there_audit}");
        assert!(!here_audit.contains("four rivers"), "{here_audit}");
        let Found::Users(users) = found(&mut fixture, &sam, HERE, Part::Users) else {
            panic!("no users");
        };
        assert_eq!(users.len(), 3, "this server's own users stay as they are");
    }

    #[test]
    fn this_server_is_managed_with_the_admin_s_own_session() {
        let (mut fixture, alex) = here();
        let sam = colleague(&mut fixture, &alex, "sam", Role::Operator, &[]);
        let kim = colleague(&mut fixture, &alex, "kim", Role::Viewer, &[]);
        use_it_all(&mut fixture, &sam, HERE);
        let audit = fixture.audit();
        assert!(!audit.contains("servers.user"), "{audit}");
        let locked = |line: &str| line.contains("locked kim") && line.contains("\"sam\"");
        assert!(audit.lines().any(locked), "{audit}");

        assert!(matches!(
            found(&mut fixture, &kim, HERE, Part::Users),
            Found::Users(_)
        ));
        assert_eq!(
            change(&mut fixture, &kim, HERE, lock("alex")),
            invalid(LOOKS_ONLY)
        );
        let forged = (sam.0.clone(), kim.1.clone());
        assert_eq!(
            change(&mut fixture, &forged, HERE, lock("alex")),
            Response::Denied
        );
        assert_eq!(
            change(&mut fixture, &sam, HERE, lock("a\nb")),
            invalid(CONTROLS)
        );
        let nobody = ("no-session".to_owned(), String::new());
        assert_eq!(
            read(&mut fixture, &nobody, HERE, Part::Users),
            Response::Denied
        );
    }

    #[test]
    fn a_viewer_s_token_shows_a_server_and_changes_nothing() {
        let (mut fixture, alex) = here();
        let there = There::new(Role::Viewer);
        let id = kept(&mut fixture, &there.form("vpn2")).id;
        assert!(matches!(
            found(&mut fixture, &alex, id, Part::Sessions),
            Found::Sessions(sessions) if sessions.len() == 2
        ));
        assert_eq!(
            change(&mut fixture, &alex, id, lock("alex")),
            refused("the token's role lets it read but not change anything")
        );
        let audit = fixture.audit();
        let line = "vpn2: could not lock alex: the token's role lets it read but not change";
        assert!(audit.contains(line), "{audit}");
        let audit = there.audit();
        assert!(audit.contains("token central for alex"), "{audit}");
        assert!(!audit.contains("locked alex"), "{audit}");
    }

    fn silent() -> Checked {
        Checked::Fails(Failure::Silent("it accepted no connection".to_owned()))
    }

    /// A server that works, whose token ends at `expires`, and whose VPN
    /// server runs when `runs`.
    fn works(runs: bool, expires: Option<u64>) -> Checked {
        Checked::Works(About {
            online: runs.then_some(Online {
                up_since: MOMENT,
                active_sessions: 0,
            }),
            versions: Versions::default(),
            token: TokenFacts {
                name: "central".to_owned(),
                role: Role::Operator,
                expires,
            },
        })
    }

    #[test]
    fn a_problem_that_lasts_is_told_once_and_its_end_too() {
        let (mut fixture, alex) = here();
        choose(&mut fixture, &alex.0, &alex.1, &[Topic::Servers]);
        let channel = add_channel(&mut fixture, &alex.0, &alex.1, hook(1));
        assert_eq!(channel, Response::Done);
        let server = kept(&mut fixture, &form("vpn2", "https://vpn2.example.com"));
        let refused = || Checked::Fails(Failure::Token("the token has expired".to_owned()));
        let name = || "vpn2".to_owned();
        let quiet = || Concern::ServerSilent {
            server: name(),
            why: "it accepted no connection".to_owned(),
        };
        let stopped = || Concern::ServerStopped { server: name() };
        let denied = || Concern::ServerTokenRefused {
            server: name(),
            why: "the token has expired".to_owned(),
        };
        for (minute, state, told, concern) in [
            (0, silent(), None, None),
            (
                1,
                silent(),
                Some("vpn2 does not respond: it accepted no connection"),
                Some(quiet()),
            ),
            (2, silent(), None, Some(quiet())),
            (
                3,
                works(true, None),
                Some("vpn2 works again after 3 min"),
                None,
            ),
            (4, works(false, None), None, None),
            (5, works(true, None), None, None),
            (6, works(false, None), None, None),
            (
                7,
                works(false, None),
                Some("the VPN server on vpn2 does not run"),
                Some(stopped()),
            ),
            (8, refused(), None, Some(denied())),
            (
                9,
                works(true, None),
                Some("vpn2 works again after 3 min"),
                None,
            ),
        ] {
            let at = MOMENT + minute * 60;
            fixture.service.note_server(&server, state, at);
            let sent = sent(&mut fixture, at);
            let ends = |text: &str| sent.len() == 1 && sent[0].ends_with(text);
            assert!(
                told.map_or(sent.is_empty(), ends),
                "at minute {minute}: {sent:?} for {told:?}"
            );
            let concerns = fixture.service.server_concerns(at);
            assert_eq!(concerns, Vec::from_iter(concern), "at minute {minute}");
        }
    }

    #[test]
    fn a_check_counts_for_the_server_it_was_made_of_and_a_token_s_end_is_listed() {
        let (mut fixture, _alex) = here();
        let server = kept(&mut fixture, &form("vpn2", "https://vpn2.example.com"));
        let mut old = server.clone();
        old.address = "https://old.example.com".to_owned();
        for state in [silent(), silent()] {
            fixture.service.note_server(&old, state, MOMENT);
        }
        assert!(fixture.service.others.standing.is_empty());

        let soon = MOMENT + TOKEN_ENDS_SOON;
        for (expires, concerns) in [
            (
                soon,
                vec![Concern::ServerTokenEnds {
                    server: "vpn2".to_owned(),
                    at: soon,
                }],
            ),
            (soon + 1, Vec::new()),
        ] {
            let state = works(true, Some(expires));
            fixture.service.note_server(&server, state, MOMENT);
            assert_eq!(fixture.service.server_concerns(MOMENT), concerns);
        }
    }

    #[test]
    fn a_replica_changes_neither_the_list_nor_itself_and_tells_nobody() {
        let (mut fixture, alex) = here();
        choose(&mut fixture, &alex.0, &alex.1, &[Topic::Servers]);
        add_channel(&mut fixture, &alex.0, &alex.1, hook(1));
        let there = There::new(Role::Operator);
        let server = kept(&mut fixture, &there.form("vpn2"));
        in_cluster(&mut fixture, "beta");
        let elsewhere = "this server is a replica of alpha; make changes on that server's panel";
        assert_eq!(
            view(&mut fixture, &alex).elsewhere.as_deref(),
            Some(elsewhere)
        );
        assert_eq!(remove(&mut fixture, &alex, server.id), invalid(elsewhere));
        assert_eq!(
            save(&mut fixture, &alex, None, there.form("vpn3")),
            invalid(elsewhere)
        );
        assert_eq!(
            save_group(&mut fixture, &alex, None, "EU team", &[]),
            invalid(elsewhere)
        );
        assert_eq!(
            change(&mut fixture, &alex, HERE, lock("sam")),
            refused(elsewhere)
        );
        assert_eq!(change(&mut fixture, &alex, server.id, lock("sam")), MADE);
        for minute in 0..3 {
            let at = MOMENT + minute * 60;
            fixture.service.note_server(&server, silent(), at);
            assert_eq!(sent(&mut fixture, at), Vec::<String>::new());
        }
        assert_eq!(fixture.service.server_concerns(MOMENT).len(), 1);
    }

    #[test]
    fn attack_signals_go_to_every_server_over_the_network() {
        let records = |fixture: &mut Fixture| {
            let service = &mut fixture.service;
            let since = MOMENT - 365 * 86_400;
            let guard = &mut service.attacks.guard;
            guard.begin(std::iter::empty(), since).unwrap();
            service.read_attack_rules().unwrap();
        };
        let (mut fixture, _alex) = here();
        records(&mut fixture);
        let works = There::with(Role::Operator, |there| {
            records(there);
            for _ban in 0..3 {
                there.service.count_ban("45.1.2.3", MOMENT).unwrap();
            }
        });
        let off = There::new(Role::Operator);
        let gone = form("vpn4", "http://127.0.0.1:1");
        for form in [works.form("vpn2"), off.form("vpn3"), gone] {
            let exchanging = Form {
                signals: true,
                ..form
            };
            let others = &mut fixture.service.others;
            others.keep_checked(None, &exchanging, Role::Operator);
        }
        let Fixture { service, .. } = fixture;
        let service = Exclusive::new(service);
        for _round in 0..2 {
            super::super::attack_signals::exchange_with_all(&service).unwrap();
        }
        let mut service = service.claim().unwrap();
        let blocked = &service.blocklist.blocks()[0];
        assert_eq!(
            (blocked.network.as_str(), blocked.by.as_str()),
            ("45.1.2.3/32", "vpn2")
        );
        let partners: Vec<String> = service
            .attacks
            .partners
            .keys()
            .map(ToString::to_string)
            .collect();
        assert_eq!(partners, ["127.0.0.1"]);
        let from = LAN.parse().unwrap();
        let sessions = &mut service.sessions;
        let issued = sessions
            .create("alex", Role::Owner, Scope::Full, from, MOMENT)
            .unwrap();
        let session = service.full_session(&issued.token, MOMENT).unwrap();
        let rows = service.server_signals(&session, clock::now().unwrap());
        let problems: Vec<Option<String>> =
            rows.unwrap().into_iter().map(|row| row.problem).collect();
        assert_eq!(problems[0], None);
        assert_eq!(
            problems[1].as_deref(),
            Some("the server's attack protection is off")
        );
        let silent = problems[2].as_deref().unwrap();
        assert!(silent.starts_with("cannot connect to it"), "{silent}");
    }

    #[test]
    fn every_server_is_checked_until_nothing_can_wake_the_checks() {
        let (mut fixture, _alex) = here();
        let (works, denies) = (There::new(Role::Viewer), There::new(Role::Viewer));
        kept(&mut fixture, &works.form("vpn2"));
        kept(&mut fixture, &form("vpn3", &denies.address));
        let Fixture { service, .. } = fixture;
        let service = Exclusive::new(service);
        let (wake, woken) = mpsc::channel();
        drop(wake);
        keep_checking_servers(&service, &woken);
        let service = service.claim().unwrap();
        let state = |id: u32| &service.others.standing[&id].check.state;
        assert!(matches!(state(1), Checked::Works(_)), "{:?}", state(1));
        assert!(
            matches!(state(2), Checked::Fails(Failure::Token(_))),
            "{:?}",
            state(2)
        );
    }
}
