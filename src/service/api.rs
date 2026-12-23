//! The panel's REST API, /api/v1. A request carries a token from the API
//! tokens store and runs as the page it matches would, through a session
//! made for that request alone: the pages' role checks, a replica's refusal
//! of changes and the audit log's entries apply to it unchanged, with the
//! token named as the actor. Answers are JSON. Refusals are problem details
//! (RFC 9457), and a refused token's carries a bearer challenge (RFC 6750).

use axum::http::StatusCode;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::*;
use crate::apitokens::Holder;
use crate::audit::Filter;
use crate::policy::Rule as PolicyRule;
use crate::protocol::{FirewallEdit, RuleForm};
use crate::restapi::{self, BASE};
use crate::vpnusers::VpnUser;

/// A REST API request as the web process passes it on: the bearer token,
/// the client's address, the method, the path after /api/v1, the query's
/// parameters and the body.
pub(super) struct ApiCall<'a> {
    pub(super) token: &'a str,
    pub(super) from: &'a str,
    pub(super) method: &'a str,
    pub(super) path: &'a str,
    pub(super) params: &'a [(String, String)],
    pub(super) body: &'a str,
}

/// The session a request runs with.
struct Run {
    session: String,
    csrf: String,
}

/// The least role an endpoint needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Needs {
    Viewer,
    Operator,
    Owner,
}

impl Needs {
    fn allows(self, role: Role) -> bool {
        match self {
            Needs::Viewer => true,
            Needs::Operator => matches!(role, Role::Owner | Role::Operator),
            Needs::Owner => matches!(role, Role::Owner),
        }
    }

    /// Why a token whose role falls short is refused.
    fn refusal(self) -> &'static str {
        match self {
            Needs::Viewer | Needs::Operator => {
                "the token's role lets it read but not change anything"
            }
            Needs::Owner => "only a token with the owner role can do this",
        }
    }
}

/// What a request asks for, with the path's parts it names.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ask<'a> {
    Users,
    AddUser,
    User(&'a str),
    ChangeUser(&'a str),
    RemoveUser(&'a str),
    LockUser(&'a str),
    UnlockUser(&'a str),
    ResetUsage(&'a str),
    Password(&'a str),
    Key(&'a str),
    Groups,
    AddGroup,
    Group(&'a str),
    ChangeGroup(&'a str),
    RemoveGroup(&'a str),
    Firewall,
    AddRule,
    Rule(&'a str),
    ReplaceRule(&'a str),
    ChangeRule(&'a str),
    RemoveRule(&'a str),
    ApplyFirewall,
    DiscardFirewall,
    Sessions,
    EndSession(&'a str),
    Bans,
    Unban(&'a str),
    Blocks,
    AddBlock,
    Unblock(String),
    KeepBlock(String),
    Status,
    Settings,
    Audit,
}

impl Ask<'_> {
    fn needs(&self) -> Needs {
        match self {
            Ask::Users
            | Ask::User(_)
            | Ask::Groups
            | Ask::Group(_)
            | Ask::Firewall
            | Ask::Rule(_)
            | Ask::Sessions
            | Ask::Bans
            | Ask::Blocks
            | Ask::Status => Needs::Viewer,
            Ask::AddUser
            | Ask::ChangeUser(_)
            | Ask::RemoveUser(_)
            | Ask::LockUser(_)
            | Ask::UnlockUser(_)
            | Ask::ResetUsage(_)
            | Ask::Password(_)
            | Ask::Key(_)
            | Ask::AddGroup
            | Ask::ChangeGroup(_)
            | Ask::RemoveGroup(_)
            | Ask::AddRule
            | Ask::ReplaceRule(_)
            | Ask::ChangeRule(_)
            | Ask::RemoveRule(_)
            | Ask::ApplyFirewall
            | Ask::DiscardFirewall
            | Ask::EndSession(_)
            | Ask::Unban(_)
            | Ask::AddBlock
            | Ask::Unblock(_)
            | Ask::KeepBlock(_) => Needs::Operator,
            Ask::Settings | Ask::Audit => Needs::Owner,
        }
    }
}

/// What `method` asks for at `path`, the path's parts; none for a path or
/// method the API does not have.
fn ask_of<'a>(method: &str, path: &[&'a str]) -> Option<Ask<'a>> {
    Some(match (method, path) {
        ("GET", ["users"]) => Ask::Users,
        ("POST", ["users"]) => Ask::AddUser,
        ("GET", ["users", name]) => Ask::User(name),
        ("PATCH", ["users", name]) => Ask::ChangeUser(name),
        ("DELETE", ["users", name]) => Ask::RemoveUser(name),
        ("POST", ["users", name, "lock"]) => Ask::LockUser(name),
        ("POST", ["users", name, "unlock"]) => Ask::UnlockUser(name),
        ("POST", ["users", name, "reset-usage"]) => Ask::ResetUsage(name),
        ("POST", ["users", name, "password"]) => Ask::Password(name),
        ("POST", ["users", name, "key"]) => Ask::Key(name),
        ("GET", ["groups"]) => Ask::Groups,
        ("POST", ["groups"]) => Ask::AddGroup,
        ("GET", ["groups", name]) => Ask::Group(name),
        ("PATCH", ["groups", name]) => Ask::ChangeGroup(name),
        ("DELETE", ["groups", name]) => Ask::RemoveGroup(name),
        ("GET", ["firewall"]) => Ask::Firewall,
        ("POST", ["firewall", "rules"]) => Ask::AddRule,
        ("GET", ["firewall", "rules", id]) => Ask::Rule(id),
        ("PUT", ["firewall", "rules", id]) => Ask::ReplaceRule(id),
        ("PATCH", ["firewall", "rules", id]) => Ask::ChangeRule(id),
        ("DELETE", ["firewall", "rules", id]) => Ask::RemoveRule(id),
        ("POST", ["firewall", "apply"]) => Ask::ApplyFirewall,
        ("POST", ["firewall", "discard"]) => Ask::DiscardFirewall,
        ("GET", ["sessions"]) => Ask::Sessions,
        ("DELETE", ["sessions", id]) => Ask::EndSession(id),
        ("GET", ["bans"]) => Ask::Bans,
        ("DELETE", ["bans", address]) => Ask::Unban(address),
        ("GET", ["blocks"]) => Ask::Blocks,
        ("POST", ["blocks"]) => Ask::AddBlock,
        ("POST", ["blocks", network @ .., "keep"]) if !network.is_empty() => {
            Ask::KeepBlock(network.join("/"))
        }
        ("DELETE", ["blocks", network @ ..]) if !network.is_empty() => {
            Ask::Unblock(network.join("/"))
        }
        ("GET", ["status"]) => Ask::Status,
        ("GET", ["settings"]) => Ask::Settings,
        ("GET", ["audit"]) => Ask::Audit,
        (_method, _path) => return None,
    })
}

/// The methods `path` takes, for the Allow of a 405; none for a path the
/// API does not have.
fn methods_of(path: &[&str]) -> &'static [&'static str] {
    match path {
        ["users"] | ["groups"] | ["blocks"] => &["GET", "POST"],
        ["users", _name] | ["groups", _name] => &["GET", "PATCH", "DELETE"],
        [
            "users",
            _name,
            "lock" | "unlock" | "reset-usage" | "password" | "key",
        ] => &["POST"],
        ["firewall"] | ["sessions"] | ["bans"] | ["status"] | ["settings"] | ["audit"] => &["GET"],
        ["firewall", "rules"] | ["firewall", "apply" | "discard"] => &["POST"],
        ["firewall", "rules", _id] => &["GET", "PUT", "PATCH", "DELETE"],
        ["sessions", _] | ["bans", _] => &["DELETE"],
        ["blocks", network @ .., "keep"] if !network.is_empty() => &["POST", "DELETE"],
        ["blocks", _first, ..] => &["DELETE"],
        _other => &[],
    }
}

/// The `what` number `text` names in a path, or the 404 that says why it
/// names none.
fn path_id(text: &str, what: &str) -> Result<u64, Box<Response>> {
    text.parse::<u64>().map_err(|error| {
        Box::new(problem(
            StatusCode::NOT_FOUND,
            &format!("{text} is not a {what} number: {error}"),
        ))
    })
}

/// An answer of `code` with `body`, none for an empty one.
fn answer(code: StatusCode, body: Option<Value>) -> Response {
    Response::Api {
        code: code.as_u16(),
        body,
        problem: false,
        headers: Vec::new(),
    }
}

/// A 200 with `body`.
fn ok(body: Value) -> Response {
    answer(StatusCode::OK, Some(body))
}

/// A 204: done, with nothing to show.
fn done() -> Response {
    answer(StatusCode::NO_CONTENT, None)
}

/// A 201 for a resource made at `location`, a path after /api/v1, with
/// `body`.
fn created(location: &str, body: Value) -> Response {
    Response::Api {
        code: StatusCode::CREATED.as_u16(),
        body: Some(body),
        problem: false,
        headers: vec![("location".to_owned(), format!("{BASE}{location}"))],
    }
}

/// A problem detail of `code` saying `detail`, with `headers`.
fn problem_with(code: StatusCode, detail: &str, headers: Vec<(String, String)>) -> Response {
    Response::Api {
        code: code.as_u16(),
        body: Some(restapi::problem(code, detail)),
        problem: true,
        headers,
    }
}

/// A problem detail of `code` saying `detail`.
fn problem(code: StatusCode, detail: &str) -> Response {
    problem_with(code, detail, Vec::new())
}

/// The WWW-Authenticate header of a bearer challenge naming `error`.
fn challenge(error: &str, detail: &str) -> (String, String) {
    (
        "www-authenticate".to_owned(),
        restapi::challenge(Some(error), detail),
    )
}

/// The 401 for a token that is no token.
fn refused_token(detail: &str) -> Response {
    problem_with(
        StatusCode::UNAUTHORIZED,
        detail,
        vec![challenge("invalid_token", detail)],
    )
}

/// The 403 for a token whose role falls short of `needs`.
fn short_role(needs: Needs) -> Response {
    problem_with(
        StatusCode::FORBIDDEN,
        needs.refusal(),
        vec![challenge("insufficient_scope", needs.refusal())],
    )
}

/// The API answer for a page's response an endpoint did not expect: its
/// refusal, its failure, or the API's own answer, which passes through.
fn refusal(response: Response) -> Response {
    match response {
        api @ Response::Api { .. } => api,
        Response::Invalid { message } => problem(StatusCode::UNPROCESSABLE_ENTITY, &message),
        Response::Denied => problem(StatusCode::FORBIDDEN, "the panel refused the request"),
        Response::Error { message } => problem(StatusCode::INTERNAL_SERVER_ERROR, &message),
        other => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("the page replied with {other:?}"),
        ),
    }
}

/// `body` as the JSON an endpoint takes, or the 400 that says why not.
fn parse<T: DeserializeOwned>(body: &str) -> Result<T, Box<Response>> {
    serde_json::from_str(body).map_err(|error| {
        Box::new(problem(
            StatusCode::BAD_REQUEST,
            &format!("the body is not the JSON this endpoint takes: {error}"),
        ))
    })
}

/// `body` as the JSON an endpoint takes, where an empty body leaves every
/// field out.
fn parse_optional<T: DeserializeOwned + Default>(body: &str) -> Result<T, Box<Response>> {
    match body.trim().is_empty() {
        true => Ok(T::default()),
        false => parse(body),
    }
}

/// `value` as JSON.
fn to_json<T: serde::Serialize>(value: &T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|error| format!("an answer could not be written: {error}"))
}

/// The 404 for a VPN user `name` that does not exist.
fn no_user(name: &str) -> Response {
    problem(
        StatusCode::NOT_FOUND,
        &format!("there is no VPN user named {name}"),
    )
}

/// The 404 for a group `name` that does not exist.
fn no_group(name: &str) -> Response {
    problem(
        StatusCode::NOT_FOUND,
        &format!("there is no group named {name}"),
    )
}

/// The 404 for a firewall rule `id` that does not exist.
fn no_rule(id: u64) -> Response {
    problem(
        StatusCode::NOT_FOUND,
        &format!("there is no firewall rule numbered {id}"),
    )
}

/// A VPN user as the API shows one: the page's facts about them, by name.
fn user_json(
    user: &VpnUser,
    emails: &BTreeMap<String, Vec<String>>,
    links: &BTreeMap<String, u64>,
    vacations: &[(String, u64)],
) -> Value {
    let emails: Vec<&String> = emails.get(&user.name).into_iter().flatten().collect();
    let vacation = vacations
        .iter()
        .find(|(name, _until)| *name == user.name)
        .map(|(_name, until)| *until);
    json!({
        "name": user.name,
        "groups": user.groups,
        "locked": user.locked,
        "authenticator": user.otp,
        "emails": emails,
        "setup_link_expires": links.get(&user.name),
        "vacation_until": vacation,
    })
}

/// RFC 7396's merge of `patch` into `target`: each member of a patch
/// object replaces the target's, a null removes it, and anything but an
/// object replaces the target whole.
fn merge_patch(target: &mut Value, patch: &Value) {
    let Value::Object(members) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(serde_json::Map::new());
    }
    if let Value::Object(kept) = target {
        for (name, value) in members {
            match value {
                Value::Null => {
                    kept.remove(name);
                }
                value => merge_patch(kept.entry(name.clone()).or_insert(Value::Null), value),
            }
        }
    }
}

/// A new VPN user: their name, groups, password, generated when left out,
/// and email.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewUser {
    name: String,
    #[serde(default)]
    groups: Vec<String>,
    password: Option<String>,
    #[serde(default)]
    email: String,
}

/// A change to a VPN user: their groups, and their email, which an empty
/// one removes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserPatch {
    groups: Option<Vec<String>>,
    email: Option<String>,
}

/// A VPN user's new password; a generated one when left out.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPassword {
    password: Option<String>,
}

/// A group to make settings for.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewGroup {
    name: String,
}

/// A firewall rule to add to the draft, at position `at` counting from 0,
/// or at the end.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRule {
    rule: RuleForm,
    at: Option<usize>,
}

/// A change to a firewall rule in the draft: whether it is on, and its
/// position counting from 0.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulePatch {
    enabled: Option<bool>,
    position: Option<usize>,
}

/// An address or network to block, for `hours` or until lifted.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewBlock {
    network: String,
    hours: Option<u64>,
}

impl Service {
    /// Answers the REST API request `call`: refused when its token is no
    /// token, else run through a session that ends with it.
    pub(super) fn api_request(&mut self, call: &ApiCall<'_>, now: u64) -> Response {
        let Some(token) = self.api_tokens.check(call.token, now) else {
            return refused_token(
                "the token is not one the panel made, or it was removed or has expired",
            );
        };
        let (actor, role) = match &token.holder {
            Holder::Personal { admin } => match self.store.get(admin) {
                Some(account) => (format!("{admin} via token {}", token.name), account.role),
                None => return refused_token("the token's admin no longer exists"),
            },
            Holder::Service { role } => (format!("token {}", token.name), *role),
        };
        let from: IpAddr = match call.from.parse() {
            Ok(from) => from,
            Err(error) => {
                return problem(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("the client's address {} cannot be read: {error}", call.from),
                );
            }
        };
        let path: Vec<&str> = call
            .path
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        let Some(ask) = ask_of(call.method, &path) else {
            let methods = methods_of(&path);
            return match methods.is_empty() {
                true => problem(StatusCode::NOT_FOUND, "the API has no such path"),
                false => problem_with(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &format!("this path takes {}", methods.join(", ")),
                    vec![("allow".to_owned(), methods.join(", "))],
                ),
            };
        };
        let needs = ask.needs();
        if !needs.allows(role) {
            let detail = format!("{}: {} {}", needs.refusal(), call.method, call.path);
            let recorded = self.audit.record(
                now,
                &actor,
                &from.to_string(),
                "api.request",
                Outcome::Denied,
                &detail,
            );
            return match recorded {
                Ok(()) => short_role(needs),
                Err(error) => problem(StatusCode::INTERNAL_SERVER_ERROR, &error),
            };
        }
        let issued = match self.sessions.create_api(&actor, role, from, now) {
            Ok(issued) => issued,
            Err(error) => return problem(StatusCode::INTERNAL_SERVER_ERROR, &error),
        };
        let run = Run {
            session: issued.token,
            csrf: issued.csrf,
        };
        let answered = self.api_answer(&run, &ask, call, now);
        self.sessions.end(&run.session);
        match answered {
            Ok(response) => response,
            Err(error) => problem(StatusCode::INTERNAL_SERVER_ERROR, &error),
        }
    }

    /// The page's response to `request`; for a change this server takes
    /// none of now, the 503 that says why, which [`refusal`] passes on.
    fn page(&mut self, request: Request, now: u64) -> Response {
        if request.changes()
            && let Some(reason) = self.refusing_changes(now)
        {
            return problem(StatusCode::SERVICE_UNAVAILABLE, &reason);
        }
        self.answer(request, now)
    }

    /// The page's response to `request`, a change: a 204 when it is done.
    fn page_done(&mut self, request: Request, now: u64) -> Response {
        match self.page(request, now) {
            Response::Done => done(),
            other => refusal(other),
        }
    }

    /// The answer to `ask`, run as `run`.
    fn api_answer(
        &mut self,
        run: &Run,
        ask: &Ask<'_>,
        call: &ApiCall<'_>,
        now: u64,
    ) -> Result<Response, String> {
        let body = call.body;
        let session = run.session.clone();
        let csrf = run.csrf.clone();
        match ask {
            Ask::Users => self.api_users(run, now),
            Ask::AddUser => self.api_add_user(run, body, now),
            Ask::User(name) => self.api_user(run, name, now),
            Ask::ChangeUser(name) => self.api_change_user(run, name, body, now),
            Ask::RemoveUser(name) => {
                let change = UserChange::Remove {
                    name: (*name).to_owned(),
                };
                self.api_user_change(run, name, change, now)
            }
            Ask::LockUser(name) => {
                let change = UserChange::Lock {
                    name: (*name).to_owned(),
                };
                self.api_user_change(run, name, change, now)
            }
            Ask::UnlockUser(name) => {
                let change = UserChange::Unlock {
                    name: (*name).to_owned(),
                };
                self.api_user_change(run, name, change, now)
            }
            Ask::ResetUsage(name) => {
                let change = UserChange::ResetUsage {
                    name: (*name).to_owned(),
                };
                self.api_user_change(run, name, change, now)
            }
            Ask::Password(name) => {
                let new: NewPassword = match parse_optional(body) {
                    Ok(new) => new,
                    Err(refused) => return Ok(*refused),
                };
                let change = UserChange::SetPassword {
                    name: (*name).to_owned(),
                    password: new.password,
                };
                self.api_user_change(run, name, change, now)
            }
            Ask::Key(name) => {
                let change = UserChange::ResetOtp {
                    name: (*name).to_owned(),
                };
                self.api_user_change(run, name, change, now)
            }
            Ask::Groups => self.api_groups(run, now),
            Ask::AddGroup => self.api_add_group(run, body, now),
            Ask::Group(name) => self.api_group(run, name, now),
            Ask::ChangeGroup(name) => self.api_change_group(run, name, body, now),
            Ask::RemoveGroup(name) => self.api_remove_group(run, name, now),
            Ask::Firewall => self.api_firewall(run, now),
            Ask::AddRule => self.api_add_rule(run, body, now),
            Ask::Rule(id) => match path_id(id, "rule") {
                Ok(id) => self.api_rule(id),
                Err(refused) => Ok(*refused),
            },
            Ask::ReplaceRule(id) => {
                let id = match path_id(id, "rule") {
                    Ok(id) => id,
                    Err(refused) => return Ok(*refused),
                };
                let rule: RuleForm = match parse(body) {
                    Ok(rule) => rule,
                    Err(refused) => return Ok(*refused),
                };
                let edit = FirewallEdit::UpdateRule { id, rule };
                self.api_rule_edits(run, id, vec![edit], now)
            }
            Ask::ChangeRule(id) => {
                let id = match path_id(id, "rule") {
                    Ok(id) => id,
                    Err(refused) => return Ok(*refused),
                };
                let patch: RulePatch = match parse(body) {
                    Ok(patch) => patch,
                    Err(refused) => return Ok(*refused),
                };
                let mut edits = Vec::new();
                if let Some(on) = patch.enabled {
                    edits.push(FirewallEdit::SetRuleOn { id, on });
                }
                if let Some(to) = patch.position {
                    edits.push(FirewallEdit::MoveRule { id, to });
                }
                self.api_rule_edits(run, id, edits, now)
            }
            Ask::RemoveRule(id) => match path_id(id, "rule") {
                Ok(id) => self.api_remove_rule(run, id, now),
                Err(refused) => Ok(*refused),
            },
            Ask::ApplyFirewall => Ok(self.page_done(Request::ApplyFirewall { session, csrf }, now)),
            Ask::DiscardFirewall => {
                Ok(self.page_done(Request::DiscardFirewall { session, csrf }, now))
            }
            Ask::Sessions => Ok(match self.page(Request::ListSessions { session }, now) {
                Response::Sessions { sessions, .. } => ok(json!({ "sessions": sessions })),
                other => refusal(other),
            }),
            Ask::EndSession(id) => match path_id(id, "session") {
                Ok(id) => self.api_end_session(run, id, now),
                Err(refused) => Ok(*refused),
            },
            Ask::Bans => Ok(match self.page(Request::ListBans { session }, now) {
                Response::Bans { banned, points, .. } => {
                    ok(json!({ "banned": banned, "points": points }))
                }
                other => refusal(other),
            }),
            Ask::Unban(address) => {
                let request = Request::Unban {
                    session,
                    csrf,
                    address: (*address).to_owned(),
                };
                Ok(self.page_done(request, now))
            }
            Ask::Blocks => Ok(match self.page(Request::ListBans { session }, now) {
                Response::Bans { blocks, .. } => ok(json!({ "blocks": blocks })),
                other => refusal(other),
            }),
            Ask::AddBlock => self.api_add_block(run, body, now),
            Ask::Unblock(network) => {
                let request = Request::Unblock {
                    session,
                    csrf,
                    network: network.clone(),
                };
                Ok(self.page_done(request, now))
            }
            Ask::KeepBlock(network) => {
                let request = Request::KeepBlock {
                    session,
                    csrf,
                    network: network.clone(),
                };
                Ok(self.page_done(request, now))
            }
            Ask::Status => Ok(match self.page(Request::ServerStatus { session }, now) {
                Response::Server { server } => ok(to_json(&server)?),
                other => refusal(other),
            }),
            Ask::Settings => Ok(match self.page(Request::ServerSettings { session }, now) {
                Response::ServerSettings {
                    settings,
                    servers,
                    restart,
                    ..
                } => ok(json!({
                    "settings": settings,
                    "servers": servers,
                    "restart": restart,
                })),
                other => refusal(other),
            }),
            Ask::Audit => self.api_audit(run, call.params, now),
        }
    }

    /// The VPN users, with whether the VPN asks for codes and whether a
    /// RADIUS server checks the passwords.
    fn api_users(&mut self, run: &Run, now: u64) -> Result<Response, String> {
        let request = Request::ListVpnUsers {
            session: run.session.clone(),
        };
        Ok(match self.page(request, now) {
            Response::VpnUsers {
                users,
                codes,
                radius,
                emails,
                links,
                vacations,
                ..
            } => {
                let users: Vec<Value> = users
                    .iter()
                    .map(|user| user_json(user, &emails, &links, &vacations))
                    .collect();
                ok(json!({
                    "users": users,
                    "codes": codes,
                    "radius": radius,
                }))
            }
            other => refusal(other),
        })
    }

    /// The VPN user `name`.
    fn api_user(&mut self, run: &Run, name: &str, now: u64) -> Result<Response, String> {
        let request = Request::ListVpnUsers {
            session: run.session.clone(),
        };
        Ok(match self.page(request, now) {
            Response::VpnUsers {
                users,
                emails,
                links,
                vacations,
                ..
            } => match users.iter().find(|user| user.name == name) {
                Some(user) => ok(user_json(user, &emails, &links, &vacations)),
                None => no_user(name),
            },
            other => refusal(other),
        })
    }

    /// Whether the VPN user `name` exists.
    fn api_user_exists(&mut self, name: &str) -> Result<bool, String> {
        Ok(self.users.list()?.iter().any(|user| user.name == name))
    }

    /// Adds the VPN user the body describes; the onboarding kit, which
    /// shows the password and authenticator key this once.
    fn api_add_user(&mut self, run: &Run, body: &str, now: u64) -> Result<Response, String> {
        let new: NewUser = match parse(body) {
            Ok(new) => new,
            Err(refused) => return Ok(*refused),
        };
        if self.api_user_exists(&new.name)? {
            return Ok(problem(
                StatusCode::CONFLICT,
                &format!("there is a VPN user named {} already", new.name),
            ));
        }
        let location = format!("/users/{}", new.name);
        let name = new.name.clone();
        let request = Request::ChangeVpnUser {
            session: run.session.clone(),
            csrf: run.csrf.clone(),
            change: UserChange::Add {
                name: new.name,
                groups: new.groups.join(","),
                password: new.password,
                email: new.email,
            },
        };
        Ok(match self.page(request, now) {
            Response::Kit { kit, .. } => created(&location, to_json(&*kit)?),
            Response::Done => created(&location, json!({ "user": name })),
            other => refusal(other),
        })
    }

    /// Changes the VPN user `name`'s groups, then their email, as the body
    /// gives them; the user as they are then.
    fn api_change_user(
        &mut self,
        run: &Run,
        name: &str,
        body: &str,
        now: u64,
    ) -> Result<Response, String> {
        let patch: UserPatch = match parse(body) {
            Ok(patch) => patch,
            Err(refused) => return Ok(*refused),
        };
        if !self.api_user_exists(name)? {
            return Ok(no_user(name));
        }
        let mut changes = Vec::new();
        if let Some(groups) = patch.groups {
            changes.push(UserChange::SetGroups {
                name: name.to_owned(),
                groups: groups.join(","),
            });
        }
        if let Some(email) = patch.email {
            changes.push(UserChange::SetEmail {
                name: name.to_owned(),
                email,
            });
        }
        for change in changes {
            let request = Request::ChangeVpnUser {
                session: run.session.clone(),
                csrf: run.csrf.clone(),
                change,
            };
            match self.page(request, now) {
                Response::Done | Response::Kit { .. } => {}
                other => return Ok(refusal(other)),
            }
        }
        self.api_user(run, name, now)
    }

    /// Makes `change` to the VPN user `name`: the kit it gives, or a 204.
    fn api_user_change(
        &mut self,
        run: &Run,
        name: &str,
        change: UserChange,
        now: u64,
    ) -> Result<Response, String> {
        if !self.api_user_exists(name)? {
            return Ok(no_user(name));
        }
        let request = Request::ChangeVpnUser {
            session: run.session.clone(),
            csrf: run.csrf.clone(),
            change,
        };
        Ok(match self.page(request, now) {
            Response::Kit { kit, .. } => ok(to_json(&*kit)?),
            Response::Done => done(),
            other => refusal(other),
        })
    }

    /// The groups, or the page's refusal.
    fn api_group_list(&mut self, run: &Run, now: u64) -> Result<Vec<Group>, Box<Response>> {
        let request = Request::ListGroups {
            session: run.session.clone(),
        };
        match self.page(request, now) {
            Response::Groups { groups, .. } => Ok(groups),
            other => Err(Box::new(refusal(other))),
        }
    }

    /// The groups the password file names or that have settings, with
    /// their members and own settings.
    fn api_groups(&mut self, run: &Run, now: u64) -> Result<Response, String> {
        Ok(match self.api_group_list(run, now) {
            Ok(groups) => ok(json!({ "groups": groups })),
            Err(refused) => *refused,
        })
    }

    /// The group `name`.
    fn api_group(&mut self, run: &Run, name: &str, now: u64) -> Result<Response, String> {
        Ok(match self.api_group_list(run, now) {
            Ok(groups) => match groups.iter().find(|group| group.name == name) {
                Some(group) => ok(to_json(group)?),
                None => no_group(name),
            },
            Err(refused) => *refused,
        })
    }

    /// The group `name`'s own settings, none when it has no settings file,
    /// or the page's refusal.
    fn api_own_settings(
        &mut self,
        run: &Run,
        name: &str,
        now: u64,
    ) -> Result<Option<Overrides>, Box<Response>> {
        let request = Request::GetOverrides {
            session: run.session.clone(),
            owner: Owner::Group,
            name: name.to_owned(),
        };
        match self.page(request, now) {
            Response::Overrides { own, .. } => Ok(own.map(|own| *own)),
            other => Err(Box::new(refusal(other))),
        }
    }

    /// Saves `settings` as the group `name`'s, or removes its settings file
    /// when none: a 204, or the page's refusal.
    fn api_set_settings(
        &mut self,
        run: &Run,
        name: &str,
        settings: Option<OverridesForm>,
        now: u64,
    ) -> Response {
        let request = Request::SetOverrides {
            session: run.session.clone(),
            csrf: run.csrf.clone(),
            owner: Owner::Group,
            name: name.to_owned(),
            form: settings,
            section: None,
        };
        self.page_done(request, now)
    }

    /// Makes a settings file for the group the body names, with nothing set
    /// yet, as the Groups page does; a group that has one is refused.
    fn api_add_group(&mut self, run: &Run, body: &str, now: u64) -> Result<Response, String> {
        let new: NewGroup = match parse(body) {
            Ok(new) => new,
            Err(refused) => return Ok(*refused),
        };
        let name = new.name.trim().to_owned();
        match self.api_own_settings(run, &name, now) {
            Ok(Some(_settings)) => {
                return Ok(problem(
                    StatusCode::CONFLICT,
                    &format!("the group {name} has settings already"),
                ));
            }
            Ok(None) => {}
            Err(refused) => return Ok(*refused),
        }
        let saved = self.api_set_settings(run, &name, Some(OverridesForm::default()), now);
        if !is_done(&saved) {
            return Ok(saved);
        }
        Ok(match self.api_group_list(run, now) {
            Ok(groups) => match groups.into_iter().find(|group| group.name == name) {
                Some(group) => created(&format!("/groups/{name}"), to_json(&group)?),
                None => {
                    return Err(format!(
                        "the group {name} has settings now, but the groups do not list it"
                    ));
                }
            },
            Err(refused) => *refused,
        })
    }

    /// Merges the body (RFC 7396) into the group `name`'s own settings and
    /// saves them through the Groups page's checks; the group as it is then.
    fn api_change_group(
        &mut self,
        run: &Run,
        name: &str,
        body: &str,
        now: u64,
    ) -> Result<Response, String> {
        let patch: Value = match parse(body) {
            Ok(patch) => patch,
            Err(refused) => return Ok(*refused),
        };
        if !patch.is_object() {
            return Ok(problem(
                StatusCode::BAD_REQUEST,
                "the body is a JSON object of the settings to change",
            ));
        }
        match self.api_group_list(run, now) {
            Ok(groups) if groups.iter().any(|group| group.name == name) => {}
            Ok(_others) => return Ok(no_group(name)),
            Err(refused) => return Ok(*refused),
        }
        let own = match self.api_own_settings(run, name, now) {
            Ok(Some(own)) => own,
            Ok(None) => Overrides::default(),
            Err(refused) => return Ok(*refused),
        };
        let mut settings = to_json(&own)?;
        merge_patch(&mut settings, &patch);
        if let Value::Object(members) = &mut settings {
            for list in ["routes", "dns"] {
                members
                    .entry(list)
                    .or_insert_with(|| Value::Array(Vec::new()));
            }
        }
        let merged: Overrides = match serde_json::from_value(settings) {
            Ok(merged) => merged,
            Err(error) => {
                return Ok(problem(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &format!("the settings are not ones a group takes: {error}"),
                ));
            }
        };
        let saved = self.api_set_settings(run, name, Some(merged.form()), now);
        if !is_done(&saved) {
            return Ok(saved);
        }
        self.api_group(run, name, now)
    }

    /// Removes the group `name`'s settings file. A group VPN users still
    /// name stays, with the settings it inherits.
    fn api_remove_group(&mut self, run: &Run, name: &str, now: u64) -> Result<Response, String> {
        match self.api_own_settings(run, name, now) {
            Ok(Some(_settings)) => {}
            Ok(None) => {
                return Ok(problem(
                    StatusCode::NOT_FOUND,
                    &format!("the group {name} has no settings"),
                ));
            }
            Err(refused) => return Ok(*refused),
        }
        Ok(self.api_set_settings(run, name, None, now))
    }

    /// The applied firewall policy, its draft, the draft's changes and each
    /// rule's hit count.
    fn api_firewall(&mut self, run: &Run, now: u64) -> Result<Response, String> {
        let request = Request::Firewall {
            session: run.session.clone(),
        };
        Ok(match self.page(request, now) {
            Response::Firewall { view } => ok(json!({
                "applied": view.applied,
                "draft": view.draft,
                "changes": view.changes,
                "counts": view.counts,
                "applied_by": view.applied_by,
                "applied_at": view.applied_at,
            })),
            other => refusal(other),
        })
    }

    /// The rules as the draft has them, or the applied policy's while there
    /// is no draft.
    fn api_rules(&self) -> Vec<PolicyRule> {
        match self.firewall_policy.draft() {
            Some(draft) => draft.rules.clone(),
            None => self.firewall_policy.applied().rules.clone(),
        }
    }

    /// The rule `id` as the draft has it, or the applied policy while there
    /// is no draft.
    fn api_rule(&self, id: u64) -> Result<Response, String> {
        Ok(
            match self.api_rules().into_iter().find(|rule| rule.id == id) {
                Some(rule) => ok(to_json(&rule)?),
                None => no_rule(id),
            },
        )
    }

    /// Adds the rule the body gives to the draft; the rule as added.
    fn api_add_rule(&mut self, run: &Run, body: &str, now: u64) -> Result<Response, String> {
        let new: NewRule = match parse(body) {
            Ok(new) => new,
            Err(refused) => return Ok(*refused),
        };
        let before: BTreeSet<u64> = self.api_rules().iter().map(|rule| rule.id).collect();
        let request = Request::EditFirewall {
            session: run.session.clone(),
            csrf: run.csrf.clone(),
            edit: FirewallEdit::AddRule {
                at: new.at,
                rule: new.rule,
            },
        };
        let added = self.page_done(request, now);
        if !is_done(&added) {
            return Ok(added);
        }
        match self
            .api_rules()
            .into_iter()
            .find(|rule| !before.contains(&rule.id))
        {
            Some(rule) => Ok(created(
                &format!("/firewall/rules/{}", rule.id),
                to_json(&rule)?,
            )),
            None => Err("the rule was added, but the draft does not show it".to_owned()),
        }
    }

    /// Makes `edits` to the rule `id` in the draft, in turn; the rule as it
    /// is then.
    fn api_rule_edits(
        &mut self,
        run: &Run,
        id: u64,
        edits: Vec<FirewallEdit>,
        now: u64,
    ) -> Result<Response, String> {
        if !self.api_rules().iter().any(|rule| rule.id == id) {
            return Ok(no_rule(id));
        }
        for edit in edits {
            let request = Request::EditFirewall {
                session: run.session.clone(),
                csrf: run.csrf.clone(),
                edit,
            };
            let edited = self.page_done(request, now);
            if !is_done(&edited) {
                return Ok(edited);
            }
        }
        self.api_rule(id)
    }

    /// Removes the rule `id` from the draft.
    fn api_remove_rule(&mut self, run: &Run, id: u64, now: u64) -> Result<Response, String> {
        if !self.api_rules().iter().any(|rule| rule.id == id) {
            return Ok(no_rule(id));
        }
        let request = Request::EditFirewall {
            session: run.session.clone(),
            csrf: run.csrf.clone(),
            edit: FirewallEdit::RemoveRule { id },
        };
        Ok(self.page_done(request, now))
    }

    /// Ends the VPN session `id`, whose client must sign in again.
    fn api_end_session(&mut self, run: &Run, id: u64, now: u64) -> Result<Response, String> {
        if !self
            .control
            .sessions()?
            .iter()
            .any(|session| session.id == id)
        {
            return Ok(problem(
                StatusCode::NOT_FOUND,
                &format!("there is no VPN session numbered {id}"),
            ));
        }
        let request = Request::EndSession {
            session: run.session.clone(),
            csrf: run.csrf.clone(),
            id,
        };
        Ok(self.page_done(request, now))
    }

    /// Blocks the address or network the body gives at the firewall; the
    /// block as the blocklist keeps it.
    fn api_add_block(&mut self, run: &Run, body: &str, now: u64) -> Result<Response, String> {
        let new: NewBlock = match parse(body) {
            Ok(new) => new,
            Err(refused) => return Ok(*refused),
        };
        let network = match Network::parse(new.network.trim()) {
            Ok(network) => network.to_string(),
            Err(message) => return Ok(problem(StatusCode::UNPROCESSABLE_ENTITY, &message)),
        };
        let request = Request::Block {
            session: run.session.clone(),
            csrf: run.csrf.clone(),
            network: network.clone(),
            hours: new.hours,
            refusal: None,
        };
        let blocked = self.page_done(request, now);
        if !is_done(&blocked) {
            return Ok(blocked);
        }
        match self
            .blocklist
            .active(now)
            .find(|block| block.network == network)
        {
            Some(block) => Ok(created(&format!("/blocks/{network}"), to_json(block)?)),
            None => Err(format!(
                "{network} was blocked, but the blocklist does not show it"
            )),
        }
    }

    /// A page of the audit log's lines the parameters' filter matches,
    /// newest first, with the `before` that reads on from it: `count` lines
    /// at most, and as many as one message holds.
    fn api_audit(
        &mut self,
        run: &Run,
        params: &[(String, String)],
        now: u64,
    ) -> Result<Response, String> {
        let mut filter = Filter::default();
        let mut before = None;
        let mut count = usize::MAX;
        for (name, value) in params {
            let read = match name.as_str() {
                "before" => match value.parse::<u64>() {
                    Ok(at) => {
                        before = Some(at);
                        Ok(())
                    }
                    Err(error) => Err(format!("before is a position a page gave: {error}")),
                },
                "count" => match value.parse::<usize>() {
                    Ok(0) => Err("count is 1 or more".to_owned()),
                    Ok(lines) => {
                        count = lines;
                        Ok(())
                    }
                    Err(error) => Err(format!("count is a number of lines: {error}")),
                },
                "text" => {
                    filter.text = value.clone();
                    Ok(())
                }
                "actor" => {
                    filter.actor = Some(value.clone());
                    Ok(())
                }
                "action" => {
                    filter.action = Some(value.clone());
                    Ok(())
                }
                "result" => match value.as_str() {
                    "allowed" => {
                        filter.result = Some(Outcome::Allowed);
                        Ok(())
                    }
                    "denied" => {
                        filter.result = Some(Outcome::Denied);
                        Ok(())
                    }
                    other => Err(format!("result is allowed or denied, not {other}")),
                },
                "from" => {
                    filter.from = Some(value.clone());
                    Ok(())
                }
                "to" => {
                    filter.to = Some(value.clone());
                    Ok(())
                }
                other => Err(format!("the audit log takes no parameter named {other}")),
            };
            if let Err(message) = read {
                return Ok(problem(StatusCode::BAD_REQUEST, &message));
            }
        }
        Ok(
            match self.list_audit(&run.session, before, count, &filter, false, now)? {
                Response::Audit { records, older, .. } => {
                    ok(json!({ "records": records, "older": older }))
                }
                other => refusal(other),
            },
        )
    }
}

/// Whether `answer` is the 204 of a change that was made.
fn is_done(answer: &Response) -> bool {
    matches!(answer, Response::Api { code: 204, .. })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_method_a_path_takes_is_routed_and_no_other() {
        let paths: [&[&str]; 20] = [
            &["users"],
            &["users", "alex"],
            &["users", "alex", "lock"],
            &["users", "alex", "password"],
            &["groups"],
            &["groups", "staff"],
            &["firewall"],
            &["firewall", "rules"],
            &["firewall", "rules", "7"],
            &["firewall", "apply"],
            &["sessions"],
            &["sessions", "12"],
            &["bans"],
            &["bans", "192.0.2.1"],
            &["blocks"],
            &["blocks", "10.0.0.0", "8"],
            &["blocks", "10.0.0.0", "8", "keep"],
            &["status"],
            &["settings"],
            &["audit"],
        ];
        for path in paths {
            let methods = methods_of(path);
            assert!(!methods.is_empty(), "{path:?}");
            for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
                assert_eq!(
                    ask_of(method, path).is_some(),
                    methods.contains(&method),
                    "{method} {path:?}"
                );
            }
        }
        assert_eq!(
            ask_of("DELETE", &["blocks", "10.0.0.0", "8"]),
            Some(Ask::Unblock("10.0.0.0/8".to_owned()))
        );
        assert_eq!(
            ask_of("POST", &["blocks", "fd00::", "64", "keep"]),
            Some(Ask::KeepBlock("fd00::/64".to_owned()))
        );
        assert!(methods_of(&["admins"]).is_empty());
        assert_eq!(ask_of("GET", &["users", "alex", "lock"]), None);
    }

    #[test]
    fn a_path_number_that_is_none_is_a_404_saying_why() {
        assert_eq!(path_id("7", "rule"), Ok(7));
        let Err(refused) = path_id("seven", "rule") else {
            panic!("seven was read as a number");
        };
        let Response::Api { code, body, .. } = *refused else {
            panic!("not an API answer");
        };
        assert_eq!(code, 404);
        let detail = body.unwrap()["detail"].as_str().unwrap().to_owned();
        assert!(detail.starts_with("seven is not a rule number"), "{detail}");
    }

    #[test]
    fn roles_reach_what_they_may() {
        assert!(Needs::Viewer.allows(Role::Viewer));
        assert!(!Needs::Operator.allows(Role::Viewer));
        assert!(Needs::Operator.allows(Role::Operator));
        assert!(!Needs::Owner.allows(Role::Operator));
        assert!(Needs::Owner.allows(Role::Owner));
        assert_eq!(Ask::Audit.needs(), Needs::Owner);
        assert_eq!(Ask::Sessions.needs(), Needs::Viewer);
        assert_eq!(Ask::EndSession("3").needs(), Needs::Operator);
    }

    #[test]
    fn a_merge_patch_replaces_removes_and_adds_members() {
        let mut target = json!({
            "routes": ["10.0.0.0/8"],
            "download": 125000,
            "extra": { "mtu": ["1400"], "dpd": ["60"] },
        });
        merge_patch(
            &mut target,
            &json!({
                "routes": ["192.168.0.0/16"],
                "download": null,
                "extra": { "dpd": null, "keepalive": ["30"] },
            }),
        );
        assert_eq!(
            target,
            json!({
                "routes": ["192.168.0.0/16"],
                "extra": { "mtu": ["1400"], "keepalive": ["30"] },
            })
        );
    }

    #[test]
    fn problems_are_marked_and_carry_their_headers() {
        let Response::Api {
            code,
            body,
            problem: is_problem,
            headers,
        } = problem_with(
            StatusCode::METHOD_NOT_ALLOWED,
            "this path takes GET",
            vec![("allow".to_owned(), "GET".to_owned())],
        )
        else {
            panic!("not an API answer");
        };
        assert_eq!(code, 405);
        assert!(is_problem);
        assert_eq!(
            body,
            Some(json!({
                "type": "about:blank",
                "title": "Method Not Allowed",
                "status": 405,
                "detail": "this path takes GET",
            }))
        );
        assert_eq!(headers, vec![("allow".to_owned(), "GET".to_owned())]);
    }
}
