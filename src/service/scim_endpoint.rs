//! The user portal's SCIM 2.0 endpoint as the helper serves it: each
//! directory's users and groups, kept apart from other directories', and
//! applied to the VPN users through the calls the pages use.

use super::setup::{Mail, SETUP_LINK};
use super::slow::{Slow, Step, Work};
use super::*;
use crate::protocol::{
    PullView, ScimDirectoriesView, ScimDirectoryView, ScimRefusedView, ScimUserView,
    ScimWaitingView, ShownToken,
};
use crate::scim::{self, GroupFields, ScimError};
use crate::scimdirs::{
    AfterRemoval, Clash, Group as ScimGroup, Mapping, Pending, Refused, User as ScimUser,
};
use serde_json::{Value, json};

/// The refusal for an admin who is not an owner in the Directories section.
const SCIM_OWNERS: &str = "only owners can manage the SCIM directories";

/// Where the endpoint is on the portal's port.
const BASE: &str = "/scim/v2";

/// What a SCIM request returns: a status and a body, or a SCIM error.
type Answer = Result<(u16, Value), ScimError>;

/// The reply a SCIM request gets.
fn reply(answer: Answer) -> Response {
    match answer {
        Ok((code, body)) => Response::Scim {
            code,
            body: match body {
                Value::Null => String::new(),
                body => body.to_string(),
            },
        },
        Err(error) => Response::Scim {
            code: error.status,
            body: error.body().to_string(),
        },
    }
}

/// The step that replies with `response` once the setup links in `mails`
/// are emailed for `admin` from `from`, or at once when there are none.
fn mailing_step(
    response: Response,
    mails: Vec<Mail>,
    admin: String,
    from: String,
    now: u64,
) -> Step {
    if mails.is_empty() {
        return Step::Ready(response);
    }
    Step::Slow(Work {
        slow: Slow::Scim {
            reply: response,
            mails,
        },
        admin,
        from,
        now,
    })
}

/// `value` as a SCIM error when it is an error of ocpanel's own.
fn internal(error: String) -> ScimError {
    ScimError {
        status: 500,
        scim_type: None,
        detail: error,
    }
}

/// The parameter `name` of `params`, compared without case.
fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(key, _value)| key.eq_ignore_ascii_case(name))
        .map(|(_key, value)| value.as_str())
}

/// The whole number in the parameter `name`, none when absent.
fn number(params: &[(String, String)], name: &str) -> Result<Option<usize>, ScimError> {
    match param(params, name) {
        None => Ok(None),
        Some(text) => text
            .parse()
            .map(Some)
            .map_err(|error| ScimError::invalid_value(format!("{name} is not a number: {error}"))),
    }
}

/// The JSON of a body, or an error naming why it is not JSON.
fn parse(body: &str) -> Result<Value, ScimError> {
    serde_json::from_str(body)
        .map_err(|error| ScimError::invalid_value(format!("the body is not JSON: {error}")))
}

/// A resource's meta attribute.
fn meta(kind: &str, id: &str, created: u64, modified: u64) -> Value {
    json!({
        "resourceType": kind,
        "created": crate::clock::rfc3339(created),
        "lastModified": crate::clock::rfc3339(modified),
        "location": format!("{BASE}/{kind}s/{id}"),
    })
}

/// The user `id` as SCIM shows it, with the groups `groups` that list it,
/// each by id and name. Absent attributes are left out, not sent as null.
fn user_json(id: &str, user: &ScimUser, groups: &[(String, String)]) -> Value {
    let fields = &user.fields;
    let mut body = json!({
        "schemas": [scim::USER_SCHEMA],
        "id": id,
        "userName": fields.user_name,
        "active": fields.active,
        "meta": meta("User", id, user.created, user.modified),
    });
    if let Some(external) = &fields.external_id {
        body["externalId"] = json!(external);
    }
    if let Some(name) = &fields.display_name {
        body["displayName"] = json!(name);
    }
    let mut name = serde_json::Map::new();
    if let Some(given) = &fields.given_name {
        name.insert("givenName".to_owned(), json!(given));
    }
    if let Some(family) = &fields.family_name {
        name.insert("familyName".to_owned(), json!(family));
    }
    if !name.is_empty() {
        body["name"] = Value::Object(name);
    }
    if !fields.emails.is_empty() {
        body["emails"] = Value::Array(
            fields
                .emails
                .iter()
                .map(|email| {
                    let mut item = json!({"value": email.value, "primary": email.primary});
                    if let Some(kind) = &email.kind {
                        item["type"] = json!(kind);
                    }
                    item
                })
                .collect(),
        );
    }
    if !groups.is_empty() {
        body["groups"] = Value::Array(
            groups
                .iter()
                .map(|(id, name)| json!({"value": id, "display": name}))
                .collect(),
        );
    }
    body
}

/// The group `id` as SCIM shows it, with its members unless `members` is
/// off, as excludedAttributes=members requests.
fn group_json(id: &str, group: &ScimGroup, members: bool) -> Value {
    let mut body = json!({
        "schemas": [scim::GROUP_SCHEMA],
        "id": id,
        "displayName": group.fields.display_name,
        "meta": meta("Group", id, group.created, group.modified),
    });
    if let Some(external) = &group.fields.external_id {
        body["externalId"] = json!(external);
    }
    if members {
        body["members"] = Value::Array(
            group
                .fields
                .members
                .iter()
                .map(|member| json!({"value": member}))
                .collect(),
        );
    }
    body
}

/// What the endpoint supports, as RFC 7643 section 5 describes it.
fn service_provider_config() -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "patch": {"supported": true},
        "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
        "filter": {"supported": true, "maxResults": i32::MAX},
        "changePassword": {"supported": false},
        "sort": {"supported": false},
        "etag": {"supported": false},
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "Bearer token",
            "description": "The token the panel gave the directory",
            "primary": true
        }],
    })
}

/// The resource types the endpoint serves.
fn resource_types() -> Value {
    let types = vec![
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": "User", "name": "User", "endpoint": "/Users", "schema": scim::USER_SCHEMA,
            "schemaExtensions": [{"schema": scim::ENTERPRISE_USER, "required": false}]
        }),
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": scim::GROUP_SCHEMA
        }),
    ];
    let total = types.len();
    scim::list_body(total, 1, types)
}

/// The schemas of the attributes the endpoint keeps.
fn schemas() -> Value {
    let attribute = |name: &str, kind: &str, unique: &str| {
        json!({"name": name, "type": kind, "multiValued": false, "required": name == "userName" || name == "displayName",
               "caseExact": name == "externalId" || name == "id", "mutability": "readWrite",
               "returned": "default", "uniqueness": unique})
    };
    let schemas = vec![
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
            "id": scim::USER_SCHEMA, "name": "User",
            "attributes": [
                attribute("userName", "string", "server"),
                attribute("externalId", "string", "none"),
                attribute("displayName", "string", "none"),
                attribute("active", "boolean", "none"),
            ]
        }),
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
            "id": scim::GROUP_SCHEMA, "name": "Group",
            "attributes": [
                attribute("displayName", "string", "server"),
                attribute("externalId", "string", "none"),
            ]
        }),
    ];
    let total = schemas.len();
    scim::list_body(total, 1, schemas)
}

impl Service {
    /// Whether `token` names a directory.
    pub(super) fn scim_token_valid(&self, token: &str) -> Response {
        Response::ScimTokenValid {
            valid: self.scim.directory_of(token).is_some(),
        }
    }

    /// Begins a SCIM request with `token`, `method` on `path` under
    /// /scim/v2, `params` and `body`, at `now`: its reply, or the setup
    /// links of the VPN users it added to email first. A change waits for a
    /// server that takes changes, with 503 so the directory tries again.
    pub(super) fn begin_scim(
        &mut self,
        token: &str,
        method: &str,
        path: &str,
        params: &[(String, String)],
        body: &str,
        now: u64,
    ) -> Result<Step, String> {
        let Some(directory) = self.scim.directory_of(token) else {
            return Ok(Step::Ready(reply(Err(ScimError {
                status: 401,
                scim_type: None,
                detail: "the bearer token names no directory".to_owned(),
            }))));
        };
        let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
        if method != "GET"
            && let Some(why) = self.refusing_changes(now)
        {
            return Ok(Step::Ready(reply(Err(ScimError {
                status: 503,
                scim_type: None,
                detail: format!("this server takes no changes now: {why}"),
            }))));
        }
        if method != "GET" {
            let adds = usize::from(method == "POST" && matches!(segments.as_slice(), ["Users"]));
            let making = self.scim_users_to_make(directory)? + adds;
            self.reserve_new_vpn_passwords(making)?;
        }
        let mut mails = Vec::new();
        let answer = match (method, segments.as_slice()) {
            ("GET", ["ServiceProviderConfig"]) => Ok((200, service_provider_config())),
            ("GET", ["ResourceTypes"]) => Ok((200, resource_types())),
            ("GET", ["Schemas"]) => Ok((200, schemas())),
            ("GET", ["Users"]) => self.scim_list_users(directory, params),
            ("POST", ["Users"]) => self.scim_create_user(directory, body, &mut mails, now),
            ("GET", ["Users", id]) => self.scim_get_user(directory, id),
            ("PUT", ["Users", id]) => {
                self.scim_change_user(directory, id, body, false, &mut mails, now)
            }
            ("PATCH", ["Users", id]) => {
                self.scim_change_user(directory, id, body, true, &mut mails, now)
            }
            ("DELETE", ["Users", id]) => self.scim_delete_user(directory, id, &mut mails, now),
            ("GET", ["Groups"]) => self.scim_list_groups(directory, params),
            ("POST", ["Groups"]) => self.scim_create_group(directory, body, &mut mails, now),
            ("GET", ["Groups", id]) => self.scim_get_group(directory, id, params),
            ("PUT", ["Groups", id]) => {
                self.scim_change_group(directory, id, body, false, &mut mails, now)
            }
            ("PATCH", ["Groups", id]) => {
                self.scim_change_group(directory, id, body, true, &mut mails, now)
            }
            ("DELETE", ["Groups", id]) => self.scim_delete_group(directory, id, &mut mails, now),
            (method, _segments) => Err(ScimError::not_found(format!(
                "{BASE}{path} does not take {method}"
            ))),
        };
        let actor = self.scim_name(directory);
        if method != "GET"
            && let Err(error) = self.sync_site_routes(now)
        {
            let problem = format!(
                "the site rules' routes could not be updated after {actor}'s change: {error}"
            );
            crate::console::log_warn!("helper", "{problem}");
            self.audit.record(
                now,
                &actor,
                LOCAL,
                "vpn.user.routes",
                Outcome::Denied,
                &problem,
            )?;
        }
        Ok(mailing_step(
            reply(answer),
            mails,
            actor,
            LOCAL.to_owned(),
            now,
        ))
    }

    /// The groups of the directory `directory` that list the user `id`, by
    /// id and name.
    fn scim_groups_of(&self, directory: u64, id: &str) -> Vec<(String, String)> {
        self.scim
            .groups_of(directory)
            .filter(|(_group_id, group)| group.fields.members.iter().any(|member| member == id))
            .map(|(group_id, group)| (group_id.clone(), group.fields.display_name.clone()))
            .collect()
    }

    fn scim_list_users(&self, directory: u64, params: &[(String, String)]) -> Answer {
        let filter = match param(params, "filter") {
            Some(text) => Some(scim::parse_filter(text)?),
            None => None,
        };
        let matching: Vec<(&String, &ScimUser)> = self
            .scim
            .users_of(directory)
            .filter(|(id, user)| match &filter {
                Some(filter) => filter.matches_user(id, &user.fields),
                None => true,
            })
            .collect();
        let start = number(params, "startIndex")?;
        let range = scim::page(matching.len(), start, number(params, "count")?);
        let first = range.start + 1;
        let resources = matching[range]
            .iter()
            .map(|(id, user)| user_json(id, user, &self.scim_groups_of(directory, id)))
            .collect();
        Ok((200, scim::list_body(matching.len(), first, resources)))
    }

    fn scim_get_user(&self, directory: u64, id: &str) -> Answer {
        match self.scim.user(directory, id) {
            Some(user) => Ok((
                200,
                user_json(id, user, &self.scim_groups_of(directory, id)),
            )),
            None => Err(ScimError::not_found(format!("there is no user {id}"))),
        }
    }

    /// The directory's name, for audit lines.
    pub(super) fn scim_name(&self, directory: u64) -> String {
        match self.scim.directory(directory) {
            Some(known) if known.pull.is_some() => format!("{} pull", known.name),
            Some(known) => format!("SCIM {}", known.name),
            None => format!("SCIM directory {directory}"),
        }
    }

    fn scim_create_user(
        &mut self,
        directory: u64,
        body: &str,
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Answer {
        let fields = scim::user_from_json(&parse(body)?)?;
        let name = fields.user_name.clone();
        vpnusers::check_name(&name, "userName").map_err(ScimError::invalid_value)?;
        if let Some((_id, owner)) = self.scim.by_vpn_user(&name) {
            return Err(ScimError::uniqueness(match owner.directory == directory {
                true => format!("a user named {name} exists already"),
                false => format!("another directory already provides the VPN user {name}"),
            }));
        }
        let exists = self
            .users
            .list()
            .map_err(internal)?
            .iter()
            .any(|user| user.name == name);
        let id = secret::token().map_err(internal)?;
        if exists {
            if self.scim.is_refused(directory, &name) {
                return Err(ScimError::uniqueness(format!(
                    "a VPN user named {name} exists already, and an owner refused letting this directory take it over"
                )));
            }
            let clash = match self.scim.directory(directory) {
                Some(known) => known.clash,
                None => Clash::Refuse,
            };
            match clash {
                Clash::Refuse => {
                    return Err(ScimError::uniqueness(format!(
                        "a VPN user named {name} exists already, and this directory does not take over existing users"
                    )));
                }
                Clash::Approve => {
                    self.scim
                        .add_pending(
                            &name,
                            Pending {
                                directory,
                                scim_id: id,
                                fields,
                                asked: now,
                            },
                        )
                        .map_err(internal)?;
                    return Err(ScimError::uniqueness(format!(
                        "a VPN user named {name} exists already; once an owner approves linking it to this directory, the directory finds it at its next sync"
                    )));
                }
                Clash::Adopt => {}
            }
        }
        let user = ScimUser {
            directory,
            vpn_user: name.clone(),
            fields,
            created: now,
            modified: now,
        };
        self.scim_apply_user(directory, &id, &user, mails, now)
            .map_err(internal)?;
        self.scim.put_user(&id, user.clone()).map_err(internal)?;
        Ok((201, user_json(&id, &user, &[])))
    }

    fn scim_change_user(
        &mut self,
        directory: u64,
        id: &str,
        body: &str,
        patch: bool,
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Answer {
        let Some(before) = self.scim.user(directory, id).cloned() else {
            return Err(ScimError::not_found(format!("there is no user {id}")));
        };
        let body = parse(body)?;
        let fields = match patch {
            true => {
                let mut fields = before.fields.clone();
                scim::patch_user(&mut fields, &scim::operations(&body)?)?;
                fields
            }
            false => scim::user_from_json(&body)?,
        };
        if !fields.user_name.eq_ignore_ascii_case(&before.vpn_user) {
            return Err(ScimError::invalid_value(format!(
                "the VPN user {} keeps its name; a new userName needs a new user",
                before.vpn_user
            )));
        }
        let user = ScimUser {
            fields,
            modified: now,
            ..before.clone()
        };
        self.scim_apply_user(directory, id, &user, mails, now)
            .map_err(internal)?;
        self.scim.put_user(id, user.clone()).map_err(internal)?;
        Ok((
            200,
            user_json(id, &user, &self.scim_groups_of(directory, id)),
        ))
    }

    fn scim_delete_user(
        &mut self,
        directory: u64,
        id: &str,
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Answer {
        let Some(user) = self.scim.remove_user(directory, id).map_err(internal)? else {
            return Err(ScimError::not_found(format!("there is no user {id}")));
        };
        let actor = self.scim_name(directory);
        let name = user.vpn_user;
        let exists = self
            .users
            .list()
            .map_err(internal)?
            .iter()
            .any(|vpn| vpn.name == name);
        if exists {
            let removed = self.remove_vpn_user(&actor, &name, now).map_err(internal)?;
            self.audit
                .record(
                    now,
                    &actor,
                    LOCAL,
                    "vpn.user.remove",
                    Outcome::Allowed,
                    &format!("{removed}, as the directory deleted them"),
                )
                .map_err(internal)?;
        }
        self.scim_sync_groups(directory, mails, now)
            .map_err(internal)?;
        Ok((204, Value::Null))
    }

    /// Makes the VPN user of `user`, the SCIM user `id`, match it: added
    /// with a password no one is told when new, and emailed a setup link
    /// then; locked or unlocked with its active state, its sessions ended
    /// when locked; its email kept; and its groups those the directory's
    /// mappings give it.
    fn scim_apply_user(
        &mut self,
        directory: u64,
        id: &str,
        user: &ScimUser,
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Result<(), String> {
        let actor = self.scim_name(directory);
        let name = &user.vpn_user;
        let groups = self.scim.vpn_groups_of(directory, id);
        let existing = self.users.list()?.into_iter().find(|vpn| vpn.name == *name);
        match &existing {
            None => {
                let (_unknown, hash) = self.new_vpn_password()?;
                self.users.set_password_hash(name, &groups, &hash)?;
                self.audit.record(
                    now,
                    &actor,
                    LOCAL,
                    "vpn.user.add",
                    Outcome::Allowed,
                    &format!("added {name}, whom the directory provisioned"),
                )?;
            }
            Some(vpn) if vpn.groups != groups => {
                self.users.set_groups(name, &groups)?;
                self.audit.record(
                    now,
                    &actor,
                    LOCAL,
                    "vpn.user.groups",
                    Outcome::Allowed,
                    &format!(
                        "set {name}'s groups to {} from the directory",
                        groups.join(", ")
                    ),
                )?;
            }
            Some(_same) => {}
        }
        let locked = match &existing {
            Some(vpn) => vpn.locked,
            None => false,
        };
        if !user.fields.active && !locked {
            self.users.lock(name)?;
            self.control.end_user_sessions(name)?;
            self.portal_sessions.end_user(name, None);
            self.audit.record(
                now,
                &actor,
                LOCAL,
                "vpn.user.lock",
                Outcome::Allowed,
                &format!("locked {name}, whom the directory deactivated, and ended their sessions"),
            )?;
        }
        if user.fields.active && locked {
            self.users.unlock(name)?;
            self.user_unlocked(name, now)?;
            self.audit.record(
                now,
                &actor,
                LOCAL,
                "vpn.user.unlock",
                Outcome::Allowed,
                &format!("unlocked {name}, whom the directory marks active"),
            )?;
        }
        if let Some(email) = user.fields.email()
            && self.profiles.email(name) != Some(email)
        {
            match crate::alerts::check_address(email) {
                Ok(()) => {
                    self.profiles.set_email(name, email)?;
                }
                Err(problem) => self.audit.record(
                    now,
                    &actor,
                    LOCAL,
                    "vpn.user.email",
                    Outcome::Denied,
                    &format!("kept {name}'s email, since the directory's {email} is not usable: {problem}"),
                )?,
            }
        }
        if existing.is_none() {
            self.scim_setup_link(&actor, name, user.fields.email(), mails, now)?;
        }
        Ok(())
    }

    /// Emails `name`, a VPN user the directory `actor` added, a setup link
    /// at `email`, or records why they get none.
    pub(super) fn scim_setup_link(
        &mut self,
        actor: &str,
        name: &str,
        email: Option<&str>,
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Result<(), String> {
        let refusal = match email {
            None => "the directory gave no email address, so an admin sends one".to_owned(),
            Some(email) => match crate::alerts::check_address(email) {
                Err(problem) => format!("the directory's email {email} is not usable: {problem}"),
                Ok(()) => match self.link_place()? {
                    Ok(place) => {
                        let (mail, detail) =
                            self.setup_mail(actor, name, email, true, place, now)?;
                        self.audit.record(
                            now,
                            actor,
                            LOCAL,
                            SETUP_LINK,
                            Outcome::Allowed,
                            &format!("{name}: {detail}"),
                        )?;
                        mails.push(mail);
                        return Ok(());
                    }
                    Err(why) => why,
                },
            },
        };
        self.audit.record(
            now,
            actor,
            LOCAL,
            SETUP_LINK,
            Outcome::Denied,
            &format!("sent {name} no setup link: {refusal}"),
        )
    }

    /// How many of the directory's users have no VPN user, whom applying
    /// them adds: each needs a new password made before anything changes.
    fn scim_users_to_make(&mut self, directory: u64) -> Result<usize, String> {
        let names: BTreeSet<String> = self
            .users
            .list()?
            .into_iter()
            .map(|user| user.name)
            .collect();
        Ok(self
            .scim
            .users_of(directory)
            .filter(|(_id, user)| !names.contains(&user.vpn_user))
            .count())
    }

    /// Sets each of the directory's users' VPN groups to those its
    /// mappings give them, after a group or a membership changed.
    pub(super) fn scim_sync_groups(
        &mut self,
        directory: u64,
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Result<(), String> {
        let users: Vec<(String, ScimUser)> = self
            .scim
            .users_of(directory)
            .map(|(id, user)| (id.clone(), user.clone()))
            .collect();
        for (id, user) in users {
            self.scim_apply_user(directory, &id, &user, mails, now)?;
        }
        Ok(())
    }

    fn scim_list_groups(&self, directory: u64, params: &[(String, String)]) -> Answer {
        let filter = match param(params, "filter") {
            Some(text) => Some(scim::parse_filter(text)?),
            None => None,
        };
        let members = !param(params, "excludedAttributes").is_some_and(|excluded| {
            excluded
                .split(',')
                .any(|name| name.trim().eq_ignore_ascii_case("members"))
        });
        let matching: Vec<(&String, &ScimGroup)> = self
            .scim
            .groups_of(directory)
            .filter(|(id, group)| match &filter {
                Some(filter) => filter.matches_group(id, &group.fields),
                None => true,
            })
            .collect();
        let range = scim::page(
            matching.len(),
            number(params, "startIndex")?,
            number(params, "count")?,
        );
        let first = range.start + 1;
        let resources = matching[range]
            .iter()
            .map(|(id, group)| group_json(id, group, members))
            .collect();
        Ok((200, scim::list_body(matching.len(), first, resources)))
    }

    fn scim_get_group(&self, directory: u64, id: &str, params: &[(String, String)]) -> Answer {
        let members = !param(params, "excludedAttributes").is_some_and(|excluded| {
            excluded
                .split(',')
                .any(|name| name.trim().eq_ignore_ascii_case("members"))
        });
        match self.scim.group(directory, id) {
            Some(group) => Ok((200, group_json(id, group, members))),
            None => Err(ScimError::not_found(format!("there is no group {id}"))),
        }
    }

    /// Checks that `fields` names a group no other group of the directory
    /// has, other than `id`, and only users of the directory.
    fn scim_check_group(
        &self,
        directory: u64,
        id: Option<&str>,
        fields: &GroupFields,
    ) -> Result<(), ScimError> {
        if self.scim.groups_of(directory).any(|(other, group)| {
            Some(other.as_str()) != id
                && group
                    .fields
                    .display_name
                    .eq_ignore_ascii_case(&fields.display_name)
        }) {
            return Err(ScimError::uniqueness(format!(
                "a group named {} exists already",
                fields.display_name
            )));
        }
        if let Some(stranger) = fields
            .members
            .iter()
            .find(|member| self.scim.user(directory, member).is_none())
        {
            return Err(ScimError::invalid_value(format!(
                "{stranger} is not a user of this directory"
            )));
        }
        Ok(())
    }

    fn scim_create_group(
        &mut self,
        directory: u64,
        body: &str,
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Answer {
        let fields = scim::group_from_json(&parse(body)?)?;
        self.scim_check_group(directory, None, &fields)?;
        let id = secret::token().map_err(internal)?;
        let group = ScimGroup {
            directory,
            fields,
            created: now,
            modified: now,
        };
        self.scim.put_group(&id, group.clone()).map_err(internal)?;
        self.scim_sync_groups(directory, mails, now)
            .map_err(internal)?;
        Ok((201, group_json(&id, &group, true)))
    }

    fn scim_change_group(
        &mut self,
        directory: u64,
        id: &str,
        body: &str,
        patch: bool,
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Answer {
        let Some(before) = self.scim.group(directory, id).cloned() else {
            return Err(ScimError::not_found(format!("there is no group {id}")));
        };
        let body = parse(body)?;
        let fields = match patch {
            true => {
                let mut fields = before.fields.clone();
                scim::patch_group(&mut fields, &scim::operations(&body)?)?;
                fields
            }
            false => scim::group_from_json(&body)?,
        };
        self.scim_check_group(directory, Some(id), &fields)?;
        let group = ScimGroup {
            fields,
            modified: now,
            ..before
        };
        self.scim.put_group(id, group.clone()).map_err(internal)?;
        self.scim_sync_groups(directory, mails, now)
            .map_err(internal)?;
        match patch {
            true => Ok((204, Value::Null)),
            false => Ok((200, group_json(id, &group, true))),
        }
    }

    fn scim_delete_group(
        &mut self,
        directory: u64,
        id: &str,
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Answer {
        if self
            .scim
            .remove_group(directory, id)
            .map_err(internal)?
            .is_none()
        {
            return Err(ScimError::not_found(format!("there is no group {id}")));
        }
        self.scim_sync_groups(directory, mails, now)
            .map_err(internal)?;
        Ok((204, Value::Null))
    }

    /// The Directories section: each directory with what it pushed, the
    /// pushed users waiting for an owner, and the VPN groups there are.
    fn scim_view(&mut self) -> Result<ScimDirectoriesView, String> {
        let directories = self
            .scim
            .list()
            .iter()
            .map(|directory| {
                let mut users: Vec<ScimUserView> = self
                    .scim
                    .users_of(directory.id)
                    .map(|(id, user)| ScimUserView {
                        vpn_user: user.vpn_user.clone(),
                        display_name: user.fields.display_name.clone(),
                        email: user.fields.email().map(str::to_owned),
                        active: user.fields.active,
                        vpn_groups: self.scim.vpn_groups_of(directory.id, id),
                        modified: user.modified,
                    })
                    .collect();
                users.sort_by(|first, second| first.vpn_user.cmp(&second.vpn_user));
                let mut groups: Vec<(String, usize)> = self
                    .scim
                    .groups_of(directory.id)
                    .map(|(_id, group)| {
                        (
                            group.fields.display_name.clone(),
                            group.fields.members.len(),
                        )
                    })
                    .collect();
                groups.sort();
                let pull = directory.pull.as_ref().map(|provider| {
                    let found = self.identity_providers.get(provider);
                    PullView {
                        provider: match found {
                            Some(found) => found.name.clone(),
                            None => provider.clone(),
                        },
                        groups: match found {
                            Some(found) => crate::googlepull::mapped_groups(found),
                            None => Vec::new(),
                        },
                        last: self.pulls.last.get(&directory.id).cloned(),
                    }
                });
                ScimDirectoryView {
                    id: directory.id,
                    name: directory.name.clone(),
                    by: directory.by.clone(),
                    created: directory.created,
                    clash: directory.clash,
                    mappings: directory.mappings.clone(),
                    users,
                    groups,
                    pull,
                }
            })
            .collect();
        let waiting = self
            .scim
            .pending()
            .iter()
            .map(|(name, pending)| ScimWaitingView {
                user: name.clone(),
                directory: match self.scim.directory(pending.directory) {
                    Some(known) => known.name.clone(),
                    None => format!("directory {}", pending.directory),
                },
                display_name: pending.fields.display_name.clone(),
                email: pending.fields.email().map(str::to_owned),
                asked: pending.asked,
            })
            .collect();
        let refused = self
            .scim
            .refused()
            .iter()
            .map(|refused| ScimRefusedView {
                directory_id: refused.directory,
                directory: match self.scim.directory(refused.directory) {
                    Some(known) => known.name.clone(),
                    None => format!("directory {}", refused.directory),
                },
                user: refused.user.clone(),
                by: refused.by.clone(),
                at: refused.at,
            })
            .collect();
        let (_config, settings, _server) = self.server_settings()?;
        let vpn_groups = group_names(&self.users.list()?, &settings)?;
        let google_providers = self
            .identity_providers
            .list()
            .iter()
            .filter(|provider| {
                matches!(
                    provider.groups,
                    crate::identities::GroupSource::GoogleAdmin { .. }
                ) && self.scim.pull_of(&provider.id).is_none()
            })
            .map(|provider| (provider.id.clone(), provider.name.clone()))
            .collect();
        Ok(ScimDirectoriesView {
            base_url: self
                .onboarding
                .portal
                .as_ref()
                .map(|origin| format!("{origin}{BASE}")),
            directories,
            waiting,
            refused,
            vpn_groups,
            google_providers,
            pull_minutes: self.pull_minutes(),
        })
    }

    /// Lets the directory `directory` request again to take over the VPN user
    /// `user`, which an owner refused.
    pub(super) fn allow_scim_adoption(
        &mut self,
        token: &str,
        csrf: &str,
        directory: u64,
        user: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "scim.user.allow";
        let session = match self.scim_owner_change(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let name = self.scim_name(directory);
        let outcome = match self.scim.allow(directory, user)? {
            true => Ok(format!("let {name} request the VPN user {user} again")),
            false => Err(format!("no refusal keeps {name} from taking over {user}")),
        };
        self.change_outcome(&session, action, outcome, now)
    }

    /// The Directories section, for an owner.
    pub(super) fn scim_directories(&mut self, token: &str, now: u64) -> Result<Response, String> {
        match self.owner_session(token, "scim.directory.list", SCIM_OWNERS, now)? {
            Ok(_session) => Ok(Response::ScimDirectories {
                view: self.scim_view()?,
            }),
            Err(refusal) => Ok(refusal),
        }
    }

    /// The owner's session behind a change in the Directories section: the
    /// session, or the reply that refuses the change, audited.
    pub(super) fn scim_owner_change(
        &mut self,
        token: &str,
        csrf: &str,
        action: &str,
        now: u64,
    ) -> Result<Result<Session, Response>, String> {
        self.owner_change(token, csrf, action, SCIM_OWNERS, now)
    }

    /// `response` once the site rules' routes follow the VPN users' groups
    /// at `now`, or the error saying they could not.
    fn with_site_routes(&mut self, response: Response, now: u64) -> Response {
        match self.sync_site_routes(now) {
            Ok(()) => response,
            Err(error) => Response::Error {
                message: format!(
                    "the change is saved, but the site rules' routes could not be updated: {error}"
                ),
            },
        }
    }

    /// Adds a directory named `name`; the reply shows its token once.
    pub(super) fn add_scim_directory(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "scim.directory.add";
        let session = match self.scim_owner_change(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        match self.scim.add(name, &session.admin, now) {
            Ok((added, made)) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &session.from.to_string(),
                    action,
                    Outcome::Allowed,
                    &format!("added the SCIM directory {}", added.name),
                )?;
                Ok(Response::ScimTokenShown {
                    name: added.name,
                    token: ShownToken(made),
                })
            }
            Err(message) => self.change_outcome(&session, action, Err(message), now),
        }
    }

    /// Gives the directory `id` a new token, which the reply shows once;
    /// the old one stops working at once.
    pub(super) fn new_scim_token(
        &mut self,
        token: &str,
        csrf: &str,
        id: u64,
        now: u64,
    ) -> Result<Response, String> {
        let action = "scim.directory.token";
        let session = match self.scim_owner_change(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some((name, made)) = self.scim.new_token(id)? else {
            let message = format!("there is no SCIM directory numbered {id}");
            return self.change_outcome(&session, action, Err(message), now);
        };
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("gave the SCIM directory {name} a new token; the old one stopped working"),
        )?;
        Ok(Response::ScimTokenShown {
            name,
            token: ShownToken(made),
        })
    }

    /// Removes the directory `id`, doing `users` to the VPN users it
    /// provided.
    pub(super) fn remove_scim_directory(
        &mut self,
        token: &str,
        csrf: &str,
        id: u64,
        users: AfterRemoval,
        now: u64,
    ) -> Result<Response, String> {
        let action = "scim.directory.remove";
        let session = match self.scim_owner_change(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some((directory, provided)) = self.scim.remove(id, now)? else {
            let message = format!("there is no SCIM directory numbered {id}");
            return self.change_outcome(&session, action, Err(message), now);
        };
        let locked: BTreeMap<String, bool> = self
            .users
            .list()?
            .into_iter()
            .map(|user| (user.name, user.locked))
            .collect();
        let from = session.from.to_string();
        let mut touched = 0;
        for user in &provided {
            let name = &user.vpn_user;
            let (what, detail) = match (users, locked.get(name)) {
                (AfterRemoval::Keep, _) | (_, None) | (AfterRemoval::Lock, Some(true)) => continue,
                (AfterRemoval::Lock, Some(false)) => {
                    self.users.lock(name)?;
                    self.portal_sessions.end_user(name, None);
                    let sessions = self.control.end_user_sessions(name)?;
                    ("vpn.user.lock", ended(format!("locked {name}"), sessions))
                }
                (AfterRemoval::Remove, Some(_)) => (
                    "vpn.user.remove",
                    self.remove_vpn_user(&session.admin, name, now)?,
                ),
            };
            self.audit.record(
                now,
                &session.admin,
                &from,
                what,
                Outcome::Allowed,
                &format!("{detail}, with the SCIM directory {}", directory.name),
            )?;
            touched += 1;
        }
        let detail = match users {
            AfterRemoval::Keep => format!(
                "removed the SCIM directory {}; the {} VPN users it provided stay",
                directory.name,
                provided.len()
            ),
            AfterRemoval::Lock => format!(
                "removed the SCIM directory {} and locked {touched} of the {} VPN users it \
                 provided",
                directory.name,
                provided.len()
            ),
            AfterRemoval::Remove => format!(
                "removed the SCIM directory {} and the {touched} VPN users it provided",
                directory.name
            ),
        };
        let response = self.change_outcome(&session, action, Ok(detail), now)?;
        Ok(self.with_site_routes(response, now))
    }

    /// Sets the group mappings of the directory `id` and what a name clash
    /// does, then brings its users' VPN groups in line.
    pub(super) fn set_scim_directory(
        &mut self,
        token: &str,
        csrf: &str,
        id: u64,
        mappings: Vec<(String, String)>,
        clash: Clash,
        now: u64,
    ) -> Result<Step, String> {
        let action = "scim.directory.set";
        let session = match self.scim_owner_change(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Step::Ready(refusal)),
        };
        let refuse = |service: &mut Service, message: String| {
            service
                .change_outcome(&session, action, Err(message), now)
                .map(Step::Ready)
        };
        let (name, pulled) = match self.scim.directory(id) {
            Some(known) => (known.name.clone(), known.pull.is_some()),
            None => return refuse(self, format!("there is no SCIM directory numbered {id}")),
        };
        if pulled {
            return refuse(
                self,
                format!(
                    "{name} maps groups as its identity provider does; change them in the \
                     provider's dialog"
                ),
            );
        }
        let mut checked = Vec::new();
        for (group, vpn_group) in mappings {
            let (group, vpn_group) = (group.trim().to_owned(), vpn_group.trim().to_owned());
            if group.is_empty() && vpn_group.is_empty() {
                continue;
            }
            if group.is_empty() || group.chars().any(char::is_control) {
                return refuse(
                    self,
                    format!("give the directory's group for the VPN group {vpn_group}"),
                );
            }
            if let Err(message) = vpnusers::check_name(&vpn_group, "VPN group name") {
                return refuse(self, message);
            }
            checked.push(Mapping { group, vpn_group });
        }
        let making = self.scim_users_to_make(id)?;
        self.reserve_new_vpn_passwords(making)?;
        self.scim.set_mappings(id, checked.clone())?;
        self.scim.set_clash(id, clash)?;
        let mut mails = Vec::new();
        self.scim_sync_groups(id, &mut mails, now)?;
        let mapped = match checked.as_slice() {
            [] => "no groups".to_owned(),
            [one] => format!("{} to {}", one.group, one.vpn_group),
            several => format!("{} groups", several.len()),
        };
        let clash = match clash {
            Clash::Approve => "an owner approves taking over a VPN user of the same name",
            Clash::Adopt => "it takes over a VPN user of the same name",
            Clash::Refuse => "it never takes over a VPN user of the same name",
        };
        let detail = format!("set the SCIM directory {name} to map {mapped}; {clash}");
        let response = self.change_outcome(&session, action, Ok(detail), now)?;
        let response = self.with_site_routes(response, now);
        Ok(mailing_step(
            response,
            mails,
            session.admin.clone(),
            session.from.to_string(),
            now,
        ))
    }

    /// Approves or refuses linking the VPN user `user` to the directory that
    /// pushed a user of that name. Approving gives it what the directory
    /// pushed, so the directory finds it at its next sync.
    pub(super) fn decide_scim_adoption(
        &mut self,
        token: &str,
        csrf: &str,
        user: &str,
        approve: bool,
        now: u64,
    ) -> Result<Step, String> {
        let action = "scim.user.adopt";
        let session = match self.scim_owner_change(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(Step::Ready(refusal)),
        };
        let outcome = |service: &mut Service, outcome: Result<String, String>| {
            service
                .change_outcome(&session, action, outcome, now)
                .map(Step::Ready)
        };
        let Some(pending) = self.scim.take_pending(user)? else {
            return outcome(self, Err(format!("no directory waits to take over {user}")));
        };
        let directory = self.scim_name(pending.directory);
        if !approve {
            self.scim.refuse(Refused {
                directory: pending.directory,
                user: user.to_owned(),
                by: session.admin.clone(),
                at: now,
            })?;
            return outcome(
                self,
                Ok(format!(
                    "refused {directory} taking over the VPN user {user}"
                )),
            );
        }
        if let Some((_id, holder)) = self.scim.by_vpn_user(user) {
            let holder = self.scim_name(holder.directory);
            return outcome(
                self,
                Err(format!("{holder} provides the VPN user {user} now")),
            );
        }
        if !self.users.list()?.iter().any(|vpn| vpn.name == user) {
            return outcome(
                self,
                Err(format!(
                    "there is no VPN user named {user} any more; {directory} adds it at its next sync"
                )),
            );
        }
        let linked = ScimUser {
            directory: pending.directory,
            vpn_user: user.to_owned(),
            fields: pending.fields,
            created: now,
            modified: now,
        };
        let mut mails = Vec::new();
        self.scim_apply_user(
            pending.directory,
            &pending.scim_id,
            &linked,
            &mut mails,
            now,
        )?;
        self.scim.put_user(&pending.scim_id, linked)?;
        let detail = format!("let {directory} take over the VPN user {user}");
        let response = self.change_outcome(&session, action, Ok(detail), now)?;
        let response = self.with_site_routes(response, now);
        Ok(mailing_step(
            response,
            mails,
            session.admin.clone(),
            session.from.to_string(),
            now,
        ))
    }
}
