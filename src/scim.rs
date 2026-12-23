//! SCIM 2.0 (RFC 7643 and RFC 7644) as identity directories push users and
//! groups to the user portal: the resources kept, the filters and PATCH
//! operations directories send, and the bodies they read back.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const ENTERPRISE_USER: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub const LIST_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// The media type of every SCIM body.
pub const CONTENT_TYPE: &str = "application/scim+json";

/// A SCIM error: the HTTP status, the scimType RFC 7644 section 3.12 names
/// when one applies, and what went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimError {
    pub status: u16,
    pub scim_type: Option<&'static str>,
    pub detail: String,
}

impl ScimError {
    pub fn invalid_value(detail: impl Into<String>) -> ScimError {
        ScimError {
            status: 400,
            scim_type: Some("invalidValue"),
            detail: detail.into(),
        }
    }

    pub fn invalid_filter(detail: impl Into<String>) -> ScimError {
        ScimError {
            status: 400,
            scim_type: Some("invalidFilter"),
            detail: detail.into(),
        }
    }

    pub fn invalid_path(detail: impl Into<String>) -> ScimError {
        ScimError {
            status: 400,
            scim_type: Some("invalidPath"),
            detail: detail.into(),
        }
    }

    pub fn uniqueness(detail: impl Into<String>) -> ScimError {
        ScimError {
            status: 409,
            scim_type: Some("uniqueness"),
            detail: detail.into(),
        }
    }

    pub fn not_found(detail: impl Into<String>) -> ScimError {
        ScimError {
            status: 404,
            scim_type: None,
            detail: detail.into(),
        }
    }

    /// The error's body, with the status as a string, as RFC 7644 shows it.
    pub fn body(&self) -> Value {
        let mut body = json!({
            "schemas": [ERROR_SCHEMA],
            "status": self.status.to_string(),
            "detail": self.detail,
        });
        if let Some(kind) = self.scim_type {
            body["scimType"] = Value::String(kind.to_owned());
        }
        body
    }
}

/// One of a user's email addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Email {
    pub value: String,
    /// Its type, such as work; none when the directory sent none.
    pub kind: Option<String>,
    pub primary: bool,
}

/// What a directory sets of a user; the id and times are the portal's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserFields {
    pub user_name: String,
    pub external_id: Option<String>,
    pub display_name: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub emails: Vec<Email>,
    pub active: bool,
}

impl UserFields {
    /// The address a setup link goes to: the primary email, else the work
    /// one, else the first.
    pub fn email(&self) -> Option<&str> {
        let primary = self.emails.iter().find(|email| email.primary);
        let work = self
            .emails
            .iter()
            .find(|email| email.kind.as_deref() == Some("work"));
        primary
            .or(work)
            .or(self.emails.first())
            .map(|email| email.value.as_str())
    }
}

/// What a directory sets of a group; the id and times are the portal's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupFields {
    pub display_name: String,
    pub external_id: Option<String>,
    /// The ids of the users in it.
    pub members: Vec<String>,
}

/// The value of `key` in `object`, its name compared without case, as SCIM
/// attribute names are.
fn field<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    object
        .iter()
        .find(|(name, _value)| name.eq_ignore_ascii_case(key))
        .map(|(_name, value)| value)
}

/// `value` as text, or none when it is absent or null.
fn text(value: Option<&Value>, name: &str) -> Result<Option<String>, ScimError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(other) => Err(ScimError::invalid_value(format!(
            "{name} must be a string, not {other}"
        ))),
    }
}

/// `value` as a boolean; Entra may send "True" or "False" as strings.
fn boolean(value: &Value, name: &str) -> Result<bool, ScimError> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Ok(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Ok(false),
        other => Err(ScimError::invalid_value(format!(
            "{name} must be true or false, not {other}"
        ))),
    }
}

/// The emails in `value`, a list of objects with value, type and primary.
fn emails(value: &Value) -> Result<Vec<Email>, ScimError> {
    let Value::Array(items) = value else {
        return Err(ScimError::invalid_value("emails must be a list"));
    };
    let mut found = Vec::new();
    for item in items {
        let Value::Object(object) = item else {
            return Err(ScimError::invalid_value("each email must be an object"));
        };
        let Some(value) = text(field(object, "value"), "emails.value")? else {
            continue;
        };
        found.push(Email {
            value,
            kind: text(field(object, "type"), "emails.type")?,
            primary: match field(object, "primary") {
                Some(flag) => boolean(flag, "emails.primary")?,
                None => false,
            },
        });
    }
    Ok(found)
}

/// The user a POST or PUT body describes. A user is active unless the body
/// says otherwise.
pub fn user_from_json(body: &Value) -> Result<UserFields, ScimError> {
    let Value::Object(object) = body else {
        return Err(ScimError::invalid_value("the body must be a JSON object"));
    };
    let Some(user_name) = text(field(object, "userName"), "userName")? else {
        return Err(ScimError::invalid_value("userName is required"));
    };
    let name = match field(object, "name") {
        Some(Value::Object(name)) => Some(name),
        None | Some(Value::Null) => None,
        Some(_other) => return Err(ScimError::invalid_value("name must be an object")),
    };
    Ok(UserFields {
        user_name,
        external_id: text(field(object, "externalId"), "externalId")?,
        display_name: text(field(object, "displayName"), "displayName")?,
        given_name: match name {
            Some(name) => text(field(name, "givenName"), "name.givenName")?,
            None => None,
        },
        family_name: match name {
            Some(name) => text(field(name, "familyName"), "name.familyName")?,
            None => None,
        },
        emails: match field(object, "emails") {
            Some(value) => emails(value)?,
            None => Vec::new(),
        },
        active: match field(object, "active") {
            Some(flag) => boolean(flag, "active")?,
            None => true,
        },
    })
}

/// The member ids in `value`, a list of objects each naming one by value.
fn member_ids(value: &Value) -> Result<Vec<String>, ScimError> {
    let items = match value {
        Value::Array(items) => items.as_slice(),
        Value::Object(_one) => std::slice::from_ref(value),
        other => {
            return Err(ScimError::invalid_value(format!(
                "members must be a list, not {other}"
            )));
        }
    };
    let mut ids = Vec::new();
    for item in items {
        let Value::Object(object) = item else {
            return Err(ScimError::invalid_value("each member must be an object"));
        };
        let Some(id) = text(field(object, "value"), "members.value")? else {
            return Err(ScimError::invalid_value("each member needs a value"));
        };
        ids.push(id);
    }
    Ok(ids)
}

/// The group a POST or PUT body describes.
pub fn group_from_json(body: &Value) -> Result<GroupFields, ScimError> {
    let Value::Object(object) = body else {
        return Err(ScimError::invalid_value("the body must be a JSON object"));
    };
    let Some(display_name) = text(field(object, "displayName"), "displayName")? else {
        return Err(ScimError::invalid_value("displayName is required"));
    };
    let mut members = match field(object, "members") {
        Some(Value::Null) | None => Vec::new(),
        Some(value) => member_ids(value)?,
    };
    members.dedup();
    Ok(GroupFields {
        display_name,
        external_id: text(field(object, "externalId"), "externalId")?,
        members,
    })
}

/// An attribute a filter compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribute {
    Id,
    UserName,
    ExternalId,
    DisplayName,
    Active,
    /// Any email's value, or with `work` only those of type work.
    Email {
        work: bool,
    },
}

/// A filter as directories send it: comparisons with eq, joined by and.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub all: Vec<(Attribute, Value)>,
}

/// `path` without a schema URN in front, as `urn:...:User:userName` may be
/// written for `userName`.
fn bare(path: &str) -> &str {
    match path.strip_prefix("urn:") {
        Some(_urn) => match path.rsplit_once(':') {
            Some((_schema, attribute)) => attribute,
            None => path,
        },
        None => path,
    }
}

/// The attribute `path` names.
fn attribute(path: &str) -> Result<Attribute, ScimError> {
    let path = bare(path);
    let lower = path.to_ascii_lowercase();
    Ok(match lower.as_str() {
        "id" => Attribute::Id,
        "username" => Attribute::UserName,
        "externalid" => Attribute::ExternalId,
        "displayname" => Attribute::DisplayName,
        "active" => Attribute::Active,
        "emails" | "emails.value" => Attribute::Email { work: false },
        "emails[type eq \"work\"].value" => Attribute::Email { work: true },
        _other => {
            return Err(ScimError::invalid_filter(format!(
                "filtering on {path} is not supported"
            )));
        }
    })
}

/// Splits `text` into the filter's words: an attribute path, which may hold
/// a bracketed condition, eq, a JSON value, and.
fn words(text: &str) -> Result<Vec<String>, ScimError> {
    let mut words = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&next) = chars.peek() {
        if next.is_whitespace() {
            chars.next();
            continue;
        }
        let mut word = String::new();
        if next == '"' {
            word.push(next);
            chars.next();
            let mut escaped = false;
            let mut closed = false;
            for c in chars.by_ref() {
                word.push(c);
                match (escaped, c) {
                    (true, _any) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => {
                        closed = true;
                        break;
                    }
                    (false, _other) => {}
                }
            }
            if !closed {
                return Err(ScimError::invalid_filter("a quoted value is not closed"));
            }
        } else {
            let mut depth = 0usize;
            let mut quoted = false;
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() && depth == 0 {
                    break;
                }
                match (quoted, c) {
                    (false, '[') => depth += 1,
                    (false, ']') => depth = depth.saturating_sub(1),
                    (_any, '"') => quoted = !quoted,
                    _other => {}
                }
                word.push(c);
                chars.next();
            }
        }
        words.push(word);
    }
    Ok(words)
}

/// Parses `text`, a filter of eq comparisons joined by and.
pub fn parse_filter(text: &str) -> Result<Filter, ScimError> {
    let words = words(text)?;
    let mut all = Vec::new();
    let mut index = 0;
    loop {
        let (Some(path), Some(op), Some(value)) =
            (words.get(index), words.get(index + 1), words.get(index + 2))
        else {
            return Err(ScimError::invalid_filter(format!(
                "'{text}' is not a filter of the form attribute eq value"
            )));
        };
        if !op.eq_ignore_ascii_case("eq") {
            return Err(ScimError::invalid_filter(format!(
                "the {op} operator is not supported; use eq"
            )));
        }
        let value: Value = serde_json::from_str(value).map_err(|error| {
            ScimError::invalid_filter(format!("'{value}' is not a JSON value: {error}"))
        })?;
        all.push((attribute(path)?, value));
        index += 3;
        match words.get(index) {
            None => return Ok(Filter { all }),
            Some(join) if join.eq_ignore_ascii_case("and") => index += 1,
            Some(other) => {
                return Err(ScimError::invalid_filter(format!(
                    "'{other}' cannot join comparisons; use and"
                )));
            }
        }
    }
}

/// Whether `found` equals `wanted`, without case when `case_exact` is off.
fn same_text(found: &str, wanted: &Value, case_exact: bool) -> bool {
    match wanted {
        Value::String(wanted) if case_exact => found == wanted,
        Value::String(wanted) => found.eq_ignore_ascii_case(wanted),
        _other => false,
    }
}

impl Filter {
    /// Whether the user with `id` and `user` passes every comparison.
    /// userName, displayName and emails compare without case, as RFC 7643
    /// defines them; id and externalId exactly.
    pub fn matches_user(&self, id: &str, user: &UserFields) -> bool {
        self.all.iter().all(|(attribute, wanted)| match attribute {
            Attribute::Id => same_text(id, wanted, true),
            Attribute::UserName => same_text(&user.user_name, wanted, false),
            Attribute::ExternalId => match &user.external_id {
                Some(external) => same_text(external, wanted, true),
                None => false,
            },
            Attribute::DisplayName => match &user.display_name {
                Some(name) => same_text(name, wanted, false),
                None => false,
            },
            Attribute::Active => match wanted {
                Value::Bool(flag) => user.active == *flag,
                Value::String(flag) => flag.eq_ignore_ascii_case(&user.active.to_string()),
                _other => false,
            },
            Attribute::Email { work } => user.emails.iter().any(|email| {
                (!work || email.kind.as_deref() == Some("work"))
                    && same_text(&email.value, wanted, false)
            }),
        })
    }

    /// Whether the group with `id` and `group` passes every comparison.
    pub fn matches_group(&self, id: &str, group: &GroupFields) -> bool {
        self.all.iter().all(|(attribute, wanted)| match attribute {
            Attribute::Id => same_text(id, wanted, true),
            Attribute::DisplayName => same_text(&group.display_name, wanted, false),
            Attribute::ExternalId => match &group.external_id {
                Some(external) => same_text(external, wanted, true),
                None => false,
            },
            Attribute::UserName | Attribute::Active | Attribute::Email { .. } => false,
        })
    }
}

/// What a PATCH operation does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Add,
    Replace,
    Remove,
}

/// One PATCH operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    pub op: Op,
    pub path: Option<String>,
    pub value: Option<Value>,
}

/// The operations of a PATCH body. Directories write op in any case:
/// Entra as Add, Replace and Remove.
pub fn operations(body: &Value) -> Result<Vec<Operation>, ScimError> {
    let Value::Object(object) = body else {
        return Err(ScimError::invalid_value("the body must be a JSON object"));
    };
    let Some(Value::Array(items)) = field(object, "Operations") else {
        return Err(ScimError::invalid_value(
            "a PATCH needs a list of Operations",
        ));
    };
    let mut found = Vec::new();
    for item in items {
        let Value::Object(operation) = item else {
            return Err(ScimError::invalid_value("each operation must be an object"));
        };
        let Some(op) = text(field(operation, "op"), "op")? else {
            return Err(ScimError::invalid_value("each operation needs an op"));
        };
        let op = match op.to_ascii_lowercase().as_str() {
            "add" => Op::Add,
            "replace" => Op::Replace,
            "remove" => Op::Remove,
            _other => {
                return Err(ScimError::invalid_value(format!(
                    "{op} is not add, replace or remove"
                )));
            }
        };
        found.push(Operation {
            op,
            path: text(field(operation, "path"), "path")?,
            value: field(operation, "value").cloned(),
        });
    }
    Ok(found)
}

/// Sets the user attribute `path` to `value`, or clears it when `value` is
/// none.
fn set_user(user: &mut UserFields, path: &str, value: Option<&Value>) -> Result<(), ScimError> {
    let path = bare(path);
    let lower = path.to_ascii_lowercase();
    match lower.as_str() {
        "username" => match text(value, "userName")? {
            Some(name) => user.user_name = name,
            None => return Err(ScimError::invalid_value("userName cannot be removed")),
        },
        "active" => {
            user.active = match value {
                Some(flag) => boolean(flag, "active")?,
                None => return Err(ScimError::invalid_value("active cannot be removed")),
            }
        }
        "externalid" => user.external_id = text(value, "externalId")?,
        "displayname" => user.display_name = text(value, "displayName")?,
        "name.givenname" | "givenname" => user.given_name = text(value, "name.givenName")?,
        "name.familyname" | "familyname" => user.family_name = text(value, "name.familyName")?,
        "name" => match value {
            Some(Value::Object(name)) => {
                user.given_name = text(field(name, "givenName"), "name.givenName")?;
                user.family_name = text(field(name, "familyName"), "name.familyName")?;
            }
            None | Some(Value::Null) => {
                user.given_name = None;
                user.family_name = None;
            }
            Some(_other) => return Err(ScimError::invalid_value("name must be an object")),
        },
        "emails" => {
            user.emails = match value {
                Some(value) => emails(value)?,
                None => Vec::new(),
            }
        }
        "emails[type eq \"work\"].value" => {
            user.emails
                .retain(|email| email.kind.as_deref() != Some("work"));
            if let Some(address) = text(value, "emails.value")? {
                user.emails.push(Email {
                    value: address,
                    kind: Some("work".to_owned()),
                    primary: user.emails.is_empty(),
                });
            }
        }
        _other => {
            return Err(ScimError::invalid_path(format!(
                "{path} is not an attribute the portal keeps"
            )));
        }
    }
    Ok(())
}

/// Whether `path` names an attribute the portal ignores, as the enterprise
/// extension's and other directories' own.
fn ignored(path: &str) -> bool {
    path.starts_with("urn:") && !path.starts_with(USER_SCHEMA) && !path.starts_with(GROUP_SCHEMA)
}

/// Applies `operations` to `user`. An operation without a path carries an
/// object of attributes, as Entra and Okta send to change active.
pub fn patch_user(user: &mut UserFields, operations: &[Operation]) -> Result<(), ScimError> {
    for operation in operations {
        match (&operation.path, operation.op) {
            (Some(path), _op) if ignored(path) => {}
            (Some(path), Op::Remove) => set_user(user, path, None)?,
            (Some(path), Op::Add | Op::Replace) => {
                set_user(user, path, operation.value.as_ref())?;
            }
            (None, Op::Remove) => {
                return Err(ScimError::invalid_path("remove needs a path"));
            }
            (None, Op::Add | Op::Replace) => {
                let Some(Value::Object(attributes)) = &operation.value else {
                    return Err(ScimError::invalid_value(
                        "an operation without a path needs an object of attributes",
                    ));
                };
                for (name, value) in attributes {
                    if name.eq_ignore_ascii_case("schemas") || ignored(name) {
                        continue;
                    }
                    set_user(user, name, Some(value))?;
                }
            }
        }
    }
    Ok(())
}

/// The member id a path such as `members[value eq "id"]` names.
fn member_in_path(path: &str) -> Result<Option<String>, ScimError> {
    let Some(rest) = path.strip_prefix("members[") else {
        return Ok(None);
    };
    let Some(condition) = rest.strip_suffix(']') else {
        return Err(ScimError::invalid_path(format!("{path} is not closed")));
    };
    let filter = parse_filter(&condition.replacen("value", "id", 1))?;
    match filter.all.as_slice() {
        [(Attribute::Id, Value::String(id))] => Ok(Some(id.clone())),
        _other => Err(ScimError::invalid_path(format!(
            "{path} must name one member by value"
        ))),
    }
}

/// Applies `operations` to `group`: renames, and members added, removed or
/// replaced.
pub fn patch_group(group: &mut GroupFields, operations: &[Operation]) -> Result<(), ScimError> {
    for operation in operations {
        let path = operation.path.as_deref().map(bare);
        match (path, operation.op) {
            (Some(path), _op) if ignored(path) => {}
            (Some(path), op) if path.eq_ignore_ascii_case("members") => {
                let ids = match &operation.value {
                    Some(value) => member_ids(value)?,
                    None => Vec::new(),
                };
                match op {
                    Op::Add => {
                        for id in ids {
                            if !group.members.contains(&id) {
                                group.members.push(id);
                            }
                        }
                    }
                    Op::Replace => group.members = ids,
                    Op::Remove if ids.is_empty() => group.members.clear(),
                    Op::Remove => group.members.retain(|member| !ids.contains(member)),
                }
            }
            (Some(path), Op::Remove) if member_in_path(path)?.is_some() => {
                if let Some(id) = member_in_path(path)? {
                    group.members.retain(|member| *member != id);
                }
            }
            (Some(path), op) if path.eq_ignore_ascii_case("displayName") => match op {
                Op::Remove => return Err(ScimError::invalid_value("displayName is required")),
                Op::Add | Op::Replace => match text(operation.value.as_ref(), "displayName")? {
                    Some(name) => group.display_name = name,
                    None => return Err(ScimError::invalid_value("displayName is required")),
                },
            },
            (Some(path), _op) if path.eq_ignore_ascii_case("externalId") => {
                group.external_id = text(operation.value.as_ref(), "externalId")?;
            }
            (Some(path), _op) => {
                return Err(ScimError::invalid_path(format!(
                    "{path} is not an attribute of a group the portal keeps"
                )));
            }
            (None, Op::Remove) => return Err(ScimError::invalid_path("remove needs a path")),
            (None, op) => {
                let Some(Value::Object(attributes)) = &operation.value else {
                    return Err(ScimError::invalid_value(
                        "an operation without a path needs an object of attributes",
                    ));
                };
                for (name, value) in attributes {
                    let one = Operation {
                        op,
                        path: Some(name.clone()),
                        value: Some(value.clone()),
                    };
                    if name.eq_ignore_ascii_case("schemas") || name.eq_ignore_ascii_case("id") {
                        continue;
                    }
                    patch_group(group, std::slice::from_ref(&one))?;
                }
            }
        }
    }
    Ok(())
}

/// The page of `total` resources from `start_index`, 1 for the first, and
/// at most `count` of them when given, as the indexes into the list.
pub fn page(
    total: usize,
    start_index: Option<usize>,
    count: Option<usize>,
) -> std::ops::Range<usize> {
    let start = match start_index {
        Some(index) => index.max(1) - 1,
        None => 0,
    }
    .min(total);
    let end = match count {
        Some(count) => start.saturating_add(count).min(total),
        None => total,
    };
    start..end
}

/// A ListResponse of `resources`, the page from `start_index` of `total`.
pub fn list_body(total: usize, start_index: usize, resources: Vec<Value>) -> Value {
    json!({
        "schemas": [LIST_RESPONSE],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The schema of a PATCH request's body.
    const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

    fn user(body: Value) -> UserFields {
        user_from_json(&body).unwrap()
    }

    #[test]
    fn a_pushed_user_is_read_with_its_names_emails_and_state() {
        let alex = user(json!({
            "schemas": [USER_SCHEMA],
            "userName": "alex@example.com",
            "externalId": "alex",
            "name": {"givenName": "Alex", "familyName": "Doe"},
            "emails": [{"value": "alex.doe@example.com", "type": "work", "primary": true}],
            "active": "True"
        }));
        assert_eq!(alex.user_name, "alex@example.com");
        assert_eq!(alex.given_name.as_deref(), Some("Alex"));
        assert_eq!(alex.email(), Some("alex.doe@example.com"));
        assert!(alex.active);
        assert!(user(json!({"userName": "sam"})).active);
        assert_eq!(
            user_from_json(&json!({"emails": []})).unwrap_err().status,
            400
        );
    }

    #[test]
    fn filters_compare_with_eq_and_and() {
        let alex = user(json!({
            "userName": "Alex@Example.com",
            "externalId": "A1",
            "emails": [{"value": "alex@example.com", "type": "work"}]
        }));
        for (text, matches) in [
            (r#"userName eq "alex@example.com""#, true),
            (r#"externalId eq "A1""#, true),
            (r#"externalId eq "a1""#, false),
            (r#"userName eq "alex@example.com" and active eq true"#, true),
            (
                r#"emails[type eq "work"].value eq "Alex@Example.com""#,
                true,
            ),
            (r#"emails.value eq "alex@example.com""#, true),
            (
                r#"urn:ietf:params:scim:schemas:core:2.0:User:userName eq "alex@example.com""#,
                true,
            ),
            (r#"id eq "u-1""#, true),
            (r#"id eq "u-2""#, false),
        ] {
            let filter = parse_filter(text).unwrap();
            assert_eq!(filter.matches_user("u-1", &alex), matches, "{text}");
        }
        for text in [
            r#"userName sw "a""#,
            r#"userName eq "a" or active eq true"#,
            r#"title eq "x""#,
            r#"userName eq "unclosed"#,
        ] {
            assert_eq!(parse_filter(text).unwrap_err().status, 400, "{text}");
        }
        let staff = GroupFields {
            display_name: "Staff".to_owned(),
            external_id: None,
            members: Vec::new(),
        };
        assert!(
            parse_filter(r#"displayName eq "staff""#)
                .unwrap()
                .matches_group("g-1", &staff)
        );
    }

    #[test]
    fn a_patch_sets_active_with_or_without_a_path() {
        let mut alex = user(json!({"userName": "alex"}));
        let body = json!({"schemas": [PATCH_OP], "Operations": [
            {"op": "Replace", "path": "active", "value": false}
        ]});
        patch_user(&mut alex, &operations(&body).unwrap()).unwrap();
        assert!(!alex.active);
        let body = json!({"Operations": [{"op": "replace", "value": {"active": true}}]});
        patch_user(&mut alex, &operations(&body).unwrap()).unwrap();
        assert!(alex.active);
        let body = json!({"Operations": [
            {"op": "Add", "path": "emails[type eq \"work\"].value", "value": "alex@example.com"},
            {"op": "Replace", "path": "name.givenName", "value": "Alex"},
            {"op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "IT"}
        ]});
        patch_user(&mut alex, &operations(&body).unwrap()).unwrap();
        assert_eq!(alex.email(), Some("alex@example.com"));
        assert_eq!(alex.given_name.as_deref(), Some("Alex"));
        let body = json!({"Operations": [{"op": "Remove", "path": "userName"}]});
        assert_eq!(
            patch_user(&mut alex, &operations(&body).unwrap())
                .unwrap_err()
                .status,
            400
        );
        let body = json!({"Operations": [{"op": "Move", "path": "active"}]});
        assert!(operations(&body).is_err());
    }

    #[test]
    fn a_patch_adds_removes_and_replaces_members() {
        let mut staff = group_from_json(&json!({"displayName": "Staff", "members": []})).unwrap();
        let add = json!({"Operations": [
            {"op": "Add", "path": "members", "value": [{"value": "u-1"}, {"value": "u-2"}]}
        ]});
        patch_group(&mut staff, &operations(&add).unwrap()).unwrap();
        patch_group(&mut staff, &operations(&add).unwrap()).unwrap();
        assert_eq!(staff.members, ["u-1", "u-2"]);
        let remove = json!({"Operations": [
            {"op": "Remove", "path": "members[value eq \"u-1\"]"}
        ]});
        patch_group(&mut staff, &operations(&remove).unwrap()).unwrap();
        assert_eq!(staff.members, ["u-2"]);
        let remove = json!({"Operations": [
            {"op": "remove", "path": "members", "value": [{"value": "u-2"}]}
        ]});
        patch_group(&mut staff, &operations(&remove).unwrap()).unwrap();
        assert!(staff.members.is_empty());
        let rename = json!({"Operations": [
            {"op": "replace", "value": {"id": "g-1", "displayName": "Staff team"}}
        ]});
        patch_group(&mut staff, &operations(&rename).unwrap()).unwrap();
        assert_eq!(staff.display_name, "Staff team");
    }

    #[test]
    fn pages_start_at_one_and_take_every_resource_without_a_count() {
        assert_eq!(page(5, None, None), 0..5);
        assert_eq!(page(5, Some(1), Some(2)), 0..2);
        assert_eq!(page(5, Some(5), Some(100)), 4..5);
        assert_eq!(page(5, Some(9), Some(2)), 5..5);
        let body = list_body(5, 1, vec![json!({"id": "u-1"})]);
        assert_eq!(body["totalResults"], 5);
        assert_eq!(body["itemsPerPage"], 1);
        assert_eq!(
            ScimError::uniqueness("taken").body()["status"],
            Value::String("409".to_owned())
        );
    }
}
