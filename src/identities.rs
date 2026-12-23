//! The outside identity providers admins and portal users sign in through,
//! kept in `identity_providers.json` in the panel's data directory, the
//! outside identities linked to accounts, and how a person's provider groups
//! map to an admin role and VPN groups.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::alerts::Secret;
use crate::files;
use crate::ldapdirs::{self, Directory};
use crate::oidcclient;
use crate::overrides::{self, Owner};
use crate::store::Role;

/// The file in the panel's data directory.
pub const FILE: &str = "identity_providers.json";

/// The version of the file this program reads and writes.
const FORMAT_VERSION: u32 = 1;

/// The most providers a server takes.
pub const MAX_PROVIDERS: usize = 16;

/// The most group mappings one provider takes.
pub const MAX_MAPPINGS: usize = 256;

/// The longest text a provider's settings take in one field.
const MAX_FIELD: usize = 256;

/// The kind of provider a provider's settings start from: it sets the
/// defaults the page fills in and where its groups come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Preset {
    Entra,
    Google,
    Okta,
    Authentik,
    Keycloak,
    Authelia,
    CloudflareAccess,
    Other,
}

impl Preset {
    /// Its name on the page.
    pub fn label(self) -> &'static str {
        match self {
            Preset::Entra => "Microsoft Entra ID",
            Preset::Google => "Google Workspace",
            Preset::Okta => "Okta",
            Preset::Authentik => "Authentik",
            Preset::Keycloak => "Keycloak",
            Preset::Authelia => "Authelia",
            Preset::CloudflareAccess => "Cloudflare Access",
            Preset::Other => "Other OpenID Connect provider",
        }
    }
}

/// Where people sign in through a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Applies {
    Panel,
    Portal,
    Both,
}

impl Applies {
    pub fn panel(self) -> bool {
        matches!(self, Applies::Panel | Applies::Both)
    }

    pub fn portal(self) -> bool {
        matches!(self, Applies::Portal | Applies::Both)
    }
}

/// Where a provider's groups come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GroupSource {
    /// A claim of the ID token or of UserInfo: a list of strings or one
    /// string.
    Claim { name: String },
    /// Microsoft Graph's list of the person's groups, read with the
    /// sign-in's access token.
    MicrosoftGraph,
    /// Google Workspace's Admin SDK, read with a service account's key
    /// acting as `admin`, a Workspace user with at least the Groups Reader
    /// role.
    GoogleAdmin {
        service_account: Secret,
        admin: String,
    },
    /// No groups: only accounts already linked sign in.
    None,
}

/// One provider group and what it gives the people in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapping {
    /// The provider's group, its ID or its name, compared exactly.
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_group: Option<String>,
}

/// One outside identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    /// Its ID in addresses: lower-case letters, digits and hyphens.
    pub id: String,
    /// The name its sign-in button shows.
    pub name: String,
    pub preset: Preset,
    /// The issuer its ID tokens name; its discovery document is read from
    /// under it.
    pub issuer: String,
    pub client_id: String,
    /// Empty for a public client, which sends its client ID in the token
    /// request and relies on PKCE.
    pub client_secret: Secret,
    /// Scopes requested beside `openid`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    pub applies: Applies,
    pub groups: GroupSource,
    /// The Google Workspace domains a person's `hd` claim must name; empty
    /// for providers other than Google.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_domains: Vec<String>,
    /// The PEM certificate of a private CA the provider's addresses use, for
    /// a provider on the LAN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_certificate: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mappings: Vec<Mapping>,
    /// When the provider's email claim becomes a VPN user's email.
    #[serde(default)]
    pub email_from: EmailFrom,
}

/// When a provider's email claim becomes the email of a VPN user who signs
/// in to the portal through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailFrom {
    /// At the sign-in that creates the user.
    #[default]
    FirstSignIn,
    /// At every sign-in.
    EverySignIn,
}

/// Who may sign in to the user portal with a VPN password once a provider
/// signs VPN users in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortalPasswordForm {
    #[default]
    Everyone,
    ProviderOnly,
}

/// Who may sign in with a password once a provider is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordForm {
    #[default]
    Everyone,
    OwnersOnly,
}

/// The provider ID of an identity linked through Cloudflare Access in front
/// of the panel or the portal. No provider can have it, since a provider's
/// ID starts with a letter.
pub const ACCESS_PROVIDER: &str = "@cloudflare-access";

/// What the pages and the audit log call Cloudflare Access in front of the
/// panel or the portal.
pub const ACCESS_NAME: &str = "Cloudflare Access";

/// An outside identity linked to an account, keyed by the issuer and the
/// subject the provider's ID tokens name, never by email.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkedIdentity {
    /// The provider's ID in `identity_providers.json` when it was linked.
    pub provider: String,
    pub issuer: String,
    /// The provider's stable ID for the person: the `sub` of its ID tokens.
    pub subject: String,
    /// The account's email or user name at its last sign-in, which the
    /// pages show so people can tell their accounts apart; never matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Unix time it was linked.
    pub linked: u64,
    /// Unix time of the last sign-in with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<u64>,
}

impl LinkedIdentity {
    /// Whether it is the identity with `issuer` and `subject`.
    pub fn is(&self, issuer: &str, subject: &str) -> bool {
        self.issuer == issuer && self.subject == subject
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvidersFile {
    version: u32,
    #[serde(default)]
    password_form: PasswordForm,
    #[serde(default)]
    portal_password_form: PortalPasswordForm,
    providers: Vec<Provider>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    directories: Vec<Directory>,
}

/// The providers and the panel's and the portal's password-form settings,
/// loaded from and saved to one file.
#[derive(Debug)]
pub struct Providers {
    path: PathBuf,
    password_form: PasswordForm,
    portal_password_form: PortalPasswordForm,
    providers: Vec<Provider>,
    /// The LDAP and Active Directory directories people sign in through
    /// with their directory password.
    directories: Vec<Directory>,
}

/// Whether `id` can be a provider's or a directory's ID: 1 to 32 lower-case
/// letters, digits and hyphens, starting with a letter.
fn valid_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id.starts_with(|first: char| first.is_ascii_lowercase())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Checks a directory's settings, its ID included.
pub fn check_directory(directory: &Directory) -> Result<(), String> {
    if !valid_id(&directory.id) {
        return Err(format!(
            "a directory's ID '{}' is 1 to 32 lower-case letters, digits and hyphens, starting with a letter",
            directory.id
        ));
    }
    ldapdirs::check(directory)
}

impl Providers {
    /// Loads `path`, or starts empty when it does not exist. A file of
    /// another format version, with unknown fields, or with a provider that
    /// fails `check` is refused, never repaired.
    pub fn open(path: &Path) -> Result<Providers, String> {
        let (password_form, portal_password_form, providers, directories) = match fs::read(path) {
            Ok(bytes) => {
                let file: ProvidersFile = serde_json::from_slice(&bytes)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                if file.version != FORMAT_VERSION {
                    return Err(format!(
                        "{}: format version {} is not the version {FORMAT_VERSION} this panel reads",
                        path.display(),
                        file.version
                    ));
                }
                (
                    file.password_form,
                    file.portal_password_form,
                    file.providers,
                    file.directories,
                )
            }
            Err(error) if error.kind() == ErrorKind::NotFound => (
                PasswordForm::Everyone,
                PortalPasswordForm::Everyone,
                Vec::new(),
                Vec::new(),
            ),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        for (index, directory) in directories.iter().enumerate() {
            check_directory(directory).map_err(|error| format!("{}: {error}", path.display()))?;
            let taken = directories[..index]
                .iter()
                .any(|other| other.id == directory.id)
                || providers.iter().any(|provider| provider.id == directory.id);
            if taken {
                return Err(format!(
                    "{}: the ID '{}' names more than one provider or directory",
                    path.display(),
                    directory.id
                ));
            }
        }
        if providers.len() > MAX_PROVIDERS {
            return Err(format!(
                "{}: {} providers, more than the {MAX_PROVIDERS} a server takes",
                path.display(),
                providers.len()
            ));
        }
        for (index, provider) in providers.iter().enumerate() {
            check(provider).map_err(|error| format!("{}: {error}", path.display()))?;
            if providers[..index]
                .iter()
                .any(|other| other.id == provider.id)
            {
                return Err(format!(
                    "{}: the provider '{}' appears twice",
                    path.display(),
                    provider.id
                ));
            }
        }
        Ok(Providers {
            path: path.to_owned(),
            password_form,
            portal_password_form,
            providers,
            directories,
        })
    }

    /// Writes the file atomically, readable by root only.
    pub fn save(&self) -> Result<(), String> {
        let file = ProvidersFile {
            version: FORMAT_VERSION,
            password_form: self.password_form,
            portal_password_form: self.portal_password_form,
            providers: self.providers.clone(),
            directories: self.directories.clone(),
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        files::write_private(&self.path, &json)
    }

    pub fn list(&self) -> &[Provider] {
        &self.providers
    }

    pub fn get(&self, id: &str) -> Option<&Provider> {
        self.providers.iter().find(|provider| provider.id == id)
    }

    /// The directories, in the order they were added.
    pub fn directories(&self) -> &[Directory] {
        &self.directories
    }

    pub fn directory(&self, id: &str) -> Option<&Directory> {
        self.directories.iter().find(|directory| directory.id == id)
    }

    /// Adds `directory`, or replaces the one with its ID, once it passes
    /// `check_directory` and no provider has its ID.
    pub fn put_directory(&mut self, directory: Directory) -> Result<(), String> {
        check_directory(&directory)?;
        if self.get(&directory.id).is_some() {
            return Err(format!("the ID '{}' is a provider's already", directory.id));
        }
        match self
            .directories
            .iter_mut()
            .find(|known| known.id == directory.id)
        {
            Some(known) => *known = directory,
            None => self.directories.push(directory),
        }
        Ok(())
    }

    /// Removes the directory `id`; false when there was none.
    pub fn remove_directory(&mut self, id: &str) -> bool {
        let before = self.directories.len();
        self.directories.retain(|directory| directory.id != id);
        self.directories.len() != before
    }

    /// Adds `provider`, or replaces the one with its ID, once it passes
    /// `check` and no directory has its ID.
    pub fn put(&mut self, provider: Provider) -> Result<(), String> {
        check(&provider)?;
        if self.directory(&provider.id).is_some() {
            return Err(format!("the ID '{}' is a directory's already", provider.id));
        }
        match self
            .providers
            .iter_mut()
            .find(|known| known.id == provider.id)
        {
            Some(known) => *known = provider,
            None => {
                if self.providers.len() >= MAX_PROVIDERS {
                    return Err(format!(
                        "a server takes at most {MAX_PROVIDERS} identity providers"
                    ));
                }
                self.providers.push(provider);
            }
        }
        Ok(())
    }

    /// Removes the provider `id`; false when there was none.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.providers.len();
        self.providers.retain(|provider| provider.id != id);
        self.providers.len() != before
    }

    pub fn password_form(&self) -> PasswordForm {
        self.password_form
    }

    pub fn set_password_form(&mut self, form: PasswordForm) {
        self.password_form = form;
    }

    pub fn portal_password_form(&self) -> PortalPasswordForm {
        self.portal_password_form
    }

    pub fn set_portal_password_form(&mut self, form: PortalPasswordForm) {
        self.portal_password_form = form;
    }

    /// Whether any provider or directory signs admins in to the panel.
    pub fn any_for_panel(&self) -> bool {
        self.providers
            .iter()
            .any(|provider| provider.applies.panel())
            || self
                .directories
                .iter()
                .any(|directory| directory.applies.panel())
    }

    /// Whether any provider or directory signs VPN users in to the portal.
    pub fn any_for_portal(&self) -> bool {
        self.providers
            .iter()
            .any(|provider| provider.applies.portal())
            || self
                .directories
                .iter()
                .any(|directory| directory.applies.portal())
    }

    /// Whether the portal's password form refuses VPN passwords: when an
    /// owner limited it to provider sign-ins and a provider or directory
    /// signs VPN users in.
    pub fn portal_password_refused(&self) -> bool {
        self.portal_password_form == PortalPasswordForm::ProviderOnly && self.any_for_portal()
    }
}

/// Whether `text` is 1 to `MAX_FIELD` characters with no control character.
fn plain(text: &str, what: &str) -> Result<(), String> {
    if text.is_empty() || text.chars().count() > MAX_FIELD || text.chars().any(char::is_control) {
        return Err(format!(
            "{what} is 1 to {MAX_FIELD} characters with no control characters"
        ));
    }
    Ok(())
}

/// Checks a provider's settings whole.
pub fn check(provider: &Provider) -> Result<(), String> {
    if !valid_id(&provider.id) {
        return Err(format!(
            "a provider's ID '{}' is 1 to 32 lower-case letters, digits and hyphens, starting with a letter",
            provider.id
        ));
    }
    let named = |what: &str| format!("the provider '{}': {what}", provider.id);
    plain(&provider.name, &named("its name"))?;
    if provider.name.chars().count() > 64 {
        return Err(named("its name is at most 64 characters"));
    }
    plain(&provider.issuer, &named("its issuer"))?;
    if !oidcclient::secure_url(&provider.issuer) || provider.issuer.contains(['?', '#']) {
        return Err(named(
            "its issuer is an https address with no query or fragment",
        ));
    }
    plain(&provider.client_id, &named("its client ID"))?;
    if provider.client_id.contains(char::is_whitespace) {
        return Err(named("its client ID has no spaces"));
    }
    if provider
        .client_secret
        .expose()
        .chars()
        .any(char::is_control)
    {
        return Err(named("its client secret has no control characters"));
    }
    if provider.scopes.len() > 16 {
        return Err(named("it requests at most 16 scopes"));
    }
    for scope in &provider.scopes {
        let ok = (1..=64).contains(&scope.len())
            && scope
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\');
        if !ok {
            return Err(named(&format!(
                "the scope '{scope}' is 1 to 64 visible characters with no quotes or backslashes"
            )));
        }
    }
    match &provider.groups {
        GroupSource::Claim { name } => {
            let ok = (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_:./-".contains(&byte));
            if !ok {
                return Err(named(&format!(
                    "the groups claim '{name}' is 1 to 64 letters, digits, underscores, colons, dots, slashes and hyphens"
                )));
            }
        }
        GroupSource::GoogleAdmin {
            service_account,
            admin,
        } => {
            check_service_account(service_account.expose()).map_err(|error| named(&error))?;
            if !admin.contains('@')
                || admin.contains(char::is_whitespace)
                || admin.len() > MAX_FIELD
            {
                return Err(named(
                    "the Workspace user the service account acts as is an email address",
                ));
            }
        }
        GroupSource::MicrosoftGraph | GroupSource::None => {}
    }
    match (provider.preset, &provider.groups) {
        (Preset::Google, GroupSource::Claim { .. } | GroupSource::MicrosoftGraph) => {
            return Err(named(
                "Google sends no groups claim, so its groups come from the Admin SDK or not at all",
            ));
        }
        (Preset::Google, _) => {}
        (_, GroupSource::GoogleAdmin { .. }) => {
            return Err(named(
                "only a Google Workspace provider reads groups from Google's Admin SDK",
            ));
        }
        (Preset::Entra, _) => {}
        (_, GroupSource::MicrosoftGraph) => {
            return Err(named(
                "only a Microsoft Entra ID provider reads groups from Microsoft Graph",
            ));
        }
        _ => {}
    }
    for domain in &provider.allowed_domains {
        let ok = domain.len() <= 253
            && !domain.is_empty()
            && domain.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            });
        if !ok {
            return Err(named(&format!("'{domain}' is not a domain name")));
        }
    }
    if provider.preset != Preset::Google && !provider.allowed_domains.is_empty() {
        return Err(named(
            "only a Google Workspace provider checks allowed domains",
        ));
    }
    if let Some(pem) = &provider.ca_certificate
        && !pem.trim_start().starts_with("-----BEGIN CERTIFICATE-----")
    {
        return Err(named("its CA certificate is a PEM certificate"));
    }
    if provider.mappings.len() > MAX_MAPPINGS {
        return Err(named(&format!(
            "it takes at most {MAX_MAPPINGS} group mappings"
        )));
    }
    check_mappings(&provider.mappings, named)
}

/// Checks each of a provider's or a directory's group mappings: a group of
/// 1 to `MAX_FIELD` characters, an admin role or a VPN group or both, and a
/// VPN group's name. `named` puts the owner's name on an error.
pub fn check_mappings(mappings: &[Mapping], named: impl Fn(&str) -> String) -> Result<(), String> {
    for mapping in mappings {
        plain(&mapping.group, &named("a mapping's group"))?;
        if mapping.role.is_none() && mapping.vpn_group.is_none() {
            return Err(named(&format!(
                "the mapping for '{}' gives neither an admin role nor a VPN group",
                mapping.group
            )));
        }
        if let Some(group) = &mapping.vpn_group {
            overrides::check_owner_name(group, Owner::Group).map_err(|error| named(&error))?;
        }
    }
    Ok(())
}

/// Checks that `json` is a Google service account key: a JSON object of type
/// service_account with a client email and a PEM private key.
pub fn check_service_account(json: &str) -> Result<(), String> {
    let value: serde_json::Value = serde_json::from_str(json)
        .map_err(|error| format!("the service account key is not JSON: {error}"))?;
    let text = |name: &str| value.get(name).and_then(serde_json::Value::as_str);
    if text("type") != Some("service_account") {
        return Err("the service account key's type is not service_account".to_owned());
    }
    if !text("client_email").is_some_and(|email| email.contains('@')) {
        return Err("the service account key has no client_email".to_owned());
    }
    if !text("private_key").is_some_and(|key| key.contains("-----BEGIN PRIVATE KEY-----")) {
        return Err("the service account key has no PEM private_key".to_owned());
    }
    Ok(())
}

/// What a person's provider groups map to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mapped {
    /// The highest admin role any of their groups maps to.
    pub role: Option<Role>,
    /// Every VPN group their groups map to, in mapping order, each once.
    pub vpn_groups: Vec<String>,
}

/// The rank of a role, higher for more.
fn rank(role: Role) -> u8 {
    match role {
        Role::Viewer => 1,
        Role::Operator => 2,
        Role::Owner => 3,
    }
}

/// What `groups` map to under `mappings`.
pub fn map_groups(mappings: &[Mapping], groups: &[String]) -> Mapped {
    let mut mapped = Mapped::default();
    for mapping in mappings {
        if !groups.contains(&mapping.group) {
            continue;
        }
        if let Some(role) = mapping.role
            && mapped.role.is_none_or(|known| rank(role) > rank(known))
        {
            mapped.role = Some(role);
        }
        if let Some(group) = &mapping.vpn_group
            && !mapped.vpn_groups.contains(group)
        {
            mapped.vpn_groups.push(group.clone());
        }
    }
    mapped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> Provider {
        Provider {
            id: "staff".to_owned(),
            name: "Staff sign-in".to_owned(),
            preset: Preset::Keycloak,
            issuer: "https://id.example.com/realms/staff".to_owned(),
            client_id: "ocpanel".to_owned(),
            client_secret: Secret::new("a-long-client-secret".to_owned()),
            scopes: vec!["email".to_owned(), "profile".to_owned()],
            applies: Applies::Both,
            groups: GroupSource::Claim {
                name: "groups".to_owned(),
            },
            allowed_domains: Vec::new(),
            ca_certificate: None,
            mappings: vec![
                Mapping {
                    group: "vpn-viewers".to_owned(),
                    role: Some(Role::Viewer),
                    vpn_group: None,
                },
                Mapping {
                    group: "vpn-admins".to_owned(),
                    role: Some(Role::Owner),
                    vpn_group: Some("admins".to_owned()),
                },
                Mapping {
                    group: "staff".to_owned(),
                    role: None,
                    vpn_group: Some("staff".to_owned()),
                },
            ],
            email_from: EmailFrom::FirstSignIn,
        }
    }

    fn service_account() -> String {
        serde_json::json!({
            "type": "service_account",
            "client_email": "ocpanel@project.iam.gserviceaccount.com",
            "private_key": "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n",
            "token_uri": "https://oauth2.googleapis.com/token",
        })
        .to_string()
    }

    #[test]
    fn a_whole_provider_passes_and_each_bad_field_is_refused() {
        check(&provider()).unwrap();
        let refused = |change: &dyn Fn(&mut Provider), needle: &str| {
            let mut changed = provider();
            change(&mut changed);
            let error = check(&changed).unwrap_err();
            assert!(error.contains(needle), "{needle}: {error}");
        };
        refused(&|p| p.id = "Staff".to_owned(), "lower-case");
        refused(&|p| p.id = "1st".to_owned(), "starting with a letter");
        refused(&|p| p.name = String::new(), "its name");
        refused(&|p| p.issuer = "http://id.example.com".to_owned(), "https");
        refused(
            &|p| p.issuer = "https://id.example.com/?realm=x".to_owned(),
            "query",
        );
        refused(&|p| p.client_id = "two words".to_owned(), "no spaces");
        refused(&|p| p.scopes = vec!["bad\"scope".to_owned()], "quotes");
        refused(
            &|p| {
                p.groups = GroupSource::Claim {
                    name: "a b".to_owned(),
                }
            },
            "groups claim",
        );
        refused(
            &|p| p.groups = GroupSource::MicrosoftGraph,
            "Microsoft Graph",
        );
        refused(
            &|p| p.allowed_domains = vec!["example.com".to_owned()],
            "allowed domains",
        );
        refused(&|p| p.ca_certificate = Some("not pem".to_owned()), "PEM");
        refused(&|p| p.mappings[0].role = None, "neither");
        refused(
            &|p| p.mappings[2].vpn_group = Some("..".to_owned()),
            "group name",
        );
    }

    #[test]
    fn google_reads_groups_from_the_admin_sdk_with_a_service_account() {
        let mut google = provider();
        google.preset = Preset::Google;
        google.issuer = "https://accounts.google.com".to_owned();
        google.allowed_domains = vec!["example.com".to_owned()];
        google.groups = GroupSource::GoogleAdmin {
            service_account: Secret::new(service_account()),
            admin: "groups-reader@example.com".to_owned(),
        };
        check(&google).unwrap();
        google.groups = GroupSource::Claim {
            name: "groups".to_owned(),
        };
        assert!(check(&google).unwrap_err().contains("no groups claim"));
        assert!(
            check_service_account("{}")
                .unwrap_err()
                .contains("service_account")
        );
        assert!(
            check_service_account(r#"{"type":"service_account","client_email":"a@b"}"#)
                .unwrap_err()
                .contains("private_key")
        );
    }

    #[test]
    fn entra_may_read_groups_from_microsoft_graph() {
        let mut entra = provider();
        entra.preset = Preset::Entra;
        entra.groups = GroupSource::MicrosoftGraph;
        check(&entra).unwrap();
    }

    #[test]
    fn the_highest_role_wins_and_vpn_groups_are_listed_once() {
        let mappings = provider().mappings;
        let groups = |names: &[&str]| {
            names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>()
        };
        let both = map_groups(&mappings, &groups(&["staff", "vpn-viewers", "vpn-admins"]));
        assert_eq!(both.role, Some(Role::Owner));
        assert_eq!(both.vpn_groups, ["admins", "staff"]);
        let viewer = map_groups(&mappings, &groups(&["vpn-viewers", "elsewhere"]));
        assert_eq!(viewer.role, Some(Role::Viewer));
        assert!(viewer.vpn_groups.is_empty());
        let none = map_groups(&mappings, &groups(&["VPN-ADMINS", "other"]));
        assert_eq!(none, Mapped::default());
    }

    #[test]
    fn the_file_round_trips_and_refuses_what_it_cannot_trust() {
        let dir = crate::files::WorkDir::new("identities").unwrap();
        let path = dir.file(FILE);
        let mut providers = Providers::open(&path).unwrap();
        assert!(providers.list().is_empty());
        assert_eq!(providers.password_form(), PasswordForm::Everyone);
        providers.put(provider()).unwrap();
        providers.set_password_form(PasswordForm::OwnersOnly);
        providers.save().unwrap();

        let again = Providers::open(&path).unwrap();
        assert_eq!(again.list(), [provider()]);
        assert_eq!(again.password_form(), PasswordForm::OwnersOnly);
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(
            saved.contains("\"password_form\": \"owners_only\""),
            "{saved}"
        );

        let mut replaced = provider();
        replaced.name = "Renamed".to_owned();
        let mut store = Providers::open(&path).unwrap();
        store.put(replaced).unwrap();
        assert_eq!(store.list().len(), 1);
        assert_eq!(store.get("staff").unwrap().name, "Renamed");
        assert!(store.remove("staff"));
        assert!(!store.remove("staff"));

        std::fs::write(&path, br#"{"version":2,"providers":[]}"#).unwrap();
        assert!(
            Providers::open(&path)
                .unwrap_err()
                .contains("format version 2")
        );
        std::fs::write(&path, br#"{"version":1,"providers":[],"extra":1}"#).unwrap();
        assert!(Providers::open(&path).is_err());
        let twice = serde_json::json!({ "version": 1, "providers": [provider(), provider()] });
        std::fs::write(&path, twice.to_string()).unwrap();
        assert!(Providers::open(&path).unwrap_err().contains("twice"));
    }

    #[test]
    fn a_linked_identity_is_known_by_issuer_and_subject() {
        let linked = LinkedIdentity {
            provider: "staff".to_owned(),
            issuer: "https://id.example.com/realms/staff".to_owned(),
            subject: "248289761001".to_owned(),
            label: None,
            linked: 1_800_000_000,
            last_used: None,
        };
        assert!(linked.is("https://id.example.com/realms/staff", "248289761001"));
        assert!(!linked.is("https://id.example.org", "248289761001"));
        assert!(!linked.is("https://id.example.com/realms/staff", "248289761002"));
        let json = serde_json::to_string(&linked).unwrap();
        assert!(
            !json.contains("last_used") && !json.contains("label"),
            "{json}"
        );
    }
}
