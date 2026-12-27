//! LDAP and Active Directory directories that admins and portal users sign
//! in through with their directory password: how the panel finds a person
//! and checks the password, where their groups come from, the attribute that
//! identifies them for good, and what their groups give them. Directories
//! live beside the OpenID Connect providers in identity_providers.json and
//! share their mappings and their linked identities.

use serde::{Deserialize, Serialize};

use crate::alerts::Secret;
use crate::identities::{self, Applies, EmailFrom, Mapped, Mapping};

/// The longest distinguished name, base or pattern taken, in characters.
const MAX_DN: usize = 512;

/// How the panel finds the person a sign-in names and checks their
/// password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Bind {
    /// A service account searches `base` for the one entry whose
    /// `attribute` is the name typed, and the panel binds as that entry with
    /// the password typed.
    Search {
        service_dn: String,
        service_password: Secret,
        base: String,
        attribute: String,
    },
    /// The panel binds straight to `pattern`, with `{user}` replaced by the
    /// name typed, escaped for a distinguished name.
    Pattern { pattern: String },
}

/// Where a person's groups come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Groups {
    /// Active Directory: every group under `base` the person is in, nested
    /// ones included, through the LDAP_MATCHING_RULE_IN_CHAIN rule.
    ActiveDirectory { base: String },
    /// The person's memberOf attribute, as Active Directory and OpenLDAP's
    /// memberof overlay keep it.
    MemberOf,
    /// The groups under `base` whose member attribute contains the person's
    /// distinguished name, or with `posix` whose memberUid contains the name
    /// typed.
    Search { base: String, posix: bool },
    /// No groups: only accounts already linked sign in.
    None,
}

/// One LDAP or Active Directory directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    /// Its ID in addresses, unique among providers and directories.
    pub id: String,
    /// The name its sign-in form shows.
    pub name: String,
    /// `ldaps://host` or `ldap://host` with `starttls`, a port optional.
    pub url: String,
    #[serde(default)]
    pub starttls: bool,
    /// The PEM certificate of a private CA the directory's certificate
    /// comes from; the public CAs otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_certificate: Option<String>,
    pub bind: Bind,
    pub groups: Groups,
    /// The attribute that identifies a person for good: objectGUID on
    /// Active Directory, entryUUID on OpenLDAP and others that follow RFC
    /// 4530.
    pub stable_id: String,
    /// The attribute with a person's email; empty for none.
    #[serde(default)]
    pub email_attribute: String,
    /// When that email becomes a VPN user's email.
    #[serde(default)]
    pub email_from: EmailFrom,
    pub applies: Applies,
    /// Each mapping's group is a group's full DN, which matches that group
    /// alone, or a bare name, which matches every group of that name; case
    /// is ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mappings: Vec<Mapping>,
}

impl Directory {
    /// The issuer of the identities linked through it: its ID, which stays
    /// when its address or service account changes.
    pub fn issuer(&self) -> String {
        format!("ldap:{}", self.id)
    }
}

/// A group a person is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub dn: String,
    /// The value of the DN's first part: its cn, as a rule.
    pub name: String,
}

impl Group {
    /// The group the DN `dn` names.
    pub fn of(dn: &str) -> Group {
        Group {
            dn: dn.to_owned(),
            name: first_value(dn),
        }
    }
}

/// The value of the hexadecimal digit `c`.
fn hex_digit(c: char) -> Option<u8> {
    c.to_digit(16).map(|digit| digit as u8)
}

/// The value of a DN's first attribute, with RFC 4514's escapes undone:
/// `vpn-admins` for `CN=vpn-admins,OU=Groups,DC=example,DC=com`. A DN with
/// no `=` is its own value.
pub fn first_value(dn: &str) -> String {
    let Some((_attribute, rest)) = dn.split_once('=') else {
        return dn.trim().to_owned();
    };
    let mut bytes = Vec::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        let literal = match c {
            ',' | '+' => break,
            '\\' => {
                let Some(next) = chars.next() else { break };
                match (hex_digit(next), chars.peek().copied().and_then(hex_digit)) {
                    (Some(high), Some(low)) => {
                        chars.next();
                        bytes.push((high << 4) | low);
                        continue;
                    }
                    (Some(_), None) | (None, _) => next,
                }
            }
            other => other,
        };
        let mut buffer = [0; 4];
        bytes.extend_from_slice(literal.encode_utf8(&mut buffer).as_bytes());
    }
    match String::from_utf8(bytes) {
        Ok(text) => text.trim().to_owned(),
        Err(error) => String::from_utf8_lossy(error.as_bytes()).trim().to_owned(),
    }
}

/// `dn` in the form groups are compared in: lower case, with no spaces
/// after the commas and plus signs between its parts or around their
/// equals signs.
pub fn compared_dn(dn: &str) -> String {
    let mut out = String::with_capacity(dn.len());
    let mut chars = dn.trim().chars().peekable();
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if escaped {
            out.extend(c.to_lowercase());
            escaped = false;
            continue;
        }
        match c {
            '\\' => {
                out.push('\\');
                escaped = true;
            }
            ',' | '+' | '=' => {
                while out.ends_with(' ') {
                    out.pop();
                }
                out.push(c);
                while chars.peek() == Some(&' ') {
                    chars.next();
                }
            }
            other => out.extend(other.to_lowercase()),
        }
    }
    out
}

/// What a directory's group is found by when an owner names it as `text`:
/// one with an `=` is a DN and names the group with that DN, any other names
/// every group of that name, case ignored both ways.
pub fn group_key(text: &str) -> String {
    match text.contains('=') {
        true => format!("dn:{}", compared_dn(text)),
        false => format!("name:{}", text.trim().to_lowercase()),
    }
}

/// What [`group_key`] gives for each way to name one of `groups`.
pub fn group_keys(groups: &[Group]) -> Vec<String> {
    groups
        .iter()
        .flat_map(|group| {
            [
                format!("dn:{}", compared_dn(&group.dn)),
                format!("name:{}", group.name.to_lowercase()),
            ]
        })
        .collect()
}

/// What a person's `groups` map to under `mappings`, whose groups are named
/// as [`group_key`] takes them.
pub fn map_groups(mappings: &[Mapping], groups: &[Group]) -> Mapped {
    let compared: Vec<Mapping> = mappings
        .iter()
        .map(|mapping| Mapping {
            group: group_key(&mapping.group),
            ..mapping.clone()
        })
        .collect();
    identities::map_groups(&compared, &group_keys(groups))
}

/// The text form of a stable ID attribute's value: a GUID in Microsoft's
/// byte order for objectGUID's 16 bytes, the value itself when it is
/// printable ASCII, and lower-case hexadecimal otherwise.
pub fn stable_id_text(attribute: &str, value: &[u8]) -> String {
    if attribute.eq_ignore_ascii_case("objectGUID") && value.len() == 16 {
        let b = value;
        return format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[3],
            b[2],
            b[1],
            b[0],
            b[5],
            b[4],
            b[7],
            b[6],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        );
    }
    let printable = !value.is_empty() && value.iter().all(|byte| byte.is_ascii_graphic());
    match printable {
        true => value.iter().map(|byte| char::from(*byte)).collect(),
        false => value.iter().map(|byte| format!("{byte:02x}")).collect(),
    }
}

/// Whether `name` is an attribute name as RFC 4512 writes one: a letter,
/// then letters, digits and hyphens.
pub fn attribute_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.starts_with(|first: char| first.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Whether `text` is 1 to `MAX_DN` characters with no control character.
fn dn_text(text: &str) -> bool {
    !text.trim().is_empty() && text.chars().count() <= MAX_DN && !text.chars().any(char::is_control)
}

/// Checks a directory's settings whole, but for its ID, which the
/// providers' file checks against every ID in it.
pub fn check(directory: &Directory) -> Result<(), String> {
    let named = |what: &str| format!("the directory '{}': {what}", directory.id);
    if directory.name.trim().is_empty()
        || directory.name.chars().count() > 64
        || directory.name.chars().any(char::is_control)
    {
        return Err(named(
            "its name is 1 to 64 characters with no control characters",
        ));
    }
    let rest = match (
        directory.url.strip_prefix("ldaps://"),
        directory.url.strip_prefix("ldap://"),
    ) {
        (Some(rest), _plain) if !directory.starttls => rest,
        (_secure, Some(rest)) if directory.starttls => rest,
        (Some(_rest), _plain) => {
            return Err(named(
                "an ldaps:// address is TLS from the start, so it takes no StartTLS",
            ));
        }
        (None, Some(_rest)) => {
            return Err(named(
                "an ldap:// address needs StartTLS, since the panel sends no password in the clear",
            ));
        }
        (None, None) => return Err(named("its address starts with ldaps:// or ldap://")),
    };
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    };
    let host_ok = (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-');
    let port_ok = port.is_none_or(|port| {
        (1..=5).contains(&port.len())
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|number| number > 0)
    });
    if !host_ok || !port_ok {
        return Err(named(
            "its address is a host name or IPv4 address and an optional port, with no path; \
             the certificate of an IPv6 address cannot be checked here",
        ));
    }
    if let Some(ca) = &directory.ca_certificate
        && !ca.contains("-----BEGIN CERTIFICATE-----")
    {
        return Err(named("its CA certificate is a PEM certificate"));
    }
    match &directory.bind {
        Bind::Search {
            service_dn,
            service_password,
            base,
            attribute,
        } => {
            if !dn_text(service_dn) || !dn_text(base) {
                return Err(named(&format!(
                    "its service account and search base are 1 to {MAX_DN} characters with no control characters"
                )));
            }
            if service_password.expose().is_empty() {
                return Err(named(
                    "its service account needs a password, since an empty one binds as nobody",
                ));
            }
            if !attribute_name(attribute) {
                return Err(named(&format!(
                    "'{attribute}' is not an attribute name: a letter, then letters, digits and hyphens"
                )));
            }
        }
        Bind::Pattern { pattern } => {
            if !dn_text(pattern) || pattern.matches("{user}").count() != 1 {
                return Err(named(&format!(
                    "its pattern is a distinguished name of at most {MAX_DN} characters with {{user}} once in it"
                )));
            }
        }
    }
    match &directory.groups {
        Groups::ActiveDirectory { base } | Groups::Search { base, .. } if !dn_text(base) => {
            return Err(named(&format!(
                "its groups base is 1 to {MAX_DN} characters with no control characters"
            )));
        }
        Groups::ActiveDirectory { .. }
        | Groups::Search { .. }
        | Groups::MemberOf
        | Groups::None => {}
    }
    if !attribute_name(&directory.stable_id) {
        return Err(named(
            "its stable ID is an attribute name, such as objectGUID or entryUUID",
        ));
    }
    if !directory.email_attribute.is_empty() && !attribute_name(&directory.email_attribute) {
        return Err(named(
            "its email attribute is an attribute name, such as mail",
        ));
    }
    identities::check_mappings(&directory.mappings, named)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Role;

    fn directory() -> Directory {
        Directory {
            id: "corp".to_owned(),
            name: "Corp directory".to_owned(),
            url: "ldaps://dc1.corp.example.com:636".to_owned(),
            starttls: false,
            ca_certificate: None,
            bind: Bind::Search {
                service_dn: "CN=ocpanel,OU=Service,DC=corp,DC=example,DC=com".to_owned(),
                service_password: Secret::new("a-long-password".to_owned()),
                base: "DC=corp,DC=example,DC=com".to_owned(),
                attribute: "sAMAccountName".to_owned(),
            },
            groups: Groups::ActiveDirectory {
                base: "DC=corp,DC=example,DC=com".to_owned(),
            },
            stable_id: "objectGUID".to_owned(),
            email_attribute: "mail".to_owned(),
            email_from: EmailFrom::FirstSignIn,
            applies: Applies::Both,
            mappings: Vec::new(),
        }
    }

    #[test]
    fn a_dn_names_its_group_by_its_first_value() {
        assert_eq!(
            first_value("CN=vpn-admins,OU=Groups,DC=corp,DC=example,DC=com"),
            "vpn-admins"
        );
        assert_eq!(
            first_value("cn=Smith\\, John+uid=js,ou=people"),
            "Smith, John"
        );
        assert_eq!(first_value("CN=caf\\C3\\A9,DC=example"), "café");
        assert_eq!(first_value("CN=\\4"), "4");
        assert_eq!(first_value("staff"), "staff");
    }

    #[test]
    fn groups_match_by_dn_or_name_with_case_and_spacing_ignored() {
        let groups = [
            Group::of("CN=VPN-Admins,OU=Groups,DC=corp,DC=example,DC=com"),
            Group::of("cn=staff,ou=Other,dc=corp,dc=example,dc=com"),
        ];
        let mapping = |group: &str, role: Role| Mapping {
            group: group.to_owned(),
            role: Some(role),
            vpn_group: None,
        };
        let by_dn = [mapping(
            "cn=vpn-admins, ou=groups, dc=corp, dc=example, dc=com",
            Role::Owner,
        )];
        assert_eq!(map_groups(&by_dn, &groups).role, Some(Role::Owner));
        let by_name = [mapping("vpn-admins", Role::Operator)];
        assert_eq!(map_groups(&by_name, &groups).role, Some(Role::Operator));
        let other_ou = [mapping(
            "CN=staff,OU=Groups,DC=corp,DC=example,DC=com",
            Role::Viewer,
        )];
        assert_eq!(map_groups(&other_ou, &groups).role, None);
        let any_staff = [mapping("STAFF", Role::Viewer)];
        assert_eq!(map_groups(&any_staff, &groups).role, Some(Role::Viewer));
    }

    #[test]
    fn stable_ids_read_as_guids_text_or_hex() {
        let guid = [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(
            stable_id_text("objectGUID", &guid),
            "00112233-4455-6677-8899-aabbccddeeff"
        );
        assert_eq!(
            stable_id_text("entryUUID", b"8f3c6b1e-2d4a-4c1b-9e7f-0a1b2c3d4e5f"),
            "8f3c6b1e-2d4a-4c1b-9e7f-0a1b2c3d4e5f"
        );
        assert_eq!(stable_id_text("nsUniqueId", &[0x01, 0xfe]), "01fe");
    }

    #[test]
    fn a_directory_needs_tls_a_bare_host_and_attribute_names() {
        assert_eq!(check(&directory()), Ok(()));
        let starttls = Directory {
            url: "ldap://ldap.example.com".to_owned(),
            starttls: true,
            ..directory()
        };
        assert_eq!(check(&starttls), Ok(()));
        for (changed, words) in [
            (
                Directory {
                    url: "ldap://ldap.example.com".to_owned(),
                    ..directory()
                },
                "needs StartTLS",
            ),
            (
                Directory {
                    starttls: true,
                    ..directory()
                },
                "takes no StartTLS",
            ),
            (
                Directory {
                    url: "ldaps://ldap.example.com/dc=example".to_owned(),
                    ..directory()
                },
                "with no path",
            ),
            (
                Directory {
                    url: "ldaps://[2001:db8::10]:636".to_owned(),
                    ..directory()
                },
                "IPv6",
            ),
            (
                Directory {
                    url: "ldaps://dc1.corp.example.com:70000".to_owned(),
                    ..directory()
                },
                "optional port",
            ),
            (
                Directory {
                    mappings: vec![Mapping {
                        group: "vpn-staff".to_owned(),
                        role: None,
                        vpn_group: None,
                    }],
                    ..directory()
                },
                "gives neither",
            ),
            (
                Directory {
                    bind: Bind::Pattern {
                        pattern: "uid=admin,ou=people,dc=example".to_owned(),
                    },
                    ..directory()
                },
                "{user} once",
            ),
            (
                Directory {
                    stable_id: "object GUID".to_owned(),
                    ..directory()
                },
                "stable ID",
            ),
            (
                Directory {
                    bind: Bind::Search {
                        service_dn: "cn=svc".to_owned(),
                        service_password: Secret::new(String::new()),
                        base: "dc=example".to_owned(),
                        attribute: "uid".to_owned(),
                    },
                    ..directory()
                },
                "binds as nobody",
            ),
        ] {
            let error = check(&changed).unwrap_err();
            assert!(error.contains(words), "{words}: {error}");
        }
    }
}
