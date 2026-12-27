//! Sign-in through an outside identity provider or an LDAP directory, in
//! the helper: the sign-ins sent to a provider and waiting for its reply,
//! and what happens to a person a provider or a directory signed in to the
//! panel or the user portal: linked accounts sign in, a first sign-in from
//! a mapped group creates an account, and everyone else is refused. The
//! exchanges themselves are `crate::oidcclient`'s and `crate::ldapclient`'s;
//! this module works on their verified results.

use std::collections::HashMap;

use crate::identities::{self, Mapped, Provider};
use crate::profiles::Profiles;
use crate::store::{self, Admin, Role};
use crate::{secret, vpnusers};

/// Seconds a sign-in sent to a provider waits for the person to come back.
pub const PENDING_FOR: u64 = 600;

/// The most sign-ins that wait at once, so that many started sign-ins
/// cannot grow the helper's memory without limit.
pub const MAX_PENDING: usize = 1024;

/// The most sign-ins one address keeps waiting: starting another drops
/// that address's oldest, so one address cannot fill the store.
pub const MAX_PENDING_PER_ADDRESS: usize = 8;

/// Why a sign-in was sent to the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// To sign in to the panel.
    SignIn,
    /// To link the provider account to the admin account `admin`, from that
    /// admin's own session or from an owner's link invitation.
    Link { admin: String },
    /// To sign in to the user portal.
    PortalSignIn,
    /// To link the provider account to the VPN user `user`, from that user's
    /// own portal session or from an admin's link invitation.
    PortalLink { user: String },
}

impl Purpose {
    /// Whether the sign-in is the user portal's.
    pub fn portal(&self) -> bool {
        matches!(self, Purpose::PortalSignIn | Purpose::PortalLink { .. })
    }
}

/// A sign-in sent to a provider, waiting for the person to come back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub provider: String,
    pub nonce: String,
    pub verifier: String,
    pub purpose: Purpose,
    /// The SHA-256 of the value the browser keeps in a cookie, so that only
    /// the browser that started the sign-in can finish it.
    pub binding: [u8; 32],
    /// The address the browser connected from.
    pub from: String,
    pub started: u64,
}

/// The sign-ins waiting for a provider's reply, kept under the SHA-256 of
/// their state.
#[derive(Debug, Default)]
pub struct PendingSignIns {
    waiting: HashMap<[u8; 32], Pending>,
}

impl PendingSignIns {
    /// Stores `pending` under `state`, after dropping those past
    /// `PENDING_FOR`. An address with `MAX_PENDING_PER_ADDRESS` waiting
    /// loses its oldest, and a store with `MAX_PENDING` waiting loses its
    /// oldest, so a new sign-in always finds room.
    pub fn insert(&mut self, state: &str, pending: Pending, now: u64) {
        self.waiting
            .retain(|_, waiting| now.saturating_sub(waiting.started) < PENDING_FOR);
        let same_address = self
            .waiting
            .values()
            .filter(|waiting| waiting.from == pending.from)
            .count();
        if same_address >= MAX_PENDING_PER_ADDRESS {
            self.drop_oldest(|waiting| waiting.from == pending.from);
        }
        if self.waiting.len() >= MAX_PENDING {
            self.drop_oldest(|_| true);
        }
        self.waiting.insert(secret::digest(state), pending);
    }

    /// Drops the oldest waiting sign-in that `matches`.
    fn drop_oldest(&mut self, matches: impl Fn(&Pending) -> bool) {
        let oldest = self
            .waiting
            .iter()
            .filter(|(_, waiting)| matches(waiting))
            .min_by_key(|(_, waiting)| waiting.started)
            .map(|(key, _)| *key);
        if let Some(key) = oldest {
            self.waiting.remove(&key);
        }
    }

    /// Removes and returns the sign-in started with `state`, when it is
    /// still waiting and `binding` is the browser's value; a state that is
    /// spent, expired or unknown, or a binding from another browser, gives
    /// nothing, and an entry whose binding fails is spent too.
    pub fn take(&mut self, state: &str, binding: &str, now: u64) -> Option<Pending> {
        let pending = self.waiting.remove(&secret::digest(state))?;
        if now.saturating_sub(pending.started) >= PENDING_FOR {
            return None;
        }
        if !secret::equal(&secret::digest(binding), &pending.binding) {
            return None;
        }
        Some(pending)
    }
}

/// A person the provider signed in: the issuer and subject the ID token
/// named, the names it gave, and their groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub issuer: String,
    pub subject: String,
    pub preferred_username: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
}

/// Where a verified person came from, as the outcomes name it: a provider
/// or a directory, and what the person's groups there map to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub mapped: Mapped,
}

impl<'a> Source<'a> {
    /// `provider`, with `verified`'s groups mapped by its mappings.
    pub fn provider(provider: &'a Provider, verified: &Verified) -> Source<'a> {
        Source {
            id: &provider.id,
            name: &provider.name,
            mapped: identities::map_groups(&provider.mappings, &verified.groups),
        }
    }
}

/// What a verified admin sign-in comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminOutcome {
    /// Sign the admin `name` in; when `role` is set, their groups map to it
    /// and it becomes their role, set by `provider`'s mappings.
    SignIn { name: String, role: Option<Role> },
    /// Make the admin `name` with `role` from the mappings and the identity
    /// linked, then sign them in.
    Create { name: String, role: Role },
    /// Link the identity to the admin `name`; `already` when it was linked
    /// to that admin before.
    Link { name: String, already: bool },
    /// Refuse: `audit` for the audit log, `message` for the person.
    Refuse { audit: String, message: String },
}

fn refuse(audit: impl Into<String>, message: impl Into<String>) -> AdminOutcome {
    AdminOutcome::Refuse {
        audit: audit.into(),
        message: message.into(),
    }
}

/// The admin linked to `verified`'s issuer and subject, if any.
fn linked<'a>(admins: &'a [Admin], verified: &Verified) -> Option<&'a Admin> {
    admins.iter().find(|admin| {
        admin
            .identities
            .iter()
            .any(|identity| identity.is(&verified.issuer, &verified.subject))
    })
}

/// What `verified`, back from `source` for `purpose`, comes to among
/// `admins`.
pub fn admin_outcome_from(
    admins: &[Admin],
    source: &Source,
    verified: &Verified,
    purpose: &Purpose,
) -> AdminOutcome {
    let owner = linked(admins, verified);
    match purpose {
        Purpose::PortalSignIn | Purpose::PortalLink { .. } => refuse(
            "a sign-in started for the user portal came back to the panel",
            "This sign-in started on the user portal. Start it again here.",
        ),
        Purpose::Link { admin } => match owner {
            Some(other) if other.name != *admin => refuse(
                format!(
                    "the {} account is already linked to the admin {}",
                    source.name, other.name
                ),
                format!(
                    "That {} account is already linked to another ocpanel account. Unlink it there first.",
                    source.name
                ),
            ),
            Some(_) => AdminOutcome::Link {
                name: admin.clone(),
                already: true,
            },
            None => AdminOutcome::Link {
                name: admin.clone(),
                already: false,
            },
        },
        Purpose::SignIn => match owner {
            Some(admin) => match source.mapped.role {
                Some(role) => AdminOutcome::SignIn {
                    name: admin.name.clone(),
                    role: Some(keep_an_owner(admins, admin, role)),
                },
                None if admin.role_from.as_deref() == Some(source.id) => refuse(
                    format!(
                        "the admin {}'s groups at {} no longer map to an admin role",
                        admin.name, source.name
                    ),
                    format!(
                        "Your groups at {} no longer give you access to this panel. Ask an owner.",
                        source.name
                    ),
                ),
                None => AdminOutcome::SignIn {
                    name: admin.name.clone(),
                    role: None,
                },
            },
            None => match source.mapped.role {
                Some(role) => AdminOutcome::Create {
                    name: new_name(admins, verified),
                    role,
                },
                None => refuse(
                    format!(
                        "no admin is linked to this {} account and its groups map to no admin role",
                        source.name
                    ),
                    format!(
                        "No ocpanel account is linked to this {} account. Sign in with your password and link it on your account page, or ask an owner.",
                        source.name
                    ),
                ),
            },
        },
    }
}

/// `role` for `admin`, or Owner when `admin` is the server's only owner, so
/// a mapping never leaves the server with no owner.
fn keep_an_owner(admins: &[Admin], admin: &Admin, role: Role) -> Role {
    let other_owner = admins
        .iter()
        .any(|other| other.name != admin.name && other.role == Role::Owner);
    match (admin.role, role, other_owner) {
        (Role::Owner, Role::Operator | Role::Viewer, false) => Role::Owner,
        _ => role,
    }
}

/// An admin name for a person the provider signed in: their preferred
/// user name, else their email, else "user", in lower case, with "-2",
/// "-3" and on added until no admin has it.
pub fn new_name(admins: &[Admin], verified: &Verified) -> String {
    derived_name(
        verified,
        |name| store::name_problem(name).is_none(),
        |name| admins.iter().any(|admin| admin.name == name),
        store::MAX_NAME_LEN,
    )
}

/// A VPN user name for a person the provider signed in, chosen as
/// [`new_name`] chooses an admin name, among the VPN users `names`.
pub fn new_vpn_name(names: &[String], verified: &Verified) -> String {
    derived_name(
        verified,
        |name| vpnusers::check_name(name, "user name").is_ok(),
        |name| names.iter().any(|known| known == name),
        vpnusers::MAX_NAME_LEN,
    )
}

/// The first of `verified`'s preferred user name and email, in lower case,
/// that `fits`, else "user", with "-2", "-3" and on added until it is not
/// `taken`, cut to keep within `max_len` bytes.
fn derived_name(
    verified: &Verified,
    fits: impl Fn(&str) -> bool,
    taken: impl Fn(&str) -> bool,
    max_len: usize,
) -> String {
    let candidates = [
        verified.preferred_username.as_deref(),
        verified.email.as_deref(),
    ];
    let base = candidates
        .into_iter()
        .flatten()
        .map(str::to_ascii_lowercase)
        .find(|name| fits(name))
        .unwrap_or_else(|| "user".to_owned());
    if !taken(&base) {
        return base;
    }
    let mut number = 2u32;
    loop {
        let suffix = format!("-{number}");
        let room = max_len - suffix.len();
        let stem: String = base.chars().take(room).collect();
        let name = format!("{stem}{suffix}");
        if !taken(&name) {
            return name;
        }
        number += 1;
    }
}

/// What a verified sign-in to the user portal comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VpnOutcome {
    /// Sign the VPN user `name` in; when `groups` is set, their provider
    /// groups map to those VPN groups and they become theirs, set by the
    /// provider's mappings.
    SignIn {
        name: String,
        groups: Option<Vec<String>>,
    },
    /// Make the VPN user `name` in `groups` from the mappings, with the
    /// identity linked, then sign them in.
    Create { name: String, groups: Vec<String> },
    /// Link the identity to the VPN user `name`; `already` when it was
    /// linked to that user before.
    Link { name: String, already: bool },
    /// Refuse: `audit` for the audit log, `message` for the person.
    Refuse { audit: String, message: String },
}

fn refuse_vpn(audit: impl Into<String>, message: impl Into<String>) -> VpnOutcome {
    VpnOutcome::Refuse {
        audit: audit.into(),
        message: message.into(),
    }
}

/// What `verified`, back from `source` for `purpose`, comes to among the
/// VPN users `names` and their `profiles`; `password_form` tells whether
/// the portal still takes VPN passwords.
pub fn vpn_outcome_from(
    names: &[String],
    profiles: &Profiles,
    source: &Source,
    verified: &Verified,
    purpose: &Purpose,
    password_form: bool,
) -> VpnOutcome {
    let owner = profiles.linked_user(&verified.issuer, &verified.subject);
    match purpose {
        Purpose::SignIn | Purpose::Link { .. } => refuse_vpn(
            "a sign-in started for the panel came back to the user portal",
            "This sign-in started on the admin panel. Start it again here.",
        ),
        Purpose::PortalLink { user } => match owner {
            Some(other) if other != user => refuse_vpn(
                format!(
                    "the {} account is already linked to the VPN user {other}",
                    source.name
                ),
                format!(
                    "That {} account is already linked to another VPN account. Unlink it there first.",
                    source.name
                ),
            ),
            Some(_) => VpnOutcome::Link {
                name: user.clone(),
                already: true,
            },
            None => VpnOutcome::Link {
                name: user.clone(),
                already: false,
            },
        },
        Purpose::PortalSignIn => {
            let vpn_groups = &source.mapped.vpn_groups;
            match owner {
                Some(name) if !names.iter().any(|known| known == name) => refuse_vpn(
                    format!(
                        "the {} account is linked to {name}, who is no longer a VPN user",
                        source.name
                    ),
                    "Your VPN account no longer exists. Ask an admin.",
                ),
                Some(name) if !vpn_groups.is_empty() => VpnOutcome::SignIn {
                    name: name.to_owned(),
                    groups: Some(vpn_groups.clone()),
                },
                Some(name) if profiles.groups_from(name) == Some(source.id) => refuse_vpn(
                    format!(
                        "the VPN user {name}'s groups at {} no longer map to a VPN group",
                        source.name
                    ),
                    format!(
                        "Your groups at {} no longer give you access to the portal. Ask an admin.",
                        source.name
                    ),
                ),
                Some(name) => VpnOutcome::SignIn {
                    name: name.to_owned(),
                    groups: None,
                },
                None if !vpn_groups.is_empty() => VpnOutcome::Create {
                    name: new_vpn_name(names, verified),
                    groups: vpn_groups.clone(),
                },
                None => refuse_vpn(
                    format!(
                        "no VPN user is linked to this {} account and its groups map to no VPN group",
                        source.name
                    ),
                    match password_form {
                        true => format!(
                            "No VPN account is linked to this {} account. Sign in with your VPN password and link it on your account page, or ask an admin.",
                            source.name
                        ),
                        false => format!(
                            "No VPN account is linked to this {} account. Ask an admin for a link invitation.",
                            source.name
                        ),
                    },
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::Secret;
    use crate::identities::{Applies, EmailFrom, GroupSource, LinkedIdentity, Mapping, Preset};

    const ISSUER: &str = "https://id.example.com/realms/staff";
    const NOW: u64 = 1_800_000_000;

    /// What `verified`, back from `provider` for `purpose`, comes to among
    /// `admins`.
    fn admin_outcome(
        admins: &[Admin],
        provider: &Provider,
        verified: &Verified,
        purpose: &Purpose,
    ) -> AdminOutcome {
        admin_outcome_from(
            admins,
            &Source::provider(provider, verified),
            verified,
            purpose,
        )
    }

    fn provider() -> Provider {
        Provider {
            id: "staff".to_owned(),
            name: "Staff sign-in".to_owned(),
            preset: Preset::Keycloak,
            issuer: ISSUER.to_owned(),
            client_id: "ocpanel".to_owned(),
            client_secret: Secret::new("a-long-client-secret".to_owned()),
            scopes: Vec::new(),
            applies: Applies::Both,
            groups: GroupSource::Claim {
                name: "groups".to_owned(),
            },
            allowed_domains: Vec::new(),
            ca_certificate: None,
            mappings: vec![
                Mapping {
                    group: "vpn-admins".to_owned(),
                    role: Some(Role::Owner),
                    vpn_group: None,
                },
                Mapping {
                    group: "helpdesk".to_owned(),
                    role: Some(Role::Operator),
                    vpn_group: None,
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

    fn admin(name: &str, role: Role, subject: Option<&str>) -> Admin {
        Admin {
            name: name.to_owned(),
            role,
            password_hash: "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaA".to_owned(),
            must_change_password: false,
            totp_secret: None,
            last_totp_step: None,
            enrollment_open: false,
            failed_logins: 0,
            locked_until: None,
            lockouts: crate::locks::Row::default(),
            created: 1,
            last_login: None,
            passkeys: Vec::new(),
            passkey_user: None,
            identities: subject
                .map(|subject| LinkedIdentity {
                    provider: "staff".to_owned(),
                    issuer: ISSUER.to_owned(),
                    subject: subject.to_owned(),
                    label: None,
                    linked: 1,
                    last_used: None,
                })
                .into_iter()
                .collect(),
            role_from: None,
        }
    }

    fn verified(subject: &str, groups: &[&str]) -> Verified {
        Verified {
            issuer: ISSUER.to_owned(),
            subject: subject.to_owned(),
            preferred_username: Some("Ida.Lund".to_owned()),
            email: Some("ida@example.com".to_owned()),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
        }
    }

    fn pending(binding: &str) -> Pending {
        Pending {
            provider: "staff".to_owned(),
            nonce: "nonce".to_owned(),
            verifier: "verifier".to_owned(),
            purpose: Purpose::SignIn,
            binding: secret::digest(binding),
            from: "192.0.2.10".to_owned(),
            started: NOW,
        }
    }

    #[test]
    fn a_pending_sign_in_finishes_once_from_its_own_browser_in_time() {
        let mut waiting = PendingSignIns::default();
        waiting.insert("state-1", pending("cookie-1"), NOW);
        assert_eq!(
            waiting
                .take("state-1", "cookie-1", NOW + 30)
                .unwrap()
                .provider,
            "staff"
        );
        assert_eq!(waiting.take("state-1", "cookie-1", NOW + 31), None);

        waiting.insert("state-2", pending("cookie-2"), NOW);
        assert_eq!(waiting.take("state-2", "another-browser", NOW + 1), None);
        assert_eq!(waiting.take("state-2", "cookie-2", NOW + 2), None);

        waiting.insert("state-3", pending("cookie-3"), NOW);
        assert_eq!(waiting.take("state-3", "cookie-3", NOW + PENDING_FOR), None);
        assert_eq!(waiting.take("never-started", "cookie-3", NOW), None);
    }

    #[test]
    fn one_address_keeps_only_its_newest_sign_ins() {
        let mut waiting = PendingSignIns::default();
        for (number, started) in (0..=MAX_PENDING_PER_ADDRESS).zip(NOW..) {
            let mut entry = pending("c");
            entry.started = started;
            waiting.insert(&format!("mine-{number}"), entry, started);
        }
        assert_eq!(waiting.waiting.len(), MAX_PENDING_PER_ADDRESS);
        assert_eq!(waiting.take("mine-0", "c", NOW + 20), None);
        let newest = format!("mine-{MAX_PENDING_PER_ADDRESS}");
        assert!(waiting.take(&newest, "c", NOW + 20).is_some());
    }

    #[test]
    fn a_full_store_drops_its_oldest_and_expired_sign_ins_make_room() {
        let mut waiting = PendingSignIns::default();
        for number in 0..MAX_PENDING {
            let mut entry = pending("c");
            entry.from = format!("2001:db8::{number:x}");
            entry.started = if number == 0 { NOW } else { NOW + 1 };
            waiting.insert(&format!("state-{number}"), entry, NOW + 1);
        }
        let mut newest = pending("c");
        newest.from = "203.0.113.7".to_owned();
        newest.started = NOW + 2;
        waiting.insert("newest", newest, NOW + 2);
        assert_eq!(waiting.waiting.len(), MAX_PENDING);
        assert_eq!(waiting.take("state-0", "c", NOW + 3), None);
        assert!(waiting.take("state-1", "c", NOW + 3).is_some());
        assert!(waiting.take("newest", "c", NOW + 3).is_some());

        let mut later = pending("c");
        later.started = NOW + PENDING_FOR + 2;
        waiting.insert("later", later, NOW + PENDING_FOR + 2);
        assert_eq!(waiting.waiting.len(), 1);
    }

    #[test]
    fn a_linked_admin_signs_in_with_the_role_their_groups_map_to() {
        let admins = [
            admin("ida", Role::Viewer, Some("sub-ida")),
            admin("root", Role::Owner, None),
        ];
        assert_eq!(
            admin_outcome(
                &admins,
                &provider(),
                &verified("sub-ida", &["helpdesk", "staff"]),
                &Purpose::SignIn
            ),
            AdminOutcome::SignIn {
                name: "ida".to_owned(),
                role: Some(Role::Operator)
            }
        );
        assert_eq!(
            admin_outcome(
                &admins,
                &provider(),
                &verified("sub-ida", &["elsewhere"]),
                &Purpose::SignIn
            ),
            AdminOutcome::SignIn {
                name: "ida".to_owned(),
                role: None
            }
        );
    }

    #[test]
    fn someone_whose_mapped_groups_are_gone_is_refused() {
        let mut ida = admin("ida", Role::Operator, Some("sub-ida"));
        ida.role_from = Some("staff".to_owned());
        let admins = [ida, admin("root", Role::Owner, None)];
        let outcome = admin_outcome(
            &admins,
            &provider(),
            &verified("sub-ida", &["staff"]),
            &Purpose::SignIn,
        );
        assert!(
            matches!(outcome, AdminOutcome::Refuse { ref message, .. } if message.contains("no longer")),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_first_sign_in_from_a_mapped_group_makes_an_account_and_others_are_refused() {
        let admins = [admin("root", Role::Owner, None)];
        assert_eq!(
            admin_outcome(
                &admins,
                &provider(),
                &verified("sub-new", &["vpn-admins"]),
                &Purpose::SignIn
            ),
            AdminOutcome::Create {
                name: "ida.lund".to_owned(),
                role: Role::Owner
            }
        );
        let outcome = admin_outcome(
            &admins,
            &provider(),
            &verified("sub-new", &["staff"]),
            &Purpose::SignIn,
        );
        assert!(
            matches!(outcome, AdminOutcome::Refuse { ref message, .. } if message.contains("link it")),
            "{outcome:?}"
        );
    }

    #[test]
    fn linking_goes_to_the_named_account_unless_another_has_it() {
        let admins = [
            admin("ida", Role::Viewer, None),
            admin("sam", Role::Owner, Some("sub-sam")),
        ];
        let link = |name: &str| Purpose::Link {
            admin: name.to_owned(),
        };
        assert_eq!(
            admin_outcome(
                &admins,
                &provider(),
                &verified("sub-ida", &[]),
                &link("ida")
            ),
            AdminOutcome::Link {
                name: "ida".to_owned(),
                already: false
            }
        );
        assert_eq!(
            admin_outcome(
                &admins,
                &provider(),
                &verified("sub-sam", &[]),
                &link("sam")
            ),
            AdminOutcome::Link {
                name: "sam".to_owned(),
                already: true
            }
        );
        let outcome = admin_outcome(
            &admins,
            &provider(),
            &verified("sub-sam", &[]),
            &link("ida"),
        );
        assert!(
            matches!(outcome, AdminOutcome::Refuse { ref message, .. } if message.contains("another")),
            "{outcome:?}"
        );
    }

    #[test]
    fn a_mapping_never_demotes_the_only_owner() {
        let only = [
            admin("root", Role::Owner, Some("sub-root")),
            admin("ida", Role::Viewer, None),
        ];
        assert_eq!(
            admin_outcome(
                &only,
                &provider(),
                &verified("sub-root", &["helpdesk"]),
                &Purpose::SignIn
            ),
            AdminOutcome::SignIn {
                name: "root".to_owned(),
                role: Some(Role::Owner)
            }
        );
        let two = [
            admin("root", Role::Owner, Some("sub-root")),
            admin("sam", Role::Owner, None),
        ];
        assert_eq!(
            admin_outcome(
                &two,
                &provider(),
                &verified("sub-root", &["helpdesk"]),
                &Purpose::SignIn
            ),
            AdminOutcome::SignIn {
                name: "root".to_owned(),
                role: Some(Role::Operator)
            }
        );
    }

    #[test]
    fn a_new_name_comes_from_the_provider_and_is_made_unique() {
        let none: [Admin; 0] = [];
        assert_eq!(new_name(&none, &verified("s", &[])), "ida.lund");
        let mut odd = verified("s", &[]);
        odd.preferred_username = Some("Ida Lund".to_owned());
        assert_eq!(new_name(&none, &odd), "ida@example.com");
        odd.email = None;
        assert_eq!(new_name(&none, &odd), "user");
        let taken = [
            admin("ida.lund", Role::Viewer, None),
            admin("ida.lund-2", Role::Viewer, None),
        ];
        assert_eq!(new_name(&taken, &verified("s", &[])), "ida.lund-3");
        let mut long = verified("s", &[]);
        long.preferred_username = Some("a".repeat(store::MAX_NAME_LEN));
        let full = [admin(&"a".repeat(store::MAX_NAME_LEN), Role::Viewer, None)];
        let made = new_name(&full, &long);
        assert_eq!(made.len(), store::MAX_NAME_LEN);
        assert!(made.ends_with("-2"));
    }
}
