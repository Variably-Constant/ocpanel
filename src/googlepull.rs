//! What a Google Workspace pull reads: the members of each Google group an
//! identity provider maps to a VPN group, through the Admin SDK with the
//! provider's service account, and the VPN groups each person's groups give
//! by the provider's mappings, as a sign-in through the provider maps them.

use std::collections::{BTreeMap, BTreeSet};

use crate::identities::{self, GroupSource, Provider};
use crate::oidcexchange::{self, GOOGLE_GROUPS_SCOPE, GOOGLE_USERS_SCOPE, Sources};

/// The setting that holds the minutes between pulls.
pub const MINUTES: &str = "GOOGLE_PULL_MINUTES";

/// Minutes between pulls when GOOGLE_PULL_MINUTES is unset.
pub const DEFAULT_MINUTES: u64 = 15;

/// The minutes between pulls: GOOGLE_PULL_MINUTES, a whole number from 1
/// up, else DEFAULT_MINUTES.
pub fn minutes(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<u64, String> {
    let Some(text) = get(MINUTES)?
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
    else {
        return Ok(DEFAULT_MINUTES);
    };
    match text.parse::<u64>() {
        Ok(0) => Err(format!("{MINUTES} must be 1 or more")),
        Ok(minutes) => Ok(minutes),
        Err(error) => Err(format!(
            "{MINUTES} is not a whole number of minutes: {error}"
        )),
    }
}

/// One directory's pull: the directory, its provider, and where the Admin
/// SDK is.
#[derive(Debug, Clone)]
pub struct Job {
    pub directory: u64,
    pub provider: Provider,
    pub sources: Sources,
}

/// A person the pull found: their Google account's ID and primary email,
/// whether the account is suspended, and the VPN groups their mapped groups
/// give, in mapping order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub id: String,
    pub email: String,
    pub suspended: bool,
    pub vpn_groups: Vec<String>,
}

/// What a job came to: the people it found, ordered by account ID, or why
/// it failed; and why it could not tell who is suspended, when it could
/// not.
#[derive(Debug, Clone)]
pub struct Pulled {
    pub directory: u64,
    pub people: Result<Vec<Person>, String>,
    pub unchecked: Option<String>,
}

/// The groups `provider` maps to a VPN group, each once, in mapping order.
pub fn mapped_groups(provider: &Provider) -> Vec<String> {
    let mut groups: Vec<String> = Vec::new();
    for mapping in &provider.mappings {
        let gives = mapping
            .vpn_group
            .as_deref()
            .is_some_and(|vpn_group| !vpn_group.is_empty());
        if gives && !groups.contains(&mapping.group) {
            groups.push(mapping.group.clone());
        }
    }
    groups
}

/// The people in `members`, each group's members by the group, with the
/// VPN groups `provider`'s mappings give each person's groups, and marked
/// suspended when `suspended` holds their account's ID. A person in no
/// mapped group is left out.
pub fn people(
    provider: &Provider,
    members: &[(String, Vec<oidcexchange::GoogleMember>)],
    suspended: &BTreeSet<String>,
) -> Vec<Person> {
    let mut found: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for (group, listed) in members {
        for member in listed {
            let entry = found
                .entry(member.id.clone())
                .or_insert_with(|| (member.email.clone(), Vec::new()));
            if !entry.1.contains(group) {
                entry.1.push(group.clone());
            }
        }
    }
    found
        .into_iter()
        .map(|(id, (email, groups))| Person {
            suspended: suspended.contains(&id),
            id,
            email,
            vpn_groups: identities::map_groups(&provider.mappings, &groups).vpn_groups,
        })
        .filter(|person| !person.vpn_groups.is_empty())
        .collect()
}

/// Reads `job`: every member of each mapped group with a token for the
/// groups scope, then the suspended accounts with a token for the users
/// scope. A service account not delegated the users scope still syncs
/// groups, and the pull says it could not check who is suspended.
pub fn read(job: &Job, now: u64) -> Pulled {
    match read_people(job, now) {
        Ok((people, unchecked)) => Pulled {
            directory: job.directory,
            people: Ok(people),
            unchecked,
        },
        Err(why) => Pulled {
            directory: job.directory,
            people: Err(why),
            unchecked: None,
        },
    }
}

fn read_people(job: &Job, now: u64) -> Result<(Vec<Person>, Option<String>), String> {
    let GroupSource::GoogleAdmin {
        service_account,
        admin,
    } = &job.provider.groups
    else {
        return Err(format!(
            "{} no longer reads groups through Google's Admin SDK",
            job.provider.name
        ));
    };
    let groups = mapped_groups(&job.provider);
    if groups.is_empty() {
        return Err(format!(
            "{} maps no Google group to a VPN group",
            job.provider.name
        ));
    }
    let agent = oidcexchange::agent(&job.provider)?;
    let account = service_account.expose();
    let token = oidcexchange::google_token(&agent, account, admin, GOOGLE_GROUPS_SCOPE, now)?;
    let mut members = Vec::new();
    for group in groups {
        let listed = oidcexchange::google_members(&agent, &job.sources, &token, &group)?;
        members.push((group, listed));
    }
    let (suspended, unchecked) =
        match oidcexchange::google_token(&agent, account, admin, GOOGLE_USERS_SCOPE, now) {
            Ok(users) => (
                oidcexchange::google_suspended(&agent, &job.sources, &users)?,
                None,
            ),
            Err(why) => (BTreeSet::new(), Some(why)),
        };
    Ok((people(&job.provider, &members, &suspended), unchecked))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identities::Mapping;
    use crate::oidcexchange::GoogleMember;

    fn member(id: &str, email: &str) -> GoogleMember {
        GoogleMember {
            id: id.to_owned(),
            email: email.to_owned(),
        }
    }

    #[test]
    fn the_interval_is_15_minutes_unless_set_to_a_whole_number_from_1() {
        let minutes_of = |value: Option<&str>| {
            minutes(&|name: &str| {
                assert_eq!(name, MINUTES);
                Ok(value.map(str::to_owned))
            })
        };
        assert_eq!(minutes_of(None), Ok(15));
        assert_eq!(minutes_of(Some(" ")), Ok(15));
        assert_eq!(minutes_of(Some("60")), Ok(60));
        for refused in ["0", "-5", "a while", "1.5"] {
            let error = minutes_of(Some(refused)).unwrap_err();
            assert!(error.contains(MINUTES), "{error}");
        }
    }

    #[test]
    fn people_get_the_vpn_groups_their_mapped_groups_give() {
        let mut provider = Provider {
            id: "google".to_owned(),
            name: "Google".to_owned(),
            preset: identities::Preset::Google,
            issuer: "https://accounts.google.com".to_owned(),
            client_id: "ocpanel".to_owned(),
            client_secret: crate::alerts::Secret::new("a-long-client-secret".to_owned()),
            scopes: Vec::new(),
            applies: identities::Applies::Portal,
            groups: GroupSource::None,
            allowed_domains: Vec::new(),
            ca_certificate: None,
            mappings: Vec::new(),
            email_from: identities::EmailFrom::FirstSignIn,
        };
        provider.mappings = vec![
            Mapping {
                group: "staff@example.com".to_owned(),
                role: None,
                vpn_group: Some("employees".to_owned()),
            },
            Mapping {
                group: "admins@example.com".to_owned(),
                role: None,
                vpn_group: None,
            },
            Mapping {
                group: "contractors@example.com".to_owned(),
                role: None,
                vpn_group: Some("contractors".to_owned()),
            },
        ];
        assert_eq!(
            mapped_groups(&provider),
            ["staff@example.com", "contractors@example.com"]
        );
        let members = [
            (
                "staff@example.com".to_owned(),
                vec![
                    member("1", "kim@example.com"),
                    member("2", "lee@example.com"),
                ],
            ),
            (
                "contractors@example.com".to_owned(),
                vec![member("1", "kim@example.com")],
            ),
        ];
        let suspended: BTreeSet<String> = ["2".to_owned(), "9".to_owned()].into();
        assert_eq!(
            people(&provider, &members, &suspended),
            [
                Person {
                    id: "1".to_owned(),
                    email: "kim@example.com".to_owned(),
                    suspended: false,
                    vpn_groups: vec!["employees".to_owned(), "contractors".to_owned()],
                },
                Person {
                    id: "2".to_owned(),
                    email: "lee@example.com".to_owned(),
                    suspended: true,
                    vpn_groups: vec!["employees".to_owned()],
                },
            ]
        );
    }
}
