//! Who of the users and groups an app names cannot open it now, judged as the
//! portal judges a connection to the app, and the changes to the firewall
//! draft that would let them: joining an address group that an allow rule
//! takes its sources from, or a new allow rule first in the list. Each change
//! is made to a copy of the draft, by the code the Firewall page's edits go
//! through, and offered only when the copy lets them through.

use std::net::IpAddr;

use super::firewall_policy::{change_draft, isolation_kept};
use super::web_apps::Judging;
use super::*;
use crate::catalog;
use crate::config::Host;
use crate::policy::{
    Action, Address, AddressGroup, AddressObject, Entry, Policy, Ports, Service as RuleService,
};
use crate::protocol::{
    AccessAdvisory, AccessFix, AppAccess, FirewallEdit, FixChoice, Principal, Resolved, RuleForm,
};
use crate::webapps;

/// A fix an admin chose on the panel's Apps page.
pub(super) struct Chosen<'a> {
    pub(super) app: &'a str,
    pub(super) who: &'a Principal,
    pub(super) choice: &'a FixChoice,
    pub(super) resolved: &'a [Resolved],
}

/// Whom an advisory is about, the groups they are judged in, and what they
/// would open: the app's host, its addresses and its TCP port.
struct Opening<'a> {
    who: &'a Principal,
    groups: &'a [String],
    host: &'a Host,
    addresses: &'a [IpAddr],
    port: u16,
}

/// A change offered to let someone open an app, and the draft edits that
/// make it.
struct Candidate {
    fix: AccessFix,
    edits: Vec<FirewallEdit>,
}

/// An app the panel's Apps page judges: any the portal connects to for its
/// users.
struct Listed {
    /// Its kind and name, such as `web/wiki`.
    key: String,
    title: String,
    /// What a message calls it, such as "the web app wiki", and a new rule's
    /// remark.
    words: String,
    remark: String,
    /// What the server connects to for it; the web process resolves a name.
    host: Host,
    port: u16,
    users: Vec<String>,
    groups: Vec<String>,
}

impl Listed {
    /// `entry`, the app `name`, which messages call a `noun`, at `host` and
    /// `port`, without the users and groups whose last day has passed on the
    /// date `today`.
    fn of<T: catalog::Entry>(
        name: &str,
        entry: &T,
        noun: &str,
        host: &Host,
        port: u16,
        today: &str,
    ) -> Listed {
        let checks = entry.checks();
        Listed {
            key: format!("{}/{name}", T::KEY),
            title: entry.title().to_owned(),
            words: format!("the {noun} {name}"),
            remark: capitalized(&format!("{noun} {}", entry.title())),
            host: host.clone(),
            port,
            users: lasting(entry.users(), |user| checks.user_lasts(user, today)),
            groups: lasting(entry.groups(), |group| checks.group_lasts(group, today)),
        }
    }
}

impl Service {
    /// The panel's Apps page's advisories: for each app, who of the users and
    /// groups it names cannot open it now, why, and what would let them.
    pub(super) fn web_apps_access(
        &mut self,
        token: &str,
        resolved: &[Resolved],
        now: u64,
    ) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        let judging = self.judging(now)?;
        let today = self.server_time(now)?.today;
        let applied = self.firewall_policy.applied().clone();
        let draft = self.firewall_policy.draft().cloned();
        let base = match &draft {
            Some(draft) => draft.clone(),
            None => applied.clone(),
        };
        let mut access = Vec::new();
        for app in self.listed(&today) {
            let addresses = match addresses_of(&app, resolved) {
                Ok(addresses) => addresses,
                Err(why) => {
                    access.push(AppAccess {
                        app: app.key,
                        unresolved: Some(why),
                        advisories: Vec::new(),
                    });
                    continue;
                }
            };
            let mut advisories = Vec::new();
            for who in principals(&app) {
                let groups = self.groups_of(&who)?;
                let opening = Opening {
                    who: &who,
                    groups: &groups,
                    host: &app.host,
                    addresses: &addresses,
                    port: app.port,
                };
                let Err(reason) = reaches(&applied, &opening, &judging) else {
                    continue;
                };
                let draft_allows = match &draft {
                    Some(draft) => reaches(draft, &opening, &judging).is_ok(),
                    None => false,
                };
                let fixes = match draft_allows {
                    true => Vec::new(),
                    false => candidates(&base, &applied, &opening, &app.remark, &judging)
                        .into_iter()
                        .map(|candidate| candidate.fix)
                        .collect(),
                };
                advisories.push(AccessAdvisory {
                    who: who.clone(),
                    reason,
                    draft_allows,
                    fixes,
                });
            }
            access.push(AppAccess {
                app: app.key,
                unresolved: None,
                advisories,
            });
        }
        let changes = match &draft {
            Some(draft) => crate::policy::changes(&applied, draft),
            None => Vec::new(),
        };
        Ok(Response::WebAppsAccess {
            apps: access,
            changes,
        })
    }

    /// Makes the change an admin chose from those WebAppsAccess offers,
    /// through the Firewall page's own edits, so it is checked, audited and
    /// kept in the draft as theirs are. Needs an owner or operator.
    pub(super) fn fix_web_app_access(
        &mut self,
        token: &str,
        csrf: &str,
        chosen: Chosen,
        now: u64,
    ) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        let today = self.server_time(now)?.today;
        let Some(app) = self
            .listed(&today)
            .into_iter()
            .find(|listed| listed.key == chosen.app)
        else {
            return Ok(Response::Invalid {
                message: format!("there is no app named {}", chosen.app),
            });
        };
        let listed = match chosen.who {
            Principal::User(name) => app.users.contains(name),
            Principal::Group(name) => app.groups.contains(name),
        };
        if !listed {
            return Ok(Response::Invalid {
                message: format!("{} does not name {}", app.words, named(chosen.who)),
            });
        }
        let addresses = match addresses_of(&app, chosen.resolved) {
            Ok(addresses) => addresses,
            Err(message) => return Ok(Response::Invalid { message }),
        };
        let groups = self.groups_of(chosen.who)?;
        let judging = self.judging(now)?;
        let applied = self.firewall_policy.applied().clone();
        let base = match self.firewall_policy.draft() {
            Some(draft) => draft.clone(),
            None => applied.clone(),
        };
        let opening = Opening {
            who: chosen.who,
            groups: &groups,
            host: &app.host,
            addresses: &addresses,
            port: app.port,
        };
        let found = candidates(&base, &applied, &opening, &app.remark, &judging)
            .into_iter()
            .find(|candidate| matches_choice(&candidate.fix, chosen.choice));
        let Some(candidate) = found else {
            return Ok(Response::Invalid {
                message: format!(
                    "that fix no longer applies to {} on {}",
                    named(chosen.who),
                    app.title
                ),
            });
        };
        for edit in candidate.edits {
            match self.edit_firewall(token, csrf, edit, now)? {
                Response::Done => {}
                other => return Ok(other),
            }
        }
        Ok(Response::Done)
    }

    /// The groups `who` is judged in: a user's own, or the group itself.
    fn groups_of(&mut self, who: &Principal) -> Result<Vec<String>, String> {
        match who {
            Principal::User(name) => self.user_groups(name),
            Principal::Group(name) => Ok(vec![name.clone()]),
        }
    }

    /// Every app the portal connects to for its users, as the page judges
    /// them on the date `today`: the web apps, the SSH hosts, the VNC
    /// desktops, the RDP desktops and remote apps, and the file shares.
    fn listed(&self, today: &str) -> Vec<Listed> {
        let web = self.web_apps.all().iter().map(|(name, app)| {
            let target = &app.target;
            Listed::of(name, app, "web app", &target.host, target.port, today)
        });
        let ssh =
            self.ssh_hosts.all().iter().map(|(name, host)| {
                Listed::of(name, host, "SSH host", &host.host, host.port, today)
            });
        let vnc = self.vnc_desktops.all().iter().map(|(name, desktop)| {
            let noun = "VNC desktop";
            Listed::of(name, desktop, noun, &desktop.host, desktop.port, today)
        });
        let rdp = self.rdp_desktops.all().iter().map(|(name, desktop)| {
            let noun = match desktop.program.is_empty() {
                true => "RDP desktop",
                false => "remote app",
            };
            Listed::of(name, desktop, noun, &desktop.host, desktop.port, today)
        });
        let files = self.file_shares.all().iter().map(|(name, share)| {
            let noun = "file share";
            Listed::of(name, share, noun, &share.host, share.port, today)
        });
        web.chain(ssh).chain(vnc).chain(rdp).chain(files).collect()
    }
}

/// Those of `names` that `lasts` lets in.
fn lasting(names: &[String], lasts: impl Fn(&str) -> bool) -> Vec<String> {
    names.iter().filter(|name| lasts(name)).cloned().collect()
}

/// The users and then the groups an app names.
fn principals(app: &Listed) -> Vec<Principal> {
    app.users
        .iter()
        .cloned()
        .map(Principal::User)
        .chain(app.groups.iter().cloned().map(Principal::Group))
        .collect()
}

/// How a message names `who`.
fn named(who: &Principal) -> String {
    match who {
        Principal::User(name) => format!("the user {name}"),
        Principal::Group(name) => format!("the group {name}"),
    }
}

/// The addresses an app is judged at: the address it is, or what the web
/// process resolved its host name to.
fn addresses_of(app: &Listed, resolved: &[Resolved]) -> Result<Vec<IpAddr>, String> {
    let host = match &app.host {
        Host::Address(address) => return Ok(vec![*address]),
        Host::Name(name) => name,
    };
    match resolved
        .iter()
        .find(|entry| entry.host.eq_ignore_ascii_case(host))
    {
        Some(entry) if !entry.addresses.is_empty() => Ok(entry.addresses.clone()),
        Some(entry) => Err(match &entry.problem {
            Some(problem) => problem.clone(),
            None => format!("{host} resolves to no address"),
        }),
        None => Err(format!("{host} was not resolved")),
    }
}

/// What `who` stands as in a rule or an address group.
fn address_of(who: &Principal) -> Address {
    match who {
        Principal::User(name) => Address::User(name.clone()),
        Principal::Group(name) => Address::Group(name.clone()),
    }
}

/// Whether the opening's user or group may connect to one of its addresses under
/// `policy`; the first refusal's label when none.
fn reaches(policy: &Policy, opening: &Opening, judging: &Judging) -> Result<(), String> {
    let user = match opening.who {
        Principal::User(name) => name.as_str(),
        Principal::Group(_) => "",
    };
    let mut first = None;
    for address in opening.addresses {
        match webapps::reach(
            policy,
            &judging.reach(user, opening.groups, opening.host, (*address, opening.port)),
        ) {
            Ok(()) => return Ok(()),
            Err(refusal) => {
                if first.is_none() {
                    first = Some(refusal);
                }
            }
        }
    }
    Err(match first {
        Some(refusal) => refusal.label(),
        None => "No address".to_owned(),
    })
}

/// The changes to `draft` that would let the opening through: joining each
/// address group an enabled allow rule takes its sources from, and a new
/// allow rule first in the list with `remark`, each offered only when a copy
/// of the draft with it made lets them through.
fn candidates(
    draft: &Policy,
    applied: &Policy,
    opening: &Opening,
    remark: &str,
    judging: &Judging,
) -> Vec<Candidate> {
    let member = address_of(opening.who);
    let mut offered: Vec<Candidate> = Vec::new();
    for rule in draft
        .rules
        .iter()
        .filter(|rule| rule.enabled && rule.action == Action::Allow)
    {
        let Address::Object(name) = &rule.from else {
            continue;
        };
        let Some(AddressObject::Group(group)) = draft.address_object(name) else {
            continue;
        };
        let offered_already = offered.iter().any(|candidate| {
            matches!(&candidate.fix, AccessFix::JoinGroup { group: taken, .. } if taken.eq_ignore_ascii_case(&group.name))
        });
        if offered_already || group.members.contains(&member) {
            continue;
        }
        let mut members = group.members.clone();
        members.push(member.clone());
        let edit = FirewallEdit::PutAddressGroup {
            object: AddressGroup {
                name: group.name.clone(),
                members,
                note: group.note.clone(),
            },
            replacing: Some(group.name.clone()),
        };
        let edits = vec![edit];
        if lets_through(draft, applied, &edits, opening, judging) {
            let own = format!("rule {}", rule.id);
            let widens = draft
                .uses_of_address(&group.name)
                .into_iter()
                .filter(|other| *other != own)
                .collect();
            offered.push(Candidate {
                fix: AccessFix::JoinGroup {
                    group: group.name.clone(),
                    rule: rule.id,
                    widens,
                },
                edits,
            });
        }
    }
    let edits: Vec<FirewallEdit> = opening
        .addresses
        .iter()
        .map(|address| FirewallEdit::AddRule {
            at: Some(0),
            rule: RuleForm {
                action: Action::Allow,
                from: member.clone(),
                to: Address::Network(crate::net::Network::host(*address)),
                service: RuleService::Entries(vec![Entry::Tcp(Ports {
                    first: opening.port,
                    last: opening.port,
                })]),
                log: false,
                schedule: None,
                last_day: None,
                remark: remark.to_owned(),
            },
        })
        .collect();
    if lets_through(draft, applied, &edits, opening, judging) {
        offered.push(Candidate {
            fix: AccessFix::NewRule {
                addresses: opening.addresses.to_vec(),
                port: opening.port,
            },
            edits,
        });
    }
    offered
}

/// Whether `edits`, made to a copy of `draft` as the Firewall page makes
/// them, let the opening through.
fn lets_through(
    draft: &Policy,
    applied: &Policy,
    edits: &[FirewallEdit],
    opening: &Opening,
    judging: &Judging,
) -> bool {
    let mut tried = draft.clone();
    for edit in edits {
        if change_draft(&mut tried, applied, edit, isolation_kept(), "", 0).is_err() {
            return false;
        }
    }
    reaches(&tried, opening, judging).is_ok()
}

/// Whether the offered `fix` is the one `choice` names.
fn matches_choice(fix: &AccessFix, choice: &FixChoice) -> bool {
    match (fix, choice) {
        (AccessFix::JoinGroup { group, .. }, FixChoice::JoinGroup { group: chosen }) => {
            group.eq_ignore_ascii_case(chosen)
        }
        (AccessFix::NewRule { .. }, FixChoice::NewRule) => true,
        (AccessFix::JoinGroup { .. }, FixChoice::NewRule)
        | (AccessFix::NewRule { .. }, FixChoice::JoinGroup { .. }) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Network;
    use crate::policy::{Day, Rule};
    use crate::policy_firewall::{Moment, ServerTime};

    fn rule(id: u64, action: Action, from: Address, to: Address) -> Rule {
        Rule {
            id,
            action,
            from,
            to,
            service: RuleService::Any,
            enabled: true,
            log: false,
            schedule: None,
            last_day: None,
            remark: String::new(),
            kept: None,
            by: "owner".to_owned(),
            created: 0,
        }
    }

    fn judging() -> Judging {
        Judging {
            time: ServerTime {
                today: "2027-01-18".to_owned(),
                moment: Moment {
                    day: Day::Monday,
                    minute: 600,
                    offset: 0,
                },
            },
            pools: vec![Network::parse("192.168.99.0/24").unwrap()],
            own: vec!["10.0.0.1".parse().unwrap()],
            names: std::sync::Arc::default(),
            now: 0,
        }
    }

    /// A policy whose one allow rule lets the address group "Staff" connect to
    /// 10.0.0.0/24; the group contains the VPN group staff.
    fn policy() -> Policy {
        Policy {
            rules: vec![rule(
                1,
                Action::Allow,
                Address::Object("Staff".to_owned()),
                Address::Network(Network::parse("10.0.0.0/24").unwrap()),
            )],
            address_groups: vec![AddressGroup {
                name: "Staff".to_owned(),
                members: vec![Address::Group("staff".to_owned())],
                note: String::new(),
            }],
            ..Policy::default()
        }
    }

    fn opening<'a>(
        who: &'a Principal,
        groups: &'a [String],
        addresses: &'a [IpAddr],
    ) -> Opening<'a> {
        Opening {
            who,
            groups,
            host: &Host::Address(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            addresses,
            port: 8080,
        }
    }

    #[test]
    fn someone_outside_the_rule_gets_both_fixes_and_a_member_none() {
        let policy = policy();
        let addresses: Vec<IpAddr> = vec!["10.0.0.5".parse().unwrap()];
        let alex = Principal::User("alex".to_owned());
        let none: Vec<String> = Vec::new();
        let outside = opening(&alex, &none, &addresses);
        assert_eq!(
            reaches(&policy, &outside, &judging()),
            Err("No allow rule".to_owned())
        );
        let offered: Vec<AccessFix> = candidates(&policy, &policy, &outside, "Wiki", &judging())
            .into_iter()
            .map(|candidate| candidate.fix)
            .collect();
        assert_eq!(
            offered,
            [
                AccessFix::JoinGroup {
                    group: "Staff".to_owned(),
                    rule: 1,
                    widens: Vec::new()
                },
                AccessFix::NewRule {
                    addresses: addresses.clone(),
                    port: 8080
                }
            ]
        );
        let staff = vec!["staff".to_owned()];
        assert!(reaches(&policy, &opening(&alex, &staff, &addresses), &judging()).is_ok());
    }

    #[test]
    fn a_deny_above_the_rule_leaves_only_a_new_rule_first() {
        let mut policy = policy();
        policy.rules.insert(
            0,
            rule(
                2,
                Action::Deny,
                Address::User("alex".to_owned()),
                Address::Anywhere,
            ),
        );
        let addresses: Vec<IpAddr> = vec!["10.0.0.5".parse().unwrap()];
        let alex = Principal::User("alex".to_owned());
        let none: Vec<String> = Vec::new();
        let outside = opening(&alex, &none, &addresses);
        assert_eq!(
            reaches(&policy, &outside, &judging()),
            Err("Denied by rule 2".to_owned())
        );
        let offered = candidates(&policy, &policy, &outside, "Wiki", &judging());
        assert_eq!(offered.len(), 1);
        assert!(matches!(offered[0].fix, AccessFix::NewRule { .. }));
        assert!(matches!(
            &offered[0].edits[..],
            [FirewallEdit::AddRule { at: Some(0), .. }]
        ));
    }

    #[test]
    fn the_servers_own_address_gets_no_fix() {
        let policy = policy();
        let addresses: Vec<IpAddr> = vec!["10.0.0.1".parse().unwrap()];
        let staff = Principal::Group("staff".to_owned());
        let groups = vec!["staff".to_owned()];
        let own = opening(&staff, &groups, &addresses);
        assert_eq!(
            reaches(&policy, &own, &judging()),
            Err("Server's own address".to_owned())
        );
        assert!(candidates(&policy, &policy, &own, "Wiki", &judging()).is_empty());
    }

    #[test]
    fn joining_a_shared_group_names_the_other_rules_it_widens() {
        let mut policy = policy();
        policy.rules.push(rule(
            3,
            Action::Allow,
            Address::Object("Staff".to_owned()),
            Address::Network(Network::parse("10.9.0.0/16").unwrap()),
        ));
        let addresses: Vec<IpAddr> = vec!["10.0.0.5".parse().unwrap()];
        let alex = Principal::User("alex".to_owned());
        let none: Vec<String> = Vec::new();
        let offered = candidates(
            &policy,
            &policy,
            &opening(&alex, &none, &addresses),
            "Wiki",
            &judging(),
        );
        assert_eq!(
            offered[0].fix,
            AccessFix::JoinGroup {
                group: "Staff".to_owned(),
                rule: 1,
                widens: vec!["rule 3".to_owned()]
            }
        );
    }

    #[test]
    fn a_choice_matches_the_fix_it_names() {
        let join = AccessFix::JoinGroup {
            group: "Staff".to_owned(),
            rule: 1,
            widens: Vec::new(),
        };
        let new = AccessFix::NewRule {
            addresses: Vec::new(),
            port: 80,
        };
        assert!(matches_choice(
            &join,
            &FixChoice::JoinGroup {
                group: "staff".to_owned()
            }
        ));
        assert!(!matches_choice(&join, &FixChoice::NewRule));
        assert!(matches_choice(&new, &FixChoice::NewRule));
        assert!(!matches_choice(
            &new,
            &FixChoice::JoinGroup {
                group: "Staff".to_owned()
            }
        ));
    }
}
