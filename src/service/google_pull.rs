//! The Google Workspace pull as the helper runs it: the jobs its thread
//! reads each pass, what the people it found make of the VPN users, the
//! problems the dashboard lists, and the owner's pull directories.

use std::sync::mpsc::Sender;

use super::setup::Mail;
use super::slow::{Slow, Work};
use super::*;
use crate::googlepull::{self, Job, Person, Pulled};
use crate::identities::{GroupSource, LinkedIdentity, Provider};
use crate::oidcexchange::Sources;
use crate::protocol::PullPass;
use crate::scim::{Email, UserFields};
use crate::scimdirs::User as DirectoryUser;
use crate::signin::Verified;
use crate::vpnusers::VpnUser;

/// The VPN users by name, as a pass reads them once and keeps them current.
type Known = BTreeMap<String, VpnUser>;

/// A pass at `now` that failed because `why`.
fn failed(now: u64, why: String) -> PullPass {
    PullPass {
        at: now,
        outcome: Err(why),
        unchecked: None,
    }
}

/// The SCIM ID the store keeps a pulled person under: their Google
/// account's ID, marked so that no pushed ID is the same.
fn pulled_id(person: &str) -> String {
    format!("google:{person}")
}

/// What the store keeps of `person`; `active` is false once the pull has
/// locked them.
fn fields_of(person: &Person, active: bool) -> UserFields {
    UserFields {
        user_name: person.email.clone(),
        external_id: Some(person.id.clone()),
        display_name: None,
        given_name: None,
        family_name: None,
        emails: vec![Email {
            value: person.email.clone(),
            kind: Some("work".to_owned()),
            primary: true,
        }],
        active,
    }
}

/// Who a pass acts as in the audit log, the provider it pulls, and when.
struct Pass<'a> {
    actor: &'a str,
    provider: &'a Provider,
    now: u64,
}

/// What the pull keeps between passes.
pub struct Pulls {
    /// Each pull directory's last pass.
    pub last: BTreeMap<u64, PullPass>,
    /// Wakes the pull thread; none where no thread runs.
    pub wake: Option<Sender<()>>,
    /// Where Google's Admin SDK is, which tests point at a stand-in.
    pub sources: Sources,
}

impl Pulls {
    /// No pass yet, with `wake` to wake the thread.
    pub fn new(wake: Option<Sender<()>>) -> Pulls {
        Pulls {
            last: BTreeMap::new(),
            wake,
            sources: Sources::default(),
        }
    }
}

impl Service {
    /// The pulls the pull thread reads this pass, at `now`: one for each
    /// pull directory whose provider still reads groups through Google's
    /// Admin SDK. A directory whose provider is gone or reads groups
    /// elsewhere gets that as its last pass. None on a server that takes no
    /// changes, as a replica, whose primary pulls.
    pub fn pull_jobs(&mut self, now: u64) -> Vec<Job> {
        if self.refusing_changes(now).is_some() {
            return Vec::new();
        }
        let mut jobs = Vec::new();
        let pulls: Vec<(u64, String)> = self
            .scim
            .list()
            .iter()
            .filter_map(|directory| Some((directory.id, directory.pull.clone()?)))
            .collect();
        for (directory, provider) in pulls {
            match self.identity_providers.get(&provider) {
                Some(found) if matches!(found.groups, GroupSource::GoogleAdmin { .. }) => {
                    jobs.push(Job {
                        directory,
                        provider: found.clone(),
                        sources: self.pulls.sources.clone(),
                    });
                }
                Some(found) => {
                    let why = format!(
                        "{} no longer reads groups through Google's Admin SDK",
                        found.name
                    );
                    self.pulls.last.insert(directory, failed(now, why));
                }
                None => {
                    let why = format!("the identity provider {provider} was removed");
                    self.pulls.last.insert(directory, failed(now, why));
                }
            }
        }
        jobs
    }

    /// The minutes between pulls.
    pub fn pull_minutes(&self) -> Result<u64, String> {
        self.setting(googlepull::minutes)
    }

    /// Makes the VPN users match what `pulled`, the pass at `now`, found,
    /// and keeps how each pull went. The setup links of the users it added,
    /// to email with the service released, when there are any; and each
    /// pull that failed differently from its pass before, for the log. The
    /// new passwords of the users it adds are made before anything changes.
    pub fn record_pulls(
        &mut self,
        now: u64,
        pulled: Vec<Pulled>,
    ) -> Result<(Option<Work>, Vec<String>), String> {
        let adds = self.pull_adds(&pulled);
        self.reserve_new_vpn_passwords(adds)?;
        let mut mails = Vec::new();
        let mut failures = Vec::new();
        let mut changed = false;
        for Pulled {
            directory,
            people,
            unchecked,
        } in pulled
        {
            let outcome = match people {
                Ok(people) => {
                    changed = true;
                    self.apply_pull(directory, &people, &mut mails, now)
                        .map(|()| people.len())
                }
                Err(why) => Err(why),
            };
            let before = match self.pulls.last.get(&directory) {
                Some(last) => last.outcome.as_ref().err().cloned(),
                None => None,
            };
            if let Err(why) = &outcome
                && before.as_ref() != Some(why)
            {
                failures.push(format!("{}: {why}", self.scim_name(directory)));
            }
            self.pulls.last.insert(
                directory,
                PullPass {
                    at: now,
                    outcome,
                    unchecked,
                },
            );
        }
        if changed && let Err(error) = self.sync_site_routes(now) {
            failures.push(format!(
                "the site rules' routes could not be updated after the pull: {error}"
            ));
        }
        let work = match mails.is_empty() {
            true => None,
            false => Some(Work {
                slow: Slow::Scim {
                    reply: Response::Done,
                    mails,
                },
                admin: "Google Workspace pull".to_owned(),
                from: LOCAL.to_owned(),
                now,
            }),
        };
        Ok((work, failures))
    }

    /// How many people `pulled` adds as VPN users, by the same tests
    /// [`Service::pull_add`] makes: found by a pull whose provider is still
    /// there, not suspended, new to the directory and linked to no VPN user.
    /// A read that failed adds nobody; [`Service::record_pulls`] records its
    /// error.
    fn pull_adds(&self, pulled: &[Pulled]) -> usize {
        pulled
            .iter()
            .map(|pass| {
                let Ok(people) = &pass.people else {
                    return 0;
                };
                let issuer = self
                    .scim
                    .directory(pass.directory)
                    .and_then(|known| known.pull.as_deref())
                    .and_then(|provider| self.identity_providers.get(provider))
                    .map(|provider| provider.issuer.as_str());
                let Some(issuer) = issuer else {
                    return 0;
                };
                people
                    .iter()
                    .filter(|person| {
                        !person.suspended
                            && self
                                .scim
                                .user(pass.directory, &pulled_id(&person.id))
                                .is_none()
                            && self.profiles.linked_user(issuer, &person.id).is_none()
                    })
                    .count()
            })
            .sum()
    }

    /// Makes the VPN users of the pull directory `directory` match `people`:
    /// adds or links each person, sets their groups, and locks each person
    /// the pull no longer finds.
    fn apply_pull(
        &mut self,
        directory: u64,
        people: &[Person],
        mails: &mut Vec<Mail>,
        now: u64,
    ) -> Result<(), String> {
        let Some(provider) = self
            .scim
            .directory(directory)
            .and_then(|known| known.pull.clone())
            .and_then(|provider| self.identity_providers.get(&provider).cloned())
        else {
            return Err("the pull's identity provider is gone".to_owned());
        };
        let actor = self.scim_name(directory);
        let pass = Pass {
            actor: &actor,
            provider: &provider,
            now,
        };
        let mut known: Known = self
            .users
            .list()?
            .into_iter()
            .map(|user| (user.name.clone(), user))
            .collect();
        for person in people {
            let key = pulled_id(&person.id);
            match self.scim.user(directory, &key).cloned() {
                Some(record) => self.pull_update(&pass, &mut known, &key, record, person)?,
                None => self.pull_add(&pass, &mut known, directory, person, mails)?,
            }
        }
        let found: BTreeSet<String> = people.iter().map(|person| pulled_id(&person.id)).collect();
        let gone: Vec<(String, DirectoryUser)> = self
            .scim
            .users_of(directory)
            .filter(|(key, _record)| !found.contains(*key))
            .map(|(key, record)| (key.clone(), record.clone()))
            .collect();
        for (key, record) in gone {
            self.pull_lock(&pass, &mut known, &key, record, "left every mapped group")?;
        }
        Ok(())
    }

    /// Adds `person` as a VPN user of the pull directory `directory`, or
    /// takes in the VPN user their Google account is linked to already.
    fn pull_add(
        &mut self,
        pass: &Pass,
        known: &mut Known,
        directory: u64,
        person: &Person,
        mails: &mut Vec<Mail>,
    ) -> Result<(), String> {
        if person.suspended {
            return Ok(());
        }
        let key = pulled_id(&person.id);
        let record = |name: String| DirectoryUser {
            directory,
            vpn_user: name,
            fields: fields_of(person, true),
            created: pass.now,
            modified: pass.now,
        };
        let linked = self
            .profiles
            .linked_user(&pass.provider.issuer, &person.id)
            .map(str::to_owned);
        if let Some(name) = linked {
            let taken = record(name);
            self.scim.put_user(&key, taken.clone())?;
            return self.pull_update(pass, known, &key, taken, person);
        }
        let names: Vec<String> = known.keys().cloned().collect();
        let verified = Verified {
            issuer: pass.provider.issuer.clone(),
            subject: person.id.clone(),
            preferred_username: None,
            email: Some(person.email.clone()),
            groups: Vec::new(),
        };
        let name = crate::signin::new_vpn_name(&names, &verified);
        let (_unknown, hash) = self.new_vpn_password()?;
        self.users
            .set_password_hash(&name, &person.vpn_groups, &hash)?;
        known.insert(
            name.clone(),
            VpnUser {
                name: name.clone(),
                groups: person.vpn_groups.clone(),
                locked: false,
                otp: false,
            },
        );
        self.profiles.link(
            &name,
            LinkedIdentity {
                provider: pass.provider.id.clone(),
                issuer: pass.provider.issuer.clone(),
                subject: person.id.clone(),
                label: Some(person.email.clone()),
                linked: pass.now,
                last_used: None,
            },
        )?;
        self.profiles
            .set_groups_from(&name, Some(&pass.provider.id))?;
        let mut detail = format!(
            "added {name} in {}, whom the pull found in {}'s mapped groups, linked to their \
             Google account {}",
            person.vpn_groups.join(", "),
            pass.provider.name,
            person.email
        );
        let email = match crate::alerts::check_address(&person.email) {
            Ok(()) => {
                self.profiles.set_email(&name, &person.email)?;
                Some(person.email.as_str())
            }
            Err(problem) => {
                detail.push_str(&format!(
                    "; their Google email is not usable as their email: {problem}"
                ));
                None
            }
        };
        self.audit.record(
            pass.now,
            pass.actor,
            LOCAL,
            "vpn.user.add",
            Outcome::Allowed,
            &detail,
        )?;
        self.scim.put_user(&key, record(name.clone()))?;
        self.scim_setup_link(pass.actor, &name, email, mails, pass.now)
    }

    /// Brings the VPN user of `record`, the pulled person `person`, in line
    /// with what the pull found: locked while suspended, unlocked when the
    /// pull locked them, in the VPN groups their groups give, with their
    /// Google email.
    fn pull_update(
        &mut self,
        pass: &Pass,
        known: &mut Known,
        key: &str,
        record: DirectoryUser,
        person: &Person,
    ) -> Result<(), String> {
        if person.suspended {
            return self.pull_lock(
                pass,
                known,
                key,
                record,
                "are suspended in Google Workspace",
            );
        }
        let name = record.vpn_user.clone();
        let Some(vpn) = known.get(&name).cloned() else {
            self.scim.forget_vpn_user(&name)?;
            return Ok(());
        };
        if vpn.groups != person.vpn_groups {
            self.users.set_groups(&name, &person.vpn_groups)?;
            self.audit.record(
                pass.now,
                pass.actor,
                LOCAL,
                "vpn.user.groups",
                Outcome::Allowed,
                &format!(
                    "set {name}'s groups to {} from their groups at {}",
                    person.vpn_groups.join(", "),
                    pass.provider.name
                ),
            )?;
        }
        self.profiles
            .set_groups_from(&name, Some(&pass.provider.id))?;
        let unlock = vpn.locked && !record.fields.active;
        if unlock {
            self.users.unlock(&name)?;
            self.user_unlocked(&name, pass.now)?;
            self.audit.record(
                pass.now,
                pass.actor,
                LOCAL,
                "vpn.user.unlock",
                Outcome::Allowed,
                &format!("unlocked {name}, whom the pull finds in a mapped group again"),
            )?;
        }
        known.insert(
            name.clone(),
            VpnUser {
                groups: person.vpn_groups.clone(),
                locked: vpn.locked && !unlock,
                ..vpn
            },
        );
        if self.profiles.email(&name) != Some(person.email.as_str()) {
            match crate::alerts::check_address(&person.email) {
                Ok(()) => {
                    self.profiles.set_email(&name, &person.email)?;
                    self.audit.record(
                        pass.now,
                        pass.actor,
                        LOCAL,
                        "vpn.user.email",
                        Outcome::Allowed,
                        &format!("set {name}'s email to their Google email {}", person.email),
                    )?;
                }
                Err(problem) => self.audit.record(
                    pass.now,
                    pass.actor,
                    LOCAL,
                    "vpn.user.email",
                    Outcome::Denied,
                    &format!(
                        "kept {name}'s email, since their Google email {} is not usable: {problem}",
                        person.email
                    ),
                )?,
            }
        }
        if record.fields != fields_of(person, true) {
            self.scim.put_user(
                key,
                DirectoryUser {
                    fields: fields_of(person, true),
                    modified: pass.now,
                    ..record
                },
            )?;
        }
        Ok(())
    }

    /// Locks the VPN user of the pulled `record`, as they `why`, and ends
    /// their sessions. A user the pull locked already, or an admin did,
    /// stays as they are, so the pull later unlocks only those it locked.
    fn pull_lock(
        &mut self,
        pass: &Pass,
        known: &mut Known,
        key: &str,
        record: DirectoryUser,
        why: &str,
    ) -> Result<(), String> {
        if !record.fields.active {
            return Ok(());
        }
        let name = record.vpn_user.clone();
        let Some(vpn) = known.get(&name).cloned() else {
            self.scim.forget_vpn_user(&name)?;
            return Ok(());
        };
        if vpn.locked {
            return Ok(());
        }
        self.users.lock(&name)?;
        known.insert(
            name.clone(),
            VpnUser {
                locked: true,
                ..vpn
            },
        );
        self.portal_sessions.end_user(&name, None);
        let detail = match self.control.end_user_sessions(&name)? {
            true => format!("locked {name} and ended their sessions, as they {why}"),
            false => format!("locked {name}, as they {why}"),
        };
        self.audit.record(
            pass.now,
            pass.actor,
            LOCAL,
            "vpn.user.lock",
            Outcome::Allowed,
            &detail,
        )?;
        let mut fields = record.fields.clone();
        fields.active = false;
        self.scim.put_user(
            key,
            DirectoryUser {
                fields,
                modified: pass.now,
                ..record
            },
        )
    }

    /// The VPN user a pull of the provider `provider` made for the Google
    /// account with `email`, when one did.
    pub(super) fn pulled_user_with_email(&self, provider: &str, email: &str) -> Option<String> {
        let directory = self.scim.pull_of(provider)?;
        self.scim
            .users_of(directory.id)
            .find(|(_key, record)| {
                record
                    .fields
                    .email()
                    .is_some_and(|known| known.eq_ignore_ascii_case(email))
            })
            .map(|(_key, record)| record.vpn_user.clone())
    }

    /// The Google Workspace problems the dashboard lists for the owners:
    /// each pull whose last pass failed.
    pub(super) fn pull_concerns(&self) -> Vec<(Concern, Audience)> {
        self.pulls
            .last
            .iter()
            .filter_map(|(directory, last)| {
                let why = last.outcome.as_ref().err()?;
                Some((
                    Concern::GooglePullFailed {
                        directory: match self.scim.directory(*directory) {
                            Some(known) => known.name.clone(),
                            None => format!("directory {directory}"),
                        },
                        why: why.clone(),
                    },
                    Audience::Owners,
                ))
            })
            .collect()
    }

    /// Has the pull thread make a pass now. A thread that cannot be woken
    /// is reported, and its next pass makes up for it.
    pub(super) fn wake_pull(&self) {
        let Some(wake) = &self.pulls.wake else {
            return;
        };
        if let Err(error) = wake.send(()) {
            crate::console::log_warn!("helper", "Google Workspace pull: {error}");
        }
    }

    /// Adds a directory that pulls the Google Workspace groups of the
    /// identity provider `provider`, and starts its first pull.
    pub(super) fn add_google_pull(
        &mut self,
        token: &str,
        csrf: &str,
        provider: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "scim.pull.add";
        let session = match self.scim_owner_change(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let outcome = match self.identity_providers.get(provider).cloned() {
            None => Err(format!("there is no identity provider {provider}")),
            Some(found) if !matches!(found.groups, GroupSource::GoogleAdmin { .. }) => {
                Err(format!(
                    "{} does not read groups through Google's Admin SDK",
                    found.name
                ))
            }
            Some(found) if googlepull::mapped_groups(&found).is_empty() => Err(format!(
                "{} maps no Google group to a VPN group; map one in its dialog first",
                found.name
            )),
            Some(found) => self
                .scim
                .add_pull(&found.id, &found.name, &session.admin, now)
                .map(|added| {
                    format!(
                        "added a pull of {}'s mapped Google groups as the directory {}",
                        found.name, added.name
                    )
                }),
        };
        let pulled = outcome.is_ok();
        let response = self.change_outcome(&session, action, outcome, now)?;
        if pulled {
            self.wake_pull();
        }
        Ok(response)
    }

    /// Starts a pass of the pull now.
    pub(super) fn pull_now(
        &mut self,
        token: &str,
        csrf: &str,
        id: u64,
        now: u64,
    ) -> Result<Response, String> {
        let action = "scim.pull.now";
        let session = match self.scim_owner_change(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let outcome = match self.scim.directory(id) {
            Some(known) if known.pull.is_some() => {
                Ok(format!("started a pull of the directory {}", known.name))
            }
            Some(known) => Err(format!("{} pushes over SCIM; nothing pulls it", known.name)),
            None => Err(format!("there is no directory numbered {id}")),
        };
        let started = outcome.is_ok();
        let response = self.change_outcome(&session, action, outcome, now)?;
        if started {
            self.wake_pull();
        }
        Ok(response)
    }
}
