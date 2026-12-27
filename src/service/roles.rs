//! The service's part in a cluster: refusing changes on a server that may
//! not take them, forwarding what happens on a replica to its primary, the
//! beat's exchanges with the other members and what comes back from them,
//! what this server replies to the others, joins, promotion and handing the
//! role over. The rules come from `crate::failover` and the files from
//! `crate::replication`; this is where they meet the stores the service
//! keeps in memory.

use std::sync::Arc;

use rustls::{ClientConfig, ServerConfig};

use super::*;
use crate::cluster::{self, Certificates, Cluster};
use crate::failover::{
    self, Ask, Issued, Kind, Member as ClusterMember, Progress, Promotion, Replacement, Stage,
    Term, Timings,
};
use crate::outbox::{Event as Forwarded, Outbox, Taken};
use crate::peer::{self, Changes, Pull, Reply, Request as PeerRequest, Versions};
use crate::protocol::{
    ClusterView, FailoverCaView, FailoverView, MemberView, RotationView, TokenView,
};
use crate::replica;
use crate::replication::{self, Manifest, Places};
use crate::session_copies::CopyOutcome;

/// The refusal for an admin who is not an owner on the Failover page.
const FAILOVER_OWNERS: &str = "only owners can change failover";

/// The refusal of every request but a join on a connection without a
/// certificate.
const ONLY_A_JOIN: &str = "only a join comes without a member's certificate";

/// What this server is to a cluster, from the helper's start, while
/// FAILOVER_ENABLED is on.
pub struct Failover {
    /// The name this server founds or joins a cluster with, its failover
    /// port, and the host the other members connect to when
    /// FAILOVER_ADDRESS names one.
    pub name: String,
    pub port: u16,
    pub host: Option<String>,
    /// The panel's data directory, and where the shared files are.
    pub data_dir: PathBuf,
    pub places: Places,
    pub certificates: Box<dyn Certificates>,
    /// When the helper started.
    pub started: u64,
    /// How long failover's steps take.
    pub timings: Timings,
    /// This server's place in its cluster, once it is in one.
    pub member: Option<Membership>,
}

/// A server's place in a cluster, and what it heard since the helper
/// started.
pub struct Membership {
    pub cluster: Cluster,
    pub taken: Taken,
    /// The settings this server connects to the other members with, and replies
    /// to them with on its failover port.
    pub client: Arc<ClientConfig>,
    pub listener: Arc<ServerConfig>,
    /// On the primary, while the cluster's CA is replaced, where each member
    /// last said it stands, by name.
    pub progress: BTreeMap<String, Progress>,
    /// When each member last replied, by name.
    pub heard: BTreeMap<String, u64>,
    /// Why the last exchange with each member failed, by name.
    pub problems: BTreeMap<String, String>,
    /// The panel and image versions each replica on another panel version
    /// runs, by name, as this primary found in its last pull; none for a
    /// replica too old to send its versions.
    pub other_versions: BTreeMap<String, Option<Versions>>,
    /// When this replica's primary last replied to a pull, or showed it
    /// runs another version by refusing one or closing without a reply.
    pub primary_heard: Option<u64>,
    /// Since when this replica's pulls have found its primary on another
    /// panel version, which cannot hand its role to this server; none while
    /// the primary runs this server's version.
    pub primary_other_version: Option<u64>,
    /// Since when this replica has had every change its primary made.
    pub in_step_since: Option<u64>,
    /// The digest of the primary's users.oath, from its last reply.
    pub primary_codes: Option<String>,
    /// The server this primary is handing its role to.
    pub handing_over: Option<Handover>,
    /// When an owner asked for this replica to be promoted.
    pub promoting: Option<u64>,
    /// When the witness last replied, and how long it had not heard from
    /// the primary then.
    pub witness_said: Option<(u64, Option<u64>)>,
    /// How the last copy of each other server's sessions went, by name.
    pub sessions: BTreeMap<String, CopyOutcome>,
}

impl Membership {
    pub fn new(cluster: Cluster) -> Result<Membership, String> {
        let taken = Taken::open(&cluster.dir().join("taken.json"))?;
        let identity = cluster.identity()?;
        let client = peer::member_config(&identity)?;
        let listener = peer::listener_config(&identity)?;
        Ok(Membership {
            cluster,
            taken,
            client,
            listener,
            progress: BTreeMap::new(),
            heard: BTreeMap::new(),
            problems: BTreeMap::new(),
            other_versions: BTreeMap::new(),
            primary_heard: None,
            primary_other_version: None,
            in_step_since: None,
            primary_codes: None,
            handing_over: None,
            promoting: None,
            witness_said: None,
            sessions: BTreeMap::new(),
        })
    }

    /// Whether this replica's primary can hand it the role: it replied
    /// within two beats of `beat` seconds and runs this server's version.
    fn primary_hands_over(&self, now: u64, beat: u64) -> bool {
        self.primary_other_version.is_none()
            && self
                .primary_heard
                .is_some_and(|at| now.saturating_sub(at) <= 2 * beat)
    }

    /// Builds again the settings this server connects to the other members with
    /// and replies to them with, after what it trusts or presents changed.
    pub fn refresh_tls(&mut self) -> Result<(), String> {
        let identity = self.cluster.identity()?;
        self.client = peer::member_config(&identity)?;
        self.listener = peer::listener_config(&identity)?;
        Ok(())
    }

    /// Takes a pull that found this replica's primary on another version:
    /// the primary is alive, so no automatic promotion starts, and this
    /// replica is not known to be in step, so it does not request its role
    /// back.
    fn primary_runs_other_version(&mut self, now: u64) {
        self.primary_heard = Some(now);
        self.in_step_since = None;
        self.primary_other_version = self.primary_other_version.or(Some(now));
    }
}

/// A primary handing its role to another server.
pub struct Handover {
    pub to: String,
    pub failback: bool,
    pub since: u64,
    /// Whether `to` has every change this server made, so the term can
    /// move.
    pub ready: bool,
}

/// One exchange the beat makes with another member, and the fingerprints
/// its certificate may have.
pub struct Exchange {
    pub to: ClusterMember,
    pub accept: Vec<String>,
    pub request: PeerRequest,
}

/// What the beat thread sends this beat, and the settings it connects
/// with.
pub struct Beat {
    pub client: Arc<ClientConfig>,
    pub exchanges: Vec<Exchange>,
}

/// An exchange and how it went.
pub struct Heard {
    pub exchange: Exchange,
    pub reply: Result<Reply, String>,
}

/// The other servers whose sessions are copied here, each with the
/// fingerprints its certificate may have, and the settings this server
/// connects to them with.
pub struct SessionSources {
    pub client: Arc<ClientConfig>,
    pub servers: Vec<(ClusterMember, Vec<String>)>,
}

/// Names this server in the audit log as the member it is, and sends a
/// replica's lines to its outbox, before the service starts.
pub fn prepare_audit(audit: &mut Audit, failover: &Failover) -> Result<(), String> {
    let Some(member) = &failover.member else {
        return Ok(());
    };
    let state = &member.cluster.state;
    audit.name_server(&state.name);
    if !member.cluster.is_primary() {
        audit.forward_to(Outbox::open(
            &member.cluster.outbox_path(),
            state.outbox_taken,
        )?);
    }
    Ok(())
}

impl Service {
    pub(super) fn membership(&self) -> Option<&Membership> {
        self.failover.as_ref()?.member.as_ref()
    }

    fn membership_mut(&mut self) -> Option<&mut Membership> {
        self.failover.as_mut()?.member.as_mut()
    }

    /// Why this server takes no changes to what its cluster shares now;
    /// none when it takes them, or is in no cluster.
    pub(super) fn refusing_changes(&self, now: u64) -> Option<String> {
        let failover = self.failover.as_ref()?;
        let member = failover.member.as_ref()?;
        let cluster = &member.cluster;
        if !cluster.is_primary() {
            return Some(format!(
                "this server is a replica of {}; make changes on that server's panel",
                cluster.state.term.primary
            ));
        }
        if let Some(handover) = &member.handing_over {
            return Some(format!(
                "this server is handing its role to {} and takes no changes meanwhile",
                handover.to
            ));
        }
        let timings = &failover.timings;
        match failover::accepts_changes(
            &cluster.members,
            &cluster.state.name,
            &member.heard,
            now,
            timings,
        ) {
            true => None,
            false => Some(format!(
                "this server has not heard from the witness or another server within {} \
                 seconds, so it accepts no changes until one replies",
                timings.stand_down_after()
            )),
        }
    }

    /// Whether this server is a replica, whose bans and expired blocks are
    /// its primary's to count and lift.
    pub(super) fn is_replica(&self) -> bool {
        self.audit.outbox().is_some()
    }

    /// Puts `event` in the outbox when this server is a replica.
    pub(super) fn forward(&mut self, event: Forwarded) -> Result<(), String> {
        match self.audit.outbox_mut() {
            Some(outbox) => outbox.add(event).map(|_number| ()),
            None => Ok(()),
        }
    }

    /// Adds to the usage what this server counted as a replica and its
    /// primary has not taken yet, which the usage file, the primary's copy,
    /// is missing. The helper does this once, as it starts.
    pub(crate) fn add_untaken_usage(&mut self) -> Result<(), String> {
        let untaken: Vec<Forwarded> = match self.audit.outbox() {
            Some(outbox) => outbox
                .pending()
                .iter()
                .filter(|entry| matches!(entry.event, Forwarded::Usage { .. }))
                .map(|entry| entry.event.clone())
                .collect(),
            None => Vec::new(),
        };
        for event in &untaken {
            self.replay(event)?;
        }
        Ok(())
    }

    /// Applies `event`, which the replica `server` forwarded, at `now`.
    /// Usage is written at once, so that the reply to the pull that sent it
    /// includes it.
    fn take_forwarded(&mut self, server: &str, event: &Forwarded, now: u64) -> Result<(), String> {
        match event {
            Forwarded::Audit { record } => {
                let mut record = record.clone();
                if record.server.is_none() {
                    record.server = Some(server.to_owned());
                }
                self.audit.append(&record)
            }
            Forwarded::Ban { address, at } => self.count_ban(address, *at),
            Forwarded::SignedIn { .. }
            | Forwarded::Mistake { .. }
            | Forwarded::Sighting { .. }
            | Forwarded::PortalPasskey { .. } => self.replay(event),
            Forwarded::Locked { user } => {
                self.replay(event)?;
                self.control.end_user_sessions(user).map(|_ended| ())
            }
            Forwarded::Usage { .. } => {
                self.replay(event)?;
                self.save_usage(now)
            }
            Forwarded::Live { event } => {
                self.queue_event(event, Some(server));
                Ok(())
            }
            Forwarded::Guard { noted, at } => self.take_guarded(noted, *at, now),
        }
    }

    /// Applies what `event` changes in the shared files: the admins'
    /// sign-in fields, the portal passkeys used, the places recorded, the
    /// usage, the VPN users locked, and what the attack protection noted. An
    /// admin who is not in the store, or a passkey no user has any more, has
    /// nothing to record a sign-in on.
    fn replay(&mut self, event: &Forwarded) -> Result<(), String> {
        match event {
            Forwarded::SignedIn {
                admin,
                at,
                step,
                passkey,
            } => {
                let Some(entry) = self.store.get_mut(admin) else {
                    return Ok(());
                };
                entry.forgiven();
                entry.last_login = entry.last_login.max(Some(*at));
                if step.is_some() {
                    entry.last_totp_step = entry.last_totp_step.max(*step);
                }
                if let Some(used) = passkey {
                    for stored in &mut entry.passkeys {
                        if stored.name == used.name
                            && stored.last_used.is_none_or(|last| last <= *at)
                        {
                            stored.credential = used.credential.clone();
                            stored.last_used = Some(*at);
                        }
                    }
                }
                self.store.save()
            }
            Forwarded::Mistake { admin, at } => {
                let max_failures = self.policy.max_failures;
                let lengths = self.attacks.rules.locks();
                let Some(entry) = self.store.get_mut(admin) else {
                    return Ok(());
                };
                entry.mistaken(max_failures, &lengths, *at);
                self.store.save()
            }
            Forwarded::Sighting {
                kind,
                name,
                sighting,
            } => {
                self.locations
                    .learning
                    .history_mut(*kind, name)
                    .learn(sighting);
                self.locations.learning.save()
            }
            Forwarded::Usage { at, users } => {
                let when = When::at(&self.quotas.place.zone, *at)?;
                for (user, bytes) in users {
                    self.quotas.usage.add(user, *at, when, *bytes);
                }
                Ok(())
            }
            Forwarded::PortalPasskey { user, at, passkey } => self
                .profiles
                .used_passkey(user, &passkey.name, &passkey.credential, *at)
                .map(|_known| ()),
            Forwarded::Locked { user } => match self.unlocked_users()?.contains(user) {
                true => self.users.lock(user),
                false => Ok(()),
            },
            Forwarded::Guard { noted, at } => {
                self.note_guarded_again(noted, *at);
                Ok(())
            }
            Forwarded::Audit { .. } | Forwarded::Ban { .. } | Forwarded::Live { .. } => Ok(()),
        }
    }

    /// The VPN users in the password file who are not locked.
    pub(super) fn unlocked_users(&mut self) -> Result<BTreeSet<String>, String> {
        Ok(self
            .users
            .list()?
            .into_iter()
            .filter(|user| !user.locked)
            .map(|user| user.name)
            .collect())
    }

    /// Ends the VPN sessions here of the users of `before`, who were in the
    /// password file and not locked, whom the primary has locked or removed
    /// since.
    fn end_refused_sessions(&mut self, before: &BTreeSet<String>) -> Result<(), String> {
        let now = self.unlocked_users()?;
        for user in before.difference(&now) {
            self.control.end_user_sessions(user)?;
        }
        Ok(())
    }

    /// Follows `term` when it is later than the one this server knows.
    fn follow_if_later(&mut self, term: &Term, now: u64) -> Result<(), String> {
        let later = match self.membership() {
            Some(member) => term.is_after(&member.cluster.state.term),
            None => false,
        };
        match later {
            true => self.follow(term.clone(), now),
            false => Ok(()),
        }
    }

    /// Makes this server the primary of `term`, or a replica of it.
    fn follow(&mut self, term: Term, now: u64) -> Result<(), String> {
        let Some(timings) = self.failover.as_ref().map(|failover| failover.timings) else {
            return Ok(());
        };
        let Some(member) = self.membership_mut() else {
            return Ok(());
        };
        let was_primary = member.cluster.is_primary();
        let before = member.cluster.state.term.number;
        let own = member.cluster.state.name.clone();
        member.cluster.state.term = term.clone();
        member.handing_over = None;
        member.promoting = None;
        member.in_step_since = None;
        member.primary_other_version = None;
        member.other_versions.clear();
        if term.primary == own {
            member.cluster.state.stepped_down = None;
            member.cluster.save_state()?;
            self.take_role()?;
            self.wake_ddns();
            self.wake_pull();
            self.wake_tunnels();
            let detail = format!(
                "this server is the primary of term {}: {}",
                term.number,
                promotion_words(&term.promotion, &timings)
            );
            return self.audit.record(
                now,
                &own,
                LOCAL,
                "failover.primary",
                Outcome::Allowed,
                &detail,
            );
        }
        if was_primary {
            member.cluster.state.stepped_down = Some(before);
        }
        member.primary_heard = None;
        member.cluster.save_state()?;
        let outbox_path = member.cluster.outbox_path();
        let taken = member.cluster.state.outbox_taken;
        self.wake_tunnels();
        if self.audit.outbox().is_none() {
            self.audit.forward_to(Outbox::open(&outbox_path, taken)?);
        }
        self.audit.record(
            now,
            &own,
            LOCAL,
            "failover.replica",
            Outcome::Allowed,
            &format!(
                "this server is a replica of {} from term {}",
                term.primary, term.number
            ),
        )
    }

    /// Makes this server, now a primary, record what waits in its outbox:
    /// its own audit lines, the bans to count and the live events to stream.
    /// Its sign-ins, the places it recorded, the usage it counted and what
    /// its attack protection noted are applied here already; the last two
    /// are written as the primary's.
    fn take_role(&mut self) -> Result<(), String> {
        let Some(mut outbox) = self.audit.stop_forwarding() else {
            return Ok(());
        };
        let pending = outbox.pending().to_vec();
        for entry in &pending {
            match &entry.event {
                Forwarded::Audit { record } => self.audit.append(record)?,
                Forwarded::Ban { address, at } => self.count_ban(address, *at)?,
                Forwarded::Usage { .. } => self.quotas.dirty = true,
                Forwarded::Live { event } => self.queue_event(event, None),
                Forwarded::Guard { .. } => self.attacks.urgent = true,
                Forwarded::SignedIn { .. }
                | Forwarded::Mistake { .. }
                | Forwarded::Sighting { .. }
                | Forwarded::PortalPasskey { .. }
                | Forwarded::Locked { .. } => {}
            }
        }
        if let Some(last) = pending.last() {
            outbox.taken(last.number)?;
            if let Some(member) = self.membership_mut() {
                member.cluster.state.outbox_taken = last.number;
                member.cluster.save_state()?;
            }
        }
        Ok(())
    }

    /// What to send the other members this beat; none outside a cluster.
    pub fn failover_beat(&mut self, now: u64) -> Result<Option<Beat>, String> {
        self.check_handover(now)?;
        self.check_promotion(now)?;
        let renewals = self.rotation_beat(now)?;
        let (Some(failover), Some(member)) = (self.failover.as_ref(), self.membership()) else {
            return Ok(None);
        };
        let cluster = &member.cluster;
        let to = |other: &ClusterMember, request: PeerRequest| Exchange {
            accept: cluster.accepted(other),
            to: other.clone(),
            request,
        };
        let manifest = failover.places.manifest()?;
        let digest = replication::config_digest(&manifest)?;
        let term = cluster.state.term.clone();
        let own = cluster.state.name.clone();
        let primary = cluster.is_primary();
        let mut exchanges = Vec::new();
        for other in cluster
            .members
            .iter()
            .filter(|other| other.name != own && !other.address.is_empty())
        {
            exchanges.push(to(
                other,
                PeerRequest::Status {
                    term: term.clone(),
                    digest: digest.clone(),
                    members: match primary {
                        true => cluster.members.clone(),
                        false => Vec::new(),
                    },
                },
            ));
        }
        let witness = cluster
            .members
            .iter()
            .find(|other| other.kind == Kind::Witness)
            .cloned();
        let primary_member = cluster.member(&term.primary).cloned();
        if primary {
            if let (Some(handover), Some(witness)) = (&member.handing_over, &witness)
                && handover.ready
            {
                exchanges.push(to(
                    witness,
                    PeerRequest::Grant {
                        term: term.number,
                        ask: Ask::Handover {
                            to: handover.to.clone(),
                            failback: handover.failback,
                        },
                    },
                ));
            }
        } else if let Some(primary_member) = primary_member {
            exchanges.push(to(&primary_member, self.pull_request(&manifest, &digest)?));
            let hands_over = member.primary_hands_over(now, failover.timings.beat());
            match member.promoting {
                Some(_) if hands_over => exchanges.push(to(
                    &primary_member,
                    PeerRequest::HandOver { failback: false },
                )),
                Some(_) => {
                    if let Some(witness) = &witness {
                        exchanges.push(to(
                            witness,
                            PeerRequest::Grant {
                                term: term.number,
                                ask: Ask::Owner,
                            },
                        ));
                    }
                }
                None => {
                    if let Some(witness) = &witness
                        && failover::asks_to_promote(
                            &cluster.members,
                            member.primary_heard,
                            failover.started,
                            now,
                            &failover.timings,
                        )
                    {
                        exchanges.push(to(
                            witness,
                            PeerRequest::Grant {
                                term: term.number,
                                ask: Ask::Automatic {
                                    digest: digest.clone(),
                                },
                            },
                        ));
                    } else if failover::asks_for_role_back(
                        &term,
                        &own,
                        member.in_step_since,
                        now,
                        &failover.timings,
                    ) {
                        exchanges.push(to(
                            &primary_member,
                            PeerRequest::HandOver { failback: true },
                        ));
                    }
                }
            }
        }
        exchanges.extend(renewals);
        Ok(Some(Beat {
            client: Arc::clone(&member.client),
            exchanges,
        }))
    }

    /// What a replica pulls with: the digests of what it has, where its
    /// audit log stands, its users.oath when it differs from the primary's,
    /// and what waits in its outbox.
    fn pull_request(&self, manifest: &Manifest, digest: &str) -> Result<PeerRequest, String> {
        let (Some(failover), Some(member)) = (self.failover.as_ref(), self.membership()) else {
            return Err("this server is in no cluster".to_owned());
        };
        let codes = match manifest.get(replication::CODES) {
            Some(shared) if member.primary_codes.as_deref() != Some(shared.digest.as_str()) => {
                Some(
                    fs::read_to_string(&shared.path)
                        .map_err(|error| format!("{}: {error}", shared.path.display()))?,
                )
            }
            Some(_) | None => None,
        };
        let outbox = match self.audit.outbox() {
            Some(outbox) => outbox.pending().to_vec(),
            None => Vec::new(),
        };
        Ok(PeerRequest::Pull(Box::new(Pull {
            term: member.cluster.state.term.clone(),
            have: replication::have(manifest),
            log: replication::log_position(&failover.places.log_path())?,
            codes,
            outbox,
            digest: digest.to_owned(),
            version: Some(peer::VERSION.to_owned()),
            image: Some(peer::image_version().to_owned()),
        })))
    }

    /// The primary's part each beat while the cluster's CA is replaced: it
    /// takes its own steps as every member does, signing its own
    /// certificate from the new CA; retires the old CA once every member
    /// said it presents its certificate from the new one; ends the
    /// replacement once every member said it took the new CA as the
    /// cluster's; and gives the beat the request for each other member's
    /// next step.
    fn rotation_beat(&mut self, now: u64) -> Result<Vec<Exchange>, String> {
        let Some(failover) = self.failover.as_mut() else {
            return Ok(Vec::new());
        };
        let certificates = failover.certificates.as_mut();
        let Some(member) = failover.member.as_mut() else {
            return Ok(Vec::new());
        };
        if !member.cluster.is_primary() || member.cluster.rotation.is_none() {
            return Ok(Vec::new());
        }
        let names: Vec<String> = member
            .cluster
            .members
            .iter()
            .map(|other| other.name.clone())
            .collect();
        let named: Vec<&str> = names.iter().map(String::as_str).collect();
        let own = member.cluster.state.name.clone();
        member
            .progress
            .retain(|name, _said| named.contains(&name.as_str()));
        let pruned = match member.cluster.rotation.as_mut() {
            Some(rotation) => {
                let before = rotation.issued.len();
                rotation
                    .issued
                    .retain(|name, _issued| named.contains(&name.as_str()));
                rotation.issued.len() != before
            }
            None => false,
        };
        if pruned {
            member.cluster.save_rotation()?;
        }
        let Some(rotation) = member.cluster.rotation.clone() else {
            return Ok(Vec::new());
        };
        let replacement = rotation.replacement();
        let stage = rotation.stage(&named, &replacement.digest()?, &member.progress);
        let certificate = rotation
            .issued
            .get(&own)
            .map(|issued| issued.certificate.clone());
        let renewed =
            member
                .cluster
                .renew(&replacement, certificate.as_deref(), stage, certificates)?;
        if renewed.changed {
            member.refresh_tls()?;
        }
        member.progress.insert(
            own.clone(),
            Progress {
                replacement_digest: renewed.replacement_digest,
                switched: renewed.switched,
                settled: renewed.settled,
            },
        );
        if let Some(request) = renewed.request {
            let issued = match sign_renewal(&member.cluster, certificates, &own, &request)? {
                Ok(issued) => issued,
                Err(reason) => {
                    return Err(format!(
                        "this server's request for a certificate from the new CA was refused: \
                         {reason}"
                    ));
                }
            };
            if let Some(rotation) = member.cluster.rotation.as_mut() {
                rotation.issued.insert(own.clone(), issued);
            }
            member.cluster.save_rotation()?;
        }
        let mut done = Vec::new();
        if !rotation.retired && failover::all_switched(&named, &member.progress) {
            member.cluster.retire_old_ca()?;
            member.refresh_tls()?;
            done.push((
                "failover.ca.retire",
                "every member presents its certificate from the new CA, so the new CA replaced \
                 the old one",
            ));
        }
        if rotation.retired && failover::all_settled(&named, &member.progress) {
            member.cluster.rotation = None;
            member.cluster.save_rotation()?;
            member.progress.clear();
            done.push((
                "failover.ca.done",
                "every member trusts only the new CA, so the replacement of the cluster's CA is \
                 done",
            ));
        }
        let mut exchanges = Vec::new();
        if let Some(rotation) = &member.cluster.rotation {
            let replacement = rotation.replacement();
            let stage = rotation.stage(&named, &replacement.digest()?, &member.progress);
            let term = member.cluster.state.term.clone();
            for other in member
                .cluster
                .members
                .iter()
                .filter(|other| other.name != own && !other.address.is_empty())
            {
                exchanges.push(Exchange {
                    accept: member.cluster.accepted(other),
                    to: other.clone(),
                    request: PeerRequest::Renew {
                        term: term.clone(),
                        replacement: replacement.clone(),
                        certificate: rotation
                            .issued
                            .get(&other.name)
                            .map(|issued| issued.certificate.clone()),
                        stage,
                    },
                });
            }
        }
        for (action, detail) in done {
            self.audit
                .record(now, &own, LOCAL, action, Outcome::Allowed, detail)?;
        }
        Ok(exchanges)
    }

    /// Takes the member `name`'s reply to the request for its next step
    /// while the cluster's CA is replaced: where it said it stands, and its
    /// request for a certificate from the new CA, which is signed.
    fn take_renewing(
        &mut self,
        name: &str,
        request: Option<String>,
        said: Progress,
    ) -> Result<(), String> {
        let Some(failover) = self.failover.as_mut() else {
            return Ok(());
        };
        let certificates = failover.certificates.as_mut();
        let Some(member) = failover.member.as_mut() else {
            return Ok(());
        };
        let retired = match &member.cluster.rotation {
            Some(rotation) if member.cluster.is_primary() => rotation.retired,
            Some(_) | None => return Ok(()),
        };
        member.progress.insert(name.to_owned(), said);
        let Some(request) = request else {
            return Ok(());
        };
        if retired {
            return Err(
                "it requested a certificate from the new CA after the new CA replaced the old one"
                    .to_owned(),
            );
        }
        let issued = match sign_renewal(&member.cluster, certificates, name, &request)? {
            Ok(issued) => issued,
            Err(reason) => {
                return Err(format!(
                    "its request for a certificate from the new CA was refused: {reason}"
                ));
            }
        };
        if let Some(rotation) = member.cluster.rotation.as_mut() {
            rotation.issued.insert(name.to_owned(), issued);
        }
        member.cluster.save_rotation()
    }

    /// A member's reply to the primary's request for its next step while the
    /// cluster's CA is replaced. Only the primary of the latest term this
    /// server knows gets a reply.
    fn serve_renew(
        &mut self,
        asker: &ClusterMember,
        renew: Renew,
        now: u64,
    ) -> Result<Reply, String> {
        self.follow_if_later(&renew.term, now)?;
        let Some(failover) = self.failover.as_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        let certificates = failover.certificates.as_mut();
        let Some(member) = failover.member.as_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        let term = &member.cluster.state.term;
        if asker.name != term.primary {
            return Ok(refused(&format!(
                "{} is not the primary of term {}, the latest this server knows",
                asker.name, term.number
            )));
        }
        let renewed = member.cluster.renew(
            &renew.replacement,
            renew.certificate.as_deref(),
            renew.stage,
            certificates,
        )?;
        if renewed.changed {
            member.refresh_tls()?;
        }
        Ok(Reply::Renewing {
            request: renewed.request,
            replacement_digest: renewed.replacement_digest,
            switched: renewed.switched,
            settled: renewed.settled,
        })
    }

    /// Why an owner cannot replace the cluster's CA now; none when they
    /// can: this server is the primary and takes changes, no replacement is
    /// under way, and every other member replied within the last two beats
    /// and, for a server, runs this server's version.
    pub(super) fn cluster_ca_refusal(&self, now: u64) -> Option<String> {
        let Some(failover) = self.failover.as_ref() else {
            return Some("failover is off on this server".to_owned());
        };
        let Some(member) = failover.member.as_ref() else {
            return Some("this server is in no cluster".to_owned());
        };
        if let Some(reason) = self.refusing_changes(now) {
            return Some(reason);
        }
        if member.cluster.rotation.is_some() {
            return Some("the failover CA is being replaced already".to_owned());
        }
        let own = &member.cluster.state.name;
        let recent = 2 * failover.timings.beat();
        let silent: Vec<&str> = member
            .cluster
            .members
            .iter()
            .filter(|other| other.name != *own)
            .filter(|other| {
                !member
                    .heard
                    .get(&other.name)
                    .is_some_and(|at| now.saturating_sub(*at) <= recent)
            })
            .map(|other| other.name.as_str())
            .collect();
        if !silent.is_empty() {
            return Some(format!(
                "every member must respond, and {} did not reply in the last {recent} s",
                silent.join(", ")
            ));
        }
        if let Some(name) = member.other_versions.keys().next() {
            return Some(format!(
                "{name} runs another version; run the same version on every server first"
            ));
        }
        None
    }

    /// Starts replacing the cluster's CA, at an owner's word, on the
    /// primary: the new CA is made on FAILOVER_KEY_TYPE's kind, the join
    /// tokens not used yet are canceled, and each beat takes every member
    /// through the replacement.
    pub(super) fn replace_cluster_ca(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "failover.ca.replace";
        let session = match self.failover_owner(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let outcome = match self.cluster_ca_refusal(now) {
            Some(reason) => Err(format!("the failover CA cannot be replaced now: {reason}")),
            None => {
                let Some(failover) = self.failover.as_mut() else {
                    return Err("failover is off on this server".to_owned());
                };
                let (ca, ca_key) = failover.certificates.authority()?;
                let Some(member) = failover.member.as_mut() else {
                    return Err("this server is in no cluster".to_owned());
                };
                member
                    .cluster
                    .start_rotation(ca, &ca_key, &session.admin, now)?;
                member.progress.clear();
                member.refresh_tls()?;
                Ok(
                    "started replacing the failover CA; each member takes a certificate from the \
                    new CA, and the old CA is retired once every member presents its new one; \
                    join tokens not used yet were canceled"
                        .to_owned(),
                )
            }
        };
        self.audited(&session, action, outcome, now)
    }

    /// Ends a handover that has not come to a close within the promotion
    /// delay, and in a cluster without a witness moves the term itself once
    /// the other server is in step.
    fn check_handover(&mut self, now: u64) -> Result<(), String> {
        let Some(timings) = self.failover.as_ref().map(|failover| failover.timings) else {
            return Ok(());
        };
        let Some(member) = self.membership_mut() else {
            return Ok(());
        };
        let Some(handover) = &member.handing_over else {
            return Ok(());
        };
        let own = member.cluster.state.name.clone();
        if now.saturating_sub(handover.since) >= timings.promote_after {
            let detail = format!(
                "{} did not come into step within {} seconds, so this server stays the primary \
                 and accepts changes again",
                handover.to, timings.promote_after
            );
            member.handing_over = None;
            return self.audit.record(
                now,
                &own,
                LOCAL,
                "failover.handover",
                Outcome::Denied,
                &detail,
            );
        }
        if handover.ready && !member.cluster.has_witness() {
            let promotion = match handover.failback {
                true => Promotion::FailedBack,
                false => Promotion::Owner,
            };
            let term = member.cluster.state.term.next(&handover.to, promotion);
            return self.follow(term, now);
        }
        Ok(())
    }

    /// Cancels an owner's promotion that has not come to a close within the
    /// promotion delay, and in a cluster without a witness promotes this
    /// server itself when its primary does not reply or runs another
    /// version, which cannot hand the role over.
    fn check_promotion(&mut self, now: u64) -> Result<(), String> {
        let Some(timings) = self.failover.as_ref().map(|failover| failover.timings) else {
            return Ok(());
        };
        let Some(member) = self.membership_mut() else {
            return Ok(());
        };
        let Some(since) = member.promoting else {
            return Ok(());
        };
        let own = member.cluster.state.name.clone();
        if member.cluster.is_primary() {
            member.promoting = None;
            return Ok(());
        }
        if now.saturating_sub(since) >= timings.promote_after {
            member.promoting = None;
            let problems: Vec<String> = member
                .problems
                .iter()
                .map(|(name, problem)| format!("{name}: {problem}"))
                .collect();
            let late = format!(
                "the promotion did not come to a close within {} seconds",
                timings.promote_after
            );
            let detail = match problems.is_empty() {
                true => late,
                false => format!("{late}: {}", problems.join("; ")),
            };
            return self.audit.record(
                now,
                &own,
                LOCAL,
                "failover.promote",
                Outcome::Denied,
                &detail,
            );
        }
        if !member.primary_hands_over(now, timings.beat()) && !member.cluster.has_witness() {
            let term = member.cluster.state.term.next(&own, Promotion::Owner);
            return self.follow(term, now);
        }
        Ok(())
    }

    /// Takes what the beat's exchanges brought back. Every exchange is
    /// taken; the failures come back together.
    pub fn failover_heard(&mut self, heard: Vec<Heard>, now: u64) -> Result<(), String> {
        let mut failures = Vec::new();
        for Heard { exchange, reply } in heard {
            let name = exchange.to.name.clone();
            let outcome = match reply {
                Err(problem)
                    if matches!(exchange.request, PeerRequest::Pull(_))
                        && problem.ends_with(peer::SENT_NOTHING) =>
                {
                    if let Some(member) = self.membership_mut() {
                        member.primary_runs_other_version(now);
                    }
                    Err(peer::older_primary_words(&name))
                }
                Err(problem)
                    if matches!(exchange.request, PeerRequest::Renew { .. })
                        && problem.ends_with(peer::SENT_NOTHING) =>
                {
                    Err(format!(
                        "{name} runs an older version, which cannot take a certificate from the \
                         new failover CA: upgrade {name}"
                    ))
                }
                Err(problem) => Err(problem),
                Ok(reply) => {
                    if let Some(member) = self.membership_mut() {
                        member.heard.insert(name.clone(), now);
                    }
                    self.take_reply(&exchange, reply, now)
                }
            };
            if let Some(member) = self.membership_mut() {
                match &outcome {
                    Ok(()) => member.problems.remove(&name),
                    Err(problem) => member.problems.insert(name.clone(), problem.clone()),
                };
            }
            if let Err(problem) = outcome {
                failures.push(format!("{name}: {problem}"));
            }
        }
        match failures.is_empty() {
            true => Ok(()),
            false => Err(failures.join("; ")),
        }
    }

    fn take_reply(&mut self, exchange: &Exchange, reply: Reply, now: u64) -> Result<(), String> {
        match reply {
            Reply::Status {
                term,
                primary_silent,
            } => {
                if exchange.to.kind == Kind::Witness
                    && let Some(member) = self.membership_mut()
                {
                    member.witness_said = Some((now, primary_silent));
                }
                self.follow_if_later(&term, now)
            }
            Reply::Changes(changes) => self.take_changes(*changes, now),
            Reply::NotPrimary { term } | Reply::Granted { term } => {
                self.follow_if_later(&term, now)
            }
            Reply::HandingOver => Ok(()),
            Reply::Renewing {
                request,
                replacement_digest,
                switched,
                settled,
            } => self.take_renewing(
                &exchange.to.name,
                request,
                Progress {
                    replacement_digest,
                    switched,
                    settled,
                },
            ),
            Reply::Refused { reason } => Err(reason),
            Reply::OtherVersion { version, image } => {
                if let Some(member) = self.membership_mut() {
                    member.primary_runs_other_version(now);
                }
                Err(peer::primary_version_words(
                    &exchange.to.name,
                    &Versions {
                        panel: version,
                        image,
                    },
                ))
            }
            Reply::Joined { .. } => Err("a member replied as it replies to a join".to_owned()),
            Reply::Sessions(_) => {
                Err("a member replied as it replies to a request for its sessions".to_owned())
            }
        }
    }

    /// Takes a primary's changes: writes the shared files, takes the end of
    /// its audit log, drops what it took from the outbox, and reads again
    /// and applies the files it wrote.
    fn take_changes(&mut self, changes: Changes, now: u64) -> Result<(), String> {
        self.follow_if_later(&changes.term, now)?;
        let (Some(failover), Some(member)) = (self.failover.as_ref(), self.membership()) else {
            return Ok(());
        };
        if member.cluster.is_primary() {
            return Ok(());
        }
        let places = failover.places.clone();
        let keep = member
            .cluster
            .state
            .stepped_down
            .map(|term| member.cluster.keep_dir(term, now));
        let own = member.cluster.state.name.clone();
        let blocks_before: BTreeSet<String> = self
            .blocklist
            .blocks()
            .iter()
            .map(|block| block.network.clone())
            .collect();
        let users_change = changes
            .changes
            .iter()
            .any(|change| change.name == replication::PASSWD);
        let users_before = match users_change {
            true => self.unlocked_users()?,
            false => BTreeSet::new(),
        };
        let Some(outbox) = self.audit.outbox_mut() else {
            return Err("this replica has no outbox".to_owned());
        };
        let written = replica::take_files(&places, &changes, outbox, &own, keep.as_deref(), now)?;
        if written.log_replaced {
            self.audit.reopen()?;
        }
        if let Some(member) = self.membership_mut() {
            member.cluster.state.outbox_taken = changes.taken;
            member.cluster.state.stepped_down = None;
            member.cluster.save_state()?;
        }
        let written = written.names;
        let reloaded = self.reload_shared(&written, &blocks_before, &users_before, now);
        let manifest = places.manifest()?;
        let digest = replication::config_digest(&manifest)?;
        if let Some(member) = self.membership_mut() {
            member.primary_heard = Some(now);
            member.primary_other_version = None;
            member.primary_codes = changes.codes.clone();
            member.in_step_since = match digest == changes.digest {
                true => member.in_step_since.or(Some(now)),
                false => None,
            };
        }
        if let Some(keep) = keep
            && !written.is_empty()
        {
            self.audit.record(
                now,
                &own,
                LOCAL,
                "failover.kept",
                Outcome::Allowed,
                &format!(
                    "this server rejoined as a replica; its copies of the {} files its primary \
                     replaced are kept in {}",
                    written.len(),
                    keep.display()
                ),
            )?;
        }
        reloaded
    }

    /// Reads again the stores whose files the primary's changes replaced,
    /// records again the sign-ins, the usage and the locks the primary has
    /// not taken yet, and applies what the files contain: the VPN users locked
    /// or removed, the firewall's blocks, site rules and country rules, the
    /// settings, the muted signatures, and the certificates. Each part is
    /// tried; the failures come back together. `users_before` are the VPN
    /// users who were not locked before the password file changed.
    fn reload_shared(
        &mut self,
        written: &[String],
        blocks_before: &BTreeSet<String>,
        users_before: &BTreeSet<String>,
        now: u64,
    ) -> Result<(), String> {
        let has = |name: &str| written.iter().any(|written| written == name);
        let any_under = |directory: &str| {
            written.iter().any(|written| {
                written
                    .strip_prefix(directory)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        };
        let data_dir = match self.failover.as_ref() {
            Some(failover) => failover.data_dir.clone(),
            None => return Ok(()),
        };
        let mut failures: Vec<String> = Vec::new();
        if has(replication::ADMINS) {
            match Store::open(&data_dir.join("admins.json")) {
                Ok(store) => self.store = store,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::LEARNED) {
            match location::Learning::open(&data_dir.join("locations.json")) {
                Ok(learning) => self.locations.learning = learning,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::USAGE) {
            match quota::Usage::read(&self.quotas.place.usage) {
                Ok(usage) => self.quotas.usage = usage,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::PROFILES) {
            match Profiles::open(&data_dir.join(crate::profiles::FILE)) {
                Ok(profiles) => self.profiles = profiles,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::SETUP_LINKS) {
            match crate::onboarding::Links::open(&data_dir.join(crate::onboarding::FILE)) {
                Ok(links) => self.onboarding.links = links,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::WEB_APPS) {
            match crate::webapps::WebApps::open(&data_dir.join(crate::webapps::FILE)) {
                Ok(apps) => self.web_apps = apps,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::IDENTITY_PROVIDERS) {
            match crate::identities::Providers::open(&data_dir.join(crate::identities::FILE)) {
                Ok(providers) => {
                    self.identity_providers = providers;
                    self.provider_cache.clear();
                }
                Err(error) => failures.push(error),
            }
        }
        if has(replication::SSH_HOSTS) {
            match crate::sshhosts::SshHosts::open(&data_dir.join(crate::sshhosts::FILE)) {
                Ok(hosts) => self.ssh_hosts = hosts,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::SSH_KNOWN_HOSTS) {
            match crate::sshhosts::KnownHosts::open(&data_dir.join(crate::sshhosts::KNOWN_FILE)) {
                Ok(known) => self.known_hosts = known,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::VNC_DESKTOPS) {
            match crate::vncdesktops::VncDesktops::open(&data_dir.join(crate::vncdesktops::FILE)) {
                Ok(desktops) => self.vnc_desktops = desktops,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::VNC_KNOWN_KEYS) {
            match crate::vncdesktops::DesktopKeys::open(
                &data_dir.join(crate::vncdesktops::KNOWN_FILE),
            ) {
                Ok(keys) => self.desktop_keys = keys,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::RDP_DESKTOPS) {
            match crate::rdpdesktops::RdpDesktops::open(&data_dir.join(crate::rdpdesktops::FILE)) {
                Ok(desktops) => self.rdp_desktops = desktops,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::RDP_KNOWN_CERTIFICATES) {
            match crate::rdpdesktops::DesktopCertificates::open(
                &data_dir.join(crate::rdpdesktops::KNOWN_FILE),
            ) {
                Ok(certificates) => self.desktop_certificates = certificates,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::FILE_SHARES) {
            match crate::fileshares::FileShares::open(&data_dir.join(crate::fileshares::FILE)) {
                Ok(shares) => self.file_shares = shares,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::FILE_KNOWN_HOSTS) {
            match crate::fileshares::KnownHosts::open(&data_dir.join(crate::fileshares::KNOWN_FILE))
            {
                Ok(known) => self.file_known_hosts = known,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::DEVICE_RESULTS)
            && let Err(error) = self.devices.reread(now)
        {
            failures.push(error);
        }
        if has(replication::DOMAIN_ADDRESSES)
            && let Err(error) = self.domain_names.reread()
        {
            failures.push(error);
        }
        if has(replication::GUARD) {
            if let Err(error) = self.attacks.guard.reread() {
                failures.push(error);
            }
            self.wake_attacks();
        }
        if has(replication::ADMINS)
            || has(replication::LEARNED)
            || has(replication::USAGE)
            || has(replication::PROFILES)
            || has(replication::PASSWD)
            || has(replication::GUARD)
        {
            let pending = match self.audit.outbox() {
                Some(outbox) => outbox.pending().to_vec(),
                None => Vec::new(),
            };
            for entry in pending {
                let again = match &entry.event {
                    Forwarded::SignedIn { .. } | Forwarded::Mistake { .. } => {
                        has(replication::ADMINS)
                    }
                    Forwarded::Sighting { .. } => has(replication::LEARNED),
                    Forwarded::Usage { .. } => has(replication::USAGE),
                    Forwarded::PortalPasskey { .. } => has(replication::PROFILES),
                    Forwarded::Locked { .. } => has(replication::PASSWD),
                    Forwarded::Guard { .. } => has(replication::GUARD),
                    Forwarded::Audit { .. } | Forwarded::Ban { .. } | Forwarded::Live { .. } => {
                        false
                    }
                };
                if again && let Err(error) = self.replay(&entry.event) {
                    failures.push(error);
                }
            }
        }
        if has(replication::PASSWD)
            && let Err(error) = self.end_refused_sessions(users_before)
        {
            failures.push(format!(
                "the sessions of locked and removed VPN users could not be ended: {error}"
            ));
        }
        if has("panel/ids-mutes.json")
            && let Err(error) = self.sync_blocking()
        {
            failures.push(format!(
                "the muted signatures could not be applied: {error}"
            ));
        }
        if has("panel/client-certificates.json") {
            match Records::open(&data_dir.join("client-certificates.json")) {
                Ok(records) => self.client_certificates = records,
                Err(error) => failures.push(error),
            }
        }
        if has("panel/site-rules.json") {
            match Sites::open(&data_dir.join("site-rules.json")) {
                Ok(sites) => self.sites = sites,
                Err(error) => failures.push(error),
            }
        }
        if has("panel/firewall-policy.json") {
            match crate::policy::PolicyFile::open(&data_dir.join("firewall-policy.json")) {
                Ok(Some(policy)) => {
                    self.firewall_policy = policy;
                    self.rule_times.rules_changed();
                }
                Ok(None) => failures.push("the firewall policy was gone after the pull".to_owned()),
                Err(error) => failures.push(error),
            }
        }
        if has("panel/metrics-tokens.json") {
            match crate::metrics::Tokens::open(&data_dir.join("metrics-tokens.json")) {
                Ok(tokens) => self.metrics_tokens = tokens,
                Err(error) => failures.push(error),
            }
        }
        if has(replication::TUNNELS)
            && let Err(error) = self.reload_tunnels()
        {
            failures.push(error);
        }
        if (has("panel/site-rules.json")
            || has("panel/firewall-policy.json")
            || has(replication::TUNNELS)
            || any_under("config-per-user")
            || any_under("config-per-group"))
            && let Err(error) = self.sync_sites(now)
        {
            failures.push(format!(
                "the firewall policy and the site-to-site networks could not be loaded: {error}"
            ));
        }
        if has("panel/blocklist.json")
            && let Err(error) = self.reload_blocklist(&data_dir, blocks_before)
        {
            failures.push(error);
        }
        if has("geoip/maxmind.conf") {
            self.countries.maxmind.reread = true;
        }
        if has(crate::replication::SCIM_DIRECTORIES)
            && let Err(error) = self.scim.reload()
        {
            failures.push(error);
        }
        if has(crate::replication::LOG_DESTINATIONS)
            && let Err(error) = self.reload_streaming()
        {
            failures.push(error);
        }
        if has(crate::replication::API_TOKENS)
            && let Err(error) = self.api_tokens.reload()
        {
            failures.push(error);
        }
        if has(crate::replication::OTHER_SERVERS)
            && let Err(error) = self.reload_servers()
        {
            failures.push(error);
        }
        if (has("panel/country-rules.json") || has("geoip/maxmind.conf"))
            && let Err(error) = self.reload_countries()
        {
            failures.push(format!("the country rules could not be loaded: {error}"));
        }
        if has("panel/alerts.json") {
            match self.alerts.reread() {
                Ok(()) => self.want_audit_events(),
                Err(error) => failures.push(error),
            }
        }
        if has(replication::DEVICE_CA)
            && let Err(error) = self.apply_device_ca()
        {
            failures.push(format!("the devices' CA could not be applied: {error}"));
        }
        if has(replication::DEVICE_NEEDS) || has("panel/settings.env") {
            self.wake_devices();
        }
        if has("panel/settings.env") {
            if let Err(error) = self.apply_settings() {
                failures.push(format!("the settings could not be applied: {error}"));
            }
        } else if (has("panel/firewall-policy.json") || any_under("config-per-group"))
            && let Err(error) = self.sync_server_routes()
        {
            failures.push(format!(
                "the routes the firewall policy gives every client could not be built: {error}"
            ));
        }
        if any_under("certs")
            && let Err(error) = self.control.reload()
        {
            failures.push(format!("ocserv did not reload the certificates: {error}"));
        }
        if has("certs/ca.pem")
            && let Some(files) = self.image_ca()
            && let Some(panel) = self.panel_issued()
            && let Err(error) = crate::clock::now().and_then(|now| files.renew(&panel, now))
        {
            failures.push(format!(
                "the panel's certificate could not be issued from the image's new CA: {error}"
            ));
        }
        if has("panel/failover/members.json")
            && let Some(member) = self.membership_mut()
            && let Err(error) = member.cluster.reread_members()
        {
            failures.push(error);
        }
        if has("panel/failover/taken.json")
            && let Some(member) = self.membership_mut()
        {
            match Taken::open(&member.cluster.dir().join("taken.json")) {
                Ok(taken) => member.taken = taken,
                Err(error) => failures.push(error),
            }
        }
        if (has("panel/failover/rotation.json") || has("panel/failover/ca.pem"))
            && let Some(member) = self.membership_mut()
            && let Err(error) = member
                .cluster
                .reread_rotation()
                .and_then(|()| member.refresh_tls())
        {
            failures.push(error);
        }
        match failures.is_empty() {
            true => Ok(()),
            false => Err(failures.join("; ")),
        }
    }

    /// Reads the blocklist again and brings the firewall to it: each network
    /// it contains that `before`, the networks blocked until now, does not is
    /// blocked, ending the sessions the block covers, and each network in
    /// `before` that it does not contain is lifted.
    fn reload_blocklist(
        &mut self,
        data_dir: &Path,
        before: &BTreeSet<String>,
    ) -> Result<(), String> {
        self.blocklist = Blocklist::open(&data_dir.join("blocklist.json"), self.blocklist.auto())?;
        let after: BTreeSet<String> = self
            .blocklist
            .blocks()
            .iter()
            .map(|block| block.network.clone())
            .collect();
        for network in after.difference(before) {
            let network = Network::parse(network)?;
            self.firewall.block(&network)?;
            self.end_sessions_in(&network)?;
        }
        for network in before.difference(&after) {
            self.firewall.unblock(&Network::parse(network)?)?;
        }
        Ok(())
    }

    /// Loads the country rules in force into the firewall again.
    fn reload_countries(&mut self) -> Result<(), String> {
        let stored = countries::read_stored(&self.countries.stored)?;
        let effective = countries::effective(&self.countries.environment, &stored);
        let input = countries::input_for(&effective, &self.countries.environment)?;
        self.firewall.load_countries(input.as_ref())
    }

    /// What this server replies to `request`, from the member whose
    /// certificate has `fingerprint`, or, on a connection without one, from
    /// a server joining from `from`. A failure is sent as a refusal and
    /// written to standard error.
    pub fn failover_reply(
        &mut self,
        fingerprint: Option<&str>,
        from: IpAddr,
        request: PeerRequest,
        now: u64,
    ) -> Reply {
        match self.reply_to_member(fingerprint, from, request, now) {
            Ok(reply) => reply,
            Err(error) => {
                crate::console::log_warn!("failover", "a failover request failed: {error}");
                Reply::Refused { reason: error }
            }
        }
    }

    fn reply_to_member(
        &mut self,
        fingerprint: Option<&str>,
        from: IpAddr,
        request: PeerRequest,
        now: u64,
    ) -> Result<Reply, String> {
        let Some(member) = self.membership() else {
            return Ok(refused("this server is in no cluster"));
        };
        let Some(fingerprint) = fingerprint else {
            return match request {
                PeerRequest::Join {
                    secret,
                    name,
                    kind,
                    host,
                    port,
                    request,
                    primary,
                    version,
                    image,
                } => self.serve_join(
                    from,
                    Join {
                        secret,
                        name,
                        kind,
                        host,
                        port,
                        request,
                        primary,
                        versions: version.map(|panel| Versions { panel, image }),
                    },
                    now,
                ),
                PeerRequest::Status { .. }
                | PeerRequest::Pull(_)
                | PeerRequest::Grant { .. }
                | PeerRequest::HandOver { .. }
                | PeerRequest::Renew { .. }
                | PeerRequest::Sessions(_) => Ok(refused(ONLY_A_JOIN)),
            };
        };
        let Some(asker) = member.cluster.member_with(fingerprint).cloned() else {
            return Ok(refused("no member of the cluster has this certificate"));
        };
        if let Some(member) = self.membership_mut() {
            member.heard.insert(asker.name.clone(), now);
        }
        match request {
            PeerRequest::Status { term, .. } => {
                self.follow_if_later(&term, now)?;
                let term = match self.membership() {
                    Some(member) => member.cluster.state.term.clone(),
                    None => return Ok(refused("this server is in no cluster")),
                };
                Ok(Reply::Status {
                    term,
                    primary_silent: None,
                })
            }
            PeerRequest::Pull(pull) => self.serve_pull(&asker, *pull, now),
            PeerRequest::HandOver { failback } => self.serve_handover(&asker, failback, now),
            PeerRequest::Renew {
                term,
                replacement,
                certificate,
                stage,
            } => self.serve_renew(
                &asker,
                Renew {
                    term,
                    replacement,
                    certificate,
                    stage,
                },
                now,
            ),
            PeerRequest::Grant { .. } => Ok(refused("this server is not the witness")),
            PeerRequest::Join { .. } => Ok(refused("a member joins once")),
            PeerRequest::Sessions(_) => Ok(refused(
                "the failover port replies to a request for sessions without the service",
            )),
        }
    }

    /// The other servers of the cluster, whose sessions are copied here;
    /// none outside a cluster.
    pub fn session_sources(&self) -> Option<SessionSources> {
        let member = self.membership()?;
        let cluster = &member.cluster;
        let servers = cluster
            .members
            .iter()
            .filter(|other| {
                other.kind == Kind::Server
                    && other.name != cluster.state.name
                    && !other.address.is_empty()
            })
            .map(|other| (other.clone(), cluster.accepted(other)))
            .collect();
        Some(SessionSources {
            client: Arc::clone(&member.client),
            servers,
        })
    }

    /// The member of this server's cluster whose certificate has
    /// `fingerprint`.
    fn member_of(&self, fingerprint: Option<&str>) -> Option<&ClusterMember> {
        self.membership()?.cluster.member_with(fingerprint?)
    }

    /// Whether the certificate with `fingerprint` is one of a member of this
    /// server's cluster.
    pub fn knows_member(&self, fingerprint: Option<&str>) -> bool {
        self.member_of(fingerprint).is_some()
    }

    /// Refuses the sessions this server saves to everyone but a server of
    /// its cluster, whose certificate has `fingerprint`.
    pub fn may_copy_sessions(&self, fingerprint: Option<&str>) -> Result<(), String> {
        match self.member_of(fingerprint).map(|member| member.kind) {
            Some(Kind::Server) => Ok(()),
            Some(Kind::Witness) => Err("the witness gets no sessions".to_owned()),
            None if fingerprint.is_none() => Err(ONLY_A_JOIN.to_owned()),
            None => Err("no member of the cluster has this certificate".to_owned()),
        }
    }

    /// Takes how the last copy of each other server's sessions went, for the
    /// Failover page.
    pub fn sessions_copied(&mut self, outcomes: BTreeMap<String, CopyOutcome>) {
        if let Some(member) = self.membership_mut() {
            member.sessions = outcomes;
        }
    }

    /// A primary's reply to a replica's pull: what it forwarded is taken,
    /// with the codes it used, and the changes it is missing go back.
    fn serve_pull(&mut self, asker: &ClusterMember, pull: Pull, now: u64) -> Result<Reply, String> {
        self.follow_if_later(&pull.term, now)?;
        let (Some(failover), Some(member)) = (self.failover.as_ref(), self.membership()) else {
            return Ok(refused("this server is in no cluster"));
        };
        if !member.cluster.is_primary() {
            return Ok(Reply::NotPrimary {
                term: member.cluster.state.term.clone(),
            });
        }
        if asker.kind != Kind::Server {
            return Ok(refused("only a server pulls the shared files"));
        }
        let places = failover.places.clone();
        if pull.version.as_deref() != Some(peer::VERSION) {
            let versions = pull.versions();
            if let Some(member) = self.membership_mut() {
                member
                    .other_versions
                    .insert(asker.name.clone(), versions.clone());
            }
            return Ok(match versions {
                Some(_) => Reply::other_version(),
                None => refused(&older_replica_reason()),
            });
        }
        if let Some(member) = self.membership_mut() {
            member.other_versions.remove(&asker.name);
        }
        let mut took = false;
        for entry in &pull.outbox {
            let fresh = match self.membership_mut() {
                Some(member) => member.taken.take(&asker.name, entry.number),
                None => false,
            };
            if fresh {
                self.take_forwarded(&asker.name, &entry.event, now)?;
                took = true;
            }
        }
        if took && let Some(member) = self.membership() {
            member.taken.save()?;
        }
        if let Some(codes) = &pull.codes
            && places.otp_file.exists()
        {
            crate::otpfile::take_codes(&places.otp_file, codes, now)?;
        }
        let manifest = places.manifest()?;
        let digest = replication::config_digest(&manifest)?;
        let Some(member) = self.membership_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        let handing_over = match &mut member.handing_over {
            Some(handover) if handover.to == asker.name => {
                if pull.digest == digest {
                    handover.ready = true;
                }
                true
            }
            Some(_) | None => false,
        };
        Ok(Reply::Changes(Box::new(Changes {
            term: member.cluster.state.term.clone(),
            changes: replication::changes(&manifest, &pull.have)?,
            log: replication::log_change(&places.log_path(), &pull.log)?,
            taken: member.taken.of(&asker.name),
            digest,
            codes: manifest
                .get(replication::CODES)
                .map(|shared| shared.digest.clone()),
            handing_over,
        })))
    }

    /// A primary's reply to a replica that requests its role: an owner's
    /// promotion, or the replaced server's failback, starts a handover. A
    /// replica on another version is refused, since the pulls that would
    /// show it in step wait until both run the same version.
    fn serve_handover(
        &mut self,
        asker: &ClusterMember,
        failback: bool,
        now: u64,
    ) -> Result<Reply, String> {
        let Some(timings) = self.failover.as_ref().map(|failover| failover.timings) else {
            return Ok(refused("this server is in no cluster"));
        };
        let Some(member) = self.membership_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        if !member.cluster.is_primary() {
            return Ok(Reply::NotPrimary {
                term: member.cluster.state.term.clone(),
            });
        }
        if asker.kind != Kind::Server {
            return Ok(refused("only a server takes the primary's role"));
        }
        if let Some(versions) = member.other_versions.get(&asker.name) {
            return Ok(refused(&handover_version_reason(versions.as_ref())));
        }
        if failback && member.cluster.state.term.preferred() != Some(asker.name.as_str()) {
            return Ok(refused(&format!(
                "no automatic promotion replaced {}",
                asker.name
            )));
        }
        if let Some(handover) = &member.handing_over {
            return Ok(match handover.to == asker.name {
                true => Reply::HandingOver,
                false => refused(&format!(
                    "the role is being handed to {} already",
                    handover.to
                )),
            });
        }
        member.handing_over = Some(Handover {
            to: asker.name.clone(),
            failback,
            since: now,
            ready: false,
        });
        let own = member.cluster.state.name.clone();
        let detail = match failback {
            true => format!(
                "handing the role back to {}, {} since an automatic promotion replaced it",
                asker.name,
                in_step_words(timings.fail_back_after)
            ),
            false => format!(
                "handing the role to {}, which an owner promoted on its panel",
                asker.name
            ),
        };
        self.audit.record(
            now,
            &own,
            LOCAL,
            "failover.handover",
            Outcome::Allowed,
            &detail,
        )?;
        Ok(Reply::HandingOver)
    }

    /// A primary's reply to a join: a token an owner made is spent, the new
    /// member's certificate signed, and the member added. Without such a
    /// token the reply tells nothing of this server or of its cluster.
    fn serve_join(&mut self, from: IpAddr, join: Join, now: u64) -> Result<Reply, String> {
        let Some(member) = self.membership() else {
            return Ok(refused("this server is in no cluster"));
        };
        if let Err(reason) = member.cluster.working_token(&join.secret, join.kind, now)? {
            crate::console::log_warn!("failover", "a join from {from} was refused: {reason}");
            return Ok(refused(&reason));
        }
        if let Some(reason) = self.refusing_changes(now) {
            return Ok(refused(&reason));
        }
        if self
            .membership()
            .is_some_and(|member| member.cluster.rotation.is_some())
        {
            return Ok(refused(
                "the failover CA is being replaced; join once that is done",
            ));
        }
        if join.kind == Kind::Server
            && join
                .versions
                .as_ref()
                .map(|versions| versions.panel.as_str())
                != Some(peer::VERSION)
        {
            return Ok(match join.versions {
                Some(_) => Reply::other_version(),
                None => refused(&format!(
                    "this primary runs {}, newer than this server's image, so it cannot join: \
                     upgrade this server",
                    Versions::own()
                )),
            });
        }
        let Some(failover) = self.failover.as_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        let Some(member) = failover.member.as_mut() else {
            return Ok(refused("this server is in no cluster"));
        };
        if let Some(problem) = cluster::name_problem(&join.name) {
            return Ok(refused(&format!(
                "'{}' is not a member name: {problem}",
                join.name
            )));
        }
        if member.cluster.member(&join.name).is_some() {
            return Ok(refused(&format!(
                "a member of the cluster is named {} already; give the new one another \
                 FAILOVER_NAME",
                join.name
            )));
        }
        if join.kind == Kind::Witness
            && let Some(witness) = member
                .cluster
                .members
                .iter()
                .find(|other| other.kind == Kind::Witness)
        {
            return Ok(refused(&format!(
                "the cluster has a witness, {}; remove it on the Failover page first",
                witness.name
            )));
        }
        let token = match member.cluster.spend_token(&join.secret, join.kind, now)? {
            Ok(token) => token,
            Err(reason) => return Ok(refused(&reason)),
        };
        let (ca, ca_key) = member.cluster.authority()?;
        let signed = failover
            .certificates
            .sign(&ca, &ca_key, &join.name, &join.request)?;
        let certificate = match signed {
            Ok(certificate) => certificate,
            Err(reason) => return Ok(refused(&reason)),
        };
        let host = match join.host {
            Some(host) => host,
            None => from.to_string(),
        };
        let address = peer::address_of(&host, join.port);
        let own = member.cluster.state.name.clone();
        if let Some(entry) = member
            .cluster
            .members
            .iter_mut()
            .find(|entry| entry.name == own && entry.address.is_empty())
        {
            entry.address = join.primary.clone();
        }
        member.cluster.members.push(ClusterMember {
            name: join.name.clone(),
            kind: join.kind,
            address: address.clone(),
            fingerprint: peer::fingerprint_of(&certificate)?,
            joined: now,
        });
        member.cluster.save_members()?;
        let reply = Reply::Joined {
            certificate,
            ca,
            members: member.cluster.members.clone(),
            term: member.cluster.state.term.clone(),
        };
        let what = match join.kind {
            Kind::Server => "the server",
            Kind::Witness => "the witness",
        };
        self.audit.record(
            now,
            &token.by,
            &from.to_string(),
            "failover.join",
            Outcome::Allowed,
            &format!(
                "{what} {} joined from {address} with a join token {} made",
                join.name, token.by
            ),
        )?;
        Ok(reply)
    }

    /// The session of an owner changing failover; otherwise the refusal to
    /// reply with.
    fn failover_owner(
        &mut self,
        token: &str,
        csrf: &str,
        action: &str,
        now: u64,
    ) -> Result<Result<Session, Response>, String> {
        if let Err(refusal) = self.checked_session(token, csrf, action, now)? {
            return Ok(Err(refusal));
        }
        self.owner_session(token, action, FAILOVER_OWNERS, now)
    }

    /// The Failover page's contents, for an owner.
    pub(super) fn failover_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        if let Err(refused) = self.owner_session(token, "failover.view", FAILOVER_OWNERS, now)? {
            return Ok(refused);
        }
        let cluster = match &self.failover {
            Some(failover) => match &failover.member {
                Some(member) => Some(self.cluster_view(member, &failover.timings, now)?),
                None => None,
            },
            None => None,
        };
        Ok(Response::Failover {
            view: Box::new(FailoverView {
                enabled: self.failover.is_some(),
                port: self.failover.as_ref().map(|failover| failover.port),
                cluster,
            }),
        })
    }

    pub(super) fn cluster_view(
        &self,
        member: &Membership,
        timings: &Timings,
        now: u64,
    ) -> Result<ClusterView, String> {
        let cluster = &member.cluster;
        let state = &cluster.state;
        let underway = match (&member.handing_over, member.promoting) {
            (Some(handover), _) => Some(format!("handing the role to {}", handover.to)),
            (None, Some(_)) => Some("promoting this server, as an owner asked".to_owned()),
            (None, None) => None,
        };
        let members = cluster
            .members
            .iter()
            .map(|other| MemberView {
                name: other.name.clone(),
                kind: other.kind,
                address: other.address.clone(),
                joined: other.joined,
                heard: member.heard.get(&other.name).copied(),
                problem: match (
                    member.problems.get(&other.name),
                    member.other_versions.get(&other.name),
                ) {
                    (Some(problem), _) => Some(problem.clone()),
                    (None, Some(versions)) => {
                        Some(replica_version_words(&other.name, versions.as_ref()))
                    }
                    (None, None) => None,
                },
                sessions: member.sessions.get(&other.name).cloned(),
                this: other.name == state.name,
            })
            .collect();
        let tokens = match cluster.is_primary() {
            true => cluster
                .tokens(now)?
                .into_iter()
                .map(|token| TokenView {
                    expires: token.expires,
                    digest: token.digest,
                    kind: token.kind,
                    made: token.made,
                    by: token.by,
                })
                .collect(),
            false => Vec::new(),
        };
        let address = match cluster.member(&state.name) {
            Some(own) => own.address.clone(),
            None => String::new(),
        };
        Ok(ClusterView {
            name: state.name.clone(),
            address,
            term: state.term.number,
            primary: state.term.primary.clone(),
            promotion: promotion_words(&state.term.promotion, timings),
            refusing: self.refusing_changes(now),
            underway,
            in_step_since: member.in_step_since,
            primary_other_version: member.primary_other_version,
            members,
            tokens,
            kept: kept_folders(&cluster.dir().join("kept"))?,
            rotation: rotation_view(member),
        })
    }

    /// The failover CA as the Keys and certificates page shows it, on a
    /// server in a cluster.
    pub(super) fn failover_ca_view(&self) -> Option<FailoverCaView> {
        let failover = self.failover.as_ref()?;
        let member = failover.member.as_ref()?;
        let kind = failover.certificates.kind();
        Some(FailoverCaView {
            primary: member.cluster.is_primary(),
            key: Graded {
                label: kind.label().to_owned(),
                standing: pki::KeyKind::from(kind).standing(),
            },
            replacing: rotation_view(member).map(|view| view.summary),
        })
    }

    /// Makes a join token, founding a cluster with this server first when
    /// it is in none.
    pub(super) fn make_join_token(
        &mut self,
        token: &str,
        csrf: &str,
        kind: Kind,
        now: u64,
    ) -> Result<Response, String> {
        let action = "failover.token";
        let session = match self.failover_owner(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(failover) = self.failover.as_mut() else {
            return Ok(Response::Invalid {
                message:
                    "failover is off on this server; set FAILOVER_ENABLED=true and start it again"
                        .to_owned(),
            });
        };
        let lifetime = failover.timings.token_lifetime;
        if failover
            .member
            .as_ref()
            .is_some_and(|member| member.cluster.rotation.is_some())
        {
            return Ok(Response::Invalid {
                message: "the failover CA is being replaced; make a join token once that is done"
                    .to_owned(),
            });
        }
        if failover.member.is_none() {
            let address = match &failover.host {
                Some(host) => peer::address_of(host, failover.port),
                None => String::new(),
            };
            let cluster = Cluster::found(
                &failover.data_dir,
                &failover.name,
                &address,
                failover.certificates.as_mut(),
                now,
            )?;
            let name = cluster.state.name.clone();
            failover.member = Some(Membership::new(cluster)?);
            self.audit.name_server(&name);
            self.audit.record(
                now,
                &session.admin,
                &session.from.to_string(),
                "failover.found",
                Outcome::Allowed,
                &format!("founded a cluster with this server, {name}, as its primary"),
            )?;
        }
        let Some(member) = self.membership() else {
            return Err("the cluster this server founded is not in its state".to_owned());
        };
        let text = member
            .cluster
            .make_token(kind, &session.admin, now, lifetime)?;
        let what = match kind {
            Kind::Server => "a server",
            Kind::Witness => "the witness",
        };
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!(
                "made a join token for {what}, which works once within {} minutes",
                lifetime / 60
            ),
        )?;
        Ok(Response::JoinToken {
            token: text,
            kind,
            expires: now + lifetime,
        })
    }

    /// Cancels the join token whose digest is `digest`.
    pub(super) fn cancel_join_token(
        &mut self,
        token: &str,
        csrf: &str,
        digest: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "failover.token.cancel";
        let session = match self.failover_owner(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let outcome = match self.membership() {
            None => Err("this server is in no cluster".to_owned()),
            Some(member) => match member.cluster.cancel_token(digest, now)? {
                true => Ok("canceled a join token".to_owned()),
                false => Err("no join token that still works has that digest".to_owned()),
            },
        };
        self.audited(&session, action, outcome, now)
    }

    /// Requests that this server, a replica, be promoted: the primary hands
    /// it the role when it replies, or else the witness grants it.
    pub(super) fn promote(
        &mut self,
        token: &str,
        csrf: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "failover.promote";
        let session = match self.failover_owner(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let outcome = match self.membership_mut() {
            None => Err("this server is in no cluster".to_owned()),
            Some(member) if member.cluster.is_primary() => {
                Err("this server is the primary already".to_owned())
            }
            Some(member) => {
                member.promoting = Some(now);
                Ok("asked for this server to be promoted to primary".to_owned())
            }
        };
        self.audited(&session, action, outcome, now)
    }

    /// Removes the member `name`; its certificate stops working in the
    /// cluster at once.
    pub(super) fn remove_member(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "failover.member.remove";
        let session = match self.failover_owner(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let outcome = match self.membership_mut() {
            None => Err("this server is in no cluster".to_owned()),
            Some(member) if member.cluster.state.name == name => {
                Err("this server cannot remove itself".to_owned())
            }
            Some(member) => match member
                .cluster
                .members
                .iter()
                .position(|other| other.name == name)
            {
                None => Err(format!("no member is named {name}")),
                Some(index) => {
                    let removed = member.cluster.members.remove(index);
                    member.cluster.save_members()?;
                    member.heard.remove(name);
                    member.problems.remove(name);
                    member.other_versions.remove(name);
                    let what = match removed.kind {
                        Kind::Server => "the server",
                        Kind::Witness => "the witness",
                    };
                    Ok(format!(
                        "removed {what} {name}; the cluster refuses its certificate"
                    ))
                }
            },
        };
        self.audited(&session, action, outcome, now)
    }

    /// The settings this server replies to the other members with on its
    /// failover port, once it is in a cluster.
    pub fn failover_listener(&self) -> Option<Arc<ServerConfig>> {
        self.membership().map(|member| Arc::clone(&member.listener))
    }

    /// This server's role in its cluster's state, as the Failover page
    /// shows it.
    pub fn failover_role(&self) -> &'static str {
        match self.membership() {
            None => "none",
            Some(member) if member.cluster.is_primary() => "primary",
            Some(_) => "replica",
        }
    }

    /// This server's role as the status port and `ocpanel role` report it,
    /// for keepalived: `primary` only while it is the primary and accepts
    /// changes, and `paused` while it is the primary and accepts none.
    pub fn status_role(&self, now: u64) -> &'static str {
        match self.failover_role() {
            "primary" if self.refusing_changes(now).is_some() => "paused",
            role => role,
        }
    }
}

/// A join's parts, as the request contains them.
struct Join {
    secret: String,
    name: String,
    kind: Kind,
    host: Option<String>,
    port: u16,
    request: String,
    primary: String,
    /// The new member's versions; none from a member too old to send them.
    versions: Option<Versions>,
}

/// The replacement of the cluster's CA under way in `member`'s cluster, as
/// the pages show it; none when there is none. Only the primary knows where
/// each member stands.
fn rotation_view(member: &Membership) -> Option<RotationView> {
    let cluster = &member.cluster;
    let rotation = cluster.rotation.as_ref()?;
    let (by, started) = (rotation.by.clone(), rotation.started);
    if !cluster.is_primary() {
        return Some(RotationView {
            by,
            started,
            summary: format!(
                "The primary, {}, is replacing it.",
                cluster.state.term.primary
            ),
            members: Vec::new(),
        });
    }
    let said = |name: &str| member.progress.get(name);
    let total = cluster.members.len();
    let count = |reached: fn(&Progress) -> bool| {
        cluster
            .members
            .iter()
            .filter(|other| said(&other.name).is_some_and(reached))
            .count()
    };
    let summary = match rotation.retired {
        false => format!(
            "{} of {total} members present a certificate from the new CA.",
            count(|progress| progress.switched)
        ),
        true => format!(
            "The new CA replaced the old one. {} of {total} members trust only the new CA.",
            count(|progress| progress.settled)
        ),
    };
    let members = cluster
        .members
        .iter()
        .map(|other| {
            let words = match said(&other.name) {
                Some(progress) if progress.settled => "Trusts only the new CA",
                Some(progress) if progress.switched => "Presents its certificate from the new CA",
                Some(_) | None if rotation.issued.contains_key(&other.name) => {
                    "Has a certificate from the new CA"
                }
                Some(_) | None => "Waits for a certificate from the new CA",
            };
            (other.name.clone(), words.to_owned())
        })
        .collect();
    Some(RotationView {
        by,
        started,
        summary,
        members,
    })
}

/// The primary's request for a member's next step while the cluster's CA is
/// replaced, as the request contains it.
struct Renew {
    term: Term,
    replacement: Replacement,
    certificate: Option<String>,
    stage: Stage,
}

/// Signs `request`, the member `name`'s, with the new CA of the replacement
/// `cluster` records: the certificate and its fingerprint, or why the
/// request was refused.
fn sign_renewal(
    cluster: &Cluster,
    certificates: &mut dyn Certificates,
    name: &str,
    request: &str,
) -> Result<Result<Issued, String>, String> {
    let (ca, ca_key) = cluster.next_authority()?;
    match certificates.sign(&ca, &ca_key, name, request)? {
        Ok(certificate) => Ok(Ok(Issued {
            fingerprint: peer::fingerprint_of(&certificate)?,
            certificate,
        })),
        Err(reason) => Ok(Err(reason)),
    }
}

fn refused(reason: &str) -> Reply {
    Reply::Refused {
        reason: reason.to_owned(),
    }
}

/// On a primary: why syncing with the replica `name`, which runs `theirs`
/// or sends none, waits, and which server to upgrade.
fn replica_version_words(name: &str, theirs: Option<&Versions>) -> String {
    let own = Versions::own();
    let Some(theirs) = theirs else {
        return format!(
            "syncing waits because {name} runs an image older than this server's {own}: \
             upgrade {name}"
        );
    };
    let upgrade = match peer::version_order(&theirs.panel, peer::VERSION) {
        std::cmp::Ordering::Less => format!("upgrade {name}"),
        std::cmp::Ordering::Greater => format!("upgrade this server, or promote {name} first"),
        std::cmp::Ordering::Equal => "run the same version on both".to_owned(),
    };
    format!("syncing waits because {name} runs {theirs} and this server runs {own}: {upgrade}")
}

/// What a replica on another panel version, `theirs` or one too old to send
/// it, is told when it requests the role.
fn handover_version_reason(theirs: Option<&Versions>) -> String {
    let theirs = match theirs {
        Some(theirs) => theirs.to_string(),
        None => "an older image".to_owned(),
    };
    format!(
        "this primary runs {} and this server runs {theirs}, so the role is not handed over \
         until both run the same ocpanel version",
        Versions::own()
    )
}

/// What a replica on an older image, which sends no versions, is told:
/// syncing waits until it runs this primary's version.
fn older_replica_reason() -> String {
    format!(
        "this primary runs {}, newer than this server's image, so syncing waits: upgrade this \
         server",
        Versions::own()
    )
}

/// How the primary of a term came to be primary, in words, with when it
/// hands the role back after `timings`' failback delay.
fn promotion_words(promotion: &Promotion, timings: &Timings) -> String {
    match promotion {
        Promotion::Founded => "it founded the cluster".to_owned(),
        Promotion::Owner => "an owner promoted it".to_owned(),
        Promotion::Automatic { preferred } => format!(
            "it promoted itself when {preferred} was lost, and hands the role back once \
             {preferred} has been {}",
            in_step_words(timings.fail_back_after)
        ),
        Promotion::FailedBack => "it took its role back after an automatic promotion".to_owned(),
    }
}

/// How long a server is in step before it takes its role back, from the
/// failback delay in seconds, in words.
fn in_step_words(fail_back_after: u64) -> String {
    match fail_back_after / 60 {
        0 => "in step".to_owned(),
        1 => "in step for a minute".to_owned(),
        minutes => format!("in step for {minutes} minutes"),
    }
}

/// The folders of copies kept aside in `dir`, newest first.
fn kept_folders(dir: &Path) -> Result<Vec<String>, String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", dir.display())),
    };
    let mut folders = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{}: {error}", dir.display()))?;
        folders.push(entry.path().display().to_string());
    }
    folders.sort();
    folders.reverse();
    Ok(folders)
}
