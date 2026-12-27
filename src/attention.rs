//! What needs an admin's attention: the open problems the dashboard's
//! Needs attention card lists, each found in what the page that fixes it
//! shows.

use serde::{Deserialize, Serialize};

use crate::alerts::{Last, Status, Tally};
use crate::crowdsec;
use crate::ddns;
use crate::events::What;
use crate::exposure;
use crate::host_nat::OtherFirewall;
use crate::ids::Unchecked;
use crate::net::Network;
use crate::pki::{Graded, Standing};
use crate::protocol::{CertificateEntry, ClientCertificate, ClusterView, Slot};

/// Days before a certificate ends from which it needs attention, as the
/// Keys and certificates page warns.
pub const EXPIRY_WARNING_DAYS: u64 = 30;

const DAY: u64 = 86_400;

/// Something the dashboard's line about keys names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "part", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyPart {
    Certificate {
        slot: Slot,
    },
    /// The key exchange group ocpanel's TLS prefers.
    PanelExchange,
    /// The key exchange group ocserv's TLS prefers.
    ServerExchange,
    /// `count` VPN users' certificates that sign in.
    UserCertificates {
        count: usize,
    },
}

/// One kind of the VPN name's public records that does not give this
/// server's address, as the dashboard words it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameDifference {
    /// What public DNS gives, empty when it has no record of the kind.
    pub published: Vec<String>,
    /// This server's public address of that kind.
    pub server: String,
    /// How long public DNS keeps its copy, in seconds.
    pub ttl: Option<u64>,
}

/// One open problem, with what the panel words it from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "concern", rename_all = "snake_case", deny_unknown_fields)]
pub enum Concern {
    /// An update replaced ocserv's program on a plain host, and ocserv has
    /// not restarted since, so no VPN client can connect.
    OcservReplaced,
    /// Why ocserv on a plain host cannot run in the FIPS mode that the
    /// settings turn on.
    FipsCannotRun { problem: String },
    /// Why a plain host does not translate the addresses of VPN clients, or
    /// does not forward what they send, while the settings turn that on.
    NatFailed { why: String },
    /// Another firewall on a plain host, `by`, has let out nothing that VPN
    /// clients sent to other networks since `since`, though ocpanel's own
    /// rules let it pass. `networks` are those the clients' addresses are in.
    ClientsStopped {
        since: u64,
        by: OtherFirewall,
        networks: Vec<String>,
    },
    /// The server is locked down until `until`, or until an admin ends that.
    LockedDown { until: Option<u64> },
    /// The firewall lets everyone connect to the VPN during the lockdown,
    /// since its rules could not be loaded, and why.
    LockdownNotLoaded { why: String },
    /// Many sign-ins have failed since `since`, and the server is not locked
    /// down.
    UnderAttack { since: u64 },
    /// Accounts whose password was probably guessed, and which stay locked
    /// for the networks they did not use before.
    PasswordsGuessed { accounts: usize },
    /// The clients of several VPN users all came from `address` in the last
    /// `hours`, an address in one of the server's own networks.
    OneAddress { address: String, hours: u64 },
    /// A certificate the server uses ends at `not_after`, within
    /// EXPIRY_WARNING_DAYS, or ended then.
    Expiring { slot: Slot, not_after: u64 },
    /// CrowdSec is set up, but the server runs no firewall to apply its
    /// bans.
    CrowdsecNoFirewall,
    /// Why CrowdSec's settings cannot run.
    CrowdsecCannotRun { problem: String },
    /// CrowdSec's pull of bans at `at` failed, and why.
    CrowdsecPullFailed { at: u64, why: String },
    /// Why this server, the cluster's primary, accepts no changes.
    PrimaryRefusing { why: String },
    /// Why the last exchange with failover member `name` failed, or why
    /// syncing with it waits on another version.
    Member { name: String, problem: String },
    /// The admin's alert channel of kind `kind` to `label` could not send a
    /// message of `count` alerts and events.
    ChannelFailed {
        kind: String,
        label: String,
        count: Tally,
    },
    /// Saved settings that wait for ocserv's restart on a plain host, or
    /// for the next container start.
    RestartWaiting { settings: usize, plain_host: bool },
    /// VPN users without an authenticator key while the VPN asks for codes.
    Keyless { users: usize },
    /// VPN sign-ins the location checks refused, waiting for review.
    Refused { sign_ins: usize },
    /// Admins with no second factor.
    NoSecondFactor { admins: usize },
    /// VPN users' certificates that end within EXPIRY_WARNING_DAYS, of
    /// users who have no certificate that signs in for longer.
    UserCertificatesExpiring { certificates: usize },
    /// What the Keys and certificates page grades under post-quantum
    /// advisory, and what it could not read.
    Keys {
        advised: Vec<KeyPart>,
        unreadable: Vec<KeyPart>,
    },
    /// The dynamic DNS update of `name` failed, and why; no name when the
    /// dynamic DNS settings cannot be read.
    DnsUpdateFailed { name: Option<String>, why: String },
    /// Public DNS points the VPN's name, `name`, elsewhere: for each kind
    /// that differs, what it gives and this server's address. `updated`
    /// when the updater changed the name's records in the same check.
    VpnNameElsewhere {
        name: String,
        differences: Vec<NameDifference>,
        updated: bool,
    },
    /// No resolver gives the VPN's name, `name`, an address, and why.
    VpnNameUnresolved { name: String, why: String },
    /// Users SCIM directories pushed that wait for an owner to approve
    /// taking over the VPN users of the same names.
    ScimTakeoversWaiting { users: usize },
    /// The last pull of the Google Workspace pull directory `directory`
    /// failed, and why.
    GooglePullFailed { directory: String, why: String },
    /// The log streaming destination `destination` refused what it was sent
    /// or who sent it, and gets nothing until it is changed.
    LogDestinationStopped { destination: String, why: String },
    /// The last send to the log streaming destination `destination` failed,
    /// and why; sends are tried again.
    LogDestinationFailing { destination: String, why: String },
    /// Events could not be queued for log streaming, and why.
    LogEventsUnqueued { why: String },
    /// A firewall rule's last day or hours could not be applied, and why.
    RuleTimesNotApplied { why: String },
    /// The device check cannot look devices up at Microsoft, and why.
    DeviceCheckFailing { why: String },
    /// The firewall does not have the addresses of the domain names in its
    /// rules, and why.
    DomainNamesFailing { why: String },
    /// Suricata ended by itself at `at`, in Unix seconds, and has not checked
    /// a packet since. `unchecked` is what happens to them until it runs
    /// again.
    SuricataStopped { at: u64, unchecked: Unchecked },
    /// Suricata cannot start on this plain host, and why. `unchecked` is what
    /// happens to the tunnels' packets until it does.
    SuricataUnable { why: String, unchecked: Unchecked },
    /// The other server `server` sends no reply this panel can use, and why.
    ServerSilent { server: String, why: String },
    /// The other server `server` refuses the API token this panel has for it,
    /// and why.
    ServerTokenRefused { server: String, why: String },
    /// The VPN server of the other server `server` does not run.
    ServerStopped { server: String },
    /// The API token for the other server `server` ends at `at`, within
    /// EXPIRY_WARNING_DAYS.
    ServerTokenEnds { server: String, at: u64 },
    /// The IPsec tunnel `tunnel` is down, and why, once that is known.
    TunnelDown { tunnel: String, why: Option<String> },
    /// This server's certificate for the IPsec tunnel `tunnel` ends at `at`,
    /// within EXPIRY_WARNING_DAYS, or ended then.
    TunnelCertificateEnds { tunnel: String, at: u64 },
    /// The certificate of the CA that the gateway of the IPsec tunnel
    /// `tunnel` signs in with ends at `at`, within EXPIRY_WARNING_DAYS, or
    /// ended then.
    TunnelGatewayCaEnds { tunnel: String, at: u64 },
}

impl Concern {
    /// What makes the problem the same one from one check to the next,
    /// whatever its counts and times.
    pub fn key(&self) -> String {
        match self {
            Concern::OcservReplaced => "ocserv:replaced".to_owned(),
            Concern::FipsCannotRun { problem } => format!("fips:cannot_run:{problem}"),
            Concern::NatFailed { .. } => "nat:failed".to_owned(),
            Concern::ClientsStopped { .. } => "nat:clients_stopped".to_owned(),
            Concern::LockedDown { .. } => "attack:locked_down".to_owned(),
            Concern::LockdownNotLoaded { .. } => "attack:lockdown_not_loaded".to_owned(),
            Concern::UnderAttack { .. } => "attack:under_way".to_owned(),
            Concern::PasswordsGuessed { .. } => "attack:guessed".to_owned(),
            Concern::OneAddress { .. } => "vpn:one_address".to_owned(),
            Concern::Expiring { slot, not_after } => format!("expiring:{slot:?}:{not_after}"),
            Concern::CrowdsecNoFirewall => "crowdsec:no_firewall".to_owned(),
            Concern::CrowdsecCannotRun { problem } => format!("crowdsec:cannot_run:{problem}"),
            Concern::CrowdsecPullFailed { .. } => "crowdsec:pull_failed".to_owned(),
            Concern::PrimaryRefusing { .. } => "failover:refusing".to_owned(),
            Concern::Member { name, .. } => format!("failover:member:{name}"),
            Concern::ChannelFailed { kind, label, .. } => format!("channel:{kind}:{label}"),
            Concern::RestartWaiting { .. } => "restart_waiting".to_owned(),
            Concern::Keyless { .. } => "keyless".to_owned(),
            Concern::Refused { .. } => "refused".to_owned(),
            Concern::NoSecondFactor { .. } => "no_second_factor".to_owned(),
            Concern::UserCertificatesExpiring { .. } => "user_certificates_expiring".to_owned(),
            Concern::Keys { .. } => "keys".to_owned(),
            Concern::DnsUpdateFailed { .. } => "ddns:update_failed".to_owned(),
            Concern::VpnNameElsewhere { name, .. } => format!("vpn_name:elsewhere:{name}"),
            Concern::VpnNameUnresolved { name, .. } => format!("vpn_name:unresolved:{name}"),
            Concern::ScimTakeoversWaiting { .. } => "scim:takeovers_waiting".to_owned(),
            Concern::GooglePullFailed { directory, .. } => format!("google_pull:{directory}"),
            Concern::LogDestinationStopped { destination, .. } => {
                format!("log_destination:stopped:{destination}")
            }
            Concern::LogDestinationFailing { destination, .. } => {
                format!("log_destination:failing:{destination}")
            }
            Concern::LogEventsUnqueued { .. } => "log_streaming:unqueued".to_owned(),
            Concern::RuleTimesNotApplied { .. } => "firewall:rule_times".to_owned(),
            Concern::DeviceCheckFailing { .. } => "device_check:failing".to_owned(),
            Concern::DomainNamesFailing { .. } => "firewall:domain_names".to_owned(),
            Concern::SuricataStopped { .. } => "suricata:stopped".to_owned(),
            Concern::SuricataUnable { .. } => "suricata:unable".to_owned(),
            Concern::ServerSilent { server, .. } => format!("server:silent:{server}"),
            Concern::ServerTokenRefused { server, .. } => format!("server:token:{server}"),
            Concern::ServerStopped { server } => format!("server:stopped:{server}"),
            Concern::ServerTokenEnds { server, at } => format!("server:token_ends:{server}:{at}"),
            Concern::TunnelDown { tunnel, .. } => format!("tunnel:down:{tunnel}"),
            Concern::TunnelCertificateEnds { tunnel, at } => {
                format!("tunnel:certificate_ends:{tunnel}:{at}")
            }
            Concern::TunnelGatewayCaEnds { tunnel, at } => {
                format!("tunnel:gateway_ca_ends:{tunnel}:{at}")
            }
        }
    }
}

/// Who a problem is for: every admin, the owners, or one admin, as for
/// their own alert channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    Everyone,
    Owners,
    Admin(String),
}

impl Audience {
    /// Whether the problem is for admin `name`, who is an owner when
    /// `owner`.
    pub fn reaches(&self, name: &str, owner: bool) -> bool {
        match self {
            Audience::Everyone => true,
            Audience::Owners => owner,
            Audience::Admin(admin) => admin == name,
        }
    }
}

/// The one address in `own_networks` that every client in `events`, those of
/// the last `hours`, came from, as behind a router or a proxy that puts its
/// own address in place of the clients'; none while only one user connected.
pub fn one_address<'a>(
    events: impl Iterator<Item = &'a What>,
    own_networks: &[Network],
    hours: u64,
) -> Option<Concern> {
    let mut clients = events.filter_map(|what| {
        if let What::Connected {
            user,
            from: Some(from),
            ..
        } = what
        {
            Some((user, from))
        } else {
            None
        }
    });
    let (first, address) = clients.next()?;
    if !exposure::within(own_networks, address) {
        return None;
    }
    let mut several = false;
    for (user, from) in clients {
        if from != address {
            return None;
        }
        several |= user != first;
    }
    several.then(|| Concern::OneAddress {
        address: address.clone(),
        hours,
    })
}

/// Whether `certificate` signs in at `now`: it is not revoked and has not
/// ended.
fn signs_in(certificate: &ClientCertificate, now: u64) -> bool {
    certificate.revoked.is_none() && now < certificate.not_after
}

/// The certificates in `certificates` that end within EXPIRY_WARNING_DAYS
/// of `now`, or have ended.
pub fn expiring(certificates: &[CertificateEntry], now: u64) -> Vec<Concern> {
    let soon = now.saturating_add(EXPIRY_WARNING_DAYS * DAY);
    certificates
        .iter()
        .filter_map(|entry| {
            let facts = entry.facts.as_ref()?;
            (facts.not_after <= soon).then_some(Concern::Expiring {
                slot: entry.slot,
                not_after: facts.not_after,
            })
        })
        .collect()
}

/// CrowdSec's problem in `view`, when it has one: settings with no
/// firewall to run on, settings that cannot run, or a failed last pull of
/// bans.
pub fn crowdsec(view: &crowdsec::View) -> Option<Concern> {
    if !view.firewall {
        return (view.on || view.problem.is_some()).then_some(Concern::CrowdsecNoFirewall);
    }
    if let Some(problem) = &view.problem {
        return Some(Concern::CrowdsecCannotRun {
            problem: problem.clone(),
        });
    }
    let (true, Some((at, Err(why)))) = (view.on, &view.last_pull) else {
        return None;
    };
    Some(Concern::CrowdsecPullFailed {
        at: *at,
        why: why.clone(),
    })
}

/// The problems of the cluster in `cluster` as this server sees them: this
/// server refusing changes while it is the primary, then each member's.
pub fn failover(cluster: &ClusterView) -> Vec<Concern> {
    let mut concerns = Vec::new();
    if cluster.primary == cluster.name
        && let Some(why) = &cluster.refusing
    {
        concerns.push(Concern::PrimaryRefusing { why: why.clone() });
    }
    concerns.extend(cluster.members.iter().filter_map(|member| {
        member.problem.as_ref().map(|problem| Concern::Member {
            name: member.name.clone(),
            problem: problem.clone(),
        })
    }));
    concerns
}

/// The problem of an alert channel of kind `kind` to `label` whose state is
/// `status`: its last message failed, and none is under way or due.
pub fn channel(kind: &str, label: &str, status: &Status) -> Option<Concern> {
    let (None, None, Some(Last::Failed { count, .. })) = (status.trying, status.due, &status.last)
    else {
        return None;
    };
    Some(Concern::ChannelFailed {
        kind: kind.to_owned(),
        label: label.to_owned(),
        count: *count,
    })
}

/// The dynamic DNS updater's problem in `outcome`, its last check: an
/// update that failed, or settings that cannot be read.
pub fn dns_update(outcome: &ddns::Outcome) -> Option<Concern> {
    match &outcome.update {
        Some(ddns::Update::Failed { name, why }) => Some(Concern::DnsUpdateFailed {
            name: Some(name.clone()),
            why: why.clone(),
        }),
        Some(ddns::Update::Unreadable { why }) => Some(Concern::DnsUpdateFailed {
            name: None,
            why: why.clone(),
        }),
        Some(ddns::Update::Done { .. }) | None => None,
    }
}

/// The VPN name's problem in `outcome`, the last check: public DNS points
/// it elsewhere, or no resolver gives it an address.
pub fn vpn_name(outcome: &ddns::Outcome) -> Option<Concern> {
    let (name, check) = outcome.check.as_ref()?;
    match check {
        ddns::NameCheck::Elsewhere { differences } => Some(Concern::VpnNameElsewhere {
            name: name.clone(),
            differences: differences
                .iter()
                .map(|difference| NameDifference {
                    published: difference
                        .published
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    server: difference.server.to_string(),
                    ttl: difference.ttl,
                })
                .collect(),
            updated: matches!(
                &outcome.update,
                Some(ddns::Update::Done { name: updated, changes })
                    if updated == name && !changes.is_empty()
            ),
        }),
        ddns::NameCheck::Unresolved { why } => Some(Concern::VpnNameUnresolved {
            name: name.clone(),
            why: why.clone(),
        }),
        ddns::NameCheck::Matches
        | ddns::NameCheck::Local { .. }
        | ddns::NameCheck::Unknown { .. } => None,
    }
}

/// The VPN users' certificates in `clients` that sign in at `now` and end
/// within EXPIRY_WARNING_DAYS, leaving out those of a user who has a
/// certificate that signs in past that.
pub fn user_certificates(clients: &[ClientCertificate], now: u64) -> Option<Concern> {
    let soon = now.saturating_add(EXPIRY_WARNING_DAYS * DAY);
    let live: Vec<&ClientCertificate> = clients
        .iter()
        .filter(|certificate| signs_in(certificate, now))
        .collect();
    let certificates = live
        .iter()
        .filter(|certificate| {
            certificate.not_after <= soon
                && !live
                    .iter()
                    .any(|other| other.user == certificate.user && other.not_after > soon)
        })
        .count();
    (certificates > 0).then_some(Concern::UserCertificatesExpiring { certificates })
}

/// What is under post-quantum advisory and what could not be read, as the
/// Keys and certificates page grades it: the certificates in
/// `certificates`, the key exchange groups `panel` and `server` prefer
/// first, and the VPN users' certificates in `clients` that sign in at
/// `now`. None when nothing is either.
pub fn keys(
    certificates: &[CertificateEntry],
    panel: &[Graded],
    server: &Result<Vec<Graded>, String>,
    clients: &[ClientCertificate],
    now: u64,
) -> Option<Concern> {
    let mut advised = Vec::new();
    let mut unreadable = Vec::new();
    for entry in certificates {
        let part = KeyPart::Certificate { slot: entry.slot };
        match &entry.facts {
            Some(facts) if facts.standing == Standing::Advisory => advised.push(part),
            Some(_stands) => {}
            None => unreadable.push(part),
        }
    }
    let first_advised = |groups: &[Graded]| {
        groups
            .first()
            .is_some_and(|group| group.standing == Standing::Advisory)
    };
    if first_advised(panel) {
        advised.push(KeyPart::PanelExchange);
    }
    match server {
        Ok(groups) if first_advised(groups) => advised.push(KeyPart::ServerExchange),
        Ok(_groups) => {}
        Err(_listed) => unreadable.push(KeyPart::ServerExchange),
    }
    let (mut users_advised, mut users_unreadable) = (0, 0);
    for certificate in clients
        .iter()
        .filter(|certificate| signs_in(certificate, now))
    {
        match &certificate.key {
            Ok(key) if key.standing == Standing::Advisory => users_advised += 1,
            Ok(_key) => {}
            Err(_problem) => users_unreadable += 1,
        }
    }
    if users_advised > 0 {
        advised.push(KeyPart::UserCertificates {
            count: users_advised,
        });
    }
    if users_unreadable > 0 {
        unreadable.push(KeyPart::UserCertificates {
            count: users_unreadable,
        });
    }
    (!advised.is_empty() || !unreadable.is_empty()).then_some(Concern::Keys {
        advised,
        unreadable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clientcerts::{Method, Revocation};
    use crate::crowdsec::Locked;
    use crate::failover::Kind;
    use crate::protocol::MemberView;

    const NOW: u64 = 1_000_000_000;

    fn graded(label: &str, standing: Standing) -> Graded {
        Graded {
            label: label.to_owned(),
            standing,
        }
    }

    /// A certificate in `slot` on `key`, valid until `not_after`; one that
    /// cannot be read without a key.
    fn certificate(slot: Slot, key: Option<Graded>, not_after: u64) -> CertificateEntry {
        CertificateEntry {
            slot,
            path: "/config/certs/x.pem".to_owned(),
            problem: key.is_none().then(|| "it cannot be read".to_owned()),
            facts: key.map(|key| crate::kit::Facts {
                subject: "vpn.example.com".to_owned(),
                issuer: "VPN CA".to_owned(),
                names: vec!["vpn.example.com".to_owned()],
                not_before: 0,
                not_after,
                pin: "pin-sha256:x".to_owned(),
                standing: key.standing,
                key,
                signature: "ECDSA with SHA-384".to_owned(),
                signed: None,
                chain: Vec::new(),
            }),
            brought: false,
            download: None,
        }
    }

    /// A certificate of VPN user `user` on `key`, valid until `not_after`.
    fn client(
        user: &str,
        key: Result<Graded, String>,
        revoked: bool,
        not_after: u64,
    ) -> ClientCertificate {
        ClientCertificate {
            serial: "01".to_owned(),
            user: user.to_owned(),
            groups: Vec::new(),
            method: Method::KeyFile,
            by: "admin".to_owned(),
            issued: 0,
            not_after,
            revoked: revoked.then(|| Revocation {
                at: 1,
                by: "admin".to_owned(),
            }),
            key,
        }
    }

    #[test]
    fn users_who_all_come_from_one_own_address_need_attention() {
        let connected = |user: &str, from: &str| What::Connected {
            user: user.to_owned(),
            group: None,
            session: None,
            from: Some(from.to_owned()),
            vpn_ipv4: None,
            vpn_ipv6: None,
            client: None,
            method: None,
            device: None,
        };
        let own = [Network::parse("172.17.0.0/16").unwrap()];
        let found = |events: &[What]| one_address(events.iter(), &own, 24);
        let alex = connected("alex", "172.17.0.1");
        let sam = connected("sam", "172.17.0.1");
        assert_eq!(
            found(&[
                alex.clone(),
                What::Banned {
                    address: "203.0.113.9".to_owned(),
                    score: 80,
                    refused: true,
                },
                sam.clone(),
            ]),
            Some(Concern::OneAddress {
                address: "172.17.0.1".to_owned(),
                hours: 24,
            })
        );
        assert_eq!(found(&[]), None);
        assert_eq!(found(&[alex.clone(), alex.clone()]), None);
        assert_eq!(
            found(&[alex.clone(), sam.clone(), connected("sam", "172.17.0.9")]),
            None
        );
        assert_eq!(
            found(&[connected("riley", "198.51.100.23"), alex, sam]),
            None
        );
        let outside = ["alex", "sam"].map(|user| connected(user, "203.0.113.9"));
        assert_eq!(found(&outside), None);
    }

    #[test]
    fn certificates_need_attention_from_30_days_before_they_end() {
        let p384 = || Some(graded("P-384", Standing::Interim));
        let certificates = [
            certificate(Slot::VpnServer, p384(), NOW + 30 * DAY),
            certificate(Slot::Panel, p384(), NOW + 30 * DAY + 1),
            certificate(Slot::FailoverMember, p384(), NOW - 1),
            certificate(Slot::ImageCa, None, NOW),
        ];
        assert_eq!(
            expiring(&certificates, NOW),
            [
                Concern::Expiring {
                    slot: Slot::VpnServer,
                    not_after: NOW + 30 * DAY
                },
                Concern::Expiring {
                    slot: Slot::FailoverMember,
                    not_after: NOW - 1
                }
            ]
        );
    }

    #[test]
    fn a_user_s_certificate_needs_attention_until_they_have_a_longer_one() {
        let key = || Ok(graded("P-384", Standing::Interim));
        let soon = NOW + 10 * DAY;
        let later = NOW + 300 * DAY;
        let clients = [
            client("alex", key(), false, soon),
            client("sam", key(), false, soon),
            client("sam", key(), false, later),
            client("kim", key(), true, soon),
            client("riley", key(), false, NOW - 1),
        ];
        assert_eq!(
            user_certificates(&clients, NOW),
            Some(Concern::UserCertificatesExpiring { certificates: 1 })
        );
        assert_eq!(user_certificates(&clients[2..], NOW), None);
    }

    fn crowdsec_view() -> crowdsec::View {
        crowdsec::View {
            firewall: true,
            on: true,
            saved: true,
            url: "http://crowdsec:8080".to_owned(),
            key_set: true,
            ca_file: String::new(),
            machine_id: String::new(),
            password_set: false,
            poll: 60,
            locked: Locked::default(),
            problem: None,
            blocked: 0,
            last_pull: Some((NOW, Ok("pulled 3 bans".to_owned()))),
            last_report: None,
            waiting: 0,
        }
    }

    #[test]
    fn crowdsec_needs_attention_when_it_cannot_block_run_or_pull() {
        assert_eq!(crowdsec(&crowdsec_view()), None);
        let off = crowdsec::View {
            on: false,
            firewall: false,
            last_pull: None,
            ..crowdsec_view()
        };
        assert_eq!(crowdsec(&off), None);
        let no_firewall = crowdsec::View {
            firewall: false,
            ..crowdsec_view()
        };
        assert_eq!(crowdsec(&no_firewall), Some(Concern::CrowdsecNoFirewall));
        let broken = crowdsec::View {
            on: false,
            problem: Some("the CA file is not under /config".to_owned()),
            ..crowdsec_view()
        };
        assert_eq!(
            crowdsec(&broken),
            Some(Concern::CrowdsecCannotRun {
                problem: "the CA file is not under /config".to_owned()
            })
        );
        let failing = crowdsec::View {
            last_pull: Some((NOW - 60, Err("the LAPI refused the key".to_owned()))),
            ..crowdsec_view()
        };
        assert_eq!(
            crowdsec(&failing),
            Some(Concern::CrowdsecPullFailed {
                at: NOW - 60,
                why: "the LAPI refused the key".to_owned()
            })
        );
    }

    fn member(name: &str, problem: Option<&str>) -> MemberView {
        MemberView {
            name: name.to_owned(),
            kind: Kind::Server,
            address: format!("{name}.example.com:8446"),
            joined: 0,
            heard: None,
            problem: problem.map(str::to_owned),
            sessions: None,
            this: name == "vpn1",
        }
    }

    fn cluster(primary: &str, refusing: Option<&str>, members: Vec<MemberView>) -> ClusterView {
        ClusterView {
            name: "vpn1".to_owned(),
            address: "vpn1.example.com:8446".to_owned(),
            term: 1,
            primary: primary.to_owned(),
            promotion: "founded the cluster".to_owned(),
            refusing: refusing.map(str::to_owned),
            underway: None,
            in_step_since: None,
            primary_other_version: None,
            members,
            tokens: Vec::new(),
            kept: Vec::new(),
            rotation: None,
        }
    }

    #[test]
    fn failover_needs_attention_for_a_member_s_problem_and_a_primary_refusing_changes() {
        let healthy = cluster(
            "vpn1",
            None,
            vec![member("vpn1", None), member("vpn2", None)],
        );
        assert_eq!(failover(&healthy), []);
        let troubled = cluster(
            "vpn1",
            Some("no other member replied for 60 s"),
            vec![
                member("vpn1", None),
                member("vpn2", Some("connection refused")),
            ],
        );
        assert_eq!(
            failover(&troubled),
            [
                Concern::PrimaryRefusing {
                    why: "no other member replied for 60 s".to_owned()
                },
                Concern::Member {
                    name: "vpn2".to_owned(),
                    problem: "connection refused".to_owned()
                }
            ]
        );
        let replica = cluster("vpn2", Some("this server is a replica of vpn2"), Vec::new());
        assert_eq!(failover(&replica), []);
    }

    #[test]
    fn a_channel_needs_attention_once_it_gave_up_and_nothing_is_under_way() {
        let two = Tally {
            alerts: 2,
            events: 0,
        };
        let failed = Status {
            last: Some(Last::Failed {
                time: NOW,
                count: two,
                error: "the server refused the message".to_owned(),
                tries: 3,
            }),
            ..Status::default()
        };
        assert_eq!(
            channel("ntfy", "ntfy.sh/ops", &failed),
            Some(Concern::ChannelFailed {
                kind: "ntfy".to_owned(),
                label: "ntfy.sh/ops".to_owned(),
                count: two
            })
        );
        let retrying = Status {
            pending: two,
            due: Some(NOW + 60),
            trying: Some(2),
            ..failed.clone()
        };
        assert_eq!(channel("ntfy", "ntfy.sh/ops", &retrying), None);
        let sent = Status {
            last: Some(Last::Sent {
                time: NOW,
                count: two,
            }),
            ..failed
        };
        assert_eq!(channel("ntfy", "ntfy.sh/ops", &sent), None);
        assert_eq!(channel("ntfy", "ntfy.sh/ops", &Status::default()), None);
    }

    #[test]
    fn keys_name_what_is_under_advisory_and_what_could_not_be_read() {
        let later = NOW + 300 * DAY;
        let post_quantum = vec![graded("X25519MLKEM768", Standing::PostQuantum)];
        assert_eq!(
            keys(
                &[certificate(
                    Slot::VpnServer,
                    Some(graded("P-384", Standing::Interim)),
                    later
                )],
                &post_quantum,
                &Ok(post_quantum.clone()),
                &[client(
                    "alex",
                    Ok(graded("P-256", Standing::Advisory)),
                    true,
                    later
                )],
                NOW
            ),
            None
        );
        let advised = || Ok(graded("P-256", Standing::Advisory));
        assert_eq!(
            keys(
                &[
                    certificate(
                        Slot::ImageCa,
                        Some(graded("P-256", Standing::Advisory)),
                        later
                    ),
                    certificate(Slot::Panel, None, later),
                ],
                &post_quantum,
                &Ok(vec![
                    graded("P-256", Standing::Advisory),
                    graded("P-384", Standing::Interim),
                ]),
                &[
                    client("alex", advised(), false, later),
                    client("sam", advised(), false, later),
                    client("kim", Err("no PEM".to_owned()), false, later),
                ],
                NOW,
            ),
            Some(Concern::Keys {
                advised: vec![
                    KeyPart::Certificate {
                        slot: Slot::ImageCa
                    },
                    KeyPart::ServerExchange,
                    KeyPart::UserCertificates { count: 2 },
                ],
                unreadable: vec![
                    KeyPart::Certificate { slot: Slot::Panel },
                    KeyPart::UserCertificates { count: 1 },
                ],
            })
        );
        assert_eq!(
            keys(
                &[],
                &[graded("X25519", Standing::Advisory)],
                &Err("gnutls-cli is missing".to_owned()),
                &[],
                NOW
            ),
            Some(Concern::Keys {
                advised: vec![KeyPart::PanelExchange],
                unreadable: vec![KeyPart::ServerExchange],
            })
        );
    }

    #[test]
    fn dynamic_dns_needs_attention_for_a_failed_update_and_a_name_that_misses_the_server() {
        let name = "vpn.example.com".to_owned();
        let pass = |update, check| ddns::Outcome {
            v4: ddns::Found::Address("203.0.113.9".parse().unwrap()),
            v6: ddns::Found::Missing("no IPv6".to_owned()),
            update,
            check,
        };
        let fine = pass(
            Some(ddns::Update::Done {
                name: name.clone(),
                changes: Vec::new(),
            }),
            Some((name.clone(), ddns::NameCheck::Matches)),
        );
        assert_eq!(dns_update(&fine), None);
        assert_eq!(vpn_name(&fine), None);
        let failed = pass(
            Some(ddns::Update::Failed {
                name: name.clone(),
                why: "Cloudflare refused it".to_owned(),
            }),
            Some((
                name.clone(),
                ddns::NameCheck::Local {
                    addresses: vec!["192.168.1.10".parse().unwrap()],
                },
            )),
        );
        assert_eq!(
            dns_update(&failed),
            Some(Concern::DnsUpdateFailed {
                name: Some(name.clone()),
                why: "Cloudflare refused it".to_owned()
            })
        );
        assert_eq!(vpn_name(&failed), None);
        let moved = pass(
            Some(ddns::Update::Done {
                name: name.clone(),
                changes: vec![
                    "pointed vpn.example.com from 198.51.100.4 to 203.0.113.9".to_owned(),
                ],
            }),
            Some((
                name.clone(),
                ddns::NameCheck::Elsewhere {
                    differences: vec![ddns::Difference {
                        published: vec!["198.51.100.4".parse().unwrap()],
                        server: "203.0.113.9".parse().unwrap(),
                        ttl: Some(240),
                    }],
                },
            )),
        );
        assert_eq!(
            vpn_name(&moved),
            Some(Concern::VpnNameElsewhere {
                name: name.clone(),
                differences: vec![NameDifference {
                    published: vec!["198.51.100.4".to_owned()],
                    server: "203.0.113.9".to_owned(),
                    ttl: Some(240)
                }],
                updated: true
            })
        );
        let unresolved = pass(
            None,
            Some((
                name.clone(),
                ddns::NameCheck::Unresolved {
                    why: "public DNS and this server's resolver give it no address".to_owned(),
                },
            )),
        );
        assert_eq!(dns_update(&unresolved), None);
        assert!(matches!(
            vpn_name(&unresolved),
            Some(Concern::VpnNameUnresolved { .. })
        ));
    }
}
