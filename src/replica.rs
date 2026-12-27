//! What a new member and a replica do with a primary, with or without the
//! helper running: joining a cluster with an owner's token, writing a
//! primary's changes into this server's files, and the one pull a replica
//! makes before ocserv starts, so it starts with what its primary has.

use std::fs;
use std::io::{ErrorKind, Write};
use std::path::Path;

use data_encoding::{BASE64, BASE64URL_NOPAD};

use crate::audit::Record;
use crate::cluster::{Certificates, Cluster, Joined};
use crate::config::{FailoverSettings, JoinSettings};
use crate::failover::{JoinToken, Kind};
use crate::files;
use crate::outbox::{Event, Outbox};
use crate::peer::{self, Changes, Pull, Reply, Request, Versions};
use crate::replication::{self, LogChange, Places};

/// What writing a primary's changes did.
pub struct Written {
    /// The names of the shared files written.
    pub names: Vec<String>,
    /// Whether the primary's whole audit log replaced this server's.
    pub log_replaced: bool,
}

/// Joins the cluster `join` names as a member of kind `kind`, by the name,
/// address and failover port `failover` gives, and records its place in
/// the cluster under `data_dir`.
pub fn join(
    data_dir: &Path,
    kind: Kind,
    failover: &FailoverSettings,
    join: &JoinSettings,
    certificates: &mut dyn Certificates,
) -> Result<Cluster, String> {
    let name = failover.name.as_str();
    let token = JoinToken::parse(&join.token)?;
    let (key, request) = certificates.request(name)?;
    let config = peer::join_config(token.pin)?;
    let asked = Request::Join {
        secret: BASE64URL_NOPAD.encode(&token.secret),
        name: name.to_owned(),
        kind,
        host: failover.host.clone(),
        port: failover.port,
        request,
        primary: join.primary.clone(),
        version: Some(peer::VERSION.to_owned()),
        image: Some(peer::image_version().to_owned()),
    };
    let beat = failover.timings.beat();
    let reply = match peer::exchange(&config, &join.primary, None, &asked, beat) {
        Ok(reply) => reply,
        Err(problem) if problem.ends_with(peer::SENT_NOTHING) => {
            return Err(peer::older_primary_join_words(&join.primary));
        }
        Err(problem) => return Err(problem),
    };
    match reply {
        Reply::Joined {
            certificate,
            ca,
            members,
            term,
        } => Cluster::joined(
            data_dir,
            name,
            kind,
            Joined {
                certificate,
                key,
                ca,
                members,
                term,
            },
        ),
        Reply::Refused { reason } => Err(format!("{} refused the join: {reason}", join.primary)),
        Reply::OtherVersion { version, image } => Err(peer::join_version_words(
            &join.primary,
            &Versions {
                panel: version,
                image,
            },
        )),
        Reply::Status { .. }
        | Reply::Changes(_)
        | Reply::NotPrimary { .. }
        | Reply::Granted { .. }
        | Reply::HandingOver
        | Reply::Renewing { .. }
        | Reply::Sessions(_) => Err(format!(
            "{} replied to the join as if it were another request",
            join.primary
        )),
    }
}

/// Writes a primary's `changes` into this server's files: the shared
/// files, with this server's copies of those replaced or removed kept in
/// `keep` first when it is given; the end of the primary's audit log, or
/// its whole log in place of one that went its own way, whose own lines go
/// to `outbox` first under `own`'s name; and the outbox entries the
/// primary took dropped.
pub fn take_files(
    places: &Places,
    changes: &Changes,
    outbox: &mut Outbox,
    own: &str,
    keep: Option<&Path>,
    now: u64,
) -> Result<Written, String> {
    let names = replication::apply(places, &changes.changes, now, keep)?;
    let path = places.log_path();
    let log_replaced = match &changes.log {
        None => false,
        Some(LogChange::Append { bytes }) => {
            let bytes = BASE64
                .decode(bytes.as_bytes())
                .map_err(|error| format!("the primary's audit lines are not base64: {error}"))?;
            let mut file = files::open_private_append(&path)?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_data())
                .map_err(|error| format!("{}: {error}", path.display()))?;
            false
        }
        Some(LogChange::Replace { bytes }) => {
            let theirs = BASE64
                .decode(bytes.as_bytes())
                .map_err(|error| format!("the primary's audit log is not base64: {error}"))?;
            let theirs = String::from_utf8(theirs)
                .map_err(|error| format!("the primary's audit log is not UTF-8: {error}"))?;
            let ours = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
                Err(error) => return Err(format!("{}: {error}", path.display())),
            };
            for line in replication::own_lines(&ours, &theirs) {
                let mut record: Record = serde_json::from_str(line).map_err(|error| {
                    format!("an audit line of this server's could not be read: {error}")
                })?;
                if record.server.is_none() {
                    record.server = Some(own.to_owned());
                }
                outbox.add(Event::Audit { record })?;
            }
            files::write_private(&path, theirs.as_bytes())?;
            true
        }
    };
    outbox.taken(changes.taken)?;
    Ok(Written {
        names,
        log_replaced,
    })
}

/// Pulls once from the primary before ocserv starts, waiting as a beat of
/// `beat` seconds allows, so a replica starts with the shared files its
/// primary has; a primary pulls nothing. What happened comes back in
/// words.
pub fn pull_once(data_dir: &Path, places: &Places, now: u64, beat: u64) -> Result<String, String> {
    let Some(mut cluster) = Cluster::open(data_dir)? else {
        return Ok("this server is in no cluster".to_owned());
    };
    if cluster.state.kind != Kind::Server {
        return Err(format!(
            "{} contains a witness's failover state, which a VPN server cannot use",
            cluster.dir().display()
        ));
    }
    let client = peer::member_config(&cluster.identity()?)?;
    let mut outbox = Outbox::open(&cluster.outbox_path(), cluster.state.outbox_taken)?;
    for _ in 0..2 {
        if cluster.is_primary() {
            return Ok(format!(
                "this server is the primary of term {}",
                cluster.state.term.number
            ));
        }
        let Some(primary) = cluster.member(&cluster.state.term.primary).cloned() else {
            return Err(format!(
                "the member list names no {}, the primary of term {}",
                cluster.state.term.primary, cluster.state.term.number
            ));
        };
        let manifest = places.manifest()?;
        let codes = match manifest.get(replication::CODES) {
            Some(shared) => Some(
                fs::read_to_string(&shared.path)
                    .map_err(|error| format!("{}: {error}", shared.path.display()))?,
            ),
            None => None,
        };
        let pull = Request::Pull(Box::new(Pull {
            term: cluster.state.term.clone(),
            have: replication::have(&manifest),
            log: replication::log_position(&places.log_path())?,
            codes,
            outbox: outbox.pending().to_vec(),
            digest: replication::config_digest(&manifest)?,
            version: Some(peer::VERSION.to_owned()),
            image: Some(peer::image_version().to_owned()),
        }));
        let accepted = cluster.accepted(&primary);
        let reply = match peer::exchange(&client, &primary.address, Some(&accepted), &pull, beat) {
            Ok(reply) => reply,
            Err(problem) if problem.ends_with(peer::SENT_NOTHING) => {
                return Err(peer::older_primary_words(&primary.name));
            }
            Err(problem) => return Err(problem),
        };
        match reply {
            Reply::Changes(changes) => {
                let keep = cluster
                    .state
                    .stepped_down
                    .map(|term| cluster.keep_dir(term, now));
                let own = cluster.state.name.clone();
                let written =
                    take_files(places, &changes, &mut outbox, &own, keep.as_deref(), now)?;
                cluster.state.outbox_taken = changes.taken;
                cluster.state.stepped_down = None;
                if changes.term.is_after(&cluster.state.term) {
                    cluster.state.term = changes.term.clone();
                }
                cluster.save_state()?;
                return Ok(format!(
                    "took {} shared files from {}, the primary",
                    written.names.len(),
                    primary.name
                ));
            }
            Reply::NotPrimary { term } => {
                if !term.is_after(&cluster.state.term) {
                    return Err(format!(
                        "{} is not the primary, and names no later term",
                        primary.name
                    ));
                }
                cluster.state.term = term;
                cluster.save_state()?;
            }
            Reply::Refused { reason } => {
                return Err(format!("{} refused the pull: {reason}", primary.name));
            }
            Reply::OtherVersion { version, image } => {
                return Err(peer::primary_version_words(
                    &primary.name,
                    &Versions {
                        panel: version,
                        image,
                    },
                ));
            }
            Reply::Status { .. }
            | Reply::Joined { .. }
            | Reply::Granted { .. }
            | Reply::HandingOver
            | Reply::Renewing { .. }
            | Reply::Sessions(_) => {
                return Err(format!(
                    "{} replied to the pull as if it were another request",
                    primary.name
                ));
            }
        }
    }
    Err("the primary changed twice while this server pulled".to_owned())
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    use super::*;
    use crate::failover::{Member, Term, Timings};
    use crate::failover_fixtures as fixtures;
    use crate::peer::{Identity, Incoming};
    use crate::testdir::TestDir;

    /// A primary's failover port on the loopback, with alpha's certificate,
    /// that takes one request, sends it on the channel, and replies with
    /// `reply`, or closes without a reply as a primary that cannot read the
    /// request does.
    fn primary(reply: Option<Reply>) -> (String, mpsc::Receiver<Request>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let config = peer::listener_config(&Identity {
            ca: fixtures::ca().to_owned(),
            certificate: fixtures::alpha().to_owned(),
            key: zeroize::Zeroizing::new(fixtures::alpha_key().to_owned()),
        })
        .unwrap();
        let (asked, seen) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut incoming = Incoming::accept(&config, stream, Timings::DEFAULT.beat()).unwrap();
            asked.send(incoming.request(false).unwrap()).unwrap();
            if let Some(reply) = reply {
                incoming.reply(&reply).unwrap();
            }
        });
        (address, seen)
    }

    /// Joins the primary at `address` as gamma, with a token pinning alpha;
    /// the name this server joined by comes back.
    fn join_at(address: &str) -> Result<String, String> {
        let dir = TestDir::new();
        let failover = FailoverSettings {
            name: "gamma".to_owned(),
            host: None,
            port: peer::DEFAULT_PORT,
            status_port: 8446,
            join: None,
            timings: Timings::DEFAULT,
            max_connections: 16,
            key_type: crate::config::KeyType::MlDsa87,
        };
        let token = JoinToken {
            secret: [7; 32],
            pin: peer::pin_of(fixtures::alpha()).unwrap(),
        };
        let settings = JoinSettings {
            primary: address.to_owned(),
            token: token.text(),
        };
        let joined = join(
            dir.path(),
            Kind::Server,
            &failover,
            &settings,
            &mut crate::cluster::Fake,
        )?;
        Ok(joined.state.name)
    }

    /// The pull before start of beta, a replica of alpha at `address`.
    fn pull_from(address: &str) -> Result<String, String> {
        let dir = TestDir::new();
        let member = |name: &str, certificate: &str, address: &str| Member {
            name: name.to_owned(),
            kind: Kind::Server,
            address: address.to_owned(),
            fingerprint: peer::fingerprint_of(certificate).unwrap(),
            joined: 1_700_000_000,
        };
        Cluster::joined(
            dir.path(),
            "beta",
            Kind::Server,
            Joined {
                certificate: fixtures::beta().to_owned(),
                key: zeroize::Zeroizing::new(fixtures::beta_key().to_owned()),
                ca: fixtures::ca().to_owned(),
                members: vec![
                    member("alpha", fixtures::alpha(), address),
                    member("beta", fixtures::beta(), "beta.example:8445"),
                ],
                term: Term::founded("alpha"),
            },
        )?;
        let places = Places::in_config_dir(
            dir.path().to_owned(),
            dir.path().to_owned(),
            dir.path().join("ocpasswd"),
            dir.path().join("users.oath"),
        );
        pull_once(dir.path(), &places, 1_700_000_000, Timings::DEFAULT.beat())
    }

    /// Whether `request` includes this server's panel and image versions.
    fn has_versions(request: &Request) -> bool {
        let (version, image) = match request {
            Request::Join { version, image, .. } => (version.as_deref(), image.as_deref()),
            Request::Pull(pull) => (pull.version.as_deref(), pull.image.as_deref()),
            Request::Status { .. }
            | Request::Grant { .. }
            | Request::HandOver { .. }
            | Request::Renew { .. }
            | Request::Sessions(_) => (None, None),
        };
        version == Some(peer::VERSION) && image == Some(peer::image_version())
    }

    #[test]
    fn a_join_to_a_primary_on_another_version_says_which_server_to_upgrade() {
        let own = Versions::own();
        let (address, seen) = primary(Some(Reply::OtherVersion {
            version: "0.1.0".to_owned(),
            image: Some("2.9.0".to_owned()),
        }));
        assert_eq!(
            join_at(&address).unwrap_err(),
            format!(
                "{address} runs image 2.9.0 (ocpanel 0.1.0) and this server runs {own}, so this \
                 server cannot join: start this server on image 2.9.0 (ocpanel 0.1.0) to join, \
                 or upgrade {address}"
            )
        );
        assert!(has_versions(&seen.recv().unwrap()));
        let (address, _seen) = primary(None);
        assert_eq!(
            join_at(&address).unwrap_err(),
            format!(
                "{address} runs an older version than this server's {own}, so this server cannot \
                 join: install the version {address} runs on this server to join, or upgrade \
                 {address}"
            )
        );
    }

    #[test]
    fn the_pull_before_start_from_a_primary_on_another_version_says_which_server_to_upgrade() {
        let own = Versions::own();
        let (address, seen) = primary(Some(Reply::OtherVersion {
            version: "999.0.0".to_owned(),
            image: Some("4.0.0".to_owned()),
        }));
        assert_eq!(
            pull_from(&address).unwrap_err(),
            format!(
                "syncing waits because alpha runs image 4.0.0 (ocpanel 999.0.0) and this server \
                 runs {own}: upgrade this server"
            )
        );
        assert!(has_versions(&seen.recv().unwrap()));
        let (address, _seen) = primary(None);
        assert_eq!(
            pull_from(&address).unwrap_err(),
            format!(
                "syncing waits because alpha runs an older version than this server's {own}: \
                 upgrade alpha, or promote this server first"
            )
        );
    }
}
