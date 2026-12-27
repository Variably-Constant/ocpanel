//! This server's place in a cluster, kept in `failover/` in the panel's
//! data directory: its name and the latest term it knows (`state.json`),
//! its failover certificate and key (`member.pem`, `member-key.pem`), the
//! join tokens it made (`tokens.json`), its outbox, and copies kept aside.
//! The cluster's CA and its key (`ca.pem`, `ca-key.pem`), the member list
//! (`members.json`) and the record of outbox entries taken (`taken.json`)
//! are shared files every server keeps alike; the witness keeps only the
//! CA's certificate, and the member list as the primary last sent it.
//!
//! While the cluster's CA is replaced, the servers also share the primary's
//! record of the replacement and the new CA's key (`rotation.json`,
//! `ca-next-key.pem`); the witness keeps the replacement the primary last
//! sent (`replacement.json`); and each member keeps its key and, once
//! signed, its certificate from the new CA (`member-next-key.pem`,
//! `member-next.pem`) until it presents them.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::KeyType;
use crate::failover::{JoinToken, Kind, Member, Replacement, Rotation, Stage, Term};
use crate::peer::{self, Identity};
use crate::{files, secret};

const STATE_VERSION: u32 = 1;
const MEMBERS_VERSION: u32 = 1;
const TOKENS_VERSION: u32 = 1;
const ROTATION_VERSION: u32 = 1;
const REPLACEMENT_VERSION: u32 = 1;

/// The longest member name, in characters.
pub const MAX_NAME_LEN: usize = 63;

/// The directory of a server's place in a cluster, under the panel's data
/// directory `data_dir`.
pub fn dir_of(data_dir: &Path) -> PathBuf {
    data_dir.join("failover")
}

/// The rule `name` breaks as a member name, or none when it is a valid one:
/// 1 to 63 lower-case letters, digits, dots and hyphens, starting with a
/// letter or digit.
pub fn name_problem(name: &str) -> Option<String> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Some(format!("it must be 1 to {MAX_NAME_LEN} characters long"));
    }
    if !name.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-'
    }) {
        return Some("it may contain only lowercase letters, digits, dots and hyphens".to_owned());
    }
    if !name.as_bytes()[0].is_ascii_alphanumeric() {
        return Some("it must start with a letter or a digit".to_owned());
    }
    None
}

/// What this server keeps of its own place in the cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    /// This member's name.
    pub name: String,
    pub kind: Kind,
    /// The latest term this member knows.
    pub term: Term,
    /// The highest number in this member's outbox the primary has taken.
    pub outbox_taken: u64,
    /// The number of the term in which this server was last primary, from
    /// when it records a later one until its own changes that no replica
    /// took are kept aside.
    pub stepped_down: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembersFile {
    version: u32,
    members: Vec<Member>,
}

/// A join token an owner made, kept as the digest of its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    /// The SHA-256 digest of the secret, in lower-case hex.
    pub digest: String,
    /// What the token adds: a server or the witness.
    pub kind: Kind,
    /// Unix time it was made.
    pub made: u64,
    /// Unix time it stops working, set when it was made.
    pub expires: u64,
    /// The owner who made it.
    pub by: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokensFile {
    version: u32,
    tokens: Vec<Token>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RotationFile {
    version: u32,
    rotation: Rotation,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplacementFile {
    version: u32,
    replacement: Replacement,
}

/// Where a member stands in a replacement of the cluster's CA, as it
/// replies to the primary: a request for a certificate from the new CA while
/// it has none for its new key, the digest of the replacement it keeps,
/// whether it presents its certificate from the new CA, whether it took the
/// new CA as the cluster's, and whether what it trusts or presents changed,
/// so its TLS settings are built again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renewed {
    pub request: Option<String>,
    pub replacement_digest: Option<String>,
    pub switched: bool,
    pub settled: bool,
    pub changed: bool,
}

/// A founding member's certificates: the cluster's new CA and its key, and
/// the member's own certificate and key, all PEM.
pub struct Founded {
    pub ca: String,
    pub ca_key: Zeroizing<String>,
    pub certificate: String,
    pub key: Zeroizing<String>,
}

/// What makes the cluster's certificates. Every member certificate names
/// [`peer::MEMBER_NAME`], serves both ends of TLS and never expires: a
/// member leaves when its fingerprint leaves the member list.
pub trait Certificates: Send {
    /// A new CA, and a certificate signed by it for the founding member
    /// `name`.
    fn found(&mut self, name: &str) -> Result<Founded, String>;

    /// A key, and a request for a certificate, for the joining member
    /// `name`.
    fn request(&mut self, name: &str) -> Result<(Zeroizing<String>, String), String>;

    /// A new CA and its key, to replace the cluster's.
    fn authority(&mut self) -> Result<(String, Zeroizing<String>), String>;

    /// The kind of key new keys are made on.
    fn kind(&self) -> KeyType;

    /// A request for a certificate for the member `name`, for the key `key`
    /// it has already.
    fn request_for(&mut self, name: &str, key: &str) -> Result<String, String>;

    /// A certificate for `name`, signed with the CA `ca` and its key, for
    /// the key in `request`. A request that is refused gives the reason in
    /// the inner error.
    fn sign(
        &mut self,
        ca: &str,
        ca_key: &str,
        name: &str,
        request: &str,
    ) -> Result<Result<String, String>, String>;
}

/// The files of this server's place in a cluster.
pub struct Cluster {
    dir: PathBuf,
    pub state: State,
    pub members: Vec<Member>,
    /// On a server, the shared record of a replacement of the cluster's CA
    /// under way.
    pub rotation: Option<Rotation>,
    /// On the witness, the replacement of the cluster's CA the primary last
    /// sent.
    replacement: Option<Replacement>,
}

impl Cluster {
    /// This server's place in a cluster, kept under the panel's data
    /// directory `data_dir`; none when it is in no cluster.
    pub fn open(data_dir: &Path) -> Result<Option<Cluster>, String> {
        let dir = dir_of(data_dir);
        let path = dir.join("state.json");
        let state: State = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        if state.version != STATE_VERSION {
            return Err(format!(
                "{}: format version {} is not the version {STATE_VERSION} this panel reads",
                path.display(),
                state.version
            ));
        }
        let members = read_members(&dir.join("members.json"))?;
        finish_switch(&dir)?;
        let rotation = read_rotation(&dir.join("rotation.json"))?;
        let replacement = read_replacement(&dir.join("replacement.json"))?;
        Ok(Some(Cluster {
            dir,
            state,
            members,
            rotation,
            replacement,
        }))
    }

    /// Makes this server, `name`, which the other members connect to at
    /// `address`, the first member and primary of a new cluster.
    pub fn found(
        data_dir: &Path,
        name: &str,
        address: &str,
        certificates: &mut dyn Certificates,
        now: u64,
    ) -> Result<Cluster, String> {
        if let Some(problem) = name_problem(name) {
            return Err(format!("'{name}' is not a member name: {problem}"));
        }
        let dir = dir_of(data_dir);
        if dir.join("state.json").exists() {
            return Err("this server is in a cluster already".to_owned());
        }
        let founded = certificates.found(name)?;
        files::create_private_dir(&dir)?;
        files::write_private(&dir.join("ca.pem"), founded.ca.as_bytes())?;
        files::write_private(&dir.join("ca-key.pem"), founded.ca_key.as_bytes())?;
        let member = Member {
            name: name.to_owned(),
            kind: Kind::Server,
            address: address.to_owned(),
            fingerprint: peer::fingerprint_of(&founded.certificate)?,
            joined: now,
        };
        Cluster::settle(
            dir,
            name,
            Kind::Server,
            Term::founded(name),
            vec![member],
            &founded.certificate,
            &founded.key,
        )
    }

    /// Records this server's place in a cluster it joined as `name`, a
    /// member of kind `kind`, with the certificate and key it was given, the
    /// cluster's CA, and the members and term the primary sent.
    pub fn joined(
        data_dir: &Path,
        name: &str,
        kind: Kind,
        joined: Joined,
    ) -> Result<Cluster, String> {
        let dir = dir_of(data_dir);
        if dir.join("state.json").exists() {
            return Err("this server is in a cluster already".to_owned());
        }
        files::create_private_dir(&dir)?;
        files::write_private(&dir.join("ca.pem"), joined.ca.as_bytes())?;
        Cluster::settle(
            dir,
            name,
            kind,
            joined.term,
            joined.members,
            &joined.certificate,
            &joined.key,
        )
    }

    fn settle(
        dir: PathBuf,
        name: &str,
        kind: Kind,
        term: Term,
        members: Vec<Member>,
        certificate: &str,
        key: &str,
    ) -> Result<Cluster, String> {
        files::write_private(&dir.join("member.pem"), certificate.as_bytes())?;
        files::write_private(&dir.join("member-key.pem"), key.as_bytes())?;
        let cluster = Cluster {
            dir,
            state: State {
                version: STATE_VERSION,
                name: name.to_owned(),
                kind,
                term,
                outbox_taken: 0,
                stepped_down: None,
            },
            members,
            rotation: None,
            replacement: None,
        };
        cluster.save_members()?;
        cluster.save_state()?;
        Ok(cluster)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// This member's certificate and key, and the CAs it trusts: the
    /// cluster's, and the new one while the cluster's is replaced.
    pub fn identity(&self) -> Result<Identity, String> {
        let mut ca = read_text(&self.dir.join("ca.pem"))?;
        if let Some(replacement) = self.replacement()
            && replacement.ca != ca
        {
            if !ca.ends_with('\n') {
                ca.push('\n');
            }
            ca.push_str(&replacement.ca);
        }
        Ok(Identity {
            ca,
            certificate: read_text(&self.dir.join("member.pem"))?,
            key: Zeroizing::new(read_text(&self.dir.join("member-key.pem"))?),
        })
    }

    /// The replacement of the cluster's CA this member has: on a server,
    /// the one the shared record gives; on the witness, the one the primary
    /// last sent.
    pub fn replacement(&self) -> Option<Replacement> {
        match self.state.kind {
            Kind::Server => self.rotation.as_ref().map(Rotation::replacement),
            Kind::Witness => self.replacement.clone(),
        }
    }

    /// The cluster's CA and its key, which only servers keep.
    pub fn authority(&self) -> Result<(String, Zeroizing<String>), String> {
        Ok((
            read_text(&self.dir.join("ca.pem"))?,
            Zeroizing::new(read_text(&self.dir.join("ca-key.pem"))?),
        ))
    }

    /// The member whose certificate has `fingerprint`: the one its entry
    /// names, or its certificate from the new CA while the cluster's CA is
    /// replaced.
    pub fn member_with(&self, fingerprint: &str) -> Option<&Member> {
        let same = |known: &str| secret::equal(known.as_bytes(), fingerprint.as_bytes());
        if let Some(member) = self.members.iter().find(|member| same(&member.fingerprint)) {
            return Some(member);
        }
        let replacement = self.replacement()?;
        let (name, _renewed) = replacement
            .renewed
            .iter()
            .find(|(_name, renewed)| same(renewed))?;
        self.member(name)
    }

    /// The fingerprints a connection to `member` may find: its entry's, and
    /// its certificate's from the new CA while the cluster's CA is replaced.
    pub fn accepted(&self, member: &Member) -> Vec<String> {
        let mut accepted = vec![member.fingerprint.clone()];
        let renewed = self
            .replacement()
            .and_then(|replacement| replacement.renewed.get(&member.name).cloned());
        if let Some(renewed) = renewed
            && renewed != member.fingerprint
        {
            accepted.push(renewed);
        }
        accepted
    }

    pub fn member(&self, name: &str) -> Option<&Member> {
        self.members.iter().find(|member| member.name == name)
    }

    /// Whether this server is the primary of the latest term it knows.
    pub fn is_primary(&self) -> bool {
        self.state.kind == Kind::Server && self.state.term.primary == self.state.name
    }

    pub fn has_witness(&self) -> bool {
        self.members
            .iter()
            .any(|member| member.kind == Kind::Witness)
    }

    pub fn save_state(&self) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(&self.state)
            .map_err(|error| format!("the failover state: {error}"))?;
        files::write_private(&self.dir.join("state.json"), &json)
    }

    pub fn save_members(&self) -> Result<(), String> {
        let file = MembersFile {
            version: MEMBERS_VERSION,
            members: self.members.clone(),
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|error| format!("the member list: {error}"))?;
        files::write_private(&self.dir.join("members.json"), &json)
    }

    /// Reads the member list again, after the primary's copy replaced it.
    pub fn reread_members(&mut self) -> Result<(), String> {
        self.members = read_members(&self.dir.join("members.json"))?;
        Ok(())
    }

    /// Where this server's outbox is kept.
    pub fn outbox_path(&self) -> PathBuf {
        self.dir.join("outbox.jsonl")
    }

    /// Where the copies kept aside when this server rejoins after the term
    /// `term` it was primary in go, at Unix time `now`.
    pub fn keep_dir(&self, term: u64, now: u64) -> PathBuf {
        self.dir.join("kept").join(format!("term-{term}-at-{now}"))
    }

    /// The join tokens that still work at `now`, oldest first.
    pub fn tokens(&self, now: u64) -> Result<Vec<Token>, String> {
        Ok(self
            .read_tokens()?
            .into_iter()
            .filter(|token| now < token.expires)
            .collect())
    }

    /// Makes a join token for a member of kind `kind`, at the owner `by`'s
    /// word, which works for `lifetime` seconds: what the owner copies,
    /// shown once.
    pub fn make_token(
        &self,
        kind: Kind,
        by: &str,
        now: u64,
        lifetime: u64,
    ) -> Result<String, String> {
        let token = JoinToken {
            secret: secret::random_bytes::<32>()?,
            pin: peer::pin_of(&read_text(&self.dir.join("member.pem"))?)?,
        };
        let mut tokens = self.tokens(now)?;
        tokens.push(Token {
            digest: HEXLOWER.encode(&Sha256::digest(token.secret)),
            kind,
            made: now,
            expires: now + lifetime,
            by: by.to_owned(),
        });
        self.write_tokens(tokens)?;
        Ok(token.text())
    }

    /// The token whose secret is `secret_text`, in unpadded base64url, while
    /// it works for a member of kind `kind`. A secret that matches no such
    /// token is refused, with the reason in the inner error.
    pub fn working_token(
        &self,
        secret_text: &str,
        kind: Kind,
        now: u64,
    ) -> Result<Result<Token, String>, String> {
        let refused = "the join token is not one this server made, was used already or has \
                       expired; make another on the primary's Failover page";
        let secret = match BASE64URL_NOPAD.decode(secret_text.as_bytes()) {
            Ok(secret) => secret,
            Err(error) => return Ok(Err(format!("{refused} ({error})"))),
        };
        let digest = HEXLOWER.encode(&Sha256::digest(&secret));
        let mut tokens = self.tokens(now)?;
        let Some(index) = tokens
            .iter()
            .position(|token| secret::equal(token.digest.as_bytes(), digest.as_bytes()))
        else {
            return Ok(Err(refused.to_owned()));
        };
        if tokens[index].kind != kind {
            let made_for = match tokens[index].kind {
                Kind::Server => "a server",
                Kind::Witness => "the witness",
            };
            return Ok(Err(format!("the join token was made for {made_for}")));
        }
        Ok(Ok(tokens.swap_remove(index)))
    }

    /// Spends the token that [`working_token`](Self::working_token) finds, so
    /// that it works for no other member.
    pub fn spend_token(
        &self,
        secret_text: &str,
        kind: Kind,
        now: u64,
    ) -> Result<Result<Token, String>, String> {
        let token = match self.working_token(secret_text, kind, now)? {
            Ok(token) => token,
            Err(reason) => return Ok(Err(reason)),
        };
        self.cancel_token(&token.digest, now)?;
        Ok(Ok(token))
    }

    /// Cancels the working token whose digest is `digest`; false when there
    /// is none.
    pub fn cancel_token(&self, digest: &str, now: u64) -> Result<bool, String> {
        let mut tokens = self.tokens(now)?;
        let before = tokens.len();
        tokens.retain(|token| token.digest != digest);
        let canceled = tokens.len() < before;
        self.write_tokens(tokens)?;
        Ok(canceled)
    }

    fn read_tokens(&self) -> Result<Vec<Token>, String> {
        let path = self.dir.join("tokens.json");
        let file: TokensFile = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        if file.version != TOKENS_VERSION {
            return Err(format!(
                "{}: format version {} is not the version {TOKENS_VERSION} this panel reads",
                path.display(),
                file.version
            ));
        }
        Ok(file.tokens)
    }

    fn write_tokens(&self, tokens: Vec<Token>) -> Result<(), String> {
        let file = TokensFile {
            version: TOKENS_VERSION,
            tokens,
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|error| format!("the join tokens: {error}"))?;
        files::write_private(&self.dir.join("tokens.json"), &json)
    }

    /// Writes the record of the replacement under way, or removes it once
    /// there is none.
    pub fn save_rotation(&self) -> Result<(), String> {
        let path = self.dir.join("rotation.json");
        let Some(rotation) = &self.rotation else {
            return remove_file(&path);
        };
        let file = RotationFile {
            version: ROTATION_VERSION,
            rotation: rotation.clone(),
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|error| format!("the replacement of the cluster's CA: {error}"))?;
        files::write_private(&path, &json)
    }

    /// Reads the record of a replacement again, after the primary's copy
    /// replaced it.
    pub fn reread_rotation(&mut self) -> Result<(), String> {
        self.rotation = read_rotation(&self.dir.join("rotation.json"))?;
        Ok(())
    }

    /// Starts replacing the cluster's CA with the new CA `ca`, whose key is
    /// `ca_key`, at the owner `by`'s word at `now`. The join tokens not used
    /// yet are canceled, since each pins this server's certificate.
    pub fn start_rotation(
        &mut self,
        ca: String,
        ca_key: &str,
        by: &str,
        now: u64,
    ) -> Result<(), String> {
        files::write_private(&self.dir.join("ca-next-key.pem"), ca_key.as_bytes())?;
        self.rotation = Some(Rotation {
            by: by.to_owned(),
            started: now,
            ca,
            retired: false,
            issued: BTreeMap::new(),
        });
        self.save_rotation()?;
        self.write_tokens(Vec::new())
    }

    /// The new CA and its key while the cluster's CA is replaced, which only
    /// servers keep.
    pub fn next_authority(&self) -> Result<(String, Zeroizing<String>), String> {
        let Some(rotation) = &self.rotation else {
            return Err("the cluster's CA is not being replaced".to_owned());
        };
        Ok((
            rotation.ca.clone(),
            Zeroizing::new(read_text(&self.dir.join("ca-next-key.pem"))?),
        ))
    }

    /// Makes the new CA the cluster's once every member presents its
    /// certificate from it: the CA, then each member's fingerprint, then the
    /// CA's key take the new ones' place, and the rotation record is marked
    /// retired. Run again after one cut short, each step finds its work done.
    pub fn retire_old_ca(&mut self) -> Result<(), String> {
        let Some(rotation) = &self.rotation else {
            return Err("the cluster's CA is not being replaced".to_owned());
        };
        let replacement = rotation.replacement();
        files::write_private(&self.dir.join("ca.pem"), replacement.ca.as_bytes())?;
        self.take_renewed(&replacement)?;
        let next_key = self.dir.join("ca-next-key.pem");
        match fs::rename(&next_key, self.dir.join("ca-key.pem")) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(format!("{}: {error}", next_key.display())),
        }
        if let Some(rotation) = &mut self.rotation {
            rotation.retired = true;
        }
        self.save_rotation()
    }

    /// Records each member's certificate from the new CA in `replacement` as
    /// its own.
    fn take_renewed(&mut self, replacement: &Replacement) -> Result<(), String> {
        let mut changed = false;
        for member in &mut self.members {
            if let Some(renewed) = replacement.renewed.get(&member.name)
                && *renewed != member.fingerprint
            {
                member.fingerprint = renewed.clone();
                changed = true;
            }
        }
        match changed {
            true => self.save_members(),
            false => Ok(()),
        }
    }

    /// What this member does with the primary's request while the cluster's
    /// CA is replaced, `replacement` being what the primary has. The
    /// witness keeps the replacement, which a server has from the shared
    /// record. `certificate`, this member's from the new CA, is kept when it
    /// fits the member's new key; without one that fits, the member requests
    /// a certificate for that key, made first when it has none. From `stage`
    /// switch on, it presents its certificate from the new CA once the
    /// replacement it has names that one. At settle the witness takes the
    /// new CA as the cluster's, which a server has from its primary's shared
    /// files.
    pub fn renew(
        &mut self,
        replacement: &Replacement,
        certificate: Option<&str>,
        stage: Stage,
        certificates: &mut dyn Certificates,
    ) -> Result<Renewed, String> {
        let mut changed = false;
        let mut settled = read_text(&self.dir.join("ca.pem"))? == replacement.ca;
        if self.state.kind == Kind::Witness
            && !settled
            && self.replacement.as_ref() != Some(replacement)
        {
            self.write_replacement(replacement)?;
            changed = true;
        }
        let own = self
            .replacement()
            .and_then(|current| current.renewed.get(&self.state.name).cloned());
        let presented = peer::fingerprint_of(&read_text(&self.dir.join("member.pem"))?)?;
        let mut switched = settled || own.as_deref() == Some(presented.as_str());
        let mut request = None;
        if !switched {
            let kept = match certificate {
                Some(certificate) => self.keep_next_certificate(certificate)?,
                None => None,
            };
            match kept {
                Some(next) if stage != Stage::Gather && own.as_deref() == Some(next.as_str()) => {
                    self.switch()?;
                    switched = true;
                    changed = true;
                }
                Some(_) => {}
                None => request = Some(self.next_request(certificates)?),
            }
        }
        if stage == Stage::Settle && switched && !settled && self.state.kind == Kind::Witness {
            files::write_private(&self.dir.join("ca.pem"), replacement.ca.as_bytes())?;
            self.take_renewed(replacement)?;
            remove_file(&self.dir.join("replacement.json"))?;
            self.replacement = None;
            settled = true;
            changed = true;
        }
        let replacement_digest = match self.replacement() {
            Some(current) => Some(current.digest()?),
            None => None,
        };
        Ok(Renewed {
            request,
            replacement_digest,
            switched,
            settled,
            changed,
        })
    }

    fn write_replacement(&mut self, replacement: &Replacement) -> Result<(), String> {
        let file = ReplacementFile {
            version: REPLACEMENT_VERSION,
            replacement: replacement.clone(),
        };
        let json = serde_json::to_vec_pretty(&file)
            .map_err(|error| format!("the replacement of the cluster's CA: {error}"))?;
        files::write_private(&self.dir.join("replacement.json"), &json)?;
        self.replacement = Some(replacement.clone());
        Ok(())
    }

    /// Keeps `certificate`, this member's from the new CA, when it fits the
    /// member's new key: its fingerprint, or none when it does not fit or
    /// the member has no new key.
    fn keep_next_certificate(&mut self, certificate: &str) -> Result<Option<String>, String> {
        let Some(key) = read_optional(&self.dir.join("member-next-key.pem"))? else {
            return Ok(None);
        };
        let key = Zeroizing::new(key);
        if !peer::fits(certificate, &key)? {
            return Ok(None);
        }
        let path = self.dir.join("member-next.pem");
        if read_optional(&path)?.as_deref() != Some(certificate) {
            files::write_private(&path, certificate.as_bytes())?;
        }
        Ok(Some(peer::fingerprint_of(certificate)?))
    }

    /// A request for this member's certificate from the new CA, for the new
    /// key it has, which is made first when it has none.
    fn next_request(&mut self, certificates: &mut dyn Certificates) -> Result<String, String> {
        let path = self.dir.join("member-next-key.pem");
        if let Some(key) = read_optional(&path)? {
            let key = Zeroizing::new(key);
            return certificates.request_for(&self.state.name, &key);
        }
        let (key, request) = certificates.request(&self.state.name)?;
        files::write_private(&path, key.as_bytes())?;
        Ok(request)
    }

    /// Presents this member's certificate from the new CA from now on: its
    /// new key takes the old one's place, then its new certificate the old
    /// one's. A switch cut short between the two is finished as the cluster
    /// is next opened.
    fn switch(&mut self) -> Result<(), String> {
        let key = self.dir.join("member-next-key.pem");
        fs::rename(&key, self.dir.join("member-key.pem"))
            .map_err(|error| format!("{}: {error}", key.display()))?;
        finish_switch(&self.dir)
    }
}

/// Finishes a switch to the certificate from the new CA that was cut short
/// in `dir`: a new certificate kept without its new key means the key has
/// taken the old one's place already.
fn finish_switch(dir: &Path) -> Result<(), String> {
    let certificate = dir.join("member-next.pem");
    if !certificate.exists() || dir.join("member-next-key.pem").exists() {
        return Ok(());
    }
    fs::rename(&certificate, dir.join("member.pem"))
        .map_err(|error| format!("{}: {error}", certificate.display()))
}

/// The text of the file at `path`, or none when there is no such file.
fn read_optional(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Removes the file at `path`, which may be gone already.
fn remove_file(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

fn read_rotation(path: &Path) -> Result<Option<Rotation>, String> {
    let Some(text) = read_optional(path)? else {
        return Ok(None);
    };
    let file: RotationFile =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    if file.version != ROTATION_VERSION {
        return Err(format!(
            "{}: format version {} is not the version {ROTATION_VERSION} this panel reads",
            path.display(),
            file.version
        ));
    }
    Ok(Some(file.rotation))
}

fn read_replacement(path: &Path) -> Result<Option<Replacement>, String> {
    let Some(text) = read_optional(path)? else {
        return Ok(None);
    };
    let file: ReplacementFile =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    if file.version != REPLACEMENT_VERSION {
        return Err(format!(
            "{}: format version {} is not the version {REPLACEMENT_VERSION} this panel reads",
            path.display(),
            file.version
        ));
    }
    Ok(Some(file.replacement))
}

/// What a member that joined was given, with the key it made.
pub struct Joined {
    pub certificate: String,
    pub key: Zeroizing<String>,
    pub ca: String,
    pub members: Vec<Member>,
    pub term: Term,
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn read_members(path: &Path) -> Result<Vec<Member>, String> {
    let file: MembersFile = match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| format!("{}: {error}", path.display()))?,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    if file.version != MEMBERS_VERSION {
        return Err(format!(
            "{}: format version {} is not the version {MEMBERS_VERSION} this panel reads",
            path.display(),
            file.version
        ));
    }
    Ok(file.members)
}

#[cfg(any(unix, test))]
pub use system::System;

mod system {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    use zeroize::Zeroizing;

    use super::{Certificates, Founded};
    use crate::config::KeyType;
    use crate::peer;
    use crate::pki::{self, KeyKind, Signer, Standing};

    /// The common name of every cluster's CA.
    const CA_NAME: &str = "ocserv failover CA";

    /// The cluster's certificates, which ocpanel makes itself: keys of the
    /// kind FAILOVER_KEY_TYPE names, in certificates with no end.
    pub struct System {
        pub key_type: KeyType,
    }

    /// The settings of a cluster CA's certificate, which signs member
    /// certificates alone.
    fn authority() -> Result<CertificateParams, String> {
        let mut params = pki::issued(pki::params(Vec::new())?)?;
        params.distinguished_name.push(DnType::CommonName, CA_NAME);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        Ok(params)
    }

    /// The settings of member `name`'s certificate, or of its request: it
    /// names [`peer::MEMBER_NAME`] and serves both ends of TLS.
    fn member(name: &str) -> Result<CertificateParams, String> {
        let mut params = pki::params(vec![peer::MEMBER_NAME.to_owned()])?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        Ok(params)
    }

    /// Whether a member may have a key of kind `kind`: one under no
    /// advisory, so ML-DSA, P-384, P-521, or RSA of 3072 bits or more.
    fn member_may_have(kind: KeyKind) -> bool {
        kind.standing() != Standing::Advisory
    }

    /// A new CA on a key of kind `key_type`: its settings, its key and its
    /// certificate.
    fn new_authority(
        key_type: KeyType,
    ) -> Result<(CertificateParams, KeyPair, rcgen::Certificate), String> {
        let ca_key = pki::new_key(key_type)?;
        let ca_params = authority()?;
        let ca = ca_params
            .self_signed(&ca_key)
            .map_err(|error| format!("the cluster's CA certificate: {error}"))?;
        Ok((ca_params, ca_key, ca))
    }

    impl Certificates for System {
        fn found(&mut self, name: &str) -> Result<Founded, String> {
            let (ca_params, ca_key, ca) = new_authority(self.key_type)?;
            let ca_key_pem = Zeroizing::new(ca_key.serialize_pem());
            let issuer = Issuer::new(ca_params, ca_key);
            let key = pki::new_key(self.key_type)?;
            let certificate = pki::issued(member(name)?)?
                .signed_by(&key, &issuer)
                .map_err(|error| format!("the certificate for {name}: {error}"))?;
            Ok(Founded {
                ca: ca.pem(),
                ca_key: ca_key_pem,
                certificate: certificate.pem(),
                key: Zeroizing::new(key.serialize_pem()),
            })
        }

        fn request(&mut self, name: &str) -> Result<(Zeroizing<String>, String), String> {
            let key = pki::new_key(self.key_type)?;
            let request = member(name)?
                .serialize_request(&key)
                .and_then(|request| request.pem())
                .map_err(|error| format!("the request for {name}'s certificate: {error}"))?;
            Ok((Zeroizing::new(key.serialize_pem()), request))
        }

        fn authority(&mut self) -> Result<(String, Zeroizing<String>), String> {
            let (_params, ca_key, ca) = new_authority(self.key_type)?;
            Ok((ca.pem(), Zeroizing::new(ca_key.serialize_pem())))
        }

        fn kind(&self) -> KeyType {
            self.key_type
        }

        fn request_for(&mut self, name: &str, key: &str) -> Result<String, String> {
            let signer = Signer::from_pem(key, "the member's new key")?;
            member(name)?
                .serialize_request(&signer)
                .and_then(|request| request.pem())
                .map_err(|error| format!("the request for {name}'s certificate: {error}"))
        }

        fn sign(
            &mut self,
            ca: &str,
            ca_key: &str,
            name: &str,
            request: &str,
        ) -> Result<Result<String, String>, String> {
            let requested = match pki::requested(request) {
                Ok(requested) => requested,
                Err(reason) => return Ok(Err(reason)),
            };
            if !member_may_have(requested.kind) {
                return Ok(Err(format!(
                    "the joining member's key is {}; a member's key must be ML-DSA, P-384, \
                     P-521, or RSA of 3072 bits or more",
                    requested.kind.label()
                )));
            }
            let signer = Signer::from_pem(ca_key, "the cluster's CA key")?;
            let issuer = Issuer::from_ca_cert_pem(ca, &signer)
                .map_err(|error| format!("the cluster's CA certificate: {error}"))?;
            let certificate = pki::issued(member(name)?)?
                .signed_by(&requested, &issuer)
                .map_err(|error| format!("the certificate for {name}: {error}"))?;
            Ok(Ok(certificate.pem()))
        }
    }

    #[cfg(test)]
    mod tests {
        use std::fs;
        use std::net::{TcpListener, TcpStream};
        use std::thread;

        use rcgen::string::PrintableString;
        use rcgen::{DistinguishedName, DnValue, KeyPair, RsaKeySize};
        use rustls_pki_types::ServerName;

        use super::*;
        use crate::cluster::{Cluster, Joined};
        use crate::config::FAILOVER_KEY_TYPES;
        use crate::failover::{Kind, Stage};
        use crate::peer::{Identity, listener_config, member_config};
        use crate::testdir::TestDir;

        fn identity(ca: &str, certificate: &str, key: &str) -> Identity {
            Identity {
                ca: ca.to_owned(),
                certificate: certificate.to_owned(),
                key: Zeroizing::new(key.to_owned()),
            }
        }

        /// Runs a TLS handshake between the members `server` and `client`
        /// over the loopback, each checking the other's certificate against
        /// its CA; whether the server took the client's certificate.
        fn handshake(server: &Identity, client: &Identity) -> bool {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let config = listener_config(server).unwrap();
            let accepted = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut connection = rustls::ServerConnection::new(config).unwrap();
                while connection.is_handshaking() {
                    connection.complete_io(&mut stream).unwrap();
                }
                connection.peer_certificates().is_some()
            });
            let mut stream = TcpStream::connect(address).unwrap();
            let mut connection = rustls::ClientConnection::new(
                member_config(client).unwrap(),
                ServerName::try_from(peer::MEMBER_NAME).unwrap(),
            )
            .unwrap();
            while connection.is_handshaking() {
                connection.complete_io(&mut stream).unwrap();
            }
            accepted.join().unwrap()
        }

        #[test]
        fn a_member_joins_a_cluster_of_every_failover_kind() {
            for kind in FAILOVER_KEY_TYPES {
                let mut system = System { key_type: kind };
                let founded = system.found("alpha").unwrap();
                let (key, request) = system.request("beta").unwrap();
                let certificate = system
                    .sign(&founded.ca, &founded.ca_key, "beta", &request)
                    .unwrap()
                    .unwrap();
                let alpha = identity(&founded.ca, &founded.certificate, &founded.key);
                let beta = identity(&founded.ca, &certificate, &key);
                assert!(handshake(&alpha, &beta), "{}", kind.label());
                assert!(handshake(&beta, &alpha), "{}", kind.label());
            }
        }

        /// A cluster as certtool made one: its CA, the CA's key and the
        /// member alpha, on P-256 keys written with a zero before the
        /// private value, with the CA's name in a PrintableString.
        fn certtool_cluster() -> (String, String, Identity) {
            let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut ca_params = authority().unwrap();
            ca_params.distinguished_name = DistinguishedName::new();
            ca_params.distinguished_name.push(
                DnType::CommonName,
                DnValue::PrintableString(PrintableString::try_from(CA_NAME).unwrap()),
            );
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca = ca_params.self_signed(&ca_key).unwrap().pem();
            let ca_key_pem = crate::private_key::tests::padded_p256_pem(&ca_key);
            let issuer = Issuer::new(ca_params, ca_key);
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let certificate = pki::issued(member("alpha").unwrap())
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap()
                .pem();
            let key_pem = crate::private_key::tests::padded_p256_pem(&key);
            let alpha = identity(&ca, &certificate, &key_pem);
            (ca, ca_key_pem, alpha)
        }

        #[test]
        fn a_p256_cluster_certtool_made_takes_an_ml_dsa_member() {
            let (ca, ca_key, alpha) = certtool_cluster();
            let mut system = System {
                key_type: KeyType::MlDsa87,
            };
            let (key, request) = system.request("gamma").unwrap();
            let certificate = system
                .sign(&ca, &ca_key, "gamma", &request)
                .unwrap()
                .unwrap();
            let gamma = identity(&ca, &certificate, &key);
            assert!(handshake(&alpha, &gamma));
            assert!(handshake(&gamma, &alpha));
        }

        #[test]
        fn a_join_with_a_superseded_key_is_refused() {
            let mut system = System {
                key_type: KeyType::MlDsa87,
            };
            let founded = system.found("alpha").unwrap();
            let keys = [
                (
                    KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
                    "P-256",
                ),
                (
                    KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap(),
                    "Ed25519",
                ),
                (
                    KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap(),
                    "RSA 2048",
                ),
            ];
            for (key, label) in keys {
                let request = member("gamma")
                    .unwrap()
                    .serialize_request(&key)
                    .unwrap()
                    .pem()
                    .unwrap();
                let refused = system
                    .sign(&founded.ca, &founded.ca_key, "gamma", &request)
                    .unwrap()
                    .unwrap_err();
                assert_eq!(
                    refused,
                    format!(
                        "the joining member's key is {label}; a member's key must be ML-DSA, \
                         P-384, P-521, or RSA of 3072 bits or more"
                    )
                );
            }
        }

        /// Whether `client` and `server` complete a TLS handshake over the
        /// loopback, each checking the other's certificate against the CAs
        /// it trusts.
        fn meet(server: &Identity, client: &Identity) -> bool {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let config = listener_config(server).unwrap();
            let served = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut connection = rustls::ServerConnection::new(config).unwrap();
                while connection.is_handshaking() {
                    if let Err(_refused) = connection.complete_io(&mut stream) {
                        return false;
                    }
                }
                connection.peer_certificates().is_some()
            });
            let mut stream = TcpStream::connect(address).unwrap();
            let mut connection = rustls::ClientConnection::new(
                member_config(client).unwrap(),
                ServerName::try_from(peer::MEMBER_NAME).unwrap(),
            )
            .unwrap();
            let mut met = true;
            while connection.is_handshaking() {
                if let Err(_refused) = connection.complete_io(&mut stream) {
                    met = false;
                    break;
                }
            }
            drop(stream);
            served.join().unwrap() && met
        }

        /// Whether every pair of members that talk meet: the servers both
        /// ways, and each server with the witness, which only replies.
        fn all_meet(alpha: &Cluster, beta: &Cluster, witness: &Cluster) -> bool {
            let (a, b, w) = (
                alpha.identity().unwrap(),
                beta.identity().unwrap(),
                witness.identity().unwrap(),
            );
            meet(&a, &b) && meet(&b, &a) && meet(&w, &a) && meet(&w, &b)
        }

        /// The servers' shared files as the primary `from` has them, written
        /// into the replica `to`, as a pull takes them.
        fn share(from: &Cluster, to: &mut Cluster) {
            for name in [
                "ca.pem",
                "ca-key.pem",
                "ca-next-key.pem",
                "members.json",
                "rotation.json",
            ] {
                let source = from.dir().join(name);
                let target = to.dir().join(name);
                match source.exists() {
                    true => {
                        fs::copy(&source, &target).unwrap();
                    }
                    false => crate::cluster::remove_file(&target).unwrap(),
                }
            }
            to.reread_members().unwrap();
            to.reread_rotation().unwrap();
        }

        /// The primary `alpha`'s signature, with the new CA, of the member
        /// `name`'s request for a certificate from it, recorded as alpha's
        /// beat records it.
        fn issue(alpha: &mut Cluster, system: &mut System, name: &str, request: &str) {
            let (ca, ca_key) = alpha.next_authority().unwrap();
            let certificate = system.sign(&ca, &ca_key, name, request).unwrap().unwrap();
            let issued = crate::failover::Issued {
                fingerprint: peer::fingerprint_of(&certificate).unwrap(),
                certificate,
            };
            let rotation = alpha.rotation.as_mut().unwrap();
            rotation.issued.insert(name.to_owned(), issued);
            alpha.save_rotation().unwrap();
        }

        /// A cluster of alpha, which founded it, beta and the witness, each
        /// in its own directory of `dirs`, with keys from `system`.
        fn cluster_of_three(
            system: &mut System,
            dirs: &[TestDir; 3],
        ) -> (Cluster, Cluster, Cluster) {
            let mut alpha =
                Cluster::found(dirs[0].path(), "alpha", "alpha:8445", system, 0).unwrap();
            let (ca, ca_key) = alpha.authority().unwrap();
            let mut joined = Vec::new();
            for (name, kind) in [("beta", Kind::Server), ("witness", Kind::Witness)] {
                let (key, request) = system.request(name).unwrap();
                let certificate = system.sign(&ca, &ca_key, name, &request).unwrap().unwrap();
                alpha.members.push(crate::failover::Member {
                    name: name.to_owned(),
                    kind,
                    address: format!("{name}:8445"),
                    fingerprint: peer::fingerprint_of(&certificate).unwrap(),
                    joined: 0,
                });
                joined.push((name, kind, certificate, key));
            }
            alpha.save_members().unwrap();
            let mut made: Vec<Cluster> = joined
                .into_iter()
                .zip(&dirs[1..])
                .map(|((name, kind, certificate, key), dir)| {
                    let given = Joined {
                        certificate,
                        key,
                        ca: ca.clone(),
                        members: alpha.members.clone(),
                        term: alpha.state.term.clone(),
                    };
                    Cluster::joined(dir.path(), name, kind, given).unwrap()
                })
                .collect();
            let witness = made.pop().unwrap();
            let beta = made.pop().unwrap();
            (alpha, beta, witness)
        }

        #[test]
        fn a_cluster_moves_to_a_new_ca_with_every_member_connecting_to_every_other_throughout() {
            let mut system = System {
                key_type: KeyType::P384,
            };
            let dirs = [TestDir::new(), TestDir::new(), TestDir::new()];
            let (mut alpha, mut beta, mut witness) = cluster_of_three(&mut system, &dirs);
            let old_ca = alpha.authority().unwrap().0;
            let old_beta = beta.identity().unwrap();
            assert!(all_meet(&alpha, &beta, &witness));
            let (new_ca, new_ca_key) = system.authority().unwrap();
            alpha
                .start_rotation(new_ca.clone(), &new_ca_key, "ana", 10)
                .unwrap();
            share(&alpha, &mut beta);
            assert!(all_meet(&alpha, &beta, &witness));
            for name in ["alpha", "beta", "witness"] {
                let replacement = alpha.rotation.as_ref().unwrap().replacement();
                let member = match name {
                    "alpha" => &mut alpha,
                    "beta" => &mut beta,
                    _witness => &mut witness,
                };
                let asked = member
                    .renew(&replacement, None, Stage::Gather, &mut system)
                    .unwrap();
                let request = asked.request.unwrap();
                issue(&mut alpha, &mut system, name, &request);
                share(&alpha, &mut beta);
            }
            let rotation = alpha.rotation.clone().unwrap();
            let replacement = rotation.replacement();
            let digest = replacement.digest().unwrap();
            let issued = |name: &str| Some(rotation.issued[name].certificate.as_str());
            for (member, name) in [
                (&mut alpha, "alpha"),
                (&mut beta, "beta"),
                (&mut witness, "witness"),
            ] {
                let kept = member
                    .renew(&replacement, issued(name), Stage::Gather, &mut system)
                    .unwrap();
                assert_eq!(kept.request, None, "{name}");
                assert_eq!(
                    kept.replacement_digest.as_deref(),
                    Some(digest.as_str()),
                    "{name}"
                );
                assert!(!kept.switched, "{name}");
            }
            assert!(all_meet(&alpha, &beta, &witness));
            for name in ["alpha", "beta", "witness"] {
                let member = match name {
                    "alpha" => &mut alpha,
                    "beta" => &mut beta,
                    _witness => &mut witness,
                };
                let switched = member
                    .renew(&replacement, issued(name), Stage::Switch, &mut system)
                    .unwrap();
                assert!(switched.switched && switched.changed, "{name}");
                assert!(all_meet(&alpha, &beta, &witness), "after {name} switched");
            }
            let renewed_alpha = &rotation.issued["alpha"].fingerprint;
            assert_eq!(beta.member_with(renewed_alpha).unwrap().name, "alpha");
            assert_eq!(witness.member_with(renewed_alpha).unwrap().name, "alpha");
            alpha.retire_old_ca().unwrap();
            share(&alpha, &mut beta);
            assert!(all_meet(&alpha, &beta, &witness));
            for (member, name) in [
                (&mut alpha, "alpha"),
                (&mut beta, "beta"),
                (&mut witness, "witness"),
            ] {
                let settled = member
                    .renew(&replacement, issued(name), Stage::Settle, &mut system)
                    .unwrap();
                assert!(settled.settled && settled.switched, "{name}");
            }
            assert_eq!(witness.identity().unwrap().ca, new_ca);
            assert_eq!(witness.replacement(), None);
            assert!(all_meet(&alpha, &beta, &witness));
            assert!(!meet(&alpha.identity().unwrap(), &old_beta));
            let old_beta_fingerprint = peer::fingerprint_of(&old_beta.certificate).unwrap();
            assert!(alpha.member_with(&old_beta_fingerprint).is_none());
            assert!(witness.member_with(&old_beta_fingerprint).is_none());
            alpha.rotation = None;
            alpha.save_rotation().unwrap();
            share(&alpha, &mut beta);
            assert_eq!(beta.rotation, None);
            assert_eq!(beta.identity().unwrap().ca, new_ca);
            assert_ne!(new_ca, old_ca);
            assert!(all_meet(&alpha, &beta, &witness));
        }

        #[test]
        fn a_switch_cut_short_after_the_key_moved_is_finished_as_the_cluster_opens() {
            let mut system = System {
                key_type: KeyType::P384,
            };
            let dir = TestDir::new();
            let mut alpha =
                Cluster::found(dir.path(), "alpha", "alpha:8445", &mut system, 0).unwrap();
            let (ca, ca_key) = system.authority().unwrap();
            alpha.start_rotation(ca, &ca_key, "ana", 10).unwrap();
            let replacement = alpha.rotation.as_ref().unwrap().replacement();
            let asked = alpha
                .renew(&replacement, None, Stage::Gather, &mut system)
                .unwrap();
            issue(&mut alpha, &mut system, "alpha", &asked.request.unwrap());
            let certificate = alpha.rotation.as_ref().unwrap().issued["alpha"]
                .certificate
                .clone();
            let replacement = alpha.rotation.as_ref().unwrap().replacement();
            alpha
                .renew(&replacement, Some(&certificate), Stage::Gather, &mut system)
                .unwrap();
            let failover = dir.path().join("failover");
            fs::rename(
                failover.join("member-next-key.pem"),
                failover.join("member-key.pem"),
            )
            .unwrap();
            let opened = Cluster::open(dir.path()).unwrap().unwrap();
            assert_eq!(opened.identity().unwrap().certificate, certificate);
            assert!(!failover.join("member-next.pem").exists());
            peer::member_config(&opened.identity().unwrap()).unwrap();
        }

        #[test]
        fn a_join_without_a_request_is_refused() {
            let mut system = System {
                key_type: KeyType::MlDsa87,
            };
            let founded = system.found("alpha").unwrap();
            let refused = system
                .sign(&founded.ca, &founded.ca_key, "gamma", "a request for gamma")
                .unwrap()
                .unwrap_err();
            assert!(
                refused.starts_with("this is not a certificate signing request"),
                "{refused}"
            );
        }
    }
}

/// Certificates for the tests and the development server, from the
/// fixtures: the cluster's CA, and alpha's, beta's and the witness's
/// certificates and keys; any other name gets alpha's.
#[cfg(any(test, debug_assertions))]
pub struct Fake;

#[cfg(any(test, debug_assertions))]
impl Fake {
    fn of(name: &str) -> Result<(&'static str, &'static str), String> {
        use crate::failover_fixtures as fixtures;
        Ok(match name {
            "beta" => (fixtures::beta(), fixtures::beta_key()),
            "witness" => (fixtures::witness(), fixtures::witness_key()),
            _alpha => (fixtures::alpha(), fixtures::alpha_key()),
        })
    }
}

#[cfg(any(test, debug_assertions))]
impl Certificates for Fake {
    fn found(&mut self, name: &str) -> Result<Founded, String> {
        let (certificate, key) = Fake::of(name)?;
        Ok(Founded {
            ca: crate::failover_fixtures::ca().to_owned(),
            ca_key: Zeroizing::new("the fixtures' CA key".to_owned()),
            certificate: certificate.to_owned(),
            key: Zeroizing::new(key.to_owned()),
        })
    }

    fn request(&mut self, name: &str) -> Result<(Zeroizing<String>, String), String> {
        let (_, key) = Fake::of(name)?;
        Ok((
            Zeroizing::new(key.to_owned()),
            format!("a request for {name}"),
        ))
    }

    fn authority(&mut self) -> Result<(String, Zeroizing<String>), String> {
        Ok((
            crate::failover_fixtures::ca().to_owned(),
            Zeroizing::new("the fixtures' CA key".to_owned()),
        ))
    }

    fn request_for(&mut self, name: &str, _key: &str) -> Result<String, String> {
        Ok(format!("a request for {name}"))
    }

    fn kind(&self) -> KeyType {
        KeyType::P384
    }

    fn sign(
        &mut self,
        _ca: &str,
        _ca_key: &str,
        name: &str,
        request: &str,
    ) -> Result<Result<String, String>, String> {
        if request != format!("a request for {name}") {
            return Ok(Err("this is not a certificate signing request".to_owned()));
        }
        Ok(Ok(Fake::of(name)?.0.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failover_fixtures as fixtures;
    use crate::testdir::TestDir;

    const LIFETIME: u64 = crate::failover::Timings::DEFAULT.token_lifetime;

    #[test]
    fn member_names_are_short_lower_case_host_names() {
        for good in ["alpha", "vpn-1", "a", "site.b", "9to5"] {
            assert_eq!(name_problem(good), None, "{good}");
        }
        let long = "a".repeat(64);
        for bad in ["", "Alpha", "-a", ".a", "a b", "a_b", "a\"b", &long] {
            assert!(name_problem(bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn a_founded_cluster_is_read_back_with_its_founder_as_primary() {
        let dir = TestDir::new();
        assert!(Cluster::open(dir.path()).unwrap().is_none());
        let cluster = Cluster::found(dir.path(), "alpha", "192.0.2.1:8445", &mut Fake, 10).unwrap();
        assert!(cluster.is_primary());
        let read = Cluster::open(dir.path()).unwrap().unwrap();
        assert_eq!(read.state, cluster.state);
        assert_eq!(read.members, cluster.members);
        let alpha = peer::fingerprint_of(fixtures::alpha()).unwrap();
        assert_eq!(read.members[0].fingerprint, alpha);
        assert_eq!(read.identity().unwrap().certificate, fixtures::alpha());
        assert!(!read.has_witness());
        let again = Cluster::found(dir.path(), "alpha", "192.0.2.1:8445", &mut Fake, 10);
        assert!(again.is_err());
    }

    #[test]
    fn a_join_token_is_spent_once_for_its_kind_and_stops_working_after_an_hour() {
        let dir = TestDir::new();
        let cluster = Cluster::found(dir.path(), "alpha", "192.0.2.1:8445", &mut Fake, 0).unwrap();
        let text = cluster
            .make_token(Kind::Server, "ana", 100, LIFETIME)
            .unwrap();
        let token = JoinToken::parse(&text).unwrap();
        assert_eq!(token.pin, peer::pin_of(fixtures::alpha()).unwrap());
        let secret = BASE64URL_NOPAD.encode(&token.secret);
        let spend = |secret: &str, kind, now| cluster.spend_token(secret, kind, now).unwrap();
        let wrong_kind = spend(&secret, Kind::Witness, 200).unwrap_err();
        assert!(wrong_kind.contains("made for a server"), "{wrong_kind}");
        let spent = spend(&secret, Kind::Server, 200).unwrap();
        assert_eq!(spent.by, "ana");
        assert!(spend(&secret, Kind::Server, 201).is_err());
        let late = cluster
            .make_token(Kind::Witness, "ana", 1_000, LIFETIME)
            .unwrap();
        let late = BASE64URL_NOPAD.encode(&JoinToken::parse(&late).unwrap().secret);
        let ends = 1_000 + LIFETIME;
        assert_eq!(cluster.tokens(ends - 1).unwrap().len(), 1);
        assert!(cluster.tokens(ends).unwrap().is_empty());
        assert!(spend(&late, Kind::Witness, ends).is_err());
        assert!(spend("not base64!", Kind::Server, 0).is_err());
    }

    #[test]
    fn a_canceled_token_no_longer_works() {
        let dir = TestDir::new();
        let cluster = Cluster::found(dir.path(), "alpha", "192.0.2.1:8445", &mut Fake, 0).unwrap();
        let text = cluster
            .make_token(Kind::Server, "ana", 0, LIFETIME)
            .unwrap();
        let digest = cluster.tokens(0).unwrap()[0].digest.clone();
        assert!(cluster.cancel_token(&digest, 0).unwrap());
        assert!(!cluster.cancel_token(&digest, 0).unwrap());
        let secret = BASE64URL_NOPAD.encode(&JoinToken::parse(&text).unwrap().secret);
        let spent = cluster.spend_token(&secret, Kind::Server, 0).unwrap();
        assert!(spent.is_err());
    }

    #[test]
    fn a_member_is_known_by_its_fingerprint_and_a_joined_one_records_what_it_was_given() {
        let primary = TestDir::new();
        let founded =
            Cluster::found(primary.path(), "alpha", "192.0.2.1:8445", &mut Fake, 0).unwrap();
        let alpha = peer::fingerprint_of(fixtures::alpha()).unwrap();
        assert_eq!(founded.member_with(&alpha).unwrap().name, "alpha");
        let beta = peer::fingerprint_of(fixtures::beta()).unwrap();
        assert!(founded.member_with(&beta).is_none());
        let replica = TestDir::new();
        let joined = Cluster::joined(
            replica.path(),
            "beta",
            Kind::Server,
            Joined {
                certificate: fixtures::beta().to_owned(),
                key: Zeroizing::new(fixtures::beta_key().to_owned()),
                ca: fixtures::ca().to_owned(),
                members: founded.members.clone(),
                term: founded.state.term.clone(),
            },
        )
        .unwrap();
        assert!(!joined.is_primary());
        let read = Cluster::open(replica.path()).unwrap().unwrap();
        assert_eq!(read.state.name, "beta");
        assert_eq!(read.state.term.primary, "alpha");
        assert_eq!(read.identity().unwrap().ca, fixtures::ca());
    }
}
