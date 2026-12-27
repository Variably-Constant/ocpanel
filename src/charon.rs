//! What ocpanel and charon, strongSwan's daemon, say to each other about the
//! IPsec tunnels: the daemon's own settings in the image, the messages that
//! load a tunnel, the associations it lists, and in words why a tunnel is not
//! up.

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::ipsec::{SignIn, Suite, Tunnel};
use crate::net::Network;
use crate::pki::{Graded, Standing};
use crate::vici::Section;
use crate::{kit, tls};

/// The beginning of the names of the connections and keys that are
/// ocpanel's; a plain host's strongSwan may have others.
const OURS: &str = "ocpanel-";

/// The name of the one set of networks each connection has.
pub const CHILD: &str = "net";

/// Seconds after which new keys are made in the first and the second phase:
/// before AWS, UniFi and pfSense would, whose defaults are 28800 and 3600
/// less a margin, so the two ends do not start at the same moment.
const REKEY_FIRST: u32 = 14_400;
const REKEY_SECOND: u32 = 2_700;

/// Seconds without a packet after which charon checks that the gateway is
/// there.
const CHECK_EVERY: u32 = 10;

/// How many packets may arrive late and still be taken.
const REPLAY_WINDOW: u32 = 1024;

/// The settings of the image's own charon, whose control socket is `socket`:
/// the plugins it loads, no routes and no addresses of its own, and three
/// repeats of a message that gets no reply, the last after 12 seconds. With
/// root as its user and group it stays the account it was started as. Its log
/// has what it says of itself, its plugins, the kernel and the settings.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub fn daemon_config(socket: &str) -> String {
    let plugins = "nonce random openssl kdf pem pkcs1 pkcs8 x509 pubkey constraints revocation \
                   kernel-netlink socket-default vici";
    [
        "charon {",
        "    user = root",
        "    group = root",
        "    load_modular = no",
        &format!("    load = {plugins}"),
        "    install_routes = no",
        "    install_virtual_ip = no",
        "    retransmit_tries = 3",
        "    retransmit_timeout = 2.0",
        "    retransmit_base = 1.8",
        "    plugins {",
        "        vici {",
        &format!("            socket = unix://{socket}"),
        "        }",
        "        openssl {",
        "            load_legacy = no",
        "        }",
        "    }",
        "    filelog {",
        "        stderr {",
        "            default = 0",
        "            dmn = 1",
        "            lib = 1",
        "            knl = 1",
        "            cfg = 1",
        "            ike_name = yes",
        "        }",
        "    }",
        "}",
        "",
    ]
    .join("\n")
}

/// The name of the connection to the gateway at `place` of tunnel `id`, and
/// of its key.
pub fn name_of(id: u32, place: usize) -> String {
    format!("{OURS}{id}-{}", place + 1)
}

/// Whether the connection or key `name` is one of ocpanel's.
pub fn is_ours(name: &str) -> bool {
    name.starts_with(OURS)
}

/// The tunnel and the place of its gateway that the connection `name` is
/// for; none for a name that is not one of ocpanel's.
fn place_of(name: &str) -> Option<(u32, usize)> {
    let (id, place) = name.strip_prefix(OURS)?.split_once('-')?;
    let place = match place {
        "1" => 0,
        "2" => 1,
        _other => return None,
    };
    let number = id
        .bytes()
        .try_fold(0u32, |sum, byte| match byte.is_ascii_digit() {
            true => sum.checked_mul(10)?.checked_add(u32::from(byte - b'0')),
            false => None,
        })?;
    (!id.is_empty()).then_some((number, place))
}

/// The algorithms a strongSwan has, by the names it gives them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Algorithms(BTreeSet<String>);

impl Algorithms {
    /// Those in its reply to `get-algorithms`.
    pub fn read(reply: &Section) -> Algorithms {
        Algorithms(
            reply
                .sections()
                .flat_map(|(_kind, algorithms)| algorithms.names())
                .map(str::to_owned)
                .collect(),
        )
    }

    /// The words of `wanted` whose algorithms it has.
    fn known(&self, wanted: &[(&str, &str)]) -> Vec<String> {
        wanted
            .iter()
            .filter(|(_word, name)| self.0.contains(*name))
            .map(|(word, _name)| (*word).to_owned())
            .collect()
    }
}

/// ocpanel's own ciphers, best first, each with strongSwan's name of it.
const SEALED: [(&str, &str); 2] = [("aes256gcm16", "AES_GCM_16"), ("aes128gcm16", "AES_GCM_16")];
const ENCRYPTION: [(&str, &str); 2] = [("aes256", "AES_CBC"), ("aes128", "AES_CBC")];
const INTEGRITY: [(&str, &str); 3] = [
    ("sha384", "HMAC_SHA2_384_192"),
    ("sha512", "HMAC_SHA2_512_256"),
    ("sha256", "HMAC_SHA2_256_128"),
];
const DERIVATION: [(&str, &str); 3] = [
    ("prfsha384", "PRF_HMAC_SHA2_384"),
    ("prfsha512", "PRF_HMAC_SHA2_512"),
    ("prfsha256", "PRF_HMAC_SHA2_256"),
];
const EXCHANGE: [(&str, &str); 7] = [
    ("ecp384", "ECP_384"),
    ("ecp521", "ECP_521"),
    ("x25519", "CURVE_25519"),
    ("ecp256", "ECP_256"),
    ("modp4096", "MODP_4096"),
    ("modp3072", "MODP_3072"),
    ("modp2048", "MODP_2048"),
];
const FURTHER: [(&str, &str); 1] = [("ke1_mlkem768", "ML_KEM_768")];

/// One cipher suite from groups of words; none when a group is empty.
fn suite(groups: &[&Vec<String>]) -> Option<String> {
    match groups.iter().any(|group| group.is_empty()) {
        true => None,
        false => Some(
            groups
                .iter()
                .flat_map(|group| group.iter())
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("-"),
        ),
    }
}

/// The cipher suites ocpanel offers and accepts by itself in the first and in
/// the second phase, of those `algorithms` has: with post-quantum keys first,
/// which a gateway without them passes over. The second phase also takes
/// gateways whose keys come from the first phase alone.
fn automatic(algorithms: &Algorithms) -> (Vec<String>, Vec<String>) {
    let sealed = algorithms.known(&SEALED);
    let encryption = algorithms.known(&ENCRYPTION);
    let integrity = algorithms.known(&INTEGRITY);
    let derivation = algorithms.known(&DERIVATION);
    let exchange = algorithms.known(&EXCHANGE);
    let further = algorithms.known(&FURTHER);
    let elliptic: Vec<String> = exchange
        .iter()
        .filter(|word| !word.starts_with("modp"))
        .cloned()
        .collect();
    let first = [
        suite(&[&sealed, &derivation, &elliptic, &further]),
        suite(&[&sealed, &derivation, &exchange]),
        suite(&[&encryption, &integrity, &derivation, &exchange]),
    ];
    let second = [
        suite(&[&sealed, &elliptic, &further]),
        suite(&[&sealed, &exchange]),
        suite(&[&sealed]),
        suite(&[&encryption, &integrity, &exchange]),
        suite(&[&encryption, &integrity]),
    ];
    let there = |suites: &[Option<String>]| -> Vec<String> {
        suites.iter().filter_map(Option::clone).collect()
    };
    (there(&first), there(&second))
}

/// The suites a tunnel's settings have, or ocpanel's own.
fn chosen(typed: &str, own: Vec<String>) -> Vec<String> {
    match typed {
        "" => own,
        typed => typed.split(',').map(str::to_owned).collect(),
    }
}

/// The messages that load the connection to one of a tunnel's gateways.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Load {
    /// The connection's name.
    pub name: String,
    pub connection: Section,
    /// The pre-shared key, whose name is the connection's.
    pub shared: Option<Section>,
    /// This server's private key.
    pub key: Option<Section>,
    /// The certificates between this server's and its CA.
    pub chain: Vec<Section>,
}

/// What a tunnel uses of this server's own where its settings name nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct Own<'a> {
    /// The networks of the VPN's clients.
    pub pools: &'a [Network],
    /// The address others find this server at; none while that is not known.
    pub address: Option<IpAddr>,
}

/// The certificates in `pem`, each in PEM of its own.
fn each_certificate(pem: &str, what: &str) -> Result<Vec<String>, String> {
    Ok(tls::certificates(pem, what)?
        .iter()
        .map(|der| kit::certificate_pem(der))
        .collect())
}

impl Load {
    /// The messages for the gateway at `place` of `tunnel`, which is at
    /// `address`, or at any with none. With a pre-shared key and no ID in the
    /// tunnel's settings this server signs in as its `own` address, and with
    /// a certificate as that one's subject.
    pub fn of(
        tunnel: &Tunnel,
        place: usize,
        address: Option<IpAddr>,
        own: Own<'_>,
        algorithms: &Algorithms,
    ) -> Result<Load, String> {
        let Some(gateway) = tunnel.gateways.get(place) else {
            return Err(format!("{} has no gateway {}", tunnel.name, place + 1));
        };
        let name = name_of(tunnel.id, place);
        let ours = match (tunnel.local_id.as_str(), &tunnel.sign_in, own.address) {
            ("", SignIn::Key, Some(address)) => address.to_string(),
            (id, _sign_in, _address) => id.to_owned(),
        };
        let theirs = match (gateway.id.as_str(), address) {
            ("", Some(address)) => address.to_string(),
            (id, _address) => id.to_owned(),
        };
        let (first, second) = automatic(algorithms);
        let mark = format!("{:#010x}", tunnel.mark());
        let (here, there) = selectors(tunnel, own.pools);
        let child = Section::new()
            .with_list("local_ts", here)
            .with_list("remote_ts", there)
            .with_list("esp_proposals", chosen(&tunnel.esp, second))
            .with("mode", "tunnel")
            .with("start_action", "none")
            .with("dpd_action", "clear")
            .with("close_action", "none")
            .with("rekey_time", &REKEY_SECOND.to_string())
            .with("replay_window", &REPLAY_WINDOW.to_string())
            .with("if_id_in", &mark)
            .with("if_id_out", &mark);
        let with_id = |section: Section, id: &str| match id {
            "" => section,
            id => section.with("id", id),
        };
        let mut local = with_id(Section::new(), &ours);
        let mut remote = with_id(Section::new(), &theirs);
        let mut shared = None;
        let mut key = None;
        let mut chain = Vec::new();
        match &tunnel.sign_in {
            SignIn::Key => {
                local = local.with("auth", "psk");
                remote = remote.with("auth", "psk");
                let Some(secret) = &gateway.key else {
                    return Err(format!("{} has no pre-shared key", tunnel.name));
                };
                let owners = [ours.as_str(), theirs.as_str()];
                shared = Some(
                    Section::new()
                        .with("id", &name)
                        .with("type", "IKE")
                        .with("data", secret.expose())
                        .with_list(
                            "owners",
                            owners.into_iter().filter(|owner| !owner.is_empty()),
                        ),
                );
            }
            SignIn::Certificate {
                certificate,
                key: private,
                gateway_ca,
                ..
            } => {
                let own = each_certificate(certificate, "this server's certificate")?;
                let (own, further) = own.split_at(own.len().min(1));
                let cas = each_certificate(gateway_ca, "the gateway's CA certificate")?;
                local = local.with("auth", "pubkey").with_list("certs", own);
                remote = remote.with("auth", "pubkey").with_list("cacerts", cas);
                key = Some(
                    Section::new()
                        .with("type", "any")
                        .with("data", private.expose()),
                );
                chain = further
                    .iter()
                    .map(|pem| {
                        Section::new()
                            .with("type", "X509")
                            .with("flag", "CA")
                            .with("data", pem)
                    })
                    .collect();
            }
        }
        let at = match address {
            Some(address) => address.to_string(),
            None => "%any".to_owned(),
        };
        let connection = Section::new()
            .with("version", "2")
            .with_list("remote_addrs", [at])
            .with_list("proposals", chosen(&tunnel.ike, first))
            .with("mobike", "no")
            .with("send_cert", "always")
            .with("keyingtries", "1")
            .with("unique", "replace")
            .with("dpd_delay", &CHECK_EVERY.to_string())
            .with("rekey_time", &REKEY_FIRST.to_string())
            .with_section("local", local)
            .with_section("remote", remote)
            .with_section("children", Section::new().with_section(CHILD, child));
        Ok(Load {
            connection: Section::new().with_section(&name, connection),
            name,
            shared,
            key,
            chain,
        })
    }
}

/// The networks each end may send into the tunnel: every address, or the
/// networks by name. Those of IPv6 are there for a tunnel that has one.
fn selectors(tunnel: &Tunnel, pools: &[Network]) -> (Vec<String>, Vec<String>) {
    let ipv6 = tunnel.has_ipv6();
    if !tunnel.named {
        let every: Vec<String> = ["0.0.0.0/0", "::/0"]
            .into_iter()
            .filter(|network| ipv6 || !network.contains(':'))
            .map(str::to_owned)
            .collect();
        return (every.clone(), every);
    }
    let here = match tunnel.here.is_empty() {
        true => pools,
        false => tunnel.here.as_slice(),
    };
    let texts = |networks: &[Network]| -> Vec<String> {
        networks
            .iter()
            .filter(|network| ipv6 || network.is_ipv4())
            .map(ToString::to_string)
            .collect()
    };
    (texts(here), texts(&tunnel.networks))
}

/// How far an association came.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// The two ends do not know each other yet.
    Begun,
    /// Both signed in, and there are no keys for traffic.
    SignedIn,
    /// Traffic can pass.
    Up,
}

/// What charon says of the connection to one of a tunnel's gateways.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Association {
    pub tunnel: u32,
    pub place: usize,
    pub stage: Stage,
    /// The seconds since both ends signed in, or since the first phase's
    /// keys were last made again.
    pub seconds: Option<u64>,
    pub here: String,
    pub there: String,
    pub local_id: String,
    pub remote_id: String,
    pub translated: bool,
    pub first: Suite,
    pub second: Suite,
}

/// ocpanel's associations in what `list-sas` gave.
pub fn associations(listed: &[Section]) -> Result<Vec<Association>, String> {
    let mut found = Vec::new();
    for message in listed {
        for (name, details) in message.sections() {
            let Some((tunnel, place)) = place_of(name) else {
                continue;
            };
            found.push(
                association(tunnel, place, details).map_err(|error| format!("{name}: {error}"))?,
            );
        }
    }
    Ok(found)
}

fn association(tunnel: u32, place: usize, details: &Section) -> Result<Association, String> {
    let text = |name: &str| -> String {
        match details.text(name) {
            Some(text) => text.to_owned(),
            None => String::new(),
        }
    };
    let signed_in = matches!(
        details.text("state"),
        Some("ESTABLISHED" | "REKEYING" | "REKEYED")
    );
    let passing = details.section("child-sas").and_then(|children| {
        children
            .sections()
            .map(|(_name, child)| child)
            .filter(|child| {
                matches!(
                    child.text("state"),
                    Some("INSTALLED" | "UPDATING" | "REKEYING" | "REKEYED")
                )
            })
            .last()
    });
    let second = match passing {
        Some(child) => suite_of(child)?,
        None => Suite {
            cipher: String::new(),
            exchange: None,
        },
    };
    Ok(Association {
        tunnel,
        place,
        stage: match (signed_in, passing) {
            (true, Some(_child)) => Stage::Up,
            (true, None) => Stage::SignedIn,
            (false, _child) => Stage::Begun,
        },
        seconds: details.number("established")?,
        here: text("local-host"),
        there: text("remote-host"),
        local_id: text("local-id"),
        remote_id: text("remote-id"),
        translated: details.is_yes("nat-any"),
        first: suite_of(details)?,
        second,
    })
}

/// The ciphers in `details` in words, such as `AES-256-GCM`.
fn suite_of(details: &Section) -> Result<Suite, String> {
    let bits = details.number("encr-keysize")?;
    let named = |family: &str| match bits {
        Some(bits) => format!("{family}-{bits}"),
        None => family.to_owned(),
    };
    let encryption = match details.text("encr-alg") {
        Some("AES_CBC") => named("AES"),
        Some(sealed) if sealed.starts_with("AES_GCM") => format!("{}-GCM", named("AES")),
        Some("CHACHA20_POLY1305") => "ChaCha20-Poly1305".to_owned(),
        Some(other) => named(&other.replace('_', "-")),
        None => String::new(),
    };
    let integrity = details.text("integ-alg").map(|name| match name {
        "HMAC_SHA2_256_128" => "SHA-256".to_owned(),
        "HMAC_SHA2_384_192" => "SHA-384".to_owned(),
        "HMAC_SHA2_512_256" => "SHA-512".to_owned(),
        "HMAC_SHA1_96" | "HMAC_SHA1_160" => "SHA-1".to_owned(),
        other => other.replace('_', "-"),
    });
    Ok(Suite {
        cipher: match integrity {
            Some(integrity) => format!("{encryption} with {integrity}"),
            None => encryption,
        },
        exchange: exchange(details),
    })
}

/// The key exchange in `details`, and how it stands against a quantum
/// computer; none when there was none.
fn exchange(details: &Section) -> Option<Graded> {
    let (label, standing) = group(details.text("dh-group")?);
    let further: Vec<(String, Standing)> = (1..=7)
        .filter_map(|number| details.text(&format!("ake{number}")))
        .map(group)
        .collect();
    if further.is_empty() {
        return Some(Graded { label, standing });
    }
    let names: Vec<&str> = further
        .iter()
        .map(|(name, _standing)| name.as_str())
        .collect();
    Some(Graded {
        label: format!("{label} with {}", names.join(" and ")),
        // The keys are as strong as the strongest of the exchanges.
        standing: further
            .iter()
            .map(|(_name, standing)| *standing)
            .fold(standing, Standing::max),
    })
}

/// The key exchange group strongSwan calls `name`, in words, and how it
/// stands.
fn group(name: &str) -> (String, Standing) {
    let bits = |after: &str| -> u32 {
        after
            .bytes()
            .take_while(u8::is_ascii_digit)
            .fold(0u32, |sum, digit| {
                sum.saturating_mul(10)
                    .saturating_add(u32::from(digit - b'0'))
            })
    };
    let known = match name {
        "ECP_384" => Some(("P-384", Standing::Interim)),
        "ECP_521" => Some(("P-521", Standing::Interim)),
        "ECP_256" => Some(("P-256", Standing::Advisory)),
        "CURVE_25519" => Some(("X25519", Standing::Advisory)),
        "CURVE_448" => Some(("X448", Standing::Advisory)),
        _other => None,
    };
    if let Some((label, standing)) = known {
        return (label.to_owned(), standing);
    }
    if let Some(after) = name.strip_prefix("MODP_") {
        let standing = match bits(after) >= 3072 {
            true => Standing::Interim,
            false => Standing::Advisory,
        };
        return (format!("Diffie-Hellman {}", bits(after)), standing);
    }
    match name.strip_prefix("ML_KEM_") {
        Some(after) => (format!("ML-KEM-{}", bits(after)), Standing::PostQuantum),
        None => (name.replace('_', "-"), Standing::Advisory),
    }
}

/// Why the two ends of a tunnel do not connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The gateway does not reply.
    Silent,
    /// The gateway refuses this server's sign-in.
    OwnSignIn,
    /// The gateway's sign-in is not the one saved.
    TheirSignIn,
    /// No ciphers in common, in the first or the second phase.
    FirstPhase,
    SecondPhase,
    /// The ends name different networks.
    Networks,
    /// The gateway's certificate is not usable.
    Expired,
    Revoked,
    Untrusted,
    /// The kernel refused the keys or the rules for the traffic.
    Kernel,
    /// A message from the gateway could not be read.
    Unreadable,
}

impl Why {
    /// The reason in words, for a tunnel that signs in with certificates or
    /// with a pre-shared key.
    pub fn words(self, certificates: bool) -> &'static str {
        match (self, certificates) {
            (Why::Silent, _) => "the gateway does not respond on UDP ports 500 and 4500",
            (Why::OwnSignIn, false) => {
                "the gateway refuses this server's sign-in: the pre-shared key or an ID differs \
                 at the two ends"
            }
            (Why::OwnSignIn, true) => {
                "the gateway refuses this server's sign-in: it does not trust the certificate's \
                 CA, or an ID differs at the two ends"
            }
            (Why::TheirSignIn, false) => {
                "the gateway signs in with another pre-shared key or another ID than the ones \
                 saved here"
            }
            (Why::TheirSignIn, true) => {
                "the gateway's certificate does not name the ID saved here, or its CA is not the \
                 one saved here"
            }
            (Why::FirstPhase, _) => "the two ends have no ciphers of the first phase in common",
            (Why::SecondPhase, _) => "the two ends have no ciphers of the second phase in common",
            (Why::Networks, _) => "the two ends name different networks for the tunnel",
            (Why::Expired, _) => "the gateway's certificate has expired",
            (Why::Revoked, _) => "the gateway's certificate was revoked",
            (Why::Untrusted, _) => "the gateway's certificate is not from the CA saved here",
            (Why::Kernel, _) => {
                "this server's kernel refuses the tunnel's keys: it has no IPsec or lacks the \
                 cipher"
            }
            (Why::Unreadable, _) => "the gateway sent a message strongSwan cannot read",
        }
    }
}

/// An error charon reports of a connection: which one, once the two ends know
/// each other, the address of the other end, and the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub connection: Option<(u32, usize)>,
    pub there: Option<String>,
    pub why: Why,
}

/// The error in the `alert` event `message`; none for one that is no reason
/// why a tunnel is down.
pub fn alert(message: &Section) -> Option<Alert> {
    let why = match message.text("type")? {
        "peer-init-unreachable" | "retransmit-send-timeout" | "half-open-timeout" => Why::Silent,
        "local-auth-failed" => Why::OwnSignIn,
        "peer-auth-failed" => Why::TheirSignIn,
        "proposal-mismatch-ike" => Why::FirstPhase,
        "proposal-mismatch-child" => Why::SecondPhase,
        "ts-mismatch" => Why::Networks,
        "cert-expired" => Why::Expired,
        "cert-revoked" => Why::Revoked,
        "cert-no-issuer"
        | "cert-untrusted-root"
        | "cert-validation-failed"
        | "cert-policy-violation"
        | "cert-exceeded-path-len" => Why::Untrusted,
        "install-child-sa-failed" | "install-child-policy-failed" => Why::Kernel,
        "parse-error-header" | "parse-error-body" => Why::Unreadable,
        _other => return None,
    };
    let known = message
        .section("ike-sa")
        .and_then(|association| association.sections().next());
    Some(Alert {
        connection: known.and_then(|(name, _details)| place_of(name)),
        there: known
            .and_then(|(_name, details)| details.text("remote-host"))
            .map(str::to_owned),
        why,
    })
}

#[cfg(test)]
pub mod samples {
    use super::*;

    /// The algorithms the image's strongSwan has.
    pub fn algorithms() -> Algorithms {
        let all = [
            &SEALED[..],
            &ENCRYPTION,
            &INTEGRITY,
            &DERIVATION,
            &EXCHANGE,
            &FURTHER,
        ];
        Algorithms(
            all.into_iter()
                .flatten()
                .map(|(_word, name)| (*name).to_owned())
                .collect(),
        )
    }

    /// What charon lists of the connection `name` in `state`, with a child in
    /// `child` when it has one.
    pub fn listed(name: &str, state: &str, child: Option<&str>) -> Section {
        let mut details = Section::new()
            .with("uniqueid", "1")
            .with("version", "2")
            .with("state", state)
            .with("local-host", "172.17.0.2")
            .with("local-id", "vpn.example.com")
            .with("remote-host", "203.0.113.5")
            .with("remote-id", "203.0.113.5")
            .with("nat-remote", "yes")
            .with("nat-any", "yes")
            .with("encr-alg", "AES_GCM_16")
            .with("encr-keysize", "256")
            .with("prf-alg", "PRF_HMAC_SHA2_384")
            .with("dh-group", "ECP_384")
            .with("ake1", "ML_KEM_768")
            .with("established", "42");
        if let Some(state) = child {
            let child = Section::new()
                .with("name", CHILD)
                .with("state", state)
                .with("encr-alg", "AES_GCM_16")
                .with("encr-keysize", "256");
            details =
                details.with_section("child-sas", Section::new().with_section("net-1", child));
        }
        Section::new().with_section(name, details)
    }
}

#[cfg(test)]
mod tests {
    use super::samples::{algorithms, listed};
    use super::*;
    use crate::alerts::Secret;
    use crate::ipsec::SignInForm;
    use crate::ipsec::samples::{form, net, tunnel};

    fn at(text: &str) -> Option<IpAddr> {
        Some(text.parse().unwrap())
    }

    #[test]
    fn the_daemons_settings_are_whole_sections() {
        let text = daemon_config("/run/ocserv/charon.vici");
        assert!(text.contains("socket = unix:///run/ocserv/charon.vici\n"));
        assert_eq!(text.matches('{').count(), text.matches('}').count());
        assert!(text.starts_with(
            "charon {\n    user = root\n    group = root\n    load_modular = no\n    load = nonce"
        ));
        assert!(text.contains(" revocation kernel-netlink socket-default vici\n"));
        assert!(text.ends_with("ike_name = yes\n        }\n    }\n}\n"));
    }

    #[test]
    fn connection_names_lead_back_to_the_tunnel() {
        assert_eq!(name_of(12, 1), "ocpanel-12-2");
        assert_eq!(place_of("ocpanel-12-2"), Some((12, 1)));
        for other in [
            "office",
            "ocpanel-12",
            "ocpanel-12-0",
            "ocpanel-12-3",
            "ocpanel--1",
            "ocpanel-x-1",
            "ocpanel-99999999999-1",
        ] {
            assert_eq!(place_of(other), None, "{other}");
        }
        assert!(is_ours("ocpanel-1-1") && !is_ours("office"));
    }

    #[test]
    fn the_connection_signs_in_with_the_key_and_takes_every_network() {
        let mut form = form("Office", "203.0.113.5", "10.1.0.0/16");
        form.first.key = Some(Secret::new("a-typed-key".to_owned()));
        form.local_id = "vpn.example.com".to_owned();
        let tunnel = tunnel(3, &form);
        let own = Own {
            address: at("198.51.100.1"),
            ..Own::default()
        };
        let load = Load::of(&tunnel, 0, at("203.0.113.5"), own, &algorithms()).unwrap();
        assert_eq!(load.name, "ocpanel-3-1");
        let connection = load.connection.section("ocpanel-3-1").unwrap();
        assert_eq!(connection.items("remote_addrs"), ["203.0.113.5"]);
        assert_eq!(connection.text("mobike"), Some("no"));
        let proposals = connection.items("proposals");
        assert_eq!(
            proposals[0],
            "aes256gcm16-aes128gcm16-prfsha384-prfsha512-prfsha256-ecp384-ecp521-x25519-ecp256-\
             ke1_mlkem768"
        );
        assert!(proposals[1].ends_with("-modp4096-modp3072-modp2048"));
        assert!(proposals[2].starts_with("aes256-aes128-sha384-sha512-sha256-prfsha384"));
        let local = connection.section("local").unwrap();
        assert_eq!(
            (local.text("auth"), local.text("id")),
            (Some("psk"), Some("vpn.example.com"))
        );
        let remote = connection.section("remote").unwrap();
        assert_eq!(remote.text("id"), Some("203.0.113.5"));
        let child = connection
            .section("children")
            .and_then(|children| children.section(CHILD))
            .unwrap();
        assert_eq!(child.items("local_ts"), ["0.0.0.0/0"]);
        assert_eq!(child.items("remote_ts"), ["0.0.0.0/0"]);
        assert_eq!(child.text("if_id_in"), Some("0x4f430003"));
        assert_eq!(child.text("if_id_out"), Some("0x4f430003"));
        let suites = child.items("esp_proposals");
        assert_eq!(suites[2], "aes256gcm16-aes128gcm16");
        assert_eq!(suites[4], "aes256-aes128-sha384-sha512-sha256");
        let shared = load.shared.unwrap();
        assert_eq!(shared.text("data"), Some("a-typed-key"));
        assert_eq!(shared.text("id"), Some("ocpanel-3-1"));
        assert_eq!(shared.items("owners"), ["vpn.example.com", "203.0.113.5"]);
        assert!(load.key.is_none() && load.chain.is_empty());
        assert!(Load::of(&tunnel, 1, None, own, &algorithms()).is_err());
    }

    #[test]
    fn a_server_without_a_typed_id_signs_in_as_the_address_others_find_it_at() {
        let tunnel = tunnel(1, &form("Office", "203.0.113.5", "10.1.0.0/16"));
        let signs_in = |address: Option<IpAddr>| {
            let own = Own {
                address,
                ..Own::default()
            };
            let load = Load::of(&tunnel, 0, at("203.0.113.5"), own, &algorithms()).unwrap();
            let connection = load.connection.section("ocpanel-1-1").unwrap();
            let local = connection.section("local").unwrap();
            (
                local.text("id").map(str::to_owned),
                load.shared.unwrap().items("owners").join(" "),
            )
        };
        assert_eq!(
            signs_in(at("198.51.100.1")),
            (
                Some("198.51.100.1".to_owned()),
                "198.51.100.1 203.0.113.5".to_owned()
            )
        );
        // strongSwan then uses the address the tunnel leaves from.
        assert_eq!(signs_in(None), (None, "203.0.113.5".to_owned()));
    }

    #[test]
    fn networks_by_name_and_typed_ciphers_are_used_as_given() {
        let mut form = form("Office", "fw.example.com", "10.1.0.0/16\nfd00:1::/64");
        form.named = true;
        form.ike = "aes256-sha256-modp2048".to_owned();
        form.esp = "aes256-sha256, aes128-sha256".to_owned();
        let mut tunnel = tunnel(1, &form);
        let pools = [net("192.168.255.0/24"), net("fd3e:7a0c:5b19::/48")];
        let networks = |tunnel: &Tunnel| {
            let own = Own {
                pools: &pools,
                address: None,
            };
            let load = Load::of(tunnel, 0, at("198.51.100.7"), own, &algorithms()).unwrap();
            let connection = load.connection.section("ocpanel-1-1").unwrap().clone();
            let children = connection.section("children").unwrap().clone();
            let child = children.section(CHILD).unwrap().clone();
            assert_eq!(connection.items("proposals"), ["aes256-sha256-modp2048"]);
            assert_eq!(
                child.items("esp_proposals"),
                ["aes256-sha256", "aes128-sha256"]
            );
            // The gateway's ID is its address, not the name it was found by.
            let remote = connection.section("remote").unwrap();
            assert_eq!(remote.text("id"), Some("198.51.100.7"));
            (
                child.items("local_ts").join(" "),
                child.items("remote_ts").join(" "),
            )
        };
        assert_eq!(
            networks(&tunnel),
            (
                "192.168.255.0/24 fd3e:7a0c:5b19::/48".to_owned(),
                "10.1.0.0/16 fd00:1::/64".to_owned()
            )
        );
        tunnel.here = vec![net("10.9.0.0/24")];
        tunnel.networks.truncate(1);
        assert_eq!(
            networks(&tunnel),
            ("10.9.0.0/24".to_owned(), "10.1.0.0/16".to_owned())
        );
    }

    #[test]
    fn a_gateway_at_any_address_is_known_by_its_id() {
        let mut form = form("Branch", "", "10.1.0.0/16");
        form.gateway_starts = true;
        form.first.id = "branch.example.com".to_owned();
        let tunnel = tunnel(1, &form);
        let load = Load::of(&tunnel, 0, None, Own::default(), &algorithms()).unwrap();
        let connection = load.connection.section("ocpanel-1-1").unwrap();
        assert_eq!(connection.items("remote_addrs"), ["%any"]);
        assert_eq!(load.shared.unwrap().items("owners"), ["branch.example.com"]);
    }

    #[test]
    fn certificates_are_loaded_with_the_key_and_the_gateways_ca() {
        let mut form = form("Office", "203.0.113.5", "10.1.0.0/16");
        form.local_id = "vpn.example.com".to_owned();
        let ca = crate::ipsec::samples::ca();
        form.sign_in = SignInForm::Made {
            gateway_ca: format!("{ca}{ca}"),
        };
        let mut tunnel = tunnel(1, &form);
        if let SignIn::Certificate { certificate, .. } = &mut tunnel.sign_in {
            certificate.push_str(&ca);
        }
        let own = Own {
            address: at("198.51.100.1"),
            ..Own::default()
        };
        let load = Load::of(&tunnel, 0, at("203.0.113.5"), own, &algorithms()).unwrap();
        assert!(load.shared.is_none());
        let key = load.key.unwrap();
        assert!(key.text("data").unwrap().contains("PRIVATE KEY"));
        assert_eq!(load.chain.len(), 1);
        assert_eq!(load.chain[0].text("flag"), Some("CA"));
        let connection = load.connection.section("ocpanel-1-1").unwrap();
        let local = connection.section("local").unwrap();
        assert_eq!(local.text("auth"), Some("pubkey"));
        assert_eq!(local.items("certs").len(), 1);
        let remote = connection.section("remote").unwrap();
        assert_eq!(remote.items("cacerts").len(), 2);
        assert!(remote.items("cacerts")[0].starts_with("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn suites_leave_out_what_this_strongswan_lacks() {
        let reply = Section::new()
            .with_section("aead", Section::new().with("AES_GCM_16", "gcm"))
            .with_section("encryption", Section::new().with("AES_CBC", "aes"))
            .with_section("prf", Section::new().with("PRF_HMAC_SHA2_256", "hmac"))
            .with_section("ke", Section::new().with("MODP_2048", "gmp"));
        let (first, second) = automatic(&Algorithms::read(&reply));
        assert_eq!(first, ["aes256gcm16-aes128gcm16-prfsha256-modp2048"]);
        assert_eq!(
            second,
            [
                "aes256gcm16-aes128gcm16-modp2048",
                "aes256gcm16-aes128gcm16"
            ]
        );
    }

    #[test]
    fn an_association_is_read_with_its_ciphers_in_words() {
        let listing = [
            listed("ocpanel-1-2", "ESTABLISHED", Some("INSTALLED")),
            listed("office", "ESTABLISHED", Some("INSTALLED")),
            listed("ocpanel-2-1", "ESTABLISHED", None),
            listed("ocpanel-3-1", "CONNECTING", None),
            listed("ocpanel-4-1", "REKEYING", Some("DELETING")),
        ];
        let found = associations(&listing).unwrap();
        let stages: Vec<(u32, usize, Stage)> = found
            .iter()
            .map(|one| (one.tunnel, one.place, one.stage))
            .collect();
        assert_eq!(
            stages,
            [
                (1, 1, Stage::Up),
                (2, 0, Stage::SignedIn),
                (3, 0, Stage::Begun),
                (4, 0, Stage::SignedIn),
            ]
        );
        let up = &found[0];
        assert_eq!((up.seconds, up.translated), (Some(42), true));
        assert_eq!(up.first.cipher, "AES-256-GCM");
        assert_eq!(
            up.first.exchange,
            Some(Graded {
                label: "P-384 with ML-KEM-768".to_owned(),
                standing: Standing::PostQuantum,
            })
        );
        assert_eq!(
            up.second,
            Suite {
                cipher: "AES-256-GCM".to_owned(),
                exchange: None
            }
        );
        let odd = Section::new()
            .with_section("ocpanel-1-1", Section::new().with("established", "a while"));
        let error = associations(&[odd]).unwrap_err();
        assert!(error.starts_with("ocpanel-1-1: established is"), "{error}");
    }

    #[test]
    fn older_ciphers_are_named_and_graded_too() {
        let classic = |group: &str, integrity: &str| {
            suite_of(
                &Section::new()
                    .with("encr-alg", "AES_CBC")
                    .with("encr-keysize", "128")
                    .with("integ-alg", integrity)
                    .with("dh-group", group),
            )
            .unwrap()
        };
        let suite = classic("MODP_2048", "HMAC_SHA2_256_128");
        assert_eq!(suite.cipher, "AES-128 with SHA-256");
        let exchange = suite.exchange.unwrap();
        assert_eq!(exchange.label, "Diffie-Hellman 2048");
        assert_eq!(exchange.standing, Standing::Advisory);
        let suite = classic("MODP_4096", "HMAC_SHA1_96");
        assert_eq!(suite.cipher, "AES-128 with SHA-1");
        assert_eq!(suite.exchange.unwrap().standing, Standing::Interim);
        assert_eq!(group("ECP_256").1, Standing::Advisory);
        assert_eq!(group("MODP_1024_160").0, "Diffie-Hellman 1024");
    }

    #[test]
    fn an_alert_names_the_tunnel_and_the_reason() {
        let of = |kind: &str, name: &str| {
            Section::new()
                .with("type", kind)
                .with_section("ike-sa", listed(name, "CONNECTING", None))
        };
        let known = alert(&of("local-auth-failed", "ocpanel-2-1")).unwrap();
        assert_eq!(known.connection, Some((2, 0)));
        assert_eq!(known.why, Why::OwnSignIn);
        let unnamed = alert(&of("proposal-mismatch-ike", "(unnamed)")).unwrap();
        assert_eq!(unnamed.connection, None);
        assert_eq!(unnamed.there.as_deref(), Some("203.0.113.5"));
        assert_eq!(unnamed.why, Why::FirstPhase);
        for harmless in ["retransmit-send", "unique-replace", "shutdown-signal"] {
            assert_eq!(alert(&of(harmless, "ocpanel-2-1")), None);
        }
        assert_eq!(alert(&Section::new()), None);
        assert!(Why::OwnSignIn.words(false).contains("pre-shared key"));
        assert!(Why::OwnSignIn.words(true).contains("certificate"));
    }
}
