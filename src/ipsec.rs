//! The IPsec tunnels between this server and other gateways, such as a
//! FortiGate, a UniFi or pfSense firewall, or a cloud network's VPN gateway:
//! where each gateway is, how both ends sign in, and the networks behind it.
//! The file is readable by root alone, since it has the tunnels' keys.

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use data_encoding::BASE32_NOPAD;
use rcgen::string::Ia5String;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyUsagePurpose, SanType};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::alerts::Secret;
use crate::config::{Host, KeyType};
use crate::extras::{self, Context};
use crate::net::Network;
use crate::pki::{self, Graded};
use crate::{files, kit, secret, tls};

/// The file in the panel's data directory.
pub const FILE: &str = "ipsec.json";

/// The name of a tunnel's interface before its number. The firewall's rules
/// for the VPN clients' interfaces, whose names begin with vpns, are for
/// these too.
const INTERFACE: &str = "vpnsite";

/// What the kernel ties a tunnel's keys to its interface with, before the
/// tunnel's number is added.
const MARKS: u32 = 0x4f43_0000;

/// The highest number of a tunnel, which its mark has room for.
const MAX_ID: u32 = 0xffff;

/// The longest name of a tunnel, in characters.
pub const MAX_NAME: usize = 64;

/// The longest ID of either end, in characters.
const MAX_END_ID: usize = 255;

/// The shortest and the longest pre-shared key, and the length from which one
/// cannot be guessed by someone who posed as the gateway at a sign-in.
const MIN_KEY: usize = 8;
const MAX_KEY: usize = 128;
pub const STRONG_KEY: usize = 20;

/// The random bytes of a pre-shared key ocpanel makes, which are 40 letters
/// and digits: more than AES-192 has bits, and within what every maker takes.
const KEY_BYTES: usize = 25;

/// The largest packet a tunnel takes, in bytes, unless its settings have
/// another: what is left of 1500 after encryption, address translation and
/// the lines of most providers.
pub const MTU: u16 = 1390;

/// The least and the most a tunnel's settings may have in its place.
pub const LEAST_MTU: u16 = 1280;
pub const MOST_MTU: u16 = 1500;

/// Seconds for which a certificate ocpanel makes for a tunnel is valid: ten
/// years.
const CERTIFICATE_SECONDS: u64 = 10 * 365 * 86_400;

/// Who makes the gateway at the other end: its page shows that maker's names
/// for the values to type there.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Maker {
    Fortigate,
    Unifi,
    Pfsense,
    Aws,
    Azure,
    Google,
    #[default]
    Other,
}

impl Maker {
    pub const ALL: [Maker; 7] = [
        Maker::Fortigate,
        Maker::Unifi,
        Maker::Pfsense,
        Maker::Aws,
        Maker::Azure,
        Maker::Google,
        Maker::Other,
    ];

    /// The value that names it in a form.
    pub fn key(self) -> &'static str {
        match self {
            Maker::Fortigate => "fortigate",
            Maker::Unifi => "unifi",
            Maker::Pfsense => "pfsense",
            Maker::Aws => "aws",
            Maker::Azure => "azure",
            Maker::Google => "google",
            Maker::Other => "other",
        }
    }

    pub fn parse(key: &str) -> Option<Maker> {
        Maker::ALL.into_iter().find(|maker| maker.key() == key)
    }

    /// Its name on a page.
    pub fn label(self) -> &'static str {
        match self {
            Maker::Fortigate => "FortiGate",
            Maker::Unifi => "UniFi",
            Maker::Pfsense => "pfSense",
            Maker::Aws => "AWS",
            Maker::Azure => "Azure",
            Maker::Google => "Google Cloud",
            Maker::Other => "IKEv2 gateway",
        }
    }

    /// Whether its gateways can sign in with a certificate.
    fn has_certificates(self) -> bool {
        match self {
            Maker::Unifi | Maker::Google => false,
            Maker::Fortigate | Maker::Pfsense | Maker::Aws | Maker::Azure | Maker::Other => true,
        }
    }
}

/// One place where the gateway is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    /// A host name or an address; empty for a gateway that connects from any
    /// address.
    pub address: String,
    /// The ID it signs in as; empty when that is its address.
    #[serde(default)]
    pub id: String,
    /// The pre-shared key it signs in with; none with certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<Secret>,
}

impl Gateway {
    /// The ID it signs in as.
    pub fn signs_in_as(&self) -> &str {
        match self.id.is_empty() {
            true => &self.address,
            false => &self.id,
        }
    }
}

/// How both ends of a tunnel sign in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "with", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignIn {
    /// With the pre-shared key each gateway has.
    Key,
    /// With a certificate each.
    Certificate {
        /// This server's certificate in PEM, then those between it and its
        /// CA.
        certificate: String,
        key: Secret,
        /// The CA ocpanel made for it, which the gateway has to trust; none
        /// for a certificate the admin gave.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        made_by: Option<String>,
        /// The CA the gateway's certificate must chain to.
        gateway_ca: String,
    },
}

/// This server's address in a tunnel, with the length of the network's prefix
/// that both ends' addresses are in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inside {
    pub address: IpAddr,
    pub prefix: u8,
}

impl Inside {
    pub fn parse(text: &str) -> Result<Inside, String> {
        let network = Network::parse(text)?;
        let bare = match text.split_once('/') {
            Some((address, _prefix)) => address,
            None => text,
        };
        let address: IpAddr = bare
            .parse()
            .map_err(|error| format!("'{text}' is not an address: {error}"))?;
        Ok(Inside {
            address,
            prefix: network.prefix(),
        })
    }

    /// The network of both ends' addresses.
    pub fn network(&self) -> Result<Network, String> {
        Network::parse(&self.to_string())
    }
}

impl fmt::Display for Inside {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

impl Serialize for Inside {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Inside {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Inside, D::Error> {
        let text = String::deserialize(deserializer)?;
        Inside::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A tunnel to another gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    /// Its number in the file, from 1; 0 for one that is not kept yet.
    pub id: u32,
    pub name: String,
    pub maker: Maker,
    pub on: bool,
    /// Where the gateway is, and a second place for when the first one does
    /// not respond.
    pub gateways: Vec<Gateway>,
    /// The networks behind the gateway.
    pub networks: Vec<Network>,
    /// Whether they connect beyond the VPN through this server.
    #[serde(default)]
    pub egress: bool,
    pub sign_in: SignIn,
    /// The ID this server signs in as; empty for the address the tunnel
    /// leaves from, or with a certificate for the certificate's subject.
    #[serde(default)]
    pub local_id: String,
    /// Whether the gateway starts the tunnel; this server does otherwise.
    #[serde(default)]
    pub gateway_starts: bool,
    /// The networks here that the gateway sends into the tunnel; empty for
    /// the VPN's pools.
    #[serde(default)]
    pub here: Vec<Network>,
    /// Whether the two ends agree on the networks by name; any address may
    /// use the tunnel otherwise, and routes and rules decide.
    #[serde(default)]
    pub named: bool,
    /// This server's addresses in the tunnel; empty for the first of the
    /// VPN's pools.
    #[serde(default)]
    pub inside: Vec<Inside>,
    /// The ciphers of the first and the second phase; empty for ocpanel's
    /// own list.
    #[serde(default)]
    pub ike: String,
    #[serde(default)]
    pub esp: String,
    pub mtu: u16,
    /// The admin who added it, and when.
    pub by: String,
    pub added: u64,
}

impl Tunnel {
    /// The name of its interface.
    pub fn interface(&self) -> String {
        format!("{INTERFACE}{}", self.id)
    }

    /// What ties its keys to its interface in the kernel.
    pub fn mark(&self) -> u32 {
        MARKS | self.id
    }

    /// Whether a network behind the gateway is of IPv6.
    pub fn has_ipv6(&self) -> bool {
        self.networks.iter().any(|network| !network.is_ipv4())
    }

    /// Whether a pre-shared key is so short that it can be guessed.
    pub fn has_weak_key(&self) -> bool {
        self.gateways
            .iter()
            .filter_map(|gateway| gateway.key.as_ref())
            .any(|key| key.expose().len() < STRONG_KEY)
    }

    /// The tunnel without its keys, as pages show it.
    pub fn without_keys(&self) -> Tunnel {
        let mut shown = self.clone();
        for gateway in &mut shown.gateways {
            gateway.key = None;
        }
        if let SignIn::Certificate { key, .. } = &mut shown.sign_in {
            *key = Secret::new(String::new());
        }
        shown
    }

    /// Its gateway in words, such as `FortiGate at fw.example.com`.
    pub fn gateway(&self) -> String {
        format!("{} at {}", self.maker.label(), self.there())
    }

    /// Where its gateway is, in words.
    fn there(&self) -> String {
        let places: Vec<&str> = self
            .gateways
            .iter()
            .map(|gateway| match gateway.address.is_empty() {
                true => "any address",
                false => gateway.address.as_str(),
            })
            .collect();
        places.join(" or ")
    }

    /// The tunnel in words, for the audit log.
    pub fn describe(&self) -> String {
        format!(
            "{}: {}, with {} behind it, signing in with {}",
            self.name,
            self.gateway(),
            joined(&self.networks),
            match self.sign_in {
                SignIn::Key => "a pre-shared key",
                SignIn::Certificate { .. } => "certificates",
            }
        )
    }

    /// What differs in it from `before`, in words, for the audit log. No key
    /// is among them, only that there is another.
    pub fn changes_from(&self, before: &Tunnel) -> Vec<String> {
        let mut changes = Vec::new();
        let mut note = |differs: bool, text: String| {
            if differs {
                changes.push(text);
            }
        };
        note(self.name != before.name, format!("name {}", self.name));
        note(
            self.maker != before.maker,
            format!("kind of gateway {}", self.maker.label()),
        );
        note(
            self.there() != before.there(),
            format!("gateway at {}", self.there()),
        );
        let ids = |tunnel: &Tunnel| -> Vec<String> {
            let ids = tunnel.gateways.iter().map(|gateway| gateway.id.clone());
            ids.collect()
        };
        note(
            ids(self) != ids(before),
            format!("gateway's ID {}", or_none(&ids(self).join(" or "))),
        );
        note(
            self.networks != before.networks,
            format!("networks {}", joined(&self.networks)),
        );
        note(
            self.egress != before.egress,
            match self.egress {
                true => "its networks connect beyond the VPN".to_owned(),
                false => "its networks stay inside the VPN".to_owned(),
            },
        );
        let keys = |tunnel: &Tunnel| -> Vec<Option<Secret>> {
            let keys = tunnel.gateways.iter().map(|gateway| gateway.key.clone());
            keys.collect()
        };
        match (&self.sign_in, &before.sign_in) {
            (SignIn::Key, SignIn::Key) => note(
                keys(self) != keys(before),
                "another pre-shared key".to_owned(),
            ),
            (SignIn::Key, SignIn::Certificate { .. }) => {
                note(true, "signs in with a pre-shared key".to_owned());
            }
            (SignIn::Certificate { .. }, SignIn::Key) => {
                note(true, "signs in with certificates".to_owned());
            }
            (
                SignIn::Certificate {
                    certificate,
                    gateway_ca,
                    ..
                },
                SignIn::Certificate {
                    certificate: old,
                    gateway_ca: old_ca,
                    ..
                },
            ) => {
                note(
                    certificate != old,
                    "another certificate of this server".to_owned(),
                );
                note(
                    gateway_ca != old_ca,
                    "another CA for the gateway's certificate".to_owned(),
                );
            }
        }
        note(
            self.local_id != before.local_id,
            format!("this server's ID {}", or_none(&self.local_id)),
        );
        note(
            self.gateway_starts != before.gateway_starts,
            match self.gateway_starts {
                true => "the gateway starts it".to_owned(),
                false => "this server starts it".to_owned(),
            },
        );
        note(
            self.named != before.named,
            match self.named {
                true => "both ends name their networks".to_owned(),
                false => "any address may use it".to_owned(),
            },
        );
        note(
            self.here != before.here,
            format!("networks here {}", or_none(&joined(&self.here))),
        );
        note(
            self.inside != before.inside,
            format!(
                "this server's address in it {}",
                or_none(&joined(&self.inside))
            ),
        );
        note(
            self.ike != before.ike,
            format!("first phase's ciphers {}", or_none(&self.ike)),
        );
        note(
            self.esp != before.esp,
            format!("second phase's ciphers {}", or_none(&self.esp)),
        );
        note(
            self.mtu != before.mtu,
            format!("largest packet {} bytes", self.mtu),
        );
        changes
    }
}

/// The items of a list with commas between them.
fn joined<T: fmt::Display>(items: &[T]) -> String {
    let texts: Vec<String> = items.iter().map(ToString::to_string).collect();
    texts.join(", ")
}

/// `text`, or that there is none.
fn or_none(text: &str) -> &str {
    match text {
        "" => "none",
        text => text,
    }
}

/// Whether `interface` is one of the tunnels', and its number.
pub fn number_of(interface: &str) -> Option<&str> {
    interface
        .strip_prefix(INTERFACE)
        .filter(|number| !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
}

/// One gateway address as a form gives it. A second one with an empty address
/// is none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayForm {
    pub address: String,
    pub id: String,
    /// Empty to keep the saved key, or to have one made.
    pub key: Option<Secret>,
}

/// How both ends sign in, as a form gives it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "with", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignInForm {
    #[default]
    Key,
    /// With a certificate ocpanel makes for this server.
    Made { gateway_ca: String },
    /// With the certificate given; the saved one when both are empty.
    Given {
        certificate: String,
        key: Option<Secret>,
        gateway_ca: String,
    },
}

/// What a form gives for a tunnel, as typed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Form {
    pub name: String,
    pub maker: Maker,
    pub first: GatewayForm,
    pub second: GatewayForm,
    pub networks: String,
    pub egress: bool,
    pub sign_in: SignInForm,
    pub local_id: String,
    pub gateway_starts: bool,
    pub here: String,
    pub named: bool,
    pub inside: String,
    pub ike: String,
    pub esp: String,
    /// Empty for [`MTU`].
    pub mtu: String,
}

/// The lines of a text that have something in them.
fn lines(text: &str) -> Vec<&str> {
    text.lines()
        .flat_map(|line| line.split(','))
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect()
}

/// The name in `text`, checked.
fn name_of(text: &str) -> Result<String, String> {
    let name = text.trim();
    if name.is_empty() {
        return Err("give the tunnel a name".to_owned());
    }
    if name.chars().count() > MAX_NAME {
        return Err(format!("a tunnel's name has at most {MAX_NAME} characters"));
    }
    if name.chars().any(char::is_control) {
        return Err("a tunnel's name has no line breaks or control characters".to_owned());
    }
    Ok(name.to_owned())
}

/// The gateway address in `text`: a host name in lower case or an address
/// another host can have.
fn address_of(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    match Host::parse(text).map_err(|error| format!("the gateway's address: {error}"))? {
        Host::Name(name) => Ok(name),
        Host::Address(address) => {
            let no_host = match address {
                IpAddr::V4(v4) => v4.is_broadcast(),
                IpAddr::V6(_) => false,
            };
            match no_host
                || address.is_unspecified()
                || address.is_loopback()
                || address.is_multicast()
            {
                true => Err(format!("the gateway cannot be at {address}")),
                false => Ok(address.to_string()),
            }
        }
    }
}

/// The kinds an ID can name itself, as in `keyid:branch-7`.
const ID_KINDS: [&str; 9] = [
    "keyid", "fqdn", "dns", "userfqdn", "email", "rfc822", "asn1dn", "ipv4", "ipv6",
];

/// The ID in `text`, which names one end and no more: strongSwan takes `*`,
/// `%any`, `^...$`, networks and ranges of addresses as patterns.
fn id_of(text: &str, whose: &str) -> Result<String, String> {
    let id = text.trim();
    if id.is_empty() {
        return Ok(String::new());
    }
    if id.chars().count() > MAX_END_ID || id.chars().any(char::is_control) {
        return Err(format!(
            "{whose} ID is one line of at most {MAX_END_ID} characters"
        ));
    }
    let one = |address: IpAddr| match address.is_unspecified() {
        true => Err(format!(
            "{whose} ID, {address}, stands for every address; give one address"
        )),
        false => Ok(id.to_owned()),
    };
    if let Ok::<IpAddr, _>(address) = id.parse() {
        return one(address);
    }
    if id.contains(['*', '%', '^', '$']) {
        return Err(format!(
            "{whose} ID, {id}, is a pattern; an ID names one gateway, without *, %, ^ and $"
        ));
    }
    if id.contains('=') {
        return Ok(id.to_owned());
    }
    let bare = match id.split_once(':') {
        Some((kind, rest)) if ID_KINDS.contains(&kind) && !rest.is_empty() => rest,
        Some((kind, _rest)) => {
            return Err(format!(
                "{whose} ID, {id}, begins with {kind}:, which is no kind of ID; the kinds are {}",
                ID_KINDS.join(", ")
            ));
        }
        None => id,
    };
    if let Ok::<IpAddr, _>(address) = bare.parse() {
        return one(address);
    }
    let range = bare.split_once('-').is_some_and(|(first, last)| {
        first.parse::<IpAddr>().is_ok() && last.parse::<IpAddr>().is_ok()
    });
    match range || bare.contains('/') {
        true => Err(format!(
            "{whose} ID, {id}, is a network or a range; an ID names one gateway"
        )),
        false => Ok(id.to_owned()),
    }
}

/// The pre-shared key in `text`, checked for what every maker's gateways
/// take.
fn key_of(text: &Secret) -> Result<Secret, String> {
    let key = text.expose().trim();
    let plain = key.bytes().all(|byte| byte.is_ascii_graphic());
    match plain && (MIN_KEY..=MAX_KEY).contains(&key.len()) {
        true => Ok(Secret::new(key.to_owned())),
        false => Err(format!(
            "a pre-shared key has {MIN_KEY} to {MAX_KEY} letters, digits and signs, and no \
             spaces; leave the field empty to have a strong one made"
        )),
    }
}

/// A new pre-shared key.
pub fn new_key() -> Result<Secret, String> {
    let mut bytes = secret::random_bytes::<KEY_BYTES>()?;
    let mut encoded = BASE32_NOPAD.encode(&bytes);
    let key = Secret::new(encoded.to_ascii_lowercase());
    bytes.zeroize();
    encoded.zeroize();
    Ok(key)
}

/// The two phases of a tunnel: the ends sign in and agree on keys in the
/// first, and the second makes the keys of its traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    First,
    Second,
}

/// What a word of a cipher suite stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Encryption,
    /// Encryption that checks its data too.
    Sealed,
    Integrity,
    /// The function the first phase derives keys with.
    Derivation,
    Exchange,
    /// A second key exchange beside the first one.
    Further,
}

/// The words of a cipher suite, as strongSwan writes them.
const PARTS: [(&str, Part); 29] = [
    ("aes128", Part::Encryption),
    ("aes192", Part::Encryption),
    ("aes256", Part::Encryption),
    ("aes128gcm16", Part::Sealed),
    ("aes192gcm16", Part::Sealed),
    ("aes256gcm16", Part::Sealed),
    ("chacha20poly1305", Part::Sealed),
    ("sha1", Part::Integrity),
    ("sha256", Part::Integrity),
    ("sha384", Part::Integrity),
    ("sha512", Part::Integrity),
    ("prfsha1", Part::Derivation),
    ("prfsha256", Part::Derivation),
    ("prfsha384", Part::Derivation),
    ("prfsha512", Part::Derivation),
    ("modp1024", Part::Exchange),
    ("modp1536", Part::Exchange),
    ("modp2048", Part::Exchange),
    ("modp3072", Part::Exchange),
    ("modp4096", Part::Exchange),
    ("modp6144", Part::Exchange),
    ("modp8192", Part::Exchange),
    ("ecp256", Part::Exchange),
    ("ecp384", Part::Exchange),
    ("ecp521", Part::Exchange),
    ("x25519", Part::Exchange),
    ("ke1_mlkem512", Part::Further),
    ("ke1_mlkem768", Part::Further),
    ("ke1_mlkem1024", Part::Further),
];

/// The cipher suites in `text`, checked, with a comma between two; empty for
/// ocpanel's own list.
fn suites_of(text: &str, phase: Phase) -> Result<String, String> {
    let (which, example) = match phase {
        Phase::First => ("the first phase", "aes256gcm16-prfsha384-ecp384"),
        Phase::Second => ("the second phase", "aes256gcm16-ecp384"),
    };
    let mut suites = Vec::new();
    for suite in lines(text) {
        let suite = suite.to_ascii_lowercase();
        let wrong = |why: &str| {
            Err(format!(
                "the ciphers of {which}: {suite} {why}; an example is {example}"
            ))
        };
        let mut has = Vec::new();
        for word in suite.split('-') {
            match PARTS.iter().find(|(known, _part)| *known == word) {
                Some((_word, part)) => has.push(*part),
                None => return wrong(&format!("has {word}, which ocpanel does not know")),
            }
        }
        let sealed = has.contains(&Part::Sealed);
        if sealed == has.contains(&Part::Encryption) {
            return wrong(match sealed {
                true => "mixes ciphers that check their data with ones that do not",
                false => "names no encryption",
            });
        }
        if sealed && has.contains(&Part::Integrity) {
            return wrong("needs no sha beside a cipher that checks its data itself");
        }
        if !sealed && !has.contains(&Part::Integrity) {
            return wrong("needs a sha256, sha384 or sha512");
        }
        match phase {
            Phase::First if !has.contains(&Part::Exchange) => {
                return wrong("names no key exchange, such as ecp384");
            }
            Phase::First if sealed && !has.contains(&Part::Derivation) => {
                return wrong("needs a prfsha256, prfsha384 or prfsha512");
            }
            Phase::Second if has.contains(&Part::Derivation) => {
                return wrong("has a prfsha, which the first phase alone uses");
            }
            Phase::First | Phase::Second => {}
        }
        if has.contains(&Part::Further) && !has.contains(&Part::Exchange) {
            return wrong("needs a key exchange before ke1, such as ecp384");
        }
        suites.push(suite);
    }
    Ok(suites.join(","))
}

/// The largest packet in `text`; [`MTU`] when it is empty.
fn mtu_of(text: &str) -> Result<u16, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(MTU);
    }
    let refused = |why: String| {
        Err(format!(
            "the largest packet is a number of bytes from {LEAST_MTU} to {MOST_MTU}, not \
             {text}{why}"
        ))
    };
    match text.parse::<u16>() {
        Ok(mtu) if (LEAST_MTU..=MOST_MTU).contains(&mtu) => Ok(mtu),
        Ok(_other) => refused(String::new()),
        Err(error) => refused(format!(": {error}")),
    }
}

/// This server's addresses in the tunnel, one of each family at most. A
/// network both ends' addresses are in overlaps nothing `context` has.
fn inside_of(text: &str, context: &Context<'_>) -> Result<Vec<Inside>, String> {
    let mut found: Vec<Inside> = Vec::new();
    for line in lines(text) {
        let inside = Inside::parse(line)
            .map_err(|error| format!("this server's address in the tunnel: {error}"))?;
        let address = inside.address;
        if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
            return Err(format!("this server cannot have {address} in the tunnel"));
        }
        if found
            .iter()
            .any(|other| other.address.is_ipv4() == address.is_ipv4())
        {
            return Err(
                "this server has at most one IPv4 and one IPv6 address in the tunnel".to_owned(),
            );
        }
        let network = inside.network()?;
        if Network::host(address) != network {
            extras::published_networks(&[&network.to_string()], context)
                .map_err(|error| format!("this server's address in the tunnel: {error}"))?;
        }
        found.push(inside);
    }
    Ok(found)
}

/// The CA certificate or certificates in `pem`, checked.
fn gateway_ca_of(pem: &str) -> Result<String, String> {
    let pem = pem.trim();
    if pem.is_empty() {
        return Err(
            "give the certificate of the CA that issued the gateway's certificate".to_owned(),
        );
    }
    kit::certificate_facts(pem)
        .map_err(|error| format!("the gateway's CA certificate: {error}"))?;
    Ok(format!("{pem}\n"))
}

/// A certificate ocpanel made for this server's end of a tunnel.
struct Made {
    certificate: String,
    key: Secret,
    ca: String,
}

/// `params` signed for ten years from `now`, as every certificate made here.
fn dated(mut params: CertificateParams, now: u64) -> Result<CertificateParams, String> {
    pki::dated(&mut params, now, CERTIFICATE_SECONDS)?;
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

/// A certificate for this server under the ID `id`, made at `now` with a CA
/// of its own. The CA's key is dropped once it signed, so the CA never issues
/// another certificate.
fn make_certificate(id: &str, now: u64) -> Result<Made, String> {
    let name = match id.parse::<IpAddr>() {
        Ok(address) => SanType::IpAddress(address),
        Err(_not_an_address) if id.contains('@') => SanType::Rfc822Name(
            Ia5String::try_from(id).map_err(|error| format!("this server's ID, {id}: {error}"))?,
        ),
        Err(_not_an_address) => match Host::parse(id) {
            Ok(_host) => SanType::DnsName(
                Ia5String::try_from(id)
                    .map_err(|error| format!("this server's ID, {id}: {error}"))?,
            ),
            Err(error) => {
                return Err(format!(
                    "a certificate for this server needs its ID to be an address, a host name \
                     or an e-mail address: {error}"
                ));
            }
        },
    };
    let failed = |error: rcgen::Error| format!("this server's certificate: {error}");
    let mark = BASE32_NOPAD
        .encode(&secret::random_bytes::<5>()?)
        .to_ascii_lowercase();
    let mut authority = dated(pki::params(Vec::new())?, now)?;
    authority
        .distinguished_name
        .push(DnType::CommonName, format!("ocpanel IPsec CA {mark}"));
    authority.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    authority.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let authority_key = pki::new_key(KeyType::P384)?;
    let ca = authority.self_signed(&authority_key).map_err(failed)?.pem();
    let issuer = Issuer::new(authority, authority_key);
    let mut own = dated(pki::params(Vec::new())?, now)?;
    own.distinguished_name
        .push(DnType::CommonName, id.chars().take(64).collect::<String>());
    own.subject_alt_names = vec![name];
    own.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let key = pki::new_key(KeyType::P384)?;
    Ok(Made {
        certificate: own.signed_by(&key, &issuer).map_err(failed)?.pem(),
        key: Secret::new(key.serialize_pem()),
        ca,
    })
}

/// How both ends sign in, from `form`; what `known` has stays where the form
/// leaves a field empty.
fn sign_in_of(
    form: &SignInForm,
    known: Option<&SignIn>,
    local_id: &str,
    now: u64,
) -> Result<SignIn, String> {
    let ca = |given: &str| match (given.trim(), known) {
        ("", Some(SignIn::Certificate { gateway_ca, .. })) => Ok(gateway_ca.clone()),
        (given, _known) => gateway_ca_of(given),
    };
    match form {
        SignInForm::Key => Ok(SignIn::Key),
        SignInForm::Made { gateway_ca } => {
            let gateway_ca = ca(gateway_ca)?;
            if let Some(SignIn::Certificate {
                certificate,
                key,
                made_by: Some(made_by),
                ..
            }) = known
                && names(certificate, local_id)?
            {
                return Ok(SignIn::Certificate {
                    certificate: certificate.clone(),
                    key: key.clone(),
                    made_by: Some(made_by.clone()),
                    gateway_ca,
                });
            }
            if local_id.is_empty() {
                return Err(
                    "give this server's ID, which its certificate names, such as its public \
                     host name"
                        .to_owned(),
                );
            }
            let made = make_certificate(local_id, now)?;
            Ok(SignIn::Certificate {
                certificate: made.certificate,
                key: made.key,
                made_by: Some(made.ca),
                gateway_ca,
            })
        }
        SignInForm::Given {
            certificate,
            key,
            gateway_ca,
        } => {
            let gateway_ca = ca(gateway_ca)?;
            let given = key.as_ref().filter(|key| !key.expose().trim().is_empty());
            let (certificate, key) = match (certificate.trim(), given, known) {
                (
                    "",
                    None,
                    Some(SignIn::Certificate {
                        certificate,
                        key,
                        made_by: None,
                        ..
                    }),
                ) => (certificate.clone(), key.clone()),
                ("", _, _known) | (_, None, _known) => {
                    return Err(
                        "give this server's certificate and its key, both in PEM".to_owned()
                    );
                }
                (certificate, Some(key), _known) => {
                    let key = Secret::new(format!("{}\n", key.expose().trim()));
                    (format!("{certificate}\n"), key)
                }
            };
            tls::check_pair(&certificate, key.expose())
                .map_err(|error| format!("this server's certificate: {error}"))?;
            Ok(SignIn::Certificate {
                certificate,
                key,
                made_by: None,
                gateway_ca,
            })
        }
    }
}

/// Whether the certificate `pem` is one for the ID `id`.
fn names(pem: &str, id: &str) -> Result<bool, String> {
    let facts = kit::certificate_facts(pem)?;
    Ok(facts.names.iter().any(|name| name == id) || (id.contains('@') && facts.subject == id))
}

/// Checks what does not depend on the other tunnels or the server's networks:
/// a tunnel has one gateway or two, each with what it needs to sign in.
fn check(tunnel: &Tunnel) -> Result<(), String> {
    name_of(&tunnel.name)?;
    id_of(&tunnel.local_id, "this server's")?;
    suites_of(&tunnel.ike, Phase::First)?;
    suites_of(&tunnel.esp, Phase::Second)?;
    mtu_of(&tunnel.mtu.to_string())?;
    if tunnel.networks.is_empty() {
        return Err("give at least one network behind the gateway".to_owned());
    }
    if !matches!(tunnel.gateways.len(), 1 | 2) {
        return Err("a tunnel has one gateway address, or two".to_owned());
    }
    for gateway in &tunnel.gateways {
        address_of(&gateway.address)?;
        id_of(&gateway.id, "the gateway's")?;
        if gateway.address.is_empty() {
            if !tunnel.gateway_starts {
                return Err(
                    "give the gateway's address, or have the gateway start the tunnel".to_owned(),
                );
            }
            if gateway.id.is_empty() {
                return Err(
                    "a gateway that connects from any address needs an ID, which tells it from \
                     others"
                        .to_owned(),
                );
            }
        }
        if let Ok::<IpAddr, _>(address) = gateway.address.parse()
            && let Some(network) = tunnel
                .networks
                .iter()
                .find(|network| network.contains(address))
        {
            return Err(format!(
                "the gateway's address {address} is in {network}, which is sent through the \
                 tunnel; give the address it has outside of the tunnel"
            ));
        }
        match (&tunnel.sign_in, &gateway.key) {
            (SignIn::Key, Some(key)) => key_of(key).map(|_key| ())?,
            (SignIn::Key, None) => return Err("a gateway needs a pre-shared key".to_owned()),
            (SignIn::Certificate { .. }, _key) => {}
        }
    }
    if let [first, second] = tunnel.gateways.as_slice()
        && first.address == second.address
    {
        return Err("the second address is the first one again".to_owned());
    }
    if tunnel.sign_in != SignIn::Key && !tunnel.maker.has_certificates() {
        return Err(format!(
            "{} signs in with a pre-shared key only",
            tunnel.maker.label()
        ));
    }
    if let SignIn::Certificate {
        certificate,
        key,
        gateway_ca,
        ..
    } = &tunnel.sign_in
    {
        tls::check_pair(certificate, key.expose())
            .map_err(|error| format!("this server's certificate: {error}"))?;
        gateway_ca_of(gateway_ca)?;
    }
    Ok(())
}

/// A tunnel as a form describes it, not kept yet, and the pre-shared keys
/// ocpanel made for its gateways, in their order.
#[derive(Debug)]
pub struct Draft {
    pub tunnel: Tunnel,
    pub made: Vec<Option<Secret>>,
}

/// What the file contains.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    #[serde(default)]
    tunnels: Vec<Tunnel>,
    /// The ID the next tunnel gets, so that none is used twice.
    #[serde(default)]
    next: u32,
}

/// The tunnels.
#[derive(Debug)]
pub struct Tunnels {
    path: PathBuf,
    saved: Saved,
}

impl Tunnels {
    /// Reads the file at `path`; a missing file means no tunnel. A file with
    /// a tunnel the panel would not save is refused, never repaired.
    pub fn open(path: &Path) -> Result<Tunnels, String> {
        let saved: Saved = match fs::read(path) {
            Ok(mut bytes) => {
                let saved = serde_json::from_slice(&bytes);
                bytes.zeroize();
                saved.map_err(|error| format!("{}: {error}", path.display()))?
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Saved::default(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let mut tunnels = Tunnels {
            path: path.to_owned(),
            saved: Saved {
                tunnels: Vec::with_capacity(saved.tunnels.len()),
                next: saved.next,
            },
        };
        for tunnel in saved.tunnels {
            let known = tunnels.get(tunnel.id).is_some() || !(1..=MAX_ID).contains(&tunnel.id);
            let checked = match known {
                true => Err(format!("the ID {} cannot be a tunnel's", tunnel.id)),
                false => check(&tunnel).and_then(|()| tunnels.unlike(&tunnel)),
            };
            checked.map_err(|error| format!("{}: {}: {error}", path.display(), tunnel.name))?;
            tunnels.saved.tunnels.push(tunnel);
        }
        Ok(tunnels)
    }

    /// Reads the file again, as after failover replaced it with the
    /// primary's.
    pub fn reload(&mut self) -> Result<(), String> {
        *self = Tunnels::open(&self.path)?;
        Ok(())
    }

    /// Saves `changed`, and keeps it once it is written.
    fn save(&mut self, changed: Saved) -> Result<(), String> {
        let mut json = serde_json::to_vec_pretty(&changed)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        let written = files::write_private(&self.path, &json);
        json.zeroize();
        written?;
        self.saved = changed;
        Ok(())
    }

    /// The tunnels, oldest first.
    pub fn list(&self) -> &[Tunnel] {
        &self.saved.tunnels
    }

    /// The tunnel `id`.
    pub fn get(&self, id: u32) -> Option<&Tunnel> {
        self.saved.tunnels.iter().find(|tunnel| tunnel.id == id)
    }

    /// The networks behind every tunnel but `except`, each with whose it is,
    /// as "which is behind the IPsec tunnel Office".
    pub fn published(&self, except: Option<u32>) -> Vec<(String, Network)> {
        self.saved
            .tunnels
            .iter()
            .filter(|tunnel| Some(tunnel.id) != except)
            .flat_map(|tunnel| {
                tunnel.networks.iter().map(|network| {
                    let whose = format!("which is behind the IPsec tunnel {}", tunnel.name);
                    (whose, *network)
                })
            })
            .collect()
    }

    /// Checks that no other tunnel has the name of `tunnel` or connects to a
    /// gateway of it with the same IDs, which a sign-in could not tell apart.
    fn unlike(&self, tunnel: &Tunnel) -> Result<(), String> {
        let name = tunnel.name.to_lowercase();
        for other in &self.saved.tunnels {
            if other.id == tunnel.id {
                continue;
            }
            if other.name.to_lowercase() == name {
                return Err(format!("there is a tunnel named {} already", other.name));
            }
            let same = tunnel.gateways.iter().find(|gateway| {
                tunnel.local_id == other.local_id
                    && other
                        .gateways
                        .iter()
                        .any(|known| known.signs_in_as() == gateway.signs_in_as())
            });
            if let Some(same) = same {
                return Err(format!(
                    "{} connects to {} with the same IDs already; give this tunnel other IDs at \
                     both ends",
                    other.name,
                    same.signs_in_as()
                ));
            }
        }
        Ok(())
    }

    /// The tunnel `form` describes, checked but not kept yet: a new one of
    /// `by` at `now`, or tunnel `id` as the form changes it; none when there
    /// is no tunnel `id`. `context` has the networks the server and others
    /// use, those of the other tunnels included.
    pub fn draft(
        &self,
        form: &Form,
        id: Option<u32>,
        context: &Context<'_>,
        by: &str,
        now: u64,
    ) -> Result<Option<Draft>, String> {
        let known = match id {
            Some(id) => match self.get(id) {
                Some(known) => Some(known),
                None => return Ok(None),
            },
            None => None,
        };
        let networks = extras::published_networks(&lines(&form.networks), context)?;
        let local_id = id_of(&form.local_id, "this server's")?;
        let mut gateways = Vec::new();
        let mut made = Vec::new();
        for (place, given) in [&form.first, &form.second].into_iter().enumerate() {
            let address = address_of(&given.address)?;
            if place > 0 && address.is_empty() {
                continue;
            }
            let saved = known.and_then(|known| known.gateways.get(place));
            let typed = given
                .key
                .as_ref()
                .filter(|key| !key.expose().trim().is_empty());
            let (key, new) = match (&form.sign_in, typed, saved.and_then(|one| one.key.clone())) {
                (SignInForm::Key, Some(typed), _saved) => (Some(key_of(typed)?), None),
                (SignInForm::Key, None, Some(saved)) => (Some(saved), None),
                (SignInForm::Key, None, None) => {
                    let key = new_key()?;
                    (Some(key.clone()), Some(key))
                }
                (SignInForm::Made { .. } | SignInForm::Given { .. }, _typed, _saved) => {
                    (None, None)
                }
            };
            gateways.push(Gateway {
                address,
                id: id_of(&given.id, "the gateway's")?,
                key,
            });
            made.push(new);
        }
        let here = lines(&form.here)
            .into_iter()
            .map(Network::parse)
            .collect::<Result<Vec<Network>, String>>()
            .map_err(|error| format!("the networks here: {error}"))?;
        let (id, on, by, added) = match known {
            Some(known) => (known.id, known.on, known.by.clone(), known.added),
            None => (0, true, by.to_owned(), now),
        };
        let tunnel = Tunnel {
            id,
            name: name_of(&form.name)?,
            maker: form.maker,
            on,
            gateways,
            networks,
            egress: form.egress,
            sign_in: sign_in_of(
                &form.sign_in,
                known.map(|known| &known.sign_in),
                &local_id,
                now,
            )?,
            local_id,
            gateway_starts: form.gateway_starts,
            here,
            named: form.named,
            inside: inside_of(&form.inside, context)?,
            ike: suites_of(&form.ike, Phase::First)?,
            esp: suites_of(&form.esp, Phase::Second)?,
            mtu: mtu_of(&form.mtu)?,
            by,
            added,
        };
        check(&tunnel)?;
        self.unlike(&tunnel)?;
        Ok(Some(Draft { tunnel, made }))
    }

    /// Keeps `tunnel`: a new one under the next ID, a changed one in place of
    /// the tunnel of its ID. Returns that tunnel as it was, when there was
    /// one, and the tunnel kept.
    pub fn put(&mut self, mut tunnel: Tunnel) -> Result<(Option<Tunnel>, Tunnel), String> {
        self.unlike(&tunnel)?;
        let mut changed = self.saved.clone();
        if tunnel.id != 0 {
            let place = changed
                .tunnels
                .iter_mut()
                .find(|known| known.id == tunnel.id);
            let Some(place) = place else {
                return Err(format!("{} was removed meanwhile", tunnel.name));
            };
            let before = std::mem::replace(place, tunnel.clone());
            self.save(changed)?;
            return Ok((Some(before), tunnel));
        }
        let last = changed.tunnels.iter().map(|known| known.id).max();
        tunnel.id = last
            .into_iter()
            .chain([changed.next.saturating_sub(1)])
            .max()
            .and_then(|last| last.checked_add(1))
            .filter(|next| *next <= MAX_ID)
            .ok_or_else(|| "no tunnel ID is left".to_owned())?;
        changed.next = tunnel.id.saturating_add(1);
        changed.tunnels.push(tunnel.clone());
        self.save(changed)?;
        Ok((None, tunnel))
    }

    /// Puts `tunnel` back as it was before it was removed or changed.
    pub fn restore(&mut self, tunnel: Tunnel) -> Result<(), String> {
        let mut changed = self.saved.clone();
        changed.tunnels.retain(|known| known.id != tunnel.id);
        changed.tunnels.push(tunnel);
        changed.tunnels.sort_by_key(|known| known.id);
        self.save(changed)
    }

    /// Removes tunnel `id` with its keys, and returns it; none when there is
    /// no such tunnel.
    pub fn remove(&mut self, id: u32) -> Result<Option<Tunnel>, String> {
        let mut changed = self.saved.clone();
        let place = changed.tunnels.iter().position(|known| known.id == id);
        let Some(place) = place else {
            return Ok(None);
        };
        let removed = changed.tunnels.remove(place);
        self.save(changed)?;
        Ok(Some(removed))
    }
}

/// The ciphers of one phase of a tunnel that is up: the encryption in words,
/// and the key exchange with how it stands against a quantum computer; none
/// for keys that were derived from the first phase's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suite {
    pub cipher: String,
    pub exchange: Option<Graded>,
}

/// A tunnel that is up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connected {
    /// When both ends signed in, in Unix seconds.
    pub since: u64,
    /// Which of the gateway's addresses is in use, by its place.
    pub gateway: usize,
    /// The addresses of both ends outside of the tunnel, and the IDs they
    /// signed in as.
    pub here: String,
    pub there: String,
    pub local_id: String,
    pub remote_id: String,
    /// Whether a device between the two ends changes the address of one.
    pub translated: bool,
    pub first: Suite,
    pub second: Suite,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// How a tunnel stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "is", rename_all = "snake_case", deny_unknown_fields)]
pub enum State {
    /// An admin turned it off.
    Off,
    /// The cluster's primary has it, and this server is a replica.
    Elsewhere,
    /// Both ends are connected.
    Up(Box<Connected>),
    /// They are not, since when it was seen, and why, once that is known.
    Down { since: u64, why: Option<String> },
}

/// The networks and the choices the tests' tunnels are checked with.
#[cfg(test)]
pub mod samples {
    use super::*;

    pub fn net(text: &str) -> Network {
        Network::parse(text).unwrap()
    }

    /// A form for a tunnel to a gateway at `address` with `networks` behind
    /// it.
    pub fn form(name: &str, address: &str, networks: &str) -> Form {
        Form {
            name: name.to_owned(),
            maker: Maker::Fortigate,
            first: GatewayForm {
                address: address.to_owned(),
                ..GatewayForm::default()
            },
            networks: networks.to_owned(),
            ..Form::default()
        }
    }

    /// The certificate of a CA a gateway may have, in PEM.
    pub fn ca() -> String {
        make_certificate("fw.example.com", 1_800_000_000)
            .unwrap()
            .ca
    }

    /// The networks of a server whose pool is 192.168.255.0/24.
    pub fn context<'a>(pool: &'a Network, published: &'a [(String, Network)]) -> Context<'a> {
        Context {
            pool: Some(pool),
            pool6: None,
            group_pools: &[],
            published,
            local: &[],
        }
    }

    /// The tunnel `form` describes, under the ID `id`.
    pub fn tunnel(id: u32, form: &Form) -> Tunnel {
        let dir = crate::testdir::TestDir::new();
        let tunnels = Tunnels::open(&dir.path().join(FILE)).unwrap();
        let pool = net("192.168.255.0/24");
        let context = context(&pool, &[]);
        let draft = tunnels.draft(form, None, &context, "alex", 100);
        let mut tunnel = draft.unwrap().unwrap().tunnel;
        tunnel.id = id;
        tunnel
    }
}

#[cfg(test)]
mod tests {
    use super::samples::{context, form, net};
    use super::*;
    use crate::testdir::TestDir;

    /// Drafts on an empty list, with the VPN's pool as the only network in
    /// use.
    fn draft(form: &Form) -> Result<Draft, String> {
        let dir = TestDir::new();
        let tunnels = Tunnels::open(&dir.path().join(FILE)).unwrap();
        let pool = net("192.168.255.0/24");
        let drafted = tunnels.draft(form, None, &context(&pool, &[]), "alex", 100)?;
        Ok(drafted.unwrap())
    }

    #[test]
    fn a_tunnel_is_kept_with_a_key_that_was_made_for_it() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut tunnels = Tunnels::open(&path).unwrap();
        let pool = net("192.168.255.0/24");
        let form = form(" Office ", " FW.Example.COM ", "10.1.0.0/16\n10.2.0.0/16");
        let drafted = tunnels
            .draft(&form, None, &context(&pool, &[]), "alex", 100)
            .unwrap()
            .unwrap();
        let [Some(made)] = drafted.made.as_slice() else {
            panic!("no key was made: {:?}", drafted.made);
        };
        assert_eq!(made.expose().len(), 40);
        assert!(!made.expose().starts_with('0'));
        let (before, kept) = tunnels.put(drafted.tunnel).unwrap();
        assert_eq!(before, None);
        assert_eq!((kept.id, kept.name.as_str(), kept.on), (1, "Office", true));
        assert_eq!(kept.gateways[0].address, "fw.example.com");
        assert_eq!(kept.gateways[0].key.as_ref(), Some(made));
        assert_eq!(kept.gateways[0].signs_in_as(), "fw.example.com");
        assert_eq!(kept.networks, [net("10.1.0.0/16"), net("10.2.0.0/16")]);
        assert_eq!((kept.mtu, kept.interface().as_str()), (1390, "vpnsite1"));
        assert_eq!(kept.mark(), 0x4f43_0001);
        assert!(!kept.has_ipv6() && !kept.has_weak_key());
        assert_eq!(Tunnels::open(&path).unwrap().list(), [kept]);
        assert_eq!(
            tunnels.published(None)[1],
            (
                "which is behind the IPsec tunnel Office".to_owned(),
                net("10.2.0.0/16")
            )
        );
        assert!(tunnels.published(Some(1)).is_empty());
    }

    #[test]
    fn a_change_keeps_the_key_unless_one_is_typed() {
        let dir = TestDir::new();
        let mut tunnels = Tunnels::open(&dir.path().join(FILE)).unwrap();
        let pool = net("192.168.255.0/24");
        let context = context(&pool, &[]);
        let mut form = form("Office", "203.0.113.5", "10.1.0.0/16");
        form.first.key = Some(Secret::new("typed-key-1".to_owned()));
        let first = tunnels
            .draft(&form, None, &context, "alex", 100)
            .unwrap()
            .unwrap();
        assert_eq!(first.made, [None]);
        let (_none, kept) = tunnels.put(first.tunnel).unwrap();
        assert!(kept.has_weak_key());
        form.first.key = None;
        form.first.address = "203.0.113.6".to_owned();
        form.second.address = "203.0.113.7".to_owned();
        let changed = tunnels
            .draft(&form, Some(1), &context, "sam", 200)
            .unwrap()
            .unwrap();
        assert!(matches!(changed.made.as_slice(), [None, Some(_)]));
        let (before, kept) = tunnels.put(changed.tunnel).unwrap();
        assert_eq!(before.unwrap().gateways.len(), 1);
        assert_eq!((kept.by.as_str(), kept.added), ("alex", 100));
        let keys: Vec<&str> = kept
            .gateways
            .iter()
            .map(|gateway| gateway.key.as_ref().unwrap().expose())
            .collect();
        assert_eq!(keys[0], "typed-key-1");
        assert_eq!(keys[1].len(), 40);
        assert!(
            tunnels
                .draft(&form, Some(9), &context, "sam", 200)
                .unwrap()
                .is_none()
        );
        assert_eq!(tunnels.remove(1).unwrap().unwrap().name, "Office");
        assert_eq!(tunnels.remove(1).unwrap(), None);
        let again = tunnels
            .draft(&form, None, &context, "sam", 300)
            .unwrap()
            .unwrap();
        assert_eq!(tunnels.put(again.tunnel).unwrap().1.id, 2);
    }

    #[test]
    fn forms_that_cannot_work_are_refused_with_the_reason() {
        let base = || form("Office", "203.0.113.5", "10.1.0.0/16");
        type Change = fn(&mut Form);
        let cases: [(Change, &str); 31] = [
            (|form| form.name = " ".to_owned(), "a name"),
            (|form| form.name = "a\nb".to_owned(), "no line breaks"),
            (|form| form.name = "n".repeat(65), "at most 64"),
            (|form| form.networks = String::new(), "at least one network"),
            (
                |form| form.networks = "10.1.0.0".to_owned(),
                "needs a prefix",
            ),
            (
                |form| form.networks = "192.168.0.0/16".to_owned(),
                "VPN's own pool",
            ),
            (|form| form.networks = "0.0.0.0/0".to_owned(), "own pool"),
            (
                |form| form.networks = "203.0.113.0/24".to_owned(),
                "outside of the tunnel",
            ),
            (
                |form| form.first.address = String::new(),
                "gateway's address",
            ),
            (
                |form| form.first.address = "bad host".to_owned(),
                "host name",
            ),
            (
                |form| form.first.address = "127.0.0.1".to_owned(),
                "cannot be",
            ),
            (
                |form| form.first.address = "0.0.0.0".to_owned(),
                "cannot be",
            ),
            (
                |form| form.first.address = "ff02::1".to_owned(),
                "cannot be",
            ),
            (
                |form| form.second.address = "203.0.113.5".to_owned(),
                "first one again",
            ),
            (|form| form.first.id = "*".to_owned(), "is a pattern"),
            (|form| form.first.id = "%any".to_owned(), "is a pattern"),
            (|form| form.first.id = "CN=*".to_owned(), "is a pattern"),
            (
                |form| form.first.id = "asn1dn:^.*CN=fw.*$".to_owned(),
                "is a pattern",
            ),
            (|form| form.first.id = "0.0.0.0".to_owned(), "every address"),
            (
                |form| form.first.id = "ipv4:0.0.0.0".to_owned(),
                "every address",
            ),
            (|form| form.first.id = "::".to_owned(), "every address"),
            (|form| form.first.id = "10.0.0.0/8".to_owned(), "a network"),
            (
                |form| form.first.id = "10.0.0.1-10.0.0.9".to_owned(),
                "a range",
            ),
            (
                |form| form.first.id = "ipv4net:10.0.0.0".to_owned(),
                "no kind of ID",
            ),
            (|form| form.local_id = "a\u{7}".to_owned(), "one line"),
            (
                |form| form.first.key = Some(Secret::new("short".to_owned())),
                "8 to 128",
            ),
            (
                |form| form.first.key = Some(Secret::new("two words here".to_owned())),
                "no spaces",
            ),
            (|form| form.mtu = "900".to_owned(), "1280 to 1500"),
            (|form| form.mtu = "big".to_owned(), "not big"),
            (
                |form| form.inside = "192.168.255.7/24".to_owned(),
                "VPN's own pool",
            ),
            (
                |form| form.inside = "169.254.1.2/30, 169.254.1.6/30".to_owned(),
                "at most one IPv4",
            ),
        ];
        for (change, reason) in cases {
            let mut form = base();
            change(&mut form);
            let error = draft(&form).unwrap_err();
            assert!(error.contains(reason), "{reason}: {error}");
        }
        let mut anywhere = base();
        anywhere.first.address = String::new();
        anywhere.gateway_starts = true;
        let error = draft(&anywhere).unwrap_err();
        assert!(error.contains("needs an ID"), "{error}");
        anywhere.first.id = "branch.example.com".to_owned();
        assert!(draft(&anywhere).is_ok());
    }

    #[test]
    fn ids_name_one_end_in_every_form_a_gateway_uses() {
        for id in [
            "203.0.113.5",
            "2001:db8::5",
            "fw-1.example.com",
            "branch-7",
            "sam@example.com",
            "keyid:branch-7",
            "ipv4:203.0.113.5",
            "C=US, O=Example, CN=fw1",
        ] {
            assert_eq!(id_of(id, "the gateway's"), Ok(id.to_owned()));
        }
    }

    #[test]
    fn two_tunnels_differ_in_name_and_in_ids() {
        let dir = TestDir::new();
        let mut tunnels = Tunnels::open(&dir.path().join(FILE)).unwrap();
        let pool = net("192.168.255.0/24");
        let context = context(&pool, &[]);
        let office = form("Office", "203.0.113.5", "10.1.0.0/16");
        let draft = tunnels.draft(&office, None, &context, "alex", 100);
        tunnels.put(draft.unwrap().unwrap().tunnel).unwrap();
        let mut other = form("office", "203.0.113.9", "10.2.0.0/16");
        let error = tunnels
            .draft(&other, None, &context, "alex", 100)
            .unwrap_err();
        assert!(error.contains("named Office already"), "{error}");
        other.name = "Branch".to_owned();
        other.second.address = "203.0.113.5".to_owned();
        let error = tunnels
            .draft(&other, None, &context, "alex", 100)
            .unwrap_err();
        assert!(
            error.starts_with("Office connects to 203.0.113.5 with the same IDs"),
            "{error}"
        );
        other.local_id = "branch.example.com".to_owned();
        assert!(tunnels.draft(&other, None, &context, "alex", 100).is_ok());
    }

    #[test]
    fn cipher_suites_are_checked_word_by_word() {
        for (text, kept) in [
            ("", ""),
            (
                "AES256GCM16-prfsha384-ecp384-ke1_mlkem768\naes256-sha256-modp2048",
                "aes256gcm16-prfsha384-ecp384-ke1_mlkem768,aes256-sha256-modp2048",
            ),
        ] {
            assert_eq!(suites_of(text, Phase::First), Ok(kept.to_owned()));
        }
        assert_eq!(
            suites_of("aes256gcm16, aes128-sha1-modp1024", Phase::Second),
            Ok("aes256gcm16,aes128-sha1-modp1024".to_owned())
        );
        for (text, phase, reason) in [
            ("aes-256", Phase::First, "has aes, which"),
            ("3des-sha256-modp2048", Phase::First, "has 3des"),
            ("sha256-modp2048", Phase::First, "no encryption"),
            ("aes256-aes256gcm16-ecp384", Phase::First, "mixes"),
            ("aes256gcm16-sha384-ecp384", Phase::First, "needs no sha"),
            ("aes256gcm16-ecp384", Phase::First, "needs a prfsha256"),
            ("aes256-ecp384", Phase::First, "needs a sha256"),
            ("aes256-sha256", Phase::First, "no key exchange"),
            ("aes256gcm16-prfsha384", Phase::Second, "first phase alone"),
            ("aes256gcm16-ke1_mlkem768", Phase::Second, "before ke1"),
        ] {
            let error = suites_of(text, phase).unwrap_err();
            assert!(error.contains(reason), "{text}: {error}");
        }
    }

    #[test]
    fn a_made_certificate_names_the_id_and_stays_until_that_changes() {
        let dir = TestDir::new();
        let mut tunnels = Tunnels::open(&dir.path().join(FILE)).unwrap();
        let pool = net("192.168.255.0/24");
        let context = context(&pool, &[]);
        let gateway_ca = make_certificate("fw.example.com", 1_800_000_000)
            .unwrap()
            .ca;
        let mut form = form("Office", "203.0.113.5", "10.1.0.0/16");
        form.sign_in = SignInForm::Made {
            gateway_ca: gateway_ca.clone(),
        };
        let error = tunnels
            .draft(&form, None, &context, "alex", 1_800_000_000)
            .unwrap_err();
        assert!(error.contains("give this server's ID"), "{error}");
        form.local_id = "keyid:here".to_owned();
        let error = tunnels
            .draft(&form, None, &context, "alex", 1_800_000_000)
            .unwrap_err();
        assert!(error.contains("a host name or an e-mail"), "{error}");
        form.local_id = "vpn.example.com".to_owned();
        let drafted = tunnels
            .draft(&form, None, &context, "alex", 1_800_000_000)
            .unwrap()
            .unwrap();
        assert_eq!(drafted.made, [None]);
        assert_eq!(drafted.tunnel.gateways[0].key, None);
        let (_none, kept) = tunnels.put(drafted.tunnel).unwrap();
        let certificate_of = |tunnel: &Tunnel| match &tunnel.sign_in {
            SignIn::Certificate {
                certificate,
                made_by: Some(ca),
                ..
            } => (certificate.clone(), ca.clone()),
            other => panic!("no certificate was made: {other:?}"),
        };
        let (certificate, ca) = certificate_of(&kept);
        let facts = kit::certificate_facts(&certificate).unwrap();
        assert_eq!(facts.names, ["vpn.example.com"]);
        assert_eq!(facts.key.label, "P-384");
        assert_eq!(facts.issuer, kit::certificate_facts(&ca).unwrap().subject);
        assert_eq!(
            (facts.not_after - facts.not_before) / 86_400,
            10 * 365,
            "{facts:?}"
        );
        form.sign_in = SignInForm::Made {
            gateway_ca: String::new(),
        };
        let same = tunnels
            .draft(&form, Some(1), &context, "alex", 1_800_000_100)
            .unwrap()
            .unwrap();
        assert_eq!(same.tunnel.sign_in, kept.sign_in);
        form.local_id = "203.0.113.10".to_owned();
        let new = tunnels
            .draft(&form, Some(1), &context, "alex", 1_800_000_100)
            .unwrap()
            .unwrap();
        let (certificate, other_ca) = certificate_of(&new.tunnel);
        assert_ne!(other_ca, ca);
        let facts = kit::certificate_facts(&certificate).unwrap();
        assert_eq!(facts.names, ["203.0.113.10"]);
    }

    #[test]
    fn a_given_certificate_needs_its_own_key() {
        let made = make_certificate("vpn.example.com", 1_800_000_000).unwrap();
        let other = make_certificate("vpn.example.com", 1_800_000_000).unwrap();
        let mut form = form("Office", "203.0.113.5", "10.1.0.0/16");
        let given = |certificate: &str, key: Option<&Secret>, gateway_ca: &str| SignInForm::Given {
            certificate: certificate.to_owned(),
            key: key.cloned(),
            gateway_ca: gateway_ca.to_owned(),
        };
        for (sign_in, reason) in [
            (given("", None, &other.ca), "both in PEM"),
            (given(&made.certificate, None, &other.ca), "both in PEM"),
            (given("", Some(&made.key), &other.ca), "both in PEM"),
            (
                given(&made.certificate, Some(&other.key), &other.ca),
                "do not form a usable pair",
            ),
            (
                given(&made.certificate, Some(&made.key), ""),
                "issued the gateway's certificate",
            ),
            (
                given(&made.certificate, Some(&made.key), "text"),
                "gateway's CA certificate",
            ),
        ] {
            form.sign_in = sign_in;
            let error = draft(&form).unwrap_err();
            assert!(error.contains(reason), "{reason}: {error}");
        }
        form.sign_in = given(&made.certificate, Some(&made.key), &other.ca);
        let dir = TestDir::new();
        let mut tunnels = Tunnels::open(&dir.path().join(FILE)).unwrap();
        let pool = net("192.168.255.0/24");
        let context = context(&pool, &[]);
        let drafted = tunnels.draft(&form, None, &context, "alex", 100);
        let (_none, kept) = tunnels.put(drafted.unwrap().unwrap().tunnel).unwrap();
        form.sign_in = given("", None, "");
        let again = tunnels.draft(&form, Some(1), &context, "alex", 200);
        assert_eq!(again.unwrap().unwrap().tunnel, kept);
    }

    #[test]
    fn makers_whose_gateways_have_no_certificates_are_refused_them() {
        for maker in Maker::ALL {
            let mut form = form("Office", "203.0.113.5", "10.1.0.0/16");
            form.maker = maker;
            form.local_id = "vpn.example.com".to_owned();
            form.sign_in = SignInForm::Made {
                gateway_ca: samples::ca(),
            };
            let refused = matches!(maker, Maker::Unifi | Maker::Google);
            assert_eq!(draft(&form).is_err(), refused, "{maker:?}");
        }
    }

    #[test]
    fn a_damaged_file_is_an_error_that_names_the_tunnel() {
        let dir = TestDir::new();
        let path = dir.path().join(FILE);
        let mut tunnels = Tunnels::open(&path).unwrap();
        let pool = net("192.168.255.0/24");
        let drafted = tunnels.draft(
            &form("Office", "203.0.113.5", "10.1.0.0/16"),
            None,
            &context(&pool, &[]),
            "alex",
            100,
        );
        tunnels.put(drafted.unwrap().unwrap().tunnel).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        for (from, to, reason) in [
            ("\"mtu\": 1390", "\"mtu\": 9000", "Office: the largest"),
            ("\"id\": 1", "\"id\": 70000", "cannot be a tunnel's"),
            ("10.1.0.0/16", "10.1.0.0/99", "longer than 32"),
            ("\"egress\"", "\"extra\"", "unknown field"),
        ] {
            fs::write(&path, text.replace(from, to)).unwrap();
            let error = Tunnels::open(&path).unwrap_err();
            assert!(error.contains(reason), "{reason}: {error}");
            assert!(tunnels.reload().is_err());
        }
        fs::write(&path, &text).unwrap();
        tunnels.reload().unwrap();
        assert_eq!(tunnels.list().len(), 1);
    }

    #[test]
    fn interfaces_of_tunnels_are_told_from_the_clients() {
        assert_eq!(number_of("vpnsite12"), Some("12"));
        for other in ["vpns0", "vpnsite", "vpnsite1x", "eth0"] {
            assert_eq!(number_of(other), None);
        }
    }
}
