//! Keys and certificates ocpanel makes itself, with rcgen on aws-lc-rs: new
//! keys of each [`KeyType`], keys read back from PEM to sign with,
//! certificate settings with no end, and certificate signing requests
//! checked before a CA signs one.

use aws_lc_rs::error::Unspecified;
use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
    PqdsaSigningAlgorithm,
};
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PublicKeyData, RsaKeySize, SerialNumber,
    SignatureAlgorithm, SigningKey,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateSigningRequestDer, InvalidSignature, PrivateKeyDer, alg_id,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::config::KeyType;
use crate::der::{BIT_STRING, INTEGER, OBJECT_IDENTIFIER, SEQUENCE, element};

/// rcgen's algorithm for keys of kind `kind`: SHA-384 with P-384 and RSA,
/// SHA-512 with P-521.
fn algorithm(kind: KeyType) -> &'static SignatureAlgorithm {
    match kind {
        KeyType::P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        KeyType::P384 => &rcgen::PKCS_ECDSA_P384_SHA384,
        KeyType::P521 => &rcgen::PKCS_ECDSA_P521_SHA512,
        KeyType::Rsa3072 | KeyType::Rsa4096 => &rcgen::PKCS_RSA_SHA384,
        KeyType::MlDsa44 => &rcgen::PKCS_ML_DSA_44,
        KeyType::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
        KeyType::MlDsa87 => &rcgen::PKCS_ML_DSA_87,
    }
}

/// A new key of kind `kind`.
pub fn new_key(kind: KeyType) -> Result<KeyPair, String> {
    let made = match kind {
        KeyType::Rsa3072 => KeyPair::generate_rsa_for(algorithm(kind), RsaKeySize::_3072),
        KeyType::Rsa4096 => KeyPair::generate_rsa_for(algorithm(kind), RsaKeySize::_4096),
        KeyType::P256
        | KeyType::P384
        | KeyType::P521
        | KeyType::MlDsa44
        | KeyType::MlDsa65
        | KeyType::MlDsa87 => KeyPair::generate_for(algorithm(kind)),
    };
    made.map_err(|error| format!("a new {} key could not be made: {error}", kind.label()))
}

/// An ML-DSA parameter set: its kind, its identifier in a key, and its
/// algorithms for aws-lc-rs and rcgen.
struct MlDsaSet {
    kind: KeyType,
    identifier: AlgorithmIdentifier,
    signing: &'static PqdsaSigningAlgorithm,
    algorithm: &'static SignatureAlgorithm,
}

fn ml_dsa_sets() -> [MlDsaSet; 3] {
    [
        MlDsaSet {
            kind: KeyType::MlDsa44,
            identifier: alg_id::ML_DSA_44,
            signing: &ML_DSA_44_SIGNING,
            algorithm: &rcgen::PKCS_ML_DSA_44,
        },
        MlDsaSet {
            kind: KeyType::MlDsa65,
            identifier: alg_id::ML_DSA_65,
            signing: &ML_DSA_65_SIGNING,
            algorithm: &rcgen::PKCS_ML_DSA_65,
        },
        MlDsaSet {
            kind: KeyType::MlDsa87,
            identifier: alg_id::ML_DSA_87,
            signing: &ML_DSA_87_SIGNING,
            algorithm: &rcgen::PKCS_ML_DSA_87,
        },
    ]
}

/// The ML-DSA parameter set of the PKCS #8 key `pkcs8`, when it is an
/// ML-DSA key.
fn ml_dsa_set_of(pkcs8: &[u8]) -> Option<MlDsaSet> {
    let (SEQUENCE, fields, _all, _rest) = element(pkcs8)? else {
        return None;
    };
    let (INTEGER, _version, _all, after_version) = element(fields)? else {
        return None;
    };
    let (SEQUENCE, identifier, _all, _rest) = element(after_version)? else {
        return None;
    };
    ml_dsa_sets()
        .into_iter()
        .find(|set| *set.identifier == *identifier)
}

/// A private key read back from PEM to sign certificates with.
pub enum Signer {
    /// An elliptic-curve or RSA key.
    Pair(KeyPair),
    /// An ML-DSA key, which rcgen cannot read back from PEM.
    MlDsa {
        pair: PqdsaKeyPair,
        algorithm: &'static SignatureAlgorithm,
    },
}

impl Signer {
    /// The private key in `pem`; `what` names it in an error. An RSA key
    /// signs with SHA-384.
    pub fn from_pem(pem: &str, what: &str) -> Result<Signer, String> {
        let key = crate::private_key::private_key(pem, what)?;
        if let PrivateKeyDer::Pkcs8(pkcs8) = &key
            && let Some(set) = ml_dsa_set_of(pkcs8.secret_pkcs8_der())
        {
            let pair = PqdsaKeyPair::from_pkcs8(set.signing, pkcs8.secret_pkcs8_der()).map_err(
                |error| format!("{what} is not a valid {} key: {error}", set.kind.label()),
            )?;
            return Ok(Signer::MlDsa {
                pair,
                algorithm: set.algorithm,
            });
        }
        let unreadable =
            |error: rcgen::Error| format!("{what} is not a key ocpanel can sign with: {error}");
        let pair = KeyPair::try_from(&key).map_err(unreadable)?;
        if pair.algorithm() != &rcgen::PKCS_RSA_SHA256 {
            return Ok(Signer::Pair(pair));
        }
        KeyPair::from_der_and_sign_algo(&key, &rcgen::PKCS_RSA_SHA384)
            .map(Signer::Pair)
            .map_err(unreadable)
    }
}

impl PublicKeyData for Signer {
    fn der_bytes(&self) -> &[u8] {
        match self {
            Signer::Pair(pair) => pair.der_bytes(),
            Signer::MlDsa { pair, .. } => pair.public_key().as_ref(),
        }
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self {
            Signer::Pair(pair) => pair.algorithm(),
            Signer::MlDsa { algorithm, .. } => algorithm,
        }
    }
}

impl SigningKey for Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        match self {
            Signer::Pair(pair) => pair.sign(message),
            Signer::MlDsa { pair, .. } => {
                let mut signature = vec![0; pair.algorithm().signature_len()];
                match pair.sign(message, &mut signature) {
                    Ok(length) => {
                        signature.truncate(length);
                        Ok(signature)
                    }
                    Err(Unspecified) => Err(rcgen::Error::RingUnspecified),
                }
            }
        }
    }
}

/// Settings for a certificate, or a request for one, for the host names
/// `dns_names`, with no subject name yet.
pub fn params(dns_names: Vec<String>) -> Result<CertificateParams, String> {
    let mut params = CertificateParams::new(dns_names)
        .map_err(|error| format!("a certificate's names are not valid: {error}"))?;
    params.distinguished_name = DistinguishedName::new();
    Ok(params)
}

/// Seconds before a certificate is made that it is valid from, so that a
/// device whose clock is behind the server's takes it at once.
pub const EARLY: u64 = 3_600;

/// The last second of the year 9999, the latest end a certificate names.
const LAST_SECOND: u64 = 253_402_300_799;

/// `params` for a certificate issued now: valid from [`EARLY`] seconds ago
/// with no end, with a random serial number and its issuer's key identifier.
pub fn issued(mut params: CertificateParams) -> Result<CertificateParams, String> {
    dated(&mut params, crate::clock::now()?, LAST_SECOND)?;
    params.use_authority_key_identifier_extension = true;
    Ok(params)
}

/// Has `params` valid for `lifetime` seconds from [`EARLY`] before `now`,
/// with a random serial number.
pub fn dated(params: &mut CertificateParams, now: u64, lifetime: u64) -> Result<(), String> {
    let start = now.saturating_sub(EARLY);
    params.not_before = at(start)?;
    params.not_after = at(start.saturating_add(lifetime).min(LAST_SECOND))?;
    params.serial_number = Some(SerialNumber::from_slice(
        &crate::secret::random_bytes::<16>()?,
    ));
    Ok(())
}

/// The Unix time `seconds` as a certificate's time.
pub fn at(seconds: u64) -> Result<OffsetDateTime, String> {
    let seconds =
        i64::try_from(seconds).map_err(|error| format!("{seconds} is no date: {error}"))?;
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|error| format!("{seconds} is no date: {error}"))
}

/// The kind of public key in a certificate signing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    P256,
    P384,
    P521,
    /// RSA, with its modulus's length in bits.
    Rsa(usize),
    MlDsa44,
    MlDsa65,
    MlDsa87,
    Ed25519,
}

impl KeyKind {
    /// The kind's name in a sentence, such as `RSA 2048`.
    pub fn label(self) -> String {
        match self {
            KeyKind::P256 => "P-256".to_owned(),
            KeyKind::P384 => "P-384".to_owned(),
            KeyKind::P521 => "P-521".to_owned(),
            KeyKind::Rsa(bits) => format!("RSA {bits}"),
            KeyKind::MlDsa44 => "ML-DSA-44".to_owned(),
            KeyKind::MlDsa65 => "ML-DSA-65".to_owned(),
            KeyKind::MlDsa87 => "ML-DSA-87".to_owned(),
            KeyKind::Ed25519 => "Ed25519".to_owned(),
        }
    }

    /// How a key of this kind stands: ML-DSA is post-quantum; P-384, P-521
    /// and RSA of 3072 bits or more are interim; P-256, Ed25519 and shorter
    /// RSA are under advisory.
    pub fn standing(self) -> Standing {
        match self {
            KeyKind::MlDsa44 | KeyKind::MlDsa65 | KeyKind::MlDsa87 => Standing::PostQuantum,
            KeyKind::P384 | KeyKind::P521 => Standing::Interim,
            KeyKind::Rsa(bits) if bits >= 3072 => Standing::Interim,
            KeyKind::P256 | KeyKind::Rsa(_) | KeyKind::Ed25519 => Standing::Advisory,
        }
    }
}

impl From<KeyType> for KeyKind {
    /// The kind of key a key of kind `kind` is.
    fn from(kind: KeyType) -> KeyKind {
        match kind {
            KeyType::P256 => KeyKind::P256,
            KeyType::P384 => KeyKind::P384,
            KeyType::P521 => KeyKind::P521,
            KeyType::Rsa3072 => KeyKind::Rsa(3072),
            KeyType::Rsa4096 => KeyKind::Rsa(4096),
            KeyType::MlDsa44 => KeyKind::MlDsa44,
            KeyType::MlDsa65 => KeyKind::MlDsa65,
            KeyType::MlDsa87 => KeyKind::MlDsa87,
        }
    }
}

/// How a key, a signature or a key exchange stands against a quantum
/// computer, worst first, so the worst of several is their minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Standing {
    /// Under an advisory to replace it: P-256, X25519, X448, EdDSA, other
    /// curves, RSA and finite-field groups below 3072 bits, SHA-1 and MD5
    /// signatures, and what ocpanel does not recognize.
    Advisory,
    /// Kept in the interim: P-384, P-521, and RSA and finite-field groups of
    /// 3072 bits or more.
    Interim,
    /// ML-DSA, and key exchange with ML-KEM.
    PostQuantum,
}

impl Standing {
    /// The standing in words, as a page shows it.
    pub fn label(self) -> &'static str {
        match self {
            Standing::Advisory => "Advisory",
            Standing::Interim => "Interim",
            Standing::PostQuantum => "Post-quantum",
        }
    }
}

/// An algorithm in words, such as `P-384`, and how it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Graded {
    pub label: String,
    pub standing: Standing,
}

impl Graded {
    fn new(label: impl Into<String>, standing: Standing) -> Graded {
        Graded {
            label: label.into(),
            standing,
        }
    }
}

/// The public key of the DER SubjectPublicKeyInfo `info`, graded. A key of
/// a kind ocpanel does not recognize is named by its object identifiers and
/// is under advisory.
pub fn key_of(info: &[u8]) -> Graded {
    let Some((identifier, key)) = public_key_parts(info) else {
        return Graded::new("an unreadable key", Standing::Advisory);
    };
    if let Some((kind, _algorithm)) = key_kind(identifier, key) {
        return Graded::new(kind.label(), kind.standing());
    }
    if *identifier == *alg_id::ED448 {
        return Graded::new("Ed448", Standing::Advisory);
    }
    if *identifier == *alg_id::ECDSA_P256K1 {
        return Graded::new("secp256k1", Standing::Advisory);
    }
    let named = object_identifiers(identifier);
    let label = match named.as_slice() {
        [kind, curve] if kind.as_str() == EC_PUBLIC_KEY => {
            format!("an elliptic-curve key on {curve}")
        }
        [] => "an unreadable key".to_owned(),
        all => format!("a key of kind {}", all.join(" ")),
    };
    Graded::new(label, Standing::Advisory)
}

/// The object identifier of an elliptic-curve public key, whose curve
/// follows it.
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

/// The AlgorithmIdentifier contents and the key bits of the DER
/// SubjectPublicKeyInfo `info`.
fn public_key_parts(info: &[u8]) -> Option<(&[u8], &[u8])> {
    let (SEQUENCE, fields, _all, _rest) = element(info)? else {
        return None;
    };
    let (SEQUENCE, identifier, _all, after_identifier) = element(fields)? else {
        return None;
    };
    let (BIT_STRING, [0, key @ ..], _all, _rest) = element(after_identifier)? else {
        return None;
    };
    Some((identifier, key))
}

/// The signature algorithm whose AlgorithmIdentifier contents are
/// `identifier`, in words, with how it stands where the algorithm alone
/// determines that: an ML-DSA or EdDSA signature shows the signer's kind of
/// key, and a SHA-1 or MD5 one is under advisory whatever signed it. ECDSA
/// and RSA with SHA-2 show nothing either way.
pub fn signature_of(identifier: &[u8]) -> (String, Option<Standing>) {
    let pss: [(AlgorithmIdentifier, &str); 3] = [
        (alg_id::RSA_PSS_SHA256, "RSA-PSS with SHA-256"),
        (alg_id::RSA_PSS_SHA384, "RSA-PSS with SHA-384"),
        (alg_id::RSA_PSS_SHA512, "RSA-PSS with SHA-512"),
    ];
    if let Some((_identifier, label)) = pss.iter().find(|(known, _label)| **known == *identifier) {
        return ((*label).to_owned(), None);
    }
    let Some(oid) = object_identifiers(identifier).into_iter().next() else {
        return (
            "an unreadable signature".to_owned(),
            Some(Standing::Advisory),
        );
    };
    let named: [(AlgorithmIdentifier, &str, Option<Standing>); 11] = [
        (alg_id::ECDSA_SHA256, "ECDSA with SHA-256", None),
        (alg_id::ECDSA_SHA384, "ECDSA with SHA-384", None),
        (alg_id::ECDSA_SHA512, "ECDSA with SHA-512", None),
        (alg_id::RSA_PKCS1_SHA256, "RSA with SHA-256", None),
        (alg_id::RSA_PKCS1_SHA384, "RSA with SHA-384", None),
        (alg_id::RSA_PKCS1_SHA512, "RSA with SHA-512", None),
        (alg_id::ED25519, "Ed25519", Some(Standing::Advisory)),
        (alg_id::ED448, "Ed448", Some(Standing::Advisory)),
        (alg_id::ML_DSA_44, "ML-DSA-44", Some(Standing::PostQuantum)),
        (alg_id::ML_DSA_65, "ML-DSA-65", Some(Standing::PostQuantum)),
        (alg_id::ML_DSA_87, "ML-DSA-87", Some(Standing::PostQuantum)),
    ];
    for (known, label, standing) in named {
        if object_identifiers(&known).first() == Some(&oid) {
            return (label.to_owned(), standing);
        }
    }
    let replaced = [
        ("1.2.840.113549.1.1.5", "RSA with SHA-1"),
        ("1.2.840.113549.1.1.4", "RSA with MD5"),
        ("1.2.840.10045.4.1", "ECDSA with SHA-1"),
        ("1.2.840.10040.4.3", "DSA with SHA-1"),
    ];
    if let Some((_oid, label)) = replaced.iter().find(|(known, _label)| *known == oid) {
        return ((*label).to_owned(), Some(Standing::Advisory));
    }
    if oid == "1.2.840.113549.1.1.10" {
        return ("RSA-PSS".to_owned(), None);
    }
    (format!("a signature of kind {oid}"), None)
}

/// The key exchange group `name`, as rustls, GnuTLS or occtl names it, in
/// words and graded: a group with ML-KEM is post-quantum, P-384, P-521 and
/// finite-field groups of 3072 bits or more are interim, and the rest are
/// under advisory.
pub fn group(name: &str) -> Graded {
    let upper = name.trim().to_ascii_uppercase();
    let mut bare = upper.as_str();
    for prefix in ["GROUP-", "ECDHE-", "DHE-", "HYBRID-"] {
        if let Some(rest) = bare.strip_prefix(prefix) {
            bare = rest;
        }
    }
    let compact: String = bare
        .chars()
        .filter(|character| !matches!(character, '-' | '_'))
        .collect();
    match compact.as_str() {
        "X25519" => Graded::new("X25519", Standing::Advisory),
        "X448" => Graded::new("X448", Standing::Advisory),
        "SECP256R1" => Graded::new("P-256", Standing::Advisory),
        "SECP384R1" => Graded::new("P-384", Standing::Interim),
        "SECP521R1" => Graded::new("P-521", Standing::Interim),
        "FFDHE2048" => Graded::new("FFDHE 2048", Standing::Advisory),
        "FFDHE3072" | "FFDHE4096" | "FFDHE6144" | "FFDHE8192" => Graded::new(
            format!("FFDHE {}", compact.trim_start_matches("FFDHE")),
            Standing::Interim,
        ),
        "X25519MLKEM768" => Graded::new("X25519MLKEM768", Standing::PostQuantum),
        "SECP256R1MLKEM768" => Graded::new("SecP256r1MLKEM768", Standing::PostQuantum),
        "SECP384R1MLKEM1024" => Graded::new("SecP384r1MLKEM1024", Standing::PostQuantum),
        "MLKEM512" | "MLKEM768" | "MLKEM1024" => Graded::new(
            format!("ML-KEM-{}", compact.trim_start_matches("MLKEM")),
            Standing::PostQuantum,
        ),
        other if other.contains("MLKEM") || other.contains("KYBER") => {
            Graded::new(bare, Standing::PostQuantum)
        }
        _other => Graded::new(bare, Standing::Advisory),
    }
}

/// The object identifiers among the DER elements `fields`, in dotted form.
fn object_identifiers(mut fields: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    while let Some((tag, contents, _all, rest)) = element(fields) {
        if tag == OBJECT_IDENTIFIER
            && let Some(text) = dotted(contents)
        {
            found.push(text);
        }
        fields = rest;
    }
    found
}

/// The dotted form of the OBJECT IDENTIFIER contents `contents`, such as
/// `1.3.101.113`; none when they are not a well-formed identifier.
fn dotted(contents: &[u8]) -> Option<String> {
    let mut arcs: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    let mut open = false;
    for &byte in contents {
        value = value
            .checked_mul(128)?
            .checked_add(u64::from(byte & 0x7f))?;
        open = byte & 0x80 != 0;
        if !open {
            arcs.push(value);
            value = 0;
        }
    }
    if open {
        return None;
    }
    let (&first, rest) = arcs.split_first()?;
    let (top, second) = match first {
        0..=39 => (0, first),
        40..=79 => (1, first - 40),
        _beyond => (2, first - 80),
    };
    let mut parts = vec![top.to_string(), second.to_string()];
    parts.extend(rest.iter().map(u64::to_string));
    Some(parts.join("."))
}

/// The public key of a certificate signing request whose signature matches
/// it, for a certificate to name.
#[derive(Debug)]
pub struct Requested {
    pub kind: KeyKind,
    algorithm: &'static SignatureAlgorithm,
    key: Vec<u8>,
}

impl PublicKeyData for Requested {
    fn der_bytes(&self) -> &[u8] {
        &self.key
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.algorithm
    }
}

/// The public key of the PEM certificate signing request `pem`. The error
/// says why the request is refused: it is not one, its key is of a kind
/// ocpanel does not sign, or its signature does not match it.
pub fn requested(pem: &str) -> Result<Requested, String> {
    let der = CertificateSigningRequestDer::from_pem_slice(pem.as_bytes())
        .map_err(|error| format!("this is not a certificate signing request: {error}"))?;
    let parts = Parts::of(der.as_ref())
        .ok_or_else(|| "this is not a certificate signing request".to_owned())?;
    let (kind, algorithm) = key_kind(parts.key_algorithm, parts.key)
        .ok_or_else(|| "the signing request's key is of a kind ocpanel does not sign".to_owned())?;
    let provider = crate::tls::provider();
    let verifier = provider
        .signature_verification_algorithms
        .all
        .iter()
        .find(|verifier| {
            *verifier.public_key_alg_id() == *parts.key_algorithm
                && *verifier.signature_alg_id() == *parts.signature_algorithm
        })
        .ok_or_else(|| {
            "the signing request is signed in a way ocpanel does not check".to_owned()
        })?;
    match verifier.verify_signature(parts.key, parts.info, parts.signature) {
        Ok(()) => Ok(Requested {
            kind,
            algorithm,
            key: parts.key.to_vec(),
        }),
        Err(InvalidSignature) => {
            Err("the signing request's signature does not match its contents".to_owned())
        }
    }
}

/// What a certificate signing request's signature covers and is made with.
struct Parts<'a> {
    /// The whole certificationRequestInfo, which the signature covers.
    info: &'a [u8],
    /// The contents of the public key's AlgorithmIdentifier.
    key_algorithm: &'a [u8],
    /// The public key: the contents of its bit string.
    key: &'a [u8],
    /// The contents of the signature's AlgorithmIdentifier.
    signature_algorithm: &'a [u8],
    signature: &'a [u8],
}

impl<'a> Parts<'a> {
    /// The parts of the DER certificate signing request `der`.
    fn of(der: &'a [u8]) -> Option<Parts<'a>> {
        let (SEQUENCE, request, _all, []) = element(der)? else {
            return None;
        };
        let (SEQUENCE, fields, info, after_info) = element(request)? else {
            return None;
        };
        let (SEQUENCE, signature_algorithm, _all, after_algorithm) = element(after_info)? else {
            return None;
        };
        let (BIT_STRING, [0, signature @ ..], _all, []) = element(after_algorithm)? else {
            return None;
        };
        let (INTEGER, _version, _all, after_version) = element(fields)? else {
            return None;
        };
        let (SEQUENCE, _subject, _all, after_subject) = element(after_version)? else {
            return None;
        };
        let (SEQUENCE, public_key, _all, _attributes) = element(after_subject)? else {
            return None;
        };
        let (SEQUENCE, key_algorithm, _all, after_key_algorithm) = element(public_key)? else {
            return None;
        };
        let (BIT_STRING, [0, key @ ..], _all, []) = element(after_key_algorithm)? else {
            return None;
        };
        Some(Parts {
            info,
            key_algorithm,
            key,
            signature_algorithm,
            signature,
        })
    }
}

/// The kind of the public key `key` whose AlgorithmIdentifier contains
/// `identifier`, with rcgen's algorithm that writes it into a certificate.
fn key_kind(identifier: &[u8], key: &[u8]) -> Option<(KeyKind, &'static SignatureAlgorithm)> {
    if *identifier == *alg_id::RSA_ENCRYPTION {
        return Some((KeyKind::Rsa(modulus_bits(key)?), &rcgen::PKCS_RSA_SHA256));
    }
    let known: [(AlgorithmIdentifier, KeyKind, &'static SignatureAlgorithm); 7] = [
        (
            alg_id::ECDSA_P256,
            KeyKind::P256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
        ),
        (
            alg_id::ECDSA_P384,
            KeyKind::P384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
        ),
        (
            alg_id::ECDSA_P521,
            KeyKind::P521,
            &rcgen::PKCS_ECDSA_P521_SHA512,
        ),
        (alg_id::ML_DSA_44, KeyKind::MlDsa44, &rcgen::PKCS_ML_DSA_44),
        (alg_id::ML_DSA_65, KeyKind::MlDsa65, &rcgen::PKCS_ML_DSA_65),
        (alg_id::ML_DSA_87, KeyKind::MlDsa87, &rcgen::PKCS_ML_DSA_87),
        (alg_id::ED25519, KeyKind::Ed25519, &rcgen::PKCS_ED25519),
    ];
    known
        .into_iter()
        .find(|(known, _kind, _algorithm)| **known == *identifier)
        .map(|(_identifier, kind, algorithm)| (kind, algorithm))
}

/// The length in bits of the modulus of the RSAPublicKey `key`.
fn modulus_bits(key: &[u8]) -> Option<usize> {
    let (SEQUENCE, fields, _all, _rest) = element(key)? else {
        return None;
    };
    let (INTEGER, modulus, _all, _exponent) = element(fields)? else {
        return None;
    };
    let zeros = modulus.iter().take_while(|byte| **byte == 0).count();
    let (first, rest) = modulus.get(zeros..)?.split_first()?;
    let top = u8::BITS - first.leading_zeros();
    Some(rest.len() * 8 + top as usize)
}

#[cfg(test)]
mod tests {
    use data_encoding::BASE64;
    use rcgen::{BasicConstraints, DnType, IsCa, KeyUsagePurpose};

    use super::*;
    use crate::config::CERT_KEY_TYPES;

    /// A request for a certificate for `name`, signed with `key`.
    fn request(name: &str, key: &impl SigningKey) -> String {
        let mut params = params(vec![name.to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.serialize_request(key).unwrap().pem().unwrap()
    }

    /// `der` as a PEM certificate signing request.
    fn request_pem(der: &[u8]) -> String {
        let body = BASE64.encode(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
            lines.join("\n")
        )
    }

    #[test]
    fn every_kind_of_key_read_back_signs_a_request_that_checks() {
        for kind in CERT_KEY_TYPES {
            let key = new_key(kind).unwrap();
            let signer = Signer::from_pem(&key.serialize_pem(), "the key").unwrap();
            assert_eq!(signer.der_bytes(), key.der_bytes(), "{}", kind.label());
            let requested = requested(&request("member.example", &signer)).unwrap();
            assert_eq!(requested.kind, KeyKind::from(kind));
            assert_eq!(requested.der_bytes(), key.der_bytes(), "{}", kind.label());
        }
    }

    #[test]
    fn a_ca_key_read_back_signs_certificates() {
        for kind in [KeyType::MlDsa87, KeyType::P384, KeyType::Rsa3072] {
            let key = new_key(kind).unwrap();
            let mut ca = issued(params(Vec::new()).unwrap()).unwrap();
            ca.distinguished_name.push(DnType::CommonName, "a CA");
            ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            let certificate = ca.self_signed(&key).unwrap().pem();
            let signer = Signer::from_pem(&key.serialize_pem(), "the CA key").unwrap();
            let issuer = rcgen::Issuer::from_ca_cert_pem(&certificate, &signer).unwrap();
            let member = new_key(KeyType::MlDsa65).unwrap();
            let mut params = issued(params(vec!["member.example".to_owned()]).unwrap()).unwrap();
            params.distinguished_name.push(DnType::CommonName, "member");
            params.signed_by(&member, &issuer).unwrap();
        }
    }

    #[test]
    fn a_p256_key_as_debian_s_certtool_writes_it_signs() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let padded = crate::private_key::tests::padded_p256_pem(&key);
        let signer = Signer::from_pem(&padded, "the CA key").unwrap();
        assert_eq!(signer.der_bytes(), key.der_bytes());
        assert_eq!(
            requested(&request("member.example", &signer)).unwrap().kind,
            KeyKind::P256
        );
    }

    #[test]
    fn a_request_whose_signature_does_not_match_it_is_refused() {
        let key = new_key(KeyType::MlDsa87).unwrap();
        let pem = request("member.example", &key);
        let mut der = CertificateSigningRequestDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .as_ref()
            .to_vec();
        let last = der.len() - 1;
        der[last] ^= 1;
        assert_eq!(
            requested(&request_pem(&der)).unwrap_err(),
            "the signing request's signature does not match its contents"
        );
    }

    #[test]
    fn text_that_is_no_request_is_refused() {
        let refused = requested("a request for gamma").unwrap_err();
        assert!(
            refused.starts_with("this is not a certificate signing request"),
            "{refused}"
        );
        assert_eq!(
            requested(&request_pem(&[0x30, 0x03, 0x02, 0x01, 0x00])).unwrap_err(),
            "this is not a certificate signing request"
        );
    }

    #[test]
    fn an_rsa_request_gives_its_modulus_length() {
        let key = KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap();
        assert_eq!(
            requested(&request("member.example", &key)).unwrap().kind,
            KeyKind::Rsa(2048)
        );
    }

    #[test]
    fn a_certificate_with_no_end_ends_where_rfc_5280_says() {
        let key = new_key(KeyType::P384).unwrap();
        let mut params = issued(params(vec!["member.example".to_owned()]).unwrap()).unwrap();
        params.distinguished_name.push(DnType::CommonName, "member");
        let certificate = params.self_signed(&key).unwrap();
        let der: &[u8] = certificate.der().as_ref();
        assert!(
            der.windows(15).any(|window| window == b"99991231235959Z"),
            "the certificate does not end in the last second of 9999"
        );
    }

    #[test]
    fn every_kind_of_key_ocpanel_makes_is_graded() {
        let expected = [
            (KeyType::P256, "P-256", Standing::Advisory),
            (KeyType::P384, "P-384", Standing::Interim),
            (KeyType::P521, "P-521", Standing::Interim),
            (KeyType::Rsa3072, "RSA 3072", Standing::Interim),
            (KeyType::Rsa4096, "RSA 4096", Standing::Interim),
            (KeyType::MlDsa44, "ML-DSA-44", Standing::PostQuantum),
            (KeyType::MlDsa65, "ML-DSA-65", Standing::PostQuantum),
            (KeyType::MlDsa87, "ML-DSA-87", Standing::PostQuantum),
        ];
        assert_eq!(expected.len(), CERT_KEY_TYPES.len());
        for (kind, label, standing) in expected {
            let key = new_key(kind).unwrap();
            assert_eq!(
                key_of(&key.subject_public_key_info()),
                Graded::new(label, standing),
                "{}",
                kind.label()
            );
        }
    }

    #[test]
    fn eddsa_short_rsa_and_unknown_keys_are_under_advisory() {
        let ed25519 = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        assert_eq!(
            key_of(&ed25519.subject_public_key_info()),
            Graded::new("Ed25519", Standing::Advisory)
        );
        let rsa = KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap();
        assert_eq!(
            key_of(&rsa.subject_public_key_info()),
            Graded::new("RSA 2048", Standing::Advisory)
        );
        let unknown = [
            0x30, 0x0b, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x03, 0x02, 0x00, 0x01,
        ];
        assert_eq!(
            key_of(&unknown),
            Graded::new("a key of kind 1.2.3.4", Standing::Advisory)
        );
        let brainpool = [
            0x30, 0x1a, 0x30, 0x14, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x09, 0x2b, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0b, 0x03, 0x02, 0x00, 0x04,
        ];
        assert_eq!(
            key_of(&brainpool),
            Graded::new(
                "an elliptic-curve key on 1.3.36.3.3.2.8.1.1.11",
                Standing::Advisory
            )
        );
        assert_eq!(
            key_of(&[0x30, 0x01]),
            Graded::new("an unreadable key", Standing::Advisory)
        );
    }

    #[test]
    fn a_signature_shows_how_it_stands_only_where_its_algorithm_determines_it() {
        assert_eq!(
            signature_of(&alg_id::ECDSA_SHA384),
            ("ECDSA with SHA-384".to_owned(), None)
        );
        assert_eq!(
            signature_of(&alg_id::RSA_PSS_SHA256),
            ("RSA-PSS with SHA-256".to_owned(), None)
        );
        assert_eq!(
            signature_of(&alg_id::ML_DSA_87),
            ("ML-DSA-87".to_owned(), Some(Standing::PostQuantum))
        );
        assert_eq!(
            signature_of(&alg_id::ED25519),
            ("Ed25519".to_owned(), Some(Standing::Advisory))
        );
        let sha1_with_rsa = [
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
        ];
        assert_eq!(
            signature_of(&sha1_with_rsa),
            ("RSA with SHA-1".to_owned(), Some(Standing::Advisory))
        );
        assert_eq!(
            signature_of(&[0x06, 0x03, 0x2a, 0x03, 0x04]),
            ("a signature of kind 1.2.3.4".to_owned(), None)
        );
    }

    #[test]
    fn key_exchange_groups_are_graded_by_any_tool_s_name() {
        for (name, label, standing) in [
            ("X25519MLKEM768", "X25519MLKEM768", Standing::PostQuantum),
            (
                "GROUP-X25519-MLKEM768",
                "X25519MLKEM768",
                Standing::PostQuantum,
            ),
            (
                "HYBRID-X25519-MLKEM768",
                "X25519MLKEM768",
                Standing::PostQuantum,
            ),
            (
                "GROUP-SECP384R1-MLKEM1024",
                "SecP384r1MLKEM1024",
                Standing::PostQuantum,
            ),
            ("MLKEM1024", "ML-KEM-1024", Standing::PostQuantum),
            ("secp384r1", "P-384", Standing::Interim),
            ("GROUP-SECP521R1", "P-521", Standing::Interim),
            ("GROUP-FFDHE3072", "FFDHE 3072", Standing::Interim),
            ("ECDHE-SECP256R1", "P-256", Standing::Advisory),
            ("ECDHE-X25519", "X25519", Standing::Advisory),
            ("GROUP-X448", "X448", Standing::Advisory),
            ("GROUP-FFDHE2048", "FFDHE 2048", Standing::Advisory),
            ("GROUP-GC256B", "GC256B", Standing::Advisory),
        ] {
            assert_eq!(group(name), Graded::new(label, standing), "{name}");
        }
    }

    #[test]
    fn object_identifiers_read_in_dotted_form() {
        assert_eq!(
            dotted(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05]).as_deref(),
            Some("1.2.840.113549.1.1.5")
        );
        assert_eq!(dotted(&[0x2b, 0x65, 0x71]).as_deref(), Some("1.3.101.113"));
        assert_eq!(dotted(&[0x2a, 0x86]), None);
    }
}
