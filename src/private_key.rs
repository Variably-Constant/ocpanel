//! A PEM private key for rustls and rcgen. An elliptic-curve key whose
//! private value is not at its curve's fixed length, as RFC 5915 requires
//! and as Debian 13's certtool (GnuTLS 3.8.9) fails to write about half the
//! keys it makes, is re-encoded at that length; every other key passes
//! through unchanged.

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use zeroize::Zeroizing;

use crate::der::{BIT_STRING, INTEGER, OBJECT_IDENTIFIER, OCTET_STRING, SEQUENCE, element, encode};

/// What a private key shows as when what contains it is printed for a
/// diagnosis.
pub const HIDDEN_KEY: &str = "<private key>";

/// ECPrivateKey's `[0] parameters`.
const PARAMETERS: u8 = 0xa0;
/// ECPrivateKey's `[1] publicKey`.
const PUBLIC_KEY: u8 = 0xa1;

/// id-ecPublicKey, 1.2.840.10045.2.1.
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// Each named curve's OID and the length of its private value in bytes.
const CURVES: [(&[u8], usize); 3] = [
    // P-256, 1.2.840.10045.3.1.7
    (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], 32),
    // P-384, 1.3.132.0.34
    (&[0x2b, 0x81, 0x04, 0x00, 0x22], 48),
    // P-521, 1.3.132.0.35
    (&[0x2b, 0x81, 0x04, 0x00, 0x23], 66),
];

/// The first private key in `pem`; `what` names it in an error.
pub fn private_key(pem: &str, what: &str) -> Result<PrivateKeyDer<'static>, String> {
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|error| format!("{what} is not valid PEM: {error}"))?;
    let repaired = match &key {
        PrivateKeyDer::Sec1(sec1) => sec1_at_curve_length(sec1.secret_sec1_der(), None)
            .map(|der| PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der))),
        PrivateKeyDer::Pkcs8(pkcs8) => pkcs8_at_curve_length(pkcs8.secret_pkcs8_der())
            .map(|der| PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der))),
        _other => None,
    };
    Ok(match repaired {
        Some(repaired) => repaired,
        None => key,
    })
}

/// Whether the key in `pem` has its private value at its curve's length,
/// which Windows needs of a key in a PKCS #12 file; true for every kind of
/// key other than an elliptic-curve one. `what` names it in an error.
pub fn at_curve_length(pem: &str, what: &str) -> Result<bool, String> {
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|error| format!("{what} is not valid PEM: {error}"))?;
    Ok(match &key {
        PrivateKeyDer::Sec1(sec1) => sec1_at_curve_length(sec1.secret_sec1_der(), None).is_none(),
        PrivateKeyDer::Pkcs8(pkcs8) => pkcs8_at_curve_length(pkcs8.secret_pkcs8_der()).is_none(),
        _other => true,
    })
}

/// The length of the private value of the curve whose OID is `oid`.
fn curve_length(oid: &[u8]) -> Option<usize> {
    CURVES
        .iter()
        .find(|(curve, _length)| *curve == oid)
        .map(|(_curve, length)| *length)
}

/// The private value length of the curve that the ECPrivateKey fields after
/// the private value name: the OID in `[0] parameters`, or else the size of
/// the uncompressed point in `[1] publicKey`.
fn named_curve_length(mut fields: &[u8]) -> Option<usize> {
    let mut from_point = None;
    while !fields.is_empty() {
        let (tag, contents, _all, rest) = element(fields)?;
        match tag {
            PARAMETERS => {
                let (oid_tag, oid, _all, _rest) = element(contents)?;
                if oid_tag == OBJECT_IDENTIFIER {
                    return curve_length(oid);
                }
            }
            PUBLIC_KEY => {
                if let Some((BIT_STRING, [0, 0x04, point @ ..], _all, _rest)) = element(contents) {
                    from_point = CURVES
                        .iter()
                        .map(|(_curve, length)| *length)
                        .find(|length| point.len() == 2 * length);
                }
            }
            _other => {}
        }
        fields = rest;
    }
    from_point
}

/// `value` with leading zeros removed or added to make it `length` bytes;
/// none when more than `length` bytes follow its leading zeros.
fn at_length(value: &[u8], length: usize) -> Option<Zeroizing<Vec<u8>>> {
    let zeros = value.iter().take_while(|byte| **byte == 0).count();
    let significant = &value[zeros..];
    let padding = length.checked_sub(significant.len())?;
    let mut fixed = Zeroizing::new(Vec::with_capacity(length));
    fixed.resize(padding, 0);
    fixed.extend_from_slice(significant);
    Some(fixed)
}

/// The SEC1 ECPrivateKey `der` with its private value at its curve's
/// length; none when it is already or cannot be. `curve` is the curve's OID
/// when the key leaves it to the PKCS #8 structure around it.
fn sec1_at_curve_length(der: &[u8], curve: Option<&[u8]>) -> Option<Vec<u8>> {
    let (SEQUENCE, fields, _all, _rest) = element(der)? else {
        return None;
    };
    let (INTEGER, _number, version, after_version) = element(fields)? else {
        return None;
    };
    let (OCTET_STRING, private, _all, after_private) = element(after_version)? else {
        return None;
    };
    let length = match curve {
        Some(oid) => curve_length(oid)?,
        None => named_curve_length(after_private)?,
    };
    if private.len() == length {
        return None;
    }
    let fixed = at_length(private, length)?;
    let mut rebuilt = Zeroizing::new(Vec::with_capacity(fields.len() + 2));
    rebuilt.extend_from_slice(version);
    rebuilt.extend_from_slice(&encode(OCTET_STRING, &fixed));
    rebuilt.extend_from_slice(after_private);
    let mut der = encode(SEQUENCE, &rebuilt);
    Some(std::mem::take(&mut *der))
}

/// The PKCS #8 key `der` with the private value of the elliptic-curve key
/// in it at its curve's length; none when it is already, is another kind
/// of key, or cannot be.
fn pkcs8_at_curve_length(der: &[u8]) -> Option<Vec<u8>> {
    let (SEQUENCE, fields, _all, _rest) = element(der)? else {
        return None;
    };
    let (INTEGER, _number, version, after_version) = element(fields)? else {
        return None;
    };
    let (SEQUENCE, identifier, algorithm, after_algorithm) = element(after_version)? else {
        return None;
    };
    let (OCTET_STRING, key, _all, after_key) = element(after_algorithm)? else {
        return None;
    };
    let (OBJECT_IDENTIFIER, kind, _all, parameters) = element(identifier)? else {
        return None;
    };
    let (OBJECT_IDENTIFIER, curve, _all, _rest) = element(parameters)? else {
        return None;
    };
    if kind != EC_PUBLIC_KEY {
        return None;
    }
    let inner = Zeroizing::new(sec1_at_curve_length(key, Some(curve))?);
    let mut rebuilt = Zeroizing::new(Vec::with_capacity(fields.len() + 2));
    rebuilt.extend_from_slice(version);
    rebuilt.extend_from_slice(algorithm);
    rebuilt.extend_from_slice(&encode(OCTET_STRING, &inner));
    rebuilt.extend_from_slice(after_key);
    let mut der = encode(SEQUENCE, &rebuilt);
    Some(std::mem::take(&mut *der))
}

#[cfg(test)]
pub(crate) mod tests {
    use data_encoding::BASE64;
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519};
    use rustls::crypto::aws_lc_rs::sign::any_supported_type;

    use super::*;

    const P256: &[u8] = CURVES[0].0;
    const P384: &[u8] = CURVES[1].0;

    /// `der` as PEM labelled `label`, after the kind of text certtool writes
    /// before a key.
    fn pem(label: &str, der: &[u8]) -> String {
        let body = BASE64.encode(der);
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "Public Key Info:\n\tPublic Key Algorithm: EC/ECDSA\n\n-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    /// The version, private value and public key of the ECPrivateKey in the
    /// PKCS #8 key `pkcs8`, each as its whole DER element but the private
    /// value, which is its contents.
    fn parts(pkcs8: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (_, fields, _, _) = element(pkcs8).unwrap();
        let (_, _, _, after_version) = element(fields).unwrap();
        let (_, _, _, after_algorithm) = element(after_version).unwrap();
        let (_, inner, _, _) = element(after_algorithm).unwrap();
        let (_, inner_fields, _, _) = element(inner).unwrap();
        let (_, _, version, after_version) = element(inner_fields).unwrap();
        let (_, private, _, mut rest) = element(after_version).unwrap();
        let mut public = Vec::new();
        while !rest.is_empty() {
            let (tag, _, all, next) = element(rest).unwrap();
            if tag == PUBLIC_KEY {
                public = all.to_vec();
            }
            rest = next;
        }
        (version.to_vec(), private.to_vec(), public)
    }

    /// The ECPrivateKey of `pair` with a zero byte before its private value,
    /// naming `curve` when given, as certtool from GnuTLS 3.8.9 writes about
    /// half of its keys.
    fn padded_ec_private_key(pair: &KeyPair, curve: Option<&[u8]>) -> Vec<u8> {
        let (version, private, public) = parts(&pair.serialize_der());
        let mut padded = vec![0];
        padded.extend_from_slice(&private);
        let mut fields = version;
        fields.extend_from_slice(&encode(OCTET_STRING, &padded));
        if let Some(curve) = curve {
            fields.extend_from_slice(&encode(PARAMETERS, &encode(OBJECT_IDENTIFIER, curve)));
        }
        fields.extend_from_slice(&public);
        encode(SEQUENCE, &fields).to_vec()
    }

    /// The P-256 key `pair` as certtool from GnuTLS 3.8.9 writes about half
    /// of its keys, in PEM.
    pub(crate) fn padded_p256_pem(pair: &KeyPair) -> String {
        pem("EC PRIVATE KEY", &padded_ec_private_key(pair, Some(P256)))
    }

    #[test]
    fn a_key_with_a_zero_before_its_private_value_loads_at_the_curve_s_length() {
        for (algorithm, curve) in [
            (&PKCS_ECDSA_P256_SHA256, P256),
            (&PKCS_ECDSA_P384_SHA384, P384),
        ] {
            let pair = KeyPair::generate_for(algorithm).unwrap();
            let pem = pem("EC PRIVATE KEY", &padded_ec_private_key(&pair, Some(curve)));
            let key = private_key(&pem, "the key").unwrap();
            let PrivateKeyDer::Sec1(sec1) = &key else {
                panic!("the repaired key is not SEC1");
            };
            assert_eq!(
                private_value_length(sec1.secret_sec1_der()),
                curve_length(curve).unwrap()
            );
            any_supported_type(&key).unwrap();
        }
    }

    /// The length of the private value in the ECPrivateKey `sec1`.
    fn private_value_length(sec1: &[u8]) -> usize {
        let (_, fields, _, _) = element(sec1).unwrap();
        let (_, _, _, after_version) = element(fields).unwrap();
        element(after_version).unwrap().1.len()
    }

    #[test]
    fn a_pkcs8_key_with_a_zero_before_its_private_value_loads() {
        let pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let pkcs8 = pair.serialize_der();
        let (_, fields, _, _) = element(&pkcs8).unwrap();
        let (_, _, version, after_version) = element(fields).unwrap();
        let (_, _, algorithm, _) = element(after_version).unwrap();
        let mut rebuilt = version.to_vec();
        rebuilt.extend_from_slice(algorithm);
        rebuilt.extend_from_slice(&encode(OCTET_STRING, &padded_ec_private_key(&pair, None)));
        let pem = pem("PRIVATE KEY", &encode(SEQUENCE, &rebuilt));
        let key = private_key(&pem, "the key").unwrap();
        let PrivateKeyDer::Pkcs8(pkcs8) = &key else {
            panic!("the repaired key is not PKCS #8");
        };
        let (_, fields, _, _) = element(pkcs8.secret_pkcs8_der()).unwrap();
        let (_, _, _, after_version) = element(fields).unwrap();
        let (_, _, _, after_algorithm) = element(after_version).unwrap();
        let (_, inner, _, _) = element(after_algorithm).unwrap();
        assert_eq!(private_value_length(inner), 48);
        any_supported_type(&key).unwrap();
    }

    #[test]
    fn a_short_private_value_gets_its_leading_zero_back() {
        let named = encode(PARAMETERS, &encode(OBJECT_IDENTIFIER, P256)).to_vec();
        let short = [0x11u8; 31];
        let written = [
            encode(INTEGER, &[1]).to_vec(),
            encode(OCTET_STRING, &short).to_vec(),
            named.clone(),
        ]
        .concat();
        let mut whole = vec![0u8];
        whole.extend_from_slice(&short);
        let expected = [
            encode(INTEGER, &[1]).to_vec(),
            encode(OCTET_STRING, &whole).to_vec(),
            named,
        ]
        .concat();
        assert_eq!(
            sec1_at_curve_length(&encode(SEQUENCE, &written), None).unwrap(),
            encode(SEQUENCE, &expected).to_vec()
        );
    }

    #[test]
    fn a_private_value_longer_than_its_curve_s_is_left_as_it_is() {
        let fields = [
            encode(INTEGER, &[1]).to_vec(),
            encode(OCTET_STRING, &[0x11; 33]).to_vec(),
            encode(PARAMETERS, &encode(OBJECT_IDENTIFIER, P256)).to_vec(),
        ]
        .concat();
        assert_eq!(sec1_at_curve_length(&encode(SEQUENCE, &fields), None), None);
    }

    #[test]
    fn keys_at_their_length_and_other_kinds_pass_unchanged() {
        for algorithm in [
            &PKCS_ECDSA_P256_SHA256,
            &PKCS_ECDSA_P384_SHA384,
            &PKCS_ED25519,
        ] {
            let pair = KeyPair::generate_for(algorithm).unwrap();
            let PrivateKeyDer::Pkcs8(key) = private_key(&pair.serialize_pem(), "the key").unwrap()
            else {
                panic!("rcgen's key is not PKCS #8");
            };
            assert_eq!(key.secret_pkcs8_der(), pair.serialize_der());
        }
    }

    #[test]
    fn text_without_a_key_names_what_it_should_be() {
        let error = private_key("no key here", "the failover key").unwrap_err();
        assert!(
            error.starts_with("the failover key is not valid PEM: "),
            "{error}"
        );
    }

    #[test]
    fn a_key_off_its_curve_s_length_is_told_apart() {
        let pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        assert!(!at_curve_length(&padded_p256_pem(&pair), "the key").unwrap());
        assert!(at_curve_length(&pair.serialize_pem(), "the key").unwrap());
        let other = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        assert!(at_curve_length(&other.serialize_pem(), "the key").unwrap());
    }
}
