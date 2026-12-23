//! The user portal's OpenID Connect signing keys: 2048-bit RSA keys kept as
//! PKCS#8 in a private file. The newest signs with RS256. A key a newer one
//! replaced stays in the JWK Set for `RETIRED_PUBLISHED_FOR` seconds, so an
//! app that cached it still verifies what it signed. Each key's ID is its
//! RFC 7638 thumbprint.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{self, KeyPair as _, UnparsedPublicKey};
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::files;

/// The keys' file, under the panel's data directory.
pub const FILE: &str = "oidc-signing-keys.json";

/// How long a replaced key stays in the JWK Set, in seconds: 7 days.
pub const RETIRED_PUBLISHED_FOR: u64 = 7 * 86_400;

/// The rotation interval when the admin sets none, in days.
pub const DEFAULT_ROTATION_DAYS: u64 = 90;

/// OIDC_KEY_ROTATION_DAYS's lowest and highest value.
const ROTATION_DAYS_RANGE: (u64, u64) = (7, 365);

/// OIDC_KEY_ROTATION_DAYS as the settings `get` reads it, or its default
/// when it names none: the days a signing key signs before a new one
/// replaces it.
pub fn rotation_days(get: &dyn Fn(&str) -> Result<Option<String>, String>) -> Result<u64, String> {
    let (low, high) = ROTATION_DAYS_RANGE;
    let Some(text) = get("OIDC_KEY_ROTATION_DAYS")?
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
    else {
        return Ok(DEFAULT_ROTATION_DAYS);
    };
    let days: u64 = text.parse().map_err(|error| {
        format!("OIDC_KEY_ROTATION_DAYS: '{text}' is not a whole number of days: {error}")
    })?;
    if !(low..=high).contains(&days) {
        return Err(format!(
            "OIDC_KEY_ROTATION_DAYS: {days} is not from {low} to {high} days"
        ));
    }
    Ok(days)
}

/// One key as the file keeps it.
#[derive(Serialize, Deserialize)]
struct Stored {
    kid: String,
    created: u64,
    retired: Option<u64>,
    pkcs8: String,
}

/// A key with its public half encoded for the JWK Set.
struct Key {
    kid: String,
    created: u64,
    retired: Option<u64>,
    pkcs8: Vec<u8>,
    pair: KeyPair,
    n: String,
    e: String,
}

impl Key {
    fn from_pkcs8(pkcs8: Vec<u8>, created: u64, retired: Option<u64>) -> Result<Key, String> {
        let pair = KeyPair::from_pkcs8(&pkcs8)
            .map_err(|error| format!("a signing key is not an RSA key in PKCS#8: {error}"))?;
        let public = pair.public_key();
        let n = BASE64URL_NOPAD.encode(public.modulus().big_endian_without_leading_zero());
        let e = BASE64URL_NOPAD.encode(public.exponent().big_endian_without_leading_zero());
        Ok(Key {
            kid: thumbprint(&n, &e),
            created,
            retired,
            pkcs8,
            pair,
            n,
            e,
        })
    }

    fn generate(created: u64) -> Result<Key, String> {
        let pair = KeyPair::generate(KeySize::Rsa2048)
            .map_err(|error| format!("a signing key could not be made: {error}"))?;
        let pkcs8 = pair
            .as_der()
            .map_err(|error| format!("a signing key could not be encoded: {error}"))?;
        Key::from_pkcs8(pkcs8.as_ref().to_vec(), created, None)
    }

    /// Whether the JWK Set lists this key at `now`.
    fn published(&self, now: u64) -> bool {
        match self.retired {
            None => true,
            Some(retired) => now < retired.saturating_add(RETIRED_PUBLISHED_FOR),
        }
    }

    fn jwk(&self) -> Value {
        json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": self.kid,
            "n": self.n,
            "e": self.e,
        })
    }
}

/// The RFC 7638 thumbprint of the RSA public key with modulus `n` and
/// exponent `e`, both already base64url: the SHA-256 of its required members
/// in lexicographic order, base64url.
fn thumbprint(n: &str, e: &str) -> String {
    let members = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    BASE64URL_NOPAD.encode(&Sha256::digest(members.as_bytes()))
}

/// The portal's signing keys, oldest first.
pub struct SigningKeys {
    path: PathBuf,
    keys: Vec<Key>,
}

/// Shows the file and the key IDs, never a private key.
impl std::fmt::Debug for SigningKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kids: Vec<&str> = self.keys.iter().map(|key| key.kid.as_str()).collect();
        formatter
            .debug_struct("SigningKeys")
            .field("path", &self.path)
            .field("kids", &kids)
            .finish()
    }
}

impl SigningKeys {
    /// Reads the keys at `path`, each checked against the ID kept with it; a
    /// missing file means no key yet.
    pub fn open(path: &Path) -> Result<SigningKeys, String> {
        let stored: Vec<Stored> = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        let mut keys = Vec::with_capacity(stored.len());
        for entry in stored {
            let pkcs8 = BASE64URL_NOPAD
                .decode(entry.pkcs8.as_bytes())
                .map_err(|error| format!("{}: key {}: {error}", path.display(), entry.kid))?;
            let key = Key::from_pkcs8(pkcs8, entry.created, entry.retired)
                .map_err(|error| format!("{}: key {}: {error}", path.display(), entry.kid))?;
            if key.kid != entry.kid {
                return Err(format!(
                    "{}: key {} has the thumbprint {}",
                    path.display(),
                    entry.kid,
                    key.kid
                ));
            }
            keys.push(key);
        }
        Ok(SigningKeys {
            path: path.to_owned(),
            keys,
        })
    }

    fn save(&self) -> Result<(), String> {
        let stored: Vec<Stored> = self
            .keys
            .iter()
            .map(|key| Stored {
                kid: key.kid.clone(),
                created: key.created,
                retired: key.retired,
                pkcs8: BASE64URL_NOPAD.encode(&key.pkcs8),
            })
            .collect();
        let text = serde_json::to_string_pretty(&stored)
            .map_err(|error| format!("the signing keys could not be written: {error}"))?;
        files::write_private(&self.path, text.as_bytes())
    }

    /// The key that signs now: the newest one not replaced.
    fn current(&self) -> Option<&Key> {
        self.keys.iter().rev().find(|key| key.retired.is_none())
    }

    /// When the current key was made, if there is one.
    pub fn current_created(&self) -> Option<u64> {
        self.current().map(|key| key.created)
    }

    /// The current key's ID, if there is one.
    pub fn current_id(&self) -> Option<&str> {
        self.current().map(|key| key.kid.as_str())
    }

    /// Replaces the current key with a new one at `now`; the old one stays
    /// published for `RETIRED_PUBLISHED_FOR` seconds.
    pub fn rotate(&mut self, now: u64) -> Result<(), String> {
        let key = Key::generate(now)?;
        for old in &mut self.keys {
            if old.retired.is_none() {
                old.retired = Some(now);
            }
        }
        self.keys.push(key);
        self.save()
    }

    /// Makes the first key, replaces the current one once it is
    /// `rotation_days` old, and drops replaced keys no longer published;
    /// whether anything changed.
    pub fn ensure(&mut self, now: u64, rotation_days: u64) -> Result<bool, String> {
        let before = self.keys.len();
        self.keys.retain(|key| key.published(now));
        let dropped = self.keys.len() != before;
        let due = match self.current() {
            None => true,
            Some(key) => {
                now >= key
                    .created
                    .saturating_add(rotation_days.saturating_mul(86_400))
            }
        };
        if due {
            self.rotate(now)?;
            return Ok(true);
        }
        if dropped {
            self.save()?;
        }
        Ok(dropped)
    }

    /// The JWK Set the portal publishes at `now`.
    pub fn jwks(&self, now: u64) -> Value {
        let keys: Vec<Value> = self
            .keys
            .iter()
            .filter(|key| key.published(now))
            .map(Key::jwk)
            .collect();
        json!({ "keys": keys })
    }

    /// `claims` signed with the current key in the JWS compact form, with
    /// `typ` in the header when one is given.
    pub fn sign(&self, typ: Option<&str>, claims: &Value) -> Result<String, String> {
        let key = self
            .current()
            .ok_or_else(|| "the portal has no signing key yet".to_owned())?;
        let mut header = Map::new();
        header.insert("alg".to_owned(), Value::from("RS256"));
        header.insert("kid".to_owned(), Value::from(key.kid.as_str()));
        if let Some(typ) = typ {
            header.insert("typ".to_owned(), Value::from(typ));
        }
        let header = serde_json::to_vec(&Value::Object(header))
            .map_err(|error| format!("a token's header could not be written: {error}"))?;
        let payload = serde_json::to_vec(claims)
            .map_err(|error| format!("a token's claims could not be written: {error}"))?;
        let input = format!(
            "{}.{}",
            BASE64URL_NOPAD.encode(&header),
            BASE64URL_NOPAD.encode(&payload)
        );
        let mut signed = vec![0; key.pair.public_modulus_len()];
        key.pair
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut signed,
            )
            .map_err(|error| format!("a token could not be signed: {error}"))?;
        Ok(format!("{input}.{}", BASE64URL_NOPAD.encode(&signed)))
    }

    /// The claims of `token` when one of the keys published at `now` signed
    /// it with RS256. Expiry is the caller's to judge.
    pub fn verify(&self, token: &str, now: u64) -> Result<Map<String, Value>, String> {
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signed), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("a token is three base64url parts joined by dots".to_owned());
        };
        let decoded = |part: &str, what: &str| {
            BASE64URL_NOPAD
                .decode(part.as_bytes())
                .map_err(|error| format!("a token's {what} is not base64url: {error}"))
        };
        let head: Map<String, Value> = serde_json::from_slice(&decoded(header, "header")?)
            .map_err(|error| format!("a token's header is not a JSON object: {error}"))?;
        if head.get("alg").and_then(Value::as_str) != Some("RS256") {
            return Err("a token is not signed with RS256".to_owned());
        }
        let kid = head
            .get("kid")
            .and_then(Value::as_str)
            .ok_or_else(|| "a token names no key".to_owned())?;
        let key = self
            .keys
            .iter()
            .find(|key| key.kid == kid && key.published(now))
            .ok_or_else(|| {
                format!("a token names the key {kid}, which the portal does not publish")
            })?;
        UnparsedPublicKey::new(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            key.pair.public_key().as_ref(),
        )
        .verify(
            format!("{header}.{payload}").as_bytes(),
            &decoded(signed, "signature")?,
        )
        .map_err(|error| format!("a token's signature does not verify: {error}"))?;
        serde_json::from_slice(&decoded(payload, "claims")?)
            .map_err(|error| format!("a token's claims are not a JSON object: {error}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    fn store() -> (crate::files::WorkDir, SigningKeys) {
        let dir = crate::files::WorkDir::new("oidckeys").unwrap();
        let keys = SigningKeys::open(&dir.file(FILE)).unwrap();
        (dir, keys)
    }

    #[test]
    fn the_rotation_interval_is_7_to_365_days_and_90_unless_set() {
        let read = |value: Option<&str>| {
            rotation_days(&|name| {
                assert_eq!(name, "OIDC_KEY_ROTATION_DAYS");
                Ok(value.map(str::to_owned))
            })
        };
        assert_eq!(read(None), Ok(90));
        assert_eq!(read(Some(" ")), Ok(90));
        assert_eq!(read(Some("7")), Ok(7));
        assert_eq!(read(Some(" 365 ")), Ok(365));
        for bad in ["6", "366", "0", "ninety", "-1"] {
            let error = read(Some(bad)).unwrap_err();
            assert!(error.contains("OIDC_KEY_ROTATION_DAYS"), "{error}");
        }
    }

    #[test]
    fn the_key_id_is_the_rfc_7638_thumbprint() {
        let n = concat!(
            "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAt",
            "VT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn6",
            "4tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FD",
            "W2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n9",
            "1CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINH",
            "aQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        );
        assert_eq!(
            thumbprint(n, "AQAB"),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn the_first_key_is_a_2048_bit_rsa_key_published_with_its_thumbprint() {
        let (_dir, mut keys) = store();
        assert_eq!(keys.jwks(0), json!({ "keys": [] }));
        assert!(keys.ensure(1_000, DEFAULT_ROTATION_DAYS).unwrap());
        let set = keys.jwks(1_000);
        let jwk = &set["keys"][0];
        assert_eq!(set["keys"].as_array().unwrap().len(), 1);
        assert_eq!(jwk["kty"], "RSA");
        assert_eq!(jwk["use"], "sig");
        assert_eq!(jwk["alg"], "RS256");
        assert_eq!(jwk["e"], "AQAB");
        let n = BASE64URL_NOPAD
            .decode(jwk["n"].as_str().unwrap().as_bytes())
            .unwrap();
        assert_eq!(n.len(), 256);
        assert!(n[0] >= 0x80);
        assert_eq!(
            jwk["kid"],
            thumbprint(jwk["n"].as_str().unwrap(), jwk["e"].as_str().unwrap())
        );
        assert!(!keys.ensure(2_000, DEFAULT_ROTATION_DAYS).unwrap());
    }

    #[test]
    fn a_signed_token_verifies_and_a_changed_one_does_not() {
        let (_dir, mut keys) = store();
        keys.ensure(0, DEFAULT_ROTATION_DAYS).unwrap();
        let claims = json!({ "iss": "https://vpn.example.com:8444", "sub": "a1", "nonce": "n-1" });
        let token = keys.sign(Some("JWT"), &claims).unwrap();
        let read = keys.verify(&token, 10).unwrap();
        assert_eq!(Value::Object(read), claims);
        let header: Value = serde_json::from_slice(
            &BASE64URL_NOPAD
                .decode(token.split('.').next().unwrap().as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["kid"], keys.jwks(0)["keys"][0]["kid"]);

        let mut parts: Vec<&str> = token.split('.').collect();
        let forged =
            BASE64URL_NOPAD.encode(br#"{"iss":"https://vpn.example.com:8444","sub":"a2"}"#);
        parts[1] = &forged;
        assert!(keys.verify(&parts.join("."), 10).is_err());
        let unsigned = format!(
            "{}.{}.",
            BASE64URL_NOPAD.encode(br#"{"alg":"none"}"#),
            token.split('.').nth(1).unwrap()
        );
        assert!(keys.verify(&unsigned, 10).is_err());
        assert!(keys.verify("not.a token", 10).is_err());
    }

    #[test]
    fn a_rotated_key_stays_published_for_seven_days_and_still_verifies() {
        let (_dir, mut keys) = store();
        keys.ensure(0, 90).unwrap();
        let old = keys.sign(None, &json!({ "sub": "a1" })).unwrap();
        assert!(!keys.ensure(90 * DAY - 1, 90).unwrap());
        assert!(keys.ensure(90 * DAY, 90).unwrap());
        assert_eq!(keys.current_created(), Some(90 * DAY));
        assert_eq!(keys.jwks(90 * DAY)["keys"].as_array().unwrap().len(), 2);
        assert!(keys.verify(&old, 90 * DAY + 1).is_ok());
        let new = keys.sign(None, &json!({ "sub": "a1" })).unwrap();
        assert_ne!(old.split('.').next(), new.split('.').next());

        assert!(keys.ensure(97 * DAY, 90).unwrap());
        assert_eq!(keys.jwks(97 * DAY)["keys"].as_array().unwrap().len(), 1);
        assert!(keys.verify(&old, 97 * DAY).is_err());
        assert!(keys.verify(&new, 97 * DAY).is_ok());
    }

    #[test]
    fn rotating_now_replaces_the_key_before_its_time() {
        let (_dir, mut keys) = store();
        keys.ensure(0, 90).unwrap();
        keys.rotate(5 * DAY).unwrap();
        assert_eq!(keys.current_created(), Some(5 * DAY));
        assert_eq!(keys.jwks(5 * DAY)["keys"].as_array().unwrap().len(), 2);
        assert!(!keys.ensure(6 * DAY, 90).unwrap());
    }

    #[test]
    fn the_keys_survive_a_reopen_in_a_private_file() {
        let (dir, mut keys) = store();
        keys.ensure(0, 90).unwrap();
        keys.rotate(DAY).unwrap();
        let token = keys.sign(None, &json!({ "sub": "a1" })).unwrap();
        let path = dir.file(FILE);
        let again = SigningKeys::open(&path).unwrap();
        assert_eq!(again.jwks(DAY), keys.jwks(DAY));
        assert!(again.verify(&token, DAY).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_key_whose_kept_id_differs_is_refused() {
        let (dir, mut keys) = store();
        keys.ensure(0, 90).unwrap();
        let path = dir.file(FILE);
        let text = fs::read_to_string(&path).unwrap();
        let kid = keys.jwks(0)["keys"][0]["kid"].as_str().unwrap().to_owned();
        fs::write(&path, text.replace(&kid, "another-id")).unwrap();
        assert!(SigningKeys::open(&path).unwrap_err().contains("another-id"));
    }
}
