//! Signing in through another OpenID Connect provider, as OpenID Connect
//! Core 1.0, OpenID Connect Discovery 1.0, RFC 7636 (PKCE) and RFC 9700
//! (OAuth 2.0 security practice) describe it: the provider's discovery
//! document, the authorization request with a state, a nonce and an S256
//! code challenge, the token request, the provider's signing keys, and the
//! checks an ID token passes before ocpanel uses its claims. The HTTP
//! requests are the caller's; this module works on the documents and tokens
//! they bring back.

use aws_lc_rs::signature::{self, RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::secret;
use crate::totp::percent_encode;

/// Seconds an ID token's times may differ from this server's clock.
pub const CLOCK_SKEW: u64 = 60;

/// The ID token algorithms ocpanel checks. `none`, and the HMAC algorithms a
/// provider signs with the client secret, are refused.
const ALGORITHMS: [&str; 4] = ["RS256", "PS256", "ES256", "ES384"];

/// What ocpanel reads from a provider's discovery document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    /// The issuer ID tokens must name, as the document gives it.
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
}

/// The address of the discovery document of the provider at `issuer`.
pub fn discovery_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// Whether a sign-in may use `url`: https, or http to this machine for a
/// provider tested locally. An address with a user name in it is refused.
pub fn secure_url(url: &str) -> bool {
    let (rest, local_only) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (rest, false),
        (None, Some(rest)) => (rest, true),
        (None, None) => return false,
    };
    let authority = match rest.find(['/', '?', '#']) {
        Some(end) => &rest[..end],
        None => rest,
    };
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if !local_only {
        return true;
    }
    let host = if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => &authority[..=end],
            None => return false,
        }
    } else {
        match authority.rfind(':') {
            Some(colon) => &authority[..colon],
            None => authority,
        }
    };
    matches!(host, "127.0.0.1" | "[::1]" | "localhost")
}

/// Reads the discovery document `document` of the provider configured at
/// `issuer`. Its issuer must be the configured one, a trailing slash aside
/// (Discovery 1.0 section 4.3), and every address in it must pass
/// `secure_url`.
pub fn parse_discovery(document: &str, issuer: &str) -> Result<Discovery, String> {
    let value: Value = serde_json::from_str(document)
        .map_err(|error| format!("the discovery document is not JSON: {error}"))?;
    let Some(object) = value.as_object() else {
        return Err("the discovery document is not a JSON object".to_owned());
    };
    let text = |name: &str| -> Result<Option<String>, String> {
        match object.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(other) => Err(format!(
                "the discovery document's {name} is {other}, not a string"
            )),
        }
    };
    let required = |name: &str| -> Result<String, String> {
        text(name)?.ok_or_else(|| format!("the discovery document has no {name}"))
    };
    let named = required("issuer")?;
    if named.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(format!(
            "the discovery document names the issuer {named}, not {issuer}"
        ));
    }
    let discovery = Discovery {
        issuer: named,
        authorization_endpoint: required("authorization_endpoint")?,
        token_endpoint: required("token_endpoint")?,
        jwks_uri: required("jwks_uri")?,
        userinfo_endpoint: text("userinfo_endpoint")?,
        end_session_endpoint: text("end_session_endpoint")?,
    };
    let addresses = [
        ("issuer", Some(&discovery.issuer)),
        (
            "authorization_endpoint",
            Some(&discovery.authorization_endpoint),
        ),
        ("token_endpoint", Some(&discovery.token_endpoint)),
        ("jwks_uri", Some(&discovery.jwks_uri)),
        ("userinfo_endpoint", discovery.userinfo_endpoint.as_ref()),
        (
            "end_session_endpoint",
            discovery.end_session_endpoint.as_ref(),
        ),
    ];
    for (name, address) in addresses {
        if let Some(address) = address
            && !secure_url(address)
        {
            return Err(format!(
                "the discovery document's {name} {address} is not an https address"
            ));
        }
    }
    Ok(discovery)
}

/// The S256 code challenge of `verifier` (RFC 7636 section 4.2).
pub fn code_challenge(verifier: &str) -> String {
    BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes()))
}

/// A sign-in sent to the provider: the address to send the browser to, and
/// the state, nonce and code verifier the server stores until it comes back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    pub url: String,
    pub state: String,
    pub nonce: String,
    pub verifier: String,
}

/// Starts a sign-in at the provider of `discovery` for the client
/// `client_id`, coming back to `redirect_uri`, with the `openid` scope and
/// `scopes`. The state, the nonce and the verifier are each 256 random bits.
pub fn start(
    discovery: &Discovery,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
) -> Result<Started, String> {
    let state = secret::token()?;
    let nonce = secret::token()?;
    let verifier = secret::token()?;
    let mut scope = vec!["openid".to_owned()];
    for extra in scopes {
        if !scope.contains(extra) {
            scope.push(extra.clone());
        }
    }
    let challenge = code_challenge(&verifier);
    let query = form(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", &scope.join(" ")),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let separator = if discovery.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    Ok(Started {
        url: format!("{}{separator}{query}", discovery.authorization_endpoint),
        state,
        nonce,
        verifier,
    })
}

/// Name and value pairs joined as a query string or form body, each value
/// percent-encoded.
fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{name}={}", percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The form body of the token request that trades `code` for tokens (RFC
/// 6749 section 4.1.3, with RFC 7636's verifier).
pub fn token_form(code: &str, redirect_uri: &str, verifier: &str) -> String {
    form(&[
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
    ])
}

/// The Authorization header of a token request with client_secret_basic: the
/// client ID and the secret, each form-encoded, joined with a colon and
/// base64-encoded (RFC 6749 section 2.3.1).
pub fn basic_credentials(client_id: &str, client_secret: &str) -> String {
    let joined = format!(
        "{}:{}",
        percent_encode(client_id),
        percent_encode(client_secret)
    );
    format!("Basic {}", BASE64.encode(joined.as_bytes()))
}

/// The tokens a token request brings back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tokens {
    pub id_token: String,
    /// The bearer token for UserInfo and, at Microsoft, for Graph.
    pub access_token: Option<String>,
}

/// Reads a token response with HTTP status `status`: the tokens, or the
/// provider's error code and description.
pub fn parse_tokens(status: u16, body: &str) -> Result<Tokens, String> {
    let value: Value = serde_json::from_str(body)
        .map_err(|error| format!("the token response (HTTP {status}) is not JSON: {error}"))?;
    if !(200..300).contains(&status) || value.get("error").is_some() {
        let description = match value.get("error_description").and_then(Value::as_str) {
            Some(text) => format!(": {text}"),
            None => String::new(),
        };
        return Err(match value.get("error").and_then(Value::as_str) {
            Some(code) => {
                format!("the provider refused the code (HTTP {status}): {code}{description}")
            }
            None => format!(
                "the provider refused the code (HTTP {status}) without an error code{description}"
            ),
        });
    }
    let Some(id_token) = value.get("id_token").and_then(Value::as_str) else {
        return Err("the token response has no id_token".to_owned());
    };
    let access_token = match value.get("access_token").and_then(Value::as_str) {
        Some(token) => {
            let kind = value.get("token_type").and_then(Value::as_str);
            if !kind.is_some_and(|kind| kind.eq_ignore_ascii_case("bearer")) {
                return Err(format!(
                    "the token response's token_type is {kind:?}, not Bearer"
                ));
            }
            Some(token.to_owned())
        }
        None => None,
    };
    Ok(Tokens {
        id_token: id_token.to_owned(),
        access_token,
    })
}

/// A provider's signing key, from its JWK Set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jwk {
    pub kid: Option<String>,
    key: Key,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    Ec { curve: Curve, point: Vec<u8> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
}

impl Curve {
    /// The length of one coordinate, in bytes.
    fn coordinate_len(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
        }
    }
}

/// The base64url member `name` of a JWK, decoded.
fn member(key: &Map<String, Value>, name: &str) -> Result<Vec<u8>, String> {
    let Some(text) = key.get(name).and_then(Value::as_str) else {
        return Err(format!("a key in the JWK Set has no {name}"));
    };
    BASE64URL_NOPAD
        .decode(text.as_bytes())
        .map_err(|error| format!("a key's {name} in the JWK Set is not base64url: {error}"))
}

/// Reads a JWK Set: its RSA, P-256 and P-384 keys meant for signatures. Keys
/// of other kinds or for encryption are left out, and a set with none left
/// is refused.
pub fn parse_jwks(document: &str) -> Result<Vec<Jwk>, String> {
    let value: Value = serde_json::from_str(document)
        .map_err(|error| format!("the JWK Set is not JSON: {error}"))?;
    let Some(keys) = value.get("keys").and_then(Value::as_array) else {
        return Err("the JWK Set has no keys list".to_owned());
    };
    let mut usable = Vec::new();
    for entry in keys {
        let Some(key) = entry.as_object() else {
            return Err("the JWK Set has a key that is not a JSON object".to_owned());
        };
        if let Some(used_for) = key.get("use").and_then(Value::as_str)
            && used_for != "sig"
        {
            continue;
        }
        let kid = key.get("kid").and_then(Value::as_str).map(str::to_owned);
        let found = match key.get("kty").and_then(Value::as_str) {
            Some("RSA") => Key::Rsa {
                n: member(key, "n")?,
                e: member(key, "e")?,
            },
            Some("EC") => {
                let curve = match key.get("crv").and_then(Value::as_str) {
                    Some("P-256") => Curve::P256,
                    Some("P-384") => Curve::P384,
                    _ => continue,
                };
                let (x, y) = (member(key, "x")?, member(key, "y")?);
                let len = curve.coordinate_len();
                if x.len() != len || y.len() != len {
                    return Err(format!(
                        "an EC key in the JWK Set has coordinates of {} and {} bytes, not {len}",
                        x.len(),
                        y.len()
                    ));
                }
                let mut point = Vec::with_capacity(1 + 2 * len);
                point.push(0x04);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                Key::Ec { curve, point }
            }
            _ => continue,
        };
        usable.push(Jwk { kid, key: found });
    }
    if usable.is_empty() {
        return Err("the JWK Set has no RSA, P-256 or P-384 signing key".to_owned());
    }
    Ok(usable)
}

/// What an ID token must match.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now: u64,
}

/// Why an ID token was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// No key in the set has the token's key ID. The caller reads the set
    /// again once, since the provider may have rotated its keys.
    UnknownKey(String),
    /// The token fails the check the text names.
    Invalid(String),
}

fn invalid(text: impl Into<String>) -> Refused {
    Refused::Invalid(text.into())
}

/// Whether `key` matches the algorithm `alg`.
fn fits(key: &Key, alg: &str) -> bool {
    match (key, alg) {
        (Key::Rsa { .. }, "RS256" | "PS256") => true,
        (Key::Ec { curve, .. }, "ES256") => *curve == Curve::P256,
        (Key::Ec { curve, .. }, "ES384") => *curve == Curve::P384,
        _ => false,
    }
}

/// Whether `signature` over `message` verifies with `key` under `alg`.
fn verifies(key: &Key, alg: &str, message: &[u8], signature: &[u8]) -> bool {
    let rsa = |parameters: &'static RsaParameters, n: &[u8], e: &[u8]| {
        RsaPublicKeyComponents { n, e }
            .verify(parameters, message, signature)
            .is_ok()
    };
    match (key, alg) {
        (Key::Rsa { n, e }, "RS256") => rsa(&signature::RSA_PKCS1_2048_8192_SHA256, n, e),
        (Key::Rsa { n, e }, "PS256") => rsa(&signature::RSA_PSS_2048_8192_SHA256, n, e),
        (Key::Ec { point, .. }, "ES256") => {
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                .verify(message, signature)
                .is_ok()
        }
        (Key::Ec { point, .. }, "ES384") => {
            UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point)
                .verify(message, signature)
                .is_ok()
        }
        _ => false,
    }
}

/// Decodes the part `name` of the token `token` to a JSON object.
fn part(token: &str, text: &str, name: &str) -> Result<Map<String, Value>, Refused> {
    let bytes = BASE64URL_NOPAD
        .decode(text.as_bytes())
        .map_err(|error| invalid(format!("{token}'s {name} is not base64url: {error}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| invalid(format!("{token}'s {name} is not a JSON object: {error}")))
}

/// A NumericDate claim of the token `token` in whole seconds.
fn seconds(token: &str, claims: &Map<String, Value>, name: &str) -> Result<Option<u64>, Refused> {
    match claims.get(name) {
        None => Ok(None),
        Some(value) => match value.as_f64() {
            Some(number) if number >= 0.0 => Ok(Some(number as u64)),
            _ => Err(invalid(format!("{token}'s {name} is {value}, not a time"))),
        },
    }
}

/// Checks `token` and returns its claims. The token must be a JWS in compact
/// form, signed with an algorithm in `ALGORITHMS` by a key in `keys`. Its
/// `iss` must be `issuer`, and its `aud` must contain `audience`. `exp` must
/// not have passed, and `iat` and any `nbf` must not be in the future, each
/// with `CLOCK_SKEW` seconds of grace. Refusals call the token `name` and the
/// audience `role`.
fn verify_signed(
    token: &str,
    keys: &[Jwk],
    name: &str,
    issuer: &str,
    (role, audience): (&str, &str),
    now: u64,
) -> Result<Map<String, Value>, Refused> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() == 5 {
        return Err(invalid(format!(
            "{name} is encrypted, which ocpanel does not accept"
        )));
    }
    let [header_text, payload_text, signature_text] = parts[..] else {
        return Err(invalid(format!("{name} is not a JWS in compact form")));
    };
    let header = part(name, header_text, "header")?;
    if header.contains_key("crit") {
        return Err(invalid(format!(
            "{name}'s header has critical extensions ocpanel does not know"
        )));
    }
    let Some(alg) = header.get("alg").and_then(Value::as_str) else {
        return Err(invalid(format!("{name}'s header names no algorithm")));
    };
    if !ALGORITHMS.contains(&alg) {
        return Err(invalid(format!(
            "{name} is signed with {alg}, which ocpanel does not accept"
        )));
    }
    let kid = header.get("kid").and_then(Value::as_str);
    let named: Vec<&Jwk> = match kid {
        Some(kid) => keys
            .iter()
            .filter(|jwk| jwk.kid.as_deref() == Some(kid))
            .collect(),
        None => keys.iter().collect(),
    };
    if named.is_empty() {
        return Err(Refused::UnknownKey(match kid {
            Some(kid) => kid.to_owned(),
            None => "no key ID".to_owned(),
        }));
    }
    let candidates: Vec<&Jwk> = named
        .into_iter()
        .filter(|jwk| fits(&jwk.key, alg))
        .collect();
    if candidates.is_empty() {
        return Err(invalid(format!("{name}'s key is not a key for {alg}")));
    }
    let signature_bytes = BASE64URL_NOPAD
        .decode(signature_text.as_bytes())
        .map_err(|error| invalid(format!("{name}'s signature is not base64url: {error}")))?;
    let message = format!("{header_text}.{payload_text}");
    if !candidates
        .iter()
        .any(|jwk| verifies(&jwk.key, alg, message.as_bytes(), &signature_bytes))
    {
        return Err(invalid(format!("{name}'s signature does not verify")));
    }
    let claims = part(name, payload_text, "claims")?;

    match claims.get("iss").and_then(Value::as_str) {
        Some(named_issuer) if named_issuer == issuer => {}
        other => {
            return Err(invalid(format!(
                "{name}'s issuer is {other:?}, not {issuer}"
            )));
        }
    }
    let audiences = audiences_of(name, &claims)?;
    if !audiences.contains(&audience) {
        return Err(invalid(format!(
            "{name} is for {audiences:?}, not {role} {audience}"
        )));
    }
    match seconds(name, &claims, "exp")? {
        Some(exp) if exp.saturating_add(CLOCK_SKEW) > now => {}
        Some(exp) => return Err(invalid(format!("{name} expired at {exp}"))),
        None => return Err(invalid(format!("{name} has no expiry"))),
    }
    match seconds(name, &claims, "iat")? {
        Some(iat) if iat <= now.saturating_add(CLOCK_SKEW) => {}
        Some(iat) => {
            return Err(invalid(format!(
                "{name} was issued in the future, at {iat}"
            )));
        }
        None => return Err(invalid(format!("{name} has no issue time"))),
    }
    if let Some(nbf) = seconds(name, &claims, "nbf")?
        && nbf > now.saturating_add(CLOCK_SKEW)
    {
        return Err(invalid(format!("{name} is not valid before {nbf}")));
    }
    Ok(claims)
}

/// The audiences a token's `aud` claim names: its one string, or its list.
fn audiences_of<'a>(name: &str, claims: &'a Map<String, Value>) -> Result<Vec<&'a str>, Refused> {
    match claims.get("aud") {
        Some(Value::String(one)) => Ok(vec![one.as_str()]),
        Some(Value::Array(many)) => Ok(many.iter().filter_map(Value::as_str).collect()),
        other => Err(invalid(format!("{name}'s audience is {other:?}"))),
    }
}

/// Checks an ID token as OpenID Connect Core 1.0 section 3.1.3.7 requires for the
/// code flow, and returns its claims. It makes the checks of
/// `verify_signed`, with the client ID as the audience. `azp` must equal the
/// client ID when `aud` lists more than one audience or when `azp` is
/// present. `nonce` must equal the sign-in's, and the token must have a
/// `sub`.
pub fn verify_id_token(
    token: &str,
    keys: &[Jwk],
    expected: &Expected,
) -> Result<Map<String, Value>, Refused> {
    let claims = verify_signed(
        token,
        keys,
        "the ID token",
        expected.issuer,
        ("the client", expected.client_id),
        expected.now,
    )?;
    let several = audiences_of("the ID token", &claims)?.len() > 1;
    let azp = claims.get("azp").and_then(Value::as_str);
    if (several || azp.is_some()) && azp != Some(expected.client_id) {
        return Err(invalid(format!(
            "the ID token's authorized party is {azp:?}, not the client {}",
            expected.client_id
        )));
    }
    match claims.get("nonce").and_then(Value::as_str) {
        Some(nonce) if secret::equal(nonce.as_bytes(), expected.nonce.as_bytes()) => {}
        Some(_) => return Err(invalid("the ID token's nonce is not this sign-in's")),
        None => return Err(invalid("the ID token has no nonce")),
    }
    match claims.get("sub").and_then(Value::as_str) {
        Some(sub) if !sub.is_empty() => {}
        _ => return Err(invalid("the ID token names no subject")),
    }
    Ok(claims)
}

/// Checks a Cloudflare Access application token the way Cloudflare tells a
/// server behind Access to, and returns its claims. It makes the checks of
/// `verify_signed`, with the team's domain URL `team` as the issuer and the
/// application's AUD tag `aud` as the audience.
pub fn verify_access_token(
    token: &str,
    keys: &[Jwk],
    team: &str,
    aud: &str,
    now: u64,
) -> Result<Map<String, Value>, Refused> {
    verify_signed(
        token,
        keys,
        "the Access token",
        team,
        ("the application", aud),
        now,
    )
}

/// The claims of a UserInfo response, refused unless its `sub` is the ID
/// token's `sub` (OpenID Connect Core 1.0 section 5.3.2).
pub fn parse_userinfo(body: &str, sub: &str) -> Result<Map<String, Value>, String> {
    let value: Value = serde_json::from_str(body)
        .map_err(|error| format!("the UserInfo response is not JSON: {error}"))?;
    let Value::Object(claims) = value else {
        return Err("the UserInfo response is not a JSON object".to_owned());
    };
    match claims.get("sub").and_then(Value::as_str) {
        Some(named) if named == sub => Ok(claims),
        other => Err(format!(
            "the UserInfo response is for the subject {other:?}, not the ID token's {sub}"
        )),
    }
}

/// The groups in the claim `name` of `claims`: its strings when it is a list,
/// its one string when it is a string, and none when it is missing.
pub fn groups(claims: &Map<String, Value>, name: &str) -> Vec<String> {
    match claims.get(name) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(one)) => vec![one.clone()],
        _ => Vec::new(),
    }
}

/// Whether Microsoft Entra ID left the groups out of `claims` for being too
/// many: its overage claim, `_claim_names` naming `groups`, or `hasgroups`.
pub fn groups_overage(claims: &Map<String, Value>) -> bool {
    let named = claims
        .get("_claim_names")
        .and_then(Value::as_object)
        .is_some_and(|names| names.contains_key("groups"));
    named || claims.get("hasgroups").and_then(Value::as_bool) == Some(true)
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::{KeyPair, KeySize};
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
    use serde_json::json;

    use super::*;
    use crate::oidckeys::SigningKeys;

    const ISSUER: &str = "https://id.example.com/realms/staff";
    const CLIENT: &str = "ocpanel";
    const NONCE: &str = "n-0S6_WzA2Mj";
    const NOW: u64 = 1_800_000_000;

    fn expected() -> Expected<'static> {
        Expected {
            issuer: ISSUER,
            client_id: CLIENT,
            nonce: NONCE,
            now: NOW,
        }
    }

    fn claims() -> Value {
        json!({
            "iss": ISSUER, "aud": CLIENT, "sub": "248289761001", "nonce": NONCE,
            "iat": NOW - 10, "exp": NOW + 300, "email": "ida@example.com",
            "groups": ["vpn-admins", "staff"]
        })
    }

    /// The portal's own signing keys, made in a work folder, for real RS256
    /// tokens and their JWK Set.
    fn rsa_keys() -> (crate::files::WorkDir, SigningKeys, Vec<Jwk>) {
        let dir = crate::files::WorkDir::new("oidcclient").unwrap();
        let mut keys = SigningKeys::open(&dir.file("oidc-keys.json")).unwrap();
        keys.ensure(NOW, 90).unwrap();
        let jwks = parse_jwks(&keys.jwks(NOW).to_string()).unwrap();
        (dir, keys, jwks)
    }

    /// `claims` as a compact JWS with header `header`, signed by `sign`.
    fn jws(header: &Value, claims: &Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        let header = BASE64URL_NOPAD.encode(header.to_string().as_bytes());
        let payload = BASE64URL_NOPAD.encode(claims.to_string().as_bytes());
        let signature = sign(format!("{header}.{payload}").as_bytes());
        format!("{header}.{payload}.{}", BASE64URL_NOPAD.encode(&signature))
    }

    /// A P-256 key and its JWK.
    fn ec_key(kid: &str) -> (EcdsaKeyPair, Jwk) {
        let pair = EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = pair.public_key().as_ref();
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "kid": kid, "use": "sig",
            "x": BASE64URL_NOPAD.encode(&point[1..33]),
            "y": BASE64URL_NOPAD.encode(&point[33..65]),
        });
        let parsed = parse_jwks(&json!({ "keys": [jwk] }).to_string()).unwrap();
        (pair, parsed.into_iter().next().unwrap())
    }

    #[test]
    fn discovery_reads_the_endpoints_of_the_named_issuer() {
        let document = json!({
            "issuer": format!("{ISSUER}/"),
            "authorization_endpoint": format!("{ISSUER}/auth"),
            "token_endpoint": format!("{ISSUER}/token"),
            "jwks_uri": format!("{ISSUER}/certs"),
            "userinfo_endpoint": format!("{ISSUER}/userinfo"),
        });
        let read = parse_discovery(&document.to_string(), ISSUER).unwrap();
        assert_eq!(read.issuer, format!("{ISSUER}/"));
        assert_eq!(read.token_endpoint, format!("{ISSUER}/token"));
        assert_eq!(read.end_session_endpoint, None);
        assert_eq!(
            discovery_url(&format!("{ISSUER}/")),
            format!("{ISSUER}/.well-known/openid-configuration")
        );
    }

    #[test]
    fn discovery_refuses_another_issuer_a_missing_endpoint_and_plain_http() {
        let base = json!({
            "issuer": ISSUER,
            "authorization_endpoint": format!("{ISSUER}/auth"),
            "token_endpoint": format!("{ISSUER}/token"),
            "jwks_uri": format!("{ISSUER}/certs"),
        });
        let mut other = base.clone();
        other["issuer"] = json!("https://id.example.org");
        assert!(
            parse_discovery(&other.to_string(), ISSUER)
                .unwrap_err()
                .contains("not")
        );
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove("jwks_uri");
        assert!(
            parse_discovery(&missing.to_string(), ISSUER)
                .unwrap_err()
                .contains("jwks_uri")
        );
        let mut plain = base.clone();
        plain["token_endpoint"] = json!("http://id.example.com/token");
        assert!(
            parse_discovery(&plain.to_string(), ISSUER)
                .unwrap_err()
                .contains("token_endpoint")
        );
        assert!(parse_discovery("[]", ISSUER).is_err());
    }

    #[test]
    fn only_https_or_http_to_this_machine_counts_as_secure() {
        for good in [
            "https://id.example.com/x",
            "https://id.example.com:8443",
            "http://127.0.0.1:9000/token",
            "http://localhost/auth",
            "http://[::1]:8080/",
        ] {
            assert!(secure_url(good), "{good}");
        }
        for bad in [
            "http://id.example.com/token",
            "http://127.0.0.1.example.com/",
            "https://user@id.example.com/",
            "https:///path",
            "ftp://id.example.com",
            "",
        ] {
            assert!(!secure_url(bad), "{bad}");
        }
    }

    #[test]
    fn the_code_challenge_is_rfc_7636_s256() {
        assert_eq!(
            code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn a_started_sign_in_sends_state_nonce_and_challenge() {
        let discovery = Discovery {
            issuer: ISSUER.to_owned(),
            authorization_endpoint: format!("{ISSUER}/auth?prompt=login"),
            token_endpoint: format!("{ISSUER}/token"),
            jwks_uri: format!("{ISSUER}/certs"),
            userinfo_endpoint: None,
            end_session_endpoint: None,
        };
        let scopes = ["email".to_owned(), "openid".to_owned(), "groups".to_owned()];
        let started = start(
            &discovery,
            CLIENT,
            "https://vpn.example.com/signin/callback",
            &scopes,
        )
        .unwrap();
        assert!(
            started
                .url
                .starts_with(&format!("{ISSUER}/auth?prompt=login&response_type=code&"))
        );
        assert!(
            started.url.contains("&scope=openid%20email%20groups&"),
            "{}",
            started.url
        );
        assert!(
            started
                .url
                .contains("redirect_uri=https%3A%2F%2Fvpn.example.com%2Fsignin%2Fcallback")
        );
        assert!(started.url.contains(&format!("&state={}&", started.state)));
        assert!(started.url.contains(&format!("&nonce={}&", started.nonce)));
        assert!(started.url.contains(&format!(
            "&code_challenge={}&code_challenge_method=S256",
            code_challenge(&started.verifier)
        )));
        assert_ne!(started.state, started.nonce);
        assert_eq!(started.verifier.len(), 43);
    }

    #[test]
    fn the_token_request_sends_the_verifier_and_basic_credentials() {
        assert_eq!(
            token_form("a code", "https://vpn.example.com/cb", "v-1"),
            "grant_type=authorization_code&code=a%20code&redirect_uri=https%3A%2F%2Fvpn.example.com%2Fcb&code_verifier=v-1"
        );
        let header = basic_credentials("ocpanel", "s:cr3t");
        let decoded = BASE64
            .decode(header.trim_start_matches("Basic ").as_bytes())
            .unwrap();
        assert_eq!(decoded, b"ocpanel:s%3Acr3t");
    }

    #[test]
    fn token_responses_give_tokens_or_the_providers_error() {
        let ok = parse_tokens(
            200,
            r#"{"id_token":"a.b.c","access_token":"at","token_type":"bearer"}"#,
        )
        .unwrap();
        assert_eq!(ok.id_token, "a.b.c");
        assert_eq!(ok.access_token.as_deref(), Some("at"));
        let refused = parse_tokens(
            400,
            r#"{"error":"invalid_grant","error_description":"code expired"}"#,
        )
        .unwrap_err();
        assert!(refused.contains("invalid_grant: code expired"), "{refused}");
        assert!(
            parse_tokens(200, r#"{"access_token":"at","token_type":"Bearer"}"#)
                .unwrap_err()
                .contains("id_token")
        );
        assert!(
            parse_tokens(
                200,
                r#"{"id_token":"a.b.c","access_token":"at","token_type":"mac"}"#
            )
            .is_err()
        );
        assert!(parse_tokens(502, "<html>").is_err());
    }

    #[test]
    fn a_jwk_set_gives_its_signing_keys_and_leaves_out_the_rest() {
        let (_dir, _keys, rsa) = rsa_keys();
        assert_eq!(rsa.len(), 1);
        let set = json!({ "keys": [
            { "kty": "RSA", "use": "enc", "kid": "e1", "n": "AQAB", "e": "AQAB" },
            { "kty": "OKP", "crv": "Ed25519", "kid": "o1", "x": "AA" },
            { "kty": "EC", "crv": "P-521", "kid": "p5", "x": "AA", "y": "AA" },
        ]});
        assert!(parse_jwks(&set.to_string()).unwrap_err().contains("no RSA"));
        let short = json!({ "keys": [{ "kty": "EC", "crv": "P-256", "x": "AAAA", "y": "AAAA" }] });
        assert!(
            parse_jwks(&short.to_string())
                .unwrap_err()
                .contains("coordinates")
        );
        assert!(parse_jwks(r#"{"keys":[{"kty":"RSA","n":"%%","e":"AQAB"}]}"#).is_err());
    }

    #[test]
    fn a_token_signed_by_the_providers_rs256_key_passes_every_check() {
        let (_dir, keys, jwks) = rsa_keys();
        let token = keys.sign(None, &claims()).unwrap();
        let read = verify_id_token(&token, &jwks, &expected()).unwrap();
        assert_eq!(read["sub"], "248289761001");
        assert_eq!(groups(&read, "groups"), ["vpn-admins", "staff"]);
    }

    #[test]
    fn es256_and_ps256_tokens_verify_with_their_keys() {
        let (pair, jwk) = ec_key("ec-1");
        let rng = SystemRandom::new();
        let token = jws(
            &json!({ "alg": "ES256", "kid": "ec-1" }),
            &claims(),
            |message| pair.sign(&rng, message).unwrap().as_ref().to_vec(),
        );
        verify_id_token(&token, std::slice::from_ref(&jwk), &expected()).unwrap();

        let rsa = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let public = rsa.public_key();
        let set = json!({ "keys": [{
            "kty": "RSA", "kid": "ps-1",
            "n": BASE64URL_NOPAD.encode(public.modulus().big_endian_without_leading_zero()),
            "e": BASE64URL_NOPAD.encode(public.exponent().big_endian_without_leading_zero()),
        }]});
        let rsa_jwks = parse_jwks(&set.to_string()).unwrap();
        let token = jws(
            &json!({ "alg": "PS256", "kid": "ps-1" }),
            &claims(),
            |message| {
                let mut signed = vec![0; rsa.public_modulus_len()];
                rsa.sign(&signature::RSA_PSS_SHA256, &rng, message, &mut signed)
                    .unwrap();
                signed
            },
        );
        verify_id_token(&token, &rsa_jwks, &expected()).unwrap();
    }

    #[test]
    fn none_hmac_and_encrypted_tokens_are_refused() {
        let (_dir, _keys, jwks) = rsa_keys();
        for alg in ["none", "HS256"] {
            let token = jws(&json!({ "alg": alg }), &claims(), |_| b"x".to_vec());
            let refused = verify_id_token(&token, &jwks, &expected()).unwrap_err();
            assert!(
                matches!(&refused, Refused::Invalid(text) if text.contains(alg)),
                "{refused:?}"
            );
        }
        assert!(matches!(
            verify_id_token("a.b.c.d.e", &jwks, &expected()),
            Err(Refused::Invalid(text)) if text.contains("encrypted")
        ));
        assert!(verify_id_token("only.two", &jwks, &expected()).is_err());
    }

    #[test]
    fn an_unknown_key_id_is_reported_apart_from_a_bad_signature() {
        let (_dir, keys, jwks) = rsa_keys();
        let (pair, _jwk) = ec_key("rotated-in");
        let rng = SystemRandom::new();
        let token = jws(
            &json!({ "alg": "ES256", "kid": "rotated-in" }),
            &claims(),
            |message| pair.sign(&rng, message).unwrap().as_ref().to_vec(),
        );
        assert_eq!(
            verify_id_token(&token, &jwks, &expected()),
            Err(Refused::UnknownKey("rotated-in".to_owned()))
        );
        let signed = keys.sign(None, &claims()).unwrap();
        let mut forged: Vec<&str> = signed.split('.').collect();
        let other = keys.sign(None, &json!({ "sub": "someone-else" })).unwrap();
        forged[2] = other.split('.').nth(2).unwrap();
        assert!(matches!(
            verify_id_token(&forged.join("."), &jwks, &expected()),
            Err(Refused::Invalid(text)) if text.contains("signature")
        ));
    }

    #[test]
    fn an_access_token_is_checked_against_the_team_and_the_application() {
        const TEAM: &str = "https://yourteam.cloudflareaccess.com";
        const AUD: &str = "32eafc7626e974616deaf0dc3ce63d7bcbed58a2731e84d06bc3cdf1b53c4228";
        let (_dir, keys, jwks) = rsa_keys();
        let access = || {
            json!({
                "aud": [AUD], "email": "user@example.com", "exp": NOW + 60, "iat": NOW,
                "nbf": NOW, "iss": TEAM, "type": "app", "identity_nonce": "6ei69kawdKzMIAPF",
                "sub": "7335d417-61da-459d-899c-0a01c76a2f94", "country": "US"
            })
        };
        let token = keys.sign(None, &access()).unwrap();
        let verified = verify_access_token(&token, &jwks, TEAM, AUD, NOW).unwrap();
        assert_eq!(verified["sub"], "7335d417-61da-459d-899c-0a01c76a2f94");
        let refused =
            |token: &str, needle: &str| match verify_access_token(token, &jwks, TEAM, AUD, NOW) {
                Err(Refused::Invalid(text)) => {
                    assert!(text.starts_with("the Access token"), "{text}");
                    assert!(text.contains(needle), "{needle}: {text}");
                }
                other => panic!("{needle}: {other:?}"),
            };
        let changed = |change: &dyn Fn(&mut Value)| {
            let mut claims = access();
            change(&mut claims);
            keys.sign(None, &claims).unwrap()
        };
        refused(
            &changed(&|c| c["iss"] = json!("https://elsewhere.cloudflareaccess.com")),
            "issuer",
        );
        refused(
            &changed(&|c| c["aud"] = json!(["another-application"])),
            "not the application",
        );
        refused(
            &changed(&|c| c["exp"] = json!(NOW - CLOCK_SKEW - 1)),
            "expired",
        );
        refused(
            &changed(&|c| c["nbf"] = json!(NOW + CLOCK_SKEW + 5)),
            "not valid before",
        );
        let other = changed(&|c| c["sub"] = json!("someone-else"));
        let swapped = format!(
            "{}.{}",
            other.rsplit_once('.').unwrap().0,
            token.rsplit_once('.').unwrap().1
        );
        refused(&swapped, "signature does not verify");
        assert!(matches!(
            verify_access_token(&token, &[], TEAM, AUD, NOW),
            Err(Refused::UnknownKey(_))
        ));
    }

    #[test]
    fn each_claim_check_refuses_a_token_that_fails_it() {
        let (_dir, keys, jwks) = rsa_keys();
        let check = |change: &dyn Fn(&mut Value), needle: &str| {
            let mut changed = claims();
            change(&mut changed);
            let token = keys.sign(None, &changed).unwrap();
            match verify_id_token(&token, &jwks, &expected()) {
                Err(Refused::Invalid(text)) => assert!(text.contains(needle), "{needle}: {text}"),
                other => panic!("{needle}: {other:?}"),
            }
        };
        check(&|c| c["iss"] = json!("https://id.example.org"), "issuer");
        check(&|c| c["aud"] = json!("another-app"), "not the client");
        check(
            &|c| c["aud"] = json!([CLIENT, "another-app"]),
            "authorized party",
        );
        check(&|c| c["azp"] = json!("another-app"), "authorized party");
        check(&|c| c["exp"] = json!(NOW - CLOCK_SKEW - 1), "expired");
        check(
            &|c| {
                c.as_object_mut().unwrap().remove("exp");
            },
            "no expiry",
        );
        check(&|c| c["iat"] = json!(NOW + CLOCK_SKEW + 5), "future");
        check(
            &|c| c["nbf"] = json!(NOW + CLOCK_SKEW + 5),
            "not valid before",
        );
        check(&|c| c["nonce"] = json!("another"), "nonce");
        check(
            &|c| {
                c.as_object_mut().unwrap().remove("nonce");
            },
            "no nonce",
        );
        check(&|c| c["sub"] = json!(""), "subject");
        check(&|c| c["exp"] = json!("tomorrow"), "not a time");

        let mut several = claims();
        several["aud"] = json!([CLIENT, "another-app"]);
        several["azp"] = json!(CLIENT);
        verify_id_token(&keys.sign(None, &several).unwrap(), &jwks, &expected()).unwrap();
        let mut late = claims();
        late["exp"] = json!(NOW - CLOCK_SKEW + 1);
        verify_id_token(&keys.sign(None, &late).unwrap(), &jwks, &expected()).unwrap();
    }

    #[test]
    fn userinfo_must_name_the_same_subject() {
        assert_eq!(
            parse_userinfo(
                r#"{"sub":"248289761001","email":"ida@example.com"}"#,
                "248289761001"
            )
            .unwrap()["email"],
            "ida@example.com"
        );
        assert!(parse_userinfo(r#"{"sub":"other"}"#, "248289761001").is_err());
        assert!(parse_userinfo("eyJ.signed.jwt", "248289761001").is_err());
    }

    #[test]
    fn groups_come_from_a_list_or_one_string_and_entra_marks_overage() {
        let read = |value: Value| value.as_object().unwrap().clone();
        assert_eq!(
            groups(&read(json!({ "roles": "vpn-admins" })), "roles"),
            ["vpn-admins"]
        );
        assert!(groups(&read(json!({})), "groups").is_empty());
        assert!(groups_overage(&read(json!({
            "_claim_names": { "groups": "src1" },
            "_claim_sources": { "src1": { "endpoint": "https://graph.windows.net/x" } }
        }))));
        assert!(groups_overage(&read(json!({ "hasgroups": true }))));
        assert!(!groups_overage(&read(json!({ "groups": ["a"] }))));
    }
}
