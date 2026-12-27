//! The HTTP side of a sign-in through an outside OpenID Connect provider:
//! reading its discovery document and keys, trading the code for tokens,
//! reading UserInfo, and reading a person's groups from the ID token, from
//! Microsoft Graph or from Google Workspace's Admin SDK. Every check on what
//! comes back is `crate::oidcclient`'s; this module makes the requests.

use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeyPair;
use aws_lc_rs::signature;
use data_encoding::BASE64URL_NOPAD;
use rustls_pki_types::PrivatePkcs8KeyDer;
use rustls_pki_types::pem::PemObject;
use serde_json::{Map, Value, json};

use crate::identities::{GroupSource, Preset, Provider};
use crate::oidcclient::{self, Discovery, Expected, Jwk, Refused, Tokens};
use crate::signin::{Pending, Verified};
use crate::totp::percent_encode;

/// How long connecting to a provider may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one request to a provider may take in all.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest response read from a provider, in bytes.
const MAX_BODY: u64 = 1 << 20;

/// The most pages of groups read from Microsoft Graph or Google.
const MAX_PAGES: usize = 20;

/// Seconds a provider's discovery document and keys are used before they
/// are read again.
pub const CACHE_FOR: u64 = 3600;

/// Microsoft Graph's address.
pub const GRAPH: &str = "https://graph.microsoft.com/v1.0";

/// Google Workspace's Admin SDK Directory API.
pub const GOOGLE_ADMIN: &str = "https://admin.googleapis.com/admin/directory/v1";

/// Google's token endpoint, when a service account key names none.
const GOOGLE_TOKEN: &str = "https://oauth2.googleapis.com/token";

/// The scope a Google service account is delegated for groups.
pub const GOOGLE_GROUPS_SCOPE: &str =
    "https://www.googleapis.com/auth/admin.directory.group.readonly";

/// The scope a Google service account is delegated to search users, which
/// a Google Workspace pull uses to find suspended accounts.
pub const GOOGLE_USERS_SCOPE: &str =
    "https://www.googleapis.com/auth/admin.directory.user.readonly";

/// A provider's discovery document and keys, as read at `fetched`.
#[derive(Debug, Clone)]
pub struct Cached {
    pub discovery: Discovery,
    pub keys: Vec<Jwk>,
    pub fetched: u64,
}

/// Where Microsoft Graph and Google's Admin SDK are, which tests point at a
/// stand-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sources {
    pub graph: String,
    pub google_admin: String,
}

impl Default for Sources {
    fn default() -> Sources {
        Sources {
            graph: GRAPH.to_owned(),
            google_admin: GOOGLE_ADMIN.to_owned(),
        }
    }
}

/// The HTTP client for `provider`: trusting its CA certificate alone when it
/// names one, else the public CAs.
pub fn agent(provider: &Provider) -> Result<ureq::Agent, String> {
    let tls = match &provider.ca_certificate {
        Some(pem) => crate::tls::trusting_pem(
            pem.as_bytes(),
            &format!("the CA certificate of the provider '{}'", provider.id),
        )?,
        None => crate::tls::client(),
    };
    Ok(with_tls(tls))
}

/// The HTTP client for the services whose certificates come from a public
/// CA: Cloudflare Access's keys, and Microsoft's for the device check.
pub fn public_agent() -> ureq::Agent {
    with_tls(crate::tls::client())
}

/// An HTTP client that uses `tls`, keeps the timeouts of every provider
/// request, and follows no redirects.
fn with_tls(tls: ureq::tls::TlsConfig) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(REQUEST_TIMEOUT))
        .max_redirects(0)
        .http_status_as_error(false)
        .tls_config(tls)
        .build()
        .into()
}

/// Reads the keys Cloudflare Access signs tokens with, for the team at
/// `team`, a URL such as `https://<team>.cloudflareaccess.com`.
pub fn access_keys(agent: &ureq::Agent, team: &str) -> Result<Vec<Jwk>, String> {
    let url = format!("{team}/cdn-cgi/access/certs");
    let body = get(agent, "Cloudflare Access's key set", &url, None, &[])?;
    oidcclient::parse_jwks(&body)
}

/// The status and body of a response, with at most `MAX_BODY` bytes read.
pub(crate) fn read(
    what: &str,
    sent: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<(u16, String), String> {
    let mut response = sent.map_err(|error| format!("cannot connect to {what}: {error}"))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
        .map_err(|error| format!("{what}'s response cannot be read: {error}"))?;
    Ok((status, body))
}

/// The body of a successful GET of `url`, with a bearer token and `headers`.
fn get(
    agent: &ureq::Agent,
    what: &str,
    url: &str,
    bearer: Option<&str>,
    headers: &[(&str, &str)],
) -> Result<String, String> {
    if !oidcclient::secure_url(url) {
        return Err(format!("{what} {url} is not an https address"));
    }
    let mut request = agent.get(url).header("Accept", "application/json");
    if let Some(token) = bearer {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let (status, body) = read(what, request.call())?;
    if !(200..300).contains(&status) {
        return Err(format!("{what} replied with HTTP {status}"));
    }
    Ok(body)
}

/// A form POST to `url` with `headers`: its status and body.
pub(crate) fn post_form(
    agent: &ureq::Agent,
    what: &str,
    url: &str,
    form: String,
    headers: &[(&str, &str)],
) -> Result<(u16, String), String> {
    if !oidcclient::secure_url(url) {
        return Err(format!("{what} {url} is not an https address"));
    }
    let mut request = agent
        .post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    read(what, request.send(form))
}

/// The JSON object in `body`, read from `what`.
pub(crate) fn object(body: &str, what: &str) -> Result<Map<String, Value>, String> {
    match serde_json::from_str(body) {
        Ok(Value::Object(object)) => Ok(object),
        Ok(other) => Err(format!("{what} is {other}, not a JSON object")),
        Err(error) => Err(format!("{what} is not JSON: {error}")),
    }
}

/// The key set at the discovery document's `jwks_uri`.
fn keys(agent: &ureq::Agent, discovery: &Discovery) -> Result<Vec<Jwk>, String> {
    let body = get(
        agent,
        "the provider's key set",
        &discovery.jwks_uri,
        None,
        &[],
    )?;
    oidcclient::parse_jwks(&body)
}

/// `provider`'s discovery document and keys, read now.
pub fn discover(agent: &ureq::Agent, provider: &Provider, now: u64) -> Result<Cached, String> {
    let url = oidcclient::discovery_url(&provider.issuer);
    let body = get(agent, "the provider's discovery document", &url, None, &[])?;
    let discovery = oidcclient::parse_discovery(&body, &provider.issuer)?;
    let keys = keys(agent, &discovery)?;
    Ok(Cached {
        discovery,
        keys,
        fetched: now,
    })
}

/// `cached` while it is for `provider`'s issuer and younger than
/// `CACHE_FOR`, else the discovery document and keys read again.
pub fn fresh(
    agent: &ureq::Agent,
    provider: &Provider,
    cached: Option<Cached>,
    now: u64,
) -> Result<Cached, String> {
    match cached {
        Some(cached)
            if now.saturating_sub(cached.fetched) < CACHE_FOR
                && cached.discovery.issuer.trim_end_matches('/')
                    == provider.issuer.trim_end_matches('/') =>
        {
            Ok(cached)
        }
        _ => discover(agent, provider, now),
    }
}

/// Trades `code` at the token endpoint: with the client secret in Basic
/// credentials, or, for a public client, with the client ID in the form.
fn exchange(
    agent: &ureq::Agent,
    provider: &Provider,
    discovery: &Discovery,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
) -> Result<Tokens, String> {
    let mut form = oidcclient::token_form(code, redirect_uri, verifier);
    let secret = provider.client_secret.expose();
    let credentials;
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if secret.is_empty() {
        form.push_str(&format!(
            "&client_id={}",
            percent_encode(&provider.client_id)
        ));
    } else {
        credentials = oidcclient::basic_credentials(&provider.client_id, secret);
        headers.push(("Authorization", &credentials));
    }
    let (status, body) = post_form(
        agent,
        "the provider's token endpoint",
        &discovery.token_endpoint,
        form,
        &headers,
    )?;
    oidcclient::parse_tokens(status, &body)
}

/// The claims of the ID token `token`, checked against keys read again once
/// when it names a key the cached set lacks.
fn verify(
    agent: &ureq::Agent,
    cached: &mut Cached,
    token: &str,
    expected: &Expected,
    now: u64,
) -> Result<Map<String, Value>, String> {
    match oidcclient::verify_id_token(token, &cached.keys, expected) {
        Ok(claims) => Ok(claims),
        Err(Refused::Invalid(text)) => Err(text),
        Err(Refused::UnknownKey(..)) => {
            cached.keys = keys(agent, &cached.discovery)?;
            cached.fetched = now;
            oidcclient::verify_id_token(token, &cached.keys, expected).map_err(|refused| {
                match refused {
                    Refused::UnknownKey(kid) => {
                        format!("the ID token's key {kid} is not in the provider's key set")
                    }
                    Refused::Invalid(text) => text,
                }
            })
        }
    }
}

/// A string claim of `claims`.
fn text(claims: &Map<String, Value>, name: &str) -> Option<String> {
    claims.get(name).and_then(Value::as_str).map(str::to_owned)
}

/// What the provider sent the browser back with: the code, at the redirect
/// address the sign-in named.
#[derive(Debug, Clone, Copy)]
pub struct Callback<'a> {
    pub code: &'a str,
    pub redirect_uri: &'a str,
}

/// Finishes the sign-in `pending` at `provider` with what the provider sent
/// back: trades the code, checks the ID token, reads UserInfo for the claims
/// the token lacks, checks a Google Workspace domain, and reads the person's
/// groups from the provider's source. `cached` takes any keys read again.
pub fn finish(
    agent: &ureq::Agent,
    provider: &Provider,
    cached: &mut Cached,
    sources: &Sources,
    pending: &Pending,
    callback: Callback,
    now: u64,
) -> Result<Verified, String> {
    let tokens = exchange(
        agent,
        provider,
        &cached.discovery,
        callback.code,
        callback.redirect_uri,
        &pending.verifier,
    )?;
    let issuer = cached.discovery.issuer.clone();
    let expected = Expected {
        issuer: &issuer,
        client_id: &provider.client_id,
        nonce: &pending.nonce,
        now,
    };
    let mut claims = verify(agent, cached, &tokens.id_token, &expected, now)?;
    let Some(subject) = text(&claims, "sub") else {
        return Err("the ID token names no subject".to_owned());
    };
    let overage = provider.preset == Preset::Entra && oidcclient::groups_overage(&claims);
    let wants_claim = match &provider.groups {
        GroupSource::Claim { name } => !claims.contains_key(name) && !overage,
        _ => false,
    };
    if (!claims.contains_key("email") || wants_claim)
        && let (Some(endpoint), Some(access)) = (
            cached.discovery.userinfo_endpoint.clone(),
            tokens.access_token.as_deref(),
        )
    {
        let body = get(
            agent,
            "the provider's UserInfo endpoint",
            &endpoint,
            Some(access),
            &[],
        )?;
        for (name, value) in oidcclient::parse_userinfo(&body, &subject)? {
            claims.entry(name).or_insert(value);
        }
    }
    let email = text(&claims, "email");
    if provider.preset == Preset::Google && !provider.allowed_domains.is_empty() {
        let domain = text(&claims, "hd");
        let allowed = domain.as_deref().is_some_and(|domain| {
            provider
                .allowed_domains
                .iter()
                .any(|known| known.eq_ignore_ascii_case(domain))
        });
        if !allowed {
            return Err(format!(
                "the Google account is from the Workspace domain {domain:?}, which is not allowed"
            ));
        }
    }
    let groups = match &provider.groups {
        GroupSource::Claim { name } => {
            if overage {
                graph_groups(agent, sources, tokens.access_token.as_deref())?
            } else {
                oidcclient::groups(&claims, name)
            }
        }
        GroupSource::MicrosoftGraph => {
            graph_groups(agent, sources, tokens.access_token.as_deref())?
        }
        GroupSource::GoogleAdmin {
            service_account,
            admin,
        } => {
            let Some(email) = email.as_deref() else {
                return Err("the Google ID token has no email to read groups for".to_owned());
            };
            google_groups(agent, sources, service_account.expose(), admin, email, now)?
        }
        GroupSource::None => Vec::new(),
    };
    Ok(Verified {
        issuer,
        subject,
        preferred_username: text(&claims, "preferred_username"),
        email,
        groups,
    })
}

/// Adds `name` to `groups` unless it is there.
fn add(groups: &mut Vec<String>, name: Option<&str>) {
    if let Some(name) = name
        && !groups.iter().any(|known| known == name)
    {
        groups.push(name.to_owned());
    }
}

/// The IDs and names of the signed-in person's groups, direct and nested,
/// from Microsoft Graph with the sign-in's access token.
fn graph_groups(
    agent: &ureq::Agent,
    sources: &Sources,
    access_token: Option<&str>,
) -> Result<Vec<String>, String> {
    let Some(token) = access_token else {
        return Err(
            "the token response has no access token to read groups from Microsoft Graph".to_owned(),
        );
    };
    let mut url = format!(
        "{}/me/transitiveMemberOf/microsoft.graph.group?$count=true&$select=id,displayName&$top=999",
        sources.graph
    );
    let mut groups = Vec::new();
    for _page in 0..MAX_PAGES {
        let body = get(
            agent,
            "Microsoft Graph",
            &url,
            Some(token),
            &[("ConsistencyLevel", "eventual")],
        )?;
        let page = object(&body, "Microsoft Graph's list of groups")?;
        for group in page
            .get("value")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            add(&mut groups, group.get("id").and_then(Value::as_str));
            add(
                &mut groups,
                group.get("displayName").and_then(Value::as_str),
            );
        }
        match page.get("@odata.nextLink").and_then(Value::as_str) {
            Some(next) if next.starts_with(&format!("{}/", sources.graph)) => url = next.to_owned(),
            Some(next) => {
                return Err(format!(
                    "Microsoft Graph's next page {next} is not at {}",
                    sources.graph
                ));
            }
            None => return Ok(groups),
        }
    }
    Err(format!(
        "Microsoft Graph listed more than {MAX_PAGES} pages of groups"
    ))
}

/// A JWT signed with a Google service account's key, for its access token
/// as `admin` with `scope` (RFC 7523).
fn google_assertion(
    client_email: &str,
    admin: &str,
    scope: &str,
    token_uri: &str,
    key_pem: &str,
    now: u64,
) -> Result<String, String> {
    let der = PrivatePkcs8KeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|error| format!("the service account's private key is not PEM: {error}"))?;
    let pair = KeyPair::from_pkcs8(der.secret_pkcs8_der())
        .map_err(|error| format!("the service account's private key is not an RSA key: {error}"))?;
    let header = BASE64URL_NOPAD.encode(
        json!({ "alg": "RS256", "typ": "JWT" })
            .to_string()
            .as_bytes(),
    );
    let claims = json!({
        "iss": client_email, "sub": admin, "scope": scope,
        "aud": token_uri, "iat": now, "exp": now + 3600,
    });
    let payload = BASE64URL_NOPAD.encode(claims.to_string().as_bytes());
    let message = format!("{header}.{payload}");
    let mut signed = vec![0; pair.public_modulus_len()];
    pair.sign(
        &signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        message.as_bytes(),
        &mut signed,
    )
    .map_err(|error| format!("the service account's key cannot sign: {error}"))?;
    Ok(format!("{message}.{}", BASE64URL_NOPAD.encode(&signed)))
}

/// The email addresses and names of `email`'s Google Workspace groups, from
/// the Admin SDK, read with `service_account`'s key acting as `admin`.
fn google_groups(
    agent: &ureq::Agent,
    sources: &Sources,
    service_account: &str,
    admin: &str,
    email: &str,
    now: u64,
) -> Result<Vec<String>, String> {
    let token = google_token(agent, service_account, admin, GOOGLE_GROUPS_SCOPE, now)?;
    let first = format!(
        "{}/groups?userKey={}&maxResults=200",
        sources.google_admin,
        percent_encode(email)
    );
    let mut url = first.clone();
    let mut groups = Vec::new();
    for _page in 0..MAX_PAGES {
        let body = get(agent, "Google's Admin SDK", &url, Some(&token), &[])?;
        let page = object(&body, "Google's list of groups")?;
        for group in page
            .get("groups")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            add(&mut groups, group.get("email").and_then(Value::as_str));
            add(&mut groups, group.get("name").and_then(Value::as_str));
        }
        match text(&page, "nextPageToken") {
            Some(next) => url = format!("{first}&pageToken={}", percent_encode(&next)),
            None => return Ok(groups),
        }
    }
    Err(format!(
        "Google listed more than {MAX_PAGES} pages of groups"
    ))
}

/// A person in a Google Workspace group: their account's ID and primary
/// email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleMember {
    pub id: String,
    pub email: String,
}

/// Every person in the Google Workspace group `group`, an email address or
/// ID, directly or through a group inside it, from the Admin SDK with
/// `token`. Every page is read.
pub fn google_members(
    agent: &ureq::Agent,
    sources: &Sources,
    token: &str,
    group: &str,
) -> Result<Vec<GoogleMember>, String> {
    let first = format!(
        "{}/groups/{}/members?includeDerivedMembership=true&maxResults=200",
        sources.google_admin,
        percent_encode(group)
    );
    let mut url = first.clone();
    let mut members = Vec::new();
    loop {
        let body = get(agent, "Google's Admin SDK", &url, Some(token), &[])?;
        let page = object(&body, &format!("Google's list of the members of {group}"))?;
        for member in page
            .get("members")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if member.get("type").and_then(Value::as_str) != Some("USER") {
                continue;
            }
            let (Some(id), Some(email)) = (
                member.get("id").and_then(Value::as_str),
                member.get("email").and_then(Value::as_str),
            ) else {
                return Err(format!(
                    "Google listed a member of {group} with no id or email"
                ));
            };
            members.push(GoogleMember {
                id: id.to_owned(),
                email: email.to_owned(),
            });
        }
        match text(&page, "nextPageToken") {
            Some(next) => url = format!("{first}&pageToken={}", percent_encode(&next)),
            None => return Ok(members),
        }
    }
}

/// The IDs of every suspended account in the Google Workspace account,
/// from the Admin SDK's user search with `token`, a token for
/// GOOGLE_USERS_SCOPE. Every page is read.
pub fn google_suspended(
    agent: &ureq::Agent,
    sources: &Sources,
    token: &str,
) -> Result<std::collections::BTreeSet<String>, String> {
    let first = format!(
        "{}/users?customer=my_customer&query={}",
        sources.google_admin,
        percent_encode("isSuspended=true")
    );
    let mut url = first.clone();
    let mut suspended = std::collections::BTreeSet::new();
    loop {
        let body = get(agent, "Google's Admin SDK", &url, Some(token), &[])?;
        let page = object(&body, "Google's list of suspended users")?;
        for user in page
            .get("users")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(id) = user.get("id").and_then(Value::as_str) else {
                return Err("Google listed a suspended user with no id".to_owned());
            };
            suspended.insert(id.to_owned());
        }
        match text(&page, "nextPageToken") {
            Some(next) => url = format!("{first}&pageToken={}", percent_encode(&next)),
            None => return Ok(suspended),
        }
    }
}

/// An access token with `scope`, from Google's token endpoint for
/// `service_account`'s key acting as `admin`.
pub fn google_token(
    agent: &ureq::Agent,
    service_account: &str,
    admin: &str,
    scope: &str,
    now: u64,
) -> Result<String, String> {
    let account = object(service_account, "the service account key")?;
    let (Some(client_email), Some(key)) = (
        text(&account, "client_email"),
        text(&account, "private_key"),
    ) else {
        return Err("the service account key has no client_email or private_key".to_owned());
    };
    let token_uri = match text(&account, "token_uri") {
        Some(uri) => uri,
        None => GOOGLE_TOKEN.to_owned(),
    };
    let assertion = google_assertion(&client_email, admin, scope, &token_uri, &key, now)?;
    let form = format!(
        "grant_type={}&assertion={}",
        percent_encode("urn:ietf:params:oauth:grant-type:jwt-bearer"),
        percent_encode(&assertion)
    );
    let (status, body) = post_form(agent, "Google's token endpoint", &token_uri, form, &[])?;
    let reply = object(&body, "Google's token response")?;
    let Some(token) = text(&reply, "access_token").filter(|_| (200..300).contains(&status)) else {
        return Err(format!(
            "Google refused the service account (HTTP {status}): {}",
            match (text(&reply, "error"), text(&reply, "error_description")) {
                (Some(code), Some(description)) => format!("{code}: {description}"),
                (Some(code), None) => code,
                _ => "no error code".to_owned(),
            }
        ));
    };
    Ok(token)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::thread;

    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{KeyPair as _, RsaPublicKeyComponents};
    use data_encoding::BASE64;

    use super::*;
    use crate::alerts::Secret;
    use crate::identities::{Applies, EmailFrom};
    use crate::oidckeys::SigningKeys;
    use crate::signin::Purpose;

    const NOW: u64 = 1_800_000_000;
    const CODE: &str = "the-code";
    const REDIRECT: &str = "https://vpn.example.com/signin/callback";

    /// A stand-in provider on a loopback port. `routes` maps a path prefix to
    /// the status and body served for it, each body made from the server's
    /// base address; it serves `count` requests and sends back each one.
    fn stand_in(
        count: usize,
        routes: impl Fn(&str) -> Vec<(String, &'static str, String)> + Send + 'static,
    ) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let table = routes(&base);
        let (sender, received) = mpsc::channel();
        thread::spawn(move || {
            for _served in 0..count {
                let (stream, _peer) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    request.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                request.push_str(&String::from_utf8(body).unwrap());
                let path = request.split(' ').nth(1).unwrap().to_owned();
                let (status, reply) =
                    match table.iter().find(|(prefix, _, _)| path.starts_with(prefix)) {
                        Some((_, status, reply)) => (*status, reply.clone()),
                        None => ("404 Not Found", "{}".to_owned()),
                    };
                // Recorded before the reply goes out, so a test's
                // try_iter() after its call returns finds every request.
                sender.send(request).unwrap();
                let mut stream = stream;
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .unwrap();
            }
        });
        (base, received)
    }

    fn provider(issuer: &str) -> Provider {
        Provider {
            id: "staff".to_owned(),
            name: "Staff sign-in".to_owned(),
            preset: Preset::Keycloak,
            issuer: issuer.to_owned(),
            client_id: "ocpanel".to_owned(),
            client_secret: Secret::new("s3cret".to_owned()),
            scopes: Vec::new(),
            applies: Applies::Both,
            groups: GroupSource::Claim {
                name: "groups".to_owned(),
            },
            allowed_domains: Vec::new(),
            ca_certificate: None,
            mappings: Vec::new(),
            email_from: EmailFrom::FirstSignIn,
        }
    }

    fn pending() -> Pending {
        Pending {
            provider: "staff".to_owned(),
            nonce: "nonce-1".to_owned(),
            verifier: "verifier-1".to_owned(),
            purpose: Purpose::SignIn,
            binding: [0; 32],
            from: "192.0.2.10".to_owned(),
            started: NOW,
        }
    }

    fn callback() -> Callback<'static> {
        Callback {
            code: CODE,
            redirect_uri: REDIRECT,
        }
    }

    fn signing_keys() -> (crate::files::WorkDir, SigningKeys) {
        let dir = crate::files::WorkDir::new("oidcexchange").unwrap();
        let mut keys = SigningKeys::open(&dir.file("oidc-keys.json")).unwrap();
        keys.ensure(NOW, 90).unwrap();
        (dir, keys)
    }

    fn discovery_body(base: &str) -> String {
        json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/auth"),
            "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/certs"),
            "userinfo_endpoint": format!("{base}/userinfo"),
        })
        .to_string()
    }

    fn id_token(keys: &SigningKeys, base: &str, extra: Value) -> String {
        let mut claims = json!({
            "iss": base, "aud": "ocpanel", "sub": "sub-ida", "nonce": "nonce-1",
            "iat": NOW, "exp": NOW + 300, "preferred_username": "ida",
        });
        for (name, value) in extra.as_object().unwrap() {
            claims[name] = value.clone();
        }
        keys.sign(None, &claims).unwrap()
    }

    fn tokens_body(token: &str) -> String {
        json!({ "id_token": token, "access_token": "access-1", "token_type": "Bearer" }).to_string()
    }

    #[test]
    fn a_sign_in_trades_the_code_checks_the_token_and_reads_userinfo() {
        let (_dir, keys) = signing_keys();
        let jwks = keys.jwks(NOW).to_string();
        let keys_for_server = keys;
        let (base, received) = stand_in(4, move |base| {
            let token = id_token(&keys_for_server, base, json!({ "groups": ["vpn-admins"] }));
            vec![
                (
                    "/.well-known/openid-configuration".to_owned(),
                    "200 OK",
                    discovery_body(base),
                ),
                ("/certs".to_owned(), "200 OK", jwks.clone()),
                ("/token".to_owned(), "200 OK", tokens_body(&token)),
                (
                    "/userinfo".to_owned(),
                    "200 OK",
                    json!({ "sub": "sub-ida", "email": "ida@example.com" }).to_string(),
                ),
            ]
        });
        let staff = provider(&base);
        let agent = agent(&staff).unwrap();
        let mut cached = fresh(&agent, &staff, None, NOW).unwrap();
        assert_eq!(cached.discovery.token_endpoint, format!("{base}/token"));
        let verified = finish(
            &agent,
            &staff,
            &mut cached,
            &Sources::default(),
            &pending(),
            callback(),
            NOW,
        )
        .unwrap();
        assert_eq!(verified.issuer, base);
        assert_eq!(verified.subject, "sub-ida");
        assert_eq!(verified.email.as_deref(), Some("ida@example.com"));
        assert_eq!(verified.preferred_username.as_deref(), Some("ida"));
        assert_eq!(verified.groups, ["vpn-admins"]);

        let requests: Vec<String> = received.try_iter().collect();
        let token_request = requests
            .iter()
            .find(|request| request.starts_with("POST /token"))
            .unwrap();
        assert!(token_request.contains("code=the-code"), "{token_request}");
        assert!(
            token_request.contains("code_verifier=verifier-1"),
            "{token_request}"
        );
        let basic = format!(
            "authorization: basic {}",
            BASE64.encode(b"ocpanel:s3cret").to_ascii_lowercase()
        );
        assert!(
            token_request.to_ascii_lowercase().contains(&basic),
            "{token_request}"
        );
        let userinfo = requests
            .iter()
            .find(|request| request.starts_with("GET /userinfo"))
            .unwrap();
        assert!(
            userinfo
                .to_ascii_lowercase()
                .contains("authorization: bearer access-1"),
            "{userinfo}"
        );
    }

    #[test]
    fn a_public_client_sends_its_id_in_the_form_and_no_credentials() {
        let (_dir, keys) = signing_keys();
        let jwks = keys.jwks(NOW).to_string();
        let (base, received) = stand_in(3, move |base| {
            let token = id_token(
                &keys,
                base,
                json!({ "email": "ida@example.com", "groups": [] }),
            );
            vec![
                (
                    "/.well-known/openid-configuration".to_owned(),
                    "200 OK",
                    discovery_body(base),
                ),
                ("/certs".to_owned(), "200 OK", jwks.clone()),
                ("/token".to_owned(), "200 OK", tokens_body(&token)),
            ]
        });
        let mut public = provider(&base);
        public.client_secret = Secret::new(String::new());
        let agent = agent(&public).unwrap();
        let mut cached = fresh(&agent, &public, None, NOW).unwrap();
        finish(
            &agent,
            &public,
            &mut cached,
            &Sources::default(),
            &pending(),
            callback(),
            NOW,
        )
        .unwrap();
        let token_request = received
            .try_iter()
            .find(|request| request.starts_with("POST /token"))
            .unwrap();
        assert!(
            token_request.contains("&client_id=ocpanel"),
            "{token_request}"
        );
        assert!(
            !token_request
                .to_ascii_lowercase()
                .contains("authorization:"),
            "{token_request}"
        );
    }

    #[test]
    fn a_token_from_a_rotated_key_reads_the_key_set_again() {
        let (_old_dir, old) = signing_keys();
        let stale = oidcclient::parse_jwks(&old.jwks(NOW).to_string()).unwrap();
        let (_dir, keys) = signing_keys();
        let jwks = keys.jwks(NOW).to_string();
        let (base, received) = stand_in(2, move |base| {
            let token = id_token(
                &keys,
                base,
                json!({ "email": "ida@example.com", "groups": [] }),
            );
            vec![
                ("/token".to_owned(), "200 OK", tokens_body(&token)),
                ("/certs".to_owned(), "200 OK", jwks.clone()),
            ]
        });
        let staff = provider(&base);
        let agent = agent(&staff).unwrap();
        let discovery = oidcclient::parse_discovery(&discovery_body(&base), &base).unwrap();
        let mut cached = Cached {
            discovery,
            keys: stale,
            fetched: NOW - 10,
        };
        finish(
            &agent,
            &staff,
            &mut cached,
            &Sources::default(),
            &pending(),
            callback(),
            NOW,
        )
        .unwrap();
        assert_eq!(cached.fetched, NOW);
        assert!(
            received
                .try_iter()
                .any(|request| request.starts_with("GET /certs"))
        );
    }

    #[test]
    fn the_providers_refusal_of_the_code_is_passed_on() {
        let (base, _received) = stand_in(1, |_base| {
            vec![(
                "/token".to_owned(),
                "400 Bad Request",
                r#"{"error":"invalid_grant","error_description":"code used"}"#.to_owned(),
            )]
        });
        let staff = provider(&base);
        let agent = agent(&staff).unwrap();
        let discovery = oidcclient::parse_discovery(&discovery_body(&base), &base).unwrap();
        let mut cached = Cached {
            discovery,
            keys: Vec::new(),
            fetched: NOW,
        };
        let error = finish(
            &agent,
            &staff,
            &mut cached,
            &Sources::default(),
            &pending(),
            callback(),
            NOW,
        )
        .unwrap_err();
        assert!(error.contains("invalid_grant: code used"), "{error}");
    }

    #[test]
    fn entra_overage_reads_every_page_of_groups_from_graph() {
        let (_dir, keys) = signing_keys();
        let jwks = keys.jwks(NOW).to_string();
        let (base, received) = stand_in(5, move |base| {
            let token = id_token(
                &keys,
                base,
                json!({
                    "email": "ida@example.com",
                    "_claim_names": { "groups": "src1" },
                    "_claim_sources": { "src1": { "endpoint": "https://graph.windows.net/x" } }
                }),
            );
            vec![
                ("/.well-known/openid-configuration".to_owned(), "200 OK", discovery_body(base)),
                ("/certs".to_owned(), "200 OK", jwks.clone()),
                ("/token".to_owned(), "200 OK", tokens_body(&token)),
                ("/graph/me/transitiveMemberOf/microsoft.graph.group?page=2".to_owned(), "200 OK",
                    json!({ "value": [{ "id": "g-3", "displayName": "Helpdesk" }] }).to_string()),
                ("/graph/me/".to_owned(), "200 OK", json!({
                    "value": [{ "id": "g-1", "displayName": "VPN admins" }, { "id": "g-2", "displayName": "Staff" }],
                    "@odata.nextLink": format!("{base}/graph/me/transitiveMemberOf/microsoft.graph.group?page=2"),
                }).to_string()),
            ]
        });
        let mut entra = provider(&base);
        entra.preset = Preset::Entra;
        let agent = agent(&entra).unwrap();
        let sources = Sources {
            graph: format!("{base}/graph"),
            google_admin: GOOGLE_ADMIN.to_owned(),
        };
        let mut cached = fresh(&agent, &entra, None, NOW).unwrap();
        let verified = finish(
            &agent,
            &entra,
            &mut cached,
            &sources,
            &pending(),
            callback(),
            NOW,
        )
        .unwrap();
        assert_eq!(
            verified.groups,
            ["g-1", "VPN admins", "g-2", "Staff", "g-3", "Helpdesk"]
        );
        let graph: Vec<String> = received
            .try_iter()
            .filter(|request| request.starts_with("GET /graph"))
            .collect();
        assert_eq!(graph.len(), 2);
        assert!(
            graph[0]
                .to_ascii_lowercase()
                .contains("consistencylevel: eventual"),
            "{}",
            graph[0]
        );
        assert!(
            graph[0].contains("$count=true&$select=id,displayName"),
            "{}",
            graph[0]
        );
    }

    #[test]
    fn google_members_are_read_page_by_page_leaving_out_groups() {
        let (base, received) = stand_in(2, |_base| {
            vec![
                (
                    "/admin/groups/staff%40example.com/members?includeDerivedMembership=true&maxResults=200&pageToken=p2"
                        .to_owned(),
                    "200 OK",
                    json!({ "members": [
                        { "id": "3", "email": "lee@example.com", "type": "USER", "status": "SUSPENDED" }
                    ] })
                    .to_string(),
                ),
                (
                    "/admin/groups/staff%40example.com/members".to_owned(),
                    "200 OK",
                    json!({
                        "members": [
                            { "id": "1", "email": "kim@example.com", "type": "USER", "status": "ACTIVE" },
                            { "id": "2", "email": "nested@example.com", "type": "GROUP" }
                        ],
                        "nextPageToken": "p2"
                    })
                    .to_string(),
                ),
            ]
        });
        let agent = agent(&provider(&base)).unwrap();
        let sources = Sources {
            graph: GRAPH.to_owned(),
            google_admin: format!("{base}/admin"),
        };
        let members =
            google_members(&agent, &sources, "google-access", "staff@example.com").unwrap();
        let member = |id: &str, email: &str| GoogleMember {
            id: id.to_owned(),
            email: email.to_owned(),
        };
        assert_eq!(
            members,
            [
                member("1", "kim@example.com"),
                member("3", "lee@example.com")
            ]
        );
        let first = received.recv().unwrap();
        let second = received.recv().unwrap();
        assert!(first.contains("includeDerivedMembership=true"), "{first}");
        assert!(second.contains("pageToken=p2"), "{second}");
        assert!(
            first
                .to_ascii_lowercase()
                .contains("authorization: bearer google-access"),
            "{first}"
        );
    }

    #[test]
    fn suspended_google_accounts_come_from_the_user_search_page_by_page() {
        let (base, received) = stand_in(2, |_base| {
            vec![
                (
                    "/admin/users?customer=my_customer&query=isSuspended%3Dtrue&pageToken=p2"
                        .to_owned(),
                    "200 OK",
                    json!({ "users": [{ "id": "3", "suspended": true }] }).to_string(),
                ),
                (
                    "/admin/users?customer=my_customer&query=isSuspended%3Dtrue".to_owned(),
                    "200 OK",
                    json!({ "users": [{ "id": "2", "suspended": true }], "nextPageToken": "p2" })
                        .to_string(),
                ),
            ]
        });
        let agent = agent(&provider(&base)).unwrap();
        let sources = Sources {
            graph: GRAPH.to_owned(),
            google_admin: format!("{base}/admin"),
        };
        let suspended = google_suspended(&agent, &sources, "users-access").unwrap();
        assert_eq!(
            suspended.into_iter().collect::<Vec<_>>(),
            ["2".to_owned(), "3".to_owned()]
        );
        let first = received.recv().unwrap();
        assert!(
            first
                .to_ascii_lowercase()
                .contains("authorization: bearer users-access"),
            "{first}"
        );
        assert!(received.recv().unwrap().contains("pageToken=p2"));
    }

    #[test]
    fn google_groups_come_through_a_signed_service_account_assertion() {
        let (_dir, keys) = signing_keys();
        let jwks = keys.jwks(NOW).to_string();
        let account_key = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let der = account_key.as_der().unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            BASE64.encode(der.as_ref())
        );
        let public = account_key.public_key();
        let (n, e) = (
            public.modulus().big_endian_without_leading_zero().to_vec(),
            public.exponent().big_endian_without_leading_zero().to_vec(),
        );
        let (base, received) = stand_in(5, move |base| {
            let token = id_token(
                &keys,
                base,
                json!({ "email": "ida@example.com", "hd": "example.com" }),
            );
            vec![
                (
                    "/.well-known/openid-configuration".to_owned(),
                    "200 OK",
                    discovery_body(base),
                ),
                ("/certs".to_owned(), "200 OK", jwks.clone()),
                ("/token".to_owned(), "200 OK", tokens_body(&token)),
                (
                    "/google-token".to_owned(),
                    "200 OK",
                    json!({ "access_token": "google-access", "token_type": "Bearer" }).to_string(),
                ),
                (
                    "/admin/groups".to_owned(),
                    "200 OK",
                    json!({
                        "groups": [{ "email": "vpn-admins@example.com", "name": "VPN admins" }]
                    })
                    .to_string(),
                ),
            ]
        });
        let account = json!({
            "type": "service_account", "client_email": "ocpanel@project.iam.gserviceaccount.com",
            "private_key": pem, "token_uri": format!("{base}/google-token"),
        });
        let mut google = provider(&base);
        google.preset = Preset::Google;
        google.allowed_domains = vec!["example.com".to_owned()];
        google.groups = GroupSource::GoogleAdmin {
            service_account: Secret::new(account.to_string()),
            admin: "reader@example.com".to_owned(),
        };
        let agent = agent(&google).unwrap();
        let sources = Sources {
            graph: GRAPH.to_owned(),
            google_admin: format!("{base}/admin"),
        };
        let mut cached = fresh(&agent, &google, None, NOW).unwrap();
        let verified = finish(
            &agent,
            &google,
            &mut cached,
            &sources,
            &pending(),
            callback(),
            NOW,
        )
        .unwrap();
        assert_eq!(verified.groups, ["vpn-admins@example.com", "VPN admins"]);

        let requests: Vec<String> = received.try_iter().collect();
        let exchange = requests
            .iter()
            .find(|request| request.starts_with("POST /google-token"))
            .unwrap();
        let assertion = exchange.split("assertion=").nth(1).unwrap().trim();
        let parts: Vec<&str> = assertion.split('.').collect();
        let claims: Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(parts[1].as_bytes()).unwrap()).unwrap();
        assert_eq!(claims["sub"], "reader@example.com");
        assert_eq!(claims["scope"], GOOGLE_GROUPS_SCOPE);
        RsaPublicKeyComponents { n: &n, e: &e }
            .verify(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                format!("{}.{}", parts[0], parts[1]).as_bytes(),
                &BASE64URL_NOPAD.decode(parts[2].as_bytes()).unwrap(),
            )
            .unwrap();
        let listed = requests
            .iter()
            .find(|request| request.starts_with("GET /admin/groups"))
            .unwrap();
        assert!(listed.contains("userKey=ida%40example.com"), "{listed}");
        assert!(
            listed
                .to_ascii_lowercase()
                .contains("authorization: bearer google-access"),
            "{listed}"
        );
    }

    #[test]
    fn a_google_account_from_another_domain_is_refused() {
        let (_dir, keys) = signing_keys();
        let jwks = keys.jwks(NOW).to_string();
        let (base, _received) = stand_in(3, move |base| {
            let token = id_token(
                &keys,
                base,
                json!({ "email": "eve@elsewhere.com", "hd": "elsewhere.com" }),
            );
            vec![
                (
                    "/.well-known/openid-configuration".to_owned(),
                    "200 OK",
                    discovery_body(base),
                ),
                ("/certs".to_owned(), "200 OK", jwks.clone()),
                ("/token".to_owned(), "200 OK", tokens_body(&token)),
            ]
        });
        let mut google = provider(&base);
        google.preset = Preset::Google;
        google.allowed_domains = vec!["example.com".to_owned()];
        google.groups = GroupSource::None;
        let agent = agent(&google).unwrap();
        let mut cached = fresh(&agent, &google, None, NOW).unwrap();
        let error = finish(
            &agent,
            &google,
            &mut cached,
            &Sources::default(),
            &pending(),
            callback(),
            NOW,
        )
        .unwrap_err();
        assert!(error.contains("elsewhere.com"), "{error}");
    }

    #[test]
    fn plain_http_to_another_machine_is_never_requested() {
        let staff = provider("https://id.example.com");
        let agent = agent(&staff).unwrap();
        let error = get(&agent, "the test", "http://id.example.com/x", None, &[]).unwrap_err();
        assert!(error.contains("not an https address"), "{error}");
    }
}
