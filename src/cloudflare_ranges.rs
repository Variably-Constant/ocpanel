//! Cloudflare's published address ranges, which the panel's, the portal's
//! and the web apps' ports admit when they sit behind Cloudflare's proxy
//! with Access set up (PANEL_ACCESS_PROXIED). The helper reads Cloudflare's
//! IPs API at start and every CHECK_EVERY after; the list's etag changes
//! with the list, so a read with the etag kept changes nothing. The last
//! list read is kept in a file, so a restart admits it at once; until a read
//! has succeeded, no range is admitted.

use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::net::Network;

/// Cloudflare's IPs API: its IPv4 and IPv6 ranges, and the list's etag.
pub const IPS_URL: &str = "https://api.cloudflare.com/client/v4/ips";

/// How often the helper reads the list again after the read at start.
pub const CHECK_EVERY: Duration = Duration::from_secs(5 * 60);

/// The file in the panel's data folder the helper keeps the list in.
pub const RANGES_FILE: &str = "cloudflare-ranges.json";

/// The ranges the ports behind Cloudflare's proxy admit now: the list kept,
/// none before the first read, and none unless `settings` put the panel or
/// the portal behind Cloudflare's proxy.
pub fn in_force(settings: &crate::config::Settings) -> Result<Vec<Network>, String> {
    match &settings.access {
        Some(access) if access.proxied => match kept(&settings.data_dir.join(RANGES_FILE))? {
            Some(ranges) => ranges.networks(),
            None => Ok(Vec::new()),
        },
        _unproxied => Ok(Vec::new()),
    }
}

/// The ports that admit Cloudflare's ranges under `settings`: the panel's
/// when Access fronts it, the portal's and its web apps' when Access fronts
/// the portal; none unless PANEL_ACCESS_PROXIED is true.
pub fn ports(settings: &crate::config::Settings) -> Vec<u16> {
    let Some(access) = settings.access.as_ref().filter(|access| access.proxied) else {
        return Vec::new();
    };
    let mut ports = Vec::new();
    if access.panel_aud.is_some() {
        ports.push(settings.port);
    }
    if let (Some(_aud), Some(portal)) = (&access.portal_aud, &settings.portal) {
        ports.extend([portal.port, portal.apps_port]);
    }
    ports
}

/// How long a read may wait to connect, and how long it may take in all.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest reply read, in bytes.
const MAX_REPLY: u64 = 1 << 20;

/// Cloudflare's ranges as one read gave them, as the file keeps them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ranges {
    /// The list's version as the API names it; a changed list has a new one.
    pub etag: String,
    /// The IPv4 ranges, then the IPv6 ones, in CIDR notation.
    pub networks: Vec<String>,
}

impl Ranges {
    /// The ranges as networks; an entry the file holds that is not one is an
    /// error.
    pub fn networks(&self) -> Result<Vec<Network>, String> {
        self.networks
            .iter()
            .map(|text| {
                Network::parse(text)
                    .map_err(|error| format!("a kept Cloudflare range {text:?}: {error}"))
            })
            .collect()
    }
}

/// The API's reply, as far as it is read.
#[derive(Deserialize)]
struct Reply {
    success: bool,
    result: Option<Listed>,
}

/// The list in the API's reply.
#[derive(Deserialize)]
struct Listed {
    ipv4_cidrs: Vec<String>,
    ipv6_cidrs: Vec<String>,
    etag: String,
}

/// The ranges in the API's reply `body`. A reply that says it failed, has
/// no etag, lists no range of a family, or names something other than a
/// network of the family its list is for, is refused, so that the list kept
/// stays in force.
pub fn parse(body: &str) -> Result<Ranges, String> {
    let reply: Reply = serde_json::from_str(body)
        .map_err(|error| format!("Cloudflare's IPs API answered something unreadable: {error}"))?;
    if !reply.success {
        return Err("Cloudflare's IPs API answered that it failed".to_owned());
    }
    let Some(listed) = reply.result else {
        return Err("Cloudflare's IPs API answered without a list".to_owned());
    };
    if listed.etag.trim().is_empty() {
        return Err("Cloudflare's IPs API answered a list without an etag".to_owned());
    }
    let mut networks = Vec::new();
    for (texts, ipv4, family) in [
        (&listed.ipv4_cidrs, true, "IPv4"),
        (&listed.ipv6_cidrs, false, "IPv6"),
    ] {
        if texts.is_empty() {
            return Err(format!("Cloudflare's IPs API listed no {family} range"));
        }
        for text in texts {
            let network = Network::parse(text).map_err(|error| {
                format!("Cloudflare's IPs API listed {text:?} as an {family} range: {error}")
            })?;
            if network.is_ipv4() != ipv4 {
                return Err(format!(
                    "Cloudflare's IPs API listed {text:?} among its {family} ranges"
                ));
            }
            networks.push(network.to_string());
        }
    }
    Ok(Ranges {
        etag: listed.etag,
        networks,
    })
}

/// The ranges `path` keeps from the last read that succeeded; none when no
/// read ever has.
pub fn kept(path: &Path) -> Result<Option<Ranges>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map(Some)
            .map_err(|error| format!("{}: {error}", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Keeps `ranges` in `path`, in place of what it held.
pub fn keep(path: &Path, ranges: &Ranges) -> Result<(), String> {
    let text = serde_json::to_string_pretty(ranges)
        .map_err(|error| format!("the Cloudflare ranges could not be written: {error}"))?;
    crate::files::write_private(path, text.as_bytes())
}

/// Reads Cloudflare's ranges from its IPs API over the crate's TLS
/// settings: connected within CONNECT_TIMEOUT, answered whole within
/// REPLY_TIMEOUT, at most MAX_REPLY bytes, and no redirect followed.
#[cfg(unix)]
pub fn read() -> Result<Ranges, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(REPLY_TIMEOUT))
        .tls_config(crate::tls::client())
        .build()
        .into();
    let mut response = agent
        .get(IPS_URL)
        .call()
        .map_err(|error| format!("{IPS_URL} cannot be reached: {error}"))?;
    let status = response.status().as_u16();
    let body = response
        .body_mut()
        .with_config()
        .limit(MAX_REPLY)
        .read_to_string()
        .map_err(|error| format!("{IPS_URL}'s reply cannot be read: {error}"))?;
    if status != 200 {
        return Err(format!("{IPS_URL} answered with status {status}"));
    }
    parse(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPLY: &str = r#"{"result":{"ipv4_cidrs":["173.245.48.0/20","103.21.244.0/22"],"ipv6_cidrs":["2400:cb00::/32"],"etag":"38f79d050aa027e3be3865e495dcc9bc"},"success":true,"errors":[],"messages":[]}"#;

    #[test]
    fn the_api_s_reply_reads_as_its_ranges_and_etag() {
        let ranges = parse(REPLY).unwrap();
        assert_eq!(ranges.etag, "38f79d050aa027e3be3865e495dcc9bc");
        assert_eq!(
            ranges.networks,
            ["173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"]
        );
        assert_eq!(ranges.networks().unwrap().len(), 3);
    }

    #[test]
    fn a_reply_that_cannot_be_trusted_is_refused() {
        let failed = REPLY.replace(r#""success":true"#, r#""success":false"#);
        let no_etag = REPLY.replace("38f79d050aa027e3be3865e495dcc9bc", " ");
        let no_v6 = REPLY.replace(r#"["2400:cb00::/32"]"#, "[]");
        let mixed = REPLY.replace("103.21.244.0/22", "2606:4700::/32");
        let garbled = REPLY.replace("103.21.244.0/22", "not a range");
        for refused in [failed, no_etag, no_v6, mixed, garbled, "<html>".to_owned()] {
            assert!(parse(&refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn the_last_list_read_is_kept_across_restarts() {
        let dir = crate::testdir::TestDir::new();
        let path = dir.path().join("cloudflare-ranges.json");
        assert_eq!(kept(&path).unwrap(), None);
        let ranges = parse(REPLY).unwrap();
        keep(&path, &ranges).unwrap();
        assert_eq!(kept(&path).unwrap(), Some(ranges));
    }
}
