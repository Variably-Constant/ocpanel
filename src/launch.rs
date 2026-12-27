//! The launch message: everything the web process needs to serve, which the
//! helper writes to the web process's standard input and then closes, and
//! sends again when the web process requests it after a SIGHUP. The web
//! process opens no files of its own but the views the helper publishes,
//! which it maps read-only.

use std::fmt;
use std::io::Read;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::app_certs::Certificates;
use crate::private_key::HIDDEN_KEY;

/// The longest launch message accepted, in bytes.
pub const MAX_LAUNCH: u64 = 1 << 20;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    /// The TCP port to listen on.
    pub port: u16,
    /// The host name or address browsers use, without a port: requests for
    /// any host but this and the public address's are refused.
    pub host: String,
    /// PANEL_PUBLIC_URL: the panel's address behind a proxy, if it has one.
    pub public_url: Option<String>,
    /// The networks whose addresses may connect, as CIDR text.
    pub allowed: Vec<String>,
    /// The certificate chain in PEM, the panel's own certificate first.
    pub chain_pem: String,
    /// The private key in PEM.
    pub key_pem: String,
    /// The CA in PEM whose client certificates a browser must present, or
    /// none when client certificates are not required.
    pub client_ca_pem: Option<String>,
    /// Whether the web process's TLS uses only FIPS-approved algorithms, as
    /// PANEL_FIPS_MODE says.
    pub fips_mode: bool,
    /// The ocserv version in the image, for the sidebar.
    pub ocserv_version: String,
    /// The image's own version, for the sidebar; empty outside the image.
    pub image_version: String,
    /// CONFIG_DIR, as the pages name it.
    pub config_dir: String,
    /// The container's host name, which tells apart several servers behind
    /// one load balancer.
    pub instance: String,
    /// The shortest admin password the helper accepts, for the form's hint.
    pub min_password_length: usize,
    /// Whether a Cloudflare Access application is in front of the panel. If
    /// so, the helper checks each request's token.
    pub access: bool,
    /// The VPN user portal, when it is on.
    pub portal: Option<PortalLaunch>,
    /// The plain metrics port, when METRICS_PORT names one.
    pub metrics: Option<MetricsLaunch>,
    /// Where the helper publishes its sessions and the views the pages
    /// poll for; none when it does not, and the web process calls it.
    pub views: Option<ViewsLaunch>,
}

/// The directory the helper publishes the views in for this start, and how
/// many history samples the history file has room for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewsLaunch {
    pub dir: String,
    pub history: usize,
}

/// What the web process needs to serve the metrics in plain HTTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsLaunch {
    /// The TCP port to listen on.
    pub port: u16,
    /// The networks whose addresses may connect, as CIDR text; never empty.
    pub allowed: Vec<String>,
}

/// What the web process needs to serve the VPN user portal.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortalLaunch {
    /// The TCP port to listen on.
    pub port: u16,
    /// The TCP port the web apps are served on, to the portal's networks.
    pub apps_port: u16,
    /// The VPN address's host, without a port: the name the portal's pages
    /// show. Requests may name it, the panel's host or the public address's.
    pub host: String,
    /// The networks whose addresses may connect, as CIDR text; every address
    /// when empty.
    pub allowed: Vec<String>,
    /// The VPN's own networks, as CIDR text, whose addresses get the page
    /// that finds out a user's device, in plain HTTP on the portal's port.
    pub tunnels: Vec<String>,
    /// The portal's certificate chain and private key in PEM: the panel's
    /// own, or PANEL_PORTAL_CERT and PANEL_PORTAL_KEY.
    pub chain_pem: String,
    pub key_pem: String,
    /// The certificates the web apps' port uses beside the portal's, for the
    /// host names of apps the portal's does not cover.
    pub apps_certificates: Vec<Certificates>,
    /// Whether the portal's pages offer passkeys: browsers open it at a host
    /// name, since they bind passkeys to one.
    pub passkeys: bool,
    /// Whether a Cloudflare Access application is in front of the portal and
    /// its web apps port.
    pub access: bool,
    /// PANEL_PORTAL_PUBLIC_URL: the portal's address behind a proxy, whose
    /// host requests may name and which the panel's links to it use; none to
    /// use the host and port.
    pub public_url: Option<String>,
    /// PANEL_PORTAL_APPS_PUBLIC_URL: the web apps' address behind a proxy,
    /// used the same way; none to use the host and the apps port.
    pub apps_public_url: Option<String>,
}

impl Drop for PortalLaunch {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

impl fmt::Debug for PortalLaunch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalLaunch")
            .field("port", &self.port)
            .field("apps_port", &self.apps_port)
            .field("host", &self.host)
            .field("allowed", &self.allowed)
            .field("tunnels", &self.tunnels)
            .field("chain_pem", &self.chain_pem)
            .field("key_pem", &HIDDEN_KEY)
            .field("apps_certificates", &self.apps_certificates)
            .field("passkeys", &self.passkeys)
            .field("access", &self.access)
            .field("public_url", &self.public_url)
            .field("apps_public_url", &self.apps_public_url)
            .finish()
    }
}

impl fmt::Debug for Launch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Launch")
            .field("port", &self.port)
            .field("host", &self.host)
            .field("public_url", &self.public_url)
            .field("allowed", &self.allowed)
            .field("chain_pem", &self.chain_pem)
            .field("key_pem", &HIDDEN_KEY)
            .field("client_ca_pem", &self.client_ca_pem)
            .field("fips_mode", &self.fips_mode)
            .field("ocserv_version", &self.ocserv_version)
            .field("image_version", &self.image_version)
            .field("config_dir", &self.config_dir)
            .field("instance", &self.instance)
            .field("min_password_length", &self.min_password_length)
            .field("access", &self.access)
            .field("portal", &self.portal)
            .field("metrics", &self.metrics)
            .field("views", &self.views)
            .finish()
    }
}

impl Launch {
    /// Reads one launch message to the end of `reader`.
    pub fn read_from(reader: impl Read) -> Result<Launch, String> {
        let mut bytes = Zeroizing::new(Vec::new());
        reader
            .take(MAX_LAUNCH + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("the launch message could not be read: {error}"))?;
        if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_LAUNCH) {
            return Err(format!(
                "the launch message is longer than the {MAX_LAUNCH} bytes accepted"
            ));
        }
        serde_json::from_slice(&bytes)
            .map_err(|error| format!("the launch message is not valid: {error}"))
    }

    /// Encodes the message for the web process's standard input.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|error| format!("the launch message could not be encoded: {error}"))
    }
}

impl Drop for Launch {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Launch {
        Launch {
            port: 8443,
            host: "vpn.example.com".to_owned(),
            public_url: Some("https://panel.example.com".to_owned()),
            allowed: vec!["127.0.0.0/8".to_owned()],
            chain_pem: "chain".to_owned(),
            key_pem: "key".to_owned(),
            client_ca_pem: None,
            fips_mode: true,
            ocserv_version: "1.6.0".to_owned(),
            image_version: "3.0.0".to_owned(),
            config_dir: "/config".to_owned(),
            instance: "vpn1".to_owned(),
            min_password_length: 12,
            access: true,
            portal: Some(PortalLaunch {
                port: 8444,
                apps_port: 8448,
                host: "vpn.example.com".to_owned(),
                allowed: Vec::new(),
                tunnels: vec!["192.168.99.0/24".to_owned()],
                chain_pem: "portal chain".to_owned(),
                key_pem: "portal key".to_owned(),
                apps_certificates: vec![Certificates {
                    certificates: vec!["wiki certificate".to_owned()],
                    chain_pem: "wiki chain".to_owned(),
                    key_pem: "apps key".to_owned(),
                }],
                passkeys: true,
                access: false,
                public_url: None,
                apps_public_url: None,
            }),
            metrics: Some(MetricsLaunch {
                port: 8447,
                allowed: vec!["10.0.0.0/8".to_owned()],
            }),
            views: Some(ViewsLaunch {
                dir: "/run/ocpanel/views-42".to_owned(),
                history: 8640,
            }),
        }
    }

    #[test]
    fn round_trips() {
        let bytes = sample().encode().unwrap();
        assert_eq!(Launch::read_from(bytes.as_slice()).unwrap(), sample());
    }

    #[test]
    fn a_printed_launch_message_hides_its_private_keys() {
        let printed = format!("{:?}", sample());
        assert!(printed.contains(HIDDEN_KEY), "{printed}");
        assert!(!printed.contains("\"key\""), "{printed}");
        assert!(!printed.contains("portal key"), "{printed}");
        assert!(!printed.contains("apps key"), "{printed}");
        assert!(printed.contains("portal chain"), "{printed}");
        assert!(printed.contains("wiki certificate"), "{printed}");
    }

    #[test]
    fn unknown_fields_are_refused() {
        let text = r#"{"port":1,"host":"h","allowed":[],"chain_pem":"c","key_pem":"k","client_ca_pem":null,"ocserv_version":"1.6.0","image_version":"3.0.0","instance":"vpn1","min_password_length":12,"portal":null,"metrics":null,"extra":1}"#;
        assert!(Launch::read_from(text.as_bytes()).is_err());
    }

    #[test]
    fn an_overlong_message_is_refused_before_parsing() {
        let long = vec![b' '; usize::try_from(MAX_LAUNCH).unwrap() + 1];
        let error = Launch::read_from(long.as_slice()).unwrap_err();
        assert!(error.contains("longer"), "{error}");
    }
}
