//! The profile ocserv sends Cisco AnyConnect and Secure Client through its
//! user-profile option, built from BACKUP_SERVERS: every server listed, with
//! the name users see, and every other one as its backup, so a client that
//! cannot connect to one tries the next. One list serves every server of a
//! cluster: this server joins it at its own address when the list leaves it
//! out. With camouflage, every address includes the secret, and the profile
//! turns off the clients' captive portal detection, which probes the address
//! without the secret and stops when camouflage refuses the probe. ocserv
//! sends the same profile to every signed-in client; other clients do not
//! read it.

use std::ffi::OsString;
use std::path::Path;

use crate::config::VpnAddress;
use crate::files;

/// One server the profile lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Where clients connect to it.
    pub address: VpnAddress,
    /// The name clients show for it; its address when none is given.
    pub name: Option<String>,
}

/// Parses BACKUP_SERVERS: servers separated by commas, each a host name or
/// address with an optional port, as VPN_ADDRESS takes them, optionally
/// followed straight away by the name users see, in brackets. No server
/// may be listed twice.
pub fn parse(text: &str) -> Result<Vec<Server>, String> {
    let mut servers: Vec<Server> = Vec::new();
    for entry in text
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let (address, name) = split_name(entry)?;
        let address = VpnAddress::parse(address)
            .map_err(|problem| format!("BACKUP_SERVERS: '{entry}' is not a server: {problem}"))?;
        if servers.iter().any(|known| known.address == address) {
            return Err(format!(
                "BACKUP_SERVERS names the server {} twice",
                address.text()
            ));
        }
        servers.push(Server { address, name });
    }
    Ok(servers)
}

/// The servers in the form BACKUP_SERVERS takes.
pub fn text(servers: &[Server]) -> String {
    servers
        .iter()
        .map(|server| match &server.name {
            Some(name) => format!("{}[{name}]", server.address.text()),
            None => server.address.text(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// An entry's address and the name in its brackets. An entry that ends in a
/// bracket names its server, unless that bracket closes the IPv6 address the
/// entry is.
fn split_name(entry: &str) -> Result<(&str, Option<String>), String> {
    let Some(inside) = entry.strip_suffix(']') else {
        return Ok((entry, None));
    };
    let open = inside
        .rfind('[')
        .ok_or_else(|| format!("BACKUP_SERVERS: '{entry}' closes a bracket it never opens"))?;
    if open == 0 {
        if inside.contains(':') {
            return Ok((entry, None));
        }
        return Err(format!(
            "BACKUP_SERVERS: '{entry}' has a name in brackets but no server before it"
        ));
    }
    let address = inside[..open].trim_end();
    let name = inside[open + 1..].trim();
    if name.is_empty() {
        return Err(format!(
            "BACKUP_SERVERS: '{entry}' has no name in its brackets"
        ));
    }
    if name.contains([']', '"', '\\', '\n', '\r', '\t']) {
        return Err(format!(
            "BACKUP_SERVERS: the name in '{entry}' must not contain brackets, double quotes, \
             backslashes, tabs or line breaks"
        ));
    }
    Ok((address, Some(name.to_owned())))
}

/// The profile listing `servers`, with this server, at `this`, first when
/// they leave it out. Each server's backups are all the others. With the
/// camouflage `secret`, every address has it after `/?`, the names
/// users see leave it out, and the clients' captive portal detection is off.
pub fn profile(servers: &[Server], this: &VpnAddress, secret: Option<&str>) -> String {
    let mut all: Vec<Server> = Vec::with_capacity(servers.len() + 1);
    if !servers.iter().any(|server| server.address == *this) {
        all.push(Server {
            address: this.clone(),
            name: None,
        });
    }
    all.extend(servers.iter().cloned());
    let reached = |address: &VpnAddress| match secret {
        Some(secret) => format!("{}/?{secret}", address.text()),
        None => address.text(),
    };
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <AnyConnectProfile xmlns=\"http://schemas.xmlsoap.org/encoding/\" \
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
         xsi:schemaLocation=\"http://schemas.xmlsoap.org/encoding/ AnyConnectProfile.xsd\">\n",
    );
    if secret.is_some() {
        xml.push_str(
            "\t<ClientInitialization>\n\
             \t\t<DisableCaptivePortalDetection UserControllable=\"false\">true\
             </DisableCaptivePortalDetection>\n\
             \t</ClientInitialization>\n",
        );
    }
    xml.push_str("\t<ServerList>\n");
    for server in &all {
        let name = match &server.name {
            Some(name) => name.clone(),
            None => server.address.text(),
        };
        xml.push_str("\t\t<HostEntry>\n");
        xml.push_str(&format!("\t\t\t<HostName>{}</HostName>\n", escaped(&name)));
        xml.push_str(&format!(
            "\t\t\t<HostAddress>{}</HostAddress>\n",
            escaped(&reached(&server.address))
        ));
        let backups: Vec<String> = all
            .iter()
            .filter(|other| other.address != server.address)
            .map(|other| reached(&other.address))
            .collect();
        if !backups.is_empty() {
            xml.push_str("\t\t\t<BackupServerList>\n");
            for backup in &backups {
                xml.push_str(&format!(
                    "\t\t\t\t<HostAddress>{}</HostAddress>\n",
                    escaped(backup)
                ));
            }
            xml.push_str("\t\t\t</BackupServerList>\n");
        }
        xml.push_str("\t\t</HostEntry>\n");
    }
    xml.push_str("\t</ServerList>\n</AnyConnectProfile>\n");
    xml
}

/// `text` with the characters XML gives meaning to written as entities.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Writes to `path`, readable by ocserv's workers, the profile that
/// BACKUP_SERVERS, CAMOUFLAGE_SECRET and this server's address, read through
/// `get`, make. BACKUP_SERVERS must list a server, or the secret be set.
pub fn write<F>(get: &F, path: &Path) -> Result<(), String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let text = |name: &str| match get(name) {
        Some(value) => value
            .into_string()
            .map(Some)
            .map_err(|value| format!("{name} is not valid UTF-8: {value:?}")),
        None => Ok(None),
    };
    let servers = match text("BACKUP_SERVERS")? {
        Some(listed) => parse(&listed)?,
        None => Vec::new(),
    };
    let secret = match text("CAMOUFLAGE_SECRET")? {
        Some(secret) if secret.is_empty() => None,
        Some(secret) => {
            if !secret
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || "._~-".contains(character))
            {
                return Err(
                    "CAMOUFLAGE_SECRET may only contain letters, digits and . _ ~ -".to_owned(),
                );
            }
            Some(secret)
        }
        None => None,
    };
    if servers.is_empty() && secret.is_none() {
        return Err(
            "there is nothing to put in the profile: BACKUP_SERVERS lists no server and \
             camouflage is off"
                .to_owned(),
        );
    }
    let this = crate::config::vpn_address(get).map_err(|error| error.to_string())?;
    files::write_readable(path, profile(&servers, &this, secret.as_deref()).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Host;
    use crate::testdir::TestDir;

    fn at(host: &str, port: u16) -> VpnAddress {
        VpnAddress {
            host: Host::parse(host).unwrap(),
            port,
        }
    }

    #[test]
    fn servers_take_names_in_brackets_and_are_written_back_the_same_way() {
        let servers = parse(
            " vpn2.example.com [Second office] , [2001:db8::1]:4443, 192.0.2.9:8443[Lab], \
             [2001:db8::2][Spare]",
        )
        .unwrap();
        assert_eq!(
            servers,
            [
                Server {
                    address: at("vpn2.example.com", 443),
                    name: Some("Second office".to_owned()),
                },
                Server {
                    address: at("2001:db8::1", 4443),
                    name: None,
                },
                Server {
                    address: at("192.0.2.9", 8443),
                    name: Some("Lab".to_owned()),
                },
                Server {
                    address: at("2001:db8::2", 443),
                    name: Some("Spare".to_owned()),
                },
            ]
        );
        assert_eq!(
            text(&servers),
            "vpn2.example.com[Second office],[2001:db8::1]:4443,192.0.2.9:8443[Lab],\
             [2001:db8::2][Spare]"
        );
        assert_eq!(parse(" , ").unwrap(), []);
    }

    #[test]
    fn a_bad_entry_is_refused_with_what_is_wrong() {
        for (value, problem) in [
            ("vpn2.example.com]", "closes a bracket it never opens"),
            ("[Second office]", "no server before it"),
            ("vpn2.example.com[]", "no name in its brackets"),
            ("vpn2.example.com[say \"hi\"]", "must not contain"),
            ("vpn2.example.com[a]b]", "must not contain"),
            ("https://vpn2.example.com", "without a scheme or path"),
            ("vpn2.example.com:0", "is not a server"),
            ("bad name", "is not a server"),
            ("vpn2.example.com, VPN2.example.com:443", "twice"),
        ] {
            let error = parse(value).unwrap_err();
            assert!(error.contains(problem), "{value}: {error}");
            assert!(error.starts_with("BACKUP_SERVERS"), "{value}: {error}");
        }
    }

    #[test]
    fn every_server_lists_the_others_as_its_backups_and_this_one_comes_first_when_missing() {
        let servers = parse("vpn2.example.com[Second <office> & co]").unwrap();
        let xml = profile(&servers, &at("vpn1.example.com", 4443), None);
        assert_eq!(
            xml,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <AnyConnectProfile xmlns=\"http://schemas.xmlsoap.org/encoding/\" \
             xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
             xsi:schemaLocation=\"http://schemas.xmlsoap.org/encoding/ AnyConnectProfile.xsd\">\n\
             \t<ServerList>\n\
             \t\t<HostEntry>\n\
             \t\t\t<HostName>vpn1.example.com:4443</HostName>\n\
             \t\t\t<HostAddress>vpn1.example.com:4443</HostAddress>\n\
             \t\t\t<BackupServerList>\n\
             \t\t\t\t<HostAddress>vpn2.example.com</HostAddress>\n\
             \t\t\t</BackupServerList>\n\
             \t\t</HostEntry>\n\
             \t\t<HostEntry>\n\
             \t\t\t<HostName>Second &lt;office&gt; &amp; co</HostName>\n\
             \t\t\t<HostAddress>vpn2.example.com</HostAddress>\n\
             \t\t\t<BackupServerList>\n\
             \t\t\t\t<HostAddress>vpn1.example.com:4443</HostAddress>\n\
             \t\t\t</BackupServerList>\n\
             \t\t</HostEntry>\n\
             \t</ServerList>\n\
             </AnyConnectProfile>\n"
        );
    }

    #[test]
    fn a_list_that_names_this_server_keeps_its_name_and_order() {
        let servers =
            parse("vpn2.example.com[Second office],vpn1.example.com[Main office]").unwrap();
        let xml = profile(&servers, &at("VPN1.example.com", 443), None);
        let entries: Vec<&str> = xml.matches("<HostName>").collect();
        assert_eq!(entries.len(), 2);
        let second = xml.find("<HostName>Second office</HostName>").unwrap();
        let main = xml.find("<HostName>Main office</HostName>").unwrap();
        assert!(second < main, "{xml}");
        let alone = profile(
            &parse("vpn1.example.com").unwrap(),
            &at("vpn1.example.com", 443),
            None,
        );
        assert!(!alone.contains("BackupServerList"), "{alone}");
    }

    #[test]
    fn the_profile_is_written_for_this_servers_address_from_the_environment() {
        let dir = TestDir::new();
        let path = dir.path().join("servers.xml");
        let environment = |values: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                values
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(*value))
            }
        };
        let get = environment(&[
            ("BACKUP_SERVERS", "vpn2.example.com"),
            ("SRV_CN", "vpn1.example.com"),
            ("LISTEN_PORT", "443"),
        ]);
        write(&get, &path).unwrap();
        let xml = std::fs::read_to_string(&path).unwrap();
        assert!(
            xml.contains("<HostAddress>vpn1.example.com</HostAddress>"),
            "{xml}"
        );
        let addressed = environment(&[
            ("BACKUP_SERVERS", "vpn2.example.com"),
            ("VPN_ADDRESS", "vpn.example.com:8443"),
        ]);
        write(&addressed, &path).unwrap();
        let xml = std::fs::read_to_string(&path).unwrap();
        assert!(
            xml.contains("<HostAddress>vpn.example.com:8443</HostAddress>"),
            "{xml}"
        );
        for (values, problem) in [
            (&[][..], "nothing to put in the profile"),
            (&[("BACKUP_SERVERS", " , ")][..], "lists no server"),
            (&[("CAMOUFLAGE_SECRET", "")][..], "camouflage is off"),
            (
                &[("CAMOUFLAGE_SECRET", "two words")][..],
                "may only contain",
            ),
            (
                &[
                    ("BACKUP_SERVERS", "vpn2.example.com"),
                    ("VPN_ADDRESS", "a/b"),
                ][..],
                "VPN_ADDRESS",
            ),
        ] {
            let error = write(&environment(values), &path).unwrap_err();
            assert!(error.contains(problem), "{error}");
        }
    }

    #[test]
    fn with_camouflage_every_address_carries_the_secret_and_captive_portal_detection_is_off() {
        let servers = parse("vpn2.example.com[Second office]").unwrap();
        let xml = profile(&servers, &at("vpn1.example.com", 4443), Some("hidden-door"));
        assert!(
            xml.contains(
                "\t<ClientInitialization>\n\
                 \t\t<DisableCaptivePortalDetection UserControllable=\"false\">true\
                 </DisableCaptivePortalDetection>\n\
                 \t</ClientInitialization>\n\
                 \t<ServerList>\n"
            ),
            "{xml}"
        );
        assert!(
            xml.contains("<HostName>vpn1.example.com:4443</HostName>"),
            "{xml}"
        );
        assert!(
            xml.contains("<HostAddress>vpn1.example.com:4443/?hidden-door</HostAddress>"),
            "{xml}"
        );
        assert!(xml.contains("<HostName>Second office</HostName>"), "{xml}");
        assert_eq!(
            xml.matches("<HostAddress>vpn2.example.com/?hidden-door</HostAddress>")
                .count(),
            2,
            "{xml}"
        );
        let plain = profile(&servers, &at("vpn1.example.com", 4443), None);
        assert!(!plain.contains("ClientInitialization"), "{plain}");
        assert!(!plain.contains("/?"), "{plain}");

        let dir = TestDir::new();
        let path = dir.path().join("camouflage.xml");
        let get = |name: &str| match name {
            "CAMOUFLAGE_SECRET" => Some(OsString::from("hidden-door")),
            "SRV_CN" => Some(OsString::from("vpn1.example.com")),
            "LISTEN_PORT" => Some(OsString::from("443")),
            _ => None,
        };
        write(&get, &path).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("<HostAddress>vpn1.example.com/?hidden-door</HostAddress>"),
            "{written}"
        );
        assert!(!written.contains("BackupServerList"), "{written}");
    }
}
