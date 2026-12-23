//! Who may reach the panel: loopback, the Docker host in the image, the VPN
//! pools unless PANEL_ALLOW_VPN=false, PANEL_ALLOWED_NETWORKS and
//! PANEL_LAN_NETWORKS; and the portal and its web apps: PANEL_PORTAL_NETWORKS,
//! every address when it names none. With Cloudflare Access in front of the
//! panel, or of the portal, that port admits loopback, the Docker host,
//! PANEL_LAN_NETWORKS and the tunnel connectors alone, and Cloudflare's
//! published ranges besides when PANEL_ACCESS_PROXIED says it sits behind
//! Cloudflare's proxy. The web process drops every other address before any
//! TLS.

use std::net::Ipv4Addr;
use std::path::Path;

use crate::config::Settings;
use crate::net::Network;
use crate::overrides::{self, Directories};
use crate::serverconf::ServerConfig;

/// The IPv4 default gateway in a /proc/net/route table, which is the Docker
/// host as the container sees it; none when there is no default route or it
/// has no gateway. The kernel writes addresses as hexadecimal in host byte
/// order, little-endian on every platform the image ships for.
pub fn default_gateway(table: &str) -> Result<Option<Ipv4Addr>, String> {
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [
            _interface,
            destination,
            gateway,
            _flags,
            _refs,
            _use,
            _metric,
            mask,
            ..,
        ] = fields.as_slice()
        else {
            return Err(format!(
                "a /proc/net/route line has too few fields: '{line}'"
            ));
        };
        if *destination != "00000000" || *mask != "00000000" {
            continue;
        }
        let raw = u32::from_str_radix(gateway, 16).map_err(|error| {
            format!("the default route's gateway '{gateway}' is not hexadecimal: {error}")
        })?;
        let address = Ipv4Addr::from(raw.to_le_bytes());
        return Ok((!address.is_unspecified()).then_some(address));
    }
    Ok(None)
}

/// The networks the container's own interfaces reach directly, from a
/// /proc/net/route table: every route without a gateway but the default
/// one, leaving out the VPN's tun devices, whose routes lead to clients.
pub fn local_networks(table: &str) -> Result<Vec<Network>, String> {
    let mut networks = Vec::new();
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [
            interface,
            destination,
            gateway,
            _flags,
            _refs,
            _use,
            _metric,
            mask,
            ..,
        ] = fields.as_slice()
        else {
            return Err(format!(
                "a /proc/net/route line has too few fields: '{line}'"
            ));
        };
        if interface.starts_with("vpns") || *gateway != "00000000" || *mask == "00000000" {
            continue;
        }
        let hex = |text: &str| {
            u32::from_str_radix(text, 16)
                .map_err(|error| format!("'{text}' in /proc/net/route is not hexadecimal: {error}"))
        };
        let address = Ipv4Addr::from(hex(destination)?.to_le_bytes());
        let prefix = hex(mask)?.count_ones();
        networks.push(Network::parse(&format!("{address}/{prefix}"))?);
    }
    Ok(networks)
}

/// The admitted networks on this host. In the image: the Docker host from
/// /proc/net/route and the VPN pools from PANEL_VPN_NETWORKS, which the
/// entrypoint exports. On a plain host: the pools of ocserv.conf and its
/// groups' files as they are now, and no gateway, since the default route
/// there leads to the network's router. The web process and the container
/// firewall both use this list.
pub fn on_this_host(settings: &Settings) -> Result<Vec<Network>, String> {
    if settings.plain_host {
        return allowed(settings, None, &host_pools(&settings.ocserv_config)?);
    }
    let table = std::fs::read_to_string("/proc/net/route")
        .map_err(|error| format!("/proc/net/route: {error}"))?;
    let pools = match std::env::var("PANEL_VPN_NETWORKS") {
        Ok(value) if value.is_empty() => Vec::new(),
        Ok(value) => crate::net::parse_list(&value)
            .map_err(|error| format!("PANEL_VPN_NETWORKS: {error}"))?,
        Err(std::env::VarError::NotPresent) => Vec::new(),
        Err(std::env::VarError::NotUnicode(value)) => {
            return Err(format!("PANEL_VPN_NETWORKS is not valid UTF-8: {value:?}"));
        }
    };
    allowed(settings, default_gateway(&table)?, &pools)
}

/// The VPN pools a plain host's ocserv hands addresses from: ipv4-network,
/// ipv6-network and the pools the groups' files give.
pub fn host_pools(ocserv_config: &Path) -> Result<Vec<Network>, String> {
    let config = ServerConfig::read(ocserv_config)?;
    let mut pools: Vec<Network> = overrides::pool(&config)?.into_iter().collect();
    if let Some(text) = config.last(&["ipv6-network"]) {
        pools.push(
            Network::parse(text).map_err(|error| format!("the VPN's ipv6-network: {error}"))?,
        );
    }
    let groups = Directories::of(&config).group_pools(None)?;
    pools.extend(groups.into_iter().map(|(_, pool)| pool));
    Ok(pools)
}

/// The networks the web process admits to the panel, as the settings and
/// the container's own network define them. Cloudflare's ranges, which
/// change, are added apart.
pub fn allowed(
    settings: &Settings,
    gateway: Option<Ipv4Addr>,
    vpn_pools: &[Network],
) -> Result<Vec<Network>, String> {
    let mut networks = local(gateway)?;
    match settings
        .access
        .as_ref()
        .filter(|access| access.panel_aud.is_some())
    {
        Some(access) => {
            networks.extend(settings.lan_networks.iter().copied());
            networks.extend(access.connectors.iter().copied());
        }
        None => {
            if settings.allow_vpn {
                networks.extend(vpn_pools.iter().copied());
            }
            networks.extend(settings.allowed_networks.iter().copied());
            networks.extend(settings.lan_networks.iter().copied());
        }
    }
    Ok(networks)
}

/// The networks the web process admits to the portal and its web apps:
/// with Cloudflare Access in front of the portal, loopback, the Docker
/// host, PANEL_LAN_NETWORKS and the tunnel connectors; otherwise
/// PANEL_PORTAL_NETWORKS, where none means every address. Cloudflare's
/// ranges, which change, are added apart.
pub fn portal_allowed(
    settings: &Settings,
    gateway: Option<Ipv4Addr>,
) -> Result<Vec<Network>, String> {
    let Some(portal) = &settings.portal else {
        return Ok(Vec::new());
    };
    match settings
        .access
        .as_ref()
        .filter(|access| access.portal_aud.is_some())
    {
        Some(access) => {
            let mut networks = local(gateway)?;
            networks.extend(settings.lan_networks.iter().copied());
            networks.extend(access.connectors.iter().copied());
            Ok(networks)
        }
        None => Ok(portal.networks.clone()),
    }
}

/// [`portal_allowed`] on this host: with the Docker host from
/// /proc/net/route in the image, and none on a plain host.
pub fn portal_on_this_host(settings: &Settings) -> Result<Vec<Network>, String> {
    let gateway = match settings.plain_host {
        true => None,
        false => default_gateway(
            &std::fs::read_to_string("/proc/net/route")
                .map_err(|error| format!("/proc/net/route: {error}"))?,
        )?,
    };
    portal_allowed(settings, gateway)
}

/// Loopback, and the Docker host when the container has one.
fn local(gateway: Option<Ipv4Addr>) -> Result<Vec<Network>, String> {
    let mut networks = vec![Network::parse("127.0.0.0/8")?, Network::parse("::1/128")?];
    if let Some(gateway) = gateway {
        networks.push(Network::parse(&gateway.to_string())?);
    }
    Ok(networks)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
         eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
         eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n";

    #[test]
    fn the_default_route_names_the_docker_host() {
        assert_eq!(
            default_gateway(TABLE).unwrap(),
            Some(Ipv4Addr::new(172, 17, 0, 1))
        );
    }

    #[test]
    fn the_local_networks_leave_out_the_default_route_and_the_tunnels() {
        let table = format!(
            "{TABLE}\
             vpns0\t0200A8C0\t00000000\t0005\t0\t0\t0\tFFFFFFFF\t0\t0\t0\n\
             eth1\t00000A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
             eth1\t0000140A\t0100000A\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
        );
        let networks: Vec<String> = local_networks(&table)
            .unwrap()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(networks, ["172.17.0.0/16", "10.10.0.0/24"]);
    }

    #[test]
    fn no_default_route_means_no_host() {
        let table = "Iface\tDestination\tGateway\n";
        assert_eq!(default_gateway(table).unwrap(), None);
        let direct = "header\neth0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n";
        assert_eq!(default_gateway(direct).unwrap(), None);
    }

    /// The image's settings with `pairs` set.
    fn image_settings(pairs: &[(&str, &str)]) -> Settings {
        let mut all = vec![("PANEL_HOSTNAME", "vpn.example.com")];
        all.extend_from_slice(pairs);
        Settings::from_env(|name: &str| {
            all.iter()
                .find(|(key, _value)| *key == name)
                .map(|(_key, value)| std::ffi::OsString::from(*value))
        })
        .unwrap()
    }

    fn texts(networks: Vec<Network>) -> Vec<String> {
        networks.iter().map(ToString::to_string).collect()
    }

    const ACCESS: [(&str, &str); 2] = [
        ("PANEL_ACCESS_TEAM_DOMAIN", "team.cloudflareaccess.com"),
        ("PANEL_ACCESS_CONNECTORS", "192.0.2.9/32"),
    ];

    #[test]
    fn access_in_front_of_the_panel_admits_the_lan_and_the_connectors_alone() {
        let gateway = Some(Ipv4Addr::new(172, 17, 0, 1));
        let pool = [Network::parse("10.10.0.0/24").unwrap()];
        let listed = [
            ("PANEL_LAN_NETWORKS", "192.168.1.0/24"),
            ("PANEL_ALLOWED_NETWORKS", "198.51.100.0/24"),
        ];
        assert_eq!(
            texts(allowed(&image_settings(&listed), gateway, &pool).unwrap()),
            [
                "127.0.0.0/8",
                "::1/128",
                "172.17.0.1/32",
                "10.10.0.0/24",
                "198.51.100.0/24",
                "192.168.1.0/24"
            ]
        );
        let mut gated = listed.to_vec();
        gated.extend(ACCESS);
        gated.push(("PANEL_ACCESS_AUD", "aaaa"));
        assert_eq!(
            texts(allowed(&image_settings(&gated), gateway, &pool).unwrap()),
            [
                "127.0.0.0/8",
                "::1/128",
                "172.17.0.1/32",
                "192.168.1.0/24",
                "192.0.2.9/32"
            ]
        );
    }

    #[test]
    fn access_in_front_of_the_portal_narrows_it_and_leaves_the_panel_as_it_was() {
        let gateway = Some(Ipv4Addr::new(172, 17, 0, 1));
        let portal = [
            ("PANEL_PORTAL_ENABLED", "true"),
            ("PANEL_LAN_NETWORKS", "192.168.1.0/24"),
        ];
        let open = image_settings(&portal);
        assert!(portal_allowed(&open, gateway).unwrap().is_empty());
        let mut gated = portal.to_vec();
        gated.extend(ACCESS);
        gated.push(("PANEL_PORTAL_ACCESS_AUD", "bbbb"));
        let gated = image_settings(&gated);
        assert_eq!(
            texts(portal_allowed(&gated, gateway).unwrap()),
            [
                "127.0.0.0/8",
                "::1/128",
                "172.17.0.1/32",
                "192.168.1.0/24",
                "192.0.2.9/32"
            ]
        );
        assert_eq!(
            texts(allowed(&gated, gateway, &[]).unwrap()),
            ["127.0.0.0/8", "::1/128", "172.17.0.1/32", "192.168.1.0/24"]
        );
    }

    #[test]
    fn a_short_line_is_an_error() {
        assert!(default_gateway("header\neth0\t00000000\n").is_err());
    }

    #[test]
    fn a_plain_host_admits_the_pools_of_ocserv_conf_and_its_groups_and_no_gateway() {
        let dir = crate::testdir::TestDir::new();
        let groups = dir.path().join("groups");
        std::fs::create_dir(&groups).unwrap();
        std::fs::write(groups.join("staff"), "ipv4-network = 10.30.0.0/24\n").unwrap();
        let conf = dir.path().join("ocserv.conf");
        std::fs::write(
            &conf,
            format!(
                "ipv4-network = 192.168.99.0\nipv4-netmask = 255.255.255.0\n\
                 ipv6-network = fda9:4efe:7e3b:3ea::/64\nconfig-per-group = {}\n",
                groups.display()
            ),
        )
        .unwrap();
        let text = |networks: Vec<Network>| -> Vec<String> {
            networks.iter().map(ToString::to_string).collect()
        };
        assert_eq!(
            text(host_pools(&conf).unwrap()),
            ["192.168.99.0/24", "fda9:4efe:7e3b:3ea::/64", "10.30.0.0/24"]
        );
        let conf_path = conf.display().to_string();
        let settings = Settings::from_env(|name: &str| {
            match name {
                "PANEL_HOSTNAME" => Some("vpn.example.com"),
                "PANEL_HOST" => Some("true"),
                "OCSERV_CONFIG" => Some(conf_path.as_str()),
                _ => None,
            }
            .map(std::ffi::OsString::from)
        })
        .unwrap();
        assert_eq!(
            text(on_this_host(&settings).unwrap()),
            [
                "127.0.0.0/8",
                "::1/128",
                "192.168.99.0/24",
                "fda9:4efe:7e3b:3ea::/64",
                "10.30.0.0/24"
            ]
        );
    }
}
