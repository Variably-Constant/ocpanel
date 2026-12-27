//! What to type into the gateway at the other end of an IPsec tunnel, under
//! the names its maker gives the fields.

use std::net::IpAddr;

use crate::ipsec::{Inside, Maker, SignIn, Tunnel};
use crate::kit;
use crate::net::Network;
use crate::protocol::TunnelsHere;

/// A part of a gateway's settings.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Part {
    pub(super) heading: &'static str,
    pub(super) fields: Vec<Field>,
}

/// A field and what goes into it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Field {
    pub(super) name: &'static str,
    pub(super) value: String,
    /// Whether the value is typed as it is; a choice or a description is not.
    pub(super) typed: bool,
}

fn typed(name: &'static str, value: impl Into<String>) -> Field {
    Field {
        name,
        value: value.into(),
        typed: true,
    }
}

fn chosen(name: &'static str, value: impl Into<String>) -> Field {
    Field {
        name,
        value: value.into(),
        typed: false,
    }
}

fn part(heading: &'static str, fields: Vec<Field>) -> Part {
    Part { heading, fields }
}

const OWN_KEY: &str = "This tunnel's pre-shared key";

/// The group whose number the makers write in place of its name, P-384.
const GROUP: &str = "20";

/// Both ends of a tunnel, as a gateway's fields need them.
struct Ends<'a> {
    tunnel: &'a Tunnel,
    /// This server's name, when it has one, and its address, once known.
    name: Option<&'a str>,
    address: Option<IpAddr>,
    /// The networks the gateway sends into the tunnel.
    here: Vec<Network>,
    /// This server's addresses in the tunnel.
    inside: Vec<Inside>,
}

fn joined<T: ToString>(items: &[T]) -> String {
    let texts: Vec<String> = items.iter().map(ToString::to_string).collect();
    texts.join(", ")
}

/// `networks` for a field that has a space between two.
fn spaced(networks: &[Network]) -> String {
    joined(networks).replace(',', "")
}

impl Ends<'_> {
    fn certificates(&self) -> bool {
        matches!(self.tunnel.sign_in, SignIn::Certificate { .. })
    }

    /// This server's name or address in the field `field`.
    fn place(&self, field: &'static str) -> Field {
        match (self.name, self.address) {
            (Some(name), _) => typed(field, name),
            (None, Some(address)) => typed(field, address.to_string()),
            (None, None) => chosen(field, "This server's public address"),
        }
    }

    /// This server's address in a field that takes no name.
    fn address(&self, field: &'static str) -> Field {
        match self.address {
            Some(address) => typed(field, address.to_string()),
            None => chosen(field, "This server's public IP address"),
        }
    }

    /// The networks here, which the gateway sends into the tunnel.
    fn routes(&self, field: &'static str) -> Field {
        typed(field, joined(&self.here))
    }

    /// The networks the first end may use, in a field of the second phase:
    /// `networks` when both ends name them, and every address otherwise.
    fn selector(&self, field: &'static str, networks: &[Network]) -> Field {
        match (self.tunnel.named, self.tunnel.has_ipv6()) {
            (true, _) => typed(field, joined(networks)),
            (false, false) => typed(field, "0.0.0.0/0"),
            (false, true) => typed(field, "0.0.0.0/0, ::/0"),
        }
    }

    /// The gateway's ID, when it is another than its address.
    fn their_id(&self) -> Option<&str> {
        let first = self.tunnel.gateways.first()?;
        Some(first.id.as_str()).filter(|id| !id.is_empty())
    }

    /// This server's ID, when it is another than its address.
    fn own_id(&self) -> Option<&str> {
        match (self.tunnel.local_id.as_str(), self.certificates()) {
            ("", true) => Some("The subject of this server's certificate"),
            ("", false) => None,
            (id, _certificates) => Some(id),
        }
    }

    /// The ciphers of the first phase: `automatic`, or the ones the tunnel's
    /// settings name.
    fn first(&self, automatic: Vec<Field>) -> Vec<Field> {
        named_ciphers(&self.tunnel.ike, automatic)
    }

    /// As [`Ends::first`], of the second phase.
    fn second(&self, automatic: Vec<Field>) -> Vec<Field> {
        named_ciphers(&self.tunnel.esp, automatic)
    }
}

fn named_ciphers(named: &str, automatic: Vec<Field>) -> Vec<Field> {
    match named {
        "" => automatic,
        named => vec![chosen(
            "Ciphers",
            format!("As in this tunnel's settings: {named}"),
        )],
    }
}

/// The gateway's address in a tunnel in which this server has `inside`; none
/// in a network with room for more than the two.
fn other_end(inside: &Inside) -> Option<IpAddr> {
    let other = |last: u8, room: u8| match (room, last & 0b11) {
        (1, _) => Some(last ^ 1),
        (2, 0b01) => Some(last ^ 0b11),
        (2, 0b10) => Some(last ^ 0b11),
        _ => None,
    };
    match inside.address {
        IpAddr::V4(address) => {
            let mut octets = address.octets();
            octets[3] = other(octets[3], 32u8.checked_sub(inside.prefix)?)?;
            Some(IpAddr::from(octets))
        }
        IpAddr::V6(address) => {
            let mut octets = address.octets();
            octets[15] = other(octets[15], 128u8.checked_sub(inside.prefix)?)?;
            Some(IpAddr::from(octets))
        }
    }
}

fn fortigate(ends: &Ends<'_>) -> Vec<Part> {
    let mut network = match ends.name {
        Some(name) => vec![
            chosen("Remote Gateway", "Dynamic DNS"),
            typed("Dynamic DNS", name),
        ],
        None => vec![
            chosen("Remote Gateway", "Static IP Address"),
            ends.address("IP Address"),
        ],
    };
    network.push(chosen("NAT Traversal", "Enable"));
    network.push(chosen("Dead Peer Detection", "On Idle"));
    let mut authentication = match ends.certificates() {
        true => vec![
            chosen("Method", "Signature"),
            chosen(
                "Certificate Name",
                "Its own certificate, from the CA saved here",
            ),
            chosen(
                "Peer Options",
                "Peer certificate, with the CA of this server's certificate",
            ),
        ],
        false => vec![
            chosen("Method", "Pre-shared Key"),
            chosen("Pre-shared Key", OWN_KEY),
        ],
    };
    authentication.push(chosen("IKE Version", "2"));
    let mut first = ends.first(vec![
        chosen("Encryption", "AES256GCM"),
        chosen("Authentication", "PRFSHA384"),
        chosen("Diffie-Hellman Groups", GROUP),
    ]);
    if let Some(id) = ends.their_id() {
        first.push(typed("Local ID", id));
    }
    let mut second = vec![
        ends.selector("Local Address", &ends.tunnel.networks),
        ends.selector("Remote Address", &ends.here),
    ];
    second.extend(ends.second(vec![
        chosen("Encryption", "AES256GCM"),
        chosen(
            "Enable Perfect Forward Secrecy (PFS)",
            "On, with Diffie-Hellman group 20",
        ),
    ]));
    second.push(chosen(
        "Auto-negotiate",
        match ends.tunnel.gateway_starts {
            true => "On",
            false => "Off",
        },
    ));
    vec![
        part("Network", network),
        part("Authentication", authentication),
        part("Phase 1 Proposal", first),
        part("Phase 2 Selectors", second),
        part(
            "Static route",
            vec![
                ends.routes("Destination"),
                chosen("Interface", "The tunnel"),
            ],
        ),
    ]
}

fn unifi(ends: &Ends<'_>) -> Vec<Part> {
    let mut general = vec![
        chosen("Pre-Shared Key", OWN_KEY),
        ends.place("Remote IP / Hostname"),
        chosen(
            "VPN type",
            match ends.tunnel.named {
                true => "Policy-Based",
                false => "Route-Based",
            },
        ),
        ends.routes("Remote Networks"),
        chosen("Key Exchange Version", "IKEv2"),
    ];
    general.extend(ends.first(vec![
        chosen("Encryption", "AES-256 in both phases"),
        chosen("Hash", "SHA-256 or longer in both phases; SHA1 is refused"),
        chosen("DH Group", "14 or higher in both phases"),
        chosen("Perfect Forward Secrecy (PFS)", "On"),
    ]));
    if let Some(id) = ends.their_id() {
        general.push(typed("Local Authentication ID", id));
    }
    if let Some(id) = ends.own_id() {
        general.push(typed("Remote Authentication ID", id));
    }
    vec![part("Site-to-site VPN", general)]
}

fn pfsense(ends: &Ends<'_>) -> Vec<Part> {
    let mut first = vec![
        chosen("Key Exchange Version", "IKEv2"),
        ends.place("Remote Gateway"),
    ];
    first.push(chosen(
        "Authentication Method",
        match ends.certificates() {
            true => "Mutual Certificate",
            false => "Mutual PSK",
        },
    ));
    first.push(match ends.their_id() {
        Some(id) => typed("My Identifier", id),
        None => chosen("My Identifier", "My IP address"),
    });
    first.push(match ends.own_id() {
        Some(id) => typed("Peer Identifier", id),
        None => chosen("Peer Identifier", "Peer IP address"),
    });
    match ends.certificates() {
        true => {
            first.push(chosen(
                "My Certificate",
                "Its own certificate, from the CA saved here",
            ));
            first.push(chosen(
                "Peer Certificate Authority",
                "The CA of this server's certificate",
            ));
        }
        false => first.push(chosen("Pre-Shared Key", OWN_KEY)),
    }
    first.extend(ends.first(vec![
        chosen("Encryption Algorithm", "AES256-GCM, 128 bits"),
        chosen("Hash Algorithm", "SHA384"),
        chosen("DH Key Group", GROUP),
    ]));
    first.push(chosen(
        "Child SA Start Action",
        match ends.tunnel.gateway_starts {
            true => "Initiate at Start",
            false => "None (Responder Only)",
        },
    ));
    let mut second = match ends.tunnel.named {
        true => vec![
            chosen("Mode", "Tunnel IPv4"),
            typed("Local Network", joined(&ends.tunnel.networks)),
            typed("Remote Network", joined(&ends.here)),
        ],
        false => {
            let own = ends.tunnel.inside.first();
            let transit = "An address of an unused /30 network, which this tunnel's settings \
                           name too";
            vec![
                chosen("Mode", "Routed (VTI)"),
                match own.and_then(other_end) {
                    Some(address) => typed("Local Network", address.to_string()),
                    None => chosen("Local Network", transit),
                },
                match own {
                    Some(inside) => typed("Remote Network", inside.address.to_string()),
                    None => chosen("Remote Network", "The other address of that network"),
                },
            ]
        }
    };
    second.extend(ends.second(vec![
        chosen("Encryption Algorithms", "AES256-GCM, 128 bits"),
        chosen("PFS key group", GROUP),
    ]));
    let mut parts = vec![part("Phase 1", first), part("Phase 2", second)];
    if !ends.tunnel.named {
        parts.push(part(
            "Static route",
            vec![
                ends.routes("Destination network"),
                chosen("Gateway", "The one of the assigned IPsec interface"),
            ],
        ));
    }
    parts
}

fn aws(ends: &Ends<'_>) -> Vec<Part> {
    let mut options = ends.first(vec![
        chosen("Phase 1 encryption algorithms", "AES256-GCM-16"),
        chosen("Phase 1 integrity algorithms", "SHA2-384"),
        chosen("Phase 1 Diffie-Hellman (DH) group numbers", GROUP),
        chosen(
            "Phase 1 additional key exchanges",
            "Round 1 with method 36, which is ML-KEM-768",
        ),
    ]);
    options.extend(ends.second(vec![
        chosen("Phase 2 encryption algorithms", "AES256-GCM-16"),
        chosen("Phase 2 integrity algorithms", "SHA2-384"),
        chosen("Phase 2 Diffie-Hellman (DH) group numbers", GROUP),
        chosen(
            "Phase 2 additional key exchanges",
            "Round 1 with method 36, which is ML-KEM-768",
        ),
    ]));
    options.push(chosen("IKE versions", "ikev2"));
    options.push(chosen(
        "Startup action",
        match ends.tunnel.gateway_starts {
            true => "Start",
            false => "Add",
        },
    ));
    vec![
        part(
            "Customer gateway",
            match ends.certificates() {
                true => vec![chosen(
                    "Certificate ARN",
                    "This server's certificate, which AWS Private CA issued",
                )],
                false => vec![ends.address("IP address")],
            },
        ),
        part(
            "VPN connection",
            vec![
                chosen("Routing options", "Static"),
                ends.routes("Static IP Prefixes"),
            ],
        ),
        part("Options of both tunnels", options),
    ]
}

fn azure(ends: &Ends<'_>) -> Vec<Part> {
    let endpoint = match ends.name {
        Some(_name) => ends.place("FQDN"),
        None => ends.address("IP address"),
    };
    let mut connection = match &ends.tunnel.sign_in {
        SignIn::Key => vec![chosen("Shared key", OWN_KEY)],
        SignIn::Certificate { certificate, .. } => vec![
            chosen("Authentication Method", "Key Vault Certificate"),
            chosen(
                "Outbound Certificate Path",
                "Its own certificate in Key Vault, from the CA saved here",
            ),
            match kit::certificate_facts(certificate) {
                Ok(facts) => typed("Inbound Certificate Subject Name", facts.subject),
                Err(error) => chosen("Inbound Certificate Subject Name", error),
            },
            chosen(
                "Inbound Certificate Chain",
                "The CA of this server's certificate",
            ),
        ],
    };
    connection.push(chosen("IKE Protocol", "IKEv2"));
    connection.push(chosen("IPsec / IKE policy", "Custom"));
    connection.extend(ends.first(vec![chosen("IKE Phase 1", "GCMAES256, SHA384, ECP384")]));
    connection.extend(ends.second(vec![chosen(
        "IKE Phase 2(IPsec)",
        "GCMAES256, GCMAES256, ECP384",
    )]));
    connection.push(chosen(
        "Use policy based traffic selector",
        match ends.tunnel.named {
            true => "Enable",
            false => "Disable",
        },
    ));
    vec![
        part(
            "Local network gateway",
            vec![endpoint, ends.routes("Address space")],
        ),
        part("Connection", connection),
    ]
}

fn google(ends: &Ends<'_>) -> Vec<Part> {
    let mut tunnel = vec![
        ends.address("Remote peer IP address"),
        chosen("IKE version", "IKEv2"),
        chosen("IKE pre-shared key", OWN_KEY),
        chosen(
            "Routing options",
            match ends.tunnel.named {
                true => "Policy-based",
                false => "Route-based",
            },
        ),
        typed("Remote network IP ranges", spaced(&ends.here)),
    ];
    if ends.tunnel.named {
        tunnel.push(typed("Local IP ranges", spaced(&ends.tunnel.networks)));
    }
    vec![part("Classic VPN tunnel", tunnel)]
}

fn other(ends: &Ends<'_>) -> Vec<Part> {
    let mut fields = vec![
        ends.place("Address of this server"),
        chosen("Protocol", "IKEv2 on UDP ports 500 and 4500"),
        match ends.certificates() {
            true => chosen("Sign-in", "A certificate at both ends"),
            false => chosen("Sign-in", OWN_KEY),
        },
        match (ends.own_id(), ends.address) {
            (Some(id), _) => typed("ID of this server", id),
            (None, Some(address)) => typed("ID of this server", address.to_string()),
            (None, None) => chosen("ID of this server", "Its public IP address"),
        },
        match ends.their_id() {
            Some(id) => typed("ID of the gateway", id),
            None => chosen("ID of the gateway", "Its public IP address"),
        },
    ];
    fields.extend(ends.first(vec![chosen(
        "First phase",
        "AES-256-GCM, PRF SHA-384, group 20 (P-384), and ML-KEM-768 as an additional key exchange \
         if it has that",
    )]));
    fields.extend(ends.second(vec![chosen(
        "Second phase",
        "AES-256-GCM, group 20 (P-384), and ML-KEM-768 as in the first phase",
    )]));
    fields.push(ends.selector("Networks at the gateway", &ends.tunnel.networks));
    fields.push(ends.selector("Networks at this server", &ends.here));
    fields.push(ends.routes("Routes into the tunnel"));
    vec![part("IPsec tunnel", fields)]
}

/// What to type into the gateway of `tunnel` for it to connect with this
/// server, which `here` describes.
pub(super) fn parts(tunnel: &Tunnel, here: &TunnelsHere) -> Vec<Part> {
    let is_address = |host: &str| {
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        bare.parse::<IpAddr>().is_ok()
    };
    let ends = Ends {
        tunnel,
        name: here.host.as_deref().filter(|host| !is_address(host)),
        address: here.address,
        here: match tunnel.here.is_empty() {
            true => here.pools.clone(),
            false => tunnel.here.clone(),
        },
        inside: match tunnel.inside.is_empty() {
            true => here.inside.clone(),
            false => tunnel.inside.clone(),
        },
    };
    let mut parts = match tunnel.maker {
        Maker::Fortigate => fortigate(&ends),
        Maker::Unifi => unifi(&ends),
        Maker::Pfsense => pfsense(&ends),
        Maker::Aws => aws(&ends),
        Maker::Azure => azure(&ends),
        Maker::Google => google(&ends),
        Maker::Other => other(&ends),
    };
    parts.push(part(
        "Test from a host behind the gateway",
        vec![typed("Ping", {
            let addresses: Vec<IpAddr> = ends.inside.iter().map(|one| one.address).collect();
            joined(&addresses)
        })],
    ));
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipsec::samples::{ca, form, net, tunnel};
    use crate::ipsec::{Form, SignInForm};

    fn server(host: Option<&str>, address: Option<&str>) -> TunnelsHere {
        TunnelsHere {
            host: host.map(str::to_owned),
            address: address.map(|address| address.parse().unwrap()),
            pools: vec![net("192.168.255.0/24"), net("10.9.0.0/24")],
            inside: vec![Inside::parse("192.168.255.1/32").unwrap()],
        }
    }

    fn of(maker: Maker, edit: impl FnOnce(&mut Form)) -> Tunnel {
        let mut form = form("Office", "198.51.100.7", "10.1.0.0/16");
        form.maker = maker;
        edit(&mut form);
        tunnel(1, &form)
    }

    /// The value of the field `name` under any heading.
    fn value<'a>(parts: &'a [Part], name: &str) -> Option<&'a Field> {
        parts
            .iter()
            .flat_map(|part| &part.fields)
            .find(|field| field.name == name)
    }

    #[test]
    fn each_maker_gets_its_own_names_and_this_servers_values() {
        let here = server(Some("vpn.example.net"), Some("203.0.113.5"));
        for (maker, place, routes) in [
            (Maker::Fortigate, "Dynamic DNS", "Destination"),
            (Maker::Unifi, "Remote IP / Hostname", "Remote Networks"),
            (Maker::Pfsense, "Remote Gateway", "Destination network"),
            (Maker::Azure, "FQDN", "Address space"),
            (
                Maker::Other,
                "Address of this server",
                "Routes into the tunnel",
            ),
        ] {
            let parts = parts(&of(maker, |_form| {}), &here);
            assert_eq!(
                value(&parts, place),
                Some(&typed(place, "vpn.example.net")),
                "{maker:?}"
            );
            assert_eq!(
                value(&parts, routes),
                Some(&typed(routes, "192.168.255.0/24, 10.9.0.0/24"))
            );
        }
        // These two take an address and no name.
        for (maker, place) in [
            (Maker::Aws, "IP address"),
            (Maker::Google, "Remote peer IP address"),
        ] {
            let parts = parts(&of(maker, |_form| {}), &here);
            assert_eq!(value(&parts, place), Some(&typed(place, "203.0.113.5")));
        }
    }

    #[test]
    fn an_address_stands_in_for_a_name_and_words_for_an_unknown_one() {
        let office = of(Maker::Fortigate, |_form| {});
        let at = parts(&office, &server(Some("203.0.113.5"), Some("203.0.113.5")));
        assert_eq!(
            value(&at, "IP Address"),
            Some(&typed("IP Address", "203.0.113.5"))
        );
        let unknown = parts(&office, &server(None, None));
        assert_eq!(
            value(&unknown, "IP Address"),
            Some(&chosen("IP Address", "This server's public IP address"))
        );
        let six = parts(
            &of(Maker::Pfsense, |_form| {}),
            &server(Some("[2001:db8::5]"), Some("2001:db8::5")),
        );
        assert_eq!(
            value(&six, "Remote Gateway"),
            Some(&typed("Remote Gateway", "2001:db8::5"))
        );
    }

    #[test]
    fn the_tunnels_own_choices_are_in_the_values() {
        let here = server(None, Some("203.0.113.5"));
        let policy = of(Maker::Fortigate, |form| {
            form.named = true;
            form.here = "192.168.255.0/24".to_owned();
            form.gateway_starts = true;
            form.first.id = "branch.example.com".to_owned();
            form.ike = "aes256-sha256-modp2048".to_owned();
        });
        let shown = parts(&policy, &here);
        let text = |name: &str| value(&shown, name).unwrap().value.clone();
        assert_eq!(text("Local Address"), "10.1.0.0/16");
        assert_eq!(text("Remote Address"), "192.168.255.0/24");
        assert_eq!(text("Destination"), "192.168.255.0/24");
        assert_eq!(text("Auto-negotiate"), "On");
        assert_eq!(text("Local ID"), "branch.example.com");
        assert_eq!(
            text("Ciphers"),
            "As in this tunnel's settings: aes256-sha256-modp2048"
        );

        let routed = parts(&of(Maker::Fortigate, |_form| {}), &here);
        assert_eq!(value(&routed, "Remote Address").unwrap().value, "0.0.0.0/0");
        assert_eq!(value(&routed, "Auto-negotiate").unwrap().value, "Off");
        assert_eq!(value(&routed, "Local ID"), None);
        let six = of(Maker::Other, |form| {
            form.networks = "10.1.0.0/16, fd00:1::/64".to_owned();
        });
        assert_eq!(
            value(&parts(&six, &here), "Networks at the gateway")
                .unwrap()
                .value,
            "0.0.0.0/0, ::/0"
        );
    }

    #[test]
    fn a_routed_pfsense_gets_both_addresses_of_the_transit_network() {
        let here = server(None, Some("203.0.113.5"));
        let shown = parts(
            &of(Maker::Pfsense, |form| {
                form.inside = "10.6.106.2/30".to_owned();
            }),
            &here,
        );
        let text = |name: &str| value(&shown, name).unwrap().value.clone();
        assert_eq!(text("Mode"), "Routed (VTI)");
        assert_eq!(text("Local Network"), "10.6.106.1");
        assert_eq!(text("Remote Network"), "10.6.106.2");
        assert_eq!(text("Ping"), "10.6.106.2");

        let without = parts(&of(Maker::Pfsense, |_form| {}), &here);
        assert!(!value(&without, "Local Network").unwrap().typed);
        assert_eq!(value(&without, "Ping").unwrap().value, "192.168.255.1");
    }

    #[test]
    fn the_other_end_is_the_second_address_of_a_network_for_two() {
        let end = |text: &str| {
            other_end(&Inside::parse(text).unwrap()).map(|address| address.to_string())
        };
        assert_eq!(end("169.254.10.2/30").as_deref(), Some("169.254.10.1"));
        assert_eq!(end("169.254.10.5/30").as_deref(), Some("169.254.10.6"));
        assert_eq!(end("10.0.0.6/31").as_deref(), Some("10.0.0.7"));
        assert_eq!(end("fd00::2/126").as_deref(), Some("fd00::1"));
        assert_eq!(end("10.0.0.6/29"), None);
        assert_eq!(end("192.168.255.1/32"), None);
    }

    #[test]
    fn certificates_and_ids_have_their_fields() {
        let here = server(Some("vpn.example.net"), Some("203.0.113.5"));
        let made = |form: &mut Form| {
            form.local_id = "vpn.example.net".to_owned();
            form.sign_in = SignInForm::Made { gateway_ca: ca() };
        };
        let forti = parts(&of(Maker::Fortigate, made), &here);
        assert_eq!(value(&forti, "Method").unwrap().value, "Signature");
        assert_eq!(value(&forti, "Pre-shared Key"), None);
        let pf = parts(&of(Maker::Pfsense, made), &here);
        assert_eq!(
            value(&pf, "Authentication Method").unwrap().value,
            "Mutual Certificate"
        );
        assert_eq!(
            value(&pf, "Peer Identifier"),
            Some(&typed("Peer Identifier", "vpn.example.net"))
        );
        let azure = parts(&of(Maker::Azure, made), &here);
        assert_eq!(
            value(&azure, "Inbound Certificate Subject Name"),
            Some(&typed(
                "Inbound Certificate Subject Name",
                "vpn.example.net"
            ))
        );
        assert_eq!(value(&azure, "Shared key"), None);
        let key = parts(&of(Maker::Pfsense, |_form| {}), &here);
        assert_eq!(
            value(&key, "Peer Identifier"),
            Some(&chosen("Peer Identifier", "Peer IP address"))
        );
    }

    #[test]
    fn google_cloud_gets_its_lists_with_spaces() {
        let here = server(None, Some("203.0.113.5"));
        let policy = of(Maker::Google, |form| {
            form.named = true;
            form.networks = "10.1.0.0/16, 10.2.0.0/16".to_owned();
        });
        let shown = parts(&policy, &here);
        for (name, networks) in [
            ("Remote network IP ranges", "192.168.255.0/24 10.9.0.0/24"),
            ("Local IP ranges", "10.1.0.0/16 10.2.0.0/16"),
        ] {
            assert_eq!(value(&shown, name), Some(&typed(name, networks)));
        }
    }
}
