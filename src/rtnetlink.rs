//! The network interfaces of the IPsec tunnels, made and kept over
//! rtnetlink: an XFRM interface for each tunnel, with this server's addresses
//! in the tunnel and the routes to the networks behind the gateway. The
//! routes stay while a tunnel is down, so that packets for those networks are
//! dropped and never leave unencrypted by another way.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::ipsec::{Inside, Tunnel, number_of};
use crate::net::Network;
#[cfg(any(target_os = "linux", test))]
use crate::netlink::NLM_F_DUMP;
use crate::netlink::{
    self, AF_INET, AF_INET6, AF_UNSPEC, HEADER, NLA_F_NESTED, NLM_F_ACK, NLM_F_REQUEST, NLMSG_DONE,
    NLMSG_ERROR, add_attribute, attributes, take,
};

/// rtnetlink's messages about interfaces, addresses and routes: one that
/// makes or describes one, one that removes it, and one that lists them all.
const NEW_LINK: u16 = 16;
const DEL_LINK: u16 = 17;
const GET_LINK: u16 = 18;
const NEW_ADDRESS: u16 = 20;
const DEL_ADDRESS: u16 = 21;
const GET_ADDRESS: u16 = 22;
const NEW_ROUTE: u16 = 24;
const DEL_ROUTE: u16 = 25;
const GET_ROUTE: u16 = 26;

/// The flags of a request that makes something, and that is refused when it
/// is there already.
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_EXCL: u16 = 0x200;

/// The lengths of the headers of the three kinds of messages.
const LINK_HEADER: usize = 16;
const ADDRESS_HEADER: usize = 8;
const ROUTE_HEADER: usize = 12;

/// An interface's attributes: its name, its largest packet, what kind it is,
/// its counters, and what an address family has set for it.
const LINK_NAME: u16 = 3;
const LINK_MTU: u16 = 4;
const LINK_INFO: u16 = 18;
const LINK_COUNTERS: u16 = 23;
const LINK_FAMILIES: u16 = 26;

/// Inside of what kind an interface is: the kind's name and its data, and in
/// those of an XFRM interface the mark of the keys it uses.
const INFO_KIND: u16 = 1;
const INFO_DATA: u16 = 2;
const XFRM_MARK: u16 = 2;
const XFRM: &[u8] = b"xfrm";

/// How IPv6 gives an interface an address by itself, and the value for not at
/// all.
const IPV6_MODE: u16 = 8;
const IPV6_NONE: u8 = 1;

/// The flag of an interface that is up.
const UP: u32 = 1;

/// An address's attributes: the other end's, or the interface's own when
/// there is no other, and the interface's own; and the flag for an IPv6
/// address that is used without checking that no other host has it.
const ADDRESS: u16 = 1;
const ADDRESS_OWN: u16 = 2;
const ADDRESS_UNCHECKED: u8 = 2;

/// A route's attributes: its network and its interface.
const ROUTE_TO: u16 = 1;
const ROUTE_BY: u16 = 4;

/// The main table of routes, who made a route (the kernel for an address, or
/// an admin), how far away its network is, and the usual type of route.
const MAIN_TABLE: u8 = 254;
const BY_KERNEL: u8 = 2;
const BY_ADMIN: u8 = 4;
const FAR: u8 = 0;
const NEAR: u8 = 253;
const UNICAST: u8 = 1;

/// The kernel's error numbers for a caller without the right, for something
/// that is there already, and for a kind of interface or an address family
/// it does not have.
const NOT_ALLOWED: i32 = 1;
const THERE_ALREADY: i32 = 17;
const NOT_SUPPORTED: i32 = 95;
const NO_FAMILY: i32 = 97;

/// What the interface of one tunnel has to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub name: String,
    pub mark: u32,
    pub mtu: u16,
    pub addresses: Vec<Inside>,
    pub networks: Vec<Network>,
}

impl Wanted {
    /// The interface of `tunnel` with its addresses, or with `inside` when it
    /// has none of its own.
    pub fn of(tunnel: &Tunnel, inside: &[Inside]) -> Wanted {
        let addresses = match tunnel.inside.is_empty() {
            true => inside,
            false => tunnel.inside.as_slice(),
        };
        let ipv6 = tunnel.has_ipv6();
        Wanted {
            name: tunnel.interface(),
            mark: tunnel.mark(),
            mtu: tunnel.mtu,
            addresses: addresses
                .iter()
                .filter(|inside| ipv6 || inside.address.is_ipv4())
                .copied()
                .collect(),
            networks: tunnel.networks.clone(),
        }
    }
}

/// An interface the kernel has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub name: String,
    /// The mark of the keys it uses, for an XFRM interface.
    pub mark: Option<u32>,
    pub mtu: u32,
    pub up: bool,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// A route in the kernel's main table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub network: Network,
    pub index: u32,
    /// Whether the kernel made it for an interface's address.
    pub automatic: bool,
}

/// A change to the kernel's interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Makes an XFRM interface.
    Add {
        name: String,
        mark: u32,
        mtu: u16,
    },
    /// Has IPv6 give the interface no address by itself.
    NoOwnIpv6 {
        index: u32,
    },
    /// Sets the largest packet and puts the interface up.
    Up {
        index: u32,
        mtu: u16,
    },
    Remove {
        index: u32,
    },
    AddAddress {
        index: u32,
        inside: Inside,
    },
    RemoveAddress {
        index: u32,
        inside: Inside,
    },
    AddRoute {
        index: u32,
        network: Network,
    },
    RemoveRoute {
        index: u32,
        network: Network,
    },
}

/// `text` as an attribute has it, with a zero byte at its end.
fn ended(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

/// The header of a message about the interface `index`, with `flags` for the
/// flags of the interface to be set.
fn link_header(index: u32, flags: u32) -> Vec<u8> {
    let mut header = vec![AF_UNSPEC, 0, 0, 0];
    header.extend_from_slice(&index.to_ne_bytes());
    header.extend_from_slice(&flags.to_ne_bytes());
    header.extend_from_slice(&flags.to_ne_bytes());
    header
}

/// The bytes of `address`, and its family.
fn bytes_of(address: IpAddr) -> (u8, Vec<u8>) {
    match address {
        IpAddr::V4(v4) => (AF_INET, v4.octets().to_vec()),
        IpAddr::V6(v6) => (AF_INET6, v6.octets().to_vec()),
    }
}

impl Change {
    /// The request that makes the change, numbered `sequence`.
    pub fn request(&self, sequence: u32) -> Result<Vec<u8>, String> {
        let flags = NLM_F_REQUEST | NLM_F_ACK;
        let new = flags | NLM_F_CREATE | NLM_F_EXCL;
        let mut own = Vec::new();
        match self {
            Change::Add { name, mark, mtu } => {
                let mut data = Vec::new();
                add_attribute(&mut data, XFRM_MARK, &mark.to_ne_bytes())?;
                let mut info = Vec::new();
                add_attribute(&mut info, INFO_KIND, XFRM)?;
                add_attribute(&mut info, INFO_DATA | NLA_F_NESTED, &data)?;
                add_attribute(&mut own, LINK_NAME, &ended(name))?;
                add_attribute(&mut own, LINK_MTU, &u32::from(*mtu).to_ne_bytes())?;
                add_attribute(&mut own, LINK_INFO | NLA_F_NESTED, &info)?;
                netlink::message(NEW_LINK, new, sequence, &link_header(0, 0), &own)
            }
            Change::NoOwnIpv6 { index } => {
                let mut mode = Vec::new();
                add_attribute(&mut mode, IPV6_MODE, &[IPV6_NONE])?;
                let mut families = Vec::new();
                add_attribute(&mut families, u16::from(AF_INET6) | NLA_F_NESTED, &mode)?;
                add_attribute(&mut own, LINK_FAMILIES | NLA_F_NESTED, &families)?;
                netlink::message(NEW_LINK, flags, sequence, &link_header(*index, 0), &own)
            }
            Change::Up { index, mtu } => {
                add_attribute(&mut own, LINK_MTU, &u32::from(*mtu).to_ne_bytes())?;
                netlink::message(NEW_LINK, flags, sequence, &link_header(*index, UP), &own)
            }
            Change::Remove { index } => {
                netlink::message(DEL_LINK, flags, sequence, &link_header(*index, 0), &own)
            }
            Change::AddAddress { index, inside } | Change::RemoveAddress { index, inside } => {
                let (family, bytes) = bytes_of(inside.address);
                add_attribute(&mut own, ADDRESS_OWN, &bytes)?;
                add_attribute(&mut own, ADDRESS, &bytes)?;
                let unchecked = match family {
                    AF_INET6 => ADDRESS_UNCHECKED,
                    _other => 0,
                };
                let mut header = vec![family, inside.prefix, unchecked, FAR];
                header.extend_from_slice(&index.to_ne_bytes());
                let (kind, flags) = match self {
                    Change::AddAddress { .. } => (NEW_ADDRESS, new),
                    _removed => (DEL_ADDRESS, flags),
                };
                netlink::message(kind, flags, sequence, &header, &own)
            }
            Change::AddRoute { index, network } | Change::RemoveRoute { index, network } => {
                let (first, _last) = network.edges();
                let (family, bytes) = bytes_of(first);
                add_attribute(&mut own, ROUTE_TO, &bytes)?;
                add_attribute(&mut own, ROUTE_BY, &index.to_ne_bytes())?;
                let scope = match family {
                    AF_INET => NEAR,
                    _other => FAR,
                };
                let prefix = network.prefix();
                let mut header = vec![family, prefix, 0, 0, MAIN_TABLE, BY_ADMIN, scope, UNICAST];
                header.extend_from_slice(&[0; 4]);
                let (kind, flags) = match self {
                    Change::AddRoute { .. } => (NEW_ROUTE, new),
                    _removed => (DEL_ROUTE, flags),
                };
                netlink::message(kind, flags, sequence, &header, &own)
            }
        }
    }

    /// Why the kernel refused the change with error `code`, which it calls
    /// `text`.
    fn refused(&self, code: i32, text: &str) -> String {
        match (self, code) {
            (_, NOT_ALLOWED) => {
                "ocpanel may not change the network's interfaces: it needs the NET_ADMIN \
                 capability"
                    .to_owned()
            }
            (Change::Add { .. }, NOT_SUPPORTED) => {
                "this server's kernel has no XFRM interfaces, which IPsec tunnels need; load or \
                 install its xfrm_interface module"
                    .to_owned()
            }
            (Change::Add { name, .. }, THERE_ALREADY) => {
                format!("another interface has the tunnel's mark, or is named {name}")
            }
            (Change::AddRoute { network, .. }, THERE_ALREADY) => {
                format!("the server has another route to {network} already")
            }
            (Change::AddRoute { network, .. }, _) => {
                format!("the route to {network} could not be made: {text}")
            }
            (Change::AddAddress { inside, .. }, _) => {
                format!("the tunnel could not get the address {inside}: {text}")
            }
            (Change::Add { name, .. }, _) => {
                format!("the interface {name} could not be made: {text}")
            }
            (Change::Up { .. } | Change::NoOwnIpv6 { .. }, _) => {
                format!("the tunnel's interface could not be set up: {text}")
            }
            (Change::Remove { .. }, _) => {
                format!("an interface could not be removed: {text}")
            }
            (Change::RemoveAddress { inside, .. }, _) => {
                format!("the address {inside} could not be removed: {text}")
            }
            (Change::RemoveRoute { network, .. }, _) => {
                format!("the route to {network} could not be removed: {text}")
            }
        }
    }
}

/// Passes `found` each message of a listing in `buffer` that is of the type
/// `wanted`, and says whether the listing ended in it; the kernel refusing or
/// breaking it off is an error.
fn read_listing(
    buffer: &[u8],
    wanted: u16,
    found: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<bool, String> {
    for message in netlink::messages(buffer)? {
        match netlink::kind(message)? {
            kind @ (NLMSG_DONE | NLMSG_ERROR) => match netlink::error_number(message)? {
                0 if kind == NLMSG_DONE => return Ok(true),
                0 => {}
                number => {
                    return Err(format!(
                        "the kernel refused to list its interfaces, with error {number}"
                    ));
                }
            },
            kind if kind == wanted => found(message)?,
            _other => {}
        }
    }
    Ok(false)
}

/// The attributes of `message` after a header of `length` bytes.
fn after(message: &[u8], length: usize) -> Result<&[u8], String> {
    message.get(HEADER + length..).ok_or_else(|| {
        format!(
            "a message of {} bytes about an interface ends in its headers",
            message.len()
        )
    })
}

/// The text in `value`, which can end with a zero byte.
fn text_in(value: &[u8]) -> String {
    let bare = match value.strip_suffix(&[0]) {
        Some(bare) => bare,
        None => value,
    };
    String::from_utf8_lossy(bare).into_owned()
}

/// The mark in `info`, what an interface's message says of its kind; none
/// for one that is not an XFRM interface.
fn mark_in(info: &[u8]) -> Result<Option<u32>, String> {
    let [kind, data] = attributes(info, [INFO_KIND, INFO_DATA])?;
    if kind.map(text_in).as_deref().map(str::as_bytes) != Some(XFRM) {
        return Ok(None);
    }
    let mark = match data {
        Some(data) => {
            let [mark] = attributes(data, [XFRM_MARK])?;
            mark
        }
        None => None,
    };
    match mark {
        Some(mark) => Ok(Some(u32::from_ne_bytes(take(mark, 0)?))),
        None => Ok(Some(0)),
    }
}

/// The interface a message describes.
fn read_link(message: &[u8]) -> Result<Link, String> {
    let index = u32::from_ne_bytes(take(message, HEADER + 4)?);
    let flags = u32::from_ne_bytes(take(message, HEADER + 8)?);
    let [name, mtu, info, counters] = attributes(
        after(message, LINK_HEADER)?,
        [LINK_NAME, LINK_MTU, LINK_INFO, LINK_COUNTERS],
    )?;
    let (bytes_in, bytes_out) = match counters {
        Some(counters) => (
            u64::from_ne_bytes(take(counters, 16)?),
            u64::from_ne_bytes(take(counters, 24)?),
        ),
        None => (0, 0),
    };
    Ok(Link {
        index,
        name: match name {
            Some(name) => text_in(name),
            None => String::new(),
        },
        mark: match info {
            Some(info) => mark_in(info)?,
            None => None,
        },
        mtu: match mtu {
            Some(mtu) => u32::from_ne_bytes(take(mtu, 0)?),
            None => 0,
        },
        up: flags & UP != 0,
        bytes_in,
        bytes_out,
    })
}

/// The address a message describes with its interface's index; none for a
/// family other than IPv4 and IPv6.
fn read_address(message: &[u8]) -> Result<Option<(u32, Inside)>, String> {
    let [family, prefix] = take::<2>(message, HEADER)?;
    let index = u32::from_ne_bytes(take(message, HEADER + 4)?);
    let [other, own] = attributes(after(message, ADDRESS_HEADER)?, [ADDRESS, ADDRESS_OWN])?;
    let address = own
        .or(other)
        .and_then(|value| netlink::address(family, value));
    Ok(address.map(|address| (index, Inside { address, prefix })))
}

/// The route a message describes; none for one outside of the main table, one
/// without an interface, or one that is not of the usual type.
fn read_route(message: &[u8]) -> Result<Option<Route>, String> {
    let [
        family,
        prefix,
        _source,
        _service,
        table,
        made_by,
        _scope,
        kind,
    ] = take::<8>(message, HEADER)?;
    if table != MAIN_TABLE || kind != UNICAST || !matches!(family, AF_INET | AF_INET6) {
        return Ok(None);
    }
    let [to, by] = attributes(after(message, ROUTE_HEADER)?, [ROUTE_TO, ROUTE_BY])?;
    let Some(by) = by else {
        return Ok(None);
    };
    let network = match to.and_then(|value| netlink::address(family, value)) {
        Some(address) => format!("{address}/{prefix}"),
        None if family == AF_INET => format!("0.0.0.0/{prefix}"),
        None => format!("::/{prefix}"),
    };
    Ok(Some(Route {
        network: Network::parse(&network)?,
        index: u32::from_ne_bytes(take(by, 0)?),
        automatic: made_by == BY_KERNEL,
    }))
}

/// What the kernel's interfaces are read from and changed through.
pub trait Kernel {
    fn links(&mut self) -> Result<Vec<Link>, String>;
    fn addresses(&mut self) -> Result<Vec<(u32, Inside)>, String>;
    fn routes(&mut self) -> Result<Vec<Route>, String>;
    /// Makes `change`; the kernel's error number and its text when it refuses
    /// it, 0 when it could not be sent.
    fn make(&mut self, change: &Change) -> Result<(), (i32, String)>;
}

/// Makes `change`, with the reason in words when the kernel refuses it.
/// Without IPv6 an interface gets no address of it anyway.
fn make(kernel: &mut dyn Kernel, change: &Change) -> Result<(), String> {
    let Err((code, text)) = kernel.make(change) else {
        return Ok(());
    };
    match (change, code) {
        (Change::NoOwnIpv6 { .. }, NO_FAMILY | NOT_SUPPORTED) => Ok(()),
        (change, code) => Err(change.refused(code, &text)),
    }
}

/// Makes the interfaces of the tunnels `wanted` as they have to be and
/// removes those of other tunnels; for each wanted one what is wrong, when
/// something is.
pub fn set_up(
    kernel: &mut dyn Kernel,
    wanted: &[Wanted],
) -> Result<BTreeMap<String, String>, String> {
    for link in kernel.links()? {
        let stays = wanted
            .iter()
            .any(|one| one.name == link.name && Some(one.mark) == link.mark);
        if number_of(&link.name).is_some() && link.mark.is_some() && !stays {
            make(kernel, &Change::Remove { index: link.index })?;
        }
    }
    let mut problems = BTreeMap::new();
    for one in wanted {
        if let Err(problem) = set_up_one(kernel, one) {
            problems.insert(one.name.clone(), problem);
        }
    }
    Ok(problems)
}

/// The kernel's interface named `name`.
fn named(kernel: &mut dyn Kernel, name: &str) -> Result<Option<Link>, String> {
    Ok(kernel.links()?.into_iter().find(|link| link.name == name))
}

/// The interface of `wanted`, made when it is not there.
fn link_of(kernel: &mut dyn Kernel, wanted: &Wanted) -> Result<Link, String> {
    let name = &wanted.name;
    if let Some(link) = named(kernel, name)? {
        return match link.mark == Some(wanted.mark) {
            true => Ok(link),
            false => Err(format!(
                "an interface that is not ocpanel's is named {name}"
            )),
        };
    }
    let add = Change::Add {
        name: name.clone(),
        mark: wanted.mark,
        mtu: wanted.mtu,
    };
    make(kernel, &add)?;
    let made = named(kernel, name)?.ok_or_else(|| format!("the interface {name} is gone again"))?;
    make(kernel, &Change::NoOwnIpv6 { index: made.index })?;
    Ok(made)
}

fn set_up_one(kernel: &mut dyn Kernel, wanted: &Wanted) -> Result<(), String> {
    let link = link_of(kernel, wanted)?;
    let index = link.index;
    if !link.up || link.mtu != u32::from(wanted.mtu) {
        let mtu = wanted.mtu;
        make(kernel, &Change::Up { index, mtu })?;
    }
    let there: Vec<Inside> = kernel
        .addresses()?
        .into_iter()
        .filter(|(at, inside)| *at == index && !of_the_link(inside.address))
        .map(|(_index, inside)| inside)
        .collect();
    for inside in without(&there, &wanted.addresses) {
        make(kernel, &Change::RemoveAddress { index, inside })?;
    }
    for inside in without(&wanted.addresses, &there) {
        make(kernel, &Change::AddAddress { index, inside })?;
    }
    let there: Vec<Network> = kernel
        .routes()?
        .into_iter()
        .filter(|route| route.index == index && !route.automatic)
        .map(|route| route.network)
        .collect();
    for network in without(&there, &wanted.networks) {
        make(kernel, &Change::RemoveRoute { index, network })?;
    }
    for network in without(&wanted.networks, &there) {
        make(kernel, &Change::AddRoute { index, network })?;
    }
    Ok(())
}

/// Those of `all` that are not among `others`.
fn without<T: Copy + PartialEq>(all: &[T], others: &[T]) -> Vec<T> {
    all.iter()
        .filter(|one| !others.contains(one))
        .copied()
        .collect()
}

/// Whether `address` is one that IPv6 has on its own link alone.
fn of_the_link(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// The request, of type `kind` and with a header of `header` bytes, that
/// lists everything of one kind.
#[cfg(any(target_os = "linux", test))]
fn listing(kind: u16, header: usize, sequence: u32) -> Result<Vec<u8>, String> {
    let flags = NLM_F_REQUEST | NLM_F_DUMP;
    netlink::message(kind, flags, sequence, &vec![0; header], &[])
}

/// The server's own kernel, over a netlink socket.
#[cfg(target_os = "linux")]
pub struct Rtnetlink {
    socket: netlink::Socket,
    sequence: u32,
}

#[cfg(target_os = "linux")]
impl Rtnetlink {
    pub fn open() -> Result<Rtnetlink, String> {
        Ok(Rtnetlink {
            socket: netlink::Socket::open_route()?,
            sequence: 0,
        })
    }

    /// Passes `found` each message of the type `wanted` that the kernel sends
    /// for a request of the type `kind`.
    fn list(
        &mut self,
        (kind, header): (u16, usize),
        wanted: u16,
        found: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        self.sequence = self.sequence.wrapping_add(1);
        let request = listing(kind, header, self.sequence)?;
        self.socket
            .send(&request)
            .map_err(|error| format!("the kernel's interfaces could not be listed: {error}"))?;
        let mut buffer = vec![0u8; 1 << 17];
        loop {
            let length = self
                .socket
                .wait(&mut buffer)
                .map_err(|error| format!("the kernel's interfaces could not be read: {error}"))?;
            if length == 0 || read_listing(&buffer[..length], wanted, found)? {
                return Ok(());
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Kernel for Rtnetlink {
    fn links(&mut self) -> Result<Vec<Link>, String> {
        let mut links = Vec::new();
        self.list((GET_LINK, LINK_HEADER), NEW_LINK, &mut |message| {
            links.push(read_link(message)?);
            Ok(())
        })?;
        Ok(links)
    }

    fn addresses(&mut self) -> Result<Vec<(u32, Inside)>, String> {
        let mut addresses = Vec::new();
        self.list((GET_ADDRESS, ADDRESS_HEADER), NEW_ADDRESS, &mut |message| {
            addresses.extend(read_address(message)?);
            Ok(())
        })?;
        Ok(addresses)
    }

    fn routes(&mut self) -> Result<Vec<Route>, String> {
        let mut routes = Vec::new();
        self.list((GET_ROUTE, ROUTE_HEADER), NEW_ROUTE, &mut |message| {
            routes.extend(read_route(message)?);
            Ok(())
        })?;
        Ok(routes)
    }

    fn make(&mut self, change: &Change) -> Result<(), (i32, String)> {
        let unsent = |error: String| (0, error);
        self.sequence = self.sequence.wrapping_add(1);
        let request = change.request(self.sequence).map_err(unsent)?;
        self.socket
            .send(&request)
            .map_err(|error| unsent(error.to_string()))?;
        let mut buffer = vec![0u8; 1 << 15];
        let length = self
            .socket
            .reply(&mut buffer)
            .map_err(|error| unsent(error.to_string()))?;
        for message in netlink::messages(&buffer[..length]).map_err(unsent)? {
            if netlink::kind(message).map_err(unsent)? != NLMSG_ERROR {
                continue;
            }
            return match netlink::error_number(message).map_err(unsent)? {
                0 => Ok(()),
                code => Err((code, nix::errno::Errno::from_raw(code).to_string())),
            };
        }
        Err(unsent("the kernel did not confirm the change".to_owned()))
    }
}

/// A kernel for tests, which has what the changes made of it.
#[cfg(test)]
pub mod fake {
    use super::*;

    #[derive(Debug, Default)]
    pub struct Fake {
        pub links: Vec<Link>,
        pub addresses: Vec<(u32, Inside)>,
        pub routes: Vec<Route>,
        /// The changes made, in their order.
        pub made: Vec<Change>,
        /// The error number for each interface that is to be made.
        pub refuses: Option<i32>,
        /// The index of the interface made last.
        pub last: u32,
    }

    impl Kernel for Fake {
        fn links(&mut self) -> Result<Vec<Link>, String> {
            Ok(self.links.clone())
        }

        fn addresses(&mut self) -> Result<Vec<(u32, Inside)>, String> {
            Ok(self.addresses.clone())
        }

        fn routes(&mut self) -> Result<Vec<Route>, String> {
            Ok(self.routes.clone())
        }

        fn make(&mut self, change: &Change) -> Result<(), (i32, String)> {
            change.request(1).unwrap();
            match change {
                Change::Add { name, mark, mtu } => {
                    if let Some(code) = self.refuses {
                        return Err((code, "refused".to_owned()));
                    }
                    self.last += 1;
                    self.links.push(Link {
                        index: 100 + self.last,
                        name: name.clone(),
                        mark: Some(*mark),
                        mtu: u32::from(*mtu),
                        up: false,
                        bytes_in: 0,
                        bytes_out: 0,
                    });
                }
                Change::NoOwnIpv6 { .. } => return Err((NO_FAMILY, "no IPv6".to_owned())),
                Change::Up { index, mtu } => {
                    for link in self.links.iter_mut().filter(|link| link.index == *index) {
                        link.up = true;
                        link.mtu = u32::from(*mtu);
                    }
                }
                Change::Remove { index } => {
                    self.links.retain(|link| link.index != *index);
                    self.addresses.retain(|(at, _inside)| at != index);
                    self.routes.retain(|route| route.index != *index);
                }
                Change::AddAddress { index, inside } => self.addresses.push((*index, *inside)),
                Change::RemoveAddress { index, inside } => {
                    self.addresses.retain(|known| known != &(*index, *inside));
                }
                Change::AddRoute { index, network } => {
                    if self.routes.iter().any(|route| route.network == *network) {
                        return Err((THERE_ALREADY, "File exists".to_owned()));
                    }
                    self.routes.push(Route {
                        network: *network,
                        index: *index,
                        automatic: false,
                    });
                }
                Change::RemoveRoute { index, network } => {
                    self.routes
                        .retain(|route| route.index != *index || route.network != *network);
                }
            }
            self.made.push(change.clone());
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::Fake;
    use super::*;
    use crate::ipsec::samples::{form, net, tunnel};

    fn inside(text: &str) -> Inside {
        Inside::parse(text).unwrap()
    }

    fn wanted(id: u32, networks: &str) -> Wanted {
        let form = form("Office", "203.0.113.5", networks);
        Wanted::of(&tunnel(id, &form), &[inside("192.168.255.1/32")])
    }

    #[test]
    fn an_interface_gets_its_address_and_routes_once() {
        let mut kernel = Fake::default();
        let office = wanted(1, "10.1.0.0/16\n10.2.0.0/16");
        assert_eq!(
            set_up(&mut kernel, std::slice::from_ref(&office)),
            Ok(BTreeMap::new())
        );
        assert_eq!(kernel.links[0].name, "vpnsite1");
        assert_eq!(kernel.links[0].mark, Some(0x4f43_0001));
        assert!(kernel.links[0].up);
        assert_eq!(kernel.addresses, [(101, inside("192.168.255.1/32"))]);
        let routed: Vec<Network> = kernel.routes.iter().map(|route| route.network).collect();
        assert_eq!(routed, [net("10.1.0.0/16"), net("10.2.0.0/16")]);
        let made = kernel.made.len();
        set_up(&mut kernel, std::slice::from_ref(&office)).unwrap();
        assert_eq!(kernel.made.len(), made, "{:?}", kernel.made);
        // A route someone removed comes back, and a changed network moves.
        kernel.routes.clear();
        set_up(&mut kernel, &[wanted(1, "10.2.0.0/16\n10.3.0.0/16")]).unwrap();
        let routed: Vec<Network> = kernel.routes.iter().map(|route| route.network).collect();
        assert_eq!(routed, [net("10.2.0.0/16"), net("10.3.0.0/16")]);
        set_up(&mut kernel, &[wanted(1, "10.3.0.0/16")]).unwrap();
        assert_eq!(kernel.routes.len(), 1);
        let mut smaller = wanted(1, "10.3.0.0/16");
        smaller.mtu = 1300;
        smaller.addresses = vec![inside("169.254.10.2/30")];
        set_up(&mut kernel, &[smaller]).unwrap();
        assert_eq!(kernel.links[0].mtu, 1300);
        assert_eq!(kernel.addresses, [(101, inside("169.254.10.2/30"))]);
        set_up(&mut kernel, &[]).unwrap();
        assert!(kernel.links.is_empty() && kernel.routes.is_empty());
    }

    #[test]
    fn what_is_not_ocpanels_stays_as_it_is() {
        let link = |index: u32, name: &str, mark: Option<u32>| Link {
            index,
            name: name.to_owned(),
            mark,
            mtu: 1500,
            up: true,
            bytes_in: 0,
            bytes_out: 0,
        };
        let mut kernel = Fake {
            links: vec![
                link(2, "eth0", None),
                link(3, "vpns0", None),
                link(4, "ipsec0", Some(7)),
                link(5, "vpnsite1", None),
            ],
            routes: vec![Route {
                network: net("10.2.0.0/16"),
                index: 2,
                automatic: false,
            }],
            ..Fake::default()
        };
        let problems = set_up(
            &mut kernel,
            &[wanted(1, "10.1.0.0/16"), wanted(2, "10.2.0.0/16")],
        )
        .unwrap();
        assert_eq!(
            problems["vpnsite1"],
            "an interface that is not ocpanel's is named vpnsite1"
        );
        assert_eq!(
            problems["vpnsite2"],
            "the server has another route to 10.2.0.0/16 already"
        );
        assert_eq!(kernel.links.len(), 5);
        assert_eq!(kernel.routes[0].index, 2);
    }

    #[test]
    fn a_kernel_without_xfrm_interfaces_is_named_as_the_reason() {
        for (code, reason) in [
            (NOT_SUPPORTED, "no XFRM interfaces"),
            (NOT_ALLOWED, "NET_ADMIN"),
            (22, "vpnsite1 could not be made: refused"),
        ] {
            let mut kernel = Fake {
                refuses: Some(code),
                ..Fake::default()
            };
            let problems = set_up(&mut kernel, &[wanted(1, "10.1.0.0/16")]).unwrap();
            assert!(problems["vpnsite1"].contains(reason), "{problems:?}");
        }
    }

    #[test]
    fn ipv6_addresses_are_there_for_ipv6_networks() {
        let both = [inside("192.168.255.1/32"), inside("fd3e:7a0c:5b19::1/128")];
        let tunnel_of = |networks: &str| tunnel(1, &form("Office", "203.0.113.5", networks));
        let v4 = Wanted::of(&tunnel_of("10.1.0.0/16"), &both);
        assert_eq!(v4.addresses, both[..1]);
        let v6 = Wanted::of(&tunnel_of("10.1.0.0/16\nfd00:1::/64"), &both);
        assert_eq!(v6.addresses, both);
        let mut own = tunnel_of("10.1.0.0/16");
        own.inside = vec![inside("169.254.10.2/30")];
        assert_eq!(Wanted::of(&own, &both).addresses, own.inside);
    }

    #[test]
    fn a_new_interface_is_requested_with_its_kind_and_mark() {
        let add = Change::Add {
            name: "vpnsite1".to_owned(),
            mark: 0x4f43_0001,
            mtu: 1390,
        };
        let request = add.request(7).unwrap();
        assert_eq!(netlink::kind(&request), Ok(16));
        assert_eq!(take::<2>(&request, 6), Ok(0x0605u16.to_ne_bytes()));
        let link = read_link(&request).unwrap();
        assert_eq!(link.name, "vpnsite1");
        assert_eq!((link.mark, link.mtu), (Some(0x4f43_0001), 1390));
        assert!(!link.up);
        let (index, mtu) = (9, 1300);
        let up = Change::Up { index, mtu }.request(8).unwrap();
        let link = read_link(&up).unwrap();
        assert_eq!((link.index, link.up, link.mtu), (9, true, 1300));
        assert_eq!(link.mark, None);
        assert_eq!(take::<4>(&up, HEADER + 12), Ok(1u32.to_ne_bytes()));
        let remove = Change::Remove { index }.request(9).unwrap();
        assert_eq!(netlink::kind(&remove), Ok(17));
    }

    #[test]
    fn addresses_and_routes_read_back_as_they_were_requested() {
        let index = 9;
        for text in ["192.168.255.1/32", "169.254.10.2/30", "fd00:1::2/126"] {
            let inside = inside(text);
            let request = Change::AddAddress { index, inside }.request(1).unwrap();
            assert_eq!(netlink::kind(&request), Ok(20));
            assert_eq!(read_address(&request), Ok(Some((index, inside))));
        }
        for text in ["10.1.0.0/16", "fd00:1::/64"] {
            let network = net(text);
            let request = Change::AddRoute { index, network }.request(1).unwrap();
            assert_eq!(netlink::kind(&request), Ok(24));
            assert_eq!(
                read_route(&request),
                Ok(Some(Route {
                    network,
                    index,
                    automatic: false,
                }))
            );
            let gone = Change::RemoveRoute { index, network }.request(1).unwrap();
            assert_eq!(netlink::kind(&gone), Ok(25));
            // The kernel takes these flags for a change that must be new.
            assert_eq!(take::<2>(&request, 6), Ok(0x0605u16.to_ne_bytes()));
            assert_eq!(take::<2>(&gone, 6), Ok(0x0005u16.to_ne_bytes()));
        }
    }

    #[test]
    fn a_listing_ends_with_its_last_message() {
        let add = Change::AddRoute {
            index: 9,
            network: net("10.1.0.0/16"),
        };
        let route = add.request(1).unwrap();
        let done = netlink::message(NLMSG_DONE, 2, 1, &[0; 4], &[]).unwrap();
        let refused = netlink::message(NLMSG_ERROR, 0, 1, &(-1i32).to_ne_bytes(), &[]).unwrap();
        let mut found = Vec::new();
        let mut read = |buffer: &[u8]| {
            read_listing(buffer, NEW_ROUTE, &mut |message| {
                found.extend(read_route(message)?);
                Ok(())
            })
        };
        assert_eq!(read(&route), Ok(false));
        assert_eq!(read(&[route.as_slice(), &done].concat()), Ok(true));
        assert!(read(&refused).unwrap_err().contains("with error 1"));
        assert_eq!(found.len(), 2);
        let request = listing(GET_LINK, LINK_HEADER, 3).unwrap();
        assert_eq!(request.len(), 32);
        assert_eq!(netlink::kind(&request), Ok(18));
    }
}
