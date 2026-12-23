//! The neighbors the server's network namespace has seen: addresses on its
//! own networks that replied to it, with their hardware addresses, from the
//! kernel's neighbor table over rtnetlink.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// rtnetlink's message types for a neighbor and a request for them.
const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;

/// Netlink's message types for an error and for the end of a dump.
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

/// A request's flags: a request, for every entry.
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;

/// A netlink message header's length, and the neighbor header's after it.
const HEADER: usize = 16;
const NDMSG: usize = 12;

/// The dump request's length: a header and an empty neighbor header.
const REQUEST_LENGTH: u32 = 28;

/// The neighbor attributes containing its address and its hardware address,
/// and the bits of an attribute's type that are flags.
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NLA_FLAGS: u16 = 0xc000;

/// The neighbor states in which the neighbor replied, or was set by hand.
const NUD_REACHABLE: u16 = 0x02;
const NUD_STALE: u16 = 0x04;
const NUD_DELAY: u16 = 0x08;
const NUD_PROBE: u16 = 0x10;
const NUD_PERMANENT: u16 = 0x80;
const SEEN: u16 = NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT;

/// The address families of IPv4 and IPv6.
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// A neighbor the server has seen on one of its own networks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Neighbor {
    pub address: IpAddr,
    /// Its hardware address, in lowercase hexadecimal pairs between colons.
    pub mac: String,
}

/// The request for the whole neighbor table, of every family.
pub fn dump_request(sequence: u32) -> Vec<u8> {
    let mut request = Vec::with_capacity(HEADER + NDMSG);
    request.extend_from_slice(&REQUEST_LENGTH.to_ne_bytes());
    request.extend_from_slice(&RTM_GETNEIGH.to_ne_bytes());
    request.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request.extend_from_slice(&sequence.to_ne_bytes());
    request.extend_from_slice(&0u32.to_ne_bytes());
    request.extend_from_slice(&[0u8; NDMSG]);
    request
}

/// The `N` bytes of `data` at `at`.
fn take<const N: usize>(data: &[u8], at: usize) -> Result<[u8; N], String> {
    match data.get(at..at + N) {
        Some(slice) => <[u8; N]>::try_from(slice)
            .map_err(|error| format!("{N} bytes at {at} could not be read: {error}")),
        None => Err(format!(
            "a neighbor message of {} bytes ends before byte {}",
            data.len(),
            at + N
        )),
    }
}

/// Adds the neighbors one read of a dump contains to `found`, and says whether
/// the dump ended in it. The kernel refusing the dump is an error.
pub fn read_batch(buffer: &[u8], found: &mut Vec<Neighbor>) -> Result<bool, String> {
    for message in crate::nflog::messages(buffer)? {
        match u16::from_ne_bytes(take(message, 4)?) {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => match i32::from_ne_bytes(take(message, HEADER)?) {
                0 => {}
                code => {
                    return Err(format!(
                        "the kernel refused to list its neighbors, with error {}",
                        code.saturating_neg()
                    ));
                }
            },
            RTM_NEWNEIGH => {
                if let Some(neighbor) = neighbor(message)? {
                    found.push(neighbor);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

/// The neighbor an RTM_NEWNEIGH message describes, when a device replied
/// from it: a state that saw it, a hardware address, and an address a rule
/// can name, which link-local IPv6 and multicast addresses are not.
fn neighbor(message: &[u8]) -> Result<Option<Neighbor>, String> {
    let [family] = take::<1>(message, HEADER)?;
    let state = u16::from_ne_bytes(take(message, HEADER + 8)?);
    if state & SEEN == 0 {
        return Ok(None);
    }
    let mut address = None;
    let mut mac = None;
    let mut at = HEADER + NDMSG;
    while at + 4 <= message.len() {
        let length = usize::from(u16::from_ne_bytes(take(message, at)?));
        let kind = u16::from_ne_bytes(take(message, at + 2)?) & !NLA_FLAGS;
        let value = match message.get(at + 4..at + length) {
            Some(value) if length >= 4 => value,
            Some(_) | None => {
                return Err(format!(
                    "a neighbor attribute says it has {length} bytes, which its message cannot contain"
                ));
            }
        };
        match kind {
            NDA_DST => address = ip(family, value),
            NDA_LLADDR if !value.is_empty() => mac = Some(hex(value)),
            _ => {}
        }
        at += (length + 3) & !3;
    }
    Ok(match (address, mac) {
        (Some(address), Some(mac)) if nameable(address) => Some(Neighbor { address, mac }),
        _ => None,
    })
}

/// The address `value` contains in `family`; none for another family or size.
fn ip(family: u8, value: &[u8]) -> Option<IpAddr> {
    match (family, value) {
        (AF_INET, &[a, b, c, d]) => Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d))),
        (AF_INET6, bytes) if bytes.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Whether a firewall rule can name `address` usefully: neither multicast,
/// unspecified, nor IPv6 link-local, which no route reaches.
fn nameable(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => !v4.is_multicast() && !v4.is_unspecified() && !v4.is_broadcast(),
        IpAddr::V6(v6) => {
            !v6.is_multicast() && !v6.is_unspecified() && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// `bytes` as lowercase hexadecimal pairs between colons.
fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<String>>()
        .join(":")
}

/// The neighbor table of the server's network namespace, sorted by
/// address, each neighbor once.
#[cfg(target_os = "linux")]
pub fn read_table() -> Result<Vec<Neighbor>, String> {
    use std::os::fd::AsRawFd;

    use nix::errno::Errno;
    use nix::sys::socket::{
        AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recv, sendto,
        socket,
    };

    let socket = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )
    .map_err(|error| format!("a route netlink socket could not be opened: {error}"))?;
    let fd = socket.as_raw_fd();
    let kernel = NetlinkAddr::new(0, 0);
    bind(fd, &kernel)
        .map_err(|error| format!("the route netlink socket could not be bound: {error}"))?;
    sendto(fd, &dump_request(1), &kernel, MsgFlags::empty())
        .map_err(|error| format!("the neighbor table could not be asked for: {error}"))?;
    let mut buffer = vec![0u8; 1 << 16];
    let mut found = Vec::new();
    loop {
        let length = match recv(fd, &mut buffer, MsgFlags::empty()) {
            Ok(0) => break,
            Ok(length) => length,
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(format!("the neighbor table could not be read: {error}")),
        };
        if read_batch(&buffer[..length], &mut found)? {
            break;
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// The neighbor table, which only Linux's rtnetlink gives.
#[cfg(not(target_os = "linux"))]
pub fn read_table() -> Result<Vec<Neighbor>, String> {
    Err("the neighbor table is read only on Linux".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A netlink message of `kind` containing `body`.
    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&u32::try_from(HEADER + body.len()).unwrap().to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&[0u8; 10]);
        message.extend_from_slice(body);
        while message.len() % 4 != 0 {
            message.push(0);
        }
        message
    }

    /// An attribute of `kind` containing `value`, padded to four bytes.
    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut attribute = Vec::new();
        attribute.extend_from_slice(&u16::try_from(4 + value.len()).unwrap().to_ne_bytes());
        attribute.extend_from_slice(&kind.to_ne_bytes());
        attribute.extend_from_slice(value);
        while attribute.len() % 4 != 0 {
            attribute.push(0);
        }
        attribute
    }

    /// An RTM_NEWNEIGH message of `family` in `state` with these attributes.
    fn neighbor_message(family: u8, state: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![family, 0, 0, 0, 2, 0, 0, 0];
        body.extend_from_slice(&state.to_ne_bytes());
        body.extend_from_slice(&[0, 1]);
        for each in attributes {
            body.extend_from_slice(each);
        }
        message(RTM_NEWNEIGH, &body)
    }

    const MAC: [u8; 6] = [0x02, 0x42, 0xac, 0x11, 0x00, 0x0b];

    fn v6(text: &str) -> [u8; 16] {
        text.parse::<Ipv6Addr>().unwrap().octets()
    }

    #[test]
    fn the_request_asks_for_every_neighbor() {
        let request = dump_request(7);
        assert_eq!(request.len(), HEADER + NDMSG);
        assert_eq!(
            u32::from_ne_bytes([request[0], request[1], request[2], request[3]]),
            28
        );
        assert_eq!(u16::from_ne_bytes([request[4], request[5]]), RTM_GETNEIGH);
        assert_eq!(u16::from_ne_bytes([request[6], request[7]]), 0x301);
        assert_eq!(
            u32::from_ne_bytes([request[8], request[9], request[10], request[11]]),
            7
        );
        assert!(request[HEADER..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn neighbors_seen_replying_are_listed_and_the_rest_left_out() {
        let mut buffer = Vec::new();
        buffer.extend(neighbor_message(
            AF_INET,
            NUD_REACHABLE,
            &[
                attribute(NDA_DST, &[192, 168, 1, 20]),
                attribute(NDA_LLADDR, &MAC),
            ],
        ));
        buffer.extend(neighbor_message(
            AF_INET6,
            NUD_STALE,
            &[
                attribute(NDA_DST, &v6("fd00::5")),
                attribute(NDA_LLADDR, &MAC),
            ],
        ));
        buffer.extend(neighbor_message(
            AF_INET,
            0x20,
            &[
                attribute(NDA_DST, &[192, 168, 1, 21]),
                attribute(NDA_LLADDR, &[0; 6]),
            ],
        ));
        buffer.extend(neighbor_message(
            AF_INET6,
            NUD_REACHABLE,
            &[
                attribute(NDA_DST, &v6("fe80::1")),
                attribute(NDA_LLADDR, &MAC),
            ],
        ));
        buffer.extend(neighbor_message(
            AF_INET,
            NUD_PERMANENT,
            &[attribute(NDA_DST, &[192, 168, 1, 22])],
        ));
        let mut found = Vec::new();
        assert!(!read_batch(&buffer, &mut found).unwrap());
        let listed: Vec<(String, &str)> = found
            .iter()
            .map(|neighbor| (neighbor.address.to_string(), neighbor.mac.as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("192.168.1.20".to_owned(), "02:42:ac:11:00:0b"),
                ("fd00::5".to_owned(), "02:42:ac:11:00:0b"),
            ]
        );
    }

    #[test]
    fn the_dump_ends_at_done_and_a_refusal_is_an_error() {
        let mut found = Vec::new();
        assert!(read_batch(&message(NLMSG_DONE, &[0; 4]), &mut found).unwrap());
        let refused = message(NLMSG_ERROR, &(-1i32).to_ne_bytes());
        let error = read_batch(&refused, &mut found).unwrap_err();
        assert!(error.contains("error 1"), "{error}");
    }

    #[test]
    fn an_attribute_past_the_message_end_is_an_error() {
        let mut broken = neighbor_message(AF_INET, NUD_REACHABLE, &[]);
        broken.extend_from_slice(&[40, 0, 1, 0]);
        let length = u32::try_from(broken.len()).unwrap();
        broken[..4].copy_from_slice(&length.to_ne_bytes());
        assert!(read_batch(&broken, &mut Vec::new()).is_err());
    }
}
