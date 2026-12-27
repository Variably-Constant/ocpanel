//! The connections the kernel tracks for the firewall: which are open, and
//! ending some of them. The firewall passes the packets of a tracked
//! connection before any of the policy's rules, so a connection stays open
//! when the rule that let it through is gone, until its entry in the
//! kernel's table is deleted. The rules then see its next packet as they see
//! a new connection's.

#[cfg(unix)]
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::netlink::{
    self, AF_INET, AF_INET6, AF_UNSPEC, NLA_F_NESTED, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST,
    add_attribute, attributes, take,
};

/// nfnetlink's subsystem for connection tracking, and its message types: an
/// entry, a request for entries, and a request to delete one.
const SUBSYS_CTNETLINK: u16 = 1;
const MSG_NEW: u16 = 0;
const MSG_GET: u16 = 1;
const MSG_DELETE: u16 = 2;

/// An entry's attributes: where its packets come from and go to, as they
/// were sent and as their replies are, its ID and its zone.
const TUPLE_ORIG: u16 = 1;
const TUPLE_REPLY: u16 = 2;
const ID: u16 = 12;
const ZONE: u16 = 18;

/// The attributes in one of those directions: its addresses and its
/// protocol, the source addresses among the first, and the protocol's
/// number and source port among the second.
const TUPLE_IP: u16 = 1;
const TUPLE_PROTO: u16 = 2;
const IP_V4_SRC: u16 = 1;
const IP_V6_SRC: u16 = 3;
const PROTO_NUM: u16 = 1;
const PROTO_SRC_PORT: u16 = 2;

/// The IP protocol numbers the policy's services name: TCP and UDP, whose
/// connections have ports, and ICMP for each family.
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;
pub const ICMPV6: u8 = 58;

/// An open connection, as the firewall policy's rules match it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connection {
    /// The address that opened it.
    pub from: IpAddr,
    /// The address it goes to, after any port forward.
    pub to: IpAddr,
    /// The IP protocol number.
    pub protocol: u8,
    /// The port it goes to, for TCP and UDP.
    pub port: Option<u16>,
}

/// An entry of the kernel's table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry<'a> {
    connection: Connection,
    /// What names the entry to the kernel, each as the kernel wrote it: its
    /// addresses, protocol and ports, its ID and its zone.
    tuple: &'a [u8],
    id: Option<&'a [u8]>,
    zone: Option<&'a [u8]>,
}

/// The request for the entries of both families.
fn list_request() -> Result<Vec<u8>, String> {
    netlink::request(
        (SUBSYS_CTNETLINK << 8) | MSG_GET,
        NLM_F_REQUEST | NLM_F_DUMP,
        1,
        AF_UNSPEC,
        0,
        &[],
    )
}

/// The request to delete `entry`, numbered `sequence`. The kernel deletes
/// every entry it has when a request names none, so the entry's addresses
/// always go with it.
fn delete_request(entry: &Entry, sequence: u32) -> Result<Vec<u8>, String> {
    let mut named = Vec::new();
    add_attribute(&mut named, TUPLE_ORIG | NLA_F_NESTED, entry.tuple)?;
    if let Some(id) = entry.id {
        add_attribute(&mut named, ID, id)?;
    }
    if let Some(zone) = entry.zone {
        add_attribute(&mut named, ZONE, zone)?;
    }
    let family = match entry.connection.from {
        IpAddr::V4(_) => AF_INET,
        IpAddr::V6(_) => AF_INET6,
    };
    netlink::request(
        (SUBSYS_CTNETLINK << 8) | MSG_DELETE,
        NLM_F_REQUEST | NLM_F_ACK,
        sequence,
        family,
        0,
        &named,
    )
}

/// The entry in the netlink message `message`; none in a message of another
/// type.
fn entry(message: &[u8]) -> Result<Option<Entry<'_>>, String> {
    if netlink::kind(message)? != (SUBSYS_CTNETLINK << 8) | MSG_NEW {
        return Ok(None);
    }
    let [sent, replies, id, zone] =
        attributes(netlink::body(message)?, [TUPLE_ORIG, TUPLE_REPLY, ID, ZONE])?;
    let (Some(tuple), Some(replies)) = (sent, replies) else {
        return Err("the kernel listed a connection without its addresses".to_owned());
    };
    let (from, protocol, _port) = source(tuple)?;
    let (to, _protocol, port) = source(replies)?;
    Ok(Some(Entry {
        connection: Connection {
            from,
            to,
            protocol,
            port: port.filter(|_| matches!(protocol, TCP | UDP)),
        },
        tuple,
        id,
        zone,
    }))
}

/// Where the packets of one direction of a connection come from: the
/// address, the IP protocol number, and the port of a protocol with ports.
fn source(tuple: &[u8]) -> Result<(IpAddr, u8, Option<u16>), String> {
    let [Some(addresses), Some(protocol)] = attributes(tuple, [TUPLE_IP, TUPLE_PROTO])? else {
        return Err("the kernel listed a connection without its addresses".to_owned());
    };
    let address = match attributes(addresses, [IP_V4_SRC, IP_V6_SRC])? {
        [Some(v4), _] => IpAddr::V4(Ipv4Addr::from(take::<4>(v4, 0)?)),
        [None, Some(v6)] => IpAddr::V6(Ipv6Addr::from(take::<16>(v6, 0)?)),
        [None, None] => {
            return Err("the kernel listed a connection without its source".to_owned());
        }
    };
    let [Some(number), port] = attributes(protocol, [PROTO_NUM, PROTO_SRC_PORT])? else {
        return Err("the kernel listed a connection without its protocol".to_owned());
    };
    let port = match port {
        Some(port) => Some(u16::from_be_bytes(take(port, 0)?)),
        None => None,
    };
    Ok((address, take::<1>(number, 0)?[0], port))
}

/// Ends each open connection `over` names a rule for; how many it ended, by
/// rule. A connection that closed in the meantime is not counted, and one
/// the kernel does not end is an error once the others are ended.
#[cfg(target_os = "linux")]
pub fn end(over: &dyn Fn(&Connection) -> Option<u64>) -> Result<BTreeMap<u64, u64>, String> {
    use nix::errno::Errno;

    use crate::netlink::{NLMSG_DONE, NLMSG_ERROR, Socket};

    let unread = |error: Errno| format!("the open connections could not be read: {error}");
    let socket = Socket::open()?;
    let mut buffer = vec![0u8; 1 << 16];
    let mut requests = Vec::new();
    socket.send(&list_request()?).map_err(unread)?;
    'listing: loop {
        let length = socket.reply(&mut buffer).map_err(unread)?;
        for message in netlink::messages(&buffer[..length])? {
            if matches!(netlink::kind(message)?, NLMSG_DONE | NLMSG_ERROR) {
                match netlink::error_number(message)? {
                    0 => break 'listing,
                    code => return Err(unread(Errno::from_raw(code))),
                }
            }
            if let Some(entry) = entry(message)?
                && let Some(rule) = over(&entry.connection)
            {
                requests.push((rule, delete_request(&entry, 2)?));
            }
        }
    }
    let mut ended = BTreeMap::new();
    let mut failures = Vec::new();
    for (rule, request) in &requests {
        match delete(&socket, request, &mut buffer) {
            Ok(true) => *ended.entry(*rule).or_insert(0) += 1,
            Ok(false) => {}
            Err(error) => failures.push(error),
        }
    }
    match failures.first() {
        None => Ok(ended),
        Some(error) => Err(format!(
            "{} of {} open connections could not be ended: {error}",
            failures.len(),
            requests.len()
        )),
    }
}

/// Sends `request`, which deletes an entry, over `socket`, with `buffer` for
/// the reply; whether the kernel deleted the entry, which it cannot once the
/// connection has closed.
#[cfg(target_os = "linux")]
fn delete(socket: &netlink::Socket, request: &[u8], buffer: &mut [u8]) -> Result<bool, String> {
    use nix::errno::Errno;

    socket.send(request).map_err(|error| error.to_string())?;
    let length = socket.reply(buffer).map_err(|error| error.to_string())?;
    match netlink::error_number(&buffer[..length])? {
        0 => Ok(true),
        code => match Errno::from_raw(code) {
            Errno::ENOENT => Ok(false),
            error => Err(error.to_string()),
        },
    }
}

/// Only Linux has the table this reads.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn end(_over: &dyn Fn(&Connection) -> Option<u64>) -> Result<BTreeMap<u64, u64>, String> {
    Err("open connections can be ended on Linux only".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One direction of a connection as the kernel writes it: from `from`
    /// and `port` to `to` and `to_port`.
    fn tuple(protocol: u8, from: (&str, u16), to: (&str, u16)) -> Vec<u8> {
        let mut addresses = Vec::new();
        for (address, v4, v6) in [(from.0, IP_V4_SRC, IP_V6_SRC), (to.0, 2, 4)] {
            match address.parse().unwrap() {
                IpAddr::V4(address) => {
                    add_attribute(&mut addresses, v4, &address.octets()).unwrap();
                }
                IpAddr::V6(address) => {
                    add_attribute(&mut addresses, v6, &address.octets()).unwrap();
                }
            }
        }
        let mut ports = Vec::new();
        add_attribute(&mut ports, PROTO_NUM, &[protocol]).unwrap();
        if matches!(protocol, TCP | UDP) {
            add_attribute(&mut ports, PROTO_SRC_PORT, &from.1.to_be_bytes()).unwrap();
            add_attribute(&mut ports, 3, &to.1.to_be_bytes()).unwrap();
        } else {
            add_attribute(&mut ports, 4, &[0, 9]).unwrap();
        }
        let mut tuple = Vec::new();
        add_attribute(&mut tuple, TUPLE_IP | NLA_F_NESTED, &addresses).unwrap();
        add_attribute(&mut tuple, TUPLE_PROTO | NLA_F_NESTED, &ports).unwrap();
        tuple
    }

    /// The message that lists the connection sent as `sent`, with replies as
    /// `replies`, its ID and, when it has one, its zone, among the other
    /// attributes the kernel writes.
    fn listed(sent: &[u8], replies: &[u8], zone: Option<u16>) -> Vec<u8> {
        let mut body = Vec::new();
        add_attribute(&mut body, TUPLE_ORIG | NLA_F_NESTED, sent).unwrap();
        add_attribute(&mut body, TUPLE_REPLY | NLA_F_NESTED, replies).unwrap();
        if let Some(zone) = zone {
            add_attribute(&mut body, ZONE, &zone.to_be_bytes()).unwrap();
        }
        add_attribute(&mut body, 3, &0x18eu32.to_be_bytes()).unwrap();
        add_attribute(&mut body, 7, &431_999u32.to_be_bytes()).unwrap();
        add_attribute(&mut body, ID, &[1, 2, 3, 4]).unwrap();
        netlink::request((SUBSYS_CTNETLINK << 8) | MSG_NEW, 2, 1, AF_INET, 0, &body).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_connection_goes_to_where_its_replies_come_from() {
        let sent = tuple(TCP, ("10.89.78.20", 51000), ("192.0.2.7", 8443));
        let replies = tuple(TCP, ("10.0.0.5", 443), ("172.17.0.2", 51000));
        let message = listed(&sent, &replies, None);
        let entry = entry(&message).unwrap().unwrap();
        assert_eq!(
            entry.connection,
            Connection {
                from: ip("10.89.78.20"),
                to: ip("10.0.0.5"),
                protocol: TCP,
                port: Some(443),
            }
        );
        assert_eq!(
            (entry.id, entry.zone),
            (Some([1, 2, 3, 4].as_slice()), None)
        );
    }

    #[test]
    fn an_icmp_entry_has_no_port_and_other_messages_are_no_entry() {
        let sent = tuple(58, ("fd3e::3", 0), ("fd00:2::9", 0));
        let replies = tuple(58, ("fd00:2::9", 0), ("fd3e::3", 0));
        let message = listed(&sent, &replies, Some(5));
        let read = entry(&message).unwrap().unwrap();
        assert_eq!(
            read.connection,
            Connection {
                from: ip("fd3e::3"),
                to: ip("fd00:2::9"),
                protocol: 58,
                port: None,
            }
        );
        assert_eq!(read.zone, Some([0, 5].as_slice()));
        let done = netlink::request(netlink::NLMSG_DONE, 2, 1, 0, 0, &[]).unwrap();
        assert_eq!(entry(&done), Ok(None));
        let bare = netlink::request((SUBSYS_CTNETLINK << 8) | MSG_NEW, 2, 1, 0, 0, &[]).unwrap();
        assert!(entry(&bare).unwrap_err().contains("without its addresses"));
    }

    #[test]
    fn a_request_to_delete_always_names_its_entry() {
        for (sent, replies, zone, family) in [
            (
                tuple(UDP, ("10.89.78.20", 51000), ("10.0.0.5", 53)),
                tuple(UDP, ("10.0.0.5", 53), ("10.89.78.20", 51000)),
                Some(3u16),
                AF_INET,
            ),
            (
                tuple(TCP, ("fd3e::3", 51000), ("fd00:2::9", 22)),
                tuple(TCP, ("fd00:2::9", 22), ("fd3e::3", 51000)),
                None,
                AF_INET6,
            ),
        ] {
            let message = listed(&sent, &replies, zone);
            let request = delete_request(&entry(&message).unwrap().unwrap(), 9).unwrap();
            assert_eq!(netlink::kind(&request), Ok(0x0102));
            assert_eq!(
                take::<2>(&request, 6),
                Ok((NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes())
            );
            assert_eq!(request[netlink::HEADER], family);
            let named = attributes(
                netlink::body(&request).unwrap(),
                [TUPLE_ORIG, TUPLE_REPLY, ID, ZONE],
            )
            .unwrap();
            assert_eq!(
                named,
                [
                    Some(sent.as_slice()),
                    None,
                    Some(&[1, 2, 3, 4]),
                    zone.map(u16::to_be_bytes).as_ref().map(<[u8; 2]>::as_slice),
                ]
            );
        }
    }

    #[test]
    fn the_list_is_of_every_entry_of_both_families() {
        let request = list_request().unwrap();
        assert_eq!(netlink::kind(&request), Ok(0x0101));
        assert_eq!(
            take::<2>(&request, 6),
            Ok((NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes())
        );
        assert_eq!(request[netlink::HEADER], AF_UNSPEC);
        assert_eq!(netlink::body(&request), Ok([].as_slice()));
    }
}
