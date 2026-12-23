//! The firewall policy's log. A rule that logs its matches sends each one to
//! the NFLOG group `policy_firewall::LOG_GROUP` with the prefix
//! "pol <id> <allow|deny>"; the helper reads the group over netlink, and each
//! match becomes a Live events entry. Connections the policy allows log once,
//! since replies pass before the policy; denied packets log each time.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::events::What;

/// A netlink message header's length.
const HEADER: usize = 16;
/// nfnetlink's header after it: family, version and resource id.
const NFGEN: usize = 4;

/// nfnetlink's subsystem for NFLOG, and its message types.
const SUBSYS_ULOG: u16 = 4;
const MSG_PACKET: u16 = 0;
const MSG_CONFIG: u16 = 1;

/// Netlink's message type for an error or an acknowledgement.
const NLMSG_ERROR: u16 = 2;

/// The flags of a request the kernel acknowledges.
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;

/// NFLOG's configuration attributes, the command that binds a group, and the
/// mode that copies packets.
const CFG_CMD: u16 = 1;
const CFG_MODE: u16 = 2;
const CMD_BIND: u8 = 1;
const COPY_PACKET: u8 = 2;

/// The bytes of each logged packet the kernel copies: an IPv6 header and the
/// start of a TCP or UDP header fit.
const COPY_RANGE: u32 = 128;

/// NFLOG's packet attributes the log reads.
const ATTR_PAYLOAD: u16 = 9;
const ATTR_PREFIX: u16 = 10;

/// An attribute type's flag bits, which are not part of the type.
const ATTR_TYPE_MASK: u16 = 0x3fff;

/// A connection or packet a logging rule matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matched {
    pub rule: u64,
    pub allowed: bool,
    pub from: IpAddr,
    pub to: IpAddr,
    /// The IP protocol number.
    pub protocol: u8,
    /// The destination port, for TCP and UDP.
    pub port: Option<u16>,
}

impl Matched {
    /// The match as a Live events entry, before the helper names its user.
    pub fn what(&self) -> What {
        What::FirewallMatch {
            rule: self.rule,
            allowed: self.allowed,
            user: None,
            from: self.from.to_string(),
            to: self.to.to_string(),
            protocol: protocol_name(self.protocol),
            port: self.port,
        }
    }
}

/// An IP protocol as Live events names it: "TCP", "UDP", "ICMP", "ICMPv6",
/// or "protocol <number>".
pub fn protocol_name(protocol: u8) -> String {
    match protocol {
        1 => "ICMP".to_owned(),
        6 => "TCP".to_owned(),
        17 => "UDP".to_owned(),
        58 => "ICMPv6".to_owned(),
        other => format!("protocol {other}"),
    }
}

/// What one netlink message from the NFLOG socket says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// A logging rule's match.
    Matched(Matched),
    /// The kernel accepted a request.
    Accepted,
    /// The kernel refused a request, with the error number it gave.
    Refused(i32),
    /// Something the log does not read: another kind of message, or a
    /// packet another logger's prefix marks.
    Other,
}

/// `length` rounded up to netlink's four-byte alignment.
fn align(length: usize) -> usize {
    (length + 3) & !3
}

/// The `N` bytes of `data` at `at`.
fn take<const N: usize>(data: &[u8], at: usize) -> Result<[u8; N], String> {
    match data.get(at..at + N) {
        Some(slice) => <[u8; N]>::try_from(slice)
            .map_err(|error| format!("{N} bytes at {at} could not be read: {error}")),
        None => Err(format!(
            "a netlink message of {} bytes ends before byte {}",
            data.len(),
            at + N
        )),
    }
}

/// The netlink messages in `buffer`, each with its header.
pub fn messages(buffer: &[u8]) -> Result<Vec<&[u8]>, String> {
    let mut found = Vec::new();
    let mut at = 0;
    while at + HEADER <= buffer.len() {
        let length = u32::from_ne_bytes(take(buffer, at)?) as usize;
        if length < HEADER || at + length > buffer.len() {
            return Err(format!(
                "a netlink message says it has {length} bytes, but {} were read from where it starts",
                buffer.len() - at
            ));
        }
        found.push(&buffer[at..at + length]);
        at += align(length);
    }
    Ok(found)
}

/// What the netlink message `message`, header included, says.
pub fn read(message: &[u8]) -> Result<Message, String> {
    let kind = u16::from_ne_bytes(take(message, 4)?);
    if kind == NLMSG_ERROR {
        return match i32::from_ne_bytes(take(message, HEADER)?) {
            0 => Ok(Message::Accepted),
            code => Ok(Message::Refused(-code)),
        };
    }
    if kind != (SUBSYS_ULOG << 8) | MSG_PACKET {
        return Ok(Message::Other);
    }
    let mut prefix = None;
    let mut payload = None;
    let mut at = HEADER + NFGEN;
    while at + 4 <= message.len() {
        let length = usize::from(u16::from_ne_bytes(take(message, at)?));
        let attribute = u16::from_ne_bytes(take(message, at + 2)?) & ATTR_TYPE_MASK;
        if length < 4 || at + length > message.len() {
            return Err(format!(
                "an NFLOG attribute says it has {length} bytes, past the message's end"
            ));
        }
        let value = &message[at + 4..at + length];
        match attribute {
            ATTR_PREFIX => prefix = Some(value),
            ATTR_PAYLOAD => payload = Some(value),
            _ => {}
        }
        at += align(length);
    }
    let Some(prefix) = prefix else {
        return Ok(Message::Other);
    };
    let Some((rule, allowed)) = rule_of(prefix)? else {
        return Ok(Message::Other);
    };
    let payload = payload.ok_or_else(|| format!("rule {rule}'s log entry has no packet"))?;
    let (from, to, protocol, port) = packet(payload)?;
    Ok(Message::Matched(Matched {
        rule,
        allowed,
        from,
        to,
        protocol,
        port,
    }))
}

/// The rule and whether it allows, from a log prefix "pol <id> <allow|deny>"
/// as the kernel passes it, ending in a NUL; none for another prefix.
fn rule_of(prefix: &[u8]) -> Result<Option<(u64, bool)>, String> {
    let text = String::from_utf8_lossy(prefix);
    let text = text.trim_end_matches('\0').trim();
    let Some(rest) = text.strip_prefix("pol ") else {
        return Ok(None);
    };
    let (id, word) = rest
        .split_once(' ')
        .ok_or_else(|| format!("the log prefix '{text}' names no action"))?;
    let rule = id
        .parse()
        .map_err(|error| format!("the log prefix '{text}' names no rule: {error}"))?;
    match word {
        "allow" => Ok(Some((rule, true))),
        "deny" => Ok(Some((rule, false))),
        other => Err(format!(
            "the log prefix '{text}' names the action '{other}'"
        )),
    }
}

/// The source, destination, protocol and destination port of the IP packet
/// that `payload` starts with. A port is read for TCP and UDP only, and not
/// from an IPv4 fragment after the first.
fn packet(payload: &[u8]) -> Result<(IpAddr, IpAddr, u8, Option<u16>), String> {
    let first = payload
        .first()
        .ok_or_else(|| "a logged packet is empty".to_owned())?;
    let ports = |protocol: u8, at: usize| -> Result<Option<u16>, String> {
        match protocol {
            6 | 17 => Ok(Some(u16::from_be_bytes(take(payload, at + 2)?))),
            _ => Ok(None),
        }
    };
    match first >> 4 {
        4 => {
            let header = usize::from(first & 0x0f) << 2;
            if header < 20 {
                return Err(format!("an IPv4 header says it is {header} bytes long"));
            }
            let protocol = take::<1>(payload, 9)?[0];
            let from = Ipv4Addr::from(take::<4>(payload, 12)?);
            let to = Ipv4Addr::from(take::<4>(payload, 16)?);
            let offset = u16::from_be_bytes(take(payload, 6)?) & 0x1fff;
            let port = match offset {
                0 => ports(protocol, header)?,
                _ => None,
            };
            Ok((IpAddr::V4(from), IpAddr::V4(to), protocol, port))
        }
        6 => {
            let protocol = take::<1>(payload, 6)?[0];
            let from = Ipv6Addr::from(take::<16>(payload, 8)?);
            let to = Ipv6Addr::from(take::<16>(payload, 24)?);
            Ok((
                IpAddr::V6(from),
                IpAddr::V6(to),
                protocol,
                ports(protocol, 40)?,
            ))
        }
        other => Err(format!("a logged packet has IP version {other}")),
    }
}

/// A request that configures NFLOG's `group`, numbered `sequence`, with
/// one attribute of type `attribute` containing `value`.
fn config(sequence: u32, group: u16, attribute: u16, value: &[u8]) -> Result<Vec<u8>, String> {
    let attribute_length = u16::try_from(4 + value.len())
        .map_err(|error| format!("an NFLOG attribute is too long: {error}"))?;
    let mut body = vec![0, 0];
    body.extend_from_slice(&group.to_be_bytes());
    body.extend_from_slice(&attribute_length.to_ne_bytes());
    body.extend_from_slice(&attribute.to_ne_bytes());
    body.extend_from_slice(value);
    body.resize(align(body.len()), 0);
    let length = u32::try_from(HEADER + body.len())
        .map_err(|error| format!("an NFLOG request is too long: {error}"))?;
    let mut message = Vec::with_capacity(HEADER + body.len());
    message.extend_from_slice(&length.to_ne_bytes());
    message.extend_from_slice(&((SUBSYS_ULOG << 8) | MSG_CONFIG).to_ne_bytes());
    message.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes());
    message.extend_from_slice(&body);
    Ok(message)
}

/// The requests that bind `group` to this socket and have the kernel copy
/// each logged packet's headers.
pub fn requests(group: u16) -> Result<[Vec<u8>; 2], String> {
    let mut mode = COPY_RANGE.to_be_bytes().to_vec();
    mode.extend_from_slice(&[COPY_PACKET, 0]);
    Ok([
        config(1, group, CFG_CMD, &[CMD_BIND])?,
        config(2, group, CFG_MODE, &mode)?,
    ])
}

/// Reads NFLOG's `group` until the socket fails, handing `found` each match,
/// or why a message could not be read or matches were lost; the kernel
/// refusing the group ends it with the reason.
#[cfg(target_os = "linux")]
pub fn listen(group: u16, mut found: impl FnMut(Result<Matched, String>)) -> Result<(), String> {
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
        SockProtocol::NetlinkNetFilter,
    )
    .map_err(|error| format!("a netfilter netlink socket could not be opened: {error}"))?;
    let fd = socket.as_raw_fd();
    let kernel = NetlinkAddr::new(0, 0);
    bind(fd, &kernel)
        .map_err(|error| format!("the netfilter netlink socket could not be bound: {error}"))?;
    for request in requests(group)? {
        sendto(fd, &request, &kernel, MsgFlags::empty())
            .map_err(|error| format!("NFLOG group {group} could not be asked for: {error}"))?;
    }
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let length = match recv(fd, &mut buffer, MsgFlags::empty()) {
            Ok(length) => length,
            Err(Errno::EINTR) => continue,
            Err(Errno::ENOBUFS) => {
                found(Err(
                    "the kernel dropped logged matches the socket had no room for".to_owned(),
                ));
                continue;
            }
            Err(error) => return Err(format!("NFLOG group {group} could not be read: {error}")),
        };
        let messages = match messages(&buffer[..length]) {
            Ok(messages) => messages,
            Err(error) => {
                found(Err(error));
                continue;
            }
        };
        for message in messages {
            match read(message) {
                Ok(Message::Matched(matched)) => found(Ok(matched)),
                Ok(Message::Accepted | Message::Other) => {}
                Ok(Message::Refused(code)) => {
                    return Err(format!(
                        "the kernel refused NFLOG group {group}: {}",
                        Errno::from_raw(code)
                    ));
                }
                Err(error) => found(Err(error)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A netlink message of `kind` containing `body`.
    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(&((HEADER + body.len()) as u32).to_ne_bytes());
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&0u16.to_ne_bytes());
        message.extend_from_slice(&7u32.to_ne_bytes());
        message.extend_from_slice(&0u32.to_ne_bytes());
        message.extend_from_slice(body);
        message
    }

    /// An NFLOG packet message with `prefix` and `payload`, among other
    /// attributes the kernel sends.
    fn logged(prefix: &str, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 7];
        let mut attribute = |kind: u16, value: &[u8]| {
            body.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
            body.extend_from_slice(&kind.to_ne_bytes());
            body.extend_from_slice(value);
            body.resize(align(body.len()), 0);
        };
        attribute(1, &[0x08, 0x00, 3, 0]);
        attribute(4, &3u32.to_be_bytes());
        let mut prefix = prefix.as_bytes().to_vec();
        prefix.push(0);
        attribute(ATTR_PREFIX, &prefix);
        attribute(ATTR_PAYLOAD, payload);
        message((SUBSYS_ULOG << 8) | MSG_PACKET, &body)
    }

    fn ipv4(protocol: u8, from: [u8; 4], to: [u8; 4], port: u16) -> Vec<u8> {
        let mut packet = vec![0x45, 0, 0, 60, 0, 0, 0x40, 0, 64, protocol, 0, 0];
        packet.extend_from_slice(&from);
        packet.extend_from_slice(&to);
        packet.extend_from_slice(&51000u16.to_be_bytes());
        packet.extend_from_slice(&port.to_be_bytes());
        packet
    }

    /// The match `message` reports; any other reading fails the test with it.
    fn matched(message: &[u8]) -> Matched {
        match read(message) {
            Ok(Message::Matched(matched)) => matched,
            other => panic!("expected a match, read {other:?}"),
        }
    }

    #[test]
    fn a_logged_tcp_connection_names_its_rule_and_ends() {
        let packet = ipv4(6, [192, 168, 255, 3], [10, 88, 0, 1], 8181);
        assert_eq!(
            matched(&logged("pol 3 allow", &packet)),
            Matched {
                rule: 3,
                allowed: true,
                from: "192.168.255.3".parse().unwrap(),
                to: "10.88.0.1".parse().unwrap(),
                protocol: 6,
                port: Some(8181),
            }
        );
    }

    #[test]
    fn a_denied_ipv6_datagram_and_an_icmp_packet_are_read() {
        let mut packet = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        let from: Ipv6Addr = "fda9:4efe:7e3b:3a9d::2".parse().unwrap();
        let to: Ipv6Addr = "2001:db8::53".parse().unwrap();
        packet.extend_from_slice(&from.octets());
        packet.extend_from_slice(&to.octets());
        packet.extend_from_slice(&40000u16.to_be_bytes());
        packet.extend_from_slice(&53u16.to_be_bytes());
        let datagram = matched(&logged("pol 6 deny", &packet));
        assert_eq!((datagram.rule, datagram.allowed), (6, false));
        assert_eq!(datagram.to, IpAddr::V6(to));
        assert_eq!((datagram.protocol, datagram.port), (17, Some(53)));
        let ping = matched(&logged(
            "pol 4 allow",
            &ipv4(1, [192, 168, 255, 3], [10, 88, 0, 1], 0),
        ));
        assert_eq!(ping.port, None);
        assert_eq!(
            ping.what(),
            What::FirewallMatch {
                rule: 4,
                allowed: true,
                user: None,
                from: "192.168.255.3".to_owned(),
                to: "10.88.0.1".to_owned(),
                protocol: "ICMP".to_owned(),
                port: None,
            }
        );
    }

    #[test]
    fn a_later_fragment_has_no_port() {
        let mut packet = ipv4(17, [192, 168, 255, 3], [10, 88, 0, 1], 53);
        packet[6] = 0x00;
        packet[7] = 0x10;
        assert_eq!(matched(&logged("pol 4 allow", &packet)).port, None);
    }

    #[test]
    fn acknowledgements_refusals_and_other_messages_are_told_apart() {
        let ack = message(NLMSG_ERROR, &[0, 0, 0, 0]);
        assert_eq!(read(&ack), Ok(Message::Accepted));
        let refused = message(NLMSG_ERROR, &(-16i32).to_ne_bytes());
        assert_eq!(read(&refused), Ok(Message::Refused(16)));
        assert_eq!(read(&message(0x0201, &[0; 4])), Ok(Message::Other));
        let packet = ipv4(6, [192, 168, 255, 3], [10, 88, 0, 1], 22);
        assert_eq!(read(&logged("ulogd", &packet)), Ok(Message::Other));
        assert!(
            read(&logged("pol 3 maybe", &packet))
                .unwrap_err()
                .contains("'maybe'")
        );
        assert!(read(&logged("pol x allow", &packet)).is_err());
        assert!(read(&logged("pol 3 allow", &[0x45, 0])).is_err());
    }

    #[test]
    fn a_buffer_splits_into_its_messages() {
        let mut buffer = message(NLMSG_ERROR, &[0, 0, 0, 0]);
        buffer.extend(logged(
            "pol 3 allow",
            &ipv4(6, [192, 168, 255, 3], [10, 88, 0, 1], 22),
        ));
        let found = messages(&buffer).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(read(found[0]), Ok(Message::Accepted));
        assert_eq!(matched(found[1]).port, Some(22));
        let mut short = buffer.clone();
        short.truncate(buffer.len() - 3);
        assert!(messages(&short).is_err());
    }

    #[test]
    fn the_requests_bind_the_group_and_copy_the_headers() {
        let [bind, mode] = requests(7).unwrap();
        assert_eq!(bind.len(), 28);
        assert_eq!(u16::from_ne_bytes([bind[4], bind[5]]), 0x0401);
        assert_eq!(
            u16::from_ne_bytes([bind[6], bind[7]]),
            NLM_F_REQUEST | NLM_F_ACK
        );
        assert_eq!(&bind[16..20], &[0, 0, 0, 7]);
        assert_eq!(&bind[20..25], &[5, 0, 1, 0, CMD_BIND]);
        assert_eq!(mode.len(), 32);
        assert_eq!(&mode[24..30], &[0, 0, 0, 128, COPY_PACKET, 0]);
    }
}
