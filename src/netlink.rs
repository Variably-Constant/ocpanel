//! Netlink's messages, as the firewall's log, the table of tracked
//! connections, the neighbor table and the IPsec tunnels' interfaces use
//! them: their headers, their attributes, and the sockets on which they go
//! to the kernel and come back.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A netlink message header's length.
pub const HEADER: usize = 16;
/// The length of nfnetlink's header after it: family, version and resource
/// id.
const NFGEN: usize = 4;

/// Netlink's message types for an error or an acknowledgement, and for the
/// end of a table that took several messages.
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

/// The flag every request has, the one for a request the kernel
/// acknowledges, and the one for a request for a whole table.
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_DUMP: u16 = 0x300;

/// The flag in the type of an attribute whose value is attributes.
pub const NLA_F_NESTED: u16 = 0x8000;

/// The address families a request can be about, and the one that stands for
/// all of them.
pub const AF_UNSPEC: u8 = 0;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

/// The bits of an attribute's type that are not flags.
const ATTR_TYPE_MASK: u16 = 0x3fff;

/// `length` rounded up to netlink's four-byte alignment.
pub fn align(length: usize) -> usize {
    (length + 3) & !3
}

/// The `N` bytes of `data` at `at`.
pub fn take<const N: usize>(data: &[u8], at: usize) -> Result<[u8; N], String> {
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

/// The type of the netlink message `message`, header included.
pub fn kind(message: &[u8]) -> Result<u16, String> {
    Ok(u16::from_ne_bytes(take(message, 4)?))
}

/// The error number of `message`, an error, an acknowledgement or the end of
/// a table; 0 when nothing failed.
pub fn error_number(message: &[u8]) -> Result<i32, String> {
    Ok(i32::from_ne_bytes(take(message, HEADER)?).saturating_neg())
}

/// The attributes of the nfnetlink message `message`, after its headers.
pub fn body(message: &[u8]) -> Result<&[u8], String> {
    message.get(HEADER + NFGEN..).ok_or_else(|| {
        format!(
            "a netfilter message of {} bytes ends in its headers",
            message.len()
        )
    })
}

/// The values of the attributes of the types `wanted` in `data`, in that
/// order; none for a type that is not there.
pub fn attributes<const N: usize>(
    data: &[u8],
    wanted: [u16; N],
) -> Result<[Option<&[u8]>; N], String> {
    let mut found = [None; N];
    let mut at = 0;
    while at + 4 <= data.len() {
        let length = usize::from(u16::from_ne_bytes(take(data, at)?));
        let kind = u16::from_ne_bytes(take(data, at + 2)?) & ATTR_TYPE_MASK;
        if length < 4 || at + length > data.len() {
            return Err(format!(
                "a netlink attribute says it has {length} bytes, past the end of its message"
            ));
        }
        for (place, wanted) in found.iter_mut().zip(wanted) {
            if wanted == kind {
                *place = Some(&data[at + 4..at + length]);
            }
        }
        at += align(length);
    }
    Ok(found)
}

/// The address `value` contains in `family`; none for another family or size.
pub fn address(family: u8, value: &[u8]) -> Option<IpAddr> {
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

/// Adds an attribute of type `kind`, flags included, with the value `value`
/// to `attributes`.
pub fn add_attribute(attributes: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<(), String> {
    let length = u16::try_from(4 + value.len())
        .map_err(|error| format!("a netlink attribute is too long: {error}"))?;
    attributes.extend_from_slice(&length.to_ne_bytes());
    attributes.extend_from_slice(&kind.to_ne_bytes());
    attributes.extend_from_slice(value);
    attributes.resize(align(attributes.len()), 0);
    Ok(())
}

/// The nfnetlink request of type `kind` with `flags` that is numbered
/// `sequence`, is about `family` and `resource`, and has `attributes`.
pub fn request(
    kind: u16,
    flags: u16,
    sequence: u32,
    family: u8,
    resource: u16,
    attributes: &[u8],
) -> Result<Vec<u8>, String> {
    let [high, low] = resource.to_be_bytes();
    message(kind, flags, sequence, &[family, 0, high, low], attributes)
}

/// The netlink message of type `kind` with `flags` that is numbered
/// `sequence` and has `header`, the header of its own kind of messages, and
/// `attributes`.
pub fn message(
    kind: u16,
    flags: u16,
    sequence: u32,
    header: &[u8],
    attributes: &[u8],
) -> Result<Vec<u8>, String> {
    let length = HEADER + header.len() + attributes.len();
    let written =
        u32::try_from(length).map_err(|error| format!("a netlink request is too long: {error}"))?;
    let mut message = Vec::with_capacity(length);
    message.extend_from_slice(&written.to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes());
    message.extend_from_slice(header);
    message.extend_from_slice(attributes);
    Ok(message)
}

/// A netlink socket to a part of the kernel.
#[cfg(target_os = "linux")]
pub struct Socket {
    socket: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
impl Socket {
    /// A socket to netfilter.
    pub fn open() -> Result<Socket, String> {
        Socket::to(
            nix::sys::socket::SockProtocol::NetlinkNetFilter,
            "netfilter",
        )
    }

    /// A socket to the interfaces, addresses and routes.
    pub fn open_route() -> Result<Socket, String> {
        Socket::to(nix::sys::socket::SockProtocol::NetlinkRoute, "route")
    }

    fn to(protocol: nix::sys::socket::SockProtocol, name: &str) -> Result<Socket, String> {
        use std::os::fd::AsRawFd;

        use nix::sys::socket::{AddressFamily, NetlinkAddr, SockFlag, SockType, bind, socket};

        let socket = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            protocol,
        )
        .map_err(|error| format!("a {name} netlink socket could not be opened: {error}"))?;
        bind(socket.as_raw_fd(), &NetlinkAddr::new(0, 0))
            .map_err(|error| format!("the {name} netlink socket could not be bound: {error}"))?;
        Ok(Socket { socket })
    }

    /// Sends `request` to the kernel, which acts on it and queues its reply
    /// before this returns.
    pub fn send(&self, request: &[u8]) -> nix::Result<()> {
        use std::os::fd::AsRawFd;

        use nix::sys::socket::{MsgFlags, NetlinkAddr, sendto};

        let kernel = NetlinkAddr::new(0, 0);
        sendto(self.socket.as_raw_fd(), request, &kernel, MsgFlags::empty())?;
        Ok(())
    }

    /// Reads the kernel's next messages into `buffer`, waiting until there
    /// are some; their length.
    pub fn wait(&self, buffer: &mut [u8]) -> nix::Result<usize> {
        self.receive(buffer, nix::sys::socket::MsgFlags::empty())
    }

    /// Reads the kernel's reply to the last request into `buffer`; its
    /// length. A reply that is not there is an error, since the kernel
    /// queues one before `send` returns.
    pub fn reply(&self, buffer: &mut [u8]) -> nix::Result<usize> {
        self.receive(buffer, nix::sys::socket::MsgFlags::MSG_DONTWAIT)
    }

    fn receive(&self, buffer: &mut [u8], flags: nix::sys::socket::MsgFlags) -> nix::Result<usize> {
        use std::os::fd::AsRawFd;

        loop {
            match nix::sys::socket::recv(self.socket.as_raw_fd(), buffer, flags) {
                Err(nix::errno::Errno::EINTR) => {}
                read => return read,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_reads_back_as_the_message_it_is() {
        let mut attributes_in = Vec::new();
        add_attribute(&mut attributes_in, 3, &[1, 2, 3, 4, 5]).unwrap();
        add_attribute(&mut attributes_in, 9 | NLA_F_NESTED, &[6; 8]).unwrap();
        assert_eq!(attributes_in.len(), 12 + 12);
        let message = request(
            0x0102,
            NLM_F_REQUEST | NLM_F_ACK,
            7,
            10,
            0x0304,
            &attributes_in,
        )
        .unwrap();
        assert_eq!(message.len(), HEADER + NFGEN + 24);
        assert_eq!(kind(&message), Ok(0x0102));
        assert_eq!(take::<2>(&message, 6), Ok(5u16.to_ne_bytes()));
        assert_eq!(take::<4>(&message, 8), Ok(7u32.to_ne_bytes()));
        assert_eq!(&message[HEADER..HEADER + NFGEN], &[10, 0, 3, 4]);
        assert_eq!(messages(&message).unwrap(), [message.as_slice()]);
        let found = attributes(body(&message).unwrap(), [9, 3, 4]).unwrap();
        assert_eq!(
            found,
            [Some([6; 8].as_slice()), Some(&[1, 2, 3, 4, 5]), None]
        );
    }

    #[test]
    fn a_buffer_splits_into_its_messages() {
        let mut attribute = Vec::new();
        add_attribute(&mut attribute, 1, &[7]).unwrap();
        let first = request(1, 0, 1, AF_INET, 0, &attribute).unwrap();
        let second = request(2, 0, 2, AF_INET6, 0, &[]).unwrap();
        let mut buffer = [first.as_slice(), &second].concat();
        assert_eq!(messages(&buffer).unwrap(), [first, second]);
        buffer.truncate(buffer.len() - 3);
        assert!(messages(&buffer).is_err());
    }

    #[test]
    fn messages_and_attributes_that_end_early_are_refused() {
        let message = request(1, 0, 1, 0, 0, &[]).unwrap();
        assert_eq!(body(&message), Ok([].as_slice()));
        assert!(body(&message[..HEADER]).is_err());
        assert!(messages(&message[..HEADER + 2]).is_err());
        assert!(take::<4>(&message, message.len() - 3).is_err());
        assert!(attributes(&[9, 0, 1, 0, 5, 5, 5, 5], [1]).is_err());
        assert!(attributes(&[3, 0, 1, 0], [1]).is_err());
        assert!(add_attribute(&mut Vec::new(), 1, &vec![0; 1 << 16]).is_err());
    }

    #[test]
    fn an_acknowledgement_has_no_error_number_and_a_refusal_the_kernels() {
        for (sent, number) in [(0i32, 0), (-2, 2), (i32::MIN, i32::MAX)] {
            let message = request(NLMSG_ERROR, 0, 1, 0, 0, &[]).unwrap();
            let reply = [&message[..HEADER], sent.to_ne_bytes().as_slice()].concat();
            assert_eq!(error_number(&reply), Ok(number), "{sent}");
        }
    }
}
