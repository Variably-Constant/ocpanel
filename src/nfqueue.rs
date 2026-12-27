//! The queue in which the firewall has DNS replies to VPN clients wait until
//! ocpanel has read them, over netlink: `domains::nft_replies` sends them
//! there. Each waits until it is let through, and passes unread while no
//! program reads the queue or the queue is full.

use crate::netlink::{
    self, AF_UNSPEC, NLM_F_ACK, NLM_F_REQUEST, NLMSG_ERROR, add_attribute, attributes, take,
};

/// The queue's number, which no other program on the host may use.
pub const QUEUE: u16 = 53;

/// nfnetlink's subsystem for queues, and its message types.
const SUBSYS_QUEUE: u16 = 3;
const MSG_PACKET: u16 = 0;
const MSG_VERDICT: u16 = 1;
const MSG_CONFIG: u16 = 2;

/// A queue's configuration attributes, the command that takes it, and the
/// mode that copies whole packets.
const CFG_CMD: u16 = 1;
const CFG_PARAMS: u16 = 2;
const CFG_MASK: u16 = 4;
const CFG_FLAGS: u16 = 5;
const CMD_BIND: u8 = 1;
const COPY_PACKET: u8 = 2;

/// The bytes of each packet the kernel copies: all of it.
const COPY_RANGE: u32 = 0xffff;

/// The flag that lets packets pass which the queue has no room for, and the
/// one that leaves the TCP segments the kernel joined as they are.
const FAIL_OPEN: u32 = 1;
const JOINED: u32 = 1 << 2;

/// A waiting packet's attributes: its header, which has its number, and its
/// bytes; and the attribute of a verdict on it.
const ATTR_HEADER: u16 = 1;
const ATTR_VERDICT: u16 = 2;
const ATTR_PAYLOAD: u16 = 10;

/// The verdict that lets a packet through.
const ACCEPT: u32 = 1;

/// What one netlink message from the queue's socket says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Message<'a> {
    /// A packet waits, under the number `id`.
    Waits { id: u32, packet: &'a [u8] },
    /// The kernel accepted a request.
    Accepted,
    /// The kernel refused a request, with the error number it gave.
    Refused(i32),
    /// A message of another kind.
    Other,
}

/// What the netlink message `message`, header included, says.
pub fn read(message: &[u8]) -> Result<Message<'_>, String> {
    let kind = netlink::kind(message)?;
    if kind == NLMSG_ERROR {
        return match netlink::error_number(message)? {
            0 => Ok(Message::Accepted),
            code => Ok(Message::Refused(code)),
        };
    }
    if kind != (SUBSYS_QUEUE << 8) | MSG_PACKET {
        return Ok(Message::Other);
    }
    let [header, payload] = attributes(netlink::body(message)?, [ATTR_HEADER, ATTR_PAYLOAD])?;
    let header = header.ok_or("a waiting packet has no number")?;
    Ok(Message::Waits {
        id: u32::from_be_bytes(take(header, 0)?),
        packet: payload.ok_or("a waiting packet has no bytes")?,
    })
}

/// A request that configures the queue, numbered `sequence`, with
/// `attributes`.
fn config(sequence: u32, attributes: &[u8]) -> Result<Vec<u8>, String> {
    netlink::request(
        (SUBSYS_QUEUE << 8) | MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        sequence,
        AF_UNSPEC,
        QUEUE,
        attributes,
    )
}

/// The requests that take the queue for this socket, set its flags, and have
/// the kernel copy each packet whole.
pub fn requests() -> Result<[Vec<u8>; 3], String> {
    let mut bind = Vec::new();
    add_attribute(&mut bind, CFG_CMD, &[CMD_BIND, 0, 0, 0])?;
    let mut flags = Vec::new();
    for kind in [CFG_FLAGS, CFG_MASK] {
        add_attribute(&mut flags, kind, &(FAIL_OPEN | JOINED).to_be_bytes())?;
    }
    let mut params = Vec::new();
    let mut whole = COPY_RANGE.to_be_bytes().to_vec();
    whole.push(COPY_PACKET);
    add_attribute(&mut params, CFG_PARAMS, &whole)?;
    Ok([config(1, &bind)?, config(2, &flags)?, config(3, &params)?])
}

/// The message that lets the packet numbered `id` through.
pub fn verdict(id: u32) -> Result<Vec<u8>, String> {
    let mut attribute = Vec::new();
    let value = [ACCEPT.to_be_bytes(), id.to_be_bytes()].concat();
    add_attribute(&mut attribute, ATTR_VERDICT, &value)?;
    netlink::request(
        (SUBSYS_QUEUE << 8) | MSG_VERDICT,
        NLM_F_REQUEST,
        0,
        AF_UNSPEC,
        QUEUE,
        &attribute,
    )
}

/// The queue, taken for this process until it is dropped. One thread reads
/// it, and any may let a packet through.
#[cfg(target_os = "linux")]
pub struct Queue {
    socket: netlink::Socket,
}

#[cfg(target_os = "linux")]
impl Queue {
    pub fn open() -> Result<Queue, String> {
        let queue = Queue {
            socket: netlink::Socket::open()?,
        };
        let mut buffer = vec![0u8; 1 << 17];
        for request in requests()? {
            queue.socket.send(&request).map_err(|error| {
                format!("the request for the packet queue {QUEUE} could not be sent: {error}")
            })?;
            let length = queue.socket.reply(&mut buffer).map_err(|error| {
                format!("the kernel did not confirm the packet queue {QUEUE}: {error}")
            })?;
            queue.take_each(&buffer[..length], |id, _packet| queue.let_through(id))?;
        }
        Ok(queue)
    }

    /// Lets the packet numbered `id` through.
    pub fn let_through(&self, id: u32) -> Result<(), String> {
        self.socket
            .send(&verdict(id)?)
            .map_err(|error| format!("a waiting packet could not be let through: {error}"))
    }

    /// Reads the queue until its socket fails or `found` does, passing
    /// `found` each waiting packet with its number.
    pub fn read_each(
        &self,
        mut found: impl FnMut(u32, &[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut buffer = vec![0u8; 1 << 17];
        loop {
            match self.socket.wait(&mut buffer) {
                Ok(length) => self.take_each(&buffer[..length], &mut found)?,
                // The packets the socket had no room for passed unread.
                Err(nix::errno::Errno::ENOBUFS) => {}
                Err(error) => {
                    return Err(format!(
                        "the packet queue {QUEUE} could not be read: {error}"
                    ));
                }
            }
        }
    }

    /// Passes `found` each waiting packet in `buffer`; an error for a
    /// request the kernel refused.
    fn take_each(
        &self,
        buffer: &[u8],
        mut found: impl FnMut(u32, &[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        for message in netlink::messages(buffer)? {
            match read(message)? {
                Message::Waits { id, packet } => found(id, packet)?,
                Message::Refused(code) => {
                    return Err(format!(
                        "the kernel refused the packet queue {QUEUE}: {}",
                        nix::errno::Errno::from_raw(code)
                    ));
                }
                Message::Accepted | Message::Other => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{HEADER, body};

    #[test]
    fn a_waiting_packet_has_its_number_and_its_bytes() {
        let mut attributes = Vec::new();
        add_attribute(&mut attributes, ATTR_HEADER, &[0, 0, 1, 2, 8, 0, 2]).unwrap();
        add_attribute(&mut attributes, 5, &[0, 0, 0, 3]).unwrap();
        add_attribute(&mut attributes, ATTR_PAYLOAD, b"packet").unwrap();
        let message = netlink::request(SUBSYS_QUEUE << 8, 0, 0, 2, QUEUE, &attributes).unwrap();
        assert_eq!(
            read(&message),
            Ok(Message::Waits {
                id: 258,
                packet: b"packet"
            })
        );
        let none = netlink::request(SUBSYS_QUEUE << 8, 0, 0, 2, QUEUE, &[]).unwrap();
        assert!(read(&none).is_err());
        let other = netlink::request(0x0400, 0, 0, 2, QUEUE, &attributes).unwrap();
        assert_eq!(read(&other), Ok(Message::Other));
    }

    #[test]
    fn a_refusal_has_the_kernels_error_number() {
        for (sent, said) in [(0i32, Message::Accepted), (-1, Message::Refused(1))] {
            let message = netlink::request(NLMSG_ERROR, 0, 1, 0, 0, &[]).unwrap();
            let reply = [&message[..HEADER], sent.to_ne_bytes().as_slice()].concat();
            assert_eq!(read(&reply), Ok(said));
        }
    }

    #[test]
    fn the_queue_is_taken_with_its_flags_and_whole_packets() {
        let [bind, flags, params] = requests().unwrap();
        for request in [&bind, &flags, &params] {
            assert_eq!(netlink::kind(request), Ok(0x0302));
            assert_eq!(request[HEADER..HEADER + 4], [0, 0, 0, 53]);
        }
        let of = |request: &[u8], kinds: [u16; 2]| -> [Option<Vec<u8>>; 2] {
            attributes(body(request).unwrap(), kinds)
                .unwrap()
                .map(|value| value.map(<[u8]>::to_vec))
        };
        assert_eq!(of(&bind, [1, 2]), [Some(vec![1, 0, 0, 0]), None]);
        assert_eq!(
            of(&flags, [4, 5]),
            [Some(vec![0, 0, 0, 5]), Some(vec![0, 0, 0, 5])]
        );
        assert_eq!(of(&params, [2, 1]), [Some(vec![0, 0, 255, 255, 2]), None]);
    }

    #[test]
    fn a_verdict_lets_one_packet_through() {
        let message = verdict(258).unwrap();
        assert_eq!(netlink::kind(&message), Ok(0x0301));
        let [value] = attributes(body(&message).unwrap(), [ATTR_VERDICT]).unwrap();
        assert_eq!(value, Some(&[0, 0, 0, 1, 0, 0, 1, 2][..]));
    }
}
