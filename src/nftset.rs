//! Adding addresses to a set of the nftables firewall with a message to the
//! kernel. A client's DNS reply waits while its addresses are added, and
//! this takes a small part of the time the nft program would.

use std::net::IpAddr;

use crate::firewall::TABLE;
use crate::netlink::{self, AF_UNSPEC, NLA_F_NESTED, NLM_F_ACK, NLM_F_REQUEST, add_attribute};

/// nfnetlink's subsystem for nftables, the messages that begin and end one
/// change to it, and the one that adds elements to a set.
const SUBSYS_NFTABLES: u16 = 10;
const BATCH_BEGIN: u16 = 0x10;
const BATCH_END: u16 = 0x11;
const NEW_ELEMENTS: u16 = 12;

/// The flag of a request that makes what is not there.
const NLM_F_CREATE: u16 = 0x400;

/// The family of a table for IPv4 and IPv6 together.
const FAMILY_INET: u8 = 1;

/// The attributes that name the table and the set and list the elements,
/// those of one element and its key, and that of the key's bytes.
const LIST_TABLE: u16 = 1;
const LIST_SET: u16 = 2;
const LIST_ELEMENTS: u16 = 3;
const ELEMENT: u16 = 1;
const ELEMENT_KEY: u16 = 1;
const KEY_VALUE: u16 = 1;

/// The addresses in one message, whose attributes fit their two-byte
/// lengths.
const IN_ONE_MESSAGE: usize = 1000;

/// The kernel's error number for a set or table that is not there.
#[cfg(target_os = "linux")]
const NOT_THERE: i32 = 2;

/// `text` as an attribute has it, with a zero byte at its end.
fn ended(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

/// The messages that add `addresses`, all of the family of `set`, to that
/// set of the firewall's table in one change, numbered from `sequence` on.
/// The kernel acknowledges each message that adds some.
pub fn request(set: &str, addresses: &[IpAddr], sequence: u32) -> Result<Vec<u8>, String> {
    let mut messages = netlink::request(
        BATCH_BEGIN,
        NLM_F_REQUEST,
        sequence,
        AF_UNSPEC,
        SUBSYS_NFTABLES,
        &[],
    )?;
    let mut number = sequence;
    for part in addresses.chunks(IN_ONE_MESSAGE) {
        let mut elements = Vec::new();
        for address in part {
            let mut value = Vec::new();
            match address {
                IpAddr::V4(v4) => add_attribute(&mut value, KEY_VALUE, &v4.octets())?,
                IpAddr::V6(v6) => add_attribute(&mut value, KEY_VALUE, &v6.octets())?,
            }
            let mut key = Vec::new();
            add_attribute(&mut key, ELEMENT_KEY | NLA_F_NESTED, &value)?;
            add_attribute(&mut elements, ELEMENT | NLA_F_NESTED, &key)?;
        }
        let mut attributes = Vec::new();
        add_attribute(&mut attributes, LIST_TABLE, &ended(TABLE))?;
        add_attribute(&mut attributes, LIST_SET, &ended(set))?;
        add_attribute(&mut attributes, LIST_ELEMENTS | NLA_F_NESTED, &elements)?;
        number = number.wrapping_add(1);
        messages.extend(netlink::request(
            (SUBSYS_NFTABLES << 8) | NEW_ELEMENTS,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK,
            number,
            FAMILY_INET,
            0,
            &attributes,
        )?);
    }
    messages.extend(netlink::request(
        BATCH_END,
        NLM_F_REQUEST,
        number.wrapping_add(1),
        AF_UNSPEC,
        SUBSYS_NFTABLES,
        &[],
    )?);
    Ok(messages)
}

/// The connection to the kernel that addresses are added over.
#[cfg(target_os = "linux")]
pub struct Adder {
    socket: netlink::Socket,
    sequence: u32,
}

#[cfg(target_os = "linux")]
impl Adder {
    pub fn open() -> Result<Adder, String> {
        Ok(Adder {
            socket: netlink::Socket::open()?,
            sequence: 1,
        })
    }

    /// Adds `addresses`, all of the family of `set`, to that set; whether
    /// the set is there. An address it has already is no error.
    pub fn add(&mut self, set: &str, addresses: &[IpAddr]) -> Result<bool, String> {
        use nix::errno::Errno;

        let request = request(set, addresses, self.sequence)?;
        self.sequence = self.sequence.wrapping_add(4096);
        self.socket.send(&request).map_err(|error| {
            format!("the addresses for the set {set} could not be sent to the kernel: {error}")
        })?;
        let mut buffer = vec![0u8; 1 << 15];
        let mut refused = None;
        loop {
            let length = match self.socket.reply(&mut buffer) {
                Ok(length) => length,
                Err(Errno::EAGAIN) => break,
                Err(error) => {
                    return Err(format!(
                        "the kernel's reply about the set {set} could not be read: {error}"
                    ));
                }
            };
            for message in netlink::messages(&buffer[..length])? {
                if netlink::kind(message)? != netlink::NLMSG_ERROR {
                    continue;
                }
                match netlink::error_number(message)? {
                    0 => {}
                    code => refused = refused.or(Some(code)),
                }
            }
        }
        match refused {
            None => Ok(true),
            Some(NOT_THERE) => Ok(false),
            Some(code) => Err(format!(
                "the kernel refused addresses for the set {set}: {}",
                Errno::from_raw(code)
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{HEADER, attributes, body, kind, messages};

    #[test]
    fn addresses_go_into_a_set_as_one_change() {
        let addresses: Vec<IpAddr> = ["203.0.113.5", "203.0.113.6"]
            .map(|text| text.parse().unwrap())
            .to_vec();
        let request = request("dom_7_d4", &addresses, 40).unwrap();
        let parts = messages(&request).unwrap();
        let kinds: Vec<u16> = parts.iter().map(|part| kind(part).unwrap()).collect();
        assert_eq!(kinds, [0x10, 0x0a0c, 0x11]);
        for end in [parts[0], parts[2]] {
            assert_eq!(&end[HEADER..], [0, 0, 0, 10]);
        }
        let add = parts[1];
        assert_eq!(&add[HEADER..HEADER + 4], [1, 0, 0, 0]);
        assert_eq!(add[6..8], 0x405u16.to_ne_bytes());
        assert_eq!(add[8..12], 41u32.to_ne_bytes());
        let [table, set, elements] = attributes(body(add).unwrap(), [1, 2, 3]).unwrap();
        assert_eq!(table, Some(&b"vpn_gateway\0"[..]));
        assert_eq!(set, Some(&b"dom_7_d4\0"[..]));
        let elements = elements.unwrap();
        let expected = |last: u8| {
            let mut element = Vec::new();
            element.extend_from_slice(&16u16.to_ne_bytes());
            element.extend_from_slice(&0x8001u16.to_ne_bytes());
            element.extend_from_slice(&12u16.to_ne_bytes());
            element.extend_from_slice(&0x8001u16.to_ne_bytes());
            element.extend_from_slice(&8u16.to_ne_bytes());
            element.extend_from_slice(&1u16.to_ne_bytes());
            element.extend_from_slice(&[203, 0, 113, last]);
            element
        };
        assert_eq!(elements, [expected(5), expected(6)].concat());
    }

    #[test]
    fn many_addresses_take_several_messages_of_one_change() {
        let addresses: Vec<IpAddr> = (0..2500u32)
            .map(|number| IpAddr::V4((0x0a00_0000 + number).into()))
            .collect();
        let request = request("dom_7_d4", &addresses, 1).unwrap();
        let parts = messages(&request).unwrap();
        assert_eq!(parts.len(), 5);
        let v6: Vec<IpAddr> = vec!["2001:db8::5".parse().unwrap(); IN_ONE_MESSAGE];
        assert!(super::request("dom_7_d6", &v6, 1).is_ok());
    }
}
