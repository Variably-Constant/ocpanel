//! DNS messages, as the firewall's domain names need them: the replies VPN
//! clients get, read for the name in the question and its addresses, and the
//! queries by which ocpanel looks up such a name itself.
//!
//! A reply is read from its question on: the aliases that lead from the
//! name in it, then the addresses of the name at their end. An alias has no
//! addresses of its own, so records that give it some are passed over, as
//! those of any other name are.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The length of a message's header.
const HEADER: usize = 12;

/// The record types with a name's addresses.
pub const A: u16 = 1;
pub const AAAA: u16 = 28;
/// The type of an alias, and the types that tell a browser how to connect,
/// which can have addresses in them.
const CNAME: u16 = 5;
const SVCB: u16 = 64;
const HTTPS: u16 = 65;
/// The type by which a query names the longest reply it takes.
const OPT: u16 = 41;

/// The class of the internet's records.
const INTERNET: u16 = 1;

/// The parameters of an HTTPS record that contain addresses.
const IPV4_HINT: u16 = 4;
const IPV6_HINT: u16 = 6;

/// The longest reply a query takes in one datagram: one that no network on
/// the way has to split.
pub const LONGEST: u16 = 1232;

/// The most bytes a name has in a message, its length bytes included.
const LONGEST_NAME: usize = 255;

/// What a reply has on the name in its question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub id: u16,
    /// The name in the question, in lower case, without a dot at its end;
    /// empty for one with other characters than a rule's name has.
    pub question: String,
    /// The record type in the question.
    pub kind: u16,
    /// Whether the server left records out, since they did not fit. None
    /// are read then.
    pub cut: bool,
    /// Whether the server has the name or knows that there is no such name,
    /// as against a server that failed or refused.
    pub settled: bool,
    /// The names the name in the question is an alias of, in their order.
    pub aliases: Vec<String>,
    /// The addresses of the last of those, or of the name in the question
    /// when it is no alias, each with the seconds it may be kept.
    pub addresses: Vec<(IpAddr, u32)>,
    /// The hosts an HTTPS record names in place of that name, for a browser
    /// to connect to.
    pub hosts: Vec<String>,
}

/// The `N` bytes of `message` at `at`.
fn bytes<const N: usize>(message: &[u8], at: usize) -> Result<[u8; N], String> {
    message
        .get(at..)
        .and_then(|rest| rest.first_chunk::<N>())
        .copied()
        .ok_or_else(|| {
            format!(
                "a DNS message of {} bytes ends before byte {}",
                message.len(),
                at + N
            )
        })
}

/// The number in the two bytes of `message` at `at`.
fn number(message: &[u8], at: usize) -> Result<u16, String> {
    Ok(u16::from_be_bytes(bytes(message, at)?))
}

/// Whether `label` has letters, digits, hyphens and underscores alone, as
/// the names that rules take have.
fn plain(label: &[u8]) -> bool {
    label
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// The name at `at` in `message`, in lower case, and where the bytes after
/// it start. A name with another character than letters, digits, hyphens
/// and underscores in a label has no text, since a dot inside a label would
/// make it read as another name. A pointer leads backward only, so no name
/// goes round in circles.
fn name(message: &[u8], at: usize) -> Result<(Option<String>, usize), String> {
    let mut text = String::new();
    let mut readable = true;
    let mut length = 1;
    let mut place = at;
    let mut earliest = at;
    // Where the bytes after the name start, once a pointer led away.
    let mut after = at;
    let mut pointed = false;
    loop {
        let [first] = bytes(message, place)?;
        match first >> 6 {
            0 if first == 0 => {
                let end = if pointed { after } else { place + 1 };
                return Ok((readable.then_some(text), end));
            }
            0 => {
                let next = place + 1 + usize::from(first);
                let label = message
                    .get(place + 1..next)
                    .ok_or_else(|| format!("the name at byte {at} runs past the message's end"))?;
                length += label.len() + 1;
                if length > LONGEST_NAME {
                    return Err(format!(
                        "the name at byte {at} is longer than a name can be"
                    ));
                }
                if !text.is_empty() {
                    text.push('.');
                }
                readable &= plain(label);
                text.extend(
                    label
                        .iter()
                        .map(|byte| char::from(byte.to_ascii_lowercase())),
                );
                place = next;
            }
            3 => {
                let target = usize::from(number(message, place)? & 0x3fff);
                if target >= earliest {
                    return Err(format!("the name at byte {at} points forward"));
                }
                if !pointed {
                    after = place + 2;
                    pointed = true;
                }
                earliest = target;
                place = target;
            }
            other => return Err(format!("the name at byte {at} has a label of kind {other}")),
        }
    }
}

/// The question of a message: its name, empty when it has other characters
/// than a rule's name, its type, and where what follows it starts.
fn question(message: &[u8]) -> Result<(String, u16, usize), String> {
    let count = number(message, 4)?;
    if count != 1 {
        return Err(format!("a DNS message has {count} questions"));
    }
    let (name, after) = name(message, HEADER)?;
    let class = number(message, after + 2)?;
    if class != INTERNET {
        return Err(format!("the question is about class {class}"));
    }
    Ok((
        name.into_iter().collect(),
        number(message, after)?,
        after + 4,
    ))
}

/// Whether `message` starts as a server's reply to a query for one name does,
/// and not as one to another request, such as a change of a zone.
pub fn is_reply(message: &[u8]) -> bool {
    message
        .get(..HEADER)
        .is_some_and(|header| header[2] & 0xf8 == 0x80 && header[4..6] == [0, 1])
}

/// A reply that starts in the bytes of a TCP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Streamed {
    Whole(Reply),
    /// The name in the question of one that may go on in later packets.
    Begun(String),
}

/// The replies that start in `segment`, what a DNS server sent in one packet
/// of a TCP connection; none in the later packets of a long reply. Such a
/// packet can look like the start of a reply all the same.
pub fn streamed(segment: &[u8]) -> Result<Vec<Streamed>, String> {
    // A server may send a message's length in a packet of its own.
    if is_reply(segment) {
        return Ok(vec![Streamed::Begun(question(segment)?.0)]);
    }
    let mut found = Vec::new();
    let mut rest = segment;
    while rest.get(2..).is_some_and(is_reply) {
        let end = 2 + usize::from(number(rest, 0)?);
        match rest.get(2..end) {
            Some(message) => {
                found.push(Streamed::Whole(read(message)?));
                rest = &rest[end..];
            }
            None => {
                found.push(Streamed::Begun(question(&rest[2..])?.0));
                break;
            }
        }
    }
    Ok(found)
}

/// Refuses a message that is a query, or no reply to one; the message's
/// flags.
fn check_reply(message: &[u8]) -> Result<u16, String> {
    let flags = number(message, 2)?;
    if flags & 0x8000 == 0 {
        return Err("the DNS message is a query".to_owned());
    }
    if flags & 0x7800 != 0 {
        return Err("the DNS message is no reply to a query for a name".to_owned());
    }
    Ok(flags)
}

/// The addresses of an HTTPS record's parameters, which start at `at` in
/// `data`.
fn hinted(data: &[u8], mut at: usize) -> Result<Vec<IpAddr>, String> {
    let mut found = Vec::new();
    while at < data.len() {
        let key = number(data, at)?;
        let length = usize::from(number(data, at + 2)?);
        let value = data
            .get(at + 4..at + 4 + length)
            .ok_or("an HTTPS record's parameter runs past its end")?;
        match key {
            IPV4_HINT => {
                for part in value.chunks(4) {
                    found.push(IpAddr::V4(Ipv4Addr::from(bytes::<4>(part, 0)?)));
                }
            }
            IPV6_HINT => {
                for part in value.chunks(16) {
                    found.push(IpAddr::V6(Ipv6Addr::from(bytes::<16>(part, 0)?)));
                }
            }
            _other => {}
        }
        at += 4 + length;
    }
    Ok(found)
}

/// The records of a reply that lead from the name in its question to
/// addresses.
#[derive(Default)]
struct Records {
    /// The names each alias stands for, with the seconds that may be kept.
    aliases: BTreeMap<String, Vec<(String, u32)>>,
    /// Each address: the name, the address, and its seconds.
    addresses: Vec<(String, IpAddr, u32)>,
    /// Each host an HTTPS record names for a name.
    hosts: Vec<(String, String)>,
}

impl Records {
    /// Reads the record at `at` in `message`; where the next one starts.
    fn read(&mut self, message: &[u8], at: usize) -> Result<usize, String> {
        let (owner, fields) = name(message, at)?;
        let kind = number(message, fields)?;
        let class = number(message, fields + 2)?;
        // A number with its first bit set stands for no time at all.
        let seconds = match u32::from_be_bytes(bytes(message, fields + 4)?) {
            seconds if seconds >> 31 == 0 => seconds,
            _negative => 0,
        };
        let start = fields + 10;
        let end = start + usize::from(number(message, fields + 8)?);
        let data = message
            .get(start..end)
            .ok_or("a DNS record runs past the message's end")?;
        let Some(owner) = owner.filter(|_owner| class == INTERNET) else {
            return Ok(end);
        };
        match kind {
            A => {
                let address = Ipv4Addr::from(bytes::<4>(data, 0)?);
                self.addresses.push((owner, IpAddr::V4(address), seconds));
            }
            AAAA => {
                let address = Ipv6Addr::from(bytes::<16>(data, 0)?);
                self.addresses.push((owner, IpAddr::V6(address), seconds));
            }
            CNAME => {
                if let (Some(target), _after) = name(message, start)? {
                    let targets = self.aliases.entry(owner).or_default();
                    targets.push((target, seconds));
                }
            }
            SVCB | HTTPS => {
                let (host, after) = name(message, start + 2)?;
                for address in hinted(data, after.saturating_sub(start))? {
                    self.addresses.push((owner.clone(), address, seconds));
                }
                if let Some(host) = host.filter(|host| !host.is_empty() && *host != owner) {
                    self.hosts.push((owner, host));
                }
            }
            _other => {}
        }
        Ok(end)
    }
}

/// Reads `message`, a server's reply to a query for one name.
pub fn read(message: &[u8]) -> Result<Reply, String> {
    let flags = check_reply(message)?;
    let (question, kind, mut at) = question(message)?;
    let mut reply = Reply {
        id: number(message, 0)?,
        question,
        kind,
        cut: flags & 0x0200 != 0,
        settled: matches!(flags & 0x000f, 0 | 3),
        aliases: Vec::new(),
        addresses: Vec::new(),
        hosts: Vec::new(),
    };
    if reply.cut || !reply.settled {
        return Ok(reply);
    }
    let mut records = Records::default();
    for _record in 0..number(message, 6)? {
        at = records.read(message, at)?;
    }
    let mut last = reply.question.clone();
    let mut passed = BTreeSet::from([last.clone()]);
    let mut seconds = u32::MAX;
    while let Some((target, lasts)) = records
        .aliases
        .remove(&last)
        .into_iter()
        .flatten()
        .find(|(target, _lasts)| !passed.contains(target))
    {
        seconds = seconds.min(lasts);
        passed.insert(target.clone());
        reply.aliases.push(target.clone());
        last = target;
    }
    reply.addresses = records
        .addresses
        .into_iter()
        .filter(|(name, _address, _lasts)| *name == last)
        .map(|(_name, address, lasts)| (address, lasts.min(seconds)))
        .collect();
    reply.hosts = records
        .hosts
        .into_iter()
        .filter(|(name, _host)| *name == last)
        .map(|(_name, host)| host)
        .collect();
    Ok(reply)
}

/// The query numbered `id` for the records of type `kind` that `name` has.
pub fn query(id: u16, name: &str, kind: u16) -> Result<Vec<u8>, String> {
    let mut message = id.to_be_bytes().to_vec();
    // A plain query that the server may pass on to others, with one question
    // and one record, the longest reply it takes.
    message.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name.split('.') {
        let length = u8::try_from(label.len())
            .map_err(|error| format!("a part of '{name}' is too long for DNS: {error}"))?;
        if !(1..=63).contains(&length) {
            return Err(format!("'{name}' is no name DNS can look up"));
        }
        message.push(length);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    if message.len() > HEADER + LONGEST_NAME {
        return Err(format!("'{name}' is longer than a name can be"));
    }
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&INTERNET.to_be_bytes());
    message.push(0);
    message.extend_from_slice(&OPT.to_be_bytes());
    message.extend_from_slice(&LONGEST.to_be_bytes());
    message.extend_from_slice(&[0; 6]);
    Ok(message)
}

/// What a DNS server sent in one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent<'a> {
    /// A whole message.
    Datagram(&'a [u8]),
    /// A part of a TCP connection's bytes.
    Segment(&'a [u8]),
}

/// A packet from a DNS server to a VPN client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    pub server: IpAddr,
    pub client: IpAddr,
    pub sent: Sent<'a>,
}

/// Reads the IP packet `packet`; none for one with neither a UDP datagram
/// nor bytes of a TCP connection right after its IP header.
pub fn sent(packet: &[u8]) -> Result<Option<Packet<'_>>, String> {
    let [first] = bytes(packet, 0)?;
    let ([protocol], server, client, start): ([u8; 1], IpAddr, IpAddr, usize) = match first >> 4 {
        4 => (
            bytes(packet, 9)?,
            Ipv4Addr::from(bytes::<4>(packet, 12)?).into(),
            Ipv4Addr::from(bytes::<4>(packet, 16)?).into(),
            usize::from(first & 0x0f) << 2,
        ),
        6 => (
            bytes(packet, 6)?,
            Ipv6Addr::from(bytes::<16>(packet, 8)?).into(),
            Ipv6Addr::from(bytes::<16>(packet, 24)?).into(),
            40,
        ),
        other => return Err(format!("a packet has IP version {other}")),
    };
    let after = |header: usize| {
        packet
            .get(start + header..)
            .ok_or("a packet ends inside its headers")
    };
    let sent = match protocol {
        17 => Sent::Datagram(after(8)?),
        6 => {
            let [offset] = bytes(packet, start + 12)?;
            Sent::Segment(after(usize::from(offset >> 4) << 2)?)
        }
        _other => return Ok(None),
    };
    Ok((sent != Sent::Segment(&[])).then_some(Packet {
        server,
        client,
        sent,
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A name as a message has it, whole.
    fn encoded(name: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for label in name.split('.').filter(|label| !label.is_empty()) {
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes
    }

    /// The record of `name` with `data`, of the type `kind`, good for
    /// `seconds`.
    fn record(name: &str, kind: u16, seconds: u32, data: &[u8]) -> Vec<u8> {
        let mut bytes = encoded(name);
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&INTERNET.to_be_bytes());
        bytes.extend_from_slice(&seconds.to_be_bytes());
        bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
        bytes.extend_from_slice(data);
        bytes
    }

    /// The record that gives `name` the address `address`.
    pub(crate) fn address(name: &str, seconds: u32, address: &str) -> Vec<u8> {
        match address.parse().unwrap() {
            IpAddr::V4(v4) => record(name, A, seconds, &v4.octets()),
            IpAddr::V6(v6) => record(name, AAAA, seconds, &v6.octets()),
        }
    }

    /// The record that makes `name` an alias of `target`.
    pub(crate) fn alias(name: &str, seconds: u32, target: &str) -> Vec<u8> {
        record(name, CNAME, seconds, &encoded(target))
    }

    /// A reply numbered `id` with `flags` to a query for `name`, with
    /// `records`.
    pub(crate) fn reply(
        id: u16,
        flags: u16,
        name: &str,
        kind: u16,
        records: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut message = id.to_be_bytes().to_vec();
        message.extend_from_slice(&flags.to_be_bytes());
        message.extend_from_slice(&[0, 1]);
        message.extend_from_slice(&(records.len() as u16).to_be_bytes());
        message.extend_from_slice(&[0; 4]);
        message.extend_from_slice(&encoded(name));
        message.extend_from_slice(&kind.to_be_bytes());
        message.extend_from_slice(&INTERNET.to_be_bytes());
        for record in records {
            message.extend_from_slice(record);
        }
        message
    }

    /// The flags of a reply that found the name.
    pub(crate) const FOUND: u16 = 0x8180;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_reply_gives_the_addresses_at_the_end_of_the_aliases() {
        let message = reply(
            7,
            FOUND,
            "Files.Example.com",
            A,
            &[
                alias("files.example.com", 300, "edge.cdn.example.net"),
                alias("edge.cdn.example.net", 60, "node-7.cdn.example.net"),
                address("node-7.cdn.example.net", 90, "203.0.113.5"),
                address("node-7.cdn.example.net", 20, "203.0.113.6"),
            ],
        );
        let read = read(&message).unwrap();
        assert_eq!((read.id, read.kind), (7, A));
        assert_eq!(read.question, "files.example.com");
        assert_eq!(
            read.aliases,
            ["edge.cdn.example.net", "node-7.cdn.example.net"]
        );
        assert_eq!(
            read.addresses,
            [(ip("203.0.113.5"), 60), (ip("203.0.113.6"), 20)]
        );
        assert!(read.settled && !read.cut && read.hosts.is_empty());
    }

    #[test]
    fn records_of_names_nobody_looked_up_are_passed_over() {
        let message = reply(
            1,
            FOUND,
            "evil.example.org",
            A,
            &[
                address("files.example.com", 300, "10.0.0.5"),
                alias("www.example.com", 300, "evil.example.org"),
                address("evil.example.org", 300, "198.51.100.9"),
            ],
        );
        let read = read(&message).unwrap();
        assert_eq!(read.addresses, [(ip("198.51.100.9"), 300)]);
        assert!(read.aliases.is_empty(), "{read:?}");
    }

    #[test]
    fn an_address_beside_an_alias_is_passed_over() {
        let message = reply(
            1,
            FOUND,
            "evil.example.org",
            A,
            &[
                address("evil.example.org", 300, "198.51.100.9"),
                alias("evil.example.org", 300, "files.example.com"),
                address("files.example.com", 300, "203.0.113.5"),
            ],
        );
        let read = read(&message).unwrap();
        assert_eq!(read.aliases, ["files.example.com"]);
        assert_eq!(read.addresses, [(ip("203.0.113.5"), 300)]);
    }

    #[test]
    fn a_long_way_of_aliases_is_followed_whatever_their_order() {
        let name = |number: usize| format!("n{number}.example.com");
        let mut records = vec![address(&name(1200), 300, "203.0.113.5")];
        for number in (0..1200).rev() {
            records.push(alias(&name(number), 300, &name(number + 1)));
        }
        let read = read(&reply(1, FOUND, &name(0), A, &records)).unwrap();
        assert_eq!(read.aliases.len(), 1200);
        assert_eq!(read.addresses, [(ip("203.0.113.5"), 300)]);
    }

    #[test]
    fn aliases_in_a_circle_end() {
        let message = reply(
            1,
            FOUND,
            "a.example.com",
            A,
            &[
                alias("a.example.com", 300, "b.example.com"),
                alias("b.example.com", 300, "a.example.com"),
            ],
        );
        assert_eq!(read(&message).unwrap().aliases, ["b.example.com"]);
    }

    #[test]
    fn compressed_names_are_read_and_a_pointer_never_leads_forward() {
        let mut message = reply(1, FOUND, "files.example.com", A, &[]);
        let end = message.len();
        message[7] = 1;
        message.extend_from_slice(&[0xc0, 12]);
        message.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 10, 0, 0, 5]);
        assert_eq!(read(&message).unwrap().addresses, [(ip("10.0.0.5"), 300)]);
        message[end + 1] = end as u8;
        assert!(read(&message).unwrap_err().contains("points forward"));
        message[end + 1] = 200;
        assert!(read(&message).is_err());
    }

    #[test]
    fn a_label_with_a_dot_in_it_is_no_other_name() {
        let mut message = reply(1, FOUND, "wikixexample.com", A, &[]);
        assert_eq!(read(&message).unwrap().question, "wikixexample.com");
        message[HEADER + 5] = b'.';
        assert_eq!(read(&message).unwrap().question, "");
        let hidden = reply(
            1,
            FOUND,
            "wiki.example.com",
            A,
            &[record("wiki.example.com", CNAME, 9, b"\x05a.b.c\x00")],
        );
        assert!(read(&hidden).unwrap().aliases.is_empty());
    }

    #[test]
    fn https_records_give_their_hints_and_the_host_they_name() {
        let hints = |host: &str| {
            let mut data = vec![0, 1];
            data.extend_from_slice(&encoded(host));
            data.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']);
            data.extend_from_slice(&[0, 4, 0, 8, 203, 0, 113, 5, 203, 0, 113, 6]);
            data.extend_from_slice(&[0, 6, 0, 16]);
            data.extend_from_slice(&"2001:db8::5".parse::<Ipv6Addr>().unwrap().octets());
            data
        };
        let of = |data: &[u8]| {
            read(&reply(
                1,
                FOUND,
                "shop.example.com",
                HTTPS,
                &[record("shop.example.com", HTTPS, 300, data)],
            ))
        };
        let own = of(&hints("")).unwrap();
        assert_eq!(
            own.addresses,
            [
                (ip("203.0.113.5"), 300),
                (ip("203.0.113.6"), 300),
                (ip("2001:db8::5"), 300)
            ]
        );
        assert!(own.hosts.is_empty());
        let other = of(&hints("shop.cdn.example.net")).unwrap();
        assert_eq!(other.hosts, ["shop.cdn.example.net"]);
        let mut short = hints("");
        short.truncate(short.len() - 3);
        assert!(of(&short).is_err());
    }

    #[test]
    fn cut_and_failed_replies_have_no_addresses() {
        let records = [address("files.example.com", 300, "10.0.0.5")];
        for (flags, cut, settled, addresses) in [
            (FOUND, false, true, 1),
            (0x8380, true, true, 0),
            (0x8182, false, false, 0),
            (0x8185, false, false, 0),
        ] {
            let read = read(&reply(1, flags, "files.example.com", A, &records)).unwrap();
            assert_eq!(
                (read.cut, read.settled, read.addresses.len()),
                (cut, settled, addresses),
                "{flags:x}"
            );
        }
        let gone = read(&reply(1, 0x8183, "files.example.com", A, &[])).unwrap();
        assert!(gone.settled && gone.addresses.is_empty());
        assert!(read(&reply(1, 0x0100, "files.example.com", A, &[])).is_err());
        assert!(read(&reply(1, 0xa800, "files.example.com", A, &[])).is_err());
    }

    #[test]
    fn a_time_with_its_first_bit_set_is_none() {
        let message = reply(
            1,
            FOUND,
            "files.example.com",
            AAAA,
            &[address("files.example.com", 0x8000_0001, "2001:db8::5")],
        );
        assert_eq!(read(&message).unwrap().addresses, [(ip("2001:db8::5"), 0)]);
    }

    #[test]
    fn a_message_that_ends_anywhere_early_is_refused() {
        let message = reply(
            1,
            FOUND,
            "files.example.com",
            A,
            &[
                alias("files.example.com", 300, "node.example.net"),
                address("node.example.net", 300, "203.0.113.5"),
            ],
        );
        assert!(read(&message).is_ok());
        for length in 0..message.len() {
            assert!(read(&message[..length]).is_err(), "{length} bytes");
        }
    }

    #[test]
    fn a_query_reads_back_as_its_question() {
        let message = query(0x1234, "files.example.com", AAAA).unwrap();
        assert_eq!(&message[..2], [0x12, 0x34]);
        assert_eq!(
            question(&message).unwrap(),
            ("files.example.com".to_owned(), AAAA, HEADER + 19 + 4)
        );
        assert!(read(&message).unwrap_err().contains("is a query"));
        for name in ["", "files..example.com", &"a".repeat(64), &"a".repeat(300)] {
            assert!(query(1, name, A).is_err(), "{name}");
        }
        let long = vec!["a".repeat(63); 4].join(".");
        assert!(query(1, &long, A).unwrap_err().contains("longer"));
    }

    /// An IPv4 packet from 192.0.2.53 with `protocol` and `payload`.
    pub(crate) fn ipv4(protocol: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, protocol, 0, 0];
        packet.extend_from_slice(&[192, 0, 2, 53, 192, 168, 255, 40]);
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn a_packet_gives_its_server_its_client_and_what_was_sent() {
        let from = |server: &str, client: &str, sent: Sent<'static>| {
            Some(Packet {
                server: ip(server),
                client: ip(client),
                sent,
            })
        };
        let datagram = [&[0, 53, 200, 0, 0, 0, 0, 0][..], b"message"].concat();
        let packet = ipv4(17, &datagram);
        assert_eq!(
            sent(&packet).unwrap(),
            from("192.0.2.53", "192.168.255.40", Sent::Datagram(b"message"))
        );
        let mut header = [0u8; 24];
        header[12] = 6 << 4;
        let stream = ipv4(6, &[&header[..], b"\x00\x07message"].concat());
        assert_eq!(
            sent(&stream).unwrap(),
            from(
                "192.0.2.53",
                "192.168.255.40",
                Sent::Segment(b"\x00\x07message")
            )
        );
        assert_eq!(sent(&ipv4(6, &header)).unwrap(), None);
        assert_eq!(sent(&ipv4(1, &header)).unwrap(), None);
        let mut v6 = vec![0x60, 0, 0, 0, 0, 0, 17, 64];
        for end in ["2001:db8::53", "fd00::40"] {
            v6.extend_from_slice(&end.parse::<Ipv6Addr>().unwrap().octets());
        }
        v6.extend_from_slice(&datagram);
        assert_eq!(
            sent(&v6).unwrap(),
            from("2001:db8::53", "fd00::40", Sent::Datagram(b"message"))
        );
        for short in [&[][..], &[0x45], &[0x50; 40], &packet[..25], &stream[..40]] {
            assert!(sent(short).is_err(), "{short:?}");
        }
    }

    /// `message` with its length before it, as a TCP connection has it.
    pub(crate) fn in_stream(message: &[u8]) -> Vec<u8> {
        [&(message.len() as u16).to_be_bytes()[..], message].concat()
    }

    #[test]
    fn a_segment_gives_each_reply_that_starts_in_it() {
        let message = |name: &str| reply(1, FOUND, name, A, &[address(name, 300, "10.0.0.5")]);
        let first = message("files.example.com");
        let second = message("wiki.example.com");
        let both = [in_stream(&first), in_stream(&second)].concat();
        let whole = |message: &[u8]| Streamed::Whole(read(message).unwrap());
        let begun = |name: &str| Streamed::Begun(name.to_owned());
        assert_eq!(streamed(&both).unwrap(), [whole(&first), whole(&second)]);
        let cut = both.len() - 8;
        assert_eq!(
            streamed(&both[..cut]).unwrap(),
            [whole(&first), begun("wiki.example.com")]
        );
        assert_eq!(streamed(&first).unwrap(), [begun("files.example.com")]);
        assert_eq!(
            streamed(&both[..2 + HEADER + 23]).unwrap(),
            [begun("files.example.com")]
        );
        assert!(streamed(&both[..30]).is_err());
        for none in [&[][..], &both[..2], &both[..13], &both[9..]] {
            assert!(streamed(none).unwrap().is_empty(), "{none:?}");
        }
    }

    #[test]
    fn only_a_reply_to_a_query_for_a_name_is_one() {
        let of = |flags: u16| is_reply(&reply(1, flags, "files.example.com", A, &[]));
        assert!(of(FOUND) && of(0x8183) && of(0x8380));
        assert!(!of(0x0100) && !of(0xa800));
        let message = reply(1, FOUND, "files.example.com", A, &[]);
        assert!(!is_reply(&message[..HEADER - 1]));
    }
}
