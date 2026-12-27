//! vici, the protocol of strongSwan's control socket: the messages, the
//! packets they travel in, and the requests and events on one connection.

use std::fmt;
use std::io::{Read, Write};

use zeroize::Zeroizing;

/// The elements a message consists of.
const SECTION_START: u8 = 1;
const SECTION_END: u8 = 2;
const KEY_VALUE: u8 = 3;
const LIST_START: u8 = 4;
const LIST_ITEM: u8 = 5;
const LIST_END: u8 = 6;

/// The kinds of packets: a request and its two replies, taking and leaving an
/// event with their two replies, and an event.
const REQUEST: u8 = 0;
const RESPONSE: u8 = 1;
const UNKNOWN_COMMAND: u8 = 2;
const REGISTER: u8 = 3;
const UNREGISTER: u8 = 4;
const CONFIRM: u8 = 5;
const UNKNOWN_EVENT: u8 = 6;
const EVENT: u8 = 7;

/// The longest packet strongSwan sends or reads, in bytes.
const MAX_PACKET: usize = 512 * 1024;

/// How many sections may be in one another; strongSwan's own messages have
/// fewer than half as many.
const MAX_DEPTH: usize = 12;

/// What an element of a section is. ocpanel sends certificates and keys as
/// PEM; strongSwan lists a gateway's certificate in its binary form, of which
/// a value has the parts that are text.
#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Text(Zeroizing<String>),
    List(Vec<Zeroizing<String>>),
    Section(Section),
}

/// A message, or a section of one: named values in their order.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Section {
    entries: Vec<(String, Value)>,
}

/// The names alone, since a value can be a key.
impl fmt::Debug for Section {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = self.entries.iter().map(|(name, _value)| name);
        formatter.debug_set().entries(names).finish()
    }
}

impl Section {
    pub fn new() -> Section {
        Section::default()
    }

    /// This section with the value `value` under `name`.
    pub fn with(mut self, name: &str, value: &str) -> Section {
        let value = Value::Text(Zeroizing::new(value.to_owned()));
        self.entries.push((name.to_owned(), value));
        self
    }

    /// This section with the list `items` under `name`.
    pub fn with_list<T: AsRef<str>>(
        mut self,
        name: &str,
        items: impl IntoIterator<Item = T>,
    ) -> Section {
        let items = items
            .into_iter()
            .map(|item| Zeroizing::new(item.as_ref().to_owned()))
            .collect();
        self.entries.push((name.to_owned(), Value::List(items)));
        self
    }

    /// This section with the section `inner` under `name`.
    pub fn with_section(mut self, name: &str, inner: Section) -> Section {
        self.entries.push((name.to_owned(), Value::Section(inner)));
        self
    }

    fn get(&self, name: &str) -> Option<&Value> {
        self.entries
            .iter()
            .find(|(known, _value)| known == name)
            .map(|(_name, value)| value)
    }

    /// The text under `name`.
    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Value::Text(text)) => Some(text.as_str()),
            Some(Value::List(_) | Value::Section(_)) | None => None,
        }
    }

    /// The number under `name`.
    pub fn number(&self, name: &str) -> Result<Option<u64>, String> {
        match self.text(name) {
            Some(text) => match text.parse() {
                Ok(number) => Ok(Some(number)),
                Err(error) => Err(format!("{name} is {text}, not a number: {error}")),
            },
            None => Ok(None),
        }
    }

    /// Whether the value under `name` is strongSwan's yes.
    pub fn is_yes(&self, name: &str) -> bool {
        self.text(name) == Some("yes")
    }

    /// The items of the list under `name`.
    pub fn items(&self, name: &str) -> Vec<&str> {
        match self.get(name) {
            Some(Value::List(items)) => items.iter().map(|item| item.as_str()).collect(),
            Some(Value::Text(_) | Value::Section(_)) | None => Vec::new(),
        }
    }

    /// The section under `name`.
    pub fn section(&self, name: &str) -> Option<&Section> {
        match self.get(name) {
            Some(Value::Section(inner)) => Some(inner),
            Some(Value::Text(_) | Value::List(_)) | None => None,
        }
    }

    /// The sections in this one, each with its name.
    pub fn sections(&self) -> impl Iterator<Item = (&str, &Section)> {
        self.entries.iter().filter_map(|(name, value)| match value {
            Value::Section(inner) => Some((name.as_str(), inner)),
            Value::Text(_) | Value::List(_) => None,
        })
    }

    /// The names in this section.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(name, _value)| name.as_str())
    }

    /// The section as a packet has it.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(1024));
        self.write(&mut bytes)?;
        Ok(bytes)
    }

    fn write(&self, bytes: &mut Vec<u8>) -> Result<(), String> {
        for (name, value) in &self.entries {
            match value {
                Value::Text(text) => {
                    bytes.push(KEY_VALUE);
                    add_name(bytes, name)?;
                    add_value(bytes, text)?;
                }
                Value::List(items) => {
                    bytes.push(LIST_START);
                    add_name(bytes, name)?;
                    for item in items {
                        bytes.push(LIST_ITEM);
                        add_value(bytes, item)?;
                    }
                    bytes.push(LIST_END);
                }
                Value::Section(inner) => {
                    bytes.push(SECTION_START);
                    add_name(bytes, name)?;
                    inner.write(bytes)?;
                    bytes.push(SECTION_END);
                }
            }
        }
        Ok(())
    }

    /// The message in `bytes`.
    #[cfg(test)]
    pub fn decode(bytes: &[u8]) -> Result<Section, String> {
        let mut reader = Reader { rest: bytes };
        reader.section(0)
    }
}

/// Adds `name` with its length, which one byte has.
fn add_name(bytes: &mut Vec<u8>, name: &str) -> Result<(), String> {
    let length = u8::try_from(name.len())
        .map_err(|error| format!("the name {name} is too long for strongSwan: {error}"))?;
    bytes.push(length);
    bytes.extend_from_slice(name.as_bytes());
    Ok(())
}

/// Adds `value` with its length, which two bytes have.
fn add_value(bytes: &mut Vec<u8>, value: &str) -> Result<(), String> {
    let length = u16::try_from(value.len()).map_err(|error| {
        format!(
            "a value of {} bytes is too long for strongSwan: {error}",
            value.len()
        )
    })?;
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

/// The part of a message that is still to be read.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        match self.rest.split_at_checked(length) {
            Some((taken, rest)) => {
                self.rest = rest;
                Ok(taken)
            }
            None => Err(format!(
                "a message ends {} bytes before the end of one of its elements",
                length - self.rest.len()
            )),
        }
    }

    fn byte(&mut self) -> Result<u8, String> {
        match self.take(1)? {
            [byte] => Ok(*byte),
            other => Err(format!("{} bytes were read in place of 1", other.len())),
        }
    }

    fn name(&mut self) -> Result<String, String> {
        let length = usize::from(self.byte()?);
        std::str::from_utf8(self.take(length)?)
            .map(str::to_owned)
            .map_err(|error| format!("a name in a message is not text: {error}"))
    }

    /// A value, with a replacement character for each part that is not text.
    fn value(&mut self) -> Result<Zeroizing<String>, String> {
        let high = usize::from(self.byte()?);
        let low = usize::from(self.byte()?);
        let bytes = self.take((high << 8) | low)?;
        Ok(Zeroizing::new(String::from_utf8_lossy(bytes).into_owned()))
    }

    /// The items up to the list's end.
    fn list(&mut self) -> Result<Vec<Zeroizing<String>>, String> {
        let mut items = Vec::new();
        loop {
            match self.byte()? {
                LIST_ITEM => items.push(self.value()?),
                LIST_END => return Ok(items),
                other => return Err(format!("a list has an element of the type {other}")),
            }
        }
    }

    /// The elements up to the section's end; the message itself, at `depth`
    /// 0, ends with its bytes.
    fn section(&mut self, depth: usize) -> Result<Section, String> {
        if depth > MAX_DEPTH {
            return Err(format!("a message has sections deeper than {MAX_DEPTH}"));
        }
        let mut section = Section::new();
        while !(depth == 0 && self.rest.is_empty()) {
            let kind = self.byte()?;
            if kind == SECTION_END && depth > 0 {
                break;
            }
            let entry = match kind {
                KEY_VALUE => (self.name()?, Value::Text(self.value()?)),
                LIST_START => (self.name()?, Value::List(self.list()?)),
                SECTION_START => (self.name()?, Value::Section(self.section(depth + 1)?)),
                other => {
                    return Err(format!("a section has an element of the type {other}"));
                }
            };
            section.entries.push(entry);
        }
        Ok(section)
    }
}

/// Why a request came to nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The connection is of no use any more: strongSwan ended, did not reply
    /// in time, or sent something that is not vici.
    Gone(String),
    /// strongSwan refused the request, for the reason it gave.
    Refused(String),
    /// This version of strongSwan has no such command or event.
    Unknown(String),
}

impl fmt::Display for Fault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Gone(why) => write!(formatter, "strongSwan does not respond: {why}"),
            Fault::Refused(why) => write!(formatter, "strongSwan refused it: {why}"),
            Fault::Unknown(name) => {
                write!(formatter, "this version of strongSwan does not know {name}")
            }
        }
    }
}

/// A packet strongSwan sent.
#[derive(Debug)]
enum Packet {
    Response(Section),
    UnknownCommand,
    Confirm,
    UnknownEvent,
    Event(String, Section),
}

impl Packet {
    fn read(bytes: &[u8]) -> Result<Packet, String> {
        let mut reader = Reader { rest: bytes };
        match reader.byte()? {
            RESPONSE => Ok(Packet::Response(reader.section(0)?)),
            UNKNOWN_COMMAND => Ok(Packet::UnknownCommand),
            CONFIRM => Ok(Packet::Confirm),
            UNKNOWN_EVENT => Ok(Packet::UnknownEvent),
            EVENT => Ok(Packet::Event(reader.name()?, reader.section(0)?)),
            other => Err(format!("it sent a packet of the type {other}")),
        }
    }
}

/// What a reply says: a refusal when its `success` is no.
fn outcome(reply: Section) -> Result<Section, Fault> {
    if reply.text("success") != Some("no") {
        return Ok(reply);
    }
    Err(Fault::Refused(match reply.text("errmsg") {
        Some(why) => why
            .split(char::is_control)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
        None => "it gave no reason".to_owned(),
    }))
}

/// One connection to strongSwan's control socket.
pub struct Link<S> {
    stream: S,
}

impl<S: Read + Write> Link<S> {
    pub fn new(stream: S) -> Link<S> {
        Link { stream }
    }

    #[cfg(test)]
    pub fn stream(&self) -> &S {
        &self.stream
    }

    fn send(&mut self, kind: u8, name: &str, message: &Section) -> Result<(), Fault> {
        let broken = |error: std::io::Error| Fault::Gone(error.to_string());
        let mut packet = Zeroizing::new(Vec::with_capacity(1024));
        packet.extend_from_slice(&[0; 4]);
        packet.push(kind);
        add_name(&mut packet, name).map_err(Fault::Refused)?;
        packet.extend_from_slice(&message.encode().map_err(Fault::Refused)?);
        let length = packet.len() - 4;
        let written = u32::try_from(length).map_err(|error| Fault::Refused(error.to_string()))?;
        if length > MAX_PACKET {
            return Err(Fault::Refused(format!(
                "a message of {length} bytes is longer than the {MAX_PACKET} strongSwan reads"
            )));
        }
        packet[..4].copy_from_slice(&written.to_be_bytes());
        self.stream.write_all(&packet).map_err(broken)?;
        self.stream.flush().map_err(broken)
    }

    fn receive(&mut self) -> Result<Packet, Fault> {
        let broken = |error: std::io::Error| Fault::Gone(error.to_string());
        let mut length = [0u8; 4];
        self.stream.read_exact(&mut length).map_err(broken)?;
        let length = usize::try_from(u32::from_be_bytes(length))
            .map_err(|error| Fault::Gone(error.to_string()))?;
        if length > MAX_PACKET {
            return Err(Fault::Gone(format!(
                "it announced a packet of {length} bytes"
            )));
        }
        let mut packet = vec![0u8; length];
        self.stream.read_exact(&mut packet).map_err(broken)?;
        Packet::read(&packet).map_err(Fault::Gone)
    }

    /// Sends `command` with `message` and returns the reply; one that says
    /// the command failed is a refusal.
    pub fn request(&mut self, command: &str, message: &Section) -> Result<Section, Fault> {
        self.exchange(command, message, &mut |_event, _message| {})
    }

    /// Sends `command` with `message` and returns what strongSwan lists: one
    /// message for each `event` it sends before its reply.
    pub fn list(
        &mut self,
        command: &str,
        event: &str,
        message: &Section,
    ) -> Result<Vec<Section>, Fault> {
        self.register(event)?;
        let mut listed = Vec::new();
        let replied = self.exchange(command, message, &mut |name, section| {
            if name == event {
                listed.push(section);
            }
        });
        if let Err(fault @ Fault::Gone(_)) = replied {
            return Err(fault);
        }
        self.switch(UNREGISTER, event)?;
        replied.map(|_reply| listed)
    }

    /// Sends `command` and passes `each` event that comes before the reply.
    fn exchange(
        &mut self,
        command: &str,
        message: &Section,
        each: &mut dyn FnMut(&str, Section),
    ) -> Result<Section, Fault> {
        self.send(REQUEST, command, message)?;
        loop {
            match self.receive()? {
                Packet::Response(reply) => return outcome(reply),
                Packet::UnknownCommand => {
                    return Err(Fault::Unknown(format!("the command {command}")));
                }
                Packet::Event(name, section) => each(&name, section),
                other @ (Packet::Confirm | Packet::UnknownEvent) => {
                    return Err(Fault::Gone(format!(
                        "it replied to {command} with {other:?}"
                    )));
                }
            }
        }
    }

    /// Has strongSwan send each `event` over this connection from now on.
    pub fn register(&mut self, event: &str) -> Result<(), Fault> {
        self.switch(REGISTER, event)
    }

    fn switch(&mut self, kind: u8, event: &str) -> Result<(), Fault> {
        self.send(kind, event, &Section::new())?;
        loop {
            match self.receive()? {
                Packet::Confirm => return Ok(()),
                Packet::UnknownEvent => {
                    return Err(Fault::Unknown(format!("the event {event}")));
                }
                Packet::Event(..) => {}
                other @ (Packet::Response(_) | Packet::UnknownCommand) => {
                    return Err(Fault::Gone(format!(
                        "it replied to a request for the event {event} with {other:?}"
                    )));
                }
            }
        }
    }

    /// The next event that was registered, once one comes.
    pub fn event(&mut self) -> Result<(String, Section), Fault> {
        match self.receive()? {
            Packet::Event(name, section) => Ok((name, section)),
            other => Err(Fault::Gone(format!("it sent {other:?} for no request"))),
        }
    }
}

/// A connection for tests: what strongSwan sends is `input`, and what it is
/// sent ends up in `sent`.
#[cfg(test)]
pub mod script {
    use std::io::{self, Read, Write};

    use super::*;

    #[derive(Default)]
    pub struct Script {
        input: Vec<u8>,
        at: usize,
        pub sent: Vec<u8>,
    }

    impl Script {
        /// The connection on which strongSwan sends each of `packets`.
        pub fn of(packets: &[Vec<u8>]) -> Script {
            let mut input = Vec::new();
            for packet in packets {
                input.extend_from_slice(&u32::try_from(packet.len()).unwrap().to_be_bytes());
                input.extend_from_slice(packet);
            }
            Script {
                input,
                at: 0,
                sent: Vec::new(),
            }
        }
    }

    impl Read for Script {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let rest = &self.input[self.at..];
            let length = rest.len().min(buffer.len());
            buffer[..length].copy_from_slice(&rest[..length]);
            self.at += length;
            Ok(length)
        }
    }

    impl Write for Script {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.sent.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A reply with `message`.
    pub fn response(message: &Section) -> Vec<u8> {
        [&[RESPONSE][..], &message.encode().unwrap()].concat()
    }

    /// The event `name` with `message`.
    pub fn event(name: &str, message: &Section) -> Vec<u8> {
        let mut packet = vec![EVENT];
        add_name(&mut packet, name).unwrap();
        packet.extend_from_slice(&message.encode().unwrap());
        packet
    }

    pub const CONFIRMED: [u8; 1] = [CONFIRM];
    pub const NO_COMMAND: [u8; 1] = [UNKNOWN_COMMAND];
    pub const NO_EVENT: [u8; 1] = [UNKNOWN_EVENT];
}

#[cfg(test)]
mod tests {
    use super::script::{CONFIRMED, NO_COMMAND, NO_EVENT, Script, event, response};
    use super::*;

    /// The example message of strongSwan's description of the protocol.
    #[test]
    fn a_message_is_written_and_read_as_strongswan_describes_it() {
        let message = Section::new().with("key1", "value1").with_section(
            "section1",
            Section::new()
                .with_section("sub-section", Section::new().with("key2", "value2"))
                .with_list("list1", ["item1", "item2"]),
        );
        let expected = [
            &[3, 4][..],
            b"key1",
            &[0, 6],
            b"value1",
            &[1, 8],
            b"section1",
            &[1, 11],
            b"sub-section",
            &[3, 4],
            b"key2",
            &[0, 6],
            b"value2",
            &[2],
            &[4, 5],
            b"list1",
            &[5, 0, 5],
            b"item1",
            &[5, 0, 5],
            b"item2",
            &[6, 2],
        ]
        .concat();
        assert_eq!(message.encode().unwrap().as_slice(), expected);
        let read = Section::decode(&expected).unwrap();
        assert_eq!(read, message);
        assert_eq!(read.text("key1"), Some("value1"));
        let inner = read.section("section1").unwrap();
        assert_eq!(inner.items("list1"), ["item1", "item2"]);
        let names: Vec<&str> = inner.sections().map(|(name, _section)| name).collect();
        assert_eq!(names, ["sub-section"]);
        assert_eq!(read.names().collect::<Vec<_>>(), ["key1", "section1"]);
        assert!(read.section("key1").is_none() && read.text("section1").is_none());
        assert!(read.items("key1").is_empty());
        assert_eq!(read.number("key2"), Ok(None));
        let error = read.number("key1").unwrap_err();
        assert!(error.starts_with("key1 is value1, not a number"), "{error}");
    }

    #[test]
    fn damaged_messages_are_refused() {
        for bytes in [
            &[3u8, 4, b'k'][..],
            &[3, 1, b'k', 0, 9, b'v'],
            &[1, 1, b's'],
            &[2],
            &[4, 1, b'l', 3],
            &[5, 0, 1, b'i'],
            &[9],
            &[3, 1, 0xff, 0, 0],
        ] {
            assert!(Section::decode(bytes).is_err(), "{bytes:?}");
        }
        let deep: Vec<u8> = [1u8, 1, b's'].repeat(100_000);
        let error = Section::decode(&deep).unwrap_err();
        assert!(error.contains("deeper than 12"), "{error}");
    }

    /// strongSwan's reply on a tunnel whose gateway has a certificate.
    #[test]
    fn a_certificate_in_its_binary_form_does_not_spoil_the_message() {
        let bytes = [
            &[3, 5][..],
            b"state",
            &[0, 11],
            b"ESTABLISHED",
            &[3, 4],
            b"cert",
            &[0, 4, 0x30, 0x82, 0x03, 0xff],
            &[4, 5],
            b"certs",
            &[5, 0, 2, 0x82, b'a', 6],
            &[3, 7],
            b"version",
            &[0, 1, b'2'],
        ]
        .concat();
        let read = Section::decode(&bytes).unwrap();
        assert_eq!(read.text("state"), Some("ESTABLISHED"));
        assert_eq!(read.number("version"), Ok(Some(2)));
        assert_eq!(read.text("cert"), Some("0\u{fffd}\u{3}\u{fffd}"));
        assert_eq!(read.items("certs"), ["\u{fffd}a"]);
    }

    #[test]
    fn values_that_do_not_fit_are_refused_before_they_are_sent() {
        let long = "d".repeat(65_536);
        assert!(Section::new().with("data", &long).encode().is_err());
        let name = "n".repeat(256);
        assert!(Section::new().with(&name, "").encode().is_err());
        let mut many = Section::new();
        for _part in 0..9 {
            many = many.with("data", &long[1..]);
        }
        let mut link = Link::new(Script::default());
        let refused = link.request("load-conn", &many).unwrap_err();
        assert!(matches!(refused, Fault::Refused(_)), "{refused}");
        assert!(link.stream().sent.is_empty());
    }

    #[test]
    fn a_request_is_one_packet_and_its_reply_is_read() {
        let reply = Section::new().with("success", "yes").with("id", "7");
        let mut link = Link::new(Script::of(&[response(&reply)]));
        let message = Section::new().with("child", "net");
        let read = link.request("initiate", &message).unwrap();
        assert_eq!(read.number("id"), Ok(Some(7)));
        assert!(read.is_yes("success") && !read.is_yes("id"));
        let body = message.encode().unwrap();
        let length = u8::try_from(1 + 1 + 8 + body.len()).unwrap();
        assert_eq!(
            link.stream().sent,
            [&[0, 0, 0, length, 0, 8][..], b"initiate", &body].concat()
        );
    }

    #[test]
    fn refusals_name_strongswans_reason_on_one_line() {
        let reply = Section::new()
            .with("success", "no")
            .with("errmsg", "invalid value for: proposals,\nconfig discarded");
        let mut link = Link::new(Script::of(&[response(&reply), NO_COMMAND.to_vec()]));
        assert_eq!(
            link.request("load-conn", &Section::new()),
            Err(Fault::Refused(
                "invalid value for: proposals, config discarded".to_owned()
            ))
        );
        let unknown = link.request("fly", &Section::new()).unwrap_err();
        assert_eq!(
            unknown.to_string(),
            "this version of strongSwan does not know the command fly"
        );
        let gone = link.request("version", &Section::new()).unwrap_err();
        assert!(matches!(gone, Fault::Gone(_)), "{gone}");
    }

    #[test]
    fn a_list_comes_as_events_before_the_reply() {
        let one = Section::new().with_section("ocpanel-1-1", Section::new().with("version", "2"));
        let two = Section::new().with_section("ocpanel-2-1", Section::new().with("version", "2"));
        let mut link = Link::new(Script::of(&[
            CONFIRMED.to_vec(),
            event("list-sa", &one),
            event("ike-updown", &Section::new()),
            event("list-sa", &two),
            response(&Section::new()),
            event("list-sa", &one),
            CONFIRMED.to_vec(),
        ]));
        let listed = link.list("list-sas", "list-sa", &Section::new()).unwrap();
        assert_eq!(listed, [one, two]);
    }

    #[test]
    fn an_event_an_older_version_lacks_is_named() {
        let up = Section::new().with("up", "yes");
        let mut link = Link::new(Script::of(&[
            NO_EVENT.to_vec(),
            CONFIRMED.to_vec(),
            event("ike-updown", &up),
        ]));
        assert_eq!(
            link.register("alert"),
            Err(Fault::Unknown("the event alert".to_owned()))
        );
        link.register("ike-updown").unwrap();
        assert_eq!(link.event(), Ok(("ike-updown".to_owned(), up)));
        assert!(matches!(link.event(), Err(Fault::Gone(_))));
    }

    #[test]
    fn a_message_in_an_error_shows_names_and_no_values() {
        let secret = Section::new().with("type", "IKE").with("data", "k3y");
        let shown = format!("{secret:?}");
        assert_eq!(shown, r#"{"type", "data"}"#);
    }
}
