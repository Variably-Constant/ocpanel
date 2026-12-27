//! MaxMind DB files, the format of the location checks' databases, read from
//! the disk as lookups need them. A lookup follows the address's bits
//! through the file's search tree to the address's record and reads only the
//! blocks it passes, so a database of 125 MB is never in memory as a whole,
//! and opening one reads its end alone. The country database, whose networks
//! the firewall's sets are made from, is small, and the maxminddb crate
//! reads it.
//!
//! The format is described at <https://maxmind.github.io/MaxMind-DB/>.

use std::fs::File;
use std::net::IpAddr;
use std::ops::Range;
use std::path::Path;

/// The file is read in blocks of this many bytes, so that the nodes and the
/// values beside the one wanted are usually read with it.
const BLOCK: u64 = 4096;

/// What the file's description of itself comes after.
const MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";

/// The description begins within this many bytes of the file's end.
const DESCRIPTION: u64 = 128 * 1024;

/// How many zero bytes are between the search tree and the records.
const GAP: u64 = 16;

/// How many zero bits come before an IPv4 address in a tree of IPv6
/// addresses.
const BEFORE_IPV4: u32 = 96;

/// The types of values, as the format numbers them.
const POINTER: u64 = 1;
const TEXT: u64 = 2;
const DOUBLE: u64 = 3;
const UINT16: u64 = 5;
const UINT32: u64 = 6;
const MAP: u64 = 7;
const UINT64: u64 = 9;
const LIST: u64 = 11;
const BOOLEAN: u64 = 14;
const FLOAT: u64 = 15;

/// Where a database's bytes come from.
#[derive(Debug)]
enum Source {
    File(File),
    /// A small database made for a test.
    #[cfg(test)]
    Memory(Vec<u8>),
}

impl Source {
    fn size(&self) -> Result<u64, String> {
        match self {
            Source::File(file) => file
                .metadata()
                .map(|metadata| metadata.len())
                .map_err(|error| error.to_string()),
            #[cfg(test)]
            Source::Memory(bytes) => Ok(bytes.len() as u64),
        }
    }

    /// Fills `buffer` with the bytes from `at` on.
    fn read(&self, buffer: &mut [u8], at: u64) -> Result<(), String> {
        match self {
            Source::File(file) => read_at(file, buffer, at).map_err(|error| error.to_string()),
            #[cfg(test)]
            Source::Memory(bytes) => {
                let from = usize::try_from(at).map_err(|error| error.to_string())?;
                let wanted = bytes
                    .get(from..from + buffer.len())
                    .ok_or("the bytes end before that")?;
                buffer.copy_from_slice(wanted);
                Ok(())
            }
        }
    }
}

/// Fills `buffer` with the file's bytes from `at` on, whatever else reads
/// the file at the same moment.
#[cfg(unix)]
fn read_at(file: &File, buffer: &mut [u8], at: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, at)
}

#[cfg(windows)]
fn read_at(file: &File, buffer: &mut [u8], at: u64) -> std::io::Result<()> {
    let mut done = 0;
    while done < buffer.len() {
        let read =
            std::os::windows::fs::FileExt::seek_read(file, &mut buffer[done..], at + done as u64)?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        done += read;
    }
    Ok(())
}

/// The part of a file that ends at `end`, with the blocks last read kept.
struct Blocks<'a> {
    source: &'a Source,
    end: u64,
    /// Where in the file the kept bytes begin.
    start: u64,
    kept: Vec<u8>,
}

impl<'a> Blocks<'a> {
    fn new(source: &'a Source, end: u64) -> Blocks<'a> {
        Blocks {
            source,
            end,
            start: 0,
            kept: Vec::new(),
        }
    }

    /// The `length` bytes from `at` on.
    fn bytes(&mut self, at: u64, length: u64) -> Result<&[u8], String> {
        let after = at
            .checked_add(length)
            .filter(|after| *after <= self.end)
            .ok_or("it ends in the middle of a value")?;
        if at < self.start || after > self.start + self.kept.len() as u64 {
            let start = at - at % BLOCK;
            let end = after.next_multiple_of(BLOCK).min(self.end);
            let mut read = vec![0; in_memory(end - start)?];
            self.source.read(&mut read, start)?;
            self.start = start;
            self.kept = read;
        }
        let from = in_memory(at - self.start)?;
        Ok(&self.kept[from..from + in_memory(length)?])
    }
}

fn in_memory(size: u64) -> Result<usize, String> {
    usize::try_from(size).map_err(|error| format!("{size} bytes do not fit into memory: {error}"))
}

/// The number that `bytes`, eight or fewer, are, the highest first.
fn number_in(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |number, byte| (number << 8) | u64::from(*byte))
}

/// The number a node has for the address's next bit. Its two numbers have
/// 24, 28 or 32 bits each; with 28, the byte in the middle has the highest
/// four bits of both.
fn branch(node: &[u8], one: bool) -> u64 {
    let half = node.len() / 2;
    let (low, middle) = if one {
        (&node[node.len() - half..], node[half] & 0xf)
    } else {
        (&node[..half], node[half] >> 4)
    };
    match node.len() {
        7 => (u64::from(middle) << 24) | number_in(low),
        _ => number_in(low),
    }
}

/// A value's type and size, and where its content begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Value {
    kind: u64,
    size: u64,
    content: u64,
}

/// What is at a place in the file: a value, or a pointer to one elsewhere
/// and where the bytes after the pointer begin.
#[derive(Debug, PartialEq, Eq)]
enum Item {
    Value(Value),
    Pointer { to: u64, after: u64 },
}

/// The values in a part of a file, where a pointer counts from `base`.
struct Values<'a> {
    blocks: Blocks<'a>,
    base: u64,
}

impl Values<'_> {
    /// The number in the `length` bytes at `at`, eight or fewer.
    fn plain(&mut self, at: u64, length: u64) -> Result<u64, String> {
        self.blocks.bytes(at, length).map(number_in)
    }

    /// What is at `at`: the first byte has a type in its highest three bits,
    /// zero when the next byte has it, and a size in the others, continued
    /// in up to three bytes more.
    fn item(&mut self, at: u64) -> Result<Item, String> {
        let first = self.plain(at, 1)?;
        let low = first & 0b1_1111;
        let mut content = at + 1;
        let kind = match first >> 5 {
            POINTER => {
                let more = (low >> 3) + 1;
                let high = (low & 0b111) << (8 * more);
                let number = self.plain(content, more)?;
                let to = match more {
                    1 => high | number,
                    2 => (high | number) + 2_048,
                    3 => (high | number) + 526_336,
                    _ => number,
                };
                return Ok(Item::Pointer {
                    to: self.base + to,
                    after: content + more,
                });
            }
            0 => {
                content += 1;
                self.plain(at + 1, 1)? + 7
            }
            kind => kind,
        };
        let more = low.saturating_sub(28);
        let size = match more {
            0 => low,
            1 => self.plain(content, more)? + 29,
            2 => self.plain(content, more)? + 285,
            _ => self.plain(content, more)? + 65_821,
        };
        Ok(Item::Value(Value {
            kind,
            size,
            content: content + more,
        }))
    }

    /// The value at `at`, or the one that a pointer there names.
    fn value(&mut self, at: u64) -> Result<Value, String> {
        let to = match self.item(at)? {
            Item::Value(value) => return Ok(value),
            Item::Pointer { to, .. } => to,
        };
        match self.item(to)? {
            Item::Value(value) => Ok(value),
            Item::Pointer { .. } => Err("a pointer in it names another pointer".to_owned()),
        }
    }

    /// Where the bytes after the item at `at` begin, past everything in it
    /// when it is a map or a list.
    fn after(&mut self, at: u64) -> Result<u64, String> {
        let mut next = at;
        let mut left = 1;
        while left > 0 {
            left -= 1;
            next = match self.item(next)? {
                Item::Pointer { after, .. } => after,
                Item::Value(Value {
                    kind,
                    size,
                    content,
                }) => match kind {
                    MAP => {
                        left += 2 * size;
                        content
                    }
                    LIST => {
                        left += size;
                        content
                    }
                    BOOLEAN => content,
                    _ => content + size,
                },
            };
        }
        Ok(next)
    }

    /// The value under `path`, as `location` and then `latitude`, in the map
    /// at `at`; none when a map on the way has no such name.
    fn find(&mut self, at: u64, path: &[&str]) -> Result<Option<Value>, String> {
        let mut value = self.value(at)?;
        for name in path {
            if value.kind != MAP {
                return Err(format!("{} in it is not in a map", path.join(".")));
            }
            let mut entry = value.content;
            let mut found = None;
            for _entry in 0..value.size {
                let key = self.value(entry)?;
                let content = self.after(entry)?;
                if key.kind == TEXT
                    && key.size == name.len() as u64
                    && self.blocks.bytes(key.content, key.size)? == name.as_bytes()
                {
                    found = Some(content);
                    break;
                }
                entry = self.after(content)?;
            }
            value = match found {
                Some(content) => self.value(content)?,
                None => return Ok(None),
            };
        }
        Ok(Some(value))
    }

    fn number(&mut self, at: u64, path: &[&str]) -> Result<Option<u64>, String> {
        match self.find(at, path)? {
            None => Ok(None),
            Some(value) if matches!(value.kind, UINT16 | UINT32 | UINT64) && value.size <= 8 => {
                self.plain(value.content, value.size).map(Some)
            }
            Some(_other) => Err(format!("{} in it is not a number", path.join("."))),
        }
    }

    fn decimal(&mut self, at: u64, path: &[&str]) -> Result<Option<f64>, String> {
        let Some(value) = self.find(at, path)? else {
            return Ok(None);
        };
        match (value.kind, value.size) {
            (DOUBLE, 8) => Ok(Some(f64::from_bits(self.plain(value.content, 8)?))),
            (FLOAT, 4) => {
                let bits = u32::try_from(self.plain(value.content, 4)?)
                    .map_err(|error| error.to_string())?;
                Ok(Some(f64::from(f32::from_bits(bits))))
            }
            _ => Err(format!("{} in it is not a decimal number", path.join("."))),
        }
    }

    fn text(&mut self, at: u64, path: &[&str]) -> Result<Option<String>, String> {
        let Some(value) = self.find(at, path)? else {
            return Ok(None);
        };
        if value.kind != TEXT {
            return Err(format!("{} in it is not a text", path.join(".")));
        }
        let bytes = self.blocks.bytes(value.content, value.size)?;
        String::from_utf8(bytes.to_vec())
            .map(Some)
            .map_err(|error| format!("{} in it is damaged: {error}", path.join(".")))
    }
}

/// An open database.
#[derive(Debug)]
pub struct Database {
    source: Source,
    kind: String,
    built: u64,
    /// How many nodes the search tree has. A node has one number for each
    /// value the address's next bit can have: below this count it is the
    /// node to go on with, this count itself is no record, and above it is
    /// where the record is.
    nodes: u64,
    /// How many bytes a node has: 6, 7 or 8.
    node_size: u64,
    /// The node for an IPv4 address's first bit.
    ipv4_start: u64,
    /// Whether the tree has IPv6 addresses.
    ipv6: bool,
    /// Where in the file the records are.
    records: Range<u64>,
}

/// The record of one address.
pub struct Record<'a> {
    values: Values<'a>,
    at: u64,
}

impl Database {
    pub fn open(path: &Path) -> Result<Database, String> {
        File::open(path)
            .map_err(|error| error.to_string())
            .and_then(|file| Database::read(Source::File(file)))
            .map_err(|error| format!("the database {} cannot be read: {error}", path.display()))
    }

    #[cfg(test)]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Database, String> {
        Database::read(Source::Memory(bytes))
    }

    fn read(source: Source) -> Result<Database, String> {
        let size = source.size()?;
        let tail_start = size.saturating_sub(DESCRIPTION);
        let mut tail = vec![0; in_memory(size - tail_start)?];
        source.read(&mut tail, tail_start)?;
        let marker = tail
            .windows(MARKER.len())
            .rposition(|window| window == MARKER)
            .ok_or("it is not a MaxMind DB file")?;
        let records_end = tail_start + marker as u64;
        let description = records_end + MARKER.len() as u64;
        let mut values = Values {
            blocks: Blocks::new(&source, size),
            base: description,
        };
        let mut number = |name: &str| {
            values
                .number(description, &[name])?
                .ok_or_else(|| format!("its description has no {name}"))
        };
        let version = number("binary_format_major_version")?;
        if version != 2 {
            return Err(format!(
                "it has version {version} of the format; ocpanel reads version 2"
            ));
        }
        let nodes = number("node_count")?;
        let node_size = match number("record_size")? {
            24 => 6,
            28 => 7,
            32 => 8,
            other => return Err(format!("its search tree has numbers of {other} bits")),
        };
        let ipv6 = match number("ip_version")? {
            4 => false,
            6 => true,
            other => return Err(format!("it has addresses of IP version {other}")),
        };
        let built = number("build_epoch")?;
        let kind = values
            .text(description, &["database_type"])?
            .ok_or("its description has no database_type")?;
        let records_start = nodes
            .checked_mul(node_size)
            .and_then(|tree| tree.checked_add(GAP))
            .filter(|start| *start <= records_end)
            .ok_or("its search tree is longer than the file")?;
        let mut database = Database {
            source,
            kind,
            built,
            nodes,
            node_size,
            ipv4_start: 0,
            ipv6,
            records: records_start..records_end,
        };
        if ipv6 {
            database.ipv4_start = database.walk(0, BEFORE_IPV4, 0)?;
        }
        Ok(database)
    }

    /// What the database calls itself, as DBIP-City-Lite.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// When it was built, in Unix seconds.
    pub fn built(&self) -> u64 {
        self.built
    }

    /// The number that the first `length` of `bits`, from the highest down,
    /// lead to from the node `from` on: a node when the bits end before a
    /// record.
    fn walk(&self, bits: u128, length: u32, from: u64) -> Result<u64, String> {
        let mut tree = Blocks::new(&self.source, self.records.start - GAP);
        let mut node = from;
        for place in 0..length {
            if node >= self.nodes {
                break;
            }
            let bytes = tree.bytes(node * self.node_size, self.node_size)?;
            node = branch(bytes, (bits >> (127 - place)) & 1 == 1);
        }
        Ok(node)
    }

    /// The record of `address`; none when the database has none for it.
    pub fn record(&self, address: IpAddr) -> Result<Option<Record<'_>>, String> {
        let number = match address {
            IpAddr::V4(address) => {
                let bits = u128::from(address.to_bits()) << BEFORE_IPV4;
                self.walk(bits, 32, self.ipv4_start)?
            }
            IpAddr::V6(address) if self.ipv6 => self.walk(address.to_bits(), 128, 0)?,
            IpAddr::V6(_address) => return Err("it has no IPv6 addresses".to_owned()),
        };
        if number == self.nodes {
            return Ok(None);
        }
        let at = number
            .checked_sub(self.nodes + GAP)
            .map(|offset| self.records.start + offset)
            .ok_or("its search tree does not end at a record")?;
        Ok(Some(Record {
            values: Values {
                blocks: Blocks::new(&self.source, self.records.end),
                base: self.records.start,
            },
            at,
        }))
    }
}

impl Record<'_> {
    /// The whole number under `path`; none when the record has none.
    pub fn number(&mut self, path: &[&str]) -> Result<Option<u64>, String> {
        self.values.number(self.at, path)
    }

    /// The decimal number under `path`; none when the record has none.
    pub fn decimal(&mut self, path: &[&str]) -> Result<Option<f64>, String> {
        self.values.decimal(self.at, path)
    }

    /// The text under `path`; none when the record has none.
    pub fn text(&mut self, path: &[&str]) -> Result<Option<String>, String> {
        self.values.text(self.at, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::countries::sample::{array, database_with, double, map, string, uint16, uint32};
    use maxminddb::{Reader, geoip2};

    /// Numbers that are the same at every run.
    struct Chance(u64);

    impl Chance {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, limit: u64) -> u64 {
            self.next() % limit
        }
    }

    /// A city's record as DB-IP and MaxMind write it: what is looked up is
    /// between names, lists and maps that a lookup passes over.
    fn city(code: &str, latitude: f64, longitude: f64) -> Vec<u8> {
        let names = |name: &str| map(&[("de", string(name)), ("en", string(name))]);
        map(&[
            ("city", map(&[("names", names("Springfield"))])),
            (
                "country",
                map(&[
                    ("geoname_id", uint32(6_252_001)),
                    ("iso_code", string(code)),
                    ("names", names("A country")),
                ]),
            ),
            (
                "location",
                map(&[
                    ("accuracy_radius", uint16(20)),
                    ("latitude", double(latitude)),
                    ("longitude", double(longitude)),
                ]),
            ),
            (
                "subdivisions",
                array(&[map(&[("names", names("A state"))]), map(&[])]),
            ),
        ])
    }

    /// What a database gives for an address: the country, the latitude and
    /// the longitude.
    type Found = (Option<String>, Option<f64>, Option<f64>);

    fn here(database: &Database, address: IpAddr) -> Result<Option<Found>, String> {
        let Some(mut record) = database.record(address)? else {
            return Ok(None);
        };
        Ok(Some((
            record.text(&["country", "iso_code"])?,
            record.decimal(&["location", "latitude"])?,
            record.decimal(&["location", "longitude"])?,
        )))
    }

    /// The same, as the maxminddb crate reads it.
    fn there<S: AsRef<[u8]>>(reader: &Reader<S>, address: IpAddr) -> Option<Found> {
        let record: Option<geoip2::City> = reader.lookup(address).unwrap().decode().unwrap();
        record.map(|record| {
            (
                record.country.iso_code.map(str::to_owned),
                record.location.latitude,
                record.location.longitude,
            )
        })
    }

    #[test]
    fn every_address_is_placed_as_the_maxminddb_crate_places_it() {
        let mut chance = Chance(0x0C9A_4E1D_52B7_6F38);
        for (number_bits, ipv6) in [(24, false), (24, true), (28, true), (32, false), (32, true)] {
            let mut networks = Vec::new();
            for first in 0..64 {
                let address = format!("{}.{}.{}.0", first * 3 + 1, first, chance.below(256));
                networks.push(format!("{address}/{}", 8 + chance.below(23)));
                if ipv6 {
                    let address = format!("2a{first:02x}:{:x}::", chance.below(0xffff));
                    networks.push(format!("{address}/{}", 16 + chance.below(113)));
                }
            }
            let records: Vec<(&str, Vec<u8>)> = networks
                .iter()
                .map(|network| {
                    let latitude = f64::from(u32::try_from(chance.below(180)).unwrap()) - 90.5;
                    (network.as_str(), city("DE", latitude, 13.25))
                })
                .collect();
            let bytes = database_with("Test-City", number_bits, ipv6, &records);
            let reader = Reader::from_source(bytes.clone()).unwrap();
            let database = Database::from_bytes(bytes).unwrap();
            assert_eq!(database.kind(), "Test-City");
            assert_eq!(database.built(), 0);

            let mut placed = 0;
            for _address in 0..20_000 {
                let random = (u128::from(chance.next()) << 64) | u128::from(chance.next());
                let near = &networks[usize::try_from(chance.below(networks.len() as u64)).unwrap()];
                let near: IpAddr = near.split_once('/').unwrap().0.parse().unwrap();
                let address = match (near, chance.below(3)) {
                    (IpAddr::V4(near), 0) => {
                        IpAddr::V4((near.to_bits() | (chance.next() as u32 >> 8)).into())
                    }
                    (IpAddr::V6(near), 0) => IpAddr::V6((near.to_bits() | (random >> 40)).into()),
                    (near, 1) => near,
                    (IpAddr::V6(_near), _) => IpAddr::V6(random.into()),
                    (IpAddr::V4(_near), _) => IpAddr::V4((random as u32).into()),
                };
                let found = here(&database, address).unwrap();
                assert_eq!(found, there(&reader, address), "{address} in {number_bits}");
                placed += usize::from(found.is_some());
            }
            assert!((5_000..20_000).contains(&placed), "{placed} were placed");
        }
    }

    #[test]
    fn a_node_has_two_numbers_of_24_28_or_32_bits() {
        let node = [0x12, 0x34, 0x56, 0xAB, 0xCD, 0xEF, 0x01, 0x23];
        assert_eq!(branch(&node[..6], false), 0x12_3456);
        assert_eq!(branch(&node[..6], true), 0xAB_CDEF);
        assert_eq!(branch(&node[..7], false), 0xA12_3456);
        assert_eq!(branch(&node[..7], true), 0xBCD_EF01);
        assert_eq!(branch(&node, false), 0x1234_56AB);
        assert_eq!(branch(&node, true), 0xCDEF_0123);
    }

    #[test]
    fn sizes_and_pointers_of_every_length_are_read() {
        let item = |bytes: &[u8]| {
            let source = Source::Memory(bytes.to_vec());
            let blocks = Blocks::new(&source, bytes.len() as u64);
            Values { blocks, base: 100 }.item(0)
        };
        let text = |size, content| {
            Item::Value(Value {
                kind: TEXT,
                size,
                content,
            })
        };
        assert_eq!(item(&[0x5C]).unwrap(), text(28, 1));
        assert_eq!(item(&[0x5D, 0xFF]).unwrap(), text(29 + 255, 2));
        assert_eq!(item(&[0x5E, 0xFF, 0xFF]).unwrap(), text(285 + 65_535, 3));
        assert_eq!(item(&[0x5F, 1, 0, 0]).unwrap(), text(65_821 + 65_536, 4));
        assert_eq!(
            item(&[0x02, 0x04, 0, 0]).unwrap(),
            Item::Value(Value {
                kind: LIST,
                size: 2,
                content: 2
            })
        );
        let pointer = |to: u64, after| Item::Pointer {
            to: 100 + to,
            after,
        };
        assert_eq!(item(&[0x27, 0xFF]).unwrap(), pointer(0x7FF, 2));
        assert_eq!(item(&[0x28, 0, 1]).unwrap(), pointer(2_048 + 1, 3));
        assert_eq!(item(&[0x2F, 0xFF, 0xFF]).unwrap(), pointer(526_335, 3));
        assert_eq!(item(&[0x30, 0, 0, 0]).unwrap(), pointer(526_336, 4));
        assert_eq!(
            item(&[0x38, 0x80, 0, 0, 1]).unwrap(),
            pointer(0x8000_0001, 5)
        );
        assert!(item(&[0x5E, 0xFF]).unwrap_err().contains("in the middle"));
    }

    #[test]
    fn keys_and_values_may_be_pointers_to_others() {
        let key = string("iso_code");
        let code = string("FR");
        let inner = 40;
        let mut record = vec![(7 << 5) | 1];
        record.extend(string("country"));
        record.extend([0x20, inner]);
        record.resize(usize::from(inner), 0);
        let key_at = inner + 5;
        let code_at = key_at + u8::try_from(key.len()).unwrap();
        record.extend([(7 << 5) | 1, 0x20, key_at, 0x20, code_at]);
        record.extend(key);
        record.extend(code);
        let bytes = database_with("Test-City", 24, false, &[("192.0.2.0/24", record)]);
        let database = Database::from_bytes(bytes).unwrap();
        let mut found = database
            .record("192.0.2.7".parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            found.text(&["country", "iso_code"]).unwrap().as_deref(),
            Some("FR")
        );
        assert_eq!(found.text(&["country", "names"]).unwrap(), None);
        assert_eq!(found.decimal(&["location", "latitude"]).unwrap(), None);
        assert!(found.number(&["country", "iso_code"]).is_err());
        assert!(found.text(&["country", "iso_code", "en"]).is_err());
    }

    #[test]
    fn a_damaged_database_gives_an_error_and_never_ends_the_helper() {
        let records = [
            ("192.0.2.0/24", city("CN", 39.5, 116.25)),
            ("203.0.113.0/24", city("US", 39.74, -104.99)),
            ("2001:db8::/32", city("FR", 48.75, 2.25)),
        ];
        let addresses: Vec<IpAddr> = ["192.0.2.1", "203.0.113.9", "2001:db8::1", "::", "8.8.8.8"]
            .iter()
            .map(|address| address.parse().unwrap())
            .collect();
        let mut chance = Chance(0x51F0_77A3_C2D4_9E6B);
        let mut opened = 0;
        let mut refused = 0;
        for number_bits in [24, 28, 32] {
            let whole = database_with("Test-City", number_bits, true, &records);
            for _round in 0..10_000 {
                let mut bytes = whole.clone();
                for _change in 0..=chance.below(4) {
                    let place = usize::try_from(chance.below(bytes.len() as u64)).unwrap();
                    bytes[place] = chance.next().to_be_bytes()[0];
                }
                if chance.below(4) == 0 {
                    let end = usize::try_from(chance.below(bytes.len() as u64)).unwrap();
                    bytes.truncate(end);
                }
                match Database::from_bytes(bytes) {
                    Err(_why) => refused += 1,
                    Ok(database) => {
                        for &address in &addresses {
                            match here(&database, address) {
                                Ok(_found) => opened += 1,
                                Err(why) => assert!(!why.is_empty()),
                            }
                        }
                    }
                }
            }
        }
        assert!(opened > 10_000 && refused > 1_000, "{opened}, {refused}");
        assert!(Database::from_bytes(Vec::new()).is_err());
        assert!(Database::from_bytes(MARKER.to_vec()).is_err());
    }

    /// Compares every lookup in a real database with the maxminddb crate's,
    /// and gives the time of a lookup.
    #[test]
    #[ignore = "run by hand, with OCPANEL_CITY_DATABASE naming DB-IP's or MaxMind's city database"]
    fn a_real_database_is_read_as_the_maxminddb_crate_reads_it() {
        let path = std::env::var_os("OCPANEL_CITY_DATABASE").unwrap();
        let reader = Reader::open_readfile(&path).unwrap();
        let began = std::time::Instant::now();
        let database = Database::open(Path::new(&path)).unwrap();
        println!("{} opened in {:?}", database.kind(), began.elapsed());
        assert_eq!(database.kind(), reader.metadata().database_type);
        assert_eq!(database.built(), reader.metadata().build_epoch);
        let mut chance = Chance(0x3B8E_19C5_7D02_A46F);
        let addresses: Vec<IpAddr> = (0..2_000_000)
            .map(|round| {
                let random = (u128::from(chance.next()) << 64) | u128::from(chance.next());
                match round % 4 {
                    0 => IpAddr::V6(((0x2 << 124) | (random >> 4)).into()),
                    1 => IpAddr::V6(((0x2a00 << 112) | (random >> 13)).into()),
                    _ => IpAddr::V4((random as u32).into()),
                }
            })
            .collect();
        let mut placed = 0;
        for &address in &addresses {
            let found = here(&database, address).unwrap();
            assert_eq!(found, there(&reader, address), "{address}");
            placed += usize::from(found.is_some());
        }
        println!("{placed} of {} have a record", addresses.len());
        let began = std::time::Instant::now();
        for &address in &addresses[..100_000] {
            here(&database, address).unwrap();
        }
        println!("{:?} for each lookup", began.elapsed() / 100_000);
    }
}
