//! ocpanel's own DNS lookups of the names in the firewall's rules, at the
//! DNS servers VPN clients get and at the server's own, with the names in the
//! server's hosts file.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use crate::dnswire::{self, A, AAAA, Reply};
use crate::domains::countable;
use crate::secret;

/// The port DNS servers reply on.
const PORT: u16 = 53;

/// The queries that are under way at one server at a time, and the names they
/// are about, each looked up for both families of addresses.
const AT_ONCE: usize = 100;
pub const NAMES_AT_ONCE: usize = AT_ONCE / 2;

/// How long a lookup of the names in the rules waits for a server's replies
/// before each query without one is sent again, and after the last time.
pub const PATIENT: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(2),
];

/// The same for a lookup that a VPN client's DNS reply waits for.
pub const QUICK: [Duration; 1] = [Duration::from_secs(1)];

/// How long each step of a lookup over TCP may take, which a reply too long
/// for a datagram needs.
const STREAM_WAIT: Duration = Duration::from_secs(2);

/// The files that name the server's own DNS servers, and the addresses of
/// names it takes from no DNS server.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";
pub const HOSTS: &str = "/etc/hosts";

/// What the lookups of one name gave.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub name: String,
    /// The replies about its IPv4 and its IPv6 addresses, each with the
    /// server that sent it.
    pub replies: Vec<(IpAddr, Reply)>,
    /// Why each query without a reply has none.
    pub failures: Vec<String>,
    /// Its addresses in the server's hosts file.
    pub hosts: BTreeSet<IpAddr>,
}

impl Found {
    /// Why the lookups gave no address that counts; none when one did.
    pub fn problem(&self) -> Option<String> {
        let counts = |(_server, reply): &(IpAddr, Reply)| {
            reply
                .addresses
                .iter()
                .any(|(address, _seconds)| countable(*address))
        };
        if !self.hosts.is_empty() || self.replies.iter().any(counts) {
            return None;
        }
        let said = self.replies.iter().map(|(server, reply)| {
            match (reply.addresses.first(), reply.settled) {
                (Some((address, _seconds)), _) => {
                    format!("{server} gave {address} for it, as for a name it blocks")
                }
                (None, true) => format!("{server} has no address for it"),
                (None, false) => format!("{server} could not look it up"),
            }
        });
        let mut problems: Vec<String> = Vec::new();
        for problem in said.chain(self.failures.iter().cloned()) {
            if !problems.contains(&problem) {
                problems.push(problem);
            }
        }
        if problems.is_empty() {
            problems.push("there is no DNS server to look it up at".to_owned());
        }
        Some(problems.join("; "))
    }
}

/// Looks up the IPv4 and the IPv6 addresses of `names` at each of `servers`,
/// all servers at the same time.
pub fn look_up_all(
    names: &[String],
    servers: &BTreeSet<IpAddr>,
    hosts: &BTreeMap<String, BTreeSet<IpAddr>>,
    waits: &[Duration],
) -> Vec<Found> {
    let questions: Vec<(String, u16)> = names
        .iter()
        .flat_map(|name| [(name.clone(), A), (name.clone(), AAAA)])
        .collect();
    let mut found: Vec<Found> = names
        .iter()
        .map(|name| Found {
            name: name.clone(),
            hosts: hosts
                .get(name)
                .into_iter()
                .flatten()
                .copied()
                .filter(|address| countable(*address))
                .collect(),
            ..Found::default()
        })
        .collect();
    let failed = |server: IpAddr, why: String| -> Vec<Result<Reply, String>> {
        let why = format!("the lookup at {server} failed: {why}");
        questions.iter().map(|_question| Err(why.clone())).collect()
    };
    let by_server: Vec<(IpAddr, Vec<Result<Reply, String>>)> = thread::scope(|scope| {
        let running: Vec<_> = servers
            .iter()
            .map(|server| {
                let questions = &questions;
                let at = SocketAddr::new(*server, PORT);
                let lookup = thread::Builder::new()
                    .name("dns-lookup".to_owned())
                    .spawn_scoped(scope, move || look_up(at, questions, waits));
                (*server, lookup)
            })
            .collect();
        running
            .into_iter()
            .map(|(server, lookup)| {
                let replies = match lookup.map(thread::ScopedJoinHandle::join) {
                    Ok(Ok(replies)) => replies,
                    Ok(Err(panic)) => failed(server, format!("{panic:?}")),
                    Err(error) => failed(server, format!("no thread for it: {error}")),
                };
                (server, replies)
            })
            .collect()
    });
    for (server, replies) in by_server {
        for (index, reply) in replies.into_iter().enumerate() {
            let found = &mut found[index / 2];
            match reply {
                Ok(reply) => found.replies.push((server, reply)),
                Err(error) => found.failures.push(error),
            }
        }
    }
    found
}

/// Sends the DNS server at `server` a query for each of `questions`, a name
/// and a record type; its replies, in their order, or why there is none.
/// Each query is sent once for each of `waits` until its reply comes.
pub fn look_up(
    server: SocketAddr,
    questions: &[(String, u16)],
    waits: &[Duration],
) -> Vec<Result<Reply, String>> {
    let mut replies: Vec<Result<Reply, String>> = Vec::with_capacity(questions.len());
    let mut down: Option<String> = None;
    for part in questions.chunks(AT_ONCE) {
        let came = match &down {
            None => by_datagram(server, part, waits),
            Some(why) => Err(why.clone()),
        };
        match came {
            Ok(came) => {
                let silent = came.silence(server.ip(), waits.iter().sum());
                if came.replies.iter().all(Option::is_none) {
                    down = Some(silent.clone());
                }
                replies.extend(
                    came.replies
                        .into_iter()
                        .map(|reply| reply.ok_or_else(|| silent.clone())),
                );
            }
            Err(why) => {
                replies.extend(part.iter().map(|_question| Err(why.clone())));
                down = Some(why);
            }
        }
    }
    for ((name, kind), reply) in questions.iter().zip(&mut replies) {
        if reply.as_ref().is_ok_and(|reply| reply.cut) {
            *reply = by_stream(server, name, *kind);
        }
    }
    replies
}

/// What a server sent back over UDP.
struct Came {
    /// The reply to each query, for those that came.
    replies: Vec<Option<Reply>>,
    /// Why the last datagram that is no DNS reply is none.
    unreadable: Option<String>,
}

impl Came {
    /// Why a query to `server` has no reply after `waited`.
    fn silence(&self, server: IpAddr, waited: Duration) -> String {
        let seconds = waited.as_secs();
        match &self.unreadable {
            None => format!("{server} sent no reply within {seconds} s"),
            Some(error) => format!(
                "{server} sent no reply within {seconds} s, but one that cannot be read: {error}"
            ),
        }
    }
}

/// Sends `questions` over UDP and waits for the replies. A datagram that
/// belongs to none of them may be anybody's, so the server's own replies go
/// on being waited for.
fn by_datagram(
    server: SocketAddr,
    questions: &[(String, u16)],
    waits: &[Duration],
) -> Result<Came, String> {
    let failed = |what: &str, error: std::io::Error| format!("{} {what}: {error}", server.ip());
    let any: IpAddr = match server.is_ipv4() {
        true => Ipv4Addr::UNSPECIFIED.into(),
        false => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket =
        UdpSocket::bind((any, 0)).map_err(|error| failed("could not get a socket", error))?;
    socket
        .connect(server)
        .map_err(|error| failed("cannot be connected to", error))?;
    let mut queries = Vec::with_capacity(questions.len());
    for (name, kind) in questions {
        let id = u16::from_be_bytes(secret::random_bytes()?);
        queries.push((id, dnswire::query(id, name, *kind)?));
    }
    let mut came = Came {
        replies: vec![None; questions.len()],
        unreadable: None,
    };
    let mut buffer = [0u8; 4096];
    for wait in waits {
        for ((_id, query), reply) in queries.iter().zip(&came.replies) {
            if reply.is_none() {
                socket
                    .send(query)
                    .map_err(|error| failed("took no query", error))?;
            }
        }
        let end = Instant::now() + *wait;
        while came.replies.iter().any(Option::is_none) {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            socket
                .set_read_timeout(Some(left))
                .map_err(|error| failed("could not be waited for", error))?;
            let length = match socket.recv(&mut buffer) {
                Ok(length) => length,
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    break;
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(failed("sent no reply", error)),
            };
            match dnswire::read(&buffer[..length]) {
                Ok(reply) => {
                    if let Some(index) = question_of(&reply, questions, &queries) {
                        came.replies[index] = Some(reply);
                    }
                }
                Err(error) => came.unreadable = Some(error),
            }
        }
    }
    Ok(came)
}

/// Which of `questions`, sent with the numbers in `queries`, `reply`
/// belongs to.
fn question_of(
    reply: &Reply,
    questions: &[(String, u16)],
    queries: &[(u16, Vec<u8>)],
) -> Option<usize> {
    questions
        .iter()
        .zip(queries)
        .position(|((name, kind), (id, _query))| {
            reply.id == *id && reply.question == *name && reply.kind == *kind
        })
}

/// Sends one query over TCP; the server's reply.
fn by_stream(server: SocketAddr, name: &str, kind: u16) -> Result<Reply, String> {
    let failed = |error: std::io::Error| {
        format!(
            "{} sent no whole reply over TCP, which one too long for UDP needs: {error}",
            server.ip()
        )
    };
    let id = u16::from_be_bytes(secret::random_bytes()?);
    let query = dnswire::query(id, name, kind)?;
    let length =
        u16::try_from(query.len()).map_err(|error| format!("a DNS query is too long: {error}"))?;
    let mut stream = TcpStream::connect_timeout(&server, STREAM_WAIT).map_err(failed)?;
    stream.set_read_timeout(Some(STREAM_WAIT)).map_err(failed)?;
    stream
        .set_write_timeout(Some(STREAM_WAIT))
        .map_err(failed)?;
    stream
        .write_all(&[&length.to_be_bytes()[..], &query].concat())
        .map_err(failed)?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).map_err(failed)?;
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut message).map_err(failed)?;
    let reply = dnswire::read(&message)
        .map_err(|error| format!("{} sent a reply that cannot be read: {error}", server.ip()))?;
    if (reply.id, reply.question.as_str(), reply.kind) != (id, name, kind) {
        return Err(format!("{} replied to another question", server.ip()));
    }
    Ok(reply)
}

/// The DNS servers that `text`, a resolv.conf, names, but those with an
/// address of one network segment only, which has no meaning without the
/// name of the segment's interface; and what is wrong with the lines that
/// are left out.
pub fn own_servers(text: &str) -> (BTreeSet<IpAddr>, Vec<String>) {
    let mut servers = BTreeSet::new();
    let mut problems = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        if let Some(server) = words.next().filter(|server| !server.contains('%')) {
            match server.parse::<IpAddr>() {
                Ok(server) => {
                    servers.insert(server);
                }
                Err(error) => problems.push(format!(
                    "{RESOLV_CONF} names '{server}' as a DNS server: {error}"
                )),
            }
        }
    }
    (servers, problems)
}

/// The addresses of each name in `text`, a hosts file, by the name in lower
/// case, and what is wrong with the lines that are left out.
pub fn in_hosts(text: &str) -> (BTreeMap<String, BTreeSet<IpAddr>>, Vec<String>) {
    let mut names: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    let mut problems = Vec::new();
    for line in text.lines() {
        let entry = match line.split_once('#') {
            Some((entry, _comment)) => entry,
            None => line,
        };
        let mut words = entry.split_whitespace();
        let Some(address) = words.next().filter(|address| !address.contains('%')) else {
            continue;
        };
        match address.parse::<IpAddr>() {
            Ok(address) => {
                for name in words {
                    names
                        .entry(name.to_ascii_lowercase())
                        .or_default()
                        .insert(address);
                }
            }
            Err(error) => problems.push(format!("{HOSTS} has the address '{address}': {error}")),
        }
    }
    (names, problems)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dnswire::tests::{FOUND, address, reply};
    use std::net::TcpListener;
    use std::sync::mpsc;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The number of `query`, the name in it and its record type.
    fn in_query(query: &[u8]) -> (u16, String, u16) {
        let id = u16::from_be_bytes([query[0], query[1]]);
        let mut name = String::new();
        let mut at = 12;
        while query[at] != 0 {
            let end = at + 1 + usize::from(query[at]);
            if !name.is_empty() {
                name.push('.');
            }
            name.push_str(std::str::from_utf8(&query[at + 1..end]).unwrap());
            at = end;
        }
        let kind = u16::from_be_bytes([query[at + 1], query[at + 2]]);
        (id, name, kind)
    }

    /// A DNS server on this machine that sends back the datagrams `respond`
    /// makes of each query, until its sender is dropped.
    fn server(
        respond: impl Fn(u16, &str, u16) -> Vec<Vec<u8>> + Send + 'static,
    ) -> (SocketAddr, mpsc::Sender<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let at = socket.local_addr().unwrap();
        let (stop, stopped) = mpsc::channel::<()>();
        thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while stopped.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
                let received = socket.recv_from(&mut buffer);
                if received.is_err() {
                    continue;
                }
                let (length, client) = received.unwrap();
                let (id, name, kind) = in_query(&buffer[..length]);
                for datagram in respond(id, &name, kind) {
                    socket.send_to(&datagram, client).unwrap();
                }
            }
        });
        (at, stop)
    }

    fn a(name: &str) -> (String, u16) {
        (name.to_owned(), A)
    }

    /// The names n0.example.com on, each with a query for its IPv4 address.
    fn numbered(count: u32) -> Vec<(String, u16)> {
        (0..count)
            .map(|number| a(&format!("n{number}.example.com")))
            .collect()
    }

    const SOON: [Duration; 2] = [Duration::from_millis(200); 2];

    #[test]
    fn many_names_are_looked_up_over_one_socket() {
        let (at, _stop) = server(|id, name, kind| {
            let number = name[1..name.find('.').unwrap()].parse::<u32>().unwrap();
            let record = address(name, 300, &format!("203.0.113.{number}"));
            vec![reply(id, FOUND, name, kind, &[record])]
        });
        let replies = look_up(at, &numbered(250), &PATIENT);
        assert_eq!(replies.len(), 250);
        for (number, reply) in replies.iter().enumerate() {
            let expected = ip(&format!("203.0.113.{number}"));
            assert_eq!(reply.as_ref().unwrap().addresses, [(expected, 300)]);
        }
    }

    #[test]
    fn replies_to_other_queries_are_passed_over() {
        let (at, _stop) = server(|id, name, kind| {
            let forged = |id: u16, name: &str, kind: u16| {
                reply(id, FOUND, name, kind, &[address(name, 300, "10.0.0.5")])
            };
            vec![
                forged(id.wrapping_add(1), name, kind),
                forged(id, "other.example.com", kind),
                forged(id, name, AAAA),
                b"no message".to_vec(),
                reply(id, FOUND, name, kind, &[address(name, 300, "203.0.113.5")]),
            ]
        });
        let replies = look_up(at, &[a("files.example.com")], &PATIENT);
        assert_eq!(
            replies[0].as_ref().unwrap().addresses,
            [(ip("203.0.113.5"), 300)]
        );
    }

    #[test]
    fn a_lost_query_is_sent_again() {
        let seen = std::sync::atomic::AtomicU32::new(0);
        let (at, _stop) = server(move |id, name, kind| {
            match seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed) {
                0 => Vec::new(),
                _ => vec![reply(id, FOUND, name, kind, &[])],
            }
        });
        let waits = [SOON[0], PATIENT[1], PATIENT[2]];
        let replies = look_up(at, &[a("files.example.com")], &waits);
        assert!(replies[0].as_ref().unwrap().settled);
    }

    #[test]
    fn a_silent_server_is_waited_for_once_however_many_the_names() {
        let (silent, _stop) = server(|_id, _name, _kind| Vec::new());
        let began = Instant::now();
        let replies = look_up(silent, &numbered(350), &SOON);
        assert_eq!(replies.len(), 350);
        for reply in &replies {
            let why = reply.as_ref().unwrap_err();
            assert_eq!(why, "127.0.0.1 sent no reply within 0 s");
        }
        assert!(began.elapsed() < 2 * SOON.iter().sum::<Duration>());
        let (garbled, _stop) = server(|_id, _name, _kind| vec![b"no message".to_vec()]);
        let replies = look_up(garbled, &[a("files.example.com")], &SOON);
        let why = replies[0].as_ref().unwrap_err();
        assert!(why.contains("but one that cannot be read"), "{why}");
    }

    #[test]
    fn a_reply_too_long_for_a_datagram_comes_over_tcp() {
        // Windows keeps whole ranges of ports from datagrams alone, and hands
        // out 16384 ports one after the other.
        let (listener, datagrams) = (0..16384)
            .find_map(|_attempt| {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let same_port = UdpSocket::bind(listener.local_addr().unwrap());
                same_port.is_ok().then(|| (listener, same_port.unwrap()))
            })
            .unwrap();
        let at = listener.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            let (length, client) = datagrams.recv_from(&mut buffer).unwrap();
            let (id, name, kind) = in_query(&buffer[..length]);
            let cut = reply(id, 0x8380, &name, kind, &[]);
            datagrams.send_to(&cut, client).unwrap();
            let (mut stream, _client) = listener.accept().unwrap();
            let mut length = [0u8; 2];
            stream.read_exact(&mut length).unwrap();
            let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut query).unwrap();
            let (id, name, kind) = in_query(&query);
            let records: Vec<Vec<u8>> = (0..200)
                .map(|last| address(&name, 60, &format!("203.0.113.{last}")))
                .collect();
            let whole = reply(id, FOUND, &name, kind, &records);
            let length = (whole.len() as u16).to_be_bytes();
            stream.write_all(&[&length[..], &whole].concat()).unwrap();
        });
        let replies = look_up(at, &[a("files.example.com")], &PATIENT);
        assert_eq!(replies[0].as_ref().unwrap().addresses.len(), 200);
    }

    #[test]
    fn a_name_without_an_address_says_what_each_server_said() {
        let name = "files.example.com";
        let said = |server: &str, flags: u16, records: &[Vec<u8>]| {
            let message = reply(1, flags, name, A, records);
            (ip(server), dnswire::read(&message).unwrap())
        };
        let mut found = Found {
            name: name.to_owned(),
            ..Found::default()
        };
        assert_eq!(
            found.problem().as_deref(),
            Some("there is no DNS server to look it up at")
        );
        found.replies = vec![
            said("10.0.0.53", FOUND, &[]),
            said("10.0.0.53", FOUND, &[]),
            said("1.1.1.1", 0x8182, &[]),
            said("192.168.1.3", FOUND, &[address(name, 60, "0.0.0.0")]),
        ];
        found.failures = vec!["9.9.9.9 sent no reply within 5 s".to_owned(); 2];
        assert_eq!(
            found.problem().as_deref(),
            Some(
                "10.0.0.53 has no address for it; 1.1.1.1 could not look it up; \
                 192.168.1.3 gave 0.0.0.0 for it, as for a name it blocks; \
                 9.9.9.9 sent no reply within 5 s"
            )
        );
        let mut answered = found.clone();
        let given = [address(name, 60, "10.0.0.5")];
        answered.replies.push(said("10.0.0.54", FOUND, &given));
        assert_eq!(answered.problem(), None);
        found.hosts.insert(ip("10.0.0.5"));
        assert_eq!(found.problem(), None);
    }

    #[test]
    fn the_servers_own_settings_are_read() {
        let text = "# made by a network manager\nsearch lan\nnameserver 127.0.0.11\n\
                    nameserver fe80::1%eth0\nnameserver 2001:db8::53\noptions ndots:0\n";
        let own = BTreeSet::from([ip("127.0.0.11"), ip("2001:db8::53")]);
        assert_eq!(own_servers(text), (own, Vec::new()));
        let (servers, problems) = own_servers("nameserver resolver.lan\nnameserver 10.0.0.53");
        assert_eq!(servers, [ip("10.0.0.53")].into());
        assert!(problems[0].contains("'resolver.lan'"), "{problems:?}");
        let hosts = "127.0.0.1 localhost\n10.0.0.5\tFiles.Example.com files # the file server\n\
                     nonsense files.example.com\n# 10.0.0.6 other.example.com\n\
                     2001:db8::5 files.example.com\n";
        let (names, problems) = in_hosts(hosts);
        assert_eq!(
            names["files.example.com"],
            [ip("10.0.0.5"), ip("2001:db8::5")].into()
        );
        assert!(!names.contains_key("other.example.com"));
        assert!(problems[0].contains("'nonsense'"), "{problems:?}");
    }
}
