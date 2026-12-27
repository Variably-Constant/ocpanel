//! Keeps the firewall's sets of domain names' addresses current. ocpanel
//! gets the addresses of the names in the rules in two ways:
//!
//! - It looks up each single name every few minutes, as a setting says, at
//!   the DNS servers the VPN gives its clients and at the server's own.
//! - It reads what those DNS servers reply to VPN clients. Such a reply waits
//!   in the firewall until its addresses are in the sets, so a client's first
//!   connection already meets the rule.
//!
//! One thread, [`Watch::run`], has the table of the addresses and alone
//! fills the sets; the others send it messages. What it does on the host is
//! behind [`Host`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use subetha_core::SwapCell;

use crate::alerts::is_private;
use crate::clock;
use crate::console::log_warn;
use crate::dnslookup::Found;
use crate::dnswire::{self, Packet, Reply, Sent, Streamed};
use crate::domains::{
    self, Domain, Filled, Followed, Given, Limits, Names, SHORTEST_STAY, Table, countable,
};
use crate::files;

/// How often the sets are filled anew, which takes out what no longer
/// counts, and the single names that are due looked up.
const EVERY: Duration = Duration::from_secs(60);

/// How long a change waits for others before the pages show it, and before
/// it is saved: so many seconds for each so many addresses, or part of
/// them, since both copy the whole table.
const SHOWN_AFTER: (u64, usize) = (1, 250_000);
const SAVED_AFTER: (u64, usize) = (5, 50_000);

/// The seconds after which the addresses' times are saved while no address
/// is new.
const TIMES_SAVED_AFTER: u64 = 600;

/// How long a stop waits for the addresses to be saved, well within the ten
/// seconds that container engines give a server to stop.
const LONGEST_SAVE: Duration = Duration::from_secs(3);

/// The seconds after which packets no longer wait for a lookup, whose thread
/// must have failed.
const LONGEST_CHECK: u64 = 30;

/// The most hosts kept that stand in for names in the rules. One more starts
/// the list over, since whoever has a domain of their own below one in a rule
/// can name a new host each time.
const MOST_STAND_INS: usize = 1000;

/// The most packets to one VPN client that wait for lookups at a time, and
/// the most names looked up for them. Further ones go on unread, so a client
/// that gets very many replies keeps no other client's waiting.
const MOST_FOR_ONE: usize = 100;

/// What a DNS server sent a VPN client about names in the rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// A whole reply.
    Reply {
        server: IpAddr,
        client: IpAddr,
        reply: Reply,
    },
    /// The names that replies over TCP are about. ocpanel looks them up at
    /// the server itself, since any part of a long reply can look like the
    /// start of another.
    Names {
        server: IpAddr,
        client: IpAddr,
        names: BTreeSet<String>,
    },
}

/// What `packet`, from a DNS server to a VPN client, has on names that
/// `names` cover; none when it has nothing on any.
pub fn heard(packet: &[u8], names: &Names) -> Result<Option<Heard>, String> {
    let gives = |reply: &Reply| {
        let some = !reply.addresses.is_empty() || !reply.hosts.is_empty();
        let mut way = std::iter::once(&reply.question).chain(&reply.aliases);
        some && way.any(|name| names.cover(name))
    };
    let Some(Packet {
        server,
        client,
        sent,
    }) = dnswire::sent(packet)?
    else {
        return Ok(None);
    };
    match sent {
        Sent::Datagram(message) if !dnswire::is_reply(message) => Ok(None),
        Sent::Datagram(message) => {
            let reply = dnswire::read(message)?;
            Ok(gives(&reply).then_some(Heard::Reply {
                server,
                client,
                reply,
            }))
        }
        Sent::Segment(segment) => {
            let mut found = BTreeSet::new();
            for part in dnswire::streamed(segment)? {
                match part {
                    Streamed::Whole(reply) if gives(&reply) => {
                        found.insert(reply.question);
                    }
                    Streamed::Whole(_other) => {}
                    // The aliases of one that goes on elsewhere can lead to a
                    // name in the rules.
                    Streamed::Begun(name) => {
                        found.insert(name);
                    }
                }
            }
            found.remove("");
            Ok((!found.is_empty()).then_some(Heard::Names {
                server,
                client,
                names: found,
            }))
        }
    }
}

/// What there is to do from now on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Orders {
    /// The rules' domain names and the VPN's DNS servers.
    pub followed: Followed,
    /// Whether this server saves the addresses, as every server but a
    /// cluster's replica does.
    pub saves: bool,
    pub limits: Limits,
}

/// What the thread that fills the sets is sent.
#[derive(Debug)]
pub enum Message {
    Follow(Orders),
    /// The saved addresses were replaced by those of the cluster's primary.
    Reread,
    /// The server stops. What is not saved yet has to be, and whether that
    /// worked is sent back.
    Save(Sender<Result<(), String>>),
    /// A waiting packet has something on names in the rules.
    Heard {
        packet: u32,
        heard: Heard,
    },
    /// Why a DNS reply to a VPN client could not be read.
    Unreadable(String),
    /// Why the replies are no longer read.
    Unread(String),
    /// What ocpanel's own lookup at `server` gave, which packets wait for.
    Checked {
        server: IpAddr,
        found: Found,
    },
    /// What the lookups of single names gave, and what is wrong with the
    /// server's own DNS settings.
    LookedUp {
        found: Vec<Found>,
        problems: Vec<String>,
    },
}

/// The host as the watch changes and reads it.
pub trait Host {
    /// Adds the addresses in `sets` to those sets.
    fn add(&mut self, sets: &Filled) -> Result<(), String>;
    /// Gives each of `sets` its addresses in place of those it has.
    fn refill(&mut self, sets: &Filled) -> Result<(), String>;
    /// Has what `servers` reply to VPN clients read from now on, and with no
    /// server nothing.
    fn read_replies(&mut self, servers: &BTreeSet<IpAddr>) -> Result<(), String>;
    /// Lets a waiting packet through.
    fn let_through(&mut self, packet: u32) -> Result<(), String>;
    /// Looks `name` up at `server`, and sends what that gave as
    /// [`Message::Checked`].
    fn check(&mut self, server: IpAddr, name: &str) -> Result<(), String>;
    /// Looks `names` up at `servers` and at the server's own DNS servers, and
    /// sends what that gave as [`Message::LookedUp`].
    fn look_up(&mut self, names: Vec<String>, servers: BTreeSet<IpAddr>) -> Result<(), String>;
}

/// ocpanel's last lookup of a single name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lookup {
    /// When, in Unix seconds.
    pub at: u64,
    /// Why it gave no address; none when it gave one.
    pub problem: Option<String>,
}

/// Why an address that a VPN client got for a name does not count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Doubt {
    /// When the client got it, in Unix seconds.
    pub at: u64,
    pub why: String,
}

/// What is known of the names in the rules, as the pages show it and the
/// portal's apps are judged by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct View {
    pub table: Table,
    /// The last lookup of each single name in the rules.
    pub lookups: BTreeMap<String, Lookup>,
    /// The last doubt about an address for each domain, for an hour.
    pub doubts: BTreeMap<Domain, Doubt>,
    /// The DNS servers whose replies to VPN clients are read.
    pub servers: BTreeSet<IpAddr>,
    /// Why the replies to VPN clients cannot be read; none while they can.
    pub unread: Option<String>,
    /// Why addresses are missing from the firewall's sets; none while they
    /// are all there.
    pub unfilled: Option<String>,
    /// The limit that addresses had to go for in the last hour.
    pub overflowed: Option<usize>,
}

/// The service's side of the watch.
#[derive(Clone)]
pub struct Watched {
    outbox: Sender<Message>,
    view: Arc<SwapCell<View>>,
}

impl Watched {
    /// What is known now.
    pub fn view(&self) -> Arc<View> {
        self.view.load_full()
    }

    /// Sends the watch `message`; an error once it has ended.
    pub fn send(&self, message: Message) -> Result<(), String> {
        self.outbox
            .send(message)
            .map_err(|error| format!("the domain names are no longer followed: {error}"))
    }

    /// Has the watch save what it has not saved yet, and waits for that.
    pub fn save(&self) -> Result<(), String> {
        let (saved, outcome) = mpsc::channel();
        self.send(Message::Save(saved))?;
        outcome
            .recv_timeout(LONGEST_SAVE)
            .map_err(|error| format!("no word that they are saved came: {error}"))?
    }
}

/// The two ends of the watch's messages and what it publishes, before it
/// runs.
pub struct Channel {
    pub watched: Watched,
    inbox: Receiver<Message>,
    /// The names in the rules, for the thread that reads the replies.
    pub names: Arc<SwapCell<Names>>,
}

impl Channel {
    pub fn new() -> Channel {
        let (outbox, inbox) = mpsc::channel();
        Channel {
            watched: Watched {
                outbox,
                view: Arc::default(),
            },
            inbox,
            names: Arc::default(),
        }
    }

    /// Where the watch's messages go.
    pub fn outbox(&self) -> Sender<Message> {
        self.watched.outbox.clone()
    }

    /// The messages sent since the last call, for a test without a watch.
    #[cfg(test)]
    pub(crate) fn sent(&self) -> Vec<Message> {
        self.inbox.try_iter().collect()
    }

    /// Has the readers see `view`, for a test without a watch.
    #[cfg(test)]
    pub(crate) fn publish(&self, view: View) {
        self.watched.view.store(Arc::new(view));
    }
}

/// A lookup at a DNS server that packets wait for.
struct Check {
    /// The VPN client whose reply it began for.
    client: IpAddr,
    /// When it began, in Unix seconds.
    since: u64,
    packets: Vec<u32>,
    /// What the packets have that counts only if the lookup gives it too.
    doubted: BTreeSet<(Domain, IpAddr)>,
}

/// A packet that waits for lookups.
struct Waiting {
    client: IpAddr,
    /// How many of them it still waits for.
    left: usize,
}

/// The private addresses in `addresses`, at least one, that a VPN client got
/// and no lookup confirmed, as a doubt names them, and the verb for them.
fn unconfirmed(addresses: &[String]) -> (String, &'static str) {
    match addresses {
        [one] => (format!("address {one}"), "it does"),
        several => {
            let more = several.len() - 1;
            (
                format!("addresses {} and {more} more", several[0]),
                "they do",
            )
        }
    }
}

/// What fails with single replies, as the log counts it.
const UNREAD: &str = "a DNS reply to a VPN client went on unread";
const UNREADABLE: &str = "a DNS reply to a VPN client could not be read";
const UNNOTED: &str = "a DNS reply's addresses could not be judged";
const UNADDED: &str = "a DNS reply's addresses could not be added to the firewall";
const UNCHECKED: &str = "a name could not be looked up while its DNS reply waited";
const UNRELEASED: &str = "a waiting DNS reply could not be let through";

/// The table of the names' addresses and everything that depends on it.
pub struct Watch<H> {
    host: H,
    inbox: Receiver<Message>,
    names: Arc<SwapCell<Names>>,
    view: Arc<SwapCell<View>>,
    /// The file the addresses are saved in.
    path: PathBuf,
    saves: bool,
    limits: Limits,
    followed: Followed,
    /// The names of every rule.
    all: Names,
    table: Table,
    /// The hosts that HTTPS records name in place of a name in the rules,
    /// each with the domains whose rules are about it for that.
    stand_ins: BTreeMap<String, BTreeMap<Domain, Given>>,
    /// The lookups under way that packets wait for, by server and name.
    checks: BTreeMap<(IpAddr, String), Check>,
    /// The packets that wait for them, by their numbers.
    waiting: BTreeMap<u32, Waiting>,
    lookups: BTreeMap<String, Lookup>,
    doubts: BTreeMap<Domain, Doubt>,
    /// The DNS servers whose replies are read; none before that is known.
    servers: Option<BTreeSet<IpAddr>>,
    unread: Option<String>,
    unfilled: Option<String>,
    /// When addresses last had to go for the limit, in Unix seconds, and the
    /// limit they had to go for.
    overflowed: Option<(u64, usize)>,
    /// Whether a lookup of single names is under way.
    looking: bool,
    /// The minutes until all of them are looked up again.
    minutes_left: u64,
    /// How often each of the faults above came since the last minute, and
    /// why the last time.
    faults: BTreeMap<&'static str, (u64, String)>,
    /// The last logged problem of each other kind.
    logged: BTreeMap<&'static str, String>,
    show_at: Option<Instant>,
    /// Whether the table is another than the saved one, when it is saved
    /// next, and when it was last, in Unix seconds.
    changed: bool,
    save_at: Option<Instant>,
    saved: u64,
}

impl<H: Host> Watch<H> {
    /// A watch with the addresses saved at `path`, for the messages and the
    /// readers of `channel`.
    pub fn open(host: H, channel: Channel, path: PathBuf) -> Watch<H> {
        let mut watch = Watch {
            host,
            inbox: channel.inbox,
            names: channel.names,
            view: channel.watched.view,
            path,
            saves: false,
            limits: Limits::default(),
            followed: Followed::default(),
            all: Names::default(),
            table: Table::default(),
            stand_ins: BTreeMap::new(),
            checks: BTreeMap::new(),
            waiting: BTreeMap::new(),
            lookups: BTreeMap::new(),
            doubts: BTreeMap::new(),
            servers: None,
            unread: None,
            unfilled: None,
            overflowed: None,
            looking: false,
            minutes_left: 0,
            faults: BTreeMap::new(),
            logged: BTreeMap::new(),
            show_at: None,
            changed: false,
            save_at: None,
            saved: 0,
        };
        watch.reread();
        watch.show();
        watch
    }

    /// Runs until nothing can send it a message any more.
    pub fn run(mut self) {
        let mut minute = Instant::now() + EVERY;
        loop {
            let next = [self.show_at, self.save_at]
                .into_iter()
                .flatten()
                .fold(minute, Instant::min);
            let wait = next.saturating_duration_since(Instant::now());
            let message = match self.inbox.recv_timeout(wait) {
                Ok(message) => Some(message),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            let now = match clock::now() {
                Ok(now) => now,
                Err(error) => {
                    log_warn!(
                        "helper",
                        "the domain names in the firewall's rules are no longer followed: {error}"
                    );
                    return;
                }
            };
            if let Some(message) = message {
                self.take(message, now);
            }
            let moment = Instant::now();
            if minute <= moment {
                self.each_minute(now);
                minute = moment + EVERY;
            }
            if self.show_at.is_some_and(|due| due <= moment) {
                self.show();
            }
            if self.save_at.is_some_and(|due| due <= moment) {
                self.save(now);
            }
        }
    }

    /// Logs `problem`, of the kind `kind`, unless it is the one of its kind
    /// that was logged last; none ends that one.
    fn log(&mut self, kind: &'static str, problem: Option<String>) {
        match problem {
            None => {
                self.logged.remove(kind);
            }
            Some(problem) => {
                if self.logged.get(kind) != Some(&problem) {
                    log_warn!("helper", "domain names: {problem}");
                    self.logged.insert(kind, problem);
                }
            }
        }
    }

    /// Counts a fault with a single reply, which the next minute logs.
    fn fault(&mut self, what: &'static str, why: String) {
        let fault = self.faults.entry(what).or_default();
        *fault = (fault.0 + 1, why);
    }

    fn take(&mut self, message: Message, now: u64) {
        match message {
            Message::Follow(orders) => self.follow(orders, now),
            Message::Reread => {
                self.reread();
                self.refill(now);
            }
            Message::Save(saved) => {
                if self.changed || self.logged.contains_key("save") {
                    self.save(now);
                }
                let outcome = match self.logged.get("save") {
                    Some(problem) => Err(problem.clone()),
                    None => Ok(()),
                };
                if let Err(error) = saved.send(outcome) {
                    log_warn!(
                        "helper",
                        "domain names: nothing waits for the save: {error}"
                    );
                }
            }
            Message::Heard { packet, heard } => self.hear(packet, heard, now),
            Message::Unreadable(why) => self.fault(UNREADABLE, why),
            Message::Unread(why) => {
                // The kernel drops what waits in a queue that closes.
                self.waiting.clear();
                for check in self.checks.values_mut() {
                    check.packets.clear();
                }
                self.servers = None;
                self.log("read", Some(why.clone()));
                self.unread = Some(why);
            }
            Message::Checked { server, found } => self.checked(server, &found, now),
            Message::LookedUp { found, problems } => {
                self.looking = false;
                self.log(
                    "settings",
                    (!problems.is_empty()).then(|| problems.join("; ")),
                );
                let exact = self.followed.exact();
                for found in found.iter().filter(|found| exact.contains(&found.name)) {
                    self.looked_up(found, now);
                }
            }
        }
        self.show_soon();
    }

    /// The moment to do what waits `seconds` for each `addresses` in the
    /// table, or part of them.
    fn after(&self, (seconds, addresses): (u64, usize)) -> Option<Instant> {
        let parts = self.table.count().div_ceil(addresses).max(1) as u64;
        Some(Instant::now() + Duration::from_secs(seconds * parts))
    }

    fn show_soon(&mut self) {
        if self.show_at.is_none() {
            self.show_at = self.after(SHOWN_AFTER);
        }
    }

    /// Publishes what is known.
    fn show(&mut self) {
        self.show_at = None;
        self.view.store(Arc::new(View {
            table: self.table.clone(),
            lookups: self.lookups.clone(),
            doubts: self.doubts.clone(),
            servers: self.servers.iter().flatten().copied().collect(),
            unread: self.unread.clone(),
            unfilled: self.unfilled.clone(),
            overflowed: self.overflowed.map(|(_at, most)| most),
        }));
    }

    /// Adds the saved addresses to the table.
    fn reread(&mut self) {
        let problem = match files::read_json::<Table>(&self.path) {
            Ok(saved) => {
                self.table.merge(&saved);
                None
            }
            Err(error) => Some(format!("the saved addresses cannot be read: {error}")),
        };
        self.log("saved", problem);
    }

    fn save_soon(&mut self) {
        self.changed = true;
        if self.save_at.is_none() {
            self.save_at = self.after(SAVED_AFTER);
        }
    }

    /// Saves the addresses, on a server that does.
    fn save(&mut self, now: u64) {
        self.save_at = None;
        self.saved = now;
        self.changed = false;
        if !self.saves {
            return;
        }
        let problem = files::write_private_json(&self.path, &self.table)
            .err()
            .map(|error| format!("the addresses cannot be saved: {error}"));
        self.log("save", problem);
    }

    /// Goes on as `orders` say. A single name that is new is looked up at
    /// once.
    fn follow(&mut self, orders: Orders, now: u64) {
        let exact = orders.followed.exact();
        let new: Vec<String> = exact.difference(&self.followed.exact()).cloned().collect();
        self.saves = orders.saves;
        self.limits = orders.limits;
        self.minutes_left = self.minutes_left.min(self.limits.minutes);
        self.followed = orders.followed;
        self.all = Names::of(self.followed.domains());
        self.lookups.retain(|name, _lookup| exact.contains(name));
        let domains = self.followed.domains();
        self.doubts
            .retain(|domain, _doubt| domains.contains(domain));
        self.publish_names();
        self.read_replies();
        if self.make_room(now) {
            self.save_soon();
        }
        self.refill(now);
        if !new.is_empty() {
            self.look_up(new);
        }
    }

    /// Tells the reader of the replies the names in the rules, and the hosts
    /// that stand in for them.
    fn publish_names(&self) {
        let mut names = self.all.clone();
        names.add(self.stand_ins.keys());
        self.names.store(Arc::new(names));
    }

    /// Has the replies of the VPN's DNS servers read while a rule names a
    /// domain name.
    fn read_replies(&mut self) {
        let servers = match self.all.is_empty() {
            true => BTreeSet::new(),
            false => self.followed.servers.clone(),
        };
        if self.servers.as_ref() == Some(&servers) {
            return;
        }
        self.unread = self.host.read_replies(&servers).err();
        self.servers = self.unread.is_none().then_some(servers);
        self.log("read", self.unread.clone());
    }

    /// Fills every set anew.
    fn refill(&mut self, now: u64) {
        let sets = self.table.sets(&self.followed, now);
        self.unfilled = match sets.is_empty() {
            true => None,
            false => self.host.refill(&sets).err(),
        };
        self.log("fill", self.unfilled.clone());
    }

    /// Looks `names` up; whether that began.
    fn look_up(&mut self, names: Vec<String>) -> bool {
        let problem = self
            .host
            .look_up(names, self.followed.servers.clone())
            .err();
        let began = problem.is_none();
        self.log("look up", problem);
        began
    }

    /// Looks the single names up when they are due, and before that those
    /// whose last lookup gave no address.
    fn look_up_due(&mut self) {
        self.minutes_left = self.minutes_left.saturating_sub(1);
        if self.looking {
            return;
        }
        let due = self.minutes_left == 0;
        let missing = |name: &String| {
            self.lookups
                .get(name)
                .is_none_or(|lookup| lookup.problem.is_some())
        };
        let names: Vec<String> = self
            .followed
            .exact()
            .into_iter()
            .filter(|name| due || missing(name))
            .collect();
        if names.is_empty() {
            return;
        }
        self.looking = self.look_up(names);
        if due && self.looking {
            self.minutes_left = self.limits.minutes;
        }
    }

    /// Takes out what no longer counts and looks up the names that are due.
    fn each_minute(&mut self, now: u64) {
        if self.table.forget(now, &self.followed.dated) {
            self.save_soon();
        } else if self.changed && now >= self.saved + TIMES_SAVED_AFTER {
            self.save(now);
        }
        let hosts = self.stand_ins.len();
        self.stand_ins.retain(|_host, domains| {
            domains.retain(|_domain, given| given.until > now);
            !domains.is_empty()
        });
        if self.stand_ins.len() != hosts {
            self.publish_names();
        }
        self.doubts
            .retain(|_domain, doubt| doubt.at + SHORTEST_STAY > now);
        self.overflowed = self
            .overflowed
            .filter(|(at, _most)| at + SHORTEST_STAY > now);
        let lost: Vec<(IpAddr, String)> = self
            .checks
            .iter()
            .filter(|(_key, check)| check.since + LONGEST_CHECK < now)
            .map(|(key, _check)| key.clone())
            .collect();
        for key in lost {
            self.go_on(&key);
            self.fault(UNCHECKED, format!("{} did not come back", key.1));
        }
        for (what, (times, why)) in std::mem::take(&mut self.faults) {
            log_warn!(
                "helper",
                "domain names: {what}, {times} times in the last minute; the last time: {why}"
            );
        }
        self.read_replies();
        self.refill(now);
        self.look_up_due();
        self.show_soon();
    }

    /// Whether another packet to `client` can wait, for lookups of `names` at
    /// `server`.
    fn has_room(&self, server: IpAddr, client: IpAddr, names: &BTreeSet<String>) -> bool {
        let packets = self.waiting.values().filter(|one| one.client == client);
        let under_way = self.checks.values().filter(|one| one.client == client);
        let new = names
            .iter()
            .filter(|name| !self.checks.contains_key(&(server, (*name).clone())));
        packets.count() < MOST_FOR_ONE && under_way.count() + new.count() <= MOST_FOR_ONE
    }

    /// Takes in what a waiting packet has. It goes on at once, or after
    /// ocpanel's own lookup when that has to give its addresses too.
    fn hear(&mut self, packet: u32, heard: Heard, now: u64) {
        let (server, client, names, doubted) = match heard {
            Heard::Names {
                server,
                client,
                names,
            } => (server, client, names, BTreeSet::new()),
            Heard::Reply {
                server,
                client,
                reply,
            } => {
                let doubted = match self.note(server, &reply, false, now) {
                    Ok(doubted) => doubted,
                    Err(error) => {
                        self.fault(UNNOTED, error);
                        BTreeSet::new()
                    }
                };
                if doubted.is_empty() {
                    return self.let_through(packet);
                }
                (server, client, BTreeSet::from([reply.question]), doubted)
            }
        };
        if !self.has_room(server, client, &names) {
            let why = format!("{MOST_FOR_ONE} replies to {client}, or lookups for them, waited");
            self.fault(UNREAD, why);
            return self.let_through(packet);
        }
        let known = !doubted.is_empty()
            && doubted
                .iter()
                .all(|(domain, address)| self.table.counts(domain, *address, now));
        if known {
            self.let_through(packet);
        } else {
            let left = names.len();
            self.waiting.insert(packet, Waiting { client, left });
        }
        for name in names {
            let key = (server, name);
            let new = !self.checks.contains_key(&key);
            let check = self.checks.entry(key.clone()).or_insert_with(|| Check {
                client,
                since: now,
                packets: Vec::new(),
                doubted: BTreeSet::new(),
            });
            check.packets.extend((!known).then_some(packet));
            check.doubted.extend(doubted.iter().cloned());
            if new && let Err(error) = self.host.check(server, &key.1) {
                self.fault(UNCHECKED, error);
                self.go_on(&key);
            }
        }
    }

    fn let_through(&mut self, packet: u32) {
        if let Err(error) = self.host.let_through(packet) {
            self.fault(UNRELEASED, error);
        }
    }

    /// Ends the lookup `key` and lets the packets through that waited for no
    /// other; what they have that counts only if the lookup gave it too.
    fn go_on(&mut self, key: &(IpAddr, String)) -> BTreeSet<(Domain, IpAddr)> {
        let Some(check) = self.checks.remove(key) else {
            return BTreeSet::new();
        };
        for packet in check.packets {
            let Some(waiting) = self.waiting.get_mut(&packet) else {
                continue;
            };
            waiting.left -= 1;
            if waiting.left == 0 {
                self.waiting.remove(&packet);
                self.let_through(packet);
            }
        }
        check.doubted
    }

    /// Takes in what ocpanel's own lookup of a name at `server` gave, then
    /// lets the packets through that wait for it.
    fn checked(&mut self, server: IpAddr, found: &Found, now: u64) {
        for (_server, reply) in &found.replies {
            if let Err(error) = self.note(server, reply, true, now) {
                self.fault(UNNOTED, error);
            }
        }
        let doubted = self.go_on(&(server, found.name.clone()));
        let mut left: BTreeMap<Domain, Vec<String>> = BTreeMap::new();
        for (domain, address) in doubted {
            if !self.table.counts(&domain, address, now) {
                left.entry(domain).or_default().push(address.to_string());
            }
        }
        for (domain, addresses) in left {
            let (what, they) = unconfirmed(&addresses);
            let own = match found.failures.first() {
                None => format!("did not, so {they} not count"),
                Some(why) => format!("failed, so {they} not count: {why}"),
            };
            let why = format!(
                "{server} gave a VPN client the private {what} for {}; ocpanel's own lookup there {own}",
                found.name
            );
            if !self.doubts.contains_key(&domain) {
                log_warn!("helper", "domain names: {why}");
            }
            self.doubts.insert(domain, Doubt { at: now, why });
        }
    }

    /// Takes in what the lookup of a single name gave.
    fn looked_up(&mut self, found: &Found, now: u64) {
        for (server, reply) in &found.replies {
            if let Err(error) = self.note(*server, reply, true, now) {
                self.fault(UNNOTED, error);
            }
        }
        let from_hosts: Vec<(IpAddr, u32)> =
            found.hosts.iter().map(|address| (*address, 0)).collect();
        let domains = self
            .all
            .covering(&found.name)
            .into_iter()
            .map(|domain| (domain, found.name.clone()))
            .collect();
        self.count(&domains, &from_hosts, now);
        self.lookups.insert(
            found.name.clone(),
            Lookup {
                at: now,
                problem: found.problem(),
            },
        );
    }

    /// The domains whose rules `reply` is about, each with the name in them:
    /// one on its way from the question to the addresses, or one that a host
    /// on that way stands in for.
    fn concerned(&self, reply: &Reply, now: u64) -> BTreeMap<Domain, String> {
        let mut concerned = BTreeMap::new();
        for name in std::iter::once(&reply.question).chain(&reply.aliases) {
            for domain in self.all.covering(name) {
                concerned.entry(domain).or_insert_with(|| name.clone());
            }
            for (domain, given) in self.stand_ins.get(name).into_iter().flatten() {
                if given.until > now {
                    concerned
                        .entry(domain.clone())
                        .or_insert_with(|| given.name.clone());
                }
            }
        }
        concerned
    }

    /// Has the addresses in `reply`, which `server` sent, count for the
    /// domains it is about. A public DNS server's private address, which
    /// would open a host inside, counts only from a reply to ocpanel's `own`
    /// lookup, since a forged reply to a client would else open any; the
    /// addresses left out for that are returned.
    fn note(
        &mut self,
        server: IpAddr,
        reply: &Reply,
        own: bool,
        now: u64,
    ) -> Result<BTreeSet<(Domain, IpAddr)>, String> {
        let mut doubted = BTreeSet::new();
        let concerned = self.concerned(reply, now);
        if concerned.is_empty() {
            return Ok(doubted);
        }
        self.stand_in(&reply.hosts, &concerned, now);
        let outside = !own && !is_private(server)?;
        let mut given = Vec::new();
        for (address, seconds) in &reply.addresses {
            if !countable(*address) {
                continue;
            }
            if outside && is_private(*address)? {
                let half = now + SHORTEST_STAY / 2;
                doubted.extend(
                    concerned
                        .keys()
                        .filter(|domain| !self.table.counts(domain, *address, half))
                        .map(|domain| (domain.clone(), *address)),
                );
            } else {
                given.push((*address, *seconds));
            }
        }
        self.count(&concerned, &given, now);
        Ok(doubted)
    }

    /// Has each of `hosts` stand in for the names in `concerned`.
    fn stand_in(&mut self, hosts: &[String], concerned: &BTreeMap<Domain, String>, now: u64) {
        let mut new = false;
        for host in hosts {
            if !self.stand_ins.contains_key(host) {
                new = true;
                if self.stand_ins.len() >= MOST_STAND_INS {
                    self.stand_ins.clear();
                }
            }
            let stands_for = self.stand_ins.entry(host.clone()).or_default();
            for (domain, name) in concerned {
                stands_for.insert(domain.clone(), Given::new(name, 0, now));
            }
        }
        if new {
            self.publish_names();
        }
    }

    /// Has each of `addresses`, with the seconds DNS lets it be kept, count
    /// for each of `domains`, and adds those that did not count yet to the
    /// firewall's sets.
    fn count(&mut self, domains: &BTreeMap<Domain, String>, addresses: &[(IpAddr, u32)], now: u64) {
        let mut new = false;
        let mut sets = Filled::new();
        for (address, seconds) in addresses {
            for (domain, name) in domains {
                self.changed = true;
                if !self
                    .table
                    .note(domain, *address, Given::new(name, *seconds, now))
                {
                    continue;
                }
                new = true;
                for (end, covered) in &self.followed.ends {
                    if covered.contains(domain) {
                        sets.entry(domains::set_for(end, *address))
                            .or_default()
                            .insert(*address);
                    }
                }
            }
        }
        if !new {
            return;
        }
        self.save_soon();
        if self.make_room(now) {
            self.refill(now);
        } else if !sets.is_empty()
            && let Err(error) = self.host.add(&sets)
        {
            self.unfilled = Some(error.clone());
            self.fault(UNADDED, error);
        }
    }

    /// Keeps the table within the limit the settings give; whether addresses
    /// had to go for that.
    fn make_room(&mut self, now: u64) -> bool {
        let most = self.limits.addresses;
        let dropped = self.table.thin_out(most);
        if dropped {
            if self.overflowed.is_none() {
                log_warn!(
                    "helper",
                    "domain names: the names in the firewall's rules have more than {} addresses, so ocpanel goes on with half as many, those DNS gave last for each name",
                    crate::units::count(most as u64)
                );
            }
            self.overflowed = Some((now, most));
        }
        dropped
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dnswire::tests::{FOUND, address, alias, in_stream, ipv4, reply};
    use crate::domains::tests::{domain, followed};
    use crate::testdir::TestDir;

    /// A host that keeps what the watch has it do.
    #[derive(Default)]
    struct Stand {
        added: Vec<Filled>,
        filled: Vec<Filled>,
        servers: Vec<BTreeSet<IpAddr>>,
        through: Vec<u32>,
        checks: Vec<(IpAddr, String)>,
        looked_up: Vec<Vec<String>>,
        /// Why nothing it is told to do works.
        broken: Option<String>,
    }

    impl Stand {
        fn done(&self) -> Result<(), String> {
            match &self.broken {
                Some(why) => Err(why.clone()),
                None => Ok(()),
            }
        }
    }

    impl Host for Stand {
        fn add(&mut self, sets: &Filled) -> Result<(), String> {
            self.added.push(sets.clone());
            self.done()
        }

        fn refill(&mut self, sets: &Filled) -> Result<(), String> {
            self.filled.push(sets.clone());
            self.done()
        }

        fn read_replies(&mut self, servers: &BTreeSet<IpAddr>) -> Result<(), String> {
            self.servers.push(servers.clone());
            self.done()
        }

        fn let_through(&mut self, packet: u32) -> Result<(), String> {
            self.through.push(packet);
            self.done()
        }

        fn check(&mut self, server: IpAddr, name: &str) -> Result<(), String> {
            self.checks.push((server, name.to_owned()));
            self.done()
        }

        fn look_up(
            &mut self,
            names: Vec<String>,
            _servers: BTreeSet<IpAddr>,
        ) -> Result<(), String> {
            self.looked_up.push(names);
            self.done()
        }
    }

    /// The VPN client that gets the replies.
    const CLIENT: &str = "192.168.255.40";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn ips(list: &[&str]) -> BTreeSet<IpAddr> {
        list.iter().map(|text| ip(text)).collect()
    }

    /// The message to follow `domains` as the destination of rule 7, within
    /// `limits`.
    fn follow_within(limits: Limits, domains: &[&str]) -> Message {
        Message::Follow(Orders {
            followed: followed(domains),
            saves: true,
            limits,
        })
    }

    fn follow(domains: &[&str]) -> Message {
        follow_within(Limits::default(), domains)
    }

    /// What the lookup of `name` at 1.1.1.1 gave.
    fn found(name: &str, addresses: &[&str]) -> Found {
        let records: Vec<Vec<u8>> = addresses
            .iter()
            .map(|text| address(name, 60, text))
            .collect();
        Found {
            name: name.to_owned(),
            replies: vec![(ip("1.1.1.1"), read(name, &records))],
            ..Found::default()
        }
    }

    fn looked_up(found: Vec<Found>) -> Message {
        Message::LookedUp {
            found,
            problems: Vec::new(),
        }
    }

    /// A watch that follows `domains` as the destination of rule 7, and what
    /// the service has of it.
    fn watch(dir: &TestDir, domains: &[&str]) -> (Watch<Stand>, Watched) {
        let channel = Channel::new();
        let watched = channel.watched.clone();
        let path = dir.path().join(domains::FILE);
        let mut watch = Watch::open(Stand::default(), channel, path);
        watch.take(follow(domains), 100);
        (watch, watched)
    }

    /// The reply about `name` with `records`.
    fn read(name: &str, records: &[Vec<u8>]) -> Reply {
        dnswire::read(&reply(1, FOUND, name, dnswire::A, records)).unwrap()
    }

    /// The reply of `server` that `name` has `addresses`, for a minute.
    fn from(server: &str, name: &str, addresses: &[&str]) -> Heard {
        let records: Vec<Vec<u8>> = addresses
            .iter()
            .map(|text| address(name, 60, text))
            .collect();
        Heard::Reply {
            server: ip(server),
            client: ip(CLIENT),
            reply: read(name, &records),
        }
    }

    /// That 10.0.0.53 sent `client` replies about `names` over TCP.
    fn over_tcp(client: &str, names: BTreeSet<String>) -> Heard {
        Heard::Names {
            server: ip("10.0.0.53"),
            client: ip(client),
            names,
        }
    }

    /// `names` as a packet has them.
    fn named(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn hears(watch: &mut Watch<Stand>, packet: u32, heard: Heard, now: u64) {
        watch.take(Message::Heard { packet, heard }, now);
    }

    /// That ocpanel's own lookup of `name` at `server` gave `addresses`.
    fn checked(server: &str, name: &str, addresses: &[&str]) -> Message {
        let Heard::Reply { reply, .. } = from(server, name, addresses) else {
            panic!("it is a whole reply");
        };
        Message::Checked {
            server: ip(server),
            found: Found {
                name: name.to_owned(),
                replies: vec![(ip(server), reply)],
                ..Found::default()
            },
        }
    }

    fn set(name: &str, addresses: &[&str]) -> Filled {
        Filled::from([(name.to_owned(), ips(addresses))])
    }

    #[test]
    fn a_reply_on_a_name_in_the_rules_is_heard_and_any_other_is_not() {
        let names = Names::of(followed(&["*.example.com", "edge.example.net"]).domains());
        let datagram = |flags: u16, name: &str, records: &[Vec<u8>]| {
            let message = reply(9, flags, name, dnswire::A, records);
            ipv4(17, &[&[0; 8][..], &message].concat())
        };
        let hears = |packet: &[u8]| heard(packet, &names).unwrap();
        let record = [address("a.example.com", 9, "10.0.0.5")];
        let direct = datagram(FOUND, "a.example.com", &record);
        assert_eq!(
            hears(&direct),
            Some(Heard::Reply {
                server: ip("192.0.2.53"),
                client: ip(CLIENT),
                reply: dnswire::read(&direct[28..]).unwrap(),
            })
        );
        let by_alias = [
            alias("shop.example.org", 9, "edge.example.net"),
            address("edge.example.net", 9, "203.0.113.5"),
        ];
        assert!(hears(&datagram(FOUND, "shop.example.org", &by_alias)).is_some());
        let other = [address("shop.example.org", 9, "203.0.113.5")];
        for nothing in [
            datagram(FOUND, "shop.example.org", &other),
            datagram(FOUND, "a.example.com", &[]),
            datagram(0xa800, "a.example.com", &record),
            ipv4(1, b"echo"),
        ] {
            assert_eq!(hears(&nothing), None);
        }
        assert!(heard(&direct[..60], &names).is_err());
    }

    #[test]
    fn replies_over_tcp_give_only_names_to_look_up() {
        let names = Names::of(followed(&["*.example.com"]).domains());
        let hears = |bytes: &[u8]| {
            let mut header = [0u8; 20];
            header[12] = 5 << 4;
            heard(&ipv4(6, &[&header[..], bytes].concat()), &names).unwrap()
        };
        let message = |name: &str, records: &[Vec<u8>]| {
            in_stream(&reply(9, FOUND, name, dnswire::A, records))
        };
        let names = |names: &[&str]| {
            Some(Heard::Names {
                server: ip("192.0.2.53"),
                client: ip(CLIENT),
                names: named(names),
            })
        };
        let whole = message("a.example.com", &[address("a.example.com", 9, "10.0.0.5")]);
        let other = message(
            "shop.example.org",
            &[address("shop.example.org", 9, "10.0.0.6")],
        );
        let by_alias = message(
            "cdn.example.org",
            &[
                alias("cdn.example.org", 9, "a.example.com"),
                address("a.example.com", 9, "203.0.113.5"),
            ],
        );
        assert_eq!(hears(&whole), names(&["a.example.com"]));
        assert_eq!(hears(&other), None);
        assert_eq!(hears(&message("b.example.com", &[])), None);
        assert_eq!(hears(&other[..40]), names(&["shop.example.org"]));
        assert_eq!(
            hears(&[whole, other, by_alias.clone()].concat()),
            names(&["a.example.com", "cdn.example.org"])
        );
        assert_eq!(hears(&by_alias[10..]), None);
    }

    #[test]
    fn an_address_is_in_the_set_before_the_reply_goes_on() {
        let dir = TestDir::new();
        let (mut watch, watched) = watch(&dir, &["*.example.com"]);
        assert_eq!(watch.host.servers, [ips(&["10.0.0.53"])]);
        assert!(watch.names.load().cover("a.example.com"));
        let records = [
            address("a.example.com", 30, "203.0.113.5"),
            address("a.example.com", 7200, "203.0.113.6"),
            address("a.example.com", 30, "0.0.0.0"),
        ];
        let reply = Heard::Reply {
            server: ip("10.0.0.53"),
            client: ip(CLIENT),
            reply: read("a.example.com", &records),
        };
        hears(&mut watch, 4, reply.clone(), 200);
        assert_eq!(
            watch.host.added,
            [set("dom_7_d4", &["203.0.113.5", "203.0.113.6"])]
        );
        assert_eq!(watch.host.through, [4]);
        hears(&mut watch, 5, reply, 210);
        assert_eq!(watch.host.added.len(), 1);
        assert_eq!(watch.host.through, [4, 5]);
        watch.show();
        let view = watched.view();
        let below = domain("*.example.com");
        let counting = |now: u64| -> BTreeSet<IpAddr> {
            view.table
                .counting(&below, now)
                .map(|(address, _given)| address)
                .collect()
        };
        assert_eq!(counting(210 + 3599).len(), 2);
        assert_eq!(counting(210 + 3600), ips(&["203.0.113.6"]));
        assert!(counting(210 + 7200).is_empty());
        assert_eq!(view.servers, ips(&["10.0.0.53"]));
    }

    #[test]
    fn a_private_address_from_a_public_server_waits_for_ocpanels_own_lookup() {
        let dir = TestDir::new();
        let (mut watch, watched) = watch(&dir, &["*.example.com"]);
        let forged = from("9.9.9.9", "a.example.com", &["10.0.0.5"]);
        hears(&mut watch, 1, forged.clone(), 200);
        hears(&mut watch, 2, forged.clone(), 200);
        assert!(watch.host.added.is_empty() && watch.host.through.is_empty());
        let at_server = (ip("9.9.9.9"), "a.example.com".to_owned());
        assert_eq!(watch.host.checks, [at_server]);
        watch.take(checked("9.9.9.9", "a.example.com", &["203.0.113.5"]), 201);
        assert_eq!(watch.host.added, [set("dom_7_d4", &["203.0.113.5"])]);
        assert_eq!(watch.host.through, [1, 2]);
        watch.show();
        let below = domain("*.example.com");
        assert_eq!(
            watched.view().doubts[&below],
            Doubt {
                at: 201,
                why: "9.9.9.9 gave a VPN client the private address 10.0.0.5 for a.example.com; \
                      ocpanel's own lookup there did not, so it does not count"
                    .to_owned(),
            }
        );
        hears(&mut watch, 3, forged.clone(), 210);
        assert_eq!(watch.host.checks.len(), 2);
        watch.take(checked("9.9.9.9", "a.example.com", &["10.0.0.5"]), 211);
        assert_eq!(watch.host.added[1], set("dom_7_d4", &["10.0.0.5"]));
        assert_eq!(watch.host.through, [1, 2, 3]);
        hears(&mut watch, 4, forged.clone(), 212);
        assert_eq!(watch.host.checks.len(), 2);
        // With less than half its time left it goes on at once, and is looked
        // up again.
        let late = 211 + SHORTEST_STAY / 2;
        hears(&mut watch, 5, forged, late);
        assert_eq!(watch.host.checks.len(), 3);
        assert_eq!(watch.host.through, [1, 2, 3, 4, 5]);
        watch.take(checked("9.9.9.9", "a.example.com", &["10.0.0.5"]), late);
        assert!(
            watch
                .table
                .counts(&below, ip("10.0.0.5"), late + SHORTEST_STAY - 1)
        );
        let inside = from("10.0.0.53", "b.example.com", &["10.0.0.6"]);
        hears(&mut watch, 6, inside, 220);
        assert_eq!(watch.host.added[2], set("dom_7_d4", &["10.0.0.6"]));
        watch.each_minute(201 + SHORTEST_STAY);
        assert!(watch.doubts.is_empty());
        let several = from(
            "9.9.9.9",
            "c.example.com",
            &["10.0.0.7", "10.0.0.8", "10.0.0.9"],
        );
        hears(&mut watch, 7, several, 4000);
        watch.take(checked("9.9.9.9", "c.example.com", &[]), 4001);
        assert_eq!(
            watch.doubts[&below].why,
            "9.9.9.9 gave a VPN client the private addresses 10.0.0.7 and 2 more for c.example.com; \
             ocpanel's own lookup there did not, so they do not count"
        );
    }

    #[test]
    fn a_client_that_gets_very_many_replies_keeps_no_others_waiting() {
        const OTHER: &str = "192.168.255.41";
        let dir = TestDir::new();
        let (mut watch, _watched) = watch(&dir, &["*.example.com"]);
        let slow = |client: &str| over_tcp(client, named(&["slow.example.com"]));
        let most = MOST_FOR_ONE as u32;
        for packet in 1..=most + 1 {
            hears(&mut watch, packet, slow(CLIENT), 200);
        }
        assert_eq!(watch.host.through, [most + 1]);
        hears(&mut watch, 500, slow(OTHER), 200);
        assert_eq!(watch.host.through, [most + 1]);
        assert_eq!(watch.host.checks.len(), 1);
        watch.take(checked("10.0.0.53", "slow.example.com", &[]), 201);
        assert_eq!(watch.host.through.len(), MOST_FOR_ONE + 2);
        assert_eq!(watch.host.through.last(), Some(&500));

        let names = |count: usize| -> BTreeSet<String> {
            (0..count)
                .map(|number| format!("n{number}.example.com"))
                .collect()
        };
        hears(
            &mut watch,
            601,
            over_tcp(CLIENT, names(MOST_FOR_ONE + 1)),
            202,
        );
        assert_eq!(watch.host.through.last(), Some(&601));
        assert!(watch.checks.is_empty() && watch.waiting.is_empty());
        hears(&mut watch, 602, over_tcp(CLIENT, names(MOST_FOR_ONE)), 202);
        assert_eq!(watch.checks.len(), MOST_FOR_ONE);
        hears(&mut watch, 603, slow(CLIENT), 202);
        assert_eq!(watch.host.through.last(), Some(&603));
        // What is looked up already takes no place.
        hears(&mut watch, 604, over_tcp(CLIENT, names(2)), 202);
        hears(&mut watch, 605, slow(OTHER), 202);
        assert_eq!(watch.host.through.last(), Some(&603));
        assert_eq!(watch.checks.len(), MOST_FOR_ONE + 1);
        assert_eq!(watch.faults[UNREAD].0, 3);
    }

    #[test]
    fn a_packet_with_several_names_waits_for_the_lookups_of_all() {
        let dir = TestDir::new();
        let (mut watch, _watched) = watch(&dir, &["*.example.com"]);
        let both = over_tcp(CLIENT, named(&["a.example.com", "b.example.com"]));
        hears(&mut watch, 8, both.clone(), 200);
        assert_eq!(watch.host.checks.len(), 2);
        watch.take(checked("10.0.0.53", "a.example.com", &["10.0.0.5"]), 200);
        assert!(watch.host.through.is_empty());
        watch.take(checked("10.0.0.53", "b.example.com", &["10.0.0.6"]), 200);
        assert_eq!(watch.host.through, [8]);
        assert_eq!(watch.host.added.len(), 2);
        assert!(watch.waiting.is_empty() && watch.checks.is_empty());
        // The lookups' thread failed: a minute later the packet goes on.
        hears(&mut watch, 9, both.clone(), 300);
        watch.each_minute(300 + LONGEST_CHECK);
        assert_eq!(watch.host.through, [8]);
        watch.each_minute(301 + LONGEST_CHECK);
        assert_eq!(watch.host.through, [8, 9]);
        // The queue closed: its packets are gone.
        hears(&mut watch, 10, both.clone(), 400);
        watch.take(Message::Unread("the queue closed".to_owned()), 401);
        watch.take(checked("10.0.0.53", "a.example.com", &["10.0.0.5"]), 401);
        watch.take(checked("10.0.0.53", "b.example.com", &["10.0.0.6"]), 401);
        assert_eq!(watch.host.through, [8, 9]);
        // No lookup can begin: the packet goes on at once.
        watch.host.broken = Some("no thread".to_owned());
        hears(&mut watch, 11, both, 402);
        assert_eq!(watch.host.through, [8, 9, 11]);
        assert_eq!(watch.faults[UNCHECKED], (2, "no thread".to_owned()));
    }

    #[test]
    fn a_host_an_https_record_names_stands_in_for_the_name() {
        let dir = TestDir::new();
        let (mut watch, _watched) = watch(&dir, &["shop.example.com"]);
        let named = Heard::Reply {
            server: ip("10.0.0.53"),
            client: ip(CLIENT),
            reply: Reply {
                hosts: vec!["node.example.net".to_owned()],
                ..read("shop.example.com", &[])
            },
        };
        hears(&mut watch, 1, named, 200);
        assert!(watch.names.load().cover("node.example.net"));
        let node = from("10.0.0.53", "node.example.net", &["203.0.113.5"]);
        hears(&mut watch, 2, node, 201);
        assert_eq!(watch.host.added, [set("dom_7_d4", &["203.0.113.5"])]);
        assert_eq!(watch.host.through, [1, 2]);
        let of_shop: Vec<String> = watch
            .table
            .counting(&domain("shop.example.com"), 202)
            .map(|(_address, given)| given.name.clone())
            .collect();
        assert_eq!(of_shop, ["shop.example.com"]);
        watch.each_minute(200 + SHORTEST_STAY);
        assert!(!watch.names.load().cover("node.example.net"));
        let concerned = BTreeMap::from([(domain("shop.example.com"), String::new())]);
        let hosts: Vec<String> = (0..=MOST_STAND_INS)
            .map(|number| format!("n{number}.example.net"))
            .collect();
        watch.stand_in(&hosts, &concerned, 300);
        assert_eq!(watch.stand_ins.len(), 1);
    }

    #[test]
    fn single_names_are_looked_up_at_once_and_every_minute() {
        let dir = TestDir::new();
        let (mut watch, watched) = watch(&dir, &["files.example.com", "*.example.net"]);
        assert_eq!(watch.host.looked_up, [["files.example.com"]]);
        let by_hand = Found {
            hosts: ips(&["10.0.0.9"]),
            ..found("files.example.com", &["10.0.0.5"])
        };
        let gone = found("old.example.com", &["10.0.0.7"]);
        watch.take(looked_up(vec![by_hand, gone]), 101);
        assert_eq!(
            watch.host.added,
            [
                set("dom_7_d4", &["10.0.0.5"]),
                set("dom_7_d4", &["10.0.0.9"])
            ]
        );
        watch.each_minute(160);
        watch.each_minute(220);
        assert_eq!(watch.host.looked_up.len(), 2);
        watch.take(looked_up(vec![found("files.example.com", &[])]), 221);
        watch.each_minute(280);
        assert_eq!(watch.host.looked_up.len(), 3);
        watch.show();
        let expected = Lookup {
            at: 221,
            problem: Some("1.1.1.1 has no address for it".to_owned()),
        };
        assert_eq!(
            watched.view().lookups,
            [("files.example.com".to_owned(), expected)].into()
        );
        let filled = |watch: &Watch<Stand>| watch.host.filled.last().unwrap()["dom_7_d4"].clone();
        assert_eq!(filled(&watch), ips(&["10.0.0.5", "10.0.0.9"]));
        watch.each_minute(101 + SHORTEST_STAY);
        assert!(filled(&watch).is_empty());
        watch.take(follow(&["*.example.net"]), 5000);
        assert!(watch.lookups.is_empty());
        assert_eq!(watch.host.looked_up.len(), 3);
    }

    #[test]
    fn single_names_are_looked_up_again_after_the_set_minutes() {
        let dir = TestDir::new();
        let (mut watch, _watched) = watch(&dir, &[]);
        let names = ["a.example.com", "b.example.com"];
        let every = |minutes: u64| {
            let limits = Limits {
                minutes,
                ..Limits::default()
            };
            follow_within(limits, &names)
        };
        watch.take(every(10), 100);
        let both = |b: &[&str]| looked_up(vec![found(names[0], &["10.0.0.5"]), found(names[1], b)]);
        // The names of each lookup that begins in the next `minutes`.
        let mut now = 100;
        let mut after = |watch: &mut Watch<Stand>, minutes: usize, b: &[&str]| {
            let before = watch.host.looked_up.len();
            for _minute in 0..minutes {
                now += 60;
                watch.each_minute(now);
                watch.take(both(b), now);
            }
            watch.host.looked_up[before..].to_vec()
        };
        assert_eq!(after(&mut watch, 1, &["10.0.0.6"]), [names]);
        assert!(after(&mut watch, 9, &["10.0.0.6"]).is_empty());
        assert_eq!(after(&mut watch, 1, &[]), [names]);
        // The name without an address is tried each minute.
        assert_eq!(after(&mut watch, 3, &[]), [[names[1]]; 3]);
        assert_eq!(after(&mut watch, 1, &["10.0.0.6"]), [[names[1]]]);
        // Six of the ten minutes are left, and two are the new wait.
        watch.take(every(2), 1000);
        assert!(after(&mut watch, 1, &["10.0.0.6"]).is_empty());
        assert_eq!(after(&mut watch, 5, &["10.0.0.6"]), [names; 3]);
    }

    #[test]
    fn addresses_are_saved_and_come_back() {
        let dir = TestDir::new();
        let path = dir.path().join(domains::FILE);
        let (mut watch, _watched) = watch(&dir, &["*.example.com"]);
        watch.each_minute(1000);
        assert!(!path.exists());
        let of = |name: &str, last: &str| from("10.0.0.53", name, &[last]);
        hears(&mut watch, 1, of("a.example.com", "203.0.113.5"), 200);
        assert!(watch.save_at.is_some());
        watch.save(201);
        let channel = Channel::new();
        let watched = channel.watched.clone();
        let mut replica = Watch::open(Stand::default(), channel, path.clone());
        assert_eq!(watched.view().table, watch.table);
        let orders = Orders {
            followed: followed(&["*.example.com"]),
            saves: false,
            limits: Limits::default(),
        };
        replica.take(Message::Follow(orders), 300);
        assert_eq!(replica.host.filled[0]["dom_7_d4"], ips(&["203.0.113.5"]));
        hears(&mut watch, 2, of("b.example.com", "203.0.113.6"), 310);
        watch.save(311);
        hears(&mut replica, 1, of("c.example.com", "203.0.113.7"), 312);
        replica.save(313);
        assert_eq!(files::read_json::<Table>(&path).unwrap(), watch.table);
        replica.take(Message::Reread, 314);
        assert_eq!(
            replica.host.filled.last().unwrap()["dom_7_d4"],
            ips(&["203.0.113.5", "203.0.113.6", "203.0.113.7"])
        );
        // Only the times are others: they are saved ten minutes on.
        hears(&mut watch, 3, of("b.example.com", "203.0.113.6"), 400);
        watch.each_minute(311 + TIMES_SAVED_AFTER - 1);
        assert_ne!(files::read_json::<Table>(&path).unwrap(), watch.table);
        watch.each_minute(311 + TIMES_SAVED_AFTER);
        assert_eq!(files::read_json::<Table>(&path).unwrap(), watch.table);
    }

    #[test]
    fn what_fails_is_shown_and_tried_again_each_minute() {
        let dir = TestDir::new();
        let channel = Channel::new();
        let watched = channel.watched.clone();
        let stand = Stand {
            broken: Some("the kernel has no packet queue".to_owned()),
            ..Stand::default()
        };
        let mut watch = Watch::open(stand, channel, dir.path().join(domains::FILE));
        watch.take(follow(&["*.example.com"]), 100);
        watch.show();
        let view = watched.view();
        let why = Some("the kernel has no packet queue");
        assert_eq!(
            (view.unread.as_deref(), view.unfilled.as_deref()),
            (why, why)
        );
        assert!(view.servers.is_empty());
        watch.host.broken = None;
        watch.each_minute(160);
        watch.show();
        let view = watched.view();
        assert_eq!((&view.unread, &view.unfilled), (&None, &None));
        assert_eq!(view.servers, ips(&["10.0.0.53"]));
        watch.each_minute(220);
        assert_eq!(watch.host.servers.len(), 2);
        watch.take(Message::Unread("the queue closed".to_owned()), 230);
        watch.each_minute(280);
        assert_eq!(watch.host.servers.len(), 3);
        watch.host.broken = why.map(str::to_owned);
        let new = from("10.0.0.53", "a.example.com", &["203.0.113.5"]);
        hears(&mut watch, 1, new, 290);
        assert_eq!(watch.unfilled.as_deref(), why);
        watch.host.broken = None;
        watch.each_minute(340);
        assert_eq!(watch.unfilled, None);
        assert_eq!(
            watch.host.filled.last().unwrap()["dom_7_d4"],
            ips(&["203.0.113.5"])
        );
        watch.take(follow(&[]), 350);
        assert_eq!(watch.host.servers.last(), Some(&BTreeSet::new()));
        assert!(watch.names.load().is_empty());
    }

    #[test]
    fn a_table_past_its_limit_goes_on_with_the_addresses_given_last() {
        let dir = TestDir::new();
        let (mut watch, watched) = watch(&dir, &["*.example.com"]);
        let within = |addresses: usize| {
            let limits = Limits {
                addresses,
                ..Limits::default()
            };
            follow_within(limits, &["*.example.com"])
        };
        watch.take(within(4), 200);
        for last in 1..=5u32 {
            let address = format!("203.0.113.{last}");
            let name = format!("n{last}.example.com");
            let reply = from("10.0.0.53", &name, &[address.as_str()]);
            hears(&mut watch, last, reply, 200 + u64::from(last));
        }
        let filled = |watch: &Watch<Stand>| watch.host.filled.last().unwrap()["dom_7_d4"].clone();
        assert_eq!(filled(&watch), ips(&["203.0.113.4", "203.0.113.5"]));
        assert_eq!(watch.host.added.len(), 4);
        assert_eq!(watch.host.through, [1, 2, 3, 4, 5]);
        let shown = |watch: &mut Watch<Stand>| {
            watch.show();
            watched.view().overflowed
        };
        assert_eq!(shown(&mut watch), Some(4));
        watch.each_minute(205 + SHORTEST_STAY);
        assert_eq!(shown(&mut watch), None);
        // A lower limit applies at once.
        for (packet, name) in [
            (6, "a.example.com"),
            (7, "b.example.com"),
            (8, "c.example.com"),
        ] {
            let address = format!("203.0.113.{packet}");
            let reply = from("10.0.0.53", name, &[address.as_str()]);
            hears(&mut watch, packet, reply, 4000 + u64::from(packet));
        }
        watch.take(within(2), 4100);
        assert_eq!(filled(&watch), ips(&["203.0.113.8"]));
        assert_eq!(shown(&mut watch), Some(2));
    }

    #[test]
    fn a_large_table_is_shown_and_saved_less_often() {
        let dir = TestDir::new();
        let (mut watch, _watched) = watch(&dir, &["*.example.com"]);
        let waits = |watch: &Watch<Stand>| {
            [SHOWN_AFTER, SAVED_AFTER].map(|after| {
                let wait = watch.after(after).unwrap() - Instant::now();
                wait.as_secs_f64().ceil() as u64
            })
        };
        assert_eq!(waits(&watch), [1, 5]);
        for number in 0..50_001u32 {
            let address = IpAddr::from((0xcb00_0000 + number).to_be_bytes());
            let given = Given::new("a.example.com", 60, 100);
            watch.table.note(&domain("*.example.com"), address, given);
        }
        assert_eq!(waits(&watch), [1, 10]);
    }

    #[test]
    fn the_watch_runs_until_nothing_can_send_to_it() {
        let dir = TestDir::new();
        let channel = Channel::new();
        let watched = channel.watched.clone();
        let path = dir.path().join(domains::FILE);
        let watch = Watch::open(Stand::default(), channel, path.clone());
        let running = std::thread::spawn(move || watch.run());
        watched.send(follow(&["*.example.com"])).unwrap();
        let heard = from("10.0.0.53", "a.example.com", &["203.0.113.5"]);
        watched.send(Message::Heard { packet: 1, heard }).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while watched.view().table.count() == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(watched.view().table.count(), 1);
        // A stop saves what came last.
        let heard = from("10.0.0.53", "b.example.com", &["203.0.113.6"]);
        watched.send(Message::Heard { packet: 2, heard }).unwrap();
        watched.save().unwrap();
        assert_eq!(files::read_json::<Table>(&path).unwrap().count(), 2);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let heard = from("10.0.0.53", "c.example.com", &["203.0.113.7"]);
        watched.send(Message::Heard { packet: 3, heard }).unwrap();
        for _attempt in 0..2 {
            let refused = watched.save().unwrap_err();
            assert!(refused.contains("cannot be saved"), "{refused}");
        }
        drop(watched);
        running.join().unwrap();
    }
}
