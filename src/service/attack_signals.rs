//! The exchange of attack signals with other servers. Every few seconds the
//! panel that manages other servers sends each of them what it knows of itself
//! and of the rest, and gets the server's own signals back. Both then count
//! failed sign-ins together, follow each other's lockdowns, know the networks
//! an account signed in from on the other one, block the addresses the other
//! one's firewall blocked by itself, and lock the users Suricata locked there.
//! The requests run with the service released.

use std::collections::HashSet;
#[cfg(any(unix, debug_assertions))]
use std::time::{Duration, Instant};

use super::attacks::both;
use super::*;
#[cfg(any(unix, debug_assertions))]
use crate::clock;
#[cfg(any(unix, debug_assertions))]
use crate::exclusive::Exclusive;
use crate::guard::signals::{self, Blocked, Elsewhere, Heard, Offer, Return, Signals, Tags};
use crate::guard::{self, Happened, Rules};
use crate::net::Covered;
use crate::protocol::ServerSignals;
use crate::serverapi::{Checked, Failure, line};
use crate::servers::Server;

const DAY: u64 = 86_400;

/// How long after the last exchange with a server the firewall does not block
/// an address of that server by itself, in seconds.
pub(super) const PARTNER_FOR: u64 = DAY;

/// The most such addresses. Another one takes the place of the one whose last
/// exchange is longest ago.
const MOST_PARTNERS: usize = 1000;

/// How often the addresses of a server's name are looked up, in seconds.
const LOOK_UP_EVERY: u64 = 600;

/// How far the end of a block may be from the one it follows before it is
/// changed, in seconds. Each exchange gives the end a little differently.
const SAME_END: u64 = 60;

/// How many networks one line of the audit log names.
const NETWORKS_A_LINE: usize = 50;

/// The problem of a server whose signals have this server's ID.
const SAME_ID: &str = "it has the same ID as this server. Its address leads here, or it runs on a \
                       copy of this server's files; in that case turn its attack protection off \
                       and on again";

/// For how long after its last signals an ID is that server's alone, in
/// seconds. The servers of a cluster have one ID, and the signals come from
/// another of them once the roles changed.
const ID_FOR: u64 = 3 * signals::EVERY;

/// How the exchange with one of the servers goes.
#[derive(Debug)]
pub(super) struct Exchanged {
    /// The ID its signals have; empty before the first.
    id: String,
    /// When its signals last came, in Unix seconds.
    heard: u64,
    /// Which lists of which servers it has, by the IDs of those.
    have: BTreeMap<String, Tags>,
    /// Whether it acts on what other servers see. One that does not is sent
    /// nothing of theirs.
    acts: bool,
    /// The addresses its name had, and when that was looked up.
    addresses: Vec<IpAddr>,
    looked_up: u64,
    /// Why there was no exchange the last time; none when there was one.
    problem: Option<String>,
}

impl Exchanged {
    /// A server nothing was exchanged with yet.
    fn new() -> Exchanged {
        Exchanged {
            id: String::new(),
            heard: 0,
            have: BTreeMap::new(),
            acts: true,
            addresses: Vec::new(),
            looked_up: 0,
            problem: None,
        }
    }
}

/// One server's part of a round.
pub(super) struct Exchange {
    server: Server,
    offer: Offer,
    /// Whether the addresses of its name are to be looked up.
    looks_up: bool,
}

/// What a server sent back, and the addresses of its name when those were
/// looked up.
type Got = (Return, Option<Result<Vec<IpAddr>, String>>);

#[cfg(any(unix, debug_assertions))]
fn unusable(broken: &dyn std::fmt::Display) -> String {
    format!("the helper's state is unusable after a failure: {broken}")
}

/// Exchanges signals with the other servers every `signals::EVERY` seconds, as
/// long as the process runs. A failure is written to the console when it is
/// new.
#[cfg(any(unix, debug_assertions))]
pub fn keep_exchanging_signals(service: &Exclusive<Service>) {
    let mut told: Option<String> = None;
    loop {
        let started = Instant::now();
        let problem = exchange_with_all(service).err();
        if let Some(problem) = &problem
            && told.as_ref() != Some(problem)
        {
            crate::console::log_warn!("helper", "attack signals: {problem}");
        }
        told = problem;
        let rest = Duration::from_secs(signals::EVERY).saturating_sub(started.elapsed());
        std::thread::sleep(rest);
    }
}

/// One round: exchanges signals with every server at once, with the service
/// released, and takes what each sends back as soon as it is there.
#[cfg(any(unix, debug_assertions))]
pub(super) fn exchange_with_all(service: &Exclusive<Service>) -> Result<(), String> {
    let now = clock::now()?;
    let exchanges = match service.claim() {
        Ok(mut service) => service.begin_exchanges(now)?,
        Err(broken) => return Err(unusable(&broken)),
    };
    let problems: Vec<String> = std::thread::scope(|scope| {
        let running: Vec<_> = exchanges
            .iter()
            .map(|exchange| scope.spawn(move || exchange.run(service)))
            .collect();
        running
            .into_iter()
            .filter_map(|thread| match thread.join() {
                Ok(done) => done.err(),
                Err(panicked) => std::panic::resume_unwind(panicked),
            })
            .collect()
    });
    match problems.is_empty() {
        true => Ok(()),
        false => Err(problems.join("; ")),
    }
}

#[cfg(any(unix, debug_assertions))]
impl Exchange {
    /// Sends the server its offer and takes what comes back.
    fn run(&self, service: &Exclusive<Service>) -> Result<(), String> {
        // A connection is made for each exchange. One kept until the next
        // would be closed by the server at about the time it is used again.
        let got = crate::serverapi::Link::new(&self.server, None)
            .map_err(Failure::Silent)
            .and_then(|link| {
                let back = link.signals(&self.offer)?;
                Ok((back, self.looks_up.then(|| link.addresses())))
            });
        let now = clock::now()?;
        match service.claim() {
            Ok(mut service) => service.finish_exchange(&self.server, got, now),
            Err(broken) => Err(unusable(&broken)),
        }
    }
}

/// `signals` as another server sent them, cut to what a server can have, with
/// their texts as lines that are safe to show and to log.
fn received(mut signals: Signals) -> Result<Signals, String> {
    signals.name = line(&signals.name);
    if let Some(lockdown) = &mut signals.lockdown {
        lockdown.why = line(&lockdown.why);
    }
    for blocked in signals.blocks.list.iter_mut().flatten() {
        blocked.why = line(&blocked.why);
    }
    signals.received()
}

/// What the audit log says was `done` with the block of each of `networks`.
fn blocks_text(done: &str, networks: &[String], rest: &str) -> String {
    let what = match networks.len() {
        1 => "block",
        _several => "blocks",
    };
    format!("{done} the {what} of {}{rest}", networks.join(", "))
}

impl Service {
    /// Whether this server exchanges signals with the ones on its list. A
    /// replica leaves that to its primary.
    fn exchanges(&self) -> bool {
        self.guarding() && !self.is_replica()
    }

    /// Why no signals are exchanged with `server` now; none when they are.
    fn no_exchange(&self, server: &Server) -> Option<String> {
        match self.others.state_of(server.id) {
            None => Some("it was not checked yet".to_owned()),
            Some(Checked::Fails(failure)) => Some(failure.why().to_owned()),
            Some(Checked::Works(about)) if matches!(about.token.role, Role::Viewer) => Some(
                "its token has the viewer role, and signals need the operator or the owner role"
                    .to_owned(),
            ),
            Some(Checked::Works(_about)) => None,
        }
    }

    /// The addresses the firewall blocked by itself, the newest first, as
    /// other servers get to know them. One an admin keeps blocked until they
    /// lift it ends there a day or two after this server fell silent.
    fn own_blocks(&self, now: u64) -> Vec<Blocked> {
        let mut blocks: Vec<Blocked> = self
            .blocklist
            .active(now)
            .filter(|block| block.by == blocklist::AUTOMATIC && block.server.is_none())
            .map(|block| Blocked {
                network: block.network.clone(),
                since: block.since,
                until: block.until.unwrap_or(now - now % DAY + 2 * DAY),
                why: block.reason.clone(),
            })
            .collect();
        blocks.sort_by_key(|block| std::cmp::Reverse(block.since));
        blocks
    }

    /// This server's own signals.
    fn own_signals(&mut self, now: u64) -> Result<Signals, String> {
        let blocks = self.own_blocks(now);
        let name = self.streaming.host.clone();
        self.attacks.guard.signals(&name, blocks, now)
    }

    /// What each server is sent in the round at `now`. Servers an owner
    /// removed, or turned the exchange off for, are forgotten.
    pub(super) fn begin_exchanges(&mut self, now: u64) -> Result<Vec<Exchange>, String> {
        if self.is_replica() {
            self.attacks.exchanged.clear();
            self.attacks.guard.hear_anew();
            return Ok(Vec::new());
        }
        let servers: Vec<Server> = match self.exchanges() {
            true => self
                .others
                .listed()
                .iter()
                .filter(|server| server.signals)
                .cloned()
                .collect(),
            false => Vec::new(),
        };
        let gone: Vec<u32> = self
            .attacks
            .exchanged
            .keys()
            .filter(|id| !servers.iter().any(|server| server.id == **id))
            .copied()
            .collect();
        let mut followed = Ok(());
        for id in gone {
            if let Some(exchanged) = self.attacks.exchanged.remove(&id) {
                followed = both(followed, self.forget_signals_of(&exchanged.id, now));
            }
        }
        if let Err(problem) = followed {
            crate::console::log_warn!("helper", "attack signals: {problem}");
        }
        if servers.is_empty() {
            return Ok(Vec::new());
        }
        let own = self.own_signals(now)?;
        let mut exchanges = Vec::new();
        for server in &servers {
            let problem = self.no_exchange(server);
            let exchanged = self.exchanged_with(server.id);
            match problem {
                Some(problem) => exchanged.problem = Some(problem),
                // The last exchange's problem stays until this one is over.
                None => exchanges.push(self.exchange_for(server, &servers, &own, now)?),
            }
        }
        Ok(exchanges)
    }

    /// What `server` is sent: this server's `own` signals and those of the
    /// other `servers`, and which of its lists are here already. The users
    /// Suricata locked go only from and to servers that lock them for each
    /// other.
    fn exchange_for(
        &self,
        server: &Server,
        servers: &[Server],
        own: &Signals,
        now: u64,
    ) -> Result<Exchange, String> {
        let none = Tags::default();
        let new = Exchanged::new();
        let exchanged = |id: u32| match self.attacks.exchanged.get(&id) {
            Some(exchanged) => exchanged,
            None => &new,
        };
        let heard = self.attacks.guard.heard();
        let there = exchanged(server.id);
        let has = |id: &str| there.have.get(id).unwrap_or(&none);
        let mut room = signals::MOST_IN_ALL;
        let mut offer = Offer {
            servers: Vec::new(),
            have: match heard.get(&there.id) {
                Some(heard) => heard.tags(),
                None => Tags::default(),
            },
        };
        if there.acts {
            let mut told = own.for_other(has(&own.id), &mut room);
            if !server.locks {
                told = told.without_locked();
            }
            offer.servers.push(told);
            for other in servers.iter().filter(|other| other.id != server.id) {
                let id = &exchanged(other.id).id;
                let Some(last) = heard.get(id).filter(|_last| *id != there.id) else {
                    continue;
                };
                let Some(mut told) = last.for_other(has(id), &mut room, now)? else {
                    continue;
                };
                if !server.locks || !other.locks {
                    told = told.without_locked();
                }
                offer.servers.push(told);
            }
        }
        Ok(Exchange {
            server: server.clone(),
            offer,
            looks_up: now >= there.looked_up + LOOK_UP_EVERY,
        })
    }

    /// How the exchange with the server of that number on the list goes.
    fn exchanged_with(&mut self, server: u32) -> &mut Exchanged {
        self.attacks
            .exchanged
            .entry(server)
            .or_insert_with(Exchanged::new)
    }

    /// What is wrong with the ID that signals of `server` came with at `now`;
    /// none when nothing is. No server tells anything in the name of this one
    /// or of another one on the list.
    fn id_problem(&self, server: &Server, id: &str, now: u64) -> Option<String> {
        if id.is_empty() {
            return Some("it sent signals without an ID".to_owned());
        }
        if id == self.attacks.guard.state.id {
            return Some(SAME_ID.to_owned());
        }
        let has_it = |other: &&Server| {
            other.id != server.id
                && self
                    .attacks
                    .exchanged
                    .get(&other.id)
                    .is_some_and(|there| there.id == id && now < there.heard + ID_FOR)
        };
        let other = self.others.listed().iter().find(has_it)?;
        Some(format!(
            "it has the same ID as {}. Both are one server, or one runs on a copy of the other's \
             files; in that case turn the attack protection of one off and on again",
            other.name
        ))
    }

    /// Records what came of the exchange with `server` and does what follows
    /// from its signals, unless an owner removed or changed the server
    /// meanwhile.
    pub(super) fn finish_exchange(
        &mut self,
        server: &Server,
        got: Result<Got, Failure>,
        now: u64,
    ) -> Result<(), String> {
        let kept = self
            .others
            .listed()
            .iter()
            .find(|kept| kept.id == server.id && kept.signals && kept.is_same_panel(server));
        let Some(kept) = kept.cloned().filter(|_kept| self.exchanges()) else {
            return Ok(());
        };
        let (back, addresses) = match got {
            Ok(got) => got,
            Err(failure) => {
                self.exchanged_with(kept.id).problem = Some(failure.why().to_owned());
                return Ok(());
            }
        };
        let signals = received(back.server)?;
        let id = signals.id.clone();
        let problem = self.id_problem(&kept, &id, now);
        // What it says of servers that are unknown here is of no use.
        let guard = &self.attacks.guard;
        let have = back.have.into_iter().filter(|(of, _lists)| {
            *of == guard.state.id || guard.heard().contains_key(of) || *of == id
        });
        let have = have.collect();
        let exchanged = self.exchanged_with(kept.id);
        exchanged.problem = problem;
        if exchanged.problem.is_some() {
            return Ok(());
        }
        exchanged.heard = now;
        exchanged.have = have;
        exchanged.acts = back.acts;
        let before = std::mem::replace(&mut exchanged.id, id.clone());
        let mut followed = Ok(());
        if let Some(looked_up) = addresses {
            exchanged.looked_up = now;
            match looked_up {
                Ok(addresses) => exchanged.addresses = addresses,
                Err(problem) => followed = Err(problem),
            }
        }
        for address in exchanged.addresses.clone() {
            self.note_partner(address, now);
        }
        if !before.is_empty() && before != id {
            followed = both(followed, self.forget_signals_of(&before, now));
        }
        let signals = Signals {
            name: kept.name.clone(),
            ..signals
        };
        let here = self.accounts_here()?;
        let taken = self.take_signals(signals, kept.locks, &here, now);
        both(followed, both(taken, self.follow_blocks(now)))
    }

    /// Records that a server at `address` exchanged signals with this one.
    fn note_partner(&mut self, address: IpAddr, now: u64) {
        let partners = &mut self.attacks.partners;
        partners.insert(address, now);
        if partners.len() > MOST_PARTNERS {
            let oldest = partners.iter().min_by_key(|(_address, last)| **last);
            if let Some(address) = oldest.map(|(address, _last)| *address) {
                partners.remove(&address);
            }
        }
    }

    /// The reply to the panel at `from` that sent `offer` at `now`: this
    /// server's own signals, once it took the others'. None while the attack
    /// protection is off.
    pub(super) fn exchange_back(
        &mut self,
        offer: Offer,
        from: IpAddr,
        now: u64,
    ) -> Result<Option<Return>, String> {
        if !self.guarding() {
            return Ok(None);
        }
        self.note_partner(from.to_canonical(), now);
        let acts = self.attacks.rules.signals;
        let mut have = BTreeMap::new();
        if acts {
            let here = self.accounts_here()?;
            // The IDs of the servers this panel sends signals on for.
            let managed = self.attacks.exchanged.values();
            let managed: HashSet<String> = managed.map(|one| one.id.clone()).collect();
            let mut followed = Ok(());
            for signals in offer.servers {
                let signals = received(signals)?;
                let id = signals.id.clone();
                followed = both(followed, self.take_signals(signals, true, &here, now));
                if !managed.contains(&id) {
                    self.attacks.guard.drop_networks_of(&id);
                }
                if let Some(heard) = self.attacks.guard.heard().get(&id) {
                    have.insert(id, heard.signals.tags());
                }
            }
            // The other panel gets this server's signals all the same.
            if let Err(problem) = both(followed, self.follow_blocks(now)) {
                crate::console::log_warn!("helper", "attack signals: {problem}");
            }
        }
        let mut room = signals::MOST_IN_ALL;
        let server = self.own_signals(now)?.for_other(&offer.have, &mut room);
        Ok(Some(Return { server, have, acts }))
    }

    /// The accounts this server has: its admins, the VPN users of its password
    /// file, and those who signed in here before.
    fn accounts_here(&mut self) -> Result<HashSet<(AccountKind, String)>, String> {
        let users = self.users.list()?.into_iter();
        let mut here: HashSet<(AccountKind, String)> =
            users.map(|user| (AccountKind::Vpn, user.name)).collect();
        let admins = self.store.list().iter();
        here.extend(admins.map(|admin| (AccountKind::Admin, admin.name.clone())));
        let guard = &self.attacks.guard;
        here.extend(
            guard
                .accounts()
                .filter(|(kind, name, _seen)| guard.has_account(*kind, name))
                .map(|(kind, name, _seen)| (kind, name.to_owned())),
        );
        Ok(here)
    }

    /// Takes the signals of another server, as [`received`] gave them, and
    /// does what follows from them; the users Suricata locked there are locked
    /// only when `locks`. `here` are the accounts this server has.
    fn take_signals(
        &mut self,
        signals: Signals,
        locks: bool,
        here: &HashSet<(AccountKind, String)>,
        now: u64,
    ) -> Result<(), String> {
        let there = signals.name.clone();
        let rules = self.attacks.rules;
        let exists = |kind: AccountKind, name: &str| here.contains(&(kind, name.to_owned()));
        let taken = self.attacks.guard.take(signals, &rules, &exists, now);
        let followed = self.follow_attacks(taken.happened, now);
        let locked = match locks {
            true => self.lock_told(&taken.locked, &there, now),
            false => Ok(()),
        };
        both(followed, locked)
    }

    /// Forgets the signals of the server `id`, with which none are exchanged
    /// any longer, ends the lockdown here that follows its own, and lifts the
    /// blocks here that follow its own.
    fn forget_signals_of(&mut self, id: &str, now: u64) -> Result<(), String> {
        let ended = self.attacks.guard.forget_server(id, now);
        let happened = ended.map(Happened::LockdownOver);
        let followed = self.follow_attacks(happened.into_iter().collect(), now);
        both(followed, self.change_followed_blocks(Some(id), now))
    }

    /// Locks those VPN users among `names` who are not locked yet and ends
    /// their sessions, since Suricata locked them on the server `there`.
    fn lock_told(&mut self, names: &[String], there: &str, now: u64) -> Result<(), String> {
        if names.is_empty() {
            return Ok(());
        }
        let open: BTreeSet<String> = self
            .users
            .list()?
            .into_iter()
            .filter(|user| !user.locked)
            .map(|user| user.name)
            .collect();
        let mut done = Ok(());
        for name in names.iter().filter(|name| open.contains(*name)) {
            let locked = self.lock_for(name, there, now);
            done = both(done, locked.map_err(|error| format!("{name}: {error}")));
        }
        done
    }

    /// Locks one of them, and tells the admins.
    fn lock_for(&mut self, name: &str, there: &str, now: u64) -> Result<(), String> {
        self.users.lock(name)?;
        let open = self.control.end_user_sessions(name);
        let did = match &open {
            Ok(open) => ended(format!("locked {name}"), *open),
            Err(error) => {
                format!("locked {name}, but their sessions could not be ended ({error})")
            }
        };
        self.audit.record(
            now,
            blocklist::AUTOMATIC,
            LOCAL,
            "ids.lock",
            Outcome::Allowed,
            &format!("{did}: Suricata locked the user on {there}"),
        )?;
        let text = format!(
            "User locked: {name}\n• Suricata locked the user on {there}, and this server locks \
             them too\nDetails: {}/users",
            self.panel_origin
        );
        self.alert_admins(Topic::Intrusions, &text, now);
        open.map(|_ended| ())
    }

    /// Whether the firewall may block `network` since another server does. It
    /// is one address, or for IPv6 one /64, as a server blocks them by itself.
    /// It is not private, trusted or the VPN's own, no account here signed in
    /// from around it, which `known` tells, and it has no address of this
    /// server or of one that exchanges signals with it.
    fn may_follow_block(&self, network: &Network, known: &BTreeSet<String>) -> bool {
        let (first, _last) = network.edges();
        let single = match first {
            IpAddr::V4(_) => network.prefix() == 32,
            IpAddr::V6(_) => network.prefix() >= 64,
        };
        let loopback = IpAddr::from([0u16, 0, 0, 0, 0, 0, 0, 1]);
        let mut trusted = self.policy.lan_networks.iter().chain(&self.attacks.pools);
        single
            && !first.is_loopback()
            && !self.is_trusted(first)
            && !trusted.any(|kept| kept.overlaps(network))
            && !std::iter::once(&loopback)
                .chain(&self.docker_hosts)
                .chain(self.attacks.partners.keys())
                .any(|kept| network.contains(*kept))
            && !known.contains(&guard::network_of(first))
    }

    /// The networks other servers block by themselves that this one is to
    /// block too, each with what the servers say.
    fn blocks_to_follow(&self, now: u64) -> BTreeMap<String, Vec<Elsewhere>> {
        if !self.guarding() || !self.attacks.rules.signals {
            return BTreeMap::new();
        }
        let rules = &self.attacks.rules;
        let mut wanted = self.attacks.guard.blocks_elsewhere(rules, now);
        if wanted.is_empty() {
            return wanted;
        }
        let rules = Rules {
            known: guard::Known::Networks,
            ..self.attacks.rules
        };
        let (known, _providers) = self.attacks.guard.known(&rules, now);
        wanted.retain(|network, _servers| {
            Network::parse(network).is_ok_and(|network| self.may_follow_block(&network, &known))
        });
        wanted
    }

    /// Has the firewall block what other servers block by themselves, and
    /// lifts the blocks here that those servers lifted. A block here goes on
    /// to its end while its server is silent. A network with a VPN client
    /// that is connected now is blocked once the client is gone.
    pub(super) fn follow_blocks(&mut self, now: u64) -> Result<(), String> {
        self.change_followed_blocks(None, now)
    }

    /// Does that, and lifts every block that follows the server `gone`.
    fn change_followed_blocks(&mut self, gone: Option<&str>, now: u64) -> Result<(), String> {
        if self.is_replica() {
            return Ok(());
        }
        let mut wanted = self.blocks_to_follow(now);
        let mut blocks = Vec::new();
        let mut lifted: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for block in self.blocklist.blocks() {
            let Some(server) = &block.server else {
                blocks.push(block.clone());
                continue;
            };
            let told = wanted.remove(&block.network);
            let same = told.iter().flatten().find(|there| there.server == *server);
            let there = same.or_else(|| longest(told.iter().flatten()));
            match there {
                Some(there) => blocks.push(followed_block(block, there, now)),
                None if gone != Some(server.as_str()) && self.keeps_silent_block(server) => {
                    blocks.push(block.clone());
                }
                None => lifted
                    .entry(block.by.clone())
                    .or_default()
                    .push(block.network.clone()),
            }
        }
        let mut added: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for block in self.new_blocks(&wanted, &blocks, now)? {
            added
                .entry(block.by.clone())
                .or_default()
                .push(block.network.clone());
            blocks.push(block);
        }
        if blocks == self.blocklist.blocks() {
            return Ok(());
        }
        let parsed = |networks: &BTreeMap<String, Vec<String>>| {
            let texts = networks.values().flatten();
            texts
                .map(|text| Network::parse(text))
                .collect::<Result<Vec<Network>, String>>()
        };
        let (new, old) = (parsed(&added)?, parsed(&lifted)?);
        let before = self.blocklist.replace(blocks)?;
        if let Err(error) = self.firewall.change_blocks(&new, &old) {
            return Err(match self.blocklist.replace(before) {
                Ok(_unmade) => error,
                Err(undo) => {
                    format!("{error}; the list of blocks could not be put back either: {undo}")
                }
            });
        }
        for (action, did, changed) in [
            ("vpn.block", "took over", &added),
            ("vpn.unblock", "lifted", &lifted),
        ] {
            for (server, networks) in changed {
                for some in networks.chunks(NETWORKS_A_LINE) {
                    let rest = format!(" from {server}");
                    self.audit.record(
                        now,
                        blocklist::AUTOMATIC,
                        LOCAL,
                        action,
                        Outcome::Allowed,
                        &blocks_text(did, some, &rest),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Whether a block that follows the server `id` stays although the server
    /// does not tell of it: what the server blocks is not known now.
    fn keeps_silent_block(&self, id: &str) -> bool {
        self.guarding() && self.attacks.rules.signals && !self.attacks.guard.tells_blocks(id)
    }

    /// The blocks to add for the networks `wanted`, beside `blocks`, which
    /// they do not overlap. None is for a network a VPN client is connected
    /// from now.
    fn new_blocks(
        &mut self,
        wanted: &BTreeMap<String, Vec<Elsewhere>>,
        blocks: &[Block],
        now: u64,
    ) -> Result<Vec<Block>, String> {
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        let mut taken = Covered::default();
        for block in blocks {
            taken.add(&Network::parse(&block.network)?);
        }
        for session in self.control.sessions()? {
            if let Some(remote) = &session.remote_ip {
                taken.add(&Network::host(address_in(remote)?));
            }
        }
        let mut new = Vec::new();
        for (text, servers) in wanted {
            let network = Network::parse(text)?;
            let Some(there) = longest(servers.iter()) else {
                continue;
            };
            if taken.overlaps(&network) {
                continue;
            }
            new.push(Block {
                network: text.clone(),
                since: now,
                until: Some(now + there.left),
                by: there.name.clone(),
                reason: reason_of(there),
                server: Some(there.server.clone()),
            });
            taken.add(&network);
        }
        Ok(new)
    }

    /// The rows of the Attack protection tab's table of servers for the admin
    /// of `session`: the ones of this panel they may use, and those whose
    /// signals another panel sends here.
    pub(super) fn server_signals(
        &self,
        session: &Session,
        now: u64,
    ) -> Result<Vec<ServerSignals>, String> {
        if !self.exchanges() {
            return Ok(Vec::new());
        }
        let heard = self.attacks.guard.heard();
        let mut rows = Vec::new();
        for server in self.others.listed().iter().filter(|server| server.signals) {
            if self.may_use(session, server)? {
                let exchanged = self.attacks.exchanged.get(&server.id);
                let last = exchanged.and_then(|exchanged| heard.get(&exchanged.id));
                let problem = exchanged.and_then(|exchanged| exchanged.problem.clone());
                rows.push(signals_row(&server.name, last, problem, now));
            }
        }
        // A server of this panel that was removed or turned off is in
        // `exchanged` until the next round.
        let exchanged = self.attacks.exchanged.values();
        let own: HashSet<&str> = exchanged.map(|one| one.id.as_str()).collect();
        for (id, last) in heard {
            if !own.contains(id.as_str()) {
                rows.push(signals_row(&last.signals.name, Some(last), None, now));
            }
        }
        Ok(rows)
    }
}

/// The one of `servers` whose block lasts longest.
fn longest<'a>(servers: impl Iterator<Item = &'a Elsewhere>) -> Option<&'a Elsewhere> {
    servers.max_by_key(|there| there.left)
}

/// Why a block that follows another server's was made.
fn reason_of(there: &Elsewhere) -> String {
    format!("{} on {}", there.why, there.name)
}

/// `block`, which follows that of the server `there`, brought up to date.
fn followed_block(block: &Block, there: &Elsewhere, now: u64) -> Block {
    let end = now + there.left;
    let until = match block.until {
        Some(until) if until.abs_diff(end) <= SAME_END => until,
        Some(_) | None => end,
    };
    Block {
        network: block.network.clone(),
        since: block.since,
        until: Some(until),
        by: there.name.clone(),
        reason: reason_of(there),
        server: Some(there.server.clone()),
    }
}

/// One server's row, from the signals last heard and the `problem` of the last
/// exchange.
fn signals_row(
    name: &str,
    last: Option<&Heard>,
    problem: Option<String>,
    now: u64,
) -> ServerSignals {
    ServerSignals {
        name: name.to_owned(),
        at: last.map(|heard| heard.at),
        silent: last.is_none_or(|heard| heard.is_silent(now)),
        problem,
        failures: match last {
            Some(heard) => heard.failures(now),
            None => 0,
        },
        locked_down: last.is_some_and(|heard| heard.signals.lockdown.is_some()),
        blocks: match last {
            Some(heard) => heard.blocks(now),
            None => 0,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::attacks::tests::{is_locked_down, server, spray};
    use super::super::tests::{
        Fixture, LAN, MOMENT, PASSWORD, add_channel, choose, hook, in_cluster, sent, signed_in,
    };
    use super::*;
    use crate::alerts::Secret;
    use crate::servers::Form;

    /// The address the panel that manages the others connects from.
    const PANEL: &str = "192.0.2.10";

    /// An address ocserv bans until the firewall blocks it.
    const BANNED: &str = "45.1.2.3";

    fn form(name: &str, signals: bool, locks: bool) -> Form {
        Form {
            name: name.to_owned(),
            address: format!("https://{name}.example.com"),
            token: Some(Secret::new("ocp_abcdefghijklmnop".to_owned())),
            signals,
            locks,
            ..Form::default()
        }
    }

    /// The panel that manages the servers `names`.
    fn panel_of(names: &[&str], locks: bool) -> Fixture {
        let mut fixture = server();
        for name in names {
            let others = &mut fixture.service.others;
            others.keep_checked(None, &form(name, true, locks), Role::Operator);
        }
        fixture
    }

    /// `message` as the other server reads it.
    fn over<T: serde::Serialize + serde::de::DeserializeOwned>(message: &T) -> T {
        serde_json::from_str(&serde_json::to_string(message).unwrap()).unwrap()
    }

    /// What a server sent back, with the `addresses` its name has when those
    /// were looked up.
    fn came(back: &Return, addresses: Option<&[&str]>) -> Result<Got, Failure> {
        Ok((
            over(back),
            addresses.map(|texts| Ok(texts.iter().map(|text| text.parse().unwrap()).collect())),
        ))
    }

    /// One round between the panel and its `servers`, by their names.
    fn round(panel: &mut Fixture, servers: &mut [(&str, &mut Fixture)], now: u64) {
        for exchange in panel.service.begin_exchanges(now).unwrap() {
            let (_name, there) = servers
                .iter_mut()
                .find(|(name, _there)| *name == exchange.server.name)
                .unwrap();
            let offer = over(&exchange.offer);
            let from = PANEL.parse().unwrap();
            let got = match there.service.exchange_back(offer, from, now).unwrap() {
                Some(back) => came(&back, None),
                None => Err(Failure::Refused("it is off".to_owned())),
            };
            panel
                .service
                .finish_exchange(&exchange.server, got, now)
                .unwrap();
        }
    }

    /// Has ocserv ban `address` until the firewall blocks it.
    fn ban(fixture: &mut Fixture, address: &str, now: u64) {
        for _ban in 0..3 {
            fixture.service.count_ban(address, now).unwrap();
        }
    }

    /// Blocks `network` as if the firewall had done it by itself.
    fn block(fixture: &mut Fixture, network: &str, now: u64) {
        let block = Block {
            network: network.to_owned(),
            since: now,
            until: Some(now + 5 * DAY),
            by: blocklist::AUTOMATIC.to_owned(),
            reason: "banned 3 times within 1 day".to_owned(),
            server: None,
        };
        fixture.service.apply_block(block).unwrap();
    }

    /// The networks blocked there, each with whose block it is.
    fn blocks(fixture: &Fixture) -> Vec<(String, String)> {
        let list = fixture.service.blocklist.blocks().iter();
        list.map(|block| (block.network.clone(), block.by.clone()))
            .collect()
    }

    fn pair(network: &str, by: &str) -> (String, String) {
        (network.to_owned(), by.to_owned())
    }

    fn is_locked(fixture: &mut Fixture, name: &str) -> bool {
        let users = fixture.service.users.list().unwrap();
        users.iter().find(|user| user.name == name).unwrap().locked
    }

    /// The session of alex, signed in there from the LAN, and its CSRF token.
    fn alex(fixture: &mut Fixture) -> (String, String) {
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        (session, csrf)
    }

    /// The rows of the tab's table of servers as alex sees them.
    fn rows(fixture: &mut Fixture, now: u64) -> Vec<ServerSignals> {
        let (session, _csrf) = alex(fixture);
        let session = fixture.service.full_session(&session, MOMENT).unwrap();
        fixture.service.server_signals(&session, now).unwrap()
    }

    #[test]
    fn a_spray_over_all_servers_locks_each_of_them_down_until_it_is_over() {
        let mut panel = panel_of(&["vpn2", "vpn3"], false);
        let (mut two, mut three) = (server(), server());
        spray(&mut two, 30, MOMENT);
        spray(&mut panel, 19, MOMENT);
        let mut servers = [("vpn2", &mut two), ("vpn3", &mut three)];
        round(&mut panel, &mut servers, MOMENT + 5);
        assert!(!is_locked_down(&panel));
        spray(servers[1].1, 1, MOMENT + 6);
        round(&mut panel, &mut servers, MOMENT + 10);
        round(&mut panel, &mut servers, MOMENT + 20);
        let why = |fixture: &Fixture| {
            let lockdown = fixture.service.attacks.guard.state.lockdown.clone();
            lockdown.unwrap().why
        };
        let spread = "50 failed sign-ins within 10 minutes (1 with 1 name from 1 network, ";
        assert!(
            why(servers[1].1).starts_with(spread),
            "{}",
            why(servers[1].1)
        );
        for fixture in [&panel, &*servers[0].1] {
            let why = why(fixture);
            let followed = format!("vpn3 is locked down: {spread}");
            assert!(why.starts_with(&followed), "{why}");
        }
        assert!(panel.audit().contains("\"attack.lockdown\""));

        let over = MOMENT + 10 + 901;
        servers[1].1.service.watch_attacks(over).unwrap();
        round(&mut panel, &mut servers, over);
        round(&mut panel, &mut servers, over + 10);
        assert!(!is_locked_down(&panel));
        assert!(!is_locked_down(servers[0].1));
        assert!(!is_locked_down(servers[1].1));
    }

    #[test]
    fn an_address_one_server_blocks_is_blocked_on_all_until_that_one_lifts_it() {
        let mut panel = panel_of(&["vpn2", "vpn3"], false);
        let (mut two, mut three) = (server(), server());
        ban(&mut two, BANNED, MOMENT);
        let network = format!("{BANNED}/32");
        assert_eq!(two.dropped(), [network.as_str()]);
        let mut servers = [("vpn2", &mut two), ("vpn3", &mut three)];
        round(&mut panel, &mut servers, MOMENT + 100);
        round(&mut panel, &mut servers, MOMENT + 110);
        for fixture in [&panel, &*servers[1].1] {
            assert_eq!(fixture.dropped(), [network.as_str()]);
            let kept = &fixture.service.blocklist.blocks()[0];
            assert_eq!(kept.by, "vpn2");
            assert_eq!(kept.reason, "banned 3 times within 1 day on vpn2");
            assert!(kept.until.unwrap().abs_diff(MOMENT + DAY) < 5, "{kept:?}");
            let audit = fixture.audit();
            let line = format!("took over the block of {network} from vpn2");
            assert_eq!(audit.matches(&line).count(), 1, "{audit}");
        }
        assert_eq!(blocks(servers[0].1), [pair(&network, "automatic")]);
        let (session, csrf) = alex(servers[0].1);
        let there = &mut servers[0].1.service;
        let lifted = there.unblock(&session, &csrf, &network, MOMENT).unwrap();
        assert_eq!(lifted, Response::Done);
        round(&mut panel, &mut servers, MOMENT + 120);
        round(&mut panel, &mut servers, MOMENT + 130);
        for fixture in [&panel, &*servers[0].1, &*servers[1].1] {
            assert_eq!(fixture.dropped(), [""; 0]);
            assert_eq!(blocks(fixture), []);
        }
        let line = format!("lifted the block of {network} from vpn2");
        assert!(panel.audit().contains(&line), "{}", panel.audit());
    }

    #[test]
    fn an_admin_can_lift_or_keep_a_block_that_follows_another_server() {
        let mut panel = panel_of(&["vpn2"], false);
        let mut two = server();
        block(&mut two, "45.1.2.3/32", MOMENT);
        block(&mut two, "45.1.2.4/32", MOMENT);
        let mut servers = [("vpn2", &mut two)];
        round(&mut panel, &mut servers, MOMENT);
        assert_eq!(panel.dropped().len(), 2);
        let (session, csrf) = alex(&mut panel);
        let service = &mut panel.service;
        service
            .unblock(&session, &csrf, "45.1.2.3/32", MOMENT)
            .unwrap();
        service
            .keep_block(&session, &csrf, "45.1.2.4/32", MOMENT)
            .unwrap();
        for later in 1..4 {
            round(&mut panel, &mut servers, MOMENT + later * 10);
            assert_eq!(blocks(&panel), [pair("45.1.2.4/32", "alex")]);
        }
        let over = MOMENT + 5 * DAY;
        servers[0].1.service.expire_blocks(over).unwrap();
        round(&mut panel, &mut servers, over);
        assert_eq!(panel.dropped(), ["45.1.2.4/32"], "it is the admin's now");
        block(servers[0].1, "45.1.2.3/32", over + DAY);
        round(&mut panel, &mut servers, over + DAY);
        assert_eq!(panel.dropped().len(), 2, "this block is a new one");
    }

    #[test]
    fn no_server_can_have_another_one_block_its_own_people() {
        let mut panel = panel_of(&["vpn2"], false);
        let service = &mut panel.service;
        let home = "45.1.7.50".parse().unwrap();
        service
            .signed_in_from(AccountKind::Vpn, "alex", home, MOMENT)
            .unwrap();
        let partner = "45.1.8.1".parse().unwrap();
        service.attacks.partners.insert(partner, MOMENT);
        block(&mut panel, "45.1.9.9/32", MOMENT);
        let mut two = server();
        for network in [
            "192.168.44.5/32",
            "10.0.0.7/32",
            "127.0.0.1/32",
            "45.1.7.99/32",
            "45.1.8.1/32",
            "45.1.9.9/32",
            "45.2.0.0/16",
            "0.0.0.0/3",
            "::/64",
            "fd00:1::/64",
            "2001:db8::/32",
            // Where sam is connected from now.
            "198.51.100.7/32",
            "45.1.2.3/32",
            "2a00:5:6:7::/64",
        ] {
            let block = Block {
                network: network.to_owned(),
                since: MOMENT,
                until: Some(MOMENT + 5 * DAY),
                by: blocklist::AUTOMATIC.to_owned(),
                reason: "banned 3 times within 1 day".to_owned(),
                server: None,
            };
            let list = &mut two.service.blocklist;
            let mut all = list.blocks().to_vec();
            all.push(block);
            list.replace(all).unwrap();
        }
        let mut servers = [("vpn2", &mut two)];
        round(&mut panel, &mut servers, MOMENT);
        let wanted = [
            pair("45.1.9.9/32", "automatic"),
            pair("2a00:5:6:7::/64", "vpn2"),
            pair("45.1.2.3/32", "vpn2"),
        ];
        assert_eq!(blocks(&panel), wanted);
        ban(servers[0].1, PANEL, MOMENT);
        assert_eq!(
            servers[0].1.dropped(),
            [""; 0],
            "the panel connects from it"
        );

        let mut nobody = crate::occtl::Fake::sample(0);
        nobody.sessions.clear();
        let service = &mut panel.service;
        service.control = Box::new(nobody);
        let new_home = "45.1.2.77".parse().unwrap();
        service
            .signed_in_from(AccountKind::Vpn, "sam", new_home, MOMENT)
            .unwrap();
        round(&mut panel, &mut servers, MOMENT + 10);
        let wanted = [
            pair("45.1.9.9/32", "automatic"),
            pair("2a00:5:6:7::/64", "vpn2"),
            pair("198.51.100.7/32", "vpn2"),
        ];
        assert_eq!(blocks(&panel), wanted, "sam left, and has a new home");
    }

    #[test]
    fn a_user_suricata_locks_is_locked_only_where_an_owner_chose_that() {
        for locks in [false, true] {
            let mut panel = panel_of(&["vpn2", "vpn3"], locks);
            let (session, csrf) = alex(&mut panel);
            choose(&mut panel, &session, &csrf, &[Topic::Intrusions]);
            add_channel(&mut panel, &session, &csrf, hook(1));
            let (mut two, mut three) = (server(), server());
            two.service.user_locked("sam", MOMENT).unwrap();
            let mut servers = [("vpn2", &mut two), ("vpn3", &mut three)];
            round(&mut panel, &mut servers, MOMENT);
            round(&mut panel, &mut servers, MOMENT + 10);
            assert_eq!(is_locked(&mut panel, "sam"), locks);
            assert_eq!(is_locked(servers[1].1, "sam"), locks);
            let told = sent(&mut panel, MOMENT + 10);
            if !locks {
                assert_eq!(told, [""; 0]);
                continue;
            }
            assert_eq!(
                told,
                [
                    "alex: 23:31 UTC  User locked: sam\n• Suricata locked the user on vpn2, and \
                     this server locks them too\nDetails: https://vpn.example.com:8443/users"
                ]
            );
            let line = "locked sam and ended their sessions: Suricata locked the user on vpn2";
            assert_eq!(panel.audit().matches(line).count(), 1);
            let request = Request::ChangeVpnUser {
                session,
                csrf,
                change: UserChange::Unlock {
                    name: "sam".to_owned(),
                },
            };
            panel.service.handle(request, MOMENT + 20);
            assert!(!is_locked(&mut panel, "sam"));
            round(&mut panel, &mut servers, MOMENT + 30);
            assert!(!is_locked(&mut panel, "sam"), "an admin unlocked sam here");
        }
    }

    #[test]
    fn a_server_that_is_removed_or_switched_off_no_longer_counts() {
        for removed in [true, false] {
            let mut panel = panel_of(&["vpn2"], false);
            let mut two = server();
            ban(&mut two, BANNED, MOMENT);
            spray(&mut two, 50, MOMENT);
            let mut servers = [("vpn2", &mut two)];
            round(&mut panel, &mut servers, MOMENT);
            assert!(is_locked_down(&panel));
            assert_eq!(panel.dropped().len(), 1);
            let others = &mut panel.service.others;
            match removed {
                true => others.take_off(1),
                false => {
                    others.keep_checked(Some(1), &form("vpn2", false, false), Role::Operator);
                }
            }
            assert_eq!(rows(&mut panel, MOMENT + 5), []);
            round(&mut panel, &mut servers, MOMENT + 10);
            assert!(!is_locked_down(&panel));
            assert_eq!(panel.dropped(), [""; 0]);
            assert!(panel.service.attacks.guard.heard().is_empty());
            assert_eq!(rows(&mut panel, MOMENT + 10), []);
        }
    }

    #[test]
    fn signals_are_exchanged_only_with_servers_that_can_take_them() {
        let mut panel = panel_of(&["vpn2"], false);
        let mut two = server();
        let others = &mut panel.service.others;
        others.keep_checked(None, &form("vpn3", true, false), Role::Viewer);
        others.keep_checked(None, &form("vpn4", false, false), Role::Owner);
        let mut servers = [("vpn2", &mut two)];
        round(&mut panel, &mut servers, MOMENT);
        let shown = rows(&mut panel, MOMENT);
        let names: Vec<&str> = shown.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, ["vpn2", "vpn3"]);
        assert_eq!(
            (shown[0].at, shown[0].silent, &shown[0].problem),
            (Some(MOMENT), false, &None)
        );
        assert_eq!((shown[1].at, shown[1].silent), (None, true));
        let why = shown[1].problem.as_deref().unwrap();
        assert!(why.starts_with("its token has the viewer role"), "{why}");
        assert!(rows(&mut panel, MOMENT + 121)[0].silent);

        servers[0].1.service.attacks.guard.stop();
        round(&mut panel, &mut servers, MOMENT + 10);
        for after in [10, 20] {
            let row = &rows(&mut panel, MOMENT + after)[0];
            assert_eq!(row.problem.as_deref(), Some("it is off"), "{after}");
            // The next round begins, and nothing came back yet.
            panel.service.begin_exchanges(MOMENT + 20).unwrap();
        }

        let refused = Checked::Fails(Failure::Token("the token has expired".to_owned()));
        let service = &mut panel.service;
        service.others.found(1, refused);
        assert!(service.begin_exchanges(MOMENT + 20).unwrap().is_empty());
        let row = &rows(&mut panel, MOMENT + 20)[0];
        assert_eq!(row.problem.as_deref(), Some("the token has expired"));
    }

    #[test]
    fn a_server_that_does_not_act_on_signals_is_sent_none_but_still_tells_its_own() {
        let mut panel = panel_of(&["vpn2", "vpn3"], false);
        let (mut two, mut three) = (server(), server());
        ban(&mut two, BANNED, MOMENT);
        ban(&mut three, "45.1.2.4", MOMENT);
        three.service.attacks.rules.signals = false;
        let mut servers = [("vpn2", &mut two), ("vpn3", &mut three)];
        round(&mut panel, &mut servers, MOMENT);
        round(&mut panel, &mut servers, MOMENT + 10);
        assert_eq!(panel.dropped().len(), 2);
        assert_eq!(servers[1].1.dropped(), ["45.1.2.4/32"]);
        let exchanges = panel.service.begin_exchanges(MOMENT + 20).unwrap();
        let counts: Vec<usize> = exchanges
            .iter()
            .map(|exchange| exchange.offer.servers.len())
            .collect();
        assert_eq!(counts, [2, 0]);

        // The panel itself no longer acts, and still sends on what it gets.
        panel.service.attacks.rules.signals = false;
        round(&mut panel, &mut servers, MOMENT + 30);
        assert_eq!(panel.dropped(), [""; 0]);
        servers[1].1.service.attacks.rules.signals = true;
        round(&mut panel, &mut servers, MOMENT + 40);
        round(&mut panel, &mut servers, MOMENT + 50);
        assert_eq!(servers[1].1.dropped().len(), 2);
    }

    #[test]
    fn a_replica_leaves_the_exchange_to_its_primary() {
        let mut panel = panel_of(&["vpn2"], false);
        let mut two = server();
        spray(&mut two, 50, MOMENT);
        let mut servers = [("vpn2", &mut two)];
        round(&mut panel, &mut servers, MOMENT);
        assert!(is_locked_down(&panel));
        assert_eq!(rows(&mut panel, MOMENT).len(), 1);
        in_cluster(&mut panel, "beta");
        let exchanges = panel.service.begin_exchanges(MOMENT + 10).unwrap();
        assert!(exchanges.is_empty());
        assert!(is_locked_down(&panel), "its primary ends that");
        assert_eq!(rows(&mut panel, MOMENT + 10), []);
    }

    #[test]
    fn a_failed_firewall_change_leaves_the_list_as_it_was() {
        let mut panel = panel_of(&["vpn2"], false);
        let mut two = server();
        ban(&mut two, BANNED, MOMENT);
        panel.refuse_plans("nft failed");
        let exchange = panel.service.begin_exchanges(MOMENT).unwrap().remove(0);
        let from = PANEL.parse().unwrap();
        let back = two
            .service
            .exchange_back(exchange.offer, from, MOMENT)
            .unwrap()
            .unwrap();
        let service = &mut panel.service;
        let done = service.finish_exchange(&exchange.server, came(&back, None), MOMENT);
        assert_eq!(done, Err("nft failed".to_owned()));
        assert_eq!(blocks(&panel), []);
        assert!(!panel.audit().contains("took over"));
    }

    #[test]
    fn a_server_that_is_this_one_or_has_no_id_is_told_as_a_problem() {
        let mut panel = panel_of(&["vpn2"], false);
        let own = panel.service.attacks.guard.state.id.clone();
        for (id, problem) in [
            (String::new(), "it sent signals without an ID"),
            (own, SAME_ID),
        ] {
            let exchange = panel.service.begin_exchanges(MOMENT).unwrap().remove(0);
            assert!(exchange.looks_up);
            let back = Return {
                server: Signals {
                    id,
                    ..Signals::default()
                },
                ..Return::default()
            };
            let service = &mut panel.service;
            service
                .finish_exchange(&exchange.server, came(&back, Some(&["45.1.8.1"])), MOMENT)
                .unwrap();
            let row = &rows(&mut panel, MOMENT)[0];
            assert_eq!(row.problem.as_deref(), Some(problem));
        }
        assert!(panel.service.attacks.partners.is_empty());
    }

    #[test]
    fn only_the_panel_that_manages_the_servers_keeps_known_networks_to_send_on() {
        let mut panel = panel_of(&["vpn2", "vpn3"], false);
        let (mut two, mut three) = (server(), server());
        let mut servers = [("vpn2", &mut two), ("vpn3", &mut three)];
        round(&mut panel, &mut servers, MOMENT);
        round(&mut panel, &mut servers, MOMENT + 10);
        let kept = |fixture: &Fixture| -> Vec<bool> {
            let heard = fixture.service.attacks.guard.heard().values();
            heard.map(|one| !one.tags().accounts.is_empty()).collect()
        };
        assert_eq!(kept(&panel), [true, true]);
        for (_name, server) in &servers {
            assert_eq!(kept(server), [false, false]);
        }
        for exchange in panel.service.begin_exchanges(MOMENT + 20).unwrap() {
            assert_ne!(exchange.offer.have.accounts, "", "the panel has them");
            assert_eq!(exchange.offer.servers.len(), 2);
            for told in &exchange.offer.servers {
                assert_eq!(told.accounts.list, None, "the server had them");
            }
        }
    }

    #[test]
    fn the_addresses_of_the_last_partners_are_remembered() {
        let mut fixture = server();
        for number in 0..MOST_PARTNERS as u32 + 5 {
            let address = IpAddr::from((0x2d01_0000 + number).to_be_bytes());
            let at = MOMENT + u64::from(number);
            fixture.service.note_partner(address, at);
        }
        let partners = &fixture.service.attacks.partners;
        assert_eq!(partners.len(), MOST_PARTNERS);
        assert!(!partners.contains_key(&"45.1.0.4".parse().unwrap()));
        assert!(partners.contains_key(&"45.1.0.5".parse().unwrap()));
    }

    #[test]
    fn no_server_tells_anything_in_the_name_of_another_one() {
        let mut panel = panel_of(&["vpn2", "vpn3"], false);
        let mut two = server();
        let mut three = server();
        let id = two.service.attacks.guard.state.id.clone();
        three.service.attacks.guard.state.id = id;
        let mut servers = [("vpn2", &mut two), ("vpn3", &mut three)];
        round(&mut panel, &mut servers, MOMENT);
        spray(servers[1].1, 50, MOMENT + 10);
        round(&mut panel, &mut servers, MOMENT + 10);
        assert!(!is_locked_down(&panel));
        let shown = rows(&mut panel, MOMENT + 10);
        assert_eq!((shown[0].at, &shown[0].problem), (Some(MOMENT + 10), &None));
        assert_eq!(shown[1].at, None);
        let why = shown[1].problem.as_deref().unwrap();
        assert!(why.starts_with("it has the same ID as vpn2. "), "{why}");

        for (after, locked_down) in [(20, false), (39, false), (40, true)] {
            let now = MOMENT + after;
            for exchange in panel.service.begin_exchanges(now).unwrap() {
                let got = match exchange.server.name.as_str() {
                    "vpn2" => Err(Failure::Silent("it does not reply".to_owned())),
                    _vpn3 => {
                        let from = PANEL.parse().unwrap();
                        let there = &mut servers[1].1.service;
                        let back = there.exchange_back(over(&exchange.offer), from, now);
                        came(&back.unwrap().unwrap(), None)
                    }
                };
                let service = &mut panel.service;
                service.finish_exchange(&exchange.server, got, now).unwrap();
            }
            assert_eq!(is_locked_down(&panel), locked_down, "{after}");
        }
    }
}
