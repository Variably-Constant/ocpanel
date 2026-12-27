//! What keeps the IPsec tunnels up: their interfaces, their connections in
//! strongSwan, the starts of those this server starts, again and again with a
//! growing pause, the change to a tunnel's second gateway when the first does
//! not respond, and how each tunnel stands. One step does whatever is due and
//! waits for nothing but a name that is looked up.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::IpAddr;

use crate::charon::{self, Alert, Algorithms, Association, CHILD, Load, Own, Stage};
use crate::config::Host;
use crate::ipsec::{Connected, Inside, SignIn, State, Tunnel};
use crate::net::Network;
use crate::rtnetlink::{self, Kernel, Wanted};
use crate::tunnel_admission::Gateways;
use crate::vici::{Fault, Link, Section};

/// Seconds before a tunnel that did not come up is started again, after the
/// first failure and at most; each further failure doubles the pause.
const FIRST_PAUSE: u64 = 5;
const LONGEST_PAUSE: u64 = 60;

/// Seconds after which a gateway's name is looked up again while its tunnel
/// is down, and after which the interfaces and what strongSwan has loaded are
/// checked again.
const CHECK_AGAIN: u64 = 60;

/// Seconds between two looks at how the tunnels stand while nothing is due
/// and strongSwan reports nothing.
const LOOK_EVERY: u64 = 10;

/// What strongSwan is told and asked for.
pub trait Engine {
    fn algorithms(&mut self) -> Result<Algorithms, Fault>;
    /// The names of the connections and of the pre-shared keys it has.
    fn loaded(&mut self) -> Result<(BTreeSet<String>, BTreeSet<String>), Fault>;
    /// Loads a connection; the ID strongSwan gives the key of its
    /// certificate, for one that signs in with a certificate.
    fn load(&mut self, load: &Load) -> Result<Option<String>, Fault>;
    /// Forgets the connection `name` and its pre-shared key.
    fn unload(&mut self, name: &str) -> Result<(), Fault>;
    /// Forgets the key of a certificate by its ID.
    fn forget_key(&mut self, id: &str) -> Result<(), Fault>;
    /// Begins to connect, without waiting for the outcome.
    fn start(&mut self, name: &str) -> Result<(), Fault>;
    /// Ends the association `name`, and tells the gateway.
    fn stop(&mut self, name: &str) -> Result<(), Fault>;
    fn associations(&mut self) -> Result<Vec<Association>, Fault>;
}

impl<S: Read + Write> Engine for Link<S> {
    fn algorithms(&mut self) -> Result<Algorithms, Fault> {
        self.request("get-algorithms", &Section::new())
            .map(|reply| Algorithms::read(&reply))
    }

    fn loaded(&mut self) -> Result<(BTreeSet<String>, BTreeSet<String>), Fault> {
        let names = |reply: &Section, list: &str| -> BTreeSet<String> {
            reply.items(list).into_iter().map(str::to_owned).collect()
        };
        let connections = self.request("get-conns", &Section::new())?;
        let keys = self.request("get-shared", &Section::new())?;
        Ok((names(&connections, "conns"), names(&keys, "keys")))
    }

    fn load(&mut self, load: &Load) -> Result<Option<String>, Fault> {
        for certificate in &load.chain {
            self.request("load-cert", certificate)?;
        }
        let key = match &load.key {
            Some(key) => self.request("load-key", key)?.text("id").map(str::to_owned),
            None => None,
        };
        if let Some(shared) = &load.shared {
            self.request("load-shared", shared)?;
        }
        self.request("load-conn", &load.connection)
            .map(|_reply| key)
    }

    fn unload(&mut self, name: &str) -> Result<(), Fault> {
        for (command, field) in [("unload-conn", "name"), ("unload-shared", "id")] {
            match self.request(command, &Section::new().with(field, name)) {
                Ok(_reply) => {}
                Err(Fault::Refused(why)) => crate::console::log_warn!(
                    "helper",
                    "IPsec tunnels: strongSwan had no {name} to forget: {why}"
                ),
                Err(fault) => return Err(fault),
            }
        }
        Ok(())
    }

    fn forget_key(&mut self, id: &str) -> Result<(), Fault> {
        match self.request("unload-key", &Section::new().with("id", id)) {
            Ok(_reply) => Ok(()),
            Err(Fault::Refused(why)) => {
                crate::console::log_warn!(
                    "helper",
                    "IPsec tunnels: strongSwan had no key {id} to forget: {why}"
                );
                Ok(())
            }
            Err(fault) => Err(fault),
        }
    }

    fn start(&mut self, name: &str) -> Result<(), Fault> {
        let message = Section::new()
            .with("child", CHILD)
            .with("ike", name)
            .with("timeout", "-1");
        self.request("initiate", &message).map(|_reply| ())
    }

    fn stop(&mut self, name: &str) -> Result<(), Fault> {
        let message = Section::new().with("ike", name).with("timeout", "-1");
        self.request("terminate", &message).map(|_reply| ())
    }

    fn associations(&mut self) -> Result<Vec<Association>, Fault> {
        let listed = self.list("list-sas", "list-sa", &Section::new())?;
        charon::associations(&listed).map_err(Fault::Gone)
    }
}

/// The tunnels there have to be at `now`, and the server's own networks and
/// addresses, which a tunnel uses that names none.
#[derive(Debug, Clone, Copy)]
pub struct Wish<'a> {
    pub now: u64,
    pub tunnels: &'a [Tunnel],
    /// The networks of the VPN's clients.
    pub pools: &'a [Network],
    /// This server's addresses in them.
    pub inside: &'a [Inside],
    /// The name or the address others find this server at, when its settings
    /// have one.
    pub own: Option<&'a Host>,
}

/// What the keeper works with.
pub struct Tools<'a> {
    pub engine: &'a mut dyn Engine,
    pub kernel: &'a mut dyn Kernel,
    /// The addresses of a host name.
    pub find: &'a mut dyn FnMut(&str) -> Result<Vec<IpAddr>, String>,
    /// Has the firewall let in the gateways at these addresses, and any
    /// address when none is among them.
    pub admit: &'a mut dyn FnMut(&Gateways) -> Result<(), String>,
}

/// Where one of a tunnel's gateways is, and what strongSwan has loaded for
/// it.
#[derive(Debug, Clone, Default)]
struct Place {
    address: Option<IpAddr>,
    /// Why its name has no address, when the last lookup failed.
    unknown: Option<String>,
    loaded: Option<Load>,
    /// The ID of its certificate's key in strongSwan.
    key: Option<String>,
}

/// A tunnel as the keeper knows it.
#[derive(Debug, Clone)]
struct Kept {
    tunnel: Tunnel,
    places: Vec<Place>,
    /// The keys of certificates strongSwan has for this tunnel, by their IDs.
    keys: BTreeSet<String>,
    /// When the gateways' names were last looked up.
    found_at: Option<u64>,
    /// The gateway that is in use or tried next.
    place: usize,
    /// Whether a start is under way, how many failed in a row, and when the
    /// next is due.
    trying: bool,
    failed: u32,
    next: u64,
    /// Since when the tunnel is as it is.
    since: u64,
    up: Option<Association>,
    why: Option<String>,
}

impl Kept {
    fn new(tunnel: &Tunnel, now: u64) -> Kept {
        Kept {
            tunnel: tunnel.clone(),
            places: vec![Place::default(); tunnel.gateways.len()],
            keys: BTreeSet::new(),
            found_at: None,
            place: 0,
            trying: false,
            failed: 0,
            next: now,
            since: now,
            up: None,
            why: None,
        }
    }

    /// The reason `alert` gives, in words.
    fn note(&mut self, alert: &Alert) {
        let certificates = matches!(self.tunnel.sign_in, SignIn::Certificate { .. });
        self.why = Some(alert.why.words(certificates).to_owned());
    }

    /// Whether `alert` is about this tunnel.
    fn is_meant_by(&self, alert: &Alert) -> bool {
        match (alert.connection, &alert.there) {
            (Some((id, _place)), _) => id == self.tunnel.id,
            (None, Some(there)) => self.places.iter().any(|place| {
                place
                    .address
                    .is_some_and(|address| address.to_string() == *there)
            }),
            (None, None) => false,
        }
    }

    /// Looks the gateways' names up when that is due. A name that has another
    /// address now has its connection loaded again.
    fn find(&mut self, now: u64, find: &mut dyn FnMut(&str) -> Result<Vec<IpAddr>, String>) {
        if let Some(at) = self.found_at
            && (self.up.is_some() || now < at + CHECK_AGAIN)
        {
            return;
        }
        self.found_at = Some(now);
        for (place, gateway) in self.places.iter_mut().zip(&self.tunnel.gateways) {
            if gateway.address.is_empty() {
                continue;
            }
            place.unknown = None;
            if let Ok::<IpAddr, _>(address) = gateway.address.parse() {
                place.address = Some(address);
                continue;
            }
            match find(&gateway.address) {
                Ok(found) if place.address.is_some_and(|known| found.contains(&known)) => {}
                Ok(found) => match found.first() {
                    Some(first) => place.address = Some(*first),
                    None => {
                        place.unknown =
                            Some(format!("the name {} has no address", gateway.address));
                    }
                },
                Err(error) => {
                    place.unknown = Some(format!(
                        "the name {} could not be looked up: {error}",
                        gateway.address
                    ));
                }
            }
        }
    }

    /// Loads what changed since it was loaded, or was not loaded yet. A
    /// connection whose settings changed ends and is started again.
    fn load(
        &mut self,
        now: u64,
        own: Own<'_>,
        algorithms: &Algorithms,
        engine: &mut dyn Engine,
        associations: &[Association],
    ) -> Result<(), Fault> {
        for (index, place) in self.places.iter_mut().enumerate() {
            let anywhere = self
                .tunnel
                .gateways
                .get(index)
                .is_some_and(|gateway| gateway.address.is_empty());
            if place.address.is_none() && !anywhere {
                self.why = place.unknown.clone();
                continue;
            }
            let load = match Load::of(&self.tunnel, index, place.address, own, algorithms) {
                Ok(load) => load,
                Err(error) => {
                    self.why = Some(error);
                    continue;
                }
            };
            if place.loaded.as_ref() == Some(&load) {
                continue;
            }
            if place.loaded.is_some() {
                if has(associations, self.tunnel.id, index) {
                    engine.stop(&load.name)?;
                }
                engine.unload(&load.name)?;
                place.loaded = None;
            }
            match engine.load(&load) {
                Ok(key) => {
                    place.key = key;
                    place.loaded = Some(load);
                    self.trying = false;
                    self.failed = 0;
                    self.next = now;
                    self.why = None;
                }
                Err(Fault::Refused(why)) => {
                    self.why = Some(format!("strongSwan refuses the tunnel's settings: {why}"));
                }
                Err(fault) => return Err(fault),
            }
        }
        let used: BTreeSet<String> = self
            .places
            .iter()
            .filter_map(|place| place.key.clone())
            .collect();
        for unused in self.keys.difference(&used) {
            engine.forget_key(unused)?;
        }
        self.keys = used;
        Ok(())
    }

    /// Takes note that the tunnel is down because of the `problem` its
    /// interface has.
    fn lacks_interface(&mut self, now: u64, problem: &str) {
        if self.up.take().is_some() {
            self.since = now;
        }
        self.trying = false;
        self.failed = 0;
        self.next = now + LOOK_EVERY;
        self.why = Some(problem.to_owned());
    }

    /// Ends and unloads the tunnel's connections, which are of no use while
    /// its interface has a `problem`.
    fn halt(
        &mut self,
        now: u64,
        problem: &str,
        engine: &mut dyn Engine,
        associations: &[Association],
    ) -> Result<(), Fault> {
        for (index, place) in self.places.iter_mut().enumerate() {
            place.key = None;
            let Some(load) = place.loaded.take() else {
                continue;
            };
            if has(associations, self.tunnel.id, index) {
                engine.stop(&load.name)?;
            }
            engine.unload(&load.name)?;
        }
        for key in std::mem::take(&mut self.keys) {
            engine.forget_key(&key)?;
        }
        self.lacks_interface(now, problem);
        Ok(())
    }

    /// Follows the tunnel's associations, and starts it when that is due.
    fn follow(
        &mut self,
        now: u64,
        associations: &[Association],
        engine: &mut dyn Engine,
    ) -> Result<(), Fault> {
        let mine = associations
            .iter()
            .filter(|association| association.tunnel == self.tunnel.id);
        let best =
            mine.max_by_key(|association| (association.stage, association.place == self.place));
        if let Some(up) = best.filter(|association| association.stage == Stage::Up) {
            if self.up.is_none() {
                self.since = up
                    .seconds
                    .map_or(now, |seconds| now.saturating_sub(seconds));
            }
            self.up = Some(up.clone());
            self.place = up.place;
            self.trying = false;
            self.failed = 0;
            self.next = now;
            self.why = None;
            return Ok(());
        }
        if self.up.take().is_some() {
            self.since = now;
        }
        if self.tunnel.gateway_starts
            || best.is_some_and(|association| association.stage == Stage::Begun)
        {
            return Ok(());
        }
        if self.trying {
            self.trying = false;
            self.failed = self.failed.saturating_add(1);
            self.next = now + pause(self.failed);
            if self.why.is_none() {
                self.why =
                    Some("the tunnel did not come up; strongSwan's log has the reason".to_owned());
            }
            self.place = (self.place + 1) % self.places.len().max(1);
        }
        let ready = |place: usize| {
            self.places
                .get(place)
                .is_some_and(|place| place.loaded.is_some())
        };
        if now < self.next {
            return Ok(());
        }
        if !ready(self.place) {
            let Some(other) = (0..self.places.len()).find(|place| ready(*place)) else {
                return Ok(());
            };
            self.place = other;
        }
        engine.start(&charon::name_of(self.tunnel.id, self.place))?;
        self.trying = true;
        Ok(())
    }

    fn state(&self) -> State {
        match &self.up {
            Some(up) => State::Up(Box::new(Connected {
                since: self.since,
                gateway: up.place,
                here: up.here.clone(),
                there: up.there.clone(),
                local_id: up.local_id.clone(),
                remote_id: up.remote_id.clone(),
                translated: up.translated,
                first: up.first.clone(),
                second: up.second.clone(),
                bytes_in: 0,
                bytes_out: 0,
            })),
            None => State::Down {
                since: self.since,
                why: self.why.clone(),
            },
        }
    }
}

/// Whether `associations` has one of the gateway at `place` of tunnel `id`.
fn has(associations: &[Association], id: u32, place: usize) -> bool {
    associations
        .iter()
        .any(|association| association.tunnel == id && association.place == place)
}

/// The seconds before the next start after `failed` failures in a row.
fn pause(failed: u32) -> u64 {
    let doubled = FIRST_PAUSE.checked_shl(failed.saturating_sub(1));
    match doubled {
        Some(pause) if pause > 0 => pause.min(LONGEST_PAUSE),
        Some(_) | None => LONGEST_PAUSE,
    }
}

/// The interfaces as they were last set up: what was wanted, when, and what
/// was wrong.
#[derive(Debug, Default)]
struct Interfaces {
    wanted: Vec<Wanted>,
    at: u64,
    problems: BTreeMap<String, String>,
}

/// The address others find this server at, from the name it was looked up
/// under, and when.
#[derive(Debug, Default)]
struct Found {
    name: String,
    address: Option<IpAddr>,
    at: Option<u64>,
}

/// The tunnels as they are kept.
#[derive(Debug, Default)]
pub struct Keeper {
    kept: BTreeMap<u32, Kept>,
    interfaces: Interfaces,
    own: Found,
    /// What strongSwan has, once it was asked, and when it was last checked
    /// that nothing of it was unloaded by others.
    algorithms: Option<Algorithms>,
    checked: Option<u64>,
}

impl Keeper {
    /// Takes note that strongSwan started again or another connection to it
    /// is used, so that everything is loaded once more.
    pub fn begin_again(&mut self) {
        self.algorithms = None;
        self.checked = None;
        for kept in self.kept.values_mut() {
            kept.keys.clear();
            for place in &mut kept.places {
                place.loaded = None;
                place.key = None;
            }
        }
    }

    /// Does what is due at `wish.now`, with the errors strongSwan reported
    /// since the last step in `alerts`; how each tunnel stands, by its ID.
    pub fn step(
        &mut self,
        wish: &Wish<'_>,
        alerts: &[Alert],
        tools: &mut Tools<'_>,
    ) -> Result<BTreeMap<u32, State>, Fault> {
        let now = wish.now;
        self.set_up_interfaces(wish, tools.kernel);
        let algorithms = match &self.algorithms {
            Some(algorithms) => algorithms.clone(),
            None => {
                let found = tools.engine.algorithms()?;
                self.algorithms = Some(found.clone());
                found
            }
        };
        self.unload_others(wish, tools.engine)?;
        self.find_own(wish, tools.find);
        let own = Own {
            pools: wish.pools,
            address: self.own.address,
        };
        let associations = tools.engine.associations()?;
        for tunnel in wish.tunnels {
            let kept = self
                .kept
                .entry(tunnel.id)
                .or_insert_with(|| Kept::new(tunnel, now));
            if kept.tunnel.gateways != tunnel.gateways {
                kept.places
                    .resize_with(tunnel.gateways.len(), Place::default);
                kept.found_at = None;
                kept.place = 0;
                for (place, (was, is)) in kept
                    .places
                    .iter_mut()
                    .zip(kept.tunnel.gateways.iter().zip(&tunnel.gateways))
                {
                    if was.address != is.address {
                        place.address = None;
                    }
                }
            }
            kept.tunnel = tunnel.clone();
            if let Some(latest) = alerts.iter().rfind(|alert| kept.is_meant_by(alert)) {
                kept.note(latest);
            }
            kept.find(now, tools.find);
        }
        if let Err(error) = (tools.admit)(&self.gateways()) {
            crate::console::log_warn!(
                "tunnels",
                "the firewall could not be told which gateways to let in: {error}"
            );
        }
        for kept in self.kept.values_mut() {
            match self.interfaces.problems.get(&kept.tunnel.interface()) {
                Some(problem) => kept.halt(now, problem, tools.engine, &associations)?,
                None => {
                    kept.load(now, own, &algorithms, tools.engine, &associations)?;
                    kept.follow(now, &associations, tools.engine)?;
                }
            }
        }
        self.states(tools.kernel)
    }

    /// How the tunnels of `wish` stand when none of them gets an interface:
    /// each is down for what the kernel says, and strongSwan has nothing to
    /// do. None in every other case.
    pub fn without_interfaces(
        &mut self,
        wish: &Wish<'_>,
        kernel: &mut dyn Kernel,
    ) -> Option<BTreeMap<u32, State>> {
        self.set_up_interfaces(wish, kernel);
        let mut states = BTreeMap::new();
        for tunnel in wish.tunnels {
            let problem = self.interfaces.problems.get(&tunnel.interface())?;
            let kept = self
                .kept
                .entry(tunnel.id)
                .or_insert_with(|| Kept::new(tunnel, wish.now));
            kept.lacks_interface(wish.now, problem);
            states.insert(tunnel.id, kept.state());
        }
        (!states.is_empty()).then_some(states)
    }

    /// Finds this server's own address: a name is looked up at first, and now
    /// and then while a tunnel is down. An address that is still among the
    /// name's stays in use, and so does the last one when a lookup fails.
    fn find_own(
        &mut self,
        wish: &Wish<'_>,
        find: &mut dyn FnMut(&str) -> Result<Vec<IpAddr>, String>,
    ) {
        let name = match wish.own {
            Some(Host::Name(name)) => name,
            Some(Host::Address(address)) => {
                self.own = Found {
                    address: Some(*address),
                    ..Found::default()
                };
                return;
            }
            None => {
                self.own = Found::default();
                return;
            }
        };
        if self.own.name != *name {
            self.own = Found {
                name: name.clone(),
                ..Found::default()
            };
        }
        let down = self.kept.values().any(|kept| kept.up.is_none());
        let due = |at: u64| down && wish.now >= at + CHECK_AGAIN;
        if !self.own.at.is_none_or(due) {
            return;
        }
        self.own.at = Some(wish.now);
        match find(name) {
            Ok(found) if self.own.address.is_some_and(|known| found.contains(&known)) => {}
            Ok(found) => {
                let v4 = found.iter().find(|address| address.is_ipv4());
                self.own.address = v4.or(found.first()).copied().or(self.own.address);
            }
            Err(error) => crate::console::log_warn!(
                "helper",
                "IPsec tunnels: this server's own name {name} could not be looked up: {error}"
            ),
        }
    }

    /// The address others find this server at, which it signs in as where a
    /// tunnel's settings have no ID; none while it is not known.
    pub fn own_address(&self) -> Option<IpAddr> {
        self.own.address
    }

    /// Sets the interfaces up when the tunnels changed or a while passed.
    fn set_up_interfaces(&mut self, wish: &Wish<'_>, kernel: &mut dyn Kernel) {
        let wanted: Vec<Wanted> = wish
            .tunnels
            .iter()
            .map(|tunnel| Wanted::of(tunnel, wish.inside))
            .collect();
        let due = wish.now >= self.interfaces.at + CHECK_AGAIN;
        if self.interfaces.wanted == wanted && !due && self.interfaces.problems.is_empty() {
            return;
        }
        let problems = match rtnetlink::set_up(kernel, &wanted) {
            Ok(problems) => problems,
            Err(error) => wanted
                .iter()
                .map(|one| (one.name.clone(), error.clone()))
                .collect(),
        };
        self.interfaces = Interfaces {
            wanted,
            at: wish.now,
            problems,
        };
    }

    /// Ends and unloads the connections of tunnels that are gone, and finds
    /// out now and then which ones others unloaded.
    fn unload_others(&mut self, wish: &Wish<'_>, engine: &mut dyn Engine) -> Result<(), Fault> {
        let stays: BTreeMap<u32, usize> = wish
            .tunnels
            .iter()
            .map(|tunnel| (tunnel.id, tunnel.gateways.len()))
            .collect();
        let wanted: BTreeSet<String> = stays
            .iter()
            .flat_map(|(id, places)| (0..*places).map(|place| charon::name_of(*id, place)))
            .collect();
        let gone = self.kept.values().any(|kept| {
            stays
                .get(&kept.tunnel.id)
                .is_none_or(|places| *places < kept.places.len())
        });
        let due = self.checked.is_none_or(|at| wish.now >= at + CHECK_AGAIN);
        if !gone && !due {
            return Ok(());
        }
        self.checked = Some(wish.now);
        let (connections, keys) = engine.loaded()?;
        let ends = engine.associations()?;
        for name in connections
            .iter()
            .filter(|name| charon::is_ours(name) && !wanted.contains(*name))
        {
            if ends
                .iter()
                .any(|end| charon::name_of(end.tunnel, end.place) == *name)
            {
                engine.stop(name)?;
            }
            engine.unload(name)?;
        }
        for (_id, kept) in self
            .kept
            .extract_if(.., |id, _kept| !stays.contains_key(id))
        {
            for key in &kept.keys {
                engine.forget_key(key)?;
            }
        }
        for kept in self.kept.values_mut() {
            for place in &mut kept.places {
                let missing = place.loaded.as_ref().is_some_and(|load| {
                    !connections.contains(&load.name)
                        || (load.shared.is_some() && !keys.contains(&load.name))
                });
                if missing {
                    place.loaded = None;
                }
            }
        }
        Ok(())
    }

    /// How each tunnel stands, with its interface's traffic.
    fn states(&self, kernel: &mut dyn Kernel) -> Result<BTreeMap<u32, State>, Fault> {
        let links = kernel.links().map_err(Fault::Refused)?;
        Ok(self
            .kept
            .iter()
            .map(|(id, kept)| {
                let interface = kept.tunnel.interface();
                let mut state = kept.state();
                if let State::Up(up) = &mut state
                    && let Some(link) = links.iter().find(|link| link.name == interface)
                {
                    up.bytes_in = link.bytes_in;
                    up.bytes_out = link.bytes_out;
                }
                (*id, state)
            })
            .collect())
    }

    /// The addresses the gateways of the kept tunnels are at; none among them
    /// for a gateway that connects from any address.
    fn gateways(&self) -> Gateways {
        self.kept
            .values()
            .flat_map(|kept| kept.places.iter().zip(&kept.tunnel.gateways))
            .filter(|(place, gateway)| place.address.is_some() || gateway.address.is_empty())
            .map(|(place, _gateway)| place.address)
            .collect()
    }

    /// The seconds until the next step is due at `now`, when nothing happens
    /// before.
    pub fn rest(&self, now: u64) -> u64 {
        self.kept
            .values()
            .filter(|kept| kept.up.is_none() && !kept.trying && !kept.tunnel.gateway_starts)
            .map(|kept| kept.next.saturating_sub(now))
            .fold(LOOK_EVERY, u64::min)
            .max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::Secret;
    use crate::charon::Why;
    use crate::charon::samples::{algorithms, listed};
    use crate::ipsec::SignInForm;
    use crate::ipsec::samples::{ca, form, net, tunnel};
    use crate::rtnetlink::fake::Fake;
    use crate::vici::script::{CONFIRMED, Script, response};

    /// A strongSwan that keeps what it is given.
    #[derive(Default)]
    struct Strongswan {
        connections: BTreeMap<String, Load>,
        associations: Vec<Association>,
        started: Vec<String>,
        stopped: Vec<String>,
        forgotten: Vec<String>,
        refuses: Option<String>,
        gone: bool,
    }

    /// The ID strongSwan gives the key of the certificate `load` signs in
    /// with.
    fn key_id(load: &Load) -> Option<String> {
        let key = load.key.as_ref()?.text("data").unwrap();
        Some(format!("{:02x?}", crate::secret::digest(key)))
    }

    impl Strongswan {
        /// The association of `name` comes to `stage`.
        fn at(&mut self, name: &str, stage: Stage) {
            let (state, child) = match stage {
                Stage::Begun => ("CONNECTING", None),
                Stage::SignedIn => ("ESTABLISHED", None),
                Stage::Up => ("ESTABLISHED", Some("INSTALLED")),
            };
            self.associations
                .retain(|one| charon::name_of(one.tunnel, one.place) != name);
            let found = charon::associations(&[listed(name, state, child)]).unwrap();
            self.associations.extend(found);
        }
    }

    impl Engine for Strongswan {
        fn algorithms(&mut self) -> Result<Algorithms, Fault> {
            match self.gone {
                true => Err(Fault::Gone("it ended".to_owned())),
                false => Ok(algorithms()),
            }
        }

        fn loaded(&mut self) -> Result<(BTreeSet<String>, BTreeSet<String>), Fault> {
            let names: BTreeSet<String> = self.connections.keys().cloned().collect();
            Ok((names.clone(), names))
        }

        fn load(&mut self, load: &Load) -> Result<Option<String>, Fault> {
            if let Some(why) = &self.refuses {
                return Err(Fault::Refused(why.clone()));
            }
            self.connections.insert(load.name.clone(), load.clone());
            Ok(key_id(load))
        }

        fn unload(&mut self, name: &str) -> Result<(), Fault> {
            self.connections.remove(name).unwrap();
            Ok(())
        }

        fn forget_key(&mut self, id: &str) -> Result<(), Fault> {
            self.forgotten.push(id.to_owned());
            Ok(())
        }

        fn start(&mut self, name: &str) -> Result<(), Fault> {
            assert!(self.connections.contains_key(name), "{name} is not loaded");
            self.started.push(name.to_owned());
            Ok(())
        }

        fn stop(&mut self, name: &str) -> Result<(), Fault> {
            self.stopped.push(name.to_owned());
            self.associations
                .retain(|one| charon::name_of(one.tunnel, one.place) != name);
            Ok(())
        }

        fn associations(&mut self) -> Result<Vec<Association>, Fault> {
            Ok(self.associations.clone())
        }
    }

    /// A keeper with a strongSwan, a kernel and names to look up.
    #[derive(Default)]
    struct Bench {
        keeper: Keeper,
        engine: Strongswan,
        kernel: Fake,
        names: BTreeMap<String, Vec<IpAddr>>,
        lookups: u32,
        own: Option<Host>,
        admitted: Vec<Gateways>,
    }

    impl Bench {
        fn step_with(
            &mut self,
            now: u64,
            tunnels: &[Tunnel],
            alerts: &[Alert],
        ) -> Result<BTreeMap<u32, State>, Fault> {
            let pools = [net("192.168.255.0/24")];
            let inside = [Inside::parse("192.168.255.1/32").unwrap()];
            let wish = Wish {
                now,
                tunnels,
                pools: &pools,
                inside: &inside,
                own: self.own.as_ref(),
            };
            let (names, lookups) = (&self.names, &mut self.lookups);
            let mut find = |name: &str| {
                *lookups += 1;
                match names.get(name) {
                    Some(found) => Ok(found.clone()),
                    None => Err("no such host".to_owned()),
                }
            };
            let admitted = &mut self.admitted;
            let mut admit = |gateways: &Gateways| {
                if admitted.last() != Some(gateways) {
                    admitted.push(gateways.clone());
                }
                Ok(())
            };
            let mut tools = Tools {
                engine: &mut self.engine,
                kernel: &mut self.kernel,
                find: &mut find,
                admit: &mut admit,
            };
            self.keeper.step(&wish, alerts, &mut tools)
        }

        fn step(&mut self, now: u64, tunnels: &[Tunnel]) -> BTreeMap<u32, State> {
            self.step_with(now, tunnels, &[]).unwrap()
        }

        /// How the tunnels stand while there is no strongSwan yet.
        fn before(&mut self, now: u64, tunnels: &[Tunnel]) -> Option<BTreeMap<u32, State>> {
            let wish = Wish {
                now,
                tunnels,
                pools: &[],
                inside: &[],
                own: None,
            };
            self.keeper.without_interfaces(&wish, &mut self.kernel)
        }
    }

    fn why(state: &State) -> &str {
        match state {
            State::Down { why: Some(why), .. } => why,
            other => panic!("no reason: {other:?}"),
        }
    }

    /// A tunnel to an office, with the same key at every call.
    fn office() -> Tunnel {
        let mut form = form("Office", "203.0.113.5", "10.1.0.0/16");
        form.first.key = Some(Secret::new("office-key-1234567890".to_owned()));
        tunnel(1, &form)
    }

    #[test]
    fn a_tunnel_comes_up_and_is_started_again_when_it_ends() {
        let mut bench = Bench::default();
        let tunnels = [office()];
        let states = bench.step(1000, &tunnels);
        assert_eq!(
            states[&1],
            State::Down {
                since: 1000,
                why: None
            }
        );
        assert_eq!(bench.engine.started, ["ocpanel-1-1"]);
        assert_eq!(bench.kernel.routes.len(), 1);
        bench.engine.at("ocpanel-1-1", Stage::Begun);
        bench.step(1001, &tunnels);
        assert_eq!(bench.engine.started.len(), 1);
        bench.engine.at("ocpanel-1-1", Stage::Up);
        bench.kernel.links[0].bytes_in = 700;
        let State::Up(up) = &bench.step(1050, &tunnels)[&1] else {
            panic!("the tunnel is not up");
        };
        // The association is 42 seconds old.
        assert_eq!((up.since, up.gateway, up.bytes_in), (1008, 0, 700));
        assert_eq!(up.second.cipher, "AES-256-GCM");
        assert_eq!(bench.keeper.rest(1050), 10);
        // New keys of the first phase do not begin the time anew.
        bench.engine.associations[0].seconds = Some(1);
        let State::Up(up) = &bench.step(1100, &tunnels)[&1] else {
            panic!("the tunnel is not up");
        };
        assert_eq!(up.since, 1008);
        bench.engine.associations.clear();
        let states = bench.step(1200, &tunnels);
        assert_eq!(
            states[&1],
            State::Down {
                since: 1200,
                why: None
            }
        );
        assert_eq!(bench.engine.started.len(), 2);
        // The interface and its routes stay while the tunnel is down.
        assert_eq!(bench.kernel.routes.len(), 1);
    }

    #[test]
    fn a_tunnel_that_fails_is_tried_with_growing_pauses_and_says_why() {
        let mut bench = Bench::default();
        let tunnels = [office()];
        let refused = Alert {
            connection: Some((1, 0)),
            there: Some("203.0.113.5".to_owned()),
            why: Why::OwnSignIn,
        };
        bench.step(0, &tunnels);
        let mut starts = vec![0];
        for now in 1..200 {
            let states = bench
                .step_with(now, &tunnels, std::slice::from_ref(&refused))
                .unwrap();
            assert!(why(&states[&1]).contains("pre-shared key"));
            if bench.engine.started.len() > starts.len() {
                starts.push(now);
            }
        }
        // Each start fails within a second; then 5, 10, 20, 40, 60 and 60
        // seconds pass.
        assert_eq!(starts, [0, 6, 17, 38, 79, 140]);
        assert_eq!(bench.keeper.rest(150), 10);
        assert_eq!(pause(1), 5);
        assert_eq!(pause(40), 60);
        assert_eq!(pause(u32::MAX), 60);
        // A corrected key is tried at once.
        let mut corrected = office();
        corrected.gateways[0].key = Some(Secret::new("another-key".to_owned()));
        let before = bench.engine.started.len();
        bench.step(200, &[corrected]);
        assert_eq!(bench.engine.started.len(), before + 1);
    }

    #[test]
    fn a_failure_without_a_reason_points_to_the_log() {
        let mut bench = Bench::default();
        bench.step(0, &[office()]);
        let states = bench.step(1, &[office()]);
        assert!(why(&states[&1]).ends_with("strongSwan's log has the reason"));
        assert_eq!(bench.keeper.rest(1), 5);
        assert_eq!(bench.keeper.rest(100), 1);
    }

    #[test]
    fn the_second_gateway_is_tried_when_the_first_does_not_respond() {
        let mut form = form("Cloud", "203.0.113.5", "10.1.0.0/16");
        form.second.address = "203.0.113.6".to_owned();
        let tunnels = [tunnel(1, &form)];
        let mut bench = Bench::default();
        bench.step(0, &tunnels);
        assert_eq!(bench.engine.connections.len(), 2);
        bench.step(1, &tunnels);
        bench.step(6, &tunnels);
        assert_eq!(bench.engine.started, ["ocpanel-1-1", "ocpanel-1-2"]);
        bench.engine.at("ocpanel-1-2", Stage::Up);
        let states = bench.step(7, &tunnels);
        assert!(matches!(&states[&1], State::Up(up) if up.gateway == 1));
        assert_eq!(
            bench.keeper.gateways(),
            BTreeSet::from([
                Some("203.0.113.5".parse().unwrap()),
                Some("203.0.113.6".parse().unwrap()),
            ])
        );
        // The second is tried first when it goes away, and then the first.
        bench.engine.associations.clear();
        bench.step(100, &tunnels);
        bench.step(101, &tunnels);
        bench.step(106, &tunnels);
        assert_eq!(bench.engine.started[2..], ["ocpanel-1-2", "ocpanel-1-1"]);
    }

    #[test]
    fn a_gateway_that_starts_the_tunnel_is_waited_for() {
        let mut form = form("Branch", "", "10.1.0.0/16");
        form.gateway_starts = true;
        form.first.id = "branch.example.com".to_owned();
        let tunnels = [tunnel(1, &form)];
        let mut bench = Bench::default();
        for now in [0, 100, 1000] {
            bench.step(now, &tunnels);
        }
        assert!(bench.engine.started.is_empty());
        assert_eq!(bench.engine.connections.len(), 1);
        assert_eq!(bench.keeper.gateways(), BTreeSet::from([None]));
        assert_eq!(bench.keeper.rest(1000), 10);
        bench.engine.at("ocpanel-1-1", Stage::Up);
        assert!(matches!(bench.step(1001, &tunnels)[&1], State::Up(_)));
    }

    #[test]
    fn a_name_is_looked_up_again_while_the_tunnel_is_down() {
        let mut bench = Bench::default();
        let tunnels = [tunnel(1, &form("Home", "fw.example.com", "10.1.0.0/16"))];
        let states = bench.step(1000, &tunnels);
        assert_eq!(
            why(&states[&1]),
            "the name fw.example.com could not be looked up: no such host"
        );
        assert!(bench.engine.connections.is_empty() && bench.engine.started.is_empty());
        let address = |last: u8| IpAddr::from([198, 51, 100, last]);
        bench
            .names
            .insert("fw.example.com".to_owned(), vec![address(1), address(2)]);
        bench.step(1059, &tunnels);
        assert_eq!(bench.lookups, 1);
        bench.step(1060, &tunnels);
        assert_eq!(bench.engine.started, ["ocpanel-1-1"]);
        bench.engine.at("ocpanel-1-1", Stage::Up);
        bench.step(1061, &tunnels);
        bench.step(1200, &tunnels);
        assert_eq!(bench.lookups, 2);
        // An address that is still among the name's stays in use.
        bench
            .names
            .insert("fw.example.com".to_owned(), vec![address(2), address(1)]);
        bench.engine.associations.clear();
        bench.step(1300, &tunnels);
        assert_eq!(bench.keeper.gateways(), BTreeSet::from([Some(address(1))]));
        bench
            .names
            .insert("fw.example.com".to_owned(), vec![address(3)]);
        bench.step(1360, &tunnels);
        assert_eq!(bench.keeper.gateways(), BTreeSet::from([Some(address(3))]));
        let load = &bench.engine.connections["ocpanel-1-1"];
        let connection = load.connection.section("ocpanel-1-1").unwrap();
        assert_eq!(connection.items("remote_addrs"), ["198.51.100.3"]);
        bench.names.insert("fw.example.com".to_owned(), Vec::new());
        let states = bench.step(1420, &tunnels);
        assert!(matches!(&states[&1], State::Down { .. }));
        assert_eq!(bench.keeper.gateways(), BTreeSet::from([Some(address(3))]));
    }

    #[test]
    fn this_server_signs_in_as_the_address_its_name_has() {
        let mut bench = Bench {
            own: Some(Host::Name("vpn.example.net".to_owned())),
            ..Bench::default()
        };
        let six: IpAddr = "2001:db8::1".parse().unwrap();
        let address = |last: u8| IpAddr::from([198, 51, 100, last]);
        let id = |bench: &Bench| {
            let load = &bench.engine.connections["ocpanel-1-1"];
            let connection = load.connection.section("ocpanel-1-1").unwrap();
            let local = connection.section("local").unwrap();
            local.text("id").map(str::to_owned)
        };
        // Until the name has an address strongSwan uses its own.
        bench.step(1000, &[office()]);
        assert_eq!((id(&bench), bench.keeper.own_address()), (None, None));
        let give = |bench: &mut Bench, addresses: &[IpAddr]| {
            bench
                .names
                .insert("vpn.example.net".to_owned(), addresses.to_vec());
        };
        give(&mut bench, &[six, address(1), address(2)]);
        bench.step(1059, &[office()]);
        assert_eq!(bench.lookups, 1);
        bench.step(1060, &[office()]);
        assert_eq!(id(&bench).as_deref(), Some("198.51.100.1"));
        // It stays while the name still has it, and while the tunnel is up.
        give(&mut bench, &[address(2), address(1)]);
        bench.step(1120, &[office()]);
        assert_eq!(id(&bench).as_deref(), Some("198.51.100.1"));
        bench.engine.at("ocpanel-1-1", Stage::Up);
        bench.step(1121, &[office()]);
        give(&mut bench, &[address(3)]);
        bench.step(1300, &[office()]);
        assert_eq!(bench.keeper.own_address(), Some(address(1)));
        bench.engine.associations.clear();
        bench.step(1301, &[office()]);
        bench.step(1302, &[office()]);
        assert_eq!(id(&bench).as_deref(), Some("198.51.100.3"));
        bench.names.clear();
        bench.step(1400, &[office()]);
        assert_eq!(bench.keeper.own_address(), Some(address(3)));
        bench.own = Some(Host::Address(address(9)));
        bench.step(1401, &[office()]);
        assert_eq!(id(&bench).as_deref(), Some("198.51.100.9"));
        bench.own = None;
        bench.step(1402, &[office()]);
        assert_eq!(id(&bench), None);
    }

    #[test]
    fn a_change_of_networks_moves_routes_and_leaves_the_tunnel_up() {
        let mut bench = Bench::default();
        bench.step(0, &[office()]);
        bench.engine.at("ocpanel-1-1", Stage::Up);
        bench.step(1, &[office()]);
        let mut changed = office();
        changed.networks = vec![net("10.9.0.0/16")];
        changed.name = "Office 2".to_owned();
        changed.egress = true;
        let states = bench.step(2, &[changed]);
        assert!(matches!(states[&1], State::Up(_)));
        assert_eq!(bench.kernel.routes[0].network, net("10.9.0.0/16"));
        assert!(bench.engine.stopped.is_empty());
    }

    #[test]
    fn changed_settings_end_the_tunnel_and_start_it_again() {
        let mut bench = Bench::default();
        bench.step(0, &[office()]);
        bench.engine.at("ocpanel-1-1", Stage::Up);
        bench.step(1, &[office()]);
        let mut changed = office();
        changed.gateways[0].address = "203.0.113.9".to_owned();
        let states = bench.step(2, &[changed]);
        assert!(matches!(states[&1], State::Up(_)));
        assert_eq!(bench.engine.stopped, ["ocpanel-1-1"]);
        let states = bench.step(3, &[office()]);
        assert!(matches!(states[&1], State::Down { since: 3, .. }));
        assert_eq!(bench.engine.started.len(), 2);
    }

    #[test]
    fn a_removed_tunnel_ends_and_leaves_nothing() {
        let mut bench = Bench::default();
        let mut second = form("Cloud", "203.0.113.7", "10.2.0.0/16");
        second.second.address = "203.0.113.8".to_owned();
        let cloud = tunnel(2, &second);
        bench.step(0, &[office(), cloud.clone()]);
        bench.engine.at("ocpanel-1-1", Stage::Up);
        bench.engine.at("ocpanel-2-2", Stage::Up);
        bench.step(1, &[office(), cloud.clone()]);
        let mut smaller = cloud;
        smaller.gateways.truncate(1);
        let states = bench.step(2, &[smaller]);
        assert_eq!(states.keys().collect::<Vec<_>>(), [&2]);
        assert_eq!(bench.engine.stopped, ["ocpanel-1-1", "ocpanel-2-2"]);
        assert_eq!(
            bench.engine.connections.keys().collect::<Vec<_>>(),
            ["ocpanel-2-1"]
        );
        assert_eq!(bench.kernel.links.len(), 1);
        assert!(bench.step(3, &[]).is_empty());
        assert!(bench.engine.connections.is_empty() && bench.kernel.links.is_empty());
        // The firewall lets in the gateways of the tunnels there are.
        let gateways: Vec<usize> = bench.admitted.iter().map(BTreeSet::len).collect();
        assert_eq!(gateways, [3, 1, 0]);
    }

    #[test]
    fn the_key_of_a_certificate_is_forgotten_once_no_tunnel_uses_it() {
        let mut bench = Bench::default();
        let mut form = form("Office", "203.0.113.5", "10.1.0.0/16");
        form.local_id = "vpn.example.com".to_owned();
        form.second.address = "203.0.113.6".to_owned();
        form.sign_in = SignInForm::Made { gateway_ca: ca() };
        let (first, second) = (tunnel(1, &form), tunnel(1, &form));
        let id = |tunnel: &Tunnel| {
            let load = Load::of(tunnel, 0, None, Own::default(), &algorithms()).unwrap();
            key_id(&load).unwrap()
        };
        bench.step(0, std::slice::from_ref(&first));
        // Another key of this server, and then another address of a gateway
        // with the same key.
        bench.step(1, std::slice::from_ref(&second));
        assert_eq!(bench.engine.forgotten, [id(&first)]);
        let mut moved = second.clone();
        moved.gateways[1].address = "203.0.113.7".to_owned();
        bench.step(2, &[moved]);
        assert_eq!(bench.engine.forgotten.len(), 1);
        bench.step(3, &[office()]);
        assert_eq!(bench.engine.forgotten, [id(&first), id(&second)]);
        let mut cloud = second;
        cloud.id = 2;
        bench.step(4, std::slice::from_ref(&cloud));
        bench.step(5, &[]);
        assert_eq!(bench.engine.forgotten.last(), Some(&id(&cloud)));
        assert_eq!(bench.engine.forgotten.len(), 3);
    }

    #[test]
    fn a_strongswan_that_started_again_gets_everything_once_more() {
        let mut bench = Bench::default();
        bench.step(0, &[office()]);
        bench.engine = Strongswan {
            gone: true,
            ..Strongswan::default()
        };
        bench.keeper.begin_again();
        let fault = bench.step_with(1, &[office()], &[]).unwrap_err();
        assert_eq!(fault, Fault::Gone("it ended".to_owned()));
        bench.engine.gone = false;
        // One of a tunnel that was removed meanwhile is unloaded, and those
        // that are not ocpanel's stay.
        let load = |name: &str| {
            let mut load = Load::of(&office(), 0, None, Own::default(), &algorithms()).unwrap();
            load.name = name.to_owned();
            (name.to_owned(), load)
        };
        bench.engine.connections = BTreeMap::from([load("ocpanel-9-1"), load("office")]);
        bench.step(2, &[office()]);
        assert_eq!(
            bench.engine.connections.keys().collect::<Vec<_>>(),
            ["ocpanel-1-1", "office"]
        );
        // What another program unloaded is loaded again within a minute.
        bench.engine.connections.clear();
        bench.step(3, &[office()]);
        assert!(bench.engine.connections.is_empty());
        bench.step(63, &[office()]);
        assert_eq!(bench.engine.connections.len(), 1);
    }

    #[test]
    fn a_refusal_and_a_missing_interface_are_the_reasons_shown() {
        let mut bench = Bench::default();
        bench.engine.refuses = Some("invalid value for: proposals".to_owned());
        let states = bench.step(0, &[office()]);
        assert_eq!(
            why(&states[&1]),
            "strongSwan refuses the tunnel's settings: invalid value for: proposals"
        );
        bench.engine.refuses = None;
        bench.kernel = Fake {
            refuses: Some(95),
            ..Fake::default()
        };
        bench.keeper = Keeper::default();
        let states = bench.step(1, &[office()]);
        assert!(why(&states[&1]).contains("no XFRM interfaces"));
        assert!(bench.engine.connections.is_empty());
        bench.kernel.refuses = None;
        bench.step(2, &[office()]);
        assert_eq!(bench.kernel.links.len(), 1);
        assert_eq!(bench.engine.connections.len(), 1);
    }

    #[test]
    fn a_tunnel_without_an_interface_is_not_started() {
        let mut bench = Bench::default();
        assert_eq!(bench.before(0, &[]), None);
        bench.kernel.refuses = Some(95);
        let states = bench.before(0, &[office()]).unwrap();
        assert!(why(&states[&1]).contains("no XFRM interfaces"));
        assert_eq!(bench.keeper.rest(0), LOOK_EVERY);
        assert_eq!(bench.before(30, &[office()]), Some(states));
        bench.kernel.refuses = None;
        assert_eq!(bench.before(40, &[office()]), None);
        bench.step(40, &[office()]);
        assert_eq!(bench.engine.started, ["ocpanel-1-1"]);

        // One that is up ends when its interface is gone and cannot be made
        // again.
        bench.engine.at("ocpanel-1-1", Stage::Up);
        assert!(matches!(bench.step(41, &[office()])[&1], State::Up(_)));
        bench.kernel.links.clear();
        bench.kernel.refuses = Some(95);
        let states = bench.step(101, &[office()]);
        assert!(why(&states[&1]).contains("no XFRM interfaces"));
        assert!(matches!(states[&1], State::Down { since: 101, .. }));
        assert_eq!(bench.engine.stopped, ["ocpanel-1-1"]);
        assert!(bench.engine.connections.is_empty());
    }

    #[test]
    fn an_alert_without_a_name_is_told_by_the_gateways_address() {
        let mut bench = Bench::default();
        let mut waits = office();
        waits.gateway_starts = true;
        let mut other = tunnel(2, &form("Cloud", "203.0.113.7", "10.2.0.0/16"));
        other.gateway_starts = true;
        let tunnels = [waits, other];
        bench.step(0, &tunnels);
        let alert = Alert {
            connection: None,
            there: Some("203.0.113.7".to_owned()),
            why: Why::FirstPhase,
        };
        let nobody = Alert {
            there: None,
            ..alert.clone()
        };
        let states = bench.step_with(1, &tunnels, &[alert, nobody]).unwrap();
        assert!(why(&states[&2]).contains("first phase"));
        assert!(matches!(&states[&1], State::Down { why: None, .. }));
    }

    #[test]
    fn requests_to_strongswan_name_the_connection() {
        let yes = response(&Section::new().with("success", "yes"));
        let no = response(
            &Section::new()
                .with("success", "no")
                .with("errmsg", "not found"),
        );
        let names = response(
            &Section::new()
                .with_list("conns", ["ocpanel-1-1"])
                .with_list("keys", ["ocpanel-1-1"]),
        );
        let mut link = Link::new(Script::of(&[
            yes.clone(),
            yes.clone(),
            yes.clone(),
            no,
            yes.clone(),
            yes,
            names.clone(),
            names,
            CONFIRMED.to_vec(),
            response(&Section::new()),
            CONFIRMED.to_vec(),
        ]));
        let load = Load::of(&office(), 0, None, Own::default(), &algorithms()).unwrap();
        assert_eq!(link.load(&load).unwrap(), None);
        link.start("ocpanel-1-1").unwrap();
        link.unload("ocpanel-1-1").unwrap();
        link.stop("ocpanel-1-1").unwrap();
        let (connections, keys) = link.loaded().unwrap();
        assert!(connections.contains("ocpanel-1-1") && keys.contains("ocpanel-1-1"));
        assert!(link.associations().unwrap().is_empty());
        let sent = String::from_utf8_lossy(&link.stream().sent).into_owned();
        let places: Vec<usize> = [
            "load-shared",
            "load-conn",
            "initiate",
            "unload-conn",
            "unload-shared",
            "terminate",
            "get-conns",
            "get-shared",
            "list-sa",
            "list-sas",
        ]
        .into_iter()
        .map(|command| sent.find(command).unwrap())
        .collect();
        assert!(places.is_sorted(), "{places:?}");
    }
}
