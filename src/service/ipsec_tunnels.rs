//! The IPsec tunnels as the helper manages them: the list admins keep on the
//! Sites page, how each stands as the thread that keeps them up reports it,
//! the problems the dashboard lists, and the alerts when a tunnel stays down
//! and when it is up again.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::mpsc::Sender;

use super::*;
use crate::config::{Host, UNNAMED};
use crate::extras::{Context, published_networks};
use crate::ipsec::{Draft, Form, Inside, SignIn, State, Tunnel, Tunnels, new_key};
use crate::protocol::{TunnelView, TunnelsHere};

/// The refusal of a change to a tunnel that is not there.
const NO_TUNNEL: &str = "there is no such tunnel; it may have been removed meanwhile";

/// Seconds a tunnel is down before the dashboard lists it and the alert
/// channels hear of it.
const TOLD_AFTER: u64 = 60;

/// Seconds before a certificate's end from which the dashboard lists it.
const ENDS_SOON: u64 = attention::EXPIRY_WARNING_DAYS * 86_400;

/// How a tunnel stands since the helper started, or since it was turned on.
#[derive(Debug, Clone)]
struct Standing {
    state: State,
    /// Whether the alert channels heard that it is down.
    told: bool,
}

/// What the helper keeps of the IPsec tunnels.
pub struct IpsecTunnels {
    list: Tunnels,
    standing: BTreeMap<u32, Standing>,
    /// The address this server's name has, as it was last looked up.
    own: Option<IpAddr>,
    /// Wakes the thread that keeps the tunnels up; none where none runs.
    wake: Option<Sender<()>>,
}

impl IpsecTunnels {
    /// The tunnels in `list`, none seen yet, and `wake` to wake the thread
    /// that keeps them up.
    pub fn new(list: Tunnels, wake: Option<Sender<()>>) -> IpsecTunnels {
        IpsecTunnels {
            list,
            standing: BTreeMap::new(),
            own: None,
            wake,
        }
    }

    /// The tunnels, oldest first.
    pub(super) fn list(&self) -> &[Tunnel] {
        self.list.list()
    }

    /// The networks behind the tunnels, each with whose it is.
    pub(super) fn published(&self) -> Vec<(String, Network)> {
        self.list.published(None)
    }
}

/// What the thread that keeps the tunnels up works from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WantedTunnels {
    /// The tunnels that have to be up on this server.
    pub tunnels: Vec<Tunnel>,
    /// The networks of the VPN's clients.
    pub pools: Vec<Network>,
    /// This server's addresses in them.
    pub inside: Vec<Inside>,
    /// The name or the address others find this server at.
    pub own: Option<Host>,
    /// The tunnels that have to stay down, by their ID, each with why.
    pub blocked: BTreeMap<u32, String>,
}

/// What that thread found.
#[derive(Debug, Clone)]
pub struct TunnelReport {
    /// The address this server's name has.
    pub own: Option<IpAddr>,
    /// How each tunnel stands, by its ID, or why none can be up.
    pub states: Result<BTreeMap<u32, State>, String>,
    /// The tunnels that have to stay down, as the thread got them.
    pub blocked: BTreeMap<u32, String>,
}

/// The address ocserv gives itself in the pool `pool`: the first one.
fn first_of(pool: &Network) -> Inside {
    let (first, last) = pool.edges();
    let next = match first {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from_bits(v4.to_bits().saturating_add(1))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits().saturating_add(1))),
    };
    Inside {
        address: next.min(last),
        prefix: match pool.is_ipv4() {
            true => 32,
            false => 128,
        },
    }
}

/// The VPN's own networks: the server's IPv4 and IPv6 pools, and the pools
/// of groups that have their own.
struct Pools {
    v4: Option<Network>,
    v6: Option<Network>,
    groups: Vec<(String, Network)>,
}

impl Pools {
    fn of(config: &ServerConfig, directories: &Directories) -> Result<Pools, String> {
        Ok(Pools {
            v4: overrides::pool(config)?,
            v6: pool_v6(config)?,
            groups: directories.group_pools(None)?,
        })
    }

    fn all(&self) -> Vec<Network> {
        self.v4
            .into_iter()
            .chain(self.v6)
            .chain(self.groups.iter().map(|(_group, pool)| *pool))
            .collect()
    }

    /// This server's addresses in the server's own pools.
    fn inside(&self) -> Vec<Inside> {
        self.v4.iter().chain(&self.v6).map(first_of).collect()
    }
}

/// Why `tunnel` has to stay down: the VPN's pools or the `local` networks use
/// one of its networks. Each start can bring other pools and local networks
/// than those the tunnel was saved with.
fn in_use(tunnel: &Tunnel, pools: &Pools, local: &[Network]) -> Option<String> {
    let networks: Vec<String> = tunnel.networks.iter().map(Network::to_string).collect();
    let lines: Vec<&str> = networks.iter().map(String::as_str).collect();
    let context = Context {
        pool: pools.v4.as_ref(),
        pool6: pools.v6.as_ref(),
        group_pools: &pools.groups,
        published: &[],
        local,
    };
    published_networks(&lines, &context).err()
}

/// Writes to the console when a tunnel comes up, goes down, or is down for
/// another reason.
fn log_change(name: &str, was: Option<&State>, is: &State) {
    let line = match (was, is) {
        (Some(State::Up(_)), State::Up(_)) => return,
        (_was, State::Up(up)) => {
            crate::console::note(
                "tunnels",
                &format!(
                    "the IPsec tunnel {name} is up with {}, encrypted with {}",
                    up.there, up.second.cipher
                ),
            );
            return;
        }
        (Some(State::Down { why: before, .. }), State::Down { why, .. }) if before == why => {
            return;
        }
        (_was, State::Down { why: Some(why), .. }) => {
            format!("the IPsec tunnel {name} is down: {why}")
        }
        (Some(State::Up(_)), State::Down { why: None, .. }) => {
            format!("the IPsec tunnel {name} is down")
        }
        (_was, State::Down { why: None, .. } | State::Off | State::Elsewhere) => return,
    };
    crate::console::warn("tunnels", &line);
}

impl Service {
    /// Wakes the thread that keeps the tunnels up, if one runs.
    pub(super) fn wake_tunnels(&self) {
        if let Some(wake) = &self.tunnels.wake
            && let Err(error) = wake.send(())
        {
            crate::console::log_warn!("helper", "IPsec tunnels: {error}");
        }
    }

    /// Reads the tunnels again, as after failover replaced the file with the
    /// primary's.
    pub(super) fn reload_tunnels(&mut self) -> Result<(), String> {
        self.tunnels.list.reload()?;
        self.wake_tunnels();
        Ok(())
    }

    /// The tunnels that have to be up on this server, and what they need of
    /// it. A replica has none, since a gateway keeps one tunnel to a cluster.
    pub fn wanted_tunnels(&self) -> Result<WantedTunnels, String> {
        let on: Vec<&Tunnel> = match self.is_replica() {
            true => Vec::new(),
            false => {
                let list = self.tunnels.list().iter();
                list.filter(|tunnel| tunnel.on).collect()
            }
        };
        if on.is_empty() {
            return Ok(WantedTunnels::default());
        }
        let (config, directories, _server) = self.server_settings()?;
        let pools = Pools::of(&config, &directories)?;
        let mut tunnels = Vec::new();
        let mut blocked = BTreeMap::new();
        for tunnel in on {
            match in_use(tunnel, &pools, &self.local_networks) {
                Some(why) => {
                    blocked.insert(tunnel.id, why);
                }
                None => tunnels.push(tunnel.clone()),
            }
        }
        Ok(WantedTunnels {
            tunnels,
            pools: pools.all(),
            inside: pools.inside(),
            own: self.named_host().cloned(),
            blocked,
        })
    }

    /// The name or the address the settings give this server; none while
    /// they give none.
    fn named_host(&self) -> Option<&Host> {
        match &self.vpn_address.host {
            Host::Name(name) if name == UNNAMED => None,
            host => Some(host),
        }
    }

    /// Records how the tunnels stand at `now`, as the thread that keeps them
    /// up found it, and tells the alert channels of one that stays down and
    /// of one that is up again.
    pub fn note_tunnels(&mut self, report: TunnelReport, now: u64) {
        self.tunnels.own = report.own;
        let on: Vec<(u32, String)> = self
            .tunnels
            .list()
            .iter()
            .filter(|tunnel| tunnel.on)
            .map(|tunnel| (tunnel.id, tunnel.name.clone()))
            .collect();
        let mut before = std::mem::take(&mut self.tunnels.standing);
        for (id, name) in on {
            let was = before.remove(&id);
            let down = |why: &str| State::Down {
                since: match was.as_ref().map(|was| &was.state) {
                    Some(State::Down { since, .. }) => *since,
                    Some(State::Off | State::Elsewhere | State::Up(_)) | None => now,
                },
                why: Some(why.to_owned()),
            };
            let is = match (report.blocked.get(&id), &report.states) {
                (Some(why), _any) => Some(down(why)),
                (None, Err(why)) => Some(down(why)),
                (None, Ok(states)) => states.get(&id).cloned(),
            };
            let Some(state) = is else {
                self.tunnels.standing.extend(was.map(|was| (id, was)));
                continue;
            };
            log_change(&name, was.as_ref().map(|was| &was.state), &state);
            let told = self.tell_of_tunnel(&name, was.as_ref(), &state, now);
            self.tunnels.standing.insert(id, Standing { state, told });
        }
    }

    /// Tells the alert channels that the tunnel `name` is down once it is
    /// for TOLD_AFTER seconds, and that it is up again; whether they have
    /// heard that it is down.
    fn tell_of_tunnel(&mut self, name: &str, was: Option<&Standing>, is: &State, now: u64) -> bool {
        let told = was.is_some_and(|was| was.told);
        let (text, up) = match is {
            State::Down { since, why } if !told && now.saturating_sub(*since) >= TOLD_AFTER => {
                let text = match why {
                    Some(why) => format!("the IPsec tunnel {name} is down: {why}"),
                    None => format!("the IPsec tunnel {name} is down"),
                };
                (text, false)
            }
            State::Up(up) if told => {
                let text = match was.map(|was| &was.state) {
                    Some(State::Down { since, .. }) => {
                        let span = crate::units::span(up.since.saturating_sub(*since));
                        format!("the IPsec tunnel {name} is up again after {span}")
                    }
                    Some(State::Off | State::Elsewhere | State::Up(_)) | None => {
                        format!("the IPsec tunnel {name} is up again")
                    }
                };
                (text, true)
            }
            State::Off | State::Elsewhere | State::Up(_) | State::Down { .. } => return told,
        };
        let store = &self.store;
        let everyone = |_name: &str| true;
        let owner = |name: &str| owns(store, name);
        self.alerts
            .raise(now, Topic::Tunnels, &text, &everyone, &owner);
        // The dashboard's list has the tunnel that is down, and puts it among
        // the notifications.
        if up
            && let Err(error) = notify(
                store,
                &mut self.notifications,
                now,
                Topic::Tunnels,
                &text,
                &everyone,
            )
        {
            crate::console::log_warn!("helper", "a notification could not be saved: {error}");
        }
        !up
    }

    /// How `tunnel` stands at `now`.
    fn tunnel_state(&self, tunnel: &Tunnel, now: u64) -> State {
        if !tunnel.on {
            return State::Off;
        }
        if self.is_replica() {
            return State::Elsewhere;
        }
        match self.tunnels.standing.get(&tunnel.id) {
            Some(standing) => standing.state.clone(),
            None => State::Down {
                since: now,
                why: None,
            },
        }
    }

    fn tunnel_view(&self, tunnel: &Tunnel, now: u64) -> TunnelView {
        TunnelView {
            tunnel: tunnel.without_keys(),
            weak_key: tunnel.has_weak_key(),
            state: self.tunnel_state(tunnel, now),
        }
    }

    /// Every tunnel as the Sites page shows it.
    pub(super) fn tunnel_views(&self, now: u64) -> Vec<TunnelView> {
        self.tunnels
            .list()
            .iter()
            .map(|tunnel| self.tunnel_view(tunnel, now))
            .collect()
    }

    /// The networks VPN clients get their addresses from: the server's own
    /// pools and those of groups that have one.
    pub(super) fn vpn_networks(&self) -> Result<Vec<Network>, String> {
        let config = ServerConfig::read(&self.ocserv_config)?;
        Ok(Pools::of(&config, &Directories::of(&config))?.all())
    }

    /// What the gateways at the other end need to know of this server.
    pub(super) fn tunnels_here(&self) -> Result<TunnelsHere, String> {
        let (config, directories, _server) = self.server_settings()?;
        let pools = Pools::of(&config, &directories)?;
        let host = self.named_host();
        Ok(TunnelsHere {
            host: host.map(Host::authority),
            address: match host {
                Some(Host::Address(address)) => Some(*address),
                Some(Host::Name(_)) | None => self.tunnels.own,
            },
            pools: pools.all(),
            inside: pools.inside(),
        })
    }

    /// The tunnel `id` for its page.
    pub(super) fn tunnel(&mut self, token: &str, id: u32, now: u64) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        let Some(tunnel) = self.tunnels.list.get(id) else {
            return Ok(no_tunnel());
        };
        Ok(Response::Tunnel {
            view: Box::new(self.tunnel_view(tunnel, now)),
            here: self.tunnels_here()?,
        })
    }

    /// The tunnel `form` describes, checked against the networks this server
    /// and its users have, as `admin` adds it at `now` or changes tunnel
    /// `id`; or why it cannot be.
    fn draft_tunnel(
        &self,
        id: Option<u32>,
        form: &Form,
        admin: &str,
        now: u64,
    ) -> Result<Result<Draft, String>, String> {
        let (config, directories, _server) = self.server_settings()?;
        let pools = Pools::of(&config, &directories)?;
        let mut published = directories.published(None)?;
        published.extend(self.tunnels.list.published(id));
        let context = Context {
            pool: pools.v4.as_ref(),
            pool6: pools.v6.as_ref(),
            group_pools: &pools.groups,
            published: &published,
            local: &self.local_networks,
        };
        let drafted = self.tunnels.list.draft(form, id, &context, admin, now);
        Ok(drafted.and_then(|draft| draft.ok_or_else(|| NO_TUNNEL.to_owned())))
    }

    /// Keeps `tunnel` and has the firewall follow; a tunnel the firewall
    /// refuses is taken back. The tunnel as it is kept.
    fn keep_tunnel(&mut self, tunnel: Tunnel, now: u64) -> Result<Tunnel, String> {
        let (before, kept) = self.tunnels.list.put(tunnel)?;
        if let Err(error) = self.sync_sites(now) {
            let undone = match before {
                Some(before) => self.tunnels.list.restore(before),
                None => self.tunnels.list.remove(kept.id).map(|_removed| ()),
            };
            return Err(match undone {
                Ok(()) => error,
                Err(undo) => format!("{error}; the change could not be undone either: {undo}"),
            });
        }
        self.wake_tunnels();
        Ok(kept)
    }

    /// Adds the tunnel `form` describes, or changes tunnel `id` to it.
    pub(super) fn put_tunnel(
        &mut self,
        token: &str,
        csrf: &str,
        id: Option<u32>,
        form: &Form,
        now: u64,
    ) -> Result<Response, String> {
        let action = match id {
            Some(_id) => "vpn.tunnel.change",
            None => "vpn.tunnel.add",
        };
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let draft = match self.draft_tunnel(id, form, &session.admin, now)? {
            Ok(draft) => draft,
            Err(message) => return self.change_outcome(&session, action, Err(message), now),
        };
        let detail = match id.and_then(|id| self.tunnels.list.get(id)) {
            Some(before) => match draft.tunnel.changes_from(before).as_slice() {
                [] => {
                    return Ok(Response::TunnelKept {
                        id: before.id,
                        keys: draft.made,
                    });
                }
                changes => format!("changed {}: {}", before.name, changes.join("; ")),
            },
            None => format!("added {}", draft.tunnel.describe()),
        };
        let kept = self.keep_tunnel(draft.tunnel, now)?;
        self.change_outcome(&session, action, Ok(detail), now)?;
        Ok(Response::TunnelKept {
            id: kept.id,
            keys: draft.made,
        })
    }

    /// Turns tunnel `id` on or off.
    pub(super) fn switch_tunnel(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        on: bool,
        now: u64,
    ) -> Result<Response, String> {
        let action = match on {
            true => "vpn.tunnel.on",
            false => "vpn.tunnel.off",
        };
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(mut tunnel) = self.tunnels.list.get(id).cloned() else {
            return self.change_outcome(&session, action, Err(NO_TUNNEL.to_owned()), now);
        };
        if tunnel.on == on {
            return Ok(Response::Done);
        }
        tunnel.on = on;
        let kept = self.keep_tunnel(tunnel, now)?;
        self.tunnels.standing.remove(&id);
        let detail = match on {
            true => format!("turned {} on", kept.name),
            false => format!("turned {} off", kept.name),
        };
        self.change_outcome(&session, action, Ok(detail), now)
    }

    /// Has a new pre-shared key made for each of the addresses tunnel `id`
    /// has a gateway at.
    pub(super) fn new_tunnel_keys(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        now: u64,
    ) -> Result<Response, String> {
        let action = "vpn.tunnel.key";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let mut tunnel = match self.tunnels.list.get(id) {
            Some(tunnel) if tunnel.sign_in == SignIn::Key => tunnel.clone(),
            Some(tunnel) => {
                let message = format!("{} signs in with certificates, not with a key", tunnel.name);
                return self.change_outcome(&session, action, Err(message), now);
            }
            None => {
                return self.change_outcome(&session, action, Err(NO_TUNNEL.to_owned()), now);
            }
        };
        let mut keys = Vec::new();
        for gateway in &mut tunnel.gateways {
            let key = new_key()?;
            gateway.key = Some(key.clone());
            keys.push(Some(key));
        }
        let kept = self.keep_tunnel(tunnel, now)?;
        let detail = format!("made a new pre-shared key for {}", kept.name);
        self.change_outcome(&session, action, Ok(detail), now)?;
        Ok(Response::TunnelKept { id, keys })
    }

    /// Removes tunnel `id` with its keys.
    pub(super) fn remove_tunnel(
        &mut self,
        token: &str,
        csrf: &str,
        id: u32,
        now: u64,
    ) -> Result<Response, String> {
        let action = "vpn.tunnel.remove";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(removed) = self.tunnels.list.remove(id)? else {
            return self.change_outcome(&session, action, Err(NO_TUNNEL.to_owned()), now);
        };
        let name = removed.name.clone();
        if let Err(error) = self.sync_sites(now) {
            return Err(match self.tunnels.list.restore(removed) {
                Ok(()) => error,
                Err(undo) => format!("{error}; the change could not be undone either: {undo}"),
            });
        }
        self.tunnels.standing.remove(&id);
        self.wake_tunnels();
        self.change_outcome(&session, action, Ok(format!("removed {name}")), now)
    }

    /// The problems the dashboard lists: each tunnel that is down for
    /// TOLD_AFTER seconds, and each certificate of one that ends soon.
    pub(super) fn tunnel_concerns(&self, now: u64) -> Vec<Concern> {
        let mut concerns = Vec::new();
        if self.is_replica() {
            return concerns;
        }
        for tunnel in self.tunnels.list().iter().filter(|tunnel| tunnel.on) {
            let name = || tunnel.name.clone();
            if let Some(standing) = self.tunnels.standing.get(&tunnel.id)
                && let State::Down { since, why } = &standing.state
                && now.saturating_sub(*since) >= TOLD_AFTER
            {
                concerns.push(Concern::TunnelDown {
                    tunnel: name(),
                    why: why.clone(),
                });
            }
            let SignIn::Certificate {
                certificate,
                gateway_ca,
                ..
            } = &tunnel.sign_in
            else {
                continue;
            };
            for (pem, own) in [(certificate, true), (gateway_ca, false)] {
                let at = match crate::kit::certificate_facts(pem) {
                    Ok(facts) => facts.not_after,
                    Err(error) => {
                        crate::console::log_warn!(
                            "helper",
                            "a certificate of the IPsec tunnel {} cannot be read: {error}",
                            tunnel.name
                        );
                        continue;
                    }
                };
                if at <= now.saturating_add(ENDS_SOON) {
                    concerns.push(match own {
                        true => Concern::TunnelCertificateEnds { tunnel: name(), at },
                        false => Concern::TunnelGatewayCaEnds { tunnel: name(), at },
                    });
                }
            }
        }
        concerns
    }
}

/// The reply for a tunnel that is not there.
fn no_tunnel() -> Response {
    Response::Invalid {
        message: NO_TUNNEL.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::super::tests::{
        Fixture, LAN, MOMENT, PASSWORD, add_channel, choose, concerns, hook, in_cluster, pull,
        sent, set_settings, signed_in,
    };
    use super::*;
    use crate::alerts::Secret;
    use crate::ipsec::samples::{ca, form, net};
    use crate::ipsec::{Connected, GatewayForm, SignInForm, Suite};

    /// An admin's session and its CSRF token.
    type Signed = (String, String);

    /// A service whose one admin, alex, has `role` and is signed in.
    fn bench(role: Role) -> (Fixture, Signed) {
        let mut fixture = Fixture::new(|admin| admin.role = role);
        let (session, csrf, _scope) = signed_in(fixture.login("alex", PASSWORD, LAN, MOMENT));
        (fixture, (session, csrf))
    }

    fn put(fixture: &mut Fixture, signed: &Signed, id: Option<u32>, form: &Form) -> Response {
        let request = Request::PutTunnel {
            session: signed.0.clone(),
            csrf: signed.1.clone(),
            id,
            form: Box::new(form.clone()),
        };
        fixture.service.handle(request, MOMENT)
    }

    fn switch(fixture: &mut Fixture, signed: &Signed, id: u32, on: bool) -> Response {
        let request = Request::SwitchTunnel {
            session: signed.0.clone(),
            csrf: signed.1.clone(),
            id,
            on,
        };
        fixture.service.handle(request, MOMENT)
    }

    fn new_keys(fixture: &mut Fixture, signed: &Signed, id: u32) -> Response {
        let request = Request::NewTunnelKeys {
            session: signed.0.clone(),
            csrf: signed.1.clone(),
            id,
        };
        fixture.service.handle(request, MOMENT)
    }

    fn remove(fixture: &mut Fixture, signed: &Signed, id: u32) -> Response {
        let request = Request::RemoveTunnel {
            session: signed.0.clone(),
            csrf: signed.1.clone(),
            id,
        };
        fixture.service.handle(request, MOMENT)
    }

    /// The tunnel `id` as its page shows it.
    fn shown(fixture: &mut Fixture, signed: &Signed, id: u32) -> (TunnelView, TunnelsHere) {
        let request = Request::Tunnel {
            session: signed.0.clone(),
            id,
        };
        match fixture.service.handle(request, MOMENT) {
            Response::Tunnel { view, here } => (*view, here),
            other => panic!("expected the tunnel, got {other:?}"),
        }
    }

    /// Adds the tunnel Head office to a FortiGate with 10.20.0.0/16 behind it.
    fn head_office(fixture: &mut Fixture, signed: &Signed) -> u32 {
        let form = form("Head office", "fw.example.com", "10.20.0.0/16");
        match put(fixture, signed, None, &form) {
            Response::TunnelKept { id, .. } => id,
            other => panic!("expected the tunnel to be kept, got {other:?}"),
        }
    }

    /// Why a change was refused.
    fn refusal(response: Response) -> String {
        match response {
            Response::Invalid { message } => message,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// The networks that stay inside the VPN and those that connect beyond
    /// it, as the firewall loaded them last.
    fn loaded(fixture: &Fixture) -> (Vec<Network>, Vec<Network>) {
        let networks = fixture.site_plan().unwrap().networks;
        (networks.closed, networks.open)
    }

    /// The file with the tunnels.
    fn kept(fixture: &Fixture) -> String {
        std::fs::read_to_string(fixture.dir.path().join(crate::ipsec::FILE)).unwrap()
    }

    fn up(since: u64) -> State {
        let suite = Suite {
            cipher: "AES-256-GCM".to_owned(),
            exchange: None,
        };
        State::Up(Box::new(Connected {
            since,
            gateway: 0,
            here: "203.0.113.5".to_owned(),
            there: "198.51.100.7".to_owned(),
            local_id: "203.0.113.5".to_owned(),
            remote_id: "198.51.100.7".to_owned(),
            translated: false,
            first: suite.clone(),
            second: suite,
            bytes_in: 0,
            bytes_out: 0,
        }))
    }

    fn down(since: u64, why: &str) -> State {
        State::Down {
            since,
            why: Some(why.to_owned()),
        }
    }

    /// Reports `state` for the tunnel `id` at `now`.
    fn report(fixture: &mut Fixture, id: u32, state: State, now: u64) {
        let report = TunnelReport {
            own: None,
            states: Ok([(id, state)].into()),
            blocked: BTreeMap::new(),
        };
        fixture.service.note_tunnels(report, now);
    }

    #[test]
    fn an_operator_adds_a_tunnel_and_gets_its_new_key_once() {
        let (mut fixture, signed) = bench(Role::Operator);
        let office = form("Head office", "fw.example.com", "10.20.0.0/16");
        let key = match put(&mut fixture, &signed, None, &office) {
            Response::TunnelKept { id: 1, keys } => match keys.as_slice() {
                [Some(key)] => key.expose().to_owned(),
                other => panic!("expected one new key, got {other:?}"),
            },
            other => panic!("expected the tunnel to be kept, got {other:?}"),
        };
        assert_eq!(key.len(), 40);
        assert!(kept(&fixture).contains(&key));

        let (view, here) = shown(&mut fixture, &signed, 1);
        assert_eq!(view.tunnel.name, "Head office");
        assert_eq!(view.tunnel.gateways[0].key, None);
        assert!(!view.weak_key);
        assert_eq!(
            view.state,
            State::Down {
                since: MOMENT,
                why: None
            }
        );
        assert_eq!(here.pools, [net("192.168.255.0/24")]);
        assert_eq!(here.inside, [Inside::parse("192.168.255.1/32").unwrap()]);
        assert_eq!((here.host, here.address), (None, None));

        let audit = fixture.audit();
        assert!(!audit.contains(&key), "{audit}");
        assert!(
            audit.contains(
                "added Head office: FortiGate at fw.example.com, with 10.20.0.0/16 behind it, \
                 signing in with a pre-shared key"
            ),
            "{audit}"
        );
        assert_eq!(loaded(&fixture), (vec![net("10.20.0.0/16")], Vec::new()));
    }

    #[test]
    fn a_viewer_sees_a_tunnel_and_changes_none() {
        let (mut fixture, signed) = bench(Role::Viewer);
        let tunnel = crate::ipsec::samples::tunnel(
            0,
            &form("Head office", "fw.example.com", "10.20.0.0/16"),
        );
        fixture.service.keep_tunnel(tunnel, MOMENT).unwrap();
        assert_eq!(shown(&mut fixture, &signed, 1).0.tunnel.name, "Head office");

        let before = kept(&fixture);
        let other = form("Branch", "fw2.example.com", "10.21.0.0/16");
        let refused = [
            put(&mut fixture, &signed, None, &other),
            put(&mut fixture, &signed, Some(1), &other),
            switch(&mut fixture, &signed, 1, false),
            new_keys(&mut fixture, &signed, 1),
            remove(&mut fixture, &signed, 1),
        ];
        for response in refused {
            assert_eq!(
                refusal(response),
                "your role lets you look but not change anything"
            );
        }
        assert_eq!(kept(&fixture), before);
    }

    #[test]
    fn a_change_without_a_new_key_keeps_the_saved_one() {
        let (mut fixture, signed) = bench(Role::Owner);
        let mut office = form("Head office", "fw.example.com", "10.20.0.0/16");
        office.first.key = Some(Secret::new("short-key-1".to_owned()));
        assert_eq!(
            put(&mut fixture, &signed, None, &office),
            Response::TunnelKept {
                id: 1,
                keys: vec![None]
            }
        );
        assert!(shown(&mut fixture, &signed, 1).0.weak_key);

        office.first.key = None;
        office.networks = "10.20.0.0/16\n10.30.0.0/16".to_owned();
        office.egress = true;
        assert_eq!(
            put(&mut fixture, &signed, Some(1), &office),
            Response::TunnelKept {
                id: 1,
                keys: vec![None]
            }
        );
        assert!(kept(&fixture).contains("short-key-1"));
        let open = vec![net("10.20.0.0/16"), net("10.30.0.0/16")];
        assert_eq!(loaded(&fixture), (Vec::new(), open));
        let audit = fixture.audit();
        assert!(!audit.contains("short-key-1"), "{audit}");
        assert!(
            audit.contains(
                "changed Head office: networks 10.20.0.0/16, 10.30.0.0/16; its networks connect \
                 beyond the VPN"
            ),
            "{audit}"
        );

        let lines = audit.lines().count();
        put(&mut fixture, &signed, Some(1), &office);
        assert_eq!(fixture.audit().lines().count(), lines);
    }

    #[test]
    fn a_tunnels_networks_overlap_no_others() {
        let (mut fixture, signed) = bench(Role::Owner);
        head_office(&mut fixture, &signed);
        let branch = |networks: &str| OverridesForm {
            extra: [("iroute".to_owned(), networks.to_owned())].into(),
            ..OverridesForm::default()
        };
        let mut set = |networks: &str| {
            set_settings(
                &mut fixture,
                &signed.0,
                &signed.1,
                Owner::User,
                "sam",
                Some(branch(networks)),
            )
        };
        let message = refusal(set("10.20.5.0/24"));
        assert!(message.contains("Head office"), "{message}");
        assert_eq!(set("10.40.0.0/24"), Response::Done);

        for (networks, whose) in [
            ("192.168.255.0/25", "192.168.255.0/24"),
            ("10.40.0.0/16", "sam"),
            ("10.20.0.0/24", "Head office"),
        ] {
            let other = form("Branch", "fw2.example.com", networks);
            let message = refusal(put(&mut fixture, &signed, None, &other));
            assert!(message.contains(whose), "{message}");
        }
        assert_eq!(fixture.service.tunnels.list().len(), 1);
    }

    #[test]
    fn a_tunnel_is_turned_off_and_on_gets_a_new_key_and_is_removed() {
        let (mut fixture, signed) = bench(Role::Operator);
        let (wake, woken) = mpsc::channel();
        fixture.service.tunnels.wake = Some(wake);
        let id = head_office(&mut fixture, &signed);
        let first_key = kept(&fixture);

        assert_eq!(switch(&mut fixture, &signed, id, false), Response::Done);
        assert_eq!(shown(&mut fixture, &signed, id).0.state, State::Off);
        assert_eq!(loaded(&fixture), (Vec::new(), Vec::new()));
        assert!(fixture.service.wanted_tunnels().unwrap().tunnels.is_empty());
        assert_eq!(switch(&mut fixture, &signed, id, true), Response::Done);
        assert_eq!(loaded(&fixture).0, [net("10.20.0.0/16")]);

        let key = match new_keys(&mut fixture, &signed, id) {
            Response::TunnelKept { keys, .. } => match keys.as_slice() {
                [Some(key)] => key.expose().to_owned(),
                other => panic!("expected one new key, got {other:?}"),
            },
            other => panic!("expected a new key, got {other:?}"),
        };
        assert!(!first_key.contains(&key));
        assert!(kept(&fixture).contains(&key));

        assert_eq!(remove(&mut fixture, &signed, id), Response::Done);
        assert!(!kept(&fixture).contains(&key));
        assert_eq!(loaded(&fixture), (Vec::new(), Vec::new()));
        // The addition and each of the four changes.
        assert_eq!(woken.try_iter().count(), 5);
        let audit = fixture.audit();
        for text in [
            "turned Head office off",
            "turned Head office on",
            "made a new pre-shared key for Head office",
            "removed Head office",
        ] {
            assert!(audit.contains(text), "{audit}");
        }
        assert!(!audit.contains(&key), "{audit}");

        let gone = [
            put(
                &mut fixture,
                &signed,
                Some(id),
                &form("Head office", "fw.example.com", "10.20.0.0/16"),
            ),
            switch(&mut fixture, &signed, id, false),
            new_keys(&mut fixture, &signed, id),
            remove(&mut fixture, &signed, id),
        ];
        for response in gone {
            assert_eq!(refusal(response), NO_TUNNEL);
        }
    }

    #[test]
    fn a_change_the_firewall_refuses_is_undone() {
        let (mut fixture, signed) = bench(Role::Owner);
        let id = head_office(&mut fixture, &signed);
        let before = fixture.service.tunnels.list().to_vec();
        fixture.refuse_plans("nft: No such file or directory");
        let mut changed = form("Main office", "fw.example.com", "10.21.0.0/16");
        changed.egress = true;
        let failed = [
            put(&mut fixture, &signed, Some(id), &changed),
            put(
                &mut fixture,
                &signed,
                None,
                &form("Branch", "fw2.example.com", "10.22.0.0/16"),
            ),
            switch(&mut fixture, &signed, id, false),
            new_keys(&mut fixture, &signed, id),
            remove(&mut fixture, &signed, id),
        ];
        for response in failed {
            match response {
                Response::Error { message } => {
                    assert_eq!(message, "nft: No such file or directory");
                }
                other => panic!("expected an error, got {other:?}"),
            }
        }
        assert_eq!(fixture.service.tunnels.list(), before);
        let file = fixture.dir.path().join(crate::ipsec::FILE);
        assert_eq!(Tunnels::open(&file).unwrap().list(), before);
    }

    /// The dashboard's lines about tunnels at `now`.
    fn lines(fixture: &mut Fixture, signed: &Signed, now: u64) -> Vec<Concern> {
        let mut listed = concerns(fixture, &signed.0, now);
        listed.retain(|concern| matches!(concern, Concern::TunnelDown { .. }));
        listed
    }

    /// The texts of alex's notifications, newest first.
    fn notified(fixture: &mut Fixture, signed: &Signed, now: u64) -> Vec<String> {
        let request = Request::Notifications {
            session: signed.0.clone(),
            after: None,
        };
        match fixture.service.handle(request, now) {
            Response::Notifications { notifications, .. } => notifications
                .iter()
                .map(|notification| format!("{notification:?}"))
                .collect(),
            other => panic!("expected the notifications, got {other:?}"),
        }
    }

    #[test]
    fn alerts_and_the_dashboard_tell_of_a_tunnel_that_stays_down() {
        let (mut fixture, signed) = bench(Role::Owner);
        choose(&mut fixture, &signed.0, &signed.1, &[Topic::Tunnels]);
        add_channel(&mut fixture, &signed.0, &signed.1, hook(1));
        let id = head_office(&mut fixture, &signed);
        let silent = "the gateway does not respond on UDP ports 500 and 4500";

        report(&mut fixture, id, down(MOMENT, silent), MOMENT + 59);
        assert_eq!(sent(&mut fixture, MOMENT + 59), Vec::<String>::new());
        assert_eq!(lines(&mut fixture, &signed, MOMENT + 59), []);

        report(&mut fixture, id, down(MOMENT, silent), MOMENT + 60);
        assert_eq!(
            sent(&mut fixture, MOMENT + 60),
            [format!(
                "alex: 23:32 UTC  the IPsec tunnel Head office is down: {silent}"
            )]
        );
        let concern = Concern::TunnelDown {
            tunnel: "Head office".to_owned(),
            why: Some(silent.to_owned()),
        };
        assert_eq!(lines(&mut fixture, &signed, MOMENT + 60), [concern]);
        report(&mut fixture, id, down(MOMENT, silent), MOMENT + 120);
        assert_eq!(sent(&mut fixture, MOMENT + 120), Vec::<String>::new());

        report(&mut fixture, id, up(MOMENT + 180), MOMENT + 181);
        let again = "the IPsec tunnel Head office is up again after 3 min";
        assert_eq!(
            sent(&mut fixture, MOMENT + 181),
            [format!("alex: 23:34 UTC  {again}")]
        );
        assert_eq!(lines(&mut fixture, &signed, MOMENT + 181), []);
        let listed = notified(&mut fixture, &signed, MOMENT + 181);
        assert!(listed.iter().any(|text| text.contains(again)), "{listed:?}");

        report(&mut fixture, id, down(MOMENT + 300, silent), MOMENT + 310);
        report(&mut fixture, id, up(MOMENT + 320), MOMENT + 321);
        assert_eq!(sent(&mut fixture, MOMENT + 400), Vec::<String>::new());
    }

    #[test]
    fn a_reason_why_no_tunnel_can_be_up_is_shown_for_each() {
        let (mut fixture, signed) = bench(Role::Owner);
        let id = head_office(&mut fixture, &signed);
        report(&mut fixture, id, up(MOMENT), MOMENT);
        let missing = "strongSwan is not installed on this server";
        for later in [5, 65] {
            let report = TunnelReport {
                own: Some("203.0.113.5".parse().unwrap()),
                states: Err(missing.to_owned()),
                blocked: BTreeMap::new(),
            };
            fixture.service.note_tunnels(report, MOMENT + later);
        }
        let (view, here) = shown(&mut fixture, &signed, id);
        assert_eq!(view.state, down(MOMENT + 5, missing));
        assert_eq!(here.address, Some("203.0.113.5".parse().unwrap()));

        // A tunnel the thread has not looked at yet stays as it was.
        let report = TunnelReport {
            own: None,
            states: Ok(BTreeMap::new()),
            blocked: BTreeMap::new(),
        };
        fixture.service.note_tunnels(report, MOMENT + 70);
        assert_eq!(
            shown(&mut fixture, &signed, id).0.state,
            down(MOMENT + 5, missing)
        );
    }

    #[test]
    fn a_tunnel_stays_down_while_this_server_uses_one_of_its_networks() {
        let (mut fixture, signed) = bench(Role::Owner);
        let id = head_office(&mut fixture, &signed);
        report(&mut fixture, id, up(MOMENT), MOMENT);
        fixture.service.local_networks = vec![net("10.20.30.0/24")];
        let wanted = fixture.service.wanted_tunnels().unwrap();
        assert_eq!(wanted.tunnels, []);
        let why = "the network 10.20.0.0/16 overlaps 10.20.30.0/24, the server's own network";
        assert_eq!(wanted.blocked, [(id, why.to_owned())].into());

        for states in [Ok(BTreeMap::new()), Err("strongSwan ended".to_owned())] {
            let report = TunnelReport {
                own: None,
                states,
                blocked: wanted.blocked.clone(),
            };
            fixture.service.note_tunnels(report, MOMENT + 5);
            assert_eq!(
                shown(&mut fixture, &signed, id).0.state,
                down(MOMENT + 5, why)
            );
        }

        fixture.service.local_networks.clear();
        let wanted = fixture.service.wanted_tunnels().unwrap();
        assert_eq!(wanted.tunnels.len(), 1);
        assert!(wanted.blocked.is_empty());
    }

    #[test]
    fn the_dashboard_lists_the_certificates_that_end_soon() {
        let (mut fixture, signed) = bench(Role::Owner);
        let mut office = form("Head office", "fw.example.com", "10.20.0.0/16");
        office.local_id = "vpn.example.net".to_owned();
        office.sign_in = SignInForm::Made { gateway_ca: ca() };
        assert_eq!(
            put(&mut fixture, &signed, None, &office),
            Response::TunnelKept {
                id: 1,
                keys: vec![None]
            }
        );
        let ends: Vec<u64> = match &fixture.service.tunnels.list()[0].sign_in {
            SignIn::Certificate {
                certificate,
                gateway_ca,
                ..
            } => [certificate, gateway_ca]
                .into_iter()
                .map(|pem| crate::kit::certificate_facts(pem).unwrap().not_after)
                .collect(),
            SignIn::Key => panic!("the tunnel signs in with a certificate"),
        };
        let mine = Concern::TunnelCertificateEnds {
            tunnel: "Head office".to_owned(),
            at: ends[0],
        };
        let theirs = Concern::TunnelGatewayCaEnds {
            tunnel: "Head office".to_owned(),
            at: ends[1],
        };
        assert!(ends[0] < ends[1]);
        let listed = |fixture: &Fixture, now| fixture.service.tunnel_concerns(now);
        assert_eq!(listed(&fixture, ends[0] - ENDS_SOON - 1), []);
        assert_eq!(
            listed(&fixture, ends[0] - ENDS_SOON),
            std::slice::from_ref(&mine)
        );
        assert_eq!(listed(&fixture, ends[1]), [mine, theirs]);
        assert_eq!(
            refusal(new_keys(&mut fixture, &signed, 1)),
            "Head office signs in with certificates, not with a key"
        );
    }

    #[test]
    fn a_replica_leaves_the_tunnels_to_the_primary() {
        let (mut alpha, signed) = bench(Role::Owner);
        in_cluster(&mut alpha, "alpha");
        let (mut beta, replica) = bench(Role::Owner);
        in_cluster(&mut beta, "beta");
        let (wake, woken) = mpsc::channel();
        beta.service.tunnels.wake = Some(wake);
        head_office(&mut alpha, &signed);
        assert_eq!(alpha.service.wanted_tunnels().unwrap().tunnels.len(), 1);

        pull(&mut beta, &mut alpha, MOMENT);
        assert_eq!(kept(&beta), kept(&alpha));
        assert!(woken.try_iter().count() > 0);
        assert_eq!(
            beta.service.wanted_tunnels().unwrap(),
            WantedTunnels::default()
        );
        assert_eq!(shown(&mut beta, &replica, 1).0.state, State::Elsewhere);
        assert_eq!(beta.service.tunnel_concerns(u64::MAX), []);
    }

    #[test]
    fn the_thread_gets_the_pools_and_the_addresses_in_them() {
        let (mut fixture, signed) = bench(Role::Owner);
        head_office(&mut fixture, &signed);
        fixture.service.vpn_address.host = Host::Name("vpn.example.net".to_owned());
        let wanted = fixture.service.wanted_tunnels().unwrap();
        assert_eq!(wanted.tunnels.len(), 1);
        assert!(wanted.tunnels[0].gateways[0].key.is_some());
        assert_eq!(wanted.pools, [net("192.168.255.0/24")]);
        assert_eq!(wanted.inside, [Inside::parse("192.168.255.1/32").unwrap()]);
        assert_eq!(wanted.own, Some(Host::Name("vpn.example.net".to_owned())));

        let first = |pool: &str| first_of(&net(pool)).to_string();
        assert_eq!(first("10.8.0.0/16"), "10.8.0.1/32");
        assert_eq!(first("fd00:8::/64"), "fd00:8::1/128");
        assert_eq!(first("10.8.0.7/32"), "10.8.0.7/32");
    }

    #[test]
    fn a_tunnel_can_have_a_second_gateway_with_a_key_of_its_own() {
        let (mut fixture, signed) = bench(Role::Owner);
        let mut cloud = form("Cloud", "198.51.100.7", "10.50.0.0/16");
        cloud.second = GatewayForm {
            address: "198.51.100.8".to_owned(),
            id: String::new(),
            key: Some(Secret::new("0123456789abcdefghijkl".to_owned())),
        };
        let keys = match put(&mut fixture, &signed, None, &cloud) {
            Response::TunnelKept { keys, .. } => keys,
            other => panic!("expected the tunnel to be kept, got {other:?}"),
        };
        assert!(matches!(keys.as_slice(), [Some(_made), None]), "{keys:?}");
        match new_keys(&mut fixture, &signed, 1) {
            Response::TunnelKept { keys, .. } => {
                assert!(matches!(keys.as_slice(), [Some(_first), Some(_second)]));
            }
            other => panic!("expected new keys, got {other:?}"),
        }
    }
}
