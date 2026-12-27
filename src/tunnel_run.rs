//! The thread that keeps the IPsec tunnels up. In the container it runs
//! strongSwan itself while there is a tunnel, and lets only the gateways in
//! to it; on a plain host it uses the strongSwan the host runs, and there
//! only the connections that are its own.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Shutdown, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use crate::charon::{self, Alert};
use crate::clock;
use crate::console::{log_note, log_warn};
use crate::exclusive::Exclusive;
use crate::firewall::{self, Backend};
use crate::ipsec::State;
use crate::rtnetlink::{self, Rtnetlink};
use crate::service::{Service, TunnelReport, WantedTunnels};
use crate::tunnel_admission;
use crate::tunnel_daemon::{Daemon, SOCKET, running};
use crate::tunnel_keeper::{Keeper, Tools, Wish};
use crate::vici::{Fault, Link};

/// Where a host's strongSwan has its control socket: on Debian, Ubuntu and
/// Alpine, and on Fedora, AlmaLinux and Rocky Linux.
const HOST_SOCKETS: [&str; 2] = ["/var/run/charon.vici", "/run/strongswan/charon.vici"];

/// How long strongSwan may take to reply.
const REPLY_WAIT: Duration = Duration::from_secs(10);

/// How long the thread waits when no tunnel is wanted, and after a step that
/// failed.
const IDLE_WAIT: Duration = Duration::from_secs(60);
const RETRY_WAIT: Duration = Duration::from_secs(5);

/// Whose strongSwan has the tunnels.
pub enum Strongswan {
    /// ocpanel's own in the container, with its files in `dir`, behind the
    /// `firewall` that firewall.sh loaded.
    Own {
        dir: PathBuf,
        firewall: Option<Backend>,
    },
    /// The plain host's.
    Host,
}

/// Starts the thread, which `woken` wakes; `wake` is what wakes it, for the
/// thread that listens to strongSwan's reports.
pub fn start(
    service: &Arc<Exclusive<Service>>,
    strongswan: Strongswan,
    wake: Sender<()>,
    woken: Receiver<()>,
) -> Result<(), String> {
    let service = Arc::clone(service);
    thread::Builder::new()
        .name("tunnels".to_owned())
        .spawn(move || Runner::new(strongswan, wake).run(&service, &woken))
        .map(|_thread| ())
        .map_err(|error| format!("the thread for the IPsec tunnels could not start: {error}"))
}

/// Ends the tunnels a plain host still has once ocpanel's service stopped:
/// their connections in the host's strongSwan, and their interfaces.
pub fn end_on_host() -> Result<(), String> {
    let (wake, _woken) = mpsc::channel();
    Runner::new(Strongswan::Host, wake).clear_up(clock::now()?)
}

fn unusable(broken: impl std::fmt::Display) -> String {
    format!("the helper's state is unusable after a failure: {broken}")
}

/// The addresses of the host name `name`, each once.
fn addresses(name: &str) -> Result<Vec<IpAddr>, String> {
    let found = (name, 500)
        .to_socket_addrs()
        .map_err(|error| error.to_string())?;
    let mut addresses: Vec<IpAddr> = Vec::new();
    for address in found.map(|address| address.ip()) {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

/// Passes on what strongSwan reports by itself on `stream`: an error to
/// `alerts`, and with `wake` that something changed.
fn listen(stream: UnixStream, alerts: &Sender<Alert>, wake: &Sender<()>) -> Result<(), Fault> {
    let mut link = Link::new(stream);
    for event in ["ike-updown", "child-updown", "alert"] {
        match link.register(event) {
            Ok(()) => {}
            // An older version reports no errors; its log has them.
            Err(Fault::Unknown(name)) => {
                log_note!(
                    "tunnels",
                    "this strongSwan has no reports of the kind {name}"
                );
            }
            Err(fault) => return Err(fault),
        }
    }
    loop {
        let (name, message) = link.event()?;
        if name == "alert" {
            let Some(alert) = charon::alert(&message) else {
                continue;
            };
            if alerts.send(alert).is_err() {
                return Ok(());
            }
        }
        if wake.send(()).is_err() {
            return Ok(());
        }
    }
}

/// The two connections to strongSwan: one for requests, and one for what it
/// reports by itself, which another thread reads.
struct Connected {
    link: Link<UnixStream>,
    reports: UnixStream,
}

impl Drop for Connected {
    /// Ends the thread that reads the reports.
    fn drop(&mut self) {
        if let Err(error) = self.reports.shutdown(Shutdown::Both)
            && error.kind() != ErrorKind::NotConnected
        {
            log_warn!(
                "tunnels",
                "strongSwan's reports could not be ended: {error}"
            );
        }
    }
}

struct Runner {
    strongswan: Strongswan,
    daemon: Daemon,
    connected: Option<Connected>,
    kernel: Option<Rtnetlink>,
    keeper: Keeper,
    alerts: (Sender<Alert>, Receiver<Alert>),
    wake: Sender<()>,
    /// The addresses the firewall lets in to strongSwan, once they are set.
    admitted: Option<Option<BTreeSet<IpAddr>>>,
    /// Whether nothing is left of earlier tunnels, and why what is left could
    /// not be ended.
    clear: bool,
    left: Option<String>,
}

impl Runner {
    fn new(strongswan: Strongswan, wake: Sender<()>) -> Runner {
        Runner {
            strongswan,
            daemon: Daemon::default(),
            connected: None,
            kernel: None,
            keeper: Keeper::default(),
            alerts: mpsc::channel(),
            wake,
            admitted: None,
            clear: false,
            left: None,
        }
    }

    /// Does what is due until nothing can wake it any longer.
    fn run(mut self, service: &Exclusive<Service>, woken: &Receiver<()>) {
        loop {
            let rest = match self.turn(service) {
                Ok(rest) => rest,
                Err(error) => {
                    log_warn!("tunnels", "{error}");
                    RETRY_WAIT
                }
            };
            match woken.recv_timeout(rest) {
                Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            // Several changes at once need one look.
            for () in woken.try_iter() {}
        }
    }

    /// Does what is due now, and returns how long to rest after it.
    fn turn(&mut self, service: &Exclusive<Service>) -> Result<Duration, String> {
        let now = clock::now()?;
        let wanted = service.claim().map_err(unusable)?.wanted_tunnels()?;
        let (states, rest) = match wanted.tunnels.is_empty() {
            true => {
                self.end_all(now);
                if wanted.blocked.is_empty() {
                    return Ok(IDLE_WAIT);
                }
                (Ok(BTreeMap::new()), IDLE_WAIT)
            }
            false => {
                self.clear = false;
                self.left = None;
                let alerts: Vec<Alert> = self.alerts.1.try_iter().collect();
                let states = self.step(now, &wanted, &alerts);
                let rest = match states.is_ok() {
                    true => Duration::from_secs(self.keeper.rest(now)),
                    false => RETRY_WAIT,
                };
                (states, rest)
            }
        };
        let report = TunnelReport {
            own: self.keeper.own_address(),
            states,
            blocked: wanted.blocked,
        };
        let now = clock::now()?;
        service.claim().map_err(unusable)?.note_tunnels(report, now);
        Ok(rest)
    }

    /// Ends what is left of earlier tunnels. What could not be ended is tried
    /// again at each later look, and the log has each reason once.
    fn end_all(&mut self, now: u64) {
        if self.clear {
            return;
        }
        self.left = match self.clear_up(now) {
            Ok(()) => {
                self.clear = true;
                None
            }
            Err(error) => {
                if self.left.as_ref() != Some(&error) {
                    log_warn!(
                        "tunnels",
                        "what is left of earlier IPsec tunnels could not be ended: {error}"
                    );
                }
                Some(error)
            }
        };
    }

    /// One step of the keeper; how each tunnel stands, or why none can be up.
    fn step(
        &mut self,
        now: u64,
        wanted: &WantedTunnels,
        alerts: &[Alert],
    ) -> Result<BTreeMap<u32, State>, String> {
        let wish = Wish {
            now,
            tunnels: &wanted.tunnels,
            pools: &wanted.pools,
            inside: &wanted.inside,
            own: wanted.own.as_ref(),
        };
        let connected = match self.connected.take() {
            Some(connected) => connected,
            None => {
                let kernel = opened(&mut self.kernel)?;
                if let Some(states) = self.keeper.without_interfaces(&wish, kernel) {
                    return Ok(states);
                }
                let connected = self.connect()?;
                self.keeper.begin_again();
                connected
            }
        };
        let connected = self.connected.insert(connected);
        let backend = match &self.strongswan {
            Strongswan::Own { firewall, .. } => *firewall,
            Strongswan::Host => None,
        };
        let known = &mut self.admitted;
        let stepped = self.keeper.step(
            &wish,
            alerts,
            &mut Tools {
                engine: &mut connected.link,
                kernel: opened(&mut self.kernel)?,
                find: &mut addresses,
                admit: &mut |gateways| match backend {
                    Some(backend) => admit(backend, tunnel_admission::admitted(gateways), known),
                    None => Ok(()),
                },
            },
        );
        match stepped {
            Ok(states) => Ok(states),
            Err(fault) => {
                if matches!(fault, Fault::Gone(_)) {
                    self.connected = None;
                }
                Err(fault.to_string())
            }
        }
    }

    /// Connects to strongSwan, and starts the thread that reads what it
    /// reports by itself.
    fn connect(&mut self) -> Result<Connected, String> {
        let stream = match &self.strongswan {
            Strongswan::Own { dir, firewall } => {
                // Nobody gets in to a new daemon before the gateways' addresses
                // are known.
                if let Some(backend) = firewall
                    && self.admitted.is_none()
                    && running(&dir.join(SOCKET))?.is_none()
                {
                    admit(*backend, Some(BTreeSet::new()), &mut self.admitted)?;
                }
                self.daemon.connect(dir)?
            }
            Strongswan::Host => host_stream()?.ok_or(
                "strongSwan does not run on this host; install and start it as the \
                 documentation says",
            )?,
        };
        let failed = |error: std::io::Error| format!("strongSwan's control socket: {error}");
        let place = stream.peer_addr().map_err(failed)?;
        let place = place
            .as_pathname()
            .ok_or("strongSwan's control socket has no path")?;
        stream
            .set_read_timeout(Some(REPLY_WAIT))
            .and_then(|()| stream.set_write_timeout(Some(REPLY_WAIT)))
            .map_err(failed)?;
        let reports = UnixStream::connect(place).map_err(failed)?;
        let read = reports.try_clone().map_err(failed)?;
        let (alerts, wake) = (self.alerts.0.clone(), self.wake.clone());
        thread::Builder::new()
            .name("tunnels-reports".to_owned())
            .spawn(move || {
                if let Err(fault) = listen(read, &alerts, &wake) {
                    log_note!("tunnels", "strongSwan's reports ended: {fault}");
                }
            })
            .map_err(|error| {
                format!("the thread for strongSwan's reports could not start: {error}")
            })?;
        Ok(Connected {
            link: Link::new(stream),
            reports,
        })
    }

    /// Ends what is left of tunnels: their connections in strongSwan, their
    /// interfaces, the daemon and the firewall's rules for it.
    fn clear_up(&mut self, now: u64) -> Result<(), String> {
        let there = self.connected.is_some()
            || match &self.strongswan {
                Strongswan::Own { dir, .. } => running(&dir.join(SOCKET))?.is_some(),
                Strongswan::Host => host_stream()?.is_some(),
            };
        let cleared = match there {
            true => self
                .step(now, &WantedTunnels::default(), &[])
                .map(|_none| ()),
            false => Rtnetlink::open()
                .and_then(|mut kernel| rtnetlink::set_up(&mut kernel, &[]))
                .map(|_none| ()),
        };
        self.connected = None;
        self.keeper = Keeper::default();
        let ended = match &self.strongswan {
            Strongswan::Own { firewall, .. } => {
                let ended = self.daemon.stop();
                match firewall {
                    Some(backend) if self.admitted.is_some() => {
                        // Nobody gets in to a daemon that still runs.
                        let from = ended.is_err().then(BTreeSet::new);
                        both(ended, admit(*backend, from, &mut self.admitted))
                    }
                    Some(_) | None => ended,
                }
            }
            Strongswan::Host => Ok(()),
        };
        if ended.is_ok() {
            self.admitted = None;
        }
        both(cleared, ended)
    }
}

/// The reasons of two steps that do not depend on each other.
fn both(one: Result<(), String>, other: Result<(), String>) -> Result<(), String> {
    match (one, other) {
        (Err(one), Err(other)) => Err(format!("{one}; {other}")),
        (one, other) => one.and(other),
    }
}

/// The connection to the kernel in `kernel`, opened when there is none.
fn opened(kernel: &mut Option<Rtnetlink>) -> Result<&mut Rtnetlink, String> {
    Ok(match kernel {
        Some(open) => open,
        none => none.insert(Rtnetlink::open()?),
    })
}

/// A connection to the plain host's strongSwan; none while it does not run.
fn host_stream() -> Result<Option<UnixStream>, String> {
    for socket in HOST_SOCKETS {
        if let Some(stream) = running(Path::new(socket))? {
            return Ok(Some(stream));
        }
    }
    Ok(None)
}

/// Has the firewall let the addresses in `from` in to strongSwan, or any
/// address with none, unless it does already as `known` says.
fn admit(
    backend: Backend,
    from: Option<BTreeSet<IpAddr>>,
    known: &mut Option<Option<BTreeSet<IpAddr>>>,
) -> Result<(), String> {
    if known.as_ref() == Some(&from) {
        return Ok(());
    }
    match backend {
        Backend::Nftables => {
            let commands = tunnel_admission::nft_commands(from.as_ref());
            firewall::run("nft", &["-f", "-"], commands.as_bytes())?;
        }
        Backend::Iptables => admit_iptables(from.as_ref())?,
    }
    *known = Some(from);
    Ok(())
}

fn admit_iptables(from: Option<&BTreeSet<IpAddr>>) -> Result<(), String> {
    for v4 in [true, false] {
        if !v4 && !firewall::has_ipv6() {
            continue;
        }
        let input = tunnel_admission::iptables_input(from, v4);
        firewall::run(
            firewall::iptables_restore(v4),
            &["--noflush", "-w"],
            input.as_bytes(),
        )?;
        for packets in tunnel_admission::PACKETS {
            let rule = |verb: &'static str| -> Vec<&str> {
                let mut args = vec!["-w", verb, "INPUT"];
                args.extend(packets);
                args.extend(["-j", tunnel_admission::CHAIN]);
                args
            };
            let there = crate::command::run(firewall::iptables(v4), &rule("-C"), b"")?;
            if !there.status.success() {
                firewall::run(firewall::iptables(v4), &rule("-I"), b"")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_gives_each_of_its_addresses_once() {
        let found = addresses("127.0.0.1").unwrap();
        assert_eq!(found, [IpAddr::from([127, 0, 0, 1])]);
        assert!(addresses("no such name").is_err());
    }

    #[test]
    fn two_failed_steps_give_both_reasons() {
        let failed = |why: &str| Err(why.to_owned());
        assert_eq!(both(Ok(()), Ok(())), Ok(()));
        assert_eq!(both(failed("one"), Ok(())), failed("one"));
        assert_eq!(both(Ok(()), failed("two")), failed("two"));
        assert_eq!(both(failed("one"), failed("two")), failed("one; two"));
    }
}
