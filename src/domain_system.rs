//! The host as the domain names' watch changes and reads it: the firewall's
//! sets, the queue in which DNS replies to VPN clients wait, and the threads
//! that read that queue and look names up.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};

use subetha_core::SwapCell;

use crate::command;
use crate::console::log_warn;
use crate::dnslookup::{
    HOSTS, NAMES_AT_ONCE, PATIENT, QUICK, RESOLV_CONF, in_hosts, look_up_all, own_servers,
};
use crate::domain_watch::{Channel, Host, Message, heard};
use crate::domains::{self, Filled, Names, REPLIES_CHAIN};
use crate::firewall::{Backend, has_ipv6, iptables, iptables_restore, locked, run};
use crate::nfqueue::{QUEUE, Queue};
use crate::nftset::Adder;

/// The host's own firewall, packet queue and DNS lookups.
pub struct System {
    backend: Backend,
    /// The file whose lock keeps changes of the firewall's sets from
    /// interleaving with those of its rules.
    site_lock: PathBuf,
    outbox: Sender<Message>,
    names: Arc<SwapCell<Names>>,
    adder: Option<Adder>,
    /// The queue and the thread that reads it.
    reader: Option<(Arc<Queue>, JoinHandle<()>)>,
    /// Where the names go that each server's thread looks up while packets
    /// wait.
    checks: BTreeMap<IpAddr, Sender<String>>,
}

impl System {
    pub fn new(backend: Backend, site_lock: PathBuf, channel: &Channel) -> System {
        System {
            backend,
            site_lock,
            outbox: channel.outbox(),
            names: Arc::clone(&channel.names),
            adder: None,
            reader: None,
            checks: BTreeMap::new(),
        }
    }

    /// Takes the queue and starts the thread that reads it, unless it runs.
    fn start_reading(&mut self) -> Result<(), String> {
        let runs = |(_queue, thread): &(Arc<Queue>, JoinHandle<()>)| !thread.is_finished();
        if self.reader.as_ref().is_some_and(runs) {
            return Ok(());
        }
        // The kernel gives the queue to one socket at a time.
        self.reader = None;
        let queue = Arc::new(Queue::open()?);
        let reading = Arc::clone(&queue);
        let (names, outbox) = (Arc::clone(&self.names), self.outbox.clone());
        let thread = thread::Builder::new()
            .name("dns-replies".to_owned())
            .spawn(move || read_queue(&reading, &names, &outbox))
            .map_err(|error| {
                format!("the thread that reads DNS replies could not start: {error}")
            })?;
        self.reader = Some((queue, thread));
        Ok(())
    }

    /// Has the replies of `servers` wait in the queue with iptables: the
    /// chain that does, for each family, and the jumps to it where they are
    /// missing. With no server the chain is emptied where there is one.
    fn load_iptables(&self, servers: &BTreeSet<IpAddr>) -> Result<(), String> {
        for v4 in [true, false] {
            if !v4 && !has_ipv6() {
                continue;
            }
            let succeeds = |args: &[&str]| -> Result<bool, String> {
                Ok(command::run(iptables(v4), args, b"")?.status.success())
            };
            if servers.is_empty() && !succeeds(&["-w", "-t", "mangle", "-S", REPLIES_CHAIN])? {
                continue;
            }
            let input = domains::iptables_replies(servers, QUEUE, v4);
            run(iptables_restore(v4), &["--noflush", "-w"], input.as_bytes())?;
            if servers.is_empty() {
                continue;
            }
            for (chain, matched) in domains::iptables_jumps() {
                let jump = |verb: &'static str| -> Vec<&str> {
                    ["-w", "-t", "mangle", verb, chain]
                        .into_iter()
                        .chain(matched.iter().map(String::as_str))
                        .chain(["-j", REPLIES_CHAIN])
                        .collect()
                };
                if !succeeds(&jump("-C"))? {
                    run(iptables(v4), &jump("-A"), b"")?;
                }
            }
        }
        Ok(())
    }
}

/// Reads `queue` until it fails or the watch has ended: lets each reply
/// through that has nothing on `names`, and sends the watch the others.
fn read_queue(queue: &Queue, names: &SwapCell<Names>, outbox: &Sender<Message>) {
    let ended = queue.read_each(|packet, bytes| {
        let message = match heard(bytes, &names.load()) {
            Ok(None) => return queue.let_through(packet),
            Ok(Some(heard)) => Message::Heard { packet, heard },
            Err(why) => {
                queue.let_through(packet)?;
                Message::Unreadable(why)
            }
        };
        outbox
            .send(message)
            .map_err(|error| format!("the domain names are no longer followed: {error}"))
    });
    if let Err(why) = ended
        && let Err(unsent) = outbox.send(Message::Unread(why))
    {
        log_warn!("helper", "domain names: {unsent}");
    }
}

/// Looks up each name `inbox` brings at `server`, those that came at once
/// together, in rounds as large as the server is sent at a time, and sends
/// the watch what each round gave.
fn check_each(server: IpAddr, inbox: &Receiver<String>, outbox: &Sender<Message>) {
    for first in inbox {
        let others = inbox.try_iter().take(NAMES_AT_ONCE - 1);
        let names: BTreeSet<String> = std::iter::once(first).chain(others).collect();
        let names: Vec<String> = names.into_iter().collect();
        for found in look_up_all(&names, &[server].into(), &BTreeMap::new(), &QUICK) {
            if let Err(error) = outbox.send(Message::Checked { server, found }) {
                log_warn!("helper", "domain names: {error}");
                return;
            }
        }
    }
}

/// Looks `names` up at `servers` and at the server's own DNS servers, and
/// sends the watch what that gave with its hosts file.
fn look_up_each(names: &[String], mut servers: BTreeSet<IpAddr>, outbox: &Sender<Message>) {
    let mut problems = Vec::new();
    let mut text_of = |path: &str| match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            problems.push(format!("{path} cannot be read: {error}"));
            String::new()
        }
    };
    let (settings, hosts) = (text_of(RESOLV_CONF), text_of(HOSTS));
    let (own, wrong_servers) = own_servers(&settings);
    let (hosts, wrong_hosts) = in_hosts(&hosts);
    problems.extend(wrong_servers);
    problems.extend(wrong_hosts);
    servers.extend(own);
    let found = look_up_all(names, &servers, &hosts, &PATIENT);
    if let Err(error) = outbox.send(Message::LookedUp { found, problems }) {
        log_warn!("helper", "domain names: {error}");
    }
}

/// `sets` without those of IPv6 on a host whose kernel has none, where ipset
/// cannot make them.
fn of_this_kernel(sets: &Filled) -> Filled {
    let v6 = has_ipv6();
    sets.iter()
        .filter(|(set, _addresses)| v6 || set.ends_with('4'))
        .map(|(set, addresses)| (set.clone(), addresses.clone()))
        .collect()
}

impl Host for System {
    fn add(&mut self, sets: &Filled) -> Result<(), String> {
        match self.backend {
            Backend::Nftables => {
                let adder = match &mut self.adder {
                    Some(adder) => adder,
                    none => none.insert(Adder::open()?),
                };
                for (set, addresses) in sets {
                    let addresses: Vec<IpAddr> = addresses.iter().copied().collect();
                    // A set that is not there is of a rule that is gone, or
                    // comes with the next fill.
                    adder.add(set, &addresses)?;
                }
            }
            Backend::Iptables => {
                let script = domains::ipset_add(&of_this_kernel(sets));
                run("ipset", &["-exist", "restore"], script.as_bytes())?;
            }
        }
        Ok(())
    }

    fn refill(&mut self, sets: &Filled) -> Result<(), String> {
        match self.backend {
            Backend::Nftables => {
                run("nft", &["-f", "-"], domains::nft_refill(sets).as_bytes())?;
            }
            Backend::Iptables => {
                let script = domains::ipset_refill(&of_this_kernel(sets));
                locked(&self.site_lock, || {
                    run("ipset", &["-exist", "restore"], script.as_bytes())
                })?;
            }
        }
        Ok(())
    }

    fn read_replies(&mut self, servers: &BTreeSet<IpAddr>) -> Result<(), String> {
        self.checks
            .retain(|server, _checks| servers.contains(server));
        if !servers.is_empty() {
            self.start_reading()?;
        }
        match self.backend {
            Backend::Nftables => {
                let table = domains::nft_replies(servers, QUEUE);
                run("nft", &["-f", "-"], table.as_bytes())?;
                Ok(())
            }
            Backend::Iptables => self.load_iptables(servers),
        }
    }

    fn let_through(&mut self, packet: u32) -> Result<(), String> {
        match &self.reader {
            Some((queue, _thread)) => queue.let_through(packet),
            None => Ok(()),
        }
    }

    fn check(&mut self, server: IpAddr, name: &str) -> Result<(), String> {
        if let Some(checks) = self.checks.get(&server)
            && checks.send(name.to_owned()).is_ok()
        {
            return Ok(());
        }
        let (checks, inbox) = mpsc::channel();
        let outbox = self.outbox.clone();
        thread::Builder::new()
            .name("dns-checks".to_owned())
            .spawn(move || check_each(server, &inbox, &outbox))
            .map_err(|error| format!("the thread that looks it up could not start: {error}"))?;
        checks
            .send(name.to_owned())
            .map_err(|error| format!("{name} could not be looked up at {server}: {error}"))?;
        self.checks.insert(server, checks);
        Ok(())
    }

    fn look_up(&mut self, names: Vec<String>, servers: BTreeSet<IpAddr>) -> Result<(), String> {
        let outbox = self.outbox.clone();
        thread::Builder::new()
            .name("dns-lookups".to_owned())
            .spawn(move || look_up_each(&names, servers, &outbox))
            .map_err(|error| {
                format!("the thread that looks the names up could not start: {error}")
            })?;
        Ok(())
    }
}
