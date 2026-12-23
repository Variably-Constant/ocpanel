//! The network scan on Linux: probes a plan's addresses through sockets
//! under poll, at the plan's probe rate or as fast as the sockets go, and
//! reports each address probed and each host found.
//!
//! Each address gets an ICMP echo request and a TCP connect to each port of
//! the plan; it replied when the echo came back, a port opened or a
//! connection was refused, which only a host that is there does. A host
//! that replied then gets a reverse DNS query and, over IPv4, a NetBIOS
//! node status query. Every probe waits the plan's wait for its reply.
//! Echo requests leave through a blocking socket, so a full send buffer
//! delays them instead of losing them, and replies arrive on a second,
//! non-blocking one, since every raw ICMP socket receives them.

use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use nix::sys::socket::{
    AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrStorage, connect,
    getsockopt, recv, recvfrom, sendto, socket, sockopt,
};

use crate::scan::{self, Found, Hosts, Plan, Step};

/// The descriptors a scan leaves to the rest of the helper.
const SPARE_DESCRIPTORS: u64 = 256;

/// DNS's port, and the NetBIOS name service's.
const DNS: u16 = 53;
const NETBIOS: u16 = 137;

/// An address being probed or named.
struct Host {
    address: IpAddr,
    deadline: Instant,
    pinged: bool,
    /// Whether a connection was refused, which only a host that is there
    /// does.
    refused: bool,
    open: Vec<u16>,
    connecting: Vec<(u16, OwnedFd)>,
    /// Whether its probes are done and its names asked for.
    naming: bool,
    dns: Option<(u16, OwnedFd)>,
    netbios: Option<(u16, OwnedFd)>,
    dns_name: Option<String>,
    netbios_name: Option<String>,
}

impl Host {
    fn replied(&self) -> bool {
        self.pinged || self.refused || !self.open.is_empty()
    }

    fn found(&self) -> Found {
        Found {
            address: self.address,
            pinged: self.pinged,
            open: self.open.clone(),
            dns_name: self.dns_name.clone(),
            netbios_name: self.netbios_name.clone(),
        }
    }
}

/// What a socket in the poll set belongs to.
#[derive(Clone, Copy)]
enum Target {
    Connect(usize, usize),
    Dns(usize),
    Netbios(usize),
}

/// The socket address of `address` and `port`.
fn socket_address(address: IpAddr, port: u16) -> SockaddrStorage {
    SockaddrStorage::from(SocketAddr::new(address, port))
}

fn family(address: IpAddr) -> AddressFamily {
    match address {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => AddressFamily::Inet6,
    }
}

/// How many addresses a scan probes at once: as many as the descriptors
/// allow, after raising the soft limit on them to the hard one, each
/// address using a socket for each port and two for its names.
fn window(ports: usize) -> Result<usize, String> {
    let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE)
        .map_err(|error| format!("the limit on open files could not be read: {error}"))?;
    if soft < hard {
        setrlimit(Resource::RLIMIT_NOFILE, hard, hard)
            .map_err(|error| format!("the limit on open files could not be raised: {error}"))?;
    }
    let free = soft.max(hard).saturating_sub(SPARE_DESCRIPTORS);
    let per_address = u64::try_from(ports)
        .map_err(|error| format!("{ports} ports cannot be counted: {error}"))?
        + 3;
    // Clamped to 32 bits, the count fits a usize on every target.
    Ok((free / per_address).clamp(1, u64::from(u32::MAX)) as usize)
}

/// Whether sending `count` probes in all, at `rate` probes a second since
/// `started`, stays within the rate; always when no rate is set.
fn allowed(rate: Option<u32>, started: Instant, count: u64) -> bool {
    match rate {
        None => true,
        Some(rate) => {
            // Past 64 bits of milliseconds every probe is long allowed.
            let elapsed = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            count.saturating_mul(1000) <= elapsed.saturating_mul(u64::from(rate)) + 1000
        }
    }
}

/// A raw ICMP socket for the family of `v6`, blocking or not.
fn icmp_socket(v6: bool, blocking: bool) -> Result<OwnedFd, String> {
    let (domain, protocol) = match v6 {
        true => (AddressFamily::Inet6, SockProtocol::IcmpV6),
        false => (AddressFamily::Inet, SockProtocol::Icmp),
    };
    let flags = match blocking {
        true => SockFlag::SOCK_CLOEXEC,
        false => SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
    };
    socket(domain, SockType::Raw, flags, protocol).map_err(|error| {
        format!("an ICMP socket could not be opened, which needs NET_RAW: {error}")
    })
}

/// Starts probing `address`: its echo request, numbered `sequence`, and a
/// connect to each of the plan's ports. Adds the probes to `sent`.
fn start(
    address: IpAddr,
    plan: &Plan,
    sender: &OwnedFd,
    id: u16,
    sequence: u16,
    sent: &mut u64,
) -> Result<Host, String> {
    let mut host = Host {
        address,
        deadline: Instant::now() + plan.wait,
        pinged: false,
        refused: false,
        open: Vec::new(),
        connecting: Vec::new(),
        naming: false,
        dns: None,
        netbios: None,
        dns_name: None,
        netbios_name: None,
    };
    let request = scan::echo_request(address.is_ipv6(), id, sequence);
    match sendto(
        sender.as_raw_fd(),
        &request,
        &socket_address(address, 0),
        MsgFlags::empty(),
    ) {
        Ok(_) | Err(Errno::EHOSTUNREACH | Errno::ENETUNREACH | Errno::EACCES) => {}
        Err(error) => {
            return Err(format!(
                "the echo request to {address} could not be sent: {error}"
            ));
        }
    }
    *sent += 1;
    for &port in &plan.ports {
        let fd = socket(
            family(address),
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            None,
        )
        .map_err(|error| format!("a socket to probe {address} could not be opened: {error}"))?;
        *sent += 1;
        match connect(fd.as_raw_fd(), &socket_address(address, port)) {
            Ok(()) => host.open.push(port),
            Err(Errno::EINPROGRESS) => host.connecting.push((port, fd)),
            Err(Errno::ECONNREFUSED) => host.refused = true,
            Err(Errno::EHOSTUNREACH | Errno::ENETUNREACH | Errno::EACCES | Errno::EPERM) => {}
            Err(error) => {
                return Err(format!(
                    "a connection to {address} port {port} could not be started: {error}"
                ));
            }
        }
    }
    Ok(host)
}

/// A query `packet` sent from a new non-blocking socket to `to` on `port`,
/// with the socket to read its reply from; the reason when it could not be
/// sent.
fn ask(to: IpAddr, port: u16, packet: &[u8]) -> Result<OwnedFd, String> {
    let fd = socket(
        family(to),
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )
    .map_err(|error| format!("a socket for a query to {to} could not be opened: {error}"))?;
    sendto(
        fd.as_raw_fd(),
        packet,
        &socket_address(to, port),
        MsgFlags::empty(),
    )
    .map_err(|error| format!("a query to {to} port {port} could not be sent: {error}"))?;
    Ok(fd)
}

/// Moves `host`, whose probes are done and which replied, to naming: a
/// reverse DNS query to the plan's resolver and, over IPv4, a NetBIOS node
/// status query to the host, each with the plan's wait. `query` numbers
/// them.
fn start_naming(host: &mut Host, plan: &Plan, query: &mut u16, step: &mut impl FnMut(Step)) {
    host.connecting.clear();
    host.naming = true;
    host.deadline = Instant::now() + plan.wait;
    if let Some(resolver) = plan.resolver {
        *query = query.wrapping_add(1);
        match ask(resolver, DNS, &scan::ptr_query(*query, host.address)) {
            Ok(fd) => host.dns = Some((*query, fd)),
            Err(error) => step(Step::Problem(error)),
        }
    }
    if host.address.is_ipv4() {
        *query = query.wrapping_add(1);
        match ask(host.address, NETBIOS, &scan::nbstat_query(*query)) {
            Ok(fd) => host.netbios = Some((*query, fd)),
            Err(error) => step(Step::Problem(error)),
        }
    }
}

/// Reads one reply from `fd` into `buffer`, or none when nothing waits.
fn read_reply<'b>(fd: &OwnedFd, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, String> {
    match recv(fd.as_raw_fd(), buffer, MsgFlags::empty()) {
        Ok(length) => Ok(buffer.get(..length)),
        Err(Errno::EAGAIN | Errno::EINTR) => Ok(None),
        Err(Errno::ECONNREFUSED) => Ok(Some(&buffer[..0])),
        Err(error) => Err(format!("a reply could not be read: {error}")),
    }
}

/// Reads every echo reply waiting on `listener` and marks the hosts they
/// came from.
fn read_replies(
    listener: &OwnedFd,
    v6: bool,
    id: u16,
    active: &mut [Host],
    buffer: &mut [u8],
) -> Result<(), String> {
    loop {
        let (length, from) = match recvfrom::<SockaddrStorage>(listener.as_raw_fd(), buffer) {
            Ok(read) => read,
            Err(Errno::EAGAIN) => return Ok(()),
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(format!("echo replies could not be read: {error}")),
        };
        let Some(from) = from else { continue };
        let address = match (from.as_sockaddr_in(), from.as_sockaddr_in6()) {
            (Some(v4), _) => IpAddr::V4(v4.ip()),
            (None, Some(v6)) => IpAddr::V6(v6.ip()),
            (None, None) => continue,
        };
        let Some(packet) = buffer.get(..length) else {
            continue;
        };
        if scan::echo_reply(v6, packet).is_some_and(|(reply_id, _sequence)| reply_id == id)
            && let Some(host) = active.iter_mut().find(|host| host.address == address)
        {
            host.pinged = true;
        }
    }
}

/// Probes every address of `plan`, telling `step` as it goes, until they
/// are done or `stop` is set.
pub fn run(plan: &Plan, stop: &AtomicBool, mut step: impl FnMut(Step)) -> Result<(), String> {
    let v6 = !plan.network.is_ipv4();
    let window = window(plan.ports.len())?;
    let sender = icmp_socket(v6, true)?;
    let listener = icmp_socket(v6, false)?;
    let id = (std::process::id() & 0xffff) as u16;
    let probes_each = u64::try_from(plan.ports.len())
        .map_err(|error| format!("{} ports cannot be counted: {error}", plan.ports.len()))?
        + 1;
    let mut hosts = Hosts::of(&plan.network);
    let mut active: Vec<Host> = Vec::new();
    let mut exhausted = false;
    let started = Instant::now();
    let mut sent = 0u64;
    let mut sequence = 0u16;
    let mut query = 0u16;
    let mut buffer = vec![0u8; 4096];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        while !exhausted && active.len() < window && allowed(plan.rate, started, sent + probes_each)
        {
            match hosts.next() {
                Some(address) => {
                    sequence = sequence.wrapping_add(1);
                    active.push(start(address, plan, &sender, id, sequence, &mut sent)?);
                }
                None => exhausted = true,
            }
        }
        if exhausted && active.is_empty() {
            return Ok(());
        }
        let now = Instant::now();
        let mut wait = match active.iter().map(|host| host.deadline).min() {
            Some(deadline) => deadline.saturating_duration_since(now),
            None => Duration::from_millis(10),
        };
        if !exhausted && active.len() < window {
            wait = wait.min(Duration::from_millis(10));
        }
        // At most 65,535 ms; the loop polls again after it.
        let millis = wait.as_millis().min(u128::from(u16::MAX)) as u16;
        let mut targets = Vec::new();
        let mut fds = vec![PollFd::new(listener.as_fd(), PollFlags::POLLIN)];
        for (index, host) in active.iter().enumerate() {
            for (slot, (_port, fd)) in host.connecting.iter().enumerate() {
                fds.push(PollFd::new(fd.as_fd(), PollFlags::POLLOUT));
                targets.push(Target::Connect(index, slot));
            }
            if let Some((_query, fd)) = &host.dns {
                fds.push(PollFd::new(fd.as_fd(), PollFlags::POLLIN));
                targets.push(Target::Dns(index));
            }
            if let Some((_query, fd)) = &host.netbios {
                fds.push(PollFd::new(fd.as_fd(), PollFlags::POLLIN));
                targets.push(Target::Netbios(index));
            }
        }
        match poll(&mut fds, PollTimeout::from(millis)) {
            Ok(_) | Err(Errno::EINTR) => {}
            Err(error) => return Err(format!("the scan's sockets could not be watched: {error}")),
        }
        let ready: Vec<bool> = fds
            .iter()
            .map(|fd| fd.revents().is_some_and(|flags| !flags.is_empty()))
            .collect();
        drop(fds);
        if ready.first().copied() == Some(true) {
            read_replies(&listener, v6, id, &mut active, &mut buffer)?;
        }
        for (position, target) in targets.iter().enumerate().rev() {
            if ready.get(position + 1).copied() != Some(true) {
                continue;
            }
            match *target {
                Target::Connect(index, slot) => {
                    let host = &mut active[index];
                    let (port, fd) = host.connecting.remove(slot);
                    let code = getsockopt(&fd, sockopt::SocketError).map_err(|error| {
                        format!(
                            "a connection to {} could not be checked: {error}",
                            host.address
                        )
                    })?;
                    // Any other outcome, such as no route or no reply, is a
                    // port that stays silent.
                    if code == 0 {
                        host.open.push(port);
                    } else if code == Errno::ECONNREFUSED as i32 {
                        host.refused = true;
                    }
                }
                Target::Dns(index) => {
                    let host = &mut active[index];
                    if let Some((asked, fd)) = host.dns.take() {
                        match read_reply(&fd, &mut buffer) {
                            Ok(Some(packet)) => match scan::ptr_name(asked, packet) {
                                Ok(name) => host.dns_name = name,
                                Err(error) => step(Step::Problem(format!(
                                    "the reverse DNS reply for {} could not be read: {error}",
                                    host.address
                                ))),
                            },
                            Ok(None) => host.dns = Some((asked, fd)),
                            Err(error) => step(Step::Problem(error)),
                        }
                    }
                }
                Target::Netbios(index) => {
                    let host = &mut active[index];
                    if let Some((asked, fd)) = host.netbios.take() {
                        match read_reply(&fd, &mut buffer) {
                            Ok(Some([])) => {}
                            Ok(Some(packet)) => match scan::nbstat_name(asked, packet) {
                                Ok(name) => host.netbios_name = name,
                                Err(error) => step(Step::Problem(format!(
                                    "the NetBIOS reply from {} could not be read: {error}",
                                    host.address
                                ))),
                            },
                            Ok(None) => host.netbios = Some((asked, fd)),
                            Err(error) => step(Step::Problem(error)),
                        }
                    }
                }
            }
        }
        let now = Instant::now();
        let mut index = 0;
        while index < active.len() {
            let host = &mut active[index];
            let probing_done = !host.naming
                && (host.deadline <= now || (host.connecting.is_empty() && host.pinged));
            let naming_done = host.naming
                && (host.deadline <= now || (host.dns.is_none() && host.netbios.is_none()));
            if probing_done && host.replied() {
                start_naming(host, plan, &mut query, &mut step);
                index += 1;
            } else if probing_done || naming_done {
                if host.replied() {
                    step(Step::Found(host.found()));
                }
                step(Step::Probed);
                active.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }
}
