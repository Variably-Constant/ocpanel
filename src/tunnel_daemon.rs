//! strongSwan's daemon as ocpanel runs it in the container: started while
//! there is an IPsec tunnel, as an account of its own, started again after a
//! pause when it ends by itself, and ended with the helper, so that it tells
//! the gateways. One that an earlier helper started is used on.

use std::fs::Permissions;
use std::io::{BufRead, BufReader, ErrorKind, Write as _};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::signal::{Signal, kill};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{Pid, User};

use crate::console::{log_note, log_warn};
use crate::{charon, files};

/// The daemon in the image, the account it runs as, and the rights it keeps:
/// to have the kernel encrypt, and to listen on port 500.
const DAEMON: &str = "/usr/lib/strongswan/charon";
const ACCOUNT: &str = "ipsec";
const RIGHTS: &str = "-all,+net_admin,+net_bind_service";

/// The folder for the daemon, and in it the settings it is started with and,
/// in a folder of its account's, its control socket.
pub const FOLDER: &str = "/run/strongswan";
const SETTINGS: &str = "strongswan.conf";
pub const SOCKET: &str = "vici/charon.vici";

/// Where in FOLDER the daemon writes its process ID, as the image's build
/// tells it. One that a stopped container left there can be another
/// process's after the next start, and the daemon then refuses to run.
const PID_FILE: &str = "vici/charon.pid";

/// How long the daemon may take to open its socket once it is started.
const START_WAIT: Duration = Duration::from_secs(5);

/// How long it may take to end: it tells each gateway and does not wait for
/// a reply.
const STOP_WAIT: Duration = Duration::from_secs(3);

/// The pause before a daemon that ended by itself is started again, after
/// the first time and at most; each further time doubles it. It counts as
/// running well once it ran for STEADY.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
const STEADY: Duration = Duration::from_secs(300);

/// The process ID of the daemon ocpanel runs; 0 while it runs none.
static RUNNING: AtomicI32 = AtomicI32::new(0);

/// Whether the helper is ending, after which no daemon is started.
static STOPPING: AtomicBool = AtomicBool::new(false);

/// Ends the daemon as the helper ends. A plain host's own strongSwan and its
/// tunnels stay as they are.
pub fn stop() {
    STOPPING.store(true, Ordering::Release);
    if let Err(error) = end_running() {
        log_warn!("tunnels", "{error}");
    }
}

/// Tells the daemon to end, and waits for it. One that does not end in time
/// is ended by force.
fn end_running() -> Result<(), String> {
    let pid = RUNNING.load(Ordering::Acquire);
    if pid == 0 {
        return Ok(());
    }
    if !ends_after(pid, Signal::SIGTERM)? {
        log_warn!(
            "tunnels",
            "strongSwan did not end within {} seconds and is ended by force",
            STOP_WAIT.as_secs()
        );
        if !ends_after(pid, Signal::SIGKILL)? {
            return Err("strongSwan still runs although it was ended by force".to_owned());
        }
    }
    RUNNING.store(0, Ordering::Release);
    Ok(())
}

/// Sends `signal` to the process `pid`; whether it then ends within
/// STOP_WAIT.
fn ends_after(pid: i32, signal: Signal) -> Result<bool, String> {
    match kill(Pid::from_raw(pid), signal) {
        Ok(()) => {}
        Err(Errno::ESRCH) => return Ok(true),
        Err(error) => {
            return Err(format!(
                "strongSwan could not be told to end: {}",
                error.desc()
            ));
        }
    }
    let started = Instant::now();
    while runs(pid)? {
        if started.elapsed() >= STOP_WAIT {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(true)
}

/// Whether the process `pid` runs. One that has ended and waits for its
/// parent to notice does not.
fn runs(pid: i32) -> Result<bool, String> {
    let path = format!("/proc/{pid}/stat");
    match std::fs::read_to_string(&path) {
        Ok(stat) => Ok(stat
            .rsplit(") ")
            .next()
            .is_some_and(|rest| !rest.starts_with('Z'))),
        Err(error)
            if error.kind() == ErrorKind::NotFound
                || error.raw_os_error() == Some(Errno::ESRCH as i32) =>
        {
            Ok(false)
        }
        Err(error) => Err(format!("{path}: {error}")),
    }
}

/// A connection to the strongSwan that listens on `socket`; none while none
/// does.
pub fn running(socket: &Path) -> Result<Option<UnixStream>, String> {
    match UnixStream::connect(socket) {
        Ok(stream) => Ok(Some(stream)),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(format!("strongSwan's control socket: {error}")),
    }
}

/// The daemon as the helper knows it.
#[derive(Default)]
pub struct Daemon {
    /// The process, unless an earlier helper started it.
    child: Option<Child>,
    started: Option<Instant>,
    /// How often in a row it ended by itself, and when it may start again.
    ended: u32,
    next: Option<Instant>,
}

impl Daemon {
    /// A connection to the daemon's control socket in `dir`; the daemon is
    /// started when none runs.
    pub fn connect(&mut self, dir: &Path) -> Result<UnixStream, String> {
        let socket = dir.join(SOCKET);
        self.notice_end();
        if let Some(stream) = running(&socket)? {
            let there = getsockopt(&stream, PeerCredentials)
                .map_err(|error| format!("strongSwan's process could not be found: {error}"))?;
            RUNNING.store(there.pid(), Ordering::Release);
            return Ok(stream);
        }
        if self.child.is_none() {
            self.start(dir, &socket)?;
        }
        let since = Instant::now();
        loop {
            if let Some(stream) = running(&socket)? {
                return Ok(stream);
            }
            self.notice_end();
            if self.child.is_none() {
                return Err("strongSwan ended at its start; the log has the reason".to_owned());
            }
            if since.elapsed() >= START_WAIT {
                return Err(format!(
                    "strongSwan did not open its control socket within {} seconds",
                    START_WAIT.as_secs()
                ));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn start(&mut self, dir: &Path, socket: &Path) -> Result<(), String> {
        if STOPPING.load(Ordering::Acquire) {
            return Err("ocpanel is stopping".to_owned());
        }
        if let Some(next) = self.next
            && let Some(rest) = next.checked_duration_since(Instant::now())
        {
            return Err(format!(
                "strongSwan ended by itself and starts again in {} seconds; the log has the \
                 reason",
                rest.as_secs() + 1
            ));
        }
        let settings = dir.join(SETTINGS);
        make_room(dir, &settings, socket)?;
        let mut child = Command::new("setpriv")
            .args(["--reuid", ACCOUNT, "--regid", ACCOUNT, "--clear-groups"])
            .arg(format!("--inh-caps={RIGHTS}"))
            .arg(format!("--ambient-caps={RIGHTS}"))
            .arg(DAEMON)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("STRONGSWAN_CONF", &settings)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("strongSwan could not be started: {DAEMON}: {error}"))?;
        if let Some(log) = child.stderr.take() {
            relay(log)?;
        }
        let pid = i32::try_from(child.id())
            .map_err(|error| format!("strongSwan's process ID is out of range: {error}"))?;
        RUNNING.store(pid, Ordering::Release);
        self.child = Some(child);
        self.started = Some(Instant::now());
        Ok(())
    }

    /// Takes note of a daemon that ended by itself, and when it may start
    /// again.
    fn notice_end(&mut self) {
        let Some(child) = &mut self.child else {
            return;
        };
        let how = match child.try_wait() {
            Ok(None) => return,
            Ok(Some(how)) => how.to_string(),
            Err(error) => format!("its end could not be read: {error}"),
        };
        self.child = None;
        RUNNING.store(0, Ordering::Release);
        let steady = self
            .started
            .is_some_and(|started| started.elapsed() >= STEADY);
        self.ended = match steady {
            true => 1,
            false => self.ended.saturating_add(1),
        };
        self.next = Some(Instant::now() + pause(self.ended));
        log_warn!("tunnels", "strongSwan ended by itself: {how}");
    }

    /// Ends the daemon, whoever started it.
    pub fn stop(&mut self) -> Result<(), String> {
        end_running()?;
        if let Some(mut child) = self.child.take() {
            child
                .wait()
                .map_err(|error| format!("strongSwan's end could not be read: {error}"))?;
        }
        *self = Daemon::default();
        Ok(())
    }
}

/// Writes the daemon's `settings` in `dir`, and gives its account the folder
/// for its `socket` and its process ID, which the account cannot make itself.
fn make_room(dir: &Path, settings: &Path, socket: &Path) -> Result<(), String> {
    let account = User::from_name(ACCOUNT)
        .map_err(|error| format!("the account {ACCOUNT} could not be looked up: {error}"))?
        .ok_or_else(|| format!("strongSwan's account {ACCOUNT} does not exist"))?;
    let (uid, gid) = (account.uid.as_raw(), account.gid.as_raw());
    let failed = |path: &Path, error: std::io::Error| format!("{}: {error}", path.display());
    std::fs::create_dir_all(dir).map_err(|error| failed(dir, error))?;
    std::fs::set_permissions(dir, Permissions::from_mode(0o755))
        .map_err(|error| failed(dir, error))?;
    for left in [settings, &dir.join(PID_FILE), socket] {
        match std::fs::remove_file(left) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(failed(left, error)),
        }
    }
    files::create_readable(settings)?
        .write_all(charon::daemon_config(&socket.to_string_lossy()).as_bytes())
        .map_err(|error| failed(settings, error))?;
    let folder = socket
        .parent()
        .ok_or("strongSwan's control socket has no folder")?;
    files::create_private_dir(folder)?;
    chown(folder, Some(uid), Some(gid)).map_err(|error| failed(folder, error))
}

/// The pause before the daemon is started again once it ended by itself for
/// the `ended`th time in a row.
fn pause(ended: u32) -> Duration {
    let doubled = 2u32.saturating_pow(ended.saturating_sub(1).min(16));
    (FIRST_PAUSE * doubled).min(LONGEST_PAUSE)
}

/// Writes the daemon's log to the console, on a thread of its own, without
/// its lines on interfaces and addresses that came or went.
fn relay(log: ChildStderr) -> Result<(), String> {
    thread::Builder::new()
        .name("tunnels-log".to_owned())
        .spawn(move || {
            let mut log = BufReader::new(log);
            let mut bytes = Vec::new();
            loop {
                bytes.clear();
                match log.read_until(b'\n', &mut bytes) {
                    Ok(0) => return,
                    Ok(_length) => {
                        let line = String::from_utf8_lossy(&bytes);
                        if !is_link_news(&line) {
                            log_note!("strongswan", "{}", line.trim_end());
                        }
                    }
                    Err(error) => {
                        log_warn!("tunnels", "strongSwan's log could not be read: {error}");
                        return;
                    }
                }
            }
        })
        .map(|_thread| ())
        .map_err(|error| format!("the thread for strongSwan's log could not start: {error}"))
}

/// Whether `line` of the daemon's log is on an interface or address that came
/// or went, as each VPN client's does.
fn is_link_news(line: &str) -> bool {
    line.split_once("[KNL] ").is_some_and(|(_thread, news)| {
        news.starts_with("interface ")
            || news.starts_with("flags changed for ")
            || news.contains(" appeared on ")
            || news.contains(" disappeared from ")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_that_ended_does_not_run() {
        assert!(runs(i32::try_from(std::process::id()).unwrap()).unwrap());
        let mut child = Command::new("true").spawn().unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        // Until something waits for it, it is a process that has ended.
        while runs(pid).unwrap() {
            thread::sleep(Duration::from_millis(5));
        }
        child.wait().unwrap();
        assert!(!runs(pid).unwrap());
    }

    #[test]
    fn a_process_ends_at_the_first_signal_or_by_force() {
        for (script, signal) in [
            ("while :; do sleep 0.05; done", Signal::SIGTERM),
            (
                "trap '' TERM; while :; do sleep 0.05; done",
                Signal::SIGKILL,
            ),
        ] {
            let mut child = Command::new("sh").args(["-c", script]).spawn().unwrap();
            let pid = i32::try_from(child.id()).unwrap();
            // The shell needs a moment to take note of what it ignores.
            thread::sleep(Duration::from_millis(300));
            if signal == Signal::SIGKILL {
                assert!(!ends_after(pid, Signal::SIGTERM).unwrap());
            }
            assert!(ends_after(pid, signal).unwrap());
            child.wait().unwrap();
            assert!(ends_after(pid, signal).unwrap(), "no such process");
        }
    }

    #[test]
    fn the_log_has_no_line_for_each_vpn_clients_interface() {
        for line in [
            "13[KNL] interface vpns0 activated\n",
            "10[KNL] interface vpns0 deactivated\n",
            "12[KNL] interface vpns0 deleted\n",
            "03[KNL] fe80::bf9a:7dff:78c6:b85a appeared on vpns0\n",
            "16[KNL] 192.168.255.1 disappeared from vpns0\n",
            "11[KNL] flags changed for fd3e:7a0c:5b19:: on vpns0\n",
        ] {
            assert!(is_link_news(line), "{line}");
        }
        for line in [
            "05[KNL] algorithm AES_GCM_16 not supported by kernel!\n",
            "05[KNL] unable to add SAD entry with SPI c69b3d2f (FAILED)\n",
            "13[IKE] <ocpanel-1-1|2> deleting IKE_SA ocpanel-1-1[2]\n",
        ] {
            assert!(!is_link_news(line), "{line}");
        }
    }

    #[test]
    fn a_daemon_that_keeps_ending_waits_longer_each_time() {
        let pauses: Vec<u64> = (1..=8).map(|ended| pause(ended).as_secs()).collect();
        assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(pause(u32::MAX), LONGEST_PAUSE);
    }

    #[test]
    fn a_socket_nobody_listens_on_is_none() {
        let dir = crate::testdir::TestDir::new();
        let socket = dir.path().join("charon.vici");
        assert!(running(&socket).unwrap().is_none());
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(running(&socket).unwrap().is_some());
        drop(listener);
        assert!(running(&socket).unwrap().is_none());
    }
}
