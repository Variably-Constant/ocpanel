//! Intrusion detection on a plain host. `ocpanel host-ids` runs the host's own
//! Suricata on the tunnels' traffic, as the entrypoint does in the image, in a
//! service of its own that starts before ocserv and goes on while the panel
//! starts again. The helper turns the service on and off with IDS_ENABLED,
//! receives Suricata's alerts, and says what its rules block.
//!
//! The service gives Suricata a configuration of ocpanel's, ET Open's rules
//! and an account of its own that keeps only the right to read the packets.
//! It starts Suricata again when it ends, when an update of the host replaced
//! its program and when the VPN's networks change, and loads the firewall's
//! rules again when another program took them out.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::Sender;

use super::Places;

/// The service's name under systemd and under OpenRC.
pub const SERVICE: &str = "ocpanel-ids";

/// Where Suricata's files are: beside ocpanel's own runtime directory, which
/// Suricata's account cannot enter.
pub const RUNTIME: &str = "/run/ocpanel-ids";

/// Whether intrusion detection is on in `stored`, the settings the panel
/// stored. A host starts without it, since it needs a Suricata that an admin
/// installs.
pub fn enabled(stored: &BTreeMap<String, String>) -> bool {
    stored
        .get("IDS_ENABLED")
        .is_some_and(|value| value == "true")
}

/// The service that runs Suricata, and what this host has for it.
pub trait Unit: Send {
    /// Starts the service, now and with the host.
    fn start(&mut self) -> Result<(), String>;
    /// Ends it, now and for the host's next starts.
    fn stop(&mut self) -> Result<(), String>;
    /// Whether it runs, or starts with the host.
    fn is_on(&mut self) -> Result<bool, String>;
    /// Whether it runs now, or is starting.
    fn runs(&mut self) -> Result<bool, String>;
    /// The command that starts it, for an admin who stopped it.
    fn start_command(&self) -> String;
    /// Whether the kernel can have packets wait for Suricata.
    fn can_block(&mut self) -> Result<bool, String>;
    /// The command that installs Suricata; none while it is installed.
    fn install(&self) -> Option<String>;
}

/// How the helper turns a plain host's intrusion detection on and off.
pub struct Control {
    /// The directory of the kept rules.
    pub kept: PathBuf,
    /// The directory of Suricata's files.
    pub runtime: PathBuf,
    pub unit: Box<dyn Unit>,
    /// Tells the thread that receives Suricata's alerts at which socket they
    /// arrive, once intrusion detection is on; none where there is no such
    /// thread.
    pub receive: Option<Sender<PathBuf>>,
}

impl Control {
    /// Where the service works, and whether it can block on this host.
    pub fn places(&mut self) -> Result<Places, String> {
        Ok(Places {
            kept: self.kept.clone(),
            runtime: self.runtime.clone(),
            can_block: self.unit.can_block()?,
        })
    }

    /// Starts the service, and the reception of its alerts also when it does
    /// not start, since an admin can start it later.
    pub fn start(&mut self) -> Result<(), String> {
        let started = self.unit.start();
        if let Some(receive) = &self.receive {
            receive
                .send(self.runtime.join(super::SOCKET))
                .map_err(|error| {
                    format!("the thread that receives Suricata's alerts has ended: {error}")
                })?;
        }
        started
    }
}

/// `count` packet queues, one for each processor, and at most as many as
/// [`super::MOST_QUEUES`].
#[cfg(unix)]
fn queues() -> Result<u64, String> {
    let processors = std::thread::available_parallelism()
        .map_err(|error| format!("the number of processors is unknown: {error}"))?;
    let processors = u64::try_from(processors.get())
        .map_err(|error| format!("the number of processors is out of range: {error}"))?;
    Ok(processors.min(super::MOST_QUEUES))
}

#[cfg(unix)]
mod unit {
    use std::path::Path;

    use super::super::{chains, program};
    use super::{RUNTIME, SERVICE, Unit, queues};
    use crate::firewall::Backend;
    use crate::host_config::Init;

    /// The service under the host's service manager.
    pub struct Service {
        pub init: Init,
        /// The firewall ocpanel uses on this host.
        pub backend: Backend,
    }

    /// Runs `program` and reports whether it succeeded.
    fn succeeds(program: &str, args: &[&str]) -> Result<bool, String> {
        Ok(crate::command::run(program, args, b"")?.status.success())
    }

    /// Runs `program`; an error that names it and its arguments when it fails.
    fn done(program: &str, args: &[&str]) -> Result<(), String> {
        let ran = crate::command::run(program, args, b"")?;
        match ran.status.success() {
            true => Ok(()),
            false => Err(ran.failed(&format!("{program} {}", args.join(" ")))),
        }
    }

    impl Unit for Service {
        fn start(&mut self) -> Result<(), String> {
            super::room::make(Path::new(RUNTIME))?;
            match self.init {
                Init::Systemd => done("systemctl", &["enable", "--now", "--no-block", SERVICE]),
                Init::OpenRc => {
                    done("rc-update", &["add", SERVICE, "default"])?;
                    done("rc-service", &[SERVICE, "start"])
                }
            }
        }

        fn stop(&mut self) -> Result<(), String> {
            match self.init {
                Init::Systemd => done("systemctl", &["disable", "--now", "--no-block", SERVICE]),
                Init::OpenRc => {
                    done("rc-update", &["del", SERVICE, "default"])?;
                    done("rc-service", &[SERVICE, "stop"])
                }
            }
        }

        fn is_on(&mut self) -> Result<bool, String> {
            match self.init {
                Init::Systemd => Ok(succeeds("systemctl", &["is-enabled", "--quiet", SERVICE])?
                    || succeeds("systemctl", &["is-active", "--quiet", SERVICE])?),
                Init::OpenRc => Ok(Path::new("/etc/runlevels/default").join(SERVICE).exists()
                    || succeeds("rc-service", &[SERVICE, "status"])?),
            }
        }

        fn runs(&mut self) -> Result<bool, String> {
            match self.init {
                Init::Systemd => {
                    let args = ["show", "--property=ActiveState", "--value", SERVICE];
                    let ran = crate::command::run("systemctl", &args, b"")?;
                    match ran.status.success() {
                        true => Ok(matches!(
                            ran.stdout.trim(),
                            "active" | "activating" | "reloading"
                        )),
                        false => Err(ran.failed(&format!("systemctl {}", args.join(" ")))),
                    }
                }
                Init::OpenRc => succeeds("rc-service", &[SERVICE, "status"]),
            }
        }

        fn start_command(&self) -> String {
            match self.init {
                Init::Systemd => format!("sudo systemctl start {SERVICE}"),
                Init::OpenRc => format!("rc-service {SERVICE} start"),
            }
        }

        fn can_block(&mut self) -> Result<bool, String> {
            chains::can_queue(queues()?, self.backend)
        }

        fn install(&self) -> Option<String> {
            match program::locate(std::env::var_os("PATH")) {
                Some(_path) => None,
                None => Some(program::install_command()),
            }
        }
    }
}

#[cfg(unix)]
pub use unit::Service;

#[cfg(unix)]
mod room {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt, chown};
    use std::path::Path;

    use nix::unistd::User;

    /// The account Suricata runs as, which owns nothing else on the host.
    pub const ACCOUNT: &str = "ocpanel-ids";

    /// The account, once it is there.
    fn look_up() -> Result<Option<User>, String> {
        User::from_name(ACCOUNT)
            .map_err(|error| format!("the account {ACCOUNT} could not be looked up: {error}"))
    }

    /// Suricata's account, which is made when it is missing, with the tools of
    /// the host's distribution.
    fn account() -> Result<User, String> {
        if let Some(account) = look_up()? {
            return Ok(account);
        }
        let has_useradd = ["/usr/sbin/useradd", "/usr/bin/useradd", "/sbin/useradd"]
            .iter()
            .any(|path| Path::new(path).exists());
        let commands: &[(&str, &[&str])] = match has_useradd {
            true => &[(
                "useradd",
                &[
                    "--system",
                    "--user-group",
                    "--no-create-home",
                    "--home-dir",
                    "/nonexistent",
                    "--shell",
                    "/usr/sbin/nologin",
                    ACCOUNT,
                ],
            )],
            false => &[
                ("addgroup", &["-S", ACCOUNT]),
                (
                    "adduser",
                    &[
                        "-S",
                        "-D",
                        "-H",
                        "-h",
                        "/var/empty",
                        "-s",
                        "/sbin/nologin",
                        "-G",
                        ACCOUNT,
                        "-g",
                        ACCOUNT,
                        ACCOUNT,
                    ],
                ),
            ],
        };
        for (program, args) in commands {
            let ran = crate::command::run(program, args, b"")?;
            if !ran.status.success() {
                return Err(ran.failed(&format!("{program} could not make the account {ACCOUNT}")));
            }
        }
        look_up()?.ok_or_else(|| format!("the account {ACCOUNT} is not there after it was made"))
    }

    /// Makes Suricata's account and its directories in `runtime`: one for the
    /// rules, one it may write its log in, and one for the socket of its
    /// alerts, which only root and that account can enter.
    pub fn make(runtime: &Path) -> Result<(), String> {
        let account = account()?;
        let (uid, gid) = (account.uid.as_raw(), account.gid.as_raw());
        for (path, mode, owner, group) in [
            (runtime.to_owned(), 0o755, 0, 0),
            (runtime.join("rules"), 0o755, 0, 0),
            (runtime.join("log"), 0o700, uid, gid),
            (runtime.join("alerts"), 0o750, 0, gid),
        ] {
            let failed = |error: std::io::Error| format!("{}: {error}", path.display());
            fs::create_dir_all(&path).map_err(failed)?;
            chown(&path, Some(owner), Some(group)).map_err(failed)?;
            fs::set_permissions(&path, Permissions::from_mode(mode)).map_err(failed)?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod service {
    use std::fs;
    use std::io::{BufRead, BufReader, PipeReader};
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use nix::sys::signal::Signal;

    use super::super::chains::{self, Chains};
    use super::super::program::{self, Program, Source, Stamp};
    use super::super::{
        Blocking, ENDED_FILE, INLINE_FILE, PID_FILE, PROBLEM_FILE, Places, RULES_FILE,
        STARTED_FILE, Unchecked, WAKE_SOCKET, WANTED_FILE, WRITTEN_FILE, blocks, is_suricata,
        keep_current, recorded, remove_if_present, restart, signal, started_for, unpack_kept,
        write_inline,
    };
    use super::{RUNTIME, enabled, queues, room};
    use crate::console::{self, log_error, log_note, log_warn};
    use crate::firewall::Backend;
    use crate::net::Network;
    use crate::{files, server_settings};

    /// The rights Suricata keeps: to read the packets.
    const RIGHTS: &str = "-all,+net_admin";

    /// How often the service looks whether Suricata is installed while it is
    /// not, whether its program and the VPN's networks are the ones it
    /// started with, and whether the firewall's rules are in place.
    const INSTALLED_EVERY: Duration = Duration::from_secs(10);
    const LOOK_EVERY: Duration = Duration::from_secs(60);
    const RULES_EVERY: Duration = Duration::from_secs(5);

    /// The pause before a Suricata that ended by itself starts again, after
    /// the first time and at most; each further time doubles it, until one
    /// ran for STEADY.
    const FIRST_PAUSE: Duration = Duration::from_secs(1);
    const LONGEST_PAUSE: Duration = Duration::from_secs(60);
    const STEADY: Duration = Duration::from_secs(600);

    /// How long a Suricata whose service ended has to end by itself before it
    /// is ended. One that is loading its rules takes a signal only when it
    /// has loaded them.
    const ENDS_WITHIN: Duration = Duration::from_secs(5);

    /// What the service works with on this host.
    struct Setup {
        places: Places,
        backend: Backend,
        source_check: bool,
        queues: u64,
        ocserv_config: PathBuf,
        /// The settings the panel stored, and the muted signatures.
        stored: PathBuf,
        mutes: PathBuf,
    }

    impl Setup {
        fn of_this_host() -> Result<Setup, String> {
            let settings = crate::host_config::settings()?;
            if !settings.plain_host {
                return Err(
                    "PANEL_HOST is not true; in the image the entrypoint runs Suricata".to_owned(),
                );
            }
            let config_dir = crate::config::config_dir(&|name: &str| std::env::var_os(name))
                .map_err(|error| error.to_string())?;
            let backend = settings
                .firewall
                .ok_or("PANEL_FIREWALL is not set; install.sh writes it")?;
            let queues = queues()?;
            Ok(Setup {
                places: Places {
                    kept: super::super::kept_dir(&config_dir),
                    runtime: PathBuf::from(RUNTIME),
                    can_block: chains::can_queue(queues, backend)?,
                },
                backend,
                source_check: settings.source_check,
                queues,
                ocserv_config: settings.ocserv_config.clone(),
                stored: settings.data_dir.join("settings.env"),
                mutes: settings.data_dir.join(super::super::MUTES_FILE),
            })
        }

        /// What the rules block at the service's start, as the stored settings
        /// and the muted signatures say; none while intrusion detection is
        /// off.
        fn blocking(&self) -> Result<Option<Blocking>, String> {
            let stored = server_settings::read_stored(&self.stored)?;
            match enabled(&stored) {
                true => {
                    Blocking::at_start(&|name| Ok(stored.get(name).cloned()), &self.mutes).map(Some)
                }
                false => Ok(None),
            }
        }

        /// The networks VPN clients get their addresses from.
        fn pools(&self) -> Result<Vec<Network>, String> {
            let pools = crate::exposure::host_pools(&self.ocserv_config)?;
            match pools.is_empty() {
                true => Err(format!(
                    "{} gives VPN clients no network, so there is no traffic to check",
                    self.ocserv_config.display()
                )),
                false => Ok(pools),
            }
        }

        /// Loads the firewall's rules, with what becomes of a packet that
        /// Suricata does not read from its queue.
        fn load_chains(&self, unchecked: Unchecked) -> Result<(), String> {
            let chains = Chains {
                queues: self.queues,
                can_queue: self.places.can_block,
                source_check: self.source_check,
                pools: self.pools()?,
                unchecked,
            };
            chains::load(&chains, self.backend)
                .map_err(|error| format!("the firewall refuses the rules for Suricata: {error}"))
        }
    }

    /// `ocpanel host-ids --wanted`: whether an owner turned intrusion detection
    /// on. The service is left out while it is off.
    pub fn wanted() -> Result<bool, String> {
        Ok(Setup::of_this_host()?.blocking()?.is_some())
    }

    /// `ocpanel host-ids --prepare`, which the service runs before ocserv
    /// starts: makes Suricata's account and directories and loads the
    /// firewall's rules. Where packets that Suricata cannot check are dropped,
    /// none from a tunnel passes from here until Suricata reads them.
    pub fn prepare() -> Result<(), String> {
        let setup = Setup::of_this_host()?;
        let Some(blocking) = setup.blocking()? else {
            return Err(
                "intrusion detection is off; an owner turns it on on the panel's Settings page"
                    .to_owned(),
            );
        };
        room::make(&setup.places.runtime)?;
        write_inline(&setup.places, &setup.places.possible(&blocking))?;
        setup.load_chains(match blocks(&setup.places)? {
            Some(unchecked) => unchecked,
            None => Unchecked::Pass,
        })
    }

    /// `ocpanel host-ids --stopped`, which runs once the service has ended:
    /// takes the firewall's rules and Suricata's files out when intrusion
    /// detection is off. While it is on, the rules stay, and with them what
    /// becomes of packets that nothing checks.
    pub fn stopped() -> Result<(), String> {
        let setup = Setup::of_this_host()?;
        end_left(&setup.places, ENDS_WITHIN)?;
        if setup.blocking()?.is_some() {
            return Ok(());
        }
        chains::remove(setup.backend)?;
        let runtime = &setup.places.runtime;
        for name in [
            program::CONFIG,
            program::THRESHOLDS,
            PID_FILE,
            STARTED_FILE,
            ENDED_FILE,
            PROBLEM_FILE,
            WANTED_FILE,
            WRITTEN_FILE,
            INLINE_FILE,
            WAKE_SOCKET,
        ]
        .into_iter()
        .chain(program::LISTS)
        {
            remove_if_present(&runtime.join(name))?;
        }
        remove_if_present(&setup.places.rules_dir().join(RULES_FILE))
    }

    /// Waits until the Suricata of a service that ended has ended too, and
    /// ends it when that takes long. systemd ends both, and OpenRC only the
    /// service, whose end is Suricata's signal to end.
    fn end_left(places: &Places, within: Duration) -> Result<(), String> {
        for ended in [false, true] {
            if ended {
                signal(places, Signal::SIGKILL)?;
            }
            let began = Instant::now();
            while began.elapsed() < within {
                match recorded(places)? {
                    Some((_pid, name)) if is_suricata(&name) => {
                        thread::sleep(Duration::from_millis(100));
                    }
                    Some(_) | None => return Ok(()),
                }
            }
        }
        Err("the Suricata that ran before does not end".to_owned())
    }

    /// Why the service ends Suricata: to start it again with another
    /// configuration, or to start again itself, with another program.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Why {
        Configuration,
        Program,
    }

    /// The reason [`look_after`] ended Suricata for, until the loop that
    /// starts it takes it.
    #[derive(Default)]
    struct Asked(AtomicU8);

    impl Asked {
        fn leave(&self, why: Why) {
            let kept = match why {
                Why::Configuration => 1,
                Why::Program => 2,
            };
            self.0.store(kept, Ordering::Release);
        }

        fn take(&self) -> Option<Why> {
            match self.0.swap(0, Ordering::AcqRel) {
                1 => Some(Why::Configuration),
                2 => Some(Why::Program),
                _none => None,
            }
        }
    }

    /// `ocpanel host-ids`: runs Suricata until the service is stopped. Returns
    /// when an update replaced Suricata's program, after which the service
    /// manager starts this again, and when it cannot go on, with the reason
    /// left for the panel.
    pub fn run() -> Result<(), String> {
        let setup = Setup::of_this_host()?;
        let Some(blocking) = setup.blocking()? else {
            log_note!("ids", "intrusion detection is off");
            return Ok(());
        };
        end_left(&setup.places, ENDS_WITHIN)?;
        room::make(&setup.places.runtime)?;
        let backend = setup.backend;
        let inline = setup.places.inline();
        let ran = check_traffic(setup, &blocking);
        if let Err(problem) = &ran {
            tell(Path::new(RUNTIME), problem)?;
            // Without the firewall's rules, packets pass whatever the settings
            // say.
            if !chains::loaded(backend)? {
                remove_if_present(&inline)?;
            }
            log_error!(
                "ids",
                "{problem}; trying again in {} s",
                LONGEST_PAUSE.as_secs()
            );
            thread::sleep(LONGEST_PAUSE);
        }
        ran
    }

    /// Leaves `problem`, why Suricata cannot start, for the panel in
    /// `runtime`.
    fn tell(runtime: &Path, problem: &str) -> Result<(), String> {
        files::write_private(&runtime.join(PROBLEM_FILE), problem.as_bytes())
    }

    /// This host's Suricata, waiting until it is installed.
    fn installed(runtime: &Path) -> Result<Program, String> {
        let mut told = false;
        loop {
            if let Some(program) = Program::find()? {
                return Ok(program);
            }
            if !told {
                let problem = format!(
                    "Suricata is not installed on this server. Install it with: {}",
                    program::install_command()
                );
                log_warn!("ids", "{problem}");
                tell(runtime, &problem)?;
                told = true;
            }
            thread::sleep(INSTALLED_EVERY);
        }
    }

    fn check_traffic(mut setup: Setup, blocking: &Blocking) -> Result<(), String> {
        let runtime = setup.places.runtime.clone();
        let program = installed(&runtime)?;
        setup.places.can_block &= program.queues;
        if !program.copies && !setup.places.can_block {
            return Err(format!(
                "this Suricata, {}, reads packets from netfilter queues only, and this kernel \
                 has none",
                program.path.display()
            ));
        }
        for name in program::LISTS {
            files::write_readable(&runtime.join(name), &program::list(name)?)?;
        }
        files::write_readable(&runtime.join(program::THRESHOLDS), b"")?;
        if !unpack_kept(&setup.places, blocking)? {
            files::write_readable(&setup.places.rules_dir().join(RULES_FILE), b"")?;
            log_note!(
                "ids",
                "no ET Open rules are kept yet; Suricata starts without rules until the first \
                 download"
            );
        }
        let setup = Arc::new(setup);
        let asked = Arc::new(Asked::default());
        keep_rules(&setup, &program.version)?;
        let (watched, seen, ask) = (Arc::clone(&setup), program.clone(), Arc::clone(&asked));
        thread::Builder::new()
            .name("ids-look".to_owned())
            .spawn(move || look_after(&watched, &seen, &ask))
            .map_err(|error| format!("the thread that watches over Suricata: {error}"))?;
        run_suricata(&setup, &program, &asked)
    }

    /// Keeps the rules current on a thread of its own, which goes on after a
    /// failure.
    fn keep_rules(setup: &Arc<Setup>, version: &str) -> Result<(), String> {
        let (setup, version) = (Arc::clone(setup), version.to_owned());
        thread::Builder::new()
            .name("ids-rules".to_owned())
            .spawn(move || {
                loop {
                    if let Err(error) = keep_current(&setup.places, &version) {
                        log_error!("ids", "the rules are not kept current: {error}");
                    }
                    thread::sleep(LONGEST_PAUSE);
                }
            })
            .map(|_thread| ())
            .map_err(|error| format!("the thread that keeps the rules current: {error}"))
    }

    /// Starts Suricata, and starts it again whenever it ends: at once when it
    /// has to get its packets another way or has another configuration, for
    /// which ocpanel ended it, else after a pause. The panel then finds when
    /// it ended and with what status in its runtime directory. Returns when
    /// an update replaced the program.
    fn run_suricata(setup: &Setup, program: &Program, asked: &Asked) -> Result<(), String> {
        let places = &setup.places;
        let runtime = &places.runtime;
        let (pid, ended) = (runtime.join(PID_FILE), runtime.join(ENDED_FILE));
        let mut pause = FIRST_PAUSE;
        loop {
            if asked.take() == Some(Why::Program) {
                return Ok(());
            }
            let home = setup.pools()?;
            files::write_readable(
                &runtime.join(program::CONFIG),
                program::config(runtime, &home).as_bytes(),
            )?;
            let blocked = blocks(places)?;
            let source = Source::of(blocked, program.copies);
            setup.load_chains(source.unchecked())?;
            files::write_private(
                &runtime.join(STARTED_FILE),
                format!("{}\n", started_for(blocked)).as_bytes(),
            )?;
            let began = Instant::now();
            let mut child = start(setup, program, source)?;
            files::write_private(&pid, format!("{}\n", child.id()).as_bytes())?;
            remove_if_present(&runtime.join(PROBLEM_FILE))?;
            // A change that came before the process ID was there to read.
            if blocks(places)? != blocked {
                restart(places)?;
            }
            let status = child
                .wait()
                .map_err(|error| format!("Suricata's end could not be read: {error}"))?;
            remove_if_present(&pid)?;
            let why = asked.take();
            if why == Some(Why::Program) {
                return Ok(());
            }
            if why.is_some() || blocks(places)? != blocked {
                remove_if_present(&ended)?;
                continue;
            }
            let status = exit_status(status);
            let now = crate::clock::now()?;
            files::write_private(&ended, format!("{now} {status}\n").as_bytes())?;
            if began.elapsed() >= STEADY {
                pause = FIRST_PAUSE;
            }
            log_warn!(
                "ids",
                "Suricata ended with status {status}; starting it again in {} s",
                pause.as_secs()
            );
            thread::sleep(pause);
            pause = (pause * 2).min(LONGEST_PAUSE);
        }
    }

    /// The exit status a shell gives for `status`: 128 and its number for a
    /// signal.
    fn exit_status(status: ExitStatus) -> i32 {
        match (status.code(), status.signal()) {
            (Some(code), _) => code,
            (None, Some(signal)) => 128 + signal,
            (None, None) => 255,
        }
    }

    /// Starts `program` as its own account, with packets from `source`. It
    /// ends with this process, however this one ends. What it prints goes
    /// into the log.
    fn start(setup: &Setup, program: &Program, source: Source) -> Result<Child, String> {
        let runtime = &setup.places.runtime;
        let rules = setup.places.rules_dir().join(RULES_FILE);
        let without_rules = fs::metadata(&rules)
            .map_err(|error| format!("{}: {error}", rules.display()))?
            .len()
            == 0;
        let piped = |error: std::io::Error| format!("a pipe for Suricata's log: {error}");
        let (printed, out) = std::io::pipe().map_err(piped)?;
        let err = out.try_clone().map_err(piped)?;
        let child = Command::new("setpriv")
            .args(["--reuid", room::ACCOUNT, "--regid", room::ACCOUNT])
            .args(["--clear-groups", "--no-new-privs", "--pdeathsig", "TERM"])
            .arg(format!("--inh-caps={RIGHTS}"))
            .arg(format!("--ambient-caps={RIGHTS}"))
            .arg(&program.path)
            .arg("-c")
            .arg(runtime.join(program::CONFIG))
            .args(source.options(setup.queues))
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn()
            .map_err(|error| {
                format!("setpriv, a program of util-linux, could not be started: {error}")
            })?;
        relay(printed, without_rules)?;
        log_note!(
            "ids",
            "Suricata {} {}, {}",
            program.version,
            match source {
                Source::Copies => "watches the tunnels' traffic",
                Source::Queues(_unchecked) => "checks the tunnels' packets before they pass",
            },
            source.options(setup.queues).join(" ")
        );
        Ok(child)
    }

    /// Writes the lines Suricata prints to ocpanel's log, on a thread that
    /// ends with it.
    fn relay(printed: PipeReader, without_rules: bool) -> Result<(), String> {
        thread::Builder::new()
            .name("ids-log".to_owned())
            .spawn(move || {
                let mut lines = BufReader::new(printed);
                let mut bytes = Vec::new();
                loop {
                    bytes.clear();
                    match lines.read_until(b'\n', &mut bytes) {
                        Ok(0) => return,
                        Ok(_length) => {
                            let line = String::from_utf8_lossy(&bytes);
                            let (level, text) = program::said(line.trim_end(), without_rules);
                            if let Err(error) = console::log(level, "ids", &text) {
                                log_warn!("ids", "{text} ({error})");
                            }
                        }
                        Err(error) => {
                            log_warn!("ids", "what Suricata prints could not be read: {error}");
                            return;
                        }
                    }
                }
            })
            .map(|_thread| ())
            .map_err(|error| format!("the thread for Suricata's log: {error}"))
    }

    /// Keeps the firewall's rules loaded, and looks every LOOK_EVERY whether
    /// Suricata's program and the VPN's networks are still the ones `program`
    /// started with, and has Suricata start again when they are not.
    fn look_after(setup: &Setup, program: &Program, asked: &Asked) {
        let mut problems = console::Seldom::default();
        let mut found = Some(program.file);
        let mut last = Instant::now();
        loop {
            thread::sleep(RULES_EVERY);
            let kept = keep_chains(setup, program);
            let looked = match last.elapsed() >= LOOK_EVERY {
                true => {
                    last = Instant::now();
                    look_once(setup, program, &mut found).and_then(|why| match why {
                        Some(why) => {
                            asked.leave(why);
                            restart(&setup.places).map(|_running| ())
                        }
                        None => Ok(()),
                    })
                }
                false => Ok(()),
            };
            for looked in [kept, looked] {
                if let Err(error) = looked
                    && let Some(line) = problems.line(&error, Instant::now())
                {
                    log_warn!("ids", "{line}");
                }
            }
        }
    }

    /// Loads the firewall's rules that give Suricata the packets again when
    /// another program has taken them out.
    fn keep_chains(setup: &Setup, program: &Program) -> Result<(), String> {
        if chains::loaded(setup.backend)? {
            return Ok(());
        }
        let source = Source::of(blocks(&setup.places)?, program.copies);
        setup.load_chains(source.unchecked())?;
        log_warn!(
            "ids",
            "another program removed the firewall's rules that give Suricata the VPN's packets; \
             they are loaded again"
        );
        Ok(())
    }

    /// One look of [`look_after`]: why Suricata has to start again, if it
    /// does. `found` is the program's file as the look before found it: an
    /// update has replaced it once two looks find the same other file, or
    /// none.
    fn look_once(
        setup: &Setup,
        program: &Program,
        found: &mut Option<Stamp>,
    ) -> Result<Option<Why>, String> {
        let now = match program.path.is_file() {
            true => Some(Stamp::of(&program.path)?),
            false => None,
        };
        let before = std::mem::replace(found, now);
        if now != Some(program.file) && now == before {
            log_note!(
                "ids",
                "Suricata's program was {}; the service starts again",
                match now {
                    Some(_file) => "updated",
                    None => "removed",
                }
            );
            return Ok(Some(Why::Program));
        }
        let file = setup.places.runtime.join(program::CONFIG);
        let running =
            fs::read_to_string(&file).map_err(|error| format!("{}: {error}", file.display()))?;
        if program::config(&setup.places.runtime, &setup.pools()?) != running {
            log_note!(
                "ids",
                "the VPN's networks changed; Suricata starts again with them"
            );
            return Ok(Some(Why::Configuration));
        }
        Ok(None)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::testdir::TestDir;

        #[test]
        fn an_exit_status_is_the_one_a_shell_gives() {
            assert_eq!(exit_status(ExitStatus::from_raw(1 << 8)), 1);
            assert_eq!(exit_status(ExitStatus::from_raw(0)), 0);
            assert_eq!(exit_status(ExitStatus::from_raw(15)), 143);
        }

        #[test]
        fn the_reason_for_an_end_is_taken_once() {
            let asked = Asked::default();
            assert_eq!(asked.take(), None);
            asked.leave(Why::Configuration);
            assert_eq!(asked.take(), Some(Why::Configuration));
            assert_eq!(asked.take(), None);
            asked.leave(Why::Program);
            assert_eq!(asked.take(), Some(Why::Program));
        }

        /// A setup whose files are in `dir`, on a firewall that is never
        /// asked.
        fn setup(dir: &TestDir) -> Setup {
            let config = dir.path().join("ocserv.conf");
            fs::write(&config, "ipv4-network = 10.9.8.0/24\n").unwrap();
            Setup {
                places: Places {
                    kept: dir.path().join("kept"),
                    runtime: dir.path().join("run"),
                    can_block: true,
                },
                backend: Backend::Nftables,
                source_check: true,
                queues: 4,
                ocserv_config: config,
                stored: dir.path().join("settings.env"),
                mutes: dir.path().join("mutes.json"),
            }
        }

        #[test]
        fn the_rules_block_what_the_stored_settings_say_while_it_is_on() {
            let dir = TestDir::new();
            let setup = setup(&dir);
            assert_eq!(setup.blocking().unwrap(), None);
            fs::write(&setup.stored, "IDS_ENABLED=false\n").unwrap();
            assert_eq!(setup.blocking().unwrap(), None);
            fs::write(&setup.stored, "IDS_ENABLED=true\n").unwrap();
            assert_eq!(setup.blocking().unwrap(), Some(Blocking::default()));
            fs::write(
                &setup.stored,
                "IDS_ENABLED=true\nIDS_ACTIONS=ET MALWARE=block\nIDS_UNCHECKED=drop\n",
            )
            .unwrap();
            let blocking = setup.blocking().unwrap().unwrap();
            assert_ne!(blocking, Blocking::default());
            fs::create_dir_all(&setup.places.runtime).unwrap();
            write_inline(&setup.places, &blocking).unwrap();
            assert_eq!(blocks(&setup.places).unwrap(), Some(Unchecked::Drop));
            write_inline(&setup.places, &Blocking::default()).unwrap();
            assert_eq!(blocks(&setup.places).unwrap(), None);
        }

        #[test]
        fn a_suricata_whose_service_ended_is_waited_for_and_then_ended() {
            let dir = TestDir::new();
            let places = setup(&dir).places;
            let within = Duration::from_millis(200);
            assert_eq!(end_left(&places, within), Ok(()), "none was recorded");
            fs::create_dir_all(&places.runtime).unwrap();
            // A process of that name that does not end by itself.
            let program = dir.path().join("suricata");
            fs::write(&program, "#!/bin/sh\nwhile :; do sleep 1; done\n").unwrap();
            let runs = std::os::unix::fs::PermissionsExt::from_mode(0o755);
            fs::set_permissions(&program, runs).unwrap();
            let mut left = loop {
                match Command::new(&program).spawn() {
                    Ok(child) => break child,
                    // A process that another test starts at this moment still
                    // has the script open for writing.
                    Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("{}: {error}", program.display()),
                }
            };
            fs::write(places.runtime.join(PID_FILE), format!("{}\n", left.id())).unwrap();
            let reaped = thread::spawn(move || left.wait().unwrap());
            let began = Instant::now();
            assert_eq!(end_left(&places, within), Ok(()));
            assert!(began.elapsed() >= within);
            assert_eq!(reaped.join().unwrap().signal(), Some(9));
            assert_eq!(end_left(&places, within), Ok(()), "it has ended");
            // Another process that has the recorded number since.
            let own = format!("{}\n", std::process::id());
            fs::write(places.runtime.join(PID_FILE), own).unwrap();
            assert_eq!(end_left(&places, within), Ok(()));
        }

        #[test]
        fn a_host_whose_ocserv_gives_no_network_has_nothing_to_check() {
            let dir = TestDir::new();
            let setup = setup(&dir);
            assert_eq!(
                setup.pools().unwrap(),
                [Network::parse("10.9.8.0/24").unwrap()]
            );
            fs::write(&setup.ocserv_config, "tcp-port = 443\n").unwrap();
            assert!(
                setup
                    .pools()
                    .unwrap_err()
                    .contains("gives VPN clients no network")
            );
        }

        #[test]
        fn another_program_or_network_has_suricata_start_again() {
            let dir = TestDir::new();
            let setup = setup(&dir);
            let runtime = setup.places.runtime.clone();
            fs::create_dir_all(&runtime).unwrap();
            let path = dir.path().join("suricata");
            fs::write(&path, "one").unwrap();
            let program = Program {
                file: Stamp::of(&path).unwrap(),
                path: path.clone(),
                version: "8.0.8".to_owned(),
                copies: true,
                queues: true,
            };
            fs::write(
                runtime.join(program::CONFIG),
                program::config(&runtime, &setup.pools().unwrap()),
            )
            .unwrap();
            fs::write(&setup.ocserv_config, "ipv4-network = 10.9.0.0/16\n").unwrap();
            let mut found = Some(program.file);
            assert_eq!(
                look_once(&setup, &program, &mut found).unwrap(),
                Some(Why::Configuration)
            );
            // The first look at another file waits for the rest of the update.
            fs::write(dir.path().join("new"), "another").unwrap();
            fs::rename(dir.path().join("new"), &path).unwrap();
            assert_eq!(
                look_once(&setup, &program, &mut found).unwrap(),
                Some(Why::Configuration)
            );
            assert_eq!(
                look_once(&setup, &program, &mut found).unwrap(),
                Some(Why::Program)
            );
            fs::remove_file(&path).unwrap();
            assert_eq!(
                look_once(&setup, &program, &mut found).unwrap(),
                Some(Why::Configuration)
            );
            assert_eq!(
                look_once(&setup, &program, &mut found).unwrap(),
                Some(Why::Program),
                "a program that was removed"
            );
        }
    }
}

#[cfg(target_os = "linux")]
pub use service::{prepare, run, stopped, wanted};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn a_host_starts_without_intrusion_detection() {
        let stored = |value: &str| BTreeMap::from([("IDS_ENABLED".to_owned(), value.to_owned())]);
        assert!(!enabled(&BTreeMap::new()));
        assert!(!enabled(&stored("false")));
        assert!(enabled(&stored("true")));
    }

    /// A service that notes what it is told.
    struct Noted {
        told: Sender<&'static str>,
        starts: bool,
    }

    impl Unit for Noted {
        fn start(&mut self) -> Result<(), String> {
            self.told.send("start").map_err(|error| error.to_string())?;
            match self.starts {
                true => Ok(()),
                false => Err("no such service".to_owned()),
            }
        }
        fn stop(&mut self) -> Result<(), String> {
            self.told.send("stop").map_err(|error| error.to_string())
        }
        fn is_on(&mut self) -> Result<bool, String> {
            Ok(false)
        }
        fn runs(&mut self) -> Result<bool, String> {
            Ok(self.starts)
        }
        fn start_command(&self) -> String {
            String::new()
        }
        fn can_block(&mut self) -> Result<bool, String> {
            Ok(true)
        }
        fn install(&self) -> Option<String> {
            None
        }
    }

    #[test]
    fn a_start_wakes_the_thread_that_receives_the_alerts() {
        let (told, heard) = std::sync::mpsc::channel();
        let (receive, woken) = std::sync::mpsc::channel();
        let control = |starts| Control {
            kept: PathBuf::from("/var/lib/ocpanel/ids"),
            runtime: PathBuf::from(RUNTIME),
            unit: Box::new(Noted {
                told: told.clone(),
                starts,
            }),
            receive: Some(receive.clone()),
        };
        let places = control(true).places().unwrap();
        assert!(places.can_block);
        assert_eq!(places.runtime, Path::new(RUNTIME));
        assert_eq!(control(true).start(), Ok(()));
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), ["start"]);
        assert_eq!(woken.try_iter().collect::<Vec<_>>(), [places.socket()]);
        assert_eq!(control(false).start().unwrap_err(), "no such service");
        assert_eq!(
            woken.try_iter().count(),
            1,
            "an admin can start the service later"
        );
    }
}
