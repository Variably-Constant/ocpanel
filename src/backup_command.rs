//! `ocpanel backup`, `ocpanel restore` and `ocpanel restore-staged`, run as
//! root in the container: the first two through docker exec, the last by
//! the entrypoint at every start, before anything reads CONFIG_DIR. The
//! passphrase comes from OCPANEL_PASSPHRASE or from the file
//! --passphrase-file names, never from the command line, and the backup
//! settings are the ones the container runs with.

use std::ffi::OsString;
use std::io::{self, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zeroize::Zeroizing;

use crate::backup::{self, Choices, Limits, Places, Seal};
use crate::{clock, cluster, config, failover, server_settings, units};

/// The variable the passphrase comes from.
const PASSPHRASE_VARIABLE: &str = "OCPANEL_PASSPHRASE";

/// Who a restore from the command line was staged by.
const COMMAND_LINE: &str = "root";

/// The settings file the installer writes on a plain host.
const HOST_ENV_FILE: &str = "/etc/ocpanel/ocpanel.env";

/// The settings these commands run with: the environment's, and for each
/// one it leaves unset, a plain host's env file's, which an admin's own
/// shell has not loaded.
struct Environment {
    file: Vec<(String, String)>,
}

impl Environment {
    fn load() -> Result<Environment, String> {
        let text = match std::fs::read_to_string(HOST_ENV_FILE) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(format!("{HOST_ENV_FILE}: {error}; run this as root")),
        };
        Ok(Environment {
            file: env_file_lines(&text),
        })
    }

    fn get(&self, name: &str) -> Option<OsString> {
        match std::env::var_os(name) {
            Some(value) => Some(value),
            None => self
                .file
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| OsString::from(value)),
        }
    }

    /// Whether this is a plain host, PANEL_HOST=true.
    fn plain_host(&self) -> bool {
        self.get("PANEL_HOST").is_some_and(|value| value == "true")
    }
}

/// The NAME='value' lines of an env file the installer wrote, without its
/// comments and blank lines.
fn env_file_lines(text: &str) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((name, value)) = line.split_once('=') {
            let value = match value
                .strip_prefix('\'')
                .and_then(|inner| inner.strip_suffix('\''))
            {
                Some(inner) => inner,
                None => value,
            };
            lines.push((name.to_owned(), value.to_owned()));
        }
    }
    lines
}

pub fn backup(args: &[OsString]) -> ExitCode {
    report("backup", make(args))
}

pub fn restore(args: &[OsString]) -> ExitCode {
    report("restore", stage(args))
}

pub fn restore_staged() -> ExitCode {
    report("restore-staged", apply())
}

fn report(command: &str, result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocpanel {command}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The switches a command was given.
#[derive(Debug, Default)]
struct Switches {
    plain: bool,
    databases: bool,
    lay_over: bool,
    discard_replaced: bool,
    passphrase_file: Option<PathBuf>,
}

/// Reads `args`, which may contain only the switches `allowed` names.
fn switches(args: &[OsString], allowed: &[&str]) -> Result<Switches, String> {
    let mut found = Switches::default();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        let arg = arg
            .to_str()
            .ok_or_else(|| format!("{} is not a switch", arg.to_string_lossy()))?;
        if !allowed.contains(&arg) {
            return Err(format!(
                "{arg} is not a switch this command takes; it takes {}",
                allowed.join(", ")
            ));
        }
        match arg {
            "--plain" => found.plain = true,
            "--with-location-databases" => found.databases = true,
            "--lay-over" => found.lay_over = true,
            "--discard-replaced" => found.discard_replaced = true,
            "--passphrase-file" => {
                let path = rest
                    .next()
                    .ok_or("--passphrase-file needs the path of a file")?;
                found.passphrase_file = Some(PathBuf::from(path));
            }
            other => return Err(format!("{other} is not a switch")),
        }
    }
    Ok(found)
}

/// The passphrase in the file `file`, its line ending left off, or else in
/// OCPANEL_PASSPHRASE; none when neither gives one.
fn passphrase(file: Option<&Path>) -> Result<Option<Zeroizing<String>>, String> {
    if let Some(file) = file {
        let text = Zeroizing::new(
            std::fs::read_to_string(file)
                .map_err(|error| format!("{}: {error}", file.display()))?,
        );
        return Ok(Some(Zeroizing::new(
            text.trim_end_matches(['\r', '\n']).to_owned(),
        )));
    }
    match std::env::var(PASSPHRASE_VARIABLE) {
        Ok(value) => Ok(Some(Zeroizing::new(value))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(format!("{PASSPHRASE_VARIABLE}: {error}")),
    }
}

/// CONFIG_DIR and, on a plain host, ocserv's files outside it.
fn places(env: &Environment) -> Result<Places, String> {
    let start =
        config::StartSettings::from_env(|name| env.get(name)).map_err(|error| error.to_string())?;
    let ocserv_config = match env.get("OCSERV_CONFIG") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        Some(_) | None => runtime_dir(env).join("ocserv.conf"),
    };
    Ok(Places::new(
        start.config_dir,
        env.plain_host(),
        &start.passwd_file,
        &start.otp_file,
        &ocserv_config,
    ))
}

/// The runtime directory, where the entrypoint records the settings the
/// container runs with.
fn runtime_dir(env: &Environment) -> PathBuf {
    match env.get("RUNTIME_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        Some(_) | None => PathBuf::from("/run/ocserv"),
    }
}

/// The backup settings the container runs with: as the entrypoint recorded
/// them at start, which takes in what the panel saved, or else as this
/// command's settings give them.
fn limits(env: &Environment) -> Result<Limits, String> {
    let state = server_settings::read_state(&runtime_dir(env).join("panel-settings"))?;
    Limits::read(&|name| match &state {
        Some(state) => Ok(state
            .iter()
            .find(|line| line.0 == name)
            .map(|line| line.3.clone())
            .filter(|value| !value.is_empty())),
        None => match env.get(name) {
            Some(value) => value
                .into_string()
                .map(Some)
                .map_err(|value| format!("{name}: {} is not UTF-8", value.to_string_lossy())),
            None => Ok(None),
        },
    })
}

/// The container's host name, which backup.json names.
fn instance() -> Result<String, String> {
    let path = Path::new("/proc/sys/kernel/hostname");
    std::fs::read_to_string(path)
        .map(|name| name.trim().to_owned())
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Writes a backup to standard output.
fn make(args: &[OsString]) -> Result<(), String> {
    let switches = switches(
        args,
        &["--plain", "--with-location-databases", "--passphrase-file"],
    )?;
    let given = passphrase(switches.passphrase_file.as_deref())?;
    let seal = match (switches.plain, given) {
        (true, None) => Seal::Plain,
        (true, Some(_)) => {
            return Err(format!(
                "--plain makes a backup without a passphrase, but one was given; leave out \
                 {PASSPHRASE_VARIABLE} and --passphrase-file, or --plain"
            ));
        }
        (false, Some(passphrase)) if !passphrase.is_empty() => Seal::Passphrase(passphrase),
        (false, Some(_) | None) => {
            return Err(format!(
                "give the passphrase in {PASSPHRASE_VARIABLE} or in a file --passphrase-file \
                 names, or ask for a plain backup with --plain"
            ));
        }
    };
    let env = Environment::load()?;
    let out = io::stdout();
    if out.is_terminal() {
        let example = match env.plain_host() {
            true => "sudo ocpanel backup > backup.tar.gz.age",
            false => "docker exec openconnect ocpanel backup > backup.tar.gz.age",
        };
        return Err(format!(
            "the backup goes to standard output; send it to a file, as in: {example}"
        ));
    }
    let places = places(&env)?;
    let about = backup::About {
        format: backup::FORMAT,
        made: clock::now()?,
        image: crate::peer::image_version().to_owned(),
        ocpanel: Some(env!("CARGO_PKG_VERSION").to_owned()),
        instance: instance()?,
        location_databases: switches.databases,
    };
    let (writer, made) = backup::make(
        &places,
        &about,
        &seal,
        &limits(&env)?,
        BufWriter::new(out.lock()),
    )?;
    writer
        .into_inner()
        .map_err(|error| format!("the backup could not be written: {error}"))?
        .flush()
        .map_err(|error| format!("the backup could not be written: {error}"))?;
    let kind = match seal {
        Seal::Plain => "a plain",
        Seal::Passphrase(_) => "an encrypted",
    };
    eprintln!(
        "ocpanel backup: made {kind} backup of {} with {} files and links",
        units::amount(made.size),
        units::count(made.files)
    );
    for left in &made.left_out {
        eprintln!("ocpanel backup: left out {left}, which a backup never includes");
    }
    Ok(())
}

/// Checks the backup on standard input and stages it for the next start.
fn stage(args: &[OsString]) -> Result<(), String> {
    let switches = switches(
        args,
        &["--lay-over", "--discard-replaced", "--passphrase-file"],
    )?;
    let env = Environment::load()?;
    let input = io::stdin();
    if input.is_terminal() {
        let example = match env.plain_host() {
            true => "sudo ocpanel restore < backup.tar.gz.age",
            false => "docker exec -i openconnect ocpanel restore < backup.tar.gz.age",
        };
        return Err(format!(
            "the backup comes on standard input, as in: {example}"
        ));
    }
    let places = places(&env)?;
    only_on_a_primary(&places, &env)?;
    let given = passphrase(switches.passphrase_file.as_deref())?;
    let choices = Choices {
        remove_missing: !switches.lay_over,
        keep_replaced: !switches.discard_replaced,
    };
    let plan = backup::stage(
        &places,
        input.lock(),
        given.as_deref().map(String::as_str),
        choices,
        &limits(&env)?,
        COMMAND_LINE,
        clock::now()?,
    )?;
    let finish = match env.plain_host() {
        true => "restart ocpanel to finish",
        false => "restart the container to finish",
    };
    eprintln!(
        "ocpanel restore: the backup made at {} in {} is checked and replaces {}{} at the next \
         start; {finish}",
        clock::rfc3339(plan.about.made),
        plan.about.instance,
        places.config_dir.display(),
        match plan.host.is_empty() {
            true => "",
            false => " and ocserv's files it includes",
        }
    );
    Ok(())
}

/// Refuses a restore on a server of a failover cluster that is not its
/// primary, whose shared files the others take.
fn only_on_a_primary(places: &Places, env: &Environment) -> Result<(), String> {
    let data_dir = places.config_dir.join("panel");
    let Some(found) = cluster::Cluster::open(&data_dir)? else {
        return Ok(());
    };
    if found.state.kind == failover::Kind::Witness {
        return Err(
            "this container is a failover cluster's witness, and a witness has no /config to restore"
                .to_owned(),
        );
    }
    let settings =
        config::StartSettings::from_env(|name| env.get(name)).map_err(|error| error.to_string())?;
    let Some(chosen) = settings.failover else {
        return Ok(());
    };
    match crate::status_reply(chosen.status_port)?.as_str() {
        "primary" => Ok(()),
        role => Err(format!(
            "this server is the cluster's {role}; restore on its primary, whose shared files the \
             others take"
        )),
    }
}

/// Moves the restore waiting for this start into place, says what it did
/// in the container log, and leaves the helper a record of it for the
/// audit log, in the panel's runtime directory, where the helper looks.
fn apply() -> Result<(), String> {
    let env = Environment::load()?;
    let places = places(&env)?;
    let record_dir = config::panel_runtime_dir(&|name: &str| env.get(name))
        .map_err(|error| error.to_string())?;
    let Some(applied) = backup::apply(&places, clock::now()?)? else {
        return Ok(());
    };
    let mut detail = backup::applied_detail(&applied);
    if applied
        .host_restored
        .contains(&backup::HostRole::OcservConfig)
    {
        detail.push_str(&format!("; {}", after_ocserv_config(&places, &env)?));
    }
    println!("panel: {detail}");
    let record = backup::Restored {
        by: applied.plan.by.clone(),
        detail,
    };
    backup::leave_restored(&record_dir, &record)
}

/// Points the ocserv.conf a restore put back at this host's session hook,
/// which OCPANEL_SESSION_HOOK names, since the host the backup came from may
/// keep it elsewhere, and has ocserv reload; says what happened.
fn after_ocserv_config(places: &Places, env: &Environment) -> Result<String, String> {
    let conf = places
        .host_files
        .iter()
        .find(|file| file.role == backup::HostRole::OcservConfig)
        .ok_or("the restore put back an ocserv.conf this host names no place for")?;
    let mut done = String::new();
    if let Some(hook) = env
        .get("OCPANEL_SESSION_HOOK")
        .filter(|hook| !hook.is_empty())
    {
        let hook = hook.to_string_lossy().into_owned();
        for option in ["connect-script", "disconnect-script"] {
            crate::host_config::set_option_in_file(
                &conf.path,
                option,
                std::slice::from_ref(&hook),
            )?;
        }
        done.push_str(&format!("ocserv.conf runs {hook} again; "));
    }
    let reloaded = match std::process::Command::new("occtl").arg("reload").output() {
        Ok(ran) if ran.status.success() => "ocserv reloaded it".to_owned(),
        Ok(ran) => format!(
            "ocserv did not reload ({}); reload or restart it",
            String::from_utf8_lossy(&ran.stderr).trim()
        ),
        Err(error) => format!("occtl could not run ({error}); reload or restart ocserv"),
    };
    done.push_str(&reloaded);
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_env_file_gives_each_name_its_value_without_the_quotes() {
        let lines = env_file_lines(
            "# ocpanel's settings on this host, written by install.sh.\n\n\
             PANEL_HOST='true'\nCONFIG_DIR='/var/lib/ocpanel'\n  # indented\nBARE=value\n\
             EMPTY=''\nnot a setting\n",
        );
        let expected: Vec<(String, String)> = [
            ("PANEL_HOST", "true"),
            ("CONFIG_DIR", "/var/lib/ocpanel"),
            ("BARE", "value"),
            ("EMPTY", ""),
        ]
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
        assert_eq!(lines, expected);
    }
}
