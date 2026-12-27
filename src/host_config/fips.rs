//! FIPS mode on a plain host: its lines in ocserv.conf, and the environment
//! of ocserv's service, which turns the FIPS mode of GnuTLS on when ocserv
//! starts.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::gives;
use crate::kit;
use crate::serverconf::ServerConfig;

#[cfg(unix)]
pub use service::{set_for_openrc, set_for_systemd};

/// The setting that has ocserv and the panel use only FIPS-approved
/// algorithms.
pub const SETTING: &str = "FIPS_MODE";

/// ocserv's option for the algorithms its TLS uses.
pub const OPTION: &str = "tls-priorities";

/// The option's value in FIPS mode: TLS 1.3 and 1.2 with AES-GCM, ECDHE over
/// P-384 then P-256, and signatures by P-384 and P-256 keys, as the longer
/// value of the image has them. ocserv puts the value and up to 88 characters
/// of its own into a text of 255 characters for its UDP channel, and ends the
/// session when they do not fit. The value has no %COMPAT, which turns off
/// the extended master secret that GnuTLS requires of TLS 1.2 in FIPS mode.
pub const PRIORITIES: &str = "SUITEB192:%SERVER_PRECEDENCE:%PROFILE_MEDIUM:+VERS-TLS1.3:\
                              +AES-128-GCM:+GROUP-SECP256R1:+SIGN-ECDSA-SECP256R1-SHA256";

/// ocserv's option for Cisco's older UDP channel, which some clients use with
/// AES-CBC and SHA-1, also while GnuTLS is in FIPS mode. ocserv turns the
/// channel on for each virtual host whose section does not turn it off.
const OLD_CHANNEL: &str = "dtls-legacy";

/// ocserv's option for the port of its UDP channels, 0 for none.
const UDP_PORT: &str = "udp-port";

/// The options FIPS mode gives in ocserv.conf, and the value of each.
const GIVEN: [(&str, &str); 3] = [
    (OPTION, PRIORITIES),
    (OLD_CHANNEL, "false"),
    (UDP_PORT, "0"),
];

/// What ocserv's check of a configuration prints when cisco-client-compat
/// turns the older channel on in spite of its option.
const CHANNEL_STAYS: &str = "implies dtls-legacy = true";

/// The comment above a line that FIPS mode puts in place of the admin's,
/// which follows it.
const REPLACED: &str = "# ocpanel has replaced this line while FIPS mode is on: ";

/// The comment above a line that FIPS mode adds.
const ADDED: &str = "# ocpanel has added the next line while FIPS mode is on.";

/// Whether `stored`, a plain host's stored settings, turns FIPS mode on.
pub fn wanted(stored: &BTreeMap<String, String>) -> bool {
    stored.get(SETTING).is_some_and(|value| value == "true")
}

/// Whether FIPS mode gives `option` in ocserv.conf.
pub fn sets(option: &str) -> bool {
    GIVEN.iter().any(|(given, _)| *given == option)
}

/// Whether `printed`, by ocserv's check of a configuration that turns the
/// older UDP channel off, says that the channel stays on.
pub fn channel_stays(printed: &str) -> bool {
    printed.contains(CHANNEL_STAYS)
}

/// Adds FIPS mode's line for `option` to `out`, below a comment with
/// `replaced`, the line it stands in for, when there was one.
fn place(out: &mut String, (option, value): (&str, &str), replaced: Option<&str>) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    match replaced {
        Some(line) => {
            out.push_str(REPLACED);
            out.push_str(line.trim_end_matches(['\n', '\r']));
        }
        None => out.push_str(ADDED),
    }
    out.push_str(&match option == OPTION {
        true => format!("\n{option} = \"{value}\"\n"),
        false => format!("\n{option} = {value}\n"),
    });
}

/// The lines of `text`, an ocserv.conf, in parts: the global options, and
/// then the section of each virtual host with its header.
fn parts(text: &str) -> Vec<Vec<&str>> {
    let mut parts = Vec::new();
    let mut part = Vec::new();
    for line in text.split_inclusive('\n') {
        if line.trim_start().starts_with('[') {
            parts.push(std::mem::take(&mut part));
        }
        part.push(line);
    }
    parts.push(part);
    parts
}

/// The ocserv.conf `text` with FIPS mode's priorities, and with Cisco's older
/// UDP channel off, in place of every line that gives the two options. The
/// global part gets the lines it does not have, and the section of a virtual
/// host gets the one for the channel; it uses the global priorities unless it
/// has its own. `text` has no line of FIPS mode yet.
pub fn with_lines(text: &str) -> String {
    let [priorities, channel, _] = GIVEN;
    let mut out = String::with_capacity(text.len());
    for (index, part) in parts(text).into_iter().enumerate() {
        let mut missing = match index {
            0 => vec![priorities, channel],
            _ => vec![channel],
        };
        for line in part {
            match [priorities, channel]
                .iter()
                .find(|given| gives(line, given.0))
            {
                Some(given) => {
                    missing.retain(|option| option != given);
                    place(&mut out, *given, Some(line));
                }
                None => out.push_str(line),
            }
        }
        for option in missing {
            place(&mut out, option, None);
        }
    }
    out
}

/// `text`, which has the lines of FIPS mode, with ocserv's UDP port off too,
/// where the older channel stays on otherwise. ocserv has no UDP port without
/// the option.
pub fn without_udp(text: &str) -> String {
    let [_, _, off] = GIVEN;
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        match gives(line, UDP_PORT) && value_of(line, UDP_PORT).as_deref() != Some(off.1) {
            true => place(&mut out, off, Some(line)),
            false => out.push_str(line),
        }
    }
    out
}

/// The value `option` has in `line`; none when the line does not give it.
fn value_of(line: &str, option: &str) -> Option<String> {
    ServerConfig::parse(line).last(&[option]).map(str::to_owned)
}

/// Whether `line`, below a comment of FIPS mode, has another value than FIPS
/// mode's. None when it is not the line of that comment: it gives none of the
/// options, or another one than `replaced`, the line in the comment.
fn changed(line: &str, replaced: Option<&str>) -> Option<bool> {
    let (option, value) = GIVEN.into_iter().find(|(option, _)| {
        gives(line, option) && replaced.is_none_or(|replaced| gives(replaced, option))
    })?;
    Some(value_of(line, option).as_deref() != Some(value))
}

/// `text` without the lines that FIPS mode added, and with those it replaced.
/// Where the admin has changed FIPS mode's line since, the changed line stays,
/// and the one before it does not come back.
pub fn without_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut lines = text.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let replaced = line.strip_prefix(REPLACED);
        if replaced.is_none() && line.trim_end() != ADDED {
            out.push_str(line);
            continue;
        }
        let changed = lines.peek().and_then(|next| changed(next, replaced));
        if changed == Some(false) {
            lines.next();
        }
        if let (Some(line), false) = (replaced, changed == Some(true)) {
            out.push_str(line);
        }
    }
    out
}

/// The certificates that `text`, an ocserv.conf, has ocserv use: the
/// server's own, under no name, and those of each virtual host that has any,
/// under the virtual host's name.
fn certificates(text: &str) -> Vec<(Option<String>, Vec<String>)> {
    let mut found: Vec<(Option<String>, Vec<String>)> = Vec::new();
    let mut host = None;
    for line in text.lines().map(str::trim) {
        if let Some(header) = line.strip_prefix('[') {
            let name = header.trim_end_matches(']');
            host = Some(name.strip_prefix("vhost:").unwrap_or(name).to_owned());
            continue;
        }
        let Some(file) = ServerConfig::parse(line)
            .last(&["server-cert"])
            .map(str::to_owned)
        else {
            continue;
        };
        match found.last_mut() {
            Some((of, files)) if *of == host => files.push(file),
            Some(_) | None => found.push((host.clone(), vec![file])),
        }
    }
    found
}

/// Which certificate in `text`, an ocserv.conf, has a key that FIPS mode
/// cannot use; none when the server and each virtual host has one with a
/// P-384 or P-256 key. A certificate that is not in a file, as on a smart
/// card, counts as one with such a key.
pub fn key_problem(text: &str) -> Result<Option<String>, String> {
    for (host, files) in certificates(text) {
        let mut unfit = None;
        for file in files {
            let path = Path::new(&file);
            if !path.has_root() {
                unfit = None;
                break;
            }
            let pem =
                fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
            let key = kit::certificate_facts(&pem)
                .map_err(|problem| format!("{}: {problem}", path.display()))?
                .key;
            if ["P-384", "P-256"].contains(&key.label.as_str()) {
                unfit = None;
                break;
            }
            unfit = Some((file, key.label));
        }
        if let Some((file, label)) = unfit {
            let certificate = match host {
                Some(host) => format!("the certificate {file} of the virtual host {host}"),
                None => format!("ocserv's certificate {file}"),
            };
            return Ok(Some(format!(
                "the key of {certificate} is {label}, and FIPS mode needs P-384 or P-256; get a \
                 certificate with such a key and name it in ocserv.conf first"
            )));
        }
    }
    Ok(None)
}

/// The files that turn GnuTLS's FIPS mode on in the environment of ocserv's
/// service, which it gets at its next start.
#[cfg(any(unix, test))]
mod service {
    use std::fs;
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};

    use crate::gnutls::FIPS_VARIABLE;

    /// The contents of `file`; none when there is no such file.
    fn read(file: &Path) -> Result<Option<String>, String> {
        match fs::read_to_string(file) {
            Ok(text) => Ok(Some(text)),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(format!("{}: {error}", file.display())),
        }
    }

    fn remove(file: &Path) -> Result<(), String> {
        fs::remove_file(file).map_err(|error| format!("{}: {error}", file.display()))
    }

    /// Writes the new file `file`, which every account can read.
    fn write(file: &Path, text: &str) -> Result<(), String> {
        fs::write(file, text).map_err(|error| format!("{}: {error}", file.display()))?;
        set_mode(file, 0o644)
    }

    /// Gives the file or directory at `path` the permissions `mode`.
    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("{}: {error}", path.display()))
    }

    #[cfg(not(unix))]
    fn set_mode(_path: &Path, _mode: u32) -> Result<(), String> {
        Ok(())
    }

    /// The file with which systemd gives the unit `unit` the variable, in
    /// `units`, the directory of the admin's units.
    fn drop_in(units: &Path, unit: &str) -> PathBuf {
        let name = match unit.ends_with(".service") {
            true => unit.to_owned(),
            false => format!("{unit}.service"),
        };
        units.join(format!("{name}.d")).join("ocpanel-fips.conf")
    }

    /// The contents of that file.
    fn drop_in_text() -> String {
        format!(
            "# ocpanel has written this file while FIPS mode is on. It removes the file when an\n\
             # owner turns FIPS mode off on the page Settings.\n\
             [Service]\n\
             Environment={FIPS_VARIABLE}=1\n"
        )
    }

    /// Turns the mode on for the systemd unit `unit`, or off when not `on`,
    /// with a file in `units`, /etc/systemd/system. Returns whether that
    /// changed the unit's files, so that systemd has to read them again.
    pub fn set_for_systemd(units: &Path, unit: &str, on: bool) -> Result<bool, String> {
        let file = drop_in(units, unit);
        let dir = file
            .parent()
            .ok_or_else(|| format!("{} is in no directory", file.display()))?;
        let text = drop_in_text();
        match (on, read(&file)?) {
            (true, Some(now)) if now == text => return Ok(false),
            (false, None) => return Ok(false),
            (true, _) => {
                if !dir.is_dir() {
                    fs::create_dir_all(dir)
                        .map_err(|error| format!("{}: {error}", dir.display()))?;
                    set_mode(dir, 0o755)?;
                }
                write(&file, &text)?;
            }
            (false, Some(_)) => {
                remove(&file)?;
                match fs::remove_dir(dir) {
                    Ok(()) => {}
                    Err(error) if error.kind() == ErrorKind::DirectoryNotEmpty => {}
                    Err(error) => return Err(format!("{}: {error}", dir.display())),
                }
            }
        }
        Ok(true)
    }

    /// The lines that turn the mode on in an OpenRC service's configuration.
    fn conf_lines() -> String {
        format!(
            "# ocpanel has added the next line while FIPS mode is on.\n\
             export {FIPS_VARIABLE}=1\n"
        )
    }

    /// Turns the mode on for the OpenRC service `service`, or off when not
    /// `on`, with lines at the end of its file in `conf`, /etc/conf.d.
    pub fn set_for_openrc(conf: &Path, service: &str, on: bool) -> Result<(), String> {
        let file = conf.join(service);
        let lines = conf_lines();
        let now = read(&file)?;
        let mut next = match &now {
            Some(text) => text.replace(&lines, ""),
            None => String::new(),
        };
        if on {
            if !next.is_empty() && !next.ends_with('\n') {
                next.push('\n');
            }
            next.push_str(&lines);
        }
        match now {
            Some(text) if text == next => Ok(()),
            Some(_) if next.is_empty() => remove(&file),
            Some(_) => super::super::replace_config(&file, &next),
            None if next.is_empty() => Ok(()),
            None => write(&file, &next),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::testdir::TestDir;

        #[test]
        fn a_unit_gets_its_file_once_and_its_directory_goes_with_it() {
            let dir = TestDir::new();
            let units = dir.path();
            let file = units.join("ocserv.service.d").join("ocpanel-fips.conf");
            assert!(set_for_systemd(units, "ocserv", true).unwrap());
            assert!(!set_for_systemd(units, "ocserv.service", true).unwrap());
            let text = fs::read_to_string(&file).unwrap();
            assert!(
                text.ends_with("[Service]\nEnvironment=GNUTLS_FORCE_FIPS_MODE=1\n"),
                "{text}"
            );
            assert!(set_for_systemd(units, "ocserv", false).unwrap());
            assert!(!file.parent().unwrap().exists());
            assert!(!set_for_systemd(units, "ocserv", false).unwrap());
        }

        #[test]
        fn a_directory_with_a_file_of_the_admins_stays() {
            let dir = TestDir::new();
            let own = dir.path().join("ocserv.service.d").join("limits.conf");
            fs::create_dir_all(own.parent().unwrap()).unwrap();
            fs::write(&own, "[Service]\nLimitNOFILE=65536\n").unwrap();
            assert!(set_for_systemd(dir.path(), "ocserv", true).unwrap());
            assert!(set_for_systemd(dir.path(), "ocserv", false).unwrap());
            assert!(own.exists());
        }

        #[test]
        fn an_openrc_service_keeps_the_rest_of_its_configuration() {
            let dir = TestDir::new();
            let file = dir.path().join("ocserv");
            let set = |on| set_for_openrc(dir.path(), "ocserv", on).unwrap();
            set(false);
            assert!(!file.exists());
            set(true);
            assert_eq!(fs::read_to_string(&file).unwrap(), conf_lines());
            assert!(conf_lines().ends_with("\nexport GNUTLS_FORCE_FIPS_MODE=1\n"));
            set(false);
            assert!(!file.exists());

            fs::write(&file, "OCSERV_CONFIG=/etc/ocserv/other.conf").unwrap();
            set(true);
            set(true);
            assert_eq!(
                fs::read_to_string(&file).unwrap(),
                format!("OCSERV_CONFIG=/etc/ocserv/other.conf\n{}", conf_lines())
            );
            set(false);
            assert_eq!(
                fs::read_to_string(&file).unwrap(),
                "OCSERV_CONFIG=/etc/ocserv/other.conf\n"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "auth = \"plain[passwd=/etc/ocserv/ocpasswd]\"\n\
                        # The algorithms\n\
                        tls-priorities = \"NORMAL:%SERVER_PRECEDENCE:%COMPAT\"\n\
                        udp-port = 443\n\
                        dtls-legacy = true\n\
                        max-clients = 16\n\
                        \n\
                        [vhost:www.example.com]\n\
                        server-cert = /etc/ocserv/www.pem\n\
                        tls-priorities = \"SECURE256\"  \n";

    /// The option's values in `text`, in the sections too.
    fn given(text: &str, option: &str) -> Vec<String> {
        text.lines()
            .filter_map(|line| value_of(line, option))
            .collect()
    }

    #[test]
    fn every_line_of_the_options_is_replaced_and_comes_back_as_it_was() {
        let on = with_lines(HOST);
        assert_eq!(given(&on, OPTION), [PRIORITIES, PRIORITIES]);
        // The virtual host gets a line that turns the older channel off.
        assert_eq!(given(&on, OLD_CHANNEL), ["false", "false"]);
        assert_eq!(given(&on, UDP_PORT), ["443"]);
        assert_eq!(ServerConfig::parse(&on).last(&["max-clients"]), Some("16"));
        assert_eq!(without_lines(&on), HOST);
        assert_eq!(without_lines(HOST), HOST);

        let without = without_udp(&on);
        assert_eq!(given(&without, UDP_PORT), ["0"]);
        assert_eq!(without_udp(&without), without);
        assert_eq!(without_lines(&without), HOST);
        // Without the option, ocserv has no UDP port.
        assert_eq!(without_udp("tcp-port = 443\n"), "tcp-port = 443\n");
    }

    #[test]
    fn a_text_without_the_options_gets_them_before_the_first_section() {
        for text in [
            "max-clients = 16\n[vhost:a]\ntls-priorities = \"SECURE256\"\n",
            "max-clients = 16\n#tls-priorities = \"NORMAL\"\n",
            "",
        ] {
            let on = with_lines(text);
            let conf = ServerConfig::parse(&on);
            assert_eq!(conf.last(&[OPTION]), Some(PRIORITIES), "{on}");
            assert_eq!(conf.last(&[OLD_CHANNEL]), Some("false"), "{on}");
            assert_eq!(without_lines(&on), text);
        }
        // A last line without its end gets one.
        assert_eq!(
            without_lines(&with_lines("max-clients = 16")),
            "max-clients = 16\n"
        );
    }

    #[test]
    fn the_priorities_fit_beside_what_ocserv_adds_for_its_udp_channel() {
        let added = ":-VERS-TLS-ALL:-CIPHER-ALL:-MAC-ALL:-KX-ALL:+PSK:+VERS-DTLS-ALL\
                     :+AEAD:+CHACHA20-POLY1305";
        assert_eq!(added.len(), 88);
        assert!(PRIORITIES.len() + added.len() < 256);
        for (option, _) in GIVEN {
            assert!(sets(option));
        }
        assert!(!sets("cisco-client-compat"));
        assert!(channel_stays(
            "note: vhost:www.example.com: the cisco-client-compat option implies dtls-legacy = \
             true; enabling\n"
        ));
        assert!(!channel_stays(
            "note: dtls-legacy is off; Cisco clients connect without UDP\n"
        ));
    }

    #[test]
    fn each_server_needs_one_certificate_with_a_p384_or_p256_key() {
        let dir = crate::testdir::TestDir::new();
        let path = |name: &str| dir.path().join(name).display().to_string();
        let line = |name: &str| format!("server-cert = \"{}\"\n", path(name));
        let key = crate::pki::new_key(crate::config::KeyType::MlDsa65).unwrap();
        let params = rcgen::CertificateParams::new(vec!["vpn.example.com".to_owned()]).unwrap();
        fs::write(path("unfit.pem"), params.self_signed(&key).unwrap().pem()).unwrap();
        fs::write(path("fit.pem"), kit::SAMPLE_CERT).unwrap();

        let both = format!("{}{}", line("unfit.pem"), line("fit.pem"));
        for text in [&line("fit.pem"), &both, "server-cert = pkcs11:token=vpn\n"] {
            assert_eq!(key_problem(text).unwrap(), None, "{text}");
        }
        assert_eq!(
            key_problem(&line("unfit.pem")).unwrap().unwrap(),
            format!(
                "the key of ocserv's certificate {} is ML-DSA-65, and FIPS mode needs P-384 or \
                 P-256; get a certificate with such a key and name it in ocserv.conf first",
                path("unfit.pem")
            )
        );
        let host = format!(
            "{}[vhost:www.example.com]\nmtu = 1400\n{}",
            line("fit.pem"),
            line("unfit.pem")
        );
        let problem = key_problem(&host).unwrap().unwrap();
        assert!(
            problem.contains(" of the virtual host www.example.com is ML-DSA-65, "),
            "{problem}"
        );
        assert!(key_problem(&line("none.pem")).is_err());
    }

    #[test]
    fn a_line_changed_by_hand_stays_and_a_deleted_one_gives_the_earlier_back() {
        let own = "tls-priorities = \"NORMAL\"\ndtls-legacy = true\nmtu = 1400\n";
        let on = with_lines(own);
        let changed = on.replace(PRIORITIES, "SECURE192");
        assert_eq!(
            without_lines(&changed),
            own.replace("NORMAL", "SECURE192"),
            "{changed}"
        );
        let deleted = on.replace(&format!("{OPTION} = \"{PRIORITIES}\"\n"), "");
        assert_eq!(without_lines(&deleted), own);
        // The line of another option below the comment is not the comment's.
        let moved = on.replace(&format!("{OPTION} = \"{PRIORITIES}\"\n"), "mtu = 1300\n");
        assert_eq!(
            without_lines(&moved),
            "tls-priorities = \"NORMAL\"\nmtu = 1300\ndtls-legacy = true\nmtu = 1400\n"
        );
    }
}
