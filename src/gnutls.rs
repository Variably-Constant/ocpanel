//! The programs of the GnuTLS that ocserv uses, certtool and gnutls-cli, and
//! whether that GnuTLS can run in FIPS mode.

use std::path::Path;

use crate::command::{self, Ran};

/// Where the ocserv of the image and of packages.ocpanel.app has the
/// programs of a GnuTLS of its own.
const OWN: &str = "/usr/lib/ocserv/gnutls/bin";

/// The variable that turns GnuTLS's FIPS mode on, set to 1, in the
/// environment of a program that uses GnuTLS.
pub const FIPS_VARIABLE: &str = "GNUTLS_FORCE_FIPS_MODE";

/// The program `name` of the GnuTLS ocserv uses: of ocserv's own, which also
/// makes ML-DSA keys and has the ML-KEM groups, else of the system's.
fn program(name: &str) -> String {
    let own = Path::new(OWN).join(name);
    match own.is_file() {
        true => own.display().to_string(),
        false => name.to_owned(),
    }
}

/// Runs the program `name` of the GnuTLS ocserv uses with `args`, in FIPS
/// mode while the panel's own TLS uses only FIPS-approved algorithms.
#[cfg(unix)]
pub fn run(name: &str, args: &[&str]) -> Result<Ran, String> {
    let environment: &[(&str, &str)] = match crate::tls::fips_approved() {
        true => &[(FIPS_VARIABLE, "1")],
        false => &[],
    };
    command::run_with(&program(name), args, &[], environment)
}

/// Why the GnuTLS ocserv uses cannot run in FIPS mode; none when it can.
pub fn fips_refusal() -> Result<Option<String>, String> {
    let ran = command::run_with(
        &program("gnutls-cli"),
        &["--fips140-mode"],
        &[],
        &[(FIPS_VARIABLE, "1")],
    )?;
    Ok(refusal(&ran))
}

/// What `ran`, gnutls-cli's report on FIPS mode with the mode asked for, says
/// against it. A GnuTLS without the mode reports that it is not in it; one
/// whose self-test failed reports that failure.
fn refusal(ran: &Ran) -> Option<String> {
    if ran.status.success() {
        return None;
    }
    let printed = format!("{}\n{}", ran.stdout.trim(), ran.stderr.trim());
    Some(match printed.contains("NOT in FIPS") {
        true => "this server's GnuTLS has no FIPS mode; on Debian 13 and Alpine, install ocserv \
                 from packages.ocpanel.app, whose GnuTLS has it"
            .to_owned(),
        false => format!(
            "GnuTLS failed its self-test for FIPS mode ({}): {}",
            ran.status,
            printed.trim()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What gnutls-cli leaves behind when it ends with `code`.
    fn ended(code: i32, stdout: &str, stderr: &str) -> Ran {
        #[cfg(unix)]
        use std::os::unix::process::ExitStatusExt;
        #[cfg(windows)]
        use std::os::windows::process::ExitStatusExt;
        #[cfg(unix)]
        let raw = code << 8;
        #[cfg(windows)]
        let raw = code.unsigned_abs();
        Ran {
            status: std::process::ExitStatus::from_raw(raw),
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        }
    }

    #[test]
    fn a_gnutls_without_fips_mode_and_one_whose_self_test_fails_are_told_apart() {
        assert_eq!(
            refusal(&ended(0, "library is in FIPS140-2 mode\n", "")),
            None
        );
        let without = refusal(&ended(1, "library is NOT in FIPS140-2 mode\n", "")).unwrap();
        assert!(without.contains("has no FIPS mode"), "{without}");
        assert!(without.contains("packages.ocpanel.app"), "{without}");
        let failed = refusal(&ended(
            1,
            "",
            "Error in GnuTLS initialization: Error while performing self checks.\n",
        ))
        .unwrap();
        assert!(failed.contains("self-test"), "{failed}");
        assert!(
            failed.ends_with("Error while performing self checks."),
            "{failed}"
        );
    }
}
