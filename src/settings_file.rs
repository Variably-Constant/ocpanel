//! The settings of a command that an admin types. In the container they are
//! the environment's. On a plain host the services get theirs from
//! /etc/ocpanel/ocpanel.env, which an admin's own shell has not loaded.

use std::ffi::OsString;
use std::io;

/// The settings file `ocpanel setup` writes on a plain host.
const HOST_ENV_FILE: &str = "/etc/ocpanel/ocpanel.env";

/// The environment's settings, and for each one it leaves unset, the one in a
/// plain host's settings file.
pub struct Environment {
    file: Vec<(String, String)>,
}

impl Environment {
    pub fn load() -> Result<Environment, String> {
        let text = match std::fs::read_to_string(HOST_ENV_FILE) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(format!("{HOST_ENV_FILE}: {error}; run this as root")),
        };
        Ok(Environment {
            file: settings_in(&text),
        })
    }

    /// The setting `name`. The last line of the file that sets it applies, as
    /// it does for the services.
    pub fn get(&self, name: &str) -> Option<OsString> {
        match std::env::var_os(name) {
            Some(value) => Some(value),
            None => self
                .file
                .iter()
                .rev()
                .find(|(key, _)| key == name)
                .map(|(_, value)| OsString::from(value)),
        }
    }

    /// Whether this is a plain host, PANEL_HOST=true.
    pub fn plain_host(&self) -> bool {
        self.get("PANEL_HOST").is_some_and(|value| value == "true")
    }
}

/// The names and values that the lines of a settings file set, without its
/// comments and blank lines.
fn settings_in(text: &str) -> Vec<(String, String)> {
    let mut settings = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if let Some((name, value)) = line.split_once('=') {
            settings.push((name.to_owned(), unquoted(value)));
        }
    }
    settings
}

/// The value `text` stands for, as systemd and sh read it: as it is in single
/// quotes, and without the backslash before a character that needs one in
/// double quotes or in none.
fn unquoted(text: &str) -> String {
    let between = |quote: char| text.strip_prefix(quote)?.strip_suffix(quote);
    if let Some(literal) = between('\'') {
        return literal.to_owned();
    }
    match between('"') {
        Some(quoted) => without_backslashes(quoted, |c| "\"\\$`".contains(c)),
        None => without_backslashes(text, |_| true),
    }
}

/// `text` without each backslash that precedes a character `escapable` names.
fn without_backslashes(text: &str, escapable: impl Fn(char) -> bool) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut rest = text.chars().peekable();
    while let Some(c) = rest.next() {
        match rest.peek() {
            Some(&next) if c == '\\' && escapable(next) => {
                plain.push(next);
                rest.next();
            }
            Some(_) | None => plain.push(c),
        }
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setting(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    #[test]
    fn a_settings_file_gives_each_name_its_value_without_the_quotes() {
        let settings = settings_in(
            "# ocpanel's settings on this host, written by install.sh.\n\n\
             PANEL_HOST='true'\nCONFIG_DIR='/var/lib/ocpanel'\n  # indented\n; a comment\n\
             BARE=value\nEMPTY=''\nnot a setting\nCOUNTRIES=\"KP, IR\"\n",
        );
        assert_eq!(
            settings,
            [
                setting("PANEL_HOST", "true"),
                setting("CONFIG_DIR", "/var/lib/ocpanel"),
                setting("BARE", "value"),
                setting("EMPTY", ""),
                setting("COUNTRIES", "KP, IR"),
            ]
        );
    }

    #[test]
    fn a_backslash_goes_where_systemd_and_sh_remove_it() {
        for (text, value) in [
            (r"'a\$b'", r"a\$b"),
            (r#""a\$b\"c\\d\e""#, r#"a$b"c\d\e"#),
            (r"a\ b\\c", r"a b\c"),
            (r"'", "'"),
            (r"C:\", r"C:\"),
        ] {
            assert_eq!(unquoted(text), value, "{text}");
        }
    }

    #[test]
    fn the_last_line_that_sets_a_name_applies() {
        let environment = Environment {
            file: settings_in("SETTINGS_FILE_TEST_ONLY='1'\nSETTINGS_FILE_TEST_ONLY=2\n"),
        };
        assert_eq!(
            environment.get("SETTINGS_FILE_TEST_ONLY"),
            Some(OsString::from("2"))
        );
        assert_eq!(environment.get("SETTINGS_FILE_TEST_UNSET"), None);
    }
}
