//! The container log's lines and the banner the container starts with.
//!
//! Each line reads `[<time>] [<LEVEL>] [<source>] <message>`. The time is the
//! server's local time with its zone's abbreviation, from TZ or
//! /etc/localtime, else UTC. Colors mark the time, the level and the source
//! at the depth the output takes: true color, the 256-color palette, the 16
//! basic colors, or none. There are none under a CI service, with NO_COLOR,
//! or on output that is not a terminal, unless LOG_COLOR turns them on, as the
//! image's does for Unraid's log window.
//!
//! The banner is the ocpanel logo as ASCII art in the logo's colors, beside
//! the name and version, the tagline, the company and the author.

use std::borrow::Cow;
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::sync::OnceLock;
#[cfg(any(target_os = "linux", test))]
use std::time::{Duration, Instant};

use tz::{DateTime, LocalTimeType, TimeZone};

/// The logo as ASCII art, 40 columns by 21 rows.
const LOGO: &str = include_str!("console/logo.txt");

/// The color of each cell of LOGO, in its shape: L and R the shield's left
/// and right halves, S the shackle and B the lock's body.
const LOGO_COLORS: &str = include_str!("console/logo-colors.txt");

/// What the banner says under the name and version.
const TAGLINE: [&str; 2] = [
    "A web admin panel and user portal",
    "for an OpenConnect VPN server",
];
const COMPANY: &str = "Variably Constant";
const AUTHOR: &str = "Mark Newton";

/// The variables CI services set. Any of them set, to anything but false or
/// 0, means the output goes to a CI log, which gets no escape codes.
const CI_VARIABLES: [&str; 12] = [
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "BUILDKITE",
    "JENKINS_URL",
    "TF_BUILD",
    "TEAMCITY_VERSION",
    "CIRCLECI",
    "TRAVIS",
    "BITBUCKET_BUILD_NUMBER",
    "CODEBUILD_BUILD_ID",
    "APPVEYOR",
];

/// The variables besides CI_VARIABLES that determine how a line is written: its
/// colors and its time zone.
const CONSOLE_VARIABLES: [&str; 5] = ["NO_COLOR", "LOG_COLOR", "COLORTERM", "TERM", "TZ"];

/// The longest source a line names, "entrypoint": messages line up after it.
const SOURCE_WIDTH: usize = 10;

/// This process's variables that determine how its lines are written, for a
/// child given no other environment that writes to the same output: with
/// them its lines take the same colors and time zone.
pub fn environment() -> Vec<(&'static str, OsString)> {
    environment_in(&|name| std::env::var_os(name))
}

/// The variables among those `var` reads that determine how a line is written.
fn environment_in(var: &dyn Fn(&str) -> Option<OsString>) -> Vec<(&'static str, OsString)> {
    CONSOLE_VARIABLES
        .iter()
        .chain(CI_VARIABLES.iter())
        .filter_map(|&name| var(name).map(|value| (name, value)))
        .collect()
}

/// How many colors the output takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// No escape codes at all.
    Plain,
    /// The 16 basic colors.
    Basic,
    /// The xterm 256-color palette.
    Palette,
    /// 24-bit color.
    True,
}

impl Depth {
    /// The depth of output that is a terminal or not, from the environment
    /// `var` reads. NO_COLOR, or a CI service's variable, means none. Then
    /// LOG_COLOR: auto, the default, colors a terminal alone; always colors
    /// any output; never colors none; truecolor, 256 and 16 name the depth.
    /// COLORTERM and TERM say what a terminal shows, and always takes true
    /// color when they say nothing.
    pub fn of(var: &dyn Fn(&str) -> Option<String>, terminal: bool) -> Result<Depth, String> {
        let no_color = matches!(var("NO_COLOR"), Some(value) if !value.is_empty());
        let ci = CI_VARIABLES.iter().any(|name| match var(name) {
            Some(value) => !matches!(value.trim(), "" | "false" | "0"),
            None => false,
        });
        if no_color || ci {
            return Ok(Depth::Plain);
        }
        let setting = match var("LOG_COLOR") {
            Some(value) => value.trim().to_ascii_lowercase(),
            None => String::new(),
        };
        match setting.as_str() {
            "" | "auto" => Ok(match terminal {
                true => Depth::of_terminal(var, Depth::Basic),
                false => Depth::Plain,
            }),
            "always" => Ok(Depth::of_terminal(var, Depth::True)),
            "never" => Ok(Depth::Plain),
            "truecolor" => Ok(Depth::True),
            "256" => Ok(Depth::Palette),
            "16" => Ok(Depth::Basic),
            other => Err(format!(
                "LOG_COLOR: '{other}' is not auto, always, never, truecolor, 256 or 16"
            )),
        }
    }

    /// What COLORTERM and TERM say the terminal shows; `unknown` when they
    /// say nothing.
    fn of_terminal(var: &dyn Fn(&str) -> Option<String>, unknown: Depth) -> Depth {
        if let Some(colorterm) = var("COLORTERM")
            && matches!(colorterm.trim(), "truecolor" | "24bit")
        {
            return Depth::True;
        }
        match var("TERM") {
            Some(term) if term == "dumb" => Depth::Plain,
            Some(term) if term.ends_with("-direct") || term.contains("truecolor") => Depth::True,
            Some(term) if term.contains("256color") => Depth::Palette,
            Some(_) | None => unknown,
        }
    }
}

/// How much a line matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    /// Reads a level as the entrypoint names it: info, warn or error.
    pub fn parse(text: &str) -> Result<Level, String> {
        match text {
            "info" => Ok(Level::Info),
            "warn" => Ok(Level::Warn),
            "error" => Ok(Level::Error),
            other => Err(format!("'{other}' is not a level: info, warn or error")),
        }
    }

    fn word(self) -> &'static str {
        match self {
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }

    fn color(self) -> Color {
        match self {
            Level::Info => INFO,
            Level::Warn => WARN,
            Level::Error => ERROR,
        }
    }
}

/// A color as every depth writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Color {
    rgb: (u8, u8, u8),
    /// Its index in the xterm 256-color palette: the nearest color there,
    /// except where two colors that must stay apart share one.
    palette: u8,
    /// The SGR code of the basic color that stands for it in 16 colors.
    basic: u8,
    bold: bool,
}

const TIME: Color = Color {
    rgb: (0x8B, 0x93, 0x9E),
    palette: 246,
    basic: 90,
    bold: false,
};
const SOURCE: Color = Color {
    rgb: (0x61, 0xAF, 0xEF),
    palette: 75,
    basic: 94,
    bold: false,
};
const INFO: Color = Color {
    rgb: (0x6B, 0xC4, 0x6D),
    palette: 77,
    basic: 32,
    bold: false,
};
const WARN: Color = Color {
    rgb: (0xE5, 0xC0, 0x7B),
    palette: 180,
    basic: 33,
    bold: true,
};
const ERROR: Color = Color {
    rgb: (0xF1, 0x4C, 0x4C),
    palette: 203,
    basic: 91,
    bold: true,
};
/// The shield's left half, and the name beside the logo. Its nearest
/// palette color, 166, is also the right half's, so it takes 202, the
/// brighter orange beside it, and the halves stay apart.
const SHIELD_LEFT: Color = Color {
    rgb: (0xE0, 0x48, 0x28),
    palette: 202,
    basic: 91,
    bold: false,
};
const SHIELD_RIGHT: Color = Color {
    rgb: (0xC9, 0x3C, 0x1F),
    palette: 166,
    basic: 31,
    bold: false,
};
const SHACKLE: Color = Color {
    rgb: (0xE6, 0xE8, 0xEC),
    palette: 254,
    basic: 37,
    bold: false,
};
const BODY: Color = Color {
    rgb: (0xF4, 0xF5, 0xF7),
    palette: 255,
    basic: 97,
    bold: false,
};
const NAME: Color = Color {
    bold: true,
    ..SHIELD_LEFT
};

impl Color {
    /// `text` in this color at `depth`, with the codes reset after it.
    fn paint(self, text: &str, depth: Depth) -> String {
        let (red, green, blue) = self.rgb;
        let code = match depth {
            Depth::Plain => return text.to_owned(),
            Depth::Basic => self.basic.to_string(),
            Depth::Palette => format!("38;5;{}", self.palette),
            Depth::True => format!("38;2;{red};{green};{blue}"),
        };
        match self.bold {
            true => format!("\x1b[1;{code}m{text}\x1b[0m"),
            false => format!("\x1b[{code}m{text}\x1b[0m"),
        }
    }
}

/// `text` dimmed at any depth with color.
fn dim(text: &str, depth: Depth) -> String {
    match depth {
        Depth::Plain => text.to_owned(),
        Depth::Basic | Depth::Palette | Depth::True => format!("\x1b[2m{text}\x1b[0m"),
    }
}

/// The logo's color for a cell of LOGO_COLORS.
fn logo_color(key: char) -> Option<Color> {
    match key {
        'L' => Some(SHIELD_LEFT),
        'R' => Some(SHIELD_RIGHT),
        'S' => Some(SHACKLE),
        'B' => Some(BODY),
        _ => None,
    }
}

/// `text` with each control character but the tab written out as \xNN or
/// \u{NNNN}, so a line cannot contain escape codes or line breaks of its own,
/// as a user name in a failed sign-in could.
fn clean(text: &str) -> Cow<'_, str> {
    if !text
        .chars()
        .any(|character| character.is_control() && character != '\t')
    {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for character in text.chars() {
        let code = u32::from(character);
        match character {
            '\t' => out.push(character),
            _ if character.is_control() && code < 0x80 => out.push_str(&format!("\\x{code:02x}")),
            _ if character.is_control() => out.push_str(&format!("\\u{{{code:04x}}}")),
            _ => out.push(character),
        }
    }
    Cow::Owned(out)
}

/// A log line from `source` at `time`, colored to `depth`, its message after
/// a source padded so messages line up.
pub fn line(level: Level, source: &str, message: &str, time: &str, depth: Depth) -> String {
    let source = clean(source);
    let pad = " ".repeat(SOURCE_WIDTH.saturating_sub(source.chars().count()));
    format!(
        "{} [{}] [{}] {pad}{}",
        TIME.paint(&format!("[{time}]"), depth),
        level.color().paint(&format!("{:<5}", level.word()), depth),
        SOURCE.paint(&source, depth),
        clean(message),
    )
}

/// The level, the source and the message of a line that [`line`] made, at any
/// depth; none of any other text.
pub fn parts(text: &str) -> Option<(Level, &str, &str)> {
    const STAMP: &[u8] = b"0000-00-00 00:00:00 ";
    let (time, rest) = part(text, " [")?;
    let time = time.strip_prefix('[')?.strip_suffix(']')?.as_bytes();
    let stamped = time.len() > STAMP.len()
        && time.iter().zip(STAMP).all(|(&byte, &shape)| match shape {
            b'0' => byte.is_ascii_digit(),
            shape => byte == shape,
        });
    if !stamped {
        return None;
    }
    let (word, rest) = part(rest, "] [")?;
    let level = [Level::Info, Level::Warn, Level::Error]
        .into_iter()
        .find(|level| level.word() == word.trim_end())?;
    let (source, rest) = part(rest, "] ")?;
    let pad = " ".repeat(SOURCE_WIDTH.saturating_sub(source.chars().count()));
    let message = rest.strip_prefix(pad.as_str())?;
    Some((level, source, message))
}

/// The text ahead of `end`, without the codes that color it, and the text
/// after `end`.
fn part<'text>(text: &'text str, end: &str) -> Option<(&'text str, &'text str)> {
    match text.strip_prefix("\x1b[") {
        None => text.split_once(end),
        Some(colored) => {
            let (_, colored) = colored.split_once('m')?;
            let (inside, rest) = colored.split_once("\x1b[0m")?;
            Some((inside, rest.strip_prefix(end)?))
        }
    }
}

/// `seconds` as a line shows it, local to `zone`: `2026-12-07 19:14:02 EST`.
pub fn stamp(seconds: u64, zone: &TimeZone) -> String {
    let local = i64::try_from(seconds)
        .map_err(|error| error.to_string())
        .and_then(|unix| {
            DateTime::from_timespec(unix, 0, zone.as_ref()).map_err(|error| error.to_string())
        });
    match local {
        Ok(time) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {}",
            time.year(),
            time.month(),
            time.month_day(),
            time.hour(),
            time.minute(),
            time.second(),
            zone_name(time.local_time_type())
        ),
        Err(error) => format!(
            "{}, not as local time: {error}",
            crate::clock::rfc3339(seconds)
        ),
    }
}

/// The zone's abbreviation, such as EST; for a zone without one, UTC and its
/// offset, such as UTC+05:30, or UTC alone.
fn zone_name(local: &LocalTimeType) -> String {
    let named = local.time_zone_designation();
    if !named.is_empty() {
        return named.to_owned();
    }
    let offset = local.ut_offset();
    if offset == 0 {
        return "UTC".to_owned();
    }
    let sign = match offset < 0 {
        true => '-',
        false => '+',
    };
    let minutes = offset.unsigned_abs() / 60;
    format!("UTC{sign}{:02}:{:02}", minutes / 60, minutes % 60)
}

/// What every line of this process takes: each stream's depth, the time
/// zone, and why a setting could not be followed.
struct Console {
    out: Depth,
    err: Depth,
    zone: TimeZone,
    problems: Vec<String>,
}

impl Console {
    fn now(&self) -> String {
        match crate::clock::now() {
            Ok(seconds) => stamp(seconds, &self.zone),
            Err(error) => format!("time unknown: {error}"),
        }
    }
}

fn console() -> &'static Console {
    static CONSOLE: OnceLock<Console> = OnceLock::new();
    CONSOLE.get_or_init(|| {
        let var =
            |name: &str| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned());
        let mut problems = Vec::new();
        let mut depth = |terminal: bool| match Depth::of(&var, terminal) {
            Ok(depth) => depth,
            Err(problem) => {
                if !problems.contains(&problem) {
                    problems.push(problem);
                }
                Depth::Plain
            }
        };
        let out = depth(std::io::stdout().is_terminal());
        let err = depth(std::io::stderr().is_terminal());
        let zone = match crate::quota::server_zone(var("TZ").as_deref()) {
            Ok(zone) => zone,
            Err(problem) => {
                problems.push(format!("{problem}; the log shows UTC"));
                TimeZone::utc()
            }
        };
        Console {
            out,
            err,
            zone,
            problems,
        }
    })
}

/// Writes an INFO line from `source` to standard output.
pub fn info(source: &str, message: &str) -> Result<(), String> {
    let console = console();
    let text = line(Level::Info, source, message, &console.now(), console.out);
    writeln!(std::io::stdout(), "{text}")
        .map_err(|error| format!("standard output could not be written: {error}"))
}

/// Writes a WARN line from `source` to standard error, as eprintln! does.
pub fn warn(source: &str, message: &str) {
    let console = console();
    eprintln!(
        "{}",
        line(Level::Warn, source, message, &console.now(), console.err)
    );
}

/// Writes an ERROR line from `source` to standard error, as eprintln! does.
pub fn error(source: &str, message: &str) {
    let console = console();
    eprintln!(
        "{}",
        line(Level::Error, source, message, &console.now(), console.err)
    );
}

/// Writes an INFO line from `source` to standard error, as eprintln! does,
/// for a process whose milestones went there.
pub fn note(source: &str, message: &str) {
    let console = console();
    eprintln!(
        "{}",
        line(Level::Info, source, message, &console.now(), console.err)
    );
}

/// Writes an INFO line from `$source` to standard error, its message made
/// as format! makes one.
#[cfg(unix)]
macro_rules! log_note {
    ($source:expr, $($message:tt)+) => {
        $crate::console::note($source, &format!($($message)+))
    };
}

/// Writes a WARN line from `$source` to standard error, its message made
/// as format! makes one.
macro_rules! log_warn {
    ($source:expr, $($message:tt)+) => {
        $crate::console::warn($source, &format!($($message)+))
    };
}

/// Writes an ERROR line from `$source` to standard error, its message made
/// as format! makes one.
macro_rules! log_error {
    ($source:expr, $($message:tt)+) => {
        $crate::console::error($source, &format!($($message)+))
    };
}

#[cfg(unix)]
pub(crate) use log_note;
pub(crate) use {log_error, log_warn};

/// A line from `source` colored for standard error, for a writer that
/// writes it there itself, as the relay of ocserv's log does.
pub fn stderr_line(level: Level, source: &str, message: &str) -> String {
    let console = console();
    line(level, source, message, &console.now(), console.err)
}

/// A line from `source` colored for standard output, for a writer that
/// writes it there itself, as the IDS's alert log does.
pub fn stdout_line(level: Level, source: &str, message: &str) -> String {
    let console = console();
    line(level, source, message, &console.now(), console.out)
}

/// Writes the line given to `ocpanel log`: INFO to standard output, WARN and
/// ERROR to standard error.
pub fn log(level: Level, source: &str, message: &str) -> Result<(), String> {
    match level {
        Level::Info => info(source, message),
        Level::Warn => {
            warn(source, message);
            Ok(())
        }
        Level::Error => {
            error(source, message);
            Ok(())
        }
    }
}

/// How long a [`Seldom`] writes nothing after a line.
#[cfg(any(target_os = "linux", test))]
const SELDOM: Duration = Duration::from_secs(60);

/// Has a failure that can come many times a second written once a minute.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Default)]
pub struct Seldom {
    written: Option<Instant>,
    /// How many came since then.
    since: u64,
}

#[cfg(any(target_os = "linux", test))]
impl Seldom {
    /// The line to write for `message` at `now`, with the number of those
    /// that came since the last line; none less than a minute after it.
    pub fn line(&mut self, message: &str, now: Instant) -> Option<String> {
        let early = |at: Instant| now.saturating_duration_since(at) < SELDOM;
        if self.written.is_some_and(early) {
            self.since += 1;
            return None;
        }
        self.written = Some(now);
        Some(match std::mem::take(&mut self.since) {
            0 => message.to_owned(),
            since => format!("{message} (and {since} more in between)"),
        })
    }
}

/// The banner: the logo, and beside it the name and version, the tagline,
/// the company and the author, colored to `depth`.
pub fn banner(version: &str, depth: Depth) -> String {
    let text = [
        format!("{} {}", NAME.paint("ocpanel", depth), dim(version, depth)),
        dim(TAGLINE[0], depth),
        dim(TAGLINE[1], depth),
        String::new(),
        COMPANY.to_owned(),
        AUTHOR.to_owned(),
    ];
    let art: Vec<&str> = LOGO.lines().collect();
    let keys: Vec<&str> = LOGO_COLORS.lines().collect();
    let width = art
        .iter()
        .map(|row| row.chars().count())
        .fold(0, usize::max);
    let top = art.len().saturating_sub(text.len()) / 2;
    let mut out = String::new();
    for (row, glyphs) in art.iter().enumerate() {
        let colors: Vec<char> = match keys.get(row) {
            Some(keys) => keys.chars().collect(),
            None => Vec::new(),
        };
        let mut run = String::new();
        let mut run_color = None;
        let mut cells = 0;
        for (column, glyph) in glyphs.chars().enumerate() {
            let color = match colors.get(column) {
                Some(&key) if glyph != ' ' => logo_color(key),
                Some(_) | None => None,
            };
            if color != run_color {
                out.push_str(&painted(&run, run_color, depth));
                run.clear();
                run_color = color;
            }
            run.push(glyph);
            cells += 1;
        }
        out.push_str(&painted(&run, run_color, depth));
        if let Some(beside) = row.checked_sub(top).and_then(|index| text.get(index))
            && !beside.is_empty()
        {
            out.push_str(&" ".repeat(width.saturating_sub(cells) + 4));
            out.push_str(beside);
        }
        out.push('\n');
    }
    out
}

fn painted(text: &str, color: Option<Color>, depth: Depth) -> String {
    match color {
        Some(color) => color.paint(text, depth),
        None => text.to_owned(),
    }
}

/// Writes the banner to standard output, then a WARN line for each setting
/// the log could not follow.
pub fn print_banner(version: &str) -> Result<(), String> {
    let console = console();
    write!(std::io::stdout(), "{}", banner(version, console.out))
        .map_err(|error| format!("standard output could not be written: {error}"))?;
    for problem in &console.problems {
        warn("ocpanel", problem);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    fn depth(pairs: &[(&str, &str)], terminal: bool) -> Result<Depth, String> {
        Depth::of(&env(pairs), terminal)
    }

    #[test]
    fn a_line_is_read_back_at_every_depth_and_other_text_is_not() {
        for depth in [Depth::Plain, Depth::Basic, Depth::Palette, Depth::True] {
            for (level, source, message) in [
                (Level::Info, "session", "user jo [staff] connected] [twice"),
                (Level::Warn, "entrypoint", ""),
                (Level::Error, "a-longer-source", "  two spaces first"),
            ] {
                for time in ["2026-12-07 19:14:02 EST", "2026-12-07 19:14:02 UTC+05:30"] {
                    let text = line(level, source, message, time, depth);
                    assert_eq!(parts(&text), Some((level, source, message)), "{text:?}");
                }
            }
        }
        for text in [
            "",
            "main: initialized OpenConnect VPN Server",
            "[2026-12-07 19:14:02 EST] [NOTE ] [session]    a level that is none",
            "[2026-12-07 19:14:02 EST] [INFO ] [session] no padding",
            "[a day] [INFO ] [session]    no time",
            "[2026-12-07 19:14:02 EST] [INFO ]",
            "\x1b[31m[2026-12-07 19:14:02 EST] [INFO ] [session]    a color without an end",
        ] {
            assert_eq!(parts(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_child_gets_the_variables_that_determine_its_lines_and_no_other() {
        let pairs = [
            ("PANEL_SMTP_PASSWORD", "secret"),
            ("TZ", "Europe/Berlin"),
            ("CI", "true"),
            ("LOG_COLOR", "always"),
        ];
        let given = environment_in(&|name| env(&pairs)(name).map(OsString::from));
        assert_eq!(
            given,
            [
                ("LOG_COLOR", OsString::from("always")),
                ("TZ", OsString::from("Europe/Berlin")),
                ("CI", OsString::from("true")),
            ]
        );
    }

    #[test]
    fn ci_and_no_color_turn_color_off_whatever_else_is_set() {
        for pairs in [
            &[("NO_COLOR", "1"), ("LOG_COLOR", "always")][..],
            &[("CI", "true"), ("LOG_COLOR", "truecolor")][..],
            &[("GITHUB_ACTIONS", "true"), ("COLORTERM", "truecolor")][..],
            &[("JENKINS_URL", "https://ci.example/"), ("LOG_COLOR", "16")][..],
        ] {
            assert_eq!(depth(pairs, true), Ok(Depth::Plain), "{pairs:?}");
        }
        assert_eq!(
            depth(&[("CI", "false"), ("LOG_COLOR", "16")], false),
            Ok(Depth::Basic)
        );
        assert_eq!(
            depth(&[("NO_COLOR", ""), ("LOG_COLOR", "256")], false),
            Ok(Depth::Palette)
        );
    }

    #[test]
    fn auto_colors_a_terminal_alone_to_what_it_says_it_shows() {
        assert_eq!(depth(&[], false), Ok(Depth::Plain));
        assert_eq!(
            depth(
                &[("TERM", "xterm-256color"), ("COLORTERM", "truecolor")],
                false
            ),
            Ok(Depth::Plain)
        );
        assert_eq!(depth(&[("TERM", "xterm")], true), Ok(Depth::Basic));
        assert_eq!(
            depth(&[("TERM", "xterm-256color")], true),
            Ok(Depth::Palette)
        );
        assert_eq!(
            depth(
                &[("TERM", "xterm-256color"), ("COLORTERM", "truecolor")],
                true
            ),
            Ok(Depth::True)
        );
        assert_eq!(depth(&[("TERM", "xterm-direct")], true), Ok(Depth::True));
        assert_eq!(depth(&[("TERM", "dumb")], true), Ok(Depth::Plain));
        assert_eq!(
            depth(&[("LOG_COLOR", " Auto "), ("TERM", "xterm")], true),
            Ok(Depth::Basic)
        );
    }

    #[test]
    fn always_colors_any_output_and_a_depth_can_be_named() {
        assert_eq!(depth(&[("LOG_COLOR", "always")], false), Ok(Depth::True));
        assert_eq!(
            depth(
                &[("LOG_COLOR", "always"), ("TERM", "xterm-256color")],
                false
            ),
            Ok(Depth::Palette)
        );
        assert_eq!(
            depth(&[("LOG_COLOR", "never"), ("COLORTERM", "truecolor")], true),
            Ok(Depth::Plain)
        );
        assert_eq!(depth(&[("LOG_COLOR", "truecolor")], false), Ok(Depth::True));
        assert_eq!(depth(&[("LOG_COLOR", " 256 ")], false), Ok(Depth::Palette));
        assert_eq!(depth(&[("LOG_COLOR", "16")], false), Ok(Depth::Basic));
        assert!(
            depth(&[("LOG_COLOR", "rainbow")], true)
                .is_err_and(|problem| problem.contains("'rainbow'"))
        );
    }

    #[test]
    fn a_plain_line_has_no_escape_code_and_its_message_lines_up() {
        assert_eq!(
            line(
                Level::Info,
                "panel",
                "serving https on port 8443",
                "2026-12-07 19:14:02 EST",
                Depth::Plain
            ),
            "[2026-12-07 19:14:02 EST] [INFO ] [panel]      serving https on port 8443"
        );
        assert_eq!(
            line(
                Level::Error,
                "entrypoint",
                "stopped",
                "2026-12-07 19:14:02 EST",
                Depth::Plain
            ),
            "[2026-12-07 19:14:02 EST] [ERROR] [entrypoint] stopped"
        );
    }

    #[test]
    fn each_depth_writes_its_own_codes() {
        let at = |depth| line(Level::Warn, "ocserv", "m", "t", depth);
        assert_eq!(
            at(Depth::True),
            "\x1b[38;2;139;147;158m[t]\x1b[0m [\x1b[1;38;2;229;192;123mWARN \x1b[0m] \
             [\x1b[38;2;97;175;239mocserv\x1b[0m]     m"
        );
        assert_eq!(
            at(Depth::Palette),
            "\x1b[38;5;246m[t]\x1b[0m [\x1b[1;38;5;180mWARN \x1b[0m] \
             [\x1b[38;5;75mocserv\x1b[0m]     m"
        );
        assert_eq!(
            at(Depth::Basic),
            "\x1b[90m[t]\x1b[0m [\x1b[1;33mWARN \x1b[0m] [\x1b[94mocserv\x1b[0m]     m"
        );
    }

    #[test]
    fn a_message_cannot_contain_escape_codes_or_line_breaks() {
        let text = line(
            Level::Warn,
            "ocserv",
            "failed authentication for '\x1b[2Jx\ny\u{9b}'\tend",
            "t",
            Depth::Plain,
        );
        assert_eq!(
            text,
            "[t] [WARN ] [ocserv]     failed authentication for '\\x1b[2Jx\\x0ay\\u{009b}'\tend"
        );
    }

    /// The index of the xterm 256-color palette's color nearest `rgb`, from
    /// its 6 by 6 by 6 cube and its 24 greys; the lower index of a tie.
    fn nearest_palette((red, green, blue): (u8, u8, u8)) -> u8 {
        const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
        let gap = |a: u8, b: u8| (i32::from(a) - i32::from(b)).pow(2);
        let mut best = (16, i32::MAX);
        for index in 16..=255u8 {
            let (r, g, b) = match index < 232 {
                true => {
                    let n = usize::from(index - 16);
                    (LEVELS[n / 36], LEVELS[n / 6 % 6], LEVELS[n % 6])
                }
                false => {
                    let grey = 8 + 10 * (index - 232);
                    (grey, grey, grey)
                }
            };
            let distance = gap(r, red) + gap(g, green) + gap(b, blue);
            if distance < best.1 {
                best = (index, distance);
            }
        }
        best.0
    }

    #[test]
    fn the_nearest_palette_color_is_a_cube_color_or_a_grey() {
        assert_eq!(nearest_palette((0, 0, 0)), 16);
        assert_eq!(nearest_palette((255, 0, 0)), 196);
        assert_eq!(nearest_palette((255, 255, 255)), 231);
        assert_eq!(nearest_palette((128, 128, 128)), 244);
    }

    #[test]
    fn each_color_takes_its_nearest_palette_color_but_the_shields_left_half() {
        for color in [TIME, SOURCE, INFO, WARN, ERROR, SHIELD_RIGHT, SHACKLE, BODY] {
            assert_eq!(color.palette, nearest_palette(color.rgb), "{color:?}");
        }
        assert_eq!(nearest_palette(SHIELD_LEFT.rgb), SHIELD_RIGHT.palette);
        assert_ne!(SHIELD_LEFT.palette, SHIELD_RIGHT.palette);
        assert_ne!(SHIELD_LEFT.basic, SHIELD_RIGHT.basic);
    }

    #[test]
    fn stamps_show_local_time_and_the_zone() {
        let eastern = TimeZone::from_posix_tz("EST5EDT,M3.2.0,M11.1.0").unwrap();
        assert_eq!(stamp(1_796_688_842, &eastern), "2026-12-07 19:14:02 EST");
        assert_eq!(
            stamp(1_796_688_842, &TimeZone::utc()),
            "2026-12-08 00:14:02 UTC"
        );
        let india = TimeZone::fixed(19_800).unwrap();
        assert_eq!(
            stamp(1_796_688_842, &india),
            "2026-12-08 05:44:02 UTC+05:30"
        );
    }

    #[test]
    fn the_logo_and_its_colors_have_one_shape() {
        let art: Vec<&str> = LOGO.lines().collect();
        let keys: Vec<&str> = LOGO_COLORS.lines().collect();
        assert_eq!(art.len(), 21);
        assert_eq!(keys.len(), art.len());
        for (glyphs, colors) in art.iter().zip(&keys) {
            let glyphs: Vec<char> = glyphs.chars().collect();
            let colors: Vec<char> = colors.chars().collect();
            assert!(glyphs.len() <= 40, "{glyphs:?}");
            assert_eq!(glyphs.len(), colors.len(), "{glyphs:?}");
            for (glyph, key) in glyphs.iter().zip(&colors) {
                assert_eq!(*glyph == ' ', *key == ' ', "{glyph:?} {key:?}");
                assert!(*key == ' ' || logo_color(*key).is_some(), "{key:?}");
            }
        }
    }

    #[test]
    fn the_banner_sets_the_name_version_company_and_author_beside_the_logo() {
        let plain = banner("1.1.0", Depth::Plain);
        let rows: Vec<&str> = plain.lines().collect();
        assert_eq!(rows.len(), 21);
        assert_eq!(
            rows[7],
            "|@@@@@@@@@@@ @@@        @@@ @@@@@@@@@@@|    ocpanel 1.1.0"
        );
        assert!(rows[8].ends_with("@|    A web admin panel and user portal"));
        assert!(rows[9].ends_with("@|    for an OpenConnect VPN server"));
        assert!(rows[10].ends_with("@'"));
        assert_eq!(
            rows[11],
            " @@@@@@@@@ @@@@@@@'  '@@@@@@@ @@@@@@@@@     Variably Constant"
        );
        assert_eq!(
            rows[12],
            " @@@@@@@@@ @@@@@@@\\  /@@@@@@@ @@@@@@@@@     Mark Newton"
        );
        assert!(rows.iter().all(|row| row.chars().count() <= 78));
        assert!(!plain.contains('\x1b'));
    }

    #[test]
    fn the_colored_banner_paints_each_part_of_the_logo_in_its_color() {
        let colored = banner("1.1.0", Depth::True);
        for code in [
            "\x1b[38;2;224;72;40m",
            "\x1b[38;2;201;60;31m",
            "\x1b[38;2;230;232;236m",
            "\x1b[38;2;244;245;247m",
        ] {
            assert!(colored.contains(code), "{code:?}");
        }
        assert!(colored.contains("\x1b[1;38;2;224;72;40mocpanel\x1b[0m \x1b[2m1.1.0\x1b[0m"));
        let basic = banner("1.1.0", Depth::Basic);
        for code in ["\x1b[91m", "\x1b[31m", "\x1b[37m", "\x1b[97m"] {
            assert!(basic.contains(code), "{code:?}");
        }
    }

    #[test]
    fn a_failure_that_repeats_is_written_once_a_minute_with_the_number() {
        let mut seldom = Seldom::default();
        let start = Instant::now();
        let mut at = |seconds| seldom.line("lost", start + Duration::from_secs(seconds));
        assert_eq!(at(0).as_deref(), Some("lost"));
        assert_eq!(at(0), None);
        assert_eq!(at(59), None);
        assert_eq!(at(60).as_deref(), Some("lost (and 2 more in between)"));
        assert_eq!(at(120).as_deref(), Some("lost"));
    }

    #[test]
    fn levels_are_read_as_the_entrypoint_names_them() {
        assert_eq!(Level::parse("info"), Ok(Level::Info));
        assert_eq!(Level::parse("warn"), Ok(Level::Warn));
        assert_eq!(Level::parse("error"), Ok(Level::Error));
        assert!(Level::parse("INFO").is_err());
    }
}
