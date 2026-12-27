//! The audit log: one JSON line per sign-in, refusal and change, appended to
//! audit.log in the panel's data directory and copied to the container log,
//! a refusal as a WARN line. Of refused sign-ins that come faster than
//! [`crate::refusals`] allows, one line gives the number.
//!
//! A line is synced to disk before the request it records gets its reply, and a
//! line that cannot be written fails that request.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;

use memchr::memmem::Finder;
use serde::{Deserialize, Serialize};

use crate::outbox::{Event, Outbox};
use crate::refusals::{self, Refusals};
use crate::siem::{Item, Queue};
use crate::{blocklist, clock, files};

/// Whether an audited request was allowed or denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Allowed,
    Denied,
}

/// One line of the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// RFC 3339 UTC.
    pub time: String,
    /// The admin who acted, or the name someone tried to sign in as.
    pub actor: String,
    /// The address the request came from.
    pub from: String,
    /// What was attempted, as `area.verb`.
    pub action: String,
    pub result: Outcome,
    /// What it applied to and how it went, in words, on one or more lines.
    pub detail: String,
    /// The server of a cluster that recorded it; left out of the line
    /// outside a cluster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

/// A page of the audit log, newest first, and the byte position in the file
/// to request the next older page with, if there is one.
pub type Page = (Vec<Record>, Option<u64>);

/// Which lines of the audit log a page shows: those whose actor, address,
/// action or detail contains `text`, whatever its case, that `pattern`
/// matches, by `actor`, of `action`, with `result`, recorded on UTC days
/// `from` through `to`, each YYYY-MM-DD. An empty filter matches every line.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub text: String,
    /// A TREX pattern, read over each line as JSON; empty for none. Only a
    /// [`Search`] reads it, so a filter with one is never matched otherwise.
    #[serde(default)]
    pub pattern: String,
    pub actor: Option<String>,
    pub action: Option<String>,
    pub result: Option<Outcome>,
    pub from: Option<String>,
    pub to: Option<String>,
}

impl Filter {
    pub fn matches(&self, record: &Record) -> bool {
        self.matches_line(&Fields {
            time: Cow::Borrowed(&record.time),
            actor: Cow::Borrowed(&record.actor),
            from: Cow::Borrowed(&record.from),
            action: Cow::Borrowed(&record.action),
            result: record.result,
            detail: Cow::Borrowed(&record.detail),
        })
    }

    /// Whether the filter has a pattern, which only a [`Search`] reads.
    pub fn has_pattern(&self) -> bool {
        !self.pattern.trim().is_empty()
    }

    /// Whether the filter matches every line.
    fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
            && !self.has_pattern()
            && self.actor.is_none()
            && self.action.is_none()
            && self.result.is_none()
            && self.from.is_none()
            && self.to.is_none()
    }

    fn matches_line(&self, record: &Fields<'_>) -> bool {
        let text = self.text.trim().to_lowercase();
        let day = record.time.get(..10);
        (text.is_empty()
            || [&record.actor, &record.from, &record.action, &record.detail]
                .iter()
                .any(|field| field.to_lowercase().contains(&text)))
            && self
                .actor
                .as_ref()
                .is_none_or(|actor| *actor == record.actor)
            && self
                .action
                .as_ref()
                .is_none_or(|action| *action == record.action)
            && self.result.is_none_or(|result| result == record.result)
            && self
                .from
                .as_deref()
                .is_none_or(|from| day.is_some_and(|day| day >= from))
            && self
                .to
                .as_deref()
                .is_none_or(|to| day.is_some_and(|day| day <= to))
    }
}

/// The whole log as a filter sees it: how many lines it matches, and every
/// actor and action the log names, sorted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Survey {
    pub matching: usize,
    pub actors: Vec<String>,
    pub actions: Vec<String>,
}

/// The open audit log. In a cluster each line names the server that
/// recorded it, and a replica forwards its lines to the primary through its
/// outbox, so the one log every server shares contains them all.
pub struct Audit {
    file: File,
    path: PathBuf,
    /// This server's name in a cluster.
    server: Option<String>,
    /// The outbox a replica's lines go to instead of the file.
    outbox: Option<Outbox>,
    /// Where appended lines also go for log streaming.
    feed: Feed,
    /// The lines this server records that alert channels take as events.
    raised: Raised,
    /// What the file names.
    known: Known,
    /// The refused sign-ins, of which a flood does not get a line each.
    refusals: Refusals,
}

/// What the file names, kept current as lines are appended: how many lines
/// it has, every actor and action, sorted, and why a line or the file could
/// not be read when it was opened, which a survey reports.
#[derive(Debug, Default)]
struct Known {
    lines: usize,
    actors: BTreeSet<String>,
    actions: BTreeSet<String>,
    problem: Option<String>,
}

/// The names a line gives, borrowed from it where they need no unescaping.
#[derive(Deserialize)]
struct Names<'a> {
    #[serde(borrow)]
    actor: Cow<'a, str>,
    #[serde(borrow)]
    action: Cow<'a, str>,
}

impl Known {
    /// What the file at `path` names; nothing when there is no file.
    fn read(path: &Path) -> Known {
        let mut known = Known::default();
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return known,
            Err(error) => {
                known.problem = Some(format!("{}: {error}", path.display()));
                return known;
            }
        };
        for line in lines_of(&bytes) {
            match serde_json::from_slice::<Names>(line) {
                Ok(names) => known.take(&names.actor, &names.action),
                Err(error) => {
                    if known.problem.is_none() {
                        known.problem = Some(format!("an audit line could not be read: {error}"));
                    }
                }
            }
        }
        known
    }

    fn take(&mut self, actor: &str, action: &str) {
        self.lines += 1;
        if !self.actors.contains(actor) {
            self.actors.insert(actor.to_owned());
        }
        if !self.actions.contains(action) {
            self.actions.insert(action.to_owned());
        }
    }
}

/// The lines of `bytes` that have more than white space.
fn lines_of(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes
        .split(|byte| *byte == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty())
}

/// A line as a filter reads it, borrowed from the line where it needs no
/// unescaping; the server is left out.
#[derive(Deserialize)]
struct Fields<'a> {
    #[serde(borrow)]
    time: Cow<'a, str>,
    #[serde(borrow)]
    actor: Cow<'a, str>,
    #[serde(borrow)]
    from: Cow<'a, str>,
    #[serde(borrow)]
    action: Cow<'a, str>,
    result: Outcome,
    #[serde(borrow)]
    detail: Cow<'a, str>,
}

/// What a filter requires of a line's bytes, checked before the line is parsed.
/// It never turns away a line the filter matches: ocpanel writes compact
/// JSON with time first and escapes only quotes, backslashes and control
/// characters, so a value without them appears in the line as it is, and in
/// a line of ASCII alone lowercasing the line lowercases every field as
/// to_lowercase does.
struct Scan {
    actor: Option<Finder<'static>>,
    action: Option<Finder<'static>>,
    result: Option<Finder<'static>>,
    from: Option<String>,
    to: Option<String>,
    /// The text, lowercased, when it is ASCII without a character JSON
    /// escapes.
    text: Option<Finder<'static>>,
}

impl Scan {
    fn of(filter: &Filter) -> Result<Scan, String> {
        let field =
            |key: &str, value: &Option<String>| -> Result<Option<Finder<'static>>, String> {
                match value {
                    None => Ok(None),
                    Some(value) => {
                        let quoted = serde_json::to_string(value)
                            .map_err(|error| format!("the filter could not be encoded: {error}"))?;
                        let needle = format!("\"{key}\":{quoted}");
                        Ok(Some(Finder::new(needle.as_bytes()).into_owned()))
                    }
                }
            };
        let result = filter.result.map(|result| {
            let word = match result {
                Outcome::Allowed => "allowed",
                Outcome::Denied => "denied",
            };
            Finder::new(format!("\"result\":\"{word}\"").as_bytes()).into_owned()
        });
        let text = filter.text.trim().to_lowercase();
        let plain = !text.is_empty()
            && text.bytes().all(|byte| {
                byte.is_ascii() && !byte.is_ascii_control() && byte != b'"' && byte != b'\\'
            });
        Ok(Scan {
            actor: field("actor", &filter.actor)?,
            action: field("action", &filter.action)?,
            result,
            from: filter.from.clone(),
            to: filter.to.clone(),
            text: match plain {
                true => Some(Finder::new(text.as_bytes()).into_owned()),
                false => None,
            },
        })
    }

    /// Whether `line` may be one the filter matches; `lowered` is room for
    /// its lowercased copy.
    fn admits(&self, line: &[u8], lowered: &mut Vec<u8>) -> bool {
        let has = |finder: &Option<Finder<'static>>| {
            finder
                .as_ref()
                .is_none_or(|finder| finder.find(line).is_some())
        };
        if !(has(&self.actor) && has(&self.action) && has(&self.result)) {
            return false;
        }
        if let Some(day) = line
            .strip_prefix(b"{\"time\":\"")
            .and_then(|rest| rest.get(..10))
        {
            let early = self
                .from
                .as_deref()
                .is_some_and(|from| day < from.as_bytes());
            let late = self.to.as_deref().is_some_and(|to| day > to.as_bytes());
            if early || late {
                return false;
            }
        }
        match &self.text {
            Some(text) if line.is_ascii() => {
                lowered.clear();
                lowered.extend(line.iter().map(u8::to_ascii_lowercase));
                text.find(lowered.as_slice()).is_some()
            }
            Some(_not_ascii) => true,
            None => true,
        }
    }
}

/// The actions some alert channel takes as events, the lines of them this
/// server recorded that wait for the alert sender, and the sender to wake.
#[derive(Default)]
struct Raised {
    wanted: BTreeSet<String>,
    lines: Vec<Record>,
    wake: Option<Sender<()>>,
}

impl Raised {
    /// Keeps `record` when a channel takes its action, and wakes the sender.
    fn take(&mut self, record: &Record) {
        if !self.wanted.contains(&record.action) {
            return;
        }
        self.lines.push(record.clone());
        if let Some(wake) = &self.wake
            && let Err(error) = wake.send(())
        {
            crate::console::log_warn!("audit", "the alert sender could not be woken: {error}");
        }
    }
}

/// Where appended lines also go: the queues of the log streaming
/// destinations that take the audit log, and the streaming thread to wake.
#[derive(Default)]
struct Feed {
    queues: Vec<Queue>,
    wake: Option<Sender<()>>,
    /// Why the last line could not be queued, until one is.
    failure: Option<String>,
}

impl Feed {
    /// Queues `record` for each destination and wakes the streaming thread.
    /// A line that cannot be queued is still in the audit log; the failure
    /// waits for the Log streaming page and the dashboard.
    fn take(&mut self, record: &Record) {
        if self.queues.is_empty() {
            return;
        }
        let item = match Item::audit(record) {
            Ok(item) => item,
            Err(error) => {
                self.failure = Some(error);
                return;
            }
        };
        let mut failure = None;
        for queue in &self.queues {
            if let Err(error) = queue.push(std::slice::from_ref(&item)) {
                failure = Some(error);
            }
        }
        self.failure = failure;
        if let Some(wake) = &self.wake
            && let Err(error) = wake.send(())
        {
            crate::console::log_warn!("audit", "log streaming: {error}");
        }
    }
}

impl Audit {
    /// Opens `path` for appending, creating it readable by root only, and
    /// reads what it names.
    pub fn open(path: &Path) -> Result<Audit, String> {
        Ok(Audit {
            file: files::open_private_append(path)?,
            path: path.to_owned(),
            server: None,
            outbox: None,
            feed: Feed::default(),
            raised: Raised::default(),
            known: Known::read(path),
            refusals: Refusals::new(),
        })
    }

    /// Queues every line appended from now on for `queues`, waking `wake`.
    pub fn feed(&mut self, queues: Vec<Queue>, wake: Option<Sender<()>>) {
        self.feed.queues = queues;
        self.feed.wake = wake;
    }

    /// Keeps each line of an action in `wanted` that this server records
    /// from now on for alert channels, waking `wake` for it; kept lines of
    /// other actions are let go.
    pub fn want(&mut self, wanted: BTreeSet<String>, wake: Option<Sender<()>>) {
        self.raised
            .lines
            .retain(|record| wanted.contains(&record.action));
        self.raised.wanted = wanted;
        self.raised.wake = wake;
    }

    /// The lines kept for alert channels since the last call, oldest first.
    pub fn take_raised(&mut self) -> Vec<Record> {
        std::mem::take(&mut self.raised.lines)
    }

    /// Why the last appended line could not be queued for log streaming.
    pub fn feed_failure(&self) -> Option<&str> {
        self.feed.failure.as_deref()
    }

    /// Every line of the file, oldest first, read as the iterator goes.
    pub fn lines(&self) -> Result<impl Iterator<Item = Result<Record, String>> + use<>, String> {
        let file =
            File::open(&self.path).map_err(|error| format!("{}: {error}", self.path.display()))?;
        Ok(BufReader::new(file).lines().filter_map(|line| match line {
            Ok(line) if line.trim().is_empty() => None,
            Ok(line) => Some(
                serde_json::from_str(line.trim_end_matches('\r'))
                    .map_err(|error| format!("an audit line could not be read: {error}")),
            ),
            Err(error) => Some(Err(format!("the audit log could not be read: {error}"))),
        }))
    }

    /// Names this server in every line from now on, as a member of a
    /// cluster.
    pub fn name_server(&mut self, name: &str) {
        self.server = Some(name.to_owned());
    }

    /// Sends this server's lines to `outbox` from now on, as a replica does.
    pub fn forward_to(&mut self, outbox: Outbox) {
        self.outbox = Some(outbox);
    }

    /// Stops forwarding, as a replica promoted to primary does, and gives
    /// the outbox back.
    pub fn stop_forwarding(&mut self) -> Option<Outbox> {
        self.outbox.take()
    }

    pub fn outbox(&self) -> Option<&Outbox> {
        self.outbox.as_ref()
    }

    pub fn outbox_mut(&mut self) -> Option<&mut Outbox> {
        self.outbox.as_mut()
    }

    /// Opens the file again, after the primary's copy replaced it, and reads
    /// what it names.
    pub fn reopen(&mut self) -> Result<(), String> {
        self.file = files::open_private_append(&self.path)?;
        self.known = Known::read(&self.path);
        Ok(())
    }

    /// The lines this server recorded that its primary has not taken yet,
    /// oldest first.
    fn waiting(&self) -> Vec<Record> {
        match &self.outbox {
            None => Vec::new(),
            Some(outbox) => outbox
                .pending()
                .iter()
                .filter_map(|entry| match &entry.event {
                    Event::Audit { record } => Some(record.clone()),
                    Event::SignedIn { .. }
                    | Event::Mistake { .. }
                    | Event::Sighting { .. }
                    | Event::Ban { .. }
                    | Event::Usage { .. }
                    | Event::PortalPasskey { .. }
                    | Event::Live { .. }
                    | Event::Guard { .. }
                    | Event::Locked { .. } => None,
                })
                .collect(),
        }
    }

    /// Up to `count` lines and `budget` bytes of them, newest first, from
    /// the lines wholly before byte `before` of the file, or from the newest
    /// when it is none; a line `before` falls inside is left out. The newest
    /// of them comes back whatever its size, so paging always moves. The file
    /// is read backward from `before`, only as far as the page needs. A
    /// filter with a pattern is refused, since only a [`Search`] reads one.
    pub fn page(
        &self,
        before: Option<u64>,
        count: usize,
        budget: usize,
        filter: &Filter,
    ) -> Result<Page, String> {
        self.page_in_blocks(before, count, budget, BLOCK, filter)
    }

    /// `page`, reading `block` bytes at a time, of the lines `filter` matches.
    fn page_in_blocks(
        &self,
        before: Option<u64>,
        count: usize,
        budget: usize,
        block: usize,
        filter: &Filter,
    ) -> Result<Page, String> {
        if filter.has_pattern() {
            return Err(PATTERN_UNREAD.to_owned());
        }
        let reach = Reach {
            end: None,
            before,
            count,
            budget,
            block,
        };
        let (records, older) = read_page(&self.path, &reach, filter, None)?;
        if before.is_some() {
            return Ok((records, older));
        }
        let waiting: Vec<Record> = self
            .waiting()
            .into_iter()
            .filter(|record| filter.matches(record))
            .collect();
        Ok((with_waiting(waiting, records), older))
    }

    /// The log as `filter` sees it: the lines it matches, counted, and every
    /// actor and action the log names, the lines waiting for the primary
    /// included. A filter with a pattern is refused, since only a [`Search`]
    /// reads one.
    pub fn survey(&self, filter: &Filter) -> Result<Survey, String> {
        if let Some(problem) = &self.known.problem {
            return Err(problem.clone());
        }
        if filter.has_pattern() {
            return Err(PATTERN_UNREAD.to_owned());
        }
        let in_file = match filter.is_empty() {
            true => self.known.lines,
            false => count_lines(&self.path, None, filter, None)?,
        };
        let waiting_matched = self
            .waiting()
            .iter()
            .filter(|record| filter.matches(record))
            .count();
        self.survey_of(in_file + waiting_matched)
    }

    /// The survey of `matching` lines: that count, and every actor and
    /// action the log names, the lines waiting for the primary included.
    pub fn survey_of(&self, matching: usize) -> Result<Survey, String> {
        if let Some(problem) = &self.known.problem {
            return Err(problem.clone());
        }
        let mut actors = self.known.actors.clone();
        let mut actions = self.known.actions.clone();
        for record in self.waiting() {
            actors.insert(record.actor);
            actions.insert(record.action);
        }
        Ok(Survey {
            matching,
            actors: actors.into_iter().collect(),
            actions: actions.into_iter().collect(),
        })
    }

    /// A search of the log as it is now for `filter`, which has a pattern:
    /// the page from `before` of up to `count` lines and `budget` bytes,
    /// and with `survey` the count of every line it matches.
    pub fn search(
        &self,
        before: Option<u64>,
        count: usize,
        budget: usize,
        filter: &Filter,
        survey: bool,
    ) -> Result<Search, String> {
        let end = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(format!("{}: {error}", self.path.display())),
        };
        Ok(Search {
            path: self.path.clone(),
            end,
            reach: Reach {
                end: Some(end),
                before,
                count,
                budget,
                block: BLOCK,
            },
            filter: filter.clone(),
            survey,
            waiting: self.waiting(),
        })
    }

    /// Records one line. A refused sign-in in a flood of them is counted in
    /// its place.
    pub fn record(
        &mut self,
        now: u64,
        actor: &str,
        from: &str,
        action: &str,
        result: Outcome,
        detail: &str,
    ) -> Result<(), String> {
        if result == Outcome::Denied && refusals::is_sign_in(action) {
            self.count_refusals(false, now)?;
            if !self.refusals.admits(action, actor, from, now) {
                return Ok(());
            }
        }
        self.write(now, actor, from, action, result, detail)
    }

    /// Records the number of the refused sign-ins that have no line of their
    /// own, once that line can be written; when the helper `stops`, at once.
    pub fn count_refusals(&mut self, stops: bool, now: u64) -> Result<(), String> {
        let told = match stops {
            true => self.refusals.rest(now),
            false => self.refusals.due(now),
        };
        let Some(told) = told else {
            return Ok(());
        };
        let (actor, denied) = (blocklist::AUTOMATIC, Outcome::Denied);
        self.write(now, actor, "local", refusals::ACTION, denied, &told)
    }

    /// Writes one line: appended, synced to disk and copied to standard
    /// output, or on a replica put in the outbox and copied; then kept for
    /// the alert channels that take its action.
    fn write(
        &mut self,
        now: u64,
        actor: &str,
        from: &str,
        action: &str,
        result: Outcome,
        detail: &str,
    ) -> Result<(), String> {
        let record = Record {
            time: clock::rfc3339(now),
            actor: actor.to_owned(),
            from: from.to_owned(),
            action: action.to_owned(),
            result,
            detail: detail.to_owned(),
            server: self.server.clone(),
        };
        match self.outbox.as_mut() {
            Some(outbox) => {
                outbox.add(Event::Audit {
                    record: record.clone(),
                })?;
                copy_out(record.result, &encode(&record)?)?;
            }
            None => self.append(&record)?,
        }
        self.raised.take(&record);
        Ok(())
    }

    /// Appends `record`, a line this server recorded or one a replica
    /// forwarded, syncs it to disk and copies it to the container log.
    pub fn append(&mut self, record: &Record) -> Result<(), String> {
        let line = encode(record)?;
        self.file
            .write_all(format!("{line}\n").as_bytes())
            .and_then(|()| self.file.sync_data())
            .map_err(|error| format!("the audit log could not be written: {error}"))?;
        self.known.take(&record.actor, &record.action);
        self.feed.take(record);
        copy_out(record.result, &line)
    }
}

fn encode(record: &Record) -> Result<String, String> {
    serde_json::to_string(record)
        .map_err(|error| format!("an audit line could not be encoded: {error}"))
}

/// Copies an audit line to the container log: INFO on standard output for
/// what was allowed, WARN on standard error for what was denied.
fn copy_out(result: Outcome, line: &str) -> Result<(), String> {
    match result {
        Outcome::Allowed => crate::console::info("audit", line)
            .map_err(|error| format!("an audit line could not be copied: {error}")),
        Outcome::Denied => {
            crate::console::warn("audit", line);
            Ok(())
        }
    }
}

/// What a page or a survey gives a filter with a pattern, which only a
/// [`Search`] reads.
const PATTERN_UNREAD: &str = "a filter with a pattern is read only by a search of the audit log";

/// A search of the audit log with a pattern: the page from `before`, and
/// with `survey` the count, of the lines the filter matches, read from the
/// file only as far as it went when the search was asked for. It runs with
/// the helper's service released; a line written meanwhile shows in the next
/// search.
#[derive(Debug, Clone)]
pub struct Search {
    path: PathBuf,
    /// The file's length when the search was asked for.
    end: u64,
    reach: Reach,
    filter: Filter,
    survey: bool,
    /// The lines waiting for the primary then, oldest first.
    waiting: Vec<Record>,
}

/// What a search found: a page and the `before` of the next older one, as
/// [`Page`] has them, and the count of every matching line when the search
/// asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub records: Vec<Record>,
    pub older: Option<u64>,
    pub matching: Option<usize>,
}

impl Search {
    /// Why the filter's pattern cannot be read, if it cannot.
    pub fn check(&self) -> Result<(), String> {
        Typed::new(&self.filter.pattern).map(|_typed| ())
    }

    /// Runs the search: the part done with the service released.
    pub fn run(&self) -> Result<Found, String> {
        let typed = Typed::new(&self.filter.pattern)?;
        let (records, older) = read_page(&self.path, &self.reach, &self.filter, Some(&typed))?;
        let mut waiting = Vec::new();
        for record in &self.waiting {
            if self.filter.matches(record) && typed.matches(encode(record)?.as_bytes())? {
                waiting.push(record.clone());
            }
        }
        let matching = match self.survey {
            true => Some(
                count_lines(&self.path, Some(self.end), &self.filter, Some(&typed))?
                    + waiting.len(),
            ),
            false => None,
        };
        let records = match self.reach.before {
            Some(_older_page) => records,
            None => with_waiting(waiting, records),
        };
        Ok(Found {
            records,
            older,
            matching,
        })
    }
}

/// A TREX pattern a line must match, compiled, and the json cut each line is
/// read through, so that the pattern reads the line's members and the
/// addresses, times and words typed inside its strings.
struct Typed {
    pattern: trex::ast::Pattern,
    cut: trex::lens::Expr,
}

/// A line in the audit log's shape, which a pattern is tried on before a
/// search, so that one the json reading refuses is refused at once.
const PROBE: &[u8] = br#"{"time":"1970-01-01T00:00:00Z","actor":"admin","from":"127.0.0.1","action":"login","result":"allowed","detail":""}"#;

impl Typed {
    /// `source` compiled, or why it cannot be matched against a line.
    fn new(source: &str) -> Result<Typed, String> {
        let leading = source.len() - source.trim_start().len();
        let pattern = trex::parse(source.trim()).map_err(|error| {
            format!(
                "the pattern could not be read at byte {}: {}",
                leading + error.pos,
                error.msg
            )
        })?;
        let cut = trex::lens::parse("json")
            .map_err(|error| format!("the JSON reading could not be made: {error}"))?;
        let typed = Typed { pattern, cut };
        typed.matches(PROBE)?;
        Ok(typed)
    }

    /// Whether `line`, one line of the log, matches.
    fn matches(&self, line: &[u8]) -> Result<bool, String> {
        let reading = trex::lens::read(line, &self.cut)
            .map_err(|error| format!("an audit line could not be read as JSON: {error}"))?;
        trex::engine::scan_reading(&self.pattern, &reading)
            .map(|spans| !spans.is_empty())
            .map_err(|error| format!("the pattern could not be read: {error}"))
    }
}

/// Which lines a page may take: those wholly before byte `before`, or else
/// before `end`, the file's length when that is none too; up to `count` of
/// them and `budget` bytes, the newest whatever its size, read backward
/// `block` bytes at a time.
#[derive(Debug, Clone)]
struct Reach {
    end: Option<u64>,
    before: Option<u64>,
    count: usize,
    budget: usize,
    block: usize,
}

/// The lines of the file at `path` within `reach` that `filter`, and `typed`
/// when given, match, newest first, and the `before` of the next older page.
fn read_page(
    path: &Path,
    reach: &Reach,
    filter: &Filter,
    typed: Option<&Typed>,
) -> Result<Page, String> {
    let failed = |error: std::io::Error| format!("{}: {error}", path.display());
    let file = File::open(path).map_err(failed)?;
    let size = file.metadata().map_err(failed)?.len();
    let limit = reach.end.map_or(size, |end| end.min(size));
    let end = reach.before.map_or(limit, |before| before.min(limit));
    let mut lines = Backward::new(&file, end, reach.block);
    if end < size {
        // The bytes just before `end` belong to a line that ends at or
        // after it.
        lines.previous().map_err(failed)?;
    }
    let scan = Scan::of(filter)?;
    let mut lowered = Vec::new();
    let unreadable = |error: serde_json::Error| format!("an audit line could not be read: {error}");
    let mut records = Vec::new();
    let mut bytes = 0;
    let mut oldest = end;
    let mut older = None;
    while let Some((start, mut line)) = lines.previous().map_err(failed)? {
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() || !scan.admits(&line, &mut lowered) {
            continue;
        }
        let fields: Fields = serde_json::from_slice(&line).map_err(unreadable)?;
        if !filter.matches_line(&fields) {
            continue;
        }
        if let Some(typed) = typed
            && !typed.matches(&line)?
        {
            continue;
        }
        if records.len() == reach.count
            || (!records.is_empty() && bytes + line.len() > reach.budget)
        {
            older = Some(oldest);
            break;
        }
        let record: Record = serde_json::from_slice(&line).map_err(unreadable)?;
        bytes += line.len();
        oldest = start;
        records.push(record);
    }
    Ok((records, older))
}

/// How many lines of the file at `path`, up to byte `end` when given,
/// `filter`, and `typed` when given, match, each turned away by its bytes
/// where it can be and parsed only where it cannot.
fn count_lines(
    path: &Path,
    end: Option<u64>,
    filter: &Filter,
    typed: Option<&Typed>,
) -> Result<usize, String> {
    let bytes = match read_up_to(path, end) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    let scan = Scan::of(filter)?;
    let mut lowered = Vec::new();
    let mut matching = 0;
    for line in lines_of(&bytes) {
        if !scan.admits(line, &mut lowered) {
            continue;
        }
        let fields: Fields = serde_json::from_slice(line)
            .map_err(|error| format!("an audit line could not be read: {error}"))?;
        if !filter.matches_line(&fields) {
            continue;
        }
        if let Some(typed) = typed
            && !typed.matches(line)?
        {
            continue;
        }
        matching += 1;
    }
    Ok(matching)
}

/// The bytes of the file at `path`, only up to byte `end` when given.
fn read_up_to(path: &Path, end: Option<u64>) -> std::io::Result<Vec<u8>> {
    match end {
        None => std::fs::read(path),
        Some(end) => {
            let mut bytes = Vec::new();
            File::open(path)?.take(end).read_to_end(&mut bytes)?;
            Ok(bytes)
        }
    }
}

/// A page from the newest: the lines `waiting` for the primary, given oldest
/// first, newest first ahead of `records`, those read from the file.
fn with_waiting(waiting: Vec<Record>, records: Vec<Record>) -> Vec<Record> {
    let mut page: Vec<Record> = waiting.into_iter().rev().collect();
    page.extend(records);
    page
}

/// How many bytes of the audit log a page reads at a time, going backward.
const BLOCK: usize = 64 << 10;

/// The lines of a file before a byte position, newest first, read backward
/// a block at a time. Lines are split at `\n`, which they do not include.
struct Backward<'a> {
    file: &'a File,
    block: usize,
    /// Where in the file `bytes` starts; nothing before it has been read.
    at: u64,
    /// What has been read and not given out, which ends where the next line
    /// given out ends.
    bytes: Vec<u8>,
    /// How many bytes at the end of `bytes` are known to contain no `\n`.
    searched: usize,
    /// Whether the line the file starts with has been given out.
    done: bool,
}

impl<'a> Backward<'a> {
    fn new(file: &'a File, end: u64, block: usize) -> Backward<'a> {
        Backward {
            file,
            block: block.max(1),
            at: end,
            bytes: Vec::new(),
            searched: 0,
            done: false,
        }
    }

    /// The next older line and the position it starts at, or none once the
    /// line the file starts with has been given out.
    fn previous(&mut self) -> std::io::Result<Option<(u64, Vec<u8>)>> {
        if self.done {
            return Ok(None);
        }
        loop {
            let unsearched = self.bytes.len() - self.searched;
            if let Some(newline) = self.bytes[..unsearched]
                .iter()
                .rposition(|&byte| byte == b'\n')
            {
                let line = self.bytes.split_off(newline + 1);
                self.bytes.truncate(newline);
                self.searched = 0;
                return Ok(Some((self.at + newline as u64 + 1, line)));
            }
            self.searched = self.bytes.len();
            if self.at == 0 {
                self.done = true;
                return Ok(Some((0, std::mem::take(&mut self.bytes))));
            }
            let size = (self.block as u64).min(self.at);
            self.at -= size;
            let mut read = vec![0; size as usize];
            let mut file = self.file;
            file.seek(SeekFrom::Start(self.at))?;
            file.read_exact(&mut read)?;
            read.append(&mut self.bytes);
            self.bytes = read;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    /// Where each line of the file at `path` starts.
    fn line_starts(path: &Path) -> Vec<u64> {
        let text = std::fs::read(path).unwrap();
        let mut starts = vec![0];
        for (at, byte) in text.iter().enumerate() {
            if *byte == b'\n' && at + 1 < text.len() {
                starts.push(at as u64 + 1);
            }
        }
        starts
    }

    /// Every page from the newest back, cut from the whole text at once by
    /// line: the pages the backward reader must give.
    fn pages_of_whole_text(text: &str, count: usize, budget: usize) -> Vec<Vec<Record>> {
        let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
        let mut pages = Vec::new();
        let mut end = lines.len();
        loop {
            let mut start = end;
            let mut bytes = 0;
            while start > 0 && end - start < count {
                let size = lines[start - 1].len();
                if start < end && bytes + size > budget {
                    break;
                }
                bytes += size;
                start -= 1;
            }
            let page = lines[start..end].iter().rev();
            pages.push(
                page.map(|line| serde_json::from_str(line).unwrap())
                    .collect(),
            );
            if start == 0 {
                return pages;
            }
            end = start;
        }
    }

    /// Every page from the newest back, read backward `block` bytes at a time.
    fn pages_read_backward(
        audit: &Audit,
        count: usize,
        budget: usize,
        block: usize,
    ) -> Vec<Vec<Record>> {
        let mut pages = Vec::new();
        let mut before = None;
        loop {
            let (records, older) = audit
                .page_in_blocks(before, count, budget, block, &Filter::default())
                .unwrap();
            pages.push(records);
            match older {
                Some(older) => before = Some(older),
                None => return pages,
            }
        }
    }

    #[test]
    fn pages_match_the_whole_text_at_any_block_size() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        for second in 0..120 {
            let index = usize::try_from(second).unwrap();
            if index == 40 {
                append_raw(&path, "\n");
            }
            if index == 80 {
                let record = Record {
                    time: clock::rfc3339(second),
                    actor: "sam".to_owned(),
                    from: "local".to_owned(),
                    action: "test.crlf".to_owned(),
                    result: Outcome::Denied,
                    detail: "written with a carriage return".to_owned(),
                    server: None,
                };
                append_raw(&path, &format!("{}\r\n", encode(&record).unwrap()));
            }
            let detail = format!(
                "{}{}",
                "é".repeat(index * 7 % 40),
                "x".repeat(index * 131 % 600)
            );
            audit
                .record(
                    second,
                    "alex",
                    "local",
                    "test.step",
                    Outcome::Allowed,
                    &detail,
                )
                .unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for (count, budget) in [
            (1, usize::MAX),
            (3, usize::MAX),
            (100, usize::MAX),
            (100, 1000),
            (5, 300),
        ] {
            let whole = pages_of_whole_text(&text, count, budget);
            assert!(
                whole.len() > 1,
                "one page of {count} lines and {budget} bytes"
            );
            for block in [1, 2, 3, 7, 64, 4096, BLOCK] {
                assert_eq!(
                    pages_read_backward(&audit, count, budget, block),
                    whole,
                    "{count} lines, {budget} bytes, blocks of {block}"
                );
            }
        }
    }

    /// Appends `text` to the file at `path` as it is.
    fn append_raw(path: &Path, text: &str) {
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    #[test]
    fn a_flood_of_refused_sign_ins_has_a_line_each_ten_seconds() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        let now = 1_700_000_000;
        let mut refuse = |action: &str, number: usize, at: u64| {
            for _ in 0..number {
                let denied = Outcome::Denied;
                audit
                    .record(at, "root", "192.0.2.7", action, denied, "no such name")
                    .unwrap();
            }
            std::fs::read_to_string(&path).unwrap().lines().count()
        };
        assert_eq!(refuse("login", 100, now), 100);
        assert_eq!(refuse("portal.login", 5000, now + 1), 100);
        assert_eq!(refuse("vpn.lock", 3, now + 1), 103);
        // The number of the 5,000, which leaves no line for this one.
        assert_eq!(refuse("login", 1, now + 10), 104);

        audit
            .record(now + 11, "alex", "192.0.2.8", "login", Outcome::Allowed, "")
            .unwrap();
        audit.count_refusals(false, now + 12).unwrap();
        audit.count_refusals(true, now + 13).unwrap();
        let (records, _older) = audit.page(None, 3, usize::MAX, &Filter::default()).unwrap();
        let told: Vec<(&str, &str, &str)> = records
            .iter()
            .map(|record| {
                let detail = record.detail.split(';').next().unwrap();
                (record.actor.as_str(), record.action.as_str(), detail)
            })
            .collect();
        assert_eq!(
            told,
            [
                (
                    "automatic",
                    "login.refused",
                    "1 more sign-in was refused within 4 s, 1 at the panel and 0 at the portal"
                ),
                ("alex", "login", ""),
                (
                    "automatic",
                    "login.refused",
                    "5,000 more sign-ins were refused within 10 s, 0 at the panel and 5,000 at \
                     the portal"
                ),
            ]
        );
    }

    #[test]
    fn an_empty_log_is_one_empty_page() {
        let dir = TestDir::new();
        let audit = Audit::open(&dir.path().join("audit.log")).unwrap();
        let (records, older) = audit
            .page(None, 100, usize::MAX, &Filter::default())
            .unwrap();
        assert_eq!((records.len(), older), (0, None));
    }

    #[test]
    fn a_last_line_without_its_newline_is_read() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        audit
            .record(0, "alex", "local", "test.step", Outcome::Allowed, "first")
            .unwrap();
        let record = Record {
            time: clock::rfc3339(1),
            actor: "alex".to_owned(),
            from: "local".to_owned(),
            action: "test.step".to_owned(),
            result: Outcome::Allowed,
            detail: "last".to_owned(),
            server: None,
        };
        append_raw(&path, &encode(&record).unwrap());
        for block in [1, 5, BLOCK] {
            let (records, older) = audit
                .page_in_blocks(None, 1, usize::MAX, block, &Filter::default())
                .unwrap();
            assert_eq!(records, std::slice::from_ref(&record));
            let (records, end) = audit
                .page_in_blocks(older, 1, usize::MAX, block, &Filter::default())
                .unwrap();
            assert_eq!((records[0].detail.as_str(), end), ("first", None));
        }
    }

    #[test]
    fn a_cursor_inside_a_line_leaves_that_line_out() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        for second in 0..3 {
            audit
                .record(
                    second,
                    "alex",
                    "local",
                    "test.step",
                    Outcome::Allowed,
                    "a step",
                )
                .unwrap();
        }
        let starts = line_starts(&path);
        for block in [1, 4, BLOCK] {
            let (records, older) = audit
                .page_in_blocks(
                    Some(starts[2] - 3),
                    100,
                    usize::MAX,
                    block,
                    &Filter::default(),
                )
                .unwrap();
            let times: Vec<&str> = records.iter().map(|record| record.time.as_str()).collect();
            assert_eq!(times, ["1970-01-01T00:00:00Z"], "blocks of {block}");
            assert_eq!(older, None);
        }
    }

    #[test]
    fn a_cursor_past_the_end_reads_from_the_end() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        for second in 0..2 {
            audit
                .record(
                    second,
                    "alex",
                    "local",
                    "test.step",
                    Outcome::Allowed,
                    "a step",
                )
                .unwrap();
        }
        let size = std::fs::metadata(&path).unwrap().len();
        let (records, older) = audit
            .page(Some(size + 100), 1, usize::MAX, &Filter::default())
            .unwrap();
        assert_eq!(records[0].time, "1970-01-01T00:00:01Z");
        assert_eq!(older, Some(line_starts(&path)[1]));
    }

    #[test]
    fn pages_come_back_newest_first() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        for second in 0..5 {
            audit
                .record(
                    second,
                    "alex",
                    "local",
                    "test.step",
                    Outcome::Allowed,
                    "a step",
                )
                .unwrap();
        }
        let (first, older) = audit.page(None, 2, usize::MAX, &Filter::default()).unwrap();
        let times: Vec<&str> = first.iter().map(|record| record.time.as_str()).collect();
        assert_eq!(times, ["1970-01-01T00:00:04Z", "1970-01-01T00:00:03Z"]);
        assert_eq!(older, Some(line_starts(&path)[3]));
        let (second, older) = audit
            .page(older, 2, usize::MAX, &Filter::default())
            .unwrap();
        assert_eq!(second[0].time, "1970-01-01T00:00:02Z");
        let (last, end) = audit
            .page(older, 2, usize::MAX, &Filter::default())
            .unwrap();
        assert_eq!((last.len(), end), (1, None));
        assert_eq!(last[0].result, Outcome::Allowed);
    }

    #[test]
    fn a_filter_matches_the_lines_it_names() {
        let line = Record {
            time: "2026-12-10T12:00:00Z".to_owned(),
            actor: "alex".to_owned(),
            from: "192.0.2.9".to_owned(),
            action: "login".to_owned(),
            result: Outcome::Denied,
            detail: "Wrong password".to_owned(),
            server: None,
        };
        let filter = |change: fn(&mut Filter)| {
            let mut filter = Filter::default();
            change(&mut filter);
            filter.matches(&line)
        };
        assert!(filter(|_| {}));
        assert!(filter(|f| f.text = "WRONG".to_owned()));
        assert!(filter(|f| f.text = "192.0.2".to_owned()));
        assert!(!filter(|f| f.text = "passkey".to_owned()));
        assert!(filter(|f| {
            f.actor = Some("alex".to_owned());
            f.action = Some("login".to_owned());
            f.result = Some(Outcome::Denied);
        }));
        assert!(!filter(|f| f.actor = Some("sam".to_owned())));
        assert!(!filter(|f| f.result = Some(Outcome::Allowed)));
        assert!(filter(|f| {
            f.from = Some("2026-12-10".to_owned());
            f.to = Some("2026-12-10".to_owned());
        }));
        assert!(!filter(|f| f.from = Some("2026-12-11".to_owned())));
        assert!(!filter(|f| f.to = Some("2026-12-09".to_owned())));
    }

    #[test]
    fn a_filtered_page_skips_other_lines_and_the_survey_counts_them() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        for second in 0..6 {
            let (actor, result) = match second % 2 {
                0 => ("alex", Outcome::Allowed),
                _odd => ("sam", Outcome::Denied),
            };
            audit
                .record(second, actor, "local", "test.step", result, "a step")
                .unwrap();
        }
        let sam = Filter {
            actor: Some("sam".to_owned()),
            ..Filter::default()
        };
        for block in [1, 7, BLOCK] {
            let (first, older) = audit
                .page_in_blocks(None, 2, usize::MAX, block, &sam)
                .unwrap();
            let times: Vec<&str> = first.iter().map(|record| record.time.as_str()).collect();
            assert_eq!(times, ["1970-01-01T00:00:05Z", "1970-01-01T00:00:03Z"]);
            let (rest, end) = audit
                .page_in_blocks(older, 2, usize::MAX, block, &sam)
                .unwrap();
            assert_eq!((rest.len(), end), (1, None));
            assert_eq!(rest[0].time, "1970-01-01T00:00:01Z");
        }
        let survey = audit.survey(&sam).unwrap();
        assert_eq!(survey.matching, 3);
        assert_eq!(survey.actors, ["alex", "sam"]);
        assert_eq!(survey.actions, ["test.step"]);
    }

    #[test]
    fn the_byte_scan_never_turns_away_a_line_the_filter_matches() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        let actors = [
            "alex",
            "émile",
            "sam \"the\" admin",
            "back\\slash",
            "\u{212A}elvin",
        ];
        let details = [
            "a plain step",
            "two\nlines with a key in them",
            "a \"quoted\" word and a back\\slash",
            "Grüße from Zürich",
            "the \u{212A}EY of a Kelvin sign",
            "tab\there",
            "x",
        ];
        let actions = ["vpn.user.add", "admin.sign_in", "test.step"];
        let mut written = Vec::new();
        for n in 0..42u64 {
            let at = |count: usize| usize::try_from(n).unwrap() % count;
            let record = Record {
                time: clock::rfc3339(1_790_000_000 + n * 50_000),
                actor: actors[at(actors.len())].to_owned(),
                from: format!("192.0.2.{n}"),
                action: actions[at(actions.len())].to_owned(),
                result: match n % 4 {
                    0 => Outcome::Denied,
                    _other => Outcome::Allowed,
                },
                detail: details[at(details.len())].to_owned(),
                server: (n % 6 == 0).then(|| "vpn2".to_owned()),
            };
            audit.append(&record).unwrap();
            written.push(record);
        }
        let day = |n: usize| written[n].time[..10].to_owned();
        let with = |change: &dyn Fn(&mut Filter)| {
            let mut filter = Filter::default();
            change(&mut filter);
            filter
        };
        let filters = [
            Filter::default(),
            with(&|filter| filter.text = "key".to_owned()),
            with(&|filter| filter.text = " KEY ".to_owned()),
            with(&|filter| filter.text = "ÉMILE".to_owned()),
            with(&|filter| filter.text = "\"quoted\"".to_owned()),
            with(&|filter| filter.text = "back\\slash".to_owned()),
            with(&|filter| filter.text = "192.0.2.1".to_owned()),
            with(&|filter| filter.actor = Some("sam \"the\" admin".to_owned())),
            with(&|filter| filter.actor = Some("\u{212A}elvin".to_owned())),
            with(&|filter| {
                filter.action = Some("admin.sign_in".to_owned());
                filter.result = Some(Outcome::Denied);
            }),
            with(&|filter| {
                filter.from = Some(day(10));
                filter.to = Some(day(25));
            }),
            with(&|filter| {
                filter.text = "lines".to_owned();
                filter.actor = Some("émile".to_owned());
            }),
        ];
        for filter in &filters {
            let expected: Vec<&Record> = written
                .iter()
                .filter(|record| filter.matches(record))
                .rev()
                .collect();
            let survey = audit.survey(filter).unwrap();
            assert_eq!(survey.matching, expected.len(), "{filter:?}");
            let (page, _older) = audit.page(None, 100, usize::MAX, filter).unwrap();
            assert_eq!(page.iter().collect::<Vec<_>>(), expected, "{filter:?}");
        }
        assert!(filters[1..].iter().any(|filter| {
            written
                .iter()
                .filter(|record| filter.matches(record))
                .count()
                > 0
        }));
    }

    #[test]
    fn the_counts_and_lists_follow_appends_records_and_a_replaced_file() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let line = |actor: &str, action: &str| Record {
            time: "2026-12-18T10:00:00Z".to_owned(),
            actor: actor.to_owned(),
            from: "local".to_owned(),
            action: action.to_owned(),
            result: Outcome::Allowed,
            detail: "x".to_owned(),
            server: None,
        };
        std::fs::write(
            &path,
            format!("{}\n", encode(&line("ann", "one.first")).unwrap()),
        )
        .unwrap();
        let mut audit = Audit::open(&path).unwrap();
        let everything = Filter::default();
        let opened = audit.survey(&everything).unwrap();
        assert_eq!(
            (opened.matching, opened.actors),
            (1, vec!["ann".to_owned()])
        );
        audit
            .record(5, "bo", "local", "two.second", Outcome::Denied, "y")
            .unwrap();
        audit.append(&line("cy", "one.first")).unwrap();
        let grown = audit.survey(&everything).unwrap();
        assert_eq!(grown.matching, 3);
        assert_eq!(grown.actors, ["ann", "bo", "cy"]);
        assert_eq!(grown.actions, ["one.first", "two.second"]);
        std::fs::write(
            &path,
            format!("{}\n", encode(&line("dee", "three.third")).unwrap()),
        )
        .unwrap();
        audit.reopen().unwrap();
        let replaced = audit.survey(&everything).unwrap();
        assert_eq!(
            (replaced.matching, replaced.actors, replaced.actions),
            (1, vec!["dee".to_owned()], vec!["three.third".to_owned()])
        );
        std::fs::write(&path, "not json\n").unwrap();
        audit.reopen().unwrap();
        let unread = audit.survey(&everything).unwrap_err();
        assert!(unread.contains("could not be read"), "{unread}");
    }

    #[test]
    fn pages_stop_at_the_byte_budget_but_always_move() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        let long = "x".repeat(4000);
        audit
            .record(0, "alex", "local", "test.step", Outcome::Allowed, "short")
            .unwrap();
        audit
            .record(1, &long, "local", "login", Outcome::Denied, "long name")
            .unwrap();
        audit
            .record(2, "alex", "local", "test.step", Outcome::Allowed, "short")
            .unwrap();
        let starts = line_starts(&path);
        let (first, older) = audit.page(None, 100, 1000, &Filter::default()).unwrap();
        assert_eq!((first.len(), older), (1, Some(starts[2])));
        let (second, older) = audit.page(older, 100, 1000, &Filter::default()).unwrap();
        assert_eq!((second[0].actor.len(), older), (4000, Some(starts[1])));
        let (last, end) = audit.page(older, 100, 1000, &Filter::default()).unwrap();
        assert_eq!((last.len(), end), (1, None));
    }

    #[test]
    fn lines_are_appended_as_json() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        audit
            .record(
                0,
                "alex",
                "192.168.1.20",
                "login",
                Outcome::Allowed,
                "password only",
            )
            .unwrap();
        audit
            .record(
                60,
                "mallory\n{\"forged\":true}",
                "203.0.113.9",
                "login",
                Outcome::Denied,
                "no admin of that name",
            )
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["time"], "1970-01-01T00:00:00Z");
        assert_eq!(first["actor"], "alex");
        assert_eq!(first["result"], "allowed");
        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["actor"], "mallory\n{\"forged\":true}");
        assert_eq!(second["result"], "denied");
    }

    #[test]
    fn lines_of_the_actions_a_channel_takes_are_kept_for_it() {
        let dir = TestDir::new();
        let mut audit = Audit::open(&dir.path().join("audit.log")).unwrap();
        let (wake, woken) = std::sync::mpsc::channel();
        audit.want(
            BTreeSet::from(["vpn.user.add".to_owned(), "vpn.user.remove".to_owned()]),
            Some(wake),
        );
        for (time, action) in [
            (0, "vpn.user.add"),
            (1, "admin.add"),
            (2, "vpn.user.remove"),
        ] {
            audit
                .record(time, "alex", "192.168.1.20", action, Outcome::Allowed, "x")
                .unwrap();
        }
        let kept: Vec<String> = audit
            .take_raised()
            .into_iter()
            .map(|record| record.action)
            .collect();
        assert_eq!(kept, ["vpn.user.add", "vpn.user.remove"]);
        assert_eq!(woken.try_iter().count(), 2);
        assert!(audit.take_raised().is_empty());
        audit
            .record(
                3,
                "alex",
                "192.168.1.20",
                "vpn.user.add",
                Outcome::Denied,
                "x",
            )
            .unwrap();
        audit.want(BTreeSet::from(["vpn.user.remove".to_owned()]), None);
        assert!(audit.take_raised().is_empty());
    }

    /// The first line's time in seconds since the epoch: an hour after the
    /// start of a UTC day, the day before the one the time pattern names.
    const DAY: u64 = 1_796_950_800;

    /// A log of three lines a day apart: alex from 10.0.0.5, sam from
    /// 203.0.113.7, and amy from 192.168.1.20, recorded as the server beta.
    fn three_lines(dir: &TestDir) -> Audit {
        let mut audit = Audit::open(&dir.path().join("audit.log")).unwrap();
        audit
            .record(
                DAY,
                "alex",
                "10.0.0.5",
                "vpn.user.locked",
                Outcome::Allowed,
                "sam",
            )
            .unwrap();
        audit
            .record(
                DAY + 86_400,
                "sam",
                "203.0.113.7",
                "login",
                Outcome::Denied,
                "wrong",
            )
            .unwrap();
        audit.name_server("beta");
        audit
            .record(
                DAY + 2 * 86_400,
                "amy",
                "192.168.1.20",
                "vpn.user.added",
                Outcome::Allowed,
                "kim",
            )
            .unwrap();
        audit
    }

    fn pattern(source: &str) -> Filter {
        Filter {
            pattern: source.to_owned(),
            ..Filter::default()
        }
    }

    /// The actors of the lines a search of `audit` for `filter` finds,
    /// newest first, with the count it gives.
    fn searched(audit: &Audit, filter: &Filter) -> (Vec<String>, Option<usize>) {
        let found = audit
            .search(None, 100, usize::MAX, filter, true)
            .unwrap()
            .run()
            .unwrap();
        let actors = found
            .records
            .into_iter()
            .map(|record| record.actor)
            .collect();
        (actors, found.matching)
    }

    #[test]
    fn a_pattern_finds_lines_by_an_address_a_time_and_a_member() {
        let dir = TestDir::new();
        let audit = three_lines(&dir);
        let names = |actors: &[&str]| actors.iter().map(|actor| (*actor).to_owned()).collect();
        assert_eq!(
            searched(&audit, &pattern(r"\I{in:10.0.0.0/8}")),
            (names(&["alex"]), Some(1))
        );
        assert_eq!(
            searched(&audit, &pattern(r"\T{>2026-12-12}")),
            (names(&["amy", "sam"]), Some(2))
        );
        assert_eq!(
            searched(&audit, &pattern(r"\{member}{name=server}")),
            (names(&["amy"]), Some(1))
        );
        assert_eq!(
            searched(&audit, &pattern(r"\{name}{=actor} \{string}{=sam}")),
            (names(&["sam"]), Some(1))
        );
        assert_eq!(
            searched(&audit, &pattern(r"\{name}{=from} \{string}{:10.*}")),
            (names(&["alex"]), Some(1))
        );
        let narrowed = Filter {
            result: Some(Outcome::Allowed),
            ..pattern(r"\I{in:0.0.0.0/0}")
        };
        assert_eq!(
            searched(&audit, &narrowed),
            (names(&["amy", "alex"]), Some(2))
        );
    }

    #[test]
    fn a_pattern_that_cannot_be_read_is_refused_before_the_search() {
        let dir = TestDir::new();
        let audit = three_lines(&dir);
        let search = audit
            .search(None, 100, usize::MAX, &pattern(r"\I{in:"), true)
            .unwrap();
        let refused = search.check().unwrap_err();
        assert!(
            refused.starts_with("the pattern could not be read"),
            "{refused}"
        );
        assert_eq!(search.run().unwrap_err(), refused);
    }

    #[test]
    fn a_search_reads_the_log_as_far_as_it_went_when_asked_and_pages() {
        let dir = TestDir::new();
        let mut audit = three_lines(&dir);
        let filter = pattern(r"\I{in:10.0.0.0/8}");
        let asked = audit.search(None, 100, usize::MAX, &filter, true).unwrap();
        audit
            .record(
                DAY + 3 * 86_400,
                "lee",
                "10.9.9.9",
                "login",
                Outcome::Allowed,
                "",
            )
            .unwrap();
        assert_eq!(asked.run().unwrap().matching, Some(1));
        let first = audit
            .search(None, 1, usize::MAX, &filter, false)
            .unwrap()
            .run()
            .unwrap();
        assert_eq!(first.records[0].actor, "lee");
        assert_eq!(first.matching, None);
        let second = audit
            .search(first.older, 1, usize::MAX, &filter, false)
            .unwrap()
            .run()
            .unwrap();
        assert_eq!(second.records[0].actor, "alex");
        assert_eq!(second.older, None);
    }

    #[test]
    fn a_page_and_a_survey_leave_a_pattern_to_a_search() {
        let dir = TestDir::new();
        let audit = three_lines(&dir);
        let filter = pattern(r"\I{in:10.0.0.0/8}");
        assert_eq!(
            audit.page(None, 100, usize::MAX, &filter).unwrap_err(),
            PATTERN_UNREAD
        );
        assert_eq!(audit.survey(&filter).unwrap_err(), PATTERN_UNREAD);
        let everything = audit.survey(&Filter::default()).unwrap();
        assert_eq!(audit.survey_of(2).unwrap().actors, everything.actors);
    }
}
