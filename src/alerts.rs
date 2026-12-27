//! Admin alerts: the events each admin wants to hear about and the channels
//! that deliver them, the panel's mail server for email, the outbox that
//! combines a minute's alerts into one message per channel and tries each
//! message three times, and the country rules' drops counted toward the
//! daily summary. What admins chose and the mail server live in alerts.json
//! in the panel's data directory, the day's drops in country-drops.json
//! beside it, both readable by root only; the outbox lives in memory.
//! `alert_send` does the sending.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroize;

use crate::config::Host;
use crate::events::Live;
use crate::net::Network;
use crate::{audit_actions, clock, files, store, units};

/// The version of alerts.json this program reads and writes.
const FORMAT_VERSION: u32 = 1;

/// The most channels one admin may add.
pub const MAX_CHANNELS: usize = 10;

/// Seconds after a message goes to a channel during which more alerts for
/// it wait, to go together in the next message.
pub const COMBINE_SECONDS: u64 = 60;

/// Seconds after a message's first try at which its second and third tries
/// start; a message whose third try fails is dropped.
pub const RETRY_AFTER: [u64; 2] = [60, 600];

/// How long one try may wait to connect, and how long it may take in all.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const TRY_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest text of one message, in characters: Discord's limit, the
/// smallest of the services alerts go to.
pub const MAX_TEXT: usize = 2000;

/// The longest text and title of one Pushover message, in characters:
/// Pushover's own limits.
pub const PUSHOVER_MAX_TEXT: usize = 1024;
pub const PUSHOVER_MAX_TITLE: usize = 250;

/// The Pushover priorities a channel may send at, with their names in
/// Pushover's documentation: every one but Emergency, which repeats until
/// someone acknowledges it.
pub const PUSHOVER_PRIORITIES: [(i8, &str); 4] =
    [(-2, "Lowest"), (-1, "Low"), (0, "Normal"), (1, "High")];

/// The priority a new Pushover channel starts on: Normal.
pub const PUSHOVER_DEFAULT_PRIORITY: i8 = 0;

/// The highest Gotify priority, and the one a new Gotify channel starts on,
/// which the Gotify Android app sounds and vibrates for.
pub const GOTIFY_MAX_PRIORITY: u8 = 10;
pub const GOTIFY_DEFAULT_PRIORITY: u8 = 8;

/// The most alerts one message contains; those after them are only counted.
const MAX_LINES: usize = 50;

/// The longest URL an admin may enter.
const MAX_URL: usize = 2048;

/// The ntfy server a channel uses when the admin names none.
pub const NTFY_SH: &str = "https://ntfy.sh";

const HOUR: u64 = 3600;
const DAY: u64 = 86_400;

/// The networks an http:// URL may go to: private, shared and link-local
/// addresses, where an alert stays on the admin's own networks.
const PRIVATE: [&str; 7] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "fc00::/7",
    "fe80::/10",
];

/// What an alert is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    /// An address the firewall blocked after repeated bans.
    Blocks,
    /// A sign-in to the panel from outside the trusted networks.
    SignIns,
    /// What the country rules dropped the day before, once a day.
    CountryDrops,
    /// A sign-in the location checks refused or flagged, or a VPN sign-in
    /// they could not check.
    Locations,
    /// A VPN sign-in the device check refused, or a VPN session it ended.
    Devices,
    /// An attack on the sign-ins, a lockdown's beginning and end, and an
    /// account that was locked or whose password was probably guessed.
    Attacks,
    /// A VPN user who passed QUOTA_WARN_PERCENT of a data allowance, used
    /// all of one, or whose last day passed.
    Quotas,
    /// An alert of Suricata's that the IDS filters let through, or the count
    /// of its repeats.
    Intrusions,
    /// Another server on the Servers page that stopped working, or works
    /// again.
    Servers,
    /// An IPsec tunnel on the Sites page that stays down, or is up again.
    Tunnels,
}

impl Topic {
    pub const ALL: [Topic; 10] = [
        Topic::Blocks,
        Topic::SignIns,
        Topic::CountryDrops,
        Topic::Locations,
        Topic::Devices,
        Topic::Attacks,
        Topic::Quotas,
        Topic::Intrusions,
        Topic::Servers,
        Topic::Tunnels,
    ];

    /// The topic's name in forms and the audit log.
    pub fn key(self) -> &'static str {
        match self {
            Topic::Blocks => "blocks",
            Topic::SignIns => "sign_ins",
            Topic::CountryDrops => "country_drops",
            Topic::Locations => "locations",
            Topic::Devices => "devices",
            Topic::Attacks => "attacks",
            Topic::Quotas => "quotas",
            Topic::Intrusions => "intrusions",
            Topic::Servers => "servers",
            Topic::Tunnels => "tunnels",
        }
    }

    /// Whether an owner with a channel hears of the topic until they decide
    /// on it on the Alerts page.
    pub fn owners_by_default(self) -> bool {
        matches!(
            self,
            Topic::Devices
                | Topic::Attacks
                | Topic::Quotas
                | Topic::Intrusions
                | Topic::Servers
                | Topic::Tunnels
        )
    }

    pub fn parse(key: &str) -> Option<Topic> {
        Topic::ALL.into_iter().find(|topic| topic.key() == key)
    }

    /// The topic in words, for the audit log.
    pub fn words(self) -> &'static str {
        match self {
            Topic::Blocks => "automatic blocks",
            Topic::SignIns => "sign-ins from outside the trusted networks",
            Topic::CountryDrops => "the country rules' daily drops",
            Topic::Locations => "sign-ins the location checks refused, flagged or could not check",
            Topic::Devices => "VPN sign-ins and sessions the device check refused or ended",
            Topic::Attacks => "attacks on the sign-ins, lockdowns and locked accounts",
            Topic::Quotas => "data allowances and last days",
            Topic::Intrusions => "intrusion detection alerts",
            Topic::Servers => "other servers that stop working and work again",
            Topic::Tunnels => "IPsec tunnels that are down and up again",
        }
    }

    /// What a message with one alert of the topic is titled.
    pub fn heading(self) -> &'static str {
        match self {
            Topic::Blocks => "automatic block",
            Topic::SignIns => "sign-in from outside",
            Topic::CountryDrops => "country rule drops",
            Topic::Locations => "location check",
            Topic::Devices => "device check",
            Topic::Attacks => "attack protection",
            Topic::Quotas => "data allowance",
            Topic::Intrusions => "intrusion alert",
            Topic::Servers => "other server",
            Topic::Tunnels => "IPsec tunnel",
        }
    }
}

/// Text that is never shown or logged in full once it is saved: a token, a
/// password, or a URL or topic name that works as one. Its `Debug` leaves
/// it out, and it is wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(text: String) -> Secret {
        Secret(text)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Its last four characters after an ellipsis, when it is long enough
    /// that they give nothing away, so an admin can tell two apart.
    pub fn hint(&self) -> String {
        let count = self.0.chars().count();
        if count < 12 {
            return "…".to_owned();
        }
        let tail: String = self.0.chars().skip(count - 4).collect();
        format!("…{tail}")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(hidden)")
    }
}

/// Where one channel's messages go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// A topic on ntfy.sh or on the admin's own ntfy server, with the access
    /// token a protected topic needs. On ntfy.sh the topic's name is what
    /// keeps others from reading it.
    Ntfy {
        server: String,
        topic: Secret,
        token: Option<Secret>,
    },
    /// A Telegram chat, through the admin's own bot.
    Telegram { token: Secret, chat: String },
    /// A URL alerts are posted to: Discord, Slack, Home Assistant and the
    /// like. Its path or query usually contains a token. `token`
    /// goes in an Authorization header as a bearer token, and `signing`
    /// keys the signature header of each message.
    Webhook {
        url: Secret,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<Secret>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signing: Option<Secret>,
    },
    /// A Microsoft Teams channel or chat, through the URL of a Workflows
    /// webhook, whose query contains the signature that admits a post.
    Teams { url: Secret },
    /// An application on the admin's own Gotify server, by its token, at
    /// `priority`, or at the application's default priority when none.
    Gotify {
        server: String,
        token: Secret,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        priority: Option<u8>,
    },
    /// A Pushover user or group key, through the admin's own Pushover
    /// application's token, at `priority`, one of PUSHOVER_PRIORITIES.
    Pushover {
        user: Secret,
        token: Secret,
        priority: i8,
    },
    /// A Matrix room, through an account on the admin's homeserver whose
    /// access token the channel sends with: `room` as the admin entered it,
    /// an ID or an alias, and `room_id` the ID the homeserver returned when
    /// the account last joined it.
    Matrix {
        server: String,
        room: String,
        token: Secret,
        room_id: String,
    },
    /// An email address, through the panel's mail server.
    Email { address: String },
}

impl Target {
    /// The channel's kind in words.
    pub fn kind(&self) -> &'static str {
        match self {
            Target::Ntfy { .. } => "ntfy",
            Target::Telegram { .. } => "Telegram",
            Target::Webhook { .. } => "webhook",
            Target::Teams { .. } => "Microsoft Teams",
            Target::Gotify { .. } => "Gotify",
            Target::Pushover { .. } => "Pushover",
            Target::Matrix { .. } => "Matrix",
            Target::Email { .. } => "email",
        }
    }

    /// The channel's kind in words after its article: "an ntfy".
    pub fn kind_with_article(&self) -> &'static str {
        match self {
            Target::Ntfy { .. } => "an ntfy",
            Target::Telegram { .. } => "a Telegram",
            Target::Webhook { .. } => "a webhook",
            Target::Teams { .. } => "a Microsoft Teams",
            Target::Gotify { .. } => "a Gotify",
            Target::Pushover { .. } => "a Pushover",
            Target::Matrix { .. } => "a Matrix",
            Target::Email { .. } => "an email",
        }
    }

    /// The longest text one of its messages may have, in characters.
    pub fn max_text(&self) -> usize {
        match self {
            Target::Pushover { .. } => PUSHOVER_MAX_TEXT,
            Target::Ntfy { .. }
            | Target::Telegram { .. }
            | Target::Webhook { .. }
            | Target::Teams { .. }
            | Target::Gotify { .. }
            | Target::Matrix { .. }
            | Target::Email { .. } => MAX_TEXT,
        }
    }

    /// What the Alerts page and the audit log show of it: enough to tell
    /// channels apart, and no secret in full.
    pub fn label(&self) -> String {
        match self {
            Target::Ntfy {
                server,
                topic,
                token,
            } => {
                let token = match token {
                    Some(_token) => ", with an access token",
                    None => "",
                };
                format!("{}, topic {}{token}", authority_of(server), topic.hint())
            }
            Target::Telegram { chat, .. } => format!("chat {chat}"),
            Target::Webhook {
                url,
                token,
                signing,
            } => {
                let token = match token {
                    Some(_token) => ", with a bearer token",
                    None => "",
                };
                let signed = match signing {
                    Some(_secret) => ", signed",
                    None => "",
                };
                format!(
                    "{} {}{token}{signed}",
                    authority_of(url.expose()),
                    url.hint()
                )
            }
            Target::Teams { url } => format!("{} {}", authority_of(url.expose()), url.hint()),
            Target::Gotify {
                server,
                token,
                priority,
            } => {
                let priority = match priority {
                    Some(priority) => format!("priority {priority}"),
                    None => "the app's priority".to_owned(),
                };
                format!("{}, app {}, {priority}", authority_of(server), token.hint())
            }
            Target::Pushover { user, priority, .. } => {
                format!(
                    "user {}, {}",
                    user.hint(),
                    pushover_priority_name(*priority)
                )
            }
            Target::Matrix { server, room, .. } => {
                format!("{}, room {room}", authority_of(server))
            }
            Target::Email { address } => address.clone(),
        }
    }

    /// Whether its messages travel without encryption: an http:// URL, which
    /// only goes to private addresses.
    pub fn unencrypted(&self) -> bool {
        match self {
            Target::Ntfy { server, .. }
            | Target::Gotify { server, .. }
            | Target::Matrix { server, .. } => server.starts_with("http://"),
            Target::Webhook { url, .. } | Target::Teams { url } => {
                url.expose().starts_with("http://")
            }
            Target::Telegram { .. } | Target::Pushover { .. } | Target::Email { .. } => false,
        }
    }
}

/// A Pushover priority's name in Pushover's documentation, or the number
/// for one no channel may have.
pub fn pushover_priority_name(priority: i8) -> String {
    match PUSHOVER_PRIORITIES
        .iter()
        .find(|(number, _name)| *number == priority)
    {
        Some((_number, name)) => format!("priority {name}"),
        None => format!("priority {priority}"),
    }
}

/// The host and port of `url`, up to its path: the part that may be shown.
fn authority_of(url: &str) -> &str {
    let after = match url.split_once("://") {
        Some((_scheme, after)) => after,
        None => url,
    };
    match after.find(['/', '?', '#']) {
        Some(end) => &after[..end],
        None => after,
    }
}

/// One channel an admin added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channel {
    pub id: u32,
    pub target: Target,
    /// Unix time it was added.
    pub added: u64,
    /// The live events and audit lines the channel takes as they happen;
    /// none until its admin first saves a choice, and until then it takes
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Events>,
}

/// The live events and audit lines one channel takes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Events {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub live: BTreeSet<Live>,
    /// Audit actions, which go to a channel only while its admin is an
    /// owner, as only owners read the audit log.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub actions: BTreeSet<String>,
}

impl Events {
    /// What a channel's dialog ticks until its admin chooses: VPN sessions
    /// started and ended and VPN sign-ins refused, and for an owner VPN
    /// users added and removed.
    pub fn defaults(owner: bool) -> Events {
        let live = BTreeSet::from([Live::Connected, Live::Disconnected, Live::SignInFailed]);
        let actions = match owner {
            true => BTreeSet::from([
                audit_actions::USER_ADDED.to_owned(),
                audit_actions::USER_REMOVED.to_owned(),
            ]),
            false => BTreeSet::new(),
        };
        Events { live, actions }
    }

    pub fn takes(&self, event: Taken<'_>) -> bool {
        match event {
            Taken::Live(kind) => self.live.contains(&kind),
            Taken::Action(action) => self.actions.contains(action),
        }
    }

    pub fn count(&self) -> usize {
        self.live.len() + self.actions.len()
    }
}

/// An event as a channel takes it: a live event of a kind, or an audit
/// line of an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken<'a> {
    Live(Live),
    Action(&'a str),
}

/// What one admin chose: the topics sent to them, and where.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    pub topics: BTreeSet<Topic>,
    pub channels: Vec<Channel>,
    /// The topics the admin has decided on, ticked or not, on the Alerts
    /// page; a topic owners hear of by default goes to an owner only when
    /// chosen, once decided on.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub decided: BTreeSet<Topic>,
}

impl Choice {
    /// Whether `topic` goes to the admin, who is an owner when `owner`:
    /// they chose it, or it is a topic owners hear of by default and they
    /// are an owner with a channel who has not decided on it.
    pub fn takes(&self, topic: Topic, owner: bool) -> bool {
        self.topics.contains(&topic)
            || (owner
                && topic.owners_by_default()
                && !self.channels.is_empty()
                && !self.decided.contains(&topic))
    }
}

/// How the panel connects to its mail server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    /// TLS from the first byte, usually on port 465.
    Tls,
    /// A plain connection that turns to TLS before anything is sent,
    /// usually on port 587.
    Starttls,
    /// No encryption, to a relay that takes no password, usually on port 25.
    Plain,
}

impl Security {
    pub const ALL: [Security; 3] = [Security::Tls, Security::Starttls, Security::Plain];

    pub fn key(self) -> &'static str {
        match self {
            Security::Tls => "tls",
            Security::Starttls => "starttls",
            Security::Plain => "plain",
        }
    }

    pub fn parse(key: &str) -> Option<Security> {
        Security::ALL
            .into_iter()
            .find(|security| security.key() == key)
    }

    pub fn default_port(self) -> u16 {
        match self {
            Security::Tls => 465,
            Security::Starttls => 587,
            Security::Plain => 25,
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Security::Tls => "TLS",
            Security::Starttls => "STARTTLS",
            Security::Plain => "no encryption",
        }
    }
}

/// The mail server email alerts go through.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailServer {
    pub host: String,
    pub port: u16,
    pub security: Security,
    /// The sign-in, which a plain connection never sends.
    pub user: Option<String>,
    pub password: Option<Secret>,
    /// The address alerts come from.
    pub from: String,
}

impl MailServer {
    /// The server in words, without its password.
    pub fn label(&self) -> String {
        let user = match &self.user {
            Some(user) => format!(", signing in as {user}"),
            None => String::new(),
        };
        format!(
            "{}:{} with {}{user}, from {}",
            self.host,
            self.port,
            self.security.words(),
            self.from
        )
    }
}

/// Checks a mail server: a host, a port, a sign-in given in full or not at
/// all and never over a plain connection, and a From address.
pub fn check_mail(server: &MailServer) -> Result<(), String> {
    Host::parse(&server.host)
        .map_err(|error| format!("the mail server's host is not valid: {error}"))?;
    if server.port == 0 {
        return Err("the mail server's port is a number from 1 to 65535".to_owned());
    }
    match (&server.user, &server.password) {
        (None, None) => {}
        (Some(user), Some(password)) => {
            if server.security == Security::Plain {
                return Err(
                    "a plain connection would send the password unencrypted; use TLS or \
                     STARTTLS, or leave out the user name and password for a relay that needs \
                     no sign-in"
                        .to_owned(),
                );
            }
            if user.is_empty()
                || user.len() > 256
                || user.chars().any(|character| character.is_control())
            {
                return Err("the user name is 1 to 256 characters, without line breaks".to_owned());
            }
            let password = password.expose();
            if password.is_empty()
                || password.len() > 1024
                || password.chars().any(|character| character.is_control())
            {
                return Err("the password is 1 to 1024 characters, without line breaks".to_owned());
            }
        }
        (Some(_user), None) => {
            return Err("give the password with the user name, or neither".to_owned());
        }
        (None, Some(_password)) => {
            return Err("give the user name with the password, or neither".to_owned());
        }
    }
    check_address(&server.from).map_err(|error| format!("the From address is not valid: {error}"))
}

/// Checks an email address as lettre will send to it.
pub fn check_address(address: &str) -> Result<(), String> {
    if address.len() > 254 {
        return Err("an email address is at most 254 characters".to_owned());
    }
    match address.parse::<lettre::Address>() {
        Ok(_parsed) => Ok(()),
        Err(error) => Err(format!("'{address}' is not an email address: {error}")),
    }
}

/// The mail server PANEL_SMTP_HOST and the variables beside it give, which
/// overrides the one the panel saved. PANEL_SMTP_SECURITY is `tls`,
/// `starttls` or `plain`, and `starttls` when unset; PANEL_SMTP_PORT is the
/// usual port of that security when unset.
pub fn environment_mail<F>(get: &F) -> Result<Option<MailServer>, String>
where
    F: Fn(&str) -> Option<OsString>,
{
    let text = |name: &'static str| {
        crate::config::text(get, name)
            .map_err(|error| error.to_string())
            .map(|value| value.map(|value| value.trim().to_owned()))
    };
    let Some(host) = text("PANEL_SMTP_HOST")? else {
        for name in [
            "PANEL_SMTP_PORT",
            "PANEL_SMTP_SECURITY",
            "PANEL_SMTP_USER",
            "PANEL_SMTP_PASSWORD",
            "PANEL_SMTP_FROM",
        ] {
            if text(name)?.is_some() {
                return Err(format!("{name} is set without PANEL_SMTP_HOST"));
            }
        }
        return Ok(None);
    };
    let security = match text("PANEL_SMTP_SECURITY")? {
        None => Security::Starttls,
        Some(value) => Security::parse(&value.to_ascii_lowercase()).ok_or_else(|| {
            format!("PANEL_SMTP_SECURITY: '{value}' is not tls, starttls or plain")
        })?,
    };
    let port = match text("PANEL_SMTP_PORT")? {
        None => security.default_port(),
        Some(value) => port_number(&value).map_err(|error| format!("PANEL_SMTP_PORT: {error}"))?,
    };
    let Some(from) = text("PANEL_SMTP_FROM")? else {
        return Err(
            "PANEL_SMTP_FROM is not set, but PANEL_SMTP_HOST is: give the address alerts come \
             from"
                .to_owned(),
        );
    };
    let password =
        crate::config::text(get, "PANEL_SMTP_PASSWORD").map_err(|error| error.to_string())?;
    let server = MailServer {
        host,
        port,
        security,
        user: text("PANEL_SMTP_USER")?,
        password: password.map(Secret::new),
        from,
    };
    check_mail(&server).map_err(|error| format!("PANEL_SMTP_HOST and the rest: {error}"))?;
    Ok(Some(server))
}

/// A port number from 1 to 65535, written in decimal digits only.
pub fn port_number(text: &str) -> Result<u16, String> {
    let refused = || format!("'{text}' is not a whole number from 1 to 65535");
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refused());
    }
    match text.parse::<u16>() {
        Ok(0) => Err(refused()),
        Ok(port) => Ok(port),
        Err(error) => Err(format!("{} ({error})", refused())),
    }
}

/// Whether `address` is on a private, shared or link-local network.
pub fn is_private(address: IpAddr) -> Result<bool, String> {
    let address = address.to_canonical();
    for text in PRIVATE {
        if Network::parse(text)?.contains(address) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// An ntfy server or webhook URL, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub secure: bool,
    pub host: Host,
    pub port: u16,
}

/// Checks an ntfy server or webhook URL: https:// anywhere, or http:// to a
/// host on private networks, and no user name or password in it. A host
/// name behind http:// is resolved when a message is sent, not here.
pub fn parse_url(text: &str) -> Result<Url, String> {
    if text.len() > MAX_URL {
        return Err(format!("a URL is at most {MAX_URL} characters"));
    }
    if text
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err("a URL has no spaces or line breaks".to_owned());
    }
    let (secure, after) = if let Some(after) = text.strip_prefix("https://") {
        (true, after)
    } else if let Some(after) = text.strip_prefix("http://") {
        (false, after)
    } else {
        return Err("give the URL with https:// or http:// at the start".to_owned());
    };
    let end = match after.find(['/', '?', '#']) {
        Some(end) => end,
        None => after.len(),
    };
    let authority = &after[..end];
    if after[end..].contains('#') {
        return Err("leave the part after # out of the URL".to_owned());
    }
    if authority.contains('@') {
        return Err(
            "leave any user name and password out of the URL; an ntfy access token has a field \
             of its own"
                .to_owned(),
        );
    }
    let (host_text, port_text) = match authority.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((inside, "")) => (inside, None),
            Some((inside, after)) => match after.strip_prefix(':') {
                Some(port) => (inside, Some(port)),
                None => return Err(format!("'{authority}' is not a host and port")),
            },
            None => {
                return Err(format!(
                    "'{authority}' opens an IPv6 address but never closes it"
                ));
            }
        },
        None => match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let host = Host::parse(host_text).map_err(|error| format!("the URL's host: {error}"))?;
    let port = match port_text {
        None if secure => 443,
        None => 80,
        Some(port) => port_number(port).map_err(|error| format!("the URL's port: {error}"))?,
    };
    if !secure
        && let Host::Address(address) = &host
        && !is_private(*address)?
    {
        return Err(format!(
            "an http:// URL sends alerts unencrypted, so it may only go to private addresses; \
             {address} is not private, so use an https:// URL"
        ));
    }
    Ok(Url { secure, host, port })
}

/// A channel to an ntfy topic, from what an admin entered: the server,
/// ntfy.sh when empty; the topic; and an access token, none when empty.
pub fn ntfy(server: &str, topic: &str, token: &str) -> Result<Target, String> {
    let server = match server.trim().trim_end_matches('/') {
        "" => NTFY_SH.to_owned(),
        server => server.to_owned(),
    };
    parse_url(&server)?;
    let topic = topic.trim();
    if topic.is_empty()
        || topic.len() > 64
        || !topic
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err("an ntfy topic is 1 to 64 letters, digits, hyphens and underscores".to_owned());
    }
    let token = match token.trim() {
        "" => None,
        token if token.len() > 256 || !token.bytes().all(|byte| byte.is_ascii_graphic()) => {
            return Err("an ntfy access token is up to 256 characters, without spaces".to_owned());
        }
        token => Some(Secret::new(token.to_owned())),
    };
    Ok(Target::Ntfy {
        server,
        topic: Secret::new(topic.to_owned()),
        token,
    })
}

/// A channel to a Telegram chat, from the bot's token as BotFather gives
/// it and the chat's number or a public channel's @name.
pub fn telegram(token: &str, chat: &str) -> Result<Target, String> {
    let token = token.trim();
    let valid_token = match token.split_once(':') {
        Some((bot, key)) => {
            !bot.is_empty()
                && bot.len() <= 20
                && bot.bytes().all(|byte| byte.is_ascii_digit())
                && (20..=100).contains(&key.len())
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        }
        None => false,
    };
    if !valid_token {
        return Err(
            "a Telegram bot token is the bot's number, a colon and its key, as BotFather gives it"
                .to_owned(),
        );
    }
    let chat = chat.trim();
    let digits = match chat.strip_prefix('-') {
        Some(rest) => rest,
        None => chat,
    };
    let number = !digits.is_empty()
        && digits.len() <= 20
        && digits.bytes().all(|byte| byte.is_ascii_digit());
    let channel = chat.strip_prefix('@').is_some_and(|name| {
        (5..=32).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    });
    if !number && !channel {
        return Err(
            "a Telegram chat is its number, such as 123456789, or a channel's @name".to_owned(),
        );
    }
    Ok(Target::Telegram {
        token: Secret::new(token.to_owned()),
        chat: chat.to_owned(),
    })
}

/// A channel to a webhook URL, from what an admin entered: the URL, and a
/// bearer token and a signing secret, each none when empty.
pub fn webhook(url: &str, token: &str, signing: &str) -> Result<Target, String> {
    let url = url.trim();
    parse_url(url)?;
    let secret = |text: &str, what: &str| -> Result<Option<Secret>, String> {
        match text.trim() {
            "" => Ok(None),
            text if text.bytes().all(|byte| byte.is_ascii_graphic()) => {
                Ok(Some(Secret::new(text.to_owned())))
            }
            _spaced => Err(format!(
                "a webhook's {what} is letters, digits and symbols, without spaces"
            )),
        }
    };
    Ok(Target::Webhook {
        url: Secret::new(url.to_owned()),
        token: secret(token, "bearer token")?,
        signing: secret(signing, "signing secret")?,
    })
}

/// A server URL a channel adds its API's paths to: as [`parse_url`] checks
/// it, with no query and no slash at the end; `what` names the server.
fn base_url(text: &str, what: &str) -> Result<String, String> {
    let url = text.trim().trim_end_matches('/');
    if url.is_empty() {
        return Err(format!("give the {what}'s URL"));
    }
    parse_url(url)?;
    if url.contains('?') {
        return Err(format!(
            "give the {what}'s URL without a query, the part from ? on"
        ));
    }
    Ok(url.to_owned())
}

/// A token an admin entered, which has no spaces; `what` names it.
fn token_text(text: &str, what: &str) -> Result<Secret, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("give the {what}"));
    }
    if !text.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(format!(
            "the {what} is letters, digits and symbols, without spaces"
        ));
    }
    Ok(Secret::new(text.to_owned()))
}

/// A channel to Microsoft Teams, from the URL a Workflows webhook gives.
pub fn teams(url: &str) -> Result<Target, String> {
    let url = url.trim();
    parse_url(url)?;
    Ok(Target::Teams {
        url: Secret::new(url.to_owned()),
    })
}

/// A channel to a Gotify application, from the server's URL, the
/// application's token and a priority from 0 to GOTIFY_MAX_PRIORITY, or
/// the application's default when empty.
pub fn gotify(server: &str, token: &str, priority: &str) -> Result<Target, String> {
    let server = base_url(server, "Gotify server")?;
    let token = token_text(token, "Gotify app token")?;
    let refused = || {
        format!(
            "a Gotify priority is a whole number from 0 to {GOTIFY_MAX_PRIORITY}, or the app's \
             default"
        )
    };
    let priority = match priority.trim() {
        "" => None,
        text if !text.bytes().all(|byte| byte.is_ascii_digit()) => return Err(refused()),
        text => match text.parse::<u8>() {
            Ok(priority) if priority <= GOTIFY_MAX_PRIORITY => Some(priority),
            Ok(_too_high) => return Err(refused()),
            Err(error) => return Err(format!("{} ({error})", refused())),
        },
    };
    Ok(Target::Gotify {
        server,
        token,
        priority,
    })
}

/// A channel to Pushover, from the user or group key, the application's
/// API token, each 30 letters and digits as Pushover makes them, and the
/// number of one of PUSHOVER_PRIORITIES.
pub fn pushover(user: &str, token: &str, priority: &str) -> Result<Target, String> {
    let key = |text: &str, what: &str| -> Result<Secret, String> {
        let text = text.trim();
        if text.len() != 30 || !text.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(format!("a Pushover {what} is 30 letters and digits"));
        }
        Ok(Secret::new(text.to_owned()))
    };
    let user = key(user, "user or group key")?;
    let token = key(token, "application's API token")?;
    let priority = match PUSHOVER_PRIORITIES
        .iter()
        .find(|(number, _name)| number.to_string() == priority.trim())
    {
        Some((number, _name)) => *number,
        None => return Err("a Pushover priority is Lowest, Low, Normal or High".to_owned()),
    };
    Ok(Target::Pushover {
        user,
        token,
        priority,
    })
}

/// Where a Matrix channel sends, checked, before its account joins the
/// room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatrixRoom {
    pub server: String,
    /// The room's ID or alias, as the admin entered it.
    pub room: String,
    pub token: Secret,
}

impl MatrixRoom {
    /// The channel, once the account joined the room and the homeserver
    /// returned `room_id`.
    pub fn joined(self, room_id: &str) -> Result<Target, String> {
        let shaped = room_id.strip_prefix('!').is_some_and(|id| !id.is_empty())
            && !room_id
                .chars()
                .any(|character| character.is_whitespace() || character.is_control());
        if !shaped {
            return Err(format!(
                "the homeserver returned '{room_id}' for the room, which is not a room ID"
            ));
        }
        let MatrixRoom {
            server,
            room,
            token,
        } = self;
        Ok(Target::Matrix {
            server,
            room,
            token,
            room_id: room_id.to_owned(),
        })
    }
}

/// A Matrix room to join, from the homeserver's URL, the room's ID, such as
/// !abc:example.org, or its alias, such as #alerts:example.org, and the
/// access token of the account that sends.
pub fn matrix_room(server: &str, room: &str, token: &str) -> Result<MatrixRoom, String> {
    let server = base_url(server, "homeserver")?;
    let room = room.trim();
    let shaped = match room.strip_prefix('#') {
        Some(alias) => alias
            .split_once(':')
            .is_some_and(|(name, host)| !name.is_empty() && !host.is_empty()),
        None => room.strip_prefix('!').is_some_and(|id| !id.is_empty()),
    };
    if !shaped
        || room
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(
            "a Matrix room is its ID, such as !abc:example.org, or its alias, such as \
             #alerts:example.org"
                .to_owned(),
        );
    }
    let token = token_text(token, "Matrix access token")?;
    Ok(MatrixRoom {
        server,
        room: room.to_owned(),
        token,
    })
}

/// The text of `secret`, empty for none.
fn exposed(secret: &Option<Secret>) -> &str {
    match secret {
        Some(secret) => secret.expose(),
        None => "",
    }
}

/// A channel to an email address.
pub fn email(address: &str) -> Result<Target, String> {
    let address = address.trim();
    check_address(address)?;
    Ok(Target::Email {
        address: address.to_owned(),
    })
}

/// Checks a target read from the file as one an admin entered would be.
fn check_target(target: &Target) -> Result<(), String> {
    let again = match target {
        Target::Ntfy {
            server,
            topic,
            token,
        } => ntfy(server, topic.expose(), exposed(token))?,
        Target::Telegram { token, chat } => telegram(token.expose(), chat)?,
        Target::Webhook {
            url,
            token,
            signing,
        } => webhook(url.expose(), exposed(token), exposed(signing))?,
        Target::Teams { url } => teams(url.expose())?,
        Target::Gotify {
            server,
            token,
            priority,
        } => {
            let priority = match priority {
                Some(priority) => priority.to_string(),
                None => String::new(),
            };
            gotify(server, token.expose(), &priority)?
        }
        Target::Pushover {
            user,
            token,
            priority,
        } => pushover(user.expose(), token.expose(), &priority.to_string())?,
        Target::Matrix {
            server,
            room,
            token,
            room_id,
        } => matrix_room(server, room, token.expose())?.joined(room_id)?,
        Target::Email { address } => email(address)?,
    };
    if again != *target {
        return Err(format!(
            "a {} channel is not written as the panel writes it",
            target.kind()
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AlertFile {
    version: u32,
    /// The ID the next channel gets.
    next_id: u32,
    admins: BTreeMap<String, Choice>,
    mail: Option<MailServer>,
}

/// What a line of a message is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum About {
    Alert(Topic),
    /// A live event or an audit line a channel takes: the event's kind or
    /// the line's action, and what a message with it alone is titled.
    Event {
        kind: String,
        heading: String,
    },
    /// A test message an admin asked for.
    Test,
}

/// One line waiting in a message: an alert, an event or a test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub time: u64,
    pub about: About,
    pub text: String,
    /// The event's fields, which a webhook gets beside the text.
    pub data: Option<Map<String, Value>>,
}

impl Line {
    /// The line as a webhook gets it in `events`: its type, its time in RFC
    /// 3339, its text and the event's fields.
    pub fn json(&self) -> Value {
        let (kind, data) = match &self.about {
            About::Alert(topic) => ("alert", json!({ "topic": topic.key() })),
            About::Event { kind, .. } => (
                kind.as_str(),
                match &self.data {
                    Some(data) => Value::Object(data.clone()),
                    None => Value::Null,
                },
            ),
            About::Test => ("test", Value::Null),
        };
        json!({
            "type": kind,
            "time": clock::rfc3339(self.time),
            "message": self.text,
            "data": data,
        })
    }
}

/// How many alerts and events a message has or waits for; a test
/// message counts as an alert.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub alerts: usize,
    pub events: usize,
}

impl Tally {
    fn count(&mut self, about: &About) {
        match about {
            About::Event { .. } => self.events += 1,
            About::Alert(_) | About::Test => self.alerts += 1,
        }
    }

    fn of(lines: &[Line]) -> Tally {
        let mut tally = Tally::default();
        for line in lines {
            tally.count(&line.about);
        }
        tally
    }

    fn plus(self, other: Tally) -> Tally {
        Tally {
            alerts: self.alerts + other.alerts,
            events: self.events + other.events,
        }
    }

    pub fn total(self) -> usize {
        self.alerts + self.events
    }

    /// The tally in words: "1 alert", "3 events", "2 alerts and 1 event".
    pub fn words(self) -> String {
        self.phrase("")
    }

    /// What a message leaves out, in words: "1 more alert and 2 more
    /// events".
    fn more(self) -> String {
        self.phrase("more ")
    }

    fn phrase(self, more: &str) -> String {
        let part = |count: usize, one: &str, many: &str| match count {
            1 => format!("1 {more}{one}"),
            count => format!("{count} {more}{many}"),
        };
        match (self.alerts, self.events) {
            (alerts, 0) => part(alerts, "alert", "alerts"),
            (0, events) => part(events, "event", "events"),
            (alerts, events) => format!(
                "{} and {}",
                part(alerts, "alert", "alerts"),
                part(events, "event", "events")
            ),
        }
    }
}

/// How one try of a message went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tried {
    Sent,
    /// Why it failed, with no secret in it.
    Failed(String),
    /// Why the service refused it with a status that fails again unchanged,
    /// a 4xx other than 408, 425 and 429, with no secret in it. The message
    /// is not tried again.
    Refused(String),
    /// The service set a wait of `after` seconds before the next try, as a
    /// 429 does; `why` is what it said, with no secret in it. Such a try is
    /// not one of the three.
    Limited {
        after: u64,
        why: String,
    },
}

/// A message being tried.
#[derive(Debug)]
struct Attempt {
    lines: Vec<Line>,
    /// What came past MAX_LINES, counted but not kept.
    overflow: Tally,
    /// The tries that failed or sent it.
    tries: u8,
    first: u64,
    due: u64,
    /// Whether the sender has it now.
    out: bool,
    /// What the service said when it last made the message wait, until
    /// a try without such a reply.
    limited: Option<String>,
}

impl Attempt {
    fn tally(&self) -> Tally {
        Tally::of(&self.lines).plus(self.overflow)
    }
}

/// What the outbox keeps for one channel.
#[derive(Debug, Default)]
struct Queue {
    trying: Option<Attempt>,
    waiting: Vec<Line>,
    overflow: Tally,
    /// No new message starts before this time: a minute after the last.
    open_at: u64,
    last: Option<Last>,
}

impl Queue {
    fn push(&mut self, line: Line) {
        if self.waiting.len() < MAX_LINES {
            self.waiting.push(line);
        } else {
            self.overflow.count(&line.about);
        }
    }

    /// Moves the lines waiting into the message being tried, as far as it
    /// has room for them.
    fn absorb(&mut self) {
        let Some(attempt) = &mut self.trying else {
            return;
        };
        for line in self.waiting.drain(..) {
            if attempt.lines.len() < MAX_LINES {
                attempt.lines.push(line);
            } else {
                attempt.overflow.count(&line.about);
            }
        }
        attempt.overflow = attempt.overflow.plus(self.overflow);
        self.overflow = Tally::default();
    }
}

/// What a reading of the country rules' counter came to: the summary of
/// the day before, when a new day began with drops to report, and why the
/// counter could not be read, when it could not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folded {
    pub summary: Option<String>,
    pub problem: Option<String>,
}

/// How a channel's last message went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Last {
    Sent {
        time: u64,
        count: Tally,
    },
    Failed {
        time: u64,
        count: Tally,
        /// The tries it had: one when the service refused it outright.
        tries: u8,
        error: String,
    },
}

/// A number of tries in words: "1 try", "3 tries".
pub fn tries_words(tries: u8) -> String {
    match tries {
        1 => "1 try".to_owned(),
        tries => format!("{tries} tries"),
    }
}

/// What the Alerts page says of a channel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// What waits for a message, or is in the one being tried.
    pub pending: Tally,
    /// When the next try starts; none while one is under way or nothing
    /// waits.
    pub due: Option<u64>,
    /// The try under way or next, once a message is out or has failed.
    pub trying: Option<u8>,
    /// What the service said when it made the message being tried
    /// wait.
    pub limited: Option<String>,
    pub last: Option<Last>,
}

/// A message due to go, as the sender takes it.
#[derive(Debug, Clone)]
pub struct Delivery {
    pub channel: u32,
    pub admin: String,
    pub target: Target,
    /// The mail server, for an email channel.
    pub mail: Option<MailServer>,
    pub subject: String,
    pub text: String,
    /// Each line of the message as [`Line::json`] gives it, for a webhook.
    pub events: Vec<Value>,
    pub count: Tally,
    /// How many of `count` came past MAX_LINES and are not in `events`.
    pub omitted: usize,
    pub try_number: u8,
    /// Names the message among all the channels' messages: its channel and
    /// the time of its first try, the same at every try.
    pub key: String,
}

/// A message that is done, sent or dropped, for the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub admin: String,
    pub kind: &'static str,
    pub label: String,
    pub count: Tally,
    pub tries: u8,
    /// Why the last try failed, when the message was dropped.
    pub error: Option<String>,
}

/// The country rules' drops counted toward one UTC day's summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Drops {
    /// The day, as days since 1970-01-01 UTC.
    pub day: u64,
    pub packets: u64,
    pub bytes: u64,
}

/// What the country rules' counter said when it was read and reset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Counter {
    /// The rules are off or on legacy iptables, so there is no counter.
    Absent,
    /// What it counted since it was last read.
    Read { packets: u64, bytes: u64 },
    /// Why it could not be read.
    Unreadable(String),
}

/// What admins chose, the mail server, the outbox and the day's drops.
pub struct Alerts {
    path: PathBuf,
    file: AlertFile,
    environment_mail: Option<MailServer>,
    /// What messages call the panel: its host name.
    server: String,
    queues: BTreeMap<u32, Queue>,
    drops_path: PathBuf,
    drops: Drops,
    /// Packets and bytes the readings of the country rules' counter took
    /// since the helper started, for the metrics, which add what the counter
    /// shows now.
    drops_since_start: (u64, u64),
    /// When the country rules' counter is next read: the next whole hour.
    next_fold: u64,
    /// Wakes the sender when an alert is raised.
    wake: Option<Sender<()>>,
}

/// The choices in alerts.json at `path`; none when there is no file. A file
/// of another format version, with unknown fields, an admin name that is not
/// canonical, a channel ID used twice or a target the panel would not write
/// is refused, never repaired.
fn read_file(path: &Path) -> Result<AlertFile, String> {
    match fs::read(path) {
        Ok(bytes) => {
            let mut bytes = bytes;
            let parsed: Result<AlertFile, String> = serde_json::from_slice(&bytes)
                .map_err(|error| format!("{}: {error}", path.display()));
            bytes.zeroize();
            let file = parsed?;
            check_file(&file).map_err(|error| format!("{}: {error}", path.display()))?;
            Ok(file)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(AlertFile {
            version: FORMAT_VERSION,
            next_id: 1,
            admins: BTreeMap::new(),
            mail: None,
        }),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

impl Alerts {
    /// Reads alerts.json at `path` and the day's drops at `drops_path`;
    /// missing files are no choices and no drops. A file of another format
    /// version, with unknown fields, an admin name that is not canonical, a
    /// channel ID used twice or a target the panel would not write is
    /// refused, never repaired.
    pub fn open(
        path: &Path,
        drops_path: &Path,
        environment_mail: Option<MailServer>,
        server: String,
        wake: Option<Sender<()>>,
        now: u64,
    ) -> Result<Alerts, String> {
        let file = read_file(path)?;
        let drops = match fs::read(drops_path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| format!("{}: {error}", drops_path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => Drops {
                day: now / DAY,
                packets: 0,
                bytes: 0,
            },
            Err(error) => return Err(format!("{}: {error}", drops_path.display())),
        };
        Ok(Alerts {
            path: path.to_owned(),
            file,
            environment_mail,
            server,
            queues: BTreeMap::new(),
            drops_path: drops_path.to_owned(),
            drops,
            drops_since_start: (0, 0),
            next_fold: (now / HOUR + 1) * HOUR,
            wake,
        })
    }

    /// Packets and bytes the readings of the country rules' counter took
    /// since the helper started.
    pub fn drops_since_start(&self) -> (u64, u64) {
        self.drops_since_start
    }

    /// Reads alerts.json again, after a primary's copy replaced it; the
    /// alerts waiting to go and the day's drops stay as they are.
    pub fn reread(&mut self) -> Result<(), String> {
        self.file = read_file(&self.path)?;
        Ok(())
    }

    fn save(&self) -> Result<(), String> {
        let mut json = serde_json::to_vec_pretty(&self.file)
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        let written = files::write_private(&self.path, &json);
        json.zeroize();
        written
    }

    /// What `admin` chose; none when they have chosen nothing.
    pub fn choice(&self, admin: &str) -> Option<&Choice> {
        self.file.admins.get(admin)
    }

    /// Replaces the topics sent to `admin`, who has then decided on
    /// every topic.
    pub fn set_topics(&mut self, admin: &str, topics: BTreeSet<Topic>) -> Result<(), String> {
        let choice = self.file.admins.entry(admin.to_owned()).or_default();
        choice.topics = topics;
        choice.decided = Topic::ALL.into_iter().collect();
        self.save()
    }

    /// Adds a channel for `admin` and returns its ID, or why it was
    /// refused.
    pub fn add(
        &mut self,
        admin: &str,
        target: Target,
        events: Events,
        now: u64,
    ) -> Result<Result<u32, String>, String> {
        let id = self.file.next_id;
        let choice = self.file.admins.entry(admin.to_owned()).or_default();
        if choice.channels.len() >= MAX_CHANNELS {
            return Ok(Err(format!(
                "you have {MAX_CHANNELS} channels, the most allowed; remove one first"
            )));
        }
        if choice
            .channels
            .iter()
            .any(|channel| channel.target == target)
        {
            return Ok(Err("you have that channel already".to_owned()));
        }
        let Some(next) = id.checked_add(1) else {
            return Err("the channel IDs have run out".to_owned());
        };
        choice.channels.push(Channel {
            id,
            target,
            added: now,
            events: Some(events),
        });
        self.file.next_id = next;
        self.save()?;
        Ok(Ok(id))
    }

    /// Replaces the events `admin`'s channel `id` takes; the channel, when
    /// they have it.
    pub fn set_events(
        &mut self,
        admin: &str,
        id: u32,
        events: Events,
    ) -> Result<Option<&Channel>, String> {
        let Some(channel) = self
            .file
            .admins
            .get_mut(admin)
            .and_then(|choice| choice.channels.iter_mut().find(|channel| channel.id == id))
        else {
            return Ok(None);
        };
        channel.events = Some(events);
        self.save()?;
        Ok(self.channel(admin, id))
    }

    /// Records `room_id` as the room `admin`'s Matrix channel `id` joined,
    /// saving the channel when the ID moved, as an alias that points at
    /// another room makes it; the channel's label, when they have it.
    pub fn rejoined(
        &mut self,
        admin: &str,
        id: u32,
        room_id: &str,
    ) -> Result<Option<String>, String> {
        let Some(channel) = self
            .file
            .admins
            .get_mut(admin)
            .and_then(|choice| choice.channels.iter_mut().find(|channel| channel.id == id))
        else {
            return Ok(None);
        };
        let moved = match &mut channel.target {
            Target::Matrix { room_id: known, .. } if known != room_id => {
                *known = room_id.to_owned();
                true
            }
            _unmoved => false,
        };
        let label = channel.target.label();
        if moved {
            self.save()?;
        }
        Ok(Some(label))
    }

    /// The audit actions some channel takes, owner's or not.
    pub fn wanted_actions(&self) -> BTreeSet<String> {
        self.file
            .admins
            .values()
            .flat_map(|choice| &choice.channels)
            .filter_map(|channel| channel.events.as_ref())
            .flat_map(|events| events.actions.iter().cloned())
            .collect()
    }

    /// Removes `admin`'s channel `id` and what waits for it; the channel,
    /// when they had it.
    pub fn remove(&mut self, admin: &str, id: u32) -> Result<Option<Channel>, String> {
        let Some(choice) = self.file.admins.get_mut(admin) else {
            return Ok(None);
        };
        let Some(index) = choice.channels.iter().position(|channel| channel.id == id) else {
            return Ok(None);
        };
        let removed = choice.channels.remove(index);
        self.queues.remove(&id);
        self.save()?;
        Ok(Some(removed))
    }

    /// Forgets everything `admin` chose, for an admin who was removed.
    pub fn forget(&mut self, admin: &str) -> Result<(), String> {
        let Some(choice) = self.file.admins.remove(admin) else {
            return Ok(());
        };
        for channel in &choice.channels {
            self.queues.remove(&channel.id);
        }
        self.save()
    }

    /// The mail server in force: the environment's, else the panel's.
    pub fn mail(&self) -> Option<&MailServer> {
        match &self.environment_mail {
            Some(server) => Some(server),
            None => self.file.mail.as_ref(),
        }
    }

    pub fn mail_from_environment(&self) -> bool {
        self.environment_mail.is_some()
    }

    /// The mail server the panel saved, which the environment's overrides.
    pub fn saved_mail(&self) -> Option<&MailServer> {
        self.file.mail.as_ref()
    }

    /// Replaces the panel's mail server, or removes it.
    pub fn set_mail(&mut self, server: Option<MailServer>) -> Result<(), String> {
        self.file.mail = server;
        self.save()
    }

    /// Queues `text` about `topic` for each channel of every admin the
    /// topic goes to, as [`Choice::takes`] says with `owner` telling the
    /// owners, and whom `reaches` lets hear of it, and wakes the sender;
    /// how many channels it went to.
    pub fn raise(
        &mut self,
        now: u64,
        topic: Topic,
        text: &str,
        reaches: &dyn Fn(&str) -> bool,
        owner: &dyn Fn(&str) -> bool,
    ) -> usize {
        let mut queued = 0;
        for (admin, choice) in &self.file.admins {
            if !choice.takes(topic, owner(admin)) || !reaches(admin) {
                continue;
            }
            for channel in &choice.channels {
                self.queues.entry(channel.id).or_default().push(Line {
                    time: now,
                    about: About::Alert(topic),
                    text: text.to_owned(),
                    data: None,
                });
                queued += 1;
            }
        }
        if queued > 0 {
            self.wake();
        }
        queued
    }

    /// Queues `line`, a live event or an audit line that is `event`, for
    /// each channel that takes it of every admin `reaches` lets hear of it,
    /// and wakes the sender; how many channels it went to.
    pub fn raise_event(
        &mut self,
        event: Taken<'_>,
        line: &Line,
        reaches: &dyn Fn(&str) -> bool,
    ) -> usize {
        let mut queued = 0;
        for (admin, choice) in &self.file.admins {
            if !reaches(admin) {
                continue;
            }
            for channel in &choice.channels {
                if channel
                    .events
                    .as_ref()
                    .is_some_and(|events| events.takes(event))
                {
                    self.queues
                        .entry(channel.id)
                        .or_default()
                        .push(line.clone());
                    queued += 1;
                }
            }
        }
        if queued > 0 {
            self.wake();
        }
        queued
    }

    /// Queues a test message for `admin`'s channel `id` and wakes the
    /// sender; whether they have that channel.
    pub fn test(&mut self, admin: &str, id: u32, now: u64) -> bool {
        let owned = self
            .file
            .admins
            .get(admin)
            .is_some_and(|choice| choice.channels.iter().any(|channel| channel.id == id));
        if !owned {
            return false;
        }
        let text = format!(
            "A test message from the admin panel at {}, sent from the Alerts page.",
            self.server
        );
        self.queues.entry(id).or_default().push(Line {
            time: now,
            about: About::Test,
            text,
            data: None,
        });
        self.wake();
        true
    }

    /// What wakes the sender, for others with lines for it.
    pub fn waker(&self) -> Option<Sender<()>> {
        self.wake.clone()
    }

    fn wake(&self) {
        if let Some(wake) = &self.wake
            && let Err(error) = wake.send(())
        {
            crate::console::log_warn!("helper", "the alert sender could not be woken: {error}");
        }
    }

    /// The messages due at `now`, which the sender now has. A channel that
    /// may start a message starts one with what waits for it.
    pub fn take_due(&mut self, now: u64) -> Vec<Delivery> {
        let mail = self.mail().cloned();
        let owners: BTreeMap<u32, (String, Target)> = self
            .file
            .admins
            .iter()
            .flat_map(|(admin, choice)| {
                choice
                    .channels
                    .iter()
                    .map(move |channel| (channel.id, (admin.clone(), channel.target.clone())))
            })
            .collect();
        self.queues.retain(|id, _queue| owners.contains_key(id));
        let mut due = Vec::new();
        for (id, queue) in &mut self.queues {
            if queue.trying.is_none() && !queue.waiting.is_empty() && now >= queue.open_at {
                queue.trying = Some(Attempt {
                    lines: std::mem::take(&mut queue.waiting),
                    overflow: std::mem::take(&mut queue.overflow),
                    tries: 0,
                    first: now,
                    due: now,
                    out: false,
                    limited: None,
                });
            }
            if queue.trying.as_ref().is_some_and(|attempt| {
                (attempt.tries > 0 || attempt.limited.is_some()) && !attempt.out
            }) {
                queue.absorb();
            }
            let Some(attempt) = &mut queue.trying else {
                continue;
            };
            if attempt.out || attempt.due > now {
                continue;
            }
            let Some((admin, target)) = owners.get(id) else {
                continue;
            };
            attempt.out = true;
            let (subject, text) = compose(
                &self.server,
                &attempt.lines,
                attempt.overflow,
                target.max_text(),
            );
            due.push(Delivery {
                channel: *id,
                admin: admin.clone(),
                target: target.clone(),
                mail: match target {
                    Target::Email { .. } => mail.clone(),
                    Target::Ntfy { .. }
                    | Target::Telegram { .. }
                    | Target::Webhook { .. }
                    | Target::Teams { .. }
                    | Target::Gotify { .. }
                    | Target::Pushover { .. }
                    | Target::Matrix { .. } => None,
                },
                subject,
                text,
                events: attempt.lines.iter().map(Line::json).collect(),
                count: attempt.tally(),
                omitted: attempt.overflow.total(),
                try_number: attempt.tries + 1,
                key: format!("{id}-{}", attempt.first),
            });
        }
        due
    }

    /// Records how the try of channel `channel`'s message went. A message
    /// that was sent, that the service refused, or whose last try failed, is
    /// done, and what to audit of it comes back; a failed try before the
    /// last is tried again later, and a message the service made wait is
    /// tried again when that wait ends, that try not counted.
    pub fn finish(&mut self, now: u64, channel: u32, tried: Tried) -> Option<Report> {
        let (admin, target) = self.file.admins.iter().find_map(|(admin, choice)| {
            choice
                .channels
                .iter()
                .find(|known| known.id == channel)
                .map(|known| (admin.clone(), known.target.clone()))
        })?;
        let queue = self.queues.get_mut(&channel)?;
        let attempt = queue.trying.as_mut()?;
        attempt.out = false;
        let error = match tried {
            Tried::Limited { after, why } => {
                attempt.due = now.saturating_add(after);
                attempt.limited = Some(why);
                return None;
            }
            Tried::Sent => {
                attempt.tries += 1;
                None
            }
            Tried::Failed(error) => {
                attempt.tries += 1;
                attempt.limited = None;
                match RETRY_AFTER.get(usize::from(attempt.tries) - 1) {
                    Some(after) => {
                        attempt.due = attempt.first + after;
                        return None;
                    }
                    None => Some(error),
                }
            }
            Tried::Refused(error) => {
                attempt.tries += 1;
                attempt.limited = None;
                Some(error)
            }
        };
        let tries = attempt.tries;
        let count = attempt.tally();
        queue.trying = None;
        queue.open_at = now + COMBINE_SECONDS;
        queue.last = Some(match &error {
            None => Last::Sent { time: now, count },
            Some(error) => Last::Failed {
                time: now,
                count,
                tries,
                error: error.clone(),
            },
        });
        Some(Report {
            admin,
            kind: target.kind(),
            label: target.label(),
            count,
            tries,
            error,
        })
    }

    /// When the outbox next has a message due; none when nothing waits.
    pub fn next_due(&self) -> Option<u64> {
        self.queues
            .values()
            .filter_map(|queue| match &queue.trying {
                Some(attempt) if !attempt.out => Some(attempt.due),
                Some(_out) => None,
                None if !queue.waiting.is_empty() => Some(queue.open_at),
                None => None,
            })
            .min()
    }

    /// What the Alerts page says of channel `id`.
    pub fn status(&self, id: u32) -> Status {
        let Some(queue) = self.queues.get(&id) else {
            return Status::default();
        };
        let waiting = Tally::of(&queue.waiting).plus(queue.overflow);
        match &queue.trying {
            Some(attempt) => Status {
                pending: attempt.tally().plus(waiting),
                due: (!attempt.out).then_some(attempt.due),
                trying: (attempt.out || attempt.tries > 0).then_some(attempt.tries + 1),
                limited: attempt.limited.clone(),
                last: queue.last.clone(),
            },
            None => Status {
                pending: waiting,
                due: (waiting.total() > 0).then_some(queue.open_at),
                trying: None,
                limited: None,
                last: queue.last.clone(),
            },
        }
    }

    /// When the country rules' counter is next due to be read.
    pub fn next_fold(&self) -> u64 {
        self.next_fold
    }

    /// Adds what the country rules' counter counted since it was last read
    /// to the day's drops; on the first reading of a new UTC day, raises the
    /// summary of the day before for those `reaches` lets hear of it. A
    /// counter that could not be read adds nothing, and why comes back in
    /// what this returns once the day's drops are saved.
    pub fn fold(
        &mut self,
        now: u64,
        counter: Counter,
        reaches: &dyn Fn(&str) -> bool,
    ) -> Result<Folded, String> {
        self.next_fold = (now / HOUR + 1) * HOUR;
        let mut problem = None;
        match counter {
            Counter::Read { packets, bytes } => {
                self.drops.packets = self.drops.packets.saturating_add(packets);
                self.drops.bytes = self.drops.bytes.saturating_add(bytes);
                let (total_packets, total_bytes) = self.drops_since_start;
                self.drops_since_start = (
                    total_packets.saturating_add(packets),
                    total_bytes.saturating_add(bytes),
                );
            }
            Counter::Absent => {}
            Counter::Unreadable(error) => {
                problem = Some(format!(
                    "the country rules' drop counter could not be read: {error}"
                ));
            }
        }
        let today = now / DAY;
        let mut summary = None;
        if self.drops.day != today {
            if self.drops.packets > 0 {
                let text = drop_summary(&self.drops);
                self.raise(now, Topic::CountryDrops, &text, reaches, &|_admin| false);
                summary = Some(text);
            }
            self.drops = Drops {
                day: today,
                packets: 0,
                bytes: 0,
            };
        }
        let json = serde_json::to_vec(&self.drops)
            .map_err(|error| format!("{}: {error}", self.drops_path.display()))?;
        files::write_private(&self.drops_path, &json)?;
        Ok(Folded { summary, problem })
    }

    /// `admin`'s channel `id`, when they have it.
    pub fn channel(&self, admin: &str, id: u32) -> Option<&Channel> {
        self.file
            .admins
            .get(admin)?
            .channels
            .iter()
            .find(|channel| channel.id == id)
    }
}

/// Checks a file read back: its version, canonical admin names, channel
/// IDs below the next one and used once, at most MAX_CHANNELS each, and
/// targets and a mail server the panel would write.
fn check_file(file: &AlertFile) -> Result<(), String> {
    if file.version != FORMAT_VERSION {
        return Err(format!(
            "format version {} is not the version {FORMAT_VERSION} this panel reads",
            file.version
        ));
    }
    let mut ids = BTreeSet::new();
    for (admin, choice) in &file.admins {
        if store::canonical_name(admin)? != *admin {
            return Err(format!("the admin name '{admin}' is not in lower case"));
        }
        if choice.channels.len() > MAX_CHANNELS {
            return Err(format!("{admin} has more than {MAX_CHANNELS} channels"));
        }
        for channel in &choice.channels {
            if channel.id >= file.next_id || !ids.insert(channel.id) {
                return Err(format!(
                    "the channel ID {} is used twice or is not below the next ID",
                    channel.id
                ));
            }
            check_target(&channel.target)
                .map_err(|error| format!("{admin}'s channel {}: {error}", channel.id))?;
            let actions = channel.events.iter().flat_map(|events| &events.actions);
            for action in actions {
                if !audit_actions::takeable(action) {
                    return Err(format!(
                        "{admin}'s channel {} takes {action}, which is not an audit action a \
                         channel can take",
                        channel.id
                    ));
                }
            }
        }
    }
    if let Some(server) = &file.mail {
        check_mail(server).map_err(|error| format!("the mail server: {error}"))?;
    }
    Ok(())
}

/// The summary of a day's drops.
fn drop_summary(drops: &Drops) -> String {
    let day = clock::rfc3339(drops.day * DAY);
    let date = match day.get(..10) {
        Some(date) => date,
        None => day.as_str(),
    };
    let packets = match drops.packets {
        1 => "1 packet".to_owned(),
        packets => format!("{} packets", units::count(packets)),
    };
    format!(
        "The country rules dropped {packets} ({}) on {date} (UTC).",
        units::amount(drops.bytes)
    )
}

/// The hour and minute of `time`, UTC.
pub(crate) fn clock_time(time: u64) -> String {
    let text = clock::rfc3339(time);
    match text.get(11..16) {
        Some(time) => time.to_owned(),
        None => text,
    }
}

/// A message's subject and text: its lines, each starting with its UTC time
/// and set apart by a blank line, as many whole lines as fit in `max`
/// characters, and how many more there were, `overflow` among them.
pub fn compose(server: &str, lines: &[Line], overflow: Tally, max: usize) -> (String, String) {
    let subject = match (lines, overflow.total()) {
        ([line], 0) => match &line.about {
            About::Alert(topic) => format!("{server}: {}", topic.heading()),
            About::Event { heading, .. } => format!("{server}: {heading}"),
            About::Test => format!("{server}: test message"),
        },
        _ => format!("{server}: {}", Tally::of(lines).plus(overflow).words()),
    };
    // What the message leaves out when it shows its first n lines, by n.
    let mut unshown = vec![overflow; lines.len() + 1];
    for (index, line) in lines.iter().enumerate().rev() {
        let mut tally = unshown[index + 1];
        tally.count(&line.about);
        unshown[index] = tally;
    }
    let tail = |shown: usize| match unshown[shown].total() {
        0 => String::new(),
        _more => format!("\n\nand {}", unshown[shown].more()),
    };
    let room = |shown: usize| max.saturating_sub(tail(shown).chars().count());
    let mut text = String::new();
    let mut length = 0;
    let mut shown = 0;
    for line in lines {
        let entry = format!("{} UTC  {}", clock_time(line.time), line.text);
        let separator = if shown > 0 { BETWEEN.len() } else { 0 };
        let entry_length = entry.chars().count();
        if length + separator + entry_length > room(shown + 1) {
            if shown == 0 {
                let cut: String = entry.chars().take(room(1).saturating_sub(1)).collect();
                text.push_str(&cut);
                text.push('…');
                shown = 1;
            }
            break;
        }
        if separator > 0 {
            text.push_str(BETWEEN);
        }
        text.push_str(&entry);
        length += separator + entry_length;
        shown += 1;
    }
    text.push_str(&tail(shown));
    (subject, text)
}

/// What sets one line of a message apart from the next: a blank line.
pub const BETWEEN: &str = "\n\n";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    const NOW: u64 = 1_795_000_000;

    fn open_at(dir: &TestDir, now: u64) -> Alerts {
        Alerts::open(
            &dir.path().join("alerts.json"),
            &dir.path().join("country-drops.json"),
            None,
            "vpn.example.com".to_owned(),
            None,
            now,
        )
        .unwrap()
    }

    fn open(dir: &TestDir) -> Alerts {
        open_at(dir, NOW)
    }

    fn hook(n: u32) -> Target {
        webhook(
            &format!("https://hooks.example.com/alerts/{n}-abcdefghijkl"),
            "",
            "",
        )
        .unwrap()
    }

    fn everyone(_admin: &str) -> bool {
        true
    }

    fn nobody(_admin: &str) -> bool {
        false
    }

    fn failed(why: &str) -> Tried {
        Tried::Failed(why.to_owned())
    }

    #[test]
    fn choices_survive_a_save_and_a_reload() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        alerts
            .set_topics("alex", BTreeSet::from([Topic::Blocks, Topic::SignIns]))
            .unwrap();
        let id = alerts
            .add("alex", hook(1), Events::default(), NOW)
            .unwrap()
            .unwrap();
        let topic = ntfy("", "panel-alerts-4f9c2b7a", "tk_abcdefghijklmnop").unwrap();
        alerts
            .add("alex", topic, Events::default(), NOW)
            .unwrap()
            .unwrap();
        let reloaded = open(&dir);
        let choice = reloaded.choice("alex").unwrap();
        assert_eq!(
            choice.topics,
            BTreeSet::from([Topic::Blocks, Topic::SignIns])
        );
        assert_eq!(choice.channels.len(), 2);
        assert_eq!(choice.channels[0].id, id);
        assert_eq!(
            choice.channels[1].target.label(),
            "ntfy.sh, topic …2b7a, with an access token"
        );
    }

    #[test]
    fn a_file_the_panel_would_not_write_is_refused() {
        let dir = TestDir::new();
        let path = dir.path().join("alerts.json");
        for bad in [
            r#"{"version":2,"next_id":1,"admins":{},"mail":null}"#,
            r#"{"version":1,"next_id":1,"admins":{},"mail":null,"extra":1}"#,
            r#"{"version":1,"next_id":1,"admins":{"Alex":{"topics":[],"channels":[]}},"mail":null}"#,
            r#"{"version":1,"next_id":2,"admins":{"alex":{"topics":[],"channels":[{"id":1,"added":0,"target":{"kind":"email","address":"a@example.com"}},{"id":1,"added":0,"target":{"kind":"email","address":"b@example.com"}}]}},"mail":null}"#,
            r#"{"version":1,"next_id":2,"admins":{"alex":{"topics":[],"channels":[{"id":1,"added":0,"target":{"kind":"webhook","url":"http://203.0.113.5/hook"}}]}},"mail":null}"#,
            "not json",
        ] {
            fs::write(&path, bad).unwrap();
            let opened = Alerts::open(
                &path,
                &dir.path().join("country-drops.json"),
                None,
                "vpn.example.com".to_owned(),
                None,
                NOW,
            );
            assert!(opened.is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn secrets_stay_in_the_root_only_file() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        let key = "sample-key-of-a-telegram-bot";
        let bot = telegram(&format!("123456789:{key}"), "-1001234567890").unwrap();
        alerts
            .add("alex", bot, Events::default(), NOW)
            .unwrap()
            .unwrap();
        let text = fs::read_to_string(dir.path().join("alerts.json")).unwrap();
        assert!(text.contains(key), "{text}");
        let shown = format!("{:?}", alerts.choice("alex").unwrap());
        assert!(!shown.contains(key), "{shown}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join("alerts.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn channels_are_capped_and_never_twice() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        for n in 0..10 {
            alerts
                .add("alex", hook(n), Events::default(), NOW)
                .unwrap()
                .unwrap();
        }
        let refused = alerts
            .add("alex", hook(10), Events::default(), NOW)
            .unwrap()
            .unwrap_err();
        assert!(refused.contains("10 channels"), "{refused}");
        alerts
            .add("sam", hook(0), Events::default(), NOW)
            .unwrap()
            .unwrap();
        let again = alerts
            .add("sam", hook(0), Events::default(), NOW)
            .unwrap()
            .unwrap_err();
        assert!(again.contains("already"), "{again}");
    }

    #[test]
    fn channel_entries_are_checked() {
        assert!(ntfy("", "alerts", "").is_ok());
        assert!(ntfy("https://ntfy.example.com/", "alerts", "").is_ok());
        assert!(ntfy("", "two words", "").is_err());
        assert!(ntfy("", "", "").is_err());
        assert!(ntfy("ftp://ntfy.example.com", "alerts", "").is_err());
        assert!(ntfy("", "alerts", "has space").is_err());
        let token = "123456789:sample-key-of-a-telegram-bot";
        assert!(telegram(token, "123456789").is_ok());
        assert!(telegram(token, "@panel_alerts").is_ok());
        assert!(telegram(token, "me").is_err());
        assert!(telegram("123456789", "123456789").is_err());
        assert!(telegram("bot:sample-key-of-a-telegram-bot", "1").is_err());
        assert!(email("alex@example.com").is_ok());
        assert!(email("not an address").is_err());
        assert!(email("alex@example.com\r\nBcc: mallory@example.com").is_err());
    }

    #[test]
    fn urls_are_https_or_http_to_private_networks() {
        for good in [
            "https://hooks.example.com/services/T0/B0/x",
            "https://203.0.113.5:8443/hook",
            "http://192.168.1.10:8123/api/webhook/panel",
            "http://10.0.0.2/message?token=abc",
            "http://[fd00::5]:8080/hook",
            "http://homeassistant.lan:8123/api/webhook/panel",
        ] {
            assert!(parse_url(good).is_ok(), "refused {good}");
        }
        for bad in [
            "http://203.0.113.5/hook",
            "http://[2001:db8::1]/hook",
            "http://127.0.0.1/hook",
            "https://user:pass@hooks.example.com/x",
            "https://hooks.example.com/x#part",
            "hooks.example.com/x",
            "https://hooks.example.com:0/x",
            "https://hooks.example.com:99999/x",
            "https://hooks.example.com/a b",
            "https://[fd00::5/hook",
        ] {
            assert!(parse_url(bad).is_err(), "accepted {bad}");
        }
        let url = parse_url("http://192.168.1.10:8123/api").unwrap();
        assert_eq!((url.secure, url.port), (false, 8123));
        assert!(
            webhook("http://192.168.1.10/x", "", "")
                .unwrap()
                .unencrypted()
        );
        assert!(!hook(1).unencrypted());
    }

    #[test]
    fn labels_show_no_secret_in_full() {
        let bot = telegram("123456789:sample-key-of-a-telegram-bot", "-100123").unwrap();
        assert_eq!(bot.label(), "chat -100123");
        let discord = webhook(
            "https://discord.com/api/webhooks/1234/abcdefghijklmnopXYZ9",
            "",
            "",
        )
        .unwrap();
        assert_eq!(discord.label(), "discord.com …XYZ9");
        let signed = webhook(
            "https://hooks.example.com/x/abcdefghijklmnop",
            "tok_abcdefghijkl",
            "whsec_abcdefghijkl",
        )
        .unwrap();
        assert_eq!(
            signed.label(),
            "hooks.example.com …mnop, with a bearer token, signed"
        );
        assert!(webhook("https://hooks.example.com/x", "two words", "").is_err());
        let short = ntfy("http://192.168.1.4", "short", "").unwrap();
        assert_eq!(short.label(), "192.168.1.4, topic …");
    }

    #[test]
    fn teams_gotify_pushover_and_matrix_channels_are_checked_and_kept() {
        let flow = "https://prod-12.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/\
                    invoke?api-version=2016-06-01&sig=Zq9Ylk3mB7Tx0Rf";
        let teams_channel = teams(flow).unwrap();
        assert_eq!(
            teams_channel.label(),
            "prod-12.westus.logic.azure.com:443 …x0Rf"
        );
        assert!(teams("prod-12.westus.logic.azure.com/workflows").is_err());

        let app = gotify("https://gotify.example.com/", "AbCdEfGhIjK1234", "8").unwrap();
        assert_eq!(app.label(), "gotify.example.com, app …1234, priority 8");
        let default = gotify("http://192.168.1.9:8080", "AbCdEfGhIjK1234", "").unwrap();
        assert_eq!(
            default.label(),
            "192.168.1.9:8080, app …1234, the app's priority"
        );
        assert!(default.unencrypted() && !app.unencrypted());
        for (server, token, priority) in [
            ("https://gotify.example.com", "AbCdEfGhIjK1234", "11"),
            ("https://gotify.example.com", "AbCdEfGhIjK1234", "-1"),
            ("https://gotify.example.com", "two words", "5"),
            ("https://gotify.example.com", "", "5"),
            ("https://gotify.example.com?x=1", "AbCdEfGhIjK1234", "5"),
            ("", "AbCdEfGhIjK1234", "5"),
        ] {
            assert!(
                gotify(server, token, priority).is_err(),
                "accepted {server} {token} {priority}"
            );
        }

        let user = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG";
        let token = "azGDORePK8gMaC0QOYAMyEEuzJnyUi";
        let push = pushover(user, token, "0").unwrap();
        assert_eq!(push.label(), "user …VRsG, priority Normal");
        assert!(!push.unencrypted());
        assert!(pushover(user, token, "2").is_err());
        assert!(pushover(user, token, "").is_err());
        assert!(pushover(&user[1..], token, "0").is_err());
        assert!(pushover(user, &format!("{}-", &token[1..]), "0").is_err());

        let room = matrix_room(
            "https://matrix.example.org",
            "#alerts:example.org",
            "syt_abc_def",
        )
        .unwrap();
        let joined = room.clone().joined("!Kq2Vx9:example.org").unwrap();
        assert_eq!(
            joined.label(),
            "matrix.example.org, room #alerts:example.org"
        );
        assert!(room.clone().joined("#alerts:example.org").is_err());
        assert!(room.joined("! spaced").is_err());
        assert!(matrix_room("https://matrix.example.org", "!opaqueid", "syt_abc").is_ok());
        for bad in [
            "alerts",
            "#alerts",
            "#:example.org",
            "!",
            "#a b:example.org",
        ] {
            assert!(
                matrix_room("https://matrix.example.org", bad, "syt_abc").is_err(),
                "accepted {bad}"
            );
        }
        assert!(matrix_room("https://matrix.example.org", "!abc", "").is_err());

        let dir = TestDir::new();
        let mut alerts = open(&dir);
        for target in [teams_channel, app, default, push, joined] {
            alerts
                .add("alex", target, Events::default(), NOW)
                .unwrap()
                .unwrap();
        }
        let kinds: Vec<&str> = open(&dir)
            .choice("alex")
            .unwrap()
            .channels
            .iter()
            .map(|channel| channel.target.kind())
            .collect();
        assert_eq!(
            kinds,
            ["Microsoft Teams", "Gotify", "Gotify", "Pushover", "Matrix"]
        );
    }

    #[test]
    fn the_environments_mail_server_is_read_and_checked() {
        fn get(
            pairs: &'static [(&'static str, &'static str)],
        ) -> impl Fn(&str) -> Option<OsString> {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _value)| *key == name)
                    .map(|(_key, value)| OsString::from(*value))
            }
        }
        assert_eq!(environment_mail(&get(&[])).unwrap(), None);
        let server = environment_mail(&get(&[
            ("PANEL_SMTP_HOST", "smtp.example.com"),
            ("PANEL_SMTP_USER", "alerts@example.com"),
            ("PANEL_SMTP_PASSWORD", "correct horse"),
            ("PANEL_SMTP_FROM", "alerts@example.com"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!((server.port, server.security), (587, Security::Starttls));
        let tls = environment_mail(&get(&[
            ("PANEL_SMTP_HOST", "smtp.example.com"),
            ("PANEL_SMTP_SECURITY", "TLS"),
            ("PANEL_SMTP_FROM", "alerts@example.com"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(tls.port, 465);
        let plain = environment_mail(&get(&[
            ("PANEL_SMTP_HOST", "192.168.1.2"),
            ("PANEL_SMTP_SECURITY", "plain"),
            ("PANEL_SMTP_USER", "alerts"),
            ("PANEL_SMTP_PASSWORD", "hunter2-secret"),
            ("PANEL_SMTP_FROM", "alerts@example.com"),
        ]))
        .unwrap_err();
        assert!(plain.contains("unencrypted"), "{plain}");
        assert!(!plain.contains("hunter2-secret"), "{plain}");
        let lone_from = environment_mail(&get(&[("PANEL_SMTP_FROM", "alerts@example.com")]));
        assert!(lone_from.unwrap_err().contains("without PANEL_SMTP_HOST"));
        let no_from = environment_mail(&get(&[("PANEL_SMTP_HOST", "smtp.example.com")]));
        assert!(no_from.unwrap_err().contains("PANEL_SMTP_FROM"));
        let zero = environment_mail(&get(&[
            ("PANEL_SMTP_HOST", "smtp.example.com"),
            ("PANEL_SMTP_PORT", "0"),
            ("PANEL_SMTP_FROM", "alerts@example.com"),
        ]));
        assert!(zero.unwrap_err().contains("PANEL_SMTP_PORT"));
    }

    #[test]
    fn a_burst_becomes_one_message_a_minute() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        alerts
            .set_topics("alex", BTreeSet::from([Topic::Blocks]))
            .unwrap();
        let id = alerts
            .add("alex", hook(1), Events::default(), NOW)
            .unwrap()
            .unwrap();
        assert_eq!(
            alerts.raise(NOW, Topic::Blocks, "first", &everyone, &nobody),
            1
        );
        let first = alerts.take_due(NOW);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].subject, "vpn.example.com: automatic block");
        assert!(alerts.take_due(NOW).is_empty(), "a message went out twice");
        assert!(alerts.finish(NOW + 1, id, Tried::Sent).is_some());
        for n in 0..3 {
            let text = format!("more {n}");
            alerts.raise(NOW + 10 + n, Topic::Blocks, &text, &everyone, &nobody);
        }
        assert!(alerts.take_due(NOW + 30).is_empty());
        assert_eq!(alerts.next_due(), Some(NOW + 61));
        let second = alerts.take_due(NOW + 61);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].count.total(), 3);
        assert_eq!(second[0].subject, "vpn.example.com: 3 alerts");
        assert!(second[0].text.contains("more 2"), "{}", second[0].text);
        let report = alerts.finish(NOW + 62, id, Tried::Sent);
        assert_eq!(
            report.map(|report| (report.count.words(), report.tries, report.error)),
            Some(("3 alerts".to_owned(), 1, None))
        );
    }

    #[test]
    fn a_failed_message_is_tried_three_times_in_ten_minutes() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        alerts
            .set_topics("alex", BTreeSet::from([Topic::SignIns]))
            .unwrap();
        let id = alerts
            .add("alex", hook(1), Events::default(), NOW)
            .unwrap()
            .unwrap();
        alerts.raise(NOW, Topic::SignIns, "alex signed in", &everyone, &nobody);
        alerts.take_due(NOW);
        assert_eq!(alerts.finish(NOW + 30, id, failed("timed out")), None);
        assert_eq!(alerts.status(id).trying, Some(2));
        assert!(alerts.take_due(NOW + 59).is_empty());
        alerts.raise(NOW + 45, Topic::SignIns, "and again", &everyone, &nobody);
        let second = alerts.take_due(NOW + 60);
        assert_eq!(
            (second.len(), second[0].try_number, second[0].count.total()),
            (1, 2, 2)
        );
        assert_eq!(alerts.finish(NOW + 90, id, failed("timed out")), None);
        assert!(alerts.take_due(NOW + 599).is_empty());
        let third = alerts.take_due(NOW + 600);
        assert_eq!(third[0].try_number, 3);
        let report = alerts.finish(NOW + 630, id, failed("status 503"));
        assert_eq!(
            report.map(|report| (report.tries, report.error)),
            Some((3, Some("status 503".to_owned())))
        );
        assert!(matches!(
            alerts.status(id).last,
            Some(Last::Failed {
                count: Tally {
                    alerts: 2,
                    events: 0
                },
                tries: 3,
                ..
            })
        ));
        assert_eq!(alerts.next_due(), None);
    }

    #[test]
    fn a_refused_message_is_not_tried_again() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        alerts
            .set_topics("alex", BTreeSet::from([Topic::SignIns]))
            .unwrap();
        let id = alerts
            .add("alex", hook(1), Events::default(), NOW)
            .unwrap()
            .unwrap();
        alerts.raise(NOW, Topic::SignIns, "alex signed in", &everyone, &nobody);
        assert_eq!(alerts.take_due(NOW).len(), 1);
        let refusal = "the webhook replied with status 404: Unknown Webhook";
        let report = alerts.finish(NOW + 1, id, Tried::Refused(refusal.to_owned()));
        assert_eq!(
            report.map(|report| (report.tries, report.error)),
            Some((1, Some(refusal.to_owned())))
        );
        assert!(matches!(
            alerts.status(id).last,
            Some(Last::Failed { tries: 1, .. })
        ));
        assert_eq!(alerts.next_due(), None);
        assert!(alerts.take_due(NOW + 600).is_empty());
        assert_eq!(tries_words(1), "1 try");
        assert_eq!(tries_words(3), "3 tries");
    }

    #[test]
    fn alerts_go_only_to_those_who_chose_them() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        alerts
            .set_topics("alex", BTreeSet::from([Topic::SignIns]))
            .unwrap();
        alerts
            .add("alex", hook(1), Events::default(), NOW)
            .unwrap()
            .unwrap();
        alerts
            .add("sam", hook(2), Events::default(), NOW)
            .unwrap()
            .unwrap();
        assert_eq!(
            alerts.raise(NOW, Topic::Blocks, "blocked", &everyone, &nobody),
            0
        );
        let only_sam = |admin: &str| admin == "sam";
        assert_eq!(
            alerts.raise(NOW, Topic::SignIns, "kai signed in", &only_sam, &nobody),
            0
        );
        assert_eq!(
            alerts.raise(NOW, Topic::SignIns, "alex signed in", &everyone, &nobody),
            1
        );
    }

    #[test]
    fn data_allowance_alerts_go_to_owners_with_a_channel_until_they_decide() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        alerts
            .add("alex", hook(1), Events::default(), NOW)
            .unwrap()
            .unwrap();
        alerts
            .add("sam", hook(2), Events::default(), NOW)
            .unwrap()
            .unwrap();
        let alex_owns = |admin: &str| admin == "alex";
        let text = "riley has used all of 20 GB a month";
        assert_eq!(
            alerts.raise(NOW, Topic::Quotas, text, &everyone, &alex_owns),
            1
        );
        assert!(alerts.choice("alex").unwrap().takes(Topic::Quotas, true));
        alerts
            .set_topics("alex", BTreeSet::from([Topic::Blocks]))
            .unwrap();
        assert_eq!(
            alerts.raise(NOW, Topic::Quotas, text, &everyone, &alex_owns),
            0
        );
        assert!(
            !open(&dir)
                .choice("alex")
                .unwrap()
                .takes(Topic::Quotas, true)
        );
        alerts
            .set_topics("sam", BTreeSet::from([Topic::Quotas]))
            .unwrap();
        assert_eq!(
            alerts.raise(NOW, Topic::Quotas, text, &everyone, &alex_owns),
            1
        );
    }

    #[test]
    fn a_test_goes_only_to_the_admins_own_channel() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        let id = alerts
            .add("alex", hook(1), Events::default(), NOW)
            .unwrap()
            .unwrap();
        assert!(!alerts.test("sam", id, NOW));
        assert!(alerts.test("alex", id, NOW));
        let due = alerts.take_due(NOW);
        assert_eq!(due[0].subject, "vpn.example.com: test message");
        assert!(due[0].text.contains("Alerts page"), "{}", due[0].text);
    }

    #[test]
    fn a_removed_channel_takes_its_queue_with_it() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        alerts
            .set_topics("alex", BTreeSet::from([Topic::Blocks]))
            .unwrap();
        let id = alerts
            .add("alex", hook(1), Events::default(), NOW)
            .unwrap()
            .unwrap();
        alerts.raise(NOW, Topic::Blocks, "blocked", &everyone, &nobody);
        assert!(alerts.remove("sam", id).unwrap().is_none());
        assert!(alerts.remove("alex", id).unwrap().is_some());
        assert!(alerts.take_due(NOW).is_empty());
        let kept = alerts
            .add("alex", hook(2), Events::default(), NOW)
            .unwrap()
            .unwrap();
        alerts.raise(NOW, Topic::Blocks, "blocked", &everyone, &nobody);
        alerts.forget("alex").unwrap();
        assert!(alerts.take_due(NOW).is_empty());
        assert_eq!(alerts.status(kept), Status::default());
        assert!(open(&dir).choice("alex").is_none());
    }

    #[test]
    fn email_uses_the_mail_server_in_force() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        let server = MailServer {
            host: "smtp.example.com".to_owned(),
            port: 587,
            security: Security::Starttls,
            user: Some("alerts@example.com".to_owned()),
            password: Some(Secret::new("correct horse".to_owned())),
            from: "alerts@example.com".to_owned(),
        };
        alerts.set_mail(Some(server.clone())).unwrap();
        let address = email("alex@example.com").unwrap();
        let id = alerts
            .add("alex", address, Events::default(), NOW)
            .unwrap()
            .unwrap();
        alerts.test("alex", id, NOW);
        assert_eq!(alerts.take_due(NOW)[0].mail, Some(server));
        assert_eq!(
            open(&dir).saved_mail().unwrap().label(),
            "smtp.example.com:587 with STARTTLS, signing in as alerts@example.com, from \
             alerts@example.com"
        );
    }

    #[test]
    fn mail_servers_are_checked() {
        let server = MailServer {
            host: "smtp.example.com".to_owned(),
            port: 25,
            security: Security::Plain,
            user: None,
            password: None,
            from: "alerts@example.com".to_owned(),
        };
        assert!(check_mail(&server).is_ok());
        let with_password = MailServer {
            user: Some("alerts".to_owned()),
            password: Some(Secret::new("correct horse".to_owned())),
            ..server.clone()
        };
        assert!(check_mail(&with_password).is_err());
        let tls = MailServer {
            security: Security::Tls,
            ..with_password.clone()
        };
        assert!(check_mail(&tls).is_ok());
        let half = MailServer { user: None, ..tls };
        assert!(check_mail(&half).is_err());
        let nobody = MailServer {
            from: "nobody".to_owned(),
            ..server.clone()
        };
        assert!(check_mail(&nobody).is_err());
        let spaced = MailServer {
            host: "bad host".to_owned(),
            ..server
        };
        assert!(check_mail(&spaced).is_err());
    }

    #[test]
    fn alerts_in_one_message_are_set_apart_by_a_blank_line() {
        let line = |text: &str| Line {
            time: NOW,
            about: About::Alert(Topic::Locations),
            text: text.to_owned(),
            data: None,
        };
        let lines = [
            line("Refused: alex\n192.0.2.9 · Score 100\n• A country not used before (RU)"),
            line("Flagged: sam\n198.51.100.7 · Score 50"),
        ];
        let one = Tally {
            alerts: 1,
            events: 0,
        };
        let (subject, text) = compose("vpn.example.com", &lines, one, MAX_TEXT);
        assert_eq!(subject, "vpn.example.com: 3 alerts");
        let clock = clock_time(NOW);
        assert_eq!(
            text,
            format!(
                "{clock} UTC  Refused: alex\n192.0.2.9 · Score 100\n• A country not used before \
                 (RU)\n\n{clock} UTC  Flagged: sam\n198.51.100.7 · Score 50\n\nand 1 more alert"
            )
        );
    }

    #[test]
    fn long_messages_are_cut_to_fit() {
        let lines: Vec<Line> = (0..40)
            .map(|n| Line {
                time: NOW,
                about: About::Alert(Topic::Blocks),
                text: format!("{n}: {}", "x".repeat(90)),
                data: None,
            })
            .collect();
        let seven = Tally {
            alerts: 7,
            events: 0,
        };
        let (subject, text) = compose("vpn.example.com", &lines, seven, MAX_TEXT);
        assert_eq!(subject, "vpn.example.com: 47 alerts");
        assert!(text.chars().count() <= MAX_TEXT, "{}", text.chars().count());
        assert!(text.ends_with("more alerts"), "{text}");
        let long = [Line {
            time: NOW,
            about: About::Test,
            text: "y".repeat(5000),
            data: None,
        }];
        let (_subject, text) = compose("vpn.example.com", &long, Tally::default(), MAX_TEXT);
        assert_eq!(text.chars().count(), MAX_TEXT);
        assert!(text.ends_with('…'));
    }

    #[test]
    fn a_pushover_message_keeps_whole_lines_within_its_limit() {
        let lines: Vec<Line> = (0..40)
            .map(|n| Line {
                time: NOW,
                about: About::Alert(Topic::Blocks),
                text: format!("{n}: {}", "x".repeat(90)),
                data: None,
            })
            .collect();
        let target = pushover(&"u".repeat(30), &"a".repeat(30), "0").unwrap();
        let (_subject, text) = compose(
            "vpn.example.com",
            &lines,
            Tally::default(),
            target.max_text(),
        );
        assert!(
            text.chars().count() <= PUSHOVER_MAX_TEXT,
            "{}",
            text.chars().count()
        );
        let shown: Vec<&str> = text.split(BETWEEN).collect();
        let (tail, kept) = shown.split_last().unwrap();
        assert_eq!(*tail, format!("and {} more alerts", 40 - kept.len()));
        for (n, line) in kept.iter().enumerate() {
            assert!(
                line.ends_with(&format!("{n}: {}", "x".repeat(90))),
                "{line}"
            );
        }
        assert_eq!(hook(1).max_text(), MAX_TEXT);
    }

    #[test]
    fn the_days_drops_are_summed_and_summed_up_after_midnight() {
        let dir = TestDir::new();
        let day = NOW / DAY * DAY;
        let mut alerts = open_at(&dir, day + 10);
        alerts
            .set_topics("alex", BTreeSet::from([Topic::CountryDrops]))
            .unwrap();
        alerts
            .add("alex", hook(1), Events::default(), day)
            .unwrap()
            .unwrap();
        assert_eq!(alerts.next_fold(), day + HOUR);
        let read = |packets, bytes| Counter::Read { packets, bytes };
        alerts
            .fold(day + HOUR, read(1200, 64_000), &everyone)
            .unwrap();
        alerts
            .fold(day + 2 * HOUR, Counter::Absent, &everyone)
            .unwrap();
        let unreadable = Counter::Unreadable("nft is missing".to_owned());
        let folded = alerts
            .fold(day + 2 * HOUR + 60, unreadable, &everyone)
            .unwrap();
        assert!(
            folded
                .problem
                .as_deref()
                .is_some_and(|problem| problem.contains("nft is missing")),
            "{folded:?}"
        );
        assert_eq!(folded.summary, None);
        assert_eq!(alerts.next_fold(), day + 3 * HOUR);
        alerts
            .fold(day + 3 * HOUR, read(34, 1_000), &everyone)
            .unwrap();
        assert!(alerts.take_due(day + 3 * HOUR).is_empty());
        assert_eq!(alerts.drops_since_start(), (1234, 65_000));
        let mut alerts = open_at(&dir, day + 4 * HOUR);
        assert_eq!(alerts.drops_since_start(), (0, 0));
        let folded = alerts.fold(day + DAY + 5, read(6, 500), &everyone).unwrap();
        assert!(
            folded
                .summary
                .as_deref()
                .is_some_and(|summary| summary.contains("dropped 1,240 packets (65 kB) on")),
            "{folded:?}"
        );
        assert_eq!(alerts.drops_since_start(), (6, 500));
        let due = alerts.take_due(day + DAY + 5);
        assert_eq!(due.len(), 1);
        assert!(
            due[0].text.contains("dropped 1,240 packets (65 kB) on"),
            "{}",
            due[0].text
        );
        assert!(
            alerts
                .finish(day + DAY + 6, due[0].channel, Tried::Sent)
                .is_some()
        );
        alerts
            .fold(day + 2 * DAY + 5, Counter::Absent, &everyone)
            .unwrap();
        assert!(
            alerts.take_due(day + 3 * DAY).is_empty(),
            "a day without drops was summed up"
        );
    }

    fn event_line(kind: &str, heading: &str, text: &str) -> Line {
        Line {
            time: NOW,
            about: About::Event {
                kind: kind.to_owned(),
                heading: heading.to_owned(),
            },
            text: text.to_owned(),
            data: Some(Map::from_iter([("event".to_owned(), json!(kind))])),
        }
    }

    #[test]
    fn a_new_choice_ticks_five_events_for_an_owner() {
        assert_eq!(Events::defaults(true).count(), 5);
        let viewer = Events::defaults(false);
        assert_eq!(viewer.count(), 3);
        assert!(viewer.actions.is_empty());
    }

    #[test]
    fn events_go_only_to_the_channels_that_take_them() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        let sessions = Events {
            live: BTreeSet::from([Live::Connected]),
            actions: BTreeSet::new(),
        };
        let users = Events {
            live: BTreeSet::new(),
            actions: BTreeSet::from(["vpn.user.add".to_owned()]),
        };
        let alex = alerts.add("alex", hook(1), sessions, NOW).unwrap().unwrap();
        let sam = alerts.add("sam", hook(2), users, NOW).unwrap().unwrap();
        let kai = alerts
            .add("kai", hook(3), Events::default(), NOW)
            .unwrap()
            .unwrap();
        let started = event_line("connected", "VPN session started", "Session started: riley");
        assert_eq!(
            alerts.raise_event(Taken::Live(Live::Connected), &started, &everyone),
            1
        );
        assert_eq!(
            alerts.raise_event(Taken::Live(Live::Disconnected), &started, &everyone),
            0
        );
        let added = event_line("vpn.user.add", "vpn.user.add", "vpn.user.add: alex");
        assert_eq!(
            alerts.raise_event(Taken::Action("vpn.user.add"), &added, &nobody),
            0
        );
        let sam_owns = |admin: &str| admin == "sam";
        assert_eq!(
            alerts.raise_event(Taken::Action("vpn.user.add"), &added, &sam_owns),
            1
        );
        let due = alerts.take_due(NOW);
        assert_eq!(due.len(), 2);
        let to_alex = due
            .iter()
            .find(|delivery| delivery.channel == alex)
            .unwrap();
        assert_eq!(to_alex.subject, "vpn.example.com: VPN session started");
        assert_eq!(
            to_alex.count,
            Tally {
                alerts: 0,
                events: 1
            }
        );
        assert_eq!(to_alex.events[0]["data"]["event"], "connected");
        assert!(due.iter().all(|delivery| delivery.channel != kai));
        assert_eq!(
            alerts.wanted_actions(),
            BTreeSet::from(["vpn.user.add".to_owned()])
        );
        let reopened = open(&dir);
        let saved = reopened.channel("sam", sam).unwrap().events.clone();
        assert_eq!(
            saved.map(|events| events.actions),
            Some(BTreeSet::from(["vpn.user.add".to_owned()]))
        );
        assert!(
            alerts
                .set_events("alex", sam, Events::default())
                .unwrap()
                .is_none()
        );
        assert!(
            alerts
                .set_events("sam", sam, Events::default())
                .unwrap()
                .is_some()
        );
        assert!(alerts.wanted_actions().is_empty());
    }

    #[test]
    fn a_rate_limited_message_waits_as_asked_without_using_a_try() {
        let dir = TestDir::new();
        let mut alerts = open(&dir);
        alerts
            .set_topics("alex", BTreeSet::from([Topic::Blocks]))
            .unwrap();
        let id = alerts
            .add("alex", hook(1), Events::default(), NOW)
            .unwrap()
            .unwrap();
        alerts.raise(NOW, Topic::Blocks, "first", &everyone, &nobody);
        assert_eq!(alerts.take_due(NOW).len(), 1);
        let limited = Tried::Limited {
            after: 300,
            why: "the webhook replied with status 429".to_owned(),
        };
        assert_eq!(alerts.finish(NOW + 1, id, limited), None);
        let status = alerts.status(id);
        assert_eq!(
            status.limited.as_deref(),
            Some("the webhook replied with status 429")
        );
        assert_eq!((status.due, status.trying), (Some(NOW + 301), None));
        alerts.raise(NOW + 100, Topic::Blocks, "second", &everyone, &nobody);
        assert!(alerts.take_due(NOW + 300).is_empty());
        let again = alerts.take_due(NOW + 301);
        assert_eq!((again[0].try_number, again[0].count.total()), (1, 2));
        assert_eq!(alerts.finish(NOW + 302, id, failed("status 500")), None);
        assert_eq!(alerts.status(id).limited, None);
        assert_eq!(alerts.take_due(NOW + 303)[0].try_number, 2);
        assert_eq!(alerts.finish(NOW + 304, id, failed("status 500")), None);
        assert!(alerts.take_due(NOW + 599).is_empty());
        assert_eq!(alerts.take_due(NOW + 600)[0].try_number, 3);
        let report = alerts.finish(NOW + 601, id, failed("status 500")).unwrap();
        assert_eq!((report.tries, report.count.total()), (3, 2));
    }

    #[test]
    fn a_message_counts_its_alerts_and_events_apart() {
        let lines = [
            Line {
                time: NOW,
                about: About::Alert(Topic::Blocks),
                text: "blocked".to_owned(),
                data: None,
            },
            event_line("connected", "VPN session started", "Session started: riley"),
        ];
        let more = Tally {
            alerts: 0,
            events: 2,
        };
        let (subject, text) = compose("vpn.example.com", &lines, more, MAX_TEXT);
        assert_eq!(subject, "vpn.example.com: 1 alert and 3 events");
        assert!(text.ends_with("\n\nand 2 more events"), "{text}");
        let (subject, _text) = compose("vpn.example.com", &lines[1..], Tally::default(), MAX_TEXT);
        assert_eq!(subject, "vpn.example.com: VPN session started");
        let both = Tally {
            alerts: 2,
            events: 1,
        };
        assert_eq!(both.words(), "2 alerts and 1 event");
    }

    #[test]
    fn a_line_is_json_for_a_webhook() {
        let event = event_line("connected", "VPN session started", "Session started: riley").json();
        assert_eq!(event["type"], "connected");
        assert_eq!(event["message"], "Session started: riley");
        assert_eq!(event["data"]["event"], "connected");
        assert_eq!(event["time"], clock::rfc3339(NOW));
        let alert = Line {
            time: NOW,
            about: About::Alert(Topic::Quotas),
            text: "x".to_owned(),
            data: None,
        }
        .json();
        assert_eq!(alert["type"], "alert");
        assert_eq!(alert["data"]["topic"], "quotas");
    }

    #[test]
    fn a_channel_taking_an_action_no_channel_can_take_is_refused() {
        let dir = TestDir::new();
        let path = dir.path().join("alerts.json");
        let open_file = || {
            Alerts::open(
                &path,
                &dir.path().join("country-drops.json"),
                None,
                "vpn.example.com".to_owned(),
                None,
                NOW,
            )
        };
        for action in ["vpn.user.nothing", "alert.send"] {
            let text = format!(
                r#"{{"version":1,"next_id":2,"admins":{{"alex":{{"topics":[],"channels":[{{"id":1,"added":0,"target":{{"kind":"email","address":"a@example.com"}},"events":{{"actions":["{action}"]}}}}]}}}},"mail":null}}"#
            );
            fs::write(&path, text).unwrap();
            assert!(open_file().is_err(), "accepted {action}");
        }
        let fine = r#"{"version":1,"next_id":2,"admins":{"alex":{"topics":[],"channels":[{"id":1,"added":0,"target":{"kind":"email","address":"a@example.com"},"events":{"live":["connected"],"actions":["vpn.user.add"]}}]}},"mail":null}"#;
        fs::write(&path, fine).unwrap();
        let opened = open_file().unwrap();
        let events = opened.channel("alex", 1).unwrap().events.clone().unwrap();
        assert!(events.takes(Taken::Live(Live::Connected)));
        assert!(events.takes(Taken::Action("vpn.user.add")));
    }
}
