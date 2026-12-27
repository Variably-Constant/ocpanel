//! Sends alert messages: the sender thread's loop, and one message to ntfy,
//! Telegram, a webhook, Microsoft Teams, Gotify, Pushover, Matrix or an
//! email address, and the join of a Matrix channel's room. A try waits at
//! most `alerts::CONNECT_TIMEOUT` to connect and `alerts::TRY_TIMEOUT` in
//! all; redirects are not followed, so a token never goes on to another
//! host; an http:// URL is used only while its host resolves to private
//! addresses alone; after a 429, or a 503 with Retry-After, the message
//! waits as long as the service says, a minute when it says nothing; a 4xx
//! other than 408, 425 and 429 refuses it for good; and no error includes a
//! token, password or URL.

use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use hmac::{Hmac, KeyInit, Mac};
use lettre::message::header::ContentType;
use lettre::message::{Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::extension::ClientId;
use lettre::{Message, SmtpTransport, Transport};
use serde_json::{Value, json};
use sha2::Sha256;
use time::{Date, Month, OffsetDateTime};
use zeroize::Zeroizing;

use crate::alerts::{
    self, CONNECT_TIMEOUT, Counter, Delivery, MailServer, Security, TRY_TIMEOUT, Target, Tried,
};
use crate::clock;
use crate::config::Host;
use crate::exclusive::Exclusive;
use crate::service::Service;
use crate::totp::percent_encode;

/// The longest part of a refusal quoted back, in characters.
const MAX_REASON: usize = 200;

/// The most of a refusal's response that is read.
const MAX_BODY: u64 = 16 * 1024;

/// The longest message Discord takes, in characters.
const DISCORD_MAX: usize = 2000;

/// The header a webhook with a signing secret gets with each message:
/// `t=` the Unix time it was signed, `,v1=` and the hex HMAC-SHA256, keyed
/// with the secret, of that time, a dot and the body.
pub const SIGNATURE_HEADER: &str = "Ocpanel-Webhook-Signature";

/// Why a try did not deliver.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Refusal {
    Failed(String),
    /// A refusal that fails again unchanged: a 4xx other than 408, 425 and
    /// 429.
    Final(String),
    /// The service set a wait of `after` seconds before the next try.
    Limited {
        after: u64,
        why: String,
    },
}

/// The sender thread, as the GeoLite2 thread downloads: sends the messages
/// the service has due, one at a time and with it released, with `send`;
/// reads the country rules' counter with `counter` on the hour; and waits
/// until the next of those is due, or the service wakes it for an alert. A
/// pass that fails is reported in the container log and tried again a
/// combining minute later.
pub fn keep_sending(
    service: &Exclusive<Service>,
    woken: &Receiver<()>,
    counter: &dyn Fn() -> Counter,
    send: &dyn Fn(&Delivery) -> Tried,
) {
    let mut wait = Duration::ZERO;
    loop {
        match woken.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        wait = Duration::from_secs(alerts::COMBINE_SECONDS);
        match pass(service, counter, send) {
            Ok(next) => wait = next,
            Err(error) => crate::console::log_warn!("helper", "alerts: {error}"),
        }
    }
}

/// One pass of the sender: the counter when it is due, then each message
/// due. Each message is finished whatever became of the others, and their
/// problems come back together; otherwise how long until the next pass.
fn pass(
    service: &Exclusive<Service>,
    counter: &dyn Fn() -> Counter,
    send: &dyn Fn(&Delivery) -> Tried,
) -> Result<Duration, String> {
    let now = clock::now()?;
    let mut problems = Vec::new();
    // The counter is zeroed and its reading folded in while the service is
    // claimed once, so a metrics scrape never finds the reading in neither place.
    if holding(service, |service| service.drops_due(now))?
        && let Err(error) = holding(service, |service| service.fold_drops(now, counter()))?
    {
        problems.push(error);
    }
    let started = Instant::now();
    for delivery in holding(service, |service| service.take_alerts(now))? {
        let tried = send(&delivery);
        match &tried {
            Tried::Sent => {}
            Tried::Failed(error) => crate::console::log_warn!(
                "helper",
                "try {} of a message of {} to {}'s {} channel failed: {error}",
                delivery.try_number,
                delivery.count.words(),
                delivery.admin,
                delivery.target.kind()
            ),
            Tried::Limited { after, why } => crate::console::log_warn!(
                "helper",
                "a message of {} to {}'s {} channel waits {after} s before its next try: {why}",
                delivery.count.words(),
                delivery.admin,
                delivery.target.kind()
            ),
            Tried::Refused(error) => crate::console::log_warn!(
                "helper",
                "try {} of a message of {} to {}'s {} channel was refused, so it is not tried \
                 again: {error}",
                delivery.try_number,
                delivery.count.words(),
                delivery.admin,
                delivery.target.kind()
            ),
        }
        let finished = now + started.elapsed().as_secs();
        match holding(service, |service| {
            service.finish_alert(finished, delivery.channel, tried)
        }) {
            Ok(Ok(())) => {}
            Ok(Err(error)) | Err(error) => problems.push(error),
        }
    }
    if !problems.is_empty() {
        return Err(problems.join("; "));
    }
    let next = holding(service, |service| service.next_alert_wake())?;
    let now = now + started.elapsed().as_secs();
    Ok(Duration::from_secs(next.saturating_sub(now)))
}

/// What `work` returns, run with the service claimed.
fn holding<T>(
    service: &Exclusive<Service>,
    work: impl FnOnce(&mut Service) -> T,
) -> Result<T, String> {
    match service.claim() {
        Ok(mut service) => Ok(work(&mut service)),
        Err(broken) => Err(format!(
            "the helper's state is unusable after a failure: {broken}"
        )),
    }
}

/// Sends `delivery`, giving `hello` as the panel's name to a mail server;
/// how it went, with no secret in what the service said.
pub fn send(delivery: &Delivery, hello: &Host) -> Tried {
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return Tried::Failed(error),
    };
    let secrets = secrets(&delivery.target, delivery.mail.as_ref());
    let sent = match &delivery.target {
        Target::Ntfy {
            server,
            topic,
            token,
        } => ntfy(
            server,
            topic.expose(),
            token.as_ref().map(|token| token.expose()),
            delivery,
            now,
        ),
        Target::Telegram { token, chat } => telegram(token.expose(), chat, delivery, now),
        Target::Webhook {
            url,
            token,
            signing,
        } => webhook(
            url.expose(),
            token.as_ref().map(|token| token.expose()),
            signing.as_ref().map(|secret| secret.expose()),
            delivery,
            now,
        ),
        Target::Teams { url } => teams(url.expose(), delivery, now),
        Target::Gotify {
            server,
            token,
            priority,
        } => gotify(server, token.expose(), *priority, delivery, now),
        Target::Pushover {
            user,
            token,
            priority,
        } => pushover(
            PUSHOVER_URL,
            user.expose(),
            token.expose(),
            *priority,
            delivery,
            now,
        ),
        Target::Matrix {
            server,
            token,
            room_id,
            ..
        } => matrix(server, token.expose(), room_id, delivery, now),
        Target::Email { address } => email(address, delivery, hello).map_err(Refusal::Failed),
    };
    match sent {
        Ok(()) => Tried::Sent,
        Err(Refusal::Failed(error)) => Tried::Failed(scrub(&error, &secrets)),
        Err(Refusal::Final(error)) => Tried::Refused(scrub(&error, &secrets)),
        Err(Refusal::Limited { after, why }) => Tried::Limited {
            after,
            why: scrub(&why, &secrets),
        },
    }
}

/// The secrets a delivery uses, longest first, so that a URL is taken out
/// of an error before its path is.
fn secrets(target: &Target, mail: Option<&MailServer>) -> Vec<Zeroizing<String>> {
    let mut secrets = Vec::new();
    match target {
        Target::Ntfy { topic, token, .. } => {
            secrets.push(Zeroizing::new(topic.expose().to_owned()));
            if let Some(token) = token {
                secrets.push(Zeroizing::new(token.expose().to_owned()));
            }
        }
        Target::Telegram { token, .. } => secrets.push(Zeroizing::new(token.expose().to_owned())),
        Target::Webhook {
            url,
            token,
            signing,
        } => {
            secrets.push(Zeroizing::new(url.expose().to_owned()));
            secrets.push(Zeroizing::new(path_of(url.expose()).to_owned()));
            for secret in [token, signing].into_iter().flatten() {
                secrets.push(Zeroizing::new(secret.expose().to_owned()));
            }
        }
        Target::Teams { url } => {
            secrets.push(Zeroizing::new(url.expose().to_owned()));
            secrets.push(Zeroizing::new(path_of(url.expose()).to_owned()));
        }
        Target::Gotify { token, .. } | Target::Matrix { token, .. } => {
            secrets.push(Zeroizing::new(token.expose().to_owned()));
        }
        Target::Pushover { user, token, .. } => {
            secrets.push(Zeroizing::new(user.expose().to_owned()));
            secrets.push(Zeroizing::new(token.expose().to_owned()));
        }
        Target::Email { .. } => {}
    }
    if let Some(password) = mail.and_then(|server| server.password.as_ref()) {
        secrets.push(Zeroizing::new(password.expose().to_owned()));
    }
    secrets.retain(|secret| secret.chars().count() >= 4);
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    secrets
}

/// `text` with every secret in it replaced by an ellipsis.
fn scrub(text: &str, secrets: &[Zeroizing<String>]) -> String {
    let mut text = text.to_owned();
    for secret in secrets {
        text = text.replace(secret.as_str(), "…");
    }
    text
}

/// What follows the host in `url`: its path and query.
fn path_of(url: &str) -> &str {
    let after = match url.split_once("://") {
        Some((_scheme, after)) => after,
        None => url,
    };
    match after.find(['/', '?']) {
        Some(start) => &after[start..],
        None => "",
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(TRY_TIMEOUT))
        .max_redirects(0)
        .http_status_as_error(false)
        .tls_config(crate::tls::client())
        .build()
        .into()
}

/// Checks that `url` may be used now: https://, or http:// to a host whose
/// every address is private. A name is resolved here, when the message is
/// sent, so the check sees the addresses the message would go to.
fn reachable(url: &str) -> Result<(), String> {
    let parsed = alerts::parse_url(url)?;
    if parsed.secure {
        return Ok(());
    }
    let addresses: Vec<IpAddr> = match &parsed.host {
        Host::Address(address) => vec![*address],
        Host::Name(name) => (name.as_str(), parsed.port)
            .to_socket_addrs()
            .map_err(|error| format!("{name} cannot be resolved: {error}"))?
            .map(|socket| socket.ip())
            .collect(),
    };
    if addresses.is_empty() {
        return Err(format!(
            "{} resolves to no address",
            parsed.host.authority()
        ));
    }
    for address in addresses {
        if !alerts::is_private(address)? {
            return Err(format!(
                "an http:// URL may only go to private addresses, and {} resolves to {address}; \
                 use an https:// URL",
                parsed.host.authority()
            ));
        }
    }
    Ok(())
}

/// The HTTP method of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Post,
    Put,
}

/// What a request's body contains.
#[derive(Debug, Clone, Copy)]
enum Body<'a> {
    /// JSON text.
    Json(&'a str),
    /// Form fields, which the request URL-encodes.
    Form(&'a [(&'a str, &'a str)]),
}

/// What a service returned for a request it took: its reply, or why the reply
/// could not be read.
type Answer = Result<String, String>;

/// Posts `body`, JSON, to `url` with `headers` besides its type, at `now`;
/// why `service` refused it, or how long the message must wait.
fn post(
    service: &str,
    url: &str,
    body: &str,
    headers: &[(&str, String)],
    now: u64,
) -> Result<(), Refusal> {
    exchange(service, Method::Post, url, Body::Json(body), headers, now).map(|_answer| ())
}

/// Sends `body` to `url` by `method` with `headers` besides its type, at
/// `now`; what `service` returned, why it refused the request, or how long
/// the message must wait. A 4xx other than 408, 425 and 429 is
/// final. A 429, or a 503 with Retry-After, waits as the service says:
/// Retry-After first, then Pushover's X-Limit-App-Reset, then Discord's or
/// Telegram's retry_after or Matrix's retry_after_ms, a minute when none
/// says.
fn exchange(
    service: &str,
    method: Method,
    url: &str,
    body: Body<'_>,
    headers: &[(&str, String)],
    now: u64,
) -> Result<Answer, Refusal> {
    let agent = agent();
    let mut request = match method {
        Method::Post => agent.post(url),
        Method::Put => agent.put(url),
    };
    for (name, value) in headers {
        request = request.header(*name, value.as_str());
    }
    let sent = match body {
        Body::Json(text) => request
            .header("Content-Type", "application/json")
            .send(text.to_owned()),
        Body::Form(fields) => request.send_form(fields.iter().copied()),
    };
    let mut response =
        sent.map_err(|error| Refusal::Failed(format!("cannot connect to {service}: {error}")))?;
    let status = response.status();
    if status.is_success() {
        return Ok(response
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_string()
            .map_err(|error| format!("{service}'s reply cannot be read: {error}")));
    }
    let code = status.as_u16();
    if status.is_redirection() {
        return Err(Refusal::Failed(format!(
            "{service} replied with a redirect ({code}), which is not followed; give the URL it \
             redirects to"
        )));
    }
    let stated = match response.headers().get("retry-after") {
        Some(value) => Some(match value.to_str() {
            Ok(text) => retry_after(text, now),
            Err(error) => Err(format!("its Retry-After is not text: {error}")),
        }),
        None if code == 429 => response
            .headers()
            .get("x-limit-app-reset")
            .map(|value| match value.to_str() {
                Ok(text) => limit_reset(text, now),
                Err(error) => Err(format!("its X-Limit-App-Reset is not text: {error}")),
            }),
        None => None,
    };
    let (reply, unread) = match response
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
    {
        Ok(reply) => (reply, None),
        Err(error) => (
            String::new(),
            Some(format!("its reply cannot be read: {error}")),
        ),
    };
    let why = match (unread, reason(&reply)) {
        (Some(problem), _reason) => format!("{service} replied with status {code}, and {problem}"),
        (None, Some(reason)) => format!("{service} replied with status {code}: {reason}"),
        (None, None) => format!("{service} replied with status {code}"),
    };
    let asks_to_wait = code == 429 || (code == 503 && stated.is_some());
    if !asks_to_wait {
        return Err(
            match status.is_client_error() && !matches!(code, 408 | 425) {
                true => Refusal::Final(why),
                false => Refusal::Failed(why),
            },
        );
    }
    let (after, why) = match stated {
        Some(Ok(after)) => (after, why),
        Some(Err(problem)) => (
            alerts::COMBINE_SECONDS,
            format!("{why}; {problem}, so the message waits a minute"),
        ),
        None => match parsed(&reply).0.as_ref().and_then(stated_wait) {
            Some(after) => (after, why),
            None => (alerts::COMBINE_SECONDS, why),
        },
    };
    Err(Refusal::Limited { after, why })
}

/// A reply as JSON, when it is a JSON object, and why it is not one, when
/// it starts like one.
fn parsed(reply: &str) -> (Option<Value>, Option<String>) {
    let reply = reply.trim();
    if !reply.starts_with('{') {
        return (None, None);
    }
    match serde_json::from_str(reply) {
        Ok(value) => (Some(value), None),
        Err(error) => (
            None,
            Some(format!("a reply that is not valid JSON: {error}")),
        ),
    }
}

/// The reason a refusal gives: Telegram's description, Gotify's
/// errorDescription, Discord's message, ntfy's or Matrix's error, the
/// message of an error object, Pushover's errors, why its JSON is not
/// valid, or the start of a plain-text reply.
fn reason(reply: &str) -> Option<String> {
    let reply = reply.trim();
    if reply.is_empty() {
        return None;
    }
    match parsed(reply) {
        (Some(value), _problem) => {
            let said = ["description", "errorDescription", "message", "error"]
                .iter()
                .find_map(|key| value.get(*key).and_then(Value::as_str));
            let nested = || value.get("error")?.get("message")?.as_str();
            let listed = || {
                let errors: Vec<&str> = value
                    .get("errors")?
                    .as_array()?
                    .iter()
                    .filter_map(Value::as_str)
                    .collect();
                (!errors.is_empty()).then(|| errors.join("; "))
            };
            match said.or_else(nested) {
                Some(text) => Some(cut(text)),
                None => listed().map(|text| cut(&text)),
            }
        }
        (None, Some(problem)) => Some(problem),
        (None, None) => Some(cut(reply)),
    }
}

/// The wait in seconds a refusal's JSON states: Discord's retry_after,
/// which may have a fraction and is rounded up, Telegram's
/// parameters.retry_after, or Matrix's retry_after_ms, rounded up to whole
/// seconds.
fn stated_wait(reply: &Value) -> Option<u64> {
    if let Some(milliseconds) = reply.get("retry_after_ms").and_then(Value::as_u64) {
        return Some(milliseconds.div_ceil(1000));
    }
    let seconds = match reply.get("retry_after") {
        Some(seconds) => seconds,
        None => reply.get("parameters")?.get("retry_after")?,
    };
    match (seconds.as_u64(), seconds.as_f64()) {
        (Some(whole), _fraction) => Some(whole),
        (None, Some(fraction)) if fraction >= 0.0 => Some(fraction.ceil() as u64),
        (None, _negative_or_none) => None,
    }
}

/// The seconds Pushover's X-Limit-App-Reset makes a message wait from
/// `now`: the header is the Unix time the application's monthly limit
/// starts again.
fn limit_reset(value: &str, now: u64) -> Result<u64, String> {
    let value = value.trim();
    match value.parse::<u64>() {
        Ok(reset) => Ok(reset.saturating_sub(now)),
        Err(error) => Err(format!(
            "its X-Limit-App-Reset '{value}' is not a Unix time: {error}"
        )),
    }
}

/// The seconds a Retry-After value makes a message wait from `now`: a
/// number of seconds, or an HTTP date, none when the date has passed.
fn retry_after(value: &str, now: u64) -> Result<u64, String> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(value.bytes().fold(0u64, |seconds, digit| {
            seconds
                .saturating_mul(10)
                .saturating_add(u64::from(digit - b'0'))
        }));
    }
    Ok(http_date(value, now)?.saturating_sub(now))
}

/// The Unix time an HTTP date names, in each form RFC 9110 has recipients
/// read: "Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT"
/// and "Sun Nov  6 08:49:37 1994". A two-digit year more than 50 years
/// after the year of `now` is taken a century earlier; a date before 1970
/// is 0.
fn http_date(value: &str, now: u64) -> Result<u64, String> {
    let wrong = |problem: &str| format!("its Retry-After '{value}' is not a date: {problem}");
    let words: Vec<&str> = value
        .split([' ', ',', '-'])
        .filter(|word| !word.is_empty())
        .collect();
    let (day, month, year, clock) = match words.as_slice() {
        [_weekday, day, month, year, clock, "GMT"] => (*day, *month, *year, *clock),
        [_weekday, month, day, clock, year] => (*day, *month, *year, *clock),
        _other => return Err(wrong("neither seconds nor an HTTP date")),
    };
    let number = |text: &str| -> Result<u16, String> {
        text.parse()
            .map_err(|error| wrong(&format!("{text}: {error}")))
    };
    const MONTHS: [(&str, Month); 12] = [
        ("Jan", Month::January),
        ("Feb", Month::February),
        ("Mar", Month::March),
        ("Apr", Month::April),
        ("May", Month::May),
        ("Jun", Month::June),
        ("Jul", Month::July),
        ("Aug", Month::August),
        ("Sep", Month::September),
        ("Oct", Month::October),
        ("Nov", Month::November),
        ("Dec", Month::December),
    ];
    let Some((_name, month)) = MONTHS.iter().find(|(name, _month)| *name == month) else {
        return Err(wrong(&format!("{month} is not a month")));
    };
    let year = match year.len() {
        4 => i32::from(number(year)?),
        2 => {
            let seconds = i64::try_from(now).map_err(|error| wrong(&error.to_string()))?;
            let this_year = OffsetDateTime::from_unix_timestamp(seconds)
                .map_err(|error| wrong(&error.to_string()))?
                .year();
            let year = this_year - this_year % 100 + i32::from(number(year)?);
            match year > this_year + 50 {
                true => year - 100,
                false => year,
            }
        }
        _length => return Err(wrong(&format!("{year} is not a year"))),
    };
    let [hour, minute, second] = match clock.split(':').collect::<Vec<&str>>().as_slice() {
        [hour, minute, second] => [number(hour)?, number(minute)?, number(second)?],
        _other => return Err(wrong(&format!("{clock} is not a time of day"))),
    };
    let small = |part: u16| u8::try_from(part).map_err(|error| wrong(&error.to_string()));
    let (day, hour, minute, second) = (
        small(number(day)?)?,
        small(hour)?,
        small(minute)?,
        small(second)?,
    );
    let at = Date::from_calendar_date(year, *month, day)
        .and_then(|date| date.with_hms(hour, minute, second))
        .map_err(|error| wrong(&error.to_string()))?
        .assume_utc()
        .unix_timestamp();
    Ok(at.max(0).unsigned_abs())
}

/// The value of SIGNATURE_HEADER for `body` signed at `time` with `secret`.
fn signature(secret: &str, time: u64, body: &str) -> Result<String, String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
        .map_err(|error| format!("the signing secret cannot key HMAC-SHA256: {error}"))?;
    mac.update(format!("{time}.{body}").as_bytes());
    Ok(format!(
        "t={time},v1={}",
        HEXLOWER.encode(&mac.finalize().into_bytes())
    ))
}

/// `text` on one line and at most MAX_REASON characters.
fn cut(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<&str>>().join(" ");
    match line.char_indices().nth(MAX_REASON) {
        Some((end, _character)) => format!("{}…", &line[..end]),
        None => line,
    }
}

/// The Authorization header for bearer `token`.
fn bearer(token: &str) -> (&'static str, String) {
    ("Authorization", format!("Bearer {token}"))
}

fn ntfy(
    server: &str,
    topic: &str,
    token: Option<&str>,
    delivery: &Delivery,
    now: u64,
) -> Result<(), Refusal> {
    reachable(server).map_err(Refusal::Failed)?;
    let body = json!({
        "topic": topic,
        "title": delivery.subject,
        "message": delivery.text,
        "tags": ["warning"],
    });
    let headers: Vec<(&str, String)> = token.into_iter().map(bearer).collect();
    post("ntfy", server, &body.to_string(), &headers, now)
}

fn telegram(token: &str, chat: &str, delivery: &Delivery, now: u64) -> Result<(), Refusal> {
    let body = json!({
        "chat_id": chat,
        "text": format!("{}\n\n{}", delivery.subject, delivery.text),
        "link_preview_options": {"is_disabled": true},
    });
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    post("Telegram", &url, &body.to_string(), &[], now)
}

/// Where Pushover takes messages.
const PUSHOVER_URL: &str = "https://api.pushover.net/1/messages.json";

/// Posts `delivery` to Microsoft Teams through the Workflows webhook at
/// `url`.
fn teams(url: &str, delivery: &Delivery, now: u64) -> Result<(), Refusal> {
    reachable(url).map_err(Refusal::Failed)?;
    let body = teams_body(delivery).to_string();
    post("Microsoft Teams", url, &body, &[], now)
}

/// The Adaptive Card a Workflows webhook posts to the channel or chat: the
/// subject in bold, then each paragraph of the text in a block of its own.
/// The blocks are rich text, whose runs show Markdown as it is: a TextBlock
/// would make a link of one in a name somebody typed at a sign-in.
fn teams_body(delivery: &Delivery) -> Value {
    let block = |text: &str, weight: &str| {
        let run = json!({ "type": "TextRun", "text": text, "weight": weight });
        json!({ "type": "RichTextBlock", "inlines": [run] })
    };
    let mut blocks = vec![block(&delivery.subject, "Bolder")];
    for paragraph in delivery.text.split(alerts::BETWEEN) {
        blocks.push(block(paragraph, "Default"));
    }
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.2",
                "body": blocks,
            },
        }],
    })
}

/// Posts `delivery` to the Gotify server at `server` for the application
/// whose token is `token`, at `priority`, or at the application's default
/// when none.
fn gotify(
    server: &str,
    token: &str,
    priority: Option<u8>,
    delivery: &Delivery,
    now: u64,
) -> Result<(), Refusal> {
    reachable(server).map_err(Refusal::Failed)?;
    let body = gotify_body(priority, delivery).to_string();
    let headers = [("X-Gotify-Key", token.to_owned())];
    post("Gotify", &format!("{server}/message"), &body, &headers, now)
}

/// The message Gotify gets: its title, its text shown as plain text, and
/// the channel's priority when it has one.
fn gotify_body(priority: Option<u8>, delivery: &Delivery) -> Value {
    let mut body = json!({
        "title": delivery.subject,
        "message": delivery.text,
        "extras": {"client::display": {"contentType": "text/plain"}},
    });
    if let Some(priority) = priority {
        body["priority"] = json!(priority);
    }
    body
}

/// Sends `delivery` to the Pushover user or group `user` through the
/// application whose token is `token`, at `priority`, as the form Pushover's
/// API reads, to `url`.
fn pushover(
    url: &str,
    user: &str,
    token: &str,
    priority: i8,
    delivery: &Delivery,
    now: u64,
) -> Result<(), Refusal> {
    let title = shortened(&delivery.subject, alerts::PUSHOVER_MAX_TITLE);
    let priority = priority.to_string();
    let fields = [
        ("token", token),
        ("user", user),
        ("title", title.as_str()),
        ("message", delivery.text.as_str()),
        ("priority", priority.as_str()),
    ];
    exchange("Pushover", Method::Post, url, Body::Form(&fields), &[], now).map(|_answer| ())
}

/// `text`, or when it has more than `max` characters its first `max` - 1
/// and an ellipsis.
fn shortened(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let kept: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{kept}…")
}

/// Sends `delivery` to the Matrix room `room_id` on the homeserver at
/// `server`, as a notice from the account whose access token is `token`.
fn matrix(
    server: &str,
    token: &str,
    room_id: &str,
    delivery: &Delivery,
    now: u64,
) -> Result<(), Refusal> {
    reachable(server).map_err(Refusal::Failed)?;
    let (url, body) = matrix_request(server, room_id, delivery);
    let headers = [bearer(token)];
    exchange(
        "Matrix",
        Method::Put,
        &url,
        Body::Json(&body),
        &headers,
        now,
    )
    .map(|_answer| ())
}

/// The URL a Matrix notice of `delivery` is put to, in the room `room_id`
/// on the homeserver at `server`, and its body.
fn matrix_request(server: &str, room_id: &str, delivery: &Delivery) -> (String, String) {
    let body = json!({
        "msgtype": "m.notice",
        "body": format!("{}\n\n{}", delivery.subject, delivery.text),
    })
    .to_string();
    let url = format!(
        "{server}/_matrix/client/v3/rooms/{}/send/m.room.message/{}",
        percent_encode(room_id),
        transaction_id(delivery, &body)
    );
    (url, body)
}

/// The Matrix transaction ID of `delivery` sent as `body`: the message's
/// key and the start of the body's SHA-256. Every try of the same text has
/// the same ID, so the homeserver posts it once however often it arrives,
/// and a message that grew between tries gets an ID of its own.
fn transaction_id(delivery: &Delivery, body: &str) -> String {
    let digest = HEXLOWER.encode(&crate::secret::digest(body));
    format!("ocpanel-{}-{}", delivery.key, &digest[..16])
}

/// Joins the account whose access token is `token` to the Matrix room
/// `room`, an ID or an alias, on the homeserver at `server`, at `now`; the
/// room's ID, or why it could not join, with no secret in it.
pub fn join_matrix(server: &str, room: &str, token: &str, now: u64) -> Result<String, String> {
    let secrets = vec![Zeroizing::new(token.to_owned())];
    join(server, room, token, now).map_err(|error| scrub(&error, &secrets))
}

fn join(server: &str, room: &str, token: &str, now: u64) -> Result<String, String> {
    reachable(server)?;
    let url = format!("{server}/_matrix/client/v3/join/{}", percent_encode(room));
    joined_room(&url, token, now)
}

/// Joins a room at the homeserver's join endpoint `url`, as the account whose
/// access token is `token`, at `now`; returns the room's ID.
fn joined_room(url: &str, token: &str, now: u64) -> Result<String, String> {
    let headers = [bearer(token)];
    let answer = match exchange(
        "the homeserver",
        Method::Post,
        url,
        Body::Json("{}"),
        &headers,
        now,
    ) {
        Ok(answer) => answer?,
        Err(Refusal::Failed(why) | Refusal::Final(why)) => return Err(why),
        Err(Refusal::Limited { after, why }) => {
            return Err(format!("{why}; wait {after} s before the next try"));
        }
    };
    let reply: Value = serde_json::from_str(&answer)
        .map_err(|error| format!("the homeserver's reply to the join is not JSON: {error}"))?;
    match reply.get("room_id").and_then(Value::as_str) {
        Some(room_id) => Ok(room_id.to_owned()),
        None => Err("the homeserver's reply to the join names no room_id".to_owned()),
    }
}

/// Whether `host` and `path` are a Discord webhook's.
fn is_discord(host: &str, path: &str) -> bool {
    matches!(
        host,
        "discord.com" | "discordapp.com" | "canary.discord.com" | "ptb.discord.com"
    ) && path.starts_with("/api/webhooks/")
}

/// `text` with Discord's markdown characters escaped.
fn discord_text(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if matches!(character, '\\' | '*' | '_' | '~' | '`' | '|') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// `text` with the three characters Slack reads as markup escaped.
fn slack_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The body a webhook gets: Discord's and Slack's own shapes for their
/// hosts, else a title, a message and both as one text, which Gotify, Home
/// Assistant, Mattermost and most others read, with each of the message's
/// alerts and events as JSON in `events` and how many more it counted in
/// `omitted`.
fn webhook_body(host: &str, path: &str, delivery: &Delivery) -> Value {
    if is_discord(host, path) {
        let content = format!(
            "**{}**\n{}",
            discord_text(&delivery.subject),
            discord_text(&delivery.text)
        );
        let content = match content.char_indices().nth(DISCORD_MAX - 1) {
            Some((end, _character)) => format!("{}…", &content[..end]),
            None => content,
        };
        return json!({"content": content, "allowed_mentions": {"parse": []}});
    }
    if host == "hooks.slack.com" {
        let text = format!(
            "*{}*\n{}",
            slack_text(&delivery.subject),
            slack_text(&delivery.text)
        );
        return json!({ "text": text });
    }
    json!({
        "title": delivery.subject,
        "message": delivery.text,
        "text": format!("{}\n\n{}", delivery.subject, delivery.text),
        "events": delivery.events,
        "omitted": delivery.omitted,
    })
}

/// Posts `delivery` to the webhook at `url`, with `token` as a bearer
/// token and signed with `signing` at `now`, each when given.
fn webhook(
    url: &str,
    token: Option<&str>,
    signing: Option<&str>,
    delivery: &Delivery,
    now: u64,
) -> Result<(), Refusal> {
    reachable(url).map_err(Refusal::Failed)?;
    let host = alerts::parse_url(url)
        .map_err(Refusal::Failed)?
        .host
        .authority();
    let (body, headers) = webhook_request(&host, path_of(url), token, signing, delivery, now)?;
    post("the webhook", url, &body, &headers, now)
}

/// A request's body and the headers it is sent with.
type Outgoing = (String, Vec<(&'static str, String)>);

/// The body and headers the webhook at `host` and `path` gets for
/// `delivery`.
fn webhook_request(
    host: &str,
    path: &str,
    token: Option<&str>,
    signing: Option<&str>,
    delivery: &Delivery,
    now: u64,
) -> Result<Outgoing, Refusal> {
    let body = webhook_body(host, path, delivery).to_string();
    let mut headers: Vec<(&str, String)> = token.into_iter().map(bearer).collect();
    if let Some(secret) = signing {
        let signed = signature(secret, now, &body).map_err(Refusal::Failed)?;
        headers.push((SIGNATURE_HEADER, signed));
    }
    Ok((body, headers))
}

/// The name a mail server is greeted with.
fn client_id(hello: &Host) -> ClientId {
    match hello {
        Host::Name(name) => ClientId::Domain(name.clone()),
        Host::Address(IpAddr::V4(address)) => ClientId::Ipv4(*address),
        Host::Address(IpAddr::V6(address)) => ClientId::Ipv6(*address),
    }
}

fn email(address: &str, delivery: &Delivery, hello: &Host) -> Result<(), String> {
    let Some(server) = &delivery.mail else {
        return Err(
            "no mail server is set for email alerts; an owner sets one on the Alerts page, or the \
             environment does"
                .to_owned(),
        );
    };
    send_mail(
        server,
        address,
        &delivery.subject,
        &delivery.text,
        &[],
        hello,
    )
}

/// A file attached to an email: its name, media type and bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    pub name: String,
    pub media_type: &'static str,
    pub bytes: Vec<u8>,
}

/// Sends `text` under `subject` to `address` through `server`, from its
/// From address, as plain text with the files `attached`; a send that has
/// not finished within TRY_TIMEOUT fails.
pub fn send_mail(
    server: &MailServer,
    address: &str,
    subject: &str,
    text: &str,
    attached: &[Attached],
    hello: &Host,
) -> Result<(), String> {
    let from: Mailbox = server
        .from
        .parse()
        .map_err(|error| format!("the From address {}: {error}", server.from))?;
    let to: Mailbox = address
        .parse()
        .map_err(|error| format!("the address {address}: {error}"))?;
    let builder = Message::builder()
        .from(from)
        .to(to)
        .subject(subject.to_owned());
    let message = match attached {
        [] => builder
            .header(ContentType::TEXT_PLAIN)
            .body(text.to_owned()),
        files => {
            let mut parts = MultiPart::mixed().singlepart(SinglePart::plain(text.to_owned()));
            for file in files {
                let media_type = ContentType::parse(file.media_type)
                    .map_err(|error| format!("the attachment {}: {error}", file.name))?;
                parts = parts.singlepart(
                    lettre::message::Attachment::new(file.name.clone())
                        .body(file.bytes.clone(), media_type),
                );
            }
            builder.multipart(parts)
        }
    }
    .map_err(|error| format!("the message cannot be written: {error}"))?;
    let builder = match server.security {
        Security::Tls => SmtpTransport::relay(&server.host),
        Security::Starttls => SmtpTransport::starttls_relay(&server.host),
        Security::Plain => Ok(SmtpTransport::builder_dangerous(&server.host)),
    }
    .map_err(|error| format!("the mail server {}: {error}", server.host))?;
    let mut builder = builder
        .port(server.port)
        .timeout(Some(CONNECT_TIMEOUT))
        .hello_name(client_id(hello));
    if let (Some(user), Some(password)) = (&server.user, &server.password) {
        builder = builder.credentials(Credentials::new(user.clone(), password.expose().to_owned()));
    }
    let transport = builder.build();
    let (report, outcome) = mpsc::channel();
    thread::Builder::new()
        .name("smtp".to_owned())
        .spawn(move || {
            let result = match transport.send(&message) {
                Ok(_response) => Ok(()),
                Err(error) => Err(error.to_string()),
            };
            if let Err(late) = report.send(result) {
                crate::console::log_warn!(
                    "helper",
                    "a mail server replied after its try had timed out: {late}"
                );
            }
        })
        .map_err(|error| format!("the mail thread could not start: {error}"))?;
    match outcome.recv_timeout(TRY_TIMEOUT) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(format!("the mail server {}: {error}", server.host)),
        Err(RecvTimeoutError::Timeout) => Err(format!(
            "the mail server {} did not finish within {} s",
            server.host,
            TRY_TIMEOUT.as_secs()
        )),
        Err(RecvTimeoutError::Disconnected) => {
            Err("the mail thread ended without a reply".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::Secret;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};

    /// A Unix time in 2026.
    const NOW: u64 = 1_790_000_000;

    fn delivery(target: Target) -> Delivery {
        Delivery {
            channel: 1,
            admin: "alex".to_owned(),
            target,
            mail: None,
            subject: "vpn.example.com: automatic block".to_owned(),
            text: "05:41 UTC  Blocked 198.51.100.9 for 1 day: banned 3 times within 1 day"
                .to_owned(),
            events: vec![json!({"type": "alert", "message": "Blocked 198.51.100.9"})],
            count: crate::alerts::Tally {
                alerts: 1,
                events: 0,
            },
            omitted: 0,
            try_number: 1,
            key: format!("1-{NOW}"),
        }
    }

    fn webhook_target(url: &str, token: Option<&str>, signing: Option<&str>) -> Target {
        Target::Webhook {
            url: Secret::new(url.to_owned()),
            token: token.map(|token| Secret::new(token.to_owned())),
            signing: signing.map(|secret| Secret::new(secret.to_owned())),
        }
    }

    /// Replies to one http request on a loopback port with `status` and
    /// `reply_body`, and returns the request it read.
    fn http_once(
        status: &'static str,
        reply_body: &'static str,
    ) -> (String, mpsc::Receiver<String>) {
        http_reply(status, "", reply_body)
    }

    /// As [`http_once`], with the header lines `headers`, each ending in
    /// CRLF, in the reply.
    fn http_reply(
        status: &'static str,
        headers: &'static str,
        reply_body: &'static str,
    ) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/hook/secret-path-1234",
            listener.local_addr().unwrap()
        );
        let (sender, received) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _peer) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                request.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            request.push_str(&String::from_utf8(body).unwrap());
            let mut stream = stream;
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 {headers}Connection: close\r\n\r\n{reply_body}",
                reply_body.len()
            )
            .unwrap();
            sender.send(request).unwrap();
        });
        (url, received)
    }

    #[test]
    fn a_post_sends_json_and_the_bearer_token() {
        let (url, received) = http_once("200 OK", "{}");
        let body = json!({"topic": "alerts", "message": "hello"}).to_string();
        post("ntfy", &url, &body, &[bearer("tk_secret")], NOW).unwrap();
        let request = received.recv().unwrap();
        assert!(
            request.starts_with("POST /hook/secret-path-1234 HTTP/1.1\r\n"),
            "{request}"
        );
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("content-type: application/json"),
            "{request}"
        );
        assert!(
            lower.contains("authorization: bearer tk_secret"),
            "{request}"
        );
        assert!(
            request.ends_with(r#"{"message":"hello","topic":"alerts"}"#),
            "{request}"
        );
    }

    #[test]
    fn a_refusal_says_why() {
        let (url, _received) = http_once(
            "401 Unauthorized",
            r#"{"ok":false,"error_code":401,"description":"Unauthorized"}"#,
        );
        let error = post("Telegram", &url, "{}", &[], NOW).unwrap_err();
        assert_eq!(
            error,
            Refusal::Final("Telegram replied with status 401: Unauthorized".to_owned())
        );
        let (url, _received) = http_once("302 Found", "");
        let Refusal::Failed(error) = post("the webhook", &url, "{}", &[], NOW).unwrap_err() else {
            panic!("a redirect was taken for a wait");
        };
        assert!(error.contains("redirect (302)"), "{error}");
    }

    #[test]
    fn a_429_waits_as_long_as_the_service_asks() {
        let waited = |status, headers, reply| {
            let (url, _received) = http_reply(status, headers, reply);
            match post("the webhook", &url, "{}", &[], NOW) {
                Err(Refusal::Limited { after, why }) => Ok((after, why)),
                Err(Refusal::Failed(error) | Refusal::Final(error)) => Err(error),
                Ok(()) => Err("sent".to_owned()),
            }
        };
        let (after, why) = waited("429 Too Many Requests", "Retry-After: 120\r\n", "").unwrap();
        assert_eq!(after, 120);
        assert_eq!(why, "the webhook replied with status 429");
        let discord = r#"{"message": "You are being rate limited.", "retry_after": 1.5}"#;
        let (after, why) = waited("429 Too Many Requests", "", discord).unwrap();
        assert_eq!(after, 2);
        assert!(why.ends_with(": You are being rate limited."), "{why}");
        let telegram = r#"{"ok":false,"error_code":429,"description":"Too Many Requests: retry after 35","parameters":{"retry_after":35}}"#;
        assert_eq!(waited("429 Too Many Requests", "", telegram).unwrap().0, 35);
        let ntfy = r#"{"code":42901,"http":429,"error":"limit reached: too many requests"}"#;
        assert_eq!(
            waited("429 Too Many Requests", "", ntfy).unwrap().0,
            alerts::COMBINE_SECONDS
        );
        let (after, why) = waited("429 Too Many Requests", "Retry-After: soon\r\n", "").unwrap();
        assert_eq!(after, alerts::COMBINE_SECONDS);
        assert!(why.contains("'soon' is not a date"), "{why}");
        assert_eq!(
            waited("503 Service Unavailable", "Retry-After: 30\r\n", "")
                .unwrap()
                .0,
            30
        );
        assert_eq!(
            waited("503 Service Unavailable", "", "").unwrap_err(),
            "the webhook replied with status 503"
        );
    }

    #[test]
    fn retry_after_is_seconds_or_an_http_date() {
        assert_eq!(retry_after(" 120 ", NOW), Ok(120));
        assert_eq!(retry_after("99999999999999999999999", NOW), Ok(u64::MAX));
        let at = 1_445_412_480;
        for date in [
            "Wed, 21 Oct 2015 07:28:00 GMT",
            "Wednesday, 21-Oct-15 07:28:00 GMT",
            "Wed Oct 21 07:28:00 2015",
        ] {
            assert_eq!(http_date(date, NOW), Ok(at), "{date}");
            assert_eq!(retry_after(date, at - 30), Ok(30), "{date}");
            assert_eq!(retry_after(date, at + 30), Ok(0), "{date}");
        }
        assert_eq!(
            http_date("Sunday, 06-Nov-94 08:49:37 GMT", NOW),
            Ok(784_111_777)
        );
        assert!(http_date("Wed, 21 Foo 2015 07:28:00 GMT", NOW).is_err());
        assert!(http_date("Wed, 31 Feb 2015 07:28:00 GMT", NOW).is_err());
        assert!(retry_after("", NOW).is_err());
    }

    #[test]
    fn a_signed_webhook_carries_its_signature_and_token() {
        assert_eq!(
            signature("whsec_test", 1_700_000_000, r#"{"a":1}"#).unwrap(),
            "t=1700000000,v1=38877139021993b830af32feea6e18a8da83eb2f6e49ee50bd9e4cf4ca4d3789"
        );
        let (url, received) = http_once("204 No Content", "");
        let message = delivery(webhook_target(&url, Some("tok_abc"), Some("whsec_test")));
        let (body, headers) = webhook_request(
            "hooks.example.com",
            "/hook/secret-path-1234",
            Some("tok_abc"),
            Some("whsec_test"),
            &message,
            NOW,
        )
        .unwrap();
        post("the webhook", &url, &body, &headers, NOW).unwrap();
        let request = received.recv().unwrap();
        let lower = request.to_ascii_lowercase();
        assert!(lower.contains("authorization: bearer tok_abc"), "{request}");
        let (_head, body) = request.split_once("\r\n\r\n").unwrap();
        let expected = signature("whsec_test", NOW, body).unwrap();
        assert!(
            lower.contains(&format!("ocpanel-webhook-signature: {expected}")),
            "{request}"
        );
        let sent: Value = serde_json::from_str(body).unwrap();
        assert_eq!(sent["events"][0]["type"], "alert");
        assert_eq!(sent["omitted"], 0);
    }

    #[test]
    fn reasons_are_short_and_on_one_line() {
        assert_eq!(reason(""), None);
        assert_eq!(
            reason(r#"{"message": "Unknown Webhook", "code": 10015}"#).as_deref(),
            Some("Unknown Webhook")
        );
        assert_eq!(
            reason(r#"{"code":40101,"http":401,"error":"unauthorized"}"#).as_deref(),
            Some("unauthorized")
        );
        assert_eq!(reason(r#"{"other": 1}"#), None);
        assert!(reason("{broken").unwrap().contains("not valid JSON"));
        let page = format!("<html>\n  <body>{}</body>", "x".repeat(400));
        let short = reason(&page).unwrap();
        assert!(!short.contains('\n'));
        assert_eq!(short.chars().count(), MAX_REASON + 1);
    }

    #[test]
    fn errors_lose_their_secrets() {
        let url = "https://discord.com/api/webhooks/1234/abcdefghijklmnop";
        let target = webhook_target(url, Some("tok_abcdef"), Some("whsec_abcdef"));
        let scrubbed = scrub(
            &format!(
                "bad uri {url}; then the path /api/webhooks/1234/abcdefghijklmnop alone; \
                 Bearer tok_abcdef, key whsec_abcdef"
            ),
            &secrets(&target, None),
        );
        assert_eq!(
            scrubbed,
            "bad uri …; then the path … alone; Bearer …, key …"
        );
        let bot = Target::Telegram {
            token: Secret::new("123456789:sample-key-of-a-telegram-bot".to_owned()),
            chat: "1".to_owned(),
        };
        let shown = scrub(
            "io: https://api.telegram.org/bot123456789:sample-key-of-a-telegram-bot/x",
            &secrets(&bot, None),
        );
        assert_eq!(shown, "io: https://api.telegram.org/bot…/x");
    }

    #[test]
    fn http_goes_only_to_private_addresses_when_sent() {
        assert!(reachable("http://192.168.1.10:8123/x").is_ok());
        assert!(reachable("https://203.0.113.5/x").is_ok());
        let public = reachable("http://203.0.113.5/x").unwrap_err();
        assert!(public.contains("private addresses"), "{public}");
        let loopback = reachable("http://localhost:8080/x").unwrap_err();
        assert!(loopback.contains("resolves to"), "{loopback}");
    }

    #[test]
    fn webhooks_get_the_shape_their_service_reads() {
        let message = delivery(webhook_target("https://example.com/x", None, None));
        let discord = webhook_body("discord.com", "/api/webhooks/1/abc", &message);
        assert_eq!(discord.get("events"), None);
        assert_eq!(discord["allowed_mentions"]["parse"], json!([]));
        let content = discord["content"].as_str().unwrap();
        assert!(content.starts_with("**vpn.example.com: automatic block**\n"));
        let slack = webhook_body("hooks.slack.com", "/services/T/B/x", &message);
        assert!(
            slack["text"]
                .as_str()
                .unwrap()
                .starts_with("*vpn.example.com")
        );
        let other = webhook_body("192.168.1.10:8123", "/api/webhook/panel", &message);
        assert_eq!(other["title"], "vpn.example.com: automatic block");
        assert!(other["text"].as_str().unwrap().contains("\n\n05:41 UTC"));
        assert_eq!(other["events"][0]["message"], "Blocked 198.51.100.9");
        assert_eq!(other["omitted"], 0);
        assert_eq!(discord_text("a_b*c"), "a\\_b\\*c");
        assert_eq!(slack_text("<!channel> & co"), "&lt;!channel&gt; &amp; co");
        let long = Delivery {
            text: "z".repeat(3000),
            ..message
        };
        let cut = webhook_body("discord.com", "/api/webhooks/1/abc", &long);
        assert_eq!(
            cut["content"].as_str().unwrap().chars().count(),
            DISCORD_MAX
        );
    }

    /// A mail server on a loopback port that takes one message without
    /// encryption or a password, and returns what it was given.
    fn smtp_once() -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sender, received) = mpsc::channel();
        thread::spawn(move || {
            let (stream, _peer) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer: TcpStream = stream;
            let mut said = String::new();
            writer
                .write_all(b"220 relay.example.com ESMTP\r\n")
                .unwrap();
            let mut data = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                said.push_str(&line);
                if data {
                    if line == ".\r\n" {
                        data = false;
                        writer.write_all(b"250 queued\r\n").unwrap();
                    }
                    continue;
                }
                let verb = line.to_ascii_uppercase();
                let reply: &[u8] = if verb.starts_with("EHLO") {
                    b"250-relay.example.com\r\n250 8BITMIME\r\n"
                } else if verb.starts_with("DATA") {
                    data = true;
                    b"354 go ahead\r\n"
                } else if verb.starts_with("QUIT") {
                    writer.write_all(b"221 bye\r\n").unwrap();
                    break;
                } else {
                    b"250 ok\r\n"
                };
                writer.write_all(reply).unwrap();
            }
            sender.send(said).unwrap();
        });
        (port, received)
    }

    #[test]
    fn email_goes_through_the_mail_server() {
        let (port, received) = smtp_once();
        let mut message = delivery(Target::Email {
            address: "alex@example.com".to_owned(),
        });
        message.mail = Some(MailServer {
            host: "127.0.0.1".to_owned(),
            port,
            security: Security::Plain,
            user: None,
            password: None,
            from: "alerts@example.com".to_owned(),
        });
        assert_eq!(
            send(&message, &Host::Name("vpn.example.com".to_owned())),
            Tried::Sent
        );
        let said = received.recv().unwrap();
        assert!(said.starts_with("EHLO vpn.example.com\r\n"), "{said}");
        assert!(said.contains("MAIL FROM:<alerts@example.com>"), "{said}");
        assert!(said.contains("RCPT TO:<alex@example.com>"), "{said}");
        assert!(
            said.contains("Subject: vpn.example.com: automatic block"),
            "{said}"
        );
        assert!(said.contains("Blocked 198.51.100.9"), "{said}");
    }

    #[test]
    fn email_without_a_mail_server_says_so() {
        let message = delivery(Target::Email {
            address: "alex@example.com".to_owned(),
        });
        let Tried::Failed(error) = send(&message, &Host::Name("vpn.example.com".to_owned())) else {
            panic!("an email without a mail server was not refused");
        };
        assert!(error.contains("no mail server"), "{error}");
    }

    #[test]
    fn a_4xx_is_final_and_408_425_and_5xx_are_tried_again() {
        let refused = |status: &'static str| {
            let (url, _received) = http_reply(status, "", "");
            post("the webhook", &url, "{}", &[], NOW).unwrap_err()
        };
        for status in [
            "400 Bad Request",
            "403 Forbidden",
            "404 Not Found",
            "410 Gone",
        ] {
            assert!(matches!(refused(status), Refusal::Final(_why)), "{status}");
        }
        for status in [
            "408 Request Timeout",
            "425 Too Early",
            "500 Internal Server Error",
            "503 Service Unavailable",
        ] {
            assert!(matches!(refused(status), Refusal::Failed(_why)), "{status}");
        }
    }

    #[test]
    fn matrix_and_pushover_say_how_long_to_wait() {
        let (url, _received) = http_reply(
            "429 Too Many Requests",
            "",
            r#"{"errcode":"M_LIMIT_EXCEEDED","error":"Too many requests","retry_after_ms":2500}"#,
        );
        assert_eq!(
            post("Matrix", &url, "{}", &[], NOW).unwrap_err(),
            Refusal::Limited {
                after: 3,
                why: "Matrix replied with status 429: Too many requests".to_owned()
            }
        );
        let (url, _received) = http_reply(
            "429 Too Many Requests",
            "X-Limit-App-Reset: 1790003600\r\n",
            r#"{"status":0,"errors":["application limit reached"]}"#,
        );
        assert_eq!(
            post("Pushover", &url, "{}", &[], NOW).unwrap_err(),
            Refusal::Limited {
                after: 3600,
                why: "Pushover replied with status 429: application limit reached".to_owned()
            }
        );
        assert!(limit_reset("soon", NOW).is_err());
    }

    #[test]
    fn reasons_come_from_each_services_error_shape() {
        assert_eq!(
            reason(
                r#"{"error":"Unauthorized","errorCode":401,"errorDescription":"you need to provide a valid access token or user credentials to access this api"}"#
            )
            .as_deref(),
            Some(
                "you need to provide a valid access token or user credentials to access this api"
            )
        );
        assert_eq!(
            reason(r#"{"error":{"code":"Forbidden","message":"The workflow is turned off."}}"#)
                .as_deref(),
            Some("The workflow is turned off.")
        );
        assert_eq!(
            reason(r#"{"user":"invalid","errors":["user identifier is invalid"],"status":0}"#)
                .as_deref(),
            Some("user identifier is invalid")
        );
        assert_eq!(
            reason(r#"{"errcode":"M_FORBIDDEN","error":"You are not invited to this room."}"#)
                .as_deref(),
            Some("You are not invited to this room.")
        );
    }

    #[test]
    fn teams_gets_an_adaptive_card_that_shows_markdown_as_it_is() {
        let mut message = delivery(Target::Teams {
            url: Secret::new("https://example.com/x".to_owned()),
        });
        message.text = "05:41 UTC  [first](https://example.com/x) *x*\n\n05:42 UTC  second\n\nand \
                        1 more alert"
            .to_owned();
        let card = teams_body(&message);
        assert_eq!(card["type"], "message");
        let attachment = &card["attachments"][0];
        assert_eq!(
            attachment["contentType"],
            "application/vnd.microsoft.card.adaptive"
        );
        assert_eq!(attachment["content"]["type"], "AdaptiveCard");
        assert_eq!(attachment["content"]["version"], "1.2");
        // Rich text is what cards show without reading Markdown in it.
        let block = |text: &str, weight: &str| {
            let run = json!({ "type": "TextRun", "text": text, "weight": weight });
            json!({ "type": "RichTextBlock", "inlines": [run] })
        };
        assert_eq!(
            attachment["content"]["body"],
            json!([
                block("vpn.example.com: automatic block", "Bolder"),
                block("05:41 UTC  [first](https://example.com/x) *x*", "Default"),
                block("05:42 UTC  second", "Default"),
                block("and 1 more alert", "Default"),
            ])
        );
    }

    #[test]
    fn gotify_gets_the_app_token_plain_text_and_the_priority() {
        let message = delivery(Target::Email {
            address: "alex@example.com".to_owned(),
        });
        let body = gotify_body(Some(8), &message);
        assert_eq!(body["priority"], 8);
        assert_eq!(body["title"], "vpn.example.com: automatic block");
        assert_eq!(
            body["extras"]["client::display"]["contentType"],
            "text/plain"
        );
        assert_eq!(gotify_body(None, &message).get("priority"), None);
        let (url, received) = http_once("200 OK", r#"{"id":1}"#);
        let headers = [("X-Gotify-Key", "AbCdEfGhIjK1234".to_owned())];
        post(
            "Gotify",
            &format!("{url}/message"),
            &body.to_string(),
            &headers,
            NOW,
        )
        .unwrap();
        let request = received.recv().unwrap();
        assert!(
            request.starts_with("POST /hook/secret-path-1234/message HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request
                .to_ascii_lowercase()
                .contains("x-gotify-key: abcdefghijk1234"),
            "{request}"
        );
    }

    #[test]
    fn pushover_gets_a_form_with_its_title_cut_to_fit() {
        let (url, received) = http_once("200 OK", r#"{"status":1,"request":"5042853c"}"#);
        let mut message = delivery(Target::Email {
            address: "alex@example.com".to_owned(),
        });
        message.subject = format!("{}: automatic block", "v".repeat(300));
        pushover(
            &url,
            "uQiRzpo4DXghDmr9QzzfQu27cmVRsG",
            "azGDORePK8gMaC0QOYAMyEEuzJnyUi",
            -1,
            &message,
            NOW,
        )
        .unwrap();
        let request = received.recv().unwrap();
        assert!(
            request
                .to_ascii_lowercase()
                .contains("content-type: application/x-www-form-urlencoded"),
            "{request}"
        );
        let (_head, body) = request.split_once("\r\n\r\n").unwrap();
        assert!(
            body.starts_with(
                "token=azGDORePK8gMaC0QOYAMyEEuzJnyUi&user=uQiRzpo4DXghDmr9QzzfQu27cmVRsG&title="
            ),
            "{body}"
        );
        assert!(
            body.contains(&format!(
                "title={}%E2%80%A6&message=05%3A41+UTC++Blocked+198.51.100.9",
                "v".repeat(249)
            )),
            "{body}"
        );
        assert!(body.ends_with("&priority=-1"), "{body}");
        assert_eq!(shortened("short", 250), "short");
    }

    #[test]
    fn matrix_puts_a_notice_whose_transaction_every_try_shares() {
        let message = delivery(Target::Email {
            address: "alex@example.com".to_owned(),
        });
        let (url, received) = http_once("200 OK", r#"{"event_id":"$abc"}"#);
        let (put, body) = matrix_request(&url, "!Kq2Vx9:example.org", &message);
        let headers = [bearer("syt_token_1234")];
        let answer = exchange(
            "Matrix",
            Method::Put,
            &put,
            Body::Json(&body),
            &headers,
            NOW,
        )
        .unwrap()
        .unwrap();
        assert_eq!(answer, r#"{"event_id":"$abc"}"#);
        let request = received.recv().unwrap();
        let id = transaction_id(&message, &body);
        assert!(id.starts_with(&format!("ocpanel-1-{NOW}-")), "{id}");
        assert!(
            request.starts_with(&format!(
                "PUT /hook/secret-path-1234/_matrix/client/v3/rooms/%21Kq2Vx9%3Aexample.org/send/\
                 m.room.message/{id} HTTP/1.1\r\n"
            )),
            "{request}"
        );
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer syt_token_1234"),
            "{request}"
        );
        let (_head, sent) = request.split_once("\r\n\r\n").unwrap();
        let sent: Value = serde_json::from_str(sent).unwrap();
        assert_eq!(sent["msgtype"], "m.notice");
        assert!(
            sent["body"]
                .as_str()
                .unwrap()
                .starts_with("vpn.example.com: automatic block\n\n05:41 UTC")
        );
        let again = matrix_request(&url, "!Kq2Vx9:example.org", &message).0;
        assert_eq!(again, put);
        let grown = Delivery {
            text: format!("{}\n\n05:42 UTC  more", message.text),
            ..message.clone()
        };
        assert_ne!(matrix_request(&url, "!Kq2Vx9:example.org", &grown).0, put);
    }

    #[test]
    fn a_join_answers_the_room_id_or_why_not() {
        let (url, received) = http_once("200 OK", r#"{"room_id":"!Kq2Vx9:example.org"}"#);
        assert_eq!(
            joined_room(&url, "syt_token_1234", NOW).unwrap(),
            "!Kq2Vx9:example.org"
        );
        let request = received.recv().unwrap();
        assert!(
            request.starts_with("POST /hook/secret-path-1234 HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(request.ends_with("{}"), "{request}");
        let (url, _received) = http_once(
            "403 Forbidden",
            r#"{"errcode":"M_FORBIDDEN","error":"You are not invited to this room."}"#,
        );
        assert_eq!(
            joined_room(&url, "syt_token_1234", NOW).unwrap_err(),
            "the homeserver replied with status 403: You are not invited to this room."
        );
        let (url, _received) = http_once("200 OK", r#"{"other":1}"#);
        let unnamed = joined_room(&url, "syt_token_1234", NOW).unwrap_err();
        assert!(unnamed.contains("names no room_id"), "{unnamed}");
        let public = join_matrix("http://203.0.113.5", "#a:example.org", "syt_tok", NOW);
        assert!(public.unwrap_err().contains("private addresses"));
    }

    #[test]
    fn new_channels_errors_lose_their_secrets() {
        let push = Target::Pushover {
            user: Secret::new("uQiRzpo4DXghDmr9QzzfQu27cmVRsG".to_owned()),
            token: Secret::new("azGDORePK8gMaC0QOYAMyEEuzJnyUi".to_owned()),
            priority: 0,
        };
        assert_eq!(
            scrub(
                "user=uQiRzpo4DXghDmr9QzzfQu27cmVRsG token=azGDORePK8gMaC0QOYAMyEEuzJnyUi",
                &secrets(&push, None)
            ),
            "user=… token=…"
        );
        let room = Target::Matrix {
            server: "https://matrix.example.org".to_owned(),
            room: "#alerts:example.org".to_owned(),
            token: Secret::new("syt_YWxleA_secret".to_owned()),
            room_id: "!Kq2Vx9:example.org".to_owned(),
        };
        assert_eq!(
            scrub("Bearer syt_YWxleA_secret", &secrets(&room, None)),
            "Bearer …"
        );
        let teams_url = "https://prod-12.westus.logic.azure.com/workflows/abc?sig=Zq9Ylk3m";
        let flow = Target::Teams {
            url: Secret::new(teams_url.to_owned()),
        };
        assert_eq!(
            scrub(&format!("bad {teams_url}"), &secrets(&flow, None)),
            "bad …"
        );
    }
}
