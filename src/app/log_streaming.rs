//! The Log streaming page: the SIEM destinations owners add, how sending to
//! each stands, and the dialogs that add, change, test and remove them.

use super::*;
use crate::alerts::Secret;
use crate::protocol::{LogDestinationView, LogStreamingView};
use crate::siem::{self, Facility, Framing, Kind};
use crate::siemdests::{self, Form as DestinationForm, Target};

/// Where the page is.
pub(super) const PAGE: &str = "/log-streaming";

/// A kind of event as a destination's dialog offers it.
pub(super) struct KindChoice {
    pub(super) value: &'static str,
    pub(super) label: &'static str,
    pub(super) checked: bool,
}

/// A choice in a select: its value, its label, and whether it is chosen.
pub(super) struct Choice {
    pub(super) value: String,
    pub(super) label: String,
    pub(super) chosen: bool,
}

/// How sending to a destination stands: sending, failing since a time and
/// why, or stopped by a refusal at a time and why.
pub(super) enum Status {
    Sending,
    Failing(Stamp, String),
    Stopped(Stamp, String),
}

/// A destination as the page lists it.
pub(super) struct DestinationRow {
    pub(super) id: u32,
    pub(super) summary: String,
    /// The kinds of event it takes, as the list names them.
    pub(super) kind_names: String,
    pub(super) status: Status,
    /// What waits in its queue, or why that cannot be told.
    pub(super) waiting: String,
    pub(super) delivered: Option<Stamp>,
    /// Whether its events travel unencrypted.
    pub(super) plain: bool,
    pub(super) by: String,
    pub(super) added: Stamp,
}

/// The dialog that adds a destination of one type or changes one.
pub(super) struct Dialog {
    /// The part of the dialog's element IDs.
    pub(super) dom: String,
    pub(super) heading: String,
    /// The destination it changes; none for one it adds.
    pub(super) id: Option<u32>,
    /// syslog, splunk, datadog or json.
    pub(super) target: &'static str,
    pub(super) address: Option<String>,
    pub(super) address_label: &'static str,
    pub(super) address_example: &'static str,
    pub(super) sites: Vec<Choice>,
    pub(super) facilities: Vec<Choice>,
    pub(super) framings: Vec<Choice>,
    pub(super) index: Option<String>,
    pub(super) tags: Option<String>,
    pub(super) header: String,
    pub(super) batch: String,
    pub(super) kinds: Vec<KindChoice>,
    pub(super) token_label: &'static str,
    /// The end of the token saved, for a destination that has one.
    pub(super) token: Option<String>,
    pub(super) ca: Option<String>,
    pub(super) certificate: Option<String>,
}

impl Dialog {
    /// The dialog that adds a destination of type `target`.
    fn adding(target: &'static str, heading: &str) -> Dialog {
        let (address_label, address_example, token_label) = match target {
            "syslog" => ("Address", "logs.example.com:6514", "Token"),
            "splunk" => (
                "URL",
                "https://splunk.example.com:8088/services/collector/event",
                "HEC token",
            ),
            "datadog" => ("URL", "", "API key"),
            _json => ("URL", "https://collector.example.com/events", "Token"),
        };
        Dialog {
            dom: format!("{target}-new"),
            heading: heading.to_owned(),
            id: None,
            target,
            address: None,
            address_label,
            address_example,
            sites: site_choices(siemdests::DATADOG_SITES[0]),
            facilities: facility_choices(Facility::ByKind),
            framings: framing_choices(Framing::default()),
            index: None,
            tags: None,
            header: crate::siemsend::JSON_HEADER.to_owned(),
            batch: siemdests::BATCH.to_string(),
            kinds: kind_choices(&Kind::defaults()),
            token_label,
            token: None,
            ca: None,
            certificate: None,
        }
    }

    /// The dialog that changes `destination`.
    fn changing(destination: &LogDestinationView) -> Dialog {
        let mut dialog = Dialog::adding(destination.target.key(), &destination.summary);
        dialog.dom = format!("destination-{}", destination.id);
        dialog.id = Some(destination.id);
        dialog.kinds = kind_choices(&destination.kinds);
        dialog.token = destination.token.clone();
        dialog.ca = destination.ca.clone();
        dialog.certificate = destination.certificate.clone();
        match &destination.target {
            Target::Syslog {
                address,
                facility,
                framing,
            } => {
                dialog.address = Some(address.clone());
                dialog.facilities = facility_choices(*facility);
                dialog.framings = framing_choices(*framing);
            }
            Target::Splunk { url, index, batch } => {
                dialog.address = Some(url.clone());
                dialog.index = index.clone();
                dialog.batch = batch.to_string();
            }
            Target::Datadog { site, tags } => {
                dialog.sites = site_choices(site);
                dialog.tags = tags.clone();
            }
            Target::Json { url, header, batch } => {
                dialog.address = Some(url.clone());
                dialog.header = header.clone();
                dialog.batch = batch.to_string();
            }
        }
        dialog
    }

    /// Whether it adds a destination rather than changing one.
    pub(super) fn adds(&self) -> bool {
        self.id.is_none()
    }

    /// Whether it takes a token: every type but syslog.
    pub(super) fn takes_token(&self) -> bool {
        self.target != "syslog"
    }

    /// Whether a new destination of its type must have a token.
    pub(super) fn needs_token(&self) -> bool {
        matches!(self.target, "splunk" | "datadog") && self.adds()
    }

    /// Whether it offers a CA and a client certificate: every type but
    /// Datadog.
    pub(super) fn takes_certificates(&self) -> bool {
        self.target != "datadog"
    }

    /// Whether it sets how many events go in one request.
    pub(super) fn batches(&self) -> bool {
        matches!(self.target, "splunk" | "json")
    }
}

#[derive(Template)]
#[template(path = "log_streaming.html")]
pub(super) struct LogStreamingPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    csrf: String,
    rows: Vec<DestinationRow>,
    dialogs: Vec<Dialog>,
    /// Why this server sends nothing itself, as on a replica.
    elsewhere: Option<String>,
    /// Why events could not be queued.
    failure: Option<String>,
    warning_icon: &'static str,
}

fn kind_choices(chosen: &BTreeSet<Kind>) -> Vec<KindChoice> {
    siem::KINDS
        .into_iter()
        .map(|kind| KindChoice {
            value: kind.value(),
            label: kind.label(),
            checked: chosen.contains(&kind),
        })
        .collect()
}

fn site_choices(chosen: &str) -> Vec<Choice> {
    siemdests::DATADOG_SITES
        .into_iter()
        .map(|site| Choice {
            value: site.to_owned(),
            label: site.to_owned(),
            chosen: site == chosen,
        })
        .collect()
}

fn facility_choices(chosen: Facility) -> Vec<Choice> {
    Facility::choices()
        .into_iter()
        .map(|facility| Choice {
            value: facility.value(),
            label: facility.label(),
            chosen: facility == chosen,
        })
        .collect()
}

fn framing_choices(chosen: Framing) -> Vec<Choice> {
    Framing::ALL
        .into_iter()
        .map(|framing| Choice {
            value: framing.value().to_owned(),
            label: framing.label().to_owned(),
            chosen: framing == chosen,
        })
        .collect()
}

fn row_of(destination: &LogDestinationView) -> DestinationRow {
    let status = match (&destination.stopped, &destination.failed) {
        (Some(stopped), _failed) => Status::Stopped(stamp(stopped.at), stopped.why.clone()),
        (None, Some((at, why))) => Status::Failing(stamp(*at), why.clone()),
        (None, None) => Status::Sending,
    };
    let waiting = match &destination.waiting {
        Ok(0) => "Nothing waiting".to_owned(),
        Ok(bytes) => format!("{} waiting", units::amount(*bytes)),
        Err(why) => format!("The queue cannot be read: {why}"),
    };
    DestinationRow {
        id: destination.id,
        summary: destination.summary.clone(),
        kind_names: destination
            .kinds
            .iter()
            .map(|kind| kind.label())
            .collect::<Vec<_>>()
            .join(", "),
        status,
        waiting,
        delivered: destination.delivered.map(stamp),
        plain: destination.plain,
        by: destination.by.clone(),
        added: stamp(destination.added),
    }
}

fn page_of(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    view: LogStreamingView,
) -> LogStreamingPage {
    let mut dialogs = vec![
        Dialog::adding("syslog", "Add syslog over TLS"),
        Dialog::adding("splunk", "Add Splunk HEC"),
        Dialog::adding("datadog", "Add Datadog"),
        Dialog::adding("json", "Add a JSON destination"),
    ];
    dialogs.extend(view.destinations.iter().map(Dialog::changing));
    LogStreamingPage {
        title: "Log streaming - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, PAGE),
        notice,
        csrf: who.csrf.clone(),
        rows: view.destinations.iter().map(row_of).collect(),
        dialogs,
        elsewhere: view.elsewhere.as_deref().map(sentence),
        failure: view.failure,
        warning_icon: icons::WARNING,
    }
}

/// The page, for an owner.
pub(super) async fn page(
    State(app): State<App>,
    Query(query): Query<DoneQuery>,
    headers: HeaderMap,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let notice = match query.done.as_deref() {
        Some("added") => Some(Notice::done("Added the destination.")),
        Some("changed") => Some(Notice::done("Saved the destination.")),
        Some("removed") => Some(Notice::done("Removed the destination.")),
        Some("tested") => Some(Notice::done("The test event was delivered.")),
        Some(_) | None => None,
    };
    view(&app, &who, notice).await
}

async fn view(app: &App, who: &Who, notice: Option<Notice>) -> Response {
    let reply = app
        .helper
        .call(Call::LogStreaming {
            session: who.session.clone(),
        })
        .await;
    match reply {
        Ok(Reply::LogStreaming { view }) => html(&page_of(app, who, notice, view)),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => html(&page_of(
            app,
            who,
            Some(Notice::refused(sentence(&message))),
            LogStreamingView::default(),
        )),
        Ok(other) => failure(&format!(
            "the helper replied to a log streaming request with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// What a change on the page came to, as the page shows it.
async fn changed(
    app: &App,
    who: &Who,
    reply: Result<Reply, String>,
    done: &'static str,
) -> Response {
    match reply {
        Ok(Reply::Done) => see_other(done, &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(app, who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(Reply::Error { message }) => failure(&message),
        Ok(other) => failure(&format!(
            "the helper replied to a change of a log streaming destination with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Text from a secret field: none when it was left empty, which keeps what
/// is saved.
fn secret(value: String) -> Option<Secret> {
    match value.trim().is_empty() {
        true => None,
        false => Some(Secret::new(value)),
    }
}

/// A destination's dialog as the page sends it: the form's token, the
/// destination's ID when it changes one, the destination, and whether to
/// send what the panel has recorded.
struct Posted {
    csrf: String,
    id: Option<u32>,
    form: DestinationForm,
    history: bool,
}

fn posted(pairs: Vec<(String, String)>) -> Result<Posted, String> {
    let mut posted = Posted {
        csrf: String::new(),
        id: None,
        form: DestinationForm::default(),
        history: false,
    };
    for (name, value) in pairs {
        match name.as_str() {
            "csrf" => posted.csrf = value,
            "id" => {
                let id = value
                    .parse::<u32>()
                    .map_err(|error| format!("'{value}' is not a destination: {error}"))?;
                posted.id = Some(id);
            }
            "target" => posted.form.target = value,
            "address" => posted.form.address = value,
            "site" => posted.form.site = value,
            "facility" => posted.form.facility = value,
            "framing" => posted.form.framing = value,
            "index" => posted.form.index = value,
            "tags" => posted.form.tags = value,
            "header" => posted.form.header = value,
            "batch" => posted.form.batch = value,
            "kind" => {
                posted.form.kinds.insert(Kind::parse(&value)?);
            }
            "token" => posted.form.token = secret(value),
            "ca" => posted.form.ca = value,
            "certificate" => posted.form.certificate = value,
            "key" => posted.form.key = secret(value),
            "history" => posted.history = value == "on",
            other => return Err(format!("'{other}' is not a field of a destination")),
        }
    }
    Ok(posted)
}

/// Adds a destination.
pub(super) async fn add(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let posted = match posted(pairs) {
        Ok(posted) => posted,
        Err(message) => return bad_request(&message),
    };
    let reply = app
        .helper
        .call(Call::AddLogDestination {
            session: who.session.clone(),
            csrf: posted.csrf,
            form: posted.form,
            history: posted.history,
        })
        .await;
    changed(&app, &who, reply, "/log-streaming?done=added").await
}

/// Saves a destination's changes.
pub(super) async fn change(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let posted = match posted(pairs) {
        Ok(posted) => posted,
        Err(message) => return bad_request(&message),
    };
    let Some(id) = posted.id else {
        return bad_request("the change names no destination");
    };
    let reply = app
        .helper
        .call(Call::ChangeLogDestination {
            session: who.session.clone(),
            csrf: posted.csrf,
            id,
            form: posted.form,
        })
        .await;
    changed(&app, &who, reply, "/log-streaming?done=changed").await
}

#[derive(Deserialize)]
pub(super) struct DestinationId {
    csrf: String,
    id: u32,
}

/// Removes a destination and the events it had waiting.
pub(super) async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DestinationId>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveLogDestination {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    changed(&app, &who, reply, "/log-streaming?done=removed").await
}

/// Sends a destination a test event and shows what came of it.
pub(super) async fn test(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DestinationId>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::TestLogDestination {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    changed(&app, &who, reply, "/log-streaming?done=tested").await
}
