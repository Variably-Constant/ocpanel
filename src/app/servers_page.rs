//! The Servers page: this server and the others an admin may use, how each
//! stands, and the dialogs with which owners add, change and remove servers.
//! Also the page with every server's sessions, and what the pages with the
//! users, rules and blocks of several servers share with these two.

use futures_util::future;

use super::form_fields::Fields;
use super::*;
use crate::alerts::Secret;
use crate::protocol::{ServerView, ServersView};
use crate::serverapi::{
    Change, Check, Checked, Entrance, Failure, Found, Online, Part, RemoteSession, Versions,
};
use crate::servers::{Access, AdminGroup, Form as ServerForm, HERE, HERE_NAME};

/// Where the page is, and the page with every server's sessions.
pub(super) const PAGE: &str = "/servers";
pub(super) const SESSIONS: &str = "/servers/sessions";

/// Why a server takes no changes whose token is a viewer's.
const READS_ONLY: &str = "its token is a viewer's, which changes nothing";

/// The fields of the dialog that adds or changes a server.
const SERVER_FIELDS: [&str; 13] = [
    "csrf",
    "id",
    "name",
    "address",
    "token",
    "ca",
    "open_to",
    "role",
    "admin",
    "admin_group",
    "groups",
    "signals",
    "locks",
];

/// The fields of the dialog that adds or changes a group of admins.
const GROUP_FIELDS: [&str; 4] = ["csrf", "id", "name", "member"];

/// Another response in place of the page a request is for: the sign-in, or
/// why the page cannot be shown.
pub(super) struct Instead(Box<Response>);

impl Instead {
    pub(super) fn of(response: Response) -> Instead {
        Instead(Box::new(response))
    }

    fn sign_in() -> Instead {
        Instead::of(see_other("/login", &[]))
    }
}

impl IntoResponse for Instead {
    fn into_response(self) -> Response {
        *self.0
    }
}

/// The signed-in admin, once no other page has to come first.
pub(super) async fn enter(app: &App, headers: &HeaderMap) -> Result<Who, Instead> {
    match signed_in(app, headers).await {
        Ok(Some(who)) if who.landing() == "/" => Ok(who),
        Ok(Some(who)) => Err(Instead::of(see_other(who.landing(), &[]))),
        Ok(None) => Err(Instead::sign_in()),
        Err(error) => Err(Instead::of(failure(&error))),
    }
}

/// The time now, for the pages' spans.
pub(super) fn moment() -> Result<u64, Instead> {
    clock::now().map_err(|error| Instead::of(failure(&error)))
}

/// A link to one of the Servers pages.
pub(super) struct TabLink {
    pub(super) label: &'static str,
    pub(super) href: &'static str,
    pub(super) current: bool,
}

/// What is above each of the Servers pages: its name, the links to the
/// others, what a change came to, and the servers left out.
pub(super) struct Head {
    pub(super) title: &'static str,
    pub(super) summary: String,
    pub(super) tabs: Vec<TabLink>,
    pub(super) notices: Vec<Notice>,
    pub(super) left_out: Vec<String>,
}

impl Head {
    pub(super) fn new(current: &str, title: &'static str, summary: String) -> Head {
        let tabs = [
            ("Servers", PAGE),
            ("Sessions", SESSIONS),
            ("Users", server_users_page::PAGE),
            ("Firewall", server_rules_page::PAGE),
            ("Blocks", server_blocks_page::PAGE),
        ];
        Head {
            title,
            summary,
            tabs: tabs
                .into_iter()
                .map(|(label, href)| TabLink {
                    label,
                    href,
                    current: href == current,
                })
                .collect(),
            notices: Vec::new(),
            left_out: Vec::new(),
        }
    }
}

/// A server in the lists and choices of the Servers pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Spot {
    pub(super) id: u32,
    pub(super) name: String,
    /// Why nothing can be read there now; none while its panel works.
    pub(super) silent: Option<String>,
    /// Why nothing can be changed there; none while it takes changes.
    pub(super) fixed: Option<String>,
    /// Whether a dialog starts with it ticked.
    pub(super) picked: bool,
}

impl Spot {
    /// The same server, ticked in a dialog.
    pub(super) fn ticked(&self) -> Spot {
        Spot {
            picked: true,
            ..self.clone()
        }
    }
}

/// This server and then the others in `view`, as the pages list them.
pub(super) fn spots(view: &ServersView) -> Vec<Spot> {
    let mut spots = vec![Spot {
        id: HERE,
        name: HERE_NAME.to_owned(),
        silent: None,
        fixed: view.elsewhere.clone(),
        picked: false,
    }];
    spots.extend(view.servers.iter().map(|server| {
        let (silent, fixed) = match server.check.as_ref().map(|check| &check.state) {
            Some(Checked::Fails(refused)) => {
                let why = clause(refused.why()).to_owned();
                (Some(why.clone()), Some(why))
            }
            Some(Checked::Works(about)) if matches!(about.token.role, Role::Viewer) => {
                (None, Some(READS_ONLY.to_owned()))
            }
            Some(Checked::Works(_)) | None => (None, None),
        };
        Spot {
            id: server.id,
            name: server.name.clone(),
            silent,
            fixed,
            picked: false,
        }
    }));
    spots
}

/// The servers of `spots` a form's boxes name, or why it names none.
pub(super) fn chosen(spots: &[Spot], fields: &Fields) -> Result<Vec<Spot>, String> {
    let mut chosen: Vec<Spot> = Vec::new();
    for value in fields.all("server") {
        let id: u32 = value
            .parse()
            .map_err(|error| format!("'{value}' is not a server: {error}"))?;
        match spots.iter().find(|spot| spot.id == id) {
            Some(spot) if chosen.contains(spot) => {}
            Some(spot) => chosen.push(spot.clone()),
            None => {
                return Err("a server you chose is gone, or you may not use it".to_owned());
            }
        }
    }
    match chosen.is_empty() {
        true => Err("choose at least one server".to_owned()),
        false => Ok(chosen),
    }
}

/// The servers the signed-in admin may use.
pub(super) async fn load(app: &App, who: &Who) -> Result<ServersView, Instead> {
    let reply = app
        .helper
        .call(Call::Servers {
            session: who.session.clone(),
        })
        .await;
    match reply {
        Ok(Reply::Servers { view }) => Ok(view),
        Ok(Reply::Denied) => Err(Instead::sign_in()),
        Ok(other) => Err(Instead::of(failure(&format!(
            "the helper replied to a request for the servers with {other:?}"
        )))),
        Err(error) => Err(Instead::of(failure(&error))),
    }
}

/// Reads `part` of the server at `spot`: what it found, or why nothing. A
/// server that cannot be read never takes the others off the page.
pub(super) async fn read_one(
    app: &App,
    who: &Who,
    spot: &Spot,
    part: Part,
) -> Result<Result<Found, String>, Instead> {
    if let Some(why) = &spot.silent {
        return Ok(Err(why.clone()));
    }
    let reply = app
        .helper
        .call(Call::ReadServer {
            session: who.session.clone(),
            id: spot.id,
            part,
        })
        .await;
    match reply {
        Ok(Reply::ServerPart { result }) => Ok(result.map_err(|refused| refused.why().to_owned())),
        Ok(Reply::Denied) => Err(Instead::sign_in()),
        Ok(Reply::Invalid { message } | Reply::Error { message }) => Ok(Err(message)),
        Ok(other) => Ok(Err(format!(
            "the helper replied to a request for a part of a server with {other:?}"
        ))),
        Err(error) => Ok(Err(error)),
    }
}

/// The line that says why `spot` is not on a page.
pub(super) fn left_out(spot: &Spot, why: &str) -> String {
    format!("{} is left out: {}.", spot.name, clause(why))
}

/// Reads `part` of every server in `spots` at once: what `take` makes of it
/// beside each server, and a line for each server left out.
pub(super) async fn read_all<T>(
    app: &App,
    who: &Who,
    spots: &[Spot],
    part: Part,
    take: fn(Found) -> Option<T>,
) -> Result<(Vec<(Spot, T)>, Vec<String>), Instead> {
    let reads = spots.iter().map(|spot| read_one(app, who, spot, part));
    let results = future::try_join_all(reads).await?;
    let mut read = Vec::new();
    let mut lines = Vec::new();
    for (spot, result) in spots.iter().zip(results) {
        match result.map(take) {
            Ok(Some(found)) => read.push((spot.clone(), found)),
            Ok(None) => lines.push(left_out(spot, "it sent another part than requested")),
            Err(why) => lines.push(left_out(spot, &why)),
        }
    }
    Ok((read, lines))
}

/// What a change came to: the servers it was made on, each with what the
/// client of a VPN user added there needs, and the servers it was not made
/// on, each with the reason.
#[derive(Default)]
pub(super) struct Results {
    pub(super) done: Vec<(String, Option<Entrance>)>,
    pub(super) refused: Vec<(String, String)>,
}

impl Results {
    /// A notice for each server `change` was not made on.
    pub(super) fn refusals(&self, change: &Change) -> Vec<Notice> {
        self.refused
            .iter()
            .map(|(server, why)| {
                Notice::refused(format!(
                    "{server}: could not {}: {}.",
                    change.describe(false),
                    clause(why)
                ))
            })
            .collect()
    }

    /// A notice for each server: first those `change` was made on.
    pub(super) fn notices(&self, change: &Change) -> Vec<Notice> {
        let done = self.done.iter().map(|(server, _entrance)| {
            Notice::done(&format!("{server}: {}.", change.describe(true)))
        });
        done.chain(self.refusals(change)).collect()
    }
}

/// Makes `change` on every server in `chosen` at once, for the form with the
/// CSRF token `csrf`.
pub(super) async fn change_all(
    app: &App,
    who: &Who,
    csrf: &str,
    chosen: &[Spot],
    change: &Change,
) -> Result<Results, Instead> {
    let changes = chosen.iter().map(|spot| async move {
        match &spot.fixed {
            Some(why) => Ok(Err(why.clone())),
            None => change_one(app, who, csrf, spot.id, change).await,
        }
    });
    let mut results = Results::default();
    for (spot, result) in chosen.iter().zip(future::try_join_all(changes).await?) {
        match result {
            Ok(entrance) => results.done.push((spot.name.clone(), entrance)),
            Err(why) => results.refused.push((spot.name.clone(), why)),
        }
    }
    Ok(results)
}

/// Makes `change` on server `id`: what came of it, or why it was not made.
/// One that fails never hides what came of the change on the others.
async fn change_one(
    app: &App,
    who: &Who,
    csrf: &str,
    id: u32,
    change: &Change,
) -> Result<Result<Option<Entrance>, String>, Instead> {
    let reply = app
        .helper
        .call(Call::ChangeOnServer {
            session: who.session.clone(),
            csrf: csrf.to_owned(),
            id,
            change: Box::new(change.clone()),
        })
        .await;
    match reply {
        Ok(Reply::ServerChanged { result }) => {
            Ok(result.map_err(|refused| refused.why().to_owned()))
        }
        Ok(Reply::Denied) => Err(Instead::sign_in()),
        Ok(Reply::Invalid { message } | Reply::Error { message }) => Ok(Err(message)),
        Ok(other) => Ok(Err(format!(
            "the helper replied to a change on a server with {other:?}"
        ))),
        Err(error) => Ok(Err(error)),
    }
}

/// How a server stands: its pill's class and word, a line under it, and
/// since when something is wrong.
struct Health {
    class: &'static str,
    word: &'static str,
    note: String,
    since: Option<Stamp>,
}

/// How a server stands whose VPN server is `online`, or has not run `since`.
fn running(online: Option<Online>, since: Option<u64>, now: u64) -> Health {
    match online {
        Some(online) => Health {
            class: "pill-ok",
            word: "Online",
            note: format!("Up for {}", span(now.saturating_sub(online.up_since))),
            since: None,
        },
        None => Health {
            class: "pill-bad",
            word: "VPN server stopped",
            note: String::new(),
            since: since.map(stamp),
        },
    }
}

/// How another server stands by its last check.
fn health(check: Option<&Check>, now: u64) -> Health {
    let Some(check) = check else {
        return Health {
            class: "pill-mute",
            word: "Not checked yet",
            note: String::new(),
            since: None,
        };
    };
    match &check.state {
        Checked::Works(about) => running(about.online, check.trouble_since, now),
        Checked::Fails(refused) => Health {
            class: "pill-bad",
            word: match refused {
                Failure::Token(_why) => "Token refused",
                Failure::Silent(_why) | Failure::Refused(_why) => "No response",
            },
            note: sentence(refused.why()),
            since: check.trouble_since.map(stamp),
        },
    }
}

/// The versions of a server, each with what it is of.
fn versions_of(versions: &Versions) -> Vec<String> {
    [
        ("ocpanel", &versions.ocpanel),
        ("ocserv", &versions.ocserv),
        ("Image", &versions.image),
    ]
    .into_iter()
    .filter_map(|(what, version)| version.as_ref().map(|version| format!("{what} {version}")))
    .collect()
}

/// The token this panel has for a server, as that server describes it.
struct TokenNote {
    role: &'static str,
    /// Whether it lets the pages change nothing there.
    reads_only: bool,
    ends: Option<Stamp>,
    /// Whether it ends within the days the dashboard warns of.
    soon: bool,
}

/// A server as the page lists it.
struct ServerRow {
    id: u32,
    name: String,
    /// Where its panel is; none for this server.
    address: Option<String>,
    /// The name it gives itself.
    host: Option<String>,
    health: Health,
    sessions: Option<u64>,
    versions: Vec<String>,
    token: Option<TokenNote>,
    checked: Option<Stamp>,
    /// Who may use it, as an owner sees it.
    open_to: Option<String>,
}

/// This server's row.
fn here_row(view: &ServersView, now: u64) -> ServerRow {
    ServerRow {
        id: HERE,
        name: HERE_NAME.to_owned(),
        address: None,
        host: view.versions.name.clone(),
        health: running(view.online, None, now),
        sessions: view.online.map(|online| online.active_sessions),
        versions: versions_of(&view.versions),
        token: None,
        checked: None,
        open_to: None,
    }
}

/// Another server's row. `made` has the owners' own groups of admins.
fn row_of(server: &ServerView, made: &[AdminGroup], now: u64) -> ServerRow {
    let about = match server.check.as_ref().map(|check| &check.state) {
        Some(Checked::Works(about)) => Some(about),
        Some(Checked::Fails(_)) | None => None,
    };
    ServerRow {
        id: server.id,
        name: server.name.clone(),
        address: Some(server.address.clone()),
        host: about.and_then(|about| about.versions.name.clone()),
        health: health(server.check.as_ref(), now),
        sessions: about
            .and_then(|about| about.online)
            .map(|online| online.active_sessions),
        versions: match about {
            Some(about) => versions_of(&about.versions),
            None => Vec::new(),
        },
        token: about.map(|about| TokenNote {
            role: role_name(about.token.role),
            reads_only: matches!(about.token.role, Role::Viewer),
            ends: about.token.expires.map(stamp),
            soon: about
                .token
                .expires
                .is_some_and(|at| at <= now.saturating_add(EXPIRY_WARNING_DAYS * 86_400)),
        }),
        checked: server.check.as_ref().map(|check| stamp(check.at)),
        open_to: server
            .kept
            .as_ref()
            .map(|kept| capitalized(&kept.access.describe(made))),
    }
}

/// A group of admins as the page lists it for an owner.
struct GroupRow {
    id: u32,
    name: String,
    members: String,
    /// The names of the servers open to it.
    servers: String,
}

/// The row of `group`, one of those in `view`.
fn group_row(group: &AdminGroup, view: &ServersView) -> GroupRow {
    let members: Vec<&str> = group.members.iter().map(String::as_str).collect();
    let is_open = |server: &&ServerView| {
        let access = server.kept.as_ref().map(|kept| &kept.access);
        matches!(access, Some(Access::Chosen { own_groups, .. }) if own_groups.contains(&group.id))
    };
    let servers: Vec<&str> = view
        .servers
        .iter()
        .filter(is_open)
        .map(|server| server.name.as_str())
        .collect();
    GroupRow {
        id: group.id,
        name: group.name.clone(),
        members: members.join(", "),
        servers: servers.join(", "),
    }
}

/// A box of a dialog: what it sends, its words, and whether it is ticked.
struct Tick {
    value: String,
    label: String,
    on: bool,
}

/// A box for each of `admins` and of the names in `chosen`, which are ticked.
fn admin_ticks(admins: &[String], chosen: &BTreeSet<String>) -> Vec<Tick> {
    let offered: BTreeSet<&String> = admins.iter().chain(chosen).collect();
    offered
        .into_iter()
        .map(|name| Tick {
            value: name.clone(),
            label: name.clone(),
            on: chosen.contains(name),
        })
        .collect()
}

/// The dialog that adds a server or changes one.
struct ServerDialog {
    /// The part of the dialog's element IDs.
    dom: String,
    heading: String,
    /// The server it changes; none for one it adds.
    id: Option<u32>,
    name: String,
    address: String,
    /// The end of the token saved.
    token: Option<String>,
    ca: String,
    /// Whether the server is open to chosen admins only.
    chosen: bool,
    roles: Vec<Tick>,
    admins: Vec<Tick>,
    /// The owners' own groups of admins.
    own_groups: Vec<Tick>,
    /// The groups of the sign-in provider, one per line.
    groups: String,
    /// Whether the servers tell each other about attacks, and lock the users
    /// Suricata locks on the other.
    signals: bool,
    locks: bool,
}

impl ServerDialog {
    /// The dialog with `form`'s values, which adds a server or changes the
    /// one of `known`: its ID and the end of its token. It offers the admins
    /// and groups of `view`.
    fn of(form: &ServerForm, known: Option<(u32, &str)>, view: &ServersView) -> ServerDialog {
        let nobody = BTreeSet::new();
        let none = BTreeSet::new();
        let (chosen, roles, names, groups, own_groups) = match &form.access {
            Access::Everyone => (false, None, &nobody, &nobody, &none),
            Access::Chosen {
                roles,
                admins,
                groups,
                own_groups,
            } => (true, Some(roles), admins, groups, own_groups),
        };
        ServerDialog {
            dom: match known {
                Some((id, _token)) => format!("server-{id}"),
                None => "server-new".to_owned(),
            },
            heading: match known {
                Some(_known) => format!("Change {}", form.name),
                None => "Add a server".to_owned(),
            },
            id: known.map(|(id, _token)| id),
            name: form.name.clone(),
            address: form.address.clone(),
            token: known.map(|(_id, token)| token.to_owned()),
            ca: form.ca.clone(),
            chosen,
            roles: [(Role::Operator, "Operators"), (Role::Viewer, "Viewers")]
                .into_iter()
                .map(|(role, label)| Tick {
                    value: role_value(role).to_owned(),
                    label: label.to_owned(),
                    on: roles.is_some_and(|roles| roles.contains(&role)),
                })
                .collect(),
            admins: admin_ticks(&view.admins, names),
            own_groups: view
                .groups
                .iter()
                .map(|group| Tick {
                    value: group.id.to_string(),
                    label: group.name.clone(),
                    on: own_groups.contains(&group.id),
                })
                .collect(),
            groups: groups.iter().fold(String::new(), |text, group| {
                let line = if text.is_empty() { "" } else { "\n" };
                format!("{text}{line}{group}")
            }),
            signals: form.signals,
            locks: form.locks,
        }
    }
}

/// The dialog that adds a group of admins or changes one.
struct GroupDialog {
    /// The part of the dialog's element IDs.
    dom: String,
    heading: String,
    /// The group it changes; none for one it adds.
    id: Option<u32>,
    name: String,
    members: Vec<Tick>,
}

impl GroupDialog {
    /// The dialog that adds a group or changes `known`, with the name and the
    /// members `typed` before a refusal, or else those the group has. It
    /// offers `admins`.
    fn of(
        known: Option<&AdminGroup>,
        typed: Option<(&str, &BTreeSet<String>)>,
        admins: &[String],
    ) -> GroupDialog {
        let nobody = BTreeSet::new();
        let (name, members) = match (typed, known) {
            (Some(typed), _known) => typed,
            (None, Some(group)) => (group.name.as_str(), &group.members),
            (None, None) => ("", &nobody),
        };
        GroupDialog {
            dom: match known {
                Some(group) => format!("group-{}", group.id),
                None => "group-new".to_owned(),
            },
            heading: match known {
                Some(group) => format!("Change {}", group.name),
                None => "Add an admin group".to_owned(),
            },
            id: known.map(|group| group.id),
            name: name.to_owned(),
            members: admin_ticks(admins, members),
        }
    }
}

/// What an owner filled in before a refusal, so that the dialog opens with
/// it again: for a server or a group of admins, the one `id` or a new one.
enum Typed {
    Server {
        id: Option<u32>,
        form: ServerForm,
    },
    Group {
        id: Option<u32>,
        name: String,
        members: BTreeSet<String>,
    },
}

/// The dialogs that add and change servers, with what was `typed` in one.
fn server_dialogs(view: &ServersView, typed: Option<&Typed>) -> Vec<ServerDialog> {
    let form_of = |id: Option<u32>| match typed {
        Some(Typed::Server { id: of, form }) if *of == id => Some(form),
        Some(_) | None => None,
    };
    let empty = ServerForm {
        signals: true,
        ..ServerForm::default()
    };
    let adding = match form_of(None) {
        Some(form) => form,
        None => &empty,
    };
    let mut dialogs = vec![ServerDialog::of(adding, None, view)];
    for server in &view.servers {
        let Some(kept) = &server.kept else {
            continue;
        };
        let saved = ServerForm {
            name: server.name.clone(),
            address: server.address.clone(),
            token: None,
            ca: match &kept.ca {
                Some(ca) => ca.clone(),
                None => String::new(),
            },
            access: kept.access.clone(),
            signals: kept.signals,
            locks: kept.locks,
        };
        let form = match form_of(Some(server.id)) {
            Some(form) => form,
            None => &saved,
        };
        let known = Some((server.id, kept.token.as_str()));
        dialogs.push(ServerDialog::of(form, known, view));
    }
    dialogs
}

/// The dialogs that add and change groups of admins, with what was `typed`
/// in one.
fn group_dialogs(view: &ServersView, typed: Option<&Typed>) -> Vec<GroupDialog> {
    let filled = |id: Option<u32>| match typed {
        Some(Typed::Group {
            id: of,
            name,
            members,
        }) if *of == id => Some((name.as_str(), members)),
        Some(_) | None => None,
    };
    let mut dialogs = vec![GroupDialog::of(None, filled(None), &view.admins)];
    dialogs.extend(
        view.groups
            .iter()
            .map(|group| GroupDialog::of(Some(group), filled(Some(group.id)), &view.admins)),
    );
    dialogs
}

#[derive(Template)]
#[template(path = "servers.html")]
struct ServersPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    head: Head,
    csrf: String,
    rows: Vec<ServerRow>,
    /// The dialogs that add and change servers, for an owner while the list
    /// can be changed here.
    dialogs: Vec<ServerDialog>,
    /// The groups of admins, for an owner.
    groups: Option<Vec<GroupRow>>,
    /// The dialogs that add and change them, as for the servers.
    group_dialogs: Vec<GroupDialog>,
}

async fn view(
    app: &App,
    who: &Who,
    notices: Vec<Notice>,
    typed: Option<Typed>,
) -> Result<Response, Instead> {
    let view = load(app, who).await?;
    let now = moment()?;
    let mut rows = vec![here_row(&view, now)];
    rows.extend(
        view.servers
            .iter()
            .map(|server| row_of(server, &view.groups, now)),
    );
    let owner = matches!(who.role, Role::Owner);
    let (dialogs, group_dialogs) = match owner && who.accepts_changes() {
        true => (
            server_dialogs(&view, typed.as_ref()),
            group_dialogs(&view, typed.as_ref()),
        ),
        false => (Vec::new(), Vec::new()),
    };
    let groups = view.groups.iter().map(|group| group_row(group, &view));
    let mut head = Head::new(PAGE, "Servers", summary(&view));
    head.notices = notices;
    Ok(html(&ServersPage {
        title: "Servers - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, PAGE),
        head,
        csrf: who.csrf.clone(),
        rows,
        dialogs,
        groups: owner.then(|| groups.collect()),
        group_dialogs,
    }))
}

/// How many servers there are, and how many of them have a problem.
fn summary(view: &ServersView) -> String {
    let count = view.servers.len() + 1;
    let troubled = view
        .servers
        .iter()
        .filter_map(|server| server.check.as_ref())
        .filter(|check| check.state.trouble().is_some())
        .count()
        + usize::from(view.online.is_none());
    let servers = match count {
        1 => "This server, and no other yet".to_owned(),
        count => format!("{count} servers"),
    };
    match troubled {
        0 => servers,
        1 => format!("{servers}, 1 with a problem"),
        troubled => format!("{servers}, {troubled} with a problem"),
    }
}

/// The page, for every admin.
pub(super) async fn page(
    State(app): State<App>,
    Query(query): Query<DoneQuery>,
    headers: HeaderMap,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let done = match query.done.as_deref() {
        Some("added") => Some("Added the server."),
        Some("changed") => Some("Saved the server."),
        Some("removed") => Some("Removed the server and its token."),
        Some("checked") => Some("The server responds and accepts the token."),
        Some("group-added") => Some("Added the admin group."),
        Some("group-changed") => Some("Saved the admin group."),
        Some("group-removed") => Some("Removed the admin group."),
        Some(_) | None => None,
    };
    view(
        &app,
        &who,
        done.map(Notice::done).into_iter().collect(),
        None,
    )
    .await
}

/// Shows what a change of the servers or groups came to: the page at `done`,
/// or why it was refused beside what the owner had `typed`.
async fn changed(
    app: &App,
    who: &Who,
    reply: Result<Reply, String>,
    done: &'static str,
    typed: Option<Typed>,
) -> Result<Response, Instead> {
    match reply {
        Ok(Reply::Done) => Ok(see_other(done, &[])),
        Ok(Reply::Denied) => Err(Instead::sign_in()),
        Ok(Reply::Invalid { message }) => {
            view(app, who, vec![Notice::refused(sentence(&message))], typed).await
        }
        Ok(Reply::Error { message }) => Err(Instead::of(failure(&message))),
        Ok(other) => Err(Instead::of(failure(&format!(
            "the helper replied to a change on the Servers page with {other:?}"
        )))),
        Err(error) => Err(Instead::of(failure(&error))),
    }
}

/// The server a dialog's `fields` describe.
fn server_form(fields: &Fields) -> Result<ServerForm, String> {
    let access = match fields.one("open_to") {
        "everyone" => Access::Everyone,
        "chosen" => Access::Chosen {
            roles: fields
                .all("role")
                .map(|role| role_of(role).ok_or_else(|| format!("'{role}' is not a role")))
                .collect::<Result<_, _>>()?,
            admins: fields.all("admin").map(str::to_owned).collect(),
            groups: fields.one("groups").lines().map(str::to_owned).collect(),
            own_groups: fields
                .all("admin_group")
                .map(|value| number(value, "an admin group"))
                .collect::<Result<_, _>>()?,
        },
        other => return Err(format!("'{other}' is not a choice of who may use a server")),
    };
    let token = fields.one("token");
    Ok(ServerForm {
        name: fields.one("name").to_owned(),
        address: fields.one("address").to_owned(),
        token: (!token.trim().is_empty()).then(|| Secret::new(token.to_owned())),
        ca: fields.one("ca").to_owned(),
        access,
        signals: fields.one("signals") == "on",
        locks: fields.one("locks") == "on",
    })
}

/// The number of `what`, a server or an admin group, in a form's `value`.
fn number(value: &str, what: &str) -> Result<u32, String> {
    value
        .parse()
        .map_err(|error| format!("'{value}' is not the number of {what}: {error}"))
}

/// Adds a server.
pub(super) async fn add(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let fields = Fields(pairs);
    let form = fields
        .only(&SERVER_FIELDS)
        .and_then(|()| server_form(&fields))
        .map_err(|message| Instead::of(bad_request(&message)))?;
    let reply = app
        .helper
        .call(Call::AddServer {
            session: who.session.clone(),
            csrf: fields.one("csrf").to_owned(),
            form: Box::new(form.clone()),
        })
        .await;
    let typed = Typed::Server { id: None, form };
    changed(&app, &who, reply, "/servers?done=added", Some(typed)).await
}

/// Saves a server's changes.
pub(super) async fn change(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let fields = Fields(pairs);
    let (id, form) = fields
        .only(&SERVER_FIELDS)
        .and_then(|()| Ok((number(fields.one("id"), "a server")?, server_form(&fields)?)))
        .map_err(|message| Instead::of(bad_request(&message)))?;
    let reply = app
        .helper
        .call(Call::ChangeServer {
            session: who.session.clone(),
            csrf: fields.one("csrf").to_owned(),
            id,
            form: Box::new(form.clone()),
        })
        .await;
    let typed = Typed::Server { id: Some(id), form };
    changed(&app, &who, reply, "/servers?done=changed", Some(typed)).await
}

/// Saves the group of admins a dialog's `pairs` describe: the group `id` or
/// a new one.
async fn keep_group(
    app: &App,
    headers: &HeaderMap,
    fields: &Fields,
    id: Option<u32>,
    done: &'static str,
) -> Result<Response, Instead> {
    let who = enter(app, headers).await?;
    let name = fields.one("name").to_owned();
    let members: BTreeSet<String> = fields.all("member").map(str::to_owned).collect();
    let reply = app
        .helper
        .call(Call::KeepAdminGroup {
            session: who.session.clone(),
            csrf: fields.one("csrf").to_owned(),
            id,
            name: name.clone(),
            members: members.clone(),
        })
        .await;
    let typed = Typed::Group { id, name, members };
    changed(app, &who, reply, done, Some(typed)).await
}

/// Adds a group of admins.
pub(super) async fn add_group(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let fields = Fields(pairs);
    fields
        .only(&GROUP_FIELDS)
        .map_err(|message| Instead::of(bad_request(&message)))?;
    keep_group(&app, &headers, &fields, None, "/servers?done=group-added").await
}

/// Saves a group of admins with another name or other members.
pub(super) async fn change_group(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let fields = Fields(pairs);
    let id = fields
        .only(&GROUP_FIELDS)
        .and_then(|()| number(fields.one("id"), "an admin group"))
        .map_err(|message| Instead::of(bad_request(&message)))?;
    let done = "/servers?done=group-changed";
    keep_group(&app, &headers, &fields, Some(id), done).await
}

/// Removes a group of admins.
pub(super) async fn remove_group(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ServerId>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let reply = app
        .helper
        .call(Call::RemoveAdminGroup {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    changed(&app, &who, reply, "/servers?done=group-removed", None).await
}

/// A form that names a server or a group of admins by its number.
#[derive(Deserialize)]
pub(super) struct ServerId {
    csrf: String,
    id: u32,
}

/// Removes a server and its token.
pub(super) async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ServerId>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let reply = app
        .helper
        .call(Call::RemoveServer {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    changed(&app, &who, reply, "/servers?done=removed", None).await
}

/// Checks a server now.
pub(super) async fn check(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ServerId>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let reply = app
        .helper
        .call(Call::CheckServer {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    changed(&app, &who, reply, "/servers?done=checked", None).await
}

/// A session on one of the servers, as the page lists it.
struct SessionLine {
    server: u32,
    server_name: String,
    id: u64,
    user: String,
    initials: String,
    /// The group and session number under the user's name.
    detail: String,
    client: String,
    client_version: String,
    vpn: Vec<String>,
    remote: String,
    connected: String,
    sent: String,
    received: String,
    /// Whether the page offers to end it.
    ends: bool,
}

#[derive(Template)]
#[template(path = "servers_sessions.html")]
struct AllSessionsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    head: Head,
    csrf: String,
    rows: Vec<SessionLine>,
}

/// `session` on the server at `spot`, for an admin who `operates` or only
/// reads.
fn session_line(spot: &Spot, session: RemoteSession, operates: bool, now: u64) -> SessionLine {
    let reported = |value: Option<String>| match value {
        Some(value) => value,
        None => "Not reported".to_owned(),
    };
    let counted = |bytes: Option<u64>| match bytes {
        Some(bytes) => units::amount(bytes),
        None => "Not reported".to_owned(),
    };
    let (client, client_version) = match &session.user_agent {
        Some(agent) => client_and_version(agent),
        None => ("Not reported".to_owned(), String::new()),
    };
    SessionLine {
        server: spot.id,
        server_name: spot.name.clone(),
        id: session.id,
        initials: session
            .user
            .chars()
            .take(2)
            .collect::<String>()
            .to_uppercase(),
        detail: match &session.group {
            Some(group) => format!("Group {group}, session {}", session.id),
            None => format!("Session {}", session.id),
        },
        user: session.user,
        client,
        client_version,
        vpn: session
            .vpn_ipv4
            .into_iter()
            .chain(session.vpn_ipv6)
            .collect(),
        remote: reported(session.remote_ip),
        connected: match session.connected_at {
            Some(at) => span(now.saturating_sub(at)),
            None => "Not reported".to_owned(),
        },
        sent: counted(session.sent),
        received: counted(session.received),
        ends: operates && spot.fixed.is_none(),
    }
}

/// The page with every server's sessions.
async fn sessions_view(
    app: &App,
    who: &Who,
    view: &ServersView,
    notices: Vec<Notice>,
) -> Result<Response, Instead> {
    let take = |found| match found {
        Found::Sessions(sessions) => Some(sessions),
        _ => None,
    };
    let (read, lines) = read_all(app, who, &spots(view), Part::Sessions, take).await?;
    let now = moment()?;
    let operates = !matches!(who.role, Role::Viewer);
    let servers = read.len();
    let mut rows: Vec<SessionLine> = Vec::new();
    for (spot, sessions) in read {
        rows.extend(
            sessions
                .into_iter()
                .map(|session| session_line(&spot, session, operates, now)),
        );
    }
    rows.sort_by_key(|row| row.user.to_lowercase());
    let count = |count: usize, what: &str| match count {
        1 => format!("1 {what}"),
        count => format!("{count} {what}s"),
    };
    let summary = format!(
        "{} on {}",
        count(rows.len(), "session"),
        count(servers, "server")
    );
    let mut head = Head::new(SESSIONS, "Sessions on every server", summary);
    head.notices = notices;
    head.left_out = lines;
    Ok(html(&AllSessionsPage {
        title: "Sessions on every server - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, PAGE),
        head,
        csrf: who.csrf.clone(),
        rows,
    }))
}

/// Every server's sessions, for every admin.
pub(super) async fn sessions(
    State(app): State<App>,
    Query(query): Query<DoneQuery>,
    headers: HeaderMap,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let view = load(&app, &who).await?;
    let ended = query.done.as_deref() == Some("ended");
    let notices = ended.then(|| Notice::done("Ended the session."));
    sessions_view(&app, &who, &view, notices.into_iter().collect()).await
}

#[derive(Deserialize)]
pub(super) struct EndForm {
    csrf: String,
    server: u32,
    id: u64,
    user: String,
}

/// Ends a session on one of the servers.
pub(super) async fn end_session(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<EndForm>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let view = load(&app, &who).await?;
    let fields = Fields(vec![("server".to_owned(), form.server.to_string())]);
    let chosen =
        chosen(&spots(&view), &fields).map_err(|message| Instead::of(bad_request(&message)))?;
    let change = Change::EndSession {
        id: form.id,
        user: form.user,
    };
    let results = change_all(&app, &who, &form.csrf, &chosen, &change).await?;
    match results.refused.is_empty() {
        true => Ok(see_other("/servers/sessions?done=ended", &[])),
        false => sessions_view(&app, &who, &view, results.notices(&change)).await,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::mpsc;

    use super::super::testing::{self, got};
    use super::*;
    use crate::client::PendingReply;
    use crate::protocol::ServerKept;
    use crate::serverapi::{About, NewKey, TokenFacts};

    pub(in crate::app) const FORM: &str = "application/x-www-form-urlencoded";

    /// When the test servers were checked and added.
    const THEN: u64 = 1_800_000_000;

    /// What the test helper is asked to do to a server: the server and the
    /// change.
    pub(in crate::app) type Changes = mpsc::Receiver<(u32, Change)>;

    fn about(role: Role, online: Option<u64>, expires: Option<u64>) -> Checked {
        Checked::Works(About {
            online: online.map(|active_sessions| Online {
                up_since: THEN,
                active_sessions,
            }),
            versions: Versions {
                name: Some("<b>vpn</b>.example.com".to_owned()),
                ocpanel: Some("1.3.0".to_owned()),
                ocserv: Some("1.6.1".to_owned()),
                image: None,
            },
            token: TokenFacts {
                name: "central".to_owned(),
                role,
                expires,
            },
        })
    }

    /// The servers of the test panel as an admin with `role` sees them:
    /// vpn2, which takes changes; vpn3, whose token is a viewer's; vpn4,
    /// which refuses the token; and vpn5, which nobody checked yet.
    fn servers(role: Role) -> ServersView {
        let refused = Checked::Fails(Failure::Token("the <i>token</i> has expired.".to_owned()));
        let states = [
            Some(about(Role::Operator, Some(2), Some(THEN))),
            Some(about(Role::Viewer, None, None)),
            Some(refused),
            None,
        ];
        let owner = matches!(role, Role::Owner);
        let servers = (1..).zip(states).map(|(id, state)| ServerView {
            id,
            name: format!("vpn{}", id + 1),
            address: format!("https://vpn{}.example.com", id + 1),
            check: state.map(|state| Check {
                at: THEN,
                trouble_since: state.trouble().map(|_trouble| THEN),
                state,
            }),
            kept: owner.then(|| ServerKept {
                token: "ocp_...wxyz".to_owned(),
                ca: None,
                access: Access::Chosen {
                    roles: BTreeSet::from([Role::Operator]),
                    admins: BTreeSet::from(["kim".to_owned()]),
                    groups: BTreeSet::from(["eu-admins".to_owned(), "staff".to_owned()]),
                    own_groups: BTreeSet::from([7]),
                },
                signals: true,
                locks: false,
                by: "alex".to_owned(),
                added: THEN,
            }),
        });
        ServersView {
            online: Some(Online {
                up_since: THEN,
                active_sessions: 1,
            }),
            versions: Versions::default(),
            servers: servers.collect(),
            admins: match owner {
                true => vec!["kim".to_owned(), "sam".to_owned()],
                false => Vec::new(),
            },
            groups: match owner {
                true => vec![
                    AdminGroup {
                        id: 7,
                        name: "<b>EU</b> team".to_owned(),
                        members: BTreeSet::from(["kim".to_owned()]),
                    },
                    AdminGroup {
                        id: 8,
                        name: "Night shift".to_owned(),
                        members: BTreeSet::new(),
                    },
                ],
                false => Vec::new(),
            },
            elsewhere: None,
        }
    }

    /// What the test helper does with `change`: whatever is about riley is
    /// refused, and a user added gets an address, pins and a key.
    fn made(change: &Change) -> Result<Option<Entrance>, Failure> {
        if change.describe(false).contains("riley") {
            return Err(Failure::Refused("riley is managed elsewhere.".to_owned()));
        }
        Ok(match change {
            Change::AddUser { .. } => Some(Entrance {
                address: "vpn.example.com:4443".to_owned(),
                camouflage: Some("hidden".to_owned()),
                pin: Some("pin-sha256:abc".to_owned()),
                next_pin: None,
                authenticator: Some(NewKey {
                    key: "JBSWY3DPEHPK3PXP".to_owned(),
                }),
            }),
            _other => None,
        })
    }

    /// The port of a panel for an admin with `role`, whose helper reads
    /// `parts` of the servers, and the changes the helper is asked for. It
    /// cannot read vpn5, refuses a list that names nope, and gives no reply
    /// to a change on vpn2 that is about quinn.
    pub(in crate::app) async fn panel(role: Role, parts: fn(u32, Part) -> Found) -> (u16, Changes) {
        let (sender, changes) = mpsc::channel();
        let helper = Helper::new(move |request| -> PendingReply {
            let reply = match request {
                Call::ChangeOnServer { id: 1, change, .. }
                    if change.describe(false).contains("quinn") =>
                {
                    return Box::pin(async { Err("the helper closed the connection".to_owned()) });
                }
                Call::Whoami { session } if session == "token" => testing::admin(role),
                Call::Servers { .. } => Reply::Servers {
                    view: servers(role),
                },
                Call::ReadServer { id: 4, .. } => Reply::ServerPart {
                    result: Err(Failure::Silent("it is <u>down</u>".to_owned())),
                },
                Call::ReadServer { id, part, .. } => Reply::ServerPart {
                    result: Ok(parts(id, part)),
                },
                Call::ChangeOnServer {
                    csrf, id, change, ..
                } if csrf == "form-token" => {
                    let result = made(&change);
                    sender.send((id, *change)).unwrap();
                    Reply::ServerChanged { result }
                }
                Call::AddServer { form, .. } | Call::ChangeServer { form, .. } => {
                    match form.name.as_str() {
                        "nope" => Reply::Invalid {
                            message: "nope was not saved: it is <u>down</u>".to_owned(),
                        },
                        _any => Reply::Done,
                    }
                }
                Call::RemoveServer { id: 1, .. } | Call::CheckServer { id: 1, .. } => Reply::Done,
                Call::KeepAdminGroup {
                    csrf,
                    id,
                    name,
                    members,
                    ..
                } if csrf == "form-token" => match (id, name.as_str(), members.len()) {
                    (_any, "nope", _members) => Reply::Invalid {
                        message: "there is no admin named <u>riley</u>".to_owned(),
                    },
                    (None, "Weekend", 2) | (Some(7), "Berlin team", 0) => Reply::Done,
                    _other => Reply::Denied,
                },
                Call::RemoveAdminGroup { csrf, id: 7, .. } if csrf == "form-token" => Reply::Done,
                _other => Reply::Denied,
            };
            Box::pin(async move { Ok(reply) })
        });
        (testing::serve(router(testing::app(helper))).await, changes)
    }

    /// The page at `path` of the panel on `port`.
    pub(in crate::app) async fn shown(port: u16, path: &str) -> String {
        let (status, _, page) = got(port, path, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {page}");
        assert!(!page.contains("<b>"), "{path}: {page}");
        page
    }

    /// What the form at `path` with `fields` and the panel's CSRF token leads
    /// to: the next page's address, or the page in its place.
    pub(in crate::app) async fn posted(
        port: u16,
        path: &str,
        fields: &str,
    ) -> Result<String, String> {
        let body = format!("csrf=form-token&{fields}");
        let (status, mut to, page) = got(port, path, Some((FORM, body))).await;
        match (status, to.pop()) {
            (StatusCode::SEE_OTHER, Some(to)) => Ok(to),
            (StatusCode::OK | StatusCode::BAD_REQUEST, None) => Err(page),
            other => panic!("{path} with {fields}: {other:?}: {page}"),
        }
    }

    pub(in crate::app) fn has(page: &str, parts: &[&str]) {
        for part in parts {
            assert!(page.contains(part), "{part} is missing: {page}");
        }
    }

    pub(in crate::app) fn lacks(page: &str, parts: &[&str]) {
        for part in parts {
            assert!(!page.contains(part), "{part} is there: {page}");
        }
    }

    fn sessions(id: u32, part: Part) -> Found {
        assert_eq!(part, Part::Sessions);
        let session = |user: &str| RemoteSession {
            id: 40 + u64::from(id),
            user: user.to_owned(),
            group: Some("staff".to_owned()),
            remote_ip: Some("203.0.113.9".to_owned()),
            vpn_ipv4: Some("192.168.255.2".to_owned()),
            vpn_ipv6: None,
            user_agent: None,
            hostname: None,
            connected_at: Some(THEN),
            received: Some(1024),
            sent: None,
        };
        Found::Sessions(match id {
            1 => vec![session("<b>sam</b>"), session("riley")],
            _others => vec![session("alex")],
        })
    }

    #[test]
    fn the_page_lists_each_server_and_how_it_stands() {
        testing::run(async {
            let (port, _changes) = panel(Role::Owner, sessions).await;
            let page = shown(port, PAGE).await;
            has(
                &page,
                &[
                    "5 servers, 2 with a problem",
                    "This server",
                    "&#60;b&#62;vpn&#60;/b&#62;.example.com",
                    "VPN server stopped",
                    "Token refused",
                    "The &#60;i&#62;token&#60;/i&#62; has expired.",
                    "Not checked yet",
                    "Changes nothing there",
                    "ocpanel 1.3.0",
                    "Open to: Owners; operators; the admin kim; \
                     the admin group &#60;b&#62;EU&#60;/b&#62; team; \
                     the sign-in provider&#39;s groups eu-admins, staff",
                    "name=\"admin_group\" value=\"7\" checked",
                    "name=\"admin_group\" value=\"8\">",
                    "id=\"group-new-dialog\"",
                    "id=\"group-7-dialog\"",
                    "Its admins lose their access to vpn2, vpn3, vpn4, vpn5, unless",
                    "id=\"group-8-remove-dialog\"",
                    "No server is open to it.",
                    "id=\"server-new-dialog\"",
                    "id=\"server-1-dialog\"",
                    "Leave empty to keep ocp_...wxyz",
                    "value=\"kim\" checked",
                    "value=\"sam\">",
                    ">eu-admins\nstaff</textarea>",
                    "href=\"https://vpn2.example.com/\" target=\"_blank\" rel=\"noopener noreferrer\"",
                ],
            );
            let (port, _changes) = panel(Role::Operator, sessions).await;
            let page = shown(port, PAGE).await;
            has(&page, &["vpn2", "Check vpn2 now"]);
            lacks(
                &page,
                &[
                    "Open to:",
                    "server-new-dialog",
                    "ocp_",
                    "Remove vpn2",
                    "Admin groups",
                ],
            );
        });
    }

    #[test]
    fn groups_of_admins_are_added_changed_and_removed() {
        testing::run(async {
            let (port, _changes) = panel(Role::Owner, sessions).await;
            for (path, fields, to, notice) in [
                (
                    "/servers/groups/add",
                    "name=Weekend&member=kim&member=sam",
                    "/servers?done=group-added",
                    "Added the admin group.",
                ),
                (
                    "/servers/groups/change",
                    "id=7&name=Berlin+team",
                    "/servers?done=group-changed",
                    "Saved the admin group.",
                ),
                (
                    "/servers/groups/remove",
                    "id=7",
                    "/servers?done=group-removed",
                    "Removed the admin group.",
                ),
            ] {
                assert_eq!(posted(port, path, fields).await.as_deref(), Ok(to));
                has(&shown(port, to).await, &[notice]);
            }
            let typed = "id=8&name=nope&member=riley&member=sam";
            let page = posted(port, "/servers/groups/change", typed)
                .await
                .unwrap_err();
            has(
                &page,
                &[
                    "There is no admin named &#60;u&#62;riley&#60;/u&#62;.",
                    "id=\"group-8-name\" name=\"name\" value=\"nope\"",
                    "name=\"member\" value=\"riley\" checked",
                ],
            );
            for (path, fields, why) in [
                (
                    "/servers/groups/add",
                    "name=a&role=viewer",
                    "'role' is not a field",
                ),
                (
                    "/servers/groups/change",
                    "id=x&name=a",
                    "'x' is not the number of an admin group",
                ),
                (
                    "/servers/add",
                    "name=a&open_to=chosen&admin_group=x",
                    "'x' is not the number of an admin group",
                ),
            ] {
                let page = posted(port, path, fields).await.unwrap_err();
                has(&page, &[why]);
            }
        });
    }

    #[test]
    fn a_refused_server_is_shown_with_what_was_typed_and_without_its_token() {
        testing::run(async {
            let (port, _changes) = panel(Role::Owner, sessions).await;
            let fields = "address=https%3A%2F%2Fvpn9.example.com&token=ocp_typed&ca=&groups=a%0D%0Ab\
                          &open_to=chosen&role=viewer&admin=sam";
            let page = posted(port, "/servers/add", &format!("name=nope&{fields}"))
                .await
                .unwrap_err();
            has(
                &page,
                &[
                    "Nope was not saved: it is &#60;u&#62;down&#60;/u&#62;.",
                    "value=\"nope\"",
                    "value=\"https://vpn9.example.com\"",
                    "value=\"sam\" checked",
                    "value=\"viewer\" checked",
                    ">a\nb</textarea>",
                ],
            );
            lacks(&page, &["ocp_typed"]);
            for (path, fields, to) in [
                (
                    "/servers/add",
                    format!("name=ok&{fields}"),
                    "/servers?done=added",
                ),
                (
                    "/servers/change",
                    format!("id=2&name=ok&{fields}"),
                    "/servers?done=changed",
                ),
                (
                    "/servers/remove",
                    "id=1".to_owned(),
                    "/servers?done=removed",
                ),
                ("/servers/check", "id=1".to_owned(), "/servers?done=checked"),
            ] {
                assert_eq!(posted(port, path, &fields).await.as_deref(), Ok(to));
            }
            for (path, fields, why) in [
                (
                    "/servers/add",
                    format!("name=ok&{fields}&by=me"),
                    "'by' is not a field",
                ),
                (
                    "/servers/add",
                    "name=ok&open_to=all".to_owned(),
                    "'all' is not a choice",
                ),
                (
                    "/servers/change",
                    format!("id=x&name=ok&{fields}"),
                    "'x' is not the number of a server",
                ),
            ] {
                let page = posted(port, path, &fields).await.unwrap_err();
                has(&page, &[why]);
            }
        });
    }

    #[test]
    fn the_sessions_of_every_server_are_on_one_page_and_end_where_they_can() {
        testing::run(async {
            let (port, changes) = panel(Role::Operator, sessions).await;
            let page = shown(port, SESSIONS).await;
            has(
                &page,
                &[
                    "4 sessions on 3 servers",
                    "vpn4 is left out: the &#60;i&#62;token&#60;/i&#62; has expired.",
                    "vpn5 is left out: it is &#60;u&#62;down&#60;/u&#62;.",
                    "End session 41 of &#60;b&#62;sam&#60;/b&#62; on vpn2",
                    "End session 40 of alex on This server",
                    "Group staff, session 41",
                ],
            );
            lacks(&page, &["End session 42"]);

            let end = |server: u32, user: &str| format!("server={server}&id=41&user={user}");
            assert_eq!(
                posted(port, "/servers/end-session", &end(1, "sam")).await,
                Ok("/servers/sessions?done=ended".to_owned())
            );
            let ended = |user: &str| Change::EndSession {
                id: 41,
                user: user.to_owned(),
            };
            assert_eq!(changes.try_iter().collect::<Vec<_>>(), [(1, ended("sam"))]);
            for (server, user, why) in [
                (
                    1,
                    "riley",
                    "vpn2: could not end session 41 of riley: riley is managed elsewhere.",
                ),
                (
                    2,
                    "alex",
                    "vpn3: could not end session 41 of alex: its token is a viewer&#39;s, which \
                     changes nothing.",
                ),
                (
                    9,
                    "alex",
                    "a server you chose is gone, or you may not use it",
                ),
            ] {
                let page = posted(port, "/servers/end-session", &end(server, user)).await;
                has(&page.unwrap_err(), &[why]);
            }
            assert_eq!(
                changes.try_iter().collect::<Vec<_>>(),
                [(1, ended("riley"))]
            );

            let (port, _changes) = panel(Role::Viewer, sessions).await;
            lacks(&shown(port, SESSIONS).await, &["End session"]);
        });
    }
}
