//! The panel's Apps page: the web apps the user portal opens at
//! /apps/<name>/ on the web apps' port, its remote apps, SSH hosts, VNC
//! desktops and RDP desktops, with who may open each, laid out in the view
//! the admin chose, and the dialogs that add, change and remove one. Before
//! an https app is saved without a pin, the web process reads its
//! certificate; one no public CA vouches for is saved only once the admin
//! confirms its SHA-256, which the save then pins. Below them, the page
//! keeps the apps that sign in with the portal.

use std::time::Duration;

use super::app_forms::{Posted, Refused};
use super::*;
use crate::applook::{Icon, Kind, Look, View};
use crate::config::Host;
use crate::protocol::{
    AccessAdvisory, AccessFix, AppAccess, FixChoice, OidcClientForm, OidcClientView,
    OidcProviderView, Principal, RDP_ACCESS, RdpDesktopForm, RdpDesktopView, Resolved, SshHostForm,
    SshHostView, VncDesktopForm, VncDesktopView, WebAppForm, WebAppView,
};
use crate::webapps::{self, Presented, Scheme, Target};

/// How long the page waits on an app's host name to resolve.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Template)]
#[template(path = "web_apps.html")]
struct WebAppsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    /// The view the apps are laid out in, and the views the switch offers.
    view: View,
    views: [View; 4],
    /// The apps of each kind, for the views that keep the kinds apart; a
    /// kind with none is left out.
    sections: Vec<KindSection>,
    /// The apps that some user or group they name cannot open now, or whose
    /// host did not resolve.
    warned: Vec<WarnedApp>,
    apps: Vec<WebAppView>,
    /// The SSH hosts the portal opens terminals to.
    ssh_hosts: Vec<SshHostView>,
    /// The VNC desktops the portal opens.
    vnc_desktops: Vec<VncDesktopView>,
    /// The RDP desktops the portal opens.
    rdp_desktops: Vec<RdpDesktopView>,
    /// The apps that sign users in through the portal.
    sso_apps: Vec<OidcClientView>,
    /// The portal's issuer, none while the portal is off, and its signing
    /// key, none before the first sign-in makes one.
    sso_issuer: Option<String>,
    sso_key: Option<SsoKey>,
    /// A client secret shown once, after the save that made it.
    secret: Option<SecretShown>,
    /// Whether the admin may replace the signing key: an owner.
    can_rotate: bool,
    /// The changes of the firewall draft not yet applied.
    changes: Vec<String>,
    /// The VPN users and groups an app can name, comma-separated.
    users: String,
    groups: String,
    portal: bool,
    /// The web apps' origin, under which each app opens; none while the
    /// portal is off.
    apps_origin: Option<String>,
    can_operate: bool,
    csrf: String,
    confirm: Option<Confirm>,
}

/// One kind of app on the Apps page.
struct KindSection {
    title: &'static str,
    icon: &'static str,
    /// The dialog that adds one, and what its button says.
    add: &'static str,
    add_label: &'static str,
    tiles: Vec<AdminTile>,
}

/// One app as the Apps page shows it, in whichever view.
struct AdminTile {
    title: String,
    kind: &'static str,
    /// Its path on the portal, such as `/apps/wiki/`.
    path: String,
    description: String,
    icon: TileIcon,
    /// The accent's class, such as `accent-teal`; empty for none.
    accent: String,
    preview: Option<String>,
    /// Where it opens, and what the Details view shows beneath: the program
    /// a remote app runs, or the certificate a web app pins.
    place: String,
    note: String,
    /// Who may open it, in words; empty for no one.
    access: String,
    /// The ids of its Change and Remove dialogs.
    change: String,
    remove: String,
    /// Whether the Access card lists it.
    warned: bool,
}

/// An app the Access card lists: the users and groups it names who cannot
/// open it now, or why the page could not judge it.
struct WarnedApp {
    title: String,
    kind: &'static str,
    path: String,
    /// What a fix names it by: its name, after RDP_ACCESS for an RDP
    /// desktop or remote app.
    prefix: &'static str,
    name: String,
    unresolved: Option<String>,
    lines: Vec<AdvisoryLine>,
}

/// One user or group an app names who cannot open it now, as the Access
/// card shows it, with the fixes its dialog offers.
struct AdvisoryLine {
    /// What its dialog's element ids start with.
    key: String,
    /// "User" or "Group", and the form's word for it.
    kind: &'static str,
    who_kind: &'static str,
    name: String,
    /// "No access" or "Allowed in draft", and its pill's class.
    verdict: &'static str,
    verdict_class: &'static str,
    /// Why, in a few words; empty when the draft allows it.
    reason: String,
    options: Vec<FixOption>,
}

/// A fix as its dialog offers it.
struct FixOption {
    /// The form's choice: "new", or "join:" and an address group's name.
    value: String,
    title: String,
    hint: String,
}

/// What the page says of who cannot open each web app, and each RDP desktop
/// and remote app.
#[derive(Default)]
struct Access {
    advisories: BTreeMap<String, Vec<AdvisoryLine>>,
    unresolved: BTreeMap<String, String>,
    rdp_advisories: BTreeMap<String, Vec<AdvisoryLine>>,
    rdp_unresolved: BTreeMap<String, String>,
    changes: Vec<String>,
}

/// The portal's signing key as the page shows it.
struct SsoKey {
    id: String,
    made: Stamp,
    replaced: Stamp,
}

/// A new client secret, which the page shows this once.
struct SecretShown {
    title: String,
    secret: String,
}

/// A save that waits on the admin to confirm an https app's certificate.
struct Confirm {
    was: String,
    name: String,
    form: WebAppForm,
    sha256: String,
    subject: String,
    why: String,
}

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
        Some("saved") => Some(Notice::done("Saved. Its users see it on the portal now.")),
        Some("removed") => Some(Notice::done("Removed from the portal.")),
        Some("fixed") => Some(Notice::done("Added to the firewall draft.")),
        Some("sso-saved") => Some(Notice::done(
            "Saved. Its users sign in to it with the portal now.",
        )),
        Some("sso-removed") => Some(Notice::done("Removed. It can no longer sign anyone in.")),
        Some("key") => Some(Notice::done(
            "Replaced. Apps keep accepting the old key for 7 days.",
        )),
        Some(_) | None => None,
    };
    view(&app, &who, notice, None).await
}

async fn view(app: &App, who: &Who, notice: Option<Notice>, confirm: Option<Confirm>) -> Response {
    view_with(app, who, notice, confirm, None).await
}

/// An uploaded app image, for the dialogs that show an app's current icon
/// and preview.
pub(super) async fn image(
    State(app): State<App>,
    headers: HeaderMap,
    Path(file): Path<String>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => return failure(&error),
    };
    super::app_images::send(&app, super::app_images::Asker::Admin(who.session), file).await
}

/// The page's reply when a dialog's images could not be kept.
async fn refused(app: &App, who: &Who, refusal: Refused) -> Response {
    match refusal {
        Refused::Invalid(message) => {
            view(app, who, Some(Notice::refused(sentence(&message))), None).await
        }
        Refused::SignedOut => see_other("/login", &[]),
        Refused::Failed(error) => failure(&error),
    }
}

async fn view_with(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    confirm: Option<Confirm>,
    secret: Option<SecretShown>,
) -> Response {
    let reply = app
        .helper
        .call(Call::WebApps {
            session: who.session.clone(),
        })
        .await;
    match reply {
        Ok(Reply::WebApps {
            apps,
            ssh_hosts,
            vnc_desktops,
            rdp_desktops,
            sso_apps,
            sso,
            users,
            groups,
            portal,
            view,
        }) => {
            let mut access = access_of(app, who, &apps, &rdp_desktops).await;
            let changes = std::mem::take(&mut access.changes);
            let (sections, warned) =
                arrange(&apps, &ssh_hosts, &vnc_desktops, &rdp_desktops, access);
            let OidcProviderView { issuer, key } = sso;
            html(&WebAppsPage {
                title: "Apps - OpenConnect admin",
                page: app.links(),
                shell: shell(app, who, "/web-apps"),
                notice,
                view,
                views: View::ALL,
                sections,
                warned,
                apps,
                ssh_hosts,
                vnc_desktops,
                rdp_desktops,
                sso_apps,
                sso_issuer: issuer,
                sso_key: key.map(|key| SsoKey {
                    id: key.id,
                    made: stamp(key.created),
                    replaced: stamp(key.replaced),
                }),
                secret,
                can_rotate: matches!(who.role, Role::Owner) && who.accepts_changes(),
                changes,
                users: users.join(", "),
                groups: groups.join(", "),
                portal,
                apps_origin: app.apps_origin.clone(),
                can_operate: !matches!(who.role, Role::Viewer) && who.accepts_changes(),
                csrf: who.csrf.clone(),
                confirm,
            })
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a request for the web apps with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The apps laid out by kind, in the order the page shows the kinds, each
/// with the ids of the dialogs the template gives it, and the apps the
/// Access card lists, from what `access` says of them.
fn arrange(
    apps: &[WebAppView],
    ssh_hosts: &[SshHostView],
    vnc_desktops: &[VncDesktopView],
    rdp_desktops: &[RdpDesktopView],
    mut access: Access,
) -> (Vec<KindSection>, Vec<WarnedApp>) {
    let mut warned = Vec::new();
    let mut web = Vec::new();
    for (index, app) in apps.iter().enumerate() {
        let path = format!("/apps/{}/", app.name);
        let found = warnings(&mut access.advisories, &mut access.unresolved, &app.name);
        let flagged = found.is_some();
        if let Some((unresolved, lines)) = found {
            warned.push(WarnedApp {
                title: app.title.clone(),
                kind: "Web app",
                path: path.clone(),
                prefix: "",
                name: app.name.clone(),
                unresolved,
                lines,
            });
        }
        web.push(AdminTile {
            title: app.title.clone(),
            kind: "Web app",
            path,
            description: app.look.description.clone(),
            icon: tile_icon(Kind::Web.icon(), &app.look),
            accent: accent_class(&app.look),
            preview: preview_of(&app.look),
            place: app.target.clone(),
            note: match &app.pin {
                Some(pin) => format!("Pinned certificate, SHA-256 {pin}"),
                None => String::new(),
            },
            access: access_words(&app.users, &app.groups),
            change: format!("edit-{}-dialog", index + 1),
            remove: format!("remove-{}-dialog", index + 1),
            warned: flagged,
        });
    }
    let ssh: Vec<AdminTile> = ssh_hosts
        .iter()
        .enumerate()
        .map(|(index, host)| AdminTile {
            title: host.title.clone(),
            kind: "SSH host",
            path: format!("/ssh/{}/", host.name),
            description: host.look.description.clone(),
            icon: tile_icon(Kind::Terminal.icon(), &host.look),
            accent: accent_class(&host.look),
            preview: preview_of(&host.look),
            place: host.place.clone(),
            note: String::new(),
            access: access_words(&host.users, &host.groups),
            change: format!("ssh-edit-{}-dialog", index + 1),
            remove: format!("ssh-remove-{}-dialog", index + 1),
            warned: false,
        })
        .collect();
    let vnc: Vec<AdminTile> = vnc_desktops
        .iter()
        .enumerate()
        .map(|(index, desktop)| AdminTile {
            title: desktop.title.clone(),
            kind: "VNC desktop",
            path: format!("/vnc/{}/", desktop.name),
            description: desktop.look.description.clone(),
            icon: tile_icon(Kind::Desktop.icon(), &desktop.look),
            accent: accent_class(&desktop.look),
            preview: preview_of(&desktop.look),
            place: desktop.place.clone(),
            note: String::new(),
            access: access_words(&desktop.users, &desktop.groups),
            change: format!("vnc-edit-{}-dialog", index + 1),
            remove: format!("vnc-remove-{}-dialog", index + 1),
            warned: false,
        })
        .collect();
    let mut remote = Vec::new();
    let mut rdp = Vec::new();
    for (index, desktop) in rdp_desktops.iter().enumerate() {
        let runs_program = !desktop.program.is_empty();
        let (kind, kind_icon, note) = match runs_program {
            true => (
                "Remote app",
                Kind::RemoteApp.icon(),
                format!("Program {}", desktop.program),
            ),
            false => ("RDP desktop", Kind::Desktop.icon(), String::new()),
        };
        let path = format!("/rdp/{}/", desktop.name);
        let found = warnings(
            &mut access.rdp_advisories,
            &mut access.rdp_unresolved,
            &desktop.name,
        );
        let flagged = found.is_some();
        if let Some((unresolved, lines)) = found {
            warned.push(WarnedApp {
                title: desktop.title.clone(),
                kind,
                path: path.clone(),
                prefix: RDP_ACCESS,
                name: desktop.name.clone(),
                unresolved,
                lines,
            });
        }
        let tile = AdminTile {
            title: desktop.title.clone(),
            kind,
            path,
            description: desktop.look.description.clone(),
            icon: tile_icon(kind_icon, &desktop.look),
            accent: accent_class(&desktop.look),
            preview: preview_of(&desktop.look),
            place: desktop.place.clone(),
            note,
            access: access_words(&desktop.users, &desktop.groups),
            change: format!("rdp-edit-{}-dialog", index + 1),
            remove: format!("rdp-remove-{}-dialog", index + 1),
            warned: flagged,
        };
        match runs_program {
            true => remote.push(tile),
            false => rdp.push(tile),
        }
    }
    let sections = [
        (
            "Web apps",
            icons::APP_WINDOW,
            "add-app-dialog",
            "Add web app",
            web,
        ),
        (
            "Remote apps",
            icons::APP_WINDOW,
            "remote-add-dialog",
            "Add remote app",
            remote,
        ),
        (
            "SSH hosts",
            icons::TERMINAL_WINDOW,
            "ssh-add-dialog",
            "Add SSH host",
            ssh,
        ),
        (
            "VNC desktops",
            icons::MONITOR,
            "vnc-add-dialog",
            "Add VNC desktop",
            vnc,
        ),
        (
            "RDP desktops",
            icons::DESKTOP,
            "rdp-add-dialog",
            "Add RDP desktop",
            rdp,
        ),
    ]
    .into_iter()
    .filter(|(_, _, _, _, tiles)| !tiles.is_empty())
    .map(|(title, icon, add, add_label, tiles)| KindSection {
        title,
        icon,
        add,
        add_label,
        tiles,
    })
    .collect();
    (sections, warned)
}

/// What the access check said of the app `name`, taken out of its lists:
/// why its host did not resolve, and who of those it names cannot open it;
/// none when it said neither.
fn warnings(
    advisories: &mut BTreeMap<String, Vec<AdvisoryLine>>,
    unresolved: &mut BTreeMap<String, String>,
    name: &str,
) -> Option<(Option<String>, Vec<AdvisoryLine>)> {
    let why = unresolved.remove(name);
    let lines: Vec<AdvisoryLine> = advisories.remove(name).into_iter().flatten().collect();
    if why.is_none() && lines.is_empty() {
        return None;
    }
    Some((why, lines))
}

/// The users and groups that may open an app, in words; empty for no one.
fn access_words(users: &[String], groups: &[String]) -> String {
    match (users.is_empty(), groups.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("Users: {}", users.join(", ")),
        (true, false) => format!("Groups: {}", groups.join(", ")),
        (false, false) => format!("Users: {}; groups: {}", users.join(", "), groups.join(", ")),
    }
}

/// An app's icon on the page: `kind_icon` until an admin picks a built-in
/// icon or uploads one.
fn tile_icon(kind_icon: &'static str, look: &Look) -> TileIcon {
    match &look.icon {
        Icon::Kind => TileIcon::Glyph(kind_icon),
        Icon::Builtin(name) => TileIcon::Glyph(match crate::applook::builtin_icon(name) {
            Some(builtin) => builtin.path,
            None => kind_icon,
        }),
        Icon::Image(file) => TileIcon::Image(format!("/web-apps/images/{file}")),
    }
}

/// The class of an app's accent, such as `accent-teal`; empty for none.
fn accent_class(look: &Look) -> String {
    match look.accent {
        Some(accent) => format!("accent-{}", accent.name()),
        None => String::new(),
    }
}

/// The address of an app's preview image, for the Panels view.
fn preview_of(look: &Look) -> Option<String> {
    look.preview
        .as_ref()
        .map(|file| format!("/web-apps/images/{file}"))
}

#[derive(Deserialize)]
pub(super) struct ViewForm {
    csrf: String,
    view: String,
}

/// Keeps the view the admin picked on the page's switch, then shows the
/// page in it.
pub(super) async fn set_view(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ViewForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::SetAppsView {
            session: who.session.clone(),
            csrf: form.csrf,
            view: form.view,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to choosing the Apps page's view with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// What the page says of who cannot open each app, from the helper's
/// advisories, the host names of the web apps, RDP desktops and remote apps
/// resolved first; nothing when the helper cannot say, which the log
/// records.
async fn access_of(
    app: &App,
    who: &Who,
    apps: &[WebAppView],
    rdp_desktops: &[RdpDesktopView],
) -> Access {
    let reply = app
        .helper
        .call(Call::WebAppsAccess {
            session: who.session.clone(),
            resolved: resolve_hosts(apps, rdp_desktops).await,
        })
        .await;
    match reply {
        Ok(Reply::WebAppsAccess { apps, changes }) => access_from(apps, changes),
        Ok(other) => {
            crate::console::log_warn!(
                "web",
                "the helper replied to a request for the web apps' access with {other:?}"
            );
            Access::default()
        }
        Err(error) => {
            crate::console::log_warn!("web", "the web apps' access could not be read: {error}");
            Access::default()
        }
    }
}

/// What each app's host name resolves to now, for the helper, which does no
/// network I/O; an app named by its address needs nothing. The RDP desktops'
/// and remote apps' names are resolved as the web apps' are.
async fn resolve_hosts(apps: &[WebAppView], rdp_desktops: &[RdpDesktopView]) -> Vec<Resolved> {
    let mut names: Vec<(String, String, u16)> = Vec::new();
    for view in apps {
        let target = match Target::parse(&view.target) {
            Ok(target) => target,
            Err(problem) => {
                crate::console::log_warn!(
                    "web",
                    "the web app {} has an address the page cannot read: {problem}",
                    view.name
                );
                continue;
            }
        };
        if let Host::Name(name) = &target.host {
            names.push((target.host.authority(), name.clone(), target.port));
        }
    }
    for view in rdp_desktops {
        match crate::catalog::parse_host(&view.host) {
            Ok(Host::Name(name)) => names.push((name.clone(), name, view.port)),
            Ok(Host::Address(_)) => {}
            Err(problem) => crate::console::log_warn!(
                "web",
                "the RDP desktop {} has a host the page cannot read: {problem}",
                view.name
            ),
        }
    }
    let mut resolved: Vec<Resolved> = Vec::new();
    for (host, name, port) in names {
        if resolved.iter().any(|entry| entry.host == host) {
            continue;
        }
        let looked_up = tokio::time::timeout(
            RESOLVE_TIMEOUT,
            tokio::net::lookup_host((name.as_str(), port)),
        )
        .await;
        let (addresses, problem) = match looked_up {
            Ok(Ok(found)) => {
                let mut addresses: Vec<std::net::IpAddr> = Vec::new();
                for socket in found {
                    if !addresses.contains(&socket.ip()) {
                        addresses.push(socket.ip());
                    }
                }
                (addresses, None)
            }
            Ok(Err(error)) => (
                Vec::new(),
                Some(format!("{host} cannot be resolved: {error}")),
            ),
            Err(elapsed) => (
                Vec::new(),
                Some(format!(
                    "{host} did not resolve within {} seconds ({elapsed})",
                    RESOLVE_TIMEOUT.as_secs()
                )),
            ),
        };
        resolved.push(Resolved {
            host,
            addresses,
            problem,
        });
    }
    resolved
}

/// The page's lines from the helper's advisories, the RDP desktops' and
/// remote apps' apart from the web apps'.
fn access_from(apps: Vec<AppAccess>, changes: Vec<String>) -> Access {
    let mut access = Access {
        changes,
        ..Access::default()
    };
    for (index, app) in apps.into_iter().enumerate() {
        let (name, advisories, unresolved) = match app.name.strip_prefix(RDP_ACCESS) {
            Some(name) => (
                name.to_owned(),
                &mut access.rdp_advisories,
                &mut access.rdp_unresolved,
            ),
            None => (
                app.name.clone(),
                &mut access.advisories,
                &mut access.unresolved,
            ),
        };
        if let Some(why) = app.unresolved {
            unresolved.insert(name.clone(), why);
        }
        let lines = app
            .advisories
            .into_iter()
            .enumerate()
            .map(|(at, advisory)| line_of(format!("{index}-{at}"), advisory))
            .collect();
        advisories.insert(name, lines);
    }
    access
}

/// How an app's card shows who cannot open it, and what its dialog offers.
fn line_of(key: String, advisory: AccessAdvisory) -> AdvisoryLine {
    let (kind, who_kind, name) = match advisory.who {
        Principal::User(name) => ("User", "user", name),
        Principal::Group(name) => ("Group", "group", name),
    };
    let (verdict, verdict_class, reason) = match advisory.draft_allows {
        true => ("Allowed in draft", "pill-info", String::new()),
        false => ("No access", "pill-warn", advisory.reason),
    };
    AdvisoryLine {
        key,
        kind,
        who_kind,
        name,
        verdict,
        verdict_class,
        reason,
        options: advisory.fixes.iter().map(option_of).collect(),
    }
}

/// A fix as the dialog offers it.
fn option_of(fix: &AccessFix) -> FixOption {
    match fix {
        AccessFix::JoinGroup {
            group,
            rule,
            widens,
        } => FixOption {
            value: format!("join:{group}"),
            title: format!("Add to address group {group}"),
            hint: match widens.is_empty() {
                true => format!("Rule {rule} uses this group."),
                false => format!(
                    "Rule {rule} uses this group. Also affects {}.",
                    widens.join(", ")
                ),
            },
        },
        AccessFix::NewRule { addresses, port } => FixOption {
            value: "new".to_owned(),
            title: "New allow rule".to_owned(),
            hint: format!(
                "TCP port {port} to {}. Placed first.",
                addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<String>>()
                    .join(", ")
            ),
        },
    }
}

#[derive(Deserialize)]
pub(super) struct FixForm {
    csrf: String,
    app: String,
    who_kind: String,
    who_name: String,
    choice: String,
}

/// Makes the fix an admin chose in an advisory's dialog: a change to the
/// firewall draft, which takes effect once the draft is applied.
pub(super) async fn fix(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<FixForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let principal = match form.who_kind.as_str() {
        "user" => Principal::User(form.who_name),
        "group" => Principal::Group(form.who_name),
        other => return bad_request(&format!("'{other}' is neither a user nor a group")),
    };
    let choice = match form.choice.strip_prefix("join:") {
        Some(group) => FixChoice::JoinGroup {
            group: group.to_owned(),
        },
        None if form.choice == "new" => FixChoice::NewRule,
        None => return bad_request(&format!("'{}' is not a fix the page offers", form.choice)),
    };
    let listed = app
        .helper
        .call(Call::WebApps {
            session: who.session.clone(),
        })
        .await;
    let (apps, rdp_desktops) = match listed {
        Ok(Reply::WebApps {
            apps, rdp_desktops, ..
        }) => (apps, rdp_desktops),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a request for the web apps with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let resolved = match form.app.strip_prefix(RDP_ACCESS) {
        Some(name) => {
            let named: Vec<RdpDesktopView> = rdp_desktops
                .into_iter()
                .filter(|view| view.name == name)
                .collect();
            resolve_hosts(&[], &named).await
        }
        None => {
            let named: Vec<WebAppView> = apps
                .into_iter()
                .filter(|view| view.name == form.app)
                .collect();
            resolve_hosts(&named, &[]).await
        }
    };
    let reply = app
        .helper
        .call(Call::FixWebAppAccess {
            session: who.session.clone(),
            csrf: form.csrf,
            app: form.app,
            who: principal,
            choice,
            resolved,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=fixed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a fix of a web app's access with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct SaveForm {
    csrf: String,
    #[serde(default)]
    was: String,
    name: String,
    title: String,
    target: String,
    #[serde(default)]
    users: String,
    #[serde(default)]
    groups: String,
    #[serde(default)]
    pin: String,
}

/// Adds or changes a web app. An https app without a pin is saved once its
/// certificate is one a public CA vouches for; otherwise the page asks the
/// admin to trust it.
pub(super) async fn save(State(app): State<App>, headers: HeaderMap, posted: Posted) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let form: SaveForm = match posted.form() {
        Ok(form) => form,
        Err(error) => return bad_request(&error),
    };
    let look = match posted.look(&app, &who.session, &form.csrf).await {
        Ok(look) => look,
        Err(refusal) => return refused(&app, &who, refusal).await,
    };
    let entered = WebAppForm {
        title: form.title,
        target: form.target,
        users: form.users,
        groups: form.groups,
        pin: form.pin.trim().to_owned(),
        look,
    };
    let name = form.name.trim().to_owned();
    let was = form.was.trim().to_owned();
    if entered.pin.is_empty() {
        match Target::parse(&entered.target) {
            Ok(target) if target.scheme == Scheme::Https => match read_certificate(target).await {
                Ok(Presented {
                    sha256,
                    subject,
                    untrusted: Some(why),
                }) => {
                    let confirm = Confirm {
                        was,
                        name,
                        form: entered,
                        sha256,
                        subject,
                        why,
                    };
                    return view(&app, &who, None, Some(confirm)).await;
                }
                Ok(Presented {
                    untrusted: None, ..
                }) => {}
                Err(problem) => {
                    let notice = Notice::refused(sentence(&problem));
                    return view(&app, &who, Some(notice), None).await;
                }
            },
            Ok(_plain) => {}
            Err(problem) => {
                let notice = Notice::refused(sentence(&problem));
                return view(&app, &who, Some(notice), None).await;
            }
        }
    }
    let reply = app
        .helper
        .call(Call::PutWebApp {
            session: who.session.clone(),
            csrf: form.csrf,
            was: match was.as_str() {
                "" => None,
                was => Some(was.to_owned()),
            },
            name,
            form: entered,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=saved", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to saving a web app with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Reads the certificate the https app `target` presents, from each of its
/// addresses in turn until one responds.
async fn read_certificate(target: Target) -> Result<Presented, String> {
    let read = tokio::task::spawn_blocking(move || {
        let mut problem = String::new();
        for address in webapps::resolve(&target)? {
            match webapps::probe(&target, address) {
                Ok(presented) => return Ok(presented),
                Err(error) => problem = error,
            }
        }
        Err(problem)
    })
    .await;
    match read {
        Ok(result) => result,
        Err(error) => Err(format!("reading the certificate stopped: {error}")),
    }
}

#[derive(Deserialize)]
pub(super) struct RemoveForm {
    csrf: String,
    name: String,
}

pub(super) async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveWebApp {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=removed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to removing a web app with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// An SSH host, VNC desktop or RDP desktop as its dialog posts it; only an
/// RDP desktop's dialog has a program.
#[derive(Deserialize)]
pub(super) struct HostSaveForm {
    csrf: String,
    #[serde(default)]
    was: String,
    name: String,
    title: String,
    host: String,
    #[serde(default)]
    port: String,
    #[serde(default)]
    users: String,
    #[serde(default)]
    groups: String,
    #[serde(default)]
    program: String,
}

/// Adds or changes an SSH host.
pub(super) async fn save_ssh(
    State(app): State<App>,
    headers: HeaderMap,
    posted: Posted,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let form: HostSaveForm = match posted.form() {
        Ok(form) => form,
        Err(error) => return bad_request(&error),
    };
    let look = match posted.look(&app, &who.session, &form.csrf).await {
        Ok(look) => look,
        Err(refusal) => return refused(&app, &who, refusal).await,
    };
    let reply = app
        .helper
        .call(Call::PutSshHost {
            session: who.session.clone(),
            csrf: form.csrf,
            was: match form.was.trim() {
                "" => None,
                was => Some(was.to_owned()),
            },
            name: form.name.trim().to_owned(),
            form: SshHostForm {
                title: form.title,
                host: form.host,
                port: form.port,
                users: form.users,
                groups: form.groups,
                look,
            },
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=saved", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to saving an SSH host with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Takes an SSH host out.
pub(super) async fn remove_ssh(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveSshHost {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=removed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to removing an SSH host with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Adds or changes a VNC desktop.
pub(super) async fn save_vnc(
    State(app): State<App>,
    headers: HeaderMap,
    posted: Posted,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let form: HostSaveForm = match posted.form() {
        Ok(form) => form,
        Err(error) => return bad_request(&error),
    };
    let look = match posted.look(&app, &who.session, &form.csrf).await {
        Ok(look) => look,
        Err(refusal) => return refused(&app, &who, refusal).await,
    };
    let reply = app
        .helper
        .call(Call::PutVncDesktop {
            session: who.session.clone(),
            csrf: form.csrf,
            was: match form.was.trim() {
                "" => None,
                was => Some(was.to_owned()),
            },
            name: form.name.trim().to_owned(),
            form: VncDesktopForm {
                title: form.title,
                host: form.host,
                port: form.port,
                users: form.users,
                groups: form.groups,
                look,
            },
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=saved", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to saving a VNC desktop with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Takes a VNC desktop out.
pub(super) async fn remove_vnc(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveVncDesktop {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=removed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to removing a VNC desktop with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Adds or changes an RDP desktop.
pub(super) async fn save_rdp(
    State(app): State<App>,
    headers: HeaderMap,
    posted: Posted,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let form: HostSaveForm = match posted.form() {
        Ok(form) => form,
        Err(error) => return bad_request(&error),
    };
    let look = match posted.look(&app, &who.session, &form.csrf).await {
        Ok(look) => look,
        Err(refusal) => return refused(&app, &who, refusal).await,
    };
    let reply = app
        .helper
        .call(Call::PutRdpDesktop {
            session: who.session.clone(),
            csrf: form.csrf,
            was: match form.was.trim() {
                "" => None,
                was => Some(was.to_owned()),
            },
            name: form.name.trim().to_owned(),
            form: RdpDesktopForm {
                title: form.title,
                host: form.host,
                port: form.port,
                users: form.users,
                groups: form.groups,
                look,
                program: form.program,
            },
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=saved", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to saving an RDP desktop with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Takes an RDP desktop out.
pub(super) async fn remove_rdp(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<RemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveRdpDesktop {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=removed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to removing an RDP desktop with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// A single sign-on app as its dialog posts it.
#[derive(Deserialize)]
pub(super) struct SsoSaveForm {
    csrf: String,
    #[serde(default)]
    was: String,
    name: String,
    title: String,
    #[serde(default)]
    redirect_uris: String,
    #[serde(default)]
    post_logout_redirect_uris: String,
    #[serde(default)]
    backchannel_logout_uri: String,
    #[serde(default)]
    users: String,
    #[serde(default)]
    groups: String,
}

/// Registers or changes a single sign-on app. A new one's client secret is
/// shown on the page this once.
pub(super) async fn save_sso(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<SsoSaveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let title = form.title.trim().to_owned();
    let reply = app
        .helper
        .call(Call::PutOidcClient {
            session: who.session.clone(),
            csrf: form.csrf,
            was: match form.was.trim() {
                "" => None,
                was => Some(was.to_owned()),
            },
            name: form.name.trim().to_owned(),
            form: OidcClientForm {
                title: form.title,
                redirect_uris: form.redirect_uris,
                post_logout_redirect_uris: form.post_logout_redirect_uris,
                backchannel_logout_uri: form.backchannel_logout_uri,
                users: form.users,
                groups: form.groups,
            },
        })
        .await;
    match reply {
        Ok(Reply::OidcSaved {
            secret: Some(secret),
        }) => {
            let shown = SecretShown {
                title,
                secret: secret.0,
            };
            view_with(&app, &who, None, None, Some(shown)).await
        }
        Ok(Reply::OidcSaved { secret: None }) => see_other("/web-apps?done=sso-saved", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to saving a single sign-on app with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// A single sign-on app named in a dialog that acts on it.
#[derive(Deserialize)]
pub(super) struct SsoNameForm {
    csrf: String,
    name: String,
    #[serde(default)]
    title: String,
}

/// Gives a single sign-on app a new client secret, shown this once.
pub(super) async fn new_sso_secret(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<SsoNameForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::NewOidcSecret {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::OidcSaved {
            secret: Some(secret),
        }) => {
            let shown = SecretShown {
                title: form.title,
                secret: secret.0,
            };
            view_with(&app, &who, None, None, Some(shown)).await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a new client secret with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Takes a single sign-on app out.
pub(super) async fn remove_sso(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<SsoNameForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveOidcClient {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=sso-removed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to removing a single sign-on app with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The form that replaces the portal's signing key.
#[derive(Deserialize)]
pub(super) struct SsoKeyForm {
    csrf: String,
}

/// Replaces the portal's signing key now.
pub(super) async fn replace_sso_key(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<SsoKeyForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RotateOidcKey {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/web-apps?done=key", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to replacing the signing key with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn web(name: &str, pin: Option<&str>) -> WebAppView {
        WebAppView {
            name: name.to_owned(),
            title: format!("{name} title"),
            target: format!("http://10.0.0.5/{name}/"),
            pin: pin.map(str::to_owned),
            users: vec!["alex".to_owned()],
            groups: Vec::new(),
            look: Look::default(),
        }
    }

    fn rdp(name: &str, program: &str) -> RdpDesktopView {
        RdpDesktopView {
            name: name.to_owned(),
            title: format!("{name} title"),
            host: "10.0.0.8".to_owned(),
            port: 3389,
            place: "10.0.0.8".to_owned(),
            users: Vec::new(),
            groups: vec!["staff".to_owned()],
            look: Look::default(),
            program: program.to_owned(),
        }
    }

    fn no_access(name: &str) -> AdvisoryLine {
        AdvisoryLine {
            key: "0-0".to_owned(),
            kind: "User",
            who_kind: "user",
            name: name.to_owned(),
            verdict: "No access",
            verdict_class: "pill-warn",
            reason: "No allow rule".to_owned(),
            options: Vec::new(),
        }
    }

    #[test]
    fn apps_are_laid_out_by_kind_with_their_dialogs_and_warnings() {
        let apps = [web("wiki", None), web("nas", Some("ab:cd"))];
        let rdp_desktops = [rdp("office", ""), rdp("notepad", "||notepad")];
        let mut access = Access::default();
        access
            .advisories
            .insert("nas".to_owned(), vec![no_access("alex")]);
        access.advisories.insert("wiki".to_owned(), Vec::new());
        access.rdp_unresolved.insert(
            "notepad".to_owned(),
            "rdp.example cannot be resolved".to_owned(),
        );
        let (sections, warned) = arrange(&apps, &[], &[], &rdp_desktops, access);
        let titles: Vec<&str> = sections.iter().map(|section| section.title).collect();
        assert_eq!(titles, ["Web apps", "Remote apps", "RDP desktops"]);
        let adds: Vec<&str> = sections.iter().map(|section| section.add).collect();
        assert_eq!(
            adds,
            ["add-app-dialog", "remote-add-dialog", "rdp-add-dialog"]
        );
        let wiki = &sections[0].tiles[0];
        assert_eq!(
            (wiki.change.as_str(), wiki.remove.as_str(), wiki.warned),
            ("edit-1-dialog", "remove-1-dialog", false)
        );
        assert_eq!(wiki.access, "Users: alex");
        let nas = &sections[0].tiles[1];
        assert_eq!(nas.note, "Pinned certificate, SHA-256 ab:cd");
        assert!(nas.warned);
        let remote = &sections[1].tiles[0];
        assert_eq!(
            (remote.kind, remote.change.as_str(), remote.note.as_str()),
            ("Remote app", "rdp-edit-2-dialog", "Program ||notepad")
        );
        assert!(remote.warned);
        let desktop = &sections[2].tiles[0];
        assert_eq!(
            (
                desktop.kind,
                desktop.change.as_str(),
                desktop.access.as_str()
            ),
            ("RDP desktop", "rdp-edit-1-dialog", "Groups: staff")
        );
        assert!(!desktop.warned);
        let named: Vec<(&str, &str)> = warned
            .iter()
            .map(|app| (app.prefix, app.name.as_str()))
            .collect();
        assert_eq!(named, [("", "nas"), (RDP_ACCESS, "notepad")]);
        assert_eq!(warned[0].lines.len(), 1);
        assert_eq!(
            warned[1].unresolved.as_deref(),
            Some("rdp.example cannot be resolved")
        );
    }

    #[test]
    fn who_may_open_an_app_reads_as_words() {
        let names =
            |list: &[&str]| -> Vec<String> { list.iter().map(|name| (*name).to_owned()).collect() };
        assert_eq!(access_words(&[], &[]), "");
        assert_eq!(
            access_words(&names(&["alex", "sam"]), &names(&["staff"])),
            "Users: alex, sam; groups: staff"
        );
    }

    #[test]
    fn an_app_shows_its_kind_icon_until_an_admin_picks_another() {
        let mut look = Look::default();
        assert!(matches!(
            tile_icon(icons::MONITOR, &look),
            TileIcon::Glyph(path) if path == icons::MONITOR
        ));
        look.icon = Icon::Builtin("database".to_owned());
        assert!(matches!(
            tile_icon(icons::MONITOR, &look),
            TileIcon::Glyph(path) if path == icons::DATABASE
        ));
        look.icon = Icon::Image("a.png".to_owned());
        assert!(matches!(
            tile_icon(icons::MONITOR, &look),
            TileIcon::Image(url) if url == "/web-apps/images/a.png"
        ));
    }
}
