//! The panel's Apps page: the web apps the user portal opens on the web apps'
//! port, each at a host name of its own or at /apps/<name>/, its remote apps,
//! SSH hosts, VNC desktops, RDP desktops and file shares, with who may open
//! each, laid out in the view the admin chose, and the dialogs that add,
//! change and remove one. Before an https app is saved without a pin, the web
//! process reads its certificate; one no public CA vouches for is saved only
//! once the admin confirms its SHA-256, which the save then pins. Below them,
//! the page keeps the apps that sign in with the portal.

use std::time::Duration;

use futures_util::future;

use super::app_forms::{CheckFields, Posted, Refused};
use super::*;
use crate::appchecks::Checks;
use crate::applook::{Icon, Kind, Look, View};
use crate::config::Host;
use crate::fileshares::Over;
use crate::protocol::{
    AccessAdvisory, AccessFix, AppAccess, FileShareForm, FileShareView, FixChoice, OidcClientForm,
    OidcClientView, OidcProviderView, Principal, RdpDesktopForm, RdpDesktopView, Resolved,
    SshHostForm, SshHostView, VncDesktopForm, VncDesktopView, WebAppForm, WebAppView,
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
    /// The file shares the portal opens.
    file_shares: Vec<FileShareView>,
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
    /// The address a web app without a host name of its own opens at, with
    /// `<name>` for its name; none while the portal is off.
    apps_address: Option<String>,
    /// The domain such apps open under; none when they open at their paths.
    apps_domain: Option<String>,
    /// What the Name field's hint says of where an app opens.
    name_hint: String,
    /// What is wrong with the addresses web apps open at.
    address_problems: Vec<String>,
    /// The date on the server's clock, which determines which last days have
    /// passed.
    today: String,
    /// What has to be set up before an app can need a compliant device, or
    /// what does not work of it; empty for nothing.
    device_missing: String,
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
    /// Its path, such as `/apps/wiki/`, or the host name a web app opens at.
    path: String,
    description: String,
    icon: TileIcon,
    /// The accent's class, such as `accent-teal`; empty for none.
    accent: String,
    preview: Option<String>,
    /// What the server connects to for it, and what the Details view shows
    /// beneath: the program a remote app runs, the certificate a web app
    /// pins, or what sets a file share apart.
    place: String,
    note: String,
    /// Who may open it, in words; empty for no one.
    access: String,
    /// Its extra checks, a line each.
    checks: Vec<String>,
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
    /// Its kind and name, such as `web/wiki`, which a fix names it by.
    app: String,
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

/// What the page says of who cannot open each app, by the app's kind and
/// name.
#[derive(Default)]
struct Access {
    advisories: BTreeMap<String, Vec<AdvisoryLine>>,
    unresolved: BTreeMap<String, String>,
    changes: Vec<String>,
}

/// The apps of each kind, as the helper lists them.
#[derive(Clone, Copy, Default)]
struct Listed<'a> {
    web: &'a [WebAppView],
    ssh: &'a [SshHostView],
    vnc: &'a [VncDesktopView],
    rdp: &'a [RdpDesktopView],
    files: &'a [FileShareView],
}

/// What the page shows of one app, whatever its kind.
struct Shown<'a> {
    /// Its kind and name, such as `web/wiki`.
    app: String,
    kind: &'static str,
    kind_icon: &'static str,
    title: &'a str,
    path: String,
    look: &'a Look,
    place: &'a str,
    note: String,
    users: &'a [String],
    groups: &'a [String],
    checks: &'a Checks,
    /// What the ids of its dialogs start with, and its place in its list.
    dialogs: &'static str,
    index: usize,
}

/// A host name that an app connects to, and the port there.
struct NamedHost {
    /// The app's kind and name.
    app: String,
    name: String,
    port: u16,
}

/// The fields of a file share's dialog as they start.
struct FileShareFields {
    name: String,
    title: String,
    /// Whether it is opened over SMB, and not over SFTP.
    smb: bool,
    share: String,
    encrypt: bool,
    host: String,
    port: String,
    folder: String,
    read_only: bool,
    users: String,
    groups: String,
}

impl FileShareFields {
    /// The fields of the share `view`.
    fn of(view: &FileShareView) -> FileShareFields {
        let (smb, share, encrypt) = match &view.over {
            Over::Smb { share, encrypt } => (true, share.clone(), *encrypt),
            Over::Sftp => (false, String::new(), true),
        };
        FileShareFields {
            name: view.name.clone(),
            title: view.title.clone(),
            smb,
            share,
            encrypt,
            host: view.host.clone(),
            port: view.port.to_string(),
            folder: view.folder.clone(),
            read_only: view.read_only,
            users: view.users.join(", "),
            groups: view.groups.join(", "),
        }
    }

    /// The fields of a new share.
    fn none() -> FileShareFields {
        FileShareFields {
            name: String::new(),
            title: String::new(),
            smb: true,
            share: String::new(),
            encrypt: true,
            host: String::new(),
            port: String::new(),
            folder: String::new(),
            read_only: false,
            users: String::new(),
            groups: String::new(),
        }
    }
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
    /// The fields of the app's extra checks, as its dialog posted them.
    checks: Vec<(String, String)>,
    sha256: String,
    subject: String,
    /// What it was refused for, as a sentence.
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
            file_shares,
            sso_apps,
            sso,
            users,
            groups,
            portal,
            view,
            today,
            apps_domain,
            uncertified,
            certificate_problem,
            device_missing,
        }) => {
            let apps_address = app
                .apps_origin
                .as_deref()
                .map(|origin| address_pattern(origin, apps_domain.as_deref()))
                .transpose();
            let apps_address = match apps_address {
                Ok(address) => address,
                Err(error) => return failure(&error),
            };
            let address_problems =
                address_problems(&apps, &uncertified, certificate_problem.as_deref());
            let listed = Listed {
                web: &apps,
                ssh: &ssh_hosts,
                vnc: &vnc_desktops,
                rdp: &rdp_desktops,
                files: &file_shares,
            };
            let mut access = access_of(app, who, listed).await;
            let changes = std::mem::take(&mut access.changes);
            let (sections, warned) = arrange(listed, access, &today);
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
                file_shares,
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
                apps_address,
                name_hint: name_hint(apps_domain.as_deref()),
                apps_domain,
                address_problems,
                today,
                device_missing: device_missing.into_iter().collect(),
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

/// The address a web app without a host name of its own opens at, with
/// `<name>` for its name: under `domain`, or at its path under `apps_origin`.
fn address_pattern(apps_origin: &str, domain: Option<&str>) -> Result<String, String> {
    match domain {
        Some(domain) => {
            let origin = app_open::origin_at(apps_origin, &format!("<name>.{domain}"))?;
            Ok(format!("{origin}/"))
        }
        None => Ok(format!("{apps_origin}{}", apps_proxy::prefix("<name>"))),
    }
}

/// Where the Name field's hint says an app opens, which `domain` determines.
fn name_hint(domain: Option<&str>) -> String {
    match domain {
        Some(domain) => format!("The app opens at <name>.{domain}."),
        None => format!("The app opens at {}.", apps_proxy::prefix("<name>")),
    }
}

/// The host name the web app `app` opens at, or its path.
fn opening_place(app: &WebAppView) -> String {
    match &app.opens_at {
        Some(host) => host.clone(),
        None => apps_proxy::prefix(&app.name),
    }
}

/// What is wrong with the addresses the web apps open at: those of `apps`
/// that open at their path in place of the host name they should have, the
/// certificate that could not be had, and the names that none covers.
fn address_problems(
    apps: &[WebAppView],
    uncertified: &[String],
    certificate_problem: Option<&str>,
) -> Vec<String> {
    let mut problems = Vec::new();
    for app in apps {
        if let Some(problem) = &app.host_problem {
            problems.push(format!(
                "{} opens at {}, since {problem}.",
                app.title,
                opening_place(app)
            ));
        }
    }
    if let Some(problem) = certificate_problem {
        problems.push(format!(
            "A certificate for the web apps' host names is missing: {problem}."
        ));
    }
    if !uncertified.is_empty() {
        problems.push(format!(
            "No certificate covers {}, so browsers show a warning there. Set \
             PANEL_PORTAL_APPS_CERT to a certificate that does, and PANEL_PORTAL_APPS_KEY to its \
             key.",
            uncertified.join(", ")
        ));
    }
    problems
}

/// The apps laid out by kind, in the order the page shows the kinds, each
/// with the ids of the dialogs the template gives it, and the apps the
/// Access card lists, from what `access` says of them. `today` is the date on
/// the server's clock.
fn arrange(listed: Listed, mut access: Access, today: &str) -> (Vec<KindSection>, Vec<WarnedApp>) {
    let mut warned = Vec::new();
    let mut tile = |shown: Shown| tile_of(shown, &mut access, &mut warned, today);
    let mut web = Vec::new();
    for (index, app) in listed.web.iter().enumerate() {
        web.push(tile(Shown {
            app: format!("web/{}", app.name),
            kind: "Web app",
            kind_icon: Kind::Web.icon(),
            title: &app.title,
            path: opening_place(app),
            look: &app.look,
            place: &app.target,
            note: match &app.pin {
                Some(pin) => format!("Pinned certificate, SHA-256 {pin}"),
                None => String::new(),
            },
            users: &app.users,
            groups: &app.groups,
            checks: &app.checks,
            dialogs: "",
            index,
        }));
    }
    let mut ssh = Vec::new();
    for (index, host) in listed.ssh.iter().enumerate() {
        ssh.push(tile(Shown {
            app: format!("ssh/{}", host.name),
            kind: "SSH host",
            kind_icon: Kind::Terminal.icon(),
            title: &host.title,
            path: format!("/ssh/{}/", host.name),
            look: &host.look,
            place: &host.place,
            note: String::new(),
            users: &host.users,
            groups: &host.groups,
            checks: &host.checks,
            dialogs: "ssh-",
            index,
        }));
    }
    let mut vnc = Vec::new();
    for (index, desktop) in listed.vnc.iter().enumerate() {
        vnc.push(tile(Shown {
            app: format!("vnc/{}", desktop.name),
            kind: "VNC desktop",
            kind_icon: Kind::Desktop.icon(),
            title: &desktop.title,
            path: format!("/vnc/{}/", desktop.name),
            look: &desktop.look,
            place: &desktop.place,
            note: String::new(),
            users: &desktop.users,
            groups: &desktop.groups,
            checks: &desktop.checks,
            dialogs: "vnc-",
            index,
        }));
    }
    let mut remote = Vec::new();
    let mut rdp = Vec::new();
    for (index, desktop) in listed.rdp.iter().enumerate() {
        let runs_program = !desktop.program.is_empty();
        let (kind, kind_icon, note) = match runs_program {
            true => (
                "Remote app",
                Kind::RemoteApp.icon(),
                format!("Program {}", desktop.program),
            ),
            false => ("RDP desktop", Kind::Desktop.icon(), String::new()),
        };
        let tile = tile(Shown {
            app: format!("rdp/{}", desktop.name),
            kind,
            kind_icon,
            title: &desktop.title,
            path: format!("/rdp/{}/", desktop.name),
            look: &desktop.look,
            place: &desktop.place,
            note,
            users: &desktop.users,
            groups: &desktop.groups,
            checks: &desktop.checks,
            dialogs: "rdp-",
            index,
        });
        match runs_program {
            true => remote.push(tile),
            false => rdp.push(tile),
        }
    }
    let mut files = Vec::new();
    for (index, share) in listed.files.iter().enumerate() {
        files.push(tile(Shown {
            app: format!("files/{}", share.name),
            kind: "File share",
            kind_icon: Kind::Files.icon(),
            title: &share.title,
            path: format!("/files/{}/", share.name),
            look: &share.look,
            place: &share.place,
            note: share_note(share),
            users: &share.users,
            groups: &share.groups,
            checks: &share.checks,
            dialogs: "files-",
            index,
        }));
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
        (
            "File shares",
            icons::FOLDER,
            "files-add-dialog",
            "Add file share",
            files,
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

/// The tile of `shown`. An app that `access` says something of joins `warned`
/// with it: why its host did not resolve, and who of those it names cannot
/// open it.
fn tile_of(
    shown: Shown,
    access: &mut Access,
    warned: &mut Vec<WarnedApp>,
    today: &str,
) -> AdminTile {
    let unresolved = access.unresolved.remove(&shown.app);
    let lines: Vec<AdvisoryLine> = access
        .advisories
        .remove(&shown.app)
        .into_iter()
        .flatten()
        .collect();
    let flagged = unresolved.is_some() || !lines.is_empty();
    if flagged {
        warned.push(WarnedApp {
            title: shown.title.to_owned(),
            kind: shown.kind,
            path: shown.path.clone(),
            app: shown.app,
            unresolved,
            lines,
        });
    }
    AdminTile {
        title: shown.title.to_owned(),
        kind: shown.kind,
        path: shown.path,
        description: shown.look.description.clone(),
        icon: tile_icon(shown.kind_icon, shown.look),
        accent: accent_class(shown.look),
        preview: preview_of(shown.look),
        place: shown.place.to_owned(),
        note: shown.note,
        access: access_words(shown.users, shown.groups, shown.checks, today),
        checks: check_lines(shown.checks),
        change: format!("{}edit-{}-dialog", shown.dialogs, shown.index + 1),
        remove: format!("{}remove-{}-dialog", shown.dialogs, shown.index + 1),
        warned: flagged,
    }
}

/// What sets the file share `share` apart, for the Details view: that its
/// users can change nothing in it, and that it opens without encryption on a
/// server that offers none.
fn share_note(share: &FileShareView) -> String {
    let unencrypted = matches!(share.over, Over::Smb { encrypt: false, .. });
    match (share.read_only, unencrypted) {
        (true, true) => "Read-only, encryption not required".to_owned(),
        (true, false) => "Read-only".to_owned(),
        (false, true) => "Encryption not required".to_owned(),
        (false, false) => String::new(),
    }
}

/// The users and groups that may open an app, in words, each with its last
/// day, which has passed when it is before `today`; empty for no one.
fn access_words(users: &[String], groups: &[String], checks: &Checks, today: &str) -> String {
    let listed = |names: &[String], last_days: &BTreeMap<String, String>| {
        names
            .iter()
            .map(|name| match last_days.get(name) {
                Some(day) if today > day.as_str() => format!("{name} (ended {day})"),
                Some(day) => format!("{name} (until {day})"),
                None => name.clone(),
            })
            .collect::<Vec<String>>()
            .join(", ")
    };
    let users = listed(users, &checks.user_last_days);
    let groups = listed(groups, &checks.group_last_days);
    match (users.is_empty(), groups.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("Users: {users}"),
        (true, false) => format!("Groups: {groups}"),
        (false, false) => format!("Users: {users}; groups: {groups}"),
    }
}

/// An app's extra checks as the page lists them, a line each; the last days
/// are among the words that name its users and groups.
fn check_lines(checks: &Checks) -> Vec<String> {
    let confirm = checks
        .window()
        .map(|seconds| format!("Passkey or code, good for {}", units::span(seconds)));
    let device = checks.device.then(|| "Compliant device".to_owned());
    let hours = checks
        .hours
        .as_ref()
        .map(|hours| format!("Open {}", hours.describe()));
    confirm.into_iter().chain(device).chain(hours).collect()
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
/// advisories, the apps' host names resolved first; nothing when the helper
/// cannot say, which the log records.
async fn access_of(app: &App, who: &Who, listed: Listed<'_>) -> Access {
    let resolved = resolve_hosts(&host_names(listed)).await;
    let reply = app
        .helper
        .call(Call::WebAppsAccess {
            session: who.session.clone(),
            resolved,
        })
        .await;
    match reply {
        Ok(Reply::WebAppsAccess { apps, changes }) => access_from(apps, changes),
        Ok(other) => {
            crate::console::log_warn!(
                "web",
                "the helper replied to a request for the apps' access with {other:?}"
            );
            Access::default()
        }
        Err(error) => {
            crate::console::log_warn!("web", "the apps' access could not be read: {error}");
            Access::default()
        }
    }
}

/// The host names the listed apps connect to; an app named by its address has
/// none.
fn host_names(listed: Listed) -> Vec<NamedHost> {
    let mut names = Vec::new();
    let mut add = |app: String, server: Result<(Host, u16), String>| match server {
        Ok((Host::Name(name), port)) => names.push(NamedHost { app, name, port }),
        Ok((Host::Address(_address), _port)) => {}
        Err(problem) => crate::console::log_warn!(
            "web",
            "the app {app} has a host the page cannot read: {problem}"
        ),
    };
    let named = |host: &str, port: u16| crate::catalog::parse_host(host).map(|host| (host, port));
    for view in listed.web {
        let server = Target::parse(&view.target).map(|target| (target.host, target.port));
        add(format!("web/{}", view.name), server);
    }
    for view in listed.ssh {
        add(format!("ssh/{}", view.name), named(&view.host, view.port));
    }
    for view in listed.vnc {
        add(format!("vnc/{}", view.name), named(&view.host, view.port));
    }
    for view in listed.rdp {
        add(format!("rdp/{}", view.name), named(&view.host, view.port));
    }
    for view in listed.files {
        add(format!("files/{}", view.name), named(&view.host, view.port));
    }
    names
}

/// What each of `names` resolves to now, all of them looked up at the same
/// time, for the helper, which does no network I/O.
async fn resolve_hosts(names: &[NamedHost]) -> Vec<Resolved> {
    let hosts: BTreeMap<&str, u16> = names
        .iter()
        .map(|named| (named.name.as_str(), named.port))
        .collect();
    future::join_all(hosts.into_iter().map(|(name, port)| resolve(name, port))).await
}

/// What `host` resolves to now, for a connection to its `port`.
async fn resolve(host: &str, port: u16) -> Resolved {
    let looked_up =
        tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port))).await;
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
    Resolved {
        host: host.to_owned(),
        addresses,
        problem,
    }
}

/// The page's lines from the helper's advisories.
fn access_from(apps: Vec<AppAccess>, changes: Vec<String>) -> Access {
    let mut access = Access {
        changes,
        ..Access::default()
    };
    for (index, app) in apps.into_iter().enumerate() {
        if let Some(why) = app.unresolved {
            access.unresolved.insert(app.app.clone(), why);
        }
        let lines = app
            .advisories
            .into_iter()
            .enumerate()
            .map(|(at, advisory)| line_of(format!("{index}-{at}"), advisory))
            .collect();
        access.advisories.insert(app.app, lines);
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
    let mut named = match listed {
        Ok(Reply::WebApps {
            apps,
            ssh_hosts,
            vnc_desktops,
            rdp_desktops,
            file_shares,
            ..
        }) => host_names(Listed {
            web: &apps,
            ssh: &ssh_hosts,
            vnc: &vnc_desktops,
            rdp: &rdp_desktops,
            files: &file_shares,
        }),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a request for the apps with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    named.retain(|host| host.app == form.app);
    let resolved = resolve_hosts(&named).await;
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
            "the helper replied to a fix of an app's access with {other:?}"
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
    host: String,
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
    let checks = match posted.checks() {
        Ok(checks) => checks,
        Err(problem) => return refused(&app, &who, Refused::Invalid(problem)).await,
    };
    let look = match posted.look(&app, &who.session, &form.csrf).await {
        Ok(look) => look,
        Err(refusal) => return refused(&app, &who, refusal).await,
    };
    let entered = WebAppForm {
        title: form.title,
        target: form.target,
        host: form.host,
        users: form.users,
        groups: form.groups,
        pin: form.pin.trim().to_owned(),
        look,
        checks,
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
                        checks: posted.check_fields(),
                        sha256,
                        subject,
                        why: sentence(&why),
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
    let checks = match posted.checks() {
        Ok(checks) => checks,
        Err(problem) => return refused(&app, &who, Refused::Invalid(problem)).await,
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
                checks,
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
    let checks = match posted.checks() {
        Ok(checks) => checks,
        Err(problem) => return refused(&app, &who, Refused::Invalid(problem)).await,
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
                checks,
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
    let checks = match posted.checks() {
        Ok(checks) => checks,
        Err(problem) => return refused(&app, &who, Refused::Invalid(problem)).await,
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
                checks,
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

/// A file share as its dialog posts it; a box that is not checked is not in
/// it.
#[derive(Deserialize)]
pub(super) struct FileShareSaveForm {
    csrf: String,
    #[serde(default)]
    was: String,
    name: String,
    title: String,
    over: String,
    host: String,
    #[serde(default)]
    port: String,
    #[serde(default)]
    share: String,
    #[serde(default)]
    encrypt: Option<String>,
    #[serde(default)]
    folder: String,
    #[serde(default)]
    read_only: Option<String>,
    #[serde(default)]
    users: String,
    #[serde(default)]
    groups: String,
}

/// Adds or changes a file share.
pub(super) async fn save_files(
    State(app): State<App>,
    headers: HeaderMap,
    posted: Posted,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let form: FileShareSaveForm = match posted.form() {
        Ok(form) => form,
        Err(error) => return bad_request(&error),
    };
    let checks = match posted.checks() {
        Ok(checks) => checks,
        Err(problem) => return refused(&app, &who, Refused::Invalid(problem)).await,
    };
    let look = match posted.look(&app, &who.session, &form.csrf).await {
        Ok(look) => look,
        Err(refusal) => return refused(&app, &who, refusal).await,
    };
    let reply = app
        .helper
        .call(Call::PutFileShare {
            session: who.session.clone(),
            csrf: form.csrf,
            was: match form.was.trim() {
                "" => None,
                was => Some(was.to_owned()),
            },
            name: form.name.trim().to_owned(),
            form: FileShareForm {
                title: form.title,
                over: form.over,
                host: form.host,
                port: form.port,
                share: form.share,
                folder: form.folder,
                encrypt: form.encrypt.is_some(),
                read_only: form.read_only.is_some(),
                users: form.users,
                groups: form.groups,
                look,
                checks,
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
            "the helper replied to saving a file share with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Takes a file share out.
pub(super) async fn remove_files(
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
        .call(Call::RemoveFileShare {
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
            "the helper replied to removing a file share with {other:?}"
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
    posted: Posted,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let form: SsoSaveForm = match posted.form() {
        Ok(form) => form,
        Err(error) => return bad_request(&error),
    };
    let checks = match posted.checks() {
        Ok(checks) => checks,
        Err(problem) => return refused(&app, &who, Refused::Invalid(problem)).await,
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
                checks,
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
            host: None,
            opens_at: None,
            host_problem: None,
            pin: pin.map(str::to_owned),
            users: vec!["alex".to_owned()],
            groups: Vec::new(),
            look: Look::default(),
            checks: Checks::default(),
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
            checks: Checks::default(),
        }
    }

    fn files(name: &str, over: Over, host: &str) -> FileShareView {
        FileShareView {
            name: name.to_owned(),
            title: format!("{name} title"),
            port: over.default_port(),
            over,
            host: host.to_owned(),
            folder: String::new(),
            read_only: false,
            place: format!("smb://{host}/{name}"),
            users: vec!["alex".to_owned()],
            groups: Vec::new(),
            look: Look::default(),
            checks: Checks::default(),
        }
    }

    fn smb(encrypt: bool) -> Over {
        Over::Smb {
            share: "team".to_owned(),
            encrypt,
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
        let mut apps = [web("wiki", None), web("nas", Some("ab:cd"))];
        apps[1].checks = Checks {
            confirm: Some(15),
            user_last_days: [("alex".to_owned(), "2027-01-31".to_owned())].into(),
            ..Checks::default()
        };
        let rdp_desktops = [rdp("office", ""), rdp("notepad", "||notepad")];
        let file_shares = [files("nas", smb(true), "10.0.0.9")];
        let listed = Listed {
            web: &apps,
            rdp: &rdp_desktops,
            files: &file_shares,
            ..Listed::default()
        };
        let mut access = Access::default();
        access
            .advisories
            .insert("web/nas".to_owned(), vec![no_access("alex")]);
        access.advisories.insert("web/wiki".to_owned(), Vec::new());
        access.unresolved.insert(
            "rdp/notepad".to_owned(),
            "rdp.example cannot be resolved".to_owned(),
        );
        let (sections, warned) = arrange(listed, access, "2027-01-31");
        let titles: Vec<&str> = sections.iter().map(|section| section.title).collect();
        assert_eq!(
            titles,
            ["Web apps", "Remote apps", "RDP desktops", "File shares"]
        );
        let adds: Vec<&str> = sections.iter().map(|section| section.add).collect();
        assert_eq!(
            adds,
            [
                "add-app-dialog",
                "remote-add-dialog",
                "rdp-add-dialog",
                "files-add-dialog",
            ]
        );
        let share = &sections[3].tiles[0];
        assert_eq!(
            (share.kind, share.path.as_str(), share.change.as_str()),
            ("File share", "/files/nas/", "files-edit-1-dialog")
        );
        assert!(!share.warned);
        let wiki = &sections[0].tiles[0];
        assert_eq!(
            (wiki.change.as_str(), wiki.remove.as_str(), wiki.warned),
            ("edit-1-dialog", "remove-1-dialog", false)
        );
        assert_eq!(
            (wiki.access.as_str(), wiki.checks.len()),
            ("Users: alex", 0)
        );
        let nas = &sections[0].tiles[1];
        assert_eq!(nas.access, "Users: alex (until 2027-01-31)");
        assert_eq!(nas.checks, ["Passkey or code, good for 15 min"]);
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
        let named: Vec<&str> = warned.iter().map(|app| app.app.as_str()).collect();
        assert_eq!(named, ["web/nas", "rdp/notepad"]);
        assert_eq!(warned[0].lines.len(), 1);
        assert_eq!(
            warned[1].unresolved.as_deref(),
            Some("rdp.example cannot be resolved")
        );
    }

    #[test]
    fn the_page_names_where_apps_open() {
        let origin = "https://vpn.example.com:8448";
        assert_eq!(
            address_pattern(origin, None).unwrap(),
            "https://vpn.example.com:8448/apps/<name>/"
        );
        assert_eq!(name_hint(None), "The app opens at /apps/<name>/.");
        let domain = Some("apps.example.com");
        assert_eq!(
            address_pattern(origin, domain).unwrap(),
            "https://<name>.apps.example.com:8448/"
        );
        assert_eq!(
            address_pattern("https://apps.example.com", domain).unwrap(),
            "https://<name>.apps.example.com/"
        );
        assert_eq!(
            name_hint(domain),
            "The app opens at <name>.apps.example.com."
        );
        let mut named = web("wiki", None);
        assert_eq!(opening_place(&named), "/apps/wiki/");
        named.opens_at = Some("wiki.apps.example.com".to_owned());
        assert_eq!(opening_place(&named), "wiki.apps.example.com");
        let listed = Listed {
            web: std::slice::from_ref(&named),
            ..Listed::default()
        };
        let (sections, _warned) = arrange(listed, Access::default(), "2027-01-31");
        assert_eq!(sections[0].tiles[0].path, "wiki.apps.example.com");
    }

    #[test]
    fn apps_of_every_kind_name_the_hosts_to_resolve() {
        let mut wiki = web("wiki", None);
        wiki.target = "http://wiki.lan:8080/".to_owned();
        let apps = [wiki, web("nas", None)];
        let mut office = rdp("office", "");
        office.host = "pc.lan".to_owned();
        let rdp_desktops = [office];
        let file_shares = [
            files("team", smb(true), "nas.lan"),
            files("home", Over::Sftp, "fd00::5"),
        ];
        let names = host_names(Listed {
            web: &apps,
            rdp: &rdp_desktops,
            files: &file_shares,
            ..Listed::default()
        });
        let found: Vec<(&str, &str, u16)> = names
            .iter()
            .map(|named| (named.app.as_str(), named.name.as_str(), named.port))
            .collect();
        assert_eq!(
            found,
            [
                ("web/wiki", "wiki.lan", 8080),
                ("rdp/office", "pc.lan", 3389),
                ("files/team", "nas.lan", 445),
            ]
        );
    }

    #[test]
    fn a_file_share_s_dialog_starts_with_what_the_share_has() {
        let mut share = files("team", smb(false), "nas.lan");
        share.read_only = true;
        share.folder = "plans".to_owned();
        assert_eq!(share_note(&share), "Read-only, encryption not required");
        let fields = FileShareFields::of(&share);
        assert!(fields.smb && fields.read_only && !fields.encrypt);
        assert_eq!(
            (fields.share.as_str(), fields.port.as_str(), fields.users),
            ("team", "445", "alex".to_owned())
        );
        let home = FileShareFields::of(&files("home", Over::Sftp, "10.0.0.5"));
        assert!(!home.smb && home.encrypt && home.share.is_empty());
        assert_eq!(home.port, "22");
        let new = FileShareFields::none();
        assert!(new.smb && new.encrypt && !new.read_only && new.port.is_empty());
    }

    #[test]
    fn problems_with_the_addresses_of_apps_are_whole_sentences() {
        let mut taken = web("mail", None);
        assert!(address_problems(std::slice::from_ref(&taken), &[], None).is_empty());
        taken.host_problem = Some("the host name mail.lan is this server's own".to_owned());
        let uncertified = ["docs.example.com", "nas.lan"].map(str::to_owned);
        let problems = address_problems(
            &[web("wiki", None), taken],
            &uncertified,
            Some("PANEL_PORTAL_APPS_CERT: it contains no PEM certificate"),
        );
        assert_eq!(
            problems,
            [
                "mail title opens at /apps/mail/, since the host name mail.lan is this server's \
                 own.",
                "A certificate for the web apps' host names is missing: PANEL_PORTAL_APPS_CERT: \
                 it contains no PEM certificate.",
                "No certificate covers docs.example.com, nas.lan, so browsers show a warning \
                 there. Set PANEL_PORTAL_APPS_CERT to a certificate that does, and \
                 PANEL_PORTAL_APPS_KEY to its key.",
            ]
        );
    }

    #[test]
    fn who_may_open_an_app_reads_as_words() {
        let names =
            |list: &[&str]| -> Vec<String> { list.iter().map(|name| (*name).to_owned()).collect() };
        let today = "2027-01-31";
        assert_eq!(access_words(&[], &[], &Checks::default(), today), "");
        let (users, groups) = (names(&["alex", "sam"]), names(&["staff"]));
        assert_eq!(
            access_words(&users, &groups, &Checks::default(), today),
            "Users: alex, sam; groups: staff"
        );
        let ends = Checks {
            user_last_days: [
                ("alex".to_owned(), "2027-01-31".to_owned()),
                ("sam".to_owned(), "2027-01-30".to_owned()),
            ]
            .into(),
            ..Checks::default()
        };
        assert_eq!(
            access_words(&users, &groups, &ends, today),
            "Users: alex (until 2027-01-31), sam (ended 2027-01-30); groups: staff"
        );
    }

    #[test]
    fn an_app_s_checks_are_listed_a_line_each() {
        assert_eq!(check_lines(&Checks::default()), [""; 0]);
        let checks = Checks {
            confirm: Some(90),
            device: true,
            hours: Some(crate::policy::Schedule {
                days: crate::policy::Day::ALL[..5].iter().copied().collect(),
                start: crate::policy::Minute::parse("09:00").unwrap(),
                end: crate::policy::Minute::parse("17:00").unwrap(),
            }),
            ..Checks::default()
        };
        assert_eq!(
            check_lines(&checks),
            [
                "Passkey or code, good for 1 h 30 min",
                "Compliant device",
                "Open Monday to Friday from 09:00 until 17:00",
            ]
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
