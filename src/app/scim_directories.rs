//! The Identity providers page's Directories section: the SCIM directories
//! that push users and groups to the user portal, what each pushed, and the
//! takeovers that wait for an owner, each change in a modal dialog.

use super::identity_pages::{directories_view, field, fields};
use super::*;
use crate::protocol::{ScimDirectoriesView, ScimDirectoryView};
use crate::scimdirs::{AfterRemoval, Clash};

/// How many empty mapping rows a directory's dialog adds below its
/// mappings.
const BLANK_MAPPINGS: usize = 3;

/// A directory's token, shown once after it is added.
pub(super) struct MadeToken {
    pub(super) name: String,
    pub(super) token: String,
}

/// The Directories section as the page shows it.
pub(super) struct Section {
    /// The SCIM base URL on the user portal; none while the portal is off.
    pub(super) base_url: Option<String>,
    /// The token of a directory added now, shown this once.
    pub(super) made: Option<MadeToken>,
    pub(super) rows: Vec<DirectoryRow>,
    pub(super) waiting: Vec<WaitingRow>,
    pub(super) refused: Vec<RefusedRow>,
    /// The VPN groups there are, offered for the mappings.
    pub(super) vpn_groups: Vec<String>,
    /// The identity providers a pull can be added for, by ID with their
    /// names.
    pub(super) google_providers: Vec<(String, String)>,
    /// How often pulls run, in words, or why the setting cannot be used.
    pub(super) pull_every: Result<String, String>,
}

impl Section {
    /// Whether a directory is pulled from Google Workspace.
    pub(super) fn has_pulls(&self) -> bool {
        self.rows.iter().any(|row| row.pull.is_some())
    }
}

/// What a pull directory pulls, as its row shows it.
pub(super) struct PullRow {
    pub(super) provider: String,
    /// The Google groups it pulls, comma-separated.
    pub(super) groups: String,
    pub(super) group_count: usize,
    pub(super) last: Option<LastPull>,
}

/// A pull directory's last pull: when, what it found or why it failed, and
/// why it could not tell who is suspended, when it could not.
pub(super) struct LastPull {
    pub(super) at: Stamp,
    pub(super) outcome: Result<String, String>,
    pub(super) unchecked: Option<String>,
}

/// A directory as the section lists it, with what its dialogs show.
pub(super) struct DirectoryRow {
    pub(super) id: u64,
    pub(super) name: String,
    pub(super) by: String,
    pub(super) added: Stamp,
    /// What a name clash does, as the dialog's select names it.
    pub(super) clash: &'static str,
    pub(super) clash_label: &'static str,
    /// The group mappings and the empty rows below them.
    pub(super) mappings: Vec<(String, String)>,
    pub(super) mapped: usize,
    pub(super) users: Vec<UserRow>,
    pub(super) groups: Vec<GroupRow>,
    /// What it pulls, for a directory pulled from Google Workspace.
    pub(super) pull: Option<PullRow>,
}

/// A user a directory pushed.
pub(super) struct UserRow {
    pub(super) name: String,
    pub(super) display_name: Option<String>,
    pub(super) email: Option<String>,
    pub(super) active: bool,
    pub(super) vpn_groups: String,
    pub(super) modified: Stamp,
}

/// A group a directory pushed, with the VPN groups its mappings give.
pub(super) struct GroupRow {
    pub(super) name: String,
    pub(super) members: usize,
    pub(super) vpn_groups: String,
}

/// A pushed user that waits for an owner to approve a takeover.
pub(super) struct WaitingRow {
    /// The part of its dialogs' element IDs.
    pub(super) key: String,
    pub(super) user: String,
    pub(super) directory: String,
    pub(super) display_name: Option<String>,
    pub(super) email: Option<String>,
    pub(super) asked: Stamp,
}

/// A takeover an owner refused.
pub(super) struct RefusedRow {
    /// The part of its dialog's element IDs.
    pub(super) key: String,
    pub(super) directory_id: u64,
    pub(super) directory: String,
    pub(super) user: String,
    pub(super) by: String,
    pub(super) at: Stamp,
}

fn clash_value(clash: Clash) -> &'static str {
    match clash {
        Clash::Approve => "approve",
        Clash::Adopt => "adopt",
        Clash::Refuse => "refuse",
    }
}

fn clash_label(clash: Clash) -> &'static str {
    match clash {
        Clash::Approve => "Owner approves",
        Clash::Adopt => "Takes over",
        Clash::Refuse => "Refused",
    }
}

fn row_of(directory: &ScimDirectoryView) -> DirectoryRow {
    let mut mappings: Vec<(String, String)> = directory
        .mappings
        .iter()
        .map(|mapping| (mapping.group.clone(), mapping.vpn_group.clone()))
        .collect();
    let mapped = mappings.len();
    mappings.extend((0..BLANK_MAPPINGS).map(|_blank| (String::new(), String::new())));
    let groups = directory
        .groups
        .iter()
        .map(|(name, members)| GroupRow {
            name: name.clone(),
            members: *members,
            vpn_groups: directory
                .mappings
                .iter()
                .filter(|mapping| mapping.group.eq_ignore_ascii_case(name))
                .map(|mapping| mapping.vpn_group.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        })
        .collect();
    let users = directory
        .users
        .iter()
        .map(|user| UserRow {
            name: user.vpn_user.clone(),
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            active: user.active,
            vpn_groups: user.vpn_groups.join(", "),
            modified: stamp(user.modified),
        })
        .collect();
    DirectoryRow {
        id: directory.id,
        name: directory.name.clone(),
        by: directory.by.clone(),
        added: stamp(directory.created),
        clash: clash_value(directory.clash),
        clash_label: clash_label(directory.clash),
        mappings,
        mapped,
        users,
        groups,
        pull: directory.pull.as_ref().map(|pull| PullRow {
            provider: pull.provider.clone(),
            groups: pull.groups.join(", "),
            group_count: pull.groups.len(),
            last: pull.last.as_ref().map(|pass| LastPull {
                at: stamp(pass.at),
                outcome: match &pass.outcome {
                    Ok(1) => Ok("found 1 person".to_owned()),
                    Ok(count) => Ok(format!("found {count} people")),
                    Err(why) => Err(sentence(why)),
                },
                unchecked: pass.unchecked.as_deref().map(sentence),
            }),
        }),
    }
}

/// The section for `view`, with `made`, a token to show once.
pub(super) fn section(view: ScimDirectoriesView, made: Option<MadeToken>) -> Section {
    Section {
        base_url: view.base_url,
        made,
        rows: view.directories.iter().map(row_of).collect(),
        waiting: view
            .waiting
            .into_iter()
            .enumerate()
            .map(|(index, waiting)| WaitingRow {
                key: format!("w{index}"),
                user: waiting.user,
                directory: waiting.directory,
                display_name: waiting.display_name,
                email: waiting.email,
                asked: stamp(waiting.asked),
            })
            .collect(),
        refused: view
            .refused
            .into_iter()
            .enumerate()
            .map(|(index, refused)| RefusedRow {
                key: format!("r{index}"),
                directory_id: refused.directory_id,
                directory: refused.directory,
                user: refused.user,
                by: refused.by,
                at: stamp(refused.at),
            })
            .collect(),
        vpn_groups: view.vpn_groups,
        google_providers: view.google_providers,
        pull_every: match view.pull_minutes {
            Ok(1) => Ok("every minute".to_owned()),
            Ok(minutes) => Ok(format!("every {minutes} minutes")),
            Err(why) => Err(sentence(&why)),
        },
    }
}

/// What a change in the section came to, as the page shows it.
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
            let notice = Some(Notice::refused(sentence(&message)));
            directories_view(app, who, notice, None).await
        }
        Ok(Reply::Error { message }) => failure(&message),
        Ok(other) => failure(&format!(
            "the helper replied to a change of a SCIM directory with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct AddForm {
    csrf: String,
    name: String,
}

/// Adds a directory and shows its token this once.
pub(super) async fn add(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<AddForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::AddScimDirectory {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::ScimTokenShown { name, token }) => {
            let notice = Some(Notice::done(&format!("Added the directory {name}.")));
            let made = MadeToken {
                name,
                token: token.0,
            };
            directories_view(&app, &who, notice, Some(made)).await
        }
        other => changed(&app, &who, other, "/identity-providers#directories").await,
    }
}

#[derive(Deserialize)]
pub(super) struct DirectoryForm {
    csrf: String,
    id: u64,
}

#[derive(Deserialize)]
pub(super) struct PullForm {
    csrf: String,
    provider: String,
}

/// Adds a pull of an identity provider's mapped Google groups.
pub(super) async fn add_pull(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PullForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::AddGooglePull {
            session: who.session.clone(),
            csrf: form.csrf,
            provider: form.provider,
        })
        .await;
    changed(
        &app,
        &who,
        reply,
        "/identity-providers?done=pull_added#directories",
    )
    .await
}

/// Starts a pull of a pull directory now.
pub(super) async fn pull_now(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DirectoryForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::PullNow {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    changed(
        &app,
        &who,
        reply,
        "/identity-providers?done=pull_started#directories",
    )
    .await
}

/// Gives a directory a new token and shows it this once.
pub(super) async fn renew(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DirectoryForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::NewScimToken {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    match reply {
        Ok(Reply::ScimTokenShown { name, token }) => {
            let notice = Some(Notice::done(&format!(
                "Gave {name} a new token. The old one no longer works."
            )));
            let made = MadeToken {
                name,
                token: token.0,
            };
            directories_view(&app, &who, notice, Some(made)).await
        }
        other => changed(&app, &who, other, "/identity-providers#directories").await,
    }
}

#[derive(Deserialize)]
pub(super) struct RemoveForm {
    csrf: String,
    id: u64,
    /// What becomes of the directory's VPN users; none when the form did
    /// not say.
    users: Option<String>,
}

/// Removes a directory, doing what the owner chose to its VPN users.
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
    let users = match form.users.as_deref() {
        Some("keep") => AfterRemoval::Keep,
        Some("lock") => AfterRemoval::Lock,
        Some("remove") => AfterRemoval::Remove,
        Some(_) | None => {
            let notice = Some(Notice::refused(
                "Choose whether the directory's VPN users stay, are locked or are removed."
                    .to_owned(),
            ));
            return directories_view(&app, &who, notice, None).await;
        }
    };
    let reply = app
        .helper
        .call(Call::RemoveScimDirectory {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
            users,
        })
        .await;
    changed(
        &app,
        &who,
        reply,
        "/identity-providers?done=directory_removed#directories",
    )
    .await
}

/// Saves a directory's group mappings and what a name clash does.
pub(super) async fn save(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let id = match field(&pairs, "id").parse::<u64>() {
        Ok(id) => id,
        Err(error) => {
            return plain(
                StatusCode::BAD_REQUEST,
                &format!("The directory's number is not a number: {error}."),
            );
        }
    };
    let clash = match field(&pairs, "clash").as_str() {
        "approve" => Clash::Approve,
        "adopt" => Clash::Adopt,
        "refuse" => Clash::Refuse,
        other => {
            return plain(
                StatusCode::BAD_REQUEST,
                &format!("A name clash cannot do {other:?}."),
            );
        }
    };
    let mappings = fields(&pairs, "map_group")
        .into_iter()
        .zip(fields(&pairs, "map_vpn"))
        .map(|(group, vpn_group)| (group.to_owned(), vpn_group.to_owned()))
        .collect();
    let reply = app
        .helper
        .call(Call::SetScimDirectory {
            session: who.session.clone(),
            csrf: field(&pairs, "csrf"),
            id,
            mappings,
            clash,
        })
        .await;
    changed(
        &app,
        &who,
        reply,
        "/identity-providers?done=directory_saved#directories",
    )
    .await
}

#[derive(Deserialize)]
pub(super) struct DecideForm {
    csrf: String,
    user: String,
    decision: String,
}

/// Approves or refuses a takeover that waits for an owner.
pub(super) async fn decide(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DecideForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let (approve, done) = match form.decision.as_str() {
        "approve" => (
            true,
            "/identity-providers?done=takeover_approved#directories",
        ),
        "refuse" => (
            false,
            "/identity-providers?done=takeover_refused#directories",
        ),
        other => {
            return plain(
                StatusCode::BAD_REQUEST,
                &format!("A takeover is approved or refused, and {other:?} is neither."),
            );
        }
    };
    let reply = app
        .helper
        .call(Call::DecideScimAdoption {
            session: who.session.clone(),
            csrf: form.csrf,
            user: form.user,
            approve,
        })
        .await;
    changed(&app, &who, reply, done).await
}

#[derive(Deserialize)]
pub(super) struct AllowForm {
    csrf: String,
    directory: u64,
    user: String,
}

/// Lets a directory request a takeover again that an owner refused.
pub(super) async fn allow(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<AllowForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::AllowScimAdoption {
            session: who.session.clone(),
            csrf: form.csrf,
            directory: form.directory,
            user: form.user,
        })
        .await;
    changed(
        &app,
        &who,
        reply,
        "/identity-providers?done=takeover_allowed#directories",
    )
    .await
}
