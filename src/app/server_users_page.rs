//! The VPN users of every server: a page that lists each name once with the
//! servers that have it, a page for each name with the changes an admin makes
//! to it on several servers at once, and the page that shows a new password
//! and what the user's clients need, once.

use super::form_fields::Fields;
use super::servers_page::{
    Head, Instead, Results, Spot, change_all, chosen, enter, load, read_all, spots,
};
use super::*;
use crate::alerts::Secret;
use crate::protocol::ServersView;
use crate::serverapi::{Change, Entrance, Found, Part, RemoteSession, RemoteUser};
use crate::totp::percent_encode;

/// Where the page is.
pub(super) const PAGE: &str = "/servers/users";

/// The fields of the dialogs that add and change a user.
const USER_FIELDS: [&str; 8] = [
    "csrf",
    "change",
    "name",
    "server",
    "groups",
    "email",
    "password_choice",
    "password",
];

fn users_of(found: Found) -> Option<Vec<RemoteUser>> {
    match found {
        Found::Users(users) => Some(users),
        _ => None,
    }
}

fn sessions_of(found: Found) -> Option<Vec<RemoteSession>> {
    match found {
        Found::Sessions(sessions) => Some(sessions),
        _ => None,
    }
}

/// The page of the user `name`.
fn href_of(name: &str) -> String {
    format!("{PAGE}/{}", percent_encode(name))
}

/// A user's groups in words.
fn groups_text(groups: &[String]) -> String {
    match groups.is_empty() {
        true => "No group".to_owned(),
        false => groups.join(", "),
    }
}

/// The groups a form's field names, separated by commas.
fn groups_in(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|group| !group.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A server that has a user, as the list shows it.
struct Place {
    server: String,
    locked: bool,
}

/// A user as the list shows them.
struct UserLine {
    name: String,
    initials: String,
    href: String,
    places: Vec<Place>,
    /// Their groups: once while they are the same everywhere, else of each
    /// server.
    groups: Vec<String>,
}

fn user_line(name: String, found: &[(Spot, RemoteUser)]) -> UserLine {
    let texts: Vec<String> = found
        .iter()
        .map(|(_spot, user)| groups_text(&user.groups))
        .collect();
    let same = texts.windows(2).all(|pair| pair[0] == pair[1]);
    let groups = match same {
        true => texts.into_iter().take(1).collect(),
        false => found
            .iter()
            .zip(texts)
            .map(|((spot, _user), text)| format!("{}: {text}", spot.name))
            .collect(),
    };
    UserLine {
        initials: name.chars().take(2).collect::<String>().to_uppercase(),
        href: href_of(&name),
        places: found
            .iter()
            .map(|(spot, user)| Place {
                server: spot.name.clone(),
                locked: user.locked,
            })
            .collect(),
        groups,
        name,
    }
}

#[derive(Deserialize)]
pub(super) struct UsersQuery {
    #[serde(default)]
    q: String,
    done: Option<String>,
}

#[derive(Template)]
#[template(path = "servers_users.html")]
struct AllUsersPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    head: Head,
    csrf: String,
    rows: Vec<UserLine>,
    /// How many users there are without the filter.
    total: usize,
    q: String,
    can_operate: bool,
    /// The servers the dialog offers for a new user.
    spots: Vec<Spot>,
    min_length: usize,
}

async fn list_view(
    app: &App,
    who: &Who,
    view: &ServersView,
    notices: Vec<Notice>,
    q: &str,
) -> Result<Response, Instead> {
    let spots = spots(view);
    let (read, lines) = read_all(app, who, &spots, Part::Users, users_of).await?;
    let servers = read.len();
    let mut names: BTreeMap<String, Vec<(Spot, RemoteUser)>> = BTreeMap::new();
    for (spot, users) in read {
        for user in users {
            names
                .entry(user.name.clone())
                .or_default()
                .push((spot.clone(), user));
        }
    }
    let total = names.len();
    let wanted = q.trim().to_lowercase();
    let matches = |name: &str, found: &[(Spot, RemoteUser)]| {
        name.to_lowercase().contains(&wanted)
            || found
                .iter()
                .flat_map(|(_spot, user)| &user.groups)
                .any(|group| group.to_lowercase().contains(&wanted))
    };
    let rows = names
        .into_iter()
        .filter(|(name, found)| matches(name, found))
        .map(|(name, found)| user_line(name, &found))
        .collect();
    let count = |count: usize, what: &str| match count {
        1 => format!("1 {what}"),
        count => format!("{count} {what}s"),
    };
    let summary = format!("{} on {}", count(total, "user"), count(servers, "server"));
    let mut head = Head::new(PAGE, "VPN users on every server", summary);
    head.notices = notices;
    head.left_out = lines;
    Ok(html(&AllUsersPage {
        title: "VPN users on every server - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, servers_page::PAGE),
        head,
        csrf: who.csrf.clone(),
        rows,
        total,
        q: q.trim().to_owned(),
        can_operate: !matches!(who.role, Role::Viewer),
        spots,
        min_length: app.min_password_length,
    }))
}

/// Every server's VPN users, for every admin.
pub(super) async fn page(
    State(app): State<App>,
    Query(query): Query<UsersQuery>,
    headers: HeaderMap,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let view = load(&app, &who).await?;
    let removed = query.done.as_deref() == Some("removed");
    let notices = removed.then(|| Notice::done("Removed the user on every server you chose."));
    let notices = notices.into_iter().collect();
    list_view(&app, &who, &view, notices, &query.q).await
}

/// A server on a user's page.
struct PlaceRow {
    server: String,
    /// The pill's class and word.
    pill: (&'static str, &'static str),
    groups: String,
    sessions: String,
}

/// A change a user's page offers: its button and its dialog.
struct Act {
    /// The form's value, which the dialog's element IDs start with.
    key: &'static str,
    icon: &'static str,
    title: String,
    text: &'static str,
    submit: &'static str,
    danger: bool,
    /// The servers it can be made on, all ticked.
    spots: Vec<Spot>,
    /// What its groups field starts with; none without that field.
    groups: Option<String>,
    /// Whether it takes a password, and an email.
    password: bool,
    email: bool,
}

impl Act {
    /// A change without any field but the servers.
    fn new(key: &'static str, icon: &'static str, title: String, spots: Vec<Spot>) -> Act {
        Act {
            key,
            icon,
            title,
            text: "",
            submit: "Save",
            danger: false,
            spots,
            groups: None,
            password: false,
            email: false,
        }
    }
}

/// The changes that can be made to the user `name`: on the servers where
/// they are `found`, those they are `missing` on, and those with the numbers
/// in `connected`, where they have sessions.
fn acts(name: &str, found: &[(Spot, RemoteUser)], missing: &[Spot], connected: &[u32]) -> Vec<Act> {
    let places = |wanted: &dyn Fn(&Spot, &RemoteUser) -> bool| -> Vec<Spot> {
        found
            .iter()
            .filter(|(spot, user)| wanted(spot, user))
            .map(|(spot, _user)| spot.ticked())
            .collect()
    };
    let everywhere = places(&|_spot, _user| true);
    let texts: BTreeSet<String> = found
        .iter()
        .map(|(_spot, user)| user.groups.join(", "))
        .collect();
    let groups = match texts.len() {
        1 => texts.into_iter().collect(),
        _none_or_several => String::new(),
    };
    let all = [
        Act {
            text: "It becomes the password on every server you choose.",
            submit: "Set the password",
            password: true,
            ..Act::new(
                "password",
                icons::PASSWORD,
                format!("New password for {name}"),
                everywhere.clone(),
            )
        },
        Act {
            text: "Replaces the groups on every server you choose, from the next connection.",
            groups: Some(groups.clone()),
            ..Act::new(
                "groups",
                icons::USERS_THREE,
                format!("Groups of {name}"),
                everywhere.clone(),
            )
        },
        Act {
            text: "Their sessions end, and they cannot sign in until unlocked. Their password \
                   stays.",
            submit: "Lock",
            ..Act::new(
                "lock",
                icons::LOCK,
                format!("Lock {name}"),
                places(&|_spot, user| !user.locked),
            )
        },
        Act {
            text: "They can sign in again with their password.",
            submit: "Unlock",
            ..Act::new(
                "unlock",
                icons::LOCK_OPEN,
                format!("Unlock {name}"),
                places(&|_spot, user| user.locked),
            )
        },
        Act {
            text: "Their sessions on every server you choose end. They can connect again.",
            submit: "End the sessions",
            ..Act::new(
                "disconnect",
                icons::SIGN_OUT,
                format!("End the sessions of {name}"),
                places(&|spot, _user| connected.contains(&spot.id)),
            )
        },
        Act {
            text: "No server gives out the password they have. Type it, or make a new one.",
            submit: "Add",
            groups: Some(groups),
            password: true,
            email: true,
            ..Act::new(
                "add",
                icons::USER_PLUS,
                format!("Add {name} to more servers"),
                missing.iter().map(Spot::ticked).collect(),
            )
        },
        Act {
            text: "Their password is deleted, and their sessions end.",
            submit: "Remove",
            danger: true,
            ..Act::new("remove", icons::TRASH, format!("Remove {name}"), everywhere)
        },
    ];
    all.into_iter()
        .filter(|act| act.spots.iter().any(|spot| spot.fixed.is_none()))
        .collect()
}

#[derive(Template)]
#[template(path = "servers_user.html")]
struct OneUserPage {
    title: String,
    page: PageLinks,
    shell: Shell,
    head: Head,
    csrf: String,
    name: String,
    rows: Vec<PlaceRow>,
    acts: Vec<Act>,
    min_length: usize,
}

async fn user_view(
    app: &App,
    who: &Who,
    view: &ServersView,
    name: &str,
    notices: Vec<Notice>,
) -> Result<Response, Instead> {
    let spots = spots(view);
    let ((users, lines), (sessions, _same_lines)) = futures_util::future::try_join(
        read_all(app, who, &spots, Part::Users, users_of),
        read_all(app, who, &spots, Part::Sessions, sessions_of),
    )
    .await?;
    let mut found = Vec::new();
    let mut missing = Vec::new();
    let mut connected = Vec::new();
    let mut rows = Vec::new();
    for (spot, users) in users {
        let open = sessions
            .iter()
            .find(|(other, _sessions)| other.id == spot.id)
            .map(|(_spot, sessions)| {
                let of_user = |session: &&RemoteSession| session.user == name;
                sessions.iter().filter(of_user).count()
            });
        if open.is_some_and(|open| open > 0) {
            connected.push(spot.id);
        }
        let user = users.into_iter().find(|user| user.name == name);
        rows.push(PlaceRow {
            server: spot.name.clone(),
            pill: match &user {
                Some(user) if user.locked => ("pill-bad", "Locked"),
                Some(_user) => ("pill-ok", "Active"),
                None => ("pill-mute", "No such user"),
            },
            groups: match &user {
                Some(user) => groups_text(&user.groups),
                None => String::new(),
            },
            sessions: match open {
                Some(open) => open.to_string(),
                None => "Unknown".to_owned(),
            },
        });
        match user {
            Some(user) => found.push((spot, user)),
            None => missing.push(spot),
        }
    }
    let summary = match found.len() {
        0 => "On no server".to_owned(),
        1 => "On 1 server".to_owned(),
        count => format!("On {count} servers"),
    };
    let acts = match who.role {
        Role::Viewer => Vec::new(),
        Role::Owner | Role::Operator => acts(name, &found, &missing, &connected),
    };
    let mut head = Head::new(PAGE, "VPN user", summary);
    head.notices = notices;
    head.left_out = lines;
    Ok(html(&OneUserPage {
        title: format!("{name} on every server - OpenConnect admin"),
        page: app.links(),
        shell: shell(app, who, servers_page::PAGE),
        head,
        csrf: who.csrf.clone(),
        name: name.to_owned(),
        rows,
        acts,
        min_length: app.min_password_length,
    }))
}

/// The page of one user, on every server.
pub(super) async fn user(
    State(app): State<App>,
    Path(name): Path<String>,
    Query(query): Query<DoneQuery>,
    headers: HeaderMap,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let view = load(&app, &who).await?;
    let done = match query.done.as_deref() {
        Some("groups") => Some("Set the groups on every server you chose."),
        Some("lock") => Some("Locked the user on every server you chose."),
        Some("unlock") => Some("Unlocked the user on every server you chose."),
        Some("disconnect") => Some("Ended the user's sessions on every server you chose."),
        Some(_) | None => None,
    };
    let notices = done.map(Notice::done).into_iter().collect();
    user_view(&app, &who, &view, &name, notices).await
}

/// What the user's clients need for one server.
struct Entry {
    server: String,
    address: String,
    /// The address with the camouflage secret, while the server has one.
    secret_url: Option<String>,
    pins: Vec<String>,
    /// The authenticator key the server made, or why it cannot be shown.
    key: Option<Result<EnrollKey, String>>,
}

/// What clients of the user `name` need for `server`, from its `entrance`.
fn entry(name: &str, server: &str, entrance: &Entrance) -> Entry {
    let secret = entrance.camouflage.as_deref();
    let host = match entrance.address.split_once(':') {
        Some((host, _port)) => host,
        None => entrance.address.as_str(),
    };
    Entry {
        server: server.to_owned(),
        address: entrance.address.clone(),
        secret_url: secret.map(|secret| format!("https://{}/?{secret}", entrance.address)),
        pins: entrance
            .pin
            .iter()
            .chain(&entrance.next_pin)
            .cloned()
            .collect(),
        key: entrance.authenticator.as_ref().map(|made| {
            Authenticator::of_key(name, host, &made.key).and_then(|key| enroll_key(&key))
        }),
    }
}

#[derive(Template)]
#[template(path = "servers_password.html")]
struct PasswordOncePage {
    title: String,
    page: PageLinks,
    shell: Shell,
    head: Head,
    name: String,
    href: String,
    password: String,
    /// The servers that have the password now.
    servers: String,
    /// For a user added, what their clients need for each server.
    entries: Vec<Entry>,
}

/// The page with `password`, which `change` set for the user `name` on some
/// servers, shown this once.
fn password_view(
    app: &App,
    who: &Who,
    name: &str,
    password: &Secret,
    change: &Change,
    results: &Results,
) -> Response {
    let entries = results
        .done
        .iter()
        .filter_map(|(server, entrance)| {
            entrance
                .as_ref()
                .map(|entrance| entry(name, server, entrance))
        })
        .collect();
    let servers: Vec<&str> = results
        .done
        .iter()
        .map(|(server, _entrance)| server.as_str())
        .collect();
    let servers = servers.join(", ");
    let mut head = Head::new(PAGE, "New password", format!("For {name}, on {servers}"));
    head.notices = results.refusals(change);
    html(&PasswordOncePage {
        title: format!("New password for {name} - OpenConnect admin"),
        page: app.links(),
        shell: shell(app, who, servers_page::PAGE),
        head,
        name: name.to_owned(),
        href: href_of(name),
        password: password.expose().to_owned(),
        servers,
        entries,
    })
}

/// The password a form sets: the one typed, or a generated one.
fn password_of(fields: &Fields) -> Result<Secret, String> {
    let typed = fields.one("password").to_owned();
    let password = match form_password(fields.one("password_choice"), typed)? {
        Some(typed) => typed,
        None => crate::passphrase::generate()?,
    };
    Ok(Secret::new(password))
}

/// The change to the user `name` that a form's `fields` describe.
fn change_of(name: &str, fields: &Fields) -> Result<Change, String> {
    let name = name.to_owned();
    Ok(match fields.one("change") {
        "add" => Change::AddUser {
            name,
            groups: groups_in(fields.one("groups")),
            password: password_of(fields)?,
            email: fields.one("email").trim().to_owned(),
        },
        "password" => Change::SetPassword {
            name,
            password: password_of(fields)?,
        },
        "groups" => Change::SetGroups {
            name,
            groups: groups_in(fields.one("groups")),
        },
        "lock" => Change::LockUser { name },
        "unlock" => Change::UnlockUser { name },
        "disconnect" => Change::EndUserSessions { name },
        "remove" => Change::RemoveUser { name },
        other => return Err(format!("'{other}' is not a change to a user")),
    })
}

/// The page a dialog is on, which shows why its change was refused.
#[derive(Clone, Copy)]
enum On {
    List,
    User,
}

/// Makes the change the `fields` of a dialog on `page` describe, on the
/// servers they name, and shows what came of it.
async fn make(app: &App, who: &Who, fields: &Fields, page: On) -> Result<Response, Instead> {
    fields
        .only(&USER_FIELDS)
        .map_err(|message| Instead::of(bad_request(&message)))?;
    let view = load(app, who).await?;
    let name = fields.one("name").trim();
    let read =
        chosen(&spots(&view), fields).and_then(|chosen| Ok((chosen, change_of(name, fields)?)));
    let notices = match read {
        Ok((chosen, change)) => {
            let results = change_all(app, who, fields.one("csrf"), &chosen, &change).await?;
            if let Change::AddUser { password, .. } | Change::SetPassword { password, .. } = &change
                && !results.done.is_empty()
            {
                return Ok(password_view(app, who, name, password, &change, &results));
            }
            if results.refused.is_empty() {
                return Ok(match &change {
                    Change::RemoveUser { .. } => see_other("/servers/users?done=removed", &[]),
                    _stays => {
                        see_other_to(&format!("{}?done={}", href_of(name), fields.one("change")))
                    }
                });
            }
            results.notices(&change)
        }
        Err(message) => vec![Notice::refused(sentence(&message))],
    };
    match page {
        On::List => list_view(app, who, &view, notices, "").await,
        On::User => user_view(app, who, &view, name, notices).await,
    }
}

/// Adds a VPN user on the servers chosen.
pub(super) async fn add(
    State(app): State<App>,
    headers: HeaderMap,
    Form(mut pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    pairs.push(("change".to_owned(), "add".to_owned()));
    make(&app, &who, &Fields(pairs), On::List).await
}

/// Changes a VPN user on the servers chosen.
pub(super) async fn change(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    make(&app, &who, &Fields(pairs), On::User).await
}

#[cfg(test)]
mod tests {
    use super::super::servers_page::tests::{has, lacks, panel, posted, shown};
    use super::super::testing;
    use super::*;

    /// sam is on this server, vpn2 and vpn3, with other groups and locked on
    /// vpn2; riley is on vpn2 alone. sam is connected to vpn2.
    fn parts(id: u32, part: Part) -> Found {
        let user = |name: &str, groups: &[&str], locked: bool| RemoteUser {
            name: name.to_owned(),
            groups: groups.iter().map(|group| (*group).to_owned()).collect(),
            locked,
        };
        match (part, id) {
            (Part::Users, 1) => Found::Users(vec![
                user("sam", &["<b>eu</b>", "staff"], true),
                user("riley", &[], false),
            ]),
            (Part::Users, _others) => Found::Users(vec![user("sam", &["staff"], false)]),
            (Part::Sessions, 1) => Found::Sessions(vec![RemoteSession {
                id: 7,
                user: "sam".to_owned(),
                group: None,
                remote_ip: None,
                vpn_ipv4: None,
                vpn_ipv6: None,
                user_agent: None,
                hostname: None,
                connected_at: None,
                received: None,
                sent: None,
            }]),
            (Part::Sessions, _others) => Found::Sessions(Vec::new()),
            (other, id) => panic!("{other:?} of server {id} was read"),
        }
    }

    #[test]
    fn each_user_is_listed_once_with_the_servers_that_have_them() {
        testing::run(async {
            let (port, _changes) = panel(Role::Operator, parts).await;
            let page = shown(port, PAGE).await;
            has(
                &page,
                &[
                    "2 users on 3 servers",
                    "2 of 2 shown",
                    "href=\"/servers/users/sam\">sam</a>",
                    "<span class=\"pill pill-ok\">This server</span>",
                    "<span class=\"pill pill-bad\">vpn2, locked</span>",
                    "vpn2: &#60;b&#62;eu&#60;/b&#62;, staff",
                    "vpn3: staff",
                    "No group",
                    "id=\"all-users-add-dialog\"",
                    "vpn3: its token is a viewer&#39;s, which changes nothing.",
                    "value=\"2\" disabled>",
                    "value=\"1\"> vpn2",
                ],
            );
            let found = shown(port, "/servers/users?q=EU").await;
            has(&found, &["1 of 2 shown", ">sam</a>"]);
            lacks(&found, &[">riley</a>"]);
            has(
                &shown(port, "/servers/users?q=nobody").await,
                &["No user matches the filter."],
            );
            let (port, _changes) = panel(Role::Viewer, parts).await;
            lacks(&shown(port, PAGE).await, &["all-users-add-dialog"]);
        });
    }

    #[test]
    fn a_user_s_page_offers_what_can_be_changed_and_where() {
        testing::run(async {
            let (port, _changes) = panel(Role::Operator, parts).await;
            let page = shown(port, "/servers/users/sam").await;
            has(
                &page,
                &[
                    "On 3 servers",
                    "id=\"password-dialog\"",
                    "id=\"unlock-dialog\"",
                    "id=\"disconnect-dialog\"",
                    "id=\"remove-dialog\"",
                    "vpn4 is left out",
                ],
            );
            lacks(&page, &["id=\"add-dialog\""]);
            let part = |from: &str, to: &str| -> String {
                let after = page.split_once(from).unwrap().1;
                after.split_once(to).unwrap().0.to_owned()
            };
            let unlock = part("id=\"unlock-dialog\"", "</dialog>");
            has(&unlock, &["value=\"1\" checked> vpn2"]);
            lacks(&unlock, &["This server"]);
            let lock = part("id=\"lock-dialog\"", "</dialog>");
            has(
                &lock,
                &[
                    "value=\"0\" checked> This server",
                    "value=\"2\" disabled> vpn3",
                ],
            );
            lacks(&lock, &["vpn2"]);

            let riley = shown(port, "/servers/users/riley").await;
            has(
                &riley,
                &["On 1 server", "id=\"add-dialog\"", "No such user"],
            );
            lacks(
                &riley,
                &["id=\"unlock-dialog\"", "id=\"disconnect-dialog\""],
            );
            let (port, _changes) = panel(Role::Viewer, parts).await;
            lacks(
                &shown(port, "/servers/users/sam").await,
                &["-dialog\"", "<form method=\"post\" action=\"/servers"],
            );
        });
    }

    #[test]
    fn a_new_password_is_the_same_on_every_server_and_shown_once() {
        testing::run(async {
            let (port, changes) = panel(Role::Operator, parts).await;
            let fields = "name=kim&groups=staff%2C+eu&email=&password_choice=generate&password=";
            let page = posted(
                port,
                "/servers/add-user",
                &format!("{fields}&server=0&server=1&server=2"),
            )
            .await
            .unwrap_err();
            let made: Vec<(u32, Change)> = changes.try_iter().collect();
            let mut passwords = BTreeSet::new();
            let mut places = BTreeSet::new();
            for (id, change) in &made {
                let Change::AddUser {
                    name,
                    groups,
                    password,
                    email,
                } = change
                else {
                    panic!("another change: {change:?}");
                };
                assert_eq!((name.as_str(), email.as_str()), ("kim", ""));
                assert_eq!(groups, &["staff", "eu"]);
                passwords.insert(password.expose().to_owned());
                places.insert(*id);
            }
            assert_eq!(places, BTreeSet::from([0, 1]));
            assert_eq!(passwords.len(), 1);
            has(
                &page,
                &[
                    "For kim, on This server, vpn2",
                    "vpn3: could not add the VPN user kim in staff, eu: its token is a viewer",
                    "https://vpn.example.com:4443/?hidden",
                    "pin-sha256:abc",
                    "JBSW Y3DP EHPK 3PXP",
                    passwords.first().unwrap(),
                ],
            );

            let typed = "name=sam&change=password&password_choice=type&password=a+long+enough+one";
            let page = posted(port, "/servers/change-user", &format!("{typed}&server=1"))
                .await
                .unwrap_err();
            has(&page, &["For sam, on vpn2", "a long enough one"]);
            lacks(&page, &["pin-sha256"]);

            // vpn2 gives no reply, and this server has the password.
            let quinn = "name=quinn&groups=&email=&password_choice=type&password=a+long+enough+one";
            let page = posted(
                port,
                "/servers/add-user",
                &format!("{quinn}&server=0&server=1"),
            )
            .await
            .unwrap_err();
            has(
                &page,
                &[
                    "For quinn, on This server",
                    "a long enough one",
                    "vpn2: could not add the VPN user quinn in no group: the helper closed the \
                     connection.",
                ],
            );
        });
    }

    #[test]
    fn a_change_leads_back_to_the_user_and_a_refusal_says_where() {
        testing::run(async {
            let (port, changes) = panel(Role::Operator, parts).await;
            for (fields, to) in [
                (
                    "name=sam&change=lock&server=0",
                    "/servers/users/sam?done=lock",
                ),
                (
                    "name=sam&change=groups&groups=&server=0&server=1",
                    "/servers/users/sam?done=groups",
                ),
                (
                    "name=sam&change=remove&server=0",
                    "/servers/users?done=removed",
                ),
            ] {
                assert_eq!(
                    posted(port, "/servers/change-user", fields).await,
                    Ok(to.to_owned())
                );
            }
            assert_eq!(changes.try_iter().count(), 4);
            for (fields, why) in [
                (
                    "name=riley&change=lock&server=1",
                    "vpn2: could not lock riley: riley is managed elsewhere.",
                ),
                ("name=sam&change=lock", "Choose at least one server."),
                (
                    "name=sam&change=promote&server=0",
                    "&#39;promote&#39; is not a change to a user",
                ),
                (
                    "name=sam&change=lock&server=0&role=owner",
                    "'role' is not a field",
                ),
            ] {
                let page = posted(port, "/servers/change-user", fields).await;
                has(&page.unwrap_err(), &[why]);
            }
        });
    }
}
