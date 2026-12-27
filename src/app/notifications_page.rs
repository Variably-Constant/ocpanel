//! The bell's notifications: the list the bell and its toasts read, the
//! Notifications page with its Unread, All and Archived tabs, and the
//! admin's seen and archived marks.

use super::*;
use crate::alerts::Topic;
use crate::notifications::{Listed, What};

/// A notification as the bell, its toasts and the Notifications page show
/// it.
#[derive(Serialize)]
pub(super) struct NotificationRow {
    number: u64,
    title: String,
    text: String,
    href: &'static str,
    link: &'static str,
    icon: &'static str,
    /// When it came, in RFC 3339 for the page's script and in UTC words
    /// until the script runs.
    iso: String,
    when: String,
    seen: bool,
    archived: bool,
}

/// Where an alert about `topic` is handled, that page's name, and the
/// alert's icon.
fn topic_page(topic: Topic) -> (&'static str, &'static str, &'static str) {
    match topic {
        Topic::Blocks => ("/bans", "Bans", icons::PROHIBIT),
        Topic::SignIns => ("/account", "Account", icons::SIGN_IN),
        Topic::CountryDrops => ("/bans/countries", "Countries", icons::GLOBE_HEMISPHERE_WEST),
        Topic::Locations => ("/users", "VPN users", icons::MAP_PIN),
        Topic::Devices => ("/events?kind=device", "Live events", icons::LAPTOP),
        Topic::Attacks => ("/bans/attacks", "Attack protection", icons::SHIELD_WARNING),
        Topic::Quotas => ("/users", "VPN users", icons::GAUGE),
        Topic::Intrusions => ("/events", "Live events", icons::SHIELD_WARNING),
        Topic::Servers => (servers_page::PAGE, "Servers", icons::COMPUTER_TOWER),
        Topic::Tunnels => ("/sites", "Sites", icons::TREE_STRUCTURE),
    }
}

/// An alert's words as the panel shows them: its lines, without a last
/// line that links to the panel's own page, as "Live events: <address>",
/// which the row links to.
fn alert_words(text: &str) -> String {
    let mut lines: Vec<&str> = text.lines().collect();
    if lines.len() > 1
        && lines
            .last()
            .is_some_and(|line| line.contains("http://") || line.contains("https://"))
    {
        lines.pop();
    }
    lines.join("\n")
}

/// `listed` as the bell and the Notifications page show it at `now`.
fn row(listed: Listed, now: u64) -> NotificationRow {
    let (title, text, href, link, icon) = match listed.what {
        What::Alert { topic, text } => {
            let (href, link, icon) = topic_page(topic);
            (
                capitalized(topic.heading()),
                alert_words(&text),
                href,
                link,
                icon,
            )
        }
        What::Attention { concern } => {
            let line = attention_line(&concern, now);
            let text = match line.command {
                Some(command) => format!("{}\n{command}", line.text),
                None => line.text,
            };
            (
                "Needs attention".to_owned(),
                text,
                line.href,
                line.link,
                icons::WARNING,
            )
        }
    };
    let when = stamp(listed.time);
    NotificationRow {
        number: listed.number,
        title,
        text,
        href,
        link,
        icon,
        iso: when.iso,
        when: when.text,
        seen: listed.seen,
        archived: listed.archived,
    }
}

/// The session admin's notifications numbered after `after`, newest
/// first, and how many they have neither seen nor archived; else the page
/// to reply with.
async fn listed(
    app: &App,
    who: &Who,
    after: Option<u64>,
) -> Result<(Vec<Listed>, usize), Box<Response>> {
    let reply = app
        .helper
        .call(Call::Notifications {
            session: who.session.clone(),
            after,
        })
        .await;
    match reply {
        Ok(Reply::Notifications {
            notifications,
            unread,
        }) => Ok((notifications, unread)),
        Ok(Reply::Denied) => Err(Box::new(see_other("/login", &[]))),
        Ok(other) => Err(Box::new(failure(&format!(
            "the helper replied to a notifications request with {other:?}"
        )))),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

#[derive(Deserialize)]
pub(super) struct AfterQuery {
    after: Option<u64>,
}

/// The admin `name`'s notifications numbered after `after` kept at `now`,
/// newest first, and how many they have neither seen nor archived, from the
/// views the helper publishes; none when the helper has to reply.
fn published(
    app: &App,
    name: &str,
    after: Option<u64>,
    now: u64,
) -> Result<Option<(Vec<Listed>, usize)>, String> {
    let Some(views) = &app.views else {
        return Ok(None);
    };
    let marks = match views.admin(name)? {
        crate::views::Found::Live(marks) => marks,
        crate::views::Found::Gone | crate::views::Found::Unknown => return Ok(None),
    };
    if now >= marks.stale {
        return Ok(None);
    }
    let Some(items) = views.notifications_after(after)? else {
        return Ok(None);
    };
    let mut found = Vec::new();
    for json in items.iter().rev() {
        let entry: crate::views::PublishedNotification = serde_json::from_slice(json)
            .map_err(|error| format!("a published notification is not valid: {error}"))?;
        let notification = entry.notification;
        if !crate::notifications::fresh(&notification, now) || !notification.admins.contains(name) {
            continue;
        }
        found.push(Listed {
            number: notification.number,
            time: notification.time,
            seen: notification.number <= marks.seen,
            archived: entry.archived_by.contains(name),
            what: notification.what,
        });
    }
    let unread = usize::try_from(marks.unread)
        .map_err(|error| format!("a published unread count does not fit: {error}"))?;
    Ok(Some((found, unread)))
}

/// The session admin's notifications numbered after `after`, newest
/// first, and how many they have neither seen nor archived, as JSON for
/// the bell and its toasts.
pub(super) async fn json(
    State(app): State<App>,
    Query(query): Query<AfterQuery>,
    headers: HeaderMap,
) -> Response {
    let refused = || {
        plain(
            StatusCode::UNAUTHORIZED,
            "Sign in to see the notifications.",
        )
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let from_views = match poll_session(&app, &headers) {
        Ok(Polled::Admin { name }) => published(&app, &name, query.after, now),
        Ok(Polled::Refused) => return refused(),
        Ok(Polled::Ask) => Ok(None),
        Err(error) => Err(error),
    };
    let (found, unread) = match from_views {
        Ok(Some(found)) => found,
        Ok(None) => {
            let who = match signed_in(&app, &headers).await {
                Ok(Some(who)) if who.landing() == "/" => who,
                Ok(Some(_) | None) => return refused(),
                Err(error) => return failure(&error),
            };
            match listed(&app, &who, query.after).await {
                Ok(found) => found,
                Err(page) => return *page,
            }
        }
        Err(error) => return failure(&error),
    };
    let rows: Vec<NotificationRow> = found.into_iter().map(|one| row(one, now)).collect();
    match serde_json::to_string(&serde_json::json!({ "unread": unread, "notifications": rows })) {
        Ok(body) => json_body(StatusCode::OK, body, &[]),
        Err(error) => failure(&format!(
            "the notifications could not be written as JSON: {error}"
        )),
    }
}

/// Which notifications the page lists.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Showing {
    Unread,
    All,
    Archived,
}

impl Showing {
    const ALL: [Showing; 3] = [Showing::Unread, Showing::All, Showing::Archived];

    fn href(self) -> &'static str {
        match self {
            Showing::Unread => "/notifications",
            Showing::All => "/notifications/all",
            Showing::Archived => "/notifications/archived",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Showing::Unread => "Unread",
            Showing::All => "All",
            Showing::Archived => "Archived",
        }
    }

    /// Whether the tab lists `listed`.
    fn lists(self, listed: &Listed) -> bool {
        match self {
            Showing::Unread => !listed.seen && !listed.archived,
            Showing::All => true,
            Showing::Archived => listed.archived,
        }
    }

    /// What the tab says when it lists nothing.
    fn empty(self) -> &'static str {
        match self {
            Showing::Unread => "Nothing unread.",
            Showing::All => "No notifications in the last 30 days.",
            Showing::Archived => "Nothing archived.",
        }
    }
}

struct Tab {
    label: &'static str,
    href: &'static str,
    current: bool,
}

#[derive(Template)]
#[template(path = "notifications.html")]
struct NotificationsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    tabs: Vec<Tab>,
    /// The tab's name, which heads its list.
    heading: &'static str,
    rows: Vec<NotificationRow>,
    empty: &'static str,
    /// The numbers of the rows not archived, which Archive all archives.
    open: Vec<u64>,
    /// The tab's address, where an archive made on it comes back to.
    back: &'static str,
    csrf: String,
}

pub(super) async fn unread(State(app): State<App>, headers: HeaderMap) -> Response {
    view(&app, &headers, Showing::Unread).await
}

pub(super) async fn all(State(app): State<App>, headers: HeaderMap) -> Response {
    view(&app, &headers, Showing::All).await
}

pub(super) async fn archived(State(app): State<App>, headers: HeaderMap) -> Response {
    view(&app, &headers, Showing::Archived).await
}

/// The Notifications page's tab `showing`.
async fn view(app: &App, headers: &HeaderMap, showing: Showing) -> Response {
    let who = match signed_in(app, headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let (found, _unread) = match listed(app, &who, None).await {
        Ok(found) => found,
        Err(page) => return *page,
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let rows: Vec<NotificationRow> = found
        .into_iter()
        .filter(|one| showing.lists(one))
        .map(|one| row(one, now))
        .collect();
    html(&NotificationsPage {
        title: "Notifications - OpenConnect admin",
        page: app.links(),
        shell: shell(app, &who, "/notifications"),
        tabs: Showing::ALL
            .iter()
            .map(|tab| Tab {
                label: tab.label(),
                href: tab.href(),
                current: *tab == showing,
            })
            .collect(),
        heading: showing.label(),
        open: rows
            .iter()
            .filter(|row| !row.archived)
            .map(|row| row.number)
            .collect(),
        rows,
        empty: showing.empty(),
        back: showing.href(),
        csrf: who.csrf.clone(),
    })
}

#[derive(Deserialize)]
pub(super) struct SeeForm {
    csrf: String,
    through: u64,
}

/// Records that the admin has seen their notifications through number
/// `through`, as opening the bell does.
pub(super) async fn see(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<SeeForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return plain(StatusCode::UNAUTHORIZED, "Sign in again."),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::SeeNotifications {
            session: who.session.clone(),
            csrf: form.csrf,
            through: form.through,
        })
        .await;
    match reply {
        Ok(Reply::Done) => StatusCode::NO_CONTENT.into_response(),
        Ok(Reply::Denied) => plain(StatusCode::UNAUTHORIZED, "Sign in again."),
        Ok(other) => failure(&format!(
            "the helper replied to marking notifications seen with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Archives the admin's notifications the form numbers, each in a field
/// `number`. A form from the Notifications page names the tab it came
/// from in `back`, which the browser returns to; the bell's script sends
/// none and gets no page.
pub(super) async fn archive(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let mut csrf = String::new();
    let mut numbers = Vec::new();
    let mut back = None;
    for (name, value) in form {
        match name.as_str() {
            "csrf" => csrf = value,
            "number" => match value.parse() {
                Ok(number) => numbers.push(number),
                Err(error) => {
                    return bad_request(&format!(
                        "'{value}' is not a notification's number: {error}"
                    ));
                }
            },
            "back" => match Showing::ALL.iter().find(|tab| tab.href() == value) {
                Some(tab) => back = Some(tab.href()),
                None => return bad_request(&format!("'{value}' is not a notifications tab")),
            },
            other => return bad_request(&format!("the form has no field '{other}'")),
        }
    }
    let reply = app
        .helper
        .call(Call::ArchiveNotifications {
            session: who.session.clone(),
            csrf,
            numbers,
        })
        .await;
    match (reply, back) {
        (Ok(Reply::Done), Some(back)) => see_other(back, &[]),
        (Ok(Reply::Done), None) => StatusCode::NO_CONTENT.into_response(),
        (Ok(Reply::Denied), _back) => see_other("/login", &[]),
        (Ok(other), _back) => failure(&format!(
            "the helper replied to archiving notifications with {other:?}"
        )),
        (Err(error), _back) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attention::Concern;

    #[test]
    fn a_notification_reads_as_its_alert_or_its_problem_with_the_page_that_handles_it() {
        let listed = |what| Listed {
            number: 7,
            time: 1_000_000_000,
            what,
            seen: false,
            archived: true,
        };
        let block = row(
            listed(What::Alert {
                topic: Topic::Blocks,
                text: "Blocked 192.0.2.9/32 at the firewall for 1 day".to_owned(),
            }),
            1_000_000_060,
        );
        assert_eq!(
            (
                block.title.as_str(),
                block.text.as_str(),
                block.href,
                block.link
            ),
            (
                "Automatic block",
                "Blocked 192.0.2.9/32 at the firewall for 1 day",
                "/bans",
                "Bans"
            )
        );
        assert_eq!(block.iso, "2001-09-09T01:46:40Z");
        assert!(!block.seen && block.archived);
        let keyless = row(
            listed(What::Attention {
                concern: Concern::Keyless { users: 2 },
            }),
            1_000_000_060,
        );
        assert_eq!(
            (
                keyless.title.as_str(),
                keyless.text.as_str(),
                keyless.href,
                keyless.icon
            ),
            (
                "Needs attention",
                "2 VPN users without an authenticator key cannot sign in.",
                "/users",
                icons::WARNING
            )
        );
        for topic in Topic::ALL {
            assert!(topic_page(topic).0.starts_with('/'));
        }
    }

    #[test]
    fn an_alert_shows_its_lines_without_the_link_back_to_the_panel() {
        assert_eq!(
            alert_words(
                "Priority 1: alex\nET SCAN Nmap\n192.0.2.9:80 → 192.168.255.2:51234 · TCP\nLive \
                 events: https://vpn.example.com:8443/events?kind=intrusion"
            ),
            "Priority 1: alex\nET SCAN Nmap\n192.0.2.9:80 → 192.168.255.2:51234 · TCP"
        );
        assert_eq!(
            alert_words("Refused: riley\n18.228.40.12 · Score 90\n• A country not used before"),
            "Refused: riley\n18.228.40.12 · Score 90\n• A country not used before"
        );
        assert_eq!(
            alert_words("Blocked 192.0.2.9/32 at the firewall for 1 day"),
            "Blocked 192.0.2.9/32 at the firewall for 1 day"
        );
    }
}
