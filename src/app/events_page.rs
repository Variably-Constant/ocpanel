//! The Live events page, which lists a page of events at a time and links to
//! older ones, and the events its script requests as they come.

use super::*;
use crate::events::PAGE;

const PATH: &str = "/events";

/// The kinds of event the page can list alone; none for every kind.
const FILTERS: [(Option<Class>, &str); 9] = [
    (None, "All"),
    (Some(Class::Connection), "Connections"),
    (Some(Class::Failure), "Failed sign-ins"),
    (Some(Class::Ban), "Bans"),
    (Some(Class::Location), "Location checks"),
    (Some(Class::Device), "Device check"),
    (Some(Class::Protection), "Attack protection"),
    (Some(Class::Firewall), "Firewall"),
    (Some(Class::Intrusion), "Intrusions"),
];

/// What the page lists, as its address names it.
#[derive(Debug, Clone, Default)]
pub(super) struct Listing {
    /// Only events of this kind.
    class: Option<Class>,
    /// Only events that name this VPN user.
    user: Option<String>,
    /// Whether the alerts of muted signatures are listed too.
    muted: bool,
}

impl Listing {
    /// What the fields `kind`, `user` and `muted` of an address name. Every
    /// kind is listed unless `kind` is one of the page's.
    pub(super) fn of(kind: Option<&str>, user: Option<&str>, muted: Option<&str>) -> Listing {
        Listing {
            class: kind.and_then(Class::parse),
            user: user.filter(|user| !user.is_empty()).map(str::to_owned),
            muted: muted == Some("show"),
        }
    }

    /// The page's address for this, with the fields `more` after it.
    pub(super) fn page(&self, more: &[(&str, String)]) -> String {
        self.address(PATH, more)
    }

    fn address(&self, path: &str, more: &[(&str, String)]) -> String {
        let mut fields = Vec::new();
        if let Some(class) = self.class {
            fields.push(format!("kind={}", class.key()));
        }
        if let Some(user) = &self.user {
            fields.push(format!("user={}", crate::totp::percent_encode(user)));
        }
        if self.muted {
            fields.push("muted=show".to_owned());
        }
        fields.extend(more.iter().map(|(name, value)| format!("{name}={value}")));
        match fields.is_empty() {
            true => path.to_owned(),
            false => format!("{path}?{}", fields.join("&")),
        }
    }

    fn shown(&self) -> Shown {
        Shown {
            classes: self.class.into_iter().collect(),
            user: self.user.clone(),
            muted: self.muted,
        }
    }
}

/// Events the helper listed, as a page shows them.
pub(super) struct Listed {
    /// Newest first.
    pub(super) rows: Vec<EventRow>,
    /// When there are older ones, the number they come before.
    older: Option<u64>,
    /// The number of the newest of all events.
    newest: u64,
    /// How long events are kept, in words.
    pub(super) kept: String,
    pub(super) places: Places,
    /// Whether owners muted a signature.
    any_muted: bool,
}

/// The newest `count` events of `shown` numbered after the first of `between`
/// and, when there is one, before the second; none when the session has
/// ended.
pub(super) async fn listed(
    app: &App,
    who: &Who,
    shown: Shown,
    between: (u64, Option<u64>),
    count: usize,
) -> Result<Option<Listed>, String> {
    let (after, before) = between;
    let reply = app
        .helper
        .call(Call::ListEvents {
            session: who.session.clone(),
            shown,
            after,
            before,
            count,
        })
        .await?;
    let (events, older, newest, hours, places, muted) = match reply {
        Reply::Events {
            events,
            older,
            newest,
            hours,
            places,
            muted,
        } => (events, older, newest, hours, Places::of(places), muted),
        Reply::Denied => return Ok(None),
        other => {
            return Err(format!(
                "the helper replied to an event list request with {other:?}"
            ));
        }
    };
    let local = vpn_user_names(app, who).await?;
    Ok(Some(Listed {
        rows: events
            .iter()
            .map(|logged| event_row(logged, &places, &app.assets, &muted, &local))
            .collect(),
        older,
        newest,
        kept: span(hours.saturating_mul(3600)),
        places,
        any_muted: !muted.is_empty(),
    }))
}

#[derive(Template)]
#[template(path = "events.html")]
struct EventsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    filters: Vec<EventFilter>,
    /// The one kind listed, as the mute form names it; empty for every kind.
    kind: &'static str,
    /// The VPN user whose events alone are listed.
    user: Option<String>,
    /// The address that lists everyone's.
    everyone: String,
    /// Newest first.
    rows: Vec<EventRow>,
    /// What the script needs to add the events that come; none on a page of
    /// older ones.
    live: Option<Live>,
    /// How long events are kept, in words.
    kept: String,
    /// Why the events show no countries, and whose data names them.
    countries_note: Option<String>,
    country_credit: &'static str,
    /// The form token the mute dialog posts with.
    csrf: String,
    /// Whether the admin may mute a signature from its alert: an owner, on
    /// a server that accepts changes.
    can_mute: bool,
    /// The switch that shows or hides the alerts of muted signatures; none
    /// while no signature is muted.
    muted_switch: Option<MutedSwitch>,
    /// The address of the newest events, on a page of older ones.
    newest: Option<String>,
    /// The address of the events older than these.
    older: Option<String>,
}

/// What the page's script needs to add the events that come.
struct Live {
    /// The address of the events that come after a number, which goes at its
    /// end.
    poll: String,
    /// The number of the newest event so far.
    after: u64,
    /// The address of the events older than a number, which goes at its end.
    older: String,
    /// How many events the page lists.
    most: usize,
}

struct EventFilter {
    label: &'static str,
    href: String,
    current: bool,
}

/// The page's switch for the alerts of muted signatures.
struct MutedSwitch {
    href: String,
    label: &'static str,
    icon: &'static str,
}

#[derive(Deserialize)]
pub(super) struct PageQuery {
    kind: Option<String>,
    user: Option<String>,
    muted: Option<String>,
    /// Lists only events numbered before this.
    before: Option<u64>,
    done: Option<String>,
}

pub(super) async fn events_page(
    State(app): State<App>,
    Query(query): Query<PageQuery>,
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
        Some("muted") => Some(Notice::done(
            "Muted. Its alerts stay off the alert channels.",
        )),
        Some(_) | None => None,
    };
    let listing = Listing::of(
        query.kind.as_deref(),
        query.user.as_deref(),
        query.muted.as_deref(),
    );
    events_view(&app, &who, &listing, query.before, notice).await
}

/// The page listing the newest events of `listing`, or the newest numbered
/// before `before`.
pub(super) async fn events_view(
    app: &App,
    who: &Who,
    listing: &Listing,
    before: Option<u64>,
    notice: Option<Notice>,
) -> Response {
    let found = match listed(app, who, listing.shown(), (0, before), PAGE).await {
        Ok(Some(found)) => found,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let can_mute = matches!(who.role, Role::Owner) && who.accepts_changes();
    let muted_switch = found.any_muted.then(|| MutedSwitch {
        href: Listing {
            muted: !listing.muted,
            ..listing.clone()
        }
        .page(&[]),
        label: match listing.muted {
            true => "Hide muted alerts",
            false => "Show muted alerts",
        },
        icon: match listing.muted {
            true => icons::EYE_SLASH,
            false => icons::EYE,
        },
    });
    let before_number = |number: String| listing.page(&[("before", number)]);
    html(&EventsPage {
        title: "Live events - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, PATH),
        notice,
        filters: FILTERS
            .iter()
            .map(|(class, label)| EventFilter {
                label,
                href: Listing {
                    class: *class,
                    ..listing.clone()
                }
                .page(&[]),
                current: *class == listing.class,
            })
            .collect(),
        kind: listing.class.map_or("", Class::key),
        user: listing.user.clone(),
        everyone: Listing {
            user: None,
            ..listing.clone()
        }
        .page(&[]),
        rows: found
            .rows
            .into_iter()
            .map(|row| match can_mute && !row.muted {
                true => row,
                false => EventRow { mute: None, ..row },
            })
            .collect(),
        live: before.is_none().then(|| Live {
            poll: listing.address("/api/events", &[("after", String::new())]),
            after: found.newest,
            older: before_number(String::new()),
            most: PAGE,
        }),
        kept: found.kept,
        countries_note: found.places.note(),
        country_credit: found.places.credit,
        csrf: who.csrf.clone(),
        can_mute,
        muted_switch,
        newest: before.map(|_number| listing.page(&[])),
        older: found.older.map(|number| before_number(number.to_string())),
    })
}

#[derive(Deserialize)]
pub(super) struct NewQuery {
    #[serde(default)]
    after: u64,
    kind: Option<String>,
    user: Option<String>,
    muted: Option<String>,
}

/// What the page's script gets.
#[derive(Serialize)]
struct NewEvents {
    /// The number of the newest event so far, listed or not, after which the
    /// script requests the next.
    last: u64,
    /// The newest of the events that came, oldest first.
    rows: Vec<EventRow>,
}

/// The events that came after a number, for the page's script.
pub(super) async fn new_events(
    State(app): State<App>,
    Query(query): Query<NewQuery>,
    headers: HeaderMap,
) -> Response {
    let shown = Listing::of(
        query.kind.as_deref(),
        query.user.as_deref(),
        query.muted.as_deref(),
    )
    .shown();
    match published(&app, &headers, &shown, query.after) {
        Ok(Some(reply)) => return reply,
        Ok(None) => {}
        Err(error) => return failure(&error),
    }
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) if who.landing() == "/" => who,
        Ok(Some(_) | None) => return signed_out(),
        Err(error) => return failure(&error),
    };
    match listed(&app, &who, shown, (query.after, None), PAGE).await {
        Ok(Some(mut found)) => {
            found.rows.reverse();
            json(&NewEvents {
                last: found.newest,
                rows: found.rows,
            })
        }
        Ok(None) => signed_out(),
        Err(error) => failure(&error),
    }
}

fn signed_out() -> Response {
    plain(StatusCode::UNAUTHORIZED, "Sign in to see the events.")
}

/// The new events as the views the helper publishes give them, for a session
/// in them; none when the helper has to reply.
fn published(
    app: &App,
    headers: &HeaderMap,
    shown: &Shown,
    after: u64,
) -> Result<Option<Response>, String> {
    let Some(views) = &app.views else {
        return Ok(None);
    };
    match poll_session(app, headers)? {
        Polled::Ask => return Ok(None),
        Polled::Refused => return Ok(Some(signed_out())),
        Polled::Admin { .. } => {}
    }
    let Some(published) = views.events_after(Some(after))? else {
        return Ok(None);
    };
    let mut last = after;
    let mut events = Vec::new();
    for json in published {
        let event: crate::views::PublishedEvent = serde_json::from_slice(&json)
            .map_err(|error| format!("a published event is not valid: {error}"))?;
        last = last.max(event.logged.number);
        if shown.lists(&event.logged.event.what, &event.muted) {
            events.push(event);
        }
    }
    let rows = events
        .split_off(events.len().saturating_sub(PAGE))
        .into_iter()
        .map(|event| {
            let places = Places::of(event.places);
            event_row(
                &event.logged,
                &places,
                &app.assets,
                &event.muted,
                &event.local,
            )
        })
        .collect();
    Ok(Some(json(&NewEvents { last, rows })))
}

fn json(events: &NewEvents) -> Response {
    match serde_json::to_string(events) {
        Ok(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(error) => failure(&format!("the events could not be written as JSON: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{self, got};
    use super::*;
    use crate::client::PendingReply;
    use crate::events::{Event, EventLog};

    /// 230 events: alex connected, and after each time sam's device sent a
    /// packet Suricata alerted on, of the muted signature 9 every tenth
    /// event and of signature 7 otherwise.
    fn events() -> EventLog {
        let mut log = EventLog::new(24);
        for number in 1..=230 {
            let what = match number % 2 {
                1 => What::Connected {
                    user: "alex".to_owned(),
                    group: None,
                    session: Some(number),
                    from: None,
                    vpn_ipv4: None,
                    vpn_ipv6: None,
                    client: None,
                    method: None,
                    device: None,
                },
                _even => What::IntrusionAlert {
                    sid: if number % 10 == 0 { 9 } else { 7 },
                    signature: "ET SCAN Nmap".to_owned(),
                    category: None,
                    priority: 3,
                    user: Some("sam".to_owned()),
                    from: "192.168.255.3".to_owned(),
                    from_port: None,
                    to: "203.0.113.5".to_owned(),
                    to_port: None,
                    protocol: "ICMP".to_owned(),
                    blocked: false,
                    acted: None,
                    times: if number == 228 { 12_345 } else { 1 },
                },
            };
            log.add(Event { time: number, what }, None);
        }
        log
    }

    /// The port of a panel with those events.
    async fn panel() -> u16 {
        let helper = Helper::new(move |request| -> PendingReply {
            let reply = match request {
                Call::Whoami { session } if session == "token" => testing::owner(),
                Call::ListEvents {
                    shown,
                    after,
                    before,
                    count,
                    ..
                } => {
                    let muted = BTreeSet::from([9]);
                    let log = events();
                    let (events, older) = log.page(after, before, count, |logged| {
                        shown.lists(&logged.event.what, &muted)
                    });
                    Reply::Events {
                        events,
                        older,
                        newest: log.newest(),
                        hours: 24,
                        places: Err("no database here".to_owned()),
                        muted,
                    }
                }
                _other => Reply::Denied,
            };
            Box::pin(async move { Ok(reply) })
        });
        testing::serve(router(testing::app(helper))).await
    }

    async fn page(port: u16, path: &str) -> String {
        let (status, _location, page) = got(port, path, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {page}");
        page
    }

    /// The numbers of the events the page lists, in its order.
    fn rows(page: &str) -> Vec<u64> {
        page.split("<li class=\"ev\" id=\"event:")
            .skip(1)
            .map(|row| row.split('"').next().unwrap().parse().unwrap())
            .collect()
    }

    fn even(numbers: std::ops::RangeInclusive<u64>) -> Vec<u64> {
        numbers
            .rev()
            .filter(|number| number.is_multiple_of(2) && !number.is_multiple_of(10))
            .collect()
    }

    #[test]
    fn the_page_lists_a_hundred_events_and_links_to_the_older_ones() {
        testing::run(async {
            let port = panel().await;
            let unmuted = |number: &u64| !number.is_multiple_of(10);
            let newest = page(port, "/events").await;
            let expected: Vec<u64> = (1..=230).rev().filter(unmuted).take(100).collect();
            assert_eq!(rows(&newest), expected);
            assert_eq!(expected.last(), Some(&119));
            for part in [
                "data-events=\"/api/events?after=\" data-after=\"230\" data-most=\"100\"",
                "data-events-older=\"/events?before=\"",
                "href=\"/events?before=119\"",
                "12,345 times",
                "data-mute-sid=\"7\"",
                "href=\"/events?muted=show\"",
            ] {
                assert!(newest.contains(part), "{part}");
            }
            assert!(!newest.contains("Newest events"));
            let older = page(port, "/events?before=119").await;
            let expected: Vec<u64> = (1..119).rev().filter(unmuted).take(100).collect();
            assert_eq!(rows(&older), expected);
            assert_eq!(expected.last(), Some(&8));
            assert!(older.contains("href=\"/events?before=8\""));
            assert!(older.contains("href=\"/events\" aria-label=\"Newest events\""));
            for live in ["data-events=", "data-events-older", "data-events-pager"] {
                assert!(!older.contains(live), "{live}");
            }
            let oldest = page(port, "/events?before=8").await;
            assert_eq!(rows(&oldest), [7, 6, 5, 4, 3, 2, 1]);
            assert!(!oldest.contains("Older events"));
            let past = page(port, "/events?before=1").await;
            assert!(past.contains("No older events."));
        });
    }

    #[test]
    fn a_kind_a_user_and_the_muted_alerts_stay_in_every_link() {
        testing::run(async {
            let port = panel().await;
            let alerts = page(port, "/events?kind=intrusion").await;
            assert_eq!(rows(&alerts), even(1..=230));
            assert!(alerts.contains("name=\"kind\" value=\"intrusion\""));
            let listed = page(
                port,
                "/events?kind=intrusion&user=sam&muted=show&before=200",
            )
            .await;
            assert_eq!(rows(&listed).len(), 99);
            for part in [
                "Events of sam",
                "href=\"/events?user=sam&#38;muted=show\">All</a>",
                "href=\"/events?kind=ban&#38;user=sam&#38;muted=show\">Bans</a>",
                "href=\"/events?kind=intrusion&#38;muted=show\" aria-label=\"Show every user\"",
                "href=\"/events?kind=intrusion&#38;user=sam\" aria-label=\"Hide muted alerts\"",
                "href=\"/events?kind=intrusion&#38;user=sam&#38;muted=show\" aria-label=\"Newest \
                 events\"",
                "name=\"user\" value=\"sam\"",
            ] {
                assert!(listed.contains(part), "{part}");
            }
            assert!(
                page(port, "/events?user=kim")
                    .await
                    .contains("No events yet.")
            );
            let typed = page(port, "/events?user=%3Cb%3E&kind=nothing").await;
            assert!(typed.contains("Events of &#60;b&#62;"), "{typed}");
            assert!(typed.contains("/api/events?user=%3Cb%3E&#38;after="));
        });
    }

    #[test]
    fn the_script_gets_the_newest_that_came_oldest_first() {
        testing::run(async {
            let port = panel().await;
            let came = async |query: &str| -> (u64, Vec<u64>) {
                let body = page(port, &format!("/api/events{query}")).await;
                let read: serde_json::Value = serde_json::from_str(&body).unwrap();
                let numbers = read["rows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|row| row["number"].as_u64().unwrap())
                    .collect();
                (read["last"].as_u64().unwrap(), numbers)
            };
            assert_eq!(came("?after=226").await, (230, vec![227, 228, 229]));
            assert_eq!(came("?after=230").await, (230, Vec::new()));
            let (last, numbers) = came("").await;
            assert_eq!((last, numbers.len()), (230, 100));
            assert_eq!((numbers[0], numbers[99]), (119, 229));
            assert_eq!(
                came("?after=219&kind=intrusion&user=sam&muted=show").await,
                (230, vec![220, 222, 224, 226, 228, 230])
            );
            assert_eq!(came("?after=219&kind=ban").await, (230, Vec::new()));
        });
    }
}
