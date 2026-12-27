//! The Bans page's Attack protection tab: whether the server is under attack
//! or locked down, what counts toward a lockdown, where each account signs in
//! from, and what the panel's other servers tell about attacks.

use super::*;
use crate::guard::{Action, Guess, Known, Rules, Tally, WINDOW};
use crate::location::Kind as AccountKind;
use crate::protocol::{AccountStanding, AttackView, ServerSignals};

/// The tab's address.
pub(super) const PAGE: &str = "/bans/attacks";

/// For how many seconds of recording the lockdown dialog tells that accounts
/// can be missing.
const SHORT_RECORD: u64 = 7 * 86_400;

/// The lockdown in force, as the tab shows it.
struct LockdownCard {
    since: Stamp,
    /// When it ends by itself; none while only an admin ends it.
    until: Option<Stamp>,
    /// Why it began, as a sentence.
    why: String,
    /// Why everyone can still connect to the VPN's port; none while the
    /// firewall lets only known networks in.
    open: Option<String>,
}

/// An account with what the server recorded of it, as the tab lists it.
struct AccountRow {
    /// The account's kind as the forms send it, and in words.
    kind: &'static str,
    kind_words: &'static str,
    name: String,
    /// The pill's class and words, and what stands below it.
    pill: (&'static str, &'static str),
    from: Option<String>,
    locked: bool,
    /// When the lock ends; none while it lasts until the password changes.
    until: Option<Stamp>,
    failed: u64,
    /// How many networks, providers and browsers are known, in words.
    known: String,
    /// The networks and providers, each with the last sign-in from there.
    places: Vec<(String, Stamp)>,
    browsers: u64,
    last: Option<Stamp>,
    /// Whether this admin may lift the lock and have the networks forgotten.
    can_change: bool,
}

/// Another server as the tab lists it.
struct ServerRow {
    name: String,
    pill: (&'static str, &'static str),
    /// Why no signals are exchanged with it, as a sentence.
    problem: Option<String>,
    failures: String,
    blocks: String,
    /// When its signals last came; none before the first.
    at: Option<Stamp>,
}

#[derive(Template)]
#[template(path = "attacks.html")]
struct AttacksPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    tabs: Vec<BansTabLink>,
    notice: Option<Notice>,
    csrf: String,
    /// Whether the protection is on; without it the tab says nothing else.
    on: bool,
    /// The pill beside the title: its class and its words.
    pill: (&'static str, &'static str),
    lockdown: Option<LockdownCard>,
    /// An attack under way without a lockdown: since when, and its numbers.
    attack: Option<(Stamp, String)>,
    /// Until when the server does not lock itself down, and why.
    waiting: Option<(Stamp, &'static str)>,
    /// Whether providers count as known and the database that tells a
    /// network's provider is missing.
    providers_missing: bool,
    /// The failed sign-ins that count now, against how many are enough, and
    /// the share of those in percent.
    count: String,
    share: u64,
    /// The period with the most failed sign-ins, and when it began.
    busiest: Option<(String, Stamp)>,
    /// What the settings say, a title and a sentence each.
    facts: Vec<(&'static str, String)>,
    owner: bool,
    /// Whether this admin may lock the server down and end that.
    can_operate: bool,
    /// The minutes the lockdown dialog offers.
    minutes: u64,
    /// For how long the server has recorded, while that is short.
    short_record: Option<String>,
    accounts: Vec<AccountRow>,
    /// How many accounts match, in words.
    summary: String,
    q: String,
    /// The pages before and after this one, if any.
    previous: Option<String>,
    next: Option<String>,
    servers: Vec<ServerRow>,
}

/// `number` of a thing in words, as "1 network" or "3 networks".
fn counted(number: u64, one: &str, more: &str) -> String {
    let word = if number == 1 { one } else { more };
    format!("{} {word}", units::count(number))
}

/// Whether the server records before it may lock itself down for the first
/// time. After that, it waits only once an admin ended a lockdown.
fn first_records(view: &AttackView) -> bool {
    match (view.since, view.locks_from) {
        (Some(since), Some(from)) => from <= since + view.rules.recording,
        (None, _) | (_, None) => false,
    }
}

/// The pill of the tab's first card.
fn state_pill(view: &AttackView) -> (&'static str, &'static str) {
    match view {
        AttackView { since: None, .. } => ("pill-mute", "Off"),
        AttackView {
            lockdown: Some(_), ..
        } => ("pill-bad", "Locked down"),
        AttackView {
            attack: Some(_), ..
        } => ("pill-bad", "Under attack"),
        view if first_records(view) => ("pill-info", "Recording"),
        _ => ("pill-ok", "No attack"),
    }
}

/// The failed sign-ins of the last minutes against how many are enough for an
/// attack.
fn count_words(tally: &Tally, enough: u64, rules: &Rules) -> String {
    let mut words = format!(
        "{} of {} in the last {}{}.",
        units::count(tally.failures),
        units::count(enough),
        units::span(WINDOW),
        tally.spread()
    );
    if enough < rules.failures {
        words.push_str(&format!(
            " Soon after a lockdown, {} are enough in place of {}.",
            units::count(enough),
            units::count(rules.failures)
        ));
    }
    words
}

/// What the settings say, a title and a sentence each.
fn facts(rules: &Rules) -> Vec<(&'static str, String)> {
    let lockdown = match (rules.action, rules.minutes, rules.double) {
        (Action::Lockdown, 0, _) => {
            "The server locks itself down until an admin ends that.".to_owned()
        }
        (Action::Lockdown, minutes, true) => format!(
            "The server locks itself down for {}, and twice as long each time the attack goes on \
             or comes back.",
            units::span(minutes * 60)
        ),
        (Action::Lockdown, minutes, false) => {
            format!(
                "The server locks itself down for {}.",
                units::span(minutes * 60)
            )
        }
        (Action::Alert | Action::Off, _, _) => "The admins get an alert.".to_owned(),
    };
    let places = match rules.known {
        Known::Providers => {
            "the networks it signed in from, the other networks of their internet providers,"
        }
        Known::Networks => "the networks it signed in from",
    };
    let (first, longest) = (rules.locks().first, rules.locks().after(u32::MAX));
    let lengths = match first < longest {
        true => format!(
            "at first for {} and at most for {}",
            units::span(first),
            units::span(longest)
        ),
        false => format!("for {}", units::span(first)),
    };
    let account = match rules.account_failures {
        0 => "Failed sign-ins from anywhere count toward the account's ordinary lock.".to_owned(),
        failures => format!(
            "{} from networks new to an account lock it for such networks, {lengths}.",
            counted(failures, "failed sign-in", "failed sign-ins")
        ),
    };
    vec![
        ("During an attack", lockdown),
        ("One account", account),
        (
            "Known to an account",
            format!(
                "For {} days: {places} and the browsers it signed in with. Trusted and private \
                 networks are always known.",
                rules.known_for / 86_400
            ),
        ),
    ]
}

/// The account `standing` describes, as an admin with those rights sees it.
fn account_row(standing: AccountStanding, owner: bool, can_operate: bool) -> AccountRow {
    let AccountStanding {
        kind,
        name,
        networks,
        providers,
        browsers,
        last,
        failed,
        until,
        guessed,
    } = standing;
    let known: Vec<String> = [
        (networks.len() as u64, "network", "networks"),
        (providers.len() as u64, "provider", "providers"),
        (browsers, "browser", "browsers"),
    ]
    .into_iter()
    .filter(|(number, _one, _more)| *number > 0)
    .map(|(number, one, more)| counted(number, one, more))
    .collect();
    let mut places: Vec<(String, u64)> = networks
        .into_iter()
        .chain(
            providers
                .into_iter()
                .map(|(number, at)| (format!("AS{number}"), at)),
        )
        .collect();
    places.sort_by(|(place, at), (other_place, other)| {
        other.cmp(at).then_with(|| place.cmp(other_place))
    });
    let lasts = guessed.as_ref().is_some_and(|guess| guess.lasts);
    let locked = lasts || until.is_some();
    AccountRow {
        kind: match kind {
            AccountKind::Vpn => "vpn",
            AccountKind::Admin => "admin",
        },
        kind_words: match kind {
            AccountKind::Vpn => "VPN user",
            AccountKind::Admin => "Admin",
        },
        name,
        pill: match (&guessed, locked) {
            (Some(_guess), _) => ("pill-bad", "Password guessed"),
            (None, true) => ("pill-warn", "Locked"),
            (None, false) => ("pill-ok", "OK"),
        },
        from: guessed.map(
            |Guess {
                 from, elsewhere, ..
             }| match elsewhere {
                true => format!("Seen on {from}"),
                false => format!("From {from}"),
            },
        ),
        until: match lasts {
            true => None,
            false => until.map(stamp),
        },
        locked,
        failed,
        known: match known.is_empty() {
            true => "Nothing yet".to_owned(),
            false => known.join(", "),
        },
        last: last.map(stamp),
        places: places
            .into_iter()
            .map(|(place, at)| (place, stamp(at)))
            .collect(),
        browsers,
        can_change: match kind {
            AccountKind::Vpn => can_operate,
            AccountKind::Admin => can_operate && owner,
        },
    }
}

fn server_row(server: ServerSignals) -> ServerRow {
    ServerRow {
        name: server.name,
        pill: match (&server.problem, server.silent, server.locked_down) {
            (Some(_why), _, _) => ("pill-warn", "No exchange"),
            (None, true, _) => ("pill-mute", "Silent"),
            (None, false, true) => ("pill-bad", "Locked down"),
            (None, false, false) => ("pill-ok", "OK"),
        },
        problem: server.problem.as_deref().map(sentence),
        failures: units::count(server.failures),
        blocks: units::count(server.blocks),
        at: server.at.map(stamp),
    }
}

/// The address of the page `number`, counted from 1, of the accounts whose
/// names contain `q`.
fn page_href(q: &str, number: u64) -> String {
    match q.is_empty() {
        true => format!("{PAGE}?page={number}"),
        false => format!("{PAGE}?q={}&page={number}", crate::totp::percent_encode(q)),
    }
}

/// The tab with `notice`, and the page `number`, counted from 1, of the
/// accounts whose names contain `q`.
async fn view(app: &App, who: &Who, notice: Option<Notice>, q: &str, number: u64) -> Response {
    let q = q.trim();
    let reply = app
        .helper
        .call(Call::AttackProtection {
            session: who.session.clone(),
            search: q.to_owned(),
            page: number.saturating_sub(1),
        })
        .await;
    let view = match reply {
        Ok(Reply::AttackProtection { view }) => *view,
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a request for the attack protection with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let owner = matches!(who.role, Role::Owner);
    let can_operate = !matches!(who.role, Role::Viewer) && who.accepts_changes();
    let why = match first_records(&view) {
        true => "The server first records where its accounts sign in from.",
        false => "An admin ended a lockdown.",
    };
    let waiting = match (&view.lockdown, view.locks_from) {
        (None, Some(from)) => Some((stamp(from), why)),
        (Some(_), _) | (None, None) => None,
    };
    html(&AttacksPage {
        title: "Attack protection - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/bans"),
        tabs: BansTab::links(BansTab::Attacks),
        notice,
        csrf: who.csrf.clone(),
        on: view.since.is_some(),
        pill: state_pill(&view),
        attack: match (&view.lockdown, &view.attack) {
            (None, Some(attack)) => Some((stamp(attack.since), capitalized(&attack.tally.words()))),
            _ => None,
        },
        lockdown: view.lockdown.map(|lockdown| LockdownCard {
            since: stamp(lockdown.since),
            until: lockdown.until.map(stamp),
            why: sentence(&lockdown.why),
            open: view.open_firewall.as_deref().map(sentence),
        }),
        waiting,
        providers_missing: view.rules.known == Known::Providers && !view.providers,
        count: count_words(&view.tally, view.enough, &view.rules),
        share: (view.tally.failures * 100 / view.enough.max(1)).min(100),
        busiest: view.busiest.map(|(start, failures)| {
            (
                counted(failures, "failed sign-in", "failed sign-ins"),
                stamp(start),
            )
        }),
        facts: facts(&view.rules),
        owner,
        can_operate,
        minutes: view.rules.minutes,
        short_record: view
            .since
            .map(|since| now.saturating_sub(since))
            .filter(|recorded| *recorded < SHORT_RECORD)
            .map(units::span),
        summary: counted(view.matching, "account", "accounts"),
        accounts: view
            .accounts
            .into_iter()
            .map(|standing| account_row(standing, owner, can_operate))
            .collect(),
        q: q.to_owned(),
        previous: (view.page > 0).then(|| page_href(q, view.page)),
        next: (view.page + 1 < view.pages).then(|| page_href(q, view.page + 2)),
        servers: view.servers.into_iter().map(server_row).collect(),
    })
}

/// What the tab was opened with.
#[derive(Deserialize)]
pub(super) struct AttacksQuery {
    done: Option<String>,
    #[serde(default)]
    q: String,
    page: Option<u64>,
}

/// The notice for the change `done` names; none for any other text.
fn done_notice(done: &str) -> Option<Notice> {
    let text = match done {
        "locked" => "Locked the server down.",
        "ended" => "Ended the lockdown. The server does not lock itself down for 1 hour.",
        "lifted" => "Lifted the account's lock.",
        "forgotten" => "Forgot the account's networks and browsers.",
        _ => return None,
    };
    Some(Notice::done(text))
}

pub(super) async fn show(
    State(app): State<App>,
    Query(query): Query<AttacksQuery>,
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
    let notice = query.done.as_deref().and_then(done_notice);
    view(&app, &who, notice, &query.q, query.page.unwrap_or(1)).await
}

/// The response to a change the helper replied `reply` to: the tab with the
/// notice `done` names, or with the refusal.
async fn finished(app: &App, who: &Who, reply: Result<Reply, String>, done: &str) -> Response {
    match reply {
        Ok(Reply::Done) => see_other_to(&format!("{PAGE}?done={done}")),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            view(app, who, Some(Notice::refused(sentence(&message))), "", 1).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change of the attack protection with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct LockdownForm {
    csrf: String,
    minutes: String,
}

/// Locks the server down.
pub(super) async fn lock_down(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<LockdownForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let minutes = match form.minutes.trim().parse::<u64>() {
        Ok(minutes) => minutes,
        Err(error) => {
            let refusal = format!("'{}' is not a number of minutes: {error}", form.minutes);
            return view(&app, &who, Some(Notice::refused(sentence(&refusal))), "", 1).await;
        }
    };
    let reply = app
        .helper
        .call(Call::LockDown {
            session: who.session.clone(),
            csrf: form.csrf,
            minutes,
        })
        .await;
    finished(&app, &who, reply, "locked").await
}

/// A form that sends nothing but its token.
#[derive(Deserialize)]
pub(super) struct TokenForm {
    csrf: String,
}

/// Ends the lockdown.
pub(super) async fn end_lockdown(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::EndLockdown {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    finished(&app, &who, reply, "ended").await
}

/// A form for one account.
#[derive(Deserialize)]
pub(super) struct AccountForm {
    csrf: String,
    kind: AccountKind,
    name: String,
}

/// Lifts the lock that failed sign-ins put on an account.
pub(super) async fn lift(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<AccountForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::LiftAccountLock {
            session: who.session.clone(),
            csrf: form.csrf,
            kind: form.kind,
            name: form.name,
        })
        .await;
    finished(&app, &who, reply, "lifted").await
}

/// Forgets the networks and browsers an account signed in from.
pub(super) async fn forget(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<AccountForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::ForgetNetworks {
            session: who.session.clone(),
            csrf: form.csrf,
            kind: form.kind,
            name: form.name,
        })
        .await;
    finished(&app, &who, reply, "forgotten").await
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::super::testing::{self, all, body_of, got, request, send};
    use super::*;
    use crate::client::PendingReply;
    use crate::guard::{Attack, By, Lockdown};
    use crate::identities::PasswordForm;

    const FORM: &str = "application/x-www-form-urlencoded";

    /// When the test server was last looked at.
    const THEN: u64 = 1_800_000_000;

    const DAY: u64 = 86_400;

    fn standing(kind: AccountKind, name: &str) -> AccountStanding {
        AccountStanding {
            kind,
            name: name.to_owned(),
            networks: BTreeMap::from([
                ("203.0.113.0/24".to_owned(), THEN - 60),
                ("2001:db8:7::/48".to_owned(), THEN - 3 * DAY),
            ]),
            providers: BTreeMap::from([(64500, THEN - 60)]),
            browsers: 3,
            last: Some(THEN - 60),
            failed: 4,
            until: None,
            guessed: None,
        }
    }

    /// What the helper tells of a server that has recorded for long, with the
    /// VPN user sam and the admin kim, changed as `edit` does.
    fn told(edit: impl FnOnce(&mut AttackView)) -> AttackView {
        let mut view = AttackView {
            rules: Rules::unset(900),
            since: Some(THEN - 90 * DAY),
            locks_from: None,
            attack: None,
            lockdown: None,
            tally: Tally {
                failures: 12,
                names: 9,
                networks: 7,
                elsewhere: BTreeMap::from([("vpn2".to_owned(), 3)]),
            },
            enough: 50,
            busiest: Some((THEN - 2 * DAY, 1310)),
            open_firewall: None,
            providers: true,
            accounts: vec![
                standing(AccountKind::Vpn, "sam"),
                standing(AccountKind::Admin, "kim"),
            ],
            matching: 2,
            page: 0,
            pages: 1,
            servers: Vec::new(),
        };
        edit(&mut view);
        view
    }

    /// The port of a panel for an admin with `role`, whose helper gives `view`
    /// and refuses to lift riley's lock, and what the helper is asked for.
    async fn panel(role: Role, view: AttackView) -> (u16, mpsc::Receiver<Call>) {
        let (sender, asked) = mpsc::channel();
        let helper = Helper::new(move |request| -> PendingReply {
            let reply = match &request {
                Call::Whoami { session } if session == "token" => testing::admin(role),
                Call::AttackProtection { .. } => Reply::AttackProtection {
                    view: Box::new(view.clone()),
                },
                Call::LiftAccountLock { name, .. } if name == "riley" => Reply::Invalid {
                    message: "the account <b>riley</b> is not locked".to_owned(),
                },
                Call::LockDown { .. }
                | Call::EndLockdown { .. }
                | Call::LiftAccountLock { .. }
                | Call::ForgetNetworks { .. } => Reply::Done,
                _other => Reply::Denied,
            };
            sender.send(request).unwrap();
            Box::pin(async move { Ok(reply) })
        });
        (testing::serve(router(testing::app(helper))).await, asked)
    }

    /// The tab an admin with `role` sees of `view`.
    async fn tab(role: Role, view: AttackView) -> String {
        let (port, _asked) = panel(role, view).await;
        let (status, _location, body) = got(port, PAGE, None).await;
        assert_eq!(status, StatusCode::OK);
        body
    }

    fn has_all(body: &str, texts: &[&str]) {
        for text in texts {
            assert!(body.contains(text), "{text}\n{body}");
        }
    }

    fn has_none(body: &str, texts: &[&str]) {
        for text in texts {
            assert!(!body.contains(text), "{text}\n{body}");
        }
    }

    #[test]
    fn a_quiet_server_shows_what_it_counts_and_what_it_knows() {
        testing::run(async {
            let servers = [
                ("<b>vpn2</b>", None, false, true),
                ("vpn3", None, true, false),
                ("vpn4", Some("its token has the viewer role"), false, false),
                ("vpn5", None, false, false),
            ];
            let view = told(|view| {
                view.accounts[0].until = Some(THEN + 600);
                view.accounts[1].guessed = Some(Guess {
                    at: THEN,
                    from: "45.9.7.31".to_owned(),
                    elsewhere: false,
                    lasts: true,
                });
                view.servers = servers
                    .map(|(name, problem, silent, locked_down)| ServerSignals {
                        name: name.to_owned(),
                        at: Some(THEN),
                        silent,
                        problem: problem.map(str::to_owned),
                        failures: 3,
                        locked_down,
                        blocks: 2,
                    })
                    .to_vec();
            });
            let body = tab(Role::Owner, view.clone()).await;
            has_all(
                &body,
                &[
                    "No attack",
                    "12 of 50 in the last 10 min (9 with 9 names from 7 networks, 3 on vpn2).",
                    "1,310 failed sign-ins, from",
                    "The server locks itself down for 15 min, and twice as long",
                    "2 accounts",
                    "2 networks, 1 provider, 3 browsers",
                    "2001:db8:7::/48",
                    "AS64500",
                    "Known networks only, until <time",
                    "Lift the lock of sam",
                    "Password guessed",
                    "From 45.9.7.31",
                    "until its password changes",
                    "Lift the lock of kim",
                    "Its token has the viewer role.",
                    "No exchange",
                    "Silent",
                    "Locked down",
                    "Attack protection settings",
                    "id=\"lockdown-dialog\"",
                ],
            );
            has_none(&body, &["<b>vpn2</b>", "Locked down since", "Recording"]);

            let body = tab(Role::Operator, view.clone()).await;
            has_all(&body, &["Lift the lock of sam", "id=\"lockdown-dialog\""]);
            has_none(
                &body,
                &["Lift the lock of kim", "Attack protection settings"],
            );
            let body = tab(Role::Viewer, view).await;
            has_all(&body, &["What is known to sam"]);
            has_none(
                &body,
                &["Lift the lock", "Forget all", "id=\"lockdown-dialog\""],
            );
        });
    }

    #[test]
    fn a_lockdown_an_attack_and_the_first_week_are_told() {
        testing::run(async {
            let lockdown = |until| Lockdown {
                since: THEN,
                until,
                length: 900,
                by: By::Itself,
                why: "57 failed sign-ins within 10 minutes".to_owned(),
            };
            let body = tab(
                Role::Operator,
                told(|view| {
                    view.lockdown = Some(lockdown(Some(THEN + 900)));
                    view.open_firewall = Some("Certificates open the VPN".to_owned());
                }),
            )
            .await;
            has_all(
                &body,
                &[
                    "Locked down since",
                    "57 failed sign-ins within 10 minutes.",
                    "The firewall lets everyone connect to the VPN. Certificates open the VPN.",
                    "End the lockdown",
                ],
            );
            has_none(&body, &["an admin ends it. 57"]);
            let body = tab(
                Role::Viewer,
                told(|view| view.lockdown = Some(lockdown(None))),
            )
            .await;
            has_all(&body, &["until an admin ends it. 57 failed sign-ins"]);
            has_none(&body, &["End the lockdown", "The firewall lets everyone"]);

            let attacked = |view: &mut AttackView| {
                view.attack = Some(Attack {
                    since: THEN,
                    last: THEN,
                    tally: view.tally.clone(),
                });
            };
            let body = tab(Role::Viewer, told(attacked)).await;
            has_all(
                &body,
                &["Under attack since", "12 failed sign-ins within 10 minutes"],
            );
            let first_week = |view: &mut AttackView| {
                view.since = Some(THEN - DAY);
                view.rules.recording = 20 * DAY;
                view.locks_from = Some(THEN + 19 * DAY);
                view.providers = false;
            };
            let body = tab(Role::Viewer, told(first_week)).await;
            has_all(
                &body,
                &[
                    "Recording",
                    "The server first records where its accounts sign in from. Until ",
                    ", an attack only sends an alert.",
                    "No internet providers are known",
                ],
            );
            let ended = |view: &mut AttackView| view.locks_from = Some(THEN + 3600);
            let body = tab(Role::Viewer, told(ended)).await;
            has_all(
                &body,
                &[
                    "No attack",
                    "An admin ended a lockdown. Until ",
                    ", an attack only sends",
                ],
            );
            has_none(&body, &["Recording", "The server first records"]);
            let body = tab(
                Role::Viewer,
                told(|view| {
                    ended(view);
                    view.lockdown = Some(lockdown(None));
                }),
            )
            .await;
            has_none(&body, &["An admin ended a lockdown"]);
        });
    }

    #[test]
    fn while_it_is_off_the_tab_says_nothing_else() {
        testing::run(async {
            let body = tab(
                Role::Owner,
                told(|view| {
                    view.since = None;
                    view.accounts.clear();
                }),
            )
            .await;
            has_all(&body, &["Off. Nothing is counted or recorded here."]);
            has_none(&body, &["id=\"lockdown-dialog\"", "attack-accounts-title"]);
        });
    }

    #[test]
    fn the_accounts_are_searched_and_come_in_pages() {
        testing::run(async {
            let (port, asked) = panel(
                Role::Viewer,
                told(|view| {
                    view.page = 2;
                    view.pages = 4;
                    view.matching = 310;
                }),
            )
            .await;
            let path = format!("{PAGE}?q=a%26b+&page=3");
            let (status, _location, body) = got(port, &path, None).await;
            assert_eq!(status, StatusCode::OK);
            let wanted = asked.try_iter().find_map(|call| match call {
                Call::AttackProtection { search, page, .. } => Some((search, page)),
                _other => None,
            });
            assert_eq!(wanted, Some(("a&b".to_owned(), 2)));
            has_all(
                &body,
                &[
                    "310 accounts",
                    "q=a%26b&#38;page=2",
                    "q=a%26b&#38;page=4",
                    "Previous accounts",
                    "Next accounts",
                ],
            );
            let (port, _asked) = panel(
                Role::Viewer,
                told(|view| {
                    view.accounts.clear();
                    view.matching = 0;
                }),
            )
            .await;
            let (_status, _location, body) = got(port, &format!("{PAGE}?q=%3Ci%3E"), None).await;
            has_all(&body, &["No account's name contains"]);
            has_none(&body, &["<i>"]);
        });
    }

    #[test]
    fn what_the_forms_send_goes_to_the_helper() {
        testing::run(async {
            let (port, asked) = panel(Role::Owner, told(|_view| {})).await;
            for (path, form, done) in [
                ("/bans/attacks/lockdown", "minutes=+30+", "locked"),
                ("/bans/attacks/lockdown/end", "", "ended"),
                ("/bans/attacks/lift", "kind=vpn&name=sam", "lifted"),
                ("/bans/attacks/forget", "kind=admin&name=kim", "forgotten"),
            ] {
                let form = format!("csrf=form-token&{form}");
                let (status, location, _body) = got(port, path, Some((FORM, form))).await;
                assert_eq!(status, StatusCode::SEE_OTHER, "{path}");
                assert_eq!(location, [format!("{PAGE}?done={done}")]);
                let (_status, _location, body) =
                    got(port, &format!("{PAGE}?done={done}"), None).await;
                assert!(body.contains("role=\"status\""), "{done}");
            }
            let mut sent: Vec<String> = Vec::new();
            for call in asked.try_iter() {
                match call {
                    Call::LockDown { csrf, minutes, .. } => {
                        sent.push(format!("{csrf} locks for {minutes}"));
                    }
                    Call::EndLockdown { csrf, .. } => sent.push(format!("{csrf} ends")),
                    Call::LiftAccountLock { kind, name, .. } => {
                        sent.push(format!("lifts {kind:?} {name}"));
                    }
                    Call::ForgetNetworks { kind, name, .. } => {
                        sent.push(format!("forgets {kind:?} {name}"));
                    }
                    _other => {}
                }
            }
            assert_eq!(
                sent,
                [
                    "form-token locks for 30",
                    "form-token ends",
                    "lifts Vpn sam",
                    "forgets Admin kim",
                ]
            );

            for (path, form, refusal) in [
                (
                    "/bans/attacks/lockdown",
                    "minutes=soon",
                    "is not a number of minutes",
                ),
                (
                    "/bans/attacks/lift",
                    "kind=vpn&name=riley",
                    "The account &#60;b&#62;riley&#60;/b&#62; is not locked.",
                ),
            ] {
                let form = format!("csrf=form-token&{form}");
                let (status, _location, body) = got(port, path, Some((FORM, form))).await;
                assert_eq!(status, StatusCode::OK, "{path}");
                has_all(&body, &[refusal]);
            }
            assert!(
                !asked
                    .try_iter()
                    .any(|call| matches!(call, Call::LockDown { .. }))
            );
        });
    }

    /// What a site's sign-in form is replied to when `password` is typed in a
    /// browser with the cookies `cookies`: the status, the cookies it sets
    /// and the page.
    async fn sign_in(
        port: u16,
        cookies: &str,
        password: &str,
    ) -> (StatusCode, Vec<String>, String) {
        let origin = format!("http://localhost:{port}");
        let pairs = [
            ("origin", origin.as_str()),
            ("cookie", cookies),
            ("content-type", FORM),
        ];
        let body = format!("name=alex&password={password}");
        let response = send(port, request(port, "POST", "/login", &pairs, body.leak())).await;
        let set = all(response.headers(), "set-cookie");
        (response.status(), set, body_of(response).await)
    }

    /// The reply of the panel's helper, and of the portal's, to a sign-in with
    /// `password`.
    fn admin_reply(password: &str) -> Reply {
        match password {
            "right" => Reply::SignedIn {
                session: "new-session".to_owned(),
                csrf: "form-token".to_owned(),
                admin: "alex".to_owned(),
                role: Role::Owner,
                scope: Scope::Full,
                must_change_password: false,
                expires: u64::MAX,
            },
            _wrong => Reply::Paused,
        }
    }

    fn user_reply(password: &str) -> PortalResponse {
        match password {
            "right" => PortalResponse::SignedIn {
                session: "new-session".to_owned(),
                csrf: "form-token".to_owned(),
                user: "alex".to_owned(),
                scope: PortalScope::Full,
                expires: u64::MAX,
                created: false,
            },
            _wrong => PortalResponse::Paused,
        }
    }

    #[test]
    fn a_sign_in_makes_the_browser_a_known_one() {
        testing::run(async {
            let (sender, asked) = mpsc::channel();
            let helper = Helper::new(move |request| -> PendingReply {
                let kept = |session: &str, browser: Option<String>| {
                    sender.send((session.to_owned(), browser.clone())).unwrap();
                    browser.is_none().then(|| "a-new-token".to_owned())
                };
                let reply = match request {
                    Call::Login {
                        password, browser, ..
                    } => {
                        kept("login", browser);
                        admin_reply(&password)
                    }
                    Call::RememberBrowser { session, browser } => Reply::Browser {
                        cookie: kept(&session, browser),
                        lifetime: 30 * DAY,
                    },
                    Call::SignInProviders => Reply::SignInProviders {
                        providers: Vec::new(),
                        directories: Vec::new(),
                        password_form: PasswordForm::Everyone,
                    },
                    Call::Portal { request } => Reply::Portal {
                        response: match request {
                            PortalRequest::Login {
                                password, browser, ..
                            } => {
                                kept("portal login", browser);
                                user_reply(&password)
                            }
                            PortalRequest::RememberBrowser { session, browser } => {
                                PortalResponse::Browser {
                                    cookie: kept(&session, browser),
                                    lifetime: 30 * DAY,
                                }
                            }
                            PortalRequest::SignInProviders => PortalResponse::SignInProviders {
                                providers: Vec::new(),
                                directories: Vec::new(),
                                password_form: true,
                            },
                            _other => PortalResponse::Denied,
                        },
                    },
                    _other => Reply::Denied,
                };
                Box::pin(async move { Ok(reply) })
            });
            let app = testing::app(helper);
            for (router, login, name) in [
                (router(app.clone()), "login", BROWSER_COOKIE),
                (portal_router(app), "portal login", PORTAL_BROWSER_COOKIE),
            ] {
                let port = testing::serve(router).await;
                let (status, set, _page) = sign_in(port, "", "right").await;
                assert_eq!(status, StatusCode::SEE_OTHER, "{login}");
                let given = format!(
                    "{name}=a-new-token; Path=/; Secure; HttpOnly; SameSite=Lax; \
                     Max-Age=2592000"
                );
                assert!(set.contains(&given), "{set:?}");

                let earlier = format!("{name}=earlier");
                let (_status, set, _page) = sign_in(port, &earlier, "right").await;
                assert!(set.iter().all(|line| !line.starts_with(name)), "{set:?}");

                let (status, set, page) = sign_in(port, &earlier, "wrong").await;
                assert_eq!(status, StatusCode::OK, "{login}");
                assert_eq!(set, Vec::<String>::new());
                has_all(&page, &["Password sign-ins from new networks are paused"]);

                let had = Some("earlier".to_owned());
                let told: Vec<(String, Option<String>)> = asked.try_iter().collect();
                assert_eq!(
                    told,
                    [
                        (login.to_owned(), None),
                        ("new-session".to_owned(), None),
                        (login.to_owned(), had.clone()),
                        ("new-session".to_owned(), had.clone()),
                        (login.to_owned(), had),
                    ]
                );
            }
        });
    }
}
