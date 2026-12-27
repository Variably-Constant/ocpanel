//! The firewall rules of every server, one server at a time: an admin turns
//! its rules on and off, removes them, copies one to other servers, and adds
//! a rule to several servers at once. Each change is applied there at once.

use data_encoding::HEXLOWER;

use super::firewall_page::{ADDRESS_KINDS, RULE_FIELDS, RuleDialog, SERVICE_KINDS, rule_form};
use super::form_fields::Fields;
use super::servers_page::{
    Head, Instead, Spot, change_all, chosen, enter, left_out, load, read_one, spots,
};
use super::*;
use crate::policy::{Action, Rule};
use crate::protocol::{RuleForm, ServersView};
use crate::serverapi::{Change, Found, Part, RemoteFirewall};
use crate::servers::HERE;

/// Where the page is.
pub(super) const PAGE: &str = "/servers/firewall";

/// A server whose rules the page can show.
struct ServerLink {
    name: String,
    href: String,
    current: bool,
}

/// A rule of the server shown.
struct RuleLine {
    id: u64,
    /// Its mark, which the form that copies it sends back, or why it cannot
    /// be copied.
    copy: Result<String, String>,
    /// Its place in the policy, from 1.
    order: usize,
    allow: bool,
    /// The traffic it matches, and the whole rule as a sentence.
    text: String,
    sentence: String,
    remark: String,
    log: bool,
    on: bool,
}

#[derive(Template)]
#[template(path = "servers_firewall.html")]
struct AllRulesPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    head: Head,
    csrf: String,
    servers: Vec<ServerLink>,
    /// The server shown, and where its own Firewall page is.
    shown: u32,
    shown_name: String,
    shown_href: String,
    /// Whether its rules were read.
    read: bool,
    rules: Vec<RuleLine>,
    /// For each rule this version cannot read, why.
    unread: Vec<String>,
    /// The changes that wait in its draft.
    pending: Vec<String>,
    /// Whether the admin can add and copy rules, and change those shown.
    can_operate: bool,
    can_change: bool,
    /// The dialog that adds a rule, and the servers it offers: the one shown
    /// is ticked.
    adding: RuleDialog,
    spots: Vec<Spot>,
    /// The servers a rule shown can be copied to.
    others: Vec<Spot>,
    address_kinds: &'static [(&'static str, &'static str)],
    service_kinds: &'static [(&'static str, &'static str)],
}

/// The mark of the rule that a copy of `rule` would be. A server that has
/// another rule under the number by the time of the copy, or gives out
/// another one then, does not get that one onto the other servers. A rule
/// longer than one that can be typed on this page has no mark.
fn mark(rule: &RuleForm) -> Result<String, String> {
    let text = serde_json::to_string(rule).map_err(|error| error.to_string())?;
    match text.len() <= MAX_FORM {
        true => Ok(HEXLOWER.encode(&crate::secret::digest(&text))),
        false => Err("it is too long".to_owned()),
    }
}

fn rule_line(index: usize, rule: &Rule) -> RuleLine {
    RuleLine {
        id: rule.id,
        copy: mark(&form_of(rule)),
        order: index + 1,
        allow: matches!(rule.action, Action::Allow),
        text: capitalized(&format!("from {}", rule.traffic())),
        sentence: capitalized(&rule.describe()),
        remark: rule.remark.clone(),
        log: rule.log,
        on: rule.enabled,
    }
}

/// The page with the rules of server `shown`, or of this server when there
/// is no such server.
async fn rules_view(
    app: &App,
    who: &Who,
    view: &ServersView,
    shown: u32,
    notices: Vec<Notice>,
) -> Result<Response, Instead> {
    let spots = spots(view);
    let shown = match spots.iter().any(|spot| spot.id == shown) {
        true => shown,
        false => HERE,
    };
    let (current, others): (Vec<Spot>, Vec<Spot>) =
        spots.iter().cloned().partition(|spot| spot.id == shown);
    let mut lines = Vec::new();
    let mut read = false;
    let mut firewall = RemoteFirewall::default();
    let mut shown_name = String::new();
    let mut can_change = false;
    for spot in &current {
        shown_name = spot.name.clone();
        can_change = spot.fixed.is_none();
        match read_one(app, who, spot, Part::Firewall).await? {
            Ok(Found::Firewall(found)) => {
                firewall = found;
                read = true;
            }
            Ok(_) => lines.push(left_out(spot, "it sent another part than requested")),
            Err(why) => lines.push(left_out(spot, &why)),
        }
    }
    let can_operate = !matches!(who.role, Role::Viewer);
    let summary = match (read, firewall.rules.len()) {
        (false, _) => format!("The rules of {shown_name} cannot be read"),
        (true, 1) => format!("1 rule on {shown_name}"),
        (true, count) => format!("{count} rules on {shown_name}"),
    };
    let address = view
        .servers
        .iter()
        .find(|server| server.id == shown)
        .map(|server| server.address.as_str());
    let mut head = Head::new(PAGE, "Firewall rules of every server", summary);
    head.notices = notices;
    head.left_out = lines;
    Ok(html(&AllRulesPage {
        title: "Firewall rules of every server - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, servers_page::PAGE),
        head,
        csrf: who.csrf.clone(),
        servers: spots
            .iter()
            .map(|spot| ServerLink {
                name: spot.name.clone(),
                href: format!("{PAGE}?server={}", spot.id),
                current: spot.id == shown,
            })
            .collect(),
        shown,
        shown_name,
        shown_href: match address {
            Some(address) => format!("{address}/firewall"),
            None => "/firewall".to_owned(),
        },
        read,
        rules: firewall
            .rules
            .iter()
            .enumerate()
            .map(|(index, rule)| rule_line(index, rule))
            .collect(),
        unread: firewall.unread,
        can_operate,
        can_change: can_operate && can_change && firewall.pending.is_empty(),
        pending: firewall.pending,
        adding: RuleDialog::new_rule("/servers/add-rule", "Add and apply"),
        spots: spots
            .iter()
            .map(|spot| match spot.id == shown {
                true => spot.ticked(),
                false => spot.clone(),
            })
            .collect(),
        others,
        address_kinds: &ADDRESS_KINDS,
        service_kinds: &SERVICE_KINDS,
    }))
}

#[derive(Deserialize)]
pub(super) struct RulesQuery {
    #[serde(default)]
    server: u32,
    done: Option<String>,
}

/// The rules of the server the address names, for every admin.
pub(super) async fn page(
    State(app): State<App>,
    Query(query): Query<RulesQuery>,
    headers: HeaderMap,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let view = load(&app, &who).await?;
    let done = match query.done.as_deref() {
        Some("added") => Some("Added the rule and applied it on every server you chose."),
        Some("copied") => Some("Copied the rule and applied it on every server you chose."),
        Some("on") => Some("Turned the rule on."),
        Some("off") => Some("Turned the rule off."),
        Some("removed") => Some("Removed the rule."),
        Some(_) | None => None,
    };
    let notices = done.map(Notice::done).into_iter().collect();
    rules_view(&app, &who, &view, query.server, notices).await
}

/// What a form on the page asks for: the servers and the change, or why it
/// cannot be made.
type Wanted = Result<(Vec<Spot>, Change), String>;

/// Makes the change a form with the CSRF token `csrf` wants, then shows the
/// rules of server `shown` with `done`, or with what was refused.
async fn make(
    app: &App,
    who: &Who,
    view: &ServersView,
    shown: u32,
    csrf: &str,
    wanted: Wanted,
    done: &str,
) -> Result<Response, Instead> {
    let notices = match wanted {
        Ok((chosen, change)) => {
            let results = change_all(app, who, csrf, &chosen, &change).await?;
            if results.refused.is_empty() {
                return Ok(see_other_to(&format!("{PAGE}?server={shown}&done={done}")));
            }
            results.notices(&change)
        }
        Err(message) => vec![Notice::refused(sentence(&message))],
    };
    rules_view(app, who, view, shown, notices).await
}

/// A number a form's field gives.
fn number<T: std::str::FromStr<Err = std::num::ParseIntError>>(
    fields: &Fields,
    name: &str,
) -> Result<T, String> {
    let value = fields.one(name);
    value
        .parse()
        .map_err(|error| format!("'{value}' is not a number: {error}"))
}

/// Whether a form puts a rule first; it puts one last otherwise.
fn at_top(fields: &Fields) -> Result<bool, String> {
    match fields.one("place") {
        "top" => Ok(true),
        "end" => Ok(false),
        other => Err(format!("'{other}' is not first or last")),
    }
}

/// Adds a rule to the servers chosen and applies it.
pub(super) async fn add(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let fields = Fields(pairs);
    let known: Vec<&str> = RULE_FIELDS.into_iter().chain(["server", "shown"]).collect();
    let shown = fields
        .only(&known)
        .and_then(|()| number(&fields, "shown"))
        .map_err(|message| Instead::of(bad_request(&message)))?;
    let view = load(&app, &who).await?;
    let wanted = chosen(&spots(&view), &fields).and_then(|chosen| {
        let change = Change::AddRule {
            rule: Box::new(rule_form(&fields)?),
            top: at_top(&fields)?,
        };
        Ok((chosen, change))
    });
    let csrf = fields.one("csrf");
    make(&app, &who, &view, shown, csrf, wanted, "added").await
}

/// Turns a rule on or off, or removes it, and applies that.
pub(super) async fn change(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let fields = Fields(pairs);
    let read = fields
        .only(&["csrf", "server", "id", "change"])
        .and_then(|()| {
            let id = number(&fields, "id")?;
            let (change, done) = match fields.one("change") {
                "on" => (Change::SetRuleOn { id, on: true }, "on"),
                "off" => (Change::SetRuleOn { id, on: false }, "off"),
                "remove" => (Change::RemoveRule { id }, "removed"),
                other => return Err(format!("'{other}' is not a change to a rule")),
            };
            Ok((number(&fields, "server")?, change, done))
        });
    let (shown, change, done) = read.map_err(|message| Instead::of(bad_request(&message)))?;
    let view = load(&app, &who).await?;
    let wanted = chosen(&spots(&view), &fields).map(|chosen| (chosen, change));
    let csrf = fields.one("csrf");
    make(&app, &who, &view, shown, csrf, wanted, done).await
}

/// `rule` as a form that adds it elsewhere.
fn form_of(rule: &Rule) -> RuleForm {
    RuleForm {
        action: rule.action,
        from: rule.from.clone(),
        to: rule.to.clone(),
        service: rule.service.clone(),
        log: rule.log,
        schedule: rule.schedule.clone(),
        last_day: rule.last_day.clone(),
        remark: rule.remark.clone(),
    }
}

/// Copies a rule of one server to the servers chosen and applies it there.
pub(super) async fn copy(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let fields = Fields(pairs);
    let read = fields
        .only(&["csrf", "shown", "id", "seen", "place", "server"])
        .and_then(|()| {
            let shown: u32 = number(&fields, "shown")?;
            let id: u64 = number(&fields, "id")?;
            Ok((shown, id, at_top(&fields)?))
        });
    let (shown, id, top) = read.map_err(|message| Instead::of(bad_request(&message)))?;
    let view = load(&app, &who).await?;
    let spots = spots(&view);
    let found = match spots.iter().find(|spot| spot.id == shown) {
        Some(spot) => read_one(&app, &who, spot, Part::Firewall).await?,
        None => Err("the server with the rule is gone, or you may not use it".to_owned()),
    };
    let wanted = found.and_then(|found| {
        let rule = match &found {
            Found::Firewall(firewall) => firewall.rules.iter().find(|rule| rule.id == id),
            _ => None,
        };
        let rule =
            rule.ok_or_else(|| format!("there is no firewall rule {id} there any longer"))?;
        let copy = form_of(rule);
        if mark(&copy)? != fields.one("seen") {
            return Err(format!(
                "firewall rule {id} there is not the one you chose any longer; look at it again"
            ));
        }
        let change = Change::AddRule {
            rule: Box::new(copy),
            top,
        };
        Ok((chosen(&spots, &fields)?, change))
    });
    let csrf = fields.one("csrf");
    make(&app, &who, &view, shown, csrf, wanted, "copied").await
}

#[cfg(test)]
mod tests {
    use super::super::servers_page::tests::{has, lacks, panel, posted, shown};
    use super::super::testing;
    use super::*;
    use crate::policy::{Address, Service};

    fn rule(id: u64, enabled: bool) -> Rule {
        Rule {
            id,
            action: Action::Allow,
            from: Address::Group("staff".to_owned()),
            to: Address::Anywhere,
            service: Service::Any,
            enabled,
            log: true,
            schedule: None,
            last_day: Some("2030-01-31".to_owned()),
            remark: "<b>for</b> the office".to_owned(),
            kept: None,
            by: "sam".to_owned(),
            created: 1,
        }
    }

    /// Two rules everywhere. This server's draft has changes, and vpn2 has a
    /// rule this version cannot read.
    fn parts(id: u32, part: Part) -> Found {
        assert_eq!(part, Part::Firewall);
        Found::Firewall(RemoteFirewall {
            rules: vec![rule(5, true), rule(6, false)],
            unread: match id {
                1 => vec!["unknown field `<i>planet</i>`".to_owned()],
                _others => Vec::new(),
            },
            pending: match id {
                0 => vec!["added rule 7".to_owned()],
                _others => Vec::new(),
            },
        })
    }

    #[test]
    fn the_rules_of_one_server_are_shown_at_a_time() {
        testing::run(async {
            let (port, _changes) = panel(Role::Operator, parts).await;
            let here = shown(port, PAGE).await;
            has(
                &here,
                &[
                    "2 rules on This server",
                    "This server has firewall changes that are not applied yet.",
                    "href=\"/firewall\">there</a>",
                    "Copy rule 5 to other servers",
                    "href=\"/servers/firewall?server=1\">vpn2</a>",
                ],
            );
            lacks(&here, &["Turn rule 5", "Remove rule 5"]);
            let page = shown(port, "/servers/firewall?server=1").await;
            has(
                &page,
                &[
                    "2 rules on vpn2",
                    "A rule of vpn2 is not shown",
                    "&#60;i&#62;planet&#60;/i&#62;",
                    "&#60;b&#62;for&#60;/b&#62; the office",
                    "Turn rule 5 off",
                    "Turn rule 6 on",
                    "Remove rule 5 of vpn2?",
                    "value=\"1\" checked> vpn2",
                    "value=\"2\" disabled> vpn3",
                ],
            );
            has(
                &shown(port, "/servers/firewall?server=2").await,
                &["2 rules on vpn3", "Copy rule 5 to other servers"],
            );
            has(
                &shown(port, "/servers/firewall?server=4").await,
                &["The rules of vpn5 cannot be read", "vpn5 is left out"],
            );
            has(
                &shown(port, "/servers/firewall?server=77").await,
                &["2 rules on This server"],
            );
            let (port, _changes) = panel(Role::Viewer, parts).await;
            lacks(
                &shown(port, "/servers/firewall?server=1").await,
                &["-dialog\"", "action=\"/servers"],
            );
        });
    }

    #[test]
    fn a_rule_is_copied_as_it_is_and_changed_where_it_is_shown() {
        testing::run(async {
            let (port, changes) = panel(Role::Operator, parts).await;
            let seen = mark(&form_of(&rule(5, true))).unwrap();
            has(
                &shown(port, PAGE).await,
                &[&format!("name=\"seen\" value=\"{seen}\"")],
            );
            let fields = format!("shown=0&id=5&seen={seen}&place=top&server=1");
            assert_eq!(
                posted(port, "/servers/copy-rule", &fields).await,
                Ok("/servers/firewall?server=0&done=copied".to_owned())
            );
            let copy = Change::AddRule {
                rule: Box::new(form_of(&rule(5, true))),
                top: true,
            };
            assert_eq!(changes.try_iter().collect::<Vec<_>>(), [(1, copy)]);
            for (change, done, made) in [
                ("off", "off", Change::SetRuleOn { id: 5, on: false }),
                ("on", "on", Change::SetRuleOn { id: 5, on: true }),
                ("remove", "removed", Change::RemoveRule { id: 5 }),
            ] {
                let fields = format!("server=1&id=5&change={change}");
                assert_eq!(
                    posted(port, "/servers/change-rule", &fields).await,
                    Ok(format!("/servers/firewall?server=1&done={done}"))
                );
                assert_eq!(changes.try_iter().collect::<Vec<_>>(), [(1, made)]);
            }
            let other = mark(&RuleForm {
                action: Action::Deny,
                ..form_of(&rule(5, true))
            })
            .unwrap();
            for (id, seen, why) in [
                (
                    9,
                    seen.as_str(),
                    "There is no firewall rule 9 there any longer.",
                ),
                (
                    5,
                    other.as_str(),
                    "Firewall rule 5 there is not the one you chose",
                ),
                (5, "", "Firewall rule 5 there is not the one you chose"),
            ] {
                let fields = format!("shown=0&id={id}&seen={seen}&place=end&server=1");
                let refused = posted(port, "/servers/copy-rule", &fields).await;
                has(&refused.unwrap_err(), &[why]);
            }
            assert_eq!(changes.try_iter().count(), 0);
        });
    }

    #[test]
    fn a_rule_longer_than_one_typed_here_is_not_copied() {
        let long = RuleForm {
            remark: "x".repeat(MAX_FORM),
            ..form_of(&rule(5, true))
        };
        assert_eq!(mark(&long), Err("it is too long".to_owned()));
    }

    #[test]
    fn a_new_rule_goes_to_every_server_chosen() {
        testing::run(async {
            let (port, changes) = panel(Role::Operator, parts).await;
            let fields = "shown=1&action=deny&from=clients&from_value=&to=anywhere&to_value=\
                          &service=any&tcp=&udp=&service_name=&when=always&last_day=&remark=\
                          &place=end";
            assert_eq!(
                posted(
                    port,
                    "/servers/add-rule",
                    &format!("{fields}&server=0&server=1")
                )
                .await,
                Ok("/servers/firewall?server=1&done=added".to_owned())
            );
            let added: Vec<(u32, Change)> = changes.try_iter().collect();
            assert_eq!(added.len(), 2);
            for (_id, change) in added {
                assert_eq!(
                    change.describe(true),
                    "added the firewall rule \"deny every VPN client to anywhere, any service\" \
                     at the end"
                );
            }
            for (path, fields, why) in [
                (
                    "/servers/add-rule",
                    fields.to_owned(),
                    "Choose at least one server.",
                ),
                (
                    "/servers/add-rule",
                    format!("{}&server=0", fields.replace("place=end", "place=middle")),
                    "&#39;middle&#39; is not first or last.",
                ),
                (
                    "/servers/change-rule",
                    "server=1&id=5&change=move".to_owned(),
                    "'move' is not a change to a rule",
                ),
                (
                    "/servers/change-rule",
                    "server=1&id=five&change=on".to_owned(),
                    "'five' is not a number",
                ),
            ] {
                let page = posted(port, path, &fields).await.unwrap_err();
                has(&page, &[why]);
            }
            assert_eq!(changes.try_iter().count(), 0);
        });
    }
}
