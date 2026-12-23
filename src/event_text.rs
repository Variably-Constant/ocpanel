//! What an alert channel's message says of a live event or an audit line:
//! a block of a title line, a line of details set apart by " · ", and one
//! line for each reason or for the line's detail, as location alerts read.
//! A webhook also gets the fields log streaming sends of it.

use crate::alerts::{About, Line};
use crate::audit::{Outcome, Record};
use crate::events::{Event, Live, What};
use crate::siem::Item;
use crate::units;

/// The line for live event `event`. `reason` says why a refused sign-in was
/// refused, when that is known, and `place` gives the words that follow an
/// address: " (Sweden)", or nothing.
pub fn live(
    event: &Event,
    reason: Option<&str>,
    place: &dyn Fn(&str) -> String,
) -> Result<Line, String> {
    let kind = Live::of(&event.what);
    Ok(Line {
        time: event.time,
        about: About::Event {
            kind: kind.key().to_owned(),
            heading: kind.label().to_owned(),
        },
        text: live_text(&event.what, reason, place),
        data: Some(Item::event(event)?.fields),
    })
}

/// The line for the audit log's `record`.
pub fn audit(record: &Record) -> Result<Line, String> {
    let item = Item::audit(record)?;
    let result = match record.result {
        Outcome::Allowed => "Allowed",
        Outcome::Denied => "Denied",
    };
    let mut details = vec![record.from.clone()];
    if let Some(server) = &record.server {
        details.push(format!("Server {server}"));
    }
    details.push(result.to_owned());
    let text = [
        format!("{}: {}", record.action, record.actor),
        details.join(" · "),
        capitalized(&record.detail),
    ]
    .join("\n");
    Ok(Line {
        time: item.time,
        about: About::Event {
            kind: record.action.clone(),
            heading: record.action.clone(),
        },
        text,
        data: Some(item.fields),
    })
}

/// `what` as a block of lines, empty lines left out.
fn live_text(what: &What, reason: Option<&str>, place: &dyn Fn(&str) -> String) -> String {
    let at = |address: &str| format!("{address}{}", place(address));
    let reasons = |reasons: &[String]| -> Vec<String> {
        reasons
            .iter()
            .map(|reason| format!("• {}", capitalized(reason)))
            .collect()
    };
    let mut lines = match what {
        What::Connected {
            user,
            group,
            from,
            vpn_ipv4,
            vpn_ipv6,
            ..
        } => {
            let details: Vec<String> = from
                .as_deref()
                .map(at)
                .into_iter()
                .chain(group.as_ref().map(|group| format!("Group {group}")))
                .chain(
                    [vpn_ipv4, vpn_ipv6]
                        .into_iter()
                        .flatten()
                        .map(|address| format!("VPN {address}")),
                )
                .collect();
            vec![format!("Session started: {user}"), details.join(" · ")]
        }
        What::Disconnected {
            user,
            from,
            seconds,
            received,
            sent,
            ..
        } => {
            let details: Vec<String> = from
                .as_deref()
                .map(at)
                .into_iter()
                .chain(seconds.map(units::span))
                .chain(received.map(|bytes| format!("Received {}", units::amount(bytes))))
                .chain(sent.map(|bytes| format!("Sent {}", units::amount(bytes))))
                .collect();
            vec![format!("Session ended: {user}"), details.join(" · ")]
        }
        What::SignInFailed { user, from } => {
            let name = match user.is_empty() {
                true => "no user name".to_owned(),
                false => user.clone(),
            };
            let details: Vec<String> = from
                .as_deref()
                .map(at)
                .into_iter()
                .chain(reason.map(capitalized))
                .collect();
            vec![format!("VPN sign-in refused: {name}"), details.join(" · ")]
        }
        What::Banned { address, score } => {
            vec![
                format!("Banned: {}", at(address)),
                format!("{score} ban points"),
            ]
        }
        What::LocationRefused {
            user,
            from,
            score,
            reasons: why,
        } => [
            vec![
                format!("Refused: {user}"),
                format!("{} · Score {score}", at(from)),
            ],
            reasons(why),
        ]
        .concat(),
        What::LocationFlagged {
            user,
            from,
            score,
            reasons: why,
        } => [
            vec![
                format!("Flagged: {user}"),
                format!("{} · Score {score}", at(from)),
            ],
            reasons(why),
        ]
        .concat(),
        What::LocationUnchecked {
            user,
            from,
            problem,
        } => vec![
            format!("Check failed: {user}"),
            match from {
                Some(from) => format!("{} · Signed in without a check", at(from)),
                None => "Signed in without a check".to_owned(),
            },
            format!("• {}", capitalized(problem)),
        ],
        What::FirewallMatch {
            rule,
            allowed,
            user,
            from,
            to,
            protocol,
            port,
        } => {
            let verdict = match allowed {
                true => "allowed",
                false => "denied",
            };
            let who = match user {
                Some(user) => user.clone(),
                None => from.clone(),
            };
            let service = match port {
                Some(port) => format!("{protocol} {port}"),
                None => protocol.clone(),
            };
            vec![
                format!("Firewall rule {rule} {verdict}: {who}"),
                format!("{from} to {to} · {service}"),
            ]
        }
        What::IntrusionAlert {
            sid,
            signature,
            category,
            priority,
            user,
            from,
            from_port,
            to,
            to_port,
            protocol,
        } => {
            let end = |address: &str, port: &Option<u16>| match port {
                Some(port) => format!("{address} port {port}"),
                None => address.to_owned(),
            };
            let details: Vec<String> = [
                format!("{} to {}", end(from, from_port), end(to, to_port)),
                protocol.clone(),
                format!("Priority {priority}"),
            ]
            .into_iter()
            .chain(category.clone())
            .chain(user.as_ref().map(|user| format!("User {user}")))
            .chain([format!("Rule {sid}")])
            .collect();
            vec![format!("Intrusion alert: {signature}"), details.join(" · ")]
        }
    };
    lines.retain(|line| !line.is_empty());
    lines.join("\n")
}

/// `text` with its first letter in upper case.
fn capitalized(text: &str) -> String {
    let mut characters = text.chars();
    match characters.next() {
        Some(first) => first.to_uppercase().chain(characters).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock;

    fn sweden(address: &str) -> String {
        match address {
            "203.0.113.7" => " (Sweden)".to_owned(),
            _other => String::new(),
        }
    }

    fn event(what: What) -> Event {
        Event {
            time: 1_790_000_000,
            what,
        }
    }

    #[test]
    fn sessions_say_who_from_where_and_how_much() {
        let started = live(
            &event(What::Connected {
                user: "alice".to_owned(),
                group: Some("staff".to_owned()),
                session: Some(7),
                from: Some("203.0.113.7".to_owned()),
                vpn_ipv4: Some("10.10.0.5".to_owned()),
                vpn_ipv6: None,
                client: None,
                method: None,
                device: None,
            }),
            None,
            &sweden,
        )
        .unwrap();
        assert_eq!(
            started.text,
            "Session started: alice\n203.0.113.7 (Sweden) · Group staff · VPN 10.10.0.5"
        );
        assert_eq!(
            started.about,
            About::Event {
                kind: "connected".to_owned(),
                heading: "VPN session started".to_owned()
            }
        );
        let data = started.data.unwrap();
        assert_eq!(data["event"], "connected");
        assert_eq!(data["user"], "alice");
        let ended = live(
            &event(What::Disconnected {
                user: "alice".to_owned(),
                session: Some(7),
                from: Some("203.0.113.7".to_owned()),
                seconds: Some(7500),
                received: Some(3_100_000),
                sent: Some(456_000_000),
            }),
            None,
            &sweden,
        )
        .unwrap();
        assert_eq!(
            ended.text,
            "Session ended: alice\n203.0.113.7 (Sweden) · 2 h 5 min · Received 3.1 MB · Sent \
             456 MB"
        );
    }

    #[test]
    fn refusals_say_why_when_it_is_known() {
        let refused = |user: &str, reason| {
            live(
                &event(What::SignInFailed {
                    user: user.to_owned(),
                    from: Some("203.0.113.7".to_owned()),
                }),
                reason,
                &sweden,
            )
            .unwrap()
            .text
        };
        assert_eq!(
            refused("bob", Some("wrong password")),
            "VPN sign-in refused: bob\n203.0.113.7 (Sweden) · Wrong password"
        );
        assert_eq!(
            refused("", None),
            "VPN sign-in refused: no user name\n203.0.113.7 (Sweden)"
        );
        let located = live(
            &event(What::LocationRefused {
                user: "bob".to_owned(),
                from: "203.0.113.7".to_owned(),
                score: 85,
                reasons: vec!["a new country".to_owned(), "a new device".to_owned()],
            }),
            None,
            &sweden,
        )
        .unwrap();
        assert_eq!(
            located.text,
            "Refused: bob\n203.0.113.7 (Sweden) · Score 85\n• A new country\n• A new device"
        );
    }

    #[test]
    fn an_audit_line_names_its_action_actor_and_detail() {
        let record = Record {
            time: clock::rfc3339(1_790_000_000),
            actor: "alex".to_owned(),
            from: "192.168.1.20".to_owned(),
            action: "vpn.user.add".to_owned(),
            result: Outcome::Allowed,
            detail: "added bob".to_owned(),
            server: None,
        };
        let line = audit(&record).unwrap();
        assert_eq!(
            line.text,
            "vpn.user.add: alex\n192.168.1.20 · Allowed\nAdded bob"
        );
        assert_eq!(line.time, 1_790_000_000);
        assert_eq!(line.data.unwrap()["action"], "vpn.user.add");
        let refused = Record {
            result: Outcome::Denied,
            server: Some("vpn2".to_owned()),
            ..record
        };
        assert!(
            audit(&refused)
                .unwrap()
                .text
                .contains("192.168.1.20 · Server vpn2 · Denied")
        );
    }
}
