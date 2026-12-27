//! What an alert channel's message says of a live event or an audit line:
//! a block of a title line, a line of details set apart by " · ", and one
//! line for each reason or for the line's detail, as location alerts read.
//! A webhook also gets the fields log streaming sends of it.

use crate::alerts::{About, Line};
use crate::audit::{Outcome, Record};
use crate::events::{
    Acted, Event, Live, NOT_REFUSED, What, device_title, location_title, times_words,
    unchecked_title,
};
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
        What::Banned {
            address,
            score,
            refused,
        } => {
            let mut lines = vec![
                format!("Banned: {}", at(address)),
                format!("{score} ban points"),
            ];
            if !refused {
                lines.push(NOT_REFUSED.to_owned());
            }
            lines
        }
        What::LocationRefused {
            user,
            from,
            score,
            reasons: why,
            portal,
        } => [
            vec![
                location_title("Refused", *portal, user),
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
            portal,
        } => [
            vec![
                location_title("Flagged", *portal, user),
                format!("{} · Score {score}", at(from)),
            ],
            reasons(why),
        ]
        .concat(),
        What::LocationUnchecked {
            user,
            from,
            problem,
            portal,
        } => vec![
            unchecked_title(*portal, user),
            match from {
                Some(from) => format!("{} · Signed in without a check", at(from)),
                None => "Signed in without a check".to_owned(),
            },
            format!("• {}", capitalized(problem)),
        ],
        What::DeviceRefused {
            user,
            from,
            group,
            reason: why,
            ended,
        } => {
            let details: Vec<String> = from
                .as_deref()
                .map(at)
                .into_iter()
                .chain([format!("Group {group}")])
                .collect();
            vec![
                device_title(*ended, user),
                details.join(" · "),
                format!("• {}", capitalized(why)),
            ]
        }
        What::Protection {
            did,
            user,
            admin,
            from,
            detail,
        } => {
            let details: Vec<String> = from
                .as_deref()
                .map(at)
                .into_iter()
                .chain(admin.as_ref().map(|_admin| "Admin".to_owned()))
                .collect();
            vec![
                did.title(user.as_deref().or(admin.as_deref())),
                details.join(" · "),
                format!("• {}", capitalized(detail)),
            ]
        }
        What::FirewallMatch {
            rule,
            allowed,
            user,
            from,
            to,
            protocol,
            port,
            times,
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
            let details: Vec<String> = times_words(*times)
                .into_iter()
                .chain([format!("{from} to {to}"), service])
                .collect();
            vec![
                format!("Firewall rule {rule} {verdict}: {who}"),
                details.join(" · "),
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
            blocked,
            acted,
            times,
        } => {
            let end = |address: &str, port: &Option<u16>| match port {
                Some(port) => format!("{address} port {port}"),
                None => address.to_owned(),
            };
            let done = match acted {
                None => "",
                Some(Acted::Disconnected) => " disconnected",
                Some(Acted::Locked) => " locked",
            };
            let details: Vec<String> = times_words(*times)
                .into_iter()
                .chain([
                    format!("{} to {}", end(from, from_port), end(to, to_port)),
                    protocol.clone(),
                    format!("Priority {priority}"),
                ])
                .chain(blocked.then(|| "Blocked".to_owned()))
                .chain(category.clone())
                .chain(user.as_ref().map(|user| format!("User {user}{done}")))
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
        let located = |portal: bool| {
            live(
                &event(What::LocationRefused {
                    user: "bob".to_owned(),
                    from: "203.0.113.7".to_owned(),
                    score: 85,
                    reasons: vec!["a new country".to_owned(), "a new device".to_owned()],
                    portal,
                }),
                None,
                &sweden,
            )
            .unwrap()
        };
        assert_eq!(
            located(false).text,
            "Refused: bob\n203.0.113.7 (Sweden) · Score 85\n• A new country\n• A new device"
        );
        assert!(located(false).data.unwrap().get("portal").is_none());
        let portal = located(true);
        assert_eq!(
            portal.text,
            "Refused portal sign-in: bob\n203.0.113.7 (Sweden) · Score 85\n• A new country\n• A \
             new device"
        );
        assert_eq!(portal.data.unwrap()["portal"], true);
        let unchecked = |portal: bool| {
            live(
                &event(What::LocationUnchecked {
                    user: "bob".to_owned(),
                    from: Some("203.0.113.7".to_owned()),
                    problem: "no reply".to_owned(),
                    portal,
                }),
                None,
                &sweden,
            )
            .unwrap()
            .text
        };
        assert!(unchecked(false).starts_with("Check failed: bob\n"));
        assert!(unchecked(true).starts_with("Unchecked portal sign-in: bob\n"));
        let device = |from: Option<&str>, ended: bool| {
            live(
                &event(What::DeviceRefused {
                    user: "bob".to_owned(),
                    from: from.map(str::to_owned),
                    group: "staff".to_owned(),
                    reason: "the client sent no certificate".to_owned(),
                    ended,
                }),
                None,
                &sweden,
            )
            .unwrap()
            .text
        };
        assert_eq!(
            device(Some("203.0.113.7"), false),
            "Refused: bob\n203.0.113.7 (Sweden) · Group staff\n• The client sent no certificate"
        );
        assert_eq!(
            device(None, true),
            "Disconnected: bob\nGroup staff\n• The client sent no certificate"
        );
    }

    #[test]
    fn a_ban_says_when_the_address_still_connects() {
        let banned = |refused| {
            live(
                &event(What::Banned {
                    address: "203.0.113.7".to_owned(),
                    score: 80,
                    refused,
                }),
                None,
                &sweden,
            )
            .unwrap()
            .text
        };
        assert_eq!(banned(true), "Banned: 203.0.113.7 (Sweden)\n80 ban points");
        assert_eq!(
            banned(false),
            "Banned: 203.0.113.7 (Sweden)\n80 ban points\nNot refused: the address is in this \
             server's own network"
        );
    }

    #[test]
    fn an_intrusion_alert_says_what_became_of_the_packet_and_its_user() {
        let text = |blocked, acted| {
            let alert = What::IntrusionAlert {
                sid: 2024915,
                signature: "ET MALWARE Checkin".to_owned(),
                category: None,
                priority: 1,
                user: Some("sam".to_owned()),
                from: "10.10.0.5".to_owned(),
                from_port: Some(41022),
                to: "203.0.113.7".to_owned(),
                to_port: None,
                protocol: "TCP".to_owned(),
                blocked,
                acted,
                times: 1,
            };
            live(&event(alert), None, &sweden).unwrap()
        };
        assert_eq!(
            text(false, None).text,
            "Intrusion alert: ET MALWARE Checkin\n10.10.0.5 port 41022 to 203.0.113.7 · TCP · \
             Priority 1 · User sam · Rule 2024915"
        );
        assert!(text(false, None).data.unwrap().get("blocked").is_none());
        let locked = text(true, Some(Acted::Locked));
        assert_eq!(
            locked.text,
            "Intrusion alert: ET MALWARE Checkin\n10.10.0.5 port 41022 to 203.0.113.7 · TCP · \
             Priority 1 · Blocked · User sam locked · Rule 2024915"
        );
        let data = locked.data.unwrap();
        assert_eq!(data["blocked"], true);
        assert_eq!(data["acted"], "locked");
        assert!(
            text(true, Some(Acted::Disconnected))
                .text
                .contains("User sam disconnected")
        );
    }

    #[test]
    fn a_row_that_counts_a_flood_gives_the_number() {
        let matches = |times| {
            let counted = What::FirewallMatch {
                rule: 3,
                allowed: false,
                user: Some("sam".to_owned()),
                from: "10.10.0.5".to_owned(),
                to: "10.88.0.1".to_owned(),
                protocol: "TCP".to_owned(),
                port: Some(22),
                times,
            };
            live(&event(counted), None, &sweden).unwrap()
        };
        assert_eq!(
            matches(1).text,
            "Firewall rule 3 denied: sam\n10.10.0.5 to 10.88.0.1 · TCP 22"
        );
        let many = matches(12_345);
        assert_eq!(
            many.text,
            "Firewall rule 3 denied: sam\n12,345 times · 10.10.0.5 to 10.88.0.1 · TCP 22"
        );
        assert_eq!(many.data.unwrap()["times"], 12_345);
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
