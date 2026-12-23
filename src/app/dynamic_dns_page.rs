//! The Settings page's Dynamic DNS tab: below its settings, what the last
//! check of the server's public addresses, the updater's records and the
//! VPN's name found.

use super::*;
use crate::ddns::{self, Found, NameCheck, Update};
use crate::protocol::DynamicDnsView;

/// The Dynamic DNS tab's slug.
pub(super) const TAB: &str = "dynamic-dns";

/// One line of what the last check found, and whether it is a problem.
pub(super) struct CheckLine {
    pub(super) text: String,
    pub(super) problem: bool,
}

/// What the Dynamic DNS tab shows below its settings.
pub(super) struct DynamicDnsCard {
    /// Why this server makes no checks now; none when it does.
    pub(super) idle: Option<String>,
    /// When the last check ran; none before the first.
    pub(super) checked: Option<Stamp>,
    /// What it found, a line each.
    pub(super) lines: Vec<CheckLine>,
}

/// The line for the server's public address of kind `kind`, as `found`.
fn address_line<T: std::fmt::Display>(kind: &str, found: &Found<T>) -> CheckLine {
    CheckLine {
        text: match found {
            Found::Address(address) => format!("Public {kind} address: {address}."),
            Found::Missing(why) => format!("No public {kind} address: {}.", clause(why)),
        },
        problem: false,
    }
}

/// A problem line, worded as the dashboard words `concern` at `now`.
fn problem_line(concern: Option<Concern>, now: u64) -> Option<CheckLine> {
    concern.map(|concern| CheckLine {
        text: attention_line(&concern, now).text,
        problem: true,
    })
}

/// What `outcome`, a check, found, a line each, worded at `now`.
fn lines_of(outcome: &ddns::Outcome, now: u64) -> Vec<CheckLine> {
    let mut lines = vec![
        address_line("IPv4", &outcome.v4),
        address_line("IPv6", &outcome.v6),
    ];
    match &outcome.update {
        Some(Update::Done { name, changes }) if changes.is_empty() => lines.push(CheckLine {
            text: format!("{name} is up to date."),
            problem: false,
        }),
        Some(Update::Done { changes, .. }) => {
            lines.extend(changes.iter().map(|change| CheckLine {
                text: format!("{}.", capitalized(change)),
                problem: false,
            }));
        }
        Some(Update::Failed { .. } | Update::Unreadable { .. }) => {
            lines.extend(problem_line(crate::attention::dns_update(outcome), now));
        }
        None => {}
    }
    match &outcome.check {
        Some((name, NameCheck::Matches)) => lines.push(CheckLine {
            text: format!("The VPN's name {name} points at this server in public DNS."),
            problem: false,
        }),
        Some((name, NameCheck::Local { addresses })) => {
            let words: Vec<String> = addresses.iter().map(ToString::to_string).collect();
            lines.push(CheckLine {
                text: format!(
                    "The VPN's name {name} has LAN addresses only: {}.",
                    in_a_list(&words)
                ),
                problem: false,
            });
        }
        Some((_name, NameCheck::Elsewhere { .. } | NameCheck::Unresolved { .. })) => {
            lines.extend(problem_line(crate::attention::vpn_name(outcome), now));
        }
        Some((name, NameCheck::Unknown { why })) => lines.push(CheckLine {
            text: format!(
                "The VPN's name {name} could not be checked: {}.",
                clause(why)
            ),
            problem: false,
        }),
        None => lines.push(CheckLine {
            text: "VPN clients connect to an address, so there is no name to check.".to_owned(),
            problem: false,
        }),
    }
    lines
}

/// The tab's card from the helper's view, worded at `now`.
fn card_of(view: DynamicDnsView, now: u64) -> DynamicDnsCard {
    match view.last {
        Some((at, outcome)) => DynamicDnsCard {
            idle: view.idle,
            checked: Some(stamp(at)),
            lines: lines_of(&outcome, now),
        },
        None => DynamicDnsCard {
            idle: view.idle,
            checked: None,
            lines: Vec::new(),
        },
    }
}

/// The Dynamic DNS tab's card, or the response to give instead.
pub(super) async fn card(app: &App, who: &Who) -> Result<DynamicDnsCard, Box<Response>> {
    let reply = app
        .helper
        .call(Call::DynamicDns {
            session: who.session.clone(),
        })
        .await;
    let view = match reply {
        Ok(Reply::DynamicDns { view }) => view,
        Ok(Reply::Denied) => return Err(Box::new(see_other("/login", &[]))),
        Ok(other) => {
            return Err(Box::new(failure(&format!(
                "the helper replied to a request for the dynamic DNS check with {other:?}"
            ))));
        }
        Err(error) => return Err(Box::new(failure(&error))),
    };
    match clock::now() {
        Ok(now) => Ok(card_of(view, now)),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_card_says_what_the_check_found_and_marks_the_problems() {
        let name = "vpn.example.com".to_owned();
        let outcome = ddns::Outcome {
            v4: Found::Address("203.0.113.9".parse().unwrap()),
            v6: Found::Missing("Cloudflare's trace cannot be reached".to_owned()),
            update: Some(Update::Failed {
                name: name.clone(),
                why: "Cloudflare refused it".to_owned(),
            }),
            check: Some((
                name.clone(),
                NameCheck::Elsewhere {
                    differences: vec![ddns::Difference {
                        published: vec!["198.51.100.4".parse().unwrap()],
                        server: "203.0.113.9".parse().unwrap(),
                        ttl: Some(300),
                    }],
                },
            )),
        };
        let card = card_of(
            DynamicDnsView {
                idle: None,
                last: Some((1_000, outcome)),
            },
            1_060,
        );
        let lines: Vec<(&str, bool)> = card
            .lines
            .iter()
            .map(|line| (line.text.as_str(), line.problem))
            .collect();
        assert_eq!(
            lines,
            [
                ("Public IPv4 address: 203.0.113.9.", false),
                (
                    "No public IPv6 address: Cloudflare's trace cannot be reached.",
                    false
                ),
                (
                    "Dynamic DNS could not update vpn.example.com: Cloudflare refused it.",
                    true
                ),
                (
                    "The VPN's name vpn.example.com points at 198.51.100.4 in public DNS, not at \
                     this server's IPv4 address 203.0.113.9.",
                    true
                ),
            ]
        );
        assert!(card.checked.is_some());
        let card = card_of(
            DynamicDnsView {
                idle: Some("Only the server that takes changes checks the name.".to_owned()),
                last: None,
            },
            1_060,
        );
        assert!(card.lines.is_empty());
        assert!(card.checked.is_none());
    }
}
