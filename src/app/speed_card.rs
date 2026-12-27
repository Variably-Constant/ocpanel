//! The Speed card on the Settings page's Connections tab: what this server
//! uses to move the VPN's traffic faster.

use super::*;
use crate::protocol::SpeedView;
use crate::speed::Found;

/// The slug of the tab that shows the card.
pub(super) const TAB: &str = "connections";

/// One of the ways to be faster: whether it is in use, and what helps when
/// it is not.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct SpeedRow {
    pub(super) label: &'static str,
    pub(super) value: String,
    pub(super) hint: Option<String>,
}

/// What the card shows.
pub(super) struct SpeedCard {
    pub(super) rows: Vec<SpeedRow>,
    /// Why the kernel could not be read; none when it could.
    pub(super) problem: Option<String>,
    /// The address of the guide on both rows.
    pub(super) guide: String,
}

/// The row on packet bursts, with their setting `on` or not.
fn bursts_row(on: bool, found: &Found) -> SpeedRow {
    let (all, using) = (found.sessions, found.in_bursts);
    let sessions = match all {
        1 => "1 session".to_owned(),
        _ => format!("{all} sessions"),
    };
    let (value, hint) = match (on, all, using) {
        (true, 0, _) => ("On, no session now".to_owned(), None),
        (true, _, 0) => (
            "On, but not in use".to_owned(),
            Some(
                "The sessions began before they were turned on, or the kernel does not support \
                 them. In the second case, ocserv's log has a line about it."
                    .to_owned(),
            ),
        ),
        (true, _, _) => (
            format!("In use by {using} of {sessions}"),
            (using < all)
                .then(|| "A session that began before they were turned on has none.".to_owned()),
        ),
        (false, _, 0) => ("Off".to_owned(), None),
        (false, _, _) => (
            format!("Off, in use by {using} of {sessions}"),
            Some("A session keeps them until it ends.".to_owned()),
        ),
    };
    SpeedRow {
        label: "Packet bursts",
        value,
        hint,
    }
}

/// The row on the processor's instructions for AES; none when the kernel
/// does not list them. `priorities` names where ocserv's order of ciphers is
/// set, and `chacha20_first` is whether ChaCha20 comes before AES there.
fn cipher_row(found: &Found, chacha20_first: bool, priorities: &str) -> Option<SpeedRow> {
    found.aes.map(|available| SpeedRow {
        label: "AES in the processor",
        value: match available {
            true => "Available".to_owned(),
            false => "Not available".to_owned(),
        },
        hint: (!available).then(|| {
            let instead = match chacha20_first {
                true => "ocserv prefers ChaCha20, which is faster then.".to_owned(),
                false => format!("ChaCha20 is faster then; put it first in {priorities}."),
            };
            format!(
                "{instead} On a virtual machine, choose a processor type with AES, such as host."
            )
        }),
    })
}

/// The card from the helper's view, on a plain host or not.
fn card_of(view: SpeedView, on_host: bool) -> SpeedCard {
    let priorities = match on_host {
        true => "ocserv.conf's tls-priorities",
        false => "TLS_PRIORITIES",
    };
    let (rows, problem) = match view.found {
        Ok(found) => (
            std::iter::once(bursts_row(view.bursts, &found))
                .chain(cipher_row(&found, view.chacha20_first, priorities))
                .collect(),
            None,
        ),
        Err(why) => (Vec::new(), Some(why)),
    };
    SpeedCard {
        rows,
        problem,
        guide: format!("{DOCS}docs/how-to/make-the-vpn-faster/"),
    }
}

/// The card, or the response to give instead.
pub(super) async fn card(app: &App, who: &Who) -> Result<SpeedCard, Box<Response>> {
    let reply = app
        .helper
        .call(Call::Speed {
            session: who.session.clone(),
        })
        .await;
    match reply {
        Ok(Reply::Speed { view }) => Ok(card_of(view, app.on_host())),
        Ok(Reply::Denied) => Err(Box::new(see_other("/login", &[]))),
        Ok(other) => Err(Box::new(failure(&format!(
            "the helper replied to a request for the Speed card with {other:?}"
        )))),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{self, got};
    use super::*;
    use crate::client::PendingReply;

    fn found(sessions: usize, in_bursts: usize, aes: Option<bool>) -> Found {
        Found {
            sessions,
            in_bursts,
            aes,
        }
    }

    #[test]
    fn the_first_row_says_how_many_sessions_use_packet_bursts() {
        for (on, all, using, value, hint) in [
            (true, 0, 0, "On, no session now", None),
            (true, 1, 1, "In use by 1 of 1 session", None),
            (true, 4, 4, "In use by 4 of 4 sessions", None),
            (
                true,
                4,
                3,
                "In use by 3 of 4 sessions",
                Some("before they were turned on"),
            ),
            (
                true,
                4,
                0,
                "On, but not in use",
                Some("the kernel does not support them"),
            ),
            (false, 4, 0, "Off", None),
            (
                false,
                4,
                2,
                "Off, in use by 2 of 4 sessions",
                Some("until it ends"),
            ),
        ] {
            let row = bursts_row(on, &found(all, using, None));
            assert_eq!(row.value, value);
            match (&row.hint, hint) {
                (None, None) => {}
                (Some(shown), Some(part)) => assert!(shown.contains(part), "{shown}"),
                other => panic!("{value}: {other:?}"),
            }
        }
    }

    #[test]
    fn the_second_row_names_the_faster_cipher_for_the_processor() {
        let row = |aes, chacha20_first| {
            cipher_row(&found(0, 0, aes), chacha20_first, "TLS_PRIORITIES")
                .map(|row| (row.value, row.hint.unwrap_or_else(String::new)))
        };
        assert_eq!(
            row(Some(true), false),
            Some(("Available".to_owned(), String::new()))
        );
        let (value, hint) = row(Some(false), true).unwrap();
        assert_eq!(value, "Not available");
        assert!(hint.starts_with("ocserv prefers ChaCha20"), "{hint}");
        let (_value, hint) = row(Some(false), false).unwrap();
        assert!(hint.contains("put it first in TLS_PRIORITIES."), "{hint}");
        assert!(hint.contains("such as host."), "{hint}");
        assert_eq!(row(None, false), None);
    }

    #[test]
    fn a_kernel_that_cannot_be_read_is_a_problem_on_the_card() {
        let card = card_of(
            SpeedView {
                bursts: true,
                chacha20_first: false,
                found: Err("/sys/class/net: access denied".to_owned()),
            },
            true,
        );
        assert!(card.rows.is_empty());
        assert_eq!(
            card.problem.as_deref(),
            Some("/sys/class/net: access denied")
        );
    }

    #[test]
    fn the_connections_tab_shows_the_card_and_no_other_tab_does() {
        testing::run(async {
            let helper = Helper::new(|request| -> PendingReply {
                let reply = match request {
                    Call::Whoami { session } if session == "token" => testing::owner(),
                    Call::ServerSettings { .. } => Reply::ServerSettings {
                        settings: Some(
                            SPECS
                                .iter()
                                .map(|spec| Setting {
                                    name: spec.name.to_owned(),
                                    apply: crate::server_settings::Apply::Reload,
                                    source: ServerSource::Default,
                                    running: String::new(),
                                    stored: None,
                                })
                                .collect(),
                        ),
                        servers: Vec::new(),
                        sign_on_off: None,
                        restart: false,
                    },
                    Call::Speed { session } if session == "token" => Reply::Speed {
                        view: SpeedView {
                            bursts: true,
                            chacha20_first: false,
                            found: Ok(found(3, 2, Some(true))),
                        },
                    },
                    _other => Reply::Denied,
                };
                Box::pin(async move { Ok(reply) })
            });
            let port = testing::serve(router(testing::app(helper))).await;
            let (status, _, page) = got(port, "/settings/connections", None).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            for part in [
                "id=\"speed-title\"",
                "In use by 2 of 3 sessions",
                "A session that began before they were turned on has none.",
                "AES in the processor",
                "href=\"https://docs.ocpanel.app/docs/how-to/make-the-vpn-faster/\"",
            ] {
                assert!(page.contains(part), "{part}: {page}");
            }
            let (status, _, other) = got(port, "/settings/dns", None).await;
            assert_eq!(status, StatusCode::OK, "{other}");
            assert!(!other.contains("speed-title"), "{other}");
        });
    }
}
