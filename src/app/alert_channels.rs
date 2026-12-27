//! The Alerts page's channels: the dialog that adds one, each channel's
//! Events dialog with the live events and audit actions it takes, and the
//! forms those dialogs send.

use super::*;
use crate::alerts::Events;
use crate::audit_actions;
use crate::events::Live;
use crate::protocol::{ChannelEntry, EventsEntry};

/// The event ticks of a channel's dialog.
pub(super) struct EventTicks {
    pub(super) live: Vec<LiveTick>,
    /// The audit actions by area, for an owner; none for other roles, who
    /// do not read the audit log.
    pub(super) areas: Vec<AreaTicks>,
}

pub(super) struct LiveTick {
    pub(super) key: &'static str,
    pub(super) label: &'static str,
    pub(super) checked: bool,
}

/// One area's audit actions, and how many of them are ticked.
pub(super) struct AreaTicks {
    pub(super) words: &'static str,
    pub(super) ticked: usize,
    pub(super) actions: Vec<ActionTick>,
}

pub(super) struct ActionTick {
    pub(super) key: &'static str,
    pub(super) checked: bool,
}

/// The ticks for `events`, or for a new choice's defaults when none, for
/// an admin who is an owner when `owner`.
pub(super) fn event_ticks(events: Option<&Events>, owner: bool) -> EventTicks {
    let defaults = Events::defaults(owner);
    let chosen = match events {
        Some(events) => events,
        None => &defaults,
    };
    let live = Live::ALL
        .iter()
        .map(|kind| LiveTick {
            key: kind.key(),
            label: kind.label(),
            checked: chosen.live.contains(kind),
        })
        .collect();
    let areas = match owner {
        false => Vec::new(),
        true => audit_actions::by_area()
            .into_iter()
            .map(|(words, keys)| {
                let actions: Vec<ActionTick> = keys
                    .into_iter()
                    .map(|key| ActionTick {
                        key,
                        checked: chosen.actions.contains(key),
                    })
                    .collect();
                let ticked = actions.iter().filter(|action| action.checked).count();
                AreaTicks {
                    words,
                    ticked,
                    actions,
                }
            })
            .collect(),
    };
    EventTicks { live, areas }
}

/// One priority a new channel's picker offers.
pub(super) struct PriorityChoice {
    pub(super) value: String,
    pub(super) label: String,
    pub(super) selected: bool,
}

/// The priorities a new Gotify channel may take: the app's default, then 0
/// to the highest, with a new channel's chosen.
pub(super) fn gotify_priorities() -> Vec<PriorityChoice> {
    let mut choices = vec![PriorityChoice {
        value: String::new(),
        label: "The app's default".to_owned(),
        selected: false,
    }];
    for priority in 0..=alerts::GOTIFY_MAX_PRIORITY {
        choices.push(PriorityChoice {
            value: priority.to_string(),
            label: priority.to_string(),
            selected: priority == alerts::GOTIFY_DEFAULT_PRIORITY,
        });
    }
    choices
}

/// The priorities a new Pushover channel may take, by Pushover's names for
/// them, with a new channel's chosen.
pub(super) fn pushover_priorities() -> Vec<PriorityChoice> {
    alerts::PUSHOVER_PRIORITIES
        .iter()
        .map(|(number, name)| PriorityChoice {
            value: number.to_string(),
            label: (*name).to_owned(),
            selected: *number == alerts::PUSHOVER_DEFAULT_PRIORITY,
        })
        .collect()
}

/// What a channel's row says of the events it takes.
pub(super) fn events_label(events: Option<&Events>) -> String {
    match events.map(Events::count) {
        None => "Takes no events until you choose them".to_owned(),
        Some(0) => "Takes no events".to_owned(),
        Some(1) => "Takes 1 event".to_owned(),
        Some(count) => format!("Takes {count} events"),
    }
}

/// A dialog's fields: each single field by name, and the live events and
/// audit actions ticked.
struct Fields {
    single: BTreeMap<String, String>,
    events: EventsEntry,
}

impl Fields {
    fn of(form: Vec<(String, String)>) -> Result<Fields, String> {
        let mut single = BTreeMap::new();
        let mut events = EventsEntry::default();
        for (name, value) in form {
            match name.as_str() {
                "live" => match Live::parse(&value) {
                    Some(kind) => events.live.push(kind),
                    None => return Err(format!("'{value}' is not a kind of live event")),
                },
                "action" => events.actions.push(value),
                _single => {
                    if single.contains_key(&name) {
                        return Err(format!("the field '{name}' is sent twice"));
                    }
                    single.insert(name, value);
                }
            }
        }
        Ok(Fields { single, events })
    }

    /// The field `name`, empty when the form left it out: an omitted
    /// optional secret is none, as the protocol's empty value is.
    #[expect(
        clippy::manual_unwrap_or_default,
        reason = "the codebase spells defaults out as matches and never calls unwrap_or_default"
    )]
    fn take(&mut self, name: &str) -> String {
        match self.single.remove(name) {
            Some(value) => value,
            None => String::new(),
        }
    }
}

/// Adds a channel from the Alerts page's dialog, taking the events it
/// ticks. Each kind reads its own fields.
pub(super) async fn add_channel(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let mut fields = match Fields::of(form) {
        Ok(fields) => fields,
        Err(problem) => return bad_request(&problem),
    };
    let channel = match fields.take("kind").as_str() {
        "ntfy" => ChannelEntry::Ntfy {
            server: fields.take("server"),
            topic: fields.take("topic"),
            token: fields.take("ntfy_token"),
        },
        "telegram" => ChannelEntry::Telegram {
            token: fields.take("bot_token"),
            chat: fields.take("chat"),
        },
        "webhook" => ChannelEntry::Webhook {
            url: fields.take("url"),
            token: fields.take("bearer"),
            signing: fields.take("signing"),
        },
        "teams" => ChannelEntry::Teams {
            url: fields.take("teams_url"),
        },
        "gotify" => ChannelEntry::Gotify {
            server: fields.take("gotify_server"),
            token: fields.take("gotify_token"),
            priority: fields.take("gotify_priority"),
        },
        "pushover" => ChannelEntry::Pushover {
            user: fields.take("pushover_user"),
            token: fields.take("pushover_token"),
            priority: fields.take("pushover_priority"),
        },
        "matrix" => ChannelEntry::Matrix {
            server: fields.take("matrix_server"),
            room: fields.take("matrix_room"),
            token: fields.take("matrix_token"),
        },
        "email" => ChannelEntry::Email {
            address: fields.take("address"),
        },
        other => return bad_request(&format!("'{other}' is not a kind of channel")),
    };
    let reply = app
        .helper
        .call(Call::AddAlertChannel {
            session: who.session.clone(),
            csrf: fields.take("csrf"),
            channel,
            events: fields.events,
        })
        .await;
    alerts_reply(&app, &who, reply, "/alerts?done=added").await
}

/// Saves the events a channel's Events dialog ticks.
pub(super) async fn set_events(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let mut fields = match Fields::of(form) {
        Ok(fields) => fields,
        Err(problem) => return bad_request(&problem),
    };
    let id = match fields.take("id").parse::<u32>() {
        Ok(id) => id,
        Err(error) => return bad_request(&format!("the channel's ID: {error}")),
    };
    let reply = app
        .helper
        .call(Call::SetChannelEvents {
            session: who.session.clone(),
            csrf: fields.take("csrf"),
            id,
            events: fields.events,
        })
        .await;
    alerts_reply(&app, &who, reply, "/alerts?done=events").await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn a_dialog_sends_single_fields_and_ticks() {
        let mut fields = Fields::of(pairs(&[
            ("csrf", "c"),
            ("kind", "webhook"),
            ("live", "connected"),
            ("live", "disconnected"),
            ("action", "vpn.user.add"),
        ]))
        .unwrap();
        assert_eq!(fields.take("kind"), "webhook");
        assert_eq!(fields.take("url"), "");
        assert_eq!(fields.events.live, [Live::Connected, Live::Disconnected]);
        assert_eq!(fields.events.actions, ["vpn.user.add"]);
        assert!(Fields::of(pairs(&[("live", "nothing")])).is_err());
        assert!(Fields::of(pairs(&[("csrf", "a"), ("csrf", "b")])).is_err());
    }

    #[test]
    fn a_new_choice_ticks_the_defaults_and_only_owners_see_actions() {
        let owner = event_ticks(None, true);
        let ticked: Vec<&str> = owner
            .live
            .iter()
            .filter(|tick| tick.checked)
            .map(|tick| tick.key)
            .collect();
        assert_eq!(ticked, ["connected", "disconnected", "sign_in_failed"]);
        let users = owner
            .areas
            .iter()
            .find(|area| area.words == "VPN users, groups and sessions")
            .unwrap();
        assert_eq!(users.ticked, 2);
        assert!(
            owner
                .areas
                .iter()
                .flat_map(|area| &area.actions)
                .all(|action| action.key != audit_actions::ALERT_SEND)
        );
        assert!(event_ticks(None, false).areas.is_empty());
        let none = event_ticks(Some(&Events::default()), true);
        assert!(none.live.iter().all(|tick| !tick.checked));
        assert_eq!(events_label(None), "Takes no events until you choose them");
        assert_eq!(
            events_label(Some(&Events::defaults(true))),
            "Takes 5 events"
        );
    }

    #[test]
    fn the_priority_pickers_start_on_8_and_normal_without_emergency() {
        let gotify = gotify_priorities();
        let values: Vec<&str> = gotify.iter().map(|choice| choice.value.as_str()).collect();
        assert_eq!(
            values,
            ["", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10"]
        );
        let chosen: Vec<&str> = gotify
            .iter()
            .filter(|choice| choice.selected)
            .map(|choice| choice.value.as_str())
            .collect();
        assert_eq!(chosen, ["8"]);
        let pushover = pushover_priorities();
        let named: Vec<(&str, &str, bool)> = pushover
            .iter()
            .map(|choice| {
                (
                    choice.value.as_str(),
                    choice.label.as_str(),
                    choice.selected,
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("-2", "Lowest", false),
                ("-1", "Low", false),
                ("0", "Normal", true),
                ("1", "High", false)
            ]
        );
    }
}
