//! An app's dialog on the panel's Apps page as the browser posts it:
//! url-encoded, or multipart when it includes an icon or a preview image. The
//! images go to the helper first, which keeps them under the names the app's
//! look then gives. Every dialog has the app's extra checks too.

use std::collections::BTreeMap;

use axum::extract::{FromRequest, Multipart};
use axum::http::header::CONTENT_TYPE;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::form_fields::{Fields, ScheduleFields, schedule};
use super::*;
use crate::appchecks::{Checks, DEFAULT_CONFIRM_MINUTES, MAX_CONFIRM_MINUTES};
use crate::protocol::LookForm;

/// What the name of a user's last day field starts with, before the user's
/// name.
const USER_LAST_DAY: &str = "user_last_day:";

/// What the name of a group's last day field starts with, before the group's
/// name.
const GROUP_LAST_DAY: &str = "group_last_day:";

/// The other fields of an app's extra checks.
const CHECK_FIELDS: [&str; 7] = [
    "confirm",
    "confirm_minutes",
    "device",
    "when",
    "day",
    "start",
    "end",
];

/// The text fields of a posted dialog, and the bytes of each image chosen.
#[derive(Default)]
pub(super) struct Posted {
    fields: Fields,
    icon_file: Option<Vec<u8>>,
    preview_file: Option<Vec<u8>>,
}

/// Why a posted dialog gave no look.
pub(super) enum Refused {
    /// The helper refused an image, for the reason given.
    Invalid(String),
    /// The admin's session has ended.
    SignedOut,
    /// The helper did not respond, or replied out of turn.
    Failed(String),
}

impl<S: Send + Sync> FromRequest<S> for Posted {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Posted, Response> {
        let multipart = request
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes().starts_with(b"multipart/form-data"));
        if !multipart {
            let Form(pairs) = Form::<Vec<(String, String)>>::from_request(request, state)
                .await
                .map_err(IntoResponse::into_response)?;
            return Ok(Posted {
                fields: Fields(pairs),
                ..Posted::default()
            });
        }
        let mut form = Multipart::from_request(request, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let mut posted = Posted::default();
        while let Some(field) = form
            .next_field()
            .await
            .map_err(IntoResponse::into_response)?
        {
            let Some(name) = field.name().map(str::to_owned) else {
                return Err(bad_request("the form has a field without a name"));
            };
            let image = match name.as_str() {
                "icon_file" => Some(&mut posted.icon_file),
                "preview_file" => Some(&mut posted.preview_file),
                _ => None,
            };
            match image {
                Some(slot) => {
                    let chosen = field.file_name().is_some_and(|file| !file.is_empty());
                    let bytes = field.bytes().await.map_err(IntoResponse::into_response)?;
                    if chosen && !bytes.is_empty() {
                        *slot = Some(bytes.to_vec());
                    }
                }
                None => {
                    let text = field.text().await.map_err(IntoResponse::into_response)?;
                    posted.fields.0.push((name, text));
                }
            }
        }
        Ok(posted)
    }
}

impl Posted {
    /// The text fields read as `T`, a repeated one by its last value.
    pub(super) fn form<T: DeserializeOwned>(&self) -> Result<T, String> {
        let fields: Map<String, Value> = self
            .fields
            .0
            .iter()
            .map(|(name, value)| (name.clone(), Value::String(value.clone())))
            .collect();
        serde_json::from_value(Value::Object(fields))
            .map_err(|error| format!("the form could not be read: {error}"))
    }

    /// The look the dialog gives the app, each image chosen kept first by
    /// the helper for the admin's session `session`.
    pub(super) async fn look(
        &self,
        app: &App,
        session: &str,
        csrf: &str,
    ) -> Result<LookForm, Refused> {
        let mut look = LookForm {
            description: self.fields.one("description").to_owned(),
            icon: self.fields.one("icon").to_owned(),
            accent: self.fields.one("accent").to_owned(),
            preview: if self.fields.has("preview_remove") {
                String::new()
            } else {
                self.fields.one("preview").to_owned()
            },
        };
        if let Some(bytes) = &self.icon_file {
            let file = app_images::keep(app, session, csrf, "icon", bytes).await?;
            look.icon = format!("image:{file}");
        }
        if let Some(bytes) = &self.preview_file {
            look.preview = app_images::keep(app, session, csrf, "preview", bytes).await?;
        }
        Ok(look)
    }

    /// The extra checks the dialog sets on the app.
    pub(super) fn checks(&self) -> Result<Checks, String> {
        let confirm = match self.fields.one("confirm") {
            "none" => None,
            "confirm" => {
                let minutes = self.fields.one("confirm_minutes").trim();
                Some(minutes.parse().map_err(|error| {
                    format!(
                        "a passkey or code is good for 1 to {MAX_CONFIRM_MINUTES} minutes, not \
                         '{minutes}': {error}"
                    )
                })?)
            }
            other => {
                return Err(format!(
                    "'{other}' does not say whether the app needs a passkey or code"
                ));
            }
        };
        let device = match self.fields.one("device") {
            "none" => false,
            "needed" => true,
            other => {
                return Err(format!(
                    "'{other}' does not say whether the app needs a compliant device"
                ));
            }
        };
        Ok(Checks {
            confirm,
            device,
            hours: schedule(&self.fields)?,
            user_last_days: self.last_days(USER_LAST_DAY),
            group_last_days: self.last_days(GROUP_LAST_DAY),
        })
    }

    /// The last days typed into the fields whose names start with `prefix`,
    /// by the name after it.
    fn last_days(&self, prefix: &str) -> BTreeMap<String, String> {
        self.fields
            .0
            .iter()
            .filter_map(|(field, day)| {
                let name = field.strip_prefix(prefix)?;
                let day = day.trim();
                (!day.is_empty()).then(|| (name.to_owned(), day.to_owned()))
            })
            .collect()
    }

    /// The fields of the app's extra checks as they were posted, for a
    /// dialog that posts them again.
    pub(super) fn check_fields(&self) -> Vec<(String, String)> {
        self.fields
            .0
            .iter()
            .filter(|(name, _)| {
                CHECK_FIELDS.contains(&name.as_str())
                    || name.starts_with(USER_LAST_DAY)
                    || name.starts_with(GROUP_LAST_DAY)
            })
            .cloned()
            .collect()
    }
}

/// An app's extra checks, as its dialog's fields start.
pub(super) struct CheckFields {
    /// Whether the app needs a passkey or code, and for how many minutes one
    /// is good.
    pub(super) confirm: bool,
    pub(super) minutes: u16,
    /// Whether the app needs a compliant device, whether that can be chosen,
    /// and the words beneath.
    pub(super) device: bool,
    pub(super) device_open: bool,
    pub(super) device_hint: String,
    pub(super) hours: ScheduleFields,
    pub(super) last_days: Vec<LastDay>,
}

/// The last day of a user or group an app names, as its field starts.
pub(super) struct LastDay {
    /// The field's name: what it starts with, and the user's or group's name.
    pub(super) field: String,
    /// "User sam" or "Group staff".
    pub(super) label: String,
    /// Empty for none.
    pub(super) day: String,
}

impl CheckFields {
    /// The fields of an app with `checks` that names `users` and `groups`.
    /// `missing` is what has to be set up before an app can need a compliant
    /// device, or what does not work of it; empty for nothing.
    pub(super) fn of(
        checks: &Checks,
        users: &[String],
        groups: &[String],
        missing: &str,
    ) -> CheckFields {
        let ends = [
            ("User", USER_LAST_DAY, users, &checks.user_last_days),
            ("Group", GROUP_LAST_DAY, groups, &checks.group_last_days),
        ];
        CheckFields {
            confirm: checks.confirm.is_some(),
            minutes: match checks.confirm {
                Some(minutes) => minutes,
                None => DEFAULT_CONFIRM_MINUTES,
            },
            device: checks.device,
            device_open: checks.device || missing.is_empty(),
            device_hint: match missing.is_empty() {
                true => {
                    "The user's device has to be compliant in Entra ID and connected to the VPN."
                        .to_owned()
                }
                false => device_check_page::missing_words(missing, checks.device),
            },
            hours: ScheduleFields::of(checks.hours.as_ref()),
            last_days: ends
                .into_iter()
                .flat_map(|(kind, prefix, names, last_days)| {
                    names.iter().map(move |name| LastDay {
                        field: format!("{prefix}{name}"),
                        label: format!("{kind} {name}"),
                        day: match last_days.get(name) {
                            Some(day) => day.clone(),
                            None => String::new(),
                        },
                    })
                })
                .collect(),
        }
    }

    /// The fields of a new app, with `missing` as [`CheckFields::of`] has it.
    pub(super) fn none(missing: &str) -> CheckFields {
        CheckFields::of(&Checks::default(), &[], &[], missing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Day, Minute, Schedule};

    fn posted(pairs: Vec<(String, String)>) -> Posted {
        Posted {
            fields: Fields(pairs),
            ..Posted::default()
        }
    }

    /// What a browser posts from `fields` as they start.
    fn as_posted(fields: &CheckFields) -> Vec<(String, String)> {
        let needed = match fields.confirm {
            true => "confirm",
            false => "none",
        };
        let device = match fields.device {
            true => "needed",
            false => "none",
        };
        let mut pairs = vec![
            ("title".to_owned(), "Wiki".to_owned()),
            ("confirm".to_owned(), needed.to_owned()),
            ("confirm_minutes".to_owned(), fields.minutes.to_string()),
            ("device".to_owned(), device.to_owned()),
        ];
        pairs.extend(fields.hours.posted());
        for row in &fields.last_days {
            pairs.push((row.field.clone(), row.day.clone()));
        }
        pairs
    }

    fn some_checks() -> Checks {
        Checks {
            confirm: Some(90),
            device: true,
            hours: Some(Schedule {
                days: Day::ALL[..5].iter().copied().collect(),
                start: Minute::parse("09:00").unwrap(),
                end: Minute::parse("17:00").unwrap(),
            }),
            user_last_days: BTreeMap::from([("sam".to_owned(), "2027-01-31".to_owned())]),
            group_last_days: BTreeMap::from([("VPN staff".to_owned(), "2027-02-28".to_owned())]),
        }
    }

    #[test]
    fn a_dialog_posts_an_app_s_checks_back_unchanged() {
        let users = ["kim".to_owned(), "sam".to_owned()];
        let groups = ["VPN staff".to_owned()];
        let fields = CheckFields::of(&some_checks(), &users, &groups, "");
        let rows: Vec<(&str, &str, &str)> = fields
            .last_days
            .iter()
            .map(|row| (row.field.as_str(), row.label.as_str(), row.day.as_str()))
            .collect();
        assert_eq!(
            rows,
            [
                ("user_last_day:kim", "User kim", ""),
                ("user_last_day:sam", "User sam", "2027-01-31"),
                ("group_last_day:VPN staff", "Group VPN staff", "2027-02-28"),
            ]
        );
        assert_eq!(posted(as_posted(&fields)).checks(), Ok(some_checks()));
        let new = CheckFields::none("");
        assert_eq!((new.confirm, new.minutes), (false, DEFAULT_CONFIRM_MINUTES));
        assert_eq!((new.device, new.device_open), (false, true));
        assert_eq!(posted(as_posted(&new)).checks(), Ok(Checks::default()));
    }

    #[test]
    fn a_compliant_device_can_be_chosen_once_the_device_check_is_set_up() {
        let unset = "the connection to Microsoft is not set";
        let new = CheckFields::none(unset);
        assert!(!new.device_open);
        assert_eq!(
            new.device_hint,
            "Set the device check up first: the connection to Microsoft is not set."
        );
        let on = CheckFields::of(&some_checks(), &[], &[], unset);
        assert!(on.device && on.device_open);
        assert_eq!(on.device_hint, "The connection to Microsoft is not set.");
        let ready = CheckFields::none("");
        assert!(ready.device_hint.contains("compliant in Entra ID"));
    }

    #[test]
    fn the_checks_alone_are_posted_again() {
        let fields = CheckFields::of(
            &some_checks(),
            &["sam".to_owned()],
            &["VPN staff".to_owned()],
            "",
        );
        let first = posted(as_posted(&fields));
        let again = first.check_fields();
        assert!(again.iter().all(|(name, _)| name != "title"));
        assert_eq!(posted(again).checks(), Ok(some_checks()));
    }

    #[test]
    fn a_dialog_with_checks_it_cannot_have_is_refused() {
        let refusal = |name: &str, value: &str| {
            let mut pairs = as_posted(&CheckFields::none(""));
            pairs.push((name.to_owned(), value.to_owned()));
            posted(pairs).checks()
        };
        for (field, words) in [
            ("confirm", "whether the app needs a passkey or code"),
            ("device", "whether the app needs a compliant device"),
        ] {
            let error = refusal(field, "later").unwrap_err();
            assert!(error.contains(words), "{field}: {error}");
        }
        let pairs = |minutes: &str| {
            let mut pairs = as_posted(&CheckFields::none(""));
            pairs.push(("confirm".to_owned(), "confirm".to_owned()));
            pairs.push(("confirm_minutes".to_owned(), minutes.to_owned()));
            posted(pairs).checks()
        };
        assert_eq!(pairs(" 30 ").unwrap().confirm, Some(30));
        for minutes in ["", "soon", "-1", "70000"] {
            let error = pairs(minutes).unwrap_err();
            assert!(error.contains("1 to 10080 minutes"), "{minutes}: {error}");
        }
        assert!(posted(Vec::new()).checks().is_err());
    }
}
