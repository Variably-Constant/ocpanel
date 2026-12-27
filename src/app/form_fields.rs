//! What the panel's longer forms share: a posted form's fields, where a
//! field can repeat, and the days and hours a form sets.

use std::collections::BTreeSet;

use crate::policy::{Day, Minute, Schedule};

/// A posted form's fields in order, where a field can repeat.
#[derive(Default)]
pub(super) struct Fields(pub(super) Vec<(String, String)>);

impl Fields {
    /// Refuses a field not in `known`.
    pub(super) fn only(&self, known: &[&str]) -> Result<(), String> {
        match self
            .0
            .iter()
            .find(|(name, _)| !known.contains(&name.as_str()))
        {
            Some((name, _)) => Err(format!("'{name}' is not a field of this form")),
            None => Ok(()),
        }
    }

    /// The last value of the field `name`; empty when the form has none.
    pub(super) fn one(&self, name: &str) -> &str {
        match self.0.iter().rev().find(|(field, _)| field == name) {
            Some((_, value)) => value,
            None => "",
        }
    }

    /// Every value of the field `name`, in order.
    pub(super) fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }

    /// Whether the form has the field `name`, as a checked box sends it.
    pub(super) fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(field, _)| field == name)
    }
}

/// A day's box in a schedule's fields.
pub(super) struct DayBox {
    /// The form's value: "Monday".
    pub(super) value: &'static str,
    /// The box's words: "Mon".
    pub(super) label: &'static str,
    pub(super) on: bool,
}

/// The days and hours of a form, as its fields start.
pub(super) struct ScheduleFields {
    /// Whether the form starts on a schedule, and not on always.
    pub(super) scheduled: bool,
    pub(super) days: Vec<DayBox>,
    pub(super) start: String,
    pub(super) end: String,
}

impl ScheduleFields {
    /// The fields of `schedule`; none is always.
    pub(super) fn of(schedule: Option<&Schedule>) -> ScheduleFields {
        let no_days = BTreeSet::new();
        let (on, start, end) = match schedule {
            Some(schedule) => (
                &schedule.days,
                schedule.start.to_string(),
                schedule.end.to_string(),
            ),
            None => (&no_days, String::new(), String::new()),
        };
        ScheduleFields {
            scheduled: schedule.is_some(),
            days: Day::ALL
                .into_iter()
                .map(|day| DayBox {
                    value: day.name(),
                    label: &day.name()[..3],
                    on: on.contains(&day),
                })
                .collect(),
            start,
            end,
        }
    }
}

/// The day a schedule's box names.
fn day(value: &str) -> Result<Day, String> {
    Day::ALL
        .into_iter()
        .find(|day| day.name().eq_ignore_ascii_case(value))
        .ok_or_else(|| format!("'{value}' is not a day of the week"))
}

/// The days and hours a posted form names, none for always.
pub(super) fn schedule(fields: &Fields) -> Result<Option<Schedule>, String> {
    match fields.one("when") {
        "always" => Ok(None),
        "scheduled" => Ok(Some(Schedule {
            days: fields.all("day").map(day).collect::<Result<_, _>>()?,
            start: Minute::parse(fields.one("start"))?,
            end: Minute::parse(fields.one("end"))?,
        })),
        other => Err(format!("'{other}' is not always or on a schedule")),
    }
}

#[cfg(test)]
impl Fields {
    /// Fields for a test, as a browser posts them.
    pub(super) fn from_pairs(pairs: &[(&str, &str)]) -> Fields {
        Fields(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        )
    }
}

#[cfg(test)]
impl ScheduleFields {
    /// What a browser posts from the fields as they start.
    pub(super) fn posted(&self) -> Vec<(String, String)> {
        let when = match self.scheduled {
            true => "scheduled",
            false => "always",
        };
        let mut pairs = vec![
            ("when".to_owned(), when.to_owned()),
            ("start".to_owned(), self.start.clone()),
            ("end".to_owned(), self.end.clone()),
        ];
        for day in self.days.iter().filter(|day| day.on) {
            pairs.push(("day".to_owned(), day.value.to_owned()));
        }
        pairs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule_of(pairs: &[(&str, &str)]) -> Result<Option<Schedule>, String> {
        schedule(&Fields::from_pairs(pairs))
    }

    #[test]
    fn a_schedule_takes_its_days_and_hours() {
        let schedule = schedule_of(&[
            ("when", "scheduled"),
            ("day", "Monday"),
            ("day", "friday"),
            ("start", "22:00"),
            ("end", "06:00"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(schedule.days, BTreeSet::from([Day::Monday, Day::Friday]));
        assert_eq!(schedule.start.to_string(), "22:00");
        assert_eq!(schedule.end.to_string(), "06:00");
        assert_eq!(schedule_of(&[("when", "always")]), Ok(None));
        let error = schedule_of(&[("when", "scheduled"), ("day", "Someday")]).unwrap_err();
        assert!(error.contains("not a day"), "{error}");
        let error = schedule_of(&[("when", "sometimes")]).unwrap_err();
        assert!(
            error.contains("'sometimes' is not always or on a schedule"),
            "{error}"
        );
    }

    #[test]
    fn a_schedule_posts_back_unchanged() {
        let nights = Schedule {
            days: BTreeSet::from([Day::Monday, Day::Friday]),
            start: Minute::parse("22:00").unwrap(),
            end: Minute::parse("06:00").unwrap(),
        };
        let fields = ScheduleFields::of(Some(&nights));
        assert_eq!(schedule(&Fields(fields.posted())), Ok(Some(nights)));
        let always = ScheduleFields::of(None);
        assert_eq!(always.days.len(), 7);
        assert_eq!(
            (always.days[0].value, always.days[0].label),
            ("Monday", "Mon")
        );
        assert_eq!(schedule(&Fields(always.posted())), Ok(None));
    }

    #[test]
    fn a_form_refuses_a_field_it_does_not_have() {
        let form = Fields::from_pairs(&[("csrf", "x"), ("action", "allow"), ("color", "red")]);
        let error = form.only(&["csrf", "action"]).unwrap_err();
        assert!(error.contains("'color'"), "{error}");
        assert_eq!(form.only(&["csrf", "action", "color"]), Ok(()));
    }

    #[test]
    fn a_repeated_field_gives_every_value_or_its_last() {
        let form = Fields::from_pairs(&[("day", "Monday"), ("log", "on"), ("day", "Friday")]);
        assert_eq!(form.all("day").collect::<Vec<_>>(), ["Monday", "Friday"]);
        assert_eq!((form.one("day"), form.one("start")), ("Friday", ""));
        assert!(form.has("log") && !form.has("start"));
    }
}
