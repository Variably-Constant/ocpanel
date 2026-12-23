//! Suricata's intrusion detection on the panel: muting a signature from its
//! alert on Live events, and the Settings page's Intrusion detection tab,
//! which offers the families of the rules in force as checkboxes and shows
//! the rules and the muted signatures, each unmuted in a modal dialog.

use super::*;
use crate::protocol::IntrusionsView;

/// The Intrusion detection tab's slug, where an unmute comes back to.
pub(super) const TAB: &str = "intrusion-detection";

/// A checkbox of the families setting.
#[derive(Debug)]
pub(super) struct SettingBox {
    pub(super) value: String,
    /// How many of the rules in force are of the family, in words; empty
    /// for a stored family the rules no longer have.
    pub(super) rules: String,
    pub(super) checked: bool,
}

/// What the Intrusion detection tab shows below its settings.
pub(super) struct IntrusionsCard {
    /// What the rules card says: whether Suricata runs and with what rules.
    pub(super) status: String,
    /// Why the last check of ET Open failed; none when it worked.
    pub(super) problem: Option<String>,
    pub(super) muted: Vec<MutedRow>,
    families: BTreeMap<String, u64>,
}

/// A muted signature as the tab lists it.
pub(super) struct MutedRow {
    pub(super) sid: u64,
    pub(super) signature: String,
    pub(super) by: String,
    pub(super) at: Stamp,
}

impl IntrusionsCard {
    /// The active rules of each family of the rules in force.
    pub(super) fn families(&self) -> &BTreeMap<String, u64> {
        &self.families
    }
}

/// The tab's cards from the helper's view at `now`.
fn card_of(view: IntrusionsView, now: u64) -> IntrusionsCard {
    let (status, problem, families) = match (view.running, view.rules) {
        (false, rules) => (
            "Suricata is off. It starts with the container once intrusion detection is on."
                .to_owned(),
            None,
            match rules {
                Some(rules) => rules.families,
                None => BTreeMap::new(),
            },
        ),
        (true, None) => (
            "Suricata runs without rules until the first download of ET Open finishes.".to_owned(),
            None,
            BTreeMap::new(),
        ),
        (true, Some(rules)) if rules.version.is_empty() => (
            "Suricata runs without rules until a download of ET Open works.".to_owned(),
            rules.problem,
            rules.families,
        ),
        (true, Some(rules)) => (
            format!(
                "ET Open {}: {} rules, downloaded {} ago, checked {} ago.",
                rules.version,
                units::count(rules.rules()),
                span(now.saturating_sub(rules.downloaded)),
                span(now.saturating_sub(rules.checked))
            ),
            rules.problem,
            rules.families,
        ),
    };
    IntrusionsCard {
        status,
        problem,
        muted: view
            .muted
            .into_iter()
            .map(|muted| MutedRow {
                sid: muted.sid,
                signature: muted.signature,
                by: muted.by,
                at: stamp(muted.at),
            })
            .collect(),
        families,
    }
}

/// The Intrusion detection tab's cards, or the response to give instead.
pub(super) async fn card(app: &App, who: &Who) -> Result<IntrusionsCard, Box<Response>> {
    let reply = app
        .helper
        .call(Call::Intrusions {
            session: who.session.clone(),
        })
        .await;
    let view = match reply {
        Ok(Reply::Intrusions { view }) => view,
        Ok(Reply::Denied) => return Err(Box::new(see_other("/login", &[]))),
        Ok(other) => {
            return Err(Box::new(failure(&format!(
                "the helper replied to a request for the intrusion detection with {other:?}"
            ))));
        }
        Err(error) => return Err(Box::new(failure(&error))),
    };
    match clock::now() {
        Ok(now) => Ok(card_of(view, now)),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

/// A checkbox for each family `known` counts rules of and each family the
/// setting's `value` names, checked when it names it, in alphabetical
/// order; or why `value` is not a list of families.
pub(super) fn family_boxes(
    value: &str,
    known: &BTreeMap<String, u64>,
) -> Result<Vec<SettingBox>, String> {
    let chosen = crate::ids::families(value)?;
    let mut names: BTreeSet<&String> = known.keys().collect();
    names.extend(chosen.iter());
    Ok(names
        .into_iter()
        .map(|family| SettingBox {
            value: family.clone(),
            rules: match known.get(family) {
                Some(1) => "1 rule".to_owned(),
                Some(rules) => format!("{} rules", units::count(*rules)),
                None => String::new(),
            },
            checked: chosen.contains(family),
        })
        .collect())
}

/// Checks `boxes` as `typed`, a value the admin submitted, names them; or
/// says why `typed` is not a list of families, leaving them as they are.
pub(super) fn check_typed(boxes: &mut [SettingBox], typed: &str) -> Result<(), String> {
    let chosen = crate::ids::families(typed)?;
    for setting_box in boxes {
        setting_box.checked = chosen.contains(&setting_box.value);
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct MuteForm {
    csrf: String,
    sid: u64,
    /// The Live events filter to come back to.
    #[serde(default)]
    kind: String,
}

/// Mutes a signature from its alert on Live events: its alerts stay off the
/// alert channels and Live events hides them until an admin shows them.
pub(super) async fn mute(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<MuteForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::MuteSignature {
            session: who.session.clone(),
            csrf: form.csrf,
            sid: form.sid,
        })
        .await;
    let kind = match EVENT_FILTERS.iter().find(|(known, _)| *known == form.kind) {
        Some((known, _)) => *known,
        None => "all",
    };
    match reply {
        Ok(Reply::Done) => {
            let page = events_href(kind, false);
            let joint = if page.contains('?') { '&' } else { '?' };
            see_other_to(&format!("{page}{joint}done=muted"))
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            events_view(&app, &who, Some(kind), false, notice).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a signature's mute with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct UnmuteForm {
    csrf: String,
    sid: u64,
}

/// Unmutes a signature from the Intrusion detection tab.
pub(super) async fn unmute(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<UnmuteForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::UnmuteSignature {
            session: who.session.clone(),
            csrf: form.csrf,
            sid: form.sid,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other_to(&format!("/settings/{TAB}?done=unmuted")),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            server_settings_view(&app, &who, notice, Some(TAB)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a signature's unmute with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::RulesState;
    use crate::protocol::MutedView;

    #[test]
    fn the_boxes_offer_known_and_stored_families_checked_as_stored() {
        let known = BTreeMap::from([
            ("ET INFO".to_owned(), 4_545),
            ("GPL ATTACK_RESPONSE".to_owned(), 1),
        ]);
        let boxes = family_boxes("et info,ET GONE", &known).unwrap();
        let shown: Vec<(&str, &str, bool)> = boxes
            .iter()
            .map(|setting_box| {
                (
                    setting_box.value.as_str(),
                    setting_box.rules.as_str(),
                    setting_box.checked,
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("ET GONE", "", true),
                ("ET INFO", "4,545 rules", true),
                ("GPL ATTACK_RESPONSE", "1 rule", false)
            ]
        );
        let mut boxes = boxes;
        check_typed(&mut boxes, "GPL ATTACK_RESPONSE").unwrap();
        assert_eq!(
            boxes
                .iter()
                .filter(|setting_box| setting_box.checked)
                .count(),
            1
        );
        assert!(check_typed(&mut boxes, "not a family list").is_err());
        assert_eq!(
            boxes
                .iter()
                .filter(|setting_box| setting_box.checked)
                .count(),
            1
        );
        assert!(
            family_boxes("not a family list", &known)
                .unwrap_err()
                .contains("is not a rule family")
        );
    }

    #[test]
    fn the_card_says_what_suricata_runs_with() {
        let view = |running, rules| IntrusionsView {
            running,
            rules,
            muted: vec![MutedView {
                sid: 2027757,
                signature: "ET INFO Observed DNS Query to .cloud TLD".to_owned(),
                by: "alex".to_owned(),
                at: 1_000,
            }],
        };
        let rules = RulesState {
            version: "11345".to_owned(),
            downloaded: 1_000,
            checked: 4_600,
            problem: Some("rules.emergingthreats.net cannot be reached".to_owned()),
            families: BTreeMap::from([("ET INFO".to_owned(), 51_837)]),
        };
        let card = card_of(view(true, Some(rules.clone())), 8_200);
        assert_eq!(
            card.status,
            "ET Open 11345: 51,837 rules, downloaded 2 hours ago, checked 1 hour ago."
        );
        assert_eq!(
            card.problem.as_deref(),
            Some("rules.emergingthreats.net cannot be reached")
        );
        assert_eq!(card.muted[0].sid, 2027757);
        assert_eq!(card.families().len(), 1);
        assert!(
            card_of(view(false, Some(rules)), 8_200)
                .status
                .starts_with("Suricata is off.")
        );
        assert!(
            card_of(view(true, None), 8_200)
                .status
                .contains("without rules")
        );
    }
}
