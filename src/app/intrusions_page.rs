//! Suricata's intrusion detection on the panel: muting a signature from its
//! alert on Live events, and the Settings page's Intrusion detection tab,
//! which offers the families of the rules in force as checkboxes and with an
//! action each, and shows the rules, whether Suricata runs, and the muted
//! signatures, each unmuted in a modal dialog.

use super::*;
use crate::ids::{Action, Checking, Found, Unmet};
use crate::protocol::{IntrusionsView, SuricataView};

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

/// A rule family with the choices of what happens beside its alerts.
pub(super) struct FamilyChoice {
    pub(super) family: String,
    /// How many of the rules in force are of the family, as [`SettingBox`]
    /// has it.
    pub(super) rules: String,
    pub(super) choices: Vec<SettingChoice>,
}

/// The families of the actions setting, each group in alphabetical order.
pub(super) struct FamilyChoices {
    /// Those whose matches do more than alert.
    pub(super) acting: Vec<FamilyChoice>,
    /// The rest, which the page folds away.
    pub(super) alerting: Vec<FamilyChoice>,
}

impl FamilyChoices {
    /// A choice for each family `known` counts rules of and each family the
    /// setting's `value` names; or why `value` is not a list of families with
    /// their actions.
    pub(super) fn of(value: &str, known: &BTreeMap<String, u64>) -> Result<FamilyChoices, String> {
        let chosen = crate::ids::actions(value)?;
        let mut names: BTreeSet<&String> = known.keys().collect();
        names.extend(chosen.keys());
        let (acting, alerting) = names
            .into_iter()
            .map(|family| FamilyChoice {
                family: family.clone(),
                rules: rules_words(known.get(family)),
                choices: action_choices(family, chosen.get(family).copied()),
            })
            .partition(|choice| chosen.contains_key(&choice.family));
        Ok(FamilyChoices { acting, alerting })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.acting.is_empty() && self.alerting.is_empty()
    }

    /// How many families only alert, in words.
    pub(super) fn folded(&self) -> String {
        match self.alerting.len() {
            1 => "1 family".to_owned(),
            count => format!("{count} families"),
        }
    }

    /// Selects what `typed`, a value the admin submitted, names; or says why
    /// it is not a list of families with their actions, leaving the choices
    /// as they are.
    pub(super) fn select_typed(&mut self, typed: &str) -> Result<(), String> {
        let chosen = crate::ids::actions(typed)?;
        for choice in self.acting.iter_mut().chain(&mut self.alerting) {
            choice.choices = action_choices(&choice.family, chosen.get(&choice.family).copied());
        }
        Ok(())
    }
}

/// The options of the family `family`, with `chosen` selected: only to alert,
/// or one of the actions, whose value names the family too.
fn action_choices(family: &str, chosen: Option<Action>) -> Vec<SettingChoice> {
    std::iter::once(None)
        .chain(Action::ALL.map(Some))
        .map(|action| {
            let (value, label) = match action {
                None => (String::new(), "Only alert"),
                Some(action) => (
                    format!("{family}={}", action.key()),
                    match action {
                        Action::Block => "Block",
                        Action::Disconnect => "Block and disconnect",
                        Action::Lock => "Block and lock",
                    },
                ),
            };
            SettingChoice {
                value,
                label: label.to_owned(),
                selected: action == chosen,
            }
        })
        .collect()
}

/// How many rules in force a family has, in words; empty for a family they
/// have none of.
fn rules_words(rules: Option<&u64>) -> String {
    match rules {
        Some(1) => "1 rule".to_owned(),
        Some(rules) => format!("{} rules", units::count(*rules)),
        None => String::new(),
    }
}

/// What the Intrusion detection tab shows below its settings.
pub(super) struct IntrusionsCard {
    /// What the rules card says: whether Suricata runs and with what rules,
    /// and that it blocks, a paragraph each.
    pub(super) status: Vec<String>,
    /// What keeps packets from being checked or users from being acted on.
    pub(super) notes: Vec<CardNote>,
    /// The command that installs Suricata, on a plain host without it.
    pub(super) install: Option<String>,
    /// Why the last check of ET Open failed; none when it worked.
    pub(super) problem: Option<String>,
    pub(super) muted: Vec<MutedRow>,
    families: BTreeMap<String, u64>,
}

/// A callout of the rules card, with its class.
pub(super) struct CardNote {
    pub(super) class: &'static str,
    pub(super) text: String,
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

/// The callouts on Suricata as `suricata` has it at `now`: that it checks no
/// packets, not all of them, or that this is unknown, and what of IDS_ACTIONS
/// this server cannot do.
fn notes_of(suricata: &SuricataView, now: u64) -> Vec<CardNote> {
    let note = |class, text: String| CardNote { class, text };
    let state = match &suricata.found {
        Ok(found) => state_note(found, suricata.why.as_deref(), now),
        Err(problem) => Some(note(
            "callout-warn",
            format!("Whether Suricata runs is unknown: {problem}"),
        )),
    };
    let unmet = suricata.unmet.map(|unmet| {
        note(
            "callout-warn",
            match unmet {
                Unmet::Blocking => {
                    "This server's kernel has no packet queues, so Suricata cannot block. It \
                     only alerts."
                }
                Unmet::Users => {
                    "This server's kernel cannot check where packets from the tunnels come \
                     from, so no user is disconnected or locked."
                }
            }
            .to_owned(),
        )
    });
    state.into_iter().chain(unmet).collect()
}

/// The callout on Suricata as `found` at `now`: that it checks no packets,
/// with `why` it cannot start, or not all of them, and what happens to those;
/// none while it checks all.
fn state_note(found: &Found, why: Option<&str>, now: u64) -> Option<CardNote> {
    let unchecked = found.unchecked();
    let passes = unchecked.passes();
    let (class, text) = match found.checking {
        Checking::Runs { full: false } => return None,
        Checking::Runs { full: true } => (
            "callout-warn",
            format!(
                "More VPN traffic arrives than Suricata can check. {}",
                match unchecked.drops() {
                    true => "The rest is dropped, which slows connections down.",
                    false => "The rest passes unchecked.",
                }
            ),
        ),
        Checking::Starts => (
            "callout-warn",
            format!(
                "Suricata is loading its rules, which takes about half a minute. {passes} until \
                 then."
            ),
        ),
        Checking::Stopped { at, status } => (
            "callout-bad",
            format!(
                "Suricata stopped {} ago with exit status {status}. {passes} until it runs again.",
                span(now.saturating_sub(at))
            ),
        ),
        Checking::Unable => (
            "callout-bad",
            format!(
                "Suricata does not run. {passes} until it does.{}",
                match why {
                    Some(why) => format!(" Reason: {why}"),
                    None => String::new(),
                }
            ),
        ),
    };
    Some(CardNote { class, text })
}

/// What the card says of the packets while Suricata runs and its rules block;
/// none otherwise.
fn blocking_words(found: &Found) -> Option<String> {
    let Checking::Runs { .. } = found.checking else {
        return None;
    };
    let waits =
        "Each packet waits for Suricata, which blocks what the rules of the chosen families match.";
    found.blocking.map(|unchecked| match unchecked.drops() {
        true => format!("{waits} A packet that it cannot check is dropped."),
        false => waits.to_owned(),
    })
}

/// What the card says while Suricata is off; `install` is the command that
/// installs it on a plain host without it.
fn off_words(on_host: bool, install: Option<&String>) -> &'static str {
    match (on_host, install) {
        (false, _) => {
            "Suricata is off. It starts with the container once intrusion detection is on."
        }
        (true, None) => "Suricata is off. It starts once intrusion detection is on.",
        (true, Some(_command)) => {
            "Suricata is not installed on this server. Install it before you turn intrusion \
             detection on:"
        }
    }
}

/// The tab's cards from the helper's view at `now`, on a plain host or in the
/// image.
fn card_of(view: IntrusionsView, now: u64, on_host: bool) -> IntrusionsCard {
    let notes = match &view.suricata {
        Some(suricata) => notes_of(suricata, now),
        None => Vec::new(),
    };
    let (blocking, unable) = match &view.suricata {
        Some(SuricataView {
            found: Ok(found), ..
        }) => (blocking_words(found), found.checking == Checking::Unable),
        Some(_) | None => (None, false),
    };
    // While Suricata does not run, its callout is all there is to say.
    let without_rules = |words: &str| (!unable).then(|| words.to_owned());
    let (status, problem, families) = match (view.suricata.is_some(), view.rules) {
        (false, rules) => (
            Some(off_words(on_host, view.install.as_ref()).to_owned()),
            None,
            match rules {
                Some(rules) => rules.families,
                None => BTreeMap::new(),
            },
        ),
        (true, None) => (
            without_rules(
                "Suricata runs without rules until the first download of ET Open finishes.",
            ),
            None,
            BTreeMap::new(),
        ),
        (true, Some(rules)) if rules.version.is_empty() => (
            without_rules("Suricata runs without rules until a download of ET Open works."),
            rules.problem,
            rules.families,
        ),
        (true, Some(rules)) => (
            Some(format!(
                "ET Open {}: {} rules, downloaded {} ago, checked {} ago.",
                rules.version,
                units::count(rules.rules()),
                span(now.saturating_sub(rules.downloaded)),
                span(now.saturating_sub(rules.checked))
            )),
            rules.problem,
            rules.families,
        ),
    };
    IntrusionsCard {
        status: status.into_iter().chain(blocking).collect(),
        notes,
        install: match view.suricata {
            Some(_) => None,
            None => view.install,
        },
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
        Ok(now) => Ok(card_of(view, now, app.on_host())),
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
            rules: rules_words(known.get(family)),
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
    /// The kind and the VPN user whose events Live events listed, to come
    /// back to.
    kind: Option<String>,
    user: Option<String>,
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
    let listing = events_page::Listing::of(form.kind.as_deref(), form.user.as_deref(), None);
    match reply {
        Ok(Reply::Done) => see_other_to(&listing.page(&[("done", "muted".to_owned())])),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            events_page::events_view(&app, &who, &listing, None, notice).await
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
    use crate::ids::{RulesState, Unchecked};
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
    fn the_choices_offer_known_and_stored_families_with_what_each_does() {
        let known = BTreeMap::from([
            ("ET INFO".to_owned(), 4_545),
            ("ET MALWARE".to_owned(), 19_542),
            ("ET SQL".to_owned(), 1),
        ]);
        let mut offered = FamilyChoices::of("et malware=lock,ET GONE=block", &known).unwrap();
        let shown = |choices: &[FamilyChoice]| -> Vec<(String, String, String)> {
            choices
                .iter()
                .map(|choice| {
                    let selected: Vec<&SettingChoice> = choice
                        .choices
                        .iter()
                        .filter(|option| option.selected)
                        .collect();
                    assert_eq!((choice.choices.len(), selected.len()), (4, 1));
                    (
                        choice.family.clone(),
                        choice.rules.clone(),
                        format!("{} ({})", selected[0].label, selected[0].value),
                    )
                })
                .collect()
        };
        let row = |family: &str, rules: &str, selected: &str| {
            (family.to_owned(), rules.to_owned(), selected.to_owned())
        };
        assert_eq!(
            shown(&offered.acting),
            [
                row("ET GONE", "", "Block (ET GONE=block)"),
                row(
                    "ET MALWARE",
                    "19,542 rules",
                    "Block and lock (ET MALWARE=lock)"
                ),
            ]
        );
        assert_eq!(
            shown(&offered.alerting),
            [
                row("ET INFO", "4,545 rules", "Only alert ()"),
                row("ET SQL", "1 rule", "Only alert ()"),
            ]
        );
        assert_eq!(offered.folded(), "2 families");
        offered.select_typed("ET SQL=disconnect").unwrap();
        assert_eq!(
            shown(&offered.alerting)[1].2,
            "Block and disconnect (ET SQL=disconnect)"
        );
        assert_eq!(shown(&offered.acting)[1].2, "Only alert ()");
        assert!(offered.select_typed("ET SQL=stop").is_err());
        assert_eq!(
            shown(&offered.alerting)[1].2,
            "Block and disconnect (ET SQL=disconnect)"
        );
        assert!(FamilyChoices::of("ET SQL", &known).is_err());
        assert!(
            FamilyChoices::of("", &BTreeMap::new())
                .is_ok_and(|none| none.is_empty() && none.folded() == "0 families")
        );
    }

    #[test]
    fn the_card_says_what_happens_to_packets_suricata_does_not_check_and_when_each_waits() {
        let card = |found: Result<Found, String>, unmet| {
            card_of(
                IntrusionsView {
                    suricata: Some(SuricataView {
                        found,
                        why: None,
                        unmet,
                    }),
                    install: None,
                    rules: None,
                    muted: Vec::new(),
                },
                8_200,
                false,
            )
        };
        let runs = Checking::Runs { full: false };
        let only_alerts = Ok(Found {
            checking: runs,
            blocking: None,
        });
        let watching = card(only_alerts.clone(), None);
        assert_eq!((watching.status.len(), watching.notes.len()), (1, 0));
        let unable = card(only_alerts, Some(Unmet::Blocking));
        assert_eq!((unable.status.len(), unable.notes.len()), (1, 1));
        assert!(unable.notes[0].text.contains("so Suricata cannot block."));
        let unknown = card(Err("no table".to_owned()), None);
        assert_eq!((unknown.status.len(), unknown.notes.len()), (1, 1));
        assert!(unknown.notes[0].text.ends_with("is unknown: no table"));

        let stopped = Checking::Stopped {
            at: 1_000,
            status: 137,
        };
        for (unchecked, waits, [full, starts, ended]) in [
            (
                Unchecked::Pass,
                "what the rules of the chosen families match.",
                [
                    "than Suricata can check. The rest passes unchecked.",
                    "half a minute. VPN traffic passes unchecked until then.",
                    "exit status 137. VPN traffic passes unchecked until it runs again.",
                ],
            ),
            (
                Unchecked::Drop,
                "families match. A packet that it cannot check is dropped.",
                [
                    "than Suricata can check. The rest is dropped, which slows connections down.",
                    "half a minute. Only VPN traffic to and from this server passes until then.",
                    "Only VPN traffic to and from this server passes until it runs again.",
                ],
            ),
            (
                Unchecked::DropAll,
                "families match. A packet that it cannot check is dropped.",
                [
                    "than Suricata can check. The rest is dropped, which slows connections down.",
                    "half a minute. No VPN traffic passes until then.",
                    "exit status 137. No VPN traffic passes until it runs again.",
                ],
            ),
        ] {
            let found = |checking| {
                Ok(Found {
                    checking,
                    blocking: Some(unchecked),
                })
            };
            let blocking = card(found(runs), None);
            assert_eq!((blocking.status.len(), blocking.notes.len()), (2, 0));
            assert!(blocking.status[1].starts_with("Each packet waits for Suricata"));
            assert!(blocking.status[1].ends_with(waits));
            for (checking, class, words) in [
                (Checking::Runs { full: true }, "callout-warn", full),
                (Checking::Starts, "callout-warn", starts),
                (stopped, "callout-bad", ended),
            ] {
                let card = card(found(checking), Some(Unmet::Users));
                assert_eq!(card.notes.len(), 2);
                assert_eq!(card.notes[0].class, class);
                assert!(
                    card.notes[0].text.ends_with(words),
                    "{}",
                    card.notes[0].text
                );
                assert!(card.notes[1].text.contains("so no user is disconnected"));
            }
        }
    }

    #[test]
    fn the_card_says_what_suricata_runs_with() {
        let view = |running: bool, rules| IntrusionsView {
            suricata: running.then_some(SuricataView {
                found: Ok(Found {
                    checking: Checking::Runs { full: false },
                    blocking: None,
                }),
                why: None,
                unmet: None,
            }),
            install: None,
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
            problem: Some("cannot connect to rules.emergingthreats.net".to_owned()),
            families: BTreeMap::from([("ET INFO".to_owned(), 51_837)]),
        };
        let card = card_of(view(true, Some(rules.clone())), 8_200, false);
        assert_eq!(
            card.status,
            ["ET Open 11345: 51,837 rules, downloaded 2 hours ago, checked 1 hour ago."]
        );
        assert_eq!(
            card.problem.as_deref(),
            Some("cannot connect to rules.emergingthreats.net")
        );
        assert_eq!(card.muted[0].sid, 2027757);
        assert_eq!(card.families().len(), 1);
        let off = card_of(view(false, Some(rules)), 8_200, false);
        assert_eq!(
            off.status,
            ["Suricata is off. It starts with the container once intrusion detection is on."]
        );
        let first = card_of(view(true, None), 8_200, false);
        assert!(first.status[0].contains("without rules"));
    }

    #[test]
    fn a_plain_host_is_told_how_to_install_suricata_and_why_it_does_not_run() {
        let off = |install: Option<&str>| {
            card_of(
                IntrusionsView {
                    suricata: None,
                    install: install.map(str::to_owned),
                    rules: None,
                    muted: Vec::new(),
                },
                8_200,
                true,
            )
        };
        let installed = off(None);
        assert_eq!(
            installed.status,
            ["Suricata is off. It starts once intrusion detection is on."]
        );
        assert_eq!(installed.install, None);
        let missing = off(Some("sudo apt install suricata"));
        assert!(missing.status[0].starts_with("Suricata is not installed on this server."));
        assert_eq!(
            missing.install.as_deref(),
            Some("sudo apt install suricata")
        );

        let unable = card_of(
            IntrusionsView {
                suricata: Some(SuricataView {
                    found: Ok(Found {
                        checking: Checking::Unable,
                        blocking: Some(Unchecked::Drop),
                    }),
                    why: Some("its service ocpanel-ids does not run.".to_owned()),
                    unmet: None,
                }),
                install: Some("sudo apt install suricata".to_owned()),
                rules: None,
                muted: Vec::new(),
            },
            8_200,
            true,
        );
        assert_eq!(unable.status, Vec::<String>::new());
        assert_eq!((unable.notes.len(), unable.install), (1, None));
        assert_eq!(unable.notes[0].class, "callout-bad");
        assert_eq!(
            unable.notes[0].text,
            "Suricata does not run. Only VPN traffic to and from this server passes until it \
             does. Reason: its service ocpanel-ids does not run."
        );
    }
}
