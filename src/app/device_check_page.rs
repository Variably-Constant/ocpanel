//! The device check on the panel: the Settings page's Device check tab, with
//! the last check, the devices' CA, the groups that need a compliant device
//! and the devices themselves, for owners; and the card on a group's settings
//! page that sets whether its members need one.

use axum::extract::Multipart;

use super::*;
use crate::devicecheck::{CA_OPTION, SessionDevice, Standing as Rating};
use crate::protocol::{DeviceCa, DeviceCheckView, DeviceNeedView, SeenDevice};

/// The Device check tab's slug, where its forms come back to.
pub(super) const TAB: &str = "device-check";

/// The largest form that sets the devices' CA, in bytes: half of the largest
/// message to the helper, where a line end takes twice its size.
pub(super) const MAX_CA_FORM: usize = (crate::protocol::MAX_MESSAGE / 2) as usize;

/// What the Device check tab shows below its settings.
pub(super) struct DeviceCheckCard {
    /// The minutes between checks of the connected devices.
    pub(super) minutes: u64,
    /// When the last check ran, and what it found, in words; or why none
    /// runs.
    pub(super) checked: Option<Stamp>,
    pub(super) status: String,
    /// What keeps devices from being checked, a sentence each.
    pub(super) problems: Vec<String>,
    /// Whether the connection to Microsoft is set, so a check can run now.
    pub(super) connected: bool,
    pub(super) ca: Option<CaCard>,
    /// The groups whose members need a compliant device.
    pub(super) groups: Vec<String>,
    /// The apps that open only on one.
    pub(super) apps: Vec<AppRow>,
    /// How many devices there are, in words.
    pub(super) summary: String,
    pub(super) devices: Vec<SeenRow>,
    /// The pages before and after this one, if any.
    pub(super) previous: Option<String>,
    pub(super) next: Option<String>,
}

impl DeviceCheckCard {
    /// Whether the tab may change the devices' CA: not while ocserv's
    /// configuration names a file of the admin's.
    pub(super) fn changes_ca(&self) -> bool {
        self.ca.as_ref().is_none_or(|ca| ca.elsewhere.is_none())
    }
}

/// An app that opens only on a compliant device, as the tab lists it.
pub(super) struct AppRow {
    pub(super) title: String,
    /// Its kind and name, such as "Web app wiki".
    pub(super) name: String,
}

/// The devices' CA as the tab shows it.
pub(super) struct CaCard {
    pub(super) certificates: Vec<CaRow>,
    /// Why its file cannot be read; none when it can.
    pub(super) problem: Option<String>,
    /// The admin's own file, when ocserv's configuration names one.
    pub(super) elsewhere: Option<String>,
    /// The line ocserv's configuration needs; none when it has it.
    pub(super) line: Option<String>,
}

/// One certificate of the devices' CA.
pub(super) struct CaRow {
    pub(super) name: String,
    pub(super) ends: Stamp,
    /// Whether it ended, so it vouches for no device any longer.
    pub(super) ended: bool,
}

/// A device as the tab lists it.
pub(super) struct SeenRow {
    /// Its display name, else its ID in Entra ID.
    pub(super) name: String,
    /// Its ID, when `name` is not the ID.
    pub(super) id: Option<String>,
    pub(super) system: String,
    /// How Entra ID lists it: the pill's class and words.
    pub(super) class: &'static str,
    pub(super) rating: &'static str,
    /// The VPN user who last connected with it.
    pub(super) user: Option<String>,
    pub(super) connected: bool,
    pub(super) at: Stamp,
}

/// The pill's class and words for a device Entra ID lists as `standing`,
/// which is `compliant` now or not.
fn rating(standing: Rating, compliant: bool) -> (&'static str, &'static str) {
    match standing {
        Rating::Compliant { .. } if compliant => ("pill-ok", "Compliant"),
        Rating::Compliant { .. } => ("pill-bad", "Compliance ended"),
        Rating::NotCompliant => ("pill-bad", "Not compliant"),
        Rating::Unrated => ("pill-bad", "No compliance result"),
        Rating::Disabled => ("pill-bad", "Disabled"),
        Rating::Missing => ("pill-bad", "Not in Entra ID"),
    }
}

fn seen_row(seen: SeenDevice) -> SeenRow {
    let name = seen.found.called(&seen.id).to_owned();
    let id = seen.id.to_string();
    let (class, rating) = rating(seen.found.standing, seen.compliant);
    SeenRow {
        id: (name != id).then_some(id),
        name,
        system: seen.found.system,
        class,
        rating,
        user: seen.user,
        connected: seen.connected,
        at: stamp(seen.found.at),
    }
}

/// The devices' CA, `ca`, as the tab shows it at `now`.
fn ca_card(ca: DeviceCa, now: u64) -> CaCard {
    let (certificates, problem) = match ca.certificates {
        Ok(certificates) => (
            certificates
                .into_iter()
                .map(|facts| CaRow {
                    name: facts.subject,
                    ends: stamp(facts.not_after),
                    ended: facts.not_after <= now,
                })
                .collect(),
            None,
        ),
        Err(problem) => (Vec::new(), Some(sentence(&problem))),
    };
    CaCard {
        certificates,
        problem,
        line: (!ca.named).then(|| format!("{CA_OPTION} = {}", ca.file)),
        elsewhere: (!ca.own).then_some(ca.file),
    }
}

/// The address of the page `number`, counted from 1, of the devices.
fn page_href(number: usize) -> String {
    format!("/settings/{TAB}?page={number}")
}

/// The tab's cards from the helper's view at `now`.
fn card_of(view: DeviceCheckView, now: u64) -> DeviceCheckCard {
    let connected = view.unset.is_none();
    let mut problems = Vec::new();
    let (checked, status) = match (view.unset, view.last) {
        (Some(why), _) => (None, sentence(&why)),
        (None, None) => (None, "Not checked yet.".to_owned()),
        (None, Some((at, found))) => {
            let status = match found {
                Ok(0) => "The connection to Microsoft works.".to_owned(),
                Ok(1) => "Looked up 1 device.".to_owned(),
                Ok(count) => format!("Looked up {count} devices."),
                Err(why) => {
                    problems.push(format!(
                        "{} Results up to 24 hours old are used until it works.",
                        sentence(&why)
                    ));
                    "It failed.".to_owned()
                }
            };
            (Some(stamp(at)), status)
        }
    };
    if view.unsupported {
        problems.push(
            "This server's ocserv does not pass device certificates on, so no device can be \
             checked. ocserv from packages.ocpanel.app does."
                .to_owned(),
        );
    }
    let counted = match view.total {
        1 => "1 device".to_owned(),
        total => format!("{total} devices"),
    };
    DeviceCheckCard {
        minutes: view.minutes,
        checked,
        status,
        problems,
        connected,
        ca: view.ca.map(|ca| ca_card(ca, now)),
        groups: view.groups,
        apps: view
            .apps
            .into_iter()
            .map(|(name, title)| AppRow {
                title,
                name: capitalized(name.trim_start_matches("the ")),
            })
            .collect(),
        summary: match view.not_compliant {
            0 => format!("{counted} in the last 24 hours"),
            refused => format!("{counted} in the last 24 hours, {refused} not compliant"),
        },
        devices: view.devices.into_iter().map(seen_row).collect(),
        previous: (view.page > 0).then(|| page_href(view.page)),
        next: (view.page + 1 < view.pages).then(|| page_href(view.page + 2)),
    }
}

/// The Device check tab's cards with the page `page` of the devices, counted
/// from 0; else the response to give instead.
pub(super) async fn card(
    app: &App,
    who: &Who,
    page: usize,
) -> Result<DeviceCheckCard, Box<Response>> {
    let reply = app
        .helper
        .call(Call::DeviceCheck {
            session: who.session.clone(),
            page,
        })
        .await;
    let view = match reply {
        Ok(Reply::DeviceCheck { view }) => *view,
        Ok(Reply::Denied) => return Err(Box::new(see_other("/login", &[]))),
        Ok(Reply::Invalid { message }) => {
            return Err(Box::new(plain(StatusCode::FORBIDDEN, &sentence(&message))));
        }
        Ok(other) => {
            return Err(Box::new(failure(&format!(
                "the helper replied to a request for the device check with {other:?}"
            ))));
        }
        Err(error) => return Err(Box::new(failure(&error))),
    };
    match clock::now() {
        Ok(now) => Ok(card_of(view, now)),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

/// A connected session's device on the Sessions page.
pub(super) struct SessionDeviceRow {
    pub(super) name: String,
    pub(super) class: &'static str,
    pub(super) rating: &'static str,
}

pub(super) fn session_device(device: &SessionDevice) -> SessionDeviceRow {
    let (class, rating) = match device.compliant {
        Some(true) => ("pill-ok", "Compliant"),
        Some(false) => ("pill-bad", "Not compliant"),
        None => ("pill-mute", "Not checked"),
    };
    SessionDeviceRow {
        name: device.name.clone(),
        class,
        rating,
    }
}

/// The tab again with the helper's refusal, `message`.
async fn refused(app: &App, who: &Who, message: &str) -> Response {
    let notice = Some(Notice::refused(sentence(message)));
    server_settings_view(app, who, notice, Some(TAB)).await
}

/// The response to a change on the tab that the helper replied `reply` to:
/// the tab with the notice `done` names, or with the refusal.
async fn finished(app: &App, who: &Who, reply: Result<Reply, String>, done: &str) -> Response {
    match reply {
        Ok(Reply::Done) => see_other_to(&format!("/settings/{TAB}?done={done}")),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => refused(app, who, &message).await,
        Ok(other) => failure(&format!(
            "the helper replied to a change of the device check with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// A form on the tab that sends nothing but its token.
#[derive(Deserialize)]
pub(super) struct TokenForm {
    csrf: String,
}

/// Checks the connected devices now.
pub(super) async fn check_now(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::CheckDevices {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    finished(&app, &who, reply, "devices-checked").await
}

/// The certificate in `file`, a file the admin chose, in PEM. A file in DER
/// starts with a sequence whose length takes two bytes.
fn pem_of(file: &[u8]) -> Result<String, String> {
    if file.starts_with(&[0x30, 0x82]) {
        return Ok(crate::kit::certificate_pem(file));
    }
    String::from_utf8(file.to_vec())
        .map_err(|error| format!("the file is neither PEM nor DER: {error}"))
}

/// Sets the devices' CA to the certificates the form's text and its file
/// have.
pub(super) async fn set_ca(
    State(app): State<App>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let mut csrf = None;
    let mut certificate = String::new();
    loop {
        let field = match form.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(error) => return error.into_response(),
        };
        let name = field.name().map(str::to_owned);
        let bytes = match field.bytes().await {
            Ok(bytes) => bytes,
            Err(error) => return error.into_response(),
        };
        let text = match pem_of(&bytes) {
            Ok(text) => text,
            Err(problem) => return refused(&app, &who, &problem).await,
        };
        match name.as_deref() {
            Some("csrf") => csrf = Some(text),
            Some("certificate" | "file") => {
                certificate.push_str(&text);
                certificate.push('\n');
            }
            Some(_) | None => return bad_request("the form has a field it should not have"),
        }
    }
    let Some(csrf) = csrf else {
        return bad_request("the form had no CSRF token");
    };
    if certificate.trim().is_empty() {
        return refused(
            &app,
            &who,
            "paste the CA's certificate, or choose the file with it",
        )
        .await;
    }
    let reply = app
        .helper
        .call(Call::SetDeviceCa {
            session: who.session.clone(),
            csrf,
            certificate: Some(certificate),
        })
        .await;
    finished(&app, &who, reply, "device-ca").await
}

/// Removes the devices' CA.
pub(super) async fn remove_ca(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::SetDeviceCa {
            session: who.session.clone(),
            csrf: form.csrf,
            certificate: None,
        })
        .await;
    finished(&app, &who, reply, "device-ca-removed").await
}

/// Whether a group's members need a compliant device, as its settings page
/// shows it.
pub(super) struct DeviceNeedCard {
    pub(super) needed: bool,
    /// What has to be set up first, or why devices cannot be checked while
    /// the group needs one; none when neither.
    pub(super) missing: Option<String>,
    /// The form's address.
    pub(super) action: String,
}

/// What a page says beside a need for a compliant device, which is on when
/// `needed`, of `missing`: what has to be set up first, or what does not work
/// while the need is on.
pub(super) fn missing_words(missing: &str, needed: bool) -> String {
    match needed {
        true => sentence(missing),
        false => format!("Set the device check up first: {}.", clause(missing)),
    }
}

impl DeviceNeedCard {
    fn of(view: DeviceNeedView, group: &str) -> DeviceNeedCard {
        DeviceNeedCard {
            missing: view
                .missing
                .map(|missing| missing_words(&missing, view.needed)),
            needed: view.needed,
            action: format!("/groups/{group}/device"),
        }
    }

    /// Whether the form can change anything. A need can always be turned
    /// off.
    pub(super) fn is_open(&self) -> bool {
        self.needed || self.missing.is_none()
    }
}

/// The card on the settings page of the group `group`; else the response to
/// give instead.
pub(super) async fn need_card(
    app: &App,
    who: &Who,
    group: &str,
) -> Result<DeviceNeedCard, Box<Response>> {
    let reply = app
        .helper
        .call(Call::DeviceNeed {
            session: who.session.clone(),
            group: group.to_owned(),
        })
        .await;
    match reply {
        Ok(Reply::DeviceNeed { view }) => Ok(DeviceNeedCard::of(view, group)),
        Ok(Reply::Denied) => Err(Box::new(see_other("/login", &[]))),
        Ok(Reply::Invalid { message }) => {
            Err(Box::new(plain(StatusCode::NOT_FOUND, &sentence(&message))))
        }
        Ok(other) => Err(Box::new(failure(&format!(
            "the helper replied to a request for a group's device check with {other:?}"
        )))),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

#[derive(Deserialize)]
pub(super) struct NeedForm {
    csrf: String,
    /// Sent when the box is checked.
    needed: Option<String>,
}

/// Sets whether the members of the group `name` need a compliant device.
pub(super) async fn set_need(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<NeedForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let needed = form.needed.is_some();
    let reply = app
        .helper
        .call(Call::SetDeviceNeed {
            session: who.session.clone(),
            csrf: form.csrf,
            group: name.clone(),
            needed,
        })
        .await;
    match reply {
        Ok(Reply::Done) => {
            let done = match needed {
                true => "device-needed",
                false => "device-not-needed",
            };
            see_other_to(&format!("/groups/{name}?done={done}"))
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            let page = (Owner::Group, name.as_str());
            let tab = Tab::Form(Section::Addresses);
            settings_view(&app, &who, page, tab, notice, None, None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a group's device check with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{self, got};
    use super::*;
    use crate::client::PendingReply;
    use crate::devicecheck::tests::{authority, id};
    use crate::devicecheck::{Found, USED_FOR};
    use crate::server_settings::Apply;

    const NOW: u64 = 1_800_000_000;
    const LAPTOP: &str = "1f0e7a52-9c1d-4b8a-8a39-2f6f6f0c1d2e";

    fn view() -> DeviceCheckView {
        DeviceCheckView {
            unset: None,
            last: None,
            minutes: 5,
            ca: None,
            unsupported: false,
            groups: Vec::new(),
            apps: Vec::new(),
            devices: Vec::new(),
            page: 0,
            pages: 1,
            total: 0,
            not_compliant: 0,
        }
    }

    /// sam's connected device `name`, which Entra ID lists as `standing`.
    fn seen(name: &str, standing: Rating, compliant: bool) -> SeenDevice {
        SeenDevice {
            id: id(LAPTOP),
            found: Found {
                at: NOW - USED_FOR,
                standing,
                name: name.to_owned(),
                system: "Windows 10.0.26100.1".to_owned(),
            },
            compliant,
            user: Some("sam".to_owned()),
            connected: true,
        }
    }

    /// What a helper with one owner, signed in as `token`, replies to
    /// `request`. It takes only `ca` as the devices' CA.
    fn replied(request: Call, ca: &str) -> Reply {
        let taken = |right: bool| match right {
            true => Reply::Done,
            false => Reply::Invalid {
                message: "the helper took something else".to_owned(),
            },
        };
        match request {
            Call::Whoami { session } if session == "token" => testing::owner(),
            Call::ServerSettings { .. } => Reply::ServerSettings {
                settings: Some(
                    SPECS
                        .iter()
                        .map(|spec| Setting {
                            name: spec.name.to_owned(),
                            apply: Apply::Reload,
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
            Call::DeviceCheck { page, .. } => Reply::DeviceCheck {
                view: Box::new(DeviceCheckView {
                    groups: vec!["staff".to_owned()],
                    apps: vec![("the web app wiki".to_owned(), "Company wiki".to_owned())],
                    devices: vec![seen("LAPTOP-7", Rating::NotCompliant, false)],
                    page,
                    pages: 3,
                    total: 120,
                    not_compliant: 7,
                    ..view()
                }),
            },
            Call::CheckDevices { csrf, .. } | Call::SetDeviceNeed { csrf, .. } => {
                taken(csrf == "form-token")
            }
            Call::SetDeviceCa {
                csrf, certificate, ..
            } => taken(csrf == "form-token" && certificate.is_none_or(|text| text == ca)),
            _other => Reply::Denied,
        }
    }

    /// The panel on a port of its own, over the helper of [`replied`].
    async fn panel(ca: &str) -> u16 {
        let ca = ca.to_owned();
        let helper = Helper::new(move |request| -> PendingReply {
            let reply = replied(request, &ca);
            Box::pin(async move { Ok(reply) })
        });
        testing::serve(router(testing::app(helper))).await
    }

    /// The form of the devices' CA with `text` in its field and `file` as the
    /// chosen file, as a browser sends it.
    fn ca_form(text: &str, file: &str) -> Option<(&'static str, String)> {
        let head = "--edge\r\nContent-Disposition: form-data; name=";
        Some((
            "multipart/form-data; boundary=edge",
            format!(
                "{head}\"csrf\"\r\n\r\nform-token\r\n\
                 {head}\"certificate\"\r\n\r\n{text}\r\n\
                 {head}\"file\"; filename=\"ca.pem\"\r\n\
                 Content-Type: application/x-x509-ca-cert\r\n\r\n{file}\r\n--edge--\r\n"
            ),
        ))
    }

    #[test]
    fn the_tab_shows_one_page_of_the_devices_and_leads_to_the_others() {
        testing::run(async {
            let port = panel("").await;
            let (status, _, page) = got(port, "/settings/device-check?page=2", None).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            for part in [
                "120 devices in the last 24 hours, 7 not compliant",
                "LAPTOP-7",
                "<a href=\"/groups/staff\">staff</a>",
                "Company wiki <span class=\"cell-sub\">Web app wiki</span>",
                "href=\"/settings/device-check?page=1\"",
                "href=\"/settings/device-check?page=3\"",
                "action=\"/settings/device-check/check\"",
                "id=\"device-ca-dialog\"",
            ] {
                assert!(page.contains(part), "{part}: {page}");
            }
            assert!(!page.contains("remove-device-ca-dialog"), "{page}");
            let (status, _, other) = got(port, "/settings/dns", None).await;
            assert_eq!(status, StatusCode::OK, "{other}");
            assert!(!other.contains("LAPTOP-7"), "{other}");
        });
    }

    #[test]
    fn the_devices_ca_comes_from_the_forms_field_and_its_file() {
        testing::run(async {
            let first = authority("Devices CA", true);
            let second = authority("Next devices CA", true);
            let port = panel(&format!("{first}\n{second}\n")).await;
            let path = "/settings/device-check/ca";
            let (status, location, page) = got(port, path, ca_form(&first, &second)).await;
            assert_eq!(status, StatusCode::SEE_OTHER, "{page}");
            assert_eq!(location, ["/settings/device-check?done=device-ca"]);
            for (form, notice) in [
                (ca_form("", ""), "Paste the CA"),
                (ca_form(&first, ""), "The helper took something else."),
            ] {
                let (status, _, page) = got(port, path, form).await;
                assert_eq!(status, StatusCode::OK, "{page}");
                assert!(page.contains(notice), "{notice}: {page}");
                assert!(page.contains("LAPTOP-7"), "{page}");
            }
        });
    }

    #[test]
    fn each_form_leads_back_to_its_page_with_what_it_did() {
        testing::run(async {
            let port = panel("").await;
            for (path, more, location) in [
                (
                    "/settings/device-check/check",
                    "",
                    "/settings/device-check?done=devices-checked",
                ),
                (
                    "/settings/device-check/ca/remove",
                    "",
                    "/settings/device-check?done=device-ca-removed",
                ),
                (
                    "/groups/staff/device",
                    "&needed=on",
                    "/groups/staff?done=device-needed",
                ),
                (
                    "/groups/staff/device",
                    "",
                    "/groups/staff?done=device-not-needed",
                ),
            ] {
                let form = (
                    "application/x-www-form-urlencoded",
                    format!("csrf=form-token{more}"),
                );
                let (status, to, page) = got(port, path, Some(form)).await;
                assert_eq!(status, StatusCode::SEE_OTHER, "{path}: {page}");
                assert_eq!(to, [location]);
            }
        });
    }

    #[test]
    fn the_last_check_is_told_with_its_result_or_its_problem() {
        let unset = card_of(
            DeviceCheckView {
                unset: Some("the connection to Microsoft is not set".to_owned()),
                ..view()
            },
            NOW,
        );
        assert!(!unset.connected && unset.checked.is_none());
        assert_eq!(unset.status, "The connection to Microsoft is not set.");
        let unchecked = card_of(view(), NOW);
        assert!(unchecked.connected && unchecked.checked.is_none());
        assert_eq!(unchecked.status, "Not checked yet.");
        for (found, status, problems) in [
            (Ok(0), "The connection to Microsoft works.", Vec::new()),
            (Ok(1), "Looked up 1 device.", Vec::new()),
            (Ok(12), "Looked up 12 devices.", Vec::new()),
            (
                Err("no route".to_owned()),
                "It failed.",
                vec!["No route. Results up to 24 hours old are used until it works."],
            ),
        ] {
            let checked = DeviceCheckView {
                last: Some((NOW - 60, found)),
                ..view()
            };
            let card = card_of(checked, NOW);
            assert!(card.connected && card.checked.is_some());
            assert_eq!(card.status, status);
            assert_eq!(card.problems, problems);
        }
        let unpatched = DeviceCheckView {
            unsupported: true,
            ..view()
        };
        let problems = card_of(unpatched, NOW).problems;
        assert!(problems[0].contains("packages.ocpanel.app"), "{problems:?}");
    }

    #[test]
    fn the_ca_shows_when_it_ends_and_what_ocserv_needs() {
        let facts = crate::kit::certificate_facts(&authority("Devices CA", true)).unwrap();
        let file = "/config/certs/device-ca.pem";
        let ends = facts.not_after;
        let own = DeviceCa {
            file: file.to_owned(),
            own: true,
            named: true,
            certificates: Ok(vec![facts]),
        };
        let shown = |ca: DeviceCa, now: u64| {
            card_of(
                DeviceCheckView {
                    ca: Some(ca),
                    ..view()
                },
                now,
            )
        };
        let card = shown(own.clone(), NOW);
        assert!(card.changes_ca());
        let ca = card.ca.unwrap();
        assert_eq!((ca.elsewhere, ca.line, ca.problem), (None, None, None));
        assert_eq!(ca.certificates[0].name, "Devices CA");
        assert!(!ca.certificates[0].ended);
        let ended = shown(own.clone(), ends).ca.unwrap();
        assert!(ended.certificates[0].ended);

        let unnamed = DeviceCa {
            named: false,
            ..own.clone()
        };
        assert_eq!(
            shown(unnamed, NOW).ca.unwrap().line,
            Some(format!("device-ca-cert = {file}"))
        );
        let elsewhere = DeviceCa {
            own: false,
            certificates: Err("no such file".to_owned()),
            ..own
        };
        let card = shown(elsewhere, NOW);
        assert!(!card.changes_ca());
        let ca = card.ca.unwrap();
        assert_eq!(ca.elsewhere.as_deref(), Some(file));
        assert_eq!(ca.problem.as_deref(), Some("No such file."));
        assert!(card_of(view(), NOW).changes_ca());
    }

    #[test]
    fn a_device_shows_its_name_or_id_and_how_entra_id_lists_it() {
        let forever = Rating::Compliant { until: None };
        let ended = Rating::Compliant { until: Some(NOW) };
        for (standing, compliant, class, words) in [
            (forever, true, "pill-ok", "Compliant"),
            (ended, false, "pill-bad", "Compliance ended"),
            (Rating::NotCompliant, false, "pill-bad", "Not compliant"),
            (Rating::Unrated, false, "pill-bad", "No compliance result"),
            (Rating::Disabled, false, "pill-bad", "Disabled"),
            (Rating::Missing, false, "pill-bad", "Not in Entra ID"),
        ] {
            let row = seen_row(seen("LAPTOP-7", standing, compliant));
            assert_eq!((row.class, row.rating), (class, words));
            assert_eq!(row.name, "LAPTOP-7");
            assert_eq!(row.id.as_deref(), Some(LAPTOP));
        }
        let unnamed = seen_row(seen("", Rating::Missing, false));
        assert_eq!((unnamed.name.as_str(), unnamed.id), (LAPTOP, None));
        let of = |compliant| {
            session_device(&SessionDevice {
                name: "LAPTOP-7".to_owned(),
                compliant,
            })
            .rating
        };
        assert_eq!(of(Some(true)), "Compliant");
        assert_eq!(of(Some(false)), "Not compliant");
        assert_eq!(of(None), "Not checked");
    }

    #[test]
    fn the_devices_are_counted_and_paged() {
        let paged = |page: usize, pages: usize, total: usize, not_compliant: usize| {
            card_of(
                DeviceCheckView {
                    page,
                    pages,
                    total,
                    not_compliant,
                    ..view()
                },
                NOW,
            )
        };
        let href = |number: usize| Some(format!("/settings/device-check?page={number}"));
        let one = paged(0, 1, 1, 0);
        assert_eq!(one.summary, "1 device in the last 24 hours");
        assert_eq!((one.previous, one.next), (None, None));
        let first = paged(0, 3, 120, 7);
        assert_eq!(
            first.summary,
            "120 devices in the last 24 hours, 7 not compliant"
        );
        assert_eq!((first.previous, first.next), (None, href(2)));
        let second = paged(1, 3, 120, 7);
        assert_eq!((second.previous, second.next), (href(1), href(3)));
        let last = paged(2, 3, 120, 7);
        assert_eq!((last.previous, last.next), (href(2), None));
    }

    #[test]
    fn a_ca_file_is_read_in_pem_and_in_der() {
        let pem = authority("Devices CA", true);
        assert_eq!(pem_of(pem.as_bytes()).unwrap(), pem);
        let der = &crate::tls::certificates(&pem, "the CA").unwrap()[0];
        assert_eq!(pem_of(der).unwrap(), pem.replace("\r\n", "\n"));
        assert_eq!(pem_of(b"").unwrap(), "");
        assert!(pem_of(&[0xff, 0xfe, 0x00]).is_err());
    }

    #[test]
    fn a_groups_card_opens_once_everything_is_set_up_and_stays_open_while_on() {
        let card = |needed: bool, missing: Option<&str>| {
            DeviceNeedCard::of(
                DeviceNeedView {
                    needed,
                    missing: missing.map(str::to_owned),
                },
                "staff",
            )
        };
        let off = card(false, Some("the connection to Microsoft is not set"));
        assert!(!off.is_open());
        assert_eq!(
            off.missing.as_deref(),
            Some("Set the device check up first: the connection to Microsoft is not set.")
        );
        assert_eq!(off.action, "/groups/staff/device");
        assert!(card(false, None).is_open());
        let failing = card(true, Some("the last check failed: no route"));
        assert!(failing.is_open());
        assert_eq!(
            failing.missing.as_deref(),
            Some("The last check failed: no route.")
        );
    }
}
