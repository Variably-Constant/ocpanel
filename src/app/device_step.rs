//! The portal's step before an app that needs a compliant device, for a
//! browser whose device is not known yet. A page at the server's own address
//! inside the VPN finds the device out from the VPN session the browser comes
//! through, and sends the browser back with a proof of it for the user's
//! portal session. That page replies in plain HTTP: no certificate names the
//! address, and the VPN encrypts the way to it.

use std::net::IpAddr;

use super::app_open::{self, OwnPage};
use super::*;
use crate::devicecheck::DeviceId;
use crate::oidcprovider::encode;
use crate::protocol::DeviceStep;

/// Where the portal's page posts its form, and where the page inside the VPN
/// sends the browser back to.
pub(super) const PATH: &str = "/confirm/device";

/// Where the browser goes on to from there.
pub(super) const CONTINUE_PATH: &str = "/confirm/device/continue";

const TITLE: &str = "Check your device - OpenConnect VPN";
const HEADING: &str = "Checking your device";
const ASK: &str = "This app opens only on a compliant device.";

/// What the helper has the portal's page show.
pub(super) struct Shown {
    pub(super) user: String,
    pub(super) csrf: String,
    /// The app's title.
    pub(super) title: String,
    pub(super) step: DeviceStep,
}

/// A tunnel the user can check their device in: the server's address there,
/// and the words of the button that leads to it.
struct Way {
    at: IpAddr,
    text: String,
}

/// What the page says and offers.
struct Advice {
    ask: &'static str,
    /// Why none of the user's connected devices will do.
    reasons: Vec<String>,
    /// None when all the user can do is to try again.
    ways: Vec<Way>,
    note: String,
}

impl From<DeviceStep> for Advice {
    fn from(step: DeviceStep) -> Advice {
        match step {
            DeviceStep::Connect => Advice {
                ask: "This app opens only on a compliant device that is connected to the VPN.",
                reasons: Vec::new(),
                ways: Vec::new(),
                note: "Connect this device, then try again.".to_owned(),
            },
            DeviceStep::Refused { reasons, minutes } => Advice {
                ask: ASK,
                reasons: reasons.iter().map(|reason| sentence(reason)).collect(),
                ways: Vec::new(),
                note: format!(
                    "A change in Entra ID shows here within {}.",
                    units::span(minutes * 60)
                ),
            },
            DeviceStep::Find { tunnels } => {
                let places: Vec<String> = tunnels.iter().map(|end| end.at.to_string()).collect();
                let one = tunnels.len() == 1;
                let ways = tunnels
                    .into_iter()
                    .map(|end| Way {
                        at: end.at,
                        text: match one {
                            true => "Check this device".to_owned(),
                            false => format!("This is {}", end.devices.join(" or ")),
                        },
                    })
                    .collect();
                Advice {
                    ask: ASK,
                    reasons: Vec::new(),
                    ways,
                    note: format!(
                        "The check opens a page at {}, inside the VPN. If it does not load, \
                         connect this device to the VPN and try again.",
                        places.join(" or ")
                    ),
                }
            }
        }
    }
}

#[derive(Template)]
#[template(path = "portal_device.html")]
struct DevicePage {
    title: &'static str,
    page: PageLinks,
    /// The app's title.
    heading: String,
    user: String,
    error: Option<String>,
    csrf: String,
    /// The path the browser is on its way to.
    to: String,
    /// The address of this page.
    again: String,
    advice: Advice,
}

/// The page for a browser on its way to `to`, with `error` at its top.
pub(super) fn view(app: &App, to: String, error: Option<String>, shown: Shown) -> Response {
    html(&DevicePage {
        title: TITLE,
        page: app.links(),
        heading: shown.title,
        user: shown.user,
        error,
        csrf: shown.csrf,
        again: confirm_page::address(&to),
        to,
        advice: Advice::from(shown.step),
    })
}

#[derive(Deserialize)]
pub(super) struct BeginForm {
    csrf: String,
    to: String,
    /// The server's address in the tunnel the user picked.
    at: IpAddr,
}

/// Sends the browser to the page inside the VPN. The way back begins with
/// the origin the browser has this page from, which the guard found to be
/// the portal's own: behind a proxy the Host header may name another.
pub(super) async fn begin(
    State(app): State<App>,
    Extension(Peer(from)): Extension<Peer>,
    headers: HeaderMap,
    Form(form): Form<BeginForm>,
) -> Response {
    let (session, destination) = match confirm_page::on_its_way(&app, &headers, &form.to) {
        Ok(found) => found,
        Err(stopped) => return stopped.page(&form.to).await,
    };
    let origin = match header_text(&headers, &header::ORIGIN) {
        Ok(Some(origin)) => origin,
        Ok(None) => return bad_request("the form names no origin"),
        Err(error) => return bad_request(&error),
    };
    let asked = PortalRequest::DeviceLink {
        session: session.clone(),
        csrf: form.csrf,
        at: form.at,
        page: format!("{origin}{PATH}?to={}", encode(&form.to)),
    };
    match portal_call(&app, asked).await {
        Ok(PortalResponse::DeviceLink { url }) => identity_pages::continue_page_titled(
            &app,
            TITLE,
            HEADING,
            &url,
            "Continue to the check",
            &[],
        ),
        Ok(PortalResponse::Invalid { message }) => {
            let error = Some(sentence(&message));
            confirm_page::view(&app, session, form.to, destination, error, from).await
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a device's check with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// What the page inside the VPN sends the browser back with: the path it is
/// on its way to, its device and the proof of it.
#[derive(Deserialize)]
pub(super) struct Found {
    #[serde(default)]
    to: String,
    #[serde(default)]
    device: String,
    #[serde(default)]
    proof: String,
}

/// GET /confirm/device: the browser comes back from the page inside the VPN,
/// another site, and leaves its session cookie out. A page of the portal's
/// own goes on from here: with the proof, or without one to the app's page
/// for the user's next step.
pub(super) async fn returned(State(app): State<App>, Query(found): Query<Found>) -> Response {
    let next = match found.proof.is_empty() {
        true => confirm_page::address(&found.to),
        false => format!(
            "{CONTINUE_PATH}?to={}&device={}&proof={}",
            encode(&found.to),
            encode(&found.device),
            encode(&found.proof)
        ),
    };
    identity_pages::continue_page_titled(&app, TITLE, HEADING, &next, "Continue to the app", &[])
}

/// GET /confirm/device/continue: keeps the device for the user's portal
/// session, and goes on to the app or to what it needs next.
pub(super) async fn go_on(
    State(app): State<App>,
    Extension(Peer(from)): Extension<Peer>,
    headers: HeaderMap,
    Query(found): Query<Found>,
) -> Response {
    let (session, destination) = match confirm_page::on_its_way(&app, &headers, &found.to) {
        Ok(found) => found,
        Err(stopped) => return stopped.page(&found.to).await,
    };
    let Some(device) = DeviceId::parse(&found.device) else {
        return bad_request("the address names no device");
    };
    let asked = PortalRequest::DeviceProof {
        session: session.clone(),
        device,
        proof: found.proof,
    };
    match portal_call(&app, asked).await {
        Ok(PortalResponse::Done) => see_other_to(&confirm_page::address(&found.to)),
        Ok(PortalResponse::Invalid { message }) => {
            let error = Some(sentence(&message));
            confirm_page::view(&app, session, found.to, destination, error, from).await
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a device's proof with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// What the address of the page inside the VPN has beside its code.
#[derive(Deserialize)]
pub(super) struct Inside {
    /// The portal's page that the browser goes back to.
    #[serde(default)]
    page: String,
}

/// The page inside the VPN: sends the browser back with its device and the
/// proof of it, or tells the user why the device will not do. A code that is
/// not the portal's gets no link to the page its address names.
pub(super) async fn inside(
    State(app): State<App>,
    Extension(Peer(from)): Extension<Peer>,
    Path(code): Path<String>,
    Query(Inside { page }): Query<Inside>,
) -> Response {
    let asked = PortalRequest::DeviceStep {
        code,
        page: page.clone(),
        from,
    };
    let (heading, text) = match portal_call(&app, asked).await {
        Ok(PortalResponse::DeviceFound { device, proof }) => {
            let proof = encode(&proof);
            return see_other_to(&format!("{page}&device={device}&proof={proof}"));
        }
        Ok(PortalResponse::Invalid { message }) => {
            ("This device cannot open the app", sentence(&message))
        }
        Ok(PortalResponse::Expired) => (
            "Check your device again",
            "The check took too long, or the sign-in to the portal ended.".to_owned(),
        ),
        Ok(PortalResponse::Denied) => return no_page(),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a browser inside the VPN with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    app_open::render(
        StatusCode::FORBIDDEN,
        &OwnPage {
            title: TITLE,
            style: app_open::STYLE,
            heading,
            text: Some(text),
            next: page,
            label: "Back to the portal",
            goes_on: false,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::super::testing;
    use super::*;
    use crate::client::PendingReply;
    use crate::protocol::TunnelEnd;

    const DEVICE: &str = "0b2f4f0e-8a5e-4a37-9d1c-2f6f6f0f7a11";

    const SIGNED_IN: (&str, &str) = ("cookie", "__Host-ocportal=token");

    /// The page the browser comes back to, as an address inside the VPN
    /// names it.
    const PAGE: &str =
        "https%3A%2F%2Fvpn.example.com%2Fconfirm%2Fdevice%3Fto%3D%252Fssh%252Fbox%252F";

    fn end(at: &str, devices: &[&str]) -> TunnelEnd {
        TunnelEnd {
            at: at.parse().unwrap(),
            devices: devices.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    fn find() -> DeviceStep {
        DeviceStep::Find {
            tunnels: vec![end("192.168.255.1", &["LAPTOP-7"])],
        }
    }

    /// A helper whose one user signed in as `token` and does `step` next for
    /// every app. Inside the VPN the code `good` finds their device out, and
    /// the proof `proof` proves it.
    fn helper(step: DeviceStep) -> Helper {
        Helper::new(move |request| -> PendingReply {
            let step = step.clone();
            Box::pin(async move {
                let Call::Portal { request } = request else {
                    return Err(format!("the test helper got {request:?}"));
                };
                let invalid = |message: &str| PortalResponse::Invalid {
                    message: message.to_owned(),
                };
                let response = match request {
                    PortalRequest::ConfirmPage { session, from, .. }
                        if session == "token" && from.is_loopback() =>
                    {
                        PortalResponse::DevicePage {
                            user: "sam".to_owned(),
                            csrf: "form-token".to_owned(),
                            title: "Wiki <1>".to_owned(),
                            step,
                        }
                    }
                    PortalRequest::DeviceLink {
                        session,
                        csrf,
                        at,
                        page,
                    } if session == "token" && csrf == "form-token" => {
                        match at.to_string() == "192.168.255.1" {
                            true => PortalResponse::DeviceLink {
                                url: format!("http://{at}:8444/device/good?page={}", encode(&page)),
                            },
                            false => invalid("that device is no longer connected to the VPN"),
                        }
                    }
                    PortalRequest::DeviceStep { code, from, .. } if from.is_loopback() => {
                        match code.as_str() {
                            "good" => PortalResponse::DeviceFound {
                                device: DeviceId::parse(DEVICE).unwrap(),
                                proof: "proof".to_owned(),
                            },
                            "alex" => {
                                invalid("this device is connected to the VPN as alex, not as sam")
                            }
                            "late" => PortalResponse::Expired,
                            _forged => PortalResponse::Denied,
                        }
                    }
                    PortalRequest::DeviceProof {
                        session,
                        device,
                        proof,
                    } if session == "token" && device.as_str() == DEVICE => {
                        match proof == "proof" {
                            true => PortalResponse::Done,
                            false => invalid("the device could not be checked; try again"),
                        }
                    }
                    _other => PortalResponse::Denied,
                };
                Ok(Reply::Portal { response })
            })
        })
    }

    /// The portal and its page inside the VPN over [`helper`], each on a port
    /// of its own.
    async fn sites(step: DeviceStep) -> (u16, u16) {
        let app = testing::app(helper(step));
        let portal = testing::serve(portal_router(app.clone())).await;
        let inside = testing::serve(inside_router(app)).await;
        (portal, inside)
    }

    /// A response whose body has been read.
    struct Got {
        status: StatusCode,
        headers: HeaderMap,
        body: String,
    }

    impl Got {
        fn all(&self, name: &str) -> Vec<String> {
            testing::all(&self.headers, name)
        }

        fn has(&self, parts: &[&str]) {
            for part in parts {
                assert!(self.body.contains(part), "{part} is not in {}", self.body);
            }
        }
    }

    async fn got(port: u16, path: &str, pairs: &[(&str, &str)]) -> Got {
        read(port, testing::request(port, "GET", path, pairs, "")).await
    }

    async fn read(
        port: u16,
        request: hyper::Request<http_body_util::Full<axum::body::Bytes>>,
    ) -> Got {
        let response = testing::send(port, request).await;
        Got {
            status: response.status(),
            headers: response.headers().clone(),
            body: testing::body_of(response).await,
        }
    }

    /// What the page's form `body` gets.
    async fn posted(port: u16, body: &'static str, cookie: (&str, &str)) -> Got {
        let origin = format!("http://localhost:{port}");
        let pairs = [
            cookie,
            ("origin", origin.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ];
        read(port, testing::request(port, "POST", PATH, &pairs, body)).await
    }

    #[test]
    fn the_page_tells_the_user_what_to_do_next() {
        testing::run(async {
            let address = confirm_page::address("/ssh/box/");
            let several = DeviceStep::Find {
                tunnels: vec![
                    end("10.9.0.1", &["PHONE-2"]),
                    end("192.168.255.1", &["LAPTOP-7", "TABLET"]),
                ],
            };
            let refused = DeviceStep::Refused {
                reasons: vec!["the device LAPTOP-7 is not compliant in Entra ID".to_owned()],
                minutes: 90,
            };
            let again = "href=\"/confirm?to=%2Fssh%2Fbox%2F\"";
            for (step, parts, buttons, links) in [
                (
                    DeviceStep::Connect,
                    &[
                        "This app opens only on a compliant device that is connected to the VPN.",
                        "Connect this device, then try again.",
                    ][..],
                    0,
                    1,
                ),
                (
                    refused,
                    &[
                        ASK,
                        "The device LAPTOP-7 is not compliant in Entra ID.",
                        "A change in Entra ID shows here within 1 h 30 min.",
                    ],
                    0,
                    1,
                ),
                (
                    find(),
                    &[
                        ASK,
                        "name=\"at\" value=\"192.168.255.1\"",
                        "name=\"to\" value=\"/ssh/box/\"",
                        "Check this device",
                        "The check opens a page at 192.168.255.1, inside the VPN.",
                    ],
                    1,
                    0,
                ),
                (
                    several,
                    &[
                        "name=\"at\" value=\"10.9.0.1\"",
                        "This is PHONE-2",
                        "This is LAPTOP-7 or TABLET",
                        "a page at 10.9.0.1 or 192.168.255.1, inside",
                    ],
                    2,
                    0,
                ),
            ] {
                let (portal, _inside) = sites(step).await;
                let page = got(portal, &address, &[SIGNED_IN]).await;
                assert_eq!(page.status, StatusCode::OK);
                page.has(&["Wiki &#60;1&#62;", "Signed in as sam", "Back to your apps"]);
                page.has(parts);
                assert_eq!(page.body.matches("<form").count(), buttons);
                assert_eq!(page.body.matches(again).count(), links);
            }
        });
    }

    #[test]
    fn the_button_leads_inside_the_vpn_and_names_the_way_back() {
        testing::run(async {
            let (portal, _inside) = sites(find()).await;
            let form = "csrf=form-token&to=%2Fssh%2Fbox%2F&at=192.168.255.1";
            let page = posted(portal, form, SIGNED_IN).await;
            assert_eq!(page.status, StatusCode::OK);
            let back = encode(&format!(
                "http://localhost:{portal}/confirm/device?to=%2Fssh%2Fbox%2F"
            ));
            page.has(&[&format!(
                "0;url=http://192.168.255.1:8444/device/good?page={back}\""
            )]);
            let gone = "csrf=form-token&to=%2Fssh%2Fbox%2F&at=10.9.0.1";
            let page = posted(portal, gone, SIGNED_IN).await;
            assert_eq!(page.status, StatusCode::OK);
            page.has(&[
                "That device is no longer connected to the VPN.",
                "Check this device",
            ]);
            for (form, cookie, location) in [
                (
                    "csrf=other&to=%2Fssh%2Fbox%2F&at=192.168.255.1",
                    SIGNED_IN,
                    "/login",
                ),
                (form, ("cookie", "other=1"), "/login"),
            ] {
                let page = posted(portal, form, cookie).await;
                assert_eq!(page.status, StatusCode::SEE_OTHER);
                assert_eq!(page.all("location"), [location]);
            }
            let nowhere = "csrf=form-token&to=%2F&at=192.168.255.1";
            let page = posted(portal, nowhere, SIGNED_IN).await;
            assert_eq!(page.status, StatusCode::NOT_FOUND);
        });
    }

    #[test]
    fn the_page_inside_the_vpn_sends_the_browser_back_with_a_proof() {
        testing::run(async {
            let (_portal, inside) = sites(find()).await;
            let at = ("host", "192.168.255.1:8444");
            let back = "https://vpn.example.com/confirm/device?to=%2Fssh%2Fbox%2F";
            let page = got(inside, &format!("/device/good?page={PAGE}"), &[at]).await;
            assert_eq!(page.status, StatusCode::SEE_OTHER);
            assert_eq!(
                page.all("location"),
                [format!("{back}&device={DEVICE}&proof=proof")]
            );
            let link = format!("<a href=\"{back}\">Back to the portal</a>");
            for (code, text) in [
                (
                    "alex",
                    "This device is connected to the VPN as alex, not as sam.",
                ),
                ("late", "The check took too long"),
            ] {
                let page = got(inside, &format!("/device/{code}?page={PAGE}"), &[at]).await;
                assert_eq!(page.status, StatusCode::FORBIDDEN, "{code}");
                page.has(&[text, &link]);
                let policy = page.all("content-security-policy").concat();
                assert!(policy.starts_with("default-src 'none'; style-src 'sha256-"));
                assert!(page.all("strict-transport-security").is_empty());
                assert_eq!(page.all("cache-control"), ["no-store"]);
            }
            let forged = got(inside, &format!("/device/forged?page={PAGE}"), &[at]).await;
            assert_eq!(forged.status, StatusCode::NOT_FOUND);
            assert!(!forged.body.contains("vpn.example.com"), "{}", forged.body);
        });
    }

    #[test]
    fn the_page_inside_the_vpn_is_the_only_one_and_replies_to_no_other_name() {
        testing::run(async {
            let (_portal, inside) = sites(find()).await;
            let path = format!("/device/alex?page={PAGE}");
            for host in ["192.168.255.1:8444", "[fd00::1]:8444", "localhost"] {
                let page = got(inside, &path, &[("host", host)]).await;
                assert_eq!(page.status, StatusCode::FORBIDDEN, "{host}");
                for other in [
                    "/",
                    "/login",
                    "/device/",
                    "/confirm/device",
                    "/assets/app.js",
                ] {
                    let page = got(inside, other, &[("host", host)]).await;
                    assert_eq!(page.status, StatusCode::NOT_FOUND, "{host} {other}");
                    page.has(&["There is no page at this address."]);
                }
            }
            for host in [
                "evil.example",
                "evil.example:8444",
                "192.168.255.1.evil.example",
            ] {
                let page = got(inside, &path, &[("host", host)]).await;
                assert_eq!(page.status, StatusCode::MISDIRECTED_REQUEST, "{host}");
                assert!(!page.body.contains("alex"), "{}", page.body);
            }
        });
    }

    #[test]
    fn a_browser_that_comes_back_goes_on_from_a_page_of_the_portal_s() {
        testing::run(async {
            let (portal, _inside) = sites(find()).await;
            let found = format!("?to=%2Fssh%2Fbox%2F&device={DEVICE}&proof=proof");
            let page = got(portal, &format!("{PATH}{found}"), &[]).await;
            assert_eq!(page.status, StatusCode::OK);
            let next = format!("0;url={CONTINUE_PATH}{found}").replace('&', "&#38;");
            page.has(&[&next]);
            let page = got(portal, &format!("{PATH}?to=%2Fssh%2Fbox%2F"), &[]).await;
            page.has(&["0;url=/confirm?to=%2Fssh%2Fbox%2F\""]);
            let kept = got(portal, &format!("{CONTINUE_PATH}{found}"), &[SIGNED_IN]).await;
            assert_eq!(kept.status, StatusCode::SEE_OTHER);
            assert_eq!(kept.all("location"), ["/confirm?to=%2Fssh%2Fbox%2F"]);
        });
    }

    #[test]
    fn a_proof_that_is_not_the_session_s_shows_the_page_again() {
        testing::run(async {
            let (portal, _inside) = sites(find()).await;
            let to = "to=%2Fssh%2Fbox%2F";
            let forged = format!("{CONTINUE_PATH}?{to}&device={DEVICE}&proof=forged");
            let page = got(portal, &forged, &[SIGNED_IN]).await;
            assert_eq!(page.status, StatusCode::OK);
            page.has(&[
                "The device could not be checked; try again.",
                "Check this device",
            ]);
            for (path, cookie, status, location) in [
                (
                    format!("{CONTINUE_PATH}?{to}&device=laptop&proof=proof"),
                    SIGNED_IN,
                    StatusCode::BAD_REQUEST,
                    &[][..],
                ),
                (
                    format!("{CONTINUE_PATH}?to=%2F&device={DEVICE}&proof=proof"),
                    SIGNED_IN,
                    StatusCode::NOT_FOUND,
                    &[],
                ),
                (
                    format!("{CONTINUE_PATH}?{to}&device={DEVICE}&proof=proof"),
                    ("cookie", "__Host-ocportal=ended"),
                    StatusCode::SEE_OTHER,
                    &["/login"],
                ),
                (
                    format!("{CONTINUE_PATH}?{to}&device={DEVICE}&proof=proof"),
                    ("cookie", "other=1"),
                    StatusCode::SEE_OTHER,
                    &["/login"],
                ),
            ] {
                let page = got(portal, &path, &[cookie]).await;
                assert_eq!(page.status, status, "{path}");
                assert_eq!(page.all("location"), location, "{path}");
            }
        });
    }
}
