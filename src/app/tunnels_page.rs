//! The IPsec tunnels' pages: the card on the Sites page with the dialog that
//! adds one, and a page for each with how it stands, what to type into the
//! gateway, and its changes.

use super::form_fields::Fields;
use super::gateway_values::{self, Part};
use super::servers_page::{Instead, enter, moment};
use super::*;
use crate::alerts::Secret;
use crate::ipsec::{
    Connected, Form as TunnelForm, GatewayForm, MTU, Maker, SignIn, SignInForm, State as How,
    Suite, Tunnel,
};
use crate::protocol::TunnelView;

/// The bytes of the forms that add and change a tunnel, which have room for
/// certificates.
pub(super) const MAX_TUNNEL_FORM: usize = device_check_page::MAX_CA_FORM;

/// Where the documentation has the steps for each gateway.
const STEPS: &str = "docs/how-to/connect-a-gateway-with-ipsec/";

/// The fields of the dialog that adds or changes a tunnel.
const TUNNEL_FIELDS: [&str; 24] = [
    "csrf",
    "id",
    "name",
    "maker",
    "address",
    "gateway_id",
    "networks",
    "starts",
    "sign_in",
    "key",
    "certificate",
    "certificate_key",
    "gateway_ca",
    "local_id",
    "second_address",
    "second_key",
    "second_id",
    "inside",
    "here",
    "mtu",
    "ike",
    "esp",
    "named",
    "egress",
];

/// How a tunnel stands: a pill, the reason why it is down, and since when it
/// is up or down.
pub(super) struct Health {
    pub(super) word: &'static str,
    pub(super) class: &'static str,
    pub(super) note: String,
    pub(super) since: Option<Stamp>,
    /// What a tunnel that is not up is doing, in a sentence.
    pub(super) words: String,
}

fn health(tunnel: &Tunnel, state: &How) -> Health {
    let plain = |word, class, words: &str| Health {
        word,
        class,
        note: String::new(),
        since: None,
        words: words.to_owned(),
    };
    match state {
        How::Off => plain("Off", "pill-mute", "The tunnel is turned off."),
        How::Elsewhere => plain(
            "On the primary",
            "pill-mute",
            "The cluster's primary connects the tunnel. This server does once it is the primary.",
        ),
        How::Up(up) => Health {
            since: Some(stamp(up.since)),
            ..plain("Connected", "pill-ok", "")
        },
        How::Down {
            since,
            why: Some(why),
        } => {
            let why = sentence(why);
            Health {
                note: why.clone(),
                since: Some(stamp(*since)),
                ..plain("Down", "pill-bad", &why)
            }
        }
        How::Down { why: None, .. } if tunnel.gateway_starts => plain(
            "Waiting for the gateway",
            "pill-info",
            "The gateway starts this tunnel and has not connected yet.",
        ),
        How::Down { why: None, .. } => plain(
            "Connecting",
            "pill-info",
            "This server is starting the tunnel.",
        ),
    }
}

/// A tunnel as the Sites page lists it.
pub(super) struct TunnelRow {
    pub(super) id: u32,
    pub(super) name: String,
    pub(super) gateway: String,
    pub(super) networks: Vec<String>,
    pub(super) egress: bool,
    pub(super) health: Health,
}

pub(super) fn rows(views: &[TunnelView]) -> Vec<TunnelRow> {
    views
        .iter()
        .map(|view| TunnelRow {
            id: view.tunnel.id,
            name: view.tunnel.name.clone(),
            gateway: view.tunnel.gateway(),
            networks: texts(&view.tunnel.networks),
            egress: view.tunnel.egress,
            health: health(&view.tunnel, &view.state),
        })
        .collect()
}

fn texts<T: ToString>(items: &[T]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

/// A maker the dialog offers.
pub(super) struct MakerChoice {
    pub(super) value: &'static str,
    pub(super) label: &'static str,
    pub(super) on: bool,
}

/// The dialog that adds a tunnel or changes one.
pub(super) struct TunnelDialog {
    pub(super) heading: String,
    /// The tunnel it changes; none for one it adds.
    pub(super) id: Option<u32>,
    /// Its fields, without keys.
    pub(super) form: TunnelForm,
    pub(super) makers: Vec<MakerChoice>,
    /// The value of the chosen way to sign in, and its certificates.
    pub(super) sign_in: &'static str,
    pub(super) certificate: String,
    pub(super) gateway_ca: String,
    /// What an empty field keeps.
    pub(super) kept_key: bool,
    pub(super) kept_second_key: bool,
    pub(super) kept_certificate: bool,
    /// Whether the dialog starts with all of its fields shown.
    pub(super) more: bool,
    /// Why what was typed before was refused.
    pub(super) error: Option<String>,
}

/// What an admin typed, and why it was refused.
pub(super) struct Refused {
    form: TunnelForm,
    why: String,
}

impl TunnelDialog {
    fn new(form: &TunnelForm, tunnel: Option<&Tunnel>, error: Option<String>) -> TunnelDialog {
        let (sign_in, certificate, gateway_ca) = match &form.sign_in {
            SignInForm::Key => ("key", "", ""),
            SignInForm::Made { gateway_ca } => ("made", "", gateway_ca.as_str()),
            SignInForm::Given {
                certificate,
                gateway_ca,
                ..
            } => ("given", certificate.as_str(), gateway_ca.as_str()),
        };
        let kept = tunnel.map(|tunnel| &tunnel.sign_in);
        let keyed = kept == Some(&SignIn::Key);
        let further = [
            &form.second.address,
            &form.second.id,
            &form.inside,
            &form.here,
            &form.mtu,
            &form.ike,
            &form.esp,
        ];
        TunnelDialog {
            heading: match tunnel {
                Some(tunnel) => format!("Change {}", tunnel.name),
                None => "Add a tunnel".to_owned(),
            },
            id: tunnel.map(|tunnel| tunnel.id),
            makers: Maker::ALL
                .into_iter()
                .map(|maker| MakerChoice {
                    value: maker.key(),
                    label: match maker {
                        Maker::Other => "Another IKEv2 gateway",
                        maker => maker.label(),
                    },
                    on: maker == form.maker,
                })
                .collect(),
            sign_in,
            certificate: certificate.to_owned(),
            gateway_ca: gateway_ca.to_owned(),
            kept_key: keyed,
            kept_second_key: keyed && tunnel.is_some_and(|tunnel| tunnel.gateways.len() > 1),
            kept_certificate: matches!(kept, Some(SignIn::Certificate { made_by: None, .. })),
            more: form.named || form.egress || further.iter().any(|text| !text.is_empty()),
            form: form.clone(),
            error,
        }
    }

    /// The dialog that adds a tunnel, with what was typed before a refusal.
    pub(super) fn adding(refused: Option<&Refused>) -> TunnelDialog {
        match refused {
            Some(refused) => TunnelDialog::new(&refused.form, None, Some(refused.why.clone())),
            None => TunnelDialog::new(&TunnelForm::default(), None, None),
        }
    }

    /// The dialog that changes `tunnel`, with its settings or with what was
    /// typed before a refusal.
    fn changing(tunnel: &Tunnel, refused: Option<&Refused>) -> TunnelDialog {
        match refused {
            Some(refused) => {
                TunnelDialog::new(&refused.form, Some(tunnel), Some(refused.why.clone()))
            }
            None => TunnelDialog::new(&form_of(tunnel), Some(tunnel), None),
        }
    }
}

/// The settings of `tunnel` as its dialog's fields have them; the keys, which
/// an empty field keeps, are left out.
fn form_of(tunnel: &Tunnel) -> TunnelForm {
    let gateway = |place: usize| match tunnel.gateways.get(place) {
        Some(gateway) => GatewayForm {
            address: gateway.address.clone(),
            id: gateway.id.clone(),
            key: None,
        },
        None => GatewayForm::default(),
    };
    let lines = |texts: Vec<String>| texts.join("\n");
    TunnelForm {
        name: tunnel.name.clone(),
        maker: tunnel.maker,
        first: gateway(0),
        second: gateway(1),
        networks: lines(texts(&tunnel.networks)),
        egress: tunnel.egress,
        sign_in: match &tunnel.sign_in {
            SignIn::Key => SignInForm::Key,
            SignIn::Certificate {
                made_by: Some(_ca),
                gateway_ca,
                ..
            } => SignInForm::Made {
                gateway_ca: gateway_ca.clone(),
            },
            SignIn::Certificate {
                made_by: None,
                gateway_ca,
                ..
            } => SignInForm::Given {
                certificate: String::new(),
                key: None,
                gateway_ca: gateway_ca.clone(),
            },
        },
        local_id: tunnel.local_id.clone(),
        gateway_starts: tunnel.gateway_starts,
        here: lines(texts(&tunnel.here)),
        named: tunnel.named,
        inside: lines(texts(&tunnel.inside)),
        ike: tunnel.ike.clone(),
        esp: tunnel.esp.clone(),
        mtu: match tunnel.mtu {
            MTU => String::new(),
            mtu => mtu.to_string(),
        },
    }
}

/// The tunnel a dialog's `fields` describe.
fn tunnel_form(fields: &Fields) -> Result<TunnelForm, String> {
    let text = |name: &str| fields.one(name).to_owned();
    let secret = |name: &str| {
        let value = fields.one(name);
        (!value.trim().is_empty()).then(|| Secret::new(value.to_owned()))
    };
    let maker = fields.one("maker");
    Ok(TunnelForm {
        name: text("name"),
        maker: Maker::parse(maker)
            .ok_or_else(|| format!("'{maker}' is not one of the gateways offered"))?,
        first: GatewayForm {
            address: text("address"),
            id: text("gateway_id"),
            key: secret("key"),
        },
        second: GatewayForm {
            address: text("second_address"),
            id: text("second_id"),
            key: secret("second_key"),
        },
        networks: text("networks"),
        egress: fields.has("egress"),
        sign_in: match fields.one("sign_in") {
            "key" => SignInForm::Key,
            "made" => SignInForm::Made {
                gateway_ca: text("gateway_ca"),
            },
            "given" => SignInForm::Given {
                certificate: text("certificate"),
                key: secret("certificate_key"),
                gateway_ca: text("gateway_ca"),
            },
            other => return Err(format!("'{other}' is not one of the ways to sign in")),
        },
        local_id: text("local_id"),
        gateway_starts: match fields.one("starts") {
            "server" => false,
            "gateway" => true,
            other => return Err(format!("'{other}' is not an end that starts a tunnel")),
        },
        here: text("here"),
        named: fields.has("named"),
        inside: text("inside"),
        ike: text("ike"),
        esp: text("esp"),
        mtu: text("mtu"),
    })
}

/// The form without the keys typed into it, for a page to show again.
fn without_keys(mut form: TunnelForm) -> TunnelForm {
    form.first.key = None;
    form.second.key = None;
    if let SignInForm::Given { key, .. } = &mut form.sign_in {
        *key = None;
    }
    form
}

/// A pre-shared key ocpanel made, with the address of its gateway when the
/// tunnel has two.
struct MadeKey {
    place: Option<String>,
    key: String,
}

/// A phase's ciphers, with the standing of its key exchange.
struct Phase {
    label: &'static str,
    cipher: String,
    exchange: Option<Grade>,
}

fn phase(label: &'static str, suite: &Suite) -> Phase {
    Phase {
        label,
        cipher: suite.cipher.clone(),
        exchange: suite.exchange.as_ref().map(grade),
    }
}

/// A tunnel that is up, as its page shows it.
struct Link {
    here: String,
    there: String,
    own_id: String,
    their_id: String,
    translated: bool,
    phases: [Phase; 2],
    received: String,
    sent: String,
}

impl Link {
    fn of(up: &Connected) -> Link {
        Link {
            here: up.here.clone(),
            there: up.there.clone(),
            own_id: up.local_id.clone(),
            their_id: up.remote_id.clone(),
            translated: up.translated,
            phases: [
                phase("First phase", &up.first),
                phase("Second phase", &up.second),
            ],
            received: units::amount(up.bytes_in),
            sent: units::amount(up.bytes_out),
        }
    }
}

/// When a certificate of the tunnel ends, or why it cannot be read.
struct Ends {
    label: &'static str,
    at: Result<Stamp, String>,
    /// "Ends" or "Ended", in a pill once it ends soon or has ended.
    word: &'static str,
    class: Option<&'static str>,
}

fn ends(label: &'static str, pem: &str, now: u64) -> Ends {
    const SOON: u64 = EXPIRY_WARNING_DAYS * 86_400;
    match crate::kit::certificate_facts(pem) {
        Ok(facts) => {
            let (word, class) = match facts.not_after.saturating_sub(now) {
                0 => ("Ended", Some("pill-bad")),
                1..=SOON => ("Ends", Some("pill-warn")),
                _longer => ("Ends", None),
            };
            Ends {
                label,
                at: Ok(stamp(facts.not_after)),
                word,
                class,
            }
        }
        Err(why) => Ends {
            label,
            at: Err(sentence(&why)),
            word: "Ends",
            class: None,
        },
    }
}

#[derive(Template)]
#[template(path = "tunnel.html")]
struct TunnelPage {
    title: String,
    page: PageLinks,
    shell: Shell,
    csrf: String,
    id: u32,
    name: String,
    sub: String,
    on: bool,
    /// Whether it signs in with a pre-shared key.
    with_key: bool,
    notices: Vec<Notice>,
    keys: Vec<MadeKey>,
    health: Health,
    up: Option<Link>,
    steps: String,
    parts: Vec<Part>,
    /// The CA ocpanel made for this server's certificate.
    made_by: Option<String>,
    settings: Vec<(&'static str, String)>,
    certificates: Vec<Ends>,
    by: String,
    added: Stamp,
    /// The dialog that changes it, for an admin who may.
    dialog: Option<TunnelDialog>,
}

/// The tunnel's settings in words, a line each.
fn settings(tunnel: &Tunnel) -> Vec<(&'static str, String)> {
    let mut lines = vec![
        (
            "Networks behind the gateway",
            texts(&tunnel.networks).join(", "),
        ),
        (
            "Beyond the VPN",
            match tunnel.egress {
                true => "On".to_owned(),
                false => "Off".to_owned(),
            },
        ),
        (
            "Started by",
            match tunnel.gateway_starts {
                true => "The gateway".to_owned(),
                false => "This server".to_owned(),
            },
        ),
        (
            "Sign-in",
            match &tunnel.sign_in {
                SignIn::Key => "A pre-shared key".to_owned(),
                SignIn::Certificate {
                    made_by: Some(_ca), ..
                } => "Certificates, this server's made by ocpanel".to_owned(),
                SignIn::Certificate { made_by: None, .. } => "Certificates".to_owned(),
            },
        ),
    ];
    let mut add = |label, text: String| {
        if !text.is_empty() {
            lines.push((label, text));
        }
    };
    add("ID of this server", tunnel.local_id.clone());
    for (label, gateway) in ["ID of the gateway", "ID at the second address"]
        .into_iter()
        .zip(&tunnel.gateways)
    {
        add(label, gateway.id.clone());
    }
    add("Networks at this server", texts(&tunnel.here).join(", "));
    if tunnel.named {
        add("Networks named at both ends", "Yes".to_owned());
    }
    add("Address in the tunnel", texts(&tunnel.inside).join(", "));
    add("Ciphers of the first phase", tunnel.ike.clone());
    add("Ciphers of the second phase", tunnel.esp.clone());
    add("Largest packet", format!("{} bytes", tunnel.mtu));
    lines
}

/// What a tunnel's page shows once, after a change.
#[derive(Default)]
struct Once {
    notices: Vec<Notice>,
    /// The pre-shared keys that were made, in the order of the gateways.
    keys: Vec<Option<Secret>>,
    refused: Option<Refused>,
}

/// The page of the tunnel `id`.
async fn view(app: &App, who: &Who, id: u32, once: Once) -> Result<Response, Instead> {
    let request = Call::Tunnel {
        session: who.session.clone(),
        id,
    };
    let (view, here) = match app.helper.call(request).await {
        Ok(Reply::Tunnel { view, here }) => (*view, here),
        Ok(Reply::Denied) => return Err(Instead::of(see_other("/login", &[]))),
        Ok(Reply::Invalid { message }) => {
            let notice = Notice::refused(sentence(&message));
            return Ok(sites_view(app, who, Some(notice), None).await);
        }
        Ok(other) => {
            return Err(Instead::of(failure(&format!(
                "the helper replied to a request for a tunnel with {other:?}"
            ))));
        }
        Err(error) => return Err(Instead::of(failure(&error))),
    };
    let now = moment()?;
    let tunnel = &view.tunnel;
    let mut notices = once.notices;
    if view.weak_key {
        notices.push(Notice::refused(
            "The pre-shared key is short enough to guess. Make a new one.".to_owned(),
        ));
    }
    let two = tunnel.gateways.len() > 1;
    let keys = once
        .keys
        .into_iter()
        .zip(&tunnel.gateways)
        .filter_map(|(key, gateway)| {
            key.map(|key| MadeKey {
                place: two.then(|| format!("For the gateway at {}", gateway.address)),
                key: key.expose().to_owned(),
            })
        })
        .collect();
    let (made_by, certificates) = match &tunnel.sign_in {
        SignIn::Key => (None, Vec::new()),
        SignIn::Certificate {
            certificate,
            made_by,
            gateway_ca,
            ..
        } => (
            made_by.clone(),
            vec![
                ends("This server's certificate", certificate, now),
                ends("The gateway's CA certificate", gateway_ca, now),
            ],
        ),
    };
    let changes = !matches!(who.role, Role::Viewer) && who.accepts_changes();
    Ok(html(&TunnelPage {
        title: format!("{} - OpenConnect admin", tunnel.name),
        page: app.links(),
        shell: shell(app, who, "/sites"),
        csrf: who.csrf.clone(),
        id,
        name: tunnel.name.clone(),
        sub: format!("IPsec tunnel, {}", tunnel.gateway()),
        on: tunnel.on,
        with_key: tunnel.sign_in == SignIn::Key,
        notices,
        keys,
        health: health(tunnel, &view.state),
        up: match &view.state {
            How::Up(up) => Some(Link::of(up)),
            How::Off | How::Elsewhere | How::Down { .. } => None,
        },
        steps: format!("{DOCS}{STEPS}#{}", tunnel.maker.key()),
        parts: gateway_values::parts(tunnel, &here),
        made_by,
        settings: settings(tunnel),
        certificates,
        by: tunnel.by.clone(),
        added: stamp(tunnel.added),
        dialog: changes.then(|| TunnelDialog::changing(tunnel, once.refused.as_ref())),
    }))
}

/// The page of a tunnel, for every admin.
pub(super) async fn page(
    State(app): State<App>,
    Path(id): Path<u32>,
    Query(query): Query<DoneQuery>,
    headers: HeaderMap,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let done = match query.done.as_deref() {
        Some("added") => Some("Added the tunnel."),
        Some("saved") => Some("Saved the tunnel."),
        Some("on") => Some("Turned the tunnel on."),
        Some("off") => Some("Turned the tunnel off."),
        Some(_) | None => None,
    };
    let once = Once {
        notices: done.map(Notice::done).into_iter().collect(),
        ..Once::default()
    };
    view(&app, &who, id, once).await
}

/// The page after the change `done` of tunnel `id`.
fn see(id: u32, done: &str) -> Response {
    see_other_to(&format!("/sites/tunnels/{id}?done={done}"))
}

/// Another page in place of the one a change leads to: the sign-in, or what
/// went wrong. The reply itself when it is neither.
fn expected(reply: Result<Reply, String>) -> Result<Reply, Instead> {
    match reply {
        Ok(Reply::Denied) => Err(Instead::of(see_other("/login", &[]))),
        Ok(Reply::Error { message }) => Err(Instead::of(failure(&message))),
        Ok(reply) => Ok(reply),
        Err(error) => Err(Instead::of(failure(&error))),
    }
}

/// What to show for a reply no change of a tunnel has.
fn unexpected(reply: &Reply) -> Instead {
    Instead::of(failure(&format!(
        "the helper replied to a change of a tunnel with {reply:?}"
    )))
}

/// The page of the tunnel `id` with the keys that were made for it, or the
/// page at `done` when there are none.
async fn kept(
    app: &App,
    who: &Who,
    id: u32,
    keys: Vec<Option<Secret>>,
    done: &'static str,
) -> Result<Response, Instead> {
    if keys.iter().all(Option::is_none) {
        return Ok(see(id, done));
    }
    let once = Once {
        keys,
        ..Once::default()
    };
    view(app, who, id, once).await
}

/// Adds a tunnel.
pub(super) async fn add(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let fields = Fields(pairs);
    let form = fields
        .only(&TUNNEL_FIELDS)
        .and_then(|()| tunnel_form(&fields))
        .map_err(|message| Instead::of(bad_request(&message)))?;
    let request = Call::PutTunnel {
        session: who.session.clone(),
        csrf: fields.one("csrf").to_owned(),
        id: None,
        form: Box::new(form.clone()),
    };
    match expected(app.helper.call(request).await)? {
        Reply::TunnelKept { id, keys } => kept(&app, &who, id, keys, "added").await,
        Reply::Invalid { message } => {
            let refused = Refused {
                form: without_keys(form),
                why: sentence(&message),
            };
            Ok(sites_view(&app, &who, None, Some(&refused)).await)
        }
        other => Err(unexpected(&other)),
    }
}

/// Saves a tunnel's changes.
pub(super) async fn change(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let fields = Fields(pairs);
    let number = |text: &str| -> Result<u32, String> {
        text.parse()
            .map_err(|error| format!("'{text}' is not a tunnel: {error}"))
    };
    let (id, form) = fields
        .only(&TUNNEL_FIELDS)
        .and_then(|()| Ok((number(fields.one("id"))?, tunnel_form(&fields)?)))
        .map_err(|message| Instead::of(bad_request(&message)))?;
    let request = Call::PutTunnel {
        session: who.session.clone(),
        csrf: fields.one("csrf").to_owned(),
        id: Some(id),
        form: Box::new(form.clone()),
    };
    match expected(app.helper.call(request).await)? {
        Reply::TunnelKept { id, keys } => kept(&app, &who, id, keys, "saved").await,
        Reply::Invalid { message } => {
            let refused = Refused {
                form: without_keys(form),
                why: sentence(&message),
            };
            let once = Once {
                refused: Some(refused),
                ..Once::default()
            };
            view(&app, &who, id, once).await
        }
        other => Err(unexpected(&other)),
    }
}

#[derive(Deserialize)]
pub(super) struct SwitchForm {
    csrf: String,
    id: u32,
    /// "on" or "off".
    on: String,
}

/// Turns a tunnel on or off.
pub(super) async fn switch(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<SwitchForm>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let on = match form.on.as_str() {
        "on" => true,
        "off" => false,
        other => {
            return Err(Instead::of(bad_request(&format!(
                "'{other}' is neither on nor off"
            ))));
        }
    };
    let request = Call::SwitchTunnel {
        session: who.session.clone(),
        csrf: form.csrf,
        id: form.id,
        on,
    };
    match expected(app.helper.call(request).await)? {
        Reply::Done => Ok(see(form.id, &form.on)),
        Reply::Invalid { message } => refused(&app, &who, form.id, &message).await,
        other => Err(unexpected(&other)),
    }
}

/// The page of the tunnel `id` with why a change was refused.
async fn refused(app: &App, who: &Who, id: u32, message: &str) -> Result<Response, Instead> {
    let once = Once {
        notices: vec![Notice::refused(sentence(message))],
        ..Once::default()
    };
    view(app, who, id, once).await
}

#[derive(Deserialize)]
pub(super) struct TunnelId {
    csrf: String,
    id: u32,
}

/// Has new pre-shared keys made for a tunnel, and shows them once.
pub(super) async fn new_keys(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<TunnelId>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let request = Call::NewTunnelKeys {
        session: who.session.clone(),
        csrf: form.csrf,
        id: form.id,
    };
    match expected(app.helper.call(request).await)? {
        Reply::TunnelKept { id, keys } => kept(&app, &who, id, keys, "saved").await,
        Reply::Invalid { message } => refused(&app, &who, form.id, &message).await,
        other => Err(unexpected(&other)),
    }
}

/// Removes a tunnel with its keys.
pub(super) async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<TunnelId>,
) -> Result<Response, Instead> {
    let who = enter(&app, &headers).await?;
    let request = Call::RemoveTunnel {
        session: who.session.clone(),
        csrf: form.csrf,
        id: form.id,
    };
    match expected(app.helper.call(request).await)? {
        Reply::Done => Ok(see_other("/sites?done=5", &[])),
        Reply::Invalid { message } => refused(&app, &who, form.id, &message).await,
        other => Err(unexpected(&other)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::mpsc;

    use super::super::servers_page::tests::{has, lacks, posted, shown};
    use super::super::testing;
    use super::*;
    use crate::client::PendingReply;
    use crate::ipsec::samples;
    use crate::pki::{Graded, Standing};
    use crate::protocol::TunnelsHere;

    const THEN: u64 = 1_800_000_000;

    /// The key the test helper makes.
    const MADE: &str = "a2b4c6d8e2f4a6b8c2d4e6f8a2b4c6d8e2f4a6b8";

    /// A form for the dialog, all of which its page can read.
    const WHOLE: &str = "name=Office&maker=fortigate&address=203.0.113.9\
                         &networks=10.1.0.0%2F16&starts=server&sign_in=key";

    /// The tunnels of the test panel: 1 is up with a short key, 2 is down, and
    /// 3 waits for its gateway and signs in with certificates.
    fn views() -> Vec<TunnelView> {
        let view = |id, form: &TunnelForm, state| {
            let tunnel = samples::tunnel(id, form);
            TunnelView {
                weak_key: tunnel.has_weak_key(),
                tunnel: tunnel.without_keys(),
                state,
            }
        };
        let mut office = samples::form("Head office", "fw.example.com", "10.20.0.0/16");
        office.first.key = Some(Secret::new("short-key".to_owned()));
        let first = Suite {
            cipher: "AES-256-GCM".to_owned(),
            exchange: Some(Graded {
                label: "P-384 with ML-KEM-768".to_owned(),
                standing: Standing::PostQuantum,
            }),
        };
        let up = How::Up(Box::new(Connected {
            since: THEN,
            gateway: 0,
            here: "172.17.0.2".to_owned(),
            there: "198.51.100.7".to_owned(),
            local_id: "203.0.113.5".to_owned(),
            remote_id: "198.51.100.7".to_owned(),
            translated: true,
            second: Suite {
                exchange: None,
                ..first.clone()
            },
            first,
            bytes_in: 3_000_000,
            bytes_out: 5_000,
        }));
        let cloud = samples::form("Cloud <b>network</b>", "198.51.100.9", "10.30.0.0/16");
        let down = How::Down {
            since: THEN,
            why: Some("the <b>gateway</b> does not respond".to_owned()),
        };
        let mut warehouse = samples::form("Warehouse", "", "10.40.0.0/16");
        warehouse.maker = Maker::Pfsense;
        warehouse.first.id = "warehouse.example.com".to_owned();
        warehouse.gateway_starts = true;
        warehouse.local_id = "vpn.example.com".to_owned();
        warehouse.sign_in = SignInForm::Made {
            gateway_ca: samples::ca(),
        };
        let waiting = How::Down {
            since: THEN,
            why: None,
        };
        vec![
            view(1, &office, up),
            view(2, &cloud, down),
            view(3, &warehouse, waiting),
        ]
    }

    /// The port of a panel for an admin with `role`, and the changes its
    /// helper is asked for. The helper refuses a tunnel named nope, and makes
    /// a key for each it adds.
    async fn panel(role: Role) -> (u16, mpsc::Receiver<Call>) {
        let views = views();
        let (sender, changes) = mpsc::channel();
        let helper = Helper::new(move |request| -> PendingReply {
            let made = || Some(Secret::new(MADE.to_owned()));
            let reply = match &request {
                Call::Whoami { session } if session == "token" => testing::admin(role),
                Call::SiteRules { .. } => Reply::SiteRules {
                    view: Box::new(SitesView {
                        tunnels: views.clone(),
                        ..SitesView::default()
                    }),
                },
                Call::Tunnel { id, .. } => match views.iter().find(|view| view.tunnel.id == *id) {
                    Some(view) => Reply::Tunnel {
                        view: Box::new(view.clone()),
                        here: TunnelsHere {
                            host: Some("vpn.example.com".to_owned()),
                            pools: vec![samples::net("192.168.255.0/24")],
                            ..TunnelsHere::default()
                        },
                    },
                    None => Reply::Invalid {
                        message: format!("there is no <b>tunnel</b> {id}"),
                    },
                },
                Call::PutTunnel { form, .. } if form.name == "nope" => Reply::Invalid {
                    message: "10.0.0.0/8 overlaps the <b>pool</b>".to_owned(),
                },
                Call::PutTunnel { id: None, .. } => Reply::TunnelKept {
                    id: 1,
                    keys: vec![made()],
                },
                Call::PutTunnel { id: Some(id), .. } => Reply::TunnelKept {
                    id: *id,
                    keys: vec![None],
                },
                Call::NewTunnelKeys { id, .. } => Reply::TunnelKept {
                    id: *id,
                    keys: vec![made()],
                },
                Call::SwitchTunnel { .. } | Call::RemoveTunnel { .. } => Reply::Done,
                _other => Reply::Denied,
            };
            let reads = matches!(
                request,
                Call::Whoami { .. } | Call::SiteRules { .. } | Call::Tunnel { .. }
            );
            if !reads {
                sender.send(request).unwrap();
            }
            Box::pin(async move { Ok(reply) })
        });
        let port = testing::serve(router(testing::app(helper))).await;
        (port, changes)
    }

    #[test]
    fn the_dialogs_fields_are_those_its_page_reads() {
        let dialog = include_str!("../../templates/tunnel_dialog.html");
        let named: BTreeSet<&str> = dialog
            .split(" name=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect();
        assert_eq!(named, BTreeSet::from(TUNNEL_FIELDS));
    }

    #[test]
    fn the_sites_page_lists_each_tunnel_with_its_state() {
        testing::run(async {
            let (port, _changes) = panel(Role::Operator).await;
            let page = shown(port, "/sites").await;
            has(
                &page,
                &[
                    "IPsec tunnels</h2>",
                    "href=\"/sites/tunnels/1\">Head office</a>",
                    "FortiGate at fw.example.com",
                    "<div>10.20.0.0/16</div>",
                    "pill-ok\">Connected</span>",
                    "href=\"/sites/tunnels/2\">Cloud &#60;b&#62;network",
                    "pill-bad\">Down</span>",
                    "The &#60;b&#62;gateway&#60;/b&#62; does not respond.",
                    "pfSense at any address",
                    "pill-info\">Waiting for the gateway</span>",
                    "action=\"/sites/tunnels/add\"",
                    "value=\"other\" selected>Another IKEv2 gateway</option>",
                ],
            );
            lacks(&page, &["data-open-on-load"]);
        });
    }

    #[test]
    fn a_tunnels_page_has_its_state_and_the_settings_of_both_ends() {
        testing::run(async {
            let (port, _changes) = panel(Role::Operator).await;
            let page = shown(port, "/sites/tunnels/1").await;
            has(
                &page,
                &[
                    ">Head office</h1>",
                    "IPsec tunnel, FortiGate at fw.example.com",
                    "<dt>Gateway</dt><dd class=\"mono\">198.51.100.7</dd>",
                    "<dt>This server</dt><dd class=\"mono\">172.17.0.2</dd>",
                    "AES-256-GCM, P-384 with ML-KEM-768",
                    "AES-256-GCM, keys from the first phase",
                    "UDP port 4500",
                    "short enough to guess",
                    "connect-a-gateway-with-ipsec/#fortigate\"",
                    "<dt>Dynamic DNS</dt>",
                    "id=\"gateway-1-2\">vpn.example.com</span>",
                    "192.168.255.0/24</span>",
                    "<dt>Largest packet</dt><dd class=\"wrap-any\">1390 bytes</dd>",
                    "action=\"/sites/tunnels/change\"",
                    "value=\"fortigate\" selected",
                    "Empty keeps the saved one.",
                    "id=\"tunnel-key-dialog\"",
                    "id=\"tunnel-remove-dialog\"",
                ],
            );
            lacks(&page, &["short-key", "data-open-on-load"]);

            let page = shown(port, "/sites/tunnels/3").await;
            has(
                &page,
                &[
                    "The gateway starts this tunnel and has not connected yet.",
                    "Mutual Certificate",
                    "id=\"tunnel-ca\">-----BEGIN CERTIFICATE-----",
                    "<dt>This server&#39;s certificate</dt><dd><span class=\"pill pill-bad\">Ended <time",
                    "value=\"made\" selected",
                    "value=\"warehouse.example.com\"",
                    "value=\"gateway\" selected",
                ],
            );
            lacks(&page, &["tunnel-key-dialog", "short enough to guess"]);
        });
    }

    #[test]
    fn a_certificate_that_ends_soon_or_has_ended_is_marked() {
        let pem = samples::ca();
        let end = crate::kit::certificate_facts(&pem).unwrap().not_after;
        let month = EXPIRY_WARNING_DAYS * 86_400;
        for (now, word, class) in [
            (end - month - 1, "Ends", None),
            (end - month, "Ends", Some("pill-warn")),
            (end - 1, "Ends", Some("pill-warn")),
            (end, "Ended", Some("pill-bad")),
        ] {
            let ends = ends("CA", &pem, now);
            assert_eq!((ends.word, ends.class), (word, class), "at {now}");
        }
        assert!(ends("CA", "not a certificate", end).at.is_err());
    }

    #[test]
    fn a_viewer_sees_the_tunnels_and_gets_no_way_to_change_them() {
        testing::run(async {
            let (port, _changes) = panel(Role::Viewer).await;
            for path in ["/sites", "/sites/tunnels/1"] {
                let page = shown(port, path).await;
                has(&page, &["Head office"]);
                lacks(
                    &page,
                    &[
                        "tunnel-dialog",
                        "tunnel-key-dialog",
                        "tunnel-remove-dialog",
                        "action=\"/sites/tunnels",
                    ],
                );
            }
        });
    }

    #[test]
    fn a_refused_tunnel_is_shown_again_as_it_was_typed_without_its_key() {
        testing::run(async {
            let (port, changes) = panel(Role::Operator).await;
            let typed = "name=nope&maker=unifi&address=198.51.100.4&networks=10.0.0.0%2F8\
                         &starts=gateway&sign_in=key&key=typed-secret&mtu=1400";
            for (path, also) in [
                ("/sites/tunnels/add", ""),
                ("/sites/tunnels/change", "&id=2"),
            ] {
                let page = posted(port, path, &format!("{typed}{also}")).await;
                let page = page.unwrap_err();
                has(
                    &page,
                    &[
                        "data-open-on-load",
                        "10.0.0.0/8 overlaps the &#60;b&#62;pool&#60;/b&#62;.",
                        "value=\"nope\"",
                        "value=\"unifi\" selected",
                        "value=\"198.51.100.4\"",
                        ">10.0.0.0/8</textarea>",
                        "value=\"gateway\" selected",
                        "value=\"1400\"",
                        "more-settings field-span\" open",
                    ],
                );
                lacks(&page, &["typed-secret"]);
                match changes.recv().unwrap() {
                    Call::PutTunnel { form, .. } => {
                        let key = form.first.key.as_ref().map(Secret::expose);
                        assert_eq!(key, Some("typed-secret"));
                        assert!(form.gateway_starts && !form.named && !form.egress);
                    }
                    other => panic!("{path}: {other:?}"),
                }
            }
        });
    }

    #[test]
    fn a_key_ocpanel_made_is_shown_once() {
        testing::run(async {
            let (port, _changes) = panel(Role::Owner).await;
            for (path, fields) in [
                ("/sites/tunnels/add", WHOLE),
                ("/sites/tunnels/keys", "id=1"),
            ] {
                let page = posted(port, path, fields).await.unwrap_err();
                let shown_key = format!("id=\"made-key-1\">{MADE}</pre>");
                has(&page, &["Shown only now", &shown_key]);
                let page = shown(port, "/sites/tunnels/1").await;
                lacks(&page, &["Shown only now", MADE]);
            }
        });
    }

    #[test]
    fn each_change_leads_to_the_page_that_shows_it() {
        testing::run(async {
            let (port, changes) = panel(Role::Operator).await;
            let saved = format!("id=2&{WHOLE}&named=on&egress=on");
            for (path, fields, next, notice) in [
                (
                    "/sites/tunnels/change",
                    saved.as_str(),
                    "/sites/tunnels/2?done=saved",
                    "Saved the tunnel.",
                ),
                (
                    "/sites/tunnels/switch",
                    "id=2&on=off",
                    "/sites/tunnels/2?done=off",
                    "Turned the tunnel off.",
                ),
                (
                    "/sites/tunnels/switch",
                    "id=2&on=on",
                    "/sites/tunnels/2?done=on",
                    "Turned the tunnel on.",
                ),
                (
                    "/sites/tunnels/remove",
                    "id=2",
                    "/sites?done=5",
                    "Removed the tunnel and its keys.",
                ),
            ] {
                assert_eq!(posted(port, path, fields).await.as_deref(), Ok(next));
                has(&shown(port, next).await, &[notice]);
            }
            let asked: Vec<Call> = changes.try_iter().collect();
            match asked.as_slice() {
                [
                    Call::PutTunnel {
                        id: Some(2), form, ..
                    },
                    Call::SwitchTunnel {
                        id: 2, on: false, ..
                    },
                    Call::SwitchTunnel {
                        id: 2, on: true, ..
                    },
                    Call::RemoveTunnel { id: 2, .. },
                ] => assert!(form.named && form.egress && !form.gateway_starts),
                other => panic!("{other:?}"),
            }
        });
    }

    #[test]
    fn what_no_dialog_sends_is_refused() {
        testing::run(async {
            let (port, changes) = panel(Role::Operator).await;
            for (from, to, why) in [
                (
                    "maker=fortigate",
                    "maker=cisco",
                    "not one of the gateways offered",
                ),
                ("starts=server", "starts=both", "not an end that starts"),
                (
                    "sign_in=key",
                    "sign_in=none",
                    "not one of the ways to sign in",
                ),
                ("name=Office", "name=Office&color=red", "color"),
            ] {
                let fields = WHOLE.replace(from, to);
                let page = posted(port, "/sites/tunnels/add", &fields).await;
                has(&page.unwrap_err(), &[why]);
            }
            let page = posted(port, "/sites/tunnels/switch", "id=1&on=maybe").await;
            has(&page.unwrap_err(), &["neither on nor off"]);
            assert_eq!(changes.try_iter().count(), 0);

            let page = shown(port, "/sites/tunnels/9").await;
            has(
                &page,
                &["There is no &#60;b&#62;tunnel", "IPsec tunnels</h2>"],
            );
        });
    }
}
