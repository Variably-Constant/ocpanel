//! The user portal's RDP client, built for the browser on IronRDP's crates.
//! It connects through the portal's RDCleanPath gateway and signs in. For a
//! program it asks the RAIL channel to start that program and hands the page
//! each window the host opens, changes or closes; for a whole desktop the
//! page shows the session's screen. Either way it hands the page the pixels
//! each update changes and the pointer the host shows, and the page sends
//! the pointer, the wheel, the keys and its window list's requests back.

use core::fmt::Display;
use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::cell::RefCell;
use std::rc::Rc;

use bytes::BytesMut;
use futures_channel::mpsc;
use futures_util::io::AsyncWriteExt as _;
use futures_util::{FutureExt as _, StreamExt as _, select};
use gloo_net::websocket::futures::WebSocket;
use ironrdp_connector::sspi::NetworkRequest;
use ironrdp_connector::sspi::credssp::NStatusCode;
use ironrdp_connector::{
    ClientConnector, Config, ConnectionOutcome, ConnectionResult, ConnectorError,
    ConnectorErrorKind, ConnectorResult, Credentials, DesktopSize, Sequence as _, ServerName,
    general_err,
};
use ironrdp_core::{Decode as _, ReadCursor, WriteBuf, impl_as_any};
use ironrdp_futures::{FramedWrite as _, LocalFuturesFramed};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::pointer::DecodedPointer;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::PduResult;
use ironrdp_pdu::gcc::{self, ChannelName, ChannelOptions};
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_pdu::rdp::capability_sets::{MajorPlatformType, RailSupportLevel};
use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp_pdu::window::{WindowOrderBody, WindowState, WindowingOrder};
use ironrdp_rail::{
    ActivatePdu, ClientStatusPdu, ClientSystemParameter, ClientSystemParametersPdu, ExecutePdu,
    ExecuteResult, ExecuteResultPdu, HandshakePdu, HighContrast, RailPdu, SystemCommand,
    SystemCommandPdu, SystemParameterRectangle,
};
use ironrdp_rdcleanpath::{DetectionResult, RDCleanPathErr, RDCleanPathMessage, RDCleanPathPdu};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{
    ActiveStage, ActiveStageBuilder, ActiveStageOutput, GracefulDisconnectReason,
};
use ironrdp_svc::{
    ChannelFlags, SvcClientProcessor, SvcMessage, SvcProcessor, SvcProcessorMessages,
};
use wasm_bindgen::Clamped;
use wasm_bindgen::prelude::*;
use web_sys::ImageData;

/// The taskbar the host is told the client's screen keeps at its bottom,
/// in pixels.
const TASKBAR: u16 = 40;

/// The client build number the RAIL handshake reports, as Windows 7's
/// client does.
const RAIL_BUILD: u32 = 7600;

#[wasm_bindgen]
extern "C" {
    /// The page's side of a session.
    pub type View;

    /// Draws `image` at (`x`, `y`) of the session's screen.
    #[wasm_bindgen(method)]
    fn paint(this: &View, x: u16, y: u16, image: ImageData);

    /// A window the host opened or changed, with the fields its order
    /// contains: `title`; `x`, `y`, `width` and `height`; `state`, RAIL's
    /// show state; `owner`, the window that owns it, 0 for none; `exStyle`;
    /// and its visible region as `visibleX` and `visibleY` and `visible`,
    /// rectangles of left, top, right and bottom relative to them, right and
    /// bottom exclusive.
    #[wasm_bindgen(method)]
    fn window(this: &View, id: u32, change: js_sys::Object);

    /// A window the host closed.
    #[wasm_bindgen(method, js_name = windowGone)]
    fn window_gone(this: &View, id: u32);

    /// The pointer the host shows, with its hot spot at (`x`, `y`).
    #[wasm_bindgen(method)]
    fn pointer(this: &View, image: ImageData, x: u16, y: u16);

    /// The host shows the system's default pointer.
    #[wasm_bindgen(method, js_name = pointerDefault)]
    fn pointer_default(this: &View);

    /// The host hides the pointer.
    #[wasm_bindgen(method, js_name = pointerHidden)]
    fn pointer_hidden(this: &View);

    /// A line about the session for the page's log.
    #[wasm_bindgen(method)]
    fn note(this: &View, text: &str);
}

/// Why a connection failed, with what the page needs to word it as the
/// desktop page does: the gateway's RDCleanPath error code when the gateway
/// refused, the kind of a refused sign-in as IronRDP's web client numbers
/// it, and RAIL's result code when the host did not start the program.
#[wasm_bindgen]
pub struct Failure {
    message: String,
    kind: Option<u8>,
    gateway_code: Option<u16>,
    not_started: Option<u16>,
}

#[wasm_bindgen]
impl Failure {
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    /// 1 a wrong password, 2 a refused sign-in, 3 denied access, 6 refused
    /// security; undefined for anything else.
    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> Option<u8> {
        self.kind
    }

    /// The gateway's RDCleanPath error code, when the gateway refused.
    #[wasm_bindgen(getter, js_name = gatewayCode)]
    pub fn gateway_code(&self) -> Option<u16> {
        self.gateway_code
    }

    /// RAIL's result code when the host did not start the program, such as
    /// 3 for a program its RemoteApp allow list leaves out and 5 for one it
    /// did not find.
    #[wasm_bindgen(getter, js_name = notStarted)]
    pub fn not_started(&self) -> Option<u16> {
        self.not_started
    }
}

impl Failure {
    fn said(message: String) -> Failure {
        Failure {
            message,
            kind: None,
            gateway_code: None,
            not_started: None,
        }
    }

    fn signing_in(error: &ConnectorError) -> Failure {
        Failure {
            message: format!("the sign-in failed: {error}"),
            kind: refusal(error.kind()),
            gateway_code: None,
            not_started: None,
        }
    }

    fn gateway(error: &RDCleanPathErr) -> Failure {
        Failure {
            message: format!("the gateway refused the connection: {error}"),
            kind: None,
            gateway_code: Some(error.error_code),
            not_started: None,
        }
    }

    fn not_started_by(result: &ExecuteResultPdu) -> Failure {
        Failure {
            message: format!(
                "the host did not start {}: {:?}, 0x{:08x}",
                result.executable, result.result, result.raw_result
            ),
            kind: None,
            gateway_code: None,
            not_started: Some(result.result as u16),
        }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Failure {
        Failure::said(message)
    }
}

/// The kind of a refused sign-in, as IronRDP's web client numbers it.
fn refusal(kind: &ConnectorErrorKind) -> Option<u8> {
    match kind {
        ConnectorErrorKind::Credssp(sspi) => match sspi.nstatus {
            Some(NStatusCode::WRONG_PASSWORD) => Some(1),
            Some(NStatusCode::LOGON_FAILURE) => Some(2),
            Some(_) | None => None,
        },
        ConnectorErrorKind::AccessDenied => Some(3),
        ConnectorErrorKind::Negotiation(_) => Some(6),
        ConnectorErrorKind::Encode(_)
        | ConnectorErrorKind::Decode(_)
        | ConnectorErrorKind::EntraAuth(_)
        | ConnectorErrorKind::Reason(_)
        | ConnectorErrorKind::General
        | ConnectorErrorKind::Custom => None,
        unlisted => {
            web_sys::console::warn_1(&JsValue::from_str(&format!(
                "a sign-in failure of a kind this client does not word: {unlisted}"
            )));
            None
        }
    }
}

/// A signed-in session, of a program or a whole desktop, waiting for `run`
/// or running.
#[wasm_bindgen]
pub struct RemoteApp {
    inner: Rc<Inner>,
}

struct Inner {
    input: RefCell<Database>,
    events: mpsc::UnboundedSender<Event>,
    waiting: RefCell<Option<Waiting>>,
}

/// What `run` takes over: the gateway's socket, the bytes already read from
/// it, the connection's outcome, and the page's events.
struct Waiting {
    socket: WebSocket,
    leftover: BytesMut,
    result: ConnectionResult,
    events: mpsc::UnboundedReceiver<Event>,
}

/// What the page asks of a running session.
enum Event {
    Input(Vec<FastPathInputEvent>),
    /// Requests for the host's window manager.
    Rail(Vec<RailPdu>),
    Close,
}

fn failed(what: &str, error: impl Display) -> Failure {
    Failure::said(format!("{what}: {error}"))
}

/// Connects through the gateway at `socket` as `username`, on a screen of
/// `width` by `height` pixels, and asks the host to start `program`, or for
/// its whole desktop when `program` is empty.
#[wasm_bindgen]
#[expect(
    clippy::too_many_arguments,
    reason = "one argument a field of the page's form"
)]
pub async fn connect(
    socket: String,
    destination: String,
    token: String,
    username: String,
    password: String,
    domain: String,
    program: String,
    width: u16,
    height: u16,
) -> Result<RemoteApp, Failure> {
    let ws = WebSocket::open(&socket)
        .map_err(|error| failed("the gateway could not be reached", error))?;
    let mut framed = LocalFuturesFramed::new(ws);
    let address = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 33899));
    let remote_app = !program.is_empty();
    let config = config(username, password, domain, remote_app, width, height);
    let mut connector = ClientConnector::new(config, address);
    if remote_app {
        connector = connector.with_static_channel(Rail::new(&program, width, height));
    }
    let (upgraded, key) =
        clean_path(&mut framed, &mut connector, destination.clone(), token).await?;
    let outcome = ironrdp_futures::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut NoNetwork,
        ServerName::new(destination),
        key,
        None,
    )
    .await
    .map_err(|error| Failure::signing_in(&error))?;
    let result = match outcome {
        ConnectionOutcome::Connected(result) => result,
        ConnectionOutcome::Redirected(redirection) => {
            return Err(Failure::said(format!(
                "the host redirected the connection to session {}",
                redirection.session_id
            )));
        }
    };
    let (socket, leftover) = framed.into_inner();
    let (sender, events) = mpsc::unbounded();
    Ok(RemoteApp {
        inner: Rc::new(Inner {
            input: RefCell::new(Database::new()),
            events: sender,
            waiting: RefCell::new(Some(Waiting {
                socket,
                leftover,
                result,
                events,
            })),
        }),
    })
}

#[wasm_bindgen]
impl RemoteApp {
    /// Runs the session, drawing through `view`, until the host ends it or
    /// the page closes it; resolves with why it ended, or rejects with a
    /// [`Failure`].
    pub fn run(&self, view: View) -> js_sys::Promise {
        let inner = Rc::clone(&self.inner);
        wasm_bindgen_futures::future_to_promise(async move {
            match inner.run(&view).await {
                Ok(reason) => Ok(JsValue::from_str(&reason)),
                Err(failure) => Err(JsValue::from(failure)),
            }
        })
    }

    /// The pointer moved to (`x`, `y`) of the session's screen.
    #[wasm_bindgen(js_name = mouseMove)]
    pub fn mouse_move(&self, x: u16, y: u16) {
        self.inner
            .send([Operation::MouseMove(MousePosition { x, y })]);
    }

    /// The mouse button `button` (0 left, 1 middle, 2 right) went down or up;
    /// other buttons are not sent.
    #[wasm_bindgen(js_name = mouseButton)]
    pub fn mouse_button(&self, button: u8, pressed: bool) {
        let button = match button {
            0 => MouseButton::Left,
            1 => MouseButton::Middle,
            2 => MouseButton::Right,
            _ => return,
        };
        self.inner.send([match pressed {
            true => Operation::MouseButtonPressed(button),
            false => Operation::MouseButtonReleased(button),
        }]);
    }

    /// The wheel turned `units` (120 a notch, positive away from the user).
    pub fn wheel(&self, vertical: bool, units: i16) {
        self.inner.send([Operation::WheelRotations(WheelRotations {
            is_vertical: vertical,
            rotation_units: units,
        })]);
    }

    /// The key with the PS/2 scan code `scancode` (0xE0 in the high byte for
    /// an extended key) went down or up.
    pub fn key(&self, scancode: u16, pressed: bool) {
        let scancode = Scancode::from_u16(scancode);
        self.inner.send([match pressed {
            true => Operation::KeyPressed(scancode),
            false => Operation::KeyReleased(scancode),
        }]);
    }

    /// Releases every key and button the session has pressed.
    #[wasm_bindgen(js_name = releaseAll)]
    pub fn release_all(&self) {
        let events = self.inner.input.borrow_mut().release_all();
        self.inner.queue(Event::Input(events.into_vec()));
    }

    /// Brings the window `id` to the front, restoring it first when it is
    /// `minimized`.
    pub fn activate(&self, id: u32, minimized: bool) {
        let mut requests = Vec::new();
        if minimized {
            requests.push(RailPdu::SystemCommand(SystemCommandPdu {
                window_id: id,
                command: SystemCommand::Restore,
            }));
        }
        requests.push(RailPdu::Activate(ActivatePdu {
            window_id: id,
            enabled: true,
        }));
        self.inner.queue(Event::Rail(requests));
    }

    /// Ends the connection; the host keeps the session for a later one.
    pub fn close(&self) {
        self.inner.queue(Event::Close);
    }
}

impl Inner {
    fn send(&self, operations: impl IntoIterator<Item = Operation>) {
        let events = self.input.borrow_mut().apply(operations);
        if !events.is_empty() {
            self.queue(Event::Input(events.into_vec()));
        }
    }

    fn queue(&self, event: Event) {
        if let Err(error) = self.events.unbounded_send(event) {
            web_sys::console::warn_1(&JsValue::from_str(&format!(
                "the session no longer takes input: {error}"
            )));
        }
    }

    async fn run(&self, view: &View) -> Result<String, Failure> {
        let Some(Waiting {
            socket,
            leftover,
            result,
            mut events,
        }) = self.waiting.borrow_mut().take()
        else {
            return Err(Failure::said("a session runs only once".to_owned()));
        };
        let (reader, mut writer) = futures_util::AsyncReadExt::split(socket);
        let mut framed = LocalFuturesFramed::new_with_leftover(reader, leftover);
        let mut stage = ActiveStageBuilder {
            static_channels: result.static_channels,
            user_channel_id: result.user_channel_id,
            io_channel_id: result.io_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: result.enable_server_pointer,
            pointer_software_rendering: result.pointer_software_rendering,
        }
        .build();
        stage.set_window_support_level(result.window_support_level);
        view.note(&format!(
            "signed in: screen {}x{}, window support {:?}",
            result.desktop_size.width, result.desktop_size.height, result.window_support_level
        ));
        let mut image = DecodedImage::new(
            PixelFormat::RgbA32,
            result.desktop_size.width,
            result.desktop_size.height,
        );
        loop {
            let outputs = select! {
                frame = framed.read_pdu().fuse() => {
                    let (action, payload) = frame.map_err(|error| format!("the connection broke: {error}"))?;
                    stage
                        .process(&mut image, action, &payload, framed.last_read_at())
                        .map_err(|error| format!("an update could not be read: {error}"))?
                }
                event = events.next() => match event {
                    Some(Event::Input(input)) => stage
                        .process_fastpath_input(&mut image, &input)
                        .map_err(|error| format!("input could not be sent: {error}"))?,
                    Some(Event::Rail(requests)) => {
                        let messages = requests
                            .into_iter()
                            .map(|pdu| SvcMessage::from(pdu).with_flags(ChannelFlags::SHOW_PROTOCOL))
                            .collect();
                        let frame = stage
                            .process_svc_processor_messages(SvcProcessorMessages::<Rail>::new(messages))
                            .map_err(|error| format!("a window request could not be made: {error}"))?;
                        vec![ActiveStageOutput::ResponseFrame(frame)]
                    }
                    Some(Event::Close) | None => {
                        shut_down(&mut stage, &mut writer).await?;
                        return Ok("closed".to_owned());
                    }
                },
            };
            let not_started = stage
                .get_svc_processor::<Rail>()
                .and_then(|rail| rail.not_started.clone());
            if let Some(reply) = not_started {
                shut_down(&mut stage, &mut writer).await?;
                return Err(Failure::not_started_by(&reply));
            }
            for output in outputs {
                match output {
                    ActiveStageOutput::ResponseFrame(frame) => {
                        if !frame.is_empty() {
                            writer
                                .write_all(&frame)
                                .await
                                .map_err(|error| format!("a reply could not be sent: {error}"))?;
                        }
                    }
                    ActiveStageOutput::GraphicsUpdate(region) => paint(view, &image, &region)?,
                    ActiveStageOutput::WindowingOrders(orders) => {
                        for order in &orders {
                            tell(view, order)?;
                        }
                    }
                    ActiveStageOutput::PointerBitmap(pointer) => show_pointer(view, &pointer)?,
                    ActiveStageOutput::PointerDefault => view.pointer_default(),
                    ActiveStageOutput::PointerHidden => view.pointer_hidden(),
                    ActiveStageOutput::Terminate(reason) => return Ok(ending(&reason)),
                    _ => {}
                }
            }
        }
    }
}

/// The host's error codes for why it ended a session that the page words
/// itself, and its sentences for them.
const ENDINGS: [(ProtocolIndependentCode, &str); 9] = [
    (
        ProtocolIndependentCode::LogoffByUser,
        "You signed out of the desktop.",
    ),
    (
        ProtocolIndependentCode::RpcInitiatedDisconnectByuser,
        "The session was disconnected on the desktop.",
    ),
    (
        ProtocolIndependentCode::RpcInitiatedDisconnect,
        "A tool on the desktop disconnected the session.",
    ),
    (
        ProtocolIndependentCode::RpcInitiatedLogoff,
        "A tool on the desktop signed the session out.",
    ),
    (
        ProtocolIndependentCode::IdleTimeout,
        "The session reached the desktop's idle limit.",
    ),
    (
        ProtocolIndependentCode::LogonTimeout,
        "The session reached the desktop's time limit.",
    ),
    (
        ProtocolIndependentCode::DisconnectedByOtherconnection,
        "Another connection to the desktop took over the session.",
    ),
    (
        ProtocolIndependentCode::ServerShutdown,
        "The desktop is shutting down.",
    ),
    (
        ProtocolIndependentCode::ServerReboot,
        "The desktop is restarting.",
    ),
];

/// Why the host ended the session, as the page says it: a sentence of its
/// own for the codes in [`ENDINGS`], and IronRDP's description for any
/// other. IronRDP keeps only the description of the host's error code, so
/// the code is found by its description.
fn ending(reason: &GracefulDisconnectReason) -> String {
    match reason {
        GracefulDisconnectReason::UserInitiated | GracefulDisconnectReason::ServerInitiated => {
            "The desktop closed the connection.".to_owned()
        }
        GracefulDisconnectReason::Other(description) => {
            let worded = ENDINGS.iter().find(|&&(code, _)| {
                ErrorInfo::ProtocolIndependentCode(code).description() == *description
            });
            match worded {
                Some(&(_, sentence)) => sentence.to_owned(),
                None => description.clone(),
            }
        }
    }
}

/// Ends the session as its user would, so the host keeps it for a later
/// connection.
async fn shut_down(
    stage: &mut ActiveStage,
    writer: &mut (impl futures_util::AsyncWrite + Unpin),
) -> Result<(), String> {
    let goodbye = stage
        .graceful_shutdown()
        .map_err(|error| format!("the closing could not be made: {error}"))?;
    for output in goodbye {
        if let ActiveStageOutput::ResponseFrame(frame) = output {
            writer
                .write_all(&frame)
                .await
                .map_err(|error| format!("the closing could not be sent: {error}"))?;
        }
    }
    Ok(())
}

/// Hands the page the pixels of `region` of `image`, opaque.
fn paint(view: &View, image: &DecodedImage, region: &InclusiveRectangle) -> Result<(), String> {
    let width = usize::from(region.right.saturating_sub(region.left)) + 1;
    let height = usize::from(region.bottom.saturating_sub(region.top)) + 1;
    let stride = image.stride();
    let mut pixels = Vec::with_capacity(width * height * 4);
    for row in usize::from(region.top)..usize::from(region.top) + height {
        let start = row * stride + usize::from(region.left) * 4;
        let Some(line) = image.data().get(start..start + width * 4) else {
            return Err(format!("the update {region:?} lies outside the screen"));
        };
        for &[red, green, blue, _] in line.as_chunks::<4>().0 {
            pixels.extend_from_slice(&[red, green, blue, 0xFF]);
        }
    }
    let width = u32::try_from(width).map_err(|error| format!("{error}"))?;
    let height = u32::try_from(height).map_err(|error| format!("{error}"))?;
    let data = ImageData::new_with_u8_clamped_array_and_sh(Clamped(&pixels), width, height)
        .map_err(|error| format!("the update could not be drawn: {error:?}"))?;
    view.paint(region.left, region.top, data);
    Ok(())
}

/// Hands the page the pointer the host shows; a pointer of no pixels is a
/// hidden one.
fn show_pointer(view: &View, pointer: &DecodedPointer) -> Result<(), String> {
    if pointer.width == 0 || pointer.height == 0 {
        view.pointer_hidden();
        return Ok(());
    }
    let image = ImageData::new_with_u8_clamped_array_and_sh(
        Clamped(&pointer.bitmap_data),
        u32::from(pointer.width),
        u32::from(pointer.height),
    )
    .map_err(|error| format!("the pointer could not be drawn: {error:?}"))?;
    view.pointer(image, pointer.hotspot_x, pointer.hotspot_y);
    Ok(())
}

/// Tells the page about a window the host opened, changed or closed.
fn tell(view: &View, order: &WindowingOrder) -> Result<(), String> {
    let WindowingOrder::Window(window) = order else {
        return Ok(());
    };
    match &window.body {
        WindowOrderBody::State(state) => view.window(window.window_id, change(state)?),
        WindowOrderBody::Icon(_) => {}
        WindowOrderBody::Deleted => view.window_gone(window.window_id),
    }
    Ok(())
}

/// The fields of a window's order the page draws and lists it by, as an
/// object with a property for each field the order contains.
fn change(state: &WindowState) -> Result<js_sys::Object, String> {
    let change = js_sys::Object::new();
    let set = |name: &str, value: JsValue| match js_sys::Reflect::set(
        &change,
        &JsValue::from_str(name),
        &value,
    ) {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("the window's {name} could not be set")),
        Err(error) => Err(format!("the window's {name} could not be set: {error:?}")),
    };
    if let Some(title) = &state.title {
        set("title", JsValue::from_str(title))?;
    }
    if let Some(offset) = state.window_offset {
        set("x", JsValue::from(offset.x))?;
        set("y", JsValue::from(offset.y))?;
    }
    if let Some(size) = state.window_size {
        set("width", JsValue::from(size.width))?;
        set("height", JsValue::from(size.height))?;
    }
    if let Some(show) = state.show_state {
        set("state", JsValue::from(show.as_u8()))?;
    }
    if let Some(owner) = state.owner_window_id {
        set("owner", JsValue::from(owner))?;
    }
    if let Some(style) = state.style {
        set("exStyle", JsValue::from(style.extended_style))?;
    }
    if let Some(offset) = state.visible_offset {
        set("visibleX", JsValue::from(offset.x))?;
        set("visibleY", JsValue::from(offset.y))?;
    }
    if let Some(rects) = &state.visibility_rects {
        let flat: Vec<i32> = rects
            .iter()
            .flat_map(|rect| [rect.left, rect.top, rect.right, rect.bottom].map(i32::from))
            .collect();
        set("visible", js_sys::Int32Array::from(flat.as_slice()).into())?;
    }
    Ok(change)
}

/// Sends the connection request inside an RDCleanPath request, reads the
/// gateway's reply, and gives the upgraded connector and the host's public
/// key, which CredSSP binds to.
async fn clean_path(
    framed: &mut LocalFuturesFramed<WebSocket>,
    connector: &mut ClientConnector,
    destination: String,
    token: String,
) -> Result<(ironrdp_futures::Upgraded, Vec<u8>), Failure> {
    let mut buf = WriteBuf::new();
    let written = connector
        .step_no_input(&mut buf)
        .map_err(|error| failed("the connection request could not be made", error))?;
    let Some(length) = written.size() else {
        return Err(Failure::said(
            "the connector made no connection request".to_owned(),
        ));
    };
    let request =
        RDCleanPathPdu::new_request(buf.filled()[..length].to_vec(), destination, token, None)
            .and_then(|request| request.to_der())
            .map_err(|error| failed("the gateway request could not be made", error))?;
    framed
        .write_all(&request)
        .await
        .map_err(|error| failed("the gateway request could not be sent", error))?;
    let reply = framed
        .read_by_hint(&CleanPathHint)
        .await
        .map_err(|error| failed("the gateway did not respond", error))?;
    let reply = RDCleanPathPdu::from_der(&reply)
        .map_err(|error| failed("the gateway's reply could not be read", error))?
        .into_message()
        .map_err(|error| failed("the gateway's reply is incomplete", error))?;
    let (confirm, chain) = match reply {
        RDCleanPathMessage::Response {
            x224_connection_response,
            server_cert_chain,
            ..
        } => (x224_connection_response, server_cert_chain),
        RDCleanPathMessage::GeneralErr(error) => return Err(Failure::gateway(&error)),
        RDCleanPathMessage::NegotiationErr { .. } => {
            return Err(Failure::said(
                "the host refused the connection's terms".to_owned(),
            ));
        }
        other => {
            return Err(Failure::said(format!(
                "the gateway replied out of turn: {other:?}"
            )));
        }
    };
    buf.clear();
    connector
        .step(confirm.as_bytes(), None, &mut buf)
        .map_err(|error| failed("the host's confirmation could not be read", error))?;
    let Some(certificate) = chain.into_iter().next() else {
        return Err(Failure::said(
            "the gateway sent no certificate of the host".to_owned(),
        ));
    };
    use x509_cert::der::Decode as _;
    let parsed = x509_cert::Certificate::from_der(certificate.as_bytes())
        .map_err(|error| failed("the host's certificate could not be read", error))?;
    let Some(key) = parsed
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
    else {
        return Err(Failure::said(
            "the host's public key is not whole bytes".to_owned(),
        ));
    };
    let key = key.to_owned();
    let should_upgrade = ironrdp_futures::skip_connect_begin(connector);
    Ok((
        ironrdp_futures::mark_as_upgraded(should_upgrade, connector),
        key,
    ))
}

/// Finds where an RDCleanPath PDU ends.
#[derive(Debug, Clone, Copy)]
struct CleanPathHint;

impl ironrdp_pdu::PduHint for CleanPathHint {
    fn find_size(&self, bytes: &[u8]) -> ironrdp_core::DecodeResult<Option<(bool, usize)>> {
        match RDCleanPathPdu::detect(bytes) {
            DetectionResult::Detected { total_length, .. } => Ok(Some((true, total_length))),
            DetectionResult::NotEnoughBytes => Ok(None),
            DetectionResult::Failed => Err(ironrdp_core::other_err!(
                "CleanPathHint",
                "not an RDCleanPath PDU"
            )),
        }
    }
}

/// The connector's settings: a RemoteApp session's when `remote_app`, a
/// whole desktop's otherwise. The patched connector sends the password and
/// asks for autologon only when CredSSP has not signed the user in.
fn config(
    username: String,
    password: String,
    domain: String,
    remote_app: bool,
    width: u16,
    height: u16,
) -> Config {
    Config {
        desktop_size: DesktopSize { width, height },
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword { username, password },
        domain: (!domain.is_empty()).then_some(domain),
        client_build: 0,
        client_name: "ocpanel".to_owned(),
        keyboard_type: gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        connection_type: gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: None,
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: remote_app,
        rail_support_level: RailSupportLevel::SUPPORTED,
        platform: MajorPlatformType::UNSPECIFIED,
        hardware_id: None,
        request_data: None,
        autologon: true,
        enable_audio_playback: false,
        enable_audio_capture: false,
        performance_flags: Default::default(),
        license_cache: None,
        timezone_info: Default::default(),
        compression_type: None,
        enable_server_pointer: true,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
    }
}

/// The RAIL static channel's client side: it replies to the host's handshake
/// with the client's start-up messages and the request to run `program`.
/// The channel is defined with SHOW_PROTOCOL and every message includes it:
/// Windows ignores the client's RAIL messages otherwise.
#[derive(Debug)]
struct Rail {
    program: String,
    screen: SystemParameterRectangle,
    started: bool,
    /// The host's reply when it did not start the program.
    not_started: Option<ExecuteResultPdu>,
}

impl Rail {
    fn new(program: &str, width: u16, height: u16) -> Rail {
        Rail {
            program: program.to_owned(),
            screen: SystemParameterRectangle {
                left: 0,
                top: 0,
                right: width,
                bottom: height,
            },
            started: false,
            not_started: None,
        }
    }

    /// The handshake, client status, system parameters and execute request
    /// MS-RDPERP's start-up has the client send. The status claims no local
    /// move or size, so the host moves and sizes windows itself.
    fn start_up(&self) -> Vec<RailPdu> {
        let screen = self.screen;
        let work_area = SystemParameterRectangle {
            bottom: screen.bottom.saturating_sub(TASKBAR),
            ..screen
        };
        let taskbar = SystemParameterRectangle {
            top: screen.bottom.saturating_sub(TASKBAR),
            ..screen
        };
        let mut start = vec![
            RailPdu::Handshake(HandshakePdu {
                build_number: RAIL_BUILD,
            }),
            RailPdu::ClientStatus(ClientStatusPdu { flags: 0 }),
        ];
        for parameter in [
            ClientSystemParameter::HighContrast(HighContrast {
                flags: 0x0000_0002,
                color_scheme: String::new(),
            }),
            ClientSystemParameter::TaskbarPosition(taskbar),
            ClientSystemParameter::MouseButtonSwap(false),
            ClientSystemParameter::KeyboardPreference(false),
            ClientSystemParameter::FullWindowDrag(false),
            ClientSystemParameter::KeyboardCues(false),
            ClientSystemParameter::WorkArea(work_area),
            ClientSystemParameter::DisplayChange(screen),
        ] {
            start.push(RailPdu::ClientSystemParameters(ClientSystemParametersPdu {
                parameter,
            }));
        }
        start.push(RailPdu::Execute(ExecutePdu {
            flags: 0,
            executable: self.program.clone(),
            working_directory: String::new(),
            arguments: String::new(),
        }));
        start
    }
}

impl_as_any!(Rail);

impl SvcProcessor for Rail {
    fn channel_name(&self) -> ChannelName {
        ChannelName::from_static(b"rail\0\0\0\0")
    }

    fn channel_options(&self) -> ChannelOptions {
        ChannelOptions::ENCRYPT_RDP | ChannelOptions::SHOW_PROTOCOL
    }

    fn process(&mut self, payload: &[u8]) -> PduResult<Vec<SvcMessage>> {
        let pdu = match RailPdu::decode(&mut ReadCursor::new(payload)) {
            Ok(pdu) => pdu,
            Err(error) => {
                web_sys::console::warn_1(&JsValue::from_str(&format!(
                    "RAIL: {} bytes that do not decode: {error}",
                    payload.len()
                )));
                return Ok(Vec::new());
            }
        };
        let handshake = matches!(pdu, RailPdu::Handshake(_) | RailPdu::HandshakeEx(_));
        if let RailPdu::ExecuteResult(result) = &pdu {
            web_sys::console::info_1(&JsValue::from_str(&format!(
                "RAIL: {} started with {:?}",
                result.executable, result.result
            )));
            if result.result != ExecuteResult::Ok {
                self.not_started = Some(result.clone());
            }
        }
        if !handshake || self.started {
            return Ok(Vec::new());
        }
        self.started = true;
        Ok(self
            .start_up()
            .into_iter()
            .map(|pdu| SvcMessage::from(pdu).with_flags(ChannelFlags::SHOW_PROTOCOL))
            .collect())
    }
}

impl SvcClientProcessor for Rail {}

/// A network client for CredSSP that reaches nothing: an NTLM sign-in
/// never asks for one, and a Kerberos one is refused.
struct NoNetwork;

impl ironrdp_futures::NetworkClient for NoNetwork {
    async fn send(&mut self, request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        web_sys::console::warn_1(&JsValue::from_str(&format!(
            "the sign-in asked for {}, which this client does not reach",
            request.url
        )));
        Err(general_err!("this client reaches no Kerberos KDC"))
    }
}
