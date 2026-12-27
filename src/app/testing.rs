//! What the pages' tests share: a site on a port of its own, served as the
//! server serves it, and requests to it.

use std::sync::Arc;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Router};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{App, Reply, Role, Scope};
use crate::client::Helper;
use crate::server::Peer;

/// Runs `test` to its end.
pub(super) fn run(test: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(test);
}

/// A site at the host localhost, over `helper`.
pub(super) fn app(helper: Helper) -> App {
    App {
        bulk: helper.clone(),
        helper,
        host: "localhost".to_owned(),
        other_hosts: Vec::new(),
        public_origin: None,
        site: "portal",
        scheme: "http",
        assets: Arc::new(crate::assets::Assets::new()),
        ocserv_version: String::new(),
        image_version: String::new(),
        config_dir: String::new(),
        instance: String::new(),
        min_password_length: 12,
        portal_passkeys: false,
        portal_origin: Some("http://localhost:1".to_owned()),
        portal_origins: vec!["http://localhost:1".to_owned()],
        apps_origin: None,
        access: None,
        views: None,
    }
}

/// Serves `router` on a port of its own, and returns the port.
pub(super) async fn serve(router: Router) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, from) = listener.accept().await.unwrap();
            let service =
                TowerToHyperService::new(router.clone().layer(Extension(Peer(from.ip()))));
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades(),
            );
        }
    });
    port
}

/// A request to the site on `port`, with `pairs` as its headers. It is for
/// the host localhost unless they name another.
pub(super) fn request(
    port: u16,
    method: &str,
    path: &str,
    pairs: &[(&str, &str)],
    body: &'static str,
) -> hyper::Request<Full<Bytes>> {
    let mut request = hyper::Request::builder().method(method).uri(path);
    if pairs.iter().all(|(name, _value)| *name != "host") {
        request = request.header("host", format!("localhost:{port}"));
    }
    for (name, value) in pairs {
        request = request.header(*name, *value);
    }
    request
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap()
}

/// Sends `request` to `port` and returns the response.
pub(super) async fn send(
    port: u16,
    request: hyper::Request<Full<Bytes>>,
) -> hyper::Response<Incoming> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection.with_upgrades());
    sender.send_request(request).await.unwrap()
}

/// What a helper replies about the session `token`, that of the owner alex.
pub(super) fn owner() -> Reply {
    admin(Role::Owner)
}

/// What a helper replies about the session of alex, an admin with `role`.
pub(super) fn admin(role: Role) -> Reply {
    Reply::Admin {
        name: "alex".to_owned(),
        role,
        scope: Scope::Full,
        csrf: "form-token".to_owned(),
        must_change_password: false,
        expires: u64::MAX,
        passkeys: false,
        read_only: None,
        unread: 0,
        newest: 0,
    }
}

/// What the browser with the session `token` gets at `path` of the panel on
/// `port`, for the form `body` of the type `kind`, or for the page when it
/// sends none: the status, the Location header, if any, and the body.
pub(super) async fn got(
    port: u16,
    path: &str,
    form: Option<(&str, String)>,
) -> (StatusCode, Vec<String>, String) {
    let origin = format!("http://localhost:{port}");
    let mut pairs = vec![
        ("cookie", "__Host-ocpanel=token"),
        ("origin", origin.as_str()),
    ];
    let (method, body) = match form {
        Some((kind, body)) => {
            pairs.push(("content-type", kind));
            ("POST", body)
        }
        None => ("GET", String::new()),
    };
    let response = send(port, request(port, method, path, &pairs, body.leak())).await;
    let status = response.status();
    let location = all(response.headers(), "location");
    (status, location, body_of(response).await)
}

/// Every value of the header `name`.
pub(super) fn all(map: &HeaderMap, name: &str) -> Vec<String> {
    map.get_all(name)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect()
}

/// The body of `response` as text.
pub(super) async fn body_of(response: hyper::Response<Incoming>) -> String {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// What the site sends on its WebSocket at `path` until it closes it, each
/// frame as its opcode and payload. The socket is opened as the site's own
/// pages open it in the browser with `cookie`, and `first`, unless it is
/// empty, is sent on it as a binary frame.
pub(super) async fn frames(
    port: u16,
    path: &str,
    cookie: (&str, &str),
    first: &[u8],
) -> Vec<(u8, Vec<u8>)> {
    let origin = format!("http://localhost:{port}");
    let pairs = [
        cookie,
        ("origin", origin.as_str()),
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
        ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ("sec-websocket-version", "13"),
    ];
    let response = send(port, request(port, "GET", path, &pairs, "")).await;
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS, "{path}");
    let mut socket = TokioIo::new(hyper::upgrade::on(response).await.unwrap());
    if !first.is_empty() {
        // Under a mask of zeros the payload stays as it is.
        let length = u8::try_from(first.len()).unwrap();
        assert!(length < 126, "{length}");
        let mut frame = vec![0x82, 0x80 | length, 0, 0, 0, 0];
        frame.extend_from_slice(first);
        socket.write_all(&frame).await.unwrap();
    }
    let mut received = Vec::new();
    socket.read_to_end(&mut received).await.unwrap();
    let mut found = Vec::new();
    let mut rest = received.as_slice();
    while let [kind, length, after @ ..] = rest {
        let length = usize::from(*length);
        assert!(length < 126, "{length}");
        found.push((kind & 0x0f, after[..length].to_vec()));
        rest = &after[length..];
    }
    found
}
