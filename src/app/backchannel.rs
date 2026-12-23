//! Back-channel logout: telling the apps a portal session signed in to that
//! it has ended. The helper makes the logout tokens; this asks it for them
//! every CHECK_EVERY and after every form post, posts each to its app's
//! back-channel logout address, tries again with growing waits while the
//! token lasts, and has the helper record each one whose tries run out.

use std::net::SocketAddr;
use std::pin::pin;
use std::sync::OnceLock;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, StatusCode, header};
use futures_util::future;
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;

use super::apps_proxy::{CONNECT_TIMEOUT, REPLY_TIMEOUT, Stream, resolve, server_name, tls_config};
use super::{App, portal_call};
use crate::clock;
use crate::console::log_warn;
use crate::oidcclients::{self, Backchannel};
use crate::protocol::{LogoutNotice, PortalRequest, PortalResponse};

/// How often the helper is asked for logout tokens when no form post asked
/// first: the longest an app waits to hear that a session idled out.
const CHECK_EVERY: Duration = Duration::from_secs(30);

/// The wait before the second try; each later wait is twice the one before.
const FIRST_RETRY: Duration = Duration::from_secs(5);

fn wake_up() -> &'static Notify {
    static WAKE: OnceLock<Notify> = OnceLock::new();
    WAKE.get_or_init(Notify::new)
}

/// Asks for logout tokens now, as after a form post that may have ended a
/// portal session.
pub(super) fn wake() {
    wake_up().notify_one();
}

/// Asks the helper for logout tokens every CHECK_EVERY and whenever
/// [`wake`] is called, and sends each on a task of its own. It never
/// returns.
pub async fn run(app: App) {
    loop {
        let slept = pin!(tokio::time::sleep(CHECK_EVERY));
        let woken = pin!(wake_up().notified());
        future::select(slept, woken).await;
        match portal_call(&app, PortalRequest::OidcLogouts).await {
            Ok(PortalResponse::OidcLogouts { notices }) => {
                for notice in notices {
                    tokio::spawn(deliver(app.clone(), notice));
                }
            }
            Ok(other) => log_warn!(
                "web",
                "the helper replied to a request for logout tokens with {other:?}"
            ),
            Err(error) => log_warn!("web", "the logout tokens could not be fetched: {error}"),
        }
    }
}

/// Why a logout token did not reach its app.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    /// The app said no, or the address cannot take one: tried again, it
    /// would fail the same way.
    Refused(String),
    /// What may pass: no connection, no response in time, a busy or failing
    /// server.
    Passing(String),
}

/// Posts `notice` to its app and tries again after a failure that may pass,
/// waiting longer each time, while its token lasts. One that does not get
/// through is reported to the helper for the audit log.
async fn deliver(app: App, notice: LogoutNotice) {
    let mut wait = FIRST_RETRY;
    let mut tries: u32 = 0;
    let reason = loop {
        tries += 1;
        let failed = match post(&notice).await {
            Ok(()) => return,
            Err(Failure::Refused(reason)) => break reason,
            Err(Failure::Passing(reason)) => reason,
        };
        let now = match clock::now() {
            Ok(now) => now,
            Err(error) => break error,
        };
        if now + wait.as_secs() >= notice.expires {
            break failed;
        }
        tokio::time::sleep(wait).await;
        wait *= 2;
    };
    let request = PortalRequest::OidcLogoutUndelivered {
        client: notice.client.clone(),
        tries,
        reason,
    };
    match portal_call(&app, request).await {
        Ok(PortalResponse::Done) => {}
        Ok(other) => log_warn!(
            "web",
            "the helper replied to an undelivered logout for {} with {other:?}",
            notice.client
        ),
        Err(error) => log_warn!(
            "web",
            "an undelivered logout for {} could not be recorded: {error}",
            notice.client
        ),
    }
}

/// Posts `notice`'s token to its app's address, trying each address its
/// host resolves to until one responds.
async fn post(notice: &LogoutNotice) -> Result<(), Failure> {
    let target = oidcclients::backchannel(&notice.uri).map_err(Failure::Refused)?;
    let now = clock::now().map_err(Failure::Passing)?;
    let left = Duration::from_secs(notice.expires.saturating_sub(now));
    let addresses = resolve(&target.host, target.port)
        .await
        .map_err(Failure::Passing)?;
    let mut failures = Vec::new();
    for address in addresses {
        match send(
            &target,
            SocketAddr::new(address, target.port),
            &notice.token,
            left,
        )
        .await
        {
            Ok(status) => return judged(status),
            Err(error) => failures.push(error),
        }
    }
    Err(Failure::Passing(failures.join("; ")))
}

/// What the app's response `status` means: 200 and 204 take the logout, 429
/// and the 5xx may pass, and the rest say no.
fn judged(status: StatusCode) -> Result<(), Failure> {
    match status.as_u16() {
        200 | 204 => Ok(()),
        429 | 500..=599 => Err(Failure::Passing(format!("the app returned {status}"))),
        _ => Err(Failure::Refused(format!("the app returned {status}"))),
    }
}

/// Posts `token` to `target` at `address` and gives the status of the
/// response, waited for no longer than `left`.
async fn send(
    target: &Backchannel,
    address: SocketAddr,
    token: &str,
    left: Duration,
) -> Result<StatusCode, String> {
    let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(error)) => return Err(format!("{address} did not take the connection: {error}")),
        Err(elapsed) => {
            return Err(format!(
                "{address} did not respond within {} seconds ({elapsed})",
                CONNECT_TIMEOUT.as_secs()
            ));
        }
    };
    let stream: Box<dyn Stream> = match target.https {
        true => {
            let connector = TlsConnector::from(tls_config(None)?);
            let name = server_name(&target.host)?;
            match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name, tcp)).await {
                Ok(Ok(tls)) => Box::new(tls),
                Ok(Err(error)) => {
                    return Err(format!(
                        "the TLS handshake with {} at {address} failed: {error}",
                        target.host
                    ));
                }
                Err(elapsed) => {
                    return Err(format!(
                        "the TLS handshake with {} at {address} did not finish within {} \
                         seconds ({elapsed})",
                        target.host,
                        CONNECT_TIMEOUT.as_secs()
                    ));
                }
            }
        }
        false => Box::new(tcp),
    };
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|error| format!("HTTP could not start with {address}: {error}"))?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            log_warn!("web", "a back-channel logout connection failed: {error}");
        }
    });
    let body = format!("logout_token={token}");
    let request = axum::http::Request::builder()
        .method(Method::POST)
        .uri(target.target.as_str())
        .header(header::HOST, target.authority.as_str())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::CONTENT_LENGTH, body.len())
        .body(Body::from(body))
        .map_err(|error| format!("the logout request could not be made: {error}"))?;
    let wait = REPLY_TIMEOUT.min(left);
    match tokio::time::timeout(wait, sender.send_request(request)).await {
        Ok(Ok(response)) => Ok(response.status()),
        Ok(Err(error)) => Err(format!("{address} did not respond to the logout: {error}")),
        Err(elapsed) => Err(format!(
            "{address} did not respond within {} seconds ({elapsed})",
            wait.as_secs()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_logout_is_taken_refused_or_tried_again_by_its_response() {
        assert_eq!(judged(StatusCode::OK), Ok(()));
        assert_eq!(judged(StatusCode::NO_CONTENT), Ok(()));
        for passing in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(
                matches!(judged(passing), Err(Failure::Passing(_))),
                "{passing}"
            );
        }
        for refused in [
            StatusCode::BAD_REQUEST,
            StatusCode::NOT_FOUND,
            StatusCode::FOUND,
        ] {
            assert!(
                matches!(judged(refused), Err(Failure::Refused(_))),
                "{refused}"
            );
        }
    }

    /// Takes one request at `listener`, replies to it with `status`, and gives
    /// the request as it arrived.
    async fn reply_once(listener: tokio::net::TcpListener, status: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _peer) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        let mut buffer = [0_u8; 4096];
        while !String::from_utf8_lossy(&received).ends_with("abc.def.ghi") {
            let read = stream.read(&mut buffer).await.unwrap();
            assert!(read > 0, "the request ended early");
            received.extend_from_slice(&buffer[..read]);
        }
        stream
            .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
            .await
            .unwrap();
        String::from_utf8(received).unwrap()
    }

    #[test]
    fn a_logout_token_is_posted_as_a_form_and_judged_by_the_response() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let notice = |port: u16| LogoutNotice {
                client: "grafana".to_owned(),
                uri: format!("http://127.0.0.1:{port}/backchannel?realm=a"),
                token: "abc.def.ghi".to_owned(),
                expires: clock::now().unwrap() + 120,
            };
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let app = tokio::spawn(reply_once(listener, "200 OK"));
            assert_eq!(post(&notice(port)).await, Ok(()));
            let request = app.await.unwrap();
            assert!(
                request.starts_with("POST /backchannel?realm=a HTTP/1.1\r\n"),
                "{request}"
            );
            let lower = request.to_ascii_lowercase();
            assert!(
                lower.contains(&format!("host: 127.0.0.1:{port}\r\n")),
                "{request}"
            );
            assert!(
                lower.contains("content-type: application/x-www-form-urlencoded\r\n"),
                "{request}"
            );
            assert!(
                request.ends_with("\r\n\r\nlogout_token=abc.def.ghi"),
                "{request}"
            );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let app = tokio::spawn(reply_once(listener, "400 Bad Request"));
            assert!(matches!(
                post(&notice(port)).await,
                Err(Failure::Refused(_))
            ));
            app.await.unwrap();

            let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = closed.local_addr().unwrap().port();
            drop(closed);
            assert!(matches!(
                post(&notice(port)).await,
                Err(Failure::Passing(_))
            ));
        });
    }
}
