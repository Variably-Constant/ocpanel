//! How the web process reaches the helper. Handlers make the call through a
//! `Helper`, so tests can serve it with the real service in memory. Over
//! helper.sock, each worker's pages share one connection, owned by one task
//! that sends their requests one at a time in the order they come, and each
//! slow request opens one of its own; transfers share another the same way.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::protocol::{Request, Response};

/// The helper's reply to one request, once it arrives.
pub type PendingReply = Pin<Box<dyn Future<Output = Result<Response, String>> + Send>>;

/// Sends one request to the helper and returns its reply.
#[derive(Clone)]
pub struct Helper(Arc<dyn Fn(Request) -> PendingReply + Send + Sync>);

impl Helper {
    pub fn new(call: impl Fn(Request) -> PendingReply + Send + Sync + 'static) -> Helper {
        Helper(Arc::new(call))
    }

    pub async fn call(&self, request: Request) -> Result<Response, String> {
        (self.0)(request).await
    }
}

/// The helper over helper.sock for pages. A slow request (see
/// [`Request::is_slow`]) goes over a connection opened for it and closed
/// after its reply, so no page waits behind it; every other request shares
/// one connection. A failed exchange drops the shared connection and the
/// next request opens a new one; a request is never sent twice, since a
/// sign-in counted twice would count against the account.
#[cfg(unix)]
pub fn over_socket(path: std::path::PathBuf) -> Helper {
    shared_unless_slow(path, true)
}

/// The helper over helper.sock for transfers, backups' and app images':
/// every request shares one connection, a slow one too.
#[cfg(unix)]
pub fn bulk_over_socket(path: std::path::PathBuf) -> Helper {
    shared_unless_slow(path, false)
}

/// A request for the shared connection: its encoded body, and where its
/// reply goes.
#[cfg(unix)]
type Asked = (
    zeroize::Zeroizing<Vec<u8>>,
    tokio::sync::oneshot::Sender<Result<zeroize::Zeroizing<Vec<u8>>, String>>,
);

/// Requests share one connection, which one task of the calling runtime owns
/// and sends them over one at a time in the order they come, except that
/// with `slow_alone` a slow request gets a connection of its own. Called
/// inside the runtime that serves the requests.
#[cfg(unix)]
fn shared_unless_slow(path: std::path::PathBuf, slow_alone: bool) -> Helper {
    use tokio::sync::{mpsc, oneshot};
    use zeroize::Zeroizing;

    use crate::protocol;

    let (asks, queue) = mpsc::unbounded_channel::<Asked>();
    tokio::spawn(own_connection(path.clone(), queue));
    Helper::new(move |request| -> PendingReply {
        let path = path.clone();
        let asks = asks.clone();
        Box::pin(async move {
            let alone = slow_alone && request.is_slow();
            let body = Zeroizing::new(protocol::encode(&request)?);
            drop(request);
            if alone {
                let mut stream = connect(&path).await?;
                let reply = exchange(&mut stream, &body).await?;
                return protocol::decode::<Response>(&reply);
            }
            let (answer, answered) = oneshot::channel();
            asks.send((body, answer))
                .map_err(|unsent| format!("the helper connection's task has stopped: {unsent}"))?;
            let reply = answered
                .await
                .map_err(|gone| format!("the helper connection's task stopped: {gone}"))??;
            protocol::decode::<Response>(&reply)
        })
    })
}

/// Sends each request `queue` brings to the helper at `path` over one
/// connection, opened for the first and again after an exchange fails, and
/// hands back its reply or why there is none. A request is never sent twice,
/// since a sign-in counted twice would count against the account.
#[cfg(unix)]
async fn own_connection(
    path: std::path::PathBuf,
    mut queue: tokio::sync::mpsc::UnboundedReceiver<Asked>,
) {
    let mut kept: Option<tokio::net::UnixStream> = None;
    while let Some((body, answer)) = queue.recv().await {
        let opened = match kept.take() {
            Some(stream) => Ok(stream),
            None => connect(&path).await,
        };
        let replied = match opened {
            Ok(mut stream) => {
                let replied = exchange(&mut stream, &body).await;
                if replied.is_ok() {
                    kept = Some(stream);
                }
                replied
            }
            Err(error) => Err(error),
        };
        if let Err(unanswered) = answer.send(replied) {
            crate::console::note("web", "a request's caller left before the helper replied");
            drop(unanswered);
        }
    }
}

/// A new connection to the helper at `path`.
#[cfg(unix)]
async fn connect(path: &std::path::Path) -> Result<tokio::net::UnixStream, String> {
    tokio::net::UnixStream::connect(path)
        .await
        .map_err(|error| format!("{}: {error}", path.display()))
}

/// Sends one framed message and reads the framed reply.
#[cfg(unix)]
async fn exchange(
    stream: &mut tokio::net::UnixStream,
    body: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::protocol::MAX_MESSAGE;

    let length = u32::try_from(body.len())
        .map_err(|error| format!("a request is too long to send: {error}"))?;
    if length > MAX_MESSAGE {
        return Err(format!(
            "a request of {length} bytes is longer than the {MAX_MESSAGE} accepted"
        ));
    }
    stream
        .write_all(&length.to_be_bytes())
        .await
        .map_err(|error| format!("a request could not be sent to the helper: {error}"))?;
    stream
        .write_all(body)
        .await
        .map_err(|error| format!("a request could not be sent to the helper: {error}"))?;
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|error| format!("the helper's reply could not be read: {error}"))?;
    let length = u32::from_be_bytes(header);
    if length > MAX_MESSAGE {
        return Err(format!(
            "the helper replied with {length} bytes, more than the {MAX_MESSAGE} accepted"
        ));
    }
    let size = usize::try_from(length)
        .map_err(|error| format!("the helper's reply does not fit in memory: {error}"))?;
    let mut reply = zeroize::Zeroizing::new(vec![0u8; size]);
    stream
        .read_exact(&mut reply)
        .await
        .map_err(|error| format!("the helper's reply could not be read: {error}"))?;
    Ok(reply)
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::oneshot;

    use super::*;
    use crate::protocol;
    use crate::testdir::TestDir;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// The next framed request on `stream`.
    async fn request_on(stream: &mut UnixStream) -> Request {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await.unwrap();
        let mut body = vec![0u8; usize::try_from(u32::from_be_bytes(header)).unwrap()];
        stream.read_exact(&mut body).await.unwrap();
        protocol::decode::<Request>(&body).unwrap()
    }

    /// Replies `Done` on `stream`, framed.
    async fn done_on(stream: &mut UnixStream) {
        let body = protocol::encode(&Response::Done).unwrap();
        let length = u32::try_from(body.len()).unwrap();
        stream.write_all(&length.to_be_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
    }

    #[test]
    fn a_page_request_is_answered_while_a_slow_request_waits() {
        runtime().block_on(async {
            let dir = TestDir::new();
            let path = dir.path().join("helper.sock");
            let listener = UnixListener::bind(&path).unwrap();
            let (got_slow, slow_arrived) = oneshot::channel::<()>();
            let (release, released) = oneshot::channel::<()>();
            // The helper's side holds the slow request unanswered until the
            // page request, on a connection of its own, has its reply.
            let helper_side = tokio::spawn(async move {
                let (mut slow, _slow_address) = listener.accept().await.unwrap();
                let first = request_on(&mut slow).await;
                got_slow.send(()).unwrap();
                let (mut page, _page_address) = listener.accept().await.unwrap();
                let second = request_on(&mut page).await;
                done_on(&mut page).await;
                released.await.unwrap();
                done_on(&mut slow).await;
                (first, second)
            });
            let helper = over_socket(path.clone());
            let slow_call = tokio::spawn({
                let helper = helper.clone();
                async move {
                    helper
                        .call(Request::TestAlertChannel {
                            session: "s".to_owned(),
                            csrf: "c".to_owned(),
                            id: 1,
                        })
                        .await
                }
            });
            slow_arrived.await.unwrap();
            let page = tokio::time::timeout(Duration::from_secs(5), helper.call(Request::Ping))
                .await
                .expect("the page request waited behind the slow one");
            assert!(matches!(page, Ok(Response::Done)), "{page:?}");
            release.send(()).unwrap();
            let slow = slow_call.await.unwrap();
            assert!(matches!(slow, Ok(Response::Done)), "{slow:?}");
            let (first, second) = helper_side.await.unwrap();
            assert!(matches!(first, Request::TestAlertChannel { id: 1, .. }));
            assert!(matches!(second, Request::Ping));
        });
    }
}
