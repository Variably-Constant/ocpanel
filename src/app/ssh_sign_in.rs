//! The sign-in to a host over SSH, which the portal's terminals and its file
//! pages over SFTP share: the connection, the user's look at the host's key,
//! and the password, the key file or the replies to the host's prompts the
//! user signs in with. Nothing of a sign-in outlives it.

use std::net::{Shutdown, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::Message;
use futures_util::future::{self, Either};
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PublicKeyOrCertificate};
use russh::{Disconnect, MethodKind};
use serde_json::json;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use super::portal_socket::{
    ANSWER_TIMEOUT, CHECK_EVERY, CONNECT_TIMEOUT, Connect, Control, End, Inbox, MAX_TRIES,
    next_connect, note, reply, tell, tell_failed, while_open,
};
use super::ssh_key_files::{self, Unsigned};

/// The SSH session with a host.
pub(super) struct Host {
    pub(super) handle: client::Handle<Checker>,
    connection: Connection,
}

impl Host {
    /// Ends the session: tells the host, and closes the connection when the
    /// host has closed it or CONNECT_TIMEOUT has passed.
    pub(super) fn leave(self) {
        let Host { handle, connection } = self;
        tokio::spawn(async move {
            let ended = async {
                handle
                    .disconnect(Disconnect::ByApplication, "", "en")
                    .await?;
                handle.await
            };
            match tokio::time::timeout(CONNECT_TIMEOUT, ended).await {
                Ok(Ok(()) | Err(russh::Error::Disconnect)) => {}
                Ok(Err(error)) => note!("an SSH host: {error}"),
                Err(elapsed) => note!("an SSH host did not close its connection: {elapsed}"),
            }
            drop(connection);
        });
    }
}

/// The connection to a host, closed when this goes. The SSH library runs the
/// session in a task of its own, which by itself goes on for as long as a
/// host that reads and sends nothing lets it.
struct Connection(std::net::TcpStream);

impl Connection {
    /// `stream` for the SSH library, and its connection to close.
    fn of(stream: TcpStream) -> std::io::Result<(TcpStream, Connection)> {
        let stream = stream.into_std()?;
        let connection = Connection(stream.try_clone()?);
        Ok((TcpStream::from_std(stream)?, connection))
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        match self.0.shutdown(Shutdown::Both) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotConnected => {}
            Err(error) => note!("a connection to an SSH host did not close cleanly: {error}"),
        }
    }
}

fn ssh_failed(error: russh::Error) -> End {
    End::Failed("SSH", error.to_string())
}

/// Makes the SSH session with the host at `address`; the session, and the
/// host's key when it is not the `known` one and the user accepted it. The
/// host has `limit` to take the connection, and as long again to make the
/// session, counted anew once the user has looked at its key.
pub(super) async fn connect_host<M>(
    address: SocketAddr,
    known: Option<String>,
    limit: Duration,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox<M>,
) -> Result<(Host, Option<String>), End> {
    let failed = |error: std::io::Error| End::NoResponse(format!("{address}: {error}"));
    let late = || End::NoResponse(format!("{address} within {} seconds", limit.as_secs()));
    let stream = while_open(inbox, limit, late(), TcpStream::connect(address))
        .await?
        .map_err(failed)?;
    match stream.set_nodelay(true) {
        Ok(()) => {}
        Err(error) => crate::console::log_warn!("web", "a connection to an SSH host: {error}"),
    }
    let (stream, connection) = Connection::of(stream).map_err(failed)?;
    let (questions, mut asked) = mpsc::channel::<Question>(1);
    let mut config = client::Config::default();
    config.inactivity_timeout = None;
    config.keepalive_interval = Some(CHECK_EVERY);
    config.keepalive_max = 3;
    let checker = Checker { known, questions };
    let mut connecting = pin!(client::connect_stream(Arc::new(config), stream, checker));
    let mut accepted = None;
    let connected = loop {
        let question = pin!(asked.recv());
        let step = future::select(connecting.as_mut(), question);
        let question = match while_open(inbox, limit, late(), step).await? {
            Either::Left((connected, _question)) => break connected,
            Either::Right((Some(question), _connecting)) => question,
            Either::Right((None, connecting)) => {
                break while_open(inbox, limit, late(), connecting).await?;
            }
        };
        if !tell(out, question.shown).await {
            return Err(End::BrowserClosed);
        }
        let look = |control| match control {
            Control::Accept => Some(true),
            Control::Decline => Some(false),
            _other => None,
        };
        let yes = reply(inbox, look).await?;
        if yes {
            accepted = Some(question.key);
        }
        if question.answer.send(yes).is_err() {
            note!("a host key check ended before its reply");
        }
    };
    let handle = connected.map_err(|error| match error {
        russh::Error::UnknownKey => End::KeyNotAccepted,
        error => ssh_failed(error),
    })?;
    Ok((Host { handle, connection }, accepted))
}

/// What a `step` of the sign-in comes to while the page is open.
async fn signing_in<M, T>(inbox: &mut Inbox<M>, step: impl Future<Output = T>) -> Result<T, End> {
    while_open(inbox, ANSWER_TIMEOUT, End::TimedOut, step).await
}

/// Signs the user in to the host, first as `connect` has it and then as the
/// browser sends it; the sign-in the host accepted.
pub(super) async fn signed_in<M>(
    handle: &mut client::Handle<Checker>,
    mut connect: Connect,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox<M>,
) -> Result<Connect, End> {
    let mut refused = 0;
    loop {
        match authenticate(handle, &mut connect, out, inbox).await? {
            SignIn::Done => return Ok(connect),
            SignIn::Refused => {
                refused += 1;
                if refused >= MAX_TRIES {
                    return Err(End::Refused);
                }
                tell_failed(out, &End::Refused.shown(), None).await?;
            }
            SignIn::KeyFailed(why) => {
                tell_failed(out, "The key file could not be used.", Some(&why)).await?;
            }
        }
        connect = next_connect(inbox).await?;
    }
}

/// What one sign-in came to.
enum SignIn {
    Done,
    /// The host refused it.
    Refused,
    /// The key file could not be used, for the reason given.
    KeyFailed(String),
}

/// Signs `connect`'s user in: with the key file, else the password, and
/// through the host's prompts where it asks for more. An error is why the
/// page's session ends.
async fn authenticate<M>(
    handle: &mut client::Handle<Checker>,
    connect: &mut Connect,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox<M>,
) -> Result<SignIn, End> {
    let user = connect.user.clone();
    let result = if connect.key.is_empty() {
        let password = connect.password.clone();
        signing_in(inbox, handle.authenticate_password(user, password))
            .await?
            .map_err(ssh_failed)?
    } else {
        let file = std::mem::take(&mut connect.key).into();
        let passphrase = std::mem::take(&mut connect.passphrase).into();
        let mut key = match signing_in(inbox, ssh_key_files::read(file, passphrase)).await? {
            Ok(key) => key,
            Err(why) => return Ok(SignIn::KeyFailed(why)),
        };
        let hash = signing_in(inbox, handle.best_supported_rsa_hash())
            .await?
            .map_err(ssh_failed)?
            .flatten();
        let public = key.public_key();
        let offer = handle.authenticate_publickey_with(user, public, hash, &mut key);
        match signing_in(inbox, offer).await? {
            Ok(result) => result,
            Err(Unsigned::KeyFailed(why)) => return Ok(SignIn::KeyFailed(why)),
            Err(Unsigned::SessionEnded(error)) => {
                return Err(End::Failed("SSH", error.to_string()));
            }
        }
    };
    let remaining = match result {
        AuthResult::Success => return Ok(SignIn::Done),
        AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods,
    };
    match remaining.contains(&MethodKind::KeyboardInteractive) {
        true => prompted(handle, connect, out, inbox).await,
        false => Ok(SignIn::Refused),
    }
}

/// Signs the user in through the host's prompts: the password fills a lone
/// hidden prompt once, and the user's answers from the browser fill the rest.
async fn prompted<M>(
    handle: &mut client::Handle<Checker>,
    connect: &Connect,
    out: &mpsc::Sender<Message>,
    inbox: &mut Inbox<M>,
) -> Result<SignIn, End> {
    let mut password_used = connect.password.is_empty();
    let start = handle.authenticate_keyboard_interactive_start(connect.user.clone(), None);
    let mut response = signing_in(inbox, start).await?.map_err(ssh_failed)?;
    loop {
        let (name, instructions, prompts) = match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(SignIn::Done),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(SignIn::Refused),
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => (name, instructions, prompts),
        };
        let lone_hidden = prompts.len() == 1 && prompts.iter().all(|prompt| !prompt.echo);
        let answers = if prompts.is_empty() {
            Vec::new()
        } else if lone_hidden && !password_used {
            password_used = true;
            vec![connect.password.clone()]
        } else {
            let asked: Vec<serde_json::Value> = prompts
                .iter()
                .map(|prompt| json!({"prompt": prompt.prompt, "echo": prompt.echo}))
                .collect();
            let shown = tell(
                out,
                json!({"type": "prompts", "name": name, "instructions": instructions, "prompts": asked}),
            )
            .await;
            if !shown {
                return Err(End::BrowserClosed);
            }
            let filled = |control| match control {
                Control::Answers(answers) if answers.len() == prompts.len() => Some(answers),
                _other => None,
            };
            reply(inbox, filled).await?
        };
        let respond = handle.authenticate_keyboard_interactive_respond(answers);
        response = signing_in(inbox, respond).await?.map_err(ssh_failed)?;
    }
}

/// A host key the user is asked about while the session is being made: what
/// the page shows, the key as OpenSSH writes it, and where the answer goes.
struct Question {
    shown: serde_json::Value,
    key: String,
    answer: oneshot::Sender<bool>,
}

/// The host key check of a session being made: a key the user accepted before
/// passes; any other is sent to the page, which shows it to the user, who
/// accepts or declines it. When a session changes its keys later, the library
/// itself passes only the host key that passed here.
pub(super) struct Checker {
    known: Option<String>,
    questions: mpsc::Sender<Question>,
}

impl client::Handler for Checker {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(_certificate) => return Ok(false),
        };
        let text = match key.to_openssh() {
            Ok(text) => openssh_key(&text),
            Err(error) => {
                crate::console::log_warn!("web", "a host key could not be written: {error}");
                return Ok(false);
            }
        };
        if self.known.as_deref() == Some(text.as_str()) {
            return Ok(true);
        }
        let (answer, answered) = oneshot::channel();
        let question = Question {
            shown: json!({
                "type": "hostkey",
                "algorithm": key.algorithm().as_str(),
                "fingerprint": key.fingerprint(HashAlg::Sha256).to_string(),
                "changed": self.known.is_some(),
            }),
            key: text.clone(),
            answer,
        };
        if self.questions.send(question).await.is_err() {
            return Ok(false);
        }
        match answered.await {
            Ok(true) => {
                self.known = Some(text);
                Ok(true)
            }
            Ok(false) => Ok(false),
            Err(unanswered) => {
                note!("a host key went unanswered: {unanswered}");
                Ok(false)
            }
        }
    }
}

/// A key as OpenSSH writes it, cut to its algorithm and base64: a server's
/// key has no comment, and this drops one if it did.
fn openssh_key(text: &str) -> String {
    text.split_whitespace()
        .take(2)
        .collect::<Vec<&str>>()
        .join(" ")
}

/// A host over SSH for the tests of the pages that sign in to one, and the
/// browser's side of the sign-in.
#[cfg(test)]
pub(super) mod test_host {
    use axum::body::Bytes;
    use russh::keys::ssh_key::private::Ed25519Keypair;
    use russh::keys::{PrivateKey, PublicKey};
    use russh::server::{self, Auth};
    use russh::{Channel, ChannelId};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use super::*;

    /// Runs `test` as a worker of the web process runs its pages.
    pub fn block_on<T>(test: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test)
    }

    pub fn new_key() -> PrivateKey {
        let seed = crate::secret::random_bytes().unwrap();
        PrivateKey::from(Ed25519Keypair::from_seed(&seed))
    }

    /// The host's side of an SSH session. Its one user signs in with `key`,
    /// and its shell sends back what it gets until that is "exit", which ends
    /// it with status 3.
    struct TestHost {
        key: PublicKey,
    }

    impl server::Handler for TestHost {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: server::VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            let known = user == "alex" && key.public_key.key_data() == self.key.key_data();
            Ok(match known {
                true => Auth::Accept,
                false => Auth::reject(),
            })
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<server::Msg>,
            reply: server::ChannelOpenHandle,
            _session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: ChannelId,
            data: &[u8],
            session: &mut server::Session,
        ) -> Result<(), Self::Error> {
            match data {
                b"exit" => session.exit_status_request(channel, 3),
                typed => session.data(channel, Bytes::copy_from_slice(typed)),
            }
        }
    }

    /// Starts a host with the key `host_key` that takes one connection and
    /// lets `user_key` sign in. Returns its address, a handle to its side of
    /// the session once that starts, and the task that ends with the session.
    pub async fn start(
        host_key: &PrivateKey,
        user_key: &PublicKey,
    ) -> (
        SocketAddr,
        oneshot::Receiver<server::Handle>,
        JoinHandle<Result<(), russh::Error>>,
    ) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut config = server::Config::default();
        config.keys = vec![host_key.clone()];
        config.auth_rejection_time = Duration::ZERO;
        let handler = TestHost {
            key: user_key.clone(),
        };
        let (started, handle) = oneshot::channel();
        let session = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            let session = server::run_stream(Arc::new(config), stream, handler)
                .await
                .unwrap();
            assert!(started.send(session.handle()).is_ok());
            session.await
        });
        (address, handle, session)
    }

    /// The JSON message the browser gets next.
    pub async fn told(shown: &mut mpsc::Receiver<Message>) -> serde_json::Value {
        match shown.recv().await {
            Some(Message::Text(text)) => serde_json::from_str(&text).unwrap(),
            other => panic!("expected a JSON message, got {other:?}"),
        }
    }

    /// The key `host_key` as the helper keeps it once a user accepted it.
    pub fn as_known(host_key: &PrivateKey) -> String {
        openssh_key(&host_key.public_key().to_openssh().unwrap())
    }

    pub fn sign_in(password: &str, key: &str) -> Connect {
        Connect {
            user: "alex".to_owned(),
            password: password.to_owned(),
            key: key.to_owned(),
            cols: 80,
            rows: 24,
            passphrase: String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use russh::keys::ssh_key::LineEnding;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    use super::super::portal_socket::QUEUE;
    use super::test_host::{as_known, block_on, new_key, sign_in, told};
    use super::*;

    #[test]
    fn a_key_is_cut_to_its_algorithm_and_base64() {
        assert_eq!(
            openssh_key("ssh-ed25519 AAAAC3Nz host@example"),
            "ssh-ed25519 AAAAC3Nz"
        );
        assert_eq!(openssh_key("ssh-ed25519 AAAAC3Nz"), "ssh-ed25519 AAAAC3Nz");
    }

    #[test]
    fn three_refusals_end_the_session_and_a_bad_key_file_is_none() {
        block_on(async {
            let host_key = new_key();
            let (address, _host, _session) =
                test_host::start(&host_key, new_key().public_key()).await;
            let known = as_known(&host_key);
            let (out, mut shown) = mpsc::channel(QUEUE);
            let (controls, mut inbox) = mpsc::channel::<Control<()>>(QUEUE);
            let page = async {
                let (mut host, accepted) =
                    connect_host(address, Some(known), CONNECT_TIMEOUT, &out, &mut inbox).await?;
                assert_eq!(accepted, None);
                signed_in(&mut host.handle, sign_in("wrong", ""), &out, &mut inbox).await
            };
            let browser = async {
                let refused = json!({"type": "failed", "message": "The host refused the sign-in."});
                assert_eq!(told(&mut shown).await, refused);
                let bad_file = Control::Connect(sign_in("", "ssh-ed25519 AAAA"));
                controls.send(bad_file).await.unwrap();
                assert_eq!(
                    told(&mut shown).await,
                    json!({
                        "type": "failed",
                        "message": "The key file could not be used.",
                        "detail": "It has no private key in a format the portal reads.",
                    })
                );
                let stranger = new_key().to_openssh(LineEnding::LF).unwrap();
                let stranger = Control::Connect(sign_in("", &stranger));
                controls.send(stranger).await.unwrap();
                assert_eq!(told(&mut shown).await, refused);
                let wrong = Control::Connect(sign_in("wrong", ""));
                controls.send(wrong).await.unwrap();
            };
            let (end, ()) = future::join(page, browser).await;
            assert_eq!(end.unwrap_err(), End::Refused);
        });
    }

    #[test]
    fn a_silent_host_keeps_no_session_and_no_connection() {
        block_on(async {
            let silent = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = silent.local_addr().unwrap();
            let (out, _shown) = mpsc::channel(QUEUE);
            let (controls, mut inbox) = mpsc::channel::<Control<()>>(QUEUE);
            let limit = Duration::from_millis(100);
            let late = connect_host(address, None, limit, &out, &mut inbox).await;
            assert!(matches!(late, Err(End::NoResponse(_))));
            drop(silent.accept().await.unwrap());

            let host = async {
                let (mut stream, _peer) = silent.accept().await.unwrap();
                let mut greeting = [0; 8];
                stream.read_exact(&mut greeting).await.unwrap();
                controls.send(Control::Gone).await.unwrap();
                let mut rest = Vec::new();
                stream.read_to_end(&mut rest).await.unwrap();
                greeting
            };
            let page = connect_host(address, None, CONNECT_TIMEOUT, &out, &mut inbox);
            let (left, greeting) = future::join(page, host).await;
            assert!(matches!(left, Err(End::BrowserClosed)));
            assert_eq!(&greeting, b"SSH-2.0-");
        });
    }

    #[test]
    fn a_host_key_is_asked_once_and_the_accepted_one_passes_again() {
        use russh::client::Handler;

        block_on(async {
            let (questions, mut asked) = mpsc::channel::<Question>(1);
            let mut checker = Checker {
                known: None,
                questions,
            };
            let answering = tokio::spawn(async move {
                let question = asked.recv().await.unwrap();
                assert_eq!(question.shown["type"], "hostkey");
                question.answer.send(true).unwrap();
                asked
            });
            let key = russh::keys::PublicKey::from_openssh(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
            )
            .unwrap();
            let public = PublicKeyOrCertificate::PublicKey {
                key,
                hash_alg: None,
            };
            assert!(checker.check_server_key(&public).await.unwrap());
            drop(answering.await.unwrap());
            assert!(checker.check_server_key(&public).await.unwrap());
        });
    }
}
