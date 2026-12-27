//! What the web process speaks to an RDP desktop itself: the X.224
//! connection request that offers TLS and CredSSP, the reading of the
//! desktop's confirm, and the TLS that follows it, either to read the
//! certificate the desktop presents or accepting only the one a user accepted.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::config::Host;
use crate::rdpdesktops;

/// How long each step of connecting to a desktop may take.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// The largest TPKT a desktop's confirm may come in; the confirm itself
/// takes 19 bytes.
const MAX_CONFIRM: usize = 1024;

/// An X.224 connection request in its TPKT that offers TLS and CredSSP:
/// TPKT version 3 and length 19, a connection request with no cookie, and
/// an RDP negotiation request for PROTOCOL_SSL | PROTOCOL_HYBRID.
pub const CONNECTION_REQUEST: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03,
    0x00, 0x00, 0x00,
];

/// What a desktop's X.224 confirm chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// TLS follows, with the protocol the desktop selected: 1 for TLS
    /// alone, 2 or 8 for CredSSP inside it.
    Tls(u32),
    /// The desktop refused the request, with its failure code.
    Refused(u32),
    /// The desktop replied without negotiating: classic RDP security,
    /// which the portal does not open.
    Classic,
}

/// Reads one TPKT from `reader`: its 4-byte header, version 3 and the
/// length in big-endian, and the rest, up to `limit` bytes in all.
pub async fn read_tpkt<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .await
        .map_err(|error| format!("the desktop sent no TPKT header: {error}"))?;
    if header[0] != 3 {
        return Err(format!(
            "the desktop sent TPKT version {}, not 3",
            header[0]
        ));
    }
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if !(4..=limit).contains(&length) {
        return Err(format!("the desktop sent a TPKT of {length} bytes"));
    }
    let mut tpkt = header.to_vec();
    tpkt.resize(length, 0);
    reader
        .read_exact(&mut tpkt[4..])
        .await
        .map_err(|error| format!("the desktop's TPKT ended early: {error}"))?;
    Ok(tpkt)
}

/// What the X.224 connection confirm in `tpkt` chose.
pub fn security(tpkt: &[u8]) -> Result<Security, String> {
    let x224 = tpkt
        .get(4..)
        .ok_or("the desktop's confirm has no X.224 part")?;
    let (&length, rest) = x224.split_first().ok_or("the desktop's confirm is empty")?;
    let header = rest
        .get(..usize::from(length))
        .ok_or("the desktop's confirm is shorter than its X.224 header says")?;
    if header.first().map(|code| code & 0xf0) != Some(0xd0) {
        return Err("the desktop did not confirm the connection".to_owned());
    }
    let Some(negotiation) = header.get(6..) else {
        return Err("the desktop's X.224 confirm is too short".to_owned());
    };
    if negotiation.is_empty() {
        return Ok(Security::Classic);
    }
    let [kind, _flags, low, high, a, b, c, d] = negotiation else {
        return Err(format!(
            "the desktop's negotiation response has {} bytes, not 8",
            negotiation.len()
        ));
    };
    if u16::from_le_bytes([*low, *high]) != 8 {
        return Err("the desktop's negotiation response gives a length other than 8".to_owned());
    }
    let value = u32::from_le_bytes([*a, *b, *c, *d]);
    match kind {
        0x02 if value == 0 => Ok(Security::Classic),
        0x02 => Ok(Security::Tls(value)),
        0x03 => Ok(Security::Refused(value)),
        other => Err(format!(
            "the desktop's negotiation response is of type {other}"
        )),
    }
}

/// The RDCleanPath error code this gateway replies with when the desktop's
/// certificate is not the one the user accepted, from the range RDCleanPath
/// leaves to each proxy.
pub const CERTIFICATE_CHANGED: u16 = 0x4000;

/// The code for a request this gateway does not take: one with a
/// preconnection blob, which only Hyper-V's VMConnect needs.
pub const NOT_TAKEN: u16 = 0x4001;

/// The code for a desktop that offers only classic RDP security.
pub const CLASSIC_SECURITY: u16 = 0x4002;

/// The code for a desktop that needs a passkey, a one-time code or a compliant
/// device first, after which the page loads anew: its address leads to the
/// portal's page for it.
pub const UNCONFIRMED: u16 = 0x4003;

/// The largest RDCleanPath request the gateway reads.
pub const MAX_REQUEST: usize = 16 * 1024;

/// The RDCleanPath request at the start of `received`, once all of it has
/// come: the PDU and the bytes it took. None while more must come.
pub fn request(
    received: &[u8],
) -> Result<Option<(ironrdp_rdcleanpath::RDCleanPathPdu, usize)>, String> {
    use ironrdp_rdcleanpath::{DetectionResult, RDCleanPathPdu};
    match RDCleanPathPdu::detect(received) {
        DetectionResult::Detected { total_length, .. } if total_length > MAX_REQUEST => Err(
            format!("the client's RDCleanPath request has {total_length} bytes"),
        ),
        DetectionResult::Detected { total_length, .. } if received.len() >= total_length => {
            let pdu = RDCleanPathPdu::from_der(&received[..total_length]).map_err(|error| {
                format!("the client's RDCleanPath request is malformed: {error}")
            })?;
            Ok(Some((pdu, total_length)))
        }
        DetectionResult::Detected { .. } | DetectionResult::NotEnoughBytes
            if received.len() <= MAX_REQUEST =>
        {
            Ok(None)
        }
        DetectionResult::Detected { .. } | DetectionResult::NotEnoughBytes => {
            Err("the client's RDCleanPath request is too long".to_owned())
        }
        DetectionResult::Failed => Err("the client sent no RDCleanPath request".to_owned()),
    }
}

/// An RDCleanPath error reply with `code`, in DER.
pub fn error_reply(code: u16) -> Result<Vec<u8>, String> {
    use ironrdp_rdcleanpath::{RDCleanPathErr, RDCleanPathPdu};
    RDCleanPathPdu {
        error: Some(RDCleanPathErr {
            error_code: code,
            http_status_code: None,
            wsa_last_error: None,
            tls_alert_code: None,
        }),
        ..RDCleanPathPdu::default()
    }
    .to_der()
    .map_err(|error| format!("an RDCleanPath error could not be written: {error}"))
}

/// The certificate a desktop presents, as its dialog shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presented {
    /// As the portal keeps it once accepted.
    pub key: String,
    /// Its SHA-256 as `openssl x509 -fingerprint -sha256` prints it.
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    /// When it expires, as YYYY-MM-DD.
    pub expires: String,
}

/// Connects to the desktop at `address`, named `host`, offers TLS and
/// CredSSP, and reads the certificate it presents once TLS starts.
pub async fn probe(address: SocketAddr, host: &Host) -> Result<Presented, String> {
    let mut stream = step(TcpStream::connect(address), "connect").await?;
    step(
        stream.write_all(&CONNECTION_REQUEST),
        "take the connection request",
    )
    .await?;
    let confirm = step(
        read_tpkt(&mut stream, MAX_CONFIRM),
        "confirm the connection",
    )
    .await?;
    match security(&confirm)? {
        Security::Tls(_) => {}
        Security::Refused(code) => {
            return Err(format!(
                "the desktop refused TLS and CredSSP (failure code {code})"
            ));
        }
        Security::Classic => {
            return Err("the desktop offers only classic RDP security, not TLS".to_owned());
        }
    }
    let tls = step(
        TlsConnector::from(shown_config()?).connect(server_name(host)?, stream),
        "finish the TLS handshake",
    )
    .await?;
    let (_, connection) = tls.get_ref();
    let der = connection
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or("the desktop presented no certificate")?;
    Ok(presented(der.as_ref()))
}

/// Starts TLS on `stream` to the desktop named `host`, after its X.224
/// confirm, accepting only `accepted`, the certificate a user accepted for it.
pub async fn connect_tls(
    stream: TcpStream,
    host: &Host,
    accepted: &str,
) -> Result<TlsStream<TcpStream>, String> {
    let digest = rdpdesktops::digest(accepted)?;
    let pin = <[u8; 32]>::try_from(digest.as_slice())
        .map_err(|error| format!("an accepted certificate is not a SHA-256: {error}"))?;
    let provider = crate::tls::provider();
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS could not be set up: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::peer::Pinned::new(
            pin,
            provider,
            "the desktop's certificate is not the one accepted for it",
        )))
        .with_no_client_auth();
    step(
        TlsConnector::from(Arc::new(config)).connect(server_name(host)?, stream),
        "finish the TLS handshake",
    )
    .await
}

/// The name TLS gives the desktop: its host name, or its address.
fn server_name(host: &Host) -> Result<ServerName<'static>, String> {
    crate::webapps::server_name(host)
}

/// Runs `work` for at most [`STEP_TIMEOUT`], naming what it does in the
/// error.
async fn step<T, E: std::fmt::Display>(
    work: impl std::future::Future<Output = Result<T, E>>,
    what: &str,
) -> Result<T, String> {
    match tokio::time::timeout(STEP_TIMEOUT, work).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(format!("the desktop did not {what}: {error}")),
        Err(elapsed) => Err(format!("the desktop did not {what} in time: {elapsed}")),
    }
}

/// A certificate's fields as its dialog shows them.
fn presented(der: &[u8]) -> Presented {
    let key = rdpdesktops::certificate_key(der);
    let fingerprint = match rdpdesktops::fingerprint(&key) {
        Ok(fingerprint) => fingerprint,
        Err(error) => error,
    };
    let (subject, issuer, expires) = match x509_parser::parse_x509_certificate(der) {
        Ok((_, certificate)) => (
            certificate.subject().to_string(),
            certificate.issuer().to_string(),
            certificate
                .validity()
                .not_after
                .to_datetime()
                .date()
                .to_string(),
        ),
        Err(error) => {
            let unread = format!("could not be read: {error}");
            (unread.clone(), unread.clone(), unread)
        }
    };
    Presented {
        key,
        fingerprint,
        subject,
        issuer,
        expires,
    }
}

/// The TLS settings that read a desktop's certificate: any certificate
/// passes, so it can be shown, while the handshake's signatures are still
/// checked, so the desktop has the certificate's key.
fn shown_config() -> Result<Arc<ClientConfig>, String> {
    let provider = crate::tls::provider();
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS could not be set up: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Shown(provider)))
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Passes any certificate and checks the handshake's signatures.
#[derive(Debug)]
struct Shown(Arc<CryptoProvider>);

impl ServerCertVerifier for Shown {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connection confirm with an 8-byte negotiation response of `kind`
    /// containing `value`.
    fn confirm(kind: u8, value: u32) -> Vec<u8> {
        let mut tpkt = vec![
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
        ];
        tpkt.extend([kind, 0x00, 0x08, 0x00]);
        tpkt.extend(value.to_le_bytes());
        tpkt
    }

    #[test]
    fn the_request_offers_tls_and_credssp_in_one_tpkt() {
        assert_eq!(usize::from(CONNECTION_REQUEST[3]), CONNECTION_REQUEST.len());
        assert_eq!(CONNECTION_REQUEST[5], 0xe0);
        assert_eq!(
            u32::from_le_bytes([
                CONNECTION_REQUEST[15],
                CONNECTION_REQUEST[16],
                CONNECTION_REQUEST[17],
                CONNECTION_REQUEST[18]
            ]),
            3
        );
    }

    #[test]
    fn a_confirm_says_whether_tls_follows() {
        assert_eq!(security(&confirm(0x02, 1)), Ok(Security::Tls(1)));
        assert_eq!(security(&confirm(0x02, 2)), Ok(Security::Tls(2)));
        assert_eq!(security(&confirm(0x02, 0)), Ok(Security::Classic));
        assert_eq!(security(&confirm(0x03, 5)), Ok(Security::Refused(5)));
        let plain = [
            0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
        ];
        assert_eq!(security(&plain), Ok(Security::Classic));
        let mut disconnect = confirm(0x02, 1);
        disconnect[5] = 0x80;
        assert!(security(&disconnect).is_err());
        assert!(security(&confirm(0x02, 1)[..12]).is_err());
        assert!(security(&confirm(0x07, 1)).is_err());
    }

    #[test]
    fn a_request_is_read_once_whole_and_errors_reply_in_der() {
        use ironrdp_rdcleanpath::RDCleanPathPdu;
        let sent = RDCleanPathPdu::new_request(
            CONNECTION_REQUEST.to_vec(),
            "pc.lan:3389".to_owned(),
            "token".to_owned(),
            None,
        )
        .unwrap()
        .to_der()
        .unwrap();
        assert_eq!(request(&sent[..sent.len() - 1]).unwrap(), None);
        let (pdu, used) = request(&sent).unwrap().unwrap();
        assert_eq!(used, sent.len());
        assert_eq!(pdu.destination.as_deref(), Some("pc.lan:3389"));
        assert_eq!(
            pdu.x224_connection_pdu.unwrap().as_bytes(),
            CONNECTION_REQUEST.as_slice()
        );
        assert!(request(&vec![b'G'; MAX_REQUEST + 1]).is_err());
        let reply = RDCleanPathPdu::from_der(&error_reply(CERTIFICATE_CHANGED).unwrap()).unwrap();
        assert_eq!(reply.error.unwrap().error_code, CERTIFICATE_CHANGED);
    }

    #[test]
    fn a_tpkt_is_read_whole_within_its_limit() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let bytes = confirm(0x02, 1);
            let mut reader = bytes.as_slice();
            assert_eq!(read_tpkt(&mut reader, MAX_CONFIRM).await, Ok(bytes.clone()));
            let mut short = &bytes[..10];
            assert!(read_tpkt(&mut short, MAX_CONFIRM).await.is_err());
            let mut long = bytes.as_slice();
            assert!(read_tpkt(&mut long, 18).await.is_err());
            let mut wrong = [0x02, 0x00, 0x00, 0x04].as_slice();
            assert!(read_tpkt(&mut wrong, MAX_CONFIRM).await.is_err());
        });
    }
}
