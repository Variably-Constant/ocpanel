//! Uploaded app images between the browser and the helper, in pieces over
//! the bulk channel: an image a dialog posts, sent to the helper to be
//! checked and kept, and a kept image read back as the browser takes it.

use axum::body::{Body, Bytes};
use data_encoding::BASE64;

use super::app_forms::Refused;
use super::*;
use crate::service::IMAGE_PIECE;

/// Has the helper keep an uploaded image as an app's `role`, sent a piece
/// at a time; the name it is kept under.
pub(super) async fn keep(
    app: &App,
    session: &str,
    csrf: &str,
    role: &str,
    bytes: &[u8],
) -> Result<String, Refused> {
    let size = u64::try_from(bytes.len()).map_err(|error| {
        Refused::Failed(format!(
            "an image of {} bytes does not fit: {error}",
            bytes.len()
        ))
    })?;
    let begun = app
        .bulk
        .call(Call::BeginAppImage {
            session: session.to_owned(),
            csrf: csrf.to_owned(),
            role: role.to_owned(),
            size,
        })
        .await;
    let id = match begun {
        Ok(Reply::AppImageBegun { id }) => id,
        other => return Err(refusal(other, "an image upload's start")),
    };
    for piece in bytes.chunks(IMAGE_PIECE) {
        let sent = app
            .bulk
            .call(Call::AppImagePart {
                session: session.to_owned(),
                id: id.clone(),
                bytes: BASE64.encode(piece),
            })
            .await;
        match sent {
            Ok(Reply::Done) => {}
            other => return Err(refusal(other, "a piece of an uploaded image")),
        }
    }
    let kept = app
        .bulk
        .call(Call::KeepAppImage {
            session: session.to_owned(),
            csrf: csrf.to_owned(),
            id,
        })
        .await;
    match kept {
        Ok(Reply::AppImage { file }) => Ok(file),
        other => Err(refusal(other, "an uploaded image")),
    }
}

/// Why the helper's `reply` to `what` gave no image.
fn refusal(reply: Result<Reply, String>, what: &str) -> Refused {
    match reply {
        Ok(Reply::Denied) => Refused::SignedOut,
        Ok(Reply::Invalid { message }) => Refused::Invalid(message),
        Ok(other) => Refused::Failed(format!("the helper replied to {what} with {other:?}")),
        Err(error) => Refused::Failed(error),
    }
}

/// Who asks the helper for a kept app image, by their session: a signed-in
/// admin, or a session of the full portal.
#[derive(Clone)]
pub(super) enum Asker {
    Admin(String),
    Portal(String),
}

/// A piece of a kept app image as the helper sent it, with the image's
/// Content-Type and whole size in bytes.
struct Piece {
    media_type: String,
    size: u64,
    bytes: Vec<u8>,
}

impl Asker {
    /// The piece of the kept image `file` that starts at `offset`; none
    /// when the helper refuses the image to this asker.
    async fn piece(
        &self,
        helper: &Helper,
        file: &str,
        offset: u64,
    ) -> Result<Option<Piece>, String> {
        let (media_type, size, bytes) = match self {
            Asker::Admin(session) => {
                let asked = Call::AppImage {
                    session: session.clone(),
                    file: file.to_owned(),
                    offset,
                };
                match helper.call(asked).await? {
                    Reply::Image {
                        media_type,
                        size,
                        bytes,
                    } => (media_type, size, bytes),
                    Reply::Denied | Reply::Invalid { .. } => return Ok(None),
                    other => {
                        return Err(format!("the helper replied to an app image with {other:?}"));
                    }
                }
            }
            Asker::Portal(session) => {
                let request = PortalRequest::AppImage {
                    session: session.clone(),
                    file: file.to_owned(),
                    offset,
                };
                match helper.call(Call::Portal { request }).await? {
                    Reply::Portal {
                        response:
                            PortalResponse::Image {
                                media_type,
                                size,
                                bytes,
                            },
                    } => (media_type, size, bytes),
                    Reply::Portal {
                        response: PortalResponse::Denied | PortalResponse::Invalid { .. },
                    } => return Ok(None),
                    Reply::Portal {
                        response: PortalResponse::Error { message },
                    } => return Err(message),
                    other => {
                        return Err(format!("the helper replied to an app image with {other:?}"));
                    }
                }
            }
        };
        let bytes = BASE64.decode(bytes.as_bytes()).map_err(|error| {
            format!("the helper sent a piece of an app image that is not base64: {error}")
        })?;
        Ok(Some(Piece {
            media_type,
            size,
            bytes,
        }))
    }
}

/// Where an app image's download stands: who reads which image, the next
/// piece's offset, the image's size, and its first piece until it is sent.
struct Reading {
    helper: Helper,
    asker: Asker,
    file: String,
    offset: u64,
    size: u64,
    first: Option<Vec<u8>>,
}

/// The kept app image `file` for `asker`. Its first piece is read before
/// the reply, so a refused image is a plain 404; the rest is read as the
/// browser takes it. Its name is its digest, so the browser may keep it as
/// long as it likes.
pub(super) async fn send(app: &App, asker: Asker, file: String) -> Response {
    let first = match asker.piece(&app.bulk, &file, 0).await {
        Ok(Some(piece)) => piece,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => return failure(&error),
    };
    let media_type = match HeaderValue::from_str(&first.media_type) {
        Ok(value) => value,
        Err(error) => {
            return failure(&format!(
                "the helper sent an app image of the type '{}': {error}",
                first.media_type
            ));
        }
    };
    let offset = match u64::try_from(first.bytes.len()) {
        Ok(offset) => offset,
        Err(error) => {
            return failure(&format!("a piece of an app image does not fit: {error}"));
        }
    };
    let size = first.size;
    let reading = Reading {
        helper: app.bulk.clone(),
        asker,
        file,
        offset,
        size,
        first: Some(first.bytes),
    };
    let pieces = futures_util::stream::unfold(Some(reading), |state| async move {
        let mut reading = state?;
        if let Some(first) = reading.first.take() {
            return Some((Ok(Bytes::from(first)), Some(reading)));
        }
        if reading.offset >= reading.size {
            return None;
        }
        let read = reading
            .asker
            .piece(&reading.helper, &reading.file, reading.offset)
            .await;
        let piece = match read {
            Ok(Some(piece)) if piece.size == reading.size && !piece.bytes.is_empty() => {
                u64::try_from(piece.bytes.len())
                    .map(|length| (piece.bytes, length))
                    .map_err(|error| format!("a piece of an app image does not fit: {error}"))
            }
            Ok(Some(piece)) => Err(format!(
                "{} changed from {} to {} bytes while it was sent",
                reading.file, reading.size, piece.size
            )),
            Ok(None) => Err(format!("the helper stopped sending {}", reading.file)),
            Err(error) => Err(error),
        };
        match piece {
            Ok((bytes, length)) => {
                reading.offset = reading.offset.saturating_add(length);
                Some((Ok(Bytes::from(bytes)), Some(reading)))
            }
            Err(error) => {
                crate::console::log_warn!("web", "an app image's download stopped: {error}");
                Some((Err(std::io::Error::other(error)), None))
            }
        }
    });
    let mut response = Response::new(Body::from_stream(pieces));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, media_type);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=31536000, immutable"),
    );
    response
}
