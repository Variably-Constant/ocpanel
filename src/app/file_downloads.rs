//! The files a browser gets from a file page, at
//! /files/<name>/<how>/<key>/<item>/<file name>: `download` keeps a file, and
//! `open` shows it in a tab. Each is a plain request, so the browser's own
//! download list shows its progress and resumes it. The worker it comes to
//! passes it to the page's session, which has the connection to the host.
//!
//! The key is random and the page's alone, and the request must come from the
//! page's portal session too. Only pictures, PDFs, text, sound and video are
//! shown, each as its own type and under a policy that admits no script; any
//! other file is one to keep.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use axum::body::{Body, Bytes};
use futures_util::stream;
use subetha_core::SwapCell;
use tokio::sync::{mpsc, oneshot};

use super::portal_socket::{note, signed_out};
use super::*;

/// How many requests for files wait for a page's session.
const ASKS: usize = 16;

/// The Content-Security-Policy of a file shown in a tab: the browser's own
/// viewer of it, and nothing else.
const SHOWN_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; img-src 'self'; \
     media-src 'self'; object-src 'self'; style-src 'unsafe-inline'; form-action 'none'; \
     frame-ancestors 'none'; base-uri 'none'";

/// What the browser does with a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum How {
    Keep,
    Show,
}

/// Which bytes of a file a request wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    Whole,
    /// From the first byte named up to and with the second, or to the end.
    From(u64, Option<u64>),
    /// As many of the last bytes as named.
    Last(u64),
}

impl Part {
    /// The part a Range header names. One that names several parts, or none,
    /// is left out, and the whole file is sent.
    fn read(range: &str) -> Part {
        let Some(named) = range.trim().strip_prefix("bytes=") else {
            return Part::Whole;
        };
        let Some((first, last)) = named.split_once('-') else {
            return Part::Whole;
        };
        let part = match (first.trim(), last.trim()) {
            ("", last) => last.parse().map(Part::Last),
            (first, "") => first.parse().map(|first| Part::From(first, None)),
            (first, last) => first
                .parse()
                .and_then(|first| last.parse().map(|last: u64| Part::From(first, Some(last)))),
        };
        match part {
            Ok(Part::From(first, Some(last))) if last < first => Part::Whole,
            Ok(part) => part,
            Err(error) => {
                note!("a request for a part of a file, '{range}': {error}");
                Part::Whole
            }
        }
    }

    /// The first byte of the part in a file of `size` bytes and the one after
    /// its last; none when the file has no such part.
    fn within(self, size: u64) -> Option<(u64, u64)> {
        let (start, end) = match self {
            Part::Whole => return Some((0, size)),
            Part::From(first, None) => (first, size),
            Part::From(first, Some(last)) => (first, last.saturating_add(1).min(size)),
            Part::Last(length) => (size.saturating_sub(length), size),
        };
        (start < end).then_some((start, end))
    }
}

/// What a request wants of a file.
#[derive(Debug)]
pub(super) struct Wanted {
    pub(super) how: How,
    part: Part,
    /// The version of the file the part is for, as its first response named it.
    version: Option<String>,
    /// Whether the request is for the response's headers alone.
    pub(super) head: bool,
}

impl Wanted {
    fn read(how: How, head: bool, headers: &HeaderMap) -> Result<Wanted, String> {
        let part = header_text(headers, &header::RANGE)?.map_or(Part::Whole, Part::read);
        let version = header_text(headers, &header::IF_RANGE)?.map(str::to_owned);
        Ok(Wanted {
            how,
            part,
            version,
            head,
        })
    }

    /// Whether it wants the file from its first byte.
    pub(super) fn is_from_the_start(&self) -> bool {
        matches!(self.part, Part::Whole | Part::From(0, _))
    }
}

/// A request for a file, on its way to the page's session.
pub(super) struct Ask {
    /// The file, as a page names an item.
    pub(super) item: String,
    pub(super) wanted: Wanted,
    pub(super) reply: oneshot::Sender<Response>,
}

/// A page whose files a browser can get.
struct Page {
    session: [u8; 32],
    /// The file share's name.
    name: String,
    asks: mpsc::Sender<Ask>,
}

/// Every such page of the process, by the SHA-256 of its key.
fn pages() -> &'static SwapCell<HashMap<[u8; 32], Arc<Page>>> {
    static PAGES: OnceLock<SwapCell<HashMap<[u8; 32], Arc<Page>>>> = OnceLock::new();
    PAGES.get_or_init(SwapCell::default)
}

/// The requests for the files of one page, which end when this goes.
pub(super) struct Downloads {
    digest: [u8; 32],
    pub(super) asks: mpsc::Receiver<Ask>,
}

impl Downloads {
    /// Lets the browser get files of the share `name` in the portal session
    /// with the token `session`; also the key its requests name.
    pub(super) fn open(session: &str, name: &str) -> Result<(Downloads, String), String> {
        let key = crate::secret::token()?;
        let digest = crate::secret::digest(&key);
        let (sender, asks) = mpsc::channel(ASKS);
        let page = Arc::new(Page {
            session: crate::secret::digest(session),
            name: name.to_owned(),
            asks: sender,
        });
        pages().rcu(|all| {
            let mut all = all.clone();
            all.insert(digest, Arc::clone(&page));
            all
        });
        Ok((Downloads { digest, asks }, key))
    }
}

impl Drop for Downloads {
    fn drop(&mut self) {
        pages().rcu(|all| {
            let mut all = all.clone();
            all.remove(&self.digest);
            all
        });
    }
}

/// The response when the page a file was opened from has closed.
fn page_closed() -> Response {
    plain(
        StatusCode::GONE,
        "The page this file was opened from is closed. Open the file share again.",
    )
}

/// A file of a file page's share, whole or the part the request wants.
pub(super) async fn content(
    Path((name, how, key, item, _file_name)): Path<(String, String, String, String, String)>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let how = match how.as_str() {
        "download" => How::Keep,
        "open" => How::Show,
        _other => return not_found().await,
    };
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => crate::secret::digest(&session),
        Ok(None) => return signed_out(),
        Err(error) => return bad_request(&error),
    };
    let wanted = match Wanted::read(how, method == Method::HEAD, &headers) {
        Ok(wanted) => wanted,
        Err(error) => return bad_request(&error),
    };
    let page = pages().load().get(&crate::secret::digest(&key)).cloned();
    let asks = match page {
        Some(page) if page.session == session && page.name == name => page.asks.clone(),
        Some(_) | None => return page_closed(),
    };
    let (reply, replied) = oneshot::channel();
    let ask = Ask {
        item,
        wanted,
        reply,
    };
    if asks.send(ask).await.is_err() {
        return page_closed();
    }
    match replied.await {
        Ok(response) => response,
        Err(error) => {
            note!("a request for a file ended with its page: {error}");
            page_closed()
        }
    }
}

/// The bytes of a file that go with a response.
pub(super) struct Content {
    /// The first byte, and the one after the last.
    pub(super) start: u64,
    pub(super) end: u64,
    /// Where they go, in order.
    pub(super) to: mpsc::Sender<Result<Bytes, std::io::Error>>,
}

/// The response to `wanted` for the file `name`, of `size` bytes and changed
/// last at `modified`, and the bytes of the file that go with it, if any do.
pub(super) fn response(
    wanted: &Wanted,
    name: &str,
    size: u64,
    modified: Option<i64>,
) -> Result<(Response, Option<Content>), String> {
    let value = |text: String| {
        HeaderValue::from_str(&text).map_err(|error| format!("'{text}' is no header: {error}"))
    };
    let version = modified.map(|modified| format!("\"{size:x}-{modified:x}\""));
    let part = match wanted.version.is_none() || wanted.version == version {
        true => wanted.part,
        false => Part::Whole,
    };
    let Some((start, end)) = part.within(size) else {
        let mut response = plain(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "The file has no such part.",
        );
        let range = value(format!("bytes */{size}"))?;
        response.headers_mut().insert(header::CONTENT_RANGE, range);
        return Ok((response, None));
    };
    let (to, parts) = mpsc::channel(1);
    let body = Body::from_stream(stream::unfold(
        parts,
        |mut parts: mpsc::Receiver<Result<Bytes, std::io::Error>>| async move {
            parts.recv().await.map(|part| (part, parts))
        },
    ));
    let mut response = Response::new(body);
    if part != Part::Whole {
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
        let range = value(format!("bytes {start}-{}/{size}", end - 1))?;
        response.headers_mut().insert(header::CONTENT_RANGE, range);
    }
    let shown = match wanted.how {
        How::Keep => None,
        How::Show => shown_as(name),
    };
    let (disposition, media_type) = match shown {
        Some(media_type) => ("inline", media_type),
        None => ("attachment", "application/octet-stream"),
    };
    let encoded = crate::oidcprovider::encode(name);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(media_type));
    headers.insert(
        header::CONTENT_DISPOSITION,
        value(format!("{disposition}; filename*=UTF-8''{encoded}"))?,
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(end - start));
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(version) = version {
        headers.insert(header::ETAG, value(version)?);
    }
    if shown.is_some() {
        response
            .extensions_mut()
            .insert(PagePolicy(HeaderValue::from_static(
                SHOWN_CONTENT_SECURITY_POLICY,
            )));
    }
    Ok((response, Some(Content { start, end, to })))
}

/// The type the file `name` is shown as in a tab, by the ending of its name;
/// none for a file that is only one to keep. None of these types runs a
/// script in the portal's name: a web page, an SVG picture or an XML file
/// would, or is shown as the text it is.
pub(super) fn shown_as(name: &str) -> Option<&'static str> {
    let (_name, ending) = name.rsplit_once('.')?;
    Some(match ending.to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "pdf" => "application/pdf",
        "txt" | "text" | "log" | "md" | "csv" | "tsv" | "json" | "xml" | "yml" | "yaml"
        | "toml" | "ini" | "conf" | "cfg" => "text/plain; charset=utf-8",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "ogv" => "video/ogg",
        _other => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wanted(how: How, headers: &[(HeaderName, &str)]) -> Wanted {
        let headers = headers
            .iter()
            .map(|(name, value)| (name.clone(), HeaderValue::from_str(value).unwrap()))
            .collect();
        Wanted::read(how, false, &headers).unwrap()
    }

    fn text<'a>(response: &'a Response, name: &HeaderName) -> &'a str {
        response.headers()[name].to_str().unwrap()
    }

    #[test]
    fn a_range_names_one_part_or_the_whole_file_is_sent() {
        for (range, part, bytes) in [
            ("bytes=0-", Part::From(0, None), Some((0, 100))),
            ("bytes=90-", Part::From(90, None), Some((90, 100))),
            ("bytes=10-19", Part::From(10, Some(19)), Some((10, 20))),
            ("bytes=10-900", Part::From(10, Some(900)), Some((10, 100))),
            ("bytes=-30", Part::Last(30), Some((70, 100))),
            ("bytes=-300", Part::Last(300), Some((0, 100))),
            ("bytes=100-", Part::From(100, None), None),
            ("bytes=-0", Part::Last(0), None),
            ("bytes=20-10", Part::Whole, Some((0, 100))),
            ("bytes=0-9,20-29", Part::Whole, Some((0, 100))),
            ("bytes=a-b", Part::Whole, Some((0, 100))),
            ("lines=1-2", Part::Whole, Some((0, 100))),
        ] {
            assert_eq!(Part::read(range), part, "{range}");
            assert_eq!(part.within(100), bytes, "{range}");
        }
        assert_eq!(Part::Whole.within(0), Some((0, 0)));
        let last = Part::From(1, Some(u64::MAX));
        assert_eq!(last.within(5), Some((1, 5)));
    }

    /// The first byte that goes with a response, and the one after the last.
    fn part(content: Option<Content>) -> Option<(u64, u64)> {
        content.map(|content| (content.start, content.end))
    }

    #[test]
    fn a_part_is_sent_for_the_same_version_of_the_file_alone() {
        let whole = wanted(How::Keep, &[]);
        assert!(whole.is_from_the_start());
        let (first, content) =
            response(&whole, "Zürich 2026.pdf", 100, Some(1_700_000_000)).unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(part(content), Some((0, 100)));
        assert_eq!(text(&first, &header::CONTENT_LENGTH), "100");
        assert_eq!(
            text(&first, &header::CONTENT_DISPOSITION),
            "attachment; filename*=UTF-8''Z%C3%BCrich%202026.pdf"
        );
        assert_eq!(
            text(&first, &header::CONTENT_TYPE),
            "application/octet-stream"
        );
        let version = text(&first, &header::ETAG);

        let rest = [(header::RANGE, "bytes=40-"), (header::IF_RANGE, version)];
        let rest = wanted(How::Keep, &rest);
        assert!(!rest.is_from_the_start());
        let (same, content) = response(&rest, "a", 100, Some(1_700_000_000)).unwrap();
        assert_eq!(same.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(text(&same, &header::CONTENT_RANGE), "bytes 40-99/100");
        assert_eq!(part(content), Some((40, 100)));
        let (changed, content) = response(&rest, "a", 100, Some(1_700_000_001)).unwrap();
        assert_eq!(changed.status(), StatusCode::OK);
        assert_eq!(part(content), Some((0, 100)));

        let past = wanted(How::Keep, &[(header::RANGE, "bytes=100-")]);
        let (none, content) = response(&past, "a", 100, None).unwrap();
        assert_eq!(none.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(text(&none, &header::CONTENT_RANGE), "bytes */100");
        assert_eq!(part(content), None);
    }

    #[test]
    fn only_a_harmless_type_is_shown_in_a_tab() {
        for name in [
            "a.html",
            "a.svg",
            "a.xhtml",
            "a.js",
            "a.exe",
            "a",
            "png",
            "a.pdf.zip",
        ] {
            assert_eq!(shown_as(name), None, "{name}");
        }
        assert_eq!(shown_as("Plan.PDF"), Some("application/pdf"));
        assert_eq!(shown_as("feed.xml"), Some("text/plain; charset=utf-8"));

        let show = wanted(How::Show, &[]);
        let (picture, _content) = response(&show, "a.png", 5, None).unwrap();
        assert_eq!(text(&picture, &header::CONTENT_TYPE), "image/png");
        assert_eq!(
            text(&picture, &header::CONTENT_DISPOSITION),
            "inline; filename*=UTF-8''a.png"
        );
        assert!(picture.extensions().get::<PagePolicy>().is_some());
        assert!(!picture.headers().contains_key(header::ETAG));
        let (page, _content) = response(&show, "a.html", 5, None).unwrap();
        assert_eq!(
            text(&page, &header::CONTENT_TYPE),
            "application/octet-stream"
        );
        assert!(text(&page, &header::CONTENT_DISPOSITION).starts_with("attachment;"));
    }
}
