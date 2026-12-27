//! How the portal's Apps page shows an app: the description, icon, accent
//! color and preview image an admin gives it, the views the page lays apps
//! out in, and the checks an uploaded image passes before it is kept.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{files, icons};

/// The longest description an app takes, in characters.
pub const MAX_DESCRIPTION: usize = 160;

/// The directory in the panel's data directory that keeps the images admins
/// upload for apps.
pub const IMAGES_DIR: &str = "app-images";

/// How long an uploaded image no app refers to is kept, in seconds: time
/// for the form that uploaded it to save the app that names it.
const UNREFERENCED_KEPT: u64 = 3600;

/// The bytes a PNG file starts with.
const PNG_SIGNATURE: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// The ways the portal's Apps page lays out a user's apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum View {
    /// A grid of tiles, each an icon over the app's name.
    Icons,
    /// Rows of icon, name and description.
    List,
    /// One table of every app's kind, description, address and last opening.
    Details,
    /// Large tiles that show the app's preview image, or its icon.
    Panels,
}

impl View {
    /// Every view, in the order the page's switch offers them.
    pub const ALL: [View; 4] = [View::Icons, View::List, View::Details, View::Panels];

    /// The view's name in forms, settings and saved files.
    pub fn name(self) -> &'static str {
        match self {
            View::Icons => "icons",
            View::List => "list",
            View::Details => "details",
            View::Panels => "panels",
        }
    }

    /// What the switch calls the view.
    pub fn label(self) -> &'static str {
        match self {
            View::Icons => "Icons",
            View::List => "List",
            View::Details => "Details",
            View::Panels => "Panels",
        }
    }

    /// The icon the switch shows for the view.
    pub fn icon(self) -> &'static str {
        match self {
            View::Icons => icons::SQUARES_FOUR,
            View::List => icons::LIST_BULLETS,
            View::Details => icons::TABLE,
            View::Panels => icons::CARDS,
        }
    }

    /// The view `text` names.
    pub fn parse(text: &str) -> Result<View, String> {
        View::ALL
            .into_iter()
            .find(|view| view.name() == text)
            .ok_or_else(|| format!("'{text}' is not a view: icons, list, details or panels"))
    }

    /// The setting that offers the view, on unless it is `false`.
    pub fn setting(self) -> &'static str {
        match self {
            View::Icons => "PORTAL_APPS_ICONS",
            View::List => "PORTAL_APPS_LIST",
            View::Details => "PORTAL_APPS_DETAILS",
            View::Panels => "PORTAL_APPS_PANELS",
        }
    }
}

/// The view the Apps page opens in and the views it offers, as the panel's
/// settings `get` reads them: PORTAL_APPS_VIEW, icons unless set, and every
/// view whose switch is not off, the view it opens in always among them.
pub fn views(
    get: &dyn Fn(&str) -> Result<Option<String>, String>,
) -> Result<(View, Vec<View>), String> {
    let opening = match get("PORTAL_APPS_VIEW")?
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
    {
        Some(text) => View::parse(&text).map_err(|error| format!("PORTAL_APPS_VIEW: {error}"))?,
        None => View::Icons,
    };
    let mut offered = Vec::new();
    for view in View::ALL {
        let name = view.setting();
        let on = match get(name)?.as_deref().map(str::trim) {
            None | Some("" | "true") => true,
            Some("false") => false,
            Some(other) => return Err(format!("{name}: '{other}' is neither true nor false")),
        };
        if on || view == opening {
            offered.push(view);
        }
    }
    Ok((opening, offered))
}

/// The colors an admin may give an app. The stylesheet gives each a shade for
/// the light theme and one for the dark, both readable on that theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Accent {
    Blue,
    Teal,
    Green,
    Amber,
    Orange,
    Red,
    Pink,
    Purple,
    Slate,
}

impl Accent {
    /// Every accent, in the order the dialog offers them.
    pub const ALL: [Accent; 9] = [
        Accent::Blue,
        Accent::Teal,
        Accent::Green,
        Accent::Amber,
        Accent::Orange,
        Accent::Red,
        Accent::Pink,
        Accent::Purple,
        Accent::Slate,
    ];

    /// The accent's name in forms, class names and saved files.
    pub fn name(self) -> &'static str {
        match self {
            Accent::Blue => "blue",
            Accent::Teal => "teal",
            Accent::Green => "green",
            Accent::Amber => "amber",
            Accent::Orange => "orange",
            Accent::Red => "red",
            Accent::Pink => "pink",
            Accent::Purple => "purple",
            Accent::Slate => "slate",
        }
    }

    /// What the dialog calls the accent.
    pub fn label(self) -> &'static str {
        match self {
            Accent::Blue => "Blue",
            Accent::Teal => "Teal",
            Accent::Green => "Green",
            Accent::Amber => "Amber",
            Accent::Orange => "Orange",
            Accent::Red => "Red",
            Accent::Pink => "Pink",
            Accent::Purple => "Purple",
            Accent::Slate => "Slate",
        }
    }

    /// The accent `text` names.
    pub fn parse(text: &str) -> Result<Accent, String> {
        Accent::ALL
            .into_iter()
            .find(|accent| accent.name() == text)
            .ok_or_else(|| format!("'{text}' is not one of the accent colors"))
    }
}

/// The kinds of app the Apps page lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Web,
    Terminal,
    Desktop,
    /// A program on an RDP host, opened as a RemoteApp.
    RemoteApp,
    /// A folder on a server, opened over SMB or SFTP.
    Files,
}

impl Kind {
    /// What the Details view calls the kind.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Web => "Web app",
            Kind::Terminal => "Terminal",
            Kind::Desktop => "Desktop",
            Kind::RemoteApp => "Remote app",
            Kind::Files => "Files",
        }
    }

    /// The icon an app of this kind shows until an admin gives it another.
    pub fn icon(self) -> &'static str {
        match self {
            Kind::Web | Kind::RemoteApp => icons::APP_WINDOW,
            Kind::Terminal => icons::TERMINAL_WINDOW,
            Kind::Desktop => icons::MONITOR,
            Kind::Files => icons::FOLDER,
        }
    }
}

/// An icon an admin may pick for an app from the panel's own set.
#[derive(Debug, PartialEq, Eq)]
pub struct BuiltinIcon {
    /// The icon's name in forms and saved files.
    pub name: &'static str,
    /// What the picker calls it.
    pub label: &'static str,
    /// Its SVG path data, for a 256 by 256 view box.
    pub path: &'static str,
}

const fn offered(name: &'static str, label: &'static str, path: &'static str) -> BuiltinIcon {
    BuiltinIcon { name, label, path }
}

/// The icons the picker offers, in its order.
pub const BUILTIN_ICONS: &[BuiltinIcon] = &[
    offered("app-window", "App window", icons::APP_WINDOW),
    offered("terminal", "Terminal", icons::TERMINAL_WINDOW),
    offered("monitor", "Monitor", icons::MONITOR),
    offered("laptop", "Laptop", icons::LAPTOP),
    offered("phone", "Phone", icons::PHONE),
    offered("devices", "Devices", icons::DEVICES),
    offered("hard-drives", "Hard drives", icons::HARD_DRIVES),
    offered("database", "Database", icons::DATABASE),
    offered("cloud", "Cloud", icons::CLOUD),
    offered("cube", "Cube", icons::CUBE),
    offered("stack", "Stack", icons::STACK),
    offered("folder", "Folder", icons::FOLDER),
    offered("file-text", "Document", icons::FILE_TEXT),
    offered("archive", "Archive", icons::ARCHIVE),
    offered("book-open", "Book", icons::BOOK_OPEN),
    offered("table", "Table", icons::TABLE),
    offered("chart-line", "Line chart", icons::CHART_LINE),
    offered("chart-pie", "Pie chart", icons::CHART_PIE_SLICE),
    offered("gauge", "Gauge", icons::GAUGE),
    offered("pulse", "Pulse", icons::PULSE),
    offered("kanban", "Kanban board", icons::KANBAN),
    offered("calendar", "Calendar", icons::CALENDAR_BLANK),
    offered("chat", "Chat", icons::CHAT_CENTERED_TEXT),
    offered("envelope", "Mail", icons::ENVELOPE_SIMPLE),
    offered("address-book", "Address book", icons::ADDRESS_BOOK),
    offered("users", "People", icons::USERS_THREE),
    offered("briefcase", "Briefcase", icons::BRIEFCASE),
    offered("code", "Code", icons::CODE),
    offered("git-branch", "Git branch", icons::GIT_BRANCH),
    offered("wrench", "Wrench", icons::WRENCH),
    offered("sliders", "Sliders", icons::SLIDERS),
    offered("printer", "Printer", icons::PRINTER),
    offered("video-camera", "Video camera", icons::VIDEO_CAMERA),
    offered("house", "House", icons::HOUSE),
    offered("globe", "Globe", icons::GLOBE_HEMISPHERE_WEST),
    offered("map-pin", "Map pin", icons::MAP_PIN),
    offered("shield", "Shield", icons::SHIELD_CHECK),
    offered("key", "Key", icons::KEY),
    offered("lock", "Lock", icons::LOCK),
];

/// The built-in icon `name` names.
pub fn builtin_icon(name: &str) -> Option<&'static BuiltinIcon> {
    BUILTIN_ICONS.iter().find(|icon| icon.name == name)
}

/// What an app's icon shows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Icon {
    /// The icon of the app's kind.
    #[default]
    Kind,
    /// One of the panel's own icons, by name.
    Builtin(String),
    /// An image an admin uploaded, by its file name.
    Image(String),
}

impl Icon {
    pub fn is_kind(&self) -> bool {
        *self == Icon::Kind
    }
}

/// The look of an entry the Apps page never lists, such as an app that
/// signs in through the portal.
pub static PLAIN: Look = Look {
    description: String::new(),
    icon: Icon::Kind,
    accent: None,
    preview: None,
};

/// How the Apps page shows one app, beyond its title.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Look {
    /// One line on what the app is for; empty for none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Icon::is_kind")]
    pub icon: Icon,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent: Option<Accent>,
    /// The file name of the preview image an admin uploaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

impl Look {
    /// Whether the look is all defaults, which a saved app leaves out.
    pub fn is_plain(&self) -> bool {
        *self == Look::default()
    }

    /// The name of the built-in icon the look shows, if it shows one.
    pub fn builtin(&self) -> Option<&str> {
        match &self.icon {
            Icon::Builtin(name) => Some(name),
            Icon::Kind | Icon::Image(_) => None,
        }
    }

    /// The file of the uploaded icon the look shows, if it shows one.
    pub fn image(&self) -> Option<&str> {
        match &self.icon {
            Icon::Image(file) => Some(file),
            Icon::Kind | Icon::Builtin(_) => None,
        }
    }

    /// The uploaded images the look refers to.
    pub fn images(&self) -> Vec<&str> {
        let mut images = Vec::new();
        if let Icon::Image(file) = &self.icon {
            images.push(file.as_str());
        }
        if let Some(file) = &self.preview {
            images.push(file.as_str());
        }
        images
    }

    /// Checks a look read from a file or made from a form: a description of
    /// one line, a built-in icon the panel has, and image names of the shape
    /// check_image gives.
    pub fn check(&self) -> Result<(), String> {
        let description = check_description(&self.description)?;
        if description != self.description {
            return Err("a description has no spaces at its start or end".to_owned());
        }
        match &self.icon {
            Icon::Kind => {}
            Icon::Builtin(name) => {
                builtin_icon(name)
                    .ok_or_else(|| format!("'{name}' is not one of the panel's icons"))?;
            }
            Icon::Image(file) => {
                image_format(file)
                    .ok_or_else(|| format!("'{file}' is not an uploaded image's name"))?;
            }
        }
        if let Some(file) = &self.preview {
            image_format(file)
                .ok_or_else(|| format!("'{file}' is not an uploaded image's name"))?;
        }
        Ok(())
    }
}

/// A description from a form, trimmed: one line of at most MAX_DESCRIPTION
/// characters.
pub fn check_description(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.chars().any(char::is_control) {
        return Err("a description is one line, without tabs or line breaks".to_owned());
    }
    let count = text.chars().count();
    if count > MAX_DESCRIPTION {
        return Err(format!(
            "a description is at most {MAX_DESCRIPTION} characters; this one has {count}"
        ));
    }
    Ok(text.to_owned())
}

/// The image formats an upload may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Png,
    Jpeg,
    Webp,
}

impl Format {
    const ALL: [Format; 3] = [Format::Png, Format::Jpeg, Format::Webp];

    /// The extension a kept image of this format is named with.
    pub fn extension(self) -> &'static str {
        match self {
            Format::Png => "png",
            Format::Jpeg => "jpg",
            Format::Webp => "webp",
        }
    }

    /// The Content-Type an image of this format is served with.
    pub fn media_type(self) -> &'static str {
        match self {
            Format::Png => "image/png",
            Format::Jpeg => "image/jpeg",
            Format::Webp => "image/webp",
        }
    }
}

/// What an uploaded image is for, which sets its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Icon,
    Preview,
}

impl Role {
    /// The most bytes an image for this role may have.
    pub const fn max_bytes(self) -> usize {
        match self {
            Role::Icon => 256 << 10,
            Role::Preview => 8 << 20,
        }
    }

    /// The most pixels either side of an image for this role may have.
    pub fn max_side(self) -> u32 {
        match self {
            Role::Icon => 1024,
            Role::Preview => 4096,
        }
    }

    /// The role's name in forms and messages.
    pub fn name(self) -> &'static str {
        match self {
            Role::Icon => "icon",
            Role::Preview => "preview",
        }
    }

    /// The role `name` gives, as forms send it.
    pub fn parse(name: &str) -> Result<Role, String> {
        match name {
            "icon" => Ok(Role::Icon),
            "preview" => Ok(Role::Preview),
            other => Err(format!("'{other}' is not an app image's role")),
        }
    }
}

/// An uploaded image that passed its checks, and the name it is kept under:
/// its SHA-256 in lower-case hex and its format's extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub format: Format,
    pub width: u32,
    pub height: u32,
    pub file: String,
}

/// A piece of a kept image, with the format and size of the whole image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    pub format: Format,
    pub size: u64,
    pub bytes: Vec<u8>,
}

/// Checks an uploaded image by its bytes, whatever its name says: a PNG,
/// JPEG or WebP image within `role`'s size and sides.
pub fn check_image(bytes: &[u8], role: Role) -> Result<Checked, String> {
    let what = role.name();
    if bytes.is_empty() {
        return Err(format!("the {what} image is empty"));
    }
    if let Some(refusal) = over_limit(bytes.len(), role) {
        return Err(refusal);
    }
    let (format, size) = if bytes.starts_with(PNG_SIGNATURE) {
        (Format::Png, png_size(bytes))
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        (Format::Jpeg, jpeg_size(bytes))
    } else if bytes.get(0..4) == Some(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        (Format::Webp, webp_size(bytes))
    } else if looks_like_svg(bytes) {
        return Err(format!(
            "the {what} image is an SVG image, which can contain script; use a PNG, JPEG or WebP image"
        ));
    } else {
        return Err(format!("the {what} image is not a PNG, JPEG or WebP image"));
    };
    let Some((width, height)) = size else {
        return Err(format!(
            "the {what} image's size cannot be read from its {} header",
            format.extension()
        ));
    };
    let side = role.max_side();
    if width == 0 || height == 0 || width > side || height > side {
        return Err(format!(
            "the {what} image is {width} by {height} pixels; each side is 1 to {side}"
        ));
    }
    Ok(Checked {
        format,
        width,
        height,
        file: format!(
            "{}.{}",
            HEXLOWER.encode(&Sha256::digest(bytes)),
            format.extension()
        ),
    })
}

/// The refusal for an image of `size` bytes as `role`, when that is more
/// than the role allows.
pub fn over_limit(size: usize, role: Role) -> Option<String> {
    (size > role.max_bytes()).then(|| {
        format!(
            "the {} image is {}, over the {} limit",
            role.name(),
            amount(size),
            amount(role.max_bytes())
        )
    })
}

/// `bytes` in the binary units the dialogs' hints count: whole KB below a
/// megabyte, else MB to one decimal place, each rounded up.
fn amount(bytes: usize) -> String {
    if bytes < 1 << 20 {
        return format!("{} KB", bytes.div_ceil(1 << 10));
    }
    let tenths = bytes.saturating_mul(10).div_ceil(1 << 20);
    match tenths % 10 {
        0 => format!("{} MB", tenths / 10),
        rest => format!("{}.{rest} MB", tenths / 10),
    }
}

/// The format of a kept image named `file`, or None for a name check_image
/// never gives, such as one with a path in it.
pub fn image_format(file: &str) -> Option<Format> {
    let (stem, extension) = file.split_once('.')?;
    let hex = stem.len() == 64
        && stem
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if !hex {
        return None;
    }
    Format::ALL
        .into_iter()
        .find(|format| format.extension() == extension)
}

/// The images admins uploaded for apps, each named by its SHA-256, in a
/// directory root alone reads.
#[derive(Debug, Clone)]
pub struct Images {
    dir: PathBuf,
}

impl Images {
    /// The images kept under the panel's data directory `data_dir`.
    pub fn new(data_dir: &Path) -> Images {
        Images {
            dir: data_dir.join(IMAGES_DIR),
        }
    }

    /// Checks an uploaded image and keeps it: what the checks found, and the
    /// name it is kept under.
    pub fn keep(&self, bytes: &[u8], role: Role) -> Result<Checked, String> {
        let checked = check_image(bytes, role)?;
        files::create_private_dir(&self.dir)?;
        files::write_private(&self.dir.join(&checked.file), bytes)?;
        Ok(checked)
    }

    /// Whether the image `file` is kept.
    pub fn has(&self, file: &str) -> bool {
        image_format(file).is_some() && self.dir.join(file).is_file()
    }

    /// The piece of the image `file` that starts at `offset`, of at most
    /// `most` bytes; empty from the image's end.
    pub fn read_piece(&self, file: &str, offset: u64, most: usize) -> Result<Piece, String> {
        let format = image_format(file)
            .ok_or_else(|| format!("'{file}' is not an uploaded image's name"))?;
        let path = self.dir.join(file);
        let failed = |error: std::io::Error| format!("{}: {error}", path.display());
        let mut opened = File::open(&path).map_err(failed)?;
        let size = opened.metadata().map_err(failed)?.len();
        if offset > size {
            return Err(format!("{file} has {size} bytes, none from {offset}"));
        }
        opened.seek(SeekFrom::Start(offset)).map_err(failed)?;
        let most = u64::try_from(most)
            .map_err(|error| format!("a piece of {most} bytes does not fit: {error}"))?;
        let mut bytes = Vec::new();
        opened.take(most).read_to_end(&mut bytes).map_err(failed)?;
        Ok(Piece {
            format,
            size,
            bytes,
        })
    }

    /// Removes the kept images `referenced` leaves out that were written
    /// more than UNREFERENCED_KEPT seconds before `now`, in Unix seconds; how
    /// many it removed.
    pub fn sweep(&self, referenced: &BTreeSet<&str>, now: u64) -> Result<usize, String> {
        let listing = match fs::read_dir(&self.dir) {
            Ok(listing) => listing,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(format!("{}: {error}", self.dir.display())),
        };
        let now = UNIX_EPOCH + Duration::from_secs(now);
        let mut removed = 0;
        for entry in listing {
            let entry = entry.map_err(|error| format!("{}: {error}", self.dir.display()))?;
            let path = entry.path();
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if image_format(name).is_none() || referenced.contains(name) {
                continue;
            }
            let written = entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .map_err(|error| format!("{}: {error}", path.display()))?;
            let old = now
                .duration_since(written)
                .is_ok_and(|age| age.as_secs() >= UNREFERENCED_KEPT);
            if old {
                fs::remove_file(&path).map_err(|error| format!("{}: {error}", path.display()))?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.get(12..16)? != b"IHDR" {
        return None;
    }
    Some((be32(bytes, 16)?, be32(bytes, 20)?))
}

/// The width and height a JPEG's first frame header gives, walking its
/// segments from the start; fill bytes may stand before any marker.
fn jpeg_size(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut at = 2;
    loop {
        if *bytes.get(at)? != 0xFF {
            return None;
        }
        while *bytes.get(at + 1)? == 0xFF {
            at += 1;
        }
        match *bytes.get(at + 1)? {
            0x01 | 0xD0..=0xD8 => at += 2,
            0xD9 | 0xDA => return None,
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                let height = be16(bytes, at + 5)?;
                let width = be16(bytes, at + 7)?;
                return Some((u32::from(width), u32::from(height)));
            }
            _ => {
                let length = usize::from(be16(bytes, at + 2)?);
                if length < 2 {
                    return None;
                }
                at = at.checked_add(2 + length)?;
            }
        }
    }
}

/// The width and height of a WebP image's canvas, from its lossy, lossless
/// or extended header.
fn webp_size(bytes: &[u8]) -> Option<(u32, u32)> {
    match bytes.get(12..16)? {
        b"VP8 " => {
            if bytes.get(23..26)? != [0x9D, 0x01, 0x2A].as_slice() {
                return None;
            }
            Some((
                u32::from(le16(bytes, 26)? & 0x3FFF),
                u32::from(le16(bytes, 28)? & 0x3FFF),
            ))
        }
        b"VP8L" => {
            if *bytes.get(20)? != 0x2F {
                return None;
            }
            let bits = le32(bytes, 21)?;
            Some(((bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1))
        }
        b"VP8X" => Some((le24(bytes, 24)? + 1, le24(bytes, 27)? + 1)),
        _ => None,
    }
}

/// Whether `bytes` start, after any byte order mark and white space, the way
/// an SVG file does.
fn looks_like_svg(bytes: &[u8]) -> bool {
    let bytes = match bytes.strip_prefix(b"\xEF\xBB\xBF") {
        Some(rest) => rest,
        None => bytes,
    };
    let Some(first) = bytes.iter().position(|byte| !byte.is_ascii_whitespace()) else {
        return false;
    };
    let head: Vec<u8> = bytes[first..]
        .iter()
        .take(5)
        .map(u8::to_ascii_lowercase)
        .collect();
    head.starts_with(b"<svg") || head.starts_with(b"<?xml")
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let pair = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([pair[0], pair[1]]))
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    let four = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([four[0], four[1], four[2], four[3]]))
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    let pair = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([pair[0], pair[1]]))
}

fn le24(bytes: &[u8], at: usize) -> Option<u32> {
    let three = bytes.get(at..at.checked_add(3)?)?;
    Some(u32::from_le_bytes([three[0], three[1], three[2], 0]))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let four = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([four[0], four[1], four[2], four[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PNG's signature and IHDR chunk.
    fn png(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = PNG_SIGNATURE.to_vec();
        bytes.extend_from_slice(&13u32.to_be_bytes());
        bytes.extend_from_slice(b"IHDR");
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 6, 0, 0, 0]);
        bytes
    }

    /// A JPEG's start: an APP0 segment, then fill bytes before a baseline
    /// frame header.
    fn jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut bytes = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        bytes.extend_from_slice(b"JFIF\0");
        bytes.extend_from_slice(&[1, 1, 0, 0, 1, 0, 1, 0, 0]);
        bytes.extend_from_slice(&[0xFF, 0xFF, 0xC0, 0x00, 0x11, 8]);
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&[3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        bytes
    }

    /// A WebP file of one chunk.
    fn webp(chunk: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).unwrap();
        let mut bytes = b"RIFF".to_vec();
        bytes.extend_from_slice(&(length + 12).to_le_bytes());
        bytes.extend_from_slice(b"WEBP");
        bytes.extend_from_slice(chunk);
        bytes.extend_from_slice(&length.to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn views_and_accents_are_named_and_parsed_back() {
        for view in View::ALL {
            assert_eq!(View::parse(view.name()), Ok(view));
            assert!(!view.icon().is_empty());
        }
        for accent in Accent::ALL {
            assert_eq!(Accent::parse(accent.name()), Ok(accent));
        }
        assert!(View::parse("tiles").unwrap_err().contains("not a view"));
        assert!(Accent::parse("Blue").is_err());
        assert_eq!(
            serde_json::to_string(&(View::Panels, Accent::Teal)).unwrap(),
            r#"["panels","teal"]"#
        );
    }

    #[test]
    fn the_settings_choose_the_opening_view_and_those_offered() {
        let read = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect();
            views(&move |name| {
                Ok(pairs
                    .iter()
                    .find(|(known, _)| known == name)
                    .map(|(_, value)| value.clone()))
            })
        };
        assert_eq!(read(&[]), Ok((View::Icons, View::ALL.to_vec())));
        assert_eq!(
            read(&[
                ("PORTAL_APPS_VIEW", "details"),
                ("PORTAL_APPS_LIST", "false")
            ]),
            Ok((
                View::Details,
                vec![View::Icons, View::Details, View::Panels]
            ))
        );
        let only = [
            ("PORTAL_APPS_VIEW", "panels"),
            ("PORTAL_APPS_ICONS", "false"),
            ("PORTAL_APPS_LIST", "false"),
            ("PORTAL_APPS_DETAILS", "false"),
            ("PORTAL_APPS_PANELS", "false"),
        ];
        assert_eq!(read(&only), Ok((View::Panels, vec![View::Panels])));
        assert!(
            read(&[("PORTAL_APPS_VIEW", "tiles")])
                .unwrap_err()
                .starts_with("PORTAL_APPS_VIEW")
        );
        assert!(
            read(&[("PORTAL_APPS_LIST", "no")])
                .unwrap_err()
                .contains("neither true nor false")
        );
    }

    #[test]
    fn every_builtin_icon_has_a_name_of_its_own() {
        for (index, icon) in BUILTIN_ICONS.iter().enumerate() {
            assert_eq!(builtin_icon(icon.name), Some(icon));
            assert!(
                BUILTIN_ICONS[..index]
                    .iter()
                    .all(|other| other.name != icon.name)
            );
            assert!(
                icon.name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            );
            assert!(icon.path.starts_with('M'));
        }
        assert_eq!(builtin_icon("gear"), None);
    }

    #[test]
    fn a_description_is_one_trimmed_line_of_at_most_160_characters() {
        assert_eq!(
            check_description("  Team file shares "),
            Ok("Team file shares".to_owned())
        );
        assert_eq!(check_description(""), Ok(String::new()));
        let longest = "é".repeat(MAX_DESCRIPTION);
        assert_eq!(check_description(&longest), Ok(longest.clone()));
        let longer = format!("{longest}e");
        assert!(
            check_description(&longer)
                .unwrap_err()
                .contains("this one has 161")
        );
        assert!(
            check_description("two\nlines")
                .unwrap_err()
                .contains("one line")
        );
        assert!(check_description("a\ttab").is_err());
    }

    #[test]
    fn png_jpeg_and_webp_give_their_size_and_a_name_from_their_hash() {
        let image = png(64, 48);
        let checked = check_image(&image, Role::Icon).unwrap();
        assert_eq!(
            (checked.format, checked.width, checked.height),
            (Format::Png, 64, 48)
        );
        assert_eq!(
            checked.file,
            format!("{}.png", HEXLOWER.encode(&Sha256::digest(&image)))
        );
        let checked = check_image(&jpeg(320, 200), Role::Preview).unwrap();
        assert_eq!(
            (checked.format, checked.width, checked.height),
            (Format::Jpeg, 320, 200)
        );
        assert!(checked.file.ends_with(".jpg"));

        let extended = webp(b"VP8X", &[0, 0, 0, 0, 0x7F, 0x02, 0x00, 0xDF, 0x01, 0x00]);
        let checked = check_image(&extended, Role::Preview).unwrap();
        assert_eq!(
            (checked.format, checked.width, checked.height),
            (Format::Webp, 640, 480)
        );
        assert!(checked.file.ends_with(".webp"));
        let bits: u32 = 99 | (49 << 14);
        let mut lossless = vec![0x2F];
        lossless.extend_from_slice(&bits.to_le_bytes());
        let checked = check_image(&webp(b"VP8L", &lossless), Role::Icon).unwrap();
        assert_eq!((checked.width, checked.height), (100, 50));
        let lossy = [0x50, 0x2A, 0x00, 0x9D, 0x01, 0x2A, 0x80, 0x02, 0xE0, 0x01];
        let checked = check_image(&webp(b"VP8 ", &lossy), Role::Preview).unwrap();
        assert_eq!((checked.width, checked.height), (640, 480));
    }

    #[test]
    fn svg_and_other_formats_are_refused_by_their_bytes() {
        let svg = b"\xEF\xBB\xBF \n<svg xmlns=\"http://www.w3.org/2000/svg\"><script/></svg>";
        assert!(
            check_image(svg, Role::Icon)
                .unwrap_err()
                .contains("SVG image, which can contain script")
        );
        assert!(
            check_image(b"<?xml version=\"1.0\"?><svg/>", Role::Icon)
                .unwrap_err()
                .contains("SVG")
        );
        let gif = b"GIF89a\x10\x00\x10\x00";
        assert_eq!(
            check_image(gif, Role::Icon),
            Err("the icon image is not a PNG, JPEG or WebP image".to_owned())
        );
        assert_eq!(
            check_image(b"", Role::Preview),
            Err("the preview image is empty".to_owned())
        );
    }

    #[test]
    fn a_header_that_cannot_be_read_refuses_the_image() {
        let cut = png(64, 48)[..20].to_vec();
        assert!(
            check_image(&cut, Role::Icon)
                .unwrap_err()
                .contains("cannot be read from its png header")
        );
        let scan_first = [0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02];
        assert!(check_image(&scan_first, Role::Icon).is_err());
        let endless = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x00];
        assert!(check_image(&endless, Role::Icon).is_err());
        assert!(check_image(&webp(b"ALPH", &[0; 10]), Role::Icon).is_err());
        let wrong_start = webp(
            b"VP8 ",
            &[0x50, 0x2A, 0x00, 0x00, 0x00, 0x00, 0x80, 0x02, 0xE0, 0x01],
        );
        assert!(check_image(&wrong_start, Role::Icon).is_err());
    }

    #[test]
    fn an_image_over_its_role_limits_is_refused() {
        let mut big = png(64, 48);
        big.resize(300 << 10, 0);
        assert_eq!(
            check_image(&big, Role::Icon),
            Err("the icon image is 300 KB, over the 256 KB limit".to_owned())
        );
        assert!(check_image(&big, Role::Preview).is_ok());
        big.resize(8 << 20, 0);
        assert!(check_image(&big, Role::Preview).is_ok());
        big.push(0);
        assert_eq!(
            check_image(&big, Role::Preview),
            Err("the preview image is 8.1 MB, over the 8 MB limit".to_owned())
        );
        assert!(
            check_image(&png(1025, 10), Role::Icon)
                .unwrap_err()
                .contains("each side is 1 to 1024")
        );
        assert!(check_image(&png(4096, 4096), Role::Preview).is_ok());
        assert!(check_image(&png(4097, 10), Role::Preview).is_err());
        assert!(check_image(&png(0, 10), Role::Icon).is_err());
    }

    #[test]
    fn sizes_read_in_the_hints_units_rounded_up() {
        assert_eq!(amount(1), "1 KB");
        assert_eq!(amount(256 << 10), "256 KB");
        assert_eq!(amount((256 << 10) + 1), "257 KB");
        assert_eq!(amount(1 << 20), "1 MB");
        assert_eq!(amount((1 << 20) + 1), "1.1 MB");
        assert_eq!(amount(8 << 20), "8 MB");
        assert_eq!(amount((19 << 20) / 2), "9.5 MB");
    }

    #[test]
    fn only_names_check_image_gives_are_kept_image_names() {
        let file = check_image(&png(8, 8), Role::Icon).unwrap().file;
        assert_eq!(image_format(&file), Some(Format::Png));
        let stem = &file[..64];
        assert_eq!(image_format(&format!("{stem}.jpg")), Some(Format::Jpeg));
        assert_eq!(image_format(&format!("{stem}.webp")), Some(Format::Webp));
        assert_eq!(image_format(&format!("{stem}.svg")), None);
        assert_eq!(image_format(&format!("{}.png", stem.to_uppercase())), None);
        assert_eq!(image_format(&format!("{}.png", &stem[1..])), None);
        assert_eq!(image_format(&format!("../{}.png", &stem[3..])), None);
        assert_eq!(image_format(&format!("{stem}.png.png")), None);
    }

    #[test]
    fn a_plain_look_is_left_out_and_a_full_one_reads_back() {
        assert_eq!(serde_json::to_string(&Look::default()).unwrap(), "{}");
        assert!(Look::default().is_plain());
        let file = check_image(&png(8, 8), Role::Icon).unwrap().file;
        let preview = check_image(&jpeg(320, 200), Role::Preview).unwrap().file;
        let look = Look {
            description: "Team file shares".to_owned(),
            icon: Icon::Image(file.clone()),
            accent: Some(Accent::Amber),
            preview: Some(preview.clone()),
        };
        look.check().unwrap();
        assert_eq!(look.images(), vec![file.as_str(), preview.as_str()]);
        let text = serde_json::to_string(&look).unwrap();
        assert_eq!(serde_json::from_str::<Look>(&text).unwrap(), look);
        let builtin: Look = serde_json::from_str(r#"{"icon":{"builtin":"database"}}"#).unwrap();
        assert_eq!(builtin.icon, Icon::Builtin("database".to_owned()));
        builtin.check().unwrap();
        assert!(serde_json::from_str::<Look>(r#"{"shade":"blue"}"#).is_err());
    }

    #[test]
    fn kept_images_read_back_and_old_ones_no_app_names_are_swept() {
        let dir = crate::testdir::TestDir::new();
        let images = Images::new(dir.path());
        assert_eq!(images.sweep(&BTreeSet::new(), 0), Ok(0));
        let icon = images.keep(&png(8, 8), Role::Icon).unwrap().file;
        let preview = images.keep(&jpeg(320, 200), Role::Preview).unwrap().file;
        assert!(images.has(&icon) && images.has(&preview));
        let bytes = png(8, 8);
        let size = u64::try_from(bytes.len()).unwrap();
        let piece = |offset, most| images.read_piece(&icon, offset, most);
        assert_eq!(
            piece(0, 1 << 20),
            Ok(Piece {
                format: Format::Png,
                size,
                bytes: bytes.clone(),
            })
        );
        let first = piece(0, 10).unwrap();
        let rest = piece(10, 1 << 20).unwrap();
        assert_eq!((first.size, rest.size), (size, size));
        assert_eq!([first.bytes, rest.bytes].concat(), bytes);
        assert_eq!(piece(size, 10).unwrap().bytes, Vec::<u8>::new());
        assert!(piece(size + 1, 10).is_err());
        assert!(images.keep(b"<svg/>", Role::Icon).is_err());
        assert!(images.read_piece("../web-apps.json", 0, 10).is_err());
        let now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(images.sweep(&BTreeSet::new(), now), Ok(0));
        let later = now + UNREFERENCED_KEPT + 60;
        assert_eq!(images.sweep(&BTreeSet::from([icon.as_str()]), later), Ok(1));
        assert!(images.has(&icon));
        assert!(!images.has(&preview));
    }

    #[test]
    fn a_look_with_an_unknown_icon_or_image_name_fails_its_check() {
        let unknown = Look {
            icon: Icon::Builtin("gear".to_owned()),
            ..Look::default()
        };
        assert!(
            unknown
                .check()
                .unwrap_err()
                .contains("not one of the panel's icons")
        );
        let path = Look {
            preview: Some("../../etc/passwd".to_owned()),
            ..Look::default()
        };
        assert!(
            path.check()
                .unwrap_err()
                .contains("not an uploaded image's name")
        );
        let untrimmed = Look {
            description: " padded".to_owned(),
            ..Look::default()
        };
        assert!(untrimmed.check().is_err());
    }
}
