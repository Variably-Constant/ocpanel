//! How the portal's Apps page shows each app: the look an app's form gives
//! it, the images admins upload for looks, and clearing out the images no
//! app names any more.

use std::collections::BTreeSet;

use data_encoding::BASE64;

use super::*;
use crate::applook::{self, Accent, Icon, Look, Role, View};
use crate::protocol::{LookForm, PortalApp};

/// The largest piece of an app image one message contains: half of the
/// largest message, so the piece fits in base64 with room to spare.
pub const IMAGE_PIECE: usize = (MAX_MESSAGE >> 1) as usize;

/// The audit action of uploading an app image.
const IMAGE_ACTION: &str = "webapp.image";

/// The refusal for a piece of an upload that is no longer open.
const NOT_OPEN: &str = "that upload is no longer open; upload the image again";

/// The app images admins are uploading, by upload id. An admin has at most
/// one unfinished upload for each role.
#[derive(Default)]
pub(super) struct Uploads(HashMap<String, Upload>);

/// An app image being received, by the admin who sends it, with the size
/// its upload began with.
struct Upload {
    admin: String,
    role: Role,
    size: usize,
    bytes: Vec<u8>,
}

impl Uploads {
    /// The upload `id`, when `admin` began it.
    fn mine(&mut self, id: &str, admin: &str) -> Option<&mut Upload> {
        self.0.get_mut(id).filter(|upload| upload.admin == admin)
    }

    /// Takes out the upload `id`, when `admin` began it.
    fn take(&mut self, id: &str, admin: &str) -> Option<Upload> {
        match self.0.get(id) {
            Some(upload) if upload.admin == admin => self.0.remove(id),
            Some(_) | None => None,
        }
    }
}

impl Service {
    /// The look `form` describes, each image it names one this server keeps.
    pub(super) fn look_from(&self, form: &LookForm) -> Result<Look, String> {
        let icon = match form.icon.trim() {
            "" | "kind" => Icon::Kind,
            icon => match (icon.strip_prefix("builtin:"), icon.strip_prefix("image:")) {
                (Some(name), _) => Icon::Builtin(name.to_owned()),
                (None, Some(file)) => Icon::Image(file.to_owned()),
                (None, None) => return Err(format!("'{icon}' is not an icon")),
            },
        };
        let accent = match form.accent.trim() {
            "" => None,
            name => Some(Accent::parse(name)?),
        };
        let preview = match form.preview.trim() {
            "" => None,
            file => Some(file.to_owned()),
        };
        let look = Look {
            description: applook::check_description(&form.description)?,
            icon,
            accent,
            preview,
        };
        look.check()?;
        for file in look.images() {
            if !self.app_images.has(file) {
                return Err(format!(
                    "the image {file} is not kept on this server; upload it again"
                ));
            }
        }
        Ok(look)
    }

    /// Starts receiving an image of `size` bytes an admin uploads as an
    /// app's icon or preview, dropping that admin's unfinished upload for
    /// the same role. Needs an owner or operator.
    pub(super) fn begin_app_image(
        &mut self,
        token: &str,
        csrf: &str,
        role_name: &str,
        size: u64,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, IMAGE_ACTION, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let role = match Role::parse(role_name) {
            Ok(role) => role,
            Err(message) => return Ok(Response::Invalid { message }),
        };
        let size = match usize::try_from(size) {
            Ok(size) => size,
            Err(error) => {
                return Ok(Response::Invalid {
                    message: format!("an image of {size} bytes does not fit: {error}"),
                });
            }
        };
        if let Some(message) = applook::over_limit(size, role) {
            self.audit.record(
                now,
                &session.admin,
                &session.from.to_string(),
                IMAGE_ACTION,
                Outcome::Denied,
                &message,
            )?;
            return Ok(Response::Invalid { message });
        }
        let uploads = &mut self.app_uploads.0;
        uploads.retain(|_, upload| upload.admin != session.admin || upload.role != role);
        let id = secret::token()?;
        uploads.insert(
            id.clone(),
            Upload {
                admin: session.admin,
                role,
                size,
                bytes: Vec::with_capacity(size),
            },
        );
        Ok(Response::AppImageBegun { id })
    }

    /// Adds a piece, in base64, to the image the upload `id` receives.
    pub(super) fn app_image_part(
        &mut self,
        token: &str,
        id: &str,
        bytes: &str,
        now: u64,
    ) -> Result<Response, String> {
        let Some(session) = self.full_session(token, now) else {
            return Ok(Response::Denied);
        };
        let Some(upload) = self.app_uploads.mine(id, &session.admin) else {
            return Ok(Response::Invalid {
                message: NOT_OPEN.to_owned(),
            });
        };
        let piece = BASE64
            .decode(bytes.as_bytes())
            .map_err(|error| format!("a piece of an uploaded image is not base64: {error}"))?;
        if upload.bytes.len().saturating_add(piece.len()) > upload.size {
            self.app_uploads.0.remove(id);
            return Ok(Response::Invalid {
                message: "the image sent is longer than its upload said; upload it again"
                    .to_owned(),
            });
        }
        upload.bytes.extend_from_slice(&piece);
        Ok(Response::Done)
    }

    /// Checks the image the upload `id` received, whole, and keeps it for
    /// the app's form to name. Needs an owner or operator.
    pub(super) fn keep_app_image(
        &mut self,
        token: &str,
        csrf: &str,
        id: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.operating_session(token, csrf, IMAGE_ACTION, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let Some(upload) = self.app_uploads.take(id, &session.admin) else {
            return Ok(Response::Invalid {
                message: NOT_OPEN.to_owned(),
            });
        };
        let from = session.from.to_string();
        let kept = match upload.bytes.len() == upload.size {
            true => self.app_images.keep(&upload.bytes, upload.role),
            false => Err(format!(
                "the image arrived with {} of its {} bytes; upload it again",
                upload.bytes.len(),
                upload.size
            )),
        };
        match kept {
            Ok(checked) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    IMAGE_ACTION,
                    Outcome::Allowed,
                    &format!(
                        "kept an uploaded {} image, {}, {} by {} pixels",
                        upload.role.name(),
                        checked.file,
                        checked.width,
                        checked.height
                    ),
                )?;
                Ok(Response::AppImage { file: checked.file })
            }
            Err(message) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    IMAGE_ACTION,
                    Outcome::Denied,
                    &message,
                )?;
                Ok(Response::Invalid { message })
            }
        }
    }

    /// The piece of the uploaded app image `file` that starts at `offset`,
    /// for a signed-in admin.
    pub(super) fn app_image(
        &mut self,
        token: &str,
        file: &str,
        offset: u64,
        now: u64,
    ) -> Result<Response, String> {
        if self.full_session(token, now).is_none() {
            return Ok(Response::Denied);
        }
        Ok(
            match self.app_images.read_piece(file, offset, IMAGE_PIECE) {
                Ok(piece) => Response::Image {
                    media_type: piece.format.media_type().to_owned(),
                    size: piece.size,
                    bytes: BASE64.encode(&piece.bytes),
                },
                Err(message) => Response::Invalid { message },
            },
        )
    }

    /// The piece of the uploaded app image `file` that starts at `offset`,
    /// for a session of the full portal.
    pub(super) fn portal_app_image(
        &mut self,
        token: &str,
        file: &str,
        offset: u64,
        now: u64,
    ) -> Result<PortalResponse, String> {
        match self.portal_sessions.touch(token, now) {
            Some(session) if matches!(session.scope, PortalScope::Full) => {}
            Some(_) | None => return Ok(PortalResponse::Denied),
        }
        Ok(
            match self.app_images.read_piece(file, offset, IMAGE_PIECE) {
                Ok(piece) => PortalResponse::Image {
                    media_type: piece.format.media_type().to_owned(),
                    size: piece.size,
                    bytes: BASE64.encode(&piece.bytes),
                },
                Err(message) => PortalResponse::Invalid { message },
            },
        )
    }

    /// `apps` of the kind `kind`, each with when `user` last opened it and
    /// whether they pinned it.
    pub(super) fn with_notes(
        &self,
        user: &str,
        kind: &str,
        mut apps: Vec<PortalApp>,
    ) -> Vec<PortalApp> {
        for app in &mut apps {
            let key = format!("{kind}/{}", app.name);
            app.opened = self.profiles.opened(user, &key);
            app.pinned = self.profiles.pinned(user, &key);
        }
        apps
    }

    /// Pins the app `app`, as `kind/name`, to the top of its section on the
    /// session's user's Apps page, or unpins it, when the user may open it.
    pub(super) fn portal_pin_app(
        &mut self,
        token: &str,
        csrf: &str,
        app: &str,
        pinned: bool,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let session = match self.portal_sessions.touch(token, now) {
            Some(session) if matches!(session.scope, PortalScope::Full) => session,
            Some(_) | None => return Ok(PortalResponse::Denied),
        };
        if !crate::secret::equal(session.csrf.as_bytes(), csrf.as_bytes()) {
            return Ok(PortalResponse::Denied);
        }
        let groups = self
            .users
            .list()?
            .into_iter()
            .find(|user| user.name == session.user)
            .map(|user| user.groups);
        let Some(groups) = groups else {
            self.portal_sessions.end_user(&session.user, None);
            return Ok(PortalResponse::Denied);
        };
        let user = session.user.as_str();
        let Some((kind, name)) = app.split_once('/') else {
            return Ok(PortalResponse::Invalid {
                message: format!("'{app}' names no kind of app"),
            });
        };
        let time = self.server_time(now)?;
        let listed = match kind {
            "web" => self.portal_apps(user, &groups, &time)?,
            "ssh" => self.portal_ssh_hosts(user, &groups, &time),
            "vnc" => self.portal_vnc_desktops(user, &groups, &time),
            "rdp" => {
                let mut entries = self.portal_rdp_desktops(user, &groups, &time);
                entries.extend(self.portal_remote_apps(user, &groups, &time));
                entries
            }
            "files" => self.portal_file_shares(user, &groups, &time),
            other => {
                return Ok(PortalResponse::Invalid {
                    message: format!("'{other}' is not a kind of app"),
                });
            }
        };
        if !listed.iter().any(|listed| listed.name == name) {
            return Ok(PortalResponse::Invalid {
                message: format!("{app} is not an app you may open"),
            });
        }
        self.profiles.set_pinned(user, app, pinned)?;
        Ok(PortalResponse::Done)
    }

    /// Notes that `user` opened the app `name` of the kind `kind` at `now`.
    /// A note that cannot be written leaves the app open, and the log says
    /// why.
    pub(super) fn note_opening(&mut self, user: &str, kind: &str, name: &str, now: u64) {
        if let Err(error) = self
            .profiles
            .note_opened(user, &format!("{kind}/{name}"), now)
        {
            crate::console::log_warn!(
                "helper",
                "{user} opened {kind}/{name}, but it was not noted: {error}"
            );
        }
    }

    /// Writes the notes of app openings the profiles file has not taken yet,
    /// as the helper does when it stops.
    pub fn save_openings(&mut self) -> Result<(), String> {
        self.profiles.save_openings()
    }

    /// Keeps the view the session's user chose for the Apps page, when the
    /// page offers it.
    pub(super) fn portal_apps_view(
        &mut self,
        token: &str,
        csrf: &str,
        view: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let session = match self.portal_sessions.touch(token, now) {
            Some(session) if matches!(session.scope, PortalScope::Full) => session,
            Some(_) | None => return Ok(PortalResponse::Denied),
        };
        if !crate::secret::equal(session.csrf.as_bytes(), csrf.as_bytes()) {
            return Ok(PortalResponse::Denied);
        }
        let view = match View::parse(view) {
            Ok(view) => view,
            Err(message) => return Ok(PortalResponse::Invalid { message }),
        };
        let (_, offered) = self.setting(applook::views)?;
        if !offered.contains(&view) {
            return Ok(PortalResponse::Invalid {
                message: format!("the {} view is not offered", view.label()),
            });
        }
        self.profiles.set_apps_view(&session.user, view)?;
        Ok(PortalResponse::Done)
    }

    /// Removes the uploaded images no app names any more, once they have
    /// waited long enough for a form that uploaded one to save it. A failure
    /// leaves the images for the next sweep, and the log says why.
    pub(super) fn sweep_app_images(&self, now: u64) {
        let named: BTreeSet<&str> = self
            .web_apps
            .images()
            .chain(self.ssh_hosts.images())
            .chain(self.vnc_desktops.images())
            .chain(self.rdp_desktops.images())
            .chain(self.file_shares.images())
            .collect();
        if let Err(error) = self.app_images.sweep(&named, now) {
            crate::console::log_warn!("helper", "the app images were not swept: {error}");
        }
    }
}
