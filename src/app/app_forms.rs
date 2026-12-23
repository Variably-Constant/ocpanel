//! An app's dialog on the panel's Apps page as the browser posts it:
//! url-encoded, or multipart when it includes an icon or a preview image. The
//! images go to the helper first, which keeps them under the names the app's
//! look then gives.

use axum::extract::{FromRequest, Multipart};
use axum::http::header::CONTENT_TYPE;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::*;
use crate::protocol::LookForm;

/// The text fields of a posted dialog, and the bytes of each image chosen.
pub(super) struct Posted {
    fields: Map<String, Value>,
    icon_file: Option<Vec<u8>>,
    preview_file: Option<Vec<u8>>,
}

/// Why a posted dialog gave no look.
pub(super) enum Refused {
    /// The helper refused an image, for the reason given.
    Invalid(String),
    /// The admin's session has ended.
    SignedOut,
    /// The helper could not be reached, or replied out of turn.
    Failed(String),
}

impl<S: Send + Sync> FromRequest<S> for Posted {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Posted, Response> {
        let multipart = request
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes().starts_with(b"multipart/form-data"));
        if !multipart {
            let Form(pairs) = Form::<Vec<(String, String)>>::from_request(request, state)
                .await
                .map_err(IntoResponse::into_response)?;
            return Ok(Posted {
                fields: pairs
                    .into_iter()
                    .map(|(name, value)| (name, Value::String(value)))
                    .collect(),
                icon_file: None,
                preview_file: None,
            });
        }
        let mut form = Multipart::from_request(request, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let mut posted = Posted {
            fields: Map::new(),
            icon_file: None,
            preview_file: None,
        };
        while let Some(field) = form
            .next_field()
            .await
            .map_err(IntoResponse::into_response)?
        {
            let Some(name) = field.name().map(str::to_owned) else {
                return Err(bad_request("the form has a field without a name"));
            };
            let image = match name.as_str() {
                "icon_file" => Some(&mut posted.icon_file),
                "preview_file" => Some(&mut posted.preview_file),
                _ => None,
            };
            match image {
                Some(slot) => {
                    let chosen = field.file_name().is_some_and(|file| !file.is_empty());
                    let bytes = field.bytes().await.map_err(IntoResponse::into_response)?;
                    if chosen && !bytes.is_empty() {
                        *slot = Some(bytes.to_vec());
                    }
                }
                None => {
                    let text = field.text().await.map_err(IntoResponse::into_response)?;
                    posted.fields.insert(name, Value::String(text));
                }
            }
        }
        Ok(posted)
    }
}

impl Posted {
    /// The text fields read as `T`.
    pub(super) fn form<T: DeserializeOwned>(&self) -> Result<T, String> {
        serde_json::from_value(Value::Object(self.fields.clone()))
            .map_err(|error| format!("the form could not be read: {error}"))
    }

    fn text(&self, name: &str) -> &str {
        match self.fields.get(name) {
            Some(Value::String(text)) => text,
            Some(_) | None => "",
        }
    }

    /// The look the dialog gives the app, each image chosen kept first by
    /// the helper for the admin's session `session`.
    pub(super) async fn look(
        &self,
        app: &App,
        session: &str,
        csrf: &str,
    ) -> Result<LookForm, Refused> {
        let mut look = LookForm {
            description: self.text("description").to_owned(),
            icon: self.text("icon").to_owned(),
            accent: self.text("accent").to_owned(),
            preview: if self.fields.contains_key("preview_remove") {
                String::new()
            } else {
                self.text("preview").to_owned()
            },
        };
        if let Some(bytes) = &self.icon_file {
            let file = app_images::keep(app, session, csrf, "icon", bytes).await?;
            look.icon = format!("image:{file}");
        }
        if let Some(bytes) = &self.preview_file {
            look.preview = app_images::keep(app, session, csrf, "preview", bytes).await?;
        }
        Ok(look)
    }
}
