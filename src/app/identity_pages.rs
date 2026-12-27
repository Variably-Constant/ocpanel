//! Sign-in through outside identity providers on the panel's pages: the
//! sign-in page's provider buttons and the provider's return, linking
//! provider accounts from the Account page and through an owner's link
//! invitation, and the Identity providers page where owners set providers
//! up, each change in a modal dialog.

use super::*;
use crate::alerts::Secret;
use crate::identities::{
    self, Applies, EmailFrom, GroupSource, LinkedIdentity, Mapping, PasswordForm,
    PortalPasswordForm, Preset, Provider,
};
use crate::ldapdirs::{Bind, Directory, Groups};
use crate::protocol::{
    BindView, DirectoryButton, DirectoryView, GroupSourceView, ProviderButton, ProviderPurpose,
    ProviderView,
};

/// The cookie that ties a provider sign-in to the browser that started it.
/// The provider sends the browser back with a top-level navigation from its
/// own site, which sends SameSite=Lax cookies and not Strict ones.
pub(super) const PROVIDER_COOKIE: &str = "__Host-ocpanel-provider";

/// The Identity providers page's address.
pub(super) const PAGE: &str = "/identity-providers";

/// The kinds of provider in the order the page offers them.
const PRESETS: [Preset; 8] = [
    Preset::Entra,
    Preset::Google,
    Preset::Okta,
    Preset::Authentik,
    Preset::Keycloak,
    Preset::Authelia,
    Preset::CloudflareAccess,
    Preset::Other,
];

/// How many empty mapping rows a provider's dialog adds below its mappings.
const BLANK_MAPPINGS: usize = 3;

fn preset_value(preset: Preset) -> &'static str {
    match preset {
        Preset::Entra => "entra",
        Preset::Google => "google",
        Preset::Okta => "okta",
        Preset::Authentik => "authentik",
        Preset::Keycloak => "keycloak",
        Preset::Authelia => "authelia",
        Preset::CloudflareAccess => "cloudflare_access",
        Preset::Other => "other",
    }
}

fn preset_of(value: &str) -> Option<Preset> {
    PRESETS
        .into_iter()
        .find(|preset| preset_value(*preset) == value)
}

fn email_from_value(email_from: EmailFrom) -> &'static str {
    match email_from {
        EmailFrom::FirstSignIn => "first_sign_in",
        EmailFrom::EverySignIn => "every_sign_in",
    }
}

fn applies_value(applies: Applies) -> &'static str {
    match applies {
        Applies::Panel => "panel",
        Applies::Portal => "portal",
        Applies::Both => "both",
    }
}

fn binding_cookie(binding: &str) -> Result<HeaderValue, String> {
    HeaderValue::from_str(&format!(
        "{PROVIDER_COOKIE}={binding}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        crate::signin::PENDING_FOR
    ))
    .map_err(|error| format!("the {PROVIDER_COOKIE} cookie could not be set: {error}"))
}

fn binding_cleared() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-ocpanel-provider=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
    )
}

/// A redirect to `location` at the provider, setting `cookies`.
pub(super) fn redirect_out(location: &str, cookies: &[HeaderValue]) -> Response {
    let value = match HeaderValue::from_str(location) {
        Ok(value) => value,
        Err(error) => {
            return failure(&format!(
                "the provider's address is not a header value: {error}"
            ));
        }
    };
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, value);
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie.clone());
    }
    response
}

#[derive(Template)]
#[template(path = "provider_continue.html")]
struct ContinuePage {
    title: &'static str,
    page: PageLinks,
    heading: &'static str,
    /// Where the browser goes on to.
    next: String,
    label: &'static str,
}

/// A page that sends the browser on to `next` from the panel's own origin,
/// setting `cookies`. After a provider's redirect, a redirect of the
/// panel's own still counts as part of the other site's navigation, and the
/// browser would leave out the SameSite=Strict session cookie.
fn continue_page(
    app: &App,
    heading: &'static str,
    next: &str,
    label: &'static str,
    cookies: &[HeaderValue],
) -> Response {
    continue_page_titled(
        app,
        "Signing in - OpenConnect admin",
        heading,
        next,
        label,
        cookies,
    )
}

/// [`continue_page`] with the page title `title`, for the panel or the
/// portal.
pub(super) fn continue_page_titled(
    app: &App,
    title: &'static str,
    heading: &'static str,
    next: &str,
    label: &'static str,
    cookies: &[HeaderValue],
) -> Response {
    let mut response = html(&ContinuePage {
        title,
        page: app.links(),
        heading,
        next: next.to_owned(),
        label,
    });
    for cookie in cookies {
        response
            .headers_mut()
            .append(header::SET_COOKIE, cookie.clone());
    }
    response
}

/// The page that sends the browser on to the provider at `url`, setting the
/// binding cookie. A form's response, unlike a link's, may not redirect to
/// another site under the panel's form-action policy.
fn continue_to_provider(app: &App, url: &str, binding: &str) -> Response {
    match binding_cookie(binding) {
        Ok(cookie) => continue_page(
            app,
            "Going to the provider",
            url,
            "Continue to the provider",
            &[cookie],
        ),
        Err(error) => failure(&error),
    }
}

/// The sign-in page with `message`, ending the provider sign-in this
/// browser started.
async fn refused_sign_in(app: &App, message: String) -> Response {
    let mut response = login_form(app, String::new(), Some(message)).await;
    response
        .headers_mut()
        .append(header::SET_COOKIE, binding_cleared());
    response
}

/// Starts a sign-in through the provider `id`: off to the provider, with
/// the binding cookie only this browser then has.
pub(super) async fn begin(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Path(id): Path<String>,
) -> Response {
    let reply = app
        .helper
        .call(Call::ProviderSignInBegin {
            provider: id,
            from: address.to_string(),
            purpose: ProviderPurpose::SignIn,
        })
        .await;
    match reply {
        Ok(Reply::ProviderRedirect { url, binding }) => match binding_cookie(&binding) {
            Ok(cookie) => redirect_out(&url, &[cookie]),
            Err(error) => failure(&error),
        },
        Ok(Reply::ProviderRefused { message }) => refused_sign_in(&app, message).await,
        Ok(Reply::Locked { retry_after }) => refused_sign_in(&app, locked(retry_after)).await,
        Ok(other) => failure(&format!(
            "the helper replied to the start of a provider sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct CallbackQuery {
    pub(super) state: Option<String>,
    pub(super) code: Option<String>,
    pub(super) error: Option<String>,
    pub(super) iss: Option<String>,
}

/// Where the provider sends the browser back: the helper finishes the
/// sign-in, and a signed-in admin goes on to their first page.
pub(super) async fn callback(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Query(query): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let binding = match cookie(&headers, PROVIDER_COOKIE) {
        Ok(Some(binding)) => binding,
        Ok(None) => String::new(),
        Err(error) => return bad_request(&error),
    };
    let Some(state) = query.state else {
        return refused_sign_in(
            &app,
            "The provider sent you back without the sign-in's state. Start the sign-in again."
                .to_owned(),
        )
        .await;
    };
    let reply = app
        .helper
        .call(Call::ProviderSignInFinish {
            state,
            code: query.code,
            error: query.error,
            iss: query.iss,
            binding,
            from: address.to_string(),
        })
        .await;
    match reply {
        Ok(Reply::SignedIn {
            session,
            must_change_password,
            scope,
            ..
        }) => match cookie_header(SESSION_COOKIE, &session) {
            Ok(cookie) => continue_page(
                &app,
                "Signed in",
                landing(must_change_password, scope),
                "Continue to the panel",
                &[cookie, cleared(PENDING_COOKIE), binding_cleared()],
            ),
            Err(error) => failure(&error),
        },
        Ok(Reply::IdentityLinked { already, .. }) => continue_page(
            &app,
            "Linked",
            match already {
                true => "/signin/linked?already=1",
                false => "/signin/linked",
            },
            "Continue to the panel",
            &[binding_cleared()],
        ),
        Ok(Reply::ProviderRefused { message }) => refused_sign_in(&app, message).await,
        Ok(Reply::LocationRefused) => refused_sign_in(&app, LOCATION_REFUSED.to_owned()).await,
        Ok(Reply::Locked { retry_after }) => refused_sign_in(&app, locked(retry_after)).await,
        Ok(other) => failure(&format!(
            "the helper replied to a provider's return with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct LinkedQuery {
    pub(super) already: Option<String>,
    /// Present when the account linked is an LDAP directory's.
    pub(super) directory: Option<String>,
}

/// Where a linking sign-in lands: the Account page when this browser is
/// signed in, else the sign-in page.
pub(super) async fn linked(
    State(app): State<App>,
    Query(query): Query<LinkedQuery>,
    headers: HeaderMap,
) -> Response {
    let already = query.already.is_some();
    match signed_in(&app, &headers).await {
        Ok(Some(_who)) => see_other(
            match already {
                true => "/account?done=already_linked",
                false => "/account?done=linked",
            },
            &[],
        ),
        Ok(None) => {
            let done = match (already, query.directory.is_some()) {
                (true, false) => "That account was already linked. Sign in with its button.",
                (false, false) => "Linked. Sign in with the provider's button from now on.",
                (true, true) => "That account was already linked.",
                (false, true) => "Linked. Sign in with its user name and password from now on.",
            };
            login_form_with(&app, String::new(), None, Some(done)).await
        }
        Err(error) => failure(&error),
    }
}

/// Where a link through a directory goes once the helper replies: the
/// `linked` page, or a page with the refusal made by `refused`.
async fn directory_linked<F, R>(reply: Result<Reply, String>, refused: F) -> Response
where
    F: FnOnce(String) -> R,
    R: std::future::Future<Output = Response>,
{
    match reply {
        Ok(Reply::IdentityLinked { already, .. }) => see_other(
            match already {
                true => "/signin/linked?already=1&directory=1",
                false => "/signin/linked?directory=1",
            },
            &[],
        ),
        Ok(Reply::ProviderRefused { message } | Reply::Invalid { message }) => {
            refused(sentence(&message)).await
        }
        Ok(Reply::Locked { retry_after }) => refused(locked(retry_after)).await,
        Ok(Reply::Paused) => refused(PAUSED.to_owned()).await,
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a link through a directory with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct DirectoryLinkForm {
    pub(super) csrf: String,
    pub(super) directory: String,
    pub(super) name: String,
    pub(super) password: String,
}

/// Links the directory account a name and password sign in as to the
/// signed-in admin's own.
pub(super) async fn link_directory(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<DirectoryLinkForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let browser = match cookie(&headers, BROWSER_COOKIE) {
        Ok(browser) => browser,
        Err(error) => return bad_request(&error),
    };
    let reply = app
        .helper
        .call(Call::DirectorySignIn {
            directory: form.directory,
            name: form.name,
            password: form.password,
            from: address.to_string(),
            purpose: ProviderPurpose::Link {
                session: who.session.clone(),
                csrf: form.csrf,
            },
            browser,
        })
        .await;
    let refused =
        |message: String| account_view(&app, &who, Some(Notice::refused(message)), &access);
    directory_linked(reply, refused).await
}

#[derive(Template)]
#[template(path = "link_invitation.html")]
pub(super) struct InvitationPage {
    pub(super) title: &'static str,
    pub(super) page: PageLinks,
    pub(super) host: String,
    pub(super) token: String,
    pub(super) providers: Vec<ProviderButton>,
    /// The LDAP directories whose accounts the invitation can link.
    pub(super) directories: Vec<DirectoryButton>,
    /// What the page says when no provider or directory is set up.
    pub(super) nobody: &'static str,
    /// The email of a Cloudflare Access identity linked to no account, which
    /// the invitation can link, or an empty text when the token names none.
    pub(super) access: Option<String>,
    /// Why a link through a directory was refused.
    pub(super) error: Option<String>,
    pub(super) warning: &'static str,
}

#[derive(Deserialize)]
pub(super) struct InvitationQuery {
    pub(super) token: String,
}

/// The page an owner's link invitation opens: a button for each provider,
/// the form for the directories, and Cloudflare Access's button when an
/// identity linked to no admin came with the request. None spends the
/// invitation until it links an account.
pub(super) async fn invitation_page(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    Query(query): Query<InvitationQuery>,
) -> Response {
    invitation_view(&app, query.token, access.unlinked_email(), None).await
}

/// The panel's link invitation page for `token`, with `access` as
/// [`InvitationPage`] has it and `error` at its top.
async fn invitation_view(
    app: &App,
    token: String,
    access: Option<String>,
    error: Option<String>,
) -> Response {
    let options = match sign_in_options(app).await {
        Ok(options) => options,
        Err(response) => return *response,
    };
    html(&InvitationPage {
        title: "Link a sign-in - OpenConnect admin",
        page: app.links(),
        host: app.host.clone(),
        token,
        providers: options.providers,
        directories: options.directories,
        nobody: "No identity provider signs admins in to this panel.",
        access,
        error,
        warning: icons::WARNING,
    })
}

#[derive(Deserialize)]
pub(super) struct DirectoryInvitationForm {
    pub(super) token: String,
    pub(super) directory: String,
    pub(super) name: String,
    pub(super) password: String,
}

/// Spends a link invitation on the directory account a name and password
/// sign in as, once the directory accepts them.
pub(super) async fn invitation_directory(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<DirectoryInvitationForm>,
) -> Response {
    let browser = match cookie(&headers, BROWSER_COOKIE) {
        Ok(browser) => browser,
        Err(error) => return bad_request(&error),
    };
    let token = form.token.clone();
    let reply = app
        .helper
        .call(Call::DirectorySignIn {
            directory: form.directory,
            name: form.name,
            password: form.password,
            from: address.to_string(),
            purpose: ProviderPurpose::Invitation { token: form.token },
            browser,
        })
        .await;
    let refused =
        |message: String| invitation_view(&app, token, access.unlinked_email(), Some(message));
    directory_linked(reply, refused).await
}

#[derive(Deserialize)]
pub(super) struct InvitationForm {
    pub(super) token: String,
    pub(super) provider: String,
}

/// Spends a link invitation on a sign-in through the provider picked.
pub(super) async fn invitation_begin(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Form(form): Form<InvitationForm>,
) -> Response {
    let reply = app
        .helper
        .call(Call::ProviderSignInBegin {
            provider: form.provider,
            from: address.to_string(),
            purpose: ProviderPurpose::Invitation { token: form.token },
        })
        .await;
    match reply {
        Ok(Reply::ProviderRedirect { url, binding }) => continue_to_provider(&app, &url, &binding),
        Ok(Reply::ProviderRefused { message }) => refused_sign_in(&app, message).await,
        Ok(Reply::Locked { retry_after }) => refused_sign_in(&app, locked(retry_after)).await,
        Ok(other) => failure(&format!(
            "the helper replied to a link invitation's sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct AccessInvitationForm {
    pub(super) token: String,
}

/// Spends a link invitation on linking the Cloudflare Access identity that
/// came with the request, then goes to the sign-in page, which signs in
/// through it.
pub(super) async fn invitation_access(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access_gate::AccessSeen(seen)): Extension<access_gate::AccessSeen>,
    Form(form): Form<AccessInvitationForm>,
) -> Response {
    let Some(seen) = seen else {
        return refused_sign_in(
            &app,
            "No Cloudflare Access identity came with this request.".to_owned(),
        )
        .await;
    };
    let reply = app
        .helper
        .call(Call::AccessSignIn {
            token: seen.token,
            purpose: ProviderPurpose::Invitation { token: form.token },
            from: address.to_string(),
        })
        .await;
    match reply {
        Ok(Reply::IdentityLinked { .. }) => see_other("/login", &[]),
        Ok(Reply::ProviderRefused { message }) => refused_sign_in(&app, message).await,
        Ok(other) => failure(&format!(
            "the helper replied to a link invitation's Cloudflare Access link with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// A provider account linked to an admin, as the Account and Admins pages
/// list it.
pub(super) struct LinkedRow {
    pub(super) provider: String,
    /// The account's email or user name, when the provider gave one.
    pub(super) label: Option<String>,
    pub(super) issuer: String,
    pub(super) subject: String,
    pub(super) linked: Stamp,
    pub(super) last_used: Option<Stamp>,
}

/// The sign-in options of the panel or the portal: its providers' buttons
/// and its LDAP directories.
#[derive(Debug, Default)]
pub(super) struct Options {
    pub(super) providers: Vec<ProviderButton>,
    pub(super) directories: Vec<DirectoryButton>,
}

impl Options {
    pub(super) fn is_empty(&self) -> bool {
        self.providers.is_empty() && self.directories.is_empty()
    }
}

/// The name of the provider or directory `id` among `options`, or Cloudflare
/// Access's.
pub(super) fn provider_name(id: &str, options: &Options) -> String {
    if id == identities::ACCESS_PROVIDER {
        return identities::ACCESS_NAME.to_owned();
    }
    let provider = options
        .providers
        .iter()
        .find(|provider| provider.id == id)
        .map(|provider| &provider.name);
    let directory = options
        .directories
        .iter()
        .find(|directory| directory.id == id)
        .map(|directory| &directory.name);
    match provider.or(directory) {
        Some(name) => name.clone(),
        None => format!("{id} (no longer offered)"),
    }
}

pub(super) fn linked_rows(identities: &[LinkedIdentity], options: &Options) -> Vec<LinkedRow> {
    identities
        .iter()
        .map(|identity| LinkedRow {
            provider: provider_name(&identity.provider, options),
            label: identity.label.clone(),
            issuer: identity.issuer.clone(),
            subject: identity.subject.clone(),
            linked: stamp(identity.linked),
            last_used: identity.last_used.map(stamp),
        })
        .collect()
}

/// The panel's sign-in options, for naming linked accounts and offering
/// links; the refusal page when the helper cannot list them.
pub(super) async fn sign_in_options(app: &App) -> Result<Options, Box<Response>> {
    match app.helper.call(Call::SignInProviders).await {
        Ok(Reply::SignInProviders {
            providers,
            directories,
            ..
        }) => Ok(Options {
            providers,
            directories,
        }),
        Ok(other) => Err(Box::new(failure(&format!(
            "the helper replied to a request for the sign-in providers with {other:?}"
        )))),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

#[derive(Deserialize)]
pub(super) struct LinkForm {
    pub(super) csrf: String,
    pub(super) provider: String,
}

/// Starts linking a provider account to the signed-in admin's own.
pub(super) async fn link_begin(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<LinkForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::ProviderSignInBegin {
            provider: form.provider,
            from: address.to_string(),
            purpose: ProviderPurpose::Link {
                session: who.session.clone(),
                csrf: form.csrf,
            },
        })
        .await;
    let refused =
        |message: String| account_view(&app, &who, Some(Notice::refused(message)), &access);
    match reply {
        Ok(Reply::ProviderRedirect { url, binding }) => continue_to_provider(&app, &url, &binding),
        Ok(Reply::ProviderRefused { message } | Reply::Invalid { message }) => {
            refused(sentence(&message)).await
        }
        Ok(Reply::Locked { retry_after }) => refused(locked(retry_after)).await,
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to the start of a link with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct UnlinkForm {
    pub(super) csrf: String,
    pub(super) issuer: String,
    pub(super) subject: String,
    /// The admin or VPN user whose account it is linked to, on the Admins
    /// and VPN users pages.
    #[serde(default)]
    pub(super) name: String,
}

/// Unlinks a provider account from the signed-in admin's own.
pub(super) async fn unlink_own(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<UnlinkForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::UnlinkIdentity {
            session: who.session.clone(),
            csrf: form.csrf,
            admin: who.name.clone(),
            issuer: form.issuer,
            subject: form.subject,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/account?done=unlinked", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            account_view(
                &app,
                &who,
                Some(Notice::refused(sentence(&message))),
                &access,
            )
            .await
        }
        Ok(other) => failure(&format!("the helper replied to an unlink with {other:?}")),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct AccessLinkForm {
    pub(super) csrf: String,
}

/// Links the Cloudflare Access identity that came with the request to the
/// signed-in admin's account.
pub(super) async fn link_access(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<AccessLinkForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let refused =
        |message: String| account_view(&app, &who, Some(Notice::refused(message)), &access);
    let Some(seen) = &access.0 else {
        return refused("No Cloudflare Access identity came with this request.".to_owned()).await;
    };
    let reply = app
        .helper
        .call(Call::AccessSignIn {
            token: seen.token.clone(),
            purpose: ProviderPurpose::Link {
                session: who.session.clone(),
                csrf: form.csrf,
            },
            from: address.to_string(),
        })
        .await;
    match reply {
        Ok(Reply::IdentityLinked { already, .. }) => see_other(
            match already {
                true => "/account?done=already_linked",
                false => "/account?done=linked",
            },
            &[],
        ),
        Ok(Reply::ProviderRefused { message } | Reply::Invalid { message }) => {
            refused(sentence(&message)).await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a Cloudflare Access link with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Unlinks a provider account from another admin's, for an owner.
pub(super) async fn unlink_other(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<UnlinkForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::UnlinkIdentity {
            session: who.session.clone(),
            csrf: form.csrf,
            admin: form.name,
            issuer: form.issuer,
            subject: form.subject,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/admins?done=unlinked", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            admins_view(&app, &who, notice, None).await
        }
        Ok(other) => failure(&format!("the helper replied to an unlink with {other:?}")),
        Err(error) => failure(&error),
    }
}

/// Unlinks a provider account from a VPN user's, for an owner or an
/// operator.
pub(super) async fn unlink_vpn_user(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<UnlinkForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::UnlinkVpnIdentity {
            session: who.session.clone(),
            csrf: form.csrf,
            user: form.name,
            issuer: form.issuer,
            subject: form.subject,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/users?done=unlinked", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            users_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a VPN user's unlink with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Makes a portal link invitation for a VPN user and shows it once.
pub(super) async fn make_vpn_invitation(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<InvitationRequest>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::MakeVpnLinkInvitation {
            session: who.session.clone(),
            csrf: form.csrf,
            user: form.name.clone(),
        })
        .await;
    match reply {
        Ok(Reply::LinkInvitation { url, expires }) => {
            let shown = InvitationShown {
                name: form.name,
                url,
                expires: stamp(expires),
            };
            users_view_with(&app, &who, None, Some(shown)).await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            users_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a request for a VPN user's link invitation with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// A link invitation made just now, shown only this once.
pub(super) struct InvitationShown {
    pub(super) name: String,
    pub(super) url: String,
    pub(super) expires: Stamp,
}

#[derive(Deserialize)]
pub(super) struct InvitationRequest {
    csrf: String,
    name: String,
}

/// Makes a link invitation for another admin and shows it once.
pub(super) async fn make_invitation(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<InvitationRequest>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let origin = match super::host_of(&app, &headers) {
        Ok(host) => format!("{}://{host}", app.scheme),
        Err(refusal) => return *refusal,
    };
    let reply = app
        .helper
        .call(Call::MakeLinkInvitation {
            session: who.session.clone(),
            csrf: form.csrf,
            admin: form.name.clone(),
            origin,
        })
        .await;
    match reply {
        Ok(Reply::LinkInvitation { url, expires }) => {
            let shown = InvitationShown {
                name: form.name,
                url,
                expires: stamp(expires),
            };
            admins_view_with(&app, &who, None, None, Some(shown)).await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            admins_view(&app, &who, notice, None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a request for a link invitation with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "identity_providers.html")]
struct ProvidersPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    csrf: String,
    /// The address to register with each provider that signs admins in.
    redirect_uri: String,
    /// The address to register with each provider that signs VPN users in
    /// to the portal; none while the portal is off.
    portal_redirect_uri: Option<String>,
    owners_only: bool,
    /// Whether the portal's password form is off while a provider signs VPN
    /// users in to it.
    portal_provider_only: bool,
    rows: Vec<ProviderRow>,
    /// The dialog for a new provider: empty, or a refused one's as typed.
    new_form: ProviderForm,
    /// Whether the server has room for another provider.
    room: bool,
    max_providers: usize,
    presets: Vec<RoleOption>,
    roles: &'static [RoleOption],
    warning_icon: &'static str,
    copy_icon: &'static str,
    /// The SCIM directories.
    directories: super::scim_directories::Section,
    /// The LDAP directories.
    ldap_rows: Vec<DirectoryRow>,
    /// The dialog for a new LDAP directory: empty, or a refused one's as
    /// typed.
    new_directory: DirectoryForm,
    /// What an owner's test of an LDAP directory found just now.
    tested: Option<Tested>,
}

/// What the Identity providers page shows beside its lists: a refused
/// provider's or directory's dialog to open again, a SCIM directory's
/// token made now, or an LDAP directory's test.
#[derive(Default)]
struct Extra {
    typed: Option<ProviderForm>,
    made: Option<super::scim_directories::MadeToken>,
    typed_directory: Option<DirectoryForm>,
    tested: Option<Tested>,
}

/// An LDAP directory as the Identity providers page lists it.
struct DirectoryRow {
    id: String,
    name: String,
    url: String,
    /// How it checks passwords, in words.
    checks: String,
    /// Where its groups come from, in words.
    groups: String,
    mappings: usize,
    /// Whether its test needs a person's password: when it binds to a DN
    /// pattern, with no service account to look people up.
    test_needs_password: bool,
    form: DirectoryForm,
}

/// An LDAP directory's settings as its dialog's form shows them.
struct DirectoryForm {
    /// The dialog's part of its element IDs: "new", or "d-" and the
    /// directory's ID.
    key: String,
    is_new: bool,
    open: bool,
    error: Option<String>,
    id: String,
    name: String,
    url: String,
    ca_certificate: String,
    /// "search" or "pattern".
    bind: &'static str,
    service_dn: String,
    /// The saved service account password's last characters.
    password_hint: String,
    base: String,
    attribute: String,
    pattern: String,
    /// "active_directory", "member_of", "search", "posix" or "none".
    groups: &'static str,
    groups_base: String,
    stable_id: String,
    email_attribute: String,
    email_from: &'static str,
    applies: &'static str,
    mappings: Vec<MappingRow>,
}

/// What an owner's test of an LDAP directory found.
struct Tested {
    directory: String,
    dn: String,
    stable_id: String,
    email: Option<String>,
    /// Each group's DN and name.
    groups: Vec<(String, String)>,
    role: Option<&'static str>,
    vpn_groups: String,
    password_checked: bool,
}

fn new_directory_form() -> DirectoryForm {
    DirectoryForm {
        key: "new".to_owned(),
        is_new: true,
        open: false,
        error: None,
        id: String::new(),
        name: String::new(),
        url: String::new(),
        ca_certificate: String::new(),
        bind: "search",
        service_dn: String::new(),
        password_hint: String::new(),
        base: String::new(),
        attribute: "sAMAccountName".to_owned(),
        pattern: String::new(),
        groups: "active_directory",
        groups_base: String::new(),
        stable_id: "objectGUID".to_owned(),
        email_attribute: "mail".to_owned(),
        email_from: email_from_value(EmailFrom::FirstSignIn),
        applies: applies_value(Applies::Panel),
        mappings: with_blank_rows(Vec::new()),
    }
}

/// The form value of where a directory's groups come from.
fn groups_value(groups: &Groups) -> &'static str {
    match groups {
        Groups::ActiveDirectory { .. } => "active_directory",
        Groups::MemberOf => "member_of",
        Groups::Search { posix: false, .. } => "search",
        Groups::Search { posix: true, .. } => "posix",
        Groups::None => "none",
    }
}

/// Where a directory's groups come from, in words.
fn directory_groups_words(groups: &Groups) -> String {
    match groups {
        Groups::ActiveDirectory { base } => format!("Nested groups under {base}"),
        Groups::MemberOf => "The memberOf attribute".to_owned(),
        Groups::Search { base, posix: false } => format!("Group members under {base}"),
        Groups::Search { base, posix: true } => format!("memberUid under {base}"),
        Groups::None => "None: linked accounts only".to_owned(),
    }
}

/// The mapping rows a refused dialog's form sent, as typed, without the
/// empty ones.
fn typed_mappings(pairs: &[(String, String)]) -> Vec<MappingRow> {
    let roles = fields(pairs, "map_role");
    let vpn_groups = fields(pairs, "map_vpn");
    fields(pairs, "map_group")
        .into_iter()
        .enumerate()
        .filter(|(index, group)| {
            !group.trim().is_empty() || roles.get(*index).is_some_and(|role| !role.is_empty())
        })
        .map(|(index, group)| MappingRow {
            group: group.trim().to_owned(),
            role: match roles.get(index).and_then(|role| role_of(role)) {
                Some(role) => role_value(role),
                None => "",
            },
            vpn_group: match vpn_groups.get(index) {
                Some(group) => group.trim().to_owned(),
                None => String::new(),
            },
        })
        .collect()
}

/// The rows of a form's mappings, as `mappings` gives them.
fn mapping_rows(mappings: &[Mapping]) -> Vec<MappingRow> {
    mappings
        .iter()
        .map(|mapping| MappingRow {
            group: mapping.group.clone(),
            role: match mapping.role {
                Some(role) => role_value(role),
                None => "",
            },
            vpn_group: match &mapping.vpn_group {
                Some(group) => group.clone(),
                None => String::new(),
            },
        })
        .collect()
}

fn directory_form_of(view: &DirectoryView) -> DirectoryForm {
    let (bind, service_dn, password_hint, base, attribute, pattern) = match &view.bind {
        BindView::Search {
            service_dn,
            password_hint,
            base,
            attribute,
        } => (
            "search",
            service_dn.clone(),
            password_hint.clone(),
            base.clone(),
            attribute.clone(),
            String::new(),
        ),
        BindView::Pattern { pattern } => (
            "pattern",
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            pattern.clone(),
        ),
    };
    let groups_base = match &view.groups {
        Groups::ActiveDirectory { base } | Groups::Search { base, .. } => base.clone(),
        Groups::MemberOf | Groups::None => String::new(),
    };
    DirectoryForm {
        key: format!("d-{}", view.id),
        is_new: false,
        open: false,
        error: None,
        id: view.id.clone(),
        name: view.name.clone(),
        url: view.url.clone(),
        ca_certificate: match &view.ca_certificate {
            Some(pem) => pem.clone(),
            None => String::new(),
        },
        bind,
        service_dn,
        password_hint,
        base,
        attribute,
        pattern,
        groups: groups_value(&view.groups),
        groups_base,
        stable_id: view.stable_id.clone(),
        email_attribute: view.email_attribute.clone(),
        email_from: email_from_value(view.email_from),
        applies: applies_value(view.applies),
        mappings: with_blank_rows(mapping_rows(&view.mappings)),
    }
}

fn directory_row_of(view: &DirectoryView) -> DirectoryRow {
    let (checks, test_needs_password) = match &view.bind {
        BindView::Search { attribute, .. } => (
            format!("Finds {attribute}, then binds as the person"),
            false,
        ),
        BindView::Pattern { .. } => ("Binds to a DN pattern".to_owned(), true),
    };
    DirectoryRow {
        id: view.id.clone(),
        name: view.name.clone(),
        url: view.url.clone(),
        checks,
        groups: directory_groups_words(&view.groups),
        mappings: view.mappings.len(),
        test_needs_password,
        form: directory_form_of(view),
    }
}

/// The value of the form field `name` as it was sent, untrimmed, for a
/// password.
fn raw_field(pairs: &[(String, String)], name: &str) -> String {
    match pairs.iter().find(|(key, _)| key == name) {
        Some((_, value)) => value.clone(),
        None => String::new(),
    }
}

/// The LDAP directory a dialog's form describes, and whether the dialog was
/// the one for a new directory. An ldap:// address upgrades with StartTLS.
fn directory_from(pairs: &[(String, String)]) -> Result<(Directory, bool), String> {
    let adding = field(pairs, "key") == "new";
    let bind = match field(pairs, "bind").as_str() {
        "search" => Bind::Search {
            service_dn: field(pairs, "service_dn"),
            service_password: Secret::new(raw_field(pairs, "service_password")),
            base: field(pairs, "base"),
            attribute: field(pairs, "attribute"),
        },
        "pattern" => Bind::Pattern {
            pattern: field(pairs, "pattern"),
        },
        other => return Err(format!("'{other}' is not a way to check passwords")),
    };
    let base = field(pairs, "groups_base");
    let groups = match field(pairs, "groups").as_str() {
        "active_directory" => Groups::ActiveDirectory { base },
        "member_of" => Groups::MemberOf,
        "search" => Groups::Search { base, posix: false },
        "posix" => Groups::Search { base, posix: true },
        "none" => Groups::None,
        other => return Err(format!("'{other}' is not a source of groups")),
    };
    let applies = match field(pairs, "applies").as_str() {
        "panel" => Applies::Panel,
        "portal" => Applies::Portal,
        "both" => Applies::Both,
        other => {
            return Err(format!(
                "'{other}' is not where a directory signs people in"
            ));
        }
    };
    let email_from = match field(pairs, "email_from").as_str() {
        "" | "first_sign_in" => EmailFrom::FirstSignIn,
        "every_sign_in" => EmailFrom::EverySignIn,
        other => return Err(format!("'{other}' is not when a directory's email is used")),
    };
    let url = field(pairs, "url");
    let ca_certificate = field(pairs, "ca_certificate");
    let directory = Directory {
        id: field(pairs, "id"),
        name: field(pairs, "name"),
        starttls: url.starts_with("ldap://"),
        url,
        ca_certificate: match ca_certificate.is_empty() {
            true => None,
            false => Some(ca_certificate),
        },
        bind,
        groups,
        stable_id: field(pairs, "stable_id"),
        email_attribute: field(pairs, "email_attribute"),
        email_from,
        applies,
        mappings: mappings_from(pairs)?,
    };
    Ok((directory, adding))
}

/// A refused directory dialog's form as it was typed, with `error` at its
/// top and the service account's password left out, to open again as the
/// page loads.
fn typed_directory_form(pairs: &[(String, String)], error: String) -> DirectoryForm {
    let key = field(pairs, "key");
    let typed = typed_mappings(pairs);
    DirectoryForm {
        is_new: key == "new",
        open: true,
        error: Some(error),
        id: field(pairs, "id"),
        name: field(pairs, "name"),
        url: field(pairs, "url"),
        ca_certificate: field(pairs, "ca_certificate"),
        bind: match field(pairs, "bind").as_str() {
            "pattern" => "pattern",
            _ => "search",
        },
        service_dn: field(pairs, "service_dn"),
        password_hint: String::new(),
        base: field(pairs, "base"),
        attribute: field(pairs, "attribute"),
        pattern: field(pairs, "pattern"),
        groups: match field(pairs, "groups").as_str() {
            "member_of" => "member_of",
            "search" => "search",
            "posix" => "posix",
            "none" => "none",
            _ => "active_directory",
        },
        groups_base: field(pairs, "groups_base"),
        stable_id: field(pairs, "stable_id"),
        email_attribute: field(pairs, "email_attribute"),
        email_from: match field(pairs, "email_from").as_str() {
            "every_sign_in" => email_from_value(EmailFrom::EverySignIn),
            _ => email_from_value(EmailFrom::FirstSignIn),
        },
        applies: match field(pairs, "applies").as_str() {
            "portal" => applies_value(Applies::Portal),
            "both" => applies_value(Applies::Both),
            _ => applies_value(Applies::Panel),
        },
        mappings: with_blank_rows(typed),
        key,
    }
}

/// A provider as the Identity providers page lists it.
struct ProviderRow {
    id: String,
    name: String,
    preset: &'static str,
    issuer: String,
    /// Where its groups come from, in words.
    groups: String,
    mappings: usize,
    form: ProviderForm,
}

/// A provider's settings as its dialog's form shows them.
struct ProviderForm {
    /// The dialog's part of its element IDs: "new", or "p-" and the
    /// provider's ID, which no ID can make "new".
    key: String,
    is_new: bool,
    /// Whether the dialog opens as the page loads, after a refused save.
    open: bool,
    /// Why the save was refused.
    error: Option<String>,
    id: String,
    name: String,
    preset: &'static str,
    issuer: String,
    client_id: String,
    /// The saved client secret's last characters; empty for none.
    secret_hint: String,
    scopes: String,
    applies: &'static str,
    groups: &'static str,
    claim: String,
    /// The saved service account's email; empty for none.
    service_account_email: String,
    admin_email: String,
    domains: String,
    ca_certificate: String,
    mappings: Vec<MappingRow>,
    /// When the provider's email becomes a VPN user's email address.
    email_from: &'static str,
}

/// One row of a provider's group mappings.
struct MappingRow {
    group: String,
    role: &'static str,
    /// A VPN group the mapping gives, kept as it is.
    vpn_group: String,
}

/// `rows` and the empty rows below them.
fn with_blank_rows(mut rows: Vec<MappingRow>) -> Vec<MappingRow> {
    for _ in 0..BLANK_MAPPINGS {
        rows.push(MappingRow {
            group: String::new(),
            role: "",
            vpn_group: String::new(),
        });
    }
    rows
}

fn new_form() -> ProviderForm {
    ProviderForm {
        key: "new".to_owned(),
        is_new: true,
        open: false,
        error: None,
        id: String::new(),
        name: String::new(),
        preset: preset_value(Preset::Entra),
        issuer: String::new(),
        client_id: String::new(),
        secret_hint: String::new(),
        scopes: String::new(),
        applies: applies_value(Applies::Panel),
        groups: "microsoft_graph",
        claim: String::new(),
        service_account_email: String::new(),
        admin_email: String::new(),
        domains: String::new(),
        ca_certificate: String::new(),
        mappings: with_blank_rows(Vec::new()),
        email_from: email_from_value(EmailFrom::FirstSignIn),
    }
}

fn form_of(view: &ProviderView) -> ProviderForm {
    let (groups, claim, service_account_email, admin_email) = match &view.groups {
        GroupSourceView::Claim { name } => ("claim", name.clone(), String::new(), String::new()),
        GroupSourceView::MicrosoftGraph => (
            "microsoft_graph",
            String::new(),
            String::new(),
            String::new(),
        ),
        GroupSourceView::GoogleAdmin {
            service_account,
            admin,
        } => (
            "google_admin",
            String::new(),
            service_account.clone(),
            admin.clone(),
        ),
        GroupSourceView::None => ("none", String::new(), String::new(), String::new()),
    };
    let mappings = mapping_rows(&view.mappings);
    ProviderForm {
        key: format!("p-{}", view.id),
        is_new: false,
        open: false,
        error: None,
        id: view.id.clone(),
        name: view.name.clone(),
        preset: preset_value(view.preset),
        issuer: view.issuer.clone(),
        client_id: view.client_id.clone(),
        secret_hint: view.secret_hint.clone(),
        scopes: view.scopes.join(" "),
        applies: applies_value(view.applies),
        groups,
        claim,
        service_account_email,
        admin_email,
        domains: view.allowed_domains.join(", "),
        ca_certificate: match &view.ca_certificate {
            Some(pem) => pem.clone(),
            None => String::new(),
        },
        mappings: with_blank_rows(mappings),
        email_from: email_from_value(view.email_from),
    }
}

/// Where a provider's groups come from, in words.
fn groups_words(groups: &GroupSourceView) -> String {
    match groups {
        GroupSourceView::Claim { name } => format!("The {name} claim"),
        GroupSourceView::MicrosoftGraph => "Microsoft Graph".to_owned(),
        GroupSourceView::GoogleAdmin { admin, .. } => format!("Google Admin SDK, as {admin}"),
        GroupSourceView::None => "None: linked accounts only".to_owned(),
    }
}

fn row_of(view: &ProviderView) -> ProviderRow {
    ProviderRow {
        id: view.id.clone(),
        name: view.name.clone(),
        preset: view.preset.label(),
        issuer: view.issuer.clone(),
        groups: groups_words(&view.groups),
        mappings: view.mappings.len(),
        form: form_of(view),
    }
}

/// The value of the form field `name`, trimmed; empty when it was not sent.
pub(super) fn field(pairs: &[(String, String)], name: &str) -> String {
    match pairs.iter().find(|(key, _)| key == name) {
        Some((_, value)) => value.trim().to_owned(),
        None => String::new(),
    }
}

/// Every value of the form field `name`, in the form's order.
pub(super) fn fields<'a>(pairs: &'a [(String, String)], name: &'a str) -> Vec<&'a str> {
    pairs
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .collect()
}

/// The group mappings a provider's form sends: a group, its role and its VPN
/// group per row, with empty rows left out.
fn mappings_from(pairs: &[(String, String)]) -> Result<Vec<Mapping>, String> {
    let groups = fields(pairs, "map_group");
    let roles = fields(pairs, "map_role");
    let vpn_groups = fields(pairs, "map_vpn");
    if roles.len() != groups.len() || vpn_groups.len() != groups.len() {
        return Err("the group mappings arrived incomplete".to_owned());
    }
    let mut mappings = Vec::new();
    for ((group, role), vpn_group) in groups.iter().zip(&roles).zip(&vpn_groups) {
        let (group, vpn_group) = (group.trim(), vpn_group.trim());
        let role = match *role {
            "" => None,
            value => match role_of(value) {
                Some(role) => Some(role),
                None => return Err(format!("'{value}' is not a role")),
            },
        };
        if group.is_empty() {
            if role.is_some() || !vpn_group.is_empty() {
                return Err("a group mapping has a role but no group".to_owned());
            }
            continue;
        }
        if role.is_none() && vpn_group.is_empty() {
            return Err(format!(
                "pick a role for the group '{group}', or clear its row"
            ));
        }
        mappings.push(Mapping {
            group: group.to_owned(),
            role,
            vpn_group: match vpn_group.is_empty() {
                true => None,
                false => Some(vpn_group.to_owned()),
            },
        });
    }
    Ok(mappings)
}

/// The provider a dialog's form describes, and whether the dialog was the
/// one for a new provider.
fn provider_from(pairs: &[(String, String)]) -> Result<(Provider, bool), String> {
    let adding = field(pairs, "key") == "new";
    let Some(preset) = preset_of(&field(pairs, "preset")) else {
        return Err("pick the kind of provider".to_owned());
    };
    let groups = match field(pairs, "groups").as_str() {
        "claim" => GroupSource::Claim {
            name: match field(pairs, "claim") {
                name if name.is_empty() => "groups".to_owned(),
                name => name,
            },
        },
        "microsoft_graph" => GroupSource::MicrosoftGraph,
        "google_admin" => GroupSource::GoogleAdmin {
            service_account: Secret::new(field(pairs, "service_account")),
            admin: field(pairs, "admin_email"),
        },
        "none" => GroupSource::None,
        other => return Err(format!("'{other}' is not a source of groups")),
    };
    let applies = match field(pairs, "applies").as_str() {
        "panel" => Applies::Panel,
        "portal" => Applies::Portal,
        "both" => Applies::Both,
        other => return Err(format!("'{other}' is not where a provider signs people in")),
    };
    let email_from = match field(pairs, "email_from").as_str() {
        "" | "first_sign_in" => EmailFrom::FirstSignIn,
        "every_sign_in" => EmailFrom::EverySignIn,
        other => return Err(format!("'{other}' is not when a provider's email is used")),
    };
    let allowed_domains = match preset {
        Preset::Google => field(pairs, "domains")
            .split([',', ' '])
            .filter(|domain| !domain.is_empty())
            .map(str::to_ascii_lowercase)
            .collect(),
        _ => Vec::new(),
    };
    let ca_certificate = field(pairs, "ca_certificate");
    let provider = Provider {
        id: field(pairs, "id"),
        name: field(pairs, "name"),
        preset,
        issuer: field(pairs, "issuer"),
        client_id: field(pairs, "client_id"),
        client_secret: Secret::new(field(pairs, "client_secret")),
        scopes: field(pairs, "scopes")
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
        applies,
        groups,
        allowed_domains,
        ca_certificate: match ca_certificate.is_empty() {
            true => None,
            false => Some(ca_certificate),
        },
        mappings: mappings_from(pairs)?,
        email_from,
    };
    Ok((provider, adding))
}

/// A refused dialog's form as it was typed, with `error` at its top and
/// the secrets left out, to open again as the page loads.
fn typed_form(pairs: &[(String, String)], error: String) -> ProviderForm {
    let key = field(pairs, "key");
    let is_new = key == "new";
    let groups = match field(pairs, "groups").as_str() {
        "claim" => "claim",
        "google_admin" => "google_admin",
        "none" => "none",
        _ => "microsoft_graph",
    };
    let typed = typed_mappings(pairs);
    ProviderForm {
        open: true,
        error: Some(error),
        id: field(pairs, "id"),
        name: field(pairs, "name"),
        preset: match preset_of(&field(pairs, "preset")) {
            Some(preset) => preset_value(preset),
            None => preset_value(Preset::Other),
        },
        issuer: field(pairs, "issuer"),
        client_id: field(pairs, "client_id"),
        secret_hint: String::new(),
        scopes: field(pairs, "scopes"),
        applies: match field(pairs, "applies").as_str() {
            "portal" => applies_value(Applies::Portal),
            "both" => applies_value(Applies::Both),
            _ => applies_value(Applies::Panel),
        },
        groups,
        claim: field(pairs, "claim"),
        service_account_email: String::new(),
        admin_email: field(pairs, "admin_email"),
        domains: field(pairs, "domains"),
        ca_certificate: field(pairs, "ca_certificate"),
        mappings: with_blank_rows(typed),
        email_from: match field(pairs, "email_from").as_str() {
            "every_sign_in" => email_from_value(EmailFrom::EverySignIn),
            _ => email_from_value(EmailFrom::FirstSignIn),
        },
        is_new,
        key,
    }
}

/// The Identity providers page, with `notice` at its top and `typed`, a
/// refused dialog's form, opened again.
async fn providers_view(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    typed: Option<ProviderForm>,
) -> Response {
    let extra = Extra {
        typed,
        ..Extra::default()
    };
    providers_view_with(app, who, notice, extra).await
}

/// The Identity providers page after a change in its Directories section,
/// with `notice` at its top and `made`, the token of a SCIM directory added
/// now, shown this once.
pub(super) async fn directories_view(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    made: Option<super::scim_directories::MadeToken>,
) -> Response {
    let extra = Extra {
        made,
        ..Extra::default()
    };
    providers_view_with(app, who, notice, extra).await
}

/// The Identity providers page as [`providers_view`] shows it, with what
/// `extra` adds.
async fn providers_view_with(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    extra: Extra,
) -> Response {
    let Extra {
        typed,
        made,
        typed_directory,
        mut tested,
    } = extra;
    let reply = app
        .helper
        .call(Call::IdentityProviders {
            session: who.session.clone(),
        })
        .await;
    let (views, ldap, password_form, portal_password_form, redirect_uri, portal_redirect_uri) =
        match reply {
            Ok(Reply::IdentityProviders {
                providers,
                directories,
                password_form,
                portal_password_form,
                redirect_uri,
                portal_redirect_uri,
            }) => (
                providers,
                directories,
                password_form,
                portal_password_form,
                redirect_uri,
                portal_redirect_uri,
            ),
            Ok(Reply::Denied) => return see_other("/login", &[]),
            Ok(Reply::Invalid { message }) => {
                return plain(StatusCode::FORBIDDEN, &sentence(&message));
            }
            Ok(other) => {
                return failure(&format!(
                    "the helper replied to a request for the identity providers with {other:?}"
                ));
            }
            Err(error) => return failure(&error),
        };
    let directories = match app
        .helper
        .call(Call::ScimDirectories {
            session: who.session.clone(),
        })
        .await
    {
        Ok(Reply::ScimDirectories { view }) => super::scim_directories::section(view, made),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            return plain(StatusCode::FORBIDDEN, &sentence(&message));
        }
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a request for the SCIM directories with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let mut rows: Vec<ProviderRow> = views.iter().map(row_of).collect();
    let mut new = new_form();
    if let Some(typed) = typed {
        match rows.iter_mut().find(|row| row.form.key == typed.key) {
            Some(row) => row.form = typed,
            None => new = typed,
        }
    }
    let mut ldap_rows: Vec<DirectoryRow> = ldap.iter().map(directory_row_of).collect();
    let mut new_directory = new_directory_form();
    if let Some(typed) = typed_directory {
        match ldap_rows.iter_mut().find(|row| row.form.key == typed.key) {
            Some(row) => row.form = typed,
            None => new_directory = typed,
        }
    }
    if let Some(tested) = tested.as_mut()
        && let Some(row) = ldap_rows.iter().find(|row| row.id == tested.directory)
    {
        tested.directory = row.name.clone();
    }
    html(&ProvidersPage {
        title: "Identity providers - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, PAGE),
        notice,
        csrf: who.csrf.clone(),
        redirect_uri,
        portal_redirect_uri,
        owners_only: password_form == PasswordForm::OwnersOnly,
        portal_provider_only: portal_password_form == PortalPasswordForm::ProviderOnly,
        room: rows.len() < identities::MAX_PROVIDERS,
        max_providers: identities::MAX_PROVIDERS,
        rows,
        new_form: new,
        presets: PRESETS
            .into_iter()
            .map(|preset| RoleOption {
                value: preset_value(preset),
                label: preset.label(),
            })
            .collect(),
        roles: &ROLE_OPTIONS,
        warning_icon: icons::WARNING,
        copy_icon: icons::COPY,
        directories,
        ldap_rows,
        new_directory,
        tested,
    })
}

/// The Identity providers page, with what `query` says a change did.
pub(super) async fn page(
    State(app): State<App>,
    Query(query): Query<DoneQuery>,
    headers: HeaderMap,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let notice = match query.done.as_deref() {
        Some("added") => Some(Notice::done(
            "Added the provider. Its button is on the sign-in page.",
        )),
        Some("saved") => Some(Notice::done("Saved the provider.")),
        Some("removed") => Some(Notice::done("Removed the provider.")),
        Some("password_form") => Some(Notice::done("Saved who signs in with a password.")),
        Some("portal_password_form") => Some(Notice::done(
            "Saved who signs in to the portal with a password.",
        )),
        Some("directory_saved") => Some(Notice::done("Saved the directory.")),
        Some("directory_removed") => Some(Notice::done("Removed the directory.")),
        Some("ldap_added") => Some(Notice::done(
            "Added the LDAP directory. The sign-in forms offer it.",
        )),
        Some("ldap_saved") => Some(Notice::done("Saved the LDAP directory.")),
        Some("ldap_removed") => Some(Notice::done("Removed the LDAP directory.")),
        Some("takeover_approved") => Some(Notice::done(
            "Approved. The directory now provides that VPN user.",
        )),
        Some("takeover_refused") => Some(Notice::done(
            "Refused. The directory cannot take over that VPN user.",
        )),
        Some("takeover_allowed") => Some(Notice::done(
            "The directory can request that VPN user again.",
        )),
        Some("pull_added") => Some(Notice::done(
            "Added the pull. Its first pull is running; reload to see what it found.",
        )),
        Some("pull_started") => Some(Notice::done("Started a pull. Reload to see what it found.")),
        Some(_) | None => None,
    };
    providers_view(&app, &who, notice, None).await
}

/// Adds a provider or saves one's changes; a refused dialog opens again as
/// it was typed.
pub(super) async fn save(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let (provider, adding) = match provider_from(&pairs) {
        Ok(parsed) => parsed,
        Err(problem) => {
            let typed = typed_form(&pairs, sentence(&problem));
            return providers_view(&app, &who, None, Some(typed)).await;
        }
    };
    let reply = app
        .helper
        .call(Call::PutIdentityProvider {
            session: who.session.clone(),
            csrf: field(&pairs, "csrf"),
            provider: Box::new(provider),
            adding,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other(
            match adding {
                true => "/identity-providers?done=added",
                false => "/identity-providers?done=saved",
            },
            &[],
        ),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let typed = typed_form(&pairs, sentence(&message));
            providers_view(&app, &who, None, Some(typed)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a provider's settings with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct ProviderIdForm {
    csrf: String,
    id: String,
}

/// Removes a provider.
pub(super) async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ProviderIdForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveIdentityProvider {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/identity-providers?done=removed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            providers_view(&app, &who, notice, None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a provider's removal with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Reads a provider's discovery document and keys now, to show that its
/// settings work.
pub(super) async fn test(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ProviderIdForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::TestIdentityProvider {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    let notice = match reply {
        Ok(Reply::ProviderChecked { issuer, keys }) => {
            let keys = match keys {
                1 => "1 signing key".to_owned(),
                count => format!("{count} signing keys"),
            };
            Notice::done(&format!("Connected to {issuer}. It publishes {keys}."))
        }
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => Notice::refused(sentence(&message)),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a provider's test with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    providers_view(&app, &who, Some(notice), None).await
}

/// Adds an LDAP directory or saves one's changes; a refused dialog opens
/// again as it was typed.
pub(super) async fn save_directory(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let refused = |problem: &str| Extra {
        typed_directory: Some(typed_directory_form(&pairs, sentence(problem))),
        ..Extra::default()
    };
    let (directory, adding) = match directory_from(&pairs) {
        Ok(parsed) => parsed,
        Err(problem) => return providers_view_with(&app, &who, None, refused(&problem)).await,
    };
    let reply = app
        .helper
        .call(Call::PutDirectory {
            session: who.session.clone(),
            csrf: field(&pairs, "csrf"),
            directory: Box::new(directory),
            adding,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other(
            match adding {
                true => "/identity-providers?done=ldap_added",
                false => "/identity-providers?done=ldap_saved",
            },
            &[],
        ),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            providers_view_with(&app, &who, None, refused(&message)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to an LDAP directory's settings with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Removes an LDAP directory.
pub(super) async fn remove_directory(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ProviderIdForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveDirectory {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/identity-providers?done=ldap_removed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            providers_view(&app, &who, notice, None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to an LDAP directory's removal with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct DirectoryTestForm {
    csrf: String,
    id: String,
    name: String,
    /// The person's password; empty to look them up with the service
    /// account alone.
    #[serde(default)]
    password: String,
}

/// Looks a person up at an LDAP directory now, with their password when one
/// is given, and shows what a sign-in would read.
pub(super) async fn test_directory(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<DirectoryTestForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let DirectoryTestForm {
        csrf,
        id,
        name,
        password,
    } = form;
    let reply = app
        .helper
        .call(Call::TestDirectory {
            session: who.session.clone(),
            csrf,
            id: id.clone(),
            name,
            password: match password.is_empty() {
                true => None,
                false => Some(password),
            },
        })
        .await;
    match reply {
        Ok(Reply::DirectoryChecked { found }) => {
            let found = *found;
            let tested = Tested {
                directory: id,
                dn: found.dn,
                stable_id: found.stable_id,
                email: found.email,
                groups: found.groups,
                role: found.role.map(role_name),
                vpn_groups: found.vpn_groups.join(", "),
                password_checked: found.password_checked,
            };
            let extra = Extra {
                tested: Some(tested),
                ..Extra::default()
            };
            providers_view_with(&app, &who, None, extra).await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            providers_view(&app, &who, notice, None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to an LDAP directory's test with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct PasswordFormForm {
    csrf: String,
    form: String,
}

/// Sets who may sign in with a password.
pub(super) async fn set_password_form(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasswordFormForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let setting = match form.form.as_str() {
        "everyone" => PasswordForm::Everyone,
        "owners_only" => PasswordForm::OwnersOnly,
        other => return bad_request(&format!("'{other}' is not who may use the password form")),
    };
    let reply = app
        .helper
        .call(Call::SetPasswordForm {
            session: who.session.clone(),
            csrf: form.csrf,
            form: setting,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/identity-providers?done=password_form", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            providers_view(&app, &who, notice, None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to the password-form setting with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Sets who may sign in to the user portal with a password.
pub(super) async fn set_portal_password_form(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasswordFormForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let setting = match form.form.as_str() {
        "everyone" => PortalPasswordForm::Everyone,
        "provider_only" => PortalPasswordForm::ProviderOnly,
        other => {
            return bad_request(&format!(
                "'{other}' is not who may use the portal's password form"
            ));
        }
    };
    let reply = app
        .helper
        .call(Call::SetPortalPasswordForm {
            session: who.session.clone(),
            csrf: form.csrf,
            form: setting,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/identity-providers?done=portal_password_form", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            providers_view(&app, &who, notice, None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to the portal's password-form setting with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn entra_form(extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut form = pairs(&[
            ("csrf", "c"),
            ("key", "new"),
            ("applies", "panel"),
            ("id", "entra"),
            ("name", "Microsoft"),
            ("preset", "entra"),
            ("issuer", "https://login.microsoftonline.com/tenant/v2.0"),
            ("client_id", "ocpanel"),
            ("client_secret", " secret "),
            ("scopes", "offline_access  extra"),
            ("groups", "microsoft_graph"),
            ("claim", ""),
            ("service_account", ""),
            ("admin_email", ""),
            ("domains", "example.com"),
            ("ca_certificate", ""),
            ("map_group", "1111-aaaa"),
            ("map_role", "owner"),
            ("map_vpn", ""),
            ("map_group", ""),
            ("map_role", ""),
            ("map_vpn", ""),
        ]);
        form.extend(pairs(extra));
        form
    }

    #[test]
    fn a_dialog_form_becomes_a_provider() {
        let (provider, adding) = provider_from(&entra_form(&[])).unwrap();
        assert!(adding);
        assert_eq!(provider.id, "entra");
        assert_eq!(provider.preset, Preset::Entra);
        assert_eq!(provider.client_secret.expose(), "secret");
        assert_eq!(provider.scopes, ["offline_access", "extra"]);
        assert_eq!(provider.groups, GroupSource::MicrosoftGraph);
        assert!(
            provider.allowed_domains.is_empty(),
            "only Google checks domains"
        );
        assert_eq!(provider.ca_certificate, None);
        assert_eq!(
            provider.mappings,
            [Mapping {
                group: "1111-aaaa".to_owned(),
                role: Some(Role::Owner),
                vpn_group: None,
            }]
        );
        identities::check(&provider).unwrap();
    }

    #[test]
    fn a_google_form_keeps_its_domains_and_service_account() {
        let mut form = entra_form(&[]);
        for (key, value) in &mut form {
            match key.as_str() {
                "preset" => *value = "google".to_owned(),
                "groups" => *value = "google_admin".to_owned(),
                "service_account" => *value = "{\"type\":\"service_account\"}".to_owned(),
                "admin_email" => *value = "reader@example.com".to_owned(),
                "domains" => *value = "Example.com, example.org".to_owned(),
                _ => {}
            }
        }
        let (provider, _) = provider_from(&form).unwrap();
        assert_eq!(provider.allowed_domains, ["example.com", "example.org"]);
        match provider.groups {
            GroupSource::GoogleAdmin {
                service_account,
                admin,
            } => {
                assert_eq!(service_account.expose(), "{\"type\":\"service_account\"}");
                assert_eq!(admin, "reader@example.com");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_empty_claim_name_means_groups_and_a_row_needs_a_role() {
        let mut form = entra_form(&[]);
        for (key, value) in &mut form {
            if key == "groups" {
                *value = "claim".to_owned();
            }
        }
        let (provider, _) = provider_from(&form).unwrap();
        assert_eq!(
            provider.groups,
            GroupSource::Claim {
                name: "groups".to_owned()
            }
        );
        let lacking = entra_form(&[("map_group", "helpdesk"), ("map_role", ""), ("map_vpn", "")]);
        assert!(provider_from(&lacking).unwrap_err().contains("pick a role"));
        let orphan = entra_form(&[("map_group", ""), ("map_role", "viewer"), ("map_vpn", "")]);
        assert!(provider_from(&orphan).unwrap_err().contains("no group"));
        let ragged = entra_form(&[("map_group", "x")]);
        assert!(provider_from(&ragged).unwrap_err().contains("incomplete"));
        let kept = entra_form(&[
            ("map_group", "staff"),
            ("map_role", ""),
            ("map_vpn", "staff"),
        ]);
        let (provider, _) = provider_from(&kept).unwrap();
        assert_eq!(provider.mappings[1].vpn_group.as_deref(), Some("staff"));
    }

    #[test]
    fn a_refused_form_opens_again_as_typed_without_its_secrets() {
        let form = entra_form(&[]);
        let typed = typed_form(&form, "It was refused.".to_owned());
        assert!(typed.open && typed.is_new);
        assert_eq!(typed.key, "new");
        assert_eq!(typed.error.as_deref(), Some("It was refused."));
        assert_eq!(
            typed.issuer,
            "https://login.microsoftonline.com/tenant/v2.0"
        );
        assert_eq!(typed.secret_hint, "");
        assert_eq!(typed.mappings.len(), 1 + BLANK_MAPPINGS);
        assert_eq!(typed.mappings[0].role, "owner");
    }

    #[test]
    fn every_kind_of_provider_round_trips_through_its_value() {
        for preset in PRESETS {
            assert_eq!(preset_of(preset_value(preset)), Some(preset));
        }
        assert_eq!(preset_of("nope"), None);
    }

    #[test]
    fn every_element_id_on_the_providers_page_is_unique() {
        let directory = DirectoryView {
            id: "corp".to_owned(),
            name: "Corp AD".to_owned(),
            url: "ldaps://dc1.corp.example.com".to_owned(),
            starttls: false,
            ca_certificate: None,
            bind: BindView::Pattern {
                pattern: "uid={user},ou=people,dc=example,dc=com".to_owned(),
            },
            groups: Groups::MemberOf,
            stable_id: "entryUUID".to_owned(),
            email_attribute: "mail".to_owned(),
            email_from: EmailFrom::FirstSignIn,
            applies: Applies::Both,
            mappings: Vec::new(),
        };
        let scim = crate::protocol::ScimDirectoriesView {
            base_url: Some("https://portal.example.com/scim/v2".to_owned()),
            directories: Vec::new(),
            waiting: Vec::new(),
            refused: Vec::new(),
            vpn_groups: Vec::new(),
            google_providers: Vec::new(),
            pull_minutes: Ok(60),
        };
        let page = ProvidersPage {
            title: "Identity providers - OpenConnect admin",
            page: PageLinks {
                css: String::new(),
                js: String::new(),
                logo: String::new(),
            },
            shell: Shell {
                version: "1.2.0",
                ocserv_version: String::new(),
                image_version: String::new(),
                nav: Vec::new(),
                admin: "alex".to_owned(),
                initials: "A".to_owned(),
                role: "Owner",
                sign_out: "",
                csrf: "c".to_owned(),
                sun: "",
                read_only: None,
                warning: "",
                on_host: false,
                config_dir: String::new(),
                unread: 0,
                newest: 0,
            },
            notice: None,
            csrf: "c".to_owned(),
            redirect_uri: "https://vpn.example.com/signin/return".to_owned(),
            portal_redirect_uri: Some("https://portal.example.com/signin/return".to_owned()),
            owners_only: false,
            portal_provider_only: false,
            room: true,
            max_providers: identities::MAX_PROVIDERS,
            rows: Vec::new(),
            new_form: new_form(),
            presets: Vec::new(),
            roles: &ROLE_OPTIONS,
            warning_icon: icons::WARNING,
            copy_icon: icons::COPY,
            directories: super::super::scim_directories::section(scim, None),
            ldap_rows: vec![directory_row_of(&directory)],
            new_directory: new_directory_form(),
            tested: None,
        };
        let text = page.render().unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for (start, _attribute) in text.match_indices(" id=\"") {
            let rest = &text[start + 5..];
            let id = &rest[..rest.find('"').unwrap()];
            assert!(seen.insert(id.to_owned()), "the id {id} appears twice");
        }
        for id in [
            "directory-new-dialog",
            "ldap-new-dialog",
            "ldap-d-corp-dialog",
        ] {
            assert!(seen.contains(id), "the page has no {id}");
        }
    }
}
