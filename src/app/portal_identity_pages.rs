//! Sign-in to the user portal through outside identity providers: the
//! sign-in page's provider buttons and the provider's return, linking
//! provider accounts from the Account page and through a link invitation
//! from the VPN users page, and the page where a VPN user who signed in
//! through a provider sets a VPN password.

use super::*;
use crate::protocol::ProviderPurpose;

/// The cookie that ties a portal sign-in through a provider to the browser
/// that started it. The provider sends the browser back with a top-level
/// navigation from its own site, which sends SameSite=Lax cookies and not
/// Strict ones.
const PROVIDER_COOKIE: &str = "__Host-ocportal-provider";

/// The title of the pages between the provider and the portal.
const SIGNING_IN: &str = "Signing in - OpenConnect VPN";

fn binding_cookie(binding: &str) -> Result<HeaderValue, String> {
    HeaderValue::from_str(&format!(
        "{PROVIDER_COOKIE}={binding}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        crate::signin::PENDING_FOR
    ))
    .map_err(|error| format!("the {PROVIDER_COOKIE} cookie could not be set: {error}"))
}

fn binding_cleared() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-ocportal-provider=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
    )
}

/// A page that sends the browser on to `next` from the portal's own
/// origin, setting `cookies`, so the next request includes the portal's
/// SameSite=Strict cookies.
fn continue_page(
    app: &App,
    heading: &'static str,
    next: &str,
    label: &'static str,
    cookies: &[HeaderValue],
) -> Response {
    identity_pages::continue_page_titled(app, SIGNING_IN, heading, next, label, cookies)
}

/// The page that sends the browser on to the provider at `url`, setting the
/// binding cookie. A form's response may not redirect to another site under
/// the portal's form-action policy.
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
    let mut response = portal_login_form(app, String::new(), Some(message), false).await;
    response
        .headers_mut()
        .append(header::SET_COOKIE, binding_cleared());
    response
}

/// Starts a sign-in to the portal through the provider `id`.
pub(super) async fn begin(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Path(id): Path<String>,
) -> Response {
    let reply = portal_call(
        &app,
        PortalRequest::ProviderSignInBegin {
            provider: id,
            from: address.to_string(),
            purpose: ProviderPurpose::SignIn,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::ProviderRedirect { url, binding }) => match binding_cookie(&binding) {
            Ok(cookie) => identity_pages::redirect_out(&url, &[cookie]),
            Err(error) => failure(&error),
        },
        Ok(PortalResponse::ProviderRefused { message }) => refused_sign_in(&app, message).await,
        Ok(PortalResponse::Locked { retry_after }) => {
            refused_sign_in(&app, locked(retry_after)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to the start of a portal provider sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Where the provider sends the browser back: the helper finishes the
/// sign-in or the link, and the browser goes on from the portal's origin.
pub(super) async fn callback(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Query(query): Query<identity_pages::CallbackQuery>,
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
    let reply = portal_call(
        &app,
        PortalRequest::ProviderSignInFinish {
            state,
            code: query.code,
            error: query.error,
            iss: query.iss,
            binding,
            from: address.to_string(),
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::SignedIn {
            session, created, ..
        }) => match cookie_header(PORTAL_COOKIE, &session) {
            Ok(cookie) => continue_page(
                &app,
                "Signed in",
                match created {
                    true => "/signin/done?created=1",
                    false => "/signin/done",
                },
                "Continue to the portal",
                &[cookie, cleared(PORTAL_PENDING_COOKIE), binding_cleared()],
            ),
            Err(error) => failure(&error),
        },
        Ok(PortalResponse::IdentityLinked { already, .. }) => continue_page(
            &app,
            "Linked",
            match already {
                true => "/signin/linked?already=1",
                false => "/signin/linked",
            },
            "Continue to the portal",
            &[binding_cleared()],
        ),
        Ok(PortalResponse::ProviderRefused { message }) => refused_sign_in(&app, message).await,
        Ok(PortalResponse::LocationRefused) => {
            refused_sign_in(&app, LOCATION_REFUSED.to_owned()).await
        }
        Ok(PortalResponse::Locked { retry_after }) => {
            refused_sign_in(&app, locked(retry_after)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a provider's return to the portal with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
pub(super) struct LandingQuery {
    created: Option<String>,
}

/// Where a sign-in through a provider lands from the portal's own origin:
/// an app's sign-in in progress, the web app it signs in for, the Connect
/// page for a VPN user the sign-in created, else home.
pub(super) async fn done(Query(query): Query<LandingQuery>, headers: HeaderMap) -> Response {
    let landing = match oidc_endpoints::landing(&headers) {
        Ok(landing) => landing,
        Err(error) => return bad_request(&error),
    };
    let next = match (landing, query.created) {
        ("/", Some(_created)) => "/connect?done=created",
        (landing, _created) => landing,
    };
    see_other(next, &[])
}

/// Where a linking sign-in lands: the Account page when this browser is
/// signed in, else the sign-in page.
pub(super) async fn linked(
    State(app): State<App>,
    Query(query): Query<identity_pages::LinkedQuery>,
    headers: HeaderMap,
) -> Response {
    let already = query.already.is_some();
    match portal_who(&app, &headers).await {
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
            portal_login_form_with(&app, String::new(), None, false, Some(done)).await
        }
        Err(error) => failure(&error),
    }
}

/// The page a link invitation from the VPN users page opens: a button for
/// each provider and the form for the directories, none of which spends
/// the invitation until it links an account.
pub(super) async fn invitation_page(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    Query(query): Query<identity_pages::InvitationQuery>,
) -> Response {
    invitation_view(&app, query.token, access.unlinked_email(), None).await
}

/// The portal's link invitation page for `token`, with `access` as
/// [`identity_pages::InvitationPage`] has it and `error` at its top.
async fn invitation_view(
    app: &App,
    token: String,
    access: Option<String>,
    error: Option<String>,
) -> Response {
    let (providers, directories) = match portal_call(app, PortalRequest::SignInProviders).await {
        Ok(PortalResponse::SignInProviders {
            providers,
            directories,
            ..
        }) => (providers, directories),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a request for the portal's sign-in providers with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    html(&identity_pages::InvitationPage {
        title: "Link a sign-in - OpenConnect VPN",
        page: app.links(),
        host: app.host.clone(),
        token,
        providers,
        directories,
        nobody: "No identity provider signs VPN users in to this portal.",
        access,
        error,
        warning: icons::WARNING,
    })
}

/// Where a portal link through a directory goes once the helper replies:
/// the `linked` page, or a page with the refusal made by `refused`.
async fn directory_linked<F, R>(reply: Result<PortalResponse, String>, refused: F) -> Response
where
    F: FnOnce(String) -> R,
    R: std::future::Future<Output = Response>,
{
    match reply {
        Ok(PortalResponse::IdentityLinked { already, .. }) => see_other(
            match already {
                true => "/signin/linked?already=1&directory=1",
                false => "/signin/linked?directory=1",
            },
            &[],
        ),
        Ok(PortalResponse::ProviderRefused { message } | PortalResponse::Invalid { message }) => {
            refused(sentence(&message)).await
        }
        Ok(PortalResponse::Locked { retry_after }) => refused(locked(retry_after)).await,
        Ok(PortalResponse::Paused) => refused(PAUSED.to_owned()).await,
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to a portal link through a directory with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Spends a link invitation on the directory account a name and password
/// sign in as, once the directory accepts them.
pub(super) async fn invitation_directory(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<identity_pages::DirectoryInvitationForm>,
) -> Response {
    let browser = match cookie(&headers, PORTAL_BROWSER_COOKIE) {
        Ok(browser) => browser,
        Err(error) => return bad_request(&error),
    };
    let token = form.token.clone();
    let reply = portal_call(
        &app,
        PortalRequest::DirectorySignIn {
            directory: form.directory,
            name: form.name,
            password: form.password,
            from: address.to_string(),
            purpose: ProviderPurpose::Invitation { token: form.token },
            browser,
        },
    )
    .await;
    let refused =
        |message: String| invitation_view(&app, token, access.unlinked_email(), Some(message));
    directory_linked(reply, refused).await
}

/// Links the directory account a name and password sign in as to the
/// signed-in VPN user's own.
pub(super) async fn link_directory(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<identity_pages::DirectoryLinkForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let browser = match cookie(&headers, PORTAL_BROWSER_COOKIE) {
        Ok(browser) => browser,
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::DirectorySignIn {
            directory: form.directory,
            name: form.name,
            password: form.password,
            from: address.to_string(),
            purpose: ProviderPurpose::Link {
                session: session.clone(),
                csrf: form.csrf,
            },
            browser,
        },
    )
    .await;
    let refused = |message: String| {
        portal_account_page(&app, session, Some(Notice::refused(message)), &access)
    };
    directory_linked(reply, refused).await
}

/// Spends a link invitation on a sign-in through the provider picked.
pub(super) async fn invitation_begin(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Form(form): Form<identity_pages::InvitationForm>,
) -> Response {
    let reply = portal_call(
        &app,
        PortalRequest::ProviderSignInBegin {
            provider: form.provider,
            from: address.to_string(),
            purpose: ProviderPurpose::Invitation { token: form.token },
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::ProviderRedirect { url, binding }) => {
            continue_to_provider(&app, &url, &binding)
        }
        Ok(PortalResponse::ProviderRefused { message }) => refused_sign_in(&app, message).await,
        Ok(PortalResponse::Locked { retry_after }) => {
            refused_sign_in(&app, locked(retry_after)).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a portal link invitation's sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Spends a link invitation on linking the Cloudflare Access identity that
/// came with the request, then goes to the sign-in page, which signs in
/// through it.
pub(super) async fn invitation_access(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access_gate::AccessSeen(seen)): Extension<access_gate::AccessSeen>,
    Form(form): Form<identity_pages::AccessInvitationForm>,
) -> Response {
    let Some(seen) = seen else {
        return refused_sign_in(
            &app,
            "No Cloudflare Access identity came with this request.".to_owned(),
        )
        .await;
    };
    let reply = portal_call(
        &app,
        PortalRequest::AccessSignIn {
            token: seen.token,
            purpose: ProviderPurpose::Invitation { token: form.token },
            from: address.to_string(),
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::IdentityLinked { .. }) => see_other("/login", &[]),
        Ok(PortalResponse::ProviderRefused { message }) => refused_sign_in(&app, message).await,
        Ok(other) => failure(&format!(
            "the helper replied to a portal link invitation's Cloudflare Access link with \
             {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Starts linking a provider account to the signed-in VPN user's own.
pub(super) async fn link_begin(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<identity_pages::LinkForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::ProviderSignInBegin {
            provider: form.provider,
            from: address.to_string(),
            purpose: ProviderPurpose::Link {
                session: session.clone(),
                csrf: form.csrf,
            },
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::ProviderRedirect { url, binding }) => {
            continue_to_provider(&app, &url, &binding)
        }
        Ok(PortalResponse::ProviderRefused { message } | PortalResponse::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            portal_account_page(&app, session, notice, &access).await
        }
        Ok(PortalResponse::Locked { retry_after }) => {
            let notice = Some(Notice::refused(locked(retry_after)));
            portal_account_page(&app, session, notice, &access).await
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to the start of a portal link with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Unlinks a provider account from the signed-in VPN user's own.
pub(super) async fn unlink(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<identity_pages::UnlinkForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::UnlinkIdentity {
            session: session.clone(),
            csrf: form.csrf,
            issuer: form.issuer,
            subject: form.subject,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::Done) => see_other("/account?done=unlinked", &[]),
        Ok(PortalResponse::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            portal_account_page(&app, session, notice, &access).await
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to a portal unlink with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Links the Cloudflare Access identity that came with the request to the
/// signed-in VPN user's account.
pub(super) async fn link_access(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<identity_pages::AccessLinkForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let Some(seen) = &access.0 else {
        let notice = Some(Notice::refused(
            "No Cloudflare Access identity came with this request.".to_owned(),
        ));
        return portal_account_page(&app, session, notice, &access).await;
    };
    let reply = portal_call(
        &app,
        PortalRequest::AccessSignIn {
            token: seen.token.clone(),
            purpose: ProviderPurpose::Link {
                session: session.clone(),
                csrf: form.csrf,
            },
            from: address.to_string(),
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::IdentityLinked { already, .. }) => see_other(
            match already {
                true => "/account?done=already_linked",
                false => "/account?done=linked",
            },
            &[],
        ),
        Ok(PortalResponse::ProviderRefused { message } | PortalResponse::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            portal_account_page(&app, session, notice, &access).await
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to a portal Cloudflare Access link with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The page that sets the VPN password of a user who signed in through a
/// provider: the setup link's password page, without the link.
pub(super) async fn vpn_password_page(State(app): State<App>, headers: HeaderMap) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    vpn_password_view(&app, session, None).await
}

/// The VPN password page for `session`, with `error` above its form; the
/// Connect page for a session that does not set one here.
async fn vpn_password_view(app: &App, session: String, error: Option<String>) -> Response {
    match portal_call(app, PortalRequest::Home { session }).await {
        Ok(PortalResponse::Home {
            scope: PortalScope::Full,
            user,
            csrf,
            vpn_password: true,
            ..
        }) => portal_setup_view(app, SetupStep::VpnPassword { user, csrf }, error),
        Ok(PortalResponse::Home { .. }) => see_other("/connect", &[]),
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to the VPN password page with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Sets the VPN password of a user who signed in through a provider, who
/// needs no current password for it.
pub(super) async fn vpn_password(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<SetupPasswordForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    if form.new != form.repeat {
        let different = "The two passwords are different.".to_owned();
        return vpn_password_view(&app, session, Some(different)).await;
    }
    let reply = portal_call(
        &app,
        PortalRequest::ChangePassword {
            session: session.clone(),
            csrf: form.csrf,
            current: String::new(),
            new: form.new,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::Done) => see_other("/connect?done=vpn_password", &[]),
        Ok(PortalResponse::Invalid { message }) => {
            vpn_password_view(&app, session, Some(sentence(&message))).await
        }
        Ok(PortalResponse::Locked { retry_after }) => portal_locked_out(&app, retry_after).await,
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to a VPN password with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}
