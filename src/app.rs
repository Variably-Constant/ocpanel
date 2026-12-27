//! The panel's pages and the browser rules around them. Every request must
//! name the panel's own host; every form must come from the panel's own
//! pages; every response includes the security headers; and the session lives
//! in a __Host- cookie that only the helper can turn into an admin.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use askama::Template;
use axum::extract::{DefaultBodyLimit, Form, Path, Query, Request, State};
use axum::http::header::{self, HeaderMap, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Extension, Router};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::alerts::{self, Last, Security, Topic};
use crate::assets::Assets;
use crate::attention::{Concern, EXPIRY_WARNING_DAYS, KeyPart, NameDifference};
use crate::audit::{Outcome, Record};
use crate::blocklist::AutoBlock;
use crate::client::Helper;
use crate::clientcerts::{Cipher, Method as KeyOrigin};
use crate::events::{Acted, Class, Logged, NOT_REFUSED, Shown, What, times_words};
use crate::extras::{self, Kind as ExtraKind};
use crate::host_nat::OtherFirewall;
use crate::kit::{Authenticator, Kit};
use crate::location::{self, Kind as AccountKind};
use crate::occtl::{Ban, BanPoints, Session as VpnSession, Status};
use crate::overrides::{self, Form as OverridesForm, Overrides, Owner, Section};
use crate::pki::{Graded, Standing};
use crate::portal::PortalScope;
use crate::protocol::{
    AdminChange, AdminSummary, AlertsView, BulkChange, CaMove, CertificateEntry, ChannelView,
    ClientCertificate, CountryView, DeviceView, IssueHow, KeyExchange, KeyFileOffer, LimitForm,
    LimitView, Located, LocationView, MailEntry, PasskeyView, Place, PortalRequest, PortalResponse,
    Request as Call, Response as Reply, SettingsEffect, SitesView, Slot, UsageView, UserChange,
};
use crate::server::Peer;
use crate::server_settings::{Kind, SPECS, Setting, Source as ServerSource, Spec, section_slug};
use crate::serverconf::BanPolicy;
use crate::session_lists;
use crate::sessions::Scope;
use crate::store::{self, Role};
use crate::{clock, crowdsec, icons, passkey, qr, units};

mod access_gate;
mod alert_channels;
mod api;
mod api_tokens_page;
mod app_forms;
mod app_headers;
mod app_images;
mod app_open;
mod apps_proxy;
mod attacks_page;
pub mod backchannel;
mod backups_page;
mod confirm_page;
mod device_check_page;
mod device_step;
mod dynamic_dns_page;
mod events_page;
mod failover_page;
mod file_downloads;
mod file_host;
mod file_host_sftp;
mod file_host_smb;
mod files_page;
mod firewall_page;
mod form_fields;
mod gateway_values;
mod identity_pages;
mod intrusions_page;
mod log_streaming;
mod metrics_page;
mod notifications_page;
mod oidc_endpoints;
mod portal_identity_pages;
mod portal_socket;
mod rdp_gateway;
mod scim_directories;
mod scim_endpoint;
mod server_blocks_page;
mod server_rules_page;
mod server_users_page;
mod servers_page;
mod speed_card;
mod ssh_key_files;
mod ssh_sign_in;
mod ssh_terminal;
#[cfg(test)]
mod testing;
mod tunnels_page;
mod vnc_viewer;
mod web_apps_page;
mod whole_dates;

/// The cookie that contains a session token.
pub const SESSION_COOKIE: &str = "__Host-ocpanel";

/// The cookie that contains a sign-in waiting for its second factor.
pub const PENDING_COOKIE: &str = "__Host-ocpanel-pending";

/// The cookie that makes a browser a known one for the admins who signed in
/// with it, which the attack protection lets sign in from anywhere.
pub const BROWSER_COOKIE: &str = "__Host-ocpanel-browser";

/// The cookie that contains a VPN user portal session token.
pub const PORTAL_COOKIE: &str = "__Host-ocportal";

/// What [`BROWSER_COOKIE`] is at the panel, at the portal.
pub const PORTAL_BROWSER_COOKIE: &str = "__Host-ocportal-browser";

/// The cookie that contains a VPN user's sign-in on the web apps' port, where
/// a browser sends no portal session.
const APP_COOKIE: &str = "__Host-ocapp";

/// The cookie that contains a portal sign-in waiting for its code.
pub const PORTAL_PENDING_COOKIE: &str = "__Host-ocportal-pending";

/// The cookie that contains a portal passkey sign-in's prompt, waiting for
/// the browser's response.
pub const PORTAL_PASSKEY_COOKIE: &str = "__Host-ocportal-passkey";

/// The largest form body accepted, in bytes.
const MAX_FORM: usize = 16 * 1024;

/// The largest body an app's dialog posts: an icon and a preview image at
/// their largest, and as much again as any other form.
const MAX_APP_FORM: usize =
    crate::applook::Role::Icon.max_bytes() + crate::applook::Role::Preview.max_bytes() + MAX_FORM;

const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
     img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; \
     frame-ancestors 'none'; base-uri 'none'";

const PERMISSIONS_POLICY: &str =
    "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=()";

/// What every page needs to know.
#[derive(Clone)]
pub struct App {
    pub helper: Helper,
    /// A second connection to the helper, for making a backup and checking a
    /// restore, so other requests never wait behind them.
    pub bulk: Helper,
    /// The host in URL authority form, without a port: the name pages show
    /// and refusals point to.
    pub host: String,
    /// Other names requests may use, in the same form.
    pub other_hosts: Vec<String>,
    /// The site's own origin behind a proxy, when its public address is set:
    /// a form from there is the site's own, whatever Host the proxy sends.
    pub public_origin: Option<String>,
    /// What refusals call the site: "panel" or "portal".
    pub site: &'static str,
    /// "https", or "http" for the development server.
    pub scheme: &'static str,
    pub assets: Arc<Assets>,
    pub ocserv_version: String,
    /// The image's own version, which the sidebar names beside ocserv's and
    /// ocpanel's.
    pub image_version: String,
    /// CONFIG_DIR, as the pages name it.
    pub config_dir: String,
    /// The container's host name, which the dashboard names the server by.
    pub instance: String,
    pub min_password_length: usize,
    /// Whether the user portal's pages offer passkeys, which needs the portal
    /// at a host name; false for the panel's pages.
    pub portal_passkeys: bool,
    /// The user portal's origin, `https://<host>[:<port>]`, which the web
    /// apps' port sends a browser back to; none while the portal is off.
    pub portal_origin: Option<String>,
    /// Every origin a browser can have the portal's pages from, which the web
    /// apps' port takes a sign-in from; none on the panel's own site.
    pub portal_origins: Vec<String>,
    /// The origin the web apps without a host name of their own share, under
    /// which the portal links each; none while the portal is off.
    pub apps_origin: Option<String>,
    /// The Cloudflare Access application in front of this site, if there is
    /// one. The helper then checks each request's token.
    pub access: Option<crate::protocol::AccessPlace>,
    /// The sessions and polled views the helper publishes, mapped read-only,
    /// which the panel's polls read without calling the helper; none where the
    /// helper publishes none, or on a site with no polls.
    pub views: Option<Arc<crate::views::Reader>>,
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_page).post(login))
        .route("/login/access", post(login_access))
        .route("/signin/provider/{id}", get(identity_pages::begin))
        .route(crate::service::CALLBACK_PATH, get(identity_pages::callback))
        .route("/signin/linked", get(identity_pages::linked))
        .route(
            crate::service::INVITATION_PATH,
            get(identity_pages::invitation_page).post(identity_pages::invitation_begin),
        )
        .route(
            "/signin/invitation/access",
            post(identity_pages::invitation_access),
        )
        .route(
            "/signin/invitation/directory",
            post(identity_pages::invitation_directory),
        )
        .route(
            "/second-factor",
            get(second_factor_page).post(second_factor),
        )
        .route("/second-factor/passkey/start", post(passkey_sign_in_begin))
        .route("/second-factor/passkey", post(passkey_sign_in))
        .route("/password", get(password_page).post(change_password))
        .route("/enroll", get(enroll_page).post(confirm_enrollment))
        .route("/enroll/start", post(start_enrollment))
        .route("/sessions", get(sessions_page))
        .route("/sessions/end", post(end_vpn_session))
        .route("/users", get(users_page))
        .route("/users/change", post(change_vpn_user))
        .route("/users/bulk", post(change_vpn_users))
        .route("/bans", get(bans_page))
        .route("/bans/unban", post(unban))
        .route("/bans/block", post(block))
        .route("/bans/unblock", post(unblock))
        .route("/bans/keep", post(keep_block))
        .route(attacks_page::PAGE, get(attacks_page::show))
        .route("/bans/attacks/lockdown", post(attacks_page::lock_down))
        .route(
            "/bans/attacks/lockdown/end",
            post(attacks_page::end_lockdown),
        )
        .route("/bans/attacks/lift", post(attacks_page::lift))
        .route("/bans/attacks/forget", post(attacks_page::forget))
        .route(
            "/bans/countries",
            get(bans_countries_page).post(set_countries),
        )
        .route(
            "/bans/locations",
            get(bans_locations_page).post(set_locations),
        )
        .route("/users/allow-place", post(allow_place))
        .route("/users/refusals/clear", post(clear_refusals))
        .route(
            "/users/identities/unlink",
            post(identity_pages::unlink_vpn_user),
        )
        .route(
            "/users/invitation",
            post(identity_pages::make_vpn_invitation),
        )
        .route("/vacation", post(set_vacation))
        .route("/bans/maxmind", post(set_maxmind_key))
        .route("/bans/maxmind/remove", post(remove_maxmind_key))
        .route("/bans/crowdsec", get(bans_crowdsec_page).post(set_crowdsec))
        .route("/bans/crowdsec/remove", post(remove_crowdsec))
        .route("/sites", get(sites_page))
        .route("/sites/egress", post(set_site_egress))
        .route("/sites/tunnels/{id}", get(tunnels_page::page))
        .route(
            "/sites/tunnels/add",
            post(tunnels_page::add).layer(DefaultBodyLimit::max(tunnels_page::MAX_TUNNEL_FORM)),
        )
        .route(
            "/sites/tunnels/change",
            post(tunnels_page::change).layer(DefaultBodyLimit::max(tunnels_page::MAX_TUNNEL_FORM)),
        )
        .route("/sites/tunnels/switch", post(tunnels_page::switch))
        .route("/sites/tunnels/keys", post(tunnels_page::new_keys))
        .route("/sites/tunnels/remove", post(tunnels_page::remove))
        .route("/firewall", get(firewall_page::page))
        .route("/firewall/domain", get(firewall_page::domain))
        .route("/firewall/rules/add", post(firewall_page::add_rule))
        .route("/firewall/rules/update", post(firewall_page::update_rule))
        .route("/firewall/rules/change", post(firewall_page::change_rule))
        .route("/firewall/objects/put", post(firewall_page::put_object))
        .route(
            "/firewall/objects/remove",
            post(firewall_page::remove_object),
        )
        .route("/firewall/scan/start", post(firewall_page::start_scan))
        .route("/firewall/scan/stop", post(firewall_page::stop_scan))
        .route(
            "/firewall/scan/settings",
            post(firewall_page::save_scan_settings),
        )
        .route("/firewall/scan/add", post(firewall_page::add_found))
        .route("/firewall/apply", post(firewall_page::apply))
        .route("/firewall/discard", post(firewall_page::discard))
        .route("/events", get(events_page::events_page))
        .route("/events/mute", post(intrusions_page::mute))
        .route("/api/events", get(events_page::new_events))
        .route("/api/search", get(search_json))
        .route("/api/notifications", get(notifications_page::json))
        .route("/notifications", get(notifications_page::unread))
        .route("/notifications/all", get(notifications_page::all))
        .route("/notifications/archived", get(notifications_page::archived))
        .route("/notifications/seen", post(notifications_page::see))
        .route("/notifications/archive", post(notifications_page::archive))
        .route("/alerts", get(alerts_page))
        .route("/alerts/topics", post(set_alert_topics))
        .route("/alerts/channels", post(alert_channels::add_channel))
        .route("/alerts/channels/events", post(alert_channels::set_events))
        .route("/alerts/channels/test", post(test_alert_channel))
        .route("/alerts/channels/remove", post(remove_alert_channel))
        .route("/alerts/mail", post(set_mail_server))
        .route("/alerts/mail/remove", post(remove_mail_server))
        .route("/audit", get(audit_page))
        .route("/audit.csv", get(audit_csv))
        .route(
            "/settings",
            get(server_settings_page).post(save_server_settings),
        )
        .route("/settings/{tab}", get(server_settings_tab))
        .route("/settings/metrics/tokens", post(metrics_page::add_token))
        .route(
            "/settings/metrics/tokens/revoke",
            post(metrics_page::revoke_token),
        )
        .route(
            "/settings/metrics/grafana/{name}",
            get(metrics_page::dashboard),
        )
        .route("/settings/backups/download", post(backups_page::download))
        .route(
            "/settings/backups/restore",
            post(backups_page::restore).layer(DefaultBodyLimit::disable()),
        )
        .route("/settings/backups/cancel", post(backups_page::cancel))
        .route("/settings/restart", post(restart_ocserv))
        .route(
            "/settings/intrusion-detection/unmute",
            post(intrusions_page::unmute),
        )
        .route(
            "/settings/device-check/check",
            post(device_check_page::check_now),
        )
        .route(
            "/settings/device-check/ca",
            post(device_check_page::set_ca)
                .layer(DefaultBodyLimit::max(device_check_page::MAX_CA_FORM)),
        )
        .route(
            "/settings/device-check/ca/remove",
            post(device_check_page::remove_ca),
        )
        .route("/metrics", get(metrics_page::scrape))
        .route("/certificates", get(certificates_page))
        .route("/certificates/issue", post(issue_certificate))
        .route("/certificates/renew", post(renew_certificate))
        .route("/certificates/revoke", post(revoke_certificate))
        .route("/certificates/ca/replace", post(replace_client_ca))
        .route("/certificates/ca/retire", post(retire_client_ca))
        .route("/certificates/ca/links", post(email_key_file_links))
        .route("/certificates/failover/replace", post(replace_failover_ca))
        .route("/certificates/server/prepare", post(prepare_server_key))
        .route("/certificates/image-ca/replace", post(replace_image_ca))
        .route("/certificates/image-ca/retire", post(retire_image_ca))
        .route("/certificates/panel/new-key", post(new_panel_key))
        .route("/certificates/server/switch", post(switch_server_key))
        .route("/account", get(account_page))
        .route("/account/sessions/end", post(end_other_sessions))
        .route("/account/passkeys/start", post(add_passkey_begin))
        .route("/account/passkeys", post(add_passkey_finish))
        .route("/account/passkeys/remove", post(remove_passkey))
        .route("/account/identities/link", post(identity_pages::link_begin))
        .route(
            "/account/identities/access",
            post(identity_pages::link_access),
        )
        .route(
            "/account/identities/unlink",
            post(identity_pages::unlink_own),
        )
        .route(
            "/account/identities/directory",
            post(identity_pages::link_directory),
        )
        .route("/admins", get(admins_page))
        .route("/admins/change", post(change_admin))
        .route(
            "/admins/identities/unlink",
            post(identity_pages::unlink_other),
        )
        .route("/admins/invitation", post(identity_pages::make_invitation))
        .route(identity_pages::PAGE, get(identity_pages::page))
        .route("/identity-providers/save", post(identity_pages::save))
        .route("/identity-providers/remove", post(identity_pages::remove))
        .route("/identity-providers/test", post(identity_pages::test))
        .route(
            "/identity-providers/ldap/save",
            post(identity_pages::save_directory),
        )
        .route(
            "/identity-providers/ldap/remove",
            post(identity_pages::remove_directory),
        )
        .route(
            "/identity-providers/ldap/test",
            post(identity_pages::test_directory),
        )
        .route(
            "/identity-providers/password-form",
            post(identity_pages::set_password_form),
        )
        .route(
            "/identity-providers/portal-password-form",
            post(identity_pages::set_portal_password_form),
        )
        .route(
            "/identity-providers/directories/add",
            post(scim_directories::add),
        )
        .route(log_streaming::PAGE, get(log_streaming::page))
        .route("/log-streaming/add", post(log_streaming::add))
        .route("/log-streaming/change", post(log_streaming::change))
        .route("/log-streaming/remove", post(log_streaming::remove))
        .route("/log-streaming/test", post(log_streaming::test))
        .route(servers_page::PAGE, get(servers_page::page))
        .route("/servers/add", post(servers_page::add))
        .route("/servers/change", post(servers_page::change))
        .route("/servers/remove", post(servers_page::remove))
        .route("/servers/check", post(servers_page::check))
        .route("/servers/groups/add", post(servers_page::add_group))
        .route("/servers/groups/change", post(servers_page::change_group))
        .route("/servers/groups/remove", post(servers_page::remove_group))
        .route(servers_page::SESSIONS, get(servers_page::sessions))
        .route("/servers/end-session", post(servers_page::end_session))
        .route(server_users_page::PAGE, get(server_users_page::page))
        .route("/servers/users/{name}", get(server_users_page::user))
        .route("/servers/add-user", post(server_users_page::add))
        .route("/servers/change-user", post(server_users_page::change))
        .route(server_rules_page::PAGE, get(server_rules_page::page))
        .route("/servers/add-rule", post(server_rules_page::add))
        .route("/servers/change-rule", post(server_rules_page::change))
        .route("/servers/copy-rule", post(server_rules_page::copy))
        .route(server_blocks_page::PAGE, get(server_blocks_page::page))
        .route("/servers/block", post(server_blocks_page::block))
        .route("/servers/unblock", post(server_blocks_page::unblock))
        .route(
            "/identity-providers/directories/token",
            post(scim_directories::renew),
        )
        .route(
            "/identity-providers/directories/pull",
            post(scim_directories::add_pull),
        )
        .route(
            "/identity-providers/directories/pull-now",
            post(scim_directories::pull_now),
        )
        .route(
            "/identity-providers/directories/remove",
            post(scim_directories::remove),
        )
        .route(
            "/identity-providers/directories/save",
            post(scim_directories::save),
        )
        .route(
            "/identity-providers/directories/decide",
            post(scim_directories::decide),
        )
        .route(
            "/identity-providers/directories/allow",
            post(scim_directories::allow),
        )
        .route("/groups", get(groups_page).post(create_group))
        .route(
            "/web-apps",
            get(web_apps_page::page)
                .post(web_apps_page::save)
                .layer(DefaultBodyLimit::max(MAX_APP_FORM)),
        )
        .route("/web-apps/remove", post(web_apps_page::remove))
        .route("/web-apps/fix", post(web_apps_page::fix))
        .route("/web-apps/view", post(web_apps_page::set_view))
        .route("/web-apps/images/{file}", get(web_apps_page::image))
        .route(
            "/web-apps/ssh",
            post(web_apps_page::save_ssh).layer(DefaultBodyLimit::max(MAX_APP_FORM)),
        )
        .route("/web-apps/ssh/remove", post(web_apps_page::remove_ssh))
        .route(
            "/web-apps/vnc",
            post(web_apps_page::save_vnc).layer(DefaultBodyLimit::max(MAX_APP_FORM)),
        )
        .route("/web-apps/vnc/remove", post(web_apps_page::remove_vnc))
        .route(
            "/web-apps/rdp",
            post(web_apps_page::save_rdp).layer(DefaultBodyLimit::max(MAX_APP_FORM)),
        )
        .route("/web-apps/rdp/remove", post(web_apps_page::remove_rdp))
        .route(
            "/web-apps/files",
            post(web_apps_page::save_files).layer(DefaultBodyLimit::max(MAX_APP_FORM)),
        )
        .route("/web-apps/files/remove", post(web_apps_page::remove_files))
        .route("/web-apps/sso", post(web_apps_page::save_sso))
        .route("/web-apps/sso/secret", post(web_apps_page::new_sso_secret))
        .route("/web-apps/sso/remove", post(web_apps_page::remove_sso))
        .route("/web-apps/sso/key", post(web_apps_page::replace_sso_key))
        .route(
            "/groups/{name}",
            get(group_settings_page).post(save_group_settings),
        )
        .route("/groups/{name}/{tab}", get(group_settings_tab))
        .route("/groups/{name}/sign-in", post(set_sign_in_group))
        .route("/groups/{name}/limit", post(save_group_limit))
        .route("/groups/{name}/device", post(device_check_page::set_need))
        .route("/failover", get(failover_page::page))
        .route("/failover/token", post(failover_page::make_token))
        .route("/failover/token/cancel", post(failover_page::cancel_token))
        .route("/failover/promote", post(failover_page::promote))
        .route(
            "/failover/members/remove",
            post(failover_page::remove_member),
        )
        .route(
            "/users/{name}/settings",
            get(user_settings_page).post(save_user_settings),
        )
        .route("/users/{name}/settings/{tab}", get(user_settings_tab))
        .route("/users/{name}/limit", post(save_user_limit))
        .route("/users/{name}/devices/forget", post(forget_device))
        .route("/users/{name}/passkeys/remove", post(remove_user_passkey))
        .route("/users/{name}/email", post(save_user_email))
        .route("/users/{name}/email/remove", post(remove_user_email))
        .route("/users/kit/email", post(email_kit))
        .route("/api/history", get(history_json))
        .route(api_tokens_page::PAGE, get(api_tokens_page::page))
        .route("/api/tokens", post(api_tokens_page::make_service))
        .route("/api/tokens/remove", post(api_tokens_page::remove_service))
        .route("/account/api-tokens", post(api_tokens_page::make_personal))
        .route(
            "/account/api-tokens/remove",
            post(api_tokens_page::remove_personal),
        )
        .route(crate::restapi::BASE, any(api::handle))
        .route("/api/v1/{*rest}", any(api::handle))
        .route("/logout", post(logout))
        .route("/assets/{name}", get(asset))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_FORM))
        .layer(middleware::from_fn_with_state(app.clone(), known_browser))
        .layer(middleware::from_fn_with_state(
            app.clone(),
            access_gate::gate,
        ))
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

/// The VPN user portal, on its own port, under the same browser rules as
/// the panel.
pub fn portal_router(app: App) -> Router {
    Router::new()
        .route("/", get(portal_home))
        .route("/connect", get(portal_connect))
        .route("/connect/profile", get(portal_anyconnect_profile))
        .route("/app-images/{file}", get(portal_app_image))
        .route("/apps-view", post(portal_apps_view))
        .route("/apps-pin", post(portal_pin_app))
        .route("/login", get(portal_login_page).post(portal_login))
        .route("/login/access", post(portal_login_access))
        .route("/login/passkey/start", post(portal_passkey_begin))
        .route("/login/passkey", post(portal_passkey_sign_in))
        .route("/signin/provider/{id}", get(portal_identity_pages::begin))
        .route(
            crate::service::CALLBACK_PATH,
            get(portal_identity_pages::callback),
        )
        .route("/signin/done", get(portal_identity_pages::done))
        .route("/signin/linked", get(portal_identity_pages::linked))
        .route(
            crate::service::INVITATION_PATH,
            get(portal_identity_pages::invitation_page)
                .post(portal_identity_pages::invitation_begin),
        )
        .route(
            "/signin/invitation/access",
            post(portal_identity_pages::invitation_access),
        )
        .route(
            "/signin/invitation/directory",
            post(portal_identity_pages::invitation_directory),
        )
        .route(
            "/vpn-password",
            get(portal_identity_pages::vpn_password_page).post(portal_identity_pages::vpn_password),
        )
        .route("/code", get(portal_code_page).post(portal_code))
        .route(
            confirm_page::PATH,
            get(confirm_page::page).post(confirm_page::code),
        )
        .route("/confirm/passkey/start", post(confirm_page::passkey_begin))
        .route("/confirm/passkey", post(confirm_page::passkey_finish))
        .route(
            device_step::PATH,
            get(device_step::returned).post(device_step::begin),
        )
        .route(device_step::CONTINUE_PATH, get(device_step::go_on))
        .route("/key", post(portal_key_begin))
        .route("/key/confirm", post(portal_key_confirm))
        .route("/certificate", post(portal_new_key_file))
        .route("/account", get(portal_account))
        .route("/account/password", post(portal_change_password))
        .route("/account/sessions/end", post(portal_end_session))
        .route("/account/passkeys/start", post(portal_passkey_add_begin))
        .route("/account/passkeys", post(portal_passkey_add))
        .route("/account/passkeys/remove", post(portal_passkey_remove))
        .route(
            "/account/identities/link",
            post(portal_identity_pages::link_begin),
        )
        .route(
            "/account/identities/access",
            post(portal_identity_pages::link_access),
        )
        .route(
            "/account/identities/unlink",
            post(portal_identity_pages::unlink),
        )
        .route(
            "/account/identities/directory",
            post(portal_identity_pages::link_directory),
        )
        .route("/logout", post(portal_logout))
        .route("/setup/{token}", get(portal_setup_page))
        .route("/setup", post(portal_setup_begin))
        .route("/setup/password", post(portal_setup_password))
        .route("/ssh/{name}/", get(ssh_terminal::page))
        .route("/ssh/{name}/socket", get(ssh_terminal::socket))
        .route("/files/{name}/", get(files_page::page))
        .route("/files/{name}/socket", get(files_page::socket))
        .route(
            "/files/{name}/{how}/{key}/{item}/{file}",
            get(file_downloads::content),
        )
        .route("/vnc/{name}/", get(vnc_viewer::page))
        .route("/vnc/{name}/socket", get(vnc_viewer::socket))
        .route("/rdp/{name}/", get(rdp_gateway::page))
        .route("/rdp/{name}/socket", get(rdp_gateway::socket))
        .route("/rdp/{name}/trust", post(rdp_gateway::trust))
        .route("/rdp/{name}/active", post(rdp_gateway::active))
        .route(app_open::RESUME_PATH, get(app_open::resume))
        .route("/open/{name}", get(app_open::begin))
        .route("/open/{name}/continue", get(app_open::go_on))
        .route(
            crate::oidcprovider::DISCOVERY_PATH,
            get(oidc_endpoints::discovery),
        )
        .route(crate::oidcprovider::JWKS_PATH, get(oidc_endpoints::jwks))
        .route(
            crate::oidcprovider::AUTHORIZE_PATH,
            get(oidc_endpoints::authorize_get).post(oidc_endpoints::authorize_post),
        )
        .route(oidc_endpoints::RESUME_PATH, get(oidc_endpoints::resume))
        .route(crate::oidcprovider::TOKEN_PATH, post(oidc_endpoints::token))
        .route(
            crate::oidcprovider::USERINFO_PATH,
            get(oidc_endpoints::userinfo_get).post(oidc_endpoints::userinfo_post),
        )
        .route(
            crate::oidcprovider::LOGOUT_PATH,
            get(oidc_endpoints::logout_get).post(oidc_endpoints::logout_post),
        )
        .route(
            oidc_endpoints::LOGOUT_CONTINUE_PATH,
            get(oidc_endpoints::logout_continue_get).post(oidc_endpoints::logout_continue_post),
        )
        .route("/assets/{*name}", get(asset))
        .route(
            scim_endpoint::BASE,
            axum::routing::any(scim_endpoint::handle),
        )
        .route(
            "/scim/v2/{*rest}",
            axum::routing::any(scim_endpoint::handle),
        )
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_FORM))
        .layer(middleware::from_fn_with_state(
            app.clone(),
            known_portal_browser,
        ))
        .layer(middleware::from_fn_with_state(
            app.clone(),
            access_gate::gate,
        ))
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

/// The portal's one page for requests in plain HTTP from inside the VPN,
/// which finds out which device a user's browser runs on. Its links name the
/// server's own address in the tunnel, and the code in each names the
/// portal session it is for.
pub fn inside_router(app: App) -> Router {
    Router::new()
        .route(
            &format!("{}{{code}}", crate::devicecheck::STEP_PATH),
            get(device_step::inside),
        )
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(app.clone(), inside_guard))
        .with_state(app)
}

/// Refuses a request to that page that names neither an IP address nor the
/// portal's own host, so that another site whose name leads to the server's
/// address reads nothing here.
async fn inside_guard(State(app): State<App>, request: Request, next: Next) -> Response {
    let mut response = match named_host(request.headers()) {
        Ok(host) if names_address(host) || replies_at(&app, host) => next.run(request).await,
        Ok(_other) => plain(
            StatusCode::MISDIRECTED_REQUEST,
            "This page replies only at the server's address inside the VPN.",
        ),
        Err(refused) => *refused,
    };
    secure(response.headers_mut(), false);
    keep_page_policies(&mut response);
    response
}

/// The web apps, on a port of their own, so that no app's pages share an
/// origin with the portal's. The routes are those of the address the apps
/// share, each at /apps/<name>/; a request for an app at its own host name goes
/// from [`apps_guard`] to the proxy. Bodies pass through to the apps under
/// the proxy's own limit.
pub fn apps_router(app: App) -> Router {
    Router::new()
        .route("/", get(apps_proxy::home))
        .route("/apps/{name}", get(apps_proxy::slash))
        .route("/apps/{name}/", any(apps_proxy::serve))
        .route("/apps/{name}/{*rest}", any(apps_proxy::serve))
        .route("/__ocpanel/{*rest}", any(app_open::shared_page))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(
            app.clone(),
            access_gate::gate,
        ))
        .layer(middleware::from_fn_with_state(app.clone(), apps_guard))
        .with_state(app)
}

/// The plain metrics port: the metrics alone, to the networks
/// METRICS_NETWORKS lists, which the listener checks before it reads a byte.
pub fn metrics_router(app: App) -> Router {
    Router::new()
        .route("/metrics", get(metrics_page::plain_scrape))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_FORM))
        .layer(middleware::from_fn_with_state(app.clone(), metrics_guard))
        .with_state(app)
}

/// Refuses a scrape of the plain metrics port that names a host other than
/// the panel's or an address. A browser that another site's name, rebound
/// to this server, points here names that site, so a page cannot read the
/// metrics through a visitor inside the listed networks.
async fn metrics_guard(State(app): State<App>, request: Request, next: Next) -> Response {
    let mut response = match header_text(request.headers(), &header::HOST) {
        Ok(Some(host)) if host_matches(host, &app.host) || names_address(host) => {
            next.run(request).await
        }
        Ok(Some(_) | None) => plain(
            StatusCode::MISDIRECTED_REQUEST,
            &format!(
                "The metrics port replies only at {} or an IP address.",
                app.host
            ),
        ),
        Err(error) => bad_request(&error),
    };
    secure(response.headers_mut(), false);
    response
}

/// Whether a Host header names an IP address, with or without a port.
fn names_address(host: &str) -> bool {
    host.parse::<std::net::SocketAddr>().is_ok()
        || host.parse::<std::net::Ipv4Addr>().is_ok()
        || host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .is_some_and(|inside| inside.parse::<std::net::Ipv6Addr>().is_ok())
}

/// The links every page's head includes.
struct PageLinks {
    css: String,
    js: String,
    logo: String,
}

impl App {
    /// Whether the panel runs on a plain host, outside the image, where the
    /// image's version is empty.
    fn on_host(&self) -> bool {
        self.image_version.is_empty()
    }

    fn links(&self) -> PageLinks {
        PageLinks {
            css: self.assets.url("app.css"),
            js: self.assets.url("app.js"),
            logo: self.assets.url("logo.svg"),
        }
    }
}

/// The HTTPS origin of a site at `host`, in URL authority form, and `port`,
/// which leaves out HTTPS's own port as browsers do.
pub fn https_origin(host: &str, port: u16) -> String {
    match port {
        443 => format!("https://{host}"),
        port => format!("https://{host}:{port}"),
    }
}

/// The names and passwords a public demo's sign-in pages show, the admin's
/// and a VPN user's. Only `ocpanel demo-server` sets them, before it serves.
pub static DEMO_SIGN_IN: OnceLock<DemoSignIn> = OnceLock::new();

pub struct DemoSignIn {
    pub admin: (&'static str, &'static str),
    pub vpn_user: (&'static str, &'static str),
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    title: &'static str,
    page: PageLinks,
    host: String,
    error: Option<String>,
    /// What a step that led here did, as a sentence.
    done: Option<&'static str>,
    name: String,
    warning: &'static str,
    /// A public demo's admin name and password.
    demo: Option<(&'static str, &'static str)>,
    /// The identity providers whose buttons the page shows.
    providers: Vec<crate::protocol::ProviderButton>,
    /// The LDAP directories the password form can check a password at.
    directories: Vec<crate::protocol::DirectoryButton>,
    /// The directory the form had picked; empty for the panel's password.
    directory: String,
    /// Whether only owners may use the panel's own password.
    owners_only: bool,
    /// The admin a linked Cloudflare Access identity signs in as, for the
    /// Continue button.
    access_continue: Option<String>,
    /// For a Cloudflare Access identity linked to no admin: the email it
    /// names, or an empty text.
    access_unlinked: Option<String>,
}

#[derive(Template)]
#[template(path = "second_factor.html")]
struct SecondFactorPage {
    title: &'static str,
    page: PageLinks,
    intro: &'static str,
    /// Whether the account has an authenticator app, whose code completes
    /// the sign-in.
    code: bool,
    /// Whether the account has passkeys that work at the panel's address.
    passkey: bool,
    warning: &'static str,
    passkey_icon: &'static str,
}

#[derive(Template)]
#[template(path = "password.html")]
struct PasswordPage {
    title: &'static str,
    page: PageLinks,
    heading: &'static str,
    intro: &'static str,
    error: Option<String>,
    warning: &'static str,
    csrf: String,
    min_length: usize,
    /// Whether the admin came by choice and may go back to their account.
    back: bool,
}

#[derive(Template)]
#[template(path = "enroll.html")]
struct EnrollPage {
    title: &'static str,
    page: PageLinks,
    heading: &'static str,
    intro: &'static str,
    error: Option<String>,
    warning: &'static str,
    csrf: String,
    key: Option<EnrollKey>,
    /// Whether the admin came by choice and may go back to their account.
    back: bool,
    /// Whether the page also offers a passkey as the first second factor.
    passkey: bool,
    name_chars: usize,
    passkey_icon: &'static str,
}

/// An issued authenticator key, as the enrollment page shows it.
struct EnrollKey {
    /// The key's otpauth URI as an inline SVG drawing.
    qr: String,
    /// The key in groups of four characters.
    grouped: String,
    uri: String,
}

/// One line of the dashboard's Needs attention card: the problem, and the
/// page that fixes it with that page's name.
struct Attention {
    text: String,
    /// The command that the text tells an admin to run.
    command: Option<String>,
    href: &'static str,
    link: &'static str,
}

/// `text` without its closing period, to go inside a sentence.
fn clause(text: &str) -> &str {
    text.trim_end_matches('.')
}

/// That `what` expires at `at`, or that it did, as of `now`.
fn ends_line(what: &str, at: u64, now: u64) -> String {
    match at > now {
        true => format!("{what} expires in {}.", duration_words(at - now)),
        false => format!("{what} expired {} ago.", duration_words(now - at)),
    }
}

/// How an admin has the firewall `by` let out what VPN clients send. For one
/// that ocpanel knows, the command of `allow_command` follows.
fn allow_clients(by: &OtherFirewall) -> String {
    let others = match by {
        OtherFirewall::Ufw => &[],
        OtherFirewall::Firewalld { others, .. } => others.as_slice(),
        OtherFirewall::Unknown => {
            return "Allow what comes from the interfaces vpns0, vpns1 and so on in its rules for \
                    forwarding."
                .to_owned();
        }
    };
    let named = match others {
        [] => return "To allow it, run this command as root:".to_owned(),
        [other] => format!("the network card {other}"),
        others => format!("one of the network cards {}", others.join(", ")),
    };
    format!(
        "If the clients use {named}, add it to a zone of firewalld too. To allow what they send, \
         run this command as root:"
    )
}

/// The command that has the firewall `by` let out what comes from `networks`,
/// those of the VPN; none for one that ocpanel does not know.
fn allow_command(by: &OtherFirewall, networks: &[String]) -> Option<String> {
    match by {
        OtherFirewall::Ufw => {
            let commands: Vec<String> = networks
                .iter()
                .map(|network| format!("ufw route allow from {network}"))
                .collect();
            Some(commands.join(" && "))
        }
        OtherFirewall::Firewalld { cards, .. } => Some(firewalld_commands(cards, networks)),
        OtherFirewall::Unknown => None,
    }
}

/// The commands that have firewalld let out what comes from `networks`, those
/// of the VPN. They put `cards`, the interfaces of default routes that are in
/// no zone, in the default zone, which lets traffic out through its cards.
/// When all of them are in a zone, that zone does not, and a policy lets out
/// what comes from these networks alone. Its first command fails where the
/// policy is there already, and the others add to it.
fn firewalld_commands(cards: &[String], networks: &[String]) -> String {
    if !cards.is_empty() {
        let added: String = cards
            .iter()
            .map(|card| format!("firewall-cmd --permanent --add-interface={card} && "))
            .collect();
        return format!("{added}firewall-cmd --reload");
    }
    let policy = "firewall-cmd --permanent --policy=ocpanel";
    let allowed: String = networks
        .iter()
        .map(|network| {
            let family = match network.contains(':') {
                true => "ipv6",
                false => "ipv4",
            };
            format!(
                "{policy} --add-rich-rule='rule family={family} source address={network} accept' \
                 && "
            )
        })
        .collect();
    format!(
        "firewall-cmd --permanent --new-policy=ocpanel; {policy} --add-ingress-zone=ANY && \
         {policy} --add-egress-zone=ANY && {allowed}firewall-cmd --reload"
    )
}

/// The dashboard's Needs attention line for `concern` at `now`.
fn attention_line(concern: &Concern, now: u64) -> Attention {
    let count = |n: usize, one: &str, many: &str| match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    };
    let keys = ("/certificates", "Keys and certificates");
    let attacks = (attacks_page::PAGE, "Attack protection");
    let crowdsec = ("/bans/crowdsec", "CrowdSec");
    let failover = ("/failover", "Failover");
    let users = ("/users", "VPN users");
    let dynamic_dns = ("/settings/dynamic-dns", "Dynamic DNS");
    let servers = (servers_page::PAGE, "Servers");
    let sites = ("/sites", "Sites");
    let tunnel_settings = ("/settings/tunnel-and-firewall", "Tunnel and firewall");
    let (text, (href, link)) = match concern {
        Concern::OcservReplaced => (
            "An update replaced ocserv. No VPN client can connect until ocserv restarts."
                .to_owned(),
            ("/settings", "Settings"),
        ),
        Concern::FipsCannotRun { problem } => (
            format!(
                "FIPS mode is on, but ocserv cannot run in it: {}.",
                clause(problem)
            ),
            ("/settings", "Settings"),
        ),
        Concern::NatFailed { why } => (
            format!(
                "VPN clients cannot use other networks through this server: {}.",
                clause(why)
            ),
            tunnel_settings,
        ),
        Concern::ClientsStopped { since, by, .. } => (
            format!(
                "{} on this server has stopped everything that VPN clients sent to other \
                 networks for {}. {}",
                match by {
                    OtherFirewall::Ufw => "The firewall ufw",
                    OtherFirewall::Firewalld { .. } => "The firewall firewalld",
                    OtherFirewall::Unknown => "Another firewall",
                },
                span(now.saturating_sub(*since)),
                allow_clients(by)
            ),
            tunnel_settings,
        ),
        Concern::LockedDown { until } => (
            format!(
                "The server is locked down {}. A password signs in only from networks and \
                 browsers its account used before.",
                match until {
                    Some(until) => format!("for {} more", span(until.saturating_sub(now))),
                    None => "until an admin ends that".to_owned(),
                }
            ),
            attacks,
        ),
        Concern::LockdownNotLoaded { why } => (
            format!(
                "The firewall lets everyone connect to the VPN during the lockdown: {}.",
                clause(why)
            ),
            attacks,
        ),
        Concern::UnderAttack { since } => (
            format!(
                "The server has been under attack for {}: many sign-ins fail.",
                span(now.saturating_sub(*since))
            ),
            attacks,
        ),
        Concern::PasswordsGuessed { accounts } => (
            match accounts {
                1 => "The password of 1 account was probably guessed and has to be changed."
                    .to_owned(),
                accounts => format!(
                    "The passwords of {accounts} accounts were probably guessed and have to be \
                     changed."
                ),
            },
            attacks,
        ),
        Concern::OneAddress { address, hours } => (
            format!(
                "Every VPN client of the last {} came from {address}, an address in this \
                 server's own network. Bans, country rules, location checks and attack \
                 protection cannot tell the clients apart.",
                match hours {
                    1 => "hour".to_owned(),
                    hours => format!("{hours} hours"),
                }
            ),
            ("/events", "Live events"),
        ),
        Concern::Expiring { slot, not_after } => {
            let what = capitalized(slot_phrase(*slot));
            (ends_line(&what, *not_after, now), keys)
        }
        Concern::CrowdsecNoFirewall => (
            "CrowdSec needs the container's firewall, which this server does not run.".to_owned(),
            crowdsec,
        ),
        Concern::CrowdsecCannotRun { problem } => (
            format!("CrowdSec cannot run: {}.", clause(problem)),
            crowdsec,
        ),
        Concern::CrowdsecPullFailed { at, why } => (
            format!(
                "CrowdSec's pull {} ago failed: {}.",
                span(now.saturating_sub(*at)),
                clause(why)
            ),
            crowdsec,
        ),
        Concern::PrimaryRefusing { why } => (
            format!("This server accepts no changes: {}.", clause(why)),
            failover,
        ),
        Concern::Member { name, problem } => (
            format!("Failover member {name}: {}.", clause(problem)),
            failover,
        ),
        Concern::ChannelFailed { kind, label, count } => (
            format!(
                "Your {kind} channel {label} could not send {}.",
                count.words()
            ),
            ("/alerts", "Alerts"),
        ),
        Concern::RestartWaiting {
            settings,
            plain_host,
        } => (
            format!("{}.", waiting_words(*settings, *plain_host)),
            ("/settings", "Settings"),
        ),
        Concern::Keyless { users: keyless } => (
            format!(
                "{} without an authenticator key cannot sign in.",
                count(*keyless, "VPN user", "VPN users")
            ),
            users,
        ),
        Concern::Refused { sign_ins } => (
            format!(
                "{} for review.",
                count(
                    *sign_ins,
                    "sign-in refused by the location checks waits",
                    "sign-ins refused by the location checks wait"
                )
            ),
            users,
        ),
        Concern::NoSecondFactor { admins } => (
            match admins {
                1 => "1 admin has no second factor.".to_owned(),
                admins => format!("{admins} admins have no second factor."),
            },
            ("/admins", "Admins"),
        ),
        Concern::UserCertificatesExpiring { certificates } => (
            format!(
                "{} within {EXPIRY_WARNING_DAYS} days.",
                count(
                    *certificates,
                    "VPN user's certificate expires",
                    "VPN users' certificates expire"
                )
            ),
            keys,
        ),
        Concern::Keys {
            advised,
            unreadable,
        } => (keys_line(advised, unreadable), keys),
        Concern::DnsUpdateFailed {
            name: Some(name),
            why,
        } => (
            format!("Dynamic DNS could not update {name}: {}.", clause(why)),
            dynamic_dns,
        ),
        Concern::DnsUpdateFailed { name: None, why } => (
            format!("Dynamic DNS cannot run: {}.", clause(why)),
            dynamic_dns,
        ),
        Concern::VpnNameElsewhere {
            name,
            differences,
            updated,
        } => (vpn_name_line(name, differences, *updated), dynamic_dns),
        Concern::VpnNameUnresolved { name, why } => (
            format!("The VPN's name {name} does not resolve: {}.", clause(why)),
            dynamic_dns,
        ),
        Concern::DeviceCheckFailing { why } => (
            format!("The device check cannot look devices up: {}.", clause(why)),
            (
                "/settings/device-check",
                crate::server_settings::DEVICE_CHECK,
            ),
        ),
        Concern::ScimTakeoversWaiting { users: waiting } => (
            match waiting {
                1 => "A SCIM directory waits for your approval to take over the VPN user of \
                      the same name."
                    .to_owned(),
                waiting => format!(
                    "SCIM directories wait for your approval to take over {waiting} VPN users \
                     of the same names."
                ),
            },
            ("/identity-providers#directories", "Identity providers"),
        ),
        Concern::GooglePullFailed { directory, why } => (
            format!(
                "The Google Workspace pull {directory} failed: {}.",
                clause(why)
            ),
            ("/identity-providers#directories", "Identity providers"),
        ),
        Concern::LogDestinationStopped { destination, why } => (
            format!("Log streaming to {destination} stopped: {}.", clause(why)),
            (log_streaming::PAGE, "Log streaming"),
        ),
        Concern::LogDestinationFailing { destination, why } => (
            format!(
                "Log streaming to {destination} is failing: {}.",
                clause(why)
            ),
            (log_streaming::PAGE, "Log streaming"),
        ),
        Concern::LogEventsUnqueued { why } => (
            format!(
                "Events could not be queued for log streaming: {}.",
                clause(why)
            ),
            (log_streaming::PAGE, "Log streaming"),
        ),
        Concern::RuleTimesNotApplied { why } => (
            format!(
                "A firewall rule's last day or hours could not be applied: {}.",
                clause(why)
            ),
            ("/firewall", "Firewall"),
        ),
        Concern::DomainNamesFailing { why } => (
            format!(
                "The firewall is missing addresses of the domain names in its rules: {}.",
                clause(why)
            ),
            ("/firewall?tab=addresses", "Firewall"),
        ),
        Concern::SuricataStopped { at, unchecked } => (
            format!(
                "Suricata stopped {} ago. {} until it runs again.",
                span(now.saturating_sub(*at)),
                unchecked.passes()
            ),
            (
                "/settings/intrusion-detection",
                crate::server_settings::INTRUSION_DETECTION,
            ),
        ),
        Concern::SuricataUnable { why, unchecked } => (
            format!(
                "Suricata does not run. {} until it does. Reason: {why}",
                unchecked.passes()
            ),
            (
                "/settings/intrusion-detection",
                crate::server_settings::INTRUSION_DETECTION,
            ),
        ),
        Concern::ServerSilent { server, why } => (
            format!("The server {server} does not respond: {}.", clause(why)),
            servers,
        ),
        Concern::ServerTokenRefused { server, why } => (
            format!(
                "The server {server} refuses this panel's token: {}.",
                clause(why)
            ),
            servers,
        ),
        Concern::ServerStopped { server } => {
            (format!("The VPN server on {server} does not run."), servers)
        }
        Concern::ServerTokenEnds { server, at } => (
            match *at > now {
                true => format!(
                    "This panel's token for the server {server} ends in {}.",
                    duration_words(at - now)
                ),
                false => format!("This panel's token for the server {server} has ended."),
            },
            servers,
        ),
        Concern::TunnelDown { tunnel, why } => (
            match why {
                Some(why) => format!("The IPsec tunnel {tunnel} is down: {}.", clause(why)),
                None => format!("The IPsec tunnel {tunnel} is down."),
            },
            sites,
        ),
        Concern::TunnelCertificateEnds { tunnel, at } => {
            let what = format!("This server's certificate for the IPsec tunnel {tunnel}");
            (ends_line(&what, *at, now), sites)
        }
        Concern::TunnelGatewayCaEnds { tunnel, at } => {
            let what = format!("The gateway's CA certificate for the IPsec tunnel {tunnel}");
            (ends_line(&what, *at, now), sites)
        }
    };
    let command = match concern {
        Concern::ClientsStopped { by, networks, .. } => allow_command(by, networks),
        _ => None,
    };
    Attention {
        text,
        command,
        href,
        link,
    }
}

/// The dashboard's line about the VPN's name `name`, whose public records
/// in `differences` do not give this server's addresses; `updated` when
/// dynamic DNS changed them in the same check, so public DNS may still give
/// its old copy.
fn vpn_name_line(name: &str, differences: &[NameDifference], updated: bool) -> String {
    let sentences: Vec<String> = differences
        .iter()
        .map(|difference| {
            let server = &difference.server;
            let kind = match server.contains(':') {
                true => "IPv6",
                false => "IPv4",
            };
            let expires = match difference.ttl {
                Some(seconds) => format!("until its copy expires in {}", span(seconds)),
                None => "until its copy expires".to_owned(),
            };
            match (updated, difference.published.is_empty()) {
                (true, true) => format!(
                    "Dynamic DNS just pointed {name} at {server}; public DNS gives it no {kind} \
                     address {expires}."
                ),
                (true, false) => format!(
                    "Dynamic DNS just pointed {name} at {server}; public DNS gives {} {expires}.",
                    in_a_list(&difference.published)
                ),
                (false, true) => format!(
                    "The VPN's name {name} has no {kind} address in public DNS; this server's is \
                     {server}."
                ),
                (false, false) => format!(
                    "The VPN's name {name} points at {} in public DNS, not at this server's \
                     {kind} address {server}.",
                    in_a_list(&difference.published)
                ),
            }
        })
        .collect();
    sentences.join(" ")
}

/// Saved settings that wait for a restart, `count` of them, in words: for
/// ocserv's restart when it restarts from the panel, `restart`, else for
/// the next container start.
fn waiting_words(count: usize, restart: bool) -> String {
    match (count, restart) {
        (1, true) => "1 saved setting waits for ocserv's restart".to_owned(),
        (count, true) => format!("{count} saved settings wait for ocserv's restart"),
        (1, false) => "1 saved setting waits for the next container start".to_owned(),
        (count, false) => format!("{count} saved settings wait for the next container start"),
    }
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardPage {
    title: &'static str,
    page: PageLinks,
    host: String,
    instance: String,
    shell: Shell,
    stats: Vec<Stat>,
    /// What needs an admin, a line each with the page that handles it;
    /// empty when nothing does.
    attention: Vec<Attention>,
    /// The newest live events, newest first.
    events: Vec<EventRow>,
    /// Why the events show no countries, and whose data names them.
    countries_note: Option<String>,
    country_credit: &'static str,
}

/// What a certificate in `slot` is, in the dashboard's line about keys.
fn slot_phrase(slot: Slot) -> &'static str {
    match slot {
        Slot::VpnServer => "the VPN server's certificate",
        Slot::VpnServerNext => "the VPN server's new certificate",
        Slot::ImageCa => "the certificate authority",
        Slot::ImageCaNext => "the new certificate authority",
        Slot::Panel => "the admin panel's certificate",
        Slot::Portal => "the user portal's certificate",
        Slot::WebApps => "the web apps' certificates",
        Slot::ClientCa => "the VPN users' CA",
        Slot::ClientCaNext => "the VPN users' new CA",
        Slot::DeviceCa => "the devices' CA",
        Slot::FailoverCa => "the failover CA",
        Slot::FailoverMember => "this server's failover certificate",
    }
}

/// The dashboard's line about keys: what is under advisory, `advised`, as
/// the Keys and certificates page grades it, and what could not be read,
/// `unreadable`.
fn keys_line(advised: &[KeyPart], unreadable: &[KeyPart]) -> String {
    let words = |parts: &[KeyPart]| -> Vec<String> {
        parts
            .iter()
            .map(|part| match part {
                KeyPart::Certificate { slot } => slot_phrase(*slot).to_owned(),
                KeyPart::PanelExchange => "the panel's key exchange".to_owned(),
                KeyPart::ServerExchange => "the VPN server's key exchange".to_owned(),
                KeyPart::UserCertificates { count: 1 } => "1 VPN user's certificate".to_owned(),
                KeyPart::UserCertificates { count } => format!("{count} VPN users' certificates"),
            })
            .collect()
    };
    let mut sentences = Vec::new();
    if !advised.is_empty() {
        sentences.push(format!(
            "Post-quantum advisory: {}.",
            in_a_list(&words(advised))
        ));
    }
    if !unreadable.is_empty() {
        sentences.push(format!(
            "Could not be read: {}.",
            in_a_list(&words(unreadable))
        ));
    }
    sentences.join(" ")
}

/// The newest live events the dashboard shows, as the approved prototype
/// shows them; the Live events page has the rest.
const DASHBOARD_EVENTS: usize = 4;

/// One figure on the dashboard: what it is, its value, and a line about it.
struct Stat {
    label: &'static str,
    value: String,
    note: String,
    icon: &'static str,
    /// "stat-ic", with "stat-ic-ok", "stat-ic-warn" or "stat-ic-bad" when
    /// the figure's state has a color.
    tone: &'static str,
    /// The value's own color class, for the VPN server's state; empty for
    /// the counts.
    value_tone: &'static str,
}

#[derive(Template)]
#[template(path = "sessions.html")]
struct SessionsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    summary: String,
    notice: Option<Notice>,
    rows: Vec<SessionRow>,
    can_operate: bool,
    csrf: String,
    arrow_down: &'static str,
    arrow_up: &'static str,
    end_icon: &'static str,
    /// Why the sessions show no countries, and whose data names them.
    countries_note: Option<String>,
    country_credit: &'static str,
}

/// A message at the top of a page after an action.
struct Notice {
    /// "callout-ok" or "callout-bad".
    class: &'static str,
    icon: &'static str,
    text: String,
}

impl Notice {
    fn done(text: &str) -> Notice {
        Notice {
            class: "callout-ok",
            icon: icons::CHECK_CIRCLE,
            text: text.to_owned(),
        }
    }

    fn refused(text: String) -> Notice {
        Notice {
            class: "callout-bad",
            icon: icons::WARNING,
            text,
        }
    }
}

/// A connected VPN session as the Sessions page shows it.
struct SessionRow {
    id: u64,
    user: String,
    initials: String,
    /// The group and session number under the user's name.
    detail: String,
    /// How the session signed in, as "Through RADIUS"; empty when no
    /// connect event named it.
    method: String,
    client: String,
    /// The client's version under its name; empty when its user agent
    /// ends in no version.
    client_version: String,
    /// The device whose certificate the client presented.
    device: Option<device_check_page::SessionDeviceRow>,
    vpn: Vec<String>,
    remote: String,
    /// The country of the address the session comes from.
    place: Option<RowPlace>,
    connected: String,
    sent: String,
    received: String,
    channel: &'static str,
    channel_class: &'static str,
    channel_title: &'static str,
}

/// The sidebar and top bar around every signed-in page.
struct Shell {
    version: &'static str,
    ocserv_version: String,
    image_version: String,
    nav: Vec<NavGroup>,
    admin: String,
    initials: String,
    role: &'static str,
    sign_out: &'static str,
    /// The session's CSRF token, which the sign-out form sends.
    csrf: String,
    sun: &'static str,
    /// Why this server takes no changes now, as a sentence every page shows
    /// above its content with the warning icon; none when it takes them.
    read_only: Option<String>,
    warning: &'static str,
    /// Whether the panel runs on a plain host, outside the image.
    on_host: bool,
    /// CONFIG_DIR, as the pages name it.
    config_dir: String,
    /// The admin's notifications they have neither seen nor archived, which
    /// the bell counts, and the number of their newest, after which the
    /// bell's script requests new ones.
    unread: usize,
    newest: u64,
}

impl Shell {
    /// Whether this server accepts changes now. While it does not, the pages
    /// leave out the controls it would refuse.
    fn accepts_changes(&self) -> bool {
        self.read_only.is_none()
    }
}

struct NavGroup {
    label: &'static str,
    items: Vec<NavItem>,
}

struct NavItem {
    label: &'static str,
    href: &'static str,
    icon: &'static str,
    current: bool,
}

/// A signed-in admin, as the helper describes the session.
struct Who {
    session: String,
    name: String,
    role: Role,
    scope: Scope,
    csrf: String,
    must_change_password: bool,
    /// Whether passkeys can be added and used at the panel's address.
    passkeys: bool,
    /// Why this server takes no changes now, as on a replica.
    read_only: Option<String>,
    /// The admin's notifications they have neither seen nor archived, and
    /// the number of their newest; 0 when they have none.
    unread: usize,
    newest: u64,
}

impl Who {
    /// The page this admin must see before any other.
    fn landing(&self) -> &'static str {
        landing(self.must_change_password, self.scope)
    }

    /// Whether this server accepts the changes its admins make. A replica,
    /// and a primary out of touch with its cluster, accept none.
    fn accepts_changes(&self) -> bool {
        self.read_only.is_none()
    }
}

/// The page an admin must see before any other: replacing a one-time
/// password, then setting up a second factor, then the dashboard.
fn landing(must_change_password: bool, scope: Scope) -> &'static str {
    if must_change_password {
        "/password"
    } else if matches!(scope, Scope::Enrollment) {
        "/enroll"
    } else {
        "/"
    }
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "Owner",
        Role::Operator => "Operator",
        Role::Viewer => "Viewer",
    }
}

/// How often a page with live data can refresh itself: the seconds from one
/// refresh to the next, the choice's words in the menu, and those on the
/// menu's button. 0 is never.
pub const REFRESHES: [(u64, &str, &str); 5] = [
    (0, "Off", ""),
    (10, "Every 10 seconds", "10 s"),
    (30, "Every 30 seconds", "30 s"),
    (60, "Every minute", "1 min"),
    (300, "Every 5 minutes", "5 min"),
];

/// A page in the menu: its name, address and icon, and whether only owners
/// see it.
type MenuPage = (&'static str, &'static str, &'static str, bool);

/// The menu an admin with `role` sees while the page `current` shows.
fn menu(role: Role, current: &str) -> Vec<NavGroup> {
    let owner = matches!(role, Role::Owner);
    let group = |label, pages: &[MenuPage]| NavGroup {
        label,
        items: pages
            .iter()
            .filter(|(_, _, _, owners)| owner || !owners)
            .map(|&(label, href, icon, _owners)| NavItem {
                label,
                href,
                icon,
                current: href == current,
            })
            .collect(),
    };
    let monitor = [
        ("Dashboard", "/", icons::GAUGE, false),
        ("Sessions", "/sessions", icons::PLUGS, false),
        ("Live events", "/events", icons::PULSE, false),
        ("Alerts", "/alerts", icons::BELL_RINGING, false),
        ("Audit log", "/audit", icons::SCROLL, true),
        (
            "Log streaming",
            log_streaming::PAGE,
            icons::UPLOAD_SIMPLE,
            true,
        ),
    ];
    let access = [
        ("VPN users", "/users", icons::USERS, false),
        ("Groups", "/groups", icons::USERS_THREE, false),
        ("Bans", "/bans", icons::PROHIBIT, false),
        ("Sites", "/sites", icons::TREE_STRUCTURE, false),
        ("Firewall", "/firewall", icons::SHIELD_STAR, false),
        ("Apps", "/web-apps", icons::APP_WINDOW, false),
        ("Admins", "/admins", icons::USER_GEAR, true),
        (
            "Identity providers",
            identity_pages::PAGE,
            icons::ID_CARD,
            true,
        ),
    ];
    let server = [
        ("Settings", "/settings", icons::SLIDERS, true),
        ("Failover", "/failover", icons::HARD_DRIVES, true),
        ("Servers", servers_page::PAGE, icons::COMPUTER_TOWER, false),
        (
            "Keys and certificates",
            "/certificates",
            icons::CERTIFICATE,
            false,
        ),
        ("API", api_tokens_page::PAGE, icons::CODE, true),
    ];
    vec![
        group("Monitor", &monitor),
        group("Access", &access),
        group("Server", &server),
    ]
}

fn shell(app: &App, who: &Who, current: &str) -> Shell {
    Shell {
        version: env!("CARGO_PKG_VERSION"),
        ocserv_version: app.ocserv_version.clone(),
        image_version: app.image_version.clone(),
        nav: menu(who.role, current),
        initials: who.name.chars().take(2).collect::<String>().to_uppercase(),
        admin: who.name.clone(),
        role: role_name(who.role),
        sign_out: icons::SIGN_OUT,
        csrf: who.csrf.clone(),
        sun: icons::SUN,
        read_only: who.read_only.as_deref().map(sentence),
        warning: icons::WARNING,
        on_host: app.on_host(),
        config_dir: app.config_dir.clone(),
        unread: who.unread,
        newest: who.newest,
    }
}

async fn dashboard(State(app): State<App>, headers: HeaderMap) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let reply = app
        .helper
        .call(Call::ServerStatus {
            session: who.session.clone(),
        })
        .await;
    let server = match reply {
        Ok(Reply::Server { server }) => server,
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a status request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let newest = events_page::listed(&app, &who, Shown::default(), (0, None), DASHBOARD_EVENTS);
    let events = match newest.await {
        Ok(Some(events)) => events,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::Attention {
            session: who.session.clone(),
        })
        .await;
    let (concerns, waiting, restart) = match reply {
        Ok(Reply::Attention {
            concerns,
            waiting,
            restart,
        }) => (concerns, waiting, restart),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to an attention request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    html(&DashboardPage {
        title: "Dashboard - OpenConnect admin",
        page: app.links(),
        host: app.host.clone(),
        instance: app.instance.clone(),
        shell: shell(&app, &who, "/"),
        stats: stats(&server, waiting, restart, now),
        attention: concerns
            .iter()
            .map(|concern| attention_line(concern, now))
            .collect(),
        countries_note: events.places.note(),
        country_credit: events.places.credit,
        events: events
            .rows
            .into_iter()
            .map(|row| EventRow { mute: None, ..row })
            .collect(),
    })
}

/// The dashboard's figures for the server as occtl reports it, the server's
/// amber while `waiting` saved settings wait for a restart, ocserv's when it
/// restarts from the panel, `restart`.
fn stats(server: &Status, waiting: usize, restart: bool, now: u64) -> Vec<Stat> {
    let stat = |label, value: String, note: String, icon, tone| Stat {
        label,
        value,
        note,
        icon,
        tone,
        value_tone: "",
    };
    match server {
        Status::Online {
            up_since,
            active_sessions,
            total_sessions,
            auth_failures,
            banned_addresses,
        } => vec![
            match waiting {
                0 => Stat {
                    value_tone: "stat-v-ok",
                    ..stat(
                        "VPN server",
                        "Running".to_owned(),
                        format!("For {}", span(now.saturating_sub(*up_since))),
                        icons::POWER,
                        "stat-ic stat-ic-ok",
                    )
                },
                waiting => Stat {
                    value_tone: "stat-v-warn",
                    ..stat(
                        "VPN server",
                        "Running".to_owned(),
                        waiting_words(waiting, restart),
                        icons::POWER,
                        "stat-ic stat-ic-warn",
                    )
                },
            },
            stat(
                "Connected sessions",
                active_sessions.to_string(),
                format!("{total_sessions} ended since the statistics were last reset"),
                icons::PLUGS,
                "stat-ic",
            ),
            stat(
                "Failed sign-ins",
                auth_failures.to_string(),
                "Since the VPN server started".to_owned(),
                icons::WARNING,
                if *auth_failures > 0 {
                    "stat-ic stat-ic-warn"
                } else {
                    "stat-ic"
                },
            ),
            stat(
                "Banned addresses",
                banned_addresses.to_string(),
                "Blocked for a while after too many failed sign-ins".to_owned(),
                icons::PROHIBIT,
                if *banned_addresses > 0 {
                    "stat-ic stat-ic-warn"
                } else {
                    "stat-ic"
                },
            ),
        ],
        Status::Offline => vec![Stat {
            label: "VPN server",
            value: "Not responding".to_owned(),
            note: "occtl cannot connect to the VPN server; see the container log".to_owned(),
            icon: icons::POWER,
            tone: "stat-ic stat-ic-bad",
            value_tone: "stat-v-bad",
        }],
    }
}

#[derive(Deserialize)]
struct SessionsQuery {
    ended: Option<u8>,
}

async fn sessions_page(
    State(app): State<App>,
    Query(query): Query<SessionsQuery>,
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
    let notice = query
        .ended
        .is_some()
        .then(|| Notice::done("Ended the session."));
    sessions_view(&app, &who, notice).await
}

/// The Sessions page: every connected VPN session, with a button to end
/// each one for owners and operators.
async fn sessions_view(app: &App, who: &Who, notice: Option<Notice>) -> Response {
    let reply = app
        .helper
        .call(Call::ListSessions {
            session: who.session.clone(),
        })
        .await;
    let (sessions, places) = match reply {
        Ok(Reply::Sessions { sessions, places }) => (sessions, Places::of(places)),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a session list request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let summary = match sessions.len() {
        0 => "No one is connected right now".to_owned(),
        1 => "1 session connected".to_owned(),
        count => format!("{count} sessions connected"),
    };
    html(&SessionsPage {
        title: "Sessions - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/sessions"),
        summary,
        notice,
        rows: sessions
            .iter()
            .map(|vpn| session_row(vpn, now, &places, &app.assets))
            .collect(),
        can_operate: !matches!(who.role, Role::Viewer),
        csrf: who.csrf.clone(),
        arrow_down: icons::ARROW_DOWN,
        arrow_up: icons::ARROW_UP,
        end_icon: icons::SIGN_OUT,
        countries_note: places.note(),
        country_credit: places.credit,
    })
}

/// A client's user agent as its name and, when its last word reads as a
/// version ("v9.12", "4.10.07073"), that version apart; otherwise the
/// whole agent and no version.
fn client_and_version(agent: &str) -> (String, String) {
    let agent = agent.trim();
    match agent.rsplit_once(' ') {
        Some((name, last))
            if last
                .trim_start_matches('v')
                .starts_with(|c: char| c.is_ascii_digit()) =>
        {
            (name.trim_end().to_owned(), last.to_owned())
        }
        _ => (agent.to_owned(), String::new()),
    }
}

fn session_row(vpn: &VpnSession, now: u64, places: &Places, assets: &Assets) -> SessionRow {
    let reported = |value: &Option<String>| match value {
        Some(value) => value.clone(),
        None => "Not reported".to_owned(),
    };
    let counted = |bytes: Option<u64>| match bytes {
        Some(bytes) => units::amount(bytes),
        None => "Not reported".to_owned(),
    };
    let (channel, channel_class, channel_title) = if vpn.udp {
        (
            "UDP and TCP",
            "pill-ok",
            "Traffic goes over DTLS on UDP, with TCP as the fallback",
        )
    } else {
        (
            "TCP only",
            "pill-mute",
            "DTLS is not in use, so all traffic goes over TCP",
        )
    };
    let (client, client_version) = match &vpn.user_agent {
        Some(agent) => client_and_version(agent),
        None => ("Not reported".to_owned(), String::new()),
    };
    SessionRow {
        id: vpn.id,
        user: vpn.user.clone(),
        initials: vpn.user.chars().take(2).collect::<String>().to_uppercase(),
        detail: match &vpn.group {
            Some(group) => format!("Group {group}, session {}", vpn.id),
            None => format!("Session {}", vpn.id),
        },
        method: match vpn.method.as_deref().and_then(method_label) {
            Some(label) => label.to_owned(),
            None => String::new(),
        },
        client,
        client_version,
        device: vpn.device.as_ref().map(device_check_page::session_device),
        vpn: [&vpn.vpn_ipv4, &vpn.vpn_ipv6]
            .into_iter()
            .flatten()
            .cloned()
            .collect(),
        remote: reported(&vpn.remote_ip),
        place: vpn
            .remote_ip
            .as_deref()
            .and_then(|address| places.of_address(address, assets)),
        connected: span(now.saturating_sub(vpn.connected_at)),
        sent: counted(vpn.sent),
        received: counted(vpn.received),
        channel,
        channel_class,
        channel_title,
    }
}

#[derive(Deserialize)]
struct EndForm {
    csrf: String,
    id: u64,
}

async fn end_vpn_session(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<EndForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::EndSession {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/sessions?ended=1", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            sessions_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a request to end a session with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "users.html")]
struct UsersPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    summary: String,
    notice: Option<Notice>,
    rows: Vec<UserRow>,
    /// Whether the VPN asks every user for a code after the password.
    codes: bool,
    /// Whether a RADIUS server checks the passwords instead of the file.
    radius: bool,
    can_operate: bool,
    csrf: String,
    /// The shortest password an admin may type for a VPN user.
    min_length: usize,
    /// The sign-ins the location checks refused, newest first.
    refused: Vec<RefusedRow>,
    location_icon: &'static str,
    /// Whether the location checks are on, which the vacation actions
    /// need, and the first and last day a vacation may end on.
    locations_on: bool,
    vacation_from: String,
    vacation_to: String,
    /// Whether a data allowance or last day applies to any user, which
    /// shows the Data column.
    quotas: bool,
    /// Whether a setup link can be emailed, which adding a user and a new
    /// password offer.
    setup_links: bool,
    /// Whether a provider, or Cloudflare Access in front of the portal,
    /// signs VPN users in to the portal, so the page offers link
    /// invitations.
    invitations: bool,
    /// A link invitation made just now, shown only this once.
    invitation: Option<identity_pages::InvitationShown>,
    warning_icon: &'static str,
    copy_icon: &'static str,
    /// What the search box contains.
    q: String,
    /// The directory filter's value: empty for any, "none", or one of
    /// `directories`.
    directory: String,
    /// The SCIM directories users come from, as the filter offers them:
    /// each value with its label.
    directories: Vec<(String, String)>,
    /// How many users there are, whatever the filter shows.
    total: usize,
    /// Whether a shown user comes from a SCIM directory that still
    /// provides it, which the remove dialogs warn about.
    live_sources: bool,
}

/// What the VPN users page's filter shows: users whose name, groups,
/// addresses and directory contain every word of `q`, from `directory`.
#[derive(Default)]
struct UsersFilter {
    q: String,
    /// Empty for any directory, "none" for users no directory provided, or
    /// a directory's value as [`source_value`] makes it.
    directory: String,
}

impl UsersFilter {
    fn shows(&self, row: &UserRow) -> bool {
        let from = match (self.directory.as_str(), &row.source) {
            ("", _) => true,
            ("none", source) => source.is_none(),
            (_value, None) => false,
            (value, Some(source)) => source_value(source) == value,
        };
        let text = [
            row.name.as_str(),
            row.group_list.as_str(),
            &row.emails.join(" "),
            match &row.source {
                Some(source) => source.directory.as_str(),
                None => "",
            },
        ]
        .join(" ")
        .to_lowercase();
        from && self
            .q
            .to_lowercase()
            .split_whitespace()
            .all(|word| text.contains(word))
    }

    /// Whether the filter leaves any user out.
    fn narrows(&self) -> bool {
        !self.directory.is_empty() || !self.q.trim().is_empty()
    }
}

/// The directory filter's value for users from `source`.
fn source_value(source: &crate::scimdirs::Source) -> String {
    match source.removed {
        Some(_at) => format!("removed:{}", source.directory),
        None => format!("scim:{}", source.directory),
    }
}

/// How the VPN users page names `source`: the directory, with the UTC day
/// it was removed once it was.
fn source_label(source: &crate::scimdirs::Source) -> String {
    match source.removed {
        Some(at) => {
            let day: String = clock::rfc3339(at).chars().take(10).collect();
            format!("{}, removed {day}", source.directory)
        }
        None => source.directory.clone(),
    }
}

/// What the VPN users page says a change to several users came to.
fn bulk_notice(change: &BulkChange, changed: &[String], refused: &[(String, String)]) -> Notice {
    let users = |count: usize| match count {
        1 => "1 user".to_owned(),
        count => format!("{count} users"),
    };
    let done = match change {
        BulkChange::Lock => format!("Locked {} and ended their sessions.", users(changed.len())),
        BulkChange::Unlock => format!("Unlocked {}.", users(changed.len())),
        BulkChange::Remove => format!("Removed {} and ended their sessions.", users(changed.len())),
        BulkChange::ResetUsage => format!("Reset the data counted for {}.", users(changed.len())),
        BulkChange::SetGroups { .. } => format!(
            "Set the groups of {}. Applies from each one's next connection.",
            users(changed.len())
        ),
    };
    let reasons = refused
        .iter()
        .map(|(name, why)| format!("{name}: {}", clause(why)))
        .collect::<Vec<_>>()
        .join("; ");
    match (changed.is_empty(), refused.is_empty()) {
        (_, true) => Notice::done(&done),
        (true, false) => Notice::refused(format!("Refused {}: {reasons}.", users(refused.len()))),
        (false, false) => Notice::refused(format!(
            "{done} Refused {}: {reasons}.",
            users(refused.len())
        )),
    }
}

/// Makes one change to every user picked on the VPN users page, then shows
/// the page with the same filter and what came of it.
async fn change_vpn_users(
    State(app): State<App>,
    headers: HeaderMap,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let field = |name: &str| identity_pages::field(&pairs, name);
    let filter = UsersFilter {
        q: field("q"),
        directory: field("directory"),
    };
    let change = match field("change").as_str() {
        "lock" => BulkChange::Lock,
        "unlock" => BulkChange::Unlock,
        "remove" => BulkChange::Remove,
        "reset_usage" => BulkChange::ResetUsage,
        "groups" => BulkChange::SetGroups {
            groups: field("groups"),
        },
        other => return bad_request(&format!("'{other}' is not a change to several users")),
    };
    let names: Vec<String> = identity_pages::fields(&pairs, "user")
        .into_iter()
        .map(str::to_owned)
        .collect();
    let reply = app
        .helper
        .call(Call::ChangeVpnUsers {
            session: who.session.clone(),
            csrf: field("csrf"),
            names,
            change: change.clone(),
        })
        .await;
    let notice = match reply {
        Ok(Reply::UsersChanged { changed, refused }) => bulk_notice(&change, &changed, &refused),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => Notice::refused(sentence(&message)),
        Ok(Reply::Error { message }) => return failure(&message),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a change of several users with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    users_view_full(&app, &who, Some(notice), None, &filter).await
}

#[derive(Deserialize)]
struct ClearForm {
    csrf: String,
    /// The refusal's event number; none to clear every one.
    #[serde(default)]
    number: Option<u64>,
}

/// Clears one refused sign-in from the VPN users page, or every one.
async fn clear_refusals(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ClearForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let done = match form.number {
        Some(_) => "/users?done=cleared",
        None => "/users?done=cleared-all",
    };
    let reply = app
        .helper
        .call(Call::ClearRefusals {
            session: who.session.clone(),
            csrf: form.csrf,
            number: form.number,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other(done, &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            users_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to clearing refusals with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// A sign-in the location checks refused, as the VPN users page lists it.
struct RefusedRow {
    /// Its event number, which clearing it names.
    number: u64,
    user: String,
    from: String,
    /// The country of the address.
    place: Option<RowPlace>,
    /// Whether it was a sign-in to the user portal; false for the VPN.
    portal: bool,
    /// What it scored, and why, each reason on its own line.
    score: ScoreBadge,
    reasons: Vec<String>,
    /// When, as an RFC 3339 UTC timestamp and as the page shows it before
    /// its script turns it to local time.
    stamp: String,
    text: String,
    /// Whether the place is usual for the user now, as once allowed.
    known: bool,
}

/// The icons the onboarding kit draws.
struct KitIcons {
    warning: &'static str,
    printer: &'static str,
    done: &'static str,
    connection: &'static str,
    phone: &'static str,
    laptop: &'static str,
    copy: &'static str,
}

#[derive(Template)]
#[template(path = "kit.html")]
struct KitPage {
    title: String,
    page: PageLinks,
    shell: Shell,
    icons: KitIcons,
    /// What the page shows only once, and how to replace it.
    warning: &'static str,
    user: String,
    groups_label: &'static str,
    groups: String,
    address: String,
    pins: Vec<String>,
    password: Option<String>,
    key: Option<EnrollKey>,
    setup: Setup,
    notice: Option<Notice>,
    csrf: String,
    /// While the kit may be emailed, the user's addresses, their email first.
    mail_to: Option<Vec<String>>,
    /// The authenticator key as the Email the kit form sends it back.
    raw_key: Option<String>,
}

/// How to set up a client, as the onboarding kit and the portal give it.
struct Setup {
    /// The address with the camouflage secret, when ocserv hides behind one.
    secret_url: Option<String>,
    cisco: bool,
    /// What a client connects to: the address, or the URL with the
    /// camouflage secret.
    server: String,
    /// The openconnect command line, one argument per line.
    command: String,
    /// The sign-in step, with the code when the VPN asks for one.
    sign_in: String,
    /// The fingerprints of the server's certificate and, while a new key
    /// waits, of that key's, for clients that show no pin.
    fingerprints: Vec<String>,
    /// The image CA's certificates, for clients that trust a CA rather than
    /// the pin: the CA's, then the replacing CA's while it waits.
    authorities: Vec<crate::kit::CaFile>,
    /// Where Cisco Secure Client on a computer gets the AnyConnect profile
    /// before its first connection, while ocserv hides behind camouflage and
    /// sends one.
    profile: Option<ProfileSource>,
}

/// Where a Cisco user gets the AnyConnect profile.
enum ProfileSource {
    /// A download link: the portal's.
    Download(String),
    /// The user portal's Connect page, at this address.
    Portal(String),
    /// Their administrator, while the user portal is off.
    Administrator,
}

/// Where the admin's kit sends a Cisco user for the AnyConnect profile: the
/// user portal's Connect page while the portal is on, else their admin.
fn kit_profile_source(app: &App) -> ProfileSource {
    match &app.portal_origin {
        Some(origin) => ProfileSource::Portal(format!("{origin}/connect")),
        None => ProfileSource::Administrator,
    }
}

/// How `kit`'s user sets up a client. `whose` goes before the password and
/// the app in the sign-in step: "the" in an admin's kit, "your" in the
/// portal. `profile` is where the user gets the AnyConnect profile, which
/// the setup names while ocserv hides behind camouflage and sends one.
fn setup_of(kit: &Kit, whose: &str, profile: ProfileSource) -> Setup {
    let secret_url = kit.camouflage.as_ref().map(|_| kit.url());
    let server = match &secret_url {
        Some(url) => url.clone(),
        None => kit.address.clone(),
    };
    let sign_in = if kit.codes {
        format!(
            "Sign in as {} with {whose} password, then the six-digit code from {whose} \
             authenticator app.",
            kit.user
        )
    } else {
        format!("Sign in as {} with {whose} password.", kit.user)
    };
    let pins: String = kit
        .pins()
        .iter()
        .map(|pin| format!("  --servercert={} \\\n", shell_word(pin)))
        .collect();
    Setup {
        command: format!(
            "openconnect --user={} \\\n{pins}  {}",
            shell_word(&kit.user),
            shell_word(&server)
        ),
        profile: (kit.cisco && kit.camouflage.is_some() && kit.profile.is_some())
            .then_some(profile),
        secret_url,
        cisco: kit.cisco,
        server,
        sign_in,
        fingerprints: kit.fingerprints.clone(),
        authorities: kit.authorities.clone(),
    }
}

/// `text` as one shell word: as it is when no shell treats any of its
/// characters specially, else in single quotes.
fn shell_word(text: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "@%+=:,./_-".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// An issued authenticator key as a page shows it.
fn enroll_key(authenticator: &Authenticator) -> Result<EnrollKey, String> {
    Ok(EnrollKey {
        qr: qr::svg(&authenticator.uri)?,
        grouped: grouped(&authenticator.key),
        uri: authenticator.uri.clone(),
    })
}

fn kit_icons() -> KitIcons {
    KitIcons {
        warning: icons::WARNING,
        printer: icons::PRINTER,
        done: icons::CHECK_CIRCLE,
        connection: icons::ID_CARD,
        phone: icons::PHONE,
        laptop: icons::LAPTOP,
        copy: icons::COPY,
    }
}

/// The onboarding kit, shown once after the change that made it, and
/// again after emailing it, with `notice`. `mail_to` is some while the kit
/// may be emailed.
fn kit_view(
    app: &App,
    who: &Who,
    kit: &Kit,
    mail_to: Option<Vec<String>>,
    notice: Option<Notice>,
) -> Response {
    let key = match kit.authenticator.as_ref().map(enroll_key).transpose() {
        Ok(key) => key,
        Err(error) => return failure(&error),
    };
    let warning = match (kit.password.is_some(), key.is_some()) {
        (true, true) => {
            "The password and authenticator key are shown only on this page. Print the page or \
             copy them now. To replace them later, set a new password or reset the \
             authenticator."
        }
        (true, false) => {
            "The password is shown only on this page. Print the page or copy it now. To \
             replace it later, set a new password."
        }
        (false, true | false) => {
            "The authenticator key is shown only on this page. Print the page or scan it now. \
             To replace it later, reset the authenticator."
        }
    };
    let (groups_label, groups) = groups_of(kit);
    html(&KitPage {
        title: format!("Onboarding kit for {} - OpenConnect admin", kit.user),
        page: app.links(),
        shell: shell(app, who, "/users"),
        icons: kit_icons(),
        warning,
        user: kit.user.clone(),
        groups_label,
        groups,
        address: kit.address.clone(),
        pins: kit.pins(),
        password: kit.password.clone(),
        key,
        setup: setup_of(kit, "the", kit_profile_source(app)),
        notice,
        csrf: who.csrf.clone(),
        mail_to,
        raw_key: kit
            .authenticator
            .as_ref()
            .map(|authenticator| authenticator.key.clone()),
    })
}

#[derive(Deserialize)]
struct KitEmailForm {
    csrf: String,
    name: String,
    email: String,
    /// The password and key the kit's page contains, sent back to rebuild it.
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    key: Option<String>,
    /// The tick boxes, present when ticked.
    #[serde(default)]
    with_password: Option<String>,
    #[serde(default)]
    with_key: Option<String>,
}

/// Emails a VPN user's onboarding kit from its page, and shows the page
/// again with what became of it.
async fn email_kit(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<KitEmailForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::EmailKit {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
            email: form.email,
            password: form.password.filter(|password| !password.is_empty()),
            key: form.key.filter(|key| !key.is_empty()),
            with_password: form.with_password.is_some(),
            with_key: form.with_key.is_some(),
        })
        .await;
    match reply {
        Ok(Reply::Kit {
            kit,
            mail_to,
            mailed,
        }) => {
            let notice = match mailed {
                Some(Ok(address)) => Some(Notice::done(&format!("Emailed the kit to {address}."))),
                Some(Err(message)) => Some(Notice::refused(sentence(&message))),
                None => None,
            };
            kit_view(&app, &who, &kit, mail_to, notice)
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            users_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a kit's email with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The label and the text of a kit's groups.
fn groups_of(kit: &Kit) -> (&'static str, String) {
    match kit.groups.as_slice() {
        [] => ("Group", "None".to_owned()),
        [one] => ("Group", one.clone()),
        many => ("Groups", many.join(", ")),
    }
}

/// A VPN user as the VPN users page shows it.
struct UserRow {
    name: String,
    initials: String,
    groups: String,
    /// The groups as the form that changes them takes: comma-separated.
    group_list: String,
    locked: bool,
    otp: bool,
    sessions: String,
    /// How the user's sessions signed in, as "With a password and through
    /// RADIUS"; empty when no connect event named it.
    methods: String,
    /// The last day of the user's vacation, while it lasts.
    vacation: Option<String>,
    /// What the data allowances and last day make of the user; none when
    /// neither applies.
    usage: Option<UsageView>,
    /// The user's addresses, their email first, which the setup link form
    /// offers.
    emails: Vec<String>,
    /// When the user's setup link stops working, while one does.
    setup_until: Option<String>,
    /// Whether no enabled allow rule takes traffic from the user.
    uncovered: bool,
    /// The user's linked provider accounts.
    linked: Vec<identity_pages::LinkedRow>,
    /// The provider whose groups set the user's groups, by name.
    groups_from: Option<String>,
    /// The SCIM directory that provides or provided the user.
    source: Option<crate::scimdirs::Source>,
}

/// What the helper lists for the VPN users page.
struct Listed {
    users: Vec<crate::vpnusers::VpnUser>,
    /// The users no enabled allow rule takes traffic from.
    uncovered: Vec<String>,
    codes: bool,
    radius: bool,
    refused: Vec<crate::protocol::RefusedSignIn>,
    places: Places,
    locations_on: bool,
    vacations: Vec<(String, u64)>,
    usage: BTreeMap<String, UsageView>,
    setup_links: bool,
    emails: BTreeMap<String, Vec<String>>,
    links: BTreeMap<String, u64>,
    identities: BTreeMap<String, Vec<crate::identities::LinkedIdentity>>,
    groups_from: BTreeMap<String, String>,
    /// Every provider and LDAP directory, to name linked accounts.
    providers: identity_pages::Options,
    invitations: bool,
    scim_sources: BTreeMap<String, crate::scimdirs::Source>,
}

impl UserRow {
    /// Whether the user's last day has passed.
    fn expired(&self) -> bool {
        self.usage.as_ref().is_some_and(|usage| usage.expired)
    }

    /// The SCIM directory that provides the user, marked when it was
    /// removed.
    fn scim(&self) -> Option<String> {
        self.source.as_ref().map(source_label)
    }

    /// Whether a SCIM directory still provides the user.
    fn scim_live(&self) -> bool {
        self.source
            .as_ref()
            .is_some_and(|source| source.removed.is_none())
    }
}

#[derive(Deserialize)]
struct UsersQuery {
    done: Option<String>,
    /// The filter's search words and directory, empty when not given.
    #[serde(default)]
    q: String,
    #[serde(default)]
    directory: String,
}

async fn users_page(
    State(app): State<App>,
    Query(query): Query<UsersQuery>,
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
        Some("lock") => Some(Notice::done("Locked the user and ended their sessions.")),
        Some("unlock") => Some(Notice::done("Unlocked the user.")),
        Some("usage") => Some(Notice::done("Reset the user's counted data.")),
        Some("block") => Some(Notice::done("Blocked the address and cleared the refusal.")),
        Some("cleared") => Some(Notice::done("Cleared the refusal.")),
        Some("cleared-all") => Some(Notice::done("Cleared every refusal.")),
        Some("groups") => Some(Notice::done(
            "Changed the groups. Applies from the next connection.",
        )),
        Some("remove") => Some(Notice::done("Removed the user and ended their sessions.")),
        Some("allowed") => Some(Notice::done("Allowed the place and cleared the refusal.")),
        Some("vacation") => Some(Notice::done("Saved the vacation.")),
        Some("link") => Some(Notice::done("Emailed the setup link.")),
        Some("unlinked") => Some(Notice::done("Unlinked the account.")),
        Some(_) | None => None,
    };
    let filter = UsersFilter {
        q: query.q,
        directory: query.directory,
    };
    users_view_full(&app, &who, notice, None, &filter).await
}

#[derive(Deserialize)]
struct VacationForm {
    csrf: String,
    /// "vpn" or "admin".
    kind: String,
    name: String,
    /// The vacation's last day, YYYY-MM-DD; empty to end it.
    until: String,
    /// The page the form is on: "users", "admins" or "account".
    back: String,
}

/// Puts a VPN user or an admin on vacation, or ends it, and goes back to
/// the page the form is on.
async fn set_vacation(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<VacationForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let kind = match form.kind.as_str() {
        "vpn" => AccountKind::Vpn,
        "admin" => AccountKind::Admin,
        other => return bad_request(&format!("'{other}' is not a kind of account")),
    };
    let (back, done) = match form.back.as_str() {
        "users" => ("/users", "/users?done=vacation"),
        "admins" => ("/admins", "/admins?done=vacation"),
        "account" => ("/account", "/account?done=vacation"),
        other => return bad_request(&format!("'{other}' is not a page with vacations")),
    };
    let until = if form.until.is_empty() {
        None
    } else {
        Some(form.until)
    };
    let reply = app
        .helper
        .call(Call::SetVacation {
            session: who.session.clone(),
            csrf: form.csrf,
            kind,
            name: form.name,
            until,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other(done, &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            match back {
                "/users" => users_view(&app, &who, notice).await,
                "/admins" => admins_view(&app, &who, notice, None).await,
                _account => account_view(&app, &who, notice, &access).await,
            }
        }
        Ok(other) => failure(&format!(
            "the helper replied to a vacation change with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct AllowPlaceForm {
    csrf: String,
    user: String,
    from: String,
}

/// Makes the place of a refused sign-in usual for its VPN user, for an
/// owner or operator.
async fn allow_place(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<AllowPlaceForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::AllowPlace {
            session: who.session.clone(),
            csrf: form.csrf,
            user: form.user,
            from: form.from,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/users?done=allowed", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            users_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to Allow this place with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The VPN users page: every user in the password file, with the sessions
/// each has now.
async fn users_view(app: &App, who: &Who, notice: Option<Notice>) -> Response {
    users_view_with(app, who, notice, None).await
}

/// The VPN users page with `invitation`, a link invitation made just now.
async fn users_view_with(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    invitation: Option<identity_pages::InvitationShown>,
) -> Response {
    users_view_full(app, who, notice, invitation, &UsersFilter::default()).await
}

/// The VPN users page as [`users_view_with`] shows it, with only the users
/// `filter` shows.
async fn users_view_full(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    invitation: Option<identity_pages::InvitationShown>,
    filter: &UsersFilter,
) -> Response {
    let listed = app
        .helper
        .call(Call::ListVpnUsers {
            session: who.session.clone(),
        })
        .await;
    let Listed {
        users,
        uncovered,
        codes,
        radius,
        refused,
        places,
        locations_on,
        vacations,
        mut usage,
        setup_links,
        mut emails,
        links,
        identities,
        groups_from,
        providers,
        invitations,
        scim_sources,
    } = match listed {
        Ok(Reply::VpnUsers {
            users,
            uncovered,
            codes,
            radius,
            refused,
            places,
            locations_on,
            vacations,
            usage,
            setup_links,
            emails,
            links,
            identities,
            groups_from,
            providers,
            directories,
            invitations,
            scim_sources,
        }) => Listed {
            users,
            uncovered,
            codes,
            radius,
            refused,
            places: Places::of(places),
            locations_on,
            vacations,
            usage,
            setup_links,
            emails,
            links,
            identities,
            groups_from,
            providers: identity_pages::Options {
                providers,
                directories,
            },
            invitations,
            scim_sources,
        },
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a user list request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let connected = app
        .helper
        .call(Call::ListSessions {
            session: who.session.clone(),
        })
        .await;
    let sessions = match connected {
        Ok(Reply::Sessions { sessions, .. }) => sessions,
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a session list request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let rows: Vec<UserRow> = users
        .iter()
        .map(|user| {
            let theirs: Vec<&VpnSession> = sessions
                .iter()
                .filter(|vpn| vpn.user == user.name)
                .collect();
            UserRow {
                name: user.name.clone(),
                initials: user.name.chars().take(2).collect::<String>().to_uppercase(),
                groups: match user.groups.as_slice() {
                    [] => "No group".to_owned(),
                    [one] => format!("Group {one}"),
                    many => format!("Groups {}", many.join(", ")),
                },
                group_list: user.groups.join(", "),
                locked: user.locked,
                otp: user.otp,
                sessions: match theirs.len() {
                    0 => "Not connected".to_owned(),
                    1 => "1 session".to_owned(),
                    count => format!("{count} sessions"),
                },
                methods: method_labels(theirs.iter().filter_map(|vpn| vpn.method.as_deref())),
                vacation: vacations
                    .iter()
                    .find(|(name, _until)| *name == user.name)
                    .map(|(_name, until)| vacation_last_day(*until)),
                usage: usage.remove(&user.name),
                emails: emails.remove(&user.name).into_iter().flatten().collect(),
                setup_until: links
                    .get(&user.name)
                    .map(|until| crate::onboarding::until(*until)),
                uncovered: uncovered.contains(&user.name),
                linked: match identities.get(&user.name) {
                    Some(linked) => identity_pages::linked_rows(linked, &providers),
                    None => Vec::new(),
                },
                groups_from: groups_from
                    .get(&user.name)
                    .map(|id| identity_pages::provider_name(id, &providers)),
                source: scim_sources.get(&user.name).cloned(),
            }
        })
        .collect();
    let total = rows.len();
    let directories: Vec<(String, String)> = scim_sources
        .values()
        .map(|source| (source_value(source), source_label(source)))
        .collect::<BTreeMap<String, String>>()
        .into_iter()
        .collect();
    let locked = rows.iter().filter(|row| row.locked).count();
    let keyless = rows.iter().filter(|row| !row.otp).count();
    let rows: Vec<UserRow> = rows.into_iter().filter(|row| filter.shows(row)).collect();
    let quotas = rows.iter().any(|row| row.usage.is_some());
    let (vacation_from, vacation_to) = match clock::now() {
        Ok(now) => vacation_range(now),
        Err(error) => return failure(&error),
    };
    let mut summary = match (total, locked) {
        (0, _) => "No users yet".to_owned(),
        (1, 0) => "1 user".to_owned(),
        (count, 0) => format!("{count} users"),
        (count, locked) => format!("{count} users, {locked} of them locked"),
    };
    if codes && keyless > 0 {
        summary.push_str(&match keyless {
            1 => "; 1 has no authenticator key and cannot sign in".to_owned(),
            count => format!("; {count} have no authenticator key and cannot sign in"),
        });
    }
    if filter.narrows() {
        summary.push_str(&format!("; {} shown", rows.len()));
    }
    let live_sources = rows.iter().any(UserRow::scim_live);
    html(&UsersPage {
        title: "VPN users - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/users"),
        summary,
        notice,
        rows,
        codes,
        radius,
        can_operate: !matches!(who.role, Role::Viewer) && who.accepts_changes(),
        csrf: who.csrf.clone(),
        min_length: app.min_password_length,
        refused: refused
            .into_iter()
            .map(|sign_in| {
                let stamp = clock::rfc3339(sign_in.time);
                RefusedRow {
                    place: places.of_address(&sign_in.from, &app.assets),
                    portal: sign_in.portal,
                    number: sign_in.number,
                    score: score_badge(sign_in.score),
                    reasons: reason_lines(&sign_in.reasons),
                    text: stamp.replace('T', " ").replace('Z', ""),
                    stamp,
                    known: sign_in.known,
                    user: sign_in.user,
                    from: sign_in.from,
                }
            })
            .collect(),
        location_icon: icons::MAP_PIN,
        locations_on,
        vacation_from,
        vacation_to,
        quotas,
        setup_links,
        invitations,
        invitation,
        warning_icon: icons::WARNING,
        copy_icon: icons::COPY,
        q: filter.q.clone(),
        directory: filter.directory.clone(),
        directories,
        total,
        live_sources,
    })
}

#[derive(Deserialize)]
struct UserForm {
    csrf: String,
    change: String,
    name: String,
    #[serde(default)]
    groups: String,
    /// `generate` for a generated password, `type` for the typed one, and
    /// `link` for a setup link emailed to `email`.
    #[serde(default)]
    password_choice: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    email: String,
}

/// The password a user form sets: none to generate one. A typed
/// password with the generated choice is refused rather than dropped.
fn form_password(choice: &str, password: String) -> Result<Option<String>, String> {
    match (choice, password.is_empty()) {
        ("generate", true) => Ok(None),
        ("generate", false) => Err(
            "a password was typed, but the form asked to generate one; choose Type a \
             password to use it"
                .to_owned(),
        ),
        ("type" | "", _) => Ok(Some(password)),
        (other, _) => Err(format!("'{other}' is not a way to choose a password")),
    }
}

async fn change_vpn_user(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<UserForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let UserForm {
        csrf,
        change,
        name,
        groups,
        password_choice,
        password,
        email,
    } = form;
    if password_choice == "link" {
        let groups = match change.as_str() {
            "add" => Some(groups),
            "password" => None,
            other => return bad_request(&format!("'{other}' takes no setup link")),
        };
        return email_setup_link(&app, &who, csrf, name, groups, email).await;
    }
    if change != "add" && !email.trim().is_empty() {
        return bad_request(&format!("'{change}' takes no email"));
    }
    let password = match change.as_str() {
        "add" | "password" => match form_password(&password_choice, password) {
            Ok(password) => password,
            Err(message) => {
                return users_view(&app, &who, Some(Notice::refused(sentence(&message)))).await;
            }
        },
        _ => None,
    };
    let (change, done) = match change.as_str() {
        "add" => (
            UserChange::Add {
                name,
                groups,
                password,
                email,
            },
            "/users",
        ),
        "password" => (UserChange::SetPassword { name, password }, "/users"),
        "groups" => (UserChange::SetGroups { name, groups }, "/users?done=groups"),
        "reset_otp" => (UserChange::ResetOtp { name }, "/users"),
        "lock" => (UserChange::Lock { name }, "/users?done=lock"),
        "unlock" => (UserChange::Unlock { name }, "/users?done=unlock"),
        "remove" => (UserChange::Remove { name }, "/users?done=remove"),
        "reset_usage" => (UserChange::ResetUsage { name }, "/users?done=usage"),
        other => return bad_request(&format!("'{other}' is not a change to a user")),
    };
    let reply = app
        .helper
        .call(Call::ChangeVpnUser {
            session: who.session.clone(),
            csrf,
            change,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other(done, &[]),
        Ok(Reply::Kit { kit, mail_to, .. }) => kit_view(&app, &who, &kit, mail_to, None),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            users_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change to a user with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Emails a VPN user a setup link, one added now in `groups` or else an
/// existing one, and goes back to the VPN users page with what happened.
async fn email_setup_link(
    app: &App,
    who: &Who,
    csrf: String,
    name: String,
    groups: Option<String>,
    email: String,
) -> Response {
    let reply = app
        .helper
        .call(Call::EmailSetupLink {
            session: who.session.clone(),
            csrf,
            name,
            groups,
            email,
        })
        .await;
    match reply {
        Ok(Reply::SetupLinkSent { .. }) => see_other("/users?done=link", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            users_view(app, who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a setup link with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "bans.html")]
struct BansPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    tabs: Vec<BansTabLink>,
    /// The tab shown: "bans", "countries", "locations" or "crowdsec".
    showing: &'static str,
    /// How ocserv scores and bans addresses, in a sentence or two.
    policy: String,
    bans_off: bool,
    notice: Option<Notice>,
    banned: Vec<BanRow>,
    /// How many of the banned addresses ocserv refuses.
    refused: usize,
    points: Vec<PointsRow>,
    /// Whether this admin can lift ocserv's own bans, which belong to this
    /// server alone.
    can_operate: bool,
    /// Whether this admin can change the firewall blocklist. The servers of a
    /// cluster share it, and only the one that accepts changes can change it.
    can_block: bool,
    csrf: String,
    ban_icon: &'static str,
    points_icon: &'static str,
    /// The firewall's blocklist and when it blocks by itself.
    blocks: Vec<BlockRow>,
    auto_block: String,
    block_icon: &'static str,
    countries: CountriesCard,
    database: DatabaseCard,
    locations: LocationsCard,
    crowdsec: CrowdsecCard,
    /// Whose data names the countries: "dbip", "maxmind" or empty.
    country_credit: &'static str,
}

/// The CrowdSec card of the Bans page.
struct CrowdsecCard {
    /// The pill beside the title: its class and its text.
    pill: (&'static str, String),
    /// What the bouncer does, in a sentence or two.
    state: String,
    last_pull: Option<Notice>,
    last_report: Option<Notice>,
    view: crowdsec::View,
    /// Whether this admin may change the settings: an owner, on any server
    /// of a cluster, since each keeps its own.
    can_change: bool,
    lookup: Option<CrowdsecLookup>,
    icon: &'static str,
}

/// An address looked up on the CrowdSec card: the bans that block it, or
/// why it could not be looked up.
struct CrowdsecLookup {
    address: String,
    rows: Vec<CrowdsecRow>,
    refused: Option<String>,
}

/// A CrowdSec ban that blocks the address looked up.
struct CrowdsecRow {
    network: String,
    lifts: String,
    scenario: String,
    origin: String,
}

/// The CrowdSec card for `view`, as `who` may use it at `now`.
fn crowdsec_card(
    view: crowdsec::View,
    who: &Who,
    now: u64,
    lookup: Option<CrowdsecLookup>,
) -> CrowdsecCard {
    let ago = |when: u64| span(now.saturating_sub(when));
    let last_pull = view
        .last_pull
        .as_ref()
        .map(|(when, outcome)| match outcome {
            Ok(done) => Notice::done(&format!("{} {} ago.", capitalized(done), ago(*when))),
            Err(why) => Notice::refused(format!("The pull {} ago failed: {why}.", ago(*when))),
        });
    let last_report = view
        .last_report
        .as_ref()
        .map(|(when, outcome)| match outcome {
            Ok(done) => Notice::done(&format!("{} {} ago.", capitalized(done), ago(*when))),
            Err(why) => Notice::refused(format!("A report {} ago failed: {why}.", ago(*when))),
        });
    let failing = view
        .last_pull
        .as_ref()
        .is_some_and(|(_when, outcome)| outcome.is_err());
    let pill = if !view.firewall {
        ("pill-warn", "No firewall".to_owned())
    } else if view.problem.is_some() {
        ("pill-bad", "Cannot run".to_owned())
    } else if !view.on {
        ("pill-mute", "Off".to_owned())
    } else if failing {
        ("pill-bad", "Failing".to_owned())
    } else if view.blocked == 0 {
        ("pill-ok", "On".to_owned())
    } else {
        (
            "pill-ok",
            format!("{} blocked", units::count(view.blocked as u64)),
        )
    };
    let state = if !view.firewall {
        "Needs the container's firewall.".to_owned()
    } else if !view.on {
        "Blocks the addresses CrowdSec bans. Set a LAPI address and a bouncer key to start."
            .to_owned()
    } else {
        let reporting = match view.machine_id.as_str() {
            "" => "Automatic blocks are not reported.".to_owned(),
            machine => format!("Reports automatic blocks as machine {machine}."),
        };
        let waiting = match view.waiting {
            0 => String::new(),
            1 => " 1 report waits for the LAPI.".to_owned(),
            count => format!(" {count} reports wait for the LAPI."),
        };
        format!(
            "Pulls bans from {} every {} s. {reporting}{waiting}",
            view.url, view.poll
        )
    };
    CrowdsecCard {
        pill,
        state,
        last_pull,
        last_report,
        can_change: matches!(who.role, Role::Owner) && view.firewall,
        view,
        lookup,
        icon: icons::SHIELD_CHECK,
    }
}

/// The Country database card of the Bans page.
struct DatabaseCard {
    /// The database in use, or why none could be read, and when it was
    /// built, as a date.
    name: &'static str,
    unread: Option<String>,
    built: String,
    /// The account ID of the MaxMind key in force, empty without one, and
    /// whether the environment sets the key.
    account: String,
    from_env: bool,
    /// Whether a GeoLite2 download is under way.
    busy: bool,
    /// How the last download ended.
    last: Option<Notice>,
    /// Whether this admin may change the key here: an owner, while the
    /// environment sets none and no download is under way.
    can_change: bool,
    /// Whether this is a plain host, where the panel downloads DB-IP Lite
    /// and the env file sets a key.
    on_host: bool,
    icon: &'static str,
}

/// The Country database card for `view`, as `who` may use it at `now`.
fn database_card(view: &CountryView, who: &Who, now: u64) -> DatabaseCard {
    let (name, unread) = match &view.database {
        Ok(kind) if credit_of(kind) == "maxmind" => ("MaxMind GeoLite2 Country", None),
        Ok(_kind) => ("DB-IP IP to Country Lite", None),
        Err(problem) => ("No country database", Some(problem.clone())),
    };
    let built = clock::rfc3339(view.built);
    let last = view.maxmind_last.as_ref().map(|(when, outcome)| {
        let ago = span(now.saturating_sub(*when));
        match outcome {
            Ok(done) => Notice::done(&format!("{} {ago} ago.", capitalized(done))),
            Err(why) => Notice::refused(format!(
                "The country database download {ago} ago failed: {why}."
            )),
        }
    });
    DatabaseCard {
        name,
        unread,
        built: match built.get(..10) {
            Some(date) => date.to_owned(),
            None => built.clone(),
        },
        account: match &view.maxmind_account {
            Some(account) => account.clone(),
            None => String::new(),
        },
        from_env: view.maxmind_from_env,
        busy: view.maxmind_busy,
        last,
        can_change: matches!(who.role, Role::Owner)
            && who.accepts_changes()
            && !view.maxmind_from_env
            && !view.maxmind_busy,
        on_host: view.on_host,
        icon: icons::GLOBE_HEMISPHERE_WEST,
    }
}

/// The Location checks card of the Bans page.
struct LocationsCard {
    on: bool,
    /// The pill beside the title: its class and its text.
    pill: (&'static str, &'static str),
    refresh_hours: u64,
    /// Whether the environment sets the checks, or their schedule, which
    /// the form then shows and keeps.
    on_locked: bool,
    refresh_locked: bool,
    /// Whether this admin may change them here: an owner.
    can_change: bool,
    /// Which data the checks read, in a sentence.
    data: String,
    /// Whose data the checks read: "dbip", "maxmind" or empty, which the
    /// card credits.
    credit: &'static str,
    /// How the last check for newer data ended, while the checks are on.
    last: Option<Notice>,
    icon: &'static str,
}

/// A location database as the panel names it, from what it calls itself:
/// "DB-IP City Lite" for `DBIP-City-Lite`, "MaxMind GeoLite2 ASN" for
/// `GeoLite2-ASN`.
fn edition_name(kind: &str) -> String {
    let kind = match kind.split_once(" (") {
        Some((name, _compatible)) => name,
        None => kind,
    };
    match (kind.strip_prefix("DBIP-"), kind.strip_prefix("GeoLite2-")) {
        (Some(rest), _maxmind) => format!("DB-IP {}", rest.replace('-', " ")),
        (None, Some(rest)) => format!("MaxMind GeoLite2 {}", rest.replace('-', " ")),
        (None, None) => kind.to_owned(),
    }
}

/// The first and the last day a vacation may end on at `now`, as a date
/// field's min and max.
fn vacation_range(now: u64) -> (String, String) {
    (
        date_of(now),
        date_of(now + location::MAX_VACATION_DAYS * 86_400),
    )
}

/// The last day of a vacation that ends at `until`.
fn vacation_last_day(until: u64) -> String {
    date_of(until.saturating_sub(1))
}

/// The UTC date of a Unix time.
fn date_of(seconds: u64) -> String {
    let stamp = clock::rfc3339(seconds);
    match stamp.get(..10) {
        Some(date) => date.to_owned(),
        None => stamp,
    }
}

/// The Location checks card for `view`, as `who` may use it at `now`, on a
/// plain host when `on_host`.
fn locations_card(view: &LocationView, who: &Who, now: u64, on_host: bool) -> LocationsCard {
    let data = if !view.on {
        let dir = if on_host {
            "/var/lib/ocpanel/geoip"
        } else {
            "/config/geoip"
        };
        format!(
            "While the checks are off, no city or network data is downloaded. Turning them on \
             downloads DB-IP City Lite and ASN Lite, about 65 MB. They use about 140 MB in \
             {dir} and in the helper's memory. With a MaxMind key, MaxMind GeoLite2 City and \
             ASN are used instead."
        )
    } else {
        match (&view.city, &view.networks) {
            (Some(city), Some(networks)) => format!(
                "Places come from {}, built {}, and networks from {}, built {}.",
                edition_name(&city.kind),
                date_of(city.built),
                edition_name(&networks.kind),
                date_of(networks.built)
            ),
            (Some(city), None) => format!(
                "Places come from {}, built {}. No network data is loaded yet, so new networks \
                 do not count.",
                edition_name(&city.kind),
                date_of(city.built)
            ),
            (None, _networks) => "Until the city and network data are loaded, sign-ins go \
                                  through unchecked. The panel downloads them in the \
                                  background."
                .to_owned(),
        }
    };
    let pill = match (view.on, &view.city) {
        (false, _city) => ("pill-mute", "Off"),
        (true, Some(_city)) => ("pill-ok", "On"),
        (true, None) => ("pill-warn", "Waiting for data"),
    };
    let credit = match &view.city {
        Some(city) if view.on => credit_of(&city.kind),
        _shown => "",
    };
    let last = match &view.last {
        Some((when, outcome)) if view.on => {
            let ago = span(now.saturating_sub(*when));
            Some(match outcome {
                Ok(installed) if installed.is_empty() => {
                    Notice::done(&format!("Checked {ago} ago: the data is up to date."))
                }
                Ok(installed) => Notice::done(&format!(
                    "Downloaded {} {ago} ago.",
                    installed.join(" and ")
                )),
                Err(why) => {
                    Notice::refused(format!("The check for newer data {ago} ago failed: {why}."))
                }
            })
        }
        _shown => None,
    };
    LocationsCard {
        on: view.on,
        pill,
        refresh_hours: view.refresh_hours,
        on_locked: view.on_from_env,
        refresh_locked: view.refresh_from_env,
        can_change: matches!(who.role, Role::Owner) && who.accepts_changes(),
        data,
        credit,
        last,
        icon: icons::MAP_PIN,
    }
}

/// The Countries card of the Bans page.
struct CountriesCard {
    /// off, block or allow: the rule in force, and in words.
    rule: String,
    rule_text: &'static str,
    /// The pill beside the title: its class and its text.
    pill: (&'static str, String),
    listed: Vec<CountryName>,
    /// The countries the database knows that are not listed, by name.
    others: Vec<CountryName>,
    rule_locked: bool,
    list_locked: bool,
    /// Whether this admin may change the rules here: an owner, while the
    /// firewall can apply them and the country database could be read.
    can_change: bool,
    /// What keeps the rules from working or from being changed here.
    problem: Option<String>,
    /// Failed sign-ins by country, most first.
    failed: Vec<CountryBar>,
    /// The time the events kept span, as "the last 24 hours".
    period: String,
    suggestion: Option<CountrySuggestion>,
    /// Whose data names the countries: "dbip", "maxmind" or empty, which
    /// the page credits below the card.
    credit: &'static str,
    icon: &'static str,
    warning_icon: &'static str,
}

/// A country by its ISO code, its name and its flag.
struct CountryName {
    code: String,
    name: String,
    flag: String,
}

/// A country's failed sign-ins as the Countries card charts them.
struct CountryBar {
    /// The country's name, "No country", or how many other countries.
    label: String,
    /// The country's flag; none for no country or several.
    flag: Option<String>,
    count: u64,
    /// The count as a share of the largest, in percent from 0 to 100.
    share: u64,
    /// Whether the country rules list it.
    listed: bool,
}

/// The country the failed sign-ins suggest listing.
struct CountrySuggestion {
    code: String,
    name: String,
    flag: String,
    /// Its share of the failed sign-ins, in percent.
    share: u64,
}

/// A blocked address or network as the Bans page shows it.
struct BlockRow {
    network: String,
    /// How long the block has left, or that it stays.
    lifts: String,
    reason: String,
    /// Whether the block lifts by itself, so it can be made to stay.
    timed: bool,
}

/// A banned address as the Bans page shows it.
struct BanRow {
    address: String,
    score: u64,
    time_left: String,
    /// Whether ocserv refuses the address, which it does not do for one in the
    /// server's own networks.
    refused: bool,
}

/// An address with ban points and no ban, as the Bans page shows it.
struct PointsRow {
    address: String,
    score: u64,
    /// The points as a share of the ban score, in percent from 0 to 100.
    share: u64,
    /// The points against the ban score, for assistive technology.
    label: String,
}

#[derive(Deserialize)]
struct BansQuery {
    done: Option<u8>,
    /// An address to look up on the CrowdSec card.
    crowdsec: Option<String>,
}

/// A tab of the Bans page.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BansTab {
    Bans,
    Attacks,
    Countries,
    Locations,
    Crowdsec,
}

impl BansTab {
    const ALL: [BansTab; 5] = [
        BansTab::Bans,
        BansTab::Attacks,
        BansTab::Countries,
        BansTab::Locations,
        BansTab::Crowdsec,
    ];

    /// The links to all tabs, on the page of the tab `open`.
    fn links(open: BansTab) -> Vec<BansTabLink> {
        BansTab::ALL
            .iter()
            .map(|each| BansTabLink {
                label: each.label(),
                href: each.href(),
                current: *each == open,
            })
            .collect()
    }

    fn href(self) -> &'static str {
        match self {
            BansTab::Bans => "/bans",
            BansTab::Attacks => attacks_page::PAGE,
            BansTab::Countries => "/bans/countries",
            BansTab::Locations => "/bans/locations",
            BansTab::Crowdsec => "/bans/crowdsec",
        }
    }

    fn label(self) -> &'static str {
        match self {
            BansTab::Bans => "Bans",
            BansTab::Attacks => "Attack protection",
            BansTab::Countries => "Countries",
            BansTab::Locations => "Location checks",
            BansTab::Crowdsec => "CrowdSec",
        }
    }

    /// The tab the page address `address`, with or without a query, opens;
    /// the Bans tab for any other.
    fn of(address: &str) -> BansTab {
        let path = match address.split_once('?') {
            Some((path, _query)) => path,
            None => address,
        };
        for tab in BansTab::ALL {
            if tab.href() == path {
                return tab;
            }
        }
        BansTab::Bans
    }
}

/// A tab in the Bans page's tab list.
struct BansTabLink {
    label: &'static str,
    href: &'static str,
    current: bool,
}

async fn bans_page(
    State(app): State<App>,
    Query(query): Query<BansQuery>,
    headers: HeaderMap,
) -> Response {
    bans_tab(app, query, headers, BansTab::Bans).await
}

async fn bans_countries_page(
    State(app): State<App>,
    Query(query): Query<BansQuery>,
    headers: HeaderMap,
) -> Response {
    bans_tab(app, query, headers, BansTab::Countries).await
}

async fn bans_locations_page(
    State(app): State<App>,
    Query(query): Query<BansQuery>,
    headers: HeaderMap,
) -> Response {
    bans_tab(app, query, headers, BansTab::Locations).await
}

async fn bans_crowdsec_page(
    State(app): State<App>,
    Query(query): Query<BansQuery>,
    headers: HeaderMap,
) -> Response {
    bans_tab(app, query, headers, BansTab::Crowdsec).await
}

/// The Bans page's tab `tab`, with the notice `query` names.
async fn bans_tab(app: App, query: BansQuery, headers: HeaderMap, tab: BansTab) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let notice = query.done.map(|done| {
        Notice::done(match done {
            5 => "Saved the country rules. Applies to new connections.",
            6 => "Downloading GeoLite2. Reload in a minute to see the result.",
            7 => "Removed the MaxMind key. Countries come from DB-IP Lite again.",
            8 => "Saved the location checks. They apply once their data downloads.",
            9 => "Turned the location checks off.",
            10 => "Saved the CrowdSec settings. The bouncer pulls now.",
            11 => "Removed the CrowdSec settings saved on this panel.",
            2 => "Blocked the address.",
            3 => "Lifted the block.",
            4 => "Kept the block until it is lifted.",
            _ => "Lifted the ban and cleared its points.",
        })
    });
    let lookup = query.crowdsec.filter(|address| !address.trim().is_empty());
    bans_view_looking(&app, &who, notice, lookup, tab).await
}

/// The Bans page's tab `tab` with `notice`.
async fn bans_view(app: &App, who: &Who, notice: Option<Notice>, tab: BansTab) -> Response {
    bans_view_looking(app, who, notice, None, tab).await
}

/// The CrowdSec bans that block `address`, for the CrowdSec card at `now`;
/// or the page the helper sends instead.
async fn crowdsec_lookup(
    app: &App,
    who: &Who,
    address: String,
    now: u64,
) -> Result<CrowdsecLookup, Box<Response>> {
    let reply = app
        .helper
        .call(Call::CrowdsecLookup {
            session: who.session.clone(),
            address: address.clone(),
        })
        .await;
    match reply {
        Ok(Reply::CrowdsecBans { address, bans }) => Ok(CrowdsecLookup {
            address,
            rows: bans
                .into_iter()
                .map(|ban| CrowdsecRow {
                    network: ban.network,
                    lifts: format!("Lifts in {}", span(ban.until.saturating_sub(now))),
                    scenario: ban.scenario,
                    origin: ban.origin,
                })
                .collect(),
            refused: None,
        }),
        Ok(Reply::Invalid { message }) => Ok(CrowdsecLookup {
            address,
            rows: Vec::new(),
            refused: Some(sentence(&message)),
        }),
        Ok(Reply::Denied) => Err(Box::new(see_other("/login", &[]))),
        Ok(other) => Err(Box::new(failure(&format!(
            "the helper replied to a CrowdSec lookup with {other:?}"
        )))),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

/// The Bans page's tab `tab` with `lookup`, an address looked up on the
/// CrowdSec card.
async fn bans_view_looking(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    lookup: Option<String>,
    tab: BansTab,
) -> Response {
    let reply = app
        .helper
        .call(Call::ListBans {
            session: who.session.clone(),
        })
        .await;
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let (banned, points, policy, blocks, auto, countries, locations, crowdsec) = match reply {
        Ok(Reply::Bans {
            banned,
            points,
            policy,
            blocks,
            auto,
            countries,
            locations,
            crowdsec,
        }) => (
            banned, points, policy, blocks, auto, countries, locations, crowdsec,
        ),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a ban list request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let database = database_card(&countries, who, now);
    let countries = countries_card(*countries, who, &app.assets);
    let locations = locations_card(&locations, who, now, database.on_host);
    let looked_up = match lookup {
        Some(address) => match crowdsec_lookup(app, who, address, now).await {
            Ok(found) => Some(found),
            Err(page) => return *page,
        },
        None => None,
    };
    let crowdsec = crowdsec_card(*crowdsec, who, now, looked_up);
    html(&BansPage {
        title: "Bans - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/bans"),
        tabs: BansTab::links(tab),
        showing: match tab {
            BansTab::Bans | BansTab::Attacks => "bans",
            BansTab::Countries => "countries",
            BansTab::Locations => "locations",
            BansTab::Crowdsec => "crowdsec",
        },
        policy: ban_policy(&policy),
        bans_off: policy.max_score == 0,
        notice,
        points: points_rows(&points, &banned, &policy),
        refused: banned.iter().filter(|ban| ban.refused).count(),
        banned: ban_rows(banned),
        can_operate: !matches!(who.role, Role::Viewer),
        can_block: !matches!(who.role, Role::Viewer) && who.accepts_changes(),
        csrf: who.csrf.clone(),
        ban_icon: icons::PROHIBIT,
        points_icon: icons::WARNING,
        blocks: blocks
            .into_iter()
            .map(|block| BlockRow {
                lifts: match block.until {
                    Some(until) => format!("Lifts in {}", span(until.saturating_sub(now))),
                    None => "Stays until lifted".to_owned(),
                },
                timed: block.until.is_some(),
                network: block.network,
                reason: capitalized(&block.reason),
            })
            .collect(),
        auto_block: auto_block_policy(auto, database.on_host),
        block_icon: icons::SHIELD_STAR,
        country_credit: countries.credit,
        countries,
        database,
        locations,
        crowdsec,
    })
}

/// The countries the Countries card charts one by one; the rest are summed.
const COUNTRIES_CHARTED: usize = 9;

/// The Countries card for `view`, as `who` may use it. It suggests listing
/// the country with the most failed sign-ins that is not listed and that no
/// VPN user connected from, when it has at least 10 of them and a tenth of
/// them all.
fn countries_card(view: CountryView, who: &Who, assets: &Assets) -> CountriesCard {
    let names: BTreeMap<String, String> = view.names.into_iter().collect();
    let name_of = |code: &str| match names.get(code) {
        Some(name) => name.clone(),
        None => code.to_owned(),
    };
    let listed: Vec<CountryName> = view
        .listed
        .iter()
        .map(|code| CountryName {
            code: code.clone(),
            name: name_of(code),
            flag: assets.flag(code),
        })
        .collect();
    let mut others: Vec<CountryName> = names
        .iter()
        .filter(|(code, _name)| !view.listed.contains(code))
        .map(|(code, name)| CountryName {
            code: code.clone(),
            name: name.clone(),
            flag: assets.flag(code),
        })
        .collect();
    others.sort_by(|a, b| a.name.cmp(&b.name));
    let countries = |count: usize| match count {
        1 => "1 country".to_owned(),
        count => format!("{count} countries"),
    };
    let pill = match view.rule.as_str() {
        "block" => ("pill-bad", format!("Blocking {}", countries(listed.len()))),
        "allow" => (
            "pill-warn",
            format!("Allowing only {}", countries(listed.len())),
        ),
        _ => ("pill-mute", "Off".to_owned()),
    };
    let (credit, problem) = match &view.database {
        Ok(kind) => (credit_of(kind), None),
        Err(problem) => (
            "",
            Some(format!(
                "No country database could be read: {problem}. Countries cannot be shown or \
                 chosen here."
            )),
        ),
    };
    let total: u64 = view.failed.iter().map(|(_code, count)| count).sum();
    let largest = view.failed.first().map_or(0, |(_code, count)| *count);
    let bar = |label: String, flag: Option<String>, count: u64, listed: bool| CountryBar {
        label,
        flag,
        count,
        share: (count * 100 / largest.max(1)).min(100),
        listed,
    };
    let mut failed: Vec<CountryBar> = view
        .failed
        .iter()
        .take(COUNTRIES_CHARTED)
        .map(|(code, count)| match code {
            Some(code) => bar(
                name_of(code),
                Some(assets.flag(code)),
                *count,
                view.listed.contains(code),
            ),
            None => bar("No country".to_owned(), None, *count, false),
        })
        .collect();
    if let Some(rest) = view.failed.get(COUNTRIES_CHARTED..)
        && !rest.is_empty()
    {
        let label = match rest.len() {
            1 => "1 other country".to_owned(),
            count => format!("{count} other countries"),
        };
        failed.push(bar(
            label,
            None,
            rest.iter().map(|(_code, count)| count).sum(),
            false,
        ));
    }
    let suggestion = if view.rule == "allow" {
        None
    } else {
        view.failed
            .iter()
            .find_map(|(code, count)| match code {
                Some(code)
                    if *count >= 10
                        && !view.listed.contains(code)
                        && !view.connected.contains(code) =>
                {
                    Some((code, count * 100 / total.max(1)))
                }
                Some(_code) => None,
                None => None,
            })
            .filter(|(_code, share)| *share >= 10)
            .map(|(code, share)| CountrySuggestion {
                code: code.clone(),
                name: name_of(code),
                flag: assets.flag(code),
                share,
            })
    };
    let period = match view.hours {
        1 => "the last hour".to_owned(),
        hours if hours > 24 && hours % 24 == 0 => format!("the last {} days", hours / 24),
        hours => format!("the last {hours} hours"),
    };
    CountriesCard {
        can_change: matches!(who.role, Role::Owner)
            && who.accepts_changes()
            && view.database.is_ok()
            && !(view.rule_from_env && view.list_from_env),
        rule_text: match view.rule.as_str() {
            "block" => "Block the listed countries",
            "allow" => "Allow only the listed countries",
            _ => "Off",
        },
        rule: view.rule,
        pill,
        listed,
        others,
        rule_locked: view.rule_from_env,
        list_locked: view.list_from_env,
        problem,
        failed,
        period,
        suggestion,
        credit,
        icon: icons::GLOBE_HEMISPHERE_WEST,
        warning_icon: icons::WARNING,
    }
}

/// When the firewall blocks an address by itself, as the Bans page explains
/// it: on every port in the image, and on a plain host when `on_host` on
/// ocserv's and ocpanel's ports only.
fn auto_block_policy(auto: AutoBlock, on_host: bool) -> String {
    if auto.bans == 0 {
        return "Addresses are blocked only by hand: PANEL_BLOCK_AFTER_BANS is 0.".to_owned();
    }
    let ports = if on_host {
        "on the ports of the VPN, this panel, the user portal and the metrics"
    } else {
        "on every port: the VPN, this panel and the user portal"
    };
    format!(
        "An address the VPN server bans {} times within {} is blocked at the firewall for {}, \
         {ports}.",
        auto.bans,
        span(auto.window),
        span(auto.duration),
    )
}

#[derive(Deserialize)]
struct BlockForm {
    csrf: String,
    network: String,
    /// Hours, or "lifted" for a block that stays until it is lifted.
    duration: String,
    /// "users" when the form is a refused sign-in's on the VPN users page,
    /// which the block returns to.
    #[serde(default)]
    back: String,
    /// The refused sign-in the block handles, which it clears.
    #[serde(default)]
    refusal: Option<u64>,
}

async fn block(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<BlockForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let hours = match form.duration.as_str() {
        "lifted" => None,
        text => match text.parse::<u64>() {
            Ok(hours) => Some(hours),
            Err(error) => return bad_request(&format!("'{text}' is not a duration: {error}")),
        },
    };
    let reply = app
        .helper
        .call(Call::Block {
            session: who.session.clone(),
            csrf: form.csrf,
            network: form.network,
            hours,
            refusal: form.refusal,
        })
        .await;
    let done = match form.back.as_str() {
        "users" => "/users?done=block",
        _bans => "/bans?done=2",
    };
    block_reply(&app, &who, reply, done).await
}

#[derive(Deserialize)]
struct BlockTargetForm {
    csrf: String,
    network: String,
}

async fn unblock(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<BlockTargetForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::Unblock {
            session: who.session.clone(),
            csrf: form.csrf,
            network: form.network,
        })
        .await;
    block_reply(&app, &who, reply, "/bans?done=3").await
}

async fn keep_block(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<BlockTargetForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::KeepBlock {
            session: who.session.clone(),
            csrf: form.csrf,
            network: form.network,
        })
        .await;
    block_reply(&app, &who, reply, "/bans?done=4").await
}

#[derive(Deserialize)]
struct MaxmindKeyForm {
    csrf: String,
    account: String,
    license: String,
}

/// Sends a MaxMind key to the helper, which downloads GeoLite2 with it and
/// keeps the key once MaxMind accepts it.
async fn set_maxmind_key(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<MaxmindKeyForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::SetMaxmindKey {
            session: who.session.clone(),
            csrf: form.csrf,
            account: form.account,
            license: form.license,
        })
        .await;
    block_reply(&app, &who, reply, "/bans/countries?done=6").await
}

#[derive(Deserialize)]
struct MaxmindRemoveForm {
    csrf: String,
}

/// Removes the MaxMind key the panel keeps and its GeoLite2 copy.
async fn remove_maxmind_key(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<MaxmindRemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveMaxmindKey {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    block_reply(&app, &who, reply, "/bans/countries?done=7").await
}

/// The CrowdSec dialog's fields; a field the environment sets is disabled
/// and so missing.
#[derive(Deserialize)]
struct CrowdsecForm {
    csrf: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    ca_file: String,
    #[serde(default)]
    machine_id: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    poll: String,
}

/// Sends this server's CrowdSec settings to the helper.
async fn set_crowdsec(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<CrowdsecForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::SetCrowdsec {
            session: who.session.clone(),
            csrf: form.csrf,
            form: crowdsec::Form {
                url: form.url,
                key: form.key,
                ca_file: form.ca_file,
                machine_id: form.machine_id,
                password: form.password,
                poll: form.poll,
            },
        })
        .await;
    block_reply(&app, &who, reply, "/bans/crowdsec?done=10").await
}

#[derive(Deserialize)]
struct CrowdsecRemoveForm {
    csrf: String,
}

/// Removes the CrowdSec settings saved on this server's panel.
async fn remove_crowdsec(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<CrowdsecRemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveCrowdsec {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    block_reply(&app, &who, reply, "/bans/crowdsec?done=11").await
}

/// Saves the Countries card: the rule, which the form leaves out while the
/// environment sets it, and the countries kept and added, which it marks
/// with `list` unless the environment sets them.
async fn set_countries(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let mut csrf = String::new();
    let mut rule = None;
    let mut list = false;
    let mut countries = Vec::new();
    for (name, value) in form {
        match name.as_str() {
            "csrf" => csrf = value,
            "rule" => rule = Some(value),
            "list" => list = true,
            "country" => {
                if !value.is_empty() {
                    countries.push(value);
                }
            }
            other => {
                return bad_request(&format!("'{other}' is not a field of the country rules"));
            }
        }
    }
    let reply = app
        .helper
        .call(Call::SetCountries {
            session: who.session.clone(),
            csrf,
            rule,
            countries: list.then_some(countries),
        })
        .await;
    block_reply(&app, &who, reply, "/bans/countries?done=5").await
}

#[derive(Deserialize)]
struct LocationsForm {
    csrf: String,
    /// "on" or "off".
    on: String,
    refresh_hours: String,
}

/// Saves the Location checks card, for an owner. The form sends a value
/// the environment sets as it is, which the helper then keeps.
async fn set_locations(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<LocationsForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let on = match form.on.as_str() {
        "on" => true,
        "off" => false,
        other => return bad_request(&format!("'{other}' is not on or off")),
    };
    let reply = app
        .helper
        .call(Call::SetLocationChecks {
            session: who.session.clone(),
            csrf: form.csrf,
            on,
            refresh_hours: form.refresh_hours,
        })
        .await;
    let done = if on {
        "/bans/locations?done=8"
    } else {
        "/bans/locations?done=9"
    };
    block_reply(&app, &who, reply, done).await
}

/// The page after a change to the blocklist: `done` when it was made, else
/// the Bans page with the reason.
async fn block_reply(
    app: &App,
    who: &Who,
    reply: Result<Reply, String>,
    done: &'static str,
) -> Response {
    match reply {
        Ok(Reply::Done) => see_other(done, &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            bans_view(
                app,
                who,
                Some(Notice::refused(sentence(&message))),
                BansTab::of(done),
            )
            .await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a blocklist change with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// How ocserv bans, as the Bans page explains it.
fn ban_policy(policy: &BanPolicy) -> String {
    let points = |count: u64| match count {
        1 => "1 point".to_owned(),
        count => format!("{count} points"),
    };
    if policy.max_score == 0 {
        return "Bans are off: the VPN server's max-ban-score is 0, so no address is ever banned."
            .to_owned();
    }
    format!(
        "An address is banned for {} when its points get to {}. A wrong password adds {} and \
         each connection {}. Points reset after {}.",
        span(policy.ban_seconds),
        policy.max_score,
        points(policy.wrong_password_points),
        points(policy.connection_points),
        span(policy.reset_seconds),
    )
}

/// The bans, highest score first.
fn ban_rows(mut banned: Vec<Ban>) -> Vec<BanRow> {
    banned.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.address.cmp(&b.address))
    });
    banned
        .into_iter()
        .map(|ban| BanRow {
            time_left: match ban.lifts_in {
                Some(seconds) => span(seconds),
                None => "Not reported".to_owned(),
            },
            address: ban.address,
            score: ban.score,
            refused: ban.refused,
        })
        .collect()
}

/// The addresses with points and no ban, most points first. ocserv keeps an
/// unbanned address at 0 points for a while, which is left out.
fn points_rows(points: &[BanPoints], banned: &[Ban], policy: &BanPolicy) -> Vec<PointsRow> {
    let mut rows: Vec<PointsRow> = points
        .iter()
        .filter(|entry| entry.score > 0)
        .filter(|entry| !banned.iter().any(|ban| ban.address == entry.address))
        .map(|entry| PointsRow {
            address: entry.address.clone(),
            score: entry.score,
            share: match policy.max_score {
                0 => 0,
                max => (entry.score.saturating_mul(100) / max).min(100),
            },
            label: format!(
                "{} of the {} points that ban an address",
                entry.score, policy.max_score
            ),
        })
        .collect();
    rows.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.address.cmp(&b.address))
    });
    rows
}

#[derive(Deserialize)]
struct UnbanForm {
    csrf: String,
    address: String,
}

async fn unban(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<UnbanForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::Unban {
            session: who.session.clone(),
            csrf: form.csrf,
            address: form.address,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/bans?done=1", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            bans_view(
                &app,
                &who,
                Some(Notice::refused(sentence(&message))),
                BansTab::Bans,
            )
            .await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a request to lift a ban with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The Sites page: the users and groups that publish networks, the rules
/// between VPN clients and those networks, and why the rules may not do
/// what they say.
#[derive(Template)]
#[template(path = "sites.html")]
struct SitesPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    notes: Vec<SiteNote>,
    sites: Vec<SiteRow>,
    /// The number of sites, with its noun.
    sites_count: String,
    tunnels: Vec<tunnels_page::TunnelRow>,
    /// The dialog that adds a tunnel, for an admin who may.
    dialog: Option<tunnels_page::TunnelDialog>,
    can_operate: bool,
    csrf: String,
    site_icon: &'static str,
    warning_icon: &'static str,
}

/// Something the Sites page notes about connections to the sites.
struct SiteNote {
    class: &'static str,
    text: &'static str,
}

/// A user or group that publishes networks, as the Sites page lists it.
struct SiteRow {
    name: String,
    /// "VPN user" or "Group".
    kind: &'static str,
    /// The settings page that lists its networks.
    settings: String,
    networks: Vec<String>,
    connected: bool,
    egress: bool,
    /// Whether it is a user, whose egress the page can set.
    user: bool,
}

#[derive(Deserialize)]
struct SitesQuery {
    done: Option<u8>,
}

async fn sites_page(
    State(app): State<App>,
    Query(query): Query<SitesQuery>,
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
    let notice = query.done.and_then(|done| match done {
        3 => Some(Notice::done(
            "Turned on: the site's networks connect beyond the VPN.",
        )),
        4 => Some(Notice::done(
            "Turned off: the site's networks stay inside the VPN.",
        )),
        5 => Some(Notice::done("Removed the tunnel and its keys.")),
        _ => None,
    });
    sites_view(&app, &who, notice, None).await
}

/// The Sites page, whose dialog has the tunnel that was `refused`.
async fn sites_view(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    refused: Option<&tunnels_page::Refused>,
) -> Response {
    let reply = app
        .helper
        .call(Call::SiteRules {
            session: who.session.clone(),
        })
        .await;
    let view = match reply {
        Ok(Reply::SiteRules { view }) => view,
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a site rules request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let count = |number: usize, noun: &str| match number {
        1 => format!("1 {noun}"),
        number => format!("{number} {noun}s"),
    };
    let can_operate = !matches!(who.role, Role::Viewer) && who.accepts_changes();
    html(&SitesPage {
        title: "Sites - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/sites"),
        notice,
        notes: site_notes(&view),
        sites_count: count(view.sites.len(), "site"),
        sites: view
            .sites
            .iter()
            .map(|site| SiteRow {
                name: site.name.clone(),
                kind: match site.owner {
                    Owner::User => "VPN user",
                    Owner::Group => "Group",
                },
                settings: match site.owner {
                    Owner::User => format!("/users/{}/settings", site.name),
                    Owner::Group => format!("/groups/{}", site.name),
                },
                networks: site.networks.clone(),
                connected: site.connected,
                egress: site.egress,
                user: site.owner == Owner::User,
            })
            .collect(),
        tunnels: tunnels_page::rows(&view.tunnels),
        dialog: can_operate.then(|| tunnels_page::TunnelDialog::adding(refused)),
        can_operate,
        csrf: who.csrf.clone(),
        site_icon: icons::TREE_STRUCTURE,
        warning_icon: icons::WARNING,
    })
}

/// What the Sites page notes about connections to the sites.
fn site_notes(view: &SitesView) -> Vec<SiteNote> {
    let mut notes = Vec::new();
    if view.split {
        notes.push(SiteNote {
            class: "callout-warn",
            text: "A client sends only the networks in its routes through the tunnel. To connect to \
                   a site's networks, a user or group needs them in its routes.",
        });
    }
    notes
}

#[derive(Deserialize)]
struct SiteEgressForm {
    csrf: String,
    user: String,
    /// "on" or "off".
    on: String,
}

async fn set_site_egress(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<SiteEgressForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let (on, done) = match form.on.as_str() {
        "on" => (true, "/sites?done=3"),
        "off" => (false, "/sites?done=4"),
        other => return bad_request(&format!("'{other}' is neither on nor off")),
    };
    let reply = app
        .helper
        .call(Call::SetSiteEgress {
            session: who.session.clone(),
            csrf: form.csrf,
            user: form.user,
            on,
        })
        .await;
    site_reply(&app, &who, reply, done).await
}

/// The page after a change on the Sites page: `done` once it is made, or
/// the Sites page again with why it was refused or failed.
async fn site_reply(
    app: &App,
    who: &Who,
    reply: Result<Reply, String>,
    done: &'static str,
) -> Response {
    match reply {
        Ok(Reply::Done) => see_other(done, &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message } | Reply::Error { message }) => {
            sites_view(app, who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a site-to-site change with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// An event as the Live events page, the dashboard and the page's script
/// show it.
#[derive(Serialize)]
struct EventRow {
    number: u64,
    /// The event's kind, as [`Class::key`] names it.
    kind: &'static str,
    /// The icon's tone class.
    tone: &'static str,
    icon: &'static str,
    /// Who or what the event is about, in bold: the user, or a banned
    /// address, shown in monospace when `name_mono`.
    name: String,
    name_mono: bool,
    /// The settings page of the VPN user a connection, a location check or
    /// the device check is about.
    user_link: Option<String>,
    /// What happened, as a pill.
    state: VerdictPill,
    /// The details line, each part its own element.
    parts: Vec<RowPart>,
    /// The lines under it: why a sign-in failed, or what a location check
    /// found.
    reasons: Vec<String>,
    /// When it happened, as an RFC 3339 UTC timestamp.
    stamp: String,
    /// The time of day in UTC, hh:mm:ss, which the page's script replaces
    /// with the browser's local time.
    clock: String,
    /// For an intrusion alert, the signature an owner may mute from the
    /// row; none for other events.
    mute: Option<MuteTarget>,
    /// Whether the row is an alert of a muted signature, which the Live
    /// events page hides until an admin shows them.
    muted: bool,
}

/// The signature an intrusion alert's mute button names.
#[derive(Serialize)]
struct MuteTarget {
    sid: u64,
    signature: String,
}

/// One part of an event row's details line.
#[derive(Serialize)]
struct RowPart {
    /// "mono" for an address or a device's name, "place" for a country
    /// with its flag, "score" for a score badge, else "text".
    kind: &'static str,
    /// Words before the part, as "VPN"; empty for none.
    label: &'static str,
    text: String,
    /// A place's flag.
    flag: Option<String>,
    /// A score's level: "ok", "warn" or "bad"; empty for any other part.
    level: &'static str,
}

impl RowPart {
    fn text(text: impl Into<String>) -> RowPart {
        RowPart {
            kind: "text",
            label: "",
            text: text.into(),
            flag: None,
            level: "",
        }
    }

    fn mono(text: impl Into<String>) -> RowPart {
        RowPart {
            kind: "mono",
            ..RowPart::text(text)
        }
    }

    fn place(place: RowPlace) -> RowPart {
        RowPart {
            kind: "place",
            flag: Some(place.flag),
            ..RowPart::text(place.name)
        }
    }

    fn score(badge: ScoreBadge) -> RowPart {
        RowPart {
            kind: "score",
            level: badge.level,
            ..RowPart::text(badge.value.to_string())
        }
    }
}

/// A country as a row shows it: its flag and its name.
#[derive(Serialize)]
struct RowPlace {
    flag: String,
    name: String,
}

/// The countries a response placed addresses in and whose data placed them,
/// or why it placed none when the helper has no country database.
struct Places {
    known: Vec<Place>,
    /// Whose data names the countries: "dbip", "maxmind" or empty.
    credit: &'static str,
    problem: Option<String>,
}

impl Places {
    fn of(reply: Result<Located, String>) -> Places {
        match reply {
            Ok(located) => Places {
                credit: credit_of(&located.database),
                known: located.places,
                problem: None,
            },
            Err(problem) => Places {
                known: Vec::new(),
                credit: "",
                problem: Some(problem),
            },
        }
    }

    /// No countries, for a page that does not show them.
    fn none() -> Places {
        Places {
            known: Vec::new(),
            credit: "",
            problem: None,
        }
    }

    /// The country of `address`, with its flag.
    fn of_address(&self, address: &str, assets: &Assets) -> Option<RowPlace> {
        self.known
            .iter()
            .find(|place| place.address == address)
            .map(|place| RowPlace {
                flag: assets.flag(&place.code),
                name: place.name.clone(),
            })
    }

    /// Why the page shows no countries, as a sentence.
    fn note(&self) -> Option<String> {
        self.problem.as_ref().map(|problem| {
            format!("Countries are not shown. No country database could be read: {problem}.")
        })
    }
}

/// Whose data a country database of the type `database` contains, which a
/// page showing countries credits: "maxmind" for GeoLite2, else "dbip".
fn credit_of(database: &str) -> &'static str {
    if database.starts_with("GeoLite2") {
        "maxmind"
    } else {
        "dbip"
    }
}

/// A text with its first letter capitalized.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// The sign-in methods of a user's sessions as labels, each once and in the
/// order given, as "Password, RADIUS"; empty when none has a label.
fn method_labels<'a>(methods: impl Iterator<Item = &'a str>) -> String {
    let mut labels: Vec<&str> = Vec::new();
    for label in methods.filter_map(method_label) {
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels.join(", ")
}

/// A location check's score as a badge shows it: the number, and its level
/// by the checks' own thresholds, "ok" below the alert, "warn" from the
/// alert, "bad" from the refusal.
#[derive(Serialize)]
struct ScoreBadge {
    value: u32,
    level: &'static str,
}

fn score_badge(score: u32) -> ScoreBadge {
    ScoreBadge {
        value: score,
        level: match score {
            score if score >= location::REFUSE_AT => "bad",
            score if score >= location::ALERT_AT => "warn",
            _below => "ok",
        },
    }
}

/// A location check's reasons, each as its own sentence.
fn reason_lines(reasons: &[String]) -> Vec<String> {
    reasons.iter().map(|reason| capitalized(reason)).collect()
}

/// A location check's verdict as a pill: its word and its pill class.
#[derive(Serialize)]
struct VerdictPill {
    label: &'static str,
    class: &'static str,
}

/// The sign-in methods the panel names: each AUTH_METHOD value ocserv's
/// patched session script reports, with the label an event row shows for
/// it. `ocpanel sign-in-methods` prints the values, which docker-openconnect's
/// tests compare with the ones its patch gives ocserv.
pub const SIGN_IN_METHODS: &[(&str, &str)] = &[
    ("plain", "Password"),
    ("radius", "RADIUS"),
    ("oidc", "Single sign-on"),
    ("certificate", "Certificate"),
    ("certificate+plain", "Certificate and password"),
    ("certificate+radius", "Certificate and RADIUS"),
    ("pam", "PAM"),
    ("certificate+pam", "Certificate and PAM"),
    ("gssapi", "Kerberos"),
];

/// How a session signed in, as an event row labels it, from the
/// AUTH_METHOD ocserv's patched session script reports; none for a method
/// it does not name.
fn method_label(method: &str) -> Option<&'static str> {
    SIGN_IN_METHODS
        .iter()
        .find(|(name, _)| *name == method)
        .map(|(_, label)| *label)
}

/// An intrusion alert's priority as its icon's tone and its pill, 1 the most
/// severe, as Suricata's classification file numbers them.
fn priority_pill(priority: u8) -> (&'static str, VerdictPill) {
    let pill = |label, class| VerdictPill { label, class };
    match priority {
        1 => ("ev-bad", pill("Priority 1", "pill-bad")),
        2 => ("ev-warn", pill("Priority 2", "pill-warn")),
        3 => ("ev-mute", pill("Priority 3", "pill-mute")),
        4 => ("ev-mute", pill("Priority 4", "pill-mute")),
        _ => ("ev-mute", pill("Low priority", "pill-mute")),
    }
}

/// The names in the VPN password file, whose events link to their settings
/// pages; none when the session may not list VPN users.
async fn vpn_user_names(app: &App, who: &Who) -> Result<BTreeSet<String>, String> {
    let listed = app
        .helper
        .call(Call::ListVpnUsers {
            session: who.session.clone(),
        })
        .await;
    match listed {
        Ok(Reply::VpnUsers { users, .. }) => Ok(users.into_iter().map(|user| user.name).collect()),
        Ok(Reply::Denied) => Ok(BTreeSet::new()),
        Ok(other) => Err(format!(
            "the helper replied to a user list request with {other:?}"
        )),
        Err(error) => Err(error),
    }
}

/// What a location check's row says of where the user signed in: "User
/// portal" for the portal, and nothing for the VPN.
fn portal_part(portal: bool) -> Option<RowPart> {
    portal.then(|| RowPart::text("User portal"))
}

/// `logged` as its row shows it, an alert of a signature in `muted` marked
/// as muted; a connection or location-check event about a name in `local`
/// links to that user's settings page.
fn event_row(
    logged: &Logged,
    places: &Places,
    assets: &Assets,
    muted: &BTreeSet<u64>,
    local: &BTreeSet<String>,
) -> EventRow {
    let of_day = logged.event.time % 86_400;
    let pill = |label, class| VerdictPill { label, class };
    let from_parts = |from: Option<&str>| -> Vec<RowPart> {
        let Some(from) = from else {
            return Vec::new();
        };
        let place = places.of_address(from, assets).map(RowPart::place);
        [RowPart::mono(from)].into_iter().chain(place).collect()
    };
    let (kind, tone, icon, name, name_mono, state, parts, reasons) = match &logged.event.what {
        What::Connected {
            user,
            group,
            session,
            from,
            vpn_ipv4,
            vpn_ipv6,
            client,
            method,
            device,
        } => {
            let mut parts = from_parts(from.as_deref());
            if let Some(device) = device {
                parts.extend(device.name.as_deref().map(RowPart::mono));
                parts.extend(device.platform_words().map(RowPart::text));
            }
            parts.extend(method.as_deref().and_then(method_label).map(RowPart::text));
            parts.extend(client.as_deref().map(RowPart::text));
            for (index, address) in [vpn_ipv4, vpn_ipv6].into_iter().flatten().enumerate() {
                parts.push(RowPart {
                    label: if index == 0 { "VPN" } else { "" },
                    ..RowPart::mono(address.as_str())
                });
            }
            parts.extend(
                group
                    .as_ref()
                    .map(|group| RowPart::text(format!("Group {group}"))),
            );
            parts.extend(session.map(|session| RowPart::text(format!("Session {session}"))));
            (
                "connection",
                "ev-ok",
                icons::PLUGS,
                user.clone(),
                false,
                pill("Connected", "pill-ok"),
                parts,
                Vec::new(),
            )
        }
        What::Disconnected {
            user,
            session,
            from,
            seconds,
            received,
            sent,
        } => {
            let mut parts = from_parts(from.as_deref());
            parts.extend(seconds.map(|seconds| RowPart::text(units::span(seconds))));
            parts
                .extend(received.map(|received| {
                    RowPart::text(format!("Received {}", units::amount(received)))
                }));
            parts.extend(sent.map(|sent| RowPart::text(format!("Sent {}", units::amount(sent)))));
            parts.extend(session.map(|session| RowPart::text(format!("Session {session}"))));
            (
                "connection",
                "ev-mute",
                icons::SIGN_OUT,
                user.clone(),
                false,
                pill("Disconnected", "pill-mute"),
                parts,
                Vec::new(),
            )
        }
        What::SignInFailed { user, from } => (
            "failure",
            "ev-warn",
            icons::WARNING,
            if user.is_empty() {
                "No user name".to_owned()
            } else {
                user.clone()
            },
            false,
            pill("Sign-in failed", "pill-warn"),
            from_parts(from.as_deref()),
            logged
                .reason
                .iter()
                .map(|reason| capitalized(reason))
                .collect(),
        ),
        What::Banned {
            address,
            score,
            refused,
        } => (
            "ban",
            "ev-bad",
            icons::PROHIBIT,
            address.clone(),
            true,
            pill("Banned", "pill-bad"),
            places
                .of_address(address, assets)
                .map(RowPart::place)
                .into_iter()
                .chain([RowPart::text(format!("{score} ban points"))])
                .collect(),
            match refused {
                true => Vec::new(),
                false => vec![NOT_REFUSED.to_owned()],
            },
        ),
        What::LocationRefused {
            user,
            from,
            score,
            reasons,
            portal,
        } => (
            "location",
            "ev-bad",
            icons::MAP_PIN,
            user.clone(),
            false,
            pill("Refused", "pill-bad"),
            from_parts(Some(from))
                .into_iter()
                .chain(portal_part(*portal))
                .chain([RowPart::score(score_badge(*score))])
                .collect(),
            reason_lines(reasons),
        ),
        What::LocationFlagged {
            user,
            from,
            score,
            reasons,
            portal,
        } => (
            "location",
            "ev-warn",
            icons::MAP_PIN,
            user.clone(),
            false,
            pill("Flagged", "pill-warn"),
            from_parts(Some(from))
                .into_iter()
                .chain(portal_part(*portal))
                .chain([RowPart::score(score_badge(*score))])
                .collect(),
            reason_lines(reasons),
        ),
        What::LocationUnchecked {
            user,
            from,
            problem,
            portal,
        } => (
            "location",
            "ev-warn",
            icons::WARNING,
            user.clone(),
            false,
            pill("Check failed", "pill-warn"),
            from_parts(from.as_deref())
                .into_iter()
                .chain(portal_part(*portal))
                .collect(),
            vec![capitalized(problem)],
        ),
        What::DeviceRefused {
            user,
            from,
            group,
            reason,
            ended,
        } => (
            "device",
            "ev-bad",
            icons::LAPTOP,
            user.clone(),
            false,
            match ended {
                true => pill("Disconnected", "pill-bad"),
                false => pill("Refused", "pill-bad"),
            },
            from_parts(from.as_deref())
                .into_iter()
                .chain([RowPart::text(format!("Group {group}"))])
                .collect(),
            vec![capitalized(reason)],
        ),
        What::Protection {
            did,
            user,
            admin,
            from,
            detail,
        } => {
            let (tone, state) = match did.is_end() {
                true => ("ev-ok", "pill-ok"),
                false => ("ev-bad", "pill-bad"),
            };
            (
                "protection",
                tone,
                icons::SHIELD_WARNING,
                match user.as_ref().or(admin.as_ref()) {
                    Some(name) => name.clone(),
                    None => "This server".to_owned(),
                },
                false,
                pill(did.label(), state),
                from_parts(from.as_deref())
                    .into_iter()
                    .chain(admin.as_ref().map(|_admin| RowPart::text("Admin")))
                    .collect(),
                vec![capitalized(detail)],
            )
        }
        What::FirewallMatch {
            rule,
            allowed,
            user,
            from,
            to,
            protocol,
            port,
            times,
        } => {
            let mut parts: Vec<RowPart> =
                times_words(*times).map(RowPart::text).into_iter().collect();
            if user.is_some() {
                parts.push(RowPart::mono(from.as_str()));
            }
            parts.push(RowPart {
                label: "To",
                ..RowPart::mono(to.as_str())
            });
            parts.push(RowPart::text(match port {
                Some(port) => format!("{protocol} {port}"),
                None => protocol.clone(),
            }));
            parts.push(RowPart::text(format!("Rule {rule}")));
            let (tone, state) = match allowed {
                true => ("ev-ok", pill("Allowed", "pill-ok")),
                false => ("ev-bad", pill("Denied", "pill-bad")),
            };
            (
                "firewall",
                tone,
                icons::SHIELD_STAR,
                match user {
                    Some(user) => user.clone(),
                    None => from.clone(),
                },
                user.is_none(),
                state,
                parts,
                Vec::new(),
            )
        }
        What::IntrusionAlert {
            sid,
            signature,
            category,
            priority,
            user,
            from,
            from_port,
            to,
            to_port,
            protocol,
            blocked,
            acted,
            times,
        } => {
            let mut parts: Vec<RowPart> =
                times_words(*times).map(RowPart::text).into_iter().collect();
            parts.extend(acted.map(|acted| {
                RowPart::text(match acted {
                    Acted::Disconnected => "User disconnected",
                    Acted::Locked => "User locked",
                })
            }));
            if user.is_some() {
                parts.push(RowPart::mono(crate::ids::endpoint(from, *from_port)));
            }
            parts.extend(places.of_address(from, assets).map(RowPart::place));
            parts.push(RowPart {
                label: "To",
                ..RowPart::mono(crate::ids::endpoint(to, *to_port))
            });
            parts.extend(places.of_address(to, assets).map(RowPart::place));
            parts.push(RowPart::text(protocol.clone()));
            parts.extend(
                category
                    .as_ref()
                    .map(|category| RowPart::text(category.clone())),
            );
            parts.push(RowPart::text(format!("Signature {sid}")));
            let (tone, priority) = priority_pill(*priority);
            let (tone, state) = match blocked {
                true => {
                    parts.push(RowPart::text(priority.label));
                    ("ev-bad", pill("Blocked", "pill-bad"))
                }
                false => (tone, priority),
            };
            (
                "intrusion",
                tone,
                icons::SHIELD_WARNING,
                match user {
                    Some(user) => user.clone(),
                    None => crate::ids::endpoint(from, *from_port),
                },
                user.is_none(),
                state,
                parts,
                vec![signature.clone()],
            )
        }
    };
    let mute = match &logged.event.what {
        What::IntrusionAlert { sid, signature, .. } => Some(MuteTarget {
            sid: *sid,
            signature: signature.clone(),
        }),
        What::Connected { .. }
        | What::Disconnected { .. }
        | What::SignInFailed { .. }
        | What::Banned { .. }
        | What::LocationRefused { .. }
        | What::LocationFlagged { .. }
        | What::LocationUnchecked { .. }
        | What::DeviceRefused { .. }
        | What::Protection { .. }
        | What::FirewallMatch { .. } => None,
    };
    let muted = mute
        .as_ref()
        .is_some_and(|target| muted.contains(&target.sid));
    let user_link = (matches!(kind, "connection" | "location" | "device" | "protection")
        && !logged.event.what.users().is_empty()
        && !name_mono
        && local.contains(&name))
    .then(|| format!("/users/{name}/settings"));
    EventRow {
        number: logged.number,
        kind,
        tone,
        icon,
        name,
        name_mono,
        user_link,
        state,
        parts,
        reasons,
        stamp: clock::rfc3339(logged.event.time),
        clock: format!(
            "{:02}:{:02}:{:02}",
            of_day / 3600,
            of_day % 3600 / 60,
            of_day % 60
        ),
        mute,
        muted,
    }
}

#[derive(Deserialize)]
struct SearchQuery {
    q: Option<String>,
}

/// A hit as the search box's drop-down lists it.
#[derive(Serialize)]
struct SearchRow {
    label: &'static str,
    title: String,
    detail: String,
    href: String,
}

/// What the search box found, best first, and what it could not search.
#[derive(Serialize)]
struct SearchFound {
    hits: Vec<SearchRow>,
    problems: Vec<String>,
}

/// What matches `q` of what the signed-in admin may see, as JSON for the
/// search box's script; nothing for a query of only spaces.
async fn search_json(
    State(app): State<App>,
    Query(query): Query<SearchQuery>,
    headers: HeaderMap,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) if who.landing() == "/" => who,
        Ok(Some(_) | None) => return plain(StatusCode::UNAUTHORIZED, "Sign in to search."),
        Err(error) => return failure(&error),
    };
    let reply = match query.q.as_deref().map(str::trim) {
        Some(typed) if !typed.is_empty() => {
            app.helper
                .call(Call::Search {
                    session: who.session.clone(),
                    query: typed.to_owned(),
                })
                .await
        }
        Some(_) | None => Ok(Reply::Search {
            hits: Vec::new(),
            problems: Vec::new(),
        }),
    };
    let (hits, problems) = match reply {
        Ok(Reply::Search { hits, problems }) => (hits, problems),
        Ok(Reply::Denied) => return plain(StatusCode::UNAUTHORIZED, "Sign in to search."),
        Ok(other) => {
            return failure(&format!("the helper replied to a search with {other:?}"));
        }
        Err(error) => return failure(&error),
    };
    let found = SearchFound {
        hits: hits
            .into_iter()
            .map(|hit| SearchRow {
                label: hit.kind.label(),
                title: hit.title,
                detail: hit.detail,
                href: hit.href,
            })
            .collect(),
        problems: problems.iter().map(|problem| sentence(problem)).collect(),
    };
    match serde_json::to_string(&found) {
        Ok(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(error) => failure(&format!("the search could not be written as JSON: {error}")),
    }
}

#[derive(Deserialize)]
struct RestartForm {
    csrf: String,
}

/// Restarts ocserv on a plain host for an owner, from the Settings page's
/// dialog.
async fn restart_ocserv(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<RestartForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RestartOcserv {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/settings?done=restarted", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Notice::refused(sentence(&message));
            server_settings_view(&app, &who, Some(notice), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a restart of ocserv with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Routes in words: "every network" for the default route or none.
fn routes_text(routes: &[String]) -> String {
    if routes.is_empty() || routes.iter().any(|route| route == "default") {
        "every network".to_owned()
    } else {
        routes.join(", ")
    }
}

/// Download and upload limits with their unit: "Down 50 Mbps, up 10 Mbps".
fn bandwidth_text(download: Option<u64>, upload: Option<u64>) -> String {
    match (download, upload) {
        (None, None) => "No limit".to_owned(),
        (Some(down), Some(up)) => {
            format!("Down {}, up {}", overrides::rate(down), overrides::rate(up))
        }
        (Some(down), None) => format!("Down {}; no upload limit", overrides::rate(down)),
        (None, Some(up)) => format!("Up {}; no download limit", overrides::rate(up)),
    }
}

/// A limit in words.
fn limit_text(limit: Option<u64>) -> String {
    match limit {
        Some(bytes) => overrides::rate(bytes),
        None => "no limit".to_owned(),
    }
}

#[derive(Template)]
#[template(path = "groups.html")]
struct GroupsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    cards: Vec<GroupCard>,
    can_operate: bool,
    /// Whether the admin may offer groups at sign-in: an owner, while
    /// nothing outside the panel sets the offer.
    can_offer: bool,
    /// What sets the groups offered at sign-in, when the panel does not.
    sign_in_locked: Option<String>,
    csrf: String,
    readable: bool,
    group_icon: &'static str,
}

/// A group as the Groups page shows it.
struct GroupCard {
    name: String,
    members: String,
    own: bool,
    tunnel: String,
    dns: String,
    bandwidth: String,
    restricted: &'static str,
    /// Whether and under what name the sign-in form offers the group.
    sign_in: String,
    offered: bool,
    /// The name the sign-in form shows for the group; empty for its own.
    label: String,
    /// Whether no enabled allow rule takes traffic from the group.
    uncovered: bool,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    /// Newest first.
    rows: Vec<AuditRow>,
    /// The link to the newest entries, when this page shows older ones.
    newer: Option<String>,
    /// The link to the next older entries, if there are any.
    older: Option<String>,
    /// The filter as the form shows it.
    q: String,
    pattern: String,
    who: String,
    action: String,
    result: String,
    from: String,
    to: String,
    /// Why the pattern could not be read, shown under its field.
    pattern_error: Option<String>,
    /// The guide to the pattern syntax.
    pattern_guide: String,
    /// Every actor and action the log names, for the Who and Action menus.
    actors: Vec<String>,
    actions: Vec<String>,
    /// How many lines the filter matches, in words.
    matching: String,
    /// Whether any filter is set, which offers Clear.
    filtered: bool,
    /// The CSV export of every line the filter matches.
    csv: String,
}

/// An audit log line as the Audit log page shows it.
struct AuditRow {
    /// RFC 3339 UTC, for the page's script.
    stamp: String,
    /// The date and time in UTC, for a browser without the script.
    clock: String,
    /// Shortened to the longest name an account can have.
    actor: String,
    /// How long the name was, when it is shortened.
    actor_note: Option<String>,
    from: String,
    action: String,
    result: &'static str,
    result_class: &'static str,
    /// The detail's lines, each capitalized.
    detail: Vec<String>,
}

/// The Audit log page's address: the page to start from, and the filter,
/// each field empty or absent when unset.
#[derive(Deserialize, Default)]
struct AuditQuery {
    before: Option<u64>,
    #[serde(default)]
    q: String,
    #[serde(default)]
    pattern: String,
    #[serde(default)]
    who: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    result: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
}

impl AuditQuery {
    /// The filter the address names, or why it cannot be one.
    fn filter(&self) -> Result<crate::audit::Filter, String> {
        let set = |value: &str| (!value.trim().is_empty()).then(|| value.trim().to_owned());
        let day = |value: &str, name: &str| match set(value) {
            Some(day) if is_day(&day) => Ok(Some(day)),
            Some(other) => Err(format!("'{other}' is not a date for {name}")),
            None => Ok(None),
        };
        Ok(crate::audit::Filter {
            text: self.q.trim().to_owned(),
            pattern: self.pattern.trim().to_owned(),
            actor: set(&self.who),
            action: set(&self.action),
            result: match self.result.as_str() {
                "" => None,
                "allowed" => Some(Outcome::Allowed),
                "denied" => Some(Outcome::Denied),
                other => return Err(format!("'{other}' is not a result")),
            },
            from: day(&self.from, "from")?,
            to: day(&self.to, "to")?,
        })
    }

    /// The filter's fields as a query, with `before` when given, starting
    /// with "?" unless empty.
    fn query(&self, before: Option<u64>) -> String {
        let mut pairs: Vec<String> = [
            ("q", &self.q),
            ("pattern", &self.pattern),
            ("who", &self.who),
            ("action", &self.action),
            ("result", &self.result),
            ("from", &self.from),
            ("to", &self.to),
        ]
        .into_iter()
        .filter(|(_name, value)| !value.trim().is_empty())
        .map(|(name, value)| format!("{name}={}", crate::totp::percent_encode(value.trim())))
        .collect();
        if let Some(before) = before {
            pairs.push(format!("before={before}"));
        }
        match pairs.is_empty() {
            true => String::new(),
            false => format!("?{}", pairs.join("&")),
        }
    }
}

/// Whether `text` is a date as YYYY-MM-DD.
fn is_day(text: &str) -> bool {
    text.len() == 10
        && text.char_indices().all(|(index, character)| match index {
            4 | 7 => character == '-',
            _digit => character.is_ascii_digit(),
        })
}

/// A page of the audit log's lines `filter` matches from `before`, with the
/// survey when `survey`: the lines, the `before` of the next older page, the
/// survey, and why the filter's pattern could not be read when it could not.
type AuditLines = (
    Vec<Record>,
    Option<u64>,
    Option<crate::audit::Survey>,
    Option<String>,
);

/// [`AuditLines`] from the helper; else the page to reply with.
async fn audit_lines(
    app: &App,
    who: &Who,
    before: Option<u64>,
    filter: crate::audit::Filter,
    survey: bool,
) -> Result<AuditLines, Box<Response>> {
    let reply = app
        .helper
        .call(Call::ListAudit {
            session: who.session.clone(),
            before,
            filter,
            survey,
        })
        .await;
    match reply {
        Ok(Reply::Audit {
            records,
            older,
            survey,
            refused,
        }) => Ok((records, older, survey, refused)),
        Ok(Reply::Denied) => Err(Box::new(see_other("/login", &[]))),
        Ok(Reply::Invalid { message }) => {
            Err(Box::new(plain(StatusCode::FORBIDDEN, &sentence(&message))))
        }
        Ok(other) => Err(Box::new(failure(&format!(
            "the helper replied to an audit log request with {other:?}"
        )))),
        Err(error) => Err(Box::new(failure(&error))),
    }
}

/// The Audit log page: a page of the helper's audit log lines the filter
/// in the address matches, newest first, for owners.
async fn audit_page(
    State(app): State<App>,
    Query(query): Query<AuditQuery>,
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
    let filter = match query.filter() {
        Ok(filter) => filter,
        Err(problem) => return bad_request(&problem),
    };
    let (records, older, survey, refused) =
        match audit_lines(&app, &who, query.before, filter.clone(), true).await {
            Ok(found) => found,
            Err(page) => return *page,
        };
    let survey = match survey {
        Some(survey) => survey,
        None => return failure("the helper sent the audit log without its count"),
    };
    let base = query.query(None);
    html(&AuditPage {
        title: "Audit log - OpenConnect admin",
        page: app.links(),
        shell: shell(&app, &who, "/audit"),
        rows: records.into_iter().map(audit_row).collect(),
        newer: query.before.map(|_| format!("/audit{base}")),
        older: older.map(|before| format!("/audit{}", query.query(Some(before)))),
        filtered: filter != crate::audit::Filter::default(),
        matching: match (&refused, survey.matching) {
            (Some(_refused), _count) => String::new(),
            (None, 1) => "1 matching line".to_owned(),
            (None, count) => format!("{count} matching lines"),
        },
        csv: format!("/audit.csv{base}"),
        actors: survey.actors,
        actions: survey.actions,
        q: query.q.clone(),
        pattern: query.pattern.clone(),
        pattern_error: refused.map(|reason| sentence(&reason)),
        pattern_guide: format!("{DOCS}docs/how-to/search-the-audit-log-with-a-pattern/"),
        who: query.who.clone(),
        action: query.action.clone(),
        result: query.result.clone(),
        from: query.from.clone(),
        to: query.to.clone(),
    })
}

/// The first characters a spreadsheet may read a formula from: the signs that
/// begin one, their full-width forms, and the tab and line breaks it can drop
/// from in front of one.
const FORMULA_STARTS: [char; 11] = [
    '=', '+', '-', '@', '\t', '\r', '\n', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
];

/// `field` as one CSV field: quoted, with its quotes doubled, and with a
/// leading ' when it starts as a spreadsheet formula would.
fn csv_field(field: &str) -> String {
    let field = match field.starts_with(FORMULA_STARTS) {
        true => format!("'{field}"),
        false => field.to_owned(),
    };
    format!("\"{}\"", field.replace('"', "\"\""))
}

/// Every audit log line the filter in the address matches, newest first, as
/// a CSV file to download, for owners.
async fn audit_csv(
    State(app): State<App>,
    Query(query): Query<AuditQuery>,
    headers: HeaderMap,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) if who.landing() == "/" => who,
        Ok(Some(_) | None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let filter = match query.filter() {
        Ok(filter) => filter,
        Err(problem) => return bad_request(&problem),
    };
    let mut csv = String::from("Time,Who,From,Action,Result,Detail\r\n");
    let mut before = None;
    loop {
        let (records, older, _survey, refused) =
            match audit_lines(&app, &who, before, filter.clone(), false).await {
                Ok(found) => found,
                Err(page) => return *page,
            };
        if let Some(reason) = refused {
            return bad_request(&sentence(&reason));
        }
        for record in records {
            let result = match record.result {
                Outcome::Allowed => "Allowed",
                Outcome::Denied => "Denied",
            };
            let fields = [
                record.time.as_str(),
                &record.actor,
                &record.from,
                &record.action,
                result,
                &record.detail,
            ];
            let line: Vec<String> = fields.iter().map(|field| csv_field(field)).collect();
            csv.push_str(&line.join(","));
            csv.push_str("\r\n");
        }
        match older {
            Some(older) => before = Some(older),
            None => break,
        }
    }
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"audit.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

fn audit_row(record: Record) -> AuditRow {
    let (result, result_class) = match record.result {
        Outcome::Allowed => ("Allowed", "pill-ok"),
        Outcome::Denied => ("Denied", "pill-bad"),
    };
    let length = record.actor.chars().count();
    let (actor, actor_note) = if length > store::MAX_NAME_LEN {
        let start: String = record.actor.chars().take(store::MAX_NAME_LEN).collect();
        (
            format!("{start}\u{2026}"),
            Some(format!("Shortened from {length} characters")),
        )
    } else {
        (record.actor, None)
    };
    AuditRow {
        clock: utc_text(&record.time),
        stamp: record.time,
        actor,
        actor_note,
        from: record.from,
        action: record.action,
        result,
        result_class,
        detail: record.detail.lines().map(capitalized).collect(),
    }
}

/// An RFC 3339 UTC time as a page shows it before its script runs.
fn utc_text(rfc3339: &str) -> String {
    rfc3339
        .replacen('T', " ", 1)
        .trim_end_matches('Z')
        .to_owned()
}

/// A time on a page: RFC 3339 for the page's script, which shows it in the
/// browser's time zone, and the date and time in UTC until it runs.
#[derive(Clone)]
struct Stamp {
    iso: String,
    text: String,
}

fn stamp(time: u64) -> Stamp {
    let iso = clock::rfc3339(time);
    Stamp {
        text: utc_text(&iso),
        iso,
    }
}

#[derive(Template)]
#[template(path = "admins.html")]
struct AdminsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    summary: String,
    notice: Option<Notice>,
    /// The one-time password a change set, shown once.
    handover: Option<Handover>,
    rows: Vec<AdminRow>,
    roles: &'static [RoleOption],
    csrf: String,
    warning_icon: &'static str,
    copy_icon: &'static str,
    /// Whether the location checks are on, which the vacation action
    /// needs, and the first and last day a vacation may end on.
    locations_on: bool,
    vacation_from: String,
    vacation_to: String,
    /// A link invitation made just now, shown once.
    invitation: Option<identity_pages::InvitationShown>,
    /// Whether any identity provider, or Cloudflare Access in front of the
    /// panel, signs admins in, so link invitations have a use.
    providers_on: bool,
}

struct Handover {
    name: String,
    password: String,
}

struct RoleOption {
    value: &'static str,
    label: &'static str,
}

/// The roles in the order the Admins page offers them, least first.
const ROLE_OPTIONS: [RoleOption; 3] = [
    RoleOption {
        value: "viewer",
        label: "Viewer",
    },
    RoleOption {
        value: "operator",
        label: "Operator",
    },
    RoleOption {
        value: "owner",
        label: "Owner",
    },
];

fn role_value(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Operator => "operator",
        Role::Viewer => "viewer",
    }
}

fn role_of(value: &str) -> Option<Role> {
    match value {
        "owner" => Some(Role::Owner),
        "operator" => Some(Role::Operator),
        "viewer" => Some(Role::Viewer),
        _ => None,
    }
}

/// An admin as the Admins page shows it.
struct AdminRow {
    name: String,
    initials: String,
    /// Whether this is the signed-in admin, whose account only another
    /// owner changes.
    is_self: bool,
    role: &'static str,
    role_value: &'static str,
    status: &'static str,
    status_class: &'static str,
    status_note: Option<String>,
    locked: bool,
    second_factor: bool,
    /// The admin's second factors in words: "App", "2 passkeys", "App and
    /// 1 passkey".
    factors: String,
    added: Stamp,
    last_login: Option<Stamp>,
    /// The last day of the admin's vacation, while it lasts.
    vacation: Option<String>,
    /// The provider accounts linked to the admin's, and their providers'
    /// names in a list.
    linked: Vec<identity_pages::LinkedRow>,
    linked_names: String,
    /// The provider whose groups set the admin's role, while they do.
    role_from: Option<String>,
}

/// An admin's second factors in words, for the Admins page.
fn factors_text(app: bool, passkeys: usize) -> String {
    let keys = match passkeys {
        1 => "1 passkey".to_owned(),
        count => format!("{count} passkeys"),
    };
    match (app, passkeys) {
        (true, 0) => "App".to_owned(),
        (true, _) => format!("App and {keys}"),
        (false, 0) => "None".to_owned(),
        (false, _) => keys,
    }
}

fn admin_row(
    admin: AdminSummary,
    me: &str,
    now: u64,
    providers: &identity_pages::Options,
) -> AdminRow {
    let linked = identity_pages::linked_rows(&admin.identities, providers);
    let mut names: Vec<&str> = Vec::new();
    for row in &linked {
        if !names.contains(&row.provider.as_str()) {
            names.push(&row.provider);
        }
    }
    let linked_names = names.join(", ");
    let role_from = admin
        .role_from
        .as_deref()
        .map(|id| identity_pages::provider_name(id, providers));
    let (status, status_class, status_note) = match admin.locked_until {
        Some(until) => (
            "Locked",
            "pill-bad",
            Some(format!("Lifts in {}", span(until.saturating_sub(now)))),
        ),
        None if admin.must_change_password => (
            "One-time password",
            "pill-warn",
            Some("Not replaced yet".to_owned()),
        ),
        None => ("Active", "pill-ok", None),
    };
    AdminRow {
        initials: admin
            .name
            .chars()
            .take(2)
            .collect::<String>()
            .to_uppercase(),
        is_self: admin.name == me,
        role: role_name(admin.role),
        role_value: role_value(admin.role),
        status,
        status_class,
        status_note,
        locked: admin.locked_until.is_some(),
        second_factor: admin.second_factor,
        factors: factors_text(admin.authenticator_app, admin.passkeys),
        added: stamp(admin.created),
        last_login: admin.last_login.map(stamp),
        vacation: admin.vacation_until.map(vacation_last_day),
        linked,
        linked_names,
        role_from,
        name: admin.name,
    }
}

/// How many admins of each role there are, in words.
fn admins_summary(admins: &[AdminSummary]) -> String {
    let counted: Vec<String> = [Role::Owner, Role::Operator, Role::Viewer]
        .into_iter()
        .filter_map(|role| {
            let word = role_value(role);
            match admins.iter().filter(|admin| admin.role == role).count() {
                0 => None,
                1 => Some(format!("1 {word}")),
                count => Some(format!("{count} {word}s")),
            }
        })
        .collect();
    match counted.split_last() {
        None => "No admins".to_owned(),
        Some((last, [])) => capitalized(last),
        Some((last, rest)) => capitalized(&format!("{} and {last}", rest.join(", "))),
    }
}

#[derive(Deserialize)]
struct AdminsQuery {
    done: Option<String>,
}

async fn admins_page(
    State(app): State<App>,
    Query(query): Query<AdminsQuery>,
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
        Some("role") => Some(Notice::done("Changed the role.")),
        Some("second_factor") => Some(Notice::done(
            "Removed their second factors and ended their sessions.",
        )),
        Some("unlock") => Some(Notice::done("Unlocked the admin.")),
        Some("remove") => Some(Notice::done("Removed the admin and ended their sessions.")),
        Some("vacation") => Some(Notice::done("Saved the vacation.")),
        Some("unlinked") => Some(Notice::done("Unlinked the account.")),
        Some(_) | None => None,
    };
    admins_view(&app, &who, notice, None).await
}

/// The Admins page: every admin account, with the changes an owner can
/// make to each other one.
async fn admins_view(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    handover: Option<Handover>,
) -> Response {
    admins_view_with(app, who, notice, handover, None).await
}

/// The Admins page, with the link invitation made just now when there is
/// one to show.
async fn admins_view_with(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    handover: Option<Handover>,
    invitation: Option<identity_pages::InvitationShown>,
) -> Response {
    let reply = app
        .helper
        .call(Call::ListAdmins {
            session: who.session.clone(),
        })
        .await;
    let (admins, locations_on) = match reply {
        Ok(Reply::Admins {
            admins,
            locations_on,
        }) => (admins, locations_on),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            return plain(StatusCode::FORBIDDEN, &sentence(&message));
        }
        Ok(other) => {
            return failure(&format!(
                "the helper replied to an admin list request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let (vacation_from, vacation_to) = vacation_range(now);
    let providers = match identity_pages::sign_in_options(app).await {
        Ok(providers) => providers,
        Err(response) => return *response,
    };
    html(&AdminsPage {
        title: "Admins - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/admins"),
        summary: admins_summary(&admins),
        notice,
        handover,
        invitation,
        providers_on: !providers.is_empty() || app.access.is_some(),
        rows: admins
            .into_iter()
            .map(|admin| admin_row(admin, &who.name, now, &providers))
            .collect(),
        roles: &ROLE_OPTIONS,
        csrf: who.csrf.clone(),
        warning_icon: icons::WARNING,
        copy_icon: icons::COPY,
        locations_on,
        vacation_from,
        vacation_to,
    })
}

#[derive(Deserialize)]
struct AdminForm {
    csrf: String,
    change: String,
    name: String,
    #[serde(default)]
    role: String,
}

async fn change_admin(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<AdminForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let AdminForm {
        csrf,
        change,
        name,
        role,
    } = form;
    let target = name.to_ascii_lowercase();
    let (change, done) = match (change.as_str(), role_of(&role)) {
        ("add", Some(role)) => (AdminChange::Add { name, role }, "/admins"),
        ("role", Some(role)) => (AdminChange::SetRole { name, role }, "/admins?done=role"),
        ("add" | "role", None) => return bad_request(&format!("'{role}' is not a role")),
        ("password", _) => (AdminChange::ResetPassword { name }, "/admins"),
        ("second_factor", _) => (
            AdminChange::ResetSecondFactor { name },
            "/admins?done=second_factor",
        ),
        ("unlock", _) => (AdminChange::Unlock { name }, "/admins?done=unlock"),
        ("remove", _) => (AdminChange::Remove { name }, "/admins?done=remove"),
        (other, _) => return bad_request(&format!("'{other}' is not a change to an admin")),
    };
    let added = matches!(change, AdminChange::Add { .. });
    let reply = app
        .helper
        .call(Call::ChangeAdmin {
            session: who.session.clone(),
            csrf,
            change,
        })
        .await;
    match reply {
        Ok(Reply::AdminChanged {
            one_time_password: Some(password),
        }) => {
            let notice = Notice::done(&if added {
                format!("Added {target}.")
            } else {
                format!("Replaced {target}'s password and ended their sessions.")
            });
            let handover = Handover {
                name: target,
                password: password.0,
            };
            admins_view(&app, &who, Some(notice), Some(handover)).await
        }
        Ok(Reply::AdminChanged {
            one_time_password: None,
        }) => see_other(done, &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            admins_view(&app, &who, Some(Notice::refused(sentence(&message))), None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change to an admin with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "certificates.html")]
struct CertificatesPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    /// Each standing's pill, with what stands so.
    legend: Vec<(Grade, &'static str)>,
    cards: Vec<CertificateCard>,
    /// Whether an owner can replace the VPN users' CA, or retire the CA a
    /// replacement waits for, each from a dialog on the page.
    can_replace: bool,
    can_retire: bool,
    /// Whether an owner can email the VPN users with no certificate from the
    /// new CA a link to the portal's page that gives them one.
    can_email_links: bool,
    /// The key a new CA is made on.
    new_ca_key: Grade,
    /// For the retire dialog, the VPN users with no certificate from the new
    /// CA yet, in a sentence.
    ca_left: Option<String>,
    /// The key a new failover CA is made on, while an owner on the primary
    /// can replace the failover CA from a dialog on the page.
    failover_key: Option<Grade>,
    /// The key a new VPN server key is made on, while an owner can make
    /// one, and whether an owner can switch the server to a new key that
    /// waits, each from a dialog on the page.
    server_key: Option<Grade>,
    can_switch: bool,
    /// The kinds of key a CA replacing the image's may be made on, the
    /// classical one first, while an owner can replace it from a dialog on
    /// the page; none otherwise.
    image_ca_kinds: Vec<CaKindChoice>,
    /// Whether an owner can retire the image's CA for the one that waits,
    /// from a dialog on the page.
    can_retire_image_ca: bool,
    /// Whether the VPN users' CA, the VPN server's key or the image's CA that
    /// waits has an ML-DSA key, so that the dialog that moves to it warns
    /// and asks for acceptance.
    client_ca_next_ml_dsa: bool,
    server_next_ml_dsa: bool,
    image_ca_next_ml_dsa: bool,
    /// Who no kit or portal page has given the image's new CA, in a
    /// sentence, for that dialog.
    image_ca_left: Option<String>,
    /// The kind of key a new panel key is made on, graded, while an owner
    /// can give the panel one from a dialog on the page.
    panel_key: Option<Grade>,
    /// The help dialogs the page's advisory and interim pills open.
    helps: Vec<HelpDialog>,
    icon: &'static str,
    /// The key exchange of ocpanel's TLS and of ocserv's.
    exchange: Vec<ExchangeRow>,
    /// The groups the connected sessions' TLS uses, with how many use each,
    /// or why the sessions could not be listed.
    session_groups: Result<Vec<(u64, Grade)>, String>,
    key_icon: &'static str,
    /// How many of the VPN users' certificates that sign in have each kind
    /// of key, and for each one that cannot be read, its user and why.
    client_keys: Vec<(u64, Grade)>,
    unreadable_keys: Vec<String>,
    /// The VPN users' client certificates, newest first.
    clients: Vec<ClientRow>,
    /// The VPN users a certificate can be issued for; none for a viewer.
    users: Vec<String>,
    /// The validity of a new certificate, in days.
    days: u64,
    /// On a plain host, the lines ocserv.conf needs for certificate sign-in,
    /// one to a line; empty in the image.
    ca_lines: String,
    can_operate: bool,
    csrf: String,
}

/// A kind of key the dialog that replaces the image's CA offers.
struct CaKindChoice {
    /// The value its form sends, as CERT_KEY_TYPE names the kind.
    setting: &'static str,
    /// The kind's name and its standing.
    grade: Grade,
    /// Whether it is an ML-DSA kind, whose certificates some browsers that
    /// open the panel and the portal cannot verify yet.
    ml_dsa: bool,
}

/// A VPN user's client certificate as the Certificates page lists it.
struct ClientRow {
    serial: String,
    /// The first eight digits of the serial number, enough to tell the
    /// certificates on the page apart.
    serial_short: String,
    user: String,
    groups: String,
    /// How its key came to be.
    key: &'static str,
    /// Its key graded, or why its certificate cannot be read.
    grade: Result<Grade, String>,
    until: Stamp,
    state: String,
    state_class: &'static str,
    /// Whether it still signs in, so that it can be renewed or revoked.
    active: bool,
}

/// An algorithm as the page shows it: its name, and how it stands in words
/// with the class and icon of the pill that shows that.
struct Grade {
    label: String,
    standing: &'static str,
    class: &'static str,
    icon: &'static str,
    /// The dialog its pill opens with help to move off the key, and the
    /// summary its tooltip gives; none for a pill that opens nothing.
    help: Option<&'static str>,
    tip: &'static str,
}

fn grade(graded: &Graded) -> Grade {
    Grade {
        label: graded.label.clone(),
        ..standing_pill(graded.standing)
    }
}

/// The pill that shows `standing`, with no algorithm named: a green check
/// for post-quantum, a blue information sign for interim, an amber warning
/// for an advisory.
fn standing_pill(standing: Standing) -> Grade {
    let (class, icon) = match standing {
        Standing::PostQuantum => ("pill-ok", icons::CHECK_CIRCLE),
        Standing::Interim => ("pill-info", icons::INFO),
        Standing::Advisory => ("pill-warn", icons::WARNING),
    };
    Grade {
        label: String::new(),
        standing: standing.label(),
        class,
        icon,
        help: None,
        tip: "",
    }
}

/// The base address of ocpanel's documentation.
const DOCS: &str = "https://docs.ocpanel.app/";

/// What a standing pill's help is about. Each topic has one dialog on the
/// page, which every pill on it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HelpTopic {
    ServerKey,
    ImageCa,
    PanelKey,
    AppsKey,
    Own,
    ClientCa,
    ClientKey,
    Failover,
    ServerGroups,
    Sessions,
}

impl HelpTopic {
    /// The id of the topic's dialog.
    fn dialog(self) -> &'static str {
        match self {
            HelpTopic::ServerKey => "help-server-key",
            HelpTopic::ImageCa => "help-image-ca",
            HelpTopic::PanelKey => "help-panel-key",
            HelpTopic::AppsKey => "help-apps-key",
            HelpTopic::Own => "help-own",
            HelpTopic::ClientCa => "help-client-ca",
            HelpTopic::ClientKey => "help-client-key",
            HelpTopic::Failover => "help-failover",
            HelpTopic::ServerGroups => "help-server-groups",
            HelpTopic::Sessions => "help-sessions",
        }
    }

    /// The one line a pill's tooltip gives.
    fn tip(self) -> &'static str {
        match self {
            HelpTopic::ServerKey => {
                "New key moves the VPN server to a new key, with both pins first"
            }
            HelpTopic::ImageCa => {
                "Replace makes a new CA, offered beside this one until you retire it"
            }
            HelpTopic::PanelKey => "New key gives the panel a new key from the image's CA",
            HelpTopic::AppsKey => "CERT_KEY_TYPE sets the kind of the web apps' key",
            HelpTopic::Own => "Ask your CA or vendor for a new certificate",
            HelpTopic::ClientCa => "Replace makes a new CA for VPN users' certificates",
            HelpTopic::ClientKey => "Issue the user a new key file, then revoke this certificate",
            HelpTopic::Failover => "Replace moves the cluster to a new CA with no gap in failover",
            HelpTopic::ServerGroups => {
                "ocserv needs a GnuTLS with ML-KEM, and priorities that enable it"
            }
            HelpTopic::Sessions => "A session uses ML-KEM when its client offers it",
        }
    }
}

/// `pill` opening the help of `topic`, which `topics` then contains, when it
/// is advisory or interim; a post-quantum pill opens nothing.
fn helped(
    mut pill: Grade,
    topic: HelpTopic,
    topics: &mut std::collections::BTreeSet<HelpTopic>,
) -> Grade {
    if matches!(pill.class, "pill-warn" | "pill-info") {
        pill.help = Some(topic.dialog());
        pill.tip = topic.tip();
        topics.insert(topic);
    }
    pill
}

/// The help topics of a certificate card in `slot`'s key and signature
/// pills: the admin's own certificate is theirs to replace.
fn card_topics(slot: Slot, brought: bool) -> (HelpTopic, HelpTopic) {
    if brought {
        return (HelpTopic::Own, HelpTopic::Own);
    }
    match slot {
        Slot::VpnServer | Slot::VpnServerNext => (HelpTopic::ServerKey, HelpTopic::ImageCa),
        Slot::ImageCa | Slot::ImageCaNext => (HelpTopic::ImageCa, HelpTopic::ImageCa),
        Slot::Panel => (HelpTopic::PanelKey, HelpTopic::ImageCa),
        Slot::Portal | Slot::DeviceCa => (HelpTopic::Own, HelpTopic::Own),
        Slot::WebApps => (HelpTopic::AppsKey, HelpTopic::ImageCa),
        Slot::ClientCa | Slot::ClientCaNext => (HelpTopic::ClientCa, HelpTopic::ClientCa),
        Slot::FailoverCa | Slot::FailoverMember => (HelpTopic::Failover, HelpTopic::Failover),
    }
}

/// The steps the Keys and certificates page offers now, by whether the
/// dialog that takes each one is on it.
#[derive(Clone, Copy)]
struct PageSteps {
    server_prepare: bool,
    server_switch: bool,
    image_replace: bool,
    image_retire: bool,
    panel_key: bool,
    client_replace: bool,
    client_retire: bool,
    failover_replace: bool,
    on_host: bool,
}

/// A help dialog as the page shows it.
struct HelpDialog {
    id: &'static str,
    title: &'static str,
    text: String,
    /// The page's dialog that takes the step, and the button's words.
    action: Option<(&'static str, &'static str)>,
    /// A page of the panel that takes it, and the link's words.
    link: Option<(&'static str, &'static str)>,
    /// The documentation's section on it, and its title.
    wiki: String,
    wiki_title: &'static str,
}

/// A help dialog's title and text, the dialog and the panel page that take
/// its step, each with its words, its guide section's anchor and title.
type HelpParts = (
    &'static str,
    String,
    Option<(&'static str, &'static str)>,
    Option<(&'static str, &'static str)>,
    &'static str,
    &'static str,
);

/// The dialog of `topic`, with the step `steps` offers for it; `priorities`
/// names where ocserv's TLS priorities are set.
fn help_dialog(topic: HelpTopic, steps: &PageSteps, priorities: &str) -> HelpDialog {
    let pick = |first: (bool, &'static str, &'static str),
                then: (bool, &'static str, &'static str)| {
        [first, then]
            .into_iter()
            .find(|(offered, _dialog, _words)| *offered)
            .map(|(_offered, dialog, words)| (dialog, words))
    };
    let (title, text, action, link, anchor, wiki_title): HelpParts = match topic {
        HelpTopic::ServerKey => (
            "Move the VPN server to a new key",
            "New key makes a key on the kind CERT_KEY_TYPE names, with a certificate from the \
             image's CA. Kits and the portal give both pins until Switch moves ocserv to it."
                .to_owned(),
            pick(
                (steps.server_prepare, "server-key-prepare-dialog", "New key"),
                (steps.server_switch, "server-key-switch-dialog", "Switch"),
            ),
            None,
            "the-vpn-servers-key-in-the-image",
            "The VPN server's key in the image",
        ),
        HelpTopic::ImageCa => (
            "Replace the certificate authority",
            "Replace makes a new CA on the kind of key you pick, classical or ML-DSA, which kits, \
             the portal and this page offer beside the old one. After Retire, the VPN server's, \
             the panel's and the web apps' certificates come from it."
                .to_owned(),
            pick(
                (steps.image_replace, "image-ca-replace-dialog", "Replace"),
                (steps.image_retire, "image-ca-retire-dialog", "Retire"),
            ),
            None,
            "the-images-ca",
            "The image's CA",
        ),
        HelpTopic::PanelKey => (
            "Give the panel a new key",
            "New key makes a key on the kind CERT_KEY_TYPE names, or P-384 when that is \
             ML-DSA, which not every browser takes, with a certificate from the image's CA, and \
             the panel serves it at once."
                .to_owned(),
            steps.panel_key.then_some(("panel-key-dialog", "New key")),
            None,
            "the-panels-key-in-the-image",
            "The panel's key in the image",
        ),
        HelpTopic::AppsKey => (
            "Give the web apps a new key",
            "Set CERT_KEY_TYPE to another kind of key and start the container again. The web \
             apps then get a new key of that kind, or a P-384 one when it is ML-DSA, which not \
             every browser takes, with new certificates from the image's CA."
                .to_owned(),
            None,
            None,
            "the-web-apps-key-in-the-image",
            "The web apps' key in the image",
        ),
        HelpTopic::Own => (
            "Your own certificate",
            "The panel does not replace a certificate you brought. Ask your CA or vendor for \
             ML-DSA, or for P-384, P-521 or RSA 3072 meanwhile."
                .to_owned(),
            None,
            None,
            "your-own-certificates",
            "Your own certificates",
        ),
        HelpTopic::ClientCa => (
            "Replace the VPN users' CA",
            "Replace makes a new CA on the kind CERT_KEY_TYPE names. Both sign users in until \
             you retire the old one, and users take key files from the new one on the portal."
                .to_owned(),
            pick(
                (steps.client_replace, "ca-replace-dialog", "Replace"),
                (steps.client_retire, "ca-retire-dialog", "Retire"),
            ),
            None,
            "vpn-users-certificates",
            "VPN users' certificates",
        ),
        HelpTopic::ClientKey => (
            "Give a VPN user a new key",
            "Issue the user a new key file below, on the kind CERT_KEY_TYPE names, then revoke \
             the old certificate."
                .to_owned(),
            None,
            Some(("#clients-title", "VPN users' certificates")),
            "vpn-users-certificates",
            "VPN users' certificates",
        ),
        HelpTopic::Failover => (
            "Replace the failover CA",
            "On the primary, Replace moves every member to a new CA on the kind \
             FAILOVER_KEY_TYPE names, with no gap in failover."
                .to_owned(),
            steps
                .failover_replace
                .then_some(("failover-ca-replace-dialog", "Replace")),
            None,
            "the-failover-ca",
            "The failover CA",
        ),
        HelpTopic::ServerGroups => (
            "Offer ML-KEM key exchange",
            format!(
                "ocserv offers an ML-KEM group only when its GnuTLS has one and {priorities} \
                 puts it first."
            ),
            None,
            (!steps.on_host).then_some(("/settings", "Settings")),
            "key-exchange",
            "Key exchange",
        ),
        HelpTopic::Sessions => (
            "Post-quantum key exchange for sessions",
            "A session uses ML-KEM only when its client offers it and ocserv enables it."
                .to_owned(),
            None,
            None,
            "key-exchange",
            "Key exchange",
        ),
    };
    HelpDialog {
        id: topic.dialog(),
        title,
        text,
        action,
        link,
        wiki: format!("{DOCS}docs/how-to/move-to-post-quantum-keys/#{anchor}"),
        wiki_title,
    }
}

fn client_row(certificate: ClientCertificate, now: u64) -> ClientRow {
    let (state, state_class) = match &certificate.revoked {
        Some(revocation) => (format!("Revoked by {}", revocation.by), "pill-bad"),
        None if certificate.not_after <= now => ("Expired".to_owned(), "pill-bad"),
        None if certificate.not_after - now <= EXPIRY_WARNING_DAYS * 86_400 => (
            format!("Expires in {}", duration_words(certificate.not_after - now)),
            "pill-warn",
        ),
        None => ("Valid".to_owned(), "pill-ok"),
    };
    ClientRow {
        serial_short: certificate.serial.chars().take(8).collect(),
        user: certificate.user,
        groups: certificate.groups.join(", "),
        key: match certificate.method {
            KeyOrigin::KeyFile => "Key file",
            KeyOrigin::Request => "Signing request",
        },
        grade: certificate
            .key
            .as_ref()
            .map(grade)
            .map_err(|problem| sentence(&format!("this certificate could not be read: {problem}"))),
        until: stamp(certificate.not_after),
        active: certificate.revoked.is_none() && now < certificate.not_after,
        state,
        state_class,
        serial: certificate.serial,
    }
}

#[derive(Template)]
#[template(path = "certificate_issued.html")]
struct CertificateIssuedPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    user: String,
    serial: String,
    until: Stamp,
    /// The URL a client opens and the server key's pin.
    url: String,
    pins: Vec<String>,
    /// The certificate in PEM, in base64 for its download link.
    certificate_base64: String,
    key_file: Option<KeyFileView>,
    copy_icon: &'static str,
}

/// A key file as the page that offers it once shows it; both are wiped
/// when the page is dropped.
struct KeyFileView {
    p12_base64: String,
    passphrase: String,
    encryption: &'static str,
}

impl Drop for KeyFileView {
    fn drop(&mut self) {
        self.p12_base64.zeroize();
        self.passphrase.zeroize();
    }
}

/// The encryption a key file form field names.
fn cipher_of(text: &str) -> Option<Cipher> {
    match text {
        "aes256" => Some(Cipher::Aes256),
        "triple_des" => Some(Cipher::TripleDes),
        _ => None,
    }
}

/// A certificate as the Keys and certificates page shows it.
struct CertificateCard {
    role: &'static str,
    path: String,
    subject: String,
    issuer: String,
    names: String,
    from: Option<Stamp>,
    until: Option<Stamp>,
    /// How long until it expires, or since it did, and the pill's class.
    left: Option<String>,
    left_class: &'static str,
    pin: Option<String>,
    problem: Option<String>,
    /// Its key, graded.
    key: Option<Grade>,
    /// How its issuer signed it, graded where the signature's algorithm
    /// alone determines how it stands.
    signature: Option<(String, Option<Grade>)>,
    /// The certificates after it in its file: each one's subject and key.
    chain: Vec<(String, Grade)>,
    /// What the admin can do about a certificate of their own that is not
    /// post-quantum.
    advice: Option<&'static str>,
    buttons: Vec<CardButton>,
    /// On the card of a CA that replaces the VPN users' CA, or of the
    /// failover CA while it is replaced, how far the replacement got, in a
    /// sentence.
    moved: Option<String>,
    /// The file clients install it from, for a CA they trust the server by.
    download: Option<crate::kit::CaFile>,
}

/// How many of the VPN users with a certificate that signs in have one from
/// the new CA, in a sentence; none while no user has a certificate.
fn moved_line(ca_move: &CaMove) -> Option<String> {
    let total = ca_move.moved.len() + ca_move.left.len();
    (total > 0).then(|| {
        format!(
            "{} of {total} VPN users with a certificate have one from this CA.",
            ca_move.moved.len()
        )
    })
}

/// The VPN users with a certificate that signs in but none from the new CA,
/// in a sentence; none when there are none.
fn left_line(ca_move: &CaMove) -> Option<String> {
    match ca_move.left.as_slice() {
        [] => None,
        [one] => Some(format!("{one} has no certificate from the new CA yet.")),
        many => Some(format!(
            "{} have no certificate from the new CA yet.",
            in_a_list(many)
        )),
    }
}

/// Who of the VPN users no kit or portal page has given the image's new CA,
/// in a sentence; none when every one has had it.
fn image_ca_left_line(left: &[String]) -> Option<String> {
    match left {
        [] => None,
        [one] => Some(format!(
            "{one} has not been given the new CA in a kit or on the portal."
        )),
        many => Some(format!(
            "{} have not been given the new CA in a kit or on the portal.",
            in_a_list(many)
        )),
    }
}

/// A button in a certificate card's header that opens one of the page's
/// dialogs.
struct CardButton {
    dialog: &'static str,
    /// What it does, for screen readers.
    label: &'static str,
    tip: &'static str,
    icon: &'static str,
}

impl CardButton {
    const REPLACE: CardButton = CardButton {
        dialog: "ca-replace-dialog",
        label: "Replace the VPN users' CA",
        tip: "Replace",
        icon: icons::ARROWS_CLOCKWISE,
    };
    const RETIRE: CardButton = CardButton {
        dialog: "ca-retire-dialog",
        label: "Retire the VPN users' old CA",
        tip: "Retire",
        icon: icons::ARCHIVE,
    };
    const LINKS: CardButton = CardButton {
        dialog: "ca-links-dialog",
        label: "Email users a link to their new key file",
        tip: "Email a link",
        icon: icons::ENVELOPE_SIMPLE,
    };
    const SERVER_PREPARE: CardButton = CardButton {
        dialog: "server-key-prepare-dialog",
        label: "Make a new key for the VPN server",
        tip: "New key",
        icon: icons::ARROWS_CLOCKWISE,
    };
    const SERVER_SWITCH: CardButton = CardButton {
        dialog: "server-key-switch-dialog",
        label: "Switch the VPN server to its new key",
        tip: "Switch",
        icon: icons::ARROWS_CLOCKWISE,
    };
    const FAILOVER_REPLACE: CardButton = CardButton {
        dialog: "failover-ca-replace-dialog",
        label: "Replace the failover CA",
        tip: "Replace",
        icon: icons::ARROWS_CLOCKWISE,
    };
    const IMAGE_CA_REPLACE: CardButton = CardButton {
        dialog: "image-ca-replace-dialog",
        label: "Replace the certificate authority",
        tip: "Replace",
        icon: icons::ARROWS_CLOCKWISE,
    };
    const IMAGE_CA_RETIRE: CardButton = CardButton {
        dialog: "image-ca-retire-dialog",
        label: "Retire the old certificate authority",
        tip: "Retire",
        icon: icons::ARCHIVE,
    };
    const PANEL_KEY: CardButton = CardButton {
        dialog: "panel-key-dialog",
        label: "Make a new key for the admin panel",
        tip: "New key",
        icon: icons::ARROWS_CLOCKWISE,
    };
}

/// The advice for a certificate the admin brought that stands at
/// `standing`; none for a post-quantum one.
fn own_certificate_advice(standing: Standing) -> Option<&'static str> {
    match standing {
        Standing::PostQuantum => None,
        Standing::Interim => {
            Some("Your own certificate: ask your CA or vendor when it can issue ML-DSA.")
        }
        Standing::Advisory => Some(
            "Your own certificate: ask your CA or vendor for ML-DSA, or for P-384, P-521 or RSA 3072 \
             meanwhile.",
        ),
    }
}

/// One line of the Keys and certificates page's key exchange: whose TLS,
/// its preferred group, the groups after it in words, or why they could not
/// be listed, and what to do when the preferred group is not post-quantum.
struct ExchangeRow {
    label: &'static str,
    first: Option<Grade>,
    /// Each group after it, with the words that follow it in the list.
    rest: Vec<(String, &'static str)>,
    problem: Option<String>,
    advice: Option<String>,
}

/// `names` as the parts of a list in a sentence, each with the words after
/// it: a comma, `and` before the last, nothing after the last.
fn listed(names: Vec<String>) -> Vec<(String, &'static str)> {
    let count = names.len();
    names
        .into_iter()
        .enumerate()
        .map(|(index, name)| {
            let after = match count - index {
                1 => "",
                2 => " and ",
                _more => ", ",
            };
            (name, after)
        })
        .collect()
}

/// The key exchange lines of `exchange`: ocpanel's own TLS, then ocserv's,
/// whose priorities `priorities` names, as TLS_PRIORITIES in the image or
/// ocserv.conf's tls-priorities on a plain host.
fn exchange_rows(exchange: &KeyExchange, priorities: &str) -> Vec<ExchangeRow> {
    let row = |label, groups: &[Graded]| {
        let (first, rest) = match groups.split_first() {
            Some((first, rest)) => (Some(grade(first)), rest),
            None => (None, &[][..]),
        };
        ExchangeRow {
            label,
            first,
            rest: listed(rest.iter().map(|group| group.label.clone()).collect()),
            problem: None,
            advice: None,
        }
    };
    let mut rows = vec![row("Panel, portal and failover", &exchange.panel)];
    match &exchange.server {
        Ok(groups) => {
            let mut server = row("VPN server", groups);
            let post_quantum = |group: &Graded| group.standing == Standing::PostQuantum;
            server.advice = match (
                groups.first().is_some_and(post_quantum),
                groups.iter().any(post_quantum),
            ) {
                (true, _offered) => None,
                (false, true) => Some(format!("Put its ML-KEM group first in {priorities}.")),
                (false, false) => Some(format!(
                    "No ML-KEM group: ocserv needs a GnuTLS with ML-KEM, and {priorities} that \
                     enable it."
                )),
            };
            rows.push(server);
        }
        Err(problem) => rows.push(ExchangeRow {
            label: "VPN server",
            first: None,
            rest: Vec::new(),
            problem: Some(sentence(problem)),
            advice: None,
        }),
    }
    rows
}

/// `items` in a sentence: `a`, `a and b`, or `a, b and c`.
fn in_a_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

/// How many of `certificates` that still sign in at `now` have each kind of
/// key, the most first; and, for each one whose certificate cannot be read,
/// its user and why.
fn key_tally(certificates: &[ClientCertificate], now: u64) -> (Vec<(u64, Grade)>, Vec<String>) {
    let mut tally: Vec<(u64, &Graded)> = Vec::new();
    let mut unreadable = Vec::new();
    for certificate in certificates
        .iter()
        .filter(|certificate| certificate.revoked.is_none() && now < certificate.not_after)
    {
        match &certificate.key {
            Ok(key) => match tally.iter_mut().find(|(_count, known)| *known == key) {
                Some((count, _known)) => *count += 1,
                None => tally.push((1, key)),
            },
            Err(problem) => unreadable.push(format!("{}: {problem}", certificate.user)),
        }
    }
    tally.sort_by(|(one_count, one), (other_count, other)| {
        other_count
            .cmp(one_count)
            .then_with(|| one.label.cmp(&other.label))
    });
    let graded = tally
        .into_iter()
        .map(|(count, key)| (count, grade(key)))
        .collect();
    (graded, unreadable)
}

/// The Unix time of the notAfter RFC 5280 gives a certificate with no end,
/// the last second of the year 9999.
const NO_END: u64 = 253_402_300_799;

/// A span of seconds in words: less than a day, whole days up to 90, then
/// years and months, a year 365 days and a month 30.
fn duration_words(seconds: u64) -> String {
    let days = seconds / 86_400;
    let count = |n: u64, one: &str, many: &str| match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    };
    if days == 0 {
        return "less than a day".to_owned();
    }
    if days <= 90 {
        return count(days, "day", "days");
    }
    let years = days / 365;
    let months = (days % 365 / 30).min(11);
    match (years, months) {
        (0, months) => count(months, "month", "months"),
        (years, 0) => count(years, "year", "years"),
        (years, months) => format!(
            "{}, {}",
            count(years, "year", "years"),
            count(months, "month", "months")
        ),
    }
}

fn certificate_card(entry: CertificateEntry, now: u64) -> CertificateCard {
    let mut card = CertificateCard {
        role: entry.slot.label(),
        path: entry.path,
        subject: String::new(),
        issuer: String::new(),
        names: String::new(),
        from: None,
        until: None,
        left: None,
        left_class: "pill-ok",
        pin: None,
        problem: entry
            .problem
            .map(|problem| sentence(&format!("this certificate could not be read: {problem}"))),
        key: None,
        signature: None,
        chain: Vec::new(),
        advice: None,
        buttons: Vec::new(),
        moved: None,
        download: entry.download,
    };
    if let Some(facts) = entry.facts {
        let (left, class) = if facts.not_after >= NO_END {
            ("Never expires".to_owned(), "pill-ok")
        } else if facts.not_after <= now {
            (
                format!("Expired {} ago", duration_words(now - facts.not_after)),
                "pill-bad",
            )
        } else if facts.not_after - now <= EXPIRY_WARNING_DAYS * 86_400 {
            (
                format!("Expires in {}", duration_words(facts.not_after - now)),
                "pill-warn",
            )
        } else {
            (
                format!("Expires in {}", duration_words(facts.not_after - now)),
                "pill-ok",
            )
        };
        card.left = Some(left);
        card.left_class = class;
        card.pin = matches!(entry.slot, Slot::VpnServer | Slot::VpnServerNext).then_some(facts.pin);
        card.subject = facts.subject;
        card.issuer = facts.issuer;
        card.names = facts.names.join(", ");
        card.from = Some(stamp(facts.not_before));
        card.until = Some(stamp(facts.not_after));
        card.key = Some(grade(&facts.key));
        let signed = facts.signed.map(standing_pill);
        card.signature = Some((facts.signature, signed));
        card.chain = facts
            .chain
            .iter()
            .map(|link| (link.subject.clone(), grade(&link.key)))
            .collect();
        if entry.brought {
            card.advice = own_certificate_advice(facts.standing);
        }
    }
    card
}

#[derive(Deserialize)]
struct CertificatesQuery {
    done: Option<String>,
}

async fn certificates_page(
    State(app): State<App>,
    Query(query): Query<CertificatesQuery>,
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
        Some("revoked") => Some(Notice::done(
            "Revoked the certificate and ended its sessions.",
        )),
        Some("ca_replaced") => Some(Notice::done(
            "Made a new CA. New certificates come from it, and both CAs sign users in.",
        )),
        Some("ca_retired") => Some(Notice::done(
            "Retired the old CA. Its certificates no longer sign in.",
        )),
        Some("server_key_prepared") => Some(Notice::done(
            "Made a new key for the VPN server. Kits and the portal give both pins until you \
             switch.",
        )),
        Some("server_key_switched") => Some(Notice::done("The VPN server presents its new key.")),
        Some("image_ca_replaced") => Some(Notice::done(
            "Made a new CA. Kits, the portal and this page offer both CAs until you retire the old \
             one.",
        )),
        Some("image_ca_retired") => Some(Notice::done(
            "Retired the old CA. The VPN server's and the panel's certificates come from the new \
             one.",
        )),
        Some("panel_key_switched") => Some(Notice::done("The panel serves its new key.")),
        Some("failover_ca_replacing") => Some(Notice::done(
            "Replacing the failover CA. Each member switches to a certificate from the new CA, \
             then the old CA is retired.",
        )),
        Some(_) | None => None,
    };
    certificates_view(&app, &who, notice).await
}

/// The Keys and certificates page: the server's and the panel's
/// certificates and key exchange, then the VPN users' client certificates
/// with the form that issues one.
async fn certificates_view(app: &App, who: &Who, notice: Option<Notice>) -> Response {
    let reply = app
        .helper
        .call(Call::Certificates {
            session: who.session.clone(),
        })
        .await;
    let (
        certificates,
        exchange,
        new_ca_key,
        ca_move,
        failover_ca,
        new_server_key,
        new_image_ca_kinds,
        image_ca_left,
        new_panel_key,
    ) = match reply {
        Ok(Reply::Certificates {
            certificates,
            exchange,
            new_ca_key,
            ca_move,
            failover_ca,
            new_server_key,
            new_image_ca_kinds,
            image_ca_left,
            new_panel_key,
        }) => (
            certificates,
            exchange,
            new_ca_key,
            ca_move,
            failover_ca,
            new_server_key,
            new_image_ca_kinds,
            image_ca_left,
            new_panel_key,
        ),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a certificates request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::ClientCertificates {
            session: who.session.clone(),
        })
        .await;
    let (clients, days, ca_lines) = match reply {
        Ok(Reply::ClientCertificates {
            certificates,
            days,
            ocserv_lines,
        }) => (certificates, days, ocserv_lines.join("\n")),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a client certificates request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let can_operate = !matches!(who.role, Role::Viewer) && who.accepts_changes();
    let users = if can_operate {
        let reply = app
            .helper
            .call(Call::ListVpnUsers {
                session: who.session.clone(),
            })
            .await;
        match reply {
            Ok(Reply::VpnUsers { users, .. }) => users.into_iter().map(|user| user.name).collect(),
            Ok(Reply::Denied) => return see_other("/login", &[]),
            Ok(other) => {
                return failure(&format!(
                    "the helper replied to a VPN user list request with {other:?}"
                ));
            }
            Err(error) => return failure(&error),
        }
    } else {
        Vec::new()
    };
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    let priorities = match app.on_host() {
        true => "ocserv.conf's tls-priorities",
        false => "TLS_PRIORITIES",
    };
    let (client_keys, unreadable_keys) = key_tally(&clients, now);
    let owner = matches!(who.role, Role::Owner) && who.accepts_changes();
    let replacing = certificates
        .iter()
        .any(|entry| entry.slot == Slot::ClientCaNext);
    let own_ca = certificates
        .iter()
        .any(|entry| entry.slot == Slot::ClientCa && !entry.brought && entry.facts.is_some());
    let can_replace = owner && own_ca && !replacing;
    let can_retire = owner && replacing;
    let can_email_links =
        owner && replacing && ca_move.as_ref().is_some_and(|moved| !moved.left.is_empty());
    let failover_key = failover_ca
        .as_ref()
        .filter(|failover_ca| owner && failover_ca.primary && failover_ca.replacing.is_none())
        .map(|failover_ca| grade(&failover_ca.key));
    let server_key = new_server_key
        .filter(|_kind| owner)
        .map(|kind| grade(&kind));
    let can_switch = owner
        && certificates
            .iter()
            .any(|entry| entry.slot == Slot::VpnServerNext && entry.facts.is_some());
    let image_ca_kinds: Vec<CaKindChoice> = match owner {
        true => new_image_ca_kinds
            .into_iter()
            .map(|kind| CaKindChoice {
                setting: kind.setting(),
                grade: grade(&crate::pki::Graded {
                    label: kind.label().to_owned(),
                    standing: crate::pki::KeyKind::from(kind).standing(),
                }),
                ml_dsa: kind.is_ml_dsa(),
            })
            .collect(),
        false => Vec::new(),
    };
    let can_retire_image_ca = owner
        && certificates
            .iter()
            .any(|entry| entry.slot == Slot::ImageCaNext && entry.facts.is_some());
    let waits_on_ml_dsa = |slot: Slot| {
        certificates.iter().any(|entry| {
            entry.slot == slot
                && entry
                    .facts
                    .as_ref()
                    .is_some_and(|facts| facts.key.label.starts_with("ML-DSA"))
        })
    };
    let client_ca_next_ml_dsa = waits_on_ml_dsa(Slot::ClientCaNext);
    let server_next_ml_dsa = waits_on_ml_dsa(Slot::VpnServerNext);
    let image_ca_next_ml_dsa = waits_on_ml_dsa(Slot::ImageCaNext);
    let panel_key = new_panel_key.filter(|_kind| owner).map(|kind| grade(&kind));
    let mut topics = std::collections::BTreeSet::new();
    let cards = certificates
        .into_iter()
        .map(|entry| {
            let slot = entry.slot;
            let (key_topic, signature_topic) = card_topics(slot, entry.brought);
            let mut card = certificate_card(entry, now);
            card.key = card.key.map(|pill| helped(pill, key_topic, &mut topics));
            card.signature = card.signature.map(|(signature, signed)| {
                (
                    signature,
                    signed.map(|pill| helped(pill, signature_topic, &mut topics)),
                )
            });
            card.chain = card
                .chain
                .into_iter()
                .map(|(subject, pill)| (subject, helped(pill, HelpTopic::Own, &mut topics)))
                .collect();
            if slot == Slot::VpnServer && server_key.is_some() {
                card.buttons.push(CardButton::SERVER_PREPARE);
            }
            if slot == Slot::ImageCa && !image_ca_kinds.is_empty() {
                card.buttons.push(CardButton::IMAGE_CA_REPLACE);
            }
            if slot == Slot::ImageCa && can_retire_image_ca {
                card.buttons.push(CardButton::IMAGE_CA_RETIRE);
            }
            if slot == Slot::Panel && panel_key.is_some() {
                card.buttons.push(CardButton::PANEL_KEY);
            }
            if slot == Slot::VpnServerNext && can_switch {
                card.buttons.push(CardButton::SERVER_SWITCH);
            }
            if slot == Slot::ClientCa && can_replace {
                card.buttons.push(CardButton::REPLACE);
            }
            if slot == Slot::ClientCa && can_retire {
                card.buttons.push(CardButton::RETIRE);
            }
            if slot == Slot::ClientCaNext {
                card.moved = ca_move.as_ref().and_then(moved_line);
                if can_email_links {
                    card.buttons.push(CardButton::LINKS);
                }
            }
            if slot == Slot::FailoverCa {
                card.moved = failover_ca
                    .as_ref()
                    .and_then(|failover_ca| failover_ca.replacing.clone());
                if failover_key.is_some() {
                    card.buttons.push(CardButton::FAILOVER_REPLACE);
                }
            }
            card
        })
        .collect();
    let mut exchange_list = exchange_rows(&exchange, priorities);
    for row in &mut exchange_list {
        if row.label == "VPN server" {
            row.first = row
                .first
                .take()
                .map(|pill| helped(pill, HelpTopic::ServerGroups, &mut topics));
        }
    }
    let session_groups = exchange
        .sessions
        .as_ref()
        .map(|groups| {
            groups
                .iter()
                .map(|(group, count)| {
                    (
                        *count,
                        helped(grade(group), HelpTopic::Sessions, &mut topics),
                    )
                })
                .collect()
        })
        .map_err(|problem| sentence(problem));
    let client_keys = client_keys
        .into_iter()
        .map(|(count, pill)| (count, helped(pill, HelpTopic::ClientKey, &mut topics)))
        .collect();
    let clients = clients
        .into_iter()
        .map(|certificate| {
            let mut row = client_row(certificate, now);
            row.grade = row
                .grade
                .map(|pill| helped(pill, HelpTopic::ClientKey, &mut topics));
            row
        })
        .collect();
    let steps = PageSteps {
        server_prepare: server_key.is_some(),
        server_switch: can_switch,
        image_replace: !image_ca_kinds.is_empty(),
        image_retire: can_retire_image_ca,
        panel_key: panel_key.is_some(),
        client_replace: can_replace,
        client_retire: can_retire,
        failover_replace: failover_key.is_some(),
        on_host: app.on_host(),
    };
    let helps = topics
        .iter()
        .map(|topic| help_dialog(*topic, &steps, priorities))
        .collect();
    html(&CertificatesPage {
        title: "Keys and certificates - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/certificates"),
        notice,
        legend: vec![
            (
                standing_pill(Standing::PostQuantum),
                "ML-DSA keys, and key exchange with ML-KEM.",
            ),
            (
                standing_pill(Standing::Interim),
                "P-384, P-521, and RSA of 3072 bits or more.",
            ),
            (
                standing_pill(Standing::Advisory),
                "P-256, X25519, EdDSA, and RSA below 3072 bits, per the NSA's advisory. \
                 Chrome and Edge plan to stop trusting P-256 CAs on March 15, 2027.",
            ),
        ],
        cards,
        can_replace,
        can_retire,
        can_email_links,
        new_ca_key: grade(&new_ca_key),
        ca_left: ca_move.as_ref().and_then(left_line),
        failover_key,
        server_key,
        can_switch,
        image_ca_kinds,
        can_retire_image_ca,
        client_ca_next_ml_dsa,
        server_next_ml_dsa,
        image_ca_next_ml_dsa,
        image_ca_left: image_ca_left_line(&image_ca_left),
        panel_key,
        icon: icons::CERTIFICATE,
        exchange: exchange_list,
        session_groups,
        key_icon: icons::KEY,
        client_keys,
        unreadable_keys,
        clients,
        helps,
        users,
        days,
        ca_lines,
        can_operate,
        csrf: who.csrf.clone(),
    })
}

#[derive(Deserialize)]
struct IssueForm {
    csrf: String,
    user: String,
    how: String,
    cipher: String,
    #[serde(default)]
    request: String,
}

async fn issue_certificate(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<IssueForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let Some(cipher) = cipher_of(&form.cipher) else {
        return bad_request(&format!("'{}' is not a key file encryption", form.cipher));
    };
    let how = match form.how.as_str() {
        "key_file" => IssueHow::KeyFile { cipher },
        "request" => IssueHow::Request { pem: form.request },
        other => return bad_request(&format!("'{other}' is not a way to issue a certificate")),
    };
    let reply = app
        .helper
        .call(Call::IssueClientCertificate {
            session: who.session.clone(),
            csrf: form.csrf,
            user: form.user,
            how,
        })
        .await;
    issued_reply(&app, &who, reply).await
}

#[derive(Deserialize)]
struct CertificateForm {
    csrf: String,
    serial: String,
}

async fn renew_certificate(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<CertificateForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RenewClientCertificate {
            session: who.session.clone(),
            csrf: form.csrf,
            serial: form.serial,
        })
        .await;
    issued_reply(&app, &who, reply).await
}

async fn revoke_certificate(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<CertificateForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RevokeClientCertificate {
            session: who.session.clone(),
            csrf: form.csrf,
            serial: form.serial,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/certificates?done=revoked", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            certificates_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a certificate revocation with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// A dialog's form on the Keys and certificates page: its token, and for a
/// step to ML-DSA, whether its warning was accepted.
#[derive(Deserialize)]
struct ClientCaForm {
    csrf: String,
    accept: Option<String>,
}

impl ClientCaForm {
    /// Whether the form's box accepting the ML-DSA warning was ticked.
    fn accepted(&self) -> bool {
        self.accept.as_deref() == Some("yes")
    }
}

/// Makes the CA that replaces the VPN users' CA, for an owner, from the
/// Keys and certificates page's dialog.
async fn replace_client_ca(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ClientCaForm>,
) -> Response {
    let accept = form.accepted();
    change_client_ca(&app, &headers, form.csrf, true, accept).await
}

/// Retires the VPN users' CA a replacement waits for, for an owner, from
/// the Keys and certificates page's dialog.
async fn retire_client_ca(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ClientCaForm>,
) -> Response {
    let accept = form.accepted();
    change_client_ca(&app, &headers, form.csrf, false, accept).await
}

/// Emails each VPN user with no certificate from the new CA a link to the
/// portal's page that gives them one, for an owner, then shows the Keys and
/// certificates page with who got one.
async fn email_key_file_links(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ClientCaForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::EmailKeyFileLinks {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    match reply {
        Ok(Reply::KeyFileLinks {
            sent,
            failed,
            without_address,
        }) => {
            let mut parts = Vec::new();
            if !sent.is_empty() {
                parts.push(format!("Emailed a link to {}.", in_a_list(&sent)));
            }
            if !failed.is_empty() {
                parts.push(format!(
                    "It could not be emailed to {}.",
                    in_a_list(&failed)
                ));
            }
            if !without_address.is_empty() {
                parts.push(format!(
                    "No email address for {}.",
                    in_a_list(&without_address)
                ));
            }
            let text = parts.join(" ");
            let notice = match sent.is_empty() {
                true => Notice::refused(text),
                false => Notice::done(&text),
            };
            certificates_view(&app, &who, Some(notice)).await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            certificates_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to emailing links to new key files with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Replaces the VPN users' CA when `replace`, else retires the one its
/// replacement waits for, then shows the Keys and certificates page.
async fn change_client_ca(
    app: &App,
    headers: &HeaderMap,
    csrf: String,
    replace: bool,
    accept: bool,
) -> Response {
    let who = match signed_in(app, headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let session = who.session.clone();
    let ask = match replace {
        true => Call::ReplaceClientCa {
            session,
            csrf,
            accept,
        },
        false => Call::RetireClientCa {
            session,
            csrf,
            accept,
        },
    };
    match app.helper.call(ask).await {
        Ok(Reply::Done) => see_other(
            match replace {
                true => "/certificates?done=ca_replaced",
                false => "/certificates?done=ca_retired",
            },
            &[],
        ),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            certificates_view(app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change of the VPN users' CA with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Makes a new key for the image's VPN server, for an owner, from the Keys
/// and certificates page's dialog.
async fn prepare_server_key(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ClientCaForm>,
) -> Response {
    let accept = form.accepted();
    change_server_key(&app, &headers, form.csrf, true, accept).await
}

/// Moves the image's VPN server to the new key that waits, for an owner,
/// from the Keys and certificates page's dialog.
async fn switch_server_key(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ClientCaForm>,
) -> Response {
    let accept = form.accepted();
    change_server_key(&app, &headers, form.csrf, false, accept).await
}

async fn change_server_key(
    app: &App,
    headers: &HeaderMap,
    csrf: String,
    prepare: bool,
    accept: bool,
) -> Response {
    let who = match signed_in(app, headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let session = who.session.clone();
    let ask = match prepare {
        true => Call::PrepareServerKey {
            session,
            csrf,
            accept,
        },
        false => Call::SwitchServerKey {
            session,
            csrf,
            accept,
        },
    };
    match app.helper.call(ask).await {
        Ok(Reply::Done) => see_other(
            match prepare {
                true => "/certificates?done=server_key_prepared",
                false => "/certificates?done=server_key_switched",
            },
            &[],
        ),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            certificates_view(app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change of the VPN server's key with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Makes the CA that replaces the image's, for an owner, from the Keys and
/// certificates page's dialog, on the kind of key its form names.
async fn replace_image_ca(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ImageCaForm>,
) -> Response {
    let accept = form.accept.as_deref() == Some("yes");
    let change = ImageChange::Replace(form.kind, accept);
    change_image_ca(&app, &headers, form.csrf, change).await
}

/// The form of the dialog that replaces the image's CA: the kind of key, as
/// CERT_KEY_TYPE names it, and for ML-DSA, whether its warning was accepted.
/// Without a kind, the classical kind offered is made.
#[derive(Deserialize)]
struct ImageCaForm {
    csrf: String,
    kind: Option<String>,
    accept: Option<String>,
}

/// Retires the image's CA for the one that waits, for an owner, from the
/// Keys and certificates page's dialog.
async fn retire_image_ca(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ClientCaForm>,
) -> Response {
    let accept = form.accepted();
    change_image_ca(&app, &headers, form.csrf, ImageChange::Retire(accept)).await
}

/// Moves the panel to a new key from the image's CA, for an owner, from the
/// Keys and certificates page's dialog.
async fn new_panel_key(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ClientCaForm>,
) -> Response {
    change_image_ca(&app, &headers, form.csrf, ImageChange::PanelKey).await
}

/// A change an owner makes to the image's CA or the panel's key.
enum ImageChange {
    /// Replaces the image's CA, on the kind of key the dialog's form names,
    /// with whether its ML-DSA warning was accepted.
    Replace(Option<String>, bool),
    /// Retires the image's CA, with whether the ML-DSA warning was accepted.
    Retire(bool),
    PanelKey,
}

async fn change_image_ca(
    app: &App,
    headers: &HeaderMap,
    csrf: String,
    change: ImageChange,
) -> Response {
    let who = match signed_in(app, headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let session = who.session.clone();
    let (ask, done) = match change {
        ImageChange::Replace(kind, accept) => {
            let kind = match kind.as_deref() {
                None => None,
                Some(value) => match crate::config::KeyType::from_setting(value) {
                    Some(kind) => Some(kind),
                    None => {
                        let message = format!("'{value}' is not a kind of key this dialog offers");
                        return certificates_view(
                            app,
                            &who,
                            Some(Notice::refused(sentence(&message))),
                        )
                        .await;
                    }
                },
            };
            (
                Call::ReplaceImageCa {
                    session,
                    csrf,
                    kind,
                    accept,
                },
                "/certificates?done=image_ca_replaced",
            )
        }
        ImageChange::Retire(accept) => (
            Call::RetireImageCa {
                session,
                csrf,
                accept,
            },
            "/certificates?done=image_ca_retired",
        ),
        ImageChange::PanelKey => (
            Call::NewPanelKey { session, csrf },
            "/certificates?done=panel_key_switched",
        ),
    };
    match app.helper.call(ask).await {
        Ok(Reply::Done) => see_other(done, &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            certificates_view(app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change of the certificate authority with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Starts replacing the failover CA, for an owner on the primary, from the
/// Keys and certificates page's dialog.
async fn replace_failover_ca(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ClientCaForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let ask = Call::ReplaceFailoverCa {
        session: who.session.clone(),
        csrf: form.csrf,
    };
    match app.helper.call(ask).await {
        Ok(Reply::Done) => see_other("/certificates?done=failover_ca_replacing", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            certificates_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a replacement of the failover CA with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The page after a certificate is issued or renewed: the certificate and
/// any key file, once; else the Certificates page with the reason.
async fn issued_reply(app: &App, who: &Who, reply: Result<Reply, String>) -> Response {
    let issued = match reply {
        Ok(Reply::ClientCertificateIssued { issued }) => issued,
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            return certificates_view(app, who, Some(Notice::refused(sentence(&message)))).await;
        }
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a certificate request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let key_file = issued.key_file.as_ref().map(|key| KeyFileView {
        p12_base64: key.p12_base64.clone(),
        passphrase: key.passphrase.clone(),
        encryption: match key.cipher {
            Cipher::Aes256 => "AES-256",
            Cipher::TripleDes => "3DES, for older devices",
        },
    });
    html(&CertificateIssuedPage {
        title: "Certificate issued - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/certificates"),
        user: issued.user.clone(),
        serial: issued.serial.clone(),
        until: stamp(issued.not_after),
        url: issued.url.clone(),
        pins: issued.pins.clone(),
        certificate_base64: data_encoding::BASE64.encode(issued.certificate.as_bytes()),
        key_file,
        copy_icon: icons::COPY,
    })
}

#[derive(Template)]
#[template(path = "server_settings.html")]
struct ServerSettingsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    /// The section of the tab shown; none when the server runs the
    /// operator's own configuration file.
    sections: Option<Vec<SettingsSection>>,
    /// A tab for every section, in the page's order.
    tabs: Vec<SettingsTab>,
    /// The tab shown, which its form names so a save comes back to it.
    tab: String,
    /// Why single sign-on is off until the next start; none when it is not.
    sign_on_off: Option<String>,
    /// How many stored values wait for the next start, and that in words.
    pending: usize,
    pending_text: String,
    /// Whether ocserv runs on a plain host, where an owner restarts it from
    /// this page to finish a waiting change.
    restart: bool,
    /// What the page says below the tab's settings.
    footnote: &'static str,
    /// Whether ocserv saves its sessions, so that they go on after it.
    saves_sessions: bool,
    csrf: String,
    warning_icon: &'static str,
    /// The metrics tokens, on the Metrics tab for an owner; none elsewhere.
    metrics_tokens: Option<Vec<metrics_page::TokenRow>>,
    /// A metrics token made just now, shown only this once.
    made_token: Option<metrics_page::TokenShown>,
    /// The Grafana dashboard files, on the Metrics tab; none elsewhere.
    grafana: &'static [crate::metrics::Dashboard],
    copy_icon: &'static str,
    /// The backup and restore cards, on the Backups tab for an owner; none
    /// elsewhere.
    backups: Option<backups_page::BackupsCard>,
    /// The rules card and the muted signatures, on the Intrusion detection
    /// tab; none elsewhere.
    intrusions: Option<intrusions_page::IntrusionsCard>,
    /// What the last dynamic DNS check found, on the Dynamic DNS tab; none
    /// elsewhere.
    dynamic_dns: Option<dynamic_dns_page::DynamicDnsCard>,
    /// The last check, the devices' CA, the groups and the devices, on the
    /// Device check tab for an owner; none elsewhere.
    device_check: Option<device_check_page::DeviceCheckCard>,
    /// What this server uses to move the VPN's traffic faster, on the
    /// Connections tab; none elsewhere.
    speed: Option<speed_card::SpeedCard>,
}

/// A tab of the Settings page: a section's icon, its title as the tab's
/// tooltip and accessible name, and the page that shows it.
struct SettingsTab {
    label: &'static str,
    icon: &'static str,
    href: String,
    current: bool,
}

/// The icon of the Settings tab that shows the section `title`. A section
/// the page shares a subject with keeps that page's icon from the sidebar:
/// Connections the Sessions plugs, Bans the Bans sign, Groups at sign-in the
/// Groups people, Onboarding the Add user button's icon, whose choices it
/// sets, and User portal the Apps window, whose terminals and desktops
/// it governs. A title not listed gets the Settings sliders; a test checks
/// that every title is listed.
fn section_icon(title: &str) -> &'static str {
    match title {
        "DNS" => icons::ADDRESS_BOOK,
        "Web proxy" => icons::SIGNPOST,
        "Messages" => icons::CHAT_CENTERED_TEXT,
        "Connections" => icons::PLUGS,
        "Bans" => icons::PROHIBIT,
        "Load balancer" => icons::ARROWS_SPLIT,
        "Cisco clients" => icons::DEVICES,
        "Sign-in" => icons::SIGN_IN,
        "Groups at sign-in" => icons::USERS_THREE,
        "Tunnel and firewall" => icons::WALL,
        crate::server_settings::DOMAIN_NAMES => icons::TREE_STRUCTURE,
        "RADIUS" => icons::DATABASE,
        crate::server_settings::SINGLE_SIGN_ON => icons::KEY,
        crate::server_settings::DEVICE_CHECK => icons::LAPTOP,
        crate::server_settings::DDNS => icons::GLOBE_HEMISPHERE_WEST,
        crate::server_settings::METRICS => icons::CHART_LINE,
        crate::server_settings::BACKUPS => icons::ARCHIVE,
        crate::server_settings::QUOTAS => icons::CHART_PIE_SLICE,
        crate::server_settings::ONBOARDING => icons::USER_PLUS,
        crate::server_settings::USER_PORTAL => icons::APP_WINDOW,
        crate::server_settings::INTRUSION_DETECTION => icons::EYE,
        crate::server_settings::ATTACK_PROTECTION => icons::SHIELD_WARNING,
        _ => icons::SLIDERS,
    }
}

struct SettingsSection {
    id: String,
    title: &'static str,
    note: &'static str,
    fields: Vec<SettingField>,
}

/// A server setting as the Settings page shows it.
struct SettingField {
    /// The variable, which is also the form field's name.
    name: &'static str,
    id: String,
    label: &'static str,
    value: String,
    /// Whether the panel may change it; otherwise what sets it, in words.
    open: bool,
    locked: Option<String>,
    pending: bool,
    numeric: bool,
    /// The unit shown beside the number: a symbol for a measure, as "s" or
    /// "Mbps", a noun for a count; empty for a field without one.
    unit: &'static str,
    hint: String,
    /// Whether the caption names ocserv's `%{U}` and `%{G}` placeholders,
    /// each kept whole on its line.
    placeholders: bool,
    choices: Option<Vec<SettingChoice>>,
    /// For the rule families kept off the alert channels, a checkbox for
    /// each family; none for every other setting.
    boxes: Option<Vec<intrusions_page::SettingBox>>,
    /// For the actions of the rule families, a choice for each family; none
    /// for every other setting.
    actions: Option<intrusions_page::FamilyChoices>,
    /// Whether it is a secret, typed into a password field that never shows
    /// the stored value.
    secret: bool,
    /// What its ? says where the container's environment applies it, and
    /// on a plain host.
    help: String,
    help_on_host: String,
}

struct SettingChoice {
    value: String,
    label: String,
    selected: bool,
}

/// The options of a choice, with the current value selected. A current
/// value the choice does not list is offered too, so that saving the page
/// never changes a setting nobody touched. An empty one reads Not set in a
/// field the panel may change, and nothing in one it may not, as a plain
/// host's setting that ocserv.conf keeps.
fn setting_choices(options: &[(&str, &str)], current: &str, open: bool) -> Vec<SettingChoice> {
    let mut choices: Vec<SettingChoice> = options
        .iter()
        .map(|(value, label)| SettingChoice {
            value: (*value).to_owned(),
            label: (*label).to_owned(),
            selected: *value == current,
        })
        .collect();
    if !choices.iter().any(|choice| choice.selected) {
        choices.push(SettingChoice {
            value: current.to_owned(),
            label: match (current.is_empty(), open) {
                (true, true) => "Not set".to_owned(),
                (true, false) => String::new(),
                (false, _) => format!("{current} (not one of the listed values)"),
            },
            selected: true,
        });
    }
    choices
}

/// `field` showing `typed`, what the admin submitted for it, in place of the
/// stored value. A field the panel may not change keeps what is stored, and
/// a secret's field stays empty, so a page never sends a secret back.
fn typed_into(mut field: SettingField, typed: &str) -> SettingField {
    if field.secret || !field.open {
        return field;
    }
    if let Some(choices) = &mut field.choices {
        if !choices.iter().any(|choice| choice.value == typed) {
            return field;
        }
        for choice in choices.iter_mut() {
            choice.selected = choice.value == typed;
        }
    }
    if let Some(boxes) = &mut field.boxes
        && let Err(problem) = intrusions_page::check_typed(boxes, typed)
    {
        field.hint = sentence(&problem);
    }
    if let Some(actions) = &mut field.actions
        && let Err(problem) = actions.select_typed(typed)
    {
        field.hint = sentence(&problem);
    }
    field.value = typed.to_owned();
    field
}

/// Whether `tab` names a section of the Settings page.
fn settings_tab_known(tab: &str) -> bool {
    SPECS.iter().any(|spec| section_slug(spec.section) == tab)
}

/// What the Settings page says below a tab whose first setting is `setting`:
/// where its values come from and when changes apply, on a plain host when
/// `on_host`.
fn settings_footnote(setting: &str, on_host: bool) -> Result<&'static str, String> {
    if !on_host {
        return Ok(
            "Settings from the environment, OCSERV_CONF_* or /config/ocserv-extra.conf override \
             this page, and their fields are grayed out. An empty field uses the image's default. \
             Some changes apply to new connections at once. The others wait for the next start.",
        );
    }
    Ok(match crate::host_config::panel_stores(setting)? {
        true => {
            "ocpanel stores these settings itself, not in ocserv.conf. An empty field uses the \
             default."
        }
        false => {
            "Settings that only ocserv.conf can change are grayed out. An empty field uses \
             ocserv's default. Some changes apply to new connections at once. The others wait for \
             ocserv's restart."
        }
    })
}

/// What a section of the Settings page tells about when its changes apply,
/// on a plain host when `on_host`. The note in a section's header, from its
/// title and the source of its first setting.
fn section_note(title: &str, source: &ServerSource, on_host: bool) -> &'static str {
    match title {
        crate::server_settings::SINGLE_SIGN_ON if *source == ServerSource::Image => {
            "Not in this image; use an -oidc image tag"
        }
        "Sign-in" | "RADIUS" | crate::server_settings::SINGLE_SIGN_ON if on_host => {
            "Set by ocserv.conf"
        }
        "Tunnel and firewall" if on_host => "NAT applies at once, the rest at ocserv's restart",
        "Sign-in" | "Tunnel and firewall" | "RADIUS" | crate::server_settings::SINGLE_SIGN_ON => {
            "Changes wait for the next container start"
        }
        "Load balancer" => "Changes apply at once; connected users stay connected",
        crate::server_settings::DEVICE_CHECK => "Changes apply at once",
        crate::server_settings::DOMAIN_NAMES => "Changes apply at once",
        crate::server_settings::DDNS => "Changes apply at once",
        crate::server_settings::METRICS if on_host => "Changes apply at once",
        crate::server_settings::METRICS => {
            "A new port waits for the next container start; other changes apply at the next scrape"
        }
        crate::server_settings::BACKUPS => "Changes apply from the next backup or restore",
        crate::server_settings::QUOTAS => "Changes apply from the next traffic count",
        crate::server_settings::ONBOARDING => "Changes apply from the next setup link or kit",
        crate::server_settings::USER_PORTAL => {
            "Changes apply at each open terminal's and desktop's next check, and at the next app \
             sign-in"
        }
        crate::server_settings::INTRUSION_DETECTION if on_host => "Changes apply at once",
        crate::server_settings::INTRUSION_DETECTION => {
            "Turning it on or off waits for the next container start; the rest applies now"
        }
        crate::server_settings::ATTACK_PROTECTION => "Changes apply at once",
        _ => "Changes apply to new connections at once",
    }
}

fn setting_field(spec: &'static Spec, setting: &Setting) -> SettingField {
    let secret = spec.kind == Kind::Secret;
    // A secret's field starts empty, whatever is stored or running.
    let value = match &setting.stored {
        _ if secret => String::new(),
        Some(stored) => stored.clone(),
        None => setting.running.clone(),
    };
    let secret_set = setting.stored.is_some() || !setting.running.is_empty();
    let open = setting.source.is_open();
    let locked = setting.source.locked_text();
    let mut unreadable = None;
    let (value, unit) = match spec.kind {
        Kind::Number(unit) | Kind::Positive(unit) => (value, unit),
        Kind::Rate if value.is_empty() => (value, "Mbps"),
        Kind::Rate => match value.parse::<u64>() {
            Ok(bytes) => (overrides::megabits(bytes), "Mbps"),
            Err(error) => {
                unreadable = Some(format!(
                    "{value} is not a whole number of bytes per second ({error}). Type the limit \
                     in Mbps."
                ));
                (value, "Mbps")
            }
        },
        Kind::Switch
        | Kind::Choice(_)
        | Kind::Text
        | Kind::Url
        | Kind::GroupChoices
        | Kind::Servers
        | Kind::Secret
        | Kind::HostPort
        | Kind::HostName
        | Kind::Https
        | Kind::Identifier
        | Kind::ConfigPath
        | Kind::Addresses
        | Kind::Domains
        | Kind::SearchDomains
        | Kind::Routes
        | Kind::Port
        | Kind::Networks
        | Kind::Families
        | Kind::FamilyActions => (value, ""),
    };
    let (choices, hint, numeric) = match spec.kind {
        Kind::Switch => (
            Some(setting_choices(
                &[("true", "On"), ("false", "Off")],
                &value,
                open,
            )),
            String::new(),
            false,
        ),
        Kind::Choice(options) => (
            Some(setting_choices(options, &value, open)),
            String::new(),
            false,
        ),
        Kind::Number(_) | Kind::Positive(_) => (None, "Empty for the default.".to_owned(), true),
        Kind::Rate => (
            None,
            match unreadable {
                Some(problem) => problem,
                None => "Empty for the default.".to_owned(),
            },
            false,
        ),
        Kind::Addresses => (None, "Separate several with commas.".to_owned(), false),
        Kind::Port => (
            None,
            "Empty for no plain metrics port. 8447 is next to the image's other ports.".to_owned(),
            true,
        ),
        Kind::Networks => (
            None,
            "Addresses or networks with a prefix, separated by commas. Only these can connect to the \
             port."
                .to_owned(),
            false,
        ),
        Kind::Domains | Kind::Routes => (
            None,
            "Separate several with commas. Empty for none.".to_owned(),
            false,
        ),
        Kind::SearchDomains => (
            None,
            "Separate several with spaces. Empty for none.".to_owned(),
            false,
        ),
        Kind::Text => (None, "Empty for none.".to_owned(), false),
        Kind::Url => (None, String::new(), false),
        Kind::GroupChoices => (
            None,
            "Separate several with commas. After a group, put the name users see in brackets \
             if it differs. Empty for none."
                .to_owned(),
            false,
        ),
        Kind::Servers => (
            None,
            "Separate several with commas, each an address with an optional port. After one, \
             put the name users see in brackets if it differs. This server is added if left \
             out. Empty for none."
                .to_owned(),
            false,
        ),
        Kind::Secret if secret_set => (
            None,
            "Set and never shown. Leave empty to keep it.".to_owned(),
            false,
        ),
        Kind::Secret => (None, "Not set.".to_owned(), false),
        Kind::HostPort => (
            None,
            "A host name or address, with :port if not 1812. Accounting goes to port 1813 on \
             the same host. Empty for none."
                .to_owned(),
            false,
        ),
        Kind::HostName => (
            None,
            "A host name, such as vpn.example.com. Empty for none.".to_owned(),
            false,
        ),
        Kind::Https => (
            None,
            "An https:// address. Empty for none.".to_owned(),
            false,
        ),
        Kind::Identifier => (
            None,
            "Letters, digits, dots, underscores, colons and hyphens. Empty for the default."
                .to_owned(),
            false,
        ),
        Kind::ConfigPath => (
            None,
            "A file under /config. Empty for none.".to_owned(),
            false,
        ),
        Kind::Families => (
            None,
            "Their alerts still show on Live events.".to_owned(),
            false,
        ),
        Kind::FamilyActions => (
            None,
            "Families such as ET INFO and ET HUNTING match everyday traffic, too. Changes take up \
             to a minute."
                .to_owned(),
            false,
        ),
    };
    SettingField {
        name: spec.name,
        id: spec.field_id(),
        label: spec.label,
        value,
        open,
        locked,
        pending: setting.pending(),
        numeric,
        unit,
        hint,
        placeholders: spec.kind == Kind::Url,
        choices,
        boxes: None,
        actions: None,
        secret,
        help: crate::settings_help::server(spec.name, false),
        help_on_host: crate::settings_help::server(spec.name, true),
    }
}

/// The Settings page's tab `tab`, or its first, from the helper's reply.
async fn server_settings_view(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    tab: Option<&str>,
) -> Response {
    server_settings_view_with(app, who, notice, tab, None, &[], 0).await
}

/// The Settings page's tab `tab`, or its first, from the helper's reply,
/// with the metrics token made just now when there is one to show, in its
/// fields the values `typed` names, as a refused save submitted them, and
/// the page `page`, counted from 0, of the devices the Device check tab
/// lists.
async fn server_settings_view_with(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    tab: Option<&str>,
    made_token: Option<metrics_page::TokenShown>,
    typed: &[(String, String)],
    page: usize,
) -> Response {
    let reply = app
        .helper
        .call(Call::ServerSettings {
            session: who.session.clone(),
        })
        .await;
    let (settings, servers, sign_on_off, restart) = match reply {
        Ok(Reply::ServerSettings {
            settings,
            servers,
            sign_on_off,
            restart,
        }) => (settings, servers, sign_on_off, restart),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            return plain(StatusCode::FORBIDDEN, &sentence(&message));
        }
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a settings request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    // The Intrusion detection tab offers the families of the rules in force
    // and lists the muted signatures.
    let intrusions = match tab == Some(intrusions_page::TAB) {
        true => match intrusions_page::card(app, who).await {
            Ok(card) => Some(card),
            Err(response) => return *response,
        },
        false => None,
    };
    // The Dynamic DNS tab shows what the last check found.
    let dynamic_dns = match tab == Some(dynamic_dns_page::TAB) {
        true => match dynamic_dns_page::card(app, who).await {
            Ok(card) => Some(card),
            Err(response) => return *response,
        },
        false => None,
    };
    let mut pending = 0;
    let saves_sessions = settings.as_ref().is_some_and(|settings| {
        settings
            .iter()
            .any(|setting| setting.name == "SAVE_SESSIONS" && setting.running == "true")
    });
    let sections = match settings {
        None => None,
        Some(settings) => {
            let mut sections: Vec<SettingsSection> = Vec::new();
            // ocserv keeps select-group-by-url on while cisco-client-compat is.
            let cisco_compat = settings
                .iter()
                .any(|setting| setting.name == "CISCO_COMPAT" && setting.running == "true");
            for spec in SPECS {
                let Some(setting) = settings.iter().find(|setting| setting.name == spec.name)
                else {
                    return failure(&format!("the server's record has no {}", spec.name));
                };
                let mut field = setting_field(spec, setting);
                if spec.name == "GROUP_BY_URL" && cisco_compat && field.open {
                    field.open = false;
                    field.locked = Some("On while Cisco client compatibility is on.".to_owned());
                    field.choices = Some(setting_choices(
                        &[("true", "On"), ("false", "Off")],
                        "true",
                        false,
                    ));
                }
                if spec.name == "OIDC_REDIRECT_URI" {
                    field.hint = "Empty for this server's own address with /sso/callback. \
                                  Register the same address with the provider."
                        .to_owned();
                }
                if spec.name == "METRICS_PORT" && restart {
                    field.hint = "Empty for no plain metrics port.".to_owned();
                }
                if spec.name == "OIDC_USER_CLAIM" {
                    field.hint = "Empty for preferred_username.".to_owned();
                }
                if spec.name == "OIDC_CA_FILE" {
                    field.hint = "A PEM file under /config, for a provider with a certificate \
                                  from a private CA. Empty for the public CAs only."
                        .to_owned();
                }
                if spec.name == crate::devicecheck::TENANT {
                    field.hint = "Your Entra ID tenant's ID, or one of its domains, such as \
                                  example.com. Empty for no device check."
                        .to_owned();
                }
                if spec.name == crate::devicecheck::CLIENT_ID {
                    field.hint =
                        "The ID of the app registration ocpanel looks devices up with.".to_owned();
                }
                if spec.name == crate::devicecheck::MINUTES {
                    field.hint = "1 to 1440 minutes. Empty for 5.".to_owned();
                }
                if spec.name == crate::domains::MINUTES {
                    field.hint = "1 to 30 minutes. Empty for 1.".to_owned();
                }
                if spec.name == crate::domains::ADDRESSES {
                    field.hint =
                        "1000 to 1000000 for all rules together. Empty for 250000.".to_owned();
                }
                if spec.name == "RADIUS_TIMEOUT" {
                    field.hint = "Empty for the default. A server that waits for users to \
                                  approve the sign-in on their phone needs longer."
                        .to_owned();
                }
                if spec.name == "RADIUS_RETRIES" {
                    field.hint =
                        "Empty for the default. Each retry waits as long again.".to_owned();
                }
                if spec.name == "METRICS_PER_USER" {
                    field.hint = "Off: server-wide figures only. On: adds each connected user's \
                                  sessions and bytes, labeled with the user's name."
                        .to_owned();
                }
                if spec.name == "BACKUP_MAX_MB" {
                    field.hint = "Empty for 256 MB. Larger backups are not made, and a larger \
                                  one is refused for a restore."
                        .to_owned();
                }
                if spec.name == "BACKUP_UNPACKED_MAX_MB" {
                    field.hint = "Empty for 1024 MB. A backup that unpacks to more is refused \
                                  before it fills the disk."
                        .to_owned();
                }
                if spec.name == "BACKUP_PASSPHRASE_MIN_LENGTH" {
                    field.hint = "Empty for 16. Anyone with a backup can try passphrases without \
                                  the panel's sign-in limits."
                        .to_owned();
                }
                if spec.name == "BACKUP_WORK_FACTOR" {
                    field.hint = "How costly each passphrase guess is, and how much memory a \
                                  backup or restore uses. A restore cannot open a backup made \
                                  with a higher setting."
                        .to_owned();
                }
                if spec.name == "QUOTA_PERIODS" {
                    field.hint = "Calendar periods start over at midnight and on the 1st, in the \
                                  server's time zone. Rolling periods count the last 24 hours or \
                                  30 days."
                        .to_owned();
                }
                if spec.name == "QUOTA_COUNTS" {
                    field.hint = "Download: from the server to the user. Upload: from the user \
                                  to the server."
                        .to_owned();
                }
                if spec.name == "QUOTA_WARN_PERCENT" {
                    field.hint = "50 to 99. Empty for 80. A user who passes this share of an \
                                  allowance sets off one alert per period."
                        .to_owned();
                }
                if spec.name == "ONBOARDING_LINK_HOURS" {
                    field.hint = "1 to 168 hours. Empty for 72. A link works once. Sending a new \
                                  one cancels the old one."
                        .to_owned();
                }
                if spec.name == "ONBOARDING_EMAIL_KIT" {
                    field.hint = "Off: printed kit only. On: offers to email it, with the \
                                  password and authenticator key only when checked."
                        .to_owned();
                }
                if spec.name == "PORTAL_CONNECTIONS_KEEP_ALIVE" {
                    field.hint = "Off: an open terminal, desktop or file page keeps the session \
                                  alive only while the user works in it. On: it always does."
                        .to_owned();
                }
                if spec.name == "OIDC_KEY_ROTATION_DAYS" {
                    field.hint = "7 to 365 days. Empty for 90. Apps keep accepting the old key \
                                  for 7 days."
                        .to_owned();
                }
                if spec.name == "PORTAL_APPS_DOMAIN" {
                    field.hint = "With apps.example.com, the web app wiki opens at \
                                  wiki.apps.example.com. Empty: at /apps/wiki/."
                        .to_owned();
                }
                if spec.name == "PORTAL_UPLOAD_MAX_MB" {
                    field.hint = "The largest file a user can upload to a file share. Empty for \
                                  1024 MB. 0 for no limit."
                        .to_owned();
                }
                if spec.name == "PORTAL_APPS_VIEW" {
                    field.hint = "Each user may switch to another view offered. This one is \
                                  always offered."
                        .to_owned();
                }
                if spec.name == "IDS_ENABLED" {
                    field.hint = "Uses about 0.5 GB of memory, up to 0.75 GB during the daily \
                                  rule update."
                        .to_owned();
                }
                if spec.name == "IDS_ALERT_PRIORITY" {
                    field.hint =
                        "Every alert shows on Live events, whatever its priority.".to_owned();
                }
                if spec.name == "IDS_GROUP_MINUTES" {
                    field.hint = "Repeats of an alert from one source go out as one count. 0 \
                                  sends each alone. Empty for 10."
                        .to_owned();
                }
                if spec.name == "IDS_UNCHECKED" {
                    field.hint = "Used while a rule family blocks. With Drop them, VPN traffic \
                                  stops until Suricata has loaded its rules."
                        .to_owned();
                }
                if spec.name == "IDS_UNCHECKED_SERVER" {
                    field.hint = "Used with Drop them. With Drop it, the panel and the portal do \
                                  not open over the VPN until Suricata has loaded its rules."
                        .to_owned();
                }
                if spec.name == crate::guard::ACTION {
                    field.hint = "During a lockdown, users and admins sign in from networks and \
                                  browsers they used before, or with a passkey."
                        .to_owned();
                }
                if spec.name == crate::guard::FAILURES {
                    field.hint = "5 to 100000, within 10 minutes. Empty for 50.".to_owned();
                }
                if spec.name == crate::guard::MINUTES {
                    field.hint = "0 to 1440. 0: until an admin ends it. Empty for 15.".to_owned();
                }
                if spec.name == crate::guard::RECORDING_DAYS {
                    field.hint = "3 to 90. Empty for 7. Until then, an attack only sends an \
                                  alert."
                        .to_owned();
                }
                if spec.name == crate::guard::KNOWN {
                    field.hint = "Those are the networks it signed in from.".to_owned();
                }
                if spec.name == crate::guard::KNOWN_DAYS {
                    field.hint = "30 to 730, after the last sign-in from it. Empty for 180. The \
                                  same applies to browsers."
                        .to_owned();
                }
                if spec.name == crate::guard::ACCOUNT_FAILURES {
                    field.hint = "0 to 1000. 0 for never. Empty for 10. The account can still \
                                  sign in from its known networks."
                        .to_owned();
                }
                if spec.name == crate::guard::GUESSED {
                    field.hint =
                        "When it comes from a network the account did not use before.".to_owned();
                }
                if spec.name == crate::guard::DOUBLE {
                    field.hint = "Up to the two limits below. The time of a lockdown grows to \
                                  24 hours at most."
                        .to_owned();
                }
                if spec.name == crate::guard::LOCK_HOURS {
                    field.hint = "1 to 720. Empty for 24. For accounts, and for addresses with \
                                  failed sign-ins."
                        .to_owned();
                }
                if spec.name == crate::guard::BLOCK_DAYS {
                    field.hint = "1 to 365. Empty for 30.".to_owned();
                }
                if spec.name == crate::guard::SIGNALS {
                    field.hint =
                        "From the servers on the Servers page that exchange signals.".to_owned();
                }
                if spec.name == "IDS_SKIP_FAMILIES"
                    && let Some(card) = &intrusions
                {
                    match intrusions_page::family_boxes(&field.value, card.families()) {
                        Ok(boxes) => {
                            if boxes.is_empty() {
                                field.hint =
                                    "The families show once the rules are downloaded.".to_owned();
                            }
                            field.boxes = Some(boxes);
                        }
                        Err(problem) => field.hint = sentence(&problem),
                    }
                }
                if spec.name == "IDS_ACTIONS"
                    && let Some(card) = &intrusions
                {
                    match intrusions_page::FamilyChoices::of(&field.value, card.families()) {
                        Ok(actions) => {
                            if actions.is_empty() {
                                field.hint =
                                    "The families show once the rules are downloaded.".to_owned();
                            }
                            field.actions = Some(actions);
                        }
                        Err(problem) => field.hint = sentence(&problem),
                    }
                }
                if spec.name == "BACKUP_SERVERS" && !servers.is_empty() {
                    field.hint.push_str(&format!(
                        " Every server of this cluster uses the list: {}. Give each the address \
                         clients connect to.",
                        servers.join(", ")
                    ));
                }
                if let Some((_, value)) = typed.iter().find(|(name, _)| name == spec.name) {
                    field = typed_into(field, value);
                }
                if field.pending {
                    pending += 1;
                }
                match sections
                    .iter_mut()
                    .find(|section| section.title == spec.section)
                {
                    Some(section) => section.fields.push(field),
                    None => sections.push(SettingsSection {
                        id: format!("section-{}", sections.len()),
                        title: spec.section,
                        note: section_note(spec.section, &setting.source, restart),
                        fields: vec![field],
                    }),
                }
            }
            Some(sections)
        }
    };
    // Every section is a tab; the page shows the one `tab` names, or the
    // first.
    let current = match (tab, sections.as_ref().and_then(|sections| sections.first())) {
        (Some(tab), _) => tab.to_owned(),
        (None, Some(first)) => section_slug(first.title),
        (None, None) => String::new(),
    };
    let tabs: Vec<SettingsTab> = match &sections {
        Some(sections) => sections
            .iter()
            .map(|section| {
                let slug = section_slug(section.title);
                SettingsTab {
                    label: section.title,
                    icon: section_icon(section.title),
                    current: slug == current,
                    href: format!("/settings/{slug}"),
                }
            })
            .collect(),
        None => Vec::new(),
    };
    let sections = sections.map(|sections| {
        sections
            .into_iter()
            .filter(|section| section_slug(section.title) == current)
            .collect::<Vec<_>>()
    });
    if tab.is_some() && sections.as_ref().is_some_and(Vec::is_empty) {
        return plain(StatusCode::NOT_FOUND, "The Settings page has no such tab.");
    }
    let first = sections
        .iter()
        .flatten()
        .flat_map(|section| &section.fields)
        .next();
    let footnote = match first.map(|field| settings_footnote(field.name, restart)) {
        Some(Ok(footnote)) => footnote,
        Some(Err(error)) => return failure(&error),
        None => "",
    };
    // The Metrics tab also lists the tokens, which only owners manage.
    let metrics_tokens = if current == metrics_page::TAB && matches!(who.role, Role::Owner) {
        let reply = app
            .helper
            .call(Call::MetricsTokens {
                session: who.session.clone(),
            })
            .await;
        match reply {
            Ok(Reply::MetricsTokens { tokens }) => Some(metrics_page::rows(tokens)),
            Ok(Reply::Denied) => return see_other("/login", &[]),
            Ok(Reply::Invalid { message }) => {
                return plain(StatusCode::FORBIDDEN, &sentence(&message));
            }
            Ok(other) => {
                return failure(&format!(
                    "the helper replied to a request for the metrics tokens with {other:?}"
                ));
            }
            Err(error) => return failure(&error),
        }
    } else {
        None
    };
    // The Metrics tab also offers the Grafana dashboard files, to every role.
    let grafana: &'static [crate::metrics::Dashboard] = match current == metrics_page::TAB {
        true => &crate::metrics::DASHBOARDS,
        false => &[],
    };
    // The Backups tab also makes and restores backups, which only owners do.
    let backups = if current == backups_page::TAB && matches!(who.role, Role::Owner) {
        match backups_page::card(app, who).await {
            Ok(card) => Some(card),
            Err(response) => return *response,
        }
    } else {
        None
    };
    // The Device check tab also shows the last check, the devices' CA, the
    // groups and the devices, which only owners see.
    let device_check = if current == device_check_page::TAB && matches!(who.role, Role::Owner) {
        match device_check_page::card(app, who, page).await {
            Ok(card) => Some(card),
            Err(response) => return *response,
        }
    } else {
        None
    };
    // The Connections tab also shows what makes the VPN faster here.
    let speed = if current == speed_card::TAB && sections.is_some() {
        match speed_card::card(app, who).await {
            Ok(card) => Some(card),
            Err(response) => return *response,
        }
    } else {
        None
    };
    html(&ServerSettingsPage {
        title: "Settings - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/settings"),
        notice,
        sections,
        tabs,
        tab: current,
        pending,
        pending_text: format!("{}.", waiting_words(pending, restart)),
        restart,
        footnote,
        saves_sessions,
        csrf: who.csrf.clone(),
        warning_icon: icons::WARNING,
        sign_on_off,
        metrics_tokens,
        made_token,
        grafana,
        copy_icon: icons::COPY,
        backups,
        intrusions,
        dynamic_dns,
        device_check,
        speed,
    })
}

#[derive(Deserialize)]
struct SettingsQuery {
    done: Option<String>,
    /// The page of the devices the Device check tab lists, counted from 1.
    page: Option<usize>,
}

async fn server_settings_page(
    State(app): State<App>,
    Query(query): Query<SettingsQuery>,
    headers: HeaderMap,
) -> Response {
    server_settings_tab_view(&app, query, &headers, None).await
}

async fn server_settings_tab(
    State(app): State<App>,
    Path(tab): Path<String>,
    Query(query): Query<SettingsQuery>,
    headers: HeaderMap,
) -> Response {
    server_settings_tab_view(&app, query, &headers, Some(&tab)).await
}

/// The Settings page's tab `tab`, or its first, with what `query` says a
/// save did.
async fn server_settings_tab_view(
    app: &App,
    query: SettingsQuery,
    headers: &HeaderMap,
    tab: Option<&str>,
) -> Response {
    let who = match signed_in(app, headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let notice = match query.done.as_deref() {
        Some("reloaded") => Some(Notice::done("Saved. Applies to new connections.")),
        Some("waiting") => Some(Notice::done(
            "Saved. Waiting settings apply at the next start.",
        )),
        Some("saved") => Some(Notice::done("Saved.")),
        Some("unchanged") => Some(Notice::done("Nothing changed.")),
        Some("restarted") => Some(Notice::done("Restarted ocserv.")),
        Some("revoked") => Some(Notice::done("Revoked the token.")),
        Some("restore-staged") => Some(Notice::done(
            "Checked. Restart the container to restore it.",
        )),
        Some("restore-cancelled") => Some(Notice::done("Cancelled the restore.")),
        Some("unmuted") => Some(Notice::done(
            "Unmuted. Its alerts go to the alert channels again.",
        )),
        Some("devices-checked") => Some(Notice::done("Checked the devices.")),
        Some("device-ca") => Some(Notice::done(
            "Set the devices' CA. Applies to new connections.",
        )),
        Some("device-ca-removed") => Some(Notice::done("Removed the devices' CA.")),
        Some(_) | None => None,
    };
    let page = query.page.map_or(0, |page| page.saturating_sub(1));
    server_settings_view_with(app, &who, notice, tab, None, &[], page).await
}

/// The settings form's values with the checked boxes and the chosen actions
/// of a families setting, each sent as a value of its own beside an empty one
/// the form always sends, joined into one list.
fn joined_families(values: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut joined: Vec<(String, String)> = Vec::new();
    for (name, value) in values {
        let families = crate::server_settings::spec_of(&name)
            .is_some_and(|spec| matches!(spec.kind, Kind::Families | Kind::FamilyActions));
        match joined
            .iter_mut()
            .find(|(kept, _)| families && *kept == name)
        {
            Some(_) if value.is_empty() => {}
            Some((_, list)) if list.is_empty() => *list = value,
            Some((_, list)) => {
                list.push(',');
                list.push_str(&value);
            }
            None => joined.push((name, value)),
        }
    }
    joined
}

async fn save_server_settings(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let mut csrf = None;
    let mut tab = None;
    let mut next = None;
    let mut values = Vec::new();
    for (name, value) in form {
        match name.as_str() {
            "csrf" => csrf = Some(value),
            "tab" => tab = Some(value),
            "next" => next = Some(value),
            _ => values.push((name, value)),
        }
    }
    let Some(csrf) = csrf else {
        return bad_request("the form had no CSRF token");
    };
    let values = joined_families(values);
    // A saved change goes on to the tab the admin chose when the page asked
    // to save before switching, else back to the tab the form came from; a
    // refused one stays on that tab, the one with the refused setting.
    let page = match [next.as_deref(), tab.as_deref()]
        .into_iter()
        .flatten()
        .find(|tab| !tab.is_empty() && settings_tab_known(tab))
    {
        Some(tab) => format!("/settings/{tab}"),
        None => "/settings".to_owned(),
    };
    let typed = values.clone();
    let reply = app
        .helper
        .call(Call::SetServerSettings {
            session: who.session.clone(),
            csrf,
            values,
        })
        .await;
    match reply {
        Ok(Reply::ServerSettingsSaved { effect }) => {
            let done = match effect {
                SettingsEffect::Reloaded => "reloaded",
                SettingsEffect::NextStart => "waiting",
                SettingsEffect::AtOnce => "saved",
                SettingsEffect::Unchanged => "unchanged",
            };
            see_other_to(&format!("{page}?done={done}"))
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            server_settings_view_with(&app, &who, notice, tab.as_deref(), None, &typed, 0).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a settings change with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "alerts.html")]
struct AlertsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    csrf: String,
    topics: Vec<TopicChoice>,
    /// How many topics the admin chose, as the card's pill says it; none
    /// when they chose none.
    chosen: Option<String>,
    channels: Vec<ChannelRow>,
    /// How many channels the admin has of the most they may, and whether
    /// that is all they may have.
    count: String,
    full: bool,
    max_channels: usize,
    /// Why email alerts cannot go out yet, while no mail server is set.
    email_note: Option<&'static str>,
    /// The mail server card, for an owner.
    mail: Option<MailCard>,
    /// The ticks of the dialog for a new channel: a new choice's defaults.
    new_events: alert_channels::EventTicks,
    /// The priorities the dialog offers a new Gotify or Pushover channel.
    gotify_priorities: Vec<alert_channels::PriorityChoice>,
    pushover_priorities: Vec<alert_channels::PriorityChoice>,
    bell_icon: &'static str,
    send_icon: &'static str,
    mail_icon: &'static str,
    warning_icon: &'static str,
}

/// A topic on the Alerts page, with what it covers for this admin.
struct TopicChoice {
    key: &'static str,
    title: &'static str,
    hint: String,
    checked: bool,
}

/// One of the admin's channels as the Alerts page lists it.
struct ChannelRow {
    id: u32,
    kind: String,
    icon: &'static str,
    label: String,
    unencrypted: bool,
    /// The pill's class and words, and what it says of the last or next
    /// message: the words before its time, the time, and the words after.
    pill: (&'static str, &'static str),
    before: String,
    at: Option<Stamp>,
    after: String,
    /// What it takes of the live events and audit lines, in words.
    events: String,
    /// The ticks of its Events dialog.
    ticks: alert_channels::EventTicks,
    /// Whether its admin has saved a choice of events.
    chosen: bool,
}

/// The mail server card an owner sees.
struct MailCard {
    from_env: bool,
    /// Whether the panel saved one, which may be removed.
    saved: bool,
    /// The server in words, when one is set.
    summary: Option<String>,
    host: String,
    /// The port typed, empty when it is the security's usual one.
    port: String,
    user: String,
    from: String,
    password_set: bool,
    securities: Vec<SecurityChoice>,
}

struct SecurityChoice {
    key: &'static str,
    words: &'static str,
    selected: bool,
}

fn topic_choice(topic: Topic, view: &AlertsView) -> TopicChoice {
    let (title, hint) = match topic {
        Topic::Blocks => (
            "Automatic blocks",
            "An address blocked at the firewall after repeated bans, as it happens.".to_owned(),
        ),
        Topic::SignIns => (
            "Sign-ins from outside",
            match view.owner {
                true => "Any admin's sign-in to this panel from outside the trusted networks, \
                         PANEL_LAN_NETWORKS, as it happens."
                    .to_owned(),
                false => "Your own sign-ins to this panel from outside the trusted networks, \
                          PANEL_LAN_NETWORKS, as they happen. Owners hear of every admin's."
                    .to_owned(),
            },
        ),
        Topic::CountryDrops => (
            "Country rule drops",
            match view.country_rules_on {
                true => "Once a day, just after midnight UTC: how many packets the country \
                         rules dropped the day before."
                    .to_owned(),
                false => "Once a day, just after midnight UTC: how many packets the country \
                          rules dropped the day before. The country rules are off, so there is \
                          nothing to count yet."
                    .to_owned(),
            },
        ),
        Topic::Locations => (
            "Location checks",
            "Each sign-in to the VPN or this panel that the location checks refused or found \
             unusual, as it happens, with the reasons. Also each VPN sign-in that went through \
             unchecked because its check could not run."
                .to_owned(),
        ),
        Topic::Devices => (
            "Device check",
            match view.owner {
                true => "Each VPN sign-in refused and each VPN session ended because its device \
                         is not compliant in Entra ID, as it happens, with the reason. Owners \
                         with a channel get these until they choose here."
                    .to_owned(),
                false => "Each VPN sign-in refused and each VPN session ended because its device \
                          is not compliant in Entra ID, as it happens, with the reason."
                    .to_owned(),
            },
        ),
        Topic::Attacks => (
            "Attack protection",
            match view.owner {
                true => "When many sign-ins fail, when a lockdown begins, goes on and ends, and \
                         when an account is locked or its password was probably guessed. Owners \
                         with a channel get these until they choose here."
                    .to_owned(),
                false => "When many sign-ins fail, when a lockdown begins, goes on and ends, and \
                          when an account is locked or its password was probably guessed."
                    .to_owned(),
            },
        ),
        Topic::Quotas => (
            "Data allowances and last days",
            match view.owner {
                true => "When a VPN user passes the alert percentage of a data allowance, set \
                         on the Quotas tab, or uses one up, once per period. Also when a user's \
                         last day passes. Owners with a channel get these until they choose here."
                    .to_owned(),
                false => "When a VPN user passes the alert percentage of a data allowance, set \
                          on the Quotas tab, or uses one up, once per period. Also when a user's \
                          last day passes."
                    .to_owned(),
            },
        ),
        Topic::Intrusions => (
            "Intrusion detection",
            match view.owner {
                true => "Suricata's alerts that pass the filters on the Intrusion detection tab, \
                         as they happen, then a count of each one's repeats. Owners with a \
                         channel get these until they choose here."
                    .to_owned(),
                false => "Suricata's alerts that pass the filters on the Intrusion detection \
                          tab, as they happen, then a count of each one's repeats."
                    .to_owned(),
            },
        ),
        Topic::Servers => (
            "Other servers",
            match view.owner {
                true => "When two checks in a row, a minute apart, find that a server on the \
                         Servers page does not respond, refuses its token or runs no VPN server, \
                         and when it works again. Owners with a channel get these until they \
                         choose here."
                    .to_owned(),
                false => "When two checks in a row, a minute apart, find that a server on the \
                          Servers page does not respond, refuses its token or runs no VPN \
                          server, and when it works again. A server you may use only through a \
                          group sends you none."
                    .to_owned(),
            },
        ),
        Topic::Tunnels => (
            "IPsec tunnels",
            match view.owner {
                true => "When an IPsec tunnel on the Sites page is down for a minute, and when \
                         it is up again. Owners with a channel get these until they choose here."
                    .to_owned(),
                false => "When an IPsec tunnel on the Sites page is down for a minute, and when \
                          it is up again."
                    .to_owned(),
            },
        ),
    };
    TopicChoice {
        key: topic.key(),
        title,
        hint,
        checked: view.topics.contains(&topic),
    }
}

fn channel_row(channel: &ChannelView, owner: bool) -> ChannelRow {
    let status = &channel.status;
    let pending = status.pending.words();
    if let (Some(why), Some(due)) = (&status.limited, status.due) {
        return ChannelRow {
            pill: ("pill-warn", "Rate limited"),
            before: format!("{pending}, next try at"),
            at: Some(stamp(due)),
            after: format!(". {}", sentence(why)),
            ..channel_row_with(channel, owner)
        };
    }
    channel_row_with(channel, owner)
}

/// `channel`'s row, its pill and words from how its messages stand
/// without a wait the service set.
fn channel_row_with(channel: &ChannelView, owner: bool) -> ChannelRow {
    let tries = alerts::RETRY_AFTER.len() + 1;
    let status = &channel.status;
    let pending = status.pending.words();
    let (pill, before, at, after) = match (status.trying, status.due, &status.last) {
        (Some(attempt), None, _) => (
            ("pill-info", "Sending"),
            format!("{pending}, try {attempt} of {tries} under way"),
            None,
            String::new(),
        ),
        (Some(attempt), Some(due), _) => (
            ("pill-warn", "Retrying"),
            format!("{pending}, try {attempt} of {tries} at"),
            Some(stamp(due)),
            String::new(),
        ),
        (None, Some(due), _) => (
            ("pill-info", "Waiting"),
            format!("{pending}, going at"),
            Some(stamp(due)),
            String::new(),
        ),
        (None, None, Some(Last::Sent { time, count })) => (
            ("pill-ok", "Sent"),
            format!("{} at", count.words()),
            Some(stamp(*time)),
            String::new(),
        ),
        (
            None,
            None,
            Some(Last::Failed {
                time,
                count,
                tries: made,
                error,
            }),
        ) => (
            ("pill-bad", "Failed"),
            format!("Could not send {} at", count.words()),
            Some(stamp(*time)),
            format!(
                ", after {}: {}",
                alerts::tries_words(*made),
                sentence(error)
            ),
        ),
        (None, None, None) => (
            ("pill-mute", "Nothing sent"),
            "No message yet. Send a test to check that it works.".to_owned(),
            None,
            String::new(),
        ),
    };
    let icon = match channel.kind.as_str() {
        "ntfy" | "Gotify" => icons::BELL_SIMPLE,
        "Telegram" => icons::TELEGRAM_LOGO,
        "webhook" => icons::WEBHOOKS_LOGO,
        "Microsoft Teams" => icons::USERS_THREE,
        "Pushover" => icons::PHONE,
        "Matrix" => icons::CHAT_CENTERED_TEXT,
        "email" => icons::ENVELOPE_SIMPLE,
        _other => icons::PAPER_PLANE_TILT,
    };
    ChannelRow {
        id: channel.id,
        kind: channel.kind.clone(),
        icon,
        label: channel.label.clone(),
        unencrypted: channel.unencrypted,
        pill,
        before,
        at,
        after,
        events: alert_channels::events_label(channel.events.as_ref()),
        ticks: alert_channels::event_ticks(channel.events.as_ref(), owner),
        chosen: channel.events.is_some(),
    }
}

fn mail_card(view: &AlertsView) -> Option<MailCard> {
    if !view.owner {
        return None;
    }
    let mail = view.mail.as_ref();
    let security = match mail {
        Some(server) => server.security,
        None => Security::Starttls,
    };
    let (host, port, user, from) = match mail {
        Some(server) => (
            server.host.clone(),
            match server.port == server.security.default_port() {
                true => String::new(),
                false => server.port.to_string(),
            },
            match &server.user {
                Some(user) => user.clone(),
                None => String::new(),
            },
            server.from.clone(),
        ),
        None => (String::new(), String::new(), String::new(), String::new()),
    };
    Some(MailCard {
        from_env: view.mail_from_env,
        saved: mail.is_some() && !view.mail_from_env,
        summary: mail.map(|server| server.label.clone()),
        host,
        port,
        user,
        from,
        password_set: mail.is_some_and(|server| server.password_set),
        securities: Security::ALL
            .iter()
            .map(|choice| SecurityChoice {
                key: choice.key(),
                words: match choice {
                    Security::Tls => "TLS, usually port 465",
                    Security::Starttls => "STARTTLS, usually port 587",
                    Security::Plain => "None, to a relay without a password, usually port 25",
                },
                selected: *choice == security,
            })
            .collect(),
    })
}

fn alerts_page_of(app: &App, who: &Who, notice: Option<Notice>, view: AlertsView) -> AlertsPage {
    let chosen = match view.topics.len() {
        0 => None,
        count => Some(format!("{count} of {}", Topic::ALL.len())),
    };
    let email_note = match (view.mail_set, view.owner) {
        (true, _) => None,
        (false, true) => Some("Email needs a mail server. Set one on the card below."),
        (false, false) => Some("Email needs a mail server. An owner sets it on this page."),
    };
    AlertsPage {
        title: "Alerts - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/alerts"),
        notice,
        csrf: who.csrf.clone(),
        topics: Topic::ALL
            .iter()
            .map(|topic| topic_choice(*topic, &view))
            .collect(),
        chosen,
        channels: view
            .channels
            .iter()
            .map(|channel| channel_row(channel, view.owner))
            .collect(),
        count: format!("{} of {}", view.channels.len(), view.max_channels),
        full: view.channels.len() >= view.max_channels,
        max_channels: view.max_channels,
        email_note,
        mail: mail_card(&view),
        new_events: alert_channels::event_ticks(None, view.owner),
        gotify_priorities: alert_channels::gotify_priorities(),
        pushover_priorities: alert_channels::pushover_priorities(),
        bell_icon: icons::BELL_RINGING,
        send_icon: icons::PAPER_PLANE_TILT,
        mail_icon: icons::ENVELOPE_SIMPLE,
        warning_icon: icons::WARNING,
    }
}

async fn alerts_page(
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
        Some("topics") => Some(Notice::done("Saved what alerts you.")),
        Some("added") => Some(Notice::done("Added the channel.")),
        Some("events") => Some(Notice::done("Saved the channel's events.")),
        Some("test") => Some(Notice::done("Sent a test. Reload to see the result.")),
        Some("removed") => Some(Notice::done("Removed the channel.")),
        Some("mail") => Some(Notice::done("Saved the mail server.")),
        Some("mail_removed") => Some(Notice::done("Removed the mail server.")),
        Some(_) | None => None,
    };
    alerts_view(&app, &who, notice).await
}

async fn alerts_view(app: &App, who: &Who, notice: Option<Notice>) -> Response {
    let reply = app
        .helper
        .call(Call::Alerts {
            session: who.session.clone(),
        })
        .await;
    match reply {
        Ok(Reply::Alerts { view }) => html(&alerts_page_of(app, who, notice, *view)),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to an alerts request with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The page after a change on the Alerts page: `done` when it was made,
/// else the Alerts page with the reason.
async fn alerts_reply(
    app: &App,
    who: &Who,
    reply: Result<Reply, String>,
    done: &'static str,
) -> Response {
    match reply {
        Ok(Reply::Done) => see_other(done, &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            alerts_view(app, who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change to alerts with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Saves the topics ticked on the Alerts page.
async fn set_alert_topics(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let mut csrf = String::new();
    let mut topics = Vec::new();
    for (name, value) in form {
        match name.as_str() {
            "csrf" => csrf = value,
            "topic" => match Topic::parse(&value) {
                Some(topic) => topics.push(topic),
                None => return bad_request(&format!("'{value}' is not an alert")),
            },
            other => return bad_request(&format!("'{other}' is not a field of the alerts")),
        }
    }
    let reply = app
        .helper
        .call(Call::SetAlertTopics {
            session: who.session.clone(),
            csrf,
            topics,
        })
        .await;
    alerts_reply(&app, &who, reply, "/alerts?done=topics").await
}

#[derive(Deserialize)]
struct ChannelIdForm {
    csrf: String,
    id: u32,
}

async fn test_alert_channel(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ChannelIdForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::TestAlertChannel {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    alerts_reply(&app, &who, reply, "/alerts?done=test").await
}

async fn remove_alert_channel(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<ChannelIdForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveAlertChannel {
            session: who.session.clone(),
            csrf: form.csrf,
            id: form.id,
        })
        .await;
    alerts_reply(&app, &who, reply, "/alerts?done=removed").await
}

#[derive(Deserialize)]
struct MailForm {
    csrf: String,
    host: String,
    #[serde(default)]
    port: String,
    security: String,
    #[serde(default)]
    user: String,
    #[serde(default)]
    password: String,
    from: String,
}

async fn set_mail_server(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<MailForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::SetMailServer {
            session: who.session.clone(),
            csrf: form.csrf,
            server: MailEntry {
                host: form.host,
                port: form.port,
                security: form.security,
                user: form.user,
                password: form.password,
                from: form.from,
            },
        })
        .await;
    alerts_reply(&app, &who, reply, "/alerts?done=mail").await
}

#[derive(Deserialize)]
struct MailRemoveForm {
    csrf: String,
}

async fn remove_mail_server(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<MailRemoveForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemoveMailServer {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    alerts_reply(&app, &who, reply, "/alerts?done=mail_removed").await
}

#[derive(Template)]
#[template(path = "account.html")]
struct AccountPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    notice: Option<Notice>,
    name: String,
    role: &'static str,
    /// What the role lets the admin do, in words.
    role_scope: &'static str,
    added: Stamp,
    last_login: Option<Stamp>,
    authenticator_app: bool,
    passkeys: Vec<PasskeyRow>,
    /// Why passkeys cannot be added here, as a sentence, when they cannot.
    passkeys_unavailable: Option<String>,
    /// Whether the admin has room for another passkey.
    passkey_room: bool,
    max_passkeys: usize,
    name_chars: usize,
    other_sessions: usize,
    /// Where else the admin is signed in, in words.
    elsewhere: String,
    csrf: String,
    id_icon: &'static str,
    key_icon: &'static str,
    phone_icon: &'static str,
    passkey_icon: &'static str,
    laptop_icon: &'static str,
    warning: &'static str,
    /// Whether the location checks are on, which the vacation card needs;
    /// the last day of the admin's vacation, while it lasts; and the first
    /// and last day a vacation may end on.
    locations_on: bool,
    vacation: Option<String>,
    vacation_from: String,
    vacation_to: String,
    location_icon: &'static str,
    /// The provider accounts linked to the admin's.
    linked: Vec<identity_pages::LinkedRow>,
    /// The identity providers the admin can link an account of.
    link_options: Vec<crate::protocol::ProviderButton>,
    /// The LDAP directories the admin can link an account of.
    link_directories: Vec<crate::protocol::DirectoryButton>,
    /// The email of the Cloudflare Access identity the page offers to link,
    /// or an empty text when the token names none.
    access_link: Option<String>,
    /// The admin's API tokens, a token made just now, shown once, and the
    /// first day a token's last day may be: today, in UTC.
    api_tokens: Vec<api_tokens_page::TokenRow>,
    made_token: Option<api_tokens_page::TokenShown>,
    token_first_day: String,
}

/// A passkey as an Account page, the portal's included, or a VPN user's
/// settings page lists it.
struct PasskeyRow {
    name: String,
    added: Stamp,
    last_used: Option<Stamp>,
}

fn passkey_rows(views: Vec<PasskeyView>) -> Vec<PasskeyRow> {
    views
        .into_iter()
        .map(|view| PasskeyRow {
            name: view.name,
            added: stamp(view.created),
            last_used: view.last_used.map(stamp),
        })
        .collect()
}

fn role_scope(role: Role) -> &'static str {
    match role {
        Role::Owner => "can see and change everything",
        Role::Operator => {
            "can change VPN users, groups, sessions, bans, sites, firewall rules and apps"
        }
        Role::Viewer => "can see the same pages as an operator, but cannot change the server",
    }
}

async fn account_page(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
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
        Some("password") => Some(Notice::done(
            "Changed your password and ended your other sessions.",
        )),
        Some("app") => Some(Notice::done("Your authenticator app is on.")),
        Some("passkey") => Some(Notice::done("Added your passkey.")),
        Some("passkey_removed") => Some(Notice::done("Removed the passkey.")),
        Some("signed_out") => Some(Notice::done("Signed out everywhere else.")),
        Some("vacation") => Some(Notice::done("Saved your vacation.")),
        Some("linked") => Some(Notice::done("Linked the account.")),
        Some("already_linked") => Some(Notice::done("That account was already linked.")),
        Some("unlinked") => Some(Notice::done("Unlinked the account.")),
        Some("api_token_removed") => Some(Notice::done("Removed the API token.")),
        Some(_) | None => None,
    };
    account_view(&app, &who, notice, &access).await
}

/// The Account page, with `notice` at its top. It offers to link the
/// Cloudflare Access identity that came with the request when that identity
/// is linked to no admin.
async fn account_view(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    access: &access_gate::AccessSeen,
) -> Response {
    account_view_with(app, who, notice, access, None).await
}

/// The Account page, with `notice` at its top and the API token `made`
/// just now shown once.
async fn account_view_with(
    app: &App,
    who: &Who,
    notice: Option<Notice>,
    access: &access_gate::AccessSeen,
    made: Option<api_tokens_page::TokenShown>,
) -> Response {
    let access_link = access.unlinked_email();
    let api_tokens = match api_tokens_page::tokens(app, who).await {
        Ok(view) => api_tokens_page::rows(view.personal),
        Err(response) => return *response,
    };
    let reply = app
        .helper
        .call(Call::Account {
            session: who.session.clone(),
        })
        .await;
    let (admin, other_sessions, passkeys, passkeys_unavailable, locations_on) = match reply {
        Ok(Reply::AdminAccount {
            admin,
            other_sessions,
            passkeys,
            passkeys_unavailable,
            locations_on,
        }) => (
            admin,
            other_sessions,
            passkeys,
            passkeys_unavailable,
            locations_on,
        ),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to an account request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let (vacation_from, vacation_to) = match clock::now() {
        Ok(now) => vacation_range(now),
        Err(error) => return failure(&error),
    };
    let options = match identity_pages::sign_in_options(app).await {
        Ok(options) => options,
        Err(response) => return *response,
    };
    html(&AccountPage {
        title: "Your account - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/account"),
        notice,
        linked: identity_pages::linked_rows(&admin.identities, &options),
        link_options: options.providers,
        link_directories: options.directories,
        locations_on,
        vacation: admin.vacation_until.map(vacation_last_day),
        token_first_day: vacation_from.clone(),
        vacation_from,
        vacation_to,
        location_icon: icons::MAP_PIN,
        role: role_name(admin.role),
        role_scope: role_scope(admin.role),
        added: stamp(admin.created),
        last_login: admin.last_login.map(stamp),
        authenticator_app: admin.authenticator_app,
        passkey_room: passkeys.len() < passkey::MAX_PASSKEYS,
        passkeys: passkey_rows(passkeys),
        passkeys_unavailable: passkeys_unavailable
            .map(|reason| sentence(&format!("passkeys cannot be used here: {reason}"))),
        max_passkeys: passkey::MAX_PASSKEYS,
        name_chars: passkey::MAX_NAME_CHARS,
        other_sessions,
        elsewhere: match other_sessions {
            0 => "This is your only session.".to_owned(),
            1 => "You have 1 other session, in another browser or on another device.".to_owned(),
            count => {
                format!("You have {count} other sessions, in other browsers or on other devices.")
            }
        },
        csrf: who.csrf.clone(),
        name: admin.name,
        id_icon: icons::ID_CARD,
        key_icon: icons::SHIELD_STAR,
        phone_icon: icons::PHONE,
        passkey_icon: icons::FINGERPRINT,
        laptop_icon: icons::LAPTOP,
        warning: icons::WARNING,
        access_link,
        api_tokens,
        made_token: made,
    })
}

/// What the page's script shows when the admin's session is gone.
const SESSION_ENDED: &str = "Your session has ended. Sign in again.";

#[derive(Deserialize)]
struct PasskeyNameForm {
    csrf: String,
    name: String,
}

/// Starts adding a passkey for the signed-in admin: the options for the
/// browser's passkey prompt, for the page's script.
async fn add_passkey_begin(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasskeyNameForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, SESSION_ENDED, &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::PasskeyBegin {
            session: who.session,
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::PasskeyOptions { options }) => json_body(StatusCode::OK, options, &[]),
        Ok(Reply::Invalid { message }) => {
            json_error(StatusCode::BAD_REQUEST, &sentence(&message), &[])
        }
        Ok(Reply::Denied) => json_error(StatusCode::UNAUTHORIZED, SESSION_ENDED, &[]),
        Ok(other) => failure(&format!(
            "the helper replied to the start of a passkey with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct PasskeyAddForm {
    csrf: String,
    credential: String,
}

/// Adds the passkey the browser registered, and tells the page's script
/// where to go: the dashboard after a first second factor, else the Account
/// page.
async fn add_passkey_finish(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasskeyAddForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, SESSION_ENDED, &[]),
        Err(error) => return failure(&error),
    };
    let next = match who.scope {
        Scope::Enrollment => "/",
        Scope::Full => "/account?done=passkey",
    };
    let reply = app
        .helper
        .call(Call::PasskeyFinish {
            session: who.session,
            csrf: form.csrf,
            credential: form.credential,
        })
        .await;
    match reply {
        Ok(Reply::Done) => json_next(next, &[]),
        Ok(Reply::Invalid { message }) => {
            json_error(StatusCode::BAD_REQUEST, &sentence(&message), &[])
        }
        Ok(Reply::Denied) => json_error(StatusCode::UNAUTHORIZED, SESSION_ENDED, &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a new passkey with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

async fn remove_passkey(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<PasskeyNameForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemovePasskey {
            session: who.session.clone(),
            csrf: form.csrf,
            name: form.name,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/account?done=passkey_removed", &[]),
        Ok(Reply::Invalid { message }) => {
            account_view(
                &app,
                &who,
                Some(Notice::refused(sentence(&message))),
                &access,
            )
            .await
        }
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a passkey removal with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct SignOutForm {
    csrf: String,
}

async fn end_other_sessions(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<SignOutForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::EndOtherSessions {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other("/account?done=signed_out", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(other) => failure(&format!(
            "the helper replied to a sign-out elsewhere with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct DoneQuery {
    done: Option<String>,
}

async fn groups_page(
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
        Some("removed") => Some(Notice::done(
            "Removed the group's settings. Applies from the next connection.",
        )),
        Some("sign-in") => Some(Notice::done(
            "Saved the sign-in groups. Shown from the next sign-in.",
        )),
        Some(_) | None => None,
    };
    groups_view(&app, &who, notice).await
}

/// The Groups page: every group the password file names or that has a
/// settings file, with its members and the settings in effect for them.
async fn groups_view(app: &App, who: &Who, notice: Option<Notice>) -> Response {
    let reply = app
        .helper
        .call(Call::ListGroups {
            session: who.session.clone(),
        })
        .await;
    let (groups, server, readable, sign_in, uncovered) = match reply {
        Ok(Reply::Groups {
            groups,
            server,
            readable,
            sign_in,
            uncovered,
        }) => (groups, server, readable, sign_in, uncovered),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a group list request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let cards = groups
        .into_iter()
        .map(|group| {
            let effective = match &group.settings {
                Some(settings) => settings.over(&server),
                None => server.clone(),
            };
            let offer = sign_in
                .groups
                .iter()
                .find(|(name, _)| *name == group.name)
                .map(|(_, label)| label.clone());
            GroupCard {
                sign_in: match (sign_in.known, &offer) {
                    (false, _) => "Set outside the panel".to_owned(),
                    (true, Some(Some(label))) => format!("Offered as {label}"),
                    (true, Some(None)) => "Offered".to_owned(),
                    (true, None) => "Not offered".to_owned(),
                },
                offered: offer.is_some(),
                label: match offer {
                    Some(Some(label)) => label,
                    Some(None) | None => String::new(),
                },
                members: match group.members.as_slice() {
                    [] => "No members yet".to_owned(),
                    [one] => format!("1 member: {one}"),
                    many => format!("{} members: {}", many.len(), many.join(", ")),
                },
                own: group.settings.is_some(),
                tunnel: capitalized(&routes_text(&effective.routes)),
                dns: match crate::dns_filters::of(&effective.dns) {
                    Some(filter) => filter.label.to_owned(),
                    None if effective.dns.is_empty() => "None".to_owned(),
                    None => effective.dns.join(", "),
                },
                bandwidth: bandwidth_text(effective.download, effective.upload),
                restricted: match effective.restrict {
                    Some(true) => "Yes, to its routes",
                    Some(false) | None => "No",
                },
                uncovered: uncovered.contains(&group.name),
                name: group.name,
            }
        })
        .collect();
    html(&GroupsPage {
        title: "Groups - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, "/groups"),
        notice,
        cards,
        can_operate: !matches!(who.role, Role::Viewer) && who.accepts_changes(),
        can_offer: matches!(who.role, Role::Owner)
            && who.accepts_changes()
            && sign_in.locked.is_none(),
        sign_in_locked: sign_in.locked,
        csrf: who.csrf.clone(),
        readable,
        group_icon: icons::USERS_THREE,
    })
}

#[derive(Deserialize)]
struct SignInGroupForm {
    csrf: String,
    offered: String,
    label: String,
}

/// Offers a group at sign-in under the name typed, or stops offering it,
/// from the group's dialog on the Groups page.
async fn set_sign_in_group(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<SignInGroupForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let offered = match form.offered.as_str() {
        "yes" => true,
        "no" => false,
        other => return bad_request(&format!("'{other}' is not yes or no")),
    };
    let reply = app
        .helper
        .call(Call::SetSignInGroup {
            session: who.session.clone(),
            csrf: form.csrf,
            group: name,
            offered,
            label: form.label,
        })
        .await;
    match reply {
        Ok(Reply::ServerSettingsSaved { .. }) => see_other("/groups?done=sign-in", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            groups_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change to the groups offered at sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct NewGroupForm {
    csrf: String,
    name: String,
}

/// Creates a group's settings file with nothing set yet, and opens its
/// settings. A group that already has one is refused.
async fn create_group(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<NewGroupForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let name = form.name.trim().to_owned();
    let existing = app
        .helper
        .call(Call::GetOverrides {
            session: who.session.clone(),
            owner: Owner::Group,
            name: name.clone(),
        })
        .await;
    match existing {
        Ok(Reply::Overrides { own: None, .. }) => {}
        Ok(Reply::Overrides { own: Some(_), .. }) => {
            return groups_view(
                &app,
                &who,
                Some(Notice::refused(format!(
                    "The group {name} already has settings. Open it below to change them."
                ))),
            )
            .await;
        }
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            return groups_view(&app, &who, Some(Notice::refused(sentence(&message)))).await;
        }
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a settings request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    }
    let reply = app
        .helper
        .call(Call::SetOverrides {
            session: who.session.clone(),
            csrf: form.csrf,
            owner: Owner::Group,
            name: name.clone(),
            form: Some(OverridesForm::default()),
            section: None,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other_to(&format!("/groups/{name}?done=created")),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            groups_view(&app, &who, Some(Notice::refused(sentence(&message)))).await
        }
        Ok(other) => failure(&format!("the helper replied to a new group with {other:?}")),
        Err(error) => failure(&error),
    }
}

/// The kinds of event a VPN user's page lists as their sign-ins.
const SIGN_IN_EVENTS: [Class; 5] = [
    Class::Connection,
    Class::Failure,
    Class::Location,
    Class::Device,
    Class::Protection,
];

/// A VPN user's sign-ins on their page.
struct SignIns {
    /// Newest first.
    rows: Vec<EventRow>,
    /// The address of every event that names the user.
    every_event: String,
    /// How long events are kept, in words.
    kept: String,
    /// Why the sign-ins show no countries, and whose data names them.
    countries_note: Option<String>,
    country_credit: &'static str,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsPage {
    title: &'static str,
    page: PageLinks,
    shell: Shell,
    heading: String,
    /// Where the settings come from and when they apply.
    intro: String,
    notice: Option<Notice>,
    /// The form's address.
    action: String,
    /// Where the page's "back" link goes.
    back: &'static str,
    back_label: &'static str,
    is_user: bool,
    has_file: bool,
    readable: bool,
    can_operate: bool,
    csrf: String,
    values: OverridesForm,
    /// What each empty field takes instead, in words.
    inherits: Inherits,
    /// The tabs the options are in, and the one shown: its name in the form
    /// and its title.
    tabs: Vec<SettingsTab>,
    section: &'static str,
    section_title: &'static str,
    /// On the What sessions get tab, what a session gets in each group.
    sessions_get: Option<Vec<SessionGroupView>>,
    /// Whether the server's routes follow every session's own.
    append_routes: bool,
    /// The further options on the shown tab that this owner takes.
    extras: Vec<ExtraField>,
    /// The user's or group's name.
    name: String,
    /// The data allowance and last day: the owner's own, as the form shows
    /// them, and for a user the ones that apply to them.
    limit: LimitView,
    /// The allowance form's address.
    limit_action: String,
    /// For a group, whether its members need a compliant device.
    device_need: Option<device_check_page::DeviceNeedCard>,
    sign_ins: Option<SignIns>,
    /// For a user, the devices the location checks recorded them signing in
    /// from, latest first, and the Forget form's address.
    devices: Vec<DeviceRow>,
    forget_action: String,
    /// For a user, the email their onboarding goes to, empty for none, and
    /// the Email form's address.
    email: String,
    email_action: String,
    /// For a user, the other emails a setup link went to, and the address of
    /// the form that removes one.
    others: Vec<String>,
    remove_email_action: String,
    /// For a user, the passkeys they added on the user portal; whether the
    /// page shows them, while the portal offers passkeys or the user has
    /// some; and the Remove form's address.
    portal_passkeys: Vec<PasskeyRow>,
    show_portal_passkeys: bool,
    portal_passkey_action: String,
}

/// A device a VPN user signed in from, as their settings page lists it.
struct DeviceRow {
    /// What the Forget form names.
    fingerprint: String,
    /// The device's name, or what else its client reported when it gave
    /// none; whether it is the name, shown in monospace.
    title: String,
    named: bool,
    /// The rest of what its client reported at the latest sign-in.
    details: String,
    icon: &'static str,
    /// When it was first and last seen, as RFC 3339 UTC timestamps and as
    /// dates and times in UTC, which the page's script shows in local time.
    first_stamp: String,
    first_text: String,
    last_stamp: String,
    last_text: String,
}

fn device_row(view: &DeviceView) -> DeviceRow {
    let device = &view.device;
    let platform = device.platform_words();
    let (title, named) = match (&device.name, &platform, &device.agent) {
        (Some(name), _, _) => (name.clone(), true),
        (None, Some(platform), _) => (platform.clone(), false),
        (None, None, Some(agent)) => (agent.clone(), false),
        (None, None, None) => ("Unnamed device".to_owned(), false),
    };
    let details: Vec<String> = [platform, device.agent.clone()]
        .into_iter()
        .flatten()
        .filter(|part| *part != title)
        .collect();
    let icon = match device.platform.as_deref() {
        Some("apple-ios" | "android") => icons::PHONE,
        Some(_) | None => icons::LAPTOP,
    };
    let first_stamp = clock::rfc3339(view.first_seen);
    let last_stamp = clock::rfc3339(view.last_seen);
    DeviceRow {
        fingerprint: view.fingerprint.clone(),
        title,
        named,
        details: details.join(" · "),
        icon,
        first_text: first_stamp.replace('T', " ").replace('Z', ""),
        first_stamp,
        last_text: last_stamp.replace('T', " ").replace('Z', ""),
        last_stamp,
    }
}

/// One of the further options as the settings page shows it.
struct ExtraField {
    /// The form field's name, `extra-<option>`.
    name: String,
    id: String,
    label: &'static str,
    value: String,
    /// "switch", "list" or "line".
    input: &'static str,
    /// What an empty field takes, in words.
    inherits: String,
    /// [`ADDS_TO_THE_GROUPS`] when the user's group sets this list, else
    /// empty.
    adds: &'static str,
    hint: &'static str,
    /// The unit symbol shown beside a measured number, as "s"; empty for
    /// other fields.
    unit: &'static str,
    /// What its ? says.
    help: &'static str,
}

/// The further options on `section`'s tab that `owner` takes, with their
/// values in `values` and what each takes when empty: the group's value,
/// else the server's. Under a list the group sets, it adds that the user's
/// entries add to it. On a plain host, when `on_host`, the pool's hint
/// leaves out the image's firewall, which a host does not have.
fn extra_fields_of(
    (owner, section): (Owner, Section),
    values: &BTreeMap<String, String>,
    group: Option<&str>,
    group_settings: Option<&Overrides>,
    server: &Overrides,
    on_host: bool,
) -> Vec<ExtraField> {
    let shown = |extra: &extras::Extra, found: &[String]| {
        if extra.kind == ExtraKind::Switch {
            match found {
                [value] if value == "true" => "on".to_owned(),
                [value] if value == "false" => "off".to_owned(),
                _ => found.join(", "),
            }
        } else {
            found.join(", ")
        }
    };
    extras::EXTRAS
        .iter()
        .filter(|extra| extra.section == section && extra.only.is_none_or(|only| only == owner))
        .map(|extra| {
            let from_group = group_settings.and_then(|settings| settings.extra.get(extra.option));
            let inherits = match (from_group, group, server.extra.get(extra.option)) {
                (Some(found), Some(group), _) => {
                    format!("{}, from the group {group}", shown(extra, found))
                }
                (_, _, Some(found)) => format!("{}, from the server", shown(extra, found)),
                _ => "not set".to_owned(),
            };
            let adds = match (from_group, group) {
                (Some(_), Some(_)) if overrides::ADDED_UP.contains(&extra.option) => {
                    ADDS_TO_THE_GROUPS
                }
                (Some(_) | None, _) => "",
            };
            let (input, hint) = match extra.kind {
                ExtraKind::Switch => ("switch", ""),
                ExtraKind::Domains => ("list", "One domain per line."),
                ExtraKind::Networks => ("list", "One network per line, such as 10.0.0.0/8."),
                ExtraKind::Seconds => ("line", ""),
                ExtraKind::Number { .. } => ("line", "A whole number."),
                ExtraKind::Address => ("line", "An IP address."),
                ExtraKind::Address6 => ("line", "An IPv6 address inside the VPN's IPv6 pool."),
                ExtraKind::Pool if on_host => (
                    "line",
                    "A private network for this group only, such as 10.20.0.0/24. It must not \
                     overlap another pool.",
                ),
                ExtraKind::Pool => (
                    "line",
                    "A private network for this group only, such as 10.20.0.0/24. It must not \
                     overlap another pool. The firewall uses it from the next container start.",
                ),
                ExtraKind::Ports => (
                    "line",
                    "Rules such as tcp(443), udp(53). Put them inside !( ) to block those ports \
                     instead.",
                ),
                ExtraKind::Published => (
                    "list",
                    "One network per line, such as 10.10.0.0/24, behind this user's \
                     VPN connection. The firewall policy determines who can connect to them.",
                ),
            };
            ExtraField {
                name: format!("extra-{}", extra.option),
                id: format!("extra-{}", extra.option),
                label: extra.label,
                value: match values.get(extra.option) {
                    Some(value) => value.clone(),
                    None => String::new(),
                },
                input,
                inherits,
                adds,
                hint,
                unit: if matches!(extra.kind, ExtraKind::Seconds) {
                    "s"
                } else {
                    ""
                },
                help: crate::settings_help::option(extra.option),
            }
        })
        .collect()
}

/// What a user's settings page says under a list their group's file sets:
/// ocserv adds the user's entries to the group's.
const ADDS_TO_THE_GROUPS: &str =
    "Values set here are added to the group's. The group's values always apply.";

struct Inherits {
    routes: String,
    /// [`ADDS_TO_THE_GROUPS`] when the user's group sets routes, else empty.
    routes_add: &'static str,
    dns: String,
    /// [`ADDS_TO_THE_GROUPS`] when the user's group sets DNS servers, else
    /// empty.
    dns_add: &'static str,
    download: String,
    upload: String,
    restrict: String,
}

#[derive(Deserialize)]
struct SettingsForm {
    csrf: String,
    /// "save" or "remove".
    action: String,
    /// The tab the form is on, whose fields alone it saves; empty for a form
    /// with every field.
    #[serde(default)]
    section: String,
    #[serde(default)]
    fixed_ipv4: String,
    #[serde(default)]
    routes: String,
    #[serde(default)]
    dns: String,
    #[serde(default)]
    dns_choice: String,
    #[serde(default)]
    download: String,
    #[serde(default)]
    upload: String,
    #[serde(default)]
    restrict: String,
    /// Every other field: the further options, named `extra-<option>`.
    #[serde(flatten)]
    extra: BTreeMap<String, String>,
}

/// The further options of a settings form by ocserv option. A field not
/// named `extra-<option>` keeps its name, so the helper refuses it.
fn extra_fields(fields: BTreeMap<String, String>) -> BTreeMap<String, String> {
    fields
        .into_iter()
        .map(|(name, value)| match name.strip_prefix("extra-") {
            Some(option) => (option.to_owned(), value),
            None => (name, value),
        })
        .collect()
}

/// The icon of a settings page's tab. A tab that shares its subject with a
/// tab of the server's Settings page takes that tab's icon: the routes the
/// Tunnel and firewall wall, DNS the address book, and Sessions the
/// Connections plugs.
fn settings_section_icon(section: Section) -> &'static str {
    match section {
        Section::Addresses => icons::WALL,
        Section::Dns => icons::ADDRESS_BOOK,
        Section::Speed => icons::GAUGE,
        Section::Sessions => icons::PLUGS,
    }
}

/// A tab of a user's or group's settings page: one of the forms, or, for a
/// user, the read-only list of what their sessions get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Form(Section),
    SessionsGet,
}

/// The read-only tab's name in its address.
const SESSIONS_GET: &str = "sessions-get";

/// What a session gets in one group, as the What sessions get tab lists it.
struct SessionGroupView {
    heading: String,
    lists: Vec<SessionListView>,
}

struct SessionListView {
    title: &'static str,
    entries: Vec<SessionEntryView>,
}

struct SessionEntryView {
    value: String,
    from: String,
}

/// Where an entry comes from, in words, for a session in `group`.
fn session_source_words(source: &session_lists::Source, group: Option<&str>) -> String {
    use session_lists::Source;
    match (source, group) {
        (Source::Group, Some(group)) => format!("Group {group}"),
        (Source::GroupSites, Some(group)) => format!("Site rules for {group}"),
        (Source::Group | Source::GroupSites, None) => "Group".to_owned(),
        (Source::Own, _) => "Own setting".to_owned(),
        (Source::OwnSites, _) => "Site rules".to_owned(),
        (Source::Server, _) => "Server".to_owned(),
        (Source::Appended, _) => "Server, by append-routes".to_owned(),
        (Source::SiteUser(user), _) => format!("Behind {user}, by expose-iroutes"),
    }
}

/// The What sessions get tab's lists, one set per group.
fn sessions_get_views(sessions: &[session_lists::GroupSession]) -> Vec<SessionGroupView> {
    sessions
        .iter()
        .map(|in_group| {
            let group = in_group.group.as_deref();
            let list = |title: &'static str, entries: &[session_lists::Entry]| SessionListView {
                title,
                entries: entries
                    .iter()
                    .map(|entry| SessionEntryView {
                        value: entry.value.clone(),
                        from: session_source_words(&entry.source, group),
                    })
                    .collect(),
            };
            let lists = &in_group.lists;
            SessionGroupView {
                heading: match group {
                    Some(group) => format!("In the group {group}"),
                    None => "In no group".to_owned(),
                },
                lists: vec![
                    list("Routes", &lists.routes),
                    list("Networks kept out", &lists.no_routes),
                    list("DNS servers", &lists.dns),
                    list("Domains through the VPN", &lists.split_dns),
                    list("NetBIOS servers", &lists.nbns),
                ],
            }
        })
        .collect()
}

/// The address of `section`'s tab on the settings page of `owner` `name`.
fn settings_section_href(owner: Owner, name: &str, section: Section) -> String {
    match owner {
        Owner::User => format!("/users/{name}/settings/{}", section.slug()),
        Owner::Group => format!("/groups/{name}/{}", section.slug()),
    }
}

/// The settings page of a user or group, showing `section`'s tab.
/// `typed` and `typed_limit` are a refused form's values, shown again
/// instead of the saved ones.
async fn settings_view(
    app: &App,
    who: &Who,
    (owner, name): (Owner, &str),
    tab: Tab,
    notice: Option<Notice>,
    typed: Option<OverridesForm>,
    typed_limit: Option<LimitForm>,
) -> Response {
    let section = match tab {
        Tab::Form(section) => section,
        Tab::SessionsGet => Section::Addresses,
    };
    let reply = app
        .helper
        .call(Call::GetOverrides {
            session: who.session.clone(),
            owner,
            name: name.to_owned(),
        })
        .await;
    let (own, group, group_settings, server, readable, sessions, append_routes) = match reply {
        Ok(Reply::Overrides {
            own,
            group,
            group_settings,
            server,
            readable,
            sessions,
            append_routes,
        }) => (
            own,
            group,
            group_settings,
            server,
            readable,
            sessions,
            append_routes,
        ),
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            return plain(StatusCode::NOT_FOUND, &sentence(&message));
        }
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a settings request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::GetLimit {
            session: who.session.clone(),
            owner,
            name: name.to_owned(),
        })
        .await;
    let mut limit = match reply {
        Ok(Reply::Limit { view }) => *view,
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            return plain(StatusCode::NOT_FOUND, &sentence(&message));
        }
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a request for a data allowance with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    if let Some(typed) = typed_limit {
        limit.own = typed;
    }
    let limit_action = match owner {
        Owner::User => format!("/users/{name}/limit"),
        Owner::Group => format!("/groups/{name}/limit"),
    };
    let device_need = match owner {
        Owner::User => None,
        Owner::Group => match device_check_page::need_card(app, who, name).await {
            Ok(card) => Some(card),
            Err(response) => return *response,
        },
    };
    let sign_ins = match owner {
        Owner::User => {
            let shown = Shown {
                classes: SIGN_IN_EVENTS.to_vec(),
                user: Some(name.to_owned()),
                muted: false,
            };
            match events_page::listed(app, who, shown, (0, None), crate::events::PAGE).await {
                Ok(Some(events)) => Some(SignIns {
                    rows: events
                        .rows
                        .into_iter()
                        .map(|row| EventRow {
                            user_link: None,
                            ..row
                        })
                        .collect(),
                    every_event: events_page::Listing::of(None, Some(name), None).page(&[]),
                    kept: events.kept,
                    countries_note: events.places.note(),
                    country_credit: events.places.credit,
                }),
                Ok(None) => return see_other("/login", &[]),
                Err(error) => return failure(&error),
            }
        }
        Owner::Group => None,
    };
    let devices = match owner {
        Owner::User => {
            let reply = app
                .helper
                .call(Call::UserDevices {
                    session: who.session.clone(),
                    name: name.to_owned(),
                })
                .await;
            match reply {
                Ok(Reply::Devices { devices }) => devices.iter().map(device_row).collect(),
                Ok(Reply::Denied) => return see_other("/login", &[]),
                Ok(other) => {
                    return failure(&format!(
                        "the helper replied to a request for a user's devices with {other:?}"
                    ));
                }
                Err(error) => return failure(&error),
            }
        }
        Owner::Group => Vec::new(),
    };
    let (email, others, portal_passkeys, passkeys_offered) = match owner {
        Owner::User => {
            let reply = app
                .helper
                .call(Call::UserProfile {
                    session: who.session.clone(),
                    name: name.to_owned(),
                })
                .await;
            match reply {
                Ok(Reply::Profile {
                    email,
                    others,
                    passkeys,
                    passkeys_offered,
                }) => (
                    email.into_iter().collect::<String>(),
                    others,
                    passkey_rows(passkeys),
                    passkeys_offered,
                ),
                Ok(Reply::Denied) => return see_other("/login", &[]),
                Ok(other) => {
                    return failure(&format!(
                        "the helper replied to a request for a user's profile with {other:?}"
                    ));
                }
                Err(error) => return failure(&error),
            }
        }
        Owner::Group => (String::new(), Vec::new(), Vec::new(), false),
    };
    let show_portal_passkeys = passkeys_offered || !portal_passkeys.is_empty();
    let (heading, intro, action, back, back_label) = match owner {
        Owner::User => (
            format!("Settings for {name}"),
            match &group {
                Some(group) => format!(
                    "Applies to {name} only, over the group {group} and the server. Lists such \
                     as routes and DNS servers are added to the group's. Empty fields use the \
                     value shown. Changes apply at the next connection."
                ),
                None => format!(
                    "Applies to {name} only, over the server. Empty fields use the value shown. \
                     Changes apply at the next connection."
                ),
            },
            format!("/users/{name}/settings"),
            "/users",
            "VPN users",
        ),
        Owner::Group => (
            format!("Settings for the group {name}"),
            format!(
                "Applies to every member of {name}, over the server. A member's own settings \
                 override these, and lists are combined. Empty fields use the server's value, \
                 shown. Changes apply at a member's next connection."
            ),
            format!("/groups/{name}"),
            "/groups",
            "Groups",
        ),
    };
    let inherits = inherits(group.as_deref(), group_settings.as_deref(), &server);
    let unset = Overrides::default();
    let saved: &Overrides = match &own {
        Some(own) => own,
        None => &unset,
    };
    let values = match typed {
        Some(typed) => typed,
        None => OverridesForm {
            dns_choice: saved.dns_choice().to_owned(),
            ..saved.form()
        },
    };
    let extras = extra_fields_of(
        (owner, section),
        &values.extra,
        group.as_deref(),
        group_settings.as_deref(),
        &server,
        app.on_host(),
    );
    let mut tabs: Vec<SettingsTab> = Section::ALL
        .into_iter()
        .map(|form| SettingsTab {
            label: form.title(),
            icon: settings_section_icon(form),
            href: settings_section_href(owner, name, form),
            current: tab == Tab::Form(form),
        })
        .collect();
    if owner == Owner::User {
        tabs.push(SettingsTab {
            label: "What sessions get",
            icon: icons::EYE,
            href: format!("/users/{name}/settings/{SESSIONS_GET}"),
            current: tab == Tab::SessionsGet,
        });
    }
    let sessions_get = match tab {
        Tab::SessionsGet => Some(sessions_get_views(&sessions)),
        Tab::Form(_) => None,
    };
    html(&SettingsPage {
        title: "Settings - OpenConnect admin",
        page: app.links(),
        shell: shell(app, who, back),
        heading,
        intro,
        notice,
        action,
        back,
        back_label,
        is_user: owner == Owner::User,
        has_file: own.is_some(),
        readable,
        can_operate: !matches!(who.role, Role::Viewer) && who.accepts_changes(),
        csrf: who.csrf.clone(),
        values,
        inherits,
        tabs,
        section: match tab {
            Tab::Form(section) => section.slug(),
            Tab::SessionsGet => SESSIONS_GET,
        },
        section_title: match tab {
            Tab::Form(section) => section.title(),
            Tab::SessionsGet => "What sessions get",
        },
        sessions_get,
        append_routes,
        extras,
        name: name.to_owned(),
        limit,
        limit_action,
        device_need,
        sign_ins,
        devices,
        forget_action: format!("/users/{name}/devices/forget"),
        email,
        email_action: format!("/users/{name}/email"),
        others,
        remove_email_action: format!("/users/{name}/email/remove"),
        portal_passkeys,
        show_portal_passkeys,
        portal_passkey_action: format!("/users/{name}/passkeys/remove"),
    })
}

/// What each empty field takes, with where it comes from: the group's own
/// value when `group` sets one, the server's otherwise. Under routes and
/// DNS servers the group sets, it adds that the user's entries add to
/// them, as ocserv adds them up.
fn inherits(
    group: Option<&str>,
    group_settings: Option<&Overrides>,
    server: &Overrides,
) -> Inherits {
    let unset = Overrides::default();
    let set = match group_settings {
        Some(settings) => settings,
        None => &unset,
    };
    let from = |group_sets: bool| match (group, group_sets) {
        (Some(group), true) => format!("from the group {group}"),
        (Some(_) | None, _) => "from the server".to_owned(),
    };
    let adds = |list: &[String]| match (group, list.is_empty()) {
        (Some(_), false) => ADDS_TO_THE_GROUPS,
        (Some(_), true) | (None, _) => "",
    };
    let (routes, routes_from) = if set.routes.is_empty() {
        (&server.routes, from(false))
    } else {
        (&set.routes, from(true))
    };
    let (dns, dns_from) = if set.dns.is_empty() {
        (&server.dns, from(false))
    } else {
        (&set.dns, from(true))
    };
    let (download, download_from) = match set.download {
        Some(limit) => (Some(limit), from(true)),
        None => (server.download, from(false)),
    };
    let (upload, upload_from) = match set.upload {
        Some(limit) => (Some(limit), from(true)),
        None => (server.upload, from(false)),
    };
    let (restrict, restrict_from) = match set.restrict {
        Some(restrict) => (Some(restrict), from(true)),
        None => (server.restrict, from(false)),
    };
    Inherits {
        routes: format!("{}, {routes_from}", routes_text(routes)),
        routes_add: adds(&set.routes),
        dns_add: adds(&set.dns),
        dns: if dns.is_empty() {
            format!("none, {dns_from}")
        } else {
            format!("{}, {dns_from}", dns.join(", "))
        },
        download: format!("{}, {download_from}", limit_text(download)),
        upload: format!("{}, {upload_from}", limit_text(upload)),
        restrict: format!(
            "{}, {restrict_from}",
            match restrict {
                Some(true) => "restricted to its routes",
                Some(false) | None => "not restricted to its routes",
            }
        ),
    }
}

#[derive(Deserialize)]
struct SavedQuery {
    done: Option<String>,
}

fn saved_notice(done: Option<&str>) -> Option<Notice> {
    match done {
        Some("saved") => Some(Notice::done("Saved. Applies from the next connection.")),
        Some("created") => Some(Notice::done("Created the group.")),
        Some("removed") => Some(Notice::done(
            "Removed the settings. Applies from the next connection.",
        )),
        Some("limit") => Some(Notice::done("Saved the data allowance and last day.")),
        Some("device-needed") => Some(Notice::done("Saved. Members need a compliant device.")),
        Some("device-not-needed") => Some(Notice::done("Saved. Members need no compliant device.")),
        Some("forgot") => Some(Notice::done("Forgot the device.")),
        Some("email") => Some(Notice::done("Saved the email.")),
        Some("email-removed") => Some(Notice::done("Removed the email.")),
        Some("passkey-removed") => Some(Notice::done("Removed the passkey.")),
        Some(_) | None => None,
    }
}

#[derive(Deserialize)]
struct ForgetForm {
    csrf: String,
    fingerprint: String,
}

/// Forgets one of a VPN user's devices, from their settings page.
async fn forget_device(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<ForgetForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::ForgetDevice {
            session: who.session.clone(),
            csrf: form.csrf,
            name: name.clone(),
            fingerprint: form.fingerprint,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other_to(&format!("/users/{name}/settings?done=forgot")),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            let page = (Owner::User, name.as_str());
            let tab = Tab::Form(Section::Addresses);
            settings_view(&app, &who, page, tab, notice, None, None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to forgetting a device with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct RemovePasskeyForm {
    csrf: String,
    passkey: String,
}

/// Removes one of a VPN user's portal passkeys, from their settings page.
async fn remove_user_passkey(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<RemovePasskeyForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::RemovePortalPasskey {
            session: who.session.clone(),
            csrf: form.csrf,
            name: name.clone(),
            passkey: form.passkey,
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other_to(&format!("/users/{name}/settings?done=passkey-removed")),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            let page = (Owner::User, name.as_str());
            let tab = Tab::Form(Section::Addresses);
            settings_view(&app, &who, page, tab, notice, None, None).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to removing a portal passkey with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

async fn group_settings_page(
    State(app): State<App>,
    Path(name): Path<String>,
    Query(query): Query<SavedQuery>,
    headers: HeaderMap,
) -> Response {
    let page = (Owner::Group, name.as_str(), Tab::Form(Section::Addresses));
    settings_page(&app, &headers, page, query.done.as_deref()).await
}

/// A tab of a group's settings page.
async fn group_settings_tab(
    State(app): State<App>,
    Path((name, tab)): Path<(String, String)>,
    Query(query): Query<SavedQuery>,
    headers: HeaderMap,
) -> Response {
    match Section::from_slug(&tab) {
        Some(section) => {
            let page = (Owner::Group, name.as_str(), Tab::Form(section));
            settings_page(&app, &headers, page, query.done.as_deref()).await
        }
        None => not_found().await,
    }
}

async fn user_settings_page(
    State(app): State<App>,
    Path(name): Path<String>,
    Query(query): Query<SavedQuery>,
    headers: HeaderMap,
) -> Response {
    let page = (Owner::User, name.as_str(), Tab::Form(Section::Addresses));
    settings_page(&app, &headers, page, query.done.as_deref()).await
}

/// A tab of a user's settings page.
async fn user_settings_tab(
    State(app): State<App>,
    Path((name, tab)): Path<(String, String)>,
    Query(query): Query<SavedQuery>,
    headers: HeaderMap,
) -> Response {
    let shown = match (Section::from_slug(&tab), tab.as_str()) {
        (Some(section), _) => Tab::Form(section),
        (None, SESSIONS_GET) => Tab::SessionsGet,
        (None, _) => return not_found().await,
    };
    let page = (Owner::User, name.as_str(), shown);
    settings_page(&app, &headers, page, query.done.as_deref()).await
}

async fn settings_page(
    app: &App,
    headers: &HeaderMap,
    (owner, name, tab): (Owner, &str, Tab),
    done: Option<&str>,
) -> Response {
    let who = match signed_in(app, headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if who.landing() != "/" {
        return see_other(who.landing(), &[]);
    }
    let notice = saved_notice(done);
    settings_view(app, &who, (owner, name), tab, notice, None, None).await
}

async fn save_group_settings(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Response {
    save_settings(&app, &headers, Owner::Group, &name, form).await
}

async fn save_user_settings(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<SettingsForm>,
) -> Response {
    save_settings(&app, &headers, Owner::User, &name, form).await
}

/// Saves or removes a user's or group's settings, and shows the page again
/// with what the helper refused.
async fn save_settings(
    app: &App,
    headers: &HeaderMap,
    owner: Owner,
    name: &str,
    form: SettingsForm,
) -> Response {
    let who = match signed_in(app, headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let SettingsForm {
        csrf,
        action,
        section,
        fixed_ipv4,
        routes,
        dns,
        dns_choice,
        download,
        upload,
        restrict,
        extra,
    } = form;
    let typed = OverridesForm {
        fixed_ipv4,
        routes,
        dns,
        dns_choice,
        download,
        upload,
        restrict,
        extra: extra_fields(extra),
    };
    let section = match section.as_str() {
        "" => None,
        slug => match Section::from_slug(slug) {
            Some(section) => Some(section),
            None => return bad_request(&format!("'{slug}' is not a tab of the settings")),
        },
    };
    let (sent, done) = match action.as_str() {
        "save" => (Some(typed.clone()), "saved"),
        "remove" => (None, "removed"),
        other => return bad_request(&format!("'{other}' is not an action on settings")),
    };
    let reply = app
        .helper
        .call(Call::SetOverrides {
            session: who.session.clone(),
            csrf,
            owner,
            name: name.to_owned(),
            form: sent,
            section,
        })
        .await;
    let shown = match section {
        Some(section) => section,
        None => Section::Addresses,
    };
    match reply {
        Ok(Reply::Done) => match (owner, done, section) {
            (Owner::Group, "removed", _) => see_other("/groups?done=removed", &[]),
            (Owner::Group, _, None) => see_other_to(&format!("/groups/{name}?done={done}")),
            (Owner::User, _, None) | (Owner::User, "removed", _) => {
                see_other_to(&format!("/users/{name}/settings?done={done}"))
            }
            (Owner::Group | Owner::User, _, Some(section)) => see_other_to(&format!(
                "{}?done={done}",
                settings_section_href(owner, name, section)
            )),
        },
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            settings_view(
                app,
                &who,
                (owner, name),
                Tab::Form(shown),
                Some(Notice::refused(sentence(&message))),
                Some(typed),
                None,
            )
            .await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change to settings with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The data allowance form of a user's or group's settings page.
#[derive(Deserialize)]
struct LimitFields {
    csrf: String,
    #[serde(default)]
    allowance: String,
    #[serde(default)]
    per: String,
    #[serde(default)]
    last_day: String,
}

async fn save_group_limit(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<LimitFields>,
) -> Response {
    save_limit(&app, &headers, Owner::Group, &name, form).await
}

#[derive(Deserialize)]
struct EmailForm {
    csrf: String,
    email: String,
}

/// Saves the email a VPN user's onboarding goes to, and shows their
/// settings page again with what the helper refused.
async fn save_user_email(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<EmailForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::ChangeVpnUser {
            session: who.session.clone(),
            csrf: form.csrf,
            change: UserChange::SetEmail {
                name: name.clone(),
                email: form.email,
            },
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other_to(&format!("/users/{name}/settings?done=email")),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            settings_view(
                &app,
                &who,
                (Owner::User, &name),
                Tab::Form(Section::Addresses),
                Some(Notice::refused(sentence(&message))),
                None,
                None,
            )
            .await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change to a user's email with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Takes an address off a VPN user's other emails, and shows their
/// settings page again with what the helper refused.
async fn remove_user_email(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<EmailForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::ChangeVpnUser {
            session: who.session.clone(),
            csrf: form.csrf,
            change: UserChange::RemoveOtherEmail {
                name: name.clone(),
                email: form.email,
            },
        })
        .await;
    match reply {
        Ok(Reply::Done) => see_other_to(&format!("/users/{name}/settings?done=email-removed")),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            settings_view(
                &app,
                &who,
                (Owner::User, &name),
                Tab::Form(Section::Addresses),
                Some(Notice::refused(sentence(&message))),
                None,
                None,
            )
            .await
        }
        Ok(other) => failure(&format!(
            "the helper replied to the removal of a user's other email with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

async fn save_user_limit(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Form(form): Form<LimitFields>,
) -> Response {
    save_limit(&app, &headers, Owner::User, &name, form).await
}

/// Saves a user's or group's data allowance and last day, and shows the
/// page again with what the helper refused.
async fn save_limit(
    app: &App,
    headers: &HeaderMap,
    owner: Owner,
    name: &str,
    form: LimitFields,
) -> Response {
    let who = match signed_in(app, headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let LimitFields {
        csrf,
        allowance,
        per,
        last_day,
    } = form;
    let typed = LimitForm {
        allowance,
        per,
        last_day,
    };
    let reply = app
        .helper
        .call(Call::SetLimit {
            session: who.session.clone(),
            csrf,
            owner,
            name: name.to_owned(),
            form: typed.clone(),
        })
        .await;
    match reply {
        Ok(Reply::Done) => match owner {
            Owner::Group => see_other_to(&format!("/groups/{name}?done=limit")),
            Owner::User => see_other_to(&format!("/users/{name}/settings?done=limit")),
        },
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => {
            settings_view(
                app,
                &who,
                (owner, name),
                Tab::Form(Section::Addresses),
                Some(Notice::refused(sentence(&message))),
                None,
                Some(typed),
            )
            .await
        }
        Ok(other) => failure(&format!(
            "the helper replied to a change to a data allowance with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct HistoryQuery {
    since: Option<u64>,
}

/// The dashboard's history as columns: sample times in Unix seconds, the
/// connected sessions, and the bytes per second sent to and received from
/// clients, null for a sample that only set the baseline.
#[derive(Serialize)]
struct HistoryColumns {
    interval: u64,
    time: Vec<u64>,
    sessions: Vec<u64>,
    to_clients: Vec<Option<u64>>,
    from_clients: Vec<Option<u64>>,
}

/// The history for the dashboard's charts, after `since` when given, for a
/// signed-in session with full access.
async fn history_json(
    State(app): State<App>,
    Query(query): Query<HistoryQuery>,
    headers: HeaderMap,
) -> Response {
    match published_history(&app, &headers, query.since) {
        Ok(Some(answer)) => return answer,
        Ok(None) => {}
        Err(error) => return failure(&error),
    }
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) if who.landing() == "/" => who,
        Ok(Some(_) | None) => {
            return plain(StatusCode::UNAUTHORIZED, "Sign in to see the history.");
        }
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::History {
            session: who.session.clone(),
            since: query.since,
        })
        .await;
    let (interval, samples) = match reply {
        Ok(Reply::History { interval, samples }) => (interval, samples),
        Ok(Reply::Denied) => {
            return plain(StatusCode::UNAUTHORIZED, "Sign in to see the history.");
        }
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a history request with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let columns = HistoryColumns {
        interval,
        time: samples.iter().map(|sample| sample.time).collect(),
        sessions: samples.iter().map(|sample| sample.sessions).collect(),
        to_clients: samples.iter().map(|sample| sample.to_clients).collect(),
        from_clients: samples.iter().map(|sample| sample.from_clients).collect(),
    };
    history_body(&columns)
}

/// The history after `since` as the views the helper publishes give it, for
/// a session in them; none when the helper has to reply.
fn published_history(
    app: &App,
    headers: &HeaderMap,
    since: Option<u64>,
) -> Result<Option<Response>, String> {
    let Some(views) = &app.views else {
        return Ok(None);
    };
    match poll_session(app, headers)? {
        Polled::Ask => return Ok(None),
        Polled::Refused => {
            return Ok(Some(plain(
                StatusCode::UNAUTHORIZED,
                "Sign in to see the history.",
            )));
        }
        Polled::Admin { .. } => {}
    }
    let Some((interval, samples)) = views.history(since)? else {
        return Ok(None);
    };
    let columns = HistoryColumns {
        interval,
        time: samples.iter().map(|sample| sample.time).collect(),
        sessions: samples.iter().map(|sample| sample.sessions).collect(),
        to_clients: samples.iter().map(|sample| sample.to_clients).collect(),
        from_clients: samples.iter().map(|sample| sample.from_clients).collect(),
    };
    Ok(Some(history_body(&columns)))
}

fn history_body(columns: &HistoryColumns) -> Response {
    match serde_json::to_string(columns) {
        Ok(body) => ([(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(error) => failure(&format!(
            "the history could not be written as JSON: {error}"
        )),
    }
}

/// A length of time in words, to its two largest units: "3 days and 4
/// hours", "12 minutes", "less than a minute".
fn span(seconds: u64) -> String {
    let count = |number: u64, unit: &str| match number {
        1 => format!("1 {unit}"),
        number => format!("{number} {unit}s"),
    };
    let (days, hours, minutes) = (
        seconds / 86_400,
        seconds % 86_400 / 3600,
        seconds % 3600 / 60,
    );
    match (days, hours, minutes) {
        (0, 0, 0) => "less than a minute".to_owned(),
        (0, 0, minutes) => count(minutes, "minute"),
        (0, hours, 0) => count(hours, "hour"),
        (0, hours, minutes) => format!("{} and {}", count(hours, "hour"), count(minutes, "minute")),
        (days, 0, _) => count(days, "day"),
        (days, hours, _) => format!("{} and {}", count(days, "day"), count(hours, "hour")),
    }
}

/// The sign-in page. A browser that comes through Cloudflare Access with an
/// identity linked to an admin is signed in at once, unless it has signed in
/// here before in this browser session; then the page offers a Continue
/// button instead.
async fn login_page(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access_gate::AccessSeen(seen)): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
) -> Response {
    match signed_in(&app, &headers).await {
        Ok(Some(who)) => see_other(who.landing(), &[]),
        Ok(None) => match seen {
            None => login_form(&app, String::new(), None).await,
            Some(seen) => {
                match access_gate::marked(&headers, crate::protocol::AccessPlace::Panel) {
                    Ok(false) if seen.linked.is_some() => {
                        access_sign_in(&app, &seen.token, address, true).await
                    }
                    Ok(_marked) => {
                        let typed = Typed::default();
                        login_page_with(&app, typed, None, None, Some(&seen)).await
                    }
                    Err(error) => bad_request(&error),
                }
            }
        },
        Err(error) => failure(&error),
    }
}

/// The sign-in page with `name` in its form and `error` at its top.
async fn login_form(app: &App, name: String, error: Option<String>) -> Response {
    login_form_with(app, name, error, None).await
}

/// The sign-in page with `name` in its form and `error` or `done` at its
/// top, and a button for each identity provider admins sign in through.
async fn login_form_with(
    app: &App,
    name: String,
    error: Option<String>,
    done: Option<&'static str>,
) -> Response {
    let typed = Typed {
        name,
        directory: String::new(),
    };
    login_page_with(app, typed, error, done, None).await
}

/// What a sign-in form had in it when the page shows again: the name, and
/// the directory picked, empty for the panel's or the VPN's own password.
#[derive(Default)]
struct Typed {
    name: String,
    directory: String,
}

/// [`login_form_with`] with `typed` in the form, and the Continue button for
/// a Cloudflare Access identity linked to an admin, or a note for one
/// linked to none, when `access` names one.
async fn login_page_with(
    app: &App,
    typed: Typed,
    error: Option<String>,
    done: Option<&'static str>,
    access: Option<&access_gate::Seen>,
) -> Response {
    let Typed { name, directory } = typed;
    let (access_continue, access_unlinked) = match access {
        Some(access_gate::Seen {
            linked: Some(admin),
            ..
        }) => (Some(admin.clone()), None),
        Some(access_gate::Seen {
            linked: None,
            email,
            ..
        }) => (
            None,
            Some(match email {
                Some(email) => email.clone(),
                None => String::new(),
            }),
        ),
        None => (None, None),
    };
    let (providers, directories, password_form) = match app.helper.call(Call::SignInProviders).await
    {
        Ok(Reply::SignInProviders {
            providers,
            directories,
            password_form,
        }) => (providers, directories, password_form),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a request for the sign-in providers with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    html(&LoginPage {
        title: "Sign in - OpenConnect admin",
        page: app.links(),
        host: app.host.clone(),
        error,
        done,
        name,
        warning: icons::WARNING,
        demo: DEMO_SIGN_IN.get().map(|demo| demo.admin),
        owners_only: password_form == crate::identities::PasswordForm::OwnersOnly
            && (!providers.is_empty() || !directories.is_empty()),
        providers,
        directories,
        directory,
        access_continue,
        access_unlinked,
    })
}

/// Signs in through Cloudflare Access from the sign-in page's Continue
/// button.
async fn login_access(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access_gate::AccessSeen(seen)): Extension<access_gate::AccessSeen>,
) -> Response {
    match seen {
        Some(seen) if seen.linked.is_some() => {
            access_sign_in(&app, &seen.token, address, false).await
        }
        Some(_) | None => {
            login_form(
                &app,
                String::new(),
                Some("No linked Cloudflare Access identity came with this request.".to_owned()),
            )
            .await
        }
    }
}

/// Signs in the admin linked to the Cloudflare Access `token`. On the
/// sign-in page's first view, `continuing`, the reply is a page that goes on
/// from the panel's own origin, so the browser sends the new session cookie
/// even after arriving from another site.
async fn access_sign_in(
    app: &App,
    token: &str,
    address: std::net::IpAddr,
    continuing: bool,
) -> Response {
    let reply = app
        .helper
        .call(Call::AccessSignIn {
            token: token.to_owned(),
            purpose: crate::protocol::ProviderPurpose::SignIn,
            from: address.to_string(),
        })
        .await;
    let refused = |message: String| login_form(app, String::new(), Some(message));
    match reply {
        Ok(Reply::SignedIn {
            session,
            must_change_password,
            scope,
            ..
        }) => match continuing {
            false => signed_in_now(&session, must_change_password, scope),
            true => match cookie_header(SESSION_COOKIE, &session) {
                Ok(cookie) => identity_pages::continue_page_titled(
                    app,
                    "Signing in - OpenConnect admin",
                    "Signed in",
                    landing(must_change_password, scope),
                    "Continue to the panel",
                    &[cookie, cleared(PENDING_COOKIE)],
                ),
                Err(error) => failure(&error),
            },
        },
        Ok(Reply::ProviderRefused { message }) => refused(message).await,
        Ok(Reply::LocationRefused) => refused(LOCATION_REFUSED.to_owned()).await,
        Ok(Reply::Locked { retry_after }) => refused(locked(retry_after)).await,
        Ok(other) => failure(&format!(
            "the helper replied to a Cloudflare Access sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The refusal of a sign-in the location checks find implausible.
const LOCATION_REFUSED: &str = "This sign-in was refused: it does not match where this account \
                                usually signs in. An admin has been alerted.";

/// The refusal while the attack protection lets no password sign in from a
/// network and a browser new to the account. It is the same for a name that
/// does not exist, and with a wrong password.
const PAUSED: &str = "Password sign-ins from new networks are paused, because many sign-ins \
                      failed. Sign in with a passkey, in a browser you used before, or from a \
                      network you signed in from before.";

#[derive(Deserialize)]
struct LoginForm {
    name: String,
    password: String,
    /// The LDAP directory to check the password at; empty for the panel's
    /// or the VPN's own password.
    #[serde(default)]
    directory: String,
}

async fn login(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let browser = match cookie(&headers, BROWSER_COOKIE) {
        Ok(browser) => browser,
        Err(error) => return bad_request(&error),
    };
    let LoginForm {
        name,
        password,
        directory,
    } = form;
    let call = match directory.is_empty() {
        true => Call::Login {
            name: name.clone(),
            password,
            from: address.to_string(),
            browser,
        },
        false => Call::DirectorySignIn {
            directory: directory.clone(),
            name: name.clone(),
            password,
            from: address.to_string(),
            purpose: crate::protocol::ProviderPurpose::SignIn,
            browser,
        },
    };
    let reply = app.helper.call(call).await;
    let refused = |message: String| {
        let typed = Typed {
            name: name.clone(),
            directory: directory.clone(),
        };
        login_page_with(&app, typed, Some(message), None, None)
    };
    match reply {
        Ok(Reply::SignedIn {
            session,
            must_change_password,
            scope,
            ..
        }) => signed_in_now(&session, must_change_password, scope),
        Ok(Reply::SecondFactorRequired { pending }) => {
            match cookie_header(PENDING_COOKIE, &pending) {
                Ok(cookie) => see_other("/second-factor", &[cookie]),
                Err(error) => failure(&error),
            }
        }
        Ok(Reply::SecondFactorNotEnrolled) => {
            refused(
                "A second factor is required outside the trusted networks, and this account has \
                 none yet. Sign in from a trusted network to set one up, or ask an owner for help."
                    .to_owned(),
            )
            .await
        }
        Ok(Reply::LocationRefused) => refused(LOCATION_REFUSED.to_owned()).await,
        Ok(Reply::Paused) => refused(PAUSED.to_owned()).await,
        Ok(Reply::SecondFactorUnavailable { reason }) => {
            refused(format!(
                "This account's only second factor is passkeys, and passkeys cannot be used here: \
                 {reason}. Sign in from a trusted network to set up the authenticator app, or ask \
                 an owner for help."
            ))
            .await
        }
        Ok(Reply::Denied) => refused("The admin name or password is wrong.".to_owned()).await,
        Ok(Reply::Locked { retry_after }) => refused(locked(retry_after)).await,
        Ok(Reply::Invalid { message }) => refused(sentence(&message)).await,
        Ok(Reply::ProviderRefused { message }) => refused(message).await,
        Ok(other) => failure(&format!("the helper replied to a sign-in with {other:?}")),
        Err(error) => failure(&error),
    }
}

/// Sets the session cookie, ends any waiting sign-in, and sends the admin
/// to the first page they must see.
fn signed_in_now(session: &str, must_change_password: bool, scope: Scope) -> Response {
    let next = landing(must_change_password, scope);
    match cookie_header(SESSION_COOKIE, session) {
        Ok(cookie) => see_other(next, &[cookie, cleared(PENDING_COOKIE)]),
        Err(error) => failure(&error),
    }
}

/// A message from the helper as a sentence on a page: capitalized, and
/// ending with a period unless it already ends a sentence.
fn sentence(message: &str) -> String {
    let mut chars = message.chars();
    let mut text: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    };
    if !text.ends_with(['.', '!', '?']) {
        text.push('.');
    }
    text
}

/// An authenticator key in groups of four characters, for typing by hand.
fn grouped(key: &str) -> String {
    let characters: Vec<char> = key.chars().collect();
    characters
        .chunks(4)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ")
}

fn locked(retry_after: u64) -> String {
    let minutes = retry_after.div_ceil(60).max(1);
    let unit = if minutes == 1 { "minute" } else { "minutes" };
    format!("Too many failed sign-ins. Try again in {minutes} {unit}.")
}

async fn second_factor_page(State(app): State<App>, headers: HeaderMap) -> Response {
    match cookie(&headers, PENDING_COOKIE) {
        Ok(Some(pending)) => second_factor_form(&app, &pending).await,
        Ok(None) => see_other("/login", &[]),
        Err(error) => bad_request(&error),
    }
}

/// The second-factor page for the sign-in waiting as `pending`, offering
/// the factors its account has; the sign-in page once it has ended.
async fn second_factor_form(app: &App, pending: &str) -> Response {
    let reply = app
        .helper
        .call(Call::SecondFactorOptions {
            pending: pending.to_owned(),
        })
        .await;
    let (code, passkey) = match reply {
        Ok(Reply::SecondFactorOptions { code, passkey }) => (code, passkey),
        Ok(Reply::Denied) => return see_other("/login", &[cleared(PENDING_COOKIE)]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a second-factor check with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let intro = match (code, passkey) {
        (true, true) => {
            "Use one of your passkeys, or enter the six-digit code from your authenticator app."
        }
        (false, true) => {
            "Use one of your passkeys. Your device asks for its PIN, fingerprint or face."
        }
        (true, false) | (false, false) => "Enter the six-digit code from your authenticator app.",
    };
    html(&SecondFactorPage {
        title: "Second factor - OpenConnect admin",
        page: app.links(),
        intro,
        code,
        passkey,
        warning: icons::WARNING,
        passkey_icon: icons::FINGERPRINT,
    })
}

/// The sign-in page with `message`, clearing the waiting sign-in's cookie:
/// a refused second factor ends the sign-in it was for.
async fn start_over(app: &App, message: String) -> Response {
    let mut response = login_form(app, String::new(), Some(message)).await;
    response
        .headers_mut()
        .append(header::SET_COOKIE, cleared(PENDING_COOKIE));
    response
}

#[derive(Deserialize)]
struct CodeForm {
    code: String,
}

async fn second_factor(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    let pending = match cookie(&headers, PENDING_COOKIE) {
        Ok(Some(pending)) => pending,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = app
        .helper
        .call(Call::SecondFactor {
            pending,
            code: form.code,
        })
        .await;
    match reply {
        Ok(Reply::SignedIn {
            session,
            must_change_password,
            scope,
            ..
        }) => signed_in_now(&session, must_change_password, scope),
        Ok(Reply::Denied) => start_over(
            &app,
            "That code is not right, so this sign-in has ended. Sign in again, check that your \
             phone's clock is correct, and enter the newest code."
                .to_owned(),
        )
        .await,
        Ok(Reply::Locked { retry_after }) => start_over(&app, locked(retry_after)).await,
        Ok(Reply::Invalid { message }) => start_over(&app, sentence(&message)).await,
        Ok(other) => failure(&format!(
            "the helper replied to a second factor with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// What the page's script shows when the waiting sign-in is gone.
const SIGN_IN_AGAIN: &str = "This sign-in has ended. Sign in again.";

/// A JSON response for a page's script, setting `cookies`.
fn json_body(status: StatusCode, body: String, cookies: &[HeaderValue]) -> Response {
    let mut response = (status, [(header::CONTENT_TYPE, "application/json")], body).into_response();
    for cookie in cookies {
        response
            .headers_mut()
            .append(header::SET_COOKIE, cookie.clone());
    }
    response
}

/// Tells a page's script what went wrong: `{"error": message}`.
fn json_error(status: StatusCode, message: &str, cookies: &[HeaderValue]) -> Response {
    json_body(
        status,
        serde_json::json!({ "error": message }).to_string(),
        cookies,
    )
}

/// Tells a page's script where to go now: `{"next": location}`.
fn json_next(location: &str, cookies: &[HeaderValue]) -> Response {
    json_body(
        StatusCode::OK,
        serde_json::json!({ "next": location }).to_string(),
        cookies,
    )
}

/// The options for the browser's passkey prompt that completes the waiting
/// sign-in, for the second-factor page's script.
async fn passkey_sign_in_begin(State(app): State<App>, headers: HeaderMap) -> Response {
    let pending = match cookie(&headers, PENDING_COOKIE) {
        Ok(Some(pending)) => pending,
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, SIGN_IN_AGAIN, &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = app.helper.call(Call::PasskeySignInBegin { pending }).await;
    match reply {
        Ok(Reply::PasskeyOptions { options }) => json_body(StatusCode::OK, options, &[]),
        Ok(Reply::Denied) => json_error(
            StatusCode::UNAUTHORIZED,
            SIGN_IN_AGAIN,
            &[cleared(PENDING_COOKIE)],
        ),
        Ok(Reply::Invalid { message }) => {
            json_error(StatusCode::BAD_REQUEST, &sentence(&message), &[])
        }
        Ok(other) => failure(&format!(
            "the helper replied to a passkey prompt for a sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct PasskeySignInForm {
    credential: String,
}

/// Completes the waiting sign-in with the browser's response to the passkey
/// prompt, and tells the page's script where to go.
async fn passkey_sign_in(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasskeySignInForm>,
) -> Response {
    let pending = match cookie(&headers, PENDING_COOKIE) {
        Ok(Some(pending)) => pending,
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, SIGN_IN_AGAIN, &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = app
        .helper
        .call(Call::PasskeySignIn {
            pending,
            credential: form.credential,
        })
        .await;
    match reply {
        Ok(Reply::SignedIn {
            session,
            must_change_password,
            scope,
            ..
        }) => match cookie_header(SESSION_COOKIE, &session) {
            Ok(cookie) => json_next(
                landing(must_change_password, scope),
                &[cookie, cleared(PENDING_COOKIE)],
            ),
            Err(error) => failure(&error),
        },
        Ok(Reply::Denied) => json_error(
            StatusCode::UNAUTHORIZED,
            "The passkey was not accepted, so this sign-in has ended. Sign in again.",
            &[cleared(PENDING_COOKIE)],
        ),
        Ok(Reply::Locked { retry_after }) => json_error(
            StatusCode::TOO_MANY_REQUESTS,
            &locked(retry_after),
            &[cleared(PENDING_COOKIE)],
        ),
        Ok(other) => failure(&format!(
            "the helper replied to a passkey sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

async fn password_page(State(app): State<App>, headers: HeaderMap) -> Response {
    match signed_in(&app, &headers).await {
        Ok(Some(who)) => password_form(&app, &who, None),
        Ok(None) => see_other("/login", &[]),
        Err(error) => failure(&error),
    }
}

fn password_form(app: &App, who: &Who, error: Option<String>) -> Response {
    let (heading, intro) = if who.must_change_password {
        (
            "Replace your one-time password",
            "The password you signed in with works only once. Choose your own to continue.",
        )
    } else {
        (
            "Change your password",
            "Enter your current password, then the new one twice.",
        )
    };
    html(&PasswordPage {
        title: "Password - OpenConnect admin",
        page: app.links(),
        heading,
        intro,
        error,
        warning: icons::WARNING,
        csrf: who.csrf.clone(),
        min_length: app.min_password_length,
        back: who.landing() == "/",
    })
}

#[derive(Deserialize)]
struct PasswordForm {
    csrf: String,
    current: String,
    new: String,
    repeat: String,
}

async fn change_password(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    if form.new != form.repeat {
        return password_form(
            &app,
            &who,
            Some("The two new passwords are different.".to_owned()),
        );
    }
    let reply = app
        .helper
        .call(Call::ChangePassword {
            session: who.session.clone(),
            csrf: form.csrf,
            current: form.current,
            new: form.new,
        })
        .await;
    let done = if who.landing() == "/" {
        "/account?done=password"
    } else {
        "/"
    };
    match reply {
        Ok(Reply::Done) => see_other(done, &[]),
        Ok(Reply::Denied) => password_form(
            &app,
            &who,
            Some("The current password is wrong.".to_owned()),
        ),
        Ok(Reply::Locked { retry_after }) => password_form(&app, &who, Some(locked(retry_after))),
        Ok(Reply::Invalid { message }) => password_form(&app, &who, Some(sentence(&message))),
        Ok(other) => failure(&format!(
            "the helper replied to a password change with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

async fn enroll_page(State(app): State<App>, headers: HeaderMap) -> Response {
    match signed_in(&app, &headers).await {
        Ok(Some(who)) if who.must_change_password => see_other("/password", &[]),
        Ok(Some(who)) => enroll_form(&app, &who, None).await,
        Ok(None) => see_other("/login", &[]),
        Err(error) => failure(&error),
    }
}

/// The enrollment page: the key waiting for confirmation with the form for
/// its code, or the button that issues a key.
async fn enroll_form(app: &App, who: &Who, error: Option<String>) -> Response {
    let waiting = app
        .helper
        .call(Call::TotpPending {
            session: who.session.clone(),
        })
        .await;
    let key = match waiting {
        Ok(Reply::TotpSecret { secret, uri }) => match qr::svg(&uri) {
            Ok(qr) => Some(EnrollKey {
                qr,
                grouped: grouped(&secret),
                uri,
            }),
            Err(error) => return failure(&error),
        },
        Ok(Reply::NoTotpPending) => None,
        Ok(Reply::Denied) => return see_other("/login", &[]),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to an enrollment check with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    let setting_up = matches!(who.scope, Scope::Enrollment);
    let passkey = setting_up && who.passkeys;
    let (title, heading, intro) = if passkey {
        (
            "Second factor - OpenConnect admin",
            "Set up a second factor",
            "Outside the trusted networks, you sign in with your password and a second factor. \
             Set up an authenticator app or add a passkey to finish signing in.",
        )
    } else if setting_up {
        (
            "Authenticator app - OpenConnect admin",
            "Set up your authenticator app",
            "Outside the trusted networks, you sign in with your password and an authenticator \
             code. Set up an authenticator app to finish signing in.",
        )
    } else {
        (
            "Authenticator app - OpenConnect admin",
            "Set up your authenticator app",
            "Outside the trusted networks, you sign in with your password and an authenticator \
             code.",
        )
    };
    html(&EnrollPage {
        title,
        page: app.links(),
        heading,
        intro,
        error,
        warning: icons::WARNING,
        csrf: who.csrf.clone(),
        key,
        back: who.landing() == "/",
        passkey,
        name_chars: passkey::MAX_NAME_CHARS,
        passkey_icon: icons::FINGERPRINT,
    })
}

#[derive(Deserialize)]
struct StartForm {
    csrf: String,
}

/// Issues a key and shows it from the enrollment page, so reloading that
/// page shows the same key again.
async fn start_enrollment(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<StartForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::TotpBegin {
            session: who.session.clone(),
            csrf: form.csrf,
        })
        .await;
    match reply {
        Ok(Reply::TotpSecret { .. }) => see_other("/enroll", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => enroll_form(&app, &who, Some(sentence(&message))).await,
        Ok(other) => failure(&format!(
            "the helper replied to an enrollment start with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct EnrollForm {
    csrf: String,
    code: String,
}

async fn confirm_enrollment(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<EnrollForm>,
) -> Response {
    let who = match signed_in(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = app
        .helper
        .call(Call::TotpConfirm {
            session: who.session.clone(),
            csrf: form.csrf,
            code: form.code,
        })
        .await;
    match reply {
        Ok(Reply::Done) if who.landing() == "/" => see_other("/account?done=app", &[]),
        Ok(Reply::Done) => see_other("/", &[]),
        Ok(Reply::Denied) => see_other("/login", &[]),
        Ok(Reply::Invalid { message }) => enroll_form(&app, &who, Some(sentence(&message))).await,
        Ok(other) => failure(&format!(
            "the helper replied to an enrollment confirmation with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The sign-out form of the panel and the portal. A form without the token
/// is refused as one with a wrong token is.
#[derive(Deserialize)]
struct LogoutForm {
    #[serde(default)]
    csrf: String,
}

async fn logout(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    match cookie(&headers, SESSION_COOKIE) {
        Ok(Some(session)) => {
            let ask = Call::Logout {
                session,
                csrf: form.csrf,
            };
            match app.helper.call(ask).await {
                Ok(Reply::Done) => {}
                Ok(Reply::Denied) => return see_other("/login", &[]),
                Ok(other) => {
                    return failure(&format!("the helper replied to a sign-out with {other:?}"));
                }
                Err(error) => return failure(&error),
            }
        }
        Ok(None) => {}
        Err(error) => return bad_request(&error),
    }
    see_other(
        "/login",
        &[cleared(SESSION_COOKIE), cleared(PENDING_COOKIE)],
    )
}

#[derive(Template)]
#[template(path = "portal_login.html")]
struct PortalLoginPage {
    title: &'static str,
    page: PageLinks,
    host: String,
    error: Option<String>,
    name: String,
    warning: &'static str,
    /// Whether the page asks for the code rather than the password.
    code_step: bool,
    /// Whether the page offers a passkey, which needs the portal at a host
    /// name.
    passkeys: bool,
    passkey_icon: &'static str,
    /// A public demo's VPN user name and password.
    demo: Option<(&'static str, &'static str)>,
    /// The identity providers whose buttons the page shows.
    providers: Vec<crate::protocol::ProviderButton>,
    /// The LDAP directories the sign-in form can check a password at.
    directories: Vec<crate::protocol::DirectoryButton>,
    /// The directory the form had picked; empty for the VPN password.
    directory: String,
    /// Whether the page shows the password form, and with it the passkey
    /// button.
    password_form: bool,
    /// What a linking sign-in did, shown above the form.
    done: Option<&'static str>,
    /// The VPN user a linked Cloudflare Access identity signs in as, for the
    /// Continue button.
    access_continue: Option<String>,
    /// For a Cloudflare Access identity linked to no VPN user: the email it
    /// names, or an empty text.
    access_unlinked: Option<String>,
}

/// The header above every page of a signed-in portal session.
struct PortalBar {
    host: String,
    user: String,
    /// The page shown: "/", "/connect" or "/account".
    current: &'static str,
    /// Whether the user has anything to open, so the bar shows the Apps tab.
    apps: bool,
    sun: &'static str,
    sign_out: &'static str,
    /// The session's CSRF token, which the sign-out form sends.
    csrf: String,
}

fn portal_bar(
    app: &App,
    user: String,
    current: &'static str,
    apps: bool,
    csrf: String,
) -> PortalBar {
    PortalBar {
        host: app.host.clone(),
        user,
        current,
        apps,
        sun: icons::SUN,
        sign_out: icons::SIGN_OUT,
        csrf,
    }
}

/// Whether the lists contain anything the user can open from the portal: the
/// web apps `apps` count only while the web apps' port serves, and the
/// terminals, desktops, remote apps and file shares in `others` always.
fn anything_to_open(
    app: &App,
    apps: &[crate::protocol::PortalApp],
    others: &[&[crate::protocol::PortalApp]],
) -> bool {
    (app.apps_origin.is_some() && !apps.is_empty()) || others.iter().any(|list| !list.is_empty())
}

/// Whether the portal session's user has anything to open, for the Apps
/// tab of a page that does not list them. A helper that cannot say hides
/// the tab and the log says why.
async fn portal_has_apps(app: &App, session: &str) -> bool {
    let asked = PortalRequest::Apps {
        session: session.to_owned(),
    };
    match portal_call(app, asked).await {
        Ok(PortalResponse::Apps {
            apps,
            ssh_hosts,
            vnc_desktops,
            rdp_desktops,
            remote_apps,
            file_shares,
            ..
        }) => anything_to_open(
            app,
            &apps,
            &[
                &ssh_hosts,
                &vnc_desktops,
                &rdp_desktops,
                &remote_apps,
                &file_shares,
            ],
        ),
        Ok(other) => {
            crate::console::log_warn!(
                "web",
                "the helper replied to the portal's apps request with {other:?}"
            );
            false
        }
        Err(error) => {
            crate::console::log_warn!("web", "the portal's apps could not be listed: {error}");
            false
        }
    }
}

#[derive(Template)]
#[template(path = "portal_home.html")]
struct PortalHomePage {
    title: &'static str,
    page: PageLinks,
    bar: PortalBar,
    icons: KitIcons,
    notice: Option<Notice>,
    csrf: String,
    /// Whether the VPN asks for codes and the user has no key.
    needs_key: bool,
    address: String,
    pins: Vec<String>,
    codes: bool,
    groups_label: &'static str,
    groups: String,
    setup: Setup,
    /// The user's data allowances and last day; none when neither applies.
    usage: Option<UsageView>,
    /// Whether the user has used all of an allowance.
    used_up: bool,
    /// The card about the key file the portal offers; none when it offers
    /// none.
    new_key_file: Option<KeyFileCard>,
    /// The identity provider the session signed in through; none for a
    /// sign-in here.
    provider: Option<String>,
    /// Whether the page offers the VPN password page.
    vpn_password: bool,
}

/// The portal's card about a key file it offers.
struct KeyFileCard {
    /// Whether the user may get it now.
    ready: bool,
    heading: &'static str,
    text: &'static str,
    /// The button's and the dialog's words.
    action: &'static str,
}

/// The portal's card for `offer`: a key file from the CA that replaces the
/// VPN users' CA, or a first one after a sign-in through a provider; none
/// when there is nothing to offer.
fn new_key_file_card(offer: KeyFileOffer) -> Option<KeyFileCard> {
    match offer {
        KeyFileOffer::Ready => Some(KeyFileCard {
            ready: true,
            heading: "New certificate",
            text: "Your VPN certificate moves to a new CA. Get a key file from it. Your current \
                   certificate signs in until the old CA retires.",
            action: "Get a new key file",
        }),
        KeyFileOffer::NeedsSecondFactor => Some(KeyFileCard {
            ready: false,
            heading: "New certificate",
            text: "Your VPN certificate moves to a new CA. Sign in with your authenticator app \
                   or a passkey to get a key file from it.",
            action: "Get a new key file",
        }),
        KeyFileOffer::First => Some(KeyFileCard {
            ready: true,
            heading: "Certificate",
            text: "The VPN accepts a certificate from a key file. Get yours here.",
            action: "Get a key file",
        }),
        KeyFileOffer::Moved | KeyFileOffer::Nothing => None,
    }
}

#[derive(Template)]
#[template(path = "portal_key_file.html")]
struct PortalKeyFilePage {
    title: &'static str,
    page: PageLinks,
    bar: PortalBar,
    user: String,
    until: Stamp,
    url: String,
    pins: Vec<String>,
    key_file: KeyFileView,
    copy_icon: &'static str,
    /// Whether it is the user's first key file, rather than one from the CA
    /// that replaces the VPN users' CA.
    first: bool,
}

#[derive(Deserialize)]
struct NewKeyFileForm {
    csrf: String,
    cipher: String,
}

/// Issues the signed-in VPN user a key file from the CA that replaces the
/// VPN users' CA, and shows it once.
async fn portal_new_key_file(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<NewKeyFileForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let Some(cipher) = cipher_of(&form.cipher) else {
        return bad_request(&format!("'{}' is not a key file encryption", form.cipher));
    };
    let reply = portal_call(
        &app,
        PortalRequest::NewKeyFile {
            session: session.clone(),
            csrf: form.csrf,
            cipher,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::KeyFileIssued {
            issued,
            csrf,
            first,
        }) => {
            let Some(key) = issued.key_file.as_ref() else {
                return failure("the helper issued a key file without the key file");
            };
            let key_file = KeyFileView {
                p12_base64: key.p12_base64.clone(),
                passphrase: key.passphrase.clone(),
                encryption: match key.cipher {
                    Cipher::Aes256 => "AES-256",
                    Cipher::TripleDes => "3DES, for older devices",
                },
            };
            html(&PortalKeyFilePage {
                title: match first {
                    true => "Key file - OpenConnect VPN",
                    false => "New key file - OpenConnect VPN",
                },
                page: app.links(),
                bar: portal_bar(
                    &app,
                    issued.user.clone(),
                    "/connect",
                    portal_has_apps(&app, &session).await,
                    csrf,
                ),
                user: issued.user.clone(),
                until: stamp(issued.not_after),
                url: issued.url.clone(),
                pins: issued.pins.clone(),
                key_file,
                copy_icon: icons::COPY,
                first,
            })
        }
        Ok(PortalResponse::Invalid { .. }) => see_other("/", &[]),
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to a portal key file request with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "portal_key.html")]
struct PortalKeyPage {
    title: &'static str,
    page: PageLinks,
    intro: &'static str,
    error: Option<String>,
    warning: &'static str,
    csrf: String,
    key: Option<EnrollKey>,
    /// Whether the page offers to issue a key.
    start: bool,
    /// Whether the session has the full portal, so the page links back to
    /// it rather than offering only to sign out.
    back: bool,
}

#[derive(Template)]
#[template(path = "portal_account.html")]
struct PortalAccountPage {
    title: &'static str,
    page: PageLinks,
    bar: PortalBar,
    notice: Option<Notice>,
    csrf: String,
    /// Whether the user may change the password now, and add or remove a
    /// passkey, a first authenticator key or a linked sign-in.
    recent: bool,
    may_add: bool,
    /// The page where the user gives a passkey or code before such a change;
    /// none for a user with neither, who signs in again instead.
    confirm: Option<String>,
    min_length: usize,
    /// Whether the VPN asks for codes, and whether the user has a key.
    codes: bool,
    has_key: bool,
    rows: Vec<PortalSessionRow>,
    /// The user's portal passkeys; why the portal offers none, when it
    /// offers none; and whether there is room for another.
    passkeys: Vec<PasskeyRow>,
    passkeys_unavailable: Option<String>,
    passkey_room: bool,
    max_passkeys: usize,
    name_chars: usize,
    key_icon: &'static str,
    phone_icon: &'static str,
    plugs_icon: &'static str,
    passkey_icon: &'static str,
    warning: &'static str,
    /// The identity provider the session signed in through, so the password
    /// form asks for no current password; none for a sign-in here.
    provider: Option<String>,
    /// The user's linked provider and directory accounts, and the providers
    /// and LDAP directories they may link an account of.
    linked: Vec<identity_pages::LinkedRow>,
    link_options: Vec<crate::protocol::ProviderButton>,
    link_directories: Vec<crate::protocol::DirectoryButton>,
    /// The email of the Cloudflare Access identity the page offers to link,
    /// or an empty text when the token names none.
    access_link: Option<String>,
}

/// One of the user's own VPN sessions, as the account page shows it.
struct PortalSessionRow {
    id: u64,
    client: String,
    vpn: Vec<String>,
    remote: String,
    connected: String,
    /// Whether the browser opened the portal through this session.
    here: bool,
}

/// A VPN user's portal session, as the helper describes it.
struct PortalWho {
    session: String,
    scope: PortalScope,
}

/// Sends the helper a portal request. A failure inside the helper comes back
/// as an error.
async fn portal_call(app: &App, request: PortalRequest) -> Result<PortalResponse, String> {
    match app.helper.call(Call::Portal { request }).await? {
        Reply::Portal {
            response: PortalResponse::Error { message },
        } => Err(message),
        Reply::Portal { response } => Ok(response),
        other => Err(format!(
            "the helper replied to a portal request with {other:?}"
        )),
    }
}

/// The VPN user a request's portal cookie belongs to, or none when there is
/// no session or it has ended.
async fn portal_who(app: &App, headers: &HeaderMap) -> Result<Option<PortalWho>, String> {
    let Some(session) = cookie(headers, PORTAL_COOKIE)? else {
        return Ok(None);
    };
    match portal_call(
        app,
        PortalRequest::Whoami {
            session: session.clone(),
        },
    )
    .await?
    {
        PortalResponse::User { scope, .. } => Ok(Some(PortalWho { session, scope })),
        PortalResponse::Denied => Ok(None),
        other => Err(format!(
            "the helper replied to a portal session check with {other:?}"
        )),
    }
}

/// The portal's sign-in page, with a button for each identity provider
/// that signs VPN users in to it.
async fn portal_login_form(
    app: &App,
    name: String,
    error: Option<String>,
    code_step: bool,
) -> Response {
    portal_login_form_with(app, name, error, code_step, None).await
}

/// The portal's sign-in page with `done` above the form.
async fn portal_login_form_with(
    app: &App,
    name: String,
    error: Option<String>,
    code_step: bool,
    done: Option<&'static str>,
) -> Response {
    let typed = Typed {
        name,
        directory: String::new(),
    };
    portal_login_page_with(app, typed, error, code_step, done, None).await
}

/// [`portal_login_form_with`], with the Continue button for a Cloudflare
/// Access identity linked to a VPN user, or a note for one linked to none,
/// when `access` names one.
async fn portal_login_page_with(
    app: &App,
    typed: Typed,
    error: Option<String>,
    code_step: bool,
    done: Option<&'static str>,
    access: Option<&access_gate::Seen>,
) -> Response {
    let Typed { name, directory } = typed;
    let (access_continue, access_unlinked) = match access {
        Some(access_gate::Seen {
            linked: Some(user), ..
        }) => (Some(user.clone()), None),
        Some(access_gate::Seen {
            linked: None,
            email,
            ..
        }) => (
            None,
            Some(match email {
                Some(email) => email.clone(),
                None => String::new(),
            }),
        ),
        None => (None, None),
    };
    let (providers, directories, password_form) = match portal_call(
        app,
        PortalRequest::SignInProviders,
    )
    .await
    {
        Ok(PortalResponse::SignInProviders {
            providers,
            directories,
            password_form,
        }) => (providers, directories, password_form),
        Ok(other) => {
            return failure(&format!(
                "the helper replied to a request for the portal's sign-in providers with {other:?}"
            ));
        }
        Err(error) => return failure(&error),
    };
    html(&PortalLoginPage {
        title: "Sign in - OpenConnect VPN",
        page: app.links(),
        host: app.host.clone(),
        error,
        name,
        warning: icons::WARNING,
        code_step,
        passkeys: app.portal_passkeys,
        passkey_icon: icons::FINGERPRINT,
        demo: DEMO_SIGN_IN.get().map(|demo| demo.vpn_user),
        providers,
        directories,
        directory,
        password_form,
        done,
        access_continue,
        access_unlinked,
    })
}

/// The portal's sign-in page; a signed-in user goes home, or on to the web
/// app the sign-in is for, unless an app's sign-in in progress asks them to
/// sign in again. A browser that comes through Cloudflare Access with an
/// identity linked to a VPN user is signed in at once, unless it has signed
/// in here before in this browser session or an app requests a new sign-in;
/// then the page offers a Continue button.
async fn portal_login_page(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access_gate::AccessSeen(seen)): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
) -> Response {
    let landing = match oidc_endpoints::landing(&headers) {
        Ok(landing) => landing,
        Err(error) => return bad_request(&error),
    };
    let again = landing == oidc_endpoints::RESUME_PATH;
    match portal_who(&app, &headers).await {
        Ok(Some(_signed_in)) if !again => see_other(landing, &[]),
        Ok(Some(_) | None) => match seen {
            None => portal_login_form(&app, String::new(), None, false).await,
            Some(seen) => match access_gate::marked(&headers, crate::protocol::AccessPlace::Portal)
            {
                Ok(false) if seen.linked.is_some() && !again => {
                    portal_access_sign_in(&app, &seen.token, address, landing, true).await
                }
                Ok(_marked) => {
                    let typed = Typed::default();
                    portal_login_page_with(&app, typed, None, false, None, Some(&seen)).await
                }
                Err(error) => bad_request(&error),
            },
        },
        Err(error) => failure(&error),
    }
}

/// Signs in to the portal through Cloudflare Access from the sign-in page's
/// Continue button.
async fn portal_login_access(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Extension(access_gate::AccessSeen(seen)): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
) -> Response {
    let landing = match oidc_endpoints::landing(&headers) {
        Ok(landing) => landing,
        Err(error) => return bad_request(&error),
    };
    match seen {
        Some(seen) if seen.linked.is_some() => {
            portal_access_sign_in(&app, &seen.token, address, landing, false).await
        }
        Some(_) | None => {
            portal_login_form(
                &app,
                String::new(),
                Some("No linked Cloudflare Access identity came with this request.".to_owned()),
                false,
            )
            .await
        }
    }
}

/// Signs in the VPN user linked to the Cloudflare Access `token`, then sends
/// the browser to `landing`. On the sign-in page's first view, `continuing`,
/// the reply is a page that goes on from the portal's own origin, so the
/// browser sends the new session cookie even after arriving from another
/// site.
async fn portal_access_sign_in(
    app: &App,
    token: &str,
    address: std::net::IpAddr,
    landing: &'static str,
    continuing: bool,
) -> Response {
    let reply = portal_call(
        app,
        PortalRequest::AccessSignIn {
            token: token.to_owned(),
            purpose: crate::protocol::ProviderPurpose::SignIn,
            from: address.to_string(),
        },
    )
    .await;
    let refused = |message: String| portal_login_form(app, String::new(), Some(message), false);
    match reply {
        Ok(PortalResponse::SignedIn { session, .. }) => match continuing {
            false => portal_signed_in(&session, landing),
            true => match cookie_header(PORTAL_COOKIE, &session) {
                Ok(cookie) => identity_pages::continue_page_titled(
                    app,
                    "Signing in - OpenConnect VPN",
                    "Signed in",
                    landing,
                    "Continue to the portal",
                    &[cookie, cleared(PORTAL_PENDING_COOKIE)],
                ),
                Err(error) => failure(&error),
            },
        },
        Ok(PortalResponse::ProviderRefused { message }) => refused(message).await,
        Ok(PortalResponse::LocationRefused) => refused(LOCATION_REFUSED.to_owned()).await,
        Ok(PortalResponse::Locked { retry_after }) => refused(locked(retry_after)).await,
        Ok(other) => failure(&format!(
            "the helper replied to a portal Cloudflare Access sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Sets the portal session cookie, ends any waiting sign-in, and sends the
/// user to `landing`: home, back to an app's sign-in in progress, or on to
/// the web app the sign-in is for.
fn portal_signed_in(session: &str, landing: &'static str) -> Response {
    match cookie_header(PORTAL_COOKIE, session) {
        Ok(cookie) => see_other(landing, &[cookie, cleared(PORTAL_PENDING_COOKIE)]),
        Err(error) => failure(&error),
    }
}

async fn portal_login(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let landing = match oidc_endpoints::landing(&headers) {
        Ok(landing) => landing,
        Err(error) => return bad_request(&error),
    };
    let browser = match cookie(&headers, PORTAL_BROWSER_COOKIE) {
        Ok(browser) => browser,
        Err(error) => return bad_request(&error),
    };
    let LoginForm {
        name,
        password,
        directory,
    } = form;
    let request = match directory.is_empty() {
        true => PortalRequest::Login {
            name: name.clone(),
            password,
            code: None,
            from: address.to_string(),
            browser,
        },
        false => PortalRequest::DirectorySignIn {
            directory: directory.clone(),
            name: name.clone(),
            password,
            from: address.to_string(),
            purpose: crate::protocol::ProviderPurpose::SignIn,
            browser,
        },
    };
    let reply = portal_call(&app, request).await;
    let refused = |message: String| {
        let typed = Typed {
            name: name.clone(),
            directory: directory.clone(),
        };
        portal_login_page_with(&app, typed, Some(message), false, None, None)
    };
    match reply {
        Ok(PortalResponse::SignedIn {
            session, created, ..
        }) => {
            let next = match (landing, created) {
                ("/", true) => "/connect?done=created",
                (landing, _created) => landing,
            };
            portal_signed_in(&session, next)
        }
        Ok(PortalResponse::CodeRequired { pending }) => {
            match cookie_header(PORTAL_PENDING_COOKIE, &pending) {
                Ok(cookie) => see_other("/code", &[cookie]),
                Err(error) => failure(&error),
            }
        }
        Ok(PortalResponse::Denied) => {
            refused("That user name and password did not sign in.".to_owned()).await
        }
        Ok(PortalResponse::Locked { retry_after }) => refused(locked(retry_after)).await,
        Ok(PortalResponse::Invalid { message }) => refused(sentence(&message)).await,
        Ok(PortalResponse::ProviderRefused { message }) => refused(message).await,
        Ok(PortalResponse::LocationRefused) => refused(LOCATION_REFUSED.to_owned()).await,
        Ok(PortalResponse::Paused) => refused(PAUSED.to_owned()).await,
        Ok(other) => failure(&format!(
            "the helper replied to a portal sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

async fn portal_code_page(State(app): State<App>, headers: HeaderMap) -> Response {
    match cookie(&headers, PORTAL_PENDING_COOKIE) {
        Ok(Some(_pending)) => portal_login_form(&app, String::new(), None, true).await,
        Ok(None) => see_other("/login", &[]),
        Err(error) => bad_request(&error),
    }
}

/// Completes a sign-in with its code. Any refusal ends the waiting sign-in,
/// so the user starts again with the password.
async fn portal_code(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<CodeForm>,
) -> Response {
    let pending = match cookie(&headers, PORTAL_PENDING_COOKIE) {
        Ok(Some(pending)) => pending,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::Code {
            pending,
            code: form.code,
        },
    )
    .await;
    let app = &app;
    let restart = |message: String| async move {
        let mut response = portal_login_form(app, String::new(), Some(message), false).await;
        response
            .headers_mut()
            .append(header::SET_COOKIE, cleared(PORTAL_PENDING_COOKIE));
        response
    };
    match reply {
        Ok(PortalResponse::SignedIn { session, .. }) => match oidc_endpoints::landing(&headers) {
            Ok(landing) => portal_signed_in(&session, landing),
            Err(error) => bad_request(&error),
        },
        Ok(PortalResponse::Denied) => {
            restart("That code did not sign in. Sign in again with your password.".to_owned()).await
        }
        Ok(PortalResponse::Locked { retry_after }) => restart(locked(retry_after)).await,
        Ok(PortalResponse::Invalid { message }) => restart(sentence(&message)).await,
        Ok(PortalResponse::LocationRefused) => restart(LOCATION_REFUSED.to_owned()).await,
        Ok(other) => failure(&format!(
            "the helper replied to a portal code with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "portal_apps.html")]
struct PortalAppsPage {
    title: &'static str,
    page: PageLinks,
    bar: PortalBar,
    /// The view the page lays the apps out in, and those its switch offers;
    /// the switch shows only when it offers more than one.
    view: crate::applook::View,
    views: Vec<crate::applook::View>,
    csrf: String,
    /// The web apps, terminals and desktops, each kind a section with its
    /// pinned apps first; a kind with nothing to open is left out.
    sections: Vec<AppSection>,
    /// The words the search box narrows the apps to, how many apps there
    /// are and how many contain every word.
    q: String,
    total: usize,
    matching: usize,
    /// The apps the user opened last, newest first, for the Recent row,
    /// which the page hides while the search box contains words.
    recent: Vec<AppTile>,
}

/// How many apps the Apps page's Recent row shows.
const RECENT_APPS: usize = 6;

/// One kind of app on the Apps page, in the views that keep the kinds apart.
struct AppSection {
    title: &'static str,
    icon: &'static str,
    tiles: Vec<AppTile>,
    /// Whether any of its apps contains every word of the search.
    shown: bool,
}

/// The search the Apps page's box submits.
#[derive(Deserialize, Default)]
struct AppSearch {
    #[serde(default)]
    q: String,
}

/// What an app's icon shows on the Apps page.
#[derive(Clone)]
enum TileIcon {
    /// SVG path data, of the app's kind or a built-in icon.
    Glyph(&'static str),
    /// The address of an image an admin uploaded.
    Image(String),
}

/// One app as the Apps page shows it, in whichever view.
#[derive(Clone)]
struct AppTile {
    title: String,
    /// Its kind and name, such as `web/wiki`, as its pin names it.
    key: String,
    pinned: bool,
    /// Its title and description in lower case, which the search matches,
    /// and whether it contains every word of the search.
    search: String,
    shown: bool,
    /// When the user last opened it, in Unix seconds.
    last: Option<u64>,
    /// Where following it opens the app.
    href: String,
    kind: crate::applook::Kind,
    description: String,
    icon: TileIcon,
    /// The accent's class, such as `accent-teal`; empty for none.
    accent: String,
    /// The preview image's address, for the Panels view.
    preview: Option<String>,
    /// The address or host it opens, for the Details view.
    place: String,
    opened: Option<Stamp>,
    /// The days and hours it opens in, while it is closed.
    opens: Option<String>,
}

/// `app` of the kind `kind`, which its pin and the user's notes call
/// `noted` (`web`, `ssh`, `vnc`, `rdp` or `files`), opened at `href`, as the
/// Apps page shows it.
fn app_tile(
    kind: crate::applook::Kind,
    noted: &str,
    href: String,
    app: crate::protocol::PortalApp,
) -> AppTile {
    use crate::applook::Icon;
    let icon = match &app.look.icon {
        Icon::Kind => TileIcon::Glyph(kind.icon()),
        Icon::Builtin(name) => TileIcon::Glyph(match crate::applook::builtin_icon(name) {
            Some(builtin) => builtin.path,
            None => kind.icon(),
        }),
        Icon::Image(file) => TileIcon::Image(format!("/app-images/{file}")),
    };
    AppTile {
        key: format!("{noted}/{}", app.name),
        pinned: app.pinned,
        search: format!("{} {}", app.title, app.look.description).to_lowercase(),
        shown: true,
        last: app.opened,
        title: app.title,
        href,
        kind,
        description: app.look.description,
        icon,
        accent: match app.look.accent {
            Some(accent) => format!("accent-{}", accent.name()),
            None => String::new(),
        },
        preview: app.look.preview.map(|file| format!("/app-images/{file}")),
        place: app.place,
        opened: app.opened.map(stamp),
        opens: app.opens,
    }
}

/// The section of the Apps page for `tiles`, its pinned apps first and the
/// rest in their order, each marked shown when its title or description
/// contains every one of `words`, which are in lower case.
fn arranged(
    title: &'static str,
    icon: &'static str,
    mut tiles: Vec<AppTile>,
    words: &[String],
) -> AppSection {
    tiles.sort_by_key(|tile| !tile.pinned);
    for tile in &mut tiles {
        tile.shown = words.iter().all(|word| tile.search.contains(word.as_str()));
    }
    let shown = tiles.iter().any(|tile| tile.shown);
    AppSection {
        title,
        icon,
        tiles,
        shown,
    }
}

/// The portal's first page: the Apps tab, with what the user may open, or
/// the Connect page for a user with nothing to open.
async fn portal_home(
    State(app): State<App>,
    headers: HeaderMap,
    Query(search): Query<AppSearch>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let named = match named_host(&headers) {
        Ok(named) => named,
        Err(refused) => return *refused,
    };
    match portal_call(&app, PortalRequest::Apps { session }).await {
        Ok(PortalResponse::Apps {
            user,
            csrf,
            apps,
            ssh_hosts,
            vnc_desktops,
            rdp_desktops,
            remote_apps,
            file_shares,
            view,
            views,
        }) => {
            use crate::applook::Kind;
            let others: [&[crate::protocol::PortalApp]; 5] = [
                &ssh_hosts,
                &vnc_desktops,
                &rdp_desktops,
                &remote_apps,
                &file_shares,
            ];
            if !anything_to_open(&app, &apps, &others) {
                return see_other("/connect", &[]);
            }
            let web: Vec<AppTile> = match &app.apps_origin {
                Some(origin) => apps
                    .into_iter()
                    .map(|one| {
                        let href = app_open::link(&one.name, one.host.as_deref(), origin, named);
                        app_tile(Kind::Web, "web", href, one)
                    })
                    .collect(),
                None => Vec::new(),
            };
            let terminals: Vec<AppTile> = ssh_hosts
                .into_iter()
                .map(|one| app_tile(Kind::Terminal, "ssh", format!("/ssh/{}/", one.name), one))
                .collect();
            let desktops: Vec<AppTile> =
                vnc_desktops
                    .into_iter()
                    .map(|one| app_tile(Kind::Desktop, "vnc", format!("/vnc/{}/", one.name), one))
                    .chain(rdp_desktops.into_iter().map(|one| {
                        app_tile(Kind::Desktop, "rdp", format!("/rdp/{}/", one.name), one)
                    }))
                    .collect();
            let remote: Vec<AppTile> = remote_apps
                .into_iter()
                .map(|one| app_tile(Kind::RemoteApp, "rdp", format!("/rdp/{}/", one.name), one))
                .collect();
            let files: Vec<AppTile> = file_shares
                .into_iter()
                .map(|one| app_tile(Kind::Files, "files", format!("/files/{}/", one.name), one))
                .collect();
            let words: Vec<String> = search.q.split_whitespace().map(str::to_lowercase).collect();
            let sections: Vec<AppSection> = [
                ("Web apps", icons::APP_WINDOW, web),
                ("Remote apps", icons::APP_WINDOW, remote),
                ("Terminals", icons::TERMINAL_WINDOW, terminals),
                ("Desktops", icons::MONITOR, desktops),
                ("Files", icons::FOLDER, files),
            ]
            .into_iter()
            .filter(|(_, _, tiles)| !tiles.is_empty())
            .map(|(title, icon, tiles)| arranged(title, icon, tiles, &words))
            .collect();
            let all = sections.iter().flat_map(|section| section.tiles.iter());
            let total = all.clone().count();
            let matching = all.clone().filter(|tile| tile.shown).count();
            let mut recent: Vec<AppTile> =
                all.filter(|tile| tile.last.is_some()).cloned().collect();
            recent.sort_by_key(|tile| std::cmp::Reverse(tile.last));
            recent.truncate(RECENT_APPS);
            html(&PortalAppsPage {
                title: "Apps - OpenConnect VPN",
                page: app.links(),
                bar: portal_bar(&app, user, "/", true, csrf.clone()),
                view,
                views,
                csrf,
                sections,
                q: search.q.trim().to_owned(),
                total,
                matching,
                recent,
            })
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to the portal's apps with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The portal's Connect page: the connection details and client setup, or
/// for a session that may only set up a key or the password, the page that
/// sets it up.
async fn portal_connect(
    State(app): State<App>,
    headers: HeaderMap,
    Query(query): Query<DoneQuery>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    match portal_call(&app, PortalRequest::Home { session }).await {
        Ok(PortalResponse::Home {
            scope: PortalScope::Setup,
            user,
            csrf,
            needs_key,
            ..
        }) => portal_setup_view(
            &app,
            SetupStep::Password {
                user,
                csrf,
                needs_key,
            },
            None,
        ),
        Ok(PortalResponse::Home {
            scope: PortalScope::EnrollKey,
            csrf,
            ..
        }) => portal_key_view(&app, csrf, PortalScope::EnrollKey, None, None, true),
        Ok(PortalResponse::Home {
            user,
            csrf,
            kit: Some(kit),
            needs_key,
            usage,
            key_file,
            provider,
            vpn_password,
            apps,
            ssh_hosts,
            vnc_desktops,
            rdp_desktops,
            remote_apps,
            file_shares,
            ..
        }) => {
            let usage = usage.map(|usage| *usage);
            let used_up = usage.as_ref().is_some_and(|usage| {
                usage
                    .allowances
                    .iter()
                    .any(|allowance| allowance.level == "over")
            });
            let notice = match (query.done.as_deref(), app.portal_passkeys) {
                (Some("key"), true) => Some(Notice::done(
                    "Your authenticator app is set up. To sign in here without your password \
                     next time, add a passkey under Account.",
                )),
                (Some("key"), false) => Some(Notice::done("Your authenticator app is set up.")),
                (Some("password"), true) => Some(Notice::done(
                    "Your password is set. To sign in here without it next time, add a passkey \
                     under Account.",
                )),
                (Some("password"), false) => Some(Notice::done("Your password is set.")),
                (Some("created"), _) => Some(Notice::done(
                    "Your VPN account is ready. Choose how you sign in to the VPN below.",
                )),
                (Some("vpn_password"), _) => Some(Notice::done("Your VPN password is set.")),
                (Some(_) | None, _) => None,
            };
            let (groups_label, groups) = groups_of(&kit);
            let apps_tab = anything_to_open(
                &app,
                &apps,
                &[
                    &ssh_hosts,
                    &vnc_desktops,
                    &rdp_desktops,
                    &remote_apps,
                    &file_shares,
                ],
            );
            html(&PortalHomePage {
                title: "Connect - OpenConnect VPN",
                page: app.links(),
                bar: portal_bar(&app, user, "/connect", apps_tab, csrf.clone()),
                icons: kit_icons(),
                notice,
                csrf,
                needs_key,
                address: kit.address.clone(),
                pins: kit.pins(),
                codes: kit.codes,
                groups_label,
                groups,
                setup: setup_of(
                    &kit,
                    "your",
                    ProfileSource::Download("/connect/profile".to_owned()),
                ),
                usage,
                used_up,
                new_key_file: new_key_file_card(key_file),
                provider,
                vpn_password,
            })
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to the portal's home page with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The page that sets up an authenticator key: the issued key with the form
/// for its code, or the button that issues one.
fn portal_key_view(
    app: &App,
    csrf: String,
    scope: PortalScope,
    key: Option<&Authenticator>,
    error: Option<String>,
    start: bool,
) -> Response {
    let key = match key.map(enroll_key).transpose() {
        Ok(key) => key,
        Err(error) => return failure(&error),
    };
    let intro = match scope {
        PortalScope::EnrollKey | PortalScope::Setup => {
            "The VPN asks for a code from an authenticator app after your password. You have \
             no key yet. Set one up to connect."
        }
        PortalScope::Full => {
            "The VPN asks for a code from an authenticator app after your password. Set one \
             up before you connect."
        }
    };
    html(&PortalKeyPage {
        title: "Authenticator app - OpenConnect VPN",
        page: app.links(),
        intro,
        error,
        warning: icons::WARNING,
        csrf,
        key,
        start,
        back: matches!(scope, PortalScope::Full),
    })
}

#[derive(Deserialize)]
struct KeyForm {
    csrf: String,
    /// A code from the current key, when the form replaces it.
    old_code: Option<String>,
}

/// Issues a key and shows it with the form for its first code. A refused
/// replacement goes back to the account page with the reason.
async fn portal_key_begin(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<KeyForm>,
) -> Response {
    let who = match portal_who(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let replacing = form.old_code.is_some();
    let reply = portal_call(
        &app,
        PortalRequest::KeyBegin {
            session: who.session.clone(),
            csrf: form.csrf.clone(),
            old_code: form.old_code,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::Key { authenticator, .. }) => portal_key_view(
            &app,
            form.csrf,
            who.scope,
            Some(&authenticator),
            None,
            false,
        ),
        Ok(PortalResponse::Denied) => see_other("/login", &[]),
        Ok(PortalResponse::Locked { retry_after }) => portal_locked_out(&app, retry_after).await,
        Ok(PortalResponse::Invalid { message }) if replacing => {
            portal_account_page(
                &app,
                who.session,
                Some(Notice::refused(sentence(&message))),
                &access,
            )
            .await
        }
        Ok(PortalResponse::Invalid { message }) => portal_key_view(
            &app,
            form.csrf,
            who.scope,
            None,
            Some(sentence(&message)),
            false,
        ),
        Ok(other) => failure(&format!(
            "the helper replied to a portal key request with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

async fn portal_key_confirm(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<EnrollForm>,
) -> Response {
    let who = match portal_who(&app, &headers).await {
        Ok(Some(who)) => who,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return failure(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::KeyConfirm {
            session: who.session,
            csrf: form.csrf.clone(),
            code: form.code,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::Done) => match who.scope {
            PortalScope::EnrollKey | PortalScope::Setup => see_other("/connect?done=key", &[]),
            PortalScope::Full => see_other("/account?done=key", &[]),
        },
        Ok(PortalResponse::Key { authenticator, .. }) => portal_key_view(
            &app,
            form.csrf,
            who.scope,
            Some(&authenticator),
            Some(
                "That code does not match the new key. Check that your phone's clock is right \
                 and enter the newest code."
                    .to_owned(),
            ),
            false,
        ),
        Ok(PortalResponse::Denied) => see_other("/login", &[]),
        Ok(PortalResponse::Invalid { message }) => portal_key_view(
            &app,
            form.csrf,
            who.scope,
            None,
            Some(sentence(&message)),
            true,
        ),
        Ok(other) => failure(&format!(
            "the helper replied to a portal key confirmation with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Template)]
#[template(path = "portal_setup.html")]
struct PortalSetupPage {
    title: &'static str,
    page: PageLinks,
    heading: &'static str,
    intro: String,
    error: Option<String>,
    warning: &'static str,
    /// The link's token, on the page that asks to continue.
    token: Option<String>,
    /// The session's CSRF token, on the page that sets the password.
    csrf: Option<String>,
    /// Where the password form posts.
    action: &'static str,
    min_length: usize,
    /// What the page says below its form; empty for nothing.
    foot: &'static str,
}

/// Where a setup link's visit is.
enum SetupStep {
    /// The link works: who it is for and until when, with its token.
    Continue {
        token: String,
        user: String,
        expires: u64,
    },
    /// The link is unknown, used or expired.
    Gone,
    /// The link was used, and the session sets the user's password, then an
    /// authenticator key when `needs_key`.
    Password {
        user: String,
        csrf: String,
        needs_key: bool,
    },
    /// A user who signed in through a provider sets their VPN password.
    VpnPassword { user: String, csrf: String },
}

/// The setup visit's page at `step`, with `error` above its form.
fn portal_setup_view(app: &App, step: SetupStep, error: Option<String>) -> Response {
    let action = match step {
        SetupStep::VpnPassword { .. } => "/vpn-password",
        SetupStep::Continue { .. } | SetupStep::Gone | SetupStep::Password { .. } => {
            "/setup/password"
        }
    };
    let (heading, intro, token, csrf, foot) = match step {
        SetupStep::Continue {
            token,
            user,
            expires,
        } => (
            "Set up your VPN account",
            format!(
                "Your user name is {user}. This link works once, until {}.",
                crate::onboarding::until(expires)
            ),
            Some(token),
            None,
            "Continue to choose your password.",
        ),
        SetupStep::Gone => (
            "This link does not work",
            "It was used already, or it expired. Ask your administrator to send a new one."
                .to_owned(),
            None,
            None,
            "",
        ),
        SetupStep::Password {
            user,
            csrf,
            needs_key,
        } => (
            "Choose your password",
            format!(
                "Your user name is {user}. The VPN asks for this password each time you connect."
            ),
            None,
            Some(csrf),
            if needs_key {
                "Next, set up the authenticator app. The VPN asks for its code after your \
                 password."
            } else {
                ""
            },
        ),
        SetupStep::VpnPassword { user, csrf } => (
            "Choose your VPN password",
            format!(
                "Your user name is {user}. The VPN asks for this password each time you connect."
            ),
            None,
            Some(csrf),
            "",
        ),
    };
    html(&PortalSetupPage {
        title: "Set up - OpenConnect VPN",
        page: app.links(),
        heading,
        intro,
        error,
        warning: icons::WARNING,
        token,
        csrf,
        action,
        min_length: app.min_password_length,
        foot,
    })
}

/// The page a setup link opens: whose it is and until when, with the
/// button that uses it, or that it does not work. Opening the page uses
/// nothing, so a mail scanner that follows the link leaves it working.
async fn portal_setup_page(State(app): State<App>, Path(token): Path<String>) -> Response {
    let reply = portal_call(
        &app,
        PortalRequest::SetupLink {
            token: token.clone(),
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::SetupLink { user, expires }) => portal_setup_view(
            &app,
            SetupStep::Continue {
                token,
                user,
                expires,
            },
            None,
        ),
        Ok(PortalResponse::Denied) => portal_setup_view(&app, SetupStep::Gone, None),
        Ok(other) => failure(&format!(
            "the helper replied to a setup link check with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct SetupForm {
    token: String,
}

/// Uses a setup link, once: opens the session that sets the user's
/// password, and goes to it. The location checks' refusal shows on the
/// sign-in page, and leaves the link unused.
async fn portal_setup_begin(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Form(form): Form<SetupForm>,
) -> Response {
    let reply = portal_call(
        &app,
        PortalRequest::SetupBegin {
            token: form.token,
            from: address.to_string(),
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::SignedIn { session, .. }) => portal_signed_in(&session, "/"),
        Ok(PortalResponse::Denied) => portal_setup_view(&app, SetupStep::Gone, None),
        Ok(PortalResponse::Locked { retry_after }) => portal_locked_out(&app, retry_after).await,
        Ok(PortalResponse::LocationRefused) => {
            let refusal = Some(LOCATION_REFUSED.to_owned());
            portal_login_form(&app, String::new(), refusal, false).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to the use of a setup link with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct SetupPasswordForm {
    csrf: String,
    new: String,
    repeat: String,
}

/// Sets the password of a setup session's user, then goes on to what
/// follows it: the authenticator app while the VPN asks for codes and they
/// have no key, or else the portal's home page.
async fn portal_setup_password(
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
        return portal_setup_again(&app, session, different).await;
    }
    let reply = portal_call(
        &app,
        PortalRequest::SetupPassword {
            session: session.clone(),
            csrf: form.csrf,
            new: form.new,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::Done) => see_other("/connect?done=password", &[]),
        Ok(PortalResponse::Invalid { message }) => {
            portal_setup_again(&app, session, sentence(&message)).await
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to a setup password with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The setup session's password page again, with `error` above its form.
async fn portal_setup_again(app: &App, session: String, error: String) -> Response {
    match portal_call(app, PortalRequest::Home { session }).await {
        Ok(PortalResponse::Home {
            scope: PortalScope::Setup,
            user,
            csrf,
            needs_key,
            ..
        }) => portal_setup_view(
            app,
            SetupStep::Password {
                user,
                csrf,
                needs_key,
            },
            Some(error),
        ),
        Ok(PortalResponse::Home { .. }) => see_other("/", &[]),
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to the setup page with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The sign-in page after a wrong proof locked the user out, which ended
/// their portal sessions.
async fn portal_locked_out(app: &App, retry_after: u64) -> Response {
    let mut response =
        portal_login_form(app, String::new(), Some(locked(retry_after)), false).await;
    response
        .headers_mut()
        .append(header::SET_COOKIE, cleared(PORTAL_COOKIE));
    response
}

/// The account page of the portal session `session`, with `notice` above
/// it. A session that may only set up a key goes to that page instead. It
/// offers to link the Cloudflare Access identity that came with the request
/// when that identity is linked to no VPN user.
async fn portal_account_page(
    app: &App,
    session: String,
    notice: Option<Notice>,
    access: &access_gate::AccessSeen,
) -> Response {
    let access_link = access.unlinked_email();
    let now = match clock::now() {
        Ok(now) => now,
        Err(error) => return failure(&error),
    };
    match portal_call(
        app,
        PortalRequest::Account {
            session: session.clone(),
        },
    )
    .await
    {
        Ok(PortalResponse::Account {
            user,
            csrf,
            codes,
            has_key,
            recent,
            may_add,
            sessions,
            this_session,
            passkeys,
            passkeys_unavailable,
            provider,
            linked,
            link_options,
            link_directories,
        }) => {
            let options = identity_pages::Options {
                providers: link_options,
                directories: link_directories,
            };
            let linked = identity_pages::linked_rows(&linked, &options);
            let can_confirm =
                (codes && has_key) || (passkeys_unavailable.is_none() && !passkeys.is_empty());
            let rows = sessions
                .iter()
                .map(|vpn| {
                    let row = session_row(vpn, now, &Places::none(), &app.assets);
                    PortalSessionRow {
                        id: row.id,
                        client: row.client,
                        vpn: row.vpn,
                        remote: row.remote,
                        connected: row.connected,
                        here: this_session == Some(vpn.id),
                    }
                })
                .collect();
            html(&PortalAccountPage {
                title: "Account - OpenConnect VPN",
                page: app.links(),
                bar: portal_bar(
                    app,
                    user,
                    "/account",
                    portal_has_apps(app, &session).await,
                    csrf.clone(),
                ),
                notice,
                csrf,
                recent,
                may_add,
                confirm: can_confirm.then(|| confirm_page::address(confirm_page::ACCOUNT_PATH)),
                min_length: app.min_password_length,
                codes,
                has_key,
                rows,
                passkey_room: passkeys.len() < passkey::MAX_PASSKEYS,
                passkeys: passkey_rows(passkeys),
                passkeys_unavailable: passkeys_unavailable
                    .map(|reason| sentence(&format!("passkeys cannot be used here: {reason}"))),
                max_passkeys: passkey::MAX_PASSKEYS,
                name_chars: passkey::MAX_NAME_CHARS,
                key_icon: icons::SHIELD_STAR,
                phone_icon: icons::PHONE,
                plugs_icon: icons::PLUGS,
                passkey_icon: icons::FINGERPRINT,
                warning: icons::WARNING,
                provider,
                linked,
                link_options: options.providers,
                link_directories: options.directories,
                access_link,
            })
        }
        Ok(PortalResponse::Invalid { .. }) => see_other("/", &[]),
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to the portal's account page with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

async fn portal_account(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Query(query): Query<DoneQuery>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let notice = match query.done.as_deref() {
        Some("password") => Some(Notice::done(
            "Changed your password and disconnected your other VPN connections.",
        )),
        Some("ended") => Some(Notice::done("Disconnected the VPN connection.")),
        Some("key") => Some(Notice::done("Your new authenticator key is on.")),
        Some("passkey-added") => Some(Notice::done(
            "Added the passkey. Use it to sign in to this portal.",
        )),
        Some("passkey-removed") => Some(Notice::done(
            "Removed the passkey and signed out your other portal sessions.",
        )),
        Some("linked") => Some(Notice::done(
            "Linked. Its button on the sign-in page signs you in.",
        )),
        Some("already_linked") => Some(Notice::done("That account was already linked.")),
        Some("unlinked") => Some(Notice::done("Unlinked the account.")),
        Some(_) | None => None,
    };
    portal_account_page(&app, session, notice, &access).await
}

/// What the portal page's script shows when the user's session is gone.
const PORTAL_SESSION_ENDED: &str = "Your session has ended. Sign in again.";

/// What the portal sign-in page's script shows when the passkey prompt it
/// responded to is gone.
const PORTAL_PASSKEY_AGAIN: &str = "This passkey sign-in has ended. Try again.";

#[derive(Deserialize)]
struct PortalPasskeyStartForm {
    name: String,
}

/// The options for the browser's passkey prompt that signs the named VPN
/// user in to the portal, the same for every name, for the sign-in page's
/// script; the prompt's token goes in a cookie.
async fn portal_passkey_begin(
    State(app): State<App>,
    Extension(Peer(address)): Extension<Peer>,
    Form(form): Form<PortalPasskeyStartForm>,
) -> Response {
    let reply = portal_call(
        &app,
        PortalRequest::PasskeyBegin {
            name: form.name,
            from: address.to_string(),
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::PasskeyOptions {
            options,
            pending: Some(pending),
        }) => match cookie_header(PORTAL_PASSKEY_COOKIE, &pending) {
            Ok(cookie) => json_body(StatusCode::OK, options, &[cookie]),
            Err(error) => failure(&error),
        },
        Ok(PortalResponse::Locked { retry_after }) => {
            json_error(StatusCode::TOO_MANY_REQUESTS, &locked(retry_after), &[])
        }
        Ok(PortalResponse::Invalid { message }) => {
            json_error(StatusCode::BAD_REQUEST, &sentence(&message), &[])
        }
        Ok(other) => failure(&format!(
            "the helper replied to a portal passkey prompt with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Completes a portal passkey sign-in with the browser's response to its
/// prompt, and tells the page's script where to go.
async fn portal_passkey_sign_in(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasskeySignInForm>,
) -> Response {
    let pending = match cookie(&headers, PORTAL_PASSKEY_COOKIE) {
        Ok(Some(pending)) => pending,
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, PORTAL_PASSKEY_AGAIN, &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::PasskeySignIn {
            pending,
            credential: form.credential,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::SignedIn { session, .. }) => {
            let landing = match oidc_endpoints::landing(&headers) {
                Ok(landing) => landing,
                Err(error) => return bad_request(&error),
            };
            match cookie_header(PORTAL_COOKIE, &session) {
                Ok(cookie) => json_next(
                    landing,
                    &[
                        cookie,
                        cleared(PORTAL_PASSKEY_COOKIE),
                        cleared(PORTAL_PENDING_COOKIE),
                    ],
                ),
                Err(error) => failure(&error),
            }
        }
        Ok(PortalResponse::Denied) => json_error(
            StatusCode::UNAUTHORIZED,
            "That passkey did not sign in. Try again, or sign in with your password.",
            &[cleared(PORTAL_PASSKEY_COOKIE)],
        ),
        Ok(PortalResponse::Locked { retry_after }) => json_error(
            StatusCode::TOO_MANY_REQUESTS,
            &locked(retry_after),
            &[cleared(PORTAL_PASSKEY_COOKIE)],
        ),
        Ok(PortalResponse::LocationRefused) => json_error(
            StatusCode::FORBIDDEN,
            LOCATION_REFUSED,
            &[cleared(PORTAL_PASSKEY_COOKIE)],
        ),
        Ok(other) => failure(&format!(
            "the helper replied to a portal passkey sign-in with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// The options for the browser's passkey prompt that adds a passkey for
/// the portal session's user, for the Account page's script.
async fn portal_passkey_add_begin(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasskeyNameForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, PORTAL_SESSION_ENDED, &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::PasskeyAddBegin {
            session,
            csrf: form.csrf,
            name: form.name,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::PasskeyOptions {
            options,
            pending: None,
        }) => json_body(StatusCode::OK, options, &[]),
        Ok(PortalResponse::Denied) => {
            json_error(StatusCode::UNAUTHORIZED, PORTAL_SESSION_ENDED, &[])
        }
        Ok(PortalResponse::Invalid { message }) => {
            json_error(StatusCode::BAD_REQUEST, &sentence(&message), &[])
        }
        Ok(other) => failure(&format!(
            "the helper replied to a portal passkey registration with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Adds the passkey the browser registered for the portal session's user,
/// and tells the Account page's script where to go.
async fn portal_passkey_add(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PasskeyAddForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return json_error(StatusCode::UNAUTHORIZED, PORTAL_SESSION_ENDED, &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::PasskeyAdd {
            session,
            csrf: form.csrf,
            credential: form.credential,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::Done) => json_next("/account?done=passkey-added", &[]),
        Ok(PortalResponse::Denied) => {
            json_error(StatusCode::UNAUTHORIZED, PORTAL_SESSION_ENDED, &[])
        }
        Ok(PortalResponse::Invalid { message }) => {
            json_error(StatusCode::BAD_REQUEST, &sentence(&message), &[])
        }
        Ok(other) => failure(&format!(
            "the helper replied to a new portal passkey with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Removes one of the portal session's user's passkeys, from the Account
/// page.
async fn portal_passkey_remove(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<PasskeyNameForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::PasskeyRemove {
            session: session.clone(),
            csrf: form.csrf,
            name: form.name,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::Done) => see_other("/account?done=passkey-removed", &[]),
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(PortalResponse::Invalid { message }) => {
            let notice = Some(Notice::refused(sentence(&message)));
            portal_account_page(&app, session, notice, &access).await
        }
        Ok(other) => failure(&format!(
            "the helper replied to removing a portal passkey with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct PortalPasswordForm {
    csrf: String,
    /// Empty after a sign-in through a provider, which needs none.
    #[serde(default)]
    current: String,
    new: String,
    repeat: String,
}

async fn portal_change_password(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<PortalPasswordForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    if form.new != form.repeat {
        let different = Notice::refused("The two new passwords are different.".to_owned());
        return portal_account_page(&app, session, Some(different), &access).await;
    }
    let reply = portal_call(
        &app,
        PortalRequest::ChangePassword {
            session: session.clone(),
            csrf: form.csrf,
            current: form.current,
            new: form.new,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::Done) => see_other("/account?done=password", &[]),
        Ok(PortalResponse::Invalid { message }) => {
            portal_account_page(
                &app,
                session,
                Some(Notice::refused(sentence(&message))),
                &access,
            )
            .await
        }
        Ok(PortalResponse::Locked { retry_after }) => portal_locked_out(&app, retry_after).await,
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to a portal password change with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

async fn portal_end_session(
    State(app): State<App>,
    Extension(access): Extension<access_gate::AccessSeen>,
    headers: HeaderMap,
    Form(form): Form<EndForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let reply = portal_call(
        &app,
        PortalRequest::EndSession {
            session: session.clone(),
            csrf: form.csrf,
            id: form.id,
        },
    )
    .await;
    match reply {
        Ok(PortalResponse::Done) => see_other("/account?done=ended", &[]),
        Ok(PortalResponse::Invalid { message }) => {
            portal_account_page(
                &app,
                session,
                Some(Notice::refused(sentence(&message))),
                &access,
            )
            .await
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(other) => failure(&format!(
            "the helper replied to a portal disconnect with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// Lets go of what this process keeps for a portal session that is ending:
/// its app sign-ins and accepted desktop certificates here, and its
/// terminals, file pages and remote desktops through every worker's follower.
fn forget_portal_session(session: &str) {
    apps_proxy::forget(session);
    rdp_gateway::forget(session);
    let signed_out = crate::fanout::Item::SignedOut(crate::secret::digest(session));
    if let Err(error) = crate::fanout::publish(signed_out) {
        crate::console::log_warn!(
            "web",
            "a signed-out session's terminals end at their next check: {error}"
        );
    }
}

/// What this worker does with an item another worker, or this one, told
/// every worker: ends its terminals, file pages and remote desktops of a
/// signed-out portal session, or passes an RDP page's input report to its
/// viewers.
/// The metrics port is the web process's own to follow.
pub fn act_on(item: crate::fanout::Item) {
    match item {
        crate::fanout::Item::SignedOut(digest) => {
            ssh_terminal::end_here(&digest);
            files_page::end_here(&digest);
            vnc_viewer::end_here(&digest);
            rdp_gateway::end_here(&digest);
        }
        crate::fanout::Item::RdpActive(digest, desktop) => {
            rdp_gateway::active_here(&digest, &desktop);
        }
        crate::fanout::Item::MetricsMoved => {}
    }
}

async fn portal_logout(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => {
            forget_portal_session(&session);
            let request = PortalRequest::Logout {
                session,
                csrf: form.csrf,
            };
            match portal_call(&app, request).await {
                Ok(PortalResponse::Done) => {}
                Ok(PortalResponse::Denied) => return see_other("/login", &[]),
                Ok(other) => {
                    return failure(&format!(
                        "the helper replied to a portal sign-out with {other:?}"
                    ));
                }
                Err(error) => return failure(&error),
            }
        }
        Ok(None) => {}
        Err(error) => return bad_request(&error),
    }
    see_other(
        "/login",
        &[cleared(PORTAL_COOKIE), cleared(PORTAL_PENDING_COOKIE)],
    )
}

async fn asset(State(app): State<App>, Path(name): Path<String>) -> Response {
    let Some(asset) = app.assets.get(&name) else {
        return not_found().await;
    };
    let mut response = asset.bytes.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(asset.content_type),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    response
}

async fn not_found() -> Response {
    no_page()
}

fn no_page() -> Response {
    plain(StatusCode::NOT_FOUND, "There is no page at this address.")
}

/// How long a poll's session may go unrefreshed before a poll has the
/// helper restart its idle timer, in seconds.
const TOUCH_EVERY: u64 = 60;

/// What a poll's session comes to in the views the helper publishes.
enum Polled {
    /// A session that may see the dashboard, by its admin's name.
    Admin { name: String },
    /// No session, or one that ended or expired, as the helper would reply.
    Refused,
    /// No views, nothing in them for the session, or a session that must
    /// first replace its password or set up a second factor: the helper
    /// is called.
    Ask,
}

/// Checks a poll's session in the views the helper publishes, and has the
/// helper restart its idle timer, without waiting for it, when it last did
/// a minute or more ago.
fn poll_session(app: &App, headers: &HeaderMap) -> Result<Polled, String> {
    let Some(views) = &app.views else {
        return Ok(Polled::Ask);
    };
    let Some(token) = cookie(headers, SESSION_COOKIE)? else {
        return Ok(Polled::Refused);
    };
    let slot = match views.session(&crate::secret::digest(&token))? {
        crate::views::Found::Live(slot) => slot,
        crate::views::Found::Gone => return Ok(Polled::Refused),
        crate::views::Found::Unknown => return Ok(Polled::Ask),
    };
    let now = clock::now()?;
    let expires = slot.last_seen.saturating_add(slot.idle).min(slot.ends);
    if now >= expires {
        return Ok(Polled::Refused);
    }
    if !slot.dashboard {
        return Ok(Polled::Ask);
    }
    if now.saturating_sub(slot.last_seen) >= TOUCH_EVERY {
        let helper = app.helper.clone();
        tokio::spawn(async move {
            if let Err(error) = helper.call(Call::Whoami { session: token }).await {
                crate::console::log_warn!(
                    "web",
                    "a session's idle timer could not be restarted: {error}"
                );
            }
        });
    }
    Ok(Polled::Admin {
        name: slot.name()?.to_owned(),
    })
}

/// The admin a request's session cookie belongs to, or none when there is no
/// session or it has ended.
async fn signed_in(app: &App, headers: &HeaderMap) -> Result<Option<Who>, String> {
    let Some(session) = cookie(headers, SESSION_COOKIE)? else {
        return Ok(None);
    };
    match app
        .helper
        .call(Call::Whoami {
            session: session.clone(),
        })
        .await?
    {
        Reply::Admin {
            name,
            role,
            scope,
            csrf,
            must_change_password,
            passkeys,
            read_only,
            unread,
            newest,
            ..
        } => Ok(Some(Who {
            session,
            name,
            role,
            scope,
            csrf,
            must_change_password,
            passkeys,
            read_only,
            unread,
            newest,
        })),
        Reply::Denied => Ok(None),
        other => Err(format!(
            "the helper replied to a session check with {other:?}"
        )),
    }
}

/// Refuses requests for another host and forms from another origin, and adds
/// the security headers to every response. After a form post, which may
/// have ended a portal session, the apps it signed in to are told.
async fn guard(State(app): State<App>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let bearer_only = scim_endpoint::is_scim(path) || api::is_api(path);
    let refused = match oidc_cross_origin(path) || bearer_only {
        true => match host_of(&app, request.headers()) {
            Ok(_host) => None,
            Err(refused) => Some(*refused),
        },
        false => refusal(&app, request.method(), request.headers()),
    };
    let posted = request.method() == Method::POST;
    let mut response = match refused {
        None => next.run(request).await,
        Some(refused) => refused,
    };
    if posted {
        backchannel::wake();
    }
    secure(response.headers_mut(), app.scheme == "https");
    keep_page_policies(&mut response);
    response
}

/// After a response that signs an admin in, gives the browser the cookie that
/// makes it a known one for that admin.
async fn known_browser(State(app): State<App>, request: Request, next: Next) -> Response {
    let earlier = cookie(request.headers(), BROWSER_COOKIE);
    let mut response = next.run(request).await;
    if let Some(session) = given_cookie(response.headers(), SESSION_COOKIE) {
        let kept = match earlier {
            Ok(browser) => match app
                .helper
                .call(Call::RememberBrowser { session, browser })
                .await
            {
                Ok(Reply::Browser { cookie, lifetime }) => {
                    Ok(cookie.map(|cookie| (cookie, lifetime)))
                }
                Ok(other) => Err(format!("the helper replied with {other:?}")),
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        give_browser(response.headers_mut(), BROWSER_COOKIE, kept);
    }
    response
}

/// Does the same for a VPN user at the portal.
async fn known_portal_browser(State(app): State<App>, request: Request, next: Next) -> Response {
    let earlier = cookie(request.headers(), PORTAL_BROWSER_COOKIE);
    let mut response = next.run(request).await;
    if let Some(session) = given_cookie(response.headers(), PORTAL_COOKIE) {
        let kept = match earlier {
            Ok(browser) => {
                let remember = PortalRequest::RememberBrowser { session, browser };
                match portal_call(&app, remember).await {
                    Ok(PortalResponse::Browser { cookie, lifetime }) => {
                        Ok(cookie.map(|cookie| (cookie, lifetime)))
                    }
                    Ok(other) => Err(format!("the helper replied with {other:?}")),
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        };
        give_browser(response.headers_mut(), PORTAL_BROWSER_COOKIE, kept);
    }
    response
}

/// The value `headers` give the browser for the cookie `name`; none when they
/// do not set it or end it.
fn given_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::SET_COOKIE).iter().find_map(|line| {
        let rest = line.as_bytes().strip_prefix(name.as_bytes())?;
        let rest = rest.strip_prefix(b"=")?;
        let end = rest.iter().position(|byte| *byte == b';');
        let value = &rest[..end.unwrap_or(rest.len())];
        (!value.is_empty()).then(|| String::from_utf8_lossy(value).into_owned())
    })
}

/// Adds the cookie `kept` for the browser to the response of a sign-in, with
/// the seconds it lasts there. The sign-in stands without it: the network it
/// came from is known too. The cookie comes along when a sign-in service sends
/// the browser back here.
fn give_browser(headers: &mut HeaderMap, name: &str, kept: Result<Option<(String, u64)>, String>) {
    let line = match kept {
        Ok(None) => return,
        Ok(Some((value, lifetime))) => HeaderValue::from_str(&format!(
            "{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={lifetime}"
        ))
        .map_err(|error| format!("its cookie could not be set: {error}")),
        Err(error) => Err(error),
    };
    match line {
        Ok(line) => {
            headers.append(header::SET_COOKIE, line);
        }
        Err(error) => crate::console::log_warn!(
            "web",
            "a browser that was just signed in with is not remembered as a known one: {error}"
        ),
    }
}

/// Whether `path` is an OpenID Connect endpoint that takes requests from
/// other origins: the authorization and end-session endpoints' form posts
/// from an app's pages, and the token and UserInfo endpoints, which app
/// servers call with no Origin at all. Each has its own protection instead:
/// state and PKCE, the signed ID token hint or the user's yes, the client's
/// secret, and the bearer token.
fn oidc_cross_origin(path: &str) -> bool {
    [
        crate::oidcprovider::AUTHORIZE_PATH,
        crate::oidcprovider::LOGOUT_PATH,
        crate::oidcprovider::TOKEN_PATH,
        crate::oidcprovider::USERINFO_PATH,
    ]
    .contains(&path)
}

/// A page's own Content-Security-Policy, which the guard sends in place of
/// the site's.
#[derive(Debug, Clone)]
struct PagePolicy(HeaderValue);

/// A page's own Referrer-Policy, sent in place of the site's.
#[derive(Debug, Clone)]
struct PageReferrer(HeaderValue);

/// Puts the policies a page has of its own in place of the site's.
fn keep_page_policies(response: &mut Response) {
    let extensions = response.extensions_mut();
    let policy = extensions.remove::<PagePolicy>();
    let referrer = extensions.remove::<PageReferrer>();
    let headers = response.headers_mut();
    if let Some(PagePolicy(policy)) = policy {
        headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    }
    if let Some(PageReferrer(policy)) = referrer {
        headers.insert(header::REFERRER_POLICY, policy);
    }
}

/// The response to a request for another host or a form from another
/// origin, or none for a request the pages may serve.
fn refusal(app: &App, method: &Method, headers: &HeaderMap) -> Option<Response> {
    let host = match host_of(app, headers) {
        Ok(host) => host,
        Err(refused) => return Some(*refused),
    };
    match *method == Method::POST {
        true => foreign(
            app,
            headers,
            host,
            "Forms are accepted only from the panel's own pages.",
        ),
        false => None,
    }
}

/// The web apps' port's rules, and the headers its responses go out with. A
/// request at a host name other than the one the apps share is for the app
/// that opens there.
async fn apps_guard(State(app): State<App>, request: Request, next: Next) -> Response {
    let named = named_host(request.headers()).map(str::to_owned);
    let mut response = match named {
        Err(refused) => *refused,
        Ok(named) if replies_at(&app, &named) => match apps_refusal(&app, &named, &request) {
            None => next.run(request).await,
            Some(refused) => refused,
        },
        Ok(named) if names_address(&named) => apps_proxy::no_app_here(&app),
        Ok(named) => match apps_proxy::host_name(&named) {
            Ok(host) => return apps_proxy::at_host(app, named, host, request).await,
            Err(error) => bad_request(&error),
        },
    };
    app_headers::secure(response.headers_mut(), app.scheme == "https");
    keep_page_policies(&mut response);
    response
}

/// The response to a request that can change something, a WebSocket
/// included, from another origin than the apps' at the host `named`; none for
/// one the apps may serve. The port's own pages check the origin themselves.
fn apps_refusal(app: &App, named: &str, request: &Request) -> Option<Response> {
    let headers = request.headers();
    let changes = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) || headers.contains_key(header::UPGRADE);
    let own_page = request.uri().path().starts_with(app_open::RESERVED);
    match changes && !own_page && !withheld_same_origin(headers) {
        true => foreign(
            app,
            headers,
            named,
            "Changes are accepted only from the web apps' own pages.",
        ),
        false => None,
    }
}

/// Whether the browser marks a request as sent from the page's own origin
/// with the origin itself withheld: `Origin: null` with `Sec-Fetch-Site:
/// same-origin`, which no page can set. A page whose referrer policy is
/// no-referrer sends every form and fetch of its own this way.
fn withheld_same_origin(headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .is_some_and(|origin| origin == "null")
        && headers
            .get("sec-fetch-site")
            .is_some_and(|site| site == "same-origin")
}

/// The host a request names when it is one the site replies at, and the
/// refusal otherwise.
fn host_of<'a>(app: &App, headers: &'a HeaderMap) -> Result<&'a str, Box<Response>> {
    let host = named_host(headers)?;
    match replies_at(app, host) {
        true => Ok(host),
        false => Err(Box::new(plain(
            StatusCode::MISDIRECTED_REQUEST,
            &format!("This {} replies only at {}.", app.site, app.host),
        ))),
    }
}

/// The host a request names, with its port if it has one, or the refusal of
/// a request that names none.
fn named_host(headers: &HeaderMap) -> Result<&str, Box<Response>> {
    match header_text(headers, &header::HOST) {
        Ok(Some(host)) => Ok(host),
        Ok(None) => Err(Box::new(bad_request("the request names no host"))),
        Err(error) => Err(Box::new(bad_request(&error))),
    }
}

/// Whether the site replies at the host a request names.
fn replies_at(app: &App, named: &str) -> bool {
    std::iter::once(&app.host)
        .chain(&app.other_hosts)
        .any(|expected| host_matches(named, expected))
}

/// The refusal, worded `refusal`, of a request that another origin sent:
/// its Origin is neither this site's at `host` nor its public one, or its
/// Sec-Fetch-Site names another site; none for a request from the site's own
/// pages.
fn foreign(app: &App, headers: &HeaderMap, host: &str, refusal: &str) -> Option<Response> {
    let at_host = format!("{}://{host}", app.scheme);
    let origin = match header_text(headers, &header::ORIGIN) {
        Ok(origin) => origin,
        Err(error) => return Some(bad_request(&error)),
    };
    let site = match header_text(headers, &HeaderName::from_static("sec-fetch-site")) {
        Ok(site) => site,
        Err(error) => return Some(bad_request(&error)),
    };
    let same_origin = origin.is_some_and(|origin| {
        std::iter::once(&at_host)
            .chain(&app.public_origin)
            .any(|own| origin.eq_ignore_ascii_case(own))
    });
    let same_site = site.is_none_or(|site| site == "same-origin" || site == "none");
    match same_origin && same_site {
        true => None,
        false => Some(plain(StatusCode::FORBIDDEN, refusal)),
    }
}

/// Whether a Host header names `expected`, with or without a port.
fn host_matches(value: &str, expected: &str) -> bool {
    if value.eq_ignore_ascii_case(expected) {
        return true;
    }
    match (value.get(..expected.len()), value.get(expected.len()..)) {
        (Some(name), Some(rest)) => {
            name.eq_ignore_ascii_case(expected)
                && rest.len() > 1
                && rest.starts_with(':')
                && rest[1..].bytes().all(|byte| byte.is_ascii_digit())
        }
        _ => false,
    }
}

fn secure(headers: &mut HeaderMap, https: bool) {
    let fixed: [(HeaderName, &'static str); 9] = [
        (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // Other sites get no referrer. Under no-referrer, browsers would also
        // send `Origin: null` with every form, which the origin check refuses.
        (header::REFERRER_POLICY, "same-origin"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            HeaderName::from_static("permissions-policy"),
            PERMISSIONS_POLICY,
        ),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (
            HeaderName::from_static("cross-origin-embedder-policy"),
            "require-corp",
        ),
        (
            HeaderName::from_static("x-permitted-cross-domain-policies"),
            "none",
        ),
    ];
    for (name, value) in fixed {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// A header's value as text: none when it is absent, an error when it is
/// not plain text.
fn header_text<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<Option<&'a str>, String> {
    match headers.get(name) {
        None => Ok(None),
        Some(value) => value
            .to_str()
            .map(Some)
            .map_err(|error| format!("the {name} header is not plain text: {error}")),
    }
}

/// The value of the cookie `name`, from every Cookie header.
fn cookie(headers: &HeaderMap, name: &str) -> Result<Option<String>, String> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        let text = value
            .to_str()
            .map_err(|error| format!("a Cookie header is not plain text: {error}"))?;
        for pair in text.split(';') {
            if let Some((key, value)) = pair.trim().split_once('=')
                && key == name
                && !value.is_empty()
            {
                found = Some(value.to_owned());
            }
        }
    }
    Ok(found)
}

fn cookie_header(name: &str, value: &str) -> Result<HeaderValue, String> {
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict"
    ))
    .map_err(|error| format!("the {name} cookie could not be set: {error}"))
}

fn cleared(name: &'static str) -> HeaderValue {
    match name {
        SESSION_COOKIE => HeaderValue::from_static(
            "__Host-ocpanel=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
        PORTAL_COOKIE => HeaderValue::from_static(
            "__Host-ocportal=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
        PORTAL_PENDING_COOKIE => HeaderValue::from_static(
            "__Host-ocportal-pending=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
        PORTAL_PASSKEY_COOKIE => HeaderValue::from_static(
            "__Host-ocportal-passkey=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
        _ => HeaderValue::from_static(
            "__Host-ocpanel-pending=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
    }
}

/// A redirect to a location built from a name, which contains only letters,
/// digits and `._@+-`, or from a path in a browser's own request.
fn see_other_to(location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(value) => {
            let mut response = StatusCode::SEE_OTHER.into_response();
            response.headers_mut().insert(header::LOCATION, value);
            response
        }
        Err(error) => failure(&format!(
            "the address {location} is not a header value: {error}"
        )),
    }
}

fn see_other(location: &'static str, cookies: &[HeaderValue]) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, HeaderValue::from_static(location));
    for cookie in cookies {
        headers.append(header::SET_COOKIE, cookie.clone());
    }
    response
}

fn html(template: &impl Template) -> Response {
    match template.render() {
        Ok(body) => ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response(),
        Err(error) => failure(&format!("a page could not be built: {error}")),
    }
}

fn plain(status: StatusCode, text: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text.to_owned(),
    )
        .into_response()
}

fn bad_request(message: &str) -> Response {
    plain(
        StatusCode::BAD_REQUEST,
        &format!("The request is not valid: {message}."),
    )
}

fn failure(message: &str) -> Response {
    crate::console::log_warn!("web", "{message}");
    plain(
        StatusCode::INTERNAL_SERVER_ERROR,
        &format!("The panel could not finish this request: {message}."),
    )
}

#[derive(Deserialize)]
struct AppsViewForm {
    csrf: String,
    view: String,
}

/// Keeps the view the user picked on the Apps page's switch, then shows the
/// page in it.
async fn portal_apps_view(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<AppsViewForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let asked = PortalRequest::AppsView {
        session,
        csrf: form.csrf,
        view: form.view,
    };
    match portal_call(&app, asked).await {
        Ok(PortalResponse::Done) => see_other("/", &[]),
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(PortalResponse::Invalid { message }) => bad_request(&message),
        Ok(other) => failure(&format!(
            "the helper replied to the Apps page's view with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[derive(Deserialize)]
struct PinAppForm {
    csrf: String,
    app: String,
    pinned: bool,
}

/// Pins an app to the top of its section on the Apps page, or unpins it,
/// then shows the page.
async fn portal_pin_app(
    State(app): State<App>,
    headers: HeaderMap,
    Form(form): Form<PinAppForm>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    let asked = PortalRequest::PinApp {
        session,
        csrf: form.csrf,
        app: form.app,
        pinned: form.pinned,
    };
    match portal_call(&app, asked).await {
        Ok(PortalResponse::Done) => see_other("/", &[]),
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(PortalResponse::Invalid { message }) => bad_request(&message),
        Ok(other) => failure(&format!(
            "the helper replied to pinning an app with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

/// An uploaded app image, for the portal's Apps page.
async fn portal_app_image(
    State(app): State<App>,
    headers: HeaderMap,
    Path(file): Path<String>,
) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(error) => return bad_request(&error),
    };
    app_images::send(&app, app_images::Asker::Portal(session), file).await
}

/// The AnyConnect profile, as a file for Cisco Secure Client's profile
/// folder, for the portal's Connect page.
async fn portal_anyconnect_profile(State(app): State<App>, headers: HeaderMap) -> Response {
    let session = match cookie(&headers, PORTAL_COOKIE) {
        Ok(Some(session)) => session,
        Ok(None) => return see_other("/login", &[]),
        Err(error) => return bad_request(&error),
    };
    match portal_call(&app, PortalRequest::AnyConnectProfile { session }).await {
        Ok(PortalResponse::AnyConnectProfile { name, xml }) => {
            let disposition =
                match HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
                    Ok(disposition) => disposition,
                    Err(error) => {
                        return failure(&format!(
                            "the profile's name {name} cannot be sent: {error}"
                        ));
                    }
                };
            let mut response = Response::new(axum::body::Body::from(xml));
            let headers = response.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            headers.insert(header::CONTENT_DISPOSITION, disposition);
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Ok(PortalResponse::Denied) => see_other("/login", &[cleared(PORTAL_COOKIE)]),
        Ok(PortalResponse::Invalid { message }) => bad_request(&message),
        Ok(other) => failure(&format!(
            "the helper replied to the AnyConnect profile with {other:?}"
        )),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_match_with_or_without_a_port() {
        assert!(host_matches("vpn.example.com", "vpn.example.com"));
        assert!(host_matches("VPN.example.com:8443", "vpn.example.com"));
        assert!(host_matches("[fd3e::1]:8443", "[fd3e::1]"));
        assert!(!host_matches("vpn.example.com.evil", "vpn.example.com"));
        assert!(!host_matches("vpn.example.com:", "vpn.example.com"));
        assert!(!host_matches("vpn.example.com:84a3", "vpn.example.com"));
        assert!(!host_matches("evil.com", "vpn.example.com"));
    }

    /// The status of the refusal a site at vpn.example.com, whose public
    /// address is https://panel.example.com, gives a form with `pairs` as its
    /// headers; none when it accepts the form.
    fn refused_behind_a_proxy(pairs: &[(&'static str, &'static str)]) -> Option<StatusCode> {
        let site = App {
            host: "vpn.example.com".to_owned(),
            other_hosts: vec!["panel.example.com".to_owned()],
            public_origin: Some("https://panel.example.com".to_owned()),
            scheme: "https",
            ..testing::app(crate::client::Helper::new(|_request| {
                Box::pin(async { Err("a refused request calls no helper".to_owned()) })
            }))
        };
        let headers: HeaderMap = pairs
            .iter()
            .map(|(name, value)| {
                (
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                )
            })
            .collect();
        refusal(&site, &Method::POST, &headers).map(|refused| refused.status())
    }

    #[test]
    fn a_site_replies_at_its_public_address_and_takes_forms_from_there() {
        for pairs in [
            // The proxy passes the browser's Host on.
            [
                ("host", "panel.example.com"),
                ("origin", "https://panel.example.com"),
            ],
            // The proxy names the server's own host.
            [
                ("host", "vpn.example.com:8443"),
                ("origin", "https://panel.example.com"),
            ],
            // The browser connects to the server's own port.
            [
                ("host", "vpn.example.com:8443"),
                ("origin", "https://vpn.example.com:8443"),
            ],
        ] {
            assert_eq!(refused_behind_a_proxy(&pairs), None, "{pairs:?}");
        }
        for (pairs, status) in [
            (
                [
                    ("host", "elsewhere.example.com"),
                    ("origin", "https://elsewhere.example.com"),
                ],
                StatusCode::MISDIRECTED_REQUEST,
            ),
            (
                [
                    ("host", "panel.example.com"),
                    ("origin", "https://elsewhere.example.com"),
                ],
                StatusCode::FORBIDDEN,
            ),
            (
                [
                    ("host", "panel.example.com"),
                    ("origin", "http://panel.example.com"),
                ],
                StatusCode::FORBIDDEN,
            ),
            (
                [
                    ("host", "panel.example.com"),
                    ("origin", "https://panel.example.com:8443"),
                ],
                StatusCode::FORBIDDEN,
            ),
        ] {
            assert_eq!(refused_behind_a_proxy(&pairs), Some(status), "{pairs:?}");
        }
        let cross_site = refused_behind_a_proxy(&[
            ("host", "vpn.example.com:8443"),
            ("origin", "https://panel.example.com"),
            ("sec-fetch-site", "cross-site"),
        ]);
        assert_eq!(cross_site, Some(StatusCode::FORBIDDEN));
    }

    #[test]
    fn the_metrics_port_takes_an_address_for_a_host() {
        for host in [
            "192.0.2.7",
            "192.0.2.7:8447",
            "[2001:db8::7]",
            "[2001:db8::7]:8447",
        ] {
            assert!(names_address(host), "{host}");
        }
        for host in [
            "vpn.example.com",
            "evil.example:8447",
            "2001:db8::7",
            "192.0.2.7:",
            "[2001:db8::7]x",
        ] {
            assert!(!names_address(host), "{host}");
        }
    }

    #[test]
    fn every_response_sends_the_security_headers() {
        let mut headers = HeaderMap::new();
        secure(&mut headers, true);
        for (name, value) in [
            ("content-security-policy", CONTENT_SECURITY_POLICY),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "same-origin"),
            ("x-frame-options", "DENY"),
            ("permissions-policy", PERMISSIONS_POLICY),
            ("cross-origin-opener-policy", "same-origin"),
            ("cross-origin-resource-policy", "same-origin"),
            ("cross-origin-embedder-policy", "require-corp"),
            ("x-permitted-cross-domain-policies", "none"),
            ("strict-transport-security", "max-age=31536000"),
            ("cache-control", "no-store"),
        ] {
            assert_eq!(
                headers.get(name).map(HeaderValue::as_bytes),
                Some(value.as_bytes()),
                "{name}"
            );
        }
        let mut plain = HeaderMap::new();
        secure(&mut plain, false);
        assert!(!plain.contains_key(header::STRICT_TRANSPORT_SECURITY));
        let mut cached = HeaderMap::new();
        cached.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=3600"),
        );
        secure(&mut cached, false);
        assert_eq!(cached[header::CACHE_CONTROL], "max-age=3600");
    }

    #[test]
    fn cookies_are_read_from_every_header() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; __Host-ocpanel=tok"),
        );
        headers.append(header::COOKIE, HeaderValue::from_static("b=2"));
        assert_eq!(
            cookie(&headers, SESSION_COOKIE).unwrap(),
            Some("tok".to_owned())
        );
        assert_eq!(cookie(&headers, PENDING_COOKIE).unwrap(), None);
    }

    #[test]
    fn clearing_a_cookie_names_that_cookie() {
        for name in [
            SESSION_COOKIE,
            PENDING_COOKIE,
            PORTAL_COOKIE,
            PORTAL_PENDING_COOKIE,
            PORTAL_PASSKEY_COOKIE,
        ] {
            let header = cleared(name);
            let text = header.to_str().unwrap();
            assert!(text.starts_with(&format!("{name}=; ")), "{text}");
            assert!(text.ends_with("; Max-Age=0"), "{text}");
        }
    }

    #[test]
    fn helper_messages_read_as_sentences() {
        assert_eq!(
            sentence("the password must be at least 12 characters long"),
            "The password must be at least 12 characters long."
        );
        assert_eq!(sentence("already a sentence."), "Already a sentence.");
        assert_eq!(sentence("é first"), "É first.");
        assert_eq!(sentence(""), ".");
    }

    #[test]
    fn every_sign_in_method_is_named_once_with_its_label() {
        for (index, (method, label)) in SIGN_IN_METHODS.iter().enumerate() {
            assert!(!label.is_empty(), "{method}");
            assert!(
                SIGN_IN_METHODS[..index]
                    .iter()
                    .all(|(other, _)| other != method),
                "{method} twice"
            );
            assert_eq!(method_label(method), Some(*label));
        }
        assert_eq!(method_label("unknown"), None);
    }

    #[test]
    fn a_users_sign_in_methods_are_named_once_each_in_order() {
        assert_eq!(method_labels(["plain"].into_iter()), "Password");
        assert_eq!(
            method_labels(["plain", "oidc", "plain", "unknown", "radius"].into_iter()),
            "Password, Single sign-on, RADIUS"
        );
        assert_eq!(method_labels(["unknown"].into_iter()), "");
        assert_eq!(method_labels(std::iter::empty()), "");
    }

    #[test]
    fn every_settings_section_has_an_icon_of_its_own() {
        let mut seen: Vec<(&str, &str)> = Vec::new();
        for spec in SPECS {
            if seen.iter().any(|(title, _)| *title == spec.section) {
                continue;
            }
            let icon = section_icon(spec.section);
            assert_ne!(icon, icons::SLIDERS, "{} has no icon", spec.section);
            if let Some((other, _)) = seen.iter().find(|(_, used)| *used == icon) {
                panic!("{other} and {} share an icon", spec.section);
            }
            seen.push((spec.section, icon));
        }
    }

    /// Every button, button-styled link and button-styled summary outside a
    /// dialog is an icon: its words in aria-label and in data-tip for the
    /// panel's tooltip, no title for the browser's own, and an SVG as its
    /// only content apart from a count badge hidden from screen readers; an
    /// identity provider's mark from `crate::brands`, one SVG element, counts.
    /// Tabs, the sidebar's items, menu entries, app tiles and buttons styled
    /// as links keep their words, and so does the portal. The user menu's
    /// button shows the admin's initials.
    #[test]
    fn every_button_outside_a_dialog_is_an_icon_with_its_words_in_the_tooltip() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
        let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        let mut problems = Vec::new();
        let mut checked = 0;
        for path in paths {
            let text = std::fs::read_to_string(&path).unwrap();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name.starts_with("portal_") {
                continue;
            }
            for (at, _) in text.match_indices('<') {
                let rest = &text[at..];
                let tag = if rest.starts_with("<button") {
                    "button"
                } else if rest.starts_with("<summary class=\"btn") {
                    "summary"
                } else if rest.starts_with("<a class=\"btn") {
                    "a"
                } else {
                    continue;
                };
                let before = &text[..at];
                if before.matches("<dialog").count() > before.matches("</dialog>").count() {
                    continue;
                }
                let open = &rest[..=rest.find('>').unwrap()];
                if [
                    "role=\"tab\"",
                    "nav-item",
                    "link-btn",
                    "pill-btn",
                    "menu-item",
                    "app-tile",
                    "help-btn",
                    "user-btn",
                ]
                .iter()
                .any(|kept| open.contains(kept))
                {
                    continue;
                }
                checked += 1;
                let inner = &rest[open.len()..rest.find(&format!("</{tag}>")).unwrap()];
                let after_icon = match inner.find("</svg>") {
                    Some(end) => &inner[end + "</svg>".len()..],
                    None => "<no icon>",
                };
                let hidden_badge = after_icon.starts_with("<span ")
                    && after_icon[..=after_icon.find('>').unwrap()]
                        .contains(" aria-hidden=\"true\"")
                    && after_icon.ends_with("</span>");
                let brand_mark =
                    inner.starts_with("{{ crate::brands::mark(") && inner.ends_with("|safe }}");
                let icon_only = brand_mark
                    || inner.starts_with("<svg") && (after_icon.is_empty() || hidden_badge);
                if !open.contains(" aria-label=\"")
                    || !open.contains(" data-tip=\"")
                    || open.contains(" title=\"")
                    || !icon_only
                {
                    let line = before.matches('\n').count() + 1;
                    problems.push(format!("{name}:{line}: {open}"));
                }
            }
        }
        assert!(
            problems.is_empty(),
            "buttons that are not icons with tooltips:\n{}",
            problems.join("\n")
        );
        assert!(checked >= 100, "only {checked} buttons were found to check");
    }

    #[test]
    fn advisory_and_interim_pills_open_help_with_the_step_the_page_offers() {
        let mut topics = std::collections::BTreeSet::new();
        let advisory = helped(
            standing_pill(Standing::Advisory),
            HelpTopic::ImageCa,
            &mut topics,
        );
        let interim = helped(
            standing_pill(Standing::Interim),
            HelpTopic::ServerKey,
            &mut topics,
        );
        let post_quantum = helped(
            standing_pill(Standing::PostQuantum),
            HelpTopic::PanelKey,
            &mut topics,
        );
        assert_eq!(advisory.help, Some("help-image-ca"));
        assert_eq!(interim.help, Some("help-server-key"));
        assert_eq!(post_quantum.help, None, "a post-quantum pill opens nothing");
        assert_eq!(
            topics.into_iter().collect::<Vec<_>>(),
            [HelpTopic::ServerKey, HelpTopic::ImageCa]
        );
        let steps = PageSteps {
            server_prepare: false,
            server_switch: true,
            image_replace: true,
            image_retire: false,
            panel_key: false,
            client_replace: false,
            client_retire: false,
            failover_replace: false,
            on_host: false,
        };
        let server = help_dialog(HelpTopic::ServerKey, &steps, "TLS_PRIORITIES");
        assert_eq!(
            server.action,
            Some(("server-key-switch-dialog", "Switch")),
            "a new key waits, so the step is the switch"
        );
        assert_eq!(
            server.wiki,
            "https://docs.ocpanel.app/docs/how-to/move-to-post-quantum-keys/\
             #the-vpn-servers-key-in-the-image"
        );
        assert_eq!(help_dialog(HelpTopic::PanelKey, &steps, "").action, None);
        let image = help_dialog(HelpTopic::ServerGroups, &steps, "TLS_PRIORITIES");
        assert_eq!(image.link, Some(("/settings", "Settings")));
        let host = PageSteps {
            on_host: true,
            ..steps
        };
        let groups = help_dialog(
            HelpTopic::ServerGroups,
            &host,
            "ocserv.conf's tls-priorities",
        );
        assert_eq!(groups.link, None, "a host sets them in ocserv.conf");
        assert!(groups.text.contains("ocserv.conf's tls-priorities"));
    }

    #[test]
    fn every_settings_section_has_a_tab_of_its_own() {
        assert_eq!(section_slug("Single sign-on (OIDC)"), "single-sign-on-oidc");
        assert_eq!(section_slug("Groups at sign-in"), "groups-at-sign-in");
        let mut titles: Vec<&str> = Vec::new();
        let mut slugs: Vec<String> = Vec::new();
        for spec in SPECS {
            let slug = section_slug(spec.section);
            assert!(settings_tab_known(&slug), "{slug}");
            if !titles.contains(&spec.section) {
                titles.push(spec.section);
            }
            if !slugs.contains(&slug) {
                slugs.push(slug);
            }
        }
        assert_eq!(titles.len(), slugs.len(), "{titles:?} {slugs:?}");
        assert!(!settings_tab_known("no-such-tab"));
        assert!(!settings_tab_known(""));
    }

    #[test]
    fn what_sessions_get_names_each_group_and_where_each_entry_comes_from() {
        use session_lists::{Entry, GroupSession, SessionLists, Source};
        let entry = |value: &str, source: Source| Entry {
            value: value.to_owned(),
            source,
        };
        let sessions = [
            GroupSession {
                group: Some("staff".to_owned()),
                lists: SessionLists {
                    routes: vec![
                        entry("10.20.0.0/16", Source::Group),
                        entry("10.0.0.0/8", Source::Appended),
                        entry("10.10.0.0/24", Source::SiteUser("branch".to_owned())),
                    ],
                    ..SessionLists::default()
                },
            },
            GroupSession {
                group: None,
                lists: SessionLists::default(),
            },
        ];
        let views = sessions_get_views(&sessions);
        assert_eq!(views[0].heading, "In the group staff");
        let froms: Vec<&str> = views[0].lists[0]
            .entries
            .iter()
            .map(|entry| entry.from.as_str())
            .collect();
        assert_eq!(
            froms,
            [
                "Group staff",
                "Server, by append-routes",
                "Behind branch, by expose-iroutes"
            ]
        );
        assert_eq!(views[1].heading, "In no group");
        assert!(views[1].lists.iter().all(|list| list.entries.is_empty()));
    }

    #[test]
    fn a_refused_save_shows_what_the_admin_typed_but_never_a_secret_or_a_locked_value() {
        use crate::server_settings::Apply;
        let field = |name: &str, source: ServerSource, stored: &str| {
            let spec = SPECS.iter().find(|spec| spec.name == name).unwrap();
            let setting = Setting {
                name: name.to_owned(),
                apply: Apply::Reload,
                source,
                running: stored.to_owned(),
                stored: Some(stored.to_owned()),
            };
            setting_field(spec, &setting)
        };
        let selected = |field: &SettingField| {
            let choices = field.choices.as_ref().unwrap();
            let chosen = choices.iter().find(|choice| choice.selected).unwrap();
            chosen.value.clone()
        };
        let typed = "vpn2.example.com (Backup), vpn3.example.com:4443 (Far office)";
        let servers = typed_into(field("BACKUP_SERVERS", ServerSource::Panel, "vpn1"), typed);
        assert_eq!(servers.value, typed);
        let mode = typed_into(field("AUTH_MODE", ServerSource::Panel, "password"), "both");
        assert_eq!(selected(&mode), "both");
        let unknown = typed_into(field("AUTH_MODE", ServerSource::Panel, "password"), "nine");
        assert_eq!(selected(&unknown), "password");
        let secret = typed_into(
            field("RADIUS_SECRET", ServerSource::Panel, "s3cret"),
            "typed",
        );
        assert_eq!(secret.value, "");
        let locked = typed_into(
            field("BACKUP_SERVERS", ServerSource::Environment, "vpn1"),
            typed,
        );
        assert_eq!(locked.value, "vpn1");
    }

    #[test]
    fn audit_rows_show_the_time_in_utc_until_the_script_runs() {
        let row = audit_row(Record {
            time: "2026-11-26T12:30:05Z".to_owned(),
            actor: "alex".to_owned(),
            from: "192.168.1.20".to_owned(),
            action: "vpn.user.lock".to_owned(),
            result: Outcome::Denied,
            detail: "viewers cannot change the server".to_owned(),
            server: None,
        });
        assert_eq!(row.clock, "2026-11-26 12:30:05");
        assert_eq!(row.stamp, "2026-11-26T12:30:05Z");
        assert_eq!((row.result, row.result_class), ("Denied", "pill-bad"));
        assert_eq!(row.detail, ["Viewers cannot change the server"]);
        assert_eq!(row.actor_note, None);
    }

    #[test]
    fn a_location_entry_shows_its_score_line_and_a_line_for_each_reason() {
        let row = audit_row(Record {
            time: "2026-11-26T12:30:05Z".to_owned(),
            actor: "alex".to_owned(),
            from: "192.0.2.9".to_owned(),
            action: "login.location".to_owned(),
            result: Outcome::Denied,
            detail: "China · Score 85\nA country not used before (CN)\nA device not used before: \
                     alex-laptop, Windows, Edge"
                .to_owned(),
            server: None,
        });
        assert_eq!(
            row.detail,
            [
                "China · Score 85",
                "A country not used before (CN)",
                "A device not used before: alex-laptop, Windows, Edge",
            ]
        );
    }

    #[test]
    fn names_longer_than_any_account_are_shortened_on_the_audit_page() {
        let row = audit_row(Record {
            time: "2026-11-26T12:30:05Z".to_owned(),
            actor: "\u{e9}".repeat(3000),
            from: "203.0.113.9".to_owned(),
            action: "login".to_owned(),
            result: Outcome::Denied,
            detail: "not an admin name".to_owned(),
            server: None,
        });
        assert_eq!(row.actor.chars().count(), store::MAX_NAME_LEN + 1);
        assert!(row.actor.ends_with('\u{2026}'));
        assert_eq!(
            row.actor_note.as_deref(),
            Some("Shortened from 3000 characters")
        );
    }

    fn admin(name: &str, role: Role) -> AdminSummary {
        AdminSummary {
            name: name.to_owned(),
            role,
            second_factor: false,
            authenticator_app: false,
            passkeys: 0,
            must_change_password: false,
            locked_until: None,
            created: 0,
            last_login: None,
            vacation_until: None,
            identities: Vec::new(),
            role_from: None,
        }
    }

    #[test]
    fn the_admins_summary_counts_each_role_in_words() {
        assert_eq!(admins_summary(&[admin("a", Role::Owner)]), "1 owner");
        assert_eq!(
            admins_summary(&[
                admin("a", Role::Owner),
                admin("b", Role::Owner),
                admin("c", Role::Viewer)
            ]),
            "2 owners and 1 viewer"
        );
        assert_eq!(
            admins_summary(&[
                admin("a", Role::Viewer),
                admin("b", Role::Operator),
                admin("c", Role::Owner)
            ]),
            "1 owner, 1 operator and 1 viewer"
        );
    }

    #[test]
    fn admin_rows_show_lockouts_one_time_passwords_and_the_signed_in_admin() {
        let mut locked = admin("sam", Role::Operator);
        locked.locked_until = Some(1000 + 600);
        locked.must_change_password = true;
        let none = identity_pages::Options::default();
        let row = admin_row(locked, "alex", 1000, &none);
        assert_eq!(
            (row.status, row.locked, row.is_self),
            ("Locked", true, false)
        );
        assert_eq!(row.status_note.as_deref(), Some("Lifts in 10 minutes"));
        let mut fresh = admin("alex", Role::Owner);
        fresh.must_change_password = true;
        let row = admin_row(fresh, "alex", 1000, &none);
        assert_eq!((row.status, row.is_self), ("One-time password", true));
        assert_eq!(row.last_login.map(|last| last.text), None);
        assert_eq!(row.added.text, "1970-01-01 00:00:00");
        assert_eq!(role_of(row.role_value), Some(Role::Owner));
    }

    #[test]
    fn admin_rows_name_linked_providers_and_the_one_setting_the_role() {
        let identity = |provider: &str, subject: &str| crate::identities::LinkedIdentity {
            provider: provider.to_owned(),
            issuer: "https://id.example.com".to_owned(),
            subject: subject.to_owned(),
            label: Some("ida@example.com".to_owned()),
            linked: 1000,
            last_used: None,
        };
        let mut ida = admin("ida", Role::Operator);
        ida.identities = vec![
            identity("entra", "a"),
            identity("entra", "b"),
            identity("gone", "c"),
        ];
        ida.role_from = Some("entra".to_owned());
        let providers = identity_pages::Options {
            providers: vec![crate::protocol::ProviderButton {
                id: "entra".to_owned(),
                name: "Microsoft".to_owned(),
                preset: crate::identities::Preset::Entra,
            }],
            directories: Vec::new(),
        };
        let row = admin_row(ida, "alex", 1000, &providers);
        assert_eq!(row.linked.len(), 3);
        assert_eq!(row.linked_names, "Microsoft, gone (no longer offered)");
        assert_eq!(row.role_from.as_deref(), Some("Microsoft"));
        assert_eq!(row.linked[0].label.as_deref(), Some("ida@example.com"));
    }

    /// The page sam's new password shows, for a server whose certificates
    /// have `fingerprints`.
    async fn kit_page(fingerprints: &[&str]) -> String {
        let kit = Kit {
            user: "sam".to_owned(),
            groups: Vec::new(),
            address: "vpn.example.com".to_owned(),
            camouflage: None,
            pin: crate::kit::SAMPLE_PIN.to_owned(),
            next_pin: None,
            fingerprints: fingerprints.iter().copied().map(str::to_owned).collect(),
            authorities: Vec::new(),
            password: Some("first-password".to_owned()),
            authenticator: None,
            codes: false,
            cisco: false,
            profile: None,
        };
        let helper = Helper::new(move |request| -> crate::client::PendingReply {
            let reply = match &request {
                Call::Whoami { session } if session == "token" => testing::owner(),
                Call::ChangeVpnUser { .. } => Reply::Kit {
                    kit: Box::new(kit.clone()),
                    mail_to: None,
                    mailed: None,
                },
                _other => Reply::Denied,
            };
            Box::pin(async move { Ok(reply) })
        });
        let port = testing::serve(router(testing::app(helper))).await;
        let form = "csrf=csrf&change=password&name=sam&password=first-password".to_owned();
        let kind = "application/x-www-form-urlencoded";
        let (status, _location, body) =
            testing::got(port, "/users/change", Some((kind, form))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    #[test]
    fn the_kit_gives_the_fingerprint_to_clients_that_show_no_pin() {
        testing::run(async {
            let one = kit_page(&["58754f43"]).await;
            let sentence = "On Android and in GNOME's network settings, compare the certificate's \
                            SHA-1 fingerprint instead: <span class=\"mono wrap-any\">58754f43</span>";
            assert!(one.contains(&format!("{sentence}.</li>")), "{one}");
            let two = kit_page(&["58754f43", "707c4120"]).await;
            let both = format!(
                "{sentence}, or with the server's new key <span class=\"mono wrap-any\">\
                 707c4120</span>.</li>"
            );
            assert!(two.contains(&both), "{two}");
        });
    }

    fn graded(label: &str, standing: Standing) -> Graded {
        Graded {
            label: label.to_owned(),
            standing,
        }
    }

    /// The facts of a certificate for vpn.example.com on `key`, valid
    /// until `not_after`.
    fn facts(key: Graded, not_after: u64) -> crate::kit::Facts {
        crate::kit::Facts {
            subject: "vpn.example.com".to_owned(),
            issuer: "VPN CA".to_owned(),
            names: vec!["vpn.example.com".to_owned()],
            not_before: 0,
            not_after,
            pin: "pin-sha256:x".to_owned(),
            standing: key.standing,
            key,
            signature: "ECDSA with SHA-384".to_owned(),
            signed: None,
            chain: Vec::new(),
        }
    }

    #[test]
    fn the_audit_filter_comes_from_the_address_and_exports_as_safe_csv() {
        let query = AuditQuery {
            q: " wrong ".to_owned(),
            who: "alex".to_owned(),
            result: "denied".to_owned(),
            from: "2026-12-01".to_owned(),
            ..AuditQuery::default()
        };
        let filter = query.filter().unwrap();
        assert_eq!(filter.text, "wrong");
        assert_eq!(filter.actor.as_deref(), Some("alex"));
        assert_eq!(filter.action, None);
        assert_eq!(filter.result, Some(Outcome::Denied));
        assert_eq!(filter.from.as_deref(), Some("2026-12-01"));
        assert_eq!(
            query.query(Some(42)),
            "?q=wrong&who=alex&result=denied&from=2026-12-01&before=42"
        );
        assert_eq!(AuditQuery::default().query(None), "");
        let typed = AuditQuery {
            pattern: r" \I{in:10.0.0.0/8} ".to_owned(),
            ..AuditQuery::default()
        };
        assert_eq!(typed.filter().unwrap().pattern, r"\I{in:10.0.0.0/8}");
        assert_eq!(typed.query(None), "?pattern=%5CI%7Bin%3A10.0.0.0%2F8%7D");
        let bad_day = AuditQuery {
            to: "12/01/2026".to_owned(),
            ..AuditQuery::default()
        };
        assert!(bad_day.filter().is_err());
        let bad_result = AuditQuery {
            result: "maybe".to_owned(),
            ..AuditQuery::default()
        };
        assert!(bad_result.filter().is_err());
        assert_eq!(csv_field("a \"quoted\" word"), "\"a \"\"quoted\"\" word\"");
        assert_eq!(csv_field("=HYPERLINK(1)"), "\"'=HYPERLINK(1)\"");
        assert_eq!(csv_field("-5"), "\"'-5\"");
        for start in FORMULA_STARTS {
            assert_eq!(
                csv_field(&format!("{start}1+2")),
                format!("\"'{start}1+2\"")
            );
        }
        assert_eq!(csv_field("line one\nline two"), "\"line one\nline two\"");
    }

    #[test]
    fn a_bans_address_opens_its_tab() {
        assert!(BansTab::of("/bans/countries?done=5") == BansTab::Countries);
        assert!(BansTab::of("/bans/locations?done=8") == BansTab::Locations);
        assert!(BansTab::of("/bans/crowdsec") == BansTab::Crowdsec);
        assert!(BansTab::of("/bans/attacks?done=locked") == BansTab::Attacks);
        assert!(BansTab::of("/bans?done=2") == BansTab::Bans);
        assert!(BansTab::of("/elsewhere") == BansTab::Bans);
    }

    #[test]
    fn durations_read_in_days_up_to_90_then_years_and_months() {
        let day = 86_400;
        assert_eq!(duration_words(day - 1), "less than a day");
        assert_eq!(duration_words(day + 5), "1 day");
        assert_eq!(duration_words(90 * day), "90 days");
        assert_eq!(duration_words(91 * day), "3 months");
        assert_eq!(duration_words(365 * day), "1 year");
        assert_eq!(duration_words(3636 * day), "9 years, 11 months");
    }

    #[test]
    fn a_client_version_is_the_last_word_when_it_reads_as_one() {
        let split = |agent: &str| client_and_version(agent);
        assert_eq!(
            split("Open AnyConnect VPN Agent v9.12"),
            ("Open AnyConnect VPN Agent".to_owned(), "v9.12".to_owned())
        );
        assert_eq!(
            split("AnyConnect Windows 4.10.07073"),
            ("AnyConnect Windows".to_owned(), "4.10.07073".to_owned())
        );
        assert_eq!(
            split("Cisco Secure Client"),
            ("Cisco Secure Client".to_owned(), String::new())
        );
        assert_eq!(
            split("OpenConnect"),
            ("OpenConnect".to_owned(), String::new())
        );
    }

    #[test]
    fn certificate_cards_warn_before_and_after_expiry() {
        let entry = |not_after| CertificateEntry {
            slot: Slot::VpnServer,
            path: "/config/certs/server-cert.pem".to_owned(),
            facts: Some(facts(graded("P-384", Standing::Interim), not_after)),
            problem: None,
            brought: false,
            download: None,
        };
        let now = 1_000_000_000;
        let card = certificate_card(entry(now + 400 * 86_400), now);
        assert_eq!(
            (card.left.as_deref(), card.left_class),
            (Some("Expires in 1 year, 1 month"), "pill-ok")
        );
        assert_eq!(card.pin.as_deref(), Some("pin-sha256:x"));
        let card = certificate_card(entry(now + 86_400 + 5), now);
        assert_eq!(
            (card.left.as_deref(), card.left_class),
            (Some("Expires in 1 day"), "pill-warn")
        );
        let card = certificate_card(entry(now - 3 * 86_400), now);
        assert_eq!(
            (card.left.as_deref(), card.left_class),
            (Some("Expired 3 days ago"), "pill-bad")
        );
        let card = certificate_card(entry(NO_END), now);
        assert_eq!(
            (card.left.as_deref(), card.left_class),
            (Some("Never expires"), "pill-ok")
        );
    }

    #[test]
    fn only_the_admin_s_own_certificates_get_the_advice_to_ask_their_ca() {
        let now = 1_000_000_000;
        let entry = |key, brought| CertificateEntry {
            slot: Slot::Panel,
            path: "/etc/ocpanel/panel.pem".to_owned(),
            facts: Some(facts(key, now + 86_400 * 90)),
            problem: None,
            brought,
            download: None,
        };
        let card = certificate_card(entry(graded("P-256", Standing::Advisory), true), now);
        let key = card.key.as_ref().unwrap();
        assert_eq!(
            (key.label.as_str(), key.standing, key.class, key.icon),
            ("P-256", "Advisory", "pill-warn", icons::WARNING)
        );
        assert!(card.advice.unwrap().contains("ML-DSA, or for P-384"));
        let card = certificate_card(entry(graded("P-384", Standing::Interim), true), now);
        assert!(card.advice.unwrap().contains("when it can issue ML-DSA"));
        let card = certificate_card(entry(graded("ML-DSA-65", Standing::PostQuantum), true), now);
        assert_eq!(card.advice, None);
        let card = certificate_card(entry(graded("P-256", Standing::Advisory), false), now);
        assert_eq!(card.advice, None);
    }

    #[test]
    fn a_waiting_ca_says_who_has_a_certificate_from_it_and_who_does_not() {
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        let ca_move = |moved: &[&str], left: &[&str]| CaMove {
            moved: names(moved),
            left: names(left),
        };
        assert_eq!(
            moved_line(&ca_move(&["sam"], &["alex"])).as_deref(),
            Some("1 of 2 VPN users with a certificate have one from this CA.")
        );
        assert_eq!(moved_line(&ca_move(&[], &[])), None);
        assert_eq!(left_line(&ca_move(&["sam"], &[])), None);
        assert_eq!(
            left_line(&ca_move(&[], &["alex"])).as_deref(),
            Some("alex has no certificate from the new CA yet.")
        );
        assert_eq!(
            left_line(&ca_move(&["sam"], &["alex", "kim", "riley"])).as_deref(),
            Some("alex, kim and riley have no certificate from the new CA yet.")
        );
    }

    #[test]
    fn the_dashboard_names_what_is_to_replace_and_what_could_not_be_read() {
        assert_eq!(
            keys_line(
                &[
                    KeyPart::Certificate {
                        slot: Slot::ImageCa
                    },
                    KeyPart::ServerExchange,
                    KeyPart::UserCertificates { count: 2 },
                ],
                &[
                    KeyPart::Certificate { slot: Slot::Panel },
                    KeyPart::UserCertificates { count: 1 },
                ]
            ),
            "Post-quantum advisory: the certificate authority, the VPN server's key exchange \
             and 2 VPN users' certificates. Could not be read: the admin panel's certificate \
             and 1 VPN user's certificate."
        );
        assert_eq!(
            keys_line(&[KeyPart::PanelExchange], &[]),
            "Post-quantum advisory: the panel's key exchange."
        );
    }

    #[test]
    fn a_firewall_that_stops_the_clients_is_named_with_the_command_that_lets_them_out() {
        let now = 1_000_000_000;
        let names =
            |names: &[&str]| -> Vec<String> { names.iter().map(ToString::to_string).collect() };
        // The advice after the sentence about the problem, and the command.
        let told = |by, networks: &[&str]| {
            let concern = Concern::ClientsStopped {
                since: now - 180,
                by,
                networks: names(networks),
            };
            let line = attention_line(&concern, now);
            assert_eq!(line.href, "/settings/tunnel-and-firewall");
            let (problem, advice) = line.text.split_once("for 3 minutes. ").unwrap();
            (problem.to_owned(), advice.to_owned(), line.command)
        };
        let run = "To allow it, run this command as root:";
        let (problem, advice, command) =
            told(OtherFirewall::Ufw, &["192.168.255.0/24", "fd00::/64"]);
        assert_eq!(
            problem,
            "The firewall ufw on this server has stopped everything that VPN clients sent to \
             other networks "
        );
        assert_eq!(advice, run);
        assert_eq!(
            command.as_deref(),
            Some("ufw route allow from 192.168.255.0/24 && ufw route allow from fd00::/64")
        );
        let firewalld = |cards: &[&str], others: &[&str], networks: &[&str]| {
            let by = OtherFirewall::Firewalld {
                cards: names(cards),
                others: names(others),
            };
            let (_problem, advice, command) = told(by, networks);
            (advice, command.unwrap())
        };
        let (advice, command) = firewalld(&["eth0", "wlan0"], &[], &["192.168.255.0/24"]);
        assert_eq!(advice, run);
        assert_eq!(
            command,
            "firewall-cmd --permanent --add-interface=eth0 && firewall-cmd --permanent \
             --add-interface=wlan0 && firewall-cmd --reload"
        );
        let (advice, command) = firewalld(&["eth0"], &["eth1"], &["192.168.255.0/24"]);
        assert_eq!(
            advice,
            "If the clients use the network card eth1, add it to a zone of firewalld too. To \
             allow what they send, run this command as root:"
        );
        assert_eq!(
            command,
            "firewall-cmd --permanent --add-interface=eth0 && firewall-cmd --reload"
        );
        let (advice, _command) = firewalld(&[], &["eth1", "eth2"], &["192.168.255.0/24"]);
        assert!(advice.starts_with("If the clients use one of the network cards eth1, eth2, add"));
        let (_advice, command) = firewalld(&[], &[], &["192.168.255.0/24", "fd00::/64"]);
        assert_eq!(
            command,
            "firewall-cmd --permanent --new-policy=ocpanel; \
             firewall-cmd --permanent --policy=ocpanel --add-ingress-zone=ANY && \
             firewall-cmd --permanent --policy=ocpanel --add-egress-zone=ANY && \
             firewall-cmd --permanent --policy=ocpanel --add-rich-rule='rule family=ipv4 source \
             address=192.168.255.0/24 accept' && \
             firewall-cmd --permanent --policy=ocpanel --add-rich-rule='rule family=ipv6 source \
             address=fd00::/64 accept' && firewall-cmd --reload"
        );
        let (problem, _advice, command) = told(OtherFirewall::Unknown, &["192.168.255.0/24"]);
        assert!(problem.starts_with("Another firewall on this server has stopped"));
        assert_eq!(command, None);
    }

    #[test]
    fn each_attention_line_names_its_problem_and_the_page_that_fixes_it() {
        let now = 1_000_000_000;
        let day = 86_400;
        let line = |concern: Concern| {
            let line = attention_line(&concern, now);
            (line.text, line.href, line.link)
        };
        let owned = |text: &str, href, link| (text.to_owned(), href, link);
        let keys = ("/certificates", "Keys and certificates");
        assert_eq!(
            line(Concern::Expiring {
                slot: Slot::VpnServer,
                not_after: now + 12 * day + 5
            }),
            owned(
                "The VPN server's certificate expires in 12 days.",
                keys.0,
                keys.1
            )
        );
        assert_eq!(
            line(Concern::Expiring {
                slot: Slot::Panel,
                not_after: now - 3 * day
            })
            .0,
            "The admin panel's certificate expired 3 days ago."
        );
        assert_eq!(
            line(Concern::Expiring {
                slot: Slot::Panel,
                not_after: now + 60
            })
            .0,
            "The admin panel's certificate expires in less than a day."
        );
        assert_eq!(
            line(Concern::LockedDown {
                until: Some(now + 720)
            }),
            owned(
                "The server is locked down for 12 minutes more. A password signs in only from \
                 networks and browsers its account used before.",
                "/bans/attacks",
                "Attack protection"
            )
        );
        assert!(
            line(Concern::LockedDown { until: None })
                .0
                .starts_with("The server is locked down until an admin ends that. ")
        );
        assert_eq!(
            line(Concern::LockdownNotLoaded {
                why: "nft refused the rules.".to_owned()
            })
            .0,
            "The firewall lets everyone connect to the VPN during the lockdown: nft refused the \
             rules."
        );
        assert_eq!(
            line(Concern::UnderAttack { since: now - 300 }).0,
            "The server has been under attack for 5 minutes: many sign-ins fail."
        );
        assert_eq!(
            line(Concern::PasswordsGuessed { accounts: 1 }).0,
            "The password of 1 account was probably guessed and has to be changed."
        );
        assert_eq!(
            line(Concern::PasswordsGuessed { accounts: 3 }).0,
            "The passwords of 3 accounts were probably guessed and have to be changed."
        );
        assert_eq!(
            line(Concern::CrowdsecNoFirewall),
            owned(
                "CrowdSec needs the container's firewall, which this server does not run.",
                "/bans/crowdsec",
                "CrowdSec"
            )
        );
        assert_eq!(
            line(Concern::CrowdsecCannotRun {
                problem: "the CA file is not under /config.".to_owned()
            })
            .0,
            "CrowdSec cannot run: the CA file is not under /config."
        );
        assert_eq!(
            line(Concern::CrowdsecPullFailed {
                at: now - 120,
                why: "the LAPI refused the key".to_owned()
            })
            .0,
            "CrowdSec's pull 2 minutes ago failed: the LAPI refused the key."
        );
        assert_eq!(
            line(Concern::PrimaryRefusing {
                why: "no other member replied for 60 s".to_owned()
            }),
            owned(
                "This server accepts no changes: no other member replied for 60 s.",
                "/failover",
                "Failover"
            )
        );
        assert_eq!(
            line(Concern::Member {
                name: "vpn2".to_owned(),
                problem: "connection refused".to_owned()
            })
            .0,
            "Failover member vpn2: connection refused."
        );
        assert_eq!(
            line(Concern::ChannelFailed {
                kind: "ntfy".to_owned(),
                label: "ntfy.sh/ops".to_owned(),
                count: crate::alerts::Tally {
                    alerts: 1,
                    events: 0
                }
            }),
            owned(
                "Your ntfy channel ntfy.sh/ops could not send 1 alert.",
                "/alerts",
                "Alerts"
            )
        );
        assert_eq!(
            line(Concern::OcservReplaced),
            owned(
                "An update replaced ocserv. No VPN client can connect until ocserv restarts.",
                "/settings",
                "Settings"
            )
        );
        assert_eq!(
            line(Concern::FipsCannotRun {
                problem: "this server's GnuTLS has no FIPS mode".to_owned()
            }),
            owned(
                "FIPS mode is on, but ocserv cannot run in it: this server's GnuTLS has no FIPS \
                 mode.",
                "/settings",
                "Settings"
            )
        );
        assert_eq!(
            line(Concern::NatFailed {
                why: "a file is read-only".to_owned()
            })
            .0,
            "VPN clients cannot use other networks through this server: a file is read-only."
        );
        assert_eq!(
            line(Concern::RestartWaiting {
                settings: 2,
                plain_host: false
            }),
            owned(
                "2 saved settings wait for the next container start.",
                "/settings",
                "Settings"
            )
        );
        assert_eq!(
            line(Concern::RestartWaiting {
                settings: 1,
                plain_host: true
            })
            .0,
            "1 saved setting waits for ocserv's restart."
        );
        assert_eq!(
            line(Concern::Keyless { users: 3 }),
            owned(
                "3 VPN users without an authenticator key cannot sign in.",
                "/users",
                "VPN users"
            )
        );
        assert_eq!(
            line(Concern::OneAddress {
                address: "172.17.0.1".to_owned(),
                hours: 24
            }),
            owned(
                "Every VPN client of the last 24 hours came from 172.17.0.1, an address in this \
                 server's own network. Bans, country rules, location checks and attack \
                 protection cannot tell the clients apart.",
                "/events",
                "Live events"
            )
        );
        assert_eq!(
            line(Concern::Refused { sign_ins: 1 }).0,
            "1 sign-in refused by the location checks waits for review."
        );
        assert_eq!(
            line(Concern::NoSecondFactor { admins: 2 }),
            owned("2 admins have no second factor.", "/admins", "Admins")
        );
        assert_eq!(
            line(Concern::UserCertificatesExpiring { certificates: 1 }),
            owned(
                "1 VPN user's certificate expires within 30 days.",
                keys.0,
                keys.1
            )
        );
        assert_eq!(
            line(Concern::DeviceCheckFailing {
                why: "Microsoft Graph replied with HTTP 503".to_owned()
            }),
            owned(
                "The device check cannot look devices up: Microsoft Graph replied with HTTP 503.",
                "/settings/device-check",
                "Device check"
            )
        );
        assert_eq!(
            line(Concern::RuleTimesNotApplied {
                why: "nft exited with status 1".to_owned()
            }),
            owned(
                "A firewall rule's last day or hours could not be applied: nft exited with \
                 status 1.",
                "/firewall",
                "Firewall"
            )
        );
        assert_eq!(
            line(Concern::DomainNamesFailing {
                why: "files.example.com in rule 3 has no address: 10.0.0.53 could not look it up"
                    .to_owned()
            }),
            owned(
                "The firewall is missing addresses of the domain names in its rules: \
                 files.example.com in rule 3 has no address: 10.0.0.53 could not look it up.",
                "/firewall?tab=addresses",
                "Firewall"
            )
        );
    }

    #[test]
    fn the_server_card_is_amber_while_saved_settings_wait_for_a_restart() {
        let server = Status::Online {
            up_since: 0,
            active_sessions: 1,
            total_sessions: 2,
            auth_failures: 0,
            banned_addresses: 0,
        };
        let card = |waiting, restart| {
            let stats = stats(&server, waiting, restart, 3600);
            let card = &stats[0];
            (card.note.clone(), card.tone, card.value_tone)
        };
        assert_eq!(
            card(0, false),
            ("For 1 hour".to_owned(), "stat-ic stat-ic-ok", "stat-v-ok")
        );
        assert_eq!(
            card(2, false),
            (
                "2 saved settings wait for the next container start".to_owned(),
                "stat-ic stat-ic-warn",
                "stat-v-warn"
            )
        );
        assert_eq!(
            card(1, true).0,
            "1 saved setting waits for ocserv's restart"
        );
    }

    #[test]
    fn the_server_s_key_exchange_says_what_would_make_it_post_quantum() {
        let exchange = |groups: Vec<Graded>| KeyExchange {
            panel: vec![
                graded("X25519MLKEM768", Standing::PostQuantum),
                graded("X25519", Standing::Advisory),
                graded("P-256", Standing::Advisory),
            ],
            server: Ok(groups),
            sessions: Ok(Vec::new()),
        };
        let rows = exchange_rows(
            &exchange(vec![
                graded("P-256", Standing::Advisory),
                graded("P-384", Standing::Interim),
            ]),
            "TLS_PRIORITIES",
        );
        assert_eq!(
            rows[0].rest,
            [("X25519".to_owned(), " and "), ("P-256".to_owned(), "")]
        );
        assert_eq!(rows[0].advice, None);
        assert_eq!(rows[1].rest, [("P-384".to_owned(), "")]);
        assert_eq!(
            rows[1].advice.as_deref(),
            Some(
                "No ML-KEM group: ocserv needs a GnuTLS with ML-KEM, and TLS_PRIORITIES that enable it."
            )
        );
        let later = exchange_rows(
            &exchange(vec![
                graded("X25519", Standing::Advisory),
                graded("X25519MLKEM768", Standing::PostQuantum),
            ]),
            "ocserv.conf's tls-priorities",
        );
        assert_eq!(
            later[1].advice.as_deref(),
            Some("Put its ML-KEM group first in ocserv.conf's tls-priorities.")
        );
        let first = exchange_rows(
            &exchange(vec![graded("X25519MLKEM768", Standing::PostQuantum)]),
            "TLS_PRIORITIES",
        );
        assert_eq!(first[1].advice, None);
    }

    #[test]
    fn a_choice_keeps_a_current_value_it_does_not_list() {
        let listed = setting_choices(&[("all", "Every network")], "all", true);
        assert_eq!((listed.len(), listed[0].selected), (1, true));
        let unlisted = setting_choices(&[("0", "Default"), ("2", "Information")], "5", true);
        assert_eq!(unlisted.len(), 3);
        assert!(unlisted[2].selected && unlisted[2].value == "5");
        assert!(!unlisted[0].selected && !unlisted[1].selected);
        assert_eq!(unlisted[2].label, "5 (not one of the listed values)");
    }

    #[test]
    fn an_empty_choice_reads_not_set_or_nothing_when_locked() {
        let switch = [("true", "On"), ("false", "Off")];
        let open = setting_choices(&switch, "", true);
        assert_eq!(open.len(), 3);
        assert!(open[2].selected && open[2].value.is_empty());
        assert_eq!(open[2].label, "Not set");
        let locked = setting_choices(&switch, "", false);
        assert!(locked[2].selected && locked[2].label.is_empty());
    }

    #[test]
    fn a_plain_host_s_section_notes_name_no_container() {
        for spec in SPECS {
            let note = section_note(spec.section, &ServerSource::Default, true);
            assert!(!note.contains("container"), "{}: {note}", spec.section);
        }
        let kept = ServerSource::Override("ocserv.conf".to_owned());
        assert_eq!(section_note("RADIUS", &kept, true), "Set by ocserv.conf");
        assert_eq!(
            section_note("Tunnel and firewall", &ServerSource::Default, true),
            "NAT applies at once, the rest at ocserv's restart"
        );
        assert_eq!(
            section_note("Tunnel and firewall", &ServerSource::Default, false),
            "Changes wait for the next container start"
        );
    }

    #[test]
    fn the_settings_footnote_says_whether_ocserv_conf_contains_a_tabs_settings() {
        for spec in SPECS {
            let on_host = settings_footnote(spec.name, true).unwrap();
            assert!(!on_host.contains("container"), "{}: {on_host}", spec.name);
            assert_eq!(
                on_host.contains("not in ocserv.conf"),
                crate::host_config::panel_stores(spec.name).unwrap(),
                "{}: {on_host}",
                spec.name
            );
            let in_image = settings_footnote(spec.name, false).unwrap();
            assert!(in_image.contains("OCSERV_CONF_*"), "{in_image}");
        }
    }

    #[test]
    fn the_menu_has_three_sections_which_the_search_names_too() {
        for (role, pages) in [(Role::Owner, 19), (Role::Operator, 12), (Role::Viewer, 12)] {
            let groups = menu(role, "/sessions");
            let labels: Vec<&str> = groups.iter().map(|group| group.label).collect();
            assert_eq!(labels, ["Monitor", "Access", "Server"]);
            let mut seen = Vec::new();
            for group in &groups {
                for item in &group.items {
                    assert_eq!(item.current, item.href == "/sessions", "{}", item.label);
                    assert!(!seen.contains(&item.icon), "{} shares its icon", item.label);
                    seen.push(item.icon);
                    let found = crate::search::page_hits(item.label, pages == 19);
                    assert!(
                        found.iter().any(|hit| {
                            hit.title == item.label
                                && hit.detail == group.label
                                && hit.href == item.href
                        }),
                        "{} in {}",
                        item.label,
                        group.label
                    );
                }
            }
            assert_eq!(seen.len(), pages, "{}", role_name(role));
        }
    }

    #[test]
    fn a_plain_host_s_pool_hint_leaves_out_the_image_s_firewall() {
        let none = BTreeMap::new();
        let server = Overrides::default();
        let pool_hints = |on_host| -> Vec<&'static str> {
            Section::ALL
                .into_iter()
                .flat_map(|section| {
                    extra_fields_of((Owner::Group, section), &none, None, None, &server, on_host)
                })
                .map(|field| field.hint)
                .filter(|hint| hint.starts_with("A private network"))
                .collect()
        };
        let image = pool_hints(false);
        let host = pool_hints(true);
        assert_eq!((image.len(), host.len()), (1, 1));
        assert!(image[0].ends_with("The firewall uses it from the next container start."));
        assert!(!host[0].contains("container"));
    }

    #[test]
    fn keys_are_grouped_by_four() {
        assert_eq!(grouped("JBSWY3DPEHPK3PXP"), "JBSW Y3DP EHPK 3PXP");
        assert_eq!(grouped("JBSWY3"), "JBSW Y3");
        assert_eq!(grouped(""), "");
    }

    #[test]
    fn lengths_of_time_read_in_words() {
        assert_eq!(span(0), "less than a minute");
        assert_eq!(span(59), "less than a minute");
        assert_eq!(span(60), "1 minute");
        assert_eq!(span(12 * 60 + 30), "12 minutes");
        assert_eq!(span(3600), "1 hour");
        assert_eq!(span(2 * 3600 + 3 * 60), "2 hours and 3 minutes");
        assert_eq!(span(86_400 + 59 * 60), "1 day");
        assert_eq!(span(3 * 86_400 + 4 * 3600 + 5 * 60), "3 days and 4 hours");
    }

    #[test]
    fn the_ban_policy_reads_as_sentences() {
        let policy = BanPolicy {
            max_score: 80,
            ban_seconds: 300,
            reset_seconds: 1200,
            wrong_password_points: 10,
            connection_points: 1,
        };
        assert_eq!(
            ban_policy(&policy),
            "An address is banned for 5 minutes when its points get to 80. A wrong password adds \
             10 points and each connection 1 point. Points reset after 20 minutes."
        );
        let off = BanPolicy {
            max_score: 0,
            ..policy
        };
        assert!(ban_policy(&off).starts_with("Bans are off"));
    }

    #[test]
    fn points_rows_leave_out_bans_and_cleared_addresses() {
        let policy = BanPolicy {
            max_score: 80,
            ban_seconds: 300,
            reset_seconds: 1200,
            wrong_password_points: 10,
            connection_points: 1,
        };
        let entry = |address: &str, score| BanPoints {
            address: address.to_owned(),
            score,
        };
        let points = [
            entry("192.0.2.1", 92),
            entry("192.0.2.2", 0),
            entry("192.0.2.3", 20),
            entry("192.0.2.4", 60),
        ];
        let banned = [Ban {
            address: "192.0.2.1".to_owned(),
            score: 92,
            lifts_in: Some(60),
            refused: true,
        }];
        let rows = points_rows(&points, &banned, &policy);
        let shown: Vec<(&str, u64)> = rows
            .iter()
            .map(|row| (row.address.as_str(), row.share))
            .collect();
        assert_eq!(shown, [("192.0.2.4", 75), ("192.0.2.3", 25)]);
    }

    #[test]
    fn each_inherited_value_names_where_it_comes_from() {
        let server = Overrides {
            routes: vec!["default".to_owned()],
            dns: vec!["9.9.9.9".to_owned()],
            ..Overrides::default()
        };
        let staff = Overrides {
            routes: vec!["10.20.0.0/16".to_owned()],
            download: Some(6_250_000),
            ..Overrides::default()
        };
        let from_staff = inherits(Some("staff"), Some(&staff), &server);
        assert_eq!(from_staff.routes, "10.20.0.0/16, from the group staff");
        assert_eq!(from_staff.dns, "9.9.9.9, from the server");
        assert_eq!(from_staff.download, "50 Mbps, from the group staff");
        assert_eq!(from_staff.upload, "no limit, from the server");
        assert_eq!(
            from_staff.restrict,
            "not restricted to its routes, from the server"
        );
        assert_eq!(from_staff.routes_add, ADDS_TO_THE_GROUPS);
        assert_eq!(from_staff.dns_add, "");
        assert_eq!(
            inherits(None, None, &server).routes,
            "every network, from the server"
        );
        assert_eq!(inherits(None, None, &server).routes_add, "");
        assert_eq!(
            inherits(Some("staff"), None, &server).dns,
            "9.9.9.9, from the server"
        );
    }

    #[test]
    fn a_users_page_says_their_entries_add_to_a_list_their_group_sets() {
        let staff = Overrides {
            extra: BTreeMap::from([
                ("no-route".to_owned(), vec!["10.20.9.0/24".to_owned()]),
                ("idle-timeout".to_owned(), vec!["600".to_owned()]),
            ]),
            ..Overrides::default()
        };
        let adds = |fields: &[ExtraField], option: &str| match fields
            .iter()
            .find(|field| field.name == format!("extra-{option}"))
        {
            Some(field) => field.adds,
            None => panic!("no field for {option}"),
        };
        let none = BTreeMap::new();
        let server = Overrides::default();
        let every_tab = |owner: Owner, group: Option<&str>, set: Option<&Overrides>, server| {
            Section::ALL
                .into_iter()
                .flat_map(|section| {
                    extra_fields_of((owner, section), &none, group, set, server, false)
                })
                .collect::<Vec<ExtraField>>()
        };
        let user = every_tab(Owner::User, Some("staff"), Some(&staff), &server);
        assert_eq!(adds(&user, "no-route"), ADDS_TO_THE_GROUPS);
        assert_eq!(adds(&user, "split-dns"), "");
        assert_eq!(adds(&user, "idle-timeout"), "");
        let group = every_tab(Owner::Group, None, None, &staff);
        assert_eq!(adds(&group, "no-route"), "");
    }

    #[test]
    fn each_further_option_shows_on_one_tab() {
        let none = BTreeMap::new();
        let server = Overrides::default();
        for owner in [Owner::User, Owner::Group] {
            let mut shown: Vec<String> = Section::ALL
                .into_iter()
                .flat_map(|section| {
                    extra_fields_of((owner, section), &none, None, None, &server, false)
                })
                .map(|field| field.name)
                .collect();
            let count = shown.len();
            shown.sort();
            shown.dedup();
            assert_eq!(shown.len(), count, "an option shows on two tabs");
            let taken = extras::EXTRAS
                .iter()
                .filter(|extra| extra.only.is_none_or(|only| only == owner))
                .count();
            assert_eq!(
                count,
                taken,
                "an option a {} takes shows on no tab",
                owner.noun()
            );
        }
    }

    #[test]
    fn bandwidth_shows_its_unit_symbol() {
        assert_eq!(bandwidth_text(None, None), "No limit");
        assert_eq!(
            bandwidth_text(Some(6_250_000), Some(1_250_000)),
            "Down 50 Mbps, up 10 Mbps"
        );
        assert_eq!(
            bandwidth_text(None, Some(125_000)),
            "Up 1 Mbps; no download limit"
        );
        assert_eq!(
            bandwidth_text(Some(62_500), None),
            "Down 0.5 Mbps; no upload limit"
        );
    }

    #[test]
    fn the_sites_page_notes_only_the_split_tunnel() {
        let view = SitesView::default();
        assert!(site_notes(&view).is_empty());
        let split = SitesView {
            split: true,
            ..view
        };
        assert_eq!(site_notes(&split).len(), 1);
    }

    #[test]
    fn lockout_wording_rounds_up_to_whole_minutes() {
        assert_eq!(
            locked(1),
            "Too many failed sign-ins. Try again in 1 minute."
        );
        assert_eq!(
            locked(61),
            "Too many failed sign-ins. Try again in 2 minutes."
        );
    }

    #[test]
    fn the_sign_in_page_shows_a_button_for_each_identity_provider() {
        let page = LoginPage {
            title: "Sign in",
            page: PageLinks {
                css: String::new(),
                js: String::new(),
                logo: String::new(),
            },
            host: "vpn.example.com".to_owned(),
            error: None,
            done: Some("Linked. Sign in with the provider's button from now on."),
            name: String::new(),
            warning: icons::WARNING,
            demo: None,
            providers: vec![crate::protocol::ProviderButton {
                id: "entra".to_owned(),
                name: "Microsoft".to_owned(),
                preset: crate::identities::Preset::Entra,
            }],
            directories: vec![crate::protocol::DirectoryButton {
                id: "corp".to_owned(),
                name: "Corp AD".to_owned(),
            }],
            directory: "corp".to_owned(),
            owners_only: true,
            access_continue: None,
            access_unlinked: None,
        };
        let shown = page.render().unwrap();
        assert!(shown.contains("href=\"/signin/provider/entra\""), "{shown}");
        assert!(shown.contains("Sign in with Microsoft"), "{shown}");
        assert!(
            shown.contains("<option value=\"corp\" selected>Corp AD</option>"),
            "{shown}"
        );
        assert!(
            shown.contains("Only owners sign in with this panel's password."),
            "{shown}"
        );
        assert!(shown.contains("from now on"), "{shown}");
        let without = LoginPage {
            directories: Vec::new(),
            directory: String::new(),
            ..page
        }
        .render()
        .unwrap();
        assert!(
            without.contains("Only owners sign in with a password."),
            "{without}"
        );
        assert!(!without.contains("Password from"), "{without}");
    }

    #[test]
    fn a_demo_s_sign_in_pages_name_its_credentials() {
        let links = || PageLinks {
            css: String::new(),
            js: String::new(),
            logo: String::new(),
        };
        let panel = |demo| LoginPage {
            title: "Sign in",
            page: links(),
            host: "demo.example.com".to_owned(),
            error: None,
            done: None,
            name: String::new(),
            warning: icons::WARNING,
            demo,
            providers: Vec::new(),
            directories: Vec::new(),
            directory: String::new(),
            owners_only: false,
            access_continue: None,
            access_unlinked: None,
        };
        let shown = panel(Some(("admin", "ocpanel-demo"))).render().unwrap();
        assert!(
            shown.contains("Sign in to this demo as admin with the password ocpanel-demo."),
            "{shown}"
        );
        assert!(!panel(None).render().unwrap().contains("this demo"));
        let portal = PortalLoginPage {
            title: "Sign in",
            page: links(),
            host: "portal.demo.example.com".to_owned(),
            error: None,
            name: String::new(),
            warning: icons::WARNING,
            code_step: false,
            passkeys: false,
            passkey_icon: icons::FINGERPRINT,
            demo: Some(("sam", "sam-password")),
            providers: Vec::new(),
            directories: Vec::new(),
            directory: String::new(),
            password_form: true,
            done: None,
            access_continue: None,
            access_unlinked: None,
        };
        assert!(
            portal
                .render()
                .unwrap()
                .contains("Sign in to this demo as sam with the password sam-password.")
        );
    }

    #[test]
    fn a_portal_signing_in_through_providers_only_shows_no_password_form() {
        let page = |password_form: bool| PortalLoginPage {
            title: "Sign in",
            page: PageLinks {
                css: String::new(),
                js: String::new(),
                logo: String::new(),
            },
            host: "portal.example.com".to_owned(),
            error: None,
            name: String::new(),
            warning: icons::WARNING,
            code_step: false,
            passkeys: true,
            passkey_icon: icons::FINGERPRINT,
            demo: None,
            providers: vec![crate::protocol::ProviderButton {
                id: "entra".to_owned(),
                name: "Microsoft".to_owned(),
                preset: crate::identities::Preset::Entra,
            }],
            directories: Vec::new(),
            directory: String::new(),
            password_form,
            done: Some("Linked. Sign in with the provider's button from now on."),
            access_continue: None,
            access_unlinked: None,
        };
        let both = page(true).render().unwrap();
        assert!(both.contains("href=\"/signin/provider/entra\""), "{both}");
        assert!(both.contains("Sign in with Microsoft"), "{both}");
        assert!(both.contains("action=\"/login\""), "{both}");
        assert!(both.contains("data-passkey-sign-in"), "{both}");
        assert!(both.contains("Linked. Sign in with the provider"), "{both}");
        let only = page(false).render().unwrap();
        assert!(only.contains("Sign in with Microsoft"), "{only}");
        assert!(!only.contains("action=\"/login\""), "{only}");
        assert!(!only.contains("data-passkey-sign-in"), "{only}");
        assert!(
            only.contains("This portal signs you in through your identity provider."),
            "{only}"
        );
    }

    #[test]
    fn a_section_puts_pinned_apps_first_and_marks_what_the_search_matches() {
        use crate::applook::{Kind, Look};
        let app = |name: &str, description: &str, pinned: bool| {
            app_tile(
                Kind::Web,
                "web",
                format!("/apps/{name}/"),
                crate::protocol::PortalApp {
                    name: name.to_owned(),
                    title: name.to_uppercase(),
                    look: Look {
                        description: description.to_owned(),
                        ..Look::default()
                    },
                    place: String::new(),
                    host: None,
                    opened: None,
                    pinned,
                    opens: None,
                },
            )
        };
        let tiles = vec![
            app("nas", "Team files", false),
            app("wiki", "Team notes", true),
            app("grafana", "Charts", false),
        ];
        let words = ["team".to_owned(), "notes".to_owned()];
        let section = arranged("Web apps", icons::APP_WINDOW, tiles, &words);
        let order: Vec<&str> = section.tiles.iter().map(|tile| tile.key.as_str()).collect();
        assert_eq!(order, ["web/wiki", "web/nas", "web/grafana"]);
        let shown: Vec<bool> = section.tiles.iter().map(|tile| tile.shown).collect();
        assert_eq!(shown, [true, false, false]);
        assert!(section.shown);
        let none = arranged(
            "Web apps",
            icons::APP_WINDOW,
            vec![app("nas", "", false)],
            &["zzz".to_owned()],
        );
        assert!(!none.shown);
        let every = arranged(
            "Web apps",
            icons::APP_WINDOW,
            vec![app("nas", "", false)],
            &[],
        );
        assert!(every.tiles[0].shown);
    }
}
