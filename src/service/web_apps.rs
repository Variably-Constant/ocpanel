//! The panel's Apps page's list and changes, and what the user portal's proxy
//! requests from the helper before it opens a web app for a VPN user. The
//! helper does no network I/O for web apps: the web process resolves an app's
//! host and reads its certificate, and the helper determines the outcome from
//! those.

use std::net::IpAddr;
use std::sync::Arc;

use super::app_checks::listed;
use super::*;
use crate::app_hosts::{self, Audience, Names, Refused};
use crate::appchecks::{self, Checks};
use crate::applook::Look;
use crate::catalog::Entry as _;
use crate::config::Host;
use crate::domain_watch::View;
use crate::policy_firewall::ServerTime;
use crate::protocol::{
    AppPass, AppPlace, OidcClientView, OidcKeyView, OidcProviderView, OpenApp, PortalApp,
    RdpDesktopView, SshHostView, Visit, VncDesktopView, WebAppForm, WebAppView,
};
use crate::webapps::{self, Reach, Target, WebApp};

/// What the audit log calls the first opening of a web app in a portal
/// session.
const OPEN: &str = "portal.web.open";

impl Service {
    /// The panel's Apps page: every app, SSH host, VNC desktop, RDP desktop
    /// and file share, with the VPN users and groups an entry can name, and
    /// the view the session's admin chose.
    pub(super) fn web_apps_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        let Some(session) = self.full_session(token, now) else {
            return Ok(Response::Denied);
        };
        let users = self.users.list()?;
        let (_, directories, _) = self.server_settings()?;
        let groups = group_names(&users, &directories)?;
        let names = self.app_names()?;
        let apps = self
            .web_apps
            .all()
            .iter()
            .map(|(name, app)| WebAppView {
                name: name.clone(),
                title: app.title.clone(),
                target: app.target.to_string(),
                host: app.host.clone(),
                opens_at: names.host_of(name),
                host_problem: names.problem(name),
                pin: app.pin.clone(),
                users: app.users.clone(),
                groups: app.groups.clone(),
                look: app.look.clone(),
                checks: app.checks.clone(),
            })
            .collect();
        let ssh_hosts = self
            .ssh_hosts
            .all()
            .iter()
            .map(|(name, host)| SshHostView {
                name: name.clone(),
                title: host.title.clone(),
                host: host.host_text(),
                port: host.port,
                place: host.place(),
                users: host.users.clone(),
                groups: host.groups.clone(),
                look: host.look.clone(),
                checks: host.checks.clone(),
            })
            .collect();
        let vnc_desktops = self
            .vnc_desktops
            .all()
            .iter()
            .map(|(name, desktop)| VncDesktopView {
                name: name.clone(),
                title: desktop.title.clone(),
                host: desktop.host_text(),
                port: desktop.port,
                place: desktop.place(),
                users: desktop.users.clone(),
                groups: desktop.groups.clone(),
                look: desktop.look.clone(),
                checks: desktop.checks.clone(),
            })
            .collect();
        let rdp_desktops = self
            .rdp_desktops
            .all()
            .iter()
            .map(|(name, desktop)| RdpDesktopView {
                name: name.clone(),
                title: desktop.title.clone(),
                host: desktop.host_text(),
                port: desktop.port,
                place: desktop.place(),
                users: desktop.users.clone(),
                groups: desktop.groups.clone(),
                look: desktop.look.clone(),
                program: desktop.program.clone(),
                checks: desktop.checks.clone(),
            })
            .collect();
        let sso_apps = self
            .oidc_clients
            .all()
            .iter()
            .map(|(name, client)| OidcClientView {
                name: name.clone(),
                title: client.title.clone(),
                redirect_uris: client.redirect_uris.clone(),
                post_logout_redirect_uris: client.post_logout_redirect_uris.clone(),
                backchannel_logout_uri: client.backchannel_logout_uri.clone(),
                users: client.users.clone(),
                groups: client.groups.clone(),
                checks: client.checks.clone(),
            })
            .collect();
        let rotation_days = self.setting(crate::oidckeys::rotation_days)?;
        let key = match (
            self.oidc_keys.current_id(),
            self.oidc_keys.current_created(),
        ) {
            (Some(id), Some(created)) => Some(OidcKeyView {
                id: id.to_owned(),
                created,
                replaced: created.saturating_add(rotation_days.saturating_mul(86_400)),
            }),
            (Some(_), None) | (None, _) => None,
        };
        Ok(Response::WebApps {
            apps,
            ssh_hosts,
            vnc_desktops,
            rdp_desktops,
            file_shares: self.file_share_views(),
            sso_apps,
            sso: OidcProviderView {
                issuer: self.onboarding.portal.clone(),
                key,
            },
            users: users.into_iter().map(|user| user.name).collect(),
            groups,
            portal: self.onboarding.portal.is_some(),
            view: self.admin_views.of(&session.admin),
            today: self.server_time(now)?.today,
            apps_domain: self.setting(app_hosts::domain)?,
            uncertified: self.uncertified_app_names()?,
            certificate_problem: self
                .apps_certified
                .as_ref()
                .and_then(|certified| certified.problem.clone()),
            device_missing: self.device_missing()?,
        })
    }

    /// Keeps the view the session's admin chose for the panel's Apps page.
    /// A view is the admin's own and kept on this server alone, so a replica
    /// keeps one too.
    pub(super) fn set_apps_view(
        &mut self,
        token: &str,
        csrf: &str,
        view: &str,
        now: u64,
    ) -> Result<Response, String> {
        let session = match self.checked_session(token, csrf, "apps.view", now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !matches!(session.scope, Scope::Full) {
            return Ok(Response::Denied);
        }
        let view = match crate::applook::View::parse(view) {
            Ok(view) => view,
            Err(message) => return Ok(Response::Invalid { message }),
        };
        self.admin_views.choose(&session.admin, view)?;
        Ok(Response::Done)
    }

    /// Adds the web app `name` from `form`, or puts it in place of the one
    /// called `was`. Needs an owner or operator.
    pub(super) fn put_web_app(
        &mut self,
        token: &str,
        csrf: &str,
        was: Option<&str>,
        name: &str,
        form: &WebAppForm,
        now: u64,
    ) -> Result<Response, String> {
        let action = "webapp.put";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        let from = session.from.to_string();
        let checked = app_from(form).and_then(|mut app| {
            app.look = self.look_from(&form.look)?;
            app.check_all()?;
            webapps::check_name(name)?;
            let taken = self.web_apps.get(name).is_some();
            match was {
                Some(old) if self.web_apps.get(old).is_none() => {
                    Err(format!("there is no web app named {old} to change"))
                }
                Some(old) if old != name && taken => {
                    Err(format!("a web app named {name} exists already"))
                }
                None if taken => Err(format!("a web app named {name} exists already")),
                Some(_) | None => {
                    self.check_app_host(was, name, &app)?;
                    self.check_device_set_up(&self.web_apps, was, &app.checks)?;
                    Ok(app)
                }
            }
        });
        let app = match checked {
            Ok(app) => app,
            Err(message) => {
                self.audit.record(
                    now,
                    &session.admin,
                    &from,
                    action,
                    Outcome::Denied,
                    &message,
                )?;
                return Ok(Response::Invalid { message });
            }
        };
        let words = describe(&app);
        let detail = match was {
            Some(old) if old != name => {
                self.web_apps.remove(old)?;
                self.profiles.forget_app(&format!("web/{old}"))?;
                self.web_apps.put(name, app)?;
                format!("renamed the web app {old} to {name}: {words}")
            }
            Some(_) => {
                self.web_apps.put(name, app)?;
                format!("changed the web app {name}: {words}")
            }
            None => {
                self.web_apps.put(name, app)?;
                format!("added the web app {name}: {words}")
            }
        };
        self.sweep_app_images(now);
        self.wake_launch();
        self.audit.record(
            now,
            &session.admin,
            &from,
            action,
            Outcome::Allowed,
            &detail,
        )?;
        Ok(Response::Done)
    }

    /// Takes the web app `name` out. Needs an owner or operator.
    pub(super) fn remove_web_app(
        &mut self,
        token: &str,
        csrf: &str,
        name: &str,
        now: u64,
    ) -> Result<Response, String> {
        let action = "webapp.remove";
        let session = match self.operating_session(token, csrf, action, now)? {
            Ok(session) => session,
            Err(refusal) => return Ok(refusal),
        };
        if !self.web_apps.remove(name)? {
            return Ok(Response::Invalid {
                message: format!("there is no web app named {name}"),
            });
        }
        self.profiles.forget_app(&format!("web/{name}"))?;
        self.sweep_app_images(now);
        self.wake_launch();
        self.audit.record(
            now,
            &session.admin,
            &session.from.to_string(),
            action,
            Outcome::Allowed,
            &format!("removed the web app {name}"),
        )?;
        Ok(Response::Done)
    }

    /// The VPN user `user`'s groups, as the firewall policy and the web apps
    /// read them: the password file's, else those their sessions signed in
    /// to, for a user it does not list.
    pub(super) fn user_groups(&mut self, user: &str) -> Result<Vec<String>, String> {
        let users = self.users.list()?;
        if users.iter().any(|listed| listed.name == user) {
            return Ok(groups_of(user, &users, &[]));
        }
        let sessions = self.control.sessions()?;
        Ok(groups_of(user, &users, &sessions))
    }

    /// The host names the web apps open at, with the settings in force.
    pub(super) fn app_names(&self) -> Result<Names<'_>, String> {
        let domain = self.setting(app_hosts::domain)?;
        Ok(Names::new(self.web_apps.all(), domain, &self.own_hosts))
    }

    /// The names the web apps' host names need certificates for beside the
    /// certificates for the names in `covered`.
    pub(crate) fn app_names_to_certify(
        &self,
        covered: &[String],
    ) -> Result<BTreeSet<String>, String> {
        let mut names = self.app_names()?.certificate_names();
        names.retain(|name| !covered.iter().any(|have| crate::tls::covers(have, name)));
        Ok(names)
    }

    /// Keeps what the web apps' port has certificates for, for the Apps page.
    pub(crate) fn set_apps_certified(&mut self, certified: Certified) {
        self.apps_certified = Some(certified);
    }

    /// The names web apps open at that browsers warn about, since no
    /// certificate covers them. A name the image's CA can issue one for gets
    /// it within a moment.
    fn uncertified_app_names(&self) -> Result<Vec<String>, String> {
        let Some(certified) = &self.apps_certified else {
            return Ok(Vec::new());
        };
        let issues =
            certified.problem.is_none() && self.image_ca().is_some_and(|files| files.ours());
        if certified.behind_proxy || issues {
            return Ok(Vec::new());
        }
        let names = self.app_names_to_certify(&certified.names)?;
        Ok(names.into_iter().collect())
    }

    /// Whether `app` can have the host name it should have once it is the
    /// web app `name`, in place of the one called `was`.
    fn check_app_host(&self, was: Option<&str>, name: &str, app: &WebApp) -> Result<(), String> {
        let mut after = self.web_apps.all().clone();
        if let Some(old) = was {
            after.remove(old);
        }
        after.insert(name.to_owned(), app.clone());
        let domain = self.setting(app_hosts::domain)?;
        Names::new(&after, domain, &self.own_hosts).check(name)
    }

    /// The web apps `user`, in `groups`, may open at `time`, for the
    /// portal's home page.
    pub(super) fn portal_apps(
        &self,
        user: &str,
        groups: &[String],
        time: &ServerTime,
    ) -> Result<Vec<PortalApp>, String> {
        let names = self.app_names()?;
        Ok(self
            .web_apps
            .for_user(user, groups, &time.today)
            .map(|(name, app)| PortalApp {
                host: names.host_of(name),
                ..listed(name, app, app.target.to_string(), time)
            })
            .collect())
    }

    /// The app that a request at `place` is for, by a name that may be no
    /// app's, and the host name it opens at, if any; none for a host name
    /// that leads to no app.
    fn app_meant(&self, place: &AppPlace) -> Result<Option<(String, Option<String>)>, String> {
        let names = self.app_names()?;
        let name = match place {
            AppPlace::Path { name } => Some(name.clone()),
            AppPlace::Host { host } => names.meant_by(host),
        };
        Ok(name.map(|name| {
            let opens_at = names.host_of(&name);
            (name, opens_at)
        }))
    }

    /// The portal session that `pass`, sent with a request at `place` for
    /// the app `name`, refers to, which may have ended; none when no pass
    /// for that place came. The error is why a token is no proof there.
    fn session_passed(
        &self,
        place: &AppPlace,
        name: &str,
        pass: Option<&AppPass>,
    ) -> Result<Option<SessionDigest>, Refused> {
        let (token, audience) = match (place, pass) {
            (_, None) | (AppPlace::Host { .. }, Some(AppPass::Portal(_))) => return Ok(None),
            (AppPlace::Path { .. }, Some(AppPass::Portal(token))) => {
                return Ok(Some(crate::secret::digest(token)));
            }
            (AppPlace::Path { .. }, Some(AppPass::Place(token))) => (token, Audience::Paths),
            (AppPlace::Host { .. }, Some(AppPass::Place(token))) => (token, Audience::App(name)),
        };
        self.app_sign_ins.session_of(token, audience).map(Some)
    }

    /// Where the portal's proxy connects for the web app at `place`, when
    /// the user of the portal session that `pass` refers to may open it: the
    /// first of the app's addresses the firewall policy lets the user connect
    /// to. An app whose host is a name needs `addresses`, which the web
    /// process resolves; without them the reply names the host.
    pub(super) fn portal_app(
        &mut self,
        place: &AppPlace,
        pass: Option<&AppPass>,
        addresses: &[IpAddr],
        visit: Visit,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let Some((name, opens_at)) = self.app_meant(place)? else {
            return Ok(PortalResponse::NoApp);
        };
        let session = match self.session_passed(place, &name, pass) {
            Ok(Some(session)) => session,
            Ok(None)
            | Err(
                Refused::NotBase64(_)
                | Refused::WrongLength(_)
                | Refused::Forged
                | Refused::Expired,
            ) => return Ok(PortalResponse::AppSignIn { name }),
        };
        let opened =
            match self.opened_in(&session, &name, |service| &service.web_apps, visit, now)? {
                Ok(opened) => opened,
                Err(PortalResponse::Expired) => return Ok(PortalResponse::AppSignIn { name }),
                Err(PortalResponse::Confirm) if matches!(pass, Some(AppPass::Place(_))) => {
                    return Ok(PortalResponse::AppSignIn { name });
                }
                Err(refusal) => return Ok(refusal),
            };
        let requested_at = match place {
            AppPlace::Path { .. } => None,
            AppPlace::Host { host } => Some(host),
        };
        if opens_at.as_ref() != requested_at {
            return Ok(PortalResponse::AppMoved {
                name,
                host: opens_at,
                base: opened.entry.target.base.clone(),
            });
        }
        let target = &opened.entry.target;
        let addresses = match target.address() {
            Some(address) => vec![address],
            None if addresses.is_empty() => {
                return Ok(PortalResponse::AppHost {
                    host: target.host.authority(),
                    port: target.port,
                });
            }
            None => addresses.to_vec(),
        };
        let at = (&target.host, target.port);
        let address = match self.allowed_address(&opened, at, &addresses, now)? {
            Ok(address) => address,
            Err(reason) => return Ok(PortalResponse::Unreachable { reason }),
        };
        self.note_opening(&opened.user, "web", &name, now);
        if let Some(from) = self.portal_sessions.first_opening(&session, &name) {
            let target = &opened.entry.target;
            self.audit.record(
                now,
                &opened.user,
                &from.to_string(),
                OPEN,
                Outcome::Allowed,
                &format!("opened the web app {name} ({target}) at {address}"),
            )?;
        }
        Ok(PortalResponse::App {
            app: Box::new(open_app(&opened.entry, address)),
        })
    }

    /// Where the web app `name` opens for the user of the portal session
    /// `token`, when they may open it, and a code that takes the session
    /// there.
    pub(super) fn portal_app_code(
        &mut self,
        token: &str,
        name: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let session = crate::secret::digest(token);
        let opened = match self.opened_in(
            &session,
            name,
            |service| &service.web_apps,
            Visit::Opening,
            now,
        )? {
            Ok(opened) => opened,
            Err(refusal) => return Ok(refusal),
        };
        let host = self.app_names()?.host_of(name);
        let audience = match host {
            Some(_) => Audience::App(name),
            None => Audience::Paths,
        };
        Ok(PortalResponse::AppCode {
            code: self.app_sign_ins.code(&session, audience, now),
            host,
            base: opened.entry.target.base,
        })
    }

    /// The token that a browser gets for `code` at `host`, or at the address
    /// the apps without a host name share. Refused when the code was not made
    /// for that place, or a minute has passed.
    pub(super) fn portal_app_enter(
        &self,
        host: Option<&str>,
        code: &str,
        now: u64,
    ) -> Result<PortalResponse, String> {
        let names = self.app_names()?;
        let audience = match host.map(|host| names.app_at(host)) {
            Some(Some(name)) => Audience::App(name),
            Some(None) => return Ok(PortalResponse::NoApp),
            None => Audience::Paths,
        };
        Ok(match self.app_sign_ins.redeem(code, audience, now) {
            Ok(session) => PortalResponse::AppToken {
                token: self.app_sign_ins.token(&session, audience),
            },
            Err(
                Refused::NotBase64(_)
                | Refused::WrongLength(_)
                | Refused::Forged
                | Refused::Expired,
            ) => PortalResponse::Denied,
        })
    }
}

/// The app a form describes, checked.
fn app_from(form: &WebAppForm) -> Result<WebApp, String> {
    let pin = match form.pin.trim() {
        "" => None,
        pin => Some(pin.to_ascii_lowercase()),
    };
    let access = Access::from_form(&form.users, &form.groups, &form.checks)?;
    let app = WebApp {
        title: form.title.trim().to_owned(),
        target: Target::parse(&form.target)?,
        host: app_hosts::parse(&form.host)?,
        pin,
        users: access.users,
        groups: access.groups,
        look: Look::default(),
        checks: access.checks,
    };
    app.check()?;
    Ok(app)
}

/// Who a form lets open an app, and the app's extra checks.
pub(super) struct Access {
    pub(super) users: Vec<String>,
    pub(super) groups: Vec<String>,
    pub(super) checks: Checks,
}

impl Access {
    /// Reads the users and groups typed as comma-separated lists, and keeps
    /// from `checks` the last days of those alone.
    pub(super) fn from_form(users: &str, groups: &str, checks: &Checks) -> Result<Access, String> {
        let users = names(users, "user name")?;
        let groups = names(groups, "group name")?;
        let mut checks = checks.clone();
        checks.keep_only(&users, &groups);
        Ok(Access {
            users,
            groups,
            checks,
        })
    }
}

/// Names typed as a comma-separated list, each once, checked as `what`.
pub(super) fn names(text: &str, what: &str) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    for name in text
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        vpnusers::check_name(name, what)?;
        if !names.iter().any(|known| known == name) {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// An app in words, for the audit log.
fn describe(app: &WebApp) -> String {
    let access = appchecks::access_words(&app.users, &app.groups, &app.checks);
    let mut words = format!("{}, {}", app.title, app.target);
    if let Some(host) = &app.host {
        words.push_str(&format!(", opened at {host}"));
    }
    words.push_str(&access);
    if app.pin.is_some() {
        words.push_str(", trusted by its pinned certificate");
    }
    words
}

/// Where the proxy connects for `app` at `address`.
fn open_app(app: &WebApp, address: IpAddr) -> OpenApp {
    OpenApp {
        title: app.title.clone(),
        scheme: app.target.scheme.word().to_owned(),
        host: app.target.host.authority(),
        address,
        port: app.target.port,
        base: app.target.base.clone(),
        pin: app.pin.clone(),
    }
}

/// What the firewall policy is judged with besides its rules: the server's
/// time, for their last days and schedules, the VPN's pools, this server's
/// own addresses and those of the domain names in the rules.
pub(super) struct Judging {
    pub(super) time: ServerTime,
    pub(super) pools: Vec<crate::net::Network>,
    pub(super) own: Vec<IpAddr>,
    pub(super) names: Arc<View>,
    /// The Unix second it is judged at.
    pub(super) now: u64,
}

impl Judging {
    /// A connection the proxy would open for `user`, in `groups`, to `host`
    /// at `address` and `port`, as the firewall policy judges it now.
    pub(super) fn reach<'a>(
        &'a self,
        user: &'a str,
        groups: &'a [String],
        host: &'a Host,
        (address, port): (IpAddr, u16),
    ) -> Reach<'a> {
        Reach {
            user,
            groups,
            host,
            address,
            port,
            names: &self.names.table,
            now: self.now,
            today: &self.time.today,
            moment: self.time.moment,
            pools: &self.pools,
            own: &self.own,
        }
    }
}

impl Service {
    /// What the firewall policy is judged with at Unix seconds `now`.
    pub(super) fn judging(&self, now: u64) -> Result<Judging, String> {
        Ok(Judging {
            time: self.server_time(now)?,
            pools: crate::exposure::host_pools(&self.ocserv_config)?,
            own: webapps::own_addresses()?,
            names: self.domain_names.view(),
            now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_form_keeps_the_last_days_of_the_names_it_lists() {
        let day = |name: &str| (name.to_owned(), "2027-01-31".to_owned());
        let checks = Checks {
            user_last_days: [day("sam"), day("alex")].into(),
            group_last_days: [day("staff"), day("guests")].into(),
            ..Checks::default()
        };
        let access = Access::from_form("sam, kim", "guests", &checks).unwrap();
        assert_eq!(access.checks.user_last_days, [day("sam")].into());
        assert_eq!(access.checks.group_last_days, [day("guests")].into());
        assert!(Access::from_form("-x", "", &checks).is_err());
    }

    #[test]
    fn a_form_becomes_a_checked_app() {
        let form = WebAppForm {
            title: " Team wiki ".to_owned(),
            target: "https://wiki.lan/docs".to_owned(),
            host: String::new(),
            users: "alex, sam, alex".to_owned(),
            groups: "staff,".to_owned(),
            pin: String::new(),
            look: Default::default(),
            checks: Default::default(),
        };
        let app = app_from(&form).unwrap();
        assert_eq!(app.title, "Team wiki");
        assert_eq!(app.target.to_string(), "https://wiki.lan/docs/");
        assert_eq!(app.users, ["alex", "sam"]);
        assert_eq!(app.groups, ["staff"]);
        assert_eq!(app.pin, None);
        assert_eq!(
            describe(&app),
            "Team wiki, https://wiki.lan/docs/, for the users alex, sam, for the groups staff"
        );
        let pinned = WebAppForm {
            pin: "AB".repeat(32),
            ..form.clone()
        };
        assert_eq!(app_from(&pinned).unwrap().pin, Some("ab".repeat(32)));
        let named = WebAppForm {
            host: " Docs.Example.com ".to_owned(),
            ..form.clone()
        };
        let named = app_from(&named).unwrap();
        assert_eq!(named.host.as_deref(), Some("docs.example.com"));
        assert!(
            describe(&named).starts_with(
                "Team wiki, https://wiki.lan/docs/, opened at docs.example.com, for the users"
            ),
            "{}",
            describe(&named)
        );
        let address = WebAppForm {
            host: "https://docs.example.com/".to_owned(),
            ..form.clone()
        };
        assert!(app_from(&address).unwrap_err().contains("not a host name"));
        let bad_user = WebAppForm {
            users: "-x".to_owned(),
            ..form.clone()
        };
        assert!(app_from(&bad_user).is_err());
        let no_title = WebAppForm {
            title: " ".to_owned(),
            ..form
        };
        assert!(app_from(&no_title).is_err());
    }
}
