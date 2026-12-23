//! The panel's Apps page's list and changes, and what the user portal's proxy
//! requests from the helper before it opens a web app for a VPN user. The
//! helper does no network I/O for web apps: the web process resolves an app's
//! host and reads its certificate, and the helper determines the outcome from
//! those.

use std::net::IpAddr;

use super::*;
use crate::applook::Look;
use crate::policy::Day;
use crate::protocol::{
    OidcClientView, OidcKeyView, OidcProviderView, OpenApp, PortalApp, RdpDesktopView, SshHostView,
    VncDesktopView, WebAppForm, WebAppView,
};
use crate::webapps::{self, Reach, Target, WebApp};

impl Service {
    /// The panel's Apps page: every app, SSH host, VNC desktop and RDP
    /// desktop, with the VPN users and groups an entry can name, and the view
    /// the session's admin chose.
    pub(super) fn web_apps_view(&mut self, token: &str, now: u64) -> Result<Response, String> {
        let Some(session) = self.full_session(token, now) else {
            return Ok(Response::Denied);
        };
        let users = self.users.list()?;
        let (_, directories, _) = self.server_settings()?;
        let groups = group_names(&users, &directories)?;
        let apps = self
            .web_apps
            .all()
            .iter()
            .map(|(name, app)| WebAppView {
                name: name.clone(),
                title: app.title.clone(),
                target: app.target.to_string(),
                pin: app.pin.clone(),
                users: app.users.clone(),
                groups: app.groups.clone(),
                look: app.look.clone(),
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
            sso_apps,
            sso: OidcProviderView {
                issuer: self.onboarding.portal.clone(),
                key,
            },
            users: users.into_iter().map(|user| user.name).collect(),
            groups,
            portal: self.onboarding.portal.is_some(),
            view: self.admin_views.of(&session.admin),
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
                Some(_) | None => Ok(app),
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

    /// The web apps `user`, in `groups`, may open, for the portal's home
    /// page.
    pub(super) fn portal_apps(&self, user: &str, groups: &[String]) -> Vec<PortalApp> {
        self.web_apps
            .for_user(user, groups)
            .map(|(name, app)| PortalApp {
                name: name.to_owned(),
                title: app.title.clone(),
                look: app.look.clone(),
                place: app.target.to_string(),
                opened: None,
                pinned: false,
            })
            .collect()
    }

    /// Where the portal's proxy connects for the web app `name`, when the
    /// portal session's user may open it: the first of the app's addresses
    /// the firewall policy lets the user reach. An app whose host is a name
    /// needs `addresses`, which the web process resolves; without them the
    /// reply names the host.
    pub(super) fn portal_app(
        &mut self,
        token: &str,
        name: &str,
        addresses: &[IpAddr],
        now: u64,
    ) -> Result<PortalResponse, String> {
        let session = match self.portal_sessions.touch(token, now) {
            Some(session) if matches!(session.scope, PortalScope::Full) => session,
            Some(_) | None => return Ok(PortalResponse::Denied),
        };
        let groups = self.user_groups(&session.user)?;
        let app = match self.web_apps.get(name) {
            Some(app) if app.opens_for(&session.user, &groups) => app.clone(),
            Some(_) | None => return Ok(PortalResponse::Denied),
        };
        let addresses = match app.target.address() {
            Some(address) => vec![address],
            None if addresses.is_empty() => {
                return Ok(PortalResponse::AppHost {
                    host: app.target.host.authority(),
                    port: app.target.port,
                });
            }
            None => addresses.to_vec(),
        };
        let judging = self.judging(now)?;
        let mut first_refusal = None;
        let mut granted = None;
        for address in addresses {
            let reach = judging.reach(&session.user, &groups, address, app.target.port);
            match webapps::reach(self.firewall_policy.applied(), &reach) {
                Ok(()) => {
                    granted = Some(address);
                    break;
                }
                Err(refusal) => {
                    if first_refusal.is_none() {
                        first_refusal = Some(refusal);
                    }
                }
            }
        }
        if let Some(address) = granted {
            self.note_opening(&session.user, "web", name, now);
            return Ok(PortalResponse::App {
                app: Box::new(open_app(&app, address)),
            });
        }
        Ok(PortalResponse::Unreachable {
            reason: match first_refusal {
                Some(refusal) => refusal.for_user().to_owned(),
                None => "its host resolves to no address".to_owned(),
            },
        })
    }
}

/// The app a form describes, checked.
fn app_from(form: &WebAppForm) -> Result<WebApp, String> {
    let pin = match form.pin.trim() {
        "" => None,
        pin => Some(pin.to_ascii_lowercase()),
    };
    let app = WebApp {
        title: form.title.trim().to_owned(),
        target: Target::parse(&form.target)?,
        pin,
        users: names(&form.users, "user name")?,
        groups: names(&form.groups, "group name")?,
        look: Look::default(),
    };
    app.check()?;
    Ok(app)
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
    let mut words = format!("{}, {}", app.title, app.target);
    if !app.users.is_empty() {
        words.push_str(&format!(", for the users {}", app.users.join(", ")));
    }
    if !app.groups.is_empty() {
        words.push_str(&format!(", for the groups {}", app.groups.join(", ")));
    }
    if app.users.is_empty() && app.groups.is_empty() {
        words.push_str(", for nobody yet");
    }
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

/// What the firewall policy is judged with besides its rules: the time as
/// its schedules read it, the VPN's pools and this server's own addresses.
pub(super) struct Judging {
    pub(super) utc_day: Day,
    pub(super) utc_minute: u16,
    pub(super) utc_offset: i32,
    pub(super) pools: Vec<crate::net::Network>,
    pub(super) own: Vec<IpAddr>,
}

impl Judging {
    /// A connection the proxy would open for `user`, in `groups`, to
    /// `address` and `port`, as the firewall policy judges it now.
    pub(super) fn reach<'a>(
        &'a self,
        user: &'a str,
        groups: &'a [String],
        address: IpAddr,
        port: u16,
    ) -> Reach<'a> {
        Reach {
            user,
            groups,
            address,
            port,
            utc_day: self.utc_day,
            utc_minute: self.utc_minute,
            utc_offset: self.utc_offset,
            pools: &self.pools,
            own: &self.own,
        }
    }
}

impl Service {
    /// What the firewall policy is judged with at Unix seconds `now`.
    pub(super) fn judging(&self, now: u64) -> Result<Judging, String> {
        let (utc_day, utc_minute) = utc_day_and_minute(now);
        let utc_offset = self
            .quotas
            .place
            .zone
            .find_local_time_type(i64::try_from(now).map_err(|error| error.to_string())?)
            .map_err(|error| format!("the server's time zone: {error}"))?
            .ut_offset()
            / 60;
        Ok(Judging {
            utc_day,
            utc_minute,
            utc_offset,
            pools: crate::exposure::host_pools(&self.ocserv_config)?,
            own: webapps::own_addresses()?,
        })
    }
}

/// The day of the week and the minutes since midnight of Unix seconds `now`,
/// in UTC: 1 January 1970 was a Thursday.
fn utc_day_and_minute(now: u64) -> (Day, u16) {
    let days = now / 86_400;
    let day = Day::ALL[((days + 3) % 7) as usize];
    let minute = ((now % 86_400) / 60) as u16;
    (day, minute)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_utc_day_and_minute_are_read_from_unix_seconds() {
        assert_eq!(utc_day_and_minute(0), (Day::Thursday, 0));
        assert_eq!(utc_day_and_minute(1_796_688_842), (Day::Tuesday, 14));
        assert_eq!(
            utc_day_and_minute(4 * 86_400 + 9 * 3600),
            (Day::Monday, 540)
        );
    }

    #[test]
    fn a_form_becomes_a_checked_app() {
        let form = WebAppForm {
            title: " Team wiki ".to_owned(),
            target: "https://wiki.lan/docs".to_owned(),
            users: "alex, sam, alex".to_owned(),
            groups: "staff,".to_owned(),
            pin: String::new(),
            look: Default::default(),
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
