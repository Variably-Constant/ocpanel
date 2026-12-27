//! The search box's request: the pages, headings, settings, objects and
//! live data that match what an admin typed, of those their role may see.

use super::*;
use crate::search;

impl Service {
    /// What matches `query`, best first, of what the session's admin may
    /// see: for an owner every page, heading, setting and admin as well; for
    /// the other roles none of those only owners open. A source that cannot
    /// be read is named in the problems and the others are still searched.
    /// Needs a session with full access.
    pub(super) fn search(
        &mut self,
        token: &str,
        query: &str,
        now: u64,
    ) -> Result<Response, String> {
        let Some(session) = self.full_session(token, now) else {
            return Ok(Response::Denied);
        };
        let owner = owns(&self.store, &session.admin);
        let mut problems = Vec::new();
        let mut hits = search::page_hits(query, owner);
        if owner {
            hits.extend(search::setting_hits(query));
            let admins: Vec<(&str, Role)> = self
                .store
                .list()
                .iter()
                .map(|admin| (admin.name.as_str(), admin.role))
                .collect();
            hits.extend(search::admin_hits(&admins, query));
        }
        let shown = match self.firewall_policy.draft() {
            Some(draft) => draft,
            None => self.firewall_policy.applied(),
        };
        hits.extend(search::policy_hits(shown, query));
        let users = match self.users.list() {
            Ok(users) => users,
            Err(error) => {
                problems.push(format!("The VPN users could not be read: {error}"));
                Vec::new()
            }
        };
        let emails: BTreeMap<String, Vec<String>> = users
            .iter()
            .map(|user| (user.name.clone(), self.profiles.emails(&user.name)))
            .filter(|(_name, emails)| !emails.is_empty())
            .collect();
        hits.extend(search::user_hits(&users, &emails, query));
        match self.server_settings() {
            Ok((_config, directories, _server)) => {
                match group_names(&users, &directories) {
                    Ok(names) => {
                        let groups: BTreeMap<String, Vec<String>> = names
                            .into_iter()
                            .map(|name| {
                                let members = users
                                    .iter()
                                    .filter(|user| user.groups.contains(&name))
                                    .map(|user| user.name.clone())
                                    .collect();
                                (name, members)
                            })
                            .collect();
                        hits.extend(search::group_hits(&groups, query));
                    }
                    Err(error) => problems.push(format!("The groups could not be read: {error}")),
                }
                match directories.publishers() {
                    Ok(publishers) => hits.extend(search::site_hits(&publishers, query)),
                    Err(error) => problems.push(format!("The sites could not be read: {error}")),
                }
            }
            Err(error) => {
                problems.push(format!("The groups and sites could not be read: {error}"));
            }
        }
        hits.extend(search::tunnel_hits(self.tunnels.list(), query));
        let certificates: Vec<ClientCertificate> = self
            .client_certificates
            .newest_first()
            .map(certificate_summary)
            .collect();
        hits.extend(search::certificate_hits(&certificates, query));
        match self.control.sessions() {
            Ok(sessions) => hits.extend(search::session_hits(&sessions, query)),
            Err(error) => problems.push(format!("The sessions could not be read: {error}")),
        }
        match (self.read_neighbors)() {
            Ok(neighbors) => hits.extend(search::neighbor_hits(&neighbors, query)),
            Err(error) => {
                problems.push(format!("The neighbor table could not be read: {error}"));
            }
        }
        match self.scan_progress() {
            Ok(Some(progress)) => hits.extend(search::found_hits(&progress.found, query)),
            Ok(None) => {}
            Err(error) => {
                problems.push(format!(
                    "The last scan's results could not be read: {error}"
                ));
            }
        }
        match self.muted_signatures() {
            Ok(muted) => hits.extend(search::event_hits(self.events.kept(), &muted, query)),
            Err(error) => problems.push(format!("Live events could not be searched: {error}")),
        }
        search::rank(&mut hits);
        Ok(Response::Search { hits, problems })
    }
}
