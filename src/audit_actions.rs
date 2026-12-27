//! Every action the audit log records, as `area.verb`, and the areas of the
//! panel they belong to. An alert channel can take any of them as an event
//! except alert.send, which records the channel's own messages.

/// Every action the audit log records, in byte order.
pub const ACTIONS: [&str; 233] = [
    "admin.add",
    "admin.bootstrap",
    "admin.list",
    "admin.password.reset",
    "admin.remove",
    "admin.role",
    "admin.totp.reset",
    "admin.unlock",
    "alert.channel.add",
    "alert.channel.events",
    "alert.channel.remove",
    "alert.mail",
    "alert.mail.remove",
    "alert.send",
    "alert.test",
    "alert.topics",
    "api.request",
    "api.token.add",
    "api.token.remove",
    "apps.access.end",
    "apps.view",
    "attack.account.forget",
    "attack.account.guessed",
    "attack.account.lock",
    "attack.account.unlock",
    "attack.begin",
    "attack.end",
    "attack.lockdown",
    "attack.lockdown.end",
    "attack.lockdown.extend",
    "audit.read",
    "backup.make",
    "backup.restore",
    "backup.restore.apply",
    "backup.restore.cancel",
    "backup.view",
    "certificate.ca.link",
    "certificate.ca.replace",
    "certificate.ca.retire",
    "certificate.issue",
    "certificate.portal",
    "certificate.renew",
    "certificate.revoke",
    "countries.change",
    "crowdsec.remove",
    "crowdsec.set",
    "ddns.update",
    "device.ca",
    "device.refuse",
    "device.test",
    "failover.ca.done",
    "failover.ca.replace",
    "failover.ca.retire",
    "failover.found",
    "failover.handover",
    "failover.join",
    "failover.kept",
    "failover.member.remove",
    "failover.primary",
    "failover.promote",
    "failover.replica",
    "failover.token",
    "failover.token.cancel",
    "failover.view",
    "fileshare.put",
    "fileshare.remove",
    "firewall.apply",
    "firewall.discard",
    "firewall.edit",
    "firewall.rule.end",
    "firewall.scan",
    "geoip.download",
    "geoip.key",
    "geoip.key.remove",
    "identity.directory.put",
    "identity.directory.remove",
    "identity.directory.test",
    "identity.invitation",
    "identity.link",
    "identity.password_form",
    "identity.portal_password_form",
    "identity.provider.list",
    "identity.provider.put",
    "identity.provider.remove",
    "identity.provider.test",
    "identity.unlink",
    "ids.disconnect",
    "ids.lock",
    "ids.mute",
    "ids.unmute",
    "image.ca.replace",
    "image.ca.retire",
    "location.device.forget",
    "location.refusal.clear",
    "locations.allow",
    "locations.change",
    "locations.vacation",
    "log.destination.add",
    "log.destination.change",
    "log.destination.list",
    "log.destination.remove",
    "log.destination.stop",
    "log.destination.test",
    "login.directory",
    "login.location",
    "login.passkey",
    "login.password",
    "login.provider",
    "login.refused",
    "login.totp",
    "metrics.token.add",
    "metrics.token.list",
    "metrics.token.remove",
    "notifications.archive",
    "notifications.see",
    "ocserv.restart",
    "oidc.backchannel",
    "oidc.key.rotate",
    "oidcclient.put",
    "oidcclient.remove",
    "oidcclient.secret",
    "panel.key.switch",
    "passkey.add",
    "passkey.begin",
    "passkey.remove",
    "password.change",
    "portal.confirm",
    "portal.device",
    "portal.files.delete",
    "portal.files.download",
    "portal.files.end",
    "portal.files.folder",
    "portal.files.rename",
    "portal.files.show",
    "portal.files.start",
    "portal.files.trust",
    "portal.files.upload",
    "portal.identity.link",
    "portal.identity.unlink",
    "portal.key.begin",
    "portal.key.confirm",
    "portal.login",
    "portal.login.directory",
    "portal.login.location",
    "portal.login.provider",
    "portal.logout",
    "portal.oidc.signin",
    "portal.passkey.add",
    "portal.passkey.remove",
    "portal.password",
    "portal.rdp.end",
    "portal.rdp.start",
    "portal.rdp.trust",
    "portal.session.end",
    "portal.setup",
    "portal.ssh.end",
    "portal.ssh.start",
    "portal.ssh.trust",
    "portal.vnc.end",
    "portal.vnc.start",
    "portal.vnc.trust",
    "portal.web.open",
    "rdpdesktop.put",
    "rdpdesktop.remove",
    "scim.directory.add",
    "scim.directory.list",
    "scim.directory.remove",
    "scim.directory.set",
    "scim.directory.token",
    "scim.pull.add",
    "scim.pull.now",
    "scim.user.adopt",
    "scim.user.allow",
    "server.key.prepare",
    "server.key.switch",
    "servers.add",
    "servers.block",
    "servers.change",
    "servers.check",
    "servers.firewall",
    "servers.group.add",
    "servers.group.change",
    "servers.group.remove",
    "servers.remove",
    "servers.session.end",
    "servers.user",
    "session.end_others",
    "settings.change",
    "settings.read",
    "sshhost.put",
    "sshhost.remove",
    "totp.begin",
    "totp.confirm",
    "vncdesktop.put",
    "vncdesktop.remove",
    "vpn.block",
    "vpn.block.keep",
    "vpn.group.device",
    "vpn.group.limit",
    "vpn.group.settings",
    "vpn.group.settings.remove",
    "vpn.session.end",
    "vpn.site.egress",
    "vpn.tunnel.add",
    "vpn.tunnel.change",
    "vpn.tunnel.key",
    "vpn.tunnel.off",
    "vpn.tunnel.on",
    "vpn.tunnel.remove",
    "vpn.unban",
    "vpn.unblock",
    "vpn.user.add",
    "vpn.user.email",
    "vpn.user.groups",
    "vpn.user.identity.unlink",
    "vpn.user.invitation",
    "vpn.user.kit_email",
    "vpn.user.limit",
    "vpn.user.lock",
    "vpn.user.otp",
    "vpn.user.passkey.remove",
    "vpn.user.password",
    "vpn.user.quota",
    "vpn.user.quota.reset",
    "vpn.user.remove",
    "vpn.user.routes",
    "vpn.user.settings",
    "vpn.user.settings.remove",
    "vpn.user.setup_link",
    "vpn.user.unlock",
    "webapp.image",
    "webapp.put",
    "webapp.remove",
];

/// The action that records each message an alert channel sent or dropped.
/// No channel takes it as an event, since each message would then cause
/// the next.
pub const ALERT_SEND: &str = "alert.send";

/// The VPN users added and removed: two of the events a new channel's
/// dialog ticks for an owner.
pub const USER_ADDED: &str = "vpn.user.add";
pub const USER_REMOVED: &str = "vpn.user.remove";

/// The areas the Alerts page groups actions under, in its order: each area
/// in words, and the parts before an action's first dot that belong to it.
pub const AREAS: [(&str, &[&str]); 25] = [
    ("VPN users, groups and sessions", &["vpn"]),
    ("Panel sign-ins", &["login"]),
    (
        "Admin accounts",
        &["admin", "password", "totp", "passkey", "session"],
    ),
    ("User portal", &["portal"]),
    ("Identity providers and directories", &["identity"]),
    ("User and group sync", &["scim"]),
    ("OpenID provider", &["oidc", "oidcclient"]),
    (
        "Apps",
        &[
            "apps",
            "webapp",
            "rdpdesktop",
            "sshhost",
            "vncdesktop",
            "fileshare",
        ],
    ),
    ("Firewall", &["firewall", "countries", "crowdsec"]),
    ("Attack protection", &["attack"]),
    ("Location checks", &["location", "locations", "geoip"]),
    ("Device check", &["device"]),
    ("Intrusion detection", &["ids"]),
    (
        "Certificates and keys",
        &["certificate", "image", "panel", "server"],
    ),
    ("Settings", &["settings", "ocserv"]),
    ("Dynamic DNS", &["ddns"]),
    ("Alerts", &["alert"]),
    ("Log streaming", &["log"]),
    ("Metrics", &["metrics"]),
    ("REST API", &["api"]),
    ("Notifications", &["notifications"]),
    ("Audit log", &["audit"]),
    ("Backups", &["backup"]),
    ("Failover", &["failover"]),
    ("Other servers", &["servers"]),
];

/// Whether a channel can take `action` as an event: the audit log records
/// it, and it is not alert.send.
pub fn takeable(action: &str) -> bool {
    action != ALERT_SEND && ACTIONS.binary_search(&action).is_ok()
}

/// The part of `action` before its first dot.
fn first_part(action: &str) -> &str {
    match action.split_once('.') {
        Some((part, _rest)) => part,
        None => action,
    }
}

/// Each area in words with the actions in it that a channel can take, in
/// the Alerts page's order.
pub fn by_area() -> Vec<(&'static str, Vec<&'static str>)> {
    AREAS
        .iter()
        .map(|(words, parts)| {
            let actions = ACTIONS
                .iter()
                .copied()
                .filter(|action| takeable(action) && parts.contains(&first_part(action)))
                .collect();
            (*words, actions)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;

    /// The string literals in `code` made of two or more parts of lower-case
    /// letters and underscores joined by dots, as an action is.
    fn dotted_literals(code: &str) -> Vec<&str> {
        let mut found = Vec::new();
        let mut rest = code;
        while let Some(start) = rest.find('"') {
            let after = &rest[start + 1..];
            let Some(length) = after.find(|character: char| {
                !(character.is_ascii_lowercase() || character == '_' || character == '.')
            }) else {
                break;
            };
            if !after[length..].starts_with('"') {
                rest = &after[length..];
                continue;
            }
            let literal = &after[..length];
            let parts: Vec<&str> = literal.split('.').collect();
            if parts.len() > 1 && parts.iter().all(|part| !part.is_empty()) {
                found.push(literal);
            }
            rest = &after[length + 1..];
        }
        found
    }

    /// Whether `literal` names a file, a host, a SCIM attribute or a Matrix
    /// message type, which the source also spells with dots, rather than an
    /// action.
    fn not_an_action(literal: &str) -> bool {
        const FILES: [&str; 18] = [
            "html", "json", "jsonl", "css", "js", "svg", "pem", "crt", "tmpl", "sock", "conf",
            "log", "oath", "pid", "env", "age", "gz", "vici",
        ];
        const HOSTS: [&str; 7] = ["app", "com", "eu", "example", "invalid", "net", "org"];
        const OTHERS: [&str; 18] = [
            "classification.config",
            "conf.next",
            "conf.previous",
            "emails.primary",
            "emails.type",
            "emails.value",
            "m.notice",
            "members.value",
            "name.familyname",
            "name.givenname",
            "ocserv.service",
            "ocserv.service.d",
            "reference.config",
            "suricata.ended",
            "suricata.problem",
            "suricata.started",
            "suricata.yaml",
            "threshold.config",
        ];
        let last = match literal.rsplit_once('.') {
            Some((_start, last)) => last,
            None => literal,
        };
        FILES.contains(&last) || HOSTS.contains(&last) || OTHERS.contains(&literal)
    }

    /// The actions the Rust files under `dir` record outside their test
    /// modules, this file left out since it lists them all.
    fn scan(dir: &Path, found: &mut BTreeSet<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, found);
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs")
                || path
                    .file_name()
                    .is_some_and(|name| name == "audit_actions.rs")
            {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            let code = match text.find("\nmod tests {") {
                Some(end) => &text[..end],
                None => text.as_str(),
            };
            for literal in dotted_literals(code) {
                if !not_an_action(literal) {
                    found.insert(literal.to_owned());
                }
            }
        }
    }

    #[test]
    fn the_list_is_every_action_the_source_records() {
        let mut found = BTreeSet::new();
        scan(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut found,
        );
        let listed: BTreeSet<String> = ACTIONS.iter().map(|action| (*action).to_owned()).collect();
        let missing: Vec<&String> = found.difference(&listed).collect();
        let stale: Vec<&String> = listed.difference(&found).collect();
        assert!(
            missing.is_empty() && stale.is_empty(),
            "not in ACTIONS: {missing:?}; in ACTIONS but recorded nowhere: {stale:?}"
        );
    }

    #[test]
    fn actions_are_in_byte_order_once_each() {
        assert!(ACTIONS.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(takeable(USER_ADDED) && takeable(USER_REMOVED));
        assert!(!takeable(ALERT_SEND));
        assert!(!takeable("vpn.user.nothing"));
    }

    #[test]
    fn every_action_has_one_area_and_every_area_an_action() {
        for action in ACTIONS {
            let areas = AREAS
                .iter()
                .filter(|(_words, parts)| parts.contains(&first_part(action)))
                .count();
            assert_eq!(areas, 1, "{action} is in {areas} areas");
        }
        for (words, parts) in AREAS {
            for part in parts {
                assert!(
                    ACTIONS.iter().any(|action| first_part(action) == *part),
                    "{words} lists {part}, which no action starts with"
                );
            }
        }
        let grouped: usize = by_area()
            .iter()
            .map(|(_words, actions)| actions.len())
            .sum();
        assert_eq!(grouped, ACTIONS.len() - 1);
    }

    #[test]
    fn literals_are_found_as_an_action_is_written() {
        let code = r#"record("vpn.user.add", "a b.c", "x.Y", "\"quoted.no\"", "ca.pem", "end.")"#;
        assert_eq!(dotted_literals(code), ["vpn.user.add", "ca.pem"]);
        assert!(not_an_action("ca.pem") && not_an_action("hooks.slack.com"));
        assert!(!not_an_action("vpn.user.add"));
    }
}
