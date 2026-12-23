//! The help a setting's ? shows on the Settings page and on a user's or
//! group's settings page: what the setting does, what an empty value means,
//! and when to change it. The facts come from ocserv 1.6.1's sample.config
//! and compiled defaults, docker-openconnect's settings.sh, config.sh and
//! firewall.sh, and the panel's own defaults.

/// One setting's help.
pub struct Help {
    /// What the setting does.
    pub what: &'static str,
    /// What an empty value means where the image's entrypoint applies it.
    pub empty: &'static str,
    /// What an empty value means on a plain host when that differs; an
    /// empty text where the host's ocserv.conf sets it instead.
    pub on_host: Option<&'static str>,
    /// When to change it; empty when there is nothing to add.
    pub when: &'static str,
}

impl Help {
    /// The words the ? shows, for a plain host when `on_host`.
    pub fn words(&self, on_host: bool) -> String {
        let empty = match (on_host, self.on_host) {
            (true, Some(text)) => text,
            _ => self.empty,
        };
        [self.what, empty, self.when]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

const fn help(
    what: &'static str,
    empty: &'static str,
    on_host: Option<&'static str>,
    when: &'static str,
) -> Help {
    Help {
        what,
        empty,
        on_host,
        when,
    }
}

/// Set by the host's ocserv.conf, or not on a plain host at all.
const HOST_SETS: Option<&str> = Some("");

/// The Settings page's settings, by variable.
#[rustfmt::skip]
const SERVER: &[(&str, Help)] = &[
    ("DNS_SERVERS", help("The DNS servers VPN clients use while connected.", "Empty: 9.9.9.9 and 1.1.1.1.", Some("Empty: none are sent, so clients keep their own."), "Change it to use resolvers that know your internal names.")),
    ("SPLIT_DNS_DOMAINS", help("Domains looked up through the VPN's DNS servers; other names use the client's own.", "Empty: none.", None, "Set it on a split tunnel where only internal names should resolve through the VPN.")),
    ("DEFAULT_DOMAIN", help("Domains clients add to a short name, so nas finds nas.example.com.", "Empty: none.", None, "Set it to your internal domain. Several, separated by spaces, work on OpenConnect clients.")),
    ("TUNNEL_ALL_DNS", help("Tells clients to send every DNS query through the VPN, even on a split tunnel. A full tunnel always does.", "Empty: on.", Some("Empty: off."), "Turn it off on a split tunnel so only the domains above use the VPN's DNS.")),
    ("PROXY_PAC_URL", help("The address of a proxy auto-config (PAC) file clients use while connected.", "Empty: no proxy.", None, "Set it when web traffic must go through a proxy.")),
    ("BANNER", help("Text clients show after connecting.", "Empty: none.", None, "Use it for notices such as acceptable use or planned maintenance.")),
    ("PRE_LOGIN_BANNER", help("Text clients show before the sign-in prompt.", "Empty: none.", None, "Use it for a warning users must see before signing in.")),
    ("MAX_CLIENTS", help("The most VPN sessions the server allows at once; more are refused.", "Empty: 128.", Some("Empty: no limit."), "Raise it when more people connect at the same time.")),
    ("MAX_SAME_CLIENTS", help("How many sessions one user may have at once, such as a laptop and a phone.", "Empty: 4.", Some("Empty: no limit."), "Lower it to stop a shared account; raise it for users with many devices.")),
    ("IDLE_TIMEOUT", help("Ends a session after this many seconds without traffic.", "Empty: never.", None, "Set it to free the addresses that forgotten sessions use.")),
    ("MOBILE_IDLE_TIMEOUT", help("The idle limit for phones and tablets, which clients identify by their platform.", "Empty: the same as Disconnect after idle.", None, "Set it when phones should keep a quiet session longer, since they pause traffic to save battery.")),
    ("SESSION_TIMEOUT", help("Ends a session after this many seconds connected, however busy, and makes the user sign in again.", "Empty: no limit.", None, "Set it to require a fresh sign-in every so often, such as daily.")),
    ("AUTH_TIMEOUT", help("How long a client may take to finish signing in before the connection is dropped.", "Empty: 240 seconds.", None, "Raise it if users need longer for a second factor.")),
    ("COOKIE_TIMEOUT", help("How long a client may reconnect without signing in again after its connection drops, as when it changes networks.", "Empty: 300 seconds.", None, "Raise it for users on unreliable networks; lower it so a dropped session's sign-in expires sooner.")),
    ("DYNAMIC_DNS", help("Asks clients to look the server's name up again on every reconnect.", "Empty: off.", None, "Turn it on when the server's address changes, as behind a home connection with a dynamic DNS name.")),
    ("KEEPALIVE", help("How often, in seconds, the server sends a keepalive on the TLS connection so it stays open.", "Empty: 32400 seconds.", None, "Lower it if a firewall or NAT drops connections that stay quiet.")),
    ("DPD", help("How often, in seconds, client and server check that the other is still there (dead peer detection).", "Empty: 90 seconds.", None, "Lower it if a NAT forgets the UDP channel between checks, which stalls it for minutes.")),
    ("MOBILE_DPD", help("Dead peer detection for phones and tablets, at a longer interval so the checks do not wake them and drain the battery.", "Empty: 1800 seconds.", None, "Lower it only if phones' sessions stall behind a NAT.")),
    ("SWITCH_TO_TCP_TIMEOUT", help("When the UDP channel is silent this many seconds, traffic moves to the TLS connection. This reaches a client behind a NAT that has forgotten the UDP channel.", "Empty: 25 seconds. 0 turns it off.", None, "")),
    ("MTU", help("The packet size the tunnel offers; client and server settle on the smaller of theirs.", "Empty: the tunnel device's default.", None, "Lower it if large transfers or some sites stall over the VPN, a sign that packets are too big for a link on the way.")),
    ("RX_DATA_PER_SEC", help("The most each user may send through the VPN.", "Empty: no limit.", None, "Set it so one user's uploads cannot fill the server's link.")),
    ("TX_DATA_PER_SEC", help("The most the VPN sends each user.", "Empty: no limit.", None, "Set it so one user's downloads cannot fill the server's link.")),
    ("MAX_BAN_SCORE", help("An address is banned when its points reach this score. A wrong password adds the points below, and each connection 1.", "Empty: 80.", None, "Lower it to stop password guessing sooner; raise it if users behind one shared address get banned.")),
    ("BAN_TIME", help("How long a banned address stays banned.", "Empty: 300 seconds.", None, "")),
    ("BAN_RESET_TIME", help("After this many seconds, an address's points start again from zero.", "Empty: 1200 seconds.", None, "")),
    ("BAN_POINTS_WRONG_PASSWORD", help("The points a wrong password adds to its address's score.", "Empty: 10.", None, "")),
    ("RATE_LIMIT_MS", help("When many connections arrive at once, the server accepts one every this many milliseconds, so it stays responsive.", "Empty: 100 ms.", Some("Empty: no limit."), "Raise it if bursts of connections overload the server. 0 turns it off.")),
    ("PROXY_PROTOCOL", help("Reads the PROXY protocol header a load balancer such as HAProxy adds on TCP, so sessions show clients' real addresses.", "Empty: off.", None, "Turn it on only behind a load balancer that sends the header.")),
    ("SERVER_DRAIN_MS", help("When ocserv stops, it first refuses new connections for this many milliseconds, so a load balancer moves clients elsewhere.", "Empty: no wait.", None, "Set it above the load balancer's health check interval.")),
    ("BACKUP_SERVERS", help("Other servers Cisco Secure Client lists in the profile it receives, to try when this one cannot be reached.", "Empty: none.", HOST_SETS, "Set it when you run more than one server.")),
    ("SIGN_IN_GROUPS", help("Groups users choose from when they sign in, each with the name they see.", "Empty: none offered.", None, "Offer groups when one user may connect with different routes or settings.")),
    ("GROUP_BY_URL", help("Lets users reach a group at the server's address plus the group's name, such as vpn.example.com/staff, without choosing it.", "Empty: off.", None, "")),
    ("AUTH_MODE", help("How VPN users prove who they are: a password, a certificate, both, or either one.", "Empty: Password.", HOST_SETS, "Choose a certificate, or both, for stronger sign-in.")),
    ("DTLS", help("Sends the tunnel's traffic over UDP (DTLS) as well as the TLS connection; UDP is faster.", "Empty: on.", HOST_SETS, "Turn it off only if UDP cannot reach the server; TCP alone is slower.")),
    ("TUNNEL_MODE", help("Every network sends all of a client's traffic through the VPN; only the listed networks sends just those (a split tunnel).", "Empty: Every network.", HOST_SETS, "")),
    ("TUNNEL_ROUTES", help("The networks sent through the tunnel when the tunnel mode lists them.", "Empty: none, which only Every network allows.", HOST_SETS, "")),
    ("NO_ROUTES", help("Networks kept out of the tunnel even when everything else goes through it.", "Empty: none.", None, "Add a network clients must reach directly, such as a printer network.")),
    ("RESTRICT_TO_ROUTES", help("Drops a client's traffic to anything outside its routes, enforced by the server's firewall.", "Empty: Automatic, which restricts clients only when the tunnel mode is Only the listed networks.", HOST_SETS, "")),
    ("NAT", help("Gives clients' traffic the server's own address as it leaves, so the network needs no route back to the VPN's addresses.", "Empty: on.", HOST_SETS, "Turn it off only when your network routes the VPN's address pool back to this server.")),
    ("CISCO_COMPAT", help("Lets Cisco Secure Client (AnyConnect) connect, and allows Cisco's older UDP channel.", "Empty: on.", Some("Empty: ocserv's default."), "Turn it off when only OpenConnect clients connect.")),
    ("FIPS_MODE", help("The VPN uses only FIPS-approved algorithms, with GnuTLS in its strict FIPS mode: TLS 1.3 or 1.2, P-384 or P-256 key exchange, AES-GCM, and P-384 or P-256 certificates. The admin panel uses the same TLS versions and ciphers, with P-384 key exchange only.", "Empty: off.", HOST_SETS, "Turn it on only where FIPS-approved algorithms are required. It turns off post-quantum key exchange and Cisco's older UDP channel, and Debian's OpenConnect then connects without UDP. The server key must be P-384 or P-256.")),
    ("LOG_LEVEL", help("How much ocserv writes to its log.", "Empty: Information.", None, "Raise it while tracing a problem, then set it back; the highest levels log sensitive data.")),
    ("RADIUS_SERVER", help("A RADIUS server, as a host name or address with :port when not 1812, to check passwords and record sessions. Accounting goes to port 1813 on the same host.", "Empty: none.", HOST_SETS, "")),
    ("RADIUS_SECRET", help("The secret this server shares with the RADIUS server.", "Needed when a RADIUS server is set.", HOST_SETS, "")),
    ("RADIUS_SIGN_IN", help("Checks VPN users' passwords with the RADIUS server instead of the server's own password file.", "Empty: on.", HOST_SETS, "")),
    ("RADIUS_ACCOUNTING", help("Sends the RADIUS server a record of each session as it starts and ends.", "Empty: on.", HOST_SETS, "")),
    ("RADIUS_NAS_IDENTIFIER", help("The name this server gives itself in each RADIUS request (NAS-Identifier).", "Empty: none is sent.", HOST_SETS, "Set it when the RADIUS server tells its clients apart by this name.")),
    ("RADIUS_TIMEOUT", help("How long to wait for each RADIUS reply.", "Empty: 10 seconds.", HOST_SETS, "")),
    ("RADIUS_RETRIES", help("How many more times a request is sent before it fails.", "Empty: 3.", HOST_SETS, "")),
    ("OIDC_ISSUER", help("Your identity provider's issuer address. With it, clients that can open a browser sign in there.", "Empty: no single sign-on.", HOST_SETS, "")),
    ("OIDC_CLIENT_ID", help("The client ID the identity provider gave this VPN.", "", HOST_SETS, "")),
    ("OIDC_CLIENT_SECRET", help("The client secret that goes with the client ID.", "", HOST_SETS, "")),
    ("OIDC_REDIRECT_URI", help("The address the identity provider returns users to after they sign in.", "Empty: the server's own address.", HOST_SETS, "")),
    ("OIDC_USER_CLAIM", help("The token claim with the user's name.", "Empty: ocserv's default.", HOST_SETS, "")),
    ("OIDC_GROUPS_CLAIM", help("The token claim that lists the user's groups.", "Empty: ocserv's default.", HOST_SETS, "")),
    ("OIDC_CA_FILE", help("A CA certificate file under /config, for an identity provider with a certificate from a private CA.", "Empty: the usual trusted CAs.", HOST_SETS, "")),
    ("OIDC_UNREACHABLE", help("What a start does when the identity provider does not respond: start with passwords only, wait for it, or stop the container.", "Empty: Start with passwords only.", HOST_SETS, "")),
    ("DDNS_PROVIDER", help("The service whose records of the name below ocpanel keeps on this server's public addresses: A for IPv4 and AAAA for IPv6, each when the server has one. It checks at start and every 5 minutes; in a failover cluster, only the primary updates.", "Empty: off.", None, "Set it when the server's public address changes, as behind a home connection, and nothing else updates the name.")),
    ("DDNS_NAME", help("The full name to keep current, such as vpn.example.com, or a name like myvpn.duckdns.org with DuckDNS.", "Needed with a provider.", None, "")),
    ("DDNS_TOKEN", help("For Cloudflare, an API token with DNS Write, and Zone Read unless the zone ID is set; for DuckDNS, your DuckDNS token. DDNS_TOKEN_FILE in the environment can name a file that holds it instead.", "Needed with a provider.", None, "")),
    ("DDNS_ZONE_ID", help("The ID of the Cloudflare zone that holds the name.", "Empty: ocpanel looks the zone up by the name, which needs a token with Zone Read.", None, "Set it to use a token with DNS Write only.")),
    ("METRICS_PORT", help("A port where the panel also serves its metrics without a token, to the networks below.", "Empty: none; metrics are only at the panel's address, with a token.", None, "")),
    ("METRICS_NETWORKS", help("The networks that may read the plain metrics port.", "Needed with a plain metrics port.", None, "")),
    ("METRICS_PER_USER", help("Adds each user's sessions and bytes to the metrics.", "Empty: off.", None, "Turn it on only if whoever reads the metrics may see who uses the VPN.")),
    ("IDS_ENABLED", help("Watches the traffic into and out of the tunnels with Suricata and the free ET Open rules.", "Empty: on.", HOST_SETS, "")),
    ("IDS_ALERT_PRIORITY", help("Which alert priorities reach the alert channels; 1 is the most severe.", "Empty: 1 only.", HOST_SETS, "")),
    ("IDS_SKIP_FAMILIES", help("Rule families not sent to the alert channels. Their alerts still show on Live events.", "Empty: none.", HOST_SETS, "")),
    ("IDS_GROUP_MINUTES", help("For this many minutes after an alert, its repeats are counted into it instead of sent again.", "Empty: 10 minutes.", HOST_SETS, "")),
    ("BACKUP_MAX_MB", help("The largest backup the panel makes or accepts for a restore.", "Empty: 256 MB.", None, "")),
    ("BACKUP_UNPACKED_MAX_MB", help("The most a backup may unpack to when restored.", "Empty: 1024 MB.", None, "")),
    ("BACKUP_PASSPHRASE_MIN_LENGTH", help("The fewest characters a backup's passphrase may have, from 8 to 128.", "Empty: 16.", None, "")),
    ("BACKUP_WORK_FACTOR", help("How much work each passphrase guess costs: every step doubles the memory and time per guess, and a restore costs the same.", "Empty: 2¹⁸, 256 MB of memory.", None, "Raise it on a server with memory to spare.")),
    ("QUOTA_PERIODS", help("Whether data allowances count calendar days and months, or the last 24 hours and 30 days.", "Empty: calendar days and months.", None, "")),
    ("QUOTA_COUNTS", help("Which traffic counts against a data allowance.", "Empty: download and upload.", None, "")),
    ("QUOTA_WARN_PERCENT", help("Alerts when a user has used this share of an allowance, from 50 to 99%.", "Empty: 80%.", None, "")),
    ("ONBOARDING_LINK_HOURS", help("How long a new user's setup link works, from 1 to 168 hours.", "Empty: 72 hours.", None, "")),
    ("GOOGLE_PULL_MINUTES", help("How often each Google Workspace pull on the Identity providers page reads its groups' members.", "Empty: 15 minutes.", None, "")),
    ("ONBOARDING_EMAIL_KIT", help("Emails a new user their onboarding kit when the user portal is off.", "Empty: off.", None, "")),
    ("PORTAL_CONNECTIONS_KEEP_ALIVE", help("Keeps a user's portal session open while a terminal or desktop is open in it.", "Empty: off.", None, "")),
    ("OIDC_KEY_ROTATION_DAYS", help("How often the portal replaces the key that signs its single sign-on tokens, from 7 to 365 days.", "Empty: 90 days.", None, "")),
    ("PORTAL_APPS_VIEW", help("The view the portal's Apps page opens in for a user who has not chosen one.", "Empty: Icons.", None, "")),
    ("PORTAL_APPS_ICONS", help("Whether users may switch the Apps page to the Icons view.", "Empty: on.", None, "")),
    ("PORTAL_APPS_LIST", help("Whether users may switch the Apps page to the List view.", "Empty: on.", None, "")),
    ("PORTAL_APPS_DETAILS", help("Whether users may switch the Apps page to the Details view.", "Empty: on.", None, "")),
    ("PORTAL_APPS_PANELS", help("Whether users may switch the Apps page to the Panels view.", "Empty: on.", None, "")),
];

/// A user's or group's settings, by ocserv option. An empty value takes
/// what the field's hint names, so these say nothing of it.
#[rustfmt::skip]
const OPTIONS: &[(&str, &str)] = &[
    ("explicit-ipv4", "This user always gets this VPN address, so firewall rules and logs can rely on it. It must be inside the VPN's address pool."),
    ("explicit-ipv6", "This user always gets this IPv6 VPN address."),
    ("route", "The networks that go through this tunnel. default sends all traffic through it."),
    ("restrict-user-to-routes", "Drops traffic to anything outside the routes, enforced by the server's firewall."),
    ("dns", "DNS servers to use instead of the server's."),
    ("tx-data-per-sec", "The most the VPN sends each session."),
    ("rx-data-per-sec", "The most each session may send through the VPN."),
    ("split-dns", "Domains looked up through the VPN's DNS servers; other names use the client's own."),
    ("tunnel-all-dns", "Tells clients to send every DNS query through the VPN, even on a split tunnel."),
    ("no-route", "Networks kept out of the tunnel even when everything else goes through it."),
    ("nbns", "A NetBIOS (WINS) name server for Windows clients."),
    ("ipv4-network", "A private range of VPN addresses for this group's sessions alone. It must not overlap another pool."),
    ("max-same-clients", "How many sessions one user may have at once, such as a laptop and a phone."),
    ("idle-timeout", "Ends a session after this many seconds without traffic."),
    ("mobile-idle-timeout", "The idle limit for phones and tablets."),
    ("session-timeout", "Ends a session after this many seconds connected, however busy, and makes the user sign in again."),
    ("keepalive", "How often, in seconds, the server sends a keepalive on the TLS connection so it stays open."),
    ("dpd", "How often, in seconds, client and server check that the other is still there (dead peer detection)."),
    ("mobile-dpd", "Dead peer detection for phones and tablets, at a longer interval to save their battery."),
    ("stats-report-time", "How often, in seconds, each session reports its traffic, which RADIUS accounting records."),
    ("mtu", "The packet size the tunnel offers; client and server settle on the smaller of theirs."),
    ("net-priority", "The priority of this tunnel's packets: 0, the lowest, to 6, or an IP type of service in hexadecimal such as 0x20."),
    ("restrict-user-to-ports", "The ports these sessions may reach, such as tcp(443), udp(53); inside !( ) the ports listed are blocked instead. Restricting to routes comes with it."),
    ("deny-roaming", "Ties a session to the address it signed in from, so it cannot be resumed from another network."),
    ("no-udp", "Uses the TLS connection only, without the UDP (DTLS) channel, for clients behind firewalls that break UDP."),
    ("iroute", "Networks behind this user's device that the VPN routes to it, to link a site."),
];

/// The help for the Settings page's setting `name`, for a plain host when
/// `on_host`; empty for a setting without help.
pub fn server(name: &str, on_host: bool) -> String {
    match SERVER.iter().find(|(known, _)| *known == name) {
        Some((_, help)) => help.words(on_host),
        None => String::new(),
    }
}

/// The help for a user's or group's option `option`; empty for an option
/// without help.
pub fn option(option: &str) -> &'static str {
    match OPTIONS.iter().find(|(known, _)| *known == option) {
        Some((_, words)) => words,
        None => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_setting_on_the_settings_page_has_help() {
        let missing: Vec<&str> = crate::server_settings::SPECS
            .iter()
            .map(|spec| spec.name)
            .filter(|name| server(name, false).is_empty())
            .collect();
        assert!(missing.is_empty(), "settings without help: {missing:?}");
    }

    #[test]
    fn every_user_and_group_option_has_help() {
        let fixed = [
            "explicit-ipv4",
            "route",
            "restrict-user-to-routes",
            "dns",
            "tx-data-per-sec",
            "rx-data-per-sec",
        ];
        let missing: Vec<&str> = crate::extras::EXTRAS
            .iter()
            .map(|extra| extra.option)
            .chain(fixed)
            .filter(|name| option(name).is_empty())
            .collect();
        assert!(missing.is_empty(), "options without help: {missing:?}");
    }

    #[test]
    fn a_plain_host_gets_its_own_empty_value_or_none() {
        assert_eq!(
            server("MAX_CLIENTS", true),
            "The most VPN sessions the server allows at once; more are refused. Empty: no limit. \
             Raise it when more people connect at the same time."
        );
        assert!(server("MAX_CLIENTS", false).contains("Empty: 128."));
        assert!(!server("AUTH_MODE", true).contains("Empty"));
        assert!(server("AUTH_MODE", false).contains("Empty: Password."));
    }

    #[test]
    fn no_help_names_a_setting_twice() {
        let mut server: Vec<&str> = SERVER.iter().map(|(name, _)| *name).collect();
        let mut options: Vec<&str> = OPTIONS.iter().map(|(name, _)| *name).collect();
        for names in [&mut server, &mut options] {
            let count = names.len();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), count);
        }
    }
}
