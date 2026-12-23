---
title: Environment Variables
weight: 1
---

Every setting ocpanel reads from its environment, which on a plain host is `/etc/ocpanel/ocpanel.env`. `ocpanel setup` writes the file from `ocserv.conf`, and keeps one that exists. ocpanel's service reads it at each start, so restart ocpanel after a change, with `sudo systemctl restart ocpanel` or `sudo rc-service ocpanel restart`; the session hook reads it at every session. `ocpanel check-config` checks the settings, as setup does before it starts the service, and an invalid value stops ocpanel with a message naming the variable.

Write each line as `NAME='value'`. **Booleans** are `true` or `false`. **Lists** of networks are separated by commas, such as `192.168.1.0/24,fd00::/64`.

ocserv's own settings, such as its DNS servers, limits, timeouts and tunnel, are not set here: owners set them on the Settings page, which writes them into `ocserv.conf`, or you set them in `ocserv.conf` itself. See [How The Configuration Is Built](../../explanation/how-the-configuration-is-built/#what-a-save-writes).

## Written by setup

| Variable | Written as | What it sets |
|---|---|---|
| `PANEL_HOST` | `true` | Runs ocpanel beside the host's own ocserv. |
| `PANEL_HOSTNAME` | `--hostname`, else the host's name | The host name or address browsers use for the panel; requests for any other host are refused. |
| `PANEL_PORT` | `--port`, else `8443` | The panel's HTTPS port. |
| `PANEL_PUBLIC_URL` | unset | The panel's address behind a proxy, such as `https://vpn.example.com`: `https://`, a host and an optional port. Link invitations, the redirect URI identity providers send admins back to, and alerts use it. Unset, an invitation uses the address its request came in on, and the rest use `PANEL_HOSTNAME` with `PANEL_PORT`. |
| `PANEL_ALLOWED_NETWORKS` | `--allow`, when given | More networks that may reach the panel, beyond loopback and the VPN pools. Not used while Cloudflare Access is in front of the panel. |
| `PANEL_LAN_NETWORKS` | `--lan`, when given | Networks from which an admin's password alone signs in; from anywhere else a second factor is required. |
| `CONFIG_DIR` | `/var/lib/ocpanel` | Where ocpanel keeps its data; see [Files ocpanel Keeps](../files/). |
| `RUNTIME_DIR`, `PANEL_RUNTIME_DIR` | `/run/ocpanel` | Where ocpanel keeps its sockets and locks while it runs. |
| `PANEL_EVENTS_DIR` | `/run/ocpanel/events` | Where the session hook leaves the events the panel shows on Live events. |
| `OCSERV_CONFIG` | `--config`, else `/etc/ocserv/ocserv.conf` | ocserv's configuration, which the Settings page edits in place. |
| `PASSWD_FILE` | from `ocserv.conf`'s `plain[passwd=...]` | The VPN users' password file. |
| `OTP_FILE` | from `ocserv.conf`'s `plain[otp=...]` | The VPN users' one-time-password file. |
| `LISTEN_PORT` | `ocserv.conf`'s `tcp-port` | ocserv's TCP port, which ocpanel's firewall guards and the VPN's address names by default. |
| `PANEL_FIREWALL` | `nftables`, else `iptables`, as the host has | Which firewall ocpanel's own rules go into. |
| `PANEL_SOURCE_CHECK` | what the kernel can do | `true` when the kernel can check that a tunnel's packets come from that tunnel's own addresses; with `false`, no site-to-site rule opens anything. |
| `PANEL_OCSERV_SERVICE` | `--service`, else `ocserv` | ocserv's systemd unit or OpenRC service, which owners restart from the Settings page and whose journal ocpanel follows under systemd. |
| `OCPANEL_BIN`, `OCPANEL_SESSION_HOOK` | the installed paths | Where the ocpanel binary and its session hook are. |
| `OCPANEL_CONNECT_SCRIPT`, `OCPANEL_DISCONNECT_SCRIPT` | the scripts `ocserv.conf` named before | The scripts the session hook hands each session on to; see [Customize ocserv](../../how-to/customize-ocserv/#connection-hooks). |

## Admin panel

| Variable | Default | What it sets |
|---|---|---|
| `PANEL_ALLOW_VPN` | `true` | `false` keeps connected VPN clients out of the panel. With Cloudflare Access in front of the panel, the VPN pools are left out either way. |
| `PANEL_REQUIRE_CLIENT_CERT` | `false` | `true` requires a browser certificate from the CA that `ocserv.conf`'s `ca-cert` names. |
| `PANEL_CERT`, `PANEL_KEY` | unset | Your own certificate and key for the panel, in place of the `server-cert` and `server-key` that `ocserv.conf` names. Set both or neither. A renewed file is served within `PANEL_SAMPLE_SECONDS`. |
| `PANEL_ADMIN_USER` | `admin` | Name of the first admin, created with a one-time password printed to ocpanel's log. |
| `PANEL_ADMIN_PASSWORD_FILE` | unset | Absolute path to a file containing the first admin's password, instead of the one-time password. |
| `PANEL_MIN_PASSWORD_LENGTH` | `12` | Shortest password, from 8 to 128 characters, for admins and for VPN passwords set through the panel or the user portal. |
| `PANEL_ARGON2_MEMORY_KIB` | `19456` | Memory each admin password hash (Argon2id) takes, from 19,456 to 4,194,304 KiB. |
| `PANEL_ARGON2_PASSES` | `2` | Passes of each admin password hash (Argon2id), from 2 to 64. |
| `PANEL_VPN_PASSWORD_ROUNDS` | `200000` | Rounds of each VPN password hash (SHA-512-crypt) the panel and the user portal write, from 1,000 to 9,999,999. More rounds slow each guess and each sign-in alike: one check at the default took 0.6 to 0.8 s on an AMD Ryzen 7 5700G. A hash already in the password file stays as it is until that user's next password change. |
| `PANEL_LOGIN_MAX_FAILURES` | `5` | Wrong passwords in a row, from 1 to 100, that lock an account or block an address from signing in. |
| `PANEL_LOCKOUT_MINUTES` | `15` | How long that lock lasts, from 1 to 1440 minutes. |
| `PANEL_SESSION_IDLE_MINUTES` | `30` | Minutes without use, from 1 to 1440, that end a panel or portal session. |
| `PANEL_SESSION_MAX_HOURS` | `12` | Hours, from 1 to 168, after which any session ends. |
| `PANEL_REAUTH_MINUTES` | `10` | How recent a sign-in must be, from 1 to 1440 minutes, for sensitive changes, such as an admin removing a passkey or a VPN user changing their password in the portal. |
| `PANEL_SECOND_FACTOR_MINUTES` | `5` | How long, from 1 to 60 minutes, a sign-in waits for its second factor, a new authenticator key for its first code, and a passkey prompt for the browser's reply. |
| `PANEL_HISTORY_HOURS` | `24` | Hours of dashboard history and live events kept, from 1 to 168. A stop saves them for the next start. |
| `PANEL_SAMPLE_SECONDS` | `10` | How often, from 1 to 3600 seconds, the dashboard samples the VPN server. |
| `PANEL_BLOCK_AFTER_BANS` | `3` | Bans of one address within `PANEL_BLOCK_WINDOW_HOURS`, from 0 to 100, that block it at ocpanel's firewall on ocserv's ports and ocpanel's. `0` blocks only by hand. |
| `PANEL_BLOCK_WINDOW_HOURS` | `24` | The window, from 1 to 720 hours, those bans are counted in. |
| `PANEL_BLOCK_HOURS` | `24` | How long, from 1 to 8760 hours, an automatic block lasts. |
| `PANEL_OCSERV_LOG` | unset | An absolute path to the file ocserv's log goes to, which ocpanel then follows in place of ocserv's journal under systemd, or `/var/log/messages` under OpenRC, for failed sign-ins and bans. |
| `LOG_COLOR` | `auto` | Colors in ocpanel's log lines. `auto` colors only a terminal, so the journal gets plain lines; `always` colors every line, `never` none; `truecolor`, `256` and `16` set how many colors. `NO_COLOR`, or a CI service's variable, turns color off whatever this says. |
| `PANEL_CLIENT_CERT_DAYS` | `365` | Days, from 1 to 3650, a VPN user's certificate from the Keys and certificates page is valid. |
| `CLIENT_CA_CERT`, `CLIENT_CA_KEY` | unset | Your own CA certificate and key, as absolute paths, to issue VPN users' certificates from the Keys and certificates page and sign their revocation list, in place of the client CA ocpanel makes in `/var/lib/ocpanel/certs`. Set both or neither. |
| `CA_ORG` | `OCSERV` | Organization of the client CA ocpanel makes. |
| `CA_DAYS` | `3650` | Days the client CA ocpanel makes is valid. |
| `CERT_KEY_TYPE` | `p384` | Kind of key of the client CA ocpanel makes and of the key files the panel issues: `p384`, `p521`, `rsa3072` or `rsa4096`; `mldsa44`, `mldsa65` or `mldsa87` where the host's GnuTLS has ML-DSA, which ocserv needs to check them, and the users' VPN clients do too; or `p256`, which is superseded. `ecdsa` means `p384` and `rsa` means `rsa3072`. It applies to keys made after it is set; a client CA that exists keeps its key. |
| `PANEL_SMTP_HOST` | unset | The mail server every admin's email alerts go through, instead of the one an owner saves on the **Alerts** page; needs `PANEL_SMTP_FROM`. See [Get Alerts](../../how-to/get-alerts/#4-set-the-mail-server-for-email). |
| `PANEL_SMTP_SECURITY` | `starttls` | How the mail server is reached: `tls`, usually on port 465; `starttls`, usually on 587; or `plain`, usually on 25, only to a relay that takes no password. |
| `PANEL_SMTP_PORT` | the usual port of `PANEL_SMTP_SECURITY` | The mail server's port. |
| `PANEL_SMTP_USER`, `PANEL_SMTP_PASSWORD` | unset | The sign-in to the mail server. Set both or neither; `plain` takes neither. |
| `PANEL_SMTP_FROM` | unset | The address email alerts come from. |
| `VPN_ADDRESS` | the host name setup was given, with `LISTEN_PORT` | Address VPN clients connect to, as the onboarding kit, the user portal and the AnyConnect profile give it: a host or address and an optional port, `443` when left out, an IPv6 address in brackets (`[2001:db8::5]:443`). Set it when clients reach the server by another name or port than its own, as behind a load balancer or a forwarded port. |

### User portal

| Variable | Default | What it sets |
|---|---|---|
| `PANEL_PORTAL_ENABLED` | `false` | `true` serves a portal where VPN users sign in with their VPN password to see how to connect, change their password, set up or replace their authenticator key and end their own sessions. |
| `PANEL_PORTAL_PORT` | `8444` | HTTPS port of the portal; it may not be the panel's or the VPN's. The portal accepts requests at the host of `VPN_ADDRESS` and at `PANEL_HOSTNAME`. |
| `PANEL_APPS_PORT` | `8448` | HTTPS port that serves the portal's web apps, each at `/apps/<name>/`, on an origin apart from the portal's; it may not be the panel's, the portal's or the VPN's. The portal links to it at the host of `VPN_ADDRESS`, so forward the same port to it, unless `PANEL_PORTAL_APPS_PUBLIC_URL` is set. |
| `PANEL_PORTAL_PUBLIC_URL` | unset | The portal's address behind a proxy, written as for `PANEL_PUBLIC_URL`. Links to the portal, its redirect URI and the issuer of the tokens it signs as an OpenID Connect provider use it. Unset, they use the host of `VPN_ADDRESS` with `PANEL_PORTAL_PORT`. |
| `PANEL_PORTAL_APPS_PUBLIC_URL` | unset | The web apps' address behind a proxy, a name of its own so the apps keep an origin apart from the portal's. The Apps tab links to it. Unset, it links to the host of `VPN_ADDRESS` with `PANEL_APPS_PORT`. |
| `PANEL_PORTAL_NETWORKS` | unset | Networks that may reach the portal and its web apps. Unset admits every address. Not used while Cloudflare Access is in front of the portal. |
| `PANEL_PORTAL_CERT`, `PANEL_PORTAL_KEY` | unset | A certificate and key for the portal and its web apps, such as a public one for the VPN's name; unset uses the panel's. Set both or neither. |
| `PORTAL_CONNECTIONS_KEEP_ALIVE` | `false` | `true`: an open SSH terminal, VNC desktop or RDP desktop keeps its user's portal session alive. `false`: only the user's keyboard, mouse or touch input in it does; one left alone closes when the session ends after `PANEL_SESSION_IDLE_MINUTES`. |
| `OIDC_KEY_ROTATION_DAYS` | `90` | Days, from 7 to 365, that the portal's single sign-on signing key signs before a new key replaces it. Apps keep accepting tokens signed with the old key for 7 days after. |
| `PORTAL_APPS_VIEW` | `icons` | The view the portal's **Apps** tab opens in: `icons`, `list`, `details` or `panels`. A user who switches to another view offered keeps it. |
| `PORTAL_APPS_ICONS`, `PORTAL_APPS_LIST`, `PORTAL_APPS_DETAILS`, `PORTAL_APPS_PANELS` | `true` | Whether the **Apps** tab offers that view. The view `PORTAL_APPS_VIEW` names is offered either way; with one view offered, the switch is hidden. |

An owner can also set `PORTAL_CONNECTIONS_KEEP_ALIVE`, `OIDC_KEY_ROTATION_DAYS` and the `PORTAL_APPS_` settings on the **User portal** tab of **Settings**. A change to the first reaches each open terminal and desktop at its next check.

### Metrics

The panel serves Prometheus metrics at `/metrics` on its own port once an owner makes a token on the **Metrics** tab of **Settings**; see [Read The Metrics With Prometheus](../../how-to/read-the-metrics-with-prometheus/).

| Variable | Default | What it sets |
|---|---|---|
| `METRICS_PORT` | unset | A port, such as `8447`, on which the panel also serves the metrics in plain HTTP without a token, to `METRICS_NETWORKS` alone. It may not be the panel's port, the VPN's or the portal's. |
| `METRICS_NETWORKS` | unset | The networks that may reach `METRICS_PORT`, each an address or `address/prefix`; ocpanel's firewall drops every other address. Needed with `METRICS_PORT`. A network that contains every address, such as `0.0.0.0/0` or `::/0`, is refused, since the port has neither TLS nor a token. |
| `METRICS_PER_USER` | `false` | `true` adds each connected user's sessions and bytes, labeled with the user's name, to the server-wide figures. |

An owner can also set the three on the **Metrics** tab, where they take effect once saved, without a restart; a value set here is used instead of the tab's.

### Location checks

| Variable | Default | What it sets |
|---|---|---|
| `LOCATION_CHECKS` | unset | `true` scores every sign-in to the VPN and the panel by where it comes from, alerts on an unusual one and refuses an implausible one once the account has enough history; `false` turns the checks off. Unset, the setting on the panel's Bans page applies, on until an owner turns it off. See [Check Where Sign-ins Come From](../../how-to/check-where-sign-ins-come-from/). |
| `LOCATION_REFRESH_HOURS` | `6` | How often, from 1 to 168 hours, the panel looks for newer city and network data while the checks are on. Unset, the panel's setting applies. |

### Dynamic DNS

The panel keeps a name's A and AAAA records on the server's public addresses at Cloudflare or DuckDNS, at start and every 5 minutes; see [Use A Dynamic DNS Name](../../how-to/use-a-dynamic-dns-name/).

| Variable | Default | What it sets |
|---|---|---|
| `DDNS_PROVIDER` | unset | `cloudflare` or `duckdns`: where the panel keeps the name current. Unset, the setting on the **Dynamic DNS** tab of **Settings** applies, off until an owner sets it. |
| `DDNS_NAME` | unset | The full name to keep current, such as `vpn.example.com`; with DuckDNS, a name directly under duckdns.org. |
| `DDNS_TOKEN` | unset | For Cloudflare, an API token with DNS Write, and Zone Read unless `DDNS_ZONE_ID` is set; for DuckDNS, your DuckDNS token. |
| `DDNS_TOKEN_FILE` | unset | A file that holds the token, in place of `DDNS_TOKEN`; set one of the two. |
| `DDNS_ZONE_ID` | unset | Cloudflare only: the ID of the zone that holds the name, up to 32 hex digits. Unset, the panel looks the zone up by the name. |

An owner can also set all but `DDNS_TOKEN_FILE` on the **Dynamic DNS** tab, where they take effect once saved, without a restart; a value set here is used instead of the tab's. In a failover cluster, only the primary updates the name.

### Cloudflare Access

See [Put The Panel Behind Cloudflare Access](../../how-to/put-the-panel-behind-cloudflare-access/).

| Variable | Default | What it sets |
|---|---|---|
| `PANEL_ACCESS_TEAM_DOMAIN` | unset | Your Cloudflare Access team's domain, such as `yourteam.cloudflareaccess.com`. With an application's AUD tag below, a request to that application's site needs a valid Access token, except from `PANEL_LAN_NETWORKS`. |
| `PANEL_ACCESS_AUD` | unset | The AUD tag of the Access application in front of the panel. |
| `PANEL_PORTAL_ACCESS_AUD` | unset | The AUD tag of the Access application in front of the user portal and its web apps port. Needs `PANEL_PORTAL_ENABLED`. |
| `PANEL_ACCESS_CONNECTORS` | unset | Networks of the Cloudflare Tunnel connectors that reach the panel and the portal. A request from one of them needs a valid token, even from `PANEL_LAN_NETWORKS`. |
| `PANEL_ACCESS_PROXIED` | `false` | `true` when Cloudflare proxies the panel's and the portal's names: their ports behind Access also admit Cloudflare's published IP ranges, read every 5 minutes. See [Behind Cloudflare's proxy](../../how-to/put-the-panel-behind-cloudflare-access/#behind-cloudflares-proxy). |

## Firewall

ocpanel's own firewall, beside the host's; see [ocpanel's firewall](../../explanation/security-model/#ocpanels-firewall).

| Variable | Default | What it sets |
|---|---|---|
| `COUNTRY_RULE` | unset | `block` drops new connections from the countries in `COUNTRIES` to ocserv's ports and ocpanel's. `allow` drops them from every other country, and from addresses that belong to no country. `off` turns the rule off. Private ranges and `PANEL_LAN_NETWORKS` always pass. Unset, the rule chosen on the panel's Bans page applies, off until one is chosen. See [Block Or Allow Countries](../../how-to/block-countries/). |
| `COUNTRIES` | unset | Two-letter country codes, separated by commas or spaces, such as `CN, RU`. Unset, the countries listed on the panel's Bans page apply. An allow rule needs at least one. |
| `MAXMIND_ACCOUNT_ID` | unset | With `MAXMIND_LICENSE_KEY`, the key of a free MaxMind account: countries then come from MaxMind GeoLite2 Country, fetched at start when missing or three days old and every three days while ocpanel runs, instead of DB-IP Country Lite, which ocpanel downloads every month. Unset, a key saved on the panel's Bans page is used. |
| `MAXMIND_LICENSE_KEY` | unset | The license key for `MAXMIND_ACCOUNT_ID`. |
| `CROWDSEC_LAPI_URL` | unset | The `http://` or `https://` address of a CrowdSec LAPI whose bans the panel pulls into ocpanel's firewall. Unset, the CrowdSec card on the Bans page applies. See [Block Attackers With CrowdSec](../../how-to/block-attackers-with-crowdsec/). |
| `CROWDSEC_BOUNCER_KEY` | unset | The bouncer key `cscli bouncers add` printed, for `CROWDSEC_LAPI_URL`. |
| `CROWDSEC_POLL_SECONDS` | `10` | Seconds between pulls of the LAPI's bans, at least 1. |
| `CROWDSEC_MACHINE_ID`, `CROWDSEC_MACHINE_PASSWORD` | unset | A CrowdSec machine login, with which the panel reports each automatic block to the LAPI as an alert with a ban. Set both or neither. |
| `CROWDSEC_CA_FILE` | unset | A CA certificate file for a LAPI served over https whose certificate no public CA signs. |
| `PANEL_CLIENT_TO_CLIENT`, `PANEL_CLIENT_TO_CLIENT_SET` | `false` | With `PANEL_CLIENT_TO_CLIENT_SET=true`, the firewall policy's client isolation rule follows `PANEL_CLIENT_TO_CLIENT`: `true` lets VPN clients reach each other, `false` keeps them apart. Without it, the isolation rule is an ordinary rule of the policy. |

## Failover

A server takes these in `/etc/ocpanel/ocpanel.env`, then `ocpanel setup`, which starts `ocpanel-failover` before ocserv at every boot. The witness takes `FAILOVER_NAME`, `FAILOVER_PRIMARY`, `FAILOVER_JOIN_TOKEN`, `FAILOVER_KEY_TYPE` and the timings in `/etc/ocpanel/witness.env`, from the ocpanel-witness package. See [Set Up Failover With A Second Server](../../how-to/set-up-failover/).

| Variable | Default | What it sets |
|---|---|---|
| `FAILOVER_ENABLED` | `false` | `true` makes the server a member of a failover cluster: it founds one when an owner makes its first join token on the panel's **Failover** page, or joins the one `FAILOVER_PRIMARY` names. |
| `FAILOVER_NAME` | none | The name the member goes by in its cluster: 1 to 63 lower-case letters, digits, dots and hyphens, starting with a letter or a digit, and no other member's. Required. |
| `FAILOVER_ADDRESS` | unset | The host name or address the other members reach this one at. Set it on the server that founds the cluster; a member that joins without it is reached at the address its join came from. |
| `FAILOVER_PORT` | `8445` | The TCP port, on every address of the host, on which the members reach each other over mutual TLS. It may not be the panel's, the portal's or ocserv's. Let the other members reach it through the host's firewall. |
| `FAILOVER_STATUS_PORT` | `8446` | A port on 127.0.0.1 that replies with one line, for keepalived's check: `primary` while the server is the primary and accepts changes, `paused` while it is the primary and accepts none, `replica`, or `none` in no cluster. It may not be any of the ports above. |
| `FAILOVER_PRIMARY` | unset | The primary's address and failover port, as `host:port`, for a member that joins. Set it with `FAILOVER_JOIN_TOKEN`. |
| `FAILOVER_JOIN_TOKEN` | unset | The join token an owner made on the primary's **Failover** page. It works once, within `FAILOVER_TOKEN_MINUTES`; once the member is in the cluster, later starts leave it unused. |
| `FAILOVER_PROMOTE_SECONDS` | `30` | How long, from 10 to 3600 seconds, the replica and the witness both go without hearing from the primary before the witness makes the replica the primary. The members exchange news every tenth of it, and a primary that hears from neither the witness nor a replica for half of it takes no changes. Give every member, the witness included, the same value. |
| `FAILOVER_FAILBACK_MINUTES` | `5` | How long, from 0 to 1440 minutes, a server that an automatic promotion replaced must be back and in step before it takes the primary's role back. `0` takes it back as soon as it is in step. |
| `FAILOVER_TOKEN_MINUTES` | `60` | How long, from 5 to 1440 minutes, a join token works unused. |
| `FAILOVER_MAX_CONNECTIONS` | `32` | The most connections, from 4 to 1024, the failover port serves at once; it closes the ones past it without a reply. |
| `FAILOVER_KEY_TYPE` | `mldsa87` | Kind of key the member makes for itself, and for the cluster's CA when it founds the cluster: `mldsa87`, `mldsa65` or `mldsa44`, which are post-quantum, or `p384`, `p521`, `rsa3072` or `rsa4096`. Members may differ. The primary refuses a joining member's key on P-256, on Ed25519 or on RSA below 3072 bits. |

Restart ocpanel after changing a server's, or ocpanel-witness after changing the witness's. `FAILOVER_ROLE=witness` is the image's; on a plain host `ocpanel setup` refuses it, since the witness runs from its own package.

## Backups

The **Backups** tab of **Settings**, `ocpanel backup` and `ocpanel restore` follow these; see [Back Up And Restore The Server](../../how-to/back-up-and-restore-the-server/).

| Variable | Default | What it sets |
|---|---|---|
| `BACKUP_MAX_MB` | `256` | The largest backup, in MB: one that would be larger is not made, and a larger one is not taken for a restore. |
| `BACKUP_UNPACKED_MAX_MB` | `1024` | The most a backup may unpack to, in MB; a restore that would unpack to more is refused before it fills the disk. |
| `BACKUP_PASSPHRASE_MIN_LENGTH` | `16` | The shortest passphrase, from 8 to 128 characters, that an encrypted backup takes. |
| `BACKUP_WORK_FACTOR` | `18` | How costly scrypt makes each guess at a passphrase, from 15 to 22. Making or opening a backup uses 2 to this power KB of memory: 256 MB at 18, 4 GB at 22. A restore opens no backup sealed with more. |

An owner can also set the four on the **Backups** tab, where a change reaches the next backup and restore.

## Quotas

These set how the data allowances on users' and groups' settings pages are counted.

| Variable | Default | What it sets |
|---|---|---|
| `QUOTA_PERIODS` | `calendar` | `calendar`: a day's allowance starts over at midnight and a month's on the 1st, in the server's time zone. `rolling`: they count the last 24 hours and the last 30 days. |
| `QUOTA_COUNTS` | `both` | What counts against an allowance, from the user's side: `both`, `download`, what the server sends the user, or `upload`, what the user sends. |
| `QUOTA_WARN_PERCENT` | `80` | The share of an allowance, from 50 to 99 percent, whose passing alerts admins, once a period. |
| `TZ` | the host's `/etc/localtime` | The server's time zone, as a zone name such as `America/New_York` or a POSIX TZ string. Calendar days and months begin at its midnight. ocpanel stops at start with a message naming `TZ` when it names no zone. |

An owner can also set the three `QUOTA_` settings on the **Quotas** tab of **Settings**, where a change reaches the next count of each user's traffic.

## Onboarding

These set how the admin panel onboards VPN users by email, through the mail server on its **Alerts** page.

| Variable | Default | What it sets |
|---|---|---|
| `ONBOARDING_LINK_HOURS` | `72` | How long, from 1 to 168 hours, an emailed setup link works. A link works once, and sending a user a new one cancels the old. |
| `GOOGLE_PULL_MINUTES` | `15` | Minutes between Google Workspace pulls, from 1 up. [Provision Users From A Directory](../../how-to/provision-users-from-a-directory/#pull-google-workspace-groups) covers pulls. |
| `ONBOARDING_EMAIL_KIT` | `false` | `true` offers to email a user's onboarding kit while the user portal is off, with the password and the authenticator key each included only when checked. `false` leaves the printed kit alone. |

An owner can also set both on the **Onboarding** tab of **Settings**, where a change reaches the next setup link or kit sent.
