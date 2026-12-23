---
title: Files ocpanel Keeps
weight: 3
---

ocpanel keeps its settings in `/etc/ocpanel/ocpanel.env` and its data in `/var/lib/ocpanel`, the `CONFIG_DIR` that `ocpanel setup` writes into those settings. ocserv's own files stay where `ocserv.conf` names them, and ocpanel changes them only as the first table says.

## Settings and ocserv's files

| Path | Created | Contents |
|---|---|---|
| `/etc/ocpanel/ocpanel.env` | by `ocpanel setup`, which keeps one that exists | ocpanel's settings, from `ocserv.conf` and setup's options: the panel's name, port and networks, `CONFIG_DIR`, the paths of ocserv's configuration, password file and one-time password file, ocserv's port and service, the firewall, and the session scripts ocserv ran before. Restart ocpanel after a change; the session hook reads it at each session. Mode `0600`. |
| `ocserv.conf` | yours, at the path `OCSERV_CONFIG` gives | Setup makes ocpanel's session hook its `connect-script` and `disconnect-script` and sets `use-occtl = true`. A save on the Settings page rewrites the lines of the options it manages; see [ocserv.conf](#ocservconf). |
| `ocserv.conf.before-ocpanel` | by the first `ocpanel setup` | `ocserv.conf` as it was before setup changed it. |
| `ocserv.conf.previous` | at each save that changes `ocserv.conf` | The `ocserv.conf` that save replaced. |
| The password file | yours, at the path `PASSWD_FILE` gives | Users and their password hashes, the file `ocserv.conf`'s `plain[passwd=...]` names. The VPN users page and the user portal write each password they set as a SHA-512-crypt hash, in `ocpasswd`'s format and under its lock. See [Manage Users](../../how-to/manage-users/). |
| The one-time password file | yours, at the path `OTP_FILE` gives | The one-time-password secrets `plain[otp=...]` names. Beside it, liboath and the panel keep a `.lock` file and a half-written `.new` copy while they rewrite it; the panel replaces a copy left over at its next write, and removes a lock no running process has. |
| `config-per-user/`, `config-per-group/` | yours, where `ocserv.conf` names them | ocserv's per-user and per-group settings, which the panel writes for each user and group: a user's settings need `config-per-user`, and a group's `config-per-group`. In split-tunnel mode the routes the site-to-site rules give go at the end of a file, under a comment saying the panel rewrites them; a file made for them alone goes with them. |
| The scripts `OCPANEL_CONNECT_SCRIPT` and `OCPANEL_DISCONNECT_SCRIPT` name | yours | The scripts `ocserv.conf` named before setup. ocpanel's session hook hands each session on to them after its own checks, as root, with ocserv's variables in their environment, and their result is ocserv's. See [Customize ocserv](../../how-to/customize-ocserv/). |

## ocpanel's data

Under `/var/lib/ocpanel`.

| Path | Created | Contents |
|---|---|---|
| `certs/client-ca.pem`, `certs/client-ca-key.pem` | at ocpanel's first start, unless `CLIENT_CA_CERT` and `CLIENT_CA_KEY` name a CA of your own | The client CA, which signs VPN users' certificates and nothing else, and its private key, mode `0600`. See [Sign In With Certificates](../../how-to/sign-in-with-certificates/). |
| `certs/client-ca-bundle.pem` | at ocpanel's first start, and written again when the CAs in it change | The client CAs ocserv trusts once `ocserv.conf`'s `ca-cert` names it, as the Keys and certificates page shows: the client CA, and the CA that replaces it while one waits. |
| `certs/client-ca-next.pem`, `certs/client-ca-next-key.pem` | when an owner replaces the client CA on Keys and certificates | The CA that replaces the client CA and its private key, mode `0600`. New certificates come from it. Retiring the old CA moves both into the client CA's names. |
| `certs/client-crl.pem` | at ocpanel's first start, and written again at every start, every revocation and once a day | The client CA's revocation list, valid for a year, which ocserv reads once `ocserv.conf` names it, as the Keys and certificates page shows. While a replacement waits, a list from each CA. |
| `certs/client-revoked/` | at ocpanel's first start | The revoked certificates the revocation list is written from. |
| `panel/admins.json` | at ocpanel's first start | The panel's admins, their Argon2 password hashes and second factors: authenticator keys, and the public keys of their passkeys; the provider accounts linked to each, by issuer and subject, and the provider whose groups set their role. Owned by root, mode `0600`. |
| `panel/identity_providers.json` | when an owner first saves an [identity provider](../../how-to/sign-in-to-the-panel-with-an-identity-provider/) or **Password sign-in** | Each identity provider: its button name, issuer, client ID and secret, extra scopes, where it signs people in, where its groups come from with any service account key, Workspace domains, CA certificate, group mappings with their roles and VPN groups, and when its email becomes a VPN user's email; and who may sign in to the panel and to the portal with a password. The servers share it. Owned by root, mode `0600`. |
| `panel/audit.log` | at ocpanel's first start | One JSON line per sign-in and change made in the panel or the user portal. Passwords and keys are never written to it. |
| `panel/settings.env` | when an owner saves the Settings page | The settings saved on the Settings page, one variable and value per line: those a save writes into `ocserv.conf`, and the panel's own, such as the metrics port's. |
| `panel/settings-record` | at ocpanel's first start, and at every start and save | What `ocserv.conf` sets for each setting the Settings page manages, keeping, for a setting that waits for ocserv's restart, the value ocserv started with, so the page shows a saved change as pending until then. |
| `panel/client-certificates.json` | at the first certificate the panel issues | Each VPN user's certificate the panel issued: the certificate, its user and groups, who issued it, when it expires and whether it is revoked. Never a key or passphrase. Mode `0600`. |
| `panel/firewall-policy.json` | at ocpanel's first start | The firewall policy: its rules in order, the networks, devices, services and groups they name, and the draft not yet applied. The first start writes it from the Sites page's rules, client isolation and a rule letting every VPN client reach anywhere. See [Control What VPN Clients Reach](../../how-to/control-what-vpn-clients-reach/). |
| `panel/site-rules.json` | at the first site-to-site rule or egress choice | The site-to-site rules and each site's egress choice. Owned by root, mode `0600`. |
| `panel/country-rules.json` | when an owner first saves the country rules | The country rule and the listed countries chosen on the Bans page, beneath `COUNTRY_RULE` and `COUNTRIES`. Owned by root, mode `0600`. |
| `panel/country-drops.json` | at the first hourly reading of the country rules' counter | The packets and bytes the country rules dropped so far today, for the daily summary, read from the firewall every hour and as ocpanel stops, so only a crash loses up to an hour of them. |
| `panel/crowdsec.json` | when an owner first saves the CrowdSec card | The CrowdSec settings saved on the Bans page, the bouncer key and the machine password among them, which the panel never shows again. See [Block Attackers With CrowdSec](../../how-to/block-attackers-with-crowdsec/). |
| `panel/blocklist.json` | at the first block | The firewall blocklist: each blocked address or network, when its block lifts, who made it and why. ocpanel's firewall loads it at every start. |
| `panel/alerts.json` | when an admin first saves alerts or a channel | What each admin chose on the Alerts page and where it goes, with the channels' tokens, user keys, signing secrets and webhook URLs and the events each takes, and the mail server an owner saved with its password. Owned by root, mode `0600`. |
| `panel/scan-settings.json` | when an owner or operator first saves the scan settings | How the Firewall page's scans run: the probes a second, the TCP ports tried and how long each probe waits. Owned by root, mode `0600`. |
| `panel/history.json` | at ocpanel's first stop | The dashboard's samples, the Live events and the refused sign-ins cleared from the VPN users page, as the panel saved them when ocpanel last stopped. The next start reads them back, keeping the last `PANEL_HISTORY_HOURS`. It is never in a backup. Owned by root, mode `0600`. |
| `panel/location-checks.json` | when an owner first saves the location checks | Whether the checks are on and how often they look for newer data, as chosen on the Bans page, beneath `LOCATION_CHECKS` and `LOCATION_REFRESH_HOURS`. Owned by root, mode `0600`. |
| `panel/locations.json` | at the first sign-in the location checks learn | What each VPN user's and admin's sign-ins showed: the areas they sign in from, their networks, countries and hours, the devices each VPN user signed in from with when each was first and last seen, their last place, and any vacation. An area is forgotten 180 days after it was last seen, and each account keeps its 50 most recent. Owned by root, mode `0600`. |
| `panel/metrics-tokens.json` | when an owner first makes a metrics token | Each [metrics](../../how-to/read-the-metrics-with-prometheus/) token's name, who made it and when, and a digest of the token, never the token itself. Owned by root, mode `0600`. |
| `panel/quotas.json` | when an owner first sets a data allowance or last day | Each VPN user's and group's data allowance, its period and last day. Owned by root, mode `0600`. |
| `panel/usage.json` | at the first count while any data allowance is set | What each VPN user used, by the hour over the last day and by the day over the last 31 days, when an admin last reset it, and the alerts sent. Owned by root, mode `0600`. |
| `panel/vpn-users.json` | at the first email given to a VPN user, onboarding emailed, portal passkey added or provider account linked | What the panel keeps about each VPN user beside the password file: their email and the other emails their onboarding went to, their [user portal](../../how-to/use-the-admin-panel/#let-vpn-users-help-themselves) passkeys, each with its name, when it was added and last used, and its public key, never a secret, and their linked [identity provider](../../how-to/sign-in-to-the-portal-with-an-identity-provider/) accounts, each with its issuer and subject and when it was linked and last used, with the provider whose groups set their groups. Owned by root, mode `0600`. |
| `panel/setup-links.json` | at the first [setup link](../../how-to/onboard-users-by-email/) sent | Each setup link sent and not yet used: its user, who sent it, when, and when it stops working, with a digest of the link, never the link itself. Owned by root, mode `0600`. |
| `panel/backup/` | at the first [backup](../../how-to/back-up-and-restore-the-server/) made or restore checked | The panel's working directory for backups: a backup made for download until the download ends, a backup on its way in for a restore, and in `staged/` a checked restore waiting for ocpanel's next start, when `ocpanel restore-staged` moves it into place. Owned by root, mode `0700`, and never in a backup itself. |
| `panel/restore-kept/TIME/` | at the start that applies a restore with **Keep copies of replaced files** | The files the restore replaced or removed, by their paths under `/var/lib/ocpanel`, to undo it by hand; the copies of ocserv's password file, one-time password file and `ocserv.conf` it replaced sit under `host/` in it. Never in a backup. |
| `panel/failover/state.json` | when the server founds or joins a failover cluster | Its name in the cluster and the latest term it knows: the term's number, its primary, and how that primary came to be one. Owned by root, mode `0600`. |
| `panel/failover/member.pem`, `panel/failover/member-key.pem` | the same | The member certificate the cluster's CA issued it, which the other members know it by, and its key. Mode `0600`. |
| `panel/failover/ca.pem`, `panel/failover/ca-key.pem` | when the first server founds the cluster | The cluster's own CA, which issues member certificates and nothing else, and its key. The servers share them; mode `0600`. |
| `panel/failover/members.json` | the same | The cluster's members, each with its name, kind, address and certificate's fingerprint. The servers share it. |
| `panel/failover/tokens.json` | at the first join token | The join tokens an owner made that still work, each by a digest of its secret, never the secret. Mode `0600`. |
| `panel/failover/outbox.jsonl` | at a replica's first sign-in | What the replica's sign-ins changed, numbered for the primary to take once: audit lines, admins' sign-ins and mistakes, the portal passkeys VPN users signed in with, the places the location checks recorded, ocserv's bans and the data its sessions used. |
| `panel/failover/taken.json` | when the primary first takes from an outbox | The highest outbox number the primary took from each server. The servers share it. |
| `panel/failover/rotation.json`, `panel/failover/ca-next-key.pem` | while the cluster's CA is replaced | The primary's record of the replacement: the new CA, each member's certificate from it, and whether the new CA is the cluster's yet; and the new CA's key. The servers share them; mode `0600`. |
| `panel/failover/member-next.pem`, `panel/failover/member-next-key.pem` | the same | The server's certificate from the new CA and its key, until they take the place of `member.pem` and `member-key.pem`. Mode `0600`. |
| `panel/failover/kept/term-N-at-T/` | when a server that accepted changes rejoins as a replica | Its own copies of the files its new primary replaced, by the term it rejoined in and the time, in case a change it made never reached the others. |
| `geoip/dbip-country-lite-YYYY-MM.mmdb` | at ocpanel's first start without a MaxMind key, and a newer one each month | DB-IP Country Lite, named by its month, which the country rules read unless a MaxMind key fetched GeoLite2. Each download is checked as a country database before it replaces the one before. See [Block Countries](../../how-to/block-countries/). |
| `geoip/GeoLite2-Country.mmdb` | at the first download with a MaxMind key | MaxMind GeoLite2 Country, which the country rules read instead of DB-IP Country Lite; fetched again once three days old. Mode `0600`. |
| `geoip/maxmind.conf` | when MaxMind accepts a key an owner saves on the Bans page | That MaxMind account ID and license key. Mode `0600`. |
| `geoip/dbip-city-lite-YYYY-MM.mmdb`, `geoip/dbip-asn-lite-YYYY-MM.mmdb` | while the location checks are on, at their first look for data | DB-IP City Lite and ASN Lite, named by their month, which place the addresses the location checks judge and name their networks; a newer month replaces the older. Mode `0600`. |
| `geoip/GeoLite2-City.mmdb`, `geoip/GeoLite2-ASN.mmdb` | the same, while a MaxMind key is set | MaxMind GeoLite2 City and ASN, which the location checks read instead of DB-IP's; fetched again once three days old. Mode `0600`. |

## The witness's files

A failover cluster's witness runs from the ocpanel-witness package on a host of its own; see [Set Up Failover With A Second Server](../../how-to/set-up-failover/#4-add-the-witness).

| Path | Created | Contents |
|---|---|---|
| `/etc/ocpanel/witness.env` | by you, from the witness's join token | The witness's settings: `FAILOVER_NAME`, `FAILOVER_PRIMARY`, `FAILOVER_JOIN_TOKEN` and the timings. Mode `0600`. |
| `/var/lib/ocpanel-witness/panel/failover/` | when the witness joins | Its place in the cluster, as a server keeps its own: `state.json` with the term it granted last, `members.json`, the cluster's `ca.pem`, and its `member.pem` and `member-key.pem`; while the cluster's CA is replaced, also `replacement.json`, with the new CA and the fingerprint of each member's certificate from it, and its own `member-next.pem` and `member-next-key.pem`. Never the cluster CA's key. Mode `0700`. |

## ocserv.conf

A save on the Settings page rewrites only the lines of the options the saved settings give, and removes those of a setting the panel set before and no longer stores, which returns it to ocserv's default. Comments, blank lines, every other option and every section stay as written, and the file the save replaced stays beside it as `ocserv.conf.previous`. ocpanel reloads ocserv when a reload applies the change; a setting that waits for ocserv's restart shows as pending on the Settings page until then.

Authentication, RADIUS, single sign-on, DTLS and the backup servers stay `ocserv.conf`'s own, and the Settings page shows them as it sets them. NAT and intrusion detection read "Not on this host."

## Ownership and modes

ocpanel's service makes `/var/lib/ocpanel` mode `0700` and `/run/ocpanel`, which contains the helper's sockets and the session events, mode `0750`, at each start. Setup makes `/etc/ocpanel` mode `0700`. ocserv runs the session hook as root, and the hook runs your session scripts as root too, so anyone who can write to them can run commands on the host.
