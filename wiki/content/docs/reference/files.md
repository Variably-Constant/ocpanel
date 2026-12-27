---
title: Files
weight: 3
---

ocpanel stores all of its data in one folder. In Docker, this is `/config` in the container. On a Linux host, it is `/var/lib/ocpanel`. The paths on this page are inside this folder, unless they begin with a slash.

- **A new server has only a few of these files.** ocpanel creates a file when it needs it for the first time.
- **Files with passwords, keys or tokens** can be read only by root. The panel never shows their complete contents.
- **Backups** contain these files, except those with a star (*). See [Back Up And Restore The Server](../back-up-and-restore-the-server/).
- **Do not edit files in the folder `panel`** yourself. Change the settings in the panel, or use [variables](../environment-variables/).

A digest is a value from which nobody can calculate the original. If a file contains only the digest of a token, nobody can use the file to sign in.

## VPN users and sessions

| Path | Contents |
|---|---|
| `ocpasswd` | The VPN users with the hashes of their passwords. On a Linux host, `ocserv.conf` sets the path, such as `/etc/ocserv/ocpasswd`. |
| `users.oath` | The keys of the users' authenticator apps. While this file exists, each sign-in needs a code. On a Linux host, `ocserv.conf` sets the path. The files `users.oath.lock` and `users.oath.new` appear for a moment when this file changes. |
| `config-per-user/`, `config-per-group/` | The settings of single users and groups, with one file for each. On a Linux host, `ocserv.conf` sets the paths. |
| `sessions/`* | The sessions that the server saves so that [users stay signed in through a restart](../keep-users-signed-in-through-a-restart/). |
| `panel/vpn-users.json` | The email addresses, passkeys and linked company accounts of the VPN users. |
| `panel/setup-links.json` | The digests of the setup links that were sent by email and not used yet. |
| `panel/quotas.json` | The data allowances and last days. |
| `panel/usage.json` | How much data each user used in the last 31 days. |
| `panel/scim-directories.json` | The directories that create and remove VPN users, with the digests of their tokens. |
| `panel/device-check.json` | The groups that need a compliant device. |
| `panel/device-results.json` | What Microsoft reported about each device in the last 24 hours. |

## Admins and settings

| Path | Contents |
|---|---|
| `panel/admins.json` | The admins with the hashes of their passwords, their authenticator keys, passkeys and linked company accounts. |
| `panel/api-tokens.json` | The digests of the tokens for the [REST API](../use-the-rest-api/). |
| `panel/identity_providers.json` | The identity providers and LDAP directories with their secrets, and which of their groups give which rights. |
| `panel/settings.env` | The settings that owners saved in the panel. |
| `panel/settings-record` | Only on a Linux host: the settings with which ocserv started the last time. The panel shows with it which settings still need a restart. |
| `panel/servers.json` | The [other servers](../manage-several-servers/) that you manage from this panel, with their tokens. |
| `panel/alerts.json` | Which alerts each admin gets, the channels with their tokens, and the mail server with its password. |
| `panel/notifications.jsonl`, `panel/notification-marks.json` | The messages behind the bell of the panel, and which ones each admin has read. Each server has its own. |

## Apps in the portal

| Path | Contents |
|---|---|
| `panel/web-apps.json` | The web apps. |
| `panel/ssh-hosts.json`, `panel/rdp-desktops.json`, `panel/vnc-desktops.json`, `panel/file-shares.json` | The SSH hosts, RDP desktops, VNC desktops and file shares. |
| `panel/ssh-known-hosts.json`, `panel/rdp-known-certificates.json`, `panel/vnc-known-keys.json`, `panel/file-known-hosts.json` | The keys and certificates of these computers that users accepted. |
| `panel/app-images/` | The icons and preview pictures that you uploaded. |
| `panel/oidc-clients.json` | The apps that [use the portal for the sign-in](../sign-in-to-apps-with-the-portal/), with the digests of their secrets. |
| `panel/oidc-signing-keys.json` | The keys with which the portal signs its tokens for these apps. |
| `panel/oidc-subjects.json` | The random ID that these apps get for each user. |

## Certificates

| Path | Contents |
|---|---|
| `certs/client-ca.pem`, `certs/client-ca-key.pem` | The CA for the [certificates of VPN users](../sign-in-with-certificates/) and its key. |
| `certs/client-ca-next.pem`, `certs/client-ca-next-key.pem` | The new CA while you replace the old one. |
| `certs/client-ca-bundle.pem` | All CAs whose certificates the VPN server accepts at the moment. |
| `certs/client-crl.pem`, `certs/client-revoked/` | The list of revoked certificates, and the certificates themselves. ocpanel writes the list again each day. |
| `certs/device-ca.pem` | The CA for the certificates of your users' devices, without its key. |
| `panel/client-certificates.json` | The certificates that ocpanel created for VPN users, without their keys. |

These files exist only in Docker, if you did not provide your own certificate:

| Path | Contents |
|---|---|
| `certs/ca.pem`, `certs/ca-key.pem` | The CA of the container and its key. Clients that do not check the pin need `ca.pem`. |
| `certs/server-cert.pem`, `certs/server-key.pem` | The certificate of the VPN server and its key. The key stays the same when the certificate is renewed. |
| `certs/ca-next.pem`, `certs/ca-next-key.pem`, `certs/ca-next-given` | The new CA while you replace the old one, and the users who already received it. |
| `certs/server-cert-next.pem`, `certs/server-key-next.pem` | The new key of the VPN server until you switch to it. |
| `certs/.generated` | A note with which the container recognizes its own certificate. It never changes a certificate that you provided. |
| `panel/tls/cert.pem`, `panel/tls/key.pem` | The certificate of the panel and its key. |
| `panel/tls/apps.pem` | The certificates for the names of web apps. |

## Firewall and protection

| Path | Contents |
|---|---|
| `panel/firewall-policy.json` | The firewall rules and the draft. |
| `panel/site-rules.json` | Which sites send their internet traffic through the server. |
| `panel/ipsec.json` | The IPsec tunnels with their keys. |
| `panel/domain-addresses.json`* | The addresses of the domain names in the firewall rules. |
| `panel/domain-routes.json`* | The addresses of these domain names that clients get as routes. |
| `panel/blocklist.json` | The blocked addresses and networks. |
| `panel/country-rules.json` | The country rule and its countries. |
| `panel/country-drops.json` | How many packets the country rule dropped today. |
| `panel/crowdsec.json` | The connection to CrowdSec with its key and password. Each server has its own. |
| `panel/cloudflare-ranges.json` | The networks of Cloudflare, if the panel is behind its proxy. |
| `panel/guard.json` | The data of the [attack protection](../stop-password-attacks/): known networks, providers and browsers of each account, failed sign-ins, locks and lockdowns. |
| `panel/location-checks.json` | The settings of the location checks. |
| `panel/locations.json` | The usual places, networks, times and devices of each account, and its vacation. |
| `panel/scan-settings.json` | The settings for the network scan on the page **Firewall**. |
| `panel/ids-mutes.json` | The rules of [Suricata](../detect-intrusions-with-suricata/) that you muted. |
| `ids/`* | The downloaded rules for Suricata. |
| `camouflage-secret` | Only in Docker: the secret for [camouflage](../hide-the-server-with-camouflage/). |
| `geoip/` | The databases of countries, places and networks, and in `maxmind.conf` your MaxMind key. A backup contains the databases only if you choose this. |

## Logs and monitoring

| Path | Contents |
|---|---|
| `panel/audit.log` | The [audit log](../read-the-audit-log/), with one entry on each line. It never contains passwords or keys. |
| `panel/history.json`* | The charts of the dashboard and the live events. ocpanel writes this file when it stops. |
| `panel/metrics-tokens.json` | The digests of the tokens for the metrics. |
| `panel/siem-destinations.json` | The systems to which ocpanel [sends its logs](../stream-logs-to-a-siem/), with their tokens. |
| `panel/siem-<number>.queue`* | The events that such a system has not received yet. |

## Backups

| Path | Contents |
|---|---|
| `panel/backup/`* | A backup while you download or upload it, and in `staged/` a backup that will be restored at the next start. |
| `panel/restore-kept/<time>/`* | Copies of the files that a restore replaced. You can delete them when the server works. |

## Failover

These files exist only on the servers of a [failover cluster](../set-up-failover/).

| Path | Contents |
|---|---|
| `panel/failover/state.json` | The name of this server in the cluster, and which server is the primary. |
| `panel/failover/members.json` | The servers of the cluster. |
| `panel/failover/member.pem`, `panel/failover/member-key.pem` | The certificate with which this server proves its identity to the others, and its key. |
| `panel/failover/ca.pem`, `panel/failover/ca-key.pem` | The CA for these certificates and its key. |
| `panel/failover/rotation.json`, `panel/failover/ca-next-key.pem`, `panel/failover/member-next.pem`, `panel/failover/member-next-key.pem` | The new CA and certificates while you replace the old ones. |
| `panel/failover/tokens.json` | The digests of join tokens that still work. |
| `panel/failover/outbox.jsonl`, `panel/failover/taken.json` | What happened on a replica and still has to be sent to the primary, for example sign-ins. |
| `panel/failover/kept/` | Copies of files that a server had before it became a replica. |
| `panel/peer-sessions/<server>/`* | Copies of the saved sessions of the other servers. |

## Your own files

These files do not exist until you create them:

| Path | Contents |
|---|---|
| `ocserv-extra.conf` | Only in Docker: your own options for ocserv. See [Customize ocserv](../customize-ocserv/). |
| `ocserv.conf` | Only in Docker: your complete configuration, if you use `POWER_USER=true`. |
| `hooks/connect.sh`, `hooks/disconnect.sh` | Only in Docker: [your scripts](../run-a-script-when-a-client-connects/) for connections. |
| `*.legacy` | Only in Docker: your old files from an image before version 2.0. |

Your scripts run as root. Make sure that only trusted people can change them, because whoever can change them controls the server.

## Files outside this folder

{{< tabs >}}
{{< tab name="Docker" >}}
| Path | Contents |
|---|---|
| `/run/ocserv/ocserv.conf` | The configuration that the container wrote when it started. |
| `/run/ocserv/<name of the server>.xml` | The profile for the clients of Cisco, if you use camouflage or backup servers. |

This command shows the configuration:

```bash
docker exec openconnect cat /run/ocserv/ocserv.conf
```

If you set `PUID` and `PGID`, the container gives all files in `/config` to this user and group each time it starts.
{{< /tab >}}
{{< tab name="Linux host" >}}
| Path | Contents |
|---|---|
| `/etc/ocpanel/ocpanel.env` | The settings of ocpanel. Restart ocpanel after you changed this file. |
| `/etc/ocserv/ocserv.conf` | The configuration of ocserv. [How The Configuration Is Built](../how-the-configuration-is-built/) explains which lines ocpanel changes. |
| `/etc/ocserv/ocserv.conf.before-ocpanel` | A copy of this file from before you installed ocpanel. |
| `/etc/ocserv/ocserv.conf.previous` | A copy of this file from before the last change in the panel. |
| `/run/ocpanel/` | Files that ocpanel needs only while it runs. |
| `/etc/ocpanel/witness.env` | Only on a witness: its settings. |
| `/var/lib/ocpanel-witness/` | Only on a witness: its data. The key of the cluster's CA is never on a witness. |
{{< /tab >}}
{{< /tabs >}}
