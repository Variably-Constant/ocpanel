---
title: Logs
weight: 4
---

The log shows what the server does and why something does not work. This page explains where you find it and what the most important lines mean.

## Show the log

{{< tabs >}}
{{< tab name="Docker" >}}
All parts of the server write to the log of the container:

```bash
docker logs openconnect
```

To see new lines at the moment they are written, use `docker logs -f openconnect`.
{{< /tab >}}
{{< tab name="Linux host" >}}
ocpanel and ocserv write to the system log. These commands show each one:

```bash
sudo journalctl -u ocpanel
sudo journalctl -u ocserv
```

To see new lines at the moment they are written, add `-f`. The lines about connections and disconnections are in the log of ocserv. If you use the intrusion detection, `sudo journalctl -u ocpanel-ids` shows the messages of Suricata.

On Alpine, all these lines are in the file `/var/log/messages`.
{{< /tab >}}
{{< /tabs >}}

## How to read a line

```text
[2026-12-25 21:30:48 UTC] [INFO ] [panel]      serving https on port 8443
```

- **The time** is in the time zone of the server. The variable `TZ` changes it.
- **The level** shows how important the line is. `INFO` is normal information. `WARN` means that something does not work or was refused. `ERROR` means that the server or a part of it stopped.
- **The source** shows which part of the server wrote the line.

On a Linux host, the system log writes its own time and name in front of each line. The lines of ocserv itself have a different format there.

| Source | Subject of the messages |
|---|---|
| `entrypoint` | Only in Docker: the start of the container and its settings. |
| `ocserv` | Only in Docker: the messages of the VPN server. |
| `session` | Connections, disconnections and refused connections. |
| `panel` | The start and the stop of ocpanel. |
| `helper` | Alerts that could not be sent, downloaded databases, and what ocpanel could not do. |
| `web` | The web pages, and the end of terminals, desktops and file pages in the portal. |
| `audit` | Each entry of the [audit log](../read-the-audit-log/). |
| `tunnels` | IPsec tunnels that start or stop to work. |
| `strongswan` | Only in Docker: the messages of strongSwan, which makes the IPsec tunnels. |
| `failover`, `witness` | The failover cluster. |
| `ids` | The [intrusion detection with Suricata](../detect-intrusions-with-suricata/). On a Linux host, these messages are in the log of the service `ocpanel-ids`. |
| `log-relay` | Only in Docker: failed sign-ins or bans that could not be passed to the panel. |

## Lines at the start

| Line | Meaning |
|---|---|
| `[panel] first admin '<name>' created as owner; one-time password: ...` | The password for your first sign-in to the panel. ocpanel shows it only once and does not store it. |
| `[panel] helper listening on ...` | The first part of ocpanel runs. |
| `[panel] web process running as uid <n>, connected to helper <version>` | The second part of ocpanel runs. The line shows the version. |
| `[panel] serving https on port <port>` | You can open the panel now. |
| `[panel] serving the VPN user portal on port <port>` | Users can open the portal now. |
| `[panel] helper stopping on SIGTERM; ...` | ocpanel stops because someone stopped the service or the container. |
| `[panel] made the CA for VPN users' client certificates, <file>` | ocpanel created the CA for [certificates of VPN users](../sign-in-with-certificates/). |
| `[panel] following ocserv's log, <where>` | Only on a Linux host: ocpanel reads failed sign-ins and bans from this log. |

### Only in Docker

When the container starts, it also shows its settings:

| Line | Meaning |
|---|---|
| `created a private CA ...`, `created a server certificate ...` | You did not provide a certificate, so the container created its own. |
| `reissued the self-signed server certificate because ...` | The container renewed its certificate. The key and the pin stay the same. |
| `server key pin for clients: ...` | The pin that OpenConnect clients need for `--servercert`. |
| `camouflage: made a secret and kept it in ...` | [Camouflage](../hide-the-server-with-camouflage/) is on, and the container created the secret. |
| `country rules: a new server blocks IR, KP; ...` | The new server [blocks these countries](../block-countries/). |
| `configuration: ...` | The path of the configuration that ocserv uses. |
| `listening on ...` | The ports of the VPN. |
| `tunnel: ...` | The tunnel mode, the networks of the VPN and the DNS servers. |
| `limits: ...` | The number of clients and sessions. |
| `firewall: ...` | Whether the firewall uses nftables or iptables, and its settings. |
| `panel: https://<name>:<port>` | The address of the panel. The lines after it show how admins can sign in. |
| `downloaded MaxMind GeoLite2 Country` | The container downloaded a new database of countries. |
| `MaxMind GeoLite2 was not downloaded, ...` | The download failed. The container uses the database it has. |

If the server does not start, see [The Server Does Not Start](../the-server-does-not-start/).

### With intrusion detection

If you use the [intrusion detection with Suricata](../detect-intrusions-with-suricata/), the log also shows these lines. On a Linux host, they are in the log of the service `ocpanel-ids`.

| Line | Meaning |
|---|---|
| `Suricata <version> watches the tunnels' traffic, ...` | Suricata starts. It reports attacks, but does not block anything. |
| `Suricata <version> checks the tunnels' packets before they pass, ...` | Suricata starts. It reports attacks, and also blocks the kinds of attacks that you have chosen. |
| `ET Open <version> downloaded and checked: ...` | Suricata has new rules. |
| `Suricata: ... no rules were loaded!` | This is normal at the first start, because the rules are still being downloaded. |
| `Suricata: ... (will keep trying)` | This is normal. Suricata started before the panel and connects to it a moment later. |

### With failover

| Line | Meaning |
|---|---|
| `failover: <name> joined the cluster of <address>` | The server joined the cluster. |
| `failover: <name> is in no cluster; ...` | The server does not belong to a cluster yet. Create a join token on its page **Failover** to start one. |
| `failover: took <n> shared files from <name>, the primary` | The replica copied the settings of the primary before it started. |
| `ocpanel failover-start: the join failed: ...` | The primary refused the server. The line shows the reason. In Docker, the container then stops. |
| `ocpanel failover-start: the pull before start failed, ...` | The replica could not copy the settings of the primary. It starts with the settings it has. |
| `... syncing waits because <name> runs ...` | The two servers have different versions. The line shows which one you have to update. See [Upgrade Without Downtime](../upgrade-without-downtime/). |

## Lines about connections

Each connection and each disconnection has a line:

```text
[2026-12-09 04:07:19 UTC] [INFO ] [session]    user alex connected from 127.0.0.1, VPN address 192.168.99.236, device vpns0
[2026-12-09 04:07:22 UTC] [INFO ] [session]    user alex disconnected after 3 s, 0 bytes in, 352 bytes out
```

If the server refuses a user after the sign-in, the line begins with `refused user <name> from <address>:`. The rest of the line is the reason:

| Reason | Meaning |
|---|---|
| `<network> is on the admin panel's blocklist` | The address is [blocked](../ban-and-block-addresses/). |
| `<name> is locked`, `<name> is not a VPN user` | The user has a valid certificate, but you locked or removed the user. |
| `<name> has used all of <allowance>, ...` | The user used all of their [data allowance](../set-data-allowances-and-last-days/). |
| `<name>'s last day, <day>, ... has passed` | The last day of the user is over. |
| `the location checks scored the sign-in <score> of 100: ...` | The user signed in from an [unusual place](../check-where-sign-ins-come-from/). |
| `the group <group> needs a compliant device: ...` | The [device check](../require-a-compliant-device/) refused the device. |
| `the group <group> needs a compliant device, and the device could not be checked: ...` | ocpanel could not ask Microsoft about the device. |
| `<file> cannot be read` | Only on a Linux host: the script for connections cannot read `/etc/ocpanel/ocpanel.env`. The server refuses all clients until you correct this. |

These lines are warnings. The user is connected, unless the table shows something else:

| Line | Meaning |
|---|---|
| `user <name> ...: unusual for the location checks, scored <score> of 100: ...` | The sign-in was unusual but not unusual enough to refuse it. |
| `user <name> ...: let in without a location check, which could not run: ...` | The location check did not work for this sign-in. |
| `user <name> ...: the device check could not run: ...` | The device check did not work, but the user does not need a compliant device. |
| `the firewall policy could not take in this session, so it is refused` | The server refused the connection, because it could not apply the firewall rules to it. |
| `the admin panel did not record this connect` | The connection is missing on the page **Live events**. |

### Failed sign-ins

| Line | Meaning |
|---|---|
| `failed authentication for '<name>'` | A sign-in failed. The client asks for the password up to three times. This line appears after the last try. |
| `plain-auth: error authenticating user '<name>'` | The password was wrong. |
| `plain-auth: OTP auth failed for '<name>'` | The one-time code was wrong. |
| `added IP '<address>' (with score <n>) to ban list, ...` | ocserv banned the address. |

Each wrong password adds points to the address, including the first two tries, which are not in the log.

## Other warnings of ocpanel

| Line | Meaning |
|---|---|
| `[helper] try <n> of a message of <alerts> to <admin>'s <kind> channel failed: ...` | An [alert](../get-alerts/#when-a-message-does-not-arrive) could not be sent. ocpanel tries three times. |
| `[helper] the location database download failed: ...` | ocpanel uses the location data it has, and tries again later. |
| `[helper] following ocserv's log, <where>, ended ...` | Only on a Linux host: this happens when ocserv restarts. ocpanel reads the log again after a second. |
| `[helper] another program removed ocpanel's firewall rules; ...` | Only on a Linux host: ocpanel has loaded its rules again and restarts. The [security model](../security-model/#if-your-linux-host-has-a-firewall-of-its-own) explains how you can prevent this. |
| `[tunnels] the IPsec tunnel <name> is down: <reason>` | An [IPsec tunnel](../connect-a-gateway-with-ipsec/) does not work. When it works again, there is a line with `is up`. |

## Get more or fewer lines

The log level sets how much ocserv writes. In the panel, open **Settings**, select the tab **Tunnel and firewall**, and change **Log level**. You can also use the variable `LOG_LEVEL` in Docker, or the line `log-level` in `ocserv.conf` on a Linux host:

| Level | What ocserv writes |
|---|---|
| `1` | Only basic information. |
| `2` | Normal information. |
| `3` | Details that help you to find an error. |
| `4` | Also the requests of the clients. |
| `8` | Also secret data. Do not use this level on a server with real users. |
| `9` | Also details of the TLS encryption. |

The log level does not change the lines of the other sources.

If you filter the log with another program, use the level in the line itself, such as `WARN`. On Alpine, the priority of the system log is often `err` also for normal lines.
