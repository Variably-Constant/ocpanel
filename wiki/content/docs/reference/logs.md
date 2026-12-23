---
title: Logs
weight: 5
---

ocpanel and ocserv write to the host's system log. On a systemd host, `journalctl -u ocpanel` shows ocpanel's lines, and `journalctl -u ocserv` shows ocserv's with the session hook's among them. On an OpenRC host both go to syslog, tagged `ocpanel` and `ocserv`, which Alpine writes to `/var/log/messages`. The helper follows ocserv's log for failed sign-ins and bans: the journal of the unit `PANEL_OCSERV_SERVICE` names, `ocserv` unless set, or `/var/log/messages` on OpenRC; `PANEL_OCSERV_LOG` names another syslog file.

After the system log's own stamp, ocpanel's lines and the session hook's read `[<time>] [<LEVEL>] [<source>] <message>`:

- The time is the host's, with its zone's abbreviation: in the zone `TZ` names or `/etc/localtime` sets, or else UTC.
- The level is `INFO`, `WARN` or `ERROR`.
- The source names what wrote the line: `panel` for the service's start and stop, `helper` for the root helper, `web` for the web process and how the portal's terminals and desktops end, `audit` for each line of the audit log (`INFO` for what was allowed, `WARN` for what was refused), `failover` and `witness` for failover, and `session` for the session hook in ocserv's log.

`LOG_COLOR`, `auto` unless set, colors only a terminal, so the system log gets plain lines. ocserv's own lines keep ocserv's shape.

Filter on the level in the line, not on syslog's priority. On OpenRC, ocpanel's service logs its standard output at `daemon.info` and its standard error at `daemon.err`. `WARN` and `ERROR` lines go to standard error, and so do some `INFO` lines, such as the helper's location database downloads. On Alpine every line from the session hook is at `daemon.err`.

## Start-up

ocpanel's first start, from the host tests (their host names are container ids). On Debian:

```text
2026-12-09T04:06:54+00:00 c34daf9672cf ocpanel[258]: [2026-12-09 04:06:54 UTC] [INFO ] [audit]      {"time":"2026-12-09T04:06:53Z","actor":"admin","from":"local","action":"admin.bootstrap","result":"allowed","detail":"first admin created as owner with a one-time password"}
2026-12-09T04:06:54+00:00 c34daf9672cf ocpanel[258]: [2026-12-09 04:06:54 UTC] [INFO ] [panel]      made the CA for VPN users' client certificates, /var/lib/ocpanel/certs/client-ca.pem
2026-12-09T04:06:54+00:00 c34daf9672cf ocpanel[258]: [2026-12-09 04:06:54 UTC] [INFO ] [panel]      following ocserv's log, the journal of ocserv
2026-12-09T04:06:54+00:00 c34daf9672cf ocpanel[258]: [2026-12-09 04:06:54 UTC] [INFO ] [panel]      helper listening on /run/ocpanel/helper.sock
2026-12-09T04:06:54+00:00 c34daf9672cf ocpanel[298]: [2026-12-09 04:06:54 UTC] [INFO ] [panel]      web process running as uid 999, connected to helper 1.1.0
2026-12-09T04:06:54+00:00 c34daf9672cf ocpanel[298]: [2026-12-09 04:06:54 UTC] [INFO ] [panel]      serving https on port 8443
```

On Alpine:

```text
Dec  9 04:08:19 4ce4439eb5a8 daemon.info ocpanel: [2026-12-09 04:08:19 UTC] [INFO ] [audit]      {"time":"2026-12-09T04:08:18Z","actor":"admin","from":"local","action":"admin.bootstrap","result":"allowed","detail":"first admin created as owner with a one-time password"}
Dec  9 04:08:19 4ce4439eb5a8 daemon.info ocpanel: [2026-12-09 04:08:19 UTC] [INFO ] [panel]      made the CA for VPN users' client certificates, /var/lib/ocpanel/certs/client-ca.pem
Dec  9 04:08:19 4ce4439eb5a8 daemon.info ocpanel: [2026-12-09 04:08:19 UTC] [INFO ] [panel]      following ocserv's log, /var/log/messages
Dec  9 04:08:19 4ce4439eb5a8 daemon.info ocpanel: [2026-12-09 04:08:19 UTC] [INFO ] [panel]      helper listening on /run/ocpanel/helper.sock
Dec  9 04:08:19 4ce4439eb5a8 daemon.info ocpanel: [2026-12-09 04:08:19 UTC] [INFO ] [panel]      web process running as uid 101, connected to helper 1.1.0
Dec  9 04:08:19 4ce4439eb5a8 daemon.info ocpanel: [2026-12-09 04:08:19 UTC] [INFO ] [panel]      serving https on port 8443
```

| Line | Meaning |
|---|---|
| `[panel] first admin '<name>' created as owner; one-time password: ...` | The first start's admin and the password it must replace at its first sign-in. It is shown only here and never written to a file. |
| `[panel] made the CA for VPN users' client certificates, <file>` | The first start made the CA the Keys and certificates page issues from; see [Sign In With Certificates](../../how-to/sign-in-with-certificates/). |
| `[panel] following ocserv's log, <where>` | Where the helper reads ocserv's lines for failed sign-ins and bans. |
| `[panel] helper listening on <socket>` | The root helper is up. |
| `[panel] web process running as uid <n>, connected to helper <version>` | The unprivileged web process started and reached the root helper. |
| `[panel] serving https on port <port>` | The panel is up. |
| `[panel] serving the VPN user portal on port <port>` | The user portal is up. |
| `[panel] helper stopping on SIGTERM; the dashboard and Live events are saved for the next start` | The service stopped. |
| `[audit] {...}` | An audited action, one JSON object a line, as the Audit page lists it. |
| `[helper] try <n> of a message of <alerts> to <admin>'s <kind> channel failed: ...` | `WARN`: an alert could not go out, for the reason given. It is tried again after a minute and after ten minutes, and the Alerts page shows the last try's reason; see [Get Alerts](../../how-to/get-alerts/#how-alerts-go-out). |
| `[helper] location databases: downloaded <copy>` | The location checks fetched newer city or network data; see [Check Where Sign-ins Come From](../../how-to/check-where-sign-ins-come-from/). |
| `[helper] following ocserv's log, <where>, ended (exit status: <n>); following it again in 1 s` | `WARN`: the helper lost ocserv's log, as when ocserv restarts, and reads it again. |
| any other `WARN` line from `helper` or `web` | Something the panel could not do, and why. |

## Sessions

The session hook writes an `INFO` line from `session` when a client connects and another when it disconnects, in ocserv's log. On Debian:

```text
2026-12-09T04:07:19+00:00 c34daf9672cf ocserv[656]: [2026-12-09 04:07:19 UTC] [INFO ] [session]    user alex connected from 127.0.0.1, VPN address 192.168.99.236, device vpns0
2026-12-09T04:07:22+00:00 c34daf9672cf ocserv[669]: [2026-12-09 04:07:22 UTC] [INFO ] [session]    user alex disconnected after 3 s, 0 bytes in, 352 bytes out
```

On Alpine:

```text
Dec  9 04:08:40 4ce4439eb5a8 daemon.err ocserv: [2026-12-09 04:08:40 UTC] [INFO ] [session]    user alex connected from 127.0.0.1, VPN address 192.168.99.236, device vpns0
Dec  9 04:08:57 4ce4439eb5a8 daemon.err ocserv: [2026-12-09 04:08:57 UTC] [INFO ] [session]    user alex disconnected after 17 s, 0 bytes in, 448 bytes out
```

The connect line names the user, the client's own address, its tunnel addresses and its tun device. The disconnect line gives the session's length and traffic.

The hook writes a `WARN` line from `session` for each of these:

| Line | Meaning |
|---|---|
| `refused user <name> from <address>: <env file> cannot be read` | The hook could not read ocpanel's environment, `/etc/ocpanel/ocpanel.env` unless `OCPANEL_ENV_FILE` names another, so it refuses every client. |
| `refused user <name> from <address>: <network> is on the admin panel's blocklist` | The client's address is blocked. A blocklist that cannot be read refuses every client, with the reason. |
| `refused user <name> from <address>: <name> has used all of <allowance>, from <where it is set>` | One of the user's [data allowances](../../how-to/set-data-allowances-and-last-days/) is used up. |
| `refused user <name> from <address>: <name>'s last day, <day>, from <where it is set>, has passed` | The user's last day has passed. |
| `refused user <name> from <address>: the location checks scored the sign-in <score> of 100: <reasons>` | The location checks find the sign-in implausible. |
| `user <name> from <address>: unusual for the location checks, scored <score> of 100: <reasons>` | An unusual sign-in, let in. |
| `user <name> from <address>: let in without a location check, which could not run: <why>` | The check could not run, so the client was let in; Live events also shows the sign-in as unchecked. |
| `the firewall policy could not take in this session, so it is refused` | The session's addresses could not join the firewall policy's user and group sets, so a rule naming the user or one of their groups would miss the session. At disconnect the line is `the firewall policy did not take in this disconnect`. |
| `the admin panel did not record this connect` or `... disconnect` | The session goes on, and Live events misses it. |

ocserv asks again after a wrong password, three tries in all, and refuses the sign-in after the third wrong password or after a wrong code:

```text
2026-12-05T09:06:12+00:00 211a0626cf18 ocserv[382]: plain-auth: error authenticating user 'alex'
2026-12-05T09:06:12+00:00 211a0626cf18 ocserv[487]: worker[alex]: 127.0.0.1 worker-auth.c:1745: failed authentication for 'alex'
```

The worker's `failed authentication for '<name>'` is the line the helper counts as a failed sign-in. A wrong code appears as `plain-auth: OTP auth failed for '<name>'`. Every wrong password adds to the client address's ban score, including the ones ocserv asks again for, which leave no line in the log.

## Levels

`log-level` in ocserv.conf sets how much ocserv writes: `1` basic, `2` info, `3` debug, `4` HTTP requests, `8` sensitive data, `9` TLS. ocpanel's own lines and the session hook's do not depend on it.
