---
title: Customize ocserv
weight: 8
---

On a plain host ocserv.conf is yours. ocpanel changes only what its Settings page saves, and the lines `ocpanel setup` adds: its session hook as `connect-script` and `disconnect-script`, and `use-occtl = true` when the file did not have it.

## The Settings page

With the [admin panel](../use-the-admin-panel/), owners change ocserv's settings on **Settings**. Each group of settings is a tab, shown as an icon in the bar at the top of the page; an icon's tooltip names its tab, and the tab opens headed by the same name. The tabs cover DNS, the [web proxy](../hand-clients-a-proxy-auto-config-file/), messages, connection limits and timeouts, bans, the PROXY protocol and drain time for a [load balancer](../run-several-servers-behind-a-load-balancer/), the [groups offered](../offer-groups-at-sign-in/) at sign-in, the [tunnel](../tunnel-only-some-networks/) and firewall, the [metrics](../read-the-metrics-with-prometheus/), [backups](../back-up-and-restore-the-server/), and how [data allowances](../set-data-allowances-and-last-days/) count. A tab chosen while the open one has changes not yet saved asks whether to save them first.

How VPN users [sign in](../sign-in-with-certificates/), [RADIUS and single sign-on](../sign-in-with-radius-or-oidc/), DTLS and the [backup servers](../give-clients-backup-servers/) stay ocserv.conf's own: the page shows them as ocserv.conf sets them. NAT and intrusion detection read **Not on this host**.

A save rewrites in ocserv.conf only the lines of the options the panel saves, keeps comments, blank lines and every other line, and keeps the file it replaces as `ocserv.conf.previous`. What ocserv takes with a reload applies at once, with users still connected; the rest, such as the tunnel settings, shows as waiting until ocserv restarts, which owners do from the page. The panel keeps the values it saved in `/var/lib/ocpanel/panel/settings.env`, so a hand edit to one of those options in ocserv.conf is replaced at the next save.

## By hand

Edit ocserv.conf for anything else. ocserv's [manual](https://ocserv.openconnect-vpn.net/ocserv.8.html) lists every option. Most changes load with users still connected:

```bash
sudo occtl reload
```

The rest need a restart, which ends every session:

```bash
sudo systemctl restart ocserv
```

## Per-user and per-group settings

A group's settings override the server's. ocserv reads a user's group file and then their own: routes, DNS servers, NetBIOS name servers, split DNS domains, networks kept out of the tunnel and the networks behind a site router add up across the two, and every other setting in the user's file overrides the group's. The server's routes, DNS servers and other lists apply only when neither file sets any.

ocserv reads the files from the directories that `config-per-group` and `config-per-user` name in ocserv.conf, and the panel saves them there. Without those options it shows no group or user settings; [Manage Users](../manage-users/#put-users-in-groups) shows how to set them.

### In the admin panel

On **Groups**, **Change settings** opens a group's settings, and on **VPN users** a user's name opens theirs, in four tabs. **Addresses and routes** has routes, whether traffic is restricted to them, networks kept out of the tunnel and the ports a user may reach, with a user's fixed VPN addresses and the networks behind a user that is a site router, or a group's own address pool. **DNS** has DNS servers, split DNS, sending every query through the tunnel and a NetBIOS name server. **Speed and traffic** has the bandwidth limits, packet priority, MTU and TCP only. **Sessions** has session limits, timeouts, keepalive, dead peer detection, traffic reports and keeping a session on one address. Each tab saves its own fields and keeps the others, and each empty field shows the value it inherits. ocserv reads the settings when a user next connects.

A user's page has a fifth tab, **What sessions get**. For each group the user signs in with, it lists the routes, networks kept out, DNS servers, split DNS domains and NetBIOS name servers a session gets, and where each comes from: the group, the user's own settings, the site rules or the server. With `append-routes = true` the server's routes follow a session's own, and with `expose-iroutes = true` the networks behind every other site router join them; the tab shows both.

![The Addresses and routes tab of a group's settings after saving: two routes of its own, and empty fields whose hints show the server's values](/images/panel/group-routes.png)

A group's own address pool must be a private network that overlaps the server's pool and every other group's pool nowhere. The panel admits it to the admin panel and the user portal within seconds; translate it in the host's own firewall, as you do the server's pool.

### From the command line

Each file is named after a user or group and contains options such as:

```text
# /etc/ocserv/config-per-user/alice
route = 10.10.0.0/16
max-same-clients = 1
explicit-ipv4 = 192.168.255.50
```

The options allowed there are listed in ocserv's [manual](https://ocserv.openconnect-vpn.net/ocserv.8.html) under `config-per-user`.

## Connection hooks

ocpanel's session hook is ocserv's `connect-script` and `disconnect-script`. When ocserv.conf named scripts of its own before `ocpanel setup`, the hook runs them after its own checks, with the same environment, and a connect script that exits non-zero refuses the session. `/etc/ocpanel/ocpanel.env` keeps their paths as `OCPANEL_CONNECT_SCRIPT` and `OCPANEL_DISCONNECT_SCRIPT`, and the hook reads that file at every session, so setting either one adds or changes a script from the next session on. Removing ocpanel puts them back into ocserv.conf.

A script runs as root and must be executable: one that is not refuses every connection. It gets ocserv's variables: `USERNAME`, `GROUPNAME`, `IP_REAL` (the client's address), `IP_REMOTE` and `IPV6_REMOTE` (its VPN addresses), `DEVICE`, and on disconnect `STATS_BYTES_IN`, `STATS_BYTES_OUT` and `STATS_DURATION`. ocserv from ocpanel's own packages also sets `AUTH_METHOD`, how the session signed in: `plain` for a password, `radius`, `oidc`, `certificate`, or `certificate+plain` or `certificate+radius` when a certificate and a password were both required.

```sh
#!/bin/sh
# /etc/ocserv/connect.sh
logger -t vpn "$USERNAME connected from $IP_REAL"
```

Make it executable with `sudo chmod 755 /etc/ocserv/connect.sh`, and set its line in `/etc/ocpanel/ocpanel.env`, which `ocpanel setup` wrote:

```bash
OCPANEL_CONNECT_SCRIPT='/etc/ocserv/connect.sh'
```
