---
title: How The Configuration Is Built
weight: 2
---

The VPN server ocserv reads all of its settings from one file, `ocserv.conf`. This page explains who writes this file and what happens if you set the same option in two places. This is different in Docker and on a Linux host.

## In Docker

The container writes a new `ocserv.conf` each time it starts, from your current settings. The file is `/run/ocserv/ocserv.conf`. Do not change it yourself, because the next start replaces it.

### Which setting applies

The settings come from four places. If you set the same option in more than one place, the place further down in this list has priority:

1. The defaults of the image, and the settings that owners saved in the panel on the page **Settings**.
2. The variables of the container, such as `MAX_CLIENTS` or `DNS_SERVERS`.
3. The file `/config/ocserv-extra.conf`.
4. The variables that begin with `OCSERV_CONF_`. If such a variable is empty, the option is removed.

For example, you set these variables:

```text
DNS_SERVERS=9.9.9.9,1.1.1.1
OCSERV_CONF_MAX_CLIENTS=500
```

And your `/config/ocserv-extra.conf` contains these lines:

```text
dns = 192.168.1.1
max-clients = 64
```

ocserv then uses `192.168.1.1` as its only DNS server, because the file has priority over the variable `DNS_SERVERS`. It allows 500 clients, because `OCSERV_CONF_MAX_CLIENTS` has priority over the file.

If you set `POWER_USER=true`, the container does not write `ocserv.conf`. ocserv then reads your own file `/config/ocserv.conf`. Only the variables for the firewall, the certificates and the owner of the files still have an effect.

### What happens when the container starts

1. The container checks all variables. If a value is not valid, it stops and shows the name of the variable.
2. It checks whether it can use IPv6, and whether it has to use nftables or legacy iptables.
3. If you did not provide a certificate, it creates its own CA and a certificate for the server. If its certificate expires soon, it renews it.
4. It writes `ocserv.conf`.
5. It checks whether it can create VPN connections and forward packets, and loads the firewall.
6. ocserv checks the file. Then the container starts ocserv.

## On a Linux host

On a Linux host, `ocserv.conf` is your own file. ocpanel changes only single lines in it. The settings of ocpanel itself are in `/etc/ocpanel/ocpanel.env`.

### What `ocpanel setup` changes

The command runs once after the installation:

1. It reads from `ocserv.conf` which password file and which TCP port ocserv uses, and saves both in `/etc/ocpanel/ocpanel.env`.
2. It saves a copy of the file as `ocserv.conf.before-ocpanel`.
3. It enters a script of ocpanel in the lines `connect-script` and `disconnect-script`. ocserv runs this script for each connection. If you had your own scripts there, the script of ocpanel runs them too.
4. It adds the line `use-occtl = true` if it is missing, and tells ocserv to load the file again.

If you remove ocpanel, it enters your own scripts again.

### What the page Settings changes

If an owner saves settings in the panel, ocpanel stores them in `/var/lib/ocpanel/panel/settings.env`. It then changes these lines in `ocserv.conf`:

| Setting | Lines in `ocserv.conf` |
|---|---|
| Limits, timeouts, bans, keepalive, MTU, messages | One line for each setting, such as `max-clients = 64`. |
| DNS servers, split DNS domains, networks that do not use the VPN | One line for each entry, such as `dns = 9.9.9.9`. |
| Groups that users can choose | One line `select-group` for each group. |
| Tunnel mode and its networks | The lines `route`. |
| Keep users signed in through a restart | `session-dir`, and in a failover cluster also `session-peer-dir`. |
| Pass packets in bursts | `packet-bursts = true`. |
| Cisco client compatibility | `cisco-client-compat`, `dtls-legacy` and `match-tls-dtls-ciphers`. |
| How users sign in, RADIUS, single sign-on, UDP, backup servers | None. You change these lines in the file yourself. |
| Metrics, backups, data allowances, onboarding | None. Only ocpanel uses these settings. |

ocpanel does not change any other lines. If you clear a setting in the panel, ocpanel removes its line, and ocserv uses its default. Before each change, ocpanel saves a copy of the file as `ocserv.conf.previous`.

### What happens when ocpanel starts

1. If you started a restore of a backup, ocpanel restores the files.
2. If you use ocserv from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages), ocpanel turns on two functions that only this version has: it keeps users signed in through a restart, and it can pass packets in bursts.
3. It loads its firewall with your rules and the country rules.
4. It starts the panel.

### What the panel reads from `ocserv.conf`

- `server-cert` and `server-key`: The panel uses the same certificate as the VPN, unless you set `PANEL_CERT` and `PANEL_KEY`.
- `ca-cert`: The CA for the certificates of VPN users.
- `ipv4-network` and `ipv6-network`: The networks of the VPN, because connected clients are allowed to open the panel.
- `config-per-user` and `config-per-group`: The folders for the settings of single users and groups.
