---
title: Tunnel Only Some Networks
weight: 3
---

ocserv.conf's `route` lines determine which client packets go through the VPN: `route = default` sends every one. To reach only your home network through it and leave the rest of the client's traffic alone, list only that network, in the [admin panel](../use-the-admin-panel/) or in ocserv.conf.

## Send only some networks through the VPN

### In the admin panel

On the **Tunnel and firewall** tab of **Settings**, set **Tunnel mode** to **Only the listed networks** and list them in **Networks through the tunnel**, separated by commas. On the **DNS** tab, set **DNS servers** and **Domains resolved through the VPN only** so that clients resolve names on your network. The panel writes the networks into ocserv.conf as `route` lines, which wait for ocserv's next start, so restart ocserv from the Settings page once you have saved them. The restart ends every session.

![The Tunnel and firewall tab of the Settings page, with the tunnel mode set to only the listed networks and two networks listed](/images/panel/settings-split.png)

### From the command line

Give ocserv.conf a `route` line for each network, in place of `route = default`, and the DNS lines:

```text
route = 192.168.1.0/24
dns = 192.168.1.1
split-dns = home.example.com
```

Then restart ocserv: `sudo systemctl restart ocserv`, or `sudo rc-service ocserv restart` under OpenRC.

### Either way

- The networks are written as CIDR or address/netmask.
- **Send every DNS query through the tunnel**, `tunnel-all-dns`, keeps the client's local network from seeing its DNS queries. ocserv leaves it off unless ocserv.conf turns it on; while it is off, only the domains resolved through the VPN go to its DNS servers.
- **Restrict clients to their routes**, `restrict-user-to-routes`, lets a client reach only the listed networks and the DNS servers through the server. ocserv leaves it off unless ocserv.conf turns it on.

## Give one group other networks

A group's own routes replace the server's for its members, so one group can reach networks the others cannot, or every network.

### In the admin panel

On **Groups**, **Change settings** on the group, then list the networks in **Routes**, one per line, or `default` for every network. A user's own settings, opened from their name on **VPN users**, do the same for one user, except that a user's routes add to their group's when the group sets routes of its own. ocserv reads the routes when a member next connects.

![The Addresses and routes tab of a group's settings, with two networks of its own in Routes](/images/panel/group-routes.png)

### From the command line

The group's file sits in the directory ocserv.conf's `config-per-group` names, such as `/etc/ocserv/config-per-group/staff`:

```text
route = 10.20.0.0/16
route = 10.30.0.0/16
```

[Customize ocserv](../customize-ocserv/#per-user-and-per-group-settings) covers the per-group and per-user files.

## Exclude a network

Networks kept out of the tunnel stay outside the VPN in either mode. With every network tunneled they let clients keep reaching their own printer or NAS.

### In the admin panel

On the **Tunnel and firewall** tab of **Settings**, list them in **Networks kept out of the tunnel**, which also waits for ocserv's next start. For one group or user, the same field is on the **Addresses and routes** tab of its settings page.

### From the command line

```text
no-route = 192.168.0.0/24
```

## Leak protection in split mode

In split mode only the listed networks are tunneled by design, so the client's internet traffic, IPv6 included, uses its own connection. DNS stays in the tunnel only while **Send every DNS query through the tunnel** is on.
