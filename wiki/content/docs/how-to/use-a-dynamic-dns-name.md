---
title: Use A Dynamic DNS Name
weight: 6
---

A server on a home connection usually has a public address that changes now and then, and a dynamic DNS name that follows it. ocpanel can keep the name current at Cloudflare or DuckDNS, warns on the dashboard when the VPN's name points elsewhere, and can have clients look the name up again on every reconnect. Give clients the name, not an address, and give ocserv a certificate for it, the one ocserv.conf's `server-cert` names.

## Keep the name current

At start and every 5 minutes, ocpanel finds the server's public IPv4 and IPv6 addresses through Cloudflare's trace page, or through ipify when that fails, and points the name's records at them: an A record for IPv4 and an AAAA record for IPv6, each when the server has one. In a failover cluster, only the primary updates the name, so the name follows the primary.

On the **Dynamic DNS** tab of **Settings**, choose where to **Keep the name current at**, give the **Name** and the **Token**, and save. The change applies at once, and the **Last check** card below the settings shows what the last check found.

- **Cloudflare**: an API token made from Cloudflare's **Edit Zone DNS** template, which grants DNS Write. Add Zone Read to it, or give the zone's ID in **Cloudflare zone ID**. ocpanel changes the name's A and AAAA records in place, keeping their proxy and TTL settings, or makes them with the proxy off.
- **DuckDNS**: a name directly under duckdns.org, such as `myvpn.duckdns.org`, and your DuckDNS token.

The panel never shows the token again; leave its field empty to keep it. Setting **Keep the name current at** to **Off** removes it.

Or set them in `/etc/ocpanel/ocpanel.env` and restart ocpanel; a value set there takes the place of the tab's:

```text
DDNS_PROVIDER=cloudflare
DDNS_NAME=vpn.example.com
DDNS_TOKEN=your-api-token
```

`DDNS_TOKEN_FILE` can name a file that holds the token instead, and `DDNS_ZONE_ID` gives the zone's ID.

## Check where the name points

At the same times, ocpanel looks up the name clients connect to, `VPN_ADDRESS` or else `PANEL_HOSTNAME`, through Cloudflare's 1.1.1.1 resolver over HTTPS, then through the server's own resolver. The dashboard's **Needs attention** card warns when public DNS points the name at another address, or when no resolver gives it one. A name only your LAN's DNS serves, or one public DNS gives only private addresses, gets no warning.

The check runs whether or not ocpanel updates the name, so it also notices a router that stopped updating it. In a failover cluster, only the primary checks.

## Look the name up again on every reconnect

The OpenConnect client looks the name up when it first connects and reconnects to that address afterwards, so once the address has changed, a client that lost its connection keeps trying the old one. With `DYNAMIC_DNS` on, each session tells the client that the name is dynamic, and the client looks it up again on every reconnect. The same helps when DNS moves the name to another server.

### From the admin panel

On the **Connections** tab of **Settings**, set **Look up the server's name on every reconnect (dynamic DNS)** to **On** and save. The panel writes `listen-host-is-dyndns = true` into ocserv.conf and ocserv applies it with a reload, so connected users stay connected; each client gets it at its next connection.

![The Connections tab of the Settings page with Look up the server's name on every reconnect set to On](/images/panel/settings-connections.png)

### From the command line

Set the option in ocserv.conf:

```text
listen-host-is-dyndns = true
```

and have ocserv reload it:

```bash
sudo occtl reload
```

The Settings page reads the option back from ocserv.conf.

### Check it

Connect with `openconnect -v`: among the headers the server sends at the start of the session, the client prints

```text
X-CSTP-DynDNS: true
```

The OpenConnect client acts on it, and when the new lookup fails it falls back to the address it had. A client that does not read the header behaves as it would without the setting.
