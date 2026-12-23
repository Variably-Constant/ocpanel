---
title: Troubleshoot
weight: 10
---

ocpanel checks its settings and ocserv.conf when it starts, and stops with a message saying what to change. Read it with `sudo journalctl -u ocpanel`, or on an OpenRC host in the system log under the tag `ocpanel`, `/var/log/messages` unless syslog writes elsewhere.

## ocpanel stops at start

| Message | Fix |
|---|---|
| `<VARIABLE>: ...` | A setting in `/etc/ocpanel/ocpanel.env` is invalid; the message says why. Correct it and restart ocpanel. |
| `PANEL_FIREWALL is not set; install.sh writes it` | Set `PANEL_FIREWALL=nftables` in `/etc/ocpanel/ocpanel.env`, or `iptables` on a host without nftables. |
| `'...' is not nftables or iptables` | `PANEL_FIREWALL` takes one of those two. |
| `ocserv.conf names its tunnels ...` | ocpanel's firewall finds the tunnels by ocserv's default name, `vpns`. Remove the `device` line from ocserv.conf or set it to `vpns`, then restart ocserv. |
| `ocserv.conf gives no tcp-port ...` | Set `tcp-port` in ocserv.conf: ocpanel's firewall closes that port to blocked addresses. |
| `ocserv.conf's tcp-port '...' is not a port` | Correct `tcp-port` in ocserv.conf. `udp-port` is checked the same way. |

## Warnings at setup and start

| Message | Meaning |
|---|---|
| `this kernel cannot check where tunnel traffic comes from ...` | `ocpanel setup` found that the kernel cannot drop a packet a VPN client sends from an address that is not its own, so a client could send as another, and no site-to-site rule opens anything. Load `nft_fib_inet` at boot, or `ipt_rpfilter` and `ip6t_rpfilter` where the firewall is legacy iptables, then set `PANEL_SOURCE_CHECK=true` in `/etc/ocpanel/ocpanel.env` and restart ocpanel. |
| `the IPv6 rules could not load, ...` | With legacy iptables, ocpanel does not filter IPv6 through the VPN. The end of the message names what ip6tables refused. |
| `the IPv6 translation table could not load, ...` | ocpanel's IPv6 NAT table is missing, so the IPv6 networks a site publishes are not translated as they leave. The end of the message names what nft refused. |

## Clients

**Cisco Secure Client says the server is untrusted.** ocserv serves the certificate that `server-cert` names in ocserv.conf. Use one a public CA signs, as in [Use Your Own Certificate](../use-your-own-certificate/), or install the CA that signed it on the device as a trusted CA.

**OpenConnect asks to accept the certificate.** Pass `--servercert=pin-sha256:...` with the key pin the onboarding kit shows.

**The connection works but is slow.** The session is running over TCP only: `occtl show users` shows `(no-dtls)` for it. Either UDP does not reach ocserv's `udp-port`, so let it in through the host's firewall and forward it where a router stands in front, or the client's openconnect is built with OpenSSL, as Alpine's package is; those builds do not get ocserv's UDP channel. The GnuTLS builds that Debian, Ubuntu and Fedora ship do.

**Logins fail with a correct password.** Too many wrong attempts ban the client's address for `ban-time` seconds; [lift the ban](#lift-a-ban-or-block-an-address) on the panel's **Bans** page or with `occtl`.

**A LAN host is unreachable.** With `restrict-user-to-routes = true` in ocserv.conf, a client reaches only the networks of its `route` lines; add the host's network as a route. The firewall policy can drop it too: see [Control What VPN Clients Reach](../control-what-vpn-clients-reach/).

**A Cisco client on a computer fails on a camouflaged server.** Put the server's AnyConnect profile in its profile folder before it connects; see [Hide The Server With Camouflage](../hide-the-server-with-camouflage/#cisco-clients).

## Watch the server

### In the admin panel

The **Dashboard** shows whether the VPN server runs, the connected sessions, the failed sign-ins and the banned addresses, with charts of sessions and traffic over the last `PANEL_HISTORY_HOURS`. The **VPN server** card turns amber while saved settings wait for a restart.

While something needs an admin, the dashboard opens with a **Needs attention** card, one line per problem with a link to the page that fixes it: a certificate that ends within 30 days or has ended, VPN users' certificates that do, CrowdSec that cannot block, run or pull, an alert channel of yours that could not send, VPN users without an authenticator key, sign-ins the location checks refused that wait for review, and keys under post-quantum advisory. Owners also see failover problems, admins without a second factor and saved settings that wait for a restart.

**Live events** lists connections, disconnections, failed sign-ins and bans as they happen, newest first, kept as long. A failed sign-in appears once ocserv refuses it, and a ban only while ocserv's **Log level** on the **Settings** page is **Default**, **Information** or one after it.

![The Live events page with its filter tabs: a failed sign-in, sign-ins the location checks refused or flagged with their reasons, a check that failed, a connection with the client and VPN addresses, a disconnection with its traffic, and an intrusion alert](/images/panel/events.png)

### From the command line

```bash
sudo journalctl -u ocpanel -f
sudo journalctl -u ocserv -f
sudo occtl show status
```

ocserv's log has each sign-in, connection and disconnection, and ocpanel's has its own messages and a copy of the audit log. On an OpenRC host both go to the system log. [Logs](../../reference/logs/) explains the lines.

## Lift a ban or block an address

ocserv bans an address for `ban-time` seconds when its ban points reach `max-ban-score`: a wrong password adds `ban-points-wrong-password` points and each connection `ban-points-connection`, 1 unless ocserv.conf sets it, and the points start over after `ban-reset-time` seconds. The **Settings** page sets all of them in ocserv.conf but `ban-points-connection`.

### In the admin panel

**Bans** lists the banned addresses with the time each ban has left, and the addresses gathering points toward a ban. **Unban** lifts a ban and clears the address's points at once.

Below them, the firewall blocklist drops an address or network on ocserv's ports and on those of the panel, the user portal and the metrics, and ends its VPN sessions; the host's other services, such as SSH, stay as its own firewall has them. **Keep** makes a timed block stay until it is lifted. An address ocserv bans 3 times within a day is blocked for a day by itself, and `PANEL_BLOCK_AFTER_BANS`, `PANEL_BLOCK_WINDOW_HOURS` and `PANEL_BLOCK_HOURS` change that. Your own address and loopback cannot be blocked. Behind a load balancer, where the firewall sees only the balancer, the VPN still refuses a blocked client when its session starts.

![The Bans page: banned addresses with the time left and an Unban button, addresses with ban points, and the firewall blocklist with a form to block an address or network](/images/panel/bans.png)

### From the command line

```bash
sudo occtl show ip bans
sudo occtl show ip ban points
sudo occtl unban ip 203.0.113.250
```

## Read the audit log

### In the admin panel

Owners read **Audit log**: every sign-in, refusal and change in the panel and the user portal, newest first, 100 entries to a page, each with who acted, from where, and what came of it. Above the table, a search over the entries' words, a **Pattern** that reads their fields ([Search The Audit Log With A Pattern](../search-the-audit-log-with-a-pattern/)), the **Who**, **Action** and **Result** menus and a date range in UTC narrow it, with a count of the entries that match. The filters stay in the page's address, so a filtered view can be bookmarked or shared, and **Export as CSV** downloads every matching entry; a field that would start a spreadsheet formula begins with an apostrophe.

![The Audit log page: the search form, with a field for a pattern, above each entry's time, who acted, the address, the action, the result and the detail](/images/panel/audit.png)

### From the command line

Each entry is written to `/var/lib/ocpanel/panel/audit.log` before the panel replies, and copied to ocpanel's log after `audit:`:

```bash
sudo tail -n 20 /var/lib/ocpanel/panel/audit.log
```

## More detail

For more of ocserv's log, set **Log level** under **Tunnel and firewall** on the **Settings** page to **Debugging**, or to **HTTP** to log HTTP requests. The page writes `log-level` into ocserv.conf, and ocserv takes it when it next restarts.
