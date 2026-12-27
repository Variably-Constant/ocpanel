---
title: Dashboard And Live Events
weight: 1
---

The panel has two pages that show the state of the server. The **Dashboard** shows whether everything works. **Live events** shows what happened, with one row for each event.

## The dashboard

![The dashboard with the state of the VPN server, the connected sessions, the failed sign-ins, the banned addresses, and charts of the sessions and the traffic](/images/panel/dashboard.png?box=526,165,2535,1700)

The dashboard shows whether the VPN server runs, how many users are connected, how many sign-ins failed and how many addresses are banned. Below that are charts of the sessions and the traffic. The charts go back 24 hours. To change this, set the [variable](../change-a-setting/#with-a-variable) `PANEL_HISTORY_HOURS`.

If you saved a setting that needs a restart, the card **VPN server** is amber until you restart the server.

### Needs attention

If there is a problem that an admin has to solve, the card **Needs attention** appears at the top. It has one line for each problem, and each line has a link to the page where you can solve it:

| Subject | Problems that the card shows |
|---|---|
| Certificates and keys | A certificate expired or expires within 30 days. A key is [weak against quantum computers](../move-to-post-quantum-keys/). |
| Attacks | Someone attacks the server with passwords, a lockdown is active, or someone probably guessed the password of an account. |
| Sign-ins | A user has no authenticator key although the VPN needs one. A location check refused a sign-in, and nobody has looked at it yet. |
| Protection | CrowdSec or Suricata does not work. The device check cannot connect to Microsoft. The end date of a firewall rule could not be applied. All VPN clients seem to have the same address, so [bans do not work](../ban-and-block-addresses/#addresses-that-ocserv-does-not-ban). |
| Alerts | A message to you could not be sent. |
| Connections | An IPsec tunnel is down, the failover cluster has a problem, or another server has a problem. On a Linux host, another firewall stops the traffic of the VPN clients, or ocpanel could not turn on address translation (NAT). |
| The server | A DNS name does not point to this server, a setting needs a restart, or ocserv was updated and needs a restart. |

If a command solves a problem, the card shows the command below the problem. To copy the command, select the button beside it. Then run the command as root on the server.

Owners see all of these problems. Operators and viewers see only the problems that they are allowed to solve.

## Live events

The page **Live events** lists connections, disconnections, failed and refused sign-ins, bans, alerts of the intrusion detection and matches of firewall rules. The newest event is at the top. Select a tab to see only one kind of event.

![The page Live events. The tabs above the list are marked. The list shows a failed sign-in, two sign-ins that the location checks refused, a check that failed, and a sign-in that the checks flagged](/images/panel/events.png?box=40,160,2020,1685&mark=61,197,1743,263)

- The page shows 100 events. To see older events, select the arrow below the list.
- The panel saves events for as long as the charts of the dashboard go back, and at most 200,000 events.
- To see the events of one user, open the settings page of the user. **Recent sign-ins** lists the newest 100 connections and sign-ins.

If bans do not appear, open **Settings** and select the tab **Tunnel and firewall**. **Log level** must be **Default**, **Information** or a more detailed level.

### Many events at the same time

One infected or badly configured device can cause thousands of alerts or firewall matches in a second. The panel then does not show a row for each of them. It shows the first 100 rows of a user, and after that one row every 10 seconds. This row contains the number of events since the last row, for example **12,345 times**. The panel counts each kind of alert and each firewall rule separately.

If an alert disconnected or locked a user, it always has its own row.

## Without the panel

These commands show new lines of the log and the state of the VPN server:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker logs -f openconnect
docker exec openconnect occtl show status
```

The log of the container contains the messages of ocserv and of ocpanel.
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo journalctl -u ocserv -f
sudo journalctl -u ocpanel -f
sudo occtl show status
```

The log of ocserv contains the sign-ins, connections and disconnections. The log of ocpanel contains its own messages and a copy of the audit log. On Alpine, both are in `/var/log/messages`.
{{< /tab >}}
{{< /tabs >}}

[Logs](../logs/) explains the lines.
