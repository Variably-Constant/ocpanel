---
title: Change A Setting
weight: 1
---

You can change most settings on the page **Settings** of the admin panel. You can also set them with variables. This is useful if you want to keep the configuration of your server in a file.

## On the Settings page

Only owners can open this page.

1. Open the panel and select **Settings** in the menu.
2. Select the tab that contains the setting. The tabs show only icons. The table [The tabs](#the-tabs) shows each icon with the name of the tab, in the same order as in the panel.
3. Change the setting. If you do not know what a setting does, select the **?** beside its name.
4. Select **Save settings** at the bottom of the card.

![The page Settings with the tab DNS. The menu, the tabs, the question mark beside a setting and the button Save settings are marked with the numbers of the steps](/images/panel/settings-page.png?box=0,160,2560,1498&mark=26,1410,470,1478,1&mark=552,334,2412,414,2&mark=1095,849,1119,873,3t&mark=588,1070,672,1154,4)

The panel checks each value before it saves it. If a value is not valid, the panel shows the reason and saves nothing.

Most changes apply immediately, but only to users who connect from now on. Some changes need a restart. The panel shows a mark beside these settings until you restart the server:

| | The mark | What to do |
|---|---|---|
| **Docker** | **Waits for the next start** | Restart the container with `docker restart openconnect`. |
| **Linux host** | **Waits for ocserv's restart** | Select **Restart ocserv** at the top of the page. |

A restart interrupts all VPN connections for a few seconds. Your users do not have to sign in again if the server [saves the open sessions](../keep-users-signed-in-through-a-restart/).

### The tabs

| Tab | What you set there | Where to read more |
|---|---|---|
| {{< ui "DNS" >}} | The DNS servers that VPN clients use, and the domain names that they look up through the VPN. | [Tunnel Only Some Networks](../tunnel-only-some-networks/) |
| {{< ui "Web proxy" >}} | The address of a file that tells browsers which proxy to use. | [Give Clients A Proxy Auto-config File](../hand-clients-a-proxy-auto-config-file/) |
| {{< ui "Messages" >}} | The messages that a VPN client shows before the sign-in and after it has connected. | |
| {{< ui "Connections" >}} | The number of clients and sessions, time limits, speed limits, saved sessions and packet bursts. | [Keep Users Signed In Through A Restart](../keep-users-signed-in-through-a-restart/), [Make The VPN Faster](../make-the-vpn-faster/) |
| {{< ui "Bans" >}} | After how many wrong passwords ocserv refuses an address, and for how long. | [Ban And Block Addresses](../ban-and-block-addresses/) |
| {{< ui "Load balancer" >}} | Settings for a server that is behind a load balancer. | [Run Several Servers Behind A Load Balancer](../run-several-servers-behind-a-load-balancer/) |
| {{< ui "Cisco clients" >}} | A list of backup servers for Cisco Secure Client. | [Give Clients Backup Servers](../give-clients-backup-servers/) |
| {{< ui "Sign-in" >}} | Whether your users sign in with a password, a certificate, or both. | [Sign In With Certificates](../sign-in-with-certificates/) |
| {{< ui "Groups at sign-in" >}} | The groups from which users can choose when they sign in. | [Offer Groups At Sign-in](../offer-groups-at-sign-in/) |
| {{< ui "Tunnel and firewall" >}} | Which data the clients send through the VPN, network address translation, older Cisco clients, FIPS mode, and how much ocserv writes to its log. | [Tunnel Only Some Networks](../tunnel-only-some-networks/), [Turn On FIPS Mode](../turn-on-fips-mode/) |
| {{< ui "Domain names in rules" >}} | How often the firewall looks up the addresses of the domain names in your rules. | [Control What VPN Clients Can Connect To](../control-what-vpn-clients-reach/) |
| {{< ui "RADIUS" >}} | A RADIUS server that checks the passwords of your users, or that receives a record of each session. | [Sign In With RADIUS Or OIDC](../sign-in-with-radius-or-oidc/) |
| {{< ui "Single sign-on (OIDC)" >}} | An identity provider at which your users sign in when they connect to the VPN. | [Sign In With RADIUS Or OIDC](../sign-in-with-radius-or-oidc/) |
| {{< ui "Device check" >}} | The connection to Microsoft Entra ID, which tells the server whether a device meets the rules of your company. | [Require A Compliant Device](../require-a-compliant-device/) |
| {{< ui "Dynamic DNS" >}} | Keeps the DNS name of your server up to date when its address changes. | [Use A Dynamic DNS Name](../use-a-dynamic-dns-name/) |
| {{< ui "Metrics" >}} | Measurements for the monitoring system Prometheus. | [Read The Metrics With Prometheus](../read-the-metrics-with-prometheus/) |
| {{< ui "Intrusion detection" >}} | The program Suricata, which looks for attacks in the traffic of the VPN clients. | [Detect Intrusions With Suricata](../detect-intrusions-with-suricata/) |
| {{< ui "Attack protection" >}} | What the server does when someone tries many passwords. | [Stop Password Attacks](../stop-password-attacks/) |
| {{< ui "Backups" >}} | Download a backup or restore one, and set how large a backup may be. | [Back Up And Restore The Server](../back-up-and-restore-the-server/) |
| {{< ui "Quotas" >}} | How the server counts the data of your users, and when the server warns them. | [Set Data Allowances And Last Days](../set-data-allowances-and-last-days/) |
| {{< ui "Onboarding" >}} | How long an invitation for a new user works, and what the server sends by email. | [Onboard Users By Email](../onboard-users-by-email/) |
| {{< ui "User portal" >}} | How the user portal shows its apps, and the domain for web apps. | [Turn On The User Portal](../turn-on-the-user-portal/), [Customize The Portal's Apps Tab](../customize-the-portals-apps-tab/) |

On a Linux host, some settings belong to the file `/etc/ocserv/ocserv.conf`: how users sign in, RADIUS, single sign-on, the UDP connection and the backup servers. The page shows their values, but you cannot change them there. Change them in the file, and restart ocserv.

## With a variable

Each setting also has a variable. [Environment Variables](../environment-variables/) lists all of them. If you set a variable, the server uses its value. The panel then shows the setting in gray, and nobody can change it on the page **Settings**.

The following example sets the variable `PANEL_SESSION_IDLE_MINUTES`. It is the number of minutes after which the panel signs out an admin who does nothing.

{{< tabs >}}
{{< tab name="Docker" >}}
1. Add the variable under `environment` in `docker-compose.yml`:

   ```yaml
   services:
     openconnect:
       environment:
         PANEL_SESSION_IDLE_MINUTES: "60"
   ```

2. Start the container again with the new variable:

   ```bash
   docker compose up -d
   ```
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Add the variable to the file `/etc/ocpanel/ocpanel.env`. Write the value in single quotes:

   ```text
   PANEL_SESSION_IDLE_MINUTES='60'
   ```

2. Check the file. If a value is not valid, this command shows the name of the variable and the reason:

   ```bash
   sudo ocpanel check-config
   ```

3. Restart ocpanel. The VPN connections stay open:

   ```bash
   sudo systemctl restart ocpanel
   ```

   On Alpine, the command is `rc-service ocpanel restart`.

The settings of ocserv itself, such as the DNS servers and the number of clients, do not have a variable on a Linux host. Change them on the page **Settings** or in `/etc/ocserv/ocserv.conf`.
{{< /tab >}}
{{< /tabs >}}

- If a setting can only be on or off, its value is `true` or `false`.
- If a setting can have several values, separate them with commas, for example `192.168.1.0/24,fd00::/64`.
- If a value is not valid, the server does not start. The log then shows the name of the variable and the reason. [The Server Does Not Start](../the-server-does-not-start/) explains the messages.

## Docker and Linux hosts in this manual

The panel and its features are the same in Docker and on a Linux host. Only the places of the files and some commands are different. The other pages of this manual use the words in the first column of this table:

| Word in this manual | Docker | Linux host |
|---|---|---|
| **A variable** | A variable of the container, under `environment` in `docker-compose.yml`. | A line in `/etc/ocpanel/ocpanel.env`. |
| **The data folder** | The folder that you have connected to `/config` in the container, such as `./config`. | `/var/lib/ocpanel` |
| **ocserv.conf** | The container writes this file itself at each start. To add your own lines, see [Customize ocserv](../customize-ocserv/). | `/etc/ocserv/ocserv.conf`, which is your own file. |
| **Restart ocpanel** | `docker restart openconnect`. This also restarts ocserv. | `sudo systemctl restart ocpanel`. The VPN connections stay open. |
| **The log** | `docker logs openconnect` | `sudo journalctl -u ocpanel`, and `sudo journalctl -u ocserv` for ocserv. |
| **Commands** | Write `docker exec openconnect` in front of the command. | Write `sudo` in front of the command. |

Where the steps are different, a page has the tabs **Docker** and **Linux host**. When you select one of them, all other pages show the same tab.
