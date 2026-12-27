---
title: Use The Admin Panel
weight: 2
---

The admin panel is a website on which you manage the VPN server. It shows what happens on the server, and you can do almost every task in this manual there.

![The dashboard of the admin panel. The numbers 1 to 7 mark the menu, the button that makes the menu narrow, the search, the button that loads the page again, the button for light and dark colors, the notifications and your account](/images/panel/dashboard.png?mark=22,180,430,1988,1&mark=470,178,522,230,2t&mark=554,24,1206,104,3&mark=2070,36,2238,92,4b&mark=2277,36,2333,92,5b&mark=2367,36,2423,92,6b&mark=2460,36,2515,91,7b)

You find these parts on every page of the panel:

1. The menu opens the pages. [What each page is for](#what-each-page-is-for) describes all of them.
2. This button makes the menu narrow, so that you see only its icons and have more space for the page. Select it again to make the menu wide.
3. The [search](#search) finds pages, users, addresses and firewall rules.
4. This button loads the data of the page again. On some pages, it has a [menu](#let-a-page-load-its-data-by-itself) with which the page does this by itself.
5. This button switches between light and dark colors.
6. The bell shows your new [notifications](#notifications).
7. The circle with your initials opens a small menu. **Your account** is the page on which you change your password and set up a [second factor](#set-up-a-second-factor). **Sign out** ends your session.

## Turn on the admin panel

{{< tabs >}}
{{< tab name="Docker" >}}
The panel is part of the Docker image. The examples in [Install With Docker](../install-with-docker/) already turn it on. If your container runs without the panel, add these lines to `docker-compose.yml`, and start the container again with `docker compose up -d`:

```yaml
    environment:
      PANEL_ENABLED: "true"
      PANEL_ALLOWED_NETWORKS: 192.168.1.0/24
      PANEL_LAN_NETWORKS: 192.168.1.0/24
    ports:
      - "8443:8443"
```

The browser shows a warning when you open the panel, because the server has created its certificate itself. To remove the warning, import the file `certs/ca.pem` from the data folder into the browser as a certificate authority. You can also use a certificate of your own, with the variables `PANEL_CERT` and `PANEL_KEY`.
{{< /tab >}}
{{< tab name="Linux host" >}}
The command `ocpanel setup` turns the panel on. [Install On A Linux Host](../install-on-a-linux-host/#2-set-up-ocpanel) describes it:

```bash
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

The panel uses the same certificate as ocserv. If you want to use a different certificate for the panel, set the variables `PANEL_CERT` and `PANEL_KEY`.
{{< /tab >}}
{{< /tabs >}}

These settings control who can open the panel:

| Variable | Option of `ocpanel setup` | Meaning |
|---|---|---|
| `PANEL_ALLOWED_NETWORKS` | `--allow` | The networks from which you can open the panel. Computers that are connected to the VPN can always open it. The firewall refuses connections to the panel from all other addresses. |
| `PANEL_LAN_NETWORKS` | `--lan` | The networks from which an admin can sign in with only a password. From everywhere else, the panel also asks for a second factor. |
| `PANEL_HOSTNAME` | `--hostname` | The name in the address of the panel. If someone opens the panel with a different name, the panel refuses it. |
| `PANEL_PORT` | `--port` | The port of the panel. Without this setting, it is 8443. |

[Environment Variables](../environment-variables/#admin-panel) lists all settings of the panel. If you want to open the panel through a proxy, read [Run Behind A Reverse Proxy](../run-behind-a-reverse-proxy/) or [Put The Panel Behind Cloudflare Access](../put-the-panel-behind-cloudflare-access/).

## Sign in for the first time

When ocpanel starts for the first time, it creates an admin with the name `admin` and the role owner. It writes a one-time password for this admin to its log.

1. Find the one-time password in the log:

   {{< tabs >}}
   {{< tab name="Docker" >}}
   ```bash
   docker logs openconnect 2>&1 | grep "one-time password:"
   ```
   {{< /tab >}}
   {{< tab name="Linux host" >}}
   ```bash
   sudo journalctl -u ocpanel | grep "one-time password:"
   ```

   On Alpine, use `grep "one-time password:" /var/log/messages`.
   {{< /tab >}}
   {{< /tabs >}}

   The command shows one line of the log. The password comes after the words `one-time password:`. It consists of six groups with four characters each, such as `abcd-efgh-ijkl-mnop-qrst-uvwx`.

2. Open the panel in your browser, for example at `https://vpn.example.com:8443/`.
3. Sign in as `admin` with the one-time password.
4. Choose a new password. It needs at least 12 characters. You can change this number with the variable `PANEL_MIN_PASSWORD_LENGTH`.

After that, the one-time password does not work any more.

![The sign-in page of the admin panel, with fields for the admin name and the password](/images/panel/sign-in.png)

You can also choose the first password yourself. Write it to a file, and enter the path of the file in the variable `PANEL_ADMIN_PASSWORD_FILE`. Do this before ocpanel starts for the first time.

## Set up a second factor

A second factor proves that it is really you who signs in, even if someone else knows your password. The panel asks for it when you sign in from outside the networks in `PANEL_LAN_NETWORKS`. You can use a passkey, or a six-digit code from an authenticator app on your phone.

If you sign in from outside without a second factor, you can only set one up. You cannot open any other page before that.

To set up a second factor, select the circle with your initials in the upper right corner, and then **Your account**. This page has a card for each kind:

- **Authenticator app**: Select **Set up an authenticator app**. Scan the QR code with the app on your phone, and enter the code that the app shows.
- **Passkey**: Enter a name for the passkey, such as `Work laptop`, and select **Add a passkey**. Your browser then asks for the PIN, the fingerprint or the face with which you unlock your device, or for a security key. You can have up to 10 passkeys.

![The cards Authenticator app and Passkeys on the page Your account. The field for the name of a new passkey and the button beside it are marked](/images/panel/account.png?box=40,965,2020,2125&mark=93,2004,1971,2086)

The next time you sign in from outside, select **Use a passkey**, or enter the code from the app:

![The page for the second factor with the button for a passkey and the field for a code](/images/panel/second-factor.png)

A passkey works only with one host name. This is the name in the variable `PANEL_PUBLIC_URL`, or the name in `PANEL_HOSTNAME` if you have not set `PANEL_PUBLIC_URL`. This has two effects:

- If you change the name, all admins have to add their passkeys again.
- If you open the panel with an IP address, passkeys do not work. The log shows the name for which they work:

  ```text
  passkeys: available, bound to vpn.example.com
  ```

If your last sign-in was some time ago, the panel asks you to sign in again before you replace the authenticator app, or add or remove a passkey. You cannot remove your last second factor.

## What each page is for

The menu has three sections. **Monitor** shows what happens on the server. In **Access**, you control who can connect, and what these people can open. **Server** contains the settings of the server itself. This table lists the pages in the same order as the menu.

Operators and viewers do not see the pages with the word "owners" in this table. [Add Admins](../add-admins/) explains the roles.

| Page | What you see and do there | Where to read more |
|---|---|---|
| **Dashboard** | Shows the state of the server, the traffic, the connected sessions and the newest events. If something needs your attention, it is at the top, with a link to the page on which you can solve it. | [Dashboard And Live Events](../watch-the-server/) |
| **Sessions** | Shows the devices that are connected now. You can disconnect each of them. | [Manage Users](../manage-users/#see-who-is-connected) |
| **Live events** | Shows sign-ins, refused sign-ins, blocks and alerts as they happen. | [Dashboard And Live Events](../watch-the-server/) |
| **Alerts** | You choose which messages the panel sends you, and how: with ntfy, Telegram, a webhook or email. | [Get Alerts](../get-alerts/) |
| **Audit log** (owners) | Shows who has changed what, when, and from which address. | [Read The Audit Log](../read-the-audit-log/) |
| **Log streaming** (owners) | Sends the logs of the server to another system. | [Stream Logs To A SIEM](../stream-logs-to-a-siem/) |
| **VPN users** | Accounts, passwords, two-factor login and settings of your users. | [Manage Users](../manage-users/) |
| **Groups** | Groups of users, and the settings that the members of a group share. | [Manage Users](../manage-users/#put-users-in-groups) |
| **Bans** | Banned and blocked addresses, attack protection, countries, CrowdSec, location checks and intrusion detection. | [Protection](../../protection/) |
| **Sites** | Networks that are connected through the VPN or with IPsec. | [Connect Sites Through The VPN](../connect-sites-through-the-vpn/) |
| **Firewall** | Rules that control which computers the VPN clients can connect to. | [Control What VPN Clients Can Connect To](../control-what-vpn-clients-reach/) |
| **Apps** | Websites, terminals, desktops and files that your users can open in the user portal. | [Apps In The Browser](../../apps/) |
| **Admins** (owners) | The people who can use the admin panel, and their roles. | [Add Admins](../add-admins/) |
| **Identity providers** (owners) | Sign-in with Microsoft Entra ID, Google Workspace, Okta or an LDAP directory. | [Sign-in](../../sign-in/) |
| **Settings** (owners) | The settings of the server, backups, the device check and the metrics. | [Change A Setting](../change-a-setting/) |
| **Failover** (owners) | A second server that takes over when this server fails. | [Set Up Failover](../set-up-failover/) |
| **Servers** | Other servers that you manage in this panel. | [Manage Several Servers From One Panel](../manage-several-servers/) |
| **Keys and certificates** | The certificate and the key of the server, the certificate authority, and the certificates of your users. | [Use Your Own Certificate](../use-your-own-certificate/), [Sign In With Certificates](../sign-in-with-certificates/) |
| **API** (owners) | Tokens for other programs that use the REST API. | [Use The REST API](../use-the-rest-api/) |

## Search

Every page has a search field at the top. You can search for:

- Pages and their sections
- VPN users, groups, connected sites, sessions and the certificates of your users
- Firewall rules, and the addresses and services in them
- Devices in your network, from the last network scan or from the list of neighbors
- Settings and admins, if you are an owner

Enter a name, an address, a network such as `10.20.0.0/24`, a hardware address, or the number of a firewall rule. If you enter an address, the search also finds the networks and groups that contain this address, and the firewall rules that use them.

To use the search with the keyboard, press `Ctrl+K` or `/`. Choose a result with the arrow keys, and open it with `Enter`.

The audit log has [its own search](../search-the-audit-log-with-a-pattern/).

## Let a page load its data by itself

The button with the two arrows at the top of each page loads the data of the page again. The dashboard and the pages Sessions, Bans, Sites, Failover, Servers, Audit log and Log streaming can also do this by themselves:

1. Open one of these pages, and select the small arrow beside the button.
2. Choose how often the page should load its data, from every 10 seconds to every 5 minutes. Select **Off** if the page should not do this by itself.

Your browser stores the choice for each page. Until you choose a time, the dashboard loads its data every minute, and the other pages only when you select the button. While you use a page, for example while a dialog is open, the page does not change.

## Notifications

The bell at the top right of each page shows how many new notifications there are. You get a notification for every event that the page **Alerts** can send, and for every new problem that needs attention. You get it here even if you have not turned on the alert for this event.

- Select the bell to read the notifications. They then no longer count as new.
- Select the cross beside a notification to move it to the archive. {{< ui "Archive all" >}} moves all of them to the archive.
- Select **All notifications** to open a page with the tabs **Unread**, **All** and **Archived**.

A new notification also appears at the bottom right of the page for 8 seconds. The server deletes notifications after 30 days.

## Icons and help

Most buttons in the panel show only an icon. To see the name of a button, move the mouse pointer over it. On a touch screen, press the button for half a second.

This manual writes the name of such a button in bold and shows the icon of the button in front of it, for example **Save settings**. You can then look for the icon in the panel.

In the pictures of this manual, a violet frame marks the button or the field that the text describes. If a frame has a number, it is the number of the step in the list above or below the picture.

Beside many settings, there is a **?**. Select it to read what the setting does, what happens when you leave the field empty, and when to change it.
