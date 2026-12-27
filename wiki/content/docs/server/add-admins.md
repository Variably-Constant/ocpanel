---
title: Add Admins
weight: 3
---

An admin is a person who can use the admin panel. Admins are not VPN users. With the account of an admin, you cannot connect to the VPN, and with the account of a VPN user, you cannot open the panel. If a person needs both, create both accounts.

Create a separate admin account for each person. The audit log then shows who has made which change.

## Choose a role

The role of an admin controls what this admin can see and change:

- **Owner**: can do everything.
- **Operator**: can do the daily work, such as adding users and changing the firewall. An operator cannot change the settings of the server.
- **Viewer**: can look at most pages, but cannot change anything on the server.

| What the admin can do | Owner | Operator | Viewer |
|---|---|---|---|
| See the dashboard, sessions, live events, users, groups, bans, sites, firewall, apps, servers and certificates | Yes | Yes | Yes |
| Change their own password, second factors, alerts and API tokens | Yes | Yes | Yes |
| Add, change, lock and remove VPN users and groups, and end sessions | Yes | Yes | No |
| Block and unblock addresses, and begin or end a lockdown | Yes | Yes | No |
| Change the firewall, the connected sites, the IPsec tunnels and the apps of the user portal | Yes | Yes | No |
| Create and revoke the certificates of VPN users | Yes | Yes | No |
| Change the settings of the server, the country rules, the location checks and the connection to CrowdSec | Yes | No | No |
| Replace the keys and certificate authorities of the server, and restart ocserv | Yes | No | No |
| Make and restore backups, and set up failover, other servers and identity providers | Yes | No | No |
| Manage admins, tokens for other programs and log streaming, and read the audit log | Yes | No | No |

The menu of the panel does not show the pages that an admin cannot open.

## Add an admin

Only owners can do this:

1. Open the page **Admins**.
2. Select **Add an admin** at the top right of the page.
3. Enter a name, choose a role, and select **Add admin**.
4. The panel shows a one-time password. Give it to the new admin. The panel shows it only once.

![The Admins page with the button for a new admin, and the list of admins with their role, status, second factor and last sign-in](/images/panel/admins.png)

When the new admin signs in for the first time, the panel asks for a new password. If the admin signs in from outside the networks in `PANEL_LAN_NETWORKS`, the panel also asks for a second factor. The admin then has to set up an authenticator app or a passkey first.

Admins can also sign in with the account that they have in your company. You can then let the groups in your company directory set their role. [Sign In To The Panel With An Identity Provider](../sign-in-to-the-panel-with-an-identity-provider/) and [Sign In With An LDAP Directory](../sign-in-with-an-ldap-directory/) describe this.

## Change or remove an admin

Each row on the page **Admins** has buttons for these actions:

| Button | What the button does |
|---|---|
| **Change role** | Gives the admin another role. The change applies immediately. |
| **Reset password** | Creates a new one-time password for the admin, and signs the admin out everywhere. |
| **Reset second factor** | Removes the authenticator app and all passkeys of the admin, for example after the admin has lost a phone. It also signs the admin out everywhere. At the next sign-in, the admin sets up a new second factor. |
| **Vacation** | Allows sign-ins from places that the [location checks](../check-where-sign-ins-come-from/) would normally refuse. You choose the day on which this ends. |
| {{< ui "Linked sign-ins" >}} | Shows the company accounts with which the admin can sign in. You can also create an invitation to link another account. |
| **Unlock** | Unlocks an admin who was locked after too many failed sign-ins. |
| **Remove** | Deletes the account of the admin and all its API tokens, and signs the admin out everywhere. |

You cannot change your own account on this page. Another owner has to do it. Therefore, make sure that your server always has at least two owners.
