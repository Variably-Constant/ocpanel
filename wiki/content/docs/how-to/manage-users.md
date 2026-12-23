---
title: Manage Users
weight: 1
---

VPN users live in the password file that ocserv.conf's plain authentication names, as in `auth = "plain[passwd=/etc/ocserv/ocpasswd]"`, and that `ocpanel setup` records as `PASSWD_FILE`; the examples below use `/etc/ocserv/ocpasswd`. The [admin panel](../use-the-admin-panel/) manages them on its **VPN users**, **Groups** and **Sessions** pages, and `ocpasswd` and `occtl` do the same from the command line. ocserv reads the file at every sign-in, so a change applies from the user's next sign-in, without a restart.

## Add a user, or change a password

### In the admin panel

On **VPN users**, the add button beside the title opens **Add a user**: type the user's name and, if they belong to groups, the groups separated by commas, then **Add user**. **Email** is optional; it becomes the user's email, where their setup link or onboarding kit goes, and apps that sign in with the portal can ask for it. **Autogenerate**, the default, makes a strong password, and **Manual** takes one you type. While the VPN asks for codes from an authenticator app, the new user also gets an authenticator key.

![The VPN users page: the add button beside the title, then the list of users, each with icon buttons for a new password, groups, the authenticator, a vacation, resetting data used, locking and removing](/images/panel/users.png)

Adding a user, **New password** and **Reset authenticator** open the user's onboarding kit: the server and its key pin, the password, the authenticator key, and how to set up each client, on one printable page. The panel keeps neither the password nor the key, so hand the kit to the user then. With a mail server set, a setup link or the kit can go to the user by email instead; see [Onboard Users by Email](../onboard-users-by-email/).

![The onboarding kit for a new user: the connection details with the generated password, the authenticator key as a QR code and as text, and the client setup steps](/images/panel/kit.png)

### From the command line

```bash
sudo ocpasswd -c /etc/ocserv/ocpasswd alice
```

`ocpasswd` asks for the password twice. Without a terminal it reads one line from standard input, which suits scripts and secrets managers:

```bash
printf '%s\n' "$PASSWORD" | sudo ocpasswd -c /etc/ocserv/ocpasswd alice
```

Put a user in groups with `-g`: `sudo ocpasswd -c /etc/ocserv/ocpasswd -g staff,admins alice`. Running it again with other groups changes them, and asks for the password again; the panel's **Groups** changes them without it.

## Linked sign-ins

While an identity provider signs VPN users in to the user portal, **Linked sign-ins** among a user's actions lists the provider accounts linked to them. Owners and operators unlink an account there, or make a link invitation for the user: an address on the portal, shown once, which works once, within 24 hours. A user's row names the providers linked to them, and the provider whose groups set their groups. See [Sign In To The User Portal With An Identity Provider](../sign-in-to-the-portal-with-an-identity-provider/).

## Lock, unlock and remove

### In the admin panel

On **VPN users**, **Lock** refuses the user's sign-ins and ends their sessions but keeps their password, and **Unlock** lets them sign in again. **Remove** deletes the user and their authenticator key, ends their sessions and revokes their [certificates](../sign-in-with-certificates/).

### From the command line

```bash
sudo ocpasswd -c /etc/ocserv/ocpasswd -l alice   # lock
sudo ocpasswd -c /etc/ocserv/ocpasswd -u alice   # unlock
sudo ocpasswd -c /etc/ocserv/ocpasswd -d alice   # remove
```

Locking or removing a user stops new sign-ins. To end the sessions the user already has:

```bash
sudo occtl terminate user alice
```

`terminate` also invalidates the user's session cookies, so the client cannot reconnect without signing in again.

## Change several users at once

On **VPN users**, **Search** and **Directory** above the list narrow it: the search matches names, groups, email addresses and directories, and **Directory** shows the users of one [directory](../provision-users-from-a-directory/), of a removed one, or of none. Select users with the boxes beside them, or every user shown with the box in the header, then **Lock the selected**, **Unlock the selected**, **Groups of the selected**, **Reset data of the selected** or **Remove the selected**. Each opens a dialog that says how many users it changes, and the audit log records each user's change.

## See who is connected

### In the admin panel

**Sessions** lists every connected client with its VPN address, the address it connects from, how long it has been connected, its traffic, and whether it uses UDP. The button at the end of a row ends that session: the device disconnects, and the user must sign in again.

![The Sessions page: each connected user with their client, VPN address, the address they connect from, time connected, traffic and channel](/images/panel/sessions.png)

Each user's settings page ends with **Known devices**, the devices the [location checks](../check-where-sign-ins-come-from/) recorded them signing in from, and **Recent sign-ins**: their connections, disconnections, and failed and refused sign-ins among the live events the panel keeps, newest first.

### From the command line

```bash
sudo occtl show users
sudo occtl show user alice
sudo occtl terminate id 245
```

[Commands](../../reference/commands/) shows what each prints.

## Put users in groups

Groups select [per-group settings](../customize-ocserv/#per-user-and-per-group-settings): routes, DNS servers, bandwidth limits and more, which every member shares.

ocserv reads each group's settings from a file in the directory that `config-per-group` names in ocserv.conf, and each user's own from `config-per-user`'s, and the panel saves them there. Without these options the panel shows no group or user settings and refuses to save any, so set both:

```
config-per-group = /etc/ocserv/config-per-group/
config-per-user = /etc/ocserv/config-per-user/
```

Then create the directories with `sudo mkdir -p /etc/ocserv/config-per-group /etc/ocserv/config-per-user` and restart ocserv.

### In the admin panel

**Groups** lists every group the users belong to or that has settings, with its members and what its settings come to. **Create group** makes a group before anyone is in it, and **Change settings** opens the group's settings.

![The Groups page: the add button beside the title, then a card for each group with its members, routes, DNS servers, bandwidth, route restriction and sign-in choice](/images/panel/groups.png)

On **VPN users**, **Groups** on a user's row changes the groups they belong to, separated by commas or empty for none, and keeps their password. ocserv uses the new groups from the user's next connection.

![The Groups of sam dialog on the VPN users page: the groups separated by commas, with Cancel and Save buttons](/images/panel/user-groups.png)

### From the command line

Name the groups with `ocpasswd -g`, as above, and write each group's settings to a file named for the group in the `config-per-group` directory, such as `/etc/ocserv/config-per-group/staff`, as [Customize ocserv](../customize-ocserv/#per-user-and-per-group-settings) shows.
