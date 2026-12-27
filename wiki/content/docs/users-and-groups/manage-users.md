---
title: Manage Users
weight: 1
---

The page **VPN users** in the panel lists all people and devices that can connect to the VPN. When you change a user, the change applies the next time this user connects. You do not have to restart the server.

![The page VPN users. The numbers 1 to 3 mark the button for a new user, the buttons of one user, and the buttons for all selected users](/images/panel/users.png?box=0,0,2062,1800&mark=1925,82,2009,166,1&mark=1749,790,1977,1020,2&mark=1565,592,1969,660,3)

1. This button [adds a user](#add-a-user).
2. These buttons change the user in this row. With them, you set a new password, change the groups, reset the authenticator app, put the account [on vacation](../check-where-sign-ins-come-from/#5-before-a-user-travels), set the used data to zero, and lock or remove the user.
3. These buttons change [all users that you have selected](#change-several-users-in-one-step).

## Add a user

1. On the page **VPN users**, select **Add a user** at the top right.
2. Enter a name for the user. This is the name with which the user signs in.
3. If you use groups, enter the groups of the user, separated by commas.
4. If you want to send the user an email later, enter the address in **Email**.
5. Leave the password on **Autogenerate**, or select **Manual** and type a password yourself.
6. Select **Add user**.

The panel now shows the onboarding kit of the user. This is a page that you can print. It contains the address of the server, the password, the key pin of the server, and the steps for each VPN client. If your users need a code from an authenticator app to connect, it also contains the key for the app as a QR code.

![The onboarding kit of a new user with the address of the server, the generated password, a QR code for an authenticator app and the steps for the VPN clients](/images/panel/kit.png)

Give the kit to the user now. The panel shows the password and the QR code only once, because it does not save them in a readable form. If your server can send email, you can also [send the user an invitation](../onboard-users-by-email/).

## Change a password

Select **New password** in the row of the user. The panel creates a new password and shows a new onboarding kit.

If a user has lost the phone with the authenticator app, select **Reset authenticator**. The user then gets a new key for the app.

If the [user portal](../turn-on-the-user-portal/) is on, users can do both themselves.

## Lock or remove a user

| Button | What the button does |
|---|---|
| {{< ui "Lock" >}} | The user cannot sign in any more, and all VPN connections of the user end. The password stays the same. Select **Unlock** to allow the user to sign in again. |
| **Remove** | Deletes the user and the key for the authenticator app, and ends all VPN connections of the user. If the user has [certificates](../sign-in-with-certificates/), they stop working too. |

In a [failover cluster](../set-up-failover/), both buttons apply to all servers.

## Put users in groups

A group gives its members the same [settings](../change-settings-for-a-group-or-user/). You can also use groups in firewall rules and for apps.

1. In the row of the user, select {{< ui "Groups" >}}.
2. Enter the names of the groups, separated by commas, and select **Save**.

The user stays connected and gets the settings of the new groups at the next connection.

![The dialog with the groups of the user sam, separated by commas](/images/panel/user-groups.png)

The page **Groups** lists all groups with their members and settings. To create a group before it has members, select **Create group** on this page.

![The page Groups with a card for each group. Each card shows the members, the networks, the DNS servers, the speed and whether users can choose the group at sign-in](/images/panel/groups.png)

## Change several users in one step

1. Find the users. With the field **Search**, you can search for names, groups, email addresses and directories. With **Directory**, you see only the users that come from a certain [company directory](../provision-users-from-a-directory/).
2. Select the users with the boxes beside their names. The box at the top of the list selects all users that you see.
3. Select the action: **Lock the selected**, **Unlock the selected**, **Groups of the selected**, **Reset data of the selected**, or **Remove the selected**.
4. A dialog shows how many users you are about to change. Confirm it.

The audit log then contains one entry for each user.

## See who is connected

The page **Sessions** lists all connected devices. For each device, it shows the user, the VPN address, the public address of the device, how long it has been connected, how much data it has used, and whether it uses UDP. To disconnect a device, select **End this session** in its row. The user can connect again, but has to sign in again.

![The page Sessions with two connected devices. The button that disconnects the first device is marked](/images/panel/sessions.png?box=0,0,2062,815&mark=1909,384,1977,452)

To see what a single user has done, select the name of the user on the page **VPN users**. At the end of the page of the user, there are two lists:

- **Known devices** shows the devices from which the user has signed in.
- **Recent sign-ins** shows the last 100 connections, disconnections and failed sign-ins of the user.

## Link company accounts

Your users can sign in to the user portal with the account that they have in your company, if you have [set up an identity provider](../sign-in-to-the-portal-with-an-identity-provider/). To see which company accounts belong to a user, select {{< ui "Linked sign-ins" >}} in the row of the user. You can remove a link there. You can also create a link invitation. This is a web address that the user opens to link another account. It works once, and only for 24 hours.

## Without the panel

You can also manage users with two commands. `ocpasswd` changes the users in the password file, and `occtl` shows and ends VPN connections. [Commands](../commands/) describes both.

{{< tabs >}}
{{< tab name="Docker" >}}
| What you want to do | Command |
|---|---|
| Add the user `alice`, or change the password | `docker exec -it openconnect ocpasswd -c /config/ocpasswd alice` |
| The same, and put the user in the group `staff` | `docker exec -it openconnect ocpasswd -c /config/ocpasswd -g staff alice` |
| Lock the user | `docker exec openconnect ocpasswd -c /config/ocpasswd -l alice` |
| Unlock the user | `docker exec openconnect ocpasswd -c /config/ocpasswd -u alice` |
| Remove the user | `docker exec openconnect ocpasswd -c /config/ocpasswd -d alice` |
| Show who is connected | `docker exec openconnect occtl show users` |
| End all connections of the user | `docker exec openconnect occtl terminate user alice` |

In a script, send the password to the command like this:

```bash
printf '%s\n' "$PASSWORD" | docker exec -i openconnect ocpasswd -c /config/ocpasswd alice
```

The password file can also be a Docker secret. Enter its path in the variable `PASSWD_FILE`. A Docker secret is read-only, so you cannot add or change users in the panel then.
{{< /tab >}}
{{< tab name="Linux host" >}}
The path of the password file is in the line `auth` in `/etc/ocserv/ocserv.conf`. In these examples, it is `/etc/ocserv/ocpasswd`:

| What you want to do | Command |
|---|---|
| Add the user `alice`, or change the password | `sudo ocpasswd -c /etc/ocserv/ocpasswd alice` |
| The same, and put the user in the group `staff` | `sudo ocpasswd -c /etc/ocserv/ocpasswd -g staff alice` |
| Lock the user | `sudo ocpasswd -c /etc/ocserv/ocpasswd -l alice` |
| Unlock the user | `sudo ocpasswd -c /etc/ocserv/ocpasswd -u alice` |
| Remove the user | `sudo ocpasswd -c /etc/ocserv/ocpasswd -d alice` |
| Show who is connected | `sudo occtl show users` |
| End all connections of the user | `sudo occtl terminate user alice` |

The command `occtl terminate` exists in ocserv 1.4.2 and later. `ocserv --version` shows your version. If your version is older, use `sudo occtl disconnect user alice`.

In a script, send the password to the command like this:

```bash
printf '%s\n' "$PASSWORD" | sudo ocpasswd -c /etc/ocserv/ocpasswd alice
```
{{< /tab >}}
{{< /tabs >}}

When you lock or remove a user with `ocpasswd`, the open connections of this user stay open. End them with `occtl terminate user`.
