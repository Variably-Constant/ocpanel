---
title: Manage Several Servers From One Panel
weight: 5
---

If you have several VPN servers, you can manage all of them in the panel of one server. This panel then shows the VPN sessions, the users, the firewall rules and the blocked addresses of all servers. You can change one server, or several servers in one step.

Every server still works on its own. It has its own users, rules and settings, and you can still open its own panel. If the server with the common panel fails, the other servers keep working.

On this page, "your panel" is the panel in which you want to see all servers. "The other server" is a server that you add to it. Your panel uses the [REST API](../use-the-rest-api/) of the other server, and signs in there with an API token.

## Before you begin

- The other server needs ocpanel 1.3.0 or later.
- The other server must allow connections from the server with your panel, because a panel accepts connections only from networks that you have allowed. On the other server, add the address of your panel's server to the variable `PANEL_ALLOWED_NETWORKS`, and restart the other server. For example:

  ```text
  PANEL_ALLOWED_NETWORKS=192.168.1.0/24,203.0.113.10
  ```

  If both servers are in the same network, enter the local address of your panel's server. If the servers connect over the internet, enter its public address. You can skip this step if the address is already part of `PANEL_LAN_NETWORKS` on the other server.

Two setups need something different:

- **The other panel is behind Cloudflare Access.** Add the address to `PANEL_LAN_NETWORKS` on the other server, and not to `PANEL_ALLOWED_NETWORKS`. From all other networks, [Cloudflare Access](../put-the-panel-behind-cloudflare-access/) requires a sign-in that your panel cannot do.
- **The other server belongs to a failover cluster.** Use the [floating address](../set-up-failover/) of the cluster as the address of the other server. The floating address always belongs to the primary, and a token that you make on the primary works on all servers of the cluster.

## 1. Make a token on the other server

1. Sign in to the panel of the other server as an owner.
2. Open the page **API** and select **Make a service token**.
3. Choose a role for the token. With the role operator, your panel can show and change the other server. With the role viewer, your panel can only show it.
4. Copy the token. The page shows it only once.

## 2. Add the server to your panel

1. In your panel, open the page **Servers** and select **Add a server**.
2. Fill in the form:

   | Field | What to enter |
   |---|---|
   | **Name** | A name for the server, such as `Frankfurt`. Your panel lists the server under this name. |
   | **Address of its panel** | The address at which you open the other panel in the browser, such as `https://vpn2.example.com:8443`. |
   | **API token** | The token that you have copied. |
   | **CA certificate** | Leave this field empty if the certificate of the other panel comes from a public certificate authority, such as Let's Encrypt. If the other server has made its certificate itself, paste the certificate of its certificate authority here. In Docker, this is the file `certs/ca.pem` in the data folder of the other server. |
   | **Who may use it** | All admins, or [only the admins that you choose](#choose-who-may-use-a-server). |

3. Select **Add**. Your panel now connects to the other server. If the connection works, the server is added to the list. If it does not work, the page shows the reason.

If the reason is "it accepted no connection within 5 seconds", the other server does not allow connections from your panel's server. Check `PANEL_ALLOWED_NETWORKS` on the other server.

![The card Servers with three servers that work and one that does not respond. The button for a new server is marked](/images/panel/servers.png?box=40,190,2020,1455&mark=1901,236,1969,304,1)

Your panel stores the token in the file `panel/servers.json` in the data folder. Only root can read this file. After that, the page shows only the last four characters of the token, and only to owners.

### Change or remove a server

- To change a server, select {{< ui "Change" >}} in its row. If you leave the field **API token** empty, the panel uses the saved token again. If you change the address of the server, you have to enter a token too. The panel never sends a saved token to a new address, because the new address could belong to someone else.
- To remove a server, select **Remove** in its row. Your panel then deletes the token. The token itself still works until an owner removes it on the page **API** of the other server.

## Choose who may use a server

Only owners can add, change and remove servers. Owners can also use every server. For each server, an owner chooses which other admins can use it:

- **Every admin**: all operators and viewers of your panel.
- **Owners, and the admins chosen here**: only the admins that you select in the form. You can select a role, single admins, [groups of admins](#make-groups-of-admins), and [groups from your identity provider](#use-groups-from-your-identity-provider). One match is enough.

All other admins do not see the server on any page.

What an admin can do on a server depends on two roles: the role of the admin in your panel, and the role of the token. An admin with the role viewer cannot change any server. If the token has the role viewer, nobody can change that server from your panel.

### Make groups of admins

With a group, you do not have to select the same admins again for every server:

1. On the page **Servers**, go to the card **Admin groups** and select **Add an admin group**.
2. Enter a name, such as `EU team`, and select the admins of the group.
3. In the row of a server, select {{< ui "Change" >}}. Choose **Owners, and the admins chosen here**, and select the group under **Admin groups**.

![The card Admin groups with a group of one admin, who can use the server Oregon. The button for a new group is marked](/images/panel/servers.png?box=40,1475,2020,1925&mark=1901,1518,1969,1586,1)

When you add an admin to the group, this admin can use all servers of the group. When you remove an admin from the group, or remove the whole group, these admins cannot use the servers any more, unless you have also selected them in another way.

These groups are used only on the page **Servers**. They do not change the role of an admin, and they have nothing to do with the groups of your VPN users.

### Use groups from your identity provider

If your admins sign in through an identity provider or an LDAP directory, you can also select a group that exists there. Enter the group in the field **Groups of the sign-in provider**, with one group on each line. Write the name exactly as the provider sends it. For an LDAP directory, enter the name of the group or its full distinguished name (DN).

The panel receives the groups of an admin each time the admin signs in. If you change the groups at the provider, the change therefore counts from the next sign-in. Admins who sign in with a password of the panel, or through Cloudflare Access, have no such groups.

## What you can do on each page

| Page | What you see there | What owners and operators can do |
|---|---|---|
| **Servers** | Whether each server works, its number of sessions, its versions, the role of its token and the date on which the token ends. | Check a server immediately. |
| **Sessions** | The VPN sessions of all servers. | End a session. |
| **Users** | The VPN users of all servers. If several servers have a user with the same name, the page lists the name once, with all these servers. | Add a user to several servers. Select a user to set a password or groups, or to lock, unlock, disconnect or remove the user on several servers. |
| **Firewall** | The firewall rules of one server that you select. | Add a rule to several servers, copy a rule to other servers, turn a rule on or off, and remove a rule. |
| **Blocks** | All blocked addresses and networks, with the servers that block them. | Block an address or remove a block on several servers. |

Each page also includes the server that you are signed in to. Its name is **This server**.

To change anything else, such as settings, certificates, apps or admins, open the panel of the other server. The link **Open its panel** in the row of the server opens it.

Good to know:

- **Users with the same name are different users.** Two servers can each have a user `alex`, with different passwords. If you set a password on the page **Users**, all servers that you select get the same password. Your panel sends the password to each of these servers, so select only servers that you trust.
- **Firewall rules work immediately.** There is no **Apply** step on this page. If another admin has made changes on a server that are not yet applied, this server refuses changes from your panel. Open its own panel, and apply or discard these changes first.
- **You can copy only the rule that you see.** If someone changes the rule on its server while you have the page open, your panel copies nothing and shows a message.
- **A rule needs its names on every server.** If a rule uses a network, a service or a group that a server does not have, this server refuses the rule.
- **One server can refuse a change that others accept.** The page then names this server and shows the reason. The change stays in place on the other servers.
- **A server can be missing on a page.** This happens when it does not respond within 10 seconds, or when its list is larger than 1 MB. A note above the list names the server and the reason.

## Get a message when a server fails

Your panel checks every other server once a minute. After two failed checks in a row, it reports the problem in two places:

- The dashboard shows it to owners under **Needs attention**. The dashboard also shows tokens that end within the next 30 days.
- Admins who may use the server and have subscribed to the topic **Other servers** get an [alert](../get-alerts/). They get a second alert when the server works again. Admins who may use the server only because of a group from an identity provider get no alert, because the panel has the list of these groups only while the admin is signed in.

A check fails when the server does not respond, when it refuses the token, or when the VPN is not running there.

## Warn the other servers of attacks

An attacker can spread an attack over several servers, so that each server sees only a small part of it. Therefore, your panel's server and the other servers send each other what they see, every 10 seconds. This works when the [attack protection](../stop-password-attacks/) is on and the token has the role operator or owner.

| What a server sends | What the other servers do then |
|---|---|
| The number of failed sign-ins from unknown networks in the last 10 minutes. | They add it to their own number. |
| The accounts for which sign-ins failed, and the accounts whose password was probably guessed. | They count the failed sign-ins for the account with the same name. After too many, they lock this account for unknown networks. |
| A lockdown, with its reason and its end. | They begin a lockdown too, and end it at the same time. A server whose attack protection only sends alerts does not begin one. A server also does not begin one while it is still recording the usual networks after its setup. |
| The networks and internet providers that each account normally uses. | They accept these networks as known for the account with the same name. A user who has signed in to one server is therefore known on all servers. |
| The addresses that its firewall has blocked automatically after repeated bans. | They block these addresses until the same time, but not longer than their own longest block. |
| The VPN users that [Suricata](../detect-intrusions-with-suricata/) has locked, if you have turned this on. | They lock the VPN users with the same names. |

The other servers do not need a token for each other, because your panel's server passes the information on. To see what each server has sent, open the page **Bans** in your panel and select the tab **Attack protection**.

### Choose what a server may send

Select {{< ui "Change" >}} in the row of a server. Under **Attacks**, there are two options:

- **Exchange attack signals**: Clear this option if this server should not take part. Your panel's server then also removes the blocks that came from it.
- **Lock the users Suricata locks**: Select this option only if a name always belongs to the same person on both servers. If a user was locked by mistake, unlock the user on each server.

To stop the exchange with all servers, open **Settings**, select the tab **Attack protection**, and turn off **Act on what other servers see**.

### What a server never accepts

A server does not block an address on the advice of another server in these cases:

- The address is a private address, or it belongs to a trusted network.
- The address belongs to a server that takes part in the exchange.
- One of its own users has signed in from this network.
- The block is for more than one address. For IPv6, a block of the size `/64` counts as one address.

If you remove a block that came from another server, it does not come back.

### Before you exchange warnings with a server of someone else

- Every server that takes part receives the names of your accounts and the networks from which they have signed in.
- If an attacker controls one of the servers, the attacker can begin a lockdown on the others, have addresses blocked, lock accounts for unknown networks, and make a network known for an account. The attacker cannot sign in with this alone, and your users can still sign in from their usual networks. If you no longer trust a server, turn off **Exchange attack signals** for it first.

## What the audit logs contain

A change through your panel appears in two audit logs:

- The audit log of your panel names the admin, the other server and the change, for example `vpn2: locked sam`. If the other server has refused the change, the entry contains the reason.
- The audit log of the other server names the token and the admin, for example `token central for alex`. The name of the admin comes from your panel. Someone who has stolen the token could send a different name.

If an admin only looks at a page, neither log contains an entry.

## Use one panel together with failover

The servers of a [failover cluster](../set-up-failover/) share the list of other servers and the admin groups. Add, change and remove other servers in the panel of the primary. The panel of a replica shows the same servers, and you can use it to change them. Only the primary sends alerts.

Each server of the cluster connects to the other servers from its own address. Add the addresses of all servers of the cluster to `PANEL_ALLOWED_NETWORKS` on the other servers.
