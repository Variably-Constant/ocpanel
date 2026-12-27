---
title: Stop Password Attacks
weight: 3
---

Many attackers try common or stolen passwords on many accounts. They use many addresses, and each address tries only a few passwords. The server then never sees enough wrong passwords from one address to ban it, or enough wrong passwords for one account to lock it.

To detect such an attack, ocpanel counts all failed sign-ins to the VPN, the user portal and the admin panel together. If too many fail within 10 minutes, ocpanel starts a **lockdown**. During a lockdown, users can sign in with a password only from networks and browsers that they used before. From any other place, the server refuses even the correct password, because an attacker could have guessed it.

A lockdown lasts 15 minutes at first and ends by itself. The protection is on by default.

![The card Attack protection during a lockdown. It shows when the lockdown ends, and how many sign-ins failed in the last 10 minutes](/images/panel/attack-protection.png?box=20,20,1995,705)

## 1. Give the server time to record networks

The server records the networks from which each account signs in. At first it has recorded few networks, and a lockdown would shut out many of your users. For this reason, an attack during the first 7 days only sends an alert to the admins. The 7 days begin when ocpanel 1.3.0 or a later version starts for the first time with this protection on.

To see when the 7 days end, open **Bans** in the panel and select the tab **Attack protection**.

If many of your users connect only from time to time, give the server more time. Open **Settings**, select the tab **Attack protection**, and change **Recording before the first lockdown**. You can enter 3 to 90 days.

The server records three things for each account:

- **Networks**: For an IPv4 address, the server records the 256 addresses around it, such as `203.0.113.0/24`. For an IPv6 address, it records the `/48` network.
- **Internet providers**: The server also records the provider that the network belongs to. Phones and home connections often get a new address from the same provider, and the user can still sign in then. This works only while the [location checks](../check-where-sign-ins-come-from/) are on, because they download the list of providers.
- **Browsers**: The server puts a cookie into each browser that signs in to the portal or the panel, and recognizes the browser by it.

The server deletes a record when the account has not used it for 180 days. You can change this number with **A network stays known for** on the same tab, from 30 to 730 days.

Private networks, the networks of the VPN and the networks in `PANEL_LAN_NETWORKS` always count as known. When a VPN user signs in to the portal, the network also counts as known for the VPN, and the other way around.

## 2. Check the settings

Owners can change the settings in the panel under **Settings**, on the tab **Attack protection**. The defaults are right for most servers, but look at these three settings:

- **When many sign-ins fail**: Choose **Alert the admins only** if you want a message about an attack but no lockdown.
- **Failed sign-ins that count as an attack**: The default is 50 within 10 minutes. If you have many users, their own typing mistakes can come close to this number. The tab **Attack protection** on the page **Bans** shows the highest number of the last 7 days. Choose a number that is much higher.
- **Networks known for an account**: Choose **Those networks only** if your users always connect from the same places. ocpanel then ignores the internet providers. This is stricter, because an attacker can use the same provider as one of your users.

You can also set them with [variables](../change-a-setting/#with-a-variable). A variable replaces the setting in the panel:

```text
ATTACK_ACTION=lockdown
ATTACK_FAILED_SIGN_INS=50
ATTACK_LOCKDOWN_MINUTES=15
ATTACK_RECORDING_DAYS=7
ATTACK_KNOWN_NETWORKS=providers
ATTACK_KNOWN_DAYS=180
```

[Environment variables](../environment-variables/#attack-protection) explains all twelve variables of this protection.

## 3. What happens during a lockdown

| How the user signs in | From a known network or browser | From any other place |
|---|---|---|
| To the portal or the panel with a password | The sign-in works. | The page says that password sign-ins from new networks are paused. |
| To the portal or the panel with a passkey or an identity provider | The sign-in works. | The sign-in works, and the network counts as known afterward. |
| To the VPN with a password | The connection works. | The firewall drops the connection. The VPN client shows that it cannot connect to the server. |
| To the VPN with only a client certificate or an identity provider | The connection works. | The connection works. |

The page shows the same message for a correct password, a wrong password and a name that does not exist. An attacker therefore cannot find out which names and passwords are correct.

**Connected users stay connected.** If a device changes to a network that no account used before, for example from Wi-Fi to a hotspot, it cannot connect again until the lockdown ends.

**A user in a new place can still get in.** The user first signs in to the portal with a passkey or through your identity provider. The network then counts as known, and the user can connect to the VPN from it.

**The firewall cannot see user names.** It lets in connections from every network that is known for any account. ocpanel then checks the account, and refuses the sign-in if the network is new for this account.

**In two cases, the firewall leaves the VPN's port open for everyone:** if no user can connect to the VPN with a password alone, and if the server is [behind a load balancer](../run-several-servers-behind-a-load-balancer/), where the firewall sees only the address of the load balancer. The tab **Attack protection** then shows the reason. ocpanel still refuses passwords from new networks.

### How long a lockdown lasts

- If sign-ins still fail when the lockdown should end, it continues for twice as long.
- If the attack starts again within an hour after a lockdown, 10 failed sign-ins are enough to start the next one.
- If a lockdown starts within 7 days after the last one, it lasts twice as long as the last one. The longest lockdown is one day.

## 4. Help a user whose account is locked

Some attackers try many passwords on one account. After 10 failed sign-ins from networks that are new for the account, ocpanel locks the account for new networks. The user can still sign in from all networks that they used before.

The first lock lasts as many minutes as `PANEL_LOCKOUT_MINUTES` says. Each further lock lasts twice as long, up to 24 hours. To change the 24 hours, open **Settings**, select the tab **Attack protection**, and change **A repeated lock lasts at most**. The highest value is 720 hours.

If someone then enters the correct password from a new network, there are two possible reasons: the user is in a new place, or an attacker guessed the password. ocpanel sends an alert to the admins. The account stays locked for new networks until its password changes or you lift the lock.

To find out what happened and help the user:

1. In the panel, open **Bans** and select the tab **Attack protection**.
2. Find the account under **Accounts**.
3. Ask the user whether they signed in from the address in the alert.
4. If they did, select **Lift the lock** in the row of the account. If they did not, someone else has the password. Set a new password for the user. This also lifts the lock.

![The card Accounts. Someone guessed the password of sam, and riley is locked for new networks. The button Lift the lock in the row of riley is marked](/images/panel/attack-protection.png?box=20,720,1995,1885&mark=1805,1298,1873,1366,4)

### If a device was stolen

A thief could sign in with the browser of the stolen device, because the server has recorded this browser for the account. To delete the recorded networks and browsers of the account, select **Known networks** in the row of the account, and then **Forget all**. The server records the account's next sign-in again.

## 5. Start a lockdown yourself

Owners and operators can start a lockdown at any time, for example while someone attacks another of your services:

1. In the panel, open **Bans** and select the tab **Attack protection**.
2. On the first card, select **Lock down**.
3. Enter how many minutes the lockdown lasts, up to 1440. If you enter 0, it lasts until you end it.
4. Select **Lock down** in the dialog.

To end a lockdown early, select **End the lockdown** on the same card. It is the first button at the top right. This also ends a lockdown that ocpanel started. For the next hour, ocpanel does not start a new lockdown. If the attack continues in this hour, you get an alert.

A script can start and end a lockdown through the [REST API](../use-the-rest-api/#lock-the-server-down-during-an-attack).

## 6. If you have several servers

An attacker can spread the attack over all of your servers, so that each server sees only a few failed sign-ins. Your servers can work together against this:

- **Servers that you [manage from one panel](../manage-several-servers/#warn-the-other-servers-of-attacks)** send each other their numbers every 10 seconds. A failed sign-in on one server then counts on all of them. If one server starts a lockdown, the others start one too.
- **Servers of a [failover cluster](../set-up-failover/)** use the same record. The primary counts the failed sign-ins of all servers, and a lockdown applies to all of them.

The tab **Attack protection** shows what the other servers have sent:

![The card Other servers. Frankfurt has sent 20 failed sign-ins and one blocked network. The rows of Oregon and Singapore show why nothing comes from these servers](/images/panel/attack-protection.png?box=20,1895,1995,2440)

## 7. Get a message about attacks

- **Alerts**: On the page **Alerts**, choose **Attack protection** under **What alerts you**. See [Get Alerts](../get-alerts/).
- **Dashboard**: The card **Needs attention** shows attacks, lockdowns and guessed passwords.
- **Live events**: The tab **Attack protection** lists every attack, lockdown and locked account. It also lists the VPN sign-ins that were refused although the password was correct.
- **Metrics**: `ocpanel_attack_failed_sign_ins` and three more metrics show the same numbers. See [Read The Metrics With Prometheus](../read-the-metrics-with-prometheus/).

## Good to know

### Behind a reverse proxy

If you open the panel or the portal through your own reverse proxy, all sign-ins come from the private address of the proxy. Private addresses always count as known, so the protection does not work for these two pages. Open them directly if you want the protection.

### If a lockdown shuts you out as an admin

Sign in to the panel with a passkey or through your identity provider. If you have neither:

1. Set the [variable](../change-a-setting/#with-a-variable) `ATTACK_ACTION=alert` and restart ocpanel. A lockdown that ocpanel started by itself then ends within seconds.
2. If an admin started the lockdown, set `ATTACK_ACTION=off` instead. This ends every lockdown, but it also deletes all recorded networks.
3. Remove the variable when the attack is over, and restart ocpanel again.

### Programs that monitor the server

During a lockdown, a monitoring program outside your networks finds the VPN's port closed and reports the server as down. Let the program check the user portal instead, because its port stays open.

### Backups

A backup contains the known networks and the locked accounts. If a lockdown was active when you made the backup, it does not start again when you restore it.

### What the server saves

The file `panel/guard.json` in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual) contains the names of your accounts with their networks, providers and times. For browsers it contains only a hash of the cookie. Only root can read the file.
