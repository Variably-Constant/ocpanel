---
title: Check Where Sign-ins Come From
weight: 4
---

If someone steals a user's password, they usually use it from another place than the user. The location checks compare each sign-in to the VPN, the user portal and the admin panel with the account's earlier sign-ins. They give the sign-in a score from 0 to 100. The higher the score, the more unusual the sign-in:

| Score | What happens |
|---|---|
| 0 to 49 | The sign-in works. |
| 50 to 79 | The sign-in works. Admins who [turned the alerts on](#3-turn-the-alerts-on) get a message. |
| 80 to 100 | The sign-in is refused. Admins who turned the alerts on get a message. |

For a new account, the server has too few earlier sign-ins to compare with. It refuses sign-ins only when the account has 10 sign-ins and its first one was 30 days ago. Until then, a high score only sends an alert.

The location checks are on by default.

## 1. Turn the checks on or off

### In the admin panel

1. Open **Bans** and select the tab **Location checks**.
2. Choose **On** or **Off**.
3. Choose how often the panel looks for newer location data. The default is every 6 hours.
4. Select {{< ui "Save" >}}.

Only owners can change these settings.

![The Location checks card on the Bans page, on, with DB-IP City Lite and ASN Lite in use and the last download two hours ago](/images/panel/location-checks.png)

### With variables

You can also set both with [variables](../change-a-setting/#with-a-variable). Each variable replaces its setting in the panel:

```text
LOCATION_CHECKS=true
LOCATION_REFRESH_HOURS=6
```

[Environment variables](../environment-variables/#location-checks) explains both.

### Which data the checks use

To find the place and the network of an address, the panel downloads two free databases from DB-IP, City Lite and ASN Lite. The download is about 65 MB and needs about 135 MB on the disk. It starts five minutes after ocpanel starts, or immediately when you turn the checks on. Until the download is complete, sign-ins are not checked.

If you entered a [license key of MaxMind](../block-countries/#2-use-the-maxmind-database-instead-optional) for the country rules, the panel downloads GeoLite2 City and GeoLite2 ASN from MaxMind instead.

## 2. How the score is calculated

Each of these signs adds points. The sum is at most 100.

| Sign | Points |
|---|---|
| The user would have had to travel faster than 1,000 km/h since the last sign-in, over more than 500 km. | 80 |
| The account has another open session more than 500 km away. | 80 |
| The place is more than 500 km from every place where the account usually signs in. | 40 |
| The account has not used this internet provider or company network before. | 20 |
| The account has not signed in from this country before. | 20 |
| The account has not used this device before. This applies only to the VPN. | 20 |
| The time of day is more than 2 hours from every sign-in of the last 30 days. | 10 |

New networks, countries and devices count from the second sign-in of an account. The time of day counts after 10 sign-ins. You therefore do not get alerts about every user when you turn the checks on.

**How the server recognizes a device.** The VPN client sends the name of the computer, the type of device and the name of the client, such as "alex-laptop, Windows, AnyConnect Windows". A new version of the client still counts as the same device. An attacker can send the same values, so this sign alone does not prove which device connects. To make sure that only certain devices connect, use [client certificates](../sign-in-with-certificates/).

**How the server records places.** Sign-ins that are at most 50 km apart count as the same place. The server deletes a place 180 days after the last sign-in from it, and saves up to 50 places for each account. It records every sign-in that worked, but not the refused ones.

**Private addresses.** The databases contain no place for private addresses. A sign-in from a private address is never refused.

**VPN and portal together.** A user's sign-ins to the VPN and to the portal use the same record. A place that is usual for the VPN is therefore also usual for the portal. Every way to sign in to the portal is checked: password, passkey, LDAP directory, identity provider, Cloudflare Access and the setup link in an email. If the server refuses a sign-in with a setup link, the link can still be used.

**What a refused person sees.** On the panel and the portal, the page shows: "This sign-in was refused: it does not match where this account usually signs in. An admin has been alerted."

**If a check cannot run.** A VPN connection waits at most 5 seconds for the check. If the check cannot run in this time, the sign-in to the VPN or the portal works. **Live events** and the alerts then show that it was not checked.

## 3. Turn the alerts on

In the panel, open **Alerts** and choose **Location checks**. You then get a message about each refused or unusual sign-in and about each sign-in that was not checked. The message contains the score and the reasons. If the sign-in was to the panel itself, the message goes to the owners and to the admin whose account was used. See [Get Alerts](../get-alerts/).

## 4. Help a user who was refused

1. In the panel, open **VPN users** and find the card **Refused by the location checks**. It lists the refused sign-ins to the VPN and the portal. Those to the portal have the label **User portal**.
2. Ask the user whether they signed in from this place.
3. Select one of the three buttons below the sign-in. From left to right, they are:

   - **Allow this place**, if it was the user. The place, the network and the country then count as usual for the user, and the next sign-in from there works.
   - {{< ui "Clear" >}}, if you only want to remove the sign-in from the list. The button {{< ui "Clear all" >}} at the top of the card removes all of them.
   - **Block this address**, if it was not the user. Choose how long the block lasts: 1 hour, 1 day, 1 week, or until you remove it. The firewall then drops connections from the address. The block appears on the page **Bans**. Also set a new password for the user, because someone else has the old one.

![The card Refused by the location checks with a refused sign-in from Brazil and the reasons. The three buttons below the sign-in are marked](/images/panel/location-refused.png?box=20,20,1995,556&mark=153,461,389,529,3)

Owners and operators can do this. The refused sign-in stays in **Live events**, and the audit log records what you did.

If the user is refused again after you selected **Allow this place**, the account probably still has an open session in another place. Open **Sessions** and end this session. A session in the portal cannot be ended there. It ends by itself when the user has not used it for 30 minutes, or for the time in `PANEL_SESSION_IDLE_MINUTES`. If the user cannot wait, [put the account on vacation](#5-before-a-user-travels).

## 5. Before a user travels

If a user travels, their sign-ins can look unusual. Put the account on vacation before they leave. The server then does not refuse the sign-ins of this account, and only sends alerts. You choose the last day of the vacation, up to 60 days ahead.

- **For a VPN user**: On the page **VPN users**, select **Vacation** for the user. Owners and operators can do this.
- **For another admin**: On the page **Admins**, select **Vacation** for the admin. Only owners can do this.
- **For yourself**: Admins can set their own vacation on the page **Your account**.

![The Vacation dialog for an admin, with the last day to pick](/images/panel/vacation.png)

## 6. See what the checks did

- **All VPN and portal sign-ins**: Open **Live events** and choose **Location checks**. The page lists every refused, unusual and unchecked sign-in.
- **One user**: Open the settings page of the VPN user. **Recent sign-ins** lists the user's sign-ins. **Known devices** lists the devices with the first and the last day of use. If a user lost or replaced a device, select **Forget** for it. The server then treats it as a new device.
- **The audit log**: It records refused and unusual sign-ins to the portal as `portal.login.location`, and those to the panel as `login.location`.
- **The log of the server**: [Logs](../logs/#lines-about-connections) explains the lines about each session.

This command shows the downloaded databases and their dates:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker exec openconnect ls -l /config/geoip
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo ls -l /var/lib/ocpanel/geoip
```
{{< /tab >}}
{{< /tabs >}}

## Behind a load balancer

The checks need the address of the user, not the address of the load balancer. Turn the PROXY protocol on, so that the load balancer sends the user's address to the server. See [Run Several Servers Behind A Load Balancer](../run-several-servers-behind-a-load-balancer/).

## Where the data comes from

The places and networks come from [IP Geolocation by DB-IP](https://db-ip.com), under the Creative Commons Attribution 4.0 license. With a MaxMind key, they come from GeoLite2 data created by MaxMind, available from [maxmind.com](https://www.maxmind.com).
