---
title: Set Data Allowances And Last Days
weight: 6
---

You can limit how much data a user can send and receive through the VPN in a day or in a month. This limit is called a data allowance. You can also set the last day on which a user can connect, for example for a guest or for an employee who leaves.

When a user has used up the allowance, the server disconnects the user. The user can connect again when the next day or month begins. After the last day, the user cannot connect any more until an admin changes the date.

## Set an allowance or a last day

Owners and operators can do this:

1. Open the settings of the user or the group. For a user, select the name on the page **VPN users**. For a group, select **Change settings** on the page **Groups**.
2. Go to the card **Data allowance and last day**.
3. Enter the allowance in GB, for example `50` or `0.5`, and choose **Day** or **Month**. If you want, also enter the last day.
4. Select **Save the allowance and last day** at the bottom of the card.

![The card Data allowance and last day of the user sam. The upper part shows the allowances from the groups of sam and how much of them is used. The fields for an own allowance and an own last day, and the button to save, are marked](/images/panel/data-allowance.png?mark=69,572,1945,912,3&mark=67,1002,151,1086,4)

An allowance for a group applies to each member separately. If a group has 50 GB a month, every member can use 50 GB.

If a user has no own allowance, the allowances of all groups of the user apply. The server disconnects the user when the first of them is used up. If a user has no own last day, the earliest last day of the groups applies. The page of the user shows which allowances apply, where they come from, and how much of them is used.

## Choose how the server counts

Owners can choose this on the page **Settings**, on the tab **Quotas**, or with variables:

| Variable | Values | Meaning |
|---|---|---|
| `QUOTA_PERIODS` | `calendar` or `rolling` | With `calendar`, a day begins at midnight, and a month begins on the 1st. With `rolling`, a day is the last 24 hours, and a month is the last 30 days. |
| `QUOTA_COUNTS` | `both`, `download` or `upload` | Whether the server counts the data that the user downloads, uploads, or both. |
| `QUOTA_WARN_PERCENT` | A number, 80 by default | From which part of the allowance the server warns the admins, in percent. |

Midnight depends on the time zone. In Docker, set the variable `TZ`, for example `TZ=America/New_York`. Without it, the container uses UTC. A Linux host uses its own time zone.

[Environment Variables](../environment-variables/#data-allowances) describes these settings in detail.

## What happens at the limit

- **When a user has used 80 percent of an allowance**, the admins get an alert. They get it once for each day or month.
- **When the allowance is used up**, all VPN connections of the user end. New sign-ins are refused until the next period begins.
- **After the last day**, all VPN connections of the user end, and new sign-ins are refused. The page **VPN users** shows the user as **Expired**. The user is not deleted, so you can allow access again with a new date.

For each refused sign-in, the log of the server contains the reason:

```text
[2026-12-09 04:07:19 UTC] [WARN ] [session]    refused user alex from 203.0.113.9: alex has used all of 50 GB a month, from their own settings
```

The server counts the data of its users only while at least one user or group has an allowance. When you set the first allowance, all users begin at zero. ocserv reports the data once a minute. A user can therefore use slightly more than the allowance before the connection ends.

## See and reset the used data

The column **Data** on the page **VPN users** shows how much each user has used. Users can also see their own data and their last day in the [user portal](../../connect-devices/use-the-portal/).

If a user has used up the allowance and needs to connect again, you can do one of two things:

- Select **Reset data used** in the row of the user, and confirm it. The user begins at zero again and can connect immediately.
- Give the user a higher allowance.

## Get alerts

Open the page **Alerts**, and turn on the topic **Data allowances and last days**. You then get an alert when a user has used 80 percent, when a user was disconnected, and when a last day has passed. The topic also includes the last days of [apps](../add-extra-checks-to-an-app/#set-a-last-day) and of [firewall rules](../control-what-vpn-clients-reach/#change-the-rules). Owners get these alerts automatically once they have set up a way to receive alerts. [Get Alerts](../get-alerts/) explains this.

## In a failover cluster

All servers of a [failover cluster](../set-up-failover/) use the same allowances and count together. Each server sends the data of its users to the primary. The primary adds them up and sends the sum back to all servers.

If a replica loses contact with the primary, it continues to count by itself. It sends its numbers to the primary when the contact is back. Only the primary sends alerts. To change an allowance or to reset the used data, use the panel of the primary.
