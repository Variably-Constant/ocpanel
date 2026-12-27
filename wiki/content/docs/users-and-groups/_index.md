---
title: Users And Groups
weight: 3
---

A **VPN user** is a person or a device that can connect to the VPN. If the user portal is on, VPN users can also sign in there. VPN users cannot open the admin panel. For that, a person needs an [admin account](../server/add-admins/).

A **group** contains users who need the same settings, for example the same networks and DNS servers. You can also use a group in firewall rules and for apps, so that you do not have to select each user.

## How users get into the server

- **You add them** in the panel or with a command. The panel then shows a page with the password and the steps for each device.
- **You invite them by email.** Each user gets a link, chooses a password, and sets up a device.
- **Your company directory adds them**, for example Microsoft Entra ID or Okta. The directory then also changes and removes them.

## Where a setting comes from

You can change a setting in three places. If the same setting has a value in more than one place, the server uses the value from the last row that has one:

| Where you change it | For whom it applies | Example |
|---|---|---|
| The page **Settings** | All VPN users | All data of a device goes through the VPN. |
| The settings of a group | The members of this group | Contractors can use only two networks. |
| The settings of a user | This user | One contractor can also use a third network. |

{{< cards >}}
  {{< card link="manage-users/" title="Manage Users" subtitle="Add, change, lock and remove users, and see who is connected." >}}
  {{< card link="turn-on-the-user-portal/" title="Turn On The User Portal" subtitle="Give your users a website on which they can manage their own account." >}}
  {{< card link="onboard-users-by-email/" title="Onboard Users By Email" subtitle="Send new users a link with which they set up their account themselves." >}}
  {{< card link="change-settings-for-a-group-or-user/" title="Change Settings For A Group Or User" subtitle="Give some users other networks, DNS servers, speeds or time limits." >}}
  {{< card link="offer-groups-at-sign-in/" title="Offer Groups At Sign-in" subtitle="Let users who are in several groups choose one when they connect." >}}
  {{< card link="set-data-allowances-and-last-days/" title="Set Data Allowances And Last Days" subtitle="Limit how much data a user can use, and until which day." >}}
  {{< card link="provision-users-from-a-directory/" title="Provision Users From A Directory" subtitle="Let Entra ID, Okta, OneLogin, JumpCloud or Google Workspace add and remove users." >}}
{{< /cards >}}
