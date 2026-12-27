---
title: Add Extra Checks To An App
weight: 9
---

Some apps need more protection than others, for example the terminal of an important server. You can add conditions to a single app:

- The user has to use a passkey or a one-time code again before the app opens.
- The app opens only on a device that Microsoft Entra ID lists as compliant.
- The app opens only on certain days and at certain hours.
- The access of a user or a group ends after a certain day.

The conditions apply in addition to the portal sign-in and the firewall rules. All kinds of apps can have them. A new app has none.

To set the conditions, open **Apps** in the panel, select the app, and go to the part **Extra checks** in its dialog.

![The extra checks of an app: a passkey or code needed again after 15 minutes without use, and open from Monday to Friday, 7 AM to 7 PM](/images/panel/app-checks.png)

## Ask for a passkey or code

1. Before you turn this on, make sure that each user of the app has a passkey or an authenticator app. See [Add Two-Factor Login](../add-two-factor-login/). Users who have neither cannot open the app.
2. In **Extra checks**, set **Passkey or code** to **Needed**.
3. In **Good for**, enter for how many minutes the app opens without a new passkey or code. The default is 15 minutes, and the highest value is 10,080 minutes (seven days).

When a user opens the app, the portal asks for a passkey or a code. It does not ask if the user signed in to the portal with a passkey, or with a password and a code, within this time. A sign-in with only a password, through an identity provider or through Cloudflare Access does not count.

- **The time starts again when the user works with the app.** Typing, using the mouse, file transfers and requests to a web app count. A web page that reloads itself also counts.
- **One passkey or code counts for all apps of the user.** Each app uses its own number of minutes.
- **An open terminal, desktop or file page stays open** when the time is over. The portal asks again when the user opens the next one.
- **A web app asks as soon as the time is over.** If the user sent a form at this moment, the browser explains what to do. After the passkey or code, the user reloads the page to send the form again.
- **Wrong codes count as failed sign-ins.** After as many wrong codes as `PANEL_LOGIN_MAX_FAILURES` allows, the portal signs the user out and refuses new sign-ins for `PANEL_LOCKOUT_MINUTES`.

The portal also asks for a passkey or a code when such a user adds or removes a passkey, sets up an authenticator app or links another account. Otherwise, someone who finds an unlocked browser could add their own passkey and then open the app.

This has one gap: a user who has neither a passkey nor an authenticator app can add the first one with a recent sign-in alone. This is why each user should have one before you turn the condition on.

## Ask for a compliant device

1. Set up the device check with steps 1 to 4 of [Require A Compliant Device](../require-a-compliant-device/). You do not have to require a compliant device for any group.
2. In **Extra checks**, set **Compliant device** to **Needed**.

The app then opens only while the user's device is connected to the VPN, because the portal cannot see in the browser which device it is. This is what a user does:

1. Connect the device to the VPN. It must be the same VPN server whose portal the user opens.
2. Sign in to the portal and open the app.
3. Select **Check this device**. The browser opens a page inside the VPN, such as `http://192.168.255.1:8444`, and then the app.

The user does this once after each sign-in to the portal. If the browser already opens the portal through the VPN, this step is not needed.

If the device is not compliant, the page shows the reason, for example "the device LAPTOP-7 is not compliant in Entra ID". If the device disconnects from the VPN or is no longer compliant, the app closes. After a disconnection, this takes at most 30 seconds.

### What the check needs

- **The firewall of a Linux host**: If the host has a firewall of its own, allow VPN clients to connect to the port of the portal. With nftables, the rule is `iifname "vpns*" tcp dport 8444 accept` in the input chain.
- **Addresses from a RADIUS server**: If a RADIUS server gives users their VPN addresses, these addresses must be in the address pools of the server or in the networks of the groups. The page does not open for other addresses.
- **Browsers that warn about HTTP**: The page inside the VPN uses `http://`, and the VPN encrypts the connection. Chrome and Edge show a warning only if they are set to warn about private addresses too. An admin can allow the address with the policy `HttpAllowlist`.

### What the check does not prevent

A user can bypass the check on purpose. If they have a compliant device that is connected, they can copy the address of the check to another device within a minute and open the app there. If this is a risk for you, do not add the app to the portal. Let users open it only through the VPN, with a group that [requires a compliant device](../require-a-compliant-device/#5-require-a-compliant-device-for-a-group).

## Limit the days and hours

1. In **Extra checks**, set **Hours** to **On a schedule**.
2. Select the days.
3. Enter the start in **From** and the end in **Until**. If the end is earlier than the start, the app stays open past midnight.

The hours are in the time zone of the server. This is the time zone in the variable `TZ`. Without this variable, it is the time zone of the Linux host, or UTC in Docker.

Outside these hours, the portal shows the app with the label **Closed now**. If a user opens it, the page shows when it opens again. When the hours end, open terminals, desktops, file pages and web apps close within 30 seconds.

## Set a last day

Use this if someone needs an app only for some time, for example an external technician.

In **Extra checks**, the list **Last day** shows each user and group of the app. Enter a date next to the name. After this day, the app disappears from the portal of this user or group, and open pages close within 30 seconds. The others are not affected. In the panel, the page **Apps** shows the label **ended** next to the name.

- To give the access back, enter a later date or clear the date.
- If a user has access both by name and through a group, the later date applies. If one of the two has no date, the access does not end.
- If you selected the alert **Data allowances and last days** on the page [Alerts](../get-alerts/), you get a message when an access ends.

If the user's whole VPN access should end, set the last day for the user and not for the app. See [Set Data Allowances And Last Days](../set-data-allowances-and-last-days/).

## Single sign-on apps

Apps such as Grafana that [use the portal for the sign-in](../sign-in-to-apps-with-the-portal/) are not opened through the portal. The portal checks the conditions only when a user signs in to such an app, and when the app asks the portal for new tokens. How long a user stays signed in to such an app depends on the settings of the app.

If an app tries to sign a user in without showing a page (`prompt=none`) and the portal needs a passkey, a code or a device check, the app gets the error `interaction_required`.

## What the audit log records

| Action | What happened |
|---|---|
| `portal.confirm` | A user entered a passkey or a code for an app, correct or wrong. |
| `portal.device` | The portal accepted or refused a device for an app. |
| `apps.access.end` | The access of a user or a group ended on its last day. |
