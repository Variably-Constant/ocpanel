---
title: Onboard Users By Email
weight: 3
---

You can invite new users by email. The user gets a link, opens it, chooses a password, and sets up the authenticator app if your VPN needs one. You never see this password, and you do not have to send one.

If the user portal is off, the server cannot send such a link. You can then send the [onboarding kit](#send-the-onboarding-kit-instead) by email instead.

## What you need

- The [user portal](../turn-on-the-user-portal/) must be on, and your users must be able to open it. The link leads to the portal, at the host name of `VPN_ADDRESS` and port 8444. If your users open it from the internet, forward this port in your router, and do not change its number.
- You need a mail server that sends the message. An owner enters the mail server on the page **Alerts**, as described in [Get Alerts](../get-alerts/#4-enter-the-mail-server).

## Invite a user

For a new user:

1. On the page **VPN users**, select **Add a user** at the top right.
2. Enter the name of the user, and enter the email address in **Email**.
3. Select **Email a setup link** instead of a password.
4. Select **Add user**.

![The dialog Add a user. The fields for the name and the email address, the choice Email a setup link, and the button Add user are marked](/images/panel/onboard-add-user.png?mark=70,172,478,540,2&mark=506,660,914,746,3&mark=740,914,916,998,4)

For a user who already exists, select **New password** in the row of the user, and then select **Or email a setup link**. The present password of this user stops working immediately.

You can also enter a different address in this dialog. If the user has no email address yet, the server saves it as the address of the user. If the user already has one, the server saves it as an additional address and offers it the next time.

A link works once, and for 72 hours. If you send a new link to the same user, the old one stops working. The page **VPN users** shows until when a link works. The audit log contains every link that was sent, used or refused.

## What the user does

1. The user opens the link. The page shows the name of the user and a button to continue. Some mail programs open links automatically to check them. This does not use up the link.
2. The user continues and chooses a password.
3. If your VPN needs a code, the page then shows a QR code. The user scans it with an authenticator app.
4. The user is now in the portal and can see how to connect a device. The page also suggests adding a [passkey](../turn-on-the-user-portal/#passkeys-need-a-fixed-name), with which the user can sign in to the portal without a password.

![The page that a setup link opens. It shows the name of the user and a button to continue](/images/panel/portal-setup.png)

## Change how long a link works

Open the page **Settings**, select the tab **Onboarding**, and enter the number of hours, from 1 to 168. You can also use the variable `ONBOARDING_LINK_HOURS`.

## Send the onboarding kit instead

If the user portal is off, you can send the onboarding kit by email. The kit is the page that the panel shows after you have added a user. It contains the address of the server and the steps for each VPN client.

1. An owner has to allow this first. Open **Settings**, select the tab **Onboarding**, and turn on the option for emailing the kit. You can also set the variable `ONBOARDING_EMAIL_KIT=true`.
2. Add a user, or give a user a new password. The page with the kit now has the button **Email the kit** beside **Print**.
3. Select this button, and enter the address.

The dialog has the options **Include the password** and **Include the authenticator key**. Both are off at first, because everyone who can read the mailbox could then read them. If you leave them off, give the password and the key to the user in a different way, for example by phone.
