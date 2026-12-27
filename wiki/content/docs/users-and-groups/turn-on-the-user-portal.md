---
title: Turn On The User Portal
weight: 2
---

The user portal is a website for the people who use your VPN. It saves you work, because users can do these things there without your help:

- See how to connect a device, with links to the VPN clients and the address of the server.
- Change their password, set up an authenticator app, and add passkeys.
- See their own VPN connections, and end them.
- Open the [apps](../../apps/) that you give them, without a VPN client.

The portal is off until you turn it on. When it is on, you can send your users the link to [Use The User Portal](../../connect-devices/use-the-portal/). This page explains the portal to them.

## 1. Turn on the portal

The portal uses TCP port 8444. If you give your users web apps, these use TCP port 8448.

{{< tabs >}}
{{< tab name="Docker" >}}
1. Add these lines to `docker-compose.yml`:

   ```yaml
       environment:
         PANEL_PORTAL_ENABLED: "true"
       ports:
         - "8444:8444"
         - "8448:8448"
   ```

   Use the same port number on both sides of the colon, because the portal uses this number in its links.
2. Start the container again with `docker compose up -d`.
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Add this line to `/etc/ocpanel/ocpanel.env`:

   ```text
   PANEL_PORTAL_ENABLED=true
   ```

2. Restart ocpanel with `sudo systemctl restart ocpanel`. On Alpine, use `rc-service ocpanel restart`.
3. If the computer has a firewall, open TCP ports 8444 and 8448 in it. [Ports And Connections](../ports/#open-a-port-in-the-firewall-of-a-linux-host) shows the commands.
{{< /tab >}}
{{< /tabs >}}

If your users should open the portal from the internet and your server is behind a router, forward TCP ports 8444 and 8448 in the router to the server. Do not change the port numbers.

Then open the portal in your browser, for example at `https://vpn.example.com:8444/`:

![The sign-in page of the user portal, with fields for the VPN user name and the password, and a button for a passkey](/images/panel/portal-sign-in.png)

## 2. Use a certificate that browsers trust

Without your own certificate, the portal uses the certificate of the panel. If the server has created this certificate itself, the browsers of your users show a warning. To avoid this, get a certificate from a public certificate authority, such as Let's Encrypt, for the name of the portal. Enter the paths of the two files in these [variables](../change-a-setting/#with-a-variable):

```text
PANEL_PORTAL_CERT=/path/to/fullchain.pem
PANEL_PORTAL_KEY=/path/to/privkey.pem
```

When you renew the certificate, the portal uses the new one without a restart.

## 3. Choose who can open the portal

Without a setting, everyone on the internet can open the sign-in page of the portal. Your users can therefore use it at home. If you do not want this, enter the networks from which users can open the portal in the variable `PANEL_PORTAL_NETWORKS`. These are, for example, the network of your office and the network of the VPN:

```text
PANEL_PORTAL_NETWORKS=192.168.1.0/24, 10.10.10.0/24
```

Users can open the portal only with a name that belongs to your server. The portal accepts the name in `VPN_ADDRESS`, the name in `PANEL_HOSTNAME`, and the name in `PANEL_PORTAL_PUBLIC_URL`. If your users open the portal through a [reverse proxy](../run-behind-a-reverse-proxy/) with a different name, set `PANEL_PORTAL_PUBLIC_URL` to this address.

## 4. Choose how users sign in

Users can sign in to the portal in three ways:

- **With their VPN password.** If your VPN also asks for a code, the portal asks for the code too. A user who does not have an authenticator app yet can sign in with only the password, but can then do nothing except set up the app.
- **With a passkey.** Users can add a passkey on the page **Account** of the portal. After that, they do not need their password and their code to sign in to the portal. A passkey does not work for the VPN connection itself.
- **With the account of your company.** If you have an identity provider, such as Microsoft Entra ID, Google Workspace or Okta, your users can sign in there. [Sign In To The User Portal With An Identity Provider](../sign-in-to-the-portal-with-an-identity-provider/) describes how to set this up. You can also allow only this way.

The portal signs users out after 30 minutes in which they do nothing, and after 12 hours in every case. You can change these times with the variables `PANEL_SESSION_IDLE_MINUTES` and `PANEL_SESSION_MAX_HOURS`. They also apply to the admin panel.

### Passkeys need a fixed name

A passkey works only with one host name. This is the name in `PANEL_PORTAL_PUBLIC_URL`, or the name in `VPN_ADDRESS` if you have not set `PANEL_PORTAL_PUBLIC_URL`. If you change this name later, all your users have to add their passkeys again. When ocpanel starts, it writes the name to its log:

```text
portal passkeys: available, bound to vpn.example.com
```

If you use security keys, they must be able to store passkeys. The portal asks for a passkey without asking for a name first, and does not show whether a user exists.

## Remove the passkey of a user

If a user has lost a phone or a computer with a passkey:

1. On the page **VPN users**, select the name of the user.
2. Under **Portal passkeys**, remove the passkey.

This also signs the user out of the portal. Note that a new password does not remove passkeys.

![The card Passkeys on the page Account of the user portal, with one passkey and a field for the name of a new one](/images/panel/portal-passkeys.png)
