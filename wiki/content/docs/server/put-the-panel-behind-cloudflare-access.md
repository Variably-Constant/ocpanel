---
title: Put The Panel Behind Cloudflare Access
weight: 11
---

Cloudflare Access is a service that puts a sign-in page of Cloudflare in front of your website. Only people who have signed in there can open the website. You can use it for the admin panel and for the user portal of ocpanel.

After the sign-in, Cloudflare adds a signed token to every request. ocpanel checks this token itself, so nobody can go around Cloudflare. If you link the Cloudflare identity of a person to an account in ocpanel, this person is signed in to ocpanel as soon as they open the page.

If you only want to use Cloudflare as a place where your admins sign in, and do not want to put the panel behind it, read [Sign In To The Panel With An Identity Provider](../sign-in-to-the-panel-with-an-identity-provider/).

## 1. Add the panel and the portal at Cloudflare

1. Open the Zero Trust dashboard of Cloudflare, and add a self-hosted application for the address of the panel.
2. If you use the user portal, add a second application for the address of the portal. This application must also include the port of the portal's web apps.
3. Copy the tag of each application. To find it, go to **Access controls** > **Applications**, select **Edit** beside the application, and open **Additional settings**. The tag is in the field **Application Audience (AUD) Tag**.
4. Write down your team domain. It looks like `yourteam.cloudflareaccess.com`.

## 2. Enter the data in ocpanel

Set these [variables](../change-a-setting/#with-a-variable), and restart ocpanel:

```text
PANEL_ACCESS_TEAM_DOMAIN=yourteam.cloudflareaccess.com
PANEL_ACCESS_AUD=<the tag of the panel's application>
PANEL_PORTAL_ACCESS_AUD=<the tag of the portal's application>
PANEL_PUBLIC_URL=https://panel.example.com
PANEL_PORTAL_PUBLIC_URL=https://portal.example.com
PANEL_PORTAL_APPS_PUBLIC_URL=https://apps.example.com
```

The last three variables are the addresses at which people open the panel, the portal and the web apps through Cloudflare. ocpanel uses these addresses in its links. The three addresses must be different. Otherwise, a harmful web app could read data of the portal or the panel in the browser.

Then set one more variable. It depends on how the requests from Cloudflare get to your server:

| Your setup | Variable |
|---|---|
| You use a Cloudflare Tunnel. | Set `PANEL_ACCESS_CONNECTORS` to the address of the computer on which the program `cloudflared` runs, such as `192.168.1.20/32`. |
| Your DNS name goes through the proxy of Cloudflare. | Set `PANEL_ACCESS_PROXIED=true`. The panel and the portal then also accept connections from the [networks of Cloudflare](#how-ocpanel-gets-the-networks-of-cloudflare). |

To check your settings, run the command [`ocpanel check-config`](../commands/#ocpanel-check-config). Its output contains lines like these:

```text
cloudflare access: https://yourteam.cloudflareaccess.com in front of the panel and the portal; requests from outside the lan networks need its token
cloudflare tunnel connectors: 192.168.1.20/32; requests from them need the token too
```

If you already use passkeys, note that a passkey works only with one address. From now on, this is the address in `PANEL_PUBLIC_URL` or `PANEL_PORTAL_PUBLIC_URL`. If a passkey was added at a different address, its owner has to add it again. Authenticator apps are not affected.

## 3. Link your identity

1. Open the panel through Cloudflare, and sign in with your password.
2. Select the circle with your initials in the upper right corner, and then **Your account**.
3. Under **Linked sign-ins**, select the button with the cloud, **Link Cloudflare Access**.

   ![The card Linked sign-ins on the page Your account. The button with the cloud is marked](/images/panel/account-access.png?box=0,0,1290,427&mark=58,270,160,372,3)

4. Check the email address that the dialog shows, and select **Link**.

From now on, you do not need your password when you open the panel through Cloudflare. VPN users can do the same on the page **Account** of the user portal.

You can also send a link invitation to another person. This person opens the invitation through Cloudflare and selects the button there.

## What changes for you and your users

- **From the internet**, you can open the panel and the portal only through Cloudflare. ocpanel refuses every request without a valid token.
- **From the networks in `PANEL_LAN_NETWORKS`**, you can still open the panel directly and sign in with your password. You can therefore use the panel even when Cloudflare does not work. This does not apply to requests that come through a Cloudflare Tunnel. They always need a token, because ocpanel sees only the address of the tunnel and not the address of the visitor.
- **All other networks are blocked.** The ports accept connections only from the server itself, from `PANEL_LAN_NETWORKS`, from the tunnel, and from Cloudflare if you have set `PANEL_ACCESS_PROXIED`. ocpanel does not use the networks in `PANEL_ALLOWED_NETWORKS` and `PANEL_PORTAL_NETWORKS` any more. Computers that are connected to the VPN cannot open the panel directly either.
- **ocpanel does not ask for a second factor**, because Cloudflare has already checked the person. If you use the location checks, ocpanel still does them.
- **After you sign out**, the sign-in page shows the button **Continue as** with your name. You are not signed in again before you select it.

ocpanel recognizes a person by the user ID at Cloudflare, and not by the email address. The audit log contains every sign-in, every refused request and every new link.

## Web apps with their own names

If you give [web apps their own host names](../publish-web-apps-through-the-portal/#4-give-an-app-its-own-name), do these three things at Cloudflare:

- Add the host names to the application of the portal. You can use a wildcard in the field **Subdomain**. For the domain `example.com`, the wildcard `*.apps` includes `wiki.apps.example.com`.
- If you use a Cloudflare Tunnel, leave the field **HTTP Host Header** empty. ocpanel uses the host name from the browser to find the correct app.
- Make sure that you have a certificate at Cloudflare for these names. The free certificate, Universal SSL, is valid for `wiki.example.com`, but not for `wiki.apps.example.com`. For the second name, you need an advanced certificate or your own certificate.

## Requests that work without a person

Some requests come from programs and not from people. They work as follows:

- **Apps that use the portal for their sign-in** can open the addresses that they need for this without a token from Cloudflare. These addresses do not show a sign-in page. Where it is necessary, the app proves its identity with its own secret or token.
- **The metrics** at `/metrics` on the port of the panel accept a service token of Cloudflare. The program also needs the metrics token of ocpanel. The separate port in `METRICS_PORT` does not use Cloudflare Access.
- **The [REST API](../use-the-rest-api/)** at `/api/v1` accepts a service token of Cloudflare. The program also needs an API token of ocpanel.

A service token belongs to a program and not to a person. Nobody can sign in to the panel or the portal with it.

## Technical details

### How ocpanel checks the token

- The token is in the header `Cf-Access-Jwt-Assertion`. It must have a signature with the method RS256, PS256, ES256 or ES384, made with one of the keys that Cloudflare publishes for your team. It must also contain the name of your team and the tag of your application.
- The clock of the server may differ by up to 60 seconds from the times in the token.
- ocpanel downloads the keys from Cloudflare when it needs them for the first time. If a token was signed with an unknown key, ocpanel downloads the keys again, but not more than once a minute.
- The web apps of the portal never get the token. ocpanel removes the cookie `CF_Authorization` and all headers that begin with `Cf-Access-` before it passes a request to an app.
- In a [failover cluster](../set-up-failover/), a person with a linked identity can sign in to the replica. To link a new identity, use the primary.

### How ocpanel gets the networks of Cloudflare

With `PANEL_ACCESS_PROXIED=true`, ocpanel downloads the list of Cloudflare's networks from `https://api.cloudflare.com/client/v4/ips` when it starts, and then every 5 minutes. If the list has changed, ocpanel changes its firewall rules immediately.

ocpanel saves the list, so it can use it at the next start. If a download fails, it uses the last list, and the log shows the reason. Before the first successful download, you can open the panel and the portal only from `PANEL_LAN_NETWORKS`.
