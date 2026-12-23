---
title: Put The Panel Behind Cloudflare Access
weight: 6
---

Cloudflare Access can stand in front of the panel and the user portal. Access signs a token for each request it lets through, and ocpanel checks that token: its signature against the keys Access publishes, its team, its application and its times. A person whose Access identity is linked to their admin or VPN account is signed in when they open the page.

This is apart from signing in through Cloudflare Access as an OpenID Connect provider, which [Sign In To The Panel With An Identity Provider](../sign-in-to-the-panel-with-an-identity-provider/) covers.

## What changes

- From outside `PANEL_LAN_NETWORKS`, a request without a valid Access token is refused. From the LAN, the normal sign-in stays, so the panel still opens when Cloudflare or the tunnel is down.
- A request from a Cloudflare Tunnel connector that `PANEL_ACCESS_CONNECTORS` lists needs a valid token, even when the connector is in the LAN. ocpanel sees the connector's address, not the visitor's.
- A token that fails a check is refused from any address.
- The panel's port admits only loopback, `PANEL_LAN_NETWORKS` and the connectors; the VPN pools and `PANEL_ALLOWED_NETWORKS` no longer reach it directly. With Access in front of the portal, its port and its web apps port do the same, in place of `PANEL_PORTAL_NETWORKS`. Behind Cloudflare's proxy they also admit Cloudflare's ranges, as [below](#behind-cloudflares-proxy).
- A person whose Access identity is linked signs in without a password. Access's own sign-in takes the place of ocpanel's second factor, as a provider's does. On the panel, the location checks still apply.
- After they sign out, or after a session ends at `PANEL_SESSION_IDLE_MINUTES` or `PANEL_SESSION_MAX_HOURS`, the sign-in page waits for them to select **Continue as** their name **with Cloudflare Access**. The browser remembers this until it ends its session, which most browsers do when they close. On the portal, an app that asks for a new sign-in gets the same button.
- An identity is linked by its Access user ID, never by its email. A service token names no user and signs no one in.

## 1. Add the Access applications

In Cloudflare's Zero Trust dashboard, add a self-hosted application for the panel's address, and one for the user portal's if it is on. The portal's application also covers its web apps port: ocpanel checks requests there with the portal's AUD tag, so that port has to reach users through the same application.

Copy each application's AUD tag: go to **Access controls** > **Applications**, select **Edit** for the application, and copy the **Application Audience (AUD) Tag** from **Additional settings**. Your team domain is `<team-name>.cloudflareaccess.com`.

## 2. Set the variables

Add them to `/etc/ocpanel/ocpanel.env`, then restart ocpanel:

```text
PANEL_ACCESS_TEAM_DOMAIN='yourteam.cloudflareaccess.com'
PANEL_ACCESS_AUD='<the panel application's AUD tag>'
PANEL_PORTAL_ACCESS_AUD='<the portal application's AUD tag>'
PANEL_ACCESS_CONNECTORS='192.168.1.20/32'
```

Set `PANEL_ACCESS_CONNECTORS` only when a Cloudflare Tunnel connector reaches ocpanel, to the connector's address or the network it connects from. `ocpanel check-config` shows what ocpanel read:

```text
cloudflare access: https://yourteam.cloudflareaccess.com in front of the panel and the portal; requests from outside the lan networks need its token
cloudflare tunnel connectors: 192.168.1.20/32; requests from them need the token too
```

With [`PANEL_ACCESS_PROXIED`](#behind-cloudflares-proxy) set, it adds `cloudflare proxy: the ports behind access admit cloudflare's published ranges, read every 5 minutes`.

Behind Access, people reach the panel, the portal and its web apps at the applications' names, on port 443. Give ocpanel those addresses too, so that link invitations, the portal's redirect URI and the issuer of the portal's tokens name them rather than ocpanel's own ports:

```text
PANEL_PUBLIC_URL='https://panel.example.com'
PANEL_PORTAL_PUBLIC_URL='https://portal.example.com'
PANEL_PORTAL_APPS_PUBLIC_URL='https://apps.example.com'
```

## 3. Link your identity

Open the panel through Access and sign in with your password. On **Account**, under **Linked sign-ins**, select the Cloudflare Access button, check the email the dialog names, and select **Link**. From then on, opening the panel through Access signs you in. VPN users link theirs the same way on the portal's **Account** page.

A link invitation works too: the person opens it through Access and selects the Cloudflare Access button there. **Account** unlinks the identity, as it does a provider's.

## Behind Cloudflare's proxy

When Cloudflare proxies the panel's and the portal's names, requests reach ocpanel from Cloudflare's addresses. Add this beside the other variables, then restart ocpanel:

```text
PANEL_ACCESS_PROXIED='true'
```

The ports behind Access then also admit Cloudflare's published IP ranges, which ocpanel reads from Cloudflare's API at `https://api.cloudflare.com/client/v4/ips`:

- It reads them when it starts and every 5 minutes. The list's etag, a digest of the list, says whether it changed; a changed list goes into the firewall and the web process at once.
- The last list read is kept, so a restart admits it at once. Until a read has succeeded, no Cloudflare range is admitted, and only the LAN and the connectors reach those ports.
- A read that fails leaves the list in force, and its reason goes to the log.
- A read waits at most 5 seconds to connect and 10 seconds for the whole reply, takes at most 1 MiB and follows no redirect.

A server that Cloudflare reaches only through a tunnel needs none of this: leave `PANEL_ACCESS_PROXIED` unset, and list the connector in `PANEL_ACCESS_CONNECTORS`.

## What Access does not cover

- The portal's OpenID Connect endpoints that app servers call directly answer without Access: discovery, the signing keys, the token endpoint and UserInfo. They show no sign-in page, and the token and UserInfo endpoints still need the app's secret or a token. See [Sign In To Apps With The Portal](../sign-in-to-apps-with-the-portal/).
- `/metrics` on the panel's port also accepts an Access service token, which names no user. The scrape still needs ocpanel's metrics token. `METRICS_PORT` is not behind Access.
- The [REST API](../use-the-rest-api/) at `/api/v1` accepts an Access service token too. Each request still needs an ocpanel API token.

## How the token is checked

- The token comes in the `Cf-Access-Jwt-Assertion` header. It must be signed with RS256, PS256, ES256 or ES384 by a key Access publishes at `https://<team-name>.cloudflareaccess.com/cdn-cgi/access/certs`, name the team as its issuer and the application's AUD tag in its audience, and be current within 60 seconds.
- ocpanel reads the keys when a token first needs them, and again when a token is signed with a key it does not have, at most once a minute, so it picks up Cloudflare's key changes. A request that comes while the keys are being read waits for that read.
- Reading the keys waits at most 5 seconds to connect and 10 seconds for a reply, and takes at most 1 MiB.
- In a [failover cluster](../set-up-failover/), a replica signs linked people in, but links no identity.
- Each sign-in, refusal of an unlinked identity and link is in the audit log.
