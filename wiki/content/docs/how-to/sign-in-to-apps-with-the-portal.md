---
title: Sign In To Apps With The Portal
weight: 7
---

The user portal is an OpenID Connect provider. Apps that sign users in with OpenID Connect send VPN users to the portal, which signs them in to the app with their portal sign-in, and signing out of the portal signs them out of apps that take a back-channel logout. An admin registers each app on the panel's **Apps** page with the users and groups who may sign in to it. Single sign-on needs the user portal, `PANEL_PORTAL_ENABLED=true`.

## 1. Register an app

On **Apps**, the **Single sign-on apps** card names the portal as the provider:

- **Issuer**: the portal's own address, `PANEL_PORTAL_PUBLIC_URL` when it is set, else `https://<host of VPN_ADDRESS>:<PANEL_PORTAL_PORT>`.
- **Discovery**: the issuer followed by `/.well-known/openid-configuration`.
- **Signing key**: the ID of the key that signs the portal's tokens, when it was made and when a new one replaces it.

The card's add button opens a dialog:

- **Client ID**: what the app sends as its `client_id`, in lower-case letters, digits and hyphens.
- **Title**: what the panel calls it.
- **Redirect URIs**: one per line, exactly as the app sends them. Each uses `https`, an app's own scheme such as a mobile app's, or `http` only to `localhost`, `127.0.0.1` or `[::1]`.
- **Post-logout redirect URIs**: where the app may send a user after signing out, one per line. Optional.
- **Back-channel logout URI**: where the portal tells the app that a user's portal session ended, `http` or `https`. Optional.
- **Users** and **Groups**: who may sign in to it, separated by commas.

Saving a new app shows its client secret once, with a button that copies it. The panel keeps only the secret's SHA-256. **New secret** in the app's row gives it another, and the app's tokens stop working.

![The Single sign-on apps card: the portal's issuer and discovery address, and the app Grafana with its redirect address and who may sign in to it](/images/panel/sso-apps.png)

## 2. Set up the app

An app that reads the discovery document needs the issuer, the client ID and the secret. An app set up with each endpoint takes these paths under the issuer:

| Endpoint | Path |
|---|---|
| Authorization | `/oidc/authorize` |
| Token | `/oidc/token` |
| UserInfo | `/oidc/userinfo` |
| JWK Set | `/oidc/jwks` |
| End session | `/oidc/logout` |

The app's server must reach the portal at the issuer's host and trust the portal's certificate, the user portal's on **Keys and certificates**. One a public CA issued needs nothing more; otherwise give the app the CA that issued it.

Grafana and Gitea sign in only users with an email address. Give one in **Email** when adding the user on **VPN users**, or later in the **Email** card of their settings, which their name opens.

### Grafana

Grafana's generic OAuth takes each endpoint. With Grafana at `https://grafana.example.com`, register the redirect URI `https://grafana.example.com/login/generic_oauth` and set:

```ini
GF_AUTH_GENERIC_OAUTH_ENABLED=true
GF_AUTH_GENERIC_OAUTH_NAME=Portal
GF_AUTH_GENERIC_OAUTH_CLIENT_ID=grafana
GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET=<the secret>
GF_AUTH_GENERIC_OAUTH_SCOPES=openid profile email groups
GF_AUTH_GENERIC_OAUTH_AUTH_URL=<issuer>/oidc/authorize
GF_AUTH_GENERIC_OAUTH_TOKEN_URL=<issuer>/oidc/token
GF_AUTH_GENERIC_OAUTH_API_URL=<issuer>/oidc/userinfo
GF_AUTH_GENERIC_OAUTH_USE_PKCE=true
GF_AUTH_GENERIC_OAUTH_LOGIN_ATTRIBUTE_PATH=preferred_username
GF_AUTH_GENERIC_OAUTH_TLS_CLIENT_CA=<the CA of the portal's certificate>
```

Leave out `TLS_CLIENT_CA` when a public CA issued the portal's certificate.

### Gitea

Gitea reads the discovery document. With Gitea at `https://gitea.example.com` and the source named `portal`, register the redirect URI `https://gitea.example.com/user/oauth2/portal/callback` and add the source:

```bash
gitea admin auth add-oauth --name portal --provider openidConnect \
  --key gitea --secret '<the secret>' \
  --auto-discover-url '<issuer>/.well-known/openid-configuration' \
  --scopes profile --scopes email --scopes groups
```

To make a user's Gitea account at their first sign-in, set in `app.ini`:

```ini
[oauth2_client]
ENABLE_AUTO_REGISTRATION = true
USERNAME = preferred_username
ACCOUNT_LINKING = auto
```

Gitea must trust the portal's certificate through the system's CA store, or the file `SSL_CERT_FILE` names.

### Cloudflare Access

Cloudflare Access can sign people in to the applications it protects through the portal, as a generic OpenID Connect login method. Cloudflare's servers call the portal's token endpoint and JWK Set, so the portal must answer at its issuer from the internet; behind a proxy, set `PANEL_PORTAL_PUBLIC_URL`, as [Put The Panel Behind Cloudflare Access](../put-the-panel-behind-cloudflare-access/) shows.

Register the app with the redirect URI `https://<team name>.cloudflareaccess.com/cdn-cgi/access/callback` and the groups whose members may sign in. The portal sends `groups` only for the `groups` scope, and Cloudflare requests scopes beyond its own only through `config.scopes` in its API, so add the login method there, with `POST /accounts/<account ID>/access/identity_providers` as Cloudflare's [Generic OIDC](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/generic-oidc/) page shows:

```json
{
  "name": "VPN portal",
  "type": "oidc",
  "config": {
    "client_id": "<client ID>",
    "client_secret": "<the secret>",
    "auth_url": "<issuer>/oidc/authorize",
    "token_url": "<issuer>/oidc/token",
    "certs_url": "<issuer>/oidc/jwks",
    "pkce_enabled": true,
    "email_claim_name": "email",
    "claims": ["groups"],
    "scopes": ["openid", "email", "profile", "groups"]
  }
}
```

Access identifies people by the `email` claim, which the portal sends for users with an email address, with `email_verified` false; Access accepts that. An Access policy can include **OIDC Claim** `groups` with a group's name for this login method; it matches one of the user's groups.

## What users see

- An app sends the user to the portal. A user signed in to the portal goes straight back to the app, signed in; one who is not signs in to the portal first and then goes on to the app.
- There is no consent screen: the app's users and groups determine who signs in to it. Anyone else goes back to the app with `access_denied`.
- An app that signs the user out sends them to the portal's end-session address. With the ID token the portal gave it, naming the user's portal session, the portal signs them out at once and returns them to a post-logout redirect URI the app registered, with the app's `state`. Without one the portal asks first.

![The portal's sign-out page: Grafana asks to sign you out of the portal, with a button that signs out and one that goes back](/images/panel/portal-sign-out.png)

## How the portal treats an app

- It supports the authorization code flow only. A code works once, for 60 seconds, at the redirect URI it was issued for. PKCE is taken with the `S256` method alone; a code issued without a challenge takes no verifier.
- An app authenticates at the token endpoint with its client ID and secret, by HTTP Basic or in the form.
- ID tokens are signed with RS256 by a 2048-bit RSA key. A new key replaces it every `OIDC_KEY_ROTATION_DAYS` days, 90 unless the **User portal** tab of **Settings** says otherwise, from 7 to 365, and **Replace now** on the card replaces it at once. A replaced key stays in the JWK Set for 7 days.
- An access token works for 10 minutes at most, never past the end of the portal session it came from. A refresh token works once, gives a new one, and ends with the portal session; refreshing does not keep the portal session alive.
- The scope `profile` gives `name` and `preferred_username`, the VPN user name; `email` gives `email`, with `email_verified` false; `groups` gives `groups`, the user's groups. `sub` is a random identifier the portal keeps for each user, the same for every app. UserInfo returns the same claims.
- When a portal session ends by a sign-out, an app's end-session request, the user's removal, or a password change, which ends the user's other sessions, each app with a back-channel logout URI that the session signed in to gets a logout token at once. A session that ends by idling out or reaching its absolute limit tells its apps within 30 seconds. A logout token names the session's `sid` and the user's `sub`. The portal tries again with growing waits while the token is good, 2 minutes, and the audit log records an app it could not tell. Over `https`, the app's certificate must come from a public CA.
- The audit log records each app registered, changed, given a new secret or removed, each sign-in to an app, and each signing key an owner replaces.
- In a failover cluster, the apps, the signing keys and the users' identifiers are shared. A replica signs users in to apps with the primary's keys.

Checked with Grafana 12.4.14 and Gitea 1.25.4, as Alpine 3.24 packages them, and with Cloudflare Access on 2026-12-15.
