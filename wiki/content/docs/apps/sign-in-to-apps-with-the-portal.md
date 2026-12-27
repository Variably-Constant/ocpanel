---
title: Sign In To Apps With The Portal
weight: 8
---

Many apps, such as Grafana and Gitea, can use another server for the sign-in. With ocpanel, this server can be your user portal. Your users then sign in to these apps with their VPN account and do not need another password. This is called single sign-on, and the portal uses the standard OpenID Connect for it.

You need the [user portal](../turn-on-the-user-portal/) for this.

## Before you start

- **The app must be able to connect to the portal.** The server of the app connects to the portal at the portal's address, such as `https://vpn.example.com:8444`.
- **The app must trust the certificate of the portal.** If the certificate is from a public CA, you do not have to do anything. Otherwise, install the CA of the certificate on the server of the app. In Docker, this is the file `/config/certs/ca.pem`, unless you set `PANEL_PORTAL_CERT` or `PANEL_CERT`.
- **Some apps need an email address for each user**, for example Grafana and Gitea. In the panel, open **VPN users**, select the name of the user, and enter the address on the card **Email**.

## 1. Register the app in the panel

1. In the panel, open **Apps** and go to the card **Single sign-on apps**.
2. Note the address under **Issuer**. You need it in step 2.
3. Select **Add single sign-on app** at the top right of the card, and fill in the fields:

   | Field | What to enter |
   |---|---|
   | **Client ID** | A short name of lowercase letters, digits and hyphens, such as `grafana`. |
   | **Title** | The name that the panel and the portal show. |
   | **Redirect URIs** | The address to which the portal sends the user after the sign-in. The documentation of the app contains it. Enter it exactly as there, one address in each line. It must begin with `https://`. Exceptions are `http://localhost` and the address of a mobile app. |
   | **Post-logout redirect URIs** | Optional: the address to which the portal sends the user after they signed out. |
   | **Back-channel logout URI** | Optional: the address at which the portal tells the app that a user signed out. |
   | **Users** and **Groups** | Who can sign in to the app. Separate several names with commas. |
   | **Extra checks** | [More conditions](../add-extra-checks-to-an-app/), such as a passkey. A new app has none. |

4. Select **Add**. The panel shows the client secret of the app. Copy it now, because the panel shows it only once.

If you lose the secret, select **New secret** in the row of the app. The old secret then stops working.

![The Single sign-on apps card: the portal's issuer and discovery address, and the app Grafana with its redirect address and who may sign in to it](/images/panel/sso-apps.png)

## 2. Set up the app

Most apps need only the issuer, the client ID and the client secret. They read everything else from the portal. The card **Single sign-on apps** also shows this address as **Discovery**. If an app asks for each address separately, add these paths to the issuer:

| Address | Path |
|---|---|
| Authorization | `/oidc/authorize` |
| Token | `/oidc/token` |
| UserInfo | `/oidc/userinfo` |
| JWK Set | `/oidc/jwks` |
| End session | `/oidc/logout` |

In the examples below, replace `<issuer>` with the address from the card and `<the secret>` with the client secret.

### Grafana

If Grafana is at `https://grafana.example.com`, enter the redirect URI `https://grafana.example.com/login/generic_oauth` in the panel. Then set these variables for Grafana:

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
GF_AUTH_GENERIC_OAUTH_TLS_CLIENT_CA=<path of the CA certificate>
```

Leave out the last line if the certificate of the portal is from a public CA.

### Gitea

If Gitea is at `https://gitea.example.com`, enter the redirect URI `https://gitea.example.com/user/oauth2/portal/callback` in the panel. Then run this command on the Gitea server:

```bash
gitea admin auth add-oauth --name portal --provider openidConnect \
  --key gitea --secret '<the secret>' \
  --auto-discover-url '<issuer>/.well-known/openid-configuration' \
  --scopes profile --scopes email --scopes groups
```

If Gitea should create an account for each user at their first sign-in, add this to its `app.ini`:

```ini
[oauth2_client]
ENABLE_AUTO_REGISTRATION = true
USERNAME = preferred_username
ACCOUNT_LINKING = auto
```

If the certificate of the portal is not from a public CA, add its CA to the certificates of the operating system, or set the variable `SSL_CERT_FILE` for Gitea to the file of the CA.

### Cloudflare Access

Cloudflare Access can protect your websites with the sign-in of the portal. The servers of Cloudflare must be able to connect to the portal, so the portal must be open to the internet. If the portal is behind a proxy, set `PANEL_PORTAL_PUBLIC_URL`. See [Put The Panel Behind Cloudflare Access](../put-the-panel-behind-cloudflare-access/).

1. In the panel, register the app with the redirect URI `https://<team name>.cloudflareaccess.com/cdn-cgi/access/callback`.
2. Add the portal as a login method through the API of Cloudflare. Its web page cannot request the groups of a user. Send this JSON with `POST /accounts/<account ID>/access/identity_providers`, as described on Cloudflare's page [Generic OIDC](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/generic-oidc/):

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

3. Make sure that each user has an email address in the panel, because Cloudflare recognizes people by it.

In a policy of Cloudflare Access, you can then use **OIDC Claim** with the name `groups` and the name of a VPN group.

## What users see

- **Sign in**: The app sends the user to the portal. If the user is already signed in there, the portal sends them back immediately, and they are signed in to the app. Otherwise, they sign in to the portal first.
- **No access**: If the user is not on the list of the app, the app shows an error. The technical name of the error is `access_denied`.
- **Sign out of an app**: If the app supports it, a sign-out from the app also signs the user out of the portal. Some apps do not tell the portal which user it is. The portal then asks the user first.
- **Sign out of the portal**: If you entered a **Back-channel logout URI**, the portal also signs the user out of the app.

![The portal's sign-out page: Grafana asks to sign you out of the portal, with a button that signs out and one that goes back](/images/panel/portal-sign-out.png)

## Technical details

This section is for developers and for apps that need special settings.

- **Flow**: The portal supports only the authorization code flow. A code works once and for 60 seconds. If an app sends the same code again, the portal refuses it and ends the tokens from this code. For PKCE, the portal accepts only the method `S256`.
- **Client authentication**: The app sends its client ID and secret with HTTP Basic or in the form.
- **Tokens**: An access token is valid for at most 10 minutes. A refresh token works once, and the app then gets a new one. Both end with the portal session. New tokens do not extend the portal session.
- **Signing key**: The portal signs ID tokens with RS256 and a 2048-bit RSA key. It creates a new key every 90 days. To change this, open **Settings**, select the tab **User portal**, and change `OIDC_KEY_ROTATION_DAYS` (7 to 365). **Replace now** on the card creates a new key immediately. Apps can still use the old key for 7 days.
- **Claims**: `sub` is a random ID of the user, which is the same for all apps. The scope `profile` adds `name` and `preferred_username`, the VPN user name. The scope `email` adds `email`, and `email_verified` is always false. The scope `groups` adds the groups of the user.
- **Back-channel logout**: The portal sends the logout token immediately when a user signs out, is removed or changes the password. If a session ends because of inactivity, the portal sends it within 30 seconds. If the app does not respond, the portal tries again for 2 minutes and then writes the failure to the audit log. For an `https://` address, the certificate of the app must be from a public CA.
- **Failover**: All servers of a failover cluster have the same apps, keys and user IDs, so users can also sign in through a replica.

We tested the sign-in with Grafana 12.4.14, Gitea 1.25.4 and Cloudflare Access in December 2026.
