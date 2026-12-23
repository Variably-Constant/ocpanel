---
title: Sign In To The Panel With An Identity Provider
weight: 5
---

Admins can sign in to the panel through an OpenID Connect provider: Microsoft Entra ID, Google Workspace, Okta, Keycloak, Authentik, Authelia, Cloudflare Access or any other. The provider's groups set each admin's role at every sign-in, and a person in a mapped group who has no account yet gets one at their first sign-in. A provider account is linked to an admin by the provider's own ID for the person, its issuer and subject, never by email. A sign-in through a provider skips the panel's second factor; the provider's own sign-in counts as one.

Owners set providers up on **Identity providers**, under **Panel**. The same providers can sign VPN users in to the user portal: see [Sign In To The User Portal With An Identity Provider](../sign-in-to-the-portal-with-an-identity-provider/). The VPN's own single sign-on is separate: see [Sign In With RADIUS Or OIDC](../sign-in-with-radius-or-oidc/).

## 1. Register the panel with the provider

Create an app at the provider, often called a client or an app registration:

- **Redirect URI**: the address **Identity providers** shows under **Redirect URI**, the panel's address followed by `/signin/callback`, such as `https://vpn.example.com:8443/signin/callback`.
- **Client type**: confidential, with a client secret, or public, which signs in with PKCE alone.
- **Scopes**: the panel requests `openid`, `profile` and `email`, and `User.Read` for Microsoft Entra ID.

Each provider's issuer, and where the panel reads its groups:

| Provider | Issuer | Groups |
|---|---|---|
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant ID>/v2.0`, with the directory (tenant) ID | The groups claim, added under the app registration's **Token configuration** with **Group ID**, or Microsoft Graph |
| Google Workspace | `https://accounts.google.com` | Google's Admin SDK, through a service account |
| Okta | `https://<Okta domain>/oauth2/default`, or another custom authorization server | A `groups` claim added to the authorization server and included in the ID token |
| Keycloak | `https://<host>/realms/<realm>` | A Group Membership mapper with the claim name `groups`, added to the ID token |
| Authentik | `https://<host>/application/o/<application slug>/` | The `groups` claim of the `profile` scope |
| Authelia | Authelia's own address | The `groups` claim: add `groups` to **Extra scopes** |
| Cloudflare Access | The SaaS app's issuer, `https://<team>.cloudflareaccess.com/cdn-cgi/access/sso/oidc/<client ID>` | The `groups` claim: add `groups` to **Extra scopes** |

Google sends no groups in its tokens. The panel reads a person's groups from the Admin SDK with a service account's JSON key, acting as a Workspace user with the Groups Reader role. In the Google Admin console, give the service account domain-wide delegation of the scope `https://www.googleapis.com/auth/admin.directory.group.readonly`, and only that one.

## 2. Add the provider

On **Identity providers**, the add button opens a dialog:

- **Kind**: one of the providers above, or another OpenID Connect provider. It picks the usual source of groups.
- **Button name**: the sign-in page's button shows the provider's logo, with "Sign in with" and this name as its tooltip.
- **Signs people in to**: while the user portal is on, **The admin panel**, **The user portal** or **Both**.
- **ID**: lower-case letters, digits and hyphens. It is part of the button's address, `/signin/provider/<ID>`, and cannot change once saved.
- **Issuer**: as in the table. The panel reads the provider's settings at the issuer followed by `/.well-known/openid-configuration`, and refuses settings that name another issuer.
- **Client ID** and **Client secret**: from the provider. A public client has no secret. When editing, an empty secret keeps the saved one.
- **Extra scopes**: separated by spaces.
- **Groups from**: a claim in the ID token, named in **Groups claim** (`groups` when empty); Microsoft Graph, for Entra ID; Google's Admin SDK, for Google Workspace, with **Acts as** and **Service account key**; or none, which signs in linked accounts only.
- **Workspace domains**: for Google Workspace, the domains a person's account must belong to. Empty for any Google account.
- **CA certificate**: the PEM certificate of a private CA, for a provider whose own certificate comes from one.
- **Group mappings**: a provider group and the admin role it gives. Saving adds more empty rows.

**Test** in the provider's row reads its settings and signing keys and shows how many keys it publishes.

## 3. Map groups to roles

Each mapping names a group as the provider lists it, and a role: Viewer, Operator or Owner. A person's role is the highest any of their groups maps to.

- **Microsoft Entra ID**: map group object IDs. An ID token leaves the groups claim out past 200 groups, and the panel then reads the person's groups from Microsoft Graph.
- **Google Workspace**: map group email addresses.
- **Keycloak**: with the mapper's **Full group path** on, its default, group names start with a slash, such as `/vpn-admins`.
- **Others**: map the names the groups claim lists.

At every sign-in through the provider:

- A linked admin whose groups map to a role gets that role, and **Admins** shows **Set by** the provider's groups under it. A role an owner changes on **Admins** lasts until the admin's next sign-in through the provider.
- A linked admin whose groups map to no role keeps their role, unless the provider's groups set it: that sign-in is refused.
- A person with no linked account whose groups map to a role gets an admin account, named from their user name or email at the provider in lower case, such as `ida.lund`, or `ida.lund-2` when that name is taken. They have no password.
- Anyone else is refused.

A mapping never demotes the server's only owner.

## 4. Link the admins who already have accounts

An admin links their own provider account on **Account**, under **Linked sign-ins**: the provider's **Link** button sends them to the provider, and the account they sign in with there is linked. For someone else, an owner opens the admin's **Linked sign-ins** on **Admins** and makes a link invitation: an address shown once, which works once, within 24 hours. The person opens it, picks the provider and signs in there.

**Account** unlinks an admin's own accounts, and the **Linked sign-ins** dialog on **Admins** unlinks anyone's. An admin with no password of their own then needs a one-time password from an owner to sign in.

## 5. Choose who signs in with a password

Under **Password sign-in**, **Owners only** refuses the password form to every other admin while a provider signs admins in. Owners always keep it, so a provider outage locks no one out.

## How a provider sign-in is checked

- The panel's helper starts each sign-in with a state, a nonce and a PKCE verifier, and gives the browser a cookie whose SHA-256 it keeps. The provider's return is accepted once, within 10 minutes, and only from the browser with that cookie. At most 8 sign-ins from one address wait at a time.
- An ID token must be signed with RS256, PS256, ES256 or ES384 by a key the provider publishes, for this client, by the configured issuer, current within 60 seconds, and contain the sign-in's nonce. A provider that names its issuer when it sends the browser back (RFC 9207) must name the configured one.
- The location checks apply to provider sign-ins as to password sign-ins. Each sign-in, refusal, link and change is in the audit log.
- Requests to the provider wait at most 5 seconds to connect and 10 seconds for a reply, take at most 1 MiB, and read at most 20 pages of groups.
- In a [failover cluster](../set-up-failover/), every server takes the providers and the password setting from the primary. A replica signs linked admins in, but makes no account, links no account and changes no role.
