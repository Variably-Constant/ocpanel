---
title: Sign In To The Panel With An Identity Provider
weight: 4
---

An identity provider is a service that manages the accounts of the people in your company, such as Microsoft Entra ID, Google Workspace or Okta. If you connect it to ocpanel, your admins sign in to the admin panel with their company account. They do not need a separate password for the panel.

The groups at the provider control the role of each admin. ocpanel reads them at every sign-in. If a person from one of these groups signs in for the first time, ocpanel creates an admin account. The panel does not ask for a second factor after this sign-in, because the provider has already checked the person.

ocpanel works with every provider that supports OpenID Connect. This page describes Microsoft Entra ID, Google Workspace, Okta, Keycloak, Authentik, Authelia and Cloudflare Access.

- To let VPN users sign in to the user portal with the same provider, read [Sign In To The User Portal With An Identity Provider](../sign-in-to-the-portal-with-an-identity-provider/) after this page.
- To use a provider for the VPN connection itself, read [Sign In With RADIUS Or OIDC](../sign-in-with-radius-or-oidc/).

## 1. Register the panel with the provider

In the settings of your provider, create an app. Some providers call it a client or an app registration. You need these values:

- **Redirect URI**: The address to which the browser returns after the sign-in. The panel shows it on the page **Identity providers**, under **Redirect URI**. It looks like `https://vpn.example.com:8443/signin/callback`.
- **Client type**: Choose a confidential client, which has a secret. A public client without a secret also works.
- **Scopes**: The panel asks for `openid`, `profile` and `email`. For Microsoft Entra ID, it also asks for `User.Read`.

![The card Redirect URI on the page Identity providers. The address beside Admin panel is marked](/images/panel/identity-providers.png?box=40,190,2019,550&mark=94,410,988,444)

The next step needs the issuer of your provider. This is the address that identifies the provider. The table also shows how the panel can read the groups of a person:

| Provider | Issuer | How the panel gets the groups |
|---|---|---|
| **Microsoft Entra ID** | `https://login.microsoftonline.com/<tenant ID>/v2.0` | Add the groups claim under **Token configuration** in the app registration, with **Group ID**. You can also choose Microsoft Graph in the panel. |
| **Google Workspace** | `https://accounts.google.com` | With Google's Admin SDK. See [Prepare Google Workspace](#prepare-google-workspace). |
| **Okta** | `https://<Okta domain>/oauth2/default`, or another custom authorization server | Add a claim with the name `groups` to the authorization server, and include it in the ID token. |
| **Keycloak** | `https://<host>/realms/<realm>` | Add a mapper of the type Group Membership with the claim name `groups` to the ID token. |
| **Authentik** | `https://<host>/application/o/<application slug>/` | You do not have to do anything. The scope `profile` contains the groups. |
| **Authelia** | The address of Authelia | Enter `groups` in **Extra scopes** in the panel. |
| **Cloudflare Access** | `https://<team>.cloudflareaccess.com/cdn-cgi/access/sso/oidc/<client ID>`, from the SaaS app | Enter `groups` in **Extra scopes** in the panel. |

### Prepare Google Workspace

Google does not send the groups of a person with the sign-in. The panel therefore reads them from Google in a separate step, with a service account:

1. In the Google Cloud console, create a service account, and download its key as a JSON file.
2. In the Google Admin console, allow the service account to use the scope `https://www.googleapis.com/auth/admin.directory.group.readonly`. This setting is called domain-wide delegation. Do not add other scopes.
3. Choose a user of your Workspace who has the role Groups Reader. The service account reads the groups in the name of this user.

## 2. Add the provider in the panel

Only owners can do this:

1. In the panel, open the page **Identity providers**.
2. Select **Add a provider** at the top right of the page.

   ![The top of the page Identity providers. The button Add a provider is marked](/images/panel/identity-providers.png?box=40,20,2045,550&mark=1925,82,2009,166,2)

3. Fill in the form. [The fields of the form](#the-fields-of-the-form) are explained below.
4. Select **Add provider**.
5. Select **Test** in the row of the provider. The panel checks whether it can read the settings and the keys of the provider.

   ![The card Providers with the new provider. The button Test at the right end of the row is marked](/images/panel/identity-providers.png?box=40,565,2019,895&mark=1749,786,1817,854,5)

### The fields of the form

![The upper part of the form, filled in for Microsoft Entra ID](/images/panel/identity-provider-add.png?box=20,20,1284,1215)

| Field | What to enter |
|---|---|
| **Kind** | Your provider, or another OpenID Connect provider. |
| **Button name** | The name that people see when they move the mouse pointer over the button on the sign-in page. |
| **Signs people in to** | **The admin panel**, **The user portal**, or **Both**. You see this field only if the user portal is on. |
| **ID** | A short name with lower-case letters, digits and hyphens. You cannot change it later. |
| **Issuer** | The address from the table above. |
| **Client ID** and **Client secret** | The values from your provider. If you change the provider later, leave the secret empty to keep the saved one. |
| **Extra scopes** | Further scopes, separated by spaces, if the table above asks for them. |
| **Groups from** | How the panel gets the groups: from a claim in the ID token, from Microsoft Graph, or from Google's Admin SDK. If you choose none, only people whose account is already linked can sign in. |
| **Groups claim** | The name of the claim with the groups. If you leave the field empty, the panel uses `groups`. |
| **Acts as** and **Service account key** | For Google Workspace: the user with the role Groups Reader, and the content of the JSON file. |
| **Workspace domains** | For Google Workspace: the domains of your company. If you leave the field empty, every Google account can try to sign in. |
| **CA certificate** | The certificate of your own certificate authority, if the certificate of the provider comes from it. |
| **Group mappings** | Which group gives which role. The next step explains this. |

If the user portal is on, the form also has the field **Email address from the provider**. It applies only to the portal, and [Sign In To The User Portal With An Identity Provider](../sign-in-to-the-portal-with-an-identity-provider/) explains it.

## 3. Connect groups with roles

![The part Group mappings of the form. The members of the first group become operators in the panel](/images/panel/identity-provider-add.png?box=20,1905,1284,2490&mark=70,1964,878,2044)

Under **Group mappings** in the form, add one row for each group. Enter the group as the provider names it, and choose the role: **Viewer**, **Operator** or **Owner**. If a person is in several groups, the highest role counts.

| Provider | How to write the group |
|---|---|
| Microsoft Entra ID | The object ID of the group, not its name. |
| Google Workspace | The email address of the group. |
| Keycloak | The name with a slash in front, such as `/vpn-admins`. If you have turned off **Full group path** in the mapper, write only the name. |
| All others | The name as it is in the claim. |

At every sign-in, one of these things happens:

| Person | What happens |
|---|---|
| Has a linked admin account, and is in a connected group | Gets the role of the group. The page **Admins** shows that the role comes from the provider. If an owner changes the role there, the change lasts only until the next sign-in. |
| Has a linked admin account, but is not in any connected group | Keeps the present role. If the role came from the provider before, the panel refuses the sign-in. |
| Has no admin account yet, and is in a connected group | Gets a new admin account. Its name comes from the user name or the email address at the provider, such as `ida.lund`. The account has no password. |
| Everyone else | Cannot sign in. |

The last owner of a server always stays an owner, even if the groups at the provider say something else.

## 4. Link admins who already have an account

ocpanel does not connect accounts by their email address, because an email address can change or be given to another person. An admin who already has an account links it once:

1. The admin signs in to the panel as before. They select the circle with their initials in the upper right corner, and then **Your account**.
2. Under **Linked sign-ins**, the admin selects the button with the logo of the provider, and signs in there.

You can also invite another admin to do this. On the page **Admins**, select {{< ui "Linked sign-ins" >}} in the row of the admin, and create a link invitation. The panel shows an address that you send to this person. It works once, and for 24 hours.

You remove a link in the same places. An admin who has no password then needs a one-time password from an owner to sign in.

## 5. Allow passwords only for owners

When all your admins sign in with the provider, you can turn off passwords for them:

1. On the page **Identity providers**, go to the card **Password sign-in**.
2. Under **Who signs in with a password**, choose **Owners only**.
3. Select {{< ui "Save" >}} to the right of the list.

![The card Password sign-in. The list Who signs in with a password is marked, and the button Save is to the right of it](/images/panel/identity-providers.png?box=40,1615,2019,2015&mark=93,1888,1865,1968,2)

Owners can always sign in with their password, so that you can still open the panel when the provider does not work.

## Technical details

- **Identity.** ocpanel recognizes a person by the ID that the provider uses for this person, and not by name or email address.
- **Start and end of a sign-in.** Each sign-in uses a state, a nonce and PKCE. The browser gets a cookie at the start. The return from the provider works only in the same browser, only once, and only within 10 minutes. At most 8 sign-ins from one address can wait at the same time.
- **The token.** The ID token must have a signature with the method RS256, PS256, ES256 or ES384, made with a key of the provider. It must be for this client, come from this issuer, and contain the nonce of this sign-in. The clocks may differ by up to 60 seconds. If the provider sends its issuer with the return (RFC 9207), it must be the correct one.
- **Location checks.** The [location checks](../check-where-sign-ins-come-from/) also apply to these sign-ins.
- **Waiting times.** ocpanel waits up to 5 seconds for a connection to the provider and up to 10 seconds for each reply. It reads at most 1 MB for each reply, and at most 20 pages of groups.
- **Many groups at Microsoft.** If a person is in more than 200 groups, Entra ID does not put them in the ID token. The panel then reads them from Microsoft Graph.
- **Failover.** In a [failover cluster](../set-up-failover/), you set up the provider only on the primary. Admins with a linked account can also sign in on the replica. The replica does not create or link accounts, and does not change roles.
