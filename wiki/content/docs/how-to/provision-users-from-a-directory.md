---
title: Provision Users From A Directory
weight: 6
---

Microsoft Entra ID, Okta, OneLogin, JumpCloud and other directories that speak SCIM 2.0 can push their users and groups to ocpanel, and ocpanel can pull the members of Google Workspace groups. Each person becomes a VPN user, and their groups give VPN groups where an owner maps them. Owners set both up on **Identity providers**, under **Directories**.

## What a directory does to VPN users

- A pushed user becomes a VPN user named by its user name, with a password no one is told. A new user with an email address gets a setup link by email, as [Onboard Users By Email](../onboard-users-by-email/) describes; that needs the user portal and a mail server. A user without one waits for an admin to send a link.
- A pushed group gives the VPN group its mapping names; a group with no mapping gives none. Each user's VPN groups are those their mapped groups give.
- When the directory deactivates a user, the VPN user is locked and their sessions end. Reactivating unlocks them.
- When the directory deletes a user, the VPN user is removed with their authenticator key, their certificates are revoked, and their sessions end.
- The directory's groups, email and active state replace changes made in the panel at the directory's next change to that user.

## Push users and groups over SCIM

Directories reach ocpanel at `/scim/v2` on the user portal's address, so the user portal must be on, with `PANEL_PORTAL_ENABLED=true`, and a directory in the cloud must reach that address from the internet. Each directory has a token of its own.

### 1. Add the directory

On **Identity providers**, the add button on **Directories** opens **Add a directory**. Give it a name, such as Entra ID, and select **Add directory**. The page shows the directory's token once, under the **SCIM base URL** above it. ocpanel keeps only a digest of the token; **New token** on the directory's row replaces it, and the old one stops working at once.

### 2. Point the directory at ocpanel

- **Microsoft Entra ID**: in the Microsoft Entra admin center, open **Entra ID** > **Enterprise apps**, then your app's **Provisioning**, and select **+ New configuration**. Enter the SCIM base URL in **Tenant URL** and the token in **Secret Token**, then select **Test Connection**.
- **Okta**: on your app integration's **General** tab, under **App Settings**, select **Edit** and set **Provisioning** to **SCIM**. On the **Provisioning** tab, under **Settings** > **Integration**, enter the SCIM base URL as the **SCIM connector base URL** and `userName` as the unique identifier field for users, choose **Push New Users**, **Push Profile Updates** and **Push Groups**, set **Authentication Mode** to **HTTP Header**, and paste the token in **Authorization**.
- **OneLogin**: on the **Configuration** tab of a **SCIM Provisioner with SAML (Core Schema)** app, enter the **SCIM Base URL** and the **SCIM Bearer Token**, save, and select **Enable**.
- **JumpCloud**: in a Custom SCIM integration, enter the SCIM base URL as the **Base URL** and the token as the **Token Key**.

### 3. Map groups

**Edit** on the directory's row sets its group mappings: each row names a directory group by its display name and the VPN group it gives. Saving sets every user's VPN groups again.

### When a pushed user's name is taken

When a directory pushes a user named like a VPN user that no directory provides, **When a pushed user is named like an existing VPN user**, in the same dialog, decides:

- **Wait for an owner's approval**, the default: the push waits under **Waiting for approval**, the dashboard's **Needs attention** card names it to owners, and the directory is told so. **Approve** links the VPN user to the directory, which finds it at its next sync. **Refuse** refuses that directory's pushes for that name until **Allow again** under **Refused takeovers**.
- **Take over the VPN user**: the push links the VPN user at once.
- **Refuse the push**: every such push is refused.

A takeover gives the VPN user the directory's groups, email and lock state.

## Pull Google Workspace groups

For a Google Workspace provider that reads groups through Google's Admin SDK, as [Sign In To The User Portal With An Identity Provider](../sign-in-to-the-portal-with-an-identity-provider/) sets up, ocpanel can pull the members of each Google group the provider's mappings give a VPN group. The pull button on **Directories** opens **Pull from Google Workspace**: choose the provider and select **Add pull**. Map groups by their email addresses, which the Admin SDK looks groups up by.

Each pull reads every member of each mapped group, members of groups inside it included:

- A person who is no VPN user yet becomes one, named from their email as a first sign-in through the provider would name them, and linked to their Google account, so that their sign-ins through Google use it. With an email the mail server sends to, they get a setup link.
- A person whose Google account a VPN user is linked to already keeps that VPN user.
- Each person's VPN groups are those their mapped groups give.
- A person who leaves every mapped group, or whose Google account is suspended, is locked and their sessions end. When they are back in a mapped group, the pull unlocks them; a VPN user an admin locked stays locked.

Finding suspended accounts takes a second scope in the service account's domain-wide delegation, `https://www.googleapis.com/auth/admin.directory.user.readonly`, beside the groups scope. Without it the pull still syncs groups, and its row says suspensions are not checked.

Pulls run every 15 minutes, or every `GOOGLE_PULL_MINUTES` minutes, also on the Settings page's **Onboarding** tab, and **Pull now** on the pull's row starts one at once. The row shows when the last pull ran and what it found, and a pull that fails shows on the dashboard's **Needs attention** card for owners. In a failover cluster, only the primary pulls.

A sign-in through Google with another account than the one a pull linked, for an email the pull holds, is refused rather than making a second VPN user. An admin links the right account with a link invitation from **VPN users**.

## Remove a directory

**Remove** on a directory's row asks what happens to the VPN users it provided: **Keep them**, as VPN users admins manage from then on, **Lock them**, or **Remove them**. Locking and removing end their sessions. Kept users still show the directory's name, marked removed, on **VPN users**.

## Find a directory's users on VPN users

**VPN users** names each user's directory, and its **Directory** filter shows the users of one directory, of a removed one, or of none. Select users with the boxes beside them, or every user shown with the box in the header, then lock, unlock, set the groups of, reset the data counted for, or remove them together; the audit log records each user's change. A user a directory still provides comes back at its next sync, so remove such users in the directory.
