---
title: Provision Users From A Directory
weight: 7
---

If your company already has a directory of its employees, you do not have to add them to the VPN by hand. The directory can add, change and remove the VPN users for you. There are two ways:

- **The directory sends its users to ocpanel.** This works with Microsoft Entra ID, Okta, OneLogin, JumpCloud and all other directories that support the standard SCIM 2.0.
- **ocpanel gets the users from the directory.** This works with Google Workspace.

Owners set up both on the page **Identity providers**, on the card **Directories**.

## What the directory changes

| When the directory | ocpanel does this |
|---|---|
| adds a person | It creates a VPN user with the same user name. If the person has an email address, ocpanel sends a [link for the first sign-in](../onboard-users-by-email/). This needs the user portal and a mail server. If the person has no email address, an admin has to send the link. |
| changes the groups of a person | It puts the VPN user into the VPN groups that belong to these groups. You [choose which groups belong together](#3-connect-the-groups). |
| turns off a person | It locks the VPN user and ends all connections of this user. When the directory turns the person on again, ocpanel unlocks the user. |
| deletes a person | It deletes the VPN user, including the certificates and the key for the authenticator app, and ends all connections. |

Change these users in the directory and not in the panel. If you change the groups, the email address or the lock in the panel, the directory replaces your change the next time it sends this user.

## Let a directory send its users with SCIM

The directory connects to ocpanel over the internet, at the address of the user portal with `/scim/v2` at the end. The [user portal](../turn-on-the-user-portal/) must therefore be on, and the directory must be able to open it from the internet.

### 1. Add the directory in ocpanel

1. In the panel, open the page **Identity providers**. On the card **Directories**, select **Add a directory**.

   ![The card Directories. The button Add a directory at the top right of the card is marked](/images/panel/identity-providers.png?box=40,1270,2019,1600&mark=1901,1314,1969,1382,1)

2. Enter a name for the directory, such as `Entra ID`, and select **Add directory**.
3. The page now shows a token and the **SCIM base URL**. The token is the password with which the directory signs in to ocpanel. Copy both. The page shows the token only once.

   ![The card with the token, and below it the card Directories with the SCIM base URL. Both values are marked](/images/panel/directory-token.png?box=15,15,2000,850&mark=69,244,775,338&mark=66,570,836,614)

If you lose the token, select **New token** in the row of the directory. The old token stops working immediately.

### 2. Enter the address and the token in the directory

- **Microsoft Entra ID**: In the Microsoft Entra admin center, open **Entra ID** > **Enterprise apps**, and select your app. Open **Provisioning**, and select **+ New configuration**. Enter the SCIM base URL in **Tenant URL**, and the token in **Secret Token**. Then select **Test Connection**.
- **Okta**: Open your app integration. On the tab **General**, under **App Settings**, select **Edit**, set **Provisioning** to **SCIM**, and save. Then open the tab **Provisioning**, go to **Settings** > **Integration**, and select **Edit**. Enter these values:

  | Field | Value |
  |---|---|
  | **SCIM connector base URL** | The SCIM base URL |
  | **Unique identifier field for users** | `userName` |
  | **Supported provisioning actions** | **Push New Users**, **Push Profile Updates** and **Push Groups** |
  | **Authentication Mode** | **HTTP Header** |
  | **Authorization** | The token |

- **OneLogin**: Add the app **SCIM Provisioner with SAML (SCIM v2 Core)**. On its tab **Configuration**, enter the base URL in **SCIM Base URL**, and the token in **SCIM Bearer Token**. Select **Enable** for the API connection, and save the page. Then open the tab **Provisioning**, select **Enable provisioning**, and save again.
- **JumpCloud**: Add a Custom SCIM integration. Enter the base URL in **Base URL**, and the token in **Token Key**. In **Test User Email**, enter an address that none of your VPN users has. JumpCloud adds a user with this address to test the connection, and deletes the user after the test.

### 3. Connect the groups

A group of the directory has no effect in the VPN until you connect it to a VPN group:

1. In the row of the directory, select {{< ui "Edit" >}}.

   ![The card Directories. The button Edit in the row of the directory is marked](/images/panel/directory-token.png?box=15,400,2000,850&mark=1725,746,1793,814,1t)

2. Add one row for each group. Enter the display name of the group in the directory, and the VPN group that its members get.

   ![The dialog of the directory. In the first row, members of the group VPN staff get the VPN group staff](/images/panel/directory-edit.png?box=20,20,1284,950&mark=70,423,1234,503,2)

3. Select **Save**. ocpanel then sets the VPN groups of all users from this directory again.

### If a VPN user with the same name already exists

The directory can send a person whose name is the same as the name of a VPN user that you have added yourself. In the dialog **Edit**, choose under **When a pushed user is named like an existing VPN user** what happens then:

| Option | What happens |
|---|---|
| **Wait for an owner's approval** | This is the default. The VPN user stays as it is. The dashboard shows owners a message, and the person is listed under **Waiting for approval** on the page **Identity providers**. Select **Approve** to connect the VPN user with the directory, or **Refuse** to refuse this name from now on. If you change your mind later, select **Allow again** under **Refused takeovers**. |
| **Take over the VPN user** | ocpanel connects the VPN user with the directory without asking you. |
| **Refuse the push** | ocpanel always refuses such a person. |

When a VPN user is connected with the directory, the groups, the email address and the lock come from the directory from then on.

## Get users from Google Workspace

Google Workspace does not support SCIM for this. Instead, ocpanel reads the members of your Google groups every 15 minutes.

You need a Google Workspace provider that can read groups with Google's Admin SDK. [Sign In To The User Portal With An Identity Provider](../sign-in-to-the-portal-with-an-identity-provider/) describes how to set it up. In this provider, connect each Google group with a VPN group. Write the Google group as an email address, such as `vpn-users@example.com`.

Then turn on the transfer:

1. On the page **Identity providers**, select the button **Pull from Google Workspace** on the card **Directories**.
2. Choose the provider, and select **Add pull**.

ocpanel does the following at each transfer:

- It reads the members of all connected Google groups. This includes the members of groups that are inside these groups.
- If a person is not a VPN user yet, ocpanel creates one. The name of the user comes from the email address. The user is linked to the Google account, and gets a link for the first sign-in by email.
- If a VPN user is already linked to the Google account of the person, ocpanel uses this VPN user.
- If a person is not in any connected Google group any more, or if the Google account is suspended, ocpanel locks the VPN user and ends all connections. When the person is back, ocpanel unlocks the user again. If an admin has locked the user, the user stays locked.

ocpanel can only find suspended accounts if the service account at Google has one more scope in the domain-wide delegation: `https://www.googleapis.com/auth/admin.directory.user.readonly`. Without this scope, the groups still work, and the row shows that suspended accounts are not checked.

You can change the time between two transfers on the page **Settings**, on the tab **Onboarding**, or with the variable `GOOGLE_PULL_MINUTES`. To start a transfer immediately, select **Pull now** in the row. The row also shows the time and the result of the last transfer. If a transfer fails, the dashboard shows it to owners. In a failover cluster, only the primary does the transfer.

If a person signs in with a different Google account but with the same email address, ocpanel refuses the sign-in. Otherwise, there would be two VPN users for the same person. An admin can link the correct account with a link invitation on the page **VPN users**.

## Remove a directory

Select **Remove** in the row of the directory. ocpanel asks what should happen to its VPN users:

| Option | What happens |
|---|---|
| **Keep them** | The users stay, and you change them in the panel from now on. The page **VPN users** still shows the name of the directory, marked as removed. |
| **Lock them** | The users cannot connect any more, and their connections end. |
| **Remove them** | ocpanel deletes the users and ends their connections. |

## Find the users of a directory

The page **VPN users** shows for each user from which directory the user comes. With the filter **Directory**, you see only the users of one directory. You can then select these users and [change all of them in one step](../manage-users/#change-several-users-in-one-step).

If you delete a user who still exists in the directory, the directory adds the user again. Delete such a user in the directory.
