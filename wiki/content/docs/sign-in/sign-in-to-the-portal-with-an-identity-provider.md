---
title: Sign In To The User Portal With An Identity Provider
weight: 5
---

Your VPN users can sign in to the user portal with their company account, for example with Microsoft Entra ID, Google Workspace or Okta. They do not need their VPN password for the portal then.

The groups at the provider control the VPN groups of each user. ocpanel reads them at every sign-in. If a person from one of these groups signs in for the first time, ocpanel creates a VPN user. The portal does not ask for a code after this sign-in, because the provider has already checked the person.

This applies only to the portal. The VPN client still needs a VPN password or a certificate. [Step 4](#4-connect-to-the-vpn) explains how your users get one.

## 1. Set up the provider

If you do not use the provider for the admin panel yet, set it up first, as described in [Sign In To The Panel With An Identity Provider](../sign-in-to-the-panel-with-an-identity-provider/).

Then add the address of the portal to the app at the provider, as a second redirect URI. The panel shows this address on the page **Identity providers**, under **Redirect URI** and **User portal**. It looks like `https://vpn.example.com:8444/signin/callback`.

![The card Redirect URI on the page Identity providers. The address beside User portal is marked](/images/panel/identity-providers.png?box=40,190,2019,550&mark=94,464,988,498)

## 2. Turn on the provider for the portal

1. In the panel, open the page **Identity providers**.
2. Select {{< ui "Edit" >}} in the row of the provider.

   ![The card Providers. The button Edit at the right end of the row is marked](/images/panel/identity-providers.png?box=40,565,2019,895&mark=1829,786,1897,854,2t)

3. In **Signs people in to**, choose **The user portal**, or **Both** if admins use the same provider for the panel.
4. In **Email address from the provider**, choose when a VPN user gets the email address:
   - **At first sign-in**: A new VPN user gets the email address from the provider.
   - **At every sign-in**: ocpanel also updates the address each time the user signs in.

   ![The upper part of the form. The fields Signs people in to and Email address from the provider are marked](/images/panel/identity-provider-add.png?box=20,150,1284,560&mark=70,424,1234,504)

5. Under **Group mappings**, enter a group of the provider in each row, and the VPN group that its members get.

   ![The part Group mappings of the form. The members of the second group get the VPN group staff](/images/panel/identity-provider-add.png?box=20,1905,1284,2350&mark=70,2060,1234,2140)

6. Select **Save**.

The sign-in page of the portal then shows a button with the logo of the provider.

## 3. How the groups work

At every sign-in, one of these things happens:

| Person | What happens |
|---|---|
| Has a linked VPN user, and is in a connected group | Gets the VPN groups that belong to these groups. If the person is in several connected groups, the user gets all of the VPN groups. |
| Has a linked VPN user, but is not in any connected group | Keeps the present VPN groups. If these came from the provider before, the portal refuses the sign-in. |
| Has no VPN user yet, and is in a connected group | Gets a new VPN user. The name comes from the user name or the email address at the provider. The user has a random password that nobody knows. |
| Everyone else, and every VPN user who is locked | Cannot sign in. |

## 4. Connect to the VPN

A user who has signed in to the portal with the provider can choose on the page **Connect** how to sign in to the VPN:

- **VPN password**: The user sets a password for the VPN. The portal does not ask for an old password. This is not possible if a RADIUS server checks your VPN passwords.
- **Certificate**: The user downloads a key file for the device. This is possible if your VPN accepts [certificates](../sign-in-with-certificates/) and the user does not have one yet. An admin can create more certificates.

## 5. Link users who already have an account

ocpanel does not connect accounts by their email address. A user who already has a VPN account links it once:

1. The user signs in to the portal with the VPN password, and opens the page **Account**.
2. Under **Linked sign-ins**, the user selects the button with the name of the provider, and signs in there.

You can also invite a user to do this. On the page **VPN users**, select {{< ui "Linked sign-ins" >}} in the row of the user, and create a link invitation. The panel shows an address that you send to the user. It works once, and for 24 hours. You can also remove the links of a user there.

## 6. Turn off passwords for the portal

If all your users have a company account, you can allow only the provider:

1. On the page **Identity providers**, go to the card **Portal password sign-in**.
2. Under **Who signs in to the portal with a password**, choose **No one: providers only**.
3. Select {{< ui "Save" >}} to the right of the list.

![The card Portal password sign-in. The list Who signs in to the portal with a password is marked, and the button Save is to the right of it](/images/panel/identity-providers.png?box=40,2030,2019,2430&mark=93,2302,1865,2382,2)

The portal then does not accept VPN passwords and passkeys any more. The sign-in to the VPN itself does not change.

## Technical details

- ocpanel checks these sign-ins in the same way as [those of the panel](../sign-in-to-the-panel-with-an-identity-provider/#technical-details).
- The [location checks](../check-where-sign-ins-come-from/) also apply to these sign-ins.
- The audit log contains every sign-in, every refused sign-in, every link, and every VPN user that was created in this way.
- In a [failover cluster](../set-up-failover/), users with a linked account can also sign in on the replica. If a sign-in would create a user, link an account, or change the groups or the email address, the replica refuses it.
