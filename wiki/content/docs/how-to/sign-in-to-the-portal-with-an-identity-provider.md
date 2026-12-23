---
title: Sign In To The User Portal With An Identity Provider
weight: 6
---

VPN users can sign in to the user portal through the same OpenID Connect providers that sign admins in to the panel. The provider's groups set each VPN user's groups at every sign-in, and a person in a group mapped to a VPN group who has no VPN account yet gets one at their first sign-in. A provider account is linked to a VPN user by the provider's own ID for the person, its issuer and subject, never by email. A sign-in through a provider skips the portal's authenticator code; the provider's own sign-in counts as the second factor. The VPN itself still asks for a VPN password or a certificate.

Owners set providers up on **Identity providers**, under **Panel**, as [Sign In To The Panel With An Identity Provider](../sign-in-to-the-panel-with-an-identity-provider/) describes.

## 1. Register the portal with the provider

Add the portal's address to the provider's app as a second redirect URI: **Identity providers** shows it under **Redirect URI**, **User portal**, the portal's address followed by `/signin/callback`. A provider that signs people in to both the panel and the portal needs both addresses.

## 2. Choose where the provider signs people in

In the provider's dialog:

- **Signs people in to**: **The admin panel**, **The user portal** or **Both**. The portal's sign-in page shows a button with the provider's logo for each provider that signs VPN users in.
- **Email address from the provider**: **At first sign-in** puts the provider's email on a VPN user the sign-in makes; **At every sign-in** also updates it at each later sign-in.
- **Group mappings**: each row's **VPN group** is the VPN group a provider group gives.

## 3. How groups set VPN groups

At every sign-in through the provider:

- A linked VPN user whose groups map to VPN groups gets the VPN group of each mapped group. **VPN users** shows that the provider sets their groups.
- A linked VPN user whose groups map to no VPN group keeps their groups, unless the provider's groups set them: that sign-in is refused.
- A person with no linked account whose groups map to a VPN group gets a VPN account, named from their user name or email at the provider in lower case, with a password nobody knows.
- A locked VPN user, and anyone else, is refused.

## 4. Get onto the VPN

A VPN user who signed in through a provider chooses how to sign in to the VPN on the portal's **Connect** page:

- **VPN password** opens the page that sets their VPN password, without the current one. With a RADIUS server checking the VPN passwords, the portal sets none.
- **Certificate**, where the VPN takes certificates, offers a key file. The portal offers one only while the user has no certificate that signs in; an admin issues more on **VPN users**.

## 5. Link VPN users who already have accounts

A VPN user links their own provider account on the portal's **Account** page, under **Linked sign-ins**, and unlinks it there. For someone else, an owner or an operator opens the user's **Linked sign-ins** on **VPN users** and makes a link invitation: an address on the portal, shown once, which works once, within 24 hours. The same dialog unlinks the user's accounts.

## 6. Choose who signs in to the portal with a password

Under **Portal password sign-in**, **No one: providers only** turns the portal's password form and passkeys off while a provider signs VPN users in to the portal. The VPN's own sign-in does not change.

## How a portal sign-in is checked

- The checks are the panel's: a state, a nonce and a PKCE verifier for each sign-in, the cookie only the browser that started it has, an ID token signed by a key the provider publishes, and the issuer the provider names when it sends the browser back.
- Each sign-in, refusal, link, unlink and VPN account made is in the audit log.
- In a [failover cluster](../set-up-failover/), a replica signs linked VPN users in. A sign-in there that would make a VPN user, link an account or change a user's groups or email is refused.
