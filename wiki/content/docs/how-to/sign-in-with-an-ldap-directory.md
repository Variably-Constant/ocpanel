---
title: Sign In With An LDAP Directory
weight: 7
---

Admins can sign in to the panel, and VPN users to the user portal, with the password they have at an LDAP directory, such as Active Directory or OpenLDAP. The directory's groups set each admin's role and each VPN user's groups at every sign-in, and a person in a mapped group who has no account yet gets one at their first sign-in. A directory account is linked to an account by an attribute that never changes for the person, never by name or email.

A directory password counts as a password, nothing more: an admin's second factor still follows it outside the trusted networks, and on the portal the VPN's code follows it as after a VPN password. VPN clients keep signing in to the VPN itself as before; for directory passwords there, see [Sign In With RADIUS Or OIDC](../sign-in-with-radius-or-oidc/).

Owners set directories up on **Identity providers**, under **Panel**, in its **LDAP directories** card.

## 1. Prepare the directory

- **TLS**: the panel connects with LDAPS, an `ldaps://` address, or upgrades an `ldap://` connection with StartTLS before it sends anything else. It checks the directory's certificate against the public CAs, or against a CA you paste. It never sends a password in the clear.
- **A service account**, unless the panel binds straight to a DN pattern: an account that can read people's entries and groups. Read access is enough.

## 2. Add the directory

The add button in **LDAP directories** opens a dialog:

- **Name**: shown under **Password from** on the sign-in forms.
- **ID**: lower-case letters, digits and hyphens, fixed once saved. Linked accounts are tied to it, so the address and the service account can change without unlinking anyone.
- **Signs people in to**: while the user portal is on, **The admin panel**, **The user portal** or **Both**.
- **Address**: `ldaps://host` or `ldap://host`, with an optional port. A host name or an IPv4 address; an IPv6 address is refused, since the panel cannot check its certificate.
- **Passwords checked by**:
  - **Finding the person, then binding**: the service account searches **Search base** for the one entry whose **User name attribute** is the name typed, such as `sAMAccountName` or `userPrincipalName` on Active Directory, or `uid` or `mail` elsewhere; the panel then binds as that entry with the password typed. No entry, or more than one, refuses the sign-in.
  - **Binding to a DN pattern**: the panel binds as the pattern, such as `uid={user},ou=people,dc=example,dc=com`, with `{user}` replaced by the name typed.
- **Groups from**:
  - **Active Directory, nested included**: every group under **Groups base** that holds the person, directly or through other groups, by the `LDAP_MATCHING_RULE_IN_CHAIN` rule, and their primary group, which Active Directory keeps in `primaryGroupID` rather than in the group's members.
  - **The memberOf attribute**: the person's `memberOf`, as Active Directory and OpenLDAP's memberof overlay keep it. It lists the groups that hold the person directly.
  - **Groups that list the person**: the groups under **Groups base** whose `member` or `uniqueMember` holds the person's DN.
  - **posixGroup memberUid**: the groups under **Groups base** whose `memberUid` holds the person's `uid`.
  - **None**: only accounts already linked sign in.
- **Stable ID attribute**: the attribute that identifies a person for good: `objectGUID` on Active Directory, which never changes, even when the account is renamed or moved; `entryUUID` on OpenLDAP and other directories that follow RFC 4530. The panel asks for it by name, since `entryUUID` is an operational attribute.
- **Email attribute**: usually `mail`; empty for none. On the portal it becomes the VPN user's email address at their first sign-in, or at every sign-in.
- **CA certificate**: the PEM certificate of a private CA the directory's certificate comes from. Empty for the public CAs.
- **Group mappings**: a group and the admin role, VPN group or both it gives. Saving adds more empty rows.

When editing, an empty service account password keeps the saved one. The password is kept in the server's root-only files and appears on the page only as its last characters.

## 3. Test the directory

**Test** in the directory's row asks for a user name and, optionally, the person's password. It shows what a sign-in would read: the person's DN, stable ID and email, each of their groups with its DN and name, and the admin role and VPN groups those map to. Without a password it looks the person up with the service account alone; a directory that binds to a DN pattern needs the password.

## 4. Map groups

A mapping's group is a full DN, which matches that group alone, or a bare name, which matches every group of that name under the groups base. Case is ignored, and so are spaces after the commas of a DN. The Test shows both forms of each group.

A bare name is shorter, but whoever can create a group of that name anywhere under the groups base gets what it maps to. Map the full DN where other people can create groups.

A person's role is the highest any of their groups maps to, and a VPN user gets the VPN group of each mapped group. At every sign-in, as for an [identity provider](../sign-in-to-the-panel-with-an-identity-provider/):

- A linked account whose groups map to a role or VPN groups gets them.
- A linked account whose groups map to nothing keeps what it has, unless the directory's groups set it: that sign-in is refused.
- A person with no linked account whose groups map to a role gets an admin account, named from the name they typed in lower case, which may set up a second factor from anywhere at its first sign-in, as an account an owner adds may. On the portal, one whose groups map to a VPN group gets a VPN user.
- Anyone else is refused.

## 5. Sign in

The sign-in forms of the panel and the portal gain **Password from**: this panel's own password, or the VPN password on the portal, and each directory that signs people in there. While the portal takes no VPN passwords, its form offers only the directories.

An admin links their directory account on **Account**, under **Linked sign-ins**, with its user name and password; a VPN user does the same on the portal's **Account**. A link invitation from **Admins** or **VPN users** offers the directories too, and is spent only once the directory accepts the password.

## How a directory sign-in is checked

- An empty password is refused before anything is sent, since a simple bind with an empty password is an unauthenticated bind that a directory accepts without checking anything (RFC 4513, section 5.1.2).
- The name typed is escaped for the search filter and for the DN pattern.
- With a service account, the panel binds as it again after the person's own bind and reads their groups as it; with a DN pattern, it reads them as the person.
- A connection waits at most 5 seconds to open, StartTLS included, and 10 seconds for each reply. Group searches read every page of results.
- A wrong name or password counts against the address, as a wrong password does on the password form; a directory that cannot answer does not. The directory's own lockout rules still apply to its accounts.
- Each sign-in, refusal, test, link and change is in the audit log, under actions such as `login.directory`, `portal.login.directory` and `identity.directory.test`. Passwords never are.
- In a [failover cluster](../set-up-failover/), every server takes the directories from the primary. A replica signs linked people in, but makes no account, links no account and changes no role.
