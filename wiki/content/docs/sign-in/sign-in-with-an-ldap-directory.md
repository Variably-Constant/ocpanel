---
title: Sign In With An LDAP Directory
weight: 3
---

If your company has an LDAP directory, such as Active Directory or OpenLDAP, people can use their password from this directory in two places: admins in the admin panel, and VPN users in the user portal.

The groups in the directory control what a person gets. For admins, a group stands for a role. For VPN users, a group of the directory stands for a VPN group. ocpanel reads the groups at every sign-in. If a person signs in for the first time and does not have an account yet, ocpanel creates one.

Two things stay as they are:

- **The second factor.** An admin outside the trusted networks still needs a second factor after the password from the directory. If your VPN asks for a code, the portal asks for it too.
- **The sign-in to the VPN itself.** VPN clients still use the VPN password. If you want to use the passwords of the directory there too, set up a [RADIUS server](../sign-in-with-radius-or-oidc/).

## 1. Prepare the directory

- **Encryption.** ocpanel never sends a password without encryption. The directory must support LDAPS (addresses that begin with `ldaps://`) or StartTLS (addresses that begin with `ldap://`). If the certificate of the directory does not come from a public certificate authority (CA), you also need the certificate of your CA.
- **A service account.** This is an account with which ocpanel searches for people in the directory. It needs only the right to read people and groups. You do not need a service account if all people are in the same place in the directory and you use a DN pattern, as explained below.

## 2. Add the directory

Only owners can do this:

1. In the panel, open the page **Identity providers**.
2. On the card **LDAP directories**, select **Add an LDAP directory**.

   ![The card LDAP directories. The button Add an LDAP directory at the top right of the card is marked](/images/panel/identity-providers.png?box=40,910,2019,1255&mark=1901,954,1969,1022,2)

3. Fill in the form. The table below explains the fields.
4. Select **Add directory**.

| Field | What to enter |
|---|---|
| **Name** | The name that people see on the sign-in page, under **Password from**. |
| **ID** | A short name with lower-case letters, digits and hyphens. You cannot change it later, because the accounts are linked to it. |
| **Signs people in to** | **The admin panel**, **The user portal**, or **Both**. You see this field only if the user portal is on. |
| **Address** | The address of the directory, such as `ldaps://dc1.example.com`. You can use a host name or an IPv4 address, and add a port. IPv6 addresses do not work here, because ocpanel cannot check the certificate for them. |
| **Passwords checked by** | How ocpanel finds a person. The next section explains the two ways. |
| **Groups from** | How ocpanel finds the groups of a person. See [Find the groups](#find-the-groups). |
| **Stable ID attribute** | The attribute that identifies a person and never changes, even when the person gets a new name. Use `objectGUID` for Active Directory, and `entryUUID` for OpenLDAP and most other directories. |
| **Email attribute** | The attribute with the email address, usually `mail`. Leave the field empty if you do not want to use email addresses. |
| **CA certificate** | The certificate of your CA, if the certificate of the directory does not come from a public CA. |
| **Group mappings** | Which group gives which role or VPN group. See [Connect the groups](#4-connect-the-groups). |

If you change a directory later, leave the password of the service account empty to keep the saved one. The panel shows only its last characters.

### Find the person

![The fields with which ocpanel finds a person, filled in for Active Directory](/images/panel/ldap-directory-add.png?box=20,810,1284,1570)

There are two ways to check a password:

- **Finding the person, then binding.** This works with every directory. ocpanel signs in with the service account and searches in **Search base** for the person with the entered user name. Then it tries to sign in as this person with the entered password. In **User name attribute**, enter the attribute that contains the user name: `sAMAccountName` or `userPrincipalName` for Active Directory, `uid` or `mail` for most other directories. If ocpanel finds no person or more than one, it refuses the sign-in.
- **Binding to a DN pattern.** This works without a service account, if the full name of each person in the directory has the same form. Enter this form with `{user}` in the place of the user name, such as `uid={user},ou=people,dc=example,dc=com`.

### Find the groups

![The fields Groups from and Groups base](/images/panel/ldap-directory-add.png?box=20,1570,1284,1880)

In **Groups from**, choose how your directory stores the groups:

| Option | When to choose this option |
|---|---|
| **Active Directory, nested included** | For Active Directory. ocpanel finds all groups of the person, including groups that contain other groups, and the primary group. |
| **The memberOf attribute** | For directories that list the groups in the entry of the person. ocpanel finds only the groups in which the person is a direct member. |
| **Groups that list the person** | For directories whose groups contain a list of members in the attribute `member` or `uniqueMember`. |
| **posixGroup memberUid** | For groups of Linux accounts, with the attribute `memberUid`. |
| **None** | If you do not want to use groups. Only people whose account is already linked can then sign in. |

For the options with groups, enter in **Groups base** the place in the directory where the groups are.

## 3. Test the directory

Select **Test** in the row of the directory, and enter a user name. ocpanel then shows what it finds for this person: the full name in the directory (DN), the ID, the email address, all groups, and the role or the VPN groups that the person would get. You can also enter the password of the person to test the whole sign-in. With a DN pattern, you have to enter the password.

![The card LDAP directories with the new directory. The button Test in its row is marked](/images/panel/identity-providers.png?box=40,910,2019,1255&mark=1749,1150,1817,1218)

## 4. Connect the groups

![The part Group mappings of the form. Members of vpn-admins become operators, and members of vpn-users get the VPN group staff](/images/panel/ldap-directory-add.png?box=20,2395,1284,2860)

Under **Group mappings** in the form, add one row for each group that you want to use. Choose which role an admin gets from this group, or which VPN group a user gets.

You can write the group in two ways. The test shows both of them for every group:

- **The full DN**, such as `cn=vpn-admins,ou=groups,dc=example,dc=com`. Only this one group matches.
- **Only the name**, such as `vpn-admins`. Every group with this name matches, wherever it is under **Groups base**. Use this only if nobody else can create groups there. Otherwise, a person could create a group with this name and become an admin.

If a person is in several of these groups, an admin gets the highest role, and a VPN user gets all VPN groups.

At every sign-in, one of these things happens:

| Person | What happens |
|---|---|
| Has a linked account, and is in a connected group | Gets the role or the VPN groups of the connected groups. |
| Has a linked account, but is not in any connected group | Keeps the present role or VPN groups. If these came from the directory before, ocpanel refuses the sign-in. |
| Has no account yet, and is in a connected group | Gets a new account. Its name is the entered user name in lower case. A new admin can set up a second factor from anywhere at the first sign-in. |
| Everyone else | Cannot sign in. |

## 5. Sign in

The sign-in pages of the panel and the portal now have the list **Password from**. People choose there which password they enter: the password of the panel or the VPN, or the password of the directory.

People who already have an account in ocpanel can link it to their account in the directory. They open the page **Your account** in the panel, or the page **Account** in the portal. Under **Linked sign-ins**, they select the button for the directory, and enter their user name and password from the directory. You can also send them a link invitation from the page **Admins** or **VPN users**.

## Technical details

- **Empty passwords.** ocpanel refuses an empty password itself, because many directories accept a sign-in without a password as an anonymous sign-in.
- **Special characters.** ocpanel makes sure that special characters in the entered name cannot change the search.
- **Waiting times.** ocpanel waits up to 5 seconds for a connection to the directory, and up to 10 seconds for each reply.
- **Wrong passwords.** A wrong password counts in the same way as a wrong password of the panel. If the directory does not respond, this does not count. The directory also applies its own rules for wrong passwords.
- **Attacks.** The [attack protection](../stop-password-attacks/) includes these sign-ins. During a lockdown, ocpanel refuses a sign-in from an unknown network before it sends the password to the directory. An attacker can therefore not lock the accounts in your directory.
- **Audit log.** It contains every sign-in, every refused sign-in, every test and every change, but never a password.
- **Failover.** In a [failover cluster](../set-up-failover/), you set up the directory only on the primary. People with a linked account can also sign in on the replica. The replica does not create or link accounts, and does not change roles.
