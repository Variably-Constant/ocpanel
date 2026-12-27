---
title: Sign-in
weight: 4
---

People can sign in at three places: the VPN, the user portal and the admin panel. Each of them has its own sign-in. If a user signs in to the user portal, for example, this does not connect the user to the VPN.

This table shows which ways to sign in exist at each place:

| Way to sign in | VPN | User portal | Admin panel |
|---|---|---|---|
| Password | Yes | Yes, with the same password as for the VPN | Yes, with the password of the admin |
| Code from an authenticator app | Yes, after the password | Yes, after the password | Yes, after the password, if the admin is outside your trusted networks |
| Passkey | No | Yes, instead of the password and the code | Yes, instead of the code |
| Certificate on the device | Yes, alone or together with the password | No | No |
| Password from an LDAP directory, such as Active Directory | Only through a RADIUS server | Yes | Yes |
| Password from a RADIUS server | Yes | No | No |
| Account at an identity provider, such as Microsoft Entra ID | Yes, if your ocserv supports it | Yes | Yes |

If you want to do only one thing, [add two-factor login](add-two-factor-login/) for the VPN. A stolen password alone is then not enough to connect. This matters most for the VPN, because everyone on the internet can open its port.

After the sign-in, the server can check two more things: whether the [place of the sign-in](../protection/check-where-sign-ins-come-from/) is plausible for this user, and whether the [device meets the rules of your company](require-a-compliant-device/).

{{< cards >}}
  {{< card link="add-two-factor-login/" title="Add Two-Factor Login" subtitle="Ask for a code from an authenticator app after the password." >}}
  {{< card link="sign-in-with-certificates/" title="Sign In With Certificates" subtitle="Give each device a certificate, and use it with the password or instead of it." >}}
  {{< card link="sign-in-with-an-ldap-directory/" title="Sign In With An LDAP Directory" subtitle="Use the passwords of your Active Directory or OpenLDAP for the panel and the portal." >}}
  {{< card link="sign-in-to-the-panel-with-an-identity-provider/" title="Sign In To The Panel With An Identity Provider" subtitle="Let admins sign in with Entra ID, Google Workspace or Okta." >}}
  {{< card link="sign-in-to-the-portal-with-an-identity-provider/" title="Sign In To The User Portal With An Identity Provider" subtitle="Let your users open the portal with their company account." >}}
  {{< card link="sign-in-with-radius-or-oidc/" title="Sign In With RADIUS Or OIDC" subtitle="Check the VPN password with a RADIUS server, or let users sign in to the VPN on the page of a provider." >}}
  {{< card link="require-a-compliant-device/" title="Require A Compliant Device" subtitle="Let a group connect only from devices that meet the rules of your company." >}}
{{< /cards >}}
