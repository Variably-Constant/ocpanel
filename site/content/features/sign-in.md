---
title: Sign-in
weight: 1
icon: fingerprint
description: How users and admins sign in to an OpenConnect VPN server with ocpanel. One-time codes, passkeys, certificates, company accounts and device checks.
line: Passwords, one-time codes, passkeys, certificates and company accounts, for the VPN, the user portal and the admin panel.
lede: "There are three places where people sign in: the VPN, the user portal and the admin panel. For each place, you choose what a person needs. This can be only a password, or a certificate together with a password and a code."
features:
  - id: one-time-codes
    title: One-time codes
    text: |
      After the password, the server asks for a six-digit code from an authenticator app on the user's phone. The code changes every 30 seconds and works only once. Someone who knows only the password can therefore not connect.

      You turn this on once, for all VPN users. The users set up the app themselves in the user portal, where they scan a QR code. You can also print a page with the QR code for a new user.

      Admins need a second factor each time they sign in from outside the networks that you trust. They can use a code or a passkey.
    shot:
      name: second-factor
      alt: The second step of the sign-in to the admin panel, with a button for a passkey and a field for the code from the authenticator app
      small: true
    needs:
      - Each user has to install an authenticator app on a phone. You can use every app that supports the common standard TOTP.
    limits:
      - The setting applies to all VPN users together. A user who has not set up an app yet cannot connect to the VPN.
      - The server does not ask for a code if a user signs in with only a certificate.
    docs:
      - page: sign-in/add-two-factor-login/
        text: Add two-factor login
  - id: passkeys
    title: Passkeys
    text: |
      A passkey is stored on the user's device or on a security key. The user unlocks it with a fingerprint, the face or a PIN. In the user portal, a passkey replaces the password and the code. In the admin panel, it replaces the code.

      The browser uses a passkey only on the website for which it was made. If someone builds a copy of your sign-in page at another address, the passkey does not work there.
    shot:
      name: portal-passkeys
      alt: The passkeys of a user in the user portal, with one passkey for a phone and a field for the name of a new one
    needs:
      - Choose the name of the website before your users add passkeys, and do not change it later. A passkey works only with the name for which it was made. If you change the name, all users have to add their passkeys again.
    limits:
      - A passkey works only in a browser. A VPN client asks for the name and the password in its own window, and cannot use a passkey there. For the VPN itself, users need another way to sign in.
    docs:
      - page: users-and-groups/turn-on-the-user-portal/#passkeys-need-a-fixed-name
        text: Set the name for passkeys
      - page: connect-devices/use-the-portal/
        text: Use the user portal
  - id: certificates
    title: Certificates
    text: |
      A certificate is a file on the user's device that proves who the user is. You choose whether the certificate replaces the password, or whether the user needs both. If the user needs both, a stolen password alone is not enough.

      ocpanel has a certificate authority that is used only for these certificates. The panel creates a certificate and its private key in one file, and shows the passphrase of this file once. It stores neither the private key nor the passphrase. If a user already has a private key, the user can send a signing request instead.

      If a device is lost, you revoke its certificate. The certificate stops working immediately, and all connections of the user end. The server also refuses the certificates of a user that you have locked or removed.
    shot:
      name: certificate-issued
      alt: The panel shows the passphrase of a new key file once, with a button to download the file
    needs:
      - Your users need a VPN client that can sign in with a certificate.
      - On a Linux host, you have to add a few lines to the file `ocserv.conf`. The panel shows you these lines.
    docs:
      - page: sign-in/sign-in-with-certificates/
        text: Sign in with certificates
  - id: company-accounts
    title: Company accounts
    text: |
      Admins and VPN users can sign in with the account that they already have in your company. This works with every provider that supports OpenID Connect. The manual has the steps for Microsoft Entra ID, Google Workspace, Okta, Keycloak, Authentik, Authelia and Cloudflare Access.

      The groups at the provider control what a person gets: a role in the panel, or groups in the VPN. ocpanel reads these groups at every sign-in. If a person from one of the groups signs in for the first time, ocpanel creates the account.

      When everyone has a company account, you can turn off passwords for the portal, and for all admins except the owners. Owners can always use their password, so that you can still open the panel when the provider does not work.
    needs:
      - You have to register ocpanel at your provider. The manual describes each step.
    limits:
      - This sign-in is for the panel and the portal. For the VPN itself, read [RADIUS and single sign-on for the VPN](#vpn-sign-in).
      - ocpanel does not ask for a second factor after this sign-in, because the provider has already checked the person. Turn on a second factor at the provider.
    docs:
      - page: sign-in/sign-in-to-the-panel-with-an-identity-provider/
        text: Sign in to the panel with an identity provider
      - page: sign-in/sign-in-to-the-portal-with-an-identity-provider/
        text: Sign in to the portal with an identity provider
  - id: ldap
    title: Active Directory and LDAP
    text: |
      Admins and VPN users can use their password from Active Directory, OpenLDAP or another LDAP directory. A group of the directory stands for a role in the panel or for a group in the VPN. A person who signs in for the first time gets an account automatically.

      ocpanel connects an account with the fixed ID of the person in the directory, and not with the name. If another person gets the same name later, this person does not get the old account.

      The connection to the directory is always encrypted, and ocpanel checks the certificate of the directory.
    limits:
      - The passwords of the directory work in the panel and in the portal. To use them for the VPN too, connect a RADIUS server to the directory.
    docs:
      - page: sign-in/sign-in-with-an-ldap-directory/
        text: Sign in with an LDAP directory
  - id: vpn-sign-in
    title: RADIUS and single sign-on for the VPN
    text: |
      A RADIUS server can check the passwords of your VPN users. This is the usual way to use Duo, authentik, FreeIPA or Active Directory for a VPN. The RADIUS server can also ask for a second factor.

      The VPN client can also open the sign-in page of an OpenID Connect provider in a browser, for example the page of Keycloak or Microsoft Entra ID. Cisco Secure Client can do this, and OpenConnect can do it if it can open a browser.
    needs:
      - If your users should sign in on the page of a provider, you need the Docker image with the tag `latest-oidc`, or the package `ocserv-oidc` on Alpine.
    limits:
      - There is no package with this sign-in page for Debian, Ubuntu, Fedora and RHEL.
      - VPN clients that cannot open a browser still ask for the password.
    docs:
      - page: sign-in/sign-in-with-radius-or-oidc/
        text: Sign in with RADIUS or OIDC
  - id: compliant-devices
    title: Devices that meet your rules
    text: |
      If your company manages its devices with Microsoft Entra ID, you can let a group connect only from devices that meet your rules. Such a rule can be that the disk is encrypted, or that the newest updates are installed.

      ocpanel checks the device with Microsoft when the user connects, and then every 5 minutes. When a device does not meet the rules any more, its connection ends. You can use the same check for a single app in the user portal.
    shot:
      name: device-check
      alt: The list of devices with the result of the last check, some of them compliant and one not compliant
      height: 845
      anchor: Bottom
    needs:
      - Your company has to manage its devices with Microsoft Entra ID. You also have to set the rules there, for example with Microsoft Intune.
      - Each device needs a certificate from a certificate authority of your company, so that the server can recognize the device.
      - You need the Docker image, or the ocserv from the ocpanel packages for Alpine or Debian 13. Other ocserv packages cannot check these certificates.
    limits:
      - A device reports its state to Intune about every 8 hours. Until then, Microsoft can list a device as compliant that does not meet your rules any more.
      - If Microsoft does not respond, ocpanel uses the last result of a device for up to 24 hours. Without such a result, the server refuses the connection.
    docs:
      - page: sign-in/require-a-compliant-device/
        text: Require a compliant device
  - id: cloudflare-access
    title: Cloudflare Access
    text: |
      You can put the panel and the portal behind Cloudflare Access. People then see the sign-in page of Cloudflare first. ocpanel checks the signed token of Cloudflare in every request, so nobody can go around Cloudflare.

      You can also link the Cloudflare identity of a person to an account in ocpanel. This person is then signed in to ocpanel as soon as the page opens.
    limits:
      - Cloudflare Access protects the two websites. VPN clients connect to your server directly.
    docs:
      - page: server/put-the-panel-behind-cloudflare-access/
        text: Put the panel behind Cloudflare Access
---

This table shows which ways to sign in exist at each place:

| Way to sign in | VPN | User portal | Admin panel |
|---|---|---|---|
| Password | Yes | Yes, with the same password as for the VPN | Yes, with the password of the admin |
| Code from an authenticator app | Yes, after the password | Yes, after the password | Yes, after the password, if the admin is outside your trusted networks |
| Passkey | No | Yes, instead of the password and the code | Yes, instead of the code |
| Certificate on the device | Yes, alone or together with the password | No | No |
| Password from an LDAP directory | Only through a RADIUS server | Yes | Yes |
| Password from a RADIUS server | Yes | No | No |
| Company account at an identity provider | With the Docker image `latest-oidc`, or on Alpine | Yes | Yes |
