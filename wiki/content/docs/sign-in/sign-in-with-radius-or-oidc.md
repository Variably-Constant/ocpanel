---
title: Sign In With RADIUS Or OIDC
weight: 6
---

Normally, the VPN server checks the passwords of its users itself. It can also leave this check to another system in your company:

- **A RADIUS server** checks the password that the user has entered in the VPN client. This is the usual way to use Duo, authentik, FreeIPA or Active Directory for a VPN. The RADIUS server can also ask for a second factor.
- **An OpenID Connect (OIDC) provider** shows its own sign-in page in the browser of the user. This works only with some VPN clients.

This page is about the sign-in to the VPN itself. For the user portal and the admin panel, read [Sign In To The User Portal With An Identity Provider](../sign-in-to-the-portal-with-an-identity-provider/) and [Sign In To The Panel With An Identity Provider](../sign-in-to-the-panel-with-an-identity-provider/).

## Check passwords with a RADIUS server

You need the address of the RADIUS server and a shared secret. The shared secret is a password that you enter on both servers. You choose it on the RADIUS server when you add the VPN server there as a client.

{{< tabs >}}
{{< tab name="Docker" >}}
1. In the panel, open **Settings**, and select the tab **RADIUS**.
2. Enter the address in **RADIUS server** and the shared secret in **Shared secret**, and select **Save settings**.
3. Restart the container with `docker restart openconnect`.

![The tab RADIUS of the Settings page with a server, its shared secret, the password check and accounting](/images/panel/settings-radius.png)

You can also set the server with variables in `docker-compose.yml`:

```yaml
    environment:
      RADIUS_SERVER: radius.example.com
      RADIUS_SECRET: the shared secret
```

If the VPN server should check the passwords itself, and only send a record of each connection to the RADIUS server, turn off **Check VPN users' passwords with it**.
{{< /tab >}}
{{< tab name="Linux host" >}}
ocserv uses the library radcli for RADIUS. The settings of radcli are in the folder `/etc/radcli`.

1. Enter the address of the RADIUS server in `/etc/radcli/radiusclient.conf`:

   ```text
   authserver radius.example.com
   acctserver radius.example.com
   servers /etc/radcli/servers
   dictionary /etc/radcli/dictionary
   default_realm
   radius_timeout 10
   radius_retries 3
   bindaddr *
   ```

2. Enter the address and the shared secret in `/etc/radcli/servers`:

   ```text
   radius.example.com the-shared-secret
   ```

   Make sure that only root can read this file: `sudo chmod 600 /etc/radcli/servers`.

3. In `/etc/ocserv/ocserv.conf`, replace the line `auth` with these two lines. The second line sends a record of each connection to the RADIUS server:

   ```text
   auth = "radius[config=/etc/radcli/radiusclient.conf]"
   acct = "radius[config=/etc/radcli/radiusclient.conf]"
   ```

4. Restart ocserv with `sudo systemctl restart ocserv`. On Alpine, use `rc-service ocserv restart`.
{{< /tab >}}
{{< /tabs >}}

### What changes with a RADIUS server

- **Passwords and codes come from the RADIUS server.** The server does not use its own password file any more. It also does not use the authenticator apps that you have set up in the panel. If the RADIUS server asks for a code, the VPN client shows this question to the user.
- **Groups come from the RADIUS server too.** The RADIUS server sends them in the attribute Class, for example as `OU=staff` or `staff`. The user gets the settings of the group with the same name on the VPN server.
- **Certificates still work.** You can require [a certificate and the password](../sign-in-with-certificates/), or let the user choose. On a Linux host, use the new line `auth` in the place of the line with the password file.

### If users approve the sign-in on their phone

With some systems, such as Duo, the RADIUS server waits until the user has approved the sign-in on the phone. The VPN server waits 10 seconds for a reply. Then it asks again, and the user gets a second message on the phone. To avoid this, set a longer time, such as 60 seconds:

- In Docker, change **Wait for each reply** on the tab **RADIUS**, or set the variable `RADIUS_TIMEOUT`.
- On a Linux host, change `radius_timeout` in `/etc/radcli/radiusclient.conf`.

### The records of each connection

The VPN server sends these records to port 1813 of the RADIUS server. They do not contain the field NAS-Port. If you use FreeRADIUS, remove `NAS-Port` from the policy `acct_unique` there.

## Sign in on the page of an OIDC provider

With this setup, the VPN client opens the sign-in page of your provider in a browser, for example the page of Keycloak or Microsoft Entra ID. Cisco Secure Client can do this, and OpenConnect can do it if it can open a browser. All other VPN clients still ask for the password.

ocserv needs a special version for this:

| System | What to install |
|---|---|
| Docker | The image `markusmcnugen/openconnect:latest-oidc`, or another tag with `-oidc` at the end. |
| Alpine | The package `ocserv-oidc` from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages), in place of `ocserv`. |
| Debian, Ubuntu, Fedora and RHEL | There is no package with this feature. |

### 1. Register the VPN with the provider

In the settings of your provider, create a client that uses the authorization code flow. The provider asks for a redirect URI. This is the address to which the browser returns after the sign-in. Enter the address of your VPN with `/sso/callback` at the end, such as `https://vpn.example.com/sso/callback`. If your VPN does not use port 443, add the port to the address.

### 2. Enter the provider on the VPN server

{{< tabs >}}
{{< tab name="Docker" >}}
1. In the panel, open **Settings**, and select the tab **Single sign-on (OIDC)**.
2. Enter **Provider's issuer** and **Client ID**. If the provider has given you a secret, also enter it in **Client secret**.
3. Select **Save settings**, and restart the container with `docker restart openconnect`.

You can also set these variables in `docker-compose.yml`:

```yaml
    environment:
      OIDC_ISSUER: https://id.example.com/realms/vpn
      OIDC_CLIENT_ID: openconnect
      OIDC_CLIENT_SECRET: the secret of the client
```
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Create the file `/etc/ocserv/oidc.json`, and make sure that only root can read it:

   ```json
   {
     "openid_configuration_url": "https://id.example.com/realms/vpn/.well-known/openid-configuration",
     "user_name_claim": "preferred_username",
     "required_claims": {},
     "client_id": "openconnect",
     "client_secret": "the secret of the client",
     "redirect_uri": "https://vpn.example.com/sso/callback"
   }
   ```

2. Add this line to `/etc/ocserv/ocserv.conf`, and restart ocserv:

   ```text
   enable-auth = "oidc[config=/etc/ocserv/oidc.json,mode=browser]"
   ```
{{< /tab >}}
{{< /tabs >}}

### 3. Adjust the settings to your provider

The provider sends information about the user in fields that are called claims. In most cases, you do not have to change anything here.

| What you want | Docker | Linux host |
|---|---|---|
| The name of the user is in a different claim than `preferred_username`. | Enter the claim in **Claim that names the user** (`OIDC_USER_CLAIM`). | Change `user_name_claim`. |
| The groups of the user should come from the provider. | Enter the claim in **Claim that lists the groups** (`OIDC_GROUPS_CLAIM`). | Add `"groups_claim": "groups"` with the name of the claim. |
| The certificate of the provider comes from a CA of your company. | Put the certificate of the CA in the data folder, and enter its path in **Provider's CA certificate file** (`OIDC_CA_FILE`). | Add the CA to the trusted CAs of the computer. On Debian, copy it to `/usr/local/share/ca-certificates/`, and run `sudo update-ca-certificates`. |
| Choose what happens if the provider does not respond when the VPN server starts. | Change **When the provider does not respond at start** (`OIDC_UNREACHABLE`). By default, the server starts without this sign-in, and passwords still work. | You cannot change this. ocserv does not start until the provider responds. |

- If the groups come from the provider, the VPN client does not show a list of groups. A user who wants to use a certain group connects to the [address of this group](../offer-groups-at-sign-in/#give-each-group-its-own-address).
- If your Docker server uses camouflage, the redirect URI also contains the secret, for example `https://vpn.example.com/sso/callback?<secret>`. The field **Redirect URI** (`OIDC_REDIRECT_URI`) shows the exact address, and you can change it there.
