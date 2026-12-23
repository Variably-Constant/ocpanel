---
title: Sign In With RADIUS Or OIDC
weight: 5
---

ocserv can check VPN users' passwords with a RADIUS server instead of its password file, which is the usual way to Duo, Authentik, FreeIPA or Active Directory with multi-factor, and send it an accounting record of every session. Built with single sign-on, it can also offer a browser login at an OpenID Connect provider beside the password, for clients that ask for one. On a plain host both stay ocserv.conf's own: the **RADIUS** and **Single sign-on (OIDC)** tabs of **Settings** show them as set by ocserv.conf, and ocpanel changes neither.

![The RADIUS tab of the Settings page on a plain host, every setting grayed out as set by ocserv.conf](/images/panel/settings-radius.png)

## RADIUS

ocserv reaches the RADIUS server through radcli, whose files Debian, Fedora and Alpine keep in `/etc/radcli`. Name the server in `/etc/radcli/radiusclient.conf`:

```
authserver radius.example.com
acctserver radius.example.com
servers /etc/radcli/servers
dictionary /etc/radcli/dictionary
default_realm
radius_timeout 10
radius_retries 3
bindaddr *
```

Put the secret it shares with this host in `/etc/radcli/servers`, as the server, a space and the secret, and let only root read it with `sudo chmod 600 /etc/radcli/servers`:

```
radius.example.com the secret the RADIUS server shares with this host
```

Then point ocserv.conf's `auth` line at radcli, and add an `acct` line for the accounting records:

```
auth = "radius[config=/etc/radcli/radiusclient.conf]"
acct = "radius[config=/etc/radcli/radiusclient.conf]"
```

and restart ocserv, with **Restart ocserv** on the Settings page or:

```bash
sudo systemctl restart ocserv
```

On Alpine, `sudo rc-service ocserv restart`.

- ocserv combines no two password methods, so while the RADIUS server checks passwords, the password file and its one-time passwords are not used. A second factor is the RADIUS server's: when it replies with a challenge, as Duo can, ocserv asks the user for the code it wants.
- radcli waits `radius_timeout` seconds for each reply and sends a request `radius_retries` more times when none comes. A RADIUS server that waits to reply until the user approves the sign-in on their phone needs a longer `radius_timeout`: past it, the request goes out again, which can send a second push. Other sign-ins wait while a reply is outstanding.
- Accounting records go to `acctserver` on port 1813. ocserv sends no NAS-Port, so a FreeRADIUS server must leave NAS-Port out of its `acct_unique` policy.
- `nas-identifier` names this server to the RADIUS server: `auth = "radius[config=/etc/radcli/radiusclient.conf,nas-identifier=vpn1]"`.
- Each user's groups come from the Class attributes the server sends, as `OU=staff` or a bare `staff`, and their groups' settings apply.
- For a certificate as well, put `auth = "certificate"` before the RADIUS line; for either one, make the RADIUS line the `auth` line and add `enable-auth = "certificate"`, as [Sign In With Certificates](../sign-in-with-certificates/) shows for the password file.
- ocpanel's session hook runs for RADIUS sessions as for any other.

## Single sign-on with OIDC

The browser login needs ocserv built with it. Debian's and Fedora's ocserv are built without it. On Alpine, the repository's `ocserv-oidc` has it, with ocpanel's change that offers it beside the password, and takes the place of `ocserv`:

```sh
apk add ocserv-oidc
```

### Register the server with the provider

At the provider, create a client for the VPN that uses the authorization code flow, and give it the redirect URI `https://`, the address VPN clients connect to, and `/sso/callback`, such as `https://vpn.example.com/sso/callback`. A confidential client also gets a secret; a public one is protected by PKCE alone. The provider must respond at the address it names as its issuer.

### Configure ocserv

Write the login's settings in `/etc/ocserv/oidc.json`, and let only root read it, since it contains the client's secret:

```json
{
  "openid_configuration_url": "https://id.example.com/realms/vpn/.well-known/openid-configuration",
  "user_name_claim": "preferred_username",
  "required_claims": {},
  "client_id": "openconnect",
  "client_secret": "the client's secret",
  "redirect_uri": "https://vpn.example.com/sso/callback"
}
```

Offer the login beside the password with an `enable-auth` line in ocserv.conf, then restart ocserv:

```
enable-auth = "oidc[config=/etc/ocserv/oidc.json,mode=browser]"
```

- Clients that ask for single sign-on, Cisco Secure Client and the OpenConnect client with an external browser, log in at the provider; other clients keep the password, or the certificate ocserv.conf asks for.
- ocserv reads the provider's endpoints from `openid_configuration_url`, the issuer's address with `/.well-known/openid-configuration`, and names the user by the claim `user_name_claim` names. A public client leaves out `client_secret`.
- With `"groups_claim": "groups"`, the user's groups come from that claim and their settings apply. No group menu is offered: a user picks a group by its address, the server's plus the group's name, which `select-group-by-url = true` in ocserv.conf turns on.
- ocserv fetches the provider's keys when it starts, and does not start when it cannot reach the provider, so a provider that is down keeps ocserv down until it responds.
- A provider whose certificate comes from a private CA needs that CA in the host's trust store: copy it into `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates`.
