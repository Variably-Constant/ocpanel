---
title: Hide The Server With Camouflage
weight: 4
---

Camouflage makes the server reply to every request like a web server with nothing on it unless the URL contains a secret. Scanners and censors probing the port see an empty site, not a VPN login.

Turn it on in ocserv.conf with a secret:

```text
camouflage = true
camouflage_secret = "7c1e9a0b4f2d"
```

and have ocserv reload it with `sudo occtl reload`. Use a long random string of letters, digits and `. _ ~ -`. Clients then connect to the server's address followed by `?` and the secret:

```bash
sudo openconnect --user=alice --servercert=pin-sha256:... 'https://vpn.example.com:4443/?7c1e9a0b4f2d'
```

Without the secret, the server replies `404 Not Found`. Add a realm, such as `camouflage_realm = "Restricted"`, to reply `401 Unauthorized` with that realm instead, which looks like a password-protected site.

The secret is ocserv.conf's own; the [admin panel](../use-the-admin-panel/) does not change it. It does hand it out: each user's [onboarding kit](../manage-users/#add-a-user-or-change-a-password) gives the address with the secret already on it.

## Cisco clients

Cisco Secure Client and AnyConnect on a computer check the server address without the secret to detect captive portals, and stop when camouflage refuses it. `ocpanel anyconnect-profile` writes an AnyConnect profile that turns on Disable Captive Portal Detection and gives the address with the secret:

```bash
sudo env CAMOUFLAGE_SECRET=7c1e9a0b4f2d VPN_ADDRESS=vpn.example.com:4443 \
    ocpanel anyconnect-profile /etc/ocserv/vpn.example.com.xml
```

With `user-profile = /etc/ocserv/vpn.example.com.xml` in ocserv.conf, ocserv sends it to each Cisco client that connects. A client gets it only then, so put the file in Cisco Secure Client's profile folder before the first connection: `%ProgramData%\Cisco\Cisco Secure Client\VPN\Profile` on Windows, `/opt/cisco/secureclient/vpn/profile` on macOS and Linux. The user portal's Connect page offers it to download.
