---
title: Security Model
weight: 1
---

This page describes how the VPN server, the panel and the portal are protected. It is for people who have to judge the security of the server. Each section also shows the limits of a protection, so that you know what you have to do yourself.

## The parts of the server

A server with ocpanel has several programs. They are separated from each other, so that an error in one of them does not give an attacker access to everything:

| Program | What the program does | Rights of the program |
|---|---|---|
| ocserv, main process | Starts the VPN server and creates the network interfaces. | Runs as root, because Linux requires this for network interfaces. |
| ocserv, security module | Checks passwords and uses the private key of the server. | Is the only process of ocserv that uses the password file and the private key. |
| ocserv, worker processes | Each one handles the connection of one client. | Run as a user without special rights. With `isolate-workers = true`, they can also use only certain functions of the kernel. |
| ocpanel, helper | Stores all secrets of ocpanel, makes all decisions and changes files. | Runs as root. Browsers and VPN clients cannot connect to it. In a [failover cluster](../set-up-failover/), it accepts connections from the other servers of the cluster. |
| ocpanel, web process | Receives the requests of browsers for the panel and the portal. | Runs as the user `ocpanel` without special rights. It refuses to start as root. |
| strongSwan | Makes [IPsec tunnels](../connect-a-gateway-with-ipsec/). | In Docker, it runs only while there is a tunnel, as its own user and with only the right to change the network. On a Linux host, it is a normal service of the system. |

The web process is the only part of ocpanel that accepts connections from browsers, so an attacker would try to misuse this part first. For each action, it sends a request to the helper, and the helper checks whether the action is allowed. For the pages that show live data, the helper writes files that the web process can only read. The helper never reads files that the web process wrote.

The web process cannot read the files in which the helper stores passwords, keys and tokens. It gets only the key of the certificate that the panel and the portal use for HTTPS. In Docker, the panel has its own certificate. On a Linux host, the panel uses the certificate of ocserv, so the web process also gets the key of the VPN server. To prevent this, give the panel its own certificate with the [variables](../change-a-setting/#with-a-variable) `PANEL_CERT` and `PANEL_KEY`.

## The VPN connection

### Encryption

The line `tls-priorities` in `ocserv.conf` sets which versions of TLS and which ciphers the server uses. The Docker image and the ocserv from the ocpanel package repository prefer a key exchange that also protects against quantum computers. See [Move To Post-Quantum Keys](../move-to-post-quantum-keys/).

Two options make the encryption weaker. Use them only if you need them:

- **Cisco client compatibility** allows the clients of Cisco to use an older method for the UDP connection. This method uses a fixed list of ciphers.
- **Compression** (`compression`) can reveal secrets. If an attacker can send their own data through the connection, they can draw conclusions from the size of the compressed packets. Leave it off.

### Traffic that does not use the VPN

A VPN is meant to protect all traffic of a client. These settings close the gaps:

- **All traffic through the VPN**: In the full tunnel mode, the line `route = default` sends all traffic of the client through the VPN.
- **Only some networks through the VPN**: With `restrict-user-to-routes = true`, a client can use the VPN only for the networks that you chose.
- **DNS**: With `tunnel-all-dns = true`, all DNS queries go through the VPN. The network in which the client is, such as the Wi-Fi of a hotel, cannot see or change them. The Docker image turns this on. On a Linux host, it is off until you turn it on.
- **IPv6**: If the VPN has only IPv4 and the client also has IPv6, the client sends its IPv6 traffic directly to the internet. Give the VPN an IPv6 network with `ipv6-network` to prevent this.

## The firewall of ocpanel

ocpanel loads its own firewall rules when it starts. On a Linux host, it does not change your existing firewall. The rules of ocpanel drop traffic, and they replace the addresses of VPN clients if you turn this on. They cannot allow traffic that your own firewall drops. In nftables, the rules are in the table `vpn_gateway`. With legacy iptables, their names begin with `VPN_`.

### Connections to the server

- **Blocked and banned addresses** cannot connect to the ports of ocserv and ocpanel. On a Linux host, other services such as SSH are not affected.
- **The ports of the panel, the portal, the web apps and the metrics** accept only the networks that you allowed. If you do not allow any network during the setup on a Linux host, only the host itself and connected VPN clients can open the panel.
- **The ports for IPsec** (UDP 500 and 4500) are closed in Docker until you create an IPsec tunnel. After that, only the gateways of your tunnels can connect. If a gateway has no fixed address, the ports are open for all addresses. On a Linux host, your own firewall controls these ports.

On a Linux host, your own firewall also controls what VPN clients can connect to on the host itself, for example a DNS server that runs there.

### Connections of VPN clients

- **A client can use only its own address.** The firewall drops packets with the address of another client or of a site. The kernel must support this check. If it does not, ocpanel shows a warning, and firewall rules between sites do not allow any connection.
- **Your [firewall rules](../control-what-vpn-clients-reach/)** control what clients can connect to. By default, clients cannot connect to each other. While the server starts, all traffic is dropped until the rules are loaded.
- **Nothing can open a connection to a client** from outside the VPN, unless a rule allows it.
- **The metadata addresses of cloud providers**, `169.254.169.254` and `fd00:ec2::254`, are blocked, because they can contain passwords of the server.
- **Other networks see the address of the server**, and not the VPN address of the client. In Docker, this is the default. On a Linux host, you turn it on with the setting **Translate client addresses (NAT)**, as [First Steps](../first-steps/) describes. The Linux kernel then also passes on packets between networks (IP forwarding). If you turn the setting off again or remove ocpanel, the kernel continues to do this until the computer restarts, because other programs on the computer can need it too.

### If your Linux host has a firewall of its own

When a Linux host starts, ocpanel starts before ocserv. The rules of ocpanel are therefore loaded before the first VPN client can connect.

Some programs remove all firewall rules of the computer, and the rules of ocpanel with them. On Debian, Ubuntu and Alpine, the service `nftables` does this in two cases: if you stop or restart the service, or if it loads its file again and the file contains the line `flush ruleset`. ocpanel checks every 5 seconds whether its rules are still there. If they are gone, it loads them again, writes a warning into its log, and restarts. The VPN clients stay connected, but everybody has to sign in to the panel and the portal again.

You can avoid this if the file of the service `nftables` removes only its own rules. The file is `/etc/nftables.conf` on Debian and Ubuntu, and `/etc/nftables.nft` on Alpine. If your table has the name `filter`, replace the line `flush ruleset` with these two lines:

```text
table inet filter
delete table inet filter
```

Whenever you have changed the file, load it with `sudo systemctl reload nftables`. On Alpine, use `rc-service nftables reload`. Do not use `restart`, because it removes all rules of the computer first.

## Passwords and sign-ins to the VPN

- **How passwords are stored**: The server stores only a hash of each VPN password. ocpanel uses SHA-512-crypt with 200,000 rounds, which you can change with `PANEL_VPN_PASSWORD_ROUNDS`. Passwords that you set with the program `ocpasswd` have the hash of that program.
- **Wrong passwords**: Each wrong password adds points to the address of the client. If an address has too many points, ocserv bans it. See [Ban And Block Addresses](../ban-and-block-addresses/).
- **Attacks from many addresses**: If too many sign-ins fail in total, ocpanel refuses passwords from new networks for a while. See [Attacks on passwords](#attacks-on-passwords).
- **Second factor**: Users can need a one-time code in addition to the password. See [Add Two-Factor Login](../add-two-factor-login/).
- **Certificates**: Users can also need a certificate. ocpanel uses a separate CA for this, which signs nothing else. The server refuses a revoked certificate, and also the certificate of a locked or removed user. ocpanel creates a key file only once and does not store it. See [Sign In With Certificates](../sign-in-with-certificates/).
- **Number of sessions**: The line `max-same-clients` limits how many sessions one user can have at the same time. This limits what someone can do with a stolen password.
- **Hiding the server**: With [camouflage](../hide-the-server-with-camouflage/), the server looks like an empty web server to everyone who does not have its secret.

### Saved sessions

ocpanel can [keep users signed in through a restart](../keep-users-signed-in-through-a-restart/). For this, it saves files that only root can read. A file contains neither the password nor the session cookie, and its name is only the SHA-256 value of the cookie. Someone who copies these files cannot connect with them. The servers of a failover cluster send each other these files over an encrypted connection on which both sides show a certificate. The witness of a cluster does not get them.

## The admin panel

### Sign-in

- The panel stores passwords of admins as Argon2 hashes.
- If an admin signs in from outside `PANEL_LAN_NETWORKS`, a password alone is not enough. The admin also needs a passkey or a one-time code.
- After several wrong passwords, the panel locks the account and the address for a while.
- The portal for VPN users has its own port, its own sessions and its own locks. A sign-in to the portal never gives access to the panel.

### Protection against other websites

A harmful website could try to send requests to the panel in the name of an admin who is signed in. The panel prevents this in several ways:

- It accepts only requests that use its own host name. This stops an attack that is called DNS rebinding.
- It accepts forms only from its own pages. It checks the headers `Origin` and `Sec-Fetch-Site`, and each form contains a secret value of the session.
- The cookie of a session has the prefix `__Host-` and the attributes `Secure`, `HttpOnly` and `SameSite=Strict`. The browser therefore never sends it when another website opens the panel, and scripts cannot read it.
- Each page has a strict content security policy. Other websites cannot show the panel in a frame, and browsers do not save its pages.

### REST API

- The [REST API](../use-the-rest-api/) accepts only a token and never the cookie of the panel. Another website therefore cannot send a request in the name of an admin.
- The server stores only the SHA-256 value of each token.
- Each request goes through the same checks as the pages of the panel.
- A personal token has the role that its admin has at the moment of the request, and stops working when the admin is removed.
- Nobody can create a new token through the API.

## Attacks on passwords

The [attack protection](../stop-password-attacks/) works against attackers who use many addresses. It uses the networks, providers and browsers from which each account signed in before.

- **Attackers cannot lock out a user.** Failed sign-ins from new networks lock an account only for new networks. The user can still sign in from their usual places.
- **During a lockdown, an attacker learns nothing.** The panel and the portal refuse passwords from new networks without checking them. The page is the same for a correct password, a wrong password and a name that does not exist.
- **For the VPN, there is one limit.** ocserv checks the password before ocpanel can refuse the connection. An attacker whose network is known for another account can therefore see that a password is correct. To protect the user, an account stays locked for new networks after this until its password changes.
- **The cookie of a known browser** does not sign anyone in. It contains a random value for each account, and the server stores only its hash.

## Sign-in through other services

### Identity providers

Admins and VPN users can sign in through [providers such as Microsoft or Google](../sign-in-to-the-panel-with-an-identity-provider/) with OpenID Connect.

- Only the helper connects to the provider and stores the client secret.
- Each sign-in uses a state, a nonce and PKCE. It is valid for 10 minutes, works once, and works only in the browser that started it.
- The helper checks the signature, the issuer, the recipient and the time of the ID token.
- ocpanel links an account to the fixed ID of the person at the provider and never to the email address, because email addresses can change owners.
- The provider's sign-in replaces the second factor of the panel. Turn on a second factor at the provider.

### LDAP directories

Admins and VPN users can sign in with their password from an [LDAP directory](../sign-in-with-an-ldap-directory/).

- The connection to the directory is always encrypted, and ocpanel checks the certificate of the directory.
- ocpanel links an account to the fixed ID in the directory (objectGUID or entryUUID) and never to the name.
- The second factor of the panel and the code of the VPN are still needed.

### Cloudflare Access

If the panel is [behind Cloudflare Access](../put-the-panel-behind-cloudflare-access/), ocpanel checks the token of Access in each request: its signature, the team, the application and the time.

- ocpanel refuses requests from outside `PANEL_LAN_NETWORKS` that have no valid token. This also applies to requests that come through your Cloudflare Tunnel.
- The firewall accepts connections to these ports only from your own networks, the connectors of your tunnel and, if you set `PANEL_ACCESS_PROXIED`, the networks of Cloudflare.
- Some addresses of the portal do not need a token of Access, because other servers use them for the [sign-in to apps](../sign-in-to-apps-with-the-portal/).

## Several servers

### Servers that you manage from one panel

To [manage several servers](../manage-several-servers/), the panel stores an API token for each server. This has consequences:

- Whoever gets such a token can do everything on that server that the role of the token allows. Use the role operator. The owner role is not needed.
- Only the helper can read the tokens. It sends each token only to the address for which you entered it, over HTTPS, and does not follow redirects.
- The panel checks what other servers send. It limits the size of replies, shows texts only as text, and compares a firewall rule again before it copies it.
- If you set a password on several servers at the same time, each of these servers receives the password.
- Servers that [warn each other of attacks](../manage-several-servers/#warn-the-other-servers-of-attacks) can start a lockdown on this server, lock an account for new networks, make a network known, and block a public address. They cannot do anything else. You can turn this off for each server.

### Failover cluster

The servers of a [failover cluster](../set-up-failover/) connect only to servers that have a certificate from the CA of the cluster. All servers of a cluster have the same users, keys and settings. If someone takes over one of them, they have the secrets of all of them.

## Apps in the portal

The helper checks each access to an [app](../apps/). It checks whether the user has the app and whether your firewall rules allow this user to connect to it. It repeats the check every 30 seconds while the app is open. If the user signs out of the portal, all apps close immediately. The audit log records each opened app.

### Web apps

- Web apps have their own port, so their pages cannot read the pages of the portal, and the portal does not accept their forms.
- ocpanel does not send the cookies of the panel or the portal to an app.
- **Limit**: All apps under `/apps/` run in the browser as one website. If one of these apps has a security hole, an attacker could use it to attack the others. [Give an app its own name](../publish-web-apps-through-the-portal/#4-give-an-app-its-own-name) to prevent this.

### Terminals, desktops and file shares

- They run in the portal itself, and web apps cannot access them.
- Before the portal sends a password to a computer, the user has to accept the key or the certificate of the computer. If it changes later, the portal shows a warning.
- ocpanel uses passwords and key files only for the sign-in and does not store them.
- **RDP**: With Network Level Authentication, the browser encrypts the password for the Windows computer, and the VPN server cannot read it. Without it, for example with xrdp, the password is readable in the memory of the web process for a short time.
- **VNC**: The VPN server only passes the data on. If the VNC server does not encrypt the connection, the data between the VPN server and the computer is not encrypted.
- **SMB**: The portal signs each connection, refuses a sign-in as a guest, and needs an encrypted connection unless you turn this off.
- **SFTP**: A link that leads out of the folder of the share does not open.
- **Files in the browser**: Only pictures, PDF files, text, sound and video open in a tab, and scripts cannot run there. The browser downloads all other files.

### Sign-in to other apps

The portal can be the [sign-in server for other apps](../sign-in-to-apps-with-the-portal/).

- ocpanel stores the secrets of the apps, the codes and the tokens only as SHA-256 values.
- The portal sends a user back only to an address that you registered for the app. The address must match exactly.
- A code works once and for 60 seconds. A refresh token works once. All of them end with the portal session.

### Extra checks

Each app can have [extra checks](../add-extra-checks-to-an-app/), such as a passkey or a compliant device.

- **Passkey or code**: Only a passkey or a code that the user gave to the portal itself counts. A sign-in through a provider does not count, because the provider can sign a user in without asking for anything.
- **Limit**: If a user has neither a passkey nor an authenticator app, they can add the first one after a normal sign-in. Set up a second factor for these users before you use this check.

## The device check

The [device check](../require-a-compliant-device/) recognizes a device by its certificate. ocserv checks that the certificate comes from your CA and that the device has its key. The helper then asks Microsoft whether the device is compliant.

- The certificate does not sign the user in. The user still needs a password or another way to sign in.
- If Microsoft does not respond, ocpanel refuses users whose group requires a compliant device. It lets all other users in.

For an app in the portal, ocpanel finds the device through its VPN connection. The browser opens a page inside the VPN for a moment. The address of this page is signed, valid for 60 seconds, and works only for the portal session that asked for it.

- **Limit**: A user can bypass this check on purpose. If they copy the address of this page to a browser on another device within a minute, they can open the app there while their compliant device is connected. [What the check does not prevent](../add-extra-checks-to-an-app/#what-the-check-does-not-prevent) explains what to do if this is a risk for you.

## Behind a load balancer

With the PROXY protocol, the load balancer tells ocserv the address of each client. The firewall still sees only the address of the load balancer, so it cannot drop blocked clients. ocpanel therefore checks the address of each client again when the client connects, and refuses blocked clients.

The panel and the portal cannot read the PROXY protocol. Do not open them through such a load balancer. Otherwise, all requests seem to come from the same address, and bans, locks and network limits do not work correctly.
