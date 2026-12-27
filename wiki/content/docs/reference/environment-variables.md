---
title: Environment Variables
weight: 1
---

This page lists all variables that ocpanel and the Docker image read. You need a variable only if you want to change its default. You can also change most settings in the panel on the page **Settings**.

## Set a variable

{{< tabs >}}
{{< tab name="Docker" >}}
1. Write the variable under `environment:` in the compose file, for example `MAX_CLIENTS: "200"`.
2. Create the container again with `docker compose up -d`.
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Write the variable in `/etc/ocpanel/ocpanel.env`, one on each line, for example `PANEL_SESSION_IDLE_MINUTES='60'`.
2. Check the file with the command [`ocpanel check-config`](../commands/#ocpanel-check-config).
3. Restart ocpanel with `sudo systemctl restart ocpanel`, or on Alpine with `rc-service ocpanel restart`.
{{< /tab >}}
{{< /tabs >}}

- **Yes or no**: Write `true` or `false`.
- **Lists**: Separate the entries with commas, for example `192.168.1.0/24,fd00::/64`.
- **Wrong values**: The server does not start if a value is not valid. The log then shows the name of the variable.
- **Variable and panel**: If you set a variable and also change the same setting in the panel, the variable applies.

[Change A Setting](../change-a-setting/) explains more.

## The VPN server (Docker)

These variables exist only in Docker. On a Linux host, change these settings in the panel on the page **Settings**, or in `ocserv.conf`. The name in parentheses is the option in `ocserv.conf`.

### Ports and addresses

| Variable | Default | Use |
|---|---|---|
| `LISTEN_PORT` | `4443` | The TCP port of the VPN inside the container (`tcp-port`). If you change it, also publish the new port. |
| `UDP_PORT` | Same as `LISTEN_PORT` | The UDP port of the VPN inside the container (`udp-port`). Set it if clients should use a different UDP port, for example `443`, and publish the port under the same number: `"443:443/udp"`. The server tells each client this number. If the published number is different, clients use only TCP, which is slower. |
| `DTLS` | `true` | Set `false` if the VPN should use only TCP. The VPN is then slower. |
| `LISTEN_HOST` | Unset | Set it if the VPN should use only one address of the container, such as `10.0.0.5` (`listen-host`). Without it, the VPN uses all addresses. |
| `PROXY_PROTOCOL` | `false` | Set `true` if a load balancer or reverse proxy in front of the server sends the PROXY protocol (`listen-proxy-proto`). The server then sees the addresses of the clients. See [Run Behind A Reverse Proxy](../run-behind-a-reverse-proxy/). |
| `DYNAMIC_DNS` | `false` | Set `true` if the public address of the server changes. Clients then look up the name again each time they reconnect (`listen-host-is-dyndns`). See [Use A Dynamic DNS Name](../use-a-dynamic-dns-name/). |
| `BACKUP_SERVERS` | Unset | Set it if Cisco clients should try other servers when this one does not respond. Separate the servers with commas. You can add a name for the users in brackets, such as `vpn2.example.com[Second office]`. See [Give Clients Backup Servers](../give-clients-backup-servers/). |
| `SERVER_DRAIN_MS` | Unset | Set it if the server is behind a load balancer. When the server stops, it closes its ports and then waits this many milliseconds before it ends the sessions, for example `15000`. The load balancer has time to send new clients to another server. Without it, the server stops immediately. |

### Tunnel and DNS

| Variable | Default | Use |
|---|---|---|
| `TUNNEL_MODE` | `all` | With `all`, clients send all of their traffic through the VPN. Set `split-include` if they should use the VPN only for the networks in `TUNNEL_ROUTES`. See [Tunnel Only Some Networks](../tunnel-only-some-networks/). |
| `TUNNEL_ROUTES` | Unset | The networks that clients open through the VPN, such as `192.168.1.0/24,10.20.0.0/16`. You need it with `TUNNEL_MODE=split-include`. |
| `NO_ROUTES` | Unset | Networks that clients do not open through the VPN, such as `192.168.178.0/24` (`no-route`). |
| `VPN_NETWORK` | `192.168.255.0/24` | The network from which clients get their IPv4 addresses (`ipv4-network`). Change it if your network already uses this range. The server uses the first address. |
| `IPV6` | `auto` | With `auto`, clients get an IPv6 address if the container can use IPv6. With `true`, the container does not start without IPv6. With `false`, clients get no IPv6 address. |
| `VPN_IPV6_NETWORK` | `fd3e:7a0c:5b19::/48` | The network from which clients get their IPv6 addresses (`ipv6-network`). |
| `DNS_SERVERS` | `9.9.9.9,1.1.1.1` | The DNS servers that clients use while they are connected (`dns`). Enter your own DNS server if clients should find internal names. |
| `SPLIT_DNS_DOMAINS` | Unset | Set it if clients should use `DNS_SERVERS` only for some domains, such as `example.com` (`split-dns`). They then use their own DNS server for all other names. |
| `DEFAULT_DOMAIN` | Unset | A domain that clients add to short names (`default-domain`). With `example.com`, a user can open `files` in place of `files.example.com`. |
| `TUNNEL_ALL_DNS` | `true` | Sends all DNS queries through the VPN (`tunnel-all-dns`). With `false`, the network in which the client is can see and change its DNS queries. |
| `PROXY_PAC_URL` | Unset | The address of a proxy file that clients use, such as `http://proxy.example.com/proxy.pac` (`proxy-url`). See [Give Clients A Proxy Auto-config File](../hand-clients-a-proxy-auto-config-file/). |

### Encryption and appearance

| Variable | Default | Use |
|---|---|---|
| `CISCO_COMPAT` | `true` | Allows the clients of Cisco to connect (`cisco-client-compat`, `dtls-legacy`). Set `false` if your users have only OpenConnect 7.08 or later. The encryption of the UDP connection is then stronger. |
| `TLS_PRIORITIES` | [See below](#the-default-of-tls_priorities) | The versions of TLS and the ciphers that the server accepts (`tls-priorities`). |
| `FIPS_MODE` | `false` | Set `true` if you must use only algorithms that the standard FIPS 140 approves. See [Turn On FIPS Mode](../turn-on-fips-mode/). |
| `CAMOUFLAGE_ENABLED` | On for a new server | `true` hides the server, and `false` shows it. A server that you started with a version without camouflage stays visible until you set `true`. See [Hide The Server With Camouflage](../hide-the-server-with-camouflage/). |
| `CAMOUFLAGE_SECRET` | A random secret | Set it if you want to choose the secret yourself. Use letters, digits and `. _ ~ -`. This also turns camouflage on. |
| `CAMOUFLAGE_REALM` | Unset | Set a name, such as `Restricted`, if the hidden server should look like a website that asks for a password. Without it, the server shows the page `404 Not Found`. |
| `SECURITY_HEADERS` | `true` | Adds security headers to the replies of the VPN server, such as HSTS and a content security policy (`included-http-headers`). |
| `BANNER` | Unset | A text that clients show after the sign-in (`banner`). |
| `PRE_LOGIN_BANNER` | Unset | A text that clients show before the sign-in (`pre-login-banner`). |

### Limits and times

If a variable has no default, there is no limit until you set it.

| Variable | Default | Use |
|---|---|---|
| `MAX_CLIENTS` | `128` | How many clients can be connected at the same time. With `0`, only the limit of ocserv applies, which is about 8,000. |
| `MAX_SAME_CLIENTS` | `4` | How many sessions one user can have at the same time. With `0`, there is no limit. |
| `IDLE_TIMEOUT` | Unset | After how many seconds without traffic the server disconnects a client, for example `1800`. |
| `MOBILE_IDLE_TIMEOUT` | Unset | The same for phones and tablets. |
| `SESSION_TIMEOUT` | Unset | After how many seconds a user has to sign in again, for example `43200` for 12 hours. |
| `RX_DATA_PER_SEC` | Unset | How many bytes each client can send in a second, for example `1250000` for 10 Mbit/s. |
| `TX_DATA_PER_SEC` | Unset | How many bytes each client can receive in a second. |
| `AUTH_TIMEOUT` | `240` | How many seconds a sign-in can take. |
| `COOKIE_TIMEOUT` | `300` | How many seconds a client that lost its connection has to connect again without a new sign-in. |
| `SAVE_SESSIONS` | `true` | Keeps users signed in when the server restarts. Set `false` if everyone should sign in again. See [Keep Users Signed In Through A Restart](../keep-users-signed-in-through-a-restart/). |
| `PACKET_BURSTS` | `true` | Makes the VPN faster, because the server passes many packets to the kernel at the same time. Set `false` to test whether this causes a problem with a client. See [Make The VPN Faster](../make-the-vpn-faster/). |
| `KEEPALIVE` | `32400` | How many seconds pass between two keepalive packets. |
| `DPD` | `90` | How many seconds pass before the server and a silent client check whether the other one is still there. Set `10` if you have a [failover cluster](../set-up-failover/#how-long-your-users-are-without-the-vpn) with the ocserv of your distribution. The clients then notice within a few seconds that a server has failed. |
| `MOBILE_DPD` | `1800` | The same for phones and tablets. A longer time saves battery. |
| `SWITCH_TO_TCP_TIMEOUT` | `25` | After how many seconds without UDP packets a connection changes to TCP. |
| `MTU` | Unset | The largest packet size in the VPN. Without it, server and client find the size themselves. |
| `RATE_LIMIT_MS` | `100` | How many milliseconds pass between two new connections when the server is busy. |

### Bans

| Variable | Default | Use |
|---|---|---|
| `MAX_BAN_SCORE` | `80` | With how many points ocserv bans an address. With `0`, ocserv does not ban addresses. |
| `BAN_POINTS_WRONG_PASSWORD` | `10` | How many points an address gets for a wrong password. It also gets 1 point for each connection. |
| `BAN_TIME` | `300` | How many seconds a ban lasts. |
| `BAN_RESET_TIME` | `1200` | After how many seconds the points of an address are deleted. |

### Sign-in

| Variable | Default | Use |
|---|---|---|
| `AUTH_MODE` | `password` | How users sign in. Set `certificate` if they need only a certificate, `both` if they need a certificate and the password, or `either` if one of the two is enough. See [Sign In With Certificates](../sign-in-with-certificates/). |
| `PASSWD_FILE` | `/config/ocpasswd` | The file with the users and their passwords. |
| `OTP_FILE` | `/config/users.oath` | The file with the keys for one-time codes. If this file exists, each sign-in needs a code. See [Add Two-Factor Login](../add-two-factor-login/). |
| `SIGN_IN_GROUPS` | Unset | The groups that users can choose when they sign in. You can add a name for the users in brackets, such as `staff[Staff network],guests` (`select-group`). A name can have up to 100 bytes. If you leave out the brackets, the name of the group counts twice. See [Offer Groups At Sign-in](../offer-groups-at-sign-in/). |
| `GROUP_BY_URL` | `false` | Set `true` if clients should choose a group with the address, such as `https://vpn.example.com:4443/staff` (`select-group-by-url`). While `CISCO_COMPAT` is on, this is always on. |

### RADIUS

Set these variables if a RADIUS server should check the passwords of your users.

| Variable | Default | Use |
|---|---|---|
| `RADIUS_SERVER` | Unset | The name or address of the RADIUS server. You can add a port, such as `radius.example.com:1812`. Write an IPv6 address in brackets. |
| `RADIUS_SECRET` | Unset | The shared secret of the RADIUS server. You need it with `RADIUS_SERVER`. It must not contain spaces. |
| `RADIUS_SIGN_IN` | `true` with `RADIUS_SERVER` | The RADIUS server checks the passwords, and ocserv does not use its own password file and one-time codes. Set `false` if you want to use the RADIUS server only for accounting. |
| `RADIUS_ACCOUNTING` | `true` with `RADIUS_SERVER` | Sends the start, the end and the traffic of each session to port 1813 of the RADIUS server. |
| `RADIUS_NAS_IDENTIFIER` | Unset | The name with which this server identifies itself to the RADIUS server. |
| `RADIUS_TIMEOUT` | `10` | How many seconds the server waits for a reply. Set a higher number if users have to confirm the sign-in on their phone. |
| `RADIUS_RETRIES` | `3` | How often the server sends a request again if there is no reply. |

### Single sign-on for the VPN

Set these variables if users should sign in to the VPN in the browser at an identity provider. This works only with the images whose tag ends with `-oidc`.

| Variable | Default | Use |
|---|---|---|
| `OIDC_ISSUER` | Unset | The issuer address of the provider, such as `https://id.example.com/realms/vpn`. |
| `OIDC_CLIENT_ID` | Unset | The client ID that you got from the provider. You need it with `OIDC_ISSUER`. |
| `OIDC_CLIENT_SECRET` | Unset | The client secret, if the provider gave you one. |
| `OIDC_REDIRECT_URI` | The address of the VPN with `/sso/callback` | The address to which the provider sends the user back. Enter the same address at the provider. If camouflage has a secret from `CAMOUFLAGE_SECRET`, the default address contains it. |
| `OIDC_USER_CLAIM` | `preferred_username` | The field of the provider that contains the name of the user. |
| `OIDC_GROUPS_CLAIM` | Unset | The field of the provider that contains the groups of the user, such as `groups`. The settings of these groups then apply. With `GROUP_BY_URL=true`, a user chooses a group with the address of the server. |
| `OIDC_CA_FILE` | Unset | The path of a CA certificate, such as `/config/certs/oidc-ca.pem`. Set it if the certificate of the provider is not from a public CA. |
| `OIDC_UNREACHABLE` | `passwords` | What happens if the provider does not respond when the server starts. With `passwords`, users can sign in only with passwords until the next start. Set `wait` if the server should wait until the provider responds. With `stop`, the container stops, and Docker starts it again if you set a restart policy. |

### Certificates

If you do not provide a certificate, the container creates its own CA and a certificate for the server.

| Variable | Default | Use |
|---|---|---|
| `SRV_CN` | `vpn.example.com` | The name with which clients connect to the server. Set it to your own name. |
| `SRV_SAN` | Unset | More names or addresses for the certificate, such as `vpn2.example.com,192.0.2.5`. |
| `SERVER_CERT`, `SERVER_KEY` | `/config/certs/server-cert.pem`, `/config/certs/server-key.pem` | The paths of your own certificate and its key. The server loads a new certificate by itself when the file changes. See [Use Your Own Certificate](../use-your-own-certificate/). |
| `SRV_ORG` | Unset | The name of your organization in the certificate. Everyone who connects can read it. |
| `SRV_DAYS` | `397` | For how many days a certificate that the container creates is valid. The container renews it 30 days before the end and keeps its key. |
| `CA_CN` | The value of `SRV_CN` and `CA` | The name of the container's own CA, such as `vpn.example.com CA`. |

### Intrusion detection

The program Suricata checks the traffic of the VPN for known attacks. An owner can also change these settings in the panel under **Settings**, on the tab **Intrusion detection**. See [Detect Intrusions With Suricata](../detect-intrusions-with-suricata/).

| Variable | Default | Use |
|---|---|---|
| `IDS_ENABLED` | `true` | Set `false` to turn Suricata off, for example on a server with little memory. Suricata needs about 0.5 GB. |
| `IDS_ALERT_PRIORITY` | `1` | Which alerts are sent to the admins. `1` sends only the most serious ones, and `4` sends all. The page **Live events** always shows all alerts. |
| `IDS_SKIP_FAMILIES` | Unset | Groups of rules whose alerts are not sent, such as `ET INFO,ET HUNTING`. The name of a group is the first two words of its alerts. |
| `IDS_GROUP_MINUTES` | `10` | For how many minutes the panel counts repeated alerts and sends only one message. With `0`, it sends each alert. |
| `IDS_ACTIONS` | Unset | Set it if Suricata should not only report but also stop an attack. Write the name of a group of rules and an action, such as `ET MALWARE=block,ET EXPLOIT_KIT=lock`. With `block`, Suricata blocks the connection. With `disconnect`, it also ends the VPN session of the user. With `lock`, it also locks the user. |
| `IDS_UNCHECKED` | `pass` | What happens to packets that Suricata cannot check, for example while it starts or when there are too many. This matters only if you use `IDS_ACTIONS`. With `pass`, the packets go through. Set `drop` if no packet may pass without a check. The VPN is then slower under full load, and does not work while Suricata is not running. |
| `IDS_UNCHECKED_SERVER` | `pass` | The same for traffic between clients and the server itself, if you set `IDS_UNCHECKED=drop`. With `pass`, admins can open the panel through the VPN even while Suricata is not running. Set `drop` if this traffic may not pass without a check either. |

### Files and special cases

| Variable | Default | Use |
|---|---|---|
| `EXTRA_CONFIG` | `/config/ocserv-extra.conf` | The file with your own options for ocserv. See [Customize ocserv](../customize-ocserv/). |
| `OCSERV_CONF_...` | Unset | Sets any option of ocserv. For example, `OCSERV_CONF_COMPRESSION=true` sets `compression = true`. An empty value removes the option. See [Customize ocserv](../customize-ocserv/). |
| `POWER_USER` | `false` | Set `true` if you want to write the whole configuration of ocserv yourself. ocserv then uses `/config/ocserv.conf`, and most variables of this section have no effect. |
| `PUID`, `PGID` | Unset | Set them to the numbers of a user and a group on the host if this user should be able to change the files in `/config`. |
| `CONFIG_DIR` | `/config` | The folder in the container with all data of the server. |
| `LOG_LEVEL` | `2` | How much ocserv writes to the log: `1` little, `2` normal, `3` details for finding errors, `4` also the requests of clients, `8` also secret data, `9` also TLS details. |

### The default of TLS_PRIORITIES

```text
NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2:-RSA:-DHE-RSA:-AES-128-CBC:-AES-256-CBC:-CAMELLIA-128-CBC:-CAMELLIA-256-CBC:-3DES-CBC:-ARCFOUR-128:-SHA1:-SIGN-RSA-SHA1:-SIGN-ECDSA-SHA1:-SIGN-DSA-SHA1:-GROUP-ALL:+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP384R1-MLKEM1024:+GROUP-SECP384R1:+GROUP-SECP521R1:+GROUP-SECP256R1:+GROUP-X25519:+GROUP-X448:+GROUP-FFDHE2048:+GROUP-FFDHE3072:+GROUP-FFDHE4096:+GROUP-FFDHE6144:+GROUP-FFDHE8192
```

This allows only TLS 1.3 and TLS 1.2 with modern ciphers. The server prefers a key exchange that [protects against quantum computers](../move-to-post-quantum-keys/). Clients that do not support it use P-384 if they can.

If the processor has no instructions for AES, the container adds the following text. The server then prefers the cipher ChaCha20-Poly1305, which is faster on such a processor. If you set `TLS_PRIORITIES` yourself, the container adds nothing.

```text
:-CIPHER-ALL:+CHACHA20-POLY1305:+AES-256-GCM:+AES-256-CCM:+AES-128-GCM:+AES-128-CCM
```

## Firewall

| Variable | Default | Use |
|---|---|---|
| `COUNTRY_RULE` | Unset | Set `block` to drop connections from the countries in `COUNTRIES`. Set `allow` to accept connections only from these countries. Set `off` to turn the rule off. Without the variable, the rule in the panel applies. See [Block Or Allow Countries](../block-countries/). |
| `COUNTRIES` | Unset | The two-letter codes of the countries, such as `CN, RU`. Without the variable, the list in the panel applies. |
| `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | Unset | The account ID and the license key of a free MaxMind account. Set both if you want to use the MaxMind database for countries and places. Without them, ocpanel uses the database of DB-IP. |
| `CROWDSEC_LAPI_URL` | Unset | The address of your CrowdSec server, such as `http://crowdsec:8080`. See [Block Attackers With CrowdSec](../block-attackers-with-crowdsec/). |
| `CROWDSEC_BOUNCER_KEY` | Unset | The key that `cscli bouncers add` showed. You need it with `CROWDSEC_LAPI_URL`. |
| `CROWDSEC_MACHINE_ID`, `CROWDSEC_MACHINE_PASSWORD` | Unset | The name and the password of a machine account in CrowdSec. Set both if ocpanel should report its blocks to CrowdSec. |
| `CROWDSEC_CA_FILE` | Unset | The path of a CA certificate, if CrowdSec uses HTTPS with a certificate from your own CA. |
| `CROWDSEC_POLL_SECONDS` | `10` | How many seconds pass between two fetches of the bans. |
| `DOMAIN_LOOKUP_MINUTES` | `1` | How often ocpanel looks up the domain names in your firewall rules, in minutes from 1 to 30. Set a higher number, such as `10`, if your DNS server should get fewer queries. A new address of a domain then takes longer to apply. See [Use a domain name in a rule](../control-what-vpn-clients-reach/#use-a-domain-name-in-a-rule). |
| `DOMAIN_MAX_ADDRESSES` | `250000` | How many addresses ocpanel saves for all domain names in your rules together, from 1000 to 1000000. Set a higher number if the page **Firewall** shows that this limit was exceeded. ocpanel then deletes the oldest addresses until half of the limit is left. |

These variables exist only in Docker:

| Variable | Default | Use |
|---|---|---|
| `NAT` | `true` | Replaces the addresses of VPN clients with the address of the container. Set `false` only if your router sends the network of the VPN to the container. On a Linux host, use the setting **Translate client addresses (NAT)** on the page **Settings** instead. |
| `CLIENT_TO_CLIENT` | Unset | Set `true` if VPN clients should be able to connect to each other, or `false` if they must not. Without the variable, you set this with a firewall rule in the panel. On a new server, VPN clients cannot connect to each other. |
| `RESTRICT_TO_ROUTES` | `auto` | Prevents clients from using the VPN for networks that are not in their routes. With `auto`, this is on if you use `TUNNEL_MODE=split-include`. |
| `FIREWALL_BACKEND` | `auto` | With `auto`, the container uses nftables, or legacy iptables if the host has no nftables. Set `nftables` or `iptables` to force one of them. |

These variables exist only on a Linux host:

| Variable | Default | Use |
|---|---|---|
| `PANEL_FIREWALL` | Set by `ocpanel setup` | The program that loads the firewall rules of ocpanel. `ocpanel setup` chooses `nftables` if the Linux kernel supports it, and otherwise `iptables`. With `iptables`, the program `ipset` must be installed too. |
| `PANEL_SOURCE_CHECK` | Set by `ocpanel setup` | `true` if the kernel can check from which VPN connection a packet comes. With `false`, firewall rules between sites do not allow any connection. |
| `PANEL_CLIENT_TO_CLIENT`, `PANEL_CLIENT_TO_CLIENT_SET` | `false` | Set `PANEL_CLIENT_TO_CLIENT_SET=true` if you want to set with a variable whether VPN clients can connect to each other. `PANEL_CLIENT_TO_CLIENT=true` then allows it. Without these variables, you set this with a firewall rule in the panel. |

## Admin panel

### Access to the panel

| Variable | Default | Use |
|---|---|---|
| `PANEL_ENABLED` | `false` | Only in Docker: set `true` to turn the panel on. On a Linux host, the panel is always on. |
| `PANEL_HOSTNAME` | `SRV_CN` in Docker, the name from `ocpanel setup` on a Linux host | The name or address with which you open the panel. The panel refuses requests with any other name. |
| `PANEL_PORT` | `8443` | The port of the panel. |
| `PANEL_ALLOWED_NETWORKS` | Unset | The networks from which the panel can be opened, such as `192.168.1.0/24,203.0.113.10`. Without it, only the server itself, the Docker host and connected VPN clients can open the panel. |
| `PANEL_LAN_NETWORKS` | Unset | The networks in which admins can sign in with only a password, such as `192.168.1.0/24`. In all other networks, admins also need a passkey or a code. |
| `PANEL_ALLOW_VPN` | `true` | Set `false` if connected VPN clients must not open the panel. |
| `PANEL_REQUIRE_CLIENT_CERT` | `false` | Set `true` if a browser needs a certificate to open the panel. In Docker, the certificate must come from the CA of the image. On a Linux host, it must come from the CA in the line `ca-cert` of `ocserv.conf`. |
| `PANEL_PUBLIC_URL` | Unset | Set it if admins open the panel through a reverse proxy. Enter the address that they type, such as `https://panel.example.com`. The panel uses this address in invitations and alerts. Passkeys of admins then work only with this address. |
| `PANEL_CERT`, `PANEL_KEY` | Unset | The paths of a separate certificate for the panel and its key. Always set both. Without them, the panel uses a certificate from the CA of the image in Docker, and the certificate of ocserv on a Linux host. |
| `VPN_ADDRESS` | `SRV_CN` or the name from `ocpanel setup`, with `LISTEN_PORT` | The address with which clients connect to the VPN. Set it if this address or port is different from the server's own, for example behind a router: `vpn.example.com:443`. The onboarding kits and the portal show this address to users. If you leave out the port, it is 443. |

### Admins and sessions

| Variable | Default | Use |
|---|---|---|
| `PANEL_ADMIN_USER` | `admin` | The name of the first admin. It applies only at the first start. |
| `PANEL_ADMIN_PASSWORD_FILE` | Unset | The path of a file with the password of the first admin. Without it, ocpanel creates a password and writes it to the log. |
| `PANEL_MIN_PASSWORD_LENGTH` | `12` | How many characters a new password must have, from 8 to 128. This applies to admins and to VPN users. |
| `PANEL_LOGIN_MAX_FAILURES` | `5` | After how many wrong passwords one after the other ocpanel locks the account or the address, from 1 to 100. |
| `PANEL_LOCKOUT_MINUTES` | `15` | How many minutes this lock lasts, from 1 to 1440. |
| `PANEL_SESSION_IDLE_MINUTES` | `30` | After how many minutes without activity the panel and the portal sign a person out, from 1 to 1440. |
| `PANEL_SESSION_MAX_HOURS` | `12` | After how many hours a person has to sign in again in any case, from 1 to 168. |
| `PANEL_REAUTH_MINUTES` | `10` | For important changes, such as removing a passkey or creating an API token, the last sign-in must not be older than this many minutes (1 to 1440). |
| `PANEL_SECOND_FACTOR_MINUTES` | `5` | How many minutes a person has to enter the code or use the passkey after the password, from 1 to 60. |
| `PANEL_ARGON2_MEMORY_KIB` | `19456` | How much memory the check of an admin password needs, from 19456 to 4194304 KiB. A higher number makes it harder to guess passwords from a stolen file, but sign-ins take longer. |
| `PANEL_ARGON2_PASSES` | `2` | How many passes this check makes, from 2 to 64. |
| `PANEL_VPN_PASSWORD_ROUNDS` | `200000` | How many rounds the hash of a VPN password has, from 1000 to 9999999. A higher number makes it harder to guess passwords from a stolen file, but each sign-in takes longer. With the default, a check takes about 0.7 seconds on an AMD Ryzen 7 5700G. The number applies to passwords that are set after the change. |

### Display and log

| Variable | Default | Use |
|---|---|---|
| `PANEL_HISTORY_HOURS` | `24` | For how many hours the panel saves the charts of the dashboard and the live events, from 1 to 168. It saves at most 200,000 events. |
| `PANEL_SAMPLE_SECONDS` | `10` | How often the dashboard gets new numbers from the VPN server, in seconds from 1 to 3600. |
| `LOG_COLOR` | `always` in Docker, `auto` on a Linux host | Whether the lines in the log have colors: `always`, `never`, or `auto` for only in a terminal. With `16`, `256` or `truecolor`, you set the number of colors. |
| `TZ` | UTC in Docker, the time zone of the host on a Linux host | The time zone of the server, such as `America/New_York`. It applies to the log, the opening hours of apps, last days and data allowances. |

### Certificates of VPN users

| Variable | Default | Use |
|---|---|---|
| `CERT_KEY_TYPE` | `p384` | The kind of key for new certificates: `p384`, `p521`, `rsa3072` or `rsa4096`. `mldsa44`, `mldsa65` and `mldsa87` protect against quantum computers, but not all clients support them. `p256` works but is no longer recommended. Existing keys do not change. See [Move To Post-Quantum Keys](../move-to-post-quantum-keys/). |
| `PANEL_CLIENT_CERT_DAYS` | `365` | For how many days a certificate of a VPN user is valid, from 1 to 3650. |
| `CLIENT_CA_CERT`, `CLIENT_CA_KEY` | Unset | The paths of your own CA certificate and its key, if your own CA should sign the certificates of VPN users. Always set both. Without them, ocpanel creates a CA. |
| `CA_ORG` | Unset | The name of your organization in the CA that ocpanel or the container creates. |
| `CA_DAYS` | `3650` | For how many days this CA is valid. |

### Automatic blocks

| Variable | Default | Use |
|---|---|---|
| `PANEL_BLOCK_AFTER_BANS` | `3` | After how many bans of ocserv the panel blocks an address, from 0 to 100. With `0`, the panel does not block addresses by itself. |
| `PANEL_BLOCK_WINDOW_HOURS` | `24` | Within how many hours these bans must happen, from 1 to 720. |
| `PANEL_BLOCK_HOURS` | `24` | How many hours the first block lasts, from 1 to 8760. |

### Attack protection

ocpanel counts failed sign-ins and can lock the server down. See [Stop Password Attacks](../stop-password-attacks/). An owner can also change these settings in the panel under **Settings**, on the tab **Attack protection**. In this table, a new network is a network that the account has not used before.

| Variable | Default | Use |
|---|---|---|
| `ATTACK_ACTION` | `lockdown` | What happens when too many sign-ins fail. With `lockdown`, passwords work only from known networks and browsers for a while. Set `alert` if the admins should only get a message. Set `off` to turn the protection off. ocpanel then also deletes the recorded networks. |
| `ATTACK_FAILED_SIGN_INS` | `50` | How many sign-ins from new networks must fail within 10 minutes to count as an attack, from 5 to 100000. Set a higher number, such as `200`, if you have many users. |
| `ATTACK_LOCKDOWN_MINUTES` | `15` | How many minutes the first lockdown lasts, up to 1440. With `0`, a lockdown lasts until an admin ends it. |
| `ATTACK_RECORDING_DAYS` | `7` | For how many days a new server only records networks before it can start a lockdown, from 3 to 90. Set a higher number, such as `30`, if many users connect only from time to time. |
| `ATTACK_KNOWN_NETWORKS` | `providers` | Which networks count as known. With `providers`, these are the networks that the account used and all networks of the same internet providers. Set `networks` if only the used networks should count. |
| `ATTACK_KNOWN_DAYS` | `180` | For how many days after its last use a network, a provider or a browser counts as known, from 30 to 730. Set a higher number, such as `365`, if some users are away for months. |
| `ATTACK_ACCOUNT_FAILED_SIGN_INS` | `10` | After how many failed sign-ins from new networks an account is locked for new networks, up to 1000. With `0`, these sign-ins count for the normal lock from `PANEL_LOGIN_MAX_FAILURES`. An attacker can then lock out a user. |
| `ATTACK_GUESSED_PASSWORD` | `lock` | What happens when someone enters the correct password for a locked account from a new network. With `lock`, the account stays locked for new networks until its password changes or an admin lifts the lock. Set `alert` if the lock should end at its normal time. The admins get a message in both cases. |
| `ATTACK_LOCKS_DOUBLE` | `true` | Each repeated lock, lockdown and automatic block lasts twice as long as the one before. After 7 days without a lock, the first length applies again. Set `false` if all should have the same length. |
| `ATTACK_LONGEST_LOCK_HOURS` | `24` | How many hours a repeated lock of an account or an address lasts at most, from 1 to 720. |
| `ATTACK_LONGEST_BLOCK_DAYS` | `30` | How many days a repeated block in the firewall lasts at most, from 1 to 365. |
| `ATTACK_SIGNALS` | `true` | Uses the information about attacks from the servers on the page **Servers**. Set `false` to ignore it. See [Warn the other servers of attacks](../manage-several-servers/#warn-the-other-servers-of-attacks). |

These numbers are fixed:

| What | Number |
|---|---|
| Time in which ocpanel adds up failed sign-ins | 10 minutes |
| Longest lockdown | 24 hours. If the attack continues, the lockdown continues too. |
| Known networks and browsers | At most 200 networks and 50 browsers for each account. If there are more, ocpanel deletes those that were not used for the longest time. |
| Time between two failed sign-ins of an account | If it is longer than 24 hours, ocpanel starts to count again. |
| Failed sign-ins that start another lockdown within an hour, or extend one | A fifth of `ATTACK_FAILED_SIGN_INS`, but at least 5. |
| Time without an automatic lockdown after an admin ended one | 1 hour |
| Names that do not belong to an account | ocpanel counts failed sign-ins for at most 100,000 such names. |
| Information that one server sends to the others | At most 500 KB of known networks, 200 KB of blocked addresses and 200 KB of failed sign-ins. This is enough for the networks of about 2,000 users. |
| Information that a server saves from the others | From at most 200 servers, and at most 32 MB. |

### Location checks

| Variable | Default | Use |
|---|---|---|
| `LOCATION_CHECKS` | Unset | `true` turns the location checks on, and `false` turns them off. Without the variable, the setting in the panel applies, which is on for a new server. See [Check Where Sign-ins Come From](../check-where-sign-ins-come-from/). |
| `LOCATION_REFRESH_HOURS` | `6` | How often the panel looks for newer location data, in hours from 1 to 168. |

### Email

An owner can also enter the mail server in the panel. See [Get Alerts](../get-alerts/#4-enter-the-mail-server).

| Variable | Default | Use |
|---|---|---|
| `PANEL_SMTP_HOST` | Unset | The name of your mail server, such as `smtp.example.com`. |
| `PANEL_SMTP_FROM` | Unset | The address from which the messages come, such as `alerts@example.com`. You need it with `PANEL_SMTP_HOST`. |
| `PANEL_SMTP_SECURITY` | `starttls` | The encryption: `starttls`, `tls`, or `plain` for a mail server in your own network without a password. |
| `PANEL_SMTP_PORT` | 587, 465 or 25 | The port of the mail server. Set it only if your server does not use the usual port of its encryption. |
| `PANEL_SMTP_USER`, `PANEL_SMTP_PASSWORD` | Unset | The user name and the password for the mail server. Always set both. |

### Onboarding

An owner can also change these settings in the panel under **Settings**, on the tab **Onboarding**.

| Variable | Default | Use |
|---|---|---|
| `ONBOARDING_LINK_HOURS` | `72` | For how many hours a setup link in an email works, from 1 to 168. See [Onboard Users By Email](../onboard-users-by-email/). |
| `ONBOARDING_EMAIL_KIT` | `false` | Set `true` if admins should be able to send the onboarding kit by email while the user portal is off. Email is often not encrypted, so others could read a password in it. |
| `GOOGLE_PULL_MINUTES` | `15` | How often the panel reads the groups from Google Workspace, in minutes. See [Provision Users From A Directory](../provision-users-from-a-directory/). |

### Metrics

An owner can also change these settings in the panel under **Settings**, on the tab **Metrics**. See [Read The Metrics With Prometheus](../read-the-metrics-with-prometheus/).

| Variable | Default | Use |
|---|---|---|
| `METRICS_PORT` | Unset | A separate port for the metrics without encryption and without a token, such as `8447`. |
| `METRICS_NETWORKS` | Unset | The networks that are allowed to connect to this port, such as `10.0.20.0/24`. You need it with `METRICS_PORT`. A network that contains all addresses is not allowed. |
| `METRICS_PER_USER` | `false` | Set `true` if the metrics should also contain the sessions and the traffic of each user with the user's name. |

### Dynamic DNS

An owner can also change these settings in the panel under **Settings**, on the tab **Dynamic DNS**. See [Use A Dynamic DNS Name](../use-a-dynamic-dns-name/).

| Variable | Default | Use |
|---|---|---|
| `DDNS_PROVIDER` | Unset | The DNS provider, `cloudflare` or `duckdns`. |
| `DDNS_NAME` | Unset | The name that should always point to this server, such as `vpn.example.com`. |
| `DDNS_TOKEN` | Unset | For DuckDNS, the token of your account. For Cloudflare, an API token with the permission DNS Write. The token also needs Zone Read, unless you set `DDNS_ZONE_ID`. |
| `DDNS_TOKEN_FILE` | Unset | The path of a file with the token, such as a Docker secret. Set either this variable or `DDNS_TOKEN`. |
| `DDNS_ZONE_ID` | Unset | Only for Cloudflare: the ID of the zone. Without it, ocpanel looks up the zone itself. |

### Device check

An owner can also change these settings in the panel under **Settings**, on the tab **Device check**. See [Require A Compliant Device](../require-a-compliant-device/).

| Variable | Default | Use |
|---|---|---|
| `DEVICE_CHECK_TENANT` | Unset | Your tenant in Microsoft Entra ID: its ID, or one of its domains such as `example.com`. |
| `DEVICE_CHECK_CLIENT_ID` | Unset | The application (client) ID of your app registration. |
| `DEVICE_CHECK_CLIENT_SECRET` | Unset | The value of its client secret. Do not enter the ID of the secret. |
| `DEVICE_CHECK_CLOUD` | `worldwide` | Set it only if your tenant is in a special Microsoft cloud: `us-gov-high` for US Government GCC High, `us-gov-dod` for US Government DoD, or `china` for the cloud of 21Vianet. |
| `DEVICE_CHECK_MINUTES` | `5` | How often ocpanel checks each connected device, in minutes from 1 to 1440. |

### Cloudflare Access

See [Put The Panel Behind Cloudflare Access](../put-the-panel-behind-cloudflare-access/).

| Variable | Default | Use |
|---|---|---|
| `PANEL_ACCESS_TEAM_DOMAIN` | Unset | The domain of your Cloudflare team, such as `yourteam.cloudflareaccess.com`. |
| `PANEL_ACCESS_AUD` | Unset | The AUD tag of the Access application for the panel. |
| `PANEL_PORTAL_ACCESS_AUD` | Unset | The AUD tag of the Access application for the user portal. |
| `PANEL_ACCESS_CONNECTORS` | Unset | The addresses of your Cloudflare Tunnel connectors, such as `192.168.1.20`. Requests from these addresses always need a valid token of Access. |
| `PANEL_ACCESS_PROXIED` | `false` | Set `true` if the names of the panel and the portal use the proxy of Cloudflare. The firewall then also accepts connections from the networks of Cloudflare. |

While Cloudflare Access is on for the panel or the portal, `PANEL_ALLOWED_NETWORKS` or `PANEL_PORTAL_NETWORKS` has no effect there.

## User portal

See [Turn On The User Portal](../turn-on-the-user-portal/).

| Variable | Default | Use |
|---|---|---|
| `PANEL_PORTAL_ENABLED` | `false` | Set `true` to turn the user portal on. |
| `PANEL_PORTAL_PORT` | `8444` | The port of the portal. |
| `PANEL_PORTAL_NETWORKS` | Unset | The networks from which the portal and its web apps can be opened, such as `192.168.1.0/24`. Without it, everyone can open the sign-in page. |
| `PANEL_PORTAL_PUBLIC_URL` | Unset | Set it if users open the portal through a reverse proxy. Enter the address that they type, such as `https://portal.example.com`. Passkeys of users then work only with this address. It must be different from `PANEL_PUBLIC_URL`. |
| `PANEL_PORTAL_CERT`, `PANEL_PORTAL_KEY` | Unset | The paths of a separate certificate for the portal and its key. Always set both. Without them, the portal uses the certificate of the panel. |
| `PORTAL_CONNECTIONS_KEEP_ALIVE` | `false` | Set `true` if an open terminal, desktop or file page should prevent the portal from signing the user out. With `false`, only typing, using the mouse and file transfers count as activity. |
| `PORTAL_UPLOAD_MAX_MB` | `1024` | How large a file can be that a user uploads to a [file share](../open-file-shares-through-the-portal/), in megabytes. For 4 GB, enter `4096`. With `0`, there is no limit. |
| `OIDC_KEY_ROTATION_DAYS` | `90` | After how many days the portal creates a new key for the [sign-in to other apps](../sign-in-to-apps-with-the-portal/), from 7 to 365. |

### Web apps

See [Publish Web Apps Through The Portal](../publish-web-apps-through-the-portal/).

| Variable | Default | Use |
|---|---|---|
| `PANEL_APPS_PORT` | `8448` | The port for web apps. In Docker, publish it with the same number outside the container. |
| `PANEL_PORTAL_APPS_PUBLIC_URL` | Unset | Set it if users open web apps through a reverse proxy. Enter the address for the web apps, such as `https://apps.example.com`. It must be different from the addresses of the panel and the portal, because otherwise a web app could read their pages. |
| `PORTAL_APPS_DOMAIN` | Unset | Set a domain, such as `apps.example.com`, if each web app should have its own name. The app `wiki` then opens at `wiki.apps.example.com`. |
| `PANEL_PORTAL_APPS_CERT`, `PANEL_PORTAL_APPS_KEY` | Unset | The paths of a certificate for the names of web apps and its key. Always set both. Without them, the CA of the image signs a certificate for each name in Docker. On a Linux host, the web apps use the certificate of the portal. |
| `PORTAL_APPS_VIEW` | `icons` | The view that users see first on the tab **Apps**: `icons`, `list`, `details` or `panels`. |
| `PORTAL_APPS_ICONS`, `PORTAL_APPS_LIST`, `PORTAL_APPS_DETAILS`, `PORTAL_APPS_PANELS` | `true` | Set one of them to `false` if users should not be able to select this view. |

## Data allowances

An owner can also change these settings in the panel under **Settings**, on the tab **Quotas**. See [Set Data Allowances And Last Days](../set-data-allowances-and-last-days/).

| Variable | Default | Use |
|---|---|---|
| `QUOTA_PERIODS` | `calendar` | With `calendar`, a daily allowance starts again at midnight and a monthly allowance on the first day of the month. Set `rolling` to count the last 24 hours or the last 30 days. |
| `QUOTA_COUNTS` | `both` | Which traffic counts: `both`, only `download`, or only `upload` of the user. |
| `QUOTA_WARN_PERCENT` | `80` | At how many percent of an allowance the admins get a message, from 50 to 99. |

## Backups

An owner can also change these settings in the panel under **Settings**, on the tab **Backups**. See [Back Up And Restore The Server](../back-up-and-restore-the-server/).

| Variable | Default | Use |
|---|---|---|
| `BACKUP_MAX_MB` | `256` | How large a backup can be, in megabytes. The limit applies when you make a backup and when you restore one. |
| `BACKUP_UNPACKED_MAX_MB` | `1024` | How large the files in a backup can be together, in megabytes. The limit prevents a damaged or harmful backup from filling the disk. |
| `BACKUP_PASSPHRASE_MIN_LENGTH` | `16` | How many characters the passphrase of a backup must have, from 8 to 128. |
| `BACKUP_WORK_FACTOR` | `18` | How much work it is to guess the passphrase, from 15 to 22. Each step doubles the work and the memory that a backup or a restore needs: 256 MB with 18, and 4 GB with 22. |

## Failover

See [Set Up Failover With A Second Server](../set-up-failover/). On a Linux host, the witness reads its variables from `/etc/ocpanel/witness.env`.

| Variable | Default | Use |
|---|---|---|
| `FAILOVER_ENABLED` | `false` | Set `true` on each server of the cluster. |
| `FAILOVER_NAME` | The host name of the container. You have to set it on a Linux host. | The name of this server in the cluster, such as `vpn1`. Use lowercase letters, digits, dots and hyphens. Each server needs a different name. |
| `FAILOVER_ADDRESS` | Unset | The name or address with which the other servers connect to this one. Set it on the first server of the cluster. |
| `FAILOVER_PRIMARY` | Unset | The address and the port of the first server, such as `vpn1.example.com:8445`. Set it on a server that joins the cluster. |
| `FAILOVER_JOIN_TOKEN` | Unset | The join token from the page **Failover** of the first server. It works only once. When the server has joined, you can remove the variable. |
| `FAILOVER_ROLE` | `server` | Only in Docker: set `witness` for the container that is the witness. |
| `FAILOVER_PORT` | `8445` | The port on which the servers of the cluster connect to each other. |
| `FAILOVER_STATUS_PORT` | `8446` | A port that only programs on the server itself can use. keepalived reads there whether this server is the primary. The reply is `primary`, `paused`, `replica` or `none`. |
| `FAILOVER_PROMOTE_SECONDS` | `30` | After how many seconds without a sign of the primary the replica takes over, from 10 to 3600. Use the same number on all servers and on the witness. |
| `FAILOVER_FAILBACK_MINUTES` | `5` | How many minutes the old primary must work again before it takes over its role again, from 0 to 1440. |
| `FAILOVER_TOKEN_MINUTES` | `60` | For how many minutes a join token works, from 5 to 1440. |
| `FAILOVER_KEY_TYPE` | `mldsa87` | The kind of key for the certificates of the cluster: `mldsa87`, `mldsa65`, `mldsa44`, `p384`, `p521`, `rsa3072` or `rsa4096`. |
| `FAILOVER_MAX_CONNECTIONS` | `32` | How many connections the failover port accepts at the same time, from 4 to 1024. Addresses that do not belong to the cluster can use at most half of them, and each of these addresses at most 4. |

## Set by `ocpanel setup` (Linux host)

`ocpanel setup` writes these variables to `/etc/ocpanel/ocpanel.env`. You normally do not have to change them.

| Variable | Value | Meaning |
|---|---|---|
| `PANEL_HOST` | `true` | Shows ocpanel that it runs on a Linux host and not in the Docker image. |
| `OCSERV_CONFIG` | `/etc/ocserv/ocserv.conf` | The configuration file of ocserv. |
| `PASSWD_FILE`, `OTP_FILE` | From `ocserv.conf` | The files with the passwords and the one-time codes of the VPN users. |
| `LISTEN_PORT` | From `ocserv.conf` | The TCP port of the VPN. |
| `PANEL_OCSERV_SERVICE` | `ocserv` | The name of the ocserv service. ocpanel restarts this service and reads its log. |
| `PANEL_OCSERV_LOG` | Not set | Set it to the path of a file if ocserv writes its log to a file of its own. |
| `CONFIG_DIR` | `/var/lib/ocpanel` | The folder with all data of ocpanel. See [Files](../files/). |
| `RUNTIME_DIR`, `PANEL_RUNTIME_DIR`, `PANEL_EVENTS_DIR` | Folders in `/run/ocpanel` | Files that ocpanel needs only while it runs. |
| `OCPANEL_BIN`, `OCPANEL_SESSION_HOOK` | The installed paths | The program ocpanel and its script for connections. |
| `OCPANEL_CONNECT_SCRIPT`, `OCPANEL_DISCONNECT_SCRIPT` | Your own scripts, if there are any | See [Run A Script When A Client Connects](../run-a-script-when-a-client-connects/). |
