---
title: Run Several Servers Behind A Load Balancer
weight: 2
---

A load balancer is a program in front of several VPN servers. It receives every new connection and passes it to one of the servers. Together, the servers can serve more users than one server alone.

When a server stops, the load balancer sends its users to another server. The users have to sign in again there, because the servers do not copy each other's sessions. If you want a second server that takes over without a new sign-in, set up a [failover cluster](../set-up-failover/).

The example on this page has two VPN servers, `vpn1` and `vpn2`, and HAProxy as the load balancer.

## 1. Use the same certificate on all servers

VPN clients recognize a server by its private key, and warn when the key changes. The load balancer can send a client to a different server each time, so all servers need the same private key.

{{< tabs >}}
{{< tab name="Docker" >}}
1. Start the first server once. It creates its private key and its certificate in the folder `certs` in its data folder.
2. Copy the folder `certs` into the data folder of every other server. Do this before you start the other server for the first time.

Later, each server renews its certificate by itself and uses the same private key again.
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Open `/etc/ocserv/ocserv.conf` on the first server. The lines `server-cert` and `server-key` show where the certificate and the private key are.
2. Copy both files to the same place on every other server. Make sure that only root can read the private key.

When you renew the certificate later, use the same private key again. With certbot, add the option `--reuse-key`. Then copy the new certificate to every server, and run `sudo occtl reload` on each of them.
{{< /tab >}}
{{< /tabs >}}

## 2. Use the same users on all servers

The VPN users are in a file named `ocpasswd`. Put this file into a folder that all servers can open, for example on a network share. If your users have [two-factor login](../add-two-factor-login/), put the file `users.oath` into the same folder.

{{< tabs >}}
{{< tab name="Docker" >}}
Create an empty file `ocpasswd` in the shared folder before you start the servers. In the example in step 3, the shared folder is `./users`, and `PASSWD_FILE` is the path of the file in the container. If your users have two-factor login, also set `OTP_FILE: /users/users.oath`.
{{< /tab >}}
{{< tab name="Linux host" >}}
Do these steps on every server. In the example, the shared folder is `/srv/vpn`:

1. Enter the path of the file in the line `auth` in `/etc/ocserv/ocserv.conf`:

   ```text
   auth = "plain[passwd=/srv/vpn/ocpasswd]"
   ```

   If your users have two-factor login, the line is `auth = "plain[passwd=/srv/vpn/ocpasswd,otp=/srv/vpn/users.oath]"`.
2. If ocpanel is already set up, also change `PASSWD_FILE` and `OTP_FILE` in `/etc/ocpanel/ocpanel.env`.
3. Restart both programs with `sudo systemctl restart ocserv ocpanel`.
{{< /tab >}}
{{< /tabs >}}

The servers read this file every time a user signs in. When you add a user on one server, this user can therefore sign in on all servers.

Always add and change users in the panel of the same server. If two servers write the file at the same moment, one of the changes can be lost.

## 3. Start the servers

Each server needs its own VPN network, its own name and its own panel. When every server has its own VPN network, a VPN address in a log always belongs to one client on one server.

{{< tabs >}}
{{< tab name="Docker" >}}
Save this file as `docker-compose.yml` for the first server, and start it with `docker compose up -d`:

```yaml
services:
  vpn1:
    image: markusmcnugen/openconnect:latest
    container_name: vpn1
    hostname: vpn1
    restart: unless-stopped
    stop_grace_period: 30s
    ports:
      - "4443:4443/tcp"
      - "8443:8443/tcp"
    volumes:
      - ./config:/config
      - ./users:/users
    environment:
      SRV_CN: vpn.example.com
      VPN_ADDRESS: vpn.example.com
      VPN_NETWORK: 192.168.101.0/24
      PASSWD_FILE: /users/ocpasswd
      PROXY_PROTOCOL: "true"
      SERVER_DRAIN_MS: "15000"
      DTLS: "false"
      PANEL_ENABLED: "true"
      PANEL_HOSTNAME: vpn1.example.com
      PANEL_ALLOWED_NETWORKS: 192.168.1.0/24
      PANEL_LAN_NETWORKS: 192.168.1.0/24
    devices:
      - /dev/net/tun:/dev/net/tun
    cap_drop: [ALL]
    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, KILL, NET_ADMIN, NET_BIND_SERVICE, NET_RAW, SETGID, SETUID]
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs: [/run, /tmp]
    sysctls:
      net.ipv4.ip_forward: "1"
      net.ipv6.conf.all.forwarding: "1"
      net.ipv6.conf.all.disable_ipv6: "0"
      net.ipv6.conf.default.disable_ipv6: "0"
```

For the second server, copy the file and change the copy. Replace `vpn1` with `vpn2` everywhere, and enter another network in `VPN_NETWORK`, such as `192.168.102.0/24`. If both servers run on the same Docker host, also give the second server its own `config` folder and other ports on the host.

| Variable | Meaning |
|---|---|
| `SRV_CN` | The name in the certificate. It is the name of the load balancer, because your users connect to the load balancer. |
| `VPN_ADDRESS` | The address that the panel and the user portal show to your users. It is the address of the load balancer. |
| `VPN_NETWORK` | The network from which the clients of this server get their VPN addresses. |
| `PROXY_PROTOCOL` | Lets the load balancer tell the server the real address of each client. |
| `SERVER_DRAIN_MS` | How long a server that you stop keeps its open sessions, in milliseconds. [Stop or upgrade one server](#stop-or-upgrade-one-server) explains it. |
| `DTLS` | Turns off the UDP channel, because HAProxy cannot pass on UDP. [The UDP channel](#the-udp-channel) explains it. |
| `PANEL_HOSTNAME` | The name at which you open the panel of this server. |
{{< /tab >}}
{{< tab name="Linux host" >}}
Do these steps on every server. Use a different network and a different name for each one:

1. Change these lines in `/etc/ocserv/ocserv.conf`, or add them:

   ```ini
   ipv4-network = 192.168.101.0/24
   listen-proxy-proto = true
   server-drain-ms = 15000
   ```

   - `ipv4-network` is the network from which the clients of this server get their VPN addresses.
   - `listen-proxy-proto` lets the load balancer tell the server the real address of each client.
   - `server-drain-ms` is the time for which a server that you stop keeps its open sessions, in milliseconds. [Stop or upgrade one server](#stop-or-upgrade-one-server) explains it.

2. Delete the line `udp-port` from the same file, because HAProxy cannot pass on UDP. [The UDP channel](#the-udp-channel) explains it.
3. Restart ocserv with `sudo systemctl restart ocserv`.
4. Set up ocpanel with the name of this server's panel:

   ```bash
   sudo ocpanel setup --hostname vpn1.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
   ```

   If ocpanel is already set up, change `PANEL_HOSTNAME` in `/etc/ocpanel/ocpanel.env` instead.

5. Enter the address of the load balancer, so that the panel and the user portal show it to your users:

   ```bash
   echo "VPN_ADDRESS='vpn.example.com:443'" | sudo tee -a /etc/ocpanel/ocpanel.env
   sudo systemctl restart ocpanel
   ```
{{< /tab >}}
{{< /tabs >}}

The panel also has the PROXY protocol and the drain time, on the tab **Load balancer** of the page **Settings**. When you change them there, connected users stay connected.

![The tab Load balancer of the Settings page, with the PROXY protocol on and a drain time of 15000 ms](/images/panel/settings-load-balancer.png)

## 4. Set up HAProxy

Install HAProxy on a computer in front of the servers, and add this to its configuration file, `/etc/haproxy/haproxy.cfg`:

```text
frontend vpn
    bind :443
    mode tcp
    timeout client 1h
    default_backend ocserv

backend ocserv
    mode tcp
    balance source
    timeout connect 5s
    timeout server 1h
    server vpn1 10.0.0.11:4443 send-proxy-v2 check check-send-proxy inter 2s
    server vpn2 10.0.0.12:4443 send-proxy-v2 check check-send-proxy inter 2s
```

Replace `10.0.0.11` and `10.0.0.12` with the addresses of your servers. The port is 4443 in Docker, and usually 443 on a Linux host.

| Setting | What the setting does |
|---|---|
| `send-proxy-v2` | Tells the VPN server the real address of each client. Without this setting, every connection seems to come from the load balancer. After a few wrong passwords, the VPN server would ban the load balancer, and nobody could connect any more. |
| `check` and `inter 2s` | Test every 2 seconds whether the server still accepts connections. When three tests in a row fail, HAProxy sends new connections to the other server. |
| `check-send-proxy` | Uses the PROXY protocol for these tests too, because the VPN server expects it on every connection. |
| `balance source` | Sends a client to the same server each time, as long as the address of the client does not change. A client that connects again can then continue its session. |
| `timeout client` and `timeout server` | End a connection after one hour without any data. If you change this time, use more than 30 minutes. A phone that is asleep sends data only every 30 minutes, and HAProxy would otherwise end its connection. |

In your router or firewall, open only port 443 of the load balancer, and not the VPN ports of the servers. With the PROXY protocol, each server uses the address that it receives at the beginning of a connection. An attacker who could connect to a server directly could send a false address, and get around your blocked addresses.

Then let the name `vpn.example.com` in your DNS point to the load balancer.

## Stop or upgrade one server

When you stop a server, it does not accept new connections any more, but it keeps its open sessions for a while. This time is called the drain time. During the drain time, HAProxy notices that the server has stopped and sends new connections to the other server. At the end of the drain time, the server ends its sessions. Its clients then connect to the other server, and their users sign in again.

Check these two times:

- **The drain time** must be longer than HAProxy needs to notice the stop. In the example, HAProxy needs 6 seconds, which is three tests with 2 seconds between them. The drain time in the example is 15 seconds.
- **The time that the system waits for the server to stop** must be longer than the drain time. In Docker, set `stop_grace_period` to at least 10 seconds more than the drain time. On a Linux host with systemd, you do not have to change anything, because systemd waits 90 seconds. On Alpine, add the line `retry=TERM/30/KILL/5` to `/etc/conf.d/ocserv`.

To upgrade all servers, upgrade one after another.

## What the servers do not share

| Data | What to do |
|---|---|
| Open sessions | Nothing. A user whose client connects to another server signs in again. |
| Blocked addresses | Block an address in the panel of each server. |
| Failed sign-ins | Add the servers to [one panel](../manage-several-servers/#warn-the-other-servers-of-attacks). They then count failed sign-ins together. |
| Admins, settings and the audit log | Each server has its own panel with its own admins and settings. |
| Settings of single users and groups | Copy the folders `config-per-user` and `config-per-group` to each server. On Linux hosts, you can also put these folders on the network share. |

## Open the panel and the portal of each server directly

Open the panel and the user portal of each server at the server's own name, such as `vpn1.example.com`. Do not send them through the load balancer. The panel and the portal cannot read the PROXY protocol, so every visitor would seem to come from the address of the load balancer. If that address is in `PANEL_LAN_NETWORKS`, the panel would ask nobody for a second factor.

The firewall has the same limit. It sees only the address of the load balancer, so it cannot close the VPN's port for unknown networks when the [attack protection](../stop-password-attacks/) begins a lockdown. The server then refuses passwords from unknown networks at the sign-in.

## The UDP channel

A VPN client normally uses two connections: one over TCP, and a faster one over UDP. HAProxy can pass on only TCP. The example therefore turns UDP off. The VPN works without UDP, but it is slower.

To use UDP, choose a load balancer that also passes on UDP. It must send the UDP packets of a client to the same server as the TCP connection of this client.
