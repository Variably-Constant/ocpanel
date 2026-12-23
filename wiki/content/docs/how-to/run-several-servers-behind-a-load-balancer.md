---
title: Run Several Servers Behind A Load Balancer
weight: 6
---

ocserv keeps its sessions, cookies, address leases and bans in each server's own memory, so servers do not share them. Several hosts can still stand behind one TCP load balancer: each runs ocserv and ocpanel as a whole VPN server, the balancer spreads new connections across them, and a client whose server goes away signs in again on another.

## 1. Share the key and the users

Clients check the server's key pin, so every server must present the same key. Copy the certificate and key that `server-cert` and `server-key` in `ocserv.conf` name from the first host to the same paths on the others, keeping the key readable by root alone. Renew the certificate with the same key, as certbot's `--reuse-key` does, copy it to every host and reload ocserv there, and the pin stays the same.

Every server needs the same users. Put the password file on storage every host mounts, and name it in each `ocserv.conf`, as `auth = "plain[passwd=/srv/vpn/ocpasswd]"`, with the one-time password file beside it when users have codes. ocserv reads the file at each sign-in, so a user added on one server can sign in on all of them. `ocpanel setup` reads the file's path from the auth line once: after changing it, set `PASSWD_FILE`, and `OTP_FILE`, in `/etc/ocpanel/ocpanel.env` and restart ocpanel. Change users from one server's panel: `ocpasswd` and the panel do not guard the file against two servers changing it in the same moment.

## 2. Give each server its own pool and panel

In each host's `ocserv.conf`, give the server a pool of its own, so every VPN address is unique and a log line or a block names one client:

```ini
ipv4-network = 192.168.101.0/24
listen-proxy-proto = true
server-drain-ms = 15000
```

Use `192.168.102.0/24` on the second host, and so on, and remove `udp-port` while the balancer passes TCP alone. Then set each host up with its own name for its panel, and point the onboarding kit at the balancer:

```bash
sudo ocpanel setup --hostname vpn1.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
echo "VPN_ADDRESS='vpn.example.com:443'" | sudo tee -a /etc/ocpanel/ocpanel.env
```

Then restart ocpanel. `VPN_ADDRESS` names the balancer, which is what clients connect to and what the onboarding kit and the user portal show. Without it they name the host's own name.

### The balancer settings in the admin panel

Instead of editing `listen-proxy-proto` and `server-drain-ms`, set them on each server's panel, on the **Load balancer** tab of **Settings**, which writes them into `ocserv.conf`. Both apply with a reload, so connected users stay connected.

![The Load balancer tab of the Settings page, with the PROXY protocol on and a drain time of 15000 ms](/images/panel/settings-load-balancer.png)

## 3. Put HAProxy in front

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
    server vpn1 10.0.0.11:443 send-proxy-v2 check check-send-proxy inter 2s
    server vpn2 10.0.0.12:443 send-proxy-v2 check check-send-proxy inter 2s
```

- `send-proxy-v2` passes each client's own address to ocserv, which `listen-proxy-proto = true` expects. Without it every client would arrive from the balancer's address, and a few wrong passwords would ban the balancer and with it everyone.
- `check` tests each server every 2 s, and `check-send-proxy` makes the checks send the PROXY header like the traffic, since ocserv expects it on every connection.
- `balance source` keeps an address on the same server, so a client that reconnects from the same address resumes its session without signing in again. A client on a new network may land on another server and signs in there.
- The timeouts must be longer than the dead peer detection intervals, 90 s and for phones 1800 s by default, or the balancer cuts quiet sessions.

## 4. Stop one server at a time

With `server-drain-ms` set, a server that is told to stop closes its port at once and keeps its sessions for that long. The balancer's health check fails, so new connections go to the other servers; then the sessions end, and those clients sign in again on another server.

- Set the drain above the time the balancer takes to mark a server down: with `inter 2s` and HAProxy's default of 3 failed checks, 6 s.
- The service manager must give ocserv longer than the drain to stop. systemd waits 90 s before it ends a service; under OpenRC, give ocserv's stop a schedule with `retry` in `/etc/conf.d/ocserv`, such as `retry=TERM/30/KILL/5`.

To upgrade, update ocserv and ocpanel on one host after another.

## What each server does not share

- **Sessions and cookies.** A client that lands on another server signs in again.
- **Bans and the panel's blocklist.** Block an address on every server's panel. The PROXY protocol gives each server the client's own address, and the session hook refuses a blocked client even though its connections come from the balancer.
- **The panel.** Each server runs its own, with its own admins and audit log. Reach each panel directly at its own host name, never through the balancer: the panel does not read the PROXY protocol, so through the balancer every request would come from the balancer's address, and with the balancer inside `PANEL_LAN_NETWORKS` every admin would sign in with the password alone. The same goes for the user portal.
- **Per-user and per-group settings.** They live in the directories `config-per-user` and `config-per-group` name in `ocserv.conf`; keep them on the shared storage or copy them to every server.

## The UDP channel

HAProxy passes TCP only, so the example removes `udp-port`, which turns the UDP channel off. To keep it, use a balancer that also passes UDP on the same port and sends each client's UDP to the server that has its TCP connection, for example by choosing the server from the client's address for both.
