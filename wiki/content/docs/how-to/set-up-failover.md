---
title: Set Up Failover With A Second Server
weight: 7
---

A second host can stand ready to take over from the first. One server, the primary, takes every change; the other, a replica, keeps the VPN users, their codes, the client certificates and the panel's settings in step with it, and signs VPN users in itself. keepalived on each host keeps a floating address, the one VPN clients connect to, on the primary, and moves it to the replica within seconds when the primary is lost. A third host, the witness, then makes the replica the primary, and gives the role back once the first server returns and has caught up.

Each server runs ocserv and ocpanel, set up as in [Getting Started](../../tutorials/getting-started/). The examples name the servers vpn1 at 192.168.1.11 and vpn2 at 192.168.1.12, the witness at 192.168.1.13, and the floating address 192.168.1.10.

## 1. Give both servers the same certificate

Clients check the server's key pin, so both servers must present the same key. Copy the certificate and key that `server-cert` and `server-key` in vpn1's `ocserv.conf` name to the same paths on vpn2, keeping the key readable by root alone. Renew the certificate with the same key, as certbot's `--reuse-key` does, and copy it to both.

The rest of each host's `ocserv.conf` stays its own: its listen addresses, certificates, authentication and scripts. What the panel's **Settings** page saves is shared, and each server writes it into its own `ocserv.conf`.

## 2. Turn failover on on the first server

Add the failover settings to vpn1's `/etc/ocpanel/ocpanel.env` and run setup again:

```bash
printf '%s\n' FAILOVER_ENABLED=true FAILOVER_NAME=vpn1 FAILOVER_ADDRESS=192.168.1.11 |
    sudo tee -a /etc/ocpanel/ocpanel.env
sudo ocpanel setup
```

- `FAILOVER_NAME` is the name the server goes by in the cluster.
- `FAILOVER_ADDRESS` is where the other members reach it, on TCP port 8445. Let the members reach each other on that port through each host's firewall.

Setup keeps the env file, starts `ocpanel-failover`, which from now on runs before ocserv at every boot, and restarts ocserv and ocpanel.

## 3. Add the second server

On vpn1's panel, open **Failover** and choose **Add a server**. The first token founds the cluster, with vpn1 as its primary. The page shows the token once, with the settings that start the new server: it works once, within an hour unless `FAILOVER_TOKEN_MINUTES` says otherwise.

![The Failover page on the primary: the cluster, its members and the join token waiting for a server](/images/panel/failover-primary.png)

Add them to vpn2's `/etc/ocpanel/ocpanel.env`, with vpn2's own name, and run setup there:

```bash
printf '%s\n' FAILOVER_ENABLED=true FAILOVER_NAME=vpn2 FAILOVER_PRIMARY=192.168.1.11:8445 \
    FAILOVER_JOIN_TOKEN=ocj1.… | sudo tee -a /etc/ocpanel/ocpanel.env
sudo ocpanel setup
```

`ocpanel-failover` joins the cluster and takes vpn1's shared files before ocserv restarts, so vpn2 serves vpn1's users, codes and settings from then on. `journalctl -u ocpanel-failover` shows `failover: vpn2 joined the cluster of 192.168.1.11:8445`. The two then speak only over mutual TLS, each with a certificate from the cluster's own CA, which vpn1 made when it founded the cluster. Their keys and the CA's are ML-DSA-87, which is post-quantum, unless `FAILOVER_KEY_TYPE` names another kind. Once vpn2 is in the cluster, later starts leave the token unused.

## 4. Add the witness

On vpn1's **Failover** page choose **Add the witness**, and set it up on a third host that both servers reach on port 8445. It needs little: a Raspberry Pi will do, and it runs no ocserv. Add the package repository as in [step 1 of Getting Started](../../tutorials/getting-started/#1-install-ocpanel), install `ocpanel-witness`, put the token's settings in `/etc/ocpanel/witness.env`, and start it:

```bash
sudo apt install ocpanel-witness
sudo install -d -m 0700 /etc/ocpanel
printf '%s\n' FAILOVER_NAME=witness FAILOVER_PRIMARY=192.168.1.11:8445 FAILOVER_JOIN_TOKEN=ocj1.… |
    sudo tee /etc/ocpanel/witness.env >/dev/null
sudo chmod 0600 /etc/ocpanel/witness.env
sudo systemctl enable --now ocpanel-witness
```

On Fedora, `sudo dnf install ocpanel-witness`. On Alpine, `sudo apk add ocpanel-witness`, then `sudo rc-update add ocpanel-witness default` and `sudo rc-service ocpanel-witness start`. `journalctl -u ocpanel-witness` shows `witness: witness joined the cluster of 192.168.1.11:8445`.

The witness runs nothing but its own small server: no VPN, no firewall, no panel. With a witness in the cluster, the primary accepts changes only while it has heard from the witness or the replica in the last 15 seconds, so a primary cut off from both accepts no change that the others would never see.

ocpanel-witness installs beside ocpanel without a conflict, but a host runs one or the other: where ocpanel's server is installed, the witness stays off, and its service says that the server takes precedence.

## 5. Put keepalived on each server

keepalived keeps the floating address, 192.168.1.10 here, on one server at a time. Its check reads the server's status port, `127.0.0.1:8446`, and raises the server's priority by 50 while it replies `primary`. The port replies `primary` only while the server is the primary and accepts changes, `paused` while it is the primary and accepts none, and otherwise `replica`. The primary keeps the address while it is up, and when its keepalived falls silent the other server takes the address within seconds, whatever its role.

Install keepalived from the host's packages, and save the check as `/etc/keepalived/primary.sh`, made executable with `sudo chmod 0755 /etc/keepalived/primary.sh`:

```sh
#!/bin/sh
[ "$(nc -w 1 127.0.0.1 8446)" = primary ]
```

`nc` comes with netcat-openbsd on Debian, nmap-ncat on Fedora and BusyBox on Alpine. Then write `/etc/keepalived/keepalived.conf` on each server, here vpn1's; vpn2's swaps the two addresses:

```text
global_defs {
    enable_script_security
    script_user root
}
vrrp_script failover_primary {
    script "/etc/keepalived/primary.sh"
    interval 1
    timeout 2
    weight 50
}
vrrp_instance vpn {
    state BACKUP
    interface eth0
    virtual_router_id 51
    priority 100
    advert_int 1
    unicast_src_ip 192.168.1.11
    unicast_peer {
        192.168.1.12
    }
    virtual_ipaddress {
        192.168.1.10/24
    }
    track_script {
        failover_primary
    }
}
```

Name the host's own network interface in place of `eth0`, start keepalived with `sudo systemctl enable --now keepalived`, and point `vpn.example.com` at 192.168.1.10.

## When the primary is lost

1. Within seconds, keepalived moves the floating address to vpn2. VPN sessions live in each server's memory, so clients sign in again, on vpn2, with the same users, codes and key pin. vpn2's panel shows everything, changes nothing, and names vpn1 above every page; its user portal asks VPN users to try account changes again later.
2. Once neither vpn2 nor the witness has heard from vpn1 for 30 seconds, the witness makes vpn2 the primary, if vpn2 has every change vpn1 had made. vpn2's panel then accepts changes.
3. When vpn1 returns, it finds that vpn2 is now the primary and becomes its replica. It keeps its own copies of the files vpn2 replaced under `/var/lib/ocpanel/panel/failover/kept/`, in case a change it made never reached vpn2, and its **Failover** page lists them. Once vpn1 has been in step for 5 minutes, it takes the primary's role back, and the floating address follows it.

## Change the timings

`FAILOVER_PROMOTE_SECONDS` sets how long the replica and the witness wait before they promote, 30 seconds by default. The members exchange news every tenth of it, and a primary that hears from neither the witness nor a replica for half of it stops accepting changes. Give every member the same value: in each server's `/etc/ocpanel/ocpanel.env` and in the witness's `/etc/ocpanel/witness.env`, then restart ocpanel on the servers and ocpanel-witness on the witness. `FAILOVER_FAILBACK_MINUTES` sets how long a returned server is in step before it takes its role back, 5 minutes by default and at once with `0`. See [Environment Variables](../../reference/environment-variables/#failover) for these, the join token's lifetime and the failover port's connection limit.

Without a witness, vpn2 never becomes the primary by itself: two servers that cannot reach each other cannot tell a lost primary from a broken link between them, so an owner decides.

## Promote a server by hand

On the replica's **Failover** page, choose **Promote this server**. While the primary responds and runs the replica's version, it hands its role over once the replica has every change it made. Otherwise the witness grants the role, and in a cluster without a witness the replica takes it at once; changes made on a primary on another version after syncing paused stay on it. A promotion an owner makes stays until an owner promotes another server.

## Upgrade the servers

The servers sync only while they run the same version of ocpanel. When they differ, syncing waits, and both **Failover** pages name each server's version and say which server to upgrade. To upgrade without a gap in sign-ins, follow [Upgrade Without Downtime](../upgrade-without-downtime/).

## Remove a member

On the primary's **Failover** page, choose **Remove** beside the member. Its certificate stops reaching the cluster at once. To join a server again, delete its `/var/lib/ocpanel/panel/failover` folder, give it a new join token in `/etc/ocpanel/ocpanel.env` and run `sudo ocpanel setup`; for the witness, delete `/var/lib/ocpanel-witness/panel/failover`, put a new token in `/etc/ocpanel/witness.env` and restart ocpanel-witness.

## Replace the cluster's CA

On the primary's **Keys and certificates** page, choose **Replace** on the **Failover CA** card. The primary makes a new CA on the kind of key `FAILOVER_KEY_TYPE` names, and over the cluster's own connections every member, the witness included:

1. takes a certificate from the new CA, and trusts the new CA beside the old one;
2. presents its new certificate, once every member trusts the new CA;
3. trusts only the new CA, once every member presents its new certificate.

Failover keeps working throughout, and a server promoted in the meantime finishes the replacement. The **Failover** page shows where each member stands. Every member must have replied in the last few seconds when you start, and every server must run the same version; a member on an older version cannot take part, and its row says to upgrade it. Join tokens not used yet stop working, and no server or witness joins until the replacement is done. A member that is gone for good stops the replacement: remove it, and the replacement continues.

## What the servers share

- The VPN users, their passwords and their codes: the password file and the one-time password file that `ocserv.conf`'s authentication names. A code used on either server stays used on both.
- The per-user and per-group settings, in the directories `config-per-user` and `config-per-group` name in `ocserv.conf`.
- The client CA, and the VPN users' certificates the panel issued.
- The panel's admins, the settings saved on its Settings page, the blocklist, the country rules and the MaxMind key, the site-to-site rules, the alerts, the metrics tokens, and the location checks with the places they recorded.
- The audit log: each server's lines reach the primary's, which the replica copies.

## What each server does not share

- VPN sessions and their cookies: a client that lands on the other server signs in again.
- ocserv's bans. A replica's bans still count toward the primary's automatic blocks, which the replica then takes.
- `ocserv.conf`, apart from the settings the panel writes into it, and the server's certificate and key, which you copy as in step 1.
- The panel's sessions, its dashboard history and its live events.

Leave the members' addresses out of the blocklist: it closes ocserv's and ocpanel's ports to an address, the failover port among them, and a blocked member stops receiving changes. Its **Failover** page then shows what failed. The country rules leave the failover port alone.
