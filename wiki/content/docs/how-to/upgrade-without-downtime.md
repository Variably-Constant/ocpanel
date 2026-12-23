---
title: Upgrade Without Downtime
weight: 7
---

With two servers in a [failover cluster](../set-up-failover/), ocpanel upgrades without a gap in sign-ins: upgrade the replica, promote it, then upgrade the other server, and the witness after them. Servers sync only while they run the same version, so syncing waits between the two upgrades, and the promotion moves the primary's role to the upgraded server before more changes are made.

VPN sessions do not move between servers: ocserv keeps each session's cookie in memory, so a client on the old primary signs in again on the new one when the floating address moves.

The examples use the servers of [Set Up Failover](../set-up-failover/): vpn1, the primary, and vpn2, its replica.

## 1. Upgrade the replica

On vpn2, upgrade ocpanel's package, which restarts ocpanel on the new version:

```bash
sudo apt update && sudo apt install --only-upgrade ocpanel
```

On Fedora, `sudo dnf upgrade ocpanel`; on Alpine, `sudo apk upgrade ocpanel`. vpn2 keeps what it took. Syncing then waits, and vpn2's **Failover** page says that vpn1 runs an older version:

![The Failover page on a replica whose primary, vpn1, runs an older version: under vpn1, syncing waits because vpn1 runs an older version than this server's ocpanel, with the advice to upgrade vpn1 or promote this server first](/images/panel/failover-paused.png)

Promote vpn2 right away: changes made on vpn1 from here on, and the VPN usage it counts, stay on vpn1.

## 2. Promote it

Sign in to vpn2's panel and, on **Failover**, choose **Promote this server**, then **Promote**. vpn1 cannot hand its role to a server on another version, so the witness grants it, or in a cluster without a witness vpn2 takes it at once. Within seconds keepalived moves the floating address to vpn2, and its clients sign in again there. vpn1 becomes vpn2's replica, and its **Failover** page says to upgrade it. A promotion made by hand stays: vpn1 does not take the role back.

## 3. Upgrade the other server and the witness

Upgrade ocpanel on vpn1 the same way. Once it runs vpn2's version, it syncs again as vpn2's replica. Then upgrade the witness, which its package restarts too:

```bash
sudo apt update && sudo apt install --only-upgrade ocpanel-witness
```

To give vpn1 the primary's role back, promote it on its own **Failover** page once it is in step.
