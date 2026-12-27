---
title: Upgrade Without Downtime
weight: 3
---

An upgrade restarts the VPN server, and nobody can connect to it during this time. With two servers in a [failover cluster](../set-up-failover/), one of them always works. You upgrade the replica first. Then you make it the primary, and your users move to it. After that, you upgrade the other server. The users do not have to sign in again. Their connection is interrupted only for a few seconds, while their VPN clients connect to the other server.

If you have only one Docker host, you can start a second container for the time of the upgrade. [One Docker host](#one-docker-host) describes this way.

## Before you begin

- **Plan both upgrades directly after each other.** The servers copy changes from each other only while both run the same version. A change that you make on the old primary between the two upgrades is not copied to the new one.
- **Check the versions if your users must stay signed in.** Both servers need ocpanel 1.3.0 or later, and an ocserv that can [save sessions](../keep-users-signed-in-through-a-restart/#what-you-need). The Docker image contains both from version 3.1.0 on. On a Linux host, only the ocserv from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages) can save sessions. Without it, your users have to sign in again.

## Two servers

In this example, `vpn1` is the primary and `vpn2` is the replica.

1. Upgrade `vpn2`:

   {{< tabs >}}
   {{< tab name="Docker" >}}
   Run these commands in the folder with the `docker-compose.yml` of `vpn2`:

   ```bash
   docker compose pull
   docker compose up -d
   ```
   {{< /tab >}}
   {{< tab name="Linux host" >}}
   ```bash
   sudo apt update && sudo apt install --only-upgrade ocpanel ocserv
   ```

   On Fedora and AlmaLinux, use `sudo dnf upgrade ocpanel ocserv`. On Alpine, use `apk update && apk upgrade ocpanel ocserv`.
   {{< /tab >}}
   {{< /tabs >}}

2. Open the **Failover** page of `vpn2`. It shows a message that the servers do not copy changes, because `vpn1` runs an older version. This is normal at this point.

   ![The page Failover of the replica after its upgrade. The message that vpn1 runs an older version and the button Promote this server are marked](/images/panel/failover-paused.png?box=40,320,2045,1450&mark=934,1074,1955,1178,2&mark=93,734,161,802,3)

3. Select **Promote this server**, and then **Promote**. `vpn2` becomes the primary. If your cluster has a witness, the witness must allow this first. The floating address moves to `vpn2` after about 12 seconds, and the VPN clients connect there. In our tests, a client was without the VPN for less than 2 seconds.
4. Upgrade `vpn1` with the same commands. After its start, `vpn1` is the replica of `vpn2` and copies all changes from it.
5. If your cluster has a witness, upgrade it too. On a Linux host, its package is `ocpanel-witness`.

`vpn2` now stays the primary. If you want `vpn1` to be the primary again, wait until the row **In step** on its **Failover** page shows a time. Then select **Promote this server** there.

## One Docker host

You can also upgrade without downtime on a single Docker host. You start a second container with the new version beside the first one, and move your users to it. In this example, the first container is named `blue` and the second one `green`.

`blue` must already be a server with failover, as described in [Set Up Failover](../set-up-failover/). At least `FAILOVER_ENABLED=true` must be set.

1. Open the panel of `blue`, select **Failover**, and then select **Add a server** and **Make a join token**. Copy the settings that the panel shows.
2. Find out which image `blue` runs. `green` has to start with exactly the same image, because servers with different versions do not copy data from each other:

   ```bash
   docker image inspect --format '{{index .RepoDigests 0}}' "$(docker inspect --format '{{.Image}}' blue)"
   ```

3. Add `green` to `docker-compose.yml`. Give it an empty data folder, and copy all other settings from `blue`:

   ```yaml
     green:
       image: # the image that the command has printed
       environment:
         SRV_CN: vpn.example.com
         PANEL_ENABLED: "true"
         PANEL_HOSTNAME: green.example.com
         FAILOVER_ENABLED: "true"
         FAILOVER_NAME: green
         FAILOVER_PRIMARY: 192.0.2.31:8445
         FAILOVER_JOIN_TOKEN: # the token that the panel of blue has shown
       volumes:
         - ./green:/config
   ```

4. Start `green` with `docker compose up -d green`. It becomes a replica and copies all data from `blue`.
5. Open the **Failover** page of `green`. When the row **In step** shows a time, `green` has all data.
6. Change the image of `green` to `markusmcnugen/openconnect:latest`, and start it again with the new version:

   ```bash
   docker compose pull green
   docker compose up -d green
   ```

7. Sign in to the panel of `green` with the password that you use for `blue`. Open **Failover**, select **Promote this server**, and then **Promote**. `green` is now the primary.
8. Move your users to `green`. The two sections below describe two ways to do this.
9. On the **Failover** page of `green`, select **Remove** beside `blue`. The data folder of `blue` stays as it was, so you can delete it later.

### Move the users with a floating address

If both containers have their own addresses on a macvlan network, run keepalived beside each of them, as in [Set Up Failover](../set-up-failover/#4-set-up-the-floating-address). The floating address then moves to `green` about 12 seconds after you have made `green` the primary. The VPN clients connect to `green`, and you can stop `blue`.

### Move the users with HAProxy

You can also put HAProxy in front of both containers. Set it up as in [Run Several Servers Behind A Load Balancer](../run-several-servers-behind-a-load-balancer/#4-set-up-haproxy), but use the following block `backend ocserv` instead of the one there. The word `backup` marks `green` as the backup. HAProxy sends connections to `green` only when `blue` does not respond:

```text
backend ocserv
    mode tcp
    option redispatch
    retries 3
    timeout connect 5s
    timeout server 1h
    server blue 192.0.2.31:4443 send-proxy-v2 check check-send-proxy inter 1s
    server green 192.0.2.32:4443 send-proxy-v2 check check-send-proxy inter 1s backup
```

Both containers need these variables:

| Variable | Value | Why |
|---|---|---|
| `PROXY_PROTOCOL` | `true` | HAProxy tells the server the real address of each client in this way. |
| `DTLS` | `false` | HAProxy cannot pass on UDP. |
| `SERVER_DRAIN_MS` | `15000` | `blue` keeps its open sessions for 15 seconds after you stop it. HAProxy needs about 3 seconds to notice the stop. |

After you have made `green` the primary, stop `blue` with a waiting time that is at least 10 seconds longer than `SERVER_DRAIN_MS`:

```bash
docker stop --time 30 blue
```

`blue` accepts no new connections from this moment on. HAProxy sends new connections to `green`. After 15 seconds, `blue` ends its sessions, and its VPN clients connect to `green`.
