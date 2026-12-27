---
title: Set Up Failover
weight: 1
---

With failover, a second VPN server takes over when the first one stops working. With the setup on this page, your users lose their connection for about 10 seconds. Then their VPN clients connect to the second server by themselves, if your ocserv [can save sessions](#what-you-need).

This page builds a setup with four parts:

| Part | What this part does |
|---|---|
| **Primary** | The VPN server that your users connect to. You make every change on this server, for example when you add a user. |
| **Replica** | The second VPN server. It copies the users, the settings and the open VPN sessions from the primary all the time, so that it can take over at any moment. |
| **Floating address** | An extra IP address in your network. Your users connect to this address, and not to the address of a server. A program named keepalived gives the address to the primary, and moves it to the replica when the primary stops working. |
| **Witness** | A small program on a third computer. When the replica loses contact with the primary, the witness checks whether it has lost contact too. Only then does the replica become the new primary. |

These computers together are called a cluster. The picture shows them with the names and addresses that the examples on this page use:

{{< failover-parts >}}

You can leave out the witness. If the primary fails, your users can still connect to the second server. But the second server then does not become the primary by itself. You cannot add a user or change a setting until you [make it the primary yourself](#make-the-replica-the-primary-yourself).

## What you need

- You need two computers, one for each VPN server. Both computers must be in the same network, and both servers must run the same version of ocpanel.
- If your users should stay signed in when a server fails, both servers need an ocserv that can save sessions. The Docker image contains one. On Debian 13 and Alpine, install ocserv from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages). You can also use the ocserv of another distribution. After a failure, your users then have to connect and sign in again.
- You need an IP address in this network that no other device uses. This address becomes the floating address.
- If you want to use the witness, you need a third computer. A Raspberry Pi is enough. Do not run the witness on the same computer as one of the servers, because the witness must keep running when that computer fails.

Check the firewalls between these computers, and the firewall on each of them:

- The two servers and the witness send data to each other over TCP port 8445. Open this port for the addresses of the two servers and the witness. No other computer needs it, so do not open it to the internet.
- The keepalived programs on the two servers send messages to each other with the network protocol VRRP. VRRP has no port. In a firewall, you select it by its name or by its protocol number, 112. Allow it between the two servers.

The examples on this page use these names and addresses. Replace them with your own.

| Computer | Address in the examples |
|---|---|
| `vpn1`, the first server | 192.168.1.11 |
| `vpn2`, the second server | 192.168.1.12 |
| `witness` | 192.168.1.13 |
| The floating address, with the name `vpn.example.com` | 192.168.1.10 |

## 1. Set up the first server

{{< tabs >}}
{{< tab name="Docker" >}}
Each server needs its own IP address in your network. A Docker network of the type macvlan gives a container such an address. On Unraid, use the network `br0`, which does the same. If you cannot use such a network, read [Servers with published ports](#servers-with-published-ports) first.

Save this file as `docker-compose.yml` on the first computer, and start the server with `docker compose up -d`:

```yaml
services:
  vpn1:
    image: markusmcnugen/openconnect:latest
    container_name: vpn1
    hostname: vpn1
    restart: unless-stopped
    networks:
      lan:
        ipv4_address: 192.168.1.11
    volumes:
      - ./config:/config
    environment:
      SRV_CN: vpn.example.com
      PANEL_ENABLED: "true"
      PANEL_HOSTNAME: vpn1.example.com
      PANEL_ALLOWED_NETWORKS: 192.168.1.0/24
      PANEL_LAN_NETWORKS: 192.168.1.0/24
      FAILOVER_ENABLED: "true"
      FAILOVER_ADDRESS: 192.168.1.11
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

networks:
  lan:
    driver: macvlan
    driver_opts:
      parent: eth0
    ipam:
      config:
        - subnet: 192.168.1.0/24
          gateway: 192.168.1.1
```

| Setting | What to enter |
|---|---|
| `hostname` | A name for this server. The **Failover** page of the panel lists the server under this name. |
| `ipv4_address` and `FAILOVER_ADDRESS` | The IP address of this server. The other server and the witness connect to it. |
| `SRV_CN` | The name that your users connect to. This name belongs to the floating address. Enter the same name on both servers, because both servers use the same certificate. If you also use `SRV_SAN`, enter the same value on both servers. |
| `PANEL_HOSTNAME` | The name at which you open the admin panel of this server. Each server has its own. |
| `PANEL_ALLOWED_NETWORKS` and `PANEL_LAN_NETWORKS` | Your own network, as in [Install With Docker](../install-with-docker/). |
| `parent` | The name of the network interface of the Docker host. The command `ip addr` lists the names. |
| `subnet` and `gateway` | The address range of your network, and the address of your router. |
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Install ocserv and ocpanel on both computers, as described in [Install On A Linux Host](../install-on-a-linux-host/). Each panel needs its own name. In the command `ocpanel setup`, enter `vpn1.example.com` on the first computer, and `vpn2.example.com` on the second one.
2. If the firewall ufw or firewalld is turned on, allow the connections between the servers and the witness. Run these commands on both servers, and also on the witness.

   On Debian and Ubuntu with ufw:

   ```bash
   for address in 192.168.1.11 192.168.1.12 192.168.1.13; do
       sudo ufw allow proto tcp from $address to any port 8445
       sudo ufw allow proto vrrp from $address
   done
   ```

   On Fedora and RHEL with firewalld:

   ```bash
   for address in 192.168.1.11 192.168.1.12 192.168.1.13; do
       sudo firewall-cmd --permanent --add-rich-rule="rule family=ipv4 source address=$address port port=8445 protocol=tcp accept"
       sudo firewall-cmd --permanent --add-rich-rule="rule family=ipv4 source address=$address protocol value=vrrp accept"
   done
   sudo firewall-cmd --reload
   ```

3. Copy the VPN's certificate and its private key from `vpn1` to `vpn2`. The lines `server-cert` and `server-key` in `/etc/ocserv/ocserv.conf` show where the two files are. Put them in the same place on `vpn2`, and make sure that only root can read the private key.

   Both servers need the same private key, because VPN clients recognize a server by its key and warn when the key changes. When you renew the certificate later, use the same key again, and copy the new certificate to both servers.
4. On `vpn1`, add the failover settings to `/etc/ocpanel/ocpanel.env`, and run the setup again:

   ```bash
   printf '%s\n' FAILOVER_ENABLED=true FAILOVER_NAME=vpn1 FAILOVER_ADDRESS=192.168.1.11 \
       VPN_ADDRESS=vpn.example.com:443 |
       sudo tee -a /etc/ocpanel/ocpanel.env
   sudo ocpanel setup
   ```

   - `FAILOVER_NAME` is a name for this server. The **Failover** page of the panel lists the server under this name.
   - `FAILOVER_ADDRESS` is the IP address of this server. The other server and the witness connect to it.
   - `VPN_ADDRESS` is the address that the panel and the user portal show to your users. Its name belongs to the floating address.

The setup starts the service `ocpanel-failover`. It also restarts ocserv and ocpanel, so users who are connected lose their connection for a few seconds.
{{< /tab >}}
{{< /tabs >}}

## 2. Add the second server

1. Open the panel of `vpn1` and select **Failover** in the menu.
2. Select **Add a server**, and then **Make a join token**. The panel now shows the settings that `vpn2` needs. One of them is the join token. It allows one new server to join the cluster, and it works for one hour.

   ![The card Join tokens at the bottom of the page Failover. The button Add a server is marked](/images/panel/failover-primary.png?box=40,1050,2020,1485&mark=93,1378,161,1446,2)

3. Copy these settings now, because the panel shows the token only once.

   ![The card Join token for a server at the top of the page Failover. The settings for the new server are marked](/images/panel/failover-join.png?box=15,15,2000,553&mark=69,285,879,503,3)

4. Start the second server with them:

   {{< tabs >}}
   {{< tab name="Docker" >}}
   Copy `docker-compose.yml` to the second computer, and change the copy:

   - Replace `vpn1` with `vpn2` everywhere.
   - Replace `192.168.1.11` with `192.168.1.12`.
   - Add two of the settings from the panel under `environment`. The first one is the address of `vpn1`, and the second one is the join token:

   ```yaml
         FAILOVER_PRIMARY: 192.168.1.11:8445
         FAILOVER_JOIN_TOKEN: ocj1.…
   ```

   Leave the other settings as they are. The folder `config` of the second server must be empty. Then start it with `docker compose up -d`.
   {{< /tab >}}
   {{< tab name="Linux host" >}}
   On `vpn2`, add the settings to `/etc/ocpanel/ocpanel.env`, and run the setup again. `FAILOVER_PRIMARY` is the address of `vpn1`, and `FAILOVER_JOIN_TOKEN` is the token from the panel:

   ```bash
   printf '%s\n' FAILOVER_ENABLED=true FAILOVER_NAME=vpn2 FAILOVER_ADDRESS=192.168.1.12 \
       VPN_ADDRESS=vpn.example.com:443 \
       FAILOVER_PRIMARY=192.168.1.11:8445 FAILOVER_JOIN_TOKEN=ocj1.… |
       sudo tee -a /etc/ocpanel/ocpanel.env
   sudo ocpanel setup
   ```
   {{< /tab >}}
   {{< /tabs >}}

5. Open the **Failover** page of `vpn2`. The row **In step** shows since when `vpn2` has the same data as `vpn1`.

`vpn2` first copies all data from `vpn1`, and only then lets VPN clients connect. After that, it does not need the join token any more.

## 3. Add the witness

1. On the **Failover** page of `vpn1`, select **Add the witness**, and then **Make a join token**. The button **Add the witness** is to the right of **Add a server**.
2. Copy the settings that the panel shows, and start the witness with them on the third computer:

   {{< tabs >}}
   {{< tab name="Docker" >}}
   Save this file as `docker-compose.yml`, and start the witness with `docker compose up -d`:

   ```yaml
   services:
     witness:
       image: markusmcnugen/openconnect:latest
       hostname: witness
       restart: unless-stopped
       read_only: true
       cap_drop: [ALL]
       security_opt:
         - no-new-privileges:true
       tmpfs: [/run, /tmp]
       ports:
         - "8445:8445/tcp"
       environment:
         FAILOVER_ROLE: witness
         FAILOVER_ADDRESS: 192.168.1.13
         FAILOVER_PRIMARY: 192.168.1.11:8445
         FAILOVER_JOIN_TOKEN: ocj1.…
       volumes:
         - ./witness:/config
   ```

   `FAILOVER_ROLE: witness` starts only the witness. This container has no VPN server and no panel.
   {{< /tab >}}
   {{< tab name="Linux host" >}}
   Use a computer on which ocpanel is not installed. The witness does not run beside ocpanel.

   Add the package repository with the commands from [Install On A Linux Host](../install-on-a-linux-host/#1-install-the-packages), but leave out the last command there, because it installs ocpanel. Then install the witness and enter its settings:

   ```bash
   sudo apt update && sudo apt install ocpanel-witness
   sudo install -d -m 0700 /etc/ocpanel
   printf '%s\n' FAILOVER_NAME=witness FAILOVER_PRIMARY=192.168.1.11:8445 FAILOVER_JOIN_TOKEN=ocj1.… |
       sudo tee /etc/ocpanel/witness.env >/dev/null
   sudo chmod 0600 /etc/ocpanel/witness.env
   sudo systemctl enable --now ocpanel-witness
   ```

   - If ufw or firewalld is turned on, also run the firewall commands from [step 1](#1-set-up-the-first-server) on this computer.
   - On Fedora and RHEL, install the package with `sudo dnf install ocpanel-witness`.
   - On Alpine, install it with `apk add ocpanel-witness`. Start it with `rc-update add ocpanel-witness default` and `rc-service ocpanel-witness start`.
   {{< /tab >}}
   {{< /tabs >}}

3. Look at the **Failover** page of `vpn1` again. The table **Members** now lists the witness, and the column **Last heard** shows the time of its last message.

With a witness, a primary stops accepting changes when it has lost contact with both the witness and the replica for 15 seconds. This can happen when its network cable is unplugged, for example. The replica soon becomes the new primary, so a change that you make on the old one would be lost.

## 4. Set up the floating address

Install keepalived beside both servers. The two keepalived programs send each other a message every second. The one beside the primary takes the floating address. When its messages stop, the other one takes the address within a few seconds.

keepalived runs a small script to find out whether its server is the primary. The script reads the role of the server from TCP port 8446. Only programs on the server itself can open this port.

{{< tabs >}}
{{< tab name="Docker" >}}
Do these steps on both computers, in the folder with `docker-compose.yml`:

1. Create a folder named `keepalived`. In it, save this script as `primary.sh`:

   ```sh
   #!/bin/sh
   [ "$(nc -w 1 127.0.0.1 8446)" = primary ]
   ```

   In the same folder, save a second script as `start.sh`. It starts keepalived. If only the container of the server restarts, Docker gives the server a new network, and keepalived still uses the old one. The script then ends the container of keepalived, so that Docker starts it again in the new network:

   ```sh
   #!/bin/sh
   (
       while [ -e /sys/class/net/eth0 ]; do sleep 1; done
       sleep 5
       kill 1
   ) &
   exec keepalived --dont-fork --log-console --vrrp
   ```

   Make both scripts executable with `chmod 0755 keepalived/*.sh`.

2. Save this as `Dockerfile` in the same folder:

   ```dockerfile
   FROM alpine:3.24
   RUN apk add --no-cache keepalived
   COPY primary.sh start.sh /etc/keepalived/
   CMD ["/etc/keepalived/start.sh"]
   ```

3. Save the file [keepalived.conf](#the-file-keepalivedconf) from below in the same folder, with the addresses of this server.
4. Add keepalived to `services` in `docker-compose.yml`. On the second computer, write `vpn2` in place of `vpn1`:

   ```yaml
     keepalived:
       build: ./keepalived
       network_mode: "service:vpn1"
       cap_add: [NET_ADMIN, NET_RAW]
       volumes:
         - ./keepalived/keepalived.conf:/etc/keepalived/keepalived.conf:ro
       restart: unless-stopped
   ```

   With `network_mode`, keepalived uses the network of the server's container. It can then give the floating address to the server.
5. Start it with `docker compose up -d`.

To see whether a server has the floating address, run `docker exec vpn1 ip -4 address show eth0`. On the second computer, write `vpn2` in place of `vpn1`. The server with the floating address lists 192.168.1.10 in addition to its own address.

You can restart the container of the server alone, for example with `docker restart vpn1`. The floating address then moves to the other server, and comes back by itself about 10 seconds after the restart. The same happens when Docker restarts the container after an error.
{{< /tab >}}
{{< tab name="Linux host" >}}
Do these steps on both servers:

1. Install keepalived and the program `nc`:

   ```bash
   sudo apt install keepalived netcat-openbsd
   ```

   On Fedora, the packages are `keepalived` and `nmap-ncat`. On Alpine, install `keepalived`, and create its folder with `mkdir -p /etc/keepalived`. Alpine already has `nc`.

2. Save this script as `/etc/keepalived/primary.sh`:

   ```sh
   #!/bin/sh
   [ "$(nc -w 1 127.0.0.1 8446)" = primary ]
   ```

   Make the script executable with `sudo chmod 0755 /etc/keepalived/primary.sh`.

   On Fedora and RHEL, use the path `/usr/libexec/keepalived/primary.sh` instead. Create the folder with `sudo mkdir -p /usr/libexec/keepalived` if it does not exist, and write the same path in `keepalived.conf` in the next step. SELinux, a protection of these systems, does not allow a script in another folder to connect to port 8446. keepalived could then not find out which server is the primary.

3. Save the file [keepalived.conf](#the-file-keepalivedconf) from below as `/etc/keepalived/keepalived.conf`, with the addresses of this server.
4. Start keepalived with `sudo systemctl enable --now keepalived`. On Alpine, use `rc-update add keepalived default` and `rc-service keepalived start`.
{{< /tab >}}
{{< /tabs >}}

### The file keepalived.conf

This is the file for `vpn1`:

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

| Line | What to enter |
|---|---|
| `interface` | The name of the network interface. In a Docker container it is `eth0`. On a Linux host, `ip addr` shows the name. |
| `unicast_src_ip` | The address of this server. For `vpn2`, enter 192.168.1.12. |
| `unicast_peer` | The address of the other server. For `vpn2`, enter 192.168.1.11. |
| `virtual_ipaddress` | The floating address, with the size of your network. It is the same on both servers. |
| `virtual_router_id` | A number from 1 to 255 that no other keepalived and no router in your network uses. It is the same on both servers. |

Leave the other lines as they are. `state` and `priority` are the same on both servers, because the script finds the primary: `weight 50` raises the priority of the server whose script succeeds.

## 5. Send your users to the floating address

- **Users who connect from the internet** come through your router. In the router, forward the VPN's port to the floating address, 192.168.1.10. The port is 4443 in Docker and usually 443 on a Linux host. Forward it for both TCP and UDP.
- **Users who connect from the same network** need the name `vpn.example.com` in your DNS server, with the address 192.168.1.10.

A Docker host cannot connect to its own containers on a macvlan network. Use another computer to test the connection.

## 6. Test the failover

Test the setup before you depend on it:

1. Connect a computer to the VPN. On this computer, run `ping 192.168.255.1`, or `ping -t 192.168.255.1` on Windows. This is the address of the server inside the VPN. If you have changed the network of the VPN, use the first address of your network. The replies show you when the VPN works.
2. Stop the first server. In Docker, run `docker compose stop` in its folder. On a Linux host, shut the server down.
3. Watch the computer. After about 10 seconds at the latest, its VPN client has connected again by itself, and `ping` shows replies again. If your ocserv cannot save sessions, the VPN client stops instead, after about one minute. Then connect it again, and sign in.
4. Open the **Failover** page of `vpn2`. With a witness, `vpn2` is the primary after about 35 seconds.
5. Start the first server again. In Docker, run `docker compose up -d` in its folder. The **Failover** page of `vpn1` first shows it as a replica. After 5 minutes it is the primary again, and the floating address moves back to it.

## What happens when the primary fails

In this example, `vpn1` is the primary and fails:

1. **After a few seconds**, the floating address moves to `vpn2`, and the VPN clients [connect there](#how-long-your-users-are-without-the-vpn). Your users do not have to sign in again, because both servers have a copy of the [saved sessions](../keep-users-signed-in-through-a-restart/#in-a-failover-cluster). If your ocserv cannot save sessions, or if you have turned this feature off, the VPN clients stop, and your users have to connect and sign in again. At this point `vpn2` is still a replica. Users can connect to it, but nobody can change a setting in its panel.
2. **After 30 seconds**, the witness allows `vpn2` to become the primary. From now on, make your changes in the panel of `vpn2`.
3. **When `vpn1` works again**, it becomes a replica of `vpn2` and copies every change that you have made in the meantime.
4. **5 minutes after that**, `vpn1` becomes the primary again, and the floating address moves back to it. The VPN clients are interrupted once more, for one or two seconds, until they are connected to `vpn1`.

The primary can also fail directly after a change, before the replica has copied that change. The witness then does not allow the replica to become the primary, because the change would be lost. You can still make the replica the primary yourself. When the old primary works again, it copies the files of the new primary, and keeps its own older files in the folder `panel/failover/kept/` in the data folder. Its **Failover** page lists them under **Copies kept aside**. Compare them with the new primary, and enter the missing change there.

### How long your users are without the VPN

We measured these times with OpenConnect, with the ocserv of the Docker image and the default settings of ocpanel:

| What happens | Time without the VPN |
|---|---|
| The primary loses its power or its network. | 5 to 10 seconds. |
| You stop the primary, for example with `docker compose stop`. | 1 to 5 seconds. |
| Only the container of the primary restarts. | 10 to 11 seconds. |
| You [make the replica the primary yourself](#make-the-replica-the-primary-yourself). | Less than 2 seconds. |

After the floating address has moved, the new server receives data from VPN clients that are not connected to it yet. It tells each of these clients that the old connection has ended, and the client connects again immediately. A client that sends no data at this moment connects again as soon as it sends some, or when it checks its connection the next time. A computer checks its connection every 90 seconds, and a phone every 30 minutes.

Only the ocserv of the Docker image and of the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages) tells this to the clients. With another ocserv, each client notices a failure only when it checks its connection. In our tests, this took 59 to 81 seconds. You can shorten this time in the panel under **Settings**, on the tab **Connections**: with `10` in the field **Dead peer detection**, it took 2 to 9 seconds. Phones have a field of their own, **Dead peer detection for phones**. A new time applies to users who connect after the change.

### Why a replica needs the witness

When two servers lose contact with each other, neither of them can find out what has happened. The other server may have failed, or only the network between them may be broken. If both servers acted as the primary, each would accept different changes, and one set of changes would be lost. The witness prevents this, because it checks the primary from a third place. Without a witness, only you can decide, so the replica waits for you.

## Make the replica the primary yourself

Do this before you shut down or upgrade the primary. Do it also when the primary has failed and you have no witness.

1. Open the panel of the replica and select **Failover**.
2. Select **Promote this server**, and then **Promote**.

   ![The page Failover of the replica vpn2. The button Promote this server is marked](/images/panel/failover-replica.png?box=40,310,2023,850&mark=93,734,161,802,2)

If the old primary still works, the replica first copies its last changes and then takes over the role. If the old primary has failed, the witness must confirm that it has lost contact with it. Without a witness, the replica becomes the primary immediately.

The floating address moves to the new primary about 12 seconds after you select **Promote**. Until then, your users can work as before. After that, their VPN clients connect to the new primary, and are [without the VPN](#how-long-your-users-are-without-the-vpn) for less than 2 seconds.

The server that you have promoted stays the primary until you promote another one.

## Change the waiting times

| Variable | Default | Meaning |
|---|---|---|
| `FAILOVER_PROMOTE_SECONDS` | 30 | The seconds without contact to the primary after which the replica may take over the role. Enter the same value on both servers and on the witness. |
| `FAILOVER_FAILBACK_MINUTES` | 5 | The minutes that a repaired server waits, with all changes copied, before it becomes the primary again. With `0`, it does not wait. |
| `FAILOVER_TOKEN_MINUTES` | 60 | The minutes for which a join token works. |

Restart the servers and the witness after a change. [Environment Variables](../environment-variables/#failover) lists the other settings of failover.

## Upgrade the servers

The replica copies changes only while both servers run the same version of ocpanel. Upgrade the replica first, make it the primary, and then upgrade the other server. [Upgrade Without Downtime](../upgrade-without-downtime/) describes each step.

## Remove a server or the witness

On the primary's **Failover** page, select **Remove** beside the server or the witness. The other computers of the cluster then refuse its connections.

To add the same computer again later, first delete the folder `panel/failover` in its data folder. For a witness on a Linux host, delete `/var/lib/ocpanel-witness/panel/failover`. Then start it with a new join token.

## Replace the failover CA

The computers of a cluster identify each other with certificates. A certificate authority (CA) that belongs only to this cluster signs these certificates. Replace the CA if someone else may have copied its private key:

1. Make sure that both servers and the witness are running, and that they have the same version of ocpanel.
2. On the primary, open **Keys and certificates**. On the card **Failover CA**, select **Replace**, and confirm with **Replace**.
3. The **Failover** page shows which computers already have a new certificate.

Failover works during the whole replacement. New servers can join only after it has finished, and join tokens that you have not used stop working. If a server is broken and will not come back, remove it from the cluster. The replacement then continues without it.

The new CA has a post-quantum key of the kind ML-DSA-87, unless you choose another kind with `FAILOVER_KEY_TYPE`.

## What the servers share

The replica copies this data from the primary within seconds of each change:

| Area | Data |
|---|---|
| VPN users | Names, passwords, codes, profiles, data allowances, last days, the data they have used, and links for the first sign-in that are still unused. A code that a user has typed on one server does not work again on the other. |
| Groups | The groups, and the settings of each group and each user. |
| Settings | Everything that you save on the **Settings** page. |
| Certificates | The certificates of your users and the CA that signs them. In Docker, also the certificate of the VPN server. |
| Admins | Accounts, passwords, second factors, identity providers, API tokens, metrics tokens and alerts. |
| Network | Firewall rules, sites and [IPsec tunnels](../connect-a-gateway-with-ipsec/). Only the primary connects the tunnels. |
| Protection | Blocked addresses, country rules, the camouflage secret, muted Suricata signatures, and what the location checks, the device check and the [attack protection](../stop-password-attacks/) have recorded. |
| User portal | Web apps, terminals, desktops, file shares, the apps that users sign in to through the portal, and the server keys that users have accepted. |
| Connected systems | Directories that send users with SCIM, log destinations, and the servers on the **Servers** page. |
| Records | The audit log and the open VPN sessions. |

This data stays separate on each server:

| Data | What this means for you |
|---|---|
| The variables, and `ocserv.conf` on a Linux host | Change them on both servers. |
| On a Linux host, the certificate of the VPN server | Copy it to both servers yourself. |
| The certificate of the admin panel | Each panel has its own name and its own certificate. |
| The connection to CrowdSec | Connect each server to CrowdSec. |
| The bans that ocserv sets itself | An address that is banned on one server can still connect to the other one. The primary counts the bans of both servers when it blocks an address for longer. |
| Sign-ins to the panel, the charts of the dashboard, and the live events | After a failover, sign in to the panel of the other server. |

Do not block the address of one of the servers on the **Bans** page. That server could then no longer copy changes, and its **Failover** page would show an error.

## Servers with published ports

In Docker, containers can also use the IP addresses of their Docker hosts. Follow the steps on this page with these differences:

1. Leave out `networks` in `docker-compose.yml`. Publish the ports on the Docker host instead: 4443 for TCP and UDP, 8443 and 8445.
2. Enter the address of the Docker host in `FAILOVER_ADDRESS`.
3. Install keepalived on both Docker hosts with the steps for a Linux host. The floating address then belongs to the Docker host.
4. In `keepalived.conf`, use the following check instead of `primary.sh`. The script does not work here, because port 8446 is open only inside the container:

   ```text
   vrrp_script failover_primary {
       script "/usr/bin/docker exec vpn1 ocpanel role"
       interval 2
       timeout 5
       weight 50
   }
   ```

   On the second Docker host, write `vpn2` in place of `vpn1`.
