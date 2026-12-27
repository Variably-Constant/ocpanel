---
title: Install With Docker
weight: 3
---

On this page, you start the VPN server in a Docker container. You need a Linux computer with Docker, and a DNS name for the server, such as `vpn.example.com`. [Requirements](../requirements/) explains what the container needs from the computer.

## 1. Start the container

You can start the container with Docker Compose or with a single command. In both examples, replace `vpn.example.com` with the name of your server, and replace `192.168.1.0/24` with your own network.

{{< tabs >}}
{{< tab name="Docker Compose" >}}
1. Create a folder for the server, and open a terminal in this folder.
2. Save this file as `docker-compose.yml` in the folder:

   ```yaml
   services:
     openconnect:
       image: markusmcnugen/openconnect:latest
       container_name: openconnect
       restart: unless-stopped
       ports:
         - "4443:4443/tcp"
         - "4443:4443/udp"
         - "8443:8443/tcp"
       volumes:
         - ./config:/config
       environment:
         SRV_CN: vpn.example.com
         PANEL_ENABLED: "true"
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

3. Start the container:

   ```bash
   docker compose up -d
   ```

The server stores all its data in the folder `config`, which Docker creates beside the file. This manual calls it the data folder.

A [longer version of this file](https://github.com/MarkusMcNugen/docker-openconnect/blob/main/docker-compose.yml) contains more settings with explanations.
{{< /tab >}}
{{< tab name="A single command" >}}
```bash
mkdir -p /srv/openconnect

docker run -d --name openconnect --restart unless-stopped \
  -p 4443:4443/tcp -p 4443:4443/udp -p 8443:8443 \
  -v /srv/openconnect:/config \
  -e SRV_CN=vpn.example.com \
  -e PANEL_ENABLED=true \
  -e PANEL_ALLOWED_NETWORKS=192.168.1.0/24 \
  -e PANEL_LAN_NETWORKS=192.168.1.0/24 \
  --device /dev/net/tun \
  --cap-drop ALL \
  --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add KILL \
  --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add NET_RAW \
  --cap-add SETGID --cap-add SETUID \
  --security-opt no-new-privileges:true \
  --read-only --tmpfs /run --tmpfs /tmp \
  --sysctl net.ipv4.ip_forward=1 \
  --sysctl net.ipv6.conf.all.forwarding=1 \
  --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.default.disable_ipv6=0 \
  markusmcnugen/openconnect
```

The server stores all its data in the folder `/srv/openconnect` on your computer. This manual calls it the data folder.
{{< /tab >}}
{{< /tabs >}}

These variables are the ones that you have to check:

| Variable | Meaning |
|---|---|
| `SRV_CN` | The DNS name to which the VPN clients connect. The server creates its certificate for this name. |
| `PANEL_ENABLED` | Turns on the admin panel. |
| `PANEL_ALLOWED_NETWORKS` | The networks from which you can open the admin panel. Enter the network of your own computer. |
| `PANEL_LAN_NETWORKS` | The networks from which you can sign in to the admin panel with only a password. From everywhere else, the panel also asks for a second factor, such as a code from your phone. |

If you use Unraid, you do not have to type these settings. [Run On Unraid](https://wiki.variablyconstant.com/docker-openconnect/guide/run-on-unraid/) describes the template, which contains them.

## 2. Check that the server runs

Show the log of the container:

```bash
docker logs openconnect
```

When the container starts for the first time, it creates a certificate and a secret address for the server. Look for these two lines in the log. They show that the server is ready:

```text
[2026-12-08 20:16:20 UTC] [INFO ] [entrypoint] firewall: nftables, NAT true, client isolation as the firewall policy says, route restriction false
[2026-12-08 20:16:20 UTC] [INFO ] [entrypoint] server key pin for clients: pin-sha256:L8ZqgArt9vbwTMrZBNX4O9HW7tbDNcMNQ1exjQBYXE4=
```

The key pin in the second line identifies your server. VPN clients can use it to check that they are connected to the correct server. Your key pin is different from the one in this example.

If the container has stopped, the last line of the log shows the reason. [The Server Does Not Start](../the-server-does-not-start/) explains each of these messages.

## 3. Open the port of the VPN

If your server is behind a router, forward port 4443 in the router to the computer with Docker. Forward it for both TCP and UDP. The VPN also works without UDP, but it is slower.

You can also use port 443 on the internet side. Some networks, such as those of hotels, allow only a few ports, and port 443 is almost always one of them:

1. In `docker-compose.yml`, change the first two ports to `"443:4443/tcp"` and `"443:443/udp"`.
2. Add these variables under `environment:`:

   ```yaml
         UDP_PORT: "443"
         VPN_ADDRESS: vpn.example.com:443
   ```

   With `UDP_PORT`, the server uses port 443 for UDP inside the container too. This is necessary because the server tells each client the number of its own UDP port. With `VPN_ADDRESS`, the panel shows your users the correct address.

3. Start the container again with `docker compose up -d`.
4. Forward port 443 in the router, for both TCP and UDP.

Do not forward port 8443. This is the port of the admin panel. Open the panel only from your own network or through the VPN.

## Next step

Continue with [First Steps](../first-steps/). There you sign in to the panel, add a user and connect a device.
