---
title: Ports And Connections
weight: 5
---

This page helps you to set up a router or a firewall in front of the server. It lists the ports that the server uses, and the addresses to which the server connects.

## Ports of the server

| Port | Protocol | What uses the port | Who connects | Setting |
|---|---|---|---|---|
| 4443 in Docker, `tcp-port` in `ocserv.conf` on a Linux host | TCP | The VPN | VPN clients | `LISTEN_PORT` in Docker |
| The same number | UDP | The faster connection of the VPN. If it is closed, clients use only TCP. | VPN clients | `UDP_PORT` in Docker, `udp-port` in `ocserv.conf` on a Linux host |
| 8443 | TCP | The admin panel and the REST API | Admins | `PANEL_PORT` |
| 8444 | TCP | The user portal, if it is on | VPN users | `PANEL_PORTAL_PORT` |
| 8448 | TCP | Web apps in the user portal | VPN users | `PANEL_APPS_PORT` |
| 8445 | TCP | The connection between the servers of a failover cluster | The other servers of the cluster and the witness | `FAILOVER_PORT` |
| 8446 | TCP | The failover state for keepalived | Only programs on the server itself | `FAILOVER_STATUS_PORT` |
| No default | TCP | The metrics without a token, if you set a port, such as 8447 | Your Prometheus server | `METRICS_PORT` |
| 500 and 4500 | UDP | IPsec tunnels, if you have any | The gateways at the other end | None |

- **Router**: If the server is behind a router, forward the ports for VPN clients and VPN users to the server.
- **Docker**: Publish each port that you use in the compose file.
- **The UDP port of the VPN**: Use the same number everywhere: in the router, in the compose file and for the server itself. The server tells each client the number of its own UDP port. If the router or the compose file uses a different number, clients can use only TCP.
- **Do not open to the internet**: The ports 8445 and 8447, and the port of the panel unless you need it from outside.

### Which addresses can connect

The firewall of ocpanel limits some of these ports:

- **Panel**: Only the server itself, connected VPN clients and the networks in `PANEL_ALLOWED_NETWORKS` can connect.
- **Portal and web apps**: Everyone can connect, unless you set `PANEL_PORTAL_NETWORKS`.
- **Metrics**: Only the networks in `METRICS_NETWORKS` can connect.
- **IPsec, in Docker**: Only the gateways of your tunnels can connect. If a gateway has no fixed address, everyone can connect. On a Linux host, the firewall of the host controls these ports.
- **VPN**: Everyone can connect, except blocked addresses and countries.

The firewall of ocpanel does not limit the failover port 8445. A server without a certificate of the cluster cannot do anything there, but you should still open this port only for the other servers of the cluster.

### Open a port in the firewall of a Linux host

A firewall such as `ufw` or `firewalld` blocks each port that you have not opened. ocpanel does not change the rules of this firewall, so you open the ports yourself. In Docker, you do not have to do this for the ports in the compose file, because Docker opens these ports in the firewall of its computer.

{{< tabs >}}
{{< tab name="Debian and Ubuntu" >}}
These commands open the ports of the user portal and its web apps for everyone:

```bash
sudo ufw allow 8444/tcp
sudo ufw allow 8448/tcp
```

This command opens the port of the admin panel only for the network `192.168.1.0/24`:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp
```

`ufw` also blocks traffic that the computer passes on from one network to another. If you connect another network to the VPN, for example with IPsec, allow the traffic from this network:

```bash
sudo ufw route allow from 192.168.50.0/24
```
{{< /tab >}}
{{< tab name="Fedora and RHEL" >}}
These commands open the ports of the user portal and its web apps for everyone:

```bash
sudo firewall-cmd --permanent --add-port=8444/tcp --add-port=8448/tcp
sudo firewall-cmd --reload
```

These commands open the port of the admin panel only for the network `192.168.1.0/24`:

```bash
sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.1.0/24 port port=8443 protocol=tcp accept'
sudo firewall-cmd --reload
```

`firewalld` also blocks connections to the VPN clients, for example from another VPN client or from a network that you have connected with IPsec. To allow them, add the network devices of the VPN. Their names all begin with `vpns`:

```bash
sudo firewall-cmd --permanent --add-interface=vpns+
sudo firewall-cmd --reload
```

`firewalld` puts each network card of the computer in a zone, normally all of them in the same one. If you have put the card of your own network in another zone, such as `internal`, the VPN clients cannot use this network. These commands allow it. Use the network from the line `ipv4-network` in `/etc/ocserv/ocserv.conf` instead of `192.168.255.0/24`:

```bash
sudo firewall-cmd --permanent --new-policy=ocpanel
sudo firewall-cmd --permanent --policy=ocpanel --add-ingress-zone=ANY
sudo firewall-cmd --permanent --policy=ocpanel --add-egress-zone=ANY
sudo firewall-cmd --permanent --policy=ocpanel --add-rich-rule='rule family=ipv4 source address=192.168.255.0/24 accept'
sudo firewall-cmd --reload
```

If the file also contains the line `ipv6-network`, run the fourth command a second time with `family=ipv6` and that network, and then run the last command again.
{{< /tab >}}
{{< tab name="Alpine" >}}
On Alpine, no firewall is active by default. If you have set one up, add the ports to its rules.
{{< /tab >}}
{{< /tabs >}}

## Connections that the server opens

If a firewall limits the connections of the server to the internet, allow the addresses of the functions that you use. All connections use HTTPS on port 443, unless the table shows something else.

| Address | What for | When |
|---|---|---|
| `1.1.1.1` and `2606:4700:4700::1111`, or `api.ipify.org` and `api6.ipify.org` | To find out the public address of the server. | Every 5 minutes. |
| `cloudflare-dns.com` | To check whether the name of the server points to its public address. | Every 5 minutes, if clients use a name. |
| `download.db-ip.com` | To download the databases of countries, places and networks. | With the location checks, and on a Linux host also with the country rules. |
| `download.maxmind.com` | The same from MaxMind. | If you entered a MaxMind key. |
| `api.cloudflare.com`, `www.duckdns.org` | To change your DNS records. | With dynamic DNS. |
| `api.cloudflare.com` and the domain of your Cloudflare team | To get the networks of Cloudflare and the keys of Cloudflare Access. | With Cloudflare Access. |
| `login.microsoftonline.com`, `graph.microsoft.com` | To check whether a device is compliant. | With the device check. The clouds for governments and China use other addresses. |
| `rules.emergingthreats.net` | To download the rules for Suricata. | With intrusion detection. |
| Your identity providers | To sign users and admins in. | If you use an identity provider. |
| `accounts.google.com` and Google's APIs | To read the groups from Google Workspace. | If you use groups from Google Workspace. |
| `ntfy.sh`, `api.pushover.net`, `api.telegram.org` and others | To send alerts. | For each channel that an admin added. |
| Your mail server, on its own port | To send alerts and setup links by email. | If you entered a mail server. |
| Your log system | To send the logs. | With log streaming. |
| Your CrowdSec, LDAP and RADIUS servers | To get bans and check sign-ins. | If you use them. |
| Your DNS servers | To look up domain names. | For firewall rules with domain names. |
