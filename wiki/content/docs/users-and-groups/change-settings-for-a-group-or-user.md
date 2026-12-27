---
title: Change Settings For A Group Or User
weight: 4
---

You can give a group or a single user different settings than all other users. For example, you can allow a group to use only certain networks, or limit the speed of one user. All settings that you do not change stay the same as for the whole server.

## Change settings in the panel

1. Open the settings of the group or the user:
   - For a group, open the page **Groups**, and select **Change settings** on the card of the group.
   - For a user, open the page **VPN users**, and select the name of the user.
2. Select the tab with the setting, and change the setting. The tabs show only icons. The table below explains them. If a field is empty, it shows in gray the value that applies now.
3. Select **Save these settings** at the bottom of the tab. This button saves only the tab that you see. If you change settings on another tab, save that tab too.

The change applies the next time the user connects.

| Tab | What you can set there |
|---|---|
| {{< ui "Addresses and routes" >}} | The networks that the user can use through the VPN, the networks that stay outside the VPN, and the ports to which the user can connect. For a user, you can also set a fixed VPN address, and the networks behind the user if this user [connects a whole site](../connect-sites-through-the-vpn/). For a group, you can also set a separate range of VPN addresses. |
| {{< ui "DNS" >}} | The DNS servers, the domain names that the device looks up through the VPN, and whether it looks up all names through the VPN. |
| {{< ui "Speed and traffic" >}} | The highest upload and download speed, the priority of the packets, the largest packet size (MTU), and whether the device uses only TCP. |
| {{< ui "Sessions" >}} | How many devices can connect at the same time, time limits, and whether a connection must stay on the same public address. |

![The tab Addresses and routes of a group with two networks of its own. The empty fields show the values of the server in gray](/images/panel/group-routes.png)

## Which value the server uses

A user can have a setting in three places: the settings of the server, the settings of the group, and the settings of the user. ocserv combines them like this:

- **Settings with a single value**, such as a speed limit: ocserv uses the value of the user. If the user has none, it uses the value of the group. If the group has none either, it uses the value of the server.
- **Settings with a list**, such as networks and DNS servers: ocserv uses the entries of the group and the entries of the user together. It uses the list of the server only if both the group and the user have no entries.

If every user should always get the networks of the server too, add the line `append-routes = true` to the configuration of ocserv. The server then sends its own networks in addition to those of the group and the user. [Customize ocserv](../customize-ocserv/) explains how to add a line to the configuration.

## Check which settings a user gets

The page of a user has the tab **What sessions get**. For each group of the user, it shows the networks, the DNS servers and the domain names that the user gets, and where each of them comes from. Look at this tab if a user cannot connect to a network and you do not know why.

## Give a group its own addresses

Normally, all VPN clients get an address from the same network. You can also give the members of a group addresses from a different network. This is useful if another firewall in your company has rules for the addresses of this group.

Enter the network on the tab **Addresses and routes** of the group. It must be a private network. It must not overlap with the VPN network of the server or with the network of another group.

- **Docker**: The new network applies after the next start of the container. The container then also translates these addresses, so that the users can use the internet.
- **Linux host**: The panel and the user portal accept the new addresses within a few seconds. If the setting **Translate client addresses (NAT)** is on, ocpanel also translates the new addresses. If your own firewall translates the addresses of the VPN network, add the same rule there for the new network.

## Without the panel

ocserv reads the settings of each group and each user from a separate file. The name of the file is the name of the group or the user. The panel writes the same files, so you can also change them yourself.

{{< tabs >}}
{{< tab name="Docker" >}}
The files are in two folders in the data folder:

- `config-per-group`, with one file for each group, such as `config-per-group/staff`
- `config-per-user`, with one file for each user, such as `config-per-user/alice`

If these folders do not exist, create them, and restart the container.
{{< /tab >}}
{{< tab name="Linux host" >}}
Two lines in `/etc/ocserv/ocserv.conf` contain the folders with these files. Without these lines, the panel cannot save settings for groups and users either:

```text
config-per-group = /etc/ocserv/config-per-group/
config-per-user = /etc/ocserv/config-per-user/
```

If you add these lines, create the two folders, and restart ocserv:

```bash
sudo mkdir -p /etc/ocserv/config-per-group /etc/ocserv/config-per-user
sudo systemctl restart ocserv
```
{{< /tab >}}
{{< /tabs >}}

The options in the files have the same format as in `ocserv.conf`. This example gives a user one network and a fixed address, and allows only one device at the same time:

```text
route = 10.10.0.0/16
max-same-clients = 1
explicit-ipv4 = 192.168.255.50
```

The [manual of ocserv](https://ocserv.openconnect-vpn.net/ocserv.8.html) lists the options that you can use. Search for `config-per-user` there.
