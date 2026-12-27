---
title: Tunnel Only Some Networks
weight: 1
---

You can choose which data the devices of your users send through the VPN:

- **Full tunnel**: The device sends all its data through the VPN. When the user opens a website, the connection goes through your server. This is the default.
- **Split tunnel**: The device sends only the data for certain networks through the VPN, for example for your company network. For everything else, it uses its own internet connection.

A split tunnel uses less of your server's internet connection. A full tunnel protects all connections of the device, for example in a public Wi-Fi network.

## Use a split tunnel

### In the panel

1. Open **Settings**, and select the tab **Tunnel and firewall**.
2. Set **Tunnel mode** to **Only the listed networks**.
3. Enter your networks in **Networks through the tunnel**, separated by commas, such as `192.168.1.0/24, 10.20.0.0/16`. Select **Save settings**.
4. Select the tab **DNS**. In **DNS servers**, enter the DNS server of your network. In **Domains resolved through the VPN only**, enter the domain of your network, such as `home.example.com`. The devices can then find the names of the computers in your network. Save this tab too.
5. Restart the server. In Docker, run `docker restart openconnect`. On a Linux host, select **Restart ocserv** at the top of the page.

![The tab Tunnel and firewall of the page Settings. The field Tunnel mode contains Only the listed networks, and the field beside it contains two networks. Both fields are marked](/images/panel/settings-split.png?mark=705,225,1311,305,2&mark=1339,225,1945,305,3)

### Without the panel

{{< tabs >}}
{{< tab name="Docker" >}}
Set these variables in `docker-compose.yml`, and start the container again with `docker compose up -d`:

```yaml
    environment:
      TUNNEL_MODE: split-include
      TUNNEL_ROUTES: 192.168.1.0/24
      DNS_SERVERS: 192.168.1.1
      SPLIT_DNS_DOMAINS: home.example.com
```
{{< /tab >}}
{{< tab name="Linux host" >}}
In `/etc/ocserv/ocserv.conf`, replace the line `route = default` with one line for each network. Also enter the DNS server and the domain:

```text
route = 192.168.1.0/24
dns = 192.168.1.1
split-dns = home.example.com
```

Then restart ocserv with `sudo systemctl restart ocserv`. On Alpine, use `rc-service ocserv restart`.
{{< /tab >}}
{{< /tabs >}}

### Two more settings for a split tunnel

Both are on the page **Settings**:

- **Send every DNS query through the tunnel.** When this is on, the device asks only your DNS server for names. The network in which the device is, such as the Wi-Fi of a hotel, cannot see which names the user opens. When it is off, the device asks your DNS server only for the names in your domain.
- **Restrict clients to their routes.** When this is on, the server blocks connections to all networks that are not in the list. A user can then not get into another network by changing the settings of the device.

| Setting | Default in Docker | Default on a Linux host |
|---|---|---|
| **Send every DNS query through the tunnel** | On. The variable is `TUNNEL_ALL_DNS`. | Off, unless `ocserv.conf` contains `tunnel-all-dns = true`. |
| **Restrict clients to their routes** | On with a split tunnel. The variable is `RESTRICT_TO_ROUTES`. | Off, unless `ocserv.conf` contains `restrict-user-to-routes = true`. |

## Use different networks for a group

A group can have its own list of networks. Its members then use this list instead of the list of the server:

1. Open the page **Groups**, and select **Change settings** on the card of the group.
2. On the tab **Addresses and routes**, enter the networks in **Routes**, with one network on each line. To send all data through the VPN, enter `default`.
3. Select **Save these settings** at the bottom of the tab. The change applies the next time a member connects.

![The tab Addresses and routes of a group, with two networks in the field Routes. The field and the button to save are marked](/images/panel/group-routes.png?mark=69,233,1945,385,2&mark=67,989,151,1073,3)

You can do the same for a single user. Select the name of the user on the page **VPN users**. If the group of the user also has a list, the user gets the networks of both lists.

[Change Settings For A Group Or User](../change-settings-for-a-group-or-user/#without-the-panel) explains how to do this without the panel. The option for the file is `route`:

```text
route = 10.20.0.0/16
route = 10.30.0.0/16
```

## Leave a network out of the VPN

You can also name networks that the devices never send through the VPN. This is useful with a full tunnel, if users want to use a printer in the network where they are.

In the panel, enter the network in **Networks kept out of the tunnel**. For all users, this field is on the page **Settings**, on the tab **Tunnel and firewall**. For a group or a user, it is on the tab **Addresses and routes** of their settings.

Without the panel:

{{< tabs >}}
{{< tab name="Docker" >}}
```yaml
    environment:
      NO_ROUTES: 192.168.0.0/24
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```text
no-route = 192.168.0.0/24
```
{{< /tab >}}
{{< /tabs >}}

## What a split tunnel does not protect

With a split tunnel, websites see the user's own public address and not the address of your server. The network in which the device is can see which servers on the internet the device connects to. If this is a problem for you, use a full tunnel.
