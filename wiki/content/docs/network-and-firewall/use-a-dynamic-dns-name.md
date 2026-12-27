---
title: Use A Dynamic DNS Name
weight: 7
---

The public address of a home internet connection can change at any time. If your users connected to the address itself, they could not find your server any more after a change. A dynamic DNS name solves this. It is a normal DNS name, and a program enters the new address in the DNS each time the address changes.

ocpanel can do three things for you:

- It updates the DNS name at Cloudflare or DuckDNS.
- It warns you when the name points to the wrong address.
- It lets VPN clients look up the name again when they have lost the connection.

The certificate of your server must contain the name. In Docker, enter the name in the variable `SRV_CN`.

## Update the name

Skip this section if your router or another program already updates the name.

1. Get access data from your provider:

   | Provider | What you need |
   |---|---|
   | **Cloudflare** | An API token. Create it from the template **Edit Zone DNS** at Cloudflare, and add the permission Zone Read. If you do not want to add this permission, you also need the ID of the zone. |
   | **DuckDNS** | A name at DuckDNS, such as `myvpn.duckdns.org`, and the token from your account. |

2. In the panel, open **Settings**, and select the tab **Dynamic DNS**.
3. In **Keep the name current at**, choose **Cloudflare** or **DuckDNS**.
4. Enter the name in **Name** and the token in **Token**. If you use the ID of the zone, enter it in **Cloudflare zone ID**.
5. Select **Save settings**. ocpanel starts immediately. The card **Last check** shows the result.

From now on, ocpanel finds out the public address of your server every 5 minutes, for both IPv4 and IPv6. If the DNS contains a different address, ocpanel changes it. At Cloudflare, it does not change the proxy and TTL settings of the record.

The panel does not show the token again. If you change another setting later, leave the field empty to keep the token. If you set **Keep the name current at** to **Off**, ocpanel deletes the token.

You can also set these [variables](../change-a-setting/#with-a-variable):

```text
DDNS_PROVIDER=cloudflare
DDNS_NAME=vpn.example.com
DDNS_TOKEN=your-api-token
```

If you need the ID of the zone, set `DDNS_ZONE_ID`. If the token is in a file, such as a Docker secret, enter the path of the file in `DDNS_TOKEN_FILE` in place of `DDNS_TOKEN`.

## Get a warning when the name is wrong

Every 5 minutes, ocpanel looks up the name to which your users connect. This is the name in `VPN_ADDRESS`, or the name of the server if you have not set `VPN_ADDRESS`. If the name points to a different address than the one of your server, the dashboard shows a message under **Needs attention**. This also works if your router updates the name.

You do not get a message if the name exists only in your own network, or if it has only private addresses.

In a failover cluster, only the primary checks and updates the name.

## Have clients look the name up again

When OpenConnect loses the connection, it normally tries to connect to the same address again. If the address of your server has changed in the meantime, this fails. You can tell OpenConnect to look up the name first:

1. Open **Settings**, and select the tab **Connections**.
2. Set **Look up the server's name on every reconnect (dynamic DNS)** to **On**, and select **Save settings**.

Users who are connected stay connected. The setting applies the next time they connect.

![A part of the tab Connections of the page Settings. The setting Look up the server's name on every reconnect is on, and is marked](/images/panel/settings-connections.png?box=20,590,1995,1030&mark=69,891,677,971,2)

You can also do this without the panel:

{{< tabs >}}
{{< tab name="Docker" >}}
```yaml
    environment:
      DYNAMIC_DNS: "true"
```
{{< /tab >}}
{{< tab name="Linux host" >}}
Add this line to `/etc/ocserv/ocserv.conf`, and run `sudo occtl reload`:

```text
listen-host-is-dyndns = true
```
{{< /tab >}}
{{< /tabs >}}

To check it, connect with OpenConnect and the option `-v`. The program then shows this line:

```text
X-CSTP-DynDNS: true
```

Other VPN clients may ignore this setting.
