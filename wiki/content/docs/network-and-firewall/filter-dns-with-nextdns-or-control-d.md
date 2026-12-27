---
title: Filter DNS
weight: 5
---

When a device opens a website, it first asks a DNS server for the address of the name. A filtering DNS service refuses this for unwanted names, such as websites with malware, advertising or adult content. If your VPN clients use such a service, these websites do not open on their devices, wherever the users are.

You can choose a service for a group, for a single user, or for all users.

## Choose a service for a group or a user

1. For a group, open the page **Groups**, and select **Change settings** on its card. For a user, select the name on the page **VPN users**.
2. Select the tab **DNS**.
3. Choose a service in **DNS servers**. The list shows what each service blocks. It contains AdGuard DNS, CleanBrowsing, Cloudflare, Control D, DNS4EU, OpenDNS FamilyShield and Quad9. To use a different service, choose **Other addresses**, and enter its DNS servers.
4. Select **Save these settings** at the bottom of the card. The change applies the next time the user connects.

![The settings of a group. The button of the tab DNS and the list DNS servers are marked](/images/panel/group-dns.png?box=40,20,2023,1245&mark=145,374,229,442,2t&mark=93,688,1969,768,3)

If you want to filter for a whole group, choose the service only for the group, and leave the setting of its members on **As inherited**. If a member has another DNS server, the device of this member can use both servers, and the filter then does not always work.

## Choose a service for all users

Open **Settings**, select the tab **DNS**, and enter the addresses of the service in **DNS servers**. In Docker, you can also use the variable `DNS_SERVERS`. Groups and users with their own DNS servers do not use this setting.

## When the filter applies

- With a **full tunnel**, the filter applies to all names that the device looks up through the VPN.
- With a **split tunnel**, the filter applies to all names only if **Send every DNS query through the tunnel** is on. This is the default in Docker. If **Domains resolved through the VPN only** contains domains, the filter applies only to names in these domains.

The device sends its questions through the encrypted VPN to your server. From there to the service, they are not encrypted.

### If your users also need names from your own network

A public DNS service cannot find names in your own network, such as `files.corp.example.com`. In this case, use the DNS server of your own network for the VPN clients. Set up this DNS server so that it sends all other questions to the filtering service.

## Prevent devices from using another DNS server

A user can change the DNS server on the device to avoid the filter. Two rules on the page **Firewall** prevent this for normal DNS and for DNS over TLS:

1. Add a rule that **allows** the group to connect to the addresses of the service, on TCP and UDP port 53.
2. Below it, add a rule that **denies** the group connections to anywhere, on TCP and UDP ports 53 and 853.

Put both rules above all rules that allow this group something else. [Control What VPN Clients Can Connect To](../control-what-vpn-clients-reach/#add-a-rule) explains how to add a rule.

DNS over HTTPS uses port 443, like every website. You cannot block it with a rule for ports.

## NextDNS

With NextDNS, you create your own filter, which is called a profile. NextDNS finds your profile by the public address from which the questions come. This is the public address of your VPN server.

1. Create a profile at NextDNS, and open its tab **Setup**.
2. Under **Linked IP**, you see two DNS servers and a web address. Open this web address from your VPN server, for example with `curl -L`. NextDNS then links the public address of your server to the profile.
3. Enter the two DNS servers in the panel, as described above.
4. To test it, connect a device, and open `https://test.nextdns.io` in its browser. The page must contain `"status": "ok"`.

If the public address of your server changes, NextDNS needs the new address. Open the web address again, or enter the [dynamic DNS name](../use-a-dynamic-dns-name/) of your server under **Linked IP**. If your server has IPv6, you can use the two IPv6 DNS servers of the profile instead. They work without a linked address.

## Control D

You can use the free filters of Control D without an account. Enter both addresses of a filter as DNS servers:

| Filter | DNS servers |
|---|---|
| Malware | `76.76.2.1, 76.76.10.1` |
| Advertising and tracking | `76.76.2.2, 76.76.10.2` |
| Social networks | `76.76.2.3, 76.76.10.3` |
| Family friendly | `76.76.2.4, 76.76.10.4` |

Control D lists [more filters and their IPv6 addresses](https://docs.controld.com/docs/free-dns). To test the filter, connect a device, and look up the name `verify.controld.com`. With Control D, the result is `147.185.34.1`.

If you have an account at Control D, you have to allow the public address of your server there. The [documentation of Control D](https://docs.controld.com/docs/legacy-resolver) describes this. We have not tested it.

## What we have tested

We chose each of these services for a group. Then we connected the device of a member, and looked up a name that the service blocks:

| Service | Name | Result on the device |
|---|---|---|
| Cloudflare: malware and phishing | `malware.testcategory.com` | `0.0.0.0`, so the website does not open |
| Cloudflare: malware, phishing and adult content | `nudity.testcategory.com` | `0.0.0.0` |
| Control D: malware, ads and trackers | `doubleclick.net` | `0.0.0.0` |
| Quad9: malware | `isitblocked.org` | The name does not exist |

With a DNS server that does not filter, the device got the real addresses of all four names. With each of the four services, it still got the real address of `example.com`.
