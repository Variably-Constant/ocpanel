---
title: Filter DNS With NextDNS Or Control D
weight: 4
---

VPN clients use the DNS servers the VPN server pushes to them. When a client sends every query through the tunnel, as a full tunnel does and **Send every DNS query through the tunnel** makes a split tunnel do, its queries leave through the server. Point those servers at NextDNS or Control D and every connected client gets that service's filtering, wherever it is.

The servers are **DNS servers** on the **DNS** tab of **Settings**, which writes ocserv.conf's `dns` lines. ocserv pushes plain DNS addresses, so the services' encrypted DNS, over HTTPS or TLS, is not used between the client and the service: the queries travel inside the VPN tunnel to the server, and from there to the service. With **Domains resolved through the VPN only** set, only those domains use the servers, so only they are filtered.

## NextDNS

NextDNS knows a profile's queries by the address they come from. Every client's queries reach NextDNS from the server's public address, so you link that address to the profile.

1. Make a NextDNS profile and open its **Setup** tab.
2. Under **Linked IP**, note the two DNS servers, and link the server's public address by opening the link-ip URL shown there from the server, for example with `curl -L` on the host.
3. Set **DNS servers** to the two addresses and save.
4. Connect a client and open `https://test.nextdns.io` in its browser: it reports `"status": "ok"` and, as `"profile"`, your profile's fingerprint, a value NextDNS gives each profile beside its ID. With `curl`, give `-L`: the page answers with a redirect to a one-off address under `test.nextdns.io`.

When the server's public address changes, the link must follow it: open the link-ip URL again after each change, or give NextDNS the server's [dynamic DNS name](../use-a-dynamic-dns-name/) under **Linked IP**. Each profile also has two IPv6 DNS servers that name the profile themselves, with no address to link; they need the server to reach IPv6.

## Control D

Control D's free resolvers filter without an account. Pick a filter and set both of its addresses as **DNS servers**:

| Filter | DNS servers |
|---|---|
| Malware | `76.76.2.1, 76.76.10.1` |
| Ads and tracking | `76.76.2.2, 76.76.10.2` |
| Social | `76.76.2.3, 76.76.10.3` |
| Family friendly | `76.76.2.4, 76.76.10.4` |

Control D lists more filters, and each one's IPv6 addresses, on its [free DNS page](https://docs.controld.com/docs/free-dns). Connect a client and look up `verify.controld.com`: through Control D it answers `147.185.34.1`.

A Control D account's own resolver answers plain DNS only for the addresses the account authorizes; see Control D's [legacy DNS page](https://docs.controld.com/docs/legacy-resolver). That setup follows Control D's documentation and was not tested here.

## What was tested

On a test host, with clients connected through the VPN:

- Control D's Ads and tracking resolvers: the clients got `76.76.2.2` and `76.76.10.2`, `verify.controld.com` answered `147.185.34.1`, and `doubleclick.net` answered `0.0.0.0` through them but real addresses through Control D's unfiltered resolver.
- NextDNS: a profile made without an account, with the server's public address linked, got the profile's two servers, and `https://test.nextdns.io` reported `"status": "ok"` with the fingerprint NextDNS's API gives for that profile.
