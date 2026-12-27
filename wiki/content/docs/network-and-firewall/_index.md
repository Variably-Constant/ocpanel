---
title: Network And Firewall
weight: 5
---

These pages explain which data a device sends through the VPN, and which computers a device can connect to.

When a connected device sends data, these steps happen in this order:

1. **The device chooses the way.** At the sign-in, the server has given the device a list of networks. With a full tunnel, the device sends all data through the VPN. With a split tunnel, it sends only the data for the networks in the list. All other data uses the device's own internet connection.
2. **The server checks the sender.** It drops data that does not come from the VPN address of this device.
3. **The firewall checks your rules.** It uses the first rule that matches. The rule allows or denies the connection. If no rule matches, the firewall denies the connection.
4. **The server passes the data on**, to your network, to the internet, to another connected site, or into an IPsec tunnel.

Before a device can open a website, it asks a DNS server for the address of the name. You choose the DNS servers for your users. A filtering service there can block unwanted names.

{{< cards >}}
  {{< card link="tunnel-only-some-networks/" title="Tunnel Only Some Networks" subtitle="Choose which data the devices send through the VPN." >}}
  {{< card link="control-what-vpn-clients-reach/" title="Control What VPN Clients Can Connect To" subtitle="Write firewall rules for users, groups, networks and domain names." >}}
  {{< card link="connect-sites-through-the-vpn/" title="Connect Sites Through The VPN" subtitle="Connect a whole network, such as a branch office, through a router with OpenConnect." >}}
  {{< card link="connect-a-gateway-with-ipsec/" title="Connect A Gateway With IPsec" subtitle="Connect a network behind a FortiGate, UniFi or pfSense, or a network at AWS, Azure or Google Cloud." >}}
  {{< card link="filter-dns-with-nextdns-or-control-d/" title="Filter DNS" subtitle="Block malware, advertising or adult content." >}}
  {{< card link="hand-clients-a-proxy-auto-config-file/" title="Give Clients A Proxy Auto-config File" subtitle="Tell the browsers of your users which proxy to use." >}}
  {{< card link="use-a-dynamic-dns-name/" title="Use A Dynamic DNS Name" subtitle="Run the server on an internet connection whose address changes." >}}
{{< /cards >}}
