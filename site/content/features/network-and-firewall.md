---
title: Network and firewall
weight: 2
icon: wall
description: Firewall rules for VPN users, groups and domain names, split tunnels, connected branch offices, IPsec tunnels and DNS filters for an OpenConnect VPN server.
line: Decide which data goes through the VPN and who can connect to which computer. Connect other networks to it.
lede: You choose which data the devices send through the VPN, and which computers your users can connect to. You can also connect other networks, such as a branch office or a network at a cloud provider.
features:
  - id: firewall
    title: Firewall rules
    text: |
      All rules are in one list. When a device opens a connection through the VPN, the firewall goes through the list from top to bottom and uses the first rule that matches. If no rule matches, the firewall blocks the connection.

      A rule can apply to a user, a group, a network, a single device or a domain name, and to services such as web or SSH. You can limit a rule to certain days and hours, and you can choose a day after which the rule no longer applies. If you give networks, devices and services a name, you can use this name in all rules.

      When you change the rules, the panel first saves your changes as a draft. The firewall uses them only after you have applied the draft. The panel counts how often each rule matches. A rule can also write each match to the live events, with the name of the user.
    shot:
      name: firewall
      alt: The Firewall page with the protected rules at the top and the list of rules below, each of which allows or denies connections
    needs:
      - The server needs the firewall program nftables, which the ocpanel package installs. If the Linux kernel does not support nftables, ocpanel uses the older programs iptables and ipset.
    limits:
      - At the start, a rule allows VPN clients to connect to everything except each other. Add your own rules first, and then turn off this rule.
      - On a Linux host, your own firewall is still responsible for all traffic that has nothing to do with the VPN, and for connections from VPN clients to other services on the same computer.
    docs:
      - page: network-and-firewall/control-what-vpn-clients-reach/
        text: Control what VPN clients can connect to
  - id: domain-names
    title: Domain names in rules
    text: |
      The addresses of a service on the internet can change at any time. A rule can therefore contain a name, such as `files.example.com`, or all names of a domain, such as `*.example.com`.

      For a single name, ocpanel looks up the addresses once a minute. For all names of a domain, there is no list that ocpanel could look up. ocpanel therefore reads the replies that your DNS servers send to the VPN clients, and adds each address to the rule before the client gets the reply. The rule therefore already applies to the first connection.
    needs:
      - If a rule should apply to all names of a domain, the Linux kernel of your server must support packet queues. If it does not, the panel shows a message.
    limits:
      - Several websites can have the same address. A rule for one of them then applies to all of them.
      - A rule for all names of a domain works only for devices that use the DNS servers of the VPN. ocpanel cannot read encrypted DNS, such as DNS over HTTPS.
    docs:
      - page: network-and-firewall/control-what-vpn-clients-reach/#use-a-domain-name-in-a-rule
        text: Use a domain name in a rule
  - id: tunnels
    title: Full tunnel and split tunnel
    text: |
      With a full tunnel, a device sends all its data through the VPN. This protects all its connections, for example in a public Wi-Fi network. With a split tunnel, the device sends only the data for certain networks through the VPN. It uses its own internet connection for everything else, so your server needs less bandwidth.

      You can choose this for the whole server, for a group or for a single user. You can also turn on a setting with which the server blocks all data for other networks.
    shot:
      name: group-routes
      alt: The settings of a group with two networks that its members use through the VPN, and the setting that drops all other traffic
    limits:
      - With a split tunnel, websites see the user's own public address. The network in which the device is can see which servers on the internet the device connects to.
    docs:
      - page: network-and-firewall/tunnel-only-some-networks/
        text: Tunnel only some networks
  - id: sites
    title: Branch offices through a router
    text: |
      You can connect a whole network to your VPN, for example a branch office or a home network. Only the router of this network runs a VPN client, and it signs in like a user. All computers behind the router can then use the connection, and your VPN users can connect to these computers.

      With your firewall rules, you choose who can connect to this network. If these users have a split tunnel, the server adds the network to their tunnel automatically.
    shot:
      name: sites
      alt: The Sites page with two connected networks and the state of their connections
    needs:
      - You need a router, or another computer in this network, on which you can install the VPN client OpenConnect.
    docs:
      - page: network-and-firewall/connect-sites-through-the-vpn/
        text: Connect sites through the VPN
  - id: ipsec
    title: IPsec tunnels
    text: |
      If the other network already has a gateway, ocpanel connects it with an IPsec tunnel. This works with FortiGate, UniFi and pfSense, with networks at AWS, Azure and Google Cloud, and with every other gateway that supports IKEv2. The two sides identify each other with a shared key or with certificates.

      The program strongSwan creates the tunnel, and ocpanel configures strongSwan for you. The page of each tunnel lists the settings that you have to enter at the gateway. If a tunnel does not work, the page shows the reason.

      If the gateway stops responding, ocpanel notices this after about 24 seconds and starts the tunnel again. If a tunnel is down for a minute, admins can get a message.
    shot:
      name: ipsec-tunnel
      alt: The page of an IPsec tunnel to a head office with its state and the settings for the gateway at the other end
      height: 1985
    needs:
      - The other gateway must support IKEv2. This is the protocol with which both sides set up the tunnel.
      - The Linux kernel of your server must support XFRM interfaces. The kernel of Unraid does not. On a Linux host, you also have to install the program strongSwan. The Docker image already contains it.
    limits:
      - Only VPN clients and other connected networks can open connections into a tunnel. The computers in the network of your server cannot.
      - ocpanel does not support dynamic routing with BGP or OSPF, the older protocol IKEv1, and tunnels that connect two networks at layer 2.
      - In a failover cluster, only the primary connects the tunnels.
    docs:
      - page: network-and-firewall/connect-a-gateway-with-ipsec/
        text: Connect a gateway with IPsec
  - id: dns
    title: DNS servers and filters
    text: |
      You choose the DNS servers for all users, for a group or for a single user. The devices can send all their DNS queries through the VPN, so that the network of a hotel can neither see nor change them.

      You can also choose a service that filters names, such as NextDNS, Control D, Cloudflare or Quad9. Websites with malware, advertising or adult content then do not open on the devices, wherever the users are.
    limits:
      - A device can use another DNS server on its own. The manual describes firewall rules that prevent this.
      - Between your server and the filtering service, the queries are not encrypted.
    docs:
      - page: network-and-firewall/filter-dns-with-nextdns-or-control-d/
        text: Filter DNS
  - id: web-proxy
    title: Web proxy
    text: |
      Some companies use a web proxy, which opens websites for the browsers of the employees. Your VPN server can send each VPN client the address of a proxy auto-config file. This file tells the browser for which websites it uses the proxy. Each user or group can get a different file.
    limits:
      - Only Cisco Secure Client and AnyConnect use this address. With OpenConnect, users have to enter the proxy in the settings of the system or the browser.
    docs:
      - page: network-and-firewall/hand-clients-a-proxy-auto-config-file/
        text: Give clients a proxy auto-config file
  - id: dynamic-dns
    title: Dynamic DNS
    text: |
      The public address of a home internet connection can change at any time. ocpanel finds out the public address of your server every 5 minutes, for IPv4 and IPv6. If the address has changed, it updates the DNS name at Cloudflare or DuckDNS.

      ocpanel can also warn you when the name points to the wrong address. VPN clients can look up the name again when they have lost the connection.
    needs:
      - You need a DNS name at Cloudflare or DuckDNS. If your router already updates the name, you can use only the warning.
    docs:
      - page: network-and-firewall/use-a-dynamic-dns-name/
        text: Use a dynamic DNS name
---

When a connected device sends data, these steps happen in this order:

1. **The device chooses the way.** At the sign-in, the server has given the device a list of networks. The device sends the data for these networks through the VPN.
2. **The server checks the sender.** It drops data that does not come from the VPN address of this device.
3. **The firewall checks your rules.** It uses the first rule that matches.
4. **The server passes the data on** to your network, to the internet, or to another connected network.
