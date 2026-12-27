---
title: How The Parts Work Together
weight: 1
---

A VPN server with ocpanel consists of several parts. This page explains what each part does, and what happens when a device connects.

{{< server-parts >}}

## The parts

| Part | What this part does |
|---|---|
| **ocserv** | The VPN server. VPN clients such as OpenConnect and Cisco Secure Client connect to it. ocserv checks the password or the certificate of each user, gives each device an address in the VPN, and passes on the data of the devices. |
| **Admin panel** | A website for the people who run the server. It shows who is connected and what happens on the server. You add users and change settings there. |
| **User portal** | A website for the people who use the VPN. Users find out there how to connect a device, change their password, and open apps in the browser. The user portal is off until you turn it on. |
| **Firewall** | Rules that ocpanel adds to the firewall of the operating system. They control which computers a VPN client can connect to. They also block the addresses of attackers. |

The admin panel, the user portal and the firewall are parts of ocpanel. ocserv is a separate program. The Docker image also contains strongSwan, which connects IPsec tunnels to other networks, and Suricata, which looks for attacks in the traffic. On a Linux host, you install these two programs from your distribution if you want to use them.

## What happens when a device connects

1. The VPN client on the device opens a connection to the server. The firewall refuses the connection if the address of the device is blocked, or if the address is in a country that you have blocked.
2. ocserv checks who the user is. Depending on your settings, the user enters a password, sends a certificate, or signs in at an identity provider. With two-factor login, ocserv also asks for a code.
3. ocpanel checks whether this user may connect now. If you have set up these features, it refuses the user when:
   - the user has used up a data allowance, or the user's last day has passed
   - the place of the sign-in is very unusual for this user
   - the device does not meet the rules of your company
4. The device gets an address in the VPN, the DNS servers, and a list of networks. The list tells the device which data it sends through the VPN. With a full tunnel, the device sends all its data through the VPN. With a split tunnel, it sends only the data for the networks that you have chosen.
5. From now on, the firewall checks every new connection that the device opens through the VPN. It allows or blocks the connection according to your rules.

The page **Live events** in the panel shows the sign-ins as they happen. If the server has refused a device, you also see the reason there.

## Two connections for each device

A VPN client first connects over TCP and uses TLS, the same encryption that websites use. Almost every network allows this. The client then opens a second connection over UDP, because UDP is faster. If a network blocks UDP, the client uses only the TCP connection. The VPN then still works, but it is slower.

## Who can open which part

The VPN, the admin panel and the user portal have different ports. You can therefore choose for each part who can open it:

| Part | Who uses this part | The usual choice |
|---|---|---|
| VPN | Your users, wherever they are | Open the port to the internet. |
| Admin panel | Only the people who run the server | Open the port only to your own network. You can also open the panel while you are connected to the VPN. |
| User portal | Your users | Open the port to the internet if your users need the portal while they are not connected to the VPN. |

[Ports And Connections](../ports/) lists all ports.

## Two processes instead of one

ocpanel runs as two processes. The first process shows the admin panel and the user portal in the browser, and has no special rights on the computer. The only private keys that it has are the keys for these HTTPS connections. The second process can read all passwords and keys, and it makes all changes. If an attacker finds a mistake in the first process, the attacker therefore cannot read your passwords and the other keys directly. [Security Model](../security-model/) describes this in detail.

## More than one server

- Two servers can work as a [failover cluster](../set-up-failover/). When the first server fails, the second one takes over.
- You can [manage several servers in one panel](../manage-several-servers/), for example the servers of different offices.
