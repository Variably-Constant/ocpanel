---
title: Connect Sites Through The VPN
weight: 3
---

A site is a whole network that is connected to your VPN, for example a branch office or a home network. Only the router of the site runs a VPN client. All computers behind this router can then use the connection, and your VPN users can connect to these computers.

This page is for routers on which you can install OpenConnect. If you have a FortiGate, a UniFi gateway, pfSense or a network at a cloud provider, read [Connect A Gateway With IPsec](../connect-a-gateway-with-ipsec/).

The example connects a branch office with the networks 10.10.0.0/24 and 10.10.1.0/24. Its router signs in as the VPN user `branch-office`.

## 1. Create a user for the site

1. [Add a VPN user](../manage-users/#add-a-user) for the router. Each site needs its own user.
2. On the page **VPN users**, select the name of this user.
3. On the tab **Addresses and routes**, enter the networks of the site in **Site-to-site networks behind this user**, with one network on each line.
4. Select **Save these settings** at the bottom of the tab. The change applies the next time the router connects.

![The lower part of the tab Addresses and routes. The field Site-to-site networks behind this user contains two networks. The field and the button to save are marked](/images/panel/site-networks.png?box=20,885,1995,1475&mark=1497,994,1945,1108,3&mark=67,1344,151,1428,4)

The networks must not overlap with the VPN network, with the networks of the server, or with the networks of another site. The panel refuses such a network.

Without the panel, write the networks into the [file of the user](../change-settings-for-a-group-or-user/#without-the-panel):

```text
iroute = 10.10.0.0/24
iroute = 10.10.1.0/24
```

## 2. Connect the router

1. Install OpenConnect on the router of the site, and connect with the new user. The [onboarding kit](../manage-users/#add-a-user) of the user contains the complete command.
2. Turn on IP forwarding on the router. The router then passes data between its own network and the VPN.
3. Make sure that the computers of the site send their data for the VPN to this router. If the router is their default gateway, you do not have to change anything.

Only one router can connect with this user at a time.

If your server uses a full tunnel, the router sends all data into the VPN, including the internet traffic of the site. The computers of the site can then use the internet only after you have done step 4.

## 3. Allow the connections

At first, the firewall blocks connections between the site and your other VPN users. Add rules on the page **Firewall**, as described in [Control What VPN Clients Can Connect To](../control-what-vpn-clients-reach/#add-a-rule):

- To let users connect to the site, add a rule **from** the users or a group **to** the network of the site.
- To let the computers of the site connect to something else, add a rule **from** the network of the site **to** that network.

Put these rules above the rule that prevents connections between VPN clients, and select {{< ui "Apply" >}}.

A rule allows connections in one direction. The replies are always allowed. If both sides must be able to open connections, add two rules.

If you remove a rule, connections that are already open stay open until they end. If you want them to end immediately, set the **Last day** of the rule to a past day instead.

The page **Sites** shows all sites, their networks, and whether they are connected:

![The page Sites with two sites, their networks, whether they are connected, and whether they can use other networks](/images/panel/sites.png)

## 4. Let the site use your network and the internet

Without this step, the computers of the site can connect only to VPN users and to other sites. If they should also use the network of your server or the internet, open the page **Sites**, and select **Turn on** under **Beyond the VPN** in the row of the site. The rules on the page **Firewall** still apply.

The data of the site then leaves the server with the address of the server, so that the replies find the way back:

- **Docker**: The container does this if the variable `NAT` is `true`, which is the default. With `NAT=false`, the data keeps the addresses of the site. Your router then needs a route for these addresses to the container.
- **Linux host**: ocpanel does this for the networks of the sites. For the VPN network itself, ocpanel does it if you set **Translate client addresses (NAT)** to **On**, as [First Steps](../first-steps/) describes.

Without the panel, stop ocpanel, and add the user of the site under `egress` in the file `panel/site-rules.json` in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual). Then start ocpanel again:

```json
{
  "rules": [],
  "egress": ["branch-office"]
}
```

## With a split tunnel

If your users have a [split tunnel](../tunnel-only-some-networks/), their devices must also send the data for the networks of the site through the VPN. ocpanel sets this up for you. When you add a rule that allows users to connect to a site, ocpanel adds the networks of the site to the lists of these users. The router of the site also gets the networks to which it may connect. Each device gets the new list the next time it connects.

ocpanel writes these networks at the end of the settings files of the users and groups, below a comment. Do not change these lines, because ocpanel writes them again after each change.

## Problems

- **A site can connect to everything.** This happens if you have removed the rule that prevents connections between VPN clients, or if you have set `CLIENT_TO_CLIENT=true` in Docker. The rule **Allow every VPN client to anywhere** then includes the sites. Replace this rule with rules that allow only what you want.
- **The page Firewall shows a warning about the kernel.** The Linux kernel of your server cannot check from which client data comes. Rules that allow only certain users or networks then do not open anything.
