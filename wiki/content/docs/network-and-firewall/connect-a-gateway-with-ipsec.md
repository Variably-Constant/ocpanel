---
title: Connect A Gateway With IPsec
weight: 4
---

An IPsec tunnel is a permanent, encrypted connection between two networks. With it, your VPN users can use a network behind another gateway, for example a FortiGate in your office or a network at AWS. The computers in that network do not need any software.

This works with FortiGate, UniFi, pfSense, AWS, Azure, Google Cloud, and every other gateway that supports IKEv2. If your router can run OpenConnect, you can also [connect it as a VPN user](../connect-sites-through-the-vpn/), which needs fewer settings.

The program strongSwan creates the tunnel. You do not have to configure strongSwan, because ocpanel does this for you. If the tunnel is interrupted, ocpanel starts it again.

## Before you begin

- **Open two ports.** The gateway sends data to UDP ports 500 and 4500 of your server. In Docker, publish both ports: add `"500:500/udp"` and `"4500:4500/udp"` to `ports` in `docker-compose.yml`. On a Linux host, open both ports in the firewall of the computer, and allow the traffic from the network behind the gateway. [Ports And Connections](../ports/#open-a-port-in-the-firewall-of-a-linux-host) shows the commands. If your server is behind a router, forward both ports in the router to the server.
- **Check your networks.** The network behind the gateway must have different addresses than your VPN, than the networks of this server, and than your other sites. Two networks with the address 192.168.1.0/24, for example, cannot be connected.
- **Check the Linux kernel.** It must support XFRM interfaces (`CONFIG_XFRM_INTERFACE`). The kernel of Ubuntu 24.04 does. The kernels of Unraid and of the Windows Subsystem for Linux do not. If the kernel does not support them, the tunnel does not start, and its page shows this reason.
- **Install strongSwan on a Linux host.** The Docker image already contains it.

  | Distribution | Commands |
  |---|---|
  | Debian 13, Ubuntu 24.04 and Ubuntu 26.04 | `sudo apt install charon-systemd` |
  | Fedora, and RHEL and AlmaLinux with EPEL | `sudo dnf install strongswan`<br>`sudo systemctl enable --now strongswan` |
  | Alpine | `apk add strongswan strongswan-openrc`<br>`rc-update add charon`<br>`rc-service charon start` |

  To use post-quantum keys in the tunnel, you need strongSwan 6 or later. Of these systems, only Ubuntu 24.04 has an older version, so its tunnels use classical keys.

## 1. Add the tunnel in the panel

Open the page **Sites**, and select **Add a tunnel** on the card **IPsec tunnels**. Fill in the form:

| Field | What to enter |
|---|---|
| **Name** | A name for the tunnel, such as `Head office`. |
| **Gateway** | The maker of the gateway. The panel then shows you the settings for the gateway with the names that this maker uses. |
| **Address of the gateway** | Its public address or DNS name, such as `203.0.113.7` or `fw.example.com`. If the address changes and the gateway has no DNS name, leave the field empty. The gateway must then start the tunnel, and you have to enter an ID. |
| **ID of the gateway** | The name with which the gateway signs in, such as `fw.example.com`. If this is its public address, leave the field empty. |
| **Networks behind the gateway** | The networks that your users should be able to use, with one network on each line, such as `10.20.0.0/16`. |
| **Started by** | Usually **This server**. It starts the tunnel immediately, and again after each interruption. Choose **The gateway** if your server cannot connect to the gateway, for example because the gateway is behind a router that forwards no ports. |
| **Sign-in** | A pre-shared key, which is a password that you enter on both sides, or [certificates](#sign-in-with-certificates). If you leave **Pre-shared key** empty, the panel creates a safe key. |

Select **Add**. The page of the tunnel opens and shows the new key once. Copy the key for the next step.

## 2. Set up the gateway

The page of the tunnel has the section **Settings of the gateway**. It lists every value that you have to enter in the gateway. The following sections explain where the fields are, and what else you have to do.

![The section Settings of the gateway for a FortiGate. It has the same groups and names as the pages of the FortiGate, and the value for each field](/images/panel/ipsec-tunnel.png?box=40,895,2020,1970)

### FortiGate {#fortigate}

1. Under **VPN**, create a custom IPsec tunnel with the values from the list. The name can have at most 15 characters.
2. Add a static route for the networks of the VPN. Choose the tunnel as its interface.
3. Add a second static route for the same networks. Choose **Blackhole** as its interface, and set the distance to 254. The FortiGate then does not send this data to the internet while the tunnel is interrupted.
4. Add two firewall policies: one from your internal interface to the tunnel, and one from the tunnel to your internal interface.

### UniFi {#unifi}

1. Create a site-to-site VPN of the type IPsec with the values from the list.
2. Change **Encryption** and **Hash** for both phases. UniFi begins with AES-128 and SHA1. ocpanel does not accept SHA1, because it is no longer safe.

The UniFi gateway adds its routes and firewall rules itself. If the gateway is behind another router, enter its public address in **Local Authentication ID**.

### pfSense {#pfsense}

With pfSense, both ends of the tunnel need an address in a small separate network.

1. Choose a /30 network that you do not use, such as `10.6.106.0/30`. On the page of the tunnel in ocpanel, select {{< ui "Change" >}}, and open **More settings**. In **Address of this server in the tunnel**, enter the second address of this network, such as `10.6.106.2/30`. The list then also shows the address for pfSense, `10.6.106.1`.
2. In pfSense, open **VPN > IPsec**, and select **Add P1**. Enter the values from **Phase 1** of the list, and save.
3. Select **Show Phase 2 Entries**, and then **Add P2**. Enter the values from **Phase 2**, save, and apply the changes.
4. Open **System > Routing**, and set the default gateway to a certain gateway. If it is set to **Automatic**, pfSense may send its internet traffic through the tunnel.
5. Open **Interfaces > Assignments**, and add the new ipsec interface. Open the interface, select **Enable**, save, and apply the changes.
6. Open **System > Routing**, and select the tab **Static Routes**. Add a route for each network of the VPN, through the gateway of the new interface.
7. Open **Firewall > Rules**, and select the tab **IPsec**. Add rules that allow the networks of the VPN.

### AWS {#aws}

1. In the Amazon VPC console, open **Customer gateways**, and select **Create customer gateway**. Enter the public address of your VPN server.
2. Open **Site-to-Site VPN connections**, and select **Create VPN connection**. Choose the virtual private gateway or the transit gateway of your network, and the new customer gateway. Then choose **Static** routing, and enter the networks of the VPN.
3. AWS creates two tunnels. Set the options of both tunnels to the values from the list, and remove all other choices. Otherwise, AWS uses the weakest encryption that both sides allow.
4. If you use a virtual private gateway, open the route table of your network, and turn on route propagation. You can also add the routes to the networks of the VPN yourself.
5. Allow the networks of the VPN in the security groups of your instances.

Each of the two tunnels has its own address and its own pre-shared key. In ocpanel, enter the address of the first tunnel in **Address of the gateway**, and the address of the second tunnel in **Second address** under **More settings**. If the first address does not respond, your server uses the second one. AWS creates the keys, unless you enter your own. You can use the keys that ocpanel has created.

### Azure {#azure}

1. Create a local network gateway. Enter the name or the address of your VPN server, and enter the networks of the VPN as the address space.
2. Open your virtual network gateway, select **Connections**, and then **Add**. Choose **Site-to-site (IPSec)** and the new local network gateway, and enter the values from the list.
3. Set the IPsec/IKE policy of the connection to **Custom**, with the values from the list. The default policy of Azure uses Diffie-Hellman group 2, which ocpanel does not accept, because it is no longer safe. Gateways of the type Basic do not have this setting, so you cannot use them.

### Google Cloud {#google}

1. Open **VPN**, and select **Create VPN connection** and then **Classic VPN**. ocpanel cannot use an HA VPN, because it needs the protocol BGP.
2. Give the gateway an external IP address. Enter this address in ocpanel in **Address of the gateway**.
3. Enter the values from the list for the tunnel. Google Cloud adds the routes itself.
4. Add a firewall rule that allows the networks of the VPN.

If the networks change later, you have to delete the tunnel in Google Cloud and create it again.

### Another IKEv2 gateway {#other}

The gateway must support IKEv2, AES with 128 or 256 bits, SHA-256 or a longer hash, and one of the Diffie-Hellman groups 14, 15, 16, 19, 20, 21 or 31. The list shows the safest choice for each value.

Gateways use one of two methods to choose which data goes into a tunnel:

- **Route-based**: The routes of the gateway choose the data. ocpanel expects this method.
- **Policy-based**: Both sides have the same list of networks. If your gateway works like this, turn on **Name the networks at both ends** under **More settings** in ocpanel.

## 3. Allow the connections

At first, the firewall of ocpanel blocks connections between your VPN users and the network behind the gateway. Add these rules on the page **Firewall**, above the rule that prevents connections between VPN clients:

- A rule **from** your users or a group **to** the network behind the gateway.
- A rule **from** this network **to** your users, if computers behind the gateway should also open connections.

[Control What VPN Clients Can Connect To](../control-what-vpn-clients-reach/#add-a-rule) explains how to add a rule. If your users have a [split tunnel](../tunnel-only-some-networks/), the first rule also tells their devices to use the VPN for this network.

## 4. Check the tunnel

The page of the tunnel shows its state:

![The section State of a connected tunnel with the addresses of both gateways, the encryption of both phases, and the traffic](/images/panel/ipsec-tunnel.png?box=40,240,2020,872)

| State | Meaning |
|---|---|
| **Connected** | The tunnel works. |
| **Connecting** | Your server is starting the tunnel. |
| **Waiting for the gateway** | The gateway has to start the tunnel, and it has not done this yet. |
| **Down** | The tunnel does not work. The page shows the reason. |
| **On the primary** | This server is a replica in a failover cluster. Only the primary connects the tunnels. |
| **Off** | An admin has turned the tunnel off. |

To test the connection, send a ping from a computer behind the gateway. The last entry in the list of settings contains the address for this test.

If the tunnel is down, look for the reason in this table:

| Reason on the page | What to do |
|---|---|
| The gateway does not respond on UDP ports 500 and 4500. | Check the address of the gateway. Check that both ports are open on both sides. |
| The gateway refuses this server's sign-in, or signs in with another key or ID. | Enter the pre-shared key again on both sides. Then compare the IDs on both sides. |
| The two ends have no ciphers in common. | Set the encryption of the gateway to the values from the list. |
| The two ends name different networks for the tunnel. | Turn on **Name the networks at both ends** for a policy-based gateway, and turn it off for a route-based one. |
| The gateway's certificate is not from the CA saved here, has expired or was revoked. | Enter the correct CA certificate in ocpanel, or give the gateway a new certificate. |
| This server's kernel refuses the tunnel's keys. | Use a Linux kernel that supports IPsec, or choose other ciphers. |

If the gateway stops responding, ocpanel notices this after about 24 seconds. It tries to start the tunnel again after 5, 10, 20 and 40 seconds, and then once a minute. If a tunnel is down for one minute, admins who have turned on the topic **IPsec tunnels** get an [alert](../get-alerts/).

## Sign in with certificates {#sign-in-with-certificates}

With certificates, the two sides do not need a common password. FortiGate, pfSense, AWS and Azure support this. UniFi and Google Cloud support only a pre-shared key.

1. In the form of the tunnel, choose one of these two options in **Sign-in**:
   - **Certificates, this server's made by ocpanel**: Enter the name of your server in **ID of this server**, such as `vpn.example.com`. ocpanel creates a certificate for this name and a certificate authority (CA) for this tunnel. Both are valid for ten years. Download the certificate of the CA from the page of the tunnel, and import it into the gateway.
   - **Certificates, this server's your own**: Paste your certificate, the certificates of its CA, and its private key, all in the format PEM.
2. In **CA certificate of the gateway**, paste the certificate of the CA that has issued the certificate of the gateway.
3. In **ID of the gateway**, enter the name from the certificate of the gateway.

For AWS, you need the second option with a certificate from AWS Private CA. AWS accepts no other certificates.

The dashboard shows a message when a certificate ends in less than 30 days.

## More settings

Most tunnels do not need these settings.

| Setting | Explanation |
|---|---|
| **ID of this server** | Your server normally signs in with its public address. Enter a name here if your server has only a private address, or if the gateway expects a name. Enter the same name in the gateway. |
| **Second address** | For a gateway with two addresses, as at AWS. Your server uses the second address when the first one does not respond. The second address has its own pre-shared key and its own ID. |
| **Address of this server in the tunnel** | For a gateway that needs an address on both sides, such as pfSense. Enter the address with the size of the network, such as `10.6.106.2/30`. |
| **Networks at this server** | Normally, the gateway sends only data for the VPN clients into the tunnel. Enter other networks here, for example `10.10.0.0/24` if the gateway should also use the network of another site. |
| **Largest packet** | Change this if small pages load through the tunnel, but large downloads stop. Enter a number from 1280 to 1500. Without a value, it is 1390 bytes. |
| **Ciphers of the first phase** and **of the second** | Change these only if the gateway cannot use the methods from the list. Write them as strongSwan does, such as `aes256-sha256-modp2048`, with commas between them. |
| **Name the networks at both ends** | For a policy-based gateway. Both sides must have the same list of networks. |
| **Beyond the VPN** | Turn this on if the network behind the gateway should use the internet through your server. |

## Change, turn off or remove a tunnel

Use the buttons at the top right of the page of the tunnel:

![The top of the page of a tunnel. The four buttons Turn off, Change, New pre-shared key and Remove are marked](/images/panel/ipsec-tunnel.png?box=40,30,2045,235&mark=1651,128,2007,208)

| Button, from left to right | What the button does |
|---|---|
| {{< ui "Turn off" >}} | Ends the tunnel. The settings stay, and you can turn it on again. |
| {{< ui "Change" >}} | Opens the form again. If you leave the key empty, the saved key stays. The tunnel starts again with the new settings. |
| **New pre-shared key** | Creates a new key and shows it once. The tunnel does not work until you have entered the key in the gateway too. |
| **Remove** | Ends the tunnel and deletes its settings and keys. You have to remove the settings in the gateway yourself. |

The audit log contains every change, but never a key.

## Limits

- Computers in the network of your VPN server cannot open connections into a tunnel. Only VPN clients and other sites can do this.
- In a failover cluster, only the primary connects the tunnels. Users who are connected to the replica cannot use the networks behind a gateway.
- ocpanel does not support dynamic routing (BGP and OSPF), the older protocol IKEv1, and tunnels that connect two networks at layer 2.
- On a Linux host, strongSwan is a separate service. If you stop ocpanel, the tunnels stay connected.

ocpanel stores the tunnels and their keys in the file `panel/ipsec.json` in the data folder. Only root can read this file. A [backup](../back-up-and-restore-the-server/) includes it.
