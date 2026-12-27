---
title: Ban And Block Addresses
weight: 2
---

The server can refuse connections from an address in two ways, with a ban or with a block:

| | Ban | Block |
|---|---|---|
| Who makes it | The VPN server ocserv, after several wrong passwords from one address. | You, or the panel after ocserv banned the same address several times. |
| How long it lasts | 5 minutes, unless you change the setting. | As long as you choose. A block that the panel makes lasts a day the first time. |
| What it closes | The VPN. | The VPN, the admin panel, the user portal and the metrics. |

The page **Bans** in the panel shows both. The bans are at the top (1), and the blocks are below them (2):

![The page Bans with the banned addresses, the addresses that have collected points, and the blocklist of the firewall](/images/panel/bans.png?mark=33,270,992,682,1&mark=33,748,1981,1348,2)

## Lift a ban

A user who mistyped their password too often cannot connect for a few minutes, even with the correct password. To let the user connect again immediately:

1. In the panel, open **Bans**.
2. In the row of the user's address, select **Unban**.

   ![The card Banned addresses with two addresses, their points and the time left. The button Unban in the first row is marked](/images/panel/bans.png?box=20,255,1005,695&mark=896,478,964,546,2)

This also removes the points that the address collected for wrong passwords.

## Block an address or a network

1. In the panel, open **Bans** and go to the card **Firewall blocklist**.
2. Enter an address, such as `203.0.113.250`, or a network, such as `203.0.113.0/24`.
3. Choose how long the block lasts, and select {{< ui "Block" >}} to the right of it.

The firewall then drops all connections from this address or network to the VPN, the panel and the portal. VPN sessions from there end.

- **In Docker**, a block closes every port of the container.
- **On a Linux host**, a block closes only the ports of ocserv and ocpanel. Other services on the host, such as SSH, are not affected.

If a block has an end and you want it to stay until you remove it, select **Keep blocked until lifted** in its row. To remove a block, select **Lift the block**. The panel refuses to block your own address and the server's own addresses, because you would lock yourself out.

Behind a load balancer, the firewall sees only the address of the load balancer. A client with a blocked address can then still open a connection, but the VPN server refuses its session.

## Change when ocserv bans an address

ocserv gives an address points for each wrong password and for each connection. When the address has too many points, ocserv bans it. To change the numbers, open **Settings** in the panel and select the tab **Bans**:

| Setting | Default | Variable in Docker | Line in `ocserv.conf` |
|---|---|---|---|
| **Ban an address at** | 80 points | `MAX_BAN_SCORE` | `max-ban-score` |
| **Points for a wrong password** | 10 points | `BAN_POINTS_WRONG_PASSWORD` | `ban-points-wrong-password` |
| **Ban for** | 300 seconds | `BAN_TIME` | `ban-time` |
| **Forget points after** | 1200 seconds | `BAN_RESET_TIME` | `ban-reset-time` |

Each connection adds 1 point.

### Addresses that ocserv does not ban

ocserv never refuses clients in the server's own network, such as other computers in the same office network. It lists such an address as banned after too many wrong passwords, but clients with this address can still connect. The page **Bans** shows the label **Not refused** beside the address. If you want to keep the address out, [block it in the firewall](#block-an-address-or-a-network).

This is important if the server does not see the real addresses of the clients. For example, some Docker installations replace the address of each client with the address of the Docker gateway, such as `172.17.0.1`. To ocserv, all clients then seem to be in its own network, and bans do not work. Country rules, location checks and the protection against password attacks cannot distinguish the clients either.

If all VPN clients of the last 24 hours came from one address like this, the card **Needs attention** on the dashboard shows it. The documentation of your Docker installation or of your router explains how you keep the addresses of the clients.

## Change when the panel blocks an address

When ocserv bans the same address 3 times within 24 hours, the panel blocks the address for 24 hours. If the panel blocks the address again within 7 days after that block ended, the new block lasts twice as long. A block of the panel lasts at most 30 days.

You can change these numbers with [variables](../change-a-setting/#with-a-variable):

| Variable | Default | Meaning |
|---|---|---|
| `PANEL_BLOCK_AFTER_BANS` | 3 | How many bans lead to a block. |
| `PANEL_BLOCK_WINDOW_HOURS` | 24 | The number of hours within which the bans must happen. |
| `PANEL_BLOCK_HOURS` | 24 | How many hours the first block lasts. |
| `ATTACK_LONGEST_BLOCK_DAYS` | 30 | How many days the longest block lasts. |
| `ATTACK_LOCKS_DOUBLE` | true | Whether each new block lasts twice as long as the block before it. |

Bans and blocks work against a single address that tries many passwords. In an attack from many addresses, each address tries only a few passwords and is never banned. [Stop Password Attacks](../stop-password-attacks/) explains the protection against such an attack.

## Without the panel

These commands show the banned addresses, show the addresses that have points, and lift the ban of one address:

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker exec openconnect occtl show ip bans
docker exec openconnect occtl show ip ban points
docker exec openconnect occtl unban ip 203.0.113.250
```
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo occtl show ip bans
sudo occtl show ip ban points
sudo occtl unban ip 203.0.113.250
```
{{< /tab >}}
{{< /tabs >}}

Only the panel can make blocks. If you do not use the panel, block an address in the firewall of the host.
