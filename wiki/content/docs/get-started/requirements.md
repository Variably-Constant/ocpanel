---
title: Requirements
weight: 2
---

You need a computer on which the server runs, and a DNS name for it, such as `vpn.example.com`. The devices of your users must be able to connect to this computer. If your internet connection gets a new address from time to time, use a [dynamic DNS name](../use-a-dynamic-dns-name/).

## System

{{< tabs >}}
{{< tab name="Docker" >}}
You need a Linux computer with Docker or Podman. The processor can be x86-64, ARM64 or ARMv7.

The container needs some rights on the computer, but it does not need `--privileged`. The file `docker-compose.yml` in [Install With Docker](../install-with-docker/) already contains everything from the following lists. You only need these lists if you write your own file, or if you want to know what a setting is for.

### Device

The container needs the device `/dev/net/tun`, because ocserv creates a virtual network card for each connected client. Without this device, the container stops and writes a message to its log.

### Kernel settings

| Setting | Value | What the setting does |
|---|---|---|
| `net.ipv4.ip_forward` | `1` | Lets the container pass on the data of the VPN clients. Without this setting, the container stops. |
| `net.ipv6.conf.all.forwarding` | `1` | Lets the container pass on the IPv6 data of the VPN clients. Without this setting, the VPN clients cannot use IPv6 through the VPN. |
| `net.ipv6.conf.all.disable_ipv6` and `net.ipv6.conf.default.disable_ipv6` | `0` | Turns on IPv6 in the container. The VPN then also protects the IPv6 connections of a device. |

If the computer was started without IPv6 (`ipv6.disable=1`), leave out the three IPv6 settings, and set the variable `IPV6=false`.

### Capabilities

A capability is a single right that a container can have. The container needs these:

| Capability | What the container does with this capability |
|---|---|
| `NET_ADMIN` | Creates the network cards of the clients, loads the firewall, and sets up IPsec tunnels. |
| `NET_RAW` | Uses the older firewall program iptables, on computers without nftables. After a failover, also tells the VPN clients that their old connection has ended, so that they connect again within a few seconds. |
| `NET_BIND_SERVICE` | Opens a port below 1024, such as 443. |
| `SETUID` and `SETGID` | Runs ocserv, Suricata and strongSwan under accounts with few rights. Without these two capabilities, the container stops. |
| `KILL` | Ends VPN sessions, because the process of a session runs under another account. Without this capability, the container stops. |
| `CHOWN`, `FOWNER` and `DAC_OVERRIDE` | Sets the owner of the files in the data folder, so that other accounts cannot read the keys. |

### Options that make the container safer

| Option | What the option does |
|---|---|
| `cap_drop: [ALL]` | Takes away all capabilities that are not in the list above. |
| `read_only: true`, with `tmpfs` for `/run` and `/tmp` | Prevents changes to the files of the image while the container runs. |
| `no-new-privileges:true` | Prevents programs in the container from getting more rights. Leave out this option if you run Podman as root on Ubuntu 24.04. The container could not end VPN sessions there. |

### Linux kernel

For its firewall, the container uses nftables. If the Linux kernel of the computer does not support nftables, the container uses the older iptables instead. The log of the container shows which of the two it uses, in the line that contains `firewall:`.

If your container uses iptables, the computer must load the kernel modules for it, because the container cannot do this itself. Run this command on the computer before you start the container:

```bash
sudo modprobe -a iptable_filter iptable_nat iptable_mangle iptable_raw \
  ip6table_filter ip6table_nat ip6table_mangle ip6table_raw ipt_REJECT ip6t_REJECT \
  xt_conntrack xt_comment xt_mark xt_MASQUERADE xt_multiport xt_NFLOG xt_NFQUEUE xt_set \
  xt_TCPMSS xt_time nfnetlink_log ip_set_hash_ip ip_set_hash_net
```

To load the modules each time the computer starts, write their names into the file `/etc/modules-load.d/openconnect.conf`, one name on each line.
{{< /tab >}}
{{< tab name="Linux host" >}}
| | What is supported |
|---|---|
| **Operating system** | Debian 13, Ubuntu 24.04 and 26.04, Fedora, RHEL and systems based on it such as AlmaLinux, and Alpine 3.24 |
| **Processor** | x86-64, ARM64 and ARMv7 |
| **Service manager** | systemd or OpenRC |
| **VPN server** | ocserv from your distribution. On RHEL, ocserv comes from the EPEL repository. For Debian 13 and Alpine, the ocpanel package repository has an ocserv too. |
| **Firewall** | nftables, which the package installs. If the Linux kernel of the computer does not support nftables, install the older programs iptables and ipset before you set up ocpanel. |

ocserv must already work before you set up ocpanel. If the computer has no ocserv yet, [Set Up ocserv On A New Computer](../set-up-ocserv/) explains each step.

If your users should use the internet or your network through the VPN, the computer must pass on their traffic and replace their VPN addresses with its own address (network address translation, NAT). If your computer does not do this yet, you can turn it on in ocpanel. [First Steps](../first-steps/) describes how.

If your distribution is not in the table, you can use the program without a package. The [releases](https://github.com/Variably-Constant/ocpanel/releases) contain the program and an installation script, `install.sh`.
{{< /tab >}}
{{< /tabs >}}

## What you need for some features

Most features work on every supported system. You only need more for these features:

| Feature | What you need |
|---|---|
| [Users stay signed in when the server restarts](../keep-users-signed-in-through-a-restart/), and [faster data transfer](../make-the-vpn-faster/) | You need the Docker image, or the ocserv from the ocpanel package repository. |
| [Users sign in at an identity provider in the VPN client](../sign-in-with-radius-or-oidc/) | You need a Docker image with `-oidc` at the end of its tag, or the package `ocserv-oidc` on Alpine. |
| [IPsec tunnels](../connect-a-gateway-with-ipsec/) | The Linux kernel must support XFRM interfaces (`xfrm_interface`). The kernel of Unraid does not. On a Linux host, you also have to install strongSwan. |
| [Firewall rules for all names of a domain](../control-what-vpn-clients-reach/#use-a-domain-name-in-a-rule), such as `*.example.com` | The Linux kernel must support packet queues (`nfnetlink_queue`, and `nft_queue` or `xt_NFQUEUE`). |
| [Intrusion detection with Suricata](../detect-intrusions-with-suricata/) | The server needs about 0.5 GB more memory. On a Linux host, you also have to install the package `suricata`. In Docker, the Linux kernel must support packet logging (`nfnetlink_log`). If Suricata should block attacks, the kernel must also support packet queues (`nfnetlink_queue`, and `nft_queue` or `xt_NFQUEUE`). |
| [FIPS mode](../turn-on-fips-mode/) | The VPN server needs a certificate with a P-384 or P-256 key. On a Linux host, the encryption library GnuTLS must also support FIPS mode. This is the case on Fedora and RHEL. On Debian 13 and Alpine, install the ocserv from the ocpanel package repository. FIPS mode does not work on Ubuntu. |
| Country rules, CrowdSec, and firewall rules with addresses, on a computer with the older iptables | The Linux kernel must support IP sets (`ip_set`, `ip_set_hash_net` and `xt_set`). For country rules, the kernel must also support `xt_multiport`. |

## Ports

| Port | Protocol | What uses the port | Who connects |
|---|---|---|---|
| 4443 in Docker, usually 443 on a Linux host | TCP and UDP | The VPN | The devices of your users, so usually everyone on the internet |
| 8443 | TCP | The admin panel | Only computers in your own network |
| 8444 and 8448 | TCP | The user portal and its web apps, if you turn them on | Your users |

[Ports And Connections](../ports/) has the complete list. It also lists the addresses on the internet to which the server itself connects.
