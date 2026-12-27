---
title: The Server Does Not Start
weight: 1
---

When ocpanel starts, it first checks its settings. If one of them is wrong, ocpanel stops and writes the reason to the log. Read the log and look for the message in the table.

{{< tabs >}}
{{< tab name="Docker" >}}
```bash
docker logs openconnect
```

| Message | What to do |
|---|---|
| `<VARIABLE> must be ...` | The value of this variable is not valid. The message shows which values are allowed. |
| `/dev/net/tun is missing` or `cannot be opened` | Add `--device /dev/net/tun` and `--cap-add NET_ADMIN` to the `docker run` command. In a compose file, write `devices: [/dev/net/tun:/dev/net/tun]` and `cap_add: [NET_ADMIN]`. |
| `IPv4 forwarding is off` | Add `--sysctl net.ipv4.ip_forward=1`. |
| `IPV6=true but ...` | Add the settings for IPv6 from [Requirements](../requirements/), or set `IPV6=auto`. |
| `neither nftables nor iptables can be used` | Add `--cap-add NET_ADMIN`. If the kernel of the host has no nf_tables, also add `--cap-add NET_RAW`. |
| `no VPN session could be ended, because ocserv cannot signal its worker processes` | Add `--cap-add KILL`. |
| `no VPN session could be ended, because this host keeps the container's processes from signaling each other` | Remove `no-new-privileges` from the security options of the container. This happens if you use Podman as root on Ubuntu 24.04. ocpanel does not start in this case, because it could not disconnect a user whom you lock. |
| `TUNNEL_MODE=split-include needs at least one route` | Set `TUNNEL_ROUTES` to the networks that clients should use through the VPN. |
| `SERVER_CERT (...) and SERVER_KEY (...) must both exist` | The container cannot find your certificate or its key. Check the paths and mount the folder with the files. If you do not have a certificate, remove both variables. The container then creates its own. |
| `command failed: ocserv --test-config ...` | ocserv does not accept the configuration. The lines above this message show the wrong option. Check your variables that begin with `OCSERV_CONF_` and the file `/config/ocserv-extra.conf`. |
| `could not load the firewall policy` | The file `/config/panel/firewall-policy.json` contains an error. The line above this message shows it. |

The following warnings do not stop the server:

| Warning | Meaning |
|---|---|
| `IPv6 leak protection is off because ...` | The container cannot use IPv6. If a client has IPv6, its IPv6 traffic goes to the internet directly and not through the VPN. To prevent this, add the settings for IPv6 from [Requirements](../requirements/). |
| `IPv6 forwarding is off` | Clients cannot open websites that have only an IPv6 address. Add `--sysctl net.ipv6.conf.all.forwarding=1`. |
| `nftables is unavailable on this kernel; using legacy iptables` | The firewall uses the older iptables. You do not have to do anything. |
| `this kernel cannot check where tunnel traffic comes from ...` | The server cannot prevent a VPN client from using the address of another client. For safety, firewall rules between sites then do not allow any connection. Load the kernel module `nft_fib_inet` on the host. If the host uses legacy iptables, load `ipt_rpfilter` and `ip6t_rpfilter`. |
| `no VPN users exist yet` | Nobody can connect yet. [Add a user](../manage-users/). |
| `... was edited by hand under the 1.x image ...` | The files in `/config` come from an image before version 2.0. Read the [upgrade notes](https://wiki.variablyconstant.com/docker-openconnect/guide/upgrade-from-1x/). |
{{< /tab >}}
{{< tab name="Linux host" >}}
```bash
sudo journalctl -u ocpanel
```

On Alpine, search for `ocpanel` in `/var/log/messages`.

| Message | What to do |
|---|---|
| `<VARIABLE>: ...` | A value in `/etc/ocpanel/ocpanel.env` is not valid. The message shows the reason. Correct the value and restart ocpanel. |
| `PANEL_FIREWALL is not set; install.sh writes it` | Add the line `PANEL_FIREWALL=nftables` to `/etc/ocpanel/ocpanel.env`. If the host does not have nftables, write `iptables`. |
| `'...' is not nftables or iptables` | Set `PANEL_FIREWALL` to `nftables` or `iptables`. |
| `ocserv.conf names its tunnels ...` | ocpanel needs the default name `vpns` for the network interfaces of the VPN. Remove the line `device` from `ocserv.conf`, or change it to `device = vpns`. Then restart ocserv. |
| `ocserv.conf gives no tcp-port ...` | Add the line `tcp-port` to `ocserv.conf`. ocpanel needs the port to block addresses in the firewall. |
| `ocserv.conf's tcp-port '...' is not a port` | Correct the line `tcp-port`. The same message exists for `udp-port`. |

The following warnings do not stop ocpanel. They appear in the log or when you run `ocpanel setup`:

| Warning | Meaning |
|---|---|
| `this kernel cannot check where tunnel traffic comes from ...` | The server cannot prevent a VPN client from using the address of another client. For safety, firewall rules between sites then do not allow any connection. Make sure that the host loads the kernel module `nft_fib_inet` when it starts. With legacy iptables, these are `ipt_rpfilter` and `ip6t_rpfilter`. Then set `PANEL_SOURCE_CHECK=true` in `/etc/ocpanel/ocpanel.env` and restart ocpanel. |
| `the IPv6 rules could not load, ...` | The host uses legacy iptables, and ocpanel cannot filter IPv6 traffic in the VPN. The rest of the message shows the error of ip6tables. |
| `the IPv6 translation table could not load, ...` | ocpanel cannot translate the IPv6 networks of a site. The rest of the message shows the error of nft. |
{{< /tab >}}
{{< /tabs >}}

## After an update

### No client can connect after an update of ocserv

ocserv starts its program file again for each new client. After an update, this file is newer than the running server, and the two do not work together. On the dashboard, you then see **An update replaced ocserv**.

Restart ocserv. In the panel, open **Settings**, and select **Restart ocserv** at the top of the page. Without the panel, run `sudo systemctl restart ocserv`.

You have to do this after each update of ocserv on Debian 13 and Ubuntu 26.04. On Debian 12, Ubuntu 24.04 and Fedora, and with the ocserv from the ocpanel package repository, the update restarts ocserv by itself.

### ocpanel stays on version 1.1.0

The address of the ocpanel package repository changed from packages.variablyconstant.com to packages.ocpanel.app. The [changelog of version 1.2.0](https://github.com/Variably-Constant/ocpanel/blob/main/CHANGELOG.md#120) contains the commands to change the address on your server.

## After a restore

See [If the server does not start after a restore](../back-up-and-restore-the-server/#if-the-server-does-not-start-after-a-restore).
