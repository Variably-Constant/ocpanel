---
title: Set Up ocserv On A New Computer
weight: 4
---

ocpanel works together with the VPN server ocserv. On this page, you set up ocserv on a Linux computer that has no VPN server yet. After that, you add ocpanel with the page [Install On A Linux Host](../install-on-a-linux-host/), and connect a first device with the page [First Steps](../first-steps/).

You do not need this page in these two cases:

- You want to use Docker. The container sets up ocserv by itself. Continue with [Install With Docker](../install-with-docker/).
- ocserv already works on your computer. Continue with [Install On A Linux Host](../install-on-a-linux-host/).

You need a DNS name for the computer, such as `vpn.example.com`. The examples on this page use this name. Replace it with your own name.

The commands begin with `sudo`, because they need root rights. Alpine does not have the program `sudo`. If you use Alpine, sign in as root, and leave out the word `sudo` in each command.

## 1. Install ocserv

{{< tabs >}}
{{< tab name="Debian and Ubuntu" >}}
```bash
sudo apt update && sudo apt install ocserv gnutls-bin
```

On Debian 13, you can also install the ocserv from the ocpanel package repository. It can do more than the ocserv from Debian. [Install On A Linux Host](../install-on-a-linux-host/#1-install-the-packages) contains the commands.
{{< /tab >}}
{{< tab name="Fedora and RHEL" >}}
```bash
sudo dnf install ocserv gnutls-utils
```

On RHEL and systems based on it, ocserv is in the EPEL repository. Turn on this repository first. On AlmaLinux and Rocky Linux, the command is `sudo dnf install epel-release`. For RHEL itself, follow the [instructions of the EPEL project](https://docs.fedoraproject.org/en-US/epel/getting-started/).
{{< /tab >}}
{{< tab name="Alpine" >}}
Alpine has no package for ocserv. The ocpanel package repository has one. Add the repository, and install ocserv from it:

```sh
wget -qO /etc/apk/keys/packages.ocpanel.app.rsa.pub \
  https://packages.ocpanel.app/keys/packages.ocpanel.app.rsa.pub
echo "https://packages.ocpanel.app/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" >>/etc/apk/repositories
apk add ocserv gnutls-utils
```
{{< /tab >}}
{{< /tabs >}}

## 2. Create a certificate

The server needs a certificate and a private key. The clients use the certificate to check that they are connected to the correct server. These commands create both files. Replace `vpn.example.com` in both places:

```bash
sudo certtool --generate-privkey --outfile /etc/ocserv/server-key.pem
printf '%s\n' 'cn = vpn.example.com' 'dns_name = vpn.example.com' \
  'expiration_days = 3650' signing_key encryption_key tls_www_server \
  | sudo tee /etc/ocserv/server.tmpl >/dev/null
sudo certtool --generate-self-signed \
  --load-privkey /etc/ocserv/server-key.pem \
  --template /etc/ocserv/server.tmpl \
  --outfile /etc/ocserv/server-cert.pem
```

You have now signed this certificate yourself, so VPN clients show a warning when they connect for the first time. You can [use a public certificate](../use-your-own-certificate/) later, for example from Let's Encrypt. Then the clients do not show a warning.

## 3. Write the configuration

The package has installed an example configuration, `/etc/ocserv/ocserv.conf`. Many values in this file do not fit your network. Keep the file as an example, and write a short configuration of your own:

1. Rename the example:

   ```bash
   sudo mv /etc/ocserv/ocserv.conf /etc/ocserv/ocserv.conf.example
   ```

2. Create a new file `/etc/ocserv/ocserv.conf` with an editor, for example with `sudo nano /etc/ocserv/ocserv.conf`. Enter these lines:

   ```text
   auth = "plain[passwd=/etc/ocserv/ocpasswd]"
   server-cert = /etc/ocserv/server-cert.pem
   server-key = /etc/ocserv/server-key.pem
   tcp-port = 443
   udp-port = 443

   ipv4-network = 192.168.255.0/24
   dns = 9.9.9.9
   dns = 1.1.1.1
   route = default
   tunnel-all-dns = true

   device = vpns
   run-as-user = ocserv
   run-as-group = ocserv
   isolate-workers = true
   chroot-dir = /var/lib/ocserv
   socket-file = ocserv.sock
   use-occtl = true
   ```

3. Check these lines, and change them if necessary:

   | Line | Meaning |
   |---|---|
   | `tcp-port` and `udp-port` | The port of the VPN. If a web server on this computer already uses port 443, choose a different number, such as 4443. Use the same number in both lines. |
   | `ipv4-network` | The network from which the VPN clients get their addresses. Choose a private network that does not exist in your own network. Do not use `192.168.0.0/24` or `192.168.1.0/24`, because many home networks of your users have these addresses. |
   | `dns` | The DNS servers that the VPN clients use. If you have your own DNS server, enter its address here. |
   | `route = default` | The clients send all their traffic through the VPN. If you want to send only the traffic for some networks through the VPN, read [Tunnel Only Some Networks](../tunnel-only-some-networks/). |
   | `run-as-user` and the four lines below | The processes that talk to the VPN clients run under an account with few rights, and they see only one folder. On Alpine, there is no account `ocserv`. Write `nobody` for the user and `nogroup` for the group there, and leave out the line `chroot-dir`. |

[ocserv's manual](https://ocserv.openconnect-vpn.net/ocserv.8.html) describes all options. ocserv uses a suitable default for every option that is not in the file.

### If your users also have IPv6

With this configuration, only IPv4 traffic goes through the VPN. If a device has IPv6 in its own network, it can still use websites with IPv6 without the VPN. If you want to send this traffic through the VPN too, add this line below `ipv4-network`. The network in this example is for private use, like `192.168.255.0/24` for IPv4:

```text
ipv6-network = fd3e:7a0c:5b19::/64
```

## 4. Add a user

This command adds a user with the name `alice`. It asks for a password twice:

```bash
sudo ocpasswd -c /etc/ocserv/ocpasswd alice
```

## 5. Open the port of the VPN

If this computer has a firewall, open the port of the VPN in it. The commands are for port 443. If you have entered a different port in the configuration, use its number.

{{< tabs >}}
{{< tab name="Debian and Ubuntu" >}}
If you use the firewall `ufw`, run this command:

```bash
sudo ufw allow 443
```
{{< /tab >}}
{{< tab name="Fedora and RHEL" >}}
These systems use the firewall `firewalld`. Run these commands:

```bash
sudo firewall-cmd --permanent --add-port=443/tcp --add-port=443/udp
sudo firewall-cmd --reload
```
{{< /tab >}}
{{< tab name="Alpine" >}}
On Alpine, no firewall is active by default. If you have set one up, open port 443 in it for TCP and UDP.
{{< /tab >}}
{{< /tabs >}}

If the computer is behind a router, also forward port 443 in the router to this computer, for both TCP and UDP.

## 6. Start ocserv

Start ocserv, and let it start together with the computer from now on:

{{< tabs >}}
{{< tab name="Debian and Ubuntu" >}}
```bash
sudo systemctl enable ocserv
sudo systemctl restart ocserv
```
{{< /tab >}}
{{< tab name="Fedora and RHEL" >}}
```bash
sudo systemctl enable ocserv
sudo systemctl restart ocserv
```
{{< /tab >}}
{{< tab name="Alpine" >}}
```sh
rc-update add ocserv default
rc-service ocserv start
```
{{< /tab >}}
{{< /tabs >}}

Check whether the server runs:

```bash
sudo occtl show status
```

The output contains the line `Status: online`. If you see an error instead, the log of ocserv shows the reason. Show it with `sudo journalctl -u ocserv`. On Alpine, the log is in the file `/var/log/messages`.

## Next step

Continue with [Install On A Linux Host](../install-on-a-linux-host/). There you add ocpanel to this server.

A device could already connect to the VPN now, but it could use only this server. After you have installed ocpanel, [First Steps](../first-steps/) shows how you let your users connect to the internet and to your network.
