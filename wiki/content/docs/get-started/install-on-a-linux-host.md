---
title: Install On A Linux Host
weight: 5
---

On this page, you install ocpanel on a Linux computer that runs ocserv. You need a DNS name for the server, such as `vpn.example.com`. [Requirements](../requirements/) lists the supported systems.

ocserv must work before you set up ocpanel. If the computer has no ocserv yet, first read [Set Up ocserv On A New Computer](../set-up-ocserv/). If ocserv already works, check these three things in `/etc/ocserv/ocserv.conf`:

- The lines `server-cert` and `server-key` name a certificate and its private key.
- The line `ipv4-network` contains the network from which the VPN clients get their addresses.
- The line `auth` contains a password file, such as `auth = "plain[passwd=/etc/ocserv/ocpasswd]"`.

The commands begin with `sudo`, because they need root rights. Alpine does not have the program `sudo`. If you use Alpine, sign in as root, and leave out the word `sudo` in each command.

## 1. Install the packages

{{< tabs >}}
{{< tab name="Debian and Ubuntu" >}}
Add the ocpanel package repository, and install ocpanel from it:

```bash
curl -fsSL https://packages.ocpanel.app/keys/packages.ocpanel.app.gpg \
  | sudo tee /usr/share/keyrings/ocpanel.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] https://packages.ocpanel.app/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/ocpanel.list
sudo apt update && sudo apt install ocpanel
```

**On Debian 13**, the repository also has an ocserv that can do more than the ocserv from Debian. Your users stay signed in when the server restarts, data transfer is faster, and the server can use post-quantum keys. To install it, add a second line to the repository list:

```bash
echo "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] https://packages.ocpanel.app/apt trixie main" \
  | sudo tee /etc/apt/sources.list.d/ocpanel-ocserv.list
sudo apt update && sudo apt install ocserv
```

If ocserv is already running, this restarts it, and all VPN connections end. If apt asks what to do with `/etc/ocserv/ocserv.conf`, press Enter. Your own file then stays as it is.
{{< /tab >}}
{{< tab name="Fedora and RHEL" >}}
Add the ocpanel package repository, and install ocpanel from it:

```bash
sudo tee /etc/yum.repos.d/ocpanel.repo >/dev/null <<'EOF'
[ocpanel]
name=ocpanel
baseurl=https://packages.ocpanel.app/rpm
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://packages.ocpanel.app/keys/packages.ocpanel.app.asc
EOF
sudo dnf install ocpanel
```

ocpanel needs ocserv. On RHEL and systems based on it, ocserv is in the EPEL repository. If you have not turned on this repository yet, do it before you install ocpanel. On AlmaLinux and Rocky Linux, the command is `sudo dnf install epel-release`. For RHEL itself, follow the [instructions of the EPEL project](https://docs.fedoraproject.org/en-US/epel/getting-started/).
{{< /tab >}}
{{< tab name="Alpine" >}}
Add the ocpanel package repository, and install ocpanel and ocserv from it. Alpine itself has no package for ocserv:

```sh
wget -qO /etc/apk/keys/packages.ocpanel.app.rsa.pub \
  https://packages.ocpanel.app/keys/packages.ocpanel.app.rsa.pub
echo "https://packages.ocpanel.app/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" >>/etc/apk/repositories
apk add ocpanel ocserv
```

If you have already added the repository when you set up ocserv, run only the last of these commands.

If your users should [sign in at an identity provider](../sign-in-with-radius-or-oidc/) in the VPN client, install `ocserv-oidc` in place of `ocserv`.
{{< /tab >}}
{{< /tabs >}}

The packages have a signature. Your package manager checks it with the key that the commands above install.

After this step, ocpanel is installed, but it does not run yet, and ocserv has not changed.

## 2. Set up ocpanel

Run the setup command. Replace `vpn.example.com` with the name of your server, and replace `192.168.1.0/24` with your own network:

```bash
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

| Option | What the option does |
|---|---|
| `--hostname` | The name at which you open the admin panel in the browser. |
| `--allow` | The networks from which you can open the admin panel. Computers that are connected to the VPN can always open it. |
| `--lan` | The networks from which you can sign in to the admin panel with only a password. From everywhere else, the panel also asks for a second factor, such as a code from your phone. |

The setup does the following:

- It reads `/etc/ocserv/ocserv.conf`, and saves a copy as `ocserv.conf.before-ocpanel` in the same folder.
- It adds a script to `ocserv.conf`. ocserv runs this script each time a user connects or disconnects. If you already use a script of your own there, ocpanel runs your script too.
- It creates the settings file `/etc/ocpanel/ocpanel.env` and starts ocpanel.

At the end, the command prints the address of the admin panel:

```text
ocpanel: installed; the panel opens at https://vpn.example.com:8443 once this host's firewall lets its port in
```

If the computer does not pass on the traffic of the VPN clients to other networks yet, the command prints this too. You change it in the panel, with step 2 of [First Steps](../first-steps/).

### If your users connect to another address

The panel shows your users the address of the VPN. It takes this address from the name of the server and the port in `ocserv.conf`. If your users connect to a different name or port, for example because your router forwards port 443 to another port, enter the correct address yourself:

1. Add this line to `/etc/ocpanel/ocpanel.env`:

   ```text
   VPN_ADDRESS='vpn.example.com:443'
   ```

2. Restart ocpanel with `sudo systemctl restart ocpanel`. On Alpine, use `rc-service ocpanel restart`.

## 3. Open the port of the panel

If the computer has a firewall, open TCP port 8443 in it for your own network and for the VPN clients. ocpanel does not change the rules of this firewall. It adds only its own rules, for example to block the addresses of attackers.

In the commands, replace `192.168.1.0/24` with your own network. Replace `192.168.255.0/24` with the network that is in the line `ipv4-network` of `/etc/ocserv/ocserv.conf`:

{{< tabs >}}
{{< tab name="Debian and Ubuntu" >}}
If you use the firewall `ufw`, run these commands:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp
sudo ufw allow from 192.168.255.0/24 to any port 8443 proto tcp
```
{{< /tab >}}
{{< tab name="Fedora and RHEL" >}}
These systems use the firewall `firewalld`. Run these commands:

```bash
sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.1.0/24 port port=8443 protocol=tcp accept'
sudo firewall-cmd --permanent --add-rich-rule='rule family=ipv4 source address=192.168.255.0/24 port port=8443 protocol=tcp accept'
sudo firewall-cmd --reload
```
{{< /tab >}}
{{< tab name="Alpine" >}}
On Alpine, no firewall is active by default. If you have set one up, allow TCP port 8443 there for both networks.
{{< /tab >}}
{{< /tabs >}}

Do not open port 8443 to the internet. Open the admin panel only from your own network or through the VPN.

Some functions use more ports, such as the user portal. [Ports And Connections](../ports/) lists all ports and shows how to open them.

## Next step

Continue with [First Steps](../first-steps/). There you sign in to the panel, let the VPN clients use the internet and your network, add a user and connect a device.
