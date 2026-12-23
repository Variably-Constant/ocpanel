---
title: Getting Started
weight: 1
---

This tutorial installs ocpanel beside the ocserv a Linux host already runs, signs in, adds a VPN user and connects a client. It takes a host with systemd or OpenRC whose ocserv signs users in with a password file (`auth = "plain[passwd=...]"`), and a client machine with [OpenConnect](https://www.infradead.org/openconnect/) or Cisco Secure Client.

## 1. Install ocpanel

Add the package repository and install the package. Its signing keys are on the same site.

{{< tabs >}}
{{< tab name="Debian and Ubuntu" >}}
```bash
curl -fsSL https://packages.ocpanel.app/keys/packages.ocpanel.app.gpg \
  | sudo tee /usr/share/keyrings/ocpanel.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] https://packages.ocpanel.app/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/ocpanel.list
sudo apt update && sudo apt install ocpanel
```
On Debian 13, the repository's trixie suite has ocserv too, built with a GnuTLS of its own that has ML-KEM key exchange and ML-DSA keys. Its version sorts after Debian's ocserv, so apt takes it without a pin:
```bash
echo "deb [signed-by=/usr/share/keyrings/ocpanel.gpg] https://packages.ocpanel.app/apt trixie main" \
  | sudo tee /etc/apt/sources.list.d/ocpanel-ocserv.list
sudo apt update && sudo apt install ocserv
```
{{< /tab >}}
{{< tab name="Fedora and RHEL" >}}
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
On RHEL and its rebuilds, ocserv comes from EPEL.
{{< /tab >}}
{{< tab name="Alpine" >}}
```sh
wget -qO /etc/apk/keys/packages.ocpanel.app.rsa.pub \
  https://packages.ocpanel.app/keys/packages.ocpanel.app.rsa.pub
echo "https://packages.ocpanel.app/alpine/v$(cut -d. -f1,2 /etc/alpine-release)/main" >>/etc/apk/repositories
apk add ocpanel
```
Alpine has no ocserv of its own, so the repository has it: `ocserv`, or `ocserv-oidc` with single sign-on. It installs upstream's sample configuration as `/etc/ocserv/ocserv.conf`; set its certificate, password file and network before going on, then `rc-update add ocserv default` and `rc-service ocserv start`.
{{< /tab >}}
{{< /tabs >}}

The package installs `/usr/bin/ocpanel`, its session hook and installer in `/usr/libexec/ocpanel`, and its service, and changes nothing of ocserv's yet.

## 2. Set it up

Replace `vpn.example.com` with the name admins reach the server by, and `192.168.1.0/24` with your LAN:

```bash
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

setup reads ocserv.conf and writes ocpanel's settings to `/etc/ocpanel/ocpanel.env`: the password file ocserv's plain authentication names, ocserv's port, and the firewall the host has. It keeps ocserv.conf as `ocserv.conf.before-ocpanel`, makes ocpanel's session hook ocserv's connect-script and disconnect-script, which hands each session on to the scripts ocserv.conf named before, has ocserv reload, and starts ocpanel. `--allow` names the networks that may reach the panel besides VPN clients, and `--lan` those where a password alone signs in; elsewhere the panel also asks for a second factor. It ends:

```text
ocpanel: installed; the panel is reachable at https://vpn.example.com:8443 once this host's firewall lets its port in
```

The onboarding kit and the user portal name the VPN server by the same host name, with ocserv's port. When clients reach it by another name or port, set `VPN_ADDRESS` in `/etc/ocpanel/ocpanel.env`, such as `VPN_ADDRESS='vpn.example.com:443'`, and restart ocpanel.

Let TCP port 8443 in from your LAN in the host's own firewall. ocpanel keeps a firewall of its own beside it, which drops blocked and banned addresses on ocserv's and ocpanel's ports and leaves every other rule to yours.

## 3. Sign in

The first start creates the owner `admin` with a one-time password, written once to ocpanel's log:

{{< tabs >}}
{{< tab name="systemd" >}}
```bash
sudo journalctl -u ocpanel | grep 'one-time password'
```
{{< /tab >}}
{{< tab name="OpenRC" >}}
```sh
grep 'one-time password' /var/log/messages
```
{{< /tab >}}
{{< /tabs >}}

```text
[2026-12-09 04:06:54 UTC] [INFO ] [panel]      first admin 'admin' created as owner; one-time password: ... (shown only now; it must be replaced at the first sign-in)
```

Open `https://vpn.example.com:8443/`, sign in as `admin` with it, and choose your own password. The panel serves ocserv's own certificate and key, so a browser trusts it whenever VPN clients do.

## 4. Add a user

On **VPN users**, the add button beside the title opens **Add a user**; type `alice` and **Add user**. The panel writes alice to ocserv's password file and shows her onboarding kit with a generated password, the server's key pin and how to set up each client; hand it to her.

![The VPN users page: the add button beside the title, then the list of users](/images/panel/users.png)

From the command line, `ocpasswd` writes the same file, with the path ocserv.conf names:

```bash
sudo ocpasswd -c /etc/ocserv/ocpasswd alice
```

The change applies to the next sign-in; nothing needs restarting. [Manage Users](../../how-to/manage-users/) covers changing, locking and removing users.

## 5. Connect a client

### OpenConnect

```bash
sudo openconnect --user=alice --servercert=pin-sha256:... https://vpn.example.com/
```

Use the pin from alice's kit, and add `:<port>` when ocserv.conf's `tcp-port` is not 443. OpenConnect checks that the server's key matches the pin, so a self-signed certificate needs nothing installed on the client.

### Cisco Secure Client

Add a connection to `vpn.example.com`. Cisco's client refuses a server it cannot verify, so with a self-signed certificate install the CA that signed it on the device first; with a public certificate nothing is needed.

## 6. Check the session

The panel's **Sessions** page lists alice's session, and so does:

```bash
sudo occtl show users
```

[Commands](../../reference/commands/) has its output.

## Next steps

- [Add Two-Factor Login](../../how-to/add-two-factor-login/).
- [Get Alerts](../../how-to/get-alerts/) when sign-ins fail or addresses are banned.
- [Back Up and Restore the Server](../../how-to/back-up-and-restore-the-server/).
