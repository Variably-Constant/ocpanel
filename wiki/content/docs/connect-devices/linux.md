---
title: Linux
weight: 3
---

You can connect in a terminal or in the network settings of your desktop. Both use the free VPN client OpenConnect.

## Connect in a terminal

### Install OpenConnect

{{< tabs >}}
{{< tab name="Debian and Ubuntu" >}}
```bash
sudo apt install openconnect
```
{{< /tab >}}
{{< tab name="Fedora" >}}
```bash
sudo dnf install openconnect
```
{{< /tab >}}
{{< tab name="Arch Linux" >}}
```bash
sudo pacman -S openconnect
```
{{< /tab >}}
{{< /tabs >}}

### Connect

1. Get the command for your server. You can copy it in the portal on the page **Connect**, or your administrator gave it to you. Type `sudo` in front of it:

   ```bash
   sudo openconnect --user=alice \
     --servercert=pin-sha256:b4W4gGKuXa6gOB3rEP5m0MNF5t5b63qTRnJ+VrcPY/8= \
     vpn.example.com
   ```

   ![The page Connect of the user portal. The button to the right of the command copies the command](/images/panel/portal-connect.png?box=40,705,1960,1085&mark=1250,950,1300,1000)

2. Enter your VPN password. If `sudo` asks for a password first, enter the password of your computer.
3. If you are asked for a password again with the text **Please enter your OTP password**, enter the six-digit code from your authenticator app.

You are connected as long as the command runs. Leave the terminal open while you use the VPN. To disconnect, press Control+C.

The part `--servercert` contains the key pin of your server. OpenConnect checks it and connects only to the right server, so you do not have to compare anything.

### Useful options

| Option | What the option does |
|---|---|
| `--background` | After the sign-in, OpenConnect continues in the background, and you can use the terminal again. |
| `--certificate=alice.p12` | Signs in with a certificate file, if your server needs one. |
| `--authgroup=staff` | Chooses a group, if your server has several. |
| `--reconnect-timeout=600` | If the network is lost, OpenConnect tries for 600 seconds to connect again. The default is 300 seconds. |

## Connect in the desktop

GNOME and other desktops with NetworkManager have a switch for the VPN in their settings.

### Install the extension

{{< tabs >}}
{{< tab name="Debian and Ubuntu" >}}
```bash
sudo apt install network-manager-openconnect-gnome
```
{{< /tab >}}
{{< tab name="Fedora" >}}
```bash
sudo dnf install NetworkManager-openconnect-gnome
```
{{< /tab >}}
{{< tab name="Arch Linux" >}}
```bash
sudo pacman -S networkmanager-openconnect
```
{{< /tab >}}
{{< /tabs >}}

### Add the connection in GNOME

1. Open **Settings** and then **Network**, and add a VPN.
2. Choose **Multi-protocol VPN client (openconnect)**.
3. Enter a name. In **Gateway**, enter the whole address of the server, such as `vpn.example.com`. Do not change **VPN Protocol**.
4. If your administrator gave you a certificate file of the server's issuer (the CA), choose it in **CA certificate**. GNOME then does not ask about the certificate.
5. Add the connection.

### Connect in GNOME

1. Turn on the switch of the VPN.
2. A window may show **The certificate may be invalid or untrusted!** Open the details of the certificate. Compare the **SHA1** fingerprint with the SHA-1 fingerprint in the portal on the page **Connect**, or in the instructions from your administrator.
   - If the two are the same, open **I really know what I am doing** and select **Connect anyway**.
   - If they are different, select **Cancel** and tell your administrator.
3. Enter your user name and your password, and select **Login**.
4. If the window asks for a password again, enter the six-digit code from your authenticator app.

To disconnect, turn off the switch.

## If you cannot connect

See [When It Does Not Connect](../when-it-does-not-connect/).
