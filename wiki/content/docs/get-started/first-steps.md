---
title: First Steps
weight: 6
---

The server is running now. On this page, you sign in to the admin panel, add a first user and connect a first device. On a Linux host, you also let the VPN clients use the internet and your network.

## 1. Sign in to the admin panel

When ocpanel starts for the first time, it creates an admin with the name `admin` and a one-time password. It writes this password to its log, and to no other place.

1. Find the one-time password in the log:

   {{< tabs >}}
   {{< tab name="Docker" >}}
   ```bash
   docker logs openconnect 2>&1 | grep "one-time password:"
   ```
   {{< /tab >}}
   {{< tab name="Linux host" >}}
   ```bash
   sudo journalctl -u ocpanel | grep "one-time password:"
   ```

   On Alpine, use `grep "one-time password:" /var/log/messages`.
   {{< /tab >}}
   {{< /tabs >}}

   The command shows one line of the log. The password comes after the words `one-time password:`. It consists of six groups with four characters each, such as `abcd-efgh-ijkl-mnop-qrst-uvwx`.

2. Open the panel in your browser. Its address is the name of your server with port 8443, such as `https://vpn.example.com:8443/`.
3. Your browser may show a warning, because it does not know the certificate of the server yet. This is normal if the server has created its certificate itself, as it does in Docker. Continue to the page.
4. Enter `admin` as the name, and enter the one-time password.
5. Choose a new password. You need it from now on. The one-time password does not work any more.

![The sign-in page of the admin panel, with fields for the admin name and the password](/images/panel/sign-in.png)

To get rid of the browser's warning in Docker, import the file `certs/ca.pem` from the data folder into your browser as a certificate authority. You can also [use a public certificate](../use-your-own-certificate/).

## 2. Let the clients use the internet and your network

If you use Docker, continue with step 3. The container already does what this step is about.

On a new Linux host, the VPN clients can connect only to the server itself at first. Before they can use the internet or your network through the VPN, the server has to do two things:

- The server has to pass on the traffic of the clients to other networks. Linux does not do this by default.
- The server has to replace the VPN addresses of the clients with its own address. This is called network address translation (NAT). Without it, the replies do not find their way back to the clients.

One setting in ocpanel turns on both:

1. Select **Settings** in the menu, and then the tab **Tunnel and firewall**.
2. Set **Translate client addresses (NAT)** to **On**, and select **Save settings**. The setting applies immediately, and also each time the computer starts.

   ![A part of the tab Tunnel and firewall. The field Translate client addresses (NAT) contains On. This field and the button Save settings are marked](/images/panel/settings-split.png?box=20,425,1995,1010&mark=1339,485,1945,565,2&mark=69,910,151,992)

3. If this computer uses the firewall `ufw`, allow the traffic of the clients in this firewall too. Use the network from the line `ipv4-network` in `/etc/ocserv/ocserv.conf`:

   ```bash
   sudo ufw route allow from 192.168.255.0/24
   ```

   If the file also contains the line `ipv6-network`, run the command a second time with that network.

If your own firewall already does NAT for the VPN, you can leave the setting at **Off**.

If a firewall on this computer stops the traffic of the clients, the dashboard of the panel shows a message after about two minutes. The message names the firewall and shows the command that allows the traffic. To copy the command, select the button beside it. Then run the command as root on this computer.

On Fedora and RHEL, you normally do not have to change the firewall `firewalld`. If the network cards of the computer are in different zones of `firewalld`, [allow the traffic of the clients between the zones](../ports/#open-a-port-in-the-firewall-of-a-linux-host).

## 3. Add a user

1. Select **VPN users** in the menu.
2. Select **Add a user** at the top right of the page.
3. Enter a name for the user, such as `alice`, and select **Add user**.

The panel now shows the onboarding kit of this user. The kit contains everything that the user needs to connect: the address of the server, a password, and the steps for each VPN client. Leave the page open for the next step, because the panel shows the password only once.

![The onboarding kit of a new user with the address of the server and its secret, the generated password, a QR code for an authenticator app and the steps for the VPN clients](/images/panel/kit-camouflage.png)

## 4. Connect a device

Use a device that is not in the same network as the server, such as a phone that uses mobile data. Otherwise, you do not test the way through your router.

1. Install a VPN client on the device. [Connect Devices](../../connect-devices/) shows which client to use on Windows, macOS, Linux, iPhone, iPad and Android, and explains each step.
2. Enter the address of the server from the onboarding kit. If the kit has the row **Address with its secret**, use this address, and not the one in the row **Server**.
3. Sign in with the name and the password from the kit.

On a Linux computer, for example, you can copy the complete command from the kit. It looks like this:

```bash
sudo openconnect --user=alice --servercert=pin-sha256:... 'https://vpn.example.com:4443/?<secret>'
```

If you use Docker, the address ends with a secret, as in this example. Without the secret, the server looks like an empty website, so that attackers do not find it. [Hide The Server With Camouflage](../hide-the-server-with-camouflage/) explains this.

## 5. Check the connection

1. On the connected device, open the website <https://ifconfig.co>. It shows the address from which you use the internet. This must be the public address of your server, and not the address of the device's own network.
2. In the panel, select **Sessions**. The page lists the user with the device.

If the device does not connect, read [Connection Problems](../troubleshoot/).

## 6. Protect the server

Do these three steps next. Each of them takes only a few minutes:

1. [Add two-factor login](../add-two-factor-login/). An attacker who knows a password can then still not connect.
2. [Set up alerts](../get-alerts/). The server then sends you a message when it is attacked or when something fails.
3. [Make a backup](../back-up-and-restore-the-server/), and store it on another computer.

After that, you may want to:

- [Use a public certificate](../use-your-own-certificate/), so that browsers and VPN clients trust your server without a warning.
- [Turn on the user portal](../turn-on-the-user-portal/), so that your users can change their password and set up their devices themselves.
- [Choose which computers your VPN users can connect to](../control-what-vpn-clients-reach/).
- Read [Protection](../../protection/). It shows which protections are already on, and which ones you can add.
