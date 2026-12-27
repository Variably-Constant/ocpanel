---
title: Hide The Server With Camouflage
weight: 8
---

Some programs search the whole internet for VPN servers. With camouflage, your server looks to them like a web server without a website: they get the page `404 Not Found` and no sign-in.

Only clients that have the secret can connect. The secret is a part of the server's address, for example `https://vpn.example.com/?7c1e9a0b4f2d`. Your users do not have to type this address. They can copy it from the row **Address with its secret** in their onboarding kit, or on the page **Connect** in the user portal:

![The card Connection of an onboarding kit. The row with the address and its secret is marked](/images/panel/kit-camouflage.png?box=0,0,1010,636&mark=58,216,960,296)

## Turn camouflage on

{{< tabs >}}
{{< tab name="Docker" >}}
On a new server, camouflage is already on. The container made a random secret at its first start and saved it in `/config/camouflage-secret`.

On a server that you started with an older version, turn camouflage on in the compose file:

1. In the `openconnect` service, set the variable `CAMOUFLAGE_ENABLED`:

   ```yaml
       environment:
         CAMOUFLAGE_ENABLED: "true"
   ```

2. Start the container again with `docker compose up -d`.
3. Give your users the new address. Clients that have the address without the secret cannot sign in anymore.

Two more variables are optional:

- `CAMOUFLAGE_SECRET` sets a secret that you choose yourself. Use a long random text of letters, digits and the characters `. _ ~ -`.
- `CAMOUFLAGE_REALM` changes the reply from `404 Not Found` to `401 Unauthorized` with the name you enter. The server then looks like a website that asks for a password.

To turn camouflage off, set `CAMOUFLAGE_ENABLED` to `false`. The secret stays saved, so you can turn camouflage on again with the same address.
{{< /tab >}}
{{< tab name="Linux host" >}}
1. In `/etc/ocserv/ocserv.conf`, set a secret. Use a long random text of letters, digits and the characters `. _ ~ -`:

   ```text
   camouflage = true
   camouflage_secret = "7c1e9a0b4f2d"
   ```

2. Load the new configuration with `sudo occtl reload`.
3. Give your users the new address. Clients that have the address without the secret cannot sign in anymore.

If you also set `camouflage_realm = "Restricted"`, the server replies with `401 Unauthorized` and this name. The server then looks like a website that asks for a password.

Use ocserv from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages) if the repository has a package for your system. Its camouflage is better than that of the original ocserv, which has two faults:

- The original shows its sign-in page to a program that sends an invented session cookie of the right length. Its error pages can be recognized as pages of ocserv.
- If your users sign in with a certificate and a password, they cannot connect while camouflage is on. The VPN client sends the password without the secret, and the original ocserv refuses it.
{{< /tab >}}
{{< /tabs >}}

In a [failover cluster](../set-up-failover/), all servers must have the same secret, because clients use the same address for all of them. In Docker, turn camouflage on at the primary first and then restart each server. A server that joins the cluster gets the secret from the primary.

A client that is signed in can connect again without the secret, for example after it changed from Wi-Fi to a mobile network. It then uses the session cookie that the server gave it.

## Set up Cisco Secure Client

Cisco Secure Client cannot connect to a server with camouflage until you give it a profile. Without the profile, the client first opens the server's address without the secret, to find out whether a hotel or café shows its own sign-in page. The server refuses this request, and the client stops. The profile turns this test off and contains the address with the secret.

1. Get the profile. Users can download it in the user portal, on the page **Connect**. If you do not use the portal, get it from the server:

   {{< tabs >}}
   {{< tab name="Docker" >}}
   The container writes the profile when camouflage is on. The name of the file is the server's name from `SRV_CN`. This command saves a copy of the file in the present folder:

   ```bash
   docker exec openconnect cat /run/ocserv/vpn.example.com.xml > vpn.example.com.xml
   ```
   {{< /tab >}}
   {{< tab name="Linux host" >}}
   ```bash
   sudo env CAMOUFLAGE_SECRET=7c1e9a0b4f2d VPN_ADDRESS=vpn.example.com \
       ocpanel anyconnect-profile /etc/ocserv/vpn.example.com.xml
   ```

   Then add the line `user-profile = /etc/ocserv/vpn.example.com.xml` to `ocserv.conf`. Clients then download a newer profile when they connect.
   {{< /tab >}}
   {{< /tabs >}}

2. On the user's computer, copy the file into the profile folder of the client:

   | System | Folder |
   |---|---|
   | Windows | `%ProgramData%\Cisco\Cisco Secure Client\VPN\Profile` |
   | macOS and Linux | `/opt/cisco/secureclient/vpn/profile` |

3. Close Cisco Secure Client and start it again.

## What camouflage cannot hide

**The names in the certificate.** The server sends its certificate at the start of every connection, before the client sends the secret. Services such as Shodan let anyone [search for the names in certificates](https://www.shodan.io/search/filters). Use a certificate whose names do not contain "VPN" or similar words. A certificate that the Docker image makes contains only the server's name, such as `vpn.example.com`, and the name of its CA, such as `vpn.example.com CA`. If users [sign in with certificates](../sign-in-with-certificates/), the server also sends the name of the CA for the users' certificates, such as `vpn.example.com client CA`.

**The way the server encrypts.** ocserv starts an encrypted connection in a slightly different way than web servers such as nginx. A program that compares these differences, such as [JARM](https://github.com/salesforce/jarm), can see that the server is not nginx.

### Rename a CA that has "VPN" in its name

If you started your server with an older version, its CA can have a name that contains "VPN". Docker images before 3.1.0 used the name `VPN CA`, and ocpanel 1.1.0 and earlier used `VPN client CA`. To replace these names with the name of your server:

1. Remove the variables `CA_CN`, `CA_ORG` and `SRV_ORG` if you set them, and restart ocpanel.
2. Replace the CA for the users' certificates as described in [Replace the VPN users' CA](../sign-in-with-certificates/#replace-the-vpn-users-ca).
3. In Docker, also replace the CA of the image. In the panel, open **Keys and certificates**, and on the card **Certificate authority** select **Replace**. When your users have the new CA, select **Retire**.

If you use Docker without the panel, stop the container, delete the files `ca.pem`, `ca-key.pem` and `server-cert.pem` in `/config/certs`, and start the container again.

The key of the server does not change. Clients that check the server by its pin can still connect. On devices that trust the old CA, you have to install the new CA.
