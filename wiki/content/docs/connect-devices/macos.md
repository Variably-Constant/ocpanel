---
title: macOS
weight: 2
---

This page explains how to connect with OpenConnect, a free VPN client that you use in the app Terminal. If your Mac has an Apple M1 chip or later, you can also use [Cisco Secure Client](#cisco-secure-client) from the App Store, which has a normal window.

## Install OpenConnect

1. If your Mac does not have Homebrew yet, install it from [brew.sh](https://brew.sh/).
2. Open **Terminal** and run this command:

   ```bash
   brew install openconnect
   ```

## Connect

1. Get the command for your server. You can copy it in the portal on the page **Connect**, or your administrator gave it to you. It looks like this:

   ```bash
   openconnect --user=alice \
     --servercert=pin-sha256:b4W4gGKuXa6gOB3rEP5m0MNF5t5b63qTRnJ+VrcPY/8= \
     vpn.example.com
   ```

   ![The page Connect of the user portal. The button to the right of the command copies the command](/images/panel/portal-connect.png?box=40,705,1960,1085&mark=1250,950,1300,1000)

2. In Terminal, type `sudo` and a space. Then paste the command and press Return.
3. Enter the password of your Mac. macOS asks for it because the VPN changes the network settings.
4. Enter your VPN password.
5. If you are asked for a password again with the text **Please enter your OTP password**, enter the six-digit code from your authenticator app.

You are connected as long as the command runs. Leave the window open while you use the VPN.

The part `--servercert` contains the key pin of your server. OpenConnect checks it and connects only to the right server, so you do not have to compare anything.

## Disconnect

Press Control+C in the Terminal window.

## Cisco Secure Client

Cisco Secure Client does not show the key pin of the server. Your Mac must trust the certificate of the server.

1. If your administrator gave you a certificate file for this, [install it first](#install-the-certificate-of-the-server).
2. Install [Cisco Secure Client](https://apps.apple.com/app/cisco-secure-client/id1135064690) from the App Store.
3. Add a connection. Enter any description and the whole address of the server. Allow the app to add VPN configurations.
4. Connect, and enter your user name and your password. If the app asks for a second password, enter the six-digit code from your authenticator app.

Some organizations give their users another version of Cisco Secure Client, together with a profile (a file that ends with `.xml`). In this case, copy the profile into this folder before you connect for the first time:

```text
/opt/cisco/secureclient/vpn/profile
```

### Install the certificate of the server

You need this only for Cisco Secure Client, and only if your administrator gave you a certificate file.

1. Open the file. The app **Keychain Access** adds the certificate to your keychain.
2. In Keychain Access, open the certificate and then the section **Trust**.
3. Set **When using this certificate** to **Always Trust**.

Install such a certificate only if you got it from your administrator. Your Mac will also trust all other certificates that come from the same issuer.

## If you cannot connect

See [When It Does Not Connect](../when-it-does-not-connect/).
