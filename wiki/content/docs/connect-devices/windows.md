---
title: Windows
weight: 1
---

This page explains how to connect with the OpenConnect GUI, a free VPN client for Windows 10 and later. If your organization uses the client from Cisco, go to [Cisco Secure Client](#cisco-secure-client).

## Install the client

1. Download the installer from the website of the [OpenConnect GUI](https://gui.openconnect-vpn.net/download/).
2. Run the installer and follow its steps.

## Add your server

1. Open the OpenConnect GUI. In the menu **Profiles**, select **New profile**.
2. In **Gateway**, enter `https://` and the address of your server, such as `https://vpn.example.com`. The client fills in the name.
3. If you want another name, select **Customize** and type the name.
4. Do not change **VPN protocol**.
5. Select **Save**.

## Connect

1. Select your server in the list, and then select **Connect**.
2. The first time, the client may say that it cannot validate the certificate of the server. Compare the line that begins with `pin-sha256:` with the key pin of your server. Your administrator gave you this pin, or you find it in the portal on the page **Connect**.
   - If the two are the same, select **Accurate information**. The client does not ask again.
   - If they are different, select **Cancel** and tell your administrator.

   ![The page Connect of the user portal. The key pin of the server is marked](/images/panel/portal-connect.png?box=40,190,1960,700&mark=94,396,1176,430)

3. If the client asks for a group, choose the group that your administrator told you.
4. Enter your user name and then your password.
5. If the client asks for a password again and shows **Please enter your OTP password**, enter the six-digit code from your authenticator app.

You are connected when the button shows **Disconnect**. The tab **VPN Info** shows the address of your computer in the VPN.

## Disconnect

Select **Disconnect**. If you only close the window, the client may continue to run next to the clock, and the VPN stays connected.

## Sign in with a certificate file

Some servers need a certificate file. Its name ends with `.p12`. You get it from your administrator or in the portal on the page **Connect**.

1. Save the file in a folder that only you can open.
2. In the menu **Profiles**, select **Edit selected profile**.
3. Next to **User Certificate**, select **...** and choose the file. Leave **User Key** empty, because the file already contains the key.
4. Save the profile and connect.
5. Enter the password of the file. This is not your VPN password.

## Cisco Secure Client

Cisco Secure Client does not show the key pin of the server. Windows must trust the certificate of the server. If your administrator gave you a certificate file for this, install it first.

1. If your administrator gave you a profile (a file that ends with `.xml`), copy it into this folder before you connect for the first time:

   ```text
   C:\ProgramData\Cisco\Cisco Secure Client\VPN\Profile
   ```

2. Open Cisco Secure Client, enter the address of the server, and select **Connect**.
3. Enter your user name and your password. If the client asks for a second password, enter the six-digit code from your authenticator app.

## If you cannot connect

See [When It Does Not Connect](../when-it-does-not-connect/).
