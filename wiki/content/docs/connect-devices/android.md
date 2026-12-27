---
title: Android
weight: 5
---

This page explains how to connect with OpenConnect, a free app for Android 6 and later. If your organization uses the app from Cisco, go to [Cisco Secure Client](#cisco-secure-client).

## Install the app

You get OpenConnect from F-Droid, an app store for free software.

1. Install F-Droid from [f-droid.org](https://f-droid.org/).
2. In F-Droid, open [OpenConnect](https://f-droid.org/packages/net.openconnect_vpn.android/) and install it. F-Droid also installs updates of the app later.

## Add your server

1. Open OpenConnect. On the tab **Profiles**, tap the plus sign.
2. Enter the whole address of the server, such as `vpn.example.com`, and tap **OK**.
3. The app shows the settings of the new profile. You do not have to change them. Go back to the tab **Profiles**.

## Connect

1. On the tab **Profiles**, tap your server.
2. Android asks whether OpenConnect may set up a VPN connection. Tap **OK**.
3. The app may show a **Certificate warning** with a line that begins with **SHA1**. Compare this text with the SHA-1 fingerprint in the portal on the page **Connect**, or in the instructions from your administrator.
   - If the two are the same, select **Always connect**. The app does not ask again until the server gets a new certificate.
   - If they are different, select **No** and tell your administrator.

   ![The lower part of the page Connect in the user portal. The SHA-1 fingerprint in the last line is marked](/images/panel/portal-connect.png?box=40,1360,1960,1610&mark=797,1534,1392,1556)

4. Enter your user name and then your password. If you select **Save Password**, the app saves the password on the device.
5. If the app asks for a password again and shows **Please enter your OTP password**, enter the six-digit code from your authenticator app.

## Disconnect

Open the app or tap its notification, and then tap **Disconnect**.

## Useful settings

To change these settings for all servers, open the menu of the app and then **Settings**:

| Setting | What the setting does |
|---|---|
| **Reconnect on network change** | Connects again when your device changes between Wi-Fi and the mobile network. |
| **Pause when asleep** | Pauses the VPN while the screen is off, to save battery. |

To change these settings for one server, tap the settings button next to its profile:

| Setting | What the setting does |
|---|---|
| **CA certificate** | The certificate of the server's issuer. If you choose this file, the app shows no certificate warning. |
| **User certificate** and **Private key** | Your certificate file, if your server needs one. |
| **Clear saved passwords** | Deletes the password that the app saved. |

## Cisco Secure Client

Cisco Secure Client does not show the key pin or the fingerprint of the server. Your device must trust the certificate of the server. If your administrator gave you a certificate file for this, install it first.

1. Install Cisco Secure Client from [Google Play](https://play.google.com/store/apps/details?id=com.cisco.anyconnect.vpn.android.avf).
2. Open the app and accept the license.
3. Tap **Connections** and then the plus sign at the bottom right.
4. In **Description**, enter any name, such as `Office`. In **Server Address**, enter the whole address of the server. Tap **Done**.
5. Go back and turn on the switch next to **AnyConnect VPN**. In some versions of the app, its name is **Secure Client VPN**. If Android asks about the connection, tap **OK**.
6. Enter your user name and your password. If the app asks for a second password, enter the six-digit code from your authenticator app.

To disconnect, turn off the switch.

## If you cannot connect

See [When It Does Not Connect](../when-it-does-not-connect/).
