---
title: iPhone And iPad
weight: 4
---

This page explains how to connect with Cisco Secure Client, a free app from the App Store.

Cisco Secure Client does not show the key pin of the server. Your iPhone or iPad must trust the certificate of the server. If your administrator gave you a certificate file for this, [install it first](#install-the-certificate-of-the-server).

## Install the app

1. Install [Cisco Secure Client](https://apps.apple.com/app/cisco-secure-client/id1135064690) from the App Store.
2. Open the app. On the home screen, its name is **AnyConnect** or **Secure Client**.

## Add your server

1. Tap **Connections** and then **Add VPN Connection**.
2. In **Description**, enter any name, such as `Office`.
3. In **Server Address**, enter the whole address of the server, such as `vpn.example.com`.
4. Tap **Save**.
5. Your device asks whether the app may add VPN configurations. Tap **Allow** and enter the passcode of the device.

## Connect

1. Turn on the switch next to **AnyConnect VPN**. In some versions of the app, its name is **Secure Client VPN**.
2. If the app asks for a group, choose the group that your administrator told you.
3. Enter your user name and your password.
4. If the app asks for a password again and shows **Please enter your OTP password**, enter the six-digit code from your authenticator app.

You are connected when **Details** shows **Connected**.

## Disconnect

Turn off the same switch.

## Install the certificate of the server

You need this only if your administrator gave you a certificate file.

1. Open the file on your device. You can also download it with Safari in the portal, on the page **Connect**. The device shows that a profile was downloaded.
2. Open **Settings**, tap the downloaded profile, and install it.
3. Open **Settings > General > About > Certificate Trust Settings** and turn on full trust for the certificate.

Install such a certificate only if you got it from your administrator. Your device will also trust all other certificates that come from the same issuer.

## If you cannot connect

See [When It Does Not Connect](../when-it-does-not-connect/).
