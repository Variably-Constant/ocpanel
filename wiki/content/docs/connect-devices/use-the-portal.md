---
title: Use The User Portal
weight: 6
---

The user portal is a website of your VPN server. There you can:

- Find everything that you need to set up a VPN client.
- Open websites, computers and files in the network without a VPN client.
- Change your password, set up an authenticator app and end your connections.

Your administrator gives you the address of the portal, such as `https://vpn.example.com:8444/`. Your administrator also decides which parts you can use, so some parts that this page describes may be missing on your portal.

## Sign in

![The portal's sign-in page: user name, password, and buttons for a passkey and for a provider](/images/panel/portal-sign-in.png)

You can sign in in one of these ways:

- **With your VPN password**: Enter your user name and your password, and select **Sign in**. If the portal asks for a code, enter the six-digit code from your authenticator app.
- **With a passkey**: Select **Sign in with a passkey**, and confirm with the PIN, the fingerprint or the face recognition of your device. You must [add a passkey](#add-a-passkey) first.
- **With your company account**: Select **Sign in with** and the name of the provider, such as Microsoft.

If you do nothing for 30 minutes, the portal signs you out. Your administrator can set another time.

## Open an app

The tab **Apps** shows the websites, terminals, computers and files that you can open. They open in the browser, and you do not have to be connected to the VPN.

![The portal's Apps tab: a search box, the view buttons, the recent apps, and the apps by kind](/images/panel/portal-apps.png)

- To find an app, type a part of its name into the search field.
- To change how the apps are shown, use the buttons at the top right.
- To move an app to the top of its section, select its pin.

Some apps open only at certain hours, or ask for a passkey or a code first. The portal shows this when you open the app.

## Set up a VPN client

The tab **Connect** shows what you enter in a VPN client. You can copy each part with the button {{< ui "Copy" >}} next to it:

- **Server**, or **Address with its secret** if your server has a secret address.
- **Server key pin** and the fingerprint of the certificate. Your client shows one of these when you connect for the first time. Compare them.
- The complete command for OpenConnect with your user name.
- The certificate files that Cisco Secure Client needs.

The pages for [Windows](../windows/), [macOS](../macos/), [Linux](../linux/), [iPhone and iPad](../iphone-and-ipad/) and [Android](../android/) explain the steps.

If you can use only a certain amount of data, **Your data allowance** shows how much you have used and when the counting starts again.

## Get a certificate file

You need this only if your VPN server uses certificates. The tab **Connect** then has the card **Certificate**.

1. On this card, select **Get a key file**.
2. Choose the encryption. Use **AES-256** for most devices. For macOS 14, iOS 17 and older versions of Android, use **3DES, for older devices**.
3. Select **Get the key file**.
4. Download the file and write down its passphrase. The portal shows both only once.
5. Open the file on your device and enter the passphrase. This works on Windows, macOS, iPhone, iPad and Android.

## Change your password

1. Open the tab **Account**.
2. Under **Password**, enter your current password once and the new password twice.
3. Select **Change password**.

The portal then ends your other connections and signs you out on other devices. If your VPN client saved the old password, enter the new one there.

## Set up an authenticator app

An authenticator app on your phone shows a new six-digit code every 30 seconds. With the code, nobody can sign in with your password alone.

1. Open the tab **Account**. Under **Authenticator app**, start the setup. If you already use an authenticator app, enter its current code.
2. On your phone, open the authenticator app and add an account.
3. Scan the QR code with the app, or type the key.
4. In the portal, enter the six-digit code that the app shows.

If you set up a new app, the old one stops working. If you do not have your old phone anymore, ask your administrator to reset the authenticator.

## Add a passkey

With a passkey, you can sign in to the portal without a password. You cannot use it for the VPN client.

![The Passkeys card on the Account tab: one passkey with when it was added, and the field for a new one](/images/panel/portal-passkeys.png)

1. Open the tab **Account**.
2. Under **Passkeys**, enter a name for the passkey, such as `Phone`.
3. Select **Add a passkey**, and confirm with the PIN, the fingerprint or the face recognition of your device.

If the portal asks you to confirm who you are, enter your password or a code. If it asks for a recent sign-in, sign out and sign in again.

## End a VPN connection

On the tab **Account**, the list **VPN connections** shows all devices that are connected with your user name. To end a connection, select {{< ui "Disconnect" >}} in its row.

If you do not know one of the devices, someone else may have your password. End the connection and [change your password](#change-your-password).
