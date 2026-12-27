---
title: Require A Compliant Device
weight: 7
---

If your company manages its devices with Microsoft Entra ID, Microsoft has a list of these devices. The list also shows whether each device meets the rules that you have set, for example in Microsoft Intune. Such a rule can be that the disk is encrypted, or that the newest updates are installed. A device that meets all rules is called compliant.

You can require a compliant device for a VPN group. The members of this group can then connect only from a device that Entra ID lists as compliant. ocpanel asks Microsoft when the user connects, and then every 5 minutes. If the device is not compliant any more, ocpanel ends the connection.

You can also require a compliant device for a single app in the user portal. [Add Extra Checks To An App](../add-extra-checks-to-an-app/#ask-for-a-compliant-device) describes this.

## What you need

- Your company has to manage its devices with Microsoft Entra ID. You also have to set the rules for the devices there, for example with Microsoft Intune.
- Each device needs a certificate. The certificate tells the VPN server which device is connecting. A certificate authority (CA) of your company has to issue these certificates.
- You need an ocserv that can check these certificates. The Docker image contains one. For Alpine and Debian 13, install ocserv from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages). The ocserv packages of other distributions cannot do this.

## 1. Register ocpanel in Entra ID

ocpanel needs its own account at Microsoft to look up your devices:

1. Open the [Microsoft Entra admin center](https://entra.microsoft.com), go to **Entra ID** > **App registrations**, and select **New registration**.
2. Enter a name, such as `ocpanel device check`. Select **Accounts in this organizational directory only**. Leave **Redirect URI** empty, and select **Register**.
3. The page **Overview** now shows the **Application (client) ID** and the **Directory (tenant) ID**. Copy both.
4. Open **API permissions**, and select **Add a permission** > **Microsoft Graph** > **Application permissions**. Select `Device.Read.All`, and then **Add permissions**. With this permission, ocpanel can read the list of your devices. It cannot change anything.
5. Select **Grant admin consent**, and confirm. The column **Status** then shows that the permission is granted.
6. Open **Certificates & secrets** > **Client secrets**, and select **New client secret**. Choose the time after which the secret expires. The longest time is 24 months. Select **Add**, and copy the text in the column **Value**. Entra ID shows it only once.

## 2. Connect ocpanel to Microsoft

1. In the panel, open **Settings**, and select the tab **Device check**. Only owners can see it.
2. Enter the tenant ID, the client ID and the secret, and select **Save settings**.
3. Look at the card **Last check**. It shows whether the connection to Microsoft works. If it does not work, the card shows the message from Microsoft.

Leave **Microsoft cloud** on **Worldwide**, unless your company uses one of Microsoft's clouds for the US government or for China.

When the secret expires, the check stops working. Create a new secret in Entra ID before that day, and enter it on this tab.

You can also set these values with [variables](../environment-variables/#device-check).

## 3. Give each device a certificate

Microsoft Intune can install a certificate on each device. It uses a SCEP certificate profile for this:

1. Open the [Microsoft Intune admin center](https://intune.microsoft.com), and go to **Devices** > **Manage devices** > **Configuration** > **Create**.
2. Choose the platform of the devices, and then **SCEP certificate**.
3. Set these values. The other values depend on your CA. [Microsoft describes all of them](https://learn.microsoft.com/en-us/intune/device-configuration/certificates/scep-profiles).

   | Setting | Value |
   |---|---|
   | **Certificate type** | **User** or **Device**. On Windows, a certificate of the type **Device** is in the certificate store of the computer, and not in the store of the user. Choose the type that your VPN client can read. |
   | **Subject name format** | `CN={{AAD_Device_ID}}`. Intune replaces this text with the ID that the device has in Entra ID. |
   | **Key usage** | **Digital signature** |
   | **Extended key usage** | **Client Authentication** |
   | **Key storage provider (KSP)** | On Windows, **Enroll to Trusted Platform Module (TPM) KSP, otherwise fail**. Nobody can then copy the key to another device. |

You can also issue the certificates with a different program. The certificate must contain the ID of the device in Entra ID. ocpanel looks for it in these places, in this order:

1. In a URI in the alternative names of the certificate.
2. In a DNS name in the alternative names that begins with the ID, such as `{{AzureADDeviceId}}.devices.example.com`.
3. In the common name (CN) of the subject.

Do not use `{{DeviceId}}`. This is the ID of the device in Intune. Entra ID uses a different ID for the device.

Use a CA that issues certificates only for the devices of your company. If someone gets a certificate from this CA with the ID of a compliant device, the VPN server treats their device as compliant.

## 4. Enter the CA of the devices

1. On the tab **Device check**, go to the card **Devices' CA**, and select **Set the CA**.
2. Paste the certificate of the CA, or choose its file.

![The card Devices' CA with the CA Example Device CA and its last day. The button Set the CA is marked](/images/panel/device-check.png?box=20,1240,1995,1585&mark=69,1481,137,1549,1)

If your company has a root CA and a second CA below it that issues the device certificates, enter the certificate of the second CA. Do not enter the root CA.

From now on, ocserv asks every VPN client for the certificate of its device. A client without such a certificate can still connect, unless the user is in a group that requires a compliant device. The certificate does not replace the sign-in. Your users sign in as before.

ocpanel saves the CA as `certs/device-ca.pem` in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual), and enters this file in the option `device-ca-cert` of ocserv. If you have already set this option yourself, the tab shows your file, and you change the CA in your configuration. On a Linux host, this is `ocserv.conf`. In Docker, it is the variable `OCSERV_CONF_DEVICE_CA_CERT` or the file `ocserv-extra.conf`.

## 5. Require a compliant device for a group

Owners and operators can do this, after the connection to Microsoft works and the CA is set:

1. Open the page **Groups**, and open the settings of the group.
2. On the card **Device check**, select **Members need a compliant device**, and then **Save the device check**.

ocpanel immediately disconnects all members who are connected from another device.

- If a user is in several groups, one group with this setting is enough. It does not matter which group the user selects at the sign-in.
- ocpanel does not check users who are not in any group. Put these users in a group first.

## What happens when a user connects

| What Entra ID shows for the device | What the VPN server does |
|---|---|
| The device is compliant. | The user can connect. |
| The device is not compliant, or its compliance has expired. | The server refuses the user. |
| The device is disabled. | The server refuses the user. |
| The device has no result yet. | The server refuses the user. |
| The device is not in the list. | The server refuses the user. |

The server also refuses the user if the VPN client does not send a certificate of the device.

ocpanel uses a good result for 5 minutes. You can change this time on the tab **Device check**, in **Time between device checks**. You can enter 1 to 1440 minutes. After a bad result, ocpanel asks Microsoft again at each new attempt, so a user can connect as soon as the device is compliant.

## When Microsoft does not respond

ocpanel then uses the last result for a device, if it is not older than 24 hours. If there is no such result, the server refuses the user. If a user is connected and the result gets older than 24 hours, ocpanel ends the connection.

The dashboard shows a message under **Needs attention**. If you have turned on the alert **Device check**, you also get an alert with the reason.

## Block a lost device

1. In the Microsoft Entra admin center, go to **Entra ID** > **Devices** > **All devices**.
2. Select the device, and then **Disable**. You need the role Intune Administrator or Cloud Device Administrator for this.
3. ocpanel ends the VPN connection of the device at the next check. If you do not want to wait, open the tab **Device check** in the panel, and select **Check now** on the card **Last check**.

If the device is joined to both Active Directory and Entra ID, disable it in Active Directory. Otherwise, the next synchronization turns it on again in Entra ID.

## See the results

| Place in the panel | What you see there |
|---|---|
| **Settings**, tab **Device check** | All devices that ocpanel has checked in the last 24 hours. Devices that are not compliant are at the top. |
| **Sessions** | The device of each connected user, and whether it is compliant. |
| **Live events**, filter **Device check** | Every refused sign-in and every ended connection, with the reason. |
| **Alerts**, topic **Device check** | Turn this on to get a message for each of these events. See [Get Alerts](../get-alerts/). |
| **Audit log** | Ended connections (`device.refuse`), changes of a group (`vpn.group.device`), changes of the CA (`device.ca`), and each use of **Check now** (`device.test`). |

![The card Devices on the tab Device check. It lists four devices with their state in Entra ID, their user, and the time of the last check](/images/panel/device-check.png?box=20,2165,1995,2980)

## Limits

- **The server checks the certificate only at the sign-in.** If a VPN client loses the connection and connects again, for example after a change of the network, it does not sign in again. If someone copies the session of a VPN client to another device, the server does not notice this until the session ends.
- **Intune needs time.** A device sends its state to Intune about every 8 hours. Until then, Entra ID can still list a device as compliant that no longer meets your rules.
- **The user portal is separate.** Users can open the portal with every device. You can turn on the check for each app of the portal.
- **Browsers may ask for a certificate.** If someone opens the address of the VPN in a browser, the browser may show a list of certificates. The person can select any of them or cancel. The page opens in every case.
