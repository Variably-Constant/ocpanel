---
title: Open RDP Desktops Through The Portal
weight: 3
---

Users can open the desktop of a Windows computer in the browser, through the user portal. They need no VPN client and no Remote Desktop program. They sign in to the computer with their own Windows account.

You need the [user portal](../turn-on-the-user-portal/) for this, and Remote Desktop must be turned on on the Windows computer.

## 1. Add the desktop

1. In the panel, open **Apps**. Select {{< ui "Add" >}} at the top right of the page, and then **RDP desktop**.
2. Fill in the fields:

   ![The upper part of the dialog Add RDP desktop, filled in](/images/panel/desktop-add.png?box=20,20,964,915)

   | Field | What to enter |
   |---|---|
   | **Name** | A short name of lowercase letters, digits and hyphens, such as `office-pc`. It becomes a part of the address, `/rdp/office-pc/`. |
   | **Title** | The name that users see in the portal. |
   | **Host** | The name or the address of the computer. |
   | **Port** | The port of Remote Desktop. If you leave it empty, the portal uses 3389. |
   | **Users** and **Groups** | Who can open the desktop. Separate several names with commas. |
   | **Extra checks** | [More conditions](../add-extra-checks-to-an-app/), such as a passkey. A new desktop has none. |

3. Select **Add** at the bottom of the dialog.
4. If the card **Access** shows a warning, [allow the connection in the firewall](../apps/#allow-the-connection-in-the-firewall).

If users need only one program and not the whole desktop, see [Open Windows Apps Through The Portal](../open-windows-apps-through-the-portal/).

## 2. Open the desktop

This is what a user does:

1. In the portal, open the tab **Apps** and select the computer under **Desktops**.
2. The first time, the portal shows the certificate of the computer with the label **New**. Compare the SHA-256 value with the one that the admin of the computer gave you, and accept the certificate.
3. Enter the user name, the domain and the password of the Windows account.

The desktop then fills the width of the page. One button sends Ctrl+Alt+Del to the computer, and another button shows the desktop on the full screen. If the connection ends, the page shows the reason.

The portal saves the accepted certificate for this user and does not ask again. If the computer later has another certificate, the portal shows it with the label **Changed**. Windows creates a new certificate from time to time, but another certificate can also mean that someone redirects the connection. Ask the admin of the computer if you are not sure.

## Which computers work

The computer must support an encrypted connection with TLS. All current versions of Windows do. The portal refuses a computer that supports only the older security of RDP. We tested Windows Server 2019 and, on Linux, xrdp 0.10.6, both in Microsoft Edge.

**Turn on Network Level Authentication on the computer.** The browser then encrypts the password so that only the computer can read it. Without Network Level Authentication, for example with xrdp, the password passes through the VPN server in readable form. ocpanel does not save it or write it to a log.

## Good to know

- The connection to the computer runs through the VPN server. The browser contains the RDP client, which is based on the open-source project IronRDP from Devolutions. ocpanel serves this client itself, and the browser checks that nobody changed it.
- If you rename or remove the entry, or change its host or port, the portal deletes the certificates that users accepted. They have to accept the certificate again.
- The audit log records the start and the end of each desktop, and each accepted certificate.

[What applies to all apps](../apps/#what-applies-to-all-apps) explains when an open desktop closes.
