---
title: Open VNC Desktops Through The Portal
weight: 5
---

Users can open a desktop over VNC in the browser, through the user portal. They need no VPN client and no VNC program.

You need the [user portal](../turn-on-the-user-portal/) for this, and the computer needs a VNC server.

## 1. Add the desktop

1. In the panel, open **Apps**. Select {{< ui "Add" >}} at the top right of the page, and then **VNC desktop**.
2. Fill in the fields:

   ![The upper part of the dialog Add VNC desktop, filled in](/images/panel/vnc-desktop-add.png?box=20,20,964,915)

   | Field | What to enter |
   |---|---|
   | **Name** | A short name of lowercase letters, digits and hyphens, such as `lab-pc`. It becomes a part of the address, `/vnc/lab-pc/`. |
   | **Title** | The name that users see in the portal. |
   | **Host** | The name or the address of the computer. |
   | **Port** | The port of the VNC server. If you leave it empty, the portal uses 5900. |
   | **Users** and **Groups** | Who can open the desktop. Separate several names with commas. |
   | **Extra checks** | [More conditions](../add-extra-checks-to-an-app/), such as a passkey. A new desktop has none. |

3. Select **Add** at the bottom of the dialog.
4. If the card **Access** shows a warning, [allow the connection in the firewall](../apps/#allow-the-connection-in-the-firewall).

## 2. Open the desktop

This is what a user does:

1. In the portal, open the tab **Apps** and select the computer under **Desktops**.
2. If the VNC server needs a password, or a user name and a password, enter them.

The desktop then appears in the page and adapts to its size. One button sends Ctrl+Alt+Del to the computer, and another button shows the desktop on the full screen. If the connection ends, the page shows the reason.

Some VNC servers, such as those of RealVNC, prove their identity with a key. The first time, the portal shows the signature of this key with the label **New**. Compare it with the signature that the admin of the computer gave you, and accept it. If the portal later shows the label **Changed**, the computer has another key. Ask the admin of the computer before you accept it.

## Good to know

- **Encryption**: Many VNC servers do not encrypt the connection. The connection between the browser and the VPN server is always encrypted, but the connection between the VPN server and the computer is then not. Use this only in a network that you trust.
- **New host or port**: If you rename or remove the entry, or change its host or port, the portal deletes the keys that users accepted. They have to accept the key again.
- **Audit log**: The audit log records the start and the end of each desktop, and each accepted key.
- **The viewer**: The page uses the open-source program noVNC 1.7.0. ocpanel serves it itself.

[What applies to all apps](../apps/#what-applies-to-all-apps) explains when an open desktop closes.
