---
title: Apps In The Browser
weight: 6
---

Your users can open internal websites, computers and files in the browser, without a VPN client. They sign in to the [user portal](../turn-on-the-user-portal/) and see the apps that you gave them on the tab **Apps**. This helps on a computer where they cannot install a VPN client, or if you want to give someone access to one app and not to the whole network.

| Kind of app | What the user opens | What you need in your network |
|---|---|---|
| Web app | An internal website. | A website that opens in your network. |
| SSH host | A terminal on a server. | A server on which SSH is turned on. |
| RDP desktop | The desktop of a Windows computer. | A Windows computer on which Remote Desktop is turned on. |
| Remote app | One Windows program without the desktop. | A Windows computer that allows the program as a RemoteApp. |
| VNC desktop | The desktop of another computer. | A computer on which a VNC server is installed. |
| Linux app | One Linux program. | A Linux computer on which Xpra is installed. |
| File share | Folders, with upload and download. | A Windows, Samba or NAS share, or a server on which SSH is turned on. |

The VPN server connects to the app, and the browser connects only to the portal. You therefore do not have to open the app to the internet.

{{< cards >}}
  {{< card link="publish-web-apps-through-the-portal/" title="Publish Web Apps Through The Portal" subtitle="Open internal websites in the portal." >}}
  {{< card link="open-ssh-terminals-through-the-portal/" title="Open SSH Terminals Through The Portal" subtitle="Open a terminal on an internal server in the browser." >}}
  {{< card link="open-rdp-desktops-through-the-portal/" title="Open RDP Desktops Through The Portal" subtitle="Show a Windows desktop in the browser." >}}
  {{< card link="open-windows-apps-through-the-portal/" title="Open Windows Apps Through The Portal" subtitle="Show one Windows program without the desktop." >}}
  {{< card link="open-vnc-desktops-through-the-portal/" title="Open VNC Desktops Through The Portal" subtitle="Show a desktop over VNC in the browser." >}}
  {{< card link="open-linux-apps-through-the-portal/" title="Open Linux Apps Through The Portal" subtitle="Show one Linux program in the browser with Xpra." >}}
  {{< card link="open-file-shares-through-the-portal/" title="Open File Shares Through The Portal" subtitle="Work with files on a file server in the browser." >}}
  {{< card link="sign-in-to-apps-with-the-portal/" title="Sign In To Apps With The Portal" subtitle="Let users sign in to Grafana, Gitea and other apps with their portal account." >}}
  {{< card link="add-extra-checks-to-an-app/" title="Add Extra Checks To An App" subtitle="Ask for a passkey or a compliant device, or limit the days and hours." >}}
  {{< card link="customize-the-portals-apps-tab/" title="Customize The Portal's Apps Tab" subtitle="Give each app an icon, a color and a description." >}}
{{< /cards >}}

## Allow the connection in the firewall

It is not enough to add an app and choose its users. The [firewall rules](../control-what-vpn-clients-reach/) of the panel must also allow these users to connect to the address and the port of the app, in the same way as if they were connected to the VPN.

The page **Apps** in the panel checks this for you. If a user or a group cannot open an app, the card **Access** shows it with the label **No access** and the reason:

| Reason | Meaning |
|---|---|
| **No allow rule** | No firewall rule allows the connection. |
| **Denied by rule** and a number | The rule with this number forbids the connection. |
| **Server's own address** | The app has an address of the VPN server itself. The portal does not open such addresses. |
| **Cloud metadata address** | The address belongs to the management service of a cloud provider. The portal does not open such addresses. |
| **Unresolved** | The server cannot find an address for the name of the app. |

To allow the connection:

1. On the card **Access**, select the button **Grant access** in the row of the user or group.
2. Choose one of the changes. **New allow rule** adds a firewall rule for this user or group and this app. **Add to address group** adds the user or group to an address group that a firewall rule already allows. The panel shows what else uses this address group, because the user or group gets access to that too.
3. Select **Add to draft**. The change is now in the firewall draft and does not apply yet. The card shows **Allowed in draft**.
4. At the top of the page, the panel now shows that the firewall draft has changes. Select {{< ui "Apply" >}} there. A dialog lists the changes. Check them, and select **Apply**.

## What applies to all apps

- **Changes and sign-out**: When a user signs out of the portal, all of their open apps close immediately. If you take an app away from a user, it closes within 30 seconds.
- **Idle sessions**: The portal signs a user out if they do nothing for `PANEL_SESSION_IDLE_MINUTES`, which is 30 minutes by default. Typing, using the mouse and touching the screen in an app count as activity. A terminal, a desktop or a file page that is only open does not count. To change this, open **Settings** and select the tab **User portal**.
- **Audit log**: The [audit log](../read-the-audit-log/) records who opened which app and when.
- **Passwords**: Passwords and key files that users enter for a computer are used only for that sign-in. ocpanel does not save them.
- **Failover**: A [replica](../set-up-failover/) accepts no changes. If a user confirms a new key or certificate of a computer on a replica, the replica does not save it, and the user has to confirm it again the next time.
