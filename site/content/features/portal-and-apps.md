---
title: Portal and apps
weight: 3
icon: app-window
description: A user portal for VPN users. They help themselves and open internal websites, SSH terminals, Windows desktops and files in the browser, without a VPN client.
line: A website for your users. They help themselves and open internal websites, computers and files in the browser.
lede: The user portal is a website for the people who use your VPN. There they help themselves, and they open internal websites, computers and files in the browser, without a VPN client.
features:
  - id: user-portal
    title: The user portal
    text: |
      Users sign in with their VPN password, a passkey or their company account. In the portal, they can do these things without your help:

      - See how to connect a device, with links to the VPN clients and the address of the server.
      - Change their password, set up an authenticator app, and add passkeys.
      - See their own VPN connections, and end them.
      - Open the apps that you give them.

      You can give each app an icon, a color and a description. Users can search their apps, pin the important ones, and switch between four views.
    shot:
      name: portal-apps
      alt: The Apps tab of the user portal with a web app, an SSH terminal and two desktops
      height: 1400
    needs:
      - Your users must be able to connect to port 8444 of your server. You can allow this from everywhere or only from certain networks.
    limits:
      - The portal is off until you turn it on.
    docs:
      - page: users-and-groups/turn-on-the-user-portal/
        text: Turn on the user portal
      - page: connect-devices/use-the-portal/
        text: Use the user portal
      - page: apps/customize-the-portals-apps-tab/
        text: Customize the Apps tab
  - id: web-apps
    title: Internal websites
    text: |
      Users open an internal website, such as a wiki, a dashboard or the pages of a NAS, through the portal. The browser connects only to your VPN server, and the VPN server connects to the website. You do not have to open the website to the internet.

      You choose the users and groups for each app. For each access, ocpanel checks whether the user has the app and whether your firewall rules allow the connection. If you take an app away from a user, it closes within 30 seconds.

      Some websites do not work below the address of another website. You can give such an app its own name, such as `wiki.example.com`.
    shot:
      name: web-apps
      alt: The Apps page of the admin panel with a web app, an SSH host and two desktops, and the users and groups of each
      height: 965
    needs:
      - Your users must be able to connect to port 8448 of your server.
      - If you give an app its own name, you also need a DNS record and a certificate for this name.
    limits:
      - Web apps work only in a browser. A program on a phone or computer cannot sign in to the portal.
      - Apps without their own name run in the browser as one website, so a harmful app could read the pages of another one. Give important apps their own name.
      - A website that uses SAML for its own sign-in does not work.
    docs:
      - page: apps/publish-web-apps-through-the-portal/
        text: Publish web apps through the portal
  - id: ssh
    title: SSH terminals
    text: |
      Users open a terminal on an internal server in the browser. They sign in to this server with their own account there, with a password or with a key file from OpenSSH or PuTTY.

      At the first connection, the user compares the key of the server and accepts it. If the key changes later, the portal shows a warning, because another computer could be in its place.

      The audit log records when a user opened and closed a terminal. It does not record what the user types.
    shot:
      name: ssh-terminal
      alt: A terminal on a build server in the browser
      height: 900
    limits:
      - The SSH connection starts at the VPN server, so the password or the key file passes through it. ocpanel uses them only for the sign-in and does not save them.
    docs:
      - page: apps/open-ssh-terminals-through-the-portal/
        text: Open SSH terminals through the portal
  - id: desktops
    title: Windows and VNC desktops
    text: |
      Users open the desktop of a Windows computer in the browser. They need no Remote Desktop program and sign in with their own Windows account. If the computer uses Network Level Authentication, the browser encrypts the password so that only the Windows computer can read it.

      The portal also shows desktops over VNC, for example those of Linux computers.
    needs:
      - On a Windows computer, you have to turn on Remote Desktop. On other computers, you have to install a VNC server.
    limits:
      - We tested this with Windows Server 2019 and with xrdp 0.10.6 on Linux, in Microsoft Edge.
      - Many VNC servers do not encrypt the connection. The connection between the browser and your VPN server is always encrypted, but the one between the VPN server and the computer is then not.
    docs:
      - page: apps/open-rdp-desktops-through-the-portal/
        text: Open RDP desktops through the portal
      - page: apps/open-vnc-desktops-through-the-portal/
        text: Open VNC desktops through the portal
  - id: single-programs
    title: Single programs
    text: |
      Sometimes a user needs only one program on a Windows computer and not the whole desktop. The portal then shows only the windows of this program. Windows calls this a RemoteApp.

      For Linux programs, the open-source program Xpra shows the windows as a web page, and users open this page in the portal.
    shot:
      name: remote-app
      alt: The Windows program Notepad in the browser, without the Windows desktop
    needs:
      - On the Windows computer, you have to turn on Remote Desktop and allow the program as a RemoteApp. The manual shows how to do this.
      - For a Linux program, you have to install Xpra on the computer on which the program runs.
    limits:
      - We tested this with Windows Server 2019 and with Xpra 6.4.3 on Alpine Linux.
    docs:
      - page: apps/open-windows-apps-through-the-portal/
        text: Open Windows apps through the portal
      - page: apps/open-linux-apps-through-the-portal/
        text: Open Linux apps through the portal
  - id: files
    title: Files
    text: |
      Users open, download, upload, rename and delete files on a file server in the browser. This works with shared folders of Windows, of Samba and of most NAS devices, and with servers that have SSH. Users sign in with their own account at the file server and can do what this account is allowed to do.

      The portal first writes an upload to a temporary file. The file gets its real name when the upload is complete, so nobody opens half a file. The audit log records which files a user opened, downloaded, uploaded, renamed and deleted.
    shot:
      name: file-share
      alt: A shared folder in the browser with folders and files, and buttons to open, download, rename and delete them
    limits:
      - A file can have up to 1 GB. You can change this limit or turn it off.
      - File servers that accept only Kerberos do not work, because the portal signs in with NTLMv2.
      - Users can upload files, but not a whole folder.
    docs:
      - page: apps/open-file-shares-through-the-portal/
        text: Open file shares through the portal
  - id: single-sign-on
    title: Single sign-on
    text: |
      Many apps, such as Grafana and Gitea, can use another server for the sign-in. This server can be your user portal. Your users then sign in to these apps with their VPN account and do not need another password. The portal uses the standard OpenID Connect for this.

      For each app, you choose which users and groups can sign in. If a user signs out of the portal, the portal can also sign the user out of the app.
    shot:
      name: sso-apps
      alt: The apps that use the portal for their sign-in, with Grafana, its address, and the users who can sign in to it
    needs:
      - The app must support OpenID Connect, and the server of the app must be able to connect to the portal.
    limits:
      - We tested this with Grafana 12.4.14, Gitea 1.25.4 and Cloudflare Access.
    docs:
      - page: apps/sign-in-to-apps-with-the-portal/
        text: Sign in to apps with the portal
  - id: extra-checks
    title: Extra checks for an app
    text: |
      Some apps need more protection than others, for example the terminal of an important server. For each app, you can add these conditions:

      - The user has to use a passkey or a one-time code again. You choose after how many minutes.
      - The app opens only on a device that Microsoft Entra ID lists as compliant.
      - The app opens only on certain days and at certain hours.
      - The access of a user or a group ends after a certain day, for example for an external technician.

      When the hours or the last day are over, open pages of the app close within 30 seconds.
    shot:
      name: app-checks
      alt: "The extra checks of an app: a passkey or code again after 15 minutes, and open from Monday to Friday, 7 AM to 7 PM"
      height: 1290
      small: true
    needs:
      - If an app asks for a passkey or a code, each user of this app must have a passkey or an authenticator app.
    limits:
      - A user with a compliant device can bypass the device check on purpose and open the app on another device. If this is a risk for you, let users open the app only through the VPN.
    docs:
      - page: apps/add-extra-checks-to-an-app/
        text: Add extra checks to an app
---

The portal opens seven kinds of apps:

| Kind of app | What the user opens | What you need in your network |
|---|---|---|
| Web app | An internal website | A website that opens in your network |
| SSH host | A terminal on a server | A server on which SSH is turned on |
| RDP desktop | The desktop of a Windows computer | A Windows computer on which Remote Desktop is turned on |
| Remote app | One Windows program without the desktop | A Windows computer that allows the program as a RemoteApp |
| VNC desktop | The desktop of another computer | A computer on which a VNC server is installed |
| Linux app | One Linux program | A Linux computer on which Xpra is installed |
| File share | Folders, with upload and download | A Windows, Samba or NAS share, or a server on which SSH is turned on |
