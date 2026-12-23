---
title: Open Windows Apps Through The Portal
weight: 6
---

The user portal can open a single Windows program in the browser as a RemoteApp, showing just that program's windows, for VPN users who are not connected to the VPN. The program runs on a Windows host the portal reaches over RDP, and the panel lists it as an RDP desktop that names the program. Set up RDP desktops first; see [Open RDP Desktops Through The Portal](../open-rdp-desktops-through-the-portal/).

## 1. Let the host start the program

Windows starts a program as a RemoteApp only when its RemoteApp allow list includes it. On the host, as an administrator, list the program under an alias of its own, here Notepad as `notepad`:

```bat
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\TSAppAllowList\Applications\notepad" /v Path /t REG_SZ /d "C:\Windows\System32\notepad.exe" /f
```

The list applies while `fDisabledAllowList`, beside `Applications` under `TSAppAllowList`, is 0, [Windows' default](https://learn.microsoft.com/windows-hardware/customize/desktop/unattend/microsoft-windows-terminalservices-publishing-wmiprovider-fdisabledallowlist); at 1 the host starts any program a client requests. The list determines which program a connection starts, and [does not stop that program from starting others](https://learn.microsoft.com/windows/win32/termserv/win32-tspublishedapplicationlist#remarks), so list programs whose menus and dialogs give users nothing more than you intend.

## 2. Add the program

On **Apps**, the add button's **Remote app** opens the dialog [Open RDP Desktops Through The Portal](../open-rdp-desktops-through-the-portal/#1-add-a-desktop) describes, with **Program** besides: the program's alias after two vertical bars, such as `||notepad`. Give it the host's address and port and the users and groups who may open the program. The page lists it under **Remote apps**, and **Details** shows the program under its host. The firewall policy must let the users reach the host's address and port; the **Access** card names anyone it does not let through and offers the rule.

## 3. What users see

The portal's **Apps** tab lists the program under **Remote apps**. Its page asks for the host's certificate and the sign-in as a desktop's page does, then shows the program's windows as Windows draws them, on a dark area that the page scales to its width, and passes the keyboard, the mouse and the wheel to them:

- While the program has two windows or more, or a minimized one, a list of its windows beside the page's status brings the one chosen to the front, restoring it from minimized.
- When Windows does not start the program, the page says the desktop did not start it, and why when the allow list leaves the program out or the host does not find it.
- Leaving the page leaves the program running in the user's session on the host, which [Windows keeps](https://learn.microsoft.com/troubleshoot/windows-server/remote/remoteapp-sessions-disconnected), and the next opening returns to it.

![The remote app page for Notepad, connected to office.example.com:13389, with Notepad's window as Windows draws it on the dark area and hi typed in it](/images/panel/remote-app.png)

## How the portal treats a remote app

- The browser runs ocpanel's own RDP client, as for an RDP desktop, built from source on Devolutions' IronRDP crates, and the portal serves its module and WebAssembly with their SHA-384 integrity. Its connection goes through the same gateway as an RDP desktop's, with the same certificate check, sign-in, socket checks and session keep-alive.
- When the host uses Network Level Authentication, the client sends the password only inside CredSSP and leaves it out of the RDP session, so no readable copy passes through this server. IronRDP's connector is patched for this when the client is built.
- The client requests the program the entry names from the host; the host's allow list determines what starts.
- A remote app needs a Windows host: xrdp 0.10.6 signs the client in but sends none of the program's windows, so the page stays empty.
- The audit log records each opening and closing with the remote app's name and its program.

Checked with Windows Server 2019 (build 17763) in Microsoft Edge, with Notepad on the allow list: `||notepad` opens it, a program the list leaves out is refused, and the page sends no readable copy of the password.
