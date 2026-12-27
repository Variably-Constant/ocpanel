---
title: Open Windows Apps Through The Portal
weight: 4
---

Users can open a single Windows program in the browser, through the user portal. They see only the windows of the program and not the whole desktop. The program runs on a Windows computer in your network. Windows calls this a RemoteApp.

You need the [user portal](../turn-on-the-user-portal/) for this, and Remote Desktop must be turned on on the Windows computer.

## 1. Allow the program on the Windows computer

Windows starts only programs that are on its list of allowed programs. On the Windows computer, open a command prompt as an administrator and add the program to the list. This example adds Notepad with the short name `notepad`:

```bat
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Terminal Server\TSAppAllowList\Applications\notepad" /v Path /t REG_SZ /d "C:\Windows\System32\notepad.exe" /f
```

The list has two limits:

- **It controls only the first program.** An allowed program [can start other programs](https://learn.microsoft.com/windows/win32/termserv/win32-tspublishedapplicationlist#remarks), for example through its menu to open a file. Allow only programs that you trust in this respect.
- **It can be turned off.** If the value `fDisabledAllowList` under `TSAppAllowList` is 1, Windows starts any program. The [default is 0](https://learn.microsoft.com/windows-hardware/customize/desktop/unattend/microsoft-windows-terminalservices-publishing-wmiprovider-fdisabledallowlist).

## 2. Add the program

1. In the panel, open **Apps**. Select {{< ui "Add" >}} at the top right of the page, and then **Remote app**.
2. In **Program**, enter two vertical bars and the short name from step 1, such as `||notepad`.
3. Fill in the other fields. They are the same as for an [RDP desktop](../open-rdp-desktops-through-the-portal/#1-add-the-desktop).
4. Select **Add** at the bottom of the dialog.
5. If the card **Access** shows a warning, [allow the connection in the firewall](../apps/#allow-the-connection-in-the-firewall).

You can also turn an RDP desktop into a remote app. Select the desktop on the page **Apps**, and fill in the field **Program** in its dialog. If you clear the field again, the remote app becomes a desktop.

## 3. Open the program

In the portal, the program is on the tab **Apps** under **Remote apps**. The user accepts the certificate of the Windows computer and signs in in the same way as for an [RDP desktop](../open-rdp-desktops-through-the-portal/#2-open-the-desktop). The page then shows the windows of the program.

![The remote app page for Notepad, connected to office.example.com:13389, with Notepad's window as Windows draws it on the dark area and hi typed in it](/images/panel/remote-app.png)

- If the program has several windows or a minimized window, the page shows a list of them. Select a window to bring it to the front.
- If the user closes the page, the program continues to run on the Windows computer. [Windows keeps the session](https://learn.microsoft.com/troubleshoot/windows-server/remote/remoteapp-sessions-disconnected), and the user sees the same windows when they open the program again.
- If Windows does not start the program, the page shows the reason, for example that the program is not on the list of allowed programs.

## Good to know

- Remote apps work only with Windows. With xrdp on Linux, the page stays empty.
- We tested remote apps with Windows Server 2019 and Microsoft Edge.
- The audit log records when a user opened and closed the program.

What the page about [RDP desktops](../open-rdp-desktops-through-the-portal/#which-computers-work) says about encryption and passwords also applies to remote apps.
