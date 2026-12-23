---
title: Open RDP Desktops Through The Portal
weight: 6
---

The user portal can show internal RDP desktops in the browser to VPN users who are not connected to the VPN. An admin lists each desktop on the panel's **Apps** page with the users and groups who may open it, and the portal's **Apps** tab lists the desktops each user may open. Desktops need the user portal, `PANEL_PORTAL_ENABLED=true`.

## 1. Add a desktop

On **Apps**, the add button's **RDP desktop** opens a dialog:

- **Name**: the desktop's path, `/rdp/<name>/`, in lower-case letters, digits and hyphens.
- **Title**: what the portal's list calls it.
- **Host**: the name or address of the desktop.
- **Port**: `3389` when left empty.
- **Users** and **Groups**: who may open it, separated by commas.

The desktop's change dialog also has **Program**: a program's RemoteApp alias, such as `||notepad`, makes it a remote app that opens just that program, as [Open Windows Apps Through The Portal](../open-windows-apps-through-the-portal/) describes, and emptying it makes it the whole desktop again.

## 2. Let the users reach it

The firewall policy determines whether a user reaches the desktop, as it does for the user's VPN sessions: an allow rule from the user or a group of theirs to the desktop's address and port. See [Control What VPN Clients Reach](../control-what-vpn-clients-reach/). The portal never opens one of the server's own addresses or a cloud metadata address, and when the policy refuses a desktop, its page says why. The **Access** card on **Apps** names each listed user and group the policy does not let through, and **Grant access** offers the rule, for the firewall draft.

## 3. What users see

The portal's **Apps** tab lists a user's desktops under **Desktops**. Each opens at `/rdp/<name>/` on the portal:

- The first time, the page shows the TLS certificate the desktop presents: its subject, issuer, expiry and SHA-256, marked **New**, or **Changed** when it differs from the one the user accepted before. The portal keeps the certificate a user accepts and does not ask again while it matches.
- A sign-in dialog asks for the desktop's user name, domain and password. They are the desktop's own and go to the desktop alone.
- The desktop fills the page's width. Buttons send Ctrl+Alt+Del and fill the screen.
- When a desktop ends, the page says why.

## How the portal treats a desktop

- The browser runs ocpanel's own RDP client, built from source on Devolutions' IronRDP crates, and this server is its gateway: it connects to the desktop and makes the TLS handshake with it, checking the certificate against the one the user accepted. It opens desktops that offer TLS, with or without Network Level Authentication, and refuses one that offers only RDP's older security.
- With Network Level Authentication, the client sends the password only inside CredSSP and leaves it out of the RDP session, so no readable copy passes through this server. A desktop with TLS alone, such as xrdp's, receives the password inside the RDP session, which passes through this server in the clear between the two TLS connections it keeps. It is never stored or logged.
- The desktop's socket is taken only from the portal's own pages.
- Every 30 seconds the portal checks that the user may still reach the desktop, and signing out of the portal ends the user's open desktops at once.
- A desktop keeps the portal session alive only while the user gives it keyboard, mouse or touch input; one left alone closes when the session's idle time, `PANEL_SESSION_IDLE_MINUTES`, runs out. The **User portal** tab of **Settings** can let open desktops keep it alive instead.
- The audit log records each certificate a user accepts and each desktop's start and end.
- The portal serves the client's module and WebAssembly with their SHA-384 integrity, and the page admits WebAssembly, which the client runs, and no other inline script. IronRDP's connector is patched, when the client is built, to keep the password out of the RDP session under Network Level Authentication.
- Removing or renaming a desktop, or pointing it at another host or port, forgets the certificates users accepted for it. Removing a VPN user takes them off every desktop and forgets their certificates.
- On a failover replica, which takes no changes, a certificate the user accepts is trusted for that portal session alone.

Checked with xrdp 0.10.6, as Alpine 3.24 packages it, and with Windows Server 2019 (build 17763) using Network Level Authentication, in Microsoft Edge.
