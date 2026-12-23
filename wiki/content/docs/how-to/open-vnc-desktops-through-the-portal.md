---
title: Open VNC Desktops Through The Portal
weight: 5
---

The user portal can show internal VNC desktops in the browser to VPN users who are not connected to the VPN. An admin lists each desktop on the panel's **Apps** page with the users and groups who may open it, and the portal's **Apps** tab lists the desktops each user may open. Desktops need the user portal, `PANEL_PORTAL_ENABLED=true`.

## 1. Add a desktop

On **Apps**, the add button's **VNC desktop** opens a dialog:

- **Name**: the desktop's path, `/vnc/<name>/`, in lower-case letters, digits and hyphens.
- **Title**: what the portal's list calls it.
- **Host**: the name or address of the desktop's VNC server.
- **Port**: `5900` when left empty.
- **Users** and **Groups**: who may open it, separated by commas.

## 2. Let the users reach it

The firewall policy determines whether a user reaches the desktop, as it does for the user's VPN sessions: an allow rule from the user or a group of theirs to the desktop's address and port. See [Control What VPN Clients Reach](../control-what-vpn-clients-reach/). The portal never opens one of the server's own addresses or a cloud metadata address, and when the policy refuses a desktop, its page says why.

## 3. What users see

The portal's **Apps** tab lists a user's desktops under **Desktops**. Each opens at `/vnc/<name>/` on the portal and connects at once:

- A desktop that asks for a password, or a user name and a password, gets a dialog for them. They are the desktop's own and go to the desktop alone.
- A desktop that signs in with RSA keys, as RealVNC's servers can, shows its server key's type and signature, the first 8 bytes of the key's SHA-1, marked **New**, or **Changed** when it differs from the key the user accepted before. The portal keeps the key a user accepts and does not ask again while it matches.
- The desktop scales to the page. Buttons send Ctrl+Alt+Del and fill the screen.
- When a desktop ends, the page says why.

## How the portal treats a desktop

- This server relays the browser's connection to the desktop's VNC server and reads none of it. The desktop's password passes through and is not kept.
- The desktop's socket is taken only from the portal's own pages.
- Every 30 seconds the portal checks that the user may still reach the desktop, and signing out of the portal ends the user's open desktops at once.
- A desktop keeps the portal session alive only while the user gives it keyboard, mouse or touch input; one left alone closes when the session's idle time, `PANEL_SESSION_IDLE_MINUTES`, runs out. The **User portal** tab of **Settings** can let open desktops keep it alive instead.
- The audit log records each desktop's start and end, and each key a user accepts.
- The viewer is noVNC 1.7.0, served by the portal as its npm package publishes it. The page's import map names each module's SHA-384; a browser that checks import map integrity refuses a module that differs, and one that does not loads the same modules from the portal without that check. The page admits no other inline script.
- Removing or renaming a desktop, or pointing it at another host or port, forgets the keys users accepted for it. Removing a VPN user takes them off every desktop and forgets their keys.
- On a failover replica, which takes no changes, a key the user accepts is trusted for that connection alone.
