---
title: Open SSH Terminals Through The Portal
weight: 4
---

The user portal can open a terminal in the browser to internal SSH hosts for VPN users who are not connected to the VPN. An admin lists each host on the panel's **Apps** page with the users and groups who may open it, and the portal's **Apps** tab lists the terminals each user may open. Terminals need the user portal, `PANEL_PORTAL_ENABLED=true`.

## 1. Add a host

On **Apps**, the add button's **SSH host** opens a dialog:

- **Name**: the terminal's path, `/ssh/<name>/`, in lower-case letters, digits and hyphens.
- **Title**: what the portal's list calls it.
- **Host**: the name or address this server connects to.
- **Port**: `22` when left empty.
- **Users** and **Groups**: who may open it, separated by commas.

## 2. Let the users reach it

The firewall policy determines whether a user reaches the host, as it does for the user's VPN sessions: an allow rule from the user or a group of theirs to the host's address and port. See [Control What VPN Clients Reach](../control-what-vpn-clients-reach/). The portal never opens one of the server's own addresses or a cloud metadata address, and when the policy refuses a host, its page says why.

## 3. What users see

The portal's **Apps** tab lists a user's hosts under **Terminals**. Each opens at `/ssh/<name>/` on the portal with a dialog to sign in to the host:

- **User name**: the account on the host, the portal user's name to start with.
- **Password**, or a **Key file** with its passphrase. A key file is used for that session alone.

A host key the user has not accepted shows its algorithm and SHA-256 fingerprint, marked **New**, or **Changed** when it differs from the key the user accepted before. The sign-in goes to the host only after the user accepts the key, which the portal then keeps for that user. A host that asks questions of its own, such as a code, gets a dialog for them. The terminal follows the browser window's size and tells the host `xterm-256color`.

![The host key dialog for Build server: a new ssh-ed25519 key with its SHA-256 fingerprint, to compare with the key the host's admin gives, and the buttons that decline or accept it](/images/panel/ssh-host-key.png)

![The terminal page for Build server, connected to build.example.com:2224, after echo $TERM printed xterm-256color and stty size printed 28 117](/images/panel/ssh-terminal.png)

## How the portal treats a terminal

- The SSH session runs on this server, and the browser shows the terminal. The password, key file and passphrase are used for the sign-in and wiped; none is kept.
- The terminal's socket is taken only from the portal's own pages.
- Every 30 seconds the portal checks that the user may still reach the host, and signing out of the portal ends the user's open terminals at once.
- A terminal keeps the portal session alive only while the user gives it keyboard, mouse or touch input; one left alone closes when the session's idle time, `PANEL_SESSION_IDLE_MINUTES`, runs out. The **User portal** tab of **Settings** can let open terminals keep it alive instead.
- The audit log records each terminal's start and end, with the account on the host, and each host key a user accepts.
- The terminal's page alone admits inline style elements, which the terminal needs; its scripts and stylesheet load with integrity checks.
- Removing or renaming a host, or pointing it at another host or port, forgets the keys users accepted for it. Removing a VPN user takes them off every host and forgets their keys.
- On a failover replica, which takes no changes, a key the user accepts is trusted for that terminal alone.
