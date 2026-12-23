---
title: Open Linux Apps Through The Portal
weight: 6
---

The user portal can open a single Linux program in the browser, such as a terminal or a desktop tool, for VPN users who are not connected to the VPN. [Xpra](https://github.com/Xpra-org/xpra) runs the program on a Linux host and serves it to browsers through its [HTML5 client](https://github.com/Xpra-org/xpra-html5); the panel lists Xpra's address as a web app, so the portal opens the program at `/apps/<name>/`, behind the portal's sign-in and the firewall policy. Set up web apps first; see [Publish Web Apps Through The Portal](../publish-web-apps-through-the-portal/).

Xpra (GPL-2.0-or-later) and its HTML5 client (MPL-2.0) are installed on the Linux host, not in ocpanel. This page was tested with Xpra 6.4.3 and its HTML5 client 17.1 from Alpine Linux 3.24's community repository.

## 1. Install Xpra and the program

On Alpine Linux, with `xterm` as the program:

```bash
apk add xpra xpra-webclient xterm dbus xauth
```

## 2. Start Xpra for the program

Run Xpra as an ordinary user, not as root, with a runtime directory of its own. As root, for the user `desk` with the uid 1000:

```bash
mkdir -p /run/user/1000 && chmod 700 /run/user/1000 && chown desk:desk /run/user/1000
```

Then, as `desk`:

```bash
XDG_RUNTIME_DIR=/run/user/1000 xpra start :100 --bind=none --bind-tcp=0.0.0.0:14500 \
    --html=on --start=xterm --daemon=no --mdns=no --pulseaudio=no --notifications=no \
    --webcam=no --printing=no --dbus-launch= --systemd-run=no
```

- `--bind-tcp` is the address and port the panel reaches, here port 14500 on every address; `--bind=none` leaves out Xpra's local socket.
- `--html=on` serves the HTML5 client on that port, and `--start` names the program.
- `--daemon=no` keeps Xpra in the foreground.
- The rest turn off what this setup does not use: mDNS announcements, sound, desktop notifications, the webcam, printing, D-Bus launching and `systemd-run`.

## 3. Let only the panel reach Xpra's port

Started this way, Xpra asks for no password of its own: whoever reaches its port gets the program. Let only the ocpanel server reach that port, with the Linux host's firewall, so that the portal's sign-in and the firewall policy determine who opens it.

## 4. List it as a web app

On **Apps**, add it as a web app as [Publish Web Apps Through The Portal](../publish-web-apps-through-the-portal/#2-add-an-app) describes, with Xpra's port as its address, such as `http://10.0.0.7:14500/`, and the users and groups who may open it. The firewall policy must let them reach that address and port; the **Access** card on **Apps** offers the rule.

## 5. What users see

The portal's **Apps** tab lists the program under **Web apps**. Opening it shows the program's window in the page, with Xpra's own menu bar at the top left.

The HTML5 client connects back through the page's own path with a WebSocket, and the proxy passes Xpra's `binary` subprotocol through; Xpra refuses a WebSocket without it. As with every web app, the open WebSocket is checked every 30 seconds and closed once the user may no longer open the app, as after signing out of the portal.
