---
title: Open Linux Apps Through The Portal
weight: 6
---

Users can open a single Linux program in the browser, through the user portal. The program runs on a Linux computer in your network. There, the open-source program [Xpra](https://github.com/Xpra-org/xpra) shows the windows of the program as a web page. You add this web page to the portal as a web app.

You need the [user portal](../turn-on-the-user-portal/) and the [port for web apps](../publish-web-apps-through-the-portal/#1-open-the-port-for-web-apps) for this.

The commands on this page are for Alpine Linux 3.24. We tested them with Xpra 6.4.3 and its HTML5 client 17.1. The example opens the terminal program `xterm`.

## 1. Install Xpra

On the Linux computer, install Xpra, its HTML5 client and the program:

```bash
apk add xpra xpra-webclient xterm dbus xauth
```

## 2. Start Xpra

Do not run Xpra as root. Use an ordinary user, in this example the user `desk` with the ID 1000.

1. As root, create a folder for the files that Xpra needs while it runs:

   ```bash
   mkdir -p /run/user/1000 && chmod 700 /run/user/1000 && chown desk:desk /run/user/1000
   ```

2. As the user `desk`, start Xpra:

   ```bash
   XDG_RUNTIME_DIR=/run/user/1000 xpra start :100 --bind=none --bind-tcp=0.0.0.0:14500 \
       --html=on --start=xterm --daemon=no --mdns=no --pulseaudio=no --notifications=no \
       --webcam=no --printing=no --dbus-launch= --systemd-run=no
   ```

The most important options are:

- `--bind-tcp=0.0.0.0:14500` sets the port of the web page, here 14500.
- `--html=on` turns the web page on.
- `--start=xterm` starts the program. Enter your own program here.
- `--daemon=no` runs Xpra in the foreground, so that a service manager can control it.

The other options turn off functions that are not needed here, such as sound, printing and the webcam.

## 3. Protect the port of Xpra

With these options, Xpra does not ask for a password. Everyone who can connect to port 14500 can use the program. In the firewall of the Linux computer, allow connections to port 14500 only from the address of the VPN server. Users then have to go through the portal.

If ocpanel runs in Docker with the default network, the connections come from the address of the Docker host. Allow this address.

## 4. Add the program to the portal

1. In the panel, [add a web app](../publish-web-apps-through-the-portal/#2-add-an-app).
2. In **Address**, enter the address of the Linux computer with the port, such as `http://10.0.0.7:14500/`.
3. Choose the users and groups, and select **Add** at the bottom of the form.
4. If the card **Access** shows a warning, [allow the connection in the firewall](../apps/#allow-the-connection-in-the-firewall).

In the portal, the program is on the tab **Apps** under **Web apps**. The page shows the windows of the program, and the menu of Xpra is at the top left.
