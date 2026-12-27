---
title: Install
layout: install
description: Install ocpanel on Debian, Ubuntu, Fedora, RHEL or Alpine from its signed package repository, on another Linux system with the installation script, or with the Docker image docker-openconnect.
lede: ocpanel runs on the same Linux computer as the VPN server ocserv. Select your system. If you use Docker, the image already contains ocserv and ocpanel.
---

## What the setup does

The command `ocpanel setup` reads the configuration of ocserv, writes the settings of ocpanel to the file `/etc/ocpanel/ocpanel.env`, and starts ocpanel. It also adds a script to the configuration of ocserv. ocserv runs this script each time a user connects or disconnects. If you already use a script of your own there, ocpanel runs your script too.

You have to choose three options:

- `--hostname` is the name with which you open the panel in the browser.
- `--allow` lists the networks from which you can open the panel. Devices that are connected to the VPN can always open the panel. If you leave out this option, only the server itself and these devices can open the panel.
- `--lan` lists the networks from which you can sign in with only a password. From all other networks, the panel also asks for a second factor, such as a code from your phone.

If your computer has a firewall, open TCP port 8443 in it for your own network. Do not open this port to the internet.

## Sign in for the first time

At the end of the setup, the command shows the address of the panel, for example `https://vpn.example.com:8443`. The password for the first sign-in is in the log of ocpanel. To show the log, run `sudo journalctl -u ocpanel` on the server.

[Install on a Linux host](https://docs.ocpanel.app/docs/get-started/install-on-a-linux-host/) in the docs explains each step. [First steps](https://docs.ocpanel.app/docs/get-started/first-steps/) shows how you sign in, add a user and connect a device.

## Remove ocpanel

To remove ocpanel from the configuration of ocserv, run `sudo ocpanel setup --uninstall`. If you remove the package, this happens automatically. ocserv then works as before.
