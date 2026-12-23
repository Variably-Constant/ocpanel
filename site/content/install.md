---
title: Install
layout: install
description: Install ocpanel from its signed package repositories on Debian, Ubuntu, Fedora, RHEL or Alpine, as a static binary, or on Docker in the docker-openconnect image.
lede: ocpanel runs beside a configured ocserv on a Linux host with systemd or OpenRC. Add the package repository, install ocpanel and set it up.
---

## After setup

`ocpanel setup` writes `/etc/ocpanel/ocpanel.env` from ocserv.conf, makes ocpanel's session hook ocserv's connect-script and disconnect-script, which hands each session on to the scripts ocserv.conf named before, and starts ocpanel.

`--allow` names the networks that may reach the panel besides VPN clients, and `--lan` those where a password alone signs in; without `--allow`, only the host itself and VPN clients reach it.

setup prints the panel's address, and ocpanel's log shows the first admin's one-time password. `ocpanel setup --uninstall` undoes it, as removing the package does.

The [getting started tutorial](https://docs.ocpanel.app/docs/tutorials/getting-started/) walks through the first sign-in.
