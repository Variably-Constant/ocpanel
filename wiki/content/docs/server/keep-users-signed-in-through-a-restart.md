---
title: Keep Users Signed In Through A Restart
weight: 7
---

The server saves the open VPN sessions of your users. When the server restarts, the VPN clients connect again by themselves. Your users do not have to sign in again, and their devices get the same VPN addresses as before. This works after a normal restart, after an update, and also after a crash.

In a [failover cluster](../set-up-failover/), it also works when the second server takes over. The VPN clients then continue their sessions on the second server.

This feature is on by default, if your ocserv can save sessions.

## What you need

- You need an ocserv that can save sessions. The Docker image contains one. For Alpine and Debian 13, install ocserv from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages). The ocserv packages of Debian, Ubuntu and Fedora themselves cannot save sessions. If you use one of them, the page **Settings** shows **Off**, and you cannot turn the feature on.
- Your users need a VPN client that connects again by itself after it has lost the connection. OpenConnect, for example, tries this for five minutes.

If you replace the ocserv from Debian with the one from the ocpanel package repository, all open sessions end one last time. After that, ocpanel turns on this feature by itself within a few seconds.

## How long a session is saved

After a restart, a VPN client has 300 seconds to connect again. If it takes longer, the user has to sign in again. You can change this time on the page **Settings**, on the tab **Connections**, with the setting **Time to reconnect without signing in**. In Docker, you can also set the variable `COOKIE_TIMEOUT`.

![A part of the tab Connections. The field Time to reconnect without signing in is marked, and to the right of it is the field Keep users signed in through a restart](/images/panel/settings-connections.png?box=20,590,1995,1030&mark=69,651,677,731)

The time begins when the server stops. After a crash, it begins at the last moment at which the server was certainly running. The server writes this moment to a file once a minute.

## In a failover cluster

The two servers copy the saved sessions from each other every three seconds. When the first server fails, the floating address moves to the second server. The VPN clients connect there and continue their sessions with the same VPN addresses.

- Both servers need ocpanel 1.3.0 or later and an ocserv that can save sessions. The Docker image contains both from version 3.1.0 on.
- The clocks of both servers must show the same time, because each session ends at a certain time of day. Use a time service such as NTP on both servers.
- The page **Failover** shows how many sessions a server has copied from the other one. If it could not copy them, the page shows the reason.
- If a user has signed in only a few seconds before the first server fails, the second server may not have a copy of this session yet. This user has to sign in again.

## When a session ends

A session ends on all servers, and the user has to sign in again, when one of these things happens:

- The user disconnects.
- An admin ends the session, or locks or removes the user.
- The session has lasted longer than the setting **Longest session** allows. The time before a restart counts too.
- The VPN client did not connect again within the time described above.

When a VPN client continues a session, ocpanel checks the same things as for a new connection: blocked addresses, the data allowance, the last day, the device and the location. In Docker, [your own scripts](../run-a-script-when-a-client-connects/) also run again.

## What the server saves

The server writes one file for each session to the folder `sessions` in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual). Only root can read these files. Each file contains the name and the group of the user, the VPN address, the public address of the device, and the name of the VPN client.

The files do not contain passwords. They also do not contain the cookie, which is the secret with which a VPN client continues its session. Someone who steals a file can therefore not use it to connect.

In a failover cluster, the copies from the other server are in the folder `panel/peer-sessions`. Backups do not contain saved sessions.

## Turn off saved sessions

If you want your users to sign in again after every restart, turn this feature off:

1. In the panel, open **Settings**, and select the tab **Connections**.
2. Set **Keep users signed in through a restart** to **Off**.
3. Select **Save settings**.

The server then deletes all saved sessions immediately. In Docker, you can also set the variable `SAVE_SESSIONS=false`.
