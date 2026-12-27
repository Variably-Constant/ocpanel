---
title: Automate
weight: 11
---

You can let scripts and other programs do work that you would otherwise do in the panel. For example, a script can add a VPN user when someone starts at your company, or a monitoring program can end a session.

- **[Use the REST API](../use-the-rest-api/)** if a program should change something on the server or read its state. The REST API can manage VPN users, groups, firewall rules, sessions, bans and blocks.
- **[Run a script when a client connects](../run-a-script-when-a-client-connects/)** if the server should start your own script for each connection.
- **[Provision users from a directory](../provision-users-from-a-directory/)** if Microsoft Entra ID, Okta or another directory should create and remove your VPN users. You do not need a script for this.

{{< cards >}}
  {{< card link="use-the-rest-api/" title="Use The REST API" subtitle="Create a token, send a first request, and look up each request." >}}
  {{< card link="run-a-script-when-a-client-connects/" title="Run A Script When A Client Connects" subtitle="Start your own script for each connection and disconnection." >}}
{{< /cards >}}
