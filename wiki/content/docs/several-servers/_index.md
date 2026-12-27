---
title: Several Servers
weight: 10
---

One VPN server is enough for most networks. With more servers, the VPN keeps working when one of them fails, more users can connect at the same time, or each of your offices can have its own server.

There are four ways to use several servers. You can combine them.

| What you want | What you set up | How the servers get the same data |
|---|---|---|
| When a server fails, a second server takes over. If your ocserv can [save sessions](keep-users-signed-in-through-a-restart/#what-you-need), your users do not have to sign in again. | [Failover](set-up-failover/) | The second server copies everything from the first one. |
| More users connect than one server can serve. | [A load balancer](run-several-servers-behind-a-load-balancer/) | You give all servers the same user file and the same certificate. |
| You have servers in different places, and you want to manage all of them in one panel. | [One panel for several servers](manage-several-servers/) | Each server has its own users and settings. In the panel, you can change several servers in one step. The servers also warn each other of attacks. |
| A VPN client tries another server when its own server does not respond. | [Backup servers](give-clients-backup-servers/) | The servers share no data. The VPN client gets a list of their addresses. |

{{< cards >}}
  {{< card link="set-up-failover/" title="Set Up Failover" subtitle="Let a second server take over when the first one stops working." >}}
  {{< card link="run-several-servers-behind-a-load-balancer/" title="Run Several Servers Behind A Load Balancer" subtitle="Divide your users among several servers." >}}
  {{< card link="upgrade-without-downtime/" title="Upgrade Without Downtime" subtitle="Install a new version while your users stay connected." >}}
  {{< card link="give-clients-backup-servers/" title="Give Clients Backup Servers" subtitle="Give VPN clients the addresses of your other servers." >}}
  {{< card link="manage-several-servers/" title="Manage Several Servers From One Panel" subtitle="See the sessions, users, firewall rules and blocks of all your servers in one place." >}}
{{< /cards >}}
