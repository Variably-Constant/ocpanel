---
title: Several servers
weight: 7
icon: hard-drives
description: Run more than one OpenConnect VPN server. Failover to a second server, upgrades while users stay signed in, one panel for all servers, load balancing and backup servers.
line: A second server takes over when the first one fails. Manage servers in different places from one panel.
lede: One VPN server is enough for most networks. With more servers, the VPN keeps working when one of them fails, more users can connect at the same time, and each of your offices can have its own server.
features:
  - id: failover
    title: Failover
    text: |
      A second VPN server takes over when the first one fails. The first server is called the primary, and the second one is called the replica. The replica copies the users, the settings and the open VPN sessions from the primary all the time.

      Your users connect to an extra address, which is called the floating address. When the primary fails, the program keepalived moves this address to the replica within a few seconds. The VPN clients then connect to the replica, and your users do not have to sign in again.

      A small program on a third computer, the witness, checks whether the primary has really failed. If it has, the replica becomes the new primary after about 30 seconds. If only the connection between the two servers is broken, the replica stays a replica. There are therefore never two primaries that accept different changes.

      When the first server works again, it copies everything that has changed in the meantime. After 5 minutes, it takes its role back.
    shot:
      name: failover-primary
      alt: The Failover page of the primary with the two servers of the cluster and a join token for another server
    needs:
      - You need two computers in the same network, one for each server. You also need an IP address in this network that no other device uses.
      - If you want to use the witness, you need a third computer for it. A Raspberry Pi is enough.
      - If your users should stay signed in, both servers need the Docker image, or the ocserv from the ocpanel packages for Alpine or Debian 13. With another ocserv, your users have to sign in again at the second server.
    limits:
      - When the first server loses its power, your users are without the VPN for 5 to 10 seconds. We measured this with OpenConnect and the Docker image. With the ocserv of another distribution, a VPN client notices the failure only when it checks its connection, which it does every 90 seconds.
      - If you leave out the witness, your users can still connect to the second server. But you have to make it the primary yourself before you can change anything there.
    docs:
      - page: several-servers/set-up-failover/
        text: Set up failover
  - id: upgrades
    title: Upgrades without a new sign-in
    text: |
      An upgrade restarts the VPN server. With two servers, you upgrade the replica first. Then you make it the primary, and your users move to it without a new sign-in. After that, you upgrade the other server.

      If you use Docker on only one computer, you can start a second container for the time of the upgrade.
    needs:
      - Both servers need ocpanel 1.3.0 or a later version. They also need the Docker image, or the ocserv from the ocpanel packages for Alpine or Debian 13. Otherwise, your users have to sign in again.
    limits:
      - When the users move to the other server, their connection is interrupted for less than 2 seconds.
    docs:
      - page: several-servers/upgrade-without-downtime/
        text: Upgrade without downtime
  - id: one-panel
    title: One panel for all servers
    text: |
      If you have VPN servers in different places, you can manage all of them in the panel of one server. This panel shows the sessions, the users, the firewall rules and the blocked addresses of all servers. You can change one server, or several servers in one step.

      Every server still works on its own. It has its own users, rules and settings, and its own panel. If the server with the common panel fails, the other servers keep working.

      For each server, you choose which admins can use it. If a server does not respond, the panel shows it and can send you a message.
    shot:
      name: servers
      alt: The Servers page with four servers, one of which does not respond, and with the sessions and versions of the others
      height: 1468
    needs:
      - The server with the common panel must be able to connect to the panels of the other servers.
      - You have to create an API token on each of the other servers and enter it in the common panel.
    limits:
      - To change settings, certificates, apps or admins of another server, you open its own panel.
      - If two servers have a user with the same name, these are different users with their own passwords.
    docs:
      - page: several-servers/manage-several-servers/
        text: Manage several servers from one panel
  - id: shared-warnings
    title: Servers that warn each other
    text: |
      An attacker can spread an attack over several servers, so that each server sees only a small part of it. Servers that you manage in one panel therefore send each other what they see, every 10 seconds: the failed sign-ins, the blocked addresses, and the networks that each account normally uses. If one server starts a [lockdown](/features/protection/#attack-protection), the others start one too.

      The servers of a failover cluster also count their failed sign-ins together.
    limits:
      - Each server that takes part gets the names of your accounts. You can turn this off for each server, for example for a server of another company.
    docs:
      - page: several-servers/manage-several-servers/#warn-the-other-servers-of-attacks
        text: Warn the other servers of attacks
  - id: load-balancer
    title: Load balancer
    text: |
      If more users connect than one server can serve, a load balancer can divide them among several servers. The manual has a complete example with two VPN servers and HAProxy.

      The load balancer tells each server the real address of the client, so that bans and location checks still work. Before you upgrade a server, you can stop it slowly: it accepts no new connections and gives its users time to move to another server.
    shot:
      name: settings-load-balancer
      alt: The settings for a server behind a load balancer
    needs:
      - You need a load balancer that supports the PROXY protocol, such as HAProxy. With this protocol, the load balancer tells the server the address of each client.
    limits:
      - The servers do not copy the sessions from each other. A user who moves to another server has to sign in again.
      - HAProxy cannot pass on UDP. The VPN then uses only TCP, which is slower.
    docs:
      - page: several-servers/run-several-servers-behind-a-load-balancer/
        text: Run several servers behind a load balancer
  - id: backup-servers
    title: Backup servers in the VPN client
    text: |
      A VPN client can try another server when its own server does not respond. Your server can send a list of your other servers to Cisco Secure Client. For all other VPN clients, you use one DNS name for all servers, and enter the address of another server in the DNS when one fails.
    limits:
      - The servers do not share their sessions, so your users have to sign in again at the other server.
    docs:
      - page: several-servers/give-clients-backup-servers/
        text: Give clients backup servers
---

There are four ways to use several servers. You can combine them.

| What you want | What you set up | How the servers get the same data |
|---|---|---|
| A second server takes over when the first one fails | Failover | The second server copies everything from the first one |
| More users connect than one server can serve | A load balancer | You give all servers the same user file and the same certificate |
| You manage servers in different places in one panel | One panel for all servers | Each server has its own users and settings |
| A VPN client tries another server | Backup servers | The servers share no data |
