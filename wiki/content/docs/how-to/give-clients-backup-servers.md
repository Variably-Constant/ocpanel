---
title: Give Clients Backup Servers
weight: 7
---

Cisco AnyConnect and Secure Client take a profile from the server that lists the servers a user may connect to, each with backups the client tries when it does not respond. ocserv sends each client, as it signs in, the profile its `user-profile` option names, and the client keeps it for its next connection. On a host the profile stays ocserv.conf's own, as authentication does: the Settings page leaves **Backup servers** to the file.

Other clients, the OpenConnect client and NetworkManager among them, read no profile. For them, give every server one DNS name and move it, as [the last section](#clients-that-read-no-profile) describes.

## Write the profile

`ocpanel anyconnect-profile` writes the profile: every server listed, under the name users see, with all the others as its backups. List the servers in `BACKUP_SERVERS`, separated by commas, each an address with an optional port, followed by the name users see in brackets when it should differ, and give this server's own address, as clients reach it, in `VPN_ADDRESS`, with its port when that is not 443:

```bash
sudo env BACKUP_SERVERS="vpn1.example.com[Main office], vpn2.example.com[Second office]" \
    VPN_ADDRESS=vpn1.example.com ocpanel anyconnect-profile /etc/ocserv/vpn.example.com.xml
```

Behind [camouflage](../hide-the-server-with-camouflage/), add `CAMOUFLAGE_SECRET`, the same on every server: each address in the profile then carries the secret, and the profile turns on Disable Captive Portal Detection.

Name the file after the name users connect to: clients store a profile under its file name, so the servers of a cluster should all use the same one. Point ocserv.conf at it:

```text
user-profile = /etc/ocserv/vpn.example.com.xml
```

and have ocserv reload:

```bash
sudo occtl reload
```

Connected users stay connected; each client takes the new list at its next sign-in. To change the list, run the command again with the new one.

## Before you write it

- This server belongs in the list at the address clients reach it at. When the list leaves it out, the command adds it first, under that address.
- On each server of a [failover cluster](../set-up-failover/), write the same list, each with its own `VPN_ADDRESS`.
- ocserv sends one profile to every client, never one per user or group, and only to a signed-in client. The profile contains the servers' addresses and names and nothing else.
- ocserv's sample configuration advises against `user-profile` because it lets ocserv's workers open files. ocserv 1.6.0's workers may open files whether it is set or not, so the profile adds nothing there.

## Clients that read no profile

Give every server the same DNS name with a short time to live, such as 60 seconds, and turn on **Look up the server's name on every reconnect (dynamic DNS)**, `listen-host-is-dyndns` in ocserv.conf, so the OpenConnect client looks the name up again when it reconnects (see [Use A Dynamic DNS Name](../use-a-dynamic-dns-name/)). When a server is lost, point the name at another one. With a [floating address](../set-up-failover/#5-put-keepalived-on-each-server) the name never has to move: keepalived moves the address instead.

Every server needs a certificate for the name, the one its ocserv.conf's `server-cert` names. Sessions do not move between servers: a client that lands on another server signs in again.
