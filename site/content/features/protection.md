---
title: Protection
weight: 4
icon: shield-check
description: Protection for an OpenConnect VPN server on the internet. Camouflage, bans, lockdowns during password attacks, location checks, country rules, CrowdSec, Suricata and post-quantum keys.
line: Stop strangers who guess passwords, people who have stolen one, and known attackers. Hide the server from programs that search for VPN servers.
lede: The port of a VPN server is open to the internet, so strangers find it and try passwords. ocpanel has several protections against this, and each one stops a different kind of attack.
features:
  - id: camouflage
    title: Camouflage
    text: |
      Some programs search the whole internet for VPN servers. With camouflage, your server looks to them like a web server without a website. They get the page `404 Not Found` and no sign-in.

      Only clients that have the secret can connect. The secret is a part of the server's address, for example `https://vpn.example.com/?7c1e9a0b4f2d`. Your users can copy this address from the user portal.

      The Docker image and the ocserv from the ocpanel packages reply to strangers exactly like an nginx web server without a website. Our tests compare the replies byte for byte.
    limits:
      - The server shows its certificate to everyone. Use a name for your server that does not contain "VPN".
      - ocserv starts an encrypted connection in a slightly different way than nginx. A program that compares such details can see that the server is not nginx.
    docs:
      - page: protection/hide-the-server-with-camouflage/
        text: Hide the server with camouflage
  - id: bans
    title: Bans and blocks
    text: |
      After several wrong passwords from one address, the VPN server bans this address for 5 minutes. If this happens three times within a day, the panel blocks the address for a day. A block closes the VPN, the panel, the portal and the metrics. If the panel has to block the same address again soon after that, the new block lasts twice as long, up to 30 days.

      You can also block an address or a whole network yourself, for as long as you choose. All these numbers are settings.
    shot:
      name: bans
      alt: The Bans page with banned addresses, addresses that are close to a ban, and a form to block an address or a network
    limits:
      - A ban works against one address that tries many passwords. In an attack from many addresses, each address tries only a few passwords and is never banned. The next protection is for this kind of attack.
    docs:
      - page: protection/ban-and-block-addresses/
        text: Ban and block addresses
  - id: attack-protection
    title: Attack protection
    text: |
      Many attackers use lists of stolen passwords and thousands of addresses. The server then never sees many wrong passwords from one address or for one account.

      ocpanel therefore counts all failed sign-ins to the VPN, the portal and the panel together. If too many fail within 10 minutes, ocpanel starts a lockdown. During a lockdown, users can sign in with a password only from networks and browsers that they have used before. From any other place, the server refuses even the correct password, because an attacker could have guessed it.

      Your users can still sign in from their usual places, so an attacker cannot lock them out. A lockdown lasts 15 minutes at first and ends by itself. You can also start and end one yourself.
    shot:
      name: attack-protection
      alt: The Attack protection tab during a lockdown, with its end, the failed sign-ins of the last 10 minutes and the locked accounts
      height: 1420
    needs:
      - The server first has to find out from which networks your users normally sign in. This takes seven days. If someone attacks the server during this time, it only sends a message to the admins.
    limits:
      - During a lockdown, a user in a new place cannot sign in with a password. A passkey or a company account still works in the portal, and the user can connect to the VPN after that.
      - If the portal and the panel are behind your own reverse proxy, the protection does not work for these two pages, because all sign-ins come from the address of the proxy.
    docs:
      - page: protection/stop-password-attacks/
        text: Stop password attacks
  - id: location-checks
    title: Location checks
    text: |
      If someone steals a password, they usually use it from another place than its owner. ocpanel compares each sign-in with the earlier sign-ins of the account: the place, the country, the network, the device and the time of day. It then gives the sign-in a score from 0 to 100. From 50 points, admins can get a message. From 80 points, the server refuses the sign-in.

      For example, if an account signs in from Sweden and an hour later from Brazil, the server refuses the second sign-in. Nobody can travel that fast.

      Before a user travels, you put the account on vacation. The server then sends messages about unusual sign-ins but does not refuse them.
    shot:
      name: location-refused
      alt: Two refused sign-ins with the country, the score and the reasons for the score
    limits:
      - For a new account, the server has too few earlier sign-ins to compare with. It refuses sign-ins only when the account has 10 sign-ins and the first one was 30 days ago.
      - The databases of places contain nothing about private addresses. A sign-in from a private address is never refused.
    docs:
      - page: protection/check-where-sign-ins-come-from/
        text: Check where sign-ins come from
  - id: countries
    title: Country rules
    text: |
      The firewall can block all connections from the countries on your list, or allow connections only from these countries. The rule applies to the VPN, the panel, the portal and the metrics. The page also shows from which countries the failed sign-ins of the last day came.

      A new Docker server blocks Iran and North Korea, and you can change this list. On a Linux host, no country is blocked until you choose one.
    shot:
      name: countries
      alt: The rule that blocks the listed countries, and the failed sign-ins of the last 24 hours by country
    limits:
      - The rule applies to new connections. Connections that are already open stay open.
      - An attacker can use a computer in another country. Country rules lower the number of attacks, but they do not replace a second factor.
    docs:
      - page: protection/block-countries/
        text: Block or allow countries
  - id: crowdsec
    title: CrowdSec
    text: |
      CrowdSec is a separate program that finds attackers in the logs of your servers. It also has a list of addresses that attacked other CrowdSec users.

      If you connect ocpanel to your CrowdSec, the firewall of your VPN server drops connections from all these addresses. ocpanel gets the newest bans every 10 seconds. It can also report the addresses that it blocks, so that your other servers can block them too.
    shot:
      name: crowdsec
      alt: The CrowdSec card with the last update, a search for an address, and two banned networks
    needs:
      - You have to install and run CrowdSec yourself, on the same computer as ocpanel or on another one.
    docs:
      - page: protection/block-attackers-with-crowdsec/
        text: Block attackers with CrowdSec
  - id: suricata
    title: Suricata
    text: |
      The other protections check who connects. Suricata checks what the connected devices send and receive. It looks for the patterns of known attacks, for example a computer with malware that contacts its attacker. It uses the free rules of ET Open and updates them every day.

      At first, Suricata only sends messages. For each family of rules, you can choose that Suricata also blocks the connection, disconnects the user, or locks the user until an admin unlocks the account.
    shot:
      name: ids-alerts
      alt: Three alerts of Suricata in the live events. For the first one, the connection was blocked and the user was disconnected
    needs:
      - Suricata uses about 0.5 GB of memory. While it updates its rules or checks a lot of traffic, it can use up to 1 GB.
      - On a Linux host, you install Suricata from your distribution and then turn it on in the panel. The Docker image already contains it.
    limits:
      - If Suricata blocks connections, every packet has to wait for its check. In our test, the upload of one user became slower, from about 1,000 Mbit/s to between 200 and 600.
      - Suricata cannot read the contents of encrypted connections, for example to a website with HTTPS.
    docs:
      - page: protection/detect-intrusions-with-suricata/
        text: Detect intrusions with Suricata
  - id: post-quantum-keys
    title: Post-quantum keys
    text: |
      A large quantum computer could break the keys that most servers use today. No such computer exists yet, but an attacker can record encrypted traffic now and decrypt it when one exists. New kinds of keys, called post-quantum keys, protect against this.

      The page **Keys and certificates** gives each key of your server and of your users one of three ratings. **Post-quantum** keys are safe against a quantum computer. **Interim** keys are the strongest of the older kinds. **Advisory** keys should be replaced, and the page helps you to do this.

      The Docker image and the ocserv from the ocpanel packages use the post-quantum key exchange ML-KEM when the VPN client supports it. You can also give the server and the certificates of your users ML-DSA keys.
    shot:
      name: key-exchange
      alt: The key exchange of the panel is rated post-quantum, and the one of this VPN server and its sessions is rated advisory
    needs:
      - Your users need a VPN client that supports the new keys. The manual lists the clients that we have tested. For Debian 13 and Ubuntu, the ocpanel package repository has an OpenConnect that supports them.
    limits:
      - Older VPN clients cannot connect to a server that has an ML-DSA key. The panel warns you before you replace a key.
    docs:
      - page: protection/move-to-post-quantum-keys/
        text: Move to post-quantum keys
---

| Protection | What this protection stops | On a new server |
|---|---|---|
| [Camouflage](#camouflage) | Programs that search the internet for VPN servers | On in the Docker image, off on a Linux host |
| [Bans and blocks](#bans) | One address that tries many passwords | On |
| [Attack protection](#attack-protection) | Many addresses that each try a few passwords | On, but for the first 7 days the server only sends messages |
| [Location checks](#location-checks) | A stolen password that someone uses from another place | On |
| [Country rules](#countries) | Connections from the countries that you choose | The Docker image blocks Iran and North Korea, a Linux host blocks no country |
| [CrowdSec](#crowdsec) | Addresses that attacked other servers before | Off until you connect your CrowdSec |
| [Suricata](#suricata) | Malware and attacks in the traffic of connected devices | On in the Docker image, but Suricata only sends messages. Off on a Linux host until you install Suricata and turn it on |
| [Post-quantum keys](#post-quantum-keys) | Someone who records traffic today to decrypt it later | On for the key exchange, if the server and the client both support it |

These protections do not replace a second factor. If users also need a [one-time code](/features/sign-in/#one-time-codes) or a [certificate](/features/sign-in/#certificates), an attacker cannot connect with a stolen password alone.
