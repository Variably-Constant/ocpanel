---
title: Security
layout: security
description: How ocpanel protects an OpenConnect VPN server. Separated programs, sign-in, open ports, keys and certificates, signed packages, security tests before each release, and how to report a security problem.
lede: A VPN server is open to the internet and gives access to your network. This page explains how ocpanel protects the server, how we test this protection, and what you have to do yourself.
topics:
  - id: programs
    title: Separated programs
    text: |
      ocpanel consists of two programs, so that an error in one of them does not give an attacker access to everything:

      - **The web process** accepts the connections of browsers, so an attacker would attack this program first. It has no special rights on the computer, and it cannot read the files with the passwords, keys and tokens of the server. The only key that it gets is the key of the certificate for HTTPS.
      - **The helper** stores the passwords, keys and tokens, and it makes all changes. Browsers cannot connect to the helper. When an admin changes something, the web process sends a request to the helper. The helper then checks whether this admin is allowed to do this.

      The VPN server ocserv is separated in the same way. Each connected client has its own process without special rights. Only one process of ocserv uses the password file and the private key of the server.
    flow:
      - title: Browser
        text: An admin or a VPN user opens a page.
      - title: Web process
        text: Shows the pages. It has no special rights and cannot read stored passwords.
      - title: Helper
        text: Checks each request, stores the passwords and keys, and makes the changes.
      - title: VPN server and firewall
        text: Get their settings only from the helper.
    limits:
      - The helper runs as root, because it changes the firewall and the configuration of ocserv. Someone who has the root account of the computer can read everything on the server.
    docs:
      - page: background/security-model/
        text: Security model
  - id: sign-in
    title: Sign-in
    text: |
      These rules apply to the panel and the portal:

      - **Nobody can read the passwords.** The server stores only a hash of each password. This is a value from which nobody can calculate the password.
      - **Admins need a second factor** when they sign in from outside the networks that you trust. The second factor is a passkey or a one-time code.
      - **Wrong passwords lead to a lock.** After five wrong passwords one after the other, ocpanel locks the account or the address for 15 minutes.
      - **A sign-in ends after some time.** A person who does nothing for 30 minutes is signed out. After 12 hours, everyone has to sign in again.
      - **The panel and the portal are separate.** They have different ports and different accounts. Nobody can open the admin panel with the account of a VPN user.
      - **Other websites cannot misuse the sign-in of an admin.** The panel accepts changes only from its own pages. Other websites cannot use the cookies of the panel, and they cannot show the panel in a frame.

      Each admin has a [role](/features/users-and-groups/#admins), so you can limit what an admin can change. The [audit log](/features/monitoring-and-alerts/#audit-log) records every sign-in and every change.
    tasks:
      - Turn on a second factor for your VPN users. Until you do this, they need only a password. The page [Sign-in](/features/sign-in/) explains which second factors exist.
    docs:
      - page: server/add-admins/
        text: Add admins
      - page: sign-in/add-two-factor-login/
        text: Add two-factor login
  - id: open-ports
    title: Open ports
    text: |
      This table shows who can connect to the parts of a new server:

      | Part of the server | Who can connect |
      |---|---|
      | VPN | Everyone, except blocked addresses and blocked countries |
      | Admin panel | Devices that are connected to the VPN, and the networks that you have chosen during the installation |
      | User portal | Nobody, because the portal is off. When you turn it on, you can allow everyone or only certain networks |
      | Numbers for Prometheus | Nobody, until you create a token or open a port for Prometheus |
      | IPsec tunnels | In Docker, nobody until you create a tunnel. After that, only the gateway at the other end. On a Linux host, your own firewall controls these ports |

      With your [firewall rules](/features/network-and-firewall/#firewall), you choose to which computers a VPN user can connect. VPN clients cannot connect to each other, unless one of your rules allows it. A client also cannot send data in the name of another client, because the firewall checks the sender of each packet.

      With [camouflage](/features/protection/#camouflage), the VPN server looks like an empty web server to everyone who does not have the secret address.
    docs:
      - page: reference/ports/
        text: Ports and connections
  - id: attacks
    title: Attacks on passwords
    text: |
      Strangers find every VPN server on the internet and try passwords there. ocpanel has several protections against this, and each one stops a different kind of attack:

      - If one address tries too many passwords, the server bans this address.
      - If an attack comes from thousands of addresses, passwords work only from networks and browsers that your users have used before, until the attack is over.
      - If someone uses a stolen password in another country, the server can refuse the sign-in.

      The page [Protection](/features/protection/) explains these protections and all others.
    shot:
      name: bans
      alt: The Bans page with banned addresses, addresses that are close to a ban, and a form to block an address or a network
    docs:
      - url: /features/protection/
        text: All protections
  - id: keys
    title: Keys and certificates
    text: |
      The page **Keys and certificates** lists the keys, the signatures and the key exchanges of your server. Each of them has one of three ratings:

      - **Post-quantum**: These are made so that a quantum computer cannot break them. They are keys of the kind ML-DSA, and a key exchange with ML-KEM.
      - **Interim**: These are the strongest of the older kinds. They are P-384, P-521, and RSA keys and Diffie-Hellman groups with at least 3072 bits.
      - **Advisory**: You should replace these. They are P-256, X25519, X448, EdDSA, RSA keys with less than 3072 bits, signatures with SHA-1 or MD5, and all kinds that ocpanel does not recognize.

      For each key that you should replace, the page has a button that opens the next step.

      When the panel creates a certificate for a user, the private key is in a file with a passphrase. The panel shows the passphrase only once. It stores neither the private key nor the passphrase.
    shot:
      name: certificates-server
      alt: The Keys and certificates page with the key of the server, its signature and their ratings
    docs:
      - page: protection/move-to-post-quantum-keys/
        text: Move to post-quantum keys
      - page: server/use-your-own-certificate/
        text: Use your own certificate
  - id: your-data
    title: Your data
    text: |
      ocpanel does not send us any data. You do not need an account with us, there are no usage statistics, and the program does not contact us to look for new versions.

      The users, the settings and the logs are on your own server. If you use log streaming, alerts or other servers, ocpanel sends the data only to the addresses that you have entered. A backup that you make in the panel is encrypted, and nobody can open the file without your passphrase.

      The server contacts some services on the internet for certain tasks. For example, it finds out its own public address, and it downloads the lists of the addresses of each country. The manual lists all these connections with the reason for each.
    docs:
      - page: reference/ports/#connections-that-the-server-opens
        text: Connections that the server opens
      - page: reference/files/
        text: Files of the server
  - id: updates
    title: Packages and updates
    text: |
      This is how we protect the programs that you install:

      - **Packages**: Each package and each package repository has a digital signature. Your system checks the signature before it installs or updates ocpanel, so nobody can replace a package with a harmful one.
      - **Docker image**: We build ocserv, GnuTLS and strongSwan from the source code of their developers. The build checks the signature of the source code, and stops if a signature is wrong. When one of these programs or Suricata has a new version, a new image is published within a day. A new image is also published every week, so that it contains the newest security fixes of Alpine Linux.
      - **Libraries**: ocpanel uses libraries from other developers. Each change of ocpanel is checked against a public list of security problems in such libraries. A new version of a library must be at least 14 days old before we use it, unless it fixes a security problem. During this time, others can find harmful code in it.
      - **Source code**: ocpanel is free software with the license GPL-3.0. Everyone can read the source code and build the program. ocpanel is written in Rust, and the compiler is set to refuse every part of the program in which Rust cannot check the use of memory.
    tasks:
      - On a Linux host, update ocpanel with the package manager of your system, for example with `sudo apt update` and `sudo apt upgrade`.
      - With Docker, download the new image and start the container again.
    docs:
      - page: get-started/update-and-remove/
        text: Update or remove ocpanel
      - url: https://wiki.variablyconstant.com/docker-openconnect/guide/how-the-image-stays-current/
        text: How the image stays current
  - id: tests
    title: How we test the security
    text: |
      We look for security problems at three times:

      - **Each change of ocpanel** goes through more than 2,000 automatic tests.
      - **Each Docker image** is tested with real VPN clients before it is published. The programs Trivy, ZAP and testssl.sh look for security problems in the image and at its open ports.
      - **Before each release**, we attack a running server. The programs ZAP, nuclei and nikto go through the panel, the portal and the web apps, and semgrep checks the source code. After that, our own programs try attacks that these programs cannot try. For example, they send the requests of an owner with the account of a viewer, they change cookies and sign-in codes, they try to open files outside a shared folder, they forge the replies of a DNS server, and they guess passwords from many addresses.

      If one of these attacks works, or if one of the programs reports a problem that we have not checked yet, we do not publish the release.
    limits:
      - We wrote and ran these tests ourselves. No independent company has checked ocpanel so far.
    docs:
      - url: https://wiki.variablyconstant.com/docker-openconnect/guide/security-checks/
        text: All security checks
      - url: https://wiki.variablyconstant.com/docker-openconnect/guide/tests/
        text: All tests of the Docker image
  - id: your-part
    title: What you have to do yourself
    text: |
      ocpanel cannot do these things for you:

      1. **Turn on a second factor for your VPN users.** With a second factor, nobody can connect with a stolen password alone.
      2. **Do not open the admin panel to the internet.** Open the panel only in your own network or through the VPN.
      3. **Install new versions soon after they are published.** A new version can fix a security problem.
      4. **Make backups, and store them on another computer.** Store the passphrase in a different place than the backup.
      5. **Protect the computer itself.** Install the updates of the operating system. If you use SSH, allow the sign-in only with a key.
      6. **Let the panel send you messages.** You then find out about an attack while it happens. The page [Monitoring and alerts](/features/monitoring-and-alerts/#alerts) shows the ways that exist.
    docs:
      - page: server/back-up-and-restore-the-server/
        text: Back up and restore the server
      - page: monitoring/get-alerts/
        text: Get alerts
  - id: report
    title: Report a security problem
    text: |
      Have you found a security problem in ocpanel or in the Docker image? Please tell us about it privately first, so that we can fix it before someone misuses it. Do not describe it in a public issue.

      1. Open the form for [ocpanel](https://github.com/Variably-Constant/ocpanel/security/advisories/new) or for the [Docker image](https://github.com/MarkusMcNugen/docker-openconnect/security/advisories/new) on GitHub. You need a GitHub account for this. Only the developers can read your report.
      2. Describe what an attacker can do, which version you use, and how we can repeat the problem.

      We write our reply into the same report. When the problem is fixed, we publish a new version and describe the problem in its release notes.
---
