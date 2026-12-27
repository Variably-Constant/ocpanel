---
title: Operation and automation
weight: 8
icon: gear-six
description: Run an OpenConnect VPN server with ocpanel. Settings with explanations, encrypted backups, restarts without a new sign-in, a REST API, your own scripts, signed packages and a Docker image.
line: Settings with explanations, encrypted backups, restarts that users do not notice, a REST API and signed packages.
lede: These features help you to run the server for a long time. You change settings in the browser, save the whole server in one file, and let your own programs do the work that repeats.
features:
  - id: settings
    title: Settings
    text: |
      You change the settings of the VPN server in the panel. Each setting has a short explanation behind a question mark. The panel checks each value before it saves it, and shows the reason if a value is not valid.

      Most changes apply immediately, and only to users who connect from then on. If a change needs a restart, the panel shows a mark until you have restarted the server.

      If you want to have the configuration of your server in a file, you can set most options with variables instead, for example in `docker-compose.yml`. You can also set options of ocserv that the panel does not show.
    shot:
      name: settings-connections
      alt: The Connections tab of the settings with fields for the number of clients, time limits and speed limits
    limits:
      - Only owners can change settings.
      - On a Linux host, a few settings belong to your own file `ocserv.conf`, for example the way in which users sign in. The panel shows these settings, but you change them in the file.
    docs:
      - page: server/change-a-setting/
        text: Change a setting
      - page: reference/environment-variables/
        text: All variables
      - page: server/customize-ocserv/
        text: Customize ocserv
  - id: backups
    title: Backups
    text: |
      A backup is one encrypted file that contains the whole server: the users, the settings, the certificates and the logs of the panel. If the computer breaks, you restore the backup on a new computer. Your users can then connect again without any change on their devices.

      You can make a backup in the panel or with a command, for example every night. The file is a normal archive that is encrypted with the open-source program age, so you can also open it without ocpanel.
    limits:
      - Nobody can open a backup without its passphrase. Store the passphrase in a safe place outside the server.
    docs:
      - page: server/back-up-and-restore-the-server/
        text: Back up and restore the server
  - id: restarts
    title: Restarts without a new sign-in
    text: |
      The server saves the open VPN sessions. After a restart, an update or a crash, the VPN clients connect again by themselves. Your users do not have to sign in again, and their devices get the same VPN addresses as before.

      When a client continues its session, the server checks the same things as for a new connection, such as blocked addresses, the data allowance and the device.
    needs:
      - You need the Docker image, or the ocserv from the ocpanel packages for Alpine or Debian 13. Other ocserv packages cannot save sessions.
      - Your users need a VPN client that connects again by itself. OpenConnect, for example, tries this for five minutes.
    docs:
      - page: server/keep-users-signed-in-through-a-restart/
        text: Keep users signed in through a restart
  - id: speed
    title: Speed
    text: |
      All data in a network is divided into small packets. The ocserv of the Docker image and of the ocpanel packages can process many packets in one step. This is called a packet burst. We measured the speed of one VPN client on a computer with an AMD Ryzen 9 7900X, in Mbit/s:

      | Direction | Without packet bursts | With packet bursts |
      |---|---|---|
      | Download over UDP | 722 | 1,455 |
      | Upload over UDP | 393 | 1,238 |
      | Download over TCP | 737 | 1,388 |
      | Upload over TCP | 242 | 1,011 |

      While a user downloads a large file over a slow line, phone calls and games in the same VPN session still work well. The panel also shows whether your processor has instructions that make the encryption faster.
    needs:
      - You need the Docker image, or the ocserv from the ocpanel packages for Alpine or Debian 13. Other ocserv packages do not have packet bursts.
    limits:
      - One VPN session can use only one core of the processor. Several users together can therefore be faster than one user.
    docs:
      - page: server/make-the-vpn-faster/
        text: Make the VPN faster
  - id: certificates
    title: Certificates from a public authority
    text: |
      If your server has a certificate from Let's Encrypt or another public certificate authority, VPN clients and browsers accept it without a question. When you renew the certificate, the server uses the new files without a restart. The panel warns you when a certificate ends in less than 30 days.

      In Docker, the server can also create its own certificate. Your users then compare the key pin of the server when they connect for the first time. The panel shows this key pin.
    docs:
      - page: server/use-your-own-certificate/
        text: Use your own certificate
  - id: rest-api
    title: REST API
    text: |
      Your own programs can manage VPN users, groups, firewall rules, sessions, bans and blocks. For example, a script can add a VPN user when a person starts at your company. The API makes the same checks as the panel, and the audit log records every change.

      Each program gets its own token with one of the three roles. A token can end on a certain day. The panel has a page on which you can try each request, and a complete description in the format OpenAPI 3.1.
    limits:
      - The API can read the settings of the server but cannot change them. It cannot create new tokens or manage admins either.
    docs:
      - page: automation/use-the-rest-api/
        text: Use the REST API
  - id: scripts
    title: Your own scripts
    text: |
      The server can start a script of your own each time a client connects, and another one each time a client disconnects. The script gets the name of the user, the group and the addresses, and at the end also the traffic of the session. A script can also refuse a connection.
    docs:
      - page: automation/run-a-script-when-a-client-connects/
        text: Run a script when a client connects
  - id: reverse-proxy
    title: One port for the VPN and a web server
    text: |
      Normally, a web server and a VPN server cannot both use port 443 on the same computer. A reverse proxy solves this. It looks at the name that the client has asked for, and passes the connection to the web server or to the VPN server. It does not decrypt the connections for the VPN. The manual has examples for Traefik and HAProxy.
    needs:
      - You need a reverse proxy that can pass on a connection without decrypting it, and that supports the PROXY protocol. With this protocol, the proxy tells the VPN server the address of each client.
    docs:
      - page: server/run-behind-a-reverse-proxy/
        text: Run behind a reverse proxy
  - id: packages
    title: Packages and Docker image
    text: |
      ocpanel has packages for Debian, Ubuntu, Fedora, RHEL and Alpine, for the processors x86-64, ARM64 and ARMv7. The packages are signed, and your system checks the signature before it installs a package. For other systems, each release contains the program with an installation script.

      The Docker image docker-openconnect contains the whole server with ocserv, ocpanel, strongSwan and Suricata. A new image is published every week. When ocserv or another important program in the image has a new version, a new image is published within a day.

      The package repository also has an ocserv for Alpine and Debian 13 with all features on these pages, and an OpenConnect with post-quantum keys for Debian 13 and Ubuntu.
    needs:
      - For the Docker image, you need a Linux computer with Docker or Podman.
      - For the packages, you need Debian 13, Ubuntu 24.04 or 26.04, Fedora, RHEL or a system that is based on it, or Alpine 3.24.
    docs:
      - page: get-started/install-with-docker/
        text: Install with Docker
      - page: get-started/install-on-a-linux-host/
        text: Install on a Linux host
      - page: get-started/requirements/
        text: Requirements
---
