# Changelog

This file describes what has changed in each version.

## 1.3.0

With this version, one panel can manage several servers, and the server protects itself when somebody tries many passwords. Users stay signed in when the VPN server restarts, and the VPN moves traffic faster. The user portal opens file shares, and each app can have extra checks. ocpanel can also connect your network over IPsec with the gateways of other makers.

This text names pages of the [documentation](https://docs.ocpanel.app/).

### Before you update

- If you update from 1.1.0, also read [the entry of 1.2.0](https://github.com/Variably-Constant/ocpanel/blob/main/CHANGELOG.md#120). The package repository has moved to packages.ocpanel.app. You get this version only after you have entered the new address. The entry of 1.2.0 contains the commands for Debian, Ubuntu, Fedora, RHEL and Alpine.
- Four features need an ocserv with additions of ours: saved sessions (the option `session-dir`), the change to another server of a failover cluster within about 10 seconds, faster traffic (`packet-bursts`), and the check for compliant devices (`device-ca-cert`). The ocserv packages for Alpine and Debian 13 on packages.ocpanel.app contain these additions, and the docker-openconnect image contains them too. With any other ocserv, all other features work.

### VPN connections

Your users stay signed in when the VPN server restarts. ocserv saves its open sessions. After a restart, an update or a crash, the VPN clients connect again by themselves, and each client gets the same VPN address as before. In a failover cluster, the servers copy the saved sessions from each other every three seconds, so the clients can continue at the server that takes over. The page Failover shows how many sessions were copied from each server. The server waits for a client as long as the setting Time to reconnect without signing in allows, which is 300 seconds by default. To turn this off, set Keep users signed in through a restart to Off on the tab Connections of the page Settings, or set `SAVE_SESSIONS=false` in the docker-openconnect image. Read Keep Users Signed In Through A Restart.

If a server of a failover cluster stops without a warning, for example because of a power cut, the VPN clients now connect to the other server within about 10 seconds. The server that takes over tells each client that its old connection has ended. Before, a client noticed this only when it checked its connection itself: a computer after 60 to 80 seconds, and a phone after up to 30 minutes. If you make the replica the primary yourself, your users are without the VPN for less than 2 seconds. This works with the ocserv from our packages and with the docker-openconnect image. Read Set Up Failover.

The VPN moves traffic faster and uses less of the processor, because ocserv now passes many packets to the kernel together instead of one by one. On our test machine, the downloads of one client became about twice as fast, and its uploads three to four times as fast. A call in the same VPN session also waits much less while a download fills a slow line, because ocserv drops single packets of the download on purpose before too many of them wait. To turn this off, set Pass packets in bursts to Off on the tab Connections, or set `PACKET_BURSTS=false` in the docker-openconnect image. The card Speed on the same tab shows how many sessions use this. It also shows whether the processor has instructions for AES encryption, and what you can do if it has none. Read Make The VPN Faster.

ocpanel can connect your network over IPsec with the networks behind a FortiGate, a UniFi gateway, pfSense, AWS, Azure, Google Cloud, or any other gateway that supports IKEv2. An admin adds the tunnel on the page Sites. Each tunnel has a page of its own. It lists the values that you have to enter in the other gateway, with the names that its maker uses, and it shows the state, the ciphers and the traffic of the tunnel. The two gateways sign in to each other with a shared key, which ocpanel makes, or with certificates. If the other gateway supports ML-KEM, the keys of the tunnel are also protected against quantum computers. Your firewall rules apply to the tunnel, as to every site. A tunnel that ends starts again by itself. While a tunnel is down, the dashboard and the page of the tunnel show the reason, and the admins get an alert after one minute. The kernel of the server has to support XFRM interfaces. On a Linux host without Docker, you also need the strongSwan package of your distribution. Read Connect A Gateway With IPsec.

A firewall rule can now name a domain, such as `files.example.com`, or all names below a domain, such as `*.example.com`. Named networks and address groups can contain domain names too. ocpanel looks up single names every minute. For the names below a domain, it reads the replies that the VPN's DNS servers send to the VPN clients. Each reply waits in the firewall until its addresses are in the rule, so that the rule already applies to the first connection of the client. The section Addresses on the page Firewall lists each name with its addresses and its last lookup. On the tab Domain names in rules of the page Settings, you set how often ocpanel looks up single names (`DOMAIN_LOOKUP_MINUTES`) and how many addresses it stores (`DOMAIN_MAX_ADDRESSES`). Read Control What VPN Clients Can Connect To.

A firewall rule can have a last day. After that day, the rule no longer applies, and the page Firewall marks it as Ended. If the rule allowed connections, ocpanel also ends the connections that are open because of it. The audit log records how many connections ended, and the admins get an alert. You set the last day in the dialog of the rule, in the policy file, or as `last_day` in the REST API.

In the settings of a group or a user, you can now choose a DNS service that blocks advertising or dangerous websites: AdGuard DNS, CleanBrowsing, Cloudflare, Control D, DNS4EU, OpenDNS FamilyShield or Quad9. The users get these DNS servers with their next connection. Read Filter DNS.

VPN clients that have a certificate can connect to a server with camouflage, if you use an ocserv package from packages.ocpanel.app. When OpenConnect has a certificate, for example for the device check, it sends the user's password on a new connection. The address of that request did not contain the camouflage secret, so ocserv refused it with the error 404, and the client stopped. ocserv now puts the secret into the address to which a client sends the password. This also helps with single sign-on, where a user may spend some minutes in the browser before the client continues.

FIPS mode now also works on a plain Linux server. Before, only the docker-openconnect image had it. In FIPS mode, the VPN, the panel and the user portal use only algorithms that the US standard FIPS 140 approves. Most VPN clients then send all data over TCP, which is slower than UDP. You find the setting on the tab Tunnel and firewall of the page Settings. After you have changed it, select Restart ocserv at the top of the page. The certificate of your VPN server needs a P-384 or P-256 key, and the encryption library of your server needs a FIPS mode. Fedora and RHEL have such a library. On Debian 13 and Alpine, use the ocserv package from packages.ocpanel.app. On Ubuntu, FIPS mode does not work. If your server cannot use FIPS mode, the page tells you the reason. Read Turn On FIPS Mode.

On a plain Linux server, ocpanel can now let your VPN clients use the internet and your network. For this, the server has to pass on the traffic of the clients and to replace their VPN addresses with its own address (NAT). Before, you had to set this up yourself. Set Translate client addresses (NAT) to On on the tab Tunnel and firewall of the page Settings. The setting is off until you turn it on, because the server's own firewall may already do this. If another firewall on the server blocks the traffic of the clients, for example ufw or firewalld, the dashboard names this firewall and shows the command that allows the traffic. Read First Steps.

### Protection against attacks

ocpanel protects the sign-ins to the VPN, the user portal and the panel when somebody tries many passwords, even if the attempts come from many addresses and use many accounts. When 50 sign-ins fail within 10 minutes, the server locks itself down for 15 minutes. During this time, a password works only from the networks, internet providers and browsers that the account has used before, and the firewall closes the VPN's port to all other networks. Passkeys and identity providers still work from everywhere. The lockdown ends by itself. If the attack continues or comes back, the next lockdown lasts twice as long. For the first 7 days, the server only records from where your users sign in, and sends an alert if there is an attack.

The page Bans has a new tab, Attack protection. It shows the failed sign-ins, the lockdowns, the locked accounts and the known networks of each account. Owners and operators can start and end a lockdown there. On the page Settings, an owner chooses what happens during an attack, how long the server records first and how long it stores a network, or turns the protection off. Read Stop Password Attacks.

Wrong passwords from strangers no longer lock your users out. After 10 failed sign-ins, ocpanel locks the account only for networks that the account has not used before. The user can continue to work from the known networks. Before, 5 wrong passwords from anywhere locked an account of the portal or the panel for 15 minutes. If somebody then enters the right password from a new network, the password may be known to an attacker. The admins get an alert, and the account stays locked for new networks until its password is changed. Each further lock of the same account lasts twice as long, up to one day. The automatic blocks of the firewall also double, up to 30 days. You can change both limits.

The servers that one panel manages inform each other about attacks every 10 seconds. They count the failed sign-ins together, and if one server locks down, the others lock down too. If one server blocks an address after repeated bans, all servers block it. A network from which a user has signed in to one server is known on all servers. You can turn this off for each server in its dialog. The servers of a failover cluster also count together and lock down together.

The REST API returns the state of the protection with `GET /attack-protection`. `POST` and `DELETE /attack-protection/lockdown` start and end a lockdown. There are four new metrics about attacks, and three new panels in the Grafana dashboard.

Many refused sign-ins no longer fill the audit log and the disk. The first 100 have an entry each. After that, one entry every 10 seconds contains the number of the others.

On a plain Linux server, Suricata can now look for attacks in the traffic of your VPN users. Before, only the docker-openconnect image could do this. To use it, install the package `suricata` of your Linux distribution. Then open the tab Intrusion detection on the page Settings, and turn on Watch the tunnels' traffic with Suricata. ocpanel starts Suricata with the free rules of Emerging Threats and updates these rules every day. The page Live events shows what Suricata finds, and the admins get an alert. Suricata needs about 0.5 GB of memory. Read Detect Intrusions With Suricata.

Suricata can now also block an attack, end the VPN session of the user and lock the user. You choose this for each group of rules on the tab Intrusion detection. The page Live events marks each blocked attack. The admins get an alert if Suricata stops and when it runs again.

Nobody outside a failover cluster can interrupt the connection between its servers by opening many connections to the failover port. An address from which no server of the cluster connects can have at most 4 connections at the same time, and all such addresses together at most half of the port's connections. The port also closes a connection that does not send its request within a few seconds. A server that tries to join without a valid token now always gets the same reply. Before, the reply could contain the version of the server or the name of another server.

The panel, the portal and the web apps now use the strongest key exchange that the browser supports. That is the post-quantum X25519MLKEM768, or else P-384. Before, the browser's own order was used, so that a browser with P-384 could still get a weaker one. For new passkeys, ocpanel now asks the device for a P-384 key first, then for an RSA key, and for a P-256 key only if the device can make neither. The passkeys that you already have still work.

### The user portal

The portal opens files on your file servers in the browser. An admin adds a file share on the page Apps: a shared folder on a Windows, Samba or NAS server, or a folder on a server with SSH. The users sign in to it with their account on that server. They can look through the folders, search, download and upload files, create folders, and rename and delete files. Pictures, PDF files, texts, sound and videos open in a new tab. An admin can make a share read-only. The connection to a shared folder has to be encrypted, unless an admin turns this off for an old server. Users can upload files of up to 1 GB each. To change this limit, set `PORTAL_UPLOAD_MAX_MB` to another number of megabytes, or to `0` for no limit. The audit log records each file that a user opened, downloaded, uploaded, renamed or deleted. Read Open File Shares Through The Portal.

Each app can have extra checks. An app has none of them until an admin sets them:

- The user has to confirm with a passkey or a one-time code. A confirmation is valid for 15 minutes, unless an admin sets another time of up to seven days. One confirmation counts for all apps of the user, and each use of an app extends it. Pages that are already open stay open.
- The user needs a compliant device that is connected to the VPN.
- The app is open only on certain days and hours. At all other times, the portal shows Closed now next to it.
- Single users and groups can have a last day for the app.

When the hours of an app or the last day of a user end, ocpanel closes the open connections to the app within 30 seconds. An app that signs its users in with the portal then gets no new sign-in. The audit log and an alert name each user whose access has ended. Read Add Extra Checks To An App.

A sign-in with an identity provider or Cloudflare Access does not count as such a confirmation, because a provider can sign a user in without asking for anything. If a user may open an app with this check, the portal also asks for a confirmation before the user adds or removes a passkey, sets up a first authenticator app or links an account. Otherwise, somebody at a computer that the user has left open could add a passkey and open the app with it.

A VPN group or an app can require a compliant device. That is a device that Microsoft Entra ID lists as compliant. ocpanel checks each device when its user connects, and every 5 minutes after that. If the device is no longer compliant, the VPN connection ends. While Microsoft does not respond, the last result is valid for up to 24 hours. Set up the connection to Microsoft on the new tab Device check of the page Settings, and turn the requirement on in the settings of the group or the app. The page Sessions shows the name of each user's device. The live events, an alert and the audit log name each refused device. A script that runs when a client connects gets the certificate of the device as `DEVICE_CERT`. Read Require A Compliant Device.

A web app can have a host name of its own, such as `https://wiki.example.com:8448/`. Some apps need this, because the links in their pages do not work below another address. Enter the name in the field Host name of the app, or set `PORTAL_APPS_DOMAIN`. With the domain `apps.example.com`, the app `wiki` opens at `wiki.apps.example.com`. `PANEL_PORTAL_APPS_CERT` and `PANEL_PORTAL_APPS_KEY` set a certificate for these names. If you do not set them in the docker-openconnect image, the CA of the image issues the certificates. The page Apps lists the names that no certificate contains. An app without a host name opens at `/apps/<name>/`, as before. Read Publish Web Apps Through The Portal.

If a user opens the address of a web app without being signed in to the portal, the app now opens after the sign-in. Before, the user saw the first page of the portal. The audit log records the first time that a user opens each web app in a session.

The dialog that asks whether to trust the certificate of a web app now gives the reason why the check failed. For example, the certificate is self-signed, has expired, or is for other names.

The card Access on the page Apps now also names the users and groups whose firewall rules do not allow the connection to an SSH host, a VNC desktop or a file share. In the views of the page Apps, the column Where it opens is now named Connects to.

### The admin panel

One panel can manage several ocpanel servers. The new page Servers lists them, with the state, the sessions and the versions of each server. Its other tabs show the sessions, the VPN users, the firewall rules and the blocked networks of all servers together. An admin can add, lock or remove a user, set a password, add or copy a firewall rule, or block a network on several servers in one step. If a server refuses the change, the page shows the reason. An owner adds a server with its address and an API token from it, and chooses which admins may use it. ocpanel checks each server once a minute, and the dashboard and an alert name a server that does not respond. The audit logs of both servers contain the name of the admin who made a change. All servers need ocpanel 1.3.0 or later. On each server that you add, `PANEL_ALLOWED_NETWORKS` has to contain the address of the server that manages it. Read Manage Several Servers From One Panel.

Your account is now in the upper right corner of every page. Select the circle with your initials to open the page Your account or to sign out. The menu on the left no longer has the section Panel. Its pages are now in the other sections: Audit log and Log streaming in Monitor, Admins and Identity providers in Access, and API in Server. The round button between the menu and the page makes the menu so narrow that only its icons are visible. It is at the same place on every page.

Each page has a button at the top that loads its data again. The dashboard and the pages Sessions, Bans, Sites, Failover, Servers, Audit log and Log streaming can also do this by themselves. Open the menu beside the button and choose a time from 10 seconds to 5 minutes. Your browser stores the choice for each page. Until you choose a time, the dashboard loads its data every minute, and the other pages only when you select the button. While you use a page, for example while a dialog is open, the page does not change.

In the REST API, `GET /token` returns the name, the role and the end of your token, and `GET /status` now also returns the name and the versions of the server. If a program works for several people, it can send the name of the person in the header `Ocpanel-Acting-For`. The audit log then contains this name beside the name of the token.

The panel, the portal and the web apps can now open through a reverse proxy at names of their own, such as `https://panel.example.com`. Set these addresses in `PANEL_PUBLIC_URL`, `PANEL_PORTAL_PUBLIC_URL` and `PANEL_PORTAL_APPS_PUBLIC_URL`. Before, these variables changed only the links, and ocpanel refused a page that was opened at such a name. A passkey works only at the name where the user has added it. Therefore set the addresses before anyone adds a passkey. If two of the three addresses are the same, ocpanel does not start, because a page of a web app could then act as the portal or the panel. Read Run Behind A Reverse Proxy.

The onboarding kit, its email and the page Connect of the portal now also show the SHA-1 fingerprint of the server's certificate. OpenConnect for Android and the network settings of GNOME show this fingerprint when they ask whether to trust the server.

If ocpanel runs beside the ocserv of a Linux host, the panel shows when an update has replaced ocserv, but ocserv has not restarted yet. No VPN client can connect until then. The ocserv packages of Debian 13 and Ubuntu 26.04 leave this restart to you. The button Restart ocserv on the page Settings does it. The ocserv packages from packages.ocpanel.app restart ocserv themselves. When you install one of them on a computer with ocpanel, ocpanel turns on saved sessions and the faster traffic.

A time in the panel or the portal that is not from today now has its date.

ocpanel needs about 130 MB less memory while the location checks are on, because it now reads only the parts of the location databases that it needs. If a sign-in is too far away from the last one, the alert now contains the distance and the time between them, for example "8824 km from the last sign-in, 12 min earlier".

### Corrections

One VPN user could make the page Live events and the dashboard fail. A single device can cause hundreds of thousands of alerts within seconds. Both pages then failed until these alerts were a day old. The page Live events now counts such a flood. Each user can add 100 rows quickly, and after that one row every 10 seconds, which shows how many events it stands for. ocpanel stores at most 200,000 events. If there are more, it deletes the oldest ones of the most frequent kind. The page shows 100 events, and a button loads older ones.

A user name can no longer mislead the live events and the alerts. ocpanel reads failed sign-ins from the log of ocserv. Before, somebody could try to sign in with a name that looked like a line of this log, and ocpanel recorded a ban that never happened, or a failed sign-in from another address. In our ocserv packages, ocserv also writes each message on a single line now. If you use several virtual hosts, a failed sign-in now has its address.

If you lock or remove a user on the primary server of a failover cluster, the user's sessions on the other servers now end too, within seconds.

After a restart of ocpanel on a computer with systemd, the traffic of open VPN sessions counted twice for the data allowances of the users. Now it counts once.

The hours of a firewall rule now change together with daylight saving time. Before, they were one hour off until the rules were loaded again.

The other servers of a failover cluster now give their clients the right routes after each change to the firewall rules and groups of the primary server. Before, the routes changed only with its settings.

Connected VPN clients can open the panel and the portal through the VPN, whatever the country rules say. Before, a client with a public address in the VPN was treated according to the country of that address.

ocserv never refuses clients from the server's own network, even if it lists their address as banned. The page Bans now shows the label Not refused beside such an address. Before, it looked like every other ban. The dashboard also warns you if all VPN clients of the last 24 hours came from one address of the server's own network, for example because your router replaces the addresses of the clients. Bans, country rules, location checks and the protection against attacks cannot tell the clients apart then.

New certificates of the server are valid from one hour before they were made. A device whose clock is a little slow therefore accepts a new certificate immediately.

If your ocserv is from packages.ocpanel.app, the page Keys and certificates now shows the key exchange that this ocserv offers. Before, the page showed what the encryption library of your Linux distribution offers. On Debian 13, for example, the key exchange that protects against quantum computers was therefore missing on the page.

On a plain Linux server, the page Settings now shows the right value of Cisco client compatibility if your ocserv.conf does not mention it. Before, the page showed On, although ocserv had it off.

On a plain Linux server, the commands `ocpanel check-config` and `ocpanel role` now read your settings from the file `/etc/ocpanel/ocpanel.env`. Before, they used the default values, unless you had loaded this file into your shell first.

On a plain Linux server, ocpanel now starts before ocserv, so its firewall rules are loaded before the first VPN client can connect. Before, a client that connected right after a restart of the computer could use the network for a moment without these rules.

On a plain Linux server, another program can remove the firewall rules of ocpanel. The service `nftables` of Debian, Ubuntu and Alpine does this, for example, when you restart it. ocpanel now checks every 5 seconds whether its rules are still there. If they are gone, ocpanel loads them again, writes a warning into its log and restarts, so that you have to sign in to the panel again. Before, the rules were missing until somebody restarted ocpanel. The page Security Model of the documentation explains how you can prevent this.

On a computer with the older iptables, ocpanel now waits if another program, such as fail2ban, changes the firewall at the same moment. Before, its own change could fail then.

The packages now always install nftables. Before, `ocpanel setup` ended with an error on a new Alpine system, because it had no firewall program. It also ended with an error on a computer that had iptables but not the program ipset, for example on Ubuntu 24.04 with the firewall ufw. If you already use ocpanel with iptables, it continues to use iptables.

The packages now contain the license texts of the icons, flags and typefaces in the panel. Before, these texts were missing.

On a computer with OpenRC, such as Alpine, you can stop ocserv again after you have used Restart ocserv in the panel. Before, that ocserv ignored each stop, and the next ocserv could not open its ports. The service also gives ocserv 30 seconds to stop, instead of 5.

A user name can no longer put a link into an alert in Microsoft Teams. The tab Devices reports an error if the kernel returns only a part of the list. In the dialog that shows the key of an SSH host, the Escape key now refuses the key.

## 1.2.0

With this version, the user portal opens web apps, terminals and desktops of your network in the browser. Admins and users can sign in with an identity provider or an LDAP directory. ocpanel also gets a REST API, sends its logs to other systems, and replaces keys and certificates without interrupting the VPN.

### Before you update from 1.1.0

The package repository has moved from packages.variablyconstant.com to packages.ocpanel.app. The old address does not forward to the new one, so you get new versions only after you have entered the new address on your server. The signing key is the same as before.

On Debian and Ubuntu, change the address in the list file:

```bash
sudo sed -i 's|packages.variablyconstant.com|packages.ocpanel.app|' /etc/apt/sources.list.d/variablyconstant.list
sudo apt update
```

On Fedora and RHEL, change the address of the repository and of its key:

```bash
sudo sed -i 's|packages.variablyconstant.com|packages.ocpanel.app|g' /etc/yum.repos.d/variablyconstant.repo
```

On Alpine, save the key under its new name, and change the address of the repository:

```bash
sudo wget -qO /etc/apk/keys/packages.ocpanel.app.rsa.pub \
  https://packages.ocpanel.app/keys/packages.ocpanel.app.rsa.pub
sudo sed -i 's|packages.variablyconstant.com|packages.ocpanel.app|' /etc/apk/repositories
```

The documentation is now at [docs.ocpanel.app](https://docs.ocpanel.app/). Its old address forwards to the new one.

If your VPN users sign in with certificates on a Linux host, the option `ca-cert` in `ocserv.conf` should name the file `/var/lib/ocpanel/certs/client-ca-bundle.pem`. The old file `client-ca.pem` still works, but the panel can replace the CA of your VPN users only with the new file. After you have changed this line, restart ocserv.

### The user portal

The portal opens web apps, SSH terminals, and VNC and RDP desktops of your network in the browser, also for users who are not connected to the VPN. An admin adds each app on the page Apps and chooses the users and groups who may open it. Your firewall rules apply to these connections too. The web apps use a port of their own, which you set with `PANEL_APPS_PORT`. If a Windows computer uses Network Level Authentication, no readable copy of the password passes through the portal. Read Apps In The Browser.

For an RDP desktop, an admin can name a single program. The portal then shows only the windows of this program instead of the whole desktop. The program has to be on the list of allowed programs of the Windows computer. Read Open Windows Apps Through The Portal. Open Linux Apps Through The Portal explains how to do the same with Linux programs.

Your users can sign in to other apps, such as Grafana and Gitea, with the portal. For these apps, the portal is an OpenID Connect provider. An admin adds each app with its redirect URIs and with the users and groups who may sign in. The portal replaces its signing key every 90 days. With `OIDC_KEY_ROTATION_DAYS`, you can set another time. Read Sign In To Apps With The Portal.

The portal now opens with the tab Apps, which shows everything that the user may open. The details for the VPN are on the tab Connect. Each user can choose between the views Icons, List, Details and Panels, search for an app, and pin apps to the top. An admin can give each app a description, an icon, a color and a picture. Read Customize The Portal's Apps Tab.

The page Apps of the panel shows which users and groups cannot connect to an app because of your firewall rules, and which rule is the reason. The button Grant access prepares the change of the rules for you.

### Signing in

Admins can sign in to the panel with an identity provider, such as Microsoft Entra ID, Google Workspace, Okta, Keycloak, Authentik, Authelia or Cloudflare Access. An owner adds the provider on the new page Identity providers, and chooses which of its groups give which role. An admin who signs in with a provider does not need the second factor of the panel, because the provider checks the sign-in. An owner can also allow passwords for owners only. Read Sign In To The Panel With An Identity Provider.

VPN users can sign in to the user portal with the same providers. The groups of the provider set their VPN groups. A new person in one of these groups gets a VPN account at the first sign-in, and then chooses a VPN password in the portal. Read Sign In To The User Portal With An Identity Provider.

Admins and VPN users can also sign in with their password from an LDAP directory, such as Active Directory or OpenLDAP. The connection to the directory is always encrypted. The second factor is still necessary after the password. Read Sign In With An LDAP Directory.

If the panel and the portal are behind Cloudflare Access, they can check that each request really came through it. Set `PANEL_ACCESS_TEAM_DOMAIN`, and also `PANEL_ACCESS_AUD` for the panel and `PANEL_PORTAL_ACCESS_AUD` for the portal. Admins and users can link their Access account on their page Account. After that, the panel or the portal signs them in when they open it. Read Put The Panel Behind Cloudflare Access.

### VPN users from a directory

A directory can add, lock and remove your VPN users automatically. Microsoft Entra ID, Okta, OneLogin, JumpCloud and other directories that support SCIM 2.0 send their users and groups to the server. If a VPN user with the same name already exists, an owner first has to agree, unless you choose something else for this directory. From Google Workspace, the panel reads the members of groups itself every 15 minutes. You can change this time with `GOOGLE_PULL_MINUTES`. Read Provision Users From A Directory.

On the page VPN users, you can search by name, group, email address and directory. You can also select many users and lock them, unlock them, change their groups or remove them together.

### The admin panel

The panel has a REST API. With it, your own programs can manage VPN users, groups, firewall rules, sessions, bans and blocked networks. They can also read the state of the server, its settings and the audit log. Each program needs a token. The new page API describes all requests, and you can try each request there. Read Use The REST API.

The panel can send the audit log and the events of the VPN to a system that collects logs: a syslog server over TLS, Splunk, Datadog, or any address that accepts JSON. If the system does not respond, the server saves the events and sends them later. Read Stream Logs To A SIEM.

Alerts can report single events, for example each new VPN session or each refused sign-in. You choose the events for each alert channel. The channels that you already have get no events until you choose some. Microsoft Teams, Gotify, Pushover and Matrix are new channels. A webhook gets each event as JSON. If you set a signing secret, the receiver can check that a message really came from your server. Read Get Alerts.

If the public address of your server changes, ocpanel can update its name at Cloudflare or DuckDNS. Set this up on the new tab Dynamic DNS of the page Settings, or with `DDNS_PROVIDER`, `DDNS_NAME` and `DDNS_TOKEN`. The dashboard warns you if the name of your VPN points to another address. Read Use A Dynamic DNS Name.

On the page Audit log, you can search with a pattern, for example for all entries from one network or from the last day. You can also choose the admin, the action, the result and the dates, and export the entries as a CSV file. Read Search The Audit Log With A Pattern.

On the tab Metrics of the page Settings, you can download a dashboard for Grafana. Read Chart The Metrics In Grafana.

Many pages are easier to use:

- Each setting has a question mark that explains what the setting does, what happens if you leave it empty, and when to change it.
- The dashboard begins with the card Needs attention if there is a problem. Each line has a link to the page where you can correct it.
- A bell at the top shows your new notifications. The page Notifications stores them for 30 days.
- You can fold the menu at the side. On a phone, a button opens it.
- You add users, groups and admins in a dialog, so that each page begins with its list.
- The page Bans has tabs for bans, countries, location checks and CrowdSec.
- You can sort the firewall rules by each column, and move a rule with the mouse.

If the panel, the portal and the web apps are behind a proxy, you can set their addresses in `PANEL_PUBLIC_URL`, `PANEL_PORTAL_PUBLIC_URL` and `PANEL_PORTAL_APPS_PUBLIC_URL`. ocpanel then uses these addresses in its links.

### Protection

The location checks now also cover the user portal. They compare each sign-in with the places from which this user has signed in to the VPN and the portal before. If a sign-in is unusual, the user can continue, and the admins get an alert. If it is not plausible, ocpanel refuses it. The checks are on, unless an owner turns them off. Read Check Where Sign-ins Come From.

Camouflage hides the server better, if you use an ocserv package from packages.ocpanel.app. A request without the secret now always gets the same reply as from an nginx web server that has no website. Before, a request with an invented cookie was enough to see the sign-in page. If the session of a client has ended, OpenConnect now stops immediately. Before, it tried again for five minutes. Read Hide The Server With Camouflage.

The panel and the portal now save VPN passwords with a stronger hash, SHA-512-crypt with 200,000 rounds. You can change the number with `PANEL_VPN_PASSWORD_ROUNDS`. The passwords that your users have now still work, and each user gets the stronger hash with the next change of the password. A VPN password can have at most 256 bytes.

The remark of a firewall rule and the note of a network can no longer contain line breaks, tabs or other control characters.

### Keys and certificates

The new page Keys and certificates lists every key and every certificate that the server uses, and shows how well each of them is protected against quantum computers. A click on a mark opens help for the next step. On this page, an owner can replace keys without interrupting the VPN:

- The CA of your VPN users: Both CAs are valid until your users have new key files, which they get in the portal. Then you retire the old CA.
- The CA of a failover cluster: All servers of the cluster get new certificates over their own connections. All servers and the witness need this version.
- In the docker-openconnect image, also the key of the VPN server and the image's own CA.

Read Move To Post-Quantum Keys.

The certificates that the panel makes no longer say that the server is a VPN, because everybody who connects can read them. The CA of your VPN users is named after the server, such as `vpn.example.com client CA`. The CAs and certificates that you already have do not change.

In the docker-openconnect image, the tab Tunnel and firewall of the page Settings has the new setting FIPS mode. The server then uses only algorithms that the US standard FIPS 140 approves. The encryption library of the panel has no FIPS 140-3 certificate.

### Packages

packages.ocpanel.app now has ocserv for Alpine and for Debian 13. These packages contain their own copy of the encryption library GnuTLS with ML-KEM, which protects the key exchange against quantum computers. Every day, a check looks for new releases of ocserv and GnuTLS and builds new packages if there is one.

For VPN clients with Debian 13, Ubuntu 24.04 and Ubuntu 26.04, the repository has OpenConnect 9.21 with ML-KEM. Move To Post-Quantum Keys explains how to install it.

### Speed

- The web server of the panel now uses all cores of the processor.
- Pages no longer wait while ocpanel checks a password, sends an email or waits for an identity provider.
- A backup takes less than a fifth of the time.
- Saving the country rules of a large country takes less than a third of the time.

### Security updates of libraries

- serde_json 1.0.157 corrects RUSTSEC-2026-0649 and RUSTSEC-2026-0650.
- lettre 0.11.26 corrects RUSTSEC-2026-0665 to RUSTSEC-2026-0669.
- p521 0.14.1 corrects RUSTSEC-2026-0662.
- ecdsa 0.17.1 corrects a fault that could reveal a private key of the type P-521.
- heapless 0.9.4 corrects RUSTSEC-2026-0574 to RUSTSEC-2026-0582.

## 1.1.0

The Firewall page has one ordered firewall policy for VPN clients' traffic, where the first matching rule applies, behind five protected rules and ahead of a deny no admin can remove. A rule allows or denies between every VPN client, users, groups, networks, named networks, devices and address groups, and anywhere, for any service, TCP and UDP ports and ICMP, or a named service or service group, always or on days between two times of the server's day. Each rule counts its hits, keeps its number when it moves, and can put each match on Live events. Changes collect in a draft: Apply lists them and loads the whole policy at once, keeping the policy before when the firewall refuses it, and Discard drops them. The Addresses and Services sections name networks, devices, address groups, services and service groups; a rename follows into the rules and groups that use it, and one in use cannot be removed.

At the first start with the policy, it takes in the Sites page's rules as allow rules, then a rule keeping VPN clients from each other unless client isolation is off, then a rule letting every VPN client connect anywhere. The Sites page keeps the sites and whether each connects beyond the VPN. Client isolation leaves the Settings page: while `PANEL_CLIENT_TO_CLIENT_SET` says the environment sets it, the isolation rule follows `PANEL_CLIENT_TO_CLIENT`, and otherwise it is an ordinary rule. `ocpanel site-sync` brings the policy's user and group sets up to date at each session's connect and disconnect, and fails a connect it cannot take in so the session is refused.

The root helper reads the policy's log, NFLOG group 7, over netlink, and Live events shows each logged match under a new Firewall filter: the user whose session sent it, whether it was allowed or denied, where it went, its protocol and port, and the rule.

The panel is a CrowdSec bouncer. Given a CrowdSec LAPI's address and a bouncer key, on a new CrowdSec card on the Bans page or in `CROWDSEC_LAPI_URL` and `CROWDSEC_BOUNCER_KEY`, the root helper pulls the LAPI's bans of addresses and ranges every 10 s, or every `CROWDSEC_POLL_SECONDS`, into the nftables sets `crowdsec4` and `crowdsec6`, each ban with the time CrowdSec gave it as its timeout, and takes a ban out within a pull of its deletion. With a machine login, `CROWDSEC_MACHINE_ID` and `CROWDSEC_MACHINE_PASSWORD`, it reports each automatic block to the LAPI as an alert with a ban of the same length, unless a CrowdSec allowlist contains the address. The card counts the bans in force, says how the last pull and report went, and looks an address up; only owners change it, each server of a cluster keeps its own settings and key in `crowdsec.json`, the key and password are never shown again, and `CROWDSEC_CA_FILE` trusts a LAPI's private CA.

The panel reads Suricata's alerts. With intrusion detection on, the root helper takes each alert Suricata's eve-log sends to its socket onto Live events, under a new Intrusions filter: the VPN user, both addresses and ports, the protocol, and the rule's class, priority, signature ID and message. The admins' alert channels get them under a new topic, Intrusion detection: alerts of `IDS_ALERT_PRIORITY` or more severe, except the families `IDS_SKIP_FAMILIES` names and muted signatures, the first at once and its repeats from the same source in one message when `IDS_GROUP_MINUTES` ends. `ocpanel ids-rules` fetches the newest ET Open rules for the image's Suricata at start and daily, checks them against their MD5 sum and has Suricata reload them. Owners mute a signature from Live events, and the Intrusion detection tab of Settings turns Suricata on, picks the priorities and families sent, and lists the muted signatures.

Where the firewall falls back to legacy iptables, the CrowdSec bouncer, the country rules and the firewall policy work as they do with nftables, keeping their networks in ipset sets: the bans in `crowdsec4` and `crowdsec6`, the countries' networks in sets swapped in whole at each load, and each policy rule end that names addresses in a set of its own, so a rule stays one kernel rule whatever its group contains.

The Firewall page's new Devices tab lists the addresses on the server's own networks that replied to it, read from the kernel's neighbor table over rtnetlink, with their hardware addresses and the device object that already has each one, and the VPN clients connected now. Add as device opens the device dialog with the address and hardware address filled in, for the draft. An owner or operator scans a network from the same tab: each address gets a ping and a TCP connection to each of the scan's ports, and a host that replies, or refuses a connection, gets a reverse DNS lookup and, over IPv4, a NetBIOS name query, at the scan settings' probes a second, none set for as fast as the server can, with each probe waiting 2 s unless set otherwise. Add to the draft puts the checked hosts in as devices and an address group named after the network.

The Audit log page reads the log backward from its end, only as far as the page shows, so a page costs the same however long the log grows; its Older link has a byte position in the file in place of a line number.

The dashboard's charts and Live events survive a restart. When the container stops, the helper saves the samples, the events and the refused sign-ins cleared from the VPN users page to `panel/history.json`, and the next start reads them back, keeping the last `PANEL_HISTORY_HOURS`; the first sample after a start sets a new baseline for the traffic charts. Each server keeps its own file, and backups leave it out. The stop also folds the country rules' drops since their last hourly reading into the day's and writes the data allowances' usage counted since its last write.

Backups use age 0.13.0 from crates.io in place of the patched copy of age 0.11.5 the repository had: it brings the same fixes itself, x25519-dalek 3 on curve25519-dalek 5.1.0, i18n-embed-fl 0.10 without proc-macro-error2, and crypto-bigint 0.7.11, and is locked before its 14 days as a security change.

The top bar has a search box, a third of its width, that finds the panel's pages, tabs and section headings, the firewall's objects and rules, VPN users, groups, sites, client certificates, connected sessions, the neighbor table, the last scan's hosts and what Live events names, and for owners each setting and admin; never the audit log. A name scores by how it contains what was typed, and an address, a network, a hardware address or a rule number by what it is, so an address finds the device at it first, then the networks and groups that contain it and the rules that name them, each a step lower. `Ctrl+K` or `/` puts the cursor in the box, and following a hit opens its page at the row, lit for half a second. The root helper runs each search over the same sources and role checks as the pages, and names any source it could not read.

On a plain Linux host beside the admin's own ocserv, `PANEL_HOST=true` has the Settings page edit that host's ocserv.conf in place. A save rewrites only the lines of the options the stored settings give and keeps comments, blank lines, every other option and every section; it keeps the file it replaces as `ocserv.conf.previous` and reloads ocserv when a reload applies the change, and a setting that waits for ocserv's restart shows as pending. Authentication, RADIUS, single sign-on, DTLS and the backup servers stay ocserv.conf's own, and NAT and intrusion detection read "Not on this host." The panel serves the certificate and key ocserv.conf gives ocserv, unless `PANEL_CERT` and `PANEL_KEY` name its own, takes browsers' client certificates from ocserv's CA, admits the pools ocserv.conf and its groups' files give, and names the version `ocserv --version` reports. A renewed certificate and a changed pool take effect within `PANEL_SAMPLE_SECONDS`, and the metrics port's settings once they are saved, without a restart: the helper has the web side load its launch message again. Owners restart ocserv from the Settings page, in a dialog that says every session ends, through its systemd unit or OpenRC service, `PANEL_OCSERV_SERVICE` or else `ocserv`; the restart is audited, and a restart from outside the panel also ends the wait. The helper follows ocserv's log, the unit's journal under systemd and otherwise `/var/log/messages` or the file `PANEL_OCSERV_LOG` names, and records its failed sign-ins and bans as the image's log relay does. `packaging/session-hook` is ocserv's connect-script and disconnect-script on such a host: it refuses a client on the blocklist, one whose account the panel locked or removed, an implausible sign-in, and one it cannot check or take into the firewall policy, then logs and records the event and runs the script ocserv.conf named before, whose result is ocserv's. `packaging/install.sh` installs ocpanel from the files beside it: it writes `/etc/ocpanel/ocpanel.env` from ocserv.conf, starts the systemd unit or OpenRC service it brings, makes the session hook ocserv's connect-script and disconnect-script and reloads ocserv; `--uninstall` puts the admin's scripts back. It reads and sets ocserv.conf's options with the new `ocpanel ocserv-option` and `ocpanel set-ocserv-option`. Beside the admin's firewall, whose rules it never changes, ocpanel keeps one of its own, which `ocpanel host-firewall` loads at the service's start with the firewall policy and the country rules: the nftables tables `vpn_gateway`, or with iptables its `VPN_*` chains, each entered by one jump. A blocked or banned address loses ocserv's and ocpanel's ports, ocpanel's ports admit only their networks, traffic from a tunnel passes the tunnel checks and the policy, a new connection into a tunnel from elsewhere is dropped, and only the published networks the Sites page lets out are translated. What VPN clients send to the host itself stays the admin's firewall's, and the host's own rules still determine what passes.

A renewed `PANEL_CERT` and `PANEL_KEY` are served within `PANEL_SAMPLE_SECONDS` of the change, without a restart.

On a plain host the VPN's address defaults to the host name `ocpanel setup` was given, with ocserv's TCP port, so the onboarding kit, the user portal, the onboarding e-mail and the AnyConnect profile name the host; `VPN_ADDRESS` in `/etc/ocpanel/ocpanel.env` gives another, as behind a load balancer.

On a plain host the panel issues VPN users' certificates from a client CA of its own, which the helper makes in `/var/lib/ocpanel/certs` at its first start, named for `CA_ORG` and valid for `CA_DAYS` days, or from the CA and key that `CLIENT_CA_CERT` and `CLIENT_CA_KEY` name. ocpanel writes the revocation list itself, at each revocation and, on a host, at each start and daily, in place of the image's script. The Certificates page shows the `ca-cert`, `crl` and `cert-user-oid` lines ocserv.conf needs on a host. The packages depend on certtool's package, `gnutls-bin` or `gnutls-utils`, and install.sh says when certtool is missing.

On a plain host, which has no country database of its own, the helper downloads DB-IP Country Lite into `/var/lib/ocpanel/geoip` while no MaxMind key is set: at once when there is no copy, then a newer copy each month, each checked as a country database before it replaces the one before. The country rules read MaxMind GeoLite2 when a key has fetched it, else the newest downloaded copy, else the image's own. Until the first copy lands, the panel refuses a country rule and says why, and a rule from the environment waits, which `ocpanel host-firewall` and `ocpanel country-sync` print without failing, so ocpanel still starts; the download then loads it. After a download or a reread that worked, the helper checks again at once, so a host whose MaxMind key is removed gets its DB-IP copy without waiting six hours. The audit log records a failed download as the country database's, not GeoLite2's.

ocpanel builds ocserv. `ocserv/` makes Alpine packages of the newest ocserv release, its signature checked against the key upstream signs releases with, with every patch ocpanel applies to ocserv, built with hardened compiler and linker flags: `ocserv`, and `ocserv-oidc`, with single sign-on, which provides ocserv. Each installs an OpenRC service that runs ocserv under supervise-daemon, logging to syslog, and upstream's sample configuration as `/etc/ocserv/ocserv.conf`. A daily CI run applies every patch to the newest ocserv release and fails when one no longer applies. When a supported Alpine release has no build of that release, it builds both packages for each Alpine release still supported, on x86_64, aarch64 and armv7, installs and runs each in a clean container of its Alpine release, and publishes them to packages.variablyconstant.com, signed, with each repository's signed index and the corresponding source.

ocpanel ships as packages. Each release includes a `.deb`, `.rpm` and `.apk` for x86_64, aarch64 and armv7, a static binary for each with `install.sh` in one archive, and `SHA256SUMS` with its OpenPGP signature; the packages also go into the signed apt, dnf and apk repositories at packages.variablyconstant.com, which keep the newest version. A package installs `/usr/bin/ocpanel`, the session hook and the installer in `/usr/libexec/ocpanel`, and the systemd unit or OpenRC service, and changes nothing of ocserv's. The new `ocpanel setup` then runs the installer with `--packaged`, which writes the env file, makes the session hook ocserv's connect-script and disconnect-script and starts ocpanel, copying nothing. Its `--allow` and `--lan`, which install.sh takes too, write `PANEL_ALLOWED_NETWORKS` and `PANEL_LAN_NETWORKS`; without `--allow` only the host itself and VPN clients can connect to the panel. Removing the package puts ocserv's own scripts back, stops ocpanel and takes its firewall out; purging the `.deb` also removes ocpanel's settings and data.

On a plain host a backup also contains ocserv's files that the env file names and the panel writes: the password file, the one-time password file and ocserv.conf, each under `host/` in a backup of format 2. A restore writes each to the path the restoring host's own env file names for it, never to a path the backup names, keeps copies of what it replaces under `restore-kept/TIME/host/`, and leaves out a file that host names no place for; its report names each file left out. After putting ocserv.conf back it points it at this host's session hook again, which the env file now names in `OCPANEL_SESSION_HOOK`, and has ocserv reload. `ocpanel backup` and `ocpanel restore` read `/etc/ocpanel/ocpanel.env` for the settings their environment leaves unset, so `sudo ocpanel backup` works on a host, and there their messages say to restart ocpanel, not the container.

Every response of the panel and the user portal also sends `Cross-Origin-Embedder-Policy: require-corp`, which with the same-origin opener policy makes each page cross-origin isolated, and `X-Permitted-Cross-Domain-Policies: none`. The panel refuses a `METRICS_NETWORKS` that contains every address, such as `0.0.0.0/0`, at start and on the Settings page, since the plain metrics port has neither TLS nor a token. ocpanel's ocserv packages have a new patch that has ocserv send its `included-http-headers` with every response, its not-found, unauthorized and service-unavailable responses and the single sign-on pages included, and one that gives the priority string of the pre-shared-key DTLS channel 1024 bytes: ocserv cut it at 256, so a `tls-priorities` of more than about 210 characters ended the sessions of clients built with GnuTLS. The sign-out forms of the panel and the user portal send the session's CSRF token, and a sign-out without it is refused and leaves the session open.

pin-project-lite 0.2.19 replaces 0.2.17, which upstream yanked with every earlier release when 0.2.19 fixed unsound parsing that could break Pin's drop guarantee. It is locked at once under the security rule and listed in `crate-age-exceptions.toml`, whose check now also takes the fix's release notes where no advisory id is assigned yet.

The README presents ocpanel on its own, with its dashboard.

The Settings page gives each field a column of at least 300 px, where it had a quarter of a wide card, so labels and hints wrap far less, and the fields of a row keep their controls and hints level when one label takes two lines.

## 1.0.0

ocpanel is a project of its own. It was the admin panel in docker-openconnect's `panel/` folder, released with the image up to the image's 2.1.0, whose version number it used; it now has its own repository, version numbers, CI and releases. docker-openconnect's image builds it from the release archive its Dockerfile pins by version and SHA-256, and tells it the image's own version, so the sidebar reads, for example, "Image 3.0.0: ocserv 1.6.0 - ocpanel 1.0.0".

Servers in a failover cluster sync only while they run the same ocpanel version. A pull or a join includes the server's ocpanel and image versions, and a primary on another ocpanel version takes neither; both Failover pages and the logs name each server's image and ocpanel versions and say which server to upgrade, and a server whose image predates the check is said to run an older image. A replica can still be promoted across versions, and then takes the role without a handover. A backup records the image's version and ocpanel's.

A user's settings page has a tab, What sessions get: for each group the user signs in with, the routes, networks kept out of the tunnel, DNS servers, split DNS domains and NetBIOS name servers a session gets, each with where it comes from, the group, the user's own settings, the site rules or the server, with `append-routes` and `expose-iroutes` taken into account.

A settings form that refuses a save keeps what the admin typed.

`ocpanel panel-settings` prints the variables the Settings page changes, and `ocpanel sign-in-methods` the `AUTH_METHOD` values the panel names; docker-openconnect's tests compare them with its entrypoint's settings and its ocserv patch.

The vendored copy of age uses x25519-dalek 3, which brings curve25519-dalek 5.1.0, the release that fixes its advisory.

The development server takes a new folder at each start and removes it when it stops, on `POST /dev/stop` or Ctrl+C.
