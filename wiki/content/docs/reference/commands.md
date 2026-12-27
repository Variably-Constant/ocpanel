---
title: Commands
weight: 2
---

You can manage the VPN server in a terminal without the panel. This page lists the commands.

{{< tabs >}}
{{< tab name="Docker" >}}
The programs are in the container. Write `docker exec openconnect` in front of each command:

```bash
docker exec openconnect occtl show users
```

If a command asks for a password, write `docker exec -it openconnect`.
{{< /tab >}}
{{< tab name="Linux host" >}}
The programs need root rights. Write `sudo` in front of each command:

```bash
sudo occtl show users
```
{{< /tab >}}
{{< /tabs >}}

| Program | Tasks |
|---|---|
| [`ocpasswd`](#ocpasswd-manage-users) | Add, change, lock and remove VPN users. |
| [`occtl`](#occtl-manage-sessions-and-bans) | Show and end sessions, lift bans, and load the configuration again. |
| [`ocpanel backup` and `ocpanel restore`](#ocpanel-backup-and-ocpanel-restore) | Make a backup of the server and restore it. |
| [`ocpanel setup`](#ocpanel-setup) | Set ocpanel up on a Linux host after the installation. |
| [`ocpanel check-config`](#ocpanel-check-config) | Check the settings on a Linux host before a restart. |

## ocpasswd: manage users

`ocpasswd` changes the file with the passwords of the VPN users. ocserv reads this file at each sign-in, so you do not have to restart anything.

```text
ocpasswd -c FILE [options] USERNAME
```

`FILE` is the path of the password file. In Docker, it is `/config/ocpasswd`. On a Linux host, you find it in `ocserv.conf` in the line with `plain[passwd=...]`, for example `/etc/ocserv/ocpasswd`.

| Command | What the command does |
|---|---|
| `ocpasswd -c FILE alice` | Adds the user `alice`, or changes the password if the user exists. The command asks for the password twice. |
| `ocpasswd -c FILE -g staff,admins alice` | Also sets the groups of the user. |
| `ocpasswd -c FILE -l alice` | Locks the user. The user cannot sign in anymore. |
| `ocpasswd -c FILE -u alice` | Unlocks the user. |
| `ocpasswd -c FILE -d alice` | Removes the user. |

In a script, you can send the password to the standard input of the command.

If a user is connected when you lock or remove them, their session continues. To end it, use `occtl terminate user alice`.

## occtl: manage sessions and bans

`occtl` controls the running VPN server. On a Linux host, `ocserv.conf` must contain the line `use-occtl = true`. `ocpanel setup` adds it.

```text
occtl [--json] COMMAND
```

With `--json`, the output is JSON, which is easier to read for scripts.

| Command | What the command does |
|---|---|
| `show status` | Shows whether the server runs, and its counters. If the server does not respond, the exit status is not 0. |
| `show users` | Lists the connected sessions. |
| `show user NAME` | Shows the details of all sessions of a user. |
| `show id ID` | Shows the details of one session. You find the ID in the output of `show users`. |
| `show events` | Shows connections and disconnections at the moment they happen. Press Control+C to stop. |
| `show iroutes` | Lists the networks behind users that are [sites](../connect-sites-through-the-vpn/). |
| `show sessions all`, `show sessions valid` | Lists all saved sign-ins, or only those that a client can still use to connect again. |
| `show session SID` | Shows one saved sign-in. |
| `disconnect user NAME`, `disconnect id ID` | Ends a session. The user then has to enter the password again. If you have set `persistent-cookies = true` in `ocserv.conf`, the saved sign-in stays, and the client can connect again without the password. |
| `terminate user NAME`, `terminate id ID` | Ends a session and always deletes the saved sign-in, also with `persistent-cookies = true`. The user then has to enter the password again. This command exists in ocserv 1.4.2 and later. |
| `terminate session SID` | Deletes a saved sign-in. If the client is still connected, the connection stays open. This command exists in ocserv 1.4.2 and later. |
| `show ip bans` | Lists the banned addresses. |
| `show ip ban points` | Lists all addresses that have points for wrong passwords. |
| `unban ip ADDRESS` | Lifts the ban of an address. |
| `reload` | Loads the configuration and the certificates again without a restart. |
| `stop now` | Stops the VPN server. In Docker, the container stops too, and Docker starts it again if the compose file contains `restart: unless-stopped`. To stop the container until you start it yourself, use `docker stop openconnect`. |

## ocpanel backup and ocpanel restore

`ocpanel backup` writes a backup to the standard output. `ocpanel restore` reads a backup from the standard input and checks it. ocpanel restores the files when it starts the next time. [Back Up And Restore The Server](../back-up-and-restore-the-server/) has complete examples.

| Command | What the command does |
|---|---|
| `ocpanel backup` | Makes a backup that is encrypted with a passphrase. |
| `ocpanel backup --plain` | Makes a backup without encryption. |
| `ocpanel backup --with-location-databases` | Also includes the databases of countries and places. |
| `ocpanel restore` | Restores a backup. Files that are not in the backup are removed. ocpanel saves a copy of each replaced file in `panel/restore-kept/` in the data folder. |
| `ocpanel restore --lay-over` | Does not remove files that are not in the backup. |
| `ocpanel restore --discard-replaced` | Does not save copies of the replaced files. |

Only one backup can wait for the next start. If you run `ocpanel restore` a second time before the restart, the command refuses the second backup. To use the second one instead, select **Cancel the restore** in the panel, or delete the folder `panel/backup/staged` in the data folder. Then run the command again.

There are two ways to provide the passphrase:

- Add `--passphrase-file PATH` with the path of a file that contains the passphrase.
- Set the variable `OCPANEL_PASSPHRASE`. In Docker, `docker exec -e OCPANEL_PASSPHRASE` passes the variable to the container. `sudo` does not pass it.

## ocpanel setup

This command exists only on a Linux host. Run it once after you installed the package. It sets ocpanel up for the installed ocserv and starts it. [How The Configuration Is Built](../how-the-configuration-is-built/#what-ocpanel-setup-changes) lists what the command changes.

```bash
sudo ocpanel setup --hostname vpn.example.com --allow 192.168.1.0/24 --lan 192.168.1.0/24
```

| Option | What the option does |
|---|---|
| `--hostname NAME` | The name with which you open the panel. The default is the name of the host. |
| `--port PORT` | The port of the panel. The default is 8443. |
| `--allow NETWORKS` | The networks from which the panel can be opened. Separate several networks with commas. Without this option, only the host itself and connected VPN clients can open the panel. |
| `--lan NETWORKS` | The networks in which admins can sign in with only a password. In all other networks, they need a second factor. |
| `--config FILE` | The configuration file of ocserv. The default is `/etc/ocserv/ocserv.conf`. |
| `--service NAME` | The name of the ocserv service. The default is `ocserv`. |
| `--uninstall` | Stops ocpanel, removes its firewall rules and restores your own scripts in `ocserv.conf`. This also happens when you remove the package. |
| `--uninstall --purge` | Also deletes the settings and all data of ocpanel in `/etc/ocpanel` and `/var/lib/ocpanel`. |

The first four options apply only when you run the command for the first time. To change these settings later, edit `/etc/ocpanel/ocpanel.env` and restart ocpanel.

## ocpanel check-config

This command checks the settings of ocpanel. If a value is not valid, it shows the name of the variable and the reason. Otherwise, it shows the address of the panel and what the settings turn on.

On a Linux host, run it after you have changed `/etc/ocpanel/ocpanel.env` and before you restart ocpanel. The command reads the settings from this file:

```bash
sudo ocpanel check-config
```

In Docker, the command shows the settings with which the container runs:

```bash
docker exec openconnect ocpanel check-config
```

## Examples of the output

`occtl show users` shows one line for each session:

```text
      id     user    vhost             ip         vpn-ip device   since    dtls-cipher    status
      94    smoke  default      10.89.0.4 192.168.255.241  vpns1    15s      (no-dtls) connected
      88    smoke  default      10.89.0.3 192.168.255.80  vpns0    34s      (no-dtls) connected
```

- `ip` is the address from which the client connects.
- `vpn-ip` is the address of the client in the VPN.
- `dtls-cipher` is the cipher of the UDP connection. `(no-dtls)` means that the client uses only TCP.

`occtl show user smoke` shows the details of each session of the user `smoke`:

```text
	ID: 94
	Username: smoke   Groupname: (none)
	State: connected
	vhost: default
	Device: vpns1   MTU: 1434
	Remote IP: 10.89.0.4   Location: unknown
	Local Device IP: 10.89.0.2
	IPv4: 192.168.255.241   P-t-P IPv4: 192.168.255.1
	IPv6: fd3e:7a0c:5b19:bc5c:c44b:cdf0:a15e:160d   P-t-P IPv6: fd3e:7a0c:5b19::
	User-Agent: Open AnyConnect VPN Agent v9.12
	RX: 48 (48 bytes)   TX: 520 (520 bytes)
	Average bandwidth RX: 3 bytes/s  TX: 34 bytes/s
	DPD: 90   KeepAlive: 32400
	Hostname: a7a8c0f628eb
	Last connected at: 2026-11-25 21:25 (   15s)
	Session started at: 2026-11-25 21:25 (   15s)
	Session: eGPmN+
	TLS ciphersuite: (TLS1.3)-(ECDHE-SECP256R1)-(ECDSA-SECP256R1-SHA256)-(AES-256-GC

	DNS: 9.9.9.9
		1.1.1.1
	Routes: defaultroute
	Restricted to routes: False
```

`occtl --json show users` shows the same details as JSON. This example is shortened:

```json
[
  {
    "ID":  94,
    "Username":  "smoke",
    "State":  "connected",
    "Device":  "vpns1",
    "Remote IP":  "10.89.0.4",
    "IPv4":  "192.168.255.241",
    "IPv6":  "fd3e:7a0c:5b19:bc5c:c44b:cdf0:a15e:160d",
    "RX":  "48",
    "TX":  "520",
    "raw_connected_at":  1795641920,
    "TLS ciphersuite":  "(TLS1.3)-(ECDHE-SECP256R1)-(ECDSA-SECP256R1-SHA256)-(AES-256-GC",
    "DNS":	["9.9.9.9", "1.1.1.1"],
    "Restricted to routes":  "False"
  }
]
```

`occtl show status` shows the state of the server. The same counters for the current statistics period follow after these lines:

```text
General info:
	Status: online
	Server PID: 2
	Sec-mod PID: 83
	Sec-mod instance count: 1
	Up since: 2026-11-25 21:24 (   42s)
	Active sessions: 2
	Total sessions: 0
	Total authentication failures: 0
	IPs in ban list: 0
```
