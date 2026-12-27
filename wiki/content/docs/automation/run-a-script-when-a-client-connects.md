---
title: Run A Script When A Client Connects
weight: 2
---

The VPN server can run a script each time a client connects, and another script each time a client disconnects. You can use this, for example, to write your own log, to change a DNS record, or to refuse a connection for a reason of your own.

## Add a script

{{< tabs >}}
{{< tab name="Docker" >}}
Save the script in the folder that is mounted at `/config`, with one of these names:

| File | When the server runs the script |
|---|---|
| `/config/hooks/connect.sh` | After a client connected. |
| `/config/hooks/disconnect.sh` | After a client disconnected. |

You do not have to change a setting or restart the container.
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Save the script on the server, for example as `/etc/ocserv/connect.sh`.
2. Make the script executable. If you forget this step, the server refuses every connection.

   ```bash
   sudo chmod 755 /etc/ocserv/connect.sh
   ```

3. Enter the path of the script in `/etc/ocpanel/ocpanel.env`. The first line is for the script that runs after a client connected, the second line for the one that runs after a client disconnected:

   ```text
   OCPANEL_CONNECT_SCRIPT='/etc/ocserv/connect.sh'
   OCPANEL_DISCONNECT_SCRIPT='/etc/ocserv/disconnect.sh'
   ```

The server uses the script from the next connection on. You do not have to restart it.

If you already used such scripts in `ocserv.conf` before you installed ocpanel, `ocpanel setup` has entered them in this file for you.
{{< /tab >}}
{{< /tabs >}}

What a script prints goes to the [log](../logs/) of the VPN server. This example writes a line to the log when a client connects:

```sh
#!/bin/sh
echo "$USERNAME connected from $IP_REAL"
```

The scripts run as root, so only root should be able to change them.

## Refuse a connection

The script for connections runs after ocpanel has made its own checks. If the script ends with an exit status other than 0, the server refuses the connection. This example refuses the user `alice` on weekends:

```sh
#!/bin/sh
if [ "$USERNAME" = "alice" ] && [ "$(date +%u)" -ge 6 ]; then
    exit 1
fi
exit 0
```

## Variables that the script can use

| Variable | What the variable contains |
|---|---|
| `USERNAME` | The name of the user. |
| `GROUPNAME` | The group that the user has in this session. |
| `IP_REAL` | The address from which the client connects. |
| `IP_REMOTE`, `IPV6_REMOTE` | The addresses that the client has in the VPN. |
| `DEVICE` | The name of the network interface for this session. |
| `STATS_BYTES_IN`, `STATS_BYTES_OUT`, `STATS_DURATION` | The traffic in bytes and the length of the session in seconds. Only the script for disconnections has these. |
| `AUTH_METHOD` | How the user signed in: `plain` for a password from the password file of the server, `radius`, `pam`, `gssapi`, `oidc` or `certificate`. If the user needed two of them, they are joined with a plus sign, such as `certificate+plain`. |
| `DEVICE_CERT` | The certificate of the device, if the [device check](../require-a-compliant-device/) uses certificates. It is in the format DER, encoded as base64. |

`AUTH_METHOD` and `DEVICE_CERT` are available only in the Docker image and with ocserv from the [ocpanel package repository](../install-on-a-linux-host/#1-install-the-packages).
