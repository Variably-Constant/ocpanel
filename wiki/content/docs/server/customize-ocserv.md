---
title: Customize ocserv
weight: 9
---

ocserv has more options than the page **Settings** of the panel shows. The [manual of ocserv](https://ocserv.openconnect-vpn.net/ocserv.8.html) describes all of them. This page explains how to set an option that the panel does not have.

{{< tabs >}}
{{< tab name="Docker" >}}
The container writes the file `ocserv.conf` itself each time it starts. If you change this file, your change is lost at the next start. Use one of these three ways instead:

| Way | When to choose this way |
|---|---|
| [A variable](#set-one-option-with-a-variable) | You want to set one or a few options. |
| [An additional file](#set-several-options-in-a-file) | You want to set many options, or virtual hosts. |
| [Your own ocserv.conf](#use-your-own-ocservconf) | You want to write the whole configuration yourself. |

Your changes apply when the container starts the next time. After you change a variable, run `docker compose up -d`. After you change a file, run `docker restart openconnect`.

### Set one option with a variable

The name of the variable begins with `OCSERV_CONF_`. After that, write the name of the option in capital letters, and replace each hyphen with an underscore. For example, the option `deny-roaming` becomes `OCSERV_CONF_DENY_ROAMING`:

```yaml
    environment:
      OCSERV_CONF_DENY_ROAMING: "true"
      OCSERV_CONF_SERVER_STATS_RESET_TIME: "86400"
      OCSERV_CONF_ROUTE: "10.0.0.0/8, 172.16.0.0/12"
```

If you leave the value empty, the container removes this option from the configuration. [Environment Variables](../environment-variables/) explains how to write values with quotation marks, and options that can occur several times.

### Set several options in a file

Create the file `ocserv-extra.conf` in the data folder. Write the options in the same format as in `ocserv.conf`:

```text
deny-roaming = true
custom-header = "X-Branch: east"
custom-header = "X-Support: help.example.com"

[vhost:vpn2.example.com]
server-cert = /config/certs/vpn2-cert.pem
server-key = /config/certs/vpn2-key.pem
```

If you have set the same option on the page **Settings** or with a variable such as `MAX_CLIENTS`, the value in this file has priority. Only a variable that begins with `OCSERV_CONF_` has priority over this file.

### Use your own ocserv.conf

Set the variable `POWER_USER=true`. The container then uses the file `ocserv.conf` in the data folder and does not change it. If this file does not exist yet, the container creates it once with your present settings, so that you do not have to begin with an empty file.

When you change this file later, you do not have to restart the container for most options. Run `docker exec openconnect occtl reload`. Users who are connected then stay connected.

The variable `POWER_USER` has two more effects:

- The page **Settings** cannot change ocserv any more. The variables for the firewall, the certificates and the owner of the files still work.
- When a new image brings better default values for ocserv, you have to add them to your file yourself. With the other two ways, you get them automatically.
{{< /tab >}}
{{< tab name="Linux host" >}}
On a Linux host, `/etc/ocserv/ocserv.conf` is your own file. You can change every option in it:

1. Change the option in the file.
2. Tell ocserv to read the file again. Users who are connected stay connected:

   ```bash
   sudo occtl reload
   ```

A few options, such as the ports and the way in which users sign in, apply only after a restart of ocserv:

```bash
sudo systemctl restart ocserv
```

A restart interrupts all VPN connections. Your users have to sign in again, unless your ocserv [saves the open sessions](../keep-users-signed-in-through-a-restart/).

### What ocpanel changes in this file

- The command `ocpanel setup` sets the options `connect-script` and `disconnect-script`. It also adds `use-occtl = true` if this line is missing.
- When you save a setting on the page **Settings**, ocpanel writes this option to the file. It does not change your comments or any other option. Before each change, ocpanel saves the old file as `ocserv.conf.previous`.

If you have saved a setting on the page **Settings**, change it only there from then on. If you change it in the file, the next save on that page replaces your change.
{{< /tab >}}
{{< /tabs >}}

To set an option only for some of your users, read [Change Settings For A Group Or User](../change-settings-for-a-group-or-user/). If the same option is set in several places, [How The Configuration Is Built](../how-the-configuration-is-built/) explains which value ocserv uses.
