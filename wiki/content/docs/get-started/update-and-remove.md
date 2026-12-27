---
title: Update And Remove
weight: 7
---

## Before you update

1. Read what has changed. ocpanel has a [changelog](https://github.com/Variably-Constant/ocpanel/blob/main/CHANGELOG.md), and the Docker image has [its own changelog](https://github.com/MarkusMcNugen/docker-openconnect/blob/main/CHANGELOG.md).
2. [Make a backup](../back-up-and-restore-the-server/) of the server.

## Update

{{< tabs >}}
{{< tab name="Docker" >}}
Run these commands in the folder with your `docker-compose.yml`:

```bash
docker compose pull
docker compose up -d
```

If you have started the container with `docker run`, download the new image with `docker pull markusmcnugen/openconnect`. Then remove the container with `docker rm -f openconnect`, and start it again with the same command as before. Your data stays in the data folder.

During the update, the VPN stops for a few seconds. After that, the VPN clients connect again by themselves. Your users do not have to sign in again, because the server [saves the open sessions](../keep-users-signed-in-through-a-restart/).

### Which updates you get

A new image is published once a week. If there is a new version of ocserv or of another important program in the image, a new image is published within a day.

The part of the image name after the colon is called the tag. With the tag, you choose which updates you get:

| Tag | What you get |
|---|---|
| `latest` | Always the newest image. |
| `1.6` or `1.6.1` | The newest image that contains this version of ocserv. |
| `sha-<commit>` | Always the same image. You do not get updates, and no security updates either. |

Each tag also exists with `-oidc` at the end, such as `latest-oidc`. Use one of these images if your users [sign in at an identity provider](../sign-in-with-radius-or-oidc/) in the VPN client.
{{< /tab >}}
{{< tab name="Linux host" >}}
Update the packages with the package manager of your system:

| System | Command |
|---|---|
| Debian and Ubuntu | `sudo apt update && sudo apt upgrade` |
| Fedora and RHEL | `sudo dnf upgrade` |
| Alpine | `apk update && apk upgrade` |

An update of ocpanel restarts the admin panel. The VPN connections stay open.

### After an update of ocserv

After an update of ocserv, ocserv must restart. Until then, no VPN client can connect. The packages from the ocpanel package repository restart ocserv by themselves. The packages of Ubuntu 24.04 and Fedora do this too, and so does the package from EPEL that you use on RHEL.

The packages of Debian 13 and Ubuntu 26.04 do not restart ocserv. In this case, the dashboard of the panel shows the message **An update replaced ocserv**. Open the page **Settings**, and select **Restart ocserv** at the top.
{{< /tab >}}
{{< /tabs >}}

If your users must not notice the update at all, use two servers, as described in [Upgrade Without Downtime](../upgrade-without-downtime/).

## Remove

{{< tabs >}}
{{< tab name="Docker" >}}
Run this command in the folder with your `docker-compose.yml`:

```bash
docker compose down
```

If you have started the container with `docker run`, remove it with `docker rm -f openconnect`.

Your data folder stays on the computer. It contains the users, the certificates and all settings. Delete it only if you do not need them any more.
{{< /tab >}}
{{< tab name="Linux host" >}}
Remove the package with the command for your system:

| System | Command |
|---|---|
| Debian and Ubuntu | `sudo apt remove ocpanel` |
| Fedora and RHEL | `sudo dnf remove ocpanel` |
| Alpine | `apk del ocpanel` |

This stops ocpanel and removes its firewall rules. It also changes `ocserv.conf`, so that ocserv runs only your own scripts again. ocserv itself keeps running, with all its users and settings. If you use the intrusion detection, it stops too, but the package `suricata` stays installed.

If FIPS mode is on, ocserv stays in FIPS mode. If you do not want this, [turn FIPS mode off](../turn-on-fips-mode/) before you remove ocpanel.

The data of ocpanel stays in the folders `/etc/ocpanel` and `/var/lib/ocpanel`. If you install ocpanel again later, it uses this data.

To delete the data too:

1. Open `/etc/ocserv/ocserv.conf`, and look for lines that contain `/var/lib/ocpanel`. The line `ca-cert` can contain this path, for example, if your users sign in with certificates. Remove these lines, or enter the path of another file. Otherwise ocserv does not start any more, because the files are missing.
2. Run this command before you remove the package:

   ```bash
   sudo ocpanel setup --uninstall --purge
   ```
{{< /tab >}}
{{< /tabs >}}
