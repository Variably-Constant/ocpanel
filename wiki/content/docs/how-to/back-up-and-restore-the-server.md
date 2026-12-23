---
title: Back Up And Restore The Server
weight: 5
---

An owner downloads a backup of the server as one file on the **Backups** tab of **Settings**, and restores one there. The same works from the command line with `ocpanel backup` and `ocpanel restore`.

## What a backup contains

Every file in ocpanel's data directory, `/var/lib/ocpanel`: the panel's admins, settings and records, the failover cluster's certificates, and the country rules' settings. Beside it, the backup contains ocserv's own files that `/etc/ocpanel/ocpanel.env` names and the panel writes: the password file, the one-time password file when ocserv.conf has one, and ocserv.conf itself. A symbolic link stays a link. Left out are:

- the location databases in `/var/lib/ocpanel/geoip`, which a restored server downloads again at its next look for data, unless you ask for them;
- files a writer is on its way to replacing, such as `users.oath.lock` and anything ending in `.new` or `.tmp`;
- the panel's working directory for backups, `/var/lib/ocpanel/panel/backup`, and the copies a restore kept, `/var/lib/ocpanel/panel/restore-kept`;
- sockets and pipes, which only running programs make.

`/etc/ocpanel/ocpanel.env` stays the host's own: `ocpanel setup` writes it from the host's ocserv.conf. To move a server to a new host, set ocpanel up there first, then restore.

## Download one

On the **Backups** tab, choose **Download a backup**, type a passphrase or choose **Make one**, and **Download**. The backup is a tar.gz encrypted with [age](https://age-encryption.org) and that passphrase, named for the server and the time it was made, and ending in `.tar.gz.age`. Keep the passphrase with the backup's other secrets: nobody opens the backup without it, this panel included.

![The Backups tab of the Settings page, with the backup settings, a restore waiting for the next start, and the cards to download and restore a backup](/images/panel/settings-backups.png)

**With the location databases** adds them, about 65 MB more. **Without encryption** makes a plain tar.gz instead, and the dialog names the secrets that anyone with the file can then read, the VPN users' password hashes among them. Only owners see the cards, and the audit log records every backup.

The age tool opens an encrypted backup without the panel. ocpanel's data sits under `config/` in it, and ocserv's files under `host/`:

```bash
age --decrypt server.tar.gz.age | tar -tzv
```

## Restore one

On the **Backups** tab, choose **Restore a backup**, give the backup and its passphrase, and choose **Check and restore**. The panel checks the whole backup before anything changes: every path in it, gzip's check and age's check of every part. A backup that fails any of them changes nothing. One that passes waits until ocpanel next starts, so restart it to finish:

{{< tabs >}}
{{< tab name="systemd" >}}
```bash
sudo systemctl restart ocpanel
```
{{< /tab >}}
{{< tab name="OpenRC" >}}
```sh
rc-service ocpanel restart
```
{{< /tab >}}
{{< /tabs >}}

The start restores the backup before anything reads `/var/lib/ocpanel`. It removes files there that are not in the backup, so the directory then matches the backup. ocserv's files go where this host's `/etc/ocpanel/ocpanel.env` keeps them, never to a path the backup names; one this host names no place for stays out, and the restore names it. A restored ocserv.conf runs this host's session hook again, and ocserv reloads. The start copies every file it replaces or removes to `/var/lib/ocpanel/panel/restore-kept/`, in a folder named by the time, with ocserv's files under `host/` in it, so you can undo the restore by hand. The dialog's two checkboxes, **Remove files not in the backup** and **Keep copies of replaced files**, turn either off. The location databases stay unless the backup includes them. The audit log becomes the backup's as well, with a line for the restore added, and the log it replaced is among the kept files. Until the restart, **Cancel the restore** on the tab drops the waiting restore.

In a [failover cluster](../set-up-failover/), restore on the primary: a replica refuses, since it takes its shared files from the primary.

## From the command line

`sudo` gives a command none of your own environment, so give the passphrase in a file only root reads. The first command waits for you to type it, then Ctrl-D; its line ending is left off:

```bash
sudo sh -c 'umask 077 && cat >/root/backup-passphrase'
sudo ocpanel backup --passphrase-file /root/backup-passphrase > server.tar.gz.age
sudo ocpanel restore --passphrase-file /root/backup-passphrase < server.tar.gz.age
sudo systemctl restart ocpanel
```

Both commands read ocpanel's settings from `/etc/ocpanel/ocpanel.env`. A scheduled backup running as root can set `OCPANEL_PASSPHRASE` in its own environment instead. `ocpanel backup --plain` writes a plain tar.gz without a passphrase, and [Commands](../../reference/commands/#ocpanel-backup-and-ocpanel-restore) lists the other switches.

## Settings

The **Backups** tab and the [environment](../../reference/environment-variables/#backups) set how large a backup may be, `BACKUP_MAX_MB` at 256 MB; how much it may unpack to, `BACKUP_UNPACKED_MAX_MB` at 1024 MB; the shortest passphrase, `BACKUP_PASSPHRASE_MIN_LENGTH` at 16 characters; and how costly each guess at a passphrase is, `BACKUP_WORK_FACTOR` at 18, which uses 256 MB of memory while a backup is made or opened. A restore opens no backup sealed with a higher work factor than the setting, so raise it before restoring a backup that the age tool sealed on a faster machine.

## When a start cannot apply a restore

A restore that cannot be put in place stops ocpanel's start and stays waiting, so the next start tries it again, and ocpanel's log says why. To cancel it, stop ocpanel and remove `/var/lib/ocpanel/panel/backup/staged`.
