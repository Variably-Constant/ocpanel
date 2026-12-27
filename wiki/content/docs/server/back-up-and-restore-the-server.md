---
title: Back Up And Restore The Server
weight: 6
---

A backup is one encrypted file that contains the whole server: the users, the settings, the certificates and the logs of the panel. If the computer breaks, you can restore the backup on a new computer, and your users can connect again without any change on their devices.

You can make and restore a backup in the panel or with a command. In the panel, only owners can do this.

## Make a backup

1. Open the page **Settings** in the panel, and select the tab **Backups**.
2. On the card **Back up this server**, select **Download a backup**.

   ![The card Back up this server. The button Download a backup is marked](/images/panel/backup-cards.png?box=15,15,1970,417&mark=69,309,137,377,2)

3. Enter a passphrase, or select **Create a passphrase** to let the panel create one.
4. Select **Download**.

   ![The dialog Download a backup with a passphrase that the panel has created. The field Passphrase and the button Download are marked, and the button Create a passphrase is below the field](/images/panel/backup-download.png?box=40,25,974,1072&mark=85,219,929,299,3&mark=741,957,931,1041,4t)

Write down the passphrase, and store it in a different place than the backup. Without the passphrase, nobody can open the backup. The panel does not save it.

The dialog has two options:

- **With the location databases**: The backup then also contains the databases that the location checks use. This makes it about 65 MB larger. You do not need this, because the server can download them again.
- **Without encryption**: Anyone who gets the file can then read its contents, such as the password hashes of your users and the private keys of the server. The dialog lists all of these secrets.

## Restore a backup

1. Open the page **Settings** in the panel, and select the tab **Backups**. On the card **Restore a backup**, select the button **Restore a backup**.

   ![The card Restore a backup. Its button is marked](/images/panel/backup-cards.png?box=15,430,1970,790&mark=69,679,137,747,1)

2. Enter the passphrase of the backup. Under **Backup**, choose the file.
3. Select **Check and restore**. The panel first checks the whole file. If the file is damaged, the panel shows a message and changes nothing.

   ![The dialog Restore a backup. The field Passphrase, the field Backup and the button Check and restore are marked](/images/panel/backup-restore.png?box=40,20,974,1095&mark=85,219,929,299,2&mark=85,837,929,919,2&mark=641,977,929,1057,3t)

4. Restart ocpanel. The server uses the backup from this restart on:

   {{< tabs >}}
   {{< tab name="Docker" >}}
   ```bash
   docker restart openconnect
   ```
   {{< /tab >}}
   {{< tab name="Linux host" >}}
   ```bash
   sudo systemctl restart ocpanel
   ```

   On Alpine, use `rc-service ocpanel restart`.
   {{< /tab >}}
   {{< /tabs >}}

Before the restart, you can still change your mind. Select **Cancel the restore** on the same tab.

### What happens to your present files

- All files in the [data folder](../change-a-setting/#docker-and-linux-hosts-in-this-manual) are replaced with the files from the backup. Files that are not in the backup are deleted.
- Before ocpanel replaces or deletes a file, it saves a copy. The copies are in the folder `panel/restore-kept/` in the data folder, in a subfolder that is named after the date and time. If you want to undo the restore, copy the files back from there.
- The audit log is replaced with the audit log from the backup. ocpanel adds a line about the restore at its end.
- The location databases stay as they are, unless the backup contains them.

You can turn off the first two points with the options **Remove files not in the backup** and **Keep copies of replaced files**.

On a Linux host, a restore also replaces the files of ocserv, such as the password file. ocpanel writes them to the places that are set in `/etc/ocpanel/ocpanel.env` on this computer. Then ocserv reads its configuration again.

### What is not restored

- **A lockdown** of the [attack protection](../stop-password-attacks/). If a lockdown was active when you made the backup, it does not start again.
- **The file `/etc/ocpanel/ocpanel.env`** on a Linux host, because it describes the old computer.

### Move the server to another computer

1. Install the server on the new computer, as described in [Get Started](../../get-started/). On a Linux host, also run `ocpanel setup`.
2. Restore the backup on the new computer.
3. Change the DNS name of the server to the address of the new computer. If you use a router, forward the ports to the new computer.

### Restore in a failover cluster

Restore the backup on the primary of the [failover cluster](../set-up-failover/). The replica then copies the restored files from the primary. If you try to restore a backup on the replica, the panel refuses it.

## Make backups automatically

You can make a backup with a command. This allows you to run it every night, for example with cron.

{{< tabs >}}
{{< tab name="Docker" >}}
Set the environment variable `OCPANEL_PASSPHRASE` to your passphrase in the script that makes the backup. The option `-e OCPANEL_PASSPHRASE` passes it to the container, so the passphrase is not visible in the command:

```bash
docker exec -e OCPANEL_PASSPHRASE openconnect ocpanel backup > openconnect.tar.gz.age
```

To restore this backup, run:

```bash
docker exec -i -e OCPANEL_PASSPHRASE openconnect ocpanel restore < openconnect.tar.gz.age
docker restart openconnect
```

If the passphrase is in a file in the container, such as a Docker secret, use the option `--passphrase-file` with the path of the file. Both commands also work when the panel is turned off.
{{< /tab >}}
{{< tab name="Linux host" >}}
1. Save the passphrase in a file that only root can read. The command waits for your input. Type the passphrase, press `Enter`, and then press `Ctrl+D`:

   ```bash
   sudo sh -c 'umask 077 && cat >/root/backup-passphrase'
   ```

2. Make the backup with this file:

   ```bash
   sudo ocpanel backup --passphrase-file /root/backup-passphrase > server.tar.gz.age
   ```

To restore this backup, run:

```bash
sudo ocpanel restore --passphrase-file /root/backup-passphrase < server.tar.gz.age
sudo systemctl restart ocpanel
```

You can also set the passphrase in the environment variable `OCPANEL_PASSPHRASE`. Then you do not need the file.
{{< /tab >}}
{{< /tabs >}}

[Commands](../commands/#ocpanel-backup-and-ocpanel-restore) lists all options of both commands.

## What a backup contains

- Everything in the data folder: the admins, the settings and the logs of the panel, and the certificates of a failover cluster. In Docker, the data folder also contains the VPN users and the certificates of the server.
- On a Linux host also three files of ocserv: the password file, the file with the keys for two-factor login, and `ocserv.conf`.

A backup does not contain:

- The location databases, unless you select the option above.
- The copies that an earlier restore has saved.
- Temporary files that exist only while a program runs.

The file is a normal archive in the format tar.gz, encrypted with the program [age](https://age-encryption.org). You can therefore look into it without ocpanel. This command lists its contents:

```bash
age --decrypt openconnect.tar.gz.age | tar -tzv
```

## Change the limits

You can change these limits on the tab **Backups** or with [variables](../environment-variables/#backups):

| Variable | Default | Meaning |
|---|---|---|
| `BACKUP_MAX_MB` | 256 | The largest backup file that you can make or restore, in MB. |
| `BACKUP_UNPACKED_MAX_MB` | 1024 | The largest size of its contents, in MB. |
| `BACKUP_PASSPHRASE_MIN_LENGTH` | 16 | The smallest number of characters in a passphrase. |
| `BACKUP_WORK_FACTOR` | 18 | How much computing time each attempt to guess the passphrase costs. A higher number is safer, but making and opening a backup takes longer and needs more memory. With 18, it needs 256 MB of memory. |

If you have encrypted a backup yourself with the program age, its work factor can be higher than the setting on your server. ocpanel then refuses the file. Set `BACKUP_WORK_FACTOR` to a higher number, and restore the backup again.

## If the server does not start after a restore

If ocpanel cannot restore a file, it stops and writes the reason to the log. It tries again at the next start. To cancel the restore:

1. Stop ocpanel.
2. Delete the folder `panel/backup/staged` in the data folder.
3. Start ocpanel again.

ocpanel may already have replaced some files before it stopped. The old versions of these files are in the folder `panel/restore-kept/` in the data folder.
