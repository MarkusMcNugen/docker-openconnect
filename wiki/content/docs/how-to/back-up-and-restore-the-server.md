---
title: Back Up And Restore The Server
weight: 5
---

With the [admin panel](../use-the-admin-panel/) on, an owner downloads all of `/config` as one file on the **Backups** tab of **Settings**, and restores one there. The same works from the command line with `ocpanel backup` and `ocpanel restore`, with the panel on or off.

## What a backup contains

Every file in `/config`: the VPN users and their one-time-password secrets, the certificates and their keys, the panel's admins, settings and records, and your own files such as `ocserv-extra.conf` and the hooks. A symbolic link stays a link. Left out are:

- the location databases in `/config/geoip`, which a restored server downloads again at its next look for data, unless you ask for them;
- files a writer is on its way to replacing, such as `users.oath.lock` and anything ending in `.new` or `.tmp`;
- the panel's working directory for backups, `/config/panel/backup`, and the copies a restore kept, `/config/panel/restore-kept`;
- sockets and pipes, which only running programs make.

## Download one

On the **Backups** tab, choose **Download a backup**, type a passphrase or choose **Make one**, and **Download**. The backup is a tar.gz encrypted with [age](https://age-encryption.org) and that passphrase, named for the container and the time it was made, and ending in `.tar.gz.age`. Keep the passphrase with the backup's other secrets: nobody opens the backup without it, this panel included.

![The Backups tab of the Settings page, with the backup settings, a restore waiting for the next start, and the cards to download and restore a backup](/images/panel/settings-backups.png)

**With the location databases** adds them, about 65 MB more. **Without encryption** makes a plain tar.gz instead, and the dialog names the secrets that anyone with the file can then read. Only owners see the cards, and the audit log records every backup.

The age tool opens an encrypted backup without the panel:

```bash
age --decrypt openconnect.tar.gz.age | tar -tzv
```

## Restore one

On the **Backups** tab, choose **Restore a backup**, give the backup and its passphrase, and choose **Check and restore**. The panel checks the whole backup before anything changes: every path in it, gzip's check and age's check of every part. A backup that fails any of them changes nothing. One that passes waits until the container next starts, so restart the container to finish:

```bash
docker restart openconnect
```

The start restores the backup before anything reads `/config`. It removes files that are not in the backup, so `/config` then matches the backup. It copies every file it replaces or removes to `/config/panel/restore-kept/`, in a folder named by the time, so you can undo the restore by hand. The dialog's two checkboxes, **Remove files not in the backup** and **Keep copies of replaced files**, turn either off. The location databases stay unless the backup includes them. The audit log becomes the backup's as well, with a line for the restore added, and the log it replaced is among the kept files. Until the restart, **Cancel the restore** on the tab drops the waiting restore.

In a [failover cluster](../set-up-failover/), restore on the primary: a replica refuses, since it takes its shared files from the primary.

## From the command line

```bash
docker exec -e OCPANEL_PASSPHRASE openconnect ocpanel backup > openconnect.tar.gz.age
docker exec -i -e OCPANEL_PASSPHRASE openconnect ocpanel restore < openconnect.tar.gz.age
docker restart openconnect
```

`-e OCPANEL_PASSPHRASE` passes the variable on from your own environment, so the passphrase appears on no command line, and a scheduled backup sets it in the job's environment. `--passphrase-file` reads it from a file inside the container instead, such as a Docker secret. `ocpanel backup --plain` writes a plain tar.gz without a passphrase, and [Commands](../../reference/commands/#ocpanel-backup-and-ocpanel-restore) lists the other switches.

## Settings

The **Backups** tab and the [environment](../../reference/environment-variables/#backups) set how large a backup may be, `BACKUP_MAX_MB` at 256 MB; how much it may unpack to, `BACKUP_UNPACKED_MAX_MB` at 1024 MB; the shortest passphrase, `BACKUP_PASSPHRASE_MIN_LENGTH` at 16 characters; and how costly each guess at a passphrase is, `BACKUP_WORK_FACTOR` at 18, which uses 256 MB of memory while a backup is made or opened. A restore opens no backup sealed with a higher work factor than the setting, so raise it before restoring a backup that the age tool sealed on a faster machine.

## When a start cannot apply a restore

A restore that cannot be put in place stops the start and stays waiting, so the next start tries it again, and the container log says why. To give up on it, stop the container and remove `/config/panel/backup/staged` from the host.
