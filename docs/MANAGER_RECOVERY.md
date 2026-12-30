# Recovering OPNManager itself

How to bring OPNManager back on a **clean host** when the original host is gone, using only:

- an **off-host copy** (`opnmanager_offhost_<date>.opnmgr-sealed`) or a downloaded System backup archive
  (`opnmanager_backup_<date>.tar.gz`), and
- the **off-host secret key** (`OPNMGR-OFFHOST-SECRET-KEY-1:...`) that you kept away from the OPNManager host.

Nothing in this guide needs the failed host, its database or its files. Keep a printed or offline copy of it with the
secret key.

This is about the manager. Restoring a *firewall's* configuration is a different feature (`backup.restore`).

## What a backup holds, and what it does not

| In the archive | Why it matters |
|---|---|
| `database.sql` | Firewalls, customers, users, roles and scopes, settings, history, queued commands |
| `env/.env` | Database credentials, `OPNMGR_MASTER_KEY` (decrypts every stored secret), `OPNMGR_RELEASE_SIGNING_KEY` (agents pin its public key) |
| `keys/` | Firewall SSH private keys and the enrolment key, from the key directory the application reads |
| `metadata.json` | OPNManager version, schema version, date |

Not in it: the web server and PHP configuration, TLS certificates of the manager, `/etc/cron.d/opnmanager`, the
`downloads/` agent packages (rebuilt from the release), host firewall rules. Those come from the installer.

The archive and the `.env` inside it are secrets. A sealed off-host copy is encrypted to your public key; the
manager that wrote it cannot open it.

## Before you need it (one-time setup)

1. On a machine that is **not** the OPNManager host (an administrator workstation), with PHP 8.x and the sodium
   extension and a checkout of this repository:

   ```sh
   php scripts/manager_offhost.php keygen --out opnmgr-offhost.key
   ```

   It writes the secret key to `opnmgr-offhost.key` (mode 0600, never over an existing file) and prints the public
   key. Store the secret key in your password manager or on offline media, in two places. Without it no off-host
   copy can be opened, by you or anyone else.
2. Mount a destination on the OPNManager host that does not live on the host's own disk: an NFS or SMB share, an
   sshfs mount, a removable disk. It must be writable by the web server user.
3. In OPNManager: **Settings > System backup > Recovery**. Enter the destination directory, paste the **public** key,
   choose how many copies to keep, tick the daily copy and save. Press **Copy now** once. The page refuses a
   private key, a directory inside the application, and a missing or unwritable directory; it warns when the
   destination is on the same filesystem as the application (then it is not off-host).
4. Install the cron line for `cron/manager_offhost_copy.php` (it is in `deploy/opnmanager.cron`; 02:30 daily).
5. Rehearse a restore (below) and keep the report.

The Recovery page then shows the readiness inventory: schema and code version, which required `.env` settings are
present (names only), the master key, the agent release key fingerprint, firewall key counts, whether connector
secrets and a canary decrypt with the current master key, queue and job state, backup age and off-host status.
It never shows a value, a key or a decrypted secret. "Unknown" means this process cannot observe the item.

## Recovery from a clean host

Times in brackets are what the rehearsal measured on a test database; a production database with history takes
longer to import.

### 1. Prepare the host

Install the same OPNManager version as the archive, or a newer one, with the installer (`scripts/install.sh`,
README). Let it create a fresh database. Do **not** enrol firewalls or create users on it.

Check which version the copy needs without opening it:

```sh
php scripts/manager_offhost.php inspect opnmanager_offhost_<date>.opnmgr-sealed
```

It prints the clear header (OPNManager version, newest migration, date, recipient key fingerprint) and whether this
code can restore it. A copy whose newest migration this code does not ship is refused ("version mismatch"):
install that version or newer first. Older copies are fine; the restore applies the missing migrations.

### 2. Open the copy

Copy the sealed file and the secret key to the new host (or open it on your workstation and copy the archive over).

```sh
php scripts/manager_offhost.php decrypt opnmanager_offhost_<date>.opnmgr-sealed \
    --key opnmgr-offhost.key --out /root/opnmgr-restore.tar.gz
```

The archive is written 0600 and never over an existing file. It is refused when the key is not the one the copy was
sealed to, when any byte was changed or the file is truncated, and when it comes from a newer version. Remove the
secret key from the server when you are done.

### 3. Rehearse first (recommended, about 3 s plus the import)

```sh
php scripts/manager_restore_rehearsal.php --archive /root/opnmgr-restore.tar.gz --db opnsense_fw_test_rehearsal
```

It restores into a disposable database (the name must start with `opnsense_fw_test`; create it and grant the
application user on it if that user cannot create databases), starts the restored copy **paused** with synthetic
secrets, proves the archive's master key decrypts the data, loads roles and customer scopes, inspects the newest
backup row and the restored queue, renders this page, and prints the elapsed time, the newest data timestamp (your
maximum data loss) and the manual steps still needed. It removes what it created.

### 4. Restore the database

Either upload the archive on **System backup** (Upload & Restore), or from the shell:

```sh
cd /var/www/opnsense
php -r 'require "inc/bootstrap_agent.php"; require "inc/system_backup.php";
  print_r(sysbackup_restore_database("/root/opnmgr-restore.tar.gz",
    ["host" => DB_HOST, "user" => DB_USER, "pass" => DB_PASS, "name" => DB_NAME]));'
php scripts/migrate.php
```

The restore replaces the database only and leaves the instance **paused** (see "Pause and the dispatch lease").

### 5. Restore `.env` and the keys by hand

These are not restored automatically: a wrong master key makes every stored secret unreadable, so a person decides.
The steps keep what is there (`.env.pre-restore-<time>`, replaced key files as `<name>.~N~`):

```sh
tmp=$(mktemp -d) && tar -xzf /root/opnmgr-restore.tar.gz -C "$tmp"
cmp -s <(grep ^OPNMGR_MASTER_KEY= "$tmp"/opnmgr_backup_*/env/.env) <(grep ^OPNMGR_MASTER_KEY= /var/www/opnsense/.env) \
  || echo "NOTE: the backup has a different OPNMGR_MASTER_KEY"
cp -p /var/www/opnsense/.env /var/www/opnsense/.env.pre-restore-$(date +%Y%m%d%H%M%S)
cp "$tmp"/opnmgr_backup_*/env/.env /var/www/opnsense/.env && chmod 640 /var/www/opnsense/.env
cp -a --backup=numbered "$tmp"/opnmgr_backup_*/keys/. /etc/opnmgr/keys/ && chmod 600 /etc/opnmgr/keys/id_firewall_*
chown -R www-data:www-data /etc/opnmgr/keys && chmod 700 /etc/opnmgr/keys
rm -rf "$tmp"
```

Then edit `.env` so `DB_HOST`, `DB_USER` and `DB_PASS` match the new database server (the archive's values are the
old host's). Keep `OPNMGR_MASTER_KEY` and `OPNMGR_RELEASE_SIGNING_KEY` from the archive: the first decrypts the
stored secrets, the second is the key agents pin for updates. Restart PHP-FPM.

Open **System backup > Recovery** and check: the canary decrypts, destination secrets decrypt, connected
applications' keys open, the code is compatible with the database, required settings are present.

### 6. Reconcile, then resume

The restored database holds whatever was queued when the backup was taken. While paused, nothing is sent: agents
that check in get no queued command or proxy request, scheduled jobs exit without running, and no alert e-mail,
Pushover, integration or Connect message goes out.

1. Make sure the old installation is stopped (powered off, or its database unreachable). Two installations with
   their own databases cannot see each other's lease; only stopping one prevents both from acting.
2. Point the manager's DNS name at the new host. Agents check in by name.
3. **Command queue**: cancel commands that are stale (anything you would not run today).
4. **System backup > Recovery > Resume**, confirming the queue was reconciled. Tick "take over the dispatch lease"
   only if the page says another instance holds it and you know that instance is gone.
5. Watch the dashboard: agents should check in within a few minutes. Re-enable the off-host copy if the destination
   changed, and take a fresh backup.

## Pause and the dispatch lease

- **Paused** (`settings.instance_paused`): set by every restore and by the Pause button; cleared only by Resume
  (administrators, `system.recovery`, CSRF-checked, audited as `manager.instance_paused` / `manager.instance_resumed`).
- **Dispatch lease** (`manager_instance_lease`): scheduled jobs and the check-in command hand-out run only while this
  instance holds the lease, renewed as they run and expiring 10 minutes after the last renewal. The instance id is
  not stored in the database: it is `OPNMGR_INSTANCE_ID` when set, otherwise derived from `/etc/machine-id`, the host
  name and the database it uses, so a restored copy on another host or database has a new id. Two managers sharing
  one database never both dispatch; a second one takes over only after the first has been silent for 10 minutes or
  when an administrator takes it over.
- Changing the host name or database name of a running installation changes its id: dispatch pauses for up to
  10 minutes until the old lease expires. Set `OPNMGR_INSTANCE_ID` in `.env` to pin it if that matters.

## Limitations

- Off-host destinations are directories only (mounted shares or disks); no cloud storage SDK and no built-in SFTP
  upload. Whether a mount really is off the host is judged by the filesystem device only.
- The dispatch lease lives in the database, so it separates managers that share a database. It cannot stop an old
  installation with its own database from acting; stop it.
- `.env` and key restoration stay manual by design.
- The rehearsal needs a database it may create or that exists already (`opnsense_fw_test*`), and the MariaDB/MySQL
  client tools on the host.
- Not validated on the maintainer's installation yet: the rehearsal and the off-host copy have run on test databases
  only (tests/manager_recovery_test.php).
