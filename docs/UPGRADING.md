# Upgrading OPNManager

## General procedure

```bash
cd /home/administrator/opnsense
git pull
composer install --no-dev      # PHP libraries; vendor/ is not in git
php scripts/migrate.php
sudo /usr/local/sbin/opnmgr-update-wrapper sync
```

Migrations are idempotent and record what they have applied, so re-running is a no-op.
`php scripts/migrate.php --status` shows what is applied and what is pending without
changing anything.

The in-app **System Update** page performs the same steps except `composer install`, and takes a database backup first.
It warns when the PHP libraries are older than `composer.lock`.

---

## Upgrading to 3.152.0: PHP 8.3 is the minimum

PHP 8.1 and 8.2 are no longer supported, and neither is Ubuntu 22.04, which has PHP 8.1. Upstream security support for
both PHP versions has ended, and the fixed SAML library needs PHP 8.3. Check with `php -v`.

**PHP 8.3 or newer (Ubuntu 24.04):** update as usual, and install the new libraries. This matters most if you use SAML:

```bash
cd /home/administrator/opnsense
git pull
composer install --no-dev
php scripts/migrate.php
sudo /usr/local/sbin/opnmgr-update-wrapper sync
```

If you updated with the **System Update** page, run the `composer install` and `sync` lines afterwards. No database change.

**PHP 8.1 or 8.2:** stay on 3.151.5 until the server is moved. The in-app update (wrapper from 3.141.0 or later),
`scripts/deploy.sh` and `scripts/install.sh` stop before activating this release, and `scripts/migrate.php` stops before
touching the database. Then either:

- **Move to a new Ubuntu 24.04 server** with the manager backup (preferred: the old server stays as the way back); or
- **Upgrade in place:** back up the server, run `sudo do-release-upgrade`, update the checkout, then run
  `sudo scripts/install.sh --composer`, which installs the PHP 8.3 packages and points nginx at the new PHP-FPM socket.
  Check any web server file you maintain yourself for `php8.1-fpm.sock`.

Neither move has been tried by this project on a real Ubuntu 22.04 installation.

---

## Upgrading to 3.150.0: the customer portal is retired

OPNManager is staff-only. The read-only customer portal of 3.149.0 is removed, with no option to turn it back on
([CUSTOMER_PORTAL.md](CUSTOMER_PORTAL.md)). Preview what changes, read-only:

```bash
php scripts/retire_customer_portal.php --dry-run
```

Migration `0092_retire_customer_portal.sql` disables every customer-role account and revokes its sessions, API tokens
and single sign-on links, withdraws every report published to the portal and deletes the settings
`customer_logins_enabled` and `customer_logins_require_mfa`, recording each change in the audit log. Customers, staff
scope, reports and the ClientSt0r integration are unchanged. Any customer session still open ends on its next request,
and customer accounts are refused at every sign-in path even if re-enabled by hand.

Two new scheduled jobs are in `deploy/opnmanager.cron`. If you use a www-data crontab instead, add:

```
*/2 * * * * php /var/www/opnsense/cron/rule_lifecycle.php >> /var/log/opnmgr/rule_lifecycle.log 2>&1
30 2 * * * php /var/www/opnsense/cron/manager_offhost_copy.php >> /var/log/opnmgr/manager_offhost_copy.log 2>&1
```

The first runs rule reviews and expires temporary access; the second does nothing until off-host copies are enabled.

Installations upgraded by copying files over the old tree (no `rsync --delete`) keep stale `inc/portal/`,
`inc/customer_portal.php` and `inc/reports/portal.php`; nothing loads them, and the `portal/*.php` pages are replaced by
404 stubs. Delete the stale files by hand. Rolling back to 3.149.x: keep the migrated database (the missing
`customer_logins_enabled` row keeps 3.149.x's portal off) and do not turn customer logins back on.

---

## Upgrading to 3.141.0

Migration `0085_php_security_check.sql` registers the daily PHP security check. Install the host files once (or re-run
`sudo scripts/install.sh`, which does it):

```bash
sudo install -m 0755 -o root -g root deploy/opnmgr-php-remediate /usr/local/sbin/opnmgr-php-remediate
sudo install -m 0644 -o root -g root deploy/opnmanager-php-security.cron /etc/cron.d/opnmanager-php-security
sudo install -m 0755 -o root -g root deploy/opnmgr-update-wrapper /usr/local/sbin/opnmgr-update-wrapper   # adjust GIT_DIR if needed
```

and add the daily check to the scheduler you use (`deploy/opnmanager.cron` has it; a www-data crontab needs the line
`40 3 * * * php /var/www/opnsense/scripts/php_security_check.php --cron --quiet >> /var/log/opnmgr/php_security_check.log 2>&1`).

Then: `php scripts/php_security_check.php` on the server, or System Updates > PHP security > Check now. If it is red,
`sudo opnmgr-php-remediate`. Until the update wrapper is reinstalled, the in-app update reports its PHP preflight as
unavailable (a warning) and still verifies after updating. Recovery: the remediation never changes the PHP branch or
your configuration files; if PHP-FPM does not come back, `sudo php-fpm8.3 -t` shows why (the wrapper never restarts
onto a configuration that fails it), and `/var/log/opnmgr/php-remediate.log` has the run. See
[PHP_SECURITY.md](PHP_SECURITY.md).

---

## Upgrading to 3.104.0

Migration `0052_two_person_approval.sql` (three columns on `policy_deployments`). Two-person approval is off until an
administrator turns it on under **Settings > Change approval**; add a second administrator first.

---

## Upgrading to 3.103.2

No migration. The dashboard map switches to `https://tile.openstreetmap.org` and sends the page's origin as Referer, as
OpenStreetMap requires; a saved `{s}.tile.openstreetmap.org` URL is used as the canonical one. If you put a reverse
proxy in front of OPNManager that sets `Referrer-Policy: no-referrer`, remove that header or choose another tile
provider under **Settings > Dashboard map tiles**. Exposure scores of firewalls that publish Proxmox or Webmin drop at
the next assessment (every six hours, or *Assess now*).

---

## Upgrading to 3.103.0

One migration, `0051_dashboard_layouts.sql`: five new tables for dashboard layouts, templates, template versions,
preferences and favourites (run `php scripts/migrate.php`). A new capability, `dashboard.templates`, is given to
administrators. Everyone starts on the built-in dashboard layout; no existing data changes. If the map should use a
tile provider other than OpenStreetMap, set it under **Settings > Dashboard map tiles**. Rolling back to 3.102.x only
needs the earlier release: it does not read the new tables. Details: [DASHBOARD.md](DASHBOARD.md).

---

## Upgrading to 3.84.0

No migrations and no host steps. The PHP GD extension (`php-gd`) is needed to upload a logo; the page says
so if it is missing. A logo that already shows keeps showing. If you had uploaded your own logo and it
did not appear, or was lost on a later update, upload it again under **Settings > Branding**.

---

## Upgrading to 3.83.0

No migrations and no host steps. Your raw shell setting carries over: if it was on, it becomes
*Any command*; if it was off, it stays *Off*. To restrict it to the approved command catalogue, choose
*Approved commands only* under **Settings > Security policy**. Review the catalogue first
(**Settings > Approved command catalogue**): every pattern is shown there and can be tested.

---

## Upgrading to 3.82.0

One migration (0036, registers the update campaign driver). Run the general
procedure, then on the server, as root:

```bash
cd /var/www/opnsense
# Validating wrappers that acme.php and fail2ban.php call. If you installed
# older copies by hand, these replace them.
for w in opnmgr-nginx-wrapper opnmgr-certbot-wrapper opnmgr-fail2ban-wrapper opnmgr-service-wrapper; do
  install -m 0755 -o root -g root deploy/$w /usr/local/sbin/$w
done
# The sudoers file now allows those three (3.81.3's version left them out).
install -m 0440 -o root -g root deploy/sudoers-opnsense-manager /etc/sudoers.d/opnsense-manager
visudo -c
```

**Scheduled jobs.** `deploy/opnmanager.cron` schedules every job, including the new
`cron/fleet_update_dispatch.php` that moves update campaigns along without the page
open. Install it *instead of* any crontab you already keep for OPNManager, or each job
runs twice:

```bash
install -d -m 0775 -o root -g www-data /var/log/opnmgr
install -m 0644 -o root -g root deploy/opnmanager.cron /etc/cron.d/opnmanager
```

If you keep your own crontab, add at least
`*/5 * * * * php /var/www/opnsense/cron/fleet_update_dispatch.php` as www-data.

**Behaviour you may notice.**

- A technician or read-only user limited to some customers (set on the user edit page)
  now sees only those customers on incidents, fleet updates, log analysis, AI reports
  and the customer list.
- Campaigns with *auto-progress* ticked now really advance once a ring is clean and
  has soaked (`update_ring_soak_hours`, default 24). Untick it on any campaign that
  should wait for you.
- Drift is re-evaluated whenever a backup arrives, so `config.drift` incidents can open
  without anyone visiting the drift page.
- Pushover sends only once you enter a recipient key on **Alerts**.
- OPNManager self-restore replaces the database only; `.env` and `keys/` are restored
  by hand with the steps the page prints.

---

## Upgrading to 3.81.1

No migrations. Agent packages are now built identically on any checkout (see the
changelog). If you upgrade straight from 3.80.x, follow the 3.81.0 steps below. The
`stage_agent_package.php` run adopts your existing 1.8.2 package as it is.

---

## Upgrading to 3.81.0

One migration, `0035_customer_path_checks`. It adds three tables and two defaulted
columns. Existing campaigns keep customer checks off.

**Run this once after upgrading, or the enrollment command disappears:**

```bash
php scripts/stage_agent_package.php
```

From 3.81.0, Settings, Add Firewall and the firewall reinstall panel show an install
command only for a verified, staged agent package. A package you already have from
before 3.81.0 has no record yet, so these pages show *"present but has never been
verified"* until you run the command above. It rebuilds the agent from the tracked
source. If the contents match (the same files, bytes and exec bits), it adopts your
existing package without rewriting it. Otherwise it reports the difference and changes
nothing. Firewalls that are already
enrolled, their credentials, the signing keys and agent updates are not affected. A
staged package is never replaced or deleted.

Install commands now include `OPNMGR_AGENT_SHA256`. Commands copied before the upgrade
still work, but the installer warns that it could not verify the checksum.

To use customer checks, see [tools/opnmgr-probe/README.md](../tools/opnmgr-probe/README.md).

---

## Upgrading to 3.80.3

Security hardening. No new migrations. What can change on an existing install:

- **Secrets need a usable master key.** If `OPNMGR_MASTER_KEY` is unset or malformed, or
  the PHP sodium extension is missing, OPNManager now refuses to store new secrets: new
  agents are not issued credentials, and two-factor enrolment and saving SMTP, AI or
  integration credentials fail with the reason. The red banner on administrator pages
  names the cause. Fix it, back up `.env`, then run `php scripts/encrypt_secrets.php`,
  which now also covers integration destination secrets.
- **More endpoints check a role.** Starting tunnels, installing or repairing agents over
  SSH, issuing enrolment keys, AI scans, on-demand speedtests, reverse-proxy setup and
  tunnel resets now require the capability from `inc/permissions.php`; editing a
  firewall's settings on its details page requires `firewall.manage`. Readonly users who
  used these will be refused.
- **`enroll_firewall_new.php?action=download` serves the standard installer**, the same
  one as `enroll_firewall.php?action=download`, and only for a live enrolment token.
- **`migrate.php --status` warns about 0001 and 0003.** Their default settings were
  changed for clean installs; an installation that already applied them keeps the
  values it stored, and the checksum warning for those two files is expected.
- **Clean installs:** `database/schema.sql` now seeds the default settings and records
  every migration it contains, so `migrate.php` after a fresh import is a no-op. Clean
  installs start with raw shell off, administrator two-factor required and
  `agent_auth_mode = prefer_signed`. To check what an existing install stored:
  `SELECT name, value FROM settings WHERE name IN ('raw_command_enabled','require_mfa_for_admins','agent_auth_mode');`

---

## Upgrading to 3.80.1

Security release. No migrations. Three behaviours change on some installs:

- **Raw shell and admin MFA defaults.** If your `settings` table has no
  `raw_command_enabled` row, raw shell is now off; with no `require_mfa_for_admins` row,
  administrators are sent to enrol in two-factor at their next request. Check with
  `SELECT name, value FROM settings WHERE name IN ('raw_command_enabled','require_mfa_for_admins');`
  and change either on **Settings > Security Policy**.
- **First check-in needs an enrolment token.** A firewall with no `hardware_id` is
  claimed by its agent only within `agent_claim_window_hours` (default 24) of an
  enrolment token being redeemed for it. Already-bound firewalls are unaffected. For
  firewalls added by hand, issue a token or set the window to 0.
- **Master key banner.** If `OPNMGR_MASTER_KEY` is unset, administrators now see a red
  banner. Run `php scripts/generate_master_key.php`, back up `.env`, then
  `php scripts/encrypt_secrets.php`.

Users with the readonly role also lose access to actions they were never meant to have
(queueing commands, triggering updates, editing firewalls, creating users).

## Upgrading to 3.17.0

No schema changes.

**AI is now off by default, including on installations where it was previously working.**
That is deliberate: before this release the entire raw `config.xml` — password hashes,
private keys, pre-shared keys, SNMP communities — was being sent to whichever provider was
configured, with no redaction. Nobody should be re-enabled into that silently.

To turn it back on, go to *AI Configuration*, read the disclosure of what is and is not
transmitted, tick both boxes and save. Redaction applies regardless and cannot be
disabled.

If you would rather leave AI off, nothing else changes: configuration search, security
checks, health monitoring, update management, drift detection, alerting and backups all
work without it.

Version consistency is now checked in CI. If you carry local edits to the README badge or
`inc/version.php`, reconcile them:

```bash
php scripts/check_versions.php        # report
php scripts/check_versions.php --fix  # rewrite derived references
```

---

## Upgrading to 3.16.0

Migrations 0012 and 0013 add the campaign, bulk operation and restore-job tables, plus
`firewalls.update_ring`. All additive.

Every firewall defaults to the **production** ring. Before running a campaign, move a
small number of low-risk firewalls to canary:

```sql
UPDATE firewalls SET update_ring = 'canary' WHERE hostname IN ('lab-fw-01');
```

Or use the ring selector on the Fleet Updates page.

If you run CARP pairs, confirm OPNMGR has paired them — HA safety depends on it:

```sql
SELECT hostname, carp_state, ha_peer_firewall_id FROM firewalls WHERE carp_enabled = 1;
```

Pairing is resolved from the CARP peer address the agent reports, so it requires agent
1.6.0. Until a pair is linked, both members are treated as standalone and could be
dispatched together.

**Before 3.147.1 the pairing never ran** (the resolver had no caller), so the query above
showed NULL for every pair unless someone set it by hand. From 3.147.1,
`cron/fleet_update_dispatch.php` links pairs every five minutes and its log line reports
`HA pairs: N linked, N unlinked, N ambiguous`. A pair is linked when the sync peer one member
reports (System > High Availability > Synchronize Config to IP) is the other's hostname, WAN,
LAN or management address or an interface address in its newest configuration backup, or,
when neither reports a sync peer, when both carry the same CARP virtual IPs under the same
customer. If a pair stays unlinked and is counted as ambiguous, check that the sync peer
address belongs to exactly one managed firewall and that a recent backup of the peer exists.

The restore path changed: `api/download_backup.php` is no longer used by firewalls.
Restores now go through `api/download_restore_config.php`, authenticated as the agent
with a single-use token. No action needed beyond deploying the new code.

---

## Upgrading to 3.15.0

Migration 0011 adds the incident and maintenance-window tables. Additive; nothing existing
changes shape, and the old alert tables are left alone.

Install the evaluator, which both detects conditions and transitions maintenance windows:

```cron
*/5 * * * * /usr/bin/php /var/www/opnsense/cron/evaluate_alerts.php >> /var/log/opnmgr_alerts.log 2>&1
```

Check what it would do before letting it notify anyone:

```bash
php cron/evaluate_alerts.php --dry-run
```

`cron/check_offline_firewalls.php` was superseded by the evaluator and has been removed
in 3.17.1, along with its cron entries. It emailed on a timer with no notion of an ongoing
problem; the evaluator opens and resolves incidents instead. If you are upgrading from a
release that still shipped it, confirm it is not still scheduled:

```bash
sudo crontab -l | grep check_offline_firewalls
crontab -l | grep check_offline_firewalls
```

Leaving it running alongside the evaluator sends duplicate offline notifications.

Notification pacing defaults to 60 minutes doubling, four times. Adjust in `settings`:

```sql
UPDATE settings SET value = '30' WHERE name = 'alert_notify_repeat_minutes';
UPDATE settings SET value = '6'  WHERE name = 'alert_notify_max_repeats';
```

---

## Upgrading to 3.14.0

Migrations 0009 and 0010 add the drift and health tables. They are additive; nothing
existing changes shape.

Two things need doing by hand after upgrading:

**Set a baseline per firewall.** Drift cannot report anything until you have declared
which configuration is correct. Go to *Config Drift*, open a firewall and choose a backup
to promote. Firewalls without a baseline show as "No baseline" rather than as drifted.

**Update agents to 1.6.2** for health telemetry. 1.6.0 is the minimum that reports any
health at all, but take 1.6.2: 1.6.0 parsed the gateway status shape wrongly and always
reported zero gateways, and 1.6.1 counted every service belonging to an installed package
as configured, so unconfigured services showed as stopped. Older agents keep checking in
exactly as before and simply report no health sections; the Health page shows them as "not
reporting health" rather than inventing failures. Queue the update from the firewall's
page, or:

```sql
SELECT hostname, agent_version FROM firewalls ORDER BY agent_version;
```

Certificate expiry thresholds default to 30/14/7 days and gateway warning thresholds to
5% loss / 150 ms. Adjust in the `settings` table:

```sql
UPDATE settings SET value = '45' WHERE name = 'cert_warn_days_medium';
```

---

## Upgrading to 3.13.0

Migration 0007 widens the `users.role` enum and maps existing `user` rows to
`technician` — the closest match to what they could already do. Defaulting them to
read-only would silently remove access people currently have. Review roles afterwards:

```sql
SELECT username, role FROM users;
```

Migration 0008 adds `customer_id` / `site_id` to `firewalls` and backfills them from the
old `customer_name` / `customer_group` strings, creating any customer rows that were
implied by a group name but never existed. Both legacy columns are kept and are written
alongside the foreign keys, so pages that still read them keep working.

Nothing here needs manual intervention; `php scripts/migrate.php` covers it.

---

## Upgrading to 3.12.0

3.12.0 introduces encrypted secrets, per-firewall agent credentials and signed release
manifests. None of it disconnects an installed fleet, but there are one-time steps.

### 1. Generate the master key — before anything else

```bash
php scripts/generate_master_key.php
```

This appends `OPNMGR_MASTER_KEY` to `.env`. It never overwrites an existing key.

**Back this value up now.** Encrypted secrets cannot be recovered without it, and changing
it later makes every already-encrypted value unreadable.

If you run separate development and production checkouts, both `.env` files need the
*same* key or the production copy cannot read what development encrypted.

### 2. Apply migrations

```bash
php scripts/migrate.php
```

Adds `schema_migrations`, `audit_log` and `agent_request_nonces`, the agent credential and
backup integrity columns, structured command columns, and tunnel session ownership.

### 3. Encrypt existing secrets

```bash
php scripts/encrypt_secrets.php --dry-run   # see what would change
php scripts/encrypt_secrets.php
```

Encrypts SSH private keys, SMTP and AI credentials and MFA recovery codes in place.
Idempotent — safe on every upgrade. Legacy plaintext is read transparently, so this does
not have to be synchronised with the code deploy.

### 4. Generate the release signing key

```bash
php scripts/sign_release.php --generate-key
php scripts/sign_release.php --publish
```

Required before verified agent updates will run. Without it, `api/trigger_agent_update.php`
returns 503 rather than queueing an unverified update.

The **Update Agent** button and bulk agent updates need agent 1.9.7 or later staged and in the
signed manifest (GitHub issue #77): earlier packages have no `update_apply.sh`, and the manager
refuses to queue a GUI update to them. Such an update is recorded as completed only when the
restarted agent confirms the new version; see "Agent update integrity" in
[SECURITY.md](../SECURITY.md). Agent update commands still queued from before this change run the
old `pkg add` script, which cannot work on an officially installed agent: cancel and re-queue them.

### 5. Remove the legacy endpoints

```bash
php scripts/cleanup_legacy_endpoints.php
```

Deletes 14 obsolete web-root endpoints. Most match the gitignored `*_fix.php` pattern, so
a `git pull` will not remove them from a deployed installation.

### 6. Harden the web server

```bash
sudo cp deploy/nginx-opnmgr-hardening.conf /etc/nginx/snippets/opnmgr-hardening.conf
```

Add this inside each OPNManager `server {}` block, after the `root` directive:

```nginx
include /etc/nginx/snippets/opnmgr-hardening.conf;
```

If your vhost has a `location /scripts/ { ... }` alias block, remove it — it serves the
PHP source of the maintenance scripts.

```bash
sudo nginx -t && sudo systemctl reload nginx
```

### 7. Update the privileged wrapper

```bash
sudo cp deploy/opnmgr-update-wrapper /usr/local/sbin/opnmgr-update-wrapper
sudo chmod 750 /usr/local/sbin/opnmgr-update-wrapper
```

The previous version made `.env` world-readable and the backups directory world-writable
on every update.

### 8. Move backups out of the document root

```bash
sudo mkdir -p /var/lib/opnmgr/backups
sudo chown -R www-data:www-data /var/lib/opnmgr
sudo chmod 750 /var/lib/opnmgr/backups
```

Existing backups stay where they are and remain downloadable; only new ones use the new
location.

### 9. Verify

```bash
php tests/security_test.php
php scripts/migrate.php --status
```

---

## After the fleet has updated

Agents adopt their new credentials on their next check-in. Watch progress with:

```sql
SELECT hostname, api_key_confirmed, agent_signing_supported, last_checkin FROM firewalls;
```

Once `api_key_confirmed` is `1` everywhere, tighten the policy:

```sql
UPDATE settings SET value = 'prefer_signed' WHERE name = 'agent_auth_mode';
```

`require_signed` rejects any agent that cannot sign, so only move to it when every agent
shows `agent_signing_supported = 1`.

---

## Rolling back

Migrations are additive — they add columns and tables rather than dropping them — so the
previous release runs against the 3.12.0 schema. To roll the code back:

```bash
git checkout <previous-tag>
sudo /usr/local/sbin/opnmgr-update-wrapper sync
```

Leave `OPNMGR_MASTER_KEY` in `.env`. Removing it would make the encrypted secrets
unreadable; the older code reads the values it wrote before encryption and ignores the
rest.
