# Hardening checklist

Practical steps for operators of an OPNManager server. Each step says how to check it safely and how to undo it.
Only settings the product actually has are listed; each cites the code at commit `abdaa08` (v3.149.1), read on
2026-12-29 (**source review**). Background: [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md). The Security
Center's Installation tab (`security_installation.php`) shows several of these checks on a running installation.

Work through it on a test installation first if you can. Several steps change who can sign in; keep one administrator
session open while you change sign-in settings.

## Accounts and sign-in

### 1. Require two-factor for administrators

- **Do**: Settings > Security Policy > *Require two-factor for administrators* (setting `require_mfa_for_admins`; on in
  clean installs) ([page][settings-secpolicy], [seed][seed-mfa]).
- **Check**: sign in as an administrator without TOTP: you are sent to enrol. `SELECT value FROM settings WHERE
  name='require_mfa_for_admins'` returns `1` (no row also means required) [check][mfa-required].
- **Undo**: clear the switch (audited as a settings change).
- **Note**: if the setting cannot be read (database error) the check does not force enrolment [code][mfa-failopen].

### 2. Keep raw shell off

- **Do**: Settings > Security Policy > raw command mode `off` (modes `off`, `approved`, `any`; off on clean installs)
  ([page][settings-secpolicy], [modes][raw-mode-doc], [seed][seed-raw]). Use the structured action catalogue instead.
- **Check**: an administrator's raw command is refused while the mode is `off`.
- **Undo**: choose `approved` (only approved commands) or `any`. Every raw command is audited `command.raw` with its
  text [queue][queue-audit].

### 3. Keep the public API off unless a tool needs it

- **Do**: Profile > API settings > leave *Enable the public API* off (`public_api_enabled`, off when absent;
  `settings.manage`) ([toggle][papi-toggle], [default][papi-enabled]).
- **Check**: `curl -H 'Authorization: Bearer x' https://<manager>/api/v1/firewalls` does not return data.
- **Undo**: switch it on, create read-only tokens per tool, revoke them when the tool is retired.

### 4. Single sign-on only when you need it

OIDC, LDAP and SAML are off by default ([SSO.md](SSO.md)). If you enable one: leave auto-provisioning off unless you
map groups to roles, keep local TOTP required (the default), and keep an administrator who can sign in locally
(administrators always keep local sign-in).

### 5. Review staff accounts and scopes

- **Do**: Users page: give technicians and read-only users a customer scope when they should not see every customer.
  A user with **no** scope rows sees all customers [scope][scope-null].
- **Check**: sign in as the scoped user; another customer's firewall URL answers "not found".
- **Undo**: remove the scope rows. Remember that scopes are not tenant isolation.

### 6. Two-person approval for configuration pushes

- **Do**: Settings > Change approval: `high_impact` (3 or more firewalls or sensitive components) or `all`
  (`policy_two_person`, off by default) ([page][settings-two-person], [rules][two-person], [impact][two-person-impact]).
- **Check**: an administrator who planned a high-impact deployment cannot approve it; the refusal is audited
  `policy.deployment.approve_refused` [enforcement][policy-two-person-enforce].
- **Undo**: set it back to `off` (audited `settings.two_person_approval`).
- **Limit**: emergency blocking is not covered by this rule.

## Agents

### 7. `require_signed` agent authentication

- **Do**: Settings > Agent authentication, or `php scripts/agent_auth_status.php --set-mode require_signed`
  ([page][agent-auth-page], [modes][auth-mode-set]). Clean installs start there [seed][seed-agent-auth].
- **Check first**: `php scripts/agent_auth_status.php` lists every firewall; all should show `signed` before you switch
  ([AGENT_AUTH_MIGRATION.md](AGENT_AUTH_MIGRATION.md)). Afterwards no page shows the red weaker-mode banner.
- **Undo**: a weaker mode needs a reason of at least ten characters and is audited; prefer a per-firewall exemption
  (1–30 days) for a single lagging agent [exemptions][auth-exempt].

### 8. Keep agent TLS verification on

- **Do**: leave *Verify SSL* on in the OPNsense plugin settings and `VERIFY_SSL=1` on pfSense (both defaults)
  ([OPNsense][agent-verifyssl], [pfSense][pf-verify]). Give the manager a certificate the firewalls trust.
- **Check**: the agent log has no "WARNING: SSL certificate verification disabled" line [agent.sh][agent-curlk].
- **Undo**: only for a lab with a self-signed certificate.

### 9. Shorten or close the enrolment claim window

- **Do**: Settings > Security Policy > enrolment claim window (`agent_claim_window_hours`, default 24, 0–720)
  ([page][settings-secpolicy], [code][claim-window]). Do not use 0 (trust on first use) unless you add firewalls by
  hand on a trusted network.
- **Undo**: raise it again.

### 10. Hold new agent versions until piloted

- **Do**: leave auto-promote off (default) and promote with `php scripts/agent_rollout.php --stage pilot --apply`, then
  `--stage fleet --apply` after the pilots run cleanly ([UPDATE_TRUST.md](UPDATE_TRUST.md)).
- **Check**: `php scripts/agent_rollout.php` shows the stage; firewalls report `update_held` while held.
- **Undo / stop**: `php scripts/agent_rollout.php --stage held --apply`.
- **Manual updates** (firewall page and bulk operations) follow the same stage since 3.150.0 (before that they
  bypassed it). Only an administrator can update a firewall outside the stage, with a reason that is audited
  `agent.update.rollout_override`; review those entries in the audit log.

### 11. Back up and pin the manifest signing key

- **Do**: run `php scripts/sign_release.php --generate-key` once (installer does it) so agents 1.9.5+ pin the manager's
  key and verify updates; back up `OPNMGR_RELEASE_SIGNING_KEY` with `.env`.
- **Check**: `php scripts/sign_release.php --verify`.
- **Undo**: not reversible on firewalls without deleting `/usr/local/etc/opnmanager_release_pubkey` on each one.

## Server

### 12. HTTPS and web server deny rules

- **Do**: include `deploy/nginx-opnmgr-hardening.conf` in the server block (or use
  `deploy/apache-opnmgr-hardening.conf`), serve only HTTPS, and redirect HTTP ([nginx rules][nginx-hard],
  [headers][nginx-headers], [Apache][apache-hard]).
- **Check**: `curl -sk -o /dev/null -w '%{http_code}' https://<manager>/.env` and `/keys/`, `/backups/`, `/inc/db.php`
  return 403 or 404; `curl -sI https://<manager>/login.php` shows `Strict-Transport-Security` (nginx snippet only).
  `nginx -t` before reloading.
- **Undo**: remove the include and reload; do not leave it removed.

### 13. File ownership and permissions

- **Do**: the code tree owned by root or the administrator account, never by `www-data`; `www-data` writes only its
  data directories; `.env` mode 0640 owner:www-data as the installer writes it [installer][install-env-perms]; keys in
  `/etc/opnmgr/keys` 0700 with 0600 files ([dir][ssh-key-dir], [files][ssh-key-file]); backups outside the web root
  (`backup_storage_path`, default `/var/lib/opnmgr/backups`; paths under `/var/www` are refused) ([seed][seed-backup],
  [code][backup-storage]).
- **Check**: `sudo -u www-data test -w /var/www/opnsense/inc/auth.php && echo WRITABLE` prints nothing;
  `stat -c '%a %U' .env /etc/opnmgr/keys`.
- **Undo**: not applicable; a writable code tree lets the web server user become root through sudo.

### 14. Sudoers and wrappers

- **Do**: install `deploy/sudoers-opnsense-manager` and the root-owned wrappers exactly as shipped (`scripts/install.sh`
  does); validate with `visudo -cf` before copying [sudoers][sudoers].
- **Check**: `sudo -l -U www-data` lists only those entries.
- **Undo**: restore the previous file; never add broader rules for convenience.

### 15. PHP security

- **Do**: run `php scripts/php_security_check.php` and fix red findings with `sudo opnmgr-php-remediate`
  ([PHP_SECURITY.md](PHP_SECURITY.md)). Optional automatic remediation: set `AUTO_REMEDIATE=yes` and keep a valid
  `MAINTENANCE_HOURS` line in `/etc/opnmgr/php-security.conf` [auto mode][php-remediate-auto].
- **Check**: System Updates > PHP security is green; `sudo opnmgr-php-remediate --dry-run` changes nothing.
- **Undo**: `AUTO_REMEDIATE=no`.

### 16. `.env` custody and the master key

- **Do**: confirm `OPNMGR_MASTER_KEY` is set and usable (no red banner on administrator pages)
  [status][crypto-status]; store a copy of `.env` offline, **separately** from database dumps; restrict shell access to
  the host.
- **Check**: `php scripts/encrypt_secrets.php` reports nothing left to encrypt.
- **Undo**: not applicable. Losing the key makes every stored secret unreadable; changing it has the same effect.

### 17. Protect and test backups

- **Do**: the manager's own backup (System Backup) contains the database, `.env` and the SSH keys unencrypted
  [archive][sysbackup-header]; it is stored 0600 in `/var/backups/opnmanager` [dir][sysbackup-dir]. Copy it off the
  host only to encrypted storage. Firewall configuration backups are plaintext files too; protect
  `backup_storage_path` the same way.
- **Check (restore test)**: restore a backup onto a separate test VM, never onto production: load the database, copy
  `.env` and keys by hand as the restore page explains, sign in, and confirm stored secrets decrypt (e.g. the SMTP test
  works).
- **Undo**: delete old archives (10 are kept by default).

### 18. Keep optional data flows off unless you want them

AI (`report_ai_enabled` and the AI settings), Agit8or Connect (`connect_enabled`), report sharing and delivery, IP
geolocation are off by default ([seeds][seed-connect], [AI][seed-ai], [geoip][geoip]). Threat feeds, CVE data and
address geocoding are **on** by default and contact third parties ([feeds][seed-feeds], [CVE][seed-cve],
[geocoding][seed-geocode]); see [OUTBOUND_CONNECTIONS.md](OUTBOUND_CONNECTIONS.md) and turn off what you do not need.

### 19. Watch the audit log

The audit log is kept indefinitely and is not tamper-evident ([SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md#audit-records)).
Export it regularly to a log store the manager cannot rewrite, and review `authz.denied`, `authz.scope_denied`,
`command.raw`, `agent.rollout.*` and settings changes.

### 20. Lab designation is a privilege

Designating a firewall as a lab device lets OPNManager apply untested capabilities to it [lab][lab-gate]. Designate
only real lab devices; the change is audited `platform.lab_designation` [audit][lab-set].

<!-- source-links:start (immutable links to commit abdaa08) -->

[agent-auth-page]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/agent_authentication.php#L30
[agent-curlk]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent/agent.sh#L1534-L1536
[agent-verifyssl]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/plugin/os-opnmanager-agent/src/opnsense/mvc/app/models/OPNsense/OPNManagerAgent/OPNManagerAgent.xml#L28-L31
[apache-hard]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/apache-opnmgr-hardening.conf#L15-L39
[auth-exempt]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth_policy.php#L237-L275
[auth-mode-set]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth_policy.php#L180-L231
[backup-storage]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/backup_storage.php#L33-L57
[claim-window]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L148-L187
[crypto-status]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/crypto.php#L48-L60
[geoip]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/geoip.php#L29-L44
[install-env-perms]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/install.sh#L19
[lab-gate]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/platform/platform.php#L455-L477
[lab-set]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/platform/platform.php#L120-L143
[mfa-failopen]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L326-L331
[mfa-required]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L294-L332
[nginx-hard]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/nginx-opnmgr-hardening.conf#L25-L169
[nginx-headers]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/nginx-opnmgr-hardening.conf#L171-L176
[papi-enabled]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/public_api.php#L85-L88
[papi-toggle]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/profile.php#L148-L155
[pf-verify]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/agent/pfsense/opnmgr_agent.sh#L55-L62
[php-remediate-auto]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/opnmgr-php-remediate#L77-L96
[policy-two-person-enforce]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L464-L470
[queue-audit]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_commands.php#L584
[raw-mode-doc]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_commands.php#L606-L631
[scope-null]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/scope.php#L40-L46
[seed-agent-auth]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3926
[seed-ai]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3974
[seed-backup]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3941-L3943
[seed-connect]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3948-L3949
[seed-cve]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3954
[seed-feeds]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3984
[seed-geocode]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3925
[seed-mfa]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3981
[seed-raw]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3972-L3973
[settings-secpolicy]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/settings.php#L70-L82
[settings-two-person]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/settings.php#L106-L111
[ssh-key-dir]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_keys.php#L65-L69
[ssh-key-file]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_keys.php#L182-L184
[sudoers]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/sudoers-opnsense-manager#L17-L30
[sysbackup-dir]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/system_backup.php#L32-L36
[sysbackup-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/system_backup.php#L1-L24
[two-person]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/two_person.php#L16-L32
[two-person-impact]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/two_person.php#L63-L81

<!-- source-links:end -->
