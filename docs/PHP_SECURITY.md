# PHP security of the OPNManager server

Since 3.141.0 OPNManager checks the PHP it runs on, says plainly whether it is patched, and can install PHP security
updates through a root-only command. Roadmap item `security.php_runtime`.

## Status

| Colour | Meaning |
|---|---|
| Green | Verified and patched: the installed package revisions contain the required security fixes, from a trusted origin. |
| Yellow | Attention: an update is available, a restart is pending, end of support is near, data is stale, or a recommended extension is missing. |
| Red | Known vulnerable or unsupported: a revision below the required one, an unsupported branch or release, PHP-FPM still running replaced code, a required extension missing, or `allow_url_include` on. |
| Gray | Unable to verify: a third-party or locally built package, PHP built from source, or a release the baseline does not know. |

Where to see it: **System Updates > PHP security** (administrators), the dashboard's attention list (red and yellow),
and `php scripts/php_security_check.php` on the server.

## How the verdict is reached

`scripts/php_security_check.php` (code in `inc/php_security/`) is read-only and unprivileged. It reads:

- `dpkg-query`: the installed PHP packages, their revisions and holds;
- `apt-cache policy`: the candidate version of each, and the repositories each version comes from, mapped to the
  origin of the `Release` file APT verified (`o=Ubuntu`, `a=noble-security`, ...);
- `/etc/os-release`, the PHP-FPM pool and `php.ini` settings, `/proc` (which PHP processes started before their
  package was last installed), and the age of APT's metadata.

Rules:

- **A distribution package is judged by its package revision, never by `PHP_VERSION`.** Ubuntu 24.04's patched PHP is
  `8.3.6-0ubuntu0.24.04.15`: "8.3.6" is far below the upstream 8.3.38, and it is patched. Comparison follows
  `dpkg --compare-versions` (the test suite checks the implementation against the real dpkg).
- **The revision only counts from a trusted origin.** A package from a PPA or other third-party repository is not
  accepted because its version looks higher: it is gray at best, red when its upstream version is below the upstream
  minimum.
- **OPNManager's own minimum comes first** (`application_minimum` in the baseline, 8.3 since 3.152.0): an older branch is
  red even when its distribution still patches it, and the remedy is a newer system, not `opnmgr-php-remediate`.
- **PHP without a package** (compiled from source) is judged by its upstream version and is gray at best.

## The baseline

`config/php_security_baseline.json` is version-controlled data: the upstream minimum per PHP branch and its security
support date, the minimum package revision per Ubuntu release (from the USN), trusted origins, required and
recommended extensions, the advisories with their CVEs, and the warning thresholds. It contains no commands, and
nothing fetched at run time can add to it.

Updating it when PHP or a distribution publishes a security release:

1. Read the official advisory (php.net news and ChangeLog, the distribution's notice, e.g. a USN).
2. Raise `upstream.<branch>.minimum` and each affected `distributions.ubuntu.releases.<release>.minimum`; add the
   advisory (id, date, severity, URLs, CVEs) and point the entries at it; update `reviewed_at`.
3. Run `php tests/php_security_test.php` and release a new OPNManager version.

A baseline older than `review_interval_days` (45) is reported yellow, so a forgotten review shows up.

**php.net release data.** The daily check (and Check now) fetches
`https://www.php.net/releases/index.php?json&version=<branch>` for the installed branch only: verified TLS, 10 seconds,
256 KiB, every field validated (version pattern, tags, date). A security release newer than the baseline is reported
yellow ("the baseline is behind"). A failed fetch keeps the last-known-good copy and says so; data older than 14 days
is reported stale. `OPNMGR_PHPSEC_OFFLINE=1` disables the fetch (air-gapped hosts); the baseline is then used alone.

## Remediation

```bash
sudo opnmgr-php-remediate             # install the PHP security updates, verify, restart only if needed
sudo opnmgr-php-remediate --dry-run   # show what would happen (apt-get -s); changes nothing
sudo opnmgr-php-remediate --check     # the verdict only
```

`/usr/local/sbin/opnmgr-php-remediate` (from `deploy/opnmgr-php-remediate`, root:root 0755) takes no package names,
versions, URLs or repositories. It upgrades the PHP packages already installed for the branch PHP-FPM uses, and installs any missing extension package
of the fixed list `cli fpm common mysql xml gd curl mbstring intl` (a failure there is logged as a warning, not fatal;
optional extensions such as `ldap` for directory sign-in are yours to install), from the repositories APT already
trusts:

- refuses held packages (it prints the `apt-mark unhold` command; the hold is your decision) and an APT configuration
  that accepts unsigned repositories;
- `apt-get update`, then `apt-get install --only-upgrade` with `--force-confold` (your configuration files are kept);
  never another branch, never a distribution upgrade;
- tests the configuration (`php-fpm<branch> -t`) and restarts PHP-FPM and the tunnel daemon (`opnsense-tunnel-daemon`,
  when that unit exists) only when the package changed or old processes still run; a configuration that does not load
  is never restarted onto;
- verifies with the checker and records the outcome in `/var/lib/opnmgr/php-remediation.json`, shown on the page.

Exit: 0 done or nothing to do, 2 still vulnerable (the fix may not be published for your release yet), 3 refused,
5 repositories unavailable, 6 upgrade or restart failed, 7 usage.

**The web interface never installs packages.** www-data has no sudo rule for this command, for apt, dpkg or
systemctl; the page shows the exact command to run instead.

**Automatic remediation** is off by default. `/etc/opnmgr/php-security.conf` belongs to the administrator (the
installer writes it once and never overwrites it):

```
AUTO_REMEDIATE=yes
MAINTENANCE_HOURS=03-05
```

`/etc/cron.d/opnmanager-php-security` runs `opnmgr-php-remediate --auto` as root at 20 minutes past every hour; it acts
only when `AUTO_REMEDIATE=yes`, inside `MAINTENANCE_HOURS` (local time, from-to, end hour exclusive: `03-05` is 03:00 to
04:59; a range such as `22-02` wraps past midnight), and only when the check is not green. Without a valid
`MAINTENANCE_HOURS` line it is not limited to any hours, so keep the line the installer writes. The file is parsed for
these two keys, never sourced (`deploy/opnmgr-php-remediate`, the `--auto` block).

## Where it is enforced

| When | What happens |
|---|---|
| `scripts/install.sh` (fresh install, upgrade, repair) | Installed PHP packages are upgraded within the branch, then verified, **before** any code is deployed or migration run. Red stops the installation with the remediation command. `--skip-packages` does not upgrade but still verifies (red stops). `--dry-run` only prints. A PHP upgrade is followed by `php-fpm -t`, a restart, and a second verification. |
| System Updates > Update now | After the pull, the **new release's own checker and baseline** evaluate this host (`opnmgr-update-wrapper php-security-preflight`, which runs the checker as the `administrator` account named in the wrapper). Red stops the update before `sync`: production keeps the previous release. After migrations the deployed checker verifies again; success is reported only if PHP is not known vulnerable. |
| `scripts/deploy.sh` | The same preflight with the checkout's checker; red stops the deploy (`OPNMGR_DEPLOY_ALLOW_VULNERABLE_PHP=1` overrides it for an emergency rollback, and says so). After the sync the deployed checker stores the result. |
| Daily, 03:40 (`deploy/opnmanager.cron`, www-data) | `php_security_check.php --cron`: refresh php.net data, evaluate, store, audit and notify on a change. |

A blocked OPNManager update never blocks the PHP fix: `opnmgr-php-remediate` does not depend on the application
version.

**First upgrade to 3.141.0.** An update started from an earlier release runs that release's updater: it has no PHP
preflight, and the installed `/usr/local/sbin/opnmgr-update-wrapper` does not know `php-security-preflight`. The 3.141.0
updater then reports the preflight as unavailable (a warning) and still verifies after the update. Install the new
wrapper and the remediation command once:

```bash
sudo install -m 0755 -o root -g root deploy/opnmgr-update-wrapper /usr/local/sbin/opnmgr-update-wrapper   # adjust GIT_DIR if needed
sudo install -m 0755 -o root -g root deploy/opnmgr-php-remediate /usr/local/sbin/opnmgr-php-remediate
sudo install -m 0644 -o root -g root deploy/opnmanager-php-security.cron /etc/cron.d/opnmanager-php-security
```

or re-run `sudo scripts/install.sh`, which does all three.

## Notifications and audit

A change of findings (a fingerprint over status, branch and the non-green checks; times excluded) is written to the
audit log (`system.php_security`) and the PHP error log. Red and yellow findings appear in the dashboard's attention
list for administrators. A new red finding is emailed once through the alert mailer when email alerts and the critical
level are enabled; the same finding is not sent again until it changes or is fixed and returns.

## Application review (December 2026 advisory)

Checked against the CVEs fixed by PHP 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1 (USN-9888-1):

- **MySQLnd gb18030 escaping bypass (CVE-2026-151070):** every connection uses `charset=utf8mb4` in the DSN and native
  prepared statements (`PDO::ATTR_EMULATE_PREPARES => false`); there is no mysqli use. Not exploitable through
  OPNManager's queries, and the PHP update is still required.
- **Shell escaping with legacy charsets (CVE-2026-128988):** the code never calls `setlocale()`; PHP-FPM and the CLI run
  with `default_charset = UTF-8`, and the checker's own commands run with `LC_ALL=C` and without a shell.
- **FPM sample status page XSS (CVE-2026-150387):** no pool sets `pm.status_path` or `ping.path`, and nginx routes no
  status location; the checker reports either if it appears.
- **Temporary files of aborted requests (CVE-2024-8928):** fixed only by the PHP update.
- Other items (Apache SAPI, OPcache/JIT, SOAP, DateTimeZone, PDO_Firebird) concern code OPNManager does not run or are
  fixed only by the update.

No application-level workaround replaces the PHP update; a WAF does not either.
