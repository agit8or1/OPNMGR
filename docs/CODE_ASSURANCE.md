# Code assurance

How OPNManager's CI checks code quality, dependencies and secrets, what the baselines hold, and the exceptions that
remain. Introduced in 3.94.0 (the 2026-12-12 maintenance release); keep it current when a check or baseline changes.

## What CI runs

| Job | Check | Blocks on |
|---|---|---|
| PHP syntax | `php -l` on PHP 8.3, version references, roadmap reconciliation | any error |
| PHP compatibility (8.1, 8.2, 8.4, 8.5) | `php -l` on every first-party PHP file | any error |
| Composer validate and audit | `composer validate --strict`, both lockfiles install (`composer install --dry-run`, `npm ci`), Composer and npm advisories | invalid or stale lockfile, an advisory, a scanner that cannot run |
| ShellCheck | `scripts/ci/shellcheck_gate.php`, ShellCheck 0.10.0 (pinned, SHA-256 verified) | a finding above the baseline, a parse error, ShellCheck not running |
| Code assurance | PHPStan 2.3.7 level 2, ESLint 10, actionlint, Gitleaks (tree, and a pull request's commits), `tests/code_assurance_test.php`, CycloneDX SBOM | a new PHPStan error or a stale baseline entry, any ESLint or actionlint finding, any secret finding |
| Security regression tests | every database suite, including `tests/performance_test.php`; per-suite report | any failing suite |
| Upgrade from the previous schema | migrate the previous schema forward; suites after upgrade; per-suite report | any failure |
| Code coverage | the suites of Security regression tests, run again under pcov; line coverage report | no coverage data recorded (a suite failure is reported here, gated in Security regression tests) |

Downloaded tools are pinned to a version at least two weeks old and checked against their published SHA-256 before
use. New actions are pinned to a commit SHA. Dependabot (`.github/dependabot.yml`) proposes Composer, npm and GitHub
Actions updates weekly, and every one runs the whole pipeline.

### Reports and artifacts

- **Test report.** Each run step of the `Security regression tests` and `Upgrade from the previous schema` jobs goes through `scripts/ci/step_shell.sh`. It uses the same
  `bash -eo pipefail` as the default shell and keeps the exit status, and it records each suite's output. The last
  step, `scripts/ci/test_report.php`, writes a table to the job summary (suite, pass / FAIL / ERROR, checks passed and
  failed, seconds) and uploads `junit-<job>.xml`. A suite that crashes without printing its counts is an **ERROR**,
  never a pass.
- **Code coverage.** Its own job, `Code coverage`, so every other job keeps `coverage: none` and its run time; it runs
  in parallel with them. `scripts/ci/coverage.php run` reads the `php tests/<x>_test.php` lines of the
  `security-tests` job from `ci.yml` (so a new suite is measured as soon as it is wired in) and runs them in order
  against a fresh test database. Each runs with an extra ini directory in `PHP_INI_SCAN_DIR` that enables pcov and
  prepends `scripts/ci/coverage_prepend.php`, so every PHP process a suite starts (the endpoint subprocesses of
  `tests/runner.php`, background runners, scripts) is measured, not only the suite's own process. Each process writes
  its line data to a file; `coverage.php report` merges them (a line is covered if any process executed it) and
  writes a table to the job summary (overall, per directory, least covered files) and `coverage.json` (per file,
  per directory, the suites with exit codes and seconds, and the application files never loaded), uploaded as the
  `code-coverage` artifact.
  - **What the percentage means.** Executable lines covered, out of the executable lines in the application PHP files
    the suites loaded. Files no suite loaded have no known line count without loading them, so they are not in the
    percentage; their number is stated next to it and the list is in the JSON. `vendor/`, `tests/`, `scripts/ci/`,
    the agents and plugins are excluded.
  - **What it does not measure.** Processes a suite starts with an environment that drops `PHP_INI_SCAN_DIR`, shell
    scripts (the agent, the host wrappers), JavaScript.
  - **Failures.** No coverage data at all (pcov not loaded in child processes, the prepend file not running) fails
    the job, so a broken setup never reports a number. A suite that fails under coverage is named in the summary but
    does not fail this job; the same suite is gated in `Security regression tests`. A suite that fails only here (a
    timing threshold under instrumentation, for example) is worth a look.
  - **Locally**: `DB_NAME=opnsense_fw_test php scripts/ci/coverage.php run --out=/tmp/cov --suites=tests/x_test.php`
    (add `--extension=/path/to/pcov.so` when pcov is not installed). `tests/code_assurance_test.php` pins the job, the
    other jobs' `coverage: none`, and the report's merge and refusal rules.
- **SBOM.** `scripts/ci/sbom.php` writes CycloneDX 1.5 JSON from `composer.lock`, `assets/vendor/`,
  `lib/agit8or-connect/PIN.json` and `package-lock.json`, and uploads it as `sbom-cyclonedx`. Shipped components have
  scope `required`; npm development tools have scope `excluded`.

## Baselines (existing debt)

New findings fail CI; existing ones are recorded and should only go down.

| Tool | Baseline | Contents |
|---|---|---|
| PHPStan | `phpstan-baseline.neon`, **0** (176 in 3.94.0, 153 in 3.98.0) | Empty. The 153 were fixed in the code, not suppressed: same-named global helpers in different scripts (`check`, `checkin`, `fw`, `mkfw`, `row`, `campaign`, `session_as`, `log_message`) renamed per file, two `integration_emit` test stubs given the real `?string` signature, unused closure `use` variables removed, redundant `empty()`/`??`/`isset()` on always-set variables simplified, and "might not be defined" variables initialised or declared. One was a real bug: `fail2ban.php` tested `empty($fbin)`, a constant path, so a host without the wrapper never showed its "not found" warning (regression test in `tests/design_system_test.php`). The level was then raised from 1 to 2 after its 8 further findings were fixed. One verified false positive carries a narrow inline ignore with its reason: `$http_response_header` in `tests/clean_install_enrollment_test.php` is unset when a connection fails. |
| ShellCheck | `scripts/ci/shellcheck-baseline.json`, **172** | All in `agent.sh`: 87 SC2046 (unquoted command substitution), 85 SC2155 (declare and assign together). Tracked as roadmap item `agent.shell_quality`. |
| ESLint | none | The tree is clean. |
| Gitleaks | 3 line-shape allowlists, 1 fingerprint | See [secret scanning](#secret-scanning). |

Regenerate a baseline only to remove fixed entries:
`php phpstan.phar analyse -c phpstan.neon.dist --generate-baseline phpstan-baseline.neon` and
`php scripts/ci/shellcheck_gate.php --update`.

PHPStan excludes `plugin/` and `agent/pfsense/`. That code runs on the firewall inside the OPNsense (Phalcon MVC) or
pfSense framework, whose classes and include files are not available to the analyser. `php -l` still checks it.
`scripts/ci/phpstan_bootstrap.php` declares constants the application defines at runtime from `.env`.

## Database credentials in CI

**Before 3.94.0:**
- the root password of the CI MariaDB container was a fixed value in the workflow;
- it was passed as `mysql -p...` in four places;
- it was written to `.env` from a here-document.

CI logs showed "Using a password on the command line interface can be insecure".

**Now:**
- `scripts/ci/db_credentials.sh setup` writes `~/.my.cnf` (mode 0600) with the bootstrap value.
- It changes the root accounts to a random per-run password, sending `ALTER USER` on standard input. The new value is
  masked in the log and stored in a 0600 file for the step that writes `.env`.
- It then proves the bootstrap value no longer opens the database.
- Every `mysql` call is plain `mysql`.
- An `if: always()` step removes the option file, the stored password and `.env`.

The bootstrap value stays in the workflow only because a service container cannot read a step's output. It opens
nothing after the first step.

The same problem existed in the application: `api/system_update_stream.php` ran `mysqldump -p<password>` before an
in-app update, visible to every local user in `ps`. It now uses a private option file
(`sysbackup_defaults_file()`, as the system backup already did). It writes the dump owner-only and keeps mysqldump's
error output out of the SQL file.

## MariaDB warnings in CI (environment, not configuration)

| Warning | Cause | Action |
|---|---|---|
| `io_uring_queue_init() failed with EPERM ... falling back to libaio` | GitHub's hosted runners set `kernel.io_uring_disabled`; containers cannot use io_uring. | None. MariaDB falls back to libaio, the supported path. Changing it would need privileges the job should not have. |
| `You need to use --log-bin to make --expire-logs-days ... work` | The `mariadb:10.11` image's packaged `50-server.cnf` sets `expire_logs_days = 10` with binary logging off. | None. A service container cannot be given server arguments, and the setting is harmless. The same line is in the manager host's own `/etc/mysql/mariadb.conf.d/50-server.cnf`, which this release does not change. |

Neither comes from OPNManager's configuration.

## Secret scanning

Gitleaks 8.30.1 with the default rules, `--redact=100`, so values never appear in logs. CI scans:
- the checked-out tree on every run;
- the commits of each pull request.

### Review of the 2026-12-12 findings

17 findings in the tree (16 generic API key, 1 private key), all reviewed. Values were inspected locally and are
recorded here only by shape:

| Where | Count | Classification | Handling |
|---|---:|---|---|
| `database/schema.sql`, `schema_migrations` rows | 5 | SHA-256 checksums of migration files whose names contain words such as *key* or *token* | Allowlisted by line shape: `INSERT IGNORE INTO schema_migrations ... '<name>.sql', '<64 hex>'` |
| `lib/agit8or-connect/PIN.json` | 5 | SHA-256 hashes of vendored files (`Keys.php`, `Tokens.php`, ...) | Allowlisted by line shape: `"<path>.<ext>": "<64 hex>"` |
| `tests/ai_redaction_test.php:32` | 1 | Private-key rule on a decoded `<prv>` stub in a sample `config.xml`: 36 base64 characters (27 bytes), too short to hold any key | Fingerprint in `.gitleaksignore` (it fails again if the line moves) |
| `tests/` (5 files) | 6 | Synthetic tokens used to test redaction and integration secrets | `gitleaks:allow` on the line |

### Review of the 2026-12-14 findings (3.117.0)

76 `jwt` findings in `tests/fixtures/agit8or-connect-qc/` (`qc-exchange.json` 52, `qc-invitation.json` 21,
`qc-transcript.json` 3): the published agit8or-connect Quick Connect test vectors, copied byte-identical or trimmed
(hashes in the fixture README). Each is a signed JWS test message (invitation, accept, DPoP proof, exchange) made with
TEST-ONLY keys; a JWS carries a signature, not a secret. Allowlisted by line shape: one of the vector member names
(`accept_jws`, `dpop`, `exchange`, `exchange_jws`, `invitation_jws`, `jws`) holding exactly one compact JWS. The
vector files hold no private keys in other shapes, and a secret in any other shape in those files is still reported.

Git history adds 29 matches in documentation deleted in February 2026:
- an `X-Agent-Key` value used by the 2.x agent;
- a placeholder `user:password` in a curl example.

No current code accepts an `X-Agent-Key` header (agents authenticate with per-firewall signed requests since 3.85),
and the placeholder matches no account. The same agent-key value is still in an untracked, git-ignored file in the
manager's working copy (`DEPLOYMENT_GUIDE.md`, copied to the installation by `deploy.sh`, not served: HTTP 404).
That file can be deleted.

### Rules for the configuration

- **No allowlist names a path.** Gitleaks 8.30 treated `paths` as a file-wide exclusion even with
  `condition = "AND"`: a canary secret added to `schema.sql` went unreported.
- **Every allowlist is a line shape**, so a real secret in the same file is still caught. A canary in each of the three
  files is caught.
- **Test fixtures stay in tests.** `tests/code_assurance_test.php` checks that no value on a `gitleaks:allow` line
  appears in any tracked file outside `tests/`, so a fixture cannot become a production default.

## Performance

`tests/performance_test.php` profiles real requests through the test runner (`OPNMGR_TEST_PROFILE_FILE`). It measures
SQL statements on the request's connection, wall time and peak memory.

| Request | Before 3.94.0 | 3.94.0 | Ceiling |
|---|---|---|---|
| Dashboard, 20 / 200 / 500 / 2000 firewalls | 28 statements; HTML 123 KB at 50, 886 KB at 500 | 28 statements; HTML 126 KB at 500, 127 KB at 2000 (table capped at the 50 most in need of attention) | 40 |
| Firewall list, 200 firewalls, 25 per page | 65 statements (tags and agent check-in queried per row) | 17 statements (both loaded once per page) | 25 |
| Agent check-in, steady state | 28 statements | 28 statements | 40 |
| Map (`api/get_map_locations.php`) | 2 remote calls (api.ipify.org, ip-api.com) on every view, plus one 5-second lookup per unlocated firewall | Server location cached 24 h; IP lookups cached (found 30 days, failed 6 h); at most 3 remote lookups per request with a 3-second timeout; private, reserved and documentation addresses never looked up | - |

Also changed:
- **Background tabs.** Page auto-refresh and polling use `opnmgrEvery()` (`assets/js/refresh.js`): no reloads or
  polls while the tab is hidden, and one catch-up tick when it is shown again. This applies to the dashboard,
  firewall list, logs, admin queue, health monitor and tunnel modal.
- **Map scope.** The map endpoint applies customer scope. It used to return every firewall's hostname and WAN address
  to any signed-in user.

The dashboard's database work does not grow with the fleet, and a failing or slow geolocation affects at most one
request's three lookups. Nothing changed in policy rendering, command approval or configuration safeguards.

## Remaining exceptions

- **Telemetry retention is not running on the maintainer's installation.** `cron/prune_telemetry.php` is in
  `deploy/opnmanager.cron` but not in the installation's crontabs. On 2026-12-12 it reported about 1.4 million rows
  past the 90-day retention, and it has never run there. Fix: add
  `45 3 * * * php /var/www/opnsense/cron/prune_telemetry.php --apply >> /var/log/opnmgr/prune_telemetry.log 2>&1`
  to the www-data crontab. This is an installation change, outside this release.
- **Temporary SSH rule commands bypass the shared queue** (`security.ssh_rule_queue`). Switching them as-is would mark
  them raw, and production refuses raw commands; they need an approved action type first.
- **agent.sh ShellCheck debt** (`agent.shell_quality`). Fixing it changes the shipped agent; it belongs to an agent
  release.
- **`bacon/bacon-qr-code` stays on 2.0.8**, the latest 2.x. Version 3 changes the QR API used by two-factor
  enrolment; Dependabot will propose it for a reviewed upgrade.
- **Not covered yet:**
  - JavaScript inside PHP pages is not linted.
  - PHPStan runs at level 2. Level 3 reports 30 findings, mostly `@return array{...}` shapes that omit keys the code
    sets (two in `inc/public_api.php`); raise it when those docblocks are corrected.
  - Code coverage is reported, not enforced: there is no minimum percentage, and files no suite loads are counted
    but not measured.
- **`node_modules/` stays on the installation.** `deploy.sh` no longer ships it (33 MB of development tools, never
  served: HTTP 404), but an existing copy is left in place and can be removed by hand.
