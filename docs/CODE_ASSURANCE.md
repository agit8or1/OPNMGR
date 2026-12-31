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
| Code assurance | PHPStan 2.3.7 level 3, ESLint 10, actionlint, Gitleaks (tree, and a pull request's commits), `tests/code_assurance_test.php`, CycloneDX SBOM generated and validated against the CycloneDX 1.5 schema | a new PHPStan error or a stale baseline entry, any ESLint or actionlint finding, any secret finding, an invalid SBOM, an unpinned action or a vendored file that no longer matches its recorded hash |
| OSV-Scanner and Semgrep (3.128.0) | OSV-Scanner 2.7.1 on `composer.lock` and `package-lock.json`; Semgrep 1.187.0 with the semgrep-rules `php/lang` rules on every first-party PHP file, against `scripts/ci/semgrep-baseline.json` (`scripts/ci/semgrep_gate.php`) | any OSV advisory, a Semgrep finding above the reviewed baseline, a Semgrep error, a scanner that cannot run |
| OSV-Scanner and Semgrep: dependency change review (3.129.0, pull requests) | `scripts/ci/dependency_diff.php`: packages added, changed or removed in both lockfiles, listed in the job summary | a new or changed package whose licence is not on the allowlist, or has none; an unreadable lockfile |
| Code assurance: code quality metrics (3.129.0) | `scripts/ci/quality_metrics.php` against `scripts/ci/quality-baseline.json`; `tests/quality_program_test.php` | a new oversized file or long or complex function, a recorded one that grows, duplication up by more than 0.25 points, the browser bundle up by more than 10% |
| Dependency review (GitHub) (3.129.2, pull requests) | `actions/dependency-review-action` v5.0.1 (pinned): dependencies a pull request adds or changes, against GitHub's advisories, runtime and development | a known vulnerability of any severity |
| CodeQL (3.129.0, `codeql.yml`) | CodeQL `security-extended` on JavaScript, Python and the workflows; results in code scanning | reported to code scanning alerts |
| Audit report (3.129.0) | `scripts/ci/audit_report.php` after every other job: states, tool versions, JUnit totals, coverage, SBOM; `audit-report.json` | nothing: it reports, the jobs decide |
| Security regression tests | every database suite, including `tests/performance_test.php`; per-suite report | any failing suite |
| Upgrade from the previous schema | migrate the previous schema forward; suites after upgrade; per-suite report | any failure |
| Code coverage | `tests/coverage_runner_test.php`; the suites of Security regression tests, run again under pcov; line coverage report and untested-file list | any failing suite, or broken collection (pcov not loaded, no data, a suite or its PHP children with no data, a destructive suite on the shared test database) |

Downloaded tools are pinned to a version at least two weeks old and checked against their published SHA-256 before
use. **Every GitHub Action is pinned to a full commit SHA**, with the release it was resolved from in a comment
(`actions/checkout` v7.0.1, `shivammathur/setup-php` 2.40.0, `actions/setup-node` v7.2.0, `actions/upload-artifact`
v7.0.2; each SHA was checked against its tag with `gh api repos/<owner>/<repo>/commits/<tag>` on 2026-12-15). Until then
`checkout` and `setup-php` ran from moving tags (`@v7`, `@v2`). Every workflow has read-only top-level permissions
(`contents: read`); only the two jobs that write say so themselves: the release job uploads release assets and the
development-status publish job pushes one branch. CI checkouts do not keep the token (`persist-credentials: false`).
`tests/code_assurance_test.php` fails on an unpinned action, a missing or writable top-level `permissions:` block, a
checkout that keeps the token, or `pull_request_target`.

CI also runs every Monday on `main` (`schedule` in `ci.yml`), so a new advisory against unchanged lockfiles fails a
run even in a week with no commits.

Dependabot (`.github/dependabot.yml`) proposes Composer, npm and GitHub Actions updates weekly, each after a 14-day
cooldown (security updates are not delayed), and every one runs the whole pipeline.

### Reports and artifacts

- **Test report.** Each run step of the `Security regression tests` and `Upgrade from the previous schema` jobs goes through `scripts/ci/step_shell.sh`. It uses the same
  `bash -eo pipefail` as the default shell and keeps the exit status, and it records each suite's output. The last
  step, `scripts/ci/test_report.php`, writes a table to the job summary (suite, pass / FAIL / ERROR, checks passed and
  failed, seconds) and uploads `junit-<job>.xml`. A suite that crashes without printing its counts is an **ERROR**,
  never a pass.
- **Code coverage.** Coverage has its own job, `Code coverage`. Every other job keeps `coverage: none` and its run
  time, and the coverage job runs in parallel with them.
  - **Which suites run.** `scripts/ci/coverage.php run` reads the `php tests/<x>_test.php` lines of the
    `security-tests` job in `ci.yml`, so a suite is measured as soon as it is wired in. The suites run in order
    against a fresh test database.
  - **Per-suite setup.** Each suite gets:
    - the `env:` block of its own CI step. `tests/clean_install_enrollment_test.php` drops and recreates its
      database, so its step names `opnsense_fw_test_clean`. The runner drops that database after the suite and
      records that the shared test database survived. A step value is used unless the runner's own environment
      already sets that variable. `DB_NAME` is the exception: the step value always wins.
    - its own data directory and its own `TMPDIR`.
    - its own process group, through `setsid`.
    - an extra ini directory in `PHP_INI_SCAN_DIR` that enables pcov and prepends `scripts/ci/coverage_prepend.php`.
  - **What reaches the child processes.** Every PHP process a suite starts inherits the ini directory and the data
    directory, so these are measured as well as the suite's own process:
    - the endpoint subprocesses of `tests/runner.php`;
    - the requests to `php -S` servers (one record per request);
    - scripts, and the copied manager in the clean-install suite, whose files `OPNMGR_COVERAGE_ALIAS_ROOTS` maps
      back to this tree's paths.

    Two suites that start PHP with a minimal environment now pass those two variables on:
    `clean_install_enrollment_test.php` and `customer_probe_e2e_test.php`.
  - **Records.** Each process writes one record: its pid, its script and its lines. It writes the record even when it
    loaded no application file, which is how the runner can tell that the children were measured.
    `coverage.php report` merges the records; a line counts as covered if any process executed it. The report goes to
    the job summary (overall figures, per area, per directory, least covered files, files no suite loads). The
    artifact `code-coverage` holds `coverage.json` (per file, area, directory and suite, with processes, child
    processes, isolation and exit codes, plus the unloaded list), `suites.json` and `coverage-gaps.md`.
  - **Cleanup.** After every suite, whether it passed or failed, the runner:
    - terminates whatever is left in the suite's process group (a `php -S` server, a background job);
    - removes the suite's `TMPDIR`;
    - drops the suite's isolated database.

    The same cleanup runs on exit, on SIGINT and on SIGTERM.
  - **Failures.**
    - Exit 1: a suite failed. The job fails, and the failure is never hidden.
    - Exit 2: the collection is broken, and this wins over exit 1 because the numbers are then not a measurement.
      It means one of these:
      - pcov is not loaded in child processes;
      - there are no records, or the records hold no application file;
      - a suite left no record of its own;
      - a suite that starts PHP children (`call_endpoint`, `PHP_BINARY`, `php scripts/...`) has no record from any
        child;
      - a suite that drops or recreates its database would run on the shared one;
      - the shared test database did not survive an isolated suite.

    `tests/coverage_runner_test.php` proves these rules with fixture suites. It runs in the coverage job.
  - **What the percentage means.** Executable lines covered, out of the executable lines in the application PHP files
    the suites loaded. A file no suite loaded has no known line count until something loads it, so it is not in the
    percentage. Those files are counted next to the percentage and listed per area in
    [COVERAGE_GAPS.md](COVERAGE_GAPS.md), largest first, with a 40-file priority list. `vendor/`, `tests/`,
    `scripts/ci/`, the agents and plugins are excluded.
  - **What it does not measure.**
    - `php -r CODE` and `php -S` router scripts: PHP applies no `auto_prepend_file` to either. The children check
      ignores them; tests that need coverage start a script file.
    - Processes started with an environment that drops `PHP_INI_SCAN_DIR` or `OPNMGR_COVERAGE_DIR`. The children
      check catches a suite that only has such children.
    - Shell scripts (the agent, the host wrappers) and JavaScript.
  - **Measured.** These are local figures from 2026-12-15, all 142 suites, pcov 1.0.11. Before the fix (the audit):
    76.2%, 178 of 540 files never loaded, and the clean-install suite failing under coverage. After the fix: 76.6%
    (37,154 of 48,475 lines) in 371 loaded files, 174 of 544 tracked files never loaded, 1,344 PHP processes, all
    collection checks passing. After the 3.124.0 coverage suites (same runner, 164 suites, 2,664 PHP processes; CI measured 78.9%,
    0 suites failing under coverage): **79.2%** (47,572 of 60,083 lines) in 523 loaded files, **36 of 557** tracked
    files never loaded. The 85% target is not met: the remaining uncovered lines are mostly in large root pages
    (71.3%), api/ (59.8%) and scripts/ (55.6%). Per area and the full list: [COVERAGE_GAPS.md](COVERAGE_GAPS.md).
  - **Session warnings found during coverage runs.** `tests/twofactor_test.php` loads the web bootstrap in its own
    CLI process after printing. `inc/bootstrap.php` then raised 10 warnings: eight `ini_set()` "Session ini settings
    cannot be changed after headers have already been sent", plus `session_start()` and `session_regenerate_id()`.
    The same 10 warnings appear without pcov, so the instrumentation did not cause them. It was an application bug:
    the bootstrap started a session in a command-line process. `scripts/set_tunnel_origin.php` therefore wrote a
    stray session file into the session save path on every run. A CLI process that is not emulating a request (no
    `REQUEST_METHOD`) now gets an empty in-memory `$_SESSION`; `tests/runner.php` sets `REQUEST_METHOD` and keeps
    real sessions. After the fix, neither run produced any PHP warning. The prepend is not involved: it prints
    nothing and touches no session, header or output buffer. No warning is suppressed (no `@`, no `error_reporting`
    change).
  - **Locally**: `DB_NAME=opnsense_fw_test php scripts/ci/coverage.php run --out=/tmp/cov --suites=tests/x_test.php`
    (use a fresh `--out`). Add `--extension=/path/to/pcov.so` when pcov is not installed. Set
    `OPNMGR_TEST_MYSQL='sudo mysql'` on a host without a root socket client. The runner test is
    `DB_NAME=opnsense_fw_test OPNMGR_PCOV_EXTENSION=/path/pcov.so php tests/coverage_runner_test.php`.
    `tests/code_assurance_test.php` pins the job, the other jobs' `coverage: none` and the report's merge rules.
- **SBOM.** `scripts/ci/sbom.php` writes CycloneDX 1.5 JSON from `composer.lock`, `assets/vendor/SOURCES.json`,
  `lib/agit8or-connect/PIN.json` and `package-lock.json`, and uploads it as `sbom-cyclonedx`. Shipped components have
  scope `required`; npm development tools have scope `excluded`. Each component carries its licence (the
  agit8or-connect licence is read from its vendored `LICENSE`) and an upstream hash where one exists (Composer dist
  SHA-1, npm tarball SHA-512, the vendored libraries' upstream package hash).
  `scripts/ci/sbom_validate.mjs` then validates it against the official CycloneDX 1.5 JSON schema (`bom-1.5`, `spdx`,
  `jsf-0.82`, copied unmodified into `scripts/ci/cyclonedx/` from CycloneDX/specification tag 1.7.2 with their SHA-256
  pinned in the validator; `bom-1.5` is byte-identical at tag 1.5.1, and all three match the copies in
  `@cyclonedx/cyclonedx-library` 10.5.1). Before validating, it proves it rejects four known-bad documents, so a
  validator that accepts everything fails the job. The SBOM is not committed: a copy committed in 3.103.0 described
  3.102.1 and was removed.
- **Vendored code.** `assets/vendor/SOURCES.json` lists every vendored front-end file with its SHA-256 and its path in
  the upstream package (npm registry tarball, or Inter's GitHub release archive); all 29 files were compared byte for
  byte on 2026-12-15 and matched. `lib/agit8or-connect/PIN.json` pins the upstream commit and every file's SHA-256 (71
  files, all matching the upstream tarball at commit `88c874e` on 2026-12-15). `tests/code_assurance_test.php` fails
  when a vendored front-end file changes or is not listed, and when `lib/agit8or-connect` holds a file PIN.json does not
  pin; `tests/agit8or_connect_test.php` checks the PIN.json hashes.
- **Licences (reviewed 2026-12-15; OPNManager is MIT).** Shipped: `erusev/parsedown` MIT, `bacon/bacon-qr-code` and
  `dasprid/enum` BSD-2-Clause, agit8or-connect MIT, Bootstrap, Chart.js, Gridstack and Leaflet.markercluster MIT,
  Leaflet BSD-2-Clause, Inter OFL-1.1, Font Awesome Free MIT (code) + OFL-1.1 (fonts) + CC BY 4.0 (icons; the credit
  is kept in the vendored CSS and `LICENSE.txt`). All are compatible with MIT distribution as long as their licence
  files stay next to them, which they do. Development only, never deployed (111 npm packages): MIT 75, Apache-2.0 17,
  ISC 8, BSD-2-Clause 5, BSD-3-Clause 3, BlueOak-1.0.0 2, MPL-2.0 1 (`axe-core`, used unmodified by the accessibility
  checks). No GPL, AGPL, SSPL, BUSL or non-commercial licence anywhere. The CycloneDX schemas in
  `scripts/ci/cyclonedx/` are Apache-2.0 and carry their `LICENSE`.

## Semgrep (3.128.0)

Semgrep runs the `php/lang` rules of semgrep-rules (commit `a5ad1714`, 2026-11-10, fetched by SHA-256 at CI time and not
redistributed: the rules are under the Semgrep Rules License). It runs with one job and no per-file timeout: with the
defaults, taint rules that ran out of time dropped their findings without an error, and the count moved between 507
and 554 from run to run. With these settings it reports 640 on every run (about three minutes). Semgrep and its
dependencies install from `scripts/ci/semgrep-requirements.txt` with `--require-hashes`; every version there was
released at least two weeks before it was pinned.

3.129.3 (2026-12-17): Semgrep 1.188.0. Its published metadata pins `mcp==1.29.0` and `wcmatch~=8.3`, versions with
GitHub advisories (Dependabot alerts on this file); the install uses `--no-deps`, so `mcp` 1.30.0 and `wcmatch` 11.2 are
pinned over them, with OpenTelemetry 1.45.3. A full local run with these pins gave the same findings, file and rule for
file and rule, as 1.187.0 on the same tree. These packages run only in CI and are not part of the application.

All 640 findings were reviewed on 2026-12-16 (each traced to its source, by file and line). Four issues were real and
were fixed with regression tests:

| Finding | Severity | Fix and test |
|---|---|---|
| `tunnel_daemon.php`: the firewall-reported `wan_ip` went unquoted into the `ssh` command the tunnel daemon runs through a shell, so an enrolled firewall (or its agent credentials) could run commands as www-data on the manager. `agent_checkin.php` stored `wan_ip`, `lan_ip` and `ipv6_address` after `trim()` alone. | High | Check-in keeps only valid IP addresses; the daemon refuses a non-address and quotes every argument (`tests/agent_checkin_paths_test.php`) |
| `alert_history.php`: the `level` and `firewall` query parameters were echoed raw into the pagination links (administrators only; the strict CSP blocks script, not markup). | Medium | Allowlist and integer, links built with `http_build_query` and escaped (`tests/pages_admin_test.php`) |
| `firewall_edit.php`: the raw `id` parameter was printed into the Cancel link; MySQL matched `1"><b>` as firewall 1, so the page rendered. | Medium | Integer from the start (`tests/firewall_location_test.php`) |
| `acme.php`, `settings.php`: the saved ACME domain was put into certificate paths unchecked (`../`), so an administrator could probe for a `fullchain.pem` elsewhere and read its expiry. | Low | A host name is required to save it and to build a path (`tests/pages_security_test.php`) |

Two hardening changes came out of the same review: archive member names are passed to `tar` after `--`
(`inc/agent_package.php`), and the session id in `scripts/manage_ssh_access.php` is cast to an integer before it reaches
a command line.

The baseline holds the findings Semgrep reports after the fixes (640 locally, 641 in CI) (it does not recognise the new validation either, so
the fixed lines still appear). Outcome by rule:

| Rule | Findings | Why they are not vulnerabilities |
|---|---|---|
| `echoed-request` | 369 | Escaped with `$h`/`ih()`/`htmlspecialchars`; integers or arithmetic; fixed allowlists or `match()`; JSON responses sent as `application/json`; non-HTML responses; server-generated values |
| `exec-use`, `tainted-exec` | 124, 8 | Audit rules that fire on every call: fixed commands, every interpolated value through `escapeshellarg` or cast to an integer, CLI-only scripts, argument-array `proc_open` with no shell |
| `tainted-filename`, `unlink-use` | 42, 34 | Paths built from integers, server-generated or random names, `tempnam`, or a fixed directory with `basename`/`realpath` containment |
| `tainted-sql-string`, `tainted-callable` | 24, 21 | Fixed SQL fragments with bound parameters, a clamped `LIMIT`, allowlisted `ORDER BY`; `db()` is a fixed function |
| `exec-use` in `scripts/ci/audit_report.php`, `scripts/ci/dependency_diff.php` (3.129.0) | 1, 1 | CI-only scripts: `git -C` with an `escapeshellarg` path, and `git show` with an `escapeshellarg` revision that is first checked against a revision-name pattern |
| `exec-use` in `inc/php_security/facts.php` (3.141.0) | 1 | The PHP security checker's runner: `proc_open` with an argument array (no shell), stdin `/dev/null`, a fixed `PATH` and `LC_ALL=C`; every caller passes a literal command (`dpkg-query`, `apt-cache policy`) with package names that matched `^php[0-9a-z.+-]+$` in dpkg's own output. Reviewed 2026-12-22 |
| `unlink-use` in `inc/manager_offhost.php` (3.150.0) | 1 | `offhost_remove_copy()`: the name must match the copy or partial-copy pattern, and `lstat` must still show the same regular, single-link file (device, inode) that was observed. Reviewed 2026-12-30 |
| `weak-crypto` in `inc/rule_usage.php` (3.150.0) | 1 | MD5 of a rule's uuid, compared with the label pf reports for the rule; an identifier, not a security control. Reviewed 2026-12-30 |
| `exec-use` in `scripts/manager_restore_rehearsal.php`, `scripts/security/trust_lib.php` (3.150.0) | 1, 1 | `proc_open` with argument arrays (no shell): a fixed list of rehearsal tasks with the archive member after `--`, and an allowlist of read-only `git` subcommands. Reviewed 2026-12-30 |
| `tainted-filename` in `scripts/security/trust_build.php` (3.150.0) | 1 | CLI-only `--out` path: refused inside `security/`, `docs/` and `.git/`, for URLs, links and existing files, and created exclusively (`xb`). Reviewed 2026-12-30 |
| `weak-crypto` | 15 | MD5 and SHA-1 used for identifiers and file comparison, never for passwords, signatures or integrity against an attacker |
| `curl-ssl-verifypeer-off` | 2 | `scripts/create_opnmgr_alias.php` (CLI, unused: no firewall has API keys). Firewalls are reached without depending on their certificate by design (3.81.x, see the in-app changelog); the SSH tunnel carries authenticity |
| `unserialize-use` | 1 | `ai_reports.php` with `allowed_classes => false` |

Known and tracked separately: `tunnel_proxy.php` serves the firewall's own web interface from the manager's origin, so
a compromised firewall could run script in an operator's session while a tunnel is open. The fix, a separate tunnel
origin (`security.tunnel_origin`, 3.115.0), is built and turned off until the maintainer gives it a DNS name.

The CI runner finds one more than a local run: `firewalls.php:1009` (`tainted-callable`, the paging count built from the
same reviewed query as line 138; Semgrep's taint analysis has limits that depend on the machine). The baseline follows
CI, which is the reference: 641 findings then, 648 since 3.150.0 (five reviewed on 2026-12-30, listed above). The gate prints the lines of any new finding.

A new finding fails CI. Fix it, or review it, record the outcome here and raise the baseline with
`php scripts/ci/semgrep_gate.php --rules=<dir> --update`.

## Baselines (existing debt)

New findings fail CI; existing ones are recorded and should only go down.

| Tool | Baseline | Contents |
|---|---|---|
| PHPStan | `phpstan-baseline.neon`, **0** (176 in 3.94.0, 153 in 3.98.0) | Empty. The 153 were fixed in the code, not suppressed: same-named global helpers in different scripts (`check`, `checkin`, `fw`, `mkfw`, `row`, `campaign`, `session_as`, `log_message`) renamed per file, two `integration_emit` test stubs given the real `?string` signature, unused closure `use` variables removed, redundant `empty()`/`??`/`isset()` on always-set variables simplified, and "might not be defined" variables initialised or declared. One was a real bug: `fail2ban.php` tested `empty($fbin)`, a constant path, so a host without the wrapper never showed its "not found" warning (regression test in `tests/design_system_test.php`). The level was then raised from 1 to 2 after its 8 further findings were fixed. One verified false positive carries a narrow inline ignore with its reason: `$http_response_header` in `tests/clean_install_enrollment_test.php` is unset when a connection fails. |
| ShellCheck | `scripts/ci/shellcheck-baseline.json`, **0** (172 until 3.110.0) | Empty: the 172 `agent.sh` findings (SC2046, SC2155) were fixed in agent 1.9.2 (3.110.0, roadmap `agent.shell_quality`), so any finding fails CI. Measured 2026-12-15 with ShellCheck 0.10.0: 19 scripts, 0 findings. |
| ESLint | none | The tree is clean. |
| Gitleaks | 3 line shapes, 4 exact PHP expressions, 2 fingerprints | See [secret scanning](#secret-scanning). Tracked tree clean on 2026-12-15 (Gitleaks 8.30.1). |
| Dependency advisories | none | 2026-12-15: `composer audit` no advisories (3 packages), `npm audit` 0 vulnerabilities (111 packages), `npm audit signatures` all registry signatures verified. |

**Reviewed raise (3.136.0, 2026-12-20): `inc/version.php getChangelogEntries`, 2,795 → 2,936 lines.** The function is
the in-app release history (one array entry per release, the text the About page shows); it grows with every release by
design, not as code complexity, and 3.129.0–3.136.0 added eight entries. It has no branches (complexity unchanged). The
raise covers exactly the current length; later releases are again held to the 25-line / 5% growth allowance until the
history is moved out of PHP (a follow-up, not done here). Every other size baseline was lowered or left unchanged in the
same change; `inc/policy/deploy.php` stayed within its allowance by moving the 3.136.0 helpers to
`inc/policy/deploy_view_push.php`.

**Follow-up done (3.137.0, 2026-12-20): the release history moved out of PHP.** The entries are in `inc/changelog.json`
(identical data, checked entry for entry when moved); `getChangelogEntries()` reads it, and `scripts/check_versions.php`
checks its newest entry. `inc/version.php` is 170 lines, so its oversized-file and long-function baseline entries were
removed, not raised. `scripts/demo_fixture.php` stayed within its allowance by moving the security section to
`scripts/demo_fixture_security.php`. No other baseline changed.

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

### Review of the 2026-12-27 finding (3.149.0)

One `generic-api-key` match in the history of pull request #180: commit `31e0d28`, `tests/m0nitor_connector_test.php:215`,
a synthetic m0nitor inbound HMAC secret for the Python interoperability vector, used only against the test database
and never configured anywhere. A later commit on the same branch replaced it with `str_repeat('a', 32)`, so the tree
is clean; the history match is pinned in `.gitleaksignore` by its commit-specific fingerprint.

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

### Review of the 2026-12-27 Composer findings

The private-key detector matched PHP expressions that construct or extract PEM delimiters. Each
expression contains only formatting instructions and variable references. There are no key bytes.
The four anchored expressions reproduce all source lines in each match, including whitespace.
Changing a variable to a payload or adding any text on those lines invalidates the match.
The scanner still checks every dependency and every commit in the PR.

| Locked source | Reviewed lines |
|---|---|
| phpseclib 3.0.60, Crypt/Common/Formats/Keys/OpenSSH.php | 222–224 |
| phpseclib 3.0.60, Crypt/Common/Formats/Keys/PKCS8.php | 662–664 |
| onelogin/php-saml 4.6.0, src/Saml2/Utils.php | 264–266 and 267–271 |

CI tests the pinned scanner with synthetic payloads inserted into these statements, then runs
the original tree and history scans. Owner agit8or1. Review on dependency changes or by 2027-01-16.

### Rules for the configuration

- **No allowlist names a path.** Gitleaks 8.30 treated `paths` as a file-wide exclusion even with
  `condition = "AND"`: a canary secret added to `schema.sql` went unreported.
- **Every allowlist is anchored to complete source lines**, so a real secret in the same file is still caught. A canary in each of the three
  files is caught.
- **Test fixtures stay in tests.** `tests/code_assurance_test.php` checks that no value on a `gitleaks:allow` line
  appears in any tracked file outside `tests/`, so a fixture cannot become a production default.

## Performance

`tests/performance_test.php` profiles real requests through the test runner (`OPNMGR_TEST_PROFILE_FILE`). It measures
SQL statements on the request's connection, wall time and peak memory. The fleet-scale review of 2026-12-15 (a seeded
fleet of 1,000 firewalls, a reusable benchmark, `tests/perf_fleet_test.php`, migration 0080) is in
[PERFORMANCE.md](PERFORMANCE.md).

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

Owner of every exception below: the maintainer (GitHub `agit8or1`). Next review: 2027-01-16, or sooner when a
listed item changes. Each is retained deliberately; the reason and evidence are in its entry
([ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md), section 9).

Resolved since 3.94.0 (kept for the record): telemetry retention is scheduled in the maintainer's www-data crontab
(checked 2026-12-15); the temporary SSH rule commands were removed in 3.110.1 (`security.ssh_rule_queue`) and every
command now goes through `queue_firewall_command()` (3.110.2, `security.direct_queue_writes`); the agent.sh ShellCheck
debt was fixed in agent 1.9.2 (3.110.0), which is released held and has not run on a device; `bacon/bacon-qr-code` is
on 3.1.1 (`composer.lock`).

- **Dependency advisory accepted with an expiry: GHSA-c6f7-963g-57x7 (PKSA-8t27-w1tz-x58n), high, 2026-12-27.**
  Scope: `robrichards/xmlseclibs` 4.0.2, required by `onelogin/php-saml` 4.6.0 for SAML sign-in
  (`security.sso_saml_ldap`). The advisory: an oversized `RSAKeyValue` in a signature's `KeyInfo` costs unbounded CPU
  (unauthenticated). The fix, 5.0.3, needs PHP 8.3 and is outside php-saml 4.x's `^4.0` requirement, while
  OPNManager supports PHP 8.1 (Ubuntu 22.04). Compensating controls: `sso_saml_keyinfo_error()` (inc/sso_saml.php)
  refuses every response whose `KeyInfo` holds anything but `KeyName` and `X509Data` with a configured certificate,
  before php-saml or xmlseclibs parse it, so no key from a message is ever parsed (`tests/sso_saml_test.php`: a 1 Mbit
  `RSAKeyValue` is refused); responses are capped at 256 KiB; SAML is off by default; the only other xmlseclibs paths
  (encrypted assertions, logout messages) are not used. Recorded in `composer.json` (`config.audit.ignore`),
  `osv-scanner.toml` (`effectiveUntil` 2027-01-26) and the dependency review (`allow-ghsas`). Owner agit8or1; expires
  2027-01-26 (the SAML suite fails after that date). Fix plan: xmlseclibs 5.x once php-saml supports it, or when PHP
  8.3 becomes the minimum; remove all three entries then. Rechecked 2026-12-31: OSV-Scanner reports the
  `osv-scanner.toml` entry as an unused ignore, because the advisory is published by the project and on Packagist
  (`>=4.0.0,<5.0.3`, so 4.0.2 is affected) but not yet in the OSV or GitHub advisory databases. The entry stays: the
  package is still affected, and the scan would fail as soon as the advisory is imported.
- **Outdated, deliberately not upgraded (2026-12-15).** Composer: all direct dependencies are current
  (`composer outdated --direct`). npm (development tools only, exact versions): `eslint` 10.16.0 -> 10.17.0 (minor,
  released 2026-12-11) and `puppeteer` 26.1.0 -> 26.2.0 (minor, released 2026-12-15). Neither fixes a known
  vulnerability and both are younger than the two-week rule; Dependabot proposes them after its cooldown.
- **Not covered yet:**
  - JavaScript inside PHP pages is not linted.
  - PHPStan runs at level 3 (since 3.126.1; the 32 level 3 findings were stale `@return array{...}` shapes, test
    helpers and one summary whose empty-input return left out two keys). Level 4 reports 356 findings (local run).
  - Code coverage has a minimum since 3.135.0: the CI coverage job fails below 85% line coverage
    (`scripts/ci/coverage.php --min=85`; 86.5% measured on main when it was set). Lower it only after a review
    recorded here, like any baseline. Files no suite loads are counted but not measured; they are listed in
    [COVERAGE_GAPS.md](COVERAGE_GAPS.md).
- **GitHub Actions are third-party code.** Pinning to a SHA stops a moved tag, not a malicious release that
  Dependabot later proposes; review the release notes and the diff of each action update.
- **`node_modules/` stays on the installation.** `deploy.sh` no longer ships it (33 MB of development tools, never
  served: HTTP 404), but an existing copy is left in place and can be removed by hand.

## CodeQL (3.129.0)

The first CodeQL run on `main` (2026-12-17; JavaScript, Python and the workflows, `security-extended`) raised two alerts:

| Alert | Outcome |
|---|---|
| `js/xss-through-dom` in `assets/js/dashboard/widgets.js` (`append()`) | False positive, dismissed with this justification. The flow starts at the dashboard's server-rendered JSON boot data (`core.js`, `JSON.parse`) and ends in `append()`, which appends a value that is already a DOM `Node` as it is and turns anything else into a text node (`document.createTextNode`), which is never parsed as HTML. `JSON.parse` cannot produce a `Node`. Owner agit8or1; review 2027-01-16. |
| `js/regex/missing-regexp-anchor` in `scripts/dashboard_check.js` | Fixed in 3.129.1: the live-tile check matched `tile.openstreetmap.org` anywhere in a URL; it is now anchored to `https://tile.openstreetmap.org/`. A local Puppeteer test tool, not shipped or run by the manager. |

