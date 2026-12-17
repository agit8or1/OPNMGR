# Testing

How OPNManager is tested, how to run the tests locally, and what CI runs. The standard every change follows is
[ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md); this page is the practical guide.

## Running the suites locally

The suites are plain PHP scripts; each prints `N passed, M failed` and exits non-zero on a failure.

```sh
composer install
tests/lib/make_test_db.sh                       # creates the opnsense_fw_test database from database/schema.sql
DB_NAME=opnsense_fw_test php tests/security_test.php
```

Suites refuse any database not named `opnsense_fw_test*`, so a misconfigured `.env` cannot point one at a live
database. Suites without a database (for example `tests/code_assurance_test.php`, `tests/quality_program_test.php`)
run with `php tests/<suite>_test.php`.

Every suite CI runs is listed in [.github/workflows/ci.yml](../.github/workflows/ci.yml) with a comment saying what it
protects. A suite CI does not run cannot support a roadmap grade.

## Checks you can run before pushing

```sh
php scripts/dev_status.php --check                  # roadmap and generated files
php scripts/check_versions.php                      # version references agree
php scripts/ci/quality_metrics.php                  # file size, function length and complexity, duplication, bundle
npx eslint .
php -d memory_limit=2G phpstan.phar analyse -c phpstan.neon.dist
```

The pre-push hook (`git config core.hooksPath scripts/git-hooks`) runs the roadmap checks. Semgrep, OSV-Scanner,
Gitleaks, ShellCheck and actionlint are pinned in `ci.yml`; the same versions can be run locally (see
[CODE_ASSURANCE.md](CODE_ASSURANCE.md)).

## What kinds of tests exist

| Kind | Examples |
|---|---|
| Security regression | Role gates on every writing endpoint, customer scope, CSRF, injection guards, agent authentication and signing, secure defaults, secrets off command lines |
| Integration | Real database and scripts with a simulated firewall: VPN plans against OPNsense configuration fixtures, the command queue, backups, alerting, the agent check-in |
| Install and upgrade | A clean manager to a first enrolled firewall; an upgrade from the previous schema; migrations are idempotent |
| Performance | Statement-count ceilings for the dashboard, firewall list and agent check-in at two fleet sizes; seeded 1,000-firewall fleet guards |
| Agent | The OPNsense agent and pfSense agent scripts in a sandbox, update rollback, manifest verification |
| Unit | Parsers, classifiers, the customer probe (Python) |

Simulated tests are never counted as validation on a real firewall; see
[DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md).

## Coverage

The `coverage` job measures line coverage of application PHP under pcov while running the suites, and uploads
`coverage.json` and a list of files no suite loads ([COVERAGE_GAPS.md](COVERAGE_GAPS.md)). Coverage is reported in
the audit report on every run; it is not yet enforced as a threshold. Targets and the current baseline are in
[ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md#release-quality-targets).

## Reading a CI run

Each run ends with the **Audit report** job: one table of every check with its state (PASS, FAIL, WARNING, NOT RUN,
NOT APPLICABLE, UNAVAILABLE), the tools and versions, test counts, coverage and what did not run, plus
`audit-report.json` as an artifact. A skipped or cancelled check is never shown as PASS.

## Test data

Synthetic only: documentation IP ranges, `example.com` names, fictitious organisations. No real customer data,
address, IP, hostname or credential, and no connection to a real firewall or production database.
