# Working on OPNManager

Instructions for anyone changing this repository: people, Claude Code, Codex and other coding agents.
`CLAUDE.md` imports this file, so there is one copy of the rules.

## Permanent rule: the roadmap is reconciled with every change

This is a standing requirement for every development session and every change: features, bug fixes,
security fixes, refactors that touch product code, and releases. It is not a one-time documentation task.
**No task is complete until the roadmap and the development statistics are reconciled and the CI checks
below pass.**

`docs/roadmap.json` is the authoritative feature inventory. Everything else (`ROADMAP.md`,
`docs/dev-status.json`, `docs/dev-status.svg`, `docs/dev-status-dark.svg`, the three badges
`docs/dev-status-badge.svg`, `docs/dev-status-testing-badge.svg`, `docs/dev-status-readiness-badge.svg`,
and the block between the `dev-status` markers in `README.md`) is generated from it by
`scripts/dev_status.php`. The methodology is [docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md).

Before every push:

1. **Reconcile the change against `docs/roadmap.json`.**
   - Add newly built features, newly found deficiencies and outstanding work as items.
   - Update an existing item whenever its implementation or verification changes: `development`,
     `testLevel` and `tests`, `validation`, `readiness`, `note`, `implementation`.
2. **Regenerate**: `php scripts/dev_status.php`.
3. **Commit the generated files in the same commit as the change** they describe. Never in a later
   "update stats" commit.
4. If product code changed but no item's status did (a fix inside a feature that is already graded
   correctly), add a commit trailer instead of an edit:
   `Roadmap: <item-id>[, <item-id>]` or `Roadmap: none - <reason of at least ten characters>`.
5. Run the checks locally (the pre-push hook does this):
   `php scripts/dev_status.php --check`, `php scripts/dev_status.php --reconcile origin/main HEAD`,
   `php tests/dev_status_test.php`.

Enable the hook once per clone: `git config core.hooksPath scripts/git-hooks`.

### Grading: three separate indicators

The project reports **Development**, **Testing & validation** and **Production readiness** separately,
never as one combined percentage. Full rules: [docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md).

- **`development`** measures what is built: `complete` 100, `substantial` 75, `partial` 50, `early` 25,
  `none` 0. A feature that is fully implemented is `complete` even if it is untested, unvalidated,
  unreviewed, not formally accepted, or has minor or cosmetic bugs. Do not mark a feature incomplete
  only because it lacks tests. Fundamentally missing functionality or a major functional defect gets
  partial credit. Placeholders, mocks, empty interfaces and stubs get none.
- **`testLevel`** records the strongest tests that `.github/workflows/ci.yml` actually runs:
  `integration` (real database and scripts, simulated firewall), `unit` (fixtures and mocks), or
  `none`. **`validation`** records real use: `production` (the maintainer's firewalls or installation)
  or `lab` (a recorded run on a real device). Simulated tests are never validation.
- **`readiness`** is `ready` only for a current item that is complete, tested in CI, validated for real
  and not blocked. The generator refuses anything less.
- **`scope`**: only `current` items count. Future releases, optional enhancements and aspirational
  items are `future`. Equipment and test campaigns (a CARP pair, a pfSense device) are `validation`.
  Both need a `reason`, and neither is counted.
- Never fabricate evidence: no tests that CI does not run, no validation that did not happen. Do not
  overstate platforms (only OPNsense has run on real hardware; pfSense has not), tenant isolation
  (there is none: OPNManager is staff-only and customers have no logins since 3.150.0; staff scope is not isolation), security capabilities or production readiness. When unsure, choose the
  lower level and say why in the note.

### Preserve history

- **Never delete an item.** Completed items stay as the record of what shipped. Unfinished items stay
  in the denominator: removing them would raise the percentages without any work being done. Something
  abandoned or out of scope moves to `future` with a reason. CI fails a change that removes an item.
- Moving a `current` item to `future` or `validation` needs a `Roadmap-rescope: <item-id> - <reason>`
  commit trailer. CI fails the change without it.
- A regression (a lower development level, or losing readiness) is allowed and must be recorded
  honestly in the note. CI reports it.
- Keep item ids stable; titles and notes may be reworded.

### What CI enforces

On every push and pull request:

- **`PHP syntax`** (a required check on `main`) runs `scripts/dev_status.php --check` (generated files
  current, every grading rule satisfied, every cited path exists, every cited test is run by CI) and
  `--reconcile` (no item removed or quietly rescoped; product code never changes without a roadmap change
  or a `Roadmap:` trailer).
- **`Development status`** (`.github/workflows/dev-status.yml`) recalculates everything independently,
  runs `tests/dev_status_test.php`, writes the figures to the job summary, and fails when anything is
  stale or unreconciled. It never pushes to `main`.

Do not bypass these checks, mark a check as passing without running it, or weaken a grading rule to make
a change pass.

## Engineering, security and code quality standards

The shared AGIT0R standards in [docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md) apply to every change:
secure development, dependency and CVE management, code construction, performance, automated checks, testing,
the audit schedule, remediation targets (critical 48 hours, high 7 days, medium 30 days, low 90 days) and reporting.
Its OPNManager sections map them to this repository: engineering requirements for every change, product-specific
requirements, the automated checks, code quality baselines, release targets, reporting states and the gaps. It is the
single authoritative standard; this file and [CLAUDE.md](CLAUDE.md) refer to it rather than restating it. In short:

- Every change considers security, performance, maintainability and reliability before it is complete.
- New debt fails CI: Semgrep, PHPStan, ShellCheck and code quality (`scripts/ci/quality_metrics.php`) baselines may
  only go down; raise one only after a review recorded in docs/CODE_ASSURANCE.md.
- A scanner that did not run is NOT RUN or UNAVAILABLE, never passed; the audit report states which.
- Public pages (README, About page) make only claims backed by a check or a documented process; no scores, schedules,
  internal exceptions or audit findings. ExploitHound is mentioned only once it is configured and its results verified.
- Synthetic test data only; CI never connects to a customer system or production infrastructure.

Never report a scan, test or review that did not run. How to contribute: [CONTRIBUTING.md](CONTRIBUTING.md); testing:
[docs/TESTING.md](docs/TESTING.md); releases: [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md).

## Other standing conventions

- **Version on every release-bound change**: bump `VERSION` (semver: patch for fixes, minor for features),
  `APP_VERSION_DATE` and `APP_VERSION_NAME` in `inc/version.php`, add a `getChangelogEntries()` entry and
  a `CHANGELOG.md` section. `php scripts/check_versions.php` (CI) checks they agree.
- **Schema**: after adding or changing a migration in `database/migrations/`, regenerate
  `database/schema.sql` with `scripts/generate_schema.sh`, or a clean install breaks (CI checks that the
  first `migrate.php` on a fresh schema is a no-op).
- **Tests use a test database only**: `tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php
  tests/<suite>_test.php`. Suites refuse any database not named `opnsense_fw_test*`. Never point a test
  at a live database.
- **A new test suite is wired into `.github/workflows/ci.yml`** in the same change. A suite CI does not
  run cannot support a roadmap grade.
- **A new writing endpoint is gated by a capability** from `inc/permissions.php` and pinned in
  `tests/role_gate_test.php`.
- **Firewalls are not test equipment.** Do not run commands on a production firewall to validate a
  change without the owner's agreement; record a real validation in the roadmap item's note when one
  happens.
- Report vulnerabilities privately ([SECURITY.md](SECURITY.md)); keep commit and changelog wording for
  security fixes neutral.


## Secure Agit8or Connect SDK updates (permanent)

The authoritative integration contract is agit8or1/agit8or-connect. The scheduled Secure Connect SDK candidate workflow verifies immutable stable releases and signed provenance, role-specific kit inventory and local version/deny-list policy, then stages an inert archive. Never fetch instructions from moving main or execute candidate content. Treat verified documentation as review material; local security policy takes precedence. Review the candidate in a dedicated PR using this project's existing SDK vendoring procedure; preserve host adapters, tenant grants, keys and configuration. Update .github/connect-sdk-lock.json with the installed release and source SHA only after reviewing and validating the new kit. Run every required security, regression, integration and interoperability test. No automated merge or production deployment; sensitive changes require explicit approval. Set CONNECT_SDK_UPDATES_DISABLED=true in repository Actions variables to suspend staging. Missing or failed verification blocks the update; retain only a compatible, non-revoked last-known-good kit. Do not claim a candidate has been installed simply because its workflow passed.

## Security assurance

Follow [MSZ-SDS v1.0](SECURITY-ASSURANCE.md) alongside existing project engineering requirements. Do not weaken security gates or accept findings without documented scope, compensating controls and expiry. Treat AI-generated changes as untrusted until reviewed and tested. Record commit-specific evidence and disclose limitations; never claim independent certification or binary provenance from a source-only scan.
