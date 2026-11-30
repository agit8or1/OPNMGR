# Working on OPNManager

Instructions for anyone changing this repository: people, Claude Code, Codex and other coding agents.
`CLAUDE.md` imports this file, so there is one copy of the rules.

## Permanent rule: the roadmap is reconciled with every change

This is a standing requirement for every development session and every change: features, bug fixes,
security fixes, refactors that touch product code, and releases. It is not a one-time documentation task.
**No task is complete until the roadmap and the development statistics are reconciled and the CI checks
below pass.**

`docs/roadmap.json` is the authoritative roadmap. Everything else (`ROADMAP.md`, `docs/dev-status.json`,
`docs/dev-status.svg`, `docs/dev-status-dark.svg`, `docs/dev-status-badge.svg` and the block between the
`dev-status` markers in `README.md`) is generated from it by `scripts/dev_status.php`.

Before every push:

1. **Reconcile the change against `docs/roadmap.json`.**
   - Add newly built features, newly found deficiencies and outstanding work as items.
   - Update an existing item whenever its implementation or verification status changes, including its
     `evidence`, `note`, `implementation` and `tests`.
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

### Grading: never inflate

- **Complete** needs all three: the implementation, at least one test that `.github/workflows/ci.yml`
  actually runs, and evidence from a real firewall or the real installation (`production`, or `lab` for a
  recorded run on a real device). The generator refuses anything less.
- Tests against fixtures, stubs, mocks, a local manager or simulated firewalls reach **Awaiting
  verification** at most, however thorough they are. Say which in the note.
- Works in production but has no automated test: **Partial**, with the gap named.
- **Blocked** and **Deferred** need a `reason`.
- Do not overstate platforms (only OPNsense has been run on real hardware; pfSense has not), tenant
  isolation (there is none, by design: customers are groupings, not logins), security capabilities or
  production readiness. When unsure, choose the lower status and say why in the note.

### Preserve history

- **Never delete an item.** Completed items stay as the record of what shipped. Unfinished items stay
  in the denominator: removing them would raise the percentage without any work being done. Something
  abandoned or out of scope becomes `deferred` with a reason. CI fails a change that removes an item.
- A regression (complete to something lower) is allowed and must be recorded honestly in the note.
- Keep item ids stable; titles and notes may be reworded.

### What CI enforces

On every push and pull request:

- **`PHP syntax`** (a required check on `main`) runs `scripts/dev_status.php --check` (generated files
  current, every grading rule satisfied, every cited path exists, every cited test is run by CI) and
  `--reconcile` (no item removed; product code never changes without a roadmap change or a `Roadmap:`
  trailer).
- **`Development status`** (`.github/workflows/dev-status.yml`) recalculates everything independently,
  runs `tests/dev_status_test.php`, writes the figures to the job summary, and fails when anything is
  stale or unreconciled. It never pushes to `main`.

Do not bypass these checks, mark a check as passing without running it, or weaken a grading rule to make
a change pass.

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
