# Contributing to OPNManager

Thank you for helping. Issues and pull requests are welcome; there are
[templates](https://github.com/agit8or1/OPNMGR/issues/new/choose) for bugs, features and questions.

**Security issues are never reported in a public issue.** Use
[private vulnerability reporting](https://github.com/agit8or1/OPNMGR/security/advisories/new) as described in
[SECURITY.md](SECURITY.md).

## The rules every change follows

- [docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md) is the single authoritative engineering, security and
  code quality standard: secure development, dependencies, code construction, performance, testing, remediation
  targets and reporting. Read its OPNManager section before a first change.
- [AGENTS.md](AGENTS.md) holds the repository's working rules (roadmap reconciliation, versioning, schema, test
  databases). Claude Code reads it through [CLAUDE.md](CLAUDE.md); Codex and other agents read it directly.

## Making a change

1. Fork, then branch from `main` (`feature/...`, `security/...` or `chore/...`).
2. Enable the pre-push hook once: `git config core.hooksPath scripts/git-hooks`.
3. Make the change in the existing style; validate input, check the caller's capability, keep secrets off command
   lines and out of logs.
4. Add or update tests. A security fix comes with a regression test that fails on the old code. A new suite is added
   to `.github/workflows/ci.yml` in the same change. See [docs/TESTING.md](docs/TESTING.md).
5. Reconcile the roadmap: edit `docs/roadmap.json`, run `php scripts/dev_status.php`, commit the generated files with
   the change (details in [AGENTS.md](AGENTS.md)).
6. Bump the version for release-bound changes (`VERSION`, `inc/version.php`, `CHANGELOG.md`) and run
   `php scripts/check_versions.php`.
7. Open a pull request. CI must pass; nobody marks a check as passed without running it.

## What CI checks

Every pull request runs syntax checks on PHP 8.1–8.5, PHPStan, ESLint, ShellCheck, actionlint, Semgrep, CodeQL,
Composer and npm audit, OSV-Scanner, a review of dependency changes and their licences, a secret scan of the tree and
of the pull request's commits, code quality limits, more than a hundred test suites on a throwaway database, a clean
install, an upgrade from the previous schema, coverage and an SBOM. The run ends with an audit report. Details and the
exact tools are in [docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md#automated-checks).

## Test data

Use synthetic data only: documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), `example.com`
names and fictitious organisations. Never put a real customer name, address, IP, hostname, password, key or token in
a test, fixture, screenshot or commit. Tests never connect to a real firewall or a production database.

## Licence

By contributing you agree that your contribution is licensed under the project's [MIT licence](LICENSE).
