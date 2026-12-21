# Release checklist

What a release of OPNManager must satisfy. The targets come from
[ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md#release-quality-targets); the working rules from
[AGENTS.md](../AGENTS.md).

## Before merging to `main`

- [ ] CI is green on the final commit, including the **Audit report** with no check NOT RUN that should have run.
- [ ] No unresolved critical and no unapproved high vulnerability (OSV-Scanner, Composer and npm audit, Semgrep,
      CodeQL, reviews). Any approved exception has a scope, justification, evidence, owner and review date.
- [ ] No exposed credential (Gitleaks clean on the tree and the pull request's commits).
- [ ] No new unexplained warnings: PHPStan, ESLint, ShellCheck, Semgrep and code quality baselines did not rise, or
      the rise is reviewed and recorded.
- [ ] Coverage did not drop without an explanation.
- [ ] Security fixes have a regression test that fails on the old code; wording in the commit and changelog is neutral.
- [ ] `VERSION`, `inc/version.php` (date, name, changelog entry) and `CHANGELOG.md` agree (`php scripts/check_versions.php`).
- [ ] The roadmap is reconciled and the generated files are committed (`php scripts/dev_status.php --check`).
- [ ] A new migration is in `database/migrations/` and `database/schema.sql` is regenerated; the clean install and
      upgrade-path jobs pass.
- [ ] Documentation for the change is updated.

## Deploying (only on the maintainer's instruction)

- [ ] Back up the production database first.
- [ ] Deploy with `scripts/deploy.sh`, then run migrations and reload PHP-FPM.
- [ ] Verify the agent release signatures (`php scripts/sign_release.php --verify`).
- [ ] Load the changed pages and check for PHP errors; restart long-running services whose code changed.
- [ ] Confirm firewalls still check in after the deploy.

## Publishing the GitHub release (every deployed version)

- [ ] Publish a GitHub release for the deployed version: tag `v<VERSION>` on the merge commit on `main`, title
      `v<VERSION>: <APP_VERSION_NAME>`, marked Latest. The notes cover every version since the previous release
      (from `CHANGELOG.md`) and repeat any host steps from [UPGRADING.md](UPGRADING.md).
- [ ] The **Release agent package** workflow passed and attached the agent packages and their signed records.
      `scripts/stage_agent_package.php` downloads from `releases/download/v<APP_VERSION>`, so a deployed version
      without a release leaves a fresh install of that version unable to fetch its agent.

## Agent releases

- [ ] The release workflow built the agent twice with identical bytes, signed it and verified it as a manager would.
- [ ] A new agent is published held; it is promoted to a pilot or the fleet only with the maintainer.
- [ ] Nothing is run on a production firewall to validate a release without the owner's agreement; a real validation
      is recorded in the roadmap item's note.

## After the release

- [ ] Report what changed, security implications, vulnerabilities fixed, dependencies, tests run and their results,
      new warnings or debt, performance and limitations (ENGINEERING_STANDARDS.md section 11).
