<!-- Shared AGIT0R standard, added verbatim 2026-12-16. The sections after it ("How OPNManager meets these standards" and "OPNManager security and code quality program") are specific to this repository. This file is the single authoritative engineering standard: AGENTS.md, CLAUDE.md, CONTRIBUTING.md, docs/TESTING.md and docs/RELEASE_CHECKLIST.md refer to it instead of restating it. -->

# AGIT0R ENGINEERING, SECURITY & CODE QUALITY STANDARDS

## Purpose

All development in this repository must follow consistent security, software engineering, performance and reliability standards.

These requirements apply to:
- Claude Code
- OpenAI Codex
- Other AI coding agents
- Human developers
- Automated development and CI/CD workflows

Security and code quality are ongoing development requirements, not activities performed only before a release.

The goal is to prevent vulnerabilities, exploitable defects, poor code construction, dependency risks, performance problems and regressions before they reach production.

## 1. Secure Development Requirements

Before implementing changes, understand the existing architecture, security controls, dependencies and application behavior.

Review new and modified code for:

- SQL injection and unsafe database queries.
- Command injection and unsafe process execution.
- Cross-site scripting (XSS).
- Cross-site request forgery (CSRF).
- Server-side request forgery (SSRF).
- Path traversal and unsafe file operations.
- Authentication and authorization bypasses.
- Insecure session and token handling.
- Cross-customer or cross-tenant data exposure.
- Insecure cryptography and TLS validation.
- Unsafe deserialization and input handling.
- Privilege escalation.
- Exposed secrets, passwords and API credentials.
- Insecure defaults and configuration.
- Race conditions and concurrency problems.
- Resource exhaustion and denial-of-service conditions.

Use secure, framework-supported implementations rather than custom security mechanisms when reliable established solutions exist.

Follow OWASP guidance and applicable industry security standards.

## 2. CVE and Dependency Management

Continuously review direct and transitive dependencies.

Check applicable:
- CVE records.
- GitHub Security Advisories.
- OSV vulnerability database.
- CISA Known Exploited Vulnerabilities.
- EPSS exploitability information where available.
- Language-specific dependency advisories.
- Container and operating system package vulnerabilities.

Include runtime, development, testing, build and CI dependencies.

Determine whether an affected dependency is actually used in a production or shipped component.

Requirements:
- Maintain current, supported dependency versions.
- Prefer security patches and compatible maintenance releases.
- Remove obsolete and unnecessary dependencies.
- Keep lockfiles synchronized.
- Preserve reproducible builds.
- Review abandoned and unsupported packages.
- Validate dependency licenses and provenance.
- Generate and maintain an SBOM where appropriate.

Never blindly upgrade major dependencies without compatibility testing.

## 3. Code Construction and Best Practices

All new and modified code must be maintainable, efficient and consistent with the project's established architecture.

Require:

- Strong typing and appropriate validation.
- Clear function and module responsibilities.
- Consistent naming and formatting.
- Appropriate error handling.
- Safe database transactions.
- Efficient database queries.
- Proper resource and connection cleanup.
- Secure logging and error messages.
- Appropriate concurrency controls.
- Timeouts and retry limits.
- No hardcoded credentials.
- No unnecessary duplication.
- No unused or abandoned code.
- No unnecessary dependencies.
- No unexplained security suppressions.

Avoid excessively complex functions, deeply nested logic, unnecessary abstraction and inefficient processing.

Do not introduce shortcuts that compromise maintainability or security.

## 4. Performance and Efficiency

Review code for unnecessary resource consumption.

Consider:
- N+1 database queries.
- Missing or inefficient indexes.
- Repeated API requests.
- Excessive polling.
- Blocking operations in asynchronous code.
- Memory leaks.
- Unbounded queues.
- Inefficient algorithms.
- Excessive frontend rendering.
- Large initial application bundles.
- Unnecessary background processing.

Use profiling and benchmarks when making material performance changes.

Preserve application functionality, monitoring accuracy and security controls.

## 5. Automated Security and Quality Checks

Maintain appropriate automated checks for the languages and technologies used by this project.

Use applicable tools such as:

- CodeQL.
- Semgrep.
- OSV-Scanner.
- Trivy.
- Gitleaks.
- Bandit.
- Ruff.
- ESLint.
- PHPStan.
- Composer audit.
- npm audit.
- govulncheck.
- cargo-audit.
- ShellCheck.
- Language-specific type checkers and linters.

Also validate:
- GitHub Actions security and permissions.
- Dockerfiles and container dependencies.
- Infrastructure configuration.
- Dependency lockfiles.
- Release and update integrity.
- Secret handling.
- Installation and upgrade procedures.

Do not assume every tool applies to every repository. Select the appropriate scanners for the actual technology stack.

Ensure security checks execute successfully. A scanner that fails to execute must never be reported as passing.

## 6. ExploitHound Independent Security Scanning

ExploitHound.com is an independent repository scanning service used alongside this project's own security checks.

When its results or supported integration are available:

- Review its findings.
- Correlate findings with existing scanners.
- Investigate potentially exploitable code.
- Remove duplicate reports while retaining evidence.
- Track confirmed findings through remediation.
- Verify fixes with appropriate regression tests.

Do not assume ExploitHound findings are automatically correct or automatically false positives.

Do not treat ExploitHound as a replacement for dependency audits, static analysis, testing or independent code review.

Never claim an ExploitHound scan completed without actual evidence.

## 7. Testing and Regression Prevention

Every meaningful code change must include appropriate tests.

Depending on the change, verify:

- Unit tests.
- Integration tests.
- Authentication and authorization.
- Customer and tenant isolation.
- Database migrations.
- API compatibility.
- Installation and upgrades.
- Backup and recovery.
- Error handling.
- Concurrency.
- Cross-platform compatibility.
- Existing application functionality.

Security fixes must include regression tests demonstrating that the original vulnerability or failure is prevented.

Do not remove or weaken tests merely to achieve a passing build.

Do not introduce new warnings or failures without documenting and resolving them.

Existing technical debt should be tracked and reduced progressively.

## 8. Continuous Security and Audit Schedule

This project participates in the following independent review processes:

**Every development change**
- Review security implications.
- Run applicable tests and quality checks.
- Check new dependencies.
- Preserve existing security controls.

**Daily**
- Incremental GitHub security and code review by ChatGPT.
- Review recent changes, advisories, alerts and outstanding findings.

**Weekly**
- Comprehensive repository security and code-quality audit.
- Full dependency and CVE review.
- Static analysis and secret scanning.
- Performance and maintainability review.
- Regression and test coverage review.
- ExploitHound findings correlation.
- Comparison with previous audit results.

**Monthly**
- Architecture and technical debt review.
- Dependency lifecycle review.
- Security control and release process review.

These audits are independent. Passing one does not establish that the others passed.

## 9. Vulnerability Severity and Remediation

Use severity, exploitability, exposure and business impact to prioritize findings.

Internal remediation targets:

- Actively exploited vulnerabilities: immediate triage.
- Critical: 48 hours.
- High: 7 days.
- Medium: 30 days.
- Low: 90 days.

Never silently dismiss a finding.

Every retained exception must have:
- A clear justification.
- Supporting evidence.
- An identifiable scope.
- A review date.
- A documented owner or responsible team.

Do not use blanket exclusions to achieve green security dashboards.

## 10. Development and Release Rules

Before completing development work:

1. Review existing implementation and requirements.
2. Identify security and compatibility implications.
3. Implement the change using established project conventions.
4. Add appropriate regression tests.
5. Run relevant static analysis and dependency checks.
6. Run applicable unit and integration tests.
7. Review the final changes for unintended effects.
8. Update relevant documentation and changelog.
9. Report actual verification results.
10. Identify remaining limitations.

Do not deploy to production, alter customer data, rotate live credentials, weaken security policies or publish releases without appropriate authorization.

Use focused commits and preserve unrelated work.

## 11. Reporting Requirements

At the end of each meaningful development task, report:

- What changed.
- Security implications.
- Vulnerabilities discovered and corrected.
- Dependencies added or updated.
- Tests executed and results.
- New warnings or technical debt.
- Performance implications.
- Remaining limitations.

Distinguish confirmed vulnerabilities from potential issues and false positives.

Never claim a test, scan, benchmark or security review was performed unless it actually was.

## 12. Project-Specific Requirements

In addition to these shared standards, follow the security and reliability requirements specific to this product.

Preserve existing architecture and functionality. Identify product-specific risks before making changes.

**Final principle: Security, maintainability, performance and reliability are mandatory characteristics of every feature, not optional improvements to be postponed until release.**

---

## How OPNManager meets these standards (2026-12-16, updated 2026-12-17)

This maps each section above to what the repository actually does, with the gaps stated. Details of every CI
check are in [CODE_ASSURANCE.md](CODE_ASSURANCE.md); development rules are in [AGENTS.md](../AGENTS.md).

| Section | In place | Gap |
|---|---|---|
| 1. Secure development | Capability gates on every writing endpoint (`tests/role_gate_test.php`), CSRF on every POST, strict CSP on every page, SSRF-checked and DNS-pinned outbound requests, secrets encrypted at rest and kept off command lines, two security reviews recorded ([SECURITY_REVIEW_2026-12-15.md](SECURITY_REVIEW_2026-12-15.md)). Threat model in [SECURITY.md](../SECURITY.md). OPNManager is staff-only: customers have no logins and there is no tenant isolation (the 3.149.0 customer portal was removed in 3.150.0, [CUSTOMER_PORTAL.md](CUSTOMER_PORTAL.md)); staff customer scope is not isolation. | — |
| 2. CVE and dependencies | `composer audit` and `npm audit` block CI; lockfiles must install cleanly; Dependabot weekly with a 14-day cooldown (security updates not delayed); CycloneDX SBOM generated and schema-validated; vendored files hash-checked; licences recorded ([SECURITY_DEPENDENCIES.md](SECURITY_DEPENDENCIES.md)); CISA KEV and FIRST EPSS marks on CVE-identified findings, and on the CVEs firewalls report (3.131.0). | npm findings carry GHSA ids without CVEs, so the KEV/EPSS marks (3.131.0) cover Composer findings only. (OSV-Scanner added in 3.128.0: both lockfiles, blocking.) |
| 3. Code construction | PHPStan level 3 with a baseline, ESLint, ShellCheck gate, actionlint, repeated-function check, PHP 8.3–8.5 syntax. | PHPStan level 4 reports 356 findings (reviewed, not fixed); JavaScript inside PHP pages is not linted. |
| 4. Performance | `tests/performance_test.php` profiles real requests; `tests/perf_fleet_test.php` benchmarks a 1,000-firewall fleet. | — |
| 5. Automated checks | Gitleaks (tree and pull-request commits), PHPStan, ESLint, ShellCheck, actionlint, Composer and npm audit, OSV-Scanner, Semgrep (PHP), CodeQL (JavaScript, Python, workflows; 3.129.0), code quality metrics (3.129.0), SBOM; actions pinned to SHAs, read-only workflow permissions, no `pull_request_target` (`tests/code_assurance_test.php`); a scanner that cannot run fails the job. | CodeQL does not analyse PHP (PHPStan and Semgrep do). Trivy does not apply: nothing is shipped as a container. Bandit and Ruff are not run on the agent's two Python helpers and the customer probe; CodeQL covers their security queries. |
| 6. ExploitHound | — | No ExploitHound results have been received or reviewed for this repository. |
| 7. Testing | Every database suite runs in CI against a throwaway database; upgrade from the previous schema; coverage measured (86.5% in CI) and shown in the audit report, with a minimum of 85% that fails CI (3.135.0). Security fixes ship with regression tests. | Untested files listed in [COVERAGE_GAPS.md](COVERAGE_GAPS.md). Coverage of security-sensitive code and of new code is not measured separately. |
| 8. Audit schedule | Every push and pull request runs the full pipeline. The full pipeline and CodeQL also run weekly on `main`, at the weekend, and on demand. The daily and weekly reviews themselves are external. | — |
| 9. Severity and remediation | Private reporting in [SECURITY.md](../SECURITY.md); exceptions documented in CODE_ASSURANCE.md. | Remediation targets were not written down before this document. The remaining exceptions were given an owner and a review date (2027-01-16) on 2026-12-16. |
| 10–11. Release and reporting | Version, changelog and roadmap reconciled on every change (AGENTS.md); deploys only on the maintainer's instruction. | — |

---

## OPNManager security and code quality program (3.129.0, 2026-12-17)

A permanent requirement for every change, by people and by AI agents (Claude Code, Codex and others). It adds to the
shared standard above; where the two differ, the stricter rule applies.

### Engineering requirements for every change

- Follow the established secure development practices in sections 1–3 and the existing architecture: pages and
  endpoints in PHP with `inc/` libraries, PDO prepared statements, `inc/permissions.php` capabilities, CSRF tokens,
  the design system (`assets/css/tokens.css`), and the firewall command queue (`queue_firewall_command()`).
- Use supported libraries and frameworks; add a dependency only when it is needed, and review its licence.
- Validate every input and enforce authorization on the server; keep customer scope (`require_firewall_scope()`).
- Protect credentials: secrets encrypted at rest, never on a command line, in a log or in a test fixture.
- Use encryption and certificate validation appropriately; never disable TLS verification to make something work.
- Keep database work efficient: no per-firewall queries in a loop, indexes for new query shapes.
- Avoid duplication and excessive complexity (see "Code quality and performance" below).
- Handle errors explicitly, clean up resources (files, locks, processes, temporary databases), and set timeouts and
  retry limits on everything that talks to a network or a firewall.
- Keep backward compatibility with installed managers and enrolled agents, and preserve existing functionality.
- Add regression tests; wire a new suite into `.github/workflows/ci.yml` in the same change.
- Document significant changes (CHANGELOG, `docs/`, the roadmap) and resolve new warnings the change introduces.
- Keep builds reproducible (lockfiles, pinned tools) and migrations safe on upgrade (`database/migrations/`, with
  `database/schema.sql` regenerated).

A feature is complete only when its security, performance, maintainability and reliability have been considered.

### Product-specific requirements (OPNManager)

OPNManager holds credentials for, and runs commands on, every firewall it manages. Every change is reviewed for:

| Area | Requirement | Where it is enforced |
|---|---|---|
| Firewall management authorization | Every writing page and endpoint requires a capability; technicians see only their customers' firewalls. | `tests/role_gate_test.php`, `tests/scope_api_test.php`, endpoint authorisation suites |
| Configuration integrity | Changes are planned, shown and applied through the policy pipeline; generated configuration is tested against real OPNsense fixtures. | Firewall policy, rule editor and VPN suites |
| Secure agent communication | Per-firewall API key and HMAC request signing, replay protection, enrolment-bound first check-in. | Agent authentication and request signing suites; [SECURITY.md](../SECURITY.md) |
| Signed agent updates | Ed25519-signed manifest, SHA-256 per package, reproducible agent builds; held releases are never promoted without the maintainer. | Agent signing, manifest verification, release workflow |
| VPN configuration reliability | Site-to-site deployments are all-or-nothing and roll back without a handshake on both sides. | VPN suites |
| Configuration rollback | Backups are taken and verified; config restore is tested; agent updates roll back if the new agent does not start. | Config restore and agent update suites |
| Fleet management performance | Dashboard, firewall list, Security Center and check-in work does not grow per firewall. | `tests/performance_test.php`, `tests/perf_fleet_test.php` |
| Firewall compatibility | OPNsense is validated on real firewalls; pfSense is built and tested in CI only. Platform features are gated by capability. | Platform suites; [PLATFORMS.md](PLATFORMS.md) |

### Automated checks

| Check | Tool | When | Blocks a change |
|---|---|---|---|
| PHP syntax, PHP 8.3–8.5 compatibility | `php -l` | Every push and pull request, weekly | Yes |
| Version references, roadmap reconciliation | `scripts/check_versions.php`, `scripts/dev_status.php` | Every push and pull request | Yes |
| Static analysis | PHPStan (level 3, empty baseline) | Every push and pull request, weekly | Yes |
| Lint | ESLint (first-party JavaScript), ShellCheck (shell and agent, baseline) | Every push and pull request, weekly | Yes |
| Security code analysis | Semgrep PHP rules (reviewed baseline); CodeQL (JavaScript, Python, workflows) | Every push and pull request, weekly | Semgrep yes; CodeQL reports to code scanning |
| Dependency vulnerabilities | Composer audit, npm audit, OSV-Scanner (both lockfiles, runtime and development) | Every push and pull request, weekly | Yes |
| Dependency review (GitHub) | `actions/dependency-review-action`: a dependency a pull request adds or changes with a known vulnerability of any severity | Every pull request | Yes |
| Dependency change review | `scripts/ci/dependency_diff.php` (added, changed, removed packages; licence allowlist) | Every pull request | Yes |
| Reproducible installs | `composer install` and `npm ci` from lockfiles | Every push and pull request | Yes |
| Secret protection | Gitleaks (tree, and the commits of a pull request); GitHub secret scanning and push protection | Every push and pull request, weekly | Yes |
| Workflow validation | actionlint; SHA-pinned actions, read-only permissions (`tests/code_assurance_test.php`) | Every push and pull request | Yes |
| Code quality metrics | `scripts/ci/quality_metrics.php` (baseline below) | Every push and pull request, weekly | Yes, when debt rises |
| Regression, security and integration tests | 190+ suites on a throwaway database; clean install; upgrade from the previous schema | Every push and pull request, weekly | Yes |
| Performance | Statement-count ceilings and seeded 1,000-firewall fleet guards | Every push and pull request, weekly | Yes |
| Coverage | pcov line coverage of application PHP | Every push and pull request, weekly | Blocking below 85% (3.135.0) |
| SBOM | CycloneDX 1.5, schema-validated, uploaded as an artifact | Every push and pull request, weekly | Yes, if invalid |
| Audit report | `scripts/ci/audit_report.php` (job summary and `audit-report.json`) | Every CI run | No: it reports, the jobs decide |
| Release integrity | Agent built twice with identical bytes, signed, verified as a manager would | Every release (`release.yml`) | Yes |

The weekly runs cover the whole tree and every dependency (runtime, development, build and CI tools), including
advisories published against unchanged lockfiles. Nothing in this project ships as a container, so container
scanning does not apply. Workflows can also be started by hand (`workflow_dispatch`).

These repository checks supplement the external daily and weekly reviews; passing one does not mean another passed.

### Code quality and performance

Baselines recorded on 2026-12-17 by `scripts/ci/quality_metrics.php` (`scripts/ci/quality-baseline.json`). A change that
adds a file or function over a limit, grows a recorded one, raises complexity, raises duplication by more than 0.25
points, or grows the browser bundle by more than 10% fails CI. Paid-down debt is reported so the baseline is lowered.

| Metric | Limit | Baseline (2026-12-17) |
|---|---|---|
| Oversized files | 1,000 lines | 17 files |
| Long functions | 150 lines | 30 functions |
| Complex functions | cyclomatic complexity 30 | 120 functions |
| Duplicated code | target below 5% | 4.41% of significant lines (PHP and JavaScript, 6-line windows) |
| Browser bundle (first-party JS and CSS) | +10% | 398,522 bytes |

Other quality concerns and where they are checked:

- Dead code, unused variables and imports, deprecated APIs and undefined functions: PHPStan, ESLint, PHP 8.3–8.5
  syntax checks, the undefined functions suite.
- Compiler and runtime warnings: PHP lint on 8.3–8.5 and PHPStan; a change must not add warnings (section 7).
- Excessive database queries and N+1 patterns: statement-count ceilings in `tests/performance_test.php` and
  `tests/perf_fleet_test.php`, at two fleet sizes.
- Excessive polling and unbounded background work: check-in efficiency and telemetry retention suites; periodic
  page refreshes share one timer helper (`opnmgrEvery()` in `assets/js/refresh.js`).
- Unnecessary dependencies: dependency change review; development tools are never runtime dependencies
  (`tests/code_assurance_test.php`).
- Application startup time: not applicable as a benchmark (PHP-FPM, no build step); not measured.

Substantial performance changes report measured before-and-after figures ([PERFORMANCE.md](PERFORMANCE.md)); no
benchmark is quoted that was not run.

### Release quality targets

| Target | Current state (2026-12-17) |
|---|---|
| Zero unresolved critical release vulnerabilities | Met: OSV-Scanner, Composer and npm audit report none |
| Zero unapproved high-severity release vulnerabilities | Met |
| Zero confirmed exposed credentials | Met: Gitleaks clean on the tree |
| Zero unexpected failed required tests | Enforced by CI |
| Zero new unexplained compiler warnings or lint violations | Enforced: PHPStan, ESLint and ShellCheck baselines |
| Installation, upgrade and migration tests succeed | Enforced: clean install, upgrade-path job, migrations idempotent |
| Required security checks succeed | Enforced |
| No unexplained reduction in coverage | Reported per run; CI fails below 85% (`scripts/ci/coverage.php --min`) |
| Overall production coverage at least 80% (long term 90%) | 86.2% line coverage in CI (3.126.0) |
| Security-sensitive code coverage 95% | Not measured separately yet |
| New code coverage 90% | Not measured yet (needs per-change coverage) |
| Duplicate code below 5% | 4.41% |

Baselines come first: no threshold is enforced against legacy code before its current value is recorded, and no
target is met by excluding untested production files, removing functionality or weakening tests.

### Vulnerability management

Remediation targets: actively exploited and applicable, immediate triage and mitigation planning; critical 48 hours;
high 7 days; medium 30 days; low 90 days. Priority follows actual exposure, affected versions, impact and the
available fix. Findings come from GitHub security tooling, dependency advisories, automated code analysis,
AI-assisted reviews, the external daily and weekly audits, responsible disclosures and, when available, ExploitHound.
Confirmed findings are tracked to a fix and a regression test. Every retained exception has a specific scope, a
justification, evidence, an owner and a review date (see [CODE_ASSURANCE.md](CODE_ASSURANCE.md)); broad suppressions
are never used to produce a passing result.

### Reporting

Every CI run ends with an audit report: repository, version, commit, date, each check with its tools and versions,
test counts, coverage, SBOM, what did not run, and the remaining limitations. States are PASS, FAIL, WARNING, NOT RUN,
NOT APPLICABLE and UNAVAILABLE; a skipped, cancelled or incomplete check is never reported as passed. Detailed
results stay in the workflow runs, not in the README or the About page.

### ExploitHound

ExploitHound is not configured for this repository, and no results have been received. When it is configured and its
results are verified, add this sentence to the "Security & Code Quality" section of the README and the About page:

> Additional repository security analysis is performed using [ExploitHound](https://exploithound.com), providing
> another layer of automated vulnerability detection and code review.

### Repository settings and limitations

- GitHub repository security settings (turned on by the maintainer on 2026-12-17): dependency graph, Dependabot
  alerts, Dependabot security updates (fix pull requests, which run the full CI like any other), secret scanning and
  push protection. They add to the checks in the tree; Gitleaks still scans the tree and every pull request.
- CodeQL results are in the repository's code scanning alerts; the first run's outcomes are in
  [CODE_ASSURANCE.md](CODE_ASSURANCE.md#codeql-31290).
- CISA KEV and EPSS (3.131.0): applied to the CVEs firewalls report and to CVE-identified CI dependency findings
  ([SECURITY_CENTER.md](SECURITY_CENTER.md#known-exploited-vulnerabilities-and-epss-31310)); npm findings (GHSA ids)
  are not marked. No ExploitHound results.
