# Security claim inventory

Every statement with a security implication in the project's public texts, what it rested on, and what changed in the
review of **2026-12-29 (UTC)** against commit `abdaa08` (v3.149.1). Owner role for every row: **maintainer**.

**Documents covered:** [README.md](../README.md), [SECURITY.md](../SECURITY.md), [github-about.md](github-about.md),
the About page (`about.php`), [SECURITY_CENTER.md](SECURITY_CENTER.md), [PHP_SECURITY.md](PHP_SECURITY.md).

**Status:** *kept* (true as written), *narrowed* (reworded to what the evidence supports), *withdrawn* (removed),
*new* (added in this review), *proposed* (a change is recommended but the text was not edited here; owner decision).

**Method** says how the evidence was obtained:

- *source review*: the reviewer read the linked lines on 2026-12-29; nothing was run;
- *integration test in CI*: a suite under `tests/` that `.github/workflows/ci.yml` runs on every push (the suite exists
  and is wired in; this review did not re-read the CI results for the commit);
- *production observation*: a run on the maintainer's installation recorded in `docs/roadmap.json`, not repeated here;
- *repository setting*: read from the GitHub API on 2026-12-29;
- *documented process*: an owner-approved process text; no measurement of it exists.

No row rests on an independent assessment: none has been done ([below](#independent-assessment)).

**Retest triggers** apply in addition to the general rule: recheck every row before a release that changes the cited
files, and at least when the owner reviews this document.

---

## README.md

| # | Claim (before) | Status | Claim (after) | Component · version · default | Setup · exceptions · limits | Method | Evidence | Retest trigger |
|---|---|---|---|---|---|---|---|---|
| R1 | "Customers and sites are organisational groupings … not tenant logins, and nobody outside your own team signs in." | kept | Same, plus "OPNManager is for authorized MSP staff and the system integrations you configure." | Manager · all · — | Limit: 3.149.0 and 3.149.1 shipped an optional, off-by-default read-only customer portal; it is retired in the next release (separate, unreleased change). The sentence is true again once that change ships. | source review | retirement change (other workstream); [scope][scope-null] | the portal retirement ships, or any customer-facing login is added |
| R2 | — | new | Security & Transparency: agent requests are tied to one firewall by its own key and an HMAC signature; replayed or unsigned requests refused (`require_signed`, default on clean installs since 3.85.0). | Agent auth · 3.85.0+ · on (clean install) | Exceptions: administrator can choose a weaker mode with a recorded reason; per-firewall exemptions 1–30 days. Limit: older installations keep their stored mode. | source review; integration test in CI | [default][auth-mode-default], [seed][seed-agent-auth], [bad signature][agent-auth-badsig]; `tests/agent_request_signing_test.php`, `tests/agent_auth_policy_test.php` | change to `inc/agent_auth*.php` |
| R3 | — | new | Most important limit: the manager can run commands as root on every managed firewall; control of the server, `.env` or an administrator account is control of the fleet; staff scopes are not tenant isolation. | Manager · all · — | — | source review | [queue][queue-audit], [matrix][perm-matrix], [scope][scope-null] | any change to command delivery or roles |
| R4 | — | new | Setup needed: HTTPS, the `deploy/` deny rules (else `.env`, `keys/`, backups downloadable), backed-up master key, HARDENING.md. | Deployment · all · not automatic | — | source review | [nginx][nginx-hard], [Apache][apache-hard], [crypto][crypto-encrypt] | change to `deploy/` |
| R5 | "Every widget shows only what the person may see" | kept | — | Dashboard · 3.103+ · on | Limit: administrators and staff without scope rows see everything. | integration test in CI | `tests/scope_lists_test.php`, `tests/scope_pages_test.php` | dashboard widget added |
| R6 | "Nothing is ever restored automatically." | narrowed | "OPNManager never restores a backup by itself (a security push that is not confirmed is undone by the firewall's own recovery timer)." | Backups / policy · all · — | — | source review | [rollback][policy-rollback], [confirm][policy-confirm] | change to restore or policy pipeline |
| R7 | Push plan: nothing changes until someone presses Push plan (optionally a second person); backup first; automatic revert if not confirmed; management guard rules | kept | — | Policy deploy · 3.97+ · two-person off | Setup: two-person approval is off by default. Exception: emergency blocking bypasses approval. | source review; integration test in CI; production observation (roadmap `policy.deploy`) | [pipeline][policy-header], [two-person][two-person]; `tests/policy_deploy_test.php`, `tests/two_person_test.php` | change to `inc/policy/` |
| R8 | Emergency blocking "expires by itself" | narrowed | "…expires by itself unless an administrator makes it permanent." | Emergency block · 3.98.0 · — | Limit: validated on a lab device only (roadmap). | source review; integration test in CI | [permanent][emergency-permanent]; `tests/emergency_block_test.php` | change to `inc/security/emergency.php` |
| R9 | VPN client profiles "shown once and their keys never stored" | narrowed | "…their private keys never stored" | VPN Manager · 3.95+ · — | Limit: the IPsec remote-access CA private key is kept on the manager, encrypted. | source review | [OpenVPN profile][vpn-ovpn-once], [IPsec CA][vpn-ipsec-ca] | change to `inc/vpn/` |
| R10 | Updates "through canary, pilot and production rings with manual progression"; "Members of a CARP pair are never updated at the same time" | kept | — | Fleet updates · 3.x · manual | Exception: a campaign may opt in to `auto_progress`. Limit: the HA rule is enforced by campaigns and window updates; single-firewall update paths were not traced. | source review; integration test in CI | [rings][fleet-rings], [HA][fleet-ha], [tick][fleet-tick]; `tests/fleet_test.php` | change to `inc/fleet_updates.php` |
| R11 | Install comment "secrets are only ever stored encrypted" | narrowed | "secrets in the database are only ever stored encrypted" | Secrets · 3.80.3+ · on | Limit: firewall configuration backups, the SSH key working copies and the manager backup archive are plaintext files. | source review; integration test in CI | [encrypt][crypto-encrypt], [backups][backup-storage], [archive][sysbackup-header]; `tests/crypto_refusal_test.php` | change to storage of any secret |
| R12 | nginx/Apache snippets deny `.env`, `keys/`, `backups/`; code tree owned by root | kept | — | Deployment · 3.81+ · installer applies | Setup: operator must include the snippet. | source review; integration test in CI | [nginx][nginx-hard], [sudoers][sudoers]; `tests/security_review_b_test.php` | change to `deploy/` |
| R13 | AI review: "Secrets are redacted before anything leaves your server and redaction cannot be disabled." | kept | — | AI · 2.2+ · off | Limit: rules, addresses, NAT, service configuration, hostnames and log excerpts are sent. | source review; integration test in CI | [cannot disable][ai-nodisable], [single entry][ai-prepare], [disclosure][ai-disclosure]; `tests/ai_redaction_test.php` | change to `inc/ai_redaction.php` or a new AI path |
| R14 | Security Center: "apply is limited to lab firewalls until validated on a real device" | narrowed | Lab restriction applies where a capability is still untested on the firewall's platform/version; validation per item in ROADMAP.md. | Policy apply · 3.89+ · — | Exception: an administrator can designate any firewall a lab device (audited). | source review | [gate][lab-gate], [designation][lab-set] | change to `inc/platform/` |
| R15 | VPN Manager row: "apply is limited to lab firewalls until validated on a real device" | kept (not re-verified) | — | VPN · 3.95+ | Limit: not traced in this review. | — | — | next review |
| R16 | "Firewalls need outbound HTTPS to the manager; no inbound port is required." | narrowed | Check-ins need no inbound port; tunnels and some maintenance need SSH from the manager to the firewall. | Agent / SSH · all | — | source review | [ssh][tunnel-ssh] | change to tunnel code |
| R17 | "The installer fetches the package from your manager, never from a third party." | kept (not re-verified) | — | Installer | Exception: `install.sh --agent-source release` downloads the signed GitHub release on the manager. | — | — | next review |
| R18 | Agent request signing in every agent since 1.6.5; clean installs `require_signed` | kept | — | Agent auth · 3.46/3.85 | as R2 | source review | as R2 | as R2 |
| R19 | "The most recent tagged GitHub release is v3.81.3" | withdrawn | Releases are on GitHub Releases; those since 3.137.1 carry the signed agent packages and `SHA256SUMS`; some versions shipped untagged. | Releases | — | repository setting (release list read 2026-12-29) | [releases](https://github.com/agit8or1/OPNMGR/releases) | each release |
| R20 | "every change is checked by several layers of automated testing, code analysis and security review before it reaches the main branch" | narrowed | Changes reach `main` through a pull request that must pass the required CI checks; no second-person approval is required. | Repository | Limit: required checks are PHP syntax, ShellCheck, Composer validate and audit, Security regression tests, Upgrade from the previous schema; other jobs are not required. | repository setting | rulesets "Require CI on main" and "Protect main" | ruleset change |
| R21 | "Routine security reviews …" | narrowed | Reviews are recorded when they happen (e.g. SECURITY_REVIEW_2026-12-15.md), by the project, partly with AI tools; not independent. | Process | — | documented process | [SECURITY_REVIEW_2026-12-15.md](SECURITY_REVIEW_2026-12-15.md) | next recorded review |
| R22 | "Every PHP and JavaScript dependency is checked against published security advisories on every change and every week." | kept | — | CI | No advisory exception is open since 3.152.0 (the xmlseclibs one is closed, see SSO.md). | source review of the workflow | [audit job][ci-depaudit], [script][dep-audit-script], [OSV][ci-osv], [weekly][ci-schedule] | workflow change |
| R23 | Automated code analysis; "new findings block a change" | kept | — | CI | Limit: baselines of accepted existing findings (Semgrep, ShellCheck). | source review of the workflow | [Semgrep][ci-semgrep], [ShellCheck][ci-shellcheck] | baseline raised |
| R24 | Locked installs, pinned tools and actions, review of added dependencies, SBOM | kept | — | CI | Limit: the dependency review runs on pull requests only; the CI SBOM is an artifact of the run, not attached to releases. | source review of the workflow | [dependency diff][ci-depdiff], [SBOM][ci-sbom], [source evidence][source-evidence] | workflow change |
| R25 | "Automated scans help prevent passwords, API keys … from being committed." | kept | — | CI + GitHub | — | source review; repository setting (secret scanning and push protection enabled) | [Gitleaks][ci-gitleaks] | setting change |
| R26 | Performance tests cap database work | kept | — | CI | — | integration test in CI | `tests/perf_fleet_test.php` | — |
| R27 | "Over a hundred automated test suites" | kept | — | CI | 212 distinct `tests/*.php` paths referenced by `ci.yml` at `abdaa08` (counted by grep). | source review | `ci.yml` | — |
| R28 | "AI-assisted code review … alongside conventional engineering" | kept | — | Process | Limit: AI review is not independent review, and no human approval is enforced (R20). | documented process | [AI-assisted development](#ai-assisted-development) | — |
| R29 | "Ongoing security audits. Routine incremental reviews and periodic comprehensive audits …" | narrowed | "The full CI pipeline and CodeQL run on every change and again weekly; no independent third-party security assessment has been done." | Process | The daily/weekly external reviews in ENGINEERING_STANDARDS.md §8 have no records in the repository. | source review of the workflow | [weekly][ci-schedule] | records of reviews added |
| R30 | Security section: "Secrets, SSH private keys and MFA recovery codes are encrypted at rest" | narrowed | Database secrets encrypted; configuration backups and the manager backup archive are not. | Secrets | as R11 | source review | as R11 | as R11 |
| R31 | "1.9.5 and later are published held and have not yet updated a real firewall that way" | narrowed | Verified self-update recorded once in production (1.9.8 → 1.9.9, 2026-12-23). | Agent update · 1.9.5+ | — | production observation (roadmap `agent.manifest_verify`); integration test in CI | `tests/agent_manifest_verify_test.php`, `tests/agent_update_tar_test.php` | next agent release |
| R32 | "Certificate metadata is collected, never private key material." | narrowed | Certificate monitoring collects metadata only; configuration backups contain the firewall's certificate private keys as stored in its configuration. | Telemetry / backups | — | source review | [backups][backup-storage] | — |
| R33 | Raw shell administrator-only, off unless enabled; role checks; enrolment token; secure defaults; no plaintext fallback | kept | — | 3.80.1+ | Exception: installations that stored `1` keep raw shell. | source review; integration test in CI | [raw][perm-raw], [seed][seed-raw], [claim window][claim-window], [crypto][crypto-encrypt]; `tests/role_gate_test.php` | change to those files |
| R34 | Security assurance badges: "Workflow badges report actual runs, not a guarantee …; source SBOMs and attestations apply to their source snapshot" | kept (moved into Security & Code Quality) | — | CI | — | source review | [source evidence][source-evidence] | — |

## SECURITY.md

| # | Claim (before) | Status | Claim (after) | Component · version · default | Setup · exceptions · limits | Method | Evidence | Retest trigger |
|---|---|---|---|---|---|---|---|---|
| S1 | "You will get an acknowledgement within a few days." | kept | — | Process | No measurement exists. | documented process | — | — |
| S2 | "Supported for security fixes: the current minor release" | narrowed | Newest release only; fixes are not backported. | Process | — | documented process (practice: every fix shipped as a new release) | [advisories](https://github.com/agit8or1/OPNMGR/security/advisories) | policy change |
| S3 | Remediation targets critical 48 h … low 90 days | kept | stated as targets, not guarantees | Process | — | documented process | [ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md) | — |
| S4 | — | new | Confidential triage, coordinated disclosure, fixed-versions table, support lifecycle, how to follow updates | Process | Private reporting enabled (repository setting `private-vulnerability-reporting: enabled`, read 2026-12-29). | repository setting | [report](https://github.com/agit8or1/OPNMGR/security/advisories/new) | advisory published |
| S5 | "The code and its security controls are reviewed routinely, with AI-assisted review …" | narrowed | PRs must pass required checks; no approving review required; AI-assisted review used; no independent assessment known. | Process | — | repository setting | rulesets | ruleset change |
| S6 | Threat model: "Customers … no accounts, no portal and no login." | kept | Kept, with a note that 3.149.0–3.149.1 contained a portal that is retired in the next release. | — | as R1 | source review | as R1 | as R1 |
| S7 | Agent authentication, signature format, upgrade ratchet, modes | kept | — | Agent auth | — | source review; integration test in CI | [agent_auth.php][agent-auth-header], [modes][auth-mode-resolve] | as R2 |
| S8 | Secrets at rest: encrypted list | narrowed | Added: SSH key working copies, configuration backups and the manager backup archive are not encrypted. | Secrets | — | source review | [SSH file][ssh-key-file], [backups][backup-storage], [archive][sysbackup-header] | as R11 |
| S9 | Raw shell "off unless `raw_command_enabled` is set" | narrowed | "off unless `raw_command_mode` is `approved` or `any`" | Commands · 3.83+ | — | source review | [mode][raw-mode-doc] | — |
| S10 | Two-factor `require_mfa_for_admins` on unless stored `0` | kept | — | Auth | Limit: a database error while reading the setting does not force enrolment. | source review; integration test in CI | [check][mfa-required]; `tests/mfa_requirement_test.php` | — |
| S11 | Agent update integrity: "1.9.5 and later are published held … no real firewall …" | narrowed | as R31; the two signing keys are now distinguished | Agent update | — | production observation; source review | [manifest key][manifest-key], [release key][release-wf-key] | as R31 |
| S12 | Customer scope; public API; sessions; deployment hardening | kept | — | various | — | source review; integration test in CI | `tests/scope_api_test.php`, `tests/public_api_test.php`, `tests/session_revocation_test.php` | — |
| S13 | SSO: "Not built: SAML and LDAP" | withdrawn | LDAP and SAML exist since 3.149.0, off by default, CI-tested, not used in production. | SSO · 3.149.0 · off | — | source review; integration test in CI | [SAML][saml-header], [LDAP][ldap-header]; `tests/sso_saml_test.php`, `tests/sso_ldap_test.php` | — |
| S14 | CSP: legacy pages "23 of 103 … keep `'unsafe-inline'`" | narrowed | The legacy list is empty since 3.126.0; every page gets the strict policy. | CSP | — | source review; integration test in CI | [list][csp-legacy]; `tests/deferred_security_ops_test.php` | a page added to the list |
| S15 | Audit log fields and scrubbing | narrowed | Added: kept indefinitely; not tamper-evident. 3.150.0 (unreleased) adds rows that were missing at `abdaa08`: administrator-only page refusals (`authz.denied`, at most once per user and page every ten minutes), refused enrolment-token redemptions (`agent.enrol_refused`, reason and source address, never the token), manager updates (`system.update.start` / `.result`) and manual agent updates outside the rollout stage (`agent.update.held` / `.rollout_override`). | Audit | — | source review | [writer][audit-writer], [scrub][audit-scrub], [pruner skips it][prune-telemetry] | retention added |
| S16 | AI: "The disclosure is shown in the UI and must be acknowledged before AI can be enabled." | kept (not re-verified) | — | AI | — | — | — | next review |
| S17 | Duplicate "## Roles" heading | narrowed | Second one renamed "Role matrix" (the `#roles` anchor still points to the first) | — | — | — | — | — |

## docs/github-about.md

| # | Claim (before) | Status | Claim (after) | Method | Evidence | Retest trigger |
|---|---|---|---|---|---|---|
| G1 | `multi-tenant` topic removed because "the optional customer portal (off by default) gives them a narrow read-only view" | narrowed | Customers have no logins; staff scopes are not tenant isolation; the 3.149.0–3.149.1 portal is retired. | source review | as R1 | as R1 |

## About page (`about.php`)

Not edited in this review: it is application code and changes there go through the integrator. Recommended wording is
for the owner to approve.

| # | Claim (current) | Status | Recommended | Method | Evidence |
|---|---|---|---|---|---|
| A1 | "Security and reliability are built into our development process through routine code reviews, automated security analysis, vulnerability monitoring and continuous testing." | proposed | "… through automated security analysis, vulnerability monitoring and continuous testing on every change, with AI-assisted review." | repository setting | rulesets (no required approving review) |
| A2 | "Routine security audits — Incremental reviews and periodic full audits" | proposed | "Weekly checks — the full automated pipeline runs again every week" | source review | [weekly][ci-schedule] |
| A3 | "AI-assisted code review — Alongside conventional review and analysis" | proposed | "AI-assisted code review — alongside automated analysis" | repository setting | rulesets |
| A4 | Automated security analysis, CVE & dependency monitoring, code quality, credential protection, regression testing, performance | kept | — | source review of the workflow | [CodeQL and CI](https://github.com/agit8or1/OPNMGR/actions), [audit][ci-depaudit], [Gitleaks][ci-gitleaks] |

## docs/SECURITY_CENTER.md

| # | Claim (before) | Status | Claim (after) | Method | Evidence | Retest trigger |
|---|---|---|---|---|---|---|
| C1 | Status table: DNS protection, profiles, exceptions, emergency blocking, exposure, reports "not built"; blocked-connection statistics "not built" | withdrawn | Table lists each area with its version and section; status per item lives in ROADMAP.md | source review | `docs/roadmap.json` items `seccenter.*` | roadmap item change |
| C2 | IP reputation and geo restrictions "lab-gated, simulated and fixture tests only" | narrowed | Lab restriction only for capabilities untested on the platform/version | source review | [gate][lab-gate] | — |
| C3 | IP reputation limits: "Never applied to a real firewall yet." | withdrawn | Validation recorded per item in ROADMAP.md (`seccenter.ip_reputation`: production) | production observation (roadmap) | `docs/roadmap.json` | — |
| C4 | Safety: "Writing is limited to firewalls listed in `policy_apply_lab_firewall_ids` until the platform acceptance tests are recorded." | kept | — (true for capabilities in the `untested` state) | source review | [gate][lab-gate] | — |
| C5 | — | new | Installation posture tab (`security_installation.php`) listed | — | built by a parallel change | integration |

## docs/PHP_SECURITY.md

| # | Claim (before) | Status | Claim (after) | Method | Evidence |
|---|---|---|---|---|---|
| P1 | Auto remediation "hourly … inside `MAINTENANCE_HOURS`" | narrowed | At 20 past every hour; end hour exclusive; wraps past midnight; without a valid `MAINTENANCE_HOURS` line, any hour. | source review | [auto mode][php-remediate-auto], [cron][php-cron] |
| P2 | Upgrades "plus the extension packages OPNManager needs" | narrowed | Fixed list `cli fpm common mysql xml gd curl mbstring intl`; a failed install there is only a warning; `ldap` is the operator's. | source review | `deploy/opnmgr-php-remediate` |
| P3 | Restarts "PHP-FPM and the tunnel daemon" | narrowed | names the unit `opnsense-tunnel-daemon`, only when it exists | source review | `deploy/opnmgr-php-remediate` |
| P4 | Preflight runs "as the checkout's owner" (code comment) | narrowed | runs as the `administrator` account named in the wrapper | source review | `deploy/opnmgr-update-wrapper` |
| P5 | Refuses unsigned APT configuration and held packages; exit codes; web UI never installs packages; deploy override variable | kept | — | source review; integration test in CI | [APT check][php-remediate-apt], [deploy][deploy-phpsec], [sudoers][sudoers]; `tests/php_security_test.php` |

---

## AI-assisted development

What is evidenced about how code reaches `main` (not about how good the review is):

- **Repository rules** (repository setting, read 2026-12-29): ruleset *Protect main* blocks deletion and
  force-pushes; ruleset *Require CI on main* requires a pull request with **0 required approvals** and five required
  status checks (PHP syntax, ShellCheck, Composer validate and audit, Security regression tests, Upgrade from the
  previous schema). Neither ruleset has bypass actors, so administrators are included (since 2026-12-29 per the
  maintainer). **Human review of each pull request is therefore not enforced.**
- **Automated checks** on every push and pull request and weekly: the jobs cited in R22–R27 and CodeQL.
- **Instructions to AI coding agents**: [AGENTS.md](../AGENTS.md) (imported by `CLAUDE.md`) and
  [SECURITY-ASSURANCE.md](../SECURITY-ASSURANCE.md) tell agents to treat AI-generated changes as untrusted until
  reviewed and tested, never to report checks that did not run, and not to weaken gates. These are instructions; there
  is no technical control that tells AI-written commits apart.
- **AI review**: [ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md) §8 lists a daily incremental review by an AI
  tool and weekly comprehensive audits. The repository holds no records of those runs apart from the recorded reviews
  (e.g. SECURITY_REVIEW_2026-12-15.md); they are AI-assisted, not independent.

## Product AI data flows

Separate from development: what the running product sends when an administrator enables AI.

| Item | Fact | Evidence (source review) |
|---|---|---|
| Default | off; report AI summaries off (`report_ai_enabled=0`) | [check][ai-enabled], [seed][seed-ai] |
| Providers | OpenAI, Anthropic, Google, self-hosted Ollama (private network only with `ai_ollama_allow_private`) | [providers][ai-providers], [Ollama][ollama] |
| Sent | firewall rules, interfaces and addresses, NAT, service configuration, hostname and version, redacted log excerpts | [disclosure][ai-disclosure] |
| Not sent | passwords and hashes, private keys and certificate bodies, WireGuard keys, pre-shared keys, bind secrets, SNMP communities, API keys, MFA seeds, authorised SSH keys | [deny list][ai-elements] |
| Redaction | single entry point; a document that fails to parse is not sent; cannot be switched off | [prepare][ai-prepare], [cannot disable][ai-nodisable]; `tests/ai_redaction_test.php` (integration test in CI) |
| Retention at the provider | governed by the provider's terms; OPNManager has no control | — |

## Independent assessment

**None known.** No third-party security assessment, audit or certification of OPNManager exists; reviews so far were
done by the project, partly with AI tools. MSP Zero's overview page says the same
([mspzero.com/security](https://mspzero.com/security), read 2026-12-29).

### Independent assessment scope and retest plan (for the owner)

A proposal, not a commitment. Suggested scope for a first assessment by a qualified independent tester:

1. **Agent trust boundary**: enrolment (token, claim window, enrolment proof), request signing and replay protection,
   key rotation, command delivery, and what a hostile or cloned firewall can do to the manager.
2. **Update chain**: release workflow and the project release key, staging on the manager, manifest signing, the
   agent's verifier and installer, rollback; manual agent updates against the rollout stage (enforced since 3.150.0);
   the manager self-update path (no signature verification today; audited since 3.150.0).
3. **Web application**: authentication, MFA, SSO (OIDC, LDAP, SAML), sessions, CSRF/CSP, role and scope enforcement
   (horizontal and vertical), public API, file downloads (backups), tunnels and the GUI proxy.
4. **Integrations**: inbound webhooks, m0nitor, Agit8or Connect, outbound SSRF guards.
5. **Host deployment**: installer result on Ubuntu 24.04 — sudoers, wrappers, file ownership, nginx rules, secrets at
   rest, backups.

Rules of engagement: a lab manager and lab firewalls only (never customer or production systems); synthetic data; a
fixed commit and release; findings reported privately through the advisory process in SECURITY.md.

Retest: after fixes for every finding rated high or critical; after any change to agent authentication, the update
chain or the permission model; and at least once a year. Publish only the scope, date, tester and a summary the tester
agrees to, after fixes ship.

## Public commitments

Technical parts verified from the source (source review at `abdaa08`; a grep-based review can miss things):

| Commitment | Finding |
|---|---|
| No hard-coded accounts or default passwords | None found. The first administrator is created by `scripts/create_admin.php` or the installer with a password of at least 12 characters [create_admin][no-default-admin]; database credentials come from `.env` [config][config-env]. The login code contains a constant dummy hash used only to equalise timing [dummy hash][dummy-hash]. |
| No hidden administrator access | No authentication bypass or undocumented privileged path was found; every role is in the capability matrix [matrix][perm-matrix]. |
| No undisclosed telemetry | No phone-home to the project author was found. Outbound connections exist and some are on by default (threat feeds, CVE data, geocoding, the GitHub update check when an administrator opens System Updates) [feeds][seed-feeds], [CVE][seed-cve], [geocoding][seed-geocode], [update check][update-check-url]; they are listed in [OUTBOUND_CONNECTIONS.md](OUTBOUND_CONNECTIONS.md). |
| No paywalled security features | Owner-approved README text: "OPNManager itself stays free, MIT-licensed and self-hosted. Nothing in the project requires an engagement, and everything documented here works without one." No licence check or feature gate tied to payment was found. |

### Wording awaiting owner approval

These are business commitments not found in owner-approved repository text. They are **not** published as
commitments; the owner decides whether to adopt them.

- "We do not sell, share or receive data from OPNManager installations." (Technically, the software sends nothing to
  the project; the commitment about the business is the owner's.)
- "OPNManager contains no backdoors and no hidden access for the developer, and never will." (The source review above
  found none; a forward-looking promise is the owner's.)
- "Security features will never be moved behind a paid tier."
- "We credit reporters in the advisory unless they ask not to be credited."

---

## Policy vs practice

Against the MSP Zero policy repository `agit8or1/security-assurance` (SECURITY-STANDARD.md v1.0, RELEASE-REQUIREMENTS.md,
AI-DEVELOPMENT-POLICY.md, VULNERABILITY-MANAGEMENT.md; read 2026-12-29).

| Policy requirement | Practice at `abdaa08` | Gap |
|---|---|---|
| Treat AI-generated code as untrusted until reviewed, tested and scanned | CI tests and scans every change; AGENTS.md instructs agents accordingly | Review by a person is not enforced (0 required approvals) |
| No self-approval represented as independent review | Docs now state reviews are by the project, partly AI-assisted | — |
| Require relevant CI checks on the default branch; disable destructive ref changes | Five required checks; deletion and force-push blocked | CodeQL, Semgrep, OSV and Gitleaks jobs are not in the required set (they run, but a PR could merge if they did not report) — verify job membership |
| Documented sole-maintainer emergency recovery process | Not found in the repository | Missing |
| Threat model per project | SECURITY.md "Threat model" and SECURITY_ARCHITECTURE.md | Abuse-case tests exist for authorisation; no written threat model for integrations beyond source comments |
| Dependencies: purpose, licence, locked, integrity | Lockfiles, dependency diff with licences on PRs, pinned actions by SHA | — |
| Report incomplete scans as unknown | Audit report job states NOT RUN / UNAVAILABLE (ENGINEERING_STANDARDS.md) | — |
| Release evidence: version, SHA, run links, checksums, release-specific SBOM, signatures, verification instructions | Releases carry signed agent records and `SHA256SUMS`; source SBOM and attestation via the source-evidence workflow; RELEASE_VERIFICATION.md (parallel change) | No release-specific SBOM attached to releases; no build-provenance attestation for the agent packages; manager code is not distributed as a signed artifact |
| Block releases on unaccepted critical/high findings, failed tests or failed signature verification | Release workflow stops without the signing key and on verification failure | No automated link between open code-scanning alerts and release publication |
| Scanner exceptions record identifier, scope, owner, compensating measures, expiry, fix plan | CODE_ASSURANCE.md and `osv-scanner.toml` record exceptions with expiry | — |
| Protect release tags; immutable releases when available | Workflow refuses to replace attached assets with different bytes | Tag protection / immutable releases not verified |
| Vulnerability targets 24–48 h critical … 90 days low; targets not guarantees | Same targets, stated as targets | Policy says 24–48 h for critical; project text says 48 h |
| Private reporting; no sensitive details before remediation | Private reporting enabled; neutral commit wording rule | — |
| OWASP ASVS L2 requirement-by-requirement evidence | Not done | Missing |
| OpenSSF Scorecard / Best Practices | Scorecard workflow and badge present | Best Practices self-assessment not found |
| Independent penetration testing requires separate qualified assessment | None performed | See [Independent assessment](#independent-assessment) |

## Unknowns

- R15, R17 and S16 were not re-verified in this review.
- Whether every CI job (CodeQL, Semgrep, OSV, Gitleaks) is effectively blocking depends on required-check membership;
  only the five listed checks are required.
- Retention of data sent to AI providers is outside the product.
- Tag protection and immutable-release settings were not read.

<!-- source-links:start (immutable links to commit abdaa08) -->

[agent-auth-badsig]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L676-L690
[agent-auth-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L10-L41
[ai-disclosure]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L203-L244
[ai-elements]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L35-L56
[ai-enabled]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L183-L193
[ai-nodisable]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L20-L21
[ai-prepare]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_redaction.php#L361
[ai-providers]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/api/ai_scan.php#L438-L452
[apache-hard]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/apache-opnmgr-hardening.conf#L15-L39
[audit-scrub]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/audit.php#L23-L40
[audit-writer]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/audit.php#L155-L200
[auth-mode-default]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth_policy.php#L38-L40
[auth-mode-resolve]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth_policy.php#L79-L124
[backup-storage]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/backup_storage.php#L33-L57
[ci-depaudit]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/ci.yml#L108
[ci-depdiff]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/ci.yml#L304
[ci-gitleaks]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/ci.yml#L202-L251
[ci-osv]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/ci.yml#L311-L325
[ci-sbom]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/ci.yml#L269-L279
[ci-schedule]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/ci.yml#L11-L12
[ci-semgrep]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/ci.yml#L328-L336
[ci-shellcheck]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/ci.yml#L113-L132
[claim-window]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_auth.php#L148-L187
[config-env]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/config.php#L6-L15
[crypto-encrypt]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/crypto.php#L142-L158
[csp-legacy]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/csp.php#L21-L22
[dep-audit-script]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/ci/dependency_audit.php#L3
[deploy-phpsec]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/deploy.sh#L34-L46
[dummy-hash]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L414-L428
[emergency-permanent]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/security/emergency.php#L154
[fleet-ha]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L162-L240
[fleet-rings]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L38-L40
[fleet-tick]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/fleet_updates.php#L749-L814
[lab-gate]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/platform/platform.php#L455-L477
[lab-set]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/platform/platform.php#L120-L143
[ldap-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/sso_ldap.php#L1-L22
[manifest-key]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/release_manifest.php#L45-L63
[mfa-required]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/auth.php#L294-L332
[nginx-hard]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/nginx-opnmgr-hardening.conf#L25-L169
[no-default-admin]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/create_admin.php#L115
[ollama]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/ai_ollama.php#L12-L35
[perm-matrix]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L44-L149
[perm-raw]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/permissions.php#L76
[php-cron]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/opnmanager-php-security.cron#L7
[php-remediate-apt]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/opnmgr-php-remediate#L110-L124
[php-remediate-auto]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/opnmgr-php-remediate#L77-L96
[policy-confirm]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L1159-L1172
[policy-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L3-L35
[policy-rollback]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/deploy.php#L1118-L1130
[prune-telemetry]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/cron/prune_telemetry.php#L85-L110
[queue-audit]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_commands.php#L584
[raw-mode-doc]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/agent_commands.php#L606-L631
[release-wf-key]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/release.yml#L8-L10
[saml-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/sso_saml.php#L1-L20
[scope-null]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/scope.php#L40-L46
[seed-agent-auth]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3926
[seed-ai]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3974
[seed-cve]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3954
[seed-feeds]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3984
[seed-geocode]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3925
[seed-raw]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/database/schema.sql#L3972-L3973
[source-evidence]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/.github/workflows/msz-source-evidence.yml#L24-L68
[ssh-key-file]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_keys.php#L182-L184
[sudoers]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/deploy/sudoers-opnsense-manager#L17-L30
[sysbackup-header]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/system_backup.php#L1-L24
[tunnel-ssh]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/scripts/manage_ssh_tunnel.php#L150-L159
[two-person]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/policy/two_person.php#L16-L32
[update-check-url]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/system_update.php#L52
[vpn-ipsec-ca]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/vpn/ipsec_remote_access.php#L18
[vpn-ovpn-once]: https://github.com/agit8or1/OPNMGR/blob/abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9/inc/vpn/openvpn.php#L137

<!-- source-links:end -->
