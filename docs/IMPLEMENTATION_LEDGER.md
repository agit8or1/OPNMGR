# Implementation ledger: multi-vendor programme and security transparency

Working record for the six-phase multi-vendor programme (staff-only edition) and the security and trust
workstream (S1–S5). It is **not** the roadmap: `docs/roadmap.json` stays authoritative for grades, and every item
below that ships is reconciled there in the same commit. Nothing here is evidence by itself; each "done" row names
the test or run that supports it.

- Started: 2026-12-29 (UTC). Base: `main` at `abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9` (release v3.149.1).
- Integration branch: `security/transparency-installation-health` (pushed as draft PR #191 on the
  owner's go-ahead, 2026-12-29; nothing merged, released or deployed).
- Status words: `todo`, `in progress`, `done (local)` = committed and tested locally, hosted CI not yet run,
  `blocked` = needs a named resource, `not started`.

## Resume instructions

1. `git -C /home/administrator/opnsense checkout security/transparency-installation-health && git log --oneline main..`
2. Read this file top to bottom, then `git diff main --stat`.
3. Re-run the "verify" command of the last `done (local)` row before continuing.
4. Continue at the first row that is `todo` or `in progress` in phase order.

## Checkpoints

| Date (UTC) | Checkpoint | Commit | Verified by |
|---|---|---|---|
| 2026-12-29 | Ledger created; S1–S5 and 1A started as parallel isolated worktrees | 7c7f5bc | — |
| 2026-12-29 | S1–S5, 1A, items 3/5/6 and the read-only slice merged; version 3.150.0; roadmap reconciled (172 current items) | c75490b | all 214 CI suites locally (see "Local verification") |
| 2026-12-30 | Phase 2 items 7–12, C and D merged (workstreams K, L, M, N; migrations 0096–0099); 185 current items | f564a77 and the commit after it | 227 CI suites locally on six databases: 222 passed at once; job_outcome, referenced_files and manager_recovery pass in a clean clone with a rehearsal database; coverage_runner needs pcov and agent_checkin_efficiency is distorted by this session's rm wrapper, both left to hosted CI |

## Scope honesty

The programme describes many months of work across 18 platform families, most of which need vendor devices,
accounts or licences that this environment does not have (see "Equipment and access" below). Rows are only marked
done with local evidence. Adapters for vendors without official documentation review and authorised lab responses
stay `not started` or `blocked`; no adapter is written against guessed endpoints, and no parser-only or fixture-only
adapter is counted as a live integration.

## Local verification (2026-12-29, branch at c75490b)

- All 214 suites wired in ci.yml ran on disposable databases: 209 passed outright; injection_guard found
  unparameterised queries in the new posture checks (fixed in b24bfdb, now 6/0); clean_install_enrollment (44/0) and
  installer_db (31/0) pass with their own database names; coverage_runner needs pcov (not installed here);
  job_outcome failed only because it scanned agent worktree copies (removed).
- After the last merges: provider_registry 113, provider_snapshot 49, readonly_slice 41, public_api 368, role_gate 357,
  customer_portal_retired 112, installation_posture 80, trust_contract 141, dev_status 76, quality_program 72, all 0 failed.
- PHPStan no errors; quality metrics at or under baseline; gitleaks no leaks on main..HEAD; check_versions agrees.
- Not run locally: Semgrep, OSV-Scanner, CodeQL, actionlint on the final tree, hosted CI. Nothing pushed.

## Phase 1 — staff-only transition, pfSense validation, platform generalisation

| ID | Requirement | Existing code / roadmap | Status | Paths | Tests run | Next action |
|---|---|---|---|---|---|---|
| 1A | Retire customer portal and customer logins (no re-enable) | `msp.tenant_logins` rescoped to future (retired) | done (local) | inc/staff_roles.php, inc/bootstrap.php, inc/auth.php, inc/sso_accounts.php, inc/public_api.php, users.php, customer_report.php, portal/*.php (404 stubs), migration 0092, scripts/retire_customer_portal.php, docs/CUSTOMER_PORTAL.md, docs/UPGRADING.md | tests/customer_portal_retired_test.php 112/0; role_gate, sso_*, report_*, connect_*, public_api pass | Run on production only after owner approval; check dry-run output first |
| 1A-slice | End-to-end read-only slice: OPNsense + pfSense fixture, identity, scope, snapshot, rule explanation, evidence time, denied write | `testing.readonly_slice` | done (local, simulated) | tests/readonly_slice_test.php | 41/0 | Replace synthetic pfSense fixture with a sanitised lab VM export |
| 1 | Reconcile pfSense CE claims across README, roadmap, installer, UI | `fleet.pfsense` (lab), `agent.pfsense` (lab, ready), `testing.pfsense_lab` (validation none) — inconsistent: the lab VM (pfSense CE 2.9.2, firewall 12132) is enrolled and validated for 8 capabilities | done (local) | README.md, scripts/dev_status.php, docs/AGENT_AUTH_MIGRATION.md, roadmap notes | dev_status 76/0, pfsense_install 122/0 | Re-check when Plus or hardware evidence exists |
| 2 | Per edition/version capability tracking incl. unsupported states | inc/platform/platform.php `platform_capabilities` | todo | — | — | — |
| 3 | Versioned provider registry, typed non-shell transports, fail closed | `providers.registry` | done (local) for the two agent providers; no vendor transports | inc/providers/contract.php, registry.php; platform_action_verdict / platform_delivery_verdict | provider_registry 113/0, readonly_slice 41/0, platform 115/0 | Add a vendor transport only with item 13 evidence |
| 4 | Four connection paths incl. on-site connector (Linux service, Docker, LXC) | Agents only (path A) | todo; path D needs signing/enrolment design | — | — | — |
| 5 | Normalised snapshot with provenance | `providers.snapshot` (substantial) | partial | inc/providers/snapshot.php | provider_snapshot 49/0 | Page/API consumer; full VPN detail; sanitised real backup fixture |
| 6 | Capability matrix (levels 1–5, per-action grading) | `providers.capability_matrix` | done (local) for OPNsense, pfSense CE, pfSense Plus (unknown) | inc/providers/capabilities.php, capabilities.php, firewall_details.php card, GET /api/v1/capabilities, docs/CAPABILITY_MATRIX.md | provider_registry, public_api 368/0 | Onboarding and fleet views; add families as adapters land |
| A | Onboarding wizard + handover/offboarding | `msp.onboarding`, `msp.offboarding` | done (local) | onboarding.php, offboarding.php, inc/onboarding*.php, inc/offboarding.php, inc/agent_auth.php, migration 0095, docs/ONBOARDING.md | onboarding 93/0, offboarding 57/0 | Close open SSH tunnels on offboarding; page to re-enable an agent |
| B | Manager recovery readiness + restore rehearsal | `backup.self`; inc/system_backup.php | done (local, test databases only) | inc/instance_control.php (pause + dispatch lease), inc/manager_recovery.php, inc/manager_offhost.php, manager_recovery.php, cron/manager_offhost_copy.php, scripts/manager_offhost.php, scripts/manager_restore_rehearsal.php, scripts/lib/rehearsal_child.php, migration 0094, docs/MANAGER_RECOVERY.md; gates in cron_run_begin, agent_checkin.php, api/check_updater_commands.php, SMTP, alert e-mail, Pushover, integration HTTP/worker, connect_http | tests/manager_recovery_test.php 99/0 (rehearsal 2.5–3.0 s on a test DB); system_backup 34/0 | Owner: rehearse a real off-host copy of production into a test database; then record validation in backup.self |

## Phase 2 — rule intelligence, lifecycle, WAN service

| ID | Requirement | Existing | Status |
|---|---|---|---|
| 7 | Rule intelligence: counters, windows, coverage | inc/rules_viewer.php (backup data only) | done (local, simulated): inc/rule_usage.php, migration 0096, check-in ingestion, collectors in both agents written but NOT released; tests/rule_usage_test.php (workstream K) |
| 8 | Shadow/duplicate/conflict analysis + dependency graph | none | done (local, synthetic fixtures): inc/rule_analysis.php, rule_analysis.php; tests/rule_analysis_test.php (workstream K) |
| 9 | Preview Optimization | none | done (local, simulated): inc/rule_optimization.php, disable plans through inc/policy/deploy.php, deletion as a later plan, suppressions; tests/rule_analysis_test.php (workstream K) |
| 10 | Rule ownership, recertification, temporary access | none (proposed item `policy.rule_lifecycle`) | done (local, simulated agent; no real firewall run): inc/rule_lifecycle.php, inc/rule_access.php, rule_lifecycle.php, rules.php Ownership column, cron/rule_lifecycle.php, migration 0097, docs/RULE_LIFECYCLE.md; tests/rule_lifecycle_test.php 93/0. Last observed use reads item 7 counters (`rule_intel_last_use()`) |
| 11 | Circuit inventory, ISP dashboard, SLA reports | speed tests, latency (inc/reports) | done (local): circuits.php, circuit.php, circuit_report.php, inc/circuits/*, migration 0098, docs/CIRCUITS.md; tests/circuits_test.php 92/0; roadmap items proposed (circuits.inventory, circuits.sla_reports), not yet in docs/roadmap.json |
| 12 | Lifecycle/licence/EoL tracking + capacity forecasts | none | done (local): lifecycle.php, inc/lifecycle.php, inc/capacity.php, migration 0098, docs/LIFECYCLE_CAPACITY.md; tests/lifecycle_capacity_test.php 40/0; no vendor dates shipped; state table not collected; roadmap item proposed (lifecycle.capacity) |
| C | Incident timeline joining config revisions and events | incident engine | done (local, simulated): incident_timeline.php, inc/incident_timeline.php, firewalls.upstream_provider (0099); tests/incident_timeline_test.php 42/0; no circuit inventory, so grouping uses a staff provider label or the gateway address |
| D | Configuration ownership (3-way) + change calendar | drift, maintenance windows | done (local, simulated): config_ownership.php, change_calendar.php, inc/change_ownership.php, inc/change_calendar.php, hooks in inc/policy/deploy.php and inc/backup_storage.php, migration 0099; tests/change_ownership_test.php 89/0; revert is a draft only; window updates and emergency blocks do not consult freezes |

## Phase 3 — first four read-only vendor integrations

| ID | Requirement | Status | Dependency |
|---|---|---|---|
| 13-MikroTik | RouterOS v7 REST read-only | blocked for live; fixtures need official doc review | CHR VM on Proxmox (user) |
| 13-UniFi | Official Network integration API | blocked | UniFi console + API key (user) |
| 13-FortiGate | FortiOS REST read-only | blocked | FortiGate VM + licence (user) |
| 13-Meraki | Dashboard API | blocked | Meraki org + API key (user) |
| 14 | Opt-in inventory, workers, fairness, cursor resume | not started | — |
| E | Integration credential health, adapter contract versioning | not started | — |

## Phase 4 — simulation, application definitions, logs, troubleshooting

| ID | Requirement | Status |
|---|---|---|
| 15 | Config sandbox + traffic simulator | not started |
| 16 | Network-wide map | not started (extends `vpn.topology`) |
| 17 | Application catalog | not started |
| 18 | Central log search | not started |
| 19 | m0nitor shared mapping component | not started (inspect agit8or1/m0nitor licence first) |
| 20 | AI troubleshooting with evidence | not started (extends `ai.*`) |
| F | Business connectivity tests | not started |
| G | Address planning / overlap | not started |

## Phase 5 — controlled multi-vendor management, migration, recovery

| ID | Requirement | Status |
|---|---|---|
| 21 | Portable policy intent | not started |
| 22 | Vendor writes via common planner | not started; no vendor writes without lab validation |
| 23 | Migration wizard (7 directions) | not started |
| 24 | Replacement wizard + DR drills | not started |
| 25 | Compliance baselines, staff-only reports | not started |
| H | Change impact limits, global pause | not started (inc/policy/deploy.php has locks, approval hash, rollback) |
| I | Staff change requests, short-lived elevation | not started |

## Phase 6 — vendor expansion and MSP experience

| ID | Requirement | Status |
|---|---|---|
| 26 | Sophos, SonicWall, WatchGuard, PAN-OS, Proxmox FW, VyOS, OpenWrt, Cisco ASA, Juniper SRX, Check Point, nftables | not started; each needs official docs + test access |
| 27 | Single fleet view, docs, coverage table | not started |
| J | Daily operations queue | not started |
| K | Public API parity | not started (inc/public_api.php, docs/api/openapi.yaml exist) |
| L | Sizing profiles and cost bounds | not started (measured figures only) |

## Cross-cutting

| ID | Requirement | Status |
|---|---|---|
| 28 | Security and operational integrity | applied per change |
| 29 | Quality gates, roadmap reconciliation | applied per change |
| 30 | Final acceptance and handoff | not started |

## Security and trust workstream

| ID | Requirement | Status | Workstream |
|---|---|---|---|
| S1 | README Security & Transparency summary, SECURITY.md, architecture, hardening, claims inventory | done (local) | A |
| S2 | Release evidence: per-artifact SBOM, checksums, attestations, verification guide; agent update trust tests | done (local); release steps not yet executed | D |
| S3 | Installation posture in the Security Center | done (local) | C |
| S4 | Per-check detail, exceptions with expiry, redacted export, audit | done (local) | C |
| S5 | trust-v1.json contract, outbound inventory, evidence dashboard, CI drift and destination checks | done (local) | B |

## Platform and edition targets (18) and migration directions (7)

| Target | Status | Evidence | Dependency |
|---|---|---|---|
| OPNsense (agent) | supported | production (2 firewalls) | — |
| pfSense CE (agent) | lab | lab VM CE 2.9.2 (fw 12132), roadmap `agent.pfsense` | — |
| pfSense Plus | no evidence | — | Plus instance (user) |
| MikroTik RouterOS 7 | not started | — | CHR VM |
| UniFi | not started | — | console + key |
| FortiGate | not started | — | VM + licence |
| Cisco Meraki MX | not started | — | org + key |
| Sophos Firewall | not started | — | VM + licence |
| SonicWall SonicOS | not started | — | device or VM + licence |
| WatchGuard Firebox | not started | — | device or FireboxV |
| Palo Alto PAN-OS | not started | — | VM-Series + licence |
| Proxmox Firewall | not started | — | Proxmox API token (user has Proxmox) |
| VyOS | not started | — | VyOS VM |
| OpenWrt | not started | — | OpenWrt VM |
| Cisco ASA | not started (import only planned) | — | sanitized config exports |
| Juniper SRX | not started | — | vSRX + licence |
| Check Point | not started | — | management server + licence |
| Linux nftables | not started | — | disposable Linux VM |

Migration directions: pfSense→OPNsense, OPNsense→pfSense, FortiGate→OPNsense, SonicWall→OPNsense,
MikroTik→OPNsense, Cisco ASA→OPNsense, Sophos→OPNsense — all `not started`.

## Equipment and access needed (owner)

- pfSense Plus instance; OPNsense test VM test1 (promised); CARP pair.
- Per vendor: a lab device/VM or sanitized exports, and a read-only API credential.

## Rollback notes

Until merged, nothing is deployed: discarding the branch is the rollback. Migration-specific notes are added per
migration (0091 installation exceptions, 0092 portal retirement, 0094 manager recovery: drop table
manager_instance_lease and the scheduled_tasks row manager_offhost_copy; settings rows instance_paused*, offhost_* and
recovery_canary* may be deleted; with the code rolled back nothing reads them; 0097 rule lifecycle: drop rule_metadata,
rule_metadata_history, rule_reviews, rule_access_grants and the scheduled_tasks row rule_lifecycle, after removing any
still-active temporary access through a removal deployment (docs/RULE_LIFECYCLE.md); 0098 circuits and lifecycle: drop circuits, circuit_links, circuit_test_log, circuit_reports, firewall_wan_ip_events, firewall_lifecycle, lifecycle_dates and lifecycle_catalog; alert policies and incidents of types circuit.outage / lifecycle.expiring may be deleted; 0099 incident timeline and change
ownership: drop config_ownership_decisions, change_freezes, change_overrides and firewalls.upstream_provider).
