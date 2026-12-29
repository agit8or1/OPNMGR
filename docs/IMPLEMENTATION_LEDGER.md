# Implementation ledger: multi-vendor programme and security transparency

Working record for the six-phase multi-vendor programme (staff-only edition) and the security and trust
workstream (S1–S5). It is **not** the roadmap: `docs/roadmap.json` stays authoritative for grades, and every item
below that ships is reconciled there in the same commit. Nothing here is evidence by itself; each "done" row names
the test or run that supports it.

- Started: 2026-12-29 (UTC). Base: `main` at `abdaa08b65b5c0ce3f282d27a4b298d7aed7d7e9` (release v3.149.1).
- Integration branch: `security/transparency-installation-health` (local; not pushed — the instruction set does
  not authorise publishing).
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
| 2026-12-29 | Ledger created; S1–S5 and 1A started as parallel isolated worktrees | (this commit) | — |

## Scope honesty

The programme describes many months of work across 18 platform families, most of which need vendor devices,
accounts or licences that this environment does not have (see "Equipment and access" below). Rows are only marked
done with local evidence. Adapters for vendors without official documentation review and authorised lab responses
stay `not started` or `blocked`; no adapter is written against guessed endpoints, and no parser-only or fixture-only
adapter is counted as a live integration.

## Phase 1 — staff-only transition, pfSense validation, platform generalisation

| ID | Requirement | Existing code / roadmap | Status | Paths | Tests run | Next action |
|---|---|---|---|---|---|---|
| 1A | Retire customer portal and customer logins (no re-enable) | `msp.tenant_logins` (3.149.0, validated in production 2026-12-27); inc/customer_portal.php, portal/, migration 0089 | in progress (workstream E) | — | — | Integrate; migration 0092; rescope trailer |
| 1A-slice | End-to-end read-only slice: OPNsense + pfSense fixture, identity, scope, snapshot, rule explanation, evidence time, denied write | inc/platform/*, inc/rules_viewer.php, tests/platform_test.php | todo | — | — | After 1A |
| 1 | Reconcile pfSense CE claims across README, roadmap, installer, UI | `fleet.pfsense` (lab), `agent.pfsense` (lab, ready), `testing.pfsense_lab` (validation none) — inconsistent: the lab VM (pfSense CE 2.9.2, firewall 12132) is enrolled and validated for 8 capabilities | todo | — | — | Align testing.pfsense_lab with dated lab evidence; Plus = no evidence |
| 2 | Per edition/version capability tracking incl. unsupported states | inc/platform/platform.php `platform_capabilities` | todo | — | — | — |
| 3 | Versioned provider registry, typed non-shell transports, fail closed | inc/platform/adapters.php (shell-oriented) | todo | — | — | — |
| 4 | Four connection paths incl. on-site connector (Linux service, Docker, LXC) | Agents only (path A) | todo; path D needs signing/enrolment design | — | — | — |
| 5 | Normalised snapshot with provenance | inc/platform/config_model.php (config.xml only) | todo | — | — | — |
| 6 | Capability matrix (levels 1–5, per-action grading) | none | todo | — | — | — |
| A | Onboarding wizard + handover/offboarding | none | todo | — | — | — |
| B | Manager recovery readiness + restore rehearsal | `backup.self`; inc/system_backup.php | todo | — | — | — |

## Phase 2 — rule intelligence, lifecycle, WAN service

| ID | Requirement | Existing | Status |
|---|---|---|---|
| 7 | Rule intelligence: counters, windows, coverage | inc/rules_viewer.php (backup data only) | not started |
| 8 | Shadow/duplicate/conflict analysis + dependency graph | none | not started |
| 9 | Preview Optimization | none | not started |
| 10 | Rule ownership, recertification, temporary access | none | not started |
| 11 | Circuit inventory, ISP dashboard, SLA reports | speed tests, latency (inc/reports) | not started |
| 12 | Lifecycle/licence/EoL tracking + capacity forecasts | none | not started |
| C | Incident timeline joining config revisions and events | incident engine | not started |
| D | Configuration ownership (3-way) + change calendar | drift, maintenance windows | not started |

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
| S1 | README Security & Transparency summary, SECURITY.md, architecture, hardening, claims inventory | in progress | A |
| S2 | Release evidence: per-artifact SBOM, checksums, attestations, verification guide; agent update trust tests | in progress | D |
| S3 | Installation posture in the Security Center | in progress | C |
| S4 | Per-check detail, exceptions with expiry, redacted export, audit | in progress | C |
| S5 | trust-v1.json contract, outbound inventory, evidence dashboard, CI drift and destination checks | in progress | B |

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
- Approval to push the integration branch and open a pull request.

## Rollback notes

Until merged, nothing is deployed: discarding the branch is the rollback. Migration-specific notes are added per
migration (0091 installation exceptions, 0092 portal retirement).
