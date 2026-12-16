# Performance and efficiency at fleet scale

Review of 2026-12-15: what OPNManager costs as the fleet grows, measured on a seeded fleet of 1,000 firewalls before
and after the changes it led to. The earlier work (3.94.0: dashboard paging, firewall list, map lookups) is in
[CODE_ASSURANCE.md](CODE_ASSURANCE.md#performance). Roadmap items: `testing.performance`, `vpn.topology_scale`,
`agent.checkin_efficiency`.

## How to measure

```sh
tests/lib/make_test_db.sh opnsense_fw_test_perf
DB_NAME=opnsense_fw_test_perf php tests/lib/seed_perf_fleet.php --firewalls=1000 --customers=100 --hours=24
DB_NAME=opnsense_fw_test_perf php tests/lib/perf_bench.php --repeat=3            # table of every target
DB_NAME=opnsense_fw_test_perf php tests/lib/perf_bench.php --only='security' --sql  # plus repeated statements
```

- **`tests/lib/seed_perf_fleet.php`** fills a test database (it refuses any other) with fake data in reserved ranges
  only: WAN addresses in 198.18.0.0/15 (RFC 2544), peers in the TEST-NETs, IPv6 in 2001:db8::/32, names under
  example.net. Per firewall: the current state a check-in maintains (agent row, 2 gateways, 3 tunnels, 20 services,
  4 certificates, DNS health, package updates, CARP on 10%), tags, history at the agent's cadence (system stats,
  traffic, latency and the per-check-in log line), 90 days of gateway and VPN events, alert incidents, audit entries,
  commands, 14 backups pointing at a real `config.xml` each (one firewall in 50 has none, an upload that never
  arrived), block telemetry, the "standard" security profile assigned to every other customer, and the VPN
  configuration cache as `cron/vpn_topology_refresh.php` leaves it. Users `perf-admin` and `perf-tech` (technician
  scoped to three customers). `--reset` replaces a seed, `--reset-only` removes it.
- **`tests/lib/perf_bench.php`** runs each page, API call, agent check-in and database-only background job through
  `tests/runner.php` with profiling: statements sent on the request's connection (`Questions`), wall time (median of
  `--repeat` runs after a warm-up), peak memory, response size. Pages run as the admin and as the technician. `--sql`
  records every statement's text (`OPNMGR_TEST_PROFILE_SQL=1` makes the runner wrap PDO) and lists the ones a request
  sent five or more times. Background jobs change the state the next request sees, as cron would.
- **Statement counts are exact and repeatable; times are not.** The machine is shared (other jobs ran during the
  measurements, load average 1 to 7), MariaDB runs with the default 128 MB buffer pool against about 600 MB of seeded
  data, and write-heavy jobs swing up to threefold between identical runs (`cron/vpn_topology_refresh.php` took
  4.5 s and 16.9 s with the same code). Where a time matters, the table gives the median of an interleaved A/B on one
  database (old code, new code, three rounds).

**Machine:** QEMU virtual machine, 12 vCPU, 7.8 GB RAM, Ubuntu 24.04, PHP 8.3.6 CLI (no opcache), MariaDB 10.11.14.
**Seed:** 1,000 firewalls, 100 customers, 200 sites; 720,000 rows each in `firewall_system_stats`,
`firewall_traffic_stats`, `firewall_latency` and `system_logs` (one day at 2 minutes); 360,000 rows each in
`firewall_gateway_events` and `firewall_vpn_events`; 20,000 commands, 20,000 audit entries, 14,000 backups,
6,000 incidents. Before: main at 3.122.0 (9248ec7). After: branch `perf/review-2026-12-15`.

## Results

Statements and memory: full benchmark runs on freshly seeded databases. Times: medians of the interleaved A/B on one
database that already had migration 0080's indexes (so they show the code changes only; the indexes are measured
separately below); the check-in with 15 runs per round. The topology rows were timed in process
(`vpn_collect_devices()` then `vpn_build_topology()`), on each run's own database. The alert evaluation's count
varies with the incidents open at the time (18,900 to 22,500 after).

| Request (1,000 firewalls) | Statements before | after | Time before | after | Peak memory before | after |
|---|---:|---:|---:|---:|---:|---:|
| Security Center, admin | 4,519 | 24 | 2,330 ms | 318 ms | 9.8 MB | 9.9 MB |
| Security Center, technician (30 firewalls; times from the full runs) | 164 | 19 | 137 ms | 82 ms | 5.9 MB | 6.0 MB |
| Dashboard page, admin | 95 | 95 | 1,452 ms | 669 ms | 26.9 MB | 17.2 MB |
| Dashboard data, 40 widgets, admin | 218 | 218 | 3,247 ms | 3,394 ms (noise) | 62.8 MB | 29.9 MB |
| Firewall health, admin | 60 | 60 | 506 ms | 464 ms | 17.7 MB | 14.8 MB |
| Agent check-in, full agent 1.9 payload | 82 | 57 | 52.5 ms | 46.8 ms | 2.8 MB | 2.9 MB |
| `cron/evaluate_alerts.php` (every 5 min) | 66,805 | 20,499 | 31.7 s | 13.2 s | 12.1 MB | 10.6 MB |
| `scripts/monitor_agent_health.php` (every 5 min) | 1,005 | 5 | 7.2 s | 0.15 s | 1.7 MB | 1.4 MB |
| `cron/vpn_topology_refresh.php` (every 5 min) | 11,004 | 9,004 | 5.5 s | 4.9 s | 2.9 MB | 2.9 MB |
| VPN topology, whole fleet (in process) | | | 102 s | 56 s | | |
| VPN topology, first 300 firewalls (in process) | | | 9.7 s | 4.9 s | | |

Unchanged and already bounded (statements do not grow with the fleet): firewall list (20), firewall details (81),
incidents (16), alert history (18), health monitor (12), fleet updates (15), bulk operations (18), sites (14),
customers (14), audit log (17), the public API (`/firewalls?limit=200` 8 statements and 26 ms, `/alerts?limit=200`
7 and 18 ms, health 12, vulnerabilities 10; a technician's token adds 1 to 2 for the scope). The public API needed no
change.

### Agent check-in, per check-in and per fleet

Every firewall checks in every 120 seconds, so 1,000 firewalls send 8.3 check-ins a second. A full agent 1.9
check-in (system, traffic and latency stats, WAN interface stats, platform, and health: 2 gateways, 3 tunnels,
20 services, 4 certificates, CPU, DNS, packages) sent 82 statements: 683 a second for the fleet. It now sends 57
(475 a second), and the count no longer depends on how many services, certificates, gateways or tunnels a firewall
reports (`tests/perf_fleet_test.php` checks 5 and 40 services). Time per check-in: 52.5 ms before, 46.8 ms after (median of 45 runs each); most of it is autocommitted writes. Of the 57,
7 read settings one by one and 1 writes a `system_logs` line (see below).

### Indexes (migration 0080)

Measured on the seeded database, the same query with the index ignored and used (second run of each):

| Query | Without | With |
|---|---:|---:|
| Telemetry prune count, `firewall_system_stats` older than 90 days (720,000 rows) | 319 ms | 0.5 ms |
| Telemetry prune count, `firewall_latency` older than 90 days (720,000 rows) | 355 ms | 0.5 ms |
| Gateway flapping, last 24 hours (360,000 events) | 1,115 ms | 43 ms |
| Recurrence check when an incident is raised (8,000 incidents) | 17 ms | 0.4 ms |

`cron/prune_telemetry.php` (report mode) went from 2,003 ms to 1,382 ms; with `--apply` each 5,000-row batch was a
full index read before. An index on `firewall_vpn_events.occurred_at` was measured as well and dropped: its readers
want 15% of the table (the planner scans anyway: 320 ms with or without) or the newest rows by id.

## What changed

- **Security Center** resolved the security profile of each firewall separately: the firewall row, the active
  assignments of its scope chain, the profile list, the firewall's exceptions and each effective revision, five
  statements per firewall. `security_profiles_for_firewalls()` (`inc/security/profiles.php`) reads the profile list,
  every active assignment, the listed firewalls' active exceptions and each revision once, and resolves each firewall
  with the same code (`policy_resolve_rows()`, split out of `policy_resolve_for_firewall()` in
  `inc/policy/assignment.php`). Only the firewalls `exposure_fleet()` returned, already limited to the user's
  customers, are looked up.
- **Alert evaluation** (`cron/evaluate_alerts.php`) called `alert_resolve()` for every healthy object of every
  firewall, each a lookup by dedupe key: 43,000 of the 66,805 statements, nearly all finding nothing. The active keys
  of the firewall being evaluated are now read once (a range on the unique `dedupe_key` index, the same rows
  `alert_resolve()` would find) and `resolve()` skips keys without an active incident; keys raised during the
  evaluation are added. Who owns legacy email is read once per run instead of once per open incident, and the roles
  for "tunnel down" are prefetched in a fixed number of statements instead of collecting each firewall with a tunnel
  that is not up.
- **Agent check-in**: gateways, tunnels, services and certificates are each stored with one multi-row
  `INSERT ... ON DUPLICATE KEY UPDATE` (`health_upsert_rows()` in `inc/firewall_health.php`), in the order reported,
  so an object reported twice still ends with its last values. Transition events and pruning are unchanged.
- **Dashboard**: the newest system-stats sample per firewall came from `MAX(id) ... GROUP BY firewall_id`, which read
  every sample of every firewall (1.2 s at one day kept, and linear in the retention: 90 days would be 65 million
  rows). It is now one index dive per firewall on `(firewall_id, recorded_at)`, newest by time then id, the definition
  `health_ingest_cpu()` already uses (54 ms). The VPN role prefetch kept every firewall's whole decoded configuration
  slice (rules, NAT, routes) in memory at once; it now keeps only the interfaces and VPN sections it reads (66 MB to
  23 MB for 1,000 firewalls, and faster).
- **Agent health monitor**: one query for the fleet's package-check results instead of one per firewall.
- **VPN topology refresh**: a firewall's activity rows are read once instead of once per tunnel.
- **VPN topology matching** (`vpn_match_endpoints()`): only pairs of endpoints of the same protocol that both have a
  configuration are scored (every other pair scores 0, below the suggestion threshold), visited in the original order
  so candidate lists and ties are identical, and each device's addresses are computed once instead of twice per pair.
  The output for the seeded fleet is byte-identical before and after.

Customer scope is unchanged everywhere: the rewritten paths take their firewall lists from the scoped queries they
replaced, and `tests/perf_fleet_test.php` proves that a technician's Security Center lists every firewall of their
customers and none of the other 270, that the batched profile resolution equals the per-firewall one for every
firewall (customer, site and firewall assignments and whole-template exceptions), and that the prefetched VPN roles
equal the per-device ones.

## VPN topology at fleet scale (vpn.topology_scale, 2026-12-16)

The whole-fleet topology compared every pair of endpoints of a protocol (`vpn_match_endpoints()`), looked up every
device's addresses for every unmatched endpoint (`vpn_build_topology()`), and the findings (`vpn_diagnose()`, which
`api/vpn_topology.php` runs on every request) scanned every endpoint of the fleet per WireGuard endpoint, and for the
one-sided key check per matching endpoint once more: cubic when keys repeat, which they do in the seeded fleet
(sanitized exports say "REDACTED").

**Change.** `vpn_match_candidates()` finds the pairs that could score above zero through hash indexes: interface public
key, owned address (WireGuard endpoint host, IPsec gateway, OpenVPN server address), WireGuard tunnel address, IKE
identity, mirrored phase 2 selector, OpenVPN tunnel network (IPv4 and IPv6), and a prefix index for overlapping
OpenVPN networks (a prefix stored under its own and every shorter length, so an overlap is one lookup per stored
length). Every scoring rule of `vpn_pair_score()` needs one of these shared values except the OpenVPN "same transport"
bonus (5 points, below the suggestion threshold of 25 on its own), so no pair that could matter is missed; the pairs
are scored by the unchanged `vpn_pair_score()` in the old visiting order (lower position, then higher), so candidate
lists, ties, links and ambiguous endpoints come out in the same order. An endpoint whose values the index cannot read
(not produced by the endpoint builder: nulls, floats, nested arrays) is compared with every endpoint of its protocol, as
before. Unmatched endpoints look their remote host up in an address-owner map. In the findings, the per-instance
AllowedIPs check and the NAT notes of an overlap read the endpoints of the firewalls concerned, and the one-sided check
lists the endpoints for each pair of key values once. No query and no schema change: statement counts are unchanged.

**Measurements** (same machine and seed as above; 1,000 firewalls, 3,000 endpoints of which 980 WireGuard peers with
a configuration; times in process on serialized devices unless marked, one run each, the machine shared):

| 1,000 firewalls | Before | After |
|---|---:|---:|
| `vpn_build_topology()` | 52.5 s | 0.70 s |
| `vpn_diagnose()` | 689.8 s | 0.19 s |
| Collecting the devices (`vpn_collect_devices()`, 6,000 statements) | 3.2 s | 3.2 s (unchanged) |
| Peak memory, `vpn_build_topology()` | 98.8 MB | 98.9 MB |
| `api/vpn_topology.php`, admin (perf_bench: statements / time / peak memory; before 1 run, after median of 3) | 6,012 / 742.6 s / 118.9 MB | 6,012 / 4.0 s / 118.9 MB |
| `api/vpn_topology.php`, technician (perf_bench, median of 3; before not run, it does the admin's work) | | 6,010 / 3.7 s / 93.5 MB |
| Pairs scored by `vpn_pair_score()` | 479,710 | 0 |

Both admin API responses were 6,990 KB on the same database state (an earlier after-run, an hour before, gave 6,737 KB:
tunnel states depend on the age of the seeded telemetry).

| Smaller fleets | 100 before | after | 300 before | after |
|---|---:|---:|---:|---:|
| `vpn_build_topology()` | 0.55 s | 0.05 s | 5.06 s | 0.19 s |
| `vpn_diagnose()` | 0.50 s | 0.01 s | 12.49 s | 0.18 s |

**Equivalence.** The old code is kept verbatim (renamed) in `tests/lib/vpn_topology_reference.php`. On the seeded
fleets the serialized topology and findings are identical: SHA-1 of the JSON topology `a1197225…` (100), `fff47d43…`
(300) and `0fab2551…` (1,000), of the findings `37b765f0…`, `6e7c471c…` and `cb41141e…`, old and new alike (the
1,000-firewall comparison was run once by hand: it takes about 12 minutes with the old code; 100 and 300 run in
`tests/perf_fleet_test.php`). `tests/vpn_topology_scale_test.php` compares byte for byte on every configuration
fixture, the IPv4, IPv6 and dual-stack diagnostics scenarios, 400 random fleets built from tiny pools of keys, shared NAT
addresses, identities, selectors, tunnel networks and overlapping prefixes (about 28,000 endpoints: 615 matched tunnels,
99 by operators, 16,919 ambiguous endpoints of which 7,374 with tied candidates), 120 fleets of damaged endpoints
(errors included), and a 300-firewall hub-and-spoke fleet of real WireGuard, IPsec and OpenVPN tunnels.

The seeded fleet has no tunnel between managed firewalls (every peer key is "REDACTED" and every endpoint a name), so
it scores no pair at all; the hub-and-spoke fleet is the matching-heavy case: 1,000 firewalls, 900 tunnels, 8,100 pairs
scored (each spoke against the nine tunnel ends of its hub) in 0.47 s, 3,000 firewalls in 1.5 s.

Still per firewall: collecting the devices sends about six statements per firewall (3.2 s at 1,000); it grows
linearly and was left as it is. A technician pays the whole fleet's work, because matching needs every firewall.

## Regression guards

- `tests/perf_fleet_test.php` (CI, after `tests/performance_test.php`): seeds 100 and then 300 firewalls and checks
  that Security Center and the agent health monitor send the same number of statements at both sizes (24 and 5,
  ceilings 40 and 15), that a check-in sends the same number for 5 and 40 services (52, ceiling 65), that the alert
  evaluation stays under 30 statements per firewall (19), that a stopped service still opens and resolves an
  incident, the scope and equivalence checks above, and that migration 0080's indexes exist and serve the prune
  queries. VPN topology (vpn.topology_scale): at 100 and 300 seeded firewalls the topology and findings equal the old
  code byte for byte, the matching work (pairs scored and index lookups, operation counts that cannot flap on a shared
  runner) stays under 6 and 4 per endpoint and is the same per endpoint at both sizes, the same holds for a
  hub-and-spoke fleet of real tunnels at 300 and 1,000 firewalls, and `api/vpn_topology.php` gives a technician
  exactly the firewalls of their customers and an administrator the whole fleet.
- `tests/vpn_topology_scale_test.php` (CI, with the VPN suites): the byte-for-byte comparisons with the old code
  listed above.
- `tests/performance_test.php` (unchanged): dashboard, dashboard data and firewall list at 20 and 200 firewalls, and
  the check-in ceiling.

## Findings not acted on

- **VPN topology was quadratic** (`vpn.topology_scale`): 56 s for 1,000 firewalls after this review, and the findings
  the API adds were cubic (690 s). Done on 2026-12-16 with candidate indexing, see
  [VPN topology at fleet scale](#vpn-topology-at-fleet-scale-vpntopology_scale-2026-12-16). Collecting the devices
  still reads about six rows per firewall (3.2 s at 1,000, linear).
- **Firewalls with no readable backup are collected on every dashboard view.** The role prefetch leaves a firewall
  with backups but no cached configuration to the per-device path, which parses and caches it. When no backup file is
  readable there is nothing to cache, so it costs about six statements and up to 40 ms per such firewall per view
  (20 seeded firewalls: 118 statements, 0.7 s of the dashboard data request). Remembering a failed parse needs a
  schema change; the per-device path is also what fills the cache where the refresh cron is not installed.
- **The dashboard data request is still about 3 s for an administrator at 1,000 firewalls**: besides the item above,
  the two event-history widgets count 14 days of a never-pruned event table (0.35 to 0.6 s each, a full scan at this
  share of the table) and the bandwidth widget ranks the last hour of traffic samples (0.6 s). A technician's request
  is 0.2 to 0.3 s.
- **One `system_logs` row per check-in** (acted on after this review, branch `fix/deferred-security-ops`).
  `agent_checkin.php` logged every successful check-in: 720 rows a day per firewall, 720,000 a day for 1,000, and
  `logs.php` counted a day of them for its pager (0.5 s). It now logs the first check-in, a change of agent version or
  WAN address, a firewall coming back from another status, and otherwise one line per firewall per clock hour
  (`checkin_log_wanted()`, `inc/logging.php`): at most 24 a day per firewall in steady state. The decision reuses the
  firewall row the check-in already read (two more columns), so it adds no statement. Authentication failures and
  everything else security-relevant are logged as before.
- **The alert evaluation is now bound by writes.** Every incident that is still open is raised again on each run:
  `alert_raise()` updates its last-seen time and counter, about 2,500 single-row autocommitted `UPDATE`s plus a
  firewall lookup each at this seed. That is most of the remaining 13 s. Batching them, or one transaction per run,
  changes locking and the incident timeline and needs its own review.
- **Event tables were never pruned** (acted on after this review). `cron/prune_telemetry.php` now prunes
  `firewall_gateway_events` and `firewall_vpn_events` after `event_retention_days` (default 365, never below 7;
  `--event-days=N` overrides), always keeping the newest event of each gateway and each tunnel, which reports read as
  the state at the start of their period. The keep-list is read once per table; `firewall_vpn_events` has no index on
  `occurred_at` (dropped above as useless to its readers), so its prune scans the table once per 5,000-row batch at
  night. Not measured at fleet scale.
- **Hourly and six-hourly jobs are per firewall by nature.** `cron/policy_compliance.php` (6,003 statements, 4 s,
  parses each firewall's latest backup) and `cron/exposure_assess.php` (13,970 statements, 7 s) do real work per
  firewall; at their cadence that is acceptable. They could reuse `security_profiles_for_firewalls()`.
- **Settings are read one by one** (7 `SELECT value FROM settings WHERE name = ?` per check-in, about 2,500 per
  evaluation run in `send_email_alert()`). A per-request settings cache would remove them, but several pages save a
  setting and read it back in the same request; it needs care.
- **Telemetry retention scheduling.** This review said it was not scheduled on the maintainer's installation; the
  roadmap (`install.cron`) records it added to the www-data crontab on 2026-12-12 and CODE_ASSURANCE.md ("Remaining
  exceptions") as checked there on 2026-12-15, so this line was out of date. The branch that added event retention did
  not inspect the host. `deploy/opnmanager.cron` has carried
  the daily `--apply` line since 3.82.0 (now pinned by `tests/deferred_security_ops_test.php`); a host crontab is
  updated from it by hand. Where that line runs, the event-table retention above needs no crontab change.

## Agent side (agent 1.9.8, measured against stubbed FreeBSD tools)

Roadmap `agent.checkin_efficiency`. No firewall was touched: the figures come from running the agent's real check-in
loop (`agent.sh` and `health_collect.py`, unmodified except for their fixed paths) on Linux under dash, the closest
shell to FreeBSD's `/bin/sh`, with every FreeBSD tool stubbed and every other command wrapped so that each start is
logged (`tests/lib/agent_harness.php`). The fixture is one WAN and one LAN interface, a CARP VIP, one certificate, two
services, one gateway, no OpenVPN or IPsec, API credentials held and a release key pinned (the steady state of an
enrolled 1.9.5+ agent). On a real firewall the absolute numbers differ with the configuration; the comparison holds.

```sh
php tests/lib/agent_harness.php plugin/os-opnmanager-agent/src/opnsense/scripts/OPNsense/OPNManagerAgent 3   # JSON
DB_NAME=opnsense_fw_test php tests/agent_checkin_efficiency_test.php   # asserts the ceilings below (CI)
```

| Per check-in (every 120 s) | 1.9.7 | 1.9.8 |
|---|---:|---:|
| Commands started (steady state, logged by the stubs) | 243 | 30 |
| Python interpreters (`python3` + `configctl`, a Python program on OPNsense) | 12 | 5 |
| All processes created, subshells included (`strace -f`, fork/vfork/clone; includes the stubs' own) | 470 | 72 |
| `ifconfig` / `netstat` / `sysctl` runs | 9 / 11 / 8 | 2 / 4 / 2 |
| `opnsense-update -c` (fetches update metadata over the network) | every check-in | first check-in, then hourly |
| `pkg upgrade -n` from `agent.sh` | when no core update was found (every check-in here) | never |
| Pings | 9 (3 to the manager, 3 to 8.8.8.8, 3 to 1.1.1.1, one after the other) | 3 to the manager; the third parties only when the manager does not answer ICMP (then in parallel) |
| `openssl x509` per certificate | every check-in | when `config.xml` changed |
| `config.xml` reads (`xml`/`xmllint`/`grep`) | 8 to 9 | when `config.xml` changed, or every 10 minutes |
| First check-in after start (commands) | 276 | 84 |
| Wall time, steady check-in, stubs (instant pings, no network) | 2.06 s (median; rounds 1.1, 2.1, 9.5 s on a loaded host) | 0.31 s (0.31, 0.31, 0.32 s) |

The wall time against stubs leaves out what dominated on a firewall: nine pings at one-second intervals, one target
after another (about 6 s), and `opnsense-update -c` on every check-in (a network fetch). 1.9.8 sends three pings
(about 2 s) and checks for updates hourly. The 4,320 echo requests a day (180 an hour) per firewall to 8.8.8.8 and
1.1.1.1 are no longer sent while the manager answers ping.

What changed in the agent:

- **One snapshot per check-in.** `ifconfig`, `netstat -rn` and `netstat -ibn` run once; system information, traffic
  and WAN interface statistics are parsed from that snapshot by one `awk` each instead of a `grep | awk` pipeline per
  value. The memory and load figures come from one `sysctl` (names printed with the values, so a missing OID cannot
  shift the others), the disk figures from one `df`. Payload sections are appended with shell parameter expansion
  instead of an `echo | sed` per section.
- **Configuration and derived values are cached by their source.** `config.xml` is read again when it is newer than
  the stamp written before the last read, or after ten minutes (a save in the same second as a read on a file system
  with one-second timestamps); the WAN interfaces and groups, the host name and the configuration version are read
  with it. The OPNsense version is read when its version file changes (or hourly). The platform block is rebuilt when
  `config.xml`, the package database or the version file is newer than its cache, or hourly, and still sent every
  check-in. The pinned release key's id is computed once per key.
- **Update check hourly.** The result of `opnsense-update -c` is cached for an hour with the OPNsense version it was
  made for, so a changed version or an update requested by the manager is checked again at the next check-in. The
  fallback reads the package list `health_collect.py` already refreshes in the background (at most every six hours)
  instead of running `pkg upgrade -n`. Every check-in still sends `updates_available` and `available_version`, plus
  `updates_checked_at`, the time of the check.
- **Latency.** The manager stores one value per check-in, `latency_stats.average_latency`, the round trip to the
  manager (`agent_checkin.php` -> `firewall_latency`; nothing reads the other targets). Only the manager is pinged;
  8.8.8.8 and 1.1.1.1 are the fallback when it does not answer, as their average always was (truncated to two
  decimals, as `bc` did). Their fields are sent only when measured.
- **One parse of the manager's response** (it took five to eight Python interpreters) and **one Python process per
  signature** (nonce, time stamp, body hash and HMAC; it was `date`, `head`, `od`, `tr`, `openssl`, `cut` and
  Python). Log lines no longer check the log size twice each (once per check-in) and only run `tr` when a message
  contains a newline, carriage return or tab.
- **`health_collect.py`**: certificate metadata, the HA peer and which VPN types are configured are cached by
  `config.xml`'s inode, size and modification time, so `openssl` runs only after a configuration change and
  `config.xml` is parsed at most once per run; `configctl openvpn connections` and `configctl ipsec status` (and
  `swanctl`) are skipped when `config.xml` provably has no OpenVPN instance or server/client, or no IPsec phase 1 or
  connection (anything unexpected counts as configured); the core count is kept with the CPU sample.

Payload compatibility: every field 1.9.7 sent is still sent with the same content in the fixture (compared field by
field; the differences are the agent version, `updates_checked_at` and the unmeasured latency targets). The manager
accepts 1.9.7 payloads unchanged. A check-in that carries no update information (the plugin's one-shot
`checkin.sh`, the pfSense agent) no longer records "no updates" once the five-hour window has passed: the stored
values and `last_update_check` are kept, and with `updates_checked_at` the manager records the agent's check time
(clamped to the last week, never in the future). Sections a check-in does not carry (health sections, statistics)
keep their last state and time; `tests/agent_checkin_efficiency_test.php` checks that the alert evaluation opens
nothing for such a check-in, with every condition enabled for the firewall and a stopped service as the control.

Not done, and why:

- **Sending unchanged sections only when they change** (certificates, services, platform packages). The manager
  treats an absent section as "unknown, keep the last state" already, but the platform block feeds detection on every
  check-in (`platform_detect()` falls back to the newest backup when it is missing) and the network saving is small
  next to the process count. Left for a change that also adds explicit "unchanged" markers.
- **Compressing the body** needs a decompression path in `agent_checkin.php` and its signature check.
- **Talking to configd directly** instead of through `configctl` would remove two more Python interpreters per
  check-in, but the socket protocol would have to be validated on OPNsense first.
- **`ipv6_address` keeps the 1.9.7 rule** that skips any address containing `::1` (so `2001:db8::10` is skipped in
  favour of the link-local address). Changing it changes what the fleet view shows; it is a separate fix.

Needs a real firewall before promotion: the cached values against a configuration saved from the GUI (mtime, inode),
`sysctl` with several names on the target FreeBSD, `xmllint` or `xml` as the configuration reader (the stubs have
neither, so the `grep` fallback ran), the OpenVPN/IPsec presence check on configurations that have them, and a
measured check-in (`truss -f` or process accounting) on fw-class hardware.
