# Circuits, ISP dashboard and dispute reports

WAN circuit inventory per customer and site, a per-circuit ISP dashboard built from data OPNManager already collects, an
SLA availability calculation with every step shown, an ISP dispute report (HTML and CSV), one incident per carrier outage
routed through the existing integrations (including ClientSt0r ticket sync), and a consent/budget policy for bandwidth
tests. Staff only, within staff customer scope. Since 3.151.0 (unreleased).

Pages: `circuits.php` (inventory, add), `circuit.php?id=N` (dashboard, links, policy, reports), `circuit_report.php`
(report preview and kept downloads). Code: `inc/circuits/*.php`. Migration: `0098_circuits_lifecycle.sql`.
Tests: `tests/circuits_test.php`.

## Permissions and scope

| Capability | Allows |
|---|---|
| `circuit.view` (all roles) | inventory, dashboard, report preview and kept-report downloads for customers in scope |
| `circuit.manage` (admin, technician) | create, edit, retire circuits; link firewalls; test policy; keep dispute reports |

A circuit belongs to one customer (and optionally one of that customer's sites). Out-of-scope circuits answer 404, like
missing ones. A link may only name a firewall of the circuit's own customer, so a circuit can never pull another
customer's telemetry into its dashboard, report or correlation. Every change is audited (`circuit.*`).

## Inventory

Provider, account / circuit reference (not a credential), provider contact, site, firewall WAN interface and gateway per
link (an HA pair has one link per member), plan download / upload speed, recurring monthly cost and ISO currency,
contract start / end, SLA terms (availability %, measurement window month / quarter / year, minimum outage length the
contract counts, exclusion wording). Nothing is fetched from a provider.

## Classification of time

Inputs, all already stored: check-in heartbeats (`firewall_system_stats`, `firewall_latency`, `agent_checkins`), gateway
transitions with latency and loss (`firewall_gateway_events`), maintenance windows, `firewall.offline` incidents.
Each second of the period is in exactly one class, in this precedence:

1. **Manager / probe gap**: no check-in from any firewall for longer than `T_mgr` with at least two firewalls reporting
   (`report_manager_gaps()`, the same rule as customer reports). Never blamed on the carrier.
2. **Planned maintenance**: unhealthy time inside a maintenance window for a linked firewall, its site or customer.
3. **Device outage**: every linked firewall silent for at least `T_out` while the manager was alive (the customer-report
   "confirmed outage").
4. **Probable carrier failure**: the mapped gateway was down on every linked firewall that was still checking in (so the
   firewall reached the manager over another path). Labelled *probable*: the gateway monitor pings a monitor address.
5. **Degraded**: gateway loss or delay while checking in (counted as available).
6. **Up**, 7. **Unknown** (no data, before enrolment, no gateway evidence).

Without a mapped gateway, carrier failures cannot be detected and the dashboard and report say so.

## SLA math

```
excluded      = manager gap + planned maintenance + device outage + unknown + carrier outages shorter than the contract minimum
measurable    = period - excluded
downtime      = probable carrier failure - short outages
availability  = (measurable - downtime) / measurable            n/a when measurable = 0
allowed       = floor(measurable x (100 - SLA%) / 100)          integer parts-per-million, no float rounding
breach        = downtime > allowed (exactly: availability < SLA%)
worst case    = availability if every device outage were the carrier (single WAN path ambiguity)
```

Periods are computed in the site time zone (else the customer's, else UTC) with `DateTimeImmutable`, so a month across a
DST change has its true length (March 2026 in New York: 743 hours). Example from the tests: 30 days, one 90-minute
outage, 99.9 % SLA: measurable 2,592,000 s, downtime 5,400 s, availability 99.7917 %, allowed 2,592 s, shortfall 2,808 s.

## Dashboard (`circuit.php`)

Current state (from current gateway status and check-in freshness), availability for the SLA window to date, carrier
downtime, failovers (gateway down while the firewall kept reporting), monitoring coverage; outage timeline; latency
(agent average WAN latency of the linked firewalls, bucketed); speed tests against the plan (with jitter and loss per
test); public IP changes; incidents with their ticket reference and synced ticket state; correlation with the same
provider inside the same customer. Charts use the vendored Chart.js (`assets/js/circuits.js`) and every chart has a table.

Public IP changes are recorded at check-in from 3.151.0 on (`firewall_wan_ip_events`, written by `agent_checkin.php`
when the reported WAN address changes; pruned like gateway events). Earlier changes were not kept.

## Correlation

* Within one customer: times when two or more of that customer's circuits of the same provider (name compared case- and
  punctuation-insensitively) had a probable carrier failure at once, naming those circuits.
* Across customers: only for staff with all-customer scope, as anonymised counts per provider (windows, number of
  customers, number of circuits, total time). No customer, site or circuit is named, and a scoped user gets nothing.

## Dispute report

`circuit_report.php?id=N&preset=last_month|custom&from=&to=&fmt=html|csv` builds a report from current data. *Keep*
(circuit.manage) stores the HTML and CSV with SHA-256 through the customer-report file store (exclusive create,
read-only, re-hashed on every download; a mismatch is refused and audited). Contents: contract and SLA terms, verdict,
downtime math table and formula, each counted outage with UTC and local start/end and raw sample references
(`firewall_gateway_events #id`, `firewall_system_stats #first-#last` check-ins during the outage), excluded short
outages, other classified time, maintenance windows, speed tests (`bandwidth_tests #id`), public IP changes, incidents and
tickets, an uncertainty statement, sources and the snapshot hash. The HTML has no script and is served with a CSP that
allows none.

## Incidents and tickets

`circuit.outage` (critical) is raised through `alert_raise()` on the circuit's primary firewall with object key
`circuit:<id>`, by `cron/evaluate_alerts.php` (skipped in `--dry-run`, because it advances an outage state kept on the
circuit row). It is **opt-in**: an alert policy row for `circuit.outage` with a threshold in minutes (how long the
failure must last; 0 = at once). One incident per outage: when the gateway recovers the incident stays open for the
hold-down `circuit_flap_hold_seconds` (default 600); losing it again inside the hold-down counts a reconnect on the same
incident (`metadata.reconnects`, and every evaluation while down is a sighting in `occurrence_count`); only a recovery
that lasts the whole hold-down resolves it. A firewall that stops checking in neither resolves nor raises (held).

Tickets: nothing new. The incident engine emits `incident.opened` / `incident.resolved` to the integrations outbox, and
existing routes deliver them (ClientSt0r profile type `connectivity / isp_outage`); ticket links and inbound ticket
status sync (`integration_ticket_links`) work as for any other incident, and the dashboard shows the linked ticket.

## Bandwidth tests

The existing scheduling is unchanged (`api/schedule_speedtest.php`, on-demand buttons, test sites). Every path queues
through `speedtest_queue()`, which now asks `circuit_test_gate()` first. For a firewall linked to an active circuit, a
test is refused unless, for every such circuit: consent is recorded; the local time is inside the test window (a window
may cross midnight; its day is the day it opened); fewer than the concurrency limit of speed tests are in flight across
the circuit's firewalls; and the estimated volume fits in what is left of the monthly budget (local calendar month).
Volume = (download + upload Mbps) x seconds per direction / 8; used = completed tests this month plus an estimate for each
test in flight; the estimate uses the plan speeds, else the fastest of the last five results, else the test is refused.
Every decision is logged in `circuit_test_log` and shown on the dashboard. A firewall that no circuit links behaves as
before.

## Limitations

* Latency is the agent's average WAN latency per firewall, not per gateway: with two circuits on one firewall the chart
  is shared. Loss is known only at gateway transitions and from speed tests; there is no continuous loss series.
* Carrier detection depends on the firewall gateway monitor; a misconfigured monitor address reads as a carrier failure.
* Cross-customer correlation recalculates every circuit's snapshot on request (button), bounded at 500 circuits.
* Not validated against a real provider dispute; synthetic data only (`tests/circuits_test.php`).
