# Lifecycle and capacity

Per-firewall model, support, licence, warranty, firmware and hardware end-of-life dates with their sources, opt-in
renewal alerts, and capacity forecasts from telemetry OPNManager already stores. Staff only, within customer scope.
Since 3.150.0 (unreleased).

Page: `lifecycle.php` (every firewall in scope, and the vendor catalog), `lifecycle.php?firewall=N` (one firewall).
Code: `inc/lifecycle.php`, `inc/capacity.php`. Migration: `0098_circuits_lifecycle.sql`. Tests:
`tests/lifecycle_capacity_test.php`.

## Permissions

| Capability | Allows |
|---|---|
| `firewall.view` | view lifecycle and forecasts of firewalls in scope (others answer 404) |
| `lifecycle.manage` (admin, technician) | model, serial, limits and dated entries of one firewall |
| `lifecycle.catalog` (admin) | the installation-wide vendor end-of-life catalog (applies to every customer) |

## Dates and sources

Nothing is looked up online and no vendor date ships with OPNManager. Every date names its source (contract, invoice,
vendor document title or URL) and the date that source was checked.

* `lifecycle_dates`: one entry per firewall and kind (`support`, `license`, `warranty`, `firmware_eol`, `hardware_eol`);
  `is_override` marks a manual override.
* `lifecycle_catalog`: firmware end-of-life by platform family and version series (`25.1` matches `25.1` and `25.1.x`,
  not `25.10`), hardware end-of-life by model.

Effective date per kind: manual override, else the most specific catalog match (longest series), else the manual entry.

## Renewal alerts

`lifecycle.expiring` through the incident engine, evaluated by `cron/evaluate_alerts.php`. Opt-in per firewall and kind:
an alert policy row with a threshold in days. Nothing is raised on a new installation. Critical once the date has
passed, warning before. Resolved when the effective date moves out of the window (renewal) or the policy is removed.
The incident names the source of the date.

## Forecasts

One value per local day (the day's peak) over the last 90 days, an ordinary least-squares line, and the day the line
reaches the limit (and 80 % of it). Never a forecast from fewer than 14 days with data: the result is then "insufficient
data, N day(s), at least 14 needed". Confidence: high (R2 >= 0.7 and >= 28 days), medium (R2 >= 0.4), otherwise low.

| Metric | Source | Limit |
|---|---|---|
| CPU, memory, disk | `firewall_system_stats` percentages | 100 % |
| WAN download / upload | `firewall_traffic_stats` byte counters (a counter reset or a gap over an hour restarts) | linked circuit plan speed, else the firewall's provisioned link speed, else none (trend only) |
| State table | not collected by the agent | always "not collected" |
| VPN tunnels up | reconstructed from `firewall_vpn_events` transitions | `vpn_tunnel_max` entered on the page |

## Limitations

* A straight line is a simple model: seasonal or step changes (a new office) are not predicted. The confidence and the
  number of days are always shown next to the date.
* The state table forecast needs agent support that does not exist yet.
* Synthetic data only; no forecast has been compared with a real outcome.
