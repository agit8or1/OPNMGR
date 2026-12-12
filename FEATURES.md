# OPNManager features

What each part of OPNManager does and where to find it. This page describes features; it does not grade
them. **How finished and how verified each one is lives in [ROADMAP.md](ROADMAP.md)**, generated from
[docs/roadmap.json](docs/roadmap.json), and the release history is in [CHANGELOG.md](CHANGELOG.md).

Only OPNsense has been run on real firewalls. pfSense support exists in code and tests only
([docs/PLATFORMS.md](docs/PLATFORMS.md)). Customers and sites organise firewalls for your own staff;
they are not tenant logins.

## OPNsense firewall fleet management

- Firewall inventory, details and editing (`firewalls.php`, `firewall_details.php`, `firewall_edit.php`).
- Tags, fleet-wide search and bulk operations: check updates, refresh health, back up, assign
  customer/site/ring, tag, update the agent. Bulk operations never run raw shell.
- Mixed OPNsense and pfSense fleets with a per-capability matrix; pfSense writes run only on firewalls
  designated as lab devices.

## Agent deployment and communication

- **Enrolment**: a single-use token from **Add Firewall**, an installer that verifies the staged package's
  checksum before changing the firewall, and a first check-in bound to the hardware ID it reported.
- **Agent**: a native OPNsense plugin (`plugin/os-opnmanager-agent/`), built reproducibly and signed with
  Ed25519 by the release workflow, staged on your manager with `scripts/stage_agent_package.php`. It checks
  in over HTTPS every two minutes; no inbound port is needed.
- **Check-in security**: per-firewall API key and HMAC-SHA256 request signing, `require_signed` by default
  (3.85.0); legacy modes need an administrator acknowledgement. Includes an inventory of legacy agents,
  time-limited per-firewall exemptions, key rotation and a restore guard.
- **Commands**: a validated action catalogue with retries and a stuck-command sweep; raw shell is a
  separate, audited, administrator-only path that is off by default.
- **Lifecycle**: staged agent rollout with optional auto-promotion, a supervisor and watchdog, and remote
  repair or reinstall.
- **Remote access**: on-demand SSH tunnels to a firewall's web UI on loopback listeners with pinned host
  keys (OPNsense only).

## Firewall health and availability

- Gateways (latency and loss), services, interfaces, CPU, memory and disk, collected on each check-in
  (agent 1.6.2+), with charts and a health score.
- Offline and silent-agent detection, reboot and reboot-loop state, wake.
- WAN bandwidth tests with iperf3 or Ookla.

## Configuration backups and restoration

- Scheduled backups per firewall with integrity hashes, health checks and retention (report-only unless
  run with `--apply`).
- Restore of a stored backup to a firewall (backs up first, validates, rolls back on failure). Never
  automatic.
- Backup of OPNManager itself (`system_backup.php`).

## Configuration drift detection

- An approved baseline per firewall and a semantic diff that names changes by their description and
  ignores serialisation noise and fields OPNsense rewrites on save.
- Configuration search across the newest backup of every firewall in scope.
- Policy compliance against assigned templates.

## Firewall rules and policy management

- Shared policy templates with variables, per-platform rendering, deploy, apply and rollback
  ([docs/POLICY_TEMPLATES.md](docs/POLICY_TEMPLATES.md)).
- Two lockdown policies: restrict web GUI access, and outbound lockdown.
- GeoIP country rules (`geoip_blocking.php`).

## Security monitoring and vulnerability detection

- AI configuration security review graded by what an attacker can reach, with secrets redacted before
  anything leaves the server. Off by default.
- Deterministic posture checks feeding the scan grade.
- A blocking dependency audit in CI ([docs/SECURITY_DEPENDENCIES.md](docs/SECURITY_DEPENDENCIES.md)) and an
  optional Snyk scan of the manager's own code.

## Firmware and staged update management

- One-click OPNsense firmware updates through the tracked command queue, with reboot handling.
- Update campaigns through canary, pilot and production rings with manual progression.
- Optional customer-side checks (DNS, TCP, HTTPS) from a probe you run
  ([tools/opnmgr-probe](tools/opnmgr-probe/README.md)) that hold a ring when a customer's path breaks.

## High availability and CARP

- CARP state telemetry, automatic partner linking from configuration sync, and update ordering that never
  takes both members of a pair at once.

## VPN management and topology

- WireGuard, OpenVPN and IPsec tunnel status with handshake age and WireGuard idle detection.
- A topology map, peer pairing and guided diagnostics ([docs/VPN_TOPOLOGY.md](docs/VPN_TOPOLOGY.md)).

## Certificate management

- Certificate expiry and in-use telemetry (metadata only; private keys are never collected), with
  expiring and expired incidents.
- A page for the manager's own ACME certificate (`acme.php`).

## AI-assisted log analysis

- On-demand and scheduled AI analysis of configuration and firewall logs with any configured provider
  and model ([docs/AI_LOG_ANALYSIS_IMPLEMENTATION.md](docs/AI_LOG_ANALYSIS_IMPLEMENTATION.md)). Redaction
  cannot be turned off.

## Incident management and alerting

- One incident per ongoing condition, opened when it starts and closed when it clears; acknowledge to stop
  notifications.
- Alert policies and mutes per firewall and per object; maintenance windows that withhold notification.
- Email with a delivery-health banner; Slack, Microsoft Teams and signed webhooks
  ([docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)).

## MSP customer and site management

- Customers group sites and sites group firewalls, each with code, timezone, contacts and a default
  maintenance window.
- Staff can be limited to particular customers.
- Customer service reports as HTML, PDF and CSV, with optional schedules, delivery, share links and AI
  summaries ([docs/CUSTOMER_REPORTS.md](docs/CUSTOMER_REPORTS.md)).

## Clientst0r and m0nitor integrations

- A connector framework with an outbox, retries and an SSRF guard, and two-way ticket sync over a signed
  generic webhook. There is no Clientst0r or m0nitor connector yet; see the roadmap.

## API and automation

- A scheduled jobs page showing each job's last run and failure.
- An approved command catalogue. There is no public REST API: `api/` serves the UI and the agents.

## Security and access control

- Administrator, technician and read-only roles checked on every writing endpoint.
- TOTP two-factor (required for administrators by default), session revocation, login lockout.
- Secrets, SSH keys and recovery codes encrypted at rest; audit log including settings changes.
- Details: [SECURITY.md](SECURITY.md).

## User interface and experience

- Light and dark themes, branding presets, a fleet dashboard and in-app documentation.
- Screenshots of every area: [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md).

## Installation and upgrades

- Installation: README [Quick Start](README.md#quick-start). Upgrades: [docs/UPGRADING.md](docs/UPGRADING.md).
- Versioned, idempotent migrations (`scripts/migrate.php`), and an in-app update (`system_update.php`).
