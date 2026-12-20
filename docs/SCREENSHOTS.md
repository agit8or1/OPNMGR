# Screenshots

Every image below is the real OPNManager interface. The data in it is not real: it
comes from [`scripts/demo_fixture.php`](../scripts/demo_fixture.php), which populates
a throwaway database with fictitious customers, sites and simulated telemetry and
refuses to run against anything else. Addresses are reserved documentation ranges
(RFC 5737, RFC 3849) and hostnames use the reserved `.example` domain (RFC 6761).
No live firewall is contacted, and no update, reboot or restore is triggered.

**52 captures · 26 light · 26 dark · 1440×1000 at 2× · click any image for full size**

[← Back to the README](../README.md) ·
[Walkthrough video](#walkthrough-video) ·
[How these are regenerated](images/github/README.md) ·
[More free MSP tools at mspreboot.com](https://mspreboot.com/free-projects)

## Contents

- [Walkthrough video](#walkthrough-video)
- [Overview and dashboards](#overview-and-dashboards)
- [Visual insight and monitoring](#visual-insight-and-monitoring)
- [Configuration and change control](#configuration-and-change-control)
- [Everyday workflows](#everyday-workflows)
- [Security Center](#security-center)
- [VPN Manager](#vpn-manager)
- [Management and administration](#management-and-administration)

---

## Walkthrough video

A recorded tour of the running application: the fleet dashboard, finding a
connectivity problem, reviewing what changed against an approved baseline, planning
a ringed update, and the customer and site model — with a theme switch part way
through.

[![Play the OPNManager walkthrough: fleet dashboard, incident triage, configuration diff, update rollout and customer grouping](images/github/walkthrough-poster.png)](https://github.com/agit8or1/OPNMGR/releases/download/v3.25.0/opnmanager-walkthrough-1080p.mp4)

**[▶ Watch the walkthrough](https://github.com/agit8or1/OPNMGR/releases/download/v3.25.0/opnmanager-walkthrough-1080p.mp4)** — 3m42s, 1080p MP4 (11 MB).
A **[40-second highlight](https://github.com/agit8or1/OPNMGR/releases/download/v3.25.0/opnmanager-highlight-1080p.mp4)** is alongside it. The captions are also in
[`docs/walkthrough.vtt`](walkthrough.vtt) and the script in
[`docs/walkthrough-script.md`](walkthrough-script.md).

---

## Overview and dashboards

### Fleet dashboard
**Dark** — The default layout (3.103.0): summary cards, then Needs attention, the firewall inventory and recent
activity beside the map, security overview and fleet status. Each is a widget that can be moved, resized or replaced.

[![Customizable fleet dashboard in dark theme fitting one screen: six summary cards, then Needs attention, the firewall inventory and recent activity on the left, and a dark map of locations, the security overview and fleet status on the right](images/github/fleet-dashboard-dark.png)](images/github/fleet-dashboard-dark.png)

### Fleet dashboard, light theme
**Light** — The same view with the theme toggled, showing that the whole interface
follows system preference or a manual choice.

[![The same one-screen fleet dashboard in the light theme](images/github/fleet-dashboard-light.png)](images/github/fleet-dashboard-light.png)

### Customizing the dashboard
**Dark** — Customize mode: grid lines, drag handles on widget headers, resize corners, undo and redo, density, and
reorderable summary cards. Layouts are saved per user on the server.

[![Dashboard in customize mode, dark theme: a toolbar with Add widget, Undo, Redo, Compact, density, Fit to window, Reset to default, Cancel and Save layout above summary cards with move and hide buttons and widgets showing grid lines and drag handles](images/github/dashboard-customize-dark.png)](images/github/dashboard-customize-dark.png)

### Widget catalog
**Light** — 52 widgets in nine categories with search; widgets that need telemetry not yet collected are listed as
unavailable with the reason.

[![Add a widget dialog in light theme with a search box, category filters and cards for Needs attention, Firewall inventory, Recent activity, Locations, Security overview, Fleet status, network and VPN widgets, one marked unavailable because the agent does not report DNS checks](images/github/dashboard-catalog-light.png)](images/github/dashboard-catalog-light.png)

### Wallboard mode
**Dark** — For a NOC screen: no navigation, a clock, the connection state, the last refresh and a critical marker,
with optional rotation through saved layouts.

[![Dashboard in wallboard mode, dark theme: a status bar with the time, Connected, the last update, 2 critical and full screen and exit buttons above the full-width widget grid](images/github/dashboard-wallboard-dark.png)](images/github/dashboard-wallboard-dark.png)

### Firewall list
**Light** — Sort and filter the whole fleet, with colour-coded tags, health grade,
OPNsense version and agent version on every row.

[![Firewall list in light theme showing hostname, WAN and LAN addresses, IPv6, customer, OPNsense version, tags, check-in age, uptime and a health grade for eleven firewalls](images/github/fleet-firewalls-light.png)](images/github/fleet-firewalls-light.png)

### One firewall at a glance
**Light** — A firewall's overview: status, OPNsense and agent versions with available updates, addresses,
customer and site, its security profile and whether it is applied, WAN interfaces and performance, with Open
firewall, Emergency block and the other actions in the header.

[![Firewall overview in light theme for a demo firewall: cards for status, OPNsense version with an update available, agent version, addresses, customer and security profile (not applied yet), then details, WAN interfaces and performance charts](images/github/firewall-overview-light.png)](images/github/firewall-overview-light.png)

### Customers and sites
**Dark** — Group firewalls the way you actually support them. Customers and sites are
organisational containers with a code, timezone, tags, contacts and a default
maintenance window; they have no accounts and never log in.

[![Customer management in dark theme listing five customer organisations with code, contact, timezone, default maintenance window, their sites and firewall counts](images/github/customers-sites-dark.png)](images/github/customers-sites-dark.png)

---

## Visual insight and monitoring

### Firewall statistics
**Dark** — Read a single firewall's WAN throughput, CPU load, memory and disk over
the selected window, collected on each agent check-in.

[![Firewall detail in dark theme showing four populated charts over twenty-four hours: WAN traffic inbound and outbound, CPU load average, memory usage percentage and disk usage percentage, each with average, peak and low figures](images/github/firewall-statistics-dark.png)](images/github/firewall-statistics-dark.png)

### Firewall health
**Light** — Diagnose one firewall: gateways with latency and loss, VPN tunnels with
handshake age, service state and certificate expiry. Certificate metadata only —
private key material is never collected.

[![Per-firewall health panel in light theme showing two gateways including one flagged high latency at 148.70 ms with 2.40% loss, a WireGuard tunnel, six services with one stopped, and a certificate expiring in six days](images/github/firewall-health-light.png)](images/github/firewall-health-light.png)

### Fleet health overview
**Dark** — Spot fleet-wide problems at a glance: gateways down and degraded, tunnels
down, services stopped, and every certificate inside the warning window.

[![Fleet health overview in dark theme with counters for gateways down, gateways degraded, VPN tunnels down, services stopped, expired and expiring certificates and unsettled CARP, above a table of certificates expiring within thirty days and per-firewall agent authentication state](images/github/health-overview-dark.png)](images/github/health-overview-dark.png)

### Incidents
**Light** — Work one entry per ongoing problem rather than one email per poll.
Acknowledging stops notification without closing the incident.

[![Incident list in light theme with two critical and four warning incidents, each showing severity, the problem, affected firewall and customer, how long it has been open, and acknowledge controls](images/github/incidents-light.png)](images/github/incidents-light.png)

### Notification history
**Dark** — Confirm what was actually sent, to how many recipients, and whether
delivery succeeded. A partly delivered alert records as *Partial* and keeps the error.

[![Alert history in dark theme listing seven notifications with time, severity, affected firewall, message, recipient count and a delivery status of Sent or Partial](images/github/alert-history-dark.png)](images/github/alert-history-dark.png)

### Audit history
**Light** — Answer "who changed this" — filterable by action, user, firewall, result
and date range. Credential material is never recorded.

[![Audit log in light theme listing sign-ins, a baseline approval, an incident acknowledgement, a rollout ring advance, a backup download, an agent check-in and a refused raw shell command, each with actor, source address, firewall and result](images/github/audit-log-light.png)](images/github/audit-log-light.png)

### Manager health
**Dark** — Check the management server itself: CPU, memory, disk and load, plus the
state of the services the platform depends on.

[![System health monitor in dark theme showing CPU usage, memory, disk space and load average, above service status for database, command queue, request queue and firewall connectivity, and server and application information](images/github/manager-health-dark.png)](images/github/manager-health-dark.png)

### Agent diagnostics
**Light** — Verify the fleet is actually reporting: per-agent last check-in, age and
connection tests.

[![System diagnostics in light theme showing an agent status table with each firewall's last check-in time and minutes since, alongside a proxy status panel](images/github/agent-diagnostics-light.png)](images/github/agent-diagnostics-light.png)

---

## Configuration and change control

### Configuration drift
**Light** — See which firewalls no longer match the configuration you approved, and
which sections changed. Serialisation noise and fields OPNsense rewrites on every
save are ignored, so an untouched firewall reports no drift.

[![Configuration drift in light theme showing three drifted firewalls with changed sections named — filter, dhcpd, and filter with interfaces — alongside eight matching baseline, with detection age and baseline age](images/github/config-drift-light.png)](images/github/config-drift-light.png)

### Configuration diff
**Dark** — Review the exact change: each added, removed or modified entry, named by
its description rather than by line number. Nothing here restores anything.

[![Configuration diff in dark theme showing two firewall rules added since the baseline, each labelled "added" with the rule description, interface and type, above an acknowledgement note field](images/github/config-diff-dark.png)](images/github/config-diff-dark.png)

### Fleet configuration search
**Light** — Ask a deterministic question across every stored configuration. Named
checks such as "SSH open to the internet" run over the parsed config, with no AI in
the path.

[![Fleet configuration search in light theme running the ssh_open_to_world check across eleven configurations and reporting one match, showing the offending WAN pass rule permitting port 22 from any source](images/github/config-search-light.png)](images/github/config-search-light.png)

### Backup history
**Dark** — Retrieve any stored configuration for a firewall, with per-backup
download, restore and delete.

[![Configuration backup history in dark theme listing nightly automated backups for one firewall with date, type, size and description, and per-row download, restore and delete actions](images/github/backup-history-dark.png)](images/github/backup-history-dark.png)

---

## Everyday workflows

### Update planning and rollout
**Dark** — Stage firmware across canary, pilot and production rings with manual
progression. Rings are a rollout mechanism, not customer tiers, and members of a CARP
pair are never updated at the same time.

[![Fleet updates in dark theme with a running OPNsense 26.7.3 campaign showing canary completed cleanly, pilot in progress and production holding, above a fleet table with each firewall's ring, current and available version and HA partner](images/github/fleet-updates-dark.png)](images/github/fleet-updates-dark.png)

### Bulk operations
**Light** — Act on many firewalls at once. High-risk operations require typing a
confirmation phrase that includes the target count, and raw shell is deliberately not
available in bulk.

[![Bulk operations in light theme with an operation selector, eleven selectable target firewalls each showing customer, site, rollout ring and status, and a run control](images/github/bulk-operations-light.png)](images/github/bulk-operations-light.png)

### Maintenance windows
**Dark** — Schedule planned work against a firewall, a site or a whole customer.
Monitoring and incident recording continue; only outbound notification is withheld.

[![Maintenance windows in dark theme with a scheduling form above a table of scheduled, active and completed windows showing scope, target, time range and reason](images/github/maintenance-windows-dark.png)](images/github/maintenance-windows-dark.png)

### Fleet search
**Light** — Find anything across the fleet from one box. Qualifiers such as
`customer:`, `site:`, `tag:`, `version:` and `ip:` combine with AND, and a bare CIDR
matches any firewall with an address inside it.

[![Fleet search in light theme for tag:critical-site returning five matching firewalls with customer, site, WAN and LAN addresses, OPNsense and agent versions, tags and last-seen time](images/github/fleet-search-light.png)](images/github/fleet-search-light.png)

### Enrol a firewall
**Light** — Add a firewall by pasting one command into its SSH session. Enrollment
tokens are single-use and expire.

[![Add New Firewall in light theme showing one-click enrollment with a single copyable command, an explanation of what it does, and a security notes panel covering token uniqueness, expiry and agent removal](images/github/enroll-firewall-light.png)](images/github/enroll-firewall-light.png)

---

## Security Center

### Security overview

One question per firewall: is it protected, and what should be fixed first? Three numbers, then each firewall's risk,
its security profile and its top issue, with **Protect** and **Details** beside it.

[![Security overview in dark theme with tiles for firewalls at high or critical risk, firewalls protected by a profile and emergency blocks in force, above a table of firewalls with risk band and score, security profile, the issue to fix first, and Protect and Details buttons](images/github/security-center-dark.png)](images/github/security-center-dark.png)

### More security tools

The specialist tools on one page: IP reputation, geographic restrictions, threat intelligence, exposure details,
security scans and IP lookup, with threat-feed health and what is not measured yet.

[![More security tools in light theme with cards for IP reputation, geographic restrictions, threat intelligence, exposure and risk, security scans and IP lookup, above threat feed health and a not-measured-yet list](images/github/security-tools-light.png)](images/github/security-tools-light.png)

### Exposure and risk, one firewall

What a firewall exposes to the internet and which protections are missing, from its configuration and OPNManager's
records, without scanning. Every point of the score has its evidence, the fix and the estimated improvement.

[![Exposure page in light theme for a demo firewall scored 63, band High, with coverage 100%, high confidence and an estimated score of 0 if all fixed, above a table of findings such as no IP reputation blocking, plain-HTTP web GUI and root SSH with a password, each with evidence, points and how to fix it](images/github/exposure-risk-light.png)](images/github/exposure-risk-light.png)

### Exposure and risk, the fleet

Every firewall's score, band, confidence and largest contribution, filterable by customer, with weights and a
printable customer report.

[![Exposure and risk fleet view in dark theme with band counters (one critical, one high, nine guarded) above a table of eleven firewalls sorted by score, each with band, confidence and largest contribution](images/github/exposure-fleet-dark.png)](images/github/exposure-fleet-dark.png)

### Security profiles

Ready-made protection sets (Monitor only, Standard, Enhanced, Strict, or your own) compared side by side, deployed to
a customer or chosen firewalls through the policy pipeline.

[![Security profiles in light theme comparing Monitor only, Standard, Enhanced (recommended) and Strict across protections such as IP reputation blocking, blocking RDP, SMB and Telnet from the internet, restricting firewall management, emergency blocking readiness and forcing DNS through the firewall, above deploy and new-profile forms](images/github/security-profiles-light.png)](images/github/security-profiles-light.png)

### A custom profile
**Dark** — Your own profile: each protection off, monitor or on, with its options, its impact, what it needs, the
platforms it works on, and whether only administrators may override it per firewall.

[![Custom security profile "Branch office" in dark theme, showing IP reputation blocking on and mandatory, blocking RDP, SMB and Telnet from the internet on, and restricting firewall management, blocking SMB to the internet and outbound mail control off, each with its impact, needs and supported platforms](images/github/custom-profile-dark.png)](images/github/custom-profile-dark.png)

### A firewall's security profile
**Dark** — Assign, change or remove the profile from the firewall itself, see whether it is applied, and open its
deployment.

[![Security tab of a demo firewall in dark theme: the Branch office profile assigned, compliance not applied yet, a deployment being confirmed with nine planned changes, View plan and Remove from this firewall buttons, and the security status below](images/github/firewall-security-dark.png)](images/github/firewall-security-dark.png)

### View plan: waiting for a fresh backup
**Light** — A plan built from an old backup gets a fresh one by itself; the progress shows each step and the next
check-in, and the page updates on its own.

[![Plan page in light theme waiting for a fresh backup: steps backup requested done, picked up by the firewall at its next check-in, backup received and plan rebuilt pending, a not-ready-to-push notice, and the plan's aliases and rules below](images/github/plan-fresh-backup-light.png)](images/github/plan-fresh-backup-light.png)

### Push plan: verified, waiting for confirmation
**Dark** — A push takes a backup, applies, verifies and waits for confirmation; if that does not come in time, the
firewall restores its previous configuration on its own.

[![Push being confirmed in dark theme: progress steps approved, backup taken, change applied and verified completed, confirmed pending, with the time by which the firewall rolls back on its own, above the plan's aliases and block rules](images/github/push-plan-dark.png)](images/github/push-plan-dark.png)

### Vulnerable packages
**Light** — Installed packages with a published advisory, with CISA KEV and ransomware flags and EPSS scores to
decide what to update first.

[![Vulnerable packages in light theme for a demo firewall: three packages with advisories, one CVE flagged as known exploited and used by ransomware with an EPSS score of 94 percent, the others with lower EPSS scores](images/github/vulnerable-packages-light.png)](images/github/vulnerable-packages-light.png)

### IP reputation

Choose feeds and direction, see where each feed may be delivered and why, and enable a permitted feed in place. Every
change is planned against the firewall's backup and applied only after approval.

[![IP reputation in dark theme with one Protect firewalls form: feeds with recommended ones ticked and off ones that turn on when you plan, firewalls or a customer, what to block, a terms confirmation and a Plan protection button, beside the protected firewalls and what gets put on the firewall](images/github/ip-reputation-dark.png)](images/github/ip-reputation-dark.png)

### Emergency blocking

Block an address or network on one firewall, a customer or the whole fleet within a check-in, with an expiry the
firewall enforces itself.

[![Emergency blocking in light theme with a form for the address or network, duration, scope (these firewalls, this customer, these customers or all firewalls), reason and ticket, above an empty list of blocks](images/github/emergency-blocking-light.png)](images/github/emergency-blocking-light.png)

### DNS filtering

Block look-ups of malware, phishing and scam domains with OPNsense's own threat lists (downloaded by each firewall
from the publisher), your domain feeds and your own domains, planned and approved like any change.

[![DNS filtering in light theme with threat blocklists (Hagezi Threat Intelligence Feeds Mini, Medium recommended and full, NetAPI compromised domains, badware hosters, scams), policy lists and ads, a firewall or customer choice and a Plan protection button, beside filtered firewalls and what gets put on the firewall](images/github/dns-filtering-light.png)](images/github/dns-filtering-light.png)

### Exceptions

Everything deliberately left out of protection in one list: protections turned off on a firewall, accepted exposure
risks and allowed addresses, with owner, expiry and a Withdraw button per row.

[![Exceptions in dark theme with counters for exceptions in force, expiring within 14 days, without an expiry date and ended, above a table of accepted risks, protections turned off and allowed addresses with reason, owner, expiry, state and Withdraw buttons](images/github/security-exceptions-dark.png)](images/github/security-exceptions-dark.png)

---

## VPN Manager

### A firewall's VPN tab

Every tunnel with its state, role, peer, networks, last handshake, traffic and its own *alert if down* switch, then
remote access and site-to-site links for that firewall.

[![VPN tab of a demo firewall in dark theme listing two WireGuard tunnels with state, role, peer, networks, last handshake, traffic and an alert-if-down switch, above the WireGuard remote access section with its settings, last deployment and clients](images/github/vpn-firewall-dark.png)](images/github/vpn-firewall-dark.png)

### OpenVPN remote access

Certificates, a server and client profiles created for you, with optional expiry, optional user name and password
(LDAP, RADIUS or one-time passwords on the firewall), revoke and reissue.

[![OpenVPN remote access section in light theme for a server on UDP 1194 requiring a certificate plus user name and password, listing three clients with owner, certificate name, expiry and status (two active, one revoked), above the site-to-site links of the firewall](images/github/vpn-openvpn-light.png)](images/github/vpn-openvpn-light.png)

### IPsec site to site

IKEv2 links to another managed firewall (both sides deployed together, rolled back together) or to a device outside
OPNManager, with the key and that device's settings shown once.

[![Site-to-site links (IPsec) section in dark theme listing a link named Azure-Hub to an Azure VPN gateway at 203.0.113.40 with IKEv2 modern encryption, networks 10.0.0.0/24 here and 10.40.0.0/16 there and a planned change, above the form for a new link to an outside device with name, encryption set, this firewall's public address, networks here, the other device's name, address and networks](images/github/vpn-ipsec-dark.png)](images/github/vpn-ipsec-dark.png)

### VPN topology

The whole fleet's tunnels on one map built from stored configurations and telemetry, with filters, a table view and
findings.

[![VPN topology in dark theme with state counters (up, degraded, idle, down, stale, unknown, disabled), filters for customer, site, platform, protocol, state, relationship and type, and a map of firewalls linked to peers by observed and inferred tunnels](images/github/vpn-topology-dark.png)](images/github/vpn-topology-dark.png)

### VPN designer

Connect several sites at once (point to point, hub and spoke, full or partial mesh, primary and backup hubs), preview
the links and conflicts, and plan them through the normal site-to-site service.

[![VPN designer in light theme with the design type choices, firewall selection, hub, backup hub and partial-mesh pair fields, and a preview button](images/github/vpn-designer-light.png)](images/github/vpn-designer-light.png)

### Sites

Each customer can have any number of sites; a site's address places its firewalls on the map.

[![Sites in light theme listing eleven sites across five customers with code, address, timezone, maintenance window and firewall count, with edit and delete controls and an add-site button](images/github/sites-light.png)](images/github/sites-light.png)

---

## Management and administration

### Settings
**Dark** — Reach every platform setting from one place: certificates, alerting,
backup retention, branding, GeoIP, SMTP, tunnels and the security scanner.

[![Settings in dark theme showing a grid of configuration cards for ACME certificates, alert settings, backup retention, branding, Fail2ban, GeoIP blocking, general settings, SMTP, system backup, tunnel management and security scanner](images/github/settings-dark.png)](images/github/settings-dark.png)

### Staff and roles
**Light** — Give technicians the access they need. Administrator, Technician and Read
Only are defined once as a capability matrix; navigation and actions follow the
capability, not the role name.

[![User management in light theme listing five staff accounts with name, username, email and role badges for admin, technician and readonly](images/github/users-roles-light.png)](images/github/users-roles-light.png)

### Tags
**Dark** — Organise the fleet along your own lines — contract level, circuit type,
compliance scope — and use those tags in search and bulk selection.

[![Tag management in dark theme listing twelve colour-coded tags such as critical-site, ha-pair, pci-scope and dual-wan, each with the number of firewalls carrying it](images/github/tags-dark.png)](images/github/tags-dark.png)

### Approved commands
**Light** — Constrain what may be run remotely. Each entry carries a category, a risk
level, a timeout and whether it requires confirmation.

[![Approved commands in light theme showing command statistics by category and risk level, a form to add an approved command, and a table of thirty approved command patterns with category, risk, timeout and confirmation requirement](images/github/approved-commands-light.png)](images/github/approved-commands-light.png)

### Alerting
**Dark** — Choose which conditions notify and how. Alerts are opt-in per severity and
go to administrator accounts with an email address.

[![Alert system configuration in dark theme with email and Pushover sections, per-severity toggles for informational, warning and critical alerts, and the list of administrator recipients](images/github/alerting-dark.png)](images/github/alerting-dark.png)

### Platform backup and restore
**Light** — Protect the management server itself: database, configuration, SSH keys
and certificates, with retention and an upload-to-restore path.

[![System backup and restore in light theme showing what a backup contains, backup statistics, an upload-to-restore panel with a warning, and a table of existing backups](images/github/system-backup-light.png)](images/github/system-backup-light.png)

### About
**Dark** — Confirm what is actually running: application and agent versions, schema
and API versions, and platform health.

[![About page in dark theme showing version information for application, agent, tunnel proxy, database schema and API, overall system health, and statistics for total firewalls, active agents and total backups](images/github/about-dark.png)](images/github/about-dark.png)

---

[← Back to the README](../README.md) ·
[Regenerate these images](images/github/README.md) ·
[mspreboot.com](https://mspreboot.com)
