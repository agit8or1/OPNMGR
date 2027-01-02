<div align="center">

# OPNManager

**Self-hosted OPNsense fleet management for MSPs and IT teams.**

[![CI](https://github.com/agit8or1/OPNMGR/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/agit8or1/OPNMGR/actions/workflows/ci.yml)
[![CodeQL](https://github.com/agit8or1/OPNMGR/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/agit8or1/OPNMGR/actions/workflows/codeql.yml)
[![Development status check](https://github.com/agit8or1/OPNMGR/actions/workflows/dev-status.yml/badge.svg?branch=main)](https://github.com/agit8or1/OPNMGR/actions/workflows/dev-status.yml)
[![License](https://img.shields.io/github/license/agit8or1/OPNMGR)](LICENSE)
[![v3.152.2](https://img.shields.io/badge/version-3.152.2-blue)](CHANGELOG.md)
[![Development](docs/dev-status-badge.svg)](ROADMAP.md)
[![Testing and validation](docs/dev-status-testing-badge.svg)](ROADMAP.md#the-three-indicators)
[![Production readiness](docs/dev-status-readiness-badge.svg)](ROADMAP.md#the-three-indicators)

[Quick Start](#quick-start) ·
[Screenshots](docs/SCREENSHOTS.md) ·
[Watch the walkthrough](#watch-the-walkthrough) ·
[Documentation](#documentation) ·
[Roadmap](ROADMAP.md) ·
[Security & Transparency](#security--transparency) ·
[Security & Code Quality](#security--code-quality) ·
[Security policy](SECURITY.md) ·
[MSPReboot](https://mspreboot.com) ·
[Feature highlights](#feature-highlights) · [Security standards](#security-standards-and-controls) · [Readiness](#development-status)

</div>

OPNManager runs on your own server and gives your staff one place to watch, back up
and update every OPNsense firewall you look after, grouped by customer and site.
Customers and sites are organisational groupings inside your installation — they are
not tenant logins, and nobody outside your own team signs in. OPNManager is for
authorized MSP staff and the system integrations you configure.

[![Customizable fleet dashboard in dark theme fitting one screen: six summary cards, then Needs attention, the firewall inventory and recent activity on the left, and a dark map of locations, the security overview and fleet status on the right](docs/images/github/fleet-dashboard-dark.png)](docs/images/github/fleet-dashboard-dark.png)

<sub>All screenshots show the real interface populated with simulated data from an
isolated demo fixture. Addresses are reserved documentation ranges and every
organisation and hostname is fictitious.</sub>

> Check [platform support](#compatibility-and-feature-availability) before deployment. pfSense CE testing is limited to a lab VM. OPNsense restores remain unvalidated. VPN setup has not been validated on a real firewall, so applying it is limited to lab firewalls. Geographic and emergency blocking are validated only on the pfSense lab VM.

## What sets OPNManager apart

- **Triage one incident per problem.** Follow an outage from the first failed check until recovery, without a new incident on every poll.
- **Review drift.** Compare the latest firewall backup with an approved baseline and see which rules changed.
- **Preview a security push.** Inspect the planned edits before applying them. The firewall rolls back an unconfirmed push when its timer expires.

## Feature highlights

### Fleet operations and VPNs

- **NOC dashboards** — Choose from 52 widgets, save layouts by role and rotate views on a wallboard.
- **Connectivity checks** — Monitor gateway latency, packet loss, VPN tunnels, CARP state and certificate expiry.
- **Change history** — Schedule configuration backups and compare named rules with an approved baseline.
- **Remote access** — Configure WireGuard or OpenVPN and present client profiles once without retaining client private keys.
- **Site connectivity** — Plan WireGuard or IPsec links between sites, including hub-and-spoke and mesh designs.

### Exposure and policy management

- **Exposure scoring** — See what contributes to each firewall’s 0–100 score and what would reduce it.
- **Patch priorities** — Review vulnerable packages alongside CISA Known Exploited Vulnerabilities flags, ransomware indicators and EPSS scores.
- **Versioned profiles** — Publish security settings by customer or firewall and verify which protections actually applied.
- **Policy templates** — Reuse aliases and rules with customer-specific or firewall-specific values.
- **Traffic filtering** — Combine DNS blocklists, IP reputation and geographic restrictions.
- **Emergency blocks** — Block an address across a customer or the fleet and let the block expire automatically.

## Security standards and controls

- **Agent authentication.** In the default signed mode on new installs, each firewall uses its own API key and HMAC-SHA256 signatures. The manager rejects unsigned and replayed requests.
- **Update integrity.** The project signs each agent release with Ed25519, and the manager checks that signature when it stages the release. The manager signs its own update manifest with a separate key, which each firewall pins and checks before updating. See [update trust](docs/UPDATE_TRUST.md).
- **Development standard.** The [MSPZero Secure Development Standard v1.0](SECURITY-ASSURANCE.md) calls for review, testing and scanning, including AI-assisted changes. See [security checks](#security--code-quality) and [workflow runs](https://github.com/agit8or1/OPNMGR/actions) for evidence. Adoption alone does not establish compliance or certification.

### Security & Transparency

- **One protection:** every agent request is tied to one firewall by its own API key and
  an HMAC-SHA256 signature over the request, with replayed or unsigned requests refused
  (`require_signed`, the default on clean installs since 3.85.0).
- **Most important limit:** the management server can run commands as root on every
  firewall it manages. Whoever controls that server, its `.env` or an administrator
  account controls the fleet; customer scopes for staff narrow what a user sees and does,
  they are not tenant isolation.
- **Setup it needs from you:** HTTPS in front of the manager, the web server deny rules in
  `deploy/` (without them `.env`, `keys/` and backups are downloadable), a backed-up
  `OPNMGR_MASTER_KEY`, and the steps in the hardening checklist.

[Security architecture](docs/SECURITY_ARCHITECTURE.md) ·
[Outbound connections](docs/OUTBOUND_CONNECTIONS.md) ·
[Hardening checklist](docs/HARDENING.md) ·
[Security evidence](docs/SECURITY_EVIDENCE.md) ·
[Supported versions](SECURITY.md#supported-versions) ·
[Release verification](docs/RELEASE_VERIFICATION.md) ·
[Update trust](docs/UPDATE_TRUST.md) ·
[Claim inventory](docs/SECURITY_CLAIMS.md) ·
[Published advisories](https://github.com/agit8or1/OPNMGR/security/advisories) ·
[Report a vulnerability privately](https://github.com/agit8or1/OPNMGR/security/advisories/new) ·
[MSP Zero security overview](https://mspzero.com/security)

## What it helps you do

**See the whole fleet on one screen, your way.** The dashboard opens on what is broken,
which customers are affected and what needs attention, then the firewall inventory,
a map, security coverage and recent activity. Drag, resize, add from 52 widgets and save
named layouts that follow you to any browser; administrators publish templates per role,
and wallboard mode rotates layouts on a NOC screen. Every widget shows only what the
person may see, and unmeasured data says so instead of showing zero
([docs/DASHBOARD.md](docs/DASHBOARD.md)).

**Find firewall and connectivity problems.** Agents report check-ins, gateway latency
and loss, VPN tunnel state, CARP status, service state and certificate expiry.
Problems become incidents — one entry per ongoing condition, opened when it starts and
closed when it actually clears, rather than one email per poll.

**Review configuration backups and changes.** Configurations are backed up on a
schedule and kept per firewall. Mark one as the approved baseline and every firewall
is compared against it, ignoring serialisation noise and the fields OPNsense rewrites
on every save. OPNManager never restores a backup by itself (a security push that is not
confirmed is undone by the firewall's own recovery timer, described below).

**Protect firewalls from one place.** The Security Center brings it together:

- **Security profiles.** Monitor only, Standard, Enhanced and Strict are ready-made. You can
  also build **custom profiles**: choose each protection (off, monitor or on), set its options,
  and make it mandatory. Profiles have drafts, published revisions, history and JSON
  export/import. Assign one to a customer or a firewall and see, per firewall, whether it is
  actually applied.
- **Blocking.** IP reputation and geographic blocking from threat feeds. Block RDP, SMB and
  Telnet from the internet, restrict firewall management to listed sources, and stop SMB or
  direct mail (port 25) leaving the LAN. Force DNS through the firewall and filter it with DNS
  blocklists. **Emergency blocking** stops an address across a customer or the fleet within a
  check-in, and expires by itself unless an administrator makes it permanent.
- **Policies.** Policy templates and a rule editor for your own aliases and rules, with
  variables per customer or firewall.
- **View plan, then Push plan.** Every change is planned against the firewall's own backup:
  each alias and rule it adds, changes or removes, plus the safety checks. Nothing changes until
  someone presses Push plan (optionally a second person). A push takes a backup first, verifies
  the result and must be confirmed. If it is not confirmed in time, the firewall restores its
  previous configuration by itself. Every profile starts with rules that keep OPNManager's own
  connection to the firewall open.
- **Exposure and vulnerabilities.** An explainable 0–100 exposure score for every firewall: what
  it exposes to the internet, which protections are missing, and the fix for each point.
  Vulnerable packages are listed per firewall (pkg audit). CVEs in CISA's Known Exploited
  Vulnerabilities catalog, and those with known ransomware use, are flagged, and every CVE shows
  its EPSS score, so you know what to update first.

**Build and run VPNs.** Set up WireGuard or OpenVPN remote access on a firewall in a few
fields (client profiles are shown once and their private keys never stored; OpenVPN can add a
user name, password and one-time code checked by the firewall), connect two sites over
WireGuard or IPsec (including to a cloud gateway or partner device), or design a hub-and-spoke or mesh across many at once. Each tunnel has its own *alert if
down* switch: site-to-site on by default, client tunnels off.

**Coordinate maintenance and updates.** Updates run as campaigns through canary, pilot
and production rings with manual progression. Members of a CARP pair are never updated
at the same time. Maintenance windows withhold notification while collection and
health display continue.

---

## Watch the walkthrough

[![Play the OPNManager walkthrough — fleet dashboard, incident triage, configuration diff, ringed update rollout and the customer and site model, in both light and dark themes](docs/images/github/walkthrough-poster.png)](https://github.com/agit8or1/OPNMGR/releases/download/v3.25.0/opnmanager-walkthrough-1080p.mp4)

A recorded tour of the running application — the fleet dashboard, finding a
connectivity problem, reviewing what changed against an approved baseline, planning a
ringed update, and the customer and site model, with a theme switch part way through.

**[▶ Watch the walkthrough](https://github.com/agit8or1/OPNMGR/releases/download/v3.25.0/opnmanager-walkthrough-1080p.mp4)** — 3m42s, 1080p MP4 (11 MB).
Prefer the short version? **[40-second highlight](https://github.com/agit8or1/OPNMGR/releases/download/v3.25.0/opnmanager-highlight-1080p.mp4)**.

<sub>These are pinned to the v3.25.0 release, which is where the media lives. They
were previously pointed at `releases/latest`, which broke the moment a later release
was published without the video attached.</sub>
Captions: [`docs/walkthrough.vtt`](docs/walkthrough.vtt) ·
Transcript: [`docs/walkthrough-script.md`](docs/walkthrough-script.md).
The video is caption-led; no narration audio was produced.

---

## See it in action

### Know exactly what changed, and when

Each firewall's newest backup is compared against the baseline you approved, and the
diff names every change by its description rather than by line number.

[![Configuration diff in dark theme showing two firewall rules added since the baseline, each labelled "added" with the rule description, interface and type](docs/images/github/config-diff-dark.png)](docs/images/github/config-diff-dark.png)

### Diagnose one firewall without leaving the page

Gateways with latency and loss, VPN tunnels with handshake age, service state and
certificate expiry — here a degraded LTE gateway and a stopped IDS service.

[![Per-firewall health in light theme showing a gateway flagged high latency at 148.70 ms with 2.40% loss, a WireGuard tunnel, six services with one stopped, and a certificate expiring in six days](docs/images/github/firewall-health-light.png)](docs/images/github/firewall-health-light.png)

### Roll updates out without taking a customer down

Canary, then pilot, then production, with manual progression — and never both members
of a CARP pair at once.
Or let updates wait for each site's weekly maintenance window: schedule one firewall or a
selection for the next window, or switch on automatic installs per firewall, site or
customer (off by default), with an optional reboot inside the window when the update asks
for one.

[![Fleet updates in dark theme with a running OPNsense 26.7.3 campaign showing canary completed cleanly, pilot in progress and production holding, above a fleet table with each firewall's ring, versions and HA partner](docs/images/github/fleet-updates-dark.png)](docs/images/github/fleet-updates-dark.png)

### Work one list instead of an inbox

An incident opens when a condition becomes true and closes when it actually clears.
Acknowledging stops the notifications without closing it.

[![Incident list in light theme with two critical and four warning incidents showing severity, affected firewall, customer, how long each has been open and acknowledge controls](docs/images/github/incidents-light.png)](docs/images/github/incidents-light.png)

### See the trend, not just the current value

Per-firewall WAN throughput, CPU load, memory and disk, collected on each agent
check-in.

[![Firewall statistics in dark theme showing four populated twenty-four-hour charts: WAN traffic, CPU load average, memory usage and disk usage, each with average, peak and low figures](docs/images/github/firewall-statistics-dark.png)](docs/images/github/firewall-statistics-dark.png)

### Ask what is actually exposed

Optional, off by default, and never the only opinion in the room. Secrets are
redacted before anything leaves your server, and severity is graded by what an
attacker can reach rather than by how tidy a setting is: a management interface
published to the internet is critical, a resolver without DNSSEC is not.

[![AI security report in dark theme for a demo firewall graded D at 62 out of 100, risk level high, with an executive summary and a critical finding that the web GUI is reachable from any internet source, each finding carrying its recommendation and the rules it was found in](docs/images/github/ai-report-dark.png)](docs/images/github/ai-report-dark.png)

A firewall whose administration is already restricted scores accordingly, and the
findings that remain are named as preferences rather than problems.

[![AI security report in light theme for a demo firewall graded A at 94 out of 100, risk level low, with two low-severity hardening notes and one informational finding confirming SSH is restricted to management addresses](docs/images/github/ai-report-clean-light.png)](docs/images/github/ai-report-clean-light.png)

### See what each firewall exposes, and how to fix it

Every firewall gets a 0–100 risk score from its own configuration and OPNManager's records — no
scanning. Each point names the evidence, the fix and how much it would improve the score; checks
that cannot be made count as risk, not as safe.

[![Exposure page in light theme for a demo firewall scored 63, band High, listing findings such as no IP reputation blocking, plain-HTTP web GUI and root SSH with a password, each with evidence, points and the fix](docs/images/github/exposure-risk-light.png)](docs/images/github/exposure-risk-light.png)

### Security profiles you can make your own

Start from a ready-made profile or build your own: every protection explains its impact, what it
needs and which platforms it works on, and can be made mandatory.

[![Custom security profile "Branch office" in dark theme, showing IP reputation blocking on and mandatory, blocking RDP, SMB and Telnet from the internet on, and restricting firewall management, blocking SMB to the internet and outbound mail control off, each with its impact, needs and supported platforms](docs/images/github/custom-profile-dark.png)](docs/images/github/custom-profile-dark.png)

### View the plan, then push it, with a rollback that needs nobody

The plan lists every alias and rule the profile adds, starting with the rules that keep
OPNManager's connection open. Push plan takes a backup, applies, verifies and waits for
confirmation; the firewall rolls itself back if that does not come in time.

[![Push being confirmed in dark theme: progress steps approved, backup taken, change applied and verified completed, confirmed pending, with the time by which the firewall rolls back on its own, above the plan's aliases and block rules](docs/images/github/push-plan-dark.png)](docs/images/github/push-plan-dark.png)

### Know which vulnerable packages to update first

[![Vulnerable packages in light theme for a demo firewall: three packages with advisories, one CVE flagged as known exploited and used by ransomware with an EPSS score of 94 percent, the others with lower EPSS scores](docs/images/github/vulnerable-packages-light.png)](docs/images/github/vulnerable-packages-light.png)

### Remote access without hand-editing VPN configuration

WireGuard and OpenVPN remote access per firewall: OPNManager creates the server, the rules and each
person's profile, and every change goes through approval with automatic rollback. Revoke, reissue
and expiry are one click; each tunnel can raise an incident when it goes down.

[![OpenVPN remote access in light theme for a server requiring a certificate plus user name and password, listing three clients with owner, certificate name, expiry and status, two active and one revoked](docs/images/github/vpn-openvpn-light.png)](docs/images/github/vpn-openvpn-light.png)

### Organised the way you actually support them

Customers group sites, sites group firewalls, each with a code, timezone, contacts and
a default maintenance window.

[![Customer management in light theme listing five customer organisations with code, contact, timezone, default maintenance window, their sites and firewall counts](docs/images/github/fleet-firewalls-light.png)](docs/images/github/fleet-firewalls-light.png)

**[See all 52 screenshots →](docs/SCREENSHOTS.md)** — security profiles and custom profiles, View plan and Push plan, emergency blocking, exposure scores, vulnerable packages, VPN remote access and topology, fleet health, config search,
backups, bulk operations, maintenance windows, staff roles, tags, approved commands,
audit history and more, in both themes.

---

## Quick Start

Requires Ubuntu 24.04 LTS or newer, PHP 8.3+ (CI lints 8.3 to 8.5 and runs the suites on 8.3) with the `pdo_mysql`, `sodium`,
`openssl`, `xml` and `gd` extensions, MySQL 8.0+ or MariaDB 10.6+, and Apache 2.4+ or Nginx 1.18+.

### Installer (Ubuntu 24.04)

On a fresh Ubuntu 24.04 host, `scripts/install.sh` does step 1 and step 2 below in one command:
packages (nginx, PHP-FPM and its extensions, MariaDB), the code in `/var/www/opnsense` owned by a separate
`opnmgr` account and read by `www-data`, `.env` with a random database password and freshly generated keys,
the database and a user with rights on that database only, the schema and migrations, the sudo wrappers,
sudoers rules and cron jobs from `deploy/`, an nginx site with TLS, the first administrator and a staged,
signed agent package.

```bash
git clone https://github.com/agit8or1/OPNMGR.git && cd OPNMGR
composer install --no-dev                          # or add --composer below
sudo scripts/install.sh --dry-run --hostname opnmgr.example.com   # see the plan; changes nothing
sudo scripts/install.sh --hostname opnmgr.example.com
```

- **Re-run it to upgrade or repair** after updating the checkout. Existing secrets, the database, the
  administrator and staged packages are kept; only what is missing or out of date is changed.
- **TLS**: a self-signed certificate by default (firewalls will not enroll until the certificate is
  trusted), `--tls-cert FILE --tls-key FILE` for your own, or `--certbot --certbot-email you@example.com`
  for Let's Encrypt. certbot only runs with `--certbot`.
- **The administrator password** is prompted for, read from `OPNMGR_ADMIN_PASSWORD`, or generated and
  printed once. It is never accepted as an argument.
- **Unattended**: `--non-interactive` with `OPNMGR_HOSTNAME`, `OPNMGR_ADMIN_USER`, `OPNMGR_ADMIN_EMAIL`,
  `OPNMGR_ADMIN_PASSWORD` and the other variables listed in `scripts/install.sh --help`.
- **PHP security**: installed PHP packages are upgraded within their branch and verified by package revision and
  origin before any code is deployed; a PHP that stays vulnerable stops the installation (`--skip-packages` still
  verifies). Afterwards: `sudo opnmgr-php-remediate`. See [docs/PHP_SECURITY.md](docs/PHP_SECURITY.md).
- **Network**: apt only. The agent package is built from your checkout (`--agent-source release`
  downloads the signed GitHub release instead); Composer and certbot run only when asked for.

The installer is tested in CI against a simulated host (`tests/installer_test.php`), not yet on a real
fresh server: read the `--dry-run` plan first. The manual steps below remain the reference.

### 1. Server

```bash
cd /var/www
git clone https://github.com/agit8or1/OPNMGR.git opnsense
cd /var/www/opnsense

composer install --no-dev

# Creates the opnsense_fw database, every table, the reference data and the
# default settings, and records every migration it includes as applied.
# Safe to re-import: every statement is idempotent and never overwrites a value.
mysql -u root -p < database/schema.sql

mysql -u root -p -e "
  CREATE USER 'opnsense_user'@'localhost' IDENTIFIED BY 'your-secure-password';
  GRANT ALL PRIVILEGES ON opnsense_fw.* TO 'opnsense_user'@'localhost';
  FLUSH PRIVILEGES;"

cp .env.example .env
# Set at minimum DB_HOST, DB_NAME, DB_USER, DB_PASS and APP_URL.
chmod 640 .env

# Required: secrets in the database are only ever stored encrypted. (create_admin.php also
# generates the key if it is missing, and stops if it is not usable.)
php scripts/generate_master_key.php

php scripts/create_admin.php

# The code stays owned by root: sudo runs scripts from this tree as root
# (deploy/sudoers-opnsense-manager), so the web server user must not be able
# to change it. It may write only to its data directories.
chown -R root:root /var/www/opnsense
chown root:www-data .env && chmod 640 .env
for d in keys backups diagnostics logs packages downloads/plugins; do
  install -d -o www-data -g www-data -m 0750 "$d"
done
chmod 0700 keys

# Web server: nginx with deploy/nginx-opnmgr-hardening.conf included in the
# server block, or Apache with the virtual host below. Both deny .env, keys/,
# backups/ and the other data paths; without them those are downloadable.
install -m 0644 deploy/apache-opnmanager.conf /etc/apache2/sites-available/opnmanager.conf
# (set ServerName and the certificate paths; it includes deploy/apache-opnmgr-hardening.conf)
a2enmod ssl headers proxy_fcgi setenvif && a2enconf php8.3-fpm
a2ensite opnmanager && systemctl reload apache2

# Scheduled jobs (alerts, backups, update campaigns, reports, retention) and the
# validating wrappers the web UI calls through sudo.
install -d -m 0775 -o root -g www-data /var/log/opnmgr
install -m 0644 -o root -g root deploy/opnmanager.cron /etc/cron.d/opnmanager
for w in nginx certbot fail2ban service; do
  install -m 0755 -o root -g root deploy/opnmgr-$w-wrapper /usr/local/sbin/
done
install -m 0440 -o root -g root deploy/sudoers-opnsense-manager /etc/sudoers.d/opnsense-manager && visudo -c
```

### 2. Agent package

Stage the agent package before you enroll a firewall. The package is not in git. This
command downloads the one for your version from the GitHub release and verifies its
signature, checksum and contents:

```bash
php scripts/stage_agent_package.php            # prints READY: agent 1.8.2 staged (signed-release)
```

If the manager cannot reach GitHub, copy `os-opnmanager-agent-<version>.tar.gz` and its
`.release.json` from the release, then run
`php scripts/stage_agent_package.php --import <directory>`, or upload both files on
**Add Firewall**. If no release exists for your commit, `--build-local` builds the
package from the tracked source. Until a package is staged, Settings and Add Firewall
show the reason instead of an install command.

pfSense firewalls use a separate agent with its own package. Stage it the same way, with
`--platform pfsense`:

```bash
php scripts/stage_agent_package.php --platform pfsense --build-local   # READY: pfSense agent <version> staged (local-build)
php scripts/stage_agent_package.php --platform pfsense --status        # re-verify at any time
```

`--build-local` builds it from `agent/pfsense/` (reproducibly) and records its checksum.
Releases whose workflow builds the pfSense package carry it signed, and
`php scripts/stage_agent_package.php --platform pfsense` (no option) downloads and verifies
it like the OPNsense one; earlier releases do not carry it, so use `--build-local`. Plain
`--status` reports both packages.

### 3. First firewall

Open **Add Firewall**, enter a name and click **Create & Get Key**, then pick the platform
tab: **OPNsense**, **pfSense CE** or **pfSense Plus**, and copy the one command shown. It
carries the enrollment key, your server's URL and the checksum of the package you staged;
run it as root on the firewall and the firewall checks in within about two minutes. The
**Install the agent: guide** section of the same page (Add Firewall, `#install`) covers
prerequisites, troubleshooting, upgrade and uninstall for each platform, without creating a
firewall first. A firewall that has never checked in says so on its page, with a button that
issues a fresh key and shows the commands. Settings (General) shows the commands too.

#### Install the agent on OPNsense

Prerequisites: OPNsense 24.1 or later (validated on 26.7), a root shell (console option 8, or
SSH), outbound HTTPS to the manager, a manager certificate the firewall trusts, and the
package staged (step 2).

```sh
# On the OPNsense firewall, as root:
fetch -o - https://<your-opnmgr-server>/downloads/plugins/install_opnmanager_agent.sh \
  | env OPNMGR_BASE_URL=https://<your-opnmgr-server> OPNMGR_AGENT_SHA256=<shown> \
        OPNMGR_ENROLL_KEY='<key shown>' sh
```

The installer verifies the package before it changes anything on the firewall, installs the
native plugin, and then runs the plugin's own Quick Enrollment (the same
`SettingsController` action as **Services → OPNManager Agent → Enroll**) with the key. Without
`OPNMGR_ENROLL_KEY` it stops after installing, as before: paste the key into
**Services → OPNManager Agent → Quick Enrollment**. If enrollment from the shell does not
complete, the installer says so (exit code 3) and the GUI step finishes it. The one-step
enrollment from the shell has not yet run on a real OPNsense firewall.

The agent checks in every two minutes by default, logs to `/var/log/opnmanager_agent.log`
(enrollment: `/var/log/opnmanager_enrollment.log`), and is managed with
`service opnmanager_agent start|stop|restart`.

**Uninstall** (as root):

```sh
fetch -o /tmp/uninstall_opnmanager_agent.sh https://<your-opnmgr-server>/downloads/plugins/uninstall_opnmanager_agent.sh
sh /tmp/uninstall_opnmanager_agent.sh --yes
```

It removes the plugin, its rc.d script and rc.conf entry, the watchdog cron entry, the
agent's identity, credentials, state and logs, and the plugin's own `<opnmanageragent>`
section of `config.xml` (backed up first). The manager's SSH key that enrollment added to
`/root/.ssh/authorized_keys` is left for you to remove.

#### Install the agent on pfSense

> **Run on a virtual lab machine only.** The pfSense agent and its installer are tested in
> CI with stubbed tools and fixtures, and have run on one pfSense CE 2.9.2 virtual machine
> (a lab firewall, since 2026-12-22; roadmap `agent.pfsense`, `testing.pfsense_lab`). They
> have not run on pfSense Plus or on physical pfSense hardware. Try it on a firewall you can
> reach out-of-band first. Until its first check-in has reported the
> platform the firewall is read-only, and writes run only on firewalls you designate as lab
> devices.

Prerequisites: pfSense CE or pfSense Plus (both take the same agent and command), a root
shell (**Diagnostics → Command Prompt**, or SSH and console option 8), outbound HTTPS to
the manager, and the pfSense package staged on the manager (step 2). Nothing has to be
installed first: the agent uses pfSense's own PHP, `openssl`, `curl` and `fetch`.

Copy the command from the pfSense CE or pfSense Plus tab. It carries the enrollment key
and the checksum of the package you staged:

```sh
# On the pfSense firewall, as root:
fetch -o - https://<your-opnmgr-server>/downloads/pfsense/install_opnmgr_agent_pfsense.sh \
  | env OPNMGR_BASE_URL=https://<your-opnmgr-server> OPNMGR_AGENT_SHA256=<shown> \
        OPNMGR_ENROLL_KEY='<key shown>' sh
```

The installer refuses OPNsense and anything that is not pfSense, downloads the package
and checks it against that checksum before it changes anything, then installs:

| On the firewall | What |
|---|---|
| `/usr/local/opnmgr/opnmgr_agent.sh`, `opnmgr_collect.php` | the agent and its read-only collector |
| `/usr/local/etc/rc.d/opnmgr_agent.sh` | starts it at boot under `daemon(8)`, which restarts it if it exits |
| `/usr/local/etc/opnmgr_agent.conf` | manager URL and the one-time enrollment token (0600) |

It never edits `config.xml`, installs packages or touches firewall rules. There is no GUI
step: the agent enrolls itself with the key on its first run.

**Verify it checked in.** On the firewall, `/usr/local/etc/rc.d/opnmgr_agent.sh status`
and `tail /var/log/opnmgr_agent.log` (look for `Enrolled with manager`). In OPNManager the
firewall leaves *pending* within about two minutes and its Capabilities page shows
pfSense CE or Plus.

**Upgrade.** Run the install command again (Add Firewall, Settings, or **Reinstall at the
console** on the firewall's page, which also carries its hardware ID). Identity,
credentials and any settings you added to `opnmgr_agent.conf` are kept. Agent updates
offered at check-in go only to lab firewalls until pfSense is validated.

**Uninstall.** As root:

```sh
fetch -o - https://<your-opnmgr-server>/downloads/pfsense/install_opnmgr_agent_pfsense.sh | sh -s -- --uninstall
```

It stops the agent and removes its files, rc.d script, configuration, identity,
credentials, state and logs; `config.xml` is left untouched. Then delete or archive the
firewall in OPNManager.

---

## Development status

<!-- dev-status:start (generated by scripts/dev_status.php from docs/roadmap.json; do not edit) -->
<a href="ROADMAP.md"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dev-status-dark.svg">
  <img alt="Development status: development 99%, testing and validation 81%, production readiness 63%; the current release by verification stage and by category" src="docs/dev-status.svg" width="880">
</picture></a>

**Development 99%** · **Testing & validation 81%** · **Production readiness 63%** — current release, 185 items.

Stages: Production ready **117** · Validated, no CI test **8** · Tested, not validated **57** · Implemented, untested **2** · In development **1** · Not started **0**. Not counted: 3 future items and 3 validation prerequisites.

Development measures what is built, weighted by stage; untested work still counts as built. Testing & validation measures CI tests and real use separately. Validation means two OPNsense 26.7 production firewalls, plus lab runs on one pfSense CE 2.9.2 virtual machine: pfSense Plus, physical pfSense hardware, CARP pairs and OPNsense firewall restores have not been validated.

[Full roadmap](ROADMAP.md) · [How the figures are calculated](docs/DEVELOPMENT_STATUS.md) · [docs/dev-status.json](docs/dev-status.json)
<!-- dev-status:end -->

---

## Compatibility and feature availability

| | Version | Notes |
|---|---|---|
| Application | 3.152.2 | Install from `main`. |
| Agent | v1.9.10 | Newest published OPNsense package (held behind the rollout gate). Built and signed by the release workflow; stage it with `scripts/stage_agent_package.php`. |
| pfSense agent | v1.0.9 | Built from `agent/pfsense/` with `scripts/build_pfsense_agent_package.sh`; stage it with `scripts/stage_agent_package.php --platform pfsense`. Runs on a pfSense CE 2.9.2 lab firewall. |
| Minimum supported agent | 1.3.0 | Not enforced at check-in: older agents still report in, but lose health score and version-gated features. |
| Database schema | 1.4.0 | `database/schema.sql`, regenerated by `scripts/generate_schema.sh`. |

CI enforces these against `VERSION` and the published artifact — application 3.152.2,
**Agent**: v1.9.10 — so no reference in the tree can drift out of step.

Feature availability depends on the agent version a firewall is actually running:

| Feature | Requires | Status |
|---|---|---|
| Check-ins, system stats, traffic, latency | agent 1.3.0+ | Released |
| Configuration backup, restore, drift | agent 1.3.0+ | Released |
| Fleet updates, rings, HA-safe ordering | agent 1.3.0+ | Released |
| Updates in the weekly maintenance window, scheduled or automatic (opt-in), reboot if required | agent 1.3.0+ | Released in 3.130.0; tested on a simulated fleet, not yet run on a real firewall |
| Vulnerable packages ranked by CISA KEV (known exploited) and FIRST EPSS | agent 1.9.4+ | Released in 3.131.0; tested on synthetic data and checked against the real published files, not yet deployed |
| Customer path checks on rollouts (DNS, VPN service, internet) | server + probe ([tools/opnmgr-probe](tools/opnmgr-probe/README.md)), opt-in per campaign | Released in 3.81.0; fixture- and local-manager-tested |
| Incidents and maintenance windows | server only | Released |
| Web GUI access restriction, outbound lockdown | agent 1.3.0+ | Released. Queued as a policy the agent applies; see the note below. |
| Health telemetry — gateways, VPN, CARP, services, certificates | agent 1.6.2+ | Released. 1.6.0 reported no gateways and 1.6.1 miscounted services; use 1.6.2. |
| AI configuration review | server only, opt-in | Released, off by default. Secrets are redacted before anything leaves your server and redaction cannot be disabled. |
| Security Center: IP reputation, DNS filtering, geographic restrictions, security profiles, exposure and risk score, exceptions, security reports | server; enforcement through policy templates | Released (3.89.0–3.106.0). Writes to firewalls are planned and approved like any template. Where a capability is still untested on a firewall's platform or version, apply is limited to firewalls designated as lab devices; validation per item is in [ROADMAP.md](ROADMAP.md). |
| Emergency blocking | agent 1.8+ (runtime table) | Released in 3.98.0; not yet exercised on a production firewall. |
| VPN Manager: WireGuard and OpenVPN remote access, WireGuard and IPsec site-to-site, VPN designer, per-tunnel alerts | server; OPNsense only | Released (3.95.0–3.102.0). Built against OPNsense's configuration models and tested on sanitized 26.7 configurations; apply is limited to lab firewalls until validated on a real device. |

Firewalls below the health minimum are shown as *not reporting* rather than as
failures. Anything present in this repository but not listed above should be treated
as source-only until it appears in [CHANGELOG.md](CHANGELOG.md).

**Platforms.** OPNsense, pfSense CE and pfSense Plus can be managed side by side
(3.79+). Only OPNsense has been validated in production. pfSense CE support is
tested against fixtures and stubs and validated per capability on one pfSense CE 2.9.2
virtual lab machine; pfSense Plus and physical pfSense hardware are unvalidated. Write
operations on pfSense run only on firewalls you designate as lab devices. The
per-action status is in [docs/CAPABILITY_MATRIX.md](docs/CAPABILITY_MATRIX.md). The full matrix,
detection rules, agent packaging and enrollment are in
[docs/PLATFORMS.md](docs/PLATFORMS.md). New modules: [policy templates](docs/POLICY_TEMPLATES.md),
[VPN topology](docs/VPN_TOPOLOGY.md), [VPN Manager](docs/VPN_MANAGER.md), [Security Center](docs/SECURITY_CENTER.md), [customer reports](docs/CUSTOMER_REPORTS.md),
[integrations](docs/INTEGRATIONS.md).

**Validated on** OPNsense 26.7 (FreeBSD 14), which is what the maintainer's own fleet
runs. Earlier releases may work — the agent needs only a POSIX shell, `fetch` and
`configctl` — but are not tested. Firewalls need outbound HTTPS to the manager; check-ins
need no inbound port, but remote access tunnels and some maintenance need SSH from the
manager to the firewall.

### Known limitations

- **The agent package is not in this repository.** The release workflow builds it from
  `plugin/os-opnmanager-agent/` and attaches it, signed, to each GitHub release, and
  `scripts/stage_agent_package.php` puts it on your manager (Quick Start step 2). The
  installer fetches the package from *your* manager, never from a third party.
- **Customer checks see only what a probe can reach.** The probe tests DNS, a TCP
  connection and one HTTPS request from wherever you run it. It does not prove an
  application works end to end. Clean-install enrollment and customer checks are tested
  against fixtures and a local manager, not yet against a live OPNsense firewall: see
  [CHANGELOG.md](CHANGELOG.md) for 3.81.0.
- **Agent request signing is in every released agent since 1.6.5** (OPNMGR 3.46.0) and
  in the pfSense agent: each adopts its api_key/secret and signs every POST, and the
  manager verifies HMAC-SHA256. Since 3.85.0 clean installs start at `agent_auth_mode =
  require_signed`, and a missing or invalid setting enforces it. Older installations keep
  the mode they stored, with a warning banner, until an administrator switches. Settings →
  Agent authentication lists which firewalls still rely on legacy authentication; see
  [docs/AGENT_AUTH_MIGRATION.md](docs/AGENT_AUTH_MIGRATION.md).
- **The two firewall lockdown policies have not been exercised against a live
  OPNsense firewall by the maintainer of this change.** They edit `/conf/config.xml`,
  back it up first, validate the result before installing it, and restore the backup
  if the filter reload fails — and the generator is tested by running the real
  scripts against a sample configuration. But the effect on a production firewall is
  untested. Apply to one firewall you can reach out-of-band before using them across
  a fleet.
- **The project itself carries no LTS line or published release cadence.** Treat it
  as actively developed software and read the changelog before upgrading. (Commercial
  hosting and support are available separately — see [Support](#support).)

### Upgrading

`git pull` is usually enough. Since 3.26.0 the two-factor enrolment QR is rendered
on your own server, which added one Composer dependency — run
`composer install --no-dev` after pulling, or the two-factor setup page will fail to
load.

### Releases

Releases are published on [GitHub Releases](https://github.com/agit8or1/OPNMGR/releases);
the newest is marked *Latest*. Releases since 3.137.1 carry the signed agent packages and
a `SHA256SUMS` file. A few patch versions since then, versions 3.81.4 to 3.137.0, and some
before 3.22 shipped on `main` without a tagged release. [CHANGELOG.md](CHANGELOG.md)
is the authoritative history and the version on `main` is the one in [VERSION](VERSION).
How to check a downloaded agent package: [docs/RELEASE_VERIFICATION.md](docs/RELEASE_VERIFICATION.md).

---

## Documentation

| | |
|---|---|
| [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md) | Full screenshot gallery — 52 captures in both themes. |
| [ROADMAP.md](ROADMAP.md) | Development status: every feature, deficiency and future item with its development, testing, validation and readiness. Generated from [docs/roadmap.json](docs/roadmap.json). |
| [docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md) | How the three progress indicators are calculated. |
| [CHANGELOG.md](CHANGELOG.md) | Full release-by-release history. |
| [FEATURES.md](FEATURES.md) | What each part of the product does, with links to its documentation. |
| [docs/UPGRADING.md](docs/UPGRADING.md) | Upgrading the server and the agent fleet. |
| [docs/PHP_SECURITY.md](docs/PHP_SECURITY.md) | PHP security of the server: the check, the baseline, remediation and where it is enforced. |
| [SECURITY.md](SECURITY.md) | Reporting a vulnerability, supported versions, and the detailed security controls. |
| [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) | Trust boundaries, data at rest and in transit, who can affect many firewalls, residual risk. |
| [docs/HARDENING.md](docs/HARDENING.md) | Operator hardening checklist with checks and rollback. |
| [docs/UPDATE_TRUST.md](docs/UPDATE_TRUST.md) | How agent, firmware, configuration and manager updates are trusted, approved and logged. |
| [docs/SECURITY_CLAIMS.md](docs/SECURITY_CLAIMS.md) | Inventory of public security statements and the evidence behind each. |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to propose a change, and what it must pass. |
| [docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md) | Engineering, security and code quality standards every change follows. |
| [docs/TESTING.md](docs/TESTING.md) | Running the tests and checks, and what CI runs. |
| [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) | What a release must satisfy before it ships. |
| [docs/walkthrough-script.md](docs/walkthrough-script.md) | Walkthrough transcript and narration script. |

---

## Security & Code Quality

Security, reliability and code quality are ongoing priorities throughout OPNManager's development. It manages
firewalls, so every change reaches the main branch through a pull request that must pass several layers of automated
testing, code analysis and security checks, and the whole project is checked again every week. The repository does not
require a second person to approve a pull request.

Our development practices include:

- **Security reviews.** Reviews of the code and security controls for weaknesses and insecure coding practices,
  recorded when they happen (for example [docs/SECURITY_REVIEW_2026-12-15.md](docs/SECURITY_REVIEW_2026-12-15.md));
  findings are fixed and pinned by regression tests. They are done by the project, partly with AI tools; they are not
  independent assessments.
- **Vulnerability and CVE monitoring.** Every PHP and JavaScript dependency is checked against published security
  advisories on every change and every week.
- **Automated code analysis.** Static analysis, linting and security code analysis look for coding errors, insecure
  patterns, unnecessary complexity and maintainability problems; new findings block a change.
- **Dependency and supply chain security.** Locked, reproducible dependency installs, pinned build tools and actions,
  a review of every dependency a change adds, and a software bill of materials.
- **Credential and secret protection.** Automated scans help prevent passwords, API keys, tokens and other sensitive
  values from being committed.
- **Performance and efficiency.** Tests cap the database work of the busiest pages and of an agent check-in, at more
  than one fleet size, so a slowdown fails the build.
- **Automated and regression testing.** Over a hundred automated test suites cover the application's functions and
  its existing security controls, including clean installs and upgrades.
- **AI-assisted code review.** AI-assisted development and review tools are used alongside conventional engineering
  and automated analysis to help find defects and improvements.
- **Ongoing checks.** The full CI pipeline and CodeQL run on every change and again weekly; no independent
  third-party security assessment of OPNManager has been done.
- **Responsible vulnerability management.** Reported concerns are investigated and prioritised by severity,
  exposure and potential impact, and fixed issues are disclosed through
  [security advisories](https://github.com/agit8or1/OPNMGR/security/advisories).

We believe in transparency, continuous improvement and responsible vulnerability disclosure. No software can be
guaranteed free of vulnerabilities, but we are committed to continually improving the security, reliability and
quality of OPNManager.

If you discover a potential security concern, please follow our [Security Policy](SECURITY.md) to
[report it privately](https://github.com/agit8or1/OPNMGR/security/advisories/new).

What each public security statement rests on: [docs/SECURITY_CLAIMS.md](docs/SECURITY_CLAIMS.md).

[![Security checks](https://github.com/agit8or1/OPNMGR/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/agit8or1/OPNMGR/actions/workflows/ci.yml) [![Source security evidence](https://github.com/agit8or1/OPNMGR/actions/workflows/msz-source-evidence.yml/badge.svg?branch=main)](https://github.com/agit8or1/OPNMGR/actions/workflows/msz-source-evidence.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/agit8or1/OPNMGR/badge)](https://scorecard.dev/viewer/?uri=github.com/agit8or1/OPNMGR)

See the [secure development standard](SECURITY-ASSURANCE.md), [vulnerability disclosure policy](SECURITY.md), and [CI evidence](https://github.com/agit8or1/OPNMGR/actions). Workflow badges report actual runs, not a guarantee of security or certification. Source SBOMs and attestations apply to their identified source snapshot, not separate release binaries.

More: [automated checks](https://github.com/agit8or1/OPNMGR/actions) ·
[engineering standards](docs/ENGINEERING_STANDARDS.md) · [testing](docs/TESTING.md) ·
[contributing](CONTRIBUTING.md) · [release checklist](docs/RELEASE_CHECKLIST.md)

## Security

Agents authenticate with a per-firewall API key and HMAC signing secret. Stored secrets
(agent keys, the database copy of SSH private keys, MFA secrets and recovery codes, service
credentials) are encrypted at rest with XChaCha20-Poly1305 keyed from `.env`. Configuration
backups and the manager's own backup archive are **not** encrypted; protect them as described
in [docs/HARDENING.md](docs/HARDENING.md). The manager signs its agent update manifest (Ed25519) and checks each
package's SHA-256 before offering it; the installer keeps the previous package and rolls
back if the new one does not start. Agents from 1.9.5 also pin the manager's release key
and verify the signed manifest themselves before installing (recorded once in production,
1.9.8 to 1.9.9 on 2026-12-23); older agents rely on HTTPS and the SHA-256 the manager supplies (see [SECURITY.md](SECURITY.md#agent-update-integrity)). Remote operations go through a validated action catalogue;
raw shell is a separate, audited, administrator-only path that is off unless enabled.
Certificate monitoring collects metadata, never private key material; note that configuration
backups contain whatever the firewall's own configuration holds, including certificate private keys.

Since 3.80.1 ([GHSA-r7xj-q84q-rpwc](https://github.com/agit8or1/OPNMGR/security/advisories/GHSA-r7xj-q84q-rpwc)):

- **Every action checks the caller's role, not only their login.** Each page or endpoint
  that writes, queues or executes requires its capability from `inc/permissions.php`;
  [`tests/role_gate_test.php`](tests/role_gate_test.php) fails CI when one does not.
- **A firewall's first check-in is tied to its enrolment token.** An unbound firewall can
  be claimed only within `agent_claim_window_hours` (default 24) of a single-use token
  being redeemed for it, not by anyone who knows its id.
- **Secure defaults.** Raw shell is off and administrator two-factor is required unless
  an installation has stored otherwise; both are on **Settings > Security Policy**.
  Since 3.80.3 a clean install stores these values (`schema.sql` seeds them and records
  every migration it contains, so the first `migrate.php` changes nothing).
- **No plaintext fallback.** Without a usable `OPNMGR_MASTER_KEY` (unset, malformed, or
  no sodium extension) new secrets are refused rather than stored in plaintext, and
  administrators see a banner naming the cause. `scripts/create_admin.php` generates
  the key at install and stops if it is not usable.

Read [SECURITY.md](SECURITY.md) before exposing an installation, and report
vulnerabilities through the process described there rather than in a public issue.

## Contributing

Issues and pull requests are welcome — there are
[templates](https://github.com/agit8or1/OPNMGR/issues/new/choose) for bugs, features
and questions; [CONTRIBUTING.md](CONTRIBUTING.md) explains what a change must pass. CI lints
every PHP and shell file, validates Composer dependencies, runs the security regression suite,
and enforces that `VERSION` and every version reference derived from it agree.

Every change that touches product code also updates the roadmap: edit
[docs/roadmap.json](docs/roadmap.json), run `php scripts/dev_status.php`, and commit
the regenerated files with the change. CI fails otherwise. The rules are in
[AGENTS.md](AGENTS.md).

## Support

- [Issues](https://github.com/agit8or1/OPNMGR/issues) for bugs and questions
- **Managed hosting and paid support are available** — see
  [mspreboot.com](https://mspreboot.com) or
  [get in touch](https://mspreboot.com/contact)

OPNManager itself stays free, MIT-licensed and self-hosted. Nothing in the project
requires an engagement, and everything documented here works without one.

---

## MSP Zero ecosystem

OPNManager is one of six free, self-hosted tools built from 24 years of MSP operations.
Each tool runs independently. Integrations are optional.
Visit [MSP Zero](https://mspzero.com/) for project status and installation guides.

| Project | What it does |
|---|---|
| [ClientSt0r](https://github.com/agit8or1/clientst0r) | MSP operations, PSA, service desk and customer documentation |
| [Rem0te](https://github.com/agit8or1/rem0te) | Self-hosted RMM and remote support |
| [OPNMGR](https://github.com/agit8or1/OPNMGR) | OPNsense firewall fleet management |
| [Depl0y](https://github.com/agit8or1/Depl0y) | Proxmox infrastructure and hardware management |
| [St0r](https://github.com/agit8or1/St0r) | UrBackup administration and recovery verification |
| [m0nitor](https://github.com/agit8or1/m0nitor) | Network traffic visibility and security monitoring |

Directory: [Open Source Alternative](https://opensourcealternative.dev/).

For optional managed hosting, commercial support or MSP consulting, see [MSP Reboot](https://mspreboot.com). None of those services is required to use OPNManager; it remains free, self-hosted and MIT licensed.

## License

MIT — see [LICENSE](LICENSE).

---

<sub>OPNManager is an independent project. It is not affiliated with, endorsed by, or
sponsored by Deciso B.V. or the OPNsense project. "OPNsense" is a registered trademark
of Deciso B.V.</sub>
