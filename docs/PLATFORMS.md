# Mixed fleets: OPNsense, pfSense CE, pfSense Plus

Since 3.79.0 OPNManager manages OPNsense and pfSense (Community Edition and
Plus) side by side. This page is the reference for what that means in
practice: how a platform is identified, what each platform can and cannot do
from OPNManager, and how much of it has been exercised on real hardware.

> **Validation status (2026-11-06).** OPNsense support is exercised daily on
> two production OPNsense 26.7 firewalls. **No pfSense device — CE or Plus —
> has been available to this project.** Every pfSense operation is
> implemented and covered by fixture/stub tests, and shows as *untested* in the
> product until an administrator records a lab validation. Nothing on this page
> should be read as "live-tested on pfSense".

## 1. Detection

The platform is decided from evidence, recorded with its source and
confidence, and re-checked on every check-in (`inc/platform/platform.php`,
`platform_detect()`):

| Evidence | Says | Confidence |
|---|---|---|
| `opnsense-version` binary present (agent probe) | OPNsense | high |
| `/etc/inc/globals.inc` with `'xml_rootobj' => 'pfsense'` (agent probe) | pfSense | high |
| latest backup's root element `<opnsense>` / `<pfsense>` | that product | high |
| legacy plugin agent (1.x) reporting `opnsense-version` output | OPNsense | medium |
| agent self-declares a family with no marker | that family | medium |
| FreeBSD version | **nothing** — both products run FreeBSD | — |

pfSense edition: `/etc/inc/globals.plus.inc` exists only on Plus; otherwise a
`2.x` version is CE and a `YY.MM` version is Plus; anything else is `unknown`.

If sources disagree the firewall is recorded as unknown with the conflict
text, and is read-only until resolved. A firewall whose platform has not been
verified within `platform_verification_stale_hours` (default 24) has its
supported capabilities shown as **stale** and write operations refused.

## 2. Capability states

| State | Meaning | Write operations |
|---|---|---|
| supported | implemented, and validated (OPNsense baseline or a recorded lab validation for that platform/edition/version prefix) | allowed |
| untested | implemented, never exercised on a live device of that platform/version | **only on designated lab firewalls** |
| unavailable | implemented, but a dependency/probe is missing on this device | refused |
| unsupported | the platform cannot, or OPNManager does not implement it | refused |
| stale | would be supported, but verification is too old | refused |

Pages: **Compatibility** (fleet + implementation matrix) and each firewall's
**Capabilities** page (`firewall_capabilities.php?id=`), where administrators
designate lab devices and record validations with evidence.

## 3. Compatibility matrix

| Capability | OPNsense | pfSense CE | pfSense Plus | Unknown |
|---|---|---|---|---|
| Check-in, inventory, telemetry | supported | untested | untested | read-only |
| Gateways / services / certificates | supported (configctl, Python collector) | untested (pfSense PHP includes: `gwlb.inc`, `service-utils.inc`) | untested | — |
| VPN status (WireGuard / IPsec / OpenVPN) | supported | untested (`wg`, `ipsec_list_sa()`, `openvpn_get_active_*()`) | untested | — |
| CARP / HA detection | supported | untested | untested | — |
| Configuration backup | supported | untested | untested | read-only |
| Configuration interpretation | supported (fixtures from real 26.7 configs) | untested (synthetic fixtures) | untested (synthetic fixtures) | — |
| Ping / traceroute / DNS | supported | untested | untested | read-only |
| Firmware update check | supported | untested (`pfSense-upgrade -c`) | untested | — |
| Service start/stop/restart | supported (`configctl`) | untested (`pfSsh.php playback svc`) | untested | blocked |
| Reboot | supported | untested | untested | blocked |
| Configuration restore | untested (`Config::restoreBackup()`; never executed) | untested (`config_restore()`; needs probe) | untested (needs probe) | blocked |
| Firmware installation | supported (`opnsense-update -bkp`) | untested (3.140.0: `pfSense-upgrade -c`, then `pfSense-upgrade -y` detached; lab firewalls only) | untested | blocked |
| Agent update | supported (rollout-gated) | untested | untested | blocked |
| Remote GUI / SSH tunnel | supported | untested (3.139.0: on-demand SSH tunnel, key kept in config.xml; used signed-in on the CE 2.9.2 lab VM) | untested | blocked |
| Template preview | supported | untested | untested | — |
| Template application | untested (needs agent 1.8 probe) | untested (needs probe) | untested (needs probe) | blocked |
| Firewall rule editor (add/edit/enable/delete/move) | through template application | 3.140.0: `<filter>` rules by tracker, through template application | as CE | blocked |
| Raw shell | supported (admin only) | untested | untested | blocked |

How pfSense firmware installation works (3.140.0): the flags were read from
`pfSense-upgrade -h` on the CE 2.9.2 lab VM (`-c` check, `-y` assume yes,
`-l` log file). `pfSense-upgrade -c` exits 0 even when it cannot reach the
repository, so the command reads its output: only "... is available" starts
`pfSense-upgrade -y` (detached with `daemon -f`, because the upgrade ends in a
reboot and can outlast the agent's 300 s command limit); "up to date" and a
failed check are reported as such and install nothing. A started upgrade is
recorded as `started`; the version reported after the reboot is the evidence.
Only the failed-check path has run on a device (the lab VM has no WAN).

## 4. Where OPNsense was assumed, and what replaced it

| Area | Assumption found | Now |
|---|---|---|
| Structured commands | `configctl` for services, gateways, VPN; `opnsense-update` | built by the platform adapter (`inc/platform/adapters.php`); unknown platforms get only base-FreeBSD read-only diagnostics |
| Legacy endpoints | ~20 files insert shell text into `firewall_commands` directly | every queued command passes `platform_delivery_verdict()` at check-in; commands using the other product's tools, or raw shell on unverified/untested platforms, are closed as failed with the reason |
| Firmware updates | check-in answered every update request with `opnsense-update -bkp` | gated on `firmware.install`; refused requests recorded as `unsupported` |
| Agent updates | one OPNsense plugin installer for every agent | pfSense agents get their own installer, gated on `agent.update` |
| Backups | upload accepted only `<opnsense>` | the firewall's own root is required; unverified firewalls accept either and the root feeds detection |
| Restore | `configctl firmware restore` — **an action that does not exist in OPNsense core**, so no restore could ever have worked; no OPNsense/pfSense distinction | platform-native locked install; manager and firewall both refuse the other product's XML |
| Remote tunnel | pf rule via OPNsense syshook | refused on platforms without it, with the reason |
| Health collection | Python + configctl | separate pfSense collector in PHP using pfSense's own includes |
| Agent | MVC plugin, configd actions | separate pfSense agent (below); the plugin is never installed on pfSense |
| `configure_alternate_hostnames()` | OPNsense agent `sed`-edits `config.xml` | unchanged on OPNsense (existing behaviour); the pfSense agent never edits `config.xml` |

## 5. Agents

### OPNsense: `os-opnmanager-agent` plugin (1.8.0)

Unchanged mechanism. 1.8.0 adds a `platform` block to every check-in
(markers, product/FreeBSD/config versions, relevant packages, tool probes,
including whether `Config::restoreBackup()` exists). It is published held:
the rollout gate (`scripts/agent_rollout.php`) must promote it before any
firewall is offered it.

### pfSense: `agent/pfsense/` (1.0.8)

Staged and signed like the OPNsense agent. First run on a real device on 2026-12-22: a pfSense CE 2.9.2 lab VM
(roadmap `testing.pfsense_lab`). That run found the gaps fixed in 1.0.4:
- **Install over SSH never returned:** the agent kept the session's descriptors. It now starts under `daemon -f`.
- **DHCP LAN not reported:** a DHCP LAN's address was missing. It is now read from the interface.
- **Missing sections:** CPU, the resolver check, package updates and the firmware update status were never sent.
  They now are, in the OPNsense agent's formats.

**Status on the firewall (1.0.5).** The installer adds an **OPNManager Agent** dashboard widget (Dashboard, "+",
Available Widgets) and the page **Status: OPNManager Agent** (`/status_opnmanager_agent.php`, the widget's title link).
They show whether the agent runs, the manager it reports to, enrolment, the last successful check-in, the last
failure with the manager's reply, and the last 60 log lines. Both only read files; config.xml is not changed (pfSense
lists every `widgets/widgets/*.widget.php` on its own, so no menu entry is written). The page is covered by its own
privilege (`page-status-opnmanager-agent`); administrators have it through "All pages".

**Emergency blocks (1.0.7).** pfSense empties the `OPNMGR_EMERGENCY` table (an empty host alias) on every filter
reload and at boot. At each check-in the agent sets it to the unexpired entries of `/var/db/opnmgr/emergency.list` and
drops expired lines; nothing happens while the table is not loaded (no profile with emergency blocking deployed).

**Quick check-ins after commands (1.0.8).** A push is a chain of steps (apply, read-back, verify, confirm) that the
manager's reconciler advances every two minutes, each needing a check-in. After running commands the agent checks in
every 20 seconds until nine quick check-ins (three minutes) pass without a command, never more than 45 in a row; a
failed check-in always backs off to the normal interval.

**Speed tests and latency (1.0.6).** The agent handles the manager's `run_speedtest` word itself, with the OPNsense
agent's arguments and result format. Until 1.0.6 the word ran as a shell command, failed with "not found", and was
reported as completed; the manager now refuses speed tests for pfSense agents before 1.0.6.
- **Ookla** (the per-firewall engine, after the Ookla terms are recorded): Ookla's FreeBSD CLI package, fetched from
  Ookla, with the package and binary checksums pinned; only the binary goes to `/usr/local/opnmgr/bin/speedtest`. It
  is never installed through pkg. It runs on pfSense CE 2.9.2.
- **iperf3** only when iperf3 is already installed; the agent installs no packages and otherwise reports that the
  Ookla engine is needed.
- **Latency:** every check-in carries `latency_stats`, the round trip to the manager (three pings; when the manager
  does not answer ICMP, the average of 8.8.8.8 and 1.1.1.1), which the manager charts as on OPNsense.

| File on the firewall | Purpose |
|---|---|
| `/usr/local/opnmgr/opnmgr_agent.sh` | check-in loop, credential adoption, request signing, command execution |
| `/usr/local/opnmgr/opnmgr_collect.php` | telemetry + platform probe, using pfSense's PHP includes (read-only) |
| `/usr/local/etc/rc.d/opnmgr_agent.sh` | started at boot; runs the agent under `daemon(8) -f -r` |
| `/usr/local/etc/opnmgr_agent.conf` | `SERVER_URL`, `VERIFY_SSL`, one-time `ENROLL_TOKEN` (0600) |
| `/usr/local/etc/opnmanager_{hardware_id,api_key,api_secret}` | identity and credentials — same names as the OPNsense agent, so manager-side commands are shared |
| `/usr/local/opnmgr/opnmgr_status.php` | 1.0.5: reads the agent's state for the status page and widget |
| `/usr/local/www/status_opnmanager_agent.php`, `widgets/widgets/opnmanager_agent.widget.php`, `widgets/include/opnmanager_agent.inc` | 1.0.5: Status: OPNManager Agent page and dashboard widget (removed by `--uninstall`) |
| `/var/db/opnmgr_agent/status` | 1.0.5: outcome of the last check-ins (times, consecutive failures, last error), `key=value`, parsed by the page, never sourced |
| `/usr/local/opnmgr/bin/speedtest`, `/var/db/opnmgr-ookla/` | 1.0.6: Ookla's CLI (checksum-pinned, fetched on the first Ookla test) and its licence-acceptance home |
| `/var/db/opnmgr/cpu_state.json` | 1.0.4: the previous `kern.cp_time` sample, so `health.cpu` is utilisation since the last check-in |
| `/var/db/opnmgr/pkg_upgrade.txt`, `firmware_check.txt` | 1.0.4: cached `pkg upgrade -n` and `pfSense-upgrade -c` output, refreshed by a detached job at most every six hours (retried after an hour); a failed run (no network) never replaces a good one, so the manager shows unknown rather than "up to date" |
| `/var/db/opnmgr/pkg_audit.json` | 1.0.3: cached `pkg audit -F -q --raw=json` result, refreshed by a detached job (`daemon -f`) at most every six hours; reported as `health.vulns` (vulnerable packages). A failed audit never replaces it |

Build, stage, serve — the same path as the OPNsense package
(`inc/pfsense_agent_package.php`, beside `inc/agent_package.php`):

- **Build**: `scripts/build_pfsense_agent_package.sh` (`OUT_DIR` to build
  elsewhere) makes a reproducible `opnmgr-agent-pfsense-<version>.tar.gz` of
  exactly the three agent files and refuses a tree whose agent, installer and
  `PFSENSE_AGENT_VERSION` disagree. `scripts/check_versions.php` (CI) checks
  those three plus the README and this page.
- **Release**: `.github/workflows/release.yml` builds it twice, requires
  identical bytes, signs a release record (same project key, `platform:
  pfsense`) and attaches both to the GitHub release.
- **Stage**: `php scripts/stage_agent_package.php --platform pfsense`
  (`--build-local`, `--import <dir>`, `--status`; plain `--status` reports
  both platforms). It verifies the package (signed record, or a local build
  of the tracked source; a package already on disk with no record is adopted
  only if its contents match that build), copies it into
  `downloads/pfsense/` with its record and a `.sha256` file, never replaces
  different bytes, and re-signs `downloads/manifest.json`, which now lists
  the pfSense package and installer. `scripts/deploy.sh` keeps production's
  `downloads/pfsense/*.local.json` like the OPNsense records.
- **Serve**: the installer, `downloads/pfsense/install_opnmgr_agent_pfsense.sh`,
  is tracked in git (like `downloads/plugins/install_opnmanager_agent.sh`).
  Settings and Add Firewall show a pfSense command only while
  `pfsense_package_readiness()` verifies the staged package, and the command
  pins its SHA-256 (`OPNMGR_AGENT_SHA256`); otherwise they show why and the
  command that fixes it. Update offers at check-in (lab firewalls only) pin it
  too.

The installer refuses OPNsense and anything without pfSense's `globals.inc`,
refuses a package that does not match the pinned checksum (without one it
falls back to the `.sha256` file and warns), and never edits `config.xml`,
installs packages or touches rules. It does not need Python, configctl or
any package. Re-running it upgrades and keeps identity, credentials and
operator settings; `OPNMGR_HARDWARE_ID` only seeds a firewall that has no
identity. `--uninstall` (`fetch -o - <manager>/downloads/pfsense/install_opnmgr_agent_pfsense.sh | sh -s -- --uninstall`)
stops the agent and removes everything it installed or wrote, including
identity, credentials, state and logs, and leaves `config.xml` untouched.
`OPNMGR_VERIFY_ONLY=1` downloads and verifies without changing anything.
`tests/pfsense_install_test.php` runs it under a fake root with stubbed
`fetch`, `sha256`, `id`, PHP and rc.d script.

**Not run on a real pfSense device.** Installation, upgrade, uninstall,
check-in and persistence across pfSense upgrades have not been verified on a
device (roadmap `testing.pfsense_lab`).

### Protocol and request signing (both agents)

Reconciled against source, not documentation: both agents adopt
`agent_credentials.api_key`/`api_secret` from a check-in response, then send
`X-OPNMGR-API-Key` and sign every POST with HMAC-SHA256 over
`METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256HEX(BODY)` — exactly the canonical
string `inc/agent_auth.php` verifies. `tests/agent_request_signing_test.php`
(OPNsense) and `tests/pfsense_agent_test.php` (pfSense) execute the shipped
shell functions and check the output against that computation. (The pfSense
test caught that credentials are nested under `agent_credentials`.) The
plugin README's `configctl opnmanager_agent checkin` and "OPNsense 24.1 or
later" remain accurate for OPNsense; nothing there applies to pfSense.

## 6. Enrollment

**Add Firewall** creates the record and an enrollment key (base64 JSON with
the server URL and a single-use token, 24 h). OPNsense: run the command from the
OPNsense tab, which installs the plugin and runs its Quick Enrollment with the key
(`OPNMGR_ENROLL_KEY`; without it, paste the key under *Services → OPNManager Agent*).
Add Firewall also carries the install guide for both platforms. pfSense CE or Plus: copy
the command from the pfSense tab (same agent for both) and run it as root,

    fetch -o - https://<manager>/downloads/pfsense/install_opnmgr_agent_pfsense.sh \
      | env OPNMGR_BASE_URL=https://<manager> OPNMGR_AGENT_SHA256=<pinned> \
            OPNMGR_ENROLL_KEY='<key>' sh

The agent enrolls itself with the key on its first run; there is no GUI step.
README "Install the agent on pfSense" covers verification, upgrade and uninstall.

The firewall is read-only until its first check-in has reported the platform.

## 7. Privileges and dependencies

| | OPNsense | pfSense |
|---|---|---|
| Runs as | root (plugin service) | root (rc.d, `daemon(8)`) |
| Required | `curl`, `openssl`, Python 3 (base) | `/usr/local/bin/php` (base), `openssl`, `curl` (base) |
| Optional | `wg`, `swanctl` for VPN detail | WireGuard package, `swanctl` |
| Manager | PHP 8, MariaDB 10.6+ | same |

## 8. Netgate Nexus and third-party APIs

Investigated 2026-11-06 against Netgate's documentation:

- **Nexus** is Netgate's multi-instance management controller for **pfSense
  Plus only** (docs say 25.07+, the product page says 25.11+ — they disagree),
  licensed separately, with managed devices reached over a Nexus zero-trust
  VPN. The REST API is described by an OpenAPI schema (github.com/Netgate/pfsense-api)
  but its authentication flow is not publicly documented, and it is not
  available on CE. With no Plus device or Nexus licence available, OPNManager
  **does not use Nexus**; the pfSense agent only reports whether a Nexus
  package is installed (`netgate_nexus_pkg` probe).
- **pfSense-pkg-RESTAPI** (pfrest / jaredhendrickson13) is a **third-party**
  package. It is not a dependency of anything here. If added later it must be
  an optional adapter, labelled third-party.

## 9. Lab validation procedure

1. Enroll a non-production device; confirm its Capabilities page shows the
   expected platform with high confidence.
2. Designate it as a lab device (Capabilities page, administrators).
3. Exercise one capability, verify the result **on the firewall itself**.
4. Record the validation with what was run and observed; it applies to that
   platform/edition and version prefix.

Record here, for each validation: platform, edition, exact version, agent
build, operation, result. *(None recorded yet.)*
