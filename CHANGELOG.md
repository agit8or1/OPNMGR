# OPNManager Changelog

All notable changes to OPNManager are documented here.

**Last Updated**: January 1, 2027

---

## Version 3.152.2
**Released**: January 1, 2027 | **Agent**: v1.9.10 | **pfSense agent**: v1.0.9

### Fixed
- The dashboard's firewall table always shows when a firewall needs a reboot, next to its version. Before, it was only in the Updates column, which the dashboard hides when the table does not fit: on most screens the mark was missing.
- A pending reboot is a warning in Needs attention, no longer information, and says "Reboot needed to finish an update".

No database migration.

---

## Version 3.152.1
**Released**: January 1, 2027 | **Agent**: v1.9.10 | **pfSense agent**: v1.0.9

### Fixed
- The "reboot needed" mark stays until the firewall has rebooted. Before, it went out a week after an update, when the finished update command was removed from the history. Firewalls that lost it get it back at their next check-in.
- Queuing a reboot no longer clears the mark at once: it goes out when the firewall reports that it has started again.
- The dashboard's recent activity shows completed firmware updates. The time of an update was never saved, so they did not appear.

Database migration: `0101_update_completed_at.sql` (applied by the updater).

---

## Version 3.152.0
**Released**: January 1, 2027 | **Agent**: v1.9.10 | **pfSense agent**: v1.0.9

### Added
- The System Update page, the installer and the deploy script say when PHP libraries are older than the release expects. An update does not install libraries by itself: run composer install --no-dev in the git checkout.

### Changed
- OPNManager now needs PHP 8.3 or newer, so Ubuntu 24.04 or newer. PHP 8.1 and 8.2 (Ubuntu 22.04) are no longer supported. The updater, the installer and the deploy script stop on an older PHP before they change anything, and the installed release keeps running. Steps for those servers are in docs/UPGRADING.md.

### Security
- The SAML sign-in libraries are updated (php-saml 4.7.0, xmlseclibs 5.0.3) for a published advisory. Run composer install --no-dev to install them. OPNManager already refused the affected input, and SAML is off by default.
- SAML responses signed with a RIPEMD-160 digest are refused, like SHA-1.

No database migration.

---

## Version 3.151.5
**Released**: January 1, 2027 | **Agent**: v1.9.10 | **pfSense agent**: v1.0.9

### Changed
- The included Agit8or Connect SDK and application catalog are updated to the published release 1.3.0 (catalog 0.5.0). Pairing, events and what OPNManager shares are unchanged, and Connect stays off by default. The new shared contracts for companies, sites, contacts and tickets are included in the SDK but OPNManager does not use them yet.

---

## Version 3.151.4
**Released**: December 31, 2026 | **Agent**: v1.9.10 | **pfSense agent**: v1.0.9

### Fixed
- Rule records (owner, justification, review date) keep one record per copy for an OPNsense rule that is in both the current and the old rules section under the same ID. Before, the two copies shared one record that described only one of them. The record page says which copy it shows and links to the other.
- Temporary access notices a change to either copy of such a rule when it checks that the firewall did not change meanwhile. Before, a change to one of the copies went unnoticed.
- The agent rollout command no longer lists pfSense firewalls as due for the OPNsense agent, or counts them in the audit log. They were never offered it.

Database migration: `0100_rule_metadata_section.sql` (applied by the updater).

---

## Version 3.151.3
**Released**: December 31, 2026 | **Agent**: v1.9.10 | **pfSense agent**: v1.0.9

### Fixed
- Rule analysis treats an OPNsense rule that is in both the current and the old rules section under the same ID as two rules. Before, a finding about one copy could hide findings about the other or leave it out of proposals, and the time one copy was disabled could be shown for the other.

### Security
- The development-only npm package ws, used by the browser checks, is updated to 8.23.4 for two published advisories. It is not part of an installed manager.

---

## Version 3.151.2
**Released**: December 30, 2026 | **Agent**: v1.9.10 | **pfSense agent**: v1.0.9

### Fixed
- Rule usage counts OPNsense rules that are in both the current and the old rules section under the same ID, as an upgrade leaves them. Such rules were set aside as ambiguous and showed no evidence. The counters belong to the copy in the current section, which is what OPNsense labels with that ID; the old copy is shown as having no counters of its own. Counting starts with the first report after this update.

---

## Version 3.151.1
**Released**: December 30, 2026 | **Agent**: v1.9.10 | **pfSense agent**: v1.0.9

### Fixed
- Rule usage no longer treats a one-second difference in the reported rule load time as a reload. Each such report booked a rule's whole count since the last load to a few minutes. Seen on the first real firewall with a counting agent.
- Rule usage matches pfSense rules whose tracker starts with a zero, such as the default LAN rules (from the next configuration backup).

---

## Version 3.151.0
**Released**: December 30, 2026 | **Agent**: v1.9.10 | **pfSense agent**: v1.0.9

### Added
- Rule usage counters from the agents. OPNsense agent 1.9.10 and pfSense agent 1.0.9 report packets and bytes per loaded filter rule at each check-in (`pfctl -vvsr`, read only), so Rule usage and last observed use show evidence once a firewall runs them. Tested against simulated firewalls, not on a real one.

### Changed
- The OPNsense agent runs `pfctl` once per check-in for block counters and rule counters together.
- Rule counters are stored in one transaction per report: whole or not at all, and without slowing the check-in on large rule sets.

---

## Version 3.150.1
**Released**: December 30, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- The agent source matches the published agents 1.9.9 and 1.0.8 again. 3.150.0 had added rule counter collectors to both without a new agent version; they are taken out until the next agent release. Rule usage shows "no evidence" as before, and firewalls need no update.

### Added
- CI fails when the source of an already published agent version changes.

### Documentation
- The upgrade notes for 3.150.0 list its two new scheduled jobs.

---

## Version 3.150.0
**Released**: December 30, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Removed
- **Customer portal and customer logins.** OPNManager is for MSP staff only; there is no option to re-enable customer sign-in. Migration 0092 disables customer-role accounts (rows kept for audit history), revokes their API tokens and single sign-on links, withdraws portal-published reports and deletes the customer login settings. Customer records, staff customer scope, reports and ClientSt0r are unchanged. See docs/CUSTOMER_PORTAL.md and docs/UPGRADING.md (rollback notes).

### Security
- Validate restore inputs before preparing or cleaning a rehearsal database. Restrict archive reads, backup retention and evidence output to their intended files.
- Restrict report download names and content types, prevent caching and sniffing, and escape markup in JSON exports. Use SHA-256 for report and rule form IDs. Run Git directly for trust review and fail when the changed files cannot be listed.
- Every request re-reads the signed-in role and ends any non-staff session. Sign-in, single sign-on and API tokens refuse retired and unknown roles with the generic error; an unknown session role gets no capabilities (it used to fall back to read-only). Old portal URLs answer 404.

- Manual agent updates (firewall page and Bulk operations) follow the agent rollout stage; outside it only an administrator can override, with an audited reason. Technicians can update within the stage on firewalls in their scope. Bulk agent updates on pfSense use the pfSense installer.
- The audit log also records refusals by administrator-only pages, refused enrolment tokens (reason and source address only) and each manager update.

### Added
- Security Center > Installation (administrators only): 36 read-only health checks of this manager, unknown where a fact cannot be observed, scoped exceptions with owner and expiry (migration 0091), redacted JSON export and print view. Nothing is sent anywhere.
- Onboarding and offboarding: Fleet > Onboarding (CSV or unassigned firewalls; dry run with validation, conflict flags, access and blueprint previews and a first-day report; apply, cancel, roll back; credential columns refused) and Fleet > Offboarding (administrators: dependency preview, legal hold, consented export without secrets, one confirmed run that drains queued work, revokes tokens, links, integrations and mappings and disables agent access; receipt and audit entry). Migration 0095.
- Recovering OPNManager itself: System backup > Recovery (readiness: schema and code, settings present, key fingerprints, decrypt self-test, queue, backup age, off-host status; no values); optional daily off-host copies encrypted to a key kept off the host; restores start paused until an administrator resumes; only one instance sharing a database dispatches (lease); `scripts/manager_restore_rehearsal.php`; docs/MANAGER_RECOVERY.md. Migration 0094.
- Incident timeline, configuration ownership (three-way drift classification, reviewed adoption, expiring exceptions, draft reverts) and a change calendar where freezes block policy deployments unless an administrator records an audited emergency override; maintenance windows only mute notifications. Migration 0099.
- Rule lifecycle: per-rule owner, justification, ticket reference, review date and expiry; recertification queue with one reminder and one escalation; temporary access with activation and pre-approved reversion approved together and rechecked at expiry (never silently extended). Migration 0097.
- Rule analysis per firewall from its newest backup (duplicate, shadowed, conflicting, redundant and broad rules, unused aliases, alias dependencies, each with proof and uncertainty) and Preview Optimization, which plans disabling through the normal approval. Rule usage counters are stored and shown on the manager side; no released agent reports them yet. Migration 0096 (docs/RULE_ANALYSIS.md).
- Circuits: internet circuit inventory, ISP dashboard with classified outages, SLA availability and ISP dispute reports (HTML, CSV), optional outage incidents, and consent, window and budget limits for speed tests on linked firewalls. Migration 0098 (docs/CIRCUITS.md).
- Lifecycle dates (support, licence, warranty, end of life) with optional alerts, and capacity forecasts that say when data is insufficient. Migration 0098 (docs/LIFECYCLE_CAPACITY.md).
- Public security evidence: `security/trust-v1.json` and docs/OUTBOUND_CONNECTIONS.md, SECURITY_EVIDENCE.md, SECURITY_ARCHITECTURE.md, UPDATE_TRUST.md, HARDENING.md, SECURITY_CLAIMS.md, RELEASE_VERIFICATION.md. CI checks evidence drift, new external hosts and security-relevant changes without a trust review.
- Releases also carry a source archive, a CycloneDX SBOM per archive and, on published releases, build-provenance and SBOM attestations.
- Provider registry (provider-contract/1) for the OPNsense and pfSense agents: unknown or conflicting families, actions outside the contract and agents too old for an action are refused at queueing and at check-in. Per-action capability matrix (Capabilities page, firewall card, `GET /api/v1/capabilities`, docs/CAPABILITY_MATRIX.md) for OPNsense, pfSense CE and pfSense Plus separately. Normalised configuration snapshot from stored backups, labelled with backup time. The rules viewer explains each rule's position.
- Tests: agent update trust, a trust-boundary suite with simulated agents, and an end-to-end read-only slice on OPNsense and pfSense fixtures.

### Changed
- README security summary and SECURITY.md reconciled with the code; overstated claims narrowed (docs/SECURITY_CLAIMS.md).

---

## Version 3.149.1
**Released**: December 29, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- Installing the agent over SSH no longer tries to install sshpass with apt-get as the web server user when it is missing. It now stops and tells the administrator to install sshpass on the host.

---

## Version 3.149.0
**Released**: December 27, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Added
- Customer portal (off by default): a read-only `customer` role tied to one customer sees its own firewalls' status, open alert titles, reports published to it and its account. A deny-by-default guard refuses every other page and endpoint, other customers' records answer 404, two-factor is required by default, and customer accounts cannot create API tokens or be matched by single sign-on. See docs/CUSTOMER_PORTAL.md.
- LDAP / Active Directory and SAML 2.0 sign-in (both off by default) beside OpenID Connect. LDAP needs TLS, escapes the username, needs exactly one entry and refuses empty passwords. SAML (onelogin/php-saml) requires signed assertions, checks audience, destination and InResponseTo, and refuses replays and signature wrapping. Administrators keep local sign-in. Needs the PHP ldap extension for LDAP. See docs/SSO.md.
- m0nitor connector: m0nitor's signed webhook findings become incidents on the linked firewall (exact, CIDR or catch-all links, customer-scoped), its recovery messages resolve them, and the firewall page links to m0nitor. See docs/M0NITOR.md.

### Improved
- Accessibility: no axe findings on 99 pages in either theme; self-reloading pages can be paused and keep focus; dashboard refreshes keep keyboard focus; status badge contrast in dark theme fixed. Reproducible run: scripts/axe_demo.sh.

## Version 3.148.8
**Released**: December 27, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- Install and update the reviewed Linux Snyk CLI through one checksum-verified path. Use the system package manager for missing Node.js and npm packages.

## Version 3.148.7
**Released**: December 26, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- Dismissing a drift finding twice now preserves the first acknowledgement, even when the requests arrive in different seconds. Only the first dismissal writes an audit event.

## Version 3.148.6
**Released**: December 25, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- **A replaced security profile still showed as compliant.** After a firewall was switched from one profile to another, the old profile's compliance row stayed and kept saying "compliant", although the new profile had taken its objects over. The row is now removed once no object on the firewall belongs to the old profile. Other templates (one-off rule and VPN edits) keep their rows as before.

---

## Version 3.148.5
**Released**: December 25, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- **Push profile could plan from a backup that no longer described the firewall.** After a push was rolled back, the newest backup was still the one taken while the change was applied, and it counted as fresh because it was only minutes old. The next Push profile planned from it, and the firewall refused the change because its configuration did not match. A backup from before a push that was later rolled back, or that failed after reaching the firewall, is no longer treated as fresh. Push profile and Refresh plan ask for a new backup first, and the plan says why.

---

## Version 3.148.4
**Released**: December 25, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- **The first real profile switch on pfSense rolled itself back.** pfSense stores an apostrophe in a description as `&apos;`. When a new profile took over the previous profile's objects, that text was copied as it was and escaped a second time on save. The check after the push then saw a changed description on the management guard alias and rolled the push back, as it should. The description is now decoded before it is taken over.

---

## Version 3.148.3
**Released**: December 25, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- **A security profile could not be pushed to a pfSense firewall.** Three things stopped it, and the first also affected OPNsense:
  - **Changing a firewall's profile** (Standard to Medium, say) left the old profile's aliases and rules on the firewall, and the new profile then refused its own ("already exists and is not managed by this template"). A firewall keeps one profile, so a profile push now takes over what another profile left: objects it shares are updated, the rest are removed, and the plan says which profile it replaces.
  - **Turning off UPnP** now works on pfSense: its built-in UPnP service uses the same setting, and pfSense's own routine stops the service afterwards.
  - **DNS filtering** exists only on OPNsense (pfSense uses the pfBlockerNG package). A profile is now pushed with everything else, and DNS filtering is listed as skipped with the reason. Compliance shows "exception", not "compliant", so the gap stays visible. Ordinary templates still refuse anything the platform cannot do.

---

## Version 3.148.2
**Released**: December 25, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- **Reports never got their AI summary.** The background job that builds reports did not load the AI settings, so every report said "No AI provider is configured" even with a working provider. Summaries are now made with the configured provider and model. The step that removes secrets before anything is sent is now always run; it had been skipped in the same way whenever its code was not loaded.
- **Secure outbound lockdown and the Web GUI restriction were queued for pfSense firewalls.** Both reload the firewall with an OPNsense-only command, so on pfSense they could only fail (and restore the previous configuration). They are now refused on pfSense with a clear message, and the switch is disabled there.
- The AI scan no longer writes the firewall's addresses to the log on every run; failures are still logged.
- The published agent version file (`downloads/AGENT_VERSION.txt`) said 1.9.8 while 1.9.9 is the released agent. It is now regenerated by `scripts/check_versions.php --fix`.

---

## Version 3.148.1
**Released**: December 24, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- **Every OpenAI scan sent a request that was refused.** The scan asked for its answer length with `max_tokens`, which current OpenAI models (GPT-5, o-series) reject, and only succeeded on a second request with `max_completion_tokens`. It now sends `max_completion_tokens` first, so a scan is one request. A model that still wants `max_tokens` says so and gets one retry, as before.
- **Removed unused log-analysis AI code.** `scripts/fetch_logs.php` carried its own OpenAI and Anthropic calls that nothing used. They built the prompt before removing secrets from the logs and configuration, so anything that started using them would have sent unredacted data. AI log analysis runs through the scan, which removes secrets first.

---

## Version 3.148.0
**Released**: December 24, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Added
- **Dismiss configuration drift from the dashboard.** A drift row in Needs attention has a Dismiss button (one per firewall when several have drifted) for administrators and technicians. Dismiss acknowledges the drift, as Acknowledge does on the Configuration drift page: the baseline is not changed, the finding stays recorded, and the action is audited.

### Fixed
- **Clicking configuration drift opened the firewall's overview.** A drift row in Needs attention, the Configuration drift widget and the Drift badge in the firewall inventory now open that firewall's drift comparison, where the changes are shown.

---

## Version 3.147.2
**Released**: December 24, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Changed
- **More features are tested end to end in CI.** New suites run against a test database with the outside services simulated on the test machine. AI model discovery runs from the settings page to a local stand-in for Ollama. Pushover delivery runs from the real alert evaluator to a local stand-in for the Pushover API and then to the notification log. The manager certificate page runs through sudo and the shipped certbot wrapper to a stand-in certbot. The installer runs against a real database that it creates, migrates and adds the first administrator to. Three test-only hooks make this possible. Each one is ignored in normal use: a constant for the Pushover API address, a constant for the certbot wrapper path, and a log path override in the certbot wrapper that is ignored when it runs as root. Nothing changes in behaviour.

---

## Version 3.147.1
**Released**: December 24, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Fixed
- **HA pairs were never linked, so both members of a CARP pair could be updated at the same time.** OPNManager keeps the two members of an HA pair from being updated or rebooted together, compares them in the customer checks, and uses the pair for the CARP split-brain alert. All of that depends on knowing which firewalls form a pair. The code that works this out had not been called since 3.14.0, and no page set it, so pairs were only known when linked by hand in the database. It now runs every five minutes before updates are dispatched and links both members when the evidence is unambiguous. The evidence is the HA sync peer a firewall reports (matched against the other firewall's addresses, including the interface addresses in its newest configuration backup, for a dedicated sync link), or an identical set of CARP virtual IPs under the same customer. Ambiguous evidence links nothing. A link is removed only when neither member reports CARP or the partner has been deleted, and every change is audited. Found while writing integration tests.

---

## Version 3.147.0
**Released**: December 24, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.8

### Changed
- **Faster pushes to pfSense** (pfSense agent 1.0.8). A push is a chain of steps (apply, read-back, verify, confirm). The manager advances them every two minutes, and each step needs a check-in from the firewall. The agent checked in only every two minutes, so a push to the lab firewall took about eleven minutes. After running commands, the agent now checks in every 20 seconds until three minutes pass without a new command. It never makes more than 45 quick check-ins in a row, and a failed check-in always backs off.

### Fixed
- **Manager backups failed on installations where the firewall keys live in /etc/opnmgr/keys.** The backup copied `keys/` from the application directory. On the maintainer's installation that copy is a stale one owned by the deploying user, which the web server cannot read, so every backup stopped with "copying keys/ failed". Where the copy was readable, the backup missed the enrolment key. The backup now takes the key directory the application actually reads (`/etc/opnmgr/keys` when present, as enrolment does), says plainly when that directory is unreadable, records where the keys came from, and the restore instructions put them back there. Found by running a real backup on the maintainer's installation.

---

## Version 3.146.2
**Released**: December 24, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.7

### Fixed
- **Geographic restrictions were not enforced on firewalls.** A firewall downloads its country list from the manager. Building that list read the geolocation dataset (711,225 ranges) in quadratic time, because the reader re-copied the rest of each 256 KiB chunk after every line. That took over 100 seconds, so PHP stopped the request at 30 seconds, before the result could be cached. The firewall received HTTP 500 and an empty list, and pfSense skipped the geo rule as "unresolvable" even though the push itself had verified. The reader now walks each chunk by position: 1.1 seconds for the full dataset. Found while validating geographic restrictions on the pfSense lab firewall.
- **A Snyk scan that could not authenticate could be recorded as clean.** The only stored scan (2026-07-26) says "completed, 0 vulnerabilities" although Snyk answered 401 Unauthorized (SNYK-0005), so nothing had been scanned. An authentication failure is now a failed scan whatever exit code the Snyk CLI returns. The stored July result is left as it is, and its output shows the error.

---

## Version 3.146.1
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.7

### Fixed
- **A push blocked by a value nobody has set can now be fixed from the plan.** Pushing Enhanced (or any profile that restricts management) stopped with "Variable management_sources (management_sources) has no value for this firewall", and the only place to set it was the variables section of the profile page. The plan now shows each missing value in plain language with a field to enter it, saves it for that firewall or its customer, and rebuilds the plan. For who may manage the firewall from the internet, **Only OPNManager** saves the manager's own addresses (which the management guard already allows), so no one else is let in.

---

## Version 3.146.0
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.7

### Added
- **Emergency blocking on pfSense** (pfSense agent 1.0.7). pfSense has no "external" alias type, so a security profile's emergency table is an empty host alias with the same name and block rules. pfSense empties that table on every filter reload and at boot, so at each check-in the agent sets it to the unexpired entries of `/var/db/opnmgr/emergency.list` and drops expired ones. The block script skips the OPNsense boot hook on pfSense. A pfSense firewall counts as ready only with agent 1.0.7 and the table deployed. The planning safety check recognises the table as never holding the manager's address, as it does on OPNsense.
- **The Standard security profile can now be pushed to pfSense.** Every shipped profile from Standard up includes the emergency table, which was the only OPNsense-only item in Standard. Enhanced and stronger still include UPnP-off and DNS filtering, which are OPNsense-only, so they are still refused on pfSense with that reason.

---

## Version 3.145.1
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.6

### Fixed
Both found while validating pfSense on the lab firewall (pfSense CE 2.9.2):
- **Configuration restore on pfSense was refused before it started.** The restore script is shared, and a comment in it named OPNsense's config tool. The platform check, which reads the command text for tools a platform does not have, refused every restore on pfSense ("the command uses configctl, which does not exist on pfSense CE"). The comment no longer names it, and a test checks every platform's restore script against that list.
- **A policy push to pfSense rolled back after applying cleanly.** pfSense writes free text HTML-escaped: the management guard's description "the manager's addresses" came back as `manager&apos;s` inside CDATA. Read-back verification took that for a change and rolled the push back. Text that decodes to the same value is no longer a change; a description that really differs still is.

---

## Version 3.145.0
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.6

### Fixed
- **A push to an OPNsense firewall no longer cuts its agent off.** On 2026-12-22 an IP reputation push to a production OPNsense 26.7 firewall applied cleanly, but every agent check-in afterwards timed out until the firewall's recovery timer reverted the push 15 minutes later. The firewall's own logs show the cause: the management guard's outbound rule (`opnmgr_mgmt_guard__out`, floating and quick on every interface, from the firewall itself to the manager), added to protect exactly that path, took the firewall's own traffic to the manager away from OPNsense's built-in rule (`pass out route-to (wan gateway) from (wan) … allow-opts`). Pings still answered, but HTTPS to the manager never connected. LAN traffic was not affected. The outbound guard rule is removed. The agent's check-ins are the firewall's own traffic, which the platform's built-in rule already passes and which only outbound rules can match, so a plan with a block rule applied outbound to any destination is now refused. The inbound guard (the manager can always reach the firewall) stays. Every security profile and the IP reputation template only block inbound, so they plan as before, without the outbound rule. Not yet confirmed by a push to a real OPNsense firewall.

---

## Version 3.144.2
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.6

### Changed
- The "checked … ago" line under each firewall's OS version on the dashboard (3.144.1) is removed again, on request. The **Last seen** column stays always visible.

---

## Version 3.144.1
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.6

### Added
- **Last update check on the dashboard.** The firewall table shows, under each firewall's OS version, when it last checked for updates ("checked 2h ago", the exact time on hover), so "no update" can be judged by how recent the check is.

### Changed
- The **Last seen** column (the last check-in) is no longer among the columns hidden to make the table fit.

---

## Version 3.144.0
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.6

### Added
- **Push from anywhere a firewall's profile is shown.** A **Push** button wherever a firewall's security profile is not applied yet or has drifted:
  - the **Security Center** firewall table;
  - **Policy compliance**, for any template;
  - the **dashboard**'s firewall table, next to the profile;
  - the **Security profiles** wizard (**Push** or **View plan first**, for any number of firewalls).

  It works like Push profile on the firewall page (3.143.0): OPNManager gets a fresh backup and pushes as soon as the plan is ready, with a backup first and automatic rollback, and never with a blocker. A push in progress shows as a pulsing **Pushing** badge (the Security Center refreshes itself), and pressing Push again does not push twice or pile up plans.

### Changed
- **Vulnerable packages: fixable now or no fix yet.** The packages come from `pkg audit`, so they really match published advisories, but most have no fixed package from the vendor yet (true of all three managed firewalls today). The Security Center, the dashboard widget and the firewall page now say which an update waiting on the firewall fixes (red, "fixable now", **Update to** the version) and which have no fix released yet (amber, nothing to install today).
- **Automatic exposure assessment is off by default.** Security > Exposure shows whether it is on, when the last assessment ran, and a switch for administrators. **Assess now** always works. The scheduled job still runs every 6 hours, and records that it skipped while the switch is off (migration 0087 updates its description).

### Fixed
- Pressing Push after fixing a blocker (a missing value, changes allowed on the firewall) re-plans against the fresh backup instead of reporting the old blocker.
- Opening a stopped or cancelled deployment no longer re-plans its blocked targets (it also logged a PHP warning for a plan with errors).

---

## Version 3.143.1
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.6

### Fixed
- **pfSense: speed tests and latency.** pfSense agent 1.0.6 handles the manager's speed test itself, as the OPNsense agent does: Ookla's checksum-pinned FreeBSD CLI (the firewall's engine setting, after the Ookla terms are recorded; it runs on pfSense CE 2.9.2), or iperf3 when it is already installed (the agent installs no packages). Each check-in now carries the round trip to the manager, so the latency chart fills. Until now the pfSense agent ran the speed test word as a shell command, which failed ("run_speedtest: not found") and was recorded as completed; speed tests for pfSense agents before 1.0.6 are now refused instead of queued.

### Added
- **Update waiting, always visible on the dashboard.** The firewall table shows a firewall with an update waiting in its OS version cell (the available version, linking to Fleet updates), and next to the firewall's name when the table has no version column. The Updates column, which had it before, is often hidden to make the table fit.

---

## Version 3.143.0
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.5

### Added
- **Push profile: one click from the firewall page.** The Security tab's profile card has **Push profile** next to **View plan first**. It assigns the profile, asks the firewall for a fresh backup and pushes the plan as soon as the backup has arrived (the policy reconciler checks every two minutes), so nobody has to wait on the plan page and press Push plan. The card shows the progress and refreshes itself while the Security tab is open, and the request can be withdrawn. The push is the same as Push plan: approved as the administrator who asked, bound to the exact plan, with a backup first and automatic rollback. It is never pushed when a plan built from a fresh backup still has a blocker (the reason shows on the card), when the administrator may no longer approve and push, when two-person approval applies, or after 30 minutes without a fresh backup. The plan page offers the same as **Push when ready** while it waits for a backup (migration 0086).
- **Not pushed yet pulses.** The yellow badge of a security profile that is not applied yet (firewall page, Security Center, dashboard) and of a VPN change that is not applied yet now pulses. With reduced motion it is a steady ring.

---

## Version 3.142.1
**Released**: December 23, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.5

### Fixed
- **The Reboot button on the firewall page showed "Error: undefined"** and queued nothing. The page sent a GET without its CSRF token, which the reboot API has refused since it was hardened, and read the error from a field the API does not use. It now POSTs with the token and shows the API's message. The Reboot Required badge on the Firewalls list was not affected.

---

## Version 3.142.0
**Released**: December 22, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.5

### Added
- **pfSense agent 1.0.5: status on the firewall.** An **OPNManager Agent** dashboard widget (Dashboard, "+") and a **Status: OPNManager Agent** page (`/status_opnmanager_agent.php`, the widget's title link) show whether the agent runs, the manager it reports to, enrolment, the last successful check-in, the last failure with the manager's reply, and the last 60 log lines. The agent now records each check-in's outcome in `/var/db/opnmgr_agent/status`. Read-only; config.xml is not changed (no menu entry is written), and the page has its own pfSense privilege. The installer installs the files, and `--uninstall` removes them.

---

## Version 3.141.2
**Released**: December 22, 2026 | **Agent**: v1.9.9 | **pfSense agent**: v1.0.4

### Fixed
- **OPNsense agent 1.9.9: the new version is reported right after an update.** Agent 1.9.8 cached the OPNsense version and refreshed it early only when the version file was newer than its stamp, but pkg installs files with the package's build time, so after an update the old version was reported for up to an hour (seen on a production firewall after 26.7.11p1 to p3). The version is now refreshed when the file's content changes (read with shell builtins, no extra process).
- **Agent 1.9.9: "update available" no longer outlives the update.** The cached firmware check was dropped only for the legacy update request, not after an update installed through a queued command; it is now checked again whenever the package database changed after the cached check.

---

## Version 3.141.1
**Released**: December 22, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.4

### Fixed
- **Adding a pfSense rule could never be approved** (rule editor, 3.140.0). The new rule's `<created>` stamp was taken from the clock each time the plan was rendered, so the approval check, which re-renders the plan, always saw a change ("the configuration or the plan changed after approval") and re-planned it again. The stamp is now the rule's tracker, chosen once when the change is planned. Found on the first live push to the pfSense lab firewall.

---

## Version 3.141.0
**Released**: December 22, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.4

### Added
- **PHP security check of the manager** (`scripts/php_security_check.php`, `inc/php_security/`; System Updates > PHP security; roadmap `security.php_runtime`). Installed PHP is judged by distribution package revision (Debian ordering, checked against the real `dpkg --compare-versions`) and by the origin of the APT `Release` file it comes from, never by `PHP_VERSION`: Ubuntu 24.04's patched `8.3.6-0ubuntu0.24.04.15` is green, and a third-party package with a higher-looking version is "unable to verify". Also checked: unsupported branches and releases with advance end-of-support warnings, CLI/FPM mismatch, held packages, PHP processes started before their package was replaced, required and recommended extensions, FPM status/ping pages and risky `php.ini` settings, APT metadata age, baseline review age, and php.net release data. Status green / yellow / red / gray, with the exact remediation command.
- **Version-controlled baseline** (`config/php_security_baseline.json`): data only, validated on load; php.net data is validated, cached with a last-known-good copy, and can be switched off (`OPNMGR_PHPSEC_OFFLINE=1`).
- **`sudo opnmgr-php-remediate`** (`deploy/opnmgr-php-remediate`): in-branch `--only-upgrade` of the installed PHP packages and the required extension packages from the repositories APT trusts, configuration kept (`--force-confold`); refuses held packages and APT configurations that accept unsigned repositories; `php-fpm -t` before a restart; restarts PHP-FPM and the tunnel daemon only when needed; verifies; records the outcome for the page. `--dry-run`, `--check`, and `--auto` (only with `AUTO_REMEDIATE=yes` in the administrator's `/etc/opnmgr/php-security.conf`, inside its maintenance hours; off by default). www-data has no sudo rule for it.
- **Enforcement**: `scripts/install.sh` upgrades and verifies PHP before deploying code or running migrations, on fresh installs, upgrades and repairs; red stops it; `--skip-packages` verifies without apt; `--dry-run` only prints. The in-app update runs the pulled release's own checker (`opnmgr-update-wrapper php-security-preflight`) before `sync` and the deployed checker after migrations, and reports success only when PHP is not known vulnerable; an older wrapper degrades to a warning. `scripts/deploy.sh` refuses a vulnerable PHP (`OPNMGR_DEPLOY_ALLOW_VULNERABLE_PHP=1` for an emergency rollback).
- **Daily check** at 03:40 (migration `0085_php_security_check.sql`, `deploy/opnmanager.cron`), dashboard attention row for administrators, audit entries (`system.php_security`) and one email per new red finding, deduplicated by fingerprint.

### Security
- Baseline for the December 17, 2026 PHP security releases (8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1) and Ubuntu USN-9888-1 (22.04 `8.1.2-1ubuntu2.30`, 24.04 `8.3.6-0ubuntu0.24.04.15`, 26.04 `8.5.4-0ubuntu1.9`, 26.10 `8.5.9-0ubuntu2.5`), 15 CVEs. Application review against them recorded in docs/PHP_SECURITY.md: every database connection uses utf8mb4 and native prepared statements (no mysqli), no `setlocale()`, no FPM status page. The PHP update itself remains required.

---

## Version 3.140.0
**Released**: December 22, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.4

### Added
- **pfSense rule editor:** add, edit, enable/disable, delete and move rules of pfSense's `<filter>` section from the rule viewer, through the unchanged policy pipeline (before/after preview, anti-lockout analysis, approval, lab-only apply, backup first, read-back verification, automatic rollback). Rules are addressed as `tracker:N`; a new rule gets a fresh tracker and a `<created>` stamp, never a `uuid` attribute (pfSense's `xmlparse.inc` drops attributes, so it would vanish at the firewall's next write). The `filter_rule_edit` planner used to run only inside the OPNsense block of `policy_plan()`, so a pfSense rule change would have planned nothing at all; it now runs for both.
- **Update buttons on the firewall page:** the Platform tile has Check and, when an update is reported, Update (disabled with the reason where the platform cannot install firmware). Same endpoints as the firewall list.
- **pfSense firmware installation (untested, lab firewalls only):** `pfSense-upgrade -c`, then `pfSense-upgrade -y` detached with `daemon -f` when a new version is reported. `-c` exits 0 even without repository access (seen on the lab VM), so the output is read, not the exit code. A started upgrade is recorded as `started`. On pfSense, the Check button runs `pfSense-upgrade -c` now and replaces the collector's cached answer.

### Fixed
- **Health score on pfSense:** it compared pfSense 2.9.2 with the newest OPNsense release ("major upgrade available") and agent 1.0.4 with the OPNsense agent minimum (1.3.0). The lab VM scored 65/100 for that alone and now scores 80. Patch level is "unknown" until a firewall has been checked for updates. The firewall list and dashboard take their newest-release reference from OPNsense firewalls only.
- **Firewall list on pfSense:** no OPNsense major-upgrade badge, and tooltips name the right product.

### Changed
- **Security profile colours:** "Not applied yet" is yellow (it was blue): the firewall is not protected the way the profile says. Blue is "Match": applied and matching. One definition (`inc/security/compliance_label.php`) for the firewall page, Security Center and dashboard, which each had a copy.

### Security
- `api/check_updates.php` had no customer-scope check: it now calls `require_firewall_scope()` (still administrator-only; the Check button shows for administrators).

---

## Version 3.139.2
**Released**: December 22, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.4

### Fixed
- **Fonts in the pfSense remote window:** pfSense's `css/fonts/roboto.css` names its fonts with bare relative URLs (`url(Roboto-Regular.woff2)`). The stylesheet rewriter only resolved `../` and `./` URLs against the stylesheet, so bare ones were requested from the web root and every Roboto font returned 404 (14 in the first signed-in session). Every relative `url()` is now resolved against the stylesheet's folder, ignoring any `?query` on the stylesheet path; `/`-rooted URLs are unchanged.

---

## Version 3.139.1
**Released**: December 22, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.4

### Fixed
- **Remote window after signing in to pfSense:** pfSense answers a login with `Location: /`. The proxy rewrote that to `tunnel_proxy.php?...&path=`, and its URL fallback then treated the empty value as the literal path `path=`. It requested `/path=` (404), and the window showed a broken login page again. An empty `path=` is now the root, and the fallback only applies when `path` is absent.
- **Checked through the proxy on the lab VM** with a signed-in pfSense session: Status > Interfaces, Firewall > Rules, the setup wizard, dashboard widgets, Font Awesome fonts and pfSense's stylesheet URLs all load through the tunnel.

---

## Version 3.139.0
**Released**: December 22, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.4

### Added
- **Launch / Open firewall on pfSense:** an on-demand SSH tunnel to the pfSense web GUI, the same as on OPNsense.
  - The manager's public key for root is installed the pfSense way: in `config.xml` on the uid 0 user (pfSense has no user named root), through `write_config()` and `local_user_set()`. A key written only to `authorized_keys` would be lost at the next user sync or reboot.
  - The web GUI's protocol and port come from the configuration backup (`system/webgui`), so `web_port` is no longer a guess. HTTPS on a port other than 443 is refused with the reason, because the tunnel speaks HTTPS only to 443.
- **First SSH key for a new firewall:** the first Launch generates the key pair, records it encrypted, and queues its installation through the agent. Launch works after the next check-in. Nothing gave a newly enrolled firewall its first key before.

### Changed
- Launch (dashboard) and Open firewall (firewall details) follow the platform's `remote.tunnel` capability. Where it is not allowed, the button is disabled with the reason.

### Host
- `/etc/opnmgr/keys` must be `www-data:www-data` 0700, as `scripts/install.sh` creates it. The production host had `root:root` 0755, so a new firewall's key could not be written; it was corrected on 2026-12-22.

---

## Version 3.138.2
**Released**: December 22, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.4

### Fixed
- A firewall whose updates were never checked successfully showed **Up to date**, for example the pfSense lab VM, which has no internet access. Firewall details now says "Update status not checked yet", a check older than three days shows its age, and the dashboard's update compliance widget has a **Not checked yet** row.

### Tested
- pfSense agent 1.0.4 reached the lab VM through the normal update path: offered at check-in, installed with the pinned checksum, identity kept. `agent.update` is recorded as validated for pfSense CE 2.9.

---

## Version 3.138.1
**Released**: December 22, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.4

### Tested
- First real pfSense: a pfSense CE 2.9.2 lab VM with no WAN access, enrolled with the documented install command and designated a lab firewall.
- Validated, and recorded on the capabilities page with evidence:
  - check-in and health telemetry, HA detection,
  - configuration backup (nightly job, 12 KB config uploaded and validated),
  - parsing (exposure assessment of the uploaded configuration: score 43, high confidence),
  - network diagnostics, service status and restart,
  - reboot: the agent restarts at boot and checks in.

### Fixed
- **pfSense agent 1.0.4:**
  - The install command over SSH never returned. The agent kept the session's descriptors, because rc.d did not use `daemon -f`.
  - A DHCP LAN was reported with no address. It is now read from the interface.
  - CPU, the local resolver check, pending package updates and the firmware update status (`pfSense-upgrade -c`) are now sent, in the OPNsense agent's formats.
  - The slow checks run in detached jobs cached for six hours. A failed check (for example without internet access) stays unknown, never "up to date".
- **Agent version on pfSense:** Firewall details compared a pfSense agent with the OPNsense plugin version and offered "1.9.8". Update agent would have queued the OPNsense plugin update. Both now use the pfSense agent and its installer.
- **Install check:** the pfSense check looked for `opnmgr_health.php`, which the agent never installs, and reported it missing.

### Not yet on pfSense
- Firmware installation (no **Update** button), the remote web-UI tunnel and emergency blocking are not implemented for pfSense.
- VPN diagnostics, the firmware check, policy preview, configuration restore and policy push are still unvalidated. The lab VM has no VPN and no WAN, and pushes wait for approval.

---

## Version 3.138.0
**Released**: December 22, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.3

Agit8or Connect catalog 0.4.0 makes ClientSt0r the hub: rem0te, OPNManager and St0r each connect directly to it.

### Added
- **Customer sync** (Connected Applications, then *Customer sync* on a connection), built on `customer-directory/1`. The wizard has six steps:
  - Import from the hub, showing for each company: source application, source customer ID, company name, existing local match, match confidence, status and conflicts, previous synchronisation date and proposed action.
  - Link existing customers.
  - Populate the hub, offering local customers. None are offered by default, and at most 500.
  - Review unmapped customers.
  - Resolve rename conflicts.
  - Ongoing sync: daily or weekly scheduled previews, name authority per customer, and unlinking.
- **How decisions are made:**
  - Every row starts at Skip, select-all and bulk actions are available, and changes are previewed before they are committed.
  - Batches of up to 500 companies are shown 100 per page.
- **Safety:**
  - Companies are never merged by name. OPNManager customer names are unique, so a second company with the same name must be linked or skipped.
  - Each remote company has one stable link, unique per operator, connection, hub installation and remote ID.
  - Each decision runs in its own locked transaction, so retries, repeated imports and concurrent administrators cannot create duplicates. A stale decision is rolled back and reported as a conflict.
  - ClientSt0r is the name authority by default. A customer can be switched to OPNManager authority (reverse synchronisation), and companies imported from the hub cannot be offered back to it (no loops).
  - A company missing from the hub's directory is reported, never deleted.
  - Scheduled previews never apply anything.
- **Access:** importing never creates a tenant grant. Customer creation, linking and operational access stay separate decisions.
- **Export endpoint:** `GET /connect/v1/customer-directory` serves only the explicit per-connection selection, and only with the negotiated extension and a live `customers:discover` grant. That grant is unticked by default at approval and can be granted or withdrawn on the Populate step. It returns identifiers and names only.
- **Tickets and incidents:** ClientSt0r ticket events are applied through the SDK's `Sync::prepare` and `Sync::apply`, in the same transaction as the ticket write.
  - Each event gets a durable receipt, and each incident a revision cursor (upstream `integration/sync.sql` tables).
  - Duplicates, older revisions and unchanged events are no-ops. The same revision with different content is recorded as a conflict.
  - Cursors from before the upgrade still order events.
  - The ticket link now keeps the site and firewall as well as the customer.
  - **Linked tickets** are shown on the incident detail and on the firewall's overview, as workflow only: they never resolve an incident or mark a firewall online.
- **Connection health:**
  - Each connection shows customer mappings, synchronised firewalls, directory links and conflicts, negotiated extensions, the peer's version and its TLS certificate expiry (read at Test connection).
  - **Retry failed** requeues dead deliveries. **Pause**, **Disconnect** (notifies the peer) and **Revoke** (local only) are separate actions.
  - Health and VPN rate limits and the reconciliation interval are set per connection (defaults 5 minutes and 24 hours).
- **Synchronised state:** health now sends CPU, inventory sends the assigned security profile, and posture sends the exposure risk score and management exposure, each only from fresh, sufficiently confident data. Everything else stays unknown.
- The customers page marks customers linked to the hub, the Ongoing step shows import history, and directory links feed the tenant-mapping suggestions (still confirmed by an administrator).
- Migration `0084_connect_customer_directory.sql` and the scheduled job `cron/connect_directory_preview.php` (hourly at :35; runs only connections that are due).

### Changed
- **Vendored files:** Agit8or Connect SDK and catalog 0.4.0 (upstream `34da998`), plus the OPNManager host kit generated by `tools/host_kit.py` (`lib/agit8or-connect/kit/`). `scripts/update_agit8or_connect.sh` now regenerates the kit and checks that its PHP sources match the SDK.
- **Hub only:** the kit's `allowed_peers` (ClientSt0r) is enforced when pairing in either role, in Quick Connect, at approval, on authenticated calls and on received events. Connected Applications lists only ClientSt0r.
- **Existing connections** adopt `customer-directory/1` when Test connection reads the hub's verified discovery. `customers:discover` is never part of a customer's tenant grant.

### Fixed
- A ticket event whose update failed was marked failed, but its revision had already been recorded, so the retry ignored it. The revision is now recorded in the same transaction as the update, which rolls back together.

### Upstream
- Sites, contacts, company details, hub asset IDs, extra firewall fields and company/asset links on tickets are outside the published contracts and are not sent. They are proposed as negotiated extensions in agit8or-connect issues #32 to #37.

### Testing
- `tests/connect_hub_test.php` (55 checks) runs on real MariaDB transactions. It covers:
  - the full ticket lifecycle, duplicates, out-of-order events and same-revision conflicts,
  - rollback and retry, and four concurrent worker processes,
  - upgrade cursors, ticket correlation and links,
  - health and posture fields validated against the schemas, coalescing and per-connection timing,
  - connection health, mapping suggestions, renegotiation, and five pages.
- Upstream checks run locally:
  - Conformance: 50 of 51 pass. The PHP SQLite worker needs `pdo_sqlite`, which is not installed here.
  - `conformance/mariadb.py`: the Python and PHP stages pass on a disposable MariaDB 10.11. The Node stage was not run (no `mysql` npm driver).
  - `tools/check_host_contracts.py` passes against the ClientSt0r, rem0te and St0r HEADs.
- `tests/connect_directory_test.php` (98 checks) runs against simulated ClientSt0r hubs. It covers:
  - an installation with none of the hub's customers, and existing customers in both directions,
  - identical company names, repeated and concurrent imports, and rename conflicts,
  - revoked and suspended connections, unapproved visibility and contract limits,
  - multiple hubs, database rollback, offline recovery and scheduled previews,
  - compatibility with existing integrations, and the wizard pages.
- No real ClientSt0r was contacted.

---

## Version 3.137.2
**Released**: December 20, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.3

### Fixed
- A fresh install could not download its agent package. `scripts/stage_agent_package.php` fetches from the GitHub release named after the manager's version, and no release had been published after v3.81.3. When that release is missing, staging now falls back to the newest published release that carries the same agent files (OPNsense and pfSense), and the download is still verified against the pinned release keys. Checked live: a 3.137.2 checkout staged agent 1.9.8 and pfSense agent 1.0.3 from v3.137.1.

### Documentation
- The release checklist now requires a GitHub release for every deployed version, with the agent packages attached by the release workflow. v3.137.1 is published.

## Version 3.137.1
**Released**: December 20, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.3

### Documentation
- The 3.137.0 tunnel fix is confirmed on production: a Launch session to a firewall on a reused port (8101) stayed up through the 17:20 and 17:25 cleanup runs with no tunnel kill. On-demand tunnels are marked production-ready again in the roadmap.

## Version 3.137.0
**Released**: December 20, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.3

### Fixed
- Policy pushes: the reload after installing a configuration runs detached (`opnmgr_detached_shell()`: `daemon -f`, falling back to `nohup`), for the push, the automatic rollback, the follow-up actions (DNS blocklists, UPnP) and a configuration restore. On 2026-12-20 the first real profile push to an OPNsense firewall installed correctly, but its `rc.reload_all`, started as a background job of the agent, stopped after reconfiguring the WAN and before restoring routing; the firewall's own traffic could not reach the manager until the recovery timer (already detached) restored the previous configuration and its reload completed. LAN traffic was not affected.
- Remote access tunnels: `manage_ssh_access.php cleanup` killed the tunnel on every port any closed session had used. Ports are reused, so a new session on such a port lost its tunnel at the next five-minute run (Launch: "Proxy Error ... Couldn't connect to server"). Ports held by an active session are excluded.

### Changed
- `policy_reload_scope_for_plan()`: a plan whose changes are only aliases, rules, DNS blocklists or cron jobs reloads the filter (`configctl filter refresh_aliases`, `filter reload`, `cron restart`; pfSense `rc.filter_configure`) instead of `rc.reload_all`, so interfaces, the WAN DHCP lease and routing are left alone. Other plans keep the full reload. The recovery uses the same scope.
- The management guard rules are logged.
- README security highlights and new screenshots (firewall overview and security tab, vulnerable packages, custom profile, plan waiting for a fresh backup, push being confirmed).

### Added
- Plan page progress (`policy_fresh_backup_progress()`, `policy_push_progress_html()`): steps for the fresh-backup wait and for a push, with the rollback deadline; the page reloads every 10 seconds while either runs.

---

## Version 3.136.0
**Released**: December 20, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.3

### Changed
- Deployments are **View plan** and **Push plan**. Push plan (`policy_deployment_push()`) approves the plans when they are not yet approved and applies them, each part with its own permission and checks; under two-person approval the planner sees "Needs another person to push". "Generate plans" and "Check and plan" are now View plan.
- Fresh backups are automatic: View plan requests one for every target whose base backup is too old (`policy_deployment_request_fresh_backups()`, at most once per 15 minutes per firewall), and opening the plan refreshes a target as soon as a newer backup has arrived (`policy_target_refresh_from_newer_backup()`); the page reloads every 20 seconds while it waits. One **Refresh plan** button replaces "Request fresh backup" and "Re-plan". Blocker lists are headed "Not ready to push" and point to Refresh plan.

---

## Version 3.135.0
**Released**: December 19, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.3

### Added
- pfSense agent 1.0.3: vulnerable packages. `collect_vulns()` in `agent/pfsense/opnmgr_collect.php` starts `pkg audit -F -q --raw=json` through `daemon -f` at most every six hours (an attempt marker retries a failure after an hour), keeps only a result that is an audit report in `/var/db/opnmgr/pkg_audit.json`, and reports it as `health.vulns` in the OPNsense agent's format. No result yet omits the section. Tested against a simulated pfSense; not yet run on a real one.

### Changed
- CI coverage minimum: `scripts/ci/coverage.php --min=85` exits 3 below 85% line coverage (main: 86.5%); the coverage job passes it.
- Remaining badges whose colour was chosen in a variable (alert history, alerts, logs, the firewalls list health grade, firewall capabilities, VPN routes, firewall view) and the log analysis page (Bootstrap 4 `badge-*` classes, no colour in Bootstrap 5) use status badges.

---

## Version 3.134.0
**Released**: December 18, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Added
- **Management guard** (`policy_management_guard_objects()`): a plan that contains any rule other than a pass gets two floating, quick pass rules first in the template's block, from the manager's addresses to the firewall and from the firewall to the manager (any protocol, every interface; alias `OPNMGR_MGR_T<template>`). The agent and the manager's SSH, GUI and tunnel access survive a bad rule, so every change can be undone. The existing plan-time refusal of block rules that could match the manager stays.
- **Removal deployments** (migration 0083, `policy_deployments.mode`): `remove` plans the template as empty, deleting every object that carries its marker; approval, backup, apply, read-back and rollback as for an apply. A successful removal deletes the template's compliance state for the firewall.
- **Remove from this firewall** on a firewall's Security tab (`security_profile_remove_from_firewall()`): the profile stops applying there (firewall assignment removed; inherited assignment excepted for that firewall with a reason) and its removal is planned. The deployment page titles a removal as such.

---

## Version 3.133.1
**Released**: December 18, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Changed
- The remaining Bootstrap `badge bg-*` labels (221 in 54 files, plus those built in page scripts) are design-system status badges (`status-badge tone-*`); tone aliases cover colours chosen at run time (`tone-primary`, `tone-secondary`).

### Fixed
- Firewalls list: the table was wider than its card at common widths, cutting off Updates, Status and Actions. IPv6, LAN IP and uptime are shown from 1700 px wide; the firewall page always shows them.
- A planned deployment's summary said "5 aliass"; it now says "5 aliases", and names DNS blocklists and scheduled jobs in words.

---

## Version 3.133.0
**Released**: December 18, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Added
- Dashboard firewall inventory: a **Security profile** column next to the firewall name (never dropped to fit), the profile name coloured by compliance and linked to the profile (`dashboard_inventory_profiles()`).
- Firewall **Security** tab: the security profile card (moved from the overview; the summary tile links to it) with **Check and plan**, which assigns a published profile to this firewall and opens its plan. An open deployment shows its planned changes by kind.

### Changed
- Settings: the settings pages as one set of tiles grouped into Manager, Security and access, and Notifications; the settings edited on the page (security policy, agent updates, map tiles, change approval, server location) as uniform cards in two columns.
- The firewall page's Backups, AI, Network tools, Security and Commands tabs, Approved commands, Platform features and Users use the standard card, heading and button styles. Platform features no longer labels every feature "Production Ready" and no longer shows a count taken from the unrelated `todos` table.

### Fixed
- Settings had one closing `</div>` too many, which closed the page layout early, and printed `html += 'No active licenses found.';` after the footer.
- The agent update card read "promoted for vnothing" when nothing had been promoted.

---

## Version 3.132.0
**Released**: December 18, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Changed
- Firewall details overview reorganised (`inc/firewall_overview.php`): a summary strip (status and last check-in, OPNsense version and updates, agent, WAN/LAN addresses, customer and site, security profile); Details (identity and network) beside the security profile and WAN interfaces; performance charts, three per row on wide screens; the agent. The tabs are one compact row that scrolls on narrow screens.
- The firewall's settings form moved to a **Settings** tab (saving returns to it); **Open firewall** (on-demand secure tunnel) moved to the page header.

### Added
- **Security profile** on the firewall overview: the profile that applies and where it is assigned, compliance, the revision it should have and the one last applied, an open deployment (with its blocker), unpublished profile changes, and links to deploy and to Policy compliance.

### Fixed
- WAN interfaces reported as `up` showed a red badge.
- Removing an assignment that never reached a firewall left its compliance row as "pending" forever; the next evaluation now removes it (rows of templates that were applied stay, since their objects remain on the firewall).

---

## Version 3.131.1
**Released**: December 18, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Fixed
- Saving changes to a published security profile seemed to do nothing. The profiles page compares published revisions (what deployments and assigned firewalls use), and nothing said that a saved draft with different settings was waiting. Now the profiles page marks the profile **Unpublished changes** and shows `draft: …` under each changed protection; the profile page lists the changes (old → new) and links to *Publish the draft*; saving a draft says it is not in use until published (`security_profile_pending_changes()`).

---

## Version 3.131.0
**Released**: December 18, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Added
- Exploitation data for the CVEs firewalls report (`inc/cve_intel.php`, migration 0082): the CISA Known Exploited Vulnerabilities catalog (stored whole, about 1,900 CVEs) and FIRST EPSS scores (kept for reported CVEs only). The vulnerable-packages section of a firewall marks KEV CVEs, known ransomware use and the highest EPSS score per advisory, and names the packages to update first; the Security Center, the dashboard widget (known exploited firewalls first) and `GET /api/v1/firewalls/{id}/vulnerabilities` (`known_exploited_count`, `max_epss`, per-CVE `exploitation`) carry the same data.
- Opt-in alert condition `security.known_exploited` (critical): a firewall reports at least the threshold number of CVEs in the KEV catalog. Never resolved because the catalog is missing.
- Downloads run in `cron/security_feed_refresh.php` (already scheduled; no new cron line): KEV every 12 hours with a conditional request, EPSS daily and, after six hours, when a newly reported CVE has no score yet. Both files are fetched whole over HTTPS, so nothing about the fleet is sent. A download that fails, is not the expected file, holds under 500 KEV entries or scores under 100,000 CVEs, or shrinks the KEV catalog by more than 20%, is refused and the previous data kept; failures back off from one hour to a day. `cve_intel_enabled = 0` stops the downloads.
- CI: `scripts/ci/dependency_audit.php` marks CVE-identified findings `[KEV]` / `[EPSS n%]` and lists the known exploited ones; when the data is unavailable it reports that and the exit code is unchanged.
- Test suite `tests/cve_intel_test.php`.

---

## Version 3.130.1
**Released**: December 18, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Fixed
- The DB-IP IP to Country Lite dataset showed "Not downloaded yet" and no entries on the threat feeds page, the dashboard feed widget, the Security Center and the security tools page, although a dataset was downloaded and in use. The country dataset is versioned in `security_geo_datasets`, which those pages did not read; `security_feed_health()` and the pages now use it (`security_feed_geo_version()`).
- A feed is stale only after at least two of its refresh intervals without a successful refresh (`security_feed_stale_hours()`). The weekly country dataset has the default 72-hour limit, so it would have shown as stale from the fourth day of every week.

---

## Version 3.130.0
**Released**: December 17, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Added
- Firewall updates in the weekly maintenance window of the firewall's site or customer (`inc/window_updates.php`, migration 0081). "Install in next window" on a firewall's Commands tab, or for a selection on Fleet updates, queues the tracked `install_updates` command when the window opens; the job waits across windows until it runs or is cancelled.
- Automatic updates in the window, off by default, set per firewall, site or customer (most specific wins). Each window occurrence installs an available update at most once; a job that could not start before the window closed is skipped and the next window tries again.
- Optional reboot inside the window, only when the update output says "Please reboot." (opnsense-update after installing a new base or kernel). A reboot that would fall outside the window waits for the next one. The job succeeds once the firewall checks in having booted after the reboot, and fails if it is not back within 45 minutes.
- The same safeguards as update campaigns: firewall online, an update available, no other update queued or campaign updating it, HA partners never at the same time, at least `window_update_min_minutes` (default 20) of the window left. `cron/fleet_update_dispatch.php` (every five minutes, already scheduled) drives the jobs. Scheduling, cancelling, policy changes, dispatches and reboots are audited; every action requires `update.install`.
- Test suite `tests/window_updates_test.php` (window arithmetic incl. overnight windows, timezones and DST; inheritance; dispatch, holds, failures, reboots; automatic jobs; page permissions).

### Fixed
- Editing a site or customer on the Customers page reset its maintenance window days to every day, and a customer's window could not be limited to some days. The forms now carry the day checkboxes.
- The window forms said the weekly window suppressed alerts; it never did (the Maintenance page's windows do).

---

## Version 3.129.3
**Released**: December 17, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Changed
- CI's Semgrep install (`scripts/ci/semgrep-requirements.txt`) moves from 1.187.0 to 1.188.0, with `mcp` 1.30.0, OpenTelemetry 1.45.3 and `wcmatch` 11.2, the releases carrying the published fixes for the versions pinned before. Semgrep 1.188.0 still declares `mcp==1.29.0` and `wcmatch~=8.3`; CI installs with `--no-deps`, so the newer releases are pinned over those declarations, and a full run reported the same findings, file by file, as 1.187.0. These packages run only in CI; the application does not use them.

---

## Version 3.129.2
**Released**: December 17, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Added
- CI job "Dependency review (GitHub)" on pull requests: `actions/dependency-review-action` (pinned) fails when a pull request adds or changes a runtime or development dependency with a known vulnerability of any severity. Licences stay with `scripts/ci/dependency_diff.php`. The audit report shows the job as NOT APPLICABLE on pushes and scheduled runs.
- The repository's dependency graph, Dependabot alerts, Dependabot security updates, secret scanning and push protection were turned on (repository settings), and the documentation no longer lists them as off.

---

## Version 3.129.1
**Released**: December 17, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Fixed
- CodeQL's first run on `main` raised two alerts. The live-tile check in `scripts/dashboard_check.js` (a local test tool) matched `tile.openstreetmap.org` anywhere in a URL; it is now anchored to the tile server. The other, in the dashboard's `append()` helper, was reviewed as a false positive: values from the page's own JSON are added as text nodes, never parsed as HTML. Both outcomes are in `docs/CODE_ASSURANCE.md`.

---

## Version 3.129.0
**Released**: December 17, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Added
- "Security & Code Quality" section on the About page, in the README and in `SECURITY.md`: the practices the project follows, with links to the security policy, private vulnerability reporting, the automated checks and the repository. No scores or pass indicators; the live results are the workflow runs.
- CodeQL workflow (`codeql.yml`) for the browser and Node JavaScript, the Python helpers and the workflows themselves, on pushes and pull requests to `main` and weekly. PHP remains covered by PHPStan and Semgrep.
- Dependency change review on pull requests (`scripts/ci/dependency_diff.php`): every package added, changed or removed in `composer.lock` and `package-lock.json`, with a licence allowlist.
- Code quality gate (`scripts/ci/quality_metrics.php`): oversized files, long and complex PHP functions, duplicated code and the browser bundle, against a recorded baseline (`scripts/ci/quality-baseline.json`). New debt fails.
- Audit report job after every CI run: each check as PASS, FAIL, WARNING, NOT RUN, NOT APPLICABLE or UNAVAILABLE, tool versions, test counts, coverage and the SBOM, in the job summary and as `audit-report.json`.
- The weekly CI run moved to the weekend and can be started by hand.

### Documentation
- `CONTRIBUTING.md`, `docs/TESTING.md` and `docs/RELEASE_CHECKLIST.md`. `docs/ENGINEERING_STANDARDS.md` is the single authoritative standard, now with OPNManager's engineering requirements, product-specific requirements, checks, baselines and release targets; `AGENTS.md` and `CLAUDE.md` refer to it.
- The README no longer says the latest GitHub release matches `main`: the last tagged release is v3.81.3, and later versions are recorded in this changelog.

---

## Version 3.128.0
**Released**: December 16, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Fixed
- The Update badge in the dashboard inventory did nothing: clicking it opened the firewall's page. It is now a button, for users who may install updates, that confirms and queues the update through the same tracked command as the firewall list, and reports whether it was queued.

### Security
- Input handling hardened after the first Semgrep review: addresses reported at check-in must be IP addresses, the legacy tunnel daemon quotes every command argument, `alert_history.php` and `firewall_edit.php` no longer echo query parameters, and the ACME domain must be a host name. Each fix has a regression test. Details in `docs/CODE_ASSURANCE.md`.

### Added
- CI job "OSV-Scanner and Semgrep": OSV-Scanner 2.7.1 on `composer.lock` and `package-lock.json`, and Semgrep 1.187.0 (semgrep-rules `php/lang`, pinned) on every first-party PHP file against a reviewed baseline of 640 findings. Both block, and a scanner that cannot run fails the job.
- CI runs weekly on `main`, so new advisories surface without a commit.

---

## Version 3.127.2
**Released**: December 16, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Documentation
- The shared AGIT0R engineering, security and code quality standards are in `docs/ENGINEERING_STANDARDS.md`, linked from `AGENTS.md`, with a map of what this repository already does and the gaps: no OSV-Scanner or Semgrep, no CISA KEV or EPSS lookup, no scheduled audit workflow, and no ExploitHound results received yet. The remaining CI exceptions in `docs/CODE_ASSURANCE.md` now have an owner and a review date (2027-01-16).

---

## Version 3.127.1
**Released**: December 16, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Updated
- Roadmap: policy deploy/apply/rollback and firewall ACME certificates are graded complete for development. Both are fully coded; what they still lack (a recovery run on a lab device, a comparison with a real os-acme-client export) is validation, which the testing and readiness figures already show. Single sign-on is graded complete as OpenID Connect; SAML and LDAP are dropped from it (nobody has asked for them) and listed as a future item. Development is now 100%.

---

## Version 3.127.0
**Released**: December 16, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Fixed
- VPN client setup showed "No remote-access server" on a firewall whose WireGuard was set up by hand on the firewall:
  the wizard only listed servers OPNManager had created.

### New
- Clients for hand-made WireGuard instances (`vpn.client_wizard`): the wizard offers the firewall's own WireGuard
  instances (site-to-site instances, whose every peer has an endpoint, are left out) and takes a name, the tunnel
  address (next free one suggested), endpoint, full or split tunnel and DNS. A new internal policy component,
  `wireguard_peer_add`, adds one peer (random version-4 uuid) and appends it to the instance's peers list; nothing
  else in the configuration changes. The pre-shared key is stored encrypted (`vpn_hand_made_secrets`) and read at plan
  time; the client's private key is shown once and never stored. The planner refuses a removed or re-keyed instance,
  a replaced key or a uuid collision, and blocks an address taken in the meantime.
- Step 2 of the wizard lists every VPN configured on the firewall, by type: the ones a client can be added to are
  marked *Add a client*; site-to-site links, OpenVPN and IPsec servers set up on the firewall and disabled instances
  are listed with the reason; a type with nothing configured says *Not configured on this firewall yet* with a link to
  the firewall's VPN tab.
- Users for OpenVPN and IPsec remote-access servers set up on the firewall: IPsec EAP-MSCHAPv2 connections get an EAP
  secret (password shown once with the client settings and CA); OpenVPN instances get a client certificate signed by
  the instance's CA (the certificate goes to the firewall without its key) and/or a local user with no privileges when
  they use the Local Database, with the profile shown once. Two new internal policy components,
  `ipsec_eap_user_add` and `openvpn_user_add`; secrets are stored encrypted for the planner, never in a revision.
  Servers whose users live elsewhere (RADIUS, LDAP), a CA without its key, group requirements and legacy servers are
  listed with the reason.
- The firewall VPN tab links to the wizard from its hand-made peers. The one-time WireGuard configuration card is
  shared with the remote-access page (`inc/vpn/config_card.php`).

### Tests
- `tests/vpn_hand_made_add_test.php` (58 checks) and `tests/vpn_hand_made_users_test.php` (49 checks), in CI.

## Version 3.126.1
**Released**: December 16, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Fixed
- Firewall details: closing the command output window left its dark overlay over the page (the close handler removed
  only the inner box); the close button now has a type and an accessible name.
- AI reports: an earlier, overridden `deleteReport` definition removed.
- Security scan: the scan type checkboxes were announced to screen readers by their internal key (`code`) instead of
  their label (`Code (SAST)`); found by PHPStan level 4. Dead message and token blocks removed from the Support and
  System Update pages.

### Code assurance
- PHPStan raised from level 2 to level 3 with an empty baseline: the 32 findings were stale return-shape docblocks,
  test helpers (the endpoint runner's spawn-failure result lacked `stderr` and `csp`), and `security_block_summary()`
  returning two fewer keys when given no firewalls.

### Tests
- `tests/deferred_security_ops_test.php` fails any page whose scripts define the same function name twice; the later
  definition silently replaces the earlier one (the cause of the 3.126.0 Settings Kill button bug).

## Version 3.126.0
**Released**: December 16, 2026 | **Agent**: v1.9.8 | **pfSense agent**: v1.0.2

### Fixed
- VPN status: a switched-off remote-access client (persistent keepalive from the firewall) showed as up. Activity now
  means bytes received from the peer, not any counter change.
- Manual agent reset confirms again (confirm.js was not loaded); Settings tunnel Kill sent an SSH PID as a session
  id; a failed tunnel refresh called an undefined function.

- Alert emails: a blank From Email Address made every send fail (`??` stopped at the empty string); the last
  fallback was the encrypted SMTP username. First non-empty value now, username decrypted.

### Tests
- Six new suites (pfSense collector, Connect SDK units, SMTP conversations with STARTTLS/TLS, alert conditions,
  check-in paths, config restore): local measured coverage 84.5% -> 85.9% (CI 84.6% before).

### New
- VPN client setup wizard (`vpn_clients.php`, `vpn.client_wizard`): firewall -> existing remote-access server ->
  client, through the existing add-client actions; official client app links on the wizard and the result pages.

### Security
- Strict nonce Content-Security-Policy on every page (`security.csp_nonce`): the legacy list is empty; the standalone
  pages (login, two-factor, monitor, tunnel connect, agent reset) send it too. CI renders the per-firewall pages
  with a firewall.

---

## Version 3.125.0
**Released**: December 16, 2026 | **Agent**: v1.9.8 (published, held) | **pfSense agent**: v1.0.2

### Performance
- VPN topology at 1,000 firewalls 742.6 s -> 4.0 s (`vpn.topology_scale`): indexed matching and diagnostics; output
  byte-identical to the previous algorithm on fixtures, 520 random fleets and the seeded fleets.
- Agent 1.9.8 (`agent.checkin_efficiency`, held): 243 -> 30 commands per steady check-in, hourly update check,
  manager-only latency ping, cached config/platform data; uninstall script no longer at a fixed `/tmp` path.

### Security
- Ollama behind the integrations SSRF guard (private-network opt-in); GeoIP off by default (HTTP free endpoint opt-in,
  HTTPS with key); constant-work login; scoped customer creation joins the creator's scope; filtered documentation
  Markdown; nonce-based CSP without `unsafe-inline` on 80 of 103 pages (`security.csp_nonce`, the rest report-only).
- `scripts/fetch_logs.php` quoted the firewall address for ssh (command injection from a stored value).

### Fixed
- Firewall list, firewall edit scope order and customer change, Health certificate days, update ring, tunnel kill
  pattern, tunnel proxy debug log, report_run exit code, backup health boundary, and others found by new suites.

- Admin queue (firewall-21 default; View output/response; Clear All removed), SSH key page (fake key and fake
  regeneration), Gemini preference, 404s for unknown firewalls, request-queue id enumeration, Ollama errors.

### Changed
- Event retention for gateway/VPN events (`health.event_retention`); per-check-in log line only on change or hourly.

### Tests
- Coverage: root pages 71% -> 83%, api/ 60% -> 85%; new page, script, api and VPN scale suites (overall measured in CI).

---

## Version 3.124.0
**Released**: December 15, 2026 | **Agent**: v1.9.7 (published, held) | **pfSense agent**: v1.0.2

Remediation of the 2026-12-15 security and code audit. Details: [docs/SECURITY_REVIEW_2026-12-15b.md](docs/SECURITY_REVIEW_2026-12-15b.md),
[docs/CODE_ASSURANCE.md](docs/CODE_ASSURANCE.md), [docs/COVERAGE_GAPS.md](docs/COVERAGE_GAPS.md),
[docs/PERFORMANCE.md](docs/PERFORMANCE.md), [docs/ISSUE_77_RESOLUTION.md](docs/ISSUE_77_RESOLUTION.md),
[docs/feeds/NETAPI_EVALUATION.md](docs/feeds/NETAPI_EVALUATION.md).

### Security
- Proxy queue stored the operator's manager session cookie and CSRF token and let technicians read and answer
  administrators' requests (session takeover); headers are filtered and requests are owner-only.
- Stored/reflected XSS: AI report analysis, network tools output, AI settings attributes.
- `api/ssh_install_agent.php`: option injection through the SSH user (`-oProxyCommand`), password off `ps`.
- Customer scope: maintenance windows, policy deployments and assignments, campaigns with unassigned firewalls,
  tunnel/update status, health monitor actions, Connect mappings; `get_user.php` no longer returns secrets;
  `ajax/certbot_log.php` admin-only; `api/tunnel_reset.php` CSRF on GET actions; webhook nonce signed.
- Apache deny rules for `.env`, `keys/` and `backups/` (README installs); production nginx unaffected.
- `endpoint_authz_test` now fails any page that reads firewall rows without a scope helper, and any GET action whose
  CSRF check only runs on POST. 14 findings, 5 high; all fixed with regression tests.

### Fixed
- Issue #77: GUI agent updates used `pkg add` on tar-installed agents and recorded failures as completed. Agent
  1.9.7 ships `update_apply.sh` (lock, journal, exact backup, atomic swap, verified restart, rollback, recovery);
  the manager verifies checksums and the signed manifest before running it and records completed only on the
  agent's confirmation. Published held.
- Backups, Fail2Ban, AI settings, alerts settings, cron job outcomes, command sweeps, telemetry pruning,
  integrations, update checks, logging, "Update All", firewall deletion, agent input handling, the in-app update's
  rsync exclusions: see the in-app changelog. About 40 defects found by the new coverage suites.

### Quality and supply chain
- PHPStan baseline 153 -> 0, level 1 -> 2. ShellCheck stays at 0.
- Coverage runner: isolated clean-install database, child-process coverage, cleanup on failure, non-zero exit on
  broken collection; session warnings traced to a real bootstrap bug (fixed). Coverage 76.2% -> see docs.
- GitHub Actions SHA-pinned, `permissions: contents: read`, no persisted credentials; Dependabot cooldown; SBOM
  validated against CycloneDX 1.5; vendored assets have recorded sources; licences reviewed.

### Performance
- Security Center, alert evaluation, check-in, agent health monitor, dashboard memory, VPN topology matching;
  migration 0080 (indexes). Measurements in docs/PERFORMANCE.md.

### Feeds
- NetAPI compromised-IP feed in the catalogue, disabled by default (issue #102 evaluation). Held refreshes keep the
  active ETag and staleness.

---

## Version 3.123.1
**Released**: December 15, 2026 | **Agent**: v1.9.6 | **pfSense agent**: v1.0.2

### Changed
- Removed the "not yet run on a real pfSense device" notices from Add Firewall, Settings, firewall details and the
  user guide. The validation status is kept in the roadmap (`testing.pfsense_lab`).

---

## Version 3.123.0
**Released**: December 15, 2026 | **Agent**: v1.9.6 | **pfSense agent**: v1.0.2 (published, held)

### Added
- Firewall rule editor (`rules_edit.php`, `policy.rules_editor`): OPNsense filter rule add/change/enable/disable/
  delete/move as policy plans with preview and an anti-lockout guard; lab-only apply; pfSense read-only.
- Single sign-on with OpenID Connect (`security.sso`, substantial): PKCE, state, nonce, JWKS-verified ID tokens,
  replay protection, linking, optional provisioning, admin break-glass password login, local TOTP kept by default
  ([docs/SSO.md](docs/SSO.md)). Off by default. Migration 0073.
- Firewall ACME certificates (`firewall_acme.php`, `cert.firewall_acme`, substantial) through os-acme-client, DNS
  credentials encrypted and masked, high impact, lab-only apply. Migration 0076.
- Public API complete (`api.public`): customers, sites, backups and download, commands, alerts paging with real
  totals, write scope (acknowledge/resolve alerts, request backups, queue UI-allowed agent actions), idempotency,
  write rate limit, token revocation on password change or deactivation. Migration 0074.
- One-command installer `scripts/install.sh` (`install.installer`) for Ubuntu 22.04/24.04; `sign_release.php` no
  longer needs the database.

### Agent installation
- Add Firewall: "Install the agent" guide per platform (OPNsense, pfSense CE, pfSense Plus) before and after
  creating a firewall; one command per platform with the key embedded; OPNsense installs and enrols in one step
  (`OPNMGR_ENROLL_KEY`); pending firewalls can issue a fresh key. Correct uninstall steps and `--uninstall`.
- pfSense agent staged and signed like OPNsense (`--platform pfsense`); installer verifies the pinned SHA-256;
  `check_versions.php` covers the pfSense version references. Not run on a real pfSense device.

### Removed
- The fleet-wide Platform compatibility page (`platform_compatibility.php`) and its menu entry; per-firewall
  Capabilities (`firewall_capabilities.php`) stays.

### Not built
- `integ.m0nitor`: the pinned agit8or-connect catalog defines no m0nitor protocol, events or schemas, so there is
  nothing to build against yet.

---

## Version 3.122.0
**Released**: December 15, 2026 | **Agent**: v1.9.6 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- Public REST API v1 (`api/v1/`, read-only, disabled until an administrator enables it): firewalls, health, vulnerable
  packages and alerts; personal access tokens (hashed, shown once, password + two-factor confirmation, expiry,
  revocation, audit); token = its user's current role and customer scope; bearer only; per-token rate limit;
  [docs/API.md](docs/API.md), `docs/api/openapi.yaml`. Migration 0071. Roadmap `api.public` (substantial).
- Live kernel routing table (agent 1.9.6, `netstat -rn -W --libxo json`, capped at 2000) on `vpn_routes.php` beside the
  configured routes, with differences listed; every field re-validated by the manager. Migration 0070.
- IPv6-aware VPN diagnostics; IPv4 findings pinned to the previous results. Roadmap `vpn.ipv6_routes` complete.

### Accessibility
- axe-core 4.14.1 scanning of every page (`UI_AXE=1 node scripts/ui_check.js`): 0 violations in 184 views (693
  serious/critical before). Named controls and dialogs, table header scopes, heading order, live regions, underlined
  links in text, contrast fixes. `tests/accessibility_test.php` in CI. [docs/ACCESSIBILITY.md](docs/ACCESSIBILITY.md).
  No human screen-reader test yet (`ui.accessibility` substantial).

### Fixed
- `profile.php` profile and password forms never sent the CSRF token their handler requires, so they always failed.

### Agent
- OPNsense agent 1.9.6 (routing table). Published and held: promote with `scripts/agent_rollout.php`.

---

## Version 3.121.1
**Released**: December 15, 2026 | **Agent**: v1.9.5 | **pfSense agent**: v1.0.2 (published, held)

### Fixed
- `scripts/stage_agent_package.php` adopted an on-disk package without re-signing `downloads/manifest.json` (the adopt
  path hard-coded "do not re-sign"; 3.121.0 fixed only the library flag). Every success path now honours
  `--no-manifest` only. Regression test in `tests/agent_release_staging_test.php`.

---

## Version 3.121.0
**Released**: December 15, 2026 | **Agent**: v1.9.5 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- Firewall groups (`firewall_groups.php`, Fleet > Groups): per-customer or fleet-wide groups; filter on the firewall
  list, dashboard and bulk operations; permission `group.manage`; customer scope enforced, invisible groups answer like
  missing ones (migration 0068). Roadmap `fleet.groups`.
- VPN routes (`vpn_routes.php`, read-only): routes and IPsec policies from the stored configuration, IPv4 and IPv6;
  VPN topology reads IPv6 endpoints and tunnel networks. Live kernel routing tables and IPv6 diagnostics are not done
  (`vpn.ipv6_routes` stays substantial).

### Security
- Agent 1.9.5 verifies the signed release manifest itself before self-updating (Ed25519 signature, pinned release key,
  no downgrade, package and installer checksums) and binds the first claim of its hardware id to an enrolment secret
  (migration 0069). Roadmap `agent.manifest_verify`. Compatible with agents 1.9.3/1.9.4 and pfSense 1.0.x, which keep
  the previous behaviour. Not validated on a device yet.

### Fixed
- The signed agent update manifest (`downloads/manifest.json`) had not been re-signed since agent 1.7.0: adopting a
  package already on disk did not count as a change, and `scripts/deploy.sh` copied a stale development copy over
  production's. Adopting now re-signs it, and deploy excludes the manifest and local release records.

### Agent
- OPNsense agent 1.9.5. Published and held: promote with `scripts/agent_rollout.php`.

---

## Version 3.120.0
**Released**: December 15, 2026 | **Agent**: v1.9.4 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- Firewall rule viewer (`rules.php`, read-only, [docs/RULES_VIEWER.md](docs/RULES_VIEWER.md)): OPNsense MVC and legacy
  filter rules, pfSense rules, port forwards, outbound and 1:1 NAT from the newest stored backup; aliases and interface
  names resolved, disabled rules greyed, filter, search, audited CSV export; `config.search` plus customer scope.
- Hand-made IPsec (Swanctl and legacy) and OpenVPN (MVC and legacy) editing through the policy pipeline with a preview
  (`vpn_hand_made_tunnel.php`); new pre-shared keys stored encrypted (migration 0066); high impact for two-person
  approval. OPNsense only; not applied to a real firewall yet.
- Vulnerable packages: agent 1.9.4 runs `pkg audit -F -q --raw=json` every six hours in the background; manager table
  `firewall_vulnerable_packages` (migration 0067), dashboard widget, firewall Security tab, Security Center column,
  opt-in alert `security.vulnerable_packages`. pfSense agent does not report it yet.

### Fixed
- Dashboard firewall inventory: the 1250-1650 px automatic column set left out the OS version, and the automatic sets
  could overflow the widget (horizontal scroll). The version is in every set, and low-priority columns are dropped
  until the table fits; an explicit column choice is never changed.
- `platform_legacy_endpoint()` treated an empty `<not>0</not>` as negation and an empty `<network/>` as a network.

### Agent
- OPNsense agent 1.9.4 (pkg audit). Published and held: promote with `scripts/agent_rollout.php`.

---

## Version 3.119.0
**Released**: December 15, 2026 | **Agent**: v1.9.3 (released to the fleet) | **pfSense agent**: v1.0.2 (published, held)

Authorisation hardening from the security review of 2026-12-15 (reviewed commit ef5eab3). Upgrade by the normal
update: migrations 0064 and 0065 run automatically. Details: [docs/SECURITY_REVIEW_2026-12-15.md](docs/SECURITY_REVIEW_2026-12-15.md).

### Security
- Customer scope is enforced on every page and API endpoint that takes a firewall, backup, command, customer, design
  or emergency-block id, and on the fleet list, search, monitor, health, audit log, dashboards and Security Center
  counts. Out-of-scope objects answer exactly like missing ones (`require_firewall_scope`, `scope_firewall_denied`).
- Saved VPN designs: owned by the customer set of their firewalls and by their creator, explicit visibility (private,
  shared view, shared edit), names unique per customer set, every referenced firewall (nodes, hubs, pairs, layout)
  checked on every read and write. Migration 0064 backfills existing designs as private without widening access.
- VPN designer input is bounded before any topology is generated (nodes, pairs, computed link count, layout size,
  duplicates, malformed ids); oversized requests get 413/400.
- Threat-feed downloads: credentials (key header, Authorization, Cookie) never follow a redirect to another origin;
  query-key feeds are never redirected cross-origin; RFC 3986 Location resolution; https only, no userinfo; every hop
  SSRF-validated and pinned; one deadline for the whole download; secrets redacted from errors.
- Emergency blocks: reads return only in-scope targets; create, undo and retry enforce the permission and scope in the
  library; undo is complete only when every firewall confirms; failed removals retry with backoff and raise
  `security.unblock_failed` (migration 0065); every step audited per firewall.
- Backups: `api/download_backup.php` requires `backup.download` and scope. Config search and drift mask secrets and
  never match on them; search is scoped, length-limited and rate-limited.
- Bulk operations refuse out-of-scope targets and destinations; customer and site assignment check scope everywhere;
  policy template assignment, exception and variable actions check ownership and scope; global variables admin-only.
- The `ssh_key_deploy` action is internal (refused from `api/queue_action.php` for every role). `api/ssh_tunnel.php`
  (legacy, unused) removed. Queue cleanup requires POST and CSRF; `days`/`limit` parameters capped.
- Enrolment: the legacy one-command installer and MAC-pinned first claim are retired; re-enrolling a firewall whose
  agent is active is refused; restore-config and policy-artifact one-time tokens are burned atomically; upload size
  caps; `api/get_ssh_public_key.php` is read-only and scoped.
- Snyk: token passed only in the CLI environment (was on command lines); scan progress administrators-only. Gemini API
  key sent in the `x-goog-api-key` header.

### Fixed
- `speedtest.slow`, `latency.high` and `security.blocked_surge` were missing from `ALERT_TYPES`, so they never opened
  an incident; a test pins every configurable condition to a known alert type.
- Self-update wrapper: a failed rsync was reported as success and the update continued.
- Snyk: failed scans were stored as clean; Code findings were shown as a failed scan.

### Added
- CI code coverage job (pcov, report artifact); suites for health charts, Snyk scans, self-update, VPN design
  isolation, scope on API endpoints and lists, enrolment hardening.

---

## Version 3.118.1
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Fixed
- Firewall details: the tab list is closed and the VPN, Security and Alerts panes sit inside the tab content (they
  followed the page scripts, and the open list nested every pane inside it). Guarded in `tests/design_system_test.php`.

---

## Version 3.118.0
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Changed
- Every page has the standard page header; Security Center pages share one sub-navigation; the firewall list has one
  filter toolbar.
- Inline styles 576 -> 48 and style blocks 36 -> 3, moved into design-system classes and token-only page stylesheets
  (`assets/css/pages/`). Pages that restyled buttons or forms on their own now use the standard look.

### Fixed
- Package builder: the Generate form now carries its CSRF token (submissions were refused).
- Developer features: the Update Documentation button's script had a syntax error.
- VPN diagnostics: undefined `dest` warning.
- AI reports: AI-provided grade, risk level and severity are escaped.

---

## Version 3.117.0
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- Quick Connect responder: another application can start a pairing with OPNManager without a pairing code
  (`qc_authorize` review page, `qc_exchange` with PKCE, DPoP and source binding, temporary source allowlist; migration
  0062). The nginx Connect snippet gains `/agit8or-connect/qc-authorize`. Connect stays off unless enabled.

---

## Version 3.116.0
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- IPsec remote access for mobile clients: IKEv2 with a server certificate and username/password (EAP-MSCHAPv2),
  address pool with DNS, split or full tunnel (migration 0059).
- OpenVPN site-to-site links between managed firewalls or to an outside device (migration 0060).
- Editing WireGuard peers that were set up by hand on a firewall; keys are never touched.

### Fixed
- IPsec site-to-site links write their own WAN rules for IKE and NAT-T and force UDP encapsulation, because OPNsense's
  automatic IPsec WAN rules do not cover Swanctl connections.

None of these has been applied to a real firewall yet (live apply stays limited to lab firewalls).

---

## Version 3.115.0
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- Separate origin for firewall web UIs: with a tunnel origin configured, remote access serves the firewall UI only on
  that DNS name after a one-time hand-over, and no OPNManager page answers there. Off until configured; see
  docs/TUNNEL_ORIGIN.md (migration 0063).

### Changed
- `scripts/deploy.sh` no longer copies `.claude/` (local tool folders) to the live installation.

---

## Version 3.114.0
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- VPN designer: hub designs can let spokes reach each other through the hub (overlapping spoke networks are conflicts).
- VPN designer: save, reopen and delete designs, including the diagram layout (migration 0058).
- VPN designer: drag sites on the diagram; in a partial mesh, select two sites to add or remove their link.
- VPN designer: pairs that are already linked show each side's status, latest handshake and traffic, with a link to
  VPN diagnostics.

---

## Version 3.113.1
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Changed
- The old GeoIP Blocking page, which stored country rules but never applied them, now opens Geographic restrictions
  (the enforced Security Center feature). Where old rules exist it lists them with buttons that open the new form with
  those countries filled in. The settings shortcut points to the enforced page.

---

## Version 3.113.0
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- Geographic restrictions can protect a selected address or system, always allow trusted networks, and make a service
  reachable over VPN only (every internet source blocked for it, except trusted networks).
- Exposure: each firewall lists its published services with where they are hosted and what restricts them
  (country-restricted, VPN only, or open to the internet), with *Restrict by country* and *VPN only* buttons that open
  the restriction form prefilled.

---

## Version 3.112.1
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Fixed
- The Template Compliance page failed to load, and the Settings page could show settings as stored rather than
  decrypted: the shared page header assigned a variable named `$rows`, replacing the data of pages that had set their
  own. The header now uses its own name, and a test guards against it.

---

## Version 3.112.0
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- Security overview: a **Settings** column shows whether each firewall still matches what OPNManager applied (match,
  drifted, not applied yet, conflict), and the profile tile counts drifted firewalls.
- Scheduled deployments: an approved profile or template deployment can be given a start time (for example a
  maintenance window). A fresh backup is requested 15 minutes before, and at the time it is applied with every check of
  an immediate apply; a refused start is recorded and not retried. Migration 0057.
- IP reputation: a minimum confidence per policy, inbound blocking limited to selected destinations and services, and
  an opt-in alert when managed block rules block more than a set number of packets a day.

---

## Version 3.111.0
**Released**: December 14, 2026 | **Agent**: v1.9.3 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Added
- Agent 1.9.3 reports CPU utilisation (since the previous check-in, not the load average), whether the firewall's own
  resolver answers and how fast, and the packages with an update (`pkg upgrade -n`, at most every six hours, in the
  background so a check-in never waits).
- Dashboard: the firewall list's CPU column shows utilisation; the **DNS health** and **Package updates** widgets are
  available (failing resolvers first, with since when; packages per firewall). Firewalls on older agents say *not
  reported*. Migration 0056.

### Notes
- Agent 1.9.3 includes 1.9.2 (secrets off the command line, ShellCheck clean); published but held.

---

## Version 3.110.2
**Released**: December 14, 2026 | **Agent**: v1.9.2 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Security
- Every firewall command now goes through the shared command queue, with a catalogue action, platform gate, risk and
  audit entry. Converted: reboot, agent reset, SSH key deployment and re-deployment, host-key pinning and speed tests.
  New catalogue actions `ssh_key_deploy` (validated public key) and `ssh_host_keys` (read-only).

### Fixed
- The hourly reset for stale agents no longer kills every process with "agent" in its name and deletes
  `/usr/local/bin/*agent*`; it queues a narrow agent restart. The manual agent reset now restarts the agent (its old
  script targeted a process and path that do not exist).
- The tunnel monitor re-deploys an SSH key at most once every 30 minutes (it queued one every two minutes while a key
  failed), with the key validated and quoted safely.

### Removed
- Unused legacy writers: the onboarding script, the old OS-update and tunnel-close endpoints, the firewall health
  auto-restart, `cleanup_agents.php` and six CLI debug scripts.

---

## Version 3.110.1
**Released**: December 14, 2026 | **Agent**: v1.9.2 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Security
- Closing a remote session no longer queues a raw command that edited the firewall's `config.xml` with `sed` and
  reloaded its filter, outside the command catalogue's gate and audit. Sessions have not used temporary SSH rules for a
  long time; that code and its private queue writer are removed. The wider pattern of direct queue writes is now a
  roadmap item (`security.direct_queue_writes`).

---

## Version 3.110.0
**Released**: December 14, 2026 | **Agent**: v1.9.2 (published, held) | **pfSense agent**: v1.0.2 (published, held)

### Security
- Agent 1.9.2 and pfSense agent 1.0.2 no longer put secrets on command lines, where any local user could read them in
  the process list: the request signature is computed with the key read from its file (Python on OPNsense, PHP on
  pfSense) instead of `openssl -hmac <secret>`; the API key and signature go to curl in a private header file and
  request bodies (including the one-time enrolment token) on stdin.
- The agents keep command output, request headers and their counters in a private root-only directory instead of
  fixed names under `/tmp`, which another local user could pre-create as symlinks.

### Changed
- Agent 1.9.2 clears all 172 ShellCheck findings that were baselined in 3.94.0 (declarations split from command
  substitutions; two intentional word splits annotated). A failing `mktemp` in the Ookla installer is now caught. The
  ShellCheck baseline is empty, so any new finding fails CI.

---

## Version 3.109.2
**Released**: December 14, 2026 | **Agent**: v1.9.1 | **pfSense agent**: v1.0.1

### Security
- A two-factor code is accepted only once. Each account records the time step of its last accepted code and refuses
  that step or an earlier one, in one database update so concurrent requests cannot both use a code; the enrolment
  code is recorded too. Refused replays are audited. Migration 0055 (`users.totp_last_counter`).

---

## Version 3.109.1
**Released**: December 14, 2026 | **Agent**: v1.9.1 | **pfSense agent**: v1.0.1

### Documentation
- All 50 documentation screenshots (light and dark) recaptured from the demo environment for 3.109: dashboard Details
  and Launch buttons, OS version column, current Security Center and VPN pages.

---

## Version 3.109.0
**Released**: December 14, 2026 | **Agent**: v1.9.1 | **pfSense agent**: v1.0.1

### Added
- Test sites on each firewall's page (Bandwidth Testing). **Find sites** lists the Ookla servers nearest the firewall;
  tick the sites it should test against and scheduled tests take turns through them; **Run** tests one site now; each
  site shows its latest result. Migration 0054 (`firewall_speedtest_sites`).

### Changed
- With no site selected, tests use the pinned server (firewall settings) or the nearest one, as before.

---

## Version 3.108.4
**Released**: December 14, 2026 | **Agent**: v1.9.1 | **pfSense agent**: v1.0.1

### Verified
- Remote sessions to both production firewalls stayed usable on 3.108.3 (427 of 427 proxied requests succeeded, none
  abandoned, PHP workers never exhausted). Roadmap readiness for on-demand tunnels is restored.

---

## Version 3.108.3
**Released**: December 14, 2026 | **Agent**: v1.9.1 | **pfSense agent**: v1.0.1

### Fixed
- After a failed connection, retrying within a few minutes reused the failed session and showed a proxy error. A
  session is now reused only if its tunnel is listening; otherwise it is closed and a new tunnel is started.

---

## Version 3.108.2
**Released**: December 14, 2026 | **Agent**: v1.9.1 | **pfSense agent**: v1.0.1

### Fixed
- Remote sessions to a firewall whose WAN does not accept SSH from OPNManager (but whose LAN does) always failed with
  "SSH command failed". SSH now uses the first of the WAN, LAN, address and hostname that accepts a connection, for
  tunnels, the key check, diagnostics and the tunnel monitor.
- On narrow screens the dashboard firewall list was pushed beside its toolbar, off-screen.

### Added
- Small Details and Launch buttons next to each firewall on the dashboard. Launch opens the remote session in a
  full-size window (administrators, OPNsense firewalls); narrow widgets show the icons only.

---

## Version 3.108.1
**Released**: December 14, 2026 | **Agent**: v1.9.1 | **pfSense agent**: v1.0.1

### Fixed
- A remote firewall session stopped responding about a minute in. The tunnel proxy kept the login session locked during
  the firewall dashboard's endless live streams, so other requests queued, were abandoned, and filled the PHP worker
  pool (which also stalled OPNManager). The lock is released after the access checks; streams end after 5 minutes (the
  browser reconnects) and stop when the browser leaves; other requests are limited to 2 minutes.

### Changed
- The firewall session window opens at full screen size, and the connecting page uses the current design.

### Added
- Firewall settings can list the Ookla speed test servers nearest the firewall and pin one.

---

## Version 3.108.0
**Released**: December 14, 2026 | **Agent**: v1.9.1 (published, held) | **pfSense agent**: v1.0.1 (published, held)

### Fixed
- The on-device recovery timer of a policy apply was killed after 5 minutes. Agents ran commands under `timeout 300`,
  which on FreeBSD waits for and then kills every process a command starts, including the 15-minute timer, so an
  unconfirmed apply was never reverted by the firewall. Agent 1.9.1 (pfSense agent 1.0.1) uses `timeout --foreground`.

### Changed
- Policy apply needs OPNsense agent 1.9.1 or pfSense agent 1.0.1. Older agents may preview; their plans are blocked
  with the reason, and dispatch refuses an approved target whose agent is too old.
- The background reload after a configuration install no longer inherits the command's input.

---

## Version 3.107.3
**Released**: December 14, 2026 | **Agent**: v1.9.0 | **pfSense agent**: v1.0.0 (unchanged)

### Fixed
- Healthy WireGuard site-to-site links with a keepalive were shown as Degraded. The handshake age was measured from now
  instead of from when the firewall reported (adding up to a check-in interval), and the 3-minute limit was inside
  WireGuard's own rekey cycle (up to ~190 s). It is now measured at report time against 4 minutes.

### Changed
- The dashboard firewall list shows the OS version by default (it was only in the widest layout), labelled "OS version".

### Notes
- The 2026-12-14 outage after the first live policy apply was caused by a legacy OPNManager start hook on that firewall
  (`99-opnmanager-ssh`, from February), which loaded one SSH rule with `pfctl -f` and so replaced the whole ruleset and
  NAT whenever it ran. It has been removed from the firewall. The policy recovery timer defect is still open; live apply
  stays disabled.

---

## Version 3.107.2
**Released**: December 14, 2026 | **Agent**: v1.9.0 | **pfSense agent**: v1.0.0 (unchanged)

### Fixed
- The dashboard's Needs attention box hid its only row when it shrank to fit one item: the footer was left out of the
  height, so the row was clipped out of view.
- "View all incidents" no longer shows when nothing in the box is an incident (for example, only an available update).

### Known issues
- Policy apply: on its first live run the full reload after installing the configuration cut the firewall off from the
  manager, and recovery did not restore it. Live apply stays disabled (no firewall is allowed to receive changes) until
  the install path is fixed and recovery is proven on a lab device.

---

## Version 3.107.1
**Released**: December 14, 2026 | **Agent**: v1.9.0 (on the whole fleet) | **pfSense agent**: v1.0.0 (unchanged)

### Verified
- Scheduled backups work again on production: the 2026-12-14 nightly run stored and validated a backup for both
  firewalls, the first since 2026-11-06. Roadmap readiness for scheduled backups is restored.

### Notes
- Agent 1.9.0 has been promoted to the whole fleet; agent auto-update stays off.

---

## Version 3.107.0
**Released**: December 13, 2026 | **Agent**: v1.9.0 (published, held) | **pfSense agent**: v1.0.0 (unchanged)

### Added
- **Agent 1.9.0: blocked-traffic telemetry.** The health collector reads the loaded rule set (`/tmp/rules.debug`) for
  block rules whose description carries OPNManager's marker, sums their pf packet and byte counters (`pfctl -vvsr`)
  and reads new filter-log lines (at most 4 MiB per check-in, position kept in a state file) for the remote addresses
  (source of inbound blocks, destination of outbound ones) and inbound destination ports. Other rules and passed
  traffic are never reported. Without the rule set the section is omitted (unknown).
- The manager turns cumulative counters into increases; the first report only sets the baseline, and a counter
  reset (rules reloaded) is detected. Daily totals per rule, top addresses and ports are kept for
  `telemetry_retention_days`.
- **Where it shows**: a *Blocked in the last 7 days* tile on the Security overview; *Blocked today* in the
  dashboard's security summary; the *Top blocked countries* and *Top blocked services* widgets (no longer
  placeholders); and in security reports, blocked packets per firewall and by protection, the most-blocked
  addresses with countries and the most-probed ports.
- Countries come from the DB-IP dataset (Geographic restrictions): the feed job resolves new addresses in one pass.

### Changed
- A firewall whose agent does not report blocked traffic is shown as *not measured*, never as zero.

### Rollout
- Agent auto-update was switched off before this release (audited), so 1.9.0 is published but held: no firewall
  updates until it is promoted, pilot first (`php scripts/agent_rollout.php`).

---

## Version 3.106.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

### Added
- **DNS filtering** (*Security > More security tools > DNS filtering*): one OPNsense Unbound blocklist policy per
  template with OPNsense's own threat lists (Hagezi Threat Intelligence Feeds, NetAPI compromised domains and
  others; each firewall downloads them from the publisher, so OPNManager redistributes nothing), your domain feeds
  (served from a tokenised URL like the IP reputation list), domains to block or allow, client networks and the
  answer mode. One form plans it for firewalls or a customer. The OPNManager server's name is always allowed and
  cannot be blocked. Needs OPNsense 25.7 or later with Unbound enabled; pfSense is refused with a reason.
- Applying a plan that changes DNS filtering runs Unbound's template reload and blocklist update after the install
  (OPNsense's full reload does not), and the recovery timer does the same after a rollback. A managed daily cron job
  refreshes the lists.
- **Security profile protections**: *DNS filtering of malicious domains* (Enhanced and Strict, Medium list),
  *Turn off UPnP* (Enhanced and Strict; OPNsense os-upnp, stopped through the plugin's own configure) and *Send
  logs to a remote server* (needs a log server per customer, so off in the built-in profiles).
- Two-person approval counts DNS filtering as high impact.

### Changed
- The exposure findings for UPnP and missing remote logging point to the new profile protections.

### Notes
- abuse.ch URLhaus and ThreatFox host files are not offered as built-in feeds: since 21 October 2026 their exports
  need a per-account Auth-Key, and their terms limit commercial use and do not cover re-serving to customers'
  firewalls. Feodo Tracker (CC0, no key) is unaffected.

---

## Version 3.105.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

### Added
- **Security reports** in Customer Reports (same scopes, periods, schedules, email, PDF, CSV and share links):
  exposure scores at the end of the period with the change over it, protection coverage (IP reputation, geographic
  restriction, security profiles), changes and approvals (planner, approver, two-person) and emergency blocks,
  exceptions in force, and threat feed health. A security report has its own executive summary and recommends
  security actions only. Blocked-connection counts are stated as not measured (the agent does not report them yet).
- **Security > Exceptions**: protections turned off on a firewall, accepted exposure risks and allowed addresses in
  one list, with reason, owner, expiry and state (in force, expiring within 14 days, no expiry, ended). Each is
  withdrawn through its own feature, permission and customer scope.

### Changed
- Customer Reports: *Service report / Security report / Everything* section sets on the generate form and a
  *Contents* choice on schedules. A report without a section selection is the service report it was before.

---

## Version 3.104.3
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

### Fixed
- The Threat feeds page failed to load in 3.104.2 when a feed had downloaded successfully: its new "updated ... ago"
  text used a helper the page did not load. The tests only rendered feeds that had never succeeded; one now renders a
  feed that has.

---

## Version 3.104.2
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

### Fixed
- **Feeds could not be selected on IP reputation.** Every feed that was switched off appeared as a greyed checkbox;
  turning one on meant a second table with separate terms and redistribution confirmations, and the result was a
  template draft to publish, assign and plan by hand.

### Changed
- **IP reputation is one form**: tick feeds (including ones that are off, for administrators), choose firewalls or a
  customer and what to block, confirm the selected feeds' terms once, and *Plan protection*. It turns the feeds on,
  saves, publishes and assigns the template, and opens the plan to review and approve.
- **Threat feeds** (formerly Threat intelligence): one status column ("On · 4,606 addresses · updated 2 h ago"), terms in
  plain words ("Free to use and serve", "Check the terms first", "Your account's terms", "Not for serving to
  firewalls") with a link, and *Turn on* / *Turn off* per feed with the terms in the confirmation. Refresh intervals,
  thresholds, history and API keys are under each feed's *Settings*; manual entries and custom feeds are folded away.
- A feed whose terms forbid serving it to firewalls cannot be selected for protection; an administrator who holds a
  licence confirms that one feed under its *Settings*.

---

## Version 3.104.1
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

### Fixed
- **DB-IP IP to Country Lite** could not be turned on from the threat feeds page: enabling was refused with
  "geolocation databases are configured under Geographic Restrictions", and Refresh answered "skipped". Enabling there
  (with the CC BY 4.0 terms confirmed) now works like on Geographic Restrictions, and Refresh queues the download for
  the scheduled job (within 15 minutes, about 30 MB).
- **Protecting a firewall stopped at "Preview only".** OPNManager applies changes only to firewalls an administrator
  has allowed, because its change process has not yet been validated on a real firewall; the only way to allow one
  was hidden under Firewall > Capabilities. The plan page now explains this and, for administrators, offers *Allow
  changes on this firewall and re-check* (confirmed and audited). Each change still needs approval, takes a backup
  first and rolls back automatically if the firewall stops checking in.
- The *Fix* link of "No IP reputation blocking" and "No security profile applies" opens the profile deployment with
  that firewall already selected.

---

## Version 3.104.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

### New
- **Two-person approval** (*Settings > Change approval*, off by default): for high-impact changes or for every change,
  the person who planned a deployment, or re-planned one of its targets, cannot approve it; another approver must.
  High impact: management access restrictions, IP reputation or geographic blocking, site-to-site tunnels, the
  emergency block table, block or reject rules, or three or more firewalls. Enforced on the server for every change
  that goes through approval (policy templates, security profiles, VPN wizards); the deployment page explains it; the
  audit log names both people. Emergency blocking is not affected. See
  [docs/SECURITY_CENTER.md](docs/SECURITY_CENTER.md#two-person-approval-31040).

### Upgrade
Migration `0052_two_person_approval.sql` adds three columns to `policy_deployments`.

---

## Version 3.103.2
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

### Fixed
- **OpenStreetMap "Access blocked" tiles on the dashboard map.** The tile layer told browsers to send no Referer, which
  OpenStreetMap's tile policy forbids (its servers answer such requests with HTTP 200 and a block picture), and used
  the deprecated `{s}.tile.openstreetmap.org` subdomains. The map now uses exactly
  `https://tile.openstreetmap.org/{z}/{x}/{y}.png`, sends this installation's origin as Referer (no path, no query
  string), and links the attribution to the OpenStreetMap copyright page. Saved legacy OpenStreetMap URLs are served
  as the canonical one; other providers keep sending no Referer. The CSP now allows exactly that host instead of
  `*.tile.openstreetmap.org`.
- **Settings never showed the result of a save**, so a refused change (for example a tile URL with markup in its
  attribution) looked as if it had been saved.
- **Exposure risk: Proxmox and Webmin are no longer "sensitive services".** HTTPS consoles with their own login that
  are published on purpose were scored like RDP or SMB (15 points each). Forwards to them now count as ordinary port
  forwards open to any source.

### New
- The map recognises refused, unreachable and CSP-blocked tiles (including OpenStreetMap's HTTP 200 block pictures,
  through one check of the first tile's `Cache-Control`), stops requesting, and offers Retry, the firewall locations as
  a list, and (administrators) the provider settings.
- *Settings > Dashboard map tiles*: OpenStreetMap, another provider, self-hosted tiles or no background map (locations
  list); Test provider; Reset to default; last successful load and last failure; privacy and troubleshooting notes.

### Improved
- No tiles are requested for a placeholder world view, while the widget is collapsed, or on dashboard refreshes;
  tiles load when panning or zooming stops; resizing keeps the map centred.

### Upgrade
No migration. Reload the dashboard once (Ctrl+F5 is not needed: scripts are versioned).

---

## Version 3.103.1
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

### Fixed
- The dashboard suite and the performance suite claimed to load every widget but checked only the first 40: one data
  request carries at most 40 widgets (the most a layout can hold). They now load all 48 widgets that have data, in
  batches, and the ceiling is stated for a full 40-widget request.
- The catalog is 52 widgets (48 with data, 4 waiting for agent telemetry), not 48 as 3.103.0's notes said.

---

## Version 3.103.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

A customizable dashboard. Details: [docs/DASHBOARD.md](docs/DASHBOARD.md).

### New
- **Widget grid.** Six summary cards, then Needs attention, Firewall inventory and Recent activity on the left and
  Locations, Security overview and Fleet status on the right. It fits one desktop screen from 1366x768 up; tablets
  get six columns and phones one, in priority order. The tabbed panel and the large map are gone.
- **Customize mode.** Drag, resize (also with the keyboard), add from a catalog of 52 widgets (48 with data, 4 awaiting telemetry), hide, undo and redo,
  compact, density, fit to window, reset to default, cancel and save. Summary cards can be reordered, hidden and added.
- **Layouts per user**, stored on the server: named layouts, duplicate, rename, delete, open by default. A save that
  lost a race with another tab is refused instead of overwriting. Unreadable layouts fall back to the default without
  being overwritten; widgets and filters are re-checked against the user's permissions and scope when loaded.
- **Templates** (administrators, `dashboard.templates`): per role and for new users, versioned and restorable,
  with locked widgets. Templates carry no customer filters and never change copies users made. Audited.
- **Filters** for customer, site, group, firewall, platform, favourites, problems and time range, validated on the
  server against the user's scope; saved presets; per-widget own filters; favourite firewalls.
- **Wallboard mode**: clock, connection state, last refresh, critical marker, rotation through layouts with pause,
  larger text, presentation mode (no actions or addresses), dimming always or on a schedule, pixel shift.
- **Map**: clustered, colour plus symbol per state, dark and light styles that follow the theme, fit, reset, centre
  on the server, remembered view, scroll-wheel zoom only after a click. The tile provider can be changed or
  self-hosted under Settings; its origin is added to the Content-Security-Policy.
- Needs attention acknowledges incidents in place (assign, resolve and snooze do not exist in OPNManager and are not
  offered).

### Improved
- One request refreshes the summary cards and every visible widget; requests never overlap, polling pauses in
  background tabs, and a failed refresh keeps the last values with a *Stale* marker. The number of database
  statements does not depend on fleet size (64 for the page and 48 per refresh, measured from 10 to 1,000 firewalls).

### Upgrade
Migration `0051_dashboard_layouts.sql` (five new tables). See [docs/UPGRADING.md](docs/UPGRADING.md).

### Dependencies
GridStack 14.1.1 and Leaflet.markercluster 1.5.3 (both MIT), vendored in `assets/vendor`; no CDN.

---

## Version 3.102.1
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

### Fixed
- **Certificate expiry warnings count only certificates in use.** The dashboard tile, the fleet health counts and
  table, the expiring-certificates list and Connect sync counted every certificate OPNsense keeps, including the
  install's self-signed one and ACME certificates already replaced, so expired leftovers warned. They now use the
  rule incidents already followed: a certificate is skipped only when the agent reports it is not in use; an agent
  too old to say still gets warnings.
- The firewall health page lists unused certificates last, marked *not in use*.

---

## Version 3.102.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

IPsec site to site, for firewalls and partners that need IPsec rather than WireGuard.

### New
- **IPsec links from a firewall's VPN tab** (*Site-to-site links (IPsec)*): to another verified OPNsense firewall,
  or to a device outside OPNManager such as a cloud VPN gateway or a partner's router. IKEv2 with a pre-shared key;
  a *modern* (AES-256-GCM, Curve25519) or *compatible* (AES-256, SHA-256, DH group 14) proposal set.
- **All or nothing between managed firewalls**: one deployment applies both sides and is confirmed only when both
  agents report the connection up; otherwise both roll back.
- **Outside devices**: only the managed side is written. The key and the settings for the other device are shown
  once (not cached); the key is stored encrypted.
- **Blockers** for disabled automatic IPsec rules, an existing tunnel to the same endpoint, remote networks that
  overlap an interface, contain the endpoint or are already routed by another IPsec child, and a pre-shared key
  identity pair already in use.

### Validation
Written against OPNsense's Swanctl and IPsec model definitions and tested on sanitized 26.7 configurations with
simulated agents. Not yet applied to a real firewall: production apply stays limited to lab firewalls.

---

## Version 3.101.4
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

False alerts reported from production, fixed.

- **Exposure, port forwards.** A forward counts only when traffic can actually pass: the *Pass* association, a linked
  enabled filter rule, or an enabled WAN pass rule from any source, for its protocol, to the target (the address, a
  network containing it, or an alias holding it).
  - Before, any rule to *any* destination counted, including a ping-only rule and a rule for a single source address.
  - Forwards whose association is *None* and that no rule lets in were counted too.
- **Exposure, certificates.** Certificates the agent reports as not in use (`no`) are no longer counted.
- **Exposure, other findings.** The reverse-proxy caveat appears only when a proxy is enabled. SSH listening only
  inside says so.
- **VPN tunnels.** Monitoring is about site-to-site tunnels.
  - A tunnel whose kind cannot be told now defaults to off, like a client.
  - The dashboard, the health page and the VPN tab count only monitored tunnels as down. Others are shown as *down,
    not monitored*.
- **Tests:** new regression checks in `exposure_scoring` (65) and `vpn_alerts` (23).

---

## Version 3.101.3
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

- **A simpler Security Center.** The menu has four entries instead of nine: *Security overview*, *Security profiles*,
  *Emergency blocking* and *More security tools*.
  - **Overview.** Three numbers sit above one table:
    - the numbers: at high or critical risk, protected by a profile, emergency blocks in force;
    - the table: each firewall's risk, profile and the issue to fix first, worst first, with **Protect** and
      **Details** beside it.
  - **Protect** opens the profile deployment with that firewall chosen. When no profile is published yet, the form
    offers **Publish Enhanced** in one click.
  - **More security tools** gathers IP reputation, geographic restrictions, threat intelligence, exposure details,
    scans and IP lookup, plus threat-feed health and what is not measured. Every page and permission is unchanged.
- **Fix: testing the DB-IP geolocation feed.** *Test* on Threat intelligence requested
  `dbip-country-lite-{YYYY-MM}.csv.gz` literally and got HTTP 404. It now tests this month's file, falling back to
  last month's while the new one is unpublished, and always gives a reason when a test fails. The scheduled download
  on Geographic Restrictions was not affected.
- **Screenshots:** updated (44 captures).

---

## Version 3.101.2
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

- **Docs.** The README describes the Security Center and the VPN Manager, and every screenshot is recaptured from
  the demo data: 43 captures, up from 28.
  - New captures: Security Center, exposure for one firewall and for the fleet, security profiles, IP reputation,
    emergency blocking, a firewall's VPN tab, OpenVPN remote access, VPN topology, VPN designer and sites.
  - `scripts/capture_demo_screenshots.js`: a partial run (`ONLY=`) now updates `captures.json` instead of replacing it.
- **Fix: Security Center overview.** It listed the exposure score as *planned* although it shipped in 3.99.0. It now
  summarises the latest assessments: firewalls assessed, how many are high or critical, and the highest score.
- **Fix: OpenVPN certificate names.** Separators collapse, so "Contractor - HVAC" becomes `Contractor-HVAC-v1`
  rather than `Contractor---HVAC-v1`.
- **Fix: AI settings page.** It printed its styles before the page header, so its security headers were never sent
  ("headers already sent"). The header now comes first.

---

## Version 3.101.1
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

**Tunnel-down alerts per tunnel.**

- **A switch per tunnel.** Each tunnel on a firewall's VPN tab has an *Alert if down* switch. Changing it needs
  `alert.manage` and is audited.
- **Defaults by kind.** Without a choice for the tunnel or the firewall, the default follows what the tunnel is:
  - **site-to-site** tunnels, including links to third parties, alert;
  - **client** (remote access) tunnels do not;
  - tunnels of unknown kind follow the global `vpn.down` setting.

  The kind comes from the VPN model, where an operator's classification wins.
- **Precedence:** the tunnel's own switch, then a firewall-wide setting, then the default for its kind, then the
  global setting.
- **Fix:** saving the per-firewall alert form clears only mutes, so a tunnel switched on keeps its choice.
- **Tests:** `tests/vpn_alerts_test.php` (21 checks, including the evaluator in a dry run).

---

## Version 3.101.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

VPN Manager: **OpenVPN remote access**. See [docs/VPN_MANAGER.md](docs/VPN_MANAGER.md#openvpn-remote-access-31010).

- **Set-up on each firewall's VPN tab.** OPNManager creates a per-server certificate authority, a server certificate
  and tls-crypt key, one OPNsense OpenVPN instance, an alias of the allowed networks, and two rules.
  - Clients reach only the allowed networks (split tunnel) by default; a full tunnel is a separate choice.
  - Changes go through the policy pipeline: plan, approval, apply with backup, verification and rollback.
  - The CA's private key never leaves OPNManager.
- **Clients:**
  - a `.ovpn` profile shown once (its private key is never stored);
  - an optional expiry, enforced by the certificate;
  - optionally, a user name and password checked by an authentication server on the firewall (LDAP, RADIUS, or a
    one-time-password server for MFA).
- **Revoke and reissue** block the old certificate on the server. **Removal** deletes exactly what was created.
- **Validation:** written against OPNsense's model definitions and tested on sanitized 26.7 configurations, but never
  applied to a real firewall. Applying stays limited to lab firewalls.
- **New pieces:** migration `0049_vpn_openvpn`; tests `tests/vpn_openvpn_test.php` (55 checks).

---

## Version 3.100.2
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

- **Dashboard on one screen.** On desktop (1366×768 and up), the dashboard now fits the window:
  - a compact header and a single row of KPI tiles;
  - *Needs attention*, *Firewalls* and *Recent activity* as tabs beside the map;
  - *Security* and *Status* on the right.

  Each panel scrolls inside itself. Below 1200 px wide, the dashboard stacks as before.
- **Management server location.** *Settings > Management server location* sets where this server appears on the map:
  from a site's address, from an address, or from coordinates. Without it, the server is placed by GeoIP of its public
  address, which is often the hosting provider's location.
- **IP reputation feeds.** A feed whose delivery is approved but which is switched off stayed greyed out on
  *IP reputation*, with no way forward there. It now reads *permitted, feed off* and has an **Enable** button.
  Enabling needs `security.feeds`, plus the terms acknowledgement the first time; the feed's other settings are kept.

---

## Version 3.100.1
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

**Scheduled backups restored.**

- **What went wrong.** From 3.79.0 (2026-11-06), the nightly backup jobs queued a command action, `backup_upload`,
  that the platform gate did not map to a capability, so it refused every command. No scheduled configuration
  backup reached disk after 2026-11-06. Manual backups use a different action and were not affected.
- **Why nobody saw it.** The backup health check reported the gap, but every job was recorded as *ok* on the
  scheduled jobs page: only PHP fatals counted as failures, never a non-zero exit code.
- **Fixed:**
  - `backup_upload` now needs `config.backup`, like a manual backup.
  - Jobs end through `cron_run_exit()`, which records a non-zero exit code as a failure with a message. This
    applies to the backup jobs, the backup health check, backup pruning and six other jobs.
- **New tests:** `tests/job_outcome_test.php`.
  - Every action queued to a firewall must map to a capability.
  - A failed job is recorded as failed.
  - No recorded job may end with a bare non-zero `exit()`.

---

## Version 3.100.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

VPN Manager: the **VPN designer**. See [docs/VPN_MANAGER.md](docs/VPN_MANAGER.md#vpn-designer-31000).

- **Designs:** point to point, hub and spoke, full mesh, partial mesh, primary and backup hubs.
- **Preview:** a diagram and an equivalent accessible table. Transfer networks and ports are allocated across the
  whole design. Conflicts the single-link wizard cannot see are flagged: overlapping remote networks behind one
  firewall, routes an existing peer already carries, own-network overlap, existing links, WireGuard never configured.
  Offline sites are warnings.
- **Creating:** one all-or-nothing site-to-site deployment per link through the normal service; conflicting links are
  skipped. Nothing is applied before approval.
- **Tests:** `tests/vpn_designer_test.php` (23 checks).

---

## Version 3.99.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Security Center: **exposure and risk**. See [docs/SECURITY_CENTER.md](docs/SECURITY_CENTER.md#exposure-and-risk-3990).

- **Inventory.** What each firewall exposes and lacks, from its newest configuration backup and OPNManager's records,
  without scanning:
  - port forwards open to anyone (sensitive services weighted higher);
  - rules allowing everything on the WAN;
  - GUI or SSH reachable from the internet;
  - plain-HTTP GUI, root SSH with a password, UPnP, no remote logging;
  - missing protections and outdated feeds;
  - pending updates, unsupported releases, stale backups, unreviewed drift, expiring certificates.
- **Score.** A deterministic 0–100 risk score (0 lowest) in Clientst0r's bands. Every contribution shows its
  evidence, the fix and the estimated improvement. Checks that cannot be made count as risk, never as safe; coverage
  and confidence are shown separately.
- **Weights** are configurable by administrators. **Accepted risks** carry a reason, owner and expiry.
- **Over time:** history every 6 hours, a 7-day trend, fleet and customer views, and a printable customer report.
- **New pieces:** permission `security.exposure_accept`; cron job `exposure_assess` (every 6 hours); migration
  `0048_exposure_scoring`.
- **Tests:** `tests/exposure_scoring_test.php`, 56 checks on the sanitized OPNsense 26.7 fixtures.

---

## Version 3.98.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Security Center: **emergency blocking**. See [docs/SECURITY_CENTER.md](docs/SECURITY_CENTER.md#emergency-blocking-3980).

- **Block right away:**
  - an IP address or network;
  - on the current firewall, a customer, several customers or all your firewalls;
  - for 15 minutes, 1 hour, 4 hours, 24 hours, 7 days or a custom time; permanently with administrator rights;
  - with a reason and an optional ticket.

  The check shows the affected firewalls, which are ready, and conflicts. Special-use, private and over-broad ranges,
  and anything covering the manager or a firewall's own addresses, are refused.
- **Honest status.** A firewall counts as blocking only after it reports that its table contains the entry; queued,
  failed and not-ready firewalls are shown as such. Undo takes one click and is confirmed per firewall.
- **Expiry on the firewall.** Expiry, and restoring blocks after a reboot, run on the firewall itself (an entry list,
  a detached timer and a boot hook), so they work while OPNManager is unreachable.
- **No configuration change per block.** Enforcement uses an `OPNMGR_EMERGENCY` table (an OPNsense external alias) and
  its block rules, deployed once by the new *Emergency blocking ready* protection (on and mandatory in Standard,
  Enhanced and Strict).
- **Shipped profile drafts.** Unpublished shipped profiles pick up the new protection; drafts someone has edited are
  never overwritten.
- **Entry points:** the dashboard, Security overview, firewall and customer pages, IP lookup results and incidents.
- **New pieces:**
  - permissions `security.emergency_block` (administrators and technicians) and `security.emergency_permanent`
    (administrators);
  - platform capability `firewall.emergency_block` (OPNsense; untested, so lab firewalls only);
  - cron job `emergency_reconcile` (every minute, in `deploy/opnmanager.cron`);
  - migration `0047_emergency_blocking`.
- **Tests:** `tests/emergency_block_test.php`, 54 checks. The device scripts are executed in a sandbox: add, persist,
  undo with shared entries, timed expiry, and restore after a reboot.
- **Fixed: `.gitignore`.** The rule `emergency_*` (meant for one-off rescue scripts) ignored files with that prefix
  in every directory, which would have kept the new cron job and test suite out of the repository. It is anchored now,
  and `tests/code_assurance_test.php` fails when a file run by CI or cited by the roadmap is ignored.
- **Cleanup:** `scripts/manage_ssh_access.php`'s private `queue_firewall_command` copy is renamed
  `ssh_access_queue_rule_command` (behaviour unchanged). The name clash is gone and the PHPStan baseline drops from
  176 to 153 findings.

---

## Version 3.97.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Security Center: **security profiles**. See [docs/SECURITY_CENTER.md](docs/SECURITY_CENTER.md#security-profiles-3970).

- **Profiles:** Monitor only, Standard, Enhanced (recommended for typical business customers) and Strict are shipped
  as drafts, and custom profiles can be created, cloned, exported and imported. A comparison table shows what each
  profile enables.
- **Protections,** each with its explanation, impact, dependencies and compatibility:
  - IP reputation blocking (inbound or both directions);
  - management restricted from the internet (the plan refuses to lock the manager out);
  - no RDP, SMB, RPC or Telnet from the internet;
  - no SMB to the internet;
  - outbound mail only to authorized servers;
  - DNS only through the firewall.

  Protections can be mandatory, in which case only administrators can override them.
- **Through the policy pipeline.** Publishing compiles a profile into its own template revision. Assignment works by
  customer or firewall, with one profile per firewall. Customer and firewall values cover management sources,
  authorized mail servers and interfaces. Per-firewall overrides carry a reason, owner and expiry. Compliance is
  tracked. Plans, approval, backup, rollback and history come from the policy pipeline, and live apply remains
  limited to lab firewalls.
- **Deployment wizard:** choose a profile, then a customer or firewalls, then check and plan, then approve and apply.
- **Policy resolution:** a template excepted as a whole on a firewall no longer counts as owning objects there, so two
  profiles never cancel each other out.
- **Permissions:** `security.profiles` (administrators and technicians) and `security.profile_override`
  (administrators).
- **Database:** migration `0046_security_profiles`.
- **Tests:** `tests/security_profiles_test.php`, 60 checks.

---

## Version 3.96.1
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

- **Fixed:** route-safety checks did not consider routes of WireGuard peers already on the firewall. A site-to-site
  link, or a remote-access pool, overlapping networks that an existing peer routes is now blocked, naming that peer.
  Two tunnels cannot carry the same network.

  Found right after deploying 3.96.0, while checking the suggested link between the maintainer's two firewalls: they
  already have a hand-made WireGuard tunnel carrying exactly those LANs. Nothing had been planned or applied.
- **Tests:** a site-to-site check for the conflict (the sanitized fixtures carry the same hand-made tunnel), a
  remote-access check for an overlapping pool, and a happy path on networks no peer routes.

---

## Version 3.96.0
**Released**: December 13, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

VPN Manager, second increment: **connect two locations** with WireGuard. See [docs/VPN_MANAGER.md](docs/VPN_MANAGER.md).

- **Site-to-site links.** From either firewall's VPN tab, choose another verified OPNsense firewall in your scope.
  Settings are suggested from both backups:
  - a free /30 transfer network;
  - a port neither firewall uses;
  - both WAN addresses;
  - each site's LAN networks.

  One template per link renders each firewall's side: its keys, mirrored transfer addresses, the routes to the other
  site, the other site's endpoint, two aliases and two rules.
- **All or nothing.** New policy-pipeline coordination for multi-firewall changes:
  - both firewalls apply together, with a longer recovery window;
  - each is verified by read-back;
  - both are confirmed only once **each agent reports a handshake with the other side**;
  - if either fails, or the tunnel does not come up before the deadline, both are rolled back.

  The deployment page explains it, and targets show *awaiting peers* while they wait.
- **Route safety.** Links are refused when:
  - the sites' networks overlap;
  - a network is a default route;
  - routing a network into the tunnel would capture a firewall's own interface network, its WAN address, the
    manager, or the other site's endpoint.
- **Database:** migration `0045_vpn_site_to_site` adds `vpn_wg_links`, `policy_deployments.coordination` and
  `link_check`, and the `awaiting_peers` target status.
- **Tests:** `tests/vpn_site_to_site_test.php`, 52 checks:
  - mirror-image plans on both fixtures;
  - route-safety blockers;
  - a coordinated apply confirmed only after handshakes on both sides;
  - one side failing, so the other is rolled back;
  - no handshake before the deadline, so both are rolled back;
  - removal;
  - permissions and scope across both firewalls.

---

## Version 3.95.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

VPN Manager, first increment: WireGuard remote access, from each firewall's VPN tab.
See [docs/VPN_MANAGER.md](docs/VPN_MANAGER.md).

- **Set up remote access.** A form prefilled from the firewall's newest backup:
  - a free UDP port;
  - a client address pool that overlaps nothing;
  - the WAN address;
  - split tunnel to the LAN networks, or a full tunnel;
  - DNS for clients.
- **Clients.** Each client gets its own keys, a preshared key and the next free address. Its configuration file and a
  QR code are shown once; the client's private key is never stored. You can also rotate keys, revoke, and remove
  remote access.
- **Through the policy pipeline.** Each change is a revision of the firewall's own template (read-only in the template
  editor). It is planned into `OPNsense/wireguard`, plus an alias and two rules, then approved and applied with a
  backup, automatic rollback and read-back verification. Existing WireGuard instances are never touched; port,
  network and name clashes block the plan.
- **Permissions:** new capability `vpn.configure` (administrators and technicians) to plan changes; applying still
  needs `template.approve` and `template.apply`.
- **Safeguards.** OPNsense only, and preview-only outside lab firewalls until live apply is validated on a real
  device.
- **Database:** migration `0044_vpn_remote_access` adds `vpn_wg_servers`, `vpn_wg_peers` and
  `policy_templates.managed_by`.
- **Tests:** `tests/vpn_remote_access_test.php`, 64 checks:
  - RFC 7748 key vectors;
  - plans on the OPNsense fixtures;
  - revoke, rotate and remove;
  - clashes, permissions and scope;
  - no client private key stored anywhere;
  - a lab apply that converges.
- **Installation:** telemetry pruning (`cron/prune_telemetry.php`) is now scheduled on the maintainer's installation.

---

## Version 3.94.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Code quality, CI reliability, dependency and security assurance, and efficiency. Details, baselines and remaining
exceptions: [docs/CODE_ASSURANCE.md](docs/CODE_ASSURANCE.md).

### Security
- **Map scope.** The dashboard map endpoint (`api/get_map_locations.php`) returned every firewall's hostname and WAN
  address to any signed-in user. It now applies customer scope.
- **Database password in `ps`.** The backup taken before an in-app update passed the database password to `mysqldump`
  on the command line. It now uses a private option file, and the dump is written owner-only.
- **CI credentials.** The CI database password is random per run, sent through stdin, kept in a 0600 option file and
  removed at the end. It was a fixed value on `mysql -p` command lines.

### Efficiency
- **Firewall list:** tags and agent check-in times are loaded once per page, not twice per row (65 to 17 statements).
- **Dashboard:**
  - it sends 28 statements at any fleet size;
  - its firewall table stops at the 50 firewalls most in need of attention, with a link to the full list (886 KB to
    126 KB of HTML at 500 firewalls).
- **Map geolocation:**
  - the server location is cached for 24 hours, and IP lookups are cached, including failures;
  - at most 3 remote lookups per request, with a 3-second timeout;
  - documentation and reserved addresses are never looked up.

  It used to make two remote calls on every view, plus one 5-second lookup per unlocated firewall.
- **Background tabs:** auto-refresh and polling (dashboard, firewall list, logs, admin queue, health monitor, tunnel
  modal) pause while the tab is hidden.
- **Deployment:** `deploy.sh` no longer ships `node_modules/` (development tools only).

### Code assurance (CI)
- **New *Code assurance* job:**
  - PHPStan level 1, with 176 existing findings baselined;
  - ESLint, clean and blocking;
  - actionlint;
  - a redacted Gitleaks scan of the tree and of pull-request commits;
  - a CycloneDX SBOM artifact.
- **ShellCheck is blocking.** It ended in `|| true`, forced `sh` onto bash scripts, and a malformed directive had
  stopped it analysing most of `agent.sh`. The 172 agent findings are baselined.
- **PHP compatibility:** linted on 8.1, 8.2, 8.4 and 8.5 as well as 8.3. `composer.json` now declares PHP 8.1, the
  real minimum; the README said 8.0.
- **Lockfiles:** `composer validate --strict`, and `npm ci` proves `package-lock.json`.
- **Dependabot** for Composer, npm and GitHub Actions.
- **Test reports:** per-suite results in the job summary, plus JUnit artifacts.
- **New suites:** `tests/code_assurance_test.php` and `tests/performance_test.php`.
- `actions/setup-node` v7.1.0 replaces v4, which ran on deprecated Node 20.

### Secret scanning review
The 17 Gitleaks findings were reviewed:
- 10 are SHA-256 hashes;
- 7 are synthetic test fixtures;
- none is a secret.

They are allowlisted by exact line shape or fingerprint, never by file, and a canary is still caught in every file.
History holds an obsolete 2.x agent key that no current code accepts.

### Fixed
- **A test assertion that could never fail.** It passed `scope_id` twice and ended in `|| true`; it is now a real
  check that site reports respect customer scope.
- `session_regenerate_id()` warning when sessions are revoked outside a web request.
- `agent_auth_fail()` declared `never`.
- `$DB` replaced by `db()` in three legacy files.

### Dependencies
- npm is now development-only: Puppeteer 25.19.0, ESLint 10.16.0, exact versions.
- A duplicate untracked `scripts/package.json` was removed.
- Composer packages unchanged: no advisories. `bacon/bacon-qr-code` 2.0.8 is the latest 2.x; 3.x changes the QR API.

### Not changed
- Firewall policy rendering, command approval, configuration safeguards, the agent and the database schema.

---

## Version 3.93.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

- **New: Fleet > Sites.** Every site of every customer you can see, filterable by customer, with add, edit
  (address, code, timezone, maintenance window and days, active) and delete. A site with firewalls assigned cannot be
  deleted until they are moved. Each customer has a *Manage sites* link. Customer scope applies to every read and write.
- **New: VPN tab on each firewall's page.** The firewall's WireGuard, IPsec and OpenVPN tunnels from its configuration
  backup and agent telemetry, with the computed state and its reason, peer, networks, last handshake and traffic, and
  links to diagnostics for that firewall and the topology. `firewall_details.php#vpn` opens it directly. Read-only:
  the remote-access and site-to-site wizards (VPN Manager) are not built yet and will start from this tab.

---

## Version 3.92.1
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

- **Fixed:** *Connected Applications* listed every application in the MSPZero catalog (Rem0te, Office Unbound,
  M0nitor, Depl0y, St0r), which read as if they were connected or connectable. It now lists only applications that
  share an integration profile with OPNManager, which today is Clientst0r. Nothing was connected: the page showed
  catalog entries.

---

## Version 3.92.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Second increment of the MSPZero UI modernisation. No database change.

- **Dashboard rebuilt.**
  - **Needs attention** comes first: open incidents by severity, offline firewalls, gateways and VPNs down, failed
    backups, unacknowledged drift and expiring certificates, each linking to where it is resolved.
  - Then KPI tiles, the firewall table, a Security panel and a status chart with a text alternative.
  - Then the map and recent activity.
  - Scan grades, IP reputation protection and threat-feed health appear on the dashboard. Blocked connections are
    shown as not measured, never as zero.
  - Charts and map markers use the design tokens and follow theme changes.
- **Security: dashboard scoping.** Users limited to some customers saw every firewall, and every incident count,
  on the dashboard; they now see only their customers. The incidents counter in the top bar (new in 3.91.0) was
  also unscoped; it now uses the scope-aware count.
- **Confirmation dialog.** One accessible dialog (`assets/js/confirm.js`) replaces all 75 browser `confirm()`
  calls.
  - 30 are declarative (`data-confirm` on forms, links and buttons) and 45 are in page scripts
    (`await opnmgrConfirm(…)`). Functions that read the click event capture it before the dialog.
  - Escape, Cancel and clicking outside answer no; focus returns to the element that asked. Destructive questions
    get a danger button and start on Cancel.
- **Colour sweep.**
  - `scripts/ui_sweep_colours.py` mapped literal colours in 27 shell pages and the scan widget to tokens. Hex
    colours in PHP fell from 679 to 162 and sub-12px font sizes from 38 to 2.
  - Firewall-details charts no longer draw black panels in the light theme, and their axes, legends and grids
    follow the theme.
  - The firewall edit page no longer forces white text.
  - Bootstrap's utility colours (`.bg-primary`, `.text-success` …) use the design-system values, and coloured
    card headers are neutral.
- **Small fixes.** Unnamed controls on the update and nginx-log pages; map popups escape firewall names.
- **Tests.** `tests/design_system_test.php` now has 130 checks, including the dialog, the dashboard scoping and
  ceilings of zero for `confirm()`. `scripts/ui_check.js` covers 53 pages and exercises the dialog.
  `dashboard_scan_grade_test` and `agent_auto_update_test` are rewritten for the new markup with the same intent.

---

## Version 3.91.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

OPNManager joins the **MSPZero design system** shared with ClientSt0r and Rem0te. This release is the foundation:
tokens, shell, themes, components and checks. Every page adopts the shared palette through the token mapping, and
per-page sweeps follow. No database change.

- **Design tokens.** `docs/ux/design-tokens.json` (the shared specification, v1.0.0) is generated into
  `assets/css/tokens.css` (413 `--cs-*` variables) by `scripts/build_design_tokens.php`. CI fails if the file is
  stale or if any of the specification's 250 contrast pairs falls under its minimum. The legacy `app.css` variables
  and Bootstrap's variables now read the tokens, so every page follows the new palette in both themes.
- **Shell.**
  - 48px top bar: brand, global search (`/`), open-incidents indicator, theme menu, account menu (profile,
    two-factor, density, about with version, sign out).
  - 232px navy sidebar in six groups: Overview, Fleet, Operations, Network, Security Center, Administration.
  - Collapses to a 60px rail whose group buttons open flyouts; 768–1279px uses the rail by default; below 768px
    the sidebar is a modal drawer with managed focus.
  - One navigation definition (`inc/navigation_model.php`) keeps every earlier destination with its permission
    check (pinned by a test). Nothing needs hover.
- **Themes.** Light, Dark and System (the default; follows the operating system and its changes), applied before
  the page draws, so there is no flash. Earlier stored choices keep working. Compact (default) and comfortable
  density.
- **Components.** Buttons (primary, secondary, ghost, danger), cards, tables, forms, soft status badges and the new
  `.status-badge` and `.status-dot`, alerts with a status edge, menus, dialogs, tabs, tooltips, toasts, pagination,
  KPI tiles, and empty, error and loading states. All are drawn on the new *Administration › Design system*
  showcase from fixture text, with measured contrast.
- **Self-hosted assets.** Bootstrap 5.3.8, Font Awesome 6.7.2, Inter 4.1, Chart.js 4.5.1 and Leaflet 1.9.4 now ship
  in `assets/vendor/` with their licences. The Content Security Policy no longer allows jsDelivr, cdnjs, Google
  Fonts or picsum; only this installation, plus OpenStreetMap tiles for the map.
- **Accessibility.** Skip link, a named navigation landmark, `aria-current`, buttons with `aria-expanded`, visible
  focus rings and reduced motion. Accessible names added to controls on nine pages, and About no longer uses `h1`
  for numbers.
- **Phones.** Six pages scrolled sideways. Tables now scroll inside their own frame as a named, keyboard-reachable
  region, and long strings and button rows wrap.
- **Sign in and two-factor** use the shared tokens (no gradients) and the Light / Dark / System menu.
- **Checks.**
  - `tests/design_system_test.php` (CI): tokens, contrast, a stylesheet hygiene check, no CDN, strict CSP, the
    navigation and the shell markup.
  - `scripts/design-drift.json` sets ceilings that may only go down, for inline styles, hex colours, `<style>`
    blocks, `confirm()` and small fonts.
  - `scripts/ui_check.js` checks every page at seven widths in both themes against the demo environment, with
    screenshots in `docs/ux/screenshots/`.
- **Docs.** `docs/ux/DESIGN_SYSTEM.md`, `docs/ux/UI_AUDIT.md`, `docs/ux/VISUAL_REGRESSION_CHECKLIST.md`.

---

## Version 3.90.2
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

- **Fixed:** an address with a suite, unit, floor, room or "#" number ("4905 Belfort Road, Suite 145, ...") was not
  found by the geocoder, so the firewall stayed at its WAN-IP location. The lookup now retries without the unit
  part. "FL" is not mistaken for a floor, because it is also the Florida state code. Found right after deploying
  3.90.1 on production.

---

## Version 3.90.1
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Fixes for sites and firewall map locations, reported by the owner. Migration 0043.

- **Fixed: a customer's address did not move its firewalls on the map.** Nothing read customer or site addresses.
  The map used the WAN IP's geolocation only, stored it once, and never revisited it.
  - The location now follows, in order: a manual location, the site's address, the customer's address, then the WAN
    IP's geolocation. The source is recorded per firewall.
  - Saving a customer or site address, or assigning a firewall, relocates the affected firewalls.
  - Addresses are located with OpenStreetMap Nominatim: only the address text is sent, at most one request a
    second, with results cached. Setting `address_geocoding_enabled = 0` stops lookups.
  - The Customers page says when an address could not be found.
- **Fixed: sites could not be edited.** The page could only add a site by name and delete it. Sites now have an
  edit dialog: name, address, code, timezone, maintenance window, notes, active. Each site's address is shown under
  its name.
- **Fixed: the firewall details form bypassed the real assignment.** It wrote free-text `customer_name` /
  `customer_group`, leaving `customer_id` / `site_id` (used by scoping, policies, reports and the map) unchanged.
  It now has customer and site selectors that go through the assignment service. A site of another customer, or
  a customer outside the user's scope, is refused with the reason.
- **Fixed: the site was shown nowhere.** The firewall list and details page now show "customer / site".
- **New:** the firewall edit page shows the map location and its source, with Automatic or Manual (latitude and
  longitude). `api/set_firewall_location.php` records manual locations, accepts `automatic=1`, and checks the
  firewall's customer scope.
- Tests: `tests/firewall_location_test.php` (32 checks, simulated geocoder).

---

## Version 3.90.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Security Center, third increment: geographic restrictions. Migration 0042. Writing to firewalls stays lab-gated.

- **Country data**: DB-IP IP to Country Lite (CC BY 4.0; attribution "IP Geolocation by DB-IP" shown wherever it is
  used).
  - Enabled by an administrator.
  - Downloaded only by the scheduled job, about 30 MB monthly; *Download now* queues it.
  - Stream-parsed and validated: a file with more than 1% malformed lines or too few ranges is rejected. A large
    change, or a country with many ranges vanishing, is held for approval. The last-known-good dataset stays active
    and earlier versions can be re-activated.
  - MaxMind GeoLite2 is not used, because its EULA restricts disclosure to third parties.
- **Geographic Restrictions page**:
  - Presets: United States only, United States and Canada, selected countries, or Custom (block selected
    countries).
  - Optional ports per service, interfaces, monitor only.
  - A required business purpose, plus an owner and review date, and a required confirmation that the countries
    match the customer's real access needs.
  - Saves a template draft; it is never assigned automatically.
- **`geo_restriction` component**: a URL-table alias, a port alias for several services, and one block rule at the
  top of the rule set.
  - The rule is never negated. In allow mode the firewall is served the complement: every address outside the
    allowed countries, except special-use ranges, the manager's and firewall's addresses and manual allow entries.
    So an empty or not-yet-downloaded table blocks nothing instead of everything, and an upstream private network
    or WAN DHCP is never blocked. Public addresses with no country are blocked in allow mode, and allowed in block
    mode.
  - An outbound allow list is refused.
  - Rendered for OPNsense and pfSense, and tested on all four fixtures.
- **IP lookup** shows the country (with attribution) and, per firewall, whether a restriction blocks the address.
- Range-to-CIDR and complement arithmetic on binary strings (IPv4 and IPv6), with per-selection caching.
- Tests: `tests/security_geo_test.php` (95 checks). Not applied to a real firewall yet.

---

## Version 3.89.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Security Center, second increment: IP reputation blocking. Migration 0041. Writing to firewalls stays lab-gated.

- **IP Reputation page** (*Security Center › IP Reputation*): block known malicious sources (inbound), destinations
  (outbound) or both, or monitor only. Recommended feeds are pre-selected; the advanced options cover interfaces,
  refresh interval, logging and manual entries. The page saves a policy-template draft, which is then published,
  assigned and deployed on the normal policy pages.
- **`ip_reputation` policy component**: one URL-table alias plus block rules at the top of the rule set.
  - The firewall refreshes the alias itself from OPNManager, every 1, 6 or 24 hours on OPNsense and daily on pfSense.
  - Rendered for OPNsense (MVC) and pfSense (legacy), and tested on all four configuration fixtures, where
    re-planning converges.
  - Unknown or undeliverable feeds, missing interfaces and outbound without internal interfaces block the plan.
- **List endpoint** `api/security_rep_list.php`:
  - Authenticated by an HMAC token per firewall, template and component. Anything unknown gets a 404. The token is
    redacted from stored plans.
  - The list is composed at fetch time: active feed datasets plus manual block entries, minus allow entries
    (overlapping networks are split), minus anything covering the manager's or the firewall's own addresses.
  - Every fetch is recorded as evidence that the data reached the firewall.
- **Redistribution gate**: a built-in feed whose terms do not clearly allow re-serving it to firewalls is delivered
  only after an administrator confirms permission (recorded and audited). Custom and customer-specific feeds are
  allowed.
- **IP lookup** now says, per firewall, whether an address is blocked there and why: matching entry, allow entry,
  protected address, or feed not selected. The **Overview** shows protection status: protected, monitor only, and
  deployed but not fetching.
- **Fixed:** the policy management-path guard treated a URL-table alias as containing no addresses, because its
  content is a URL. It now treats any URL table as possibly containing the manager, except OPNManager's own
  reputation list, which provably excludes manager and firewall addresses.
- Tests: `tests/security_reputation_test.php` (84 checks). Not applied to a real firewall yet.

---

## Version 3.88.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Security Center, first increment: threat intelligence. Migration 0040. **Nothing in this release changes a firewall.**

- **Security Center** navigation section: Security Overview, Threat Intelligence, IP Lookup. The overview shows only
  measured data and labels the rest "not measured" instead of showing zero. That covers blocked-connection
  statistics, risk score and protection status, which need features not built yet.
- **Feed engine** (`inc/security/feeds.php`, `inc/security/net.php`):
  - Downloads are HTTPS-only with certificate validation, SSRF protection (resolve once, check, pin), re-validated
    redirects, size and time limits (an oversized response is an error, never truncated) and conditional GET.
  - Seven formats; only a feed's declared data types are accepted, and domain and URL feeds are never turned into
    address lists.
  - Screening refuses default routes, private, loopback, link-local, multicast, CGNAT, documentation and other
    special-use ranges, plus over-broad prefixes.
  - Empty, malformed and over-limit refreshes are rejected, and unexpectedly large changes are held for review.
    Either way the last-known-good dataset stays in use. Approve, reject and roll back are audited.
  - Stale handling (keep or suspend), failure back-off, quota tracking, and a version history per feed.
  - API keys are encrypted and redacted from every error, history entry and audit record.
- **Built-in feeds**, all disabled: Spamhaus DROP (IPv4, IPv6), abuse.ch Feodo Tracker, Tor exit nodes, DShield,
  Proofpoint ET Open compromised hosts, FireHOL level 1, AbuseIPDB.
  - Each records its licence, whether commercial use and central redistribution are allowed (checked against the
    providers' pages on 2026-12-12; not legal advice), and attribution conditions.
  - Enabling a feed requires an administrator to confirm the terms permit their use.
  - URLhaus (Auth-Key required since October 2026) and MaxMind GeoLite2 are not built in.
- **Custom and customer-specific feeds**, and **manual block and allow entries** with a mandatory reason, optional
  ticket and expiry, global or per customer.
- **IP lookup**: which feeds list an address (with confidence and first/last seen across kept versions), whether the
  listing is in use and why not, manual entries and special-use ranges.
- New capabilities: `security.view` (all roles), `security.lists` (operators), `security.feeds` and
  `security.feed_credentials` (admins).
- New job `cron/security_feed_refresh.php` every 15 minutes. It does nothing until a feed is enabled.
- Roadmap: a new Security Center category, with the requested Security Center and VPN Manager work added as current
  items (most not started). `vpn.manage` moves from future to current. The development figure drops from 95% to 83%
  because this work now counts in the denominator.
- Docs: `docs/SECURITY_CENTER.md`. Tests: `tests/security_feeds_test.php` (129 checks, simulated feed server).

---

## Version 3.87.2
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

- **Changed:** the vendored Agit8or Connect application catalog is now 0.2.0 (agit8or-connect 88c874e), which lists
  OPNManager's Connect support as a preview. The PHP SDK files are unchanged; the pinned manifest digest is updated.

---

## Version 3.87.1
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

- **Fixed:** `deploy/nginx-agit8or-connect.conf` included `snippets/fastcgi-php.conf`, whose
  `try_files $fastcgi_script_name =404` answered 404 for every Connect route (`/connect/v1/token` is not a file). The
  snippet now passes every Connect route straight to `connect/index.php`. Found while installing it; it had not been
  used anywhere before.

---

## Version 3.87.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Clientst0r integration, continued. Migration 0039. Still a preview and still off by default.

- **Synchronisation** (`opnmgr.firewall.inventory`, `.health`, `opnmgr.vpn.status`, `opnmgr.security.posture`,
  `opnmgr.config.drift`). Each kind is off by default per connection and is sent only if the peer accepts it and only
  for customers the peer granted. Changes are sent as they happen, plus a daily reconciliation snapshot. Health is
  sent at most every 5 minutes unless connectivity changes. A firewall that leaves a customer gets one `removed`
  event. Revisions are monotonic per firewall. Unknown values are `null`: no risk score, CPU figure or unmeasured
  control is invented. Model and serial are sent only with an opt-in, and as unknown, because OPNManager does not
  collect them. New job `cron/connect_sync.php`.
- **Quick Connect as initiator:** OPNManager signs an invitation declaring its egress address. The administrator
  approves in Clientst0r's own UI and returns to `connect_qc_callback.php`, which is bound to the session that started
  the attempt. OPNManager verifies the accept, re-reads Clientst0r's discovery (identity and downgrade checks) and
  sends the exchange with PKCE and DPoP, and both sides compare the SAS. OPNManager does not act as a Quick Connect
  responder.
- **Starter routing templates:** Critical only, Standard MSP, Security events, VPN monitoring and Full monitoring,
  optionally limited to one customer. They create ordinary routing rules, and applying one twice does nothing.
- **Mapping suggestions** from the peer's own grants, earlier mappings, exact or normalised names and customer codes,
  shown with confidence and reason. Ambiguous matches are never suggested, and every mapping is confirmed by an
  administrator.
- **Fixed:** a connection the peer initiated did not fetch the peer's discovery, so it had no events endpoint and
  alerts to it would have failed. It is now fetched, and the identity checked, when the administrator approves.
- **Fixed:** the discovery document advertised `qc-bootstrap/1` and Quick Connect responder endpoints that OPNManager
  does not serve.
- Tests: `tests/agit8or_connect_test.php` now has 121 checks (simulated Clientst0r). No live Clientst0r run yet.

---

## Version 3.86.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Agit8or Connect, first peer Clientst0r. **Preview, off by default.** Migration 0038. See
[docs/AGIT8OR_CONNECT.md](docs/AGIT8OR_CONNECT.md).

- **Connected Applications** (sidebar, `connect.view`): the bundled application catalog (hash-verified), connections
  with status, last success, pending and failed deliveries, inbound processing and key age.
- **Pairing**, code flow, either direction, with the short authentication string both administrators compare;
  administrator approval of scopes (no `high_risk`/`admin` scopes are offered) and of customer mappings (tenant
  grants, with exact-name suggestions to confirm, history and removal).
- **Endpoints** `/.well-known/agit8or-connect` and `/connect/v1/...` (discovery, health, pairing, token with
  `private_key_jwt` + DPoP, endorsed JWKS, test, capabilities, signed events), served by `connect/index.php` once
  `deploy/nginx-agit8or-connect.conf` is included. They answer 404 while Connect is off.
- **Native connector** `agit8or_connect`: incident opened, updated, acknowledged, escalated, reopened and resolved
  become signed `alert.*` events with `opnmgr.alert/1` data. They go through the existing routing, outbox, retries,
  dead letters and maintenance suppression. The tenant is OPNManager's own id for the customer, and events are sent
  only for customers Clientst0r granted.
- **Inbound ticket events** from Clientst0r (created, acknowledged, assigned, status, resolved, reopened) are recorded
  durably, processed in revision order and shown on the incident's ticket link. A resolved ticket never resolves the
  incident. Acknowledgement and assignment apply only where enabled on the destination.
- **Lifecycle:** Test connection (discovery, token, permissions, customers, signed event), test alert, suspend /
  resume, key rotation with a 24 h overlap, revoke (signed notice, keys wiped, grants inactive, queued deliveries
  cancelled, records kept) and a kill switch. New job `cron/connect_process_inbound.php` retries inbound events,
  retires rotated keys and prunes single-use records.
- **Security:** outbound requests are HTTPS-only, with no redirects or proxies and the address classified after DNS
  resolution and then pinned. Private keys are stored only as `a8ck1` envelopes under a key derived from
  `OPNMGR_MASTER_KEY`, and pairing codes only as an HMAC. No tokens or signatures are logged. Permissions:
  `connect.view`, `connect.manage`, `connect.approve`, `connect.map`, `connect.revoke`.
- Vendored Agit8or Connect PHP SDK and catalog in `lib/agit8or-connect/` (pinned by hash).
- **Not yet:** Quick Connect, inventory, health, VPN, posture and drift synchronisation, routing templates.
- Tests: `tests/agit8or_connect_test.php` (81 checks against a simulated Clientst0r). No live Clientst0r interoperability
  run yet.

---

## Version 3.85.1
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

One-click remediation for the agent authentication warning. No migrations.

- The red **Security warning** banner (legacy mode in force), and the amber banner for a missing or invalid
  setting, now carry a **Switch to require_signed** button for users with `security.manage`. It posts with a
  CSRF token to the Agent authentication page, which re-checks on the server that no enrolled firewall would be
  refused (never signed and not exempt) before storing `require_signed` and clearing the acknowledgement. The
  change is audited.
- When firewalls would be refused, the button is not offered; the banner names how many and links to the
  inventory, where they can be upgraded or given a time-limited exemption.
- CLI mode changes no longer record the actor as "(cli) (cli)".
- The maintainer's installation was switched to `require_signed` on 2026-12-12; both managed firewalls kept
  checking in, signed, with no authentication failures.

---

## Version 3.85.0
**Released**: December 12, 2026 | **Agent**: v1.8.2 (unchanged) | **pfSense agent**: v1.0.0 (unchanged)

Agent authentication is secure by default. Migration 0037. No agent upgrade needed.
See [docs/AGENT_AUTH_MIGRATION.md](docs/AGENT_AUTH_MIGRATION.md).

- **`require_signed` is the default.** New installations store it. A missing, empty, unknown or misspelt
  `agent_auth_mode`, or a settings read that fails, now enforces `require_signed`. Each of these used to
  fall back to `compatibility` without any notice.
- **Weaker modes need an acknowledgement.** `compatibility` and `prefer_signed` take effect only with an
  `agent_auth_mode_ack` row for that mode, written by an administrator on the new page or the CLI, with a
  reason. A hand edit, partial import or typo is ignored and reported. The generic `save_setting()` refuses
  both rows.
- **Upgrades keep connectivity.** An installation that stored `compatibility` or `prefer_signed` keeps it,
  acknowledged with `source: upgrade`, and every page shows a red warning until an administrator switches.
- **Settings → Agent authentication** (`security.manage`) shows the mode in force, validation errors and
  warnings, and an inventory of firewalls by authentication method (signed, API key only, hardware ID only,
  not enrolled). It also offers per-firewall legacy exemptions (1–30 days, reason required) and credential
  rotation. `scripts/agent_auth_status.php` provides the same from the shell (`--check`, `--json`,
  `--set-mode`).
- **Enrolment under `require_signed`.** A new agent's unsigned first check-in, inside its enrolment window,
  receives only its credentials: no check-in is recorded and no commands are delivered.
- **Key rotation.** A new pair is delivered over an authenticated check-in, both pairs work until the agent
  uses the new one, and then the old pair is refused.
- **Signed helper fetches.** The queued agent reinstall/uninstall, configuration backup upload (which signs
  sha256 of the uploaded file), configuration restore and policy artifact commands now sign their requests
  and send the API key in a header instead of argv. These unsigned fetches were what kept installations on
  `compatibility`.
- **Restore guard.** A database restore that would lower the mode, including a pre-3.85.0 backup holding
  unacknowledged `compatibility`, keeps the pre-restore mode and drops exemptions that were not active
  before. Both are audited.
- **Logging.** Authentication failures log the URL path rather than the full request URI (old reinstall
  commands carried the key in the query string), and never a key, secret or signature.
- Tests: new `tests/agent_auth_policy_test.php` (in CI); existing suites now enable legacy modes explicitly.

---

## Version 3.84.0
**Released**: November 30, 2026 | **Agent**: v1.8.2 (unchanged)

The Branding page's logo upload works, and keeps working after a deploy. No migrations.

- **Where the logo lives.** The upload used to be moved over `assets/img/logo.png` inside the web root.
  Where the web server cannot write the application directory (the safe ownership), that failed silently;
  where it could, the next deploy put the shipped file back. The logo is now stored in the database, so it
  survives deploys and is included in OPNManager's own backups. `branding_logo.php` serves it.
- **What is accepted.** The file is decoded with GD rather than trusting the type the browser claims.
  PNG, JPEG, GIF and WebP are accepted, up to 2 MB and 25 megapixels. SVG is refused, because it can
  contain script. The image is scaled to fit 400 × 112 pixels and re-encoded as PNG, which drops metadata
  and anything appended to the image.
- **Honest feedback.** A rejected file is reported and leaves every setting as it was; the page used to say
  "saved successfully" regardless. Brand name (1-64 characters) and theme are validated.
- **Remove logo** option; branding changes are audited.
- **Removed** fields that were never saved (login background, favicon, custom CSS), a duplicate footer, and
  an unused branding handler in `settings.php`.
- Installs whose `logo` setting points at the shipped `assets/img/logo.png` keep showing it.

---

## Version 3.83.0
**Released**: November 30, 2026 | **Agent**: v1.8.2 (unchanged)

The approved command catalogue now does what its page implied: it can gate the raw shell. No migrations.

- **Three raw shell modes** under Settings > Security policy: *Off* (the default), *Approved commands only*
  and *Any command*. Existing installs keep their behaviour: the raw shell switch that was on becomes
  *Any command*, and the one that was off stays *Off*.
- **Approved commands only** queues a raw command only when it matches an entry in the catalogue. The
  matched entry decides the risk recorded on the command, whether `confirm_raw` is needed, and the
  timeout, which is enforced on the firewall with `timeout(1)` when it is under the agent's 300 seconds.
  When several entries match, the strictest terms apply. Refusals are audited.
- **Matching cannot be escaped.** A `%` stands for exactly one plain argument (letters, digits and
  `. _ : / @ = + , -`). It cannot hold spaces, quotes, shell characters or `..`, and cannot start with
  `-`. Before this release the unused validator matched with SQL `LIKE`, under which `ping -c 4 %` also
  approved `ping -c 4 x; rm -rf /`.
- **Catalogue page.** Entries are validated (no leading wildcard, known category and risk, timeout 1-300
  seconds), additions and removals are audited, the page shows the current mode, and a command can be
  tested against the catalogue. Settings links to it.
- `api/validate_command.php` previews what the queue would do, using the same matcher.

---

## Version 3.82.1
**Released**: November 30, 2026 | **Agent**: v1.8.2 (unchanged)

Changes how progress is measured. No application code changed, there are no migrations, and there is nothing to do on upgrade.

- **Three indicators instead of one.** The README, ROADMAP.md, badges and `docs/dev-status.json` now report
  development, testing & validation and production readiness separately
  ([docs/DEVELOPMENT_STATUS.md](docs/DEVELOPMENT_STATUS.md)). Until now one percentage counted a feature only
  once it had been proven on a real firewall *and* covered by CI, so 44 built and tested features were
  counted as incomplete.
- **Schema 2 of `docs/roadmap.json`.** Each item has its own `scope`, `development`
  (complete/substantial/partial/early/none), `testLevel`, `validation` and `readiness`. The generator
  refuses readiness without a CI test and real validation, and tests that CI does not run.
- **Scope.** 16 future items (SSO, public API, rule editor, connectors and so on) and 3 validation
  prerequisites (CARP pair, pfSense device, recorded test plan) are listed but not counted. Moving a
  current item out of scope needs a `Roadmap-rescope:` trailer.
- **Reassessment.** GeoIP blocking stores rules but enforces none, so it is graded early (25%). The
  approved-command catalogue is graded partial (50%): nothing consults it, because
  `api/validate_command.php` has no caller. Seven items that work but lacked tests or validation are now
  graded as built.

---

## Version 3.82.0
**Released**: November 30, 2026 | **Agent**: v1.8.2 (unchanged)

Fixes the deficiencies the 3.81.4 roadmap audit recorded. Host steps are in
[docs/UPGRADING.md](docs/UPGRADING.md#upgrading-to-3820). Nothing here has been
exercised on a real firewall yet; each item is graded *Awaiting verification* in
[ROADMAP.md](ROADMAP.md) until it has.

### Fixed

- **OPNManager self-backup and restore** (`system_backup.php`, new `inc/system_backup.php`). The restore branch could never run, and if it had, it would have copied any `configs/*` member of an uploaded archive into `inc/`. Backups now hold the database, `.env` and `keys/`, are written 0600 into a 0700 directory, and pass database credentials through a private option file instead of the command line. Restore accepts only archives this page created, replaces the database (definers stripped, so the application user can recreate views), and prints the manual steps for `.env` and keys
- **Drift is evaluated automatically.** Every stored backup re-evaluates drift, and the alert evaluator refreshes stale states before reading them
- **Incidents on deleted firewalls** are resolved through the normal path: timeline entry, audit entry and an `incident.resolved` integration event, so linked tickets close. Acknowledged ones are swept too, and their dedupe keys are released
- **Host wrappers.** `acme.php` and `fail2ban.php` call root wrappers that existed only as hand-installed copies, and 3.81.3's sudoers file left them out, so both pages failed silently. `deploy/` now ships validating versions (the old certbot wrapper accepted `..` as a domain and then removed `/etc/letsencrypt`; the old service wrapper let www-data stop sshd, MySQL or ufw) and the sudoers file allows them. `acme.php` gains a dry-run button
- **Fleet updates:** the *dispatch* action checked no role
- **Clean installs get the in-app User Guide**: the builder upserts and `create_admin.php` runs it

### Added

- **Unattended update campaigns.** `cron/fleet_update_dispatch.php` (migration 0036) retries held targets (offline, outside the maintenance window, HA partner still updating), advances a clean, soaked ring when *auto-progress* is on, never after a failure, and marks campaigns completed. Before this, auto-progress was stored and read by nothing
- **CARP split brain**: both members of a linked pair MASTER for the same VHID raises `carp.fault`, once per pair
- **Customer scopes** can be assigned on the user edit page (audited) and are enforced on incidents, fleet updates and campaigns, log analysis, AI reports, the customer list and customer and site dropdowns
- **Pushover delivery**: a recipient key on the Alerts page; incidents are pushed (critical at high priority) and recorded in the notification log beside email
- `deploy/opnmanager.cron`: every registered job, on its registered schedule (tested against the `scheduled_tasks` registry)

### Removed

- `manage_groups.php` (orphaned; adding a group deleted every firewall named `temp-*`), `updates.php` (a mock left from the removed licensing model), `view_doc.php` (served untracked notes), `cron/cleanup_ai_reports.php` (unscheduled duplicate of `cleanup_old_reports.php`), and ACME/fail2ban handlers in `settings.php` that no form posted to

### Changed

- GeoIP blocking states plainly that its rules are stored and not enforced; enforcement stays on the roadmap
- Nine new CI suites: `system_backup`, `drift_refresh`, `campaign_tick`, `carp_split_brain`, `scope_pages`, `pushover`, `host_wrappers`, `user_documentation`, `cron_schedule`

---

## Version 3.81.4
**Released**: November 30, 2026 | **Agent**: v1.8.2 (unchanged)

No change to the running application. This release adds an honest, machine-checked development status.

### Added

- `docs/roadmap.json`: the authoritative roadmap across twenty categories, with every feature, known deficiency and planned item. `scripts/dev_status.php` generates `ROADMAP.md`, `docs/dev-status.json`, light and dark SVG indicators, a badge and the README's Development status section from it
- Grading rules enforced by the generator: *Complete* needs a test CI runs **and** evidence from a real firewall or the real installation; work tested only against fixtures, stubs or a local manager is *Awaiting verification*; blocked and deferred items carry a reason; items are never removed
- CI checks on every push and pull request (in the required `PHP syntax` job and a new `Development status` workflow): generated files current, grading rules satisfied, no item removed, and no product code change without a roadmap change or a `Roadmap:` commit trailer
- `AGENTS.md` and `CLAUDE.md` with the permanent rule that every change reconciles the roadmap; `scripts/git-hooks/pre-push` runs the same checks locally

### Changed

- 34 test suites that existed but were run by no workflow now run in CI: agent rollout, auto-update, supervision and repair; tunnels and SSH host keys; policy templates; VPN topology, probes and idle detection; customer reports; integrations; AI scan findings, rule digest, model selection and log analysis; alert policies, certificate alerts and SMTP delivery; CSRF callers; WAN address; migration idempotence
- `downloads/plugins/uninstall_opnmanager_agent.sh` is tracked. It is authored source like the installer beside it, but was ignored with the release artifacts, so a clean install had no uninstaller and the supervision suite only passed where one had been copied by hand. That suite now builds the agent package from source when no released one is staged
- `tests/alert_policy_test.php` refuses any database not named `opnsense_fw_test*`, like the suites that load `tests/bootstrap.php`
- `FEATURES.md` rewritten as a current feature reference. It had last been updated at 3.8.6 and still listed a removed licensing system as in production and shipped features as planned
- Roadmap audit findings recorded as deficiencies rather than fixed in this release: firewall groups (`manage_groups.php`), self-backup restore (`system_backup.php`), automatic drift re-evaluation, ring auto-progression, GeoIP rules with no firewall-side consumer, customer scopes missing from several pages and with no assignment screen, and manager wrappers referenced by `acme.php` and `fail2ban.php` but not shipped. See `ROADMAP.md`

---

## Version 3.81.3
**Released**: November 11, 2026 | **Agent**: v1.8.2 (unchanged)

### Security hardening

- Values a firewall reports (WAN/LAN network fields, version details, command output, diagnostic output) are escaped wherever they are rendered, and the network fields are validated at check-in
- Inline onclick/onsubmit handlers pass values as JSON instead of HTML-escaped strings inside JavaScript quotes
- Agent auto-update passes the staged package's SHA-256 to the installer, as the manual install already did, and offers no update when no verified package is staged
- Two-factor codes are limited per sign-in and count toward the account lockout; a correct password no longer resets the counter
- Login lockouts are per (username, address) with an address-wide limit, so one address cannot lock an account out everywhere
- Disabling two-factor requires a current code; the MFA-enrolment exemption checks the running script, not the URL
- First agent check-in must present the hardware ID the installer reported when redeeming its token; the bind checks it won
- Enrolment tokens create firewalls only; they no longer rewrite an existing firewall matched by hostname, address or hardware ID
- Per-session tunnel listeners bind to loopback; stale listeners are removed by the scheduled cleanup, which now reports failures
- Tunnel sessions without a recorded owner are admin-only; firewall cookies are no longer written to the error log
- Customer scope is enforced on firewall pages, tunnels, command log, request queue and AI scans
- Agent endpoints only change the authenticated firewall's own rows (check_firewall, update_tunnel_status, record_bandwidth_test)
- CSRF checks added to the security scanner, documentation trigger, tunnel start and AI scan (JSON only)
- Onboarding deploys the firewall's own management key instead of a shared built-in key; public keys are validated and shell-quoted
- Agent reinstall commands send the API key in a header via stdin, verify TLS and use a private temporary file
- Deployment packages download through Package Builder; nginx denies /packages/, /config/, /sql/, /download/ and stray files at the web root
- The Pushover API token is no longer rendered back into the page
- tunnel_auto_login.php, tunnel_direct.php, get_firewall_id.php, api/setup_reverse_proxy.php and ajax/certbot.php (unused); download_agent.php returns 410
- deploy/opnmgr-nginx-wrapper replaces broad sudo rules for kill, truncate, rm and bash -c with validated subcommands

---

## Version 3.81.1
**Released**: November 10, 2026 | **Agent**: v1.8.2 (unchanged)

### Fixed

- The agent package was not reproducible across checkouts. It took each file's
  permission bits from the checkout that built it, and the empty
  `opnsense/service/templates/` tree exists only in checkouts where someone created it,
  because git does not track empty directories. So the 3.81.0 release workflow built
  1.8.2 with the same files but different bytes from the package already installed
  across the fleet. Builds now drop group/other write bits and always create that tree,
  so any checkout produces the same bytes. `tests/clean_install_enrollment_test.php`
  checks this.
- Adopting a package from before 3.81.0 compares contents (paths, types, exec bits and
  file bytes) instead of raw bytes. Those packages carry the old permission bits, so they
  never matched a new build. They are still kept byte for byte.
- The v3.81.0 release assets were removed: they were the mismatched build. Use the
  v3.81.1 assets.

---

## Version 3.81.0
**Released**: November 10, 2026 | **Agent**: v1.8.2 (unchanged)

### Fixed — clean-install enrollment

- A clean install could not enroll its first firewall. `downloads/` is gitignored, so a
  fresh clone had no `os-opnmanager-agent-<version>.tar.gz`, but Settings and Add
  Firewall showed the install command anyway, and the firewall then failed on a 404.
  Now the command appears only after the package for this manager's agent version has
  been verified and staged. Until then the page shows the reason and the command that
  fixes it.

### Added

- **Signed agent releases.** `.github/workflows/release.yml` runs when a release is
  published. It builds the OPNsense agent from `plugin/os-opnmanager-agent/` twice and
  requires identical bytes, signs a release record (version, SHA-256, size, minimum
  manager version, source commit) with the project key, verifies and stages the result
  as a clean manager would, and attaches the package and record to the release. The
  public key is pinned in `config/agent_release_keys.pub`. The workflow needs the
  repository secret `OPNMGR_AGENT_RELEASE_KEY`.
- **`scripts/stage_agent_package.php`.** With no arguments it downloads and verifies the
  release for this version. `--import <dir>` stages files you copied over yourself (for
  offline managers), or upload them on Add Firewall. `--build-local` builds from the
  checkout. `--status` reports readiness. It refuses a package that is missing,
  corrupted, truncated, tampered with, signed by an untrusted key, the wrong agent
  version, the pfSense agent, or one that needs a newer manager, and says what to do in
  each case.
- **Customer checks.** A probe runs on a customer network: the standalone
  `tools/opnmgr-probe/opnmgr_probe.py`, or Rem0te running the same script. It belongs to
  one customer, sits behind one of that customer's firewalls (and covers its CARP
  partner), and runs only approved checks of three kinds: internal DNS, TCP to a private
  address across the VPN, and HTTPS to a public host. Configure probes under
  **Customer Checks**.
- **Customer path checks on campaigns** (off by default). Before dispatch, each required
  check needs a fresh result, which is stored as the baseline. After the update, every
  required check must report healthy again before the ring counts as clean or the next
  ring can start; a probe that stops reporting holds the ring in the same way. The second
  member of a CARP pair waits for healthy client paths after the first member's update.
  The campaign view names the firewall, probe and path that failed, and whether it was
  already failing before the update.

### Changed

- Install and reinstall commands carry `OPNMGR_AGENT_SHA256`. The installer verifies the
  download, extracts it to a private temporary directory and checks the agent version
  inside, all before it changes anything on the firewall. `OPNMGR_VERIFY_ONLY=1` stops
  after verifying.
- Staging never replaces or deletes a package. A staged version with different bytes is
  reported as a conflict. A package already present without a record (every install
  before 3.81.0) is adopted only if its contents match a build of the tracked source.
- A held ring can still be started by hand: give a reason, and it is audited.
- Migration `0035_customer_path_checks` adds three tables and two nullable/defaulted
  columns. Existing campaigns are unchanged.

See [docs/UPGRADING.md](docs/UPGRADING.md#upgrading-to-3810).

---

## Version 3.80.3
**Released**: November 10, 2026 | **Agent**: v1.8.2

### Security

- Security hardening.

### Changed — read before upgrading

- `database/schema.sql` seeds the default settings and records every migration it
  includes, so `php scripts/migrate.php` after a fresh import changes nothing. Clean
  installs start with raw shell off, administrator two-factor required and
  `agent_auth_mode = prefer_signed`. Existing installs keep the values they stored.
  `migrate.php --status` reports a checksum change for migrations 0001 and 0003; it is
  expected.
- Secrets are never stored in plaintext. Without a usable `OPNMGR_MASTER_KEY` (unset,
  malformed, or no sodium extension) they are refused with the reason, the administrator
  banner names the cause, and `scripts/create_admin.php` stops if the key is not usable.
  `scripts/encrypt_secrets.php` now also covers integration destination secrets.
- More endpoints require a capability from the permission matrix. See
  [docs/UPGRADING.md](docs/UPGRADING.md#upgrading-to-3803).

### Documentation

- The 3.79.2 note on agent auto-update described the reference installation; the
  shipped default is off.

---

## Version 3.80.2
**Released**: November 9, 2026 | **Agent**: v1.8.2

### Documentation

- README: every released agent since 1.6.5 signs its requests — stated plainly, with when
  to move off `compatibility`. It said "1.6.4+" and was still being summarised elsewhere
  as "signing is server-side only".
- README security section: the 3.80.1 changes and a link to
  [GHSA-r7xj-q84q-rpwc](https://github.com/agit8or1/OPNMGR/security/advisories/GHSA-r7xj-q84q-rpwc).

---

## Version 3.80.1
**Released**: November 9, 2026 | **Agent**: v1.8.2

### Security

Signing in was treated as permission. A large set of endpoints called `requireLogin()`
and nothing else, so the readonly role meant nothing on them.

- **Remote code execution on the manager** (`api/run_diagnostic.php`). The remote command
  was placed inside a double-quoted local shell string; `escapeshellarg()`'s single quotes
  are literal there, so `$(...)` in a diagnostic target ran on the manager as www-data,
  which can read every firewall's SSH key. Any signed-in user.
- **Root command execution on firewalls** (`api/network_diagnostic.php`). `target` was
  interpolated into a shell script, guarded only by `FILTER_VALIDATE_DOMAIN`, which accepts
  quotes, `;` and `$(...)` without `FILTER_FLAG_HOSTNAME`. Now built by the structured
  catalogue.
- **Privilege escalation** (`add_user.php`). Any signed-in user could create an
  administrator. Now requires `user.manage`.
- `api/queue_action.php` now requires the capability `risk_to_capability()` maps each
  action's risk to (previously only HIGH/CRITICAL were checked).
- `api/trigger_update.php` requires `update.install` and writes to the audit log.
- 20 further state-changing pages now check their capability from the permission matrix.
- `raw_commands_enabled()` fails closed when the setting cannot be read.
- **Enrolment-bound first claim.** A firewall with no `hardware_id` could be bound by any
  check-in that guessed its sequential id, and the claimant was handed its api_key and
  signing secret. The claim now requires an enrolment token redeemed for that firewall
  within `agent_claim_window_hours` (default 24; `0` restores trust-on-first-use).
  Credentials an agent never adopted are re-sent only within the same window.

### Changed — read before upgrading

- **Raw shell is off and administrator MFA is required when their settings row is
  absent.** That is every install made from `database/schema.sql`, which seeds no
  settings. Installs whose migrations stored a value keep it. If raw shell disappears or
  administrators are asked to enrol in two-factor after upgrading, this is why; both are
  on the new **Settings > Security Policy** card.
- Administrator pages show a red banner while `OPNMGR_MASTER_KEY` is unset, and
  `scripts/create_admin.php` generates the key when it is missing.
- Firewalls added by hand (no enrolment token) need a token issued, or the claim window
  set to 0, before their agent's first check-in is accepted.

### Added

- `tests/role_gate_test.php` (static, CI), `tests/role_gate_behaviour_test.php` and
  `tests/secure_defaults_test.php` (test DB).

---

## Version 3.80.0
**Released**: November 6, 2026 | **Agent**: v1.8.2

### Added

- **Optional Ookla Speedtest CLI engine.** Ookla's server network includes
  multi-gigabit servers, which public iperf3 servers mostly are not. It is
  off by default and enabled per firewall (Edit Firewall → Bandwidth test).
  Before any firewall can use it, an administrator must record acceptance of
  Ookla's [EULA](https://www.speedtest.net/about/eula),
  [Terms](https://www.speedtest.net/about/terms) and
  [Privacy Policy](https://www.speedtest.net/about/privacy). Ookla licenses
  the CLI for personal, non-commercial use, so confirm your use is permitted
  or covered by an agreement with Ookla. Acceptance is audited and can be
  withdrawn, which stops Ookla tests.
- Agent 1.8.2 runs `engine=ookla` tests. On first use it fetches Ookla's own
  FreeBSD package (`ookla-speedtest-1.2.0-freebsd13-x86_64.pkg`, which is not
  in OPNsense's repository), verifies pinned SHA-256 checksums of the package
  and of the binary inside it, and unpacks only the binary to
  `/usr/local/opnmgr/bin/speedtest`. `pkg` is not used, so OPNsense's package
  database is not touched. The binary needs only FreeBSD base libraries.
- Ookla results record the Ookla server, jitter, packet loss and the
  speedtest.net result link (only speedtest.net result URLs are stored).
- The Ookla engine has not yet run on a live firewall; iperf3 stays the default.

---

## Version 3.79.3
**Released**: November 6, 2026 | **Agent**: v1.8.1

### Fixed

- **A bandwidth test was measured and then lost.** The first 32-stream test on
  the datacenter firewall measured 4,980 Mbps down, three times the old
  ceiling, and was not stored. iperf3 reports CPU summed across its threads
  (625% there), which overflowed a `TINYINT UNSIGNED` column and failed the
  insert. Migration 0033 widens the columns, values are clamped to the
  column, and an error storing a result is logged without failing the
  command (the raw result is always kept in `firewall_commands.result`).
- "May be CPU-limited" is now judged per stream (iperf3 runs one thread per
  stream), not on the summed figure.

---

## Version 3.79.2
**Released**: November 6, 2026 | **Agent**: v1.8.1

### Fixed

- **Bandwidth tests could not show a 10 Gbps circuit.** The agent ran 4 TCP
  streams for 8 seconds against one distant public iperf3 server. Each stream
  is bounded by its window and the round-trip time, so the datacenter firewall
  plateaued at ~1.63 Gbps run after run on a 10 Gbps link. Its own CPU was not
  the limit (iperf3 3.22, 40 cores). Agent 1.8.1 takes the server list, stream
  count (default 16, 1–128) and duration (default 10 s) from the manager,
  omits the first 2 s of ramp-up, and reports receiver-side throughput for
  both directions, plus streams, iperf3 version and CPU use on each end.
- **Failed measurements were stored as speeds.** A failed upload leg was saved
  as 0 Mbps (about a third of runs), latency was hardcoded to 0, and a test
  started from the bandwidth-test button left a row "running" forever. Missing
  values are now NULL ("not measured"), failed tests are stored as failed,
  and migration 0032 corrects the historical zeros.
- The speedtest chart shifted already-local timestamps back five hours.
- `firewall_edit.php` saved changes for any signed-in user; saving now
  requires `firewall.manage`.

### Added

- Per-firewall iperf3 server(s), stream count and provisioned link speed on
  Edit Firewall. Results show as a share of the circuit and state what they
  measured: the path to that server, not only the circuit. For a 10 Gbps
  link, point it at a nearby iperf3 server that can itself sustain 10 Gbps.

### Changed

- Agent auto-update was switched on for the reference installation
  (`agent_rollout_auto_promote = 1`), so a newly published agent is promoted to its
  fleet automatically. This is not the shipped default: new and upgraded installs keep
  `0` (staged rollout, promote by hand) unless an administrator turns it on under
  **Settings**.

---

## Version 3.79.1
**Released**: November 6, 2026 | **Agent**: v1.8.0 (held)

### Changed

- **Automatic agent resets stay off until enabled.** The hourly
  `scripts/auto_reset_stale_agents.php` run crashed before it could reset
  anything until 3.79.0 fixed its scope bug - so that fix, on its own, would
  have switched on automatic kill-and-reinstall of any agent silent for two
  hours, including SSH to the firewall. The cron run now reports stale agents
  and marks long-silent ones offline as before, and resets only when
  `auto_reset_stale_agents_enabled` is `1` (migration 0031, default `0`).
  Resets an operator requests from `admin/reset_agent.php` are unaffected.

---

## Version 3.79.0
**Released**: November 6, 2026 | **Agent**: v1.8.0 (held) · pfSense agent v1.0.0

Mixed OPNsense / pfSense CE / pfSense Plus fleets, shared policy templates, VPN
topology and diagnostics, customer reports, ticketing and notification
integrations — plus four security fixes.

> **Validation.** OPNsense paths run against two production OPNsense 26.7
> firewalls. **No pfSense device was available**: every pfSense operation is
> implemented and fixture/stub-tested, and shows as *untested* in the product
> (write operations only on designated lab devices) until a lab validation is
> recorded. See `docs/PLATFORMS.md`.

### Security

- **Enrollment installers executed shell from the token.** Four endpoints
  (`api/get_enroll_script.php`, `api/get_enroll_script_http.php`,
  `api/get_enrollment_script.php`, `enroll_firewall.php?action=download`)
  pasted any non-empty token between double quotes in a root shell script, so
  `$(...)` in a crafted URL ran on a firewall when an operator executed that
  installer (requesting the URL alone ran nothing on the manager). Two also
  took the manager URL from the Host header. All four now serve one renderer
  (`inc/enrollment_script.php`): 64-hex tokens only, a live unexpired unused
  record required, configured manager URL, every value validated and
  single-quoted. `api/enroll.php` and `enroll_firewall.php` claim the token
  atomically (previously `api/enroll.php` ignored `used`, and both claimed
  after the work, so concurrent runs could both enroll).
- **Privileges outlived account changes.** Authorization trusted the role cached
  at login and the periodic check read only `is_active`. Every request now
  re-reads the account; `users.session_version` (migration 0030) revokes all
  existing sessions on password change/reset, 2FA change and deactivation.
  A demoted administrator loses access on the next request.
- **`edit_user.php` changed roles for any signed-in user.** It required only a
  login, so a read-only account could promote itself (reproduced in a test
  database). It now requires `user.manage`.
- **Legacy agent reset.** `admin/reset_agent.php` ran the reset CLI for any
  signed-in user with no CSRF token. It now shares the supported API's policy
  (administrator, `agent.restart`, valid CSRF) via
  `agent_reset_request_authorized()`, checked before any subprocess. The CLI
  could not complete a reset at all: `$reinstall_host` was out of scope in two
  functions, so the typed command builder threw a TypeError. Fixed, and the
  SSH target/command are now validated and escaped.
- **Tooling dependencies.** Puppeteer 24 → 25.16.0 clears every npm advisory
  (basic-ftp, extract-zip, ip-address, js-yaml, zod, ws and their parents).
  CI's dependency audit is blocking and distinguishes findings (exit 1) from a
  scanner that did not run (exit 2); it was `composer audit || true`.
- **Tests could write to production.** `DB_NAME=x php ...` was overridden by
  `.env` (PHP's default `variables_order` leaves `$_ENV` empty). The process
  environment now wins, `tests/lib/make_test_db.sh` asserts the database it
  reached, and `tests/bootstrap.php` refuses any database not named
  `opnsense_fw_test*`.

### Added

- **Mixed fleets** (`inc/platform/`, `docs/PLATFORMS.md`): evidence-based
  platform detection (never from FreeBSD alone) with source, confidence and
  conflict; capability states supported / untested / unavailable / unsupported
  / stale; platform adapters for commands, config install and backups; a
  delivery gate on every queued command so legacy endpoints cannot send
  `configctl` to pfSense; Compatibility and per-firewall Capabilities pages;
  lab-device designation and recorded validations.
- **pfSense agent** (`agent/pfsense/`): separate package (shell + pfSense PHP
  includes, `daemon(8)` supervision), same check-in protocol, credential
  adoption and HMAC signing as the OPNsense agent; never edits `config.xml`.
- **OPNsense agent 1.8.0**: sends a platform probe. Published held behind the
  rollout gate.
- **Policy templates** (`docs/POLICY_TEMPLATES.md`): versioned templates,
  global/customer/site/firewall assignment with conflict detection, typed
  variables, exceptions, semantic per-device plans, approval bound to plan and
  config fingerprint, staged deployment with a locally enforced recovery timer,
  read-back verification, compliance and drift. Preview everywhere; writes
  only on designated lab firewalls.
- **VPN topology** (`docs/VPN_TOPOLOGY.md`): WireGuard/IPsec/OpenVPN model,
  multi-identifier peer matching (shared public IPs never merge), map + table,
  role-aware idle/stale/down states, diagnostics with evidence and confidence,
  bounded rate-limited probes.
- **Customer reports** (`docs/CUSTOMER_REPORTS.md`): per-firewall/site/
  customer/fleet, HTML/PDF/CSV, explicit metric definitions, monitoring gaps
  separated from outages, DST-safe periods, immutable stored reports, optional
  labelled AI summary. Schedules and delivery ship disabled.
- **Integrations** (`docs/INTEGRATIONS.md`): transactional outbox, email,
  signed webhooks, Slack, Teams **Workflows** webhooks (O365 connectors were
  retired May 2026), generic ticketing webhook; routing, retries, dead letter,
  replay, one ticket per incident, inbound sync, SSRF protection.
- Staff customer scopes (`user_customer_scopes`, migration 0029).

### Fixed

- **Configuration restore could never have worked.** It ran
  `configctl firmware restore`, an action that does not exist in OPNsense core.
  Restore now uses `Config::restoreBackup()` (OPNsense) or `config_restore()`
  (pfSense), and both manager and firewall refuse the other product's XML.
- Backups from a pfSense firewall were rejected (only `<opnsense>` accepted).
- A pfSense agent 1.0.0 would have raised a permanent "agent outdated" incident.

### Upgrading

Run `php scripts/migrate.php` (0024–0030). New cron jobs are listed in each
module's doc; none are required for existing behaviour.

---

## Version 3.78.0
**Released**: October 29, 2026 | **Agent**: v1.7.0

### Added

- **Add a firewall without running the enrollment script.** Enrolling with the
  agent plugin needs an enrollment key, and a key belongs to a firewall record -
  but the only thing that created one was the legacy enrollment script, which
  fails on current installs and leaves the record behind as a side effect
  ([#12](https://github.com/agit8or1/OPNMGR/issues/12)). Add Firewall now has a
  form for the agent plugin: give the firewall a name and optionally a customer,
  and it creates a pending record and shows the key, the plugin install command
  and where to paste it. The firewall shows as pending until the agent enrolls.
  The endpoint for this, `api/create_firewall_for_enrollment.php`, already
  existed; nothing in the UI called it.

### Changed

- The legacy enrollment script moved below the agent plugin method and is
  labelled as legacy. It no longer opens with a banner saying it has been
  tested and works.

### Fixed

- **Enrollment keys pointed agents at whatever host the browser used.**
  `api/enrollment_key.php` built the server URL from the request's Host header,
  so a key generated while browsing by IP address, `localhost` or through a
  proxy sent the agent to an address it could not reach. It now uses the
  configured server identity (`opnmgr_server_url()`), the same source as every
  other URL handed to agents, and refuses if none is configured.
- A customer given when creating a firewall for enrollment was saved only to
  `customer_group`, which the firewall list shows as a tag. It is saved as the
  customer name too.

---

## Version 3.77.6
**Released**: October 10, 2026 | **Agent**: v1.7.0

### Fixed

- **The alert policy tests could wipe an installation's mutes.**
  `tests/alert_policy_test.php` runs against the live database. It deleted
  every row in `alert_policies` and re-inserted a saved copy at the end, so a
  run that stopped early - a failing check, a fatal, Ctrl-C - left the table
  empty, and warnings an operator had muted started mailing again. Mid-run the
  table also held a *global* mute that the alert evaluator could read.

  The suite now runs inside one transaction that is always rolled back. Other
  connections never see its writes, and if the process dies MySQL discards the
  transaction on disconnect.

---

## Version 3.77.5
**Released**: October 10, 2026 | **Agent**: v1.7.0

### Changed

- **Inherit now says what it inherits.** On a firewall's alert policy, a
  condition left on *Inherit* showed only where its setting came from
  ("Inherit (all firewalls)"), not whether that setting alerts. With every
  condition muted globally by default, the two looked identical. It now reads
  e.g. "Inherit (muted, all firewalls)".

---

## Version 3.77.4
**Released**: October 10, 2026 | **Agent**: v1.7.0

### Added

- **A security contact email in SECURITY.md.** GitHub Private Vulnerability
  Reporting remains the preferred route; the email is for reporters who cannot
  use it, and is the address automated scanners report to.
- **SECURITY.md no longer names 3.12.x as the supported release.** It now
  points at `VERSION`, so it cannot fall behind again.

---

## Version 3.77.3
**Released**: October 10, 2026 | **Agent**: v1.7.0

### Added

- **Build and threat model for Anthropic's OSS Scanner.** `.oss-scanner/Dockerfile`
  builds an offline image that mirrors a production install - PHP 8.3 behind
  nginx with `deploy/nginx-opnmgr-hardening.conf`, MariaDB with
  `database/schema.sql` and every migration applied - and provides
  `opnmgr-start` and `opnmgr-test` (the suites CI runs).
  `.oss-scanner/threat_model.md` states where untrusted input enters, which
  components matter, what is out of scope and how severity is rated. Neither
  file is used by the application; credentials in the image exist only there.

---

## Version 3.77.2
**Released**: September 21, 2026 | **Agent**: v1.7.0

### Fixed

- **Every idle WireGuard peer raised a VPN-down alert.** WireGuard is
  connectionless: a peer handshakes when it has traffic to send and rekeys
  about every two minutes while it does, so a phone with its screen off stops
  handshaking without anything being wrong. The agent called anything past 180
  seconds `down`, so those peers opened a `vpn.down` incident that the next
  packet resolved - noise indistinguishable from a tunnel that had genuinely
  failed.

  A peer now has three states: **up** (handshaking), **idle** (quiet, but
  within the window a working peer can be quiet for) and **down** (past it, or
  never connected). Only `down` is a fault. The window is
  `health_wireguard_idle_minutes`, 15 by default.

  The verdict is reached when the check-in is stored, not on the firewall, so
  every agent already in the field gets it without an upgrade, and the alert
  evaluator and the health page read one definition instead of each carrying
  their own.

### Changed

- The health page shows an idle peer in amber rather than as a failure, and the
  VPN Down counts on the dashboard and the fleet health page no longer include
  idle peers.

- A `vpn.down` incident records when the tunnel last handshook, or says that it
  never has.

---

## Version 3.77.1
**Released**: September 21, 2026 | **Agent**: v1.7.0

### Fixed

- **The health grade widened the dashboard's Health column.** 3.76.1 put the
  letter grade beside the bar and the percentage without taking any width back,
  and the bar's right margin and the badge's left margin were both still applied
  on top of the flex gap - so every space in the cell was doubled and the
  content outgrew the 120px the column had always been given.

  The bar gives up the width the badge needs, and the spacing is the flex gap
  alone. The cell fits its own column again and the columns beside it are back
  where they were.

---

## Version 3.77.0
**Released**: September 20, 2026 | **Agent**: v1.7.0

### Fixed

- **Log Analysis Statistics multiplied every total by the number of logs read.**

  `api/ai_scan.php` writes one `log_analysis_results` row per log file and fills
  each with the same report-level figures, so a scan reporting 5 blocked attempts
  stored 5 three times. Two such scans showed **30** against a true **10**.

  Totals collapse each report to one row before adding, and the panels group by
  scan - showing which logs were read, how many lines, the threat level and
  anomaly score beside the figure.

### Added

- **Sample AI reports in the demo fixture**, and four documentation captures: a
  firewall that scans badly, one that scans well, the log analysis panel and the
  provider settings. None could be photographed from a real installation - a
  report is a list of a firewall's weaknesses beside its addresses.

- All 32 screenshots regenerated, so they show the scan and health grades, the
  pending agent version, the alert policy tab and the incident detail view.

---

## Version 3.76.1
**Released**: September 20, 2026 | **Agent**: v1.7.0

### Fixed

- **Health had a grade and never showed it.** The fleet table printed a letter
  grade for the scan and a bare percentage for health.
  `calculateHealthReport()` has always computed a grade and a per-component
  breakdown; the dashboard called `calculateHealthScore()`, which returns the
  number and discards the rest.

  The grade now sits beside the percentage, coloured by the same thresholds as
  the bar, and hovering gives the breakdown instead of a label repeating the
  column heading.

---

## Version 3.76.0
**Released**: September 20, 2026 | **Agent**: v1.7.0

### Added

- **Incidents open to the incident, not just its history.** Exact times with how
  long it lasted, the object involved, the firewall and its addresses,
  occurrence and notification counts, acknowledgement, and the full detail text.
  The title is the link.

- **Conditions record what they saw.** Only `firewall.offline` stored metadata,
  so every other incident arrived with nothing to inspect. Gateway incidents now
  carry the address, monitor IP and interface; VPN incidents the peer, endpoint
  and last handshake; service incidents the service and status.

### Fixed

- **CI was red on two jobs.** Migration 0022 used a plain `ALTER TABLE ADD
  COLUMN`. `database/schema.sql` already carries those columns and ships with an
  empty `schema_migrations`, so a fresh install ran the migration against a
  schema that already had the change: `Duplicate column name 'prompt_tokens'`.
  A test now fails on any unguarded `ADD COLUMN`, `ADD INDEX`, `CREATE TABLE` or
  `DROP TABLE` in a migration.

---

## Version 3.75.0
**Released**: September 20, 2026 | **Agent**: v1.7.0

### Added

- **The Log Analysis Statistics tiles open the records behind them.**

  "30 blocked attempts" over thirty days offered no route to which scan, which
  log, or when. Each tile now lists its contributing rows, linked to the report
  each came from, and a tile reading zero says what was examined instead of
  opening an empty table.

### Fixed

- **A panel that disagreed with its own headline.** Total Analyses first listed
  one row per log file beneath a tile counting scans - six under a two. It groups
  by report now, so the figure and its detail agree.

---

## Version 3.74.2
**Released**: September 20, 2026 | **Agent**: v1.7.0

### Changed

- **The health figure links to its detail**, as the scan grade beside it already
  did. Two columns of the same kind, one inviting a click and the other quietly
  not, is the inconsistency.

### Fixed

- **The scan scheduler re-reads `auto_scan_enabled` before each scan**, not only
  when the run starts. A scan spends money and sends a configuration to a third
  party, and with a sixty second pause between firewalls a run lasts long enough
  for scanning to be switched off while it is still going.

  The 02:00 cron is the only automatic path to a scan; both UI paths start one
  from a button, and a manual scan ignores the automatic toggle so switching
  scheduled scanning off does not take the button away.

---

## Version 3.74.1
**Released**: September 20, 2026 | **Agent**: v1.7.0

### Fixed

- **Grading was overly aggressive because severity had no rubric.**

  The prompt described the grade bands and left the severity of each finding to
  the model, which rated hardening gaps as medium and high and then graded down
  against its own inflation.

  Severity is anchored to reachability now. DNSSEC disabled, a permissive VPN
  interface policy, a plain-HTTP GUI with no internet-facing rule permitting it,
  WAN ICMP and unreferenced certificates are all low - each with its reason
  stated. The grade follows from the findings raised: any critical grades D or F,
  only low and info grades A.

  One firewall moved from C/75 to A/91 on an unchanged configuration. The other
  stayed at F/38 - four administrative interfaces genuinely published to the
  internet - while its VPN and interface-policy findings dropped to low. The aim
  was calibration, not leniency.

---

## Version 3.74.0
**Released**: September 20, 2026 | **Agent**: v1.7.0

### Fixed

- **The manager knew a newer agent existed and showed it nowhere.** With v1.7.0
  published and held, the only way to find out was a CLI script - while the
  rollout header claimed the manager "still shows it". The fleet table now shows
  the pending version beside the running one, marked `held` when it is not being
  offered.

- **`inc/agent_rollout.php` used `db()` without requiring bootstrap**, so every
  settings read fell back to its default and every write failed silently into its
  own catch - which looks exactly like a gate that is working.

### Added

- **Agent Updates card in Settings**: published version, stage, how many
  firewalls are behind, and a switch for automatic updates. On, a newly published
  version deploys itself to the fleet; off - the default - it is held until
  promoted by name.

### Changed

- **The rollout decision is a pure function.** The test that first covered
  auto-promotion switched the real setting on; agents check in every two minutes,
  one did so inside that window, and v1.7.0 was promoted to the fleet for real. A
  test must not be able to deploy software.

---

## Version 3.73.0
**Released**: September 20, 2026 | **Agent**: v1.7.0

### Added

- **Alert policy, per firewall and per object.**

  Below `firewalls.alerts_enabled` there was nothing: either every condition for
  every object, or silence. A tunnel down by design could only be quietened by
  muting the whole firewall, which hid everything that mattered with it.

  Each condition can be set to Alert, Muted or Inherit on a firewall, and the
  object-scoped ones - tunnels, services, gateways, certificates - muted
  individually. Resolution is most-specific-first; no row means alert, exactly as
  before, so nothing changes until someone uses it.

- **`speedtest.slow` and `latency.high`**, both opt-in and silent until a
  threshold is set for that firewall. "Slow" and "high" are site-specific; a
  global default would either never fire or fire constantly.

### Fixed

- **Muting a condition now closes the incidents it already opened.** Otherwise a
  muted condition keeps its incident open forever - nothing re-raises it, so
  nothing resolves it, and it counts against the repeat limit indefinitely.

---

## Version 3.72.1
**Released**: September 18, 2026 | **Agent**: v1.7.0

### Added

- **Agent 1.7.0**, reading the WAN address from the interface holding the default
  route rather than whichever address `ifconfig` prints first.

  Published, not deployed. The rollout stage was promoted for 1.6.9, so 1.7.0 is
  held and nothing is being offered to any firewall. Releasing it names the
  version explicitly.

### Fixed

- **README.md and CHANGELOG.md had drifted to 3.69.2** across nine releases.
  `scripts/check_versions.php` had been reporting it the whole time.

---

## Version 3.72.0
**Released**: September 18, 2026 | **Agent**: v1.6.9

### Added

- **The fleet table shows each firewall's most recent scan grade beside its health.**

  The two measure different things. Health is reachability and service state; the
  grade is what the configuration review concluded. A firewall sat at 100% health
  on the page used to judge the fleet at a glance while its management interface
  was reachable from any source on the internet.

  The grade links to the report it came from, and carries its score, risk level
  and date. A firewall never scanned shows a dash and says so, because a blank
  cell reads as "fine". A grade older than thirty days is dimmed: it describes a
  configuration that may no longer exist.

---

## Version 3.71.1
**Released**: September 18, 2026 | **Agent**: v1.6.9

### Fixed

- **The fleet view showed an RFC1918 address under a column headed WAN IP.**

  The agent reported it as the first IPv4 address `ifconfig` prints, in kernel
  interface order - the WAN address only when the WAN interface happens to be
  named first. On a firewall whose LAN interface comes first it reported the LAN
  address.

  `firewall_wan_address()` derives it from `wan_interface_stats`, which the agent
  was already sending and which carries each interface with its address and
  gateway. So the display is correct for firewalls that were never touched. The
  map had the same bug with a quieter symptom: it geolocated a private address,
  found nothing, and silently placed no marker.

---

## Version 3.71.0
**Released**: September 18, 2026 | **Agent**: v1.6.9

### Fixed

- **Scheduled AI scanning had never run once.** Four faults, each alone enough:
  the scheduler called `performAIScan()`, which has never existed; `api/ai_scan.php`
  ran its whole body on include; that file resolved an include against the working
  directory and died under the CLI; and cron ran as an account that cannot read
  the SSH keys. A scan is now `opnmgr_run_ai_scan()`, called by both the endpoint
  and the scheduler.

- **`api/ai_scan.php` resolved one include against the working directory.** Under
  the web server that directory is `api/`, so it worked there and nowhere else.

### Added

- **`scripts/deploy.sh`**, carrying the exclusions that were retyped by hand.
  `logs/` is among them; without it each deploy overwrote production's logs.

---

## Version 3.70.1
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

- **An exemption list headed "ABSOLUTE PROHIBITION" whose entries carried
  conditions.** The heading was unconditional and the entries were not, so SSH
  root login was suppressed whether or not its condition held - and until the rule
  digest existed the condition could not be checked at all. A firewall with
  `permitrootlogin=1` and port 22 open to any source scanned clean.

- **Cited rules were accurate and unreadable** - pasted XML fragments and lines
  echoing back the rule table's own column headings.

- **Viewing a report opened a new tab.** A popup blocker swallowing
  `window.open` made a finished scan look like it had done nothing.

---

## Version 3.70.0
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

- **Scans analysed a rule set they had never been given.**

  OPNsense keeps firewall rules in two places: the legacy `<filter>` section,
  which on a current installation is usually `<filter/>` - self-closing and empty
  - and `<OPNsense><Firewall><Filter><rules>`. A reader that stops at the section
  named "filter" concludes the firewall has no rules at all.

  `ai_rule_digest()` normalises both into one table placed ahead of the XML. It is
  built from the redacted document, never the raw one.

- **The prompt said "NEVER FLAG NAT RULES", without qualification.** A port
  forward is how an administrative interface usually reaches the internet.

---

## Version 3.69.7
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Added

- **Model ratings and relative cost bands**, with measured token usage from this
  installation's own scans - the provider reports usage on every response and it
  was being decoded and discarded. Cost is a band, never a price: per-token
  pricing differs by account and changes without this page changing.

---

## Version 3.69.6
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

- **The OpenAI catalogue was refreshed from memory rather than from the provider**,
  naming `gpt-4o` "current generation" while the account served 41 GPT-5 variants.
  A test now fails when a provider recommends a model the catalogue itself calls
  older or superseded.

---

## Version 3.69.5
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

- **The stored API key ciphertext was written into the page source of every
  render**, and loaded into the edit field - so saving a model change re-encrypted
  it, producing a double-wrapped key that authenticates as nothing.

- **The model dropdown offered only hardcoded ids.** "Fetch from provider" is now
  beside the selector; the account serves 130 models against the 5 listed.

---

## Version 3.69.4
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

- **The AI page offered one dropdown where it holds two decisions**, with the
  model welded into the provider's label.

---

## Version 3.69.3
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

- **Settings became a page again, not a collapsing menu.** Its sections belong on
  the page; the sidebar holds one plain link.

- **`tests/ai_redaction_test.php` set `ai_enabled` back to "0" when it finished**,
  commented as restoring the installation default. The default is whatever the
  operator chose, so every full suite run switched AI off silently.

---

## Version 3.69.2
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Changed

- **AI Analysis, Health, Update and Backup are nested under Settings.**

  ```
  Admin
    Users
    Settings  v
      General
      AI Analysis
      Health
      Update
      Backup
    Scheduled Jobs
    Logs
    Queue
    About
  ```

  All five are "configure the manager itself" and sat as separate peers among ten
  admin entries. The section is four rows shorter closed, with the same
  destinations open.

- The group **opens by itself on any of its own pages**, decided in PHP rather
  than in script, so it is correct before anything runs and the group holding the
  page you are looking at is never shut.
- **One collapse implementation** now drives both the admin and settings groups.
  Two copies would have drifted.

### Added

- `scripts/add_ai_provider.php` configures a provider with the key read from
  stdin - never echoed, never in shell history, never in a transcript. It reports
  only the key's length and last four characters: enough to confirm the right
  thing was pasted, not enough to reconstruct it.

---

## Version 3.69.1
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

**Which LLM ran was whatever the database returned first.**

`is_active` defaults to `1` in the schema, and the insert never overrode it:

```php
INSERT INTO ai_settings (provider, api_key, model) VALUES (?, ?, ?)
```

So adding a second provider quietly made it active alongside the first, and the
scan then did:

```sql
SELECT * FROM ai_settings WHERE is_active = TRUE LIMIT 1   -- no ORDER BY
```

A later provider is now added **inactive**; the first one configured becomes
active, because otherwise nothing would be. The scan orders by id before taking a
row - if two are somehow active, the same provider runs every time. Silently
alternating between two LLMs is worse than picking the wrong one.

### Added

- **One explicit selector at the top of the page** - *"LLM used for analysis"* -
  listing each configured provider with its model, since two providers can differ
  only by model. Choosing which LLM runs was previously a "Set as Default" button
  on whichever provider card you happened to scroll to.

---

## Version 3.69.0
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

**The model list could only ever be out of date.**

The AI settings page offered a fixed set of ids - `gpt-4`,
`claude-3-opus-20240229`, `gemini-pro` - which were the right answer when they
were written and quietly stopped being it, with no way to choose anything else.
A self-hosted product cannot ship a catalogue that stays current.

There are three routes to a model now, and only the first can go stale:

1. **Suggestions**, each with a note on why you would pick it, one marked
   recommended.
2. **Live discovery** - "Fetch from provider" asks the provider's own API what it
   currently serves. On a real key this returned 130 models.
3. **Free text** - any id the provider accepts, so a model released tomorrow
   needs no release here.

### Added

- `api/ai_models.php` lists models from OpenAI, Anthropic and a local Ollama. It
  uses the **stored key server-side** and returns only model names - the browser
  never needs to hold the key to list models. A provider with no listing endpoint
  says so rather than returning an empty list.
- Claude suggestions are current and carry context windows, so the choice is
  informed rather than a string to copy.
- Azure is labelled as wanting a **deployment name** - whatever the operator
  called it in the portal, which cannot be guessed by anyone.

### Fixed

- The edit dialog had the same fixed dropdown, and would have silently offered a
  configured model that was no longer in the list. It uses the same field,
  prefilled with whatever is actually configured.

### Added

- `tests/ai_model_selection_test.php`, including that the discovery endpoint
  requires settings permission and never returns the key it used.

---

## Version 3.68.1
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

**Scan concerns and recommendations were stored as the word "Array".**

```
id  summary  concerns  recs  improvements
40      490         5     5             5     <- "Array"
41      571       576   613           202     <- the same scan, stored properly
```

They were bound to the INSERT exactly as parsed. When the model returned a list
of *objects* - which is what asking for severity, evidence, impact and
remediation per finding encourages - `convertAllArraysToStrings()` recursed,
handed back an array, and PDO stringified it. The analysis was being produced and
then discarded at the last step, which is most of what "the AI analysis is
lacking" actually was.

`report_section_text()` renders a section whatever shape it arrives in: a string,
a list of strings, or a list of objects whose labels are kept - severity and
remediation are the useful part of a structured finding.

**And `max_tokens` 8000 exceeded what the configured model accepts.**

```
OpenAI API error: HTTP 400 - max_tokens is too large: 8000.
This model supports at most 4096 completion tokens
```

Raising the ceiling had made scans fail outright rather than improve. The OpenAI
call takes the limit as a parameter and retries once at whatever maximum the API
reports, downward only - models differ too widely for a fixed number to be right
for everyone.

### Context

The first scan after these fixes returned a real finding with evidence: repeated
probes from a single address against port 2375, the unauthenticated Docker API,
quoting the firewall log line it rested on.

---

## Version 3.68.0
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Found

**A firewall with SSH open to the world scanned clean.**

The AI security scan deleted findings *after* the model produced them, through a
keyword filter whose SSH and web-GUI patterns matched the dangerous case rather
than the safe one:

```
'ssh.*0\.0\.0\.0'      ->  "SSH is exposed to 0.0.0.0/0 on the WAN interface"
'ssh.*unrestricted'     ->  "SSH is unrestricted and reachable from the internet"
'ssh access.*from any'  ->  "SSH access allowed from any source address"
'web interface.*http'   ->  "Web interface exposed over plain HTTP to the internet"
```

Every one of those is a finding the prompt explicitly instructs the model to
raise as **CRITICAL**, and every one was removed before it reached the report.

Those pattern lists are now empty. The intended suppression - *SSH restricted to
specific source IPs is fine* - is a judgement about the rule set, which the model
makes from the configuration and the prompt explains at length. A regex over
finding text cannot tell restricted from unrestricted, and here it got it exactly
backwards.

### Fixed

- **The keyword filter matched substrings** against the JSON of each finding, and
  the list contained `log` and `nat`:

  ```
  Alternate gateway lacks failover monitoring    DELETED (matched "nat")
  Designated management VLAN is not isolated     DELETED (matched "nat")
  ```

  Anything mentioning `login` or `technology` went the same way. Matching is on
  word boundaries now, and the list is down to `log retention` and
  `log availability` - the two things a thirty-line sample genuinely cannot
  support.

- **The prompt said `DO NOT MENTION LOGS AT ALL`** directly above the section
  that sends log excerpts and asks which threats appear in them.

- **`max_tokens` raised from 2000 to 8000.** Two thousand covered the grade,
  score, risk level, summary, concerns, recommendations, improvements *and* log
  analysis together, which is most of why the output read as thin.

### Changed

- Findings must carry severity, the configuration element they are based on,
  concrete impact and a specific remediation - and must not be raised at all if
  nothing in the configuration can be pointed at. Generic hardening advice is
  explicitly discouraged: the reader has this firewall in front of them.

### Added

- `tests/ai_scan_findings_test.php`, including that configuration redaction still
  holds and still aborts rather than falling back. That must not regress while
  filters are being loosened.

---

## Version 3.67.2
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

**Starting a tunnel from the interface returned a 500.**

```
Uncaught Error: Undefined constant "SIGTERM" in scripts/manage_ssh_access.php:164
#3 start_tunnel_async.php(67): start_tunnel()
```

The session reconciler added in 3.59.0 kills processes with
`posix_kill($pid, SIGTERM)`. `SIGTERM` is a **pcntl** constant, and pcntl is not
loaded under PHP-FPM - so every tunnel started from the UI was a fatal. It had
only ever been exercised from the CLI, where pcntl is present and the constant
resolves, which is exactly why it looked fine.

`scripts/manage_ssh_tunnel.php` already used the numeric signal for this reason:

```php
posix_kill(intval($pid), 15); // SIGTERM
```

The convention was there to follow.

**And the failure reported itself as a network problem.**

`start_tunnel_async.php` is consumed as JSON but sent no `Accept` header, so
`requireLogin()` answered an expired session with a 302 to the login page.
`res.json()` threw on the HTML, and the `catch` printed *"Network error - please
try again"* - the same message it printed for a server-side fatal. Two very
different faults, one misleading message, and neither of them a network problem.

The request declares `Accept: application/json` now, a 401 is reported as an
expired session, and any other error shows what actually happened.

---

## Version 3.67.1
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

- **Documentation pages rendered in the right three-quarters of the window.**

  ```php
  <div class="col-md-3">
      <?php include __DIR__ . '/inc/sidebar.php'; ?>   // "Component - DISABLED"
  </div>
  ```

  `inc/sidebar.php` has been disabled for some time - its entire body is a
  `display:none` div - but an empty quarter-width column still occupies its
  quarter. Centred now, with a 1140px measure: documentation set to the full
  width of a wide monitor is its own kind of unreadable.

  ```
  gapLeft: 206px    gapRight: 206px
  ```

- **The documentation card carried a fixed slate palette** (`#2c3e50`,
  `#34495e`, `#ecf0f1`) rather than theme variables, so on the light theme it
  rendered a dark card on a pale page, with the muted intro line near-black on
  near-black. That is the second page today whose hardcoded dark-theme colours
  only became visible once there was enough text to read.

---

## Version 3.67.0
**Released**: September 17, 2026 | **Agent**: v1.6.9

### Fixed

**A certificate warning on a firewall with no TLS.**

OPNsense keeps `<ssl-certref>` populated whether or not the web GUI serves TLS,
so a firewall with its interface on plain HTTP still looked like it was using the
certificate:

```
PROTOCOL=http
CERTREF=68baa7d2cc2bb      <- the certificate expiring in 19 days
```

The warning was true and useless: there is no TLS to renew a certificate for.

Agent v1.6.9 discounts a web GUI certificate reference when
`system/webgui/protocol` is not `https` - **and only when the GUI is the
certificate's sole reference**:

```
GUI on http, cert used only by GUI    ->  in_use = no    (stops alerting)
GUI on https                          ->  in_use = yes   (still monitored)
GUI on http but cert also on OpenVPN  ->  in_use = yes   (still monitored)
```

That last case is why the reference is discounted rather than ignored. The same
certificate bound to an OpenVPN server is very much in use, and dropping it would
trade a harmless alert for a blind spot.

### Context

This emptied the incident list. Of the twelve open incidents at the start of the
day: ten were stale, one was a critical about a certificate nothing served, and
the last was a warning about a certificate on a firewall with no TLS.

---

## Version 3.66.0
**Released**: September 17, 2026 | **Agent**: v1.6.8

### Fixed

**A CRITICAL certificate alert that was true about a certificate and false about
the firewall.**

```
CRITICAL  Certificate Web GUI TLS certificate on edge-fw.example.net expires in 4 days
```

The firewall was serving this:

```
issuer  = C=US, O=Let's Encrypt, CN=YR2
notAfter= Dec 16 2026            (89 days)
```

OPNsense keeps every certificate ever created in `config.xml` - the self-signed
one generated at install, anything ACME has since superseded, every CA in the
chain - and all of them were reported and alerted on identically. The expiring
certificate was an orphan left behind when the box was rebuilt the day before.

- **Agent v1.6.8 reports whether anything references each certificate.** A refid
  appearing anywhere outside its own `<cert>`/`<ca>` element is a reference -
  `system/webgui/ssl-certref`, an OpenVPN `certref`, an IPsec or HAProxy binding
  - so matching on the value catches consumers from plugins we have never heard
  of.

  ```
  68a7c3be8afe8  edge-fw.example.net (ACME)     89 days   in_use = yes
  68a73890e9aa8  Web GUI TLS certificate         4 days   in_use = no
  ```

- The evaluator resolves rather than raises for a certificate the agent
  **positively** reports as unused. `NULL` is deliberately not treated as `no`:
  an agent too old to report `in_use` keeps its certificate alerting, because
  silently dropping it would be worse than the noise.

On the fleet this resolved one false critical and left the one real warning
standing - a certificate in use, expiring in 19 days, on a firewall with no ACME
client configured to renew it.

### Added

- `tests/certificate_alert_test.php`, including that the collector still never
  reads a private key, and that the published package actually contains the
  change.

---

## Version 3.65.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Fixed

**Recent Changes showed a one-line summary and threw the rest away.**

```php
$message_lines = explode("\n", $commit['commit']['message']);
echo htmlspecialchars($message_lines[0]);
```

Every commit body - where the reasoning actually lives - was discarded. The
subject stays prominent; the body is behind a disclosure, collapsed by default
because ten commits with full bodies is a wall of text. Attribution trailers are
stripped: they are not part of the explanation.

**`.commit-item` hardcoded dark-theme greys.**

```css
.commit-item { color: #cbd5e1; }
.commit-item .text-white { color: #e2e8f0 !important; }
```

Close to invisible on the light theme. It barely showed while only a one-line
subject was rendered, and became a wall of unreadable text the moment the body
was. Theme variables now.

### Changed

- **The sidebar is a quarter shorter.** Rows from 42px to 34px, no vertical row
  margin - 1px each side is 2px per row, 44px over the whole menu, for separation
  the hover highlight already provides - and tighter section labels.

  ```
  rowHeight       42px  ->  34px
  contentHeight  ~1140px -> 902px
  ```

  The whole menu now fits a laptop viewport without scrolling.

---

## Version 3.64.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Fixed

**8,497 alert notifications failed, every one of them, and the credentials were correct.**

```
535-5.7.8 Username and Password not accepted
```

Secrets are stored as `enc:v1:...`. Nothing decrypted them before `AUTH`, so the
ciphertext was being offered as the password. The only decrypt attempt in the
mail path called `decrypt_setting_value()` - a function that **does not exist in
this codebase and never has** - wrapped in `function_exists()`, so the guard was
permanently false and quietly did nothing while reading as a safeguard.

Decryption now happens once, inside `send_smtp_email()`, so there is a single
place that can get it wrong. A failed decryption sends nothing rather than the
ciphertext: offering an encrypted blob as a password produces a 535 that reads
like a wrong password and sends you looking at the wrong thing entirely.

**The test button could not have caught it.**

```php
$socket = @fsockopen($smtp_host, $smtp_port, ...);
fclose($socket);
return true;
```

It opened a TCP socket and closed it. It never authenticated, so it passed with
the wrong password, with no password, and with no username at all. The one
failure it could not detect was the only thing wrong. It authenticates now,
through the same code the alerts use, and sends no mail.

### Found

**Restoring delivery released a backlog: twelve open incidents mailed at once,
ten of them stale.**

Each condition resolves by iterating what the agent *currently* reports, so an
object that stops being reported is never visited and its incident stays open
forever - still counting toward the notification repeat limit.
`health_ingest_services()` deletes rows the agent stops reporting, deliberately,
so that a stale row cannot linger - and eight `service.stopped` incidents
outlived the rows that justified them.

- `resolve_vanished()` closes incidents whose object is no longer reported, for
  services and VPN tunnels. It is skipped when the firewall is stale, because
  reporting nothing is not the same as nothing being wrong.
- A sweep for incidents against firewalls that no longer exist. One was open
  against `__opnmgr_test_a`, a fixture firewall deleted long ago; nothing
  iterates a deleted firewall, so it could never have resolved.

Open incidents went from twelve to two, both of them real certificate expiries.

### Changed

- Two accounts created for screenshot capture held placeholder addresses
  (`screenshot@localhost`, `screenshots@local`) and, being administrators,
  received every alert. Their addresses were cleared, so alerts reach real
  mailboxes and stop being recorded as partial failures.

### Added

- `tests/smtp_delivery_test.php` - twenty-four assertions across both defects.

---

## Version 3.63.3
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Changed

- **The walkthrough and highlight MP4s and the caption file moved from the
  `v3.31.0` release to `v3.63.2`**, where the interface they show matches the code
  the tag points at.

  They were fetched from the old release rather than re-recorded, so the
  published bytes are unchanged - the sizes match exactly - and they were removed
  from `v3.31.0` only after the upload to `v3.63.2` was confirmed.

  ```
  v3.31.0   os-opnmanager-agent-1.6.3.tar.gz
  v3.63.2   os-opnmanager-agent-1.6.7.tar.gz
            opnmanager-walkthrough-1080p.mp4
            opnmanager-highlight-1080p.mp4
            walkthrough.vtt
  ```

### Note

This retires the caveat recorded in 3.63.2. The videos no longer hang from a tag
five weeks older than the interface in them.

---

## Version 3.63.2
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Changed

- **The walkthrough and highlight MP4s were re-recorded and uploaded** to the
  `v3.31.0` release, alongside `docs/walkthrough.vtt`. They are not tracked files
  - a binary that regenerates from a script does not belong in git history - so
  regenerating them was part of publishing them.

  ```
  opnmanager-walkthrough-1080p.mp4   11.9M   3m43s
  opnmanager-highlight-1080p.mp4      1.8M     40s
  walkthrough.vtt                     2405 bytes
  ```

- The committed poster frame was replaced with one from the take that was
  actually published, so the still and the video it fronts are the same
  recording.

### Note

The videos show the v3.63.1 interface while the release they hang from is tagged
`v3.31.0`, which is five weeks of development older. That was a deliberate choice:
the alternative was publishing nineteen unpushed commits to a public repository
in order to host two files.

---

## Version 3.63.1
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Changed

- **The walkthrough was re-recorded and its poster frame regenerated**, so the
  last stale documentation asset matches the current build: it shows the version
  in the header and the grouped admin menu.
- Only the poster is committed, at 1920x1080. The MP4s remain release assets and
  are gitignored - a binary that regenerates from a script does not need to sit
  in git history.
- The demo environment was stood up and dismantled again: throwaway database, web
  root, account, server, recording and encoded video all removed, production
  confirmed untouched.

---

## Version 3.63.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Changed

- **All 28 documentation screenshots regenerated** against the current build, so
  they show the version in the header and the grouped admin menu rather than a
  product two days out of date.
- Captures were taken in an **isolated environment that was dismantled
  afterwards**: a throwaway database, web root, account and server, all removed,
  with the production database confirmed untouched. The fixture's own assertion
  that a demo fleet has no command-queue rows passed.
- The annotated figures in the User Guide were **re-rendered against the new
  images and checked marker by marker**, because coordinates placed over one
  screenshot are not automatically right over another.

### Fixed

- **The capture script reported a skeleton page on every run.**

  ```
  settings-dark                dark   309KB  SKELETON?
  ```

  It tested `body.innerHTML` against `/Loading\.\.\.|Please wait|spinner-border/`
  regardless of visibility, and `settings.php` carries one in an unopened tunnels
  table that JavaScript replaces:

  ```html
  <tbody id="tunnels-table-body">
    <tr><td colspan="8"><i class="fas fa-spinner fa-spin"></i>Loading...</td></tr>
  ```

  A real skeleton would have been indistinguishable from the false alarm everyone
  had learned to ignore. It now counts only a placeholder that is actually on
  screen.

---

## Version 3.62.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Changed

**The admin section is a collapsible group.**

It carried ten entries on a sidebar that already had twenty above it, which was
most of the scrolling. Nothing was removed - everything is still one click away,
and the section costs one row until you want it.

- The group **opens by itself when you are already on one of its pages**, decided
  in PHP rather than in script, so it is correct before anything runs and never
  flashes shut on the page you are looking at.
- The open state is remembered per browser. A blocked or private-mode
  `localStorage` leaves it closed rather than throwing.
- The chevron is hidden when the sidebar is a rail, since it is the only thing
  there that is not a destination.

### Fixed

- **The first implementation did not collapse at all.** `grid-template-rows: 0fr`
  sizes only the *first* grid row, so ten sibling links each got their own
  auto-sized row:

  ```
  dashboard (non-admin page)  {"open":false, "groupHeight":440}
  ```

  Closed by every measure except the one that mattered. The items are wrapped in
  a single inner element now, and the collapsed height was measured rather than
  assumed:

  ```
  dashboard (non-admin page)  {"open":false, "groupHeight":0}
  settings  (admin page)      {"open":true,  "groupHeight":431}
  ```

---

## Version 3.61.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Found

**There were two documentation systems, and the stale one was the only one linked.**

`documentation.php` was 669 lines of hardcoded HTML, last meaningfully updated in
October 2025. `doc_viewer.php` rendered the same documentation from the
`documentation_pages` table, `scripts/migrate_docs_to_db.php` existed to move it
there, and the sidebar's `isActive()` already listed *both* files - a migration
started and never finished. The sidebar pointed at the hardcoded copy.

### Changed

- `documentation.php` redirects to the database-backed viewer. The URL is kept:
  it is what is bookmarked, and what the sidebar, header search and external
  links point at.
- **The User Guide is rewritten** for the current product, with annotated
  screenshots of the dashboard, enrollment and the fleet list - fourteen numbered
  markers across three figures.
- **Annotations are positioned over the image in percentages, not burned into
  it**, so they stay aligned when the image scales and can be corrected without
  recapturing. Positions were checked against a rendering and moved off the
  values they had been covering.
- Screenshots come from `docs/images/github/`, captured against the isolated demo
  fleet. Every hostname, address and customer in them is fictitious - the
  alternative is a redaction step that can silently fail.

### Added

- `scripts/build_user_documentation.php` generates the page, so the content has a
  source, a diff and a review rather than being edited in the database. It
  verifies every referenced screenshot exists before writing, and writes only
  with `--apply`.
- The guide leads with what actually breaks: an agent that stops reporting, what
  self-heals since 1.6.6, and the per-firewall reinstall command that keeps a
  firewall's identity rather than enrolling it twice.

---

## Version 3.60.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Changed

**SSH no longer trusts a firewall on sight.**

All thirteen call sites passed `StrictHostKeyChecking=no`. That silently accepts
an unknown host - and this manager holds root keys to every firewall in the
fleet, so first contact is exactly the moment verification matters. It also
handles a *changed* key almost undiagnosably: ssh connects but refuses port
forwarding, which is how a stale host key surfaced as `Proxy Error: Failed to
connect to 127.0.0.1:8101` with nothing anywhere mentioning host keys.

They now use `accept-new` against a managed `known_hosts` at
`/etc/opnmgr/known_hosts`.

### Added

- **`scripts/pin_host_keys.php`** pins a firewall's host keys after verifying
  them **over the agent channel** - authenticated and signed independently of SSH
  - rather than over SSH, where verifying SSH with SSH proves nothing. A key the
  firewall does not report is refused, not written.

  The first dry run refused three keys per firewall:

  ```
  0.0.0.0   REJECT   SHA256:WOwIRoyYOUueNymcfX6MibyR3pdJbR2xGFBvlXnDKdg
  ```

  `ip_address` is `0.0.0.0` on every row, and scanning it reaches the manager
  rather than the firewall - so the check correctly declined to pin the local
  host's own keys under a firewall's name. Placeholder addresses are skipped now.

- **AI Analysis is in the sidebar.** The page existed and was linked only from a
  firewall's detail page, so the answer to "AI analysis is disabled" was a URL you
  had to be told. The error message names the path too.

### Fixed

- **`is_tunnel_active()` never matched.** It looked for `ssh.*-L {port}:` while
  the tunnel is started with `-L 127.0.0.1:{port}:` - the loopback prefix was
  added to stop tunnels being reachable off-box, and this check was never
  updated. So `start_tunnel`'s "already running, reuse it" branch was
  unreachable, and a second connect re-bound a live port.

---

## Version 3.59.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Fixed

**The port allocator saw the drift and could only step around it.**

```
Port pair 8100/8101 shows as free in DB but one is in use on system
```

Skipping to the next pair is the right immediate move, but nothing reconciled the
two views, so the range leaked a pair at a time until it would be exhausted.

Drift ran in **both** directions:

- A session past `expires_at` stayed `active` forever. The status enum has an
  `expired` value and **no code has ever set it**, so an abandoned session
  reserved its port permanently.
- A session whose ssh process had died stayed `active` too, holding a port
  nothing was listening on.
- An ssh process outliving its session held a port the table called free - the
  case that produced the warning.

`reconcile_tunnel_sessions()` now runs before allocation. It expires sessions
past their window and takes their tunnels down, closes sessions whose tunnel is
gone, and kills tunnels with no session behind them - bounded to the tunnel port
range, and never touching a port a live session claims.

**Process matching is not `pgrep -f`.** Its pattern appears in the command line
of the shell running it:

```
$ pgrep -f -- "-L 127.0.0.1:8199:"
450087          # the shell running the search, on a port with no tunnel
```

Reconciliation kills what that returns, so matching requires the executable to be
`ssh` and excludes the caller's own pid.

### Added

- `tests/tunnel_port_reconcile_test.php`. Both drift directions were also
  exercised against the live table with throwaway rows: an expired session became
  `expired`, a session with no tunnel became `closed`, and neither live tunnel was
  disturbed.

---

## Version 3.58.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Fixed

**A tunnel that forwarded nothing was reported as established.**

```
Proxy Error: Unable to connect to tunnel.
Failed to connect to 127.0.0.1 port 8101 after 2 ms: Couldn't connect to server
```

The ssh process was running, authenticated, and forwarding nothing:

```
ssh -i ... -L 127.0.0.1:8101:localhost:443 -N -f root@...   (alive, no listener)
```

ssh treats a failed port bind - the port still held by a previous tunnel, most
often - as a *warning*. Without `ExitOnForwardFailure` it stays connected and
backgrounds itself under `-f`, so `exec()` sees return code 0, the session is
recorded `active`, and the proxy meets a closed port. Every layer above believed
the tunnel existed, because the only thing anyone checked was ssh's exit status.

**And a key that was refused for its directory's permissions.**

SSH to a firewall failed with `Permission denied (publickey)` while the manager's
key was in its `authorized_keys` all along. OpenSSH silently refuses keys from an
over-permissive `/root/.ssh`, which from the client side is indistinguishable
from a key that was never deployed. Deploying the key also corrects the modes,
and that is what actually restored access.

### Added

- `tests/tunnel_forward_test.php`. Exit status is load-bearing here - it is the
  only thing anyone checks - so the option that makes it truthful is asserted.

---

## Version 3.57.1
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Fixed

**"Agent Repair in Progress - 0% - Initializing..." never moved.**

Two halves that each looked reasonable and disagreed. `repair_agent_ssh.php`
built its session id like this:

```php
$session_id = uniqid('repair_', true);   // repair_6aac18540585c6.65557273
```

and `api/repair_status.php` validates it:

```php
preg_match('/^[A-Za-z0-9_-]{1,64}$/', $session_id)   // the dot fails
```

So every repair ever started was rejected by its own status endpoint. Session
ids are hex now.

That alone would have shown an error. It did not, because the poller had no
branch for a failed response - `if (data.success)` and nothing else - so a 400
produced no error, no stop, and no message. The modal just stayed at zero.

- Any outcome now ends the poll and says what happened.
- A five minute ceiling on the poll, so it cannot spin indefinitely when
  something upstream stops answering.
- Tests assert that a generated session id passes the validator that consumes
  it, and that the old format would still be rejected.

---

## Version 3.57.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Added

**A copy-paste reinstall command under every firewall, bound to that firewall.**

```
fetch -o - https://manager.example/downloads/plugins/install_opnmanager_agent.sh \
  | env OPNMGR_BASE_URL=https://manager.example \
        OPNMGR_HARDWARE_ID=188c37cbdaf5896d681581be47ae8b08 sh
```

When an agent stops, the recovery is someone at that firewall's console. Twice
this week that meant composing the installer invocation from memory.

**Why it carries the hardware id.** A generic command has a worse failure than
being wrong. A firewall that has lost its `/usr/local/etc` files - a rebuilt box -
would generate a fresh identity and enrol as a *new* record, silently abandoning
its history, alerts and backups while the install reports success. With the id,
it rejoins as itself.

- **The installer accepts `OPNMGR_HARDWARE_ID` and seeds it only when the
  firewall has none.** An id already present is never overwritten; the installer
  says so and carries on. That is what makes the command safe to run on a healthy
  firewall - it reinstalls the agent and leaves identity, credentials and
  configuration untouched.
- A malformed id is refused rather than written, and a seeded id file is `0600`.
- A firewall with no hardware id recorded is called out on the page, rather than
  quietly given a command that cannot bind it.
- Copying falls back to `execCommand` where `navigator.clipboard` is unavailable,
  which is over plain http - often exactly where a broken fleet is being worked
  on.

### Added

- `tests/agent_reinstall_command_test.php` - twenty-one assertions, including
  that the id write sits in the `else` branch of the existence test, and that the
  installer still removes neither the hardware id nor the stored credentials.

---

## Version 3.56.1
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Fixed

**The test that should have caught the `activity_log` 500 was skipping it by design.**

```php
if (!isset($schema[$t])) { continue; }          // table not modelled here
```

A table the schema does not have is not unmodelled - it is a statement that
cannot run. Both files that wrote to `activity_log` were scanned by this test and
passed it. The 500 was found by clicking the button.

- It now fails when an INSERT or UPDATE names a table the schema lacks, allowing
  only genuine temporary tables. Verified by reintroducing the `activity_log`
  insert and confirming the test caught it.
- The UPDATE pattern is case-insensitive and was matching English: *"Update ring
  set to 'canary'"* in a log message read as `UPDATE ring SET`. It now requires
  an actual assignment in the SET clause.

---

## Version 3.56.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Found

**The Repair Agent button would have installed the wrong agent.**

Reported as a 403, then - once the token was sent - as a 500. Behind those were
three defects, in increasing order of seriousness.

**It wrote to a table that does not exist.**

```
PHP Fatal error: Uncaught PDOException: SQLSTATE[42S02]:
Base table or view not found: 1146 Table 'opnsense_fw.activity_log' doesn't exist
```

`activity_log` appears in no schema and no migration. Every request that got as
far as succeeding died on the last line, *after* the repair had been launched.
`api/ssh_install_agent.php` carried the identical line.

**Its connectivity test passed on its own failure.**

```sh
if sudo -u www-data ssh ... 'echo "Connected"' 2>&1 | grep -q "Connected"; then
```

The script ran `sudo -u www-data` while already running as www-data, which no
sudoers rule permits. sudo's denial message *quotes the command it refused* - and
that command contains `echo "Connected"` - so with stderr folded into the stream,
`grep` matched the text of its own failure:

```
Sorry, user www-data is not allowed to execute '/usr/bin/ssh ... echo "Connected"' ...
2026-09-17 12:24:51 [SUCCESS] SSH connection successful
```

Every `[SUCCESS] SSH connection successful` this ever logged is worthless,
including the one written against a firewall today. Nothing had connected.

**And the payload was the legacy agent.**

It downloaded `downloads/tunnel_agent.sh` - the standalone agent, last modified
October 2025 - and added a cron entry running it every two minutes. On a fleet
running the 1.6.x plugin agent that is not a repair; it is a second, obsolete
agent checking in beside the real one. The only reason it never happened is that
sudo blocked the transfer.

### Fixed

- Both endpoints record to `audit_log`, the table this project actually keeps.
- The repair runs **the same installer as every other install path**, over a
  single SSH command. No `scp`, no temp file on either side, nothing that can go
  stale between here and the firewall.
- No `sudo` to the user the script already runs as.
- stderr goes to the log, never into the stream being matched, and the success
  marker is matched as a whole line.

### Changed

- **The version label moved to the page header, beside the brand.** It rendered
  correctly in the dashboard KPI strip and was still missed: small, muted, and to
  the right of a tile grid that wraps. The top of the page means the top of the
  page.

### Added

- `tests/agent_repair_test.php` - eighteen assertions covering all three
  defects, run against code with comments stripped so the fix's own account of
  what it replaced does not trip them.

---

## Version 3.55.1
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Changed

- **The dashboard version chip shows the application version only.**

  ```
  v3.55.1
  ```

  The agent version was added beside it in 3.55.0 on the reasoning that it
  decides what firewalls are offered. That is true, but it belongs to the rollout
  surface - `scripts/agent_rollout.php` already reports it with the stage and the
  firewalls behind it, which is the context that makes the number mean anything.
  The dashboard header is not that context.

---

## Version 3.55.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Added

**The dashboard states its own version.**

In the top toolbar, beside the refresh control:

```
v3.55.0 · agent 1.6.7
```

Two numbers, because they answer different questions. The application version is
what is running here; the agent version is what the manager publishes, and since
3.51.0 it is what every firewall is offered once a release is promoted. Finding
either one meant reading a file on the server.

The chip links to the updates page, and its tooltip carries the release date.

### Fixed

- **`APP_VERSION_DATE` had been left at `2026-09-16` through four releases.**
  Each bump updated `APP_VERSION_NAME` and not the date beside it, and nothing
  caught it because nothing displayed it. It is in the dashboard tooltip now, and
  a test fails if it falls behind the newest changelog entry.

---

## Version 3.54.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Fixed

**Buttons that had never worked, failing where only the browser could see it.**

Reported from the console:

```
/api/repair_agent_ssh.php:1  Failed to load resource: the server responded with a status of 403
```

The Repair Agent button posted `firewall_id` and nothing else, so `csrf_verify()`
refused it. Reset Agent, next to it, was broken differently and worse: it read
its token from an element that does not exist on that page -

```js
'X-CSRF-Token': document.querySelector('[name="csrf_token"]').value
```

The only hidden input there is `name="csrf"`, so `querySelector` returned `null`
and `.value` threw before any request was made.

Neither was a one-off. **Twenty-two more POSTs to CSRF-protected endpoints sent
no token**, across seven pages: the firewall page (agent update, enrollment key,
speedtest, both SSH key operations), the admin queue (all seven actions), alerts,
logs, network tools, dev features and settings. Six of those pages had no token
available to JavaScript at all.

- **JSON callers now send `X-CSRF-Token`.** A JSON body never populates `$_POST`,
  so a token placed there reaches nothing. Every one of these endpoints already
  accepted the header.
- Pages that had no token in scope now define one from `csrf_token()`.

### Added

- `tests/csrf_callers_test.php` scans every page for POSTs to endpoints that
  verify CSRF and fails if one carries no token.

  Nothing caught any of this because **the failure is invisible from the
  server's side**: a refused POST looks exactly like an attack being blocked,
  which is what `csrf_verify()` is for. There is no error log, no alert, no
  failed job - only a console message in whoever's browser happened to click the
  button.

---

## Version 3.53.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Fixed

**A CLI-initiated audit entry never said who acted.**

The rollout entries added in 3.52.0 showed it immediately:

```
actor_type: system
  username: NULL
   message: agent 1.6.7 promoted to stage 'fleet' (was 'held' for 1.6.7); reaches 1 firewall(s)
```

The log recorded what had been done and to what, but nobody was attached to it.
For a promotion that releases an agent to the whole fleet, *who* is most of the
point.

```
actor_type: system
  username: administrator
   message: agent 1.6.7 promoted to stage 'fleet' ...
```

- **`audit_log()` falls back to the operating system user when there is no
  session**, so every CLI call site gains this rather than only the one that
  prompted it. A web request still resolves its actor from the session exactly as
  before.
- **`actor_type` stays `system`.** It is an `ENUM('user','agent','system',
  'anonymous')` and a CLI operator is not a portal user with a `user_id`. The
  audit page already prefers `username` over `actor_type` when one is set, so
  filling in the name was enough and needed no migration.
- **Under sudo, the entry names the person and what they ran as** -
  `administrator (sudo root)` - rather than recording a fleet-wide release as
  `root`. Truncated to the `varchar(64)` the column allows.

### Added

- Eight assertions in `tests/settings_audit_test.php`, including running the
  resolver under a simulated sudo invocation.

---

## Version 3.52.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Added

**Agent rollout stage changes are written to the audit log.**

Promoting is the act that lets a release reach firewalls. Until 3.51.0 it
happened implicitly on publish, with no record anywhere of who released what to
whom - the only way to know an agent version had gone out was to notice the
version change on a firewall afterwards.

```
agent 1.6.7 promoted to stage 'fleet' (was 'held' for 1.6.7); reaches 1 firewall(s)
```

```json
{
    "version": "1.6.7",
    "stage": "fleet",
    "previous_stage": "held",
    "previous_version": "1.6.7",
    "effective_before": "held",
    "reaches": 1
}
```

- **The entry records the transition, not the destination.** Previous stage,
  previous version, and the stage that was actually in effect, because "promoted
  to fleet" alone does not say what changed.
- **It records how many firewalls the promotion reaches**, counted before the
  write. That is the question worth asking of the log later: not which stage was
  chosen, but who it opened the update to.
- **Pilot changes are audited** as `agent.rollout.pilot`, naming the firewalls.
  At stage `pilot` that setting is what decides which firewalls a release
  reaches, so it belongs in the same trail.
- **A rejected stage and a failed settings write are audited as failures.** A
  refused promotion is worth a record too.
- Ten further assertions in `tests/agent_rollout_test.php`.

---

## Version 3.51.0
**Released**: September 17, 2026 | **Agent**: v1.6.7

### Found

**Publishing an agent version was deploying it.**

There was no step between the two. Syncing `AGENT_VERSION` to production made the
server advertise it, and every firewall fetched and installed it on its next
check-in:

```
19:24:36  POST /agent_checkin.php               200  642    <- 1.6.7 advertised
19:24:36  GET  install_opnmanager_agent.sh      200  9616
19:24:36  GET  os-opnmanager-agent-1.6.7.tar.gz 200  33599
```

About two minutes from publish to installed, fleet-wide. So "release the agent"
and "change every firewall right now" were the same action, with no way to do the
first without the second. It fired twice on 2026-09-16: 1.6.6 installed itself on
fw48 unprompted, and 1.6.7 did the same while the revert was being typed - that
download had completed 45 seconds earlier.

### Added

- **A rollout stage** - `held`, `pilot` or `fleet` - consulted by
  `agent_checkin.php` before an update is offered. Holding suppresses
  `agent_update_available`, the field the agent acts on, so a held version is
  never installed.
- **`scripts/agent_rollout.php`** shows what is held and who is behind it, marks
  pilot firewalls, and promotes a version. It reports by default and moves only
  with `--apply`, printing which firewalls a promotion would reach first:

  ```
  $ php scripts/agent_rollout.php
  Published agent version : 1.6.7
  Rollout stage           : held
    stored stage 'held' was promoted for (no version), so 1.6.7 is held.
    Publishing does not deploy: promote this version by name to release it.

  1 firewall(s) behind 1.6.7:
    held   fw51   edge-fw.example.net      1.6.3
  ```

- **`firewalls.agent_rollout_pilot`**, defaulting to 0. Stage `pilot` with nobody
  marked offers the update to nobody rather than everybody: the failure mode has
  to be the conservative one.
- `database/migrations/0021_staged_agent_rollout.sql`, defaulting to held with no
  version promoted, so an installation upgrading into this gets the gate closed.
- `tests/agent_rollout_test.php`.

### Changed

- **The stage is bound to a version, not left as a standing mode.**
  `agent_rollout_stage` applies only to `agent_rollout_version`. When a newer
  version is published the stored stage no longer matches it, and the new version
  is held.

  This is the part that matters. A plain on/off flag would sit at `fleet` after
  the first release and deploy every release after that on publish - the original
  behaviour, one forgotten setting away. Binding the stage to a version makes the
  safe state the one you get by forgetting, and makes promoting a release a
  deliberate act naming what it promotes.

- **Holding an update does not hide it.** The check-in response carries
  `agent_update_held` and the stage, because suppressing the offer must not trade
  one silent surprise for another.
- An unrecognised stage degrades to `held`, so a typo in a setting cannot release
  to the fleet.
- `scripts/build_agent_package.sh` prints the promote step after a build, so the
  gate is discoverable at the moment it matters.

---

## Version 3.50.0
**Released**: September 16, 2026 | **Agent**: v1.6.7

### Fixed

**`tail` on the agent log returned script text instead of what the agent was doing.**

Found while verifying the 1.6.6 watchdog. The check asked for the last twelve log
lines and got back the verification script itself:

```
--- last 12 agent log lines ---
ps -o pid,command -ax | grep "daemon: /usr/bin/true" | grep -v grep
pkill -f "daemon: /usr/bin/true" 2>/dev/null
rm -f /tmp/opnmgr-probe.pid
...
```

The agent logged the full body of every queued command, raw:

```sh
log_message "Executing command $cmd_id: $cmd_data"
```

A scripted command - the nightly backup, an install, any of the probes in
`scripts/` - therefore wrote dozens of unprefixed lines into the log that read
like entries and were not. The installer's output was appended into the same
file on top of that.

This was not only cosmetic. **The watchdog decides whether the agent is healthy
by grepping this log** for a recent successful check-in, so a logged command body
could push real entries out of its window or contribute a matching line of its
own. Command bodies can also carry credentials, and the command's result is
reported to the manager regardless, which is where it belongs.

- **`log_message()` collapses newlines, carriage returns and tabs**, so one call
  is exactly one line whatever it is handed. That invariant, rather than the
  discipline of each call site, is what makes the log safe to grep.
- **`command_summary()`** logs a bounded description in place of the body - line
  count, byte count, and a 100 character excerpt. A 50KB single-line command is
  still one bounded entry.
- **Update transcripts moved to `/var/log/opnmanager_agent_update.log`**, rotated
  on the same 10MB cap, with a one-line pointer left in the agent log. Installer
  output was burying the agent's own entries at the moment they mattered most.
- **The agent self-update path no longer discards its output.** That is the path
  that performs an actual fleet upgrade, and it wrote nothing anywhere: when
  1.6.6 installed itself on fw48 the only evidence was the version changing in a
  later check-in.

### Added

- `tests/agent_log_hygiene_test.php` extracts the agent's own logging functions
  and runs them against a realistic multi-line command, asserting that three
  calls produce three lines, that every line carries a timestamp prefix, that a
  watchdog-style grep still finds both check-ins either side of a logged command,
  and that the body never reaches the log verbatim.

---

## Version 3.49.0
**Released**: September 16, 2026 | **Agent**: v1.6.6

### Found

**Every way the agent could stop was permanent.**

The agent's self-update path has always ended like this:

```
log_message "Restarting to use new version..."
# Clean up PID file and exit - let rc.d restart us
rm -f "$PID_FILE"
exit 0
```

rc.d did not restart it. It launched the agent with `daemon -p ... -f`, without
`-r`, so daemon(8) forked the agent and exited. There was no supervisor. The
comment described an arrangement that did not exist.

`watchdog.sh` was written for exactly this case. It has shipped in every package
since it was written and has never run on a single firewall. The only thing that
ever asked for its cron entry was a comment in its own header:

```
# Run this from cron every 5 minutes: */5 * * * * .../watchdog.sh
```

Nothing read that comment. The installer copied the file and scheduled nothing.

So an agent that exited stayed exited, and the only recovery was console access
to a firewall whose entire purpose is not needing any. On 2026-09-16 fw51
stopped at 12:02:40 after a clean run of 200-response check-ins and stayed down.
fw48 had done the same two days earlier and came back only when a queued
reinstall finally ran, twelve hours after it was sent. Neither firewall needed a
fix on the firewall. Both needed something to notice.

### Fixed

- **daemon(8) supervises the agent.** `daemon -r -R 15` restarts it after a
  crash or a self-update, which is what the agent's own comment has always
  claimed. The 15 second delay keeps a persistently failing start to four
  restarts a minute rather than a hot loop.
- **Stopping kills the supervisor first.** Killing only the agent is precisely
  the event the supervisor reacts to, so `service opnmanager_agent stop` would
  otherwise be undone within seconds. The supervisor's pid is recorded
  separately with `-P`.
- **The installer schedules the watchdog**, every 5 minutes, idempotently, and
  the uninstaller removes it. It goes in root's crontab rather than
  `/etc/crontab`, because OPNsense regenerates that from `config.xml` on every
  configuration apply and would silently drop the entry.
- **The watchdog's health test was wrong**, which did not matter while it never
  ran and matters now. It asked whether a successful check-in appeared in the
  last 20 log lines - something a busy but perfectly healthy agent fails. Every
  five minutes, that verdict would restart a working agent forever. It now
  measures the age of the last successful check-in against five check-in
  intervals with a 15 minute floor: the agent backs off up to 300s per check-in
  on errors, so a firewall that has merely lost its uplink must not be restarted
  in a loop. A deliberately disabled agent, which logs no check-ins on purpose,
  is left alone.
- **The installer restarted the agent only if it was already running** - the one
  case that needed no help. It now restarts unconditionally, so a reinstall
  recovers a dead agent. The restart is detached and delayed by 25 seconds
  because this script usually runs as a command dispatched by the agent itself,
  and restarting synchronously kills the process that has to report the result.

### Changed

- A disabled or unconfigured agent now waits and re-reads its configuration
  instead of exiting. Under supervision, exiting would mean a restart every 15
  seconds; on the old unsupervised setup it meant that enabling the agent in the
  GUI still required a manual service start, because the process that would have
  noticed had already exited.

### Added

- `tests/agent_supervision_test.php` reads the shipped scripts and asserts all
  three links in the chain exist: the supervisor restarts, the watchdog is
  scheduled, and the package contains the watchdog that the cron entry points
  at.

---

## Version 3.48.0
**Released**: September 16, 2026 | **Agent**: v1.6.5

### Fixed

**Two scheduled jobs stopped running on 2026-09-13 and nothing said so for three days.**
Their crontab lines redirect output into a file under `/var/log`. After a rotation the
user running them could no longer create that file, so every cycle cron started a shell,
the shell failed on the redirect, and the PHP never ran:

```
2026-09-16  syslog:  (administrator) CMD (php .../monitor_agent_health.php >> /var/log/agent_health.log 2>&1)
            file:    /var/log/agent_health.log — does not exist
            last run: 2026-09-13
```

cron reported success, because the shell it started exited. `monitor_agent_health.php` is
the only thing that maintains `firewalls.status`, so a firewall that had been silent since
noon still read `online` six hours later, and `api/schedule_speedtest.php` — which selects
on that column — kept queueing work for it.

**The registry only knew the six jobs someone listed.** 3.32.0 gave every cron entrypoint
a way to report its start, outcome and duration, and wired up the six that were known
then. The crontab carries fourteen. The other eight — including both jobs that died —
reported nothing, appeared on no page, and had no state that could look wrong.

**A job dead for days displayed as "Running".** The Scheduled Jobs page read the recorded
status before the age of the last run. A job killed mid-run, or whose host rebooted,
leaves `running` behind permanently; that is the exact state a stopped job is most likely
to be in, and it rendered as a blue "in progress" badge forever.

### Added

- **`job.stale` alerts.** The scheduled jobs are what detects everything else, so their own
  silence now raises an incident like any other fault, and resolves when the job reports a
  run. A job is watched only from its first recorded run: this application does not own the
  crontab and cannot know which jobs an operator chose to schedule, so an unscheduled job
  stays quiet rather than alerting forever.
- **The remaining eight entrypoints report themselves** — `nightly_backups`,
  `monitor_agent_health`, `auto_reset_stale_agents`, `tunnel_health_monitor`,
  `ssh_access_cleanup`, `nginx_tunnel_cleanup`, `schedule_speedtest` and `run_auto_scans`.
  For the two scripts that are also operator tools, only the `cleanup` subcommand counts as
  a scheduled run; for `api/schedule_speedtest.php`, only a CLI invocation does.
- **`cron_jobs_overdue()`**, and 15 assertions in `tests/scheduled_jobs_test.php` covering
  the arming rule, the two-cycle tolerance, a row stuck at `running`, the exact shape of
  this outage, and that every name an entrypoint reports is registered by a migration —
  a job reporting a name no row carries writes its status to nothing.

### Known limitation

The alert evaluator is itself a scheduled job. It reports that the others have stopped; it
cannot report its own death. Watching that needs something outside this application.

---

## Version 3.47.0
**Released**: September 16, 2026 | **Agent**: v1.6.5

### Fixed

**A command waiting for an offline firewall is not a stuck command.** The hourly sweep
failed anything pending for more than an hour. Against a live firewall that is right — it
should have been collected at the next check-in, so an hour means something went wrong.
Against a firewall that is down it is wrong twice over: the command is not stuck, it is
waiting, and the thing most likely to be queued for a firewall that has gone quiet is the
instruction that would bring it back.

That happened on 2026-09-15. A firewall lost its agent during the 1.6.4 rollout, the
recovery install sat pending, and the sweep failed it at the one hour mark. Had the
firewall returned after that it would have rejoined still running the broken agent, with
nothing queued to fix it, and the recovery would have looked like it simply did not work.

The one-hour rule now applies only to firewalls that have checked in within the last
fifteen minutes. Commands for an offline firewall are held.

**An agent install can never report its own result.** It stops the agent, unpacks, and
starts it again — the process executing the command is killed partway through. That is
the same property as a reboot, and reboots have been exempt from redelivery since 3.20.0.
Agent installs were not. The command sat in `sent`, the ten-minute sweep returned it to
`pending`, and the firewall reinstalled its agent again:

```
one firewall, 2026-09-15 — install → sent → (no result) → pending → install → …
```

`install_opnmanager_agent.sh`, `pkg install os-opnmanager-agent` and
`opnmanager_agent restart` now join the reboot family in both the SQL sweep and the PHP
settler.

**The README's Agent row was the one version reference CI did not check.** The
compatibility table's Application row was covered in 3.31.0 after it drifted; the Agent
row one line below it was not, and it sat at v1.6.2 while v1.6.5 was published — three
releases, in the same paragraph that claims "no reference in the tree can drift out of
step."

### Added

- **A seven-day absolute cap on pending commands.** Long enough for any recovery, short
  enough that a decommissioned firewall does not collect a backlog. Without it, holding
  commands for offline firewalls would hold them forever.
- **`tests/command_sweep_test.php`** (11 assertions, in CI), and three more in the retry
  suite asserting that `agent_unacknowledgeable_command_sql()` and
  `agent_command_is_unacknowledgeable()` exempt the same commands. The sweep and the
  settler disagreeing about a single command is exactly how the loop began.

---

## Version 3.46.0
**Released**: September 15, 2026 | **Agent**: v1.6.5

### Added

**The agent signs its requests.** The server has verified HMAC-SHA256 signatures since
3.12.0 — freshness window, nonce replay rejection, per-firewall ratchet, three policy
modes — and has been handing every agent its signing secret and the canonical string with
the note *"Sign requests once supported."* No agent release ever did. Until now TLS was
the only thing protecting command delivery, and anyone holding a firewall's `hardware_id`
and `api_key` could impersonate it.

The agent also **adopts the credentials the server has been sending it all along**. It
previously authenticated with `hardware_id` alone — a value derived from the hardware,
not a secret. It now stores the key and secret at `0600` and presents the key on every
request.

**Credentials are adopted before they are used.** The first check-in after an upgrade
sends nothing new and stores the response; every check-in after that is signed. An agent
never sends a signature it cannot yet compute — which matters, because `compatibility`
mode verifies a signature *whenever one is present*, so a malformed one refuses the
check-in and the firewall goes quiet.

### Fixed

**1.6.4 converted only the check-in, and that was not enough.** Presenting the api_key
*ratchets* it: from the first request that carries it, the server requires it on **every**
endpoint for that firewall. The agent has three POST sites, and command results and
speedtest results still sent `hardware_id` alone — so they were rejected as
`api_key_missing` and the queue filled with commands stuck at `sent`. The audit log caught
it in two consecutive lines:

```
21:34:29  agent.credentials.confirmed   key authentication is now mandatory for this firewall
21:34:30  agent.auth.failed             api_key_missing
```

This was found **on one firewall during a staged rollout**, before the fleet was ever
offered the update. Had 1.6.4 been advertised, both firewalls would have lost command
result reporting, and the fix would have had to travel through the channel that was
broken.

1.6.5 routes all three POSTs through a single credentialed helper. **No raw
`curl … -X POST` remains in the agent**, and the suite asserts that, so a new endpoint
cannot be added without credentials by omission — which is precisely how this happened.

### Added

- **`tests/agent_request_signing_test.php`** (17 assertions, in CI). It does not inspect
  the shell for plausible-looking code: it extracts the agent's own functions, runs them,
  and checks the result against the server's computation. Covers that no signature is
  produced before credentials exist, that the secret is written unreadable to others, that
  each request gets a fresh nonce (a repeated one is rejected as a replay, refusing the
  agent), and that no POST bypasses the helper.

### Changed

- **The 3.43.0 assertion that no released agent could sign failed the moment 1.6.4 was
  built** — which is exactly what it was written for. It recorded a premise and demanded
  the premise be revisited when it changed. The assertion and the banner wording, which
  said signing was "server-side only", were updated together.

---

## Version 3.45.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

> **Nothing is deleted by this release.** The pruner reports unless you pass `--apply`,
> and it is not in any crontab. On the maintainer's installation it reports **933,672
> rows** older than 90 days — about 75% of the database.

### Found

**Nothing had ever pruned the tables that grow forever.** After nine months of watching
two firewalls, four tables were 96% of a 174 MB database:

| Table | Rows | Size |
|---|---:|---:|
| `system_logs` | 404,516 | 80.6 MB |
| `firewall_traffic_stats` | 299,045 | 34.6 MB |
| `firewall_system_stats` | 323,294 | 28.1 MB |
| `firewall_latency` | 324,265 | 19.0 MB |

That is roughly 1,800 rows per firewall per day with no upper bound. For a tool positioned
at fleets it is the wrong shape — fifty firewalls would add about 33 million rows a year,
and nothing would remove one.

### Fixed

- **`log_retention_days` did nothing.** It sat at `90` with no code reading it. The only
  caller of `cleanup_old_logs()` is a manual endpoint that passes a **hardcoded 30** and
  is in no crontab — so logs were pruned when somebody remembered to click something, at
  a retention nobody had chosen.

  That is the fourth setting found this session that stored an intention and ignored it,
  after `users.is_active`, `require_mfa_for_admins`, and two-factor enforcement itself.

### Added

- **`cron/prune_telemetry.php`.** Applies retention to all four tables, honouring
  `log_retention_days` and a new `telemetry_retention_days` (default 90, clamped to
  7–3650 so a stray `0` cannot empty them).

  **Reports by default, deletes only with `--apply`.** The first run on an established
  installation removes hundreds of thousands of rows; that should be a decision, not a
  surprise.

  **Deletes run in 5,000-row chunks with a pause between them.** A single `DELETE` of that
  size holds locks long enough to stall the agent check-ins that write to these same
  tables every two minutes. Verified on a throwaway copy of the real data: one chunk
  removed exactly 5,000 rows and left everything inside the retention window untouched.

### Changed

- **The job is registered but deliberately not scheduled**, and carries no expected
  interval, so the Scheduled Jobs page will not flag it overdue for an operator who has
  chosen not to run it. Adding it to cron is a decision about deleting history.

### Added

- **`tests/telemetry_retention_test.php`** (19 assertions, in CI). Table coverage,
  report-before-delete, clamped retention, chunking and the pause, run reporting, and that
  the migration never overwrites a retention an operator has already set.

### Note

The injection guard added in 3.44.0 failed this release on its author's own new file:
`prune_telemetry.php` interpolates a table name into `SELECT COUNT(*) FROM \`{$table}\``.
The value comes from a hardcoded map four lines above it, so it is safe and was added to
the reviewed allowlist with that reason — which is the workflow the allowlist exists for.
Worth recording that the guard caught the next thing written after it, rather than waiting
for a stranger.

---

## Version 3.44.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

This release fixes nothing. Two audits came back clean, and the result is pinned so it
stays that way.

### Audited

- **SQL injection — none.** Every query reaching user input uses a prepared statement
  with placeholders. Five places build a query by interpolation, and each was read
  individually: `LIMIT {$limit}` where `$limit` is `int`-typed and clamped to 1..200; two
  `{$where}` fragments that are ternaries between two literal strings; and table and
  column names from hardcoded call sites in two scripts. None takes a value from a
  request.

- **Stored cross-site scripting from the fleet — none.** This is the one worth checking
  carefully: a firewall's check-in payload is *not* trusted input. The box belongs to a
  customer, it may be compromised, and what it reports — WAN addresses, interface names,
  OPNsense version, uptime — is rendered in an administrator's browser. Every
  agent-supplied field is escaped wherever it appears. The two lines that looked like
  exceptions were `about.php` rendering the in-app changelog array and `generate_pdf.php`
  rendering `platform_versions`; neither is agent data, and both happen to use a key named
  `version`.

### Added

- **`tests/injection_guard_test.php`** (6 assertions, in CI). Both properties hold today
  and are the kind that get lost one line at a time.

  The interpolation allowlist names the five reviewed files explicitly rather than
  matching a pattern, so removing an entry costs nothing and adding one is a decision
  somebody has to make deliberately. Each half also asserts it examined a plausible number
  of candidates, so neither can pass by scanning nothing.

  Verified by planting a vulnerable file of each kind — a `query()` with a raw `$_GET`
  value, and an `echo $firewall['wan_ip']` — and confirming both halves fail.

---

## Version 3.43.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

### Found

**Agent request signing has a complete server and no client.**

The manager verifies HMAC-SHA256 signatures over a canonical
`METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(BODY)`, enforces a freshness window, rejects
replayed nonces, ratchets each firewall once it has proven it can sign, and offers three
fleet-wide policy modes. The check-in response hands each agent its signing secret *and
the canonical string to sign*, annotated **"Sign requests once supported."**

It never was. No agent release contains a line of signing code — the agent does not store
the `api_secret` it is sent, computes no HMAC, and sends no `X-OPNMGR-Signature` header.
`agent_signing_supported` is `0` for every firewall because no agent has ever produced a
signature.

So today the only thing protecting command delivery is TLS. Anyone holding a firewall's
`hardware_id` and `api_key` can impersonate it, and signing — which exists precisely to
prevent that — is inert.

### Security

- **`agent_auth_mode = require_signed` is a trap.** It reads as the hardened option and
  would refuse **every check-in in the fleet**. It has no UI, so it can only be set by
  someone who went looking for it in the database — exactly the person most likely to
  choose it.

  The interface now warns, on every administrative page, when the configured policy
  cannot be satisfied by the agents actually deployed: which setting, how many firewalls
  are affected, that no agent implements signing, and the exact way back.

### Changed

- **The policy is reported, never overridden.** Quietly downgrading a security setting is
  the failure this codebase has been full of, and the fix for it is not another instance
  of it. A refused fleet is survivable and reversible; a control that pretends to be on is
  not. The interface keeps working while agents are refused, which is what makes the
  banner a viable route back.

### Fixed

- **`tests/undefined_functions_test.php` and `tests/endpoint_authz_test.php` enumerated
  tracked files only**, so a new file's definitions were invisible until committed — the
  same blind spot fixed in the identity guard in 3.30.1. It surfaced here as a false
  failure against a file added minutes earlier. Both now scan tracked and new files
  together.

### Added

- **`tests/agent_signing_test.php`** (17 assertions, in CI). Pins that no released agent
  signs — with a note to update the assertion rather than delete it if one ever does —
  that the policy is not silently downgraded, the satisfiability rule for each mode
  including an empty fleet, and that the banner names the setting and gives the remedy.

---

## Version 3.42.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

### Security

- **A failed restore left the configuration on the firewall.** The generated script runs
  under `set -e`, so a non-zero exit from `configctl` ended it *at that line* — and the
  `rm -f "$TMP"` sat below it, along with the error message. The file left behind is a
  complete OPNsense configuration: user password hashes, IPsec pre-shared keys, RADIUS
  secrets, sitting in `/tmp`.

  Cleanup is a `trap` on `EXIT HUP INT TERM` now, which covers every path out — the fetch
  failing, the sanity check rejecting the file, `configctl` failing, or the script being
  killed.

### Fixed

- **A failed restore explained nothing.** Same cause: the `ERROR: restore failed` message
  was below the line the script died on, so the operator saw a bare non-zero exit.

- **The real exit code is preserved.** Worth recording because my first fix was wrong:
  `if ! configctl ...; then RC=$?` captures the *negated test result*, so a restore that
  failed with 3 reported 1. The new suite caught it on the first run. `set -e` is now
  lifted for exactly that call.

- **Missing agent credentials produced silence.** `HW=$(cat ...)` under `set -e` exits
  when the file is absent, so on a firewall whose agent credentials are missing the script
  stopped at the first line with no output whatsoever. It now says what is wrong.

### Added

- **`tests/config_restore_test.php`** (13 assertions, in CI). Runs the generated script
  with `curl` and `configctl` replaced by stubs: a successful restore exits 0, reports
  success and leaves nothing behind; a failing one propagates the real exit code, says
  why, and leaves nothing behind; a fetched file that is not a configuration is refused
  without `configctl` ever being reached.

  Restore has **never been performed** on this installation — `audit_log` holds no restore
  entries at all — so this script had never been executed by anything before now. Verified
  to fail against the pre-fix version.

### Verified

**The backups themselves are sound**, which is worth stating plainly. They are stored at
`/var/lib/opnmgr/backups/`, outside the web root, mode `0640` owned by the web user.
Checksums and sizes match the database for every file checked, each parses as XML with an
`<opnsense>` root, and `validate_backup_upload()` genuinely parses the document with
external entities disabled rather than just checking the file is non-empty. Both firewalls
have current backups with no gaps.

---

## Version 3.41.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

> **This changes nothing until you enable it.** `require_mfa_for_admins` remains `0`.
> Turning it on now does what it says; before this release it did nothing at all.

### Security

- **`require_mfa_for_admins` required nothing.** The setting has been in the settings
  table with no line of code reading it. An operator who turned it on got a stored `1`
  and no change in behaviour.

  That is the third setting found this way — after `users.is_active` in 3.37.0, and
  two-factor enforcement itself in 3.35.0, where `login()` never read `totp_secret` at
  all. A security control that stores your intention and ignores it is worse than one
  that is absent, because you stop looking.

### Fixed

- **With the setting on, an administrator without a second factor is sent to enrol**, and
  the rest of the interface is unavailable until they do. **Enrolment rather than
  refusal** is the whole design constraint: a setting that applies to administrators must
  not be able to strand the administrator who turned it on. `twofactor_setup.php`,
  `verify2fa.php`, `login.php` and `logout.php` stay reachable.

- **Evaluated on every authenticated request**, not only at login, so enabling it applies
  to sessions that are already open rather than waiting for everyone to sign in again.

- **API callers get a 403 with JSON** explaining the requirement, rather than a redirect
  to an HTML page that a fetch() would render as a confusing success.

- **A settings or database error leaves administrators in**, and the requirement
  reasserts on the next request. Failing closed here would strand everyone on a transient
  read error.

### Note

`raw_command_admin_only` is also read by nothing, and it is **left alone deliberately**.
`api/queue_command.php` already requires an administrator unconditionally, so the
stricter behaviour is what happens regardless; wiring the setting up could only ever
loosen a restriction that is currently absolute. Recorded here rather than silently
implemented.

### Added

- **`tests/mfa_requirement_test.php`** (13 assertions, in CI). The role scope, the
  already-enrolled case, every escape hatch by name, the JSON branch for API callers, and
  the fail-open behaviour on a database error. Verified to fail when the enforcement is
  removed.

### Verified

Tested against a running server with the setting on: every page redirects an un-enrolled
administrator to enrolment, the enrolment page and logout stay open, and an API call
returns the 403 JSON. The setting was returned to `0` afterwards and confirmed.

---

## Version 3.40.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

### Fixed

- **Two editors for one set of mail settings.** `settings.php` carried an SMTP modal that
  **nothing ever opened** — no code anywhere referenced `#smtpModal` — behind a handler
  that saved host, port, username, password and encryption but *not* the From address or
  From name, which are fields the alert sender actually reads.

  That duplication is how the two drifted: `settings.php` ended up printing the decrypted
  password into the page and wiping it on a blank save (both fixed in 3.36.0), while
  `smtp_settings.php` had always handled both correctly. The dead modal and its handler
  are gone. `smtp_settings.php` is the editor, reachable from the SMTP card in Settings,
  and it saves all seven fields — verified by round-tripping every one of them and
  confirming a blank password leaves the stored credential untouched.

- **The Settings SMTP card said only "Email server".** It named no server, so a manager
  pointed at a mail provider nobody had chosen looked identical to one correctly
  configured. The card now shows the host, the username, and whether delivery is actually
  working — the last from the same signal that raises the delivery banner.

### Changed

- **Placeholders no longer name a mail provider.** Every SMTP field hinted at Gmail —
  `smtp.gmail.com`, `your-email@gmail.com`, `noreply@yourdomain.com`. A placeholder reads
  as a recommendation, and these made a wrongly configured installation look deliberate.

### Added

- **`tests/smtp_settings_test.php`** (16 assertions, in CI). One editor must save all
  seven fields; `settings.php` must save none of them; the dead modal must stay gone; the
  card must show host and delivery state; and no placeholder may name a provider.
  Verified to fail when the modal is put back.

---

## Version 3.39.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

### Security

Four state-changing paths accepted a cross-site request. All four sat behind a valid
session, so they needed an operator to load an attacker's page while logged in — not a
remote hole, but each removes or redirects a protection:

- **`twofactor_setup.php` accepted `disable_2fa` with no token.** An operator who loaded
  the wrong page had their second factor stripped, silently, from a form they never saw —
  and 3.35.0 had just made that second factor real for the first time.
- **`alerts.php` accepted new notification settings with no token.** Redirecting alerts
  to an address of the attacker's choosing, or switching them off entirely, was one
  cross-site request.
- **`api/request_queue.php` queued an arbitrary method, path, headers and body** to be
  proxied at a managed firewall, behind `requireLogin()` alone — no token, no role check.
  It now requires `firewall.manage` and a token.
- **`package_builder.php` rendered a CSRF token, its JavaScript sent one, and the handler
  never looked at it.** A decorative token is worse than none: it reads as protection in
  review, which is exactly how this survived.

### Changed

- **`firewall_edit.php` compared the token by hand** — `$_POST['csrf_token'] !==
  $_SESSION['csrf_token']`. It uses `csrf_verify()` now, which compares with
  `hash_equals()` and is the one implementation the rest of the application uses. A
  second copy is a second thing to get wrong.

### Added

- **CSRF coverage in `tests/endpoint_authz_test.php`.** Any endpoint that writes, is
  reachable by a browser session, and can receive a POST must call `csrf_verify()`.
  Machine-to-machine callers — the agent and enrolment — are excluded, since they carry
  no cookie.

  It accepts **only** `csrf_verify()`. An earlier version of this scan counted
  `csrf_token()` as protection, and that is precisely what hid `package_builder.php`:
  the page mentions CSRF twice and verifies nothing. Verified to fail against each of
  the fixes reverted.

### Verified

Both directions tested against a running server: a POST without a token is refused and
changes nothing, and a POST carrying the rendered token still saves normally.

---

## Version 3.38.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

### Security

- **`api/manage_ssh_keys.php` returned SSH key metadata to anyone.** It gated on
  `check_authentication()` — a function defined nowhere in this codebase — so the
  expression was always false. That broke in two directions at once:

  - **GET was never gated.** The dispatch called the handler regardless of the flag, so
    an unauthenticated request for any `firewall_id` returned that firewall's SSH key
    fingerprints, key types, bit sizes and timestamps. Confirmed against the running
    production server before the fix: **HTTP 200 with key metadata and no session**. No
    private key material was exposed, but it enumerates infrastructure to anyone who can
    reach the server.
  - **POST failed closed.** The same always-false flag returned 401 for every
    `regenerate` and `delete`, so those SSH key actions on the firewall details page have
    never worked.

  Both halves now go through the application's own role checks: reading key metadata
  requires `firewall.view`, changing a key requires `firewall.manage`. Verified after the
  fix: unauthenticated GET is 401, an administrator's GET is 200, a `readonly` role gets
  200 on read and **403 on regenerate**.

- **`api/updates/check.php` and `api/updates/download.php` answered anyone.** Both took an
  `instance_id`, validated nothing, and responded — `download.php` returning file contents
  and SQL statements for the caller to apply. They belong to the multi-instance update
  distribution built alongside the licensing subsystem removed in 3.29.0, and nothing in
  this codebase calls either. A machine-to-machine caller would need a credential of its
  own, which has never existed here, so both now require `system.maintenance` rather than
  being open.

### Added

- **`tests/endpoint_authz_test.php`** (7 assertions, in CI). Every endpoint that touches
  data must authenticate its caller — by session, by the agent mechanism
  (`authenticateAgentRequest()`), or by an enrolment token checked against
  `enrollment_tokens` with an expiry. Comments are stripped before the check, so a file
  that *describes* one of these bugs cannot satisfy its own guard, and the suite asserts
  it examined a plausible number of endpoints so it cannot pass by scanning nothing.
  Verified to fail against the pre-fix code.

---

## Version 3.37.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

### Security

- **`users.is_active` did nothing.** The column has been in the schema all along with no
  line of code reading it. Setting it to `0` looked exactly like disabling an account,
  and the account carried on logging in. There was no control for it in the interface
  either, so the only way to stop someone was to delete them — which also destroys the
  record of what they did.

  It is enforced now, in both places that matter:

  - **At login**, checked *after* password verification, so a wrong password and a
    disabled account are indistinguishable from outside. The refusal is audited.
  - **On sessions already open**, which end within a minute. Without this, "disable this
    user" would have quietly meant "disable them at their next login" — not what anyone
    reaching for it needs. The check runs once a minute per session rather than on every
    request, bounding both the cost and the exposure, and a database blip logs nobody out.

### Added

- **Enable/Disable in user management.** Deleting an account destroys the record of what
  it did; disabling keeps the audit trail and stops the login. Two guards, because this
  is the control that can lock you out of your own installation:

  - you cannot disable your own account;
  - the **last active administrator** is refused, since deactivating it would leave
    nobody able to administer the installation.

  Both the activation and the deactivation are audited.

- **Account status and last sign-in in the user list.** Two admin accounts on the
  maintainer's installation, created a year ago, had never signed in once — and nothing
  in the interface surfaced that.

### Fixed

- **The user listing query selected neither `is_active` nor `last_login`.** Added
  alongside the display, since otherwise both would have rendered as decoration
  regardless of what the database actually held — the same shape of bug as the badge
  this release fixes.

- **`tests/account_status_test.php`** (15 assertions, in CI). Refusal at login, session
  termination, the rate limit, the self and last-admin guards, and that the listing
  selects the columns it displays. Verified to fail against the pre-fix code.

---

## Version 3.36.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

### Security

- **The SMTP password was printed into the page.** `settings.php` rendered the
  *decrypted* credential as the `value` of its password input. `type="password"` hides
  it on screen, but the value still sits in the page source, in the browser's cache, and
  in anything between. `smtp_settings.php` has always declined to echo it back — the two
  dialogs had diverged.

### Fixed

- **Saving the SMTP dialog could silently wipe the password.** `settings.php` treated a
  blank field as "store the empty string" rather than "unchanged", so opening it to edit
  the host or port and saving cleared the credential. `smtp_settings.php` already got
  this right. Nothing recorded the change, so there was no way to see it had happened.

- **Settings changes were never audited.** `save_setting()` was defined twice —
  identically, in `settings.php` and `smtp_settings.php` — and neither recorded anything.
  The `settings` table has no `updated_at`. So `audit_log` held 1,657 entries without a
  single settings change among them, and a straightforward question — *when did the mail
  server configuration last change, and to what?* — had no answer anywhere in the system.

### Added

- **An audit trail for configuration.** `save_setting()` now lives in `inc/secrets.php`
  and records the setting's name with its previous and new value, so a change can be read
  back rather than merely detected. `save_secret_setting()` records that a credential was
  set, replaced or cleared — **the name and the fact, never the value**, because an audit
  trail holding credentials is a second place to steal them from. Auditing never prevents
  the write.

- **`tests/settings_audit_test.php`** (12 assertions, in CI). No page may print a stored
  credential into its form; a blank password field must mean unchanged; changes must be
  audited with their previous value; the credential audit line must never contain the
  credential; and neither page may redefine `save_setting()` privately and bypass the
  trail. Verified to fail against the pre-fix code.

---

## Version 3.35.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

> **If you had 2FA "enabled"**, it was not protecting your account and is now enforced.
> Confirm your authenticator still produces accepted codes before relying on it. No
> account on the maintainer's installation was enrolled, so nobody could be locked out
> by this change.

### Security

- **Two-factor authentication was never asked for.** `login()` verified the password,
  set `$_SESSION['user_id']` and returned success — it never read `totp_secret`. Nothing
  anywhere redirected to `verify2fa.php`; no code path referenced it at all. An account
  whose profile said *"2FA is currently enabled for your account"* was protected by a
  password and nothing else.

  This is the same shape as the lockdown toggles and the scheduled jobs page: a control
  surface reporting a protection it did not have. It is worse here, because the operator
  chose that protection deliberately.

- **And the verification page could not have worked either.** `verify2fa.php` called
  `clear2FA()` on a **correct** code. That function is defined nowhere in the codebase,
  so entering the right number produced a fatal error page, while a wrong number returned
  a tidy "Invalid code". Combined with the enrolment bug fixed earlier (a hex secret
  offered to authenticators as if it were Base32), two-factor has never worked end to end
  in any part: enrol, challenge, or verify.

### Fixed

- **The second factor is now held at login.** An enrolled account gets a pending state
  rather than a session: no `user_id` is set, so `isLoggedIn()` is false and every
  `requireLogin()` page refuses until the code is confirmed. The pending state expires
  after five minutes and is bound to the address that supplied the password, so a stolen
  cookie cannot be completed elsewhere. Promotion regenerates the session id.

  `login()` returns `'2fa'` for this case — truthy, so the caller tests it before the
  success branch. Verified end to end against a real enrolled account: correct password
  redirects to the challenge, the session is *not* authenticated at that point, a wrong
  code is rejected, a correct code promotes and lands on the dashboard. Also verified
  that an account **without** 2FA logs in exactly as before.

- **The verification form had no CSRF token**, and the page read `$_SESSION['user_id']` —
  only set once a session is already authenticated, so by the time anyone could reach it
  the second factor was moot.

- **Seven more calls to functions that do not exist**, each a fatal when reached:
  `write_log()` and `log_action()` across five endpoints and two cron jobs
  (`inc/logging.php` provides `log_event()`, with the arguments in a different order),
  and `check_authentication()` in `development/todo.php`.

  `scripts/run_auto_scans.php` calls `performAIScan()`, which has never existed — the
  only entry point is `performAIAnalysis()`, with a different signature. Scheduled AI
  scanning has therefore never run, and the script is in no crontab. Its table
  (`firewall_ai_settings`) carries real rows, so the feature is unfinished rather than
  abandoned; the script now says so and exits instead of calling into nothing.

### Changed

- **Reaching a firewall no longer depends on that firewall's certificate, anywhere.**
  Managed firewalls routinely carry self-signed or expired certificates; that is
  something to report, not a reason to lose the ability to manage the box. The live
  paths already connected with verification off, but `inc/opnsense_api.php` defaulted the
  other way — adopting it would have made management fail exactly when a certificate
  problem most needed looking at. Certificate state is still collected and reported by
  `health_ingest_certificates()`, which is unchanged.

### Added

- **`tests/undefined_functions_test.php`** (9 assertions, in CI). Tokenises every tracked
  PHP file, collects definitions and call sites, and fails if a call has no definition —
  honouring `function_exists()` guards as deliberate optional dependencies. It also pins
  that no connection path requires a valid firewall certificate. Verified to fail against
  the pre-fix code.

---

## Version 3.34.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

### Added

- **`scripts/check_production_drift.php`.** Deployment here is a file copy from a working
  tree, not a checkout, and nothing ever checked the result. It reports three things:

  - **STALE** — a tracked file whose deployed copy differs, meaning the server is not
    running the code in the repository;
  - **MISSING** — a tracked file absent from the deployment;
  - **EXTRA** — a deployed file that is not tracked and is not runtime data.

  STALE and MISSING fail; EXTRA is reported but does not, because a deployment
  legitimately holds release artifacts, keys, logs and vendor code.

  On its first run it found a stale CI workflow and two test suites added hours earlier
  that had never been deployed.

### Fixed

- **111 files on the server that are in no repository.** A year of accumulated session
  notes, emergency shell scripts, SQL dumps, `.broken` copies of live pages, an
  `.archive/` directory holding 16 old versions of pages, and six test endpoints.
  Archived off the server and removed.

  Checked before removing: **no unauthenticated exposure.** The test endpoints returned
  401, `.archive/` and `diagnostics/` were blocked at the web server. This was hygiene,
  not a breach. Every candidate was checked for inbound references first — the eight that
  had any turned out to be changelog text, comments, and two substring false positives.

- **A stale `check_agent_install.php` at the deployment root** still carrying the
  hostname removed in 3.30.0. `tests/server_identity_test.php` scans the repository and
  never sees what is actually being served — precisely the gap the drift checker closes.

- **`about_backup_20251009.php`**, a dated copy of `about.php`, was web-reachable and
  returned 500 on every request. A sweep of all 93 deployed pages now finds no 500s.

- **Unanchored `.gitignore` rules hid real documentation.** `*_GUIDE.md`,
  `*_IMPLEMENTATION.md` and eight more exist to ignore session notes in the project root;
  unanchored, they match at every depth and were silently excluding `docs/`. Anchored
  now, and `docs/AGENT_RECOVERY_GUIDE.md` and `docs/AI_LOG_ANALYSIS_IMPLEMENTATION.md`
  are tracked.

  This is the **third** time an unanchored ignore rule has hidden a real file in this
  project, so `tests/referenced_files_test.php` now fails if any of those rules loses its
  anchor. Verified by removing one anchor and watching the suite fail.

  `docs/QUICK_REFERENCE.md` and `docs/VERSION_2.1.0_GUIDE.md` describe v2.1.0 and remain
  deliberately untracked rather than published as though current — they need updating or
  removing, which is a decision about content.

---

## Version 3.33.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

> **If you upgrade and a red banner appears**, it is not new breakage — it is a delivery
> failure that was already happening silently. The banner reports what `alert_history`
> has been recording all along.

### Fixed

- **Alerting worked perfectly and told nobody.** It detected conditions, raised
  incidents, and recorded every notification — with `status = 'failed'`. On the
  maintainer's installation `alert_history` held **911 notifications, every one failed,
  not one sent**, going back to the first row in the table. The SMTP credential had been
  rejected by the provider the entire time.

  Nothing surfaced this. No banner, no dashboard tile, no health signal, no self-alert.
  The only trace was 114,355 lines in `/var/log/opnmgr_alerts.log`. That is worse than
  having no alerting at all, because the operator believes they are covered.

- **The reason was unreadable.** `send_smtp_email()` caught every failure and returned
  the string `Internal server error`, so the response that actually explains the problem —
  `535-5.7.8 Username and Password not accepted` — reached the log and nowhere else. The
  administrator diagnosing their own mail server was shown less than the server told us.

  It now returns the SMTP response itself, **redacted**: base64 runs are stripped, since
  an echoed `AUTH` line carries the username and password and would otherwise be written
  into `alert_history` and rendered on screen. The configured credentials are also
  replaced if a server quotes them back in the clear. Verified that `535-5.7.8` and
  `Connection refused (111)` survive intact while a base64 credential does not.

### Added

- **`inc/notification_health.php`.** Delivery state per channel: consecutive failures
  since the last success, and whether a channel has *ever* delivered — which separates a
  misconfiguration from an outage, and deserves different wording. `partial` counts as
  delivery, because somebody was told. Channels are tracked independently, so a working
  Pushover does not mask a dead mail path.

- **A banner on every administrative page** when a channel has failed three consecutive
  attempts. Three, so a single transient bounce is not reported as a broken channel.

  It is **not dismissible**, deliberately: the failure persists until someone fixes a
  credential, and a banner an operator can wave away is precisely how 911 undelivered
  alerts go unnoticed. It states plainly that this warning cannot be emailed to you.
  Administrators only — it names configuration, and they are the account that can act on
  it. Wrapped so that a failing banner can never take a page down.

- **`tests/notification_health_test.php`** (33 assertions, in CI). Covers
  never-delivered versus outage, partial delivery, failures before a success not being
  counted, per-channel isolation, an empty history not being reported as failure, and
  that redaction keeps the SMTP diagnostic while removing a credential. Verified to fail
  against the pre-fix code.

---

## Version 3.32.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

> **Upgrading**: run `php scripts/migrate.php`. Migration 0018 replaces the invented
> rows in `scheduled_tasks` with the jobs that actually run. Daily jobs will show
> "Never run" until their next scheduled run — nothing recorded before this release.

### Fixed

- **The Scheduled Tasks page was fiction, end to end.** Four separate failures stacked:

  1. **The endpoint was fatal on every request.** `api/manage_tasks.php` gated on
     `check_authentication()` — a function defined nowhere in this codebase. So the page
     could never list a job and its toggles could never save. PHP stops at the fatal, so
     nothing executed unauthenticated: a feature that had never worked, not a way past
     the login.
  2. **The toggle controlled nothing.** It wrote `scheduled_tasks.enabled`, a column no
     cron script, include or scheduler has ever read. Switching a job "off" changed a
     column and left it running on its normal schedule.
  3. **The rows were invented.** The table was seeded once by hand with five entries.
     Two named a real job on the wrong schedule; three — *Firewall Health Check*,
     *SSH Tunnel Cleanup*, *Proxy Session Cleanup* — have never been scheduled at all.
     The four jobs that genuinely run on a schedule (stuck-command cleanup, alert
     evaluation, backup health, backup pruning) were absent entirely.
  4. **Nothing ever wrote `last_run`.** Every row read "never run", including jobs
     running every five minutes.

  The page was also unreachable — nothing in the application linked to it.

- **`scheduled_tasks.id` was `NOT NULL` with no `AUTO_INCREMENT`,** so every insert had
  to carry an explicit id. That is why the table was populated once, by hand, and never
  grew a row for a job added later.

### Changed

- **The page reports instead of pretending to control.** Jobs are started by the system
  crontab, which this application does not own and should not silently override. The
  page shows when each job last ran, how long it took, whether it failed and why, and
  flags a job *overdue* once it has not reported for twice its expected interval.

- **It is reachable.** Added to the Admin sidebar as **Scheduled Jobs**.

### Added

- **`inc/cron_runs.php`.** One line in each cron entrypoint records that run. Completion
  is written from a shutdown handler, so a fatal or an `exit()` is still reported rather
  than leaving the row stuck at "running". Every database write is wrapped and swallowed
  with a log line — a scheduled backup must never be lost because bookkeeping could not
  write a status row. Verified both paths against the live database: a real job records
  `ok` with its duration, and a deliberately fatal job records `failed` with the message.

- **`tests/scheduled_jobs_test.php`** (34 assertions, in CI). Every registered job must
  name a script that exists, every cron entrypoint must report itself, the endpoint must
  gate on a function that is actually defined, and it must not write the column nothing
  reads. Verified to fail against the pre-fix code.

---

## Version 3.31.0
**Released**: September 15, 2026 | **Agent**: v1.6.3

> **Upgrading**: firewalls are offered v1.6.3 on their next check-in and update
> themselves. If you self-host, run `./scripts/build_agent_package.sh` and
> `php scripts/sign_release.php --publish` after pulling, or your manager will
> advertise a version its `downloads/` directory cannot serve.

### Added

- **Agent v1.6.3.** Carries the `checkin.sh` fix from 3.30.2: forcing a check-in no
  longer relabels a current agent as eight releases old. This is the release that
  actually delivers it — 3.30.2 fixed the source, which firewalls never see.

- **`scripts/build_agent_package.sh`.** There was no build script. Packages were tarred
  by hand, which is precisely how `plugin/src` came to differ from the package it was
  supposedly built from, and how `checkin.sh` shipped a version label eight releases
  behind `agent.sh`. The script:

  - takes the version from `AGENT_VERSION` in `inc/version.php`, the same single source
    the rest of the version machinery uses, so the package filename and the agent's
    self-reported version cannot disagree;
  - refuses to build if `agent.sh` declares a different version than `inc/version.php`;
  - refuses to overwrite a tarball that already exists, because an agent that already
    installed that version would keep its old bytes while the manifest advertised new
    ones (`FORCE=1` for a version that was never distributed);
  - excludes `__pycache__`, which is build output from whichever Python happened to run
    and was one of the reasons source and package differed.

### Changed

- **The package is built deterministically** — sorted entries, fixed mtime, numeric
  owner — so rebuilding the same source produces identical bytes, and a diff against a
  published artifact means the source really changed rather than that the tar ran on a
  different day. Verified: 1.6.3 rebuilds byte-for-byte identical, has the same tree
  structure as 1.6.2, and differs from it in exactly the two intended files.

- **Directory entries are included in the archive.** A files-only build would have
  silently dropped the empty `service/templates` tree that every previous package
  shipped.

- **`downloads/manifest.json` re-signed** to cover 1.6.3. All 51 artifacts verify
  against the pinned Ed25519 public key.

---

## Version 3.30.2
**Released**: September 15, 2026 | **Agent**: v1.6.2

> **Note**: the `checkin.sh` fix is in the agent source. Shipping it to firewalls needs
> a new agent package — `plugin/` is tracked, the built tarball is not. Until then the
> force-check-in button still misreports the version on installed agents.

### Fixed

- **One button press aged the agent eight releases.** `agent.sh` and `checkin.sh` each
  carried their own `AGENT_VERSION` literal, and they drifted: `agent.sh` said `1.6.2`,
  `checkin.sh` said `1.1.7`. `checkin.sh` is what the `checkin` configctl action runs —
  the GUI's force-check-in button and `configctl opnmanager_agent checkin` both invoke
  it — and the manager records whatever version the payload reports.

  So forcing a check-in on a correctly installed 1.6.2 agent relabelled it 1.1.7: below
  the documented minimum supported version, nine points off its health score, and
  flagged as needing an update — until the next scheduled check-in from `agent.sh` put
  the real version back. The effect was transient, which is why it survived: it looked
  like a flapping health score rather than a bug.

  `agent.sh` is the only declaration now; `checkin.sh` reads from it and fails loudly if
  it cannot.

- **"Older agents are refused" was never true.** `AGENT_MIN_VERSION` is read in exactly
  one place — `inc/health.php`, to score the firewall. Nothing rejects a check-in from an
  old agent. The compatibility table now says what actually happens: they still report
  in, and lose health score and version-gated features.

- **The paragraph claiming CI prevents version drift had itself drifted.** The
  compatibility table and the sentence below it both still read `3.29.0`, two releases
  behind — and that sentence is the one asserting *"CI enforces these against `VERSION`
  and the published artifact ... so no reference in the tree can drift out of step."*
  `scripts/check_versions.php` checked the badge and two links, but never those two.
  It covers both now, so the guarantee is real rather than asserted.

- **The stated agent-installer limitation was out of date, and hid a real one.** The
  README said the installer fetches its package from the project's distribution host
  with `PLUGIN_URL` hardcoded. That stopped being true in 3.30.0. The limitation that
  *is* true was never written down: `downloads/` holds release artifacts and is
  gitignored, so a fresh clone has no `os-opnmanager-agent-<version>.tar.gz` to serve and
  enrolment gets a 404 until the operator builds one from the tracked `plugin/` tree.

### Added

- **`tests/agent_package_test.php`** (10 assertions, in CI). The agent's version must
  have exactly one source; the suite fails if a second literal reappears in any agent
  script, and checks that `checkin.sh` derives it and errors rather than guessing.
  Verified to fail against the pre-fix source.

---

## Version 3.30.1
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Fixed

- **`tests/server_identity_test.php` could not see files that were not committed yet.**
  It enumerated candidates with `git ls-files`, which lists the index — so a file
  present on disk but not yet added was skipped entirely. That is precisely the moment
  a literal slips through, and it did: the suite passed locally and then failed in CI on
  its own first commit, because `inc/server_identity.php` named the offending hostname
  in its own docblock. It now scans with `--cached --others --exclude-standard`, so new
  files are covered before they are committed rather than after. Verified by dropping an
  untracked file containing the literal and watching the suite fail.

- The hostname in the `inc/server_identity.php` docblock, replaced with a description.

---

## Version 3.30.0
**Released**: September 15, 2026 | **Agent**: v1.6.2

> **Upgrading**: nothing to migrate. On first enrolment after this release the
> manager generates its own SSH enrolment key under `/etc/opnmgr/keys/`; that
> directory must be writable by the web user. Firewalls already enrolled are
> unaffected — they are managed with per-firewall keys, which this does not touch.

### Fixed

- **This installation's own address is no longer somebody else's.** 38 tracked files
  carried the maintainer's hostname and public IP as literals. They were not all
  cosmetic. A self-hosted deployment would have:

  - told its firewalls to download and execute the agent installer from a third
    party's server (`inc/agent_version.php`, `agent_checkin.php`, `api/ssh_install_agent.php`);
  - opened each onboarded firewall's WAN SSH port to a third party's IP rather than
    to the manager doing the onboarding (`api/auto_onboard_firewall.php`,
    `scripts/setup_permanent_ssh_rule.php`);
  - looked for its TLS certificate in `/etc/letsencrypt/live/<someone else's domain>/`
    and reported it missing however its TLS was actually configured
    (`api/tunnel_health_check.php`, `scripts/manage_nginx_tunnel_proxy.php`, which also
    emitted an nginx `server_name` for a domain the operator does not own);
  - handed operators a tunnel URL, an uninstall command and a connection-test probe
    aimed at a host they do not run (`tunnel_proxy.php`, `start_tunnel_async.php`,
    `tunnel_direct.php`, `firewall_view.php`, `diagnostics.php`);
  - told the AI security scan that a specific third-party IP is a trusted SSH source
    (`api/ai_scan.php`).

  Everything resolves through the new `inc/server_identity.php`, in order: the
  `server_url` setting, `APP_URL` in `.env`, the `manager_fqdn` setting,
  `main_server` in `config/instance.json`, then the host of the request being served.
  There is no compiled-in fallback. When nothing is configured the helpers return an
  empty string and each caller reports that rather than emitting a URL pointing
  somewhere wrong.

- **The enrolment script authorised a key the operator does not hold.** `simple_enroll.sh`
  appended a hardcoded `ssh-ed25519` public key to `/root/.ssh/authorized_keys` on every
  firewall it enrolled. It was not even a dedicated enrolment key: it was the
  per-firewall key generated for firewall 21 on one installation. So every other
  deployment granted root SSH on its customers' firewalls to a key belonging to
  someone else, and every firewall enrolled by a single installation trusted a key
  minted for a different firewall.

  `inc/enrollment_key.php` generates this installation's own ed25519 key on first use,
  outside the document root, and `api/get_enroll_script.php` substitutes it when serving
  the script — refusing to serve at all if it cannot be produced. Nothing depended on
  the old key: per-firewall keys are generated after enrolment and deployed through the
  agent, never over SSH with the enrolment key.

- **`api/tunnel_keep_alive.php`** fetched the agent from `/download/tunnel_agent.sh`.
  The file is served from `/downloads/`. Together with the hardcoded host, that restart
  command could not have worked on any installation.

- **`api/repair_agent_ssh.php` and `cleanup_agents.php`** downloaded the agent from
  `download_tunnel_agent.php`, an endpoint that has never existed in this codebase. Both
  now use this installation's address and abort on a failed download instead of running
  whatever came back.

### Changed

- **`downloads/plugins/install_opnmanager_agent.sh` takes `OPNMGR_BASE_URL`** from
  whoever emits the install command. A script served as a static file cannot know which
  host fetched it, so it is passed in; the script exits with an explanation rather than
  guessing. The command shown in Settings, the one `agent_checkin.php` hands to agents,
  and the SSH installer all set it.

- **`config/instance.json` no longer ships a `main_server`.** It is a template; a real
  hostname in it was a fallback that silently pointed installations at the wrong server.

- **Real hostnames and IPs in `CHANGELOG.md` and the in-app changelog** replaced with
  documentation placeholders (RFC 5737 addresses, `.example` hostnames). Entries that
  contrast two firewalls still read correctly because each maps to a distinct
  placeholder. **These values remain in Git history**, which has not been rewritten.

### Removed

- **Reverse-tunnel auto-setup in `agent_checkin.php`.** On every check-in from a firewall
  whose tunnel had never been established, it queued a command that fetched
  `setup_reverse_proxy.sh` and piped the result into `sh`. That script has never existed
  in this repository or on the server, so the firewall downloaded an error page and
  executed it, and the command queue filled with work that could only fail. Tunnels are
  established on demand through `manage_ssh_tunnel.php`, which is what the UI uses.

### Added

- **`tests/server_identity_test.php`** (19 assertions, in CI). Fails if any
  installation-specific host, IP or SSH public key reappears in a tracked file, and
  covers the resolver's precedence, bare hosts, malformed input, and the unconfigured
  case callers must handle. Verified to fail against the pre-fix tree.

---

## Version 3.29.0
**Released**: September 15, 2026 | **Agent**: v1.6.2

> **Upgrading**: run `php scripts/migrate.php` after pulling. Migration 0017 drops
> the licensing tables. On the maintainer's installation that removed one row — a
> test record named "Test" that had never checked in.

### Removed

- **The licensing subsystem.** OPNManager is MIT licensed and self-hosted, and the
  project's own published description says these tools have *"no per-seat billing.
  No licence server."* The repository shipped one anyway, and it did not work:

  - `license_server.php` queried `license_tiers` and `license_checkins`. Those tables
    were only ever created by `db/migrations/create_license_tables.sql`, and
    `scripts/migrate.php` reads `database/migrations/` — never `db/migrations/`. So
    they existed on **no** installation, including the maintainer's, and the page
    threw wherever it was opened. It was also unlinked from every navigation.
  - `api/instances/register.php` inserted into `customer_instances`, a table that
    exists in no schema file and on no installation.
  - `package_builder.php` excluded `api/license_checkin.php` from deployment
    packages; that file has never existed either.

  Removed: `license_server.php`, `inc/license_utils.php`,
  `db/migrations/create_license_tables.sql`, `api/instances/register.php`, the
  `deployed_instances` table, and the stale entries in `package_builder.php` and
  `generate_pdf.php`.

- **The Licensing System section of `FEATURES.md`.** Thirty-seven lines marked
  **"✅ Production"** describing licence tiers with prices ($49/month Starter, and
  others), grace periods, expiry notifications and "feature degradation on expired
  licence" — for a system that has never existed, in a project that is free. It
  named tables (`licenses`, `licensed_servers`), an endpoint
  (`/api/instance_checkin.php`) and a UI (`/deployment/licenses.php`) that appear
  nowhere in the repository.

  Advertising paid tiers for software that is MIT licensed and has no licence
  server is the most misleading thing the documentation said.

### Verified

The documented install path was re-run end to end against an empty database:
`database/schema.sql` imports cleanly and produces 80 tables with no licence tables
among them, `scripts/migrate.php` applies all 18 migrations, a second run reports the
database up to date, and `--status` shows zero pending.

---

## Version 3.28.1
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Fixed

- **The in-app changelog was seven releases behind.** `about.php` renders
  `getChangelogEntries()`, so on a 3.28.0 installation the About page advertised
  **v3.21.0** as the newest release. Everything from 3.22.0 onward was missing —
  entries for all seven are now present.

  This is the second time this has drifted: 3.21.3 fixed the same thing after the
  entire 3.21 line went missing. `scripts/check_versions.php` now checks the in-app
  changelog's newest entry against `VERSION`, exactly as it already did for
  `CHANGELOG.md`, so CI fails rather than shipping a stale About page. Verified by
  simulating the drift: the check reports it and exits non-zero.

- **`getChangelogEntries($limit)` ignored its argument.** `about.php` asks for three
  entries and was handed all thirty-three, so the About page rendered the complete
  release history instead of a summary. The function now slices before returning;
  a limit of `0` still returns everything.

---

## Version 3.28.0
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Added

- **Web GUI IP Lockdown and Secure Outbound Lockdown now do something.** Both were
  UI controls with nothing behind them — one fatal on save, the other fatal on load —
  and both are now implemented end to end.

  They are applied the way every other firewall change already is: a policy script is
  queued through `queue_firewall_command()`, the agent executes it on its next
  check-in, and the result is audited. That needs no agent release and no new
  credentials on the firewall — the previous design wanted per-firewall OPNsense API
  keys and an SSH tunnel for every change.

  `inc/firewall_policy.php` generates the scripts. Every one of them:

  - backs up `/conf/config.xml` before touching it;
  - marks every rule it writes, and removes only rules carrying that marker — so it
    is idempotent, disabling is exact, and a human-written rule is never touched;
  - validates the resulting XML and refuses to install it if it will not parse;
  - reloads the filter, and **restores the backup if the reload is rejected**, so a
    firewall is never left running a rule set it could not load.

  **Web GUI IP Lockdown** restricts the GUI on WAN to an explicit list, on the port
  the firewall actually uses. LAN is never restricted, and this manager's own address
  is always permitted and listed first, so a typo cannot cut the platform off from
  the firewall it manages. If the manager's address cannot be determined the policy
  is refused rather than applied without it, and the save says so. Unparseable
  entries are reported instead of silently dropped — a list the operator believes is
  permitted, minus a typo, is how someone gets locked out.

  **Secure Outbound Lockdown** does what the UI has always described: permits DNS to
  the firewall and HTTP/HTTPS out, blocks and logs the rest on LAN. Because that
  stops mail, VPN and NTP on a customer network, enabling it now requires typing
  `RESTRICT <hostname>`; a toggle click is not enough consent. It is also
  admin-only, where before any signed-in user could have flipped it.

- **`tests/firewall_policy_test.php`, wired into CI.** It does not only inspect the
  generated text: it runs the real scripts against a sample configuration containing
  a human-written rule and a stale rule from a previous run, then asserts the human
  rule survived, the stale one was replaced, applying twice does not accumulate
  rules, disabling removes every managed rule and nothing else, and a malformed
  result is refused rather than installed.

  Two defects were found this way and fixed before release: the backup path was
  hardcoded rather than derived from the configuration being edited, and an early
  assertion miscounted because `<rule>` also appears inside the script's own `awk`
  program.

### Fixed

- **The walkthrough video link was broken.** The README pointed at
  `releases/latest`, which was correct when the media was attached to the newest
  release and wrong the moment any later release was published without it — which
  happened five times. Every video link is now pinned to the `v3.25.0` assets, which
  is where the media lives, and all of them were checked for a 200.

### Known limitation

The lockdown policies have not been run against a live OPNsense firewall as part of
this change. The generator is tested by executing the real scripts against a sample
configuration, and the scripts protect themselves with a backup, XML validation and
a rollback on reload failure — but the effect on a production firewall is untested.
Apply to one firewall you can reach out-of-band before using either across a fleet.

---

## Version 3.27.1
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Fixed

- **The enrollment script was not in the repository, and carried one installation's
  management IP.** CI caught this on the 3.27.0 release run — the local test passed
  because the file exists on the maintainer's machine, and failed on a fresh checkout,
  which is precisely the bug.

  `api/get_enroll_script.php` reads `simple_enroll.sh`, substitutes the panel URL and
  enrollment token, and serves it to a firewall. A `simple_*.sh` rule in `.gitignore`
  excluded it, so a clone served an **empty** script.

  Worse, the script hardcoded `MGMT_SERVER_IP="198.51.100.10"` and used it to add a
  firewall rule permitting SSH to that address. Published as-is, every other
  self-hosted deployment would have opened SSH on its customers' firewalls to somebody
  else's server, while its own manager still could not reach them. The address is now
  a placeholder that `api/get_enroll_script.php` fills in with the manager that served
  the script, resolved from `SERVER_NAME` and falling back to `SERVER_ADDR`. If it
  cannot be determined the endpoint refuses rather than serving a script with a
  literal placeholder, and the script itself exits if it is ever run unsubstituted.

### Changed

- **Support section corrected.** The README stated there was no paid support offering.
  Managed hosting and support for OPNManager are available through
  [mspreboot.com](https://mspreboot.com); the project itself remains free, MIT
  licensed and self-hosted, and nothing documented requires an engagement.

---

## Version 3.27.0
**Released**: September 15, 2026 | **Agent**: v1.6.2

An audit for files that are referenced but absent. It found nine, including two
fatal errors on paths a user can reach.

### Fixed

- **Saving a firewall crashed if you changed the Web GUI IP list.**
  `firewall_details.php` did `require_once __DIR__ . '/scripts/queue_command.php'`
  on a file that has never existed in this repository, which is a fatal error — and
  it fired after the `UPDATE` had already committed, so the row changed and the page
  died. There was nothing to call in its place: `configure_webgui_access.sh` does not
  exist either, `queue_command()` is not in scope, and the agent has no handler for
  any of it.

  The field also promised something the product does not do. Its help text said
  *"Restrict web GUI access to specific IPs"* and named a hardcoded public IP as
  always-permitted, while nothing was ever pushed to any firewall. A security control
  that silently does nothing is worse than no control, so the field is now labelled
  **Recorded only**, says plainly that it does not restrict anything, and points at
  where to actually configure it. The stored values are untouched.

- **Two endpoints were fatal on load, both reachable from the UI.**
  `api/tunnel_management.php` (linked from Settings) required `inc/functions.php`,
  and `api/apply_secure_lockdown.php` (the Secure Outbound Lockdown toggle on the
  firewall detail page) required `inc/ssh_tunnel.php`. Neither file has ever existed.

  `tunnel_management.php` did not need it — everything it uses comes from
  `inc/bootstrap.php` — so the include is gone and the endpoint works.

  `apply_secure_lockdown.php` depends on `create_ssh_tunnel()`, which was meant to
  come from that missing file and is not defined anywhere. The rest of the endpoint
  is implemented, so rather than delete a half-built feature or invent an SSH tunnel
  subsystem, it now returns **501 with an explanation** instead of fataling. The
  toggle reports a clear reason rather than a JSON parse error.

- **`admin/reset_agent.php` included `inc/nav.php`**, which has never existed. The
  page renders its own shell, so the include is gone.

- **Four UI buttons called endpoints that were never written.** All four are now
  implemented and behave the way their callers already expect:

  | Endpoint | Button |
  |---|---|
  | `api/test_pushover.php` | "Send Test Push" in Alerts — posts through the Pushover API using the saved application token and reports the specific error Pushover returns |
  | `api/test_ssl.php` | "Test SSL certificates" in Diagnostics — reports the certificate this server presents, its issuer, validity and days remaining |
  | `api/test_nginx.php` | "Test nginx configuration" in Diagnostics — runs `nginx -t`, falling back to `apachectl configtest` |

  All three require a session and refuse with 401 otherwise.

- **`scripts/install_snyk.sh` was restored.** `security_scan.php` still `exec()`s it,
  but commit `1ac6a54` *"Remove 248 unused files - major repo cleanup"* deleted it.
  Recovered unchanged from `a20f8cb`.

- **`api/instances/register.php` advertised `/api/support/ticket.php`**, which does
  not exist, so every registered instance was handed a support URL that 404s. It is
  no longer advertised.

### Removed

- **`inc/api_auth.php`** — 34 orphan lines redefining `requireLogin()` and
  `requireAdmin()` **unguarded**. Nothing included it, and loading it alongside
  `inc/auth.php` is a hard fatal (`Cannot redeclare requireLogin()`), which was
  confirmed by running it. Any future `require_once` of it would have been an instant
  crash.

- **`deployment_packages.php`** — an orphan page, in no navigation and linked from
  nowhere, whose entire client side called `api/deployment_packages.php`. That API
  was never committed, so the page has never functioned.

### Changed

- **`.gitignore` patterns are anchored to the repository root.** `test_*`, `debug_*`,
  `temp_*`, `*_test.*` and `*_debug.*` were unanchored, so they matched at every
  depth and quietly excluded real product files: `api/test_email.php`,
  `api/test_ssl.php`, `api/test_nginx.php`, `api/test_pushover.php` and
  `api/run_bandwidth_test.php`. A fresh clone 404'd on all of them, and nobody could
  have committed a fix, because the fix would have been ignored too. Root-level
  scratch files are still ignored; this was verified both ways.

### Added

- **`tests/referenced_files_test.php`, wired into CI.** Every internal URL the UI
  fetches, every `require`/`include` built from `__DIR__`, and every `.sh` path the
  server executes must exist on disk. It also asserts that the shipped endpoints are
  not excluded by `.gitignore`.

  It earned its place while being written: the first three findings came from the
  manual audit, and the test then surfaced `inc/nav.php`, `inc/ssh_tunnel.php` and
  `inc/functions.php` — including both fatal endpoints — which the manual pass had
  missed because it only looked at URLs, not at server-side includes.

---

## Version 3.26.2
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Fixed

- **Three pages emitted the page before deciding who was allowed to see it.**
  `inc/header.php` starts sending the response, and `header('Location: ...')` cannot
  take effect once output has begun — so an auth gate placed after that include
  degraded from a redirect into a 200 carrying a truncated page.

  Measured against the pre-fix files on an isolated instance:

  | Request | Before | After |
  |---|---|---|
  | `twofactor_setup.php`, unauthenticated | 200 | 302 → `/login.php` |
  | `users.php`, unauthenticated | 200 | 302 → `/login.php` |
  | `users.php`, as a technician | 200, 13,956 bytes | 302 → `/dashboard.php`, 0 bytes |
  | `network_tools.php`, unauthenticated | 200 | 302 → `/login.php` |

  **No data escaped in any of these.** The gate's `exit()` still stopped the page
  before a single record rendered — the 13,956 bytes a technician received were
  header, navigation and sidebar markup, with no user list, no account and no
  "Current Users" table; that was checked, not assumed. What was broken was the
  behaviour: a non-admin got a half-rendered page instead of being sent away, and a
  gate that cannot redirect is one refactor away from being a gate that does not
  stop anything.

  All three now authorise first and include the header once every redirect-capable
  step has run.

### Added

- **`tests/auth_ordering_test.php`, wired into CI.** It checks every gated page that
  renders: if `isLoggedIn()`, `requireLogin()`, `requireAdmin()` or
  `requireCapability()` appears after the header include, the build fails. Ten pages
  currently qualify.

  The first version of the audit behind it missed `network_tools.php` entirely,
  because its pattern matched `require_once 'inc/header.php'` but not
  `require_once __DIR__ . '/inc/header.php'` — and almost every page uses the second
  form. The test asserts a minimum number of pages were actually examined, so a
  pattern that silently matches nothing fails rather than passing.

---

## Version 3.26.1
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Fixed

- **CI could not run the new two-factor suite.** 3.26.0 added a test that exercises
  the QR renderer, but the `security-tests` job never ran `composer install`, so
  `vendor/autoload.php` did not exist and the job failed at that step. The job now
  installs the dependencies it needs, and requests the `xmlwriter` extension the SVG
  backend uses. No product code changed.

---

## Version 3.26.0
**Released**: September 15, 2026 | **Agent**: v1.6.2

> **Upgrading**: this adds one Composer dependency. Run `composer install --no-dev`
> after pulling, or `twofactor_setup.php` will fail to load.

### Fixed

- **Two-factor enrolment could never have worked.** The `otpauth://` URI in the QR
  carried the secret as hex, but the URI format requires Base32. Hex contains `0`,
  `1`, `8` and `9`, none of which exist in the Base32 alphabet, and `a`-`f` decode to
  entirely different values — so an authenticator app derived a different HMAC key
  from the one `verify2FACode()` checks against, and the six digits never matched.
  Anyone who tried to enable two-factor got "Invalid verification code" every time,
  with nothing in any log to explain it.

  The secret is still generated and stored as hex, so nothing already in the database
  changes and the verification path is untouched. Only the URI and the manual-entry
  display now carry the same bytes correctly Base32-encoded. The URI also states
  `algorithm`, `digits` and `period` explicitly rather than relying on app defaults.

- **The enrolment QR was fetched from `api.qrserver.com` with the secret in the query
  string.** That handed the shared TOTP secret to a third party, and to every proxy
  and access log between here and there. It is now rendered on your own server as an
  inline SVG — inline rather than a URL so the secret does not end up in this
  server's access log either.

  `api.qrserver.com` is also gone from the `img-src` Content-Security-Policy
  directive in `inc/header.php`, which had been widened to permit it.

### Added

- **`bacon/bacon-qr-code` ^2.0** (BSD-2-Clause) renders the QR. Pinned to the 2.x
  line deliberately: 3.x requires PHP 8.1, and this project documents a PHP 8.0
  floor. It uses the SVG backend, so no image extension is required.

- **`tests/twofactor_test.php`, wired into CI.** It checks `base32Encode()` against
  the RFC 4648 test vectors, asserts the advertised secret contains no character
  outside the Base32 alphabet, decodes that secret the way an authenticator does and
  requires it to equal the server's key, then runs a full TOTP round-trip: generate
  the code a compliant app would produce and require the server to accept it, and an
  unrelated code to be rejected. It also asserts the rendered QR loads nothing over
  the network.

  Verification during development went further than the test does: the rendered SVG
  was rasterised and decoded with `zbarimg`, and the decoded payload matched the
  `otpauth://` URI exactly.

---

## Version 3.25.1
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Fixed

- **The on-demand web proxy was broken at both ends.** `firewall_proxy.php` wrote a
  `request_body` column and read a `status_code` column; `request_queue` has `body`
  and `response_status`. The INSERT threw, so no request was ever queued, and the
  polling SELECT threw too. Both now use the columns the table has.

  While fixing it: the status was forwarded as `(int)$response['status_code']`, which
  on a missing key yields `0`. `http_response_code(0)` is a silent no-op, so a
  response with no status would have reached the browser as a 200. It now falls back
  to 502.

- **The profile page reported two-factor as disabled for everyone.** It tested
  `$user_data['two_factor_secret']`, which is not a column in `users`. The column
  `twofactor_setup.php` writes and `verify2fa.php` reads is `totp_secret`, so an
  account with two-factor genuinely enabled was still shown a "Disabled" badge.

- **`firewall_proxy.php`'s header comment contained a spliced copy of its own
  logic.** The docblock was cut mid-word and a duplicate of the polling and
  response-forwarding block was pasted inside it, where it sat inert — carrying the
  same wrong column names. Anyone "restoring" that block would have reintroduced the
  bug. The comment now describes the file, and the duplicate is gone.

- **`scripts/fetch_logs.php` read a `firewalls.ssh_username` column that has never
  existed.** A `?? 'root'` masked it, so the behaviour was always correct by
  accident. It now says `root` outright, which is what every other SSH path here
  hardcodes.

### Removed

Three endpoints that could only ever throw. Nothing in the tree, the agent source,
or the released agent tarballs (1.5.6 and 1.6.2 were unpacked and searched) calls
any of them, and all three are authenticated, so none was an exposure:

- **`agent_selfheal_report.php`** wrote to `agent_selfheal_log`, a table that has
  never existed in any schema in this repository's history, and updated
  `firewalls.last_selfheal`, `firewalls.selfheal_status` and
  `firewall_agents.last_update`, none of which exist either. Repairing it would have
  meant inventing a schema for a feature nothing uses.
- **`api/record_speedtest.php`** and **`api/run_speedtest.php`** implemented a
  pending-then-complete workflow that `firewall_speedtest` cannot express — it has
  no `status` column — and each carried its own `CREATE TABLE IF NOT EXISTS` with a
  shape disagreeing with `database/schema.sql`. The table already exists, so the
  CREATE was a no-op and the INSERT then failed. The working path is unaffected:
  `api/trigger_speedtest.php` queues the command, `agent_checkin.php` records the
  result into `bandwidth_tests` (which the detail chart reads), and
  `api/agent_speedtest_result.php` writes `firewall_speedtest`.

- **The "Send Test Email" button reported failure for emails it had delivered.**
  `api/test_email.php` wrote the same non-existent `alert_history.recipient_email`
  column. The send succeeded, the history INSERT threw, and the surrounding handler
  turned that into `{"success": false, "error": "Internal server error"}` — so the
  operator was told SMTP was broken when it was working. Recording history is now
  wrapped so it can never do that again.

  This file was found by the new test, not by reading code: it is **not in the
  repository**. A `test_*` rule in `.gitignore` was excluding it, along with
  `api/run_bandwidth_test.php`. Both are endpoints the shipped UI calls
  (`alerts.php` fetches the first), so a fresh clone 404'd on them. Both are now
  tracked, and the ignore rules negate them explicitly.

### Added

- **`tests/schema_columns_test.php`, wired into CI.** It parses `database/schema.sql`
  and every migration, then checks that every column named in a literal INSERT or
  UPDATE across all tracked PHP actually exists — and that the specific names behind
  past outages (`recipient_email`, `recipient_emails`, `sent_successfully`,
  `request_body`, `two_factor_secret`) do not come back. Verified by running it
  against the pre-fix files: it fails there and passes here.

  This is the check that was missing. Column names live in SQL strings and array
  keys, which no linter reads, which is why `inc/alerts.php` could write a
  non-existent column for long enough to silently disable repeat-notification
  suppression. It earned its place immediately: running it against the deployed
  copy surfaced `api/test_email.php`, which no amount of reading the repository
  would have found, because the file was not in the repository.

  It falls back to walking the tree when `git ls-files` returns nothing, so it
  works against a deployed copy as well as a checkout — which is exactly how that
  file was caught.

---

## Version 3.25.0
**Released**: September 15, 2026 | **Agent**: v1.6.2

Presentation and demo-tooling release. No application behaviour change, no schema
migration, no agent update.

### Added

- **A 28-capture screenshot gallery, half light and half dark.**
  `docs/SCREENSHOTS.md` is organised by what an operator is trying to do rather
  than by page name, with a table of contents, a theme label and a caption on
  every entry. Captures are 1440×1000 at deviceScaleFactor 2, so interface text
  stays sharp when GitHub scales them down, and the whole set is 4.2 MB.

- **A recorded walkthrough of the running application**, with a highlight clip, a
  poster frame, a WebVTT caption file (`docs/walkthrough.vtt`) and a transcript
  that doubles as a narration script (`docs/walkthrough-script.md`). The
  walkthrough switches theme through the application's own toggle part way
  through, so both themes are shown honestly rather than claimed. It is
  caption-led: **no narration audio was produced**, and the file has no audio
  track. The MP4s are release assets, not tracked files.

- **`scripts/encode_demo_media.sh`** — encodes the recording to 1080p30 H.264 with
  `yuv420p` and `faststart` so it plays in browsers and on phones, cuts the
  highlight clip, and extracts the poster.

### Changed

- **The demo fixture now writes real OPNsense-shaped configuration XML.**
  Configuration drift and fleet configuration search both parse the stored backup
  file, so seeding database rows alone produced a drift page that could not diff
  and a search that returned nothing. The fixture writes 165 config files to a
  directory outside the repository, then calls `drift_set_baseline()` and
  `drift_evaluate()` — so the drift state in the screenshots is computed by the
  application from real files rather than fabricated. A few configurations carry
  findings the named security checks genuinely detect.

- **The fixture also seeds what the visual pages need**: bandwidth test history
  (the detail chart reads `bandwidth_tests`, which is what `agent_checkin.php`
  writes — `firewall_speedtest` is written by `api/agent_speedtest_result.php` but
  nothing renders it), `firewall_agents` rows, twelve tags, five staff across the
  three roles, and alert triggers and notifications.

- **The capture script takes a manifest.** Every capture records its route, theme,
  any tab it had to click and the viewport, written to
  `docs/images/github/captures.json`, so a capture can be reproduced without
  guesswork. Themes are applied through the application's own selector and each
  capture waits for `<html data-theme>` to settle before the shutter.

- **README rebuilt** around one hero image, three benefits, a six-shot visual tour
  grouped by outcome, and the walkthrough — with a Known limitations section that
  names the hardcoded agent-package URL, the absence of a support policy, and the
  third-party QR service used during two-factor enrolment.

### Fixed

- **A broken documentation link shipped in 3.22.0.** The README linked
  `docs/QUICK_REFERENCE.md`, which is gitignored and therefore 404s on GitHub. The
  file is stale v2.1.0 content that contradicts the current version and references
  pages that no longer exist, so the link is gone rather than the file tracked.

### Removed

Six files with evidence, and nineteen superseded media files. See the cleanup
commit for the per-file reasoning.

---

## Version 3.24.1
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Fixed

- **Alert history was never recorded, and every alert displayed as failed.** Three
  column names that do not exist in `alert_history` were in use at once:

  - `inc/alerts.php` inserted a `recipient_email` column. Every insert threw. The
    throw was caught by the per-recipient handler, which recorded it as *"Error
    sending to <address>"* — so a mail that had already been delivered successfully
    was reported back to the caller as a send failure, and nothing was written to the
    table.
  - `alert_history.php` rendered `recipient_emails` and `sent_successfully`. Neither
    exists, so `$alert['sent_successfully']` was always null and every row displayed
    as **Failed** with **0 recipient(s)** — including, on any installation, rows that
    would have described successful deliveries.

  The consequence was larger than the display: `was_alert_recently_sent()` and
  `get_recent_alert_count()` both read this table to suppress repeat notification.
  With nothing ever written, both always reported zero, so that suppression path
  never engaged.

  The writer now records one row per alert rather than one per recipient — which is
  what `recipients_count` means — using the columns the table actually has, with
  `status` set to `sent`, `partial` or `failed` and per-recipient errors kept in
  `error_message`. Recording history is wrapped so that a logging failure can never
  again turn a delivered alert into a reported failure. The reader renders those
  columns, showing *Partial* distinctly from *Sent* and *Failed*.

  `tests/alerting_test.php` now asserts that the four required columns exist, that
  none of the three phantom names has come back, and that all three status values
  round-trip through the shipped schema. The bug survived because the column names
  live in SQL strings and array keys, which nothing in CI was checking.

- **`alerts.php` carried a credential-shaped string as an input placeholder.** The
  Pushover API token field used a 30-character token-shaped literal as its
  `placeholder`. Nothing was ever stored or transmitted, but it read as a live
  credential to anyone looking at the page or a screenshot of it, and it sat in a
  public repository. It now reads `30-character token from pushover.net/apps`.

### Added

- **Both alerting pages are now in the gallery**, bringing it to eighteen captures.
  They were held back from 3.24.0 precisely because of the two defects above — a
  screenshot would have advertised them as normal behaviour.

---

## Version 3.24.0
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Added

- **A recorded walkthrough.** `scripts/record_demo_walkthrough.js` drives the demo
  environment through eight stops — dashboard, fleet list, search, one firewall's
  health, drift, a rollout in progress, incidents, and the customer/site model — and
  records it at 1440×900. Sign-in happens before recording starts, so no credential is
  ever on camera. The README embeds a 5 MB GIF; the MP4 is a release asset, because a
  2.8 MB binary that regenerates from a script does not need to live in git history
  forever.

- **`docs/SCREENSHOTS.md`** — the full gallery, sixteen captures with alt text and
  full-size links. The README keeps its hero and four-shot tour and links here, so the
  first screen still answers what the product does rather than turning into a contact
  sheet.

- **Eleven more captures**: the fleet list with tags, fleet search, customers and
  sites, the fleet-wide health overview, firewall detail statistics, backup history,
  maintenance windows, bulk operations, the audit log, staff roles, and the light theme.

### Changed

- **The demo fixture now seeds staff, tags, alerting and agent registrations.** Four
  pages were worth capturing but rendered empty or misleading without them:

  - `firewall_agents` rows. `firewalls.php` and the dashboard read check-in state from
    that table first and only fall back to `firewalls.last_checkin`, so the fleet list
    showed every device as "Never" checked in while the dashboard showed them online.
  - Five MSP staff across the admin, technician and readonly roles, so the capability
    model is visible rather than a single account.
  - Five colour-coded tags applied across the fleet, which also gives fleet search
    something real to match on.
  - Seven alert triggers and seven notification records.

### Notes

Two pages are deliberately absent from the gallery, and both are worth fixing:

- **`alert_history.php` renders every alert as "Failed / 0 recipient(s)" on any
  installation.** It selects `alert_history.*` and then reads `$alert['recipient_emails']`
  and `$alert['sent_successfully']`, neither of which is a column in that table, so the
  status test is always falsy. This is not a demo artefact — a real installation shows
  the same thing.

- **`alerts.php` carries a Pushover-token-shaped string as the `placeholder` attribute
  of an empty input.** Nothing is stored and nothing leaks, but it reads as a live
  credential in a screenshot, and it is worth confirming it was never a real token
  before it stays in a public repository.

---

## Version 3.23.0
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Removed

Twenty-four files, none of them referenced by anything that runs. Verified by
grepping every tracked file for each path before deleting it.

- **`screenshots/` (19 PNGs, ~9 MB).** Captured from a live installation and kept
  only because the old README embedded them. `docs/images/github/` replaced them in
  3.22.0, and they were the last thing in the tree produced by pointing a camera at
  the real fleet. The only remaining mention was an *exclusion* pattern in
  `package_builder.php`, which is unaffected by their absence.

- **`scripts/take_screenshots.js`.** The live-installation capture path. It worked by
  rewriting hostnames, addresses and email addresses in the rendered DOM immediately
  before each capture — a redaction step that fails open: anything its patterns missed
  got published. `scripts/capture_demo_screenshots.js` renders a database that never
  held real data, so there is nothing to redact and nothing to get wrong. Keeping both
  meant keeping the risky one.

- **`download.php`.** Served `downloads_public.zip` — a 5.8 MB archive of screenshots —
  to anyone who asked, with no authentication and no link anywhere in the application.
  The two apparent references were to `/api/updates/download.php`, which is a different,
  live endpoint and is untouched.

- **`download_agent_wrapper.php`.** A PID-safe wrapper for
  `/usr/local/bin/opnsense_agent.sh`, the pre-plugin agent. Nothing has invoked it since
  the agent became a native OPNsense plugin, and nothing links to it.

- **`download/opnsense_agent_v3.8.5.sh`** and **`scripts/upgrade_to_v350.php`.** A
  superseded agent build and a one-off migration for 3.5.0. Neither is referenced.

### Changed

- **The README's Releases section no longer names a version.** Written in 3.22.0 and
  already wrong twice by 3.22.1, because every tag and every bump invalidated it. It
  now states the rule — each version is tagged from `main` — and links to
  `releases/latest`, which stays correct without editing.

### Notes

Two dead-looking endpoints were deliberately left in place:

- **`download_agent.php`** looks legacy, but `agent_checkin.php` hands agents a
  `selfheal_url` pointing at it and the file it serves does exist. Removing it would
  break agent self-healing.
- **`download_tunnel_key.php`** reads private keys from `/opt/opnsense-tunnels/keys/`,
  a path the current tunnel system does not use, so it almost certainly always 404s.
  It is gated behind `requireLogin()` and `requireAdmin()`, so it is not an exposure,
  but an endpoint whose job is to emit private keys should be removed deliberately
  rather than as part of a tidy-up.

---

## Version 3.22.1
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Changed

- **`docs/github-about.md` now records applied settings rather than pending ones.**
  The About description, the twelve topics and the deliberately empty Website field
  were applied to the repository on 2026-09-15, and v3.22.0 was tagged as the latest
  release, so the file read as a to-do list describing work already done. It is now
  the record of the intended state — the thing to check if the settings drift, and
  the thing to update first if they are changed on purpose.

  Notably `multi-tenant` is gone from the topic list. It advertised tenant isolation
  the product does not implement: customers are organisational groupings with no
  accounts and no login.

---

## Version 3.22.0
**Released**: September 15, 2026 | **Agent**: v1.6.2

### Changed

- **Rewrote `README.md` around what the product does.** The first screen was a
  reverse-chronological pile of release notes for 3.12 through 3.17 — every one of
  which is already in this file — before any statement of what OPNManager is for.
  It now leads with the positioning, one fleet dashboard screenshot, the three
  things the product actually helps an operator do, a short screenshot tour, and a
  Mermaid diagram of the communication direction. The release history was removed
  from the README rather than duplicated; this file is the history.

- **Removed the "Production Stable" status claim.** Nothing in the repository
  defines a release policy, a support window or a validation gate that the claim
  could refer to, so it asserted more than the project documents.

- **Tagged this release and pointed the README at it.** The newest tag had been
  `v3.11.1`, ten minor versions behind `main`, so the README's Releases link led
  nowhere useful. 3.12 through 3.21 shipped on `main` and exist only in this file, so
  the changelog stays the authoritative history rather than the releases page.

- **Feature availability is now stated per agent version.** Health telemetry needs
  agent 1.6.2 — 1.6.0 reported no gateways and 1.6.1 miscounted services — and the
  README previously still carried the 3.14-era line saying the health collector was
  "not in a published agent release yet", which stopped being true at 1.6.0.

- **Documented that the agent installer fetches its package from the project's
  distribution host.** The one-liner the UI generates is correctly built from the
  operator's own hostname, but `install_opnmanager_agent.sh` has `PLUGIN_URL`
  hardcoded to `manager.example`, so a self-hosted installation does not currently
  serve its own agent tarball. Calling a product self-hosted while quietly relying
  on someone else's host is the kind of claim this release is meant to stop making.
  The README now says so and explains how to mirror the package.

- **Added the independence notice.** The project is not affiliated with or endorsed
  by Deciso B.V. or the OPNsense project, and now says so.

### Added

- **`scripts/demo_fixture.php`** — seeds a throwaway database with fictitious
  customers, sites and simulated telemetry so documentation screenshots never come
  from a live fleet. It refuses to run unless `OPNMGR_DEMO=1` and `DB_NAME` ends in
  `_demo`, refuses a database holding agent credentials, and writes nothing to
  `firewall_commands`, `agent_commands` or `request_queue` — it asserts those are
  empty before it exits, so a demo fleet has no path to instructing anything.
  Addresses come from the documentation ranges in RFC 5737 and RFC 3849 and
  hostnames from the reserved `.example` domain.

- **`scripts/capture_demo_screenshots.js`** — captures the README images from that
  demo environment at a consistent 1440×900, dark theme, sidebar pinned. It takes
  its credential from the environment and points at the demo instance, so unlike
  the live-installation capture path there is no redaction step that can silently
  fail to catch a hostname.

- **`docs/images/github/`** — five screenshots (dashboard, firewall health,
  configuration drift, fleet updates, incidents) with a `README.md` recording how
  they were produced and how to regenerate them.

- **`docs/github-about.md`** — the About description, Website decision and topic
  list for the repository page, with the reasoning for each change. Notably it
  recommends dropping the `multi-tenant` topic: customers are organisational
  groupings with no accounts and no login, so the topic advertises isolation the
  product does not implement.

---

## Version 3.21.3
**Released**: September 5, 2026 | **Agent**: v1.6.2

### Changed

- **Documented the Firewall Health feature.** It has shipped since 3.14.0 and was
  described in `README.md`, but `FEATURES.md` — the feature reference — had no
  section for it at all, and still listed the agent at v1.5.6 with no mention of
  health telemetry among its functions. Added a Firewall Health section covering
  gateways, VPN tunnels, services, certificates and CARP, including the service
  inventory's `configctl service list` source and the note that certificate
  private keys are never read.

- **The in-app changelog skipped the entire 3.21 line.** `getChangelogEntries()`
  stopped at 3.20.0, so the release that made the Health page work at all was
  invisible in the UI. Added a 3.21.0 entry covering the agent 1.6.0 release and
  the 1.6.1/1.6.2 fixes.

- **`docs/UPGRADING.md` told operators to update agents to 1.6.0** for health
  telemetry. That is the minimum that reports anything, but 1.6.0 always reported
  zero gateways and 1.6.1 counted unconfigured services as stopped, so the
  guidance now names 1.6.2 and says why.

---

## Version 3.21.2
**Released**: September 5, 2026 | **Agent**: v1.6.2

### Fixed

- **Every firewall reported services as stopped that were never configured.**
  `collect_services()` walked a hardcoded candidate list and treated a service as
  installed if `/usr/local/etc/rc.d/<name>` existed — true for everything shipped
  by an installed package, configured or not — and then hardcoded
  `"enabled": True` on the result. Since nothing ever set `enabled` to anything
  else, the fleet view's `enabled = 1 AND running = 0` test collapsed into "not
  running", so an unconfigured `openvpn`, `strongswan` or `radvd` counted as a
  stopped service on a perfectly healthy firewall. Both firewalls in the fleet
  showed "4 stopped" permanently, and every newly enrolled one would have too.

  The collector now reads `configctl service list`, which reports only the
  services OPNsense actually has configured — that being what "enabled" has to
  mean. On the live fleet this takes fw48 from four false positives to none, and
  it surfaces a genuine stopped service on fw51 (`senpai`, the Zenarmor engine)
  that the candidate list never covered.

  Multi-instance services (`dpinger` per gateway, `wireguard` per tunnel) are
  reported once per instance and are now merged, counting as up only when every
  instance is. A service whose status string cannot be parsed is omitted rather
  than assumed stopped, and an unreadable registry omits the whole section, so
  the server keeps the last known list instead of concluding every service
  vanished.

---

## Version 3.21.1
**Released**: September 5, 2026 | **Agent**: v1.6.1

### Fixed

- **The gateway health section was always empty.** With 1.6.0 deployed, VPN
  tunnels, services and certificates all reported, but every firewall showed no
  gateways at all. `configctl interface gateways status` returns the gateways as
  a bare object keyed by gateway name — `{"WAN_DHCP": {...}, "WAN_DHCP6": {...}}`
  — with no envelope, and `collect_gateways()` only looked for `items` or
  `gateways` keys, so it found neither and returned an empty list. It now falls
  back to treating any dict-shaped value as a gateway, while still accepting the
  enveloped and list shapes.

- **`~` was stored as a gateway address.** OPNsense writes `~` for a field it did
  not measure (an IPv6 gateway with no monitor reports `"address":"~"`,
  `"delay":"~"`). The numeric fields already ignored it by accident, but the text
  fields did not, so `~` was persisted and rendered as if it were an address.
  Unmeasured fields are now null.

---

## Version 3.21.0
**Released**: September 5, 2026 | **Agent**: v1.6.0

### Added

- **Agent 1.6.0 released — health telemetry actually ships.** The health
  collector had been sitting in `plugin/.../health_collect.py` since 3.17.0 with
  no tarball to carry it, so every firewall in the fleet reported the same thing:
  "Not reporting health — agent 1.5.6 (requires 1.6.0+)". The server side was
  complete the whole time (`health_ingest()`, the `firewall_gateways` /
  `firewall_vpn_tunnels` / `firewall_services` / `firewall_certificates` tables,
  `firewall_health.php`); only the package was missing.
  `downloads/plugins/os-opnmanager-agent-1.6.0.tar.gz` is now built and published,
  `AGENT_VERSION` and `downloads/AGENT_VERSION.txt` name it, and the release
  manifest is re-signed, so agents pick it up on their next check-in through the
  normal update path.

### Fixed

- **The installer never copied the health collector.** It installs
  `opnsense/scripts/OPNsense/OPNManagerAgent/*.sh` — a glob that silently
  excludes `health_collect.py`. Shipping the 1.6.0 tarball without fixing this
  would have upgraded every agent to a version whose `get_health_json()` finds no
  script, returns `{}`, and reports nothing: the same empty fleet view, now with
  a higher version number on it. The installer copies and chmods `*.py`, and the
  post-install verification fails loudly when `health_collect.py` is absent.

- **`watchdog.sh` was missing from the plugin source tree.** It shipped in every
  released tarball up to 1.5.6 but existed nowhere in `plugin/`, so packaging
  from source would have quietly dropped it from new installs. Restored from the
  1.5.6 artifact; a stale `__pycache__/` directory that would have been packaged
  alongside it is excluded.

- **The plugin installer was gitignored.** `downloads/` was ignored wholesale, and
  `install_opnmanager_agent.sh` is the only copy of that script — authored source,
  not a build product — so the fix above would have lived on the release host and
  nowhere else, and a fresh clone would have had no installer at all. `.gitignore`
  now excludes the built artifacts (tarballs, `manifest.json`,
  `AGENT_VERSION.txt`) while tracking the installer.

- **The 1.6.0 health gate is no longer a magic literal.** `firewall_health.php`
  hardcoded "requires 1.6.0+" in two places, unconnected to the agent version the
  rest of the application reasons about. Both now render
  `AGENT_HEALTH_MIN_VERSION`.

---

## Version 3.20.8
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Changed

- **`scripts/automated_backup.php` now queues through `queue_firewall_command()`**
  instead of inserting into `firewall_commands` directly. The direct insert left
  the primary nightly backup — the one that runs every night — with the weakest
  audit trail of any command the system issues: no `audit_log` entry at all,
  recorded as a raw `MEDIUM`-risk shell command rather than the structured
  `LOW`-risk `backup_upload` action, and with no `parameters`, so the command
  could not be joined back to the `backups` row it belonged to.

  Both nightly jobs now queue identically:

  ```
  Automated nightly configuration backup                 backup_upload  is_raw 0  LOW
  Automated nightly configuration backup (second pass)   backup_upload  is_raw 0  LOW
  ```

  It also deletes the `backups` row again if queueing fails, matching the second
  pass — leaving it would claim a backup that was never attempted, which is the
  false-coverage problem this whole cycle exists to prevent.

  Verified against both live firewalls: commands queued as `backup_upload` with
  `{"backup_id":N}`, two `command.action` rows added to `audit_log`, and the
  uploads landed and validated as before.

---

## Version 3.20.7
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Added

- **Backup retention and reaping are now scheduled**, at 03:30 in root's crontab
  with `--apply`, completing the nightly cycle:

  | | | |
  |---|---|---|
  | 01:00 | `scripts/automated_backup.php` | take the backup |
  | 02:00 | `cron/nightly_backups.php` | second pass, skips firewalls already covered |
  | 03:30 | `cron/prune_backups.php --apply` | enforce retention, reap fileless rows |
  | 04:00 | `scripts/check_backup_health.php --log` | verify the result and report |

  Prune runs before the check so the check sees the settled state. Root, because
  `/var/lib/opnmgr/backups` is `www-data:www-data 0750` and the reap exits 3
  rather than guessing when it cannot read the store. Failures go to syslog under
  `backup-prune` as well as the log file.

  `--apply` is destructive by design — the entry carries a comment saying so and
  naming the settings that govern it. It deletes nothing today: retention is 90
  days and the oldest backup is 2026-08-27, so the first real deletion is roughly
  three months out.

---

## Version 3.20.6
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Added

- **`cron/prune_backups.php` now reaps backup rows whose upload never arrived**,
  closing the gap recorded in 3.20.5. A row is created when the upload is
  *queued*, so one still without a file after a grace window (default 48h,
  `backup_fileless_grace_hours`, migration 0016; 0 disables) is never getting
  one — the firewall was offline, or the upload was rejected. Previously nothing
  removed them: `record_backup_failure()` annotates and keeps the row, and
  retention prunes only by age, so they accumulated and inflated the backup
  count.

  The pass runs after retention and reports by default like the rest of the
  script; `--apply` deletes, `--grace=N` overrides the window, `--no-reap` skips
  it. A dry run names the rows it would remove and why.

- **It refuses to reap when it cannot read the backup store.** Deciding what to
  delete depends on telling a *missing* file from an *unreadable* one, and
  `/var/lib/opnmgr/backups` is `www-data:www-data 0750` — run as another user,
  every backup looks missing and the pass would be deciding blind. It skips and
  exits 3 with one clear line, rather than emitting a warning per row as the
  first cut did.

### Fixed

- **`database/schema.sql` regenerated.** Migration 0015 drops and re-adds each
  foreign key, and MySQL names the backing index after the constraint when it
  creates one, so three indexes are now `<table>_ibfk_1` rather than
  `firewall_id`. Functionally irrelevant, but a fresh install loads `schema.sql`
  and would otherwise diverge from an upgraded one.

---

## Version 3.20.5
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Changed

- **The 170 backup rows with no stored file were removed.** 3.20.3 annotated
  them instead of deleting them, on the reasoning that the gap should stay
  visible in the record; with the cause fixed, verified and written up here,
  keeping 170 rows that describe backups which never existed was worse — the
  backups list read as 183 backups when 13 were real. Dumped to
  `backups_db/dangling_backup_rows_*.sql.gz` (170 INSERTs, counted against the
  pre-delete total) before deletion.

  `backups` is now 13 rows, all 13 resolving to a file on disk, all validated,
  spanning 2026-08-27 to 2026-08-31 — i.e. every row dates from after the upload
  fix, which is what honest backup coverage looks like here.

### Known gap

- **Nothing reaps a backup row whose upload never arrives.** `api/upload_backup.php`
  calls `record_backup_failure()` when an upload is rejected, which annotates the
  row but keeps it, and `cron/prune_backups.php` prunes only by age. So a
  firewall that is offline when its backup is queued still leaves a row with no
  file behind, and those will slowly accumulate again. They are no longer
  invisible — `scripts/check_backup_health.php` counts rows newer than the last
  successful upload and exits 2 — but reaping them is not automatic yet.

---

## Version 3.20.4
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Added

- **The backup coverage check is now scheduled**, at 04:00 in root's crontab,
  after both backup jobs (01:00 primary, 02:00 second pass). It must run as root
  or `www-data` — `/var/lib/opnmgr/backups` is `www-data:www-data 0750`, and the
  check refuses to answer rather than guess without read access.

- **`--log` records the verdict in `system_logs`.** A cron job that only appends
  to a file nobody opens is the same failure mode this check exists to catch, so
  the scheduled run writes an INFO/WARNING/ERROR row into the app's own log, and
  a non-zero exit additionally goes to syslog under the `backup-health` tag. The
  ERROR message names the uncovered firewalls rather than just counting them.

---

## Version 3.20.3
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Fixed

- **Nightly backups had not reached disk in months, and nothing said so.**
  `cron/nightly_backups.php` built its own upload command by hand:

  ```sh
  curl -k -X POST -F "backup=@$BACKUP_FILE" -F "firewall_id=NN" \
       https://manager.example/api/upload_backup.php
  ```

  That carries no agent credentials, and `api/upload_backup.php` has required
  them since 3.12.0 (`authenticateAgentRequest`), so every upload it queued was
  rejected. Three things then hid the failure: the command never checked curl's
  exit code, so the firewall reported it *completed*; the job created no
  `backups` row, so a rejected upload left no trace; and the surviving rows came
  from the other nightly job, which made the backup list look populated. The
  result was 170 rows describing backups that were never stored, and files on
  disk stopping dead at 2026-02-09.

  The job now uses `build_backup_upload_command()` — the same builder behind
  manual backups, bulk operations and pre-restore snapshots, which reads the
  agent's credential files on the firewall and fails on a non-zero curl exit. It
  also creates the `backups` row before queueing (so a rejection is recorded
  against it), routes through `queue_firewall_command()` for audit and risk
  level, and deletes the row again if queueing fails rather than leaving a claim
  of a backup that was never attempted. Verified end to end against both live
  firewalls: files on disk, `validated = 1`, checksums recorded.

- **Two nightly backup jobs were running.** `scripts/automated_backup.php` at
  01:00 (correct since 3.20.0) and `cron/nightly_backups.php` at 02:00 (broken).
  Rather than delete one, the 02:00 job is now a genuine second pass: it skips
  any firewall that already has a backup row for today, so it does nothing when
  the earlier run worked and takes a real backup when it did not. `--force` and
  `--dry-run` added.

- **The 170 rows with no file are annotated** rather than deleted, so the gap
  stays visible in the record instead of disappearing. Retention ages them out.

### Added

- **`scripts/check_backup_health.php`** — the reason this went unnoticed for
  months is that nothing measured backups, only counted rows. This resolves each
  firewall's most recent backup to an actual file on disk and reports coverage
  against a window (`--days`, default 2). Exit 1 if a firewall is uncovered, 2 if
  rows reference missing files, 0 when clean.

  It distinguishes a *missing* file from an *unreadable* one:
  `/var/lib/opnmgr/backups` is `www-data:www-data 0750`, so running as another
  user cannot see the files and would report healthy backups as absent — the
  dangerous direction to be wrong in. It refuses to answer and exits 3 instead,
  telling you to re-run as `www-data`. "Uploads failing now" is judged by rows
  newer than the last successful upload, not a fixed window, so it does not cry
  wolf for a week after every fix.

---

## Version 3.20.2
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Fixed

- **`check_versions.php` could not run in CI.** 3.20.1 made the newest released
  tarball in `downloads/plugins/` the authority for the agent version — correct
  locally, but `downloads/` is gitignored, so a fresh checkout has no release
  artifacts and the check aborted with "No released agent tarball found". It now
  falls back to the `AGENT_VERSION` constant, which is tracked in git, and skips
  only the checks a real release can answer (the unreleased-source-bump check and
  the source-vs-tarball comparison). README, `agent.sh` and CHANGELOG are still
  validated against it, so version drift is still caught on every push.

---

## Version 3.20.1
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Fixed

- **Health scores no longer cancel themselves out.** Both firewalls in the fleet
  graded A+ 88/100 despite one having a pending system update. The old weighting
  gave Updates 20 points and Uptime 15, so `fw-chi-edge01.northwind.example` lost 10 for its
  pending update and won back exactly 10 for its 13-day uptime, landing on the
  same score as the fully patched `fw-chi-edge02.northwind.example` — which was itself penalised
  10 points for the short uptime that its update reboot had produced. Patch level
  is now the heaviest component (30) and uptime a minor stability signal (15) that
  can no longer offset it. Grades were recalibrated so a firewall with pending
  updates cannot reach an A: the two firewalls now score 98 (A+) and 84 (B+).

- **Uptime parsing only understood `"N days"`.** Anything shorter — `"6 mins"`,
  `"0d 0h 4m"` — fell through to the catch-all branch worth 5 of 15 points, so
  every recently rebooted firewall took a silent 10-point hit. The parser now
  handles `13 days`, `6 mins`, `0d 0h 4m`, `up 5 days, 03:14` and
  `1 day, 2 hours`, and an unparseable value scores neutrally instead of badly.

- **A long uptime is no longer a bonus.** Over 365 days now scores *below* a
  normal uptime, since unapplied kernel patches are the usual cause. A pending
  `reboot_required` is scored explicitly.

- **The health calculation existed twice and the copies disagreed.** `inc/health.php`
  was used for sorting while a ~180-line inline duplicate in `firewalls.php` was
  used for display, and only the inline copy checked for major upgrades — so
  sorting by Health could order rows differently from the numbers beside them.
  Worse, `firewalls.php` computed `$latest_major_version` *after* the health-sort
  block, leaving it undefined there. There is now one implementation
  (`calculateHealthReport()`), used by both `firewalls.php` and `dashboard.php`,
  and the fleet version is resolved before sorting.

- **Agent version reconciled to a single constant.** `AGENT_VERSION` (1.6.0) and
  `LATEST_AGENT_VERSION` (1.5.6) were two hand-maintained literals that had
  drifted apart, so no agent could ever match the target and every firewall was
  permanently capped at 18 of 20 agent points. `LATEST_AGENT_VERSION` is now an
  alias of `AGENT_VERSION`, and `AGENT_VERSION` is authoritative for "newest
  installable agent".

- **Reverted the premature agent bump to 1.6.0.** `plugin/.../agent.sh` declared
  v1.6.0 and no such tarball was ever published, so the version pointed at a
  download that does not exist. The label is back to 1.5.6; the health-collector
  code it was bumped for stays in the plugin source and ships with the next real
  agent release. `downloads/AGENT_VERSION.txt` read `3.6.0` — an *application*
  version — and fed the signed release manifest's `agent_version`, advertising an
  agent that never existed; corrected to 1.5.6. README and the in-app changelog no
  longer describe the health collector as a shipped agent 1.6.0 feature.

### Changed

- **`scripts/check_versions.php` now takes the newest released tarball in
  `downloads/plugins/` as the authority for the agent version**, not the
  in-source `agent.sh`. Pointing the UI at a version that was bumped in source
  but never packaged tells firewalls to fetch a download that does not exist.
  The check now also covers the installer's `PLUGIN_VERSION` and
  `downloads/AGENT_VERSION.txt` (which read `3.6.0`, an application version, and
  fed the signed release manifest), and reports an unreleased source bump rather
  than propagating it.

### Added

- **Migration `0015_revalidate_firewall_fks.sql` — forces the database to
  re-check every foreign key that references `firewalls`.** A `firewall_agents`
  row was found for firewall 25, deleted months earlier, in a table carrying
  `ON DELETE CASCADE`. InnoDB enforces that on every ordinary write, so it can
  only have arrived while `foreign_key_checks` was 0 — a restore or an import.
  The same event left ~65,000 orphaned telemetry rows for that one firewall in
  five other tables whose constraints also said it was impossible. MySQL and
  MariaDB have no `VALIDATE CONSTRAINT`, so a constraint bypassed that way stays
  permanently unverified; the only way to make the server check is to drop it and
  add it back with checks on, which is what this does.

  It runs in two phases: phase one counts orphans for all 24 constraints and
  aborts naming the first offender without touching DDL, so a constraint is never
  dropped that could not be re-added. Verified against a clone of production —
  the abort path leaves all 24 constraints intact, delete and update rules come
  back byte-identical, and a re-run is a no-op.

  Applied on 2026-08-31 after clearing the last orphans. All 24 constraints are
  back with identical rules, and are now enforced rather than merely declared:
  deleting a firewall cascades to `firewall_agents` as it should, and inserting a
  row for a firewall that does not exist is refused with `ERROR 1452`.

- **`ssh_access_sessions` orphans were cleared, not kept.** They were initially
  exempted in `check_referential_integrity.php` as history worth outliving the
  firewall. That was wrong on the schema's own terms: the FK is
  `ON DELETE CASCADE` and `firewall_id` is `NOT NULL`, so the constraint is
  explicit that those rows die with their firewall, and the exemption would have
  blocked migration 0015 permanently. 19 rows for deleted firewall 25 (2025-11-10
  to 11-12) were backed up and removed; 70 rows for live firewalls are untouched.
  Only `audit_log`, which carries no foreign key at all, is still treated as
  history.

- **`scripts/check_referential_integrity.php` — the recurring guard.** No
  constraint definition can stop a *future* restore from bypassing checks again,
  so revalidating once is not a fix on its own. This reports orphans across every
  table referencing `firewalls` (`--all` also covers the 21 tables carrying a
  `firewall_id` with no constraint at all, `firewall_commands` among them), knows
  that `audit_log` and `ssh_access_sessions` orphans are history rather than
  defects, and exits 1 on anything actionable. Run it after any restore.

- **`scripts/check_agent_install.php` — flags firewalls whose agent install is
  missing its `etc/` tree.** A firewall in this state keeps checking in normally,
  so nothing in the fleet view looks wrong; it needs its own check. The report
  works out which release was current on each firewall's enrolment date and flags
  it only when that release was one of the affected packages — in-place upgrades
  never remove the two files, so only the original install matters. `--probe`
  queues the new read-only `agent_install_verify` action (LOW risk, no params) to
  turn that inference into ground truth on the next check-in; `--json` for
  scripting, exit 1 when anything is confirmed broken.

  The affected-release list is not just hardcoded: the script scans the published
  tarballs and treats a missing `etc/` tree as affected only where it is a
  *regression* — a release that lost a directory an earlier one had. Releases
  before 1.1.1 never carried `etc/` and used a different install layout, so they
  are correctly ignored. That scan found this same regression had happened once
  before, in **1.2.7 through 1.3.1**, and was fixed by accident at 1.3.2 without
  anyone noticing either the break or the repair.

- **`scripts/migrate.php` emitted a comment-only statement in some files.** Its
  splitter recognises a line comment as `-- ` with a trailing space, so a bare
  `--` separator line accumulated into the statement buffer instead. Harmless
  where the header runs into ordinary SQL — MySQL treats a leading `--` line as a
  comment — but a file whose comment header is followed by `DELIMITER` flushed
  that buffer on its own, and the server rejects an empty query. Every existing
  migration has bare `--` lines and would have hit this the moment one of them
  opened a stored-procedure block. The splitter now drops statements with no SQL
  left in them; all 16 migration files parse to the same statement counts as
  before.

### Packaging

- **Rebuilt the 1.5.6 agent tarball with its missing `etc/` tree.** The published
  1.5.5 and 1.5.6 packages contained only `opnsense/`; every release from 1.3.x
  through 1.5.4 also shipped `etc/inc/plugins.inc.d/opnmanageragent.inc` and
  `etc/rc.d/opnmanager_agent`. `install_opnmanager_agent.sh` copies both out of
  the archive and checks neither `cp` exit code, so a fresh install from 1.5.6
  carried on past two silent failures, printed a non-fatal
  `WARNING: Missing files: opnmanageragent.inc`, then ran
  `sysrc opnmanager_agent_enable="YES"` for a service whose rc.d script had never
  been installed — no OPNsense plugin hook, no startup script. Existing firewalls
  were unaffected: they were installed from an earlier package and upgraded in
  place, which is why the fleet kept checking in normally.

  The rebuild is the published 1.5.6 `opnsense/` tree byte for byte, plus the
  `etc/` tree from 1.5.4 (identical across 1.5.0-1.5.4). No source code was
  repackaged, so the unreleased health collector is *not* in it. Verified by
  replaying the installer's file operations against the new archive: all four
  copies succeed and the verify step reports nothing missing.
  sha256 `08df3d2d...905eba6d`, 24439 bytes; the original is kept at
  `downloads/plugins/archive/os-opnmanager-agent-1.5.6.tar.gz.pre-etc-fix-20260831`
  (`downloads/` is gitignored, so it is not recoverable from git).

- **`plugin/.../etc/rc.d/opnmanager_agent` was behind the shipped copy.** The
  hardened start/stop logic (stale-pidfile cleanup, `pkill -9` of orphaned agent
  processes) went into the package at 1.5.0 but was never written back to source,
  so the next build from source would have regressed it on every firewall. Source
  now matches what ships.

---

## Version 3.20.0
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Added

- **Backup retention is now enforced.** It has been configurable since 3.12.0 and
  applied by nothing. `backup_retention_days` was seeded at 90 by migration 0002
  and never read by any code; the settings UI wrote a separate
  `backup_retention_months` / `backup_retention_type` / `backup_min_keep` /
  `backup_max_keep` scheme that was also never read. Nothing anywhere deleted an
  old backup, so this installation was holding 519 backups going back to
  2025-11-10 under a nominal one-month policy.

  Retention is now a window in days (`backup_retention_days`, default 90, 0 to
  keep indefinitely) enforced by `cron/prune_backups.php`. The superseded
  months/count settings are removed by migration 0014, which carries an existing
  time-based policy across as months x 30 rather than silently widening it.

- **`backup_retention_min_keep` (default 3): the newest backups per firewall are
  never pruned, whatever their age.** Age alone is an unsafe deletion rule - a
  firewall that stopped checking in four months ago has nothing *but* backups
  older than the window, so a pure age sweep would delete every copy of its
  configuration at exactly the moment it is least recoverable.

- `cron/prune_backups.php` reports by default and deletes only with `--apply`,
  with `--days=` and `--floor=` overrides. Deleting configuration backups is not
  reversible, so the destructive mode is opt-in even for the scheduled job.

### Changed

- The backup retention settings dialog now asks for a window in days and a
  minimum to keep, replacing the two-mode months/count form whose values were
  never applied to anything.

### Fixed

- **A reboot was redelivered on every check-in, so one reboot request became a
  reboot loop.** `checkQueuedCommands()` resets any command sitting in `sent`
  for more than ten minutes back to `pending`, on the assumption that no result
  within that window means the agent never got it. That assumption does not hold
  for a reboot: the firewall stops executing partway through the command, so the
  agent that was going to POST the result dies with it. A result therefore never
  arrives, the command is reset to `pending`, and the firewall is handed its own
  reboot again the moment it finishes booting.

  Observed on `fw-chi-edge02.northwind.example` on 2026-08-31: command 8017 (`/sbin/reboot`) was
  queued at 12:28:01, and its `sent_at` had already been refreshed to 12:39:25 —
  a second delivery — with a third due at ~12:49. The duplicate guard in
  `api/reboot_firewall.php` does not help here, because nothing is queuing a new
  command; the same row is being reissued.

  Commands that take the box down — `/sbin/reboot`, `/sbin/halt`,
  `/sbin/poweroff`, `shutdown -r/-h/-p` — are now settled as completed when they
  time out rather than reset to pending, and are excluded from the timeout reset
  in both the general and update-agent command paths. The absence of a result is
  recorded as the expected outcome, with a note saying so, instead of being read
  as a delivery failure.

### Added

- `agent_command_is_unacknowledgeable()`, `agent_unacknowledgeable_command_sql()`
  and `settle_unacknowledgeable_commands()` in `inc/agent_commands.php`, with
  `tests/agent_command_retry_test.php` covering the loop directly.

- `find_expired_backups()` and `prune_expired_backups()` in
  `inc/backup_storage.php`, both scoped to an optional firewall id, with
  `tests/backup_retention_test.php`.

---

## Version 3.19.4
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Changed

- Reverted the 3.19.3 dashboard map changes. The new tiles and layout were worse
  than what they replaced; the network map is back to the OpenStreetMap basemap
  and its prior sizing.

---

## Version 3.19.2
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Fixed

- **`reboot_required` was never measured, only guessed** — and was wrong on both
  production firewalls simultaneously, in opposite directions.

  The agent has never reported a reboot flag; `reboot` appears nowhere in
  `agent.sh`. So `agent_checkin.php` takes its "agent doesn't support reboot
  detection — preserve existing value" branch on every single check-in, leaving
  the column writable only by code that inferred it: the old update path set it
  to `1` the instant a request was handed to the agent, and the update-recovery
  branches set it to `0` whenever a firewall reappeared with status `updating`.
  Neither consulted the firewall.

  The result: `fw-chi-edge01.northwind.example` asserted "reboot required" continuously from
  2026-03-04 — for roughly six months, across many actual reboots, its uptime at
  the time of the fix being 13 days — because a March update request set the flag
  and nothing could ever clear it. Meanwhile `fw-chi-edge02.northwind.example` reported *no*
  reboot needed immediately after installing a new base and kernel, with 187 days
  of uptime, because the recovery branch had cleared the flag.

  Reboot state is now derived from evidence the system actually has: the agent
  reports uptime, so the boot time can be estimated and compared against the
  completion time of the last update known to have installed successfully. A box
  that booted before that update has not started the new kernel and genuinely
  needs a reboot; with no successful update on record there is no evidence of a
  pending reboot and none is claimed.

- **An unreadable uptime no longer clears a real pending reboot.** The parser
  returns null rather than zero for `Unknown`, empty and unrecognised values —
  zero would have placed the boot instant at the check-in and silently marked
  every outstanding reboot as satisfied. When the state cannot be determined the
  stored value is left alone.

- **A failed update is not counted as installed.** The agent reports every
  command as `completed` regardless of outcome, so the derivation requires the
  `OPNMGR_UPDATE_EXIT=0` marker introduced in 3.19.1 rather than trusting command
  status.

### Added

- `inc/reboot_state.php`, with `tests/reboot_state_test.php` (22 assertions)
  covering uptime parsing, stale-flag recomputation, failed and unmarked updates,
  and the unreadable-uptime case. Wired into CI.

---

## Version 3.19.1
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Fixed

- **"Upgrade Firewall OS/Dependencies" left no evidence it had run**, which made
  a successful upgrade indistinguishable from a failed one.

  The button set a `firewalls.update_requested` flag and immediately returned
  success, claiming a "standalone updater" would process it within a minute. No
  standalone updater exists — `firewall_updaters` has never had a row.
  `agent_checkin.php` then cleared that flag the moment it read it, *before* the
  agent had run anything, and set `updates_available = 0` and
  `reboot_required = 1` on the assumption it would work. The agent executed the
  upgrade detached under `nohup` and never reported a result, and no row was
  written to `firewall_commands`, so the command history showed nothing at all.
  The firewall list then reloaded two seconds later into a page with no trace of
  the request.

  Confirmed on a production firewall: the upgrade genuinely ran and succeeded
  (26.1.3 → 26.1.11_10), but because nothing surfaced it the operator concluded
  the feature was broken and clicked three more times, dispatching the upgrade
  again on each click.

  Updates are now dispatched through the same tracked command queue as every
  other agent action, so each request produces a command row whose real output
  and outcome are recorded and visible in the history.

- **A full upgrade could be killed partway through.** The agent executes queued
  commands as `eval "$cmd" 2>&1 | head -1000`. A real upgrade emits far more than
  1000 lines — the 26.1.3 → 26.1.11 run pulled 99 packages — and once `head`
  exits, the writing process receives SIGPIPE. Routing updates through the
  command queue therefore exposed them to a truncation hazard the old detached
  path did not have. `install_updates` now redirects the updater's own output to
  `/var/log/opnmanager_update.log` and returns only a bounded tail, so the
  updater's stdout never touches that pipe.

- **Every command was reported as successful.** The agent hardcodes
  `"status":"completed"` when reporting back and never captures or transmits the
  exit code, so a failed upgrade looked exactly like a successful one.
  `install_updates` now echoes its own exit status as a parseable marker, which
  the server reads to decide the real outcome; the marker is written into the log
  as well, so it survives a reboot that cuts the report short. An upgrade that
  reports back without a recognisable marker is recorded as `unconfirmed` rather
  than assumed to have worked.

- **The server asserted post-update state before any work had been done.**
  `agent_checkin.php` set `updates_available = 0` and `reboot_required = 1` at
  the moment a request was handed to the agent. A request that never executed
  still left the server reporting "no updates available, reboot required". Both
  values now come only from what the agent actually reports.

### Added

- Requesting an update while one is already pending or in flight no longer
  queues a second one; the endpoint returns the existing command id, so repeat
  clicks are harmless.

### Changed

- The firewall list shows the queued command number after a successful request
  and no longer reloads the page two seconds later — that reload erased the only
  feedback the operator had just been given.
- `api/update_firewall.php` is gated on the `update.install` capability rather
  than a blanket admin check, matching the other update paths.

### Removed

- `triggerOPNsenseUpdate()` and `triggerAgentUpdate()` in
  `api/update_firewall.php` — curl-based helpers that nothing ever called.

---

## Version 3.18.0
**Released**: August 31, 2026 | **Agent**: v1.5.6

### Fixed

- **The Security Status panel was hardcoded.** Every firewall displayed
  "SSH Access — Enabled — Port 22" and "API Authentication — Enabled" with green
  ticks, as static HTML, regardless of its configuration. A static green tick on
  a security panel is worse than no panel, because it gets read as evidence
  during an audit.

  It is now computed per firewall. SSH exposure distinguishes four states —
  service disabled, running with no WAN rule permitting it, WAN with source
  restrictions, and open to any source — because those carry very different risk
  and the old panel rendered all four identically. The panel also shows root
  login and password authentication settings, the WAN rules permitting SSH with
  their sources, and real agent authentication state.

  An unrecognised rule source is treated as open rather than assumed safe:
  guessing in the permissive direction on a security panel is the wrong way
  round.

- **Unreadable backups were silently treated as missing.** `resolve_backup_path()`
  returned null for both, so `drift_latest_backup()` quietly fell back to an
  older readable configuration. Backups live in a `www-data`-only directory, so
  anything running as another user answered from stale data with no indication —
  a configuration six months out of date was used to answer whether SSH was
  exposed to the internet.

  The two cases are now distinguished, including the case where a file cannot
  even be stat'd because an ancestor directory is not traversable.
  `drift_config_freshness()` reports which configuration an answer came from and
  whether newer ones were skipped, and the UI surfaces it.

### Changed

- The `ssh_on_wan` configuration check is split in two:
  `ssh_open_to_world` reports WAN rules permitting SSH from **any** source — the
  finding that actually matters — while `ssh_on_wan` remains informational and
  includes source-restricted management access. Reporting both identically is
  how a restricted management rule gets mistaken for an exposed service.

---

## Version 3.17.1
**Released**: August 27, 2026 | **Agent**: v1.5.6

### Removed

- `cron/check_offline_firewalls.php`, superseded by `cron/evaluate_alerts.php`.
  It emailed whenever a firewall had been silent longer than a threshold and a
  60-minute timer had elapsed, with no notion of an ongoing problem: it could
  not say "still down", never said "back online", and gave nobody anything to
  acknowledge. The evaluator opens and resolves incidents instead.

  It was scheduled in **both** the root and the administrator crontab at
  one-minute intervals, so it had been running twice a minute. Both entries are
  gone, replaced by a dated comment so the removal is discoverable rather than
  an unexplained gap in the schedule.

  Its 8.2 MB log file, written into the `cron/` directory inside the document
  root, has been removed with it.

---

## Version 3.17.0
**Released**: August 27, 2026 | **Agent**: v1.5.6

AI redaction, dashboard roll-ups and the closing security pass.

### Fixed - security

- **Configuration was sent to external AI providers unredacted.**
  `api/ai_scan.php` put the entire raw `config.xml` into the prompt. An OPNsense
  configuration carries user password hashes, X.509 private keys, WireGuard
  private keys, IPsec pre-shared keys, RADIUS and LDAP bind secrets and SNMP
  community strings. All of it was being transmitted to a third party, and none
  of it helps a model reason about whether a rule set is safe.

  `inc/ai_redaction.php` now strips credential material first. Structure is
  preserved so the model still sees that a key exists and where, along with
  non-secret context such as a certificate's description. Redaction cannot be
  switched off, and a configuration that fails to parse is refused rather than
  falling back to the raw document.

- **AI is now opt-in and off by default.** An administrator sees an explicit
  disclosure of what is and is not transmitted, and must acknowledge it before
  enabling. Nothing in the product depends on AI: configuration search, security
  checks, health, updates, drift, alerting and backups all work with it off.

- `api/tunnel_management.php` allowed any signed-in user, including a read-only
  one, to kill tunnels, reset all sessions and run privileged commands. It now
  requires the `tunnel.close` capability for state-changing actions.

- `ai_reports.php` called `unserialize()` on values originating in AI provider
  responses without restricting classes.

- Shell interpolation escaped across `system_backup.php`, `security_scan.php`,
  `update_docs_trigger.php` and the tunnel management scripts.

- `ai_settings.php` included the page header before checking authorisation, so
  the page shell was already on the wire when a redirect should have been sent.

### Added

- **Dashboard roll-up tiles**: reboots pending, gateways down, VPN tunnels down,
  configuration drift, backup failures, certificate expiry, critical incidents
  and firewalls in maintenance. A tile only appears when its count is non-zero,
  so the strip stays a triage surface rather than a wall of zeros, and each one
  links to the page that can resolve it.

- **`scripts/check_versions.php`** enforces a single authoritative version
  source. `VERSION` and the agent's own `AGENT_VERSION` line are authoritative;
  the README badge, `inc/version.php` constants and the CHANGELOG heading are
  derived and checked in CI, so they cannot silently drift apart again. `--fix`
  rewrites the derived references; a missing CHANGELOG entry is never
  auto-written.

- `tests/ai_redaction_test.php` — 36 assertions, every one of them about
  material that must not leave the server.

---

## Version 3.16.0
**Released**: August 27, 2026 | **Agent**: v1.5.6

Fleet update management, bulk operations and configuration search.

### Added

- **Fleet update view**: customer, site, current and available version, agent
  version, update and reboot state for every managed firewall, filterable by
  ring and by whether an update is pending.

- **Update rings** (canary, pilot, production). These are a rollout mechanism,
  not customer tiers: a canary firewall belongs to a customer like any other,
  and the ring says nothing about that customer's importance. Progression
  between rings is manual unless a campaign explicitly enables auto-progress,
  and a ring containing any failure never counts as clean - so automatic
  progression cannot roll a bad release onward.

- **HA-safe updates.** If two firewalls are a CARP pair, dispatching to both at
  once takes the customer offline. The dispatcher never dispatches to a firewall
  whose HA partner is mid-update, prefers the BACKUP member first so the MASTER
  keeps serving, and holds the second member until the first is back online with
  CARP settled. When health cannot be confirmed it holds with a stated reason
  rather than guessing.

- **Bulk operations** across selected firewalls. High-risk actions require
  typing a confirmation phrase that includes the target count, so confirming a
  3-firewall reboot does not also confirm a 300-firewall one. Raw shell is
  deliberately absent from the bulk catalogue: "run this command on every
  firewall" should not be reachable by accident.

- **Fleet configuration search**, deterministic and reproducible, over the
  stored configuration backups. Named checks answer the common questions (SSH
  reachable from WAN, web GUI on WAN, any-to-any pass rules, UPnP enabled, SSH
  password auth, missing DNS servers), alongside literal and CIDR matching. AI
  is not in the path.

- **Agent health**: version currency against the published release, check-in
  punctuality measured against the agent's own interval, authentication state,
  signing support and clock skew.

### Fixed - security

- The configuration restore path built its download URL from the
  client-supplied `Host` header, omitted the scheme entirely, and pointed at
  `download_backup.php`, which requires an operator's browser session that a
  firewall does not have. Restores now go through an agent-authenticated,
  single-use token endpoint.

### Added - restore safety

- The backup is validated and checksum-verified before anything is dispatched, a
  pre-restore snapshot is taken first, the firewall's hostname must be typed to
  confirm the target, and success is recorded only once the agent has checked in
  *after* the restore. A restore whose agent does not return within the
  verification window is failed rather than assumed successful.

---

## Version 3.15.0
**Released**: August 26, 2026 | **Agent**: v1.5.6

Incident-based alerting and maintenance windows.

### Added

- **Alerting is now incident-based.** An incident is one ongoing problem: opened
  when a condition first becomes true, updated while it persists, resolved when
  it clears. The previous behaviour sent an email whenever a condition was true
  and a crude 60-minute timer had elapsed, so it could never say "still down",
  never said "back online", and gave nobody anything to acknowledge.

- **Lifecycle**: OPEN / ACKNOWLEDGED / RESOLVED. Acknowledging stops
  notification without closing the incident, because the problem is still there.
  Incidents auto-resolve when the condition actually clears, and the released
  dedupe key means the same condition recurring later opens a *new* incident
  rather than reopening the old one - so separate outages stay separate.

- **Notification backoff** of 60m, 120m, 240m with a repeat limit. An offline
  firewall no longer notifies every couple of minutes forever.

- **17 alert types**: firewall offline, gateway down/degraded/flapping, VPN
  tunnel down, CARP fault, service stopped, certificate expiring/expired,
  sustained CPU/memory/disk, configuration drift, backup failure, update
  failure, outdated agent, and repeated agent authentication failures.

- **Maintenance windows** scoped to a firewall, a site or a whole customer,
  resolved hierarchically. During a window agents keep checking in, health keeps
  being collected and displayed, and incidents are still opened and recorded.
  Only the outbound notification is withheld, and the suppression is written to
  the incident's event trail. Discarding the events would lose the record of
  what happened during exactly the period somebody was working on the box.

- `cron/evaluate_alerts.php` asserts the current truth of every condition and is
  idempotent: running it more often produces the same incidents, not more of
  them. Installed at five-minute intervals.

- `tests/alerting_test.php` — 49 assertions covering deduplication, the
  lifecycle, acknowledgement, backoff, scope resolution and suppression.

### Fixed

- The maintenance lookup cache was per-process with no way to invalidate it, so
  a long-running evaluator, or a window created during a request, would read
  stale state. It now carries a generation counter that `maintenance_reset_cache()`
  bumps.

---

## Version 3.14.0
**Released**: August 26, 2026 | **Agent**: v1.5.6

Configuration drift and OPNsense-specific health.

### Added

- **Configuration drift**, built on the configuration backups the fleet already
  uploads rather than a parallel snapshot system. An operator marks a backup as
  the baseline; each firewall's newest backup is compared against it.

  The comparison is semantic, not textual. Two backups of an untouched firewall
  routinely differ by hundreds of lines purely in serialisation - `<item />`
  versus `<item/>`, quoting of the XML declaration, indentation - and the
  `<revision>` block is stamped on every save. Comparing text reports drift on a
  firewall nobody has touched. The XML is parsed into a canonical form with
  sibling order normalised and volatile fields removed, then hashed per section.
  On the reference installation this reduced 782 differing lines between two
  real backups to a single true finding.

  Section-level attribution, readable diffs that name a changed rule by its
  description, acknowledgement (which does not move the baseline), and
  promote-to-baseline. Detecting drift never restores anything.

- **Firewall health**: gateways (status, latency, packet loss, default gateway,
  and transition history so flapping is visible), VPN tunnels for WireGuard,
  OpenVPN and IPsec (state, peer, endpoint, latest handshake, byte counters),
  CARP/HA state rolled up per node with peer resolution, services, and
  certificate expiry with configurable 30/14/7 day thresholds.

  Only what an agent reported is shown. A firewall that does not run OpenVPN has
  no OpenVPN row rather than a permanently "stopped" one, and a firewall on an
  older agent reads as "not reporting health" rather than as a wall of failures.

- **The agent health collector** (`health_collect.py`, in the plugin source pending
  an agent release) collects the above. Each collector is
  independent and degrades to an omitted section rather than failing check-in.
  Certificate METADATA only: the `<prv>` private key element is never read.

- `tests/health_drift_test.php` — 48 assertions covering canonicalisation, noise
  rejection, drift attribution, ingestion, transitions, pruning and validation.

### Fixed

- Gateway latency and loss arriving with units (`"12.4 ms"`, `"0.0 %"`) were
  stored as NULL, because the server required a strictly numeric value.
- The drift differ compared a single repeated element against a list of them
  field by field, so adding one firewall rule reported one "modified" line per
  field of the first rule instead of one addition.
- Drift could not locate a current configuration on installations with long runs
  of backup rows whose upload never arrived; the lookup gave up after a fixed
  window instead of paging back to the newest readable file.

---

## Version 3.13.0
**Released**: August 26, 2026 | **Agent**: v1.5.6

MSP operations release: staff roles, the customer/site model and fleet search.

### Added

- **MSP staff roles.** Administrator, Technician and Read Only, defined once in
  `inc/permissions.php` as a capability-to-roles matrix. Unknown capabilities deny
  and are logged; a corrupted session role degrades to read-only. Structured
  commands derive their required capability from the catalogue's risk level, so a
  technician can restart a service but not reboot a firewall.
- **Customer and site model.** `Customer -> Site -> Firewall(s)` with real
  `customer_id` / `site_id` foreign keys. Customers gain a short code, active flag,
  timezone, tags and a default maintenance window; sites add name, code, timezone,
  address, notes and their own window. Customers remain organisational containers
  and have no accounts.
- **Global fleet search.** Header typeahead plus a results page. Qualifiers
  `customer:`, `site:`, `tag:`, `version:`, `agent:`, `ip:`, `interface:`, `vpn:`
  and `status:` combine with AND; a bare CIDR matches addresses inside the range,
  computed with INET_ATON rather than string prefixes.
- **Audit log UI** with filters for action, user, firewall, result and date range.
- `tests/msp_test.php` — 58 assertions covering roles, customers/sites and search.

### Fixed

- The Customers page counted firewalls by matching `customer_name`, which was empty
  for every firewall linked through `customer_group`, so customers with firewalls
  reported a count of zero. The delete guard used the same query, so such a customer
  could be deleted and orphan its firewalls.
- `customers.php` included the page header before checking authorisation, so the
  page shell was already on the wire when the login redirect was attempted.
- `users.php` wrote `$_POST['role']` into the database with no allow-list.
- System Update reported "update available" whenever the local commit differed from
  GitHub, including when the checkout was ahead of the remote. It now uses git
  ahead/behind counts and distinguishes up to date, behind, ahead and diverged.
- Update pulls ran `git pull origin main` regardless of the checked-out branch,
  ignored `git stash` failures, and never applied database migrations.
- The `04-customers.php.png` screenshot filename typo, the redaction patterns that
  blanked dotted identifiers and clock times, and theme forcing that produced two
  identical light-mode captures.

### Security

- The update wrapper ran `chmod -R a+r` over the production directory, making `.env`
  world-readable on every update, and `chmod 777` on the backups directory.
- The screenshot tool sat in the document root with the administrator password
  hardcoded in it and was publicly served over HTTPS.

---

## Version 3.12.0
**Released**: August 26, 2026 | **Agent**: v1.5.6

Security release. Full architecture in [SECURITY.md](SECURITY.md).

### Fixed - security

- **Remote code execution.** `api/upload_backup.php` wrote the agent-supplied filename
  into `/var/www/opnsense/backups`, which is inside the document root and matched by the
  nginx `location ~ \.php$` block, so an authenticated agent could upload a `.php` file
  and execute code as `www-data`. Backups now store outside the web root under
  server-generated names and must parse as an `<opnsense>` configuration.
- **Cross-firewall IDOR.** `api/command_result.php` authenticated the agent then updated
  `firewall_commands` with no firewall scoping, letting any agent finalise and overwrite
  another firewall's command result.
- **Unauthenticated tunnel access.** `tunnel_proxy.php` authenticated on
  `ssh_access_sessions.id`, an `AUTO_INCREMENT` integer, while describing it as
  "unguessable". Sessions now record an owner and a bearer token.
- **Unsigned update chain.** Agent updates ran `fetch -o - <url> | sh`. Now Ed25519-signed
  manifest plus SHA-256 per artifact, atomic install and rollback.
- **Weak agent credential.** `hardware_id` (md5 of hostid or WAN MAC) was the only
  credential, and `api_key` was unset so its check was a no-op. Per-firewall API keys and
  HMAC signing secrets, provisioned over the authenticated check-in and pinned on use.
- Unauthenticated root-executing endpoints removed or authenticated, including 13 stale
  incident scripts, three of which carried auth keys hardcoded in a public repository.
- `agent_token` was read but never verified on two telemetry endpoints.
- Path traversal in `api/repair_status.php` and `api/ssh_install_status.php`.
- `api/get_client_ip.php` preferred caller-controlled headers over `REMOTE_ADDR`.
- Maintenance scripts and data directories were web-reachable; `/scripts/*.php` returned
  its own source and `/backups/*.php` executed.
- `chmod -R a+r` in the update wrapper made `.env` world-readable on every update, and
  `chmod 777` made the backups directory world-writable.
- The screenshot tool in the web root contained the administrator password in plaintext
  and was publicly served.
- No CSRF on the login form; `session.cookie_secure` forced on while a plain-HTTP vhost
  was served; session user agent recorded but never checked.

### Fixed - bugs

- Configuration backup uploads had been failing since 2026-02-09: the queued command
  carried no credentials, so rows were created nightly but no file reached disk.
- `api/trigger_agent_update.php` called `verify_session()`, which is defined nowhere, so
  every agent-update request returned a 500.
- `api/get_commands.php` bound `LIMIT` as a parameter, which fails under native prepares.
- `agent_checkin.php` read `$firewall_status` about a hundred lines before it was
  assigned, clobbering in-progress `updating` state on every check-in.
- The System Update page compared commit hashes for inequality, so it reported "update
  available" whenever the checkout was *ahead* of the remote; it also trusted a
  hand-maintained `COMMIT` file that had drifted from the real HEAD. It now uses git
  ahead/behind counts and distinguishes up to date, behind, ahead and diverged.
- `git pull origin main` ran regardless of the checked-out branch, and a failed
  `git stash` was ignored. Pulls are now fast-forward only on the current branch's
  upstream and abort on a dirty tree.
- Database migrations were never applied after an update pull.
- Removed a hardcoded `firewall_id == 21` branch that falsified LAN IP, IPv6 and uptime.

### Added

- Central agent authentication (`inc/agent_auth.php`), used by 22 endpoints.
- Optional HMAC-SHA256 signed agent requests with nonce replay protection and a
  compatibility mode so installed agents are not disconnected.
- Secret encryption at rest (XChaCha20-Poly1305) keyed from `OPNMGR_MASTER_KEY`.
- Signed release manifests and a verifying agent installer with rollback.
- Structured remote operation catalogue with validated parameters
  (`api/queue_action.php`), alongside an explicitly privileged, audited raw shell path.
- MSP staff roles (Administrator, Technician, Read Only) defined in one capability matrix.
- Application audit log with central credential redaction.
- Database migration runner (`scripts/migrate.php`), idempotent and checksummed.
- Security regression suite (`tests/security_test.php`, 29 assertions) and GitHub Actions
  CI covering lint, dependency audit, ShellCheck, the suite, and an upgrade-path job.
- nginx hardening snippet and a CLI guard for maintenance scripts.

### Changed

- Backups are stored outside the document root with SHA-256 checksums and XML validation.
- Agent credentials moved to `agent_api_key` / `agent_api_secret`; `api_key` and
  `api_secret` return to meaning the OPNsense box's own REST API credentials.
- Documentation describes OPNManager as self-hosted MSP software; customers are
  organisational containers for grouping firewalls, not accounts.

---

## Version 3.11.8
_Released: August 6, 2026_

### Changes

- **Migration Now Drops the Obsolete `alert_recipients` Table** `database/alert_system_schema.sql`
  v3.11.7 stopped *creating* the table; this release also removes it from databases that still
  carry it, via `DROP TABLE IF EXISTS alert_recipients;`.

  **This makes the file destructive** — back up before running it. Any rows still in
  `alert_recipients` are discarded. The file header carries a prominent warning and the cleanup
  section documents exporting them (`SELECT * FROM alert_recipients;`) and recreating them under
  Alerts > Notifications first. `DROP TABLE IF EXISTS` makes it a no-op on databases that never
  had the table, so re-running remains safe.

  Verified across all three paths: an old database holding the table with data (dropped, exit 0),
  a re-run against the same database (no-op, exit 0), and a fresh install that never had it
  (exit 0). The five real `alert*` tables are untouched in every case.

---

## Version 3.11.7
_Released: August 6, 2026_

### Changes

- **Removed Obsolete `alert_recipients` Table** `database/alert_system_schema.sql`
  The table definition and its sample-recipient `INSERT` are gone. Nothing in the codebase
  referenced the table, and it existed in no database on the reference host — recipient
  configuration lives in `alert_notifications`. Running this file no longer creates a dead table.

  `database/schema.sql` was unaffected (it never contained the table, having been generated from
  the reference installation). Existing databases that still carry the orphan table are left
  untouched; the file header documents the manual `DROP TABLE IF EXISTS alert_recipients;` for
  anyone who wants to clean it up.

---

## Version 3.11.6
_Released: August 6, 2026_

### Changes

- **Published Remaining Upgrade Migrations** `database/alert_system_schema.sql`, `database/migrate_v3.4.0.sql`
  Both were still excluded by the `*.sql` ignore rule. They are only needed by installations that
  predate the alert system and agent v3.4.0 respectively — `database/schema.sql` already covers both
  for fresh installs — but they are now tracked so existing deployments can upgrade from a clone.
  Each carries a header stating that fresh installs do not need it. The `*.sql` negation was widened
  to `database/*.sql`, with `database/credentials*.sql` explicitly re-ignored.

  Noted while publishing: the `alert_recipients` table in `alert_system_schema.sql` is obsolete —
  no PHP file references it and it does not exist in the reference installation (recipient
  configuration now lives in `alert_notifications`). It is retained so the file still applies
  cleanly to an old database, and flagged in the file header.

---

## Version 3.11.5
_Released: August 6, 2026_

### Bug Fixes

- **Database Schema Missing From Repository** `.gitignore`, `database/schema.sql` ([#6](https://github.com/agit8or1/OPNMGR/issues/6))
  A blanket `*.sql` ignore rule meant `database/schema.sql` was never committed, so the install step
  documented in the README (`mysql -u root -p < database/schema.sql`) failed on every fresh clone.
  Added negation rules for the shipped schema and migrations, and published a complete, current
  schema: all 59 tables plus the `v_firewall_wan_status` view and the static reference data
  (agent command allowlist, feature catalogue). The stale v2.0.0 schema covered only 9 tables.
  _Fixed by: Claude Code_

- **README Install Steps Referenced Non-Existent Files** `README.md`
  Quick Start told users to copy `inc/db.php.example`, which does not exist — configuration is via
  `.env`. Rewritten with the real sequence: composer install, schema import, database user creation,
  `.env` setup, and admin account creation.
  _Fixed by: Claude Code_

### New Features

- **First-Admin Bootstrap Script** `scripts/create_admin.php`
  A fresh install had no way to create the initial administrator. This CLI script creates an admin
  account interactively (with hidden password entry) or from arguments, using the same
  `password_hash()` scheme `inc/auth.php` verifies against.

- **Schema Generator** `scripts/generate_schema.sh`
  Regenerates `database/schema.sql` from a live installation so the published schema cannot drift
  again. Output is idempotent and carries no user, firewall, credential or customer data.

---

## Version 3.8.6
_Released: February 24, 2026_

### Critical Bug Fixes

- **Reboot Required Never Clearing** `agent_checkin.php`
  `reboot_required` flag could never be cleared by agent check-ins because the code read from `$_POST` (empty for JSON requests) instead of `$input`. Once set to 1, it was permanent.
  _Fixed by: Claude Code_

- **Updates Available Stuck After Manual Update** `agent_checkin.php`
  `updates_available=1` persisted even when `current_version` matched `available_version`. Added sanity check to clear stale flag.
  _Fixed by: Claude Code_

- **Update Button Click Did Nothing** `firewalls.php`
  `event.target` hit the `<i>` icon inside the button, not the button itself. Fixed with `.closest('button')`.
  _Fixed by: Claude Code_

- **check_updates.php Was Demo Code** `api/check_updates.php`
  Endpoint used hardcoded version strings and `rand(0,1)`. Rewritten to trigger real update check on next agent check-in.
  _Fixed by: Claude Code_

### New Features

- **Update Status Animation** `firewalls.php`
  Animated "Updating..." state with progress bar and status text in the Updates column when firewall is updating. Status column shows blue spinning badge.

- **Clickable Reboot Required Badge** `firewalls.php`
  "Reboot Required" badge is now a clickable button that triggers a firewall reboot with confirmation dialog.

- **Toast Notifications** `firewalls.php`
  Replaced browser `alert()` dialogs with styled toast notifications for update, reboot, and check actions.

- **Chart Timeframes: 1h, 4h, 12h** `firewall_details.php`
  Added 1 Hour, 4 Hours, and 12 Hours to the time frame dropdown. All chart APIs updated from days to hours parameter with adaptive aggregation intervals.

- **Stuck Update Auto-Recovery** `agent_checkin.php`
  Firewalls stuck in `updating` status for >15 minutes auto-recover to `online` on next agent check-in.

- **Force Update Check on Reboot** `agent_checkin.php`
  When `reboot_required` transitions from 1→0 (firewall rebooted), forces immediate update check instead of waiting 5 hours.

### Improvements

- Health score no longer penalizes for missing OPNsense API credentials (agent system doesn't use them)
- Reboot API rewritten with JSON support, CSRF validation, admin requirement, and duplicate command prevention
- Added missing `checkUpdates()` JavaScript function
- "Reboot Required" badge hidden during active updates (redundant)

### Files Modified
- `agent_checkin.php` - $_POST→$input fix, sanity checks, stuck recovery, reboot transition
- `firewalls.php` - Update animation, reboot button, toast notifications, health score fix
- `api/update_firewall.php` - No changes (was already correct)
- `api/check_updates.php` - Complete rewrite
- `api/reboot_firewall.php` - Complete rewrite with JSON/CSRF support
- `firewall_details.php` - Added 1h/4h/12h timeframes
- `api/get_traffic_stats.php` - Hours parameter, adaptive aggregation
- `api/get_system_stats.php` - Hours parameter, adaptive aggregation
- `api/get_latency_stats.php` - Hours parameter, adaptive aggregation
- `api/get_speedtest_results.php` - Hours parameter

---

## Version 3.6.0
_Released: February 11, 2026_

### New Features

- **Configurable Speedtest Intervals** `firewall_details.php`, `schedule_speedtest.php`
  Per-firewall speedtest scheduling with configurable intervals: every 2, 4, 8, 12, or 24 hours, or disabled entirely. Default is every 4 hours. Replaces the previous random once-daily scheduling with interval-based logic. Includes deduplication to prevent queuing when a test is already pending.
  _Implemented by: Claude Code_

### Database Changes

- Added `speedtest_interval_hours` column to `firewalls` table (INT, default 4)
  - `0` = disabled, `2/4/8/12/24` = hours between tests

### Files Modified
- `/var/www/opnsense/firewall_details.php` - Added speedtest interval dropdown and POST handler
- `/var/www/opnsense/api/schedule_speedtest.php` - Rewritten with interval-based scheduling logic
- `/var/www/opnsense/inc/version.php` - Version bump to 3.6.0

---

## Version 2.2.3
_Released: December 11, 2025_

### 🐛 Bug Fixes

- **Tunnel Proxy HTTPS Protocol Support** `tunnel_proxy.php v2.0.2`
  Fixed "Empty reply from server" errors in tunnel proxy system. Root cause: tunnel_proxy.php was using HTTP to connect to HTTPS-only SSH tunnels (port 443). Updated both initial requests (line 122) and redirect handlers (line 414) to use correct protocol based on firewall's web_port setting. After-login redirects now work correctly.
  _Fixed by: Claude Code_

- **SSH Tunnel Duplicate Process Prevention** `infrastructure`
  Resolved issue where multiple SSH tunnel processes were being created on the same port, causing connection conflicts. Implemented cleanup of duplicate tunnels before establishing new connections.
  _Fixed by: Claude Code_

- **OPNsense Agent Stability** `agent`
  Resolved agent check-in failures on fw-chi-edge02.northwind.example (FW 48). Agent was being killed by reinstall commands without proper restart. Implemented proper service restart procedures.
  _Fixed by: Claude Code_

### 🎨 User Interface

- **About Page Enhancement** `about.php`
  Enhanced version information display to show all version numbers in organized sections. Now displays Application Versions (app, agent, tunnel proxy, database, API) and Dependencies (PHP, Bootstrap, jQuery) with color-coded badges for better visibility.
  _Improved by: Claude Code_

### 📦 Technical Details

**Files Modified:**
- `/var/www/opnsense/tunnel_proxy.php` (v2.0.1 → v2.0.2)
  - Line 122: Initial curl_init now uses `{$protocol}://` instead of hardcoded HTTP
  - Line 414: Redirect handler now uses `{$protocol}://` instead of hardcoded HTTP
  - Line 512: Debug logging updated to show correct protocol
  - Protocol determination: `($web_port == 443) ? 'https' : 'http'`

- `/var/www/opnsense/inc/version.php`
  - APP_VERSION now reads from VERSION file (not hardcoded)
  - Added TUNNEL_PROXY_VERSION constant (v2.0.2)
  - Corrected AGENT_VERSION from 3.7.7 to 1.4.0
  - Added tunnel_proxy to getVersionInfo() array
  - Updated getChangelogEntries() with v2.2.3 release

- `/var/www/opnsense/about.php`
  - Removed deprecated "Update Agent" section
  - Added comprehensive version display
  - Added Dependencies section (PHP, Bootstrap, jQuery)
  - Improved visual organization with badges

- `/var/www/opnsense/doc_viewer.php`
  - Updated "about" page version display to show all version numbers
  - Added Agent release date and min supported version
  - Added Tunnel Proxy, Database Schema, and API versions
  - Added Dependencies section (PHP, Bootstrap, jQuery)
  - Changed title from "Version Information" to "Application Versions"

**Components Affected:**
- Tunnel Proxy System
- SSH Tunnel Management
- OPNsense Agent (v1.4.0)
- Version Management System

**Upgrade Notes:**
- No database migrations required
- PHP opcache cleared automatically on deployment
- Existing active tunnel sessions continue to work
- No action required from users

---

## Version 2.4.0
_Released: September 17, 2025_

### 🚀 Improvements

- **Sidebar Menu Removed** `ui`
  Removed duplicate sidebar navigation menu to simplify interface and reduce clutter. Main navigation now consolidated to header menu only.
  _by system_


---

## Version 1.0.1
_Released: September 16, 2025_

### 📦 Updates Applied

- **Marketing Website Disable Update** `Agent`
  Added marketing website disable functionality to agent. Updated agent script to automatically disable port 88 services. Added disable_marketing_website.sh script for manual execution. Improved security for managed firewall deployments.
  _by OPNmanager System_


---
