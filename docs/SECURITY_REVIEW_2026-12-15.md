# Security review of 2026-12-15 — resolution (3.119.0)

Reviewed commit: `ef5eab3` (3.118.1). Fixed in 3.119.0. Every fix has a regression test that CI runs, and each new
regression suite was run against the reviewed code to confirm it fails there.

Upgrading: the normal update (`system_update.php` or `scripts/deploy.sh` + `scripts/migrate.php`) applies migrations
0064 and 0065. Both are idempotent and only add columns, states and indexes; existing data is kept, and no access is
widened (see each item).

## Reported findings

| # | Finding | Resolution | Regression tests |
|---|---|---|---|
| 1 | Saved VPN designs had no customer ownership or object-level authorisation: every user listed every design, a design could be overwritten through its globally unique name or deleted by id from any customer. | Designs belong to the customer set of the firewalls they reference (`scope_key`) and to their creator, with explicit visibility (`private`, `customer_read`, `customer_edit`). List, open, save, update, overwrite, copy and delete are authorised server-side; every referenced firewall (nodes, hubs, pairs, layout) must exist and be in scope on every read and write; names are unique per customer set; missing and forbidden designs get the same answer; multi-customer designs need a scope covering all their customers; administrators are explicitly allowed. Migration 0064 backfills existing designs as `private` with their creator as owner and their customer set derived from their firewalls. | `tests/vpn_design_isolation_test.php` (72), `tests/vpn_designer_test.php` |
| 2 | VPN designer full mesh built every combination before the 20-link limit (a 3,000-firewall request exhausted 2 GB). | Raw node, pair and layout sizes are bounded and duplicates/malformed ids refused before any work; link counts for full mesh, hub and spoke and primary/backup are computed arithmetically first; the page answers 413/400 with the reason. A 20,000-firewall request is refused in well under a millisecond. | `tests/vpn_design_isolation_test.php` |
| 3 | Threat-feed downloads re-sent the provider's API key header to whatever origin a redirect named. | Cross-origin redirects carry only `Accept` and the conditional-GET headers; query-string credentials are never redirected cross-origin; Location resolved per RFC 3986; https only (downgrade refused), no userinfo, length-limited; every hop SSRF-validated and DNS-pinned (also in the test transport); one deadline for the whole download; credentials (raw and encoded) and query strings redacted from errors; TLS verification asserted. | `tests/security_feeds_test.php` (174), `tests/security_geo_test.php` |
| 4 | Emergency blocks disclosed other customers' firewalls through partially shared blocks and unscoped counts; undo marked a block removed before any firewall confirmed, so a failed unblock was lost. | Reads (page, dashboard widget, Security Center count, duplicate check, audit log) return only in-scope targets; create, undo and retry enforce permission and scope in the library; undo moves the block to `removing` and it becomes `removed` only when every firewall confirms; failures become `remove_failed` with bounded retries (5, exponential backoff) and raise `security.unblock_failed`, resolved on later confirmation; manual retry; every step audited per firewall. Migration 0065. | `tests/emergency_block_test.php` (115) |

## Related issues found in the follow-up review (item 5)

| Area | Issue | Resolution | Tests |
|---|---|---|---|
| Backups | `api/download_backup.php` required only a login: any role could download any configuration backup. | `backup.download` permission and customer scope. | `tests/scope_api_test.php` |
| Commands | The `ssh_key_deploy` action could be queued from the web with a caller-supplied key. | Internal-only action, refused by `api/queue_action.php` for every role. | `tests/scope_api_test.php` |
| Customer scope | About 40 id-taking pages and API endpoints (diagnostics, updates, backups, charts, tunnels, AI reports and settings, SSH keys, commands, customers) and the fleet list, search, monitor, health, audit log and bulk operations did not apply customer scope. | `require_firewall_scope()` / `scope_firewall_denied()` and `scope_sql()` everywhere; out-of-scope objects answer like missing ones. | `tests/scope_api_test.php` (116), `tests/scope_lists_test.php` (58), `tests/health_charts_test.php` |
| Config search and drift | Showed and matched secret values (password hashes, PSKs, private keys) across all customers to every role. | Scoped; secrets masked and never matched (`inc/config_secrets.php`); query length and rate limits. | `tests/scope_lists_test.php` |
| Bulk / assignment | A scoped technician could move another customer's firewall into their own scope. | Targets and destinations checked; central check in `save_firewall_assignment()`. | `tests/scope_lists_test.php` |
| Policy templates | Unassign, revoke exception and variable actions took any id; global variables were writable by technicians. | Ownership and scope checks; global variables administrator-only. | `tests/scope_lists_test.php` |
| Enrolment | The legacy one-command installer pinned a MAC-derived hardware id that anyone could later claim; re-enrolment could re-pin an active firewall; one-time restore/policy tokens were not burned atomically. | Legacy installer and MAC claims retired; re-pin of an active agent refused; atomic burns; upload size caps. Compatible with deployed agents 1.9.3 and pfSense 1.0.x. | `tests/enrollment_hardening_test.php` (53) |
| Credentials | Snyk token on process command lines; Gemini key in the URL; Snyk scan output readable by any role. | Token only in the CLI environment; `x-goog-api-key` header; progress administrators-only. | `tests/snyk_scan_test.php`, `tests/enrollment_hardening_test.php` |
| Legacy endpoint | `api/ssh_tunnel.php` (unused) opened tunnels on GET without CSRF or capability. | Removed. | `tests/referenced_files_test.php` |
| Alerting | Three opt-in conditions were missing from `ALERT_TYPES` and never opened incidents. | Registered; a test pins the catalogue to the known types. | `tests/alert_policy_test.php` |

## Residual risks and limits

- Customer scope limits staff; it is not tenant isolation (customers have no logins).
- Remaining whole-fleet counts on informational pages (`about.php`, `features.php`, documentation and PDF generation)
  show totals only, no customer data.
- The agent hardware id is derived from the device, not a secret. **Partly addressed after this release by agent 1.9.5
  (published held, not yet installed on any firewall) and migration 0069:** the plugin's enrolment now registers the
  SHA-256 of a random enrolment proof with the token, and until that firewall's agent has confirmed its API key, a
  request that does not present the key must present the proof (`agent_enrolment_proof_check()` in
  `inc/agent_auth.php`), so knowing the hardware id no longer wins the first claim or a re-issue of unadopted
  credentials, in any authentication mode. Still open: enrolments by agents 1.9.4 and older and by the pfSense agent
  1.0.x register no proof and keep the previous rule (hardware id inside the enrolment window), as does a firewall
  claimed through `agent_claim_window_hours = 0`; firewalls already enrolled with confirmed keys are unaffected either
  way. Regression tests: `tests/enrollment_hardening_test.php` group 8. Not run on a device.
- Agent updates: until agent 1.9.5 the agent ran whatever update command the check-in response carried, so update
  integrity rested on the manager's web root and TLS. Agent 1.9.5 pins the manager's release key and verifies the
  signed manifest, the version (no downgrade) and the package and installer checksums itself before installing
  (roadmap `agent.manifest_verify`, `tests/agent_manifest_verify_test.php`). Agents 1.9.4 and older, operator-queued
  update and reinstall commands, and managers without a release signing key keep the previous path. Not run on a
  device.
- `api/upload_backup.php` signatures cover the file hash, not the form fields (deployed agents sign only the hash;
  fields are now format- and size-checked).
- `proxy.php` allows any role with `tunnel.open` and scope; read-only users do not hold `tunnel.open`.
- Nothing in this release changes firewall-side behaviour; no firewall was contacted to validate it. (Agent 1.9.5,
  above, does change firewall-side behaviour and has not been validated on a firewall either.)
