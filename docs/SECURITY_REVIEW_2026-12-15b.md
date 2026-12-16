# Security review of 2026-12-15 (b): second source review, resolution

Reviewed commit: `9248ec7` (3.122.0), after the first review of the day ([SECURITY_REVIEW_2026-12-15.md](SECURITY_REVIEW_2026-12-15.md),
fixed in 3.119.0). Source-level review of every web entry point. Every finding below is fixed on branch
`fix/security-review-b` with a regression test in `tests/security_review_b_test.php` that drives the real endpoint or
library against a test database, as an allowed and as a refused (wrong role or out-of-scope) user. The suite was run
against the reviewed code first: 54 passed, 70 failed there; all 124 pass after the fixes (B5 is coverage, not a finding,
and passes on both). Two classes are now guarded centrally in `tests/endpoint_authz_test.php`, which fails on the
reviewed code for exactly the endpoints fixed here (see "Central guards").

No migration. No change to the agent or to anything a firewall runs. No production host, firewall or nginx
configuration was touched or contacted.

Covered: SQL injection, XSS (HTML, attribute, inline-script and client-side sinks), CSRF, SSRF, authentication,
authorisation, IDOR and customer scope, sessions, passwords, MFA, public API tokens, rate limits, secret exposure, file
uploads and permissions, command execution and the sudo wrappers in `deploy/`, path traversal, deserialization, crypto
(including the agent's Ed25519 manifest verifier), inbound webhooks, agent communications, the firewall command queue
and privilege escalation through user management.

## Findings

| # | Severity | Finding | Fix | Tests |
|---|---|---|---|---|
| B1 | High | **Proxy queue leaked manager sessions.** `firewall_proxy.php` (and `proxy.php` through `api/request_queue.php?action=queue_request`) stored every browser header in `request_queue`, including the operator's `Cookie` (manager session) and `X-CSRF-Token`. The rows were returned to any user with `firewall.manage` on that firewall by `api/request_queue.php?action=poll_requests` (a technician could take an administrator's session; the session is bound only to the User-Agent, which was forwarded too) and handed to the firewall's agent at check-in. `submit_response` let the same technician answer the administrator's pending request, and `firewall_proxy.php` replayed the stored body and headers (including `Set-Cookie`) on the manager's origin. | `inc/request_queue.php`: credential, hop-by-hop and manager headers are dropped before a request is stored (`firewall_proxy.php`, `proxy.php`, `queue_request`) and again before rows are handed to an agent (`agent_checkin.php`, for rows queued before the upgrade); response headers replayed on the manager origin never include cookies or CR/LF; `poll_requests` and `submit_response` (the agent's side; current agents receive requests at check-in and never called them) are refused to every browser session. | B1 |
| B2 | Medium | **Tunnel reset CSRF over GET.** `api/tunnel_reset.php` verified the CSRF token only for POST, but takes the action from the query string: a cross-site link or image (which carries the `SameSite=Lax` cookie) could run `reset_all` (kill every tunnel, remove the nginx sites, reload nginx) as a signed-in administrator, or `kill_tunnel` as a technician. | Every action but `status` needs POST and a valid token. | B2; central guard |
| B3 | Low | **Inbound webhook replay.** `X-OPNManager-Nonce` is not covered by the HMAC (`timestamp.body`), so a captured request could be replayed within the freshness window with a fresh nonce header (for example re-closing a ticket). The window setting had no upper bound, so it could exceed the two-day nonce retention. | The signature itself is recorded as a nonce (it is unique per timestamp and body); the window is capped at one day. Senders are unaffected. | B3 |
| B4 | Low (fails closed) | **API token creation broke for users with two-factor.** `profile.php` checked the code against the encrypted-at-rest TOTP secret, so no code could ever match: enrolled users could not create API tokens (the public API test stored a plaintext secret and did not see it). | Decrypt first, as `verify2fa.php` and `twofactor_setup.php` do. | B4 |
| B6 | High | **Stored XSS through AI reports.** `ai_reports.php` printed the model's "Detailed Analysis" as raw HTML after a few markdown regexes. The model is prompted with the firewall's configuration and logs, which outsiders can influence (a log line from a failed login, an interface description on a compromised firewall), so injected markup ran in the session of whoever opened the report, administrators included. | Escaped before the markdown conversion. | B6 |
| B7 | High | **XSS in Network Tools.** `network_tools.php` appended firewall output (DNS answers, `tail` of system, filter and web logs, tcpdump) to the terminal with `innerHTML` unescaped. A TXT record on an attacker's domain or a log line from a failed login ran script in the operator's session. Also (Low, administrator-set values): `ai_settings.php` put provider JSON in a single-quoted `onclick` attribute and an inline script without `JSON_HEX_*`. | `escapeHtml()` in `addOutput()`; attribute HTML-escaped and inline JSON hex-escaped. | B7 |
| B8 | High | **Command execution on the manager from a technician.** `api/ssh_install_agent.php` (`agent.update`: technicians) passed the unvalidated `user` to ssh as `'<user>'@'<host>'`, one argument; a user beginning with `-` became an ssh option (`-oProxyCommand=...` runs a command as the web server user). OpenSSH 9.6+ happens to refuse the remaining destination before running it (observed on this host), OpenSSH 8.9 (Ubuntu 22.04, a supported platform) does not. The SSH password was also on the `sshpass -p` command line, visible to every local user in `ps`. | User names are validated (`^[a-z_][a-z0-9_.-]{0,31}$`); ssh gets `-l user -- host`; the password goes to `sshpass -e` through the child's environment. | B8 |
| B9 | High (deployment) | **README installs: data downloadable on Apache, web user can become root.** The Quick Start supports Apache but shipped no deny rules (only `deploy/nginx-opnmgr-hardening.conf`), so `/.env` (database password and the master key that decrypts every stored firewall credential), `/keys/`, `/backups/` and `/config/` were served; and it ran `chown -R www-data:www-data /var/www/opnsense` while `deploy/sudoers-opnsense-manager` lets www-data run PHP scripts from that tree as root, so any code execution as www-data (B8) became root. Production uses nginx and an administrator-owned tree (`deploy/opnmgr-update-wrapper`), so this applies to README-following installs. | `deploy/apache-opnmgr-hardening.conf` (the same deny rules as nginx) and `deploy/apache-opnmanager.conf`; the README keeps the code root-owned and gives www-data only its data directories, and installs the Apache rules. | B9 |
| B10 | Medium | **Maintenance windows ignored customer scope.** A technician limited to one customer could create a window (default: suppress alerts, up to 30 days) on any firewall, site or customer, silencing another customer's alerts and integration deliveries and holding its update campaigns; cancel any window; and read every firewall, site and customer name from the page. | `maintenance_target_in_scope()` in `inc/maintenance.php`, enforced in `maintenance_save()`, `maintenance_cancel()` (out of scope = not found), `maintenance_list()` and `maintenance_firewalls_in_window()`; the pickers are scoped. | B10 |
| B11 | Medium | **Policy deployments: cancel by id.** `policy_deploy.php` `cancel` called `policy_deployment_cancel()` with no scope check, so a scoped technician could cancel another customer's deployment, including an administrator-approved one. `policy_templates.php` listed every assignment target name and every recent deployment (Low). | `policy_deployment_in_scope()` enforced in the library (every target must be in scope; out of scope = not found); the overview filters assignments (`policy_assignment_target_visible()`) and deployments like `policy_deploy.php`. | B11 |
| B12 | Medium | **Update campaigns including customer-less firewalls passed the scope check.** `campaign_in_scope()` counted `NOT (customer_id IN (...))`, which is NULL, not true, for a firewall without a customer, so a scoped technician could start or dispatch a campaign that updates firewalls outside their scope. | `NOT (f.customer_id IS NOT NULL AND ...)`. | B12 |
| B13 | Medium | **Fleet-wide status endpoints ignored scope.** `api/tunnel_status.php` (hostnames, tunnel client IPs, ports), `api/get_update_status.php` (hostnames, IP, WAN and LAN addresses, updater output) and `api/health_monitor.php` `get_firewall_status` / `get_recent_alerts` (addresses, versions; offline hostnames) answered every signed-in role, including a scoped read-only user, for every customer. | `scope_sql()` on each query. | B13; central guard |
| B14 | Low | `get_user.php` (administrators) returned the whole user row except the password: the encrypted TOTP secret, its counter, recovery codes and the session version. `ajax/certbot_log.php` let every role read the server's certbot log. | Field allowlist; the log needs `security.manage`, like `acme.php`. | B14 |
| B15 | Low | `connected_applications.php` (`connect.view`, technicians) listed every customer's name and peer tenant id in the Connect mapping tables. It also failed with a fatal error as soon as any connection existed (`connect_grants()` was never loaded), which is why nothing had shown it. | Customers filtered by scope; the missing includes added. | B15 |

B5 in the suite is coverage, not a finding: an API token acts with its user's current role and scope whatever the
user's session version (checked because `papi_handle()` builds a session without one; `api/v1` does not load the
session sync, so it was correct).

## Central guards (tests/endpoint_authz_test.php)

- **Customer scope on every staff page that reads firewall rows.** A page or endpoint that reads `firewalls` for a
  signed-in user must call a scope helper, be administrator-only (`requireAdmin()` or only administrator-only
  capabilities, read from the permission matrix), or be listed with its reason (totals-only pages, pages scoped in a
  library). On the reviewed code it fails for `api/get_update_status.php`, `api/health_monitor.php` and
  `api/tunnel_status.php`.
- **No CSRF check that only applies to POST when the action comes from the query string.** On the reviewed code it
  fails for `api/tunnel_reset.php`.

## Not fixed (low, or a decision for the maintainer)

| Area | Note |
|---|---|
| Tunnelled firewall UIs | Without `tunnel_origin_url`, `tunnel_proxy.php` serves a firewall's own web UI on the manager's origin, so a compromised firewall can run script there. This is roadmap item `security.tunnel_origin` (built, off until a DNS name is given). |
| `firewall_proxy.php` GET | Administrator-only; a cross-site GET can queue a GET into a firewall's UI. Current agents (1.9.x) ignore queued proxy requests, so nothing is executed. Retiring the request-queue proxy (superseded by the SSH tunnel proxy) is the clean fix. |
| Agent plugin | `ServiceController.php` writes `/tmp/opnmanager_uninstall.sh` at a fixed path before running it as root (firewall-local race). Needs an agent release; not changed here. Fixed in agent 1.9.8 (not yet released): the script is created exclusively under a random name in the root-only `/var/db/opnmanager_agent`, which is refused if it is a symlink or not root's (`tests/agent_checkin_efficiency_test.php`). |
| Connect protocol library | `vendor/agit8or/connect` (signed messages, DPoP, JWT) was not re-reviewed; its own suites run in CI. |

Six rows of this table were resolved afterwards on branch `fix/deferred-security-ops`; see the next section. The
Content-Security-Policy is only partly resolved.

## Resolved after the review (branch `fix/deferred-security-ops`)

Each has a regression check in `tests/deferred_security_ops_test.php` that fails on the code this review left (run
against it: 46 of 62 checks failed, at least one per item).

| Area | Was | Now |
|---|---|---|
| AI provider base URL | `api/ai_scan.php` called the administrator-set Ollama endpoint with bare curl: any scheme, redirects, any address including loopback and cloud metadata; the model list used `OLLAMA_HOST` the same way. | `inc/ai_ollama.php` sends every Ollama request (scan, report summary, model list) through `integration_http_request()`: http(s) only, no credentials or query, resolved once and pinned, no redirects, capped. Internal addresses need the new opt-in `ai_ollama_allow_private` (Settings > AI, off by default, audited); link-local / metadata is refused even then. The endpoint is checked when saved. |
| GeoIP lookups | `inc/geoip.php` always queried `http://ip-api.com`. | ip-api.com has HTTPS only on its paid endpoint. `geoip_lookup_mode`: `off` (default, no remote lookup), `https` (`pro.ip-api.com` with an encrypted key), or `http` (explicit opt-in to the free plain-HTTP endpoint), on Settings > Management server location. Behaviour change: an installation that relied on WAN-IP placement must choose a mode. |
| Login timing | Unknown user names skipped `password_verify()`. | `auth_password_verify()` runs exactly one `password_verify()` per attempt, against a constant dummy hash (bcrypt, the current default cost) for unknown names and for accounts without a password hash. The test counts verifications and checks the dummy hash's algorithm and cost; lockout of unknown names is unchanged (checked through `login.php`). |
| Customer creation | A scoped technician's new customer was outside their scope. | The new customer is added to the creator's scope in the same transaction (only when the creator is scoped; administrators and unrestricted users get no row). Documented in SECURITY.md (Customer scope). |
| `doc_viewer.php` | Parsedown without safe mode; `renderDocumentationPage()` echoed the stored content raw. | Safe mode would escape the HTML the shipped pages rely on, so both renderers use `doc_render_markdown()`: Parsedown, then an allowlist rebuild (`doc_sanitize_html()`): script, frames, forms, objects and SVG removed with their content; event handlers, unknown attributes, `javascript:` URLs and CSS that loads a URL dropped; unknown tags shown as text. `doc_viewer.php` is the only Parsedown caller. |
| Content-Security-Policy (partly) | `script-src 'self' 'unsafe-inline'` on every page. | `inc/csp.php`: a nonce per request and no `'unsafe-inline'` on 80 of 103 pages that use the shell (all inline scripts there carry the nonce); `object-src 'none'`, `base-uri 'self'`. The 23 pages that still have inline event handlers or `javascript:` URLs (139 handler attributes in them and their shared includes, mostly `firewall_details.php`, `firewalls.php`, `admin_queue.php`, `ai_settings.php`, `network_tools.php`) keep `'unsafe-inline'` and get the strict policy as report-only. The test derives that list from the source in both directions. **Not done:** converting those 23 pages (nine small ones were converted here: users, customers, alerts, firewall_groups, fleet_updates, policy_template, security_exposure, security_exposure_report, dev_features); pages that do not use `inc/header.php` (`login.php`, `verify2fa.php`, `monitor.php`, `firewall_proxy_ondemand.php`, `admin/reset_agent.php`) send no CSP, as before. |

## Not verifiable without production

- The production nginx server block and whether it includes `deploy/nginx-opnmgr-hardening.conf`
  (`deploy/nginx-opnmgr-hardening.conf` itself was inspected).
- The installed `/etc/sudoers.d/opnsense-manager` and wrappers in `/usr/local/sbin/` (the copies in `deploy/` were
  inspected: the nginx wrapper validates every verb; the sudo entries run fixed script paths, safe only while the tree
  is not writable by www-data, B9).
- Ownership and modes of `/var/www/opnsense` on the production host (the update wrapper sets them to the administrator
  user with `.env` 640 and `keys/` 700 www-data).
- Whether any legacy shell agent (3.x) still runs anywhere: those processed `pending_requests`; current plugin agents do not.
- The OpenSSH version on any install other than this host (9.6p1 here) for B8.

## Entry points

Generated from the source after the fixes. Auth: how the caller is identified. Permission: capabilities from
`require_permission()` (`admin` = `requireAdmin()`). Scope: `id check` = `require_firewall_scope()` /
`scope_firewall_denied()`, `list filter` = `scope_sql()`, `checked` = another scope helper; `—` where the page has no
per-customer data, is administrator-only, or scopes inside a library function it calls (verified by hand for every
id-taking page). CSRF: `yes` = a token is verified; `n/a` = not a browser session or no state change; `NO` = a session
page without a token check — each was checked by hand and is read-only (`api/ai_scan.php` requires
`Content-Type: application/json`, which a cross-site form cannot send; `firewall_proxy.php`, `tunnel_proxy.php`: see
above). Finding: the ids above, or `ok`.

| Entry point | Id inputs | Auth | Permission | Scope | CSRF | Finding |
|---|---|---|---|---|---|---|
| `about.php` | — | session | — | — | n/a | ok |
| `acme.php` | csrf, save_acme, acme_domain | session | security.manage | — | yes | ok |
| `add_firewall.php` | csrf, hostname, ip_address | session (admin) | admin | — | yes | ok |
| `add_firewall_page.php` | — | session (admin) | admin | — | n/a | ok |
| `add_user.php` | csrf, username, password | session | user.manage | — | yes | ok |
| `admin/reset_agent.php` | firewall_id | session (admin) | admin | — | yes | ok |
| `admin_queue.php` | — | session (admin) | admin | — | n/a | ok |
| `agent_authentication.php` | firewall_id | session | security.manage | — | yes | ok |
| `agent_checkin.php` | — | agent (hw id + key + HMAC) | — | — | n/a | B1 fixed (headers filtered) |
| `agent_enroll.php` | — | enrolment token | — | — | n/a | ok |
| `ai_reports.php` | firewall_id, report_id | session | — | list filter | n/a | B6 fixed |
| `ai_settings.php` | provider_id | session | ai.manage | — | yes | B7 fixed |
| `ajax/certbot_log.php` | — | session | security.manage | — | n/a | B14 fixed |
| `ajax/fail2ban.php` | jail, csrf_token, act | session | security.manage | — | yes | ok |
| `alert_history.php` | page, level, firewall | session (admin) | admin | — | n/a | ok |
| `alerts.php` | csrf, csrf_token, save_email_settings | session (admin) | admin | — | yes | ok |
| `api/admin_queue.php` | firewall_id, command_id | session (admin) | admin | — | yes | ok |
| `api/agent_config.php` | firewall_id, hardware_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/agent_package_import.php` | csrf | session | settings.manage | — | yes | ok |
| `api/agent_ping_data.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/agent_speedtest_result.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/ai_models.php` | csrf_token | session | — | — | yes | ok |
| `api/ai_scan.php` | — | session | firewall.manage | id check | NO | ok |
| `api/apply_secure_lockdown.php` | firewall_id | session | security.manage | — | yes | ok |
| `api/bandwidth_graph.php` | id | session | — | id check | n/a | ok |
| `api/cancel_command.php` | csrf_token | session | command.cancel | id check | yes | ok |
| `api/change_release_track.php` | — | session (admin) | admin | — | yes | ok |
| `api/check_firewall.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/check_update_flag.php` | firewall_id, hardware_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/check_update_request.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/check_updater_commands.php` | firewall_id, hardware_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/check_updates.php` | — | session (admin) | admin | — | yes | ok |
| `api/cleanup_logs.php` | csrf_token | session (admin) | admin | — | yes | ok |
| `api/clear_all_logs.php` | csrf_token | session (admin) | admin | — | yes | ok |
| `api/clear_update_flag.php` | firewall_id, hardware_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/command_result.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/create_backup.php` | csrf_token | session | backup.create | id check | yes | ok |
| `api/create_firewall_for_enrollment.php` | csrf_token | session (admin) | — | — | yes | ok |
| `api/customer_probe.php` | — | none | — | — | n/a | ok |
| `api/dashboard_action.php` | — | session | dashboard.view, alert.acknowledge | — | yes | ok |
| `api/dashboard_data.php` | — | session | dashboard.view | — | yes | ok |
| `api/dashboard_layouts.php` | — | session | dashboard.view, dashboard.templates | — | yes | ok |
| `api/delete_ai_report.php` | report_id | session (admin) | admin | — | yes | ok |
| `api/delete_backup.php` | — | session (admin) | admin | — | yes | ok |
| `api/delete_deployment_package.php` | csrf, filename | session (admin) | admin | — | yes | ok |
| `api/delete_firewall.php` | delete_id | session (admin) | admin | — | yes | ok |
| `api/download_backup.php` | id | session | backup.download | id check | n/a | ok |
| `api/download_restore_config.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/enroll.php` | — | none | — | — | n/a | ok |
| `api/enrollment_key.php` | csrf_token | session | firewall.enroll | id check | yes | ok |
| `api/firewall_status.php` | id, firewall_id, hardware_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/geoip_api.php` | firewall_id, id | session | firewall.manage, firewall.view | — | yes | ok |
| `api/get_ai_reports.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_ai_settings.php` | firewall_id | session | — | id check | NO | ok |
| `api/get_backups.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_bandwidth_history.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_client_ip.php` | — | none | — | — | n/a | ok |
| `api/get_command_log.php` | firewall_id | session | firewall.view | id check | n/a | ok |
| `api/get_commands.php` | limit | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/get_enroll_script.php` | — | none | — | — | n/a | ok |
| `api/get_enroll_script_http.php` | — | none | — | — | n/a | ok |
| `api/get_enrollment_script.php` | — | none | — | — | n/a | ok |
| `api/get_firewalls.php` | — | session | — | list filter | n/a | ok |
| `api/get_latency.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_latency_data.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_latency_stats.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_map_locations.php` | — | session | — | list filter | NO | ok |
| `api/get_ping_data.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_speedtest.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_speedtest_data.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_speedtest_results.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_ssh_public_key.php` | firewall_id, hardware_id | session | firewall.view | id check | n/a | ok |
| `api/get_system_stats.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_traffic_stats.php` | firewall_id | session | — | id check | n/a | ok |
| `api/get_update_status.php` | — | session | — | list filter | n/a | B13 fixed |
| `api/health_monitor.php` | action | session | — | list filter | NO | B13 fixed |
| `api/integration_inbound.php` | destination | HMAC (per destination) | — | — | n/a | B3 fixed |
| `api/integration_test.php` | destination_id | session | integration.manage | — | yes | ok |
| `api/manage_ssh_keys.php` | firewall_id | session | firewall.view, firewall.manage | id check | yes | ok |
| `api/manage_tasks.php` | — | session (admin) | admin | — | n/a | ok |
| `api/network_diagnostic.php` | firewall_id | session | command.diagnostic | id check | yes | ok |
| `api/policy_artifact.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/proxy_redirect.php` | id | session | — | id check | n/a | ok |
| `api/queue_action.php` | — | session | command.view | id check | yes | ok |
| `api/queue_command.php` | — | session (admin) | — | — | yes | ok |
| `api/queue_management.php` | firewall_id | session | — | id check | yes | ok |
| `api/queue_updater_command.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/quickconnect_check.php` | — | session | — | id check | n/a | ok |
| `api/reboot_firewall.php` | id | session (admin) | admin | — | yes | ok |
| `api/record_latency.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/remove_reverse_proxy.php` | firewall_id | session | tunnel.close | id check | yes | ok |
| `api/repair_agent_ssh.php` | firewall_id | session | agent.update | id check | yes | ok |
| `api/repair_status.php` | session_id | session | agent.update | — | n/a | ok |
| `api/report_download.php` | id | session | report.view | — | n/a | ok |
| `api/report_generate.php` | — | session | — | — | yes | ok |
| `api/report_manage.php` | — | session | — | — | yes | ok |
| `api/report_updater_completion.php` | firewall_id, hardware_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/request_queue.php` | firewall_id, client_id | session | firewall.view, firewall.manage | id check | yes | B1 fixed |
| `api/reset_agent.php` | firewall_id | session (admin) | admin | — | yes | ok |
| `api/restore_backup.php` | — | session | backup.restore | — | yes | ok |
| `api/run_bandwidth_test.php` | firewall_id | session | command.diagnostic | id check | yes | ok |
| `api/run_diagnostic.php` | csrf_token | session | command.diagnostic | id check | yes | ok |
| `api/save_ai_settings.php` | — | session | firewall.manage | id check | yes | ok |
| `api/schedule_speedtest.php` | — | session | command.diagnostic | list filter | n/a | ok |
| `api/search.php` | q, limit | session | firewall.view | — | n/a | ok |
| `api/security_rep_list.php` | f, k, t | none | — | — | n/a | ok |
| `api/set_firewall_location.php` | firewall_id | session | firewall.manage | id check | yes | ok |
| `api/speedtest_servers.php` | firewall_id, server_ids, server_id, command_id | session | firewall.manage | id check | yes | ok |
| `api/ssh_install_agent.php` | csrf_token, host, port | session | agent.update | — | yes | B8 fixed |
| `api/ssh_install_status.php` | session_id | session | agent.update | — | n/a | ok |
| `api/start_ssh_tunnel.php` | firewall_id | session | tunnel.open | id check | yes | ok |
| `api/system_info.php` | — | session | — | — | NO | ok |
| `api/system_update_stream.php` | csrf_token | session (admin) | admin | — | yes | ok |
| `api/test_email.php` | csrf_token | session | settings.manage | — | yes | ok |
| `api/test_nginx.php` | — | session | system.maintenance | — | NO | ok |
| `api/test_pushover.php` | — | session | settings.manage | — | yes | ok |
| `api/test_ssl.php` | — | session | system.maintenance | — | n/a | ok |
| `api/toggle_alerts.php` | — | session | settings.manage | — | yes | ok |
| `api/trigger_agent_update.php` | csrf_token | session (admin) | admin | — | yes | ok |
| `api/trigger_speedtest.php` | firewall_id | session | command.diagnostic | id check | yes | ok |
| `api/trigger_update.php` | csrf_token | session | update.install | id check | yes | ok |
| `api/tunnel_connect.php` | firewall_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/tunnel_health_check.php` | — | session (admin) | admin | — | NO | ok |
| `api/tunnel_keep_alive.php` | firewall_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/tunnel_management.php` | session_id | session (admin) | tunnel.close, firewall.view | id check | yes | ok |
| `api/tunnel_reset.php` | action, csrf_token, pid | session (admin) | firewall.view, tunnel.close | checked | yes | B2 fixed |
| `api/tunnel_status.php` | — | session | — | list filter | n/a | B13 fixed |
| `api/update_all_firewalls.php` | action | session (admin) | admin | — | yes | ok |
| `api/update_complete.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/update_docs.php` | csrf_token | session | system.maintenance | — | yes | ok |
| `api/update_firewall.php` | action | session | update.install | id check | yes | ok |
| `api/update_geoip_locations.php` | csrf_token | session | firewall.manage | — | yes | ok |
| `api/update_status.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/update_tunnel_status.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/updates/check.php` | — | session | system.maintenance | — | n/a | ok |
| `api/updates/download.php` | — | session | system.maintenance | — | NO | ok |
| `api/upload_backup.php` | backup_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/upload_diagnostics.php` | firewall_id | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `api/v1/index.php` | — | bearer token | — | — | n/a | ok |
| `api/validate_command.php` | csrf_token | session (admin) | admin | — | yes | ok |
| `api/vpn_pairing.php` | — | session | vpn.manage | checked | yes | ok |
| `api/vpn_prefs.php` | — | session | vpn.view | — | yes | ok |
| `api/vpn_probe.php` | run_group | session | vpn.view, vpn.diagnose | checked | yes | ok |
| `api/vpn_topology.php` | — | session | vpn.view | checked | n/a | ok |
| `api/wake_agent.php` | firewall_id | session | command.diagnostic | id check | yes | ok |
| `api/wake_firewall.php` | csrf_token | session | command.diagnostic | id check | yes | ok |
| `approved_commands.php` | command_id | session (admin) | admin | — | yes | ok |
| `audit_log.php` | page, action_filter, user | session | audit.view | list filter | n/a | ok |
| `branding.php` | save_brand, csrf, brand | session | settings.manage | — | yes | ok |
| `branding_logo.php` | — | session | — | — | n/a | ok |
| `bulk_operations.php` | group_id, customer_id, site_id | session | bulk.operate | list filter | yes | ok |
| `check_tunnel_status.php` | request_id | session (admin) | admin | — | n/a | ok |
| `config.php` | — | none | — | — | n/a | ok |
| `config_drift.php` | firewall_id, backup_id | session | drift.view | id check | yes | ok |
| `config_search.php` | q | session | config.search | — | n/a | ok |
| `connect/index.php` | — | Connect protocol (signed) | — | — | n/a | ok |
| `connect_qc_authorize.php` | csrf, egress, review | session | connect.manage | — | yes | ok |
| `connect_qc_callback.php` | — | session | connect.manage | — | n/a | ok |
| `connected_applications.php` | id, customer_id, grant_id | session | (per action) | list filter | yes | B15 fixed |
| `customer_checks.php` | customer_id, firewall_id, probe_id, check_id | session | customer.view, customer.manage | list filter | yes | ok |
| `customer_report.php` | id, report_id | session | report.view | — | yes | ok |
| `customer_reports.php` | csrf, preset | session | report.view | list filter | yes | ok |
| `customers.php` | customer_id, site_id | session | customer.view | checked | yes | L-note (new customer outside own scope) |
| `dashboard.php` | layout, noc | session | dashboard.view | list filter | n/a | ok |
| `dashboard_templates.php` | template_id, layout_id | session | dashboard.templates | — | yes | ok |
| `dev_features.php` | — | session | — | — | n/a | ok |
| `diagnostics.php` | — | session (admin) | admin | — | n/a | ok |
| `documentation.php` | — | session | — | — | n/a | ok |
| `download_agent.php` | — | none | — | — | n/a | ok |
| `download_tunnel_key.php` | firewall_id | session (admin) | admin | — | n/a | ok |
| `edit_user.php` | id | session | user.manage | — | yes | ok |
| `enroll_firewall.php` | action | none | — | — | n/a | ok |
| `enroll_firewall_new.php` | action | none | — | — | n/a | ok |
| `fail2ban.php` | csrf, service_action, save_fail2ban_settings | session | security.manage | — | yes | ok |
| `features.php` | — | session | — | — | n/a | ok |
| `firewall_capabilities.php` | id | session | platform.view | checked | yes | ok |
| `firewall_connect.php` | id | session | — | id check | n/a | ok |
| `firewall_details.php` | id, customer_id, site_id | session | firewall.manage | id check | yes | ok |
| `firewall_edit.php` | id, customer_id, site_id, speedtest_ookla_server_id | session | firewall.manage | id check | yes | ok |
| `firewall_groups.php` | id, group_id | session | firewall.view, group.manage | checked | yes | ok |
| `firewall_health.php` | firewall | session | health.view | id check | n/a | ok |
| `firewall_proxy.php` | fw_id | session (admin) | admin | id check | NO | B1 fixed |
| `firewall_proxy_ondemand.php` | id | session (admin) | admin | id check | n/a | ok |
| `firewall_view.php` | firewall_id, id | session | firewall.manage | id check | yes | ok |
| `firewalls.php` | search, tag, group | session | — | list filter | n/a | ok |
| `fleet_updates.php` | firewall_id, campaign_id | session | firewall.view | list filter | yes | B12 fixed |
| `generate_enrollment_token.php` | — | session (admin) | admin | — | n/a | ok |
| `generate_pdf.php` | page | session | — | — | n/a | ok |
| `geoip_blocking.php` | — | session (admin) | admin | — | n/a | ok |
| `get_customer.php` | id | session | customer.view | checked | n/a | ok |
| `get_user.php` | id | session (admin) | admin | — | n/a | B14 fixed |
| `health_monitor.php` | — | session | — | — | n/a | ok |
| `incidents.php` | incident_id | session | alert.view | list filter | yes | ok |
| `index.php` | — | none | — | — | n/a | ok |
| `integration_deliveries.php` | id | session | integration.view | list filter | NO | ok |
| `integration_routes.php` | id | session | integration.view | list filter | yes | ok |
| `integration_tickets.php` | id, external_id | session | integration.view | list filter | NO | ok |
| `integrations.php` | id | session | integration.view | — | yes | ok |
| `log_analysis.php` | firewall_id | session | — | list filter | n/a | ok |
| `login.php` | username, password, csrf_token | login flow | — | — | yes | ok |
| `logout.php` | — | none | — | — | n/a | ok |
| `logs.php` | firewall_id | session (admin) | admin | — | n/a | ok |
| `maintenance.php` | window_id | session | maintenance.manage | list filter | yes | B10 fixed |
| `manage_tags.php` | tag_id | session (admin) | admin | — | yes | ok |
| `manage_tags_ui.php` | — | session (admin) | admin | — | n/a | ok |
| `monitor.php` | — | session | — | list filter | n/a | ok |
| `network_tools.php` | firewall_id | session | — | id check | n/a | B7 fixed |
| `nginx_logs.php` | type, lines, search | session (admin) | admin | — | yes | ok |
| `package_builder.php` | download, generate_package, csrf | session | system.maintenance | — | yes | ok |
| `platform_compatibility.php` | platform | session | platform.view | list filter | n/a | ok |
| `policy_compliance.php` | firewall_id | session | template.view, template.manage | list filter | yes | ok |
| `policy_deploy.php` | id, revision_id, target_id, firewall_id | session | template.view, template.manage, template.approve, template.apply, settings.manage | list filter | yes | B11 fixed |
| `policy_template.php` | id, firewall_id, revision_id, from_revision_id, assignment_id | session | template.view, template.manage, template.publish, template.exception | list filter | yes | ok |
| `policy_templates.php` | csrf, create, name | session | template.view, template.manage | list filter | yes | B11 fixed |
| `profile.php` | token_id | session | user.manage, settings.manage | — | yes | B4 fixed |
| `proxy.php` | fw_id | session | tunnel.open | id check | n/a | B1 fixed |
| `proxy_settings.php` | csrf, save_proxy, proxy_port_start | session (admin) | admin | — | yes | ok |
| `reinstall_agent.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `report_share.php` | t, fmt | share token | — | — | n/a | ok |
| `rules.php` | id | session | config.search | id check | n/a | ok |
| `search.php` | q | session | firewall.view | — | n/a | ok |
| `security_center.php` | — | session | security.view | — | n/a | ok |
| `security_dns.php` | action, csrf, firewall | session | security.view, template.manage | list filter | yes | ok |
| `security_emergency.php` | firewall_id, customer_id, firewall_ids, customer_ids, block_id | session | security.view | list filter | yes | ok |
| `security_exceptions.php` | id | session | security.view | list filter | yes | ok |
| `security_exposure.php` | id | session | security.view | id check | yes | ok |
| `security_exposure_report.php` | customer | session | security.view | checked | n/a | ok |
| `security_feeds.php` | id, version_id, customer_id | session | (per action) | list filter | yes | ok |
| `security_geo.php` | dataset_id | session | (per action) | checked | yes | ok |
| `security_lookup.php` | q | session | security.view | — | n/a | ok |
| `security_profile.php` | id, assignment_id, firewall_id, exception_id | session | security.view | list filter | yes | ok |
| `security_profiles.php` | profile_id, customer_id, firewall_ids | session | security.view | list filter | yes | ok |
| `security_reputation.php` | id | session | (per action) | list filter | yes | ok |
| `security_scan.php` | saved, csrf, action | session (admin) | admin | — | yes | ok |
| `security_tools.php` | — | session | — | — | n/a | ok |
| `settings.php` | server_location_site_id | session (admin) | admin | — | yes | ok |
| `settings_tasks.php` | — | session (admin) | admin | — | n/a | ok |
| `sites.php` | site_id, customer_id | session | customer.view | checked | yes | ok |
| `smtp_settings.php` | csrf, save_smtp, smtp_host | session (admin) | admin | — | yes | ok |
| `snyk_scan_progress.php` | scan_id | session (admin) | admin | — | n/a | ok |
| `snyk_scan_runner.php` | — | none | — | — | n/a | ok |
| `ssh_access_instructions.php` | — | session (admin) | admin | — | n/a | ok |
| `start_tunnel_async.php` | firewall_id | session (admin) | admin | id check | yes | ok |
| `support.php` | issue_category, issue_title, issue_description | session | — | — | NO | ok |
| `support_project.php` | — | session | — | — | n/a | ok |
| `system_backup.php` | download, csrf, create_backup | session (admin) | admin | — | yes | ok |
| `system_status.php` | firewall_id | session | — | id check | n/a | ok |
| `system_update.php` | check_updates | session (admin) | admin | — | NO | ok |
| `tunnel_daemon.php` | — | CLI only | — | — | n/a | ok |
| `tunnel_origin_handoff.php` | session, t | none | — | — | n/a | ok |
| `tunnel_proxy.php` | session, path, token | session | — | id check | NO | R1 (manager origin unless tunnel_origin_url set) |
| `twofactor_setup.php` | csrf, csrf_token, enable_2fa | session | — | — | yes | ok |
| `ui_showcase.php` | — | session | settings.manage | — | n/a | ok |
| `uninstall_agent.php` | — | agent (hw id + key + HMAC) | — | — | n/a | ok |
| `update_docs_trigger.php` | csrf, version, description | session (admin) | admin | — | yes | ok |
| `users.php` | user_id | session (admin) | admin | — | yes | ok |
| `verify2fa.php` | csrf, csrf_token, code | session | — | — | yes | ok |
| `vpn_alert.php` | firewall_id | session | alert.manage | id check | yes | ok |
| `vpn_designer.php` | design_id | session | vpn.view | list filter | yes | ok |
| `vpn_diagnostics.php` | firewall, tunnel, dest | session | vpn.view | checked | n/a | ok |
| `vpn_hand_made.php` | firewall_id | session | vpn.configure | id check | yes | ok |
| `vpn_hand_made_tunnel.php` | firewall_id | session | vpn.configure | id check | yes | ok |
| `vpn_ipsec.php` | firewall_id, peer_id, link_id | session | vpn.configure | id check | yes | ok |
| `vpn_ipsec_ra.php` | firewall_id, user_id | session | vpn.configure | id check | yes | ok |
| `vpn_openvpn.php` | firewall_id, client_id | session | vpn.configure | id check | yes | ok |
| `vpn_openvpn_s2s.php` | firewall_id, peer_id, link_id | session | vpn.configure | id check | yes | ok |
| `vpn_remote_access.php` | firewall_id, client_id | session | vpn.configure | id check | yes | ok |
| `vpn_routes.php` | firewall, family | session | vpn.view | id check | n/a | ok |
| `vpn_site_to_site.php` | firewall_id, peer_id, link_id | session | vpn.configure | id check | yes | ok |
| `vpn_topology.php` | — | session | vpn.view | — | n/a | ok |
