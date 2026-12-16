# Coverage gaps: application files no test loads

`scripts/ci/coverage.php run --gaps=FILE` generates this list. CI uploads it as `coverage-gaps.md` in the
`code-coverage` artifact. The copy below comes from the measurement described under "Measurement".
[CODE_ASSURANCE.md](CODE_ASSURANCE.md#reports-and-artifacts) explains how coverage is measured and what it cannot see.
This file is the work queue for coverage tests: it records the gaps and closes none of them.

## Measurement at 3.124.0 (all remediation suites)

Local run on 2026-12-15, `php scripts/ci/coverage.php run --job=security-tests`, pcov 1.0.11.

**79.2%** of executable lines in the 523 application PHP files the suites loaded (47572 of 60083 lines, 2664 PHP processes).

36 of 557 tracked application PHP files were never loaded by any suite; they are not in the percentage (listed per area below and in the JSON report).

Suites: 164 run, 0 failed under coverage.

| Area | Files loaded / tracked | Lines | Covered | Not loaded |
|---|---:|---:|---:|---:|
| api/ | 105 / 105 | 6272 | 59.8% | 0 |
| root pages | 99 / 105 | 11043 | 71.3% | 7 |
| inc/security | 12 / 12 | 2963 | 91.6% | 0 |
| auth | 15 / 15 | 1778 | 82.4% | 0 |
| enrolment | 19 / 19 | 1291 | 72.9% | 0 |
| VPN | 49 / 49 | 6013 | 90.7% | 0 |
| backups | 13 / 13 | 1141 | 81.4% | 0 |
| emergency | 2 / 2 | 128 | 96.9% | 0 |
| integrations | 24 / 24 | 1909 | 94.3% | 0 |
| public API | 37 / 43 | 3485 | 78.0% | 6 |
| other inc/ | 114 / 114 | 20559 | 86.2% | 0 |
| cron/ | 11 / 14 | 843 | 80.7% | 3 |
| scripts/ | 21 / 38 | 2430 | 55.6% | 17 |
| other | 2 / 4 | 228 | 19.3% | 3 |

<details><summary>Per directory</summary>

| Directory | Files | Lines | Covered |
|---|---:|---:|---:|
| `.` | 135 | 14151 | 73.0% |
| `admin` | 1 | 82 | 92.7% |
| `agent/pfsense` | 1 | 221 | 19.0% |
| `ajax` | 1 | 7 | 28.6% |
| `api` | 127 | 7032 | 60.4% |
| `api/updates` | 2 | 98 | 91.8% |
| `api/v1` | 1 | 21 | 100.0% |
| `connect` | 1 | 23 | 95.7% |
| `cron` | 17 | 1042 | 81.3% |
| `inc` | 89 | 11882 | 83.9% |
| `inc/cert` | 1 | 179 | 92.2% |
| `inc/connect` | 10 | 1615 | 83.2% |
| `inc/dashboard` | 4 | 1724 | 84.5% |
| `inc/integrations` | 16 | 1490 | 92.8% |
| `inc/platform` | 3 | 922 | 93.7% |
| `inc/policy` | 16 | 5543 | 90.7% |
| `inc/reports` | 10 | 1843 | 88.5% |
| `inc/security` | 12 | 2963 | 91.6% |
| `inc/vpn` | 31 | 4945 | 94.2% |
| `lib/agit8or-connect` | 21 | 1645 | 70.9% |
| `scripts` | 23 | 2605 | 57.7% |
| `src` | 1 | 50 | 40.0% |

</details>

<details><summary>Least covered loaded files (50+ executable lines)</summary>

| File | Lines | Covered |
|---|---:|---:|
| `api/speedtest_servers.php` | 84 | 1.2% |
| `api/ai_scan.php` | 722 | 1.7% |
| `system_update.php` | 104 | 2.9% |
| `dashboard_templates.php` | 101 | 3.0% |
| `vpn_diagnostics.php` | 91 | 3.3% |
| `scripts/manage_ssh_access.php` | 226 | 5.3% |
| `scripts/manage_ssh_keys.php` | 159 | 6.3% |
| `scripts/manage_tunnel_proxy.php` | 132 | 6.8% |
| `proxy.php` | 97 | 8.2% |
| `scripts/manage_ssh_tunnel.php` | 130 | 8.5% |
| `api/test_ssl.php` | 54 | 13.0% |
| `api/system_update_stream.php` | 61 | 14.8% |
| `scripts/create_admin.php` | 67 | 16.4% |
| `package_builder.php` | 111 | 17.1% |
| `agent/pfsense/opnmgr_collect.php` | 221 | 19.0% |
| `api/run_diagnostic.php` | 92 | 19.6% |
| `twofactor_setup.php` | 115 | 21.7% |
| `firewall_proxy.php` | 60 | 23.3% |
| `api/policy_artifact.php` | 51 | 23.5% |
| `inc/smtp_mailer.php` | 155 | 23.9% |
| `inc/documentation_helper.php` | 52 | 26.9% |
| `api/repair_agent_ssh.php` | 59 | 28.8% |
| `api/tunnel_management.php` | 177 | 29.4% |
| `tunnel_proxy.php` | 464 | 29.7% |
| `.f2b_missing_wrapper_1455383.php` | 132 | 32.6% |

</details>

<details><summary>Files no suite loads, by area (largest first)</summary>


#### Priority list (up to five largest per area, in area order)

| # | Area | File | Source lines |
|---:|---|---|---:|
| 1 | root pages | `sso_settings.php` | 301 |
| 2 | root pages | `dev_features.php` | 274 |
| 3 | root pages | `update_docs_trigger.php` | 212 |
| 4 | root pages | `tunnel_daemon.php` | 186 |
| 5 | root pages | `support_project.php` | 79 |
| 6 | public API | `lib/agit8or-connect/src/Audit.php` | 108 |
| 7 | public API | `lib/agit8or-connect/src/Extensions.php` | 66 |
| 8 | public API | `lib/agit8or-connect/src/NonceIssuer.php` | 55 |
| 9 | public API | `lib/agit8or-connect/src/Rotation.php` | 53 |
| 10 | public API | `lib/agit8or-connect/src/Destinations.php` | 52 |
| 11 | cron/ | `cron/security_feed_refresh.php` | 45 |
| 12 | cron/ | `cron/connect_process_inbound.php` | 37 |
| 13 | cron/ | `cron/connect_sync.php` | 24 |
| 14 | scripts/ | `scripts/demo_fixture.php` | 1044 |
| 15 | scripts/ | `scripts/update_feature_docs.php` | 273 |
| 16 | scripts/ | `scripts/manage_nginx_tunnel_proxy.php` | 266 |
| 17 | scripts/ | `scripts/check_agent_install.php` | 265 |
| 18 | scripts/ | `scripts/fetch_logs.php` | 259 |
| 19 | other | `development/documentation.php` | 248 |
| 20 | other | `development/todo.php` | 224 |
| 21 | other | `ajax/fail2ban.php` | 89 |

#### root pages (7 of 105 files not loaded)

| File | Source lines |
|---|---:|
| `sso_settings.php` | 301 |
| `dev_features.php` | 274 |
| `update_docs_trigger.php` | 212 |
| `tunnel_daemon.php` | 186 |
| `support_project.php` | 79 |
| `documentation.php` | 23 |
| `index.php` | 3 |

#### public API (6 of 43 files not loaded)

| File | Source lines |
|---|---:|
| `lib/agit8or-connect/src/Audit.php` | 108 |
| `lib/agit8or-connect/src/Extensions.php` | 66 |
| `lib/agit8or-connect/src/NonceIssuer.php` | 55 |
| `lib/agit8or-connect/src/Rotation.php` | 53 |
| `lib/agit8or-connect/src/Destinations.php` | 52 |
| `lib/agit8or-connect/src/DpopNonceRequired.php` | 11 |

#### cron/ (3 of 14 files not loaded)

| File | Source lines |
|---|---:|
| `cron/security_feed_refresh.php` | 45 |
| `cron/connect_process_inbound.php` | 37 |
| `cron/connect_sync.php` | 24 |

#### scripts/ (17 of 38 files not loaded)

| File | Source lines |
|---|---:|
| `scripts/demo_fixture.php` | 1044 |
| `scripts/update_feature_docs.php` | 273 |
| `scripts/manage_nginx_tunnel_proxy.php` | 266 |
| `scripts/check_agent_install.php` | 265 |
| `scripts/fetch_logs.php` | 259 |
| `scripts/migrate_docs_to_db.php` | 247 |
| `scripts/pin_host_keys.php` | 175 |
| `scripts/run_auto_scans.php` | 156 |
| `scripts/check_production_drift.php` | 148 |
| `scripts/analyze_changes.php` | 147 |
| `scripts/update_release_docs.php` | 139 |
| `scripts/agent_rollout.php` | 137 |
| `scripts/sign_release.php` | 133 |
| `scripts/create_opnmgr_alias.php` | 91 |
| `scripts/enable_ping.php` | 91 |
| `scripts/add_ai_provider.php` | 83 |
| `scripts/cleanup_legacy_endpoints.php` | 77 |

#### other (3 of 4 files not loaded)

| File | Source lines |
|---|---:|
| `development/documentation.php` | 248 |
| `development/todo.php` | 224 |
| `ajax/fail2ban.php` | 89 |

</details>

### Files no test loads at 3.124.0

#### Priority list (up to five largest per area, in area order)

| # | Area | File | Source lines |
|---:|---|---|---:|
| 1 | root pages | `sso_settings.php` | 301 |
| 2 | root pages | `dev_features.php` | 274 |
| 3 | root pages | `update_docs_trigger.php` | 212 |
| 4 | root pages | `tunnel_daemon.php` | 186 |
| 5 | root pages | `support_project.php` | 79 |
| 6 | public API | `lib/agit8or-connect/src/Audit.php` | 108 |
| 7 | public API | `lib/agit8or-connect/src/Extensions.php` | 66 |
| 8 | public API | `lib/agit8or-connect/src/NonceIssuer.php` | 55 |
| 9 | public API | `lib/agit8or-connect/src/Rotation.php` | 53 |
| 10 | public API | `lib/agit8or-connect/src/Destinations.php` | 52 |
| 11 | cron/ | `cron/security_feed_refresh.php` | 45 |
| 12 | cron/ | `cron/connect_process_inbound.php` | 37 |
| 13 | cron/ | `cron/connect_sync.php` | 24 |
| 14 | scripts/ | `scripts/demo_fixture.php` | 1044 |
| 15 | scripts/ | `scripts/update_feature_docs.php` | 273 |
| 16 | scripts/ | `scripts/manage_nginx_tunnel_proxy.php` | 266 |
| 17 | scripts/ | `scripts/check_agent_install.php` | 265 |
| 18 | scripts/ | `scripts/fetch_logs.php` | 259 |
| 19 | other | `development/documentation.php` | 248 |
| 20 | other | `development/todo.php` | 224 |
| 21 | other | `ajax/fail2ban.php` | 89 |

#### root pages (7 of 105 files not loaded)

| File | Source lines |
|---|---:|
| `sso_settings.php` | 301 |
| `dev_features.php` | 274 |
| `update_docs_trigger.php` | 212 |
| `tunnel_daemon.php` | 186 |
| `support_project.php` | 79 |
| `documentation.php` | 23 |
| `index.php` | 3 |

#### public API (6 of 43 files not loaded)

| File | Source lines |
|---|---:|
| `lib/agit8or-connect/src/Audit.php` | 108 |
| `lib/agit8or-connect/src/Extensions.php` | 66 |
| `lib/agit8or-connect/src/NonceIssuer.php` | 55 |
| `lib/agit8or-connect/src/Rotation.php` | 53 |
| `lib/agit8or-connect/src/Destinations.php` | 52 |
| `lib/agit8or-connect/src/DpopNonceRequired.php` | 11 |

#### cron/ (3 of 14 files not loaded)

| File | Source lines |
|---|---:|
| `cron/security_feed_refresh.php` | 45 |
| `cron/connect_process_inbound.php` | 37 |
| `cron/connect_sync.php` | 24 |

#### scripts/ (17 of 38 files not loaded)

| File | Source lines |
|---|---:|
| `scripts/demo_fixture.php` | 1044 |
| `scripts/update_feature_docs.php` | 273 |
| `scripts/manage_nginx_tunnel_proxy.php` | 266 |
| `scripts/check_agent_install.php` | 265 |
| `scripts/fetch_logs.php` | 259 |
| `scripts/migrate_docs_to_db.php` | 247 |
| `scripts/pin_host_keys.php` | 175 |
| `scripts/run_auto_scans.php` | 156 |
| `scripts/check_production_drift.php` | 148 |
| `scripts/analyze_changes.php` | 147 |
| `scripts/update_release_docs.php` | 139 |
| `scripts/agent_rollout.php` | 137 |
| `scripts/sign_release.php` | 133 |
| `scripts/create_opnmgr_alias.php` | 91 |
| `scripts/enable_ping.php` | 91 |
| `scripts/add_ai_provider.php` | 83 |
| `scripts/cleanup_legacy_endpoints.php` | 77 |

#### other (3 of 4 files not loaded)

| File | Source lines |
|---|---:|
| `development/documentation.php` | 248 |
| `development/todo.php` | 224 |
| `ajax/fail2ban.php` | 89 |

## Update: api/ closed (after 3.122.0)

Five suites (`tests/api_agent_endpoints_test.php`, `tests/api_admin_queue_test.php`, `tests/api_host_commands_test.php`,
`tests/api_geoip_updates_backups_test.php`, `tests/api_admin_actions_test.php`) now load every api/ file. A local run
of the fixed runner on the same host gave:

| | Before | After |
|---|---:|---:|
| api/ files loaded / not loaded | 62 / 43 | 105 / 0 |
| api/ line coverage | 43.5% | 59.5% |
| Application files no test loads | 166 of 545 | 114 of 545 |
| Overall line coverage | 76.5% | 77.2% |

The "before" column was measured after `fix/security-review-b`, which already loaded some api/ files, so it differs
from the tables below. In both runs `clean_install_enrollment_test.php` failed on this host only because its ci.yml
step sets `OPNMGR_TEST_MYSQL: mysql` (no root socket access here); with `OPNMGR_TEST_MYSQL='sudo -n mysql'` it passes
under coverage. The api/ lists below are kept as the record of the gap and are no longer a work queue.

## Measurement

The measurement is a local run on 2026-12-15:

- PHP 8.3.6 with pcov 1.0.11. pcov is not installed system-wide on this host. The run used the `pcov.so` from the
  Ubuntu `php8.3-pcov` package through `--extension=`.
- All 142 suites of the `security-tests` job ran.
- The base was commit 9248ec7 (3.122.0).

| | Before (audit) | Before (reproduced, old runner) | After (fixed runner) |
|---|---:|---:|---:|
| Line coverage of loaded files | 76.2% | 76.6% (37,031 / 48,321) | 76.6% (37,154 / 48,475) |
| Application files loaded | not recorded | 368 | 371 |
| Application files no test loads | 178 of 540 | 177 of 544 | 174 of 544 |
| Suites failing under coverage | clean_install_enrollment | clean_install_enrollment (exit 2, wrong database) | dev_status_test only (1) |
| PHP processes measured | not recorded | not recorded | 1,344 |
| Collection checks | none | none | all pass |

(1) `dev_status_test.php` failed in this run (64 passed, 9 failed) and in the plain run without coverage. The working
tree had uncommitted roadmap changes, and the generated status files had not been regenerated yet. The coverage
runner did not cause it.

The audit measured a slightly different tree (540 tracked files). The reproduction ran the old runner on the same
commit as the fix, so the last two columns are directly comparable.

The fix makes the measurement trustworthy. It does not raise the percentage, which stays at 76.6%. What it changes:

- The clean-install suite now passes under coverage, and the PHP processes of its copied manager are measured.
- The `php -S` manager in `tests/customer_probe_e2e_test.php` is now measured.
- Three files are loaded for the first time: `api/create_firewall_for_enrollment.php`,
  `scripts/generate_master_key.php` and `scripts/sign_agent_release.php`.

### Per area

`cov_area()` in `scripts/ci/coverage.php` assigns each file to one area. The first matching specific area wins, in
this order: public API, inc/security, auth, enrolment, VPN, backups, emergency, integrations. Files left over in
`api/` or the root go to those two areas, and everything else goes to the remaining areas. Coverage percentages count
executable lines of the files that were loaded.

| Area | Before: loaded / not loaded / coverage | After: loaded / not loaded / coverage |
|---|---|---|
| api/ | 57 / 48 / 45.0% | 57 / 48 / 45.0% |
| root pages | 60 / 41 / 65.5% | 60 / 41 / 65.5% |
| inc/security | 12 / 0 / 91.1% | 12 / 0 / 91.3% |
| auth | 12 / 2 / 58.8% | 12 / 2 / 58.8% |
| enrolment | 13 / 6 / 63.8% | 14 / 5 / 63.1% |
| VPN | 48 / 1 / 90.6% | 48 / 1 / 90.5% |
| backups | 6 / 7 / 73.0% | 6 / 7 / 73.0% |
| emergency | 1 / 1 / 96.4% | 1 / 1 / 96.4% |
| integrations | 16 / 8 / 90.8% | 16 / 8 / 90.8% |
| public API | 32 / 11 / 77.3% | 32 / 11 / 77.3% |
| other inc/ | 99 / 7 / 83.5% | 99 / 7 / 83.6% |
| cron/ | 1 / 13 / 55.6% | 1 / 13 / 55.6% |
| scripts/ | 10 / 28 / 71.1% | 12 / 26 / 71.7% |
| other | 1 / 4 / 19.0% | 1 / 4 / 19.0% |
| **Total** | 368 / 177 / 76.6% | 371 / 174 / 76.6% |

Every file in `inc/security/` is loaded by at least one test. The weakest areas are:

- `api/`: 45% of the loaded lines are covered, and 48 files are never loaded.
- The root pages: 65.5% covered, and 41 files are never loaded.
- `cron/`: 13 of 14 files are never loaded. The suites mostly call the `inc/` functions the cron jobs use, not the
  jobs themselves.

### Integrations, public API and library gaps closed

Three suites target the integrations, public API and other inc/ rows of the table above:
`tests/integrations_pages_test.php`, `tests/inc_connect_public_api_test.php` and `tests/inc_unloaded_files_test.php`.
Both runs below used the fixed runner on the same tree, with and without the three suites. Both left out
`clean_install_enrollment_test.php`, because its isolated database was in use by a concurrent run on the same host,
so the totals are not directly comparable with the table above.

| Area | Before: loaded / not loaded / coverage | After: loaded / not loaded / coverage |
|---|---|---|
| integrations | 16 / 8 / 90.8% | 24 / 0 / 94.3% |
| public API | 32 / 11 / 77.3% | 37 / 6 / 77.9% |
| other inc/ | 100 / 7 / 83.6% | 107 / 0 / 83.7% |
| enrolment | 13 / 6 / 63.7% | 14 / 5 / 64.7% |
| **Total** | 379 / 167 / 76.5% | 400 / 146 / 76.9% |

These suites found five defects, each fixed with a regression test:

- Accepting a changed endpoint address under the "hold until accepted" policy never released deliveries.
- `cron/integration_poll.php` died on its first ticket destination.
- `inc/doc_auto_update.php` could never record anything, because of a `change_type` that the enum does not have.
- `api/updates/check.php` compared versions as strings.
- `api/updates/download.php` built its SQL from an unquoted description.

The six `lib/agit8or-connect` files still listed under public API (Audit, Extensions, NonceIssuer, Rotation,
Destinations, DpopNonceRequired) are not called by OPNManager. They can only be loaded by tests of the library
itself.

The file lists below are from the earlier measurement.

## Files no test loads

The lists below follow the area order of the table above, largest file first within each area. Size is the number
of non-blank source lines, because a file that was never loaded has no known count of executable lines. The priority
list takes up to five files per area, so the first area cannot fill all 40 places and every area with gaps appears.

#### Priority list (up to five largest per area, in area order)

| # | Area | File | Source lines |
|---:|---|---|---:|
| 1 | api/ | `api/admin_queue.php` | 523 |
| 2 | api/ | `api/health_monitor.php` | 329 |
| 3 | api/ | `api/tunnel_reset.php` | 243 |
| 4 | api/ | `api/ssh_install_agent.php` | 159 |
| 5 | api/ | `api/geoip_api.php` | 142 |
| 6 | root pages | `ai_settings.php` | 869 |
| 7 | root pages | `generate_pdf.php` | 689 |
| 8 | root pages | `admin_queue.php` | 493 |
| 9 | root pages | `alerts.php` | 487 |
| 10 | root pages | `fail2ban.php` | 371 |
| 11 | auth | `get_user.php` | 18 |
| 12 | auth | `logout.php` | 1 |
| 13 | enrolment | `agent_authentication.php` | 182 |
| 14 | enrolment | `api/agent_ping_data.php` | 97 |
| 15 | enrolment | `api/agent_speedtest_result.php` | 92 |
| 16 | enrolment | `inc/enrollment_key.php` | 73 |
| 17 | enrolment | `api/agent_config.php` | 58 |
| 18 | VPN | `cron/vpn_topology_refresh.php` | 42 |
| 19 | backups | `system_backup.php` | 357 |
| 20 | backups | `scripts/check_backup_health.php` | 187 |
| 21 | backups | `cron/nightly_backups.php` | 136 |
| 22 | backups | `cron/prune_backups.php` | 131 |
| 23 | backups | `scripts/automated_backup.php` | 109 |
| 24 | emergency | `cron/emergency_reconcile.php` | 24 |
| 25 | integrations | `integrations.php` | 173 |
| 26 | integrations | `integration_routes.php` | 155 |
| 27 | integrations | `integration_deliveries.php` | 94 |
| 28 | integrations | `inc/integrations/ui.php` | 80 |
| 29 | integrations | `integration_tickets.php` | 72 |
| 30 | public API | `lib/agit8or-connect/src/Addresses.php` | 134 |
| 31 | public API | `lib/agit8or-connect/src/Audit.php` | 108 |
| 32 | public API | `api/updates/download.php` | 87 |
| 33 | public API | `api/updates/check.php` | 68 |
| 34 | public API | `lib/agit8or-connect/src/Extensions.php` | 66 |
| 35 | other inc/ | `inc/ai_scan_widget.php` | 206 |
| 36 | other inc/ | `inc/doc_auto_update.php` | 164 |
| 37 | other inc/ | `inc/agent_scheduler.php` | 161 |
| 38 | other inc/ | `inc/opnsense_api.php` | 140 |
| 39 | other inc/ | `inc/ssh_options.php` | 88 |
| 40 | cron/ | `cron/tunnel_health_monitor.php` | 246 |

#### api/ (48 of 105 files not loaded)

| File | Source lines |
|---|---:|
| `api/admin_queue.php` | 523 |
| `api/health_monitor.php` | 329 |
| `api/tunnel_reset.php` | 243 |
| `api/ssh_install_agent.php` | 159 |
| `api/geoip_api.php` | 142 |
| `api/tunnel_health_check.php` | 125 |
| `api/apply_secure_lockdown.php` | 111 |
| `api/change_release_track.php` | 105 |
| `api/ai_models.php` | 103 |
| `api/test_pushover.php` | 102 |
| `api/start_ssh_tunnel.php` | 94 |
| `api/tunnel_connect.php` | 93 |
| `api/test_email.php` | 87 |
| `api/repair_status.php` | 84 |
| `api/test_ssl.php` | 84 |
| `api/ssh_install_status.php` | 83 |
| `api/trigger_agent_update.php` | 81 |
| `api/reboot_firewall.php` | 80 |
| `api/queue_updater_command.php` | 79 |
| `api/update_all_firewalls.php` | 76 |
| `api/tunnel_keep_alive.php` | 72 |
| `api/update_status.php` | 68 |
| `api/get_command_log.php` | 62 |
| `api/check_firewall.php` | 60 |
| `api/test_nginx.php` | 59 |
| `api/update_tunnel_status.php` | 59 |
| `api/check_updates.php` | 57 |
| `api/manage_tasks.php` | 57 |
| `api/get_update_status.php` | 56 |
| `api/check_updater_commands.php` | 55 |
| `api/update_docs.php` | 54 |
| `api/record_latency.php` | 53 |
| `api/report_updater_completion.php` | 51 |
| `api/delete_deployment_package.php` | 48 |
| `api/delete_firewall.php` | 47 |
| `api/search.php` | 47 |
| `api/check_update_request.php` | 46 |
| `api/delete_ai_report.php` | 44 |
| `api/firewall_status.php` | 44 |
| `api/system_info.php` | 44 |
| `api/clear_all_logs.php` | 41 |
| `api/update_geoip_locations.php` | 38 |
| `api/cleanup_logs.php` | 36 |
| `api/clear_update_flag.php` | 36 |
| `api/update_complete.php` | 35 |
| `api/check_update_flag.php` | 32 |
| `api/tunnel_status.php` | 28 |
| `api/get_client_ip.php` | 22 |

#### root pages (41 of 101 files not loaded)

| File | Source lines |
|---|---:|
| `ai_settings.php` | 869 |
| `generate_pdf.php` | 689 |
| `admin_queue.php` | 493 |
| `alerts.php` | 487 |
| `fail2ban.php` | 371 |
| `logs.php` | 349 |
| `package_builder.php` | 315 |
| `features.php` | 305 |
| `health_monitor.php` | 291 |
| `dev_features.php` | 274 |
| `alert_history.php` | 253 |
| `diagnostics.php` | 227 |
| `manage_tags_ui.php` | 225 |
| `about.php` | 219 |
| `update_docs_trigger.php` | 212 |
| `proxy_settings.php` | 211 |
| `maintenance.php` | 196 |
| `firewall_capabilities.php` | 190 |
| `ssh_access_instructions.php` | 189 |
| `smtp_settings.php` | 186 |
| `tunnel_daemon.php` | 186 |
| `nginx_logs.php` | 185 |
| `support.php` | 153 |
| `platform_compatibility.php` | 143 |
| `settings_tasks.php` | 140 |
| `policy_templates.php` | 135 |
| `policy_compliance.php` | 112 |
| `firewall_proxy_ondemand.php` | 108 |
| `manage_tags.php` | 106 |
| `firewall_proxy.php` | 101 |
| `acme.php` | 100 |
| `start_tunnel_async.php` | 89 |
| `support_project.php` | 79 |
| `customer_report.php` | 67 |
| `add_firewall.php` | 41 |
| `uninstall_agent.php` | 40 |
| `download_tunnel_key.php` | 29 |
| `check_tunnel_status.php` | 26 |
| `documentation.php` | 23 |
| `download_agent.php` | 7 |
| `index.php` | 3 |

#### auth (2 of 14 files not loaded)

| File | Source lines |
|---|---:|
| `get_user.php` | 18 |
| `logout.php` | 1 |

#### enrolment (5 of 19 files not loaded)

| File | Source lines |
|---|---:|
| `agent_authentication.php` | 182 |
| `api/agent_ping_data.php` | 97 |
| `api/agent_speedtest_result.php` | 92 |
| `inc/enrollment_key.php` | 73 |
| `api/agent_config.php` | 58 |

#### VPN (1 of 49 files not loaded)

| File | Source lines |
|---|---:|
| `cron/vpn_topology_refresh.php` | 42 |

#### backups (7 of 13 files not loaded)

| File | Source lines |
|---|---:|
| `system_backup.php` | 357 |
| `scripts/check_backup_health.php` | 187 |
| `cron/nightly_backups.php` | 136 |
| `cron/prune_backups.php` | 131 |
| `scripts/automated_backup.php` | 109 |
| `api/delete_backup.php` | 88 |
| `api/restore_backup.php` | 56 |

#### emergency (1 of 2 files not loaded)

| File | Source lines |
|---|---:|
| `cron/emergency_reconcile.php` | 24 |

#### integrations (8 of 24 files not loaded)

| File | Source lines |
|---|---:|
| `integrations.php` | 173 |
| `integration_routes.php` | 155 |
| `integration_deliveries.php` | 94 |
| `inc/integrations/ui.php` | 80 |
| `integration_tickets.php` | 72 |
| `api/integration_test.php` | 34 |
| `cron/integration_poll.php` | 31 |
| `cron/integration_dispatch.php` | 26 |

#### public API (11 of 43 files not loaded)

| File | Source lines |
|---|---:|
| `lib/agit8or-connect/src/Addresses.php` | 134 |
| `lib/agit8or-connect/src/Audit.php` | 108 |
| `api/updates/download.php` | 87 |
| `api/updates/check.php` | 68 |
| `lib/agit8or-connect/src/Extensions.php` | 66 |
| `lib/agit8or-connect/src/NonceIssuer.php` | 55 |
| `lib/agit8or-connect/src/Rotation.php` | 53 |
| `lib/agit8or-connect/src/Destinations.php` | 52 |
| `connect/index.php` | 33 |
| `connect_qc_callback.php` | 23 |
| `lib/agit8or-connect/src/DpopNonceRequired.php` | 11 |

#### other inc/ (7 of 106 files not loaded)

| File | Source lines |
|---|---:|
| `inc/ai_scan_widget.php` | 206 |
| `inc/doc_auto_update.php` | 164 |
| `inc/agent_scheduler.php` | 161 |
| `inc/opnsense_api.php` | 140 |
| `inc/ssh_options.php` | 88 |
| `inc/sidebar.php` | 5 |
| `inc/navigation.php` | 4 |

#### cron/ (13 of 14 files not loaded)

| File | Source lines |
|---|---:|
| `cron/tunnel_health_monitor.php` | 246 |
| `cron/prune_telemetry.php` | 139 |
| `cron/cleanup_stuck_commands.php` | 136 |
| `cron/cleanup_old_reports.php` | 45 |
| `cron/security_feed_refresh.php` | 45 |
| `cron/connect_process_inbound.php` | 37 |
| `cron/report_run.php` | 36 |
| `cron/fleet_update_dispatch.php` | 30 |
| `cron/policy_compliance.php` | 30 |
| `cron/policy_reconcile.php` | 29 |
| `cron/exposure_assess.php` | 27 |
| `cron/connect_sync.php` | 24 |
| `cron/report_prune.php` | 21 |

#### scripts/ (26 of 38 files not loaded)

| File | Source lines |
|---|---:|
| `scripts/demo_fixture.php` | 1044 |
| `scripts/manage_ssh_access.php` | 419 |
| `scripts/check_versions.php` | 291 |
| `scripts/update_feature_docs.php` | 273 |
| `scripts/manage_nginx_tunnel_proxy.php` | 266 |
| `scripts/check_agent_install.php` | 265 |
| `scripts/fetch_logs.php` | 259 |
| `scripts/migrate_docs_to_db.php` | 247 |
| `scripts/manage_ssh_keys.php` | 242 |
| `scripts/manage_tunnel_proxy.php` | 239 |
| `scripts/manage_ssh_tunnel.php` | 217 |
| `scripts/pin_host_keys.php` | 175 |
| `scripts/run_auto_scans.php` | 156 |
| `scripts/check_production_drift.php` | 148 |
| `scripts/analyze_changes.php` | 147 |
| `scripts/check_referential_integrity.php` | 143 |
| `scripts/sanitize_config_fixture.php` | 140 |
| `scripts/update_release_docs.php` | 139 |
| `scripts/agent_rollout.php` | 137 |
| `scripts/sign_release.php` | 129 |
| `scripts/monitor_agent_health.php` | 122 |
| `scripts/schema_baseline.php` | 92 |
| `scripts/create_opnmgr_alias.php` | 91 |
| `scripts/enable_ping.php` | 91 |
| `scripts/add_ai_provider.php` | 83 |
| `scripts/cleanup_legacy_endpoints.php` | 77 |

#### other (4 of 4 files not loaded)

| File | Source lines |
|---|---:|
| `development/documentation.php` | 248 |
| `development/todo.php` | 224 |
| `ajax/fail2ban.php` | 89 |
| `ajax/certbot_log.php` | 9 |
