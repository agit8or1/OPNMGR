<?php
/**
 * Signing in is not permission. Every page that changes state must check a role
 * before it does.
 *
 * endpoint_authz_test.php proves each endpoint asks *who* is calling. Up to
 * 3.80.0 that was the only check on a large set of endpoints, so a readonly
 * account could create administrators (add_user.php), queue service restarts
 * (api/queue_action.php), start firmware upgrades (api/trigger_update.php) and
 * run shell commands both on firewalls (api/network_diagnostic.php) and on the
 * manager itself (api/run_diagnostic.php).
 *
 * The 3.80.1 version of this test passed any file that mentioned can( or
 * isAdmin( anywhere, and skipped files that signed users in without
 * requireLogin(). Since 3.80.3 tests/lib/role_gate_analysis.php reads PHP
 * tokens and requires each state-changing statement to sit after a role check
 * in its own or an enclosing block, and every page that writes declares its
 * gate in $pinned below: a new endpoint fails until it is added, and changing
 * an existing endpoint's capability is a visible diff here.
 *
 * Static: reads source only, touches no database.
 */

require_once __DIR__ . '/lib/role_gate_analysis.php';

$passed = 0;
$failed = 0;

function check(string $what, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) { $passed++; return; }
    $failed++;
    echo "FAIL: {$what}\n";
    if ($detail !== '') { echo "      {$detail}\n"; }
}

$root = dirname(__DIR__);
exec('cd ' . escapeshellarg($root) . ' && git ls-files --cached --others --exclude-standard "*.php" 2>/dev/null', $files, $status);
check('php files were listed', $status === 0 && count($files) > 100, 'got ' . count($files));

// Pages that write before any role check, deliberately. Each needs a reason.
$openToAllRoles = [
    'profile.php'               => 'a user editing their own profile and password',
    // twofactor_setup.php (a user enrolling or removing their own second factor) no longer writes itself: enable2FA()
    // and disable2FA() moved to inc/twofactor_enrol.php. Behaviour: tests/twofactor_test.php.
    'verify2fa.php'             => 'completing sign-in; there is no role yet',
    'api/get_ai_settings.php'   => 'read; inserts a default row on first view',
    'api/get_map_locations.php' => 'read; caches geocoded coordinates',
    'api/health_monitor.php'    => 'read-only status probes of this server',
    'api/system_info.php'       => 'read-only status probes of this server',
];
// Called by a firewall, not a person: no session and no role. Each is gated by
// a single-use enrolment token (tests/enrollment_race_test.php). The legacy
// installer's callbacks (api/enroll.php, enroll_firewall.php,
// enroll_firewall_new.php) and its token pages (add_firewall_page.php's token,
// generate_enrollment_token.php) no longer write anything: they are retired
// (tests/enrollment_hardening_test.php).
$notSessionEndpoints = [
    'agent_enroll.php'          => 'enrolment token',
];

// Every page that writes, queues or executes, and the gate(s) it declares, in
// order: require_permission(...) / requireAdmin() / an if (!can(...)) exit
// guard; 'agent-auth' for agent endpoints; 'cli-only' for files that refuse web
// requests; 'web: ...' for a gate that applies to web requests of a CLI script.
$pinned = [
    'acme.php'                                   => ['require_permission(\'security.manage\')'],
    'connected_applications.php'                 => ['require_permission($need)'],
    'security_geo.php'                           => ['require_permission($need)'],
    'add_firewall.php'                           => ['requireAdmin()'],
    'add_user.php'                               => ['require_permission(\'user.manage\')'],
    'admin/reset_agent.php'                      => ['requireAdmin()'],
    'agent_checkin.php'                          => ['agent-auth'],
    'ai_settings.php'                            => ['require_permission(\'ai.manage\')'],
    'ajax/fail2ban.php'                          => ['require_permission(\'security.manage\')'],
    'alerts.php'                                 => ['requireAdmin()'],
    'api/admin_queue.php'                        => ['requireAdmin()'],
    'api/agent_ping_data.php'                    => ['agent-auth'],
    'api/agent_speedtest_result.php'             => ['agent-auth'],
    'api/ai_scan.php'                            => ['require_permission(\'firewall.manage\')'],
    'api/apply_secure_lockdown.php'              => ['require_permission(\'security.manage\')'],
    'api/cancel_command.php'                     => ['require_permission(\'command.cancel\')'],
    'api/change_release_track.php'               => ['requireAdmin()'],
    'api/check_firewall.php'                     => ['agent-auth'],
    'api/check_updater_commands.php'             => ['agent-auth'],
    'api/check_updates.php'                      => ['requireAdmin()'],
    'api/clear_all_logs.php'                     => ['requireAdmin()'],
    'api/cleanup_logs.php'                       => ['requireAdmin()'],
    'api/clear_update_flag.php'                  => ['agent-auth'],
    'api/create_backup.php'                      => ['require_permission(\'backup.create\')'],
    'api/create_firewall_for_enrollment.php'     => ['if (!isAdmin()) exit'],
    'api/delete_ai_report.php'                   => ['requireAdmin()'],
    'api/delete_backup.php'                      => ['requireAdmin()'],
    'api/delete_firewall.php'                    => ['requireAdmin()'],
    'api/download_restore_config.php'            => ['agent-auth'],
    'api/enrollment_key.php'                     => ['require_permission(\'firewall.enroll\')'],
    'api/geoip_api.php'                          => ['require_permission(in_array($action, [\'add\', \'toggle\', \'delete\'], true) ? \'firewall.manage\' : \'firewall.view\')'],
    'api/network_diagnostic.php'                 => ['require_permission(\'command.diagnostic\')'],
    'api/policy_artifact.php'                    => ['agent-auth'],
    'api/queue_action.php'                       => ['require_permission(\'command.view\')', 'require_permission(risk_to_capability((string)$built[\'risk\']), [ \'firewall_id\' => $firewall_id, \'object_type\' => \'firewall\', \'object_id\' => (string)$firewall_id, ])'],
    'api/queue_command.php'                      => ['if (!isAdmin()) exit'],
    'api/queue_management.php'                   => ['require_permission(in_array($action, [\'cleanup_old_requests\', \'clear_completed_requests\'], true) ? \'system.maintenance\' : \'dashboard.view\')'],
    'api/queue_updater_command.php'              => ['agent-auth'],
    'api/reboot_firewall.php'                    => ['requireAdmin()'],
    'api/record_latency.php'                     => ['agent-auth'],
    'api/remove_reverse_proxy.php'               => ['require_permission(\'tunnel.close\')'],
    'api/repair_agent_ssh.php'                   => ['require_permission(\'agent.update\')'],
    'api/report_updater_completion.php'          => ['agent-auth'],
    'api/request_queue.php'                      => ['require_permission($action === \'get_response\' ? \'firewall.view\' : \'firewall.manage\')'],
    'api/reset_agent.php'                        => ['requireAdmin()'],
    'api/run_bandwidth_test.php'                 => ['require_permission(\'command.diagnostic\')'],
    'api/run_diagnostic.php'                     => ['require_permission(\'command.diagnostic\')'],
    'api/save_ai_settings.php'                   => ['require_permission(\'firewall.manage\')'],
    'api/ssh_install_agent.php'                  => ['require_permission(\'agent.update\')'],
    'api/start_ssh_tunnel.php'                   => ['require_permission(\'tunnel.open\')'],
    'api/speedtest_servers.php'                  => ['require_permission(\'firewall.manage\')', 'if (!can(\'command.diagnostic\')) exit'],
    'api/test_email.php'                         => ['require_permission(\'settings.manage\')'],
    'api/test_nginx.php'                         => ['require_permission(\'system.maintenance\')'],
    'api/toggle_alerts.php'                      => ['require_permission(\'settings.manage\')'],
    'api/trigger_agent_update.php'               => ['require_permission(\'agent.update\', $firewall_id > 0 ? [\'firewall_id\' => $firewall_id] : [])'],
    'api/trigger_update.php'                     => ['require_permission(\'update.install\')'],
    'api/tunnel_connect.php'                     => ['agent-auth'],
    'api/tunnel_health_check.php'                => ['requireAdmin()'],
    'api/tunnel_keep_alive.php'                  => ['agent-auth'],
    'api/tunnel_management.php'                  => ['require_permission(in_array($action, [\'reset_all\', \'kill_tunnel\', \'cleanup_zombies\'], true) ? \'tunnel.close\' : \'firewall.view\')', 'if ($action === \'reset_all\' && !isAdmin()) exit'],
    'api/tunnel_reset.php'                       => ['require_permission($action === \'status\' ? \'firewall.view\' : \'tunnel.close\')', 'if ($action === \'reset_all\' && !isAdmin()) exit'],
    'api/update_complete.php'                    => ['agent-auth'],
    'api/update_docs.php'                        => ['require_permission(\'system.maintenance\')'],
    'api/update_firewall.php'                    => ['require_permission(\'update.install\')'],
    'api/update_status.php'                      => ['agent-auth'],
    'api/update_tunnel_status.php'               => ['agent-auth'],
    'api/updates/download.php'                   => ['require_permission(\'system.maintenance\')'],
    'api/upload_diagnostics.php'                 => ['agent-auth'],
    'api/wake_agent.php'                         => ['require_permission(\'command.diagnostic\')'],
    'api/wake_firewall.php'                      => ['require_permission(\'command.diagnostic\')'],
    'approved_commands.php'                      => ['requireAdmin()'],
    'branding.php'                               => ['require_permission(\'settings.manage\')'],
    'customers.php'                              => ['require_permission(\'customer.view\')'],
    'edit_user.php'                              => ['require_permission(\'user.manage\')'],
    'fail2ban.php'                               => ['require_permission(\'security.manage\')'],
    'firewall_capabilities.php'                  => ['require_permission(\'platform.view\')'],
    'firewall_details.php'                       => ['require_permission(\'firewall.manage\')'],
    'firewall_edit.php'                          => ['require_permission(\'firewall.manage\')'],
    'firewall_proxy.php'                         => ['requireAdmin()'],
    'firewall_view.php'                          => ['require_permission(\'firewall.manage\')'],
    'integration_routes.php'                     => ['require_permission(\'integration.view\')'],
    'integrations.php'                           => ['require_permission(\'integration.view\')'],
    'manage_tags.php'                            => ['requireAdmin()'],
    'nginx_logs.php'                             => ['requireAdmin()'],
    'package_builder.php'                        => ['require_permission(\'system.maintenance\')'],
    'proxy_settings.php'                         => ['requireAdmin()'],
    'security_scan.php'                          => ['requireAdmin()'],
    'settings.php'                               => ['requireAdmin()'],
    'snyk_scan_runner.php'                       => ['cli-only'],
    'start_tunnel_async.php'                     => ['requireAdmin()'],
    'system_update.php'                          => ['requireAdmin()'],
    'tunnel_daemon.php'                          => ['cli-only'],
    'tunnel_proxy.php'                           => ['if (!$token_ok && ($session_owner === null || (int)$session_owner !== (int)($_SESSION[\'user_id\'] ?? 0)) && !isAdmin()) exit'],
    'update_docs_trigger.php'                    => ['requireAdmin()'],
    'users.php'                                  => ['requireAdmin()'],
];

$examined = 0;
$found    = [];
foreach ($files as $rel) {
    if (preg_match('~^(tests|inc|scripts|cron|vendor|database|plugin|agent|development|node_modules|backups)/~', $rel)) { continue; }
    if (!is_file("$root/$rel")) { continue; }
    $r = rg_analyze((string) file_get_contents("$root/$rel"));
    if (!$r['writes']) { continue; }
    $examined++;
    $found[$rel] = true;

    if (isset($openToAllRoles[$rel]) || isset($notSessionEndpoints[$rel])) {
        continue;
    }
    check("{$rel}: every state-changing statement follows a role check",
        $r['ungated'] === [], 'ungated write(s) at line ' . implode(', ', $r['ungated']));
    $gates = array_values(array_unique($r['gates']));
    if (!isset($pinned[$rel])) {
        check("{$rel} is pinned with its gate", false,
            'add to $pinned: ' . var_export($rel, true) . ' => ' . var_export($gates, true));
        continue;
    }
    check("{$rel} declares " . implode(' + ', $pinned[$rel]), $gates === $pinned[$rel],
        'found ' . implode(' + ', $gates ?: ['no gate']));
}

check('state-changing pages were found', $examined > 100, "{$examined} examined");
foreach (array_merge(array_keys($pinned), array_keys($openToAllRoles), array_keys($notSessionEndpoints)) as $rel) {
    check("{$rel} is listed and still writes", isset($found[$rel]),
        'remove it from the list in tests/role_gate_test.php');
}

// Pages whose writes happen in inc/ functions the analysis cannot see into (so
// $pinned cannot list them): their gate is pinned here, and must come before
// the first call that changes state.
$pinnedIndirect = [
    // Push a firewall's security profile from the dashboard (3.144.0): POST, CSRF, then security.profiles, template.approve and
    // template.apply, then the firewall's scope, before security_profile_push_firewall() plans and requests the push.
    'api/profile_push.php' => [
        'gates'  => ['require_permission(\'security.profiles\')', 'require_permission(\'template.approve\')', 'require_permission(\'template.apply\')'],
        'writes' => ['security_profile_push_firewall('],
        'csrf'   => 'security_profile_push_firewall(',
    ],
    // PHP security Check now (security.php_runtime, 3.141.0): administrators only, POST, CSRF, before the store writers.
    'api/php_security_check.php' => [
        'gates'  => ['requireAdmin()'],
        'writes' => ['phpsec_refresh_advisories(', 'phpsec_run('],
        'csrf'   => 'phpsec_refresh_advisories(',
    ],
    // Customer sync (connect.customer_directory, 3.138.0): viewing needs connect.view, every POST connect.map, then CSRF,
    // before any inc/connect/directory.php writer runs.
    'connect_directory.php' => [
        'gates'  => ['require_permission($need)'],
        'writes' => ['connect_directory_preview(', 'connect_directory_apply(', 'connect_directory_set_exports(', 'connect_update(',
                     'connect_directory_set_schedule(', 'connect_directory_set_authority(', 'connect_directory_unlink('],
        'csrf'   => 'connect_directory_preview(',
    ],
    'connect_qc_authorize.php' => [
        'gates'  => ['require_permission(\'connect.manage\')'],
        'writes' => ['connect_qc_review_open(', 'connect_qc_review_decide(', 'connect_qc_expire_stale('],
        'csrf'   => 'connect_qc_review_decide(',   // the approve/deny POST is CSRF-checked first
    ],
    // Firewall groups (fleet.groups): viewing needs firewall.view; every POST needs group.manage, then CSRF, before the
    // inc/firewall_groups.php writers (which check group.manage again).
    'firewall_groups.php' => [
        'gates'  => ['require_permission(\'firewall.view\')', 'require_permission(\'group.manage\')'],
        'writes' => ['fg_save(', 'fg_delete(', 'fg_set_members('],
        'csrf'   => 'fg_save(',
    ],
    // System backup > Recovery (backup.self, 3.150.0): administrators, then system.recovery, then CSRF, before off-host
    // copy settings are saved, a sealed copy is made, or the instance is paused, resumed or takes the dispatch lease.
    'manager_recovery.php' => [
        'gates'  => ['requireAdmin()', 'require_permission(\'system.recovery\')'],
        'writes' => ['offhost_save_settings(', 'offhost_run(', 'instance_set_paused(', 'instance_lease_acquire('],
        'csrf'   => 'offhost_save_settings(',
    ],
    // Guided onboarding (docs/ONBOARDING.md): every request needs onboarding.manage, then a POST is CSRF-checked before
    // onboarding_post() (inc/onboarding_page_actions.php) imports, applies, cancels, rolls back or saves a blueprint.
    'onboarding.php' => [
        'gates'  => ['require_permission(\'onboarding.manage\')'],
        'writes' => ['onboarding_post('],
        'csrf'   => 'onboarding_post(',
    ],
    // Circuits (circuits.inventory, docs/CIRCUITS.md): viewing needs circuit.view; a POST needs circuit.manage, then CSRF,
    // before a circuit is created (circuits.php) or saved, linked, unlinked, retired or a dispute report kept (circuit.php).
    'circuits.php' => [
        'gates'  => ['require_permission(\'circuit.view\')', 'require_permission(\'circuit.manage\')'],
        'writes' => ['circuit_save('],
        'csrf'   => 'circuit_save(',
    ],
    'circuit.php' => [
        'gates'  => ['require_permission(\'circuit.view\')', 'require_permission(\'circuit.manage\')'],
        'writes' => ['circuit_save(', 'circuit_link_save(', 'circuit_link_remove(', 'circuit_set_active(', 'circuit_report_keep('],
        'csrf'   => 'circuit_save(',
    ],
    // Lifecycle and capacity (lifecycle.capacity): firewall.view to look; a POST needs lifecycle.catalog for the
    // installation-wide vendor catalog or lifecycle.manage for one firewall's entries, then CSRF, before any writer.
    'lifecycle.php' => [
        'gates'  => ['require_permission(\'firewall.view\')', 'require_permission(\'lifecycle.catalog\')', 'require_permission(\'lifecycle.manage\')'],
        'writes' => ['lifecycle_catalog_add(', 'lifecycle_catalog_delete(', 'lifecycle_save_profile(', 'lifecycle_save_date(', 'lifecycle_delete_date('],
        'csrf'   => 'lifecycle_catalog_add(',
    ],
    // Customer offboarding: administrators only (customer.offboard), then CSRF, before a legal hold, an export or a run.
    'offboarding.php' => [
        'gates'  => ['require_permission(\'customer.offboard\')'],
        'writes' => ['offb_set_hold(', 'offb_export(', 'offb_run('],
        'csrf'   => 'offb_set_hold(',
    ],
    // Security Center > Installation: administrators only (security.installation, a 403 for everyone else), then CSRF,
    // before an installation posture exception is recorded or withdrawn or the cached posture is recomputed.
    'security_installation.php' => [
        'gates'  => ['if (!can(\'security.installation\')) exit', 'require_permission(\'security.installation\')'],
        'writes' => ['installation_posture_exception_add(', 'installation_posture_exception_revoke(', 'installation_posture_result('],
        'csrf'   => 'installation_posture_exception_add(',
    ],
    // Single sign-on settings (security.sso): settings.manage, then CSRF, before any setting is saved or a link removed.
    'sso_settings.php' => [
        'gates'  => ['require_permission(\'settings.manage\')'],
        'writes' => ['save_secret_setting(', 'save_setting(', 'sso_oidc_unlink('],
        'csrf'   => 'sso_oidc_unlink(',
    ],
    // Firewall certificates through ACME (cert.firewall_acme): every request needs cert.manage, and a POST is
    // CSRF-checked before inc/cert/firewall_acme.php stores credentials, a revision and a deployment.
    'firewall_acme.php' => [
        'gates'  => ['require_permission(\'cert.manage\')'],
        'writes' => ['firewall_acme_save('],
        'csrf'   => 'firewall_acme_save(',
    ],
    // The update's sudo calls are closures handed to sysupdate_run() (inc/system_update.php), which the analysis
    // does not follow; the admin gate and the CSRF check must both come before it.
    'api/system_update_stream.php' => [
        'gates'  => ['requireAdmin()'],
        'writes' => ['sysupdate_run('],
        'csrf'   => 'sysupdate_run(',
    ],
    // Configuration ownership (drift.ownership): viewing needs drift.view; every POST needs drift.acknowledge, then CSRF,
    // before a classification, an exception, a draft revert or a reviewed adoption (which also checks drift.set_baseline)
    // is recorded by inc/change_ownership.php. Nothing is sent to a firewall.
    'config_ownership.php' => [
        'gates'  => ['require_permission(\'drift.view\')', 'require_permission(\'drift.acknowledge\')'],
        'writes' => ['own_classify(', 'own_exception_add(', 'own_exception_revoke(', 'own_adopt(', 'own_propose_revert('],
        'csrf'   => 'own_classify(',
    ],
    // Change calendar (change.calendar): viewing needs change.view; a POST needs change.freeze (freezes and blackouts) or
    // change.override (emergency overrides), both administrator-only, then CSRF, before inc/change_calendar.php writes.
    'change_calendar.php' => [
        'gates'  => ['require_permission(\'change.view\')', 'require_permission($need)'],
        'writes' => ['cal_freeze_create(', 'cal_freeze_cancel(', 'cal_override_create(', 'cal_override_revoke('],
        'csrf'   => 'cal_freeze_create(',
    ],
    // Firewall rule editor (policy.rules_editor): planning a rule change creates a revision and a deployment in
    // inc/rules_editor.php; the page needs template.manage for GET and POST, and verifies CSRF before planning.
    'rules_edit.php' => [
        'gates'  => ['require_permission(\'template.manage\')'],
        'writes' => ['rules_editor_plan('],
        'csrf'   => 'rules_editor_plan(',
    ],
    // Rule lifecycle (docs/RULE_LIFECYCLE.md): every request needs rule.lifecycle.view (read and the redacted export);
    // each POST action then needs its own capability ($actions: rule.metadata.manage records, rule.recertify decides and
    // delegates reviews, rule.access.request plans temporary access, rule.access.approve approves, rejects and re-checks
    // it), then CSRF, before inc/rule_lifecycle.php or inc/rule_access.php writes anything.
    'rule_lifecycle.php' => [
        'gates'  => ['require_permission(\'rule.lifecycle.view\')', 'require_permission($need)'],
        'writes' => ['rlc_meta_save(', 'rlc_meta_renew(', 'rlc_meta_archive(', 'rlc_review_open(', 'rlc_review_delegate(', 'rlc_review_decide(',
                     'rla_request(', 'rla_replan(', 'rla_withdraw(', 'rla_approve(', 'rla_recheck(', 'rla_plan_removal('],
        'csrf'   => 'rlc_meta_save(',
    ],
    // Rule analysis (rules.analysis, rules.optimize): viewing needs config.search; every POST needs rules.optimize, then
    // CSRF, before a finding is suppressed or a suppression withdrawn (inc/rule_optimization.php) or proposals become a
    // draft plan (a revision and a deployment in the policy pipeline).
    'rule_analysis.php' => [
        'gates'  => ['require_permission(\'config.search\')', 'require_permission(\'rules.optimize\')'],
        'writes' => ['rule_analysis_suppress(', 'rule_analysis_unsuppress(', 'rule_optimization_plan('],
        'csrf'   => 'rule_analysis_suppress(',
    ],
];
foreach ($pinnedIndirect as $rel => $want) {
    $src = (string) @file_get_contents("$root/$rel");
    $r = rg_analyze($src);
    check("{$rel} declares " . implode(' + ', $want['gates']), array_values(array_unique($r['gates'])) === $want['gates'],
        'found ' . implode(' + ', $r['gates'] ?: ['no gate']));
    // The last declared gate is the one that guards the writes (a page may first require a view capability).
    $gateAt = strpos($src, $want['gates'][count($want['gates']) - 1]);
    foreach ($want['writes'] as $call) {
        $at = strpos($src, $call);
        check("{$rel}: {$call}...) runs after the gate", $at !== false && $gateAt !== false && $gateAt < $at);
    }
    $csrfAt = strpos($src, 'csrf_verify(');
    check("{$rel}: CSRF is verified before {$want['csrf']}...)", $csrfAt !== false && $csrfAt < (int) strpos($src, $want['csrf']));
}

// The public REST API (api/v1/index.php -> inc/public_api.php) writes through library functions the analysis does
// not follow. Its write routes and the capability each declares are pinned here; papi_handle() must check the
// token's write scope and can($cap) before papi_post() runs, and papi_post() must check the action's risk capability
// before queue_firewall_command(). Behaviour: tests/public_api_test.php.
$papi = (string) @file_get_contents("$root/inc/public_api.php");
preg_match_all("~^\s*'POST (/[^']+)'\s*=>\s*'([a-z_.]+)',~m", $papi, $pm, PREG_SET_ORDER);
$papiWrites = [];
foreach ($pm as $m) { $papiWrites[$m[1]] = $m[2]; }
check('public API write routes are pinned', $papiWrites === [
    '/firewalls/{id}/backups'  => 'backup.create',
    '/firewalls/{id}/actions'  => 'command.diagnostic',
    '/alerts/{id}/acknowledge' => 'alert.acknowledge',
    '/alerts/{id}/resolve'     => 'alert.manage',
], 'found ' . var_export($papiWrites, true));
$matrix = (string) @file_get_contents("$root/inc/permissions.php");
foreach ($papiWrites as $route => $capability) {
    check("public API {$route}: {$capability} is a capability in inc/permissions.php", str_contains($matrix, "'{$capability}'"));
}
$handleAt = strpos($papi, 'function papi_handle(');
$scopeAt  = $handleAt === false ? false : strpos($papi, '$need = $isWrite ? \'write\' : \'read\';', $handleAt);
$canAt    = $scopeAt === false ? false : strpos($papi, '!can($cap)', $scopeAt);
$postAt   = $canAt === false ? false : strpos($papi, 'papi_post($route', $canAt);
check('public API: write scope, then can($cap), then papi_post()', $scopeAt !== false && $canAt !== false && $postAt !== false);
$riskAt  = strpos($papi, '$need = risk_to_capability(');
$queueAt = strpos($papi, 'queue_firewall_command($id, $built[');
check('public API: the action\'s risk capability is checked before it is queued', $riskAt !== false && $queueAt !== false && $riskAt < $queueAt
    && str_contains($papi, 'agent_action_is_internal($action)'));

// ---------------------------------------------------------------------------
// The analysis itself: shapes that must fail, so a regression in it is caught.
// ---------------------------------------------------------------------------
$shape = fn(string $php) => rg_analyze("<?php\n" . $php)['ungated'] !== [];
check('analysis: a gate in one branch does not cover another branch',
    $shape("if (\$a) { require_permission('x'); }\nif (\$b) { db()->prepare('UPDATE settings SET value = 1'); }"));
check('analysis: an elseif notice is not a gate',
    $shape("if (\$a) { \$n = 1; } elseif (!can('x')) { \$n = 2; }\nif (\$p) { db()->prepare('DELETE FROM settings'); }"));
check('analysis: a gate after the write does not count',
    $shape("shell_exec('id');\nrequire_permission('x');"));
check('analysis: a session check alone is not a gate',
    $shape("if (!isset(\$_SESSION['user_id'])) { exit; }\nqueue_firewall_command(1, 'x');"));
check('analysis: a write hidden in a local function is found at its call',
    $shape("function w() { db()->prepare('INSERT INTO settings (name) VALUES (1)'); }\nw();"));
check('analysis: a gate opening the block that writes passes',
    !$shape("if (\$_SERVER['REQUEST_METHOD'] === 'POST') { require_permission('x'); db()->prepare('UPDATE settings SET value = 1'); }"));
check('analysis: the retired customer portal gate (3.150.0) is no longer a gate',
    $shape("customer_portal_require();\nqueue_firewall_command(1, 'x');"));
check('analysis: a deny-and-exit guard passes',
    !$shape("if (!can('x')) { http_response_code(403); exit; }\nexec('id');"));

// ---------------------------------------------------------------------------
// Specific fixes, pinned by behaviour.
// ---------------------------------------------------------------------------
$qa = (string) file_get_contents("$root/api/queue_action.php");
check('queue_action gates on the risk-mapped capability',
    str_contains($qa, "require_permission(risk_to_capability("));

$tu = (string) file_get_contents("$root/api/trigger_update.php");
check('trigger_update writes an audit entry', str_contains($tu, "audit_log('update.trigger'"));

// network_diagnostic must not build shell text from the request itself.
$nd = (string) file_get_contents("$root/api/network_diagnostic.php");
check('network_diagnostic builds commands through the structured catalogue',
    str_contains($nd, 'build_structured_command(') && !str_contains($nd, 'TARGET="$target"'));

// run_diagnostic must pass the remote command to ssh as one escaped argument.
$rd = (string) file_get_contents("$root/api/run_diagnostic.php");
check('run_diagnostic escapes the whole remote command',
    str_contains($rd, 'escapeshellarg($command)') && !str_contains($rd, '"%s; exit"'));

// raw shell must fail closed when its setting cannot be read.
$ac = (string) file_get_contents("$root/inc/agent_commands.php");
check('raw_commands_enabled fails closed on a settings error',
    !str_contains($ac, 'return true; // fail open'));

// The validator network_diagnostic used to rely on accepts shell syntax.
check('FILTER_VALIDATE_DOMAIN alone is not a hostname check (sanity)',
    filter_var('a";reboot;"', FILTER_VALIDATE_DOMAIN) !== false);

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
