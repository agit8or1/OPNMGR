<?php
/**
 * api/ coverage: administrator actions and settings tests.
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test && DB_NAME=opnsense_fw_test php tests/api_admin_actions_test.php
 *
 * Each endpoint is driven as anonymous, as a role that may not use it, without or with a wrong CSRF token, with bad
 * input and, where it stays inside this host and the test database, down its success path - checking the answer and
 * the database. Nothing reaches the network: SMTP and the model list go to a closed port on 127.0.0.1, Pushover is
 * only driven to the point before it would send. No package file is created or removed.
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/firewall_policy.php';

$admin    = api_fx_user('admin');
$tech     = api_fx_user('technician');
$readonly = api_fx_user('readonly');

/** alert_settings rows changed by this suite, restored at the end. */
$alertSaved = [];
function aa_alert_setting(string $name, ?string $value): void {
    global $alertSaved;
    if (!array_key_exists($name, $alertSaved)) {
        $s = db()->prepare('SELECT setting_value FROM alert_settings WHERE setting_name = ?');
        $s->execute([$name]);
        $v = $s->fetchColumn();
        $alertSaved[$name] = $v === false ? null : (string)$v;
    }
    db()->prepare('DELETE FROM alert_settings WHERE setting_name = ?')->execute([$name]);
    if ($value !== null) {
        db()->prepare('INSERT INTO alert_settings (setting_name, setting_value) VALUES (?, ?)')->execute([$name, $value]);
    }
}
register_shutdown_function(function () {
    global $alertSaved;
    foreach ($alertSaved as $name => $old) {
        db()->prepare('DELETE FROM alert_settings WHERE setting_name = ?')->execute([$name]);
        if ($old !== null) {
            db()->prepare('INSERT INTO alert_settings (setting_name, setting_value) VALUES (?, ?)')->execute([$name, $old]);
        }
    }
});
$noSuccess = fn(array $r) => $r['status'] === 403 && !str_contains($r['body'], '"success":true');   // requireAdmin(): 403 JSON for API callers
$col = function (int $fwId, string $c) {
    $s = db()->prepare("SELECT `{$c}` FROM firewalls WHERE id = ?");
    $s->execute([$fwId]);
    return $s->fetchColumn();
};

// ---------------------------------------------------------------------------------------------------------------------
T::group('delete_firewall.php');
$victim = api_fx_firewall('victim');
$exists = fn(int $id) => (int)db()->query("SELECT COUNT(*) FROM firewalls WHERE id = {$id}")->fetchColumn() === 1;
$r = api_req('api/delete_firewall.php', null, ['post' => ['delete_id' => $victim['id']]]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/delete_firewall.php', $tech, ['post' => ['delete_id' => $victim['id']]]);
T::ok($noSuccess($r) && $exists($victim['id']), 'technician: refused, firewall kept');
$r = api_req('api/delete_firewall.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/delete_firewall.php', $admin, ['post' => ['delete_id' => $victim['id']], 'csrf' => str_repeat('2', 64)]);
T::ok($r['status'] === 403 && $exists($victim['id']), 'wrong CSRF token: 403, firewall kept');
$r = api_req('api/delete_firewall.php', $admin, ['post' => ['delete_id' => 0]]);
T::eq('Invalid firewall ID', $r['json']['message'] ?? null, 'id 0 refused');
$r = api_req('api/delete_firewall.php', $admin, ['post' => ['delete_id' => 2000000000]]);
T::eq('Firewall not found', $r['json']['message'] ?? null, 'unknown id: not found');
T::eq(400, api_req('api/delete_firewall.php', $admin, ['post' => ['delete_id' => 0]])['status'], 'id 0: HTTP 400, not 200');
T::eq(404, api_req('api/delete_firewall.php', $admin, ['post' => ['delete_id' => 2000000000]])['status'], 'unknown id: HTTP 404');
// A configuration backup blocks the delete (ON DELETE RESTRICT, kept on purpose): 409 with the reason, firewall kept.
db()->prepare("INSERT INTO backups (firewall_id, backup_file, created_at) VALUES (?, 'apicov-keep.xml', NOW())")->execute([$victim['id']]);
$r = api_req('api/delete_firewall.php', $admin, ['post' => ['delete_id' => $victim['id']]]);
T::ok($r['status'] === 409 && ($r['json']['backups'] ?? 0) === 1 && $exists($victim['id']), 'a firewall with a backup: 409, firewall and backup kept');
db()->prepare("DELETE FROM backups WHERE firewall_id = ?")->execute([$victim['id']]);
// Speed test and latency history (RESTRICT foreign keys) no longer make the delete fail with a database error.
db()->prepare("INSERT INTO firewall_agents (firewall_id, agent_version, agent_type, status) VALUES (?, '1.9.3', 'primary', 'online')")->execute([$victim['id']]);
db()->prepare("INSERT INTO firewall_latency (firewall_id, latency_ms) VALUES (?, 12.5)")->execute([$victim['id']]);
$auditMax = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM audit_log')->fetchColumn();
$r = api_req('api/delete_firewall.php', $admin, ['post' => ['delete_id' => $victim['id']]]);
T::ok(($r['json']['success'] ?? false) === true && !$exists($victim['id']), 'an administrator deletes the firewall');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_agents WHERE firewall_id = {$victim['id']}")->fetchColumn(), 'with its agent rows');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_latency WHERE firewall_id = {$victim['id']}")->fetchColumn(), 'and its latency history');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE id > {$auditMax} AND action = 'firewall.delete'")->fetchColumn(), 'audited');

// ---------------------------------------------------------------------------------------------------------------------
T::group('delete_ai_report.php');
$fw = api_fx_firewall('main');
api_fx_on_cleanup('DELETE FROM ai_scan_reports WHERE firewall_id = ?', [$fw['id']]);
db()->prepare("INSERT INTO ai_scan_reports (firewall_id, provider, summary) VALUES (?, 'test', 'apicov')")->execute([$fw['id']]);
$rep = (int)db()->lastInsertId();
$repExists = fn() => (int)db()->query("SELECT COUNT(*) FROM ai_scan_reports WHERE id = {$rep}")->fetchColumn() === 1;
$r = api_req('api/delete_ai_report.php', null, ['post' => ['report_id' => $rep]]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/delete_ai_report.php', $tech, ['post' => ['report_id' => $rep]]);
T::ok($noSuccess($r) && $repExists(), 'technician: refused, report kept');
$r = api_req('api/delete_ai_report.php', $admin, ['post' => ['report_id' => $rep], 'csrf' => false]);
T::ok($r['status'] === 403 && $repExists(), 'no CSRF token: 403, report kept');
$r = api_req('api/delete_ai_report.php', $admin, ['post' => []]);
T::eq('Missing report ID', $r['json']['error'] ?? null, 'missing id refused');
$r = api_req('api/delete_ai_report.php', $admin, ['post' => ['report_id' => 2000000000]]);
T::eq('Report not found', $r['json']['error'] ?? null, 'unknown report: not found');
$r = api_req('api/delete_ai_report.php', $admin, ['post' => ['report_id' => $rep]]);
T::ok(($r['json']['success'] ?? false) === true && !$repExists(), 'an administrator deletes the report');

// ---------------------------------------------------------------------------------------------------------------------
T::group('delete_deployment_package.php (validation only; no package file is touched)');
$r = api_req('api/delete_deployment_package.php', $tech, ['post' => ['filename' => 'opnsense_deploy_19700101_000000.tar.gz']]);
T::ok($noSuccess($r), 'technician: refused');
$r = api_req('api/delete_deployment_package.php', $admin, ['post' => ['filename' => 'opnsense_deploy_19700101_000000.tar.gz'], 'csrf' => false]);
T::eq(403, $r['status'], 'no CSRF token: 403');
$r = api_req('api/delete_deployment_package.php', $admin, ['post' => []]);
T::eq('Missing filename', $r['json']['error'] ?? null, 'missing filename refused');
foreach (['../../etc/passwd', 'opnsense_deploy_19700101_000000.tar.gz/../x', 'opnsense_deploy_1_2.tar.gz', '.env'] as $bad) {
    $r = api_req('api/delete_deployment_package.php', $admin, ['post' => ['filename' => $bad]]);
    T::eq('Invalid filename format', $r['json']['error'] ?? null, "'{$bad}' refused by the name check");
}
$r = api_req('api/delete_deployment_package.php', $admin, ['post' => ['filename' => 'opnsense_deploy_19700101_000000.tar.gz']]);
T::eq('Package file not found', $r['json']['error'] ?? null, 'a well-formed name with no file: not found');

// ---------------------------------------------------------------------------------------------------------------------
T::group('cleanup_logs.php (regression: it removed nothing and reported success)');
$logMark = api_fx_tag() . '-log';
db()->prepare("INSERT INTO system_logs (level, category, message, timestamp) VALUES ('INFO', 'apicov', ?, DATE_SUB(NOW(), INTERVAL 40 DAY))")->execute([$logMark . '-old']);
db()->prepare("INSERT INTO system_logs (level, category, message, timestamp) VALUES ('INFO', 'apicov', ?, NOW())")->execute([$logMark . '-new']);
api_fx_on_cleanup("DELETE FROM system_logs WHERE message LIKE ?", [$logMark . '%']);
$logCount = fn(string $m) => (int)db()->query('SELECT COUNT(*) FROM system_logs WHERE message = ' . db()->quote($m))->fetchColumn();
$r = api_req('api/cleanup_logs.php', null, ['post' => []]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/cleanup_logs.php', $tech, ['post' => []]);
T::ok($noSuccess($r) && $logCount($logMark . '-old') === 1, 'technician: refused, nothing removed');
$r = api_req('api/cleanup_logs.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/cleanup_logs.php', $admin, ['post' => [], 'csrf' => false]);
T::ok($r['status'] === 403 && $logCount($logMark . '-old') === 1, 'no CSRF token: 403, nothing removed');
$audit0 = api_max_audit_id();
$r = api_req('api/cleanup_logs.php', $admin, ['post' => []]);
T::ok(($r['json']['success'] ?? false) === true && (int)($r['json']['deleted_count'] ?? 0) >= 1, 'an administrator runs the cleanup and it reports what it removed');
T::eq(0, $logCount($logMark . '-old'), 'an entry older than 30 days is gone');
T::eq(1, $logCount($logMark . '-new'), 'a recent entry stays');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'system.logs.cleanup' AND id > {$audit0} AND user_id = {$admin['user_id']}")->fetchColumn(),
      'the cleanup is recorded in the audit log with the administrator');

// ---------------------------------------------------------------------------------------------------------------------
T::group('clear_all_logs.php');
$r = api_req('api/clear_all_logs.php', $tech, ['post' => []]);
T::ok($noSuccess($r) && $logCount($logMark . '-new') === 1, 'technician: refused, logs kept');
$r = api_req('api/clear_all_logs.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/clear_all_logs.php', $admin, ['post' => [], 'csrf' => str_repeat('3', 64)]);
T::ok($r['status'] === 403 && $logCount($logMark . '-new') === 1, 'wrong CSRF token: 403, logs kept');
$audit0 = api_max_audit_id();
$r = api_req('api/clear_all_logs.php', $admin, ['post' => []]);
T::ok(($r['json']['success'] ?? false) === true && (int)($r['json']['deleted_count'] ?? 0) >= 1 && $logCount($logMark . '-new') === 0, 'an administrator clears every log entry');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'system.logs.cleared' AND id > {$audit0} AND user_id = {$admin['user_id']}")->fetchColumn(),
      'regression: clearing is recorded in the audit log (it left no trace)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('reboot_firewall.php');
$cmds = fn(int $id, string $action) => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$id} AND action = " . db()->quote($action))->fetchColumn();
db()->prepare('UPDATE firewalls SET reboot_required = 1 WHERE id = ?')->execute([$fw['id']]);
$r = api_req('api/reboot_firewall.php', null, ['json' => ['firewall_id' => $fw['id']]]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/reboot_firewall.php', $tech, ['json' => ['firewall_id' => $fw['id']]]);
T::ok($noSuccess($r) && $cmds($fw['id'], 'reboot') === 0, 'technician: refused, nothing queued');
$r = api_req('api/reboot_firewall.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/reboot_firewall.php', $admin, ['json' => ['firewall_id' => $fw['id']], 'csrf' => false]);
T::ok($r['status'] === 403 && $cmds($fw['id'], 'reboot') === 0, 'no CSRF token: 403, nothing queued');
$r = api_req('api/reboot_firewall.php', $admin, ['json' => ['firewall_id' => 0]]);
T::eq('Invalid firewall ID', $r['json']['message'] ?? null, 'id 0 refused');
$r = api_req('api/reboot_firewall.php', $admin, ['json' => ['firewall_id' => 2000000000]]);
T::eq('Firewall not found', $r['json']['message'] ?? null, 'unknown firewall: not found');
$r = api_req('api/reboot_firewall.php', $admin, ['json' => ['firewall_id' => $fw['id']]]);
T::ok(($r['json']['success'] ?? false) === true && (int)($r['json']['command_id'] ?? 0) > 0, 'an administrator queues a reboot');
$row = db()->query("SELECT is_raw, action, status FROM firewall_commands WHERE id = " . (int)($r['json']['command_id'] ?? 0))->fetch(PDO::FETCH_ASSOC) ?: [];
T::ok(($row['action'] ?? '') === 'reboot' && (int)($row['is_raw'] ?? 1) === 0 && ($row['status'] ?? '') === 'pending', 'as a pending structured (not raw) reboot command');
T::eq(1, (int)$col($fw['id'], 'reboot_required'), 'reboot_required stays until the firewall reports a new boot (3.152.1)');
$r = api_req('api/reboot_firewall.php', $admin, ['json' => ['firewall_id' => $fw['id']]]);
T::ok(($r['json']['success'] ?? true) === false && str_contains((string)($r['json']['message'] ?? ''), 'already queued') && $cmds($fw['id'], 'reboot') === 1,
      'a second reboot while one is pending is refused');
// Every page that calls the API must POST with the token and read "message": the firewall page sent a GET and
// read data.error, so its Reboot button only ever showed "Error: undefined".
foreach (['firewall_details.php', 'firewalls.php'] as $page) {
    $js = (string)file_get_contents(__DIR__ . '/../' . $page);
    $at = strpos($js, "api/reboot_firewall.php");
    $call = $at === false ? '' : substr($js, $at, 400);
    T::ok($call !== '' && str_contains($call, "method: 'POST'") && preg_match('/csrf:\s*(csrfToken|")/', $call) === 1
          && !str_contains(substr($js, $at - 10, 40), '?id='),
          "regression: {$page} POSTs the reboot with its CSRF token");
}
T::ok(!preg_match("/reboot_firewall[\s\S]{0,900}'❌ Error: ' \+ data\.error\)/", (string)file_get_contents(__DIR__ . '/../firewall_details.php')),
      'regression: the firewall page shows the API\'s message, not data.error');

// ---------------------------------------------------------------------------------------------------------------------
T::group('trigger_agent_update.php');
$r = api_req('api/trigger_agent_update.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/trigger_agent_update.php', $readonly, ['json' => ['firewall_id' => $fw['id']]]);
T::ok($noSuccess($r) && $cmds($fw['id'], 'agent_update') === 0, 'read-only: refused, nothing queued');
// 3.150.0: technicians hold agent.update; the rollout gate (or no published package) decides, never a plain success here.
$r = api_req('api/trigger_agent_update.php', $tech, ['json' => ['firewall_id' => $fw['id']]]);
T::ok(!str_contains($r['body'], '"success":true') && $cmds($fw['id'], 'agent_update') === 0, 'technician: not queued without a promoted, published package');
$r = api_req('api/trigger_agent_update.php', $admin, ['json' => ['firewall_id' => $fw['id']], 'csrf' => false]);
T::eq(403, $r['status'], 'no CSRF token: 403');
$r = api_req('api/trigger_agent_update.php', $admin, ['json' => []]);
T::eq(400, $r['status'], 'missing firewall id: 400');
$r = api_req('api/trigger_agent_update.php', $admin, ['json' => ['firewall_id' => 2000000000]]);
T::eq(404, $r['status'], 'unknown firewall: 404');
if (!is_file(TEST_ROOT . '/downloads/manifest.json')) {
    $r = api_req('api/trigger_agent_update.php', $admin, ['json' => ['firewall_id' => $fw['id']]]);
    T::ok($r['status'] === 503 && ($r['json']['message'] ?? '') === 'No published manifest' && $cmds($fw['id'], 'agent_update') === 0,
          'with no signed manifest published, nothing is queued (503)');
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('update_all_firewalls.php (refusals)');
$agentCmdMax = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM agent_commands')->fetchColumn();
$r = api_req('api/update_all_firewalls.php', null, ['json' => []]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/update_all_firewalls.php', $tech, ['json' => []]);
T::ok($noSuccess($r), 'technician: refused');
// Retired (it queued into agent_commands, which no agent reads, and reported success): an administrator now gets
// 410 pointing at Fleet updates, and nothing is queued.
$r = api_req('api/update_all_firewalls.php', $admin, ['json' => []]);
T::eq(410, $r['status'], 'administrator: 410, retired');
T::ok(!str_contains($r['body'], '"success":true') && str_contains((string)($r['json']['message'] ?? ''), 'fleet_updates.php'), 'and pointed at Fleet updates');
T::eq($agentCmdMax, (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM agent_commands')->fetchColumn(), 'nothing was queued');

// ---------------------------------------------------------------------------------------------------------------------
T::group('check_updates.php');
db()->prepare('UPDATE firewalls SET last_update_check = NOW() WHERE id = ?')->execute([$fw['id']]);
$r = api_req('api/check_updates.php', $tech, ['json' => ['firewall_id' => $fw['id']]]);
T::ok($noSuccess($r) && $col($fw['id'], 'last_update_check') !== null, 'technician: refused, nothing changed');
$r = api_req('api/check_updates.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/check_updates.php', $admin, ['json' => ['firewall_id' => $fw['id']], 'csrf' => false]);
T::ok($r['status'] === 403 && $col($fw['id'], 'last_update_check') !== null, 'no CSRF token: 403, nothing changed');
$r = api_req('api/check_updates.php', $admin, ['json' => ['firewall_id' => 0]]);
T::eq('Invalid firewall ID', $r['json']['message'] ?? null, 'id 0 refused');
$r = api_req('api/check_updates.php', $admin, ['json' => ['firewall_id' => 2000000000]]);
T::eq('Firewall not found', $r['json']['message'] ?? null, 'unknown firewall: not found');
$r = api_req('api/check_updates.php', $admin, ['json' => ['firewall_id' => $fw['id']]]);
T::ok(($r['json']['success'] ?? false) === true && $col($fw['id'], 'last_update_check') === null, 'an administrator requests a check: last_update_check is cleared');

// ---------------------------------------------------------------------------------------------------------------------
T::group('change_release_track.php');
db()->prepare("UPDATE firewalls SET current_version = '25.1.3', track_change_requested = 0, track_change_target = NULL WHERE id = ?")->execute([$fw['id']]);
$r = api_req('api/change_release_track.php', $tech, ['json' => ['firewall_id' => $fw['id'], 'target_track' => '25.7']]);
T::ok($noSuccess($r) && (int)$col($fw['id'], 'track_change_requested') === 0, 'technician: refused, nothing changed');
$r = api_req('api/change_release_track.php', $admin, ['json' => ['firewall_id' => $fw['id'], 'target_track' => '25.7'], 'csrf' => false]);
T::eq(403, $r['status'], 'no CSRF token: 403');
$r = api_req('api/change_release_track.php', $admin, ['json' => ['firewall_id' => 0, 'target_track' => '25.7']]);
T::eq('Invalid firewall ID', $r['json']['message'] ?? null, 'id 0 refused');
$r = api_req('api/change_release_track.php', $admin, ['json' => ['firewall_id' => $fw['id'], 'target_track' => '']]);
T::eq('Target track is required', $r['json']['message'] ?? null, 'empty track refused');
foreach (['25.7; reboot', '25', 'latest'] as $bad) {
    $r = api_req('api/change_release_track.php', $admin, ['json' => ['firewall_id' => $fw['id'], 'target_track' => $bad]]);
    T::ok(str_starts_with((string)($r['json']['message'] ?? ''), 'Invalid track format'), "track '{$bad}' refused");
}
$r = api_req('api/change_release_track.php', $admin, ['json' => ['firewall_id' => 2000000000, 'target_track' => '25.7']]);
T::eq('Firewall not found', $r['json']['message'] ?? null, 'unknown firewall: not found');
$r = api_req('api/change_release_track.php', $admin, ['json' => ['firewall_id' => $fw['id'], 'target_track' => '25.1']]);
T::ok(str_contains((string)($r['json']['message'] ?? ''), 'already on track'), 'the current track is refused');
$r = api_req('api/change_release_track.php', $admin, ['json' => ['firewall_id' => $fw['id'], 'target_track' => '25.7']]);
T::ok(($r['json']['success'] ?? false) === true && ($r['json']['current_track'] ?? '') === '25.1' && ($r['json']['target_track'] ?? '') === '25.7',
      'an administrator requests a track change');
T::ok((int)$col($fw['id'], 'track_change_requested') === 1 && $col($fw['id'], 'track_change_target') === '25.7' && $col($fw['id'], 'track_change_status') === 'pending',
      'the request is stored for the agent');
db()->prepare("UPDATE firewalls SET status = 'online' WHERE id = ?")->execute([$fw['id']]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('apply_secure_lockdown.php');
$lock = fn() => $cmds($fw['id'], 'policy.outbound_lockdown');
$r = api_req('api/apply_secure_lockdown.php', null, ['post' => ['firewall_id' => $fw['id'], 'enable' => 1]]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/apply_secure_lockdown.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/apply_secure_lockdown.php', $admin, ['post' => ['firewall_id' => $fw['id'], 'enable' => 1, 'confirm' => 'RESTRICT ' . $fw['hostname']], 'csrf' => false]);
T::ok($r['status'] === 403 && $lock() === 0, 'no CSRF token: 403, nothing queued');
$r = api_req('api/apply_secure_lockdown.php', $tech, ['post' => ['firewall_id' => $fw['id'], 'enable' => 1, 'confirm' => 'RESTRICT ' . $fw['hostname']]]);
T::ok($r['status'] === 403 && $lock() === 0, 'technician: 403 (security.manage), nothing queued');
$r = api_req('api/apply_secure_lockdown.php', $admin, ['post' => ['enable' => 1]]);
T::eq(400, $r['status'], 'missing firewall id: 400');
$r = api_req('api/apply_secure_lockdown.php', $admin, ['post' => ['firewall_id' => 2000000000, 'enable' => 1]]);
T::eq(404, $r['status'], 'unknown firewall: 404');
$r = api_req('api/apply_secure_lockdown.php', $admin, ['post' => ['firewall_id' => $fw['id'], 'enable' => 1, 'confirm' => 'RESTRICT other']]);
T::ok($r['status'] === 428 && ($r['json']['confirm_with'] ?? '') === 'RESTRICT ' . $fw['hostname'] && $lock() === 0,
      'enabling without the typed confirmation: 428 naming the phrase, nothing queued');
$r = api_req('api/apply_secure_lockdown.php', $admin, ['post' => ['firewall_id' => $fw['id'], 'enable' => 1, 'confirm' => 'RESTRICT ' . $fw['hostname']]]);
if (($r['json']['success'] ?? false) === true) {
    $row = db()->query('SELECT is_raw, risk_level FROM firewall_commands WHERE id = ' . (int)$r['json']['command_id'])->fetch(PDO::FETCH_ASSOC) ?: [];
    T::ok((int)($row['is_raw'] ?? 0) === 1 && ($row['risk_level'] ?? '') === 'CRITICAL', 'confirmed: queued as a CRITICAL raw policy command');
    T::eq(1, (int)$col($fw['id'], 'secure_outbound_lockdown'), 'and the firewall is marked locked down');
} else {
    // The raw-command gate may refuse it; then nothing may be marked either.
    T::ok($r['status'] === 500 && $lock() === 0 && (int)$col($fw['id'], 'secure_outbound_lockdown') === 0,
          'confirmed but refused by the command gate: 500, nothing queued or marked (' . ($r['json']['error'] ?? '') . ')');
}
$before = $lock();
$r = api_req('api/apply_secure_lockdown.php', $admin, ['post' => ['firewall_id' => $fw['id'], 'enable' => 0]]);
T::ok($r['status'] !== 428 && (($r['json']['success'] ?? false) === true
        ? $lock() === $before + 1 && (int)$col($fw['id'], 'secure_outbound_lockdown') === 0
        : $lock() === $before),
      'removal needs no confirmation phrase and, once queued, clears the mark');
// 3.148.2: the lockdown scripts reload with configctl (OPNsense only); a pfSense firewall is refused, not sent a script
// that can only fail.
$pf = api_fx_firewall('pfsense-lock', null, ['platform_family' => 'pfsense']);
foreach ([1, 0] as $en) {
    $r = api_req('api/apply_secure_lockdown.php', $admin, ['post' => ['firewall_id' => $pf['id'], 'enable' => $en, 'confirm' => 'RESTRICT ' . $pf['hostname']]]);
    T::ok($r['status'] === 409 && str_contains($r['json']['error'] ?? '', 'OPNsense firewalls only') && $cmds($pf['id'], 'policy.outbound_lockdown') === 0
          && (int)$col($pf['id'], 'secure_outbound_lockdown') === 0, 'pfSense: ' . ($en ? 'enabling' : 'removing') . ' is refused (409), nothing queued or marked');
}
T::ok(policy_lockdown_supported('opnsense') && policy_lockdown_supported(null) && !policy_lockdown_supported('pfsense'),
      'OPNsense and older rows without a platform are supported; pfSense is not');

// ---------------------------------------------------------------------------------------------------------------------
T::group('test_email.php (closed local port; the SMTP password never appears)');
$smtpSecret = 'apicov-smtp-secret-' . bin2hex(random_bytes(4));
foreach (['smtp_host', 'smtp_port', 'smtp_username', 'smtp_password'] as $k) {
    api_fx_setting($k, null);
}
aa_alert_setting('email_enabled', '0');
$r = api_req('api/test_email.php', null, ['json' => ['test_email' => 'ops@example.com']]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/test_email.php', $tech, ['json' => ['test_email' => 'ops@example.com']]);
T::eq(403, $r['status'], 'technician: 403 (settings.manage)');
$r = api_req('api/test_email.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/test_email.php', $admin, ['body' => 'nope', 'csrf' => false]);
T::eq(400, $r['status'], 'a body that is not JSON: 400');
$r = api_req('api/test_email.php', $admin, ['json' => ['test_email' => 'ops@example.com', 'csrf' => 'bad']]);
T::eq(403, $r['status'], 'wrong CSRF token: 403');
$r = api_req('api/test_email.php', $admin, ['json' => ['test_email' => "ops@example.com\r\nBcc: x@example.com"]]);
T::eq(400, $r['status'], 'an address with a header injection is refused (400)');
$r = api_req('api/test_email.php', $admin, ['json' => ['test_email' => 'ops@example.com']]);
T::eq('Email alerts not enabled', $r['json']['error'] ?? null, 'email alerts off: says so');
aa_alert_setting('email_enabled', '1');
$r = api_req('api/test_email.php', $admin, ['json' => ['test_email' => 'ops@example.com']]);
T::eq('Missing SMTP: smtp_host', $r['json']['error'] ?? null, 'no SMTP host: names the missing setting');
api_fx_setting('smtp_host', '127.0.0.1');
api_fx_setting('smtp_port', '1');
api_fx_setting('smtp_username', 'alerts@example.com');
api_fx_setting('smtp_password', $smtpSecret);
$r = api_req('api/test_email.php', $admin, ['json' => ['test_email' => 'ops@example.com']]);
T::ok(($r['json']['success'] ?? true) === false && ($r['json']['error'] ?? '') !== '', 'an unreachable server is reported as a failure with a reason');
T::ok(api_leaks_none($r['body'], [$smtpSecret]), 'the SMTP password is not in the answer');

// ---------------------------------------------------------------------------------------------------------------------
T::group('test_pushover.php (stops before sending)');
aa_alert_setting('pushover_api_token', '');
$userKey = str_repeat('u', 30);
$r = api_req('api/test_pushover.php', null, ['json' => ['test_user_key' => $userKey]]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/test_pushover.php', $tech, ['json' => ['test_user_key' => $userKey]]);
T::eq(403, $r['status'], 'technician: 403');
$r = api_req('api/test_pushover.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/test_pushover.php', $admin, ['body' => '[', 'csrf' => false]);
T::eq(400, $r['status'], 'invalid JSON: 400');
$r = api_req('api/test_pushover.php', $admin, ['json' => ['test_user_key' => $userKey, 'csrf' => 'bad']]);
T::eq(403, $r['status'], 'wrong CSRF token: 403');
foreach (['short', str_repeat('u', 29) . '!', str_repeat('u', 31)] as $bad) {
    $r = api_req('api/test_pushover.php', $admin, ['json' => ['test_user_key' => $bad]]);
    T::eq(400, $r['status'], 'user key ' . json_encode($bad) . ' refused (400)');
}
$r = api_req('api/test_pushover.php', $admin, ['json' => ['test_user_key' => $userKey]]);
T::ok(($r['json']['success'] ?? true) === false && str_contains((string)($r['json']['error'] ?? ''), 'No Pushover application token'), 'no saved token: says so, nothing sent');

// ---------------------------------------------------------------------------------------------------------------------
T::group('ai_models.php');
$savedAi = db()->query("SELECT * FROM ai_settings WHERE provider = 'openai'")->fetchAll(PDO::FETCH_ASSOC);
db()->exec("DELETE FROM ai_settings WHERE provider = 'openai'");
register_shutdown_function(function () use ($savedAi) {
    db()->exec("DELETE FROM ai_settings WHERE provider = 'openai'");
    foreach ($savedAi as $row) {
        $cols = array_keys($row);
        db()->prepare('INSERT INTO ai_settings (`' . implode('`,`', $cols) . '`) VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')')->execute(array_values($row));
    }
});
$r = api_req('api/ai_models.php', null, ['json' => ['provider' => 'openai']]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/ai_models.php', $tech, ['json' => ['provider' => 'openai']]);
T::eq(403, $r['status'], 'technician: 403 (settings.manage)');
$r = api_req('api/ai_models.php', $admin, ['json' => ['provider' => 'openai', 'csrf' => 'bad']]);
T::eq(403, $r['status'], 'wrong CSRF token: 403');
foreach (['open ai', '../x', ''] as $bad) {
    $r = api_req('api/ai_models.php', $admin, ['json' => ['provider' => $bad]]);
    T::eq('Unknown provider', $r['json']['error'] ?? null, 'provider ' . json_encode($bad) . ' refused');
}
$r = api_req('api/ai_models.php', $admin, ['json' => ['provider' => 'gemini']]);
T::ok(str_contains((string)($r['json']['error'] ?? ''), 'does not publish a model list'), 'a provider without a model list says so');
$r = api_req('api/ai_models.php', $admin, ['json' => ['provider' => 'openai']]);
T::ok(str_contains((string)($r['json']['error'] ?? ''), 'Save an API key'), 'no stored key: asks for one, no request made');
putenv('OLLAMA_HOST=http://127.0.0.1:1');
$r = api_req('api/ai_models.php', $admin, ['json' => ['provider' => 'ollama']]);
putenv('OLLAMA_HOST');
T::ok(($r['json']['success'] ?? true) === false && str_starts_with((string)($r['json']['error'] ?? ''), 'Could not reach the provider'), 'an unreachable model server is reported');

// ---------------------------------------------------------------------------------------------------------------------
T::group('integration_test.php');
$r = api_req('api/integration_test.php', null, ['post' => ['destination_id' => 1]]);
T::eq(401, $r['status'], 'anonymous: 401');
$r = api_req('api/integration_test.php', $tech, ['post' => ['destination_id' => 1]]);
T::eq(403, $r['status'], 'technician: 403 (integration.manage)');
$r = api_req('api/integration_test.php', $admin, ['method' => 'GET']);
T::eq(405, $r['status'], 'GET: 405');
$r = api_req('api/integration_test.php', $admin, ['post' => ['destination_id' => 1], 'csrf' => false]);
T::eq(403, $r['status'], 'no CSRF token: 403');
$r = api_req('api/integration_test.php', $admin, ['post' => ['destination_id' => 2000000000]]);
T::ok($r['status'] === 404 && ($r['json']['message'] ?? '') === 'Unknown destination', 'unknown destination: 404');

// ---------------------------------------------------------------------------------------------------------------------
T::group('get_client_ip.php (X-Forwarded-For trusted only from loopback)');
$ip = fn(string $remote, ?string $xff) => trim(call_endpoint('api/get_client_ip.php', ['method' => 'GET', 'remote_addr' => $remote,
    'headers' => $xff === null ? [] : ['X-Forwarded-For' => $xff]])['body']);
T::eq('203.0.113.10', $ip('203.0.113.10', null), 'answers the client address');
T::eq('203.0.113.10', $ip('203.0.113.10', '192.0.2.1'), 'a remote client cannot claim another address');
T::eq('192.0.2.1', $ip('127.0.0.1', '192.0.2.1, 198.51.100.1'), 'behind the local proxy, the first forwarded address');
T::eq('127.0.0.1', $ip('127.0.0.1', '<script>'), 'a forwarded value that is not an address is ignored');
T::eq('2001:db8::1', $ip('::1', '2001:db8::1'), 'IPv6 loopback proxy, IPv6 client');
T::eq('', $ip('not-an-ip', null), 'nothing that is not an address is echoed');

exit(T::summary());
