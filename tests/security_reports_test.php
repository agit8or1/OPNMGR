<?php
/**
 * Security reports and the Exceptions page (3.105.0), against the disposable database.
 *
 * Proves: the exceptions list joins profile overrides, accepted exposure risks and allow entries with the right
 * state (in force, expiring soon, ended by expiry or withdrawal) and scope; withdrawing goes through each feature
 * with its permission and the user's customer scope; the security report sections report the stored exposure scores
 * (with the change over the period), protection coverage, deployments with planner and approver, emergency blocks,
 * exceptions in force at the end of the period and feed health, and say that blocked connections are not measured;
 * security recommendations are merged; the CSV carries the same rows; a report with no section selection is the
 * service report it was before; the Security preset and the schedule "contents" choice pick the security sections.
 *
 *   DB_NAME=opnsense_fw_test php tests/security_reports_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/policy/policy.php';
require_once TEST_ROOT . '/inc/reports/jobs.php';
require_once TEST_ROOT . '/inc/security/exceptions.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$tag = '__srep' . bin2hex(random_bytes(2));
$C = []; $F = []; $U = []; $TPL = []; $DEP = []; $BLK = []; $MAN = []; $PROV = [];
$storage = sys_get_temp_dir() . '/opnmgr-srep-' . getmypid();
@mkdir($storage, 0750, true);
$savedStorage = db()->query("SELECT value FROM settings WHERE name = 'report_storage_path'")->fetchColumn();
register_shutdown_function(function () use (&$C, &$F, &$U, &$TPL, &$DEP, &$BLK, &$MAN, &$PROV, $storage, $savedStorage) {
    foreach ($F as $id) {
        foreach (['exposure_assessments', 'exposure_accepted_risks', 'policy_exceptions', 'policy_deployment_targets', 'policy_firewall_state', 'emergency_block_targets', 'audit_log', 'security_rep_fetches'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($DEP as $d) { db()->prepare('DELETE FROM policy_deployments WHERE id = ?')->execute([$d]); }
    foreach ($TPL as $t) {
        foreach (['policy_deployments', 'policy_assignments', 'policy_template_revisions'] as $tb) { db()->prepare("DELETE FROM {$tb} WHERE template_id = ?")->execute([$t]); }
        db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$t]);
    }
    foreach ($BLK as $b) { db()->prepare('DELETE FROM emergency_blocks WHERE id = ?')->execute([$b]); }
    foreach ($MAN as $m) { db()->prepare('DELETE FROM security_manual_entries WHERE id = ?')->execute([$m]); }
    foreach ($PROV as $p) { db()->prepare('DELETE FROM security_feed_versions WHERE provider_id = ?')->execute([$p]); db()->prepare('DELETE FROM security_feed_providers WHERE id = ?')->execute([$p]); }
    foreach ($C as $c) {
        foreach (['reports', 'report_jobs', 'report_schedules'] as $t) { db()->prepare("DELETE FROM {$t} WHERE customer_id = ?")->execute([$c]); }
        db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]);
    }
    foreach ($U as $u) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u['user_id']]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]);
    }
    if ($savedStorage === false) { db()->exec("DELETE FROM settings WHERE name = 'report_storage_path'"); }
    else { db()->prepare("UPDATE settings SET value = ? WHERE name = 'report_storage_path'")->execute([$savedStorage]); }
    exec('rm -rf ' . escapeshellarg($storage));
});
db()->prepare("INSERT INTO settings (name, value) VALUES ('report_storage_path', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute([$storage]);

foreach (['A', 'B'] as $n) {
    db()->prepare('INSERT INTO customers (name, timezone) VALUES (?, "UTC")')->execute(["{$tag} Customer {$n}"]);
    $C[$n] = (int)db()->lastInsertId();
}
$mkfw = function (string $name, int $cust) use (&$F, $tag) {
    db()->prepare("INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, enrolled_at) VALUES (?, '198.51.100.20', ?, 'online', ?, '2026-01-01')")
        ->execute(["{$tag}-{$name}", bin2hex(random_bytes(8)), $cust]);
    return $F[$name] = (int)db()->lastInsertId();
};
$a1 = $mkfw('a1', $C['A']); $a2 = $mkfw('a2', $C['A']); $b1 = $mkfw('b1', $C['B']);
foreach (['admin' => ['admin', []], 'tech_a' => ['technician', [$C['A']]], 'ro' => ['readonly', []]] as $k => [$role, $scope]) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "enc:v1:test-fixture-enrolled")')->execute(["{$tag}_{$k}", $role]);
    $id = (int)db()->lastInsertId();
    foreach ($scope as $c) { db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?,?)')->execute([$id, $c]); }
    $U[$k] = ['user_id' => $id, 'username' => "{$tag}_{$k}", 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
              'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('t', 64)];
}
$csrf = str_repeat('t', 64);

// --- fixtures: exceptions -------------------------------------------------------------------------------------------
db()->prepare("INSERT INTO policy_templates (name, description, created_by, managed_by) VALUES (?, '', 'test', 'security_profile')")->execute(["{$tag} Standard"]);
$tpl = $TPL[] = (int)db()->lastInsertId();
$ins = fn(string $sql, array $p) => (db()->prepare($sql)->execute($p) ? (int)db()->lastInsertId() : 0);
$exProfile = $ins("INSERT INTO policy_exceptions (firewall_id, template_id, object_key, reason, owner, expires_at, created_by, created_at) VALUES (?,?,?,?,?,?,?, NOW() - INTERVAL 30 DAY)",
                  [$a1, $tpl, 'reputation', 'Partner VPN shares a listed address', 'Ops team', null, 'alice']);
$exSoon = $ins("INSERT INTO policy_exceptions (firewall_id, template_id, object_key, reason, owner, expires_at, created_by, created_at) VALUES (?,?,?,?,?, NOW() + INTERVAL 5 DAY, ?, NOW() - INTERVAL 2 DAY)",
               [$a2, $tpl, 'inbound_legacy', 'Legacy RDP until migration', 'J. Doe', 'alice']);
$exExpired = $ins("INSERT INTO policy_exceptions (firewall_id, template_id, object_key, reason, owner, expires_at, created_by, created_at) VALUES (?,?,?,?,?, NOW() - INTERVAL 1 DAY, ?, NOW() - INTERVAL 20 DAY)",
                  [$a1, $tpl, 'smb_out', 'Temporary file transfer', 'Ops team', 'alice']);
$exRisk = $ins("INSERT INTO exposure_accepted_risks (firewall_id, finding_key, reason, owner, expires_at, created_by, created_at) VALUES (?,?,?,?, NOW() + INTERVAL 60 DAY, ?, NOW())",
               [$b1, 'webgui_http', 'GUI only reachable on the LAN', 'B admin', 'bob']);
$exAllow = $MAN[] = $ins("INSERT INTO security_manual_entries (list_kind, customer_id, value, family, reason, ticket, created_by, created_at) VALUES ('allow', ?, '203.0.113.50/32', 4, 'Payment processor', 'T-1', 'alice', NOW() - INTERVAL 30 DAY)", [$C['A']]);
$exAllowB = $MAN[] = $ins("INSERT INTO security_manual_entries (list_kind, customer_id, value, family, reason, created_by, created_at) VALUES ('allow', ?, '203.0.113.60/32', 4, 'B partner', 'bob', NOW())", [$C['B']]);

T::group('Exceptions list');
$all = security_exceptions_list(['firewall_ids' => array_values($F), 'customer_ids' => null]);
$by = []; foreach ($all as $e) { $by[$e['source'] . ':' . $e['id']] = $e; }
T::eq('active', $by["profile:{$exProfile}"]['state'] ?? '', 'a protection turned off with no expiry is in force');
T::eq('Ip reputation blocking', ucfirst(strtolower($by["profile:{$exProfile}"]['what'] ?? '')), 'it is named by the protection, not the key');
T::eq('expiring', $by["profile:{$exSoon}"]['state'] ?? '', 'one that expires within 14 days is "expiring"');
T::eq('ended', $by["profile:{$exExpired}"]['state'] ?? '', 'an expired one has ended');
T::eq('expired', $by["profile:{$exExpired}"]['ended_by'] ?? '', '... by expiry');
T::eq('active', $by["exposure:{$exRisk}"]['state'] ?? '', 'an accepted exposure risk is listed');
T::ok(isset($by["allow:{$exAllow}"]) && $by["allow:{$exAllow}"]['owner'] === 'ticket T-1' && $by["allow:{$exAllow}"]['firewall_id'] === null, 'an allowed address is listed per customer with its ticket');
$scoped = security_exceptions_list(['firewall_ids' => [$a1, $a2], 'customer_ids' => [$C['A']]]);
T::ok(!array_filter($scoped, fn($e) => $e['customer_id'] === $C['B']), 'a customer-scoped list has nothing of another customer');
T::eq(2, count(security_exceptions_list(['firewall_ids' => array_values($F), 'customer_ids' => null, 'state' => 'active', 'source' => 'profile'])), 'filters by state and type');

T::group('Exceptions page');
$r = call_endpoint('security_exceptions.php', ['method' => 'GET', 'session' => $U['tech_a']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'Partner VPN shares a listed address') && str_contains($r['body'], 'Payment processor'), 'the page lists the user\'s exceptions');
T::ok(!str_contains($r['body'], 'GUI only reachable on the LAN') && !str_contains($r['body'], 'B partner'), 'a scoped technician does not see another customer\'s');
T::ok(!str_contains($r['body'], 'Temporary file transfer'), 'ended exceptions are hidden by default');
$r = call_endpoint('security_exceptions.php', ['method' => 'GET', 'session' => $U['tech_a'], 'get' => ['state' => 'ended']]);
T::ok(str_contains($r['body'], 'Temporary file transfer') && str_contains($r['body'], 'expired'), '... and shown under Ended');
$r = call_endpoint('security_exceptions.php', ['method' => 'GET', 'session' => $U['ro']]);
T::ok($r['status'] === 200 && !str_contains($r['body'], 'value="withdraw"'), 'read-only users see exceptions but cannot withdraw');
$r = call_endpoint('security_exceptions.php', ['session' => $U['ro'], 'post' => ['csrf' => $csrf, 'action' => 'withdraw', 'source' => 'profile', 'id' => $exProfile]]);
T::ok(db()->query("SELECT revoked_at FROM policy_exceptions WHERE id = {$exProfile}")->fetchColumn() === null, 'read-only cannot withdraw by posting');
$r = call_endpoint('security_exceptions.php', ['session' => $U['tech_a'], 'post' => ['csrf' => $csrf, 'action' => 'withdraw', 'source' => 'exposure', 'id' => $exRisk]]);
T::ok(db()->query("SELECT revoked_at FROM exposure_accepted_risks WHERE id = {$exRisk}")->fetchColumn() === null, 'a technician cannot withdraw another customer\'s accepted risk');
$r = call_endpoint('security_exceptions.php', ['session' => $U['tech_a'], 'post' => ['csrf' => $csrf, 'action' => 'withdraw', 'source' => 'allow', 'id' => $exAllowB]]);
T::ok(db()->query("SELECT revoked_at FROM security_manual_entries WHERE id = {$exAllowB}")->fetchColumn() === null, '... nor another customer\'s allowed address');
$r = call_endpoint('security_exceptions.php', ['session' => $U['tech_a'], 'post' => ['csrf' => 'bad', 'action' => 'withdraw', 'source' => 'profile', 'id' => $exSoon]]);
T::ok(db()->query("SELECT revoked_at FROM policy_exceptions WHERE id = {$exSoon}")->fetchColumn() === null, 'CSRF enforced');
$r = call_endpoint('security_exceptions.php', ['session' => $U['tech_a'], 'post' => ['csrf' => $csrf, 'action' => 'withdraw', 'source' => 'profile', 'id' => $exSoon]]);
T::ok(db()->query("SELECT revoked_at FROM policy_exceptions WHERE id = {$exSoon}")->fetchColumn() !== null && str_contains($r['body'], 'Exception withdrawn'), 'a technician withdraws a protection override on their customer\'s firewall');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'policy.exception.revoke' AND object_id = '{$exSoon}'")->fetchColumn() === 1, '... audited by the feature');
$r = call_endpoint('security_exceptions.php', ['session' => $U['admin'], 'post' => ['csrf' => $csrf, 'action' => 'withdraw', 'source' => 'allow', 'id' => $exAllowB]]);
T::ok(db()->query("SELECT revoked_at FROM security_manual_entries WHERE id = {$exAllowB}")->fetchColumn() !== null, 'an administrator withdraws an allowed address');
$r = call_endpoint('security_exceptions.php', ['session' => $U['admin'], 'post' => ['csrf' => $csrf, 'action' => 'withdraw', 'source' => 'policy_x', 'id' => 1]]);
T::ok(str_contains($r['body'], 'Unknown exception type'), 'unknown types are refused');

// --- fixtures: report data ------------------------------------------------------------------------------------------
$start = strtotime('-10 days 00:00'); $end = strtotime('today 00:00');
$f1 = json_encode(['findings' => [['key' => 'mgmt_exposed', 'title' => 'Firewall management reachable from the whole internet', 'points' => 25, 'count' => 1, 'remediation' => 'Restrict GUI and SSH to known addresses.'],
                                  ['key' => 'port_forward_any', 'title' => 'Port forwards open to any source address', 'points' => 20, 'count' => 6, 'remediation' => 'Restrict each forward.']]]);
$ins("INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings, computed_at) VALUES (?, 52, 'High', 90, 'medium', ?, FROM_UNIXTIME(?))", [$a1, $f1, $start - 86400]);
$ins("INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings, computed_at) VALUES (?, 81, 'Critical', 90, 'medium', ?, FROM_UNIXTIME(?))", [$a1, $f1, $end - 3600]);
$ins("INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings, computed_at) VALUES (?, 99, 'Critical', 90, 'medium', ?, FROM_UNIXTIME(?))", [$a1, $f1, $end + 3600]);   // after the period: ignored
$ins("INSERT INTO exposure_assessments (firewall_id, score, band, coverage_pct, confidence, findings, computed_at) VALUES (?, 20, 'Low', 80, 'high', '{\"findings\":[]}', FROM_UNIXTIME(?))", [$a2, $start + 3600]);
$rev = $ins("INSERT INTO policy_template_revisions (template_id, revision, content, content_hash, created_by) VALUES (?, 1, ?, ?, 'alice')", [$tpl, $revC = json_encode(['components' => [['type' => 'ip_reputation', 'key' => 'rep', 'mode' => 'enforce']]]), hash('sha256', (string)$revC)]);
$dep = $DEP[] = $ins("INSERT INTO policy_deployments (template_id, revision_id, status, notes, created_by, planned_by, two_person, impact_reason, created_at, approved_by, approved_at, finished_at)
                      VALUES (?,?, 'completed', 'IP reputation: Standard', 'alice', 'alice', 1, 'IP reputation blocking', FROM_UNIXTIME(?), 'bob', FROM_UNIXTIME(?), FROM_UNIXTIME(?))",
                     [$tpl, $rev, $start + 7200, $start + 9000, $start + 9600]);
$ins("INSERT INTO policy_deployment_targets (deployment_id, firewall_id, order_index, status) VALUES (?,?,0,'succeeded')", [$dep, $a1]);
$ins("INSERT INTO security_rep_fetches (firewall_id, template_id, component_key, fetched_at, entry_count, sha256, remote_ip, fetch_count) VALUES (?,?, 'rep', FROM_UNIXTIME(?), 4321, ?, '198.51.100.20', 3)",
     [$a1, $tpl, $end - 600, str_repeat('a', 64)]);
$blk = $BLK[] = $ins("INSERT INTO emergency_blocks (value, scope_type, scope_ids, reason, ticket, duration_seconds, expires_at, status, created_by, created_at)
                      VALUES ('192.0.2.66/32', 'firewall', ?, 'Brute force on VPN', 'INC-9', 3600, FROM_UNIXTIME(?), 'expired', 'alice', FROM_UNIXTIME(?))",
                     [(string)$a2, $start + 90000, $start + 86400]);
$ins("INSERT INTO emergency_block_targets (block_id, firewall_id, status) VALUES (?,?, 'expired')", [$blk, $a2]);
$prov = $PROV[] = $ins("INSERT INTO security_feed_providers (slug, name, builtin, list_kind, category, risk, data_types, format, source_url, enabled, refresh_minutes, stale_after_hours, last_success_at, consecutive_failures, last_error, created_by)
                        VALUES (?, ?, 0, 'block', 'reputation', 'high', 'ipv4', 'plain', 'https://feeds.invalid/x.txt', 1, 60, 24, NOW() - INTERVAL 3 DAY, 2, 'HTTP 503', 'test')",
                       ["{$tag}-feed", "{$tag} Failing feed"]);

T::group('Security report sections');
$params = ['report_type' => 'customer', 'scope_id' => $C['A'], 'period' => ['start' => $start, 'end' => $end, 'timezone' => 'UTC', 'label' => 'test'],
           'sections' => report_section_preset('security')];
$snap = report_collect($params, time());
$sec = $snap['security'];
$p1 = $sec['security_posture']['per_firewall'][$a1];
T::ok($p1['score'] === 81 && $p1['score_at_start'] === 52, 'exposure: the score at the end of the period (81) and at its start (52); later assessments are ignored');
T::eq('Firewall management reachable from the whole internet', $p1['findings'][0]['title'], 'largest finding first');
T::eq(1, $sec['security_posture']['high_or_worse'], 'one firewall High or worse');
T::ok(empty($sec['security_posture']['per_firewall'][$b1] ?? null), 'another customer\'s firewall is not in the report');
$pr = $sec['security_protection']['per_firewall'];
T::ok($pr[$a1]['reputation'] && $pr[$a1]['reputation_entries'] === 4321 && !$pr[$a2]['reputation'], 'protection: IP reputation applied on a1 (4,321 entries downloaded), not on a2');
T::ok($sec['security_protection']['blocked_connections'] === null && str_contains($sec['security_protection']['blocked_note'], 'not measured'), 'blocked connections are stated as not measured, never zero');
$d = $sec['security_changes']['deployments'][0] ?? [];
T::ok(($d['id'] ?? 0) === $dep && $d['planned_by'] === 'alice' && $d['approved_by'] === 'bob' && $d['two_person'], 'changes: the deployment with planner, approver and two-person flag');
T::ok(($sec['security_changes']['emergency_blocks'][0]['value'] ?? '') === '192.0.2.66/32', 'changes: the emergency block in the period');
$ex = $sec['security_exceptions'];
$inForce = array_map(fn($e) => $e['source'] . ':' . $e['id'], $ex['in_force']);
T::ok(in_array("profile:{$exProfile}", $inForce, true) && in_array("allow:{$exAllow}", $inForce, true), 'exceptions in force at the end of the period are listed');
T::ok(!in_array("profile:{$exExpired}", $inForce, true), 'one that expired before the end of the period is not in force');
T::ok(in_array("profile:{$exSoon}", $inForce, true), 'one withdrawn after the end of the period was still in force at the end');
T::ok(!in_array("exposure:{$exRisk}", $inForce, true) && !in_array("allow:{$exAllowB}", $inForce, true), 'another customer\'s exceptions are not included');
T::ok($ex['no_expiry'] >= 2, 'exceptions without an expiry are counted');
$fd = array_values(array_filter($sec['security_feeds']['feeds'], fn($f) => $f['name'] === "{$tag} Failing feed"));
T::ok(($fd[0]['state'] ?? '') === 'failing', 'feed health: a failing feed is reported');
$ids = array_column($snap['recommendations'], 'id');
T::ok(in_array("security.exposure.{$a1}", $ids, true) && in_array("security.reputation.{$a2}", $ids, true) && in_array('security.exceptions.no_expiry', $ids, true) && in_array('security.feeds', $ids, true),
      'security recommendations are merged: exposure, missing reputation, exceptions without expiry, failing feeds');
$html = report_render_html($snap, ['name' => 'Test MSP', 'logo' => '']);
T::ok(str_contains($html, '<title>Security report: ') && str_contains($html, 'Security: exposure scores') && str_contains($html, '+29'), 'HTML: titled Security report, with the score change (+29)');
T::ok(str_contains($html, 'bob <span class="muted">(second person)</span>') && str_contains($html, 'Brute force on VPN') && str_contains($html, 'Partner VPN shares a listed address'), 'HTML: approver, emergency block and exceptions');
T::ok(str_contains($html, 'Blocked-connection counts are not measured') && !str_contains($html, 'Observed availability</h2>'), 'HTML: not-measured note; service sections left out');
$csv = report_render_csv($snap);
T::ok(str_contains($csv, 'security_exposure,' . "{$tag}-a1,score") && str_contains($csv, 'security_deployment') && str_contains($csv, 'security_exception'), 'CSV carries the security rows');

T::group('Presets and defaults');
T::ok(!array_intersect(report_sections_normalize(null), array_keys(report_security_sections())), 'no selection gives the service report, as before (existing schedules unchanged)');
$plain = report_collect(['sections' => null] + $params, time());
T::ok(!isset($plain['security']), '... and collects no security data');
T::eq(report_section_preset('security'), report_sections_normalize(report_section_preset('security')), 'the Security preset survives normalisation');
$r = call_endpoint('customer_reports.php', ['method' => 'GET', 'session' => $U['admin'], 'get' => ['preset' => 'security']]);
T::ok(preg_match('/value="security_posture" id="s_security_posture" checked/', $r['body']) && !preg_match('/value="availability" id="s_availability" checked/', $r['body']), '?preset=security pre-ticks the security sections only');
$r = call_endpoint('customer_reports.php', ['method' => 'GET', 'session' => $U['admin']]);
T::ok(preg_match('/value="availability" id="s_availability" checked/', $r['body']) && !preg_match('/value="security_posture" id="s_security_posture" checked/', $r['body']), 'without it the service sections are ticked');
call_endpoint('customer_reports.php', ['session' => $U['admin'], 'post' => ['csrf' => $csrf, 'action' => 'save_schedule', 'name' => "{$tag} weekly security", 'report_type' => 'customer', 'scope_id' => $C['A'],
                                                                         'cadence' => 'weekly', 'run_day' => 1, 'run_hour' => 6, 'contents' => 'security']]);
$sch = db()->query('SELECT sections FROM report_schedules WHERE customer_id = ' . (int)$C['A'])->fetchColumn();
T::ok($sch !== false && in_array('security_exceptions', json_decode((string)$sch, true), true) && !in_array('availability', json_decode((string)$sch, true), true), 'a schedule with contents "Security report" stores the security sections');
$q = report_enqueue(['report_type' => 'customer', 'scope_id' => $C['A'], 'period' => ['preset' => 'last_7_days'], 'sections' => report_section_preset('security'), 'pdf' => false], ['queued_at' => 1]);
$run = report_run_job($q['job_id'], time());
T::ok($run['ok'] && $run['report_id'], 'the report pipeline generates a security report end to end');
$r = call_endpoint('security_tools.php', ['method' => 'GET', 'session' => $U['ro']]);
T::ok(str_contains($r['body'], '/security_exceptions.php') && str_contains($r['body'], '/customer_reports.php?preset=security'), 'More security tools links Exceptions and Security reports');

exit(T::summary());
