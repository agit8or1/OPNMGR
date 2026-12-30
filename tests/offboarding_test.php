<?php
/**
 * Customer handover and offboarding (offboarding.php, inc/offboarding.php, docs/ONBOARDING.md): dependency preview,
 * legal hold blocking deletion, consented export without secrets, job drain, token / integration / probe / share-link /
 * Connect revocation, agent access disabled so a disconnected agent cannot fetch or replay queued work, the receipt,
 * permissions and CSRF - and that nothing of the leaving customer is reassigned to another one.
 *
 *   tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/offboarding_test.php
 *
 * Synthetic customers with similar names ("<tag> Birch Clinic" and "<tag> Birch Clinic Group") whose firewalls use the
 * same private network. Agent requests are signed exactly as the agent signs them (tests/lib/api_fixtures.php).
 */

require_once __DIR__ . '/lib/api_fixtures.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/agent_auth.php';
require_once TEST_ROOT . '/inc/agent_commands.php';
require_once TEST_ROOT . '/inc/offboarding.php';
require_once TEST_ROOT . '/inc/onboarding.php';

$T = api_fx_tag();
$like = str_replace('_', '\\_', $T) . '%';
$restoreMode = test_set_agent_auth_mode('require_signed');
register_shutdown_function(function () use ($restoreMode) { $restoreMode(); });
api_fx_on_cleanup('DELETE FROM offboarding_runs WHERE customer_name LIKE ?', [$like]);
api_fx_on_cleanup('DELETE s FROM report_shares s JOIN reports r ON r.id = s.report_id WHERE r.title LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM reports WHERE title LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM report_schedules WHERE name LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM integration_destinations WHERE name LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM connect_tenant_grants WHERE remote_tenant_id LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM customer_probes WHERE name LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM api_tokens WHERE name LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM window_update_jobs WHERE firewall_id IN (SELECT id FROM firewalls WHERE hostname LIKE ?)', [$like]);
api_fx_on_cleanup('DELETE r FROM onboarding_rows r JOIN onboarding_batches b ON b.id = r.batch_id WHERE b.created_by_username LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM onboarding_batches WHERE created_by_username LIKE ?', [$like]);
api_fx_on_cleanup('DELETE FROM audit_log WHERE firewall_id IN (SELECT id FROM firewalls WHERE hostname LIKE ?)', [$like]);
api_fx_on_cleanup("DELETE FROM audit_log WHERE action = 'user.scope' AND object_id IN (SELECT CAST(id AS CHAR) FROM users WHERE username LIKE ?)", [$like]);
api_fx_on_cleanup('DELETE FROM audit_log WHERE username LIKE ? OR message LIKE ? OR customer_id IN (SELECT id FROM customers WHERE name LIKE ?)', [$like, '%' . $T . '%', $like]);

function off_t_customer(string $name): int {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $GLOBALS['API_FX']['customers'][] = (int)db()->lastInsertId();
}
function off_t_val(string $sql, array $p = []) {
    $s = db()->prepare($sql);
    $s->execute($p);
    return $s->fetchColumn();
}
function off_t_cmd(int $fw, string $status): int {
    db()->prepare('INSERT INTO firewall_commands (firewall_id, command, description, status, action, is_raw, risk_level) VALUES (?, "true", "test", ?, "noop", 0, "LOW")')
        ->execute([$fw, $status]);
    return (int)db()->lastInsertId();
}
function off_t_customer_bundle(string $T, int $cid, int $fw, string $label): array {
    db()->prepare('INSERT INTO reports (report_type, scope_id, customer_id, title, timezone, period_start, period_end, sections, html_path, html_sha256, snapshot_json, snapshot_sha256)
                   VALUES ("customer", ?, ?, ?, "UTC", 0, 1, "[]", "/nonexistent", REPEAT("a", 64), "{}", REPEAT("b", 64))')->execute([$cid, $cid, "{$T} {$label} report"]);
    $report = (int)db()->lastInsertId();
    db()->prepare('INSERT INTO report_shares (report_id, token_hash, expires_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 7 DAY))')->execute([$report, hash('sha256', $T . $label)]);
    $share = (int)db()->lastInsertId();
    db()->prepare('INSERT INTO integration_destinations (name, type, enabled, customer_id) VALUES (?, "webhook", 1, ?)')->execute(["{$T} {$label} hook", $cid]);
    $dest = (int)db()->lastInsertId();
    db()->prepare('INSERT INTO connect_tenant_grants (connection_id, direction, customer_id, remote_tenant_id, active) VALUES (999999, "local", ?, ?, 1)')->execute([$cid, "{$T}-{$label}"]);
    $grant = (int)db()->lastInsertId();
    db()->prepare('INSERT INTO customer_probes (customer_id, firewall_id, name, token_hash) VALUES (?, ?, ?, ?)')->execute([$cid, $fw, "{$T} {$label} probe", hash('sha256', 'probe' . $T . $label)]);
    $probe = (int)db()->lastInsertId();
    db()->prepare('INSERT INTO report_schedules (name, report_type, scope_id, customer_id, cadence, enabled) VALUES (?, "customer", ?, ?, "weekly", 1)')->execute(["{$T} {$label} weekly", $cid, $cid]);
    $sched = (int)db()->lastInsertId();
    db()->prepare('INSERT INTO window_update_jobs (firewall_id, kind) VALUES (?, "scheduled")')->execute([$fw]);
    $job = (int)db()->lastInsertId();
    return compact('report', 'share', 'dest', 'grant', 'probe', 'sched', 'job');
}
function off_t_token(array $user, string $T): int {
    db()->prepare('INSERT INTO api_tokens (user_id, name, token_prefix, token_sha256) VALUES (?, ?, "opm_x", ?)')->execute([$user['user_id'], "{$T} token", hash('sha256', random_bytes(16))]);
    return (int)db()->lastInsertId();
}

$C1 = "{$T} Birch Clinic";
$C2 = "{$T} Birch Clinic Group";
$c1 = off_t_customer($C1);
$c2 = off_t_customer($C2);
$c3 = off_t_customer("{$T} Empty Co");
$lan = ['lan_network' => '10.0.0.0', 'lan_netmask' => '24'];
$fw1a = api_fx_firewall('c1a', $c1, $lan);
$fw1b = api_fx_firewall('c1b', $c1, $lan);
$fw2 = api_fx_firewall('c2', $c2, $lan);
$cmd1a = off_t_cmd($fw1a['id'], 'pending');
$cmd1b = off_t_cmd($fw1b['id'], 'sent');
$cmd2 = off_t_cmd($fw2['id'], 'pending');
$cmd2sent = off_t_cmd($fw2['id'], 'sent');
$x1 = off_t_customer_bundle($T, $c1, $fw1a['id'], 'one');
$x2 = off_t_customer_bundle($T, $c2, $fw2['id'], 'two');
db()->prepare('INSERT INTO backups (firewall_id, created_at, validated) VALUES (?, NOW(), 1)')->execute([$fw1a['id']]);
$backup1 = (int)db()->lastInsertId();
api_fx_on_cleanup('DELETE FROM backups WHERE id = ?', [$backup1]);

$admin = api_fx_user('admin');
$tech = api_fx_user('technician');
$ro = api_fx_user('readonly');
$techOnly1 = api_fx_user('technician');   // limited to Birch Clinic only
$techBoth = api_fx_user('technician');    // limited to both customers
scope_set_customers($techOnly1['user_id'], [$c1]);
scope_set_customers($techBoth['user_id'], [$c1, $c2]);
$tokOnly1 = off_t_token($techOnly1, $T);
$tokBoth = off_t_token($techBoth, $T);
$tokAdmin = off_t_token($admin, $T);
$post = fn(?array $s, array $p) => api_req('offboarding.php', $s, ['post' => $p]);
$get = fn(?array $s, array $q = []) => api_req('offboarding.php', $s, ['method' => 'GET', 'get' => $q]);
$has = fn(array $r, string $needle) => str_contains($r['body'], $needle);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Before: the agents work');
T::eq(200, api_agent_req('api/get_commands.php', $fw1a)['status'], "the leaving customer's agent can fetch work before offboarding");

T::group('Permissions and CSRF');
foreach (['technician' => $tech, 'read-only user' => $ro] as $what => $u) {
    $r = $get($u, ['customer_id' => $c1]);
    T::ok($r['status'] === 403 && !$has($r, 'Dependency preview'), "a {$what} cannot open offboarding");
    $r = $post($u, ['action' => 'offboard', 'customer_id' => $c1, 'confirm_name' => $C1, 'reason' => 'not allowed to do this']);
    T::ok($r['status'] === 403 && off_t_val('SELECT offboarded_at FROM customers WHERE id = ?', [$c1]) === null
        && off_t_val('SELECT status FROM firewall_commands WHERE id = ?', [$cmd1a]) === 'pending', "nor offboard (refused, nothing changed)");
}
T::ok((int)off_t_val("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.denied' AND user_id = ? AND message LIKE '%customer.offboard%'", [$tech['user_id']]) >= 1, 'denials are audited');
$r = api_req('offboarding.php', $admin, ['post' => ['action' => 'offboard', 'customer_id' => $c1, 'confirm_name' => $C1, 'reason' => 'missing csrf token'], 'csrf' => false]);
T::ok($r['status'] === 403 && off_t_val('SELECT offboarded_at FROM customers WHERE id = ?', [$c1]) === null, 'a POST without a CSRF token is refused');
$r = api_req('offboarding.php', $admin, ['post' => ['action' => 'hold_set', 'customer_id' => $c1, 'reason' => 'litigation'], 'csrf' => str_repeat('0', 64)]);
T::ok($r['status'] === 403 && (int)off_t_val('SELECT legal_hold FROM customers WHERE id = ?', [$c1]) === 0, 'a POST with a wrong CSRF token is refused');
T::eq(404, $get($admin, ['customer_id' => 2000000000])['status'], 'an unknown customer is not found');
T::eq(404, $get($admin, ['receipt' => 2000000000])['status'], 'an unknown receipt is not found');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Dependency preview');
$d = offb_dependencies($c1);
T::ok(count($d['firewalls']) === 2 && $d['queued_commands'] === 2 && $d['share_links'] === 1 && $d['integrations'] === 1 && $d['connect_mappings'] === 1
    && $d['probes'] === 1 && $d['report_schedules'] === 1 && $d['window_update_jobs'] === 1 && $d['reports'] === 1 && $d['backups_retained'] === 1,
    'firewalls, queued commands, share links, integrations, Connect mappings, probes, schedules, jobs, reports and backups are counted');
T::ok($d['api_tokens'] === 1 && $d['sole_scope_users'] === [$techOnly1['username']], 'only the API tokens of staff limited to this customer alone are counted');
$page = $get($admin, ['customer_id' => $c1]);
T::ok($page['status'] === 200 && $has($page, 'Dependency preview') && $has($page, $fw1a['hostname']) && $has($page, $techOnly1['username']) && !$has($page, $fw2['hostname']),
    'the page lists this customer\'s firewalls and staff, and not the similarly named customer\'s');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Legal hold blocks deletion');
$r = $post($admin, ['action' => 'hold_set', 'customer_id' => $c3, 'reason' => '']);
T::ok($r['status'] === 422 && (int)off_t_val('SELECT legal_hold FROM customers WHERE id = ?', [$c3]) === 0, 'a hold needs a reason');
$post($admin, ['action' => 'hold_set', 'customer_id' => $c3, 'reason' => 'records request']);
$post($admin, ['action' => 'hold_set', 'customer_id' => $c1, 'reason' => 'records request']);
T::ok((int)off_t_val('SELECT legal_hold FROM customers WHERE id = ?', [$c1]) === 1, 'an administrator sets a legal hold');
$r = api_req('customers.php', $admin, ['post' => ['delete_customer' => 1, 'customer_id' => $c3]]);
T::ok($has($r, 'legal hold') && off_t_val('SELECT id FROM customers WHERE id = ?', [$c3]) !== false, 'a customer on legal hold cannot be deleted');
$r = api_req('api/delete_firewall.php', $admin, ['post' => ['delete_id' => $fw1a['id']]]);
T::ok($r['status'] === 409 && off_t_val('SELECT id FROM firewalls WHERE id = ?', [$fw1a['id']]) !== false, 'nor its firewalls');
$r = api_req('api/delete_backup.php', $admin, ['json' => ['backup_id' => $backup1]]);
T::ok($r['status'] === 409 && off_t_val('SELECT id FROM backups WHERE id = ?', [$backup1]) !== false, 'nor their backups');
$post($admin, ['action' => 'hold_clear', 'customer_id' => $c3, 'reason' => 'released']);
api_req('customers.php', $admin, ['post' => ['delete_customer' => 1, 'customer_id' => $c3]]);
T::ok(off_t_val('SELECT id FROM customers WHERE id = ?', [$c3]) === false, 'once the hold is cleared, deletion works again');
T::ok((int)off_t_val("SELECT COUNT(*) FROM audit_log WHERE action IN ('customer.legal_hold.set','customer.legal_hold.clear') AND customer_id = ?", [$c3]) === 2, 'hold changes are audited');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Consented export');
$r = $post($admin, ['action' => 'export', 'customer_id' => $c1, 'reason' => 'handover to new MSP']);
T::ok($r['status'] === 422 && !is_array($r['json']), 'no export without the consent box');
$r = $post($admin, ['action' => 'export', 'customer_id' => $c1, 'consent' => '1', 'reason' => '']);
T::eq(422, $r['status'], 'no export without a reason');
$r = $post($admin, ['action' => 'export', 'customer_id' => $c1, 'consent' => '1', 'reason' => 'handover to new MSP']);
$j = $r['json'];
T::ok($r['status'] === 200 && ($j['customer']['name'] ?? '') === $C1 && count($j['firewalls'] ?? []) === 2 && count($j['reports'] ?? []) === 1,
    'with consent and a reason: the customer, its firewalls and report metadata');
T::ok(api_leaks_none($r['body'], [$fw1a['api_key'], $fw1a['api_secret'], $fw1b['api_key'], $fw1b['api_secret']])
    && !str_contains($r['body'], 'agent_api') && !str_contains($r['body'], 'ssh_private') && !str_contains($r['body'], $fw2['hostname']),
    'the export holds no key, secret or credential column, and nothing of the other customer');
T::eq(1, (int)off_t_val("SELECT COUNT(*) FROM audit_log WHERE action = 'customer.export' AND customer_id = ?", [$c1]), 'the export is audited');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Offboarding run');
$r = $post($admin, ['action' => 'offboard', 'customer_id' => $c1, 'confirm_name' => strtolower($C1), 'reason' => 'contract ended in December']);
T::ok($r['status'] === 422 && off_t_val('SELECT status FROM firewall_commands WHERE id = ?', [$cmd1a]) === 'pending', 'the exact customer name is required; nothing changes otherwise');
$r = $post($admin, ['action' => 'offboard', 'customer_id' => $c1, 'confirm_name' => $C1, 'reason' => 'short']);
T::eq(422, $r['status'], 'a reason of at least 10 characters is required');
$r = $post($admin, ['action' => 'offboard', 'customer_id' => $c1, 'confirm_name' => $C1, 'reason' => 'contract ended in December']);
T::ok($r['status'] === 200 && $has($r, 'Customer offboarded'), 'the run completes');

T::ok(off_t_val('SELECT status FROM firewall_commands WHERE id = ?', [$cmd1a]) === 'cancelled' && off_t_val('SELECT status FROM firewall_commands WHERE id = ?', [$cmd1b]) === 'cancelled'
    && str_contains((string)off_t_val('SELECT result FROM firewall_commands WHERE id = ?', [$cmd1a]), 'contract ended in December'), 'drain: pending and sent commands are cancelled with the reason');
T::eq('cancelled', off_t_val('SELECT status FROM window_update_jobs WHERE id = ?', [$x1['job']]), 'drain: the pending update job is cancelled');
T::ok(off_t_val('SELECT revoked_at FROM api_tokens WHERE id = ?', [$tokOnly1]) !== null, "the token of staff limited to this customer only is revoked");
T::ok(off_t_val('SELECT revoked_at FROM api_tokens WHERE id = ?', [$tokBoth]) === null && off_t_val('SELECT revoked_at FROM api_tokens WHERE id = ?', [$tokAdmin]) === null,
    'tokens of staff who also serve other customers are left alone');
T::ok((int)off_t_val('SELECT enabled FROM integration_destinations WHERE id = ?', [$x1['dest']]) === 0, 'its integration destination is disabled');
T::ok((int)off_t_val('SELECT active FROM connect_tenant_grants WHERE id = ?', [$x1['grant']]) === 0, 'its Connect mapping is deactivated, not deleted');
T::ok(off_t_val('SELECT revoked_at FROM report_shares WHERE id = ?', [$x1['share']]) !== null, 'its report share link is revoked');
T::ok((int)off_t_val('SELECT enabled FROM customer_probes WHERE id = ?', [$x1['probe']]) === 0 && (int)off_t_val('SELECT enabled FROM report_schedules WHERE id = ?', [$x1['sched']]) === 0,
    'its probe and report schedule are disabled');
T::ok(off_t_val('SELECT agent_disabled_at FROM firewalls WHERE id = ?', [$fw1a['id']]) !== null && off_t_val('SELECT agent_disabled_at FROM firewalls WHERE id = ?', [$fw1b['id']]) !== null,
    'agent access is disabled on both firewalls');
T::ok((int)off_t_val('SELECT is_active FROM customers WHERE id = ?', [$c1]) === 0 && off_t_val('SELECT offboarded_at FROM customers WHERE id = ?', [$c1]) !== null,
    'the customer is marked inactive and offboarded');

T::group('No cross-customer reassignment');
T::ok((int)off_t_val('SELECT customer_id FROM firewalls WHERE id = ?', [$fw1a['id']]) === $c1 && (int)off_t_val('SELECT customer_id FROM firewalls WHERE id = ?', [$fw1b['id']]) === $c1,
    'the firewalls still belong to the leaving customer (history kept, not reassigned)');
T::ok(off_t_val('SELECT status FROM firewall_commands WHERE id = ?', [$cmd2]) === 'pending' && off_t_val('SELECT status FROM firewall_commands WHERE id = ?', [$cmd2sent]) === 'sent'
    && off_t_val('SELECT agent_disabled_at FROM firewalls WHERE id = ?', [$fw2['id']]) === null, "the similarly named customer's commands and agent are untouched");
T::ok((int)off_t_val('SELECT enabled FROM integration_destinations WHERE id = ?', [$x2['dest']]) === 1 && (int)off_t_val('SELECT active FROM connect_tenant_grants WHERE id = ?', [$x2['grant']]) === 1
    && off_t_val('SELECT revoked_at FROM report_shares WHERE id = ?', [$x2['share']]) === null && (int)off_t_val('SELECT enabled FROM customer_probes WHERE id = ?', [$x2['probe']]) === 1
    && off_t_val('SELECT status FROM window_update_jobs WHERE id = ?', [$x2['job']]) === 'pending', "and so are its integrations, mapping, share link, probe and jobs");
T::ok((int)off_t_val('SELECT COUNT(*) FROM user_customer_scopes WHERE user_id = ? AND customer_id = ?', [$techOnly1['user_id'], $c1]) === 1
    && scope_customer_ids($techOnly1['user_id']) === [$c1], 'the scope of staff limited to the leaving customer is not widened or moved');
T::ok((int)off_t_val('SELECT customer_id FROM reports WHERE id = ?', [$x1['report']]) === $c1 && (int)off_t_val('SELECT COUNT(*) FROM backups WHERE id = ?', [$backup1]) === 1,
    'reports and backups stay with the leaving customer');

T::group('A disconnected agent cannot fetch or replay');
$before = api_max_audit_id();
$r = api_agent_req('api/get_commands.php', $fw1a);
T::ok($r['status'] === 403 && !str_contains($r['body'], 'true'), 'a correctly signed work fetch is refused (403)');
T::eq('agent_disabled', api_last_agent_auth_reason($fw1a['id'], $before), 'the refusal is recorded as agent_disabled');
T::eq(403, api_agent_req('agent_checkin.php', $fw1b, ['json' => ['agent_version' => '1.9.9']])['status'], 'a check-in is refused');
T::eq(403, api_agent_req('api/command_result.php', $fw1b, ['json' => ['command_id' => $cmd1b, 'result' => 'done']])['status'], 'replaying the result of a drained command is refused');
T::eq('cancelled', off_t_val('SELECT status FROM firewall_commands WHERE id = ?', [$cmd1b]), 'and the command stays cancelled');
T::eq(403, api_agent_req('api/get_commands.php', $fw1a, ['json' => ['enrolment_proof' => str_repeat('a', 64)]])['status'], 'no credential path re-opens it');
$q = queue_firewall_command($fw1a['id'], 'true', 'probe after offboarding', ['is_raw' => false, 'action' => 'noop', 'risk' => 'LOW']);
T::ok(!$q['ok'] && str_contains($q['error'], 'disabled'), 'no new work can be queued for its firewalls');
T::eq(200, api_agent_req('api/get_commands.php', $fw2)['status'], "the other customer's agent still works");

T::group('Receipt');
$runId = (int)off_t_val('SELECT MAX(id) FROM offboarding_runs WHERE customer_id = ?', [$c1]);
$rc = $get($admin, ['receipt' => $runId]);
$steps = array_column($rc['json']['steps'] ?? [], 'count', 'step');
T::ok($rc['status'] === 200 && ($steps['drain_commands'] ?? null) === 2 && ($steps['revoke_api_tokens'] ?? null) === 1 && ($steps['disable_agents'] ?? null) === 2
    && ($steps['revoke_share_links'] ?? null) === 1 && ($steps['disable_connect_mappings'] ?? null) === 1 && isset($steps['staff_review'], $steps['retained']),
    'the downloadable receipt lists every step with its result');
T::ok(str_contains((string)($rc['json']['retention'] ?? ''), 'legal hold') && !str_contains($rc['body'], $fw1a['api_key']), 'it records the retention basis and holds no secret');
T::eq(1, (int)off_t_val("SELECT COUNT(*) FROM audit_log WHERE action = 'customer.offboard' AND customer_id = ? AND success = 1", [$c1]), 'the run is audited');
$post($admin, ['action' => 'offboard', 'customer_id' => $c1, 'confirm_name' => $C1, 'reason' => 'second pass to verify']);
$second = json_decode((string)off_t_val('SELECT receipt_json FROM offboarding_runs WHERE customer_id = ? ORDER BY id DESC LIMIT 1', [$c1]), true);
$left = array_sum(array_map(fn($s) => $s['step'] === 'staff_review' ? 0 : (int)$s['count'], $second['steps'] ?? []));
T::ok(isset($second['steps']) && $left === 0, 'running it again finds nothing left to do');
T::eq(2, (int)off_t_val('SELECT COUNT(*) FROM offboarding_runs WHERE customer_id = ?', [$c1]), 'each run keeps its own receipt');

T::group('Onboarding refuses an offboarded customer');
$row = ob_validate_row(2, ['customer' => $C1, 'site' => 'New branch'], ob_context());
T::ok($row['status'] === 'invalid' && str_contains(json_encode($row['messages']), 'offboarded'), 'a new import cannot target the offboarded customer');

exit(T::summary());
