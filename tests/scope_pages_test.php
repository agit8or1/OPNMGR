<?php
/**
 * Customer scopes hold on every page that shows customer data, and can be set.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/scope_pages_test.php
 *
 * Before 3.82.0 user_customer_scopes could only be filled in SQL, and
 * incidents, fleet updates, log analysis, AI reports and the customer list
 * ignored it. A technician limited to Acme saw Birch's incidents and AI
 * reports. Pages are rendered through tests/runner.php as that technician.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/scope.php';

$made = ['users' => [], 'customers' => [], 'firewalls' => [], 'reports' => [], 'incidents' => [], 'campaigns' => []];
register_shutdown_function(function () use (&$made) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    $del('DELETE FROM log_analysis_results WHERE report_id = ?', $made['reports']);
    $del('DELETE FROM ai_scan_reports WHERE id = ?', $made['reports']);
    $del('DELETE FROM alert_incident_events WHERE incident_id = ?', $made['incidents']);
    $del('DELETE FROM alert_incidents WHERE id = ?', $made['incidents']);
    $del('DELETE FROM update_campaign_targets WHERE campaign_id = ?', $made['campaigns']);
    $del('DELETE FROM update_campaigns WHERE id = ?', $made['campaigns']);
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM audit_log WHERE object_id = ?', array_map('strval', $made['users']));
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM sites WHERE customer_id = ?', $made['customers']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
});

$csrf = str_repeat('c', 64);
function user(string $role): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__scope_' . $role . bin2hex(random_bytes(3)), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => 'u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
function customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
function firewall(string $host, int $customer): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, platform_family, platform_verified_at, updates_available)
                   VALUES (?, "198.51.100.60", ?, "online", ?, "opnsense", NOW(), 1)')->execute([$host, md5($host . random_bytes(4)), $customer]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
function report(int $fw): int {
    global $made;
    db()->prepare("INSERT INTO ai_scan_reports (firewall_id, scan_type, provider, model, overall_grade, security_score, risk_level, summary, created_at)
                   VALUES (?, 'config_with_logs', 'test', 'test', 'B', 80, 'low', 'summary', NOW())")->execute([$fw]);
    $id = $made['reports'][] = (int)db()->lastInsertId();
    db()->prepare("INSERT INTO log_analysis_results (report_id, log_type, threat_level, anomaly_score) VALUES (?, 'filter', 'low', 1)")->execute([$id]);
    return $id;
}
function incident(int $fw, int $customer, string $title): int {
    global $made;
    db()->prepare("INSERT INTO alert_incidents (alert_type, severity, status, firewall_id, customer_id, title, dedupe_key, dedupe_source, first_seen_at, last_seen_at)
                   VALUES ('firewall.offline', 'critical', 'open', ?, ?, ?, ?, ?, NOW(), NOW())")->execute([$fw, $customer, $title, $k = 'scope-test-' . bin2hex(random_bytes(4)), $k]);
    return $made['incidents'][] = (int)db()->lastInsertId();
}
$get = fn(string $page, array $session, array $q = []) => call_endpoint($page, ['method' => 'GET', 'session' => $session, 'get' => $q]);

$acme  = customer('__scope_Acme__');
$birch = customer('__scope_Birch__');
$fwA = firewall('__scope_fw_acme__', $acme);
$fwB = firewall('__scope_fw_birch__', $birch);
$repA = report($fwA);
$repB = report($fwB);
incident($fwA, $acme, '__scope_incident_acme__');
$incB = incident($fwB, $birch, '__scope_incident_birch__');

$admin = user('admin');
$tech  = user('technician');

T::group('Assigning a scope');
T::eq([$acme], scope_set_customers($tech['user_id'], [$acme, 999999999]), 'unknown customer ids are dropped');
T::eq([$acme], scope_customer_ids($tech['user_id']), 'the technician is limited to Acme');
$audited = (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'user.scope' AND object_id = '{$tech['user_id']}'")->fetchColumn();
T::ok($audited >= 1, 'the change is audited');

$r = call_endpoint('edit_user.php', ['method' => 'POST', 'session' => $admin, 'get' => ['id' => $tech['user_id']],
    'post' => ['csrf' => $csrf, 'first_name' => '', 'last_name' => '', 'email' => '', 'role' => 'technician',
               'scope_mode' => 'selected', 'scope_customers' => [$acme, $birch]]]);
$s = db()->prepare('SELECT customer_id FROM user_customer_scopes WHERE user_id = ? ORDER BY customer_id');
$s->execute([$tech['user_id']]);
T::eq([$acme, $birch], array_map('intval', $s->fetchAll(PDO::FETCH_COLUMN)), 'edit_user.php stores the ticked customers');
call_endpoint('edit_user.php', ['method' => 'POST', 'session' => $admin, 'get' => ['id' => $tech['user_id']],
    'post' => ['csrf' => $csrf, 'role' => 'technician', 'scope_mode' => 'selected', 'scope_customers' => []]]);
$s->execute([$tech['user_id']]);
T::eq(2, count($s->fetchAll()), 'selecting nobody is refused rather than locking the user out');
$page = $get('edit_user.php', $admin, ['id' => $tech['user_id']]);
T::ok(str_contains($page['body'], 'Customer access') && str_contains($page['body'], '__scope_Birch__'), 'the edit page shows the customer access section');
scope_set_customers($tech['user_id'], [$acme]);

T::group('Pages honour the scope');
$p = $get('ai_reports.php', $tech);
T::ok(str_contains($p['body'], '__scope_fw_acme__') && !str_contains($p['body'], '__scope_fw_birch__'), 'ai_reports.php lists only Acme');
$p = $get('ai_reports.php', $tech, ['report_id' => $repB]);
T::ok(!str_contains($p['body'], '__scope_fw_birch__'), "ai_reports.php will not open Birch's report by id");
$p = $get('log_analysis.php', $tech);
T::ok(str_contains($p['body'], '__scope_fw_acme__') && !str_contains($p['body'], '__scope_fw_birch__'), 'log_analysis.php lists only Acme');
$p = $get('incidents.php', $tech);
T::ok(str_contains($p['body'], '__scope_incident_acme__') && !str_contains($p['body'], '__scope_incident_birch__'), 'incidents.php lists only Acme');
$p = $get('incidents.php', $tech, ['incident' => $incB]);
T::ok(!str_contains($p['body'], '__scope_incident_birch__'), "incidents.php will not open Birch's incident by id");
$r = call_endpoint('incidents.php', ['method' => 'POST', 'session' => $tech, 'post' => ['csrf' => $csrf, 'acknowledge' => 1, 'incident_id' => $incB]]);
T::eq('open', db()->query("SELECT status FROM alert_incidents WHERE id = {$incB}")->fetchColumn(), "and cannot acknowledge it");
$p = $get('customers.php', $tech);
T::ok(str_contains($p['body'], '__scope_Acme__') && !str_contains($p['body'], '__scope_Birch__'), 'customers.php lists only Acme');
call_endpoint('customers.php', ['method' => 'POST', 'session' => $tech, 'post' => ['csrf' => $csrf, 'delete_customer' => 1, 'customer_id' => $birch]]);
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM customers WHERE id = {$birch}")->fetchColumn(), 'and cannot delete Birch');
$p = $get('fleet_updates.php', $tech);
T::ok(str_contains($p['body'], '__scope_fw_acme__') && !str_contains($p['body'], '__scope_fw_birch__'), 'fleet_updates.php lists only Acme firewalls');
call_endpoint('fleet_updates.php', ['method' => 'POST', 'session' => $tech,
    'post' => ['csrf' => $csrf, 'create_campaign' => 1, 'name' => '__scope_campaign__', 'targets' => [$fwB]]]);
$made['campaigns'] = array_map('intval', db()->query("SELECT id FROM update_campaigns WHERE name = '__scope_campaign__'")->fetchAll(PDO::FETCH_COLUMN));
T::eq([], $made['campaigns'], 'a campaign over a Birch firewall is refused');

T::group('Unrestricted users are unaffected');
$p = $get('incidents.php', $admin);
T::ok(str_contains($p['body'], '__scope_incident_acme__') && str_contains($p['body'], '__scope_incident_birch__'), 'an admin sees both customers');
scope_set_customers($tech['user_id'], []);
$p = $get('ai_reports.php', $tech);
T::ok(str_contains($p['body'], '__scope_fw_birch__'), 'clearing the scope makes the technician unrestricted again');

exit(T::summary());
