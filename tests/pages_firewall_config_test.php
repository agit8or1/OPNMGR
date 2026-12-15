<?php
/**
 * Pages that change or reach one firewall: role gates, customer scope, CSRF, and the change itself.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pages_firewall_config_test.php
 *
 * A technician limited to the Acme customer must not read or change a Birch firewall by changing an id in the URL or
 * form; a read-only user must not change anything; a request without the CSRF token must change nothing; and the
 * administrator's request must make exactly the recorded change. Pages are rendered through tests/runner.php as real
 * users. start_tunnel_async.php runs with a stub `sudo` first on PATH and only on its "reuse a listening tunnel" path,
 * against a socket this test opens on 127.0.0.1: no SSH, no firewall, nothing outside this host.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/platform/platform.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

$made = ['users' => [], 'customers' => [], 'firewalls' => [], 'reports' => [], 'templates' => [], 'windows' => [], 'tags' => [], 'requests' => [], 'sessions' => []];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN ('report_storage_path','report_share_enabled','policy_apply_lab_firewall_ids')")->fetchAll(PDO::FETCH_KEY_PAIR);
$storage = sys_get_temp_dir() . '/covpg_reports_' . getmypid();
$stubDir = sys_get_temp_dir() . '/covpg_fwstub_' . getmypid();
$stubLog = $stubDir . '/calls.log';

register_shutdown_function(function () use (&$made, $savedSettings, $storage, $stubDir) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    $del('DELETE FROM report_shares WHERE report_id = ?', $made['reports']);
    $del('DELETE FROM reports WHERE id = ?', $made['reports']);
    $del('DELETE FROM policy_template_revisions WHERE template_id = ?', $made['templates']);
    $del('DELETE FROM policy_templates WHERE id = ?', $made['templates']);
    db()->exec("DELETE r FROM policy_template_revisions r JOIN policy_templates t ON t.id = r.template_id WHERE t.name LIKE '\\_\\_covpg%'");
    db()->exec("DELETE FROM policy_templates WHERE name LIKE '\\_\\_covpg%'");
    $del('DELETE FROM maintenance_windows WHERE scope = "firewall" AND scope_id = ?', $made['firewalls']);
    $del('DELETE FROM firewall_tags WHERE firewall_id = ?', $made['firewalls']);
    db()->exec("DELETE ft FROM firewall_tags ft JOIN tags t ON t.id = ft.tag_id WHERE t.name LIKE '\\_\\_covpg%'");
    db()->exec("DELETE FROM tags WHERE name LIKE '\\_\\_covpg%'");
    $del('DELETE FROM request_queue WHERE firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM ssh_access_sessions WHERE firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM policy_firewall_state WHERE firewall_id = ?', $made['firewalls']);
    db()->exec("DELETE FROM platform_validations WHERE evidence LIKE '\\_\\_covpg%'");
    db()->exec("DELETE FROM firewalls WHERE hostname LIKE '\\_\\_covpg%'");
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM audit_log WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    db()->exec("DELETE FROM settings WHERE name IN ('report_storage_path','report_share_enabled','policy_apply_lab_firewall_ids')");
    foreach ($savedSettings as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
    foreach ([$storage, $stubDir] as $dir) {
        foreach (glob($dir . '/*') ?: [] as $f) { @unlink($f); }
        @rmdir($dir);
    }
});

$csrf = str_repeat('f', 64);
function cfg_user(string $role, array $scope = []): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__covpg_' . $role . bin2hex(random_bytes(3)), $role, 'JBSWY3DPEHPK3PXP']);
    $id = $made['users'][] = (int)db()->lastInsertId();
    foreach ($scope as $c) {
        db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$id, $c]);
    }
    return ['user_id' => $id, 'username' => '__covpg_u' . $id, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf];
}
function cfg_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
function cfg_firewall(string $host, ?int $customer): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, platform_family, platform_verified_at, agent_version)
                   VALUES (?, "198.51.100.81", ?, "online", ?, "opnsense", NOW(), "1.9.3")')->execute([$host, md5($host . random_bytes(4)), $customer]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
$get  = fn(string $page, ?array $s, array $q = []) => call_endpoint($page, ['method' => 'GET', 'session' => $s, 'get' => $q]);
$post = fn(string $page, ?array $s, array $p, array $q = []) => call_endpoint($page, ['method' => 'POST', 'session' => $s, 'post' => $p, 'get' => $q]);
$count = function (string $sql, array $p = []): int { $s = db()->prepare($sql); $s->execute($p); return (int)$s->fetchColumn(); };

$acme  = cfg_customer('__covpg_Acme');
$birch = cfg_customer('__covpg_Birch');
$fwA = cfg_firewall('__covpg_fw_acme', $acme);
$fwB = cfg_firewall('__covpg_fw_birch', $birch);
$admin = cfg_user('admin');
$tech  = cfg_user('technician', [$acme]);
$ro    = cfg_user('readonly', [$acme]);

// ---------------------------------------------------------------------------------------------------------------
T::group('firewall_capabilities.php: scope and lab validations');
$p = $get('firewall_capabilities.php', $tech, ['id' => $fwB]);
T::ok($p['status'] === 404 && str_contains($p['body'], 'Firewall not found.') && !str_contains($p['body'], '__covpg_fw_birch'), "a technician limited to Acme gets 404 for Birch's firewall");
$p = $get('firewall_capabilities.php', $tech, ['id' => $fwA]);
T::ok($p['status'] === 200 && str_contains($p['body'], 'Capabilities: __covpg_fw_acme'), 'and sees the Acme firewall');
T::eq(404, $get('firewall_capabilities.php', $admin, ['id' => 999999999])['status'], 'an unknown firewall is 404 even for an administrator');
$validation = ['csrf' => $csrf, 'record_validation' => 1, 'id' => $fwA, 'capability' => 'config.backup', 'version_prefix' => '25.7',
               'evidence' => '__covpg backup taken and restored on the lab box'];
$capCatalog = array_keys(platform_capability_catalog());
$validation['capability'] = $capCatalog[0];
$evCount = fn() => $count("SELECT COUNT(*) FROM platform_validations WHERE evidence LIKE '\\_\\_covpg%'");
$r = $post('firewall_capabilities.php', $tech, $validation, ['id' => $fwA]);
T::ok(str_contains($r['body'], 'Only administrators can record a lab validation.') && $evCount() === 0, 'a technician cannot record a lab validation');
$r = $post('firewall_capabilities.php', $admin, array_diff_key($validation, ['csrf' => 1]), ['id' => $fwA]);
T::ok(str_contains($r['body'], 'Invalid CSRF token.') && $evCount() === 0, 'without the CSRF token nothing is recorded');
$r = $post('firewall_capabilities.php', $admin, ['evidence' => 'too short'] + $validation, ['id' => $fwA]);
T::ok(str_contains($r['body'], '20+ characters') && $evCount() === 0, 'evidence shorter than 20 characters is refused');
$r = $post('firewall_capabilities.php', $admin, $validation, ['id' => $fwA]);
T::ok(str_contains($r['body'], 'Validation recorded.') && $evCount() === 1, 'an administrator records a validation');
$row = db()->query("SELECT * FROM platform_validations WHERE evidence LIKE '\\_\\_covpg%'")->fetch(PDO::FETCH_ASSOC);
T::ok($row['platform_family'] === 'opnsense' && $row['version_prefix'] === '25.7' && str_contains($row['evidence'], 'device __covpg_fw_acme, agent 1.9.3'),
    'with the platform, version prefix and the device it was run on');
$post('firewall_capabilities.php', $tech, ['csrf' => $csrf, 'toggle_lab' => 1], ['id' => $fwA]);
T::ok(!in_array($fwA, platform_lab_firewall_ids(), true), 'a technician cannot designate a lab device');
$post('firewall_capabilities.php', $admin, ['csrf' => $csrf, 'toggle_lab' => 1], ['id' => $fwA]);
T::ok(in_array($fwA, platform_lab_firewall_ids(), true), 'an administrator can');
$post('firewall_capabilities.php', $admin, ['csrf' => $csrf, 'toggle_lab' => 1], ['id' => $fwA]);
T::ok(!in_array($fwA, platform_lab_firewall_ids(), true), 'and the same button removes the designation');

// ---------------------------------------------------------------------------------------------------------------
T::group('platform_compatibility.php and policy_compliance.php: scoped lists');
$p = $get('platform_compatibility.php', $tech)['body'];
T::ok(str_contains($p, '__covpg_fw_acme') && !str_contains($p, '__covpg_fw_birch'), 'the compatibility list shows only Acme firewalls to the Acme technician');
T::ok(str_contains($get('platform_compatibility.php', $admin)['body'], '__covpg_fw_birch'), 'an administrator sees Birch too');
$r = $post('policy_compliance.php', $tech, ['csrf' => $csrf, 'firewall_id' => $fwB]);
T::ok(str_contains($r['body'], 'Evaluated 0 firewall(s).'), "the technician cannot evaluate Birch's firewall by id");
$r = $post('policy_compliance.php', $tech, ['csrf' => $csrf, 'firewall_id' => $fwA]);
T::ok(str_contains($r['body'], 'Evaluated 1 firewall(s).'), 'but can evaluate an Acme one');
$r = $post('policy_compliance.php', $tech, ['firewall_id' => $fwA]);
T::ok(str_contains($r['body'], 'Invalid CSRF token.') && !str_contains($r['body'], 'Evaluated'), 'without the CSRF token nothing is evaluated');
$r = $post('policy_compliance.php', $ro, ['csrf' => $csrf, 'firewall_id' => $fwA]);
T::ok(!str_contains($r['body'], 'Evaluated'), 'a read-only user cannot run an evaluation (template.manage)');

// ---------------------------------------------------------------------------------------------------------------
T::group('policy_templates.php: creating a template');
$tplCount = fn(string $name) => $count('SELECT COUNT(*) FROM policy_templates WHERE name = ?', [$name]);
$post('policy_templates.php', $ro, ['csrf' => $csrf, 'create' => 1, 'name' => '__covpg_tpl_ro']);
T::eq(0, $tplCount('__covpg_tpl_ro'), 'a read-only user cannot create a template');
$r = $post('policy_templates.php', $tech, ['create' => 1, 'name' => '__covpg_tpl_nocsrf']);
T::ok(str_contains($r['body'], 'Invalid CSRF token.') && $tplCount('__covpg_tpl_nocsrf') === 0, 'without the CSRF token no template is created');
$post('policy_templates.php', $tech, ['csrf' => $csrf, 'create' => 1, 'name' => '__covpg_tpl', 'description' => 'cov']);
T::eq(1, $tplCount('__covpg_tpl'), 'a technician creates a template');
$made['templates'][] = (int)db()->query("SELECT id FROM policy_templates WHERE name = '__covpg_tpl'")->fetchColumn();
T::eq(1, $count('SELECT COUNT(*) FROM policy_template_revisions WHERE template_id = ?', [$made['templates'][0]]), 'with its first draft revision');
$r = $post('policy_templates.php', $tech, ['csrf' => $csrf, 'create' => 1, 'name' => '__covpg_tpl']);
T::ok(str_contains($r['body'], 'A template with that name already exists') && $tplCount('__covpg_tpl') === 1, 'a duplicate name is refused');
T::ok(str_contains($get('policy_templates.php', $ro)['body'], '__covpg_tpl'), 'the overview lists it');

// ---------------------------------------------------------------------------------------------------------------
T::group('maintenance.php: windows are limited to the user\'s customers');
$win = fn(int $fw) => $count("SELECT COUNT(*) FROM maintenance_windows WHERE scope = 'firewall' AND scope_id = ? AND status IN ('scheduled','active')", [$fw]);
$start = date('Y-m-d H:i', time() + 3600);
$end   = date('Y-m-d H:i', time() + 7200);
$r = $post('maintenance.php', $tech, ['csrf' => $csrf, 'create' => 1, 'scope' => 'firewall', 'scope_id' => $fwB, 'starts_at' => $start, 'ends_at' => $end, 'reason' => '__covpg']);
T::ok(str_contains($r['body'], 'Firewall not found') && $win($fwB) === 0, "an Acme technician cannot schedule a window on Birch's firewall");
$r = $post('maintenance.php', $tech, ['create' => 1, 'scope' => 'firewall', 'scope_id' => $fwA, 'starts_at' => $start, 'ends_at' => $end]);
T::ok(str_contains($r['body'], 'Invalid CSRF token.') && $win($fwA) === 0, 'without the CSRF token nothing is scheduled');
$r = $post('maintenance.php', $tech, ['csrf' => $csrf, 'create' => 1, 'scope' => 'firewall', 'scope_id' => $fwA, 'starts_at' => $end, 'ends_at' => $start]);
T::ok(str_contains($r['body'], 'The window must end after it starts') && $win($fwA) === 0, 'a window that ends before it starts is refused');
$r = $post('maintenance.php', $tech, ['csrf' => $csrf, 'create' => 1, 'scope' => 'firewall', 'scope_id' => $fwA, 'starts_at' => $start,
    'ends_at' => date('Y-m-d H:i', time() + 86400 * 40)]);
T::ok(str_contains($r['body'], 'cannot exceed 30 days') && $win($fwA) === 0, 'a window longer than 30 days is refused');
$r = $post('maintenance.php', $tech, ['csrf' => $csrf, 'create' => 1, 'scope' => 'firewall', 'scope_id' => $fwA, 'starts_at' => $start, 'ends_at' => $end, 'reason' => '__covpg acme work']);
T::ok(str_contains($r['body'], 'Maintenance window scheduled.') && $win($fwA) === 1, 'the Acme window is scheduled');
db()->prepare("INSERT INTO maintenance_windows (scope, scope_id, starts_at, ends_at, reason, status) VALUES ('firewall', ?, NOW(), DATE_ADD(NOW(), INTERVAL 1 HOUR), '__covpg birch secret', 'active')")->execute([$fwB]);
$birchWin = (int)db()->lastInsertId();
$list = $get('maintenance.php', $tech)['body'];
T::ok(str_contains($list, '__covpg acme work') && !str_contains($list, '__covpg birch secret'), "the list shows the Acme window and not Birch's");
T::ok(!preg_match('/<option[^>]*value="' . $fwB . '"/', $list), "Birch's firewall is not offered in the picker");
$r = $post('maintenance.php', $tech, ['csrf' => $csrf, 'cancel' => 1, 'window_id' => $birchWin]);
T::ok(str_contains($r['body'], 'not scheduled or active') && $win($fwB) === 1, "the technician cannot cancel Birch's window by id");
$post('maintenance.php', $ro, ['csrf' => $csrf, 'create' => 1, 'scope' => 'firewall', 'scope_id' => $fwA, 'starts_at' => $start, 'ends_at' => $end]);
T::eq(1, $win($fwA), 'a read-only user cannot schedule one (maintenance.manage)');
$acmeWin = (int)db()->query("SELECT id FROM maintenance_windows WHERE scope = 'firewall' AND scope_id = {$fwA}")->fetchColumn();
$r = $post('maintenance.php', $tech, ['csrf' => $csrf, 'cancel' => 1, 'window_id' => $acmeWin]);
T::ok(str_contains($r['body'], 'Window cancelled.') && $win($fwA) === 0, 'cancelling the Acme window keeps it as cancelled');
T::eq('cancelled', db()->query("SELECT status FROM maintenance_windows WHERE id = {$acmeWin}")->fetchColumn(), 'the row is kept for the record');

// ---------------------------------------------------------------------------------------------------------------
T::group('customer_report.php: one report, inside the scope, verified before it is served');
@mkdir($storage, 0700, true);
db()->prepare("INSERT INTO settings (name, value) VALUES ('report_storage_path', ?) ON DUPLICATE KEY UPDATE value = VALUES(value)")->execute([$storage]);
db()->exec("INSERT INTO settings (name, value) VALUES ('report_share_enabled', '1') ON DUPLICATE KEY UPDATE value = '1'");
$report = function (int $customer, string $title, string $html) use ($storage) {
    global $made;
    $rel = 'covpg-' . bin2hex(random_bytes(4)) . '.html';
    file_put_contents($storage . '/' . $rel, $html);
    db()->prepare("INSERT INTO reports (report_type, scope_id, customer_id, title, timezone, period_start, period_end, sections, html_path, html_sha256, snapshot_json, snapshot_sha256)
                   VALUES ('customer', ?, ?, ?, 'UTC', 1700000000, 1700086400, '[]', ?, ?, '{}', ?)")
        ->execute([$customer, $customer, $title, $rel, hash('sha256', $html), hash('sha256', '{}')]);
    return [$made['reports'][] = (int)db()->lastInsertId(), $storage . '/' . $rel];
};
[$repA, $fileA] = $report($acme, '__covpg report Acme', '<p>covpg acme body</p>');
[$repB] = $report($birch, '__covpg report Birch', '<p>covpg birch body</p>');
$p = $get('customer_report.php', $ro, ['id' => $repB]);
T::ok($p['status'] === 404 && !str_contains($p['body'], '__covpg report Birch'), "an Acme user gets 404 for Birch's report");
T::ok(str_contains($get('customer_report.php', $ro, ['id' => $repA])['body'], '__covpg report Acme'), 'and sees the Acme report');
$f = $get('customer_report.php', $ro, ['id' => $repA, 'frame' => 1]);
T::ok($f['status'] === 200 && $f['body'] === '<p>covpg acme body</p>', 'the preview frame serves the stored file when its hash matches');
file_put_contents($fileA, '<p>covpg tampered</p>');
$f = $get('customer_report.php', $ro, ['id' => $repA, 'frame' => 1]);
T::ok($f['status'] === 500 && !str_contains($f['body'], 'tampered'), 'a file that no longer matches its hash is not served');
T::eq(1, $count("SELECT COUNT(*) FROM audit_log WHERE action = 'report.integrity_failed' AND object_id = ?", [(string)$repA]), 'and the integrity failure is audited');
$shares = fn(int $id) => $count('SELECT COUNT(*) FROM report_shares WHERE report_id = ?', [$id]);
$r = $post('customer_report.php', $tech, ['csrf' => $csrf, 'action' => 'create_share', 'hours' => 24], ['id' => $repA]);
T::eq(0, $shares($repA), 'a technician cannot create a share link (report.deliver)');
$r = $post('customer_report.php', $admin, ['action' => 'create_share', 'hours' => 24], ['id' => $repA]);
T::ok(str_contains($r['body'], 'Invalid CSRF token.') && $shares($repA) === 0, 'without the CSRF token no link is created');
$r = $post('customer_report.php', $admin, ['csrf' => $csrf, 'action' => 'create_share', 'hours' => 24, 'report_id' => $repB], ['id' => $repA]);
T::ok($shares($repA) === 1 && $shares($repB) === 0, 'the link is for the report in the URL, not a report_id in the form');
preg_match('#report_share\.php\?t=(rs_[0-9a-f]{64})#', $r['body'], $m);
T::ok(isset($m[1]) && $count('SELECT COUNT(*) FROM report_shares WHERE token_hash = ?', [hash('sha256', $m[1] ?? '')]) === 1, 'the token is shown once and only its hash is stored');

// ---------------------------------------------------------------------------------------------------------------
T::group('add_firewall.php and manage_tags.php');
$fwCount = fn(string $h) => $count('SELECT COUNT(*) FROM firewalls WHERE hostname = ?', [$h]);
T::eq(405, $get('add_firewall.php', $admin)['status'], 'add_firewall.php only accepts POST');
$r = $post('add_firewall.php', $admin, ['hostname' => '__covpg_added', 'ip_address' => '192.0.2.44']);
T::ok(str_contains($r['body'], 'CSRF verification failed.') && $fwCount('__covpg_added') === 0, 'without the CSRF token nothing is added');
$r = $post('add_firewall.php', $admin, ['csrf' => $csrf, 'hostname' => '__covpg_added', 'ip_address' => '192.0.2.444']);
T::ok(str_contains($r['body'], 'Invalid IP address format.') && $fwCount('__covpg_added') === 0, 'an invalid address is refused');
$post('add_firewall.php', $tech, ['csrf' => $csrf, 'hostname' => '__covpg_added', 'ip_address' => '192.0.2.44']);
T::eq(0, $fwCount('__covpg_added'), 'a technician cannot add a firewall');

$tagId = fn(string $n) => (int)$count('SELECT COALESCE(MAX(id), 0) FROM tags WHERE name = ?', [$n]);
$r = $post('manage_tags.php', $admin, ['csrf' => $csrf, 'action' => 'add_tag', 'tag_name' => '__covpg_tag', 'tag_color' => 'red;background-image:url(//example.com/x)']);
T::ok(($r['json']['success'] ?? null) === false && $tagId('__covpg_tag') === 0, 'a colour longer than a hex colour is refused and creates no tag');
$r = $post('manage_tags.php', $admin, ['action' => 'add_tag', 'tag_name' => '__covpg_tag', 'tag_color' => '#112233']);
T::ok(($r['json']['message'] ?? '') === 'CSRF verification failed' && $tagId('__covpg_tag') === 0, 'without the CSRF token no tag is added');
$post('manage_tags.php', $tech, ['csrf' => $csrf, 'action' => 'add_tag', 'tag_name' => '__covpg_tag', 'tag_color' => '#112233']);
T::eq(0, $tagId('__covpg_tag'), 'a technician cannot add a tag');
$r = $post('manage_tags.php', $admin, ['csrf' => $csrf, 'action' => 'add_tag', 'tag_name' => '__covpg_tag', 'tag_color' => '#112233']);
$tid = $tagId('__covpg_tag');
T::ok(($r['json']['success'] ?? false) === true && $tid > 0 && (int)$r['json']['tag_id'] === $tid, 'an administrator adds a tag');
$r = $post('manage_tags.php', $admin, ['csrf' => $csrf, 'action' => 'add_tag', 'tag_name' => '__covpg_tag', 'tag_color' => '#112233']);
T::eq('Tag already exists', $r['json']['message'] ?? null, 'a duplicate name is refused');
$post('manage_tags.php', $admin, ['csrf' => $csrf, 'action' => 'add_tag', 'tag_name' => '__covpg_tag2', 'tag_color' => '#abc']);
$r = $post('manage_tags.php', $admin, ['csrf' => $csrf, 'action' => 'edit_tag', 'tag_id' => $tid, 'tag_name' => '__covpg_tag2', 'tag_color' => '#445566']);
T::eq('Tag name already exists', $r['json']['message'] ?? null, 'renaming onto another tag\'s name is refused');
$post('manage_tags.php', $admin, ['csrf' => $csrf, 'action' => 'edit_tag', 'tag_id' => $tid, 'tag_name' => '__covpg_tag <b>x</b>', 'tag_color' => '#445566']);
T::eq('#445566', db()->query("SELECT color FROM tags WHERE id = {$tid}")->fetchColumn(), 'an edit stores the new colour');
db()->prepare('INSERT INTO firewall_tags (firewall_id, tag_id) VALUES (?, ?)')->execute([$fwA, $tid]);
$r = $post('manage_tags.php', $admin, ['csrf' => $csrf, 'action' => 'delete_tag', 'tag_id' => $tid]);
T::ok(($r['json']['message'] ?? '') === 'Cannot delete tag with existing firewalls' && $tagId('__covpg_tag <b>x</b>') === $tid, 'a tag still on a firewall is not deleted');
$ui = $get('manage_tags_ui.php', $admin)['body'];
T::ok(str_contains($ui, '__covpg_tag &lt;b&gt;x&lt;/b&gt;') && !str_contains($ui, '__covpg_tag <b>x</b>'), 'the tag page shows the name escaped');
db()->prepare('DELETE FROM firewall_tags WHERE tag_id = ?')->execute([$tid]);
$r = $post('manage_tags.php', $admin, ['csrf' => $csrf, 'action' => 'delete_tag', 'tag_id' => $tid]);
T::ok(($r['json']['success'] ?? false) === true && $count('SELECT COUNT(*) FROM tags WHERE id = ?', [$tid]) === 0, 'an unused tag is deleted');
T::eq('Method not allowed', $get('manage_tags.php', $admin)['json']['message'] ?? null, 'manage_tags.php refuses GET');

$post('add_firewall.php', $admin, ['csrf' => $csrf, 'hostname' => '__covpg_added', 'ip_address' => '192.0.2.44',
    'tags' => json_encode([$tagId('__covpg_tag2')])]);
$added = (int)$count("SELECT COALESCE(MAX(id), 0) FROM firewalls WHERE hostname = '__covpg_added'");
if ($added > 0) { $made['firewalls'][] = $added; }
T::ok($added > 0 && $count('SELECT COUNT(*) FROM firewall_tags WHERE firewall_id = ? AND tag_id = ?', [$added, $tagId('__covpg_tag2')]) === 1,
    'an administrator adds a firewall with its tags');

// ---------------------------------------------------------------------------------------------------------------
T::group('Tunnel and proxy pages');
$rq = fn() => $count('SELECT COUNT(*) FROM request_queue WHERE firewall_id IN (?, ?)', [$fwA, $fwB]);
$p = $get('firewall_proxy.php', $tech, ['fw_id' => $fwA, 'path' => '/']);
T::ok($rq() === 0 && !str_contains($p['body'], 'Timeout'), 'a technician cannot queue a proxied request (administrators only)');
$p = $get('firewall_proxy.php', $admin, ['fw_id' => 0]);
T::ok($p['status'] === 404 && $p['body'] === 'Firewall not found' && $rq() === 0, 'firewall_proxy.php without a firewall id queues nothing');
$p = $get('firewall_proxy.php', $admin, ['fw_id' => 999999999]);
T::ok($p['status'] === 404 && $rq() === 0, 'nor for an unknown firewall');
$p = $get('firewall_proxy_ondemand.php', $admin, ['id' => $fwA]);
T::ok(str_contains($p['body'], 'Connecting to __covpg_fw_acme') && str_contains($p['body'], "const firewallId = {$fwA};")
    && str_contains($p['body'], json_encode($csrf)), 'the on-demand page names the firewall and posts the session CSRF token');
T::eq(404, $get('firewall_proxy_ondemand.php', $admin, ['id' => 999999999])['status'], 'it is 404 for an unknown firewall');
T::ok(!str_contains($get('firewall_proxy_ondemand.php', $tech, ['id' => $fwA])['body'], 'Connecting to'), 'and not shown to a technician');

db()->prepare("INSERT INTO request_queue (firewall_id, client_id, method, path, status, updated_at) VALUES (?, 'covpg', 'GET', '/', 'completed', NOW())")->execute([$fwA]);
$reqId = (int)db()->lastInsertId();
T::eq(['error' => 'Missing request_id'], $get('check_tunnel_status.php', $admin)['json'], 'check_tunnel_status.php needs a request id');
T::eq(['error' => 'Request not found'], $get('check_tunnel_status.php', $admin, ['request_id' => 999999999])['json'], 'and reports an unknown one');
$s = $get('check_tunnel_status.php', $admin, ['request_id' => $reqId])['json'];
T::ok(($s['request_id'] ?? 0) === $reqId && ($s['status'] ?? '') === 'completed', 'and returns the status of a known one');
T::eq(null, $get('check_tunnel_status.php', $ro, ['request_id' => $reqId])['json'], 'but not to a read-only user');

$d = $get('download_tunnel_key.php', $admin, ['firewall_id' => 0]);
T::ok($d['status'] === 400 && $d['body'] === 'Invalid firewall ID', 'download_tunnel_key.php refuses a missing id');
$d = $get('download_tunnel_key.php', $admin, ['firewall_id' => 999999999]);
T::ok($d['status'] === 404 && $d['body'] === 'SSH key not found for this firewall', 'and reports a key that does not exist');
T::ok(!str_contains($get('download_tunnel_key.php', $tech, ['firewall_id' => 999999999])['body'], 'SSH key'), 'a technician is stopped before any key lookup');
$d = $get('download_agent.php', null);
T::ok($d['status'] === 410 && str_contains($d['body'], 'retired'), 'the retired agent download answers 410 to anyone');
$u = $get('uninstall_agent.php', null, ['firewall_id' => $fwA]);
T::ok(in_array($u['status'], [401, 403], true) && !str_contains($u['body'], 'rm -rf'), 'the uninstall script is not served without agent authentication');

// start_tunnel_async.php: refusals, then the "reuse a listening tunnel" path against a socket on 127.0.0.1.
@mkdir($stubDir, 0700, true);
file_put_contents($stubDir . '/sudo', "#!/bin/sh\necho \"sudo \$*\" >> \"\$COVPG_STUB_LOG\"\nexit 0\n");
chmod($stubDir . '/sudo', 0700);
$origPath = (string)getenv('PATH');
putenv('PATH=' . $stubDir . ':' . $origPath);
putenv('COVPG_STUB_LOG=' . $stubLog);
$r = $get('start_tunnel_async.php', $admin, ['firewall_id' => $fwA]);
T::ok($r['status'] === 403 && ($r['json']['error'] ?? '') === 'Invalid CSRF token', 'start_tunnel_async.php refuses GET');
$r = $post('start_tunnel_async.php', $admin, ['firewall_id' => $fwA]);
T::ok($r['status'] === 403 && !file_exists($stubLog), 'and a POST without the CSRF token, before running anything');
$r = $post('start_tunnel_async.php', $admin, ['csrf' => $csrf, 'firewall_id' => 999999999]);
T::eq('Firewall not found', $r['json']['error'] ?? null, 'an unknown firewall is refused');
$r = $post('start_tunnel_async.php', $tech, ['csrf' => $csrf, 'firewall_id' => $fwA]);
T::ok(($r['json']['success'] ?? null) === null && !file_exists($stubLog), 'a technician cannot start a tunnel');
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
$port = (int)substr((string)stream_socket_get_name($server, false), strrpos((string)stream_socket_get_name($server, false), ':') + 1);
db()->prepare("INSERT INTO ssh_access_sessions (firewall_id, source_ip, tunnel_port, expires_at, status) VALUES (?, '192.0.2.5', ?, DATE_ADD(NOW(), INTERVAL 20 MINUTE), 'active')")
    ->execute([$fwA, $port]);
$sid = (int)db()->lastInsertId();
$r = $post('start_tunnel_async.php', $admin, ['csrf' => $csrf, 'firewall_id' => $fwA]);
T::ok(($r['json']['reused'] ?? false) === true && (int)($r['json']['session_id'] ?? 0) === $sid && (int)$r['json']['tunnel_port'] === $port,
    'an active session whose tunnel is listening is reused, not replaced');
T::ok(str_contains((string)($r['json']['url'] ?? ''), "/tunnel_proxy.php?session={$sid}&fresh=1"), 'and the browser is sent to that session');
T::ok(str_contains((string)@file_get_contents($stubLog), 'manage_ssh_access.php cleanup'), 'the pre-flight cleanup runs first');
fclose($server);
putenv('PATH=' . $origPath);

// ---------------------------------------------------------------------------------------------------------------
T::group('ssh_access_instructions.php and package_builder.php');
require_once TEST_ROOT . '/inc/firewall_policy.php';
$ssh = $get('ssh_access_instructions.php', $admin)['body'];
T::ok(str_contains($ssh, 'SSH Access Setup') && str_contains($ssh, htmlspecialchars((string)opnmgr_manager_address())), 'the SSH instructions name this installation\'s manager address');
T::ok(!str_contains($get('ssh_access_instructions.php', $tech)['body'], 'SSH Access Setup'), 'and are for administrators only');
$pb = $get('package_builder.php', $admin, ['download' => '../../.env']);
T::ok($pb['status'] === 404 && $pb['body'] === 'Package not found', 'a package download outside the package name pattern is refused');
$pb = $get('package_builder.php', $admin, ['download' => 'opnsense_deploy_20000101_000000.tar.gz']);
T::ok($pb['status'] === 404, 'a well-formed name that does not exist is 404');
$pb = $post('package_builder.php', $admin, ['generate_package' => 1]);
T::ok($pb['status'] === 403 && str_contains($pb['body'], '"error":"Invalid CSRF token"'), 'building a package without the CSRF token is refused');
T::ok(!str_contains($get('package_builder.php', $tech)['body'], 'Deployment package builder'), 'a technician cannot open the package builder (system.maintenance)');

exit(T::summary());
