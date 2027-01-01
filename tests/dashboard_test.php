<?php
/**
 * Customizable dashboard (3.103.0), against the disposable database.
 *
 * Proves: the widget registry is complete (every available widget has a data provider and a renderer, and every
 * unavailable one says what is missing); layouts are validated strictly on save (allowlisted types, sizes inside each
 * widget's bounds, no overlaps, no unknown options, no markup in titles, size and count limits, scoped customer
 * options) and forgivingly on load (an unreadable or newer layout falls back to the starting layout without touching
 * the stored row; widgets above the viewer's role are hidden); layouts belong to their user (another user cannot read,
 * save, rename or delete them); saves use revision checks; the built-in layout cannot be deleted; reset, duplicate and
 * default work; templates are versioned, assigned to one role each, carry no customer filters, give new users their
 * starting layout, enforce locked widgets in copies and never change existing copies; every widget's data is limited
 * to the viewer's customer scope and to the dashboard filters, which cannot widen it; unmeasured telemetry is reported
 * as unavailable, never zero; the endpoints require a session, CSRF and the right capability.
 *
 *   DB_NAME=opnsense_fw_test php tests/dashboard_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/auth.php';
require_once TEST_ROOT . '/inc/permissions.php';
require_once TEST_ROOT . '/inc/dashboard/data.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$C = [];
$F = [];
$U = [];
register_shutdown_function(function () use (&$C, &$F, &$U) {
    foreach ($F as $id) {
        foreach (['firewall_certificates', 'firewall_gateways', 'firewall_vpn_tunnels', 'alert_incidents', 'dashboard_favorites', 'config_drift', 'audit_log'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE firewall_id = ?")->execute([$id]);
        }
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
    }
    foreach ($U as $u) {
        foreach (['dashboard_layouts', 'dashboard_user_prefs', 'dashboard_favorites', 'user_customer_scopes'] as $t) {
            db()->prepare("DELETE FROM {$t} WHERE user_id = ?")->execute([$u['user_id']]);
        }
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]);
    }
    foreach ($C as $id) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$id]); }
    db()->exec("DELETE FROM dashboard_template_versions WHERE template_id IN (SELECT id FROM dashboard_templates WHERE name LIKE '__dt %')");
    db()->exec("DELETE FROM dashboard_templates WHERE name LIKE '__dt %'");
});

// --- fixture: two customers, three firewalls, an admin, a technician scoped to one customer, a read-only user -------
foreach (['Alpha', 'Bravo'] as $n) {
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(['__dt ' . $n . ' ' . bin2hex(random_bytes(3))]);
    $C[$n] = (int)db()->lastInsertId();
}
$mkfw = function (string $name, int $cid, string $seen) use (&$F) {
    db()->prepare("INSERT INTO firewalls (hostname, ip_address, wan_ip, hardware_id, status, customer_id, platform_family, last_checkin, latitude, longitude, updates_available)
                   VALUES (?, '198.51.100.80', '203.0.113.80', ?, 'online', ?, 'opnsense', ?, 40.1, -75.2, 1)")
        ->execute([$name . '-' . bin2hex(random_bytes(3)) . '.example', bin2hex(random_bytes(16)), $cid, $seen]);
    return $F[$name] = (int)db()->lastInsertId();
};
$mkfw('a1', $C['Alpha'], date('Y-m-d H:i:s'));
$mkfw('a2', $C['Alpha'], date('Y-m-d H:i:s', time() - 3 * 86400));
$mkfw('b1', $C['Bravo'], date('Y-m-d H:i:s'));
db()->prepare("INSERT INTO firewall_gateways (firewall_id, name, status, latency_ms, loss_percent) VALUES (?, 'WAN_GW', 'down', 80, 100)")->execute([$F['b1']]);
db()->prepare("INSERT INTO alert_incidents (dedupe_key, dedupe_source, alert_type, severity, status, firewall_id, customer_id, title) VALUES (?, ?, 'gateway.down', 'critical', 'open', ?, ?, 'Gateway WAN_GW is down')")
    ->execute(['__dt' . $F['b1'], '__dt' . $F['b1'], $F['b1'], $C['Bravo']]);
$INC = (int)db()->lastInsertId();
foreach (['admin', 'technician', 'readonly'] as $role) {
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, "JBSWY3DPEHPK3PXP")')->execute(['__dt_' . $role . bin2hex(random_bytes(3)), $role]);
    $uid = (int)db()->lastInsertId();
    $U[$role] = ['user_id' => $uid, 'username' => 'u' . $uid, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
                 'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('d', 64)];
}
scope_set_customers($U['technician']['user_id'], [$C['Alpha']]);
$as = function (string $role) use (&$U) {
    $_SESSION = $U[$role];
    if (function_exists('scope_reset_cache')) { scope_reset_cache(); }
    $GLOBALS['__vpn_alert_roles'] = [];
};
$reg = dashboard_widget_registry();

// ---------------------------------------------------------------------------------------------------------------------
T::group('Registry');
$js = file_get_contents(TEST_ROOT . '/assets/js/dashboard/widgets.js') . file_get_contents(TEST_ROOT . '/assets/js/dashboard/map.js');
$missing = [];
foreach ($reg as $id => $d) {
    if ($d['available'] && !function_exists('dashboard_provider_' . $id)) { $missing[] = "{$id}: no provider"; }
    if ($d['available'] && !preg_match('/R\.' . preg_quote($d['renderer'], '/') . '\s*=/', $js)) { $missing[] = "{$id}: no renderer {$d['renderer']}"; }
    if (!$d['available'] && trim($d['needs']) === '') { $missing[] = "{$id}: unavailable without a reason"; }
    if ($d['minW'] > $d['w'] || $d['w'] > $d['maxW'] || $d['minH'] > $d['h'] || $d['h'] > $d['maxH']) { $missing[] = "{$id}: default size outside its bounds"; }
    if ($d['cap'] !== null && !isset(opnmgr_permission_matrix()[$d['cap']])) { $missing[] = "{$id}: unknown capability {$d['cap']}"; }
    if (!isset(dashboard_categories()[$d['category']])) { $missing[] = "{$id}: unknown category"; }
}
T::ok(!$missing, 'every widget has a provider, a renderer, sane sizes, a known capability and category: ' . implode('; ', $missing));
// 3.120.0: the inventory's automatic column sets all include the OS version (the 1250-1650 px set left it out), and
// columns that do not fit are dropped by priority instead of scrolling; the version is never one of them.
$wjs = (string)file_get_contents(TEST_ROOT . '/assets/js/dashboard/widgets.js');
preg_match('/function invColumns\(ctx\)\s*\{(.*?)\n  \}/s', $wjs, $ic);
preg_match_all("/\[('status'[^\]]*)\]/", ($ic[1] ?? '') . (preg_match("/var COLS_DEFAULT = \[[^\]]*\]/", $wjs, $cd) ? $cd[0] : '') . (preg_match("/var COLS_WIDE = \[[^\]]*\]/", $wjs, $cw) ? $cw[0] : ''), $sets);
$noVersion = array_filter($sets[1], fn($set) => str_contains($set, "'customer'") && !str_contains($set, "'version'"));
T::ok(count($sets[1]) >= 3 && !$noVersion, 'every automatic inventory column set with a customer column also shows the OS version');
preg_match("/var INV_DROP_ORDER = \[([^\]]*)\]/", $wjs, $drop);
T::ok(isset($drop[1]) && !preg_match("/'(version|status|firewall|health)'/", $drop[1]) && str_contains($wjs, 'invFit(ctx, wrap,'),
    'the inventory drops low-priority columns to fit (never status, firewall, OS version or health) instead of scrolling');
T::ok(count($reg) >= 40, 'the catalog offers ' . count($reg) . ' widgets');
// 3.111.0: DNS health and package updates are backed by agent 1.9.3 telemetry; anything still unavailable says why.
T::ok($reg['dns_health']['available'] && $reg['package_updates']['available'], 'DNS health and package updates are available (agent 1.9.3 telemetry)');
T::ok(!array_filter($reg, fn($d) => !$d['available'] && trim((string)$d['needs']) === ''), 'any widget still waiting for data says what it needs');
// 3.107.0: blocked countries and services have data from agent 1.9.0; with no reporting firewall they say "not measured", never zero.
T::ok($reg['sec_blocked_countries']['available'] && $reg['sec_blocked_services']['available'], 'blocked countries and services are backed by agent telemetry');
$bw = dashboard_provider_sec_blocked_services(new DashCtx([], 0), ['rows' => 5], [], []);
T::ok($bw['rows'] === [] && str_contains($bw['empty'], 'Not measured'), 'with no firewall reporting, blocked services say not measured');
$def = dashboard_default_layout();
T::eq(['attention', 'inventory', 'activity', 'map', 'security', 'fleet'], array_column($def['lg'], 'type'), 'the default layout is the six widgets of the brief');
T::ok(dashboard_validate_layout($def, true, null)['ok'], 'the default layout passes its own validation');
T::ok(count(array_filter(dashboard_kpi_catalog(), fn($k) => $k['default'])) === 6, 'six summary cards by default');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Validation');
$as('admin');
$one = fn(array $it) => dashboard_validate_layout(['lg' => [$it + ['id' => 'w1', 'config' => []]]], true, dashboard_registry_for_user());
T::ok(!$one(['type' => 'iframe', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3])['ok'], 'an unknown widget type is refused (no custom HTML, script or iframe widgets)');
T::ok(!$one(['type' => 'fleet', 'x' => 10, 'y' => 0, 'w' => 4, 'h' => 3])['ok'], 'a widget outside the 12 columns is refused');
T::ok(!$one(['type' => 'fleet', 'x' => 0, 'y' => -1, 'w' => 4, 'h' => 3])['ok'], 'a negative position is refused');
T::ok(!$one(['type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 1, 'h' => 3])['ok'], 'a width below the widget minimum is refused');
T::ok(!$one(['type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 99])['ok'], 'a height above the widget maximum is refused');
T::ok(!$one(['type' => 'fleet', 'x' => '0; DROP', 'y' => 0, 'w' => 4, 'h' => 3])['ok'], 'non-numeric coordinates are refused');
$ov = dashboard_validate_layout(['lg' => [['id' => 'a', 'type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3], ['id' => 'b', 'type' => 'map', 'x' => 2, 'y' => 1, 'w' => 4, 'h' => 4]]], true, null);
T::ok(!$ov['ok'] && str_contains(implode(' ', $ov['errors']), 'overlaps'), 'overlapping widgets are refused');
$dupId = dashboard_validate_layout(['lg' => [['id' => 'a', 'type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3], ['id' => 'a', 'type' => 'map', 'x' => 4, 'y' => 0, 'w' => 4, 'h' => 4]]], true, null);
T::ok(!$dupId['ok'], 'two widgets cannot share an id');
T::ok(!$one(['type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3, 'config' => ['title' => '<script>alert(1)</script>']])['ok'], 'a title with markup is refused');
T::ok(!$one(['type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3, 'config' => ['html' => 'x']])['ok'], 'an unknown option is refused');
T::ok(!$one(['type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3, 'config' => ['style' => 'spiral']])['ok'], 'an option value outside its list is refused');
T::ok($one(['type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3, 'config' => ['style' => 'donut', 'title' => 'Status']])['ok'], 'valid options are accepted');
$many = ['lg' => []];
for ($i = 0; $i < DASHBOARD_MAX_WIDGETS + 1; $i++) { $many['lg'][] = ['id' => 'w' . $i, 'type' => 'fleet', 'x' => 0, 'y' => $i * 3, 'w' => 4, 'h' => 3]; }
T::ok(!dashboard_validate_layout($many, true, null)['ok'], 'more than ' . DASHBOARD_MAX_WIDGETS . ' widgets are refused');
$as('technician');
$cust = fn(int $c) => dashboard_validate_layout(['lg' => [['id' => 'co', 'type' => 'customer_overview', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3, 'config' => ['customer_id' => $c]]]], true, dashboard_registry_for_user());
T::ok($cust($C['Alpha'])['ok'] && !$cust($C['Bravo'])['ok'], 'a customer option outside the user\'s scope is refused');
T::ok(!dashboard_validate_layout(['lg' => [['id' => 's', 'type' => 'server_health', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3]]], true, dashboard_registry_for_user())['ok'],
      'a widget above the user\'s role cannot be saved');
$fv = dashboard_validate_filters(['customer_id' => $C['Bravo'], 'firewall_id' => $F['b1'], 'platform' => 'opnsense']);
T::ok(!$fv['ok'] && !isset($fv['filters']['customer_id']) && !isset($fv['filters']['firewall_id']) && $fv['filters']['platform'] === 'opnsense', 'filters outside the scope are dropped, the rest kept');
T::ok(!dashboard_validate_settings(['refresh' => 7])['ok'] && !dashboard_validate_settings(['bogus' => 1])['ok'] && dashboard_validate_settings(['refresh' => 30, 'density' => 'compact'])['ok'],
      'settings: unknown keys and values are refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Layouts belong to their user');
$as('technician');
$tid = $U['technician']['user_id'];
$r = dashboard_layout_create($tid, 'Tech board', dashboard_default_layout(), dashboard_default_settings());
T::ok($r['ok'] && $r['id'] > 0, 'a technician creates a layout');
$LID = $r['id'];
T::ok(!dashboard_layout_create($tid, 'Tech board', dashboard_default_layout(), null)['ok'], 'names are unique per user');
T::ok(!dashboard_layout_create($tid, '<b>x</b>', dashboard_default_layout(), null)['ok'], 'a name with markup is refused');
$row = dashboard_layout_row($tid, $LID);
$moved = dashboard_default_layout();
$moved['lg'][5]['h'] = 4;
$s1 = dashboard_layout_save($tid, $LID, $moved, null, (int)$row['revision']);
T::ok($s1['ok'] && $s1['revision'] === (int)$row['revision'] + 1, 'saving with the current revision succeeds and bumps it');
$s2 = dashboard_layout_save($tid, $LID, dashboard_default_layout(), null, (int)$row['revision']);
T::ok(!$s2['ok'] && $s2['conflict'], 'saving with an older revision is refused as a conflict (another tab saved first)');
$as('readonly');
$rid = $U['readonly']['user_id'];
T::ok(dashboard_layout_row($rid, $LID) === null, 'another user cannot read the layout');
T::ok(!dashboard_layout_save($rid, $LID, dashboard_default_layout(), null, 2)['ok'], 'or save it');
T::ok(!dashboard_layout_rename($rid, $LID, 'Mine now')['ok'] && !dashboard_layout_delete($rid, $LID)['ok'], 'or rename or delete it');
T::ok(dashboard_layout_active($rid, $LID)['id'] !== $LID, 'asking for it by id opens their own layout instead');
$as('technician');
T::ok(!dashboard_layout_delete($tid, 0)['ok'], 'the built-in layout cannot be deleted');
$d = dashboard_layout_duplicate($tid, $LID, 'Tech copy');
T::ok($d['ok'] && dashboard_layout_view(dashboard_layout_row($tid, $d['id']))['layout']['lg'][5]['h'] === 4, 'duplicate copies the arrangement');
T::ok(dashboard_layout_duplicate($tid, 0, 'From default')['ok'], 'the built-in layout can be duplicated');
T::ok(dashboard_layout_set_default($tid, $d['id'])['ok'] && dashboard_layout_active($tid)['id'] === $d['id'], 'the default layout is the one that opens');
T::ok(dashboard_layout_reset($tid, $d['id'])['ok'] && dashboard_layout_view(dashboard_layout_row($tid, $d['id']))['layout']['lg'][5]['h'] === 3, 'reset puts the starting layout back');
T::ok(dashboard_layout_rename($tid, $d['id'], 'Renamed')['ok'] && dashboard_layout_row($tid, $d['id'])['name'] === 'Renamed', 'rename works');
T::ok(dashboard_layout_delete($tid, $d['id'])['ok'] && dashboard_layout_row($tid, $d['id']) === null, 'delete works');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Recovery and permissions on load');
db()->prepare('UPDATE dashboard_layouts SET layout_json = ? WHERE id = ?')->execute(['{not json', $LID]);
$v = dashboard_layout_view(dashboard_layout_row($tid, $LID));
T::ok($v['recovered'] && count($v['layout']['lg']) === 6, 'an unreadable layout shows the starting layout');
T::eq('{not json', dashboard_layout_row($tid, $LID)['layout_json'], 'and the stored layout is not overwritten');
db()->prepare('UPDATE dashboard_layouts SET layout_json = ?, schema_version = 99 WHERE id = ?')->execute([json_encode(dashboard_default_layout()), $LID]);
T::ok(dashboard_layout_view(dashboard_layout_row($tid, $LID))['recovered'], 'a layout from a newer schema is not interpreted');
$mixed = dashboard_default_layout();
$mixed['lg'][] = ['id' => 'srv', 'type' => 'server_health', 'x' => 0, 'y' => 20, 'w' => 4, 'h' => 3, 'config' => []];
$mixed['lg'][] = ['id' => 'gone', 'type' => 'removed_widget', 'x' => 4, 'y' => 20, 'w' => 4, 'h' => 3, 'config' => []];
db()->prepare('UPDATE dashboard_layouts SET layout_json = ?, schema_version = 1 WHERE id = ?')->execute([json_encode($mixed), $LID]);
$v = dashboard_layout_view(dashboard_layout_row($tid, $LID));
T::ok(!$v['recovered'] && count($v['layout']['lg']) === 6 && in_array('server_health', $v['suppressed'], true) && in_array('removed_widget', $v['suppressed'], true),
      'a widget the user may no longer use, or one that no longer exists, is hidden and the rest shown');
db()->prepare('UPDATE dashboard_layouts SET settings_json = ? WHERE id = ?')->execute([json_encode(['filters' => ['customer_id' => $C['Bravo']]]), $LID]);
T::ok(!isset(dashboard_layout_view(dashboard_layout_row($tid, $LID))['settings']['filters']['customer_id']), 'a saved filter outside the user\'s scope is dropped on load');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Templates');
$as('admin');
$tl = dashboard_default_layout();
$tl['lg'][3]['h'] = 5;   // map shorter, so copies are recognisable
$t = dashboard_template_create(['name' => '__dt Analyst', 'description' => 'Security first', 'layout' => $tl,
                                'settings' => ['filters' => ['customer_id' => $C['Alpha']]], 'locked' => ['attention', 'nope'], 'roles' => ['technician', 'bogus']], 'tester');
T::ok($t['ok'], 'an administrator creates a template');
$trow = dashboard_template_row($t['id']);
T::eq('technician', $trow['roles'], 'roles are limited to real roles');
T::eq('[]', json_encode(json_decode($trow['settings_json'], true)['filters']), 'a template never carries customer filters');
T::eq(['attention'], json_decode($trow['locked_json'], true), 'only widgets in the layout can be locked');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'dashboard.template.create' AND object_id = '{$t['id']}'")->fetchColumn(), 'creation is audited');
$t2 = dashboard_template_create(['name' => '__dt Tech v2', 'layout' => dashboard_default_layout(), 'roles' => ['technician']], 'tester');
T::eq('', dashboard_template_row($t['id'])['roles'], 'a role has one template: assigning it elsewhere removes it from the first');
dashboard_template_update($t['id'], ['name' => '__dt Analyst', 'layout' => $tl, 'roles' => ['technician'], 'locked' => ['attention']], 'tester');
T::eq('', dashboard_template_row($t2['id'])['roles'], 'and the other way round');
T::eq(2, (int)dashboard_template_row($t['id'])['version'], 'an update is a new version');
$as('technician');
$start = dashboard_starting_layout('technician');
T::ok($start['template_id'] === $t['id'] && $start['layout']['lg'][3]['h'] === 5, 'a technician without layouts starts from their role\'s template');
$copy = dashboard_template_copy($tid, $t['id'], 'Analyst copy');
T::ok($copy['ok'], 'a user copies a template');
$crow = dashboard_layout_row($tid, $copy['id']);
$cl = dashboard_layout_view($crow)['layout'];
$cl['lg'][0]['h'] = 2;   // shrink the locked attention widget
T::ok(!dashboard_layout_save($tid, $copy['id'], $cl, null, (int)$crow['revision'])['ok'], 'a locked widget cannot be resized in a copy');
$cl2 = dashboard_layout_view($crow)['layout'];
$cl2['lg'] = array_values(array_filter($cl2['lg'], fn($i) => $i['id'] !== 'attention'));
T::ok(!dashboard_layout_save($tid, $copy['id'], $cl2, null, (int)$crow['revision'])['ok'], 'or removed');
$cl3 = dashboard_layout_view($crow)['layout'];
$cl3['lg'][5]['h'] = 4;
T::ok(dashboard_layout_save($tid, $copy['id'], $cl3, null, (int)$crow['revision'])['ok'], 'unlocked widgets in a copy can change');
$as('admin');
$tl2 = dashboard_default_layout();
dashboard_template_update($t['id'], ['name' => '__dt Analyst', 'layout' => $tl2, 'roles' => ['technician'], 'locked' => []], 'tester');
T::eq(5, dashboard_layout_view(dashboard_layout_row($tid, $copy['id']))['layout']['lg'][3]['h'], 'updating a template never changes copies users made');
T::ok(dashboard_template_restore($t['id'], 1, 'tester')['ok'] && (int)dashboard_template_row($t['id'])['version'] === 4
      && json_decode(dashboard_template_row($t['id'])['layout_json'], true)['lg'][3]['h'] === 5, 'an earlier version is restored as a new version');
T::ok(count(dashboard_template_versions($t['id'])) === 4, 'every version is kept');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Data is scoped and honest');
$req = fn(array $types) => array_map(fn($t) => ['id' => $t, 'type' => $t, 'config' => [], 'params' => []], $types);
$all = array_keys(array_filter($reg, fn($d) => $d['available']));
$as('admin');
// A request carries at most DASHBOARD_MAX_WIDGETS widgets (a layout's limit), so the catalog is checked in batches.
$out = ['widgets' => []];
foreach (array_chunk($all, DASHBOARD_MAX_WIDGETS) as $i => $chunk) {
    $o = dashboard_data($req($chunk), [], $i === 0);
    $out['widgets'] += $o['widgets'];
    $out['kpis'] = $out['kpis'] ?? $o['kpis'];
}
$errs = array_filter($out['widgets'], fn($w) => isset($w['error']));
T::ok(!$errs && count($out['widgets']) === count($all), 'every available widget (' . count($all) . ') loads for an administrator: ' . implode(', ', array_keys($errs)));
T::eq(DASHBOARD_MAX_WIDGETS, count(dashboard_data($req($all), [], false)['widgets']), 'one request is limited to ' . DASHBOARD_MAX_WIDGETS . ' widgets');
$ids = array_column($out['widgets']['inventory']['rows'], 'id');
T::ok(in_array($F['a1'], $ids, true) && in_array($F['b1'], $ids, true), 'an administrator\'s inventory includes both customers');
T::ok(collect_contains($out['widgets']['attention']['rows'], 'Gateway WAN_GW is down'), 'needs attention lists the open incident');
T::ok(($out['widgets']['security']['rows'][count($out['widgets']['security']['rows']) - 1]['unavailable'] ?? false) === true, 'blocked connections are "not measured", not zero');
// 3.111.0: telemetry from agent 1.9.3 - ingested, then shown; firewalls that do not report say so instead of zeros.
require_once TEST_ROOT . '/inc/firewall_health.php';
health_ingest($F['a1'], ['cpu' => ['percent' => 37.5, 'cores' => 4],
                         'dns' => ['ok' => true, 'ms' => 12, 'checks' => [['name' => 'opnsense.org', 'rcode' => 'NOERROR', 'ms' => 12, 'ok' => true]]],
                         'packages' => ['checked_at' => time(), 'packages' => [['name' => 'unbound', 'from' => '1.26.2_1', 'to' => '1.26.3'], ['name' => 'bad;name', 'from' => '1', 'to' => '2']]]]);
health_ingest($F['b1'], ['dns' => ['ok' => false, 'ms' => null, 'checks' => [['name' => 'opnsense.org', 'rcode' => 'SERVFAIL', 'ms' => null, 'ok' => false]]]]);
$tele = dashboard_data($req(['dns_health', 'package_updates', 'inventory']), [], false)['widgets'];
$dnsBy = []; foreach ($tele['dns_health']['rows'] as $r) { $dnsBy[$r['cells']['fw']['text']] = $r['cells']['state']['text']; }
$hn = db()->prepare('SELECT hostname FROM firewalls WHERE id = ?');
$hn->execute([$F['a1']]); $a1 = (string)$hn->fetchColumn(); $hn->execute([$F['b1']]); $b1 = (string)$hn->fetchColumn();
T::eq('Answering', $dnsBy[$a1] ?? null, 'DNS health: a firewall whose resolver answers');
T::ok(str_starts_with((string)($dnsBy[$b1] ?? ''), 'Failing since'), 'DNS health: a failing resolver, with since when');
T::ok(in_array('Not reported', $dnsBy, true), 'DNS health: firewalls without agent 1.9.3 say not reported, not failing');
T::eq('Failing since', substr((string)$tele['dns_health']['rows'][0]['cells']['state']['text'], 0, 13), 'failing resolvers are listed first');
$pk = $tele['package_updates']['rows'];
T::ok(count($pk) === 1 && $pk[0]['cells']['fw']['text'] === $a1 && $pk[0]['cells']['n']['text'] === '1' && str_contains($pk[0]['cells']['pk']['text'], 'unbound 1.26.3'),
      'package updates: listed per firewall; a malformed package name is dropped');
$cpuBy = array_column($tele['inventory']['rows'], 'cpu', 'id');
$others = array_diff_key($cpuBy, [$F['a1'] => 1]);
T::ok(($cpuBy[$F['a1']] ?? null) === 37.5 && $others && !array_filter($others, fn($v) => $v !== null), 'inventory CPU: utilisation where reported, null (n/a) elsewhere');
db()->prepare('UPDATE firewalls SET cpu_at = NOW() - INTERVAL 1 HOUR WHERE id = ?')->execute([$F['a1']]);
$cpuBy = array_column(dashboard_data($req(['inventory']), [], false)['widgets']['inventory']['rows'], 'cpu', 'id');
T::ok(array_key_exists($F['a1'], $cpuBy) && $cpuBy[$F['a1']] === null, 'a CPU reading older than 15 minutes is not shown as current');
// 3.108.2: each inventory row carries whether its Launch (remote session) button can work.
$invRows = array_column($out['widgets']['inventory']['rows'], null, 'id');
$launchPf = db()->prepare('SELECT platform_family FROM firewalls WHERE id = ?');
$launchOk = true;
foreach ([$F['a1'], $F['b1']] as $fid) {
    $launchPf->execute([$fid]);
    $launchOk = $launchOk && ($invRows[$fid]['launch'] ?? null) === ((string)$launchPf->fetchColumn() !== 'pfsense');
}
T::ok($launchOk, 'for an administrator, Launch is offered on OPNsense firewalls and never on pfSense');
// 3.128.0: the Updates cell is a button that queues the update, offered only where an update waits and the user may install it.
db()->prepare('UPDATE firewalls SET updates_available = (id = ?) WHERE id IN (?, ?)')->execute([$F['a1'], $F['a1'], $F['b1']]);
$upd = array_column(dashboard_data($req(['inventory']), [], false)['widgets']['inventory']['rows'], null, 'id');
T::ok(($upd[$F['a1']]['can_update'] ?? null) === true && ($upd[$F['b1']]['can_update'] ?? null) === false,
      'for an administrator, Update is a button on a firewall with an update waiting, and absent where none waits');
$updP = array_column(dashboard_data($req(['inventory']), [], false, true)['widgets']['inventory']['rows'], null, 'id');
T::ok(($updP[$F['a1']]['can_update'] ?? null) === false, 'presentation mode never offers the Update button');
$as('readonly');
$updR = array_column(dashboard_data($req(['inventory']), [], false)['widgets']['inventory']['rows'], null, 'id');
T::ok(!array_filter($updR, fn($r) => $r['can_update']), 'a read-only user is shown the update as a label, not a button');
$as('admin');
$as('technician');
$out = dashboard_data($req(['inventory', 'map', 'attention', 'fleet', 'customer_health']), [], true);
T::ok(!array_filter($out['widgets']['inventory']['rows'], fn($r) => $r['launch']), 'a technician is not offered Launch (the session page is administrators-only)');
$ids = array_column($out['widgets']['inventory']['rows'], 'id');
T::ok(in_array($F['a1'], $ids, true) && !in_array($F['b1'], $ids, true), 'a scoped technician\'s inventory shows only their customer');
T::ok(!in_array($F['b1'], array_column($out['widgets']['map']['points'], 'id'), true), 'and their map');
T::ok(!collect_contains($out['widgets']['attention']['rows'], 'Gateway WAN_GW is down'), 'and their incidents');
$visible = count(array_filter(dashboard_data($req(['inventory']), [], false)['widgets']['inventory']['rows'], fn($r) => in_array($r['id'], array_values($F), true)));
T::eq(2, $visible, 'two of the three test firewalls are in the technician\'s view');
$fv = dashboard_validate_filters(['customer_id' => $C['Bravo']]);
$out = dashboard_data($req(['inventory']), $fv['filters'], false);
T::ok(!in_array($F['b1'], array_column($out['widgets']['inventory']['rows'], 'id'), true), 'a filter naming another customer cannot widen the view');
$srv = dashboard_data($req(['server_health']), [], false);
T::ok(isset($srv['widgets']['server_health']['error']), 'a widget above the role is refused by the data service too');
$as('admin');
$f = dashboard_data($req(['inventory']), ['customer_id' => $C['Alpha']], false);
$ids = array_column($f['widgets']['inventory']['rows'], 'id');
T::ok(in_array($F['a1'], $ids, true) && !in_array($F['b1'], $ids, true), 'the customer filter narrows the inventory');
$p = dashboard_data([['id' => 'i', 'type' => 'inventory', 'config' => ['page_size' => 10], 'params' => ['q' => 'a2-', 'status' => 'offline']]], [], false);
T::ok(count($p['widgets']['i']['rows']) === 1 && $p['widgets']['i']['rows'][0]['id'] === $F['a2'], 'inventory search and status filter run on the server');
$pr = dashboard_data($req(['inventory']), [], false, true);
T::ok(!array_filter($pr['widgets']['inventory']['rows'], fn($r) => $r['wan'] !== ''), 'presentation mode leaves WAN addresses out');
$fleet = dashboard_data($req(['fleet']), ['customer_id' => $C['Alpha']], false)['widgets']['fleet'];
T::ok($fleet['online'] === 1 && $fleet['offline'] === 1 && $fleet['total'] === 2, 'fleet status counts online and offline');
$k = dashboard_data([], ['customer_id' => $C['Bravo']], true)['kpis']['cards'];
T::ok($k['down']['value'] === '1' && $k['incidents']['value'] === '1', 'the summary cards follow the filter');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Map tiles (OpenStreetMap policy, 3.103.2)');
require_once TEST_ROOT . '/inc/dashboard/map_tiles.php';
$savedTiles = db()->query("SELECT name, value FROM settings WHERE name LIKE 'dashboard\\_map\\_%'")->fetchAll(PDO::FETCH_KEY_PAIR);
$setRaw = function (string $url, string $attr = '') {
    $q = db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)');
    $q->execute(['dashboard_map_tile_url', $url]);
    $q->execute(['dashboard_map_attribution', $attr]);
    dashboard_map_tiles(true);
};
$csp = function (): array {
    $out = shell_exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg('putenv("DB_NAME=' . getenv('DB_NAME') . '"); require "' . TEST_ROOT . '/inc/bootstrap_agent.php"; require "' . TEST_ROOT . '/inc/dashboard/map_tiles.php"; echo json_encode([dashboard_map_tile_csp_source(), dashboard_map_tile_connect_source()]);'));
    return json_decode((string)$out, true) ?: ['?', '?'];
};
$setRaw('');
$t = dashboard_map_tiles();
T::eq('https://tile.openstreetmap.org/{z}/{x}/{y}.png', $t['url'], 'the default is exactly the canonical OpenStreetMap URL (no {s} subdomains)');
T::eq('strict-origin-when-cross-origin', $t['referrer_policy'], 'OpenStreetMap gets the origin as Referer (its policy forbids suppressing it)');
T::eq(['https://tile.openstreetmap.org', 'https://tile.openstreetmap.org'], $csp(), 'the CSP allows exactly tile.openstreetmap.org for images and the block check, no wildcard');
foreach (['https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', 'https://a.tile.openstreetmap.org/{z}/{x}/{y}.png', 'http://tile.openstreetmap.org/{z}/{x}/{y}.png'] as $legacy) {
    $setRaw($legacy, 'whatever');
    T::ok(dashboard_map_tiles()['url'] === DASHBOARD_TILE_OSM && dashboard_map_tiles()['mode'] === 'osm', "a saved legacy OpenStreetMap URL ({$legacy}) is served as the canonical one");
}
$as('admin');
T::ok(dashboard_map_tiles_save('custom', 'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', 'x')['ok'] && db()->query("SELECT value FROM settings WHERE name = 'dashboard_map_tile_url'")->fetchColumn() === '',
      'saving the legacy URL stores the default instead');
T::ok(dashboard_map_tile_url_error('https://{s}.tiles.example.net/{z}/{x}/{y}.png') === null && dashboard_map_tile_url_error('/tiles/{z}/{x}/{y}.png') === null, 'https providers and self-hosted paths are accepted');
foreach (['http://tiles.example.net/{z}/{x}/{y}.png' => 'plain http', 'https://tiles.example.net/{z}/{x}.png' => 'no {y}', "https://x.example.net/{z}/{x}/{y}.png' onerror='a" => 'quotes',
          '//evil.example/{z}/{x}/{y}' => 'protocol-relative', 'javascript:alert(1)//{z}{x}{y}' => 'a script URL', 'https://*.example.net/{z}/{x}/{y}' => 'a wildcard host',
          'https://tiles.example.net/{z}/{x}/{y}.png?nocache=1' => 'a cache-busting query string'] as $u => $why) {
    T::ok(dashboard_map_tile_url_error($u) !== null, "a tile URL with {$why} is refused");
}
T::ok(!dashboard_map_tiles_save('custom', 'https://{s}.tiles.example.net/{z}/{x}/{y}.png', '')['ok'], 'a provider without attribution is refused');
T::ok(!dashboard_map_tiles_save('custom', 'https://{s}.tiles.example.net/{z}/{x}/{y}.png', '<a href=x>map</a>')['ok'], 'attribution is plain text');
T::ok(!dashboard_map_tiles_save('self', 'https://tiles.example.net/{z}/{x}/{y}.png', 'x')['ok'] && !dashboard_map_tiles_save('custom', '/tiles/{z}/{x}/{y}.png', 'x')['ok'], 'the mode must match the URL');
T::ok(dashboard_map_tiles_save('custom', 'https://{s}.tiles.example.net:8443/{z}/{x}/{y}.png', 'Tiles by Example')['ok'], 'a custom provider is saved');
$t = dashboard_map_tiles();
T::ok($t['mode'] === 'custom' && $t['referrer_policy'] === 'no-referrer', 'custom providers keep no-referrer (their privacy behaviour is unchanged)');
T::eq(['https://*.tiles.example.net:8443', ''], $csp(), 'the CSP allows that provider\'s origin only, and no connect-src (the block check is for OpenStreetMap)');
T::ok((bool)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'settings.dashboard_map_tiles' AND message LIKE '%tiles.example.net%' AND message NOT LIKE '%{z}%'")->fetchColumn(),
      'the change is audited with the host only (a URL path can hold an API key)');
T::ok(dashboard_map_tiles_save('self', '/tiles/{z}/{x}/{y}.png', 'Own tiles')['ok'] && dashboard_map_tiles()['mode'] === 'self' && $csp() === ['', ''], 'self-hosted tiles need no CSP addition');
T::ok(dashboard_map_tiles_save('disabled')['ok'] && dashboard_map_tiles()['mode'] === 'disabled' && $csp() === ['', ''], 'the map can be turned off: no tile host is allowed at all');
$m = dashboard_data([['id' => 'm', 'type' => 'map', 'config' => [], 'params' => []]], [], false)['widgets']['m'];
T::ok($m['tiles']['mode'] === 'disabled' && $m['settings_href'] === '/settings.php#map_tiles', 'the widget is told to list locations, and administrators get the settings link');
T::ok(dashboard_map_tiles_save('osm')['ok'] && dashboard_map_tiles()['mode'] === 'osm', 'reset to default');
$m = dashboard_data([['id' => 'm', 'type' => 'map', 'config' => [], 'params' => []]], [], false)['widgets']['m'];
T::ok($m['tiles']['url'] === DASHBOARD_TILE_OSM && $m['tiles']['attribution'] === '' && $m['tiles']['referrer_policy'] === 'strict-origin-when-cross-origin',
      'the widget gets the canonical URL and policy; the OpenStreetMap attribution is static in the script, not data');
$as('technician');
$m = dashboard_data([['id' => 'm', 'type' => 'map', 'config' => [], 'params' => []]], [], false)['widgets']['m'];
T::ok($m['settings_href'] === null, 'non-administrators get no provider settings link');
T::ok(dashboard_map_tiles_report('blocked') && dashboard_map_tile_settings()['dashboard_map_last_fail_reason'] === 'blocked' && !dashboard_map_tiles_report('<script>'),
      'browsers report what they saw (a fixed set of states only)');
$js = (string)file_get_contents(TEST_ROOT . '/assets/js/dashboard/map.js');
T::ok(!str_contains($js, "referrerPolicy: 'no-referrer'") && str_contains($js, "referrerPolicy: d.tiles.referrer_policy"), 'the map no longer hard-codes no-referrer');
T::ok(str_contains($js, 'https://www.openstreetmap.org/copyright') && str_contains($js, 'escapeText(d.tiles.attribution)'), 'OpenStreetMap attribution links to the copyright page; custom attribution is escaped');
T::ok(str_contains($js, 'updateWhenIdle: true') && !preg_match('/L\.map\([^)]*\)\.setView/', $js), 'tiles load when the view is idle, and no placeholder view is set before the real one');
$hdr = (string)file_get_contents(TEST_ROOT . '/inc/header.php');
T::ok(!str_contains($hdr, '*.tile.openstreetmap.org'), 'the old *.tile.openstreetmap.org wildcard is gone from the CSP');
db()->exec("DELETE FROM settings WHERE name LIKE 'dashboard\\_map\\_%'");
foreach ($savedTiles as $k => $v) {
    db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
}
dashboard_map_tiles(true);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Endpoints');
$post = fn($script, $role, $body) => call_endpoint($script, ['session' => $role ? $U[$role] : null, 'body' => $body, 'headers' => ['Content-Type' => 'application/json']]);
$r = $post('api/dashboard_data.php', null, ['csrf' => str_repeat('d', 64), 'widgets' => []]);
T::eq(401, $r['status'], 'data needs a session');
$r = $post('api/dashboard_data.php', 'readonly', ['csrf' => 'wrong', 'widgets' => []]);
T::eq(400, $r['status'], 'data needs a CSRF token');
$r = $post('api/dashboard_data.php', 'technician', ['csrf' => str_repeat('d', 64), 'widgets' => [['id' => 'i', 'type' => 'inventory']], 'filters' => ['customer_id' => $C['Bravo']], 'kpis' => true]);
T::ok($r['status'] === 200 && $r['json']['ok'] && $r['json']['filter_errors'] && !in_array($F['b1'], array_column($r['json']['widgets']['i']['rows'], 'id'), true),
      'the data endpoint drops an out-of-scope filter and says so');
$r = $post('api/dashboard_layouts.php', 'technician', ['csrf' => str_repeat('d', 64), 'action' => 'template_create', 'name' => '__dt nope', 'layout' => dashboard_default_layout()]);
T::eq(403, $r['status'], 'technicians cannot manage templates');
$r = $post('api/dashboard_layouts.php', 'readonly', ['csrf' => str_repeat('d', 64), 'action' => 'save', 'id' => $LID, 'revision' => 1, 'layout' => dashboard_default_layout()]);
T::ok($r['status'] === 422 && !$r['json']['ok'], 'saving another user\'s layout through the endpoint fails');
$r = $post('api/dashboard_layouts.php', 'readonly', ['csrf' => str_repeat('d', 64), 'action' => 'create', 'name' => 'RO', 'layout' => ['lg' => [['id' => 'f', 'type' => 'fleet', 'x' => 0, 'y' => 0, 'w' => 4, 'h' => 3]]]]);
T::ok($r['status'] === 200 && $r['json']['ok'], 'read-only users keep their own layouts');
$r = $post('api/dashboard_layouts.php', 'readonly', ['csrf' => str_repeat('d', 64), 'action' => 'favorite', 'firewall_id' => $F['b1'], 'on' => true]);
T::ok($r['json']['ok'], 'favourites can be set for a firewall in view');
$r = $post('api/dashboard_layouts.php', 'technician', ['csrf' => str_repeat('d', 64), 'action' => 'favorite', 'firewall_id' => $F['b1'], 'on' => true]);
T::ok(!$r['json']['ok'], 'but not for one outside the user\'s scope');
$r = $post('api/dashboard_action.php', 'readonly', ['csrf' => str_repeat('d', 64), 'action' => 'acknowledge', 'incident_id' => $INC]);
T::ok($r['status'] === 403 || ($r['status'] === 302), 'read-only users cannot acknowledge');
$r = $post('api/dashboard_action.php', 'technician', ['csrf' => str_repeat('d', 64), 'action' => 'acknowledge', 'incident_id' => $INC]);
T::eq(404, $r['status'], 'a technician cannot acknowledge an incident outside their scope');
$r = $post('api/dashboard_action.php', 'admin', ['csrf' => str_repeat('d', 64), 'action' => 'acknowledge', 'incident_id' => $INC]);
T::ok($r['json']['ok'] && db()->query("SELECT status FROM alert_incidents WHERE id = {$INC}")->fetchColumn() === 'acknowledged', 'an administrator acknowledges from the dashboard');

// 3.148.0: a drift row opens that firewall's comparison, not its overview, and can be dismissed from the dashboard.
T::group('Drift: link to the comparison, and Dismiss');
foreach (['a1', 'b1'] as $n) {
    db()->prepare("INSERT INTO config_drift (firewall_id, baseline_id, status, change_count, first_detected_at, last_checked_at) VALUES (?, 1, 'drifted', 3, NOW(), NOW())")->execute([$F[$n]]);
}
$driftRow = fn(array $rows) => array_values(array_filter($rows, fn($r) => $r['key'] === 'cond:drift'))[0] ?? null;
$as('admin');
$att = dashboard_data($req(['attention']), [], false)['widgets']['attention'];
$dr = $driftRow($att['rows']);
$kids = array_column($dr['children'] ?? [], null, 'firewall_id');
T::ok($dr && isset($kids[$F['a1']], $kids[$F['b1']]) && $kids[$F['a1']]['href'] === '/config_drift.php?firewall=' . $F['a1'] && $kids[$F['b1']]['dismiss'] === 'drift',
      'several drifted firewalls: each opens its own drift comparison and can be dismissed');
T::ok(($att['can_dismiss']['drift'] ?? null) === true, 'an administrator may dismiss drift');
$as('technician');
$att = dashboard_data($req(['attention']), [], false)['widgets']['attention'];
$dr = $driftRow($att['rows']);
T::ok($dr && $dr['firewall_id'] === $F['a1'] && $dr['href'] === '/config_drift.php?firewall=' . $F['a1'] && $dr['dismiss'] === 'drift' && !$dr['children'],
      'one drifted firewall in view: the row opens its comparison (not firewall_details.php) and offers Dismiss');
$as('readonly');
T::ok((dashboard_data($req(['attention']), [], false)['widgets']['attention']['can_dismiss']['drift'] ?? null) === false, 'a read-only user is not offered Dismiss');
$r = $post('api/dashboard_action.php', 'readonly', ['csrf' => str_repeat('d', 64), 'action' => 'drift_acknowledge', 'firewall_id' => $F['a1']]);
T::ok(in_array($r['status'], [302, 403], true), 'and cannot dismiss through the endpoint');
$r = $post('api/dashboard_action.php', 'technician', ['csrf' => str_repeat('d', 64), 'action' => 'drift_acknowledge', 'firewall_id' => $F['b1']]);
T::ok($r['status'] === 404 && db()->query("SELECT acknowledged_at FROM config_drift WHERE firewall_id = {$F['b1']}")->fetchColumn() === null,
      'a technician cannot dismiss drift on a firewall outside their scope');
$r = $post('api/dashboard_action.php', 'technician', ['csrf' => 'wrong', 'action' => 'drift_acknowledge', 'firewall_id' => $F['a1']]);
T::eq(400, $r['status'], 'Dismiss needs the CSRF token');
$r = $post('api/dashboard_action.php', 'technician', ['csrf' => str_repeat('d', 64), 'action' => 'drift_acknowledge', 'firewall_id' => $F['a1']]);
$ack = db()->query("SELECT status, acknowledged_at, acknowledged_note, baseline_id FROM config_drift WHERE firewall_id = {$F['a1']}")->fetch(PDO::FETCH_ASSOC);
T::ok($r['json']['ok'] && $ack['acknowledged_at'] !== null && $ack['status'] === 'drifted' && (int)$ack['baseline_id'] === 1 && $ack['acknowledged_note'] === 'Dismissed from the dashboard',
      'Dismiss acknowledges the drift; the finding and the baseline are unchanged');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'drift.acknowledge' AND firewall_id = {$F['a1']}")->fetchColumn(), 'and it is audited');
$as('technician');
T::eq(null, $driftRow(dashboard_data($req(['attention']), [], false)['widgets']['attention']['rows']), 'the drift row is gone from the technician\'s Needs attention');
// Cross a timestamp boundary deterministically so a repeated UPDATE cannot look like a no-op.
db()->exec("UPDATE config_drift SET acknowledged_at = '2026-01-01 00:00:00' WHERE firewall_id = {$F['a1']}");
$r = $post('api/dashboard_action.php', 'technician', ['csrf' => str_repeat('d', 64), 'action' => 'drift_acknowledge', 'firewall_id' => $F['a1']]);
T::ok(!$r['json']['ok'] && str_contains($r['json']['error'], 'not currently drifted'), 'dismissing twice says there is nothing to dismiss');
T::eq('2026-01-01 00:00:00', db()->query("SELECT acknowledged_at FROM config_drift WHERE firewall_id = {$F['a1']}")->fetchColumn(), 'repeat dismissal preserves the original acknowledgement time');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'drift.acknowledge' AND firewall_id = {$F['a1']}")->fetchColumn(), 'repeat dismissal does not duplicate the audit event');
$wjs = (string)file_get_contents(TEST_ROOT . '/assets/js/dashboard/widgets.js');
T::ok(str_contains($wjs, "'/config_drift.php?firewall=' + encodeURIComponent(r.id)") && str_contains($wjs, 'ctx.dash.dismiss(x.dismiss, x.firewall_id'),
      'the inventory Drift badge opens the firewall\'s comparison, and the attention widget wires Dismiss');
T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/assets/js/dashboard/core.js'), "action: 'drift_acknowledge'"), 'Dismiss posts drift_acknowledge');

$page = call_endpoint('dashboard.php', ['method' => 'GET', 'session' => $U['technician']]);
T::ok($page['status'] === 200 && !preg_match('/(Warning|Notice|Fatal error|Deprecated):/', $page['body']) && str_contains($page['body'], 'id="dashBoot"'), 'the dashboard renders without PHP warnings');
T::ok(!str_contains($page['body'], 'dashboard_templates.php'), 'technicians do not see the template administration link');
T::ok(!str_contains($page['body'], '"server_health"'), 'the boot data does not offer widgets above the role');
$tpl = call_endpoint('dashboard_templates.php', ['method' => 'GET', 'session' => $U['technician']]);
T::ok($tpl['status'] !== 200 || !str_contains($tpl['body'], 'New template'), 'the template page is administrators only');

function collect_contains(array $rows, string $text): bool
{
    foreach ($rows as $r) {
        if (str_contains((string)($r['text'] ?? ''), $text)) { return true; }
        foreach ($r['children'] ?? [] as $c) { if (str_contains((string)($c['text'] ?? ''), $text)) { return true; } }
    }
    return false;
}

// 3.143.1: an update waiting shows in the OS version cell, which is never dropped to fit (the Updates column often
// was), or by the name when there is no version column.
$wjs2 = (string)file_get_contents(TEST_ROOT . '/assets/js/dashboard/widgets.js');
T::ok(preg_match("/version: \{ label: 'OS version'[\s\S]{0,300}updateMark\(r\)/", $wjs2) === 1, 'dashboard: the OS version cell carries the update mark');
T::ok(str_contains($wjs2, "ctx.state.cols.indexOf('version') < 0") && str_contains($wjs2, 'st.cols = cols;'), 'dashboard: without a version column the mark goes by the firewall name');
T::ok(preg_match("/var INV_DROP_ORDER = \[[^\]]*'version'/", $wjs2) !== 1, 'dashboard: the OS version column is never dropped to fit');
T::ok(preg_match("/function updateMark\(r\) \{\s*if \(!r\.updates\) \{ return null; \}/", $wjs2) === 1, 'dashboard: no mark without an update');

// 3.152.2: the same for a pending reboot, which was only in the Updates column.
T::ok(preg_match("/version: \{ label: 'OS version'[\s\S]{0,300}rebootMark\(r\)/", $wjs2) === 1, 'dashboard: the OS version cell carries the reboot mark');
T::ok(preg_match("/indexOf\('version'\) < 0\) \{ \[updateMark\(r\), rebootMark\(r\)\]/", $wjs2) === 1, 'dashboard: without a version column the reboot mark goes by the firewall name');
T::ok(preg_match("/function rebootMark\(r\) \{\s*if \(!r\.reboot\) \{ return null; \}/", $wjs2) === 1, 'dashboard: no reboot mark without a pending reboot');
require_once TEST_ROOT . '/inc/dashboard/attention_conditions.php';
$rb = dashboard_attention_conditions([['id' => 1, 'hostname' => 'rb', 'customer_name' => '', 'live' => 'online', 'seen' => null, 'gw_down' => 0, 'vpn_monitored_down' => 0,
    'last_backup_status' => 'ok', 'drift' => false, 'reboot_required' => 1, 'updates_available' => 0]], fn($id) => "/f?id={$id}");
T::eq([['warning', 'Reboot needed to finish an update', 'rb']], array_map(fn($r) => [$r['severity'], $r['text'], $r['firewall']], $rb), 'Needs attention: a pending reboot is a warning, not information');

// 3.144.1: Last seen is never dropped to fit. (3.144.2: the "checked" line under the OS version was removed on request.)
T::ok(!str_contains($wjs2, 'r.update_checked'), 'dashboard: no last-update-check line under the OS version');
T::ok(preg_match("/var INV_DROP_ORDER = \[[^\]]*'seen'/", $wjs2) !== 1, 'dashboard: Last seen is never dropped to fit');

exit(T::summary());
