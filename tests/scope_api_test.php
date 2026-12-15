<?php
/**
 * Customer scopes hold on the API endpoints and pages that take a firewall,
 * backup or command id, and manager-internal actions cannot be queued from the
 * web.
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test_scopeapi && DB_NAME=opnsense_fw_test_scopeapi php tests/scope_api_test.php
 *
 * Before this suite, a technician limited to Acme could queue diagnostics,
 * updates, backups and wake-ups on Birch's firewalls, read their graphs and AI
 * settings, download any backup (any role could: requireLogin only), cancel
 * Birch's commands, rename Birch's firewall, and queue the catalogue action
 * that installs a caller-supplied SSH key as root.
 *
 * Nothing here reaches a firewall or this host: the fixture firewalls have
 * explicit ids with no SSH key on disk, so the endpoints that would SSH stop
 * at "SSH key not found" even when allowed; the tunnel actions that kill
 * processes or reload nginx are checked from their source, never run.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/scope.php';

$made = ['users' => [], 'customers' => [], 'firewalls' => [], 'files' => []];
register_shutdown_function(function () use (&$made) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    foreach (['firewall_commands', 'backups', 'ssh_access_sessions', 'firewall_latency', 'firewall_agent_pings',
              'bandwidth_tests', 'firewall_ai_settings', 'request_queue', 'firewall_tags', 'enrollment_keys'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $made['firewalls']);
    }
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    foreach ($made['files'] as $f) { @unlink($f); }
});

$csrf = str_repeat('d', 64);
function user(string $role): array {
    global $made, $csrf;
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, "x", ?, 1, ?)')
        ->execute(['__scopeapi_' . $role . bin2hex(random_bytes(3)), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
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
    // An explicit, high id: no /etc/opnmgr/keys/id_firewall_<id> can exist for
    // it, so nothing in this suite can open an SSH connection.
    do { $id = random_int(900000000, 999999999); } while (file_exists("/etc/opnmgr/keys/id_firewall_{$id}") || file_exists(TEST_ROOT . "/keys/id_firewall_{$id}"));
    db()->prepare('INSERT INTO firewalls (id, hostname, ip_address, hardware_id, status, customer_id, platform_family, platform_verified_at, updates_available, last_checkin)
                   VALUES (?, ?, "198.51.100.70", ?, "online", ?, "opnsense", NOW(), 1, NOW())')->execute([$id, $host, md5($host . random_bytes(4)), $customer]);
    return $made['firewalls'][] = $id;
}
function backup_file(int $fw, string $content): int {
    global $made;
    $path = tempnam(sys_get_temp_dir(), 'scopeapi');
    file_put_contents($path, $content);
    $made['files'][] = $path;
    db()->prepare("INSERT INTO backups (firewall_id, backup_file, storage_path, backup_type, created_at, file_size) VALUES (?, ?, ?, 'manual', NOW(), ?)")
        ->execute([$fw, basename($path), $path, strlen($content)]);
    return (int)db()->lastInsertId();
}
function command(int $fw): int {
    db()->prepare("INSERT INTO firewall_commands (firewall_id, command, description, status, created_at) VALUES (?, 'true', '__scopeapi__', 'pending', NOW())")->execute([$fw]);
    return (int)db()->lastInsertId();
}

/** A request with the CSRF token in every place an endpoint looks for it. */
function req(string $script, array $session, array $fields = [], string $method = 'POST', array $get = []): array {
    global $csrf;
    $opt = ['method' => $method, 'session' => $session, 'get' => $get, 'headers' => ['X-CSRF-Token' => $csrf, 'Accept' => 'application/json']];
    if ($method === 'POST') {
        $fields += ['csrf' => $csrf, 'csrf_token' => $csrf];
        $opt['post'] = $fields;
        $opt['body'] = json_encode($fields);
    }
    return call_endpoint($script, $opt);
}

$acme  = customer('__scopeapi_Acme__');
$birch = customer('__scopeapi_Birch__');
$fwA = firewall('__scopeapi_fw_acme__', $acme);
$fwB = firewall('__scopeapi_fw_birch__', $birch);

$admin    = user('admin');
$tech     = user('technician');
$readonly = user('readonly');
scope_set_customers($tech['user_id'], [$acme]);

// --- 1. Manager-internal catalogue actions --------------------------------
T::group('ssh_key_deploy is internal-only');
$pub = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl attacker@example';
$queuedKeys = fn(int $fw) => (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fw} AND (action = 'ssh_key_deploy' OR command LIKE '%authorized_keys%')")->fetchColumn();
foreach (['technician' => $tech, 'admin' => $admin] as $label => $who) {
    $r = req('api/queue_action.php', $who, ['firewall_id' => $fwA, 'action' => 'ssh_key_deploy', 'parameters' => ['public_key' => $pub]]);
    T::ok($r['status'] >= 400 && empty($r['json']['success']), "queue_action refuses ssh_key_deploy for a {$label} (HTTP {$r['status']})");
}
T::eq(0, $queuedKeys($fwA), 'and nothing that installs a key was queued');
$r = req('api/queue_action.php', $tech, [], 'GET');
T::ok(isset($r['json']['actions']['service_restart']) && !isset($r['json']['actions']['ssh_key_deploy']), 'the published catalogue leaves it out');
require_once TEST_ROOT . '/inc/agent_commands.php';
T::ok(function_exists('agent_action_is_internal') && agent_action_is_internal('ssh_key_deploy') && !agent_action_is_internal('service_restart'),
    'the catalogue marks it internal');
T::ok(build_structured_command('ssh_key_deploy', ['public_key' => $pub])['ok'], "the manager's own scripts can still build it");

// --- 2. Backups -----------------------------------------------------------
T::group('Backup download');
$bA = backup_file($fwA, '<opnsense><acme/></opnsense>');
$bB = backup_file($fwB, '<opnsense><birch/></opnsense>');
$dl = fn(array $who, int $id) => req('api/download_backup.php', $who, [], 'GET', ['id' => $id]);
$r = $dl($readonly, $bA);
T::ok($r['status'] === 403 && !str_contains($r['body'], '<acme/>'), "a read-only user cannot download a backup (HTTP {$r['status']})");
$r = $dl($tech, $bB);
$unknown = $dl($tech, 2147483000);
T::ok($r['status'] === 404 && !str_contains($r['body'], '<birch/>'), "a technician scoped to Acme gets 404 for Birch's backup (HTTP {$r['status']})");
T::ok($r['status'] === $unknown['status'] && $r['body'] === $unknown['body'], 'identical to a backup that does not exist');
$r = $dl($tech, $bA);
T::ok($r['status'] === 200 && str_contains($r['body'], '<acme/>'), "and can download Acme's (HTTP {$r['status']})");
$r = $dl($admin, $bB);
T::ok($r['status'] === 200 && str_contains($r['body'], '<birch/>'), "an admin still downloads any backup (HTTP {$r['status']})");

// --- 3. Firewall-id endpoints ----------------------------------------------
// [script, method, id field, extra fields, where the id goes]
$endpoints = [
    ['api/queue_action.php',        'POST', 'firewall_id', ['action' => 'gateway_status', 'parameters' => []]],
    ['api/network_diagnostic.php',  'POST', 'firewall_id', ['command_type' => 'ping', 'target' => '192.0.2.1']],
    ['api/run_diagnostic.php',      'POST', 'firewall_id', ['tool' => 'ping', 'params' => ['host' => '192.0.2.1']]],
    ['api/trigger_update.php',      'POST', 'firewall_id', []],
    ['api/update_firewall.php',     'POST', 'firewall_id', ['update_type' => 'full']],
    ['api/create_backup.php',       'POST', 'firewall_id', []],
    ['api/wake_agent.php',          'POST', 'firewall_id', []],
    ['api/wake_firewall.php',       'POST', 'firewall_id', []],
    ['api/repair_agent_ssh.php',    'POST', 'firewall_id', []],
    ['api/run_bandwidth_test.php',  'POST', 'firewall_id', []],
    ['api/trigger_speedtest.php',   'POST', 'firewall_id', [], 'get'],
    ['api/remove_reverse_proxy.php', 'POST', 'firewall_id', []],
    ['api/manage_ssh_keys.php',     'POST', 'firewall_id', ['action' => 'regenerate']],
    ['api/manage_ssh_keys.php',     'GET',  'firewall_id', []],
    ['api/save_ai_settings.php',    'POST', 'firewall_id', ['scan_frequency' => 'weekly']],
    ['api/enrollment_key.php',      'POST', 'firewall_id', []],
    ['api/quickconnect_check.php',  'POST', 'firewall_id', []],
    ['api/get_ai_reports.php',      'GET',  'firewall_id', []],
    ['api/get_ai_settings.php',     'GET',  'firewall_id', []],
    ['api/get_backups.php',         'GET',  'firewall_id', []],
    ['api/get_system_stats.php',    'GET',  'firewall_id', []],
    ['api/get_traffic_stats.php',   'GET',  'firewall_id', []],
    ['api/get_latency.php',         'GET',  'firewall_id', []],
    ['api/get_latency_data.php',    'GET',  'firewall_id', []],
    ['api/get_latency_stats.php',   'GET',  'firewall_id', []],
    ['api/get_ping_data.php',       'GET',  'firewall_id', []],
    ['api/get_speedtest.php',       'GET',  'firewall_id', []],
    ['api/get_speedtest_data.php',  'GET',  'firewall_id', []],
    ['api/get_speedtest_results.php', 'GET', 'firewall_id', []],
    ['api/get_bandwidth_history.php', 'GET', 'firewall_id', []],
    ['api/bandwidth_graph.php',     'GET',  'id', []],
    ['api/proxy_redirect.php',      'GET',  'id', []],
    ['api/queue_management.php',    'GET',  'firewall_id', [], 'get', ['action' => 'get_queue_status']],
    ['api/queue_management.php',    'GET',  'firewall_id', [], 'get', ['action' => 'get_failed_requests']],
    ['system_status.php',           'GET',  'firewall_id', []],
    ['firewall_view.php',           'GET',  'id', []],
    ['firewall_connect.php',        'GET',  'id', []],
    ['network_tools.php',           'GET',  'firewall_id', []],
    ['proxy.php',                   'GET',  'fw_id', [], 'get', [], false],
];
T::group('A technician scoped to Acme gets 404 for Birch, and is let through for Acme');
foreach ($endpoints as $e) {
    [$script, $method, $key, $extra] = $e;
    $inGet  = ($e[4] ?? '') === 'get' || $method === 'GET';
    $query  = $e[5] ?? [];
    $tryA   = $e[6] ?? true;
    $call = function (int $fw) use ($script, $method, $key, $extra, $inGet, $query, $tech) {
        return $inGet
            ? req($script, $tech, $method === 'POST' ? $extra : [], $method, $query + [$key => $fw] + ($method === 'GET' ? $extra : []))
            : req($script, $tech, [$key => $fw] + $extra, $method, $query);
    };
    $label = $script . ($query ? '?' . http_build_query($query) : '') . " ({$method})";
    // proxy.php relays through http://localhost/api/request_queue.php once it
    // accepts a firewall. Only call it when the scope check provably comes
    // first, so this suite never sends a request to a real web server.
    if ($script === 'proxy.php') {
        $p = (string)file_get_contents(TEST_ROOT . '/proxy.php');
        $guard = strpos($p, 'require_firewall_scope(');
        if ($guard === false || $guard > strpos($p, 'curl_init(')) {
            T::ok(false, "{$label}: no scope check before the request is relayed");
            continue;
        }
    }
    $rB = $call($fwB);
    T::ok($rB['status'] === 404, "{$label}: Birch refused with 404 (HTTP {$rB['status']})");
    if ($tryA) {
        $rA = $call($fwA);
        T::ok($rA['status'] !== 404 && !str_contains($rA['body'], 'Firewall not found'), "{$label}: Acme allowed (HTTP {$rA['status']})");
    }
}

T::group('Writes did not reach Birch');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fwB}")->fetchColumn(), 'no command was queued on Birch');
T::eq(0, (int)db()->query("SELECT wake_agent FROM firewalls WHERE id = {$fwB}")->fetchColumn(), "Birch's agent was not woken");
T::ok((int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fwA}")->fetchColumn() > 0, 'while Acme received its commands');
$scopeDenied = (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.scope_denied' AND firewall_id = {$fwB}")->fetchColumn();
T::ok($scopeDenied > 0, 'the refusals are audited');

T::group('Commands and edits by id');
$cB = command($fwB);
$cA = command($fwA);
$r = req('api/cancel_command.php', $tech, ['command_id' => $cB]);
$unknown = req('api/cancel_command.php', $tech, ['command_id' => 2147483000]);
T::ok($r['status'] === 404 && $r['body'] === $unknown['body'], "cancel_command: Birch's command looks unknown (HTTP {$r['status']})");
T::eq('pending', db()->query("SELECT status FROM firewall_commands WHERE id = {$cB}")->fetchColumn(), 'and stays pending');
$r = req('api/cancel_command.php', $tech, ['command_id' => $cA]);
T::eq('cancelled', db()->query("SELECT status FROM firewall_commands WHERE id = {$cA}")->fetchColumn(), "Acme's command can be cancelled");

req('firewall_view.php', $tech, ['edit_firewall' => 1, 'firewall_id' => $fwB, 'hostname' => '__scopeapi_renamed__', 'ip_address' => '198.51.100.71', 'wan_ip' => '', 'customer_name' => ''], 'POST', ['id' => $fwA]);
T::eq('__scopeapi_fw_birch__', db()->query("SELECT hostname FROM firewalls WHERE id = {$fwB}")->fetchColumn(), "firewall_view.php will not rename Birch's firewall");

$r = req('get_customer.php', $tech, [], 'GET', ['id' => $birch]);
T::ok($r['status'] === 404 && !str_contains($r['body'], '__scopeapi_Birch__'), "get_customer.php hides Birch (HTTP {$r['status']})");
$r = req('get_customer.php', $tech, [], 'GET', ['id' => $acme]);
T::ok(str_contains($r['body'], '__scopeapi_Acme__'), 'and returns Acme');

T::group('Lists are filtered');
$r = req('api/get_firewalls.php', $tech, [], 'GET');
$ids = array_map(fn($f) => (int)$f['id'], $r['json']['firewalls'] ?? []);
T::ok(in_array($fwA, $ids, true) && !in_array($fwB, $ids, true), 'api/get_firewalls.php lists Acme only');
$r = req('api/get_firewalls.php', $admin, [], 'GET');
$ids = array_map(fn($f) => (int)$f['id'], $r['json']['firewalls'] ?? []);
T::ok(in_array($fwA, $ids, true) && in_array($fwB, $ids, true), 'an admin sees both');
$r = req('network_tools.php', $tech, [], 'GET');
T::ok(str_contains($r['body'], 'value="' . $fwA . '"') && !str_contains($r['body'], 'value="' . $fwB . '"'), "network_tools.php's firewall list is Acme only");
$r = req('firewall_view.php', $tech, [], 'GET', ['id' => $fwA]);
T::ok(str_contains($r['body'], '__scopeapi_Acme__') && !str_contains($r['body'], '__scopeapi_Birch__'), "firewall_view.php's customer list is Acme only");

foreach ([$fwA, $fwB] as $fw) {
    db()->prepare("INSERT INTO ssh_access_sessions (firewall_id, source_ip, tunnel_port, status, created_at) VALUES (?, '127.0.0.1', 0, 'closed', NOW())")->execute([$fw]);
}
$r = req('api/tunnel_management.php', $tech, [], 'GET', ['action' => 'list']);
$ids = array_map(fn($t) => (int)$t['firewall_id'], $r['json']['tunnels'] ?? []);
T::ok(in_array($fwA, $ids, true) && !in_array($fwB, $ids, true), 'api/tunnel_management.php?action=list shows Acme sessions only');

db()->exec("UPDATE firewalls SET speedtest_interval_hours = 1 WHERE id IN ({$fwA}, {$fwB})");
db()->exec("DELETE FROM firewall_commands WHERE firewall_id IN ({$fwA}, {$fwB})");
req('api/schedule_speedtest.php', $tech, [], 'GET');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fwB}")->fetchColumn(), 'api/schedule_speedtest.php from the web does not queue on Birch');
T::ok((int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fwA}")->fetchColumn() > 0, 'but does on Acme');

T::group('Fleet-wide tunnel actions (source checks: they kill processes and reload nginx)');
$src = fn(string $f) => (string)@file_get_contents(TEST_ROOT . '/' . $f);
$tm = $src('api/tunnel_management.php');
T::ok(preg_match("/\\\$action === 'reset_all' && !isAdmin\\(\\)/", $tm) === 1 && strpos($tm, "!isAdmin()") < strpos($tm, 'switch ($action)'),
    'tunnel_management.php: reset_all is admin-only, before dispatch');
T::ok(str_contains($tm, "scope_firewall_denied((int)\$session['firewall_id'])") && strpos($tm, 'scope_firewall_denied') < strpos($tm, 'kill-tunnel " . escapeshellarg($pid))'),
    'tunnel_management.php: kill_tunnel checks the session scope before killing anything');
$tr = $src('api/tunnel_reset.php');
T::ok(str_contains($tr, 'scope_customer_ids() !== null') && preg_match("/\\\$action === 'reset_all' && !isAdmin\\(\\)/", $tr) === 1
    && strpos($tr, 'scope_customer_ids() !== null') < strpos($tr, 'switch ($action)'),
    'tunnel_reset.php: scoped users refused, reset_all admin-only, before dispatch');
T::ok(!file_exists(TEST_ROOT . '/api/ssh_tunnel.php'), 'the unused legacy api/ssh_tunnel.php (GET start/stop, any firewall) is gone');

T::group('Bounded queries and state-changing GETs');
db()->prepare('INSERT INTO firewall_latency (firewall_id, latency_ms, measured_at) VALUES (?, 5, DATE_SUB(NOW(), INTERVAL 200 DAY))')->execute([$fwA]);
$r = req('api/get_latency.php', $admin, [], 'GET', ['firewall_id' => $fwA, 'days' => 100000]);
T::eq(0, (int)($r['json']['count'] ?? count($r['json']['data'] ?? [])), 'get_latency.php caps days at 90');
db()->prepare('INSERT INTO firewall_agent_pings (firewall_id, latency_ms, created_at) VALUES (?, 5, DATE_SUB(NOW(), INTERVAL 200 DAY))')->execute([$fwA]);
$r = req('api/get_ping_data.php', $admin, [], 'GET', ['firewall_id' => $fwA, 'days' => 100000]);
T::ok(($r['json']['data_points'] ?? -1) === 0 && ($r['json']['days'] ?? 0) === 90, 'get_ping_data.php caps days at 90');
$r = req('api/queue_management.php', $admin, [], 'GET', ['action' => 'clear_completed_requests', 'firewall_id' => $fwA]);
T::eq(405, $r['status'], 'queue_management.php: clear_completed_requests over GET is refused');
$r = req('api/queue_management.php', $admin, [], 'GET', ['action' => 'cleanup_old_requests']);
T::eq(405, $r['status'], 'queue_management.php: cleanup_old_requests over GET is refused');
$r = call_endpoint('api/queue_management.php', ['method' => 'POST', 'session' => $admin, 'get' => ['action' => 'clear_completed_requests', 'firewall_id' => $fwA]]);
T::eq(403, $r['status'], 'and over POST without a CSRF token');
$r = req('api/queue_management.php', $admin, ['firewall_id' => $fwA], 'POST', ['action' => 'clear_completed_requests']);
T::ok($r['status'] === 200 && !empty($r['json']['success']), 'and works over POST with one');
T::ok(str_contains($src('api/queue_management.php'), "max(1, min((int)(\$_GET['limit'] ?? 50), 200))"), 'get_failed_requests caps limit at 200');

exit(T::summary());
