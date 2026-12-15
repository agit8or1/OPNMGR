<?php
/**
 * Public API area gaps (docs/COVERAGE_GAPS.md, "public API"): the Agit8or Connect outbound address policy
 * (connect_http() through lib/agit8or-connect Addresses, exercised only the way OPNManager uses it), the Connect front
 * controller connect/index.php, the Quick Connect callback page, the legacy update distribution endpoints
 * api/updates/check.php and api/updates/download.php, and edges of the public REST API library inc/public_api.php
 * (token cap, revocation, filter validation, rate-limit setting).
 *
 * No network: connect_http() is only given addresses its policy refuses before any connection, and every endpoint is
 * run through tests/runner.php. lib/agit8or-connect is used, never modified.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_covint && DB_NAME=opnsense_fw_test_covint php tests/inc_connect_public_api_test.php
 */

putenv('OPNMGR_MASTER_KEY=' . base64_encode(random_bytes(32)));
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/connect/core.php';
require_once TEST_ROOT . '/inc/public_api.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "refusing: not a test database\n");
    exit(2);
}

$made = ['users' => [], 'versions' => [], 'settings' => []];
$changeLogMax = (int)db()->query('SELECT COALESCE(MAX(id), 0) FROM change_log')->fetchColumn();
register_shutdown_function(function () use (&$made, $changeLogMax) {
    try {
        foreach ($made['versions'] as $id) { db()->prepare('DELETE FROM platform_versions WHERE id = ?')->execute([$id]); }
        foreach ($made['users'] as $id) {
            db()->prepare('DELETE FROM api_tokens WHERE user_id = ?')->execute([$id]);
            db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
        }
        db()->prepare('DELETE FROM change_log WHERE id > ?')->execute([$changeLogMax]);
        foreach ($made['settings'] as $name => $old) {
            db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
            if ($old !== null) { db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$name, $old]); }
        }
    } catch (Throwable $e) {
        fwrite(STDERR, 'cleanup: ' . $e->getMessage() . "\n");
    }
});
$csrf = str_repeat('f', 64);
function ccp_setting(string $name, ?string $value): void {
    global $made;
    if (!array_key_exists($name, $made['settings'])) {
        $s = db()->prepare('SELECT value FROM settings WHERE name = ?'); $s->execute([$name]);
        $v = $s->fetchColumn();
        $made['settings'][$name] = $v === false ? null : (string)$v;
    }
    db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
    if ($value !== null) { db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$name, $value]); }
}
function ccp_user(string $role): array {
    global $made, $csrf;
    $name = '__ccp_' . $role . bin2hex(random_bytes(3));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, ?, ?, 1, ?)')
        ->execute([$name, password_hash('ccp ' . $name, PASSWORD_DEFAULT), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf,
            'created_at' => time(), 'initiated' => true, 'user_agent' => ''];
}
$admin = ccp_user('admin');
$tech  = ccp_user('technician');
$ro    = ccp_user('readonly');

// =================================================================================================================
T::group('connect_http(): outbound address policy (Addresses), refused before any connection');
unset($GLOBALS['CONNECT_TEST_TRANSPORT']);
$refused = [
    'https://127.0.0.1/x'                 => ['127.0.0.1', 'loopback'],
    'https://[::1]/x'                     => ['::1', 'loopback'],
    'https://[::ffff:127.0.0.1]/x'        => ['127.0.0.1', 'loopback'],       // IPv4-mapped: classified by the IPv4 it carries
    'https://169.254.169.254/latest'      => ['169.254.169.254', 'metadata'],
    'https://[64:ff9b::a9fe:a9fe]/latest' => ['64:ff9b::a9fe:a9fe', 'metadata'], // NAT64 of 169.254.169.254
    'https://[fd00:ec2::254]/x'           => ['fd00:ec2::254', 'metadata'],
    'https://0.0.0.0/x'                   => ['0.0.0.0', 'unspecified'],
    'https://224.0.0.1/x'                 => ['224.0.0.1', 'multicast'],
    'https://240.0.0.1/x'                 => ['240.0.0.1', 'reserved'],
    'https://[fe80::1]/x'                 => ['fe80::1', 'link_local'],
    'https://10.20.30.40/x'               => ['10.20.30.40', 'private'],
    'https://[fd12:3456::1]/x'            => ['fd12:3456::1', 'private'],
    'https://100.64.0.9/x'                => ['100.64.0.9', 'private'],
];
foreach ($refused as $url => [$ip, $cat]) {
    $t0 = microtime(true);
    $r = connect_http('POST', $url, [], '{}');
    T::ok(!$r['ok'] && !$r['sent'] && $r['error'] === "destination address refused ({$cat})" && $r['ip'] === $ip && microtime(true) - $t0 < 2,
        "{$url}: refused as {$cat}" . ($r['error'] !== "destination address refused ({$cat})" ? " (got '{$r['error']}', ip '{$r['ip']}')" : ''));
}
foreach (['https://127.0.0.1/x' => 'loopback', 'https://169.254.169.254/x' => 'metadata', 'https://[::ffff:169.254.169.254]/x' => 'metadata'] as $url => $cat) {
    $r = connect_http('GET', $url, [], null, true);
    T::eq("destination address refused ({$cat})", $r['error'], "{$url}: {$cat} stays refused even when private peers are allowed");
}
$shape = [
    'http://198.51.100.7/x'               => 'only https URLs without credentials are allowed',
    'https://user:pw@198.51.100.7/x'      => 'only https URLs without credentials are allowed',
    'ftp://198.51.100.7/x'                => 'only https URLs without credentials are allowed',
    'https:///nohost'                     => 'only https URLs without credentials are allowed',
    'https://198.51.100.7:0/x'            => 'bad port',
];
foreach ($shape as $url => $err) {
    $r = connect_http('GET', $url);
    T::ok(!$r['ok'] && !$r['sent'] && $r['error'] === $err, "{$url}: {$err}");
}

// =================================================================================================================
T::group('connect/index.php: the Connect front controller');
$front = fn(string $method, string $path, string $body = '') => call_endpoint('connect/index.php', ['method' => $method, 'body' => $body,
    'server' => ['REQUEST_URI' => $path], 'headers' => ['Content-Type' => 'application/json']]);
ccp_setting('connect_enabled', '0');
foreach (['/.well-known/agit8or-connect', '/connect/v1/health'] as $p) {
    $r = $front('GET', $p);
    T::ok($r['status'] === 404 && ($r['json']['error']['code'] ?? '') === 'not_found', "Connect off: {$p} answers 404 not_found");
}
ccp_setting('connect_enabled', '1');
ccp_setting('connect_kill_switch', '0');
$r = $front('GET', '/connect/v1/health');
T::ok($r['status'] === 200 && ($r['json']['status'] ?? '') === 'ok' && ($r['json']['protocol'] ?? '') === 'agit8or-connect/1', 'Connect on: health answers ok with the protocol');
$r = $front('GET', '/connect/v1/no-such-route');
T::ok($r['status'] === 404 && ($r['json']['error']['code'] ?? '') === 'not_found', 'an unknown route is 404 not_found');
$r = $front('DELETE', '/connect/v1/health');
T::eq(404, $r['status'], 'a known path with the wrong method is not served');
ccp_setting('connect_kill_switch', '1');
$r = $front('GET', '/connect/v1/health');
T::eq('kill_switch', $r['json']['status'] ?? null, 'kill switch: health reports it');
$r = $front('POST', '/connect/v1/pairing/requests', '{}');
T::ok($r['status'] === 503 && ($r['json']['error']['code'] ?? '') === 'kill_switch', 'kill switch: pairing is refused with 503 kill_switch');
ccp_setting('connect_kill_switch', '0');
$r = $front('POST', '/connect/v1/events', 'not json');
T::ok($r['status'] >= 400 && $r['status'] < 500 && isset($r['json']['error']['code']) && !str_contains($r['body'], 'Stack trace'), "an unsigned, malformed event is refused with a protocol error ({$r['status']})");

// =================================================================================================================
T::group('connect_qc_callback.php: Quick Connect return page');
$r = call_endpoint('connect_qc_callback.php', ['method' => 'GET', 'session' => $ro, 'get' => ['state' => 'x']]);
T::ok($r['status'] !== 303, "read-only role is not let through to the callback ({$r['status']})");
$r = call_endpoint('connect_qc_callback.php', ['method' => 'GET', 'session' => $tech, 'get' => ['state' => 'x']]);
T::ok($r['status'] !== 303, "technician (no connect.manage) is not let through ({$r['status']})");
ccp_setting('connect_enabled', '0');
$r = call_endpoint('connect_qc_callback.php', ['method' => 'GET', 'session' => $admin, 'get' => ['state' => 'x']]);
T::eq(303, $r['status'], 'admin with Connect off: sent back to Connected applications (303), nothing attempted');
ccp_setting('connect_enabled', '1');
$r = call_endpoint('connect_qc_callback.php', ['method' => 'GET', 'session' => $admin, 'server' => ['REQUEST_URI' => '/connect_qc_callback.php?state=forged&code=x']]);
T::ok($r['status'] === 303 && trim($r['body']) === '', 'a callback for an attempt this session never started is refused with a redirect, no output');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM connect_connections")->fetchColumn(), 'and no connection is created');
ccp_setting('connect_enabled', '0');

// =================================================================================================================
T::group('api/updates/check.php');
$upd = fn(string $script, array $session, $body, string $method = 'POST') => call_endpoint($script, ['method' => $method, 'session' => $session,
    'body' => is_string($body) ? $body : json_encode($body), 'headers' => ['Accept' => 'application/json']]);
foreach ([['77.9.0', 'released'], ['77.10.0', 'released'], ['77.11.2', 'released'], ['77.12.0', 'development'], ['8.0.0', 'released']] as [$v, $st]) {
    db()->prepare("INSERT INTO platform_versions (version, release_date, status, description, changelog) VALUES (?, CURDATE(), ?, ?, 'cl')")
        ->execute([$v, $st, "Release {$v} with Bob's fix; DROP TABLE x; --"]);
    $made['versions'][] = (int)db()->lastInsertId();
}
T::eq(403, $upd('api/updates/check.php', $tech, ['instance_id' => 'i', 'current_version' => '77.9.0'])['status'], 'technician: 403 (system.maintenance)');
T::eq(405, $upd('api/updates/check.php', $admin, '', 'GET')['status'], 'GET: 405');
foreach (['{}' => 'empty object', 'nope' => 'not JSON', json_encode(['instance_id' => 'i']) => 'no current_version',
          json_encode(['instance_id' => 'i', 'current_version' => ['77']]) => 'version as an array',
          json_encode(['instance_id' => 'i', 'current_version' => "77' OR '1'='1"]) => 'version with SQL'] as $body => $what) {
    T::eq(400, $upd('api/updates/check.php', $admin, $body)['status'], "400 for {$what}");
}
$r = $upd('api/updates/check.php', $admin, ['instance_id' => 'i', 'current_version' => '77.9.0']);
T::ok($r['status'] === 200 && ($r['json']['success'] ?? false), 'admin: update check answers');
T::eq(['77.10.0', '77.11.2'], array_column($r['json']['updates'] ?? [], 'version'), 'newer released versions, compared as versions (77.10.0 is newer than 77.9.0), development excluded');
T::eq('77.11.2', $r['json']['latest_version'] ?? null, 'latest is the highest version');
T::eq([1, 2], array_column($r['json']['updates'] ?? [], 'sequential_order'), 'applied in version order');
$r = $upd('api/updates/check.php', $admin, ['instance_id' => 'i', 'current_version' => '77.11.2']);
T::ok(($r['json']['updates'] ?? null) === [] && ($r['json']['latest_version'] ?? '') === '77.11.2', 'up to date: nothing offered, 8.0.0 is not "newer" than 77.11.2');

// =================================================================================================================
T::group('api/updates/download.php');
T::eq(403, $upd('api/updates/download.php', $tech, ['instance_id' => 'i', 'update_id' => 'update_77_10_0'])['status'], 'technician: 403');
T::eq(405, $upd('api/updates/download.php', $admin, '', 'GET')['status'], 'GET: 405');
foreach ([json_encode(['instance_id' => 'i']) => 'no update_id', json_encode(['instance_id' => 'i', 'update_id' => 'update']) => 'no version in the id',
          json_encode(['instance_id' => 'i', 'update_id' => ['update_1']]) => 'update_id as an array',
          json_encode(['instance_id' => 'i', 'update_id' => 'update_.._.._etc']) => 'path segments in the id'] as $body => $what) {
    $r = $upd('api/updates/download.php', $admin, $body);
    T::eq(400, $r['status'], "400 for {$what}");
}
T::eq(404, $upd('api/updates/download.php', $admin, ['instance_id' => 'i', 'update_id' => 'update_77_12_0'])['status'], 'a development version is not downloadable (404)');
T::eq(404, $upd('api/updates/download.php', $admin, ['instance_id' => 'i', 'update_id' => 'update_1_2_3'])['status'], 'an unknown version: 404');
$r = $upd('api/updates/download.php', $admin, ['instance_id' => 'i', 'update_id' => 'update_77_10_0']);
$pkg = $r['json']['update'] ?? [];
T::ok($r['status'] === 200 && ($pkg['version'] ?? '') === '77.10.0' && ($pkg['files'][0]['path'] ?? '') === 'updates/applied/update_77_10_0.txt', 'admin: the package names the version and its marker file');
$sql = (string)($pkg['sql'][0] ?? '');
$ok = false;
$stored = null;
db()->beginTransaction();
try {
    db()->exec($sql);
    $ok = true;
    $stored = db()->query("SELECT description FROM change_log WHERE id > {$changeLogMax} AND change_type = 'update_applied' ORDER BY id DESC LIMIT 1")->fetchColumn();
} catch (Throwable $e) {
    $ok = false;
} finally {
    db()->rollBack();
}
T::ok($ok && $stored === "Release 77.10.0 with Bob's fix; DROP TABLE x; --", 'the SQL handed to the instance is one valid statement that stores the description verbatim (quotes escaped)');

// =================================================================================================================
T::group('inc/public_api.php: token cap, revocation, filters, rate-limit setting');
ccp_setting('api_rate_limit_per_minute', 'lots');
T::eq(120, papi_rate_limit(), 'a non-numeric rate limit setting falls back to 120 per minute');
ccp_setting('api_rate_limit_per_minute', '30');
T::eq(30, papi_rate_limit(), 'a numeric one is used');
ccp_setting('api_rate_limit_per_minute', null);
$uid = $admin['user_id'];
for ($i = 0; $i < PAPI_MAX_TOKENS; $i++) { papi_token_create($uid, "ccp-{$i}", 30); }
$over = papi_token_create($uid, 'ccp-over', 30);
T::ok(!$over['ok'] && str_contains($over['error'], 'already have ' . PAPI_MAX_TOKENS . ' active tokens'), 'the ' . (PAPI_MAX_TOKENS + 1) . 'th active token is refused');
T::eq(PAPI_MAX_TOKENS, (int)db()->query("SELECT COUNT(*) FROM api_tokens WHERE user_id = {$uid}")->fetchColumn(), 'and not stored');
$first = (int)db()->query("SELECT id FROM api_tokens WHERE user_id = {$uid} ORDER BY id LIMIT 1")->fetchColumn();
T::ok(papi_token_revoke($first, $uid), 'revoking one frees a slot');
T::ok(!papi_token_revoke($first, $uid), 'revoking it again answers false');
T::ok(papi_token_create($uid, 'ccp-after', 30)['ok'], 'and a new token can be made');
$_SESSION = ['user_id' => $uid, 'username' => $admin['username'], 'role' => 'admin'];
T::eq('status must be open, acknowledged or resolved', papi_alerts(['status' => 'closed'], 10, 0)['error'] ?? null, 'alerts: an unknown status is refused');
T::eq('severity must be critical, warning or info', papi_alerts(['severity' => 'fatal'], 10, 0)['error'] ?? null, 'alerts: an unknown severity is refused');
T::ok(papi_alerts(['status' => 'open', 'severity' => 'critical'], 10, 0)['ok'] ?? false, 'alerts: valid filters are accepted');
$_SESSION = [];

exit(T::summary());
