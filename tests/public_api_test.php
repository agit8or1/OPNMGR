<?php
/**
 * Public REST API v1 (roadmap api.public): personal access tokens and the read-only routes.
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test_api && DB_NAME=opnsense_fw_test_api php tests/public_api_test.php
 *
 * Everything goes through the real front controller (api/v1/index.php) and the real profile page in a subprocess,
 * against the test database. Nothing about authentication is mocked: tokens are created by the profile page or by
 * papi_token_create(), and presented in an Authorization header exactly as a client would.
 *
 * Covered: token format and storage (hash only, shown once), creation needs the password and a second-factor code,
 * expiry, revocation (own, another user's, admin), deactivated users, customer scope isolation (out-of-scope = byte-
 * identical 404), the user's current role and scope applied on every request, session cookies never accepted, no
 * secret in any response, rate limits (per token, per address for failures), pagination bounds, malformed headers,
 * the API switch, audit entries, and that docs/api/openapi.yaml lists exactly the implemented routes.
 *
 * Fixture addresses are documentation ranges (RFC 5737); no real host is contacted.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/public_api.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$made = ['users' => [], 'customers' => [], 'firewalls' => [], 'settings' => []];
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN ('public_api_enabled','api_rate_limit_per_minute','api_write_rate_limit_per_minute')")->fetchAll(PDO::FETCH_KEY_PAIR);
$made['files'] = [];
register_shutdown_function(function () use (&$made, $savedSettings) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    foreach ($made['files'] as $f) { @unlink($f); }
    $del('DELETE FROM alert_incident_events WHERE incident_id IN (SELECT id FROM alert_incidents WHERE firewall_id = ?)', $made['firewalls']);
    foreach (['firewall_gateways', 'firewall_vpn_tunnels', 'firewall_services', 'firewall_certificates', 'firewall_carp',
              'firewall_vulnerable_packages', 'alert_incidents', 'firewall_commands', 'backups'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $made['firewalls']);
    }
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM api_tokens WHERE user_id = ?', $made['users']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    db()->exec("DELETE FROM api_rate_limits");
    db()->exec("DELETE FROM settings WHERE name IN ('public_api_enabled','api_rate_limit_per_minute','api_write_rate_limit_per_minute')");
    foreach ($savedSettings as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
});

function pa_setting(string $name, ?string $value): void {
    if ($value === null) {
        db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
        return;
    }
    db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$name, $value]);
}

$csrf = str_repeat('e', 64);
const PW = 'correct horse battery staple 42';
function pa_user(string $role, ?string $totpHex = null): array {
    global $made, $csrf;
    $name = '__papi_' . $role . bin2hex(random_bytes(3));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, ?, ?, 1, ?)')
        ->execute([$name, password_hash(PW, PASSWORD_DEFAULT), $role, $totpHex]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf,
            'created_at' => time(), 'initiated' => true, 'user_agent' => ''];
}
function pa_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
/** A firewall whose every credential column holds a marker that must never appear in a response. */
function pa_firewall(string $host, ?int $customer): int {
    global $made;
    do { $id = random_int(900000000, 999999999); } while ((int)db()->query("SELECT COUNT(*) FROM firewalls WHERE id = {$id}")->fetchColumn() > 0);
    $m = fn(string $what) => "SECRETMARK_{$what}_{$id}";
    db()->prepare('INSERT INTO firewalls (id, hostname, ip_address, wan_ip, lan_ip, hardware_id, status, customer_id, platform_family, last_checkin,
                                          api_key, ssh_private_key, api_secret, agent_api_key, agent_api_secret, agent_api_key_pending,
                                          agent_api_secret_pending, ssh_public_key, notes, current_version, agent_version, updates_available)
                   VALUES (?, ?, "198.51.100.71", "198.51.100.72", "192.0.2.73", ?, "online", ?, "opnsense", NOW(), ?, ?, ?, ?, ?, ?, ?, ?, ?, "25.7.1", "1.9.5", 0)')
        ->execute([$id, $host, $m('hwid'), $customer, $m('apikey'), "-----BEGIN OPENSSH PRIVATE KEY-----\n" . $m('sshpriv'), $m('apisecret'),
                   $m('agentkey'), $m('agentsecret'), $m('agentkeypending'), $m('agentsecretpending'), $m('sshpub'), $m('notes')]);
    $made['firewalls'][] = $id;
    db()->prepare("INSERT INTO firewall_gateways (firewall_id, name, interface, address, monitor, status, latency_ms, is_default) VALUES (?, 'WAN_GW', 'wan', ?, ?, 'online', 4.2, 1)")
        ->execute([$id, $m('gwaddr'), $m('gwmonitor')]);
    db()->prepare("INSERT INTO firewall_vpn_tunnels (firewall_id, vpn_type, name, peer, endpoint, status, enabled) VALUES (?, 'wireguard', 'wg-road', ?, ?, 'up', 1)")
        ->execute([$id, $m('wgpeerpubkey'), $m('wgendpoint')]);
    db()->prepare("INSERT INTO firewall_services (firewall_id, name, description, running, enabled) VALUES (?, 'unbound', 'DNS resolver', 1, 1)")->execute([$id]);
    db()->prepare("INSERT INTO firewall_certificates (firewall_id, refid, name, issuer, subject, not_after, days_remaining, in_use) VALUES (?, 'r1', 'Web GUI', 'Test CA', 'CN=fw.example.test', DATE_ADD(NOW(), INTERVAL 40 DAY), 40, 1)")->execute([$id]);
    db()->prepare("INSERT INTO firewall_vulnerable_packages (firewall_id, package, version, advisory_key, advisory_id, description, cves, url, first_seen_at, checked_at)
                   VALUES (?, 'curl', '8.0.0', ?, 'vid-0001', 'curl -- test advisory', 'CVE-2099-0001,CVE-2099-0002', 'https://vuxml.example.test/vid-0001.html', NOW(), NOW())")
        ->execute([$id, substr(hash('sha256', 'adv' . $id), 0, 32)]);
    db()->prepare('UPDATE firewalls SET vulns_checked_at = NOW(), platform_verified_at = NOW() WHERE id = ?')->execute([$id]);
    db()->prepare("INSERT INTO alert_incidents (dedupe_key, dedupe_source, alert_type, severity, status, firewall_id, customer_id, title, detail, metadata, first_seen_at, last_seen_at)
                   VALUES (?, ?, 'gateway.down', 'warning', 'open', ?, ?, ?, 'Gateway WAN_GW down', ?, NOW(), NOW())")
        ->execute([hash('sha256', 'papi' . $id), 'papi' . $id, $id, $customer, 'Gateway down on ' . $host, json_encode(['psk' => $m('alertmeta')])]);
    return $id;
}

/** GET (by default) through the front controller, with the route in the query string as an unconfigured nginx does. */
function pa_api(string $path, ?string $authHeader, array $opt = []): array {
    $query = $opt['query'] ?? [];
    $headers = $opt['headers'] ?? [];
    if ($authHeader !== null) {
        $headers['Authorization'] = $authHeader;
    }
    $get = ['route' => $path] + $query;
    $r = call_endpoint('api/v1/index.php', [
        'method'      => $opt['method'] ?? 'GET',
        'get'         => $get,
        'headers'     => $headers,
        'session'     => $opt['session'] ?? null,
        'cookies'     => $opt['cookies'] ?? [],
        'body'        => $opt['body'] ?? '',
        // Spread over many source addresses so the failed-authentication limit (per address) only bites where tested.
        'remote_addr' => $opt['ip'] ?? ('203.0.113.' . (1 + ($GLOBALS['ipSeq'] = (($GLOBALS['ipSeq'] ?? 0) + 1) % 250))),
        'server'      => ['REQUEST_URI' => '/api/v1/?' . http_build_query($get), 'SCRIPT_NAME' => '/api/v1/index.php'] + ($opt['server'] ?? []),
    ]);
    $GLOBALS['allBodies'][] = $r['body'];
    return $r;
}
function pa_bearer(string $t): string { return 'Bearer ' . $t; }
/** A write: POST (by default) with a JSON body and Content-Type: application/json unless told otherwise. */
function pa_post(string $path, ?string $token, $body = [], array $opt = []): array {
    $headers = $opt['headers'] ?? [];
    if (!array_key_exists('Content-Type', $headers)) { $headers['Content-Type'] = 'application/json'; }
    if ($headers['Content-Type'] === null) { unset($headers['Content-Type']); }
    if (isset($opt['key'])) { $headers['Idempotency-Key'] = $opt['key']; }
    $raw = is_string($body) ? $body : ($body === [] ? '{}' : json_encode($body));
    return pa_api($path, $token === null ? null : pa_bearer($token), ['method' => $opt['method'] ?? 'POST', 'headers' => $headers, 'body' => $raw] + $opt);
}
function pa_ids(array $r): array { return array_map(fn($f) => $f['id'], $r['json']['data'] ?? []); }
function pa_profile_post(array $session, array $fields): array {
    global $csrf;
    return call_endpoint('profile.php', ['method' => 'POST', 'session' => $session, 'post' => $fields + ['csrf' => $csrf]]);
}

$allBodies = [];
db()->exec('DELETE FROM api_rate_limits');
pa_setting('api_rate_limit_per_minute', '1000');

$acme  = pa_customer('__papi_Acme__');
$birch = pa_customer('__papi_Birch__');
$fwA = pa_firewall('__papi_fw_acme__', $acme);
$fwB = pa_firewall('__papi_fw_birch__', $birch);
$fwN = pa_firewall('__papi_fw_none__', null);

$totpHex = bin2hex(random_bytes(16));
$admin = pa_user('admin', $totpHex);
$tech  = pa_user('technician');
$ro    = pa_user('readonly');
$other = pa_user('technician');
scope_set_customers($tech['user_id'], [$acme]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Tokens are created on the profile page, shown once, stored as a hash');
pa_setting('public_api_enabled', '1');

$r = pa_profile_post($tech, ['action' => 'api_token_create', 'token_name' => 'ci export', 'expires_days' => '30', 'current_password' => 'wrong password']);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM api_tokens WHERE user_id = {$tech['user_id']}")->fetchColumn(), 'a wrong password creates nothing');
$r = pa_profile_post($tech, ['action' => 'api_token_create', 'token_name' => 'ci export', 'expires_days' => '30', 'current_password' => PW, 'csrf' => str_repeat('0', 64)]);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM api_tokens WHERE user_id = {$tech['user_id']}")->fetchColumn(), 'a bad CSRF token creates nothing');

$r = pa_profile_post($tech, ['action' => 'api_token_create', 'token_name' => 'ci export', 'expires_days' => '30', 'current_password' => PW]);
T::ok(preg_match('/id="new_api_token" value="(opnm_[A-Za-z0-9_-]{43})"/', $r['body'], $m) === 1, 'the profile page shows the new token');
$techToken = $m[1] ?? '';
$row = db()->query("SELECT * FROM api_tokens WHERE user_id = {$tech['user_id']}")->fetch(PDO::FETCH_ASSOC);
T::ok($row && $row['token_sha256'] === hash('sha256', $techToken), 'the stored value is SHA-256 of the token');
T::ok($row && !in_array($techToken, array_map('strval', $row), true) && $row['token_prefix'] === substr($techToken, 0, 12), 'the token itself is stored nowhere (only a 12-character prefix)');
T::ok($row && $row['expires_at'] !== null && abs(strtotime($row['expires_at']) - (time() + 30 * 86400)) < 120, 'expiry 30 days out');
T::eq('read', $row['scopes'] ?? null, 'scope read');
$again = call_endpoint('profile.php', ['method' => 'GET', 'session' => $tech]);
T::ok($again['status'] === 200 && !str_contains($again['body'], $techToken) && str_contains($again['body'], substr($techToken, 0, 12)),
    'the next view of the page lists it by prefix and never shows it again');
$auditTok = (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'api_token.create' AND success = 1 AND object_id = '" . (int)$row['id'] . "'")->fetchColumn();
T::eq(1, $auditTok, 'creation is audited');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE metadata LIKE " . db()->quote('%' . substr($techToken, 5) . '%') . " OR message LIKE " . db()->quote('%' . substr($techToken, 5) . '%'))->fetchColumn(),
    'the audit log never holds the token');

// A user with a second factor must give a current code too.
$r = pa_profile_post($admin, ['action' => 'api_token_create', 'token_name' => 'admin tool', 'expires_days' => 'never', 'current_password' => PW]);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM api_tokens WHERE user_id = {$admin['user_id']}")->fetchColumn(), 'with two-factor enrolled, the password alone is not enough');
$code = (function (string $hex): string {
    $c = (int)floor(time() / 30); $h = hash_hmac('sha1', pack('N2', 0, $c), hex2bin($hex), true); $o = ord($h[19]) & 0x0F;
    $b = (ord($h[$o]) & 0x7F) << 24 | (ord($h[$o + 1]) & 0xFF) << 16 | (ord($h[$o + 2]) & 0xFF) << 8 | (ord($h[$o + 3]) & 0xFF);
    return str_pad((string)($b % 1000000), 6, '0', STR_PAD_LEFT);
})($totpHex);
$r = pa_profile_post($admin, ['action' => 'api_token_create', 'token_name' => 'admin tool', 'expires_days' => 'never', 'current_password' => PW, 'totp_code' => $code]);
preg_match('/id="new_api_token" value="(opnm_[A-Za-z0-9_-]{43})"/', $r['body'], $m);
$adminToken = $m[1] ?? '';
T::ok($adminToken !== '', 'with a current code it is created');
$r = pa_profile_post($admin, ['action' => 'api_token_create', 'token_name' => 'replay', 'expires_days' => '30', 'current_password' => PW, 'totp_code' => $code]);
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM api_tokens WHERE user_id = {$admin['user_id']}")->fetchColumn(), 'the same code cannot be used twice');
$bad = papi_token_create($ro['user_id'], 'x', 30, ['write']);
T::ok(!$bad['ok'], 'write alone is refused: a token is read, or read and write');
T::ok(!papi_token_create($ro['user_id'], 'x', 30, ['read', 'admin'])['ok'], 'an unknown scope is refused');
T::ok(!papi_token_create($ro['user_id'], '', 30)['ok'] && !papi_token_create($ro['user_id'], 'x', 9999)['ok'], 'a name and a bounded expiry are required');

$roTok = papi_token_create($ro['user_id'], 'readonly reporting', 90);
$roToken = $roTok['token'];
$otherTok = papi_token_create($other['user_id'], 'other', null);
$otherToken = $otherTok['token'];
T::ok(papi_token_well_formed($roToken) && strlen($roToken) === 48 && $roToken !== $otherToken, 'tokens are opnm_ plus 43 base64url characters (256 bits), all different');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The API switch');
pa_setting('public_api_enabled', null);
$r = pa_api('/me', pa_bearer($techToken));
T::ok($r['status'] === 503 && ($r['json']['error']['code'] ?? '') === 'api_disabled', "off without a stored setting (HTTP {$r['status']})");
pa_setting('public_api_enabled', '0');
T::eq(503, pa_api('/me', pa_bearer($techToken))['status'], 'off when set to 0');
pa_setting('public_api_enabled', '1');
$r = pa_api('/me', pa_bearer($techToken));
T::eq(200, $r['status'], 'on when set to 1');
T::ok(($r['json']['data']['user']['id'] ?? null) === $tech['user_id'] && ($r['json']['data']['user']['role'] ?? null) === 'technician',
    '/me names the token\'s user and role');
T::ok(db()->query("SELECT last_used_at FROM api_tokens WHERE id = " . (int)$row['id'])->fetchColumn() !== null, 'last use is recorded');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Bearer header only');
$missing = pa_api('/firewalls', null);
T::eq(401, $missing['status'], 'no Authorization header: 401');
T::eq(['error' => ['code' => 'unauthorized', 'message' => 'A valid bearer token is required']], $missing['json'], 'with the documented error shape');
$unknown = pa_api('/firewalls', pa_bearer('opnm_' . str_repeat('A', 43)));
$malformed = [
    'Basic ' . base64_encode('admin:' . PW),
    'Bearer',
    'Bearer ',
    'Bearer ' . $techToken . 'x',
    'Bearer ' . substr($techToken, 0, -1),
    'Bearer ' . $techToken . ', Bearer ' . $roToken,
    'Bearer  ' . $techToken . ' extra',
    'Token ' . $techToken,
    $techToken,
    'Bearer ' . str_replace('opnm_', 'opnx_', $techToken),
    'Bearer ' . $techToken . "\n",
    'Bearer ' . str_repeat('a', 9000),
    'Bearer opnm_' . str_repeat('é', 43),
];
foreach ($malformed as $i => $hdr) {
    $r = pa_api('/firewalls', $hdr);
    T::ok($r['status'] === 401 && $r['body'] === $unknown['body'], "malformed header #{$i} is a 401, identical to an unknown token");
}
T::eq(200, pa_api('/firewalls', 'bearer ' . $techToken)['status'], 'the scheme name is case-insensitive');
$r = pa_api('/firewalls', null, ['query' => ['access_token' => $techToken, 'token' => $techToken]]);
T::eq(401, $r['status'], 'a token in the query string is not accepted');
$r = pa_api('/firewalls', null, ['headers' => ['X-Api-Key' => $techToken]]);
T::eq(401, $r['status'], 'nor in another header');

// ---------------------------------------------------------------------------------------------------------------------
T::group('No session authority on the API');
$r = pa_api('/firewalls', null, ['session' => $admin, 'cookies' => ['PHPSESSID' => 'opnmgrtest' . str_repeat('a', 24)]]);
T::ok($r['status'] === 401 && !str_contains($r['body'], '__papi_fw_'), "a signed-in administrator's session without a token: 401 (HTTP {$r['status']})");
$r = pa_api('/firewalls', pa_bearer($techToken), ['session' => $admin]);
T::ok($r['status'] === 200 && pa_ids($r) === [$fwA], 'with a session and a scoped token, the token\'s user decides, not the session');
$r = pa_api('/firewalls', null, ['session' => $tech, 'headers' => ['X-CSRF-Token' => $csrf]]);
T::eq(401, $r['status'], 'a session plus its CSRF token is not authentication either');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Customer scope: a scoped technician never sees another customer\'s firewall');
$r = pa_api('/firewalls', pa_bearer($techToken), ['query' => ['limit' => '200']]);
T::eq([$fwA], pa_ids($r), 'the list holds only Acme\'s firewall');
T::eq(1, $r['json']['pagination']['total'] ?? null, 'and the total counts only what is in scope');
T::ok(!str_contains($r['body'], '__papi_fw_birch__') && !str_contains($r['body'], '__papi_fw_none__'), 'no other hostname appears');
$missingId = 2147480000;
foreach (['', '/health', '/vulnerabilities'] as $sub) {
    $gone = pa_api("/firewalls/{$missingId}{$sub}", pa_bearer($techToken));
    foreach (['Birch' => $fwB, 'no customer' => $fwN] as $label => $fw) {
        $r = pa_api("/firewalls/{$fw}{$sub}", pa_bearer($techToken));
        T::ok($r['status'] === 404 && $r['body'] === $gone['body'], "/firewalls/{id}{$sub} for the {$label} firewall: 404, byte-identical to a missing one");
    }
    $r = pa_api("/firewalls/{$fwA}{$sub}", pa_bearer($techToken));
    T::eq(200, $r['status'], "/firewalls/{id}{$sub} for Acme's firewall: 200");
}
T::eq(['error' => ['code' => 'not_found', 'message' => 'Not found']], $gone['json'], 'a 404 says only "Not found"');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.scope_denied' AND firewall_id = {$fwB} AND user_id = {$tech['user_id']}")->fetchColumn() >= 1,
    'an out-of-scope id is audited as a scope denial');
$r = pa_api('/alerts', pa_bearer($techToken), ['query' => ['limit' => '200']]);
$alertFws = array_map(fn($a) => $a['firewall']['id'] ?? null, $r['json']['data'] ?? []);
T::ok($r['status'] === 200 && in_array($fwA, $alertFws, true) && !in_array($fwB, $alertFws, true) && !in_array($fwN, $alertFws, true),
    'alerts: only Acme\'s incident');
$r = pa_api('/alerts', pa_bearer($techToken), ['query' => ['firewall_id' => (string)$fwB]]);
T::eq([], $r['json']['data'] ?? null, 'filtering alerts by Birch\'s firewall returns nothing');
$r = pa_api('/firewalls', pa_bearer($roToken), ['query' => ['limit' => '200']]);
T::ok(!array_diff([$fwA, $fwB, $fwN], pa_ids($r)), 'an unscoped read-only user sees all three');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Capability matrix (provider-contract/1, read-only)');
$r = pa_api('/capabilities', pa_bearer($roToken));
$rows = $r['json']['data'] ?? [];
T::ok($r['status'] === 200 && ($r['json']['contract_version'] ?? '') === 'provider-contract/1' && count($rows) > 30,
    'a read-only token reads the capability matrix with the contract version');
T::ok(!array_diff(['action', 'target', 'implementation', 'evidence', 'evidence_date', 'required_permission', 'write_policy'], array_keys($rows[0] ?? [])),
    'each row carries implementation and evidence as separate fields, the permission and the write policy');
$r = pa_api('/capabilities', pa_bearer($techToken), ['query' => ['target' => 'pfsense-plus']]);
T::ok($r['status'] === 200 && $r['json']['data'] && !array_filter($r['json']['data'], fn($x) => $x['target'] !== 'pfsense-plus' || $x['evidence'] === 'lab_verified' || $x['evidence'] === 'production_validated'),
    'filtered to pfSense Plus: nothing claims lab or production evidence');
$r = pa_api('/capabilities', pa_bearer($techToken), ['query' => ['evidence' => 'proven']]);
T::eq(400, $r['status'], 'an unknown filter value is a 400, not an empty list');
T::eq(405, pa_post('/capabilities', $techToken, [])['status'], 'the matrix is read-only (POST is 405)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The token acts with the user\'s current role and scope');
$r = pa_api('/me', pa_bearer($roToken));
T::eq(capabilities_for_role('readonly'), $r['json']['data']['capabilities'] ?? null, 'read-only: the read-only capabilities');
db()->prepare("UPDATE users SET role = 'admin' WHERE id = ?")->execute([$tech['user_id']]);
$r = pa_api('/firewalls', pa_bearer($techToken), ['query' => ['limit' => '200']]);
T::ok(!array_diff([$fwA, $fwB, $fwN], pa_ids($r)), 'promoted to administrator: scope rows no longer apply, on the next request');
T::eq(capabilities_for_role('admin'), pa_api('/me', pa_bearer($techToken))['json']['data']['capabilities'] ?? null, 'and /me reports administrator capabilities');
db()->prepare("UPDATE users SET role = 'technician' WHERE id = ?")->execute([$tech['user_id']]);
T::eq([$fwA], pa_ids(pa_api('/firewalls', pa_bearer($techToken))), 'demoted again: back to Acme only, immediately');
scope_set_customers($tech['user_id'], [$birch]);
T::eq([$fwB], pa_ids(pa_api('/firewalls', pa_bearer($techToken))), 'scope moved to Birch: the same token now sees only Birch');
T::eq(404, pa_api("/firewalls/{$fwA}", pa_bearer($techToken))['status'], 'and Acme\'s firewall is now a 404');
scope_set_customers($tech['user_id'], [$acme]);
db()->prepare("UPDATE api_tokens SET scopes = '' WHERE id = ?")->execute([$otherTok['id']]);
$r = pa_api('/firewalls', pa_bearer($otherToken));
T::ok($r['status'] === 403 && ($r['json']['error']['code'] ?? '') === 'insufficient_scope', 'a token without the read scope: 403 insufficient_scope');
db()->prepare("UPDATE api_tokens SET scopes = 'read' WHERE id = ?")->execute([$otherTok['id']]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('Expiry, revocation, deactivation');
db()->prepare('UPDATE api_tokens SET expires_at = NOW() - INTERVAL 1 SECOND WHERE id = ?')->execute([$roTok['id']]);
$r = pa_api('/me', pa_bearer($roToken));
T::ok($r['status'] === 401 && $r['body'] === $unknown['body'], 'an expired token: 401, identical to an unknown one');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'api.auth_failed' AND object_id = '{$roTok['id']}' AND message LIKE '%expired%'")->fetchColumn() >= 1,
    'the failure is audited with its reason');
db()->prepare('UPDATE api_tokens SET expires_at = NOW() + INTERVAL 1 DAY WHERE id = ?')->execute([$roTok['id']]);
T::eq(200, pa_api('/me', pa_bearer($roToken))['status'], 'unexpired again: accepted');

db()->prepare('UPDATE users SET is_active = 0 WHERE id = ?')->execute([$ro['user_id']]);
$r = pa_api('/me', pa_bearer($roToken));
T::ok($r['status'] === 401 && $r['body'] === $unknown['body'], 'a deactivated user\'s token: 401 on the next request');
db()->prepare('UPDATE users SET is_active = 1 WHERE id = ?')->execute([$ro['user_id']]);
T::eq(200, pa_api('/me', pa_bearer($roToken))['status'], 'reactivated: accepted');

// Another user cannot revoke it through their own revoke action; a read-only user cannot use the admin one.
pa_profile_post($other, ['action' => 'api_token_revoke', 'token_id' => (string)$roTok['id']]);
T::eq(200, pa_api('/me', pa_bearer($roToken))['status'], 'another user\'s revoke action does not touch it');
$r = pa_profile_post($tech, ['action' => 'api_token_admin_revoke', 'token_id' => (string)$roTok['id']]);
T::eq(200, pa_api('/me', pa_bearer($roToken))['status'], "a technician cannot use the administrator revoke (HTTP {$r['status']})");
pa_profile_post($ro, ['action' => 'api_token_revoke', 'token_id' => (string)$roTok['id'], 'csrf' => str_repeat('1', 64)]);
T::eq(200, pa_api('/me', pa_bearer($roToken))['status'], 'revoking needs the CSRF token');
pa_profile_post($ro, ['action' => 'api_token_revoke', 'token_id' => (string)$roTok['id']]);
$r = pa_api('/me', pa_bearer($roToken));
T::ok($r['status'] === 401 && $r['body'] === $unknown['body'], 'revoked by its owner: 401');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'api_token.revoke' AND object_id = '{$roTok['id']}'")->fetchColumn(), 'revocation is audited');
db()->prepare('UPDATE api_tokens SET revoked_at = NULL WHERE id = ?')->execute([$otherTok['id']]);
$page = call_endpoint('profile.php', ['method' => 'GET', 'session' => $admin]);
T::ok(str_contains($page['body'], 'All API Tokens') && str_contains($page['body'], $other['username']), 'administrators see every user\'s tokens');
$page = call_endpoint('profile.php', ['method' => 'GET', 'session' => $tech]);
T::ok(!str_contains($page['body'], 'All API Tokens') && !str_contains($page['body'], $other['username']), 'other users see only their own');
pa_profile_post($admin, ['action' => 'api_token_admin_revoke', 'token_id' => (string)$otherTok['id']]);
T::eq(401, pa_api('/me', pa_bearer($otherToken))['status'], 'an administrator can revoke anyone\'s token');
$audit = db()->query("SELECT metadata FROM audit_log WHERE action LIKE 'api%' ORDER BY id")->fetchAll(PDO::FETCH_COLUMN);
$leak = false;
foreach ([$techToken, $roToken, $otherToken, $adminToken] as $t) {
    foreach ($audit as $md) { if ($t !== '' && str_contains((string)$md, substr($t, 5))) { $leak = true; } }
}
T::ok(!$leak, 'no audit entry holds a token');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Routes, methods and URL forms');
$r = pa_api('/firewalls', pa_bearer($techToken), ['method' => 'POST']);
T::eq(405, $r['status'], 'POST: 405');
T::eq(405, pa_api("/firewalls/{$fwA}", pa_bearer($techToken), ['method' => 'DELETE'])['status'], 'DELETE: 405');
foreach (['/', '/nope', '/firewalls/{id}', "/firewalls/{$fwA}/../../alerts", "/firewalls/{$fwA}/health/x", '/firewalls/0', '/firewalls/-1',
          '/firewalls/99999999999', '/firewalls/1e3', "/firewalls/{$fwA}abc"] as $p) {
    $r = pa_api($p, pa_bearer($techToken));
    T::ok($r['status'] === 404 && $r['body'] === $gone['body'], "'{$p}': 404 Not found");
}
$r = call_endpoint('api/v1/index.php', ['method' => 'GET', 'headers' => ['Authorization' => pa_bearer($techToken)],
    'server' => ['REQUEST_URI' => "/api/v1/firewalls/{$fwA}", 'SCRIPT_NAME' => '/api/v1/index.php']]);
T::ok($r['status'] === 200 && ($r['json']['data']['id'] ?? null) === $fwA, 'the clean URL form (deploy/nginx-opnmgr-api.conf) routes');
$r = call_endpoint('api/v1/index.php', ['method' => 'GET', 'headers' => ['Authorization' => pa_bearer($techToken)],
    'server' => ['REQUEST_URI' => "/api/v1/index.php/firewalls/{$fwA}/health", 'PATH_INFO' => "/firewalls/{$fwA}/health", 'SCRIPT_NAME' => '/api/v1/index.php']]);
T::ok($r['status'] === 200 && ($r['json']['data']['firewall_id'] ?? null) === $fwA, 'and PATH_INFO');

$fw = pa_api("/firewalls/{$fwA}", pa_bearer($techToken))['json']['data'] ?? [];
T::ok(($fw['hostname'] ?? '') === '__papi_fw_acme__' && ($fw['customer']['id'] ?? null) === $acme && ($fw['os_version'] ?? '') === '25.7.1',
    'a firewall carries hostname, customer and version');
$h = pa_api("/firewalls/{$fwA}/health", pa_bearer($techToken))['json']['data'] ?? [];
T::ok(is_int($h['score'] ?? null) && isset($h['grade']) && count($h['gateways'] ?? []) === 1 && count($h['services'] ?? []) === 1
    && count($h['certificates'] ?? []) === 1 && count($h['vpn_tunnels'] ?? []) === 1, 'health: score, grade, gateways, services, certificates, tunnels');
$v = pa_api("/firewalls/{$fwA}/vulnerabilities", pa_bearer($techToken))['json']['data'] ?? [];
T::ok(($v['reported'] ?? false) === true && ($v['cve_count'] ?? 0) === 2 && ($v['packages'][0]['package'] ?? '') === 'curl', 'vulnerabilities: the reported package and its CVEs');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Pagination');
$total = (int)db()->query('SELECT COUNT(*) FROM firewalls')->fetchColumn();
$r = pa_api('/firewalls', pa_bearer($adminToken), ['query' => ['limit' => '1', 'offset' => '0']]);
T::ok(count($r['json']['data'] ?? []) === 1 && ($r['json']['pagination']['total'] ?? null) === $total
    && ($r['json']['pagination']['next_offset'] ?? null) === ($total > 1 ? 1 : null), 'limit=1: one row, the total and the next offset');
$r = pa_api('/firewalls', pa_bearer($adminToken));
T::eq(PAPI_LIMIT_DEFAULT, $r['json']['pagination']['limit'] ?? null, 'the default limit');
$r = pa_api('/firewalls', pa_bearer($adminToken), ['query' => ['offset' => (string)$total]]);
T::ok($r['status'] === 200 && ($r['json']['data'] ?? null) === [] && array_key_exists('next_offset', $r['json']['pagination'] ?? []) && $r['json']['pagination']['next_offset'] === null, 'past the end: an empty page');
$walk = [];
for ($off = 0; $off < $total; $off += 2) {
    $walk = array_merge($walk, pa_ids(pa_api('/firewalls', pa_bearer($adminToken), ['query' => ['limit' => '2', 'offset' => (string)$off]])));
}
T::ok(count($walk) === $total && count(array_unique($walk)) === $total, 'walking pages visits every firewall once');
foreach ([['limit' => '0'], ['limit' => '201'], ['limit' => '-1'], ['limit' => 'abc'], ['limit' => '1.5'], ['limit' => ['5']],
          ['offset' => '-1'], ['offset' => '100001'], ['offset' => 'x'], ['limit' => '9999999999999']] as $q) {
    $r = pa_api('/firewalls', pa_bearer($adminToken), ['query' => $q]);
    T::ok($r['status'] === 400 && ($r['json']['error']['code'] ?? '') === 'invalid_parameter', 'rejected: ' . json_encode($q));
}
foreach ([['offset' => '100001'], ['status' => 'closed'], ['severity' => 'loud'], ['firewall_id' => 'x'], ['customer_id' => '0']] as $q) {
    T::eq(400, pa_api('/alerts', pa_bearer($adminToken), ['query' => $q])['status'], 'alerts rejected: ' . json_encode($q));
}
$r = pa_api('/alerts', pa_bearer($adminToken), ['query' => ['limit' => '1']]);
T::ok($r['status'] === 200 && count($r['json']['data']) === 1 && ($r['json']['pagination']['next_offset'] ?? null) === 1
    && is_int($r['json']['pagination']['total'] ?? null), 'alerts page with a next offset and a total');

// ---------------------------------------------------------------------------------------------------------------------
// Write access, and the routes added with it (customers, sites, backups, commands, actions, single alerts).
// ---------------------------------------------------------------------------------------------------------------------
require_once TEST_ROOT . '/inc/agent_commands.php';
require_once TEST_ROOT . '/inc/alerting.php';
pa_setting('api_write_rate_limit_per_minute', '1000');
db()->exec('DELETE FROM api_rate_limits');

// Contact details, addresses and notes carry markers that must never be returned.
foreach ([$acme, $birch] as $cid) {
    db()->prepare("UPDATE customers SET code = ?, contact_person = 'SECRETMARK_contact', email = 'SECRETMARK_email@example.test', phone = 'SECRETMARK_phone',
                   address = 'SECRETMARK_caddress', notes = 'SECRETMARK_cnotes', tags = 'msp, gold' WHERE id = ?")->execute(['C' . $cid, $cid]);
}
$pa_site = function (int $customer, string $name): int {
    db()->prepare("INSERT INTO sites (customer_id, name, code, address, notes) VALUES (?, ?, 'S1', 'SECRETMARK_saddress', 'SECRETMARK_snotes')")->execute([$customer, $name]);
    return (int)db()->lastInsertId();
};
$siteA = $pa_site($acme, '__papi_site_acme__');
$siteB = $pa_site($birch, '__papi_site_birch__');
db()->prepare('UPDATE firewalls SET site_id = ? WHERE id = ?')->execute([$siteA, $fwA]);

$pa_backup = function (int $fw, string $content) use (&$made): int {
    $f = tempnam(sys_get_temp_dir(), 'papi_bk_');
    file_put_contents($f, $content);
    $made['files'][] = $f;
    db()->prepare("INSERT INTO backups (firewall_id, backup_file, backup_type, description, file_size, storage_path, checksum_sha256, validated, uploaded_at)
                   VALUES (?, 'SECRETMARK_backupfile.xml', 'automated', 'nightly', ?, ?, ?, 1, NOW())")
        ->execute([$fw, strlen($content), $f, hash('sha256', $content)]);
    return (int)db()->lastInsertId();
};
$bA = $pa_backup($fwA, "<?xml version=\"1.0\"?>\n<opnsense><system><hostname>acme</hostname></system></opnsense>\n");
$bB = $pa_backup($fwB, "<?xml version=\"1.0\"?>\n<opnsense><system><hostname>birch</hostname></system></opnsense>\n");
$bN = $pa_backup($fwN, "<?xml version=\"1.0\"?>\n<opnsense/>\n");

$pa_cmd = function (int $fw): int {
    $b = build_structured_command('service_status', ['service' => 'unbound'], platform_firewall($fw));
    $q = queue_firewall_command($fw, $b['command'], $b['label'], ['is_raw' => false, 'action' => 'service_status', 'parameters' => $b['params'], 'risk' => $b['risk']]);
    return (int)$q['command_id'];
};
$cA = $pa_cmd($fwA);
$cB = $pa_cmd($fwB);
$cN = $pa_cmd($fwN);
$rawQ = queue_firewall_command($fwA, 'echo SECRETMARK_rawcmd', 'SECRETMARK_rawdesc', ['is_raw' => true]);
$cRaw = (int)$rawQ['command_id'];
db()->prepare("UPDATE firewall_commands SET result = 'SECRETMARK_result 198.51.100.71', status = 'completed' WHERE firewall_id IN (?, ?, ?)")->execute([$fwA, $fwB, $fwN]);

$incOf = function (int $fw): int {
    $s = db()->prepare('SELECT id FROM alert_incidents WHERE firewall_id = ? ORDER BY id LIMIT 1');
    $s->execute([$fw]);
    return (int)$s->fetchColumn();
};
$iA = $incOf($fwA);
$iB = $incOf($fwB);
$iN = $incOf($fwN);
$incStatus = function (int $id): string {
    $s = db()->prepare('SELECT status FROM alert_incidents WHERE id = ?');
    $s->execute([$id]);
    return (string)$s->fetchColumn();
};
$countRows = fn(string $table, int $fw) => (int)db()->query("SELECT COUNT(*) FROM {$table} WHERE firewall_id = " . (int)$fw)->fetchColumn();

$techW  = papi_token_create($tech['user_id'], 'tech write', 30, ['read', 'write']);
$roW    = papi_token_create($ro['user_id'], 'readonly write', 30, ['read', 'write']);
$adminW = papi_token_create($admin['user_id'], 'admin write', 30, ['read', 'write']);
$techWT = $techW['token'];
$roWT   = $roW['token'];
$adminWT = $adminW['token'];

// ---------------------------------------------------------------------------------------------------------------------
T::group('Write tokens are created on the profile page with the user\'s choice; existing tokens stay read');
T::eq('read,write', db()->query('SELECT scopes FROM api_tokens WHERE id = ' . (int)$techW['id'])->fetchColumn(), 'papi_token_create stores read,write');
T::eq('read,write', db()->query('SELECT scopes FROM api_tokens WHERE id = ' . (int)papi_token_create($ro['user_id'], 'order', 1, ['write', 'read'])['id'])->fetchColumn(), 'in a fixed order');
$formUser = pa_user('technician');
$r = pa_profile_post($formUser, ['action' => 'api_token_create', 'token_name' => 'rw', 'expires_days' => '30', 'token_access' => 'read_write', 'current_password' => PW]);
T::eq('read,write', db()->query("SELECT scopes FROM api_tokens WHERE user_id = {$formUser['user_id']} AND name = 'rw'")->fetchColumn(), 'Access "Read and write" creates a read,write token');
pa_profile_post($formUser, ['action' => 'api_token_create', 'token_name' => 'ro', 'expires_days' => '30', 'token_access' => 'read', 'current_password' => PW]);
T::eq('read', db()->query("SELECT scopes FROM api_tokens WHERE user_id = {$formUser['user_id']} AND name = 'ro'")->fetchColumn(), 'Access "Read only" creates a read token');
pa_profile_post($formUser, ['action' => 'api_token_create', 'token_name' => 'evil', 'expires_days' => '30', 'token_access' => 'admin', 'current_password' => PW]);
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM api_tokens WHERE user_id = {$formUser['user_id']} AND name = 'evil'")->fetchColumn(), 'any other access value creates nothing');
$page = call_endpoint('profile.php', ['method' => 'GET', 'session' => $formUser]);
T::ok(str_contains($page['body'], 'id="token_access"') && str_contains($page['body'], 'value="read_write"'), 'the form offers the choice');
T::eq('read', db()->query('SELECT scopes FROM api_tokens WHERE id = ' . (int)$row['id'])->fetchColumn(), 'the token created before write access existed is still read');
$r = pa_api('/me', pa_bearer($techWT));
T::eq(['read', 'write'], $r['json']['data']['access']['scopes'] ?? null, '/me lists both scopes');
T::ok(($r['json']['data']['limits']['writes_per_minute'] ?? null) === 1000, '/me reports the write limit');

// ---------------------------------------------------------------------------------------------------------------------
T::group('New read routes: customer scope, byte-identical 404s');
$missing = 2147480001;
$idRoutes = [
    '/alerts/{id}'           => ['in' => $iA, 'out' => [$iB, $iN]],
    '/customers/{id}'        => ['in' => $acme, 'out' => [$birch]],
    '/sites/{id}'            => ['in' => $siteA, 'out' => [$siteB]],
    '/backups/{id}'          => ['in' => $bA, 'out' => [$bB, $bN]],
    '/backups/{id}/download' => ['in' => $bA, 'out' => [$bB, $bN]],
    '/commands/{id}'         => ['in' => $cA, 'out' => [$cB, $cN]],
];
foreach ($idRoutes as $tpl => $ids) {
    $gone = pa_api(str_replace('{id}', (string)$missing, $tpl), pa_bearer($techWT));
    T::ok($gone['status'] === 404 && $gone['json'] === ['error' => ['code' => 'not_found', 'message' => 'Not found']], "{$tpl} with a missing id: 404 Not found");
    foreach ($ids['out'] as $oid) {
        $r = pa_api(str_replace('{id}', (string)$oid, $tpl), pa_bearer($techWT));
        T::ok($r['status'] === 404 && $r['body'] === $gone['body'], "{$tpl} for another customer's object (#{$oid}): 404, byte-identical to a missing one");
    }
    $r = pa_api(str_replace('{id}', (string)$ids['in'], $tpl), pa_bearer($techWT));
    T::eq(200, $r['status'], "{$tpl} for Acme's object: 200");
    $r = pa_api(str_replace('{id}', (string)$ids['out'][0], $tpl), pa_bearer($adminWT));
    T::eq(200, $r['status'], "{$tpl}: an administrator sees the other customer's object");
}
foreach ([['customer', $birch], ['site', $siteB], ['incident', $iB]] as [$type, $oid]) {
    T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.scope_denied' AND object_type = '{$type}' AND object_id = '{$oid}' AND user_id = {$tech['user_id']}")->fetchColumn() >= 1,
        "an out-of-scope {$type} id is audited as a scope denial");
}
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.scope_denied' AND firewall_id = {$fwB} AND user_id = {$tech['user_id']}")->fetchColumn() >= 3,
    'out-of-scope backup and command ids are audited through their firewall');

$listIds = function (string $path, string $token, array $q = []) { $r = pa_api($path, pa_bearer($token), ['query' => $q + ['limit' => '200']]); return [$r, pa_ids($r)]; };
[$r, $ids] = $listIds('/customers', $techWT);
T::ok($ids === [$acme] && ($r['json']['pagination']['total'] ?? null) === 1, '/customers: only Acme, total 1');
[$r, $ids] = $listIds('/sites', $techWT);
T::ok($ids === [$siteA] && ($r['json']['pagination']['total'] ?? null) === 1, '/sites: only Acme\'s site, total 1');
[$r, $ids] = $listIds('/sites', $techWT, ['customer_id' => (string)$birch]);
T::ok($ids === [] && ($r['json']['pagination']['total'] ?? null) === 0, '/sites filtered by Birch: nothing');
[$r, $ids] = $listIds('/backups', $techWT);
T::ok(in_array($bA, $ids, true) && !in_array($bB, $ids, true) && !in_array($bN, $ids, true) && ($r['json']['pagination']['total'] ?? -1) === count($ids), '/backups: only Acme\'s, and the total counts only those');
[$r, $ids] = $listIds('/backups', $techWT, ['firewall_id' => (string)$fwB]);
T::eq([], $ids, '/backups filtered by Birch\'s firewall: nothing');
[$r, $ids] = $listIds('/commands', $techWT);
T::ok(in_array($cA, $ids, true) && in_array($cRaw, $ids, true) && !in_array($cB, $ids, true) && !in_array($cN, $ids, true) && ($r['json']['pagination']['total'] ?? -1) === count($ids), '/commands: only Acme\'s');
[$r, $ids] = $listIds('/commands', $techWT, ['firewall_id' => (string)$fwB]);
T::eq([], $ids, '/commands filtered by Birch\'s firewall: nothing');
[$r, $ids] = $listIds('/customers', $adminWT);
T::ok(!array_diff([$acme, $birch], $ids), 'an administrator lists both customers');
foreach (['/customers' => ['offset' => '-1'], '/sites' => ['customer_id' => 'x'], '/backups' => ['firewall_id' => '0'], '/commands' => ['status' => 'done']] as $path => $q) {
    T::eq(400, pa_api($path, pa_bearer($adminWT), ['query' => $q])['status'], "{$path} rejects " . json_encode($q));
}

$c = pa_api("/customers/{$acme}", pa_bearer($techWT))['json']['data'] ?? [];
T::ok(($c['name'] ?? '') === '__papi_Acme__' && ($c['tags'] ?? null) === ['msp', 'gold'] && ($c['site_count'] ?? null) === 1 && ($c['firewall_count'] ?? null) === 1,
    'a customer: name, tags, site and firewall counts');
$sR = pa_api("/sites/{$siteA}", pa_bearer($techWT))['json']['data'] ?? [];
T::ok(($sR['customer']['id'] ?? null) === $acme && ($sR['firewall_count'] ?? null) === 1, 'a site: its customer and firewall count');
$bR = pa_api("/backups/{$bA}", pa_bearer($techWT))['json']['data'] ?? [];
T::ok(($bR['state'] ?? '') === 'stored' && ($bR['firewall']['id'] ?? null) === $fwA && is_int($bR['size_bytes'] ?? null) && strlen($bR['sha256'] ?? '') === 64,
    'a backup: state, firewall, size and checksum');
T::ok(!array_intersect(array_keys($bR), ['storage_path', 'backup_file', 'path', 'file', 'content']), 'and no path, file name or content');
$cmdR = pa_api("/commands/{$cA}", pa_bearer($techWT))['json']['data'] ?? [];
T::ok(($cmdR['action'] ?? '') === 'service_status' && ($cmdR['parameters'] ?? null) === ['service' => 'unbound'] && ($cmdR['has_result'] ?? null) === true
    && !array_key_exists('command', $cmdR) && !array_key_exists('result', $cmdR), 'a command: action, parameters, whether it has a result, never its text or output');
$rawR = pa_api("/commands/{$cRaw}", pa_bearer($techWT))['json']['data'] ?? [];
T::ok(($rawR['kind'] ?? '') === 'raw' && $rawR['description'] === null && $rawR['parameters'] === null, 'a raw shell command shows neither description nor parameters');
$alR = pa_api("/alerts/{$iA}", pa_bearer($techWT))['json']['data'] ?? [];
T::ok(($alR['id'] ?? null) === $iA && ($alR['firewall']['id'] ?? null) === $fwA, 'a single alert');

$dl = pa_api("/backups/{$bA}/download", pa_bearer($techWT));
T::ok($dl['status'] === 200 && str_contains($dl['body'], '<hostname>acme</hostname>') && $dl['json'] === null, 'download: the configuration file itself, not JSON');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'backup.download' AND object_id = '{$bA}' AND user_id = {$tech['user_id']}")->fetchColumn() === 2,   // this one and the scope check's
    'the download is audited like the Backups page\'s');
$r = pa_api("/backups/{$bA}/download", pa_bearer($roWT));
T::ok($r['status'] === 403 && ($r['json']['error']['code'] ?? '') === 'forbidden' && !str_contains($r['body'], 'acme</hostname>'),
    'a read-only user (no backup.download) cannot download, even with a write token');
db()->prepare('UPDATE backups SET storage_path = ? WHERE id = ?')->execute([sys_get_temp_dir() . '/papi-does-not-exist.xml', $bN]);
$r = pa_api("/backups/{$bN}/download", pa_bearer($adminWT));
T::ok($r['status'] === 404 && $r['body'] === pa_api("/backups/{$missing}/download", pa_bearer($adminWT))['body'], 'a backup without its file: the same 404');

$cat = pa_api('/actions', pa_bearer($techWT))['json']['data'] ?? [];
$catIds = array_column($cat, 'action');
$expect = array_values(array_filter(array_keys(agent_command_catalog()), fn($a) => !agent_action_is_internal($a) && !in_array($a, PAPI_ACTIONS_EXCLUDED, true)));
T::eq($expect, $catIds, '/actions: the UI\'s catalogue without internal actions and retrieve_config');
T::ok(!in_array('ssh_key_deploy', $catIds, true), 'ssh_key_deploy (internal) is not offered');
$allowed = array_column($cat, 'allowed', 'action');
T::ok(($allowed['service_status'] ?? null) === true && ($allowed['service_restart'] ?? null) === true && ($allowed['reboot'] ?? null) === false,
    'for a technician: LOW and MEDIUM allowed, HIGH not');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Writes: scope, role and customer scope, checked on every request');
$ack = fn(int $id, string $token, array $opt = []) => pa_post("/alerts/{$id}/acknowledge", $token, $opt['body'] ?? ['note' => 'seen'], $opt);
$writeRoutes = [
    'POST /alerts/{id}/acknowledge' => fn($id, $t) => pa_post("/alerts/{$id}/acknowledge", $t, ['note' => 'x']),
    'POST /alerts/{id}/resolve'     => fn($id, $t) => pa_post("/alerts/{$id}/resolve", $t, ['note' => 'x']),
    'POST /firewalls/{id}/backups'  => fn($id, $t) => pa_post("/firewalls/{$id}/backups", $t, []),
    'POST /firewalls/{id}/actions'  => fn($id, $t) => pa_post("/firewalls/{$id}/actions", $t, ['action' => 'service_status', 'parameters' => ['service' => 'unbound']]),
];
$snapshot = function () use ($fwA, $fwB, $fwN, $iA, $iB, $iN, $countRows, $incStatus) {
    return [$countRows('firewall_commands', $fwA), $countRows('firewall_commands', $fwB), $countRows('firewall_commands', $fwN),
            $countRows('backups', $fwA), $countRows('backups', $fwB), $countRows('backups', $fwN), $incStatus($iA), $incStatus($iB), $incStatus($iN)];
};
$before = $snapshot();

// A read token cannot write.
foreach ($writeRoutes as $name => $call) {
    $id = str_contains($name, '/alerts/') ? $iA : $fwA;
    $r = $call($id, $techToken);
    T::ok($r['status'] === 403 && ($r['json']['error']['code'] ?? '') === 'insufficient_scope', "{$name} with a read token: 403 insufficient_scope");
}
// A read-only role cannot write, even with a write token.
foreach ($writeRoutes as $name => $call) {
    $id = str_contains($name, '/alerts/') ? $iA : $fwA;
    $r = $call($id, $roWT);
    T::ok($r['status'] === 403 && ($r['json']['error']['code'] ?? '') === 'forbidden', "{$name} as read-only with a write token: 403 forbidden");
}
// Another customer's object: the same 404 as a missing one, and nothing happens.
foreach ($writeRoutes as $name => $call) {
    $isAlert = str_contains($name, '/alerts/');
    $gone = $call($missing, $techWT);
    foreach ($isAlert ? [$iB, $iN] : [$fwB, $fwN] as $oid) {
        $r = $call($oid, $techWT);
        T::ok($r['status'] === 404 && $r['body'] === $gone['body'], "{$name} on another customer's object (#{$oid}): 404, byte-identical to a missing one");
    }
}
T::eq($before, $snapshot(), 'none of those refused writes changed anything (commands, backups, incident status)');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.denied' AND user_id = {$ro['user_id']} AND message LIKE '%public API%'")->fetchColumn() >= 4,
    'the read-only user\'s attempts are audited as authorisation denials');

// The role is read on every request: a technician demoted to read-only loses write access at once.
db()->prepare("UPDATE users SET role = 'readonly' WHERE id = ?")->execute([$tech['user_id']]);
T::eq(403, $ack($iA, $techWT)['status'], 'demoted to read-only: the write token is refused on the next request');
db()->prepare("UPDATE users SET role = 'technician' WHERE id = ?")->execute([$tech['user_id']]);
T::eq('open', $incStatus($iA), 'and the incident was not touched');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Writes: acknowledge and resolve incidents');
$r = $ack($iA, $techWT);
T::ok($r['status'] === 200 && ($r['json']['changed'] ?? null) === true && ($r['json']['data']['status'] ?? '') === 'acknowledged'
    && ($r['json']['data']['acknowledged_by'] ?? '') === $tech['username'], 'acknowledge: 200, changed, acknowledged by the token\'s user');
T::eq('acknowledged', $incStatus($iA), 'the incident is acknowledged');
$r = $ack($iA, $techWT);
T::ok($r['status'] === 200 && ($r['json']['changed'] ?? null) === false, 'acknowledging again is harmless: 200, changed false');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM alert_incident_events WHERE incident_id = {$iA} AND event = 'acknowledged'")->fetchColumn(), 'one timeline event, not two');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'alert.acknowledged' AND object_id = '{$iA}' AND user_id = {$tech['user_id']}")->fetchColumn() === 1,
    'the acknowledgement is audited as the user');
foreach ([['note' => str_repeat('n', 256)], ['note' => ['x']], ['comment' => 'x']] as $bad) {
    $r = pa_post("/alerts/{$iA}/acknowledge", $techWT, $bad);
    T::ok($r['status'] === 400 && ($r['json']['error']['code'] ?? '') === 'invalid_body', 'acknowledge refuses ' . substr(json_encode($bad), 0, 40));
}
$r = pa_post("/alerts/{$iA}/resolve", $techWT, ['note' => 'fixed the uplink']);
T::ok($r['status'] === 200 && ($r['json']['changed'] ?? null) === true && ($r['json']['data']['status'] ?? '') === 'resolved', 'resolve: 200, resolved');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'alert.resolved' AND object_id = '{$iA}' AND actor_type = 'user' AND user_id = {$tech['user_id']}")->fetchColumn() === 1,
    'the resolution is audited as the user, not the system');
T::ok((string)db()->query("SELECT detail FROM alert_incident_events WHERE incident_id = {$iA} AND event = 'resolved'")->fetchColumn() === "Resolved through the API by {$tech['username']}: fixed the uplink",
    'the timeline says who resolved it and why');
$r = pa_post("/alerts/{$iA}/resolve", $techWT, []);
T::ok($r['status'] === 200 && ($r['json']['changed'] ?? null) === false, 'resolving again: 200, changed false');
$r = $ack($iA, $techWT);
T::ok($r['status'] === 409 && ($r['json']['error']['code'] ?? '') === 'invalid_state', 'acknowledging a resolved incident: 409 invalid_state');
$r = pa_api("/alerts/{$iA}", pa_bearer($techWT));
T::eq('resolved', $r['json']['data']['status'] ?? null, 'GET /alerts/{id} shows a resolved incident too');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Writes: a configuration backup through the shared queue');
$nB = $countRows('backups', $fwA);
$nC = $countRows('firewall_commands', $fwA);
$r = pa_post("/firewalls/{$fwA}/backups", $techWT, ['description' => 'before the change window']);
T::ok($r['status'] === 202 && ($r['json']['data']['backup']['state'] ?? '') === 'pending' && ($r['json']['data']['command']['action'] ?? '') === 'retrieve_config',
    "202: a pending backup and its queued command (HTTP {$r['status']})");
T::ok($countRows('backups', $fwA) === $nB + 1 && $countRows('firewall_commands', $fwA) === $nC + 1, 'one backups row and one command');
$newCmd = db()->query("SELECT * FROM firewall_commands WHERE firewall_id = {$fwA} ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
T::ok($newCmd && (int)$newCmd['queued_by_user_id'] === $tech['user_id'] && str_contains((string)$newCmd['command'], 'upload_backup.php') && (int)$newCmd['is_raw'] === 0,
    'queued by the user, as the structured backup upload');
T::ok(($r['json']['data']['backup']['description'] ?? '') === 'before the change window', 'with the description given');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'command.action' AND object_id = '" . (int)$newCmd['id'] . "' AND user_id = {$tech['user_id']}")->fetchColumn() === 1,
    'queue_firewall_command() audited it');
T::eq(400, pa_post("/firewalls/{$fwA}/backups", $techWT, ['description' => str_repeat('d', 300)])['status'], 'a description over 255 characters is refused');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Writes: agent actions, only those the UI lets the role queue');
$act = fn(int $fw, string $token, array $body, array $opt = []) => pa_post("/firewalls/{$fw}/actions", $token, $body, $opt);
$n0 = $countRows('firewall_commands', $fwA);
$r = $act($fwA, $techWT, ['action' => 'service_status', 'parameters' => ['service' => 'unbound']]);
T::ok($r['status'] === 202 && ($r['json']['data']['action'] ?? '') === 'service_status' && ($r['json']['data']['risk'] ?? '') === 'LOW', 'LOW risk (service_status): queued, 202');
$r = $act($fwA, $techWT, ['action' => 'service_restart', 'parameters' => ['service' => 'unbound']]);
T::ok($r['status'] === 202 && ($r['json']['data']['risk'] ?? '') === 'MEDIUM', 'MEDIUM risk (service_restart): queued for a technician');
$r = $act($fwA, $techWT, ['action' => 'reboot']);
T::ok($r['status'] === 403 && ($r['json']['error']['code'] ?? '') === 'forbidden', 'HIGH risk (reboot): 403 for a technician, as on the web');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'authz.denied' AND user_id = {$tech['user_id']} AND metadata LIKE '%command.privileged%'")->fetchColumn() >= 1,
    'and audited');
T::eq($n0 + 2, $countRows('firewall_commands', $fwA), 'exactly the two allowed commands were queued');
$r = $act($fwN, $adminWT, ['action' => 'reboot', 'parameters' => ['delay_minutes' => 5]]);
T::eq(202, $r['status'], 'an administrator may queue a reboot, as on the web');

$nA = $countRows('firewall_commands', $fwA);
$key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEexampleEXAMPLEexampleEXAMPLE0000 attacker@example';
$unknown = $act($fwA, $adminWT, ['action' => 'no_such_action']);
foreach ([$adminWT, $techWT] as $t) {
    $r = $act($fwA, $t, ['action' => 'ssh_key_deploy', 'parameters' => ['public_key' => $key]]);
    T::ok($r['status'] === 400 && $r['body'] === $unknown['body'], 'the internal action ssh_key_deploy: refused, byte-identical to an unknown action');
}
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'command.action' AND success = 0 AND message LIKE '%internal action (public API)%'")->fetchColumn() >= 2,
    'and the attempt is audited');
$r = $act($fwA, $adminWT, ['action' => 'retrieve_config']);
T::ok($r['status'] === 400 && str_contains($r['json']['error']['message'] ?? '', '/backups'), 'retrieve_config is pointed to the backups route');
foreach ([['action' => 'service_restart', 'parameters' => ['service' => 'sh; reboot']], ['action' => 'ping', 'parameters' => ['target' => '$(id)']],
          ['action' => 'service_status', 'parameters' => ['service' => 'unbound', 'extra' => 1]], ['action' => 'service_status', 'command' => 'id'],
          ['action' => ['x']], ['parameters' => []], ['action' => 'raw', 'parameters' => ['command' => 'id']]] as $bad) {
    $r = $act($fwA, $adminWT, $bad);
    T::ok($r['status'] === 400 && ($r['json']['error']['code'] ?? '') === 'invalid_body', 'refused: ' . substr(json_encode($bad), 0, 70));
}
T::eq($nA, $countRows('firewall_commands', $fwA), 'none of the refused actions queued anything');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE action = 'ssh_key_deploy' AND firewall_id IN ({$fwA}, {$fwB}, {$fwN})")->fetchColumn(), 'no key deployment exists');
T::eq(0, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE is_raw = 1 AND queued_by_user_id IN ({$tech['user_id']}, {$admin['user_id']})")->fetchColumn(), 'and no raw shell came through the API');
$src = (string)file_get_contents(TEST_ROOT . '/inc/public_api.php');
T::ok(!preg_match('/INSERT\s+INTO\s+firewall_commands/i', $src) && substr_count($src, 'queue_firewall_command(') >= 2, 'the API queues only through queue_firewall_command()');
T::ok(!preg_match('~inc/(policy|firewall_policy|security/)~', $src) && !str_contains($src, 'template.apply') && !str_contains($src, "'is_raw' => true"),
    'and touches neither the policy pipeline nor raw shell');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Writes: method, media type and body');
$gone = pa_post("/alerts/{$iB}/acknowledge", $techWT, ['note' => 'x']);
foreach (['PUT', 'PATCH', 'DELETE'] as $meth) {
    $r = pa_post("/alerts/{$iN}/acknowledge", $adminWT, [], ['method' => $meth]);
    T::ok($r['status'] === 405 && ($r['json']['error']['code'] ?? '') === 'method_not_allowed', "{$meth} on a write route: 405");
}
T::eq(405, pa_api("/firewalls/{$fwA}/actions", pa_bearer($adminWT))['status'], 'GET on a POST-only route: 405');
T::eq(405, pa_post("/alerts/{$iN}", $adminWT, [])['status'], 'POST on a GET-only route: 405');
$r = pa_post("/alerts/{$iN}/acknowledge", $adminWT, ['note' => 'x'], ['headers' => ['Content-Type' => null]]);
T::ok($r['status'] === 415 && ($r['json']['error']['code'] ?? '') === 'unsupported_media_type', 'no Content-Type: 415');
foreach (['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x', 'application/jsonx'] as $ct) {
    T::eq(415, pa_post("/alerts/{$iN}/acknowledge", $adminWT, ['note' => 'x'], ['headers' => ['Content-Type' => $ct]])['status'], "Content-Type {$ct}: 415");
}
T::eq('open', $incStatus($iN), 'none of them acknowledged anything');
$r = pa_post("/firewalls/{$fwN}/actions", $adminWT, ['action' => 'ping', 'parameters' => ['target' => str_repeat('a', 9000)]]);
T::ok($r['status'] === 413 && ($r['json']['error']['code'] ?? '') === 'payload_too_large', 'a body over 8192 bytes: 413');
$r = pa_post("/firewalls/{$fwN}/actions", $adminWT, '{"action":"service_status"}', ['server' => ['CONTENT_LENGTH' => '100000']]);
T::eq(413, $r['status'], 'a Content-Length over the limit: 413 before the body is used');
foreach (['[1,2]', 'not json', '"x"', '{"note":', '{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":1}}}}}}}}}'] as $body) {
    $r = pa_post("/alerts/{$iN}/acknowledge", $adminWT, $body);
    T::ok($r['status'] === 400 && ($r['json']['error']['code'] ?? '') === 'invalid_body', 'body ' . substr($body, 0, 20) . ': 400 invalid_body');
}
$r = pa_post("/alerts/{$iN}/acknowledge", $adminWT, ['note' => 'charset ok'], ['headers' => ['Content-Type' => 'application/json; charset=utf-8']]);
T::eq(200, $r['status'], 'application/json with a charset parameter is accepted');
$r = pa_post("/alerts/{$iN}/acknowledge", null, ['note' => 'x']);
T::eq(401, $r['status'], 'a write without a token: 401');
$r = pa_post("/alerts/{$iN}/acknowledge", null, ['note' => 'x'], ['session' => $admin, 'headers' => ['Content-Type' => 'application/json', 'X-CSRF-Token' => $csrf]]);
T::eq(401, $r['status'], 'a signed-in administrator\'s session with its CSRF token cannot write either');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Writes: idempotency');
$nN = $countRows('firewall_commands', $fwN);
$body = ['action' => 'service_status', 'parameters' => ['service' => 'unbound']];
$first = $act($fwN, $adminWT, $body, ['key' => 'deploy-2026-12-15-a']);
$second = $act($fwN, $adminWT, $body, ['key' => 'deploy-2026-12-15-a']);
T::ok($first['status'] === 202 && $second['status'] === 202 && $first['body'] === $second['body'], 'the same key and body: the first response again');
T::eq($nN + 1, $countRows('firewall_commands', $fwN), 'and only one command was queued');
T::ok((int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'api.write' AND message LIKE '%idempotent replay%' AND user_id = {$admin['user_id']}")->fetchColumn() >= 1,
    'the replay is audited as one');
$r = $act($fwN, $adminWT, ['action' => 'service_status', 'parameters' => ['service' => 'dnsmasq']], ['key' => 'deploy-2026-12-15-a']);
T::ok($r['status'] === 422 && ($r['json']['error']['code'] ?? '') === 'idempotency_key_reused', 'the same key with another body: 422');
$r = $act($fwN, $adminWT, $body, ['key' => 'deploy-2026-12-15-b']);
T::eq($nN + 2, $countRows('firewall_commands', $fwN), 'a new key: a new command');
$r = $act($fwA, $techWT, $body, ['key' => 'deploy-2026-12-15-a']);
T::ok($r['status'] === 202 && ($r['json']['data']['firewall']['id'] ?? null) === $fwA, 'keys belong to a token: another token\'s same key is its own');
foreach (['short', str_repeat('k', 101), 'has space here', 'semi;colon!'] as $badKey) {
    T::eq(400, $act($fwN, $adminWT, $body, ['key' => $badKey])['status'], 'a malformed key is refused: ' . json_encode($badKey));
}
// Replays re-check everything first: the role and the scope apply now, not as they were.
$k = 'tech-backup-0001';
$r1 = pa_post("/firewalls/{$fwA}/backups", $techWT, [], ['key' => $k]);
db()->prepare("UPDATE users SET role = 'readonly' WHERE id = ?")->execute([$tech['user_id']]);
$r2 = pa_post("/firewalls/{$fwA}/backups", $techWT, [], ['key' => $k]);
db()->prepare("UPDATE users SET role = 'technician' WHERE id = ?")->execute([$tech['user_id']]);
T::ok($r1['status'] === 202 && $r2['status'] === 403, 'a replay after a demotion is refused, not replayed');
scope_set_customers($tech['user_id'], [$birch]);
$r3 = pa_post("/firewalls/{$fwA}/backups", $techWT, [], ['key' => $k]);
scope_set_customers($tech['user_id'], [$acme]);
T::eq(404, $r3['status'], 'a replay after the scope moved away: 404');
$r4 = pa_post("/firewalls/{$fwA}/backups", $techWT, [], ['key' => $k]);
T::ok($r4['status'] === 202 && $r4['body'] === $r1['body'], 'with access restored, the stored first response');
db()->prepare('INSERT INTO api_idempotency_keys (token_id, idem_key, request_sha256) VALUES (?, ?, ?)')->execute([$adminW['id'], 'inflight-key-1', str_repeat('0', 64)]);
$r = $act($fwN, $adminWT, $body, ['key' => 'inflight-key-1']);
T::eq(422, $r['status'], 'a key whose stored request differs is refused even while it runs');
db()->prepare('UPDATE api_idempotency_keys SET request_sha256 = ? WHERE token_id = ? AND idem_key = ?')
    ->execute([hash('sha256', "POST /firewalls/{$fwN}/actions\n" . json_encode($body)), $adminW['id'], 'inflight-key-1']);
$r = $act($fwN, $adminWT, $body, ['key' => 'inflight-key-1']);
T::ok($r['status'] === 409 && ($r['json']['error']['code'] ?? '') === 'idempotency_in_progress', 'the same request while the first still runs: 409');
db()->prepare('UPDATE api_idempotency_keys SET created_at = NOW() - INTERVAL 10 MINUTE WHERE token_id = ? AND idem_key = ?')->execute([$adminW['id'], 'inflight-key-1']);
$nN = $countRows('firewall_commands', $fwN);
T::eq(202, $act($fwN, $adminWT, $body, ['key' => 'inflight-key-1'])['status'], 'an abandoned claim (older than 5 minutes) no longer blocks the key');
db()->prepare('UPDATE api_idempotency_keys SET created_at = NOW() - INTERVAL 25 HOUR WHERE token_id = ?')->execute([$adminW['id']]);
$act($fwN, $adminWT, $body, ['key' => 'deploy-2026-12-15-a']);
T::eq($nN + 2, $countRows('firewall_commands', $fwN), 'after 24 hours a key is forgotten and the request runs again');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Writes: rate limit and audit');
pa_setting('api_write_rate_limit_per_minute', '3');
if ((int)date('s') > 50) { sleep(61 - (int)date('s')); }
db()->exec('DELETE FROM api_rate_limits');
$auditBefore = (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'api.write' AND user_id = {$admin['user_id']}")->fetchColumn();
$codes = [];
for ($i = 0; $i < 5; $i++) { $codes[] = $ack($iN, $adminWT)['status']; }
T::eq([200, 200, 200, 429, 429], $codes, '3 writes per minute: the 4th is refused with 429');
$r = $ack($iN, $adminWT);
T::eq(['error' => ['code' => 'rate_limited', 'message' => 'Too many requests']], $r['json'], 'with the documented error shape');
T::eq(200, pa_api("/alerts/{$iN}", pa_bearer($adminWT))['status'], 'reads are not counted against the write limit');
T::ok($ack($iA, $techWT)['status'] !== 429, 'the write limit is per token: another token\'s writes are unaffected');
T::eq(3, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'api.write' AND user_id = {$admin['user_id']}")->fetchColumn() - $auditBefore,
    'the refused writes are not audited one by one');
pa_setting('api_write_rate_limit_per_minute', '1000');
db()->exec('DELETE FROM api_rate_limits');
$aw = db()->query("SELECT * FROM audit_log WHERE action = 'api.write' AND user_id = {$tech['user_id']} AND success = 1 AND object_id = '{$iA}' ORDER BY id LIMIT 1")->fetch(PDO::FETCH_ASSOC);
$md = json_decode((string)($aw['metadata'] ?? ''), true) ?: [];
T::ok($aw && ($md['route'] ?? '') === 'POST /alerts/{id}/acknowledge' && ($md['status'] ?? 0) === 200 && ($md['api_access_id'] ?? 0) === $techW['id'] && $aw['object_type'] === 'incident',
    'every write is audited as api.write: route, status, token id and object');
$den = db()->query("SELECT metadata FROM audit_log WHERE action = 'api.write' AND user_id = {$ro['user_id']} AND success = 0 ORDER BY id LIMIT 1")->fetchColumn();
T::ok(str_contains((string)$den, '"error":"forbidden"'), 'refusals too, with the error code');
$sc = db()->query("SELECT metadata FROM audit_log WHERE action = 'api.write' AND user_id = {$tech['user_id']} AND success = 0 AND metadata LIKE '%insufficient_scope%' LIMIT 1")->fetchColumn();
T::ok($sc !== false, 'and a read token\'s write attempt');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Alert paging: the real total, and offsets past 500');
$bulkFw = pa_firewall('__papi_fw_bulk__', $acme);
$vals = [];
$params = [];
for ($i = 0; $i < 519; $i++) {   // plus the one pa_firewall() made: 520
    $vals[] = "(?, ?, 'test.bulk', 'info', 'open', ?, ?, 'bulk', NOW() - INTERVAL {$i} SECOND, NOW())";
    array_push($params, hash('sha256', "bulk{$bulkFw}-{$i}"), "bulk{$bulkFw}-{$i}", $bulkFw, $acme);
}
db()->prepare('INSERT INTO alert_incidents (dedupe_key, dedupe_source, alert_type, severity, status, firewall_id, customer_id, title, first_seen_at, last_seen_at) VALUES ' . implode(',', $vals))
    ->execute($params);
$q = ['firewall_id' => (string)$bulkFw];
$r = pa_api('/alerts', pa_bearer($techWT), ['query' => $q + ['limit' => '20', 'offset' => '510']]);
T::ok($r['status'] === 200 && count($r['json']['data'] ?? []) === 10 && ($r['json']['pagination']['total'] ?? null) === 520 && $r['json']['pagination']['next_offset'] === null,
    "offset 510 of 520: the last 10, total 520 (HTTP {$r['status']})");
$walk = [];
for ($off = 0; $off < 520; $off += 200) {
    $walk = array_merge($walk, pa_ids(pa_api('/alerts', pa_bearer($techWT), ['query' => $q + ['limit' => '200', 'offset' => (string)$off]])));
}
T::ok(count($walk) === 520 && count(array_unique($walk)) === 520, 'walking the pages visits all 520 incidents once');
T::eq(500, count(alert_open_incidents(['firewall_id' => $bulkFw], 1000)), 'the Alerts page function keeps its 500 window');
$_SESSION = ['user_id' => $tech['user_id'], 'username' => $tech['username'], 'role' => 'technician'];
T::eq(520, alert_incident_count(['firewall_id' => $bulkFw]), 'alert_incident_count() for a scoped user');
$_SESSION = [];
scope_set_customers($tech['user_id'], [$birch]);
$r = pa_api('/alerts', pa_bearer($techWT), ['query' => $q]);
T::ok(($r['json']['pagination']['total'] ?? null) === 0 && ($r['json']['data'] ?? null) === [], 'scoped away from the customer: total 0, not 520');
scope_set_customers($tech['user_id'], [$acme]);
$all = pa_api('/alerts', pa_bearer($adminWT), ['query' => ['status' => 'open', 'limit' => '1']]);
T::eq((int)db()->query("SELECT COUNT(*) FROM alert_incidents WHERE status = 'open'")->fetchColumn(), $all['json']['pagination']['total'] ?? null,
    'an administrator\'s total equals the open incidents in the database');

// ---------------------------------------------------------------------------------------------------------------------
T::group('A password change or deactivation revokes every token');
$pwUser = pa_user('technician');
$t1 = papi_token_create($pwUser['user_id'], 'one', 30, ['read'])['token'];
$t2 = papi_token_create($pwUser['user_id'], 'two', null, ['read', 'write'])['token'];
T::ok(pa_api('/me', pa_bearer($t1))['status'] === 200 && pa_api('/me', pa_bearer($t2))['status'] === 200, 'both tokens work');
pa_profile_post($pwUser, ['action' => 'change_password', 'current_password' => 'wrong', 'new_password' => 'another horse battery 7', 'confirm_password' => 'another horse battery 7']);
T::eq(200, pa_api('/me', pa_bearer($t1))['status'], 'a refused password change revokes nothing');
$r = pa_profile_post($pwUser, ['action' => 'change_password', 'current_password' => PW, 'new_password' => 'another horse battery 7', 'confirm_password' => 'another horse battery 7']);
T::ok(pa_api('/me', pa_bearer($t1))['status'] === 401 && pa_api('/me', pa_bearer($t2))['status'] === 401, 'changing the password on the profile page: both tokens 401');
T::ok(str_contains($r['body'], 'API token(s) were revoked'), 'and the page says so');
T::eq(1, (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'api_token.revoke_all' AND object_id = '{$pwUser['user_id']}' AND message LIKE '2 API token(s) revoked: password changed'")->fetchColumn(),
    'audited once, with the count and the reason');

$resetUser = pa_user('readonly');
$t3 = papi_token_create($resetUser['user_id'], 'three', 30)['token'];
$u = db()->query("SELECT * FROM users WHERE id = {$resetUser['user_id']}")->fetch(PDO::FETCH_ASSOC);
call_endpoint('users.php', ['method' => 'POST', 'session' => $admin, 'post' => ['csrf' => $csrf, 'edit_user' => '1', 'user_id' => (string)$resetUser['user_id'],
    'first_name' => '', 'last_name' => '', 'username' => $u['username'], 'email' => '', 'role' => 'readonly', 'password' => '']]);
T::eq(200, pa_api('/me', pa_bearer($t3))['status'], 'an administrator editing the user without a new password revokes nothing');
call_endpoint('users.php', ['method' => 'POST', 'session' => $admin, 'post' => ['csrf' => $csrf, 'edit_user' => '1', 'user_id' => (string)$resetUser['user_id'],
    'first_name' => '', 'last_name' => '', 'username' => $u['username'], 'email' => '', 'role' => 'readonly', 'password' => 'reset horse battery 99']]);
T::eq(401, pa_api('/me', pa_bearer($t3))['status'], 'an administrator\'s password reset revokes the user\'s tokens');

$deactUser = pa_user('technician');
$t4 = papi_token_create($deactUser['user_id'], 'four', 30)['token'];
call_endpoint('users.php', ['method' => 'POST', 'session' => $admin, 'post' => ['csrf' => $csrf, 'set_active' => 'deactivate', 'user_id' => (string)$deactUser['user_id']]]);
T::eq(401, pa_api('/me', pa_bearer($t4))['status'], 'deactivating the account: 401');
call_endpoint('users.php', ['method' => 'POST', 'session' => $admin, 'post' => ['csrf' => $csrf, 'set_active' => 'activate', 'user_id' => (string)$deactUser['user_id']]]);
T::eq(1, (int)db()->query("SELECT is_active FROM users WHERE id = {$deactUser['user_id']}")->fetchColumn(), 'the account is active again');
T::eq(401, pa_api('/me', pa_bearer($t4))['status'], 'and its tokens stay revoked');

$selfAdmin = pa_user('admin', bin2hex(random_bytes(16)));
$t5 = papi_token_create($selfAdmin['user_id'], 'five', 30)['token'];
call_endpoint('users.php', ['method' => 'POST', 'session' => $selfAdmin, 'post' => ['csrf' => $csrf, 'change_password' => '1', 'new_password' => 'own new horse 123', 'confirm_password' => 'own new horse 123']]);
T::eq(401, pa_api('/me', pa_bearer($t5))['status'], 'an administrator changing their own password on the Users page: revoked');
$others = papi_token_create($formUser['user_id'], 'bystander', 30)['token'];
T::eq(200, pa_api('/me', pa_bearer($others))['status'], 'other users\' tokens are untouched');
// Static: every place that stores a new password hash revokes the tokens in the same branch.
foreach (['profile.php', 'users.php'] as $f) {
    $code = (string)file_get_contents(TEST_ROOT . '/' . $f);
    preg_match_all('/UPDATE users SET[^"\']*password = \?/', $code, $mm, PREG_OFFSET_CAPTURE);
    foreach ($mm[0] as [$sql, $at]) {
        $next = strpos($code, 'papi_tokens_revoke_for_user(', $at);
        $nextUpdate = strpos($code, 'UPDATE users SET', $at + 10);
        T::ok($next !== false && ($nextUpdate === false || $next < $nextUpdate) && $next - $at < 800, "{$f}: the password write at offset {$at} is followed by the token revocation");
    }
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('No secrets in any response');
foreach ([$adminToken, $techToken] as $t) {
    foreach (['/me', '/firewalls?limit=200', '/alerts?limit=200'] as $p) {
        [$path, $qs] = array_pad(explode('?', $p, 2), 2, '');
        parse_str($qs, $q);
        pa_api($path, pa_bearer($t), ['query' => $q]);
    }
    foreach ([$fwA, $fwB, $fwN] as $id) {
        foreach (['', '/health', '/vulnerabilities'] as $sub) { pa_api("/firewalls/{$id}{$sub}", pa_bearer($t)); }
    }
    foreach (['/customers', '/sites', '/backups', '/commands', '/actions'] as $p) { pa_api($p, pa_bearer($t), ['query' => $p === '/actions' ? [] : ['limit' => '200']]); }
    foreach ([[$acme, $birch], [$siteA, $siteB], [$bA, $bB, $bN], [$cA, $cB, $cN, $cRaw], [$iA, $iB, $iN]] as $k => $ids) {
        $base = ['/customers/', '/sites/', '/backups/', '/commands/', '/alerts/'][$k];
        foreach ($ids as $id) { pa_api($base . $id, pa_bearer($t)); }
    }
}
$joined = implode("\n", $allBodies);
T::ok(count($allBodies) > 100, count($allBodies) . ' responses collected');
T::ok(!str_contains($joined, 'SECRETMARK_'), 'no credential, key, hardware id, address, peer or alert metadata marker appears');
T::ok(!preg_match('/198\.51\.100\.7[123]|192\.0\.2\.73/', $joined), 'no firewall address appears');
foreach ([$techToken, $adminToken, $roToken, $otherToken] as $t) {
    T::ok(!str_contains($joined, $t), 'no token appears in a response');
}
$hashes = db()->query('SELECT token_sha256 FROM api_tokens')->fetchAll(PDO::FETCH_COLUMN);
T::ok(!array_filter($hashes, fn($x) => str_contains($joined, $x)), 'no token hash appears');
T::ok(!preg_match('/"(password|api_key|api_secret|agent_api_key|agent_api_secret|ssh_private_key|ssh_public_key|hardware_id|totp_secret|token_sha256|psk|metadata|peer|endpoint|address|monitor|wan_ip|lan_ip|ip_address|email|phone|contact_person|notes|storage_path|backup_file|result)"\s*:/', $joined),
    'no secret-bearing field name appears');
T::ok(!str_contains($joined, '$2y$') && !str_contains($joined, 'PRIVATE KEY'), 'no password hash or private key');
$scrubbed = papi_scrub(['ok' => 'x', 'agent_api_secret' => 'y', 'nested' => [['ssh_private_key' => 'z', 'pem' => "-----BEGIN RSA PRIVATE KEY-----\nabc", 'h' => '$2y$10$abcdefghijklmnopqrstuv']]]);
T::eq(['ok' => 'x', 'nested' => [['pem' => CONFIG_SECRET_MASK, 'h' => CONFIG_SECRET_MASK]]], $scrubbed, 'the output scrubber drops secret keys and masks key material');

// ---------------------------------------------------------------------------------------------------------------------
T::group('Rate limits');
pa_setting('api_rate_limit_per_minute', '10');
if ((int)date('s') > 45) { sleep(61 - (int)date('s')); }   // keep the burst inside one minute window
db()->exec('DELETE FROM api_rate_limits');
$codes = [];
for ($i = 0; $i < 12; $i++) { $codes[] = pa_api('/me', pa_bearer($adminToken))['status']; }
T::eq(array_merge(array_fill(0, 10, 200), [429, 429]), $codes, '10 per minute: the 11th request is refused with 429');
$r = pa_api('/me', pa_bearer($adminToken));
T::eq(['error' => ['code' => 'rate_limited', 'message' => 'Too many requests']], $r['json'], 'with the documented error shape');
T::eq(200, pa_api('/me', pa_bearer($techToken))['status'], 'the limit is per token: another token is unaffected');
pa_setting('api_rate_limit_per_minute', '1000');

$ip = '198.51.100.99';
$before = (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'api.auth_failed' AND source_ip = '{$ip}'")->fetchColumn();
$codes = [];
for ($i = 0; $i < PAPI_FAIL_LIMIT + 3; $i++) { $codes[] = pa_api('/me', pa_bearer('opnm_' . str_repeat('B', 43)), ['ip' => $ip])['status']; }
T::eq(array_merge(array_fill(0, PAPI_FAIL_LIMIT, 401), [429, 429, 429]), $codes, 'failed authentications per address: 429 after ' . PAPI_FAIL_LIMIT);
$after = (int)db()->query("SELECT COUNT(*) FROM audit_log WHERE action = 'api.auth_failed' AND source_ip = '{$ip}'")->fetchColumn();
T::eq(PAPI_FAIL_LIMIT, $after - $before, 'and the audit log records at most the limit (no flooding)');
T::eq(200, pa_api('/me', pa_bearer($techToken), ['ip' => '198.51.100.98'])['status'], 'other addresses are unaffected');

// ---------------------------------------------------------------------------------------------------------------------
T::group('The OpenAPI document lists exactly the implemented routes');
$spec = (string)@file_get_contents(TEST_ROOT . '/docs/api/openapi.yaml');
T::ok(str_starts_with(trim($spec), 'openapi: 3.1'), 'docs/api/openapi.yaml is OpenAPI 3.1');
// Every operation in the spec, as "METHOD /path", read line by line: a path at two spaces, its operations at four.
$specOps = [];
$curPath = null;
foreach (preg_split('/\R/', $spec) as $line) {
    if (preg_match('~^(\S)~', $line)) { $curPath = null; }
    if (preg_match('~^  (/[^\s:]*):\s*$~', $line, $mm)) { $curPath = $mm[1]; continue; }
    if ($curPath !== null && preg_match('~^    (get|put|post|patch|delete|head|options|trace):\s*$~', $line, $mm)) {
        $specOps[] = strtoupper($mm[1]) . ' ' . $curPath;
    }
}
sort($specOps);
$routes = array_keys(papi_routes());
sort($routes);
T::eq($routes, $specOps, 'operations in the spec = routes in papi_routes(), method and path');
T::ok(count($routes) === count(array_unique($routes)) && !array_diff(array_unique(array_map(fn($k) => explode(' ', $k)[0], $routes)), ['GET', 'POST']),
    'routes use GET and POST only');
T::ok(str_contains($spec, 'bearerFormat') && preg_match('~^security:\s*\n\s*- bearerAuth: \[\]~m', $spec) === 1, 'bearer security applies to every operation');
$doc = (string)@file_get_contents(TEST_ROOT . '/docs/API.md');
foreach ($routes as $route) {
    [$meth, $tpl] = explode(' ', $route, 2);
    T::ok(str_contains($doc, "`{$meth} {$tpl}`"), "docs/API.md documents {$route}");
}
foreach (array_filter($routes, fn($k) => str_starts_with($k, 'POST ')) as $route) {
    $tpl = explode(' ', $route, 2)[1];
    $blockAt = strpos($spec, "\n  {$tpl}:\n");
    $block = $blockAt === false ? '' : substr($spec, $blockAt, (strpos($spec, "\n  /", $blockAt + 3) ?: strlen($spec)) - $blockAt);
    T::ok(str_contains($block, "IdempotencyKey") && str_contains($block, "'415'") && str_contains($block, "'413'"),
        "the spec gives {$route} the Idempotency-Key header and the 413/415 answers");
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('Static guards');
$fc = (string)file_get_contents(TEST_ROOT . '/api/v1/index.php');
T::ok(!preg_match('~require_once[^;]*inc/bootstrap\.php~', $fc) && !str_contains($fc, 'session_start'), 'the front controller loads no session bootstrap');
T::ok(!preg_match('/\b(INSERT|UPDATE|DELETE)\b/', preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', $fc)), 'and writes nothing itself');

exit(T::summary());
