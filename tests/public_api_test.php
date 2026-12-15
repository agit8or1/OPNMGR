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
$savedSettings = db()->query("SELECT name, value FROM settings WHERE name IN ('public_api_enabled','api_rate_limit_per_minute')")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use (&$made, $savedSettings) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    foreach (['firewall_gateways', 'firewall_vpn_tunnels', 'firewall_services', 'firewall_certificates', 'firewall_carp',
              'firewall_vulnerable_packages', 'alert_incidents'] as $t) {
        $del("DELETE FROM {$t} WHERE firewall_id = ?", $made['firewalls']);
    }
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM api_tokens WHERE user_id = ?', $made['users']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    db()->exec("DELETE FROM api_rate_limits");
    db()->exec("DELETE FROM settings WHERE name IN ('public_api_enabled','api_rate_limit_per_minute')");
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
    db()->prepare('UPDATE firewalls SET vulns_checked_at = NOW() WHERE id = ?')->execute([$id]);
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
        // Spread over many source addresses so the failed-authentication limit (per address) only bites where tested.
        'remote_addr' => $opt['ip'] ?? ('203.0.113.' . (1 + ($GLOBALS['ipSeq'] = (($GLOBALS['ipSeq'] ?? 0) + 1) % 250))),
        'server'      => ['REQUEST_URI' => '/api/v1/?' . http_build_query($get), 'SCRIPT_NAME' => '/api/v1/index.php'] + ($opt['server'] ?? []),
    ]);
    $GLOBALS['allBodies'][] = $r['body'];
    return $r;
}
function pa_bearer(string $t): string { return 'Bearer ' . $t; }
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
T::ok(!$bad['ok'], 'only the read scope exists');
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
foreach ([['offset' => '450', 'limit' => '100'], ['status' => 'closed'], ['severity' => 'loud'], ['firewall_id' => 'x']] as $q) {
    T::eq(400, pa_api('/alerts', pa_bearer($adminToken), ['query' => $q])['status'], 'alerts rejected: ' . json_encode($q));
}
$r = pa_api('/alerts', pa_bearer($adminToken), ['query' => ['limit' => '1']]);
T::ok($r['status'] === 200 && count($r['json']['data']) === 1 && ($r['json']['pagination']['next_offset'] ?? null) === 1, 'alerts page with a next offset');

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
T::ok(!preg_match('/"(password|api_key|api_secret|agent_api_key|agent_api_secret|ssh_private_key|ssh_public_key|hardware_id|totp_secret|token_sha256|psk|metadata|peer|endpoint|address|monitor|wan_ip|lan_ip|ip_address)"\s*:/', $joined),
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
preg_match_all('~^  (/[^\s:]*):\s*$~m', $spec, $m);
$specPaths = $m[1];
sort($specPaths);
$routes = array_keys(papi_routes());
sort($routes);
T::eq($routes, $specPaths, 'paths in the spec = routes in papi_routes()');
preg_match_all('~^    (get|put|post|patch|delete|head|options|trace):~m', $spec, $mm);
T::ok(count($mm[1]) === count($routes) && array_unique($mm[1]) === ['get'], 'each path has exactly one operation, GET');
T::ok(str_contains($spec, 'bearerFormat') && preg_match('~^security:\s*\n\s*- bearerAuth: \[\]~m', $spec) === 1, 'bearer security applies to every operation');
$doc = (string)@file_get_contents(TEST_ROOT . '/docs/API.md');
foreach ($routes as $route) {
    T::ok(str_contains($doc, $route), "docs/API.md documents {$route}");
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('Static guards');
$fc = (string)file_get_contents(TEST_ROOT . '/api/v1/index.php');
T::ok(!preg_match('~require_once[^;]*inc/bootstrap\.php~', $fc) && !str_contains($fc, 'session_start'), 'the front controller loads no session bootstrap');
T::ok(!preg_match('/\b(INSERT|UPDATE|DELETE)\b/', preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', $fc)), 'and writes nothing itself');

exit(T::summary());
