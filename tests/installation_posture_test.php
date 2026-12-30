<?php
/**
 * Security Center > Installation (security_installation.php, inc/security/installation_posture.php).
 *
 *  - only administrators (security.installation) see, export, recheck and record exceptions; technicians (scoped and
 *    unscoped), read-only users and the retired customer role are refused on the page, the export and every POST, and
 *    the tab is hidden from them;
 *  - writes need a valid CSRF token;
 *  - exceptions need a known check, a reason, an active staff owner and an expiry of at most 365 days; an expired or
 *    withdrawn exception stops suppressing the finding, and the row is kept;
 *  - the export carries no secret value, no .env content, no key material, no TOTP secret, no password hash, no firewall
 *    address or hostname and no full username;
 *  - "unknown" (not measured) is kept apart from "not_applicable" (does not apply);
 *  - the checks make no network connection;
 *  - views (rate-limited), exports, rechecks and exception changes are audited.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_wc && DB_NAME=opnsense_fw_test_wc php tests/installation_posture_test.php
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap.php';
require_once TEST_ROOT . '/inc/security/installation_posture.php';
require_once TEST_ROOT . '/inc/agent_package.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$tag = bin2hex(random_bytes(3));
$TMP = sys_get_temp_dir() . '/opnmgr-ip-' . getmypid();
@mkdir($TMP, 0700, true);
$settingNames = ['public_api_enabled', 'installation_posture_cache', 'policy_two_person'];
$saved = db()->query("SELECT name, value FROM settings WHERE name IN ('" . implode("','", $settingNames) . "')")->fetchAll(PDO::FETCH_KEY_PAIR);
$U = [];
$FWS = [];
$CUST = [];
$TOTP = 'JBSWY3DPEHPK3PXP' . strtoupper($tag);
$PWHASH = password_hash('ip-test-' . $tag, PASSWORD_DEFAULT);

register_shutdown_function(function () use (&$U, &$FWS, &$CUST, $TMP, $saved, $settingNames) {
    db()->exec("DELETE FROM installation_posture_exceptions WHERE reason LIKE '\\_\\_ip%'");
    foreach ($FWS as $f) {
        db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$f]);
    }
    foreach ($U as $u) {
        db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$u['user_id']]);
        db()->prepare('DELETE FROM users WHERE id = ?')->execute([$u['user_id']]);
    }
    foreach ($CUST as $c) {
        db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$c]);
    }
    db()->prepare("DELETE FROM settings WHERE name IN (?, ?, ?)")->execute($settingNames);
    foreach ($saved as $k => $v) {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?)')->execute([$k, $v]);
    }
    exec('rm -rf ' . escapeshellarg($TMP));
});

function ip_setting(string $n, ?string $v): void
{
    if ($v === null) {
        db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$n]);
        return;
    }
    db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$n, $v]);
}

function ip_user(string $key, string $role, bool $active = true): ?array
{
    global $U, $tag, $TOTP, $PWHASH;
    $name = "__ip_{$key}_{$tag}";
    try {
        db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret, last_login) VALUES (?, ?, ?, ?, ?, NOW())')
            ->execute([$name, $PWHASH, $role, $active ? 1 : 0, $TOTP]);
    } catch (Throwable $e) {
        return null; // the role no longer exists in the schema
    }
    $uid = (int)db()->lastInsertId();
    return $U[$key] = ['user_id' => $uid, 'username' => $name, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
        'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => str_repeat('c', 64)];
}

$admin = ip_user('admin', 'admin');
$admin2 = ip_user('admin2', 'admin');
$tech = ip_user('tech', 'technician');
$techScoped = ip_user('techs', 'technician');
$ro = ip_user('ro', 'readonly');
$cust = ip_user('cust', 'customer');
db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute(["__ip_cust_{$tag}"]);
$CUST[] = $custId = (int)db()->lastInsertId();
db()->prepare('INSERT INTO user_customer_scopes (user_id, customer_id) VALUES (?, ?)')->execute([$techScoped['user_id'], $custId]);
$SSHKEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nIPTESTKEYMATERIAL{$tag}\n-----END OPENSSH PRIVATE KEY-----";
db()->prepare("INSERT INTO firewalls (hostname, ip_address, wan_ip, lan_ip, hardware_id, status, customer_id, agent_version, platform_family, ssh_private_key, agent_api_key)
               VALUES (?, '198.51.100.77', '203.0.113.77', '192.0.2.77', ?, 'online', ?, '1.9.1', 'opnsense', ?, ?)")
    ->execute(["__ipfw-{$tag}", bin2hex(random_bytes(16)), $custId, $SSHKEY, "enc:v1:AGENTSECRET{$tag}"]);
$FWS[] = (int)db()->lastInsertId();

$csrf = str_repeat('c', 64);
$req = fn(array $session = null, string $method = 'GET', array $get = [], array $post = []) =>
    call_endpoint('security_installation.php', ['method' => $method, 'session' => $session, 'get' => $get, 'post' => $post]);
$exceptionCount = fn() => (int)db()->query("SELECT COUNT(*) FROM installation_posture_exceptions WHERE reason LIKE '\\_\\_ip%'")->fetchColumn();
$auditCount = function (string $action, int $uid): int {
    $q = db()->prepare('SELECT COUNT(*) FROM audit_log WHERE action = ? AND user_id = ?');
    $q->execute([$action, $uid]);
    return (int)$q->fetchColumn();
};

// =====================================================================================================================
T::group('Permission: administrators only');
$matrix = opnmgr_permission_matrix();
T::eq(['admin'], $matrix['security.installation'] ?? null, 'security.installation is administrator-only');

$r = $req($admin);
T::eq(200, $r['status'], 'an administrator opens the page');
T::ok(str_contains($r['body'], '<h1>Installation security</h1>') && str_contains($r['body'], 'This report is not a compliance certification.'),
    'the page shows its heading and the certification statement');
T::ok(str_contains($r['body'], 'href="/security_installation.php" aria-current="page"'), 'the Installation tab is shown and marked current');
T::ok(str_contains($r['body'], 'exposure.login_page') && str_contains($r['body'], 'Verification') && str_contains($r['body'], 'Rollback'),
    'each check shows its id, verification and rollback');
T::ok(!preg_match('/\son[a-z]+\s*=/i', $r['body']) && !preg_match('/<script(?![^>]*\b(src|nonce)=)/i', $r['body']) && !preg_match('/\sstyle\s*=/i', $r['body']),
    'no inline handler, inline style or script without the nonce');
T::ok(!preg_match('/<th(?=[\s>])(?![^>]*scope=)[^>]*>/', $r['body']), 'every table header cell has a scope');

$refused = [];
$denied = ['scoped technician' => $techScoped, 'technician' => $tech, 'read-only' => $ro] + ($cust ? ['customer role' => $cust] : []);
foreach ($denied as $label => $s) {
    $p = $req($s);
    $x = $req($s, 'GET', ['export' => 'json']);
    $a = $req($s, 'POST', [], ['csrf' => $csrf, 'action' => 'exception_add', 'check_id' => 'exposure.public_api', 'scope' => 'installation',
        'reason' => '__ip refused write', 'owner' => $admin['username'], 'expires' => date('Y-m-d', time() + 30 * 86400)]);
    $c = $req($s, 'POST', [], ['csrf' => $csrf, 'action' => 'recheck']);
    foreach (['page' => $p, 'export' => $x, 'exception POST' => $a, 'recheck POST' => $c] as $what => $resp) {
        // Staff roles get the page's 403. The retired customer role is stopped earlier (the customer guard or the
        // sign-in check: 403, or a 302 to sign in); either way it receives nothing.
        $ok = $label === 'customer role' ? in_array($resp['status'], [302, 403, 404], true) : $resp['status'] === 403;
        if (!$ok || str_contains($resp['body'], 'Installation security</h1>') || str_contains($resp['body'], '"schema"')) {
            $refused[] = "{$label} {$what} ({$resp['status']})";
        }
    }
}
T::eq([], $refused, 'technicians (scoped and not), read-only users and customer-role accounts get 403 on the page, the export and every POST');
T::eq(0, $exceptionCount(), 'and no exception was recorded by a refused request');
T::ok($auditCount('authz.denied', $ro['user_id']) >= 1, 'a refusal is audited');
T::eq(302, $req(null)['status'], 'anonymous is sent to sign in');

$sc = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $tech]);
T::ok($sc['status'] === 200 && !str_contains($sc['body'], '/security_installation.php') && str_contains($sc['body'], '/security_exceptions.php'),
    'the tab is hidden from a technician; the other Security Center tabs remain');
$sc = call_endpoint('security_center.php', ['method' => 'GET', 'session' => $admin]);
T::ok(str_contains($sc['body'], 'href="/security_installation.php"'), 'an administrator sees the Installation tab on the overview');
T::ok(!defined('CUSTOMER_PORTAL_PAGES') || !in_array('security_installation.php', constant('CUSTOMER_PORTAL_PAGES'), true), 'the page is not on any customer allow-list');

// =====================================================================================================================
T::group('CSRF and audit');
$r = $req($admin, 'POST', [], ['csrf' => 'wrong', 'action' => 'exception_add', 'check_id' => 'exposure.public_api', 'scope' => 'installation',
    'reason' => '__ip no csrf here', 'owner' => $admin['username'], 'expires' => date('Y-m-d', time() + 30 * 86400)]);
T::ok($r['status'] === 400 && str_contains($r['body'], 'Invalid CSRF token'), 'a POST without a valid token is refused');
T::eq(0, $exceptionCount(), 'and records nothing');
$views = $auditCount('security.installation_view', $admin['user_id']);
$req($admin);
T::eq(1, $views, 'the first view was audited once');
T::eq(1, $auditCount('security.installation_view', $admin['user_id']), 'a second view within 15 minutes is not audited again');

// =====================================================================================================================
T::group('Exceptions: suppress, expire, withdraw');
ip_setting('public_api_enabled', '1');
$r = $req($admin, 'POST', [], ['csrf' => $csrf, 'action' => 'recheck']);
T::ok(str_contains($r['body'], 'Rechecked now.'), 'Recheck now recomputes');
T::eq(1, $auditCount('security.installation_recheck', $admin['user_id']), 'the recheck is audited');
$exp = fn() => json_decode($req($admin, 'GET', ['export' => 'json'])['body'], true);
$find = fn(array $doc, string $id) => array_values(array_filter($doc['checks'], fn($c) => $c['id'] === $id))[0] ?? null;
$doc = $exp();
T::eq('warn', $find($doc, 'exposure.public_api')['status'] ?? null, 'with the public API on, the check warns');
T::ok(array_key_exists('accepted_by_exception', $find($doc, 'exposure.public_api')) && $find($doc, 'exposure.public_api')['accepted_by_exception'] === null, 'with no exception');
$acceptedBefore = (int)$doc['summary']['accepted'];

$bad = [
    'unknown check' => ['check_id' => 'nope.nope', 'reason' => '__ip unknown check', 'owner' => $admin['username'], 'expires' => date('Y-m-d', time() + 30 * 86400)],
    'short reason' => ['check_id' => 'exposure.public_api', 'reason' => '__ip', 'owner' => $admin['username'], 'expires' => date('Y-m-d', time() + 30 * 86400)],
    'no expiry' => ['check_id' => 'exposure.public_api', 'reason' => '__ip no expiry date', 'owner' => $admin['username'], 'expires' => ''],
    'past expiry' => ['check_id' => 'exposure.public_api', 'reason' => '__ip expiry in the past', 'owner' => $admin['username'], 'expires' => date('Y-m-d', time() - 86400)],
    'over 365 days' => ['check_id' => 'exposure.public_api', 'reason' => '__ip expiry too far out', 'owner' => $admin['username'], 'expires' => date('Y-m-d', time() + 400 * 86400)],
    'unknown owner' => ['check_id' => 'exposure.public_api', 'reason' => '__ip owner is nobody here', 'owner' => 'nobody-' . $tag, 'expires' => date('Y-m-d', time() + 30 * 86400)],
] + ($cust ? ['customer owner' => ['check_id' => 'exposure.public_api', 'reason' => '__ip owner is not staff', 'owner' => $cust['username'], 'expires' => date('Y-m-d', time() + 30 * 86400)]] : []);
foreach ($bad as $label => $in) {
    $req($admin, 'POST', [], ['csrf' => $csrf, 'action' => 'exception_add', 'scope' => 'installation'] + $in);
}
T::eq(0, $exceptionCount(), 'invalid exceptions are refused: ' . implode(', ', array_keys($bad)));

$r = $req($admin, 'POST', [], ['csrf' => $csrf, 'action' => 'exception_add', 'check_id' => 'exposure.public_api', 'scope' => 'installation',
    'reason' => '__ip integration X uses the API', 'owner' => $admin2['username'], 'expires' => date('Y-m-d', time() + 30 * 86400)]);
T::ok(str_contains($r['body'], 'Exception recorded.'), 'an administrator records an exception');
$exId = (int)db()->query("SELECT MAX(id) FROM installation_posture_exceptions WHERE reason LIKE '\\_\\_ip%'")->fetchColumn();
T::eq(1, $auditCount('security.installation_exception_add', $admin['user_id']), 'the exception is audited');
$doc = $exp();
T::ok(($find($doc, 'exposure.public_api')['accepted_by_exception']['id'] ?? 0) === $exId, 'the finding is accepted by the exception');
T::eq($acceptedBefore + 1, (int)$doc['summary']['accepted'], 'and counted as accepted, not as a warning');
T::eq(1, $auditCount('security.installation_export', $admin['user_id']) >= 1 ? 1 : 0, 'exports are audited');

db()->prepare('UPDATE installation_posture_exceptions SET expires_at = NOW() - INTERVAL 1 MINUTE WHERE id = ?')->execute([$exId]);
$doc = $exp();
T::ok($find($doc, 'exposure.public_api')['accepted_by_exception'] === null && (int)$doc['summary']['accepted'] === $acceptedBefore,
    'an expired exception stops suppressing the finding');
T::ok(str_contains($req($admin)['body'], 'it counts again'), 'and the page says it lapsed');
$st = array_values(array_filter($doc['exceptions'], fn($e) => $e['id'] === $exId))[0]['state'] ?? '';
T::eq('expired', $st, 'the expired exception stays in the history');

db()->prepare('UPDATE installation_posture_exceptions SET expires_at = NOW() + INTERVAL 10 DAY WHERE id = ?')->execute([$exId]);
T::ok($find($exp(), 'exposure.public_api')['accepted_by_exception'] !== null, 'extending it suppresses again (control)');
$r = $req($admin, 'POST', [], ['csrf' => $csrf, 'action' => 'exception_revoke', 'id' => $exId]);
T::ok(str_contains($r['body'], 'Exception withdrawn.'), 'an administrator withdraws it');
$row = db()->query("SELECT revoked_at, revoked_by FROM installation_posture_exceptions WHERE id = {$exId}")->fetch(PDO::FETCH_ASSOC);
T::ok($row && $row['revoked_at'] !== null && $row['revoked_by'] === $admin['username'], 'the row is kept with who withdrew it');
T::ok($find($exp(), 'exposure.public_api')['accepted_by_exception'] === null, 'a withdrawn exception does not suppress');
T::eq(1, $auditCount('security.installation_exception_revoke', $admin['user_id']), 'the withdrawal is audited');
$r = $req($admin, 'POST', [], ['csrf' => $csrf, 'action' => 'exception_revoke', 'id' => $exId]);
T::ok(str_contains($r['body'], 'No such active exception.'), 'it cannot be withdrawn twice');

// Pure rule: only warn/fail are suppressed, and only by an active exception for the same check and scope.
$checks = [['id' => 'a.b', 'scope' => ['id' => 'installation'], 'status' => 'pass', 'severity' => 'low'],
           ['id' => 'c.d', 'scope' => ['id' => 'installation'], 'status' => 'fail', 'severity' => 'high'],
           ['id' => 'e.f', 'scope' => ['id' => 'installation'], 'status' => 'warn', 'severity' => 'low']];
$ex = [['id' => 1, 'check_id' => 'a.b', 'scope' => 'installation', 'state' => 'active'], ['id' => 2, 'check_id' => 'c.d', 'scope' => 'other', 'state' => 'active'],
       ['id' => 3, 'check_id' => 'e.f', 'scope' => 'installation', 'state' => 'revoked']];
$applied = installation_posture_apply_exceptions($checks, $ex);
T::ok($applied[0]['exception'] === null && $applied[1]['exception'] === null && $applied[2]['exception'] === null,
    'a pass needs no exception, another scope does not match, a withdrawn one does not apply');
$s = installation_posture_summary($applied);
T::ok($s['fail'] === 1 && $s['warn'] === 1 && $s['open_by_severity']['high'] === 1, 'summary counts open findings by severity');

// =====================================================================================================================
T::group('Export redaction');
ip_setting('public_api_enabled', '1');
$req($admin, 'POST', [], ['csrf' => $csrf, 'action' => 'exception_add', 'check_id' => 'exposure.public_api', 'scope' => 'installation',
    'reason' => '__ip redaction fixture', 'owner' => $admin2['username'], 'expires' => date('Y-m-d', time() + 30 * 86400)]);
$raw = $req($admin, 'GET', ['export' => 'json'])['body'];
$doc = json_decode($raw, true);
T::ok(is_array($doc) && $doc['schema'] === INSTALLATION_POSTURE_SCHEMA && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', $doc['generated_at'])
    && $doc['installation_version'] === trim((string)file_get_contents(TEST_ROOT . '/VERSION')), 'the export has a schema, a UTC timestamp and the installation version');
T::ok($doc['statement'] === 'This report is not a compliance certification.' && count($doc['limitations']) >= 3 && is_string($doc['scope']),
    'it states its scope, limitations and that it is not a certification');
T::eq(count(installation_posture_catalog()), count($doc['checks']), 'it lists every check');
$envVals = [];
foreach (preg_split('/\R/', (string)@file_get_contents(TEST_ROOT . '/.env')) as $line) {
    // Secret-bearing variables only: names such as DB_NAME=opnmgr also occur in ordinary product text and paths.
    if (preg_match('/^[A-Z_]*(?:PASS|SECRET|KEY|TOKEN)[A-Z_]*=(.{6,})$/', trim($line), $m)) {
        $envVals[] = trim($m[1], '"\'');
    }
}
$needles = array_merge($envVals, [$TOTP, $PWHASH, 'IPTESTKEYMATERIAL', 'AGENTSECRET', 'BEGIN OPENSSH', '198.51.100.77', '203.0.113.77', '192.0.2.77', "__ipfw-{$tag}",
    $admin['username'], $admin2['username'], $tech['username'], getenv('OPNMGR_MASTER_KEY') ?: 'no-master-key-in-env-' . $tag]);
foreach (agent_release_trusted_keys() as $k) {
    $needles[] = $k;
}
$leaks = array_values(array_filter(array_unique($needles), fn($n) => $n !== '' && str_contains($raw, $n)));
T::eq([], $leaks, 'no .env value, TOTP secret, password hash, key material, firewall address or hostname, full key or full username appears in the export');
$ownerMasked = array_values(array_filter($doc['exceptions'], fn($e) => $e['reason'] === '__ip redaction fixture'))[0]['owner'] ?? '';
T::ok($ownerMasked === installation_posture_mask_name($admin2['username']) && str_contains($ownerMasked, '*'), 'exception owners are masked (' . $ownerMasked . ')');
T::eq('a******r', installation_posture_mask_name('administrator'), 'mask keeps the first and last character');
T::eq('*', installation_posture_mask_name('x'), 'a one-character name is fully masked');
$page = $req($admin)['body'];
T::ok(!str_contains($page, '198.51.100.77') && !str_contains($page, 'IPTESTKEYMATERIAL') && !str_contains($page, $TOTP), 'the page shows no firewall address, key or TOTP secret either');

// =====================================================================================================================
T::group('Unknown is not not-applicable');
$ctx = installation_posture_default_ctx(['sapi' => 'cli']);
T::eq('unknown', installation_posture_check_display_errors($ctx)['status'], 'display_errors from the command line: unknown (not measured)');
$web = installation_posture_default_ctx(['sapi' => 'fpm-fcgi', 'ini' => ['display_errors' => '1', 'expose_php' => 'On', 'session.use_strict_mode' => '1'],
    'cookie' => ['secure' => true, 'httponly' => true, 'samesite' => 'Lax']]);
T::eq('fail', installation_posture_check_display_errors($web)['status'], 'display_errors on in a web request: fail');
T::eq('warn', installation_posture_check_expose_php($web)['status'], 'expose_php on: warn');
T::eq('pass', installation_posture_check_session_cookies($web)['status'], 'secure session cookie flags: pass');
$web['ini'] = ['display_errors' => '0', 'expose_php' => '0', 'session.use_strict_mode' => '0'];
$web['cookie'] = ['secure' => false, 'httponly' => true, 'samesite' => ''];
T::eq('pass', installation_posture_check_display_errors($web)['status'], 'display_errors off: pass');
$sc = installation_posture_check_session_cookies($web);
T::ok($sc['status'] === 'fail' && str_contains($sc['reason'], 'Secure') && str_contains($sc['reason'], 'Strict mode'), 'missing cookie flags are named');
T::eq('unknown', installation_posture_check_login_page($ctx)['status'], 'internet reachability of the sign-in page: unknown');
T::eq('unknown', installation_posture_check_dependencies($ctx)['status'], 'dependency audit on the host: unknown (not run)');
foreach (['sso_oidc_enabled', 'sso_ldap_enabled', 'sso_saml_enabled'] as $n) { $savedSso[$n] = installation_posture_setting($n); ip_setting($n, '0'); }
T::eq('not_applicable', installation_posture_check_sso($ctx)['status'], 'single sign-on off: not applicable');
foreach ($savedSso as $n => $v) { ip_setting($n, $v); }
ip_setting('public_api_enabled', null);
if ((int)db()->query('SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL')->fetchColumn() === 0) {
    T::eq('not_applicable', installation_posture_check_api_tokens($ctx)['status'], 'API off and no token: not applicable');
}
T::eq('unknown', installation_posture_check_tls(installation_posture_default_ctx(['tls_cert_file' => $TMP . '/missing.pem']))['status'], 'an unreadable certificate: unknown');
$all = installation_posture_compute($ctx);
$statuses = array_count_values(array_column($all['checks'], 'status'));
T::ok(($statuses['unknown'] ?? 0) > 0 && ($statuses['not_applicable'] ?? 0) > 0, 'both states occur on a fresh installation');
$bad = array_values(array_filter($all['checks'], fn($c) => !in_array($c['status'], ['pass', 'warn', 'fail', 'unknown', 'not_applicable'], true)
    || !in_array($c['severity'], installation_posture_severities(), true) || !preg_match('/Z$/', $c['observed_at']) || $c['reason'] === ''
    || !isset($c['scope']['id'], $c['verification'], $c['rollback'], $c['recheck'])));
T::eq([], array_column($bad, 'id'), 'every check has a valid status, severity, scope, time, reason, verification, rollback and recheck');

// The retired customer role.
if ($cust) {
    T::eq('fail', installation_posture_check_customer_accounts($ctx)['status'], 'an active account with the retired customer role: fail');
    db()->prepare('UPDATE users SET is_active = 0 WHERE id = ?')->execute([$cust['user_id']]);
}
$cc = installation_posture_check_customer_accounts($ctx);
T::ok($cc['status'] === 'pass' || (int)db()->query("SELECT COUNT(*) FROM users WHERE role = 'customer' AND is_active = 1")->fetchColumn() > 0,
    'no active customer-role account: pass');

// TLS from a local certificate file, no network.
if (function_exists('openssl_pkey_new')) {
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $csr = openssl_csr_new(['commonName' => 'mgr.example.test'], $key);
    $cert = openssl_csr_sign($csr, null, $key, 10);
    openssl_x509_export($cert, $pem);
    file_put_contents("{$TMP}/cert.pem", $pem);
    $t = installation_posture_check_tls(installation_posture_default_ctx(['tls_cert_file' => "{$TMP}/cert.pem"]));
    T::ok($t['status'] === 'fail' && str_contains($t['reason'], '14 days'), 'a certificate expiring in 10 days fails');
    $cert = openssl_csr_sign($csr, null, $key, 200);
    openssl_x509_export($cert, $pem);
    file_put_contents("{$TMP}/cert.pem", $pem);
    $t = installation_posture_check_tls(installation_posture_default_ctx(['tls_cert_file' => "{$TMP}/cert.pem"]));
    T::ok(in_array($t['status'], ['pass', 'fail'], true) && str_contains((string)$t['observed']['Expires'], 'days'), 'a 200-day certificate is read from the file (expiry shown)');
    T::ok(!str_contains(json_encode($t), 'BEGIN CERTIFICATE'), 'no certificate body in the result');
}

// File modes from stat(), independent of the user running the check.
$root = "{$TMP}/app";
@mkdir($root, 0755, true);
file_put_contents("{$root}/.env", "DB_PASS=fixture-{$tag}\n");
$fctx = installation_posture_default_ctx(['root' => $root]);
chmod("{$root}/.env", 0644);
T::eq('fail', installation_posture_check_env_file($fctx)['status'], '.env readable by everyone: fail');
chmod("{$root}/.env", 0640);
$e = installation_posture_check_env_file($fctx);
T::ok(in_array($e['status'], ['pass', 'unknown'], true) && !str_contains(json_encode($e), "fixture-{$tag}"), '.env 0640: pass (or unknown without a web server user), and never its content (' . $e['status'] . ')');
if (function_exists('posix_getpwnam') && posix_getpwnam('www-data')) {
    chmod("{$root}/.env", 0622);
    T::eq('warn', installation_posture_check_env_file($fctx)['status'], '.env writable by the web server (world-writable): warn');
    mkdir("{$root}/inc", 0777);
    chmod("{$root}/inc", 0777);
    $cw = installation_posture_check_code_writable($fctx);
    T::ok($cw['status'] === 'fail' && str_contains($cw['observed']['Writable by the web server'], '<app>/inc'), 'a code directory writable by the web server: fail, path shown relative');
    chmod("{$root}/inc", 0755);
    T::eq('pass', installation_posture_check_code_writable($fctx)['status'], 'read-only code: pass');
}
mkdir("{$root}/keys", 0755);
file_put_contents("{$root}/keys/id_firewall_1", 'PRIVATE-KEY-FIXTURE');
chmod("{$root}/keys/id_firewall_1", 0644);
$k = installation_posture_check_keys_dir(installation_posture_default_ctx(['root' => $root, 'keys_dir' => "{$root}/keys"]));
T::ok($k['status'] === 'fail' && !str_contains(json_encode($k), 'PRIVATE-KEY-FIXTURE'), 'a key directory others can enter: fail, without reading the keys');
chmod("{$root}/keys", 0700);
chmod("{$root}/keys/id_firewall_1", 0600);
T::eq('pass', installation_posture_check_keys_dir(installation_posture_default_ctx(['root' => $root, 'keys_dir' => "{$root}/keys"]))['status'], 'a private key directory: pass');

// =====================================================================================================================
T::group('Read-only and offline');
$src = '';
foreach (['', '_checks_access', '_checks_host'] as $part) {
    $src .= (string)file_get_contents(TEST_ROOT . "/inc/security/installation_posture{$part}.php");
}
$code = (string)preg_replace(['~//[^\n]*~', '~/\*.*?\*/~s'], '', $src);
T::ok(!preg_match('/\b(curl_init|curl_exec|fsockopen|stream_socket_client|socket_connect|gethostbyname|dns_get_record|exec|shell_exec|proc_open|passthru|system|popen)\s*\(/', $code)
    && !preg_match('~https?://~', $code), 'the checks call no network function, no command and no URL');
T::ok(!preg_match('/\bagent_rollout_state\s*\(/', $code), 'the rollout state is read from settings (agent_rollout_state() can auto-promote)');
$writes = [];
preg_match_all('/\b(?:INSERT INTO|(?<!KEY )UPDATE|DELETE FROM)\s+`?([a-z_]+)/', $code, $m);
foreach ($m[1] as $t) { $writes[$t] = true; }
$writes = array_keys($writes);
sort($writes);
T::eq(['installation_posture_exceptions', 'settings'], $writes, 'it writes only its cache row and its own exceptions table');
$before = microtime(true);
installation_posture_compute(['sapi' => 'cli']);
T::ok(microtime(true) - $before < 10, 'a full computation finishes quickly (no network waits)');

// The cache is bounded and honoured.
ip_setting('installation_posture_cache', null);
$a = installation_posture_result(false, ['sapi' => 'cli']);
$b = installation_posture_result(false, ['sapi' => 'cli']);
T::ok($a['cached'] === false && $b['cached'] === true && $a['generated_at'] === $b['generated_at'], 'a second read within the TTL comes from the cache');
$c = installation_posture_result(false, ['sapi' => 'cli', 'now' => time() + INSTALLATION_POSTURE_TTL + 5]);
T::ok($c['cached'] === false, 'an older cache is recomputed');

// The CLI refresh script.
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/scripts/installation_posture_refresh.php') . ' 2>&1', $out, $rc);
T::ok($rc === 0 && str_contains(implode("\n", $out), 'checks'), 'scripts/installation_posture_refresh.php refreshes the cache (' . trim(implode(' ', $out)) . ')');
T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/scripts/installation_posture_refresh.php'), "if (PHP_SAPI !== 'cli') {"), 'the refresh script refuses web requests');

exit(T::summary());
