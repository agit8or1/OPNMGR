<?php
/**
 * Regression suite for the second source review of 2026-12-15 (docs/SECURITY_REVIEW_2026-12-15b.md).
 *
 * Run with: tests/lib/make_test_db.sh opnsense_fw_test_secrev && DB_NAME=opnsense_fw_test_secrev php tests/security_review_b_test.php
 *
 * Every finding is exercised through the real endpoint or library against the test database, as a user who may and
 * as one who may not (wrong role, or outside the customer scope). Nothing is mocked. No firewall is contacted and no
 * host command is run: the tunnel reset is only driven down paths that stop before any process or nginx change.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/secrets.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "Refusing: not connected to a test database\n");
    exit(2);
}

$made = ['users' => [], 'customers' => [], 'firewalls' => [], 'settings' => [], 'dests' => []];
register_shutdown_function(function () use (&$made) {
    $del = function (string $sql, array $ids) { foreach ($ids as $id) { try { db()->prepare($sql)->execute([$id]); } catch (Throwable $e) {} } };
    $del('DELETE FROM request_queue WHERE firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM firewall_commands WHERE firewall_id = ?', $made['firewalls']);
    $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
    $del('DELETE FROM api_tokens WHERE user_id = ?', $made['users']);
    $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
    $del('DELETE FROM users WHERE id = ?', $made['users']);
    $del('DELETE FROM customers WHERE id = ?', $made['customers']);
    $del('DELETE FROM integration_inbound_nonces WHERE destination_id = ?', $made['dests']);
    $del('DELETE FROM integration_inbound_log WHERE destination_id = ?', $made['dests']);
    $del('DELETE FROM integration_destinations WHERE id = ?', $made['dests']);
    foreach ($made['settings'] as $name => $old) {
        if ($old === null) {
            db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
        } else {
            db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$name, $old]);
        }
    }
    try { db()->exec('DELETE FROM api_rate_limits'); } catch (Throwable $e) {}
});

const SRB_PW = 'review-b correct horse 77';
$csrf = str_repeat('d', 64);

function srb_setting(string $name, ?string $value): void {
    global $made;
    if (!array_key_exists($name, $made['settings'])) {
        $s = db()->prepare('SELECT value FROM settings WHERE name = ?');
        $s->execute([$name]);
        $v = $s->fetchColumn();
        $made['settings'][$name] = $v === false ? null : (string)$v;
    }
    if ($value === null) {
        db()->prepare('DELETE FROM settings WHERE name = ?')->execute([$name]);
    } else {
        db()->prepare('INSERT INTO settings (name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value = VALUES(value)')->execute([$name, $value]);
    }
}
function srb_user(string $role, ?string $totpStored = null, int $sessionVersion = 0): array {
    global $made, $csrf;
    $name = '__srb_' . $role . bin2hex(random_bytes(3));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret, session_version) VALUES (?, ?, ?, 1, ?, ?)')
        ->execute([$name, password_hash(SRB_PW, PASSWORD_DEFAULT), $role, $totpStored, $sessionVersion]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => $sessionVersion, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf,
            'created_at' => time(), 'initiated' => true, 'user_agent' => ''];
}
function srb_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
function srb_firewall(string $host, ?int $customer): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id, platform_family, platform_verified_at, last_checkin)
                   VALUES (?, "198.51.100.90", ?, "online", ?, "opnsense", NOW(), NOW())')->execute([$host, md5($host . random_bytes(4)), $customer]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
/** A browser request carrying the CSRF token in every place an endpoint looks for it. */
function srb_req(string $script, array $session, array $fields = [], string $method = 'POST', array $get = [], array $headers = []): array {
    global $csrf;
    $opt = ['method' => $method, 'session' => $session, 'get' => $get,
            'headers' => $headers + ['X-CSRF-Token' => $csrf, 'Accept' => 'application/json']];
    if ($method === 'POST') {
        $fields += ['csrf' => $csrf, 'csrf_token' => $csrf];
        $opt['post'] = $fields;
    }
    return call_endpoint($script, $opt);
}

$acme  = srb_customer('__srb_Acme__');
$birch = srb_customer('__srb_Birch__');
$fwA = srb_firewall('__srb_fw_acme__', $acme);
$fwB = srb_firewall('__srb_fw_birch__', $birch);

$admin    = srb_user('admin', 'JBSWY3DPEHPK3PXP');   // enrolled, so require_mfa_for_admins lets it through
$tech     = srb_user('technician');
$readonly = srb_user('readonly');
scope_set_customers($tech['user_id'], [$acme]);

// ---------------------------------------------------------------------------------------------------------------------
T::group('B1 proxy queue: manager credentials never reach the queue, the agent or another user');
// proxy.php queues a request through api/request_queue.php?action=queue_request with every browser header; an
// administrator's session cookie and CSRF token were stored and handed out.
$secretCookie = 'PHPSESSID=srbadminsession' . bin2hex(random_bytes(8));
$browserHeaders = ['Cookie' => $secretCookie, 'X-CSRF-Token' => 'srbcsrf' . bin2hex(random_bytes(4)), 'Authorization' => 'Basic c3JiOnNyYg==',
                   'Accept' => 'text/html', 'User-Agent' => 'SRB-Browser/1.0', 'X-Opnmgr-Api-Key' => 'srbagentkey'];
$r = srb_req('api/request_queue.php', $admin, ['firewall_id' => $fwA, 'method' => 'GET', 'path' => '/ui/', 'headers' => json_encode($browserHeaders),
             'client_id' => 'srb-client-' . bin2hex(random_bytes(4))], 'POST', ['action' => 'queue_request']);
T::eq(200, $r['status'], 'an administrator can still queue a proxied request');
$stored = (string)db()->query("SELECT headers FROM request_queue WHERE firewall_id = {$fwA} ORDER BY id DESC LIMIT 1")->fetchColumn();
T::ok($stored !== '' && !str_contains($stored, 'srbadminsession') && !str_contains($stored, 'srbcsrf') && !str_contains($stored, 'c3JiOnNyYg')
      && !str_contains($stored, 'srbagentkey'), 'the stored request holds no cookie, CSRF token, authorization or manager key');
T::ok(str_contains($stored, 'SRB-Browser/1.0') && str_contains($stored, 'text/html'), 'ordinary headers are still forwarded');

// A row queued before the fix still carries the cookie: the agent check-in must not hand it out.
db()->prepare("INSERT INTO request_queue (firewall_id, client_id, method, path, headers, body, status, created_at) VALUES (?, 'srb-legacy', 'GET', '/', ?, '', 'pending', NOW())")
    ->execute([$fwA, json_encode(['Cookie' => $secretCookie, 'Accept' => 'text/html'])]);
$poll = srb_req('api/request_queue.php', $tech, [], 'GET', ['action' => 'poll_requests', 'firewall_id' => $fwA]);
T::ok(!str_contains($poll['body'], 'srbadminsession'), 'a technician polling the queue does not receive an administrator\'s session cookie');
T::ok($poll['status'] >= 400, 'poll_requests (an agent-side operation) is refused to browser sessions (got ' . $poll['status'] . ')');
$pollAdmin = srb_req('api/request_queue.php', $admin, [], 'GET', ['action' => 'poll_requests', 'firewall_id' => $fwA]);
T::ok($pollAdmin['status'] >= 400 && !str_contains($pollAdmin['body'], 'srbadminsession'), 'and to administrators');
$pending = (int)db()->query("SELECT COUNT(*) FROM request_queue WHERE firewall_id = {$fwA} AND status = 'pending'")->fetchColumn();
T::ok($pending >= 2, 'refused polls do not consume queued requests');

$rid = (int)db()->query("SELECT id FROM request_queue WHERE firewall_id = {$fwA} AND client_id = 'srb-legacy'")->fetchColumn();
$forge = call_endpoint('api/request_queue.php', ['method' => 'POST', 'session' => $tech, 'get' => ['action' => 'submit_response'],
    'headers' => ['X-CSRF-Token' => $csrf, 'Content-Type' => 'application/json'],
    'body' => json_encode(['request_id' => $rid, 'status' => 200, 'headers' => json_encode(['Set-Cookie' => 'PHPSESSID=fixated']), 'body' => '<script>alert(1)</script>'])]);
T::ok($forge['status'] >= 400, 'a technician cannot answer an administrator\'s proxied request (got ' . $forge['status'] . ')');
T::eq('pending', (string)db()->query("SELECT status FROM request_queue WHERE id = {$rid}")->fetchColumn(), 'the request is left unanswered');

require_once TEST_ROOT . '/inc/request_queue.php';
$fh = request_queue_forwardable_headers(['cookie' => 'a=b', 'COOKIE2' => 'x', 'Accept' => 'x', "X-Evil\r\nInjected" => 'y', 'X-Ok' => "v\r\nSet-Cookie: z"]);
T::eq(['Accept' => 'x'], $fh, 'header filter: case-insensitive drop, no CR/LF in names or values');
$rh = request_queue_response_headers(['Set-Cookie' => 'PHPSESSID=x', 'Content-Type' => 'text/html', 'X-Frame' => "a\nb"]);
T::eq(['Content-Type' => 'text/html'], $rh, 'response filter: a firewall can never set a cookie on the manager origin');
foreach (['firewall_proxy.php', 'proxy.php', 'agent_checkin.php', 'api/request_queue.php'] as $f) {
    T::ok(str_contains((string)file_get_contents(TEST_ROOT . '/' . $f), 'request_queue_'), "{$f} filters through inc/request_queue.php");
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('B2 tunnel reset: state-changing actions need a CSRF token whatever the method');
// GET is what a cross-site link or <img> sends with a SameSite=Lax cookie. kill_tunnel without a pid stops at input
// validation, so this never touches a process; reset_all is never sent by this test.
$noToken = fn(array $who, string $method, array $get, array $post = []) => call_endpoint('api/tunnel_reset.php',
    ['method' => $method, 'session' => $who, 'get' => $get, 'post' => $post, 'headers' => ['Accept' => 'application/json']]);
$g = $noToken($admin, 'GET', ['action' => 'kill_tunnel']);
T::eq(403, $g['status'], 'GET kill_tunnel without a token is refused before anything runs (got ' . $g['status'] . ')');
$p = $noToken($admin, 'POST', ['action' => 'kill_tunnel']);
T::eq(403, $p['status'], 'POST kill_tunnel without a token is refused');
$ok = srb_req('api/tunnel_reset.php', $admin, ['pid' => ''], 'POST', ['action' => 'kill_tunnel']);
T::eq(400, $ok['status'], 'with a token the request reaches validation (no pid: 400)');
$ro = srb_req('api/tunnel_reset.php', $readonly, ['pid' => ''], 'POST', ['action' => 'kill_tunnel']);
T::eq(403, $ro['status'], 'read-only users still cannot kill tunnels');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B3 integration inbound webhook: a captured request cannot be replayed with a new nonce');
require_once TEST_ROOT . '/inc/integrations/inbound.php';
require_once TEST_ROOT . '/inc/integrations/connector_webhook.php';
$secret = 'srb-inbound-secret-' . bin2hex(random_bytes(8));
db()->prepare("INSERT INTO integration_destinations (name, type, enabled, config_json, secrets_enc) VALUES (?, 'ticket_webhook', 1, '{}', ?)")
    ->execute(['__srb_dest_' . bin2hex(random_bytes(3)), opnmgr_encrypt(json_encode(['url' => 'https://tickets.example.test/x', 'inbound_secret' => $secret]))]);
$destId = $made['dests'][] = (int)db()->lastInsertId();
$dest = integration_destination_load($destId);
$raw = json_encode(['type' => 'ticket.comment', 'external_id' => 'SRB-1', 'comment' => 'hello']);
$ts = (string)time();
$sig = integration_sign($secret, $ts, $raw);
$v1 = integration_inbound_verify($dest, $raw, ['timestamp' => $ts, 'signature' => $sig, 'nonce' => 'srb-nonce-1']);
T::ok($v1['ok'], 'a correctly signed fresh request is accepted');
$v2 = integration_inbound_verify($dest, $raw, ['timestamp' => $ts, 'signature' => $sig, 'nonce' => 'srb-nonce-2']);
T::ok(!$v2['ok'], 'the same signed request with a different (unsigned) nonce header is refused as a replay');
$ts2 = (string)(time() + 1);
$v3 = integration_inbound_verify($dest, $raw, ['timestamp' => $ts2, 'signature' => integration_sign($secret, $ts2, $raw), 'nonce' => 'srb-nonce-3']);
T::ok($v3['ok'], 'a new signature (new timestamp) from the sender is still accepted');
$v4 = integration_inbound_verify($dest, $raw, ['timestamp' => $ts, 'signature' => integration_sign('wrong', $ts, $raw), 'nonce' => 'srb-nonce-4']);
T::ok(!$v4['ok'], 'a wrong secret is refused');
srb_setting('integrations_inbound_window_seconds', '999999999');
$old = (string)(time() - 5 * 86400);
$v5 = integration_inbound_verify($dest, $raw, ['timestamp' => $old, 'signature' => integration_sign($secret, $old, $raw), 'nonce' => 'srb-nonce-5']);
T::ok(!$v5['ok'], 'the freshness window cannot be widened past the nonce retention (2 days)');
srb_setting('integrations_inbound_window_seconds', null);

// ---------------------------------------------------------------------------------------------------------------------
T::group('B4 API token creation verifies the second factor against the decrypted secret');
require_once TEST_ROOT . '/src/TwoFactorAuth.php';
require_once TEST_ROOT . '/inc/public_api.php';
$hex = bin2hex(random_bytes(16));
$enrolled = srb_user('technician', opnmgr_encrypt($hex));   // as twofactor_setup.php stores it
$code = (function (string $hexKey): string {
    $key = hex2bin($hexKey);
    $h = hash_hmac('sha1', pack('N*', 0) . pack('N*', (int)floor(time() / 30)), $key, true);
    $o = ord($h[19]) & 0xf;
    return str_pad((string)(((ord($h[$o]) & 0x7f) << 24 | (ord($h[$o + 1]) & 0xff) << 16 | (ord($h[$o + 2]) & 0xff) << 8 | (ord($h[$o + 3]) & 0xff)) % 1000000), 6, '0', STR_PAD_LEFT);
})($hex);
$tokens = fn(int $uid) => (int)db()->query("SELECT COUNT(*) FROM api_tokens WHERE user_id = {$uid}")->fetchColumn();
$bad = srb_req('profile.php', $enrolled, ['action' => 'api_token_create', 'token_name' => 'srb', 'expires_days' => '30', 'current_password' => SRB_PW,
               'totp_code' => $code === '000000' ? '111111' : '000000']);
T::eq(0, $tokens($enrolled['user_id']), 'a wrong code creates no token');
$good = srb_req('profile.php', $enrolled, ['action' => 'api_token_create', 'token_name' => 'srb', 'expires_days' => '30', 'current_password' => SRB_PW,
                'totp_code' => $code]);
T::eq(1, $tokens($enrolled['user_id']), 'the right code for an encrypted-at-rest secret creates the token');
$wrongPw = srb_req('profile.php', $enrolled, ['action' => 'api_token_create', 'token_name' => 'srb2', 'expires_days' => '30', 'current_password' => 'nope',
                   'totp_code' => $code]);
T::eq(1, $tokens($enrolled['user_id']), 'a wrong password still creates nothing');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B5 (coverage, no finding) API tokens act as their user as the user is now, whatever the session version');
srb_setting('public_api_enabled', '1');
srb_setting('api_rate_limit_per_minute', '1000');
db()->exec('DELETE FROM api_rate_limits');
$revokedBefore = srb_user('technician', null, 3);   // changed their password three times
scope_set_customers($revokedBefore['user_id'], [$acme]);
$t = papi_token_create($revokedBefore['user_id'], 'srb', 30);
$api = fn(string $path, string $tok) => call_endpoint('api/v1/index.php', ['method' => 'GET', 'get' => ['route' => $path],
    'headers' => ['Authorization' => 'Bearer ' . $tok], 'remote_addr' => '203.0.113.77',
    'server' => ['REQUEST_URI' => '/api/v1/?route=' . rawurlencode($path), 'SCRIPT_NAME' => '/api/v1/index.php']]);
$r = $api('/firewalls/' . $fwA, $t['token']);
T::eq(200, $r['status'], 'an in-scope firewall is readable (got ' . $r['status'] . ')');
$r = $api('/firewalls/' . $fwB, $t['token']);
T::eq(404, $r['status'], 'an out-of-scope firewall is still a 404');
$ids = array_map(fn($f) => $f['id'], $api('/firewalls', $t['token'])['json']['data'] ?? []);
T::ok(in_array($fwA, $ids, true) && !in_array($fwB, $ids, true), 'the list stays scoped');
db()->prepare('UPDATE users SET role = "readonly" WHERE id = ?')->execute([$revokedBefore['user_id']]);
db()->prepare('UPDATE users SET is_active = 0 WHERE id = ?')->execute([$revokedBefore['user_id']]);
T::eq(401, $api('/firewalls/' . $fwA, $t['token'])['status'], 'deactivating the user still ends the token');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B6 AI report detailed analysis is escaped (model output repeats firewall-controlled text)');
$payload = "## Findings\n- <img src=x onerror=alert('srb6')>\n**<script>srb6()</script>**\nplain <b>text</b>";
db()->prepare("INSERT INTO ai_scan_reports (firewall_id, scan_type, provider, model, overall_grade, security_score, risk_level, summary, full_report, created_at)
               VALUES (?, 'config_with_logs', 'test', 'test', 'B', 80, 'low', 'summary', ?, NOW())")->execute([$fwA, $payload]);
$repA = (int)db()->lastInsertId();
register_shutdown_function(fn() => db()->prepare('DELETE FROM ai_scan_reports WHERE id = ?')->execute([$repA]));
$page = call_endpoint('ai_reports.php', ['method' => 'GET', 'session' => $tech, 'get' => ['report_id' => $repA]]);
T::eq(200, $page['status'], 'the in-scope technician can open the report');
T::ok(str_contains($page['body'], '__srb_fw_acme__') || str_contains($page['body'], 'Detailed Analysis'), 'the report is rendered');
T::ok(!str_contains($page['body'], "<img src=x onerror=alert('srb6')>") && !str_contains($page['body'], '<script>srb6()</script>'),
      'markup in the model\'s text is not rendered as HTML');
T::ok(str_contains($page['body'], '<h3>Findings</h3>') && str_contains($page['body'], '&lt;img src=x'), 'headings still render; the markup shows as text');
$other = call_endpoint('ai_reports.php', ['method' => 'GET', 'session' => srb_user('technician'), 'get' => ['report_id' => $repA]]);
$scoped = srb_user('technician');
scope_set_customers($scoped['user_id'], [$birch]);
$other = call_endpoint('ai_reports.php', ['method' => 'GET', 'session' => $scoped, 'get' => ['report_id' => $repA]]);
T::ok(!str_contains($other['body'], 'srb6'), 'a technician scoped to another customer does not see it at all');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B7 Network tools and other client-side sinks escape firewall output');
$nt = call_endpoint('network_tools.php', ['method' => 'GET', 'session' => $tech, 'get' => ['firewall_id' => $fwA]]);
T::eq(200, $nt['status'], 'network tools renders for an in-scope technician');
$addOutput = (string)substr($nt['body'], (int)strpos($nt['body'], 'function addOutput('), 600);
T::ok(str_contains($addOutput, 'innerHTML') && str_contains($addOutput, '${escapeHtml(String(text))}') && !str_contains($addOutput, '">${text}<'),
      'addOutput() escapes the text it appends (DNS TXT records and log lines are attacker-chosen)');
db()->prepare("INSERT INTO ai_settings (provider, api_key, model, is_active) VALUES ('openai', '', ?, 0)")->execute(["gpt' onmouseover='srb7()</script><script>srb7b()"]);
$aiRow = (int)db()->lastInsertId();
register_shutdown_function(fn() => db()->prepare('DELETE FROM ai_settings WHERE id = ?')->execute([$aiRow]));
$ais = call_endpoint('ai_settings.php', ['method' => 'GET', 'session' => $admin]);
T::ok(str_contains($ais['body'], 'showEditModal('), 'the provider list with its edit button renders');
T::ok(!preg_match("/onclick='showEditModal\(/", $ais['body']) && !preg_match('/onclick="[^"]*\' onmouseover/', $ais['body'])
      && str_contains($ais['body'], 'data-edit-provider="') && !preg_match('/<[a-z][^>]*\sonmouseover\s*=\s*["\']/i', $ais['body']),
      'a quote in a provider field cannot close the attribute that carries the row to the edit button');
T::ok(!str_contains($ais['body'], '<script>srb7b()'), 'nor close the inline script that lists the providers');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B8 SSH agent install: the user name cannot become an ssh option (command execution on the manager)');
// The injected ProxyCommand only touches a file in a private temp directory; the host is a TEST-NET address that
// ProxyCommand would replace, and a fixed user never reaches ssh with a ProxyCommand.
srb_setting('server_url', 'https://manager.example.test');
$markDir = sys_get_temp_dir() . '/srb_' . bin2hex(random_bytes(6));
mkdir($markDir, 0700);
$mark = $markDir . '/pwned';
register_shutdown_function(function () use ($markDir) { array_map('unlink', glob($markDir . '/*') ?: []); @rmdir($markDir); });
$inj = srb_req('api/ssh_install_agent.php', $tech, ['host' => '192.0.2.10', 'port' => '22', 'password' => 'x',
               'user' => '-oProxyCommand=touch ' . $mark]);
// ssh appends "@host" to the injected option, so look for any file. OpenSSH 9.6+ happens to refuse the remaining
// destination before running a ProxyCommand; 8.9 (Ubuntu 22.04, a supported platform) runs it.
T::ok((glob($markDir . '/*') ?: []) === [], 'a user beginning with "-" runs nothing on the manager');
T::ok(str_contains($inj['body'], 'Invalid') || $inj['status'] === 400, 'and is refused as invalid (got ' . $inj['status'] . ')');
$ro = srb_req('api/ssh_install_agent.php', $readonly, ['host' => '192.0.2.10', 'port' => '22', 'password' => 'x', 'user' => 'root']);
T::eq(403, $ro['status'], 'read-only users cannot use it at all');
$src = (string)file_get_contents(TEST_ROOT . '/api/ssh_install_agent.php');
T::ok(!preg_match('/sshpass -p/', $src), 'the SSH password is not put on a command line (visible in ps)');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B9 Apache deployments deny the same data paths as nginx');
$conf = (string)@file_get_contents(TEST_ROOT . '/deploy/apache-opnmgr-hardening.conf');
preg_match_all('/^\s*RedirectMatch\s+404\s+"?([^"\s]+)"?\s*$/m', $conf, $m);
$rules = $m[1];
T::ok(count($rules) >= 7, 'deploy/apache-opnmgr-hardening.conf has its deny rules (' . count($rules) . ')');
$denied = fn(string $path) => (bool)array_filter($rules, fn($re) => @preg_match('~' . str_replace('~', '\~', $re) . '~', $path) === 1);
foreach (['/.env', '/.git/config', '/keys/id_firewall_1', '/backups/fw1.xml', '/diagnostics/agent_diag_1.log', '/config/instance.json',
          '/config/agent_release_keys.pub', '/database/schema.sql', '/scripts/migrate.php', '/cron/alerts.php', '/inc/db.php', '/src/TwoFactorAuth.php',
          '/tests/bootstrap.php', '/vendor/autoload.php', '/deploy/sudoers-opnsense-manager', '/logs/app.log', '/composer.json', '/VERSION',
          '/README.md', '/plugin/x', '/development/x', '/node_modules/x', '/packages/x.tar.gz', '/simple_enroll.sh', '/x.php.bak', '/x.sql'] as $p) {
    T::ok($denied($p), "denied: {$p}");
}
foreach (['/index.php', '/login.php', '/api/v1/index.php', '/api/queue_action.php', '/assets/css/auth.css', '/connect/index.php',
          '/downloads/plugins/install_opnmanager_agent.sh', '/report_share.php', '/agent_checkin.php'] as $p) {
    T::ok(!$denied($p), "still served: {$p}");
}
$readme = (string)file_get_contents(TEST_ROOT . '/README.md');
T::ok(!str_contains($readme, 'chown -R www-data:www-data /var/www/opnsense'),
      'the install guide does not hand the code tree to www-data (sudo runs scripts from it as root)');
T::ok(str_contains($readme, 'apache-opnmgr-hardening.conf'), 'the install guide installs the Apache deny rules');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B10 Maintenance windows respect customer scope (they silence alerts)');
require_once TEST_ROOT . '/inc/maintenance.php';
$site = (function () use ($birch): int {
    db()->prepare('INSERT INTO sites (customer_id, name) VALUES (?, ?)')->execute([$birch, '__srb_site_birch__']);
    return (int)db()->lastInsertId();
})();
register_shutdown_function(function () use ($site) {
    db()->prepare('DELETE FROM sites WHERE id = ?')->execute([$site]);
    db()->exec("DELETE FROM maintenance_windows WHERE reason LIKE '__srb%'");
});
$mw = fn(array $who, string $scope, int $sid, string $reason) => srb_req('maintenance.php', $who, ['create' => '1', 'scope' => $scope, 'scope_id' => $sid,
    'starts_at' => date('Y-m-d\TH:i', time() - 60), 'ends_at' => date('Y-m-d\TH:i', time() + 3600), 'reason' => $reason, 'suppress_alerts' => '1']);
$windows = fn(string $reason) => (int)db()->query('SELECT COUNT(*) FROM maintenance_windows WHERE reason = ' . db()->quote($reason))->fetchColumn();
foreach ([['firewall', $fwB, '__srb_mw_fwB'], ['customer', $birch, '__srb_mw_custB'], ['site', $site, '__srb_mw_siteB']] as [$sc, $sid, $reason]) {
    $mw($tech, $sc, $sid, $reason);
    T::eq(0, $windows($reason), "a technician scoped to Acme cannot open a window on Birch's {$sc}");
}
$mw($tech, 'firewall', $fwA, '__srb_mw_fwA');
T::eq(1, $windows('__srb_mw_fwA'), 'but can on an Acme firewall');
$mw($tech, 'customer', $acme, '__srb_mw_custA');
T::eq(1, $windows('__srb_mw_custA'), 'and on Acme itself');
$mw($admin, 'firewall', $fwB, '__srb_mw_admin_fwB');
T::eq(1, $windows('__srb_mw_admin_fwB'), 'an administrator can open one on Birch');
$wB = (int)db()->query("SELECT id FROM maintenance_windows WHERE reason = '__srb_mw_admin_fwB'")->fetchColumn();
srb_req('maintenance.php', $tech, ['cancel' => '1', 'window_id' => $wB]);
T::ok(in_array((string)db()->query("SELECT status FROM maintenance_windows WHERE id = {$wB}")->fetchColumn(), ['scheduled', 'active'], true),
      'the Acme technician cannot cancel Birch\'s window');
$list = call_endpoint('maintenance.php', ['method' => 'GET', 'session' => $tech]);
T::eq(200, $list['status'], 'the maintenance page renders for the technician');
T::ok(!str_contains($list['body'], '__srb_fw_birch__') && !str_contains($list['body'], '__srb_Birch__') && !str_contains($list['body'], '__srb_site_birch__'),
      'it names no Birch firewall, customer or site (windows, pickers)');
T::ok(str_contains($list['body'], '__srb_fw_acme__'), 'it still lists Acme\'s');
$wA = (int)db()->query("SELECT id FROM maintenance_windows WHERE reason = '__srb_mw_fwA'")->fetchColumn();
srb_req('maintenance.php', $tech, ['cancel' => '1', 'window_id' => $wA]);
T::eq('cancelled', (string)db()->query("SELECT status FROM maintenance_windows WHERE id = {$wA}")->fetchColumn(), 'it can cancel its own customer\'s window');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B11 Policy deployments: cancel and the overview respect customer scope');
db()->prepare('INSERT INTO policy_templates (name) VALUES (?)')->execute(['__srb_tpl_' . bin2hex(random_bytes(3))]);
$tplId = (int)db()->lastInsertId();
db()->prepare("INSERT INTO policy_template_revisions (template_id, revision, content, content_hash, status) VALUES (?, 1, '{}', ?, 'published')")
    ->execute([$tplId, hash('sha256', 'srb' . $tplId)]);
$revId = (int)db()->lastInsertId();
$mkDep = function (int $fw) use ($tplId, $revId): int {
    db()->prepare("INSERT INTO policy_deployments (template_id, revision_id, status) VALUES (?, ?, 'planned')")->execute([$tplId, $revId]);
    $d = (int)db()->lastInsertId();
    db()->prepare("INSERT INTO policy_deployment_targets (deployment_id, firewall_id, status) VALUES (?, ?, 'planned')")->execute([$d, $fw]);
    return $d;
};
$depB = $mkDep($fwB);
$depA = $mkDep($fwA);
db()->prepare("INSERT INTO policy_assignments (template_id, revision_id, scope_type, scope_id, is_active) VALUES (?, ?, 'firewall', ?, 1)")->execute([$tplId, $revId, $fwB]);
register_shutdown_function(function () use ($tplId) {
    db()->prepare('DELETE t FROM policy_deployment_targets t JOIN policy_deployments d ON d.id = t.deployment_id WHERE d.template_id = ?')->execute([$tplId]);
    db()->prepare('DELETE FROM policy_deployments WHERE template_id = ?')->execute([$tplId]);
    db()->prepare('DELETE FROM policy_assignments WHERE template_id = ?')->execute([$tplId]);
    db()->prepare('DELETE FROM policy_template_revisions WHERE template_id = ?')->execute([$tplId]);
    db()->prepare('DELETE FROM policy_templates WHERE id = ?')->execute([$tplId]);
});
srb_req('policy_deploy.php', $tech, ['action' => 'cancel'], 'POST', ['id' => $depB]);
T::eq('planned', (string)db()->query("SELECT status FROM policy_deployments WHERE id = {$depB}")->fetchColumn(),
      'an Acme technician cannot cancel a deployment to a Birch firewall');
srb_req('policy_deploy.php', $tech, ['action' => 'cancel'], 'POST', ['id' => $depA]);
T::eq('cancelled', (string)db()->query("SELECT status FROM policy_deployments WHERE id = {$depA}")->fetchColumn(), 'but can cancel one to an Acme firewall');
$depB2 = $mkDep($fwB);
srb_req('policy_deploy.php', $admin, ['action' => 'cancel'], 'POST', ['id' => $depB2]);
T::eq('cancelled', (string)db()->query("SELECT status FROM policy_deployments WHERE id = {$depB2}")->fetchColumn(), 'an administrator can cancel any');
$ov = call_endpoint('policy_templates.php', ['method' => 'GET', 'session' => $tech]);
T::eq(200, $ov['status'], 'the templates overview renders for the technician');
T::ok(!str_contains($ov['body'], '__srb_fw_birch__'), 'it does not name Birch\'s firewall as an assignment target');
T::ok(!preg_match('/policy_deploy\.php\?id=' . $depB . '\b/', $ov['body']), 'nor list the Birch deployment');
$ovAdmin = call_endpoint('policy_templates.php', ['method' => 'GET', 'session' => $admin]);
T::ok(str_contains($ovAdmin['body'], '__srb_fw_birch__'), 'an administrator still sees every assignment');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B12 Update campaigns with a customer-less firewall are not in a scoped user\'s scope');
require_once TEST_ROOT . '/inc/fleet_updates.php';
$fwN = srb_firewall('__srb_fw_nocustomer__', null);
$mkCampaign = function (array $fws): int {
    db()->prepare('INSERT INTO update_campaigns (name) VALUES (?)')->execute(['__srb_campaign_' . bin2hex(random_bytes(3))]);
    $c = (int)db()->lastInsertId();
    foreach ($fws as $fw) { db()->prepare("INSERT INTO update_campaign_targets (campaign_id, firewall_id, ring) VALUES (?, ?, 'pilot')")->execute([$c, $fw]); }
    return $c;
};
$cMixed = $mkCampaign([$fwA, $fwN]);
$cAcme  = $mkCampaign([$fwA]);
register_shutdown_function(function () use ($cMixed, $cAcme) {
    foreach ([$cMixed, $cAcme] as $c) {
        db()->prepare('DELETE FROM update_campaign_targets WHERE campaign_id = ?')->execute([$c]);
        db()->prepare('DELETE FROM update_campaigns WHERE id = ?')->execute([$c]);
    }
});
$asSession = function (array $who, callable $fn) {
    $saved = $_SESSION ?? [];
    $_SESSION = $who;
    try { return $fn(); } finally { $_SESSION = $saved; }
};
T::ok(!scope_can_firewall($fwN, $tech['user_id']), 'precondition: a customer-less firewall is outside the technician\'s scope');
T::ok(!$asSession($tech, fn() => campaign_in_scope($cMixed)), 'a campaign that includes it is not in the technician\'s scope');
T::ok($asSession($tech, fn() => campaign_in_scope($cAcme)), 'an Acme-only campaign is');
T::ok($asSession($admin, fn() => campaign_in_scope($cMixed)), 'an administrator may drive either');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B13 Fleet-wide status endpoints apply customer scope');
db()->prepare('UPDATE firewalls SET tunnel_active = 1, tunnel_established = NOW(), last_checkin = DATE_SUB(NOW(), INTERVAL 2 HOUR) WHERE id IN (?, ?)')->execute([$fwA, $fwB]);
foreach ([['api/tunnel_status.php', []], ['api/get_update_status.php', []], ['api/health_monitor.php', ['action' => 'get_firewall_status']],
          ['api/health_monitor.php', ['action' => 'get_recent_alerts']]] as [$ep, $q]) {
    $label = $ep . ($q ? '?action=' . $q['action'] : '');
    $rt = call_endpoint($ep, ['method' => 'GET', 'session' => $tech, 'get' => $q, 'headers' => ['Accept' => 'application/json']]);
    T::ok(!str_contains($rt['body'], '__srb_fw_birch__'), "{$label}: a scoped technician sees no Birch firewall (status {$rt['status']})");
    T::ok(str_contains($rt['body'], '__srb_fw_acme__'), "{$label}: and still sees Acme's");
    $ra = call_endpoint($ep, ['method' => 'GET', 'session' => $admin, 'get' => $q, 'headers' => ['Accept' => 'application/json']]);
    T::ok(str_contains($ra['body'], '__srb_fw_birch__'), "{$label}: an administrator sees every customer");
}

// ---------------------------------------------------------------------------------------------------------------------
T::group('B14 Smaller exposures');
$gu = call_endpoint('get_user.php', ['method' => 'GET', 'session' => $admin, 'get' => ['id' => $enrolled['user_id']]]);
T::eq(200, $gu['status'], 'get_user.php answers an administrator');
T::ok(isset($gu['json']['username']) && !array_key_exists('totp_secret', $gu['json'] ?? []) && !array_key_exists('session_version', $gu['json'] ?? []),
      'it returns the editable fields only, never the second-factor secret');
$cb = call_endpoint('ajax/certbot_log.php', ['method' => 'GET', 'session' => $readonly]);
T::ok($cb['status'] === 403 || $cb['status'] === 302, 'the certbot log is not readable by read-only users (got ' . $cb['status'] . ')');

// ---------------------------------------------------------------------------------------------------------------------
T::group('B15 Connected applications: customer mappings are scoped');
db()->prepare('INSERT INTO connect_connections (uuid, role, flow, state, created_by) VALUES (?, "initiator", "code", "active", "srb")')
    ->execute(['srb-' . bin2hex(random_bytes(8))]);
$conn = (int)db()->lastInsertId();
foreach ([[$acme, 'tenant-acme-srb'], [$birch, 'tenant-birch-srb']] as [$cust, $tenant]) {
    db()->prepare("INSERT INTO connect_tenant_grants (connection_id, direction, customer_id, remote_tenant_id, scopes, granted_by, active) VALUES (?, 'local', ?, ?, 'alerts', 'srb', 1)")
        ->execute([$conn, $cust, $tenant]);
}
register_shutdown_function(function () use ($conn) {
    db()->prepare('DELETE FROM connect_tenant_grants WHERE connection_id = ?')->execute([$conn]);
    db()->prepare('DELETE FROM connect_connections WHERE id = ?')->execute([$conn]);
});
$ca = call_endpoint('connected_applications.php', ['method' => 'GET', 'session' => $tech]);
T::eq(200, $ca['status'], 'the page renders for a technician (connect.view)');
T::ok(str_contains($ca['body'], 'tenant-acme-srb'), 'the Acme mapping is shown');
T::ok(!str_contains($ca['body'], 'tenant-birch-srb') && !str_contains($ca['body'], '__srb_Birch__'), 'the Birch mapping and name are not');
$caA = call_endpoint('connected_applications.php', ['method' => 'GET', 'session' => $admin]);
T::ok(str_contains($caA['body'], 'tenant-birch-srb'), 'an administrator sees every mapping');

exit(T::summary());
