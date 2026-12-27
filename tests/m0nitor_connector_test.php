<?php
/**
 * m0nitor connector (roadmap integ.m0nitor): inc/integrations/m0nitor.php, inc/integrations/connector_m0nitor.php,
 * api/m0nitor_inbound.php, integration_m0nitor.php and the firewall page link.
 *
 * m0nitor is played by a local php -S stand-in on 127.0.0.1 serving /netmon/healthz the way m0nitor's web.py does
 * (200 with detector_ok, 503 when its detector is stale). Webhooks are built the way m0nitor's notify.py builds them:
 * Python json.dumps(msg) signed as X-Netmon-Signature: sha256=<HMAC-SHA256(secret, body)>. One fixture body and its
 * signature were produced by Python itself, so the byte format is m0nitor's, not ours. Nothing leaves the host; no
 * real m0nitor instance is used.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_m0n && DB_NAME=opnsense_fw_test_m0n php tests/m0nitor_connector_test.php
 */

putenv('OPNMGR_MASTER_KEY=' . base64_encode(random_bytes(32)));
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/alerting.php';
require_once TEST_ROOT . '/inc/alert_policy.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/integrations/events.php';
require_once TEST_ROOT . '/inc/integrations/delivery.php';
require_once TEST_ROOT . '/inc/integrations/m0nitor.php';
require_once TEST_ROOT . '/inc/integrations/connector_m0nitor.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "refusing: not a test database\n");
    exit(2);
}

// --- the m0nitor stand-in ------------------------------------------------------------------------------------------
$mock = sys_get_temp_dir() . '/opnmgr_m0n_' . bin2hex(random_bytes(4));
mkdir($mock, 0700, true);
file_put_contents($mock . '/router.php', <<<'PHP'
<?php
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
file_put_contents(__DIR__ . '/log.jsonl', json_encode(['path' => $uri, 'method' => $_SERVER['REQUEST_METHOD']]) . "\n", FILE_APPEND | LOCK_EX);
header('Content-Type: application/json');
if ($uri === '/netmon/healthz') { echo json_encode(['detector_ok' => true, 'last_run' => time(), 'version' => '1.99-test', 'loops' => new stdClass()]); exit; }
if ($uri === '/stale/netmon/healthz') { http_response_code(503); echo json_encode(['detector_ok' => false, 'last_run' => 1, 'version' => '1.99-test', 'loops' => new stdClass()]); exit; }
if ($uri === '/other/netmon/healthz') { echo '{"ok":true}'; exit; }
if ($uri === '/moved/netmon/healthz') { http_response_code(302); header('Location: http://169.254.169.254/'); exit; }
http_response_code(404); echo '{}';
PHP);
$srv = null;
$port = 0;
for ($try = 0; $try < 5 && $srv === null; $try++) {
    $port = random_int(20000, 40000);
    $p = proc_open([PHP_BINARY, '-S', "127.0.0.1:{$port}", $mock . '/router.php'],
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $mock);
    for ($i = 0; $i < 50; $i++) {
        $fp = @fsockopen('127.0.0.1', $port);
        if ($fp) { fclose($fp); $srv = $p; break; }
        usleep(100000);
    }
    if ($srv === null && is_resource($p)) { proc_terminate($p); }
}
T::ok($srv !== null, 'the m0nitor stand-in is listening on 127.0.0.1');
$base = "http://127.0.0.1:{$port}";
function m0n_requests(): array {
    global $mock;
    return array_map(fn($l) => json_decode($l, true), @file($mock . '/log.jsonl', FILE_IGNORE_NEW_LINES) ?: []);
}
function m0n_reset(): void { global $mock; @unlink($mock . '/log.jsonl'); }

// --- fixtures ------------------------------------------------------------------------------------------------------
const M0N_TABLES = ['m0nitor_findings', 'm0nitor_firewall_links', 'integration_delivery_attempts', 'integration_deliveries', 'integration_events',
    'integration_routes', 'integration_inbound_nonces', 'integration_inbound_log', 'integration_destinations'];
function m0n_clean(): void { foreach (M0N_TABLES as $t) { db()->exec("DELETE FROM {$t}"); } }
m0n_clean();
$made = ['users' => [], 'customers' => [], 'firewalls' => []];
$csrf = str_repeat('m', 64);
register_shutdown_function(function () use (&$made, &$srv, $mock) {
    if (is_resource($srv)) { proc_terminate($srv); }
    exec('rm -rf ' . escapeshellarg($mock));
    try {
        m0n_clean();
        db()->exec("DELETE FROM alert_policies WHERE alert_type = 'm0nitor.finding'");
        foreach ($made['firewalls'] as $id) {
            db()->prepare('DELETE e FROM alert_incident_events e JOIN alert_incidents i ON i.id = e.incident_id WHERE i.firewall_id = ?')->execute([$id]);
            db()->prepare('DELETE FROM alert_incidents WHERE firewall_id = ?')->execute([$id]);
            db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$id]);
        }
        foreach ($made['users'] as $id) {
            db()->prepare('DELETE FROM user_customer_scopes WHERE user_id = ?')->execute([$id]);
            db()->prepare('DELETE FROM users WHERE id = ?')->execute([$id]);
        }
        foreach ($made['customers'] as $id) { db()->prepare('DELETE FROM customers WHERE id = ?')->execute([$id]); }
    } catch (Throwable $e) {
        fwrite(STDERR, 'cleanup: ' . $e->getMessage() . "\n");
    }
});

function m0n_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
function m0n_firewall(string $host, int $customer, string $wan, string $lan): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, wan_ip, lan_ip, hardware_id, status, customer_id) VALUES (?, ?, ?, ?, ?, "online", ?)')
        ->execute([$host, $wan, $wan, $lan, md5($host . random_bytes(4)), $customer]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
function m0n_user(string $role): array {
    global $made, $csrf;
    $name = '__m0n_' . $role . bin2hex(random_bytes(3));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, ?, ?, 1, ?)')
        ->execute([$name, password_hash('m0n pw ' . $name, PASSWORD_DEFAULT), $role, $role === 'admin' ? bin2hex(random_bytes(16)) : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf,
            'created_at' => time(), 'initiated' => true, 'user_agent' => ''];
}
function m0n_dest(string $name, ?int $customer, string $url, array $over = []): array {
    $r = integration_destination_save($over + ['name' => $name, 'type' => 'm0nitor', 'customer_id' => $customer === null ? '' : (string)$customer,
        'config' => ['base_url' => $url], 'secrets' => ['inbound_secret' => 'm0n-secret-' . $name . '-0123456789'],
        'allow_internal' => 1, 'timeout_seconds' => 3], null, 'test');
    if (!$r['ok']) { throw new RuntimeException('m0n_dest: ' . $r['error']); }
    return integration_destination_load($r['id']);
}
function m0n_row(string $sql, array $p = []): ?array { $s = db()->prepare($sql); $s->execute($p); return $s->fetch(PDO::FETCH_ASSOC) ?: null; }
function m0n_count(string $sql, array $p = []): int { $s = db()->prepare($sql); $s->execute($p); return (int)$s->fetchColumn(); }
/** A body exactly as Python's json.dumps writes it (", " and ": " separators, non-ASCII as \uXXXX). */
function m0n_pyjson(array $m): string {
    $j = json_encode($m, JSON_UNESCAPED_SLASHES);
    // Re-serialise with Python's separators, outside strings only.
    $out = ''; $in = false; $esc = false;
    for ($i = 0, $n = strlen($j); $i < $n; $i++) {
        $c = $j[$i];
        $out .= $c;
        if ($in) { if ($esc) { $esc = false; } elseif ($c === '\\') { $esc = true; } elseif ($c === '"') { $in = false; } continue; }
        if ($c === '"') { $in = true; } elseif ($c === ',' || $c === ':') { $out .= ' '; }
    }
    return $out;
}
function m0n_sig(string $secret, string $body): string { return 'sha256=' . hash_hmac('sha256', $body, $secret); }
/** A finding as m0nitor's Notifier.format_alert() builds it. */
function m0n_finding(int $id, string $asset, string $sev = 'high', string $rule = 'device_auth_failures', string $title = 'Repeated failed logins'): array {
    return ['title' => '[' . strtoupper($sev) . '] ' . $title, 'severity' => $sev,
            'text' => "{$title}\nConfidence: high · rule {$rule}\nWhy: baseline\nNext: check", 'link' => "https://m0n.example.test/netmon/alert/{$id}",
            'id' => $id, 'rule' => $rule, 'asset' => $asset, 'confidence' => 'high', 'test' => false];
}
/** Send one message signed with the destination's secret (or $sig) straight to the handler. */
function m0n_send(array $dest, $msg, ?string $sig = null, array $hdr = []): array {
    $body = is_string($msg) ? $msg : m0n_pyjson($msg);
    return m0nitor_inbound_handle((int)$dest['id'], $body, $hdr + ['signature' => $sig ?? m0n_sig($dest['secrets']['inbound_secret'], $body)], '192.0.2.50');
}
function m0n_incident(int $destId, int $fid): ?array {
    $f = m0n_row('SELECT incident_id FROM m0nitor_findings WHERE destination_id = ? AND finding_id = ?', [$destId, $fid]);
    return $f && $f['incident_id'] ? m0n_row('SELECT * FROM alert_incidents WHERE id = ?', [(int)$f['incident_id']]) : null;
}

$acme  = m0n_customer('__m0n_Acme__');
$birch = m0n_customer('__m0n_Birch__');
$fwA1 = m0n_firewall('__m0n_fw_a1__', $acme, '198.51.100.11', '10.11.0.1');
$fwA2 = m0n_firewall('__m0n_fw_a2__', $acme, '198.51.100.12', '10.12.0.1');
$fwB  = m0n_firewall('__m0n_fw_b__', $birch, '198.51.100.21', '10.21.0.1');
$admin    = m0n_user('admin');
$tech     = m0n_user('technician');
$readonly = m0n_user('readonly');
scope_set_customers($tech['user_id'], [$acme]);

// =================================================================================================================
T::group('Destination type and validation');
T::ok(isset(integration_connector_types()['m0nitor']), 'the m0nitor connector is registered');
T::eq('warning', ALERT_TYPES['m0nitor.finding']['severity'] ?? null, 'm0nitor.finding is a known incident type');
$v = fn(array $c, array $s, bool $int) => OpnmgrConnectorM0nitor::validate($c, $s, $int);
T::ok(count($v([], ['inbound_secret' => str_repeat('s', 20)], true)) === 1, 'the m0nitor URL is required');
T::ok(count($v(['base_url' => 'https://m0n.example.test'], ['inbound_secret' => 'short'], false)) === 1, 'an HMAC secret under 16 characters is refused');
T::ok((bool)array_filter($v(['base_url' => 'http://m0n.example.test'], ['inbound_secret' => str_repeat('s', 20)], false), fn($e) => str_contains($e, 'plain http')),
    'plain http needs "allow internal endpoint"');
T::ok((bool)$v(['base_url' => 'https://m0n.example.test/?x=1'], ['inbound_secret' => str_repeat('s', 20)], false), 'a URL with a query string is refused');
T::ok((bool)$v(['base_url' => 'javascript:alert(1)'], ['inbound_secret' => str_repeat('s', 20)], false), 'a non-http URL is refused');
T::eq([], $v(['base_url' => 'https://m0n.example.test/'], ['inbound_secret' => str_repeat('s', 20), 'auth_header' => 'Bearer abc'], false), 'a valid configuration passes');
$dA = m0n_dest('m0n-acme', $acme, $base);
$dG = m0n_dest('m0n-global', null, $base . '/');
T::ok(!str_contains((string)m0n_row('SELECT secrets_enc FROM integration_destinations WHERE id=?', [$dA['id']])['secrets_enc'], 'm0n-secret-'),
    'the HMAC secret is stored encrypted');
T::eq($base, m0nitor_base_url($dG['config']), 'a trailing slash on the URL is dropped');

// =================================================================================================================
T::group('Outbound: the Test button checks /netmon/healthz through the guarded HTTP client');
m0n_reset();
$t = integration_send_test((int)$dA['id'], 'tester');
$reqs = m0n_requests();
T::ok($t['ok'], 'test against a healthy m0nitor succeeds (' . $t['status'] . ' ' . $t['error'] . ')');
T::eq([['path' => '/netmon/healthz', 'method' => 'GET']], $reqs, 'exactly one GET /netmon/healthz was sent, nothing else');
$h = m0nitor_health_check($dA);
T::eq('1.99-test', $h['version'] ?? null, 'the health check reads m0nitor\'s version');
$stale = m0n_dest('m0n-stale', $acme, $base . '/stale');
$t = integration_send_test((int)$stale['id'], 'tester');
T::ok(!$t['ok'] && str_contains($t['error'], 'detector'), 'a 503 with detector_ok=false is reported as m0nitor\'s detector not running');
$other = m0n_dest('m0n-other', $acme, $base . '/other');
$t = integration_send_test((int)$other['id'], 'tester');
T::ok(!$t['ok'] && str_contains($t['error'], 'not like m0nitor'), 'a URL that answers without detector_ok is not taken for m0nitor');
$moved = m0n_dest('m0n-moved', $acme, $base . '/moved');
$t = integration_send_test((int)$moved['id'], 'tester');
T::ok(!$t['ok'] && str_contains($t['error'], 'redirect not followed'), 'a redirect is not followed');
m0n_reset();
$strict = m0n_dest('m0n-strict', $acme, $base, ['allow_internal' => 0, 'config' => ['base_url' => 'https://127.0.0.1:' . $port]]);
$t = integration_send_test((int)$strict['id'], 'tester');
T::ok(!$t['ok'] && str_contains($t['error'], 'blocked') && m0n_requests() === [], 'without "allow internal endpoint" a loopback m0nitor is refused before any request');
m0n_reset();
$conn = new OpnmgrConnectorM0nitor();
$r = $conn->deliver($dA, ['id' => 1, 'attempts' => 0, 'idempotency_key' => 'x'], ['type' => 'incident.opened', 'id' => 'e1']);
T::ok($r['outcome'] === 'success' && str_contains($r['error'], 'not sent') && m0n_requests() === [], 'an incident event routed to m0nitor is not sent anywhere (m0nitor has no receiver)');
foreach ([$stale, $other, $moved, $strict] as $d) { integration_destination_delete((int)$d['id'], 'test'); }

// =================================================================================================================
T::group('Signature verification');
// Byte-exact compatibility: this body and signature were produced by Python (json.dumps + hmac), as m0nitor does.
$pyKey = str_repeat('a', 32); // Fixed synthetic key for the Python interoperability vector.
$pyBody = '{"title": "[HIGH] 12 failed logins to fw-a from 203.0.113.7", "severity": "high", "text": "12 failed logins to fw-a from 203.0.113.7\nConfidence: high ' . '\\' . 'u00b7 rule device_auth_failures\nWhy: x\nNext: Restrict management access", "link": "https://m0n.example.test/netmon/alert/4242", "id": 4242, "rule": "device_auth_failures", "asset": "fw-a", "confidence": "high", "test": false}';
$pySig = 'sha256=aaabebab09df0bd09d4af3e695f8cd9293bf5f567fcbd5bc79be7e7aacb4c6f9';
$pyDest = m0n_dest('m0n-python', $acme, $base, ['secrets' => ['inbound_secret' => $pyKey]]);
T::eq($pySig, m0n_sig($pyKey, $pyBody), 'our HMAC over the raw body equals Python\'s for the same bytes');
T::eq($pyBody, m0n_pyjson(json_decode($pyBody, true)), 'the test serialiser reproduces Python\'s json.dumps byte for byte');
$r = m0n_send($pyDest, $pyBody, $pySig);
T::eq(200, $r['code'], 'the Python-signed finding is accepted');
T::eq('unmatched', $r['body']['result'] ?? null, 'with no firewall linked it is recorded as unmatched');

$body = m0n_pyjson(m0n_finding(10, 'nothing'));
$cases = [
    'bad signature'          => [$body, 'sha256=' . str_repeat('0', 64)],
    'signature of other body' => [$body, m0n_sig($dA['secrets']['inbound_secret'], $body . ' ')],
    'wrong secret'           => [$body, m0n_sig('another-secret-0123456789', $body)],
    'missing signature'      => [$body, ''],
    'malformed signature'    => [$body, 'v1=abc'],
];
foreach ($cases as $what => [$b, $s]) {
    $r = m0nitor_inbound_handle((int)$dA['id'], $b, ['signature' => $s], '192.0.2.50');
    T::ok($r['code'] === 401 && $r['body'] === ['ok' => false, 'error' => 'unauthorized'], "{$what}: 401 with the same body as every failure");
}
T::eq(0, m0n_count('SELECT COUNT(*) FROM m0nitor_findings WHERE finding_id = 10'), 'nothing was recorded for the rejected messages');
$rej = m0n_row("SELECT remote_ip, detail FROM integration_inbound_log WHERE destination_id = ? AND result = 'rejected' ORDER BY id DESC LIMIT 1", [$dA['id']]);
T::ok($rej && $rej['remote_ip'] === '192.0.2.50' && str_contains($rej['detail'], 'malformed'), 'rejections are logged with the sender and reason');
T::eq(401, m0nitor_inbound_handle(999999, $body, ['signature' => m0n_sig($dA['secrets']['inbound_secret'], $body)])['code'], 'an unknown destination: 401');
// A destination of another type cannot be used, even with its own secret.
$wh = integration_destination_save(['name' => 'm0n-webhook', 'type' => 'webhook', 'secrets' => ['url' => 'https://hooks.example.test/x', 'signing_secret' => str_repeat('w', 20), 'inbound_secret' => str_repeat('w', 20)]], null, 'test');
T::eq(401, m0nitor_inbound_handle((int)$wh['id'], $body, ['signature' => m0n_sig(str_repeat('w', 20), $body)])['code'], 'a non-m0nitor destination: 401');
integration_destination_delete((int)$wh['id'], 'test');
$dis = m0n_dest('m0n-disabled', $acme, $base, ['disabled' => true]);
T::eq(401, m0n_send($dis, m0n_finding(11, 'x'))['code'], 'a disabled m0nitor destination: 401');
integration_destination_delete((int)$dis['id'], 'test');
T::eq(413, m0nitor_inbound_handle((int)$dA['id'], str_repeat('a', M0NITOR_MAX_BODY + 1), ['signature' => m0n_sig($dA['secrets']['inbound_secret'], str_repeat('a', M0NITOR_MAX_BODY + 1))])['code'],
    'a body over 64 KiB: 413, even correctly signed');
$big = m0n_finding(12, 'x');
$big['text'] = str_repeat('y', M0NITOR_MAX_BODY - 600);
T::eq(200, m0n_send($dA, $big)['code'], 'a body just under the limit is accepted');
// Authorization header, when configured.
$authDest = m0n_dest('m0n-auth', $acme, $base, ['secrets' => ['inbound_secret' => bin2hex(random_bytes(32)), 'auth_header' => 'Bearer m0n-token-abc']]);
T::eq(401, m0n_send($authDest, m0n_finding(13, 'x'))['code'], 'auth header configured, none sent: 401');
T::eq(401, m0n_send($authDest, m0n_finding(13, 'x'), null, ['authorization' => 'Bearer wrong'])['code'], 'auth header configured, wrong value: 401');
T::eq(200, m0n_send($authDest, m0n_finding(13, 'x'), null, ['authorization' => 'Bearer m0n-token-abc'])['code'], 'auth header configured and matching: accepted');
integration_destination_delete((int)$authDest['id'], 'test');
$r = m0n_send($dA, '[1,2]');
T::eq(400, $r['code'], 'a signed body that is not a m0nitor message: 400');
$r = m0n_send($dA, ['title' => '[WEIRD] x', 'severity' => 'weird', 'id' => 14, 'test' => false]);
T::eq(400, $r['code'], 'an unknown severity: 400');

// =================================================================================================================
T::group('Linking firewalls (scope rules)');
T::ok(m0nitor_link_save((int)$dA['id'], $fwA1, 'site-a', "fw-a\n10.11.0.0/16", 'test')['ok'], 'a firewall of the destination\'s customer can be linked');
$r = m0nitor_link_save((int)$dA['id'], $fwB, '', '', 'test');
T::ok(!$r['ok'] && str_contains($r['error'], 'another customer'), 'a firewall of another customer cannot be linked to a customer-bound m0nitor');
T::ok(!m0nitor_link_save((int)$dA['id'], $fwA2, 'bad site!', '', 'test')['ok'], 'a site id with odd characters is refused');
T::ok(!m0nitor_link_save((int)$dA['id'], $fwA2, '', "10.0.0.0/99", 'test')['ok'], 'an invalid CIDR is refused');
T::ok(!m0nitor_link_save((int)$dA['id'], $fwA2, '', "<script>", 'test')['ok'], 'a match value with markup is refused');
T::ok(!m0nitor_link_save((int)$dA['id'], 999999, '', '', 'test')['ok'], 'an unknown firewall is refused');
T::ok(m0nitor_link_save((int)$dA['id'], $fwA2, '', "*", 'test')['ok'], 'a catch-all link is allowed once');
T::ok(!m0nitor_link_save((int)$dA['id'], $fwA1, 'site-a', "*", 'test')['ok'], 'a second catch-all for the same m0nitor is refused');
T::ok(m0nitor_link_save((int)$dA['id'], $fwA2, '', "", 'test')['ok'], 'the catch-all can be removed again');
T::ok(m0n_count("SELECT COUNT(*) FROM audit_log WHERE action = 'integration.m0nitor_link_saved' AND firewall_id = ?", [$fwA1]) >= 1, 'link changes are audited');

// =================================================================================================================
T::group('Findings become incidents on the matching firewall');
alert_policy_flush_cache();
$r = m0n_send($dA, m0n_finding(100, 'fw-a', 'high', 'device_auth_failures', '12 failed logins to fw-a'));
T::eq(['code' => 200, 'result' => 'raised'], ['code' => $r['code'], 'result' => $r['body']['result'] ?? null], 'a finding for a linked device id is raised');
$inc = m0n_incident((int)$dA['id'], 100);
T::ok($inc && (int)$inc['firewall_id'] === $fwA1 && (int)$inc['customer_id'] === $acme, 'the incident is attached to the matching firewall and its customer');
T::ok($inc && $inc['alert_type'] === 'm0nitor.finding' && $inc['severity'] === 'critical' && $inc['status'] === 'open', 'type m0nitor.finding, m0nitor "high" becomes critical, open');
T::eq('m0nitor: 12 failed logins to fw-a', $inc['title'] ?? null, 'the title keeps m0nitor\'s words without the severity prefix');
$meta = json_decode((string)($inc['metadata'] ?? ''), true) ?: [];
T::ok(($meta['finding_id'] ?? null) === 100 && ($meta['rule'] ?? '') === 'device_auth_failures' && ($meta['link'] ?? '') === $base . '/netmon/alert/100',
    'metadata carries the finding id, rule and a link built from the configured m0nitor URL (not the one in the message)');
T::ok(m0n_count("SELECT COUNT(*) FROM alert_incident_events WHERE incident_id = ? AND detail LIKE 'From m0nitor finding #100%'", [(int)$inc['id']]) === 1, 'the timeline says where it came from');
T::eq(1, m0n_count("SELECT COUNT(*) FROM integration_events WHERE event_type = 'incident.opened' AND incident_id = ?", [(int)$inc['id']]), 'opening it emits incident.opened, so existing routing (Slack, tickets) carries it on');

T::ok(m0nitor_link_delete((int)$dA['id'], $fwA2, 'test'), '(the second firewall is unlinked)');
$r = m0n_send($dA, m0n_finding(101, '198.51.100.12', 'medium', 'new_dest_country', 'New country'));
T::ok($r['body']['result'] === 'unmatched', 'a firewall\'s own address does not match while that firewall is not linked');
T::ok(m0nitor_link_save((int)$dA['id'], $fwA2, '', '', 'test')['ok'] && m0n_send($dA, m0n_finding(102, '198.51.100.12', 'medium'))['body']['result'] === 'raised'
    && (int)(m0n_incident((int)$dA['id'], 102)['firewall_id'] ?? 0) === $fwA2, 'once linked, its WAN address matches it');
T::eq('warning', m0n_incident((int)$dA['id'], 102)['severity'] ?? null, 'm0nitor "medium" becomes warning');
$r = m0n_send($dA, m0n_finding(103, '10.11.4.20', 'low', 'new_dest_asn', 'New network'));
T::ok($r['body']['result'] === 'raised' && (int)m0n_incident((int)$dA['id'], 103)['firewall_id'] === $fwA1 && m0n_incident((int)$dA['id'], 103)['severity'] === 'info',
    'a LAN host inside a configured CIDR goes to that firewall; "low" becomes info');
T::ok(m0nitor_link_save((int)$dA['id'], $fwA2, '', '10.0.0.0/8', 'test')['ok'], '(the second firewall now claims 10.0.0.0/8 as well)');
$r = m0n_send($dA, m0n_finding(104, '10.99.0.5'));
T::ok($r['body']['result'] === 'raised' && (int)m0n_incident((int)$dA['id'], 104)['firewall_id'] === $fwA2, 'an address inside exactly one linked network goes to that firewall');
$r = m0n_send($dA, m0n_finding(105, '10.11.9.9'));
$f105 = m0n_row('SELECT state, match_reason FROM m0nitor_findings WHERE destination_id = ? AND finding_id = 105', [$dA['id']]);
T::ok($r['body']['result'] === 'unmatched' && str_contains((string)$f105['match_reason'], 'ambiguous'), 'an address inside two firewalls\' networks is ambiguous: recorded, nothing raised');
T::ok(m0nitor_link_save((int)$dA['id'], $fwA2, '', '', 'test')['ok'], '(the overlap is removed)');
$r = m0n_send($dA, m0n_finding(106, 'unknown-device'));
T::ok($r['body']['result'] === 'unmatched' && str_contains((string)m0n_row('SELECT match_reason FROM m0nitor_findings WHERE destination_id = ? AND finding_id = 106', [$dA['id']])['match_reason'], 'no linked firewall matches'),
    'an asset nothing matches is recorded as unmatched with the reason');
T::ok(m0nitor_link_save((int)$dA['id'], $fwA2, '', '*', 'test')['ok'], '(the second firewall becomes the catch-all)');
$r = m0n_send($dA, m0n_finding(107, '', 'info', 'fw_blocked_scan', 'Blocked inbound scanning'));
T::ok($r['body']['result'] === 'raised' && (int)m0n_incident((int)$dA['id'], 107)['firewall_id'] === $fwA2, 'a finding without an asset goes to the catch-all firewall');
$r = m0n_send($dA, m0n_finding(106, 'unknown-device', 'high', 'device_auth_failures', 'Repeated failed logins (again)'));
T::ok($r['body']['result'] === 'raised' && (int)m0n_incident((int)$dA['id'], 106)['firewall_id'] === $fwA2, 'a finding recorded as unmatched is matched when m0nitor sends it again');
$r = m0n_send($dA, m0n_finding(108, 'FW-A'));
T::ok($r['body']['result'] === 'raised' && (int)m0n_incident((int)$dA['id'], 108)['firewall_id'] === $fwA1, 'an exact match (case-insensitive) still wins over the catch-all');

T::group('Customer scope: a customer-bound m0nitor never reaches another customer\'s firewall');
db()->prepare('INSERT INTO m0nitor_firewall_links (destination_id, firewall_id, match_values) VALUES (?, ?, ?)')->execute([$dA['id'], $fwB, 'fw-b']);
$r = m0n_send($dA, m0n_finding(110, 'fw-b'));
T::ok($r['body']['result'] === 'raised' && (int)m0n_incident((int)$dA['id'], 110)['firewall_id'] === $fwA2,
    'even with a link row written behind the form, fw-b (customer Birch) is not considered; the finding goes to Acme\'s catch-all');
T::eq(0, m0n_count("SELECT COUNT(*) FROM alert_incidents WHERE firewall_id = ? AND alert_type = 'm0nitor.finding'", [$fwB]), 'no m0nitor incident exists on the other customer\'s firewall');
db()->prepare('DELETE FROM m0nitor_firewall_links WHERE firewall_id = ?')->execute([$fwB]);
T::ok(m0nitor_link_save((int)$dG['id'], $fwB, 'site-b', 'fw-b', 'test')['ok'], 'a global m0nitor may link any customer\'s firewall');
T::ok(m0n_send($dG, m0n_finding(110, 'fw-b'))['body']['result'] === 'raised' && (int)m0n_incident((int)$dG['id'], 110)['firewall_id'] === $fwB,
    'finding ids are per destination: id 110 from the global m0nitor is a separate finding, attached to fw-b');

// =================================================================================================================
T::group('Replays, re-sends and recoveries');
$before = (int)m0n_incident((int)$dA['id'], 100)['occurrence_count'];
$msg100 = m0n_finding(100, 'fw-a', 'high', 'device_auth_failures', '12 failed logins to fw-a');
$r = m0n_send($dA, $msg100);
T::eq('duplicate', $r['body']['result'] ?? null, 'an identical message again (replay or m0nitor retry) is answered 200 "duplicate"');
T::eq($before, (int)m0n_incident((int)$dA['id'], 100)['occurrence_count'], 'and changes nothing');
$msg100['title'] = '[HIGH] 20 failed logins to fw-a';
$r = m0n_send($dA, $msg100);
T::ok($r['body']['result'] === 'refreshed' && (int)m0n_incident((int)$dA['id'], 100)['occurrence_count'] === $before + 1, 'a changed message for the same finding refreshes the same incident');
$recov = ['title' => '[RECOVERED] 20 failed logins to fw-a', 'severity' => 'info', 'text' => "x\nThe check is healthy again.",
          'link' => 'https://m0n.example.test/netmon/alert/100', 'id' => 100, 'test' => false];
$r = m0n_send($dA, $recov);
$i100 = m0n_incident((int)$dA['id'], 100);
T::ok($r['body']['result'] === 'resolved' && $i100['status'] === 'resolved', 'm0nitor\'s recovery message resolves the incident');
T::eq(1, m0n_count("SELECT COUNT(*) FROM integration_events WHERE event_type = 'incident.resolved' AND incident_id = ?", [(int)$i100['id']]), 'through the normal path (incident.resolved emitted)');
// Stale messages: m0nitor signs no timestamp, so age cannot be checked. Simulate the two-day nonce store having been
// pruned and the original finding replayed long after: it must not reopen the resolved incident.
db()->prepare('DELETE FROM integration_inbound_nonces WHERE destination_id = ?')->execute([$dA['id']]);
$r = m0n_send($dA, $msg100);
T::ok($r['code'] === 200 && $r['body']['result'] === 'ignored', 'an old finding replayed after the replay store was pruned is ignored');
T::eq(0, m0n_count("SELECT COUNT(*) FROM alert_incidents WHERE dedupe_source LIKE ? AND status <> 'resolved'", ['%|m0nitor.finding|m0n:' . $dA['id'] . ':100']), 'no incident was reopened');
$again = $recov; $again['text'] = 'again';
T::eq('ignored', m0n_send($dA, $again)['body']['result'] ?? null, 'a repeated recovery is harmless (already resolved)');
T::eq('ignored', m0n_send($dA, ['title' => '[RECOVERED] x', 'severity' => 'info', 'text' => 't', 'link' => '', 'id' => 555555, 'test' => false])['body']['result'] ?? null,
    'a recovery for a finding never received is ignored');
$r = m0n_send($dA, ['title' => '[TEST] netmon test notification', 'severity' => 'info', 'text' => 'This is a TEST message requested by alice. No security event occurred.',
                    'link' => 'https://m0n.example.test/netmon/settings/notifications', 'test' => true]);
T::ok($r['code'] === 200 && $r['body']['result'] === 'test', 'm0nitor\'s test message is acknowledged and recorded, nothing raised');
$r = m0n_send($dA, ['title' => 'netmon daily summary', 'severity' => 'info', 'text' => '3 new finding(s) in the last 24 h.', 'link' => 'https://m0n.example.test/netmon/security', 'test' => false]);
T::ok($r['code'] === 200 && $r['body']['result'] === 'summary', 'the daily summary is acknowledged, nothing raised');

T::group('Alert policy mute');
db()->prepare("INSERT INTO alert_policies (alert_type, firewall_id, object_key, enabled) VALUES ('m0nitor.finding', ?, '', 0)")->execute([$fwA1]);
alert_policy_flush_cache();
$r = m0n_send($dA, m0n_finding(120, 'fw-a'));
T::ok($r['body']['result'] === 'muted' && m0n_incident((int)$dA['id'], 120) === null, 'with m0nitor findings muted for the firewall, nothing is raised (recorded as muted)');
db()->exec("DELETE FROM alert_policies WHERE alert_type = 'm0nitor.finding'");
alert_policy_flush_cache();

// =================================================================================================================
T::group('Inbound endpoint (api/m0nitor_inbound.php)');
$body = m0n_pyjson(m0n_finding(130, 'fw-a'));
$res = call_endpoint('api/m0nitor_inbound.php', ['method' => 'POST', 'get' => ['destination' => $dA['id']], 'body' => $body,
    'headers' => ['X-Netmon-Signature' => m0n_sig($dA['secrets']['inbound_secret'], $body), 'Content-Type' => 'application/json']]);
T::ok($res['status'] === 200 && (json_decode($res['body'], true)['result'] ?? '') === 'raised', 'a signed POST is accepted over HTTP (' . $res['status'] . ')');
$res = call_endpoint('api/m0nitor_inbound.php', ['method' => 'POST', 'get' => ['destination' => $dA['id']], 'body' => $body, 'headers' => ['X-Netmon-Signature' => 'sha256=' . str_repeat('1', 64)]]);
T::eq(401, $res['status'], 'a bad signature over HTTP: 401');
$res = call_endpoint('api/m0nitor_inbound.php', ['method' => 'GET', 'get' => ['destination' => $dA['id']]]);
T::eq(405, $res['status'], 'GET: 405');
$res = call_endpoint('api/m0nitor_inbound.php', ['method' => 'POST', 'get' => ['destination' => $dA['id']], 'body' => str_repeat('z', M0NITOR_MAX_BODY + 10), 'headers' => ['X-Netmon-Signature' => 'sha256=' . str_repeat('1', 64)]]);
T::eq(413, $res['status'], 'an oversized body over HTTP: 413');

// =================================================================================================================
T::group('Pages: integration_m0nitor.php, integrations.php and the firewall page link');
$page = fn(array $s, array $post = [], array $get = [], bool $csrfOk = true) => call_endpoint('integration_m0nitor.php',
    ['method' => $post ? 'POST' : 'GET', 'session' => $s, 'get' => $get, 'post' => $post ? $post + ['csrf' => $csrfOk ? $csrf : str_repeat('0', 64)] : []]);
$r = $page($readonly);
T::ok(in_array($r['status'], [302, 403], true), "read-only role is refused ({$r['status']})");
$r = $page($tech, [], ['destination' => $dG['id']]);
T::ok($r['status'] === 200 && str_contains($r['body'], 'm0n-acme') && !str_contains($r['body'], 'm0n-global') && !str_contains($r['body'], '__m0n_fw_b__'),
    'a technician scoped to Acme sees Acme\'s m0nitor only, even when naming the global one');
T::ok(!str_contains($r['body'], 'Link firewall') && !str_contains($r['body'], 'Save link'), 'and no management form');
$r = $page($tech, ['action' => 'save_link', 'destination' => $dA['id'], 'firewall_id' => $fwA1, 'site_id' => 'hacked', 'match_values' => '']);
T::ok(str_contains($r['body'], 'does not permit') && m0n_row('SELECT site_id FROM m0nitor_firewall_links WHERE destination_id=? AND firewall_id=?', [$dA['id'], $fwA1])['site_id'] === 'site-a',
    'a technician cannot change a link');
$r = $page($admin, ['action' => 'remove_link', 'destination' => $dA['id'], 'firewall_id' => $fwA1], [], false);
T::ok(str_contains($r['body'], 'Invalid CSRF') && m0n_row('SELECT id FROM m0nitor_firewall_links WHERE destination_id=? AND firewall_id=?', [$dA['id'], $fwA1]) !== null,
    'admin without the CSRF token: refused');
$r = $page($admin, [], ['destination' => $dA['id']]);
T::ok($r['status'] === 200 && str_contains($r['body'], '/api/m0nitor_inbound.php?destination=' . $dA['id']) && str_contains($r['body'], 'Generic webhook (JSON, HMAC-signed)'),
    'the page tells the admin what to enter in m0nitor');
T::ok(!str_contains($r['body'], $dA['secrets']['inbound_secret']), 'the HMAC secret is never shown');
T::ok(str_contains($r['body'], htmlspecialchars($base . '/netmon/?site=site-a')) && str_contains($r['body'], 'rel="noopener noreferrer"'), 'linked firewalls have an Open in m0nitor link');
T::ok(str_contains($r['body'], '20 failed logins to fw-a') && str_contains($r['body'], 'ambiguous'), 'findings are listed, unmatched ones with the reason');
$src = (string)file_get_contents(TEST_ROOT . '/integration_m0nitor.php');
T::ok(!preg_match('/<script|<style|\sstyle=|\son[a-z]+=/i', $src), 'the page has no inline script, style or event handler of its own (strict CSP)');
$r = $page($admin, ['action' => 'save_link', 'destination' => $dA['id'], 'firewall_id' => $fwB, 'site_id' => '', 'match_values' => '']);
T::ok(str_contains($r['body'], 'another customer'), 'admin: another customer\'s firewall is refused for a customer-bound m0nitor');
$r = $page($admin, ['action' => 'save_link', 'destination' => $dA['id'], 'firewall_id' => $fwA1, 'site_id' => 'site-a2', 'match_values' => "fw-a"]);
T::ok(str_contains($r['body'], 'Firewall link saved.') && m0n_row('SELECT site_id FROM m0nitor_firewall_links WHERE destination_id=? AND firewall_id=?', [$dA['id'], $fwA1])['site_id'] === 'site-a2',
    'admin saves a link');
$r = $page($tech, [], ['destination' => $dA['id']]);
T::ok(!str_contains($r['body'], '__m0n_fw_b__'), 'the technician does not see the other customer\'s finding or firewall');

$r = call_endpoint('integrations.php', ['method' => 'GET', 'session' => $admin, 'get' => ['new' => 'm0nitor']]);
T::ok(str_contains($r['body'], 'name="config[base_url]"') && str_contains($r['body'], 'name="secrets[inbound_secret]"') && str_contains($r['body'], 'type="password"'),
    'the destination form asks for the m0nitor URL and the HMAC secret (as a password field)');
T::ok(str_contains($r['body'], 'integration_m0nitor.php?destination=' . $dA['id']), 'the destination list links to the m0nitor page');

T::eq([['name' => 'm0n-acme', 'url' => $base . '/netmon/?site=site-a2']], m0nitor_firewall_deeplinks($fwA1), 'deep link for a linked firewall: the m0nitor overview scoped to its site');
T::eq([], m0nitor_firewall_deeplinks($fwA1 + 1000000), 'no link for a firewall without one');
db()->prepare('UPDATE integration_destinations SET enabled = 0 WHERE id = ?')->execute([$dG['id']]);
T::eq([], m0nitor_firewall_deeplinks($fwB), 'no link from a disabled m0nitor');
db()->prepare('UPDATE integration_destinations SET enabled = 1 WHERE id = ?')->execute([$dG['id']]);
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $admin, 'get' => ['id' => $fwA1]]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], 'href="' . htmlspecialchars($base . '/netmon/?site=site-a2', ENT_QUOTES) . '"'), 'the firewall page shows the m0nitor link');
$pg = call_endpoint('firewall_details.php', ['method' => 'GET', 'session' => $admin, 'get' => ['id' => $fwB]]);
T::ok($pg['status'] === 200 && str_contains($pg['body'], htmlspecialchars($base . '/netmon/?site=site-b', ENT_QUOTES)) && !str_contains($pg['body'], 'site-a2'),
    'each firewall shows only its own link');

exit(T::summary());
