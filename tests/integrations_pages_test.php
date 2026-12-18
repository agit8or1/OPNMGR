<?php
/**
 * Integrations operator screens, end to end: integrations.php, integration_routes.php, integration_deliveries.php,
 * integration_tickets.php, api/integration_test.php and the two cron jobs (cron/integration_dispatch.php,
 * cron/integration_poll.php), with the helpers of inc/integrations/ui.php.
 *
 * Every page is requested through tests/runner.php as a signed-in admin, a technician scoped to one customer, or a
 * read-only user. Deliveries go to a local php -S endpoint on 127.0.0.1; nothing leaves the host. What is checked:
 * role and CSRF gates, customer scope on every list and action, secret masking (at rest, in forms, in delivery
 * errors), input validation, delivery failure recording and retries, and the endpoint-address acceptance flow.
 *
 *   tests/lib/make_test_db.sh opnsense_fw_test_covint && DB_NAME=opnsense_fw_test_covint php tests/integrations_pages_test.php
 */

putenv('OPNMGR_MASTER_KEY=' . base64_encode(random_bytes(32)));
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/alerting.php';
require_once TEST_ROOT . '/inc/scope.php';
require_once TEST_ROOT . '/inc/integrations/events.php';
require_once TEST_ROOT . '/inc/integrations/delivery.php';
require_once TEST_ROOT . '/inc/integrations/inbound.php';
require_once TEST_ROOT . '/inc/integrations/tickets.php';
require_once TEST_ROOT . '/inc/integrations/ui.php';

if (strpos((string)db()->query('SELECT DATABASE()')->fetchColumn(), 'opnsense_fw_test') !== 0) {
    fwrite(STDERR, "refusing: not a test database\n");
    exit(2);
}

// --- local endpoint ----------------------------------------------------------------------------------------------
$mockDir = sys_get_temp_dir() . '/opn_ipg_mock_' . bin2hex(random_bytes(4));
mkdir($mockDir);
file_put_contents($mockDir . '/router.php', <<<'PHP'
<?php
$dir = __DIR__;
$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$body = file_get_contents('php://input');
$h = [];
foreach ($_SERVER as $k => $v) { if (strpos($k, 'HTTP_') === 0) { $h[strtolower(str_replace('_', '-', substr($k, 5)))] = $v; } }
file_put_contents($dir . '/log.jsonl', json_encode(['path' => $uri, 'method' => $_SERVER['REQUEST_METHOD'], 'headers' => $h, 'body' => $body]) . "\n", FILE_APPEND | LOCK_EX);
header('Content-Type: application/json');
if ($uri === '/fail500') { http_response_code(500); echo 'boom'; exit; }
// A helpdesk that echoes what it was sent back into an error: the secret must not reach the operator screens.
if ($uri === '/echo400') { http_response_code(400); echo 'rejected signature=' . ($h['x-opnmanager-signature'] ?? '') . ' token ' . trim((string)@file_get_contents($dir . '/echo')); exit; }
if (preg_match('#^/status/(.+)$#', $uri, $m)) { $f = $dir . '/status_' . $m[1]; echo json_encode(['status' => is_file($f) ? trim(file_get_contents($f)) : 'open']); exit; }
echo '{"ok":true}';
PHP);
$port = random_int(20000, 40000);
$srv = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", $mockDir . '/router.php'], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, $mockDir);
for ($i = 0; $i < 50; $i++) { if (@fsockopen('127.0.0.1', $port)) { break; } usleep(100000); }
$base = "http://127.0.0.1:$port";
function ipg_log(string $path = ''): array {
    global $mockDir;
    $rows = array_map(fn($l) => json_decode($l, true), @file($mockDir . '/log.jsonl', FILE_IGNORE_NEW_LINES) ?: []);
    return array_values(array_filter($rows, fn($r) => $path === '' || $r['path'] === $path));
}
function ipg_reset(): void { global $mockDir; @unlink($mockDir . '/log.jsonl'); }

// --- fixtures ----------------------------------------------------------------------------------------------------
$made = ['users' => [], 'customers' => [], 'firewalls' => [], 'incidents' => []];
$csrf = str_repeat('e', 64);
const IPG_TABLES = ['integration_delivery_attempts', 'integration_deliveries', 'integration_events', 'integration_routes',
    'integration_ticket_links', 'integration_escalations', 'integration_inbound_nonces', 'integration_inbound_log', 'integration_destinations'];
function ipg_clean_tables(): void { foreach (IPG_TABLES as $t) { db()->exec("DELETE FROM {$t}"); } }
ipg_clean_tables();
$savedOwner = db()->query("SELECT value FROM settings WHERE name='integrations_legacy_email_owner'")->fetchColumn();
$savedTasks = db()->query("SELECT task_name, last_status, last_run, last_message, last_duration_ms FROM scheduled_tasks WHERE task_name IN ('integration_dispatch','integration_poll')")->fetchAll(PDO::FETCH_ASSOC);

register_shutdown_function(function () use (&$made, $srv, $mockDir, $savedOwner, $savedTasks) {
    proc_terminate($srv);
    array_map('unlink', glob($mockDir . '/*'));
    @rmdir($mockDir);
    try {
        ipg_clean_tables();
        $del = function (string $sql, array $ids) { foreach ($ids as $id) { db()->prepare($sql)->execute([$id]); } };
        $del('DELETE FROM alert_incident_events WHERE incident_id = ?', $made['incidents']);
        $del('DELETE FROM alert_incidents WHERE id = ?', $made['incidents']);
        $del('DELETE FROM firewalls WHERE id = ?', $made['firewalls']);
        $del('DELETE FROM user_customer_scopes WHERE user_id = ?', $made['users']);
        $del('DELETE FROM users WHERE id = ?', $made['users']);
        $del('DELETE FROM sites WHERE customer_id = ?', $made['customers']);
        $del('DELETE FROM customers WHERE id = ?', $made['customers']);
        db()->exec("DELETE FROM settings WHERE name='integrations_legacy_email_owner'");
        if ($savedOwner !== false) {
            db()->prepare("INSERT INTO settings (name, value) VALUES ('integrations_legacy_email_owner', ?)")->execute([$savedOwner]);
        }
        foreach ($savedTasks as $t) {
            db()->prepare('UPDATE scheduled_tasks SET last_status=?, last_run=?, last_message=?, last_duration_ms=? WHERE task_name=?')
                ->execute([$t['last_status'], $t['last_run'], $t['last_message'], $t['last_duration_ms'], $t['task_name']]);
        }
    } catch (Throwable $e) {
        fwrite(STDERR, 'cleanup: ' . $e->getMessage() . "\n");
    }
});

function ipg_user(string $role): array {
    global $made, $csrf;
    $name = '__ipg_' . $role . bin2hex(random_bytes(3));
    db()->prepare('INSERT INTO users (username, password, role, is_active, totp_secret) VALUES (?, ?, ?, 1, ?)')
        ->execute([$name, password_hash('ipg pw ' . $name, PASSWORD_DEFAULT), $role, $role === 'admin' ? 'JBSWY3DPEHPK3PXP' : null]);
    $id = $made['users'][] = (int)db()->lastInsertId();
    return ['user_id' => $id, 'username' => $name, 'role' => $role, 'session_version' => 0, 'twofa_verified' => true,
            'login_time' => time(), 'last_activity' => time(), 'last_regenerated' => time(), 'csrf_token' => $csrf,
            'created_at' => time(), 'initiated' => true, 'user_agent' => ''];
}
function ipg_customer(string $name): int {
    global $made;
    db()->prepare('INSERT INTO customers (name) VALUES (?)')->execute([$name]);
    return $made['customers'][] = (int)db()->lastInsertId();
}
function ipg_firewall(string $host, int $customer): int {
    global $made;
    db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status, customer_id) VALUES (?, "198.51.100.61", ?, "online", ?)')
        ->execute([$host, md5($host . random_bytes(4)), $customer]);
    return $made['firewalls'][] = (int)db()->lastInsertId();
}
/** A page request; POST fields get the session's CSRF token unless $csrfOk is false. */
function ipg_page(string $script, array $session, array $post = [], array $get = [], bool $csrfOk = true, string $method = ''): array {
    global $csrf;
    $method = $method ?: ($post ? 'POST' : 'GET');
    if ($method === 'POST') { $post += ['csrf' => $csrfOk ? $csrf : str_repeat('0', 64)]; }
    return call_endpoint($script, ['method' => $method, 'session' => $session, 'post' => $post, 'get' => $get]);
}
function ipg_row(string $sql, array $p = []): ?array { $s = db()->prepare($sql); $s->execute($p); return $s->fetch(PDO::FETCH_ASSOC) ?: null; }
function ipg_count(string $sql, array $p = []): int { $s = db()->prepare($sql); $s->execute($p); return (int)$s->fetchColumn(); }
/** A webhook destination saved the way the form saves it. */
function ipg_dest(string $name, ?int $customer, string $path, array $over = []): int {
    global $base;
    $r = integration_destination_save($over + ['name' => $name, 'type' => 'webhook', 'customer_id' => $customer === null ? '' : (string)$customer,
        'secrets' => ['url' => "$base$path", 'signing_secret' => 'ipg-signing-secret-' . $name], 'allow_internal' => 1, 'timeout_seconds' => 2,
        'max_attempts' => 3], null, 'test');
    if (!$r['ok']) { throw new RuntimeException('ipg_dest: ' . $r['error']); }
    return $r['id'];
}
function ipg_cron(string $script): array {
    $p = proc_open([PHP_BINARY, TEST_ROOT . '/' . $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, TEST_ROOT);
    $out = stream_get_contents($pipes[1]);
    $err = stream_get_contents($pipes[2]);
    fclose($pipes[1]); fclose($pipes[2]);
    return ['rc' => proc_close($p), 'out' => $out, 'err' => $err];
}

$acme  = ipg_customer('__ipg_Acme__');
$birch = ipg_customer('__ipg_Birch__');
$fwA = ipg_firewall('__ipg_fw_acme__', $acme);
$fwB = ipg_firewall('__ipg_fw_birch__', $birch);
$admin    = ipg_user('admin');
$tech     = ipg_user('technician');
$readonly = ipg_user('readonly');
scope_set_customers($tech['user_id'], [$acme]);

$dA = ipg_dest('ipg-acme', $acme, '/hook');
$dB = ipg_dest('ipg-birch', $birch, '/hook');
$dG = ipg_dest('ipg-global', null, '/hook');

// =================================================================================================================
T::group('ui.php helpers');
T::eq('<span class="status-badge tone-danger">needs reconciliation</span>', integration_status_badge('needs_reconciliation'), 'status badge: underscores become spaces, dead-letter states are red');
T::eq('<span class="status-badge tone-secondary">&lt;b&gt;</span>', integration_status_badge('<b>'), 'status badge: an unknown status is escaped and neutral');
ob_start(); integration_nav('integration_routes.php'); $nav = (string)ob_get_clean();
T::ok(substr_count($nav, 'nav-link') === 4 && preg_match('#nav-link active" href="/integration_routes.php"#', $nav) === 1, 'nav: four tabs, the current one marked active');
$fieldsOf = fn(string $t) => array_column(integration_type_fields($t), 1, 1);
T::ok(isset($fieldsOf('webhook')['url'], $fieldsOf('webhook')['signing_secret']), 'webhook form asks for the URL and the signing secret');
$secretKinds = array_filter(integration_type_fields('ticket_webhook'), fn($f) => $f[0] === 'secrets');
T::ok($secretKinds && !array_filter($secretKinds, fn($f) => $f[3] !== 'secret'), 'ticket form: every secrets-group field is a password input');
T::eq([], integration_type_fields('no_such_type'), 'an unknown type has no fields');

// =================================================================================================================
T::group('integrations.php: who may look, who may change');
$r = ipg_page('integrations.php', $readonly);
T::ok(in_array($r['status'], [302, 403], true) && !str_contains($r['body'], 'ipg-acme'), "read-only role is refused the page ({$r['status']})");
$r = ipg_page('integrations.php', $tech);
T::eq(200, $r['status'], 'technician (integration.view) can open the page');
T::ok(str_contains($r['body'], 'ipg-acme') && !str_contains($r['body'], 'ipg-birch') && !str_contains($r['body'], 'ipg-global'),
    'scoped technician sees only its customer\'s destination, not another customer\'s or the global one');
T::ok(!str_contains($r['body'], 'Add destination') && !str_contains($r['body'], 'Send test'), 'no management controls for a technician');
$r = ipg_page('integrations.php', $tech, [], ['edit' => $dB, 'new' => 'webhook']);
T::ok(!str_contains($r['body'], 'Save destination'), 'technician gets no edit form, even by naming an id');
$before = ipg_count('SELECT COUNT(*) FROM integration_destinations');
$r = ipg_page('integrations.php', $tech, ['action' => 'save', 'type' => 'webhook', 'name' => 'ipg-tech', 'secrets' => ['url' => "$base/hook", 'signing_secret' => str_repeat('s', 20)]]);
T::ok(str_contains($r['body'], 'Your role does not permit this action') && ipg_count('SELECT COUNT(*) FROM integration_destinations') === $before, 'technician POST save: refused, nothing stored');
$r = ipg_page('integrations.php', $tech, ['action' => 'delete', 'id' => $dA]);
T::ok(ipg_row('SELECT id FROM integration_destinations WHERE id=?', [$dA]) !== null, 'technician POST delete: refused');
$r = ipg_page('integrations.php', $admin, ['action' => 'delete', 'id' => $dB], [], false);
T::ok(str_contains($r['body'], 'Invalid CSRF token') && ipg_row('SELECT id FROM integration_destinations WHERE id=?', [$dB]) !== null, 'admin POST without the CSRF token: refused, nothing deleted');
$r = ipg_page('integrations.php', $admin);
T::ok(str_contains($r['body'], 'ipg-acme') && str_contains($r['body'], 'ipg-birch') && str_contains($r['body'], 'ipg-global'), 'admin sees every destination');

// =================================================================================================================
T::group('integrations.php: saving a destination (validation and secret masking)');
$secretUrlToken = 'Zq' . bin2hex(random_bytes(10));
$signing = 'ipg-sign-' . bin2hex(random_bytes(8));
$save = ['action' => 'save', 'type' => 'webhook', 'name' => 'ipg-new <b>x</b>', 'customer_id' => (string)$acme, 'enabled' => '1', 'allow_internal' => '1',
         'max_attempts' => '99', 'timeout_seconds' => '1', 'concurrency_limit' => '0',
         'secrets' => ['url' => "$base/hook/$secretUrlToken", 'signing_secret' => $signing]];
$r = ipg_page('integrations.php', $admin, $save);
$new = ipg_row("SELECT * FROM integration_destinations WHERE name='ipg-new <b>x</b>'");
T::ok($new !== null && str_contains($r['body'], 'Destination saved.'), 'admin saves a webhook destination');
T::ok($new && !str_contains($new['secrets_enc'], $secretUrlToken) && !str_contains($new['secrets_enc'], $signing) && !str_contains((string)$new['config_json'], $signing),
    'URL token and signing secret are encrypted at rest');
T::ok($new && (int)$new['max_attempts'] === 20 && (int)$new['timeout_seconds'] === 2 && (int)$new['concurrency_limit'] === 1, 'out-of-range numbers are clamped (attempts 20, timeout 2 s, concurrency 1)');
$audit = ipg_row("SELECT metadata FROM audit_log WHERE action='integration.destination_created' AND object_id=? ORDER BY id DESC LIMIT 1", [(string)($new['id'] ?? 0)]);
T::ok($audit && !str_contains((string)$audit['metadata'], $signing) && !str_contains((string)$audit['metadata'], $secretUrlToken), 'the audit entry never holds a secret value');
$edit = ipg_page('integrations.php', $admin, [], ['edit' => (int)($new['id'] ?? 0)]);
T::ok(str_contains($edit['body'], 'Edit destination') && !str_contains($edit['body'], $signing) && !str_contains($edit['body'], $secretUrlToken),
    'the edit form never prints a stored secret');
T::ok(str_contains($edit['body'], 'stored: ') && str_contains($edit['body'], substr($signing, -4)), 'it shows a masked hint (last characters) instead');
T::ok(str_contains($edit['body'], 'ipg-new &lt;b&gt;x&lt;/b&gt;') && !str_contains($edit['body'], 'ipg-new <b>x</b>'), 'the destination name is escaped');
// Blank secret fields keep what is stored.
$r = ipg_page('integrations.php', $admin, ['action' => 'save', 'id' => (string)$new['id'], 'type' => 'webhook', 'name' => 'ipg-new renamed', 'enabled' => '1',
    'allow_internal' => '1', 'secrets' => ['url' => '', 'signing_secret' => '']]);
$kept = integration_destination_load((int)$new['id']);
T::ok($kept['name'] === 'ipg-new renamed' && $kept['secrets']['signing_secret'] === $signing && str_ends_with($kept['secrets']['url'], $secretUrlToken),
    'an update with blank secret fields keeps both stored secrets');
$r = ipg_page('integrations.php', $admin, ['action' => 'save', 'id' => (string)$new['id'], 'type' => 'slack', 'name' => 'ipg-new renamed', 'secrets' => []]);
T::ok(str_contains($r['body'], 'The type of a destination cannot change') && integration_destination_load((int)$new['id'])['type'] === 'webhook', 'the type cannot be changed');
$bad = [
    'empty name'          => [['name' => '  '], 'Name is required'],
    'name over 100 chars' => [['name' => str_repeat('n', 101)], 'Name is required'],
    'unknown type'        => [['type' => 'carrier_pigeon'], 'Unknown destination type'],
    'short signing secret'=> [['secrets' => ['url' => "$base/hook", 'signing_secret' => 'short']], 'signing'],
    'plain http, not internal' => [['allow_internal' => '', 'secrets' => ['url' => 'http://hooks.example.com/x', 'signing_secret' => str_repeat('k', 20)]], 'plain http'],
    'javascript: URL'     => [['secrets' => ['url' => 'javascript:alert(1)', 'signing_secret' => str_repeat('k', 20)]], 'URL'],
    'credentials in URL'  => [['secrets' => ['url' => 'https://u:p@hooks.example.com/x', 'signing_secret' => str_repeat('k', 20)]], 'credentials'],
    'unknown id'          => [['id' => '987654'], 'Destination not found'],
];
foreach ($bad as $what => [$over, $needle]) {
    $n = ipg_count('SELECT COUNT(*) FROM integration_destinations');
    $r = ipg_page('integrations.php', $admin, $over + ['action' => 'save', 'type' => 'webhook', 'name' => 'ipg-bad', 'enabled' => '1', 'allow_internal' => '1',
        'secrets' => ['url' => "$base/hook", 'signing_secret' => str_repeat('k', 20)]]);
    T::ok(str_contains($r['body'], 'alert-danger') && stripos($r['body'], $needle) !== false && ipg_count('SELECT COUNT(*) FROM integration_destinations') === $n,
        "rejected: {$what}");
}
$r = ipg_page('integrations.php', $admin, ['action' => 'save', 'type' => 'webhook', 'name' => 'ipg-acme', 'allow_internal' => '1',
    'secrets' => ['url' => "$base/hook", 'signing_secret' => str_repeat('k', 20)]]);
T::ok(str_contains($r['body'], 'A destination with that name already exists'), 'a duplicate name is reported, not a database error');
T::ok(str_contains(ipg_page('integrations.php', $admin, [], ['new' => 'ticket_webhook'])['body'], '/api/integration_inbound.php?destination='), 'the ticket form shows the inbound webhook URL');

// =================================================================================================================
T::group('integrations.php: incident email owner');
ipg_page('integrations.php', $admin, ['action' => 'legacy_owner', 'owner' => 'integrations']);
T::eq('integrations', integration_legacy_email_owner(), 'admin hands incident email to integration destinations');
ipg_page('integrations.php', $admin, ['action' => 'legacy_owner', 'owner' => 'anything else']);
T::eq('legacy', integration_legacy_email_owner(), 'any other value means the existing mailer');
ipg_page('integrations.php', $tech, ['action' => 'legacy_owner', 'owner' => 'integrations']);
T::eq('legacy', integration_legacy_email_owner(), 'a technician cannot change it');

// =================================================================================================================
T::group('integrations.php: Send test, delivery failure recording');
ipg_reset();
$r = ipg_page('integrations.php', $admin, ['action' => 'test', 'id' => $dA]);
$hits = ipg_log('/hook');
T::ok(str_contains($r['body'], 'Test message delivered') && count($hits) === 1, 'Send test delivers exactly one message');
$h = $hits[0]['headers'] ?? [];
$destA = integration_destination_load($dA);
T::ok(isset($h['x-opnmanager-signature']) && hash_equals(integration_sign($destA['secrets']['signing_secret'], (string)$h['x-opnmanager-timestamp'], $hits[0]['body']), $h['x-opnmanager-signature']),
    'the test message carries a valid signature over timestamp and body');
$env = json_decode($hits[0]['body'] ?? '', true);
T::ok(($env['type'] ?? '') === 'integration.test' && !empty($env['test']), 'and is labelled as a test event');
T::ok(ipg_row("SELECT 1 FROM audit_log WHERE action='integration.test_sent' AND object_id=?", [(string)$dA]) !== null, 'the test is audited');

$echoSecret = 'ipgtok-' . bin2hex(random_bytes(6));
file_put_contents($mockDir . '/echo', $echoSecret);
$dEcho = ipg_dest('ipg-echo', $acme, '/echo400', ['secrets' => ['url' => "$base/echo400", 'signing_secret' => $echoSecret]]);
$r = ipg_page('integrations.php', $admin, ['action' => 'test', 'id' => $dEcho]);
$dl = ipg_row('SELECT * FROM integration_deliveries WHERE destination_id=? ORDER BY id DESC LIMIT 1', [$dEcho]);
T::ok(str_contains($r['body'], 'Test failed') && $dl && $dl['status'] === 'dead' && (int)$dl['last_http_status'] === 400, 'a rejected test is reported and recorded as dead with the HTTP status');
T::ok($dl && !str_contains((string)$dl['last_error'], $echoSecret) && !str_contains($r['body'], $echoSecret), 'the endpoint echoed the secret back: neither the stored error nor the page shows it');
$att = ipg_row('SELECT * FROM integration_delivery_attempts WHERE delivery_id=?', [(int)($dl['id'] ?? 0)]);
T::ok($att && $att['outcome'] === 'permanent' && (int)$att['http_status'] === 400 && !str_contains((string)$att['error'], $echoSecret), 'the attempt row is recorded, redacted');
$r = ipg_page('integrations.php', $admin, ['action' => 'test', 'id' => 987654]);
T::ok(!str_contains($r['body'], 'Test message delivered') && !str_contains($r['body'], 'Test failed'), 'test of an unknown destination does nothing');

// =================================================================================================================
T::group('integrations.php: endpoint address change, accept, delete');
db()->prepare("UPDATE integration_destinations SET ip_change_policy='block', last_ip='192.0.2.44', ip_change_pending=0 WHERE id=?")->execute([$dA]);
ipg_reset();
$t = integration_send_test($dA, 'ipg');
T::ok(!$t['ok'] && ipg_log('/hook') === [] && str_contains($t['error'], 'operator must accept'), 'block policy: a changed address holds the delivery');
$r = ipg_page('integrations.php', $admin);
T::ok(str_contains($r['body'], 'address changed') && str_contains($r['body'], 'name="action" value="accept_ip"'), 'the page flags the change and offers accept');
ipg_page('integrations.php', $tech, ['action' => 'accept_ip', 'id' => $dA]);
T::eq(1, (int)ipg_row('SELECT ip_change_pending FROM integration_destinations WHERE id=?', [$dA])['ip_change_pending'], 'a technician cannot accept it');
ipg_page('integrations.php', $admin, ['action' => 'accept_ip', 'id' => $dA]);
$acc = ipg_row('SELECT ip_change_pending, last_ip FROM integration_destinations WHERE id=?', [$dA]);
T::ok((int)$acc['ip_change_pending'] === 0 && $acc['last_ip'] === '127.0.0.1', 'admin accepts: the flag clears and the new address becomes the known one');
T::ok(ipg_row("SELECT 1 FROM audit_log WHERE action='integration.endpoint_ip_accepted' AND object_id=?", [(string)$dA]) !== null, 'the acceptance is audited');
ipg_reset();
$t = integration_send_test($dA, 'ipg');
T::ok($t['ok'] && count(ipg_log('/hook')) === 1, 'after accepting, deliveries to the new address go through');
T::eq(0, (int)ipg_row('SELECT ip_change_pending FROM integration_destinations WHERE id=?', [$dA])['ip_change_pending'], 'and the destination is not flagged again');

$dDel = ipg_dest('ipg-delete-me', $acme, '/hook');
$rt = integration_route_save(['name' => 'ipg-del-route', 'destination_id' => $dDel], null, 'test');
integration_emit('report.ready', ['summary' => 'ipg pending', 'customer_id' => $acme]);
integration_route_pending_events();
$pending = ipg_count("SELECT COUNT(*) FROM integration_deliveries WHERE destination_id=? AND status='pending'", [$dDel]);
$r = ipg_page('integrations.php', $admin, ['action' => 'delete', 'id' => $dDel]);
T::ok($pending > 0 && str_contains($r['body'], 'Destination and its routes deleted'), 'admin deletes a destination that had pending deliveries');
T::ok(ipg_row('SELECT 1 FROM integration_destinations WHERE id=?', [$dDel]) === null && ipg_row('SELECT 1 FROM integration_routes WHERE id=?', [$rt['id']]) === null,
    'its routes go with it');
T::eq(0, ipg_count("SELECT COUNT(*) FROM integration_deliveries WHERE destination_id=? AND status IN ('pending','retry','leased')", [$dDel]), 'and its pending deliveries are cancelled');
T::ok(str_contains(ipg_page('integrations.php', $admin, ['action' => 'delete', 'id' => $dDel])['body'], 'Destination not found'), 'deleting it again says not found');

// =================================================================================================================
T::group('api/integration_test.php');
$api = fn(array $session, array $post, string $method = 'POST') => call_endpoint('api/integration_test.php',
    ['method' => $method, 'session' => $session, 'post' => $post, 'headers' => ['Accept' => 'application/json']]);
T::eq(403, $api($tech, ['destination_id' => $dA, 'csrf' => $csrf])['status'], 'technician: 403 (integration.manage is admin only)');
T::eq(405, $api($admin, [], 'GET')['status'], 'GET: 405');
T::eq(403, $api($admin, ['destination_id' => $dA, 'csrf' => 'nope'])['status'], 'missing CSRF: 403');
T::eq(404, $api($admin, ['destination_id' => 987654, 'csrf' => $csrf])['status'], 'unknown destination: 404');
ipg_reset();
$r = $api($admin, ['destination_id' => $dB, 'csrf' => $csrf]);
T::ok($r['status'] === 200 && ($r['json']['success'] ?? null) === true && ($r['json']['status'] ?? '') === 'succeeded' && count(ipg_log('/hook')) === 1, 'admin: one test message, success reported');
$dFail = ipg_dest('ipg-fail', $birch, '/fail500');
$r = $api($admin, ['destination_id' => $dFail, 'csrf' => $csrf]);
T::ok(($r['json']['success'] ?? null) === false && str_contains((string)($r['json']['message'] ?? ''), 'HTTP 500'), 'a failing endpoint is reported with its HTTP status');

// =================================================================================================================
T::group('cron/integration_dispatch.php: retries, backoff, dead letter');
ipg_clean_tables();
$dA = ipg_dest('ipg-acme', $acme, '/hook');
$dB = ipg_dest('ipg-birch', $birch, '/hook');
$dF = ipg_dest('ipg-retry', $acme, '/fail500', ['max_attempts' => 2]);
integration_route_save(['name' => 'ipg-rA', 'destination_id' => $dA, 'customer_id' => (string)$acme], null, 'test');
integration_route_save(['name' => 'ipg-rB', 'destination_id' => $dB, 'customer_id' => (string)$birch], null, 'test');
integration_route_save(['name' => 'ipg-rF', 'destination_id' => $dF, 'customer_id' => (string)$acme], null, 'test');
integration_emit('report.ready', ['summary' => 'ipg report acme', 'customer_id' => $acme]);
integration_emit('report.ready', ['summary' => 'ipg report birch', 'customer_id' => $birch]);
ipg_reset();
$c = ipg_cron('cron/integration_dispatch.php');
T::eq(0, $c['rc'], 'dispatcher exits 0 (' . trim($c['err']) . ')');
T::ok(preg_match('/"sent":\s*\d+|\{.*\}/', $c['out']) === 1, 'and prints its cycle statistics');
T::eq(2, count(ipg_log('/hook')), 'both customers\' events reached their own destination once');
T::eq('ok', ipg_row("SELECT last_status FROM scheduled_tasks WHERE task_name='integration_dispatch'")['last_status'] ?? null, 'the run is recorded as ok in scheduled_tasks');
$f = ipg_row('SELECT * FROM integration_deliveries WHERE destination_id=?', [$dF]);
T::ok($f && $f['status'] === 'retry' && (int)$f['attempts'] === 1 && (int)$f['last_http_status'] === 500 && strtotime($f['next_attempt_at']) > strtotime((string)db()->query('SELECT NOW()')->fetchColumn()),
    'HTTP 500: retry scheduled in the future, attempt counted, status recorded');
$c = ipg_cron('cron/integration_dispatch.php');
T::eq(1, (int)ipg_row('SELECT attempts FROM integration_deliveries WHERE id=?', [$f['id']])['attempts'], 'a retry that is not due yet is not sent early');
db()->prepare('UPDATE integration_deliveries SET next_attempt_at = NOW() WHERE id=?')->execute([$f['id']]);
ipg_cron('cron/integration_dispatch.php');
$f2 = ipg_row('SELECT * FROM integration_deliveries WHERE id=?', [$f['id']]);
T::ok($f2['status'] === 'dead' && (int)$f2['attempts'] === 2, 'after max_attempts the delivery is dead-lettered');
T::eq(2, ipg_count('SELECT COUNT(*) FROM integration_delivery_attempts WHERE delivery_id=?', [$f['id']]), 'every attempt is recorded');
T::eq(2, count(ipg_log('/fail500')), 'the failing endpoint was tried exactly twice');

// =================================================================================================================
T::group('integration_deliveries.php: scope, replay, CSRF');
$deadA = (int)$f['id'];
$okB = (int)ipg_row('SELECT id FROM integration_deliveries WHERE destination_id=?', [$dB])['id'];
db()->prepare("UPDATE integration_deliveries SET status='dead', last_error='HTTP 500' WHERE id=?")->execute([$okB]);
$r = ipg_page('integration_deliveries.php', $readonly);
T::ok(in_array($r['status'], [302, 403], true) && !str_contains($r['body'], 'Delivery history'), "read-only role is refused ({$r['status']})");
$r = ipg_page('integration_deliveries.php', $tech);
T::ok(str_contains($r['body'], '?id=' . $deadA . '"') && !str_contains($r['body'], '?id=' . $okB . '"'), 'technician lists only its customer\'s deliveries');
$r = ipg_page('integration_deliveries.php', $tech, [], ['id' => $okB]);
T::ok(!str_contains($r['body'], 'Delivery #' . $okB), 'naming another customer\'s delivery id shows no detail');
$r = ipg_page('integration_deliveries.php', $tech, [], ['id' => $deadA]);
T::ok(str_contains($r['body'], 'Delivery #' . $deadA) && substr_count($r['body'], '<td class="small">HTTP 500</td>') >= 2, 'its own delivery shows the detail with every attempt');
$r = ipg_page('integration_deliveries.php', $tech, [], ['view' => 'dead']);
T::ok(str_contains($r['body'], 'Dead letters / needs reconciliation (1)'), 'dead-letter count is scoped too');
$r = ipg_page('integration_deliveries.php', $admin, [], ['status' => "dead' OR '1'='1"]);
T::ok($r['status'] === 200 && str_contains($r['body'], '?id=' . $okB . '"'), 'a malformed status filter is ignored, not interpolated');
$r = ipg_page('integration_deliveries.php', $admin, [], ['status' => 'succeeded']);
T::ok(!str_contains($r['body'], '?id=' . $deadA . '"'), 'a status filter narrows the list');

$r = ipg_page('integration_deliveries.php', $tech, ['action' => 'replay', 'id' => $okB]);
T::ok(str_contains($r['body'], 'Not permitted for this customer') && ipg_row('SELECT status FROM integration_deliveries WHERE id=?', [$okB])['status'] === 'dead',
    'technician cannot replay another customer\'s delivery');
$r = ipg_page('integration_deliveries.php', $tech, ['action' => 'replay', 'id' => $deadA], [], false);
T::ok(str_contains($r['body'], 'Invalid CSRF token') && ipg_row('SELECT status FROM integration_deliveries WHERE id=?', [$deadA])['status'] === 'dead', 'replay without CSRF: refused');
$r = ipg_page('integration_deliveries.php', $tech, ['action' => 'replay', 'id' => $deadA]);
$re = ipg_row('SELECT status, attempts, replay_count FROM integration_deliveries WHERE id=?', [$deadA]);
T::ok(str_contains($r['body'], 'Delivery queued again') && $re['status'] === 'pending' && (int)$re['attempts'] === 0 && (int)$re['replay_count'] === 1,
    'technician (integration.replay) replays its own dead delivery: pending again, attempts reset');
T::ok(ipg_row("SELECT 1 FROM audit_log WHERE action='integration.delivery_replayed' AND object_id=?", [(string)$deadA]) !== null, 'the replay is audited');
$r = ipg_page('integration_deliveries.php', $tech, ['action' => 'replay', 'id' => $deadA]);
T::ok(str_contains($r['body'], 'status &#039;pending&#039; cannot be replayed'), 'a pending delivery cannot be replayed twice');
$okA = (int)ipg_row("SELECT id FROM integration_deliveries WHERE destination_id=? AND status='succeeded'", [$dA])['id'];
$n = ipg_count('SELECT COUNT(*) FROM integration_deliveries');
ipg_page('integration_deliveries.php', $admin, ['action' => 'replay', 'id' => $okA]);
$copy = ipg_row('SELECT * FROM integration_deliveries WHERE replay_of=?', [$okA]);
T::ok(ipg_count('SELECT COUNT(*) FROM integration_deliveries') === $n + 1 && $copy && $copy['status'] === 'pending'
    && $copy['idempotency_key'] !== ipg_row('SELECT idempotency_key FROM integration_deliveries WHERE id=?', [$okA])['idempotency_key'],
    'replaying a succeeded notification makes a new delivery with its own idempotency key');

// =================================================================================================================
T::group('integration_routes.php: scope, save, preview');
$rA = (int)ipg_row("SELECT id FROM integration_routes WHERE name='ipg-rA'")['id'];
db()->prepare('INSERT INTO integration_routes (name, enabled, destination_id, created_by) VALUES (?,1,?,?)')->execute(['ipg-global-route', $dA, 'test']);
$r = ipg_page('integration_routes.php', $tech);
T::ok($r['status'] === 200 && str_contains($r['body'], 'ipg-rA') && !str_contains($r['body'], 'ipg-rB') && !str_contains($r['body'], 'ipg-global-route'),
    'technician sees only routes bound to its customer');
T::ok(!str_contains($r['body'], 'New route'), 'and gets no route form');
$n = ipg_count('SELECT COUNT(*) FROM integration_routes');
ipg_page('integration_routes.php', $tech, ['action' => 'delete', 'id' => $rA]);
T::ok(ipg_row('SELECT 1 FROM integration_routes WHERE id=?', [$rA]) !== null, 'technician cannot delete a route');
ipg_page('integration_routes.php', $admin, ['action' => 'save', 'name' => 'ipg-new-route', 'destination_id' => $dA], [], false);
T::eq($n, ipg_count('SELECT COUNT(*) FROM integration_routes'), 'admin save without CSRF: nothing stored');
$r = ipg_page('integration_routes.php', $admin, ['action' => 'save', 'name' => 'ipg-new-route', 'destination_id' => 987654]);
T::ok(str_contains($r['body'], 'Choose a destination') && ipg_count('SELECT COUNT(*) FROM integration_routes') === $n, 'a route to an unknown destination is refused');
$r = ipg_page('integration_routes.php', $admin, ['action' => 'save', 'name' => 'ipg-new-route', 'destination_id' => $dA, 'sched_enabled' => '1',
    'sched_timezone' => 'Mars/Olympus', 'sched_start' => '08:00', 'sched_end' => '17:00']);
T::ok(str_contains($r['body'], 'Unknown timezone'), 'an unknown schedule timezone is refused');
$r = ipg_page('integration_routes.php', $admin, ['action' => 'save', 'name' => 'ipg-new-route', 'destination_id' => $dA, 'sched_enabled' => '1',
    'sched_timezone' => 'UTC', 'sched_start' => '8am', 'sched_end' => '17:00']);
T::ok(str_contains($r['body'], 'Schedule times must be HH:MM'), 'a malformed schedule time is refused');
$r = ipg_page('integration_routes.php', $admin, ['action' => 'save', 'name' => 'ipg-new-route', 'destination_id' => $dA, 'customer_id' => (string)$acme,
    'event_types' => ['incident.opened', 'not.a.type'], 'severities' => ['critical', 'catastrophic'], 'escalate_after_minutes' => '999999']);
$nr = ipg_row("SELECT * FROM integration_routes WHERE name='ipg-new-route'");
T::ok(str_contains($r['body'], 'Route saved.') && $nr && $nr['event_types'] === 'incident.opened' && $nr['severities'] === 'critical' && (int)$nr['escalate_after_minutes'] === 10080,
    'unknown event types and severities are dropped, escalation is capped at a week');
$r = ipg_page('integration_routes.php', $admin, [], ['edit' => (int)$nr['id']]);
T::ok(str_contains($r['body'], 'Edit route'), 'admin opens the route for editing');
ipg_page('integration_routes.php', $admin, ['action' => 'delete', 'id' => (int)$nr['id']]);
T::ok(ipg_row('SELECT 1 FROM integration_routes WHERE id=?', [(int)$nr['id']]) === null, 'admin deletes the route');

ipg_reset();
$pv = ['action' => 'preview', 'pv_firewall' => (string)$fwA, 'pv_type' => 'gateway.down', 'pv_sev' => 'critical', 'pv_event' => 'incident.opened', 'pv_status' => 'open'];
$r = ipg_page('integration_routes.php', $tech, $pv);
T::ok(str_contains($r['body'], 'would send') && str_contains($r['body'], 'ipg-rA'), 'technician previews its own firewall: the matching route would send');
T::ok(!str_contains($r['body'], 'ipg-rB') && !str_contains($r['body'], 'ipg-birch'), 'preview rows for another customer\'s destination are hidden');
T::eq(0, count(ipg_log()), 'the preview sends nothing');
$r = ipg_page('integration_routes.php', $tech, ['pv_firewall' => (string)$fwB] + $pv);
T::ok(!str_contains($r['body'], '>Result<'), 'previewing another customer\'s firewall shows no result');
$r = ipg_page('integration_routes.php', $tech, $pv, [], false);
T::ok(!str_contains($r['body'], '>Result<'), 'preview without CSRF shows no result');
$r = ipg_page('integration_routes.php', $admin, ['pv_event' => 'incident.resolved'] + $pv);
T::ok(str_contains($r['body'], 'not matched') || str_contains($r['body'], 'withheld'), 'an event type a route does not take is shown as not sent');

// =================================================================================================================
T::group('integration_tickets.php and cron/integration_poll.php');
$secrets = ['url' => "$base/tickets", 'update_url' => "$base/tickets/{external_id}", 'inbound_secret' => 'ipg-inbound-secret-0123456789', // gitleaks:allow synthetic test fixture
            'poll_url' => "$base/status/{external_id}"];
$tk = integration_destination_save(['name' => 'ipg-tickets', 'type' => 'ticket_webhook', 'customer_id' => '', 'secrets' => $secrets, 'allow_internal' => 1,
    'config' => ['external_id_path' => 'data.id', 'poll_status_path' => 'status', 'poll_closed_values' => 'closed'], 'timeout_seconds' => 2], null, 'test');
T::ok($tk['ok'], 'ticket destination with a poll URL saved (' . $tk['error'] . ')');
$tkId = $tk['id'];
$mkInc = function (int $fw, int $cust, string $key) use (&$made): int {
    return $made['incidents'][] = (int)alert_raise('gateway.down', ['firewall_id' => $fw, 'object_key' => $key, 'title' => "ipg $key"]);
};
$incA = $mkInc($fwA, $acme, 'IPG-A');
$incB = $mkInc($fwB, $birch, 'IPG-B');
$link = function (int $inc, int $cust, string $state, ?string $ext) use ($tkId): int {
    db()->prepare('INSERT INTO integration_ticket_links (destination_id, incident_id, active_key, link_state, external_id, ticket_state, customer_id, outcome_unknown)
                   VALUES (?,?,?,?,?,"open",?,?)')->execute([$tkId, $inc, integration_link_key($tkId, $inc), $state, $ext, $cust, $state === 'needs_reconciliation' ? 1 : 0]);
    return (int)db()->lastInsertId();
};
$lA = $link($incA, $acme, 'needs_reconciliation', null);
$lB = $link($incB, $birch, 'needs_reconciliation', null);
$r = ipg_page('integration_tickets.php', $readonly);
T::ok(in_array($r['status'], [302, 403], true) && !str_contains($r['body'], 'Ticket mappings'), "read-only role is refused ({$r['status']})");
$r = ipg_page('integration_tickets.php', $tech, [], ['view' => 'reconcile']);
T::ok(str_contains($r['body'], 'incident=' . $incA . '"') && !str_contains($r['body'], 'incident=' . $incB . '"'), 'technician sees only its customer\'s mappings');
T::ok(str_contains($r['body'], 'It exists: link'), 'with the reconciliation actions');
$r = ipg_page('integration_tickets.php', $tech, ['action' => 'link', 'id' => $lB, 'external_id' => 'T-9']);
T::ok(str_contains($r['body'], 'Not permitted for this customer') && ipg_row('SELECT link_state FROM integration_ticket_links WHERE id=?', [$lB])['link_state'] === 'needs_reconciliation',
    'technician cannot reconcile another customer\'s mapping');
$r = ipg_page('integration_tickets.php', $tech, ['action' => 'link', 'id' => $lA, 'external_id' => '   ']);
T::ok(str_contains($r['body'], 'Enter the external ticket id'), 'linking needs a ticket id');
$r = ipg_page('integration_tickets.php', $tech, ['action' => 'link', 'id' => $lA, 'external_id' => str_repeat('9', 192)]);
T::ok(str_contains($r['body'], 'Enter the external ticket id'), 'an over-long ticket id is refused');
$r = ipg_page('integration_tickets.php', $tech, ['action' => 'drop_table', 'id' => $lA]);
T::ok(str_contains($r['body'], 'Unknown action'), 'an unknown action is refused');
$r = ipg_page('integration_tickets.php', $tech, ['action' => 'link', 'id' => $lA, 'external_id' => 'T-41'], [], false);
T::ok(str_contains($r['body'], 'Invalid CSRF token') && ipg_row('SELECT link_state FROM integration_ticket_links WHERE id=?', [$lA])['link_state'] === 'needs_reconciliation', 'reconcile without CSRF: refused');
$r = ipg_page('integration_tickets.php', $tech, ['action' => 'link', 'id' => $lA, 'external_id' => 'T-41']);
$la = ipg_row('SELECT * FROM integration_ticket_links WHERE id=?', [$lA]);
T::ok(str_contains($r['body'], 'Mapping reconciled.') && $la['link_state'] === 'active' && $la['external_id'] === 'T-41' && (int)$la['outcome_unknown'] === 0,
    'technician links its own mapping to the existing ticket');
$r = ipg_page('integration_tickets.php', $tech, ['action' => 'abandon', 'id' => $lA]);
T::ok(str_contains($r['body'], 'Mapping is not awaiting reconciliation'), 'a mapping already resolved cannot be reconciled again');
T::ok(str_contains(ipg_page('integration_tickets.php', $tech)['body'], 'T-41'), 'the live view shows the linked ticket');

// The poller asks the helpdesk for the state of each live ticket (outbound GETs only) and prunes old nonces.
file_put_contents($mockDir . '/status_T-41', 'closed');
db()->prepare('INSERT INTO integration_inbound_nonces (destination_id, nonce_hash, seen_at) VALUES (?, ?, DATE_SUB(NOW(), INTERVAL 3 DAY)), (?, ?, NOW())')
    ->execute([$tkId, hash('sha256', 'ipg-old'), $tkId, hash('sha256', 'ipg-new')]);
ipg_reset();
$c = ipg_cron('cron/integration_poll.php');
T::ok($c['rc'] === 0 && str_contains($c['out'], 'poll changes=1'), 'poller exits 0 and reports one change (' . trim($c['out'] . $c['err']) . ')');
T::eq('closed', ipg_row('SELECT ticket_state FROM integration_ticket_links WHERE id=?', [$lA])['ticket_state'], 'the closed ticket is recorded on the mapping');
T::eq('open', ipg_row('SELECT status FROM alert_incidents WHERE id=?', [$incA])['status'], 'and the incident stays open: a closed ticket never heals it');
T::ok(count(ipg_log('/status/T-41')) === 1 && ipg_log('/status/T-41')[0]['method'] === 'GET', 'polling was a single outbound GET');
T::ok(ipg_row('SELECT 1 FROM integration_inbound_nonces WHERE nonce_hash=?', [hash('sha256', 'ipg-old')]) === null
    && ipg_row('SELECT 1 FROM integration_inbound_nonces WHERE nonce_hash=?', [hash('sha256', 'ipg-new')]) !== null, 'nonces older than two days are pruned, recent ones kept');

// =================================================================================================================
T::group('Inbound webhook: per-destination secrets and mappings');
$tk2 = integration_destination_save(['name' => 'ipg-tickets-2', 'type' => 'ticket_webhook', 'customer_id' => '', 'allow_internal' => 1, 'inbound_ack_enabled' => 1,
    'secrets' => ['url' => "$base/tickets", 'inbound_secret' => 'ipg-other-inbound-secret-987654'], 'config' => ['external_id_path' => 'data.id']], null, 'test'); // gitleaks:allow synthetic test fixture
db()->prepare("UPDATE integration_ticket_links SET ticket_state='open' WHERE id=?")->execute([$lA]);
$send = function (int $dest, string $secret, array $payload, string $nonce, ?string $ts = null) {
    $raw = json_encode($payload);
    $ts = $ts ?? (string)time();
    return call_endpoint('api/integration_inbound.php', ['method' => 'POST', 'get' => ['destination' => $dest], 'body' => $raw,
        'headers' => ['X-OPNManager-Timestamp' => $ts, 'X-OPNManager-Nonce' => $nonce, 'X-OPNManager-Signature' => integration_sign($secret, $ts, $raw)]]);
};
$ack = ['type' => 'ticket.acknowledged', 'external_id' => 'T-41'];
T::eq(401, $send($tk2['id'], 'ipg-inbound-secret-0123456789', $ack, 'ipg-n1')['status'], 'a request signed with destination 1\'s secret is refused at destination 2');
T::eq(404, $send($tk2['id'], 'ipg-other-inbound-secret-987654', $ack, 'ipg-n2')['status'], 'destination 2 cannot act on a ticket mapped at destination 1');
T::eq('open', ipg_row('SELECT status FROM alert_incidents WHERE id=?', [$incA])['status'], 'neither changed the incident');
T::eq(401, $send($tkId, 'ipg-inbound-secret-0123456789', $ack, 'ipg-n3', '12e9')['status'], 'a non-numeric timestamp is refused');
T::eq(401, $send($tkId, 'ipg-inbound-secret-0123456789', $ack, str_repeat('n', 201))['status'], 'an over-long nonce is refused');
T::eq(200, $send($tkId, 'ipg-inbound-secret-0123456789', $ack, 'ipg-n2')['status'], 'nonces are per destination: the same nonce is fresh at destination 1');
$rej = ipg_row("SELECT remote_ip, detail FROM integration_inbound_log WHERE destination_id=? AND result='rejected' ORDER BY id DESC LIMIT 1", [$tk2['id']]);
T::ok($rej && $rej['remote_ip'] === '203.0.113.10' && $rej['detail'] === 'bad signature', 'the rejection is logged with the caller address and reason');

exit(T::summary());
