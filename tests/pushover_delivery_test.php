<?php
/**
 * Pushover delivery end to end (incident.legacy_alerts): alerts.php -> cron/evaluate_alerts.php -> Pushover ->
 * alert_history -> alert_history.php, against the test database.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pushover_delivery_test.php
 *
 * tests/pushover_test.php checks inc/pushover.php with an injected transport. Here nothing in the path is replaced:
 * an administrator saves the Pushover keys through the real alerts.php, a firewall goes silent, the real
 * cron/evaluate_alerts.php runs as its own process, raises the incident and sends it with the real curl transport to a
 * local `php -S` stand-in for api.pushover.net (a CLI driver defines OPNMGR_PUSHOVER_API_URL, the only seam), the
 * attempt lands in alert_history and the real alert_history.php shows it. Legacy email is handed to integrations for
 * the run so no mail is attempted. Nothing leaves 127.0.0.1.
 */

require_once __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/lib/api_fixtures.php';
require_once __DIR__ . '/lib/cli_jobs.php';
require_once TEST_ROOT . '/inc/alert_policy.php';

T::eq(1, preg_match('/^opnsense_fw_test/', (string)db()->query('SELECT DATABASE()')->fetchColumn()), 'connected to a test database');

// --- the simulated Pushover API ---------------------------------------------------------------------------------------
$mock = api_fx_tmpdir('pushover');
file_put_contents($mock . '/router.php', <<<'PHP'
<?php
$dir = __DIR__;
file_put_contents($dir . '/log.jsonl', json_encode(['path' => parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH),
    'method' => $_SERVER['REQUEST_METHOD'], 'fields' => $_POST]) . "\n", FILE_APPEND | LOCK_EX);
header('Content-Type: application/json');
if (trim((string)@file_get_contents($dir . '/mode')) === 'reject') {
    http_response_code(400);
    echo '{"user":"invalid","errors":["user identifier is not a valid user, group, or subscribed user key"],"status":0}';
    exit;
}
echo '{"status":1,"request":"00000000-0000-0000-0000-000000000000"}';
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
register_shutdown_function(function () use (&$srv) { if (is_resource($srv)) { proc_terminate($srv); } });
T::ok($srv !== null, 'the simulated Pushover API is listening on 127.0.0.1');
function po_log(): array {
    global $mock;
    return array_map(fn($l) => json_decode($l, true), @file($mock . '/log.jsonl', FILE_IGNORE_NEW_LINES) ?: []);
}
function po_reset(string $mode = 'ok'): void {
    global $mock;
    @unlink($mock . '/log.jsonl');
    file_put_contents($mock . '/mode', $mode);
}

// The evaluator run as cron runs it, except that the transport's URL points at the stand-in.
$driver = $mock . '/evaluate_alerts_driver.php';
file_put_contents($driver, "<?php\n"
    . 'define(\'OPNMGR_PUSHOVER_API_URL\', ' . var_export("http://127.0.0.1:{$port}/1/messages.json", true) . ");\n"
    . '$argv = [' . var_export(TEST_ROOT . '/cron/evaluate_alerts.php', true) . ", '--verbose'];\n"
    . 'require ' . var_export(TEST_ROOT . '/cron/evaluate_alerts.php', true) . ";\n");
$evaluate = fn() => job_run($driver);

// --- fixtures -----------------------------------------------------------------------------------------------------------
$savedAlertSettings = db()->query("SELECT setting_name, setting_value FROM alert_settings WHERE setting_name LIKE 'pushover%'")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use ($savedAlertSettings) {
    db()->exec("DELETE FROM alert_settings WHERE setting_name LIKE 'pushover%'");
    $i = db()->prepare('INSERT INTO alert_settings (setting_name, setting_value) VALUES (?, ?)');
    foreach ($savedAlertSettings as $k => $v) { $i->execute([$k, $v]); }
});
$restoreTask = job_save_task_rows(['evaluate_alerts']);
register_shutdown_function($restoreTask);
api_fx_setting('integrations_legacy_email_owner', 'integrations');   // no legacy email during the run

$admin = api_fx_user('admin');
$tech = api_fx_user('technician');
$token = 'a' . str_repeat('Pt0k', 7) . 'z';      // 30 letters and digits
$userKey = 'u' . str_repeat('Rk3y', 7) . 'q';

/** A firewall with alerting on that last checked in $minutes ago, with firewall.offline allowed for it. */
function po_firewall(string $label, int $minutes): array {
    $fw = api_fx_firewall($label, null, ['alerts_enabled' => 1, 'offline_alert_threshold' => 300,
                                          'last_checkin' => date('Y-m-d H:i:s', time() - $minutes * 60)]);
    alert_policy_set('firewall.offline', $fw['id'], null, true, null, 'pushover_delivery_test');
    foreach (['DELETE e FROM alert_incident_events e JOIN alert_incidents i ON i.id = e.incident_id WHERE i.firewall_id = ?',
              'DELETE FROM integration_events WHERE firewall_id = ?', 'DELETE FROM alert_incidents WHERE firewall_id = ?',
              'DELETE FROM alert_history WHERE firewall_id = ?', 'DELETE FROM alert_policies WHERE firewall_id = ?',
              'DELETE FROM audit_log WHERE firewall_id = ?'] as $sql) {
        api_fx_on_cleanup($sql, [$fw['id']]);
    }
    return $fw;
}
function po_incident(int $fwId): ?array {
    $s = db()->prepare("SELECT * FROM alert_incidents WHERE firewall_id = ? AND alert_type = 'firewall.offline' ORDER BY id DESC LIMIT 1");
    $s->execute([$fwId]);
    return $s->fetch(PDO::FETCH_ASSOC) ?: null;
}
function po_history(int $fwId): array {
    $s = db()->prepare("SELECT alert_level, alert_type, subject, notification_method, status, recipients_count, error_message
                          FROM alert_history WHERE firewall_id = ? ORDER BY id");
    $s->execute([$fwId]);
    return $s->fetchAll(PDO::FETCH_ASSOC);
}
$setting = function (string $name): ?string {
    $s = db()->prepare('SELECT setting_value FROM alert_settings WHERE setting_name = ?');
    $s->execute([$name]);
    $v = $s->fetchColumn();
    return $v === false ? null : (string)$v;
};

// ======================================================================================================================
T::group('Pushover is configured through alerts.php');
db()->exec("DELETE FROM alert_settings WHERE setting_name LIKE 'pushover%'");
$save = fn(array $s, array $post) => api_req('alerts.php', $s, ['post' => $post + ['save_pushover_settings' => 1]]);
$save($tech, ['pushover_enabled' => 1, 'pushover_api_token' => $token, 'pushover_user_key' => $userKey]);
T::eq(null, $setting('pushover_api_token'), 'a technician cannot save them (administrators only)');
api_req('alerts.php', $admin, ['post' => ['save_pushover_settings' => 1, 'pushover_enabled' => 1, 'pushover_api_token' => $token,
                                          'pushover_user_key' => $userKey], 'csrf' => false]);
T::eq(null, $setting('pushover_api_token'), 'nothing is saved without the CSRF token');
$save($admin, ['pushover_enabled' => 1, 'pushover_api_token' => 'short', 'pushover_user_key' => $userKey]);
T::eq(null, $setting('pushover_api_token'), 'a malformed key saves nothing');
$save($admin, ['pushover_enabled' => 1, 'pushover_api_token' => $token, 'pushover_user_key' => $userKey]);
T::ok($setting('pushover_enabled') === 'true' && $setting('pushover_api_token') === $token && $setting('pushover_user_key') === $userKey,
    'an administrator enables Pushover with the application token and recipient key');

// ======================================================================================================================
T::group('The real evaluator raises a critical incident and delivers it to Pushover');
$down = po_firewall('po-down', 30);
po_reset();
$run = $evaluate();
T::eq(0, $run['code'], 'cron/evaluate_alerts.php exits 0');
$inc = po_incident($down['id']);
T::ok($inc !== null && $inc['status'] === 'open' && $inc['severity'] === 'critical', 'a critical firewall.offline incident is open');
$sent = array_values(array_filter(po_log(), fn($r) => str_contains((string)($r['fields']['title'] ?? ''), $down['hostname'])));
T::eq(1, count($sent), 'exactly one push for it reached the Pushover stand-in');
$f = $sent[0]['fields'] ?? [];
T::ok(($sent[0]['method'] ?? '') === 'POST' && ($sent[0]['path'] ?? '') === '/1/messages.json', 'as a POST to /1/messages.json');
T::eq($token, $f['token'] ?? null, 'with the stored application token');
T::eq($userKey, $f['user'] ?? null, 'to the stored recipient key');
T::eq('[CRITICAL] ' . $down['hostname'], $f['title'] ?? null, 'titled with the severity and the firewall');
T::eq('1', $f['priority'] ?? null, 'critical is sent at high priority');
T::ok(str_contains((string)($f['message'] ?? ''), 'Alert threshold is 5 minutes'), "the message is the incident's detail");
T::eq([['alert_level' => 'critical', 'alert_type' => 'firewall.offline', 'subject' => (string)$inc['title'], 'notification_method' => 'pushover',
        'status' => 'sent', 'recipients_count' => 1, 'error_message' => null]], po_history($down['id']), 'the delivery is in the notification log (alert_history)');
T::eq(1, (int)$inc['notify_count'], 'and the incident is marked notified');
T::ok(str_contains($run['out'], 'Notification complete: '), 'the run reports its notification pass');

po_reset();
$evaluate();
T::eq([], array_values(array_filter(po_log(), fn($r) => str_contains((string)($r['fields']['title'] ?? ''), $down['hostname']))),
    'the next run is within the backoff window: nothing is sent again');
T::eq(1, count(po_history($down['id'])), 'and nothing more is logged');

// ======================================================================================================================
T::group("A refusal from Pushover is recorded with Pushover's reason");
$down2 = po_firewall('po-refused', 45);
po_reset('reject');
$run = $evaluate();
$inc2 = po_incident($down2['id']);
$h = po_history($down2['id']);
T::ok(count($h) === 1 && $h[0]['status'] === 'failed' && $h[0]['notification_method'] === 'pushover' && (int)$h[0]['recipients_count'] === 0,
    'the failed attempt is logged as failed');
T::ok(str_contains((string)($h[0]['error_message'] ?? ''), 'HTTP 400') && str_contains((string)($h[0]['error_message'] ?? ''), 'not a valid user'),
    "with the HTTP status and Pushover's own complaint");
T::eq(0, (int)($inc2['notify_count'] ?? -1), 'an undelivered incident is not marked notified');
T::ok(str_contains($run['out'], 'Pushover failed for incident ' . ($inc2['id'] ?? '?')), 'and the run says so');

// ======================================================================================================================
T::group('Disabled: nothing is sent');
$save($admin, ['pushover_api_token' => '', 'pushover_user_key' => $userKey]);   // enable box unticked
T::eq('false', $setting('pushover_enabled'), 'Pushover switched off on alerts.php');
db()->prepare("UPDATE alert_incidents SET notify_count = 0, last_notified_at = NULL WHERE id = ?")->execute([$inc2['id']]);
po_reset();
$evaluate();
T::eq([], po_log(), 'the evaluator sends nothing to Pushover');
T::eq(1, count(po_history($down2['id'])), 'and logs nothing new');

// ======================================================================================================================
T::group('alert_history.php shows the Pushover attempts');
$r = api_req('alert_history.php', $admin, ['get' => ['firewall' => (string)$down2['id']]]);
T::eq(200, $r['status'], 'the notification log renders for an administrator');
T::ok(str_contains($r['body'], htmlspecialchars((string)$down2['hostname'])) && str_contains($r['body'], htmlspecialchars((string)$inc2['detail']))
    && str_contains($r['body'], '&middot; pushover'), 'the refused push is listed with its firewall, message and channel');
T::ok(str_contains($r['body'], htmlspecialchars((string)$h[0]['error_message'])), 'with the reason it failed');
$r = api_req('alert_history.php', $admin, ['get' => ['firewall' => (string)$down['id']]]);
T::ok(str_contains($r['body'], htmlspecialchars((string)$inc['detail'])) && str_contains($r['body'], '1 recipient')
    && str_contains($r['body'], '&middot; pushover'), 'the delivered push is listed under its firewall, with one recipient');
T::ok(!str_contains($r['body'], $token) && !str_contains($r['body'], $userKey), 'neither Pushover key appears in the log page');
T::ok(api_req('alert_history.php', $tech)['status'] !== 200 || !str_contains(api_req('alert_history.php', $tech)['body'], htmlspecialchars((string)$inc['detail'])),
    'a technician does not get the log');

exit(T::summary());
