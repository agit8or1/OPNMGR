<?php
/**
 * Pushover notifications are actually sent (inc/pushover.php).
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/pushover_test.php
 *
 * Before 3.82.0 the Pushover toggle and token on alerts.php were saved and only
 * the test button used them: no recipient key was stored and the evaluator
 * never sent to Pushover. The HTTP transport is replaced here; nothing leaves
 * the machine.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/pushover.php';

$key = str_repeat('a', 30);
$user = str_repeat('u', 30);
$incident = ['severity' => 'critical', 'hostname' => 'fw-test', 'title' => 'Firewall offline', 'detail' => 'No check-in for 10 minutes'];

T::group('Readiness');
T::ok(!pushover_ready(['enabled' => false, 'token' => $key, 'user_key' => $user]), 'disabled is not ready');
T::ok(!pushover_ready(['enabled' => true, 'token' => $key, 'user_key' => '']), 'no recipient key is not ready');
T::ok(!pushover_ready(['enabled' => true, 'token' => 'short', 'user_key' => $user]), 'a malformed token is not ready');
T::ok(pushover_ready(['enabled' => true, 'token' => $key, 'user_key' => $user]), 'enabled with both keys is ready');

T::group('Sending');
$s = ['enabled' => true, 'token' => $key, 'user_key' => $user];
$seen = null;
$r = pushover_send($s, $incident, function (array $f) use (&$seen) { $seen = $f; return ['status' => 200, 'body' => '{"status":1}']; });
T::ok($r['ok'], 'a 200 is success');
T::eq($key, $seen['token'] ?? null, 'the application token is sent');
T::eq($user, $seen['user'] ?? null, 'to the stored recipient');
T::eq('1', $seen['priority'] ?? null, 'critical is high priority');
T::ok(str_contains($seen['title'] ?? '', 'fw-test'), 'the title names the firewall');
T::eq('No check-in for 10 minutes', $seen['message'] ?? null, 'the message is the incident detail');
$w = pushover_send($s, ['severity' => 'warning'] + $incident, function (array $f) use (&$seen) { $seen = $f; return ['status' => 200, 'body' => '']; });
T::eq('0', $seen['priority'] ?? null, 'warning is normal priority');
$bad = pushover_send($s, $incident, fn() => ['status' => 400, 'body' => '{"errors":["user identifier is invalid"]}']);
T::ok(!$bad['ok'] && str_contains($bad['error'], 'user identifier is invalid'), "Pushover's own complaint is reported");
$off = pushover_send(['enabled' => false] + $s, $incident, function () { throw new RuntimeException('must not be called'); });
T::ok(!$off['ok'], 'nothing is sent while disabled');

T::group('Settings and wiring');
$prev = db()->query("SELECT setting_name, setting_value FROM alert_settings WHERE setting_name LIKE 'pushover%'")->fetchAll(PDO::FETCH_KEY_PAIR);
register_shutdown_function(function () use ($prev) {
    db()->exec("DELETE FROM alert_settings WHERE setting_name LIKE 'pushover%'");
    $i = db()->prepare('INSERT INTO alert_settings (setting_name, setting_value) VALUES (?, ?)');
    foreach ($prev as $k => $v) { $i->execute([$k, $v]); }
});
$up = db()->prepare("INSERT INTO alert_settings (setting_name, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)");
$up->execute(['pushover_enabled', 'true']);
$up->execute(['pushover_api_token', $key]);
$up->execute(['pushover_user_key', $user]);
T::ok(pushover_ready(pushover_settings()), 'settings are read from alert_settings');
$eval = (string)file_get_contents(TEST_ROOT . '/cron/evaluate_alerts.php');
T::ok(str_contains($eval, 'pushover_send($pushover, $incident)'), 'the alert evaluator sends to Pushover');
$page = (string)file_get_contents(TEST_ROOT . '/alerts.php');
T::ok(str_contains($page, 'name="pushover_user_key"'), 'alerts.php stores a recipient key');

pushover_record(['severity' => 'critical', 'alert_type' => 'firewall.offline', 'title' => '__pushover_test__', 'detail' => 'd'], ['ok' => false, 'error' => 'HTTP 400']);
$row = db()->query("SELECT notification_method, status FROM alert_history WHERE subject = '__pushover_test__'")->fetch(PDO::FETCH_ASSOC);
T::eq(['notification_method' => 'pushover', 'status' => 'failed'], $row ?: null, 'a delivery attempt is recorded in the notification log');
db()->exec("DELETE FROM alert_history WHERE subject = '__pushover_test__'");

exit(T::summary());
