<?php
/**
 * inc/logging.php: log_event() must write a row even where the legacy global $DB was never set (scripts and
 * endpoints that load only inc/db.php, or the bootstrap from inside a function). Before 3.123.x those events were
 * dropped with only an error_log() line.
 *
 * Run with: tests/lib/make_test_db.sh && DB_NAME=opnsense_fw_test php tests/logging_test.php
 */
require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/logging.php';

T::group('log_event() without the legacy $DB global');

$marker = 'logging-test-' . bin2hex(random_bytes(6));
$GLOBALS['DB'] = null;
$id = log_event('WARNING', 'test', $marker, null, null, ['k' => 'v'], '192.0.2.10');
T::ok($id !== false && (int)$id > 0, 'an event is written although $DB was not set');
$row = db()->prepare('SELECT level, category, message, additional_data, ip_address FROM system_logs WHERE message = ?');
$row->execute([$marker]);
$r = $row->fetch(PDO::FETCH_ASSOC) ?: [];
T::eq('WARNING', $r['level'] ?? null, 'with its level');
T::eq('test', $r['category'] ?? null, 'its category');
T::eq('{"k":"v"}', $r['additional_data'] ?? null, 'its data as JSON');
T::eq('192.0.2.10', $r['ip_address'] ?? null, 'and the given address');

T::group('The convenience wrappers go through the same path');
$GLOBALS['DB'] = null;
$m2 = $marker . '-info';
T::ok(log_info('test', $m2) !== false, 'log_info() writes without $DB');
$c = db()->prepare('SELECT COUNT(*) FROM system_logs WHERE message = ? AND level = ?');
$c->execute([$m2, 'INFO']);
T::eq(1, (int)$c->fetchColumn(), 'one INFO row');

db()->prepare('DELETE FROM system_logs WHERE message LIKE ?')->execute([$marker . '%']);
exit(T::summary());
