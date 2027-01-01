<?php
/**
 * OPNMGR reboot-state derivation tests.
 *
 * Run with: php tests/reboot_state_test.php
 * Creates and removes its own fixtures.
 */

require_once __DIR__ . '/bootstrap.php';
require_once TEST_ROOT . '/inc/bootstrap_agent.php';
require_once TEST_ROOT . '/inc/reboot_state.php';

$fwId = 0;
register_shutdown_function(function () use (&$fwId) {
    if (!$fwId) return;
    try { db()->prepare('DELETE FROM firewall_commands WHERE firewall_id = ?')->execute([$fwId]); } catch (Throwable $e) {}
    db()->prepare('DELETE FROM firewalls WHERE id = ?')->execute([$fwId]);
});

db()->prepare('INSERT INTO firewalls (hostname, ip_address, hardware_id, status) VALUES (?,?,?,"online")')
    ->execute(['__test_fw_reboot__', '198.51.100.31', hash('md5', 'rb' . random_bytes(6))]);
$fwId = (int)db()->lastInsertId();

// ---------------------------------------------------------------------------
T::group('Uptime parsing');

T::eq(187 * 86400, parse_uptime_to_seconds('187 days'), 'multi-day uptime');
T::eq(86400,       parse_uptime_to_seconds('1 day'),    'singular day');
T::eq(4 * 3600 + 12 * 60, parse_uptime_to_seconds('4:12'), 'h:mm form');
T::eq(42 * 60,     parse_uptime_to_seconds('42 mins'),  'minutes');
T::eq(23,          parse_uptime_to_seconds('23 secs'),  'seconds');
T::eq(null,        parse_uptime_to_seconds('Unknown'),  'unknown is null, not zero');
T::eq(null,        parse_uptime_to_seconds(''),         'empty is null, not zero');
T::eq(null,        parse_uptime_to_seconds(null),       'null input is null');
T::eq(null,        parse_uptime_to_seconds('nonsense'), 'unparseable is null');

// A zero here would place boot time at the check-in instant and silently
// declare every pending reboot satisfied, so the null distinction matters.
T::ok(parse_uptime_to_seconds('garbage') !== 0, 'unparseable never collapses to 0 seconds');

// ---------------------------------------------------------------------------
T::group('Reboot state without an installed update');

$fw = ['id' => $fwId, 'uptime' => '13 days', 'last_checkin' => date('Y-m-d H:i:s')];
$v  = firewall_reboot_state($fw);
T::eq('not_pending', $v['state'], 'no update on record means no evidence of a pending reboot');

// This is the fw-chi-edge01.northwind.example case: a flag set in March by code that guessed,
// on a box that has rebooted many times since.
db()->prepare('UPDATE firewalls SET reboot_required = 1, uptime = ?, last_checkin = NOW() WHERE id = ?')
    ->execute(['13 days', $fwId]);
$r = recompute_reboot_required($fwId);
T::eq('not_pending', $r['state'], 'stale flag is recomputed away');
T::ok($r['changed'], 'recompute reports that it changed the stored value');
T::eq(0, (int)db()->query("SELECT reboot_required FROM firewalls WHERE id = {$fwId}")->fetchColumn(),
    'stored flag cleared');

// ---------------------------------------------------------------------------
T::group('Reboot state after a successful update');

$installedAt = date('Y-m-d H:i:s', time() - 3600);
db()->prepare(
    "INSERT INTO firewall_commands (firewall_id, command, action, description, status, result, created_at, completed_at)
     VALUES (?, 'opnsense-update', 'install_updates', 'test', 'completed', ?, ?, ?)"
)->execute([$fwId, "OPNMGR_UPDATE_EXIT=0\nYour packages are up to date.", $installedAt, $installedAt]);

// Booted long before the update landed -> the new kernel is not running.
db()->prepare('UPDATE firewalls SET uptime = ?, last_checkin = NOW() WHERE id = ?')->execute(['187 days', $fwId]);
$r = recompute_reboot_required($fwId);
T::eq('pending', $r['state'], 'update installed after last boot means a reboot is outstanding');
T::eq(1, (int)db()->query("SELECT reboot_required FROM firewalls WHERE id = {$fwId}")->fetchColumn(),
    'stored flag set');

// Booted after the update landed -> already running it.
db()->prepare('UPDATE firewalls SET uptime = ?, last_checkin = NOW() WHERE id = ?')->execute(['5 mins', $fwId]);
$r = recompute_reboot_required($fwId);
T::eq('not_pending', $r['state'], 'boot after the update clears the requirement');

// ---------------------------------------------------------------------------
T::group('A failed update is not treated as installed');

db()->prepare('DELETE FROM firewall_commands WHERE firewall_id = ?')->execute([$fwId]);
db()->prepare(
    "INSERT INTO firewall_commands (firewall_id, command, action, description, status, result, created_at, completed_at)
     VALUES (?, 'opnsense-update', 'install_updates', 'test', 'completed', ?, ?, ?)"
)->execute([$fwId, "OPNMGR_UPDATE_EXIT=70\nsomething broke", $installedAt, $installedAt]);

db()->prepare('UPDATE firewalls SET uptime = ?, last_checkin = NOW() WHERE id = ?')->execute(['187 days', $fwId]);
$v = firewall_reboot_state(['id' => $fwId, 'uptime' => '187 days', 'last_checkin' => date('Y-m-d H:i:s')]);
T::eq('not_pending', $v['state'], 'a non-zero exit is not an installed update');

// The agent reports every command as completed, so status alone must not count.
db()->prepare('DELETE FROM firewall_commands WHERE firewall_id = ?')->execute([$fwId]);
db()->prepare(
    "INSERT INTO firewall_commands (firewall_id, command, action, description, status, result, created_at, completed_at)
     VALUES (?, 'opnsense-update', 'install_updates', 'test', 'completed', ?, ?, ?)"
)->execute([$fwId, "no marker at all", $installedAt, $installedAt]);
$v = firewall_reboot_state(['id' => $fwId, 'uptime' => '187 days', 'last_checkin' => date('Y-m-d H:i:s')]);
T::eq('not_pending', $v['state'], 'completed status without an exit marker proves nothing');

// ---------------------------------------------------------------------------
T::group('Unreadable uptime never clears a real flag');

db()->prepare('DELETE FROM firewall_commands WHERE firewall_id = ?')->execute([$fwId]);
db()->prepare(
    "INSERT INTO firewall_commands (firewall_id, command, action, description, status, result, created_at, completed_at)
     VALUES (?, 'opnsense-update', 'install_updates', 'test', 'completed', ?, ?, ?)"
)->execute([$fwId, "OPNMGR_UPDATE_EXIT=0", $installedAt, $installedAt]);

db()->prepare('UPDATE firewalls SET reboot_required = 1, uptime = ?, last_checkin = NOW() WHERE id = ?')
    ->execute(['Unknown', $fwId]);
$r = recompute_reboot_required($fwId);
T::eq('unknown', $r['state'], 'unreadable uptime yields unknown');
T::ok(!$r['changed'], 'unknown state leaves the stored value alone');
T::eq(1, (int)db()->query("SELECT reboot_required FROM firewalls WHERE id = {$fwId}")->fetchColumn(),
    'a real pending reboot survives an unreadable uptime');

// ---------------------------------------------------------------------------
T::group('The flag outlives the command history (3.152.1)');
// A firewall updated on 23 December and not rebooted lost its flag on 30 December, when the 7-day cleanup deleted the
// update command.
$set = fn(string $uptime, ?string $done, int $flag) => db()->prepare(
    'UPDATE firewalls SET uptime = ?, update_completed_at = ?, reboot_required = ?, last_checkin = NOW() WHERE id = ?')->execute([$uptime, $done, $flag, $fwId]);
$at = fn(int $hoursAgo) => date('Y-m-d H:i:s', time() - $hoursAgo * 3600);
db()->prepare("UPDATE firewall_commands SET completed_at = NOW() - INTERVAL 8 DAY, created_at = NOW() - INTERVAL 8 DAY,
                      result = 'OPNMGR_UPDATE_EXIT=0' WHERE firewall_id = ?")->execute([$fwId]);
$set('21 days', $at(8 * 24), 1);
exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(TEST_ROOT . '/cron/cleanup_stuck_commands.php') . ' 2>&1', $o, $rc);
T::eq([0, 0], [$rc, (int)db()->query("SELECT COUNT(*) FROM firewall_commands WHERE firewall_id = {$fwId}")->fetchColumn()], 'the real cleanup job deletes the old update command');
$r = recompute_reboot_required($fwId);
T::ok($r['state'] === 'pending' && !$r['changed'], 'the reboot is still needed afterwards');
$set('3 mins', $at(8 * 24), 1);
T::eq('not_pending', recompute_reboot_required($fwId)['state'], 'and a real reboot clears it');

T::group('Uptime in whole days');
// Booted 7 days 20 hours ago, updated 7 days 10 hours ago: "7 days" alone reads as a boot after the update.
$set('7 days', $at(7 * 24 + 10), 1);
$r = recompute_reboot_required($fwId);
T::ok($r['state'] === 'unknown' && !$r['changed'], 'a boot within a day of the update cannot be ordered: a set flag stays');
$set('7 days', $at(8 * 24 + 1), 1);
T::eq('not_pending', recompute_reboot_required($fwId)['state'], 'a boot certainly after the update clears it');
$set('12:30', $at(13), 1);
T::eq('not_pending', recompute_reboot_required($fwId)['state'], 'hours and minutes are exact');

T::group('Migration 0101 restores the time from the last recorded result');
$sql = (string)file_get_contents(TEST_ROOT . '/database/migrations/0101_update_completed_at.sql');
$get = fn() => db()->query("SELECT update_completed_at FROM firewalls WHERE id = {$fwId}")->fetchColumn();
foreach ([['success', null, $at(200), $at(200)], ['succeeded', $at(300), $at(200), $at(200)], ['failed', null, $at(200), null],
          ['dispatched', $at(300), $at(200), $at(300)], ['success', $at(100), $at(200), $at(100)]] as [$res, $had, $attempt, $want]) {
    db()->prepare('UPDATE firewalls SET last_update_result = ?, update_completed_at = ?, last_update_attempt_at = ? WHERE id = ?')->execute([$res, $had, $attempt, $fwId]);
    db()->exec($sql);
    db()->exec($sql);
    T::eq($want, $get() ?: null, "last result {$res}" . ($had ? ', a time already recorded' : ''));
}

exit(T::summary());
